//! Operator authentication, audited mutations, and effective runtime policy.

use std::collections::HashMap;

use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, RegisterPublicKeyCredential};

use crate::{
    features::{
        admin::{
            dto::{
                AdminAuditResponse, AdminAuthFinishRequest, AdminAuthFinishResponse,
                AdminAuthStartRequest, AdminAuthStartResponse, AdminDashboardResponse,
                AdminMutationResponse, AdminPasskeyRenameRequest, AdminSecurityKeyAddFinishRequest,
                AdminSecurityKeyRegistrationFinishRequest, AdminSecurityKeyRegistrationResponse,
                AdminSecurityKeyRegistrationStartRequest, AdminSecurityKeyRemoveRequest,
                RuntimeSetting, RuntimeSettingsResponse, SuspendAccountRequest,
                UpdateRuntimeSettingRequest,
            },
            repositories::{self, AdminIdentity},
        },
        auth::transport::client_metadata_from_headers,
        common::{
            ApiError, ErrorResponse, MsgPack, bad_request, conflict, internal_error,
            unauthenticated, unauthorized,
        },
    },
    platform::{
        metrics::OperatorSignInStep,
        secret_box::decrypt_admin_totp,
        security::{
            auth::{TotpConfig, matching_totp_step, parse_bearer},
            passkey::decoy_passkeys,
        },
        state::AppState,
    },
};

const ADMIN_SESSION_MINUTES: i64 = 15;
const ADMIN_REAUTH_MINUTES: i64 = 5;
/// A code is one of a million and three are valid at a time. Five attempts in 15
/// minutes leave a stolen passkey one chance in 700 a day.
const CODE_ATTEMPTS: u64 = 5;
const CODE_ATTEMPTS_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// Longer than the 90 seconds during which the server takes a code.
const USED_CODE_MEMORY: std::time::Duration = std::time::Duration::from_secs(120);
/// The console shows the last 200 entries of the log. Whoever has a passkey must
/// not be able to push the others out with refused codes.
const REFUSED_CODES_LOGGED_PER_DAY: u64 = 10;
const ADMIN_PASSKEY_ENROLLMENT_PREFIX: &str = "admin:passkey-enrollment:";

fn passkey_registration_failure(flow_id: Uuid, error: anyhow::Error) -> ApiError {
    tracing::warn!(
        %flow_id,
        error = ?error,
        "operator passkey registration rejected"
    );
    unauthenticated("passkey registration failed; start a new enrollment attempt")
}

/// The answer to a sign-in or reauthentication without a valid passkey, whatever
/// was wrong with it: nothing else about the attempt is said, neither about the
/// code nor about the operator.
fn sign_in_refused(state: &AppState, step: OperatorSignInStep) -> ApiError {
    state.operator_sign_in_metrics.record_failure(step);
    unauthenticated(
        "operator authentication failed; check the username and the passkey, then try again",
    )
}

enum CodeCheck {
    Accepted,
    Wrong,
    /// Right, but an earlier sign-in took it.
    Used,
    /// Too many refused codes came with this passkey or enrollment token; the
    /// code was not looked at.
    Blocked,
}

/// Checks a code for the holder of `credential`, a passkey id or an enrollment
/// token that was already verified; with `once`, no later check takes the same
/// code. The attempt is counted before the check, so parallel requests get no
/// more of them, and whatever address they come from. Only an accepted code
/// starts the count over.
async fn check_code(
    state: &AppState,
    identity: &AdminIdentity,
    credential: &[u8],
    code: &str,
    once: bool,
) -> Result<CodeCheck, ApiError> {
    let store = &state.state_store;
    let attempts = format!(
        "admin:code-attempts:{}",
        hex::encode(Sha256::digest(credential))
    );
    let count = store
        .increment(&attempts, CODE_ATTEMPTS_WINDOW)
        .await
        .map_err(internal_error)?;
    if count > CODE_ATTEMPTS {
        return Ok(CodeCheck::Blocked);
    }
    let secret = decrypt_admin_totp(
        &state.config.admin_totp_kek,
        &identity.username,
        &identity.totp_secret_ciphertext,
    )
    .map_err(internal_error)?;
    let step = matching_totp_step(
        &secret,
        code.trim(),
        OffsetDateTime::now_utc(),
        TotpConfig::default(),
    );
    let Ok(Some(step)) = step else {
        return Ok(CodeCheck::Wrong);
    };
    if once {
        let used = format!("admin:code-used:{}:{step}", identity.id);
        let first_use = store
            .put_if_absent(&used, &[1], USED_CODE_MEMORY)
            .await
            .map_err(internal_error)?;
        if !first_use {
            return Ok(CodeCheck::Used);
        }
    }
    store.delete(&attempts).await.map_err(internal_error)?;
    Ok(CodeCheck::Accepted)
}

fn code_blocked() -> ApiError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        MsgPack(ErrorResponse::new(
            "rate_limited",
            "too many wrong codes; wait 15 minutes and try again",
        )),
    )
}

/// Checks the code of an enrollment. Its token was checked before the code, as
/// the passkey is in a sign-in, so only the holder of the token learns this. The
/// start and the end of an enrollment take the same code; the token works once.
async fn verify_enrollment_code(
    state: &AppState,
    identity: &AdminIdentity,
    bootstrap_token: &str,
    code: &str,
) -> Result<(), ApiError> {
    match check_code(state, identity, bootstrap_token.as_bytes(), code, false).await? {
        CodeCheck::Accepted => Ok(()),
        CodeCheck::Wrong | CodeCheck::Used => {
            Err(unauthenticated("invalid operator second factor"))
        }
        CodeCheck::Blocked => Err(code_blocked()),
    }
}

fn token_from_headers(headers: &HeaderMap) -> Result<&str, ApiError> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer)
        .ok_or_else(|| unauthenticated("missing operator token"))?;
    if !raw.starts_with("kamori_admin_") {
        return Err(unauthenticated("invalid operator token"));
    }
    Ok(raw)
}

pub(crate) async fn authorize_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminIdentity, ApiError> {
    repositories::authorize_token(&state.pool, token_from_headers(headers)?, "session")
        .await
        .map_err(internal_error)?
        .ok_or_else(|| unauthenticated("operator session expired"))
}

fn validate_operator_username(username: &str) -> Result<&str, ApiError> {
    let username = username.trim();
    if username.len() < 3
        || username.len() > 64
        || !username
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(bad_request("invalid operator username"));
    }
    Ok(username)
}

fn validate_passkey_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    let length = name.chars().count();
    if !(3..=64).contains(&length) || name.chars().any(char::is_control) {
        return Err(bad_request(
            "passkey name must contain 3 to 64 printable characters",
        ));
    }
    Ok(name)
}

pub(crate) async fn bootstrap_start(
    state: &AppState,
    payload: AdminSecurityKeyRegistrationStartRequest,
) -> Result<AdminSecurityKeyRegistrationResponse, ApiError> {
    let username = validate_operator_username(&payload.username)?;
    let identity =
        repositories::validate_bootstrap(&state.pool, username, &payload.bootstrap_token)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| unauthenticated("invalid or expired operator bootstrap"))?;
    verify_enrollment_code(
        state,
        &identity,
        &payload.bootstrap_token,
        &payload.totp_code,
    )
    .await?;
    let flow_id = Uuid::new_v4();
    let challenge = state
        .admin_passkeys
        .start_operator_passkey_registration(flow_id, identity.id, &identity.username, &[])
        .await
        .map_err(internal_error)?;
    Ok(AdminSecurityKeyRegistrationResponse {
        flow_id,
        public_key_credential_creation_options: challenge.public_key_credential_creation_options,
    })
}

pub(crate) async fn bootstrap_finish(
    state: &AppState,
    headers: &HeaderMap,
    payload: AdminSecurityKeyRegistrationFinishRequest,
) -> Result<AdminMutationResponse, ApiError> {
    let username = validate_operator_username(&payload.username)?;
    let identity =
        repositories::validate_bootstrap(&state.pool, username, &payload.bootstrap_token)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| unauthenticated("invalid or expired operator bootstrap"))?;
    verify_enrollment_code(
        state,
        &identity,
        &payload.bootstrap_token,
        &payload.totp_code,
    )
    .await?;
    let credential: RegisterPublicKeyCredential = serde_json::from_slice(&payload.credential)
        .map_err(|_| bad_request("invalid credential"))?;
    let passkey = state
        .admin_passkeys
        .finish_operator_passkey_registration(payload.flow_id, identity.id, credential)
        .await
        .map_err(|error| passkey_registration_failure(payload.flow_id, error))?;
    let client = client_metadata_from_headers(headers);
    let changed = repositories::activate_with_security_key(
        &state.pool,
        identity.id,
        &payload.bootstrap_token,
        &passkey,
        client.user_agent.as_deref(),
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    if !changed {
        return Err(conflict("operator bootstrap was already consumed"));
    }
    Ok(AdminMutationResponse { changed })
}

async fn auth_start(
    state: &AppState,
    passkeys: &[Passkey],
) -> Result<AdminAuthStartResponse, ApiError> {
    let flow_id = Uuid::new_v4();
    let challenge = state
        .admin_passkeys
        .start_operator_passkey_authentication(flow_id, passkeys)
        .await
        .map_err(internal_error)?;
    Ok(AdminAuthStartResponse {
        flow_id,
        public_key_credential_request_options: challenge.public_key_credential_request_options,
    })
}

/// Starts a sign-in for any name: one that is no operator's gets decoy passkeys
/// and is refused at the end like a wrong passkey.
pub(crate) async fn login_start(
    state: &AppState,
    payload: AdminAuthStartRequest,
) -> Result<AdminAuthStartResponse, ApiError> {
    let username = validate_operator_username(&payload.username)?;
    let passkeys = repositories::load_active_identity(&state.pool, username)
        .await
        .map_err(internal_error)?
        .map(|identity| identity.security_keys)
        .filter(|passkeys| !passkeys.is_empty());
    let passkeys = match passkeys {
        Some(passkeys) => passkeys,
        None => {
            state
                .operator_sign_in_metrics
                .record_failure(OperatorSignInStep::Name);
            decoy_passkeys(&state.config.admin_totp_kek, username).map_err(internal_error)?
        }
    };
    auth_start(state, &passkeys).await
}

/// Logs a code that was refused after a right passkey, with the address: the
/// passkey may be stolen. No other failure is logged, because anyone can cause
/// those without end.
async fn log_refused_code(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    key_id: Uuid,
) -> Result<(), ApiError> {
    let logged = state
        .state_store
        .increment(
            &format!("admin:refused-codes-logged:{admin_id}"),
            std::time::Duration::from_secs(24 * 60 * 60),
        )
        .await
        .map_err(internal_error)?;
    if logged > REFUSED_CODES_LOGGED_PER_DAY {
        return Ok(());
    }
    let client = client_metadata_from_headers(headers);
    repositories::log_refused_code(
        &state.pool,
        admin_id,
        key_id,
        client.user_agent.as_deref(),
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)
}

/// Checks the passkey, then the code. Until the passkey is proven, the server
/// does not look at the code or look the operator up, so neither the answer nor
/// its time depends on them.
async fn finish_passkey_and_totp(
    state: &AppState,
    headers: &HeaderMap,
    payload: &AdminAuthFinishRequest,
) -> Result<AdminIdentity, ApiError> {
    let credential: PublicKeyCredential = serde_json::from_slice(&payload.credential)
        .map_err(|_| sign_in_refused(state, OperatorSignInStep::Passkey))?;
    let result = state
        .admin_passkeys
        .finish_operator_passkey_authentication(payload.flow_id, credential)
        .await
        .map_err(|_| sign_in_refused(state, OperatorSignInStep::Passkey))?;
    // The attempt may have started under another operator's name.
    let identity = repositories::load_active_identity(&state.pool, payload.username.trim())
        .await
        .map_err(internal_error)?
        .filter(|identity| {
            identity
                .security_keys
                .iter()
                .any(|passkey| passkey.cred_id() == result.cred_id())
        })
        .ok_or_else(|| sign_in_refused(state, OperatorSignInStep::Name))?;
    // The passkey was used, whatever the code: a copy of it must not be able to
    // repeat this signature counter.
    let key_id = repositories::persist_security_key_result(&state.pool, identity.id, &result)
        .await
        .map_err(internal_error)?;
    let refusal =
        match check_code(state, &identity, result.cred_id(), &payload.totp_code, true).await? {
            CodeCheck::Accepted => return Ok(identity),
            CodeCheck::Wrong => unauthenticated(
                "the passkey was accepted, but the code was not; try again with the current code",
            ),
            CodeCheck::Used => unauthenticated(
                "the passkey was accepted, but this code was already used; wait for the next one",
            ),
            CodeCheck::Blocked => code_blocked(),
        };
    state
        .operator_sign_in_metrics
        .record_failure(OperatorSignInStep::Code);
    log_refused_code(state, headers, identity.id, key_id).await?;
    Err(refusal)
}

fn token_response(token: repositories::IssuedAdminToken) -> AdminAuthFinishResponse {
    AdminAuthFinishResponse {
        token: token.token,
        expires_at_unix_ms: token.expires_at.unix_timestamp_nanos() as i64 / 1_000_000,
    }
}

pub(crate) async fn login_finish(
    state: &AppState,
    headers: &HeaderMap,
    payload: AdminAuthFinishRequest,
) -> Result<AdminAuthFinishResponse, ApiError> {
    let identity = finish_passkey_and_totp(state, headers, &payload).await?;
    let client = client_metadata_from_headers(headers);
    let token = repositories::issue_token(
        &state.pool,
        identity.id,
        "session",
        Duration::minutes(ADMIN_SESSION_MINUTES),
        client.user_agent.as_deref(),
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    Ok(token_response(token))
}

pub(crate) async fn reauth_start(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminAuthStartResponse, ApiError> {
    let session = authorize_admin(state, headers).await?;
    let identity = repositories::load_active_identity(&state.pool, &session.username)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| sign_in_refused(state, OperatorSignInStep::Name))?;
    auth_start(state, &identity.security_keys).await
}

pub(crate) async fn reauth_finish(
    state: &AppState,
    headers: &HeaderMap,
    payload: AdminAuthFinishRequest,
) -> Result<AdminAuthFinishResponse, ApiError> {
    let session = authorize_admin(state, headers).await?;
    if session.username != payload.username.trim() {
        return Err(unauthenticated("operator identity mismatch"));
    }
    let identity = finish_passkey_and_totp(state, headers, &payload).await?;
    let client = client_metadata_from_headers(headers);
    let token = repositories::issue_token(
        &state.pool,
        identity.id,
        "reauth",
        Duration::minutes(ADMIN_REAUTH_MINUTES),
        client.user_agent.as_deref(),
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    Ok(token_response(token))
}

pub(crate) async fn logout(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminMutationResponse, ApiError> {
    let token = token_from_headers(headers)?;
    let changed = repositories::revoke_session_token(&state.pool, token)
        .await
        .map_err(internal_error)?;
    Ok(AdminMutationResponse { changed })
}

pub(crate) async fn add_security_key_start(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminSecurityKeyRegistrationResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    let identity = repositories::load_active_identity(&state.pool, &actor.username)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| sign_in_refused(state, OperatorSignInStep::Name))?;
    let flow_id = Uuid::new_v4();
    let challenge = state
        .admin_passkeys
        .start_operator_passkey_registration(
            flow_id,
            actor.id,
            &actor.username,
            &identity.security_keys,
        )
        .await
        .map_err(internal_error)?;
    state
        .state_store
        .put(
            &format!("{ADMIN_PASSKEY_ENROLLMENT_PREFIX}{flow_id}"),
            actor.id.as_bytes(),
            std::time::Duration::from_secs(state.config.valkey_ttl_seconds.min(300)),
        )
        .await
        .map_err(internal_error)?;
    Ok(AdminSecurityKeyRegistrationResponse {
        flow_id,
        public_key_credential_creation_options: challenge.public_key_credential_creation_options,
    })
}

pub(crate) async fn add_security_key_finish(
    state: &AppState,
    headers: &HeaderMap,
    payload: AdminSecurityKeyAddFinishRequest,
) -> Result<AdminMutationResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    let name = validate_passkey_name(&payload.name)?;
    let reason = validate_reason(&payload.reason)?;
    if payload.confirmation != "ADD PASSKEY" {
        return Err(bad_request("typed passkey confirmation does not match"));
    }
    let binding_key = format!("{ADMIN_PASSKEY_ENROLLMENT_PREFIX}{}", payload.flow_id);
    consume_reauth(state, actor.id, &payload.reauth_token).await?;
    let binding = state
        .state_store
        .take(&binding_key)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| unauthenticated("passkey enrollment expired"))?;
    if binding.as_slice() != actor.id.as_bytes() {
        return Err(unauthenticated("passkey enrollment identity mismatch"));
    }
    let credential: RegisterPublicKeyCredential = serde_json::from_slice(&payload.credential)
        .map_err(|_| bad_request("invalid credential"))?;
    let passkey = state
        .admin_passkeys
        .finish_operator_passkey_registration(payload.flow_id, actor.id, credential)
        .await
        .map_err(|error| passkey_registration_failure(payload.flow_id, error))?;
    let client = client_metadata_from_headers(headers);
    let added = repositories::add_security_key(
        &state.pool,
        actor.id,
        name,
        &passkey,
        reason,
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    if !added {
        return Err(conflict("passkey name or credential is already enrolled"));
    }
    Ok(AdminMutationResponse { changed: true })
}

pub(crate) async fn rename_passkey(
    state: &AppState,
    headers: &HeaderMap,
    payload: AdminPasskeyRenameRequest,
) -> Result<AdminMutationResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    let name = validate_passkey_name(&payload.name)?;
    let reason = validate_reason(&payload.reason)?;
    if payload.confirmation != format!("RENAME PASSKEY {}", payload.key_id) {
        return Err(bad_request("typed passkey confirmation does not match"));
    }
    consume_reauth(state, actor.id, &payload.reauth_token).await?;
    let client = client_metadata_from_headers(headers);
    match repositories::rename_passkey(
        &state.pool,
        actor.id,
        payload.key_id,
        name,
        reason,
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?
    {
        repositories::RenamePasskeyResult::Renamed => Ok(AdminMutationResponse { changed: true }),
        repositories::RenamePasskeyResult::Unchanged => {
            Ok(AdminMutationResponse { changed: false })
        }
        repositories::RenamePasskeyResult::NotFound => {
            Err(bad_request("operator passkey not found"))
        }
        repositories::RenamePasskeyResult::NameConflict => {
            Err(conflict("another operator passkey already uses this name"))
        }
    }
}

pub(crate) async fn remove_security_key(
    state: &AppState,
    headers: &HeaderMap,
    payload: AdminSecurityKeyRemoveRequest,
) -> Result<AdminMutationResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    let reason = validate_reason(&payload.reason)?;
    if payload.confirmation != format!("REMOVE PASSKEY {}", payload.key_id) {
        return Err(bad_request("typed passkey confirmation does not match"));
    }
    consume_reauth(state, actor.id, &payload.reauth_token).await?;
    let client = client_metadata_from_headers(headers);
    match repositories::remove_security_key(
        &state.pool,
        actor.id,
        payload.key_id,
        reason,
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?
    {
        repositories::RemoveSecurityKeyResult::Removed => {
            Ok(AdminMutationResponse { changed: true })
        }
        repositories::RemoveSecurityKeyResult::NotFound => {
            Err(bad_request("operator passkey not found"))
        }
        repositories::RemoveSecurityKeyResult::WouldRemoveLast => {
            Err(bad_request("the last operator passkey cannot be removed"))
        }
    }
}

pub(crate) async fn dashboard(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminDashboardResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    let counts = repositories::dashboard_counts(&state.pool, actor.id)
        .await
        .map_err(internal_error)?;
    Ok(AdminDashboardResponse {
        active_accounts: u64::try_from(counts.active_accounts).map_err(internal_error)?,
        suspended_accounts: u64::try_from(counts.suspended_accounts).map_err(internal_error)?,
        total_blob_storage_bytes: u64::try_from(counts.total_blob_storage_bytes)
            .map_err(internal_error)?,
        pending_blobs: u64::try_from(counts.pending_blobs).map_err(internal_error)?,
        pending_object_deletions: u64::try_from(counts.pending_object_deletions)
            .map_err(internal_error)?,
        registration_enabled: effective_bool(
            state,
            "registration_enabled",
            state.config.registration_enabled,
        )
        .await?,
        beta_account_limit: effective_u64(
            state,
            "beta_account_limit",
            state.config.beta_account_limit,
        )
        .await?,
        latest_migration: counts.latest_migration,
        jobs: counts.jobs,
        security_keys: counts.security_keys,
    })
}

fn setting_defaults(state: &AppState) -> [(&'static str, Value); 11] {
    [
        (
            "registration_enabled",
            Value::Bool(state.config.registration_enabled),
        ),
        (
            "beta_account_limit",
            Value::from(state.config.beta_account_limit),
        ),
        ("max_blob_bytes", Value::from(state.config.max_blob_bytes)),
        (
            "account_storage_bytes",
            Value::from(state.config.account_storage_bytes),
        ),
        (
            "owner_monthly_egress_bytes",
            Value::from(state.config.owner_monthly_egress_bytes),
        ),
        (
            "owner_rolling_24h_egress_bytes",
            Value::from(state.config.owner_rolling_24h_egress_bytes),
        ),
        (
            "owner_concurrent_blob_downloads",
            Value::from(state.config.owner_concurrent_blob_downloads),
        ),
        (
            "global_concurrent_blob_downloads",
            Value::from(state.config.global_concurrent_blob_downloads),
        ),
        (
            "blob_download_bytes_per_second",
            Value::from(state.config.blob_download_bytes_per_second),
        ),
        (
            "global_nonessential_egress_stop_bytes",
            Value::from(state.config.global_nonessential_egress_stop_bytes),
        ),
        (
            "global_emergency_egress_breaker_bytes",
            Value::from(state.config.global_emergency_egress_breaker_bytes),
        ),
    ]
}

pub(crate) async fn settings(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<RuntimeSettingsResponse, ApiError> {
    authorize_admin(state, headers).await?;
    let stored = repositories::list_runtime_settings(&state.pool)
        .await
        .map_err(internal_error)?
        .into_iter()
        .map(|setting| (setting.key.clone(), setting))
        .collect::<HashMap<_, _>>();
    let settings = setting_defaults(state)
        .into_iter()
        .map(|(key, default)| {
            if let Some(value) = stored.get(key) {
                Ok(RuntimeSetting {
                    key: key.to_string(),
                    value: value.value.clone(),
                    version: u64::try_from(value.version)?,
                    updated_at_unix_ms: Some(
                        value.updated_at.unix_timestamp_nanos() as i64 / 1_000_000,
                    ),
                    overridden: true,
                })
            } else {
                Ok(RuntimeSetting {
                    key: key.to_string(),
                    value: default,
                    version: 0,
                    updated_at_unix_ms: None,
                    overridden: false,
                })
            }
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .map_err(internal_error)?;
    Ok(RuntimeSettingsResponse { settings })
}

fn validate_reason(reason: &str) -> Result<&str, ApiError> {
    let reason = reason.trim();
    if !(10..=500).contains(&reason.len()) {
        return Err(bad_request("reason must contain 10 to 500 characters"));
    }
    Ok(reason)
}

fn validate_setting(key: &str, value: &Value) -> Result<(), ApiError> {
    match key {
        "registration_enabled" if value.is_boolean() => Ok(()),
        "beta_account_limit" => match value.as_u64() {
            Some(1..=100_000) => Ok(()),
            _ => Err(bad_request(
                "beta_account_limit must be between 1 and 100000",
            )),
        },
        "max_blob_bytes" => match value.as_u64() {
            Some(value)
                if (1024 * 1024..=25 * 1024 * 1024).contains(&value)
                    && value.is_multiple_of(1024 * 1024) =>
            {
                Ok(())
            }
            _ => Err(bad_request(
                "max_blob_bytes must be 1 MiB aligned and at most 25 MiB",
            )),
        },
        "account_storage_bytes"
        | "owner_monthly_egress_bytes"
        | "owner_rolling_24h_egress_bytes"
        | "global_nonessential_egress_stop_bytes"
        | "global_emergency_egress_breaker_bytes" => match value.as_u64() {
            Some(value) if (1024 * 1024..=i64::MAX as u64).contains(&value) => Ok(()),
            _ => Err(bad_request(
                "quota setting must be at least 1 MiB and fit PostgreSQL BIGINT",
            )),
        },
        "owner_concurrent_blob_downloads" => match value.as_u64() {
            Some(1..=100) => Ok(()),
            _ => Err(bad_request(
                "owner_concurrent_blob_downloads must be between 1 and 100",
            )),
        },
        "global_concurrent_blob_downloads" => match value.as_u64() {
            Some(1..=4096) => Ok(()),
            _ => Err(bad_request(
                "global_concurrent_blob_downloads must be between 1 and 4096",
            )),
        },
        "blob_download_bytes_per_second" => match value.as_u64() {
            Some(102_400..=104_857_600) => Ok(()),
            _ => Err(bad_request(
                "blob_download_bytes_per_second must be between 100 KiB/s and 100 MiB/s",
            )),
        },
        _ => Err(bad_request("unknown or invalid runtime setting")),
    }
}

async fn validate_setting_relationships(
    state: &AppState,
    candidate_key: &str,
    candidate_value: &Value,
) -> Result<(), ApiError> {
    let mut values = setting_defaults(state)
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect::<HashMap<_, _>>();
    for setting in repositories::list_runtime_settings(&state.pool)
        .await
        .map_err(internal_error)?
    {
        values.insert(setting.key, setting.value);
    }
    values.insert(candidate_key.to_string(), candidate_value.clone());
    let number = |key: &str| {
        values
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| internal_error(format!("invalid effective value for {key}")))
    };
    if number("max_blob_bytes")? > number("account_storage_bytes")? {
        return Err(bad_request(
            "max_blob_bytes cannot exceed account_storage_bytes",
        ));
    }
    if number("owner_rolling_24h_egress_bytes")? > number("owner_monthly_egress_bytes")? {
        return Err(bad_request(
            "rolling 24-hour egress cannot exceed monthly owner egress",
        ));
    }
    if number("owner_concurrent_blob_downloads")? > number("global_concurrent_blob_downloads")? {
        return Err(bad_request(
            "owner blob concurrency cannot exceed global blob concurrency",
        ));
    }
    if number("global_nonessential_egress_stop_bytes")?
        >= number("global_emergency_egress_breaker_bytes")?
    {
        return Err(bad_request(
            "global nonessential stop must remain below the emergency breaker",
        ));
    }
    Ok(())
}

async fn consume_reauth(state: &AppState, actor_id: Uuid, token: &str) -> Result<(), ApiError> {
    if !repositories::consume_reauth_token(&state.pool, token, actor_id)
        .await
        .map_err(internal_error)?
    {
        return Err(unauthenticated(
            "fresh operator reauthentication is required",
        ));
    }
    Ok(())
}

pub(crate) async fn update_setting(
    state: &AppState,
    headers: &HeaderMap,
    payload: UpdateRuntimeSettingRequest,
) -> Result<AdminMutationResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    validate_setting(&payload.key, &payload.value)?;
    validate_setting_relationships(state, &payload.key, &payload.value).await?;
    let reason = validate_reason(&payload.reason)?;
    if payload.confirmation != format!("SET {}", payload.key) {
        return Err(bad_request("typed setting confirmation does not match"));
    }
    let expected_version = i64::try_from(payload.expected_version)
        .map_err(|_| bad_request("expected_version exceeds the supported range"))?;
    consume_reauth(state, actor.id, &payload.reauth_token).await?;
    let client = client_metadata_from_headers(headers);
    let result = repositories::set_runtime_value(
        &state.pool,
        actor.id,
        &payload.key,
        &payload.value,
        expected_version,
        reason,
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    match result {
        repositories::SetRuntimeValueResult::Changed => Ok(AdminMutationResponse { changed: true }),
        repositories::SetRuntimeValueResult::VersionConflict => Err(conflict(
            "runtime setting version changed; reload and retry",
        )),
    }
}

pub(crate) async fn suspend(
    state: &AppState,
    headers: &HeaderMap,
    payload: SuspendAccountRequest,
) -> Result<AdminMutationResponse, ApiError> {
    let actor = authorize_admin(state, headers).await?;
    let reason = validate_reason(&payload.reason)?;
    let verb = if payload.suspended {
        "SUSPEND"
    } else {
        "UNSUSPEND"
    };
    if payload.confirmation != format!("{verb} {}", payload.user_id) {
        return Err(bad_request("typed account confirmation does not match"));
    }
    consume_reauth(state, actor.id, &payload.reauth_token).await?;
    let client = client_metadata_from_headers(headers);
    let changed = repositories::suspend_account(
        &state.pool,
        actor.id,
        payload.user_id,
        payload.suspended,
        reason,
        client.ip_address.as_deref(),
    )
    .await
    .map_err(internal_error)?;
    if !changed {
        return Err(unauthorized("account not found"));
    }
    Ok(AdminMutationResponse { changed })
}

pub(crate) async fn audit(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminAuditResponse, ApiError> {
    authorize_admin(state, headers).await?;
    Ok(AdminAuditResponse {
        entries: repositories::list_audit(&state.pool, 200)
            .await
            .map_err(internal_error)?,
    })
}

pub(crate) async fn effective_bool(
    state: &AppState,
    key: &str,
    default: bool,
) -> Result<bool, ApiError> {
    match repositories::get_runtime_value(&state.pool, key)
        .await
        .map_err(internal_error)?
    {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| internal_error(format!("invalid stored value for {key}"))),
        None => Ok(default),
    }
}

pub(crate) async fn effective_u64(
    state: &AppState,
    key: &str,
    default: u64,
) -> Result<u64, ApiError> {
    match repositories::get_runtime_value(&state.pool, key)
        .await
        .map_err(internal_error)?
    {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| internal_error(format!("invalid stored value for {key}"))),
        None => Ok(default),
    }
}

pub(crate) async fn effective_u64_values(
    state: &AppState,
    defaults: &[(&str, u64)],
) -> Result<HashMap<String, u64>, ApiError> {
    let keys = defaults
        .iter()
        .map(|(key, _)| (*key).to_string())
        .collect::<Vec<_>>();
    let stored = repositories::get_runtime_values(&state.pool, &keys)
        .await
        .map_err(internal_error)?;
    defaults
        .iter()
        .map(|(key, default)| {
            let value = match stored.get(*key) {
                Some(value) => value
                    .as_u64()
                    .ok_or_else(|| internal_error(format!("invalid stored value for {key}")))?,
                None => *default,
            };
            Ok(((*key).to_string(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_setting_validation_is_strict() {
        assert!(validate_setting("registration_enabled", &Value::Bool(false)).is_ok());
        assert!(validate_setting("registration_enabled", &Value::from(1)).is_err());
        assert!(validate_setting("max_blob_bytes", &Value::from(1024 * 1024)).is_ok());
        assert!(validate_setting("max_blob_bytes", &Value::from(1024)).is_err());
        assert!(validate_setting("unknown", &Value::Bool(false)).is_err());
    }

    #[test]
    fn passkey_failure_does_not_expose_internal_details() {
        let error = passkey_registration_failure(Uuid::nil(), anyhow::anyhow!("private detail"));
        assert_eq!(error.0, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            error.1.0.message,
            "passkey registration failed; start a new enrollment attempt"
        );
    }

    #[test]
    fn operator_codes_are_remembered_and_blocked_as_long_as_promised() {
        let totp = TotpConfig::default();
        let accepted_for = (2 * totp.allowed_skew_steps + 1) * totp.step_seconds;
        assert!(USED_CODE_MEMORY.as_secs() > u64::try_from(accepted_for).unwrap());
        let promise = format!("wait {} minutes", CODE_ATTEMPTS_WINDOW.as_secs() / 60);
        assert!(code_blocked().1.0.message.contains(&promise));
    }

    #[test]
    fn passkey_name_validation_counts_characters_and_rejects_controls() {
        assert_eq!(validate_passkey_name("  Bitwarden  ").unwrap(), "Bitwarden");
        assert!(validate_passkey_name("🔑🔑🔑").is_ok());
        assert!(validate_passkey_name("ab").is_err());
        assert!(validate_passkey_name("one\ntwo").is_err());
        assert!(validate_passkey_name(&"a".repeat(65)).is_err());
    }
}
