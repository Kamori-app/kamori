//! Service logic for TOTP enrollment/disable and recovery-code regeneration.

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    features::auth::dto::{
        AccountRecoveryCodesRegenerateRequest, AccountRecoveryCodesRegenerateResponse,
        ReauthAction, TotpDisableRequest, TotpDisableResponse, TotpSetupFinishRequest,
        TotpSetupFinishResponse, TotpSetupStartRequest, TotpSetupStartResponse, TotpStatusResponse,
    },
    features::auth::repositories::{
        clear_totp_for_user, count_unused_recovery_codes, enable_totp_for_user_with_recovery_codes,
        get_user_totp_ciphertext_by_id, regenerate_recovery_codes_for_user,
    },
    features::common::{
        ApiError, authorize_principal, authorize_session, bad_request, internal_error,
        unauthenticated,
    },
    platform::state::AppState,
    platform::{
        secret_box::encrypt_user_totp,
        security::auth::{TotpConfig, verify_totp},
    },
};

const TOTP_SETUP_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Deserialize, Serialize)]
struct TotpSetupState {
    binding: super::super::repositories::AuthenticationBinding,
    manual_entry_key: String,
}

use super::second_factor::{self, CodePlace};
use super::support::{
    build_totp_otpauth_uri, generate_account_recovery_code_batch, generate_totp_manual_entry_key,
    map_totp_setup_error, normalize_totp_manual_entry_key, totp_issuer_from_config,
};

pub(crate) async fn totp_status(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<TotpStatusResponse, ApiError> {
    let user_id = authorize_session(state, headers).await?;
    let enabled = get_user_totp_ciphertext_by_id(&state.pool, user_id)
        .await?
        .is_some();
    let recovery_codes_remaining = count_unused_recovery_codes(&state.pool, user_id).await?;

    Ok(TotpStatusResponse {
        available: state.config.enable_totp,
        enabled,
        recovery_codes_remaining,
    })
}

pub(crate) async fn totp_setup_start(
    state: &AppState,
    headers: &HeaderMap,
    payload: TotpSetupStartRequest,
) -> Result<TotpSetupStartResponse, ApiError> {
    if !state.config.enable_totp {
        return Err(bad_request("totp is disabled"));
    }

    let principal = authorize_principal(state, headers).await?;
    let binding = super::reauth::consume_reauth_token(
        state,
        &payload.reauth_token,
        principal.user_id,
        &principal.username,
        ReauthAction::SecuritySettings,
    )
    .await?;
    let user_id = principal.user_id;
    if get_user_totp_ciphertext_by_id(&state.pool, user_id)
        .await?
        .is_some()
    {
        return Err(bad_request("totp is already enabled"));
    }

    let username = principal.username;
    let manual_entry_key = generate_totp_manual_entry_key();
    let issuer = totp_issuer_from_config(&state.config);
    let otpauth_uri = build_totp_otpauth_uri(&issuer, &username, &manual_entry_key)?;
    let flow_id = Uuid::new_v4();
    state
        .state_store
        .put(
            &totp_setup_key(flow_id),
            &rmp_serde::to_vec_named(&TotpSetupState {
                binding,
                manual_entry_key: manual_entry_key.clone(),
            })
            .map_err(internal_error)?,
            TOTP_SETUP_TTL,
        )
        .await
        .map_err(internal_error)?;

    Ok(TotpSetupStartResponse {
        flow_id,
        manual_entry_key,
        otpauth_uri,
    })
}

pub(crate) async fn totp_setup_finish(
    state: &AppState,
    headers: &HeaderMap,
    payload: TotpSetupFinishRequest,
) -> Result<TotpSetupFinishResponse, ApiError> {
    if !state.config.enable_totp {
        return Err(bad_request("totp is disabled"));
    }

    let principal = authorize_principal(state, headers).await?;
    let user_id = principal.user_id;
    if get_user_totp_ciphertext_by_id(&state.pool, user_id)
        .await?
        .is_some()
    {
        return Err(bad_request("totp is already enabled"));
    }

    let setup = state
        .state_store
        .take(&totp_setup_key(payload.flow_id))
        .await
        .map_err(internal_error)?
        .ok_or_else(|| unauthenticated("totp setup expired or was already used"))?;
    let setup: TotpSetupState = rmp_serde::from_slice(&setup).map_err(internal_error)?;
    if setup.binding.user_id != user_id || setup.binding.session_id != Some(principal.session_id) {
        return Err(unauthenticated("totp setup belongs to another account"));
    }
    let manual_entry_key = normalize_totp_manual_entry_key(&setup.manual_entry_key)?;
    let code = payload.code.trim();
    if code.is_empty() {
        return Err(bad_request("code is required"));
    }

    let verified = verify_totp(
        &manual_entry_key,
        code,
        OffsetDateTime::now_utc(),
        TotpConfig::default(),
    )
    .map_err(map_totp_setup_error)?;
    if !verified {
        return Err(unauthenticated("invalid totp code"));
    }

    let generated_recovery_codes = generate_account_recovery_code_batch();
    let recovery_code_rows = generated_recovery_codes
        .iter()
        .map(|(_display, code_hash)| (Uuid::new_v4(), code_hash.clone()))
        .collect::<Vec<_>>();

    let totp_secret_ciphertext = encrypt_user_totp(
        &state.config.auth_totp_kek,
        &user_id.to_string(),
        &manual_entry_key,
    )
    .map_err(crate::features::common::internal_error)?;
    let mut tx = state.pool.begin().await.map_err(internal_error)?;
    setup.binding.lock(&mut tx).await?;
    let enabled = enable_totp_for_user_with_recovery_codes(
        &mut tx,
        user_id,
        &totp_secret_ciphertext,
        &recovery_code_rows,
    )
    .await?;
    if !enabled {
        return Err(bad_request("totp is already enabled"));
    }

    tx.commit().await.map_err(internal_error)?;
    let recovery_codes = generated_recovery_codes
        .into_iter()
        .map(|(display, _hash)| display)
        .collect();

    Ok(TotpSetupFinishResponse {
        enabled: true,
        recovery_codes,
    })
}

pub(crate) async fn totp_disable(
    state: &AppState,
    headers: &HeaderMap,
    payload: TotpDisableRequest,
) -> Result<TotpDisableResponse, ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let binding = super::reauth::consume_reauth_token(
        state,
        &payload.reauth_token,
        principal.user_id,
        &principal.username,
        ReauthAction::SecuritySettings,
    )
    .await?;
    let user_id = principal.user_id;
    let existing_secret = get_user_totp_ciphertext_by_id(&state.pool, user_id).await?;

    let Some(ciphertext) = existing_secret else {
        return Ok(TotpDisableResponse { enabled: false });
    };
    let code = payload
        .code
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| bad_request("code is required"))?;
    // Not a backup code: only the authenticator turns itself off.
    if !second_factor::is_totp_code(code) {
        return Err(bad_request("invalid totp code format"));
    }
    // The web app sends the code of the reauthentication again, so it may be a used one:
    // the proof of that reauthentication, taken above, works once.
    let (account, place) = ((user_id, binding.generation), CodePlace::OpenSession);
    second_factor::verify_totp_code(state, account, place, &ciphertext, code, false).await?;

    let mut tx = state.pool.begin().await.map_err(internal_error)?;
    binding.lock(&mut tx).await?;
    clear_totp_for_user(&mut tx, user_id).await?;
    tx.commit().await.map_err(internal_error)?;
    Ok(TotpDisableResponse { enabled: false })
}

pub(crate) async fn account_recovery_codes_regenerate(
    state: &AppState,
    headers: &HeaderMap,
    payload: AccountRecoveryCodesRegenerateRequest,
) -> Result<AccountRecoveryCodesRegenerateResponse, ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let binding = super::reauth::consume_reauth_token(
        state,
        &payload.reauth_token,
        principal.user_id,
        &principal.username,
        ReauthAction::SecuritySettings,
    )
    .await?;
    let user_id = principal.user_id;
    let generated_recovery_codes = generate_account_recovery_code_batch();
    let recovery_code_rows = generated_recovery_codes
        .iter()
        .map(|(_display, code_hash)| (Uuid::new_v4(), code_hash.clone()))
        .collect::<Vec<_>>();

    let mut tx = state.pool.begin().await.map_err(internal_error)?;
    binding.lock(&mut tx).await?;
    regenerate_recovery_codes_for_user(&mut tx, user_id, &recovery_code_rows).await?;
    tx.commit().await.map_err(internal_error)?;
    let recovery_codes = generated_recovery_codes
        .into_iter()
        .map(|(display, _hash)| display)
        .collect();

    Ok(AccountRecoveryCodesRegenerateResponse { recovery_codes })
}

fn totp_setup_key(flow_id: Uuid) -> String {
    format!("auth:totp-setup:{flow_id}")
}
