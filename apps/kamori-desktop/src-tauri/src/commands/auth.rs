//! Authentication IPC commands for desktop bridge.
use crate::{
    models::{
        BrowserLoginPollResponse, BrowserLoginStartResponse, LogoutResult,
        OpaqueSigninFinishResponse, OpaqueSigninStartResponse, UiError,
    },
    state::{
        CollectionRecord, DesktopState, PendingBrowserLogin, PendingTotpLogin, SIGN_IN_CANCELLED,
        SignInAttempt, not_signed_in, sign_in_cancelled,
    },
};
use kamori_crypto::{CryptoEngine, EncryptedDeviceBootstrap, account_keys};
use kamori_engine::catalog::{self, CatalogTransport, Provision};
use kamori_engine::{CloudError, LocalBridgeRunner, ReadTiming, read_checked, send_checked};
use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
use rand_core::OsRng;
use std::sync::PoisonError;
use tauri::State;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::bridge::{
    SessionSpaces, begin_session_runner, forget_tokens, retire_bridge, space_records,
};
use super::common::{
    BrowserLoginPollRequest, BrowserLoginStartRequest, DesktopDeviceSecrets, DesktopOpaqueSuite,
    MSGPACK_CONTENT_TYPE, OpaqueSigninFinishRequest, OpaqueSigninStartRequest, SigninTotpRequest,
    cache_error, cache_key, check_cache, clear_refresh_token_secure, clear_session_username_secure,
    decode_msgpack, decode_msgpack_bytes, encode_msgpack, endpoint, load_account_master_key_secure,
    load_dav_credentials, load_device_secrets, load_or_create_dav_credentials,
    load_or_create_device_secrets, load_refresh_credential_secure, load_session_username_secure,
    no_account_master_key, revoke_access_session, revoke_refresh_session, send_sign_in,
    store_account_master_key_secure, store_refresh_credential_secure,
    store_session_username_secure, to_ui_error,
};
use super::session::end_session;
use kamori_engine::RefreshCredentialStore;
use std::collections::BTreeSet;

struct DesktopOpaqueLogin {
    issued: Issued<OpaqueSigninFinishResponse>,
    export_key: Vec<u8>,
}

/// A session the server has issued and this window has not stored. Dropped without
/// [`Self::keep`], it is revoked in the background: a sign-in that is given up leaves no
/// session at the server.
struct IssuedSession {
    http: reqwest::Client,
    base: String,
    refresh_token: Option<Zeroizing<String>>,
    /// Names the session at the server when it has no refresh token.
    access_token: Option<Zeroizing<String>>,
}

impl IssuedSession {
    fn new(
        http: reqwest::Client,
        base: impl Into<String>,
        refresh_token: Option<&str>,
        access_token: Option<&str>,
    ) -> Self {
        let token = |token: Option<&str>| {
            token
                .filter(|token| !token.trim().is_empty())
                .map(|token| Zeroizing::new(token.to_string()))
        };
        Self {
            http,
            base: base.into(),
            refresh_token: token(refresh_token),
            access_token: token(access_token),
        }
    }

    fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref().map(String::as_str)
    }

    /// The session is stored: from here on a sign-out revokes it.
    fn keep(mut self) {
        self.refresh_token = None;
        self.access_token = None;
    }

    /// Revokes the session now, and tells whether the server knew it.
    async fn revoke(mut self) -> Result<bool, UiError> {
        let (refresh_token, access_token) = (self.refresh_token.take(), self.access_token.take());
        revoke_issued(&self.http, &self.base, refresh_token, access_token).await
    }
}

/// Revokes a session by its refresh token, or by its access token when it has none.
async fn revoke_issued(
    http: &reqwest::Client,
    base: &str,
    refresh_token: Option<Zeroizing<String>>,
    access_token: Option<Zeroizing<String>>,
) -> Result<bool, UiError> {
    match (refresh_token, access_token) {
        (Some(token), _) => revoke_refresh_session(http, base, &token).await,
        (None, Some(token)) => revoke_access_session(http, base, &token).await,
        (None, None) => Ok(false),
    }
}

impl Drop for IssuedSession {
    fn drop(&mut self) {
        let (refresh_token, access_token) = (self.refresh_token.take(), self.access_token.take());
        if refresh_token.is_none() && access_token.is_none() {
            return;
        }
        let (http, base) = (self.http.clone(), std::mem::take(&mut self.base));
        let revoke = async move {
            if let Err(error) = revoke_issued(&http, &base, refresh_token, access_token).await {
                warn!(%error, "a session that no sign-in stored could not be revoked");
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn(revoke)),
            Err(_) => drop(tauri::async_runtime::spawn(revoke)),
        }
    }
}

/// An answer that may issue a session.
trait IssuesSession {
    fn issued_refresh_token(&self) -> Option<&str>;
    fn issued_access_token(&self) -> Option<&str>;
}

impl IssuesSession for OpaqueSigninFinishResponse {
    fn issued_refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref()
    }

    fn issued_access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }
}

impl IssuesSession for BrowserLoginPollResponse {
    fn issued_refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref()
    }

    fn issued_access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }
}

/// An answer, and the session it issued.
struct Issued<T> {
    answer: T,
    session: IssuedSession,
}

/// Sends a request that issues a session, and reads its answer, in a task of its own.
/// If `attempt` ends first, this returns at once; the task still waits for the answer or
/// the timeout, and revokes the session in it, which nobody stores any more.
async fn request_session<T>(
    state: &DesktopState,
    attempt: &SignInAttempt,
    base: &str,
    request: reqwest::RequestBuilder,
) -> Result<Issued<T>, UiError>
where
    T: serde::de::DeserializeOwned + IssuesSession + Send + 'static,
{
    let (http, base) = (state.http().clone(), base.to_string());
    let (answered, answer) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let issued = async {
            let answer: T = decode_msgpack(send_sign_in(request).await?).await?;
            let session = IssuedSession::new(
                http,
                base,
                answer.issued_refresh_token(),
                answer.issued_access_token(),
            );
            Ok::<_, UiError>(Issued { answer, session })
        };
        // When nobody waits any more, the session is dropped here, and so revoked. An
        // answer already sent is dropped with the channel, and revoked as well.
        let _ = answered.send(issued.await);
    });
    attempt
        .unless_ended(async {
            answer
                .await
                .map_err(|_| UiError::from("the request for a session ended without an answer"))?
        })
        .await
}

/// The failure of a sign-in after the server issued its session, which is revoked
/// first. The code stays that of the failure.
async fn revoke_incomplete(issued: IssuedSession, error: UiError) -> UiError {
    match issued.revoke().await {
        Ok(_) => error,
        Err(cleanup) => UiError::new(
            error.code,
            format!(
                "{}; the incomplete server session could not be revoked: {}",
                error.message, cleanup.message
            ),
        ),
    }
}

async fn execute_opaque_login_round(
    state: &DesktopState,
    attempt: &SignInAttempt,
    base: &str,
    username: &str,
    password: &str,
    totp_code: Option<String>,
) -> Result<DesktopOpaqueLogin, UiError> {
    let http = state.http();
    let mut rng = OsRng;
    let start = ClientLogin::<DesktopOpaqueSuite>::start(&mut rng, password.as_bytes())
        .map_err(|e| format!("opaque client start failed: {e:?}"))?;

    let signin_start_request = OpaqueSigninStartRequest {
        username: username.to_string(),
        opaque_start_request: start.message.serialize().to_vec(),
    };
    let signin_start_body = encode_msgpack(&signin_start_request)?;
    let signin_start_response: OpaqueSigninStartResponse = attempt
        .unless_ended(async {
            let response = send_sign_in(
                http.post(endpoint(base, "/auth/signin/start"))
                    .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
                    .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                    .body(signin_start_body),
            )
            .await?;
            decode_msgpack(response).await
        })
        .await?;

    let credential_response = CredentialResponse::<DesktopOpaqueSuite>::deserialize(
        &signin_start_response.opaque_server_message,
    )
    .map_err(|e| format!("opaque server response decode failed: {e:?}"))?;

    let finish = start
        .state
        .finish(
            &mut rng,
            password.as_bytes(),
            credential_response,
            ClientLoginFinishParameters::default(),
        )
        .map_err(|e| format!("opaque client finish failed: {e:?}"))?;

    let signin_finish_request = OpaqueSigninFinishRequest {
        username: username.to_string(),
        opaque_flow_id: signin_start_response.opaque_flow_id,
        opaque_finish_request: finish.message.serialize().to_vec(),
        totp_code,
    };
    let signin_finish_body = encode_msgpack(&signin_finish_request)?;
    let issued = request_session(
        state,
        attempt,
        base,
        http.post(endpoint(base, "/auth/signin/finish"))
            .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
            .body(signin_finish_body),
    )
    .await?;

    Ok(DesktopOpaqueLogin {
        issued,
        export_key: finish.export_key.as_slice().to_vec(),
    })
}

async fn execute_totp_continuation(
    state: &DesktopState,
    attempt: &SignInAttempt,
    base: &str,
    continuation_token: String,
    totp_code: String,
) -> Result<Issued<OpaqueSigninFinishResponse>, UiError> {
    let body = encode_msgpack(&SigninTotpRequest {
        continuation_token,
        totp_code,
    })?;
    request_session(
        state,
        attempt,
        base,
        state
            .http()
            .post(endpoint(base, "/auth/signin/totp"))
            .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
            .body(body),
    )
    .await
}

/// Failures carry `CloudError` in the chain on both paths, so callers can tell a
/// refusal of the server from a temporary failure.
///
/// Without a runner the read keeps the runner's rules all the same (`read_checked` of
/// the core): Kamori's `server_busy` is waited out, and the body gets the server's own
/// deadline, as `timing` counts it.
async fn authenticated_get_msgpack<T: serde::de::DeserializeOwned>(
    runner: Option<&LocalBridgeRunner>,
    http: &reqwest::Client,
    timing: &ReadTiming,
    base: &str,
    access_token: &str,
    path: &str,
) -> anyhow::Result<T> {
    if let Some(runner) = runner {
        return decode_msgpack_bytes(&runner.cloud_get_msgpack(path).await?).map_err(not_an_answer);
    }
    let read = || {
        http.get(endpoint(base, path))
            .bearer_auth(access_token)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
    };
    decode_msgpack_bytes(&read_checked(read, timing).await?).map_err(not_an_answer)
}

/// What the answer of the server could not be read as, for the callers that tell a
/// refusal from a temporary failure by the `CloudError` in the chain.
fn not_an_answer(error: UiError) -> anyhow::Error {
    anyhow::Error::from(CloudError::Unavailable).context(error.message)
}

async fn authenticated_post_msgpack(
    runner: Option<&LocalBridgeRunner>,
    http: &reqwest::Client,
    base: &str,
    access_token: &str,
    path: &str,
    body: Vec<u8>,
) -> anyhow::Result<()> {
    if let Some(runner) = runner {
        runner.cloud_post_msgpack(path, body).await?;
        return Ok(());
    }
    send_checked(
        http.post(endpoint(base, path))
            .bearer_auth(access_token)
            .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
            .body(body),
    )
    .await?;
    Ok(())
}

/// The desktop's way to the server for the space catalog: through the session's runner
/// when it has one, else with `access_token` over `http`. Its failures are the ones
/// [`authenticated_get_msgpack`] and [`authenticated_post_msgpack`] give.
struct DesktopCatalogTransport<'a> {
    runner: Option<&'a LocalBridgeRunner>,
    http: &'a reqwest::Client,
    base: &'a str,
    access_token: &'a str,
}

impl CatalogTransport for DesktopCatalogTransport<'_> {
    async fn get<T: serde::de::DeserializeOwned + Send>(
        &mut self,
        path: &str,
    ) -> anyhow::Result<T> {
        authenticated_get_msgpack(
            self.runner,
            self.http,
            &ReadTiming::REAL,
            self.base,
            self.access_token,
            path,
        )
        .await
    }

    /// The desktop does not read the answer of a `POST`.
    async fn post<R: serde::de::DeserializeOwned + Send>(
        &mut self,
        path: &str,
        body: Vec<u8>,
    ) -> anyhow::Result<()> {
        authenticated_post_msgpack(
            self.runner,
            self.http,
            self.base,
            self.access_token,
            path,
            body,
        )
        .await
    }
}

/// Registers a device that signs in with `enrollment_token`, and updates the spaces.
/// Returns the ids of every space the server listed, with or without a usable key.
///
/// Without `enrollment_token` the device has an identity already and none is created.
async fn provision_session(
    state: &DesktopState,
    base: &str,
    username: &str,
    access_token: &str,
    enrollment_token: Option<&str>,
    master_key: &[u8; 32],
    runner: Option<&LocalBridgeRunner>,
) -> Result<BTreeSet<Uuid>, UiError> {
    store_account_master_key_secure(base, username, master_key)?;
    let secrets = match enrollment_token {
        Some(_) => load_or_create_device_secrets(base, username)?,
        None => load_device_secrets(base, username)?.ok_or_else(no_device_identity)?,
    };
    let previous = state.collections.read().await.clone();
    let (records, listed) = reconcile_space_records(
        state.http(),
        base,
        access_token,
        master_key,
        &secrets,
        enrollment_token,
        runner,
        &previous,
    )
    .await?;
    #[cfg(test)]
    state.pause_before_space_commit().await;
    // Keychain steps that can fail come first, so a failure leaves the old state whole.
    let dav_credentials = match enrollment_token {
        Some(_) => load_or_create_dav_credentials(base, username)?,
        None => load_dav_credentials(base, username)?.ok_or_else(no_device_identity)?,
    };
    // An update of a session that has its runner is stored only while that runner is
    // still the live one: a sign-out meanwhile has erased the session, and nothing of it
    // may come back. Held to the end, so the sign-out waits for what is stored here.
    let live = match runner {
        Some(runner) => {
            let bridge = state.bridge.lock().await;
            if !bridge
                .as_ref()
                .is_some_and(|live| live.same_instance(runner))
            {
                return Err(not_signed_in());
            }
            Some(bridge)
        }
        // A sign-in: the turn keeps every sign-out away until it is stored.
        None => None,
    };
    store_session_username_secure(base, username)?;
    *state.collections.write().await = records;
    *state.device_identity.write().await = Some(secrets.bridge_identity());
    *state.dav_credentials.write().await = Some(dav_credentials);
    state.set_username(Some(username.to_string())).await;
    drop(live);
    Ok(listed)
}

/// The keychain has lost what this device needs for the account, while it is signed in.
/// Nothing is made anew without a sign-in.
pub(super) fn no_device_identity() -> UiError {
    UiError::new(
        "keychain_unavailable",
        "the keychain has no device identity or DAV credentials of this account",
    )
}

/// Runs the engine's space catalog (`kamori_engine::catalog`), registering the device
/// first with `enrollment_token`, and makes the space records of its answer. A space
/// whose key no package here opens keeps its record of `previous`, with the role the
/// server lists now, or is left out.
// Platform credential access stays in provisioning; this is also used by the
// restart/reconciliation regressions with synthetic authorized identities.
#[allow(clippy::too_many_arguments)]
async fn reconcile_space_records(
    http: &reqwest::Client,
    base: &str,
    access_token: &str,
    master_key: &[u8; 32],
    secrets: &DesktopDeviceSecrets,
    enrollment_token: Option<&str>,
    runner: Option<&LocalBridgeRunner>,
    previous: &std::collections::HashMap<String, CollectionRecord>,
) -> Result<
    (
        std::collections::HashMap<String, CollectionRecord>,
        BTreeSet<Uuid>,
    ),
    UiError,
> {
    let mut transport = DesktopCatalogTransport {
        runner,
        http,
        base,
        access_token,
    };
    let catalog = catalog::provision_device_and_spaces(
        &mut transport,
        Provision {
            master_key,
            device_id: secrets.device_id,
            hpke_public_key: &secrets.hpke_public_key,
            hpke_private_key: &secrets.hpke_private_key,
            signing_public_key: secrets.signing_public_key(),
            enrollment_token: enrollment_token.map(str::to_string),
            platform: "desktop",
            device_name: b"Desktop",
        },
    )
    .await?;
    let mut records = std::collections::HashMap::new();
    for space in catalog.spaces {
        let id = space.summary.space_id.to_string();
        let read_only = catalog::reads_only(&space.summary.role);
        let Some((key, _)) = space.key else {
            // One space without a readable package must not end the update of the others.
            if let Some(record) = previous.get(&id) {
                warn!(space_id = %id, key_epoch = space.summary.key_epoch, "kept the previous key of a space without a usable key package");
                records.insert(
                    id,
                    CollectionRecord {
                        read_only,
                        ..record.clone()
                    },
                );
            } else {
                warn!(space_id = %id, key_epoch = space.summary.key_epoch, "skipped a space without a usable key package");
            }
            continue;
        };
        let marker = space.unsnapshotted.as_ref();
        let unsnapshotted = marker.is_some();
        let unsnapshotted_too_large = marker.is_some_and(|marker| {
            marker.reason == kamori_crypto::space_metadata::UnsnapshottedReason::TooLarge
        });
        let summary = space.summary;
        records.insert(
            id.clone(),
            CollectionRecord {
                name: space
                    .name
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| format!("Space {}", &id[..8])),
                id,
                cmk: key,
                key_epoch: summary.key_epoch,
                sync_start_seq: summary
                    .history_start_seq
                    .max(summary.current_state_start_seq),
                synced_items: 0,
                read_only,
                unsnapshotted,
                unsnapshotted_too_large,
            },
        );
    }
    Ok((records, catalog.listed))
}

pub(super) async fn reconcile_device_and_spaces(
    state: &DesktopState,
    runner: &LocalBridgeRunner,
) -> Result<(), UiError> {
    let base = state.cloud_base_url().await;
    let username = state
        .username()
        .await
        .ok_or_else(|| "sign in again to refresh security-space keys".to_string())?;
    let master_key =
        load_account_master_key_secure(&base, &username)?.ok_or_else(no_account_master_key)?;
    // Held to the end, from before the spaces are asked for.
    let _update = state.space_updates.lock().await;
    let previous_ids = state
        .collections
        .read()
        .await
        .keys()
        .cloned()
        .collect::<std::collections::HashSet<_>>();
    let access_token = runner.current_access_token().await;
    let listed = provision_session(
        state,
        &base,
        &username,
        &access_token,
        None,
        &master_key,
        Some(runner),
    )
    .await?;
    let current = state.collections.read().await.clone();
    let current_ids = current
        .keys()
        .cloned()
        .collect::<std::collections::HashSet<_>>();
    for removed in previous_ids.difference(&current_ids) {
        let _ = runner.unregister_collection_key(removed).await;
    }
    // The server's list with the current roles; it registers the keys as well.
    runner
        .remember_spaces(space_records(&current))
        .await
        .map_err(cache_error)?;
    // Edits of a space the server no longer lists wait where the user sees them. A
    // listed space whose key is missing here still exists, and its edits stay queued.
    runner
        .hold_edits_of_missing_spaces(&listed)
        .await
        .map_err(cache_error)?;
    Ok(())
}

/// The refresh token a restored session continues with: the newest one the cache knows
/// for the token of the keychain. Before the runner sends anything, the cache holds the
/// attempt it rotates that token with, and the keychain holds the token with that
/// attempt. A refresh whose answer was lost is then repeated exactly, and the keychain is
/// never more than one rotation behind the cache.
fn anchor_startup_credential(
    store: &RefreshCredentialStore,
    keychain: (String, Uuid),
    persist: impl FnOnce(&str, Uuid) -> Result<(), UiError>,
) -> Result<String, UiError> {
    let token = store
        .recover(&keychain.0)
        .map_err(cache_error)?
        .map(|(_, refresh)| refresh)
        .unwrap_or_else(|| keychain.0.clone());
    let fallback = if token == keychain.0 {
        keychain.1
    } else {
        Uuid::new_v4()
    };
    let rotation_request_id = store
        .begin_with_fallback(&token, fallback)
        .map_err(cache_error)?;
    persist(&token, rotation_request_id)?;
    Ok(token)
}

/// Restores a keychain-backed desktop session after process restart.
#[tauri::command]
pub async fn restore_session(state: State<'_, DesktopState>) -> Result<bool, UiError> {
    restore(state.inner()).await
}

async fn restore(state: &DesktopState) -> Result<bool, UiError> {
    let changes = &state.session_changes;
    changes.restore(continue_session(state)).await
}

/// The caller has the turn in `state.session_changes`. Nothing is sent from here: the
/// session is restored from the keychain and the cache, the spaces as the cache remembers
/// them. The first sync cycle then refreshes the token and the spaces, and a network that
/// is not there leaves the session as it is.
async fn continue_session(state: &DesktopState) -> Result<bool, UiError> {
    // Another window of Kamori has the session and the cache.
    state.require_single_instance()?;
    // A reloaded window asks again. A running bridge has the session already, and both
    // would rotate one token.
    if state.bridge.lock().await.is_some() {
        return Ok(true);
    }
    let base = state.cloud_base_url().await;
    // With or without a session: the window explains a cache that cannot be opened at
    // start, not at the next sign-in.
    check_cache(state, &base, false)?;
    let refresh_credential = load_refresh_credential_secure(&base)?;
    let stored_username = load_session_username_secure(&base)?;
    let (Some(keychain), Some(username)) = (refresh_credential, stored_username) else {
        // Remove an orphan half-session so later launches are deterministic.
        clear_refresh_token_secure(&base)?;
        clear_session_username_secure(&base)?;
        return Ok(false);
    };
    // The account key updates the spaces later; the keychain must have it now.
    let has_account_key = load_account_master_key_secure(&base, &username)?.is_some();
    // Read, never created: an identity made here could not be approved, and the edits
    // the old one signed would be left behind.
    let identity = load_device_secrets(&base, &username)?;
    let dav_credentials = load_dav_credentials(&base, &username)?;
    let (true, Some(secrets), Some(dav_credentials)) = (has_account_key, identity, dav_credentials)
    else {
        // Only a new sign-in brings them back; the session of the keychain is useless.
        if let Ok(LogoutResult {
            warning: Some(warning),
            ..
        }) = end_session(state).await
        {
            warn!(%warning, "the session without a device identity or account key was signed out");
        }
        return Err(UiError::new(
            "session_ended",
            "this computer has no device identity or account key of the account: sign in again",
        ));
    };
    let sqlite_key = cache_key(state, true)?.ok_or_else(no_key)?;
    // Checks that the cache belongs to this account and keychain session.
    let credentials = RefreshCredentialStore::open(
        state.cache_path(),
        sqlite_key,
        &base,
        &keychain.0,
        &username,
    )
    .map_err(cache_error)?;
    let refresh_token = anchor_startup_credential(&credentials, keychain, |token, attempt| {
        store_refresh_credential_secure(&base, token, attempt)
    })?;
    drop(credentials);
    *state.device_identity.write().await = Some(secrets.bridge_identity());
    *state.dav_credentials.write().await = Some(dav_credentials);
    state.set_username(Some(username)).await;
    // No access token: the first request refreshes the token first.
    let spaces = SessionSpaces::Remembered;
    if let Err(error) = begin_session_runner(state, "", &refresh_token, spaces).await {
        // The session stays in the keychain for the next start; this window has none.
        forget_session_of_window(state).await;
        return Err(error);
    }
    Ok(true)
}

/// Forgets what this window keeps of a session that it could not begin: its tokens and
/// everything else in memory. A reset of the cache is then not refused as for a window
/// that is signed in.
async fn forget_session_of_window(state: &DesktopState) {
    let bridge = state.bridge.lock().await;
    forget_tokens(state).await;
    drop(bridge);
    state.forget_session_in_memory().await;
}

fn no_key() -> UiError {
    UiError::new("keychain_unavailable", "the cache key was not created")
}

async fn persist_fresh_session(
    state: &DesktopState,
    base: &str,
    username: &str,
    access: &str,
    refresh: &str,
) -> Result<(), UiError> {
    // The bridge of the session before must not store its token over the new one.
    let retired = {
        let mut bridge = state.bridge.lock().await;
        let retired = retire_bridge(state, &mut bridge).await;
        forget_tokens(state).await;
        retired
    };
    if let Some(runner) = retired {
        runner.stop().await?;
    }
    let key = cache_key(state, true)?.ok_or_else(no_key)?;
    let credentials = kamori_engine::RefreshCredentialStore::start_session(
        state.cache_path(),
        key,
        base,
        username,
        access,
        refresh,
    )
    .map_err(cache_error)?;
    store_refresh_credential_secure(
        base,
        refresh,
        credentials.begin(refresh).map_err(cache_error)?,
    )
}

/// What the server has issued to a user who just signed in.
struct NewSession<'a> {
    base: &'a str,
    username: &'a str,
    access_token: &'a str,
    refresh_token: &'a str,
    enrollment_token: &'a str,
    master_key: &'a [u8; 32],
}

/// Continues with a new session, `issued`. If that fails, the server forgets it again.
async fn sign_in(
    state: &DesktopState,
    attempt: &mut SignInAttempt,
    session: NewSession<'_>,
    issued: IssuedSession,
) -> Result<(), UiError> {
    // The ids of the spaces the server listed, from `provision` to `adopt`.
    let listed = std::sync::Mutex::new(BTreeSet::new());
    let provision = async {
        let ids = provision_session(
            state,
            session.base,
            session.username,
            session.access_token,
            Some(session.enrollment_token),
            session.master_key,
            None,
        )
        .await?;
        *listed.lock().unwrap_or_else(PoisonError::into_inner) = ids;
        Ok(())
    };
    let changes = &state.session_changes;
    match changes
        .sign_in(attempt, provision, adopt(state, &session, &listed))
        .await
    {
        Ok(()) => {
            issued.keep();
            Ok(())
        }
        // At once: dropped, the session is revoked in the background.
        Err(error) if error.code == SIGN_IN_CANCELLED => Err(error),
        // Without the turn: the next sign-in does not wait for this request.
        Err(error) => Err(revoke_incomplete(issued, error).await),
    }
}

async fn adopt(
    state: &DesktopState,
    session: &NewSession<'_>,
    listed: &std::sync::Mutex<BTreeSet<Uuid>>,
) -> Result<(), UiError> {
    let listed = listed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let (access, refresh) = (session.access_token, session.refresh_token);
    persist_fresh_session(state, session.base, session.username, access, refresh).await?;
    let spaces = SessionSpaces::Listed(&listed);
    if let Err(error) = begin_session_runner(state, access, refresh, spaces).await {
        // The caller revokes the session at the server, so nothing of it stays here.
        let _ = clear_refresh_token_secure(session.base);
        let _ = clear_session_username_secure(session.base);
        forget_session_of_window(state).await;
        return Err(error);
    }
    Ok(())
}

/// Executes password login with OPAQUE under the hood.
///
/// UI only provides `username`, `password`, and optional `totp_code`.
#[tauri::command]
pub async fn password_login(
    state: State<'_, DesktopState>,
    username: String,
    password: String,
    totp_code: Option<String>,
) -> Result<OpaqueSigninFinishResponse, UiError> {
    password_sign_in(state.inner(), username, password, totp_code).await
}

async fn password_sign_in(
    state: &DesktopState,
    username: String,
    password: String,
    totp_code: Option<String>,
) -> Result<OpaqueSigninFinishResponse, UiError> {
    let username = username.trim().to_string();
    if username.is_empty() {
        return Err("username is required".to_string().into());
    }
    if password.is_empty() {
        return Err("password is required".to_string().into());
    }

    // A sign-out from here on ends this sign-in.
    let mut attempt = state.session_changes.begin_sign_in();
    let base = state.cloud_base_url().await;
    // Before the first request: a cache that cannot be used must not cost a session.
    check_cache(state, &base, true)?;
    let continued =
        continue_with_totp(state, &attempt, &base, &username, totp_code.as_deref()).await?;
    let login = match continued {
        Some(login) => login,
        None => {
            execute_opaque_login_round(state, &attempt, &base, &username, &password, totp_code)
                .await?
        }
    };
    finish_password_login(state, &mut attempt, username, &base, login).await
}

/// Sends the code to the password step that waits for it. `None` when no step waits, or
/// the server has ended it, after five minutes or five codes: it did not look at the
/// code then, so the code can go with the password again.
async fn continue_with_totp(
    state: &DesktopState,
    attempt: &SignInAttempt,
    base: &str,
    username: &str,
    totp_code: Option<&str>,
) -> Result<Option<DesktopOpaqueLogin>, UiError> {
    let pending = state.pending_totp_login.lock().await.clone();
    let (Some(pending), Some(code)) = (pending, totp_code) else {
        return Ok(None);
    };
    if pending.username != username {
        return Err("The pending TOTP continuation belongs to another account."
            .to_string()
            .into());
    }
    let continuation = pending.continuation_token;
    match execute_totp_continuation(state, attempt, base, continuation, code.to_string()).await {
        Ok(issued) => Ok(Some(DesktopOpaqueLogin {
            issued,
            export_key: pending.export_key,
        })),
        Err(error) if error.code == "unauthenticated" => {
            *state.pending_totp_login.lock().await = None;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// What a password sign-in needs of an answer that issued a session: its refresh token,
/// the master key and the enrollment token.
fn password_session<'a>(
    response: &'a OpaqueSigninFinishResponse,
    export_key: &[u8],
    issued: &IssuedSession,
) -> Result<(Zeroizing<String>, [u8; 32], &'a str), UiError> {
    let refresh_token = issued
        .refresh_token()
        .map(|token| Zeroizing::new(token.to_string()))
        .ok_or_else(|| "missing refresh token in signin response".to_string())?;
    let master_key =
        account_keys::unwrap(export_key, &response.encrypted_master_key).map_err(to_ui_error)?;
    let enrollment_token = response
        .device_enrollment_token
        .as_deref()
        .ok_or_else(|| "missing device enrollment capability".to_string())?;
    Ok((refresh_token, master_key, enrollment_token))
}

async fn finish_password_login(
    state: &DesktopState,
    attempt: &mut SignInAttempt,
    username: String,
    base: &str,
    login: DesktopOpaqueLogin,
) -> Result<OpaqueSigninFinishResponse, UiError> {
    let Issued {
        answer: response,
        session: issued,
    } = login.issued;

    if let Some(access_token) = response.access_token.as_deref() {
        let (refresh_token, master_key, enrollment_token) =
            match password_session(&response, &login.export_key, &issued) {
                Ok(checked) => checked,
                Err(error) => return Err(revoke_incomplete(issued, error).await),
            };
        let session = NewSession {
            base,
            username: &username,
            access_token,
            refresh_token: &refresh_token,
            enrollment_token,
            master_key: &master_key,
        };
        sign_in(state, attempt, session, issued).await?;
        *state.pending_totp_login.lock().await = None;
        return Ok(response);
    }
    if let Some(continuation_token) = response.totp_continuation_token.clone() {
        // An answer that asks for the code issues no session: one it carries anyway is
        // revoked as `issued` is dropped.
        drop(issued);
        let mut pending = state.pending_totp_login.lock().await;
        // A sign-out has erased what this sign-in kept; nothing of it comes back.
        if !attempt.is_current() {
            return Err(sign_in_cancelled());
        }
        *pending = Some(PendingTotpLogin {
            username,
            continuation_token,
            export_key: login.export_key,
        });
        return Err(UiError::new(
            "totp_required",
            "TOTP is required. Enter TOTP code and press Login again.",
        ));
    }

    let error = "Password login failed.".to_string().into();
    Err(revoke_incomplete(issued, error).await)
}

/// Starts device authorization and opens the trusted web origin in the system browser.
#[tauri::command]
pub async fn browser_login_start(
    state: State<'_, DesktopState>,
) -> Result<BrowserLoginStartResponse, UiError> {
    start_browser_login(state.inner(), |url| open::that_detached(url)).await
}

async fn start_browser_login(
    state: &DesktopState,
    launch: impl FnOnce(&str) -> std::io::Result<()>,
) -> Result<BrowserLoginStartResponse, UiError> {
    // A sign-out from here on ends this sign-in: no flow of it is kept or opened.
    let attempt = state.session_changes.begin_sign_in();
    let base = state.cloud_base_url().await;
    check_cache(state, &base, true)?;
    let url = endpoint(&base, "/auth/device-authorization/start");

    let bootstrap_identity = CryptoEngine::generate_x25519_keypair();
    let request = BrowserLoginStartRequest {
        hpke_public_key: bootstrap_identity.public_key.to_vec(),
    };
    let body = encode_msgpack(&request)?;
    let response: BrowserLoginStartResponse = attempt
        .unless_ended(async {
            let response = send_sign_in(
                state
                    .http()
                    .post(url)
                    .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
                    .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                    .body(body),
            )
            .await?;
            decode_msgpack(response).await
        })
        .await?;
    // Nothing of the answer is opened or shown before it is checked.
    let response = checked_browser_start(response)?;
    {
        let mut pending = state.pending_browser_login.lock().await;
        // A sign-out has erased the flows of this window; nothing of it comes back.
        if !attempt.is_current() {
            return Err(sign_in_cancelled());
        }
        *pending = Some(PendingBrowserLogin {
            flow_id: response.flow_id,
            hpke_private_key: Zeroizing::new(bootstrap_identity.private_key),
        });
    }
    launch_browser_login(state, &response.verification_uri, launch).await?;
    Ok(response)
}

/// The longest a browser sign-in waits for the approval: the server's flow lasts 600 s.
const BROWSER_LOGIN_MAX_SECONDS: u64 = 15 * 60;
/// The pace of the polls: the server asks for 2 s.
const BROWSER_POLL_MIN_SECONDS: u64 = 2;
const BROWSER_POLL_MAX_SECONDS: u64 = 30;
/// The server's codes: ten upper-case letters and digits (ten hex digits as it makes them).
const USER_CODE_LEN: usize = 10;

/// The server's answer to the start of a browser sign-in, as far as it is opened and
/// shown: a code of its form, the web app's page of this sign-in (`/app` with the code,
/// over `https`, or `http` on this computer), re-serialised, and a time and a pace
/// within bounds. Anything else is `browser_login_unreadable`: the system's opener
/// takes local programs, shares and any registered scheme, and the window shows the
/// code.
fn checked_browser_start(
    mut response: BrowserLoginStartResponse,
) -> Result<BrowserLoginStartResponse, UiError> {
    let unreadable = || {
        UiError::new(
            "browser_login_unreadable",
            "the server's answer to the browser sign-in cannot be read",
        )
    };
    let code = &response.user_code;
    if code.len() != USER_CODE_LEN
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return Err(unreadable());
    }
    let page = url::Url::parse(&response.verification_uri).map_err(|_| unreadable())?;
    let loopback = matches!(
        page.host(),
        Some(url::Host::Domain("localhost"))
            | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    let scheme_ok = page.scheme() == "https" || (page.scheme() == "http" && loopback);
    let query: Vec<_> = page.query_pairs().collect();
    if !scheme_ok
        || page.host().is_none()
        || !page.username().is_empty()
        || page.password().is_some()
        || page.fragment().is_some()
        || page.path() != "/app"
        || query.len() != 1
        || query[0].0 != "device_code"
        || query[0].1 != code.as_str()
    {
        return Err(unreadable());
    }
    response.verification_uri = page.as_str().to_string();
    response.expires_in_seconds = response.expires_in_seconds.min(BROWSER_LOGIN_MAX_SECONDS);
    response.poll_interval_seconds = response
        .poll_interval_seconds
        .clamp(BROWSER_POLL_MIN_SECONDS, BROWSER_POLL_MAX_SECONDS);
    Ok(response)
}

async fn launch_browser_login(
    state: &DesktopState,
    verification_uri: &str,
    launch: impl FnOnce(&str) -> std::io::Result<()>,
) -> Result<(), UiError> {
    if let Err(error) = launch(verification_uri) {
        state.pending_browser_login.lock().await.take();
        return Err(to_ui_error(error).into());
    }
    Ok(())
}

/// Polls one external-browser authorization without exposing tokens to the browser URL.
#[tauri::command]
pub async fn browser_login_poll(
    state: State<'_, DesktopState>,
    flow_id: String,
    device_secret: String,
) -> Result<BrowserLoginPollResponse, UiError> {
    poll_browser_login(state.inner(), flow_id, device_secret).await
}

async fn poll_browser_login(
    state: &DesktopState,
    flow_id: String,
    device_secret: String,
) -> Result<BrowserLoginPollResponse, UiError> {
    // A sign-out from here on ends this sign-in.
    let mut attempt = state.session_changes.begin_sign_in();
    let base = state.cloud_base_url().await;
    check_cache(state, &base, true)?;
    let url = endpoint(&base, "/auth/device-authorization/token");

    let flow_id =
        Uuid::parse_str(flow_id.trim()).map_err(|error| format!("invalid flow_id: {error}"))?;
    {
        let pending = state.pending_browser_login.lock().await;
        if pending.as_ref().map(|value| value.flow_id) != Some(flow_id) {
            return Err("browser authorization does not belong to this app session"
                .to_string()
                .into());
        }
    }

    let request = BrowserLoginPollRequest {
        flow_id,
        device_secret,
    };
    let body = encode_msgpack(&request)?;
    let request = state
        .http()
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
        .body(body);
    let polled = request_session::<BrowserLoginPollResponse>(state, &attempt, &base, request).await;
    let Issued {
        answer: response,
        session: issued,
    } = match polled {
        Ok(issued) => issued,
        // No answer of the server is no answer about the attempt: it stays, and the
        // window asks again. A refusal (unknown or expired) ends it, as before.
        Err(error) if no_answer(&error) => {
            return Ok(BrowserLoginPollResponse::retry(error.retry_after_seconds));
        }
        Err(error) => return Err(error),
    };
    // A waiting answer issues no session: one it carries anyway is revoked as `issued`
    // is dropped.
    if response.status == "pending" {
        return Ok(response);
    }
    let pending = state.pending_browser_login.lock().await.take();
    let checked = browser_session(&response, pending.as_ref(), flow_id, &issued);
    let checked = match checked {
        Ok(checked) => checked,
        Err(error) => return Err(revoke_incomplete(issued, error).await),
    };
    let session = NewSession {
        base: &base,
        username: checked.username,
        access_token: checked.access_token,
        refresh_token: &checked.refresh_token,
        enrollment_token: checked.enrollment_token,
        master_key: &checked.master_key,
    };
    sign_in(state, &mut attempt, session, issued).await?;
    Ok(response)
}

/// The request got no answer of the server about the attempt: no connection, a
/// timeout, a 5xx, an answer that is not Kamori's, or the rate limiter.
fn no_answer(error: &UiError) -> bool {
    matches!(
        error.code.as_str(),
        "offline" | "unavailable" | "rate_limited"
    )
}

/// What a browser sign-in needs of an answer that issued a session.
struct BrowserSession<'a> {
    username: &'a str,
    access_token: &'a str,
    refresh_token: Zeroizing<String>,
    enrollment_token: &'a str,
    master_key: [u8; 32],
}

fn browser_session<'a>(
    response: &'a BrowserLoginPollResponse,
    pending: Option<&PendingBrowserLogin>,
    flow_id: Uuid,
    issued: &IssuedSession,
) -> Result<BrowserSession<'a>, UiError> {
    let pending =
        pending.ok_or_else(|| "browser authorization key is no longer available".to_string())?;
    let username = response
        .username
        .as_deref()
        .ok_or_else(|| "browser authorization returned no username".to_string())?;
    let access_token = response
        .access_token
        .as_deref()
        .ok_or_else(|| "browser authorization returned no access token".to_string())?;
    let refresh_token = issued
        .refresh_token()
        .map(|token| Zeroizing::new(token.to_string()))
        .ok_or_else(|| "browser authorization returned no refresh token".to_string())?;
    let enrollment_token = response.device_enrollment_token.as_deref().ok_or_else(|| {
        "browser authorization returned no device enrollment capability".to_string()
    })?;
    let encrypted_master_key: EncryptedDeviceBootstrap =
        rmp_serde::from_slice(&response.encrypted_master_key_package)
            .map_err(|_| "browser authorization returned an invalid encrypted key".to_string())?;
    let master_key = CryptoEngine::decrypt_device_bootstrap(
        &encrypted_master_key,
        &pending.hpke_private_key,
        flow_id,
    )
    .map_err(|error| format!("browser authorization key could not be decrypted: {error}"))?;
    Ok(BrowserSession {
        username,
        access_token,
        refresh_token,
        enrollment_token,
        master_key,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{bridge::start_sync_task, session::sign_out};
    use super::*;
    use kamori_crypto::{EncryptedGroupKey, secret_vault};
    use kamori_engine::catalog::{
        DeviceKeyPackage, ListRecoveryKeyPackagesResponse, ListSpacesResponse,
        RecoverySpaceKeyPackage, SpaceSummary, wrap_recovery_space_key,
    };
    use kamori_engine::{LocalBridgeConfig, cloud_http_client};
    use std::io::{Read, Write};

    #[tokio::test]
    async fn failed_browser_launch_propagates_error_and_drops_pending_private_key() {
        let state = DesktopState::for_tests("https://api.kamori.oddbench.org");
        *state.pending_browser_login.lock().await = Some(PendingBrowserLogin {
            flow_id: Uuid::new_v4(),
            hpke_private_key: Zeroizing::new([42; 32]),
        });
        let error = launch_browser_login(
            &state,
            "https://portal.kamori.oddbench.org/device?code=synthetic",
            |url| {
                assert_eq!(
                    url,
                    "https://portal.kamori.oddbench.org/device?code=synthetic"
                );
                Err(std::io::Error::other("synthetic launch denied"))
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.message, "synthetic launch denied");
        assert!(state.pending_browser_login.lock().await.is_none());
    }

    #[tokio::test]
    async fn successful_browser_launch_keeps_pending_flow_for_polling() {
        let state = DesktopState::for_tests("https://api.kamori.oddbench.org");
        let flow_id = Uuid::new_v4();
        *state.pending_browser_login.lock().await = Some(PendingBrowserLogin {
            flow_id,
            hpke_private_key: Zeroizing::new([42; 32]),
        });
        launch_browser_login(
            &state,
            "https://portal.kamori.oddbench.org/device?code=synthetic",
            |url| {
                assert_eq!(
                    url,
                    "https://portal.kamori.oddbench.org/device?code=synthetic"
                );
                Ok(())
            },
        )
        .await
        .unwrap();
        let pending = state.pending_browser_login.lock().await;
        assert_eq!(pending.as_ref().unwrap().flow_id, flow_id);
        assert_eq!(
            pending.as_ref().unwrap().hpke_private_key.as_ref(),
            &[42; 32]
        );
    }

    #[tokio::test]
    async fn nonempty_cloud_spaces_decode_in_direct_and_runner_paths() {
        let space_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let bytes = encode_msgpack(&ListSpacesResponse {
            spaces: vec![SpaceSummary {
                space_id,
                role: "owner".into(),
                key_epoch: 3,
                history_start_seq: 11,
                current_state_start_seq: 12,
                encrypted_metadata: vec![0, 128, 255],
                device_key_packages: vec![DeviceKeyPackage {
                    device_id,
                    key_epoch: 3,
                    encrypted_key_package: vec![255, 0, 129],
                }],
            }],
        })
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0; 4096];
                let count = stream.read(&mut buffer).unwrap();
                assert!(String::from_utf8_lossy(&buffer[..count]).contains("/spaces"));
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/msgpack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
                stream.write_all(&bytes).unwrap();
            }
        });
        let path =
            std::env::temp_dir().join(format!("kamori-desktop-decode-{}.sqlite3", Uuid::new_v4()));
        let runner =
            LocalBridgeRunner::new(LocalBridgeConfig::new(&path, &base, "access")).unwrap();
        let http = cloud_http_client().unwrap();
        for transport in [None, Some(&runner)] {
            let response: ListSpacesResponse = authenticated_get_msgpack(
                transport,
                &http,
                &ReadTiming::REAL,
                &base,
                "access",
                "/spaces",
            )
            .await
            .expect("cloud UUID strings and MessagePack binary fields");
            assert_eq!(response.spaces[0].space_id, space_id);
            assert_eq!(
                response.spaces[0].device_key_packages[0].device_id,
                device_id
            );
            assert_eq!(
                response.spaces[0].device_key_packages[0].encrypted_key_package,
                [255, 0, 129]
            );
            assert_eq!(response.spaces[0].encrypted_metadata, [0, 128, 255]);
        }
        server.join().unwrap();
        drop(runner);
        let _ = std::fs::remove_file(path);
    }
    fn credential_store(
        path: &std::path::Path,
        token: &str,
    ) -> kamori_engine::RefreshCredentialStore {
        kamori_engine::RefreshCredentialStore::open(
            path,
            [9; 32],
            "http://127.0.0.1:9",
            token,
            "alice",
        )
        .unwrap()
    }

    /// What the runner of a restore sends first, once the restore has anchored the
    /// session of `keychain`: the refresh token and the attempt id of its rotation. As
    /// in the restore, nothing is built when `persist` fails.
    async fn first_refresh_of_restore(
        path: &std::path::Path,
        (base, key): (&str, [u8; 32]),
        keychain: (String, Uuid),
        persist: impl FnOnce(&str, Uuid) -> Result<(), UiError>,
    ) -> Result<(String, Uuid), UiError> {
        let store = RefreshCredentialStore::open(path, key, base, &keychain.0, "alice").unwrap();
        let token = anchor_startup_credential(&store, keychain, persist)?;
        drop(store);
        let config = LocalBridgeConfig::new(path, base, "")
            .with_sqlite_key(key)
            .with_refresh_token(&token);
        let runner = LocalBridgeRunner::new(config).unwrap();
        let (_, refresh, attempt) = runner.begin_refresh_rotation().await.unwrap().unwrap();
        Ok((refresh, attempt))
    }

    /// The server and the cache key of [`credential_store`].
    const STORE: (&str, [u8; 32]) = ("http://127.0.0.1:9", [9; 32]);

    #[tokio::test]
    async fn startup_refresh_preserves_exact_retry_and_unrelated_sessions_at_crash_boundaries() {
        for stage in ["response-lost", "cache-committed", "keychain-current"] {
            let path =
                std::env::temp_dir().join(format!("kamori-startup-{}.sqlite3", Uuid::new_v4()));
            let store = credential_store(&path, "T0");
            let runtime_attempt = store.begin("T0").unwrap();
            if stage != "response-lost" {
                store.commit("T0", "A1", "T1").unwrap();
            }
            let keychain = (
                if stage == "keychain-current" {
                    "T1"
                } else {
                    "T0"
                }
                .to_string(),
                Uuid::new_v4(),
            );
            drop(store); // process restart, OS credential can still be stale
            let persisted = std::cell::RefCell::new(None);
            let (token, attempt) = first_refresh_of_restore(&path, STORE, keychain, |token, id| {
                *persisted.borrow_mut() = Some((token.to_string(), id));
                Ok(())
            })
            .await
            .unwrap();
            // The keychain holds what the runner sends, before it is sent.
            let persisted = persisted.into_inner();
            assert_eq!(persisted, Some((token.clone(), attempt)), "{stage}");
            if stage == "response-lost" {
                // Another id for a consumed token would end every session of the account.
                assert_eq!((token.as_str(), attempt), ("T0", runtime_attempt));
            } else {
                assert_eq!(token, "T1", "{stage}: never the consumed T0 again");
            }
            let _ = std::fs::remove_file(path);
        }
    }

    fn read_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let n = stream.read(&mut buffer).unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buffer[..n]);
            if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|s| s.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + length {
                    return (headers, bytes[end + 4..end + 4 + length].to_vec());
                }
            }
        }
    }

    fn respond(stream: &mut std::net::TcpStream, status: &str, body: &[u8]) {
        write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/msgpack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
        stream.write_all(body).unwrap();
    }

    #[tokio::test]
    async fn runner_reconciliation_repairs_legacy_recovery_only_with_current_device_key() {
        for authorized_current_epoch in [true, false] {
            let master = [21; 32];
            let key = [33; 32];
            let identity = CryptoEngine::generate_x25519_keypair();
            let secrets = DesktopDeviceSecrets {
                device_id: Uuid::new_v4(),
                hpke_private_key: identity.private_key,
                hpke_public_key: identity.public_key,
                signing_private_key: [42; 32],
            };
            let space_id = Uuid::new_v4();
            let spaces = encode_msgpack(&ListSpacesResponse {
                spaces: vec![SpaceSummary {
                    space_id,
                    role: "owner".into(),
                    key_epoch: 2,
                    history_start_seq: 17,
                    current_state_start_seq: 23,
                    encrypted_metadata: secret_vault::encrypt(
                        &key,
                        &rmp_serde::to_vec_named(&serde_json::json!({"name":"Repaired"})).unwrap(),
                    )
                    .unwrap(),
                    device_key_packages: vec![DeviceKeyPackage {
                        device_id: secrets.device_id,
                        key_epoch: if authorized_current_epoch { 2 } else { 1 },
                        encrypted_key_package: rmp_serde::to_vec_named(
                            &CryptoEngine::encrypt_group_key_for_peer(&key, &identity.public_key)
                                .unwrap(),
                        )
                        .unwrap(),
                    }],
                }],
            })
            .unwrap();
            let legacy = secret_vault::encrypt(&master, &key).unwrap();
            let recovery = encode_msgpack(&ListRecoveryKeyPackagesResponse {
                packages: vec![RecoverySpaceKeyPackage {
                    space_id,
                    key_epoch: 2,
                    encrypted_key_package: legacy,
                }],
            })
            .unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let mut requests = vec![
                    ("/spaces".to_string(), spaces),
                    ("/spaces/recovery-key-packages".to_string(), recovery),
                ];
                if authorized_current_epoch {
                    requests.push((
                        format!("/spaces/{space_id}/recovery-key-package"),
                        // What the server answers: PutRecoveryKeyPackageResponse.
                        rmp_serde::to_vec_named(&serde_json::json!({"stored": true})).unwrap(),
                    ));
                }
                for (path, response) in requests {
                    let (mut stream, _) = listener.accept().unwrap();
                    let (headers, body) = read_request(&mut stream);
                    assert!(headers.lines().next().unwrap().contains(&path));
                    if !body.is_empty() {
                        #[derive(serde::Deserialize)]
                        struct Package {
                            key_epoch: u32,
                            #[serde(with = "serde_bytes")]
                            encrypted_key_package: Vec<u8>,
                        }
                        let package: Package = decode_msgpack_bytes(&body).unwrap();
                        assert_eq!(package.key_epoch, 2);
                        let encrypted: EncryptedGroupKey =
                            rmp_serde::from_slice(&package.encrypted_key_package).unwrap();
                        let recovery = CryptoEngine::derive_account_recovery_keypair(&master);
                        assert_eq!(
                            CryptoEngine::decrypt_group_key_from_peer(
                                &encrypted,
                                &recovery.private_key
                            )
                            .unwrap(),
                            key
                        );
                    }
                    respond(&mut stream, "200 OK", &response);
                }
            });
            let path =
                std::env::temp_dir().join(format!("kamori-reconcile-{}.sqlite3", Uuid::new_v4()));
            let runner =
                LocalBridgeRunner::new(LocalBridgeConfig::new(&path, &base, "access")).unwrap();
            let records = reconcile_space_records(
                &cloud_http_client().unwrap(),
                &base,
                "access",
                &master,
                &secrets,
                None,
                Some(&runner),
                &Default::default(),
            )
            .await
            .map(|(records, _)| records);
            if authorized_current_epoch {
                let records = records.unwrap();
                let record = &records[&space_id.to_string()];
                assert_eq!(record.name, "Repaired");
                assert_eq!(record.cmk, key);
                assert_eq!(record.key_epoch, 2);
                assert_eq!(record.sync_start_seq, 23);
            } else {
                // The old-epoch key must not unlock the space; without a previous
                // record it is left out and the update itself succeeds.
                assert!(
                    records.unwrap().is_empty(),
                    "an old epoch device key must not repair unavailable current recovery material"
                );
            }
            server.join().unwrap();
            drop(runner);
            let _ = std::fs::remove_file(path);
        }
    }

    /// Answers every request from `answer(method, path)` until the process ends and
    /// records the request lines.
    fn route_server(
        answer: impl Fn(&str, &str) -> (&'static str, Vec<u8>) + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        body_server(move |method, path, _| answer(method, path))
    }

    fn body_server(
        answer: impl Fn(&str, &str, &[u8]) -> (&'static str, Vec<u8>) + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        body_server_between(answer, |_| {})
    }

    /// As [`body_server`]; `between(path)` runs after the status line and the headers of
    /// the answer are sent, before its body.
    fn body_server_between(
        answer: impl Fn(&str, &str, &[u8]) -> (&'static str, Vec<u8>) + Send + Sync + 'static,
        between: impl Fn(&str) + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let answer = move |method: &str, path: &str, body: &[u8], _: Option<&str>| {
            answer(method, path, body)
        };
        let (base, seen, _) = reachable_server(answer, between);
        (base, seen)
    }

    /// Whether a test server can be reached. While it is away, its port is closed and
    /// every connection is refused, as on a computer without a network.
    struct Reach {
        address: std::net::SocketAddr,
        away: std::sync::Arc<std::sync::atomic::AtomicBool>,
        changed: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        back: std::sync::mpsc::Sender<()>,
    }

    impl Reach {
        fn go_away(&self) {
            self.away.store(true, std::sync::atomic::Ordering::SeqCst);
            // Wakes the listener, which closes then.
            let _ = std::net::TcpStream::connect(self.address);
            self.changed.lock().unwrap().recv().unwrap();
        }

        fn come_back(&self) {
            self.back.send(()).unwrap();
            self.changed.lock().unwrap().recv().unwrap();
        }
    }

    /// As [`body_server_between`], and the server can go away and come back. `answer` also
    /// gets the bearer token of the request.
    fn reachable_server(
        answer: impl Fn(&str, &str, &[u8], Option<&str>) -> (&'static str, Vec<u8>)
        + Send
        + Sync
        + 'static,
        between: impl Fn(&str) + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>, Reach) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let base = format!("http://{address}");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let answer = std::sync::Arc::new(answer);
        let between = std::sync::Arc::new(between);
        let away = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (changed_tx, changed) = std::sync::mpsc::channel();
        let (back, back_rx) = std::sync::mpsc::channel::<()>();
        let going = away.clone();
        std::thread::spawn(move || {
            let mut listener = listener;
            loop {
                let Ok((mut stream, _)) = listener.accept() else {
                    continue;
                };
                if going.load(std::sync::atomic::Ordering::SeqCst) {
                    drop(stream);
                    drop(listener);
                    let _ = changed_tx.send(());
                    if back_rx.recv().is_err() {
                        return;
                    }
                    going.store(false, std::sync::atomic::Ordering::SeqCst);
                    listener = std::net::TcpListener::bind(address).unwrap();
                    let _ = changed_tx.send(());
                    continue;
                }
                let (answer, recorded) = (answer.clone(), recorded.clone());
                let between = between.clone();
                std::thread::spawn(move || {
                    let (headers, body) = read_request(&mut stream);
                    let line = headers.lines().next().unwrap().to_string();
                    let mut parts = line.split(' ');
                    let (method, path) = (parts.next().unwrap(), parts.next().unwrap());
                    recorded.lock().unwrap().push(format!("{method} {path}"));
                    let bearer = headers.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        let value = value.trim();
                        let token = value.strip_prefix("Bearer ")?;
                        name.eq_ignore_ascii_case("authorization").then_some(token)
                    });
                    let (status, body) = answer(method, path, &body, bearer);
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/msgpack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                    stream.flush().unwrap();
                    between(path);
                    // The client may have given up meanwhile.
                    let _ = stream.write_all(&body);
                });
            }
        });
        let reach = Reach {
            address,
            away,
            changed: std::sync::Mutex::new(changed),
            back,
        };
        (base, seen, reach)
    }

    struct Fixture {
        master: [u8; 32],
        secrets: DesktopDeviceSecrets,
    }

    impl Fixture {
        fn new() -> Self {
            let identity = CryptoEngine::generate_x25519_keypair();
            Self {
                master: [21; 32],
                secrets: DesktopDeviceSecrets {
                    device_id: Uuid::new_v4(),
                    hpke_private_key: identity.private_key,
                    hpke_public_key: identity.public_key,
                    signing_private_key: [42; 32],
                },
            }
        }

        fn device_package(&self, key: &[u8; 32], epoch: u32) -> DeviceKeyPackage {
            DeviceKeyPackage {
                device_id: self.secrets.device_id,
                key_epoch: epoch,
                encrypted_key_package: rmp_serde::to_vec_named(
                    &CryptoEngine::encrypt_group_key_for_peer(key, &self.secrets.hpke_public_key)
                        .unwrap(),
                )
                .unwrap(),
            }
        }

        fn space(
            &self,
            id: Uuid,
            epoch: u32,
            start: u64,
            key: &[u8; 32],
            package: Option<DeviceKeyPackage>,
        ) -> SpaceSummary {
            SpaceSummary {
                space_id: id,
                role: "owner".into(),
                key_epoch: epoch,
                history_start_seq: start,
                current_state_start_seq: 0,
                encrypted_metadata: secret_vault::encrypt(
                    key,
                    &rmp_serde::to_vec_named(
                        &serde_json::json!({"name": format!("Space {start}")}),
                    )
                    .unwrap(),
                )
                .unwrap(),
                device_key_packages: package.into_iter().collect(),
            }
        }

        fn damaged(&self, epoch: u32) -> DeviceKeyPackage {
            DeviceKeyPackage {
                device_id: self.secrets.device_id,
                key_epoch: epoch,
                encrypted_key_package: vec![1, 2, 3],
            }
        }

        fn recovery(&self, id: Uuid, epoch: u32, key: &[u8; 32]) -> RecoverySpaceKeyPackage {
            RecoverySpaceKeyPackage {
                space_id: id,
                key_epoch: epoch,
                encrypted_key_package: wrap_recovery_space_key(&self.master, key).unwrap(),
            }
        }
    }

    fn record(id: Uuid, name: &str, key: [u8; 32], epoch: u32, start: u64) -> CollectionRecord {
        CollectionRecord {
            id: id.to_string(),
            name: name.into(),
            cmk: key,
            key_epoch: epoch,
            sync_start_seq: start,
            synced_items: 4,
            read_only: false,
            unsnapshotted: false,
            unsnapshotted_too_large: false,
        }
    }

    /// The server's side of one update: what `/spaces` lists and how the device
    /// package upload of each space is answered (200 when absent).
    fn cloud(
        spaces: Vec<SpaceSummary>,
        recovery: Vec<RecoverySpaceKeyPackage>,
        uploads: Vec<(String, &'static str)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let spaces = encode_msgpack(&ListSpacesResponse { spaces }).unwrap();
        let recovery =
            encode_msgpack(&ListRecoveryKeyPackagesResponse { packages: recovery }).unwrap();
        route_server(move |_, path| {
            if path == "/spaces" {
                return ("200 OK", spaces.clone());
            }
            if path == "/spaces/recovery-key-packages" {
                return ("200 OK", recovery.clone());
            }
            for (upload, status) in &uploads {
                if path == upload {
                    return match *status {
                        "403 Forbidden" => (
                            *status,
                            rmp_serde::to_vec_named(
                                &serde_json::json!({"code": "forbidden", "message": "m", "request_id": "r"}),
                            )
                            .unwrap(),
                        ),
                        // A captive portal's refusal is no answer of the server.
                        "403 Portal" => ("403 Forbidden", b"<html>wifi</html>".to_vec()),
                        _ => (*status, b"down".to_vec()),
                    };
                }
            }
            (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({"stored": true})).unwrap(),
            )
        })
    }

    /// Runs `check` once with a runner and once with the plain client.
    async fn on_both_paths<F, Fut>(base: &str, check: F)
    where
        F: Fn(Option<LocalBridgeRunner>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let path = std::env::temp_dir().join(format!("kamori-keypkg-{}.sqlite3", Uuid::new_v4()));
        check(None).await;
        check(Some(
            LocalBridgeRunner::new(LocalBridgeConfig::new(&path, base, "access")).unwrap(),
        ))
        .await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn one_damaged_key_package_keeps_the_other_spaces() {
        let f = Fixture::new();
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let keys = [[11; 32], [12; 32], [13; 32]];
        let (base, _) = cloud(
            vec![
                f.space(ids[0], 2, 10, &keys[0], Some(f.device_package(&keys[0], 2))),
                f.space(ids[1], 2, 50, &keys[1], Some(f.damaged(2))),
                f.space(ids[2], 2, 30, &keys[2], Some(f.device_package(&keys[2], 2))),
            ],
            Vec::new(),
            Vec::new(),
        );
        let previous = (0..3)
            .map(|i| {
                (
                    ids[i].to_string(),
                    record(ids[i], "Old", [i as u8 + 1; 32], 1, 3),
                )
            })
            .collect::<std::collections::HashMap<_, _>>();
        on_both_paths(&base, |runner| {
            let (f, previous, base) = (&f, &previous, base.clone());
            async move {
                let records = reconcile_space_records(
                    &cloud_http_client().unwrap(),
                    &base,
                    "access",
                    &f.master,
                    &f.secrets,
                    None,
                    runner.as_ref(),
                    previous,
                )
                .await
                .map(|(records, _)| records)
                .unwrap();
                assert_eq!(records.len(), 3);
                for i in [0, 2] {
                    let record = &records[&ids[i].to_string()];
                    assert_eq!((record.key_epoch, record.cmk), (2, keys[i]));
                }
                let kept = &records[&ids[1].to_string()];
                assert_eq!(
                    (kept.key_epoch, kept.cmk, kept.sync_start_seq),
                    (1, [2; 32], 3)
                );
                assert_eq!((kept.name.as_str(), kept.synced_items), ("Old", 4));
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_space_removed_without_snapshots_is_marked_and_old_metadata_is_not() {
        let f = Fixture::new();
        let (marked, plain) = (Uuid::new_v4(), Uuid::new_v4());
        let mut degraded = f.space(
            marked,
            3,
            10,
            &[21; 32],
            Some(f.device_package(&[21; 32], 3)),
        );
        degraded.encrypted_metadata = secret_vault::encrypt(
            &[21; 32],
            &kamori_crypto::space_metadata::with_marker(
                &rmp_serde::to_vec_named(&serde_json::json!({"name": "Family"})).unwrap(),
                kamori_crypto::space_metadata::MarkerChange::Set(
                    kamori_crypto::space_metadata::Unsnapshotted {
                        base_space_seq: 42,
                        key_epoch: 3,
                        reason: kamori_crypto::space_metadata::UnsnapshottedReason::NoRoom,
                    },
                ),
            ),
        )
        .unwrap();
        // Too large for one key change: the window names that reason.
        let large = Uuid::new_v4();
        let mut too_large = f.space(
            large,
            3,
            11,
            &[23; 32],
            Some(f.device_package(&[23; 32], 3)),
        );
        too_large.encrypted_metadata = secret_vault::encrypt(
            &[23; 32],
            &kamori_crypto::space_metadata::with_marker(
                &rmp_serde::to_vec_named(&serde_json::json!({"name": "Large"})).unwrap(),
                kamori_crypto::space_metadata::MarkerChange::Set(
                    kamori_crypto::space_metadata::Unsnapshotted {
                        base_space_seq: 43,
                        key_epoch: 3,
                        reason: kamori_crypto::space_metadata::UnsnapshottedReason::TooLarge,
                    },
                ),
            ),
        )
        .unwrap();
        let (base, _) = cloud(
            vec![
                degraded,
                too_large,
                // Metadata written before the marker existed: only a name.
                f.space(
                    plain,
                    2,
                    30,
                    &[22; 32],
                    Some(f.device_package(&[22; 32], 2)),
                ),
            ],
            Vec::new(),
            Vec::new(),
        );
        let records = reconcile_space_records(
            &cloud_http_client().unwrap(),
            &base,
            "access",
            &f.master,
            &f.secrets,
            None,
            None,
            &std::collections::HashMap::new(),
        )
        .await
        .map(|(records, _)| records)
        .unwrap();
        let degraded = &records[&marked.to_string()];
        assert_eq!(
            (
                degraded.name.as_str(),
                degraded.unsnapshotted,
                degraded.unsnapshotted_too_large
            ),
            ("Family", true, false)
        );
        let large = &records[&large.to_string()];
        assert_eq!(
            (large.unsnapshotted, large.unsnapshotted_too_large),
            (true, true)
        );
        assert!(!records[&plain.to_string()].unsnapshotted);
        assert!(!records[&plain.to_string()].unsnapshotted_too_large);
    }

    #[tokio::test]
    async fn missing_key_package_keeps_the_previous_record_or_skips_the_space() {
        let f = Fixture::new();
        let (kept, fresh, gone) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let (base, _) = cloud(
            vec![
                f.space(kept, 2, 50, &[22; 32], None),
                f.space(fresh, 1, 7, &[44; 32], None),
            ],
            Vec::new(),
            Vec::new(),
        );
        let previous = std::collections::HashMap::from([
            (kept.to_string(), record(kept, "Old", [2; 32], 1, 3)),
            (gone.to_string(), record(gone, "Gone", [3; 32], 1, 3)),
        ]);
        on_both_paths(&base, |runner| {
            let (f, previous, base) = (&f, &previous, base.clone());
            async move {
                let records = reconcile_space_records(
                    &cloud_http_client().unwrap(),
                    &base,
                    "access",
                    &f.master,
                    &f.secrets,
                    None,
                    runner.as_ref(),
                    previous,
                )
                .await
                .map(|(records, _)| records)
                .unwrap();
                assert_eq!(records.len(), 1);
                let record = &records[&kept.to_string()];
                assert_eq!(
                    (record.key_epoch, record.cmk, record.sync_start_seq),
                    (1, [2; 32], 3)
                );
            }
        })
        .await;
    }

    #[tokio::test]
    async fn refused_key_package_upload_keeps_the_space() {
        let f = Fixture::new();
        let id = Uuid::new_v4();
        let key = [5; 32];
        let (base, seen) = cloud(
            vec![f.space(id, 1, 4, &key, None)],
            vec![f.recovery(id, 1, &key)],
            vec![(format!("/spaces/{id}/device-key-packages"), "403 Forbidden")],
        );
        let upload = format!("POST /spaces/{id}/device-key-packages");
        on_both_paths(&base, |runner| {
            let (f, base, seen, upload) = (&f, base.clone(), seen.clone(), upload.clone());
            async move {
                let before = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|line| **line == upload)
                    .count();
                let records = reconcile_space_records(
                    &cloud_http_client().unwrap(),
                    &base,
                    "access",
                    &f.master,
                    &f.secrets,
                    None,
                    runner.as_ref(),
                    &Default::default(),
                )
                .await
                .map(|(records, _)| records)
                .unwrap();
                assert_eq!(records[&id.to_string()].cmk, key);
                // The next update sends the package again.
                reconcile_space_records(
                    &cloud_http_client().unwrap(),
                    &base,
                    "access",
                    &f.master,
                    &f.secrets,
                    None,
                    runner.as_ref(),
                    &Default::default(),
                )
                .await
                .map(|(records, _)| records)
                .unwrap();
                let after = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|line| **line == upload)
                    .count();
                assert_eq!(after - before, 2);
            }
        })
        .await;
    }

    #[tokio::test]
    async fn refused_recovery_key_package_upload_keeps_the_space() {
        let f = Fixture::new();
        let id = Uuid::new_v4();
        let key = [5; 32];
        let upload = format!("/spaces/{id}/recovery-key-package");
        let (base, seen) = cloud(
            vec![f.space(id, 1, 4, &key, Some(f.device_package(&key, 1)))],
            Vec::new(),
            vec![(upload.clone(), "403 Forbidden")],
        );
        let upload = format!("POST {upload}");
        on_both_paths(&base, |runner| {
            let (f, base, seen, upload) = (&f, base.clone(), seen.clone(), upload.clone());
            async move {
                let before = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|line| **line == upload)
                    .count();
                for _ in 0..2 {
                    let records = reconcile_space_records(
                        &cloud_http_client().unwrap(),
                        &base,
                        "access",
                        &f.master,
                        &f.secrets,
                        None,
                        runner.as_ref(),
                        &Default::default(),
                    )
                    .await
                    .map(|(records, _)| records)
                    .unwrap();
                    assert_eq!(records[&id.to_string()].cmk, key);
                }
                let after = seen
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|line| **line == upload)
                    .count();
                assert_eq!(after - before, 2);
            }
        })
        .await;
    }

    #[tokio::test]
    async fn temporary_key_package_failure_changes_no_keys() {
        let f = Fixture::new();
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        let new = [[11; 32], [12; 32]];
        let previous = (0..2)
            .map(|i| {
                (
                    ids[i].to_string(),
                    record(ids[i], "Old", [i as u8 + 1; 32], 1, 3),
                )
            })
            .collect::<std::collections::HashMap<_, _>>();
        for failure in ["503 Service Unavailable", "403 Portal"] {
            let (base, _) = cloud(
                vec![
                    f.space(ids[0], 2, 10, &new[0], Some(f.device_package(&new[0], 2))),
                    f.space(ids[1], 2, 20, &new[1], None),
                ],
                vec![f.recovery(ids[1], 2, &new[1])],
                vec![(format!("/spaces/{}/device-key-packages", ids[1]), failure)],
            );
            on_both_paths(&base, |runner| {
                let (f, previous, base) = (&f, &previous, base.clone());
                async move {
                    let result = reconcile_space_records(
                        &cloud_http_client().unwrap(),
                        &base,
                        "access",
                        &f.master,
                        &f.secrets,
                        None,
                        runner.as_ref(),
                        previous,
                    )
                    .await
                    .map(|(records, _)| records);
                    // The caller replaces nothing when this is an error.
                    assert!(result.is_err(), "{failure}");
                }
            })
            .await;
        }
    }

    #[tokio::test]
    async fn runtime_dropped_refresh_response_is_exactly_retried_by_startup() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream);
            // The real server's 401 carries a Kamori error body.
            let unauthenticated = rmp_serde::to_vec_named(
                &serde_json::json!({"code": "unauthenticated", "message": "m", "request_id": "r"}),
            )
            .unwrap();
            respond(&mut stream, "401 Unauthorized", &unauthenticated);
            let (mut stream, _) = listener.accept().unwrap();
            let (headers, body) = read_request(&mut stream);
            assert!(headers.starts_with("POST /auth/refresh "));
            #[derive(serde::Deserialize)]
            struct Attempt {
                refresh_token: String,
                rotation_request_id: Uuid,
            }
            let request: Attempt = decode_msgpack_bytes(&body).unwrap();
            assert_eq!(request.refresh_token, "T0");
            request.rotation_request_id // server consumes T0, then drops response
        });
        let path =
            std::env::temp_dir().join(format!("kamori-runtime-crash-{}.sqlite3", Uuid::new_v4()));
        let runner = LocalBridgeRunner::new(
            LocalBridgeConfig::new(&path, &base, "expired")
                .with_sqlite_key([7; 32])
                .with_refresh_token("T0"),
        )
        .unwrap();
        assert!(runner.cloud_get_msgpack("/spaces").await.is_err());
        let runtime_attempt = server.join().unwrap();
        drop(runner);
        let server = (base.as_str(), [7; 32]);
        let stale_keychain = ("T0".into(), Uuid::new_v4());
        let (token, attempt) =
            first_refresh_of_restore(&path, server, stale_keychain, |_, _| Ok(()))
                .await
                .unwrap();
        assert_eq!(token, "T0");
        assert_eq!(
            attempt, runtime_attempt,
            "different id would revoke all account sessions"
        );
        // The retry rotated T0 into T1 in the cache; the keychain still has T0. The next
        // start first anchors the keychain at T1, then the answer is lost again.
        let store = RefreshCredentialStore::open(&path, [7; 32], &base, "T0", "alice").unwrap();
        store.commit("T0", "A1", "T1").unwrap();
        drop(store);
        let persisted = std::cell::RefCell::new(String::from("T0"));
        let (token, next_attempt) =
            first_refresh_of_restore(&path, server, ("T0".into(), Uuid::new_v4()), |token, _| {
                *persisted.borrow_mut() = token.to_string();
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(persisted.borrow().as_str(), "T1");
        assert_eq!(token, "T1");
        // The start after that repeats exactly that refresh.
        let keychain = (persisted.into_inner(), Uuid::new_v4());
        let again = first_refresh_of_restore(&path, server, keychain, |_, _| Ok(()))
            .await
            .unwrap();
        assert_eq!(again, ("T1".to_string(), next_attempt));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn startup_keychain_failure_stops_network_and_preserves_retry() {
        let path =
            std::env::temp_dir().join(format!("kamori-anchor-failure-{}.sqlite3", Uuid::new_v4()));
        let store = credential_store(&path, "T0");
        store.commit("T0", "expired-A1", "T1").unwrap();
        drop(store);
        let keychain = ("T0".to_string(), Uuid::new_v4());
        let failed = first_refresh_of_restore(&path, STORE, keychain.clone(), |token, _| {
            assert_eq!(token, "T1");
            Err("fake OS storage failure".into())
        })
        .await;
        assert_eq!(failed.unwrap_err().message, "fake OS storage failure");
        let store = credential_store(&path, "T0");
        assert_eq!(store.recover("T0").unwrap().unwrap().1, "T1");
        let request_id = store.begin("T1").unwrap();
        drop(store);
        let (_, attempt) = first_refresh_of_restore(&path, STORE, keychain, |_, _| Ok(()))
            .await
            .unwrap();
        assert_eq!(attempt, request_id);
        let _ = std::fs::remove_file(path);
    }
    #[tokio::test]
    async fn startup_keychain_only_attempt_is_durably_adopted_before_network() {
        let path =
            std::env::temp_dir().join(format!("kamori-keychain-only-{}.sqlite3", Uuid::new_v4()));
        let keychain_attempt = Uuid::new_v4();
        drop(credential_store(&path, "T0"));
        let persisted = std::cell::Cell::new(false);
        let keychain = ("T0".to_string(), keychain_attempt);
        let first = first_refresh_of_restore(&path, STORE, keychain, |token, attempt| {
            assert_eq!(token, "T0");
            assert_eq!(attempt, keychain_attempt);
            persisted.set(true);
            Ok(())
        })
        .await
        .unwrap();
        assert!(persisted.get());
        assert_eq!(first, ("T0".to_string(), keychain_attempt));
        let store = credential_store(&path, "T0");
        assert_eq!(store.begin("T0").unwrap(), keychain_attempt);
        drop(store);
        let _ = std::fs::remove_file(path);
    }
    #[tokio::test]
    async fn startup_refuses_older_than_predecessor_until_explicit_fresh_signin() {
        let path =
            std::env::temp_dir().join(format!("kamori-old-anchor-{}.sqlite3", Uuid::new_v4()));
        let base = "http://127.0.0.1:9";
        let store = credential_store(&path, "T0");
        let runner = LocalBridgeRunner::new(
            LocalBridgeConfig::new(&path, base, "A0")
                .with_sqlite_key([9; 32])
                .with_refresh_token("T0"),
        )
        .unwrap();
        runner
            .persist_rotated_credentials("T0".into(), "A1".into(), "T1".into())
            .await
            .unwrap();
        runner
            .persist_rotated_credentials("T1".into(), "A2".into(), "T2".into())
            .await
            .unwrap();
        drop(runner);
        drop(store);
        let stale = RefreshCredentialStore::open(&path, [9; 32], base, "T0", "alice");
        assert!(
            stale.is_err(),
            "production startup must stop before sending unknown old T0"
        );
        // A fresh authenticated signin explicitly establishes a new lineage,
        // even for a different account/backend using the same fixed cache path.
        let store = RefreshCredentialStore::start_session(
            &path,
            [9; 32],
            "https://new.example",
            "bob",
            "new-access",
            "new-refresh",
        )
        .unwrap();
        assert!(store.recover("T0").unwrap().is_none());
        drop(store);
        let store = RefreshCredentialStore::open(
            &path,
            [9; 32],
            "https://new.example",
            "new-refresh",
            "bob",
        )
        .unwrap();
        let keychain = ("new-refresh".to_string(), Uuid::new_v4());
        let token = anchor_startup_credential(&store, keychain, |_, _| Ok(())).unwrap();
        assert_eq!(token, "new-refresh");
        drop(store);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn runner_reports_a_portal_answer_as_a_temporary_cloud_error() {
        use kamori_engine::CloudError;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream);
            respond(&mut stream, "200 OK", b"<html>sign in to the wifi</html>");
        });
        let path = std::env::temp_dir().join(format!("kamori-portal-{}.sqlite3", Uuid::new_v4()));
        let runner = LocalBridgeRunner::new(
            LocalBridgeConfig::new(&path, &base, "access").with_sqlite_key([7; 32]),
        )
        .unwrap();
        let error = runner.cloud_get_msgpack("/spaces").await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<CloudError>(),
            Some(CloudError::Unavailable)
        ));
        server.join().unwrap();
        drop(runner);
        let _ = std::fs::remove_file(path);
    }

    type Arrivals = tokio::sync::mpsc::UnboundedReceiver<()>;

    /// Issues the tokens `T1`, `T2` and so on. Lists the spaces created on it and those a
    /// test puts in `spaces`, and accepts every edit unless `operations_down`.
    /// The status and the body of the answer to each path a test sets.
    type Answers = std::collections::HashMap<String, (&'static str, Vec<u8>)>;

    struct SessionServer {
        base: String,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        revoked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        held: std::sync::Arc<std::sync::Mutex<Option<Held>>>,
        /// As `held`, but the status and the headers of the answer are already sent.
        withheld: std::sync::Arc<std::sync::Mutex<Option<Held>>>,
        /// Statuses and bodies a test sets for the answers to some paths.
        answers: std::sync::Arc<std::sync::Mutex<Answers>>,
        /// Whether the server can be reached at all.
        reach: Reach,
        /// The OPAQUE setup and the password file of the one account that can sign in.
        opaque: std::sync::Arc<std::sync::Mutex<Option<OpaqueAccount>>>,
        spaces: std::sync::Arc<std::sync::Mutex<Vec<SpaceSummary>>>,
        operations_down: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// Access tokens that have expired: requests with them are answered 401.
        expired: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    }

    type OpaqueSetup = opaque_ke::ServerSetup<DesktopOpaqueSuite>;
    /// The setup of the server and the password file of the account.
    type OpaqueAccount = (OpaqueSetup, Vec<u8>);

    /// What the server reads of `/auth/signin/start`.
    #[derive(serde::Deserialize)]
    struct SigninStartBody {
        username: String,
        #[serde(with = "serde_bytes")]
        opaque_start_request: Vec<u8>,
    }

    /// The answer of the OPAQUE server to `/auth/signin/start`.
    fn opaque_start(opaque: &OpaqueAccount, body: &[u8]) -> Vec<u8> {
        let body: SigninStartBody = decode_msgpack_bytes(body).unwrap();
        let file = opaque_ke::ServerRegistration::<DesktopOpaqueSuite>::deserialize(&opaque.1);
        let request = opaque_ke::CredentialRequest::<DesktopOpaqueSuite>::deserialize(
            &body.opaque_start_request,
        );
        let started = opaque_ke::ServerLogin::start(
            &mut OsRng,
            &opaque.0,
            Some(file.unwrap()),
            request.unwrap(),
            body.username.as_bytes(),
            opaque_ke::ServerLoginParameters::default(),
        )
        .unwrap();
        encode_msgpack(&OpaqueSigninStartResponse {
            opaque_flow_id: Uuid::new_v4(),
            opaque_server_message: started.message.serialize().to_vec(),
            next_step: "finish".into(),
        })
        .unwrap()
    }

    /// What creating a space sends, as far as the listing needs it.
    #[derive(serde::Deserialize)]
    struct CreatedSpace {
        space_id: Uuid,
        #[serde(with = "serde_bytes")]
        encrypted_metadata: Vec<u8>,
        device_key_packages: Vec<DeviceKeyPackage>,
    }

    /// The answers about spaces and edits; `None` for every other request.
    fn answer_spaces_and_edits(
        method: &str,
        path: &str,
        body: &[u8],
        spaces: &std::sync::Mutex<Vec<SpaceSummary>>,
        operations_down: bool,
        appended: &std::sync::atomic::AtomicU64,
    ) -> Option<(&'static str, Vec<u8>)> {
        let ok =
            |value: serde_json::Value| Some(("200 OK", rmp_serde::to_vec_named(&value).unwrap()));
        match (method, path) {
            ("POST", "/spaces") => {
                // Ids go as text, as `encode_msgpack` writes them.
                let mut body = rmp_serde::Deserializer::new(body).with_human_readable();
                let created = <CreatedSpace as serde::Deserialize>::deserialize(&mut body).unwrap();
                spaces.lock().unwrap().push(SpaceSummary {
                    space_id: created.space_id,
                    role: "owner".into(),
                    key_epoch: 1,
                    history_start_seq: 0,
                    current_state_start_seq: 0,
                    encrypted_metadata: created.encrypted_metadata,
                    device_key_packages: created.device_key_packages,
                });
                ok(serde_json::json!({}))
            }
            ("GET", "/spaces") => {
                let spaces = spaces.lock().unwrap().clone();
                Some((
                    "200 OK",
                    encode_msgpack(&ListSpacesResponse { spaces }).unwrap(),
                ))
            }
            ("POST", "/operations") if operations_down => {
                Some(("503 Service Unavailable", b"down".to_vec()))
            }
            ("POST", "/operations") => {
                let seq = 1 + appended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ok(serde_json::json!({"accepted": true, "duplicate": false, "space_seq": seq}))
            }
            ("GET", _) if path.starts_with("/operations?") => {
                let url = url::Url::parse(&format!("http://cloud{path}")).unwrap();
                let since = url
                    .query_pairs()
                    .find(|(name, _)| name == "since")
                    .map(|(_, value)| value.parse::<u64>().unwrap())
                    .unwrap();
                ok(serde_json::json!({"operations": [], "next_cursor": since}))
            }
            ("GET", _) if path.starts_with("/spaces/") && path.ends_with("/devices") => {
                ok(serde_json::json!({"devices": []}))
            }
            _ => None,
        }
    }

    /// Requests to `path` announce themselves and wait until the sender is dropped.
    #[derive(Clone)]
    struct Held {
        path: &'static str,
        arrived: tokio::sync::mpsc::UnboundedSender<()>,
        open: std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
    }

    impl SessionServer {
        fn start() -> Self {
            let held = std::sync::Arc::new(std::sync::Mutex::new(None::<Held>));
            let withheld = std::sync::Arc::new(std::sync::Mutex::new(None::<Held>));
            let answers = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
                String,
                (&'static str, Vec<u8>),
            >::new()));
            let opaque = std::sync::Arc::new(std::sync::Mutex::new(None));
            let revoked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let refreshes = std::sync::atomic::AtomicU32::new(0);
            let spaces = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let operations_down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let appended = std::sync::atomic::AtomicU64::new(0);
            let (holding, revoking) = (held.clone(), revoked.clone());
            let (listing, down) = (spaces.clone(), operations_down.clone());
            let (answering, signing_in) = (answers.clone(), opaque.clone());
            let withholding = withheld.clone();
            let expired = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::<
                String,
            >::new()));
            let expiring = expired.clone();
            let between = move |path: &str| {
                let waiting = withholding.lock().unwrap().clone();
                if let Some(waiting) = waiting.filter(|waiting| waiting.path == path) {
                    let _ = waiting.arrived.send(());
                    let _ = waiting.open.lock().unwrap().recv();
                }
            };
            let answer = move |method: &str, path: &str, body: &[u8], bearer: Option<&str>| {
                if bearer.is_some_and(|token| expiring.lock().unwrap().contains(token)) {
                    return ("401 Unauthorized", ended_answer());
                }
                let waiting = holding.lock().unwrap().clone();
                if let Some(waiting) = waiting.filter(|waiting| waiting.path == path) {
                    let _ = waiting.arrived.send(());
                    let _ = waiting.open.lock().unwrap().recv();
                }
                if let Some((status, answer)) = answering.lock().unwrap().get(path) {
                    return (*status, answer.clone());
                }
                if path == "/auth/signin/start"
                    && let Some(opaque) = signing_in.lock().unwrap().as_ref()
                {
                    return ("200 OK", opaque_start(opaque, body));
                }
                let down = down.load(std::sync::atomic::Ordering::SeqCst);
                if let Some(answer) =
                    answer_spaces_and_edits(method, path, body, &listing, down, &appended)
                {
                    return answer;
                }
                let answer = match path {
                    "/auth/logout" => {
                        let body: serde_json::Value = rmp_serde::from_slice(body).unwrap();
                        // Without a refresh token the access token names the session.
                        let token = match body["refresh_token"].as_str() {
                            Some(token) => token.to_string(),
                            None => format!("Bearer {}", bearer.unwrap_or_default()),
                        };
                        revoking.lock().unwrap().push(token);
                        serde_json::json!({"revoked": true})
                    }
                    "/auth/refresh" => {
                        let next = 1 + refreshes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        serde_json::json!({
                            "access_token": format!("A{next}"), "username": "alice",
                            "refresh_token": format!("T{next}"),
                        })
                    }
                    "/spaces/recovery-key-packages" => serde_json::json!({"packages": []}),
                    _ => serde_json::json!({}),
                };
                ("200 OK", rmp_serde::to_vec_named(&answer).unwrap())
            };
            let (base, seen, reach) = reachable_server(answer, between);
            Self {
                base,
                seen,
                reach,
                revoked,
                held,
                withheld,
                answers,
                opaque,
                spaces,
                operations_down,
                expired,
            }
        }

        /// The access token `token` has expired: the runner must refresh it.
        fn expire(&self, token: &str) {
            self.expired.lock().unwrap().insert(token.to_string());
        }

        fn hold(&self, path: &'static str) -> (Arrivals, std::sync::mpsc::Sender<()>) {
            Self::wait_at(&self.held, path)
        }

        /// The answer to `path` is on its way: its status and headers are sent, and its
        /// body waits until the sender is dropped.
        fn withhold_body(&self, path: &'static str) -> (Arrivals, std::sync::mpsc::Sender<()>) {
            Self::wait_at(&self.withheld, path)
        }

        fn wait_at(
            slot: &std::sync::Mutex<Option<Held>>,
            path: &'static str,
        ) -> (Arrivals, std::sync::mpsc::Sender<()>) {
            let (arrived, arrivals) = tokio::sync::mpsc::unbounded_channel();
            let (release, open) = std::sync::mpsc::channel();
            *slot.lock().unwrap() = Some(Held {
                path,
                arrived,
                open: std::sync::Arc::new(std::sync::Mutex::new(open)),
            });
            (arrivals, release)
        }

        fn release(&self, release: std::sync::mpsc::Sender<()>) {
            *self.held.lock().unwrap() = None;
            *self.withheld.lock().unwrap() = None;
            drop(release);
        }

        fn answer(&self, path: &'static str, body: Vec<u8>) {
            self.fail(path, "200 OK", body);
        }

        /// From now on `path` is answered with `status` and `body`.
        fn fail(&self, path: impl Into<String>, status: &'static str, body: Vec<u8>) {
            self.answers
                .lock()
                .unwrap()
                .insert(path.into(), (status, body));
        }

        /// From now on `path` is answered as usual again.
        fn heal(&self, path: &str) {
            self.answers.lock().unwrap().remove(path);
        }

        /// Registers `username` with `password`; returns the export key of OPAQUE.
        fn register(&self, username: &str, password: &str) -> Vec<u8> {
            use opaque_ke::{ClientRegistration, ClientRegistrationFinishParameters};
            let setup = OpaqueSetup::new(&mut OsRng);
            let client =
                ClientRegistration::<DesktopOpaqueSuite>::start(&mut OsRng, password.as_bytes())
                    .unwrap();
            let server = opaque_ke::ServerRegistration::<DesktopOpaqueSuite>::start(
                &setup,
                client.message,
                username.as_bytes(),
            )
            .unwrap();
            let finished = client
                .state
                .finish(
                    &mut OsRng,
                    password.as_bytes(),
                    server.message,
                    ClientRegistrationFinishParameters::default(),
                )
                .unwrap();
            let file =
                opaque_ke::ServerRegistration::<DesktopOpaqueSuite>::finish(finished.message);
            *self.opaque.lock().unwrap() = Some((setup, file.serialize().to_vec()));
            finished.export_key.to_vec()
        }

        /// Waits until the server has revoked exactly `tokens`, and a moment longer
        /// for anything more.
        async fn revokes_exactly(&self, tokens: &[&str]) {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            while self.revoked.lock().unwrap().len() < tokens.len()
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert_eq!(*self.revoked.lock().unwrap(), tokens);
        }

        /// No token of the sign-in is kept: not in memory, not in the keychain, not in
        /// the cache.
        async fn assert_nothing_kept(&self, state: &DesktopState) {
            self.assert_signed_out(state).await;
            assert!(state.bridge.lock().await.is_none());
            let Some(key) = stored_cache_key(state).unwrap() else {
                return;
            };
            if !state.cache_path().exists() {
                return;
            }
            let store =
                RefreshCredentialStore::open(state.cache_path(), key, &self.base, "T0", "alice")
                    .unwrap();
            assert_eq!(store.recover("T0").unwrap(), None, "the cache keeps T0");
        }

        fn count(&self, path: &str) -> usize {
            let seen = self.seen.lock().unwrap();
            seen.iter().filter(|line| line.ends_with(path)).count()
        }

        /// Requests that are exactly "METHOD path".
        fn count_exactly(&self, line: &str) -> usize {
            let seen = self.seen.lock().unwrap();
            seen.iter().filter(|seen| *seen == line).count()
        }

        fn state(&self) -> DesktopState {
            DesktopState::for_tests(&self.base)
        }

        async fn sign_in(&self, state: &DesktopState, name: &str, token: &str) {
            let session = NewSession {
                base: &self.base,
                username: name,
                access_token: "A0",
                refresh_token: token,
                enrollment_token: "E0",
                master_key: &[21; 32],
            };
            sign_in_with(state, session).await.unwrap();
        }

        /// A window that has just started, with the session of an earlier one.
        async fn signed_in_before(&self) -> DesktopState {
            let state = self.state();
            self.sign_in(&state, "alice", "T0").await;
            end_the_process(&state).await;
            state
        }

        /// The next start of the app, with the cache and the keychain of `state`.
        async fn restart(&self, state: DesktopState) -> DesktopState {
            let path = state.cache_path().to_path_buf();
            let account = state.cache_key_account().to_string();
            end_the_process(&state).await;
            // The instance lock goes with the last handle of the state.
            drop(state);
            DesktopState::new(&self.base, path, account)
                .unwrap()
                .with_any_dav_port()
        }

        async fn assert_signed_out(&self, state: &DesktopState) {
            assert_eq!(state.refresh_token().await, None);
            assert!(state.require_access_token().await.is_err());
            assert_eq!(state.username().await, None);
            assert!(
                load_refresh_credential_secure(&self.base)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(load_session_username_secure(&self.base).unwrap(), None);
        }
    }

    /// What the end of the process leaves: the session in the keychain and the cache,
    /// nothing in memory.
    async fn end_the_process(state: &DesktopState) {
        let retired = retire_bridge(state, &mut *state.bridge.lock().await).await;
        if let Some(runner) = retired {
            runner.stop().await.unwrap();
        }
        forget_tokens(state).await;
    }

    /// A sign-in of `session`, as the server has just issued it.
    async fn sign_in_with(state: &DesktopState, session: NewSession<'_>) -> Result<(), UiError> {
        let mut attempt = state.session_changes.begin_sign_in();
        let issued = IssuedSession::new(
            state.http().clone(),
            session.base,
            Some(session.refresh_token),
            Some(session.access_token),
        );
        sign_in(state, &mut attempt, session, issued).await
    }

    async fn at_once<T>(future: impl Future<Output = T>) -> T {
        let limit = std::time::Duration::from_secs(1);
        tokio::time::timeout(limit, future).await.expect("too slow")
    }

    /// Gives the other task time to do what it must not do.
    async fn give_a_chance<T>(task: &mut tokio::task::JoinHandle<T>) {
        let limit = std::time::Duration::from_millis(300);
        assert!(
            tokio::time::timeout(limit, task).await.is_err(),
            "the task did not wait for the sign-out"
        );
    }

    fn signing_out(
        state: &DesktopState,
    ) -> tokio::task::JoinHandle<Result<crate::models::LogoutResult, UiError>> {
        let state = state.clone();
        tokio::spawn(async move { sign_out(&state).await })
    }

    fn restoring(state: &DesktopState) -> tokio::task::JoinHandle<Result<bool, UiError>> {
        let state = state.clone();
        tokio::spawn(async move { restore(&state).await })
    }

    /// The server may take 20 s to revoke the session. Kamori quit meanwhile must not
    /// find the session in the keychain at its next start.
    #[tokio::test]
    async fn signout_clears_the_keychain_before_the_server_answers() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (mut arrivals, release) = server.hold("/auth/logout");

        let signed_out = signing_out(&state);
        at_once(arrivals.recv()).await.unwrap();

        assert!(
            load_refresh_credential_secure(&server.base)
                .unwrap()
                .is_none()
        );
        assert_eq!(load_session_username_secure(&server.base).unwrap(), None);
        server.release(release);
        let signed_out = at_once(signed_out).await.unwrap().unwrap();
        assert!(signed_out.server_session_revoked);
        assert_eq!(signed_out.warning, None);
        server.assert_signed_out(&state).await;
        server.revokes_exactly(&["T0"]).await;
    }

    #[tokio::test]
    async fn window_reloaded_during_signout_finds_no_session() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (mut arrivals, release) = server.hold("/auth/logout");
        let signed_out = signing_out(&state);
        at_once(arrivals.recv()).await.unwrap();
        let mut restored = restoring(&state);
        give_a_chance(&mut restored).await;
        server.release(release);
        at_once(signed_out).await.unwrap().unwrap();
        assert!(!at_once(restored).await.unwrap().unwrap());
        assert_eq!(server.count("/auth/refresh"), 0);
        server.assert_signed_out(&state).await;
    }

    #[tokio::test]
    async fn second_signout_does_not_open_the_way_for_a_session_that_the_first_erases() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (mut arrivals, release) = server.hold("/auth/logout");
        let first = signing_out(&state);
        at_once(arrivals.recv()).await.unwrap();
        let mut second = signing_out(&state);
        give_a_chance(&mut second).await;
        server.release(release);
        at_once(first).await.unwrap().unwrap();
        at_once(second).await.unwrap().unwrap();
        assert_eq!(*server.revoked.lock().unwrap(), ["T0"]);
        server.sign_in(&state, "bob", "U0").await;
        assert_eq!(state.refresh_token().await.as_deref(), Some("U0"));
    }

    #[tokio::test]
    async fn new_session_waits_until_the_old_one_is_erased() {
        let server = std::sync::Arc::new(SessionServer::start());
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (mut arrivals, release) = server.hold("/auth/logout");
        let signed_out = signing_out(&state);
        at_once(arrivals.recv()).await.unwrap();
        let mut signed_in = {
            let (server, state) = (server.clone(), state.clone());
            tokio::spawn(async move { server.sign_in(&state, "bob", "U0").await })
        };
        give_a_chance(&mut signed_in).await;
        server.release(release);
        at_once(signed_out).await.unwrap().unwrap();
        at_once(signed_in).await.unwrap();
        assert_eq!(state.refresh_token().await.as_deref(), Some("U0"));
        assert_eq!(state.username().await.as_deref(), Some("bob"));
        let stored = load_refresh_credential_secure(&server.base).unwrap();
        assert_eq!(stored.unwrap().0, "U0");
        let stored = load_session_username_secure(&server.base).unwrap();
        assert_eq!(stored.as_deref(), Some("bob"));
    }

    /// Up to `seconds`, instead of hanging the test.
    async fn within<T>(seconds: u64, future: impl Future<Output = T>) -> T {
        let limit = std::time::Duration::from_secs(seconds);
        tokio::time::timeout(limit, future).await.expect("too slow")
    }

    /// A restore sends nothing: its first sync cycle does, in the background. The window
    /// shows the button meanwhile, and a sign-out does not wait for the server. Only a
    /// refresh that was sent already may take the grace of 5 s the runner gives it.
    #[tokio::test]
    async fn signout_does_not_wait_for_a_restore_that_hangs() {
        for (path, revoked) in [("/auth/refresh", "T0"), ("/spaces", "T1")] {
            let server = SessionServer::start();
            let state = server.signed_in_before().await;
            server.expire("A0");
            let (mut arrivals, release) = server.hold(path);
            assert!(at_once(restore(&state)).await.unwrap(), "{path}");
            at_once(arrivals.recv()).await.unwrap();
            within(8, sign_out(&state)).await.unwrap();
            server.release(release);
            // The server ends only the session of exactly this token.
            assert_eq!(*server.revoked.lock().unwrap(), [revoked], "{path}");
            server.assert_signed_out(&state).await;
        }
    }

    #[tokio::test]
    async fn newer_request_takes_the_place_of_a_restore_that_hangs() {
        for signs_in in [true, false] {
            let server = SessionServer::start();
            let state = server.signed_in_before().await;
            server.expire("A0");
            let (mut arrivals, release) = server.hold("/auth/refresh");
            assert!(at_once(restore(&state)).await.unwrap());
            at_once(arrivals.recv()).await.unwrap();
            let expected = if signs_in {
                let session = NewSession {
                    base: &server.base,
                    username: "bob",
                    access_token: "B0",
                    refresh_token: "U0",
                    enrollment_token: "E0",
                    master_key: &[21; 32],
                };
                // The runner it replaces may take its grace for the refresh it sent.
                within(8, sign_in_with(&state, session)).await.unwrap();
                server.release(release);
                "U0"
            } else {
                // The window was reloaded, and the server answers again.
                *server.held.lock().unwrap() = None;
                assert!(at_once(restore(&state)).await.unwrap());
                drop(release);
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                while state.refresh_token().await.as_deref() != Some("T1") {
                    assert!(tokio::time::Instant::now() < deadline, "T1 was not kept");
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                "T1"
            };
            assert_eq!(state.refresh_token().await.as_deref(), Some(expected));
            let stored = load_refresh_credential_secure(&server.base).unwrap();
            assert_eq!(stored.unwrap().0, expected);
        }
    }

    /// A sign-in that hangs while it stores its session gives up as well, at once. Its
    /// session is revoked after that.
    #[tokio::test]
    async fn signout_ends_a_signin_that_hangs() {
        let server = SessionServer::start();
        let state = server.state();
        let (mut arrivals, release) = server.hold("/devices");
        let mut signed_in = {
            let (state, base) = (state.clone(), server.base.clone());
            tokio::spawn(async move {
                let session = NewSession {
                    base: &base,
                    username: "alice",
                    access_token: "A0",
                    refresh_token: "T0",
                    enrollment_token: "E0",
                    master_key: &[21; 32],
                };
                sign_in_with(&state, session).await
            })
        };
        at_once(arrivals.recv()).await.unwrap();
        at_once(sign_out(&state)).await.unwrap();
        assert_code(at_once(&mut signed_in).await.unwrap(), "sign_in_cancelled");
        server.release(release);
        server.revokes_exactly(&["T0"]).await;
        server.assert_nothing_kept(&state).await;
    }

    // --- A sign-out ends any sign-in, and what the server issued is revoked. ---

    /// The answer to a password sign-in that issues `T0`; the master key is wrapped with
    /// `export_key`.
    fn password_answer(export_key: &[u8]) -> OpaqueSigninFinishResponse {
        OpaqueSigninFinishResponse {
            access_token: Some("A0".into()),
            refresh_token: Some("T0".into()),
            refresh_token_id: None,
            totp_verified: true,
            encrypted_master_key: account_keys::wrap(export_key, &[21; 32]).unwrap(),
            public_key_bundle: Vec::new(),
            totp_continuation_token: None,
            device_enrollment_token: Some("E0".into()),
        }
    }

    /// The answer to a browser sign-in of `flow_id` that issues `T0`.
    fn browser_answer(flow_id: Uuid, public_key: &[u8; 32]) -> BrowserLoginPollResponse {
        let package = CryptoEngine::encrypt_device_bootstrap(&[21; 32], public_key, flow_id);
        BrowserLoginPollResponse {
            status: "approved".into(),
            username: Some("alice".into()),
            access_token: Some("A0".into()),
            refresh_token: Some("T0".into()),
            refresh_token_id: None,
            device_enrollment_token: Some("E0".into()),
            encrypted_master_key_package: rmp_serde::to_vec_named(&package.unwrap()).unwrap(),
            retry_after_seconds: None,
        }
    }

    /// A browser sign-in started in this window: its flow and its public key.
    async fn browser_flow(state: &DesktopState) -> (Uuid, [u8; 32]) {
        let identity = CryptoEngine::generate_x25519_keypair();
        let flow_id = Uuid::new_v4();
        *state.pending_browser_login.lock().await = Some(PendingBrowserLogin {
            flow_id,
            hpke_private_key: Zeroizing::new(identity.private_key),
        });
        (flow_id, identity.public_key)
    }

    /// A password sign-in that waits for the TOTP code.
    async fn waiting_for_totp(state: &DesktopState, export_key: &[u8]) {
        *state.pending_totp_login.lock().await = Some(PendingTotpLogin {
            username: "alice".into(),
            continuation_token: "C0".into(),
            export_key: export_key.to_vec(),
        });
    }

    /// The three requests whose answer issues a session.
    #[derive(Clone, Copy, Debug)]
    enum Issuing {
        Password,
        Totp,
        Browser,
    }

    impl Issuing {
        fn path(self) -> &'static str {
            match self {
                Self::Password => "/auth/signin/finish",
                Self::Totp => "/auth/signin/totp",
                Self::Browser => "/auth/device-authorization/token",
            }
        }
    }

    /// Starts a sign-in whose answer to `kind` issues `T0`.
    async fn signing_in_with(
        server: &SessionServer,
        state: &DesktopState,
        kind: Issuing,
    ) -> tokio::task::JoinHandle<Result<(), UiError>> {
        let state = state.clone();
        match kind {
            Issuing::Password => {
                let export_key = server.register("alice", "pw");
                let answer = encode_msgpack(&password_answer(&export_key)).unwrap();
                server.answer(kind.path(), answer);
                tokio::spawn(async move {
                    password_sign_in(&state, "alice".into(), "pw".into(), None)
                        .await
                        .map(drop)
                })
            }
            Issuing::Totp => {
                let export_key = [1; 64];
                waiting_for_totp(&state, &export_key).await;
                let answer = encode_msgpack(&password_answer(&export_key)).unwrap();
                server.answer(kind.path(), answer);
                tokio::spawn(async move {
                    let code = Some("123456".into());
                    password_sign_in(&state, "alice".into(), "pw".into(), code)
                        .await
                        .map(drop)
                })
            }
            Issuing::Browser => {
                let (flow_id, public_key) = browser_flow(&state).await;
                let answer = encode_msgpack(&browser_answer(flow_id, &public_key)).unwrap();
                server.answer(kind.path(), answer);
                tokio::spawn(async move {
                    poll_browser_login(&state, flow_id.to_string(), "secret".into())
                        .await
                        .map(drop)
                })
            }
        }
    }

    /// The request that issues the session hangs; the user signs out meanwhile.
    async fn signout_ends_a_sign_in_whose_request_hangs(kind: Issuing) {
        let server = SessionServer::start();
        let state = server.state();
        let (mut arrivals, release) = server.hold(kind.path());
        let mut signed_in = signing_in_with(&server, &state, kind).await;
        within_five_seconds("the request", arrivals.recv())
            .await
            .unwrap();

        at_once(sign_out(&state)).await.unwrap();

        assert_code(at_once(&mut signed_in).await.unwrap(), "sign_in_cancelled");
        // The server answers after all, with a session nobody adopts.
        server.release(release);
        server.revokes_exactly(&["T0"]).await;
        server.assert_nothing_kept(&state).await;
    }

    #[tokio::test]
    async fn signout_ends_a_password_signin_that_hangs() {
        signout_ends_a_sign_in_whose_request_hangs(Issuing::Password).await;
    }

    #[tokio::test]
    async fn signout_ends_a_browser_login_poll_that_hangs() {
        signout_ends_a_sign_in_whose_request_hangs(Issuing::Browser).await;
    }

    /// What the server answers to the start of a browser sign-in in the tests below.
    fn browser_start(user_code: &str, verification_uri: &str) -> BrowserLoginStartResponse {
        BrowserLoginStartResponse {
            flow_id: Uuid::new_v4(),
            device_secret: "secret".into(),
            user_code: user_code.into(),
            verification_uri: verification_uri.into(),
            expires_in_seconds: 600,
            poll_interval_seconds: 2,
        }
    }

    /// Starts a browser sign-in against a server that answers `answer`, and returns the
    /// outcome and what was handed to the system's opener.
    async fn start_with(
        answer: &BrowserLoginStartResponse,
    ) -> (
        Result<BrowserLoginStartResponse, UiError>,
        Vec<String>,
        bool,
    ) {
        let server = SessionServer::start();
        server.answer(
            "/auth/device-authorization/start",
            encode_msgpack(answer).unwrap(),
        );
        let state = server.state();
        let opened = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = opened.clone();
        let started = start_browser_login(&state, move |url| {
            record.lock().unwrap().push(url.to_string());
            Ok(())
        })
        .await;
        let pending = state.pending_browser_login.lock().await.is_some();
        let opened = opened.lock().unwrap().clone();
        (started, opened, pending)
    }

    /// The opener of the system takes local programs, shares and any registered scheme:
    /// only the web app's own page of this sign-in is handed to it.
    #[tokio::test]
    async fn a_verification_address_other_than_the_app_page_is_never_opened() {
        for uri in [
            "file:///etc/passwd",
            "smb://evil.example/share",
            "javascript:alert(1)",
            "C:\\Windows\\System32\\calc.exe",
            "\\\\evil.example\\share",
            "http://kamori.example/app?device_code=ABCDEF0123",
            "https://user:pw@kamori.example/app?device_code=ABCDEF0123",
            "https://kamori.example/other?device_code=ABCDEF0123",
            "https://kamori.example/app?device_code=FEDCBA3210",
            "https://kamori.example/app?device_code=ABCDEF0123&next=file:///x",
            "https://kamori.example/app?device_code=ABCDEF0123#elsewhere",
            "https://kamori.example/app",
        ] {
            let (started, opened, pending) = start_with(&browser_start("ABCDEF0123", uri)).await;
            assert_code(started, "browser_login_unreadable");
            assert!(opened.is_empty(), "{uri} was opened");
            assert!(!pending, "{uri} left a flow");
        }
    }

    #[tokio::test]
    async fn the_app_page_of_the_sign_in_is_opened_as_parsed() {
        for (uri, expected) in [
            (
                "https://kamori.example/app?device_code=ABCDEF0123",
                "https://kamori.example/app?device_code=ABCDEF0123",
            ),
            (
                "HTTPS://Kamori.Example:443/app?device_code=ABCDEF0123",
                "https://kamori.example/app?device_code=ABCDEF0123",
            ),
            // A web app on this computer, for development.
            (
                "http://127.0.0.1:4173/app?device_code=ABCDEF0123",
                "http://127.0.0.1:4173/app?device_code=ABCDEF0123",
            ),
        ] {
            let (started, opened, pending) = start_with(&browser_start("ABCDEF0123", uri)).await;
            assert_eq!(started.unwrap().verification_uri, expected);
            assert_eq!(opened, [expected]);
            assert!(pending);
        }
    }

    /// The window names the host of the page next to the code (`LoginPage.svelte`, the
    /// `host` of the address handed back), so a person can tell a page that is not
    /// their Kamori address (C61). The host is the server's own: never the API's, never
    /// dropped, an international name in ASCII and a port only when it is not the
    /// scheme's.
    #[tokio::test]
    async fn the_sign_in_page_shown_keeps_the_servers_host() {
        // What `new URL(verification_uri).host` gives the window.
        fn shown_host(uri: &str) -> String {
            let page = url::Url::parse(uri).unwrap();
            let host = page.host_str().unwrap().to_string();
            match page.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            }
        }
        for (uri, host) in [
            // Another host than the API's (the test server listens on 127.0.0.1).
            (
                "https://web.kamori.example/app?device_code=ABCDEF0123",
                "web.kamori.example",
            ),
            (
                "https://kamori.example:8443/app?device_code=ABCDEF0123",
                "kamori.example:8443",
            ),
            (
                "https://kamori.example:443/app?device_code=ABCDEF0123",
                "kamori.example",
            ),
            (
                "https://камори.example/app?device_code=ABCDEF0123",
                "xn--80aqejkm.example",
            ),
            (
                "http://localhost:5173/app?device_code=ABCDEF0123",
                "localhost:5173",
            ),
        ] {
            let (started, opened, pending) = start_with(&browser_start("ABCDEF0123", uri)).await;
            let started = started.unwrap();
            assert_eq!(shown_host(&started.verification_uri), host, "{uri}");
            // The window names the host of the very page the browser was given.
            assert_eq!(opened, std::slice::from_ref(&started.verification_uri));
            assert!(pending);
        }
    }

    /// The code is shown in the window: only in its own form, never text of the server's.
    #[tokio::test]
    async fn a_user_code_not_of_its_form_is_refused() {
        for code in [
            "ABCD",
            "abcdef0123",
            "ABCDEF01234",
            "Visit evil",
            "ABCDEF012\n",
        ] {
            let uri = format!("https://kamori.example/app?device_code={code}");
            let (started, opened, _) = start_with(&browser_start(code, &uri)).await;
            assert_code(started, "browser_login_unreadable");
            assert!(opened.is_empty());
        }
    }

    /// A server cannot keep the window polling for ever, or every second.
    #[tokio::test]
    async fn the_servers_timing_is_clamped() {
        for ((expires, interval), clamped) in [
            ((86_400, 0), (900, 2)),
            ((600, 1), (600, 2)),
            ((900, 600), (900, 30)),
            ((300, 5), (300, 5)),
        ] {
            let mut answer = browser_start(
                "ABCDEF0123",
                "https://kamori.example/app?device_code=ABCDEF0123",
            );
            answer.expires_in_seconds = expires;
            answer.poll_interval_seconds = interval;
            let started = start_with(&answer).await.0.unwrap();
            assert_eq!(
                (started.expires_in_seconds, started.poll_interval_seconds),
                clamped
            );
        }
    }

    /// A browser flow that starts after the sign-out is not one the user still wants.
    #[tokio::test]
    async fn signout_ends_a_browser_login_start_that_hangs() {
        let server = SessionServer::start();
        let answer = BrowserLoginStartResponse {
            flow_id: Uuid::new_v4(),
            device_secret: "secret".into(),
            user_code: "ABCD".into(),
            verification_uri: "https://portal.kamori.oddbench.org/device".into(),
            expires_in_seconds: 600,
            poll_interval_seconds: 5,
        };
        let path = "/auth/device-authorization/start";
        server.answer(path, encode_msgpack(&answer).unwrap());
        let state = server.state();
        let (mut arrivals, release) = server.hold(path);
        let mut started = {
            let state = state.clone();
            tokio::spawn(async move {
                start_browser_login(&state, |_| panic!("no browser after the sign-out")).await
            })
        };
        at_once(arrivals.recv()).await.unwrap();

        at_once(sign_out(&state)).await.unwrap();

        assert_code(at_once(&mut started).await.unwrap(), "sign_in_cancelled");
        server.release(release);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(state.pending_browser_login.lock().await.is_none());
    }

    #[tokio::test]
    async fn signin_given_up_after_the_server_answered_revokes_the_session() {
        for kind in [Issuing::Password, Issuing::Totp, Issuing::Browser] {
            let server = SessionServer::start();
            let state = server.state();
            let (mut arrivals, release) = server.withhold_body(kind.path());
            let mut signed_in = signing_in_with(&server, &state, kind).await;
            // The status and the headers have arrived; the body is on its way.
            within_five_seconds("the answer", arrivals.recv())
                .await
                .unwrap();

            at_once(sign_out(&state)).await.unwrap();

            let given_up = at_once(&mut signed_in).await.unwrap();
            assert_eq!(given_up.unwrap_err().code, "sign_in_cancelled", "{kind:?}");
            server.release(release);
            server.revokes_exactly(&["T0"]).await;
            server.assert_nothing_kept(&state).await;
        }
    }

    #[tokio::test]
    async fn incomplete_browser_login_answer_revokes_the_session() {
        type Change = fn(&mut BrowserLoginPollResponse, Uuid);
        let cases: [(&str, Change, &[&str]); 5] = [
            // Its access token names the session.
            (
                "no refresh token",
                |answer, _| answer.refresh_token = None,
                &["Bearer A0"],
            ),
            (
                "no access token",
                |answer, _| answer.access_token = None,
                &["T0"],
            ),
            (
                "no enrollment",
                |answer, _| answer.device_enrollment_token = None,
                &["T0"],
            ),
            ("no username", |answer, _| answer.username = None, &["T0"]),
            (
                "master key for another key",
                |answer, flow_id| {
                    let other = CryptoEngine::generate_x25519_keypair().public_key;
                    *answer = browser_answer(flow_id, &other);
                },
                &["T0"],
            ),
        ];
        for (case, change, revoked) in cases {
            let server = SessionServer::start();
            let state = server.state();
            let (flow_id, public_key) = browser_flow(&state).await;
            let mut answer = browser_answer(flow_id, &public_key);
            change(&mut answer, flow_id);
            server.answer(Issuing::Browser.path(), encode_msgpack(&answer).unwrap());

            let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into()).await;

            assert!(polled.is_err(), "{case}");
            server.revokes_exactly(revoked).await;
            server.assert_nothing_kept(&state).await;
        }
    }

    #[tokio::test]
    async fn incomplete_password_login_answer_revokes_the_session() {
        type Change = fn(&mut OpaqueSigninFinishResponse);
        let cases: [(&str, Change, &[&str]); 4] = [
            // Its access token names the session.
            (
                "no refresh token",
                |answer| answer.refresh_token = None,
                &["Bearer A0"],
            ),
            (
                "no enrollment",
                |answer| answer.device_enrollment_token = None,
                &["T0"],
            ),
            (
                "master key for another password",
                |answer| {
                    answer.encrypted_master_key = password_answer(&[2; 64]).encrypted_master_key;
                },
                &["T0"],
            ),
            (
                "no access token and no TOTP step",
                |answer| answer.access_token = None,
                &["T0"],
            ),
        ];
        for (case, change, revoked) in cases {
            let server = SessionServer::start();
            let state = server.state();
            let export_key = [1; 64];
            waiting_for_totp(&state, &export_key).await;
            let mut answer = password_answer(&export_key);
            change(&mut answer);
            server.answer(Issuing::Totp.path(), encode_msgpack(&answer).unwrap());

            let code = Some("123456".into());
            let signed_in = password_sign_in(&state, "alice".into(), "pw".into(), code).await;

            assert!(signed_in.is_err(), "{case}");
            server.revokes_exactly(revoked).await;
            server.assert_nothing_kept(&state).await;
        }

        // The answer to the first step, without a second factor, as well.
        let server = SessionServer::start();
        let state = server.state();
        let export_key = server.register("alice", "pw");
        let mut answer = password_answer(&export_key);
        answer.device_enrollment_token = None;
        server.answer(Issuing::Password.path(), encode_msgpack(&answer).unwrap());

        let signed_in = password_sign_in(&state, "alice".into(), "pw".into(), None).await;

        assert!(
            signed_in.is_err(),
            "the answer to {}",
            Issuing::Password.path()
        );
        server.revokes_exactly(&["T0"]).await;
        server.assert_nothing_kept(&state).await;
    }

    /// The server ends a password step after five minutes or five codes, and then refuses
    /// every code that follows it.
    #[tokio::test]
    async fn a_code_for_an_ended_password_step_goes_to_a_new_one() {
        let server = SessionServer::start();
        let state = server.state();
        let export_key = server.register("alice", "pw");
        waiting_for_totp(&state, &export_key).await;
        let ended = kamori_error("unauthenticated");
        server.fail(Issuing::Totp.path(), "401 Unauthorized", ended);
        let answer = encode_msgpack(&password_answer(&export_key)).unwrap();
        server.answer(Issuing::Password.path(), answer);

        let code = Some("123456".into());
        let signed_in = password_sign_in(&state, "alice".into(), "pw".into(), code).await;

        assert!(signed_in.unwrap().access_token.is_some());
        assert!(state.pending_totp_login.lock().await.is_none());
    }

    /// The phone's core hands reqwest's text to the app, which finds the reason of a
    /// refused code in it (`codeRefusalKey` in `bridge_controller.dart`). reqwest is the
    /// same in both, so an update that changes the text stops here.
    #[tokio::test]
    async fn the_text_of_a_refused_request_is_the_one_the_phone_reads() {
        let server = SessionServer::start();
        let path = Issuing::Totp.path();
        server.fail(path, "423 Locked", kamori_error("two_factor_code_blocked"));
        let url = format!("{}{path}", server.base);
        let state = server.state();
        let answer = state.http().post(&url).body("").send().await;
        let refused = answer.unwrap().error_for_status().unwrap_err();
        assert_eq!(
            refused.to_string(),
            format!("HTTP status client error (423 Locked) for url ({url})")
        );
    }

    #[tokio::test]
    async fn the_window_learns_how_long_codes_are_blocked() {
        let server = SessionServer::start();
        let state = server.state();
        waiting_for_totp(&state, &[1; 64]).await;
        let refuse = |status, code| server.fail(Issuing::Totp.path(), status, kamori_error(code));
        let sign_in = async || {
            let code = Some("123456".into());
            let refused = password_sign_in(&state, "alice".into(), "pw".into(), code).await;
            serde_json::to_value(refused.unwrap_err()).unwrap()
        };

        refuse("423 Locked\r\nRetry-After: 1741", "two_factor_code_blocked");
        let blocked = sign_in().await;
        assert_eq!(blocked["code"], "two_factor_code_blocked");
        assert_eq!(blocked["retry_after_seconds"], 1741);

        refuse("409 Conflict", "two_factor_code_used");
        let used = sign_in().await;
        assert_eq!(used["code"], "two_factor_code_used");
        assert_eq!(used.get("retry_after_seconds"), None);
        // The password step goes on: only the code is refused.
        assert!(state.pending_totp_login.lock().await.is_some());
    }

    /// The task holds requests of the runner and wants the lock of the bridge afterwards.
    #[tokio::test]
    async fn signout_ends_the_sync_task_in_the_middle_of_a_request() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let config = LocalBridgeConfig::new(state.cache_path(), &server.base, "A0")
            .with_sqlite_key(cache_key(&state, true).unwrap().unwrap())
            .with_refresh_token("T0");
        let runner = LocalBridgeRunner::new(config).unwrap();
        *state.bridge.lock().await = Some(runner.clone());
        let (mut arrivals, release) = server.hold("/spaces");
        start_sync_task(&state, runner, true).await;
        at_once(arrivals.recv()).await.unwrap();
        at_once(sign_out(&state)).await.unwrap();
        server.release(release);
        assert!(state.bridge.lock().await.is_none());
        assert!(state.sync_task.lock().await.is_none());
        assert_eq!(*server.revoked.lock().unwrap(), ["T0"]);
        server.assert_signed_out(&state).await;
    }

    // --- The local cache: its key, a cache that cannot be opened, and its reset. ---

    use super::super::{
        common::{cache_key_entry, check_cache},
        session::reset_cache,
    };
    use keyring_core::{Error as KeyringError, mock};

    fn hex(key: &[u8; 32]) -> String {
        key.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// A real cache with `key`, closed again. The keychain is not touched.
    fn write_cache(state: &DesktopState, key: [u8; 32]) {
        std::fs::create_dir_all(state.cache_path().parent().unwrap()).unwrap();
        let config = LocalBridgeConfig::new(state.cache_path(), "http://127.0.0.1:9", "A0")
            .with_sqlite_key(key);
        drop(LocalBridgeRunner::new(config).unwrap());
    }

    fn store_key(state: &DesktopState, value: &str) {
        let entry = cache_key_entry(state.cache_key_account()).unwrap();
        entry.set_password(value).unwrap();
    }

    fn stored_key(state: &DesktopState, account_suffix: &str) -> Option<String> {
        let account = format!("{}{account_suffix}", state.cache_key_account());
        match cache_key_entry(&account).unwrap().get_password() {
            Ok(value) => Some(value),
            Err(KeyringError::NoEntry) => None,
            Err(error) => panic!("{error}"),
        }
    }

    /// The next call to the keychain entry of the cache key fails as a locked keychain does.
    fn fail_next_keychain_call(state: &DesktopState) {
        let entry = cache_key_entry(state.cache_key_account()).unwrap();
        let cred: &mock::Cred = entry.as_any().downcast_ref().unwrap();
        cred.set_error(KeyringError::NoStorageAccess(Box::new(
            std::io::Error::other("synthetic locked keychain"),
        )));
    }

    fn files_of(state: &DesktopState) -> std::collections::BTreeMap<String, Vec<u8>> {
        let folder = state.cache_path().parent().unwrap();
        std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name() != "desktop.lock")
            .map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                (name, std::fs::read(entry.path()).unwrap())
            })
            .collect()
    }

    fn assert_code<T: std::fmt::Debug>(result: Result<T, UiError>, code: &str) {
        let error = result.expect_err("an error");
        assert_eq!(error.code, code, "{error}");
    }

    #[tokio::test]
    async fn existing_cache_without_a_key_is_unreadable_and_no_key_is_created() {
        let (base, seen) = route_server(|_, _| ("500 Internal Server Error", Vec::new()));
        // The main file, or only what is left of it in `-wal`.
        for only_wal in [false, true] {
            let state = DesktopState::for_tests(&base);
            write_cache(&state, [7; 32]);
            if only_wal {
                let path = state.cache_path();
                std::fs::remove_file(path).unwrap();
                let mut wal = path.as_os_str().to_owned();
                wal.push("-wal");
                std::fs::write(wal, b"synthetic wal").unwrap();
            }
            let before = files_of(&state);

            assert_code(restore(&state).await, "cache_unreadable");
            assert_code(check_cache(&state, &base, true), "cache_unreadable");
            let signed_in = password_sign_in(&state, "alice".into(), "pw".into(), None).await;
            assert_code(signed_in, "cache_unreadable");

            assert_eq!(
                stored_key(&state, ""),
                None,
                "no key next to an existing cache"
            );
            assert_eq!(files_of(&state), before);
        }
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn keychain_failure_with_a_cache_offers_no_reset_and_creates_no_key() {
        // Without a key in the keychain, and with the right one.
        for key_stored in [false, true] {
            let state = DesktopState::for_tests("http://127.0.0.1:9");
            write_cache(&state, [7; 32]);
            if key_stored {
                store_key(&state, &hex(&[7; 32]));
            }
            let before = files_of(&state);

            fail_next_keychain_call(&state);
            assert_code(restore(&state).await, "keychain_unavailable");
            fail_next_keychain_call(&state);
            assert_code(
                check_cache(&state, "http://127.0.0.1:9", true),
                "keychain_unavailable",
            );
            fail_next_keychain_call(&state);
            assert_code(reset_cache(&state).await, "keychain_unavailable");

            let expected = key_stored.then(|| hex(&[7; 32]));
            assert_eq!(stored_key(&state, ""), expected);
            assert_eq!(files_of(&state), before);
        }
    }

    #[tokio::test]
    async fn malformed_key_offers_no_reset() {
        let state = DesktopState::for_tests("http://127.0.0.1:9");
        write_cache(&state, [7; 32]);
        store_key(&state, "synthetic-not-a-key");
        let before = files_of(&state);

        assert_code(restore(&state).await, "keychain_unavailable");
        assert_code(
            check_cache(&state, "http://127.0.0.1:9", true),
            "keychain_unavailable",
        );
        assert_code(reset_cache(&state).await, "keychain_unavailable");

        assert_eq!(
            stored_key(&state, "").as_deref(),
            Some("synthetic-not-a-key")
        );
        assert_eq!(files_of(&state), before);
    }

    #[tokio::test]
    async fn reset_with_a_key_present_refuses_a_readable_cache() {
        let state = DesktopState::for_tests("http://127.0.0.1:9");
        write_cache(&state, [7; 32]);
        store_key(&state, &hex(&[7; 32]));
        let before = files_of(&state);

        assert_code(reset_cache(&state).await, "reset_refused");

        assert_eq!(stored_key(&state, ""), Some(hex(&[7; 32])));
        assert_eq!(files_of(&state), before);
        check_cache(&state, "http://127.0.0.1:9", true).unwrap();
    }

    #[tokio::test]
    async fn reset_is_refused_while_signed_in() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let config = LocalBridgeConfig::new(state.cache_path(), &server.base, "A0")
            .with_sqlite_key(cache_key(&state, true).unwrap().unwrap())
            .with_refresh_token("T0");
        *state.bridge.lock().await = Some(LocalBridgeRunner::new(config).unwrap());
        // Even a key that does not open the cache changes nothing while signed in.
        let key = stored_key(&state, "").unwrap();
        store_key(&state, &hex(&[8; 32]));

        assert_code(reset_cache(&state).await, "signed_in");
        // Signed in without a runner as well.
        state.bridge.lock().await.take();
        assert_code(reset_cache(&state).await, "signed_in");

        assert!(state.cache_path().exists());
        let folder = std::fs::read_dir(state.cache_path().parent().unwrap()).unwrap();
        for entry in folder {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(!name.contains(".unreadable-"), "{name}");
        }
        assert_eq!(stored_key(&state, ""), Some(hex(&[8; 32])));
        assert_ne!(key, hex(&[8; 32]));
    }

    #[tokio::test]
    async fn second_instance_cannot_reset_the_cache() {
        let first = DesktopState::for_tests("http://127.0.0.1:9");
        write_cache(&first, [7; 32]);
        let before = files_of(&first);
        let second = DesktopState::new(
            "http://127.0.0.1:9",
            first.cache_path(),
            first.cache_key_account(),
        )
        .unwrap();

        assert_code(reset_cache(&second).await, "already_running");
        assert_code(restore(&second).await, "already_running");
        assert_code(
            check_cache(&second, "http://127.0.0.1:9", true),
            "already_running",
        );
        let signed_in = password_sign_in(&second, "alice".into(), "pw".into(), None).await;
        assert_code(signed_in, "already_running");
        // Nor may it end the session or forget the service of the first one.
        assert_code(sign_out(&second).await, "already_running");
        let configured = super::super::window::configure(&second, "http://127.0.0.1:10").await;
        assert_code(configured, "already_running");

        assert_eq!(files_of(&first), before);
        assert_eq!(stored_key(&first, ""), None);
        // The first one still may.
        assert_code(restore(&first).await, "cache_unreadable");
    }

    #[tokio::test]
    async fn reset_sets_the_cache_aside_and_a_new_sign_in_works() {
        // A key that does not open the cache; no key at all (it was lost); and no key
        // with only what is left of the cache in `-wal` and `-shm`.
        for case in ["wrong key", "no key", "only wal"] {
            let server = SessionServer::start();
            let state = server.state();
            write_cache(&state, [7; 32]);
            if case == "wrong key" {
                store_key(&state, &hex(&[8; 32]));
            }
            if case == "only wal" {
                let path = state.cache_path();
                std::fs::remove_file(path).unwrap();
                for (ending, bytes) in [("-wal", b"synthetic wal"), ("-shm", b"synthetic shm")] {
                    let mut file = path.as_os_str().to_owned();
                    file.push(ending);
                    std::fs::write(file, bytes).unwrap();
                }
            }
            let before = files_of(&state);
            assert_code(restore(&state).await, "cache_unreadable");

            let aside = reset_cache(&state).await.unwrap();
            assert!(!aside.key_not_kept, "{case}");
            assert!(
                aside.suffix.starts_with(".unreadable-"),
                "{case}: {}",
                aside.suffix
            );
            // Nothing was deleted: every file is there under the suffix, unchanged.
            let renamed = before
                .into_iter()
                .map(|(name, bytes)| (format!("{name}{}", aside.suffix), bytes))
                .collect::<std::collections::BTreeMap<_, _>>();
            assert!(!renamed.is_empty());
            assert_eq!(files_of(&state), renamed, "{case}");
            // The old key, if there was one, is kept under the same suffix.
            let kept = (case == "wrong key").then(|| hex(&[8; 32]));
            assert_eq!(stored_key(&state, &aside.suffix), kept, "{case}");
            assert_eq!(stored_key(&state, ""), None, "{case}");

            check_cache(&state, &server.base, true).unwrap();
            server.sign_in(&state, "alice", "T0").await;
            assert!(state.cache_path().exists());
            assert!(stored_key(&state, "").is_some());
            end_the_process(&state).await;
            assert!(at_once(restore(&state)).await.unwrap(), "{case}");
        }
    }

    /// Once the files are renamed the reset has happened, also when the keychain then
    /// refuses to store the key under the new name.
    #[tokio::test]
    async fn reset_whose_key_was_not_kept_reports_the_files_set_aside() {
        let state = DesktopState::for_tests("http://127.0.0.1:9");
        write_cache(&state, [7; 32]);
        store_key(&state, &hex(&[8; 32]));
        // The suffix is the time of the reset: every name it can have in the next seconds.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        for millis in now..now + 3000 {
            let account = format!("{}.unreadable-{millis}", state.cache_key_account());
            let entry = cache_key_entry(&account).unwrap();
            let cred: &mock::Cred = entry.as_any().downcast_ref().unwrap();
            cred.set_error(KeyringError::NoStorageAccess(Box::new(
                std::io::Error::other("synthetic refused write"),
            )));
        }

        let aside = reset_cache(&state).await.expect("the files were set aside");
        assert!(aside.key_not_kept);
        assert!(!state.cache_path().exists());
        let mut moved = state.cache_path().as_os_str().to_owned();
        moved.push(&aside.suffix);
        assert!(std::path::Path::new(&moved).exists());
        // The key stays the current one, and still opens the old data.
        assert_eq!(stored_key(&state, ""), Some(hex(&[8; 32])));
        assert_eq!(stored_key(&state, &aside.suffix), None);
    }

    /// A folder that cannot be looked into is not an empty one.
    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_folder_is_no_reason_for_a_new_key() {
        use std::os::unix::fs::PermissionsExt;
        let state = DesktopState::for_tests("http://127.0.0.1:9");
        write_cache(&state, [7; 32]);
        let folder = state.cache_path().parent().unwrap().to_path_buf();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&folder).is_ok() {
            // Root reads every folder: nothing to test here.
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!("skipped: the folder stays readable without permissions (root)");
            return;
        }
        let checked = check_cache(&state, "http://127.0.0.1:9", true);
        let restored = restore(&state).await;
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_code(checked, "cache_unavailable");
        assert_code(restored, "cache_unavailable");
        assert_eq!(stored_key(&state, ""), None);
        assert!(state.cache_path().exists());
    }

    /// Only another Kamori is "already open". A folder that cannot hold the lock makes
    /// the cache unusable, and says so.
    #[tokio::test]
    async fn instance_lock_failure_is_reported_as_an_unusable_folder() {
        let blocker = std::env::temp_dir().join(format!("kamori-not-a-folder-{}", Uuid::new_v4()));
        std::fs::write(&blocker, b"a file where the folder should be").unwrap();
        let path = blocker.join(".kamori/local-cache.sqlite3");
        let state =
            DesktopState::new("http://127.0.0.1:9", &path, "local-cache-key-test-blocked").unwrap();

        assert_code(restore(&state).await, "cache_unavailable");
        assert_code(reset_cache(&state).await, "cache_unavailable");
        assert_eq!(stored_key(&state, ""), None);
        std::fs::remove_file(blocker).unwrap();
    }

    #[tokio::test]
    async fn cache_error_at_sign_in_leaves_no_server_session() {
        let (base, seen) = route_server(|_, _| ("500 Internal Server Error", Vec::new()));
        let state = DesktopState::for_tests(&base);
        write_cache(&state, [7; 32]);

        let signed_in = password_sign_in(&state, "alice".into(), "pw".into(), None).await;
        assert_code(signed_in, "cache_unreadable");
        // The second step after TOTP asks the server as well.
        *state.pending_totp_login.lock().await = Some(PendingTotpLogin {
            username: "alice".into(),
            continuation_token: "synthetic".into(),
            export_key: vec![1; 64],
        });
        let continued =
            password_sign_in(&state, "alice".into(), "pw".into(), Some("123456".into())).await;
        assert_code(continued, "cache_unreadable");
        let started = start_browser_login(&state, |_| panic!("no browser")).await;
        assert_code(started, "cache_unreadable");
        *state.pending_browser_login.lock().await = Some(PendingBrowserLogin {
            flow_id: Uuid::new_v4(),
            hpke_private_key: Zeroizing::new([42; 32]),
        });
        let flow = state
            .pending_browser_login
            .lock()
            .await
            .as_ref()
            .unwrap()
            .flow_id;
        let polled = poll_browser_login(&state, flow.to_string(), "secret".into()).await;
        assert_code(polled, "cache_unreadable");

        assert!(
            seen.lock().unwrap().is_empty(),
            "{:?}",
            seen.lock().unwrap()
        );
        assert_eq!(stored_key(&state, ""), None);
    }

    #[tokio::test]
    async fn totp_required_has_its_own_code() {
        let (base, _) = route_server(|_, _| ("500 Internal Server Error", Vec::new()));
        let state = DesktopState::for_tests(&base);
        let response = OpaqueSigninFinishResponse {
            access_token: None,
            refresh_token: None,
            refresh_token_id: None,
            totp_verified: false,
            encrypted_master_key: Vec::new(),
            public_key_bundle: Vec::new(),
            totp_continuation_token: Some("continue".into()),
            device_enrollment_token: None,
        };
        let session = IssuedSession::new(state.http().clone(), &base, None, None);
        let login = DesktopOpaqueLogin {
            issued: Issued {
                answer: response,
                session,
            },
            export_key: vec![1; 64],
        };
        let mut attempt = state.session_changes.begin_sign_in();
        assert_code(
            finish_password_login(&state, &mut attempt, "alice".into(), &base, login).await,
            "totp_required",
        );
        assert!(state.pending_totp_login.lock().await.is_some());
    }

    // --- Timeouts, and codes that survive a server session already issued. ---

    /// Accepts connections and never answers. The sockets stay open: a dropped one would
    /// end a request without any timeout.
    fn silent_server() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream.unwrap());
            }
        });
        base
    }

    /// The tests wait for a second; the real client waits for twenty.
    fn short_client() -> reqwest::Client {
        // Only a test builds a client of its own, to shorten the timeouts.
        #[allow(clippy::disallowed_methods)]
        reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(1))
            .timeout(std::time::Duration::from_secs(1))
            .build()
            .unwrap()
    }

    /// Fails the test, instead of hanging it, when a request has no timeout.
    async fn within_five_seconds<T>(what: &str, future: impl Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(5), future)
            .await
            .unwrap_or_else(|_| panic!("{what}: no timeout"))
    }

    #[tokio::test]
    async fn every_request_has_a_timeout() {
        let base = silent_server();
        let state = DesktopState::for_tests_with_http(&base, short_client());

        let signed_in = password_sign_in(&state, "alice".into(), "pw".into(), None);
        assert_code(
            within_five_seconds("password sign-in", signed_in).await,
            "unavailable",
        );

        let started = start_browser_login(&state, |_| panic!("no browser"));
        assert_code(
            within_five_seconds("browser sign-in start", started).await,
            "unavailable",
        );

        let flow_id = Uuid::new_v4();
        *state.pending_browser_login.lock().await = Some(PendingBrowserLogin {
            flow_id,
            hpke_private_key: Zeroizing::new([42; 32]),
        });
        // A poll without an answer is no failure of the sign-in: the window asks again.
        let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into());
        let polled = within_five_seconds("browser sign-in poll", polled).await;
        assert_eq!(polled.unwrap().status, "retry");

        // Creating a space needs the session's runner, whose requests have the timeouts
        // of `cloud_http_client()` in core. Without one nothing is sent.
        let signed_out_state = DesktopState::for_tests_with_http(&base, short_client());
        store_account_master_key_secure(&base, "alice", &[21; 32]).unwrap();
        signed_out_state.set_username(Some("alice".into())).await;
        let created = super::super::collections::create_space(&signed_out_state, "Family".into());
        assert_code(
            within_five_seconds("create space", created).await,
            "session_ended",
        );

        // Signing out waits for this request before it erases anything.
        let revoked = revoke_refresh_session(state.http(), &base, "T0");
        assert_code(within_five_seconds("revoke", revoked).await, "unavailable");
    }

    #[tokio::test]
    async fn keychain_failure_while_adopting_a_session_keeps_its_code() {
        let server = SessionServer::start();
        let state = server.state();
        fail_next_keychain_call(&state);
        let session = NewSession {
            base: &server.base,
            username: "alice",
            access_token: "A0",
            refresh_token: "T0",
            enrollment_token: "E0",
            master_key: &[21; 32],
        };

        let error = sign_in_with(&state, session).await.unwrap_err();

        assert_eq!(error.code, "keychain_unavailable", "{error}");
        // No session is kept, here or at the server.
        assert!(state.require_access_token().await.is_err());
        assert_eq!(state.refresh_token().await, None);
        assert_eq!(*server.revoked.lock().unwrap(), ["T0"]);
    }

    #[tokio::test]
    async fn refused_browser_sign_in_is_not_an_ended_session() {
        let (base, _) = route_server(|_, _| {
            let body = rmp_serde::to_vec_named(&serde_json::json!({
                "code": "unauthenticated", "message": "expired", "request_id": "r1",
            }))
            .unwrap();
            ("401 Unauthorized", body)
        });
        let state = DesktopState::for_tests(&base);

        let started = start_browser_login(&state, |_| panic!("no browser")).await;
        assert_code(started, "unauthenticated");

        let flow_id = Uuid::new_v4();
        *state.pending_browser_login.lock().await = Some(PendingBrowserLogin {
            flow_id,
            hpke_private_key: Zeroizing::new([42; 32]),
        });
        let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into()).await;
        assert_code(polled, "unauthenticated");
    }

    // --- One runner for the whole session. ---

    use super::super::{
        bridge::{connection_info, rotate_dav, run_sync, start_listener, stop_listener},
        collections::create_space,
        common::{load_or_create_device_secrets, stored_cache_key},
    };
    use kamori_engine::{RefreshCredentialStore, SpaceRecord};
    use kamori_pim::{PimResourceKind, PimValue};

    async fn the_runner(state: &DesktopState) -> LocalBridgeRunner {
        let runner = state.bridge.lock().await.clone();
        runner.expect("signed in, the session has its runner")
    }

    async fn queue_an_edit(runner: &LocalBridgeRunner, space_id: Uuid) {
        let fields = std::collections::BTreeMap::from([(
            "title".to_string(),
            PimValue::Text("Milk".into()),
        )]);
        runner
            .upsert_pim_item(space_id, Uuid::new_v4(), PimResourceKind::Task, fields)
            .await
            .unwrap();
    }

    /// The cache opened as alice's: her remembered spaces, and how many of her edits
    /// wait to be sent.
    async fn kept_for_alice(state: &DesktopState, base: &str) -> (Vec<SpaceRecord>, u32) {
        let key = stored_cache_key(state).unwrap().unwrap();
        // The sign-out erased the scope of her session; this one only reads.
        RefreshCredentialStore::start_session(state.cache_path(), key, base, "alice", "A9", "T9")
            .unwrap();
        let identity = load_or_create_device_secrets(base, "alice")
            .unwrap()
            .bridge_identity();
        let config = LocalBridgeConfig::new(state.cache_path(), base, "A9")
            .with_sqlite_key(key)
            .with_device_identity(identity);
        let runner = LocalBridgeRunner::new(config).unwrap();
        let spaces = runner.remembered_spaces().await.unwrap();
        let statuses = runner.space_statuses().await.unwrap();
        (spaces, statuses.iter().map(|status| status.pending).sum())
    }

    #[tokio::test]
    async fn sync_runs_without_the_dav_server() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let space = create_space(&state, "Family".into()).await.unwrap();
        let runner = the_runner(&state).await;
        assert!(!runner.is_running().await);

        queue_an_edit(&runner, Uuid::parse_str(&space.id).unwrap()).await;
        at_once(run_sync(&state)).await.unwrap();

        assert_eq!(server.count_exactly("POST /operations"), 1);
        assert!(!runner.is_running().await, "the listener was never needed");
        assert!(!state.snapshot().await.server.running);
    }

    #[tokio::test]
    async fn restore_starts_the_listener_that_was_on() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        start_listener(&state).await.unwrap();

        let state = server.restart(state).await;
        assert!(at_once(restore(&state)).await.unwrap());

        assert!(
            state.snapshot().await.server.running,
            "the listener that was on runs again"
        );
        let address = the_runner(&state).await.local_addr().await.unwrap();
        std::net::TcpStream::connect(address).expect("DAV apps reach it");
    }

    #[tokio::test]
    async fn stopped_listener_stays_stopped_after_restore() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        start_listener(&state).await.unwrap();
        stop_listener(&state).await.unwrap();
        // Only the listener stops: the session and its sync go on.
        assert!(!the_runner(&state).await.is_running().await);

        let state = server.restart(state).await;
        assert!(at_once(restore(&state)).await.unwrap());

        assert!(!the_runner(&state).await.is_running().await);
        assert!(!state.snapshot().await.server.running);
    }

    #[tokio::test]
    async fn rotated_dav_password_reaches_the_running_listener() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        start_listener(&state).await.unwrap();
        let before = connection_info(&state).await.unwrap();

        let after = rotate_dav(&state).await.unwrap();

        assert_ne!(before.password, after.password);
        let runner = the_runner(&state).await;
        assert!(runner.is_running().await);
        let address = runner.local_addr().await.unwrap();
        let http = cloud_http_client().unwrap();
        let status = |username: String, password: String| {
            let http = http.clone();
            async move {
                http.request(
                    reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
                    format!("http://{address}/"),
                )
                .basic_auth(username, Some(password))
                .header("Depth", "0")
                .send()
                .await
                .unwrap()
                .status()
            }
        };
        assert_eq!(
            status(before.username, before.password).await,
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_ne!(
            status(after.username, after.password).await,
            reqwest::StatusCode::UNAUTHORIZED
        );
    }

    /// A space whose role the server does not name as one that writes is read-only.
    #[tokio::test]
    async fn space_roles_from_the_server_are_remembered() {
        let server = SessionServer::start();
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let roles = [
            ("owner", false),
            ("editor", false),
            ("reader", true),
            ("auditor", true),
            ("", true),
        ];
        let mut expected = std::collections::BTreeMap::new();
        for (number, (role, read_only)) in roles.into_iter().enumerate() {
            let key = [40 + number as u8; 32];
            let space_id = Uuid::new_v4();
            let package = DeviceKeyPackage {
                device_id: secrets.device_id,
                key_epoch: 1,
                encrypted_key_package: rmp_serde::to_vec_named(
                    &CryptoEngine::encrypt_group_key_for_peer(&key, &secrets.hpke_public_key)
                        .unwrap(),
                )
                .unwrap(),
            };
            server.spaces.lock().unwrap().push(SpaceSummary {
                space_id,
                role: role.into(),
                key_epoch: 1,
                history_start_seq: 0,
                current_state_start_seq: 0,
                encrypted_metadata: secret_vault::encrypt(
                    &key,
                    &rmp_serde::to_vec_named(&serde_json::json!({"name": role})).unwrap(),
                )
                .unwrap(),
                device_key_packages: vec![package],
            });
            expected.insert(space_id, read_only);
        }
        let state = server.state();

        server.sign_in(&state, "alice", "T0").await;

        let remembered = the_runner(&state).await.remembered_spaces().await.unwrap();
        let remembered = remembered
            .iter()
            .map(|space| (space.space_id, space.read_only))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(remembered, expected);
    }

    #[tokio::test]
    async fn sign_out_forgets_spaces_and_keeps_the_queue() {
        // Without a runner: the app has started again, and nothing has restored the
        // session (or a restore gave up). The session is only in the keychain and the cache.
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let state = server.restart(state).await;
        let key = stored_cache_key(&state).unwrap().unwrap();
        let identity = load_or_create_device_secrets(&server.base, "alice")
            .unwrap()
            .bridge_identity();
        let config = LocalBridgeConfig::new(state.cache_path(), &server.base, "A0")
            .with_sqlite_key(key)
            .with_device_identity(identity);
        let earlier = LocalBridgeRunner::new(config).unwrap();
        let space_id = Uuid::new_v4();
        let space = SpaceRecord {
            space_id,
            name: "Family".into(),
            key_epoch: 1,
            cmk: [5; 32],
            sync_start_seq: 0,
            read_only: false,
        };
        earlier.remember_space(space).await.unwrap();
        queue_an_edit(&earlier, space_id).await;
        drop(earlier);
        assert!(state.bridge.lock().await.is_none());

        let signed_out = sign_out(&state).await.unwrap();

        assert_eq!(signed_out.warning, None);
        let (spaces, pending) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "without a runner: {spaces:?}");
        assert_eq!(pending, 1, "without a runner");

        // With the runner of the session.
        let server = SessionServer::start();
        server
            .operations_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let created = create_space(&state, "Family".into()).await.unwrap();
        let runner = the_runner(&state).await;
        assert_eq!(runner.remembered_spaces().await.unwrap().len(), 1);
        queue_an_edit(&runner, Uuid::parse_str(&created.id).unwrap()).await;
        drop(runner);

        let signed_out = sign_out(&state).await.unwrap();

        assert_eq!(signed_out.warning, None);
        let (spaces, pending) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "with a runner: {spaces:?}");
        assert_eq!(pending, 1, "with a runner");
    }

    /// A space someone shared with alice in `role`, with a key package for this device.
    fn shared_space(
        secrets: &DesktopDeviceSecrets,
        role: &str,
        key: [u8; 32],
    ) -> (Uuid, SpaceSummary) {
        let space_id = Uuid::new_v4();
        let package = DeviceKeyPackage {
            device_id: secrets.device_id,
            key_epoch: 1,
            encrypted_key_package: rmp_serde::to_vec_named(
                &CryptoEngine::encrypt_group_key_for_peer(&key, &secrets.hpke_public_key).unwrap(),
            )
            .unwrap(),
        };
        let summary = SpaceSummary {
            space_id,
            role: role.into(),
            key_epoch: 1,
            history_start_seq: 0,
            current_state_start_seq: 0,
            encrypted_metadata: secret_vault::encrypt(
                &key,
                &rmp_serde::to_vec_named(&serde_json::json!({"name": role})).unwrap(),
            )
            .unwrap(),
            device_key_packages: vec![package],
        };
        (space_id, summary)
    }

    /// Once a sign-out has begun, no DAV app reaches the listener: the remembered roles
    /// are forgotten afterwards, and a space without one would count as writable.
    #[tokio::test]
    async fn sign_out_stops_the_listener_before_it_forgets_the_spaces() {
        let server = SessionServer::start();
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let (space_id, summary) = shared_space(&secrets, "reader", [44; 32]);
        server.spaces.lock().unwrap().push(summary);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        start_listener(&state).await.unwrap();
        let dav = connection_info(&state).await.unwrap();
        let address = the_runner(&state).await.local_addr().await.unwrap();
        let (mut arrivals, release) = server.hold("/auth/logout");

        let signed_out = signing_out(&state);
        at_once(arrivals.recv()).await.unwrap();
        let put = cloud_http_client()
            .unwrap()
            .put(format!("http://{address}/caldav/{space_id}/milk.ics"))
            .basic_auth(dav.username, Some(dav.password))
            .header(reqwest::header::CONTENT_TYPE, "text/calendar")
            .body("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:milk\r\nSUMMARY:Milk\r\nEND:VTODO\r\nEND:VCALENDAR\r\n")
            .send()
            .await;
        server.release(release);
        at_once(signed_out).await.unwrap().unwrap();

        assert!(
            put.is_err(),
            "the listener still answered during the sign-out: {:?}",
            put.map(|response| response.status())
        );
        let (spaces, pending) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "{spaces:?}");
        assert_eq!(pending, 0);
    }

    /// The spaces of the session as a reader of the cache finds them: one that neither
    /// sends nor writes, as a sign-out of an ended session opens it.
    async fn remembered_now(state: &DesktopState, base: &str) -> Vec<SpaceRecord> {
        let key = stored_cache_key(state).unwrap().unwrap();
        let config =
            LocalBridgeConfig::new(state.cache_path(), base, "reader").with_sqlite_key(key);
        let reader = LocalBridgeRunner::new(config).unwrap();
        reader.remembered_spaces().await.unwrap()
    }

    /// The server may take 20 s to revoke the session. Kamori quit meanwhile must not
    /// leave the spaces of the account, with their keys, in the cache.
    #[tokio::test]
    async fn signout_forgets_the_spaces_before_the_server_answers() {
        let server = SessionServer::start();
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let (_, summary) = shared_space(&secrets, "editor", [47; 32]);
        server.spaces.lock().unwrap().push(summary);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        assert_eq!(remembered_now(&state, &server.base).await.len(), 1);
        let (mut arrivals, release) = server.hold("/auth/logout");

        let signed_out = signing_out(&state);
        at_once(arrivals.recv()).await.unwrap();

        let spaces = remembered_now(&state, &server.base).await;
        assert!(spaces.is_empty(), "kept during the revoke: {spaces:?}");
        server.release(release);
        let signed_out = at_once(signed_out).await.unwrap().unwrap();
        assert!(signed_out.server_session_revoked);
        assert_eq!(signed_out.warning, None);
        let (spaces, _) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "alice's rows: {spaces:?}");
        server.revokes_exactly(&["T0"]).await;
    }

    /// Two updates of the spaces at once: the one that asked first ends last. Every
    /// space the runner knows is still remembered, with the server's current role.
    #[tokio::test]
    async fn an_older_update_of_the_spaces_does_not_forget_a_newer_space() {
        let server = SessionServer::start();
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        // The first update has its list, without the space, and waits for the rest.
        let (mut arrivals, release) = server.hold("/spaces/recovery-key-packages");
        let older = {
            let state = state.clone();
            tokio::spawn(async move { run_sync(&state).await })
        };
        at_once(arrivals.recv()).await.unwrap();
        // Now the space is shared, and a second update finds it.
        let (space_id, summary) = shared_space(&secrets, "reader", [45; 32]);
        server.spaces.lock().unwrap().push(summary);
        *server.held.lock().unwrap() = None;
        let mut newer = {
            let state = state.clone();
            tokio::spawn(async move { run_sync(&state).await })
        };
        // It may finish now, or wait for the older one.
        let early = tokio::time::timeout(std::time::Duration::from_millis(300), &mut newer).await;
        drop(release);
        at_once(older).await.unwrap().unwrap();
        match early {
            Ok(finished) => finished.unwrap().unwrap(),
            Err(_) => at_once(newer).await.unwrap().unwrap(),
        };

        let runner = the_runner(&state).await;
        let remembered = runner
            .remembered_spaces()
            .await
            .unwrap()
            .iter()
            .map(|space| (space.space_id, space.read_only))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            remembered,
            std::collections::BTreeMap::from([(space_id, true)])
        );
        for status in runner.space_statuses().await.unwrap() {
            assert!(
                !status.available || remembered.contains_key(&status.space_id),
                "{} has a key but no remembered role",
                status.space_id
            );
        }
        assert!(
            state
                .collections
                .read()
                .await
                .contains_key(&space_id.to_string())
        );
    }

    // --- Starting without a network, and temporary faults. ---

    use super::super::common::{
        device_secrets_stored, fail_next_account_master_key_call, forget_account_master_key,
        forget_device_secrets,
    };
    use kamori_engine::SyncStopReason;

    /// What Kamori answers to a request whose session has ended.
    fn ended_answer() -> Vec<u8> {
        rmp_serde::to_vec_named(&serde_json::json!({
            "code": "unauthenticated", "message": "the session has ended", "request_id": "r1",
        }))
        .unwrap()
    }

    /// A task to do, as DAV apps send it.
    fn todo(uid: &str, summary: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:{uid}\r\nSUMMARY:{summary}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
        )
    }

    /// A request of a DAV app to the listener of the session.
    async fn dav_request(
        state: &DesktopState,
        method: &str,
        path: &str,
        body: Option<String>,
    ) -> (reqwest::StatusCode, String) {
        let dav = connection_info(state).await.unwrap();
        let address = the_runner(state).await.local_addr().await;
        let address = address.expect("the listener runs");
        let mut request = cloud_http_client()
            .unwrap()
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("http://{address}{path}"),
            )
            .basic_auth(dav.username, Some(dav.password));
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "text/calendar")
                .body(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.text().await.unwrap())
    }

    async fn pending_edits(state: &DesktopState) -> u32 {
        let statuses = the_runner(state).await.space_statuses().await.unwrap();
        statuses.iter().map(|status| status.pending).sum()
    }

    /// Waits until the sign-out that the session began by itself is complete.
    async fn signed_out_by_itself(server: &SessionServer, state: &DesktopState) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let snapshot = state.snapshot().await;
            let done = !snapshot.signed_in
                && state.username().await.is_none()
                && load_session_username_secure(&server.base)
                    .unwrap()
                    .is_none()
                && snapshot.sync_problem.as_deref() == Some("session_ended");
            if done {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the session did not sign out: {snapshot:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        server.assert_signed_out(state).await;
    }

    /// Waits until the sync in the background reports `code`.
    async fn background_sync_reports(state: &DesktopState, code: &str, limit: u64) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(limit);
        while state.snapshot().await.sync_problem.as_deref() != Some(code) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the background sync did not report {code}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn startup_without_a_network_keeps_the_session_and_serves_the_cache() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let space = create_space(&state, "Family".into()).await.unwrap();
        start_listener(&state).await.unwrap();
        let milk = format!("/caldav/{}/milk.ics", space.id);
        let put = dav_request(&state, "PUT", &milk, Some(todo("milk", "Milk"))).await;
        assert_eq!(put.0, reqwest::StatusCode::CREATED);
        at_once(run_sync(&state)).await.unwrap();
        assert_eq!(pending_edits(&state).await, 0);
        stop_listener(&state).await.unwrap();

        server.reach.go_away();
        server.expire("A0");
        let state = server.restart(state).await;
        assert!(at_once(restore(&state)).await.unwrap());

        let snapshot = state.snapshot().await;
        assert!(snapshot.signed_in);
        assert_eq!(snapshot.collections_total, 1);
        // Every cycle tries the refresh again, and stops for the network, not the session.
        for _ in 0..2 {
            assert_code(at_once(run_sync(&state)).await, "offline");
        }
        let snapshot = state.snapshot().await;
        assert!(snapshot.signed_in);
        assert_eq!(snapshot.sync_problem.as_deref(), Some("offline"));

        at_once(start_listener(&state)).await.unwrap();
        let info = connection_info(&state).await.unwrap();
        assert_eq!(info.collections.len(), 1);
        let calendar = format!("/caldav/{}/", space.id);
        assert!(info.collections[0].calendar_url.ends_with(&calendar));
        let (status, body) = dav_request(&state, "GET", &milk, None).await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert!(body.contains("SUMMARY:Milk"), "{body}");
        let bread = format!("/caldav/{}/bread.ics", space.id);
        let put = dav_request(&state, "PUT", &bread, Some(todo("bread", "Bread"))).await;
        assert_eq!(put.0, reqwest::StatusCode::CREATED);
        assert_eq!(pending_edits(&state).await, 1);
        let sent = server.count_exactly("POST /operations");

        server.reach.come_back();
        at_once(run_sync(&state)).await.unwrap();

        assert_eq!(pending_edits(&state).await, 0);
        // A push of another task may try the expired token first and be refused.
        assert!(server.count_exactly("POST /operations") > sent);
        assert_eq!(state.snapshot().await.sync_problem, None);
        let stored = load_refresh_credential_secure(&server.base).unwrap();
        assert_ne!(
            stored.unwrap().0,
            "T0",
            "the token was refreshed when the server came back"
        );
    }

    /// The cache has no token of the session any more, only its key is left: the runner
    /// begins with the refresh token alone.
    #[tokio::test]
    async fn startup_without_a_network_or_a_cached_token_tries_the_refresh_in_every_cycle() {
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        for ending in ["", "-wal", "-shm"] {
            let file = format!("{}{ending}", state.cache_path().display());
            let _ = std::fs::remove_file(file);
        }
        server.reach.go_away();
        let state = server.restart(state).await;

        assert!(at_once(restore(&state)).await.unwrap());
        assert_eq!(the_runner(&state).await.current_access_token().await, "");
        for _ in 0..2 {
            assert_code(at_once(run_sync(&state)).await, "offline");
        }
        assert!(state.snapshot().await.signed_in);

        server.reach.come_back();
        at_once(run_sync(&state)).await.unwrap();
        assert_eq!(server.count("/auth/refresh"), 1);
        let stored = load_refresh_credential_secure(&server.base).unwrap();
        assert_eq!(stored.unwrap().0, "T1");
    }

    #[tokio::test]
    async fn startup_without_a_device_identity_asks_to_sign_in() {
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        forget_device_secrets(&server.base, "alice");
        let state = server.restart(state).await;

        assert_code(at_once(restore(&state)).await, "session_ended");

        assert!(
            !device_secrets_stored(&server.base, "alice"),
            "a new device identity was created"
        );
        assert!(state.bridge.lock().await.is_none());
        server.assert_signed_out(&state).await;
    }

    /// Without the account key the spaces cannot be updated, and restarting does not bring
    /// it back: only a sign-in does.
    #[tokio::test]
    async fn startup_without_the_account_key_asks_to_sign_in() {
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        forget_account_master_key(&server.base, "alice");
        let state = server.restart(state).await;

        assert_code(at_once(restore(&state)).await, "session_ended");

        assert!(state.bridge.lock().await.is_none());
        server.assert_signed_out(&state).await;
        server.revokes_exactly(&["T0"]).await;
    }

    /// The keychain lost the account key while the session runs: the next update of the
    /// spaces ends the session, as the server would.
    #[tokio::test]
    async fn account_key_lost_in_a_session_signs_it_out() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        forget_account_master_key(&server.base, "alice");

        assert_code(at_once(run_sync(&state)).await, "session_ended");

        signed_out_by_itself(&server, &state).await;
    }

    /// The spaces that the server listed arrive after the user signed out: nothing of
    /// them is stored, neither in memory nor in the keychain nor in the cache.
    #[tokio::test]
    async fn signout_during_a_space_update_leaves_nothing_of_it() {
        let server = SessionServer::start();
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let (_, summary) = shared_space(&secrets, "editor", [46; 32]);
        server.spaces.lock().unwrap().push(summary);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (arrived, at_commit) = tokio::sync::oneshot::channel();
        let (go_on, waiting) = tokio::sync::oneshot::channel();
        *state.before_space_commit.lock().unwrap() = Some((arrived, waiting));
        let syncing = {
            let state = state.clone();
            tokio::spawn(async move { run_sync(&state).await })
        };
        at_once(at_commit).await.unwrap();

        at_once(sign_out(&state)).await.unwrap();
        go_on.send(()).unwrap();
        let _ = at_once(syncing).await.unwrap();

        assert_eq!(state.username().await, None);
        assert!(state.collections.read().await.is_empty());
        assert!(state.device_identity.read().await.is_none());
        assert!(state.dav_credentials.read().await.is_none());
        server.assert_signed_out(&state).await;
        // The scope of the session is gone, so rows written now would have no account.
        let key = stored_cache_key(&state).unwrap().unwrap();
        let config =
            LocalBridgeConfig::new(state.cache_path(), &server.base, "A9").with_sqlite_key(key);
        let without_account = LocalBridgeRunner::new(config).unwrap();
        let spaces = without_account.remembered_spaces().await.unwrap();
        assert!(spaces.is_empty(), "rows without an account: {spaces:?}");
        drop(without_account);
        let (spaces, _) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "alice's rows: {spaces:?}");
    }

    /// The server created the space, and the user signed out before it was stored: the
    /// next sign-in finds it in the server's list.
    #[tokio::test]
    async fn signout_during_a_space_creation_leaves_nothing_of_it() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (arrived, at_commit) = tokio::sync::oneshot::channel();
        let (go_on, waiting) = tokio::sync::oneshot::channel();
        *state.before_space_commit.lock().unwrap() = Some((arrived, waiting));
        let creating = {
            let state = state.clone();
            tokio::spawn(async move { create_space(&state, "Family".into()).await })
        };
        at_once(at_commit).await.unwrap();

        at_once(sign_out(&state)).await.unwrap();
        go_on.send(()).unwrap();
        let created = at_once(creating).await.unwrap();

        assert_code(created, "session_ended");
        assert!(state.collections.read().await.is_empty());
        server.assert_signed_out(&state).await;
        let (spaces, _) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "alice's rows: {spaces:?}");
    }

    /// "Sync now" was in flight when the user signed out and in again. The old cycle ends
    /// last, with the session it had ended: what it found is not the new session's.
    #[tokio::test]
    async fn a_cycle_of_an_earlier_session_does_not_report_on_the_new_one() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let (arrived, at_commit) = tokio::sync::oneshot::channel();
        let (go_on, waiting) = tokio::sync::oneshot::channel();
        *state.before_space_commit.lock().unwrap() = Some((arrived, waiting));
        let earlier = {
            let state = state.clone();
            tokio::spawn(async move { run_sync(&state).await })
        };
        at_once(at_commit).await.unwrap();
        at_once(sign_out(&state)).await.unwrap();
        server.sign_in(&state, "alice", "T1").await;
        // Nothing of the new session reports meanwhile: its cycles would overwrite what
        // the old one leaves.
        let new_cycles = state.sync_task.lock().await.take().unwrap();
        new_cycles.abort();
        let _ = new_cycles.await;
        assert_eq!(state.sync_status().problem, None);
        let stopped_space = Uuid::new_v4();
        state
            .sync_status()
            .stops
            .insert(stopped_space, SyncStopReason::MissingKey);

        go_on.send(()).unwrap();
        assert_code(at_once(earlier).await.unwrap(), "session_ended");

        assert_eq!(state.sync_status().problem, None);
        assert_eq!(
            state.sync_status().stops.get(&stopped_space),
            Some(&SyncStopReason::MissingKey)
        );
        assert!(state.bridge.lock().await.is_some());
    }

    /// The spaces could not be updated for a local reason, and the server ended the
    /// session meanwhile: the ended session is what counts, and it is signed out.
    #[tokio::test]
    async fn ended_session_is_signed_out_also_when_the_spaces_could_not_be_updated() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        create_space(&state, "Family".into()).await.unwrap();
        server.expire("A0");
        server.fail("/auth/refresh", "401 Unauthorized", ended_answer());
        fail_next_account_master_key_call(&server.base, "alice");

        assert_code(at_once(run_sync(&state)).await, "session_ended");

        signed_out_by_itself(&server, &state).await;
    }

    /// Instead of the spaces, the server is down, or a portal of the network answers.
    #[tokio::test]
    async fn startup_503_on_spaces_keeps_the_session() {
        let down = ("503 Service Unavailable", b"down".to_vec());
        let portal = ("200 OK", b"<html>sign in to the wifi</html>".to_vec());
        let cases = [
            ("/spaces", down.clone()),
            ("/spaces/recovery-key-packages", down.clone()),
            ("upload", down),
            ("/spaces", portal),
        ];
        for (path, (status, body)) in cases {
            let server = SessionServer::start();
            let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
            let (space_id, summary) = shared_space(&secrets, "editor", [46; 32]);
            server.spaces.lock().unwrap().push(summary);
            let state = server.signed_in_before().await;
            let path = match path {
                "upload" => format!("/spaces/{space_id}/recovery-key-package"),
                path => path.to_string(),
            };
            server.fail(path.clone(), status, body);
            server.expire("A0");
            let state = server.restart(state).await;

            assert!(at_once(restore(&state)).await.unwrap(), "{path}");
            assert_code(at_once(run_sync(&state)).await, "unavailable");

            let snapshot = state.snapshot().await;
            assert!(snapshot.signed_in, "{path}");
            assert_eq!(snapshot.collections_total, 1, "{path}");
            assert_eq!(snapshot.sync_problem.as_deref(), Some("unavailable"));
            // The token of the refresh before the failure is kept for the next start.
            let stored = load_refresh_credential_secure(&server.base).unwrap();
            assert_eq!(stored.unwrap().0, "T1", "{path}");
            assert_eq!(state.refresh_token().await.as_deref(), Some("T1"));
        }
    }

    /// A 401 without the body of Kamori comes from something else on the way.
    #[tokio::test]
    async fn startup_proxy_401_on_refresh_keeps_the_session() {
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        server.fail(
            "/auth/refresh",
            "401 Unauthorized",
            b"<html>proxy</html>".to_vec(),
        );
        server.expire("A0");
        let state = server.restart(state).await;

        assert!(at_once(restore(&state)).await.unwrap());
        assert_code(at_once(run_sync(&state)).await, "unavailable");

        assert!(state.snapshot().await.signed_in);
        let stored = load_refresh_credential_secure(&server.base).unwrap();
        assert_eq!(stored.unwrap().0, "T0");
        server.heal("/auth/refresh");
        at_once(run_sync(&state)).await.unwrap();
        assert!(state.snapshot().await.signed_in);
    }

    /// The runner's client waits 20 s for an answer.
    #[tokio::test]
    async fn startup_timeout_on_refresh_keeps_the_session() {
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        server.expire("A0");
        let state = server.restart(state).await;
        let (mut arrivals, release) = server.hold("/auth/refresh");

        assert!(at_once(restore(&state)).await.unwrap());
        at_once(arrivals.recv()).await.unwrap();
        background_sync_reports(&state, "unavailable", 40).await;

        assert!(state.snapshot().await.signed_in);
        let stored = load_refresh_credential_secure(&server.base).unwrap();
        assert_eq!(stored.unwrap().0, "T0");
        server.release(release);
        at_once(run_sync(&state)).await.unwrap();
        assert!(state.snapshot().await.signed_in);
    }

    #[tokio::test]
    async fn startup_401_on_refresh_signs_out_and_keeps_the_cache() {
        let server = SessionServer::start();
        server
            .operations_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let space = create_space(&state, "Family".into()).await.unwrap();
        let space_id = Uuid::parse_str(&space.id).unwrap();
        queue_an_edit(&the_runner(&state).await, space_id).await;
        let state = server.restart(state).await;
        server.expire("A0");
        server.fail("/auth/refresh", "401 Unauthorized", ended_answer());

        let _ = at_once(restore(&state)).await;

        signed_out_by_itself(&server, &state).await;
        let (spaces, pending) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "the keys of the spaces stay: {spaces:?}");
        assert_eq!(pending, 1);
    }

    #[tokio::test]
    async fn revoked_device_is_signed_out_by_the_refused_refresh_and_keeps_its_cache() {
        let server = SessionServer::start();
        server
            .operations_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let space = create_space(&state, "Family".into()).await.unwrap();
        let space_id = Uuid::parse_str(&space.id).unwrap();
        queue_an_edit(&the_runner(&state).await, space_id).await;
        // The device was revoked: its access token and its refresh token are refused.
        server.fail("/spaces", "401 Unauthorized", ended_answer());
        server.fail("/auth/refresh", "401 Unauthorized", ended_answer());

        assert_code(at_once(run_sync(&state)).await, "session_ended");

        signed_out_by_itself(&server, &state).await;
        let (spaces, pending) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "{spaces:?}");
        assert_eq!(pending, 1);
    }

    #[tokio::test]
    async fn session_ended_in_a_cycle_signs_out_once_and_keeps_the_unsent_edits() {
        let server = SessionServer::start();
        server
            .operations_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let space = create_space(&state, "Family".into()).await.unwrap();
        let runner = the_runner(&state).await;
        queue_an_edit(&runner, Uuid::parse_str(&space.id).unwrap()).await;
        server.fail("/spaces", "401 Unauthorized", ended_answer());
        server.fail("/auth/refresh", "401 Unauthorized", ended_answer());

        // The cycle in the background and one the user asked for find it at once. The
        // one in the background does not wait for itself.
        start_sync_task(&state, runner, true).await;
        assert_code(at_once(run_sync(&state)).await, "session_ended");

        signed_out_by_itself(&server, &state).await;
        assert!(state.sync_task.lock().await.is_none());
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(server.count("/auth/logout"), 1, "signed out once");
        let (spaces, pending) = kept_for_alice(&state, &server.base).await;
        assert!(spaces.is_empty(), "{spaces:?}");
        assert_eq!(pending, 1);
    }

    #[tokio::test]
    async fn restore_does_not_wait_for_a_signin_that_is_still_provisioning() {
        let server = std::sync::Arc::new(SessionServer::start());
        let state = server.state();
        let (mut arrivals, release) = server.hold("/devices");
        let signing_in = {
            let (server, state) = (server.clone(), state.clone());
            tokio::spawn(async move { server.sign_in(&state, "alice", "T0").await })
        };
        at_once(arrivals.recv()).await.unwrap();

        // A reloaded window asks for the session meanwhile.
        assert!(!at_once(restore(&state)).await.unwrap());

        server.release(release);
        at_once(signing_in).await.unwrap();
        assert!(at_once(restore(&state)).await.unwrap());
    }

    #[tokio::test]
    async fn offline_cycle_stores_the_stop_reason() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        for name in ["Family", "Work"] {
            create_space(&state, name.into()).await.unwrap();
        }
        server.reach.go_away();

        assert_code(at_once(run_sync(&state)).await, "offline");

        let statuses = the_runner(&state).await.space_statuses().await.unwrap();
        assert_eq!(statuses.len(), 2);
        for status in statuses {
            assert_eq!(status.stopped, Some(SyncStopReason::Offline), "{status:?}");
        }
        assert_eq!(
            state.snapshot().await.sync_problem.as_deref(),
            Some("offline")
        );
    }

    /// The warnings and notes written on this thread.
    #[derive(Clone, Default)]
    struct Logged(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl Logged {
        fn count(&self, message: &str) -> usize {
            let logged = self.0.lock().unwrap();
            logged.iter().filter(|logged| *logged == message).count()
        }
    }

    struct Recorder(Logged);

    impl tracing::Subscriber for Recorder {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.0.lock().unwrap().push(message.0);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[tokio::test]
    async fn stopped_space_is_logged_once() {
        let logged = Logged::default();
        // With one dispatcher in the process, a place in the code that another test
        // reaches first asks only that test's thread whether anybody listens, and keeps
        // its "no" for every thread. With two, it asks all of them.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _recording = tracing::subscriber::set_default(Recorder(logged.clone()));
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        create_space(&state, "Family".into()).await.unwrap();
        server.reach.go_away();

        for _ in 0..3 {
            assert_code(at_once(run_sync(&state)).await, "offline");
        }

        assert_eq!(logged.count("space sync stopped"), 1);
        assert_eq!(logged.count("desktop sync failed"), 1);
        server.reach.come_back();
        for _ in 0..2 {
            at_once(run_sync(&state)).await.unwrap();
        }
        assert_eq!(logged.count("space sync resumed"), 1);
        assert_eq!(logged.count("desktop sync recovered"), 1);
        assert_eq!(logged.count("space sync stopped"), 1);
        assert_eq!(logged.count("desktop sync failed"), 1);
    }

    /// Alice, signed in with the listener on, who has `role` in a space shared with her.
    async fn listening_with_role(server: &SessionServer, role: &str) -> (DesktopState, Uuid) {
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let (space_id, summary) = shared_space(&secrets, role, [47; 32]);
        server.spaces.lock().unwrap().push(summary);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        start_listener(&state).await.unwrap();
        (state, space_id)
    }

    /// The server gives alice `role` in the space, and the spaces are updated.
    async fn role_becomes(server: &SessionServer, state: &DesktopState, role: &str) {
        for space in server.spaces.lock().unwrap().iter_mut() {
            space.role = role.into();
        }
        let runner = the_runner(state).await;
        at_once(reconcile_device_and_spaces(state, &runner))
            .await
            .unwrap();
    }

    async fn dav_put(state: &DesktopState, space_id: Uuid, name: &str) -> reqwest::StatusCode {
        let path = format!("/caldav/{space_id}/{name}.ics");
        dav_request(state, "PUT", &path, Some(todo(name, name)))
            .await
            .0
    }

    #[tokio::test]
    async fn reader_role_from_the_server_makes_the_dav_collection_read_only() {
        let server = SessionServer::start();
        let (state, space_id) = listening_with_role(&server, "editor").await;
        assert_eq!(
            dav_put(&state, space_id, "first").await,
            reqwest::StatusCode::CREATED
        );

        role_becomes(&server, &state, "reader").await;

        assert_eq!(
            dav_put(&state, space_id, "second").await,
            reqwest::StatusCode::FORBIDDEN
        );
        let remembered = the_runner(&state).await.remembered_spaces().await.unwrap();
        assert!(remembered[0].read_only);
    }

    #[tokio::test]
    async fn editor_role_returned_makes_it_writable_again() {
        let server = SessionServer::start();
        let (state, space_id) = listening_with_role(&server, "reader").await;
        assert_eq!(
            dav_put(&state, space_id, "first").await,
            reqwest::StatusCode::FORBIDDEN
        );

        role_becomes(&server, &state, "editor").await;

        assert_eq!(
            dav_put(&state, space_id, "second").await,
            reqwest::StatusCode::CREATED
        );
        let remembered = the_runner(&state).await.remembered_spaces().await.unwrap();
        assert!(!remembered[0].read_only);
    }

    #[tokio::test]
    async fn unknown_role_is_read_only() {
        let server = SessionServer::start();
        let (state, space_id) = listening_with_role(&server, "editor").await;

        role_becomes(&server, &state, "auditor").await;

        assert_eq!(
            dav_put(&state, space_id, "first").await,
            reqwest::StatusCode::FORBIDDEN
        );
        let remembered = the_runner(&state).await.remembered_spaces().await.unwrap();
        assert!(remembered[0].read_only);
    }

    #[tokio::test]
    async fn missing_space_holds_its_edits_and_a_listed_space_without_keys_does_not() {
        let server = SessionServer::start();
        server
            .operations_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        let (gone, gone_summary) = shared_space(&secrets, "editor", [48; 32]);
        let (keyless, keyless_summary) = shared_space(&secrets, "editor", [49; 32]);
        server
            .spaces
            .lock()
            .unwrap()
            .extend([gone_summary, keyless_summary]);
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        let runner = the_runner(&state).await;
        queue_an_edit(&runner, gone).await;
        queue_an_edit(&runner, keyless).await;
        drop(runner);
        sign_out(&state).await.unwrap();
        // `gone` is not listed any more; `keyless` is, without a key for this device.
        {
            let mut spaces = server.spaces.lock().unwrap();
            spaces.retain(|space| space.space_id == keyless);
            spaces[0].device_key_packages.clear();
        }
        server.sign_in(&state, "alice", "T5").await;
        let runner = the_runner(&state).await;

        at_once(reconcile_device_and_spaces(&state, &runner))
            .await
            .unwrap();

        let held = runner.held_edits().await.unwrap();
        let held = held
            .iter()
            .map(|edit| edit.space_id)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(held, std::collections::BTreeSet::from([gone]));
    }

    /// Nothing of a session whose runner could not start stays in memory: the window is
    /// signed out, and a reset is not refused as for a signed-in one.
    async fn assert_nothing_of_the_session_in_memory(state: &DesktopState) {
        assert!(state.bridge.lock().await.is_none());
        assert_eq!(state.username().await, None);
        assert_eq!(state.refresh_token().await, None);
        assert!(state.collections.read().await.is_empty());
        assert!(state.device_identity.read().await.is_none());
        assert!(state.dav_credentials.read().await.is_none());
        let reset = reset_cache(state).await;
        assert_ne!(
            reset.map_err(|error| error.code).err().as_deref(),
            Some("signed_in")
        );
    }

    /// A space the runner cannot register: its key epoch is 0.
    fn unusable_space(secrets: &DesktopDeviceSecrets) -> SpaceSummary {
        let (_, mut summary) = shared_space(secrets, "editor", [50; 32]);
        summary.key_epoch = 0;
        summary.device_key_packages[0].key_epoch = 0;
        summary
    }

    #[tokio::test]
    async fn runner_that_cannot_start_leaves_nothing_of_the_session_in_memory() {
        // At a sign-in.
        let server = SessionServer::start();
        let secrets = load_or_create_device_secrets(&server.base, "alice").unwrap();
        server.spaces.lock().unwrap().push(unusable_space(&secrets));
        let state = server.state();
        let session = NewSession {
            base: &server.base,
            username: "alice",
            access_token: "A0",
            refresh_token: "T0",
            enrollment_token: "E0",
            master_key: &[21; 32],
        };
        sign_in_with(&state, session).await.unwrap_err();
        assert_nothing_of_the_session_in_memory(&state).await;

        // At a restore: the cache remembers a space that cannot be registered.
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        let key = stored_cache_key(&state).unwrap().unwrap();
        let config = LocalBridgeConfig::new(state.cache_path(), &server.base, "A0")
            .with_sqlite_key(key)
            .with_refresh_token("T0");
        let earlier = LocalBridgeRunner::new(config).unwrap();
        let space = SpaceRecord {
            space_id: Uuid::new_v4(),
            name: "Broken".into(),
            key_epoch: 0,
            cmk: [6; 32],
            sync_start_seq: 0,
            read_only: false,
        };
        earlier.remember_space(space).await.unwrap_err();
        assert_eq!(earlier.remembered_spaces().await.unwrap().len(), 1);
        drop(earlier);
        let state = server.restart(state).await;

        at_once(restore(&state)).await.unwrap_err();

        assert_nothing_of_the_session_in_memory(&state).await;
    }

    // --- A browser sign-in survives server errors; a session without a refresh token
    // is revoked with its access token. ---

    /// A Kamori error body with `code`.
    fn kamori_error(code: &str) -> Vec<u8> {
        rmp_serde::to_vec_named(&serde_json::json!({
            "code": code, "message": "synthetic", "request_id": "r1",
        }))
        .unwrap()
    }

    /// The attempt of `flow_id` is still there, and the next poll that the server
    /// approves signs in.
    async fn approved_after_all(
        server: &SessionServer,
        state: &DesktopState,
        flow_id: Uuid,
        public_key: &[u8; 32],
    ) {
        let pending = state.pending_browser_login.lock().await;
        assert_eq!(
            pending.as_ref().map(|pending| pending.flow_id),
            Some(flow_id)
        );
        drop(pending);
        let path = Issuing::Browser.path();
        server.heal(path);
        server.answer(
            path,
            encode_msgpack(&browser_answer(flow_id, public_key)).unwrap(),
        );
        let polled = poll_browser_login(state, flow_id.to_string(), "secret".into())
            .await
            .unwrap();
        assert_eq!(polled.status, "approved");
        assert_eq!(state.require_access_token().await.unwrap(), "A0");
    }

    #[tokio::test]
    async fn browser_poll_429_keeps_waiting() {
        // The limiter of the whole server asks for a minute, the one of the attempt for
        // two seconds. The header rides on the status line of the test server.
        let cases: [(&'static str, Option<u64>); 3] = [
            ("429 Too Many Requests\r\nRetry-After: 60", Some(60)),
            ("429 Too Many Requests\r\nRetry-After: 2", Some(2)),
            ("429 Too Many Requests", None),
        ];
        for (status, retry_after) in cases {
            let server = SessionServer::start();
            let state = server.state();
            let (flow_id, public_key) = browser_flow(&state).await;
            server.fail(
                Issuing::Browser.path(),
                status,
                kamori_error("rate_limited"),
            );

            let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into())
                .await
                .unwrap();

            assert_eq!(polled.status, "retry", "{status}");
            assert_eq!(polled.retry_after_seconds, retry_after, "{status}");
            assert!(state.require_access_token().await.is_err());
            approved_after_all(&server, &state, flow_id, &public_key).await;
        }
    }

    #[tokio::test]
    async fn browser_poll_503_keeps_waiting() {
        let cases: [(&'static str, Vec<u8>, Option<u64>); 3] = [
            (
                "503 Service Unavailable\r\nRetry-After: 5",
                kamori_error("server_busy"),
                Some(5),
            ),
            ("502 Bad Gateway", b"<html>proxy</html>".to_vec(), None),
            (
                "500 Internal Server Error",
                kamori_error("internal_error"),
                None,
            ),
        ];
        for (status, body, retry_after) in cases {
            let server = SessionServer::start();
            let state = server.state();
            let (flow_id, public_key) = browser_flow(&state).await;
            server.fail(Issuing::Browser.path(), status, body);

            let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into())
                .await
                .unwrap();

            assert_eq!(polled.status, "retry", "{status}");
            assert_eq!(polled.retry_after_seconds, retry_after, "{status}");
            approved_after_all(&server, &state, flow_id, &public_key).await;
        }
    }

    #[tokio::test]
    async fn browser_poll_refused_connection_keeps_waiting() {
        let server = SessionServer::start();
        let state = server.state();
        let (flow_id, public_key) = browser_flow(&state).await;
        server.reach.go_away();

        let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into())
            .await
            .unwrap();

        assert_eq!(polled.status, "retry");
        assert_eq!(polled.retry_after_seconds, None);
        server.reach.come_back();
        approved_after_all(&server, &state, flow_id, &public_key).await;
    }

    #[tokio::test]
    async fn browser_poll_unknown_flow_still_fails() {
        // The server does not know the attempt, or it has expired; or it refuses it.
        for (status, code) in [
            ("401 Unauthorized", "unauthenticated"),
            ("403 Forbidden", "forbidden"),
        ] {
            let server = SessionServer::start();
            let state = server.state();
            let (flow_id, _) = browser_flow(&state).await;
            server.fail(Issuing::Browser.path(), status, kamori_error(code));

            let polled = poll_browser_login(&state, flow_id.to_string(), "secret".into()).await;

            assert_code(polled, code);
        }

        // An attempt this window did not start is not asked about at all.
        let server = SessionServer::start();
        let state = server.state();
        browser_flow(&state).await;
        let polled = poll_browser_login(&state, Uuid::new_v4().to_string(), "secret".into()).await;
        assert!(polled.is_err());
        assert_eq!(server.count(Issuing::Browser.path()), 0);
    }

    #[tokio::test]
    async fn a_session_without_a_refresh_token_is_revoked_with_its_access_token() {
        let http = cloud_http_client().unwrap();

        // Revoked at once, when the sign-in fails.
        let server = SessionServer::start();
        let issued = IssuedSession::new(http.clone(), &server.base, None, Some("A0"));
        assert!(issued.revoke().await.unwrap());
        server.revokes_exactly(&["Bearer A0"]).await;

        // Revoked when it is dropped, as a sign-in that is given up.
        let server = SessionServer::start();
        drop(IssuedSession::new(
            http.clone(),
            &server.base,
            None,
            Some("A1"),
        ));
        server.revokes_exactly(&["Bearer A1"]).await;

        // The refresh token names the session when there is one.
        let server = SessionServer::start();
        let issued = IssuedSession::new(http.clone(), &server.base, Some("T0"), Some("A0"));
        assert!(issued.revoke().await.unwrap());
        server.revokes_exactly(&["T0"]).await;

        // A session that is kept is revoked by neither.
        let server = SessionServer::start();
        IssuedSession::new(http.clone(), &server.base, Some("T0"), Some("A0")).keep();
        IssuedSession::new(http, &server.base, None, Some("A0")).keep();
        server.revokes_exactly(&[]).await;
    }

    #[test]
    fn browser_poll_answer_round_trips_through_msgpack() {
        // The server's answer has no `retry_after_seconds`.
        let from_server = encode_msgpack(&serde_json::json!({
            "status": "pending", "username": null, "access_token": null,
            "refresh_token": null, "refresh_token_id": null,
            "device_enrollment_token": null,
            "encrypted_master_key_package": serde_bytes::ByteBuf::new(),
        }))
        .unwrap();
        let decoded: BrowserLoginPollResponse = decode_msgpack_bytes(&from_server).unwrap();
        assert_eq!(decoded.status, "pending");
        assert_eq!(decoded.retry_after_seconds, None);

        let mut retry = decoded;
        retry.status = "retry".into();
        retry.retry_after_seconds = Some(30);
        retry.encrypted_master_key_package = vec![1, 2, 3];
        let decoded: BrowserLoginPollResponse =
            decode_msgpack_bytes(&encode_msgpack(&retry).unwrap()).unwrap();
        assert_eq!(decoded.status, "retry");
        assert_eq!(decoded.retry_after_seconds, Some(30));
        assert_eq!(decoded.encrypted_master_key_package, [1, 2, 3]);
    }

    // --- Reads outside the runner keep the rules of the core's reads. ---

    /// One "second" of the read rules is 50 ms here: headers in 1 s, a body pause of
    /// at most 1.5 s, a busy server waited out for at least 250 ms.
    const READ_UNIT: std::time::Duration = std::time::Duration::from_millis(50);

    fn quick_reads() -> ReadTiming {
        ReadTiming::new(READ_UNIT, || 0.0)
    }

    type ReadArrivals = std::sync::Arc<std::sync::Mutex<Vec<std::time::Instant>>>;

    /// Answers the n-th request with `replies[n]`, and the last one after that;
    /// `between` runs between the headers and the body of every answer.
    fn scripted_reads(
        replies: Vec<(&'static str, Vec<u8>)>,
        between: impl Fn(&str) + Send + Sync + 'static,
    ) -> (String, ReadArrivals) {
        let arrivals = ReadArrivals::default();
        let seen = arrivals.clone();
        let replies = std::sync::Mutex::new(std::collections::VecDeque::from(replies));
        let (base, _) = body_server_between(
            move |_, _, _| {
                seen.lock().unwrap().push(std::time::Instant::now());
                let mut replies = replies.lock().unwrap();
                if replies.len() > 1 {
                    replies.pop_front().unwrap()
                } else {
                    replies.front().unwrap().clone()
                }
            },
            between,
        );
        (base, arrivals)
    }

    fn no_spaces() -> (&'static str, Vec<u8>) {
        let body = rmp_serde::to_vec_named(&serde_json::json!({"spaces": []})).unwrap();
        ("200 OK", body)
    }

    /// `/spaces` read as a sign-in reads it before its runner starts, with a client
    /// whose own timeout is one second.
    async fn direct_read(base: &str) -> anyhow::Result<()> {
        let spaces: ListSpacesResponse =
            authenticated_get_msgpack(None, &short_client(), &quick_reads(), base, "A0", "/spaces")
                .await?;
        assert!(spaces.spaces.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn direct_read_waits_out_a_busy_server() {
        let busy = ("503 Service Unavailable", kamori_error("server_busy"));
        let (base, arrivals) = scripted_reads(vec![busy, no_spaces()], |_| {});

        direct_read(&base).await.unwrap();

        let arrivals = arrivals.lock().unwrap();
        assert_eq!(arrivals.len(), 2);
        // No `Retry-After`: at least five seconds.
        assert!(arrivals[1] - arrivals[0] >= READ_UNIT * 5);
    }

    #[tokio::test]
    async fn direct_read_gives_up_after_three_busy_answers() {
        let busy = (
            "503 Service Unavailable\r\nRetry-After: 5",
            kamori_error("server_busy"),
        );
        let (base, arrivals) = scripted_reads(vec![busy], |_| {});

        let error = direct_read(&base).await.unwrap_err();

        assert_eq!(UiError::from(error).code, "unavailable");
        assert_eq!(arrivals.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn direct_read_does_not_retry_a_proxy_503() {
        let proxy = ("503 Service Unavailable", b"<html>proxy</html>".to_vec());
        let (base, arrivals) = scripted_reads(vec![proxy, no_spaces()], |_| {});

        let error = direct_read(&base).await.unwrap_err();

        assert_eq!(UiError::from(error).code, "unavailable");
        assert_eq!(arrivals.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn direct_read_gives_a_body_the_servers_deadline() {
        // The body comes 1.2 s after the headers: past the client's own second, within
        // the server's deadline.
        let (base, _) = scripted_reads(vec![no_spaces()], |_| {
            std::thread::sleep(READ_UNIT * 24);
        });

        direct_read(&base).await.unwrap();
    }

    #[tokio::test]
    async fn direct_read_cuts_a_stalled_body() {
        // (Guard.) No byte for longer than the server's idle time.
        let (base, _) = scripted_reads(vec![no_spaces()], |_| {
            std::thread::sleep(READ_UNIT * 40);
        });

        let error = direct_read(&base).await.unwrap_err();

        assert_eq!(UiError::from(error).code, "unavailable");
    }

    // --- What a sign-out says about the session at the server. ---

    #[tokio::test]
    async fn logout_401_counts_as_logged_out() {
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        server.fail("/auth/logout", "401 Unauthorized", ended_answer());

        let result = sign_out(&state).await.unwrap();

        assert!(!result.server_not_confirmed);
        assert_eq!(result.warning, None);
        server.assert_signed_out(&state).await;
    }

    #[tokio::test]
    async fn a_failed_logout_is_not_reported_as_confirmed() {
        let cases: [(&str, &'static str, Vec<u8>); 4] = [
            (
                "5xx",
                "503 Service Unavailable",
                kamori_error("unavailable"),
            ),
            (
                "a proxy's 401",
                "401 Unauthorized",
                b"<html>login</html>".to_vec(),
            ),
            ("403", "403 Forbidden", kamori_error("forbidden")),
            (
                "a proxy's page",
                "502 Bad Gateway",
                b"<html>proxy</html>".to_vec(),
            ),
        ];
        for (case, status, body) in cases {
            let server = SessionServer::start();
            let state = server.state();
            server.sign_in(&state, "alice", "T0").await;
            server.fail("/auth/logout", status, body);

            let result = sign_out(&state).await.unwrap();

            assert!(result.server_not_confirmed, "{case}");
            server.assert_signed_out(&state).await;
            assert!(state.cache_path().exists(), "{case}: the cache stays");
        }

        // No connection at all.
        let server = SessionServer::start();
        let state = server.state();
        server.sign_in(&state, "alice", "T0").await;
        server.reach.go_away();

        let result = sign_out(&state).await.unwrap();

        assert!(result.server_not_confirmed, "no connection");
        server.assert_signed_out(&state).await;
        assert!(
            state.cache_path().exists(),
            "no connection: the cache stays"
        );
    }

    // --- A sign-out the server did not confirm is tried again while Kamori is open. ---

    /// A server whose sign-out fails with `503` until a test says otherwise, and a
    /// window that tries again every 20 ms.
    async fn unconfirmed_sign_out() -> (SessionServer, DesktopState) {
        let server = SessionServer::start();
        let state = server.state();
        state.set_logout_retry_delays(&[std::time::Duration::from_millis(20); 3]);
        server.sign_in(&state, "alice", "T0").await;
        server.fail(
            "/auth/logout",
            "503 Service Unavailable",
            kamori_error("unavailable"),
        );
        let result = sign_out(&state).await.unwrap();
        assert!(result.server_not_confirmed);
        (server, state)
    }

    /// Waits for the retries of the test to have run out.
    async fn after_the_retries() {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }

    #[tokio::test]
    async fn an_unconfirmed_sign_out_is_tried_again_while_kamori_is_open() {
        let (server, state) = unconfirmed_sign_out().await;
        server.heal("/auth/logout");

        server.revokes_exactly(&["T0"]).await;
        // The token was only in memory: the keychain never had it again.
        assert_eq!(
            super::super::common::load_refresh_token_secure(&server.base).unwrap(),
            None
        );
        server.assert_signed_out(&state).await;
    }

    #[tokio::test]
    async fn the_retries_stop_at_kamoris_answer() {
        let (server, _state) = unconfirmed_sign_out().await;
        server.fail("/auth/logout", "401 Unauthorized", ended_answer());

        after_the_retries().await;

        assert_eq!(server.count("/auth/logout"), 2);
    }

    #[tokio::test]
    async fn the_retries_end_after_their_schedule() {
        let (server, _state) = unconfirmed_sign_out().await;

        after_the_retries().await;

        // The sign-out and three tries more.
        assert_eq!(server.count("/auth/logout"), 4);
    }

    #[tokio::test]
    async fn the_retries_stop_when_kamori_quits() {
        let (server, state) = unconfirmed_sign_out().await;

        state.abort_logout_retries();
        after_the_retries().await;

        assert_eq!(server.count("/auth/logout"), 1);
    }

    // --- A logout whose refresh token is not in hand. ---

    #[tokio::test]
    async fn a_logout_whose_refresh_token_cannot_be_read_is_not_confirmed() {
        use super::super::common::fail_next_refresh_token_call;

        // A window whose restore was given up: the session is only in the keychain,
        // and the keychain cannot be read. Nothing names the session at the server.
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        fail_next_refresh_token_call(&server.base);

        let result = sign_out(&state).await.unwrap();

        assert!(result.server_not_confirmed);
        server.revokes_exactly(&[]).await;
        server.assert_signed_out(&state).await;
        assert!(state.cache_path().exists(), "the cache stays");

        // The access token in memory ends the session in its place.
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        *state.access_token.write().await = Some("A0".into());
        fail_next_refresh_token_call(&server.base);

        let result = sign_out(&state).await.unwrap();

        assert!(!result.server_not_confirmed);
        server.revokes_exactly(&["Bearer A0"]).await;
        server.assert_signed_out(&state).await;

        // An access token the server refuses: its 401 says nothing about the session
        // that the unread refresh token may still hold.
        let server = SessionServer::start();
        let state = server.signed_in_before().await;
        *state.access_token.write().await = Some("A9".into());
        server.expire("A9");
        fail_next_refresh_token_call(&server.base);

        let result = sign_out(&state).await.unwrap();

        assert!(result.server_not_confirmed);
        server.assert_signed_out(&state).await;
    }

    #[tokio::test]
    async fn a_logout_without_a_refresh_token_is_revoked_with_the_access_token() {
        // A session that never had a refresh token: its access token names it.
        let server = SessionServer::start();
        let state = server.state();
        *state.access_token.write().await = Some("A0".into());

        let result = sign_out(&state).await.unwrap();

        assert!(!result.server_not_confirmed);
        server.revokes_exactly(&["Bearer A0"]).await;

        // Kamori's 401: the session is over already.
        let server = SessionServer::start();
        let state = server.state();
        *state.access_token.write().await = Some("A9".into());
        server.expire("A9");

        let result = sign_out(&state).await.unwrap();

        assert!(!result.server_not_confirmed);
        server.revokes_exactly(&[]).await;
    }
}
