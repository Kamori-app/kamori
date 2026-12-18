//! Session and dashboard commands.
use tauri::State;
use tracing::warn;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    models::{DashboardSnapshot, LogoutResult, SetAsideView, UiError},
    state::DesktopState,
};

use super::bridge::{forget_tokens, retire_bridge};
use super::common::{
    cache_files_exist, clear_refresh_token_secure, clear_session_username_secure,
    keep_cache_key_aside, load_refresh_token_secure, revoke_access_session, revoke_refresh_session,
    stored_cache_key, to_ui_error,
};
use kamori_engine::{LocalBridgeConfig, LocalBridgeRunner, reset_unreadable_cache};

/// Returns a dashboard snapshot used by SPA cards.
#[tauri::command]
pub async fn dashboard_snapshot(
    state: State<'_, DesktopState>,
) -> Result<DashboardSnapshot, String> {
    Ok(state.snapshot().await)
}

/// Sets aside a local cache that cannot be opened, after the user confirmed it.
/// Nothing is deleted: the files and the old key keep the returned suffix.
#[tauri::command]
pub async fn reset_local_cache(state: State<'_, DesktopState>) -> Result<SetAsideView, UiError> {
    reset_cache(state.inner()).await
}

/// Only the window that holds the instance lock, only while nobody is signed in, and only
/// a cache that the stored key does not open (or that has no key: the keychain said so).
pub(super) async fn reset_cache(state: &DesktopState) -> Result<SetAsideView, UiError> {
    state.require_single_instance()?;
    let changes = &state.session_changes;
    changes.reset_cache(set_cache_aside(state)).await
}

/// The caller has the turn in `state.session_changes`.
async fn set_cache_aside(state: &DesktopState) -> Result<SetAsideView, UiError> {
    // Held to the end: no runner starts meanwhile.
    let bridge = state.bridge.lock().await;
    if bridge.is_some()
        || state.access_token.read().await.is_some()
        || state.refresh_token().await.is_some()
        || state.username().await.is_some()
    {
        return Err(UiError::new(
            "signed_in",
            "sign out before setting the local cache aside",
        ));
    }
    let key = stored_cache_key(state)?;
    let path = state.cache_path().to_path_buf();
    let refused = |error: String| UiError::new("reset_refused", error);
    let aside = tokio::task::spawn_blocking(move || reset_unreadable_cache(&path, key))
        .await
        .map_err(|error| refused(error.to_string()))?
        .map_err(|error| refused(format!("{error:#}")))?;
    // From here on the reset has happened: a key that cannot be kept under the suffix is
    // reported with it, never as a reset that failed.
    let key_not_kept = match key {
        Some(key) if set_aside_files_exist(state.cache_path(), &aside.suffix) => {
            !keep_cache_key_aside(state.cache_key_account(), &aside.suffix, &key)
        }
        _ => false,
    };
    drop(bridge);
    Ok(SetAsideView {
        suffix: aside.suffix,
        key_not_kept,
    })
}

/// A cache without files moves nothing, and its key stays. When in doubt, the key is
/// kept under the suffix as well.
fn set_aside_files_exist(path: &std::path::Path, suffix: &str) -> bool {
    ["", "-wal", "-shm"].iter().any(|ending| {
        let mut file = path.as_os_str().to_owned();
        file.push(ending);
        file.push(suffix);
        std::fs::symlink_metadata(std::path::PathBuf::from(file)).map_or_else(
            |error| error.kind() != std::io::ErrorKind::NotFound,
            |_| true,
        )
    })
}

/// Clears active session and stops local server.
#[tauri::command]
pub async fn logout(state: State<'_, DesktopState>) -> Result<LogoutResult, UiError> {
    sign_out(state.inner()).await
}

pub(super) async fn sign_out(state: &DesktopState) -> Result<LogoutResult, UiError> {
    // The session in the keychain belongs to the window that holds the instance lock.
    state.require_single_instance()?;
    let changes = &state.session_changes;
    let signed_out = changes
        .sign_out(async {
            let signed_out = end_session(state).await;
            // The user ended it: there is nothing to explain.
            state.sync_status().problem = None;
            signed_out
        })
        .await;
    Ok(signed_out?)
}

/// Ends the session of this window: the runner and its listener, the session at the
/// server, and what the keychain, the cache and the memory keep of it. The queue stays.
///
/// The caller has the turn in `state.session_changes`, until everything is erased.
pub(super) async fn end_session(state: &DesktopState) -> Result<LogoutResult, String> {
    let cloud_base_url = state.cloud_base_url().await;
    let mut bridge = state.bridge.lock().await;
    let retired = retire_bridge(state, &mut bridge).await;
    let mut local_warnings = Vec::new();
    // Before anything is forgotten: the DAV bridge treats a space without a remembered
    // role as writable, so no DAV app may reach it from here on.
    if let Some(runner) = &retired
        && let Err(error) = runner.stop().await
    {
        local_warnings.push(format!(
            "The local DAV bridge could not be stopped cleanly: {}",
            to_ui_error(error)
        ));
    }
    // The server ends only the session of exactly this token, and the runner may have
    // replaced the one that was stored last.
    let refresh_token = match &retired {
        Some(runner) => runner.current_refresh_token().await,
        None => state.refresh_token().await,
    };
    // A restore that was given up may not have got as far as the state. A keychain
    // that cannot be read is no session that never had a refresh token.
    let (refresh_token, refresh_token_unread) = match refresh_token {
        Some(token) => (Some(token), false),
        None => match load_refresh_token_secure(&cloud_base_url) {
            Ok(token) => (token, false),
            Err(error) => {
                warn!(%error, "the refresh token to revoke could not be read");
                (None, true)
            }
        },
    };
    // Names the session at the server when its refresh token is not in hand.
    let access_token = match &retired {
        Some(runner) => Some(runner.current_access_token().await),
        None => state.access_token.read().await.clone(),
    }
    .filter(|token| !token.trim().is_empty());
    forget_tokens(state).await;
    drop(bridge);
    // Before the request, which may take 20 s: Kamori quit meanwhile must find neither
    // the session at its next start nor the spaces of the account, with their keys, in
    // the cache. The token to revoke is in hand.
    let keychain_warning = clear_refresh_token_secure(&cloud_base_url).err();
    let username_keychain_warning = clear_session_username_secure(&cloud_base_url).err();
    match retired {
        Some(runner) => local_warnings.extend(forget_session_in_cache(&runner).await),
        // A restore that was given up, or none at all: the cache still has the session.
        None => match open_cache_of_ended_session(state, &cloud_base_url) {
            Ok(Some(cache)) => local_warnings.extend(forget_session_in_cache(&cache).await),
            Ok(None) => {}
            Err(warning) => local_warnings.push(warning),
        },
    }
    let server_result = match (refresh_token.as_deref(), access_token.as_deref()) {
        (Some(refresh_token), _) => {
            revoke_refresh_session(state.http(), &cloud_base_url, refresh_token).await
        }
        (None, Some(access_token)) => {
            let revoked = revoke_access_session(state.http(), &cloud_base_url, access_token).await;
            match revoked {
                // The access token was refused (expired, say): that says nothing of the
                // session the unread refresh token may still hold.
                Err(error) if refresh_token_unread && error.code == "session_ended" => {
                    Err(UiError::new("unavailable", error.message))
                }
                other => other,
            }
        }
        (None, None) if refresh_token_unread => Err(UiError::new(
            "keychain_unavailable",
            "the refresh token to revoke could not be read",
        )),
        // No session at all: nothing to end at the server.
        (None, None) => Ok(false),
    };
    state.forget_session_in_memory().await;
    if let Some(mut pending) = state.pending_totp_login.lock().await.take() {
        pending.username.zeroize();
        pending.continuation_token.zeroize();
        pending.export_key.zeroize();
    }
    *state.pending_browser_login.lock().await = None;
    let (server_session_revoked, server_not_confirmed) = match server_result {
        Ok(revoked) => (revoked, false),
        // Kamori's 401: the session is over at the server already.
        Err(error) if error.code == "session_ended" => (false, false),
        // No answer, a failure of the server's own, or a refusal: the session may live
        // at the server until it expires. The window says so in its own words, and
        // tries again a few times while Kamori stays open.
        Err(error) => {
            warn!(%error, "the server did not confirm the end of the session");
            let token = match (refresh_token, access_token) {
                (Some(token), _) => Some(RetriedToken::Refresh(Zeroizing::new(token))),
                (None, Some(token)) => Some(RetriedToken::Access(Zeroizing::new(token))),
                (None, None) => None,
            };
            if let Some(token) = token {
                retry_logout(state, cloud_base_url.clone(), token);
            }
            (false, true)
        }
    };
    let mut warnings = local_warnings;
    if let Some(keychain) = keychain_warning {
        warnings.push(format!(
            "Signed out, but the refresh token could not be removed from the keychain: {keychain}"
        ));
    }
    if let Some(keychain) = username_keychain_warning {
        warnings.push(format!(
            "Signed out, but session metadata could not be removed from the keychain: {keychain}"
        ));
    }
    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
    Ok(LogoutResult {
        server_session_revoked,
        server_not_confirmed,
        warning,
    })
}

/// The token of a sign-out that is tried again: it stays only in the memory of the task.
enum RetriedToken {
    Refresh(Zeroizing<String>),
    Access(Zeroizing<String>),
}

/// Tries a sign-out the server did not confirm again after each of the state's pauses
/// ([`crate::state::LOGOUT_RETRY_DELAYS`]), until the server confirms it or answers
/// Kamori's 401. Nothing of it is stored: quitting Kamori ends it, with the token.
fn retry_logout(state: &DesktopState, cloud_base_url: String, token: RetriedToken) {
    let http = state.http().clone();
    let delays = state.logout_retry_delays();
    let task = tokio::spawn(async move {
        for delay in delays {
            tokio::time::sleep(delay).await;
            let result = match &token {
                RetriedToken::Refresh(token) => {
                    revoke_refresh_session(&http, &cloud_base_url, token).await
                }
                RetriedToken::Access(token) => {
                    revoke_access_session(&http, &cloud_base_url, token).await
                }
            };
            match result {
                Ok(_) => return,
                Err(error) if error.code == "session_ended" => return,
                Err(error) => {
                    warn!(%error, "the server did not confirm the end of the session again")
                }
            }
        }
    });
    state.keep_logout_retry(task);
}

/// Forgets the remembered spaces, with their keys, and the tokens of the session that
/// ends. The queue stays: the edits are sent after the next sign-in.
async fn forget_session_in_cache(runner: &LocalBridgeRunner) -> Vec<String> {
    let mut warnings = Vec::new();
    // First: the account is known only until the credentials are cleared.
    if let Err(error) = runner.forget_spaces().await {
        warnings.push(format!(
            "The keys of the spaces could not be removed from this computer: {}",
            to_ui_error(error)
        ));
    }
    if let Err(error) = runner.clear_persisted_credentials().await {
        warnings.push(format!(
            "Encrypted cached credentials could not be removed: {}",
            to_ui_error(error)
        ));
    }
    warnings
}

/// The cache of a session that has no runner, opened only to forget the session. Only
/// with the key the keychain has, and only a cache that is there: nothing is created.
fn open_cache_of_ended_session(
    state: &DesktopState,
    base: &str,
) -> Result<Option<LocalBridgeRunner>, String> {
    let cannot = |error: String| {
        format!("The keys of the spaces could not be removed from this computer: {error}")
    };
    let Some(key) = stored_cache_key(state).map_err(|error| cannot(error.message))? else {
        return Ok(None);
    };
    if !cache_files_exist(state.cache_path()).map_err(|error| cannot(error.message))? {
        return Ok(None);
    }
    // Never started and given no refresh token: it neither sends nor rotates anything.
    let config =
        LocalBridgeConfig::new(state.cache_path(), base, "signed-out").with_sqlite_key(key);
    LocalBridgeRunner::new(config)
        .map(Some)
        .map_err(|error| cannot(format!("{error:#}")))
}
