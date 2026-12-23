//! The runner of the session: sync for as long as the session lasts, and the local DAV
//! listener whenever the user has it on.
use crate::{
    models::{
        DavCollectionEndpoint, DavConnectionInfo, HeldEditView, LocalServerStatus, LogoutResult,
        SpaceState, UiError,
    },
    state::{CollectionRecord, DesktopState, SyncStatus, not_signed_in},
};
use kamori_engine::{
    EditChanged, LocalBridgeConfig, LocalBridgeRunner, SpaceRecord, SpaceSyncReport,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tauri::State;
use tokio::time::{Duration, MissedTickBehavior};
use tracing::{info, warn};
use uuid::Uuid;

use super::auth::reconcile_device_and_spaces;
use super::common::{
    cache_error, rotate_dav_credentials as rotate_dav_credentials_secure,
    store_refresh_token_secure, stored_cache_key, with_sqlite_key,
};
use super::session::end_session;

/// Keeps the tokens of the live runner for the next start. One that was retired
/// meanwhile belongs to a session that may have ended, so its tokens are left alone.
pub(super) async fn sync_runtime_tokens(
    state: &DesktopState,
    runner: &LocalBridgeRunner,
) -> Result<(), UiError> {
    // Held to the end: a sign-out takes the runner first and erases the tokens then.
    let bridge = state.bridge.lock().await;
    match bridge.as_ref() {
        Some(live) if live.same_instance(runner) => store_runner_tokens(state, runner).await,
        _ => Ok(()),
    }
}

/// The caller holds `state.bridge`.
async fn store_runner_tokens(
    state: &DesktopState,
    runner: &LocalBridgeRunner,
) -> Result<(), UiError> {
    let Some(refresh_token) = runner.current_refresh_token().await else {
        return Ok(());
    };
    // In memory first: the server and the cache have moved on, so a sign-out must find
    // this pair even if the keychain cannot be written.
    let access_token = runner.current_access_token().await;
    state
        .set_session_tokens(Some((access_token, refresh_token.clone())))
        .await;
    let cloud_base_url = state.cloud_base_url().await;
    store_refresh_token_secure(&cloud_base_url, &refresh_token)
}

async fn stop_sync_task(state: &DesktopState) {
    if let Some(handle) = state.sync_task.lock().await.take() {
        handle.abort();
        let _ = handle.await;
    }
}

/// Takes the live runner away, if there is one, and waits until nothing of it sends any
/// more. This comes before every change of the stored credentials. The local listener
/// still runs, and the caller stops it.
pub(super) async fn retire_bridge(
    state: &DesktopState,
    bridge: &mut Option<LocalBridgeRunner>,
) -> Option<LocalBridgeRunner> {
    let runner = bridge.take();
    if let Some(runner) = &runner {
        runner.stop_sending().await;
    }
    stop_sync_task(state).await;
    runner
}

/// Keeps a bridge from being started with the session that is ending. The caller holds
/// `state.bridge`.
pub(super) async fn forget_tokens(state: &DesktopState) {
    state.set_session_tokens(None).await;
}

/// The spaces of the session as the runner remembers them in the cache.
pub(super) fn space_records(collections: &HashMap<String, CollectionRecord>) -> Vec<SpaceRecord> {
    collections
        .values()
        .filter_map(|collection| {
            let Ok(space_id) = uuid::Uuid::parse_str(&collection.id) else {
                warn!(space_id = %collection.id, "skipped a space whose id is no UUID");
                return None;
            };
            Some(SpaceRecord {
                space_id,
                name: collection.name.clone(),
                key_epoch: collection.key_epoch,
                cmk: collection.cmk,
                sync_start_seq: collection.sync_start_seq,
                read_only: collection.read_only,
            })
        })
        .collect()
}

/// Where the spaces of a session that begins come from.
pub(super) enum SessionSpaces<'a> {
    /// The server listed them a moment ago, with the ids in `listed`; `state.collections`
    /// holds those that have a key.
    Listed(&'a BTreeSet<Uuid>),
    /// The cache remembers them: a restore uses them before it asks the server.
    Remembered,
}

/// Builds the runner of a session that has just begun or been restored. It stays until
/// the sign-out: sync runs from now on, and the DAV listener starts only if the user
/// had it on.
///
/// The caller has the turn in `state.session_changes` and has set the device identity
/// and the DAV credentials of the session, and with [`SessionSpaces::Listed`] its
/// spaces. Once the runner is in `state.bridge` nothing fails any more.
///
/// An empty `access_token` is refreshed by the first request: a restore without a
/// network keeps its session and works from the cache.
pub(super) async fn begin_session_runner(
    state: &DesktopState,
    access_token: &str,
    refresh_token: &str,
    spaces: SessionSpaces<'_>,
) -> Result<(), UiError> {
    let base = state.cloud_base_url().await;
    // The cache was opened with it a moment ago; a new one is never made here.
    let key = stored_cache_key(state)?
        .ok_or_else(|| UiError::new("keychain_unavailable", "the cache key is gone"))?;
    let identity = state
        .device_identity
        .read()
        .await
        .clone()
        .ok_or_else(|| "sign in again to approve this desktop device".to_string())?;
    let (dav_username, dav_password) = state
        .dav_credentials
        .read()
        .await
        .clone()
        .ok_or_else(|| "dedicated DAV credentials are unavailable".to_string())?;
    let config = LocalBridgeConfig::new(state.cache_path(), base, access_token)
        .with_refresh_token(refresh_token)
        .with_bind_addr(state.dav_bind_addr())
        .with_device_identity(identity)
        .with_dav_credentials(dav_username, dav_password);
    let runner = LocalBridgeRunner::new(with_sqlite_key(config, key)).map_err(cache_error)?;
    // Every space the runner knows is remembered with its role: the DAV bridge treats a
    // space it never remembered as writable.
    let ask_for_spaces_first = match spaces {
        SessionSpaces::Listed(listed) => {
            let spaces = space_records(&*state.collections.read().await);
            runner.remember_spaces(spaces).await.map_err(cache_error)?;
            runner
                .hold_edits_of_missing_spaces(listed)
                .await
                .map_err(cache_error)?;
            // The spaces were fetched a moment ago.
            false
        }
        SessionSpaces::Remembered => {
            let remembered = runner.remembered_spaces().await.map_err(cache_error)?;
            for space in &remembered {
                runner
                    .register_collection_key_epoch_from(
                        space.space_id.to_string(),
                        space.key_epoch,
                        space.cmk,
                        space.sync_start_seq,
                    )
                    .await
                    .map_err(cache_error)?;
            }
            *state.collections.write().await = remembered
                .iter()
                .map(|space| {
                    let record = collection_record(space);
                    (record.id.clone(), record)
                })
                .collect();
            true
        }
    };

    let mut bridge = state.bridge.lock().await;
    // A sign-in replaces the session before; its runner is gone already.
    if let Some(earlier) = retire_bridge(state, &mut bridge).await {
        let _ = earlier.stop().await;
    }
    *bridge = Some(runner.clone());
    // Before the first cycle, which may replace them.
    let refresh_token = runner
        .current_refresh_token()
        .await
        .unwrap_or_else(|| refresh_token.to_string());
    let tokens = (runner.current_access_token().await, refresh_token);
    state.set_session_tokens(Some(tokens)).await;
    *state.sync_status() = SyncStatus::default();
    start_sync_task(state, runner.clone(), ask_for_spaces_first).await;
    // Still held: a sign-out waits, and finds the listener to stop.
    match runner.dav_enabled().await {
        Ok(false) => {}
        Ok(true) => {
            if let Err(error) = runner.start().await {
                warn!(error = %format!("{error:#}"), "the DAV listener that was on could not start again");
            }
        }
        Err(error) => {
            warn!(error = %format!("{error:#}"), "whether the DAV listener was on cannot be read");
        }
    }
    Ok(())
}

/// A space the cache remembers, as the session keeps it in memory.
fn collection_record(space: &SpaceRecord) -> CollectionRecord {
    CollectionRecord {
        id: space.space_id.to_string(),
        name: space.name.clone(),
        cmk: space.cmk,
        key_epoch: space.key_epoch,
        sync_start_seq: space.sync_start_seq,
        synced_items: 0,
        read_only: space.read_only,
        unsnapshotted: false,
        unsnapshotted_too_large: false,
    }
}

/// One sync cycle: the spaces of the account (when `ask_for_spaces`) and then their
/// changes, both ways. The changes are synced also when the spaces could not be updated:
/// every space then stores why it stopped. A failure of the update is reported first,
/// unless the changes found the session ended: that one decides.
///
/// A cycle that finds the session ended hands the sign-out to a task of its own.
async fn sync_cycle(
    state: &DesktopState,
    runner: &LocalBridgeRunner,
    ask_for_spaces: bool,
) -> Result<u64, UiError> {
    let updated = match ask_for_spaces {
        true => reconcile_device_and_spaces(state, runner).await,
        false => Ok(()),
    };
    let reports = match &updated {
        Err(error) if error.code == SESSION_ENDED => BTreeMap::new(),
        _ => runner.sync_spaces().await,
    };
    // Rotation persistence is independent from application-request success.
    // A refresh response may have been committed before a later request failed.
    let token_result = sync_runtime_tokens(state, runner).await;
    let synced = sync_reports_result(&reports);
    let result = match (updated, synced) {
        (_, Err(ended)) if ended.code == SESSION_ENDED => Err(ended),
        (updated, synced) => updated.and(synced),
    }
    .and_then(|applied| token_result.map(|()| applied));
    record_cycle(state, runner, &reports, &result).await;
    if result
        .as_ref()
        .is_err_and(|error| error.code == SESSION_ENDED)
    {
        hand_off_sign_out(state, runner);
    }
    result
}

/// The code of a session that the server has ended. Only it signs the session out.
const SESSION_ENDED: &str = "session_ended";

/// The server has ended the session of `runner`. The sign-out runs in a task of its own,
/// because it stops the sync task, which may be the caller. A sign-out or a newer session
/// that took the place of `runner` meanwhile is left alone, so the session ends once.
fn hand_off_sign_out(state: &DesktopState, runner: &LocalBridgeRunner) {
    let (state, ended) = (state.clone(), runner.clone());
    tokio::spawn(async move {
        let changes = state.session_changes.clone();
        changes
            .sign_out_ended(async {
                let live = state.bridge.lock().await.clone();
                if !live.is_some_and(|live| live.same_instance(&ended)) {
                    return;
                }
                info!("the server ended the session: signing out");
                let ended = end_session(&state).await;
                // Why the window is signed out, whatever a cycle that finished in the
                // meantime recorded: a cycle that did not ask for the spaces may have
                // succeeded and cleared the problem before the session was retired.
                state.sync_status().problem = Some(SESSION_ENDED.to_owned());
                match ended {
                    Ok(LogoutResult {
                        warning: Some(warning),
                        ..
                    }) => warn!(%warning, "the ended session was signed out"),
                    Ok(_) => {}
                    Err(error) => warn!(%error, "the ended session could not be signed out"),
                }
            })
            .await;
    });
}

/// Keeps what a cycle of `runner` found for the window: what was applied in every
/// space, why each space stopped, and the outcome. A space and the outcome are logged
/// only when they change. A runner that a sign-out or a newer session has replaced
/// keeps nothing: its findings are not those of the session that is live now.
async fn record_cycle(
    state: &DesktopState,
    runner: &LocalBridgeRunner,
    reports: &BTreeMap<uuid::Uuid, SpaceSyncReport>,
    result: &Result<u64, UiError>,
) {
    // Held to the end: a new session resets the status under it.
    let bridge = state.bridge.lock().await;
    if !bridge
        .as_ref()
        .is_some_and(|live| live.same_instance(runner))
    {
        return;
    }
    let applied_by_space = reports
        .iter()
        .map(|(space_id, report)| (*space_id, report.applied))
        .collect::<BTreeMap<_, _>>();
    state.record_sync_results(&applied_by_space).await;
    let mut status = state.sync_status();
    status
        .stops
        .retain(|space_id, _| reports.contains_key(space_id));
    for (space_id, report) in reports {
        let before = match &report.stopped {
            Some(stop) => status.stops.insert(*space_id, stop.reason),
            None => status.stops.remove(space_id),
        };
        match &report.stopped {
            Some(stop) if before != Some(stop.reason) => {
                warn!(%space_id, reason = stop.reason.code(), detail = %stop.message, "space sync stopped");
            }
            None if before.is_some() => info!(%space_id, "space sync resumed"),
            _ => {}
        }
    }
    let problem = result.as_ref().err();
    if status.problem.as_deref() != problem.map(|error| error.code.as_str()) {
        match problem {
            Some(error) => {
                warn!(code = %error.code, detail = %error.message, "desktop sync failed")
            }
            None => info!("desktop sync recovered"),
        }
    }
    status.problem = problem.map(|error| error.code.clone());
    drop(status);
    drop(bridge);
}

/// What was applied in every space, together. Fails with the reason of the first space
/// that stopped, if there is one.
fn sync_reports_result(reports: &BTreeMap<uuid::Uuid, SpaceSyncReport>) -> Result<u64, UiError> {
    if let Some(stop) = reports.values().find_map(|report| report.stopped.as_ref()) {
        return Err(UiError::new(stop.reason.code(), &stop.message));
    }
    Ok(reports
        .values()
        .map(|report| report.applied)
        .fold(0_u64, u64::saturating_add))
}

/// Syncs every minute, from now on, until the runner is retired or the server ends the
/// session. The first cycle asks for the spaces only if `ask_for_spaces_first`; a sign-in
/// has fetched them a moment ago.
pub(super) async fn start_sync_task(
    state: &DesktopState,
    runner: LocalBridgeRunner,
    ask_for_spaces_first: bool,
) {
    stop_sync_task(state).await;
    let task_state = state.clone();
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut ask_for_spaces = ask_for_spaces_first;
        loop {
            interval.tick().await;
            let synced = sync_cycle(&task_state, &runner, ask_for_spaces).await;
            // The cycle has handed the sign-out over, which stops this task.
            if synced.is_err_and(|error| error.code == SESSION_ENDED) {
                return;
            }
            ask_for_spaces = true;
        }
    });
    *state.sync_task.lock().await = Some(handle);
}

/// Starts the local DAV listener on localhost:8181 and keeps it on across restarts.
#[tauri::command]
pub async fn start_local_server(
    state: State<'_, DesktopState>,
) -> Result<LocalServerStatus, UiError> {
    start_listener(state.inner()).await
}

pub(super) async fn start_listener(state: &DesktopState) -> Result<LocalServerStatus, UiError> {
    // Held to the end: a sign-out waits, and finds the listener to stop.
    let bridge = state.bridge.lock().await;
    let runner = bridge.as_ref().ok_or_else(not_signed_in)?;
    runner.start().await.map_err(UiError::from)?;
    if let Err(error) = runner.set_dav_enabled(true).await {
        let _ = runner.stop().await;
        return Err(cache_error(error));
    }
    Ok(state.listener_status(Some(runner)).await)
}

/// Stops the local DAV listener, also for the next starts. Sync goes on.
#[tauri::command]
pub async fn stop_local_server(
    state: State<'_, DesktopState>,
) -> Result<LocalServerStatus, UiError> {
    stop_listener(state.inner()).await
}

pub(super) async fn stop_listener(state: &DesktopState) -> Result<LocalServerStatus, UiError> {
    let bridge = state.bridge.lock().await;
    if let Some(runner) = bridge.as_ref() {
        runner.stop().await.map_err(UiError::from)?;
        runner.set_dav_enabled(false).await.map_err(cache_error)?;
    }
    Ok(state.listener_status(bridge.as_ref()).await)
}

/// Returns current local server status.
#[tauri::command]
pub async fn local_server_status(
    state: State<'_, DesktopState>,
) -> Result<LocalServerStatus, UiError> {
    let runner = state.bridge.lock().await.clone();
    if let Some(runner) = runner.as_ref() {
        sync_runtime_tokens(state.inner(), runner).await?;
    }
    Ok(state.listener_status(runner.as_ref()).await)
}

#[tauri::command]
pub async fn dav_connection_info(
    state: State<'_, DesktopState>,
) -> Result<DavConnectionInfo, UiError> {
    connection_info(state.inner()).await
}

pub(super) async fn connection_info(state: &DesktopState) -> Result<DavConnectionInfo, UiError> {
    state.require_runner().await?;
    let (username, password) = state
        .dav_credentials
        .read()
        .await
        .clone()
        .ok_or_else(|| "dedicated DAV credentials are unavailable".to_string())?;
    let address = state.dav_bind_addr();
    let mut collections = state
        .collections
        .read()
        .await
        .values()
        .map(|collection| DavCollectionEndpoint {
            collection_id: collection.id.clone(),
            name: collection.name.clone(),
            calendar_url: format!("http://{address}/caldav/{}/", collection.id),
            address_book_url: format!("http://{address}/carddav/{}/", collection.id),
        })
        .collect::<Vec<_>>();
    collections.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(DavConnectionInfo {
        bind_addr: address.to_string(),
        username,
        password,
        collections,
    })
}

/// Replaces the DAV password. A running listener refuses the old one at once.
#[tauri::command]
pub async fn rotate_dav_credentials(
    state: State<'_, DesktopState>,
) -> Result<DavConnectionInfo, UiError> {
    rotate_dav(state.inner()).await
}

pub(super) async fn rotate_dav(state: &DesktopState) -> Result<DavConnectionInfo, UiError> {
    // Held to the end: the runner that gets the new password is the one of the session.
    let bridge = state.bridge.lock().await;
    let runner = bridge.as_ref().ok_or_else(not_signed_in)?;
    let username = state.username().await.ok_or_else(not_signed_in)?;
    let cloud_base_url = state.cloud_base_url().await;
    let (dav_username, dav_password) = rotate_dav_credentials_secure(&cloud_base_url, &username)?;
    runner.set_dav_credentials(dav_username.clone(), dav_password.clone());
    *state.dav_credentials.write().await = Some((dav_username, dav_password));
    drop(bridge);
    connection_info(state).await
}

/// Runs one sync cycle now. It needs the session, not the DAV listener.
#[tauri::command]
pub async fn sync_now(state: State<'_, DesktopState>) -> Result<u64, UiError> {
    run_sync(state.inner()).await
}

pub(super) async fn run_sync(state: &DesktopState) -> Result<u64, UiError> {
    let runner = state.require_runner().await?;
    sync_cycle(state, &runner, true).await
}

/// The state of every space the session knows, from the cache: no request is made, so
/// the window may ask every few seconds. Spaces without a key come last.
#[tauri::command]
pub async fn space_states(state: State<'_, DesktopState>) -> Result<Vec<SpaceState>, UiError> {
    read_space_states(state.inner()).await
}

pub(super) async fn read_space_states(state: &DesktopState) -> Result<Vec<SpaceState>, UiError> {
    // The runner is cloned out: nothing waits for the cache while `state.bridge` is held.
    let runner = state.require_runner().await?;
    let statuses = runner.space_statuses().await.map_err(cache_error)?;
    let collections = state.collections.read().await;
    let mut states = statuses
        .into_iter()
        .map(|status| {
            let space_id = status.space_id.to_string();
            let known = collections.get(&space_id).filter(|_| status.available);
            SpaceState {
                name: known.map(|space| space.name.clone()).unwrap_or_default(),
                read_only: known.is_some_and(|space| space.read_only),
                space_id,
                available: status.available,
                synced_at_ms: status.synced_at_ms,
                stopped: status.stopped.map(|reason| reason.code().to_string()),
                pending: status.pending,
                blocked: status.blocked,
                waiting_for_keys: status.waiting_for_keys,
            }
        })
        .collect::<Vec<_>>();
    states.sort_by(|left, right| {
        (!left.available, &left.name, &left.space_id).cmp(&(
            !right.available,
            &right.name,
            &right.space_id,
        ))
    });
    Ok(states)
}

/// The edits of this device that are not being sent, oldest first.
#[tauri::command]
pub async fn held_edits(state: State<'_, DesktopState>) -> Result<Vec<HeldEditView>, UiError> {
    read_held_edits(state.inner()).await
}

pub(super) async fn read_held_edits(state: &DesktopState) -> Result<Vec<HeldEditView>, UiError> {
    let runner = state.require_runner().await?;
    let held = runner.held_edits().await.map_err(cache_error)?;
    let collections = state.collections.read().await;
    Ok(held
        .into_iter()
        .map(|edit| HeldEditView {
            space_name: collections
                .get(&edit.space_id.to_string())
                .map(|space| space.name.clone())
                .unwrap_or_default(),
            space_id: edit.space_id.to_string(),
            operation_id: edit.operation_id.to_string(),
            title: edit.title,
            deletes_item: edit.deletes_item,
            state: edit.state.code().to_string(),
            reason_code: edit.reason_code,
            dependents: edit.dependents,
            chain_digest: edit.chain_digest,
        })
        .collect())
}

/// Lifts the hold of the blocked edits of a space and sends them at once. If the server
/// refuses them again they are blocked again, and the next read of the states says so.
#[tauri::command]
pub async fn retry_space(state: State<'_, DesktopState>, space_id: String) -> Result<(), UiError> {
    retry_space_now(state.inner(), parse_id(&space_id)?).await
}

fn parse_id(id: &str) -> Result<Uuid, UiError> {
    Uuid::parse_str(id).map_err(|_| UiError::new("invalid_id", "the id is no UUID"))
}

pub(super) async fn retry_space_now(state: &DesktopState, space_id: Uuid) -> Result<(), UiError> {
    let runner = state.require_runner().await?;
    runner
        .release_blocked_edits(space_id)
        .await
        .map_err(cache_error)?;
    let report = runner.sync_space(space_id).await;
    state
        .record_sync_results(&BTreeMap::from([(space_id, report.applied)]))
        .await;
    // A refresh during the send rotated the tokens.
    sync_runtime_tokens(state, &runner).await?;
    if let Some(stop) = &report.stopped
        && stop.reason.code() == SESSION_ENDED
    {
        hand_off_sign_out(state, &runner);
        return Err(UiError::new(stop.reason.code(), &stop.message));
    }
    Ok(())
}

/// Gives up one blocked edit of the user and the edits made from it, and returns how
/// many were lost. The core refuses an edit that waits for keys and an edit of another
/// account. `expected_chain` is the `chain_digest` of the edits made from it that the
/// user confirmed: if a DAV app has changed them meanwhile, even to as many, nothing is
/// deleted and the code is `edit_changed`.
#[tauri::command]
pub async fn discard_edit(
    state: State<'_, DesktopState>,
    space_id: String,
    operation_id: String,
    expected_chain: String,
) -> Result<u32, UiError> {
    discard_edit_now(
        state.inner(),
        parse_id(&space_id)?,
        parse_id(&operation_id)?,
        expected_chain,
    )
    .await
}

pub(super) async fn discard_edit_now(
    state: &DesktopState,
    space_id: Uuid,
    operation_id: Uuid,
    expected_chain: String,
) -> Result<u32, UiError> {
    let runner = state.require_runner().await?;
    runner
        .discard_blocked_edit(space_id, operation_id, Some(expected_chain))
        .await
        .map_err(|error| {
            let code = match error.chain().any(|cause| cause.is::<EditChanged>()) {
                true => "edit_changed",
                false => "edit_not_discarded",
            };
            UiError::new(code, format!("{error:#}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::CollectionRecord;
    use kamori_engine::{SyncStop, SyncStopReason};

    /// `sync_now` and the status command keep a handle of the runner, and may come back
    /// to the tokens only after the user has signed out.
    #[tokio::test]
    async fn retired_bridge_does_not_bring_its_tokens_back() {
        let path = std::env::temp_dir().join(format!("desktop-{}.sqlite3", uuid::Uuid::new_v4()));
        let config = LocalBridgeConfig::new(path.clone(), "http://127.0.0.1:9", "A0")
            .with_sqlite_key([7; 32])
            .with_refresh_token("T0");
        let runner = LocalBridgeRunner::new(config).unwrap();
        let state = DesktopState::for_tests("http://127.0.0.1:9");
        *state.bridge.lock().await = Some(runner.clone());
        *state.sync_task.lock().await = Some(tokio::spawn(std::future::pending()));

        let retired = retire_bridge(&state, &mut *state.bridge.lock().await).await;
        assert!(retired.unwrap().same_instance(&runner));
        assert!(state.sync_task.lock().await.is_none());
        let error = runner.cloud_get_msgpack("/spaces").await.unwrap_err();
        assert_eq!(error.to_string(), "the session is being replaced");

        sync_runtime_tokens(&state, &runner).await.unwrap();
        assert!(state.refresh_token().await.is_none());
        assert!(state.require_access_token().await.is_err());
        drop(runner);
        std::fs::remove_file(path).unwrap();
    }

    const SPACE: uuid::Uuid = uuid::Uuid::from_u128(0x51);
    const ITEM: uuid::Uuid = uuid::Uuid::from_u128(0x61);

    /// A server that keeps no log. Uploads are refused with `refusal` while it is set.
    struct Cloud {
        base: String,
        refusal: std::sync::Arc<std::sync::Mutex<Option<(u16, &'static str)>>>,
        uploads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Cloud {
        fn start() -> Self {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let refusal = std::sync::Arc::new(std::sync::Mutex::new(None));
            let uploads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (shared, counted) = (refusal.clone(), uploads.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    let (shared, counted) = (shared.clone(), counted.clone());
                    std::thread::spawn(move || {
                        let mut bytes = Vec::new();
                        let mut chunk = [0; 4096];
                        let (head, length) = loop {
                            let count = stream.read(&mut chunk).unwrap();
                            bytes.extend_from_slice(&chunk[..count]);
                            let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
                                continue;
                            };
                            let head = String::from_utf8_lossy(&bytes[..end]).to_string();
                            let length = head
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if bytes.len() >= end + 4 + length {
                                break (head, length);
                            }
                        };
                        let _ = length;
                        let path = head.split_whitespace().nth(1).unwrap().to_string();
                        let (status, body) = if path == "/operations" {
                            match *shared.lock().unwrap() {
                                Some((status, code)) => (
                                    status,
                                    serde_json::json!({"code": code, "message": "m", "request_id": "r"}),
                                ),
                                None => {
                                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    (
                                        200,
                                        serde_json::json!({"accepted": true, "duplicate": false, "space_seq": 1}),
                                    )
                                }
                            }
                        } else if path.contains("/devices") {
                            let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
                            let device = serde_json::json!({
                                "device_id": uuid::Uuid::from_u128(44),
                                "signing_public_key": key.verifying_key().to_bytes().to_vec(),
                            });
                            (200, serde_json::json!({ "devices": [device] }))
                        } else {
                            let since = path.rsplit("since=").next().unwrap_or("0");
                            let since =
                                since.split('&').next().unwrap().parse::<u64>().unwrap_or(0);
                            (
                                200,
                                serde_json::json!({"operations": [], "next_cursor": since}),
                            )
                        };
                        let body = rmp_serde::to_vec_named(&body).unwrap();
                        write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/msgpack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                        stream.write_all(&body).unwrap();
                    });
                }
            });
            Self {
                base,
                refusal,
                uploads,
            }
        }

        fn refuse(&self, status: u16, code: &'static str) {
            *self.refusal.lock().unwrap() = Some((status, code));
        }

        fn accept(&self) {
            *self.refusal.lock().unwrap() = None;
        }

        fn uploads(&self) -> usize {
            self.uploads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    fn runner_at(path: &std::path::Path, base: &str, device: u128) -> LocalBridgeRunner {
        use kamori_engine::LocalDeviceIdentity;
        let config = LocalBridgeConfig::new(path.to_path_buf(), base, "A0")
            .with_sqlite_key([7; 32])
            .with_refresh_token("T0")
            .with_device_identity(LocalDeviceIdentity {
                device_id: uuid::Uuid::from_u128(device),
                signing_private_key: if device == 44 { [7; 32] } else { [9; 32] },
            });
        LocalBridgeRunner::new(config).unwrap()
    }

    async fn signed_in(
        base: &str,
        name: &str,
        read_only: bool,
    ) -> (DesktopState, LocalBridgeRunner) {
        let state = DesktopState::for_tests(base);
        let path = state.cache_path().to_path_buf();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let runner = runner_at(&path, base, 44);
        runner
            .register_collection_key_epoch_from(SPACE.to_string(), 1, [1; 32], 0)
            .await
            .unwrap();
        state
            .upsert_collection(CollectionRecord {
                id: SPACE.to_string(),
                name: name.into(),
                cmk: [1; 32],
                key_epoch: 1,
                sync_start_seq: 0,
                synced_items: 0,
                read_only,
                unsnapshotted: false,
                unsnapshotted_too_large: false,
            })
            .await;
        *state.bridge.lock().await = Some(runner.clone());
        (state, runner)
    }

    async fn edit(runner: &LocalBridgeRunner, item: uuid::Uuid, title: &str) -> uuid::Uuid {
        use kamori_pim::{PimResourceKind, PimValue};
        let fields = BTreeMap::from([("title".to_string(), PimValue::Text(title.into()))]);
        runner
            .upsert_pim_item(SPACE, item, PimResourceKind::Task, fields)
            .await
            .unwrap()
    }

    /// The window asks again every few seconds: reading must need no network.
    #[tokio::test]
    async fn space_states_name_the_space_and_are_read_without_a_network() {
        let (state, runner) = signed_in("http://127.0.0.1:9", "Family", true).await;
        let queued = edit(&runner, ITEM, "Milk").await;

        let states = read_space_states(&state).await.unwrap();
        assert_eq!(states.len(), 1);
        let space = &states[0];
        assert_eq!(space.space_id, SPACE.to_string());
        assert_eq!(space.name, "Family");
        assert!(space.available && space.read_only);
        assert_eq!(
            (space.pending, space.blocked, space.waiting_for_keys),
            (1, 0, 0)
        );
        assert_eq!((space.stopped.as_deref(), space.synced_at_ms), (None, None));
        assert!(read_held_edits(&state).await.unwrap().is_empty());

        // The key is gone: only the edit is left, and the name with it.
        runner
            .unregister_collection_key(SPACE.to_string())
            .await
            .unwrap();
        state.collections.write().await.clear();
        let states = read_space_states(&state).await.unwrap();
        assert_eq!(states.len(), 1);
        assert_eq!((states[0].available, states[0].name.as_str()), (false, ""));
        assert_eq!(states[0].pending, 1);
        let _ = queued;
    }

    #[tokio::test]
    async fn space_states_need_a_session() {
        let state = DesktopState::for_tests("http://127.0.0.1:9");
        assert_eq!(
            read_space_states(&state).await.unwrap_err().code,
            "session_ended"
        );
        assert_eq!(
            read_held_edits(&state).await.unwrap_err().code,
            "session_ended"
        );
        assert_eq!(
            retry_space_now(&state, SPACE).await.unwrap_err().code,
            "session_ended"
        );
        assert_eq!(
            discard_edit_now(&state, SPACE, ITEM, String::new())
                .await
                .unwrap_err()
                .code,
            "session_ended"
        );
    }

    #[tokio::test]
    async fn retry_space_sends_the_edit_that_was_released() {
        let cloud = Cloud::start();
        let (state, runner) = signed_in(&cloud.base, "Family", false).await;
        let blocked = edit(&runner, ITEM, "Milk").await;
        cloud.refuse(403, "space_read_only");
        let reports = runner.sync_spaces().await;
        assert!(reports[&SPACE].stopped.is_none(), "{:?}", reports[&SPACE]);
        let held = read_held_edits(&state).await.unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].operation_id, blocked.to_string());
        assert_eq!(held[0].space_name, "Family");
        assert_eq!(
            (
                held[0].title.as_str(),
                held[0].state.as_str(),
                held[0].reason_code.as_str()
            ),
            ("Milk", "blocked", "space_read_only")
        );
        assert_eq!(read_space_states(&state).await.unwrap()[0].blocked, 1);
        assert_eq!(cloud.uploads(), 0);

        // Retrying while the server still refuses blocks the edit again.
        retry_space_now(&state, SPACE).await.unwrap();
        assert_eq!(read_space_states(&state).await.unwrap()[0].blocked, 1);

        cloud.accept();
        retry_space_now(&state, SPACE).await.unwrap();
        assert_eq!(cloud.uploads(), 1);
        let space = &read_space_states(&state).await.unwrap()[0];
        assert_eq!((space.pending, space.blocked), (0, 0));
        assert!(read_held_edits(&state).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn discard_edit_removes_a_blocked_edit_and_its_dependants() {
        let cloud = Cloud::start();
        let (state, runner) = signed_in(&cloud.base, "Family", false).await;
        let root = edit(&runner, ITEM, "Milk").await;
        edit(&runner, ITEM, "Milk and bread").await;
        cloud.refuse(403, "space_read_only");
        runner.sync_spaces().await;
        let held = read_held_edits(&state).await.unwrap();
        assert_eq!((held.len(), held[0].dependents), (1, 1));

        let removed = discard_edit_now(&state, SPACE, root, held[0].chain_digest.clone())
            .await
            .unwrap();
        assert_eq!(removed, 2);
        assert!(read_held_edits(&state).await.unwrap().is_empty());
        assert!(read_space_states(&state).await.unwrap()[0].pending == 0);
    }

    /// A DAV app saved the item again while the confirmation was open: the user agreed
    /// to lose the edits made from it that were shown, not others.
    #[tokio::test]
    async fn discard_edit_refuses_a_chain_that_changed_since_it_was_shown() {
        let cloud = Cloud::start();
        let (state, runner) = signed_in(&cloud.base, "Family", false).await;
        let root = edit(&runner, ITEM, "Milk").await;
        edit(&runner, ITEM, "Milk and bread").await;
        cloud.refuse(403, "space_read_only");
        runner.sync_spaces().await;
        let shown = read_held_edits(&state).await.unwrap().remove(0);
        assert_eq!(shown.dependents, 1);
        edit(&runner, ITEM, "Milk, bread and eggs").await;

        let refused = discard_edit_now(&state, SPACE, root, shown.chain_digest).await;

        assert_eq!(refused.unwrap_err().code, "edit_changed");
        let held = read_held_edits(&state).await.unwrap();
        assert_eq!((held.len(), held[0].dependents), (1, 2));
        let now = held[0].chain_digest.clone();
        assert_eq!(discard_edit_now(&state, SPACE, root, now).await.unwrap(), 3);
        assert!(read_held_edits(&state).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn discard_edit_refuses_edits_that_wait_for_keys_and_edits_of_other_accounts() {
        let cloud = Cloud::start();
        let (state, runner) = signed_in(&cloud.base, "Family", false).await;
        let waiting = edit(&runner, ITEM, "Milk").await;
        cloud.refuse(409, "stale_key_epoch");
        runner.sync_spaces().await;
        let held = read_held_edits(&state).await.unwrap();
        assert_eq!(held[0].state, "waiting_for_keys");
        assert_eq!(
            read_space_states(&state).await.unwrap()[0].waiting_for_keys,
            1
        );
        let chain = read_held_edits(&state).await.unwrap()[0]
            .chain_digest
            .clone();
        assert!(
            discard_edit_now(&state, SPACE, waiting, chain.clone())
                .await
                .is_err()
        );
        assert_eq!(read_held_edits(&state).await.unwrap().len(), 1);

        // Another account of this computer shares the cache and sees none of it.
        let blocked = edit(&runner, uuid::Uuid::from_u128(0x62), "Bread").await;
        cloud.refuse(403, "space_read_only");
        runner.sync_spaces().await;
        let path = state.cache_path().to_path_buf();
        let other = runner_at(&path, &cloud.base, 45);
        other
            .register_collection_key_epoch_from(SPACE.to_string(), 1, [1; 32], 0)
            .await
            .unwrap();
        *state.bridge.lock().await = Some(other);
        assert!(read_held_edits(&state).await.unwrap().is_empty());
        assert!(
            discard_edit_now(&state, SPACE, blocked, chain)
                .await
                .is_err()
        );
        *state.bridge.lock().await = Some(runner);
        assert_eq!(read_held_edits(&state).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn stopped_space_is_reported_and_the_others_are_counted() {
        let state = DesktopState::for_tests("https://api.kamori.oddbench.org");
        let path = std::env::temp_dir().join(format!("desktop-{}.sqlite3", uuid::Uuid::new_v4()));
        let config = LocalBridgeConfig::new(path.clone(), "http://127.0.0.1:9", "A0")
            .with_sqlite_key([7; 32])
            .with_refresh_token("T0");
        let runner = LocalBridgeRunner::new(config).unwrap();
        *state.bridge.lock().await = Some(runner.clone());
        let [healthy, stopped, also_stopped] = [3, 1, 2].map(uuid::Uuid::from_u128);
        for id in [healthy, stopped, also_stopped] {
            state
                .upsert_collection(CollectionRecord {
                    id: id.to_string(),
                    name: id.to_string(),
                    cmk: [0_u8; 32],
                    key_epoch: 1,
                    sync_start_seq: 0,
                    synced_items: 0,
                    read_only: false,
                    unsnapshotted: false,
                    unsnapshotted_too_large: false,
                })
                .await;
        }
        let report = |applied, message: Option<&str>| SpaceSyncReport {
            applied,
            stopped: message.map(|message| SyncStop {
                reason: SyncStopReason::Unavailable,
                message: message.into(),
                server_busy: false,
            }),
            ..SpaceSyncReport::default()
        };
        let mut reports = BTreeMap::from([
            (healthy, report(4, None)),
            (stopped, report(2, Some("first"))),
            (also_stopped, report(0, Some("second"))),
        ]);
        let result = sync_reports_result(&reports);
        assert_eq!(result, Err(UiError::new("unavailable", "first")));
        record_cycle(&state, &runner, &reports, &result).await;
        assert_eq!(state.sync_status().problem.as_deref(), Some("unavailable"));
        assert_eq!(state.sync_status().stops.len(), 2);
        // What was received before the stop is stored and will not be counted again.
        for (id, expected) in [(healthy, 4), (stopped, 2), (also_stopped, 0)] {
            let collections = state.list_collections().await;
            let found = collections.iter().find(|one| one.id == id.to_string());
            assert_eq!(found.unwrap().synced_items, expected);
        }

        reports.retain(|id, _| *id == healthy);
        let result = sync_reports_result(&reports);
        assert_eq!(result, Ok(4));
        record_cycle(&state, &runner, &reports, &result).await;
        assert_eq!(state.sync_status().problem, None);
        assert!(state.sync_status().stops.is_empty());
        drop(runner);
        *state.bridge.lock().await = None;
        std::fs::remove_file(path).unwrap();
    }
}
