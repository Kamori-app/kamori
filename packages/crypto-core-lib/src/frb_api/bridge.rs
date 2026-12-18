use std::collections::BTreeMap;

use crate::{
    local_bridge_runner::{
        DavResourceKind, LocalBridgeConfig, LocalBridgeRunner, MaterializedPimBranch, SyncStopReason,
    },
    pim::{PimResourceKind, PimValue},
};

use super::{
    state::{
        MOBILE_BRIDGE_RUNTIME, MOBILE_COLLECTION_KEYS, MOBILE_DEVICE_SECRETS, MOBILE_REFRESH_TOKEN,
        MOBILE_RUNNER, MOBILE_RUNTIME_LEASE, MOBILE_SYNC_STARTS,
    },
    types::{
        MobileDeviceSecrets, MobileHeldEdit, MobileLabeledValue, MobilePimDraft, MobilePimItem,
        MobilePimTemporal, MobilePostalAddress, MobileRecurrenceOverride, MobileSpaceStatus,
        MobileSyncConfig, MobileSyncResult,
    },
};

pub(super) async fn mobile_runner() -> Result<LocalBridgeRunner, String> {
    ensure_runner(&mut *MOBILE_RUNNER.lock().await).await
}

/// Brings the statics up to the newest pair that the cache has for the known token, and
/// to the attempt id that is stored for it.
pub(super) async fn recover_credentials() -> Result<MobileSyncConfig, String> {
    let mut config = MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .clone()
        .ok_or_else(|| "mobile sync has not been configured yet".to_string())?;
    // On its own line: the lock is taken again below.
    let known = MOBILE_REFRESH_TOKEN.lock().await.clone();
    if let Some(imported) = known {
        let store = crate::local_bridge_runner::RefreshCredentialStore::open(
            config.sqlite_path.clone(),
            config.sqlite_key,
            &config.cloud_base_url,
            &imported,
            &config.username,
        )
        .map_err(|error| format!("Fresh sign-in required: {error}"))?;
        let imported_id = super::state::mobile_refresh_rotation_request_id(&imported).await?;
        let mut current = imported.clone();
        if let Some((access, refresh)) = store
            .recover(&imported)
            .map_err(|error| error.to_string())?
        {
            config.access_token = access;
            current = refresh;
        }
        // A pending native attempt wins over a stale OS-store request id. A
        // new generation receives its own id, durably before any request.
        let fallback = if current == imported {
            imported_id
        } else {
            uuid::Uuid::new_v4()
        };
        let request_id = store
            .begin_with_fallback(&current, fallback)
            .map_err(|error| error.to_string())?;
        super::state::import_mobile_refresh_credential(current, request_id).await;
        MOBILE_BRIDGE_RUNTIME.lock().await.last_config = Some(config.clone());
    }
    Ok(config)
}

/// Returns the live runner or builds it from the statics. The caller keeps
/// `MOBILE_RUNNER` locked meanwhile: two runners would rotate the same single-use
/// token independently.
pub(super) async fn ensure_runner(
    live: &mut Option<LocalBridgeRunner>,
) -> Result<LocalBridgeRunner, String> {
    if let Some(runner) = live {
        return Ok(runner.clone());
    }
    let config = recover_credentials().await?;
    let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
    let mut local_config = LocalBridgeConfig::new(
        config.sqlite_path,
        config.cloud_base_url,
        config.access_token,
    )
    .with_sqlite_key(config.sqlite_key);
    if let Some(refresh_token) = refresh_token {
        local_config = local_config.with_refresh_token(refresh_token);
    }
    if let Some(device) = MOBILE_DEVICE_SECRETS.lock().await.clone() {
        let device_id = uuid::Uuid::parse_str(&device.device_id)
            .map_err(|error| format!("invalid persisted mobile device id: {error}"))?;
        local_config =
            local_config.with_device_identity(crate::local_bridge_runner::LocalDeviceIdentity {
                device_id,
                signing_private_key: device.signing_private_key,
            });
    }
    let runner = LocalBridgeRunner::new(local_config).map_err(|error| error.to_string())?;
    for (collection_id, (key_epoch, cmk)) in MOBILE_COLLECTION_KEYS.lock().await.clone() {
        let sync_start_seq = MOBILE_SYNC_STARTS
            .lock()
            .await
            .get(&collection_id)
            .copied()
            .unwrap_or(0);
        runner
            .register_collection_key_epoch_from(collection_id, key_epoch, cmk, sync_start_seq)
            .await
            .map_err(|error| error.to_string())?;
    }
    *live = Some(runner.clone());
    Ok(runner)
}

/// Runs after every operation that may have rotated the token, also after a failed
/// one. A session that ended meanwhile has no live runner and keeps its state.
pub(super) async fn persist_runner_refresh_token() -> Result<(), String> {
    match MOBILE_RUNNER.lock().await.as_ref() {
        Some(runner) => super::state::copy_runner_credentials(runner).await,
        None => Ok(()),
    }
}

/// A relative path would resolve against the process working directory, which is
/// not writable on phones; the Dart side resolves it under the app data folder.
fn absolute_cache_path(sqlite_path: &str) -> Result<&std::path::Path, String> {
    let path = std::path::Path::new(sqlite_path);
    if !path.is_absolute() {
        return Err("sqlite cache path must be absolute".to_string());
    }
    Ok(path)
}

pub(super) async fn mobile_configure_sync_impl(
    cloud_base_url: String,
    sqlite_path: String,
    access_token: String,
    sqlite_key: [u8; 32],
    device: Option<MobileDeviceSecrets>,
    username: String,
    fresh_session: bool,
) -> Result<(), String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let cloud_base_url = crate::local_bridge_runner::normalize_cloud_base_url(&cloud_base_url)
        .map_err(|error| error.to_string())?;
    if cloud_base_url.trim().is_empty()
        || sqlite_path.trim().is_empty()
        || access_token.trim().is_empty()
        || username.trim().is_empty()
    {
        return Err("sync configuration fields must not be empty".to_string());
    }
    let cache_file = absolute_cache_path(&sqlite_path)?;
    // iOS AppDelegate may already have created the folder; create_dir_all tolerates that.
    if let Some(folder) = cache_file.parent() {
        std::fs::create_dir_all(folder)
            .map_err(|error| format!("create sqlite cache folder: {error}"))?;
    }
    let mut live = MOBILE_RUNNER.lock().await;
    super::state::retire_runner(&mut live).await;
    if fresh_session {
        let refresh = MOBILE_REFRESH_TOKEN
            .lock()
            .await
            .clone()
            .ok_or_else(|| "fresh sign-in refresh credential is required".to_string())?;
        crate::local_bridge_runner::RefreshCredentialStore::start_session(
            sqlite_path.clone(),
            sqlite_key,
            &cloud_base_url,
            &username,
            &access_token,
            &refresh,
        )
        .map_err(|error| error.to_string())?;
    }
    let mut runtime = MOBILE_BRIDGE_RUNTIME.lock().await;
    runtime.last_config = Some(MobileSyncConfig {
        username,
        cloud_base_url,
        sqlite_path,
        access_token,
        sqlite_key,
    });
    drop(runtime);
    if let Some(device) = device {
        *MOBILE_DEVICE_SECRETS.lock().await = Some(device);
    }
    ensure_runner(&mut live).await.map(|_| ())
}

pub(super) async fn mobile_reset_unreadable_cache_impl(
    sqlite_path: String,
    sqlite_key: Option<[u8; 32]>,
) -> Result<String, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let cache_file = absolute_cache_path(&sqlite_path)?.to_path_buf();
    // Locked until the reset ends, so that nobody rebuilds the runner meanwhile. The
    // configuration and the credentials stay: after a refusal the next call rebuilds it.
    let mut live = MOBILE_RUNNER.lock().await;
    let runner = super::state::retire_runner(&mut live).await;
    crate::local_bridge_runner::rt::spawn_blocking(move || {
        // Our own runner would make the file count as in use.
        drop(runner);
        crate::local_bridge_runner::reset_unreadable_cache(&cache_file, sqlite_key.map(Into::into))
    })
    .await
    .map_err(|error| format!("reset the local cache: {error}"))?
    .map(|aside| aside.suffix)
    .map_err(|error| format!("{error:#}"))
}

pub(super) async fn mobile_cache_file_exists_impl(sqlite_path: String) -> Result<bool, String> {
    let cache_file = absolute_cache_path(&sqlite_path)?.to_path_buf();
    crate::local_bridge_runner::rt::spawn_blocking(move || {
        for end in ["", "-wal", "-shm"] {
            let mut file = cache_file.clone().into_os_string();
            file.push(end);
            let file = std::path::PathBuf::from(file);
            if file
                .try_exists()
                .map_err(|error| format!("look for {}: {error}", file.display()))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await
    .map_err(|error| format!("look for the local cache: {error}"))?
}

pub(super) async fn mobile_sync_now_impl() -> Result<MobileSyncResult, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    if MOBILE_COLLECTION_KEYS.lock().await.is_empty() {
        return Err("no collection keys are registered for sync".to_string());
    }
    let runner = mobile_runner().await?;
    let reports = runner.sync_spaces().await;
    persist_runner_refresh_token().await?;
    sync_result(reports)
}

/// An ended session is an error, because the sign-in has to be repeated. Any other stop
/// is shown at its space, and only a temporary one asks for another pass.
pub(super) fn sync_result(
    reports: std::collections::BTreeMap<uuid::Uuid, crate::local_bridge_runner::SpaceSyncReport>,
) -> Result<MobileSyncResult, String> {
    let mut result = MobileSyncResult {
        applied: 0,
        retry_later: false,
    };
    for report in reports.into_values() {
        result.applied = result.applied.saturating_add(report.applied);
        match report.stopped {
            Some(stop) if stop.reason == SyncStopReason::SessionEnded => {
                return Err(stop.message);
            }
            Some(stop) => {
                result.retry_later |= matches!(
                    stop.reason,
                    SyncStopReason::Offline
                        | SyncStopReason::RateLimited
                        | SyncStopReason::Unavailable
                        | SyncStopReason::ReadTooSlow
                );
            }
            None => {}
        }
    }
    Ok(result)
}

pub(super) async fn mobile_space_statuses_impl() -> Result<Vec<MobileSpaceStatus>, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let statuses = mobile_runner()
        .await?
        .space_statuses()
        .await
        .map_err(|error| format!("{error:#}"))?;
    Ok(statuses
        .into_iter()
        .map(|status| MobileSpaceStatus {
            space_id: status.space_id.to_string(),
            available: status.available,
            synced_at_ms: status.synced_at_ms,
            stopped: status.stopped.map(|reason| reason.as_str().to_string()),
            pending: status.pending,
            blocked: status.blocked,
            waiting_for_keys: status.waiting_for_keys,
        })
        .collect())
}

pub(super) async fn mobile_held_edits_impl() -> Result<Vec<MobileHeldEdit>, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let edits = mobile_runner()
        .await?
        .held_edits()
        .await
        .map_err(|error| format!("{error:#}"))?;
    Ok(edits
        .into_iter()
        .map(|edit| MobileHeldEdit {
            space_id: edit.space_id.to_string(),
            operation_id: edit.operation_id.to_string(),
            title: edit.title,
            deletes_item: edit.deletes_item,
            state: edit.state.as_str().to_string(),
            reason_code: edit.reason_code,
            dependents: edit.dependents,
            chain_digest: edit.chain_digest,
        })
        .collect())
}

pub(super) async fn mobile_release_blocked_edits_impl(space_id: String) -> Result<(), String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let space_id = parse_space_id(&space_id)?;
    mobile_runner()
        .await?
        .release_blocked_edits(space_id)
        .await
        .map_err(|error| format!("{error:#}"))
}

pub(super) async fn mobile_discard_blocked_edit_impl(
    space_id: String,
    operation_id: String,
    shown_chain: String,
) -> Result<u32, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let space_id = parse_space_id(&space_id)?;
    let operation_id = uuid::Uuid::parse_str(&operation_id)
        .map_err(|error| format!("invalid operation id: {error}"))?;
    // Edits can be made from this one between the dialog and the tap: nothing goes
    // unless the chain is still the one the user confirmed.
    mobile_runner()
        .await?
        .discard_blocked_edit(space_id, operation_id, Some(shown_chain))
        .await
        .map_err(|error| {
            let changed = error
                .chain()
                .any(|cause| cause.is::<crate::local_bridge_runner::EditChanged>());
            if changed {
                format!("{EDIT_CHANGED} {error:#}")
            } else {
                format!("{error:#}")
            }
        })
}

/// How the error of a discard starts when the chain is not the one the user confirmed.
/// Nothing was deleted; the app reads the edits again and asks with the new number.
pub(super) const EDIT_CHANGED: &str = "edit_changed:";

fn parse_space_id(space_id: &str) -> Result<uuid::Uuid, String> {
    uuid::Uuid::parse_str(space_id).map_err(|error| format!("invalid security-space id: {error}"))
}

/// The error of a pass that has to be repeated at once. The app knows it by this text.
pub(super) const SEND_AGAIN: &str = "send_again: saved edits are still waiting";

/// Sends what is queued and leaves the statics alone, because it runs beside whoever
/// holds the session. Without a live runner nothing can have been saved.
pub(super) async fn mobile_send_pending_impl() -> Result<(), String> {
    // The pass starts under the lock and keeps nothing of the runner, so whoever
    // retires the runner can wait for the end of both.
    let pass = match MOBILE_RUNNER.lock().await.as_ref() {
        Some(runner) => runner.send_pending(),
        None => return Ok(()),
    };
    let reports = pass.await;
    if reports.values().any(|report| report.send_again) {
        return Err(SEND_AGAIN.to_string());
    }
    let stops = reports.into_values().filter_map(|report| report.stopped);
    match stops.map(|stop| stop.message).next() {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

fn materialize_mobile_item(branch: MaterializedPimBranch) -> Option<MobilePimItem> {
    if branch.deleted {
        return None;
    }
    let payload = branch.payload?;
    let parsed_kind = match branch.kind {
        DavResourceKind::Contact => PimResourceKind::Contact,
        DavResourceKind::Calendar => {
            crate::pim::validate_dav_projection(false, &payload).ok()?
        }
        DavResourceKind::Note => return None,
    };
    let resource_kind = match parsed_kind {
        PimResourceKind::Contact => "contact",
        PimResourceKind::Task => "task",
        PimResourceKind::CalendarEvent => "calendar_event",
    };
    let fields = crate::pim::projection_fields(&payload, parsed_kind).ok()?;
    let title = pim_text(&fields, "title").unwrap_or_default();
    Some(MobilePimItem {
        space_id: branch.space_id.to_string(),
        resource_id: branch.logical_resource_id.to_string(),
        projection_id: branch.projection_resource_id,
        head_operation_id: branch.head_operation_id.to_string(),
        resource_kind: resource_kind.to_string(),
        title,
        completed: pim_boolean(&fields, "completed"),
        completed_at: pim_text(&fields, "completed_at"),
        notes: pim_text(&fields, "notes"),
        starts_at: pim_temporal(&fields, "starts_at"),
        ends_at: pim_temporal(&fields, "ends_at"),
        due_at: pim_temporal(&fields, "due_at"),
        priority: pim_integer(&fields, "priority").unwrap_or(0),
        location: pim_text(&fields, "location"),
        recurrence_rule: pim_text(&fields, "recurrence_rule"),
        recurrence_exdates: pim_temporal_records(&fields, "recurrence_exdates"),
        recurrence_rdates: pim_temporal_records(&fields, "recurrence_rdates"),
        recurrence_overrides: pim_recurrence_overrides(&fields),
        recurrence_unsupported: pim_text_list(&fields, "recurrence_unsupported"),
        reminder_minutes: pim_integer(&fields, "reminder_minutes"),
        categories: pim_text_list(&fields, "categories"),
        name_prefix: pim_record_value(&fields, "name", "prefix"),
        given_name: pim_record_value(&fields, "name", "given"),
        middle_name: pim_record_value(&fields, "name", "middle"),
        family_name: pim_record_value(&fields, "name", "family"),
        name_suffix: pim_record_value(&fields, "name", "suffix"),
        emails: pim_labeled_values(&fields, "emails"),
        phones: pim_labeled_values(&fields, "phones"),
        addresses: pim_addresses(&fields),
        organization: pim_text(&fields, "organization"),
        job_title: pim_text(&fields, "job_title"),
        birthday: pim_text(&fields, "birthday"),
        url: pim_text(&fields, "url"),
        favorite: pim_boolean(&fields, "favorite"),
        conflict: branch.conflict,
    })
}

fn pim_text(fields: &BTreeMap<String, PimValue>, name: &str) -> Option<String> {
    match fields.get(name) {
        Some(PimValue::Text(value)) => Some(value.clone()),
        _ => None,
    }
}

fn pim_boolean(fields: &BTreeMap<String, PimValue>, name: &str) -> bool {
    matches!(fields.get(name), Some(PimValue::Boolean(true)))
}

fn pim_integer(fields: &BTreeMap<String, PimValue>, name: &str) -> Option<i64> {
    match fields.get(name) {
        Some(PimValue::Integer(value)) => Some(*value),
        _ => None,
    }
}

fn pim_text_list(fields: &BTreeMap<String, PimValue>, name: &str) -> Vec<String> {
    match fields.get(name) {
        Some(PimValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn pim_record_value(
    fields: &BTreeMap<String, PimValue>,
    name: &str,
    key: &str,
) -> String {
    match fields.get(name) {
        Some(PimValue::Record(record)) => record.get(key).cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

fn pim_temporal(fields: &BTreeMap<String, PimValue>, name: &str) -> Option<MobilePimTemporal> {
    let PimValue::Record(record) = fields.get(name)? else { return None; };
    pim_temporal_record(record, "")
}

fn pim_temporal_record(record: &BTreeMap<String, String>, prefix: &str) -> Option<MobilePimTemporal> {
    Some(MobilePimTemporal {
        kind: record.get(&format!("{prefix}kind"))?.clone(),
        date: record.get(&format!("{prefix}date")).cloned(),
        utc: record.get(&format!("{prefix}utc")).cloned(),
        local: record.get(&format!("{prefix}local")).cloned(),
        timezone: record.get(&format!("{prefix}timezone")).cloned(),
    })
}

fn pim_temporal_records(fields: &BTreeMap<String, PimValue>, name: &str) -> Vec<MobilePimTemporal> {
    match fields.get(name) {
        Some(PimValue::Records(records)) => records.iter().filter_map(|record| pim_temporal_record(record, "")).collect(),
        _ => Vec::new(),
    }
}

fn pim_recurrence_overrides(fields: &BTreeMap<String, PimValue>) -> Vec<MobileRecurrenceOverride> {
    match fields.get("recurrence_overrides") {
        Some(PimValue::Records(records)) => records.iter().filter_map(|record| Some(MobileRecurrenceOverride {
            recurrence_id: pim_temporal_record(record, "recurrence_id_")?,
            starts_at: pim_temporal_record(record, "starts_at_"),
            ends_at: pim_temporal_record(record, "ends_at_"),
            title: record.get("title").cloned(),
            notes: record.get("notes").cloned(),
            location: record.get("location").cloned(),
            cancelled: record.get("cancelled").is_some_and(|value| value == "true"),
        })).collect(),
        _ => Vec::new(),
    }
}

fn pim_labeled_values(
    fields: &BTreeMap<String, PimValue>,
    name: &str,
) -> Vec<MobileLabeledValue> {
    match fields.get(name) {
        Some(PimValue::Records(records)) => records
            .iter()
            .filter_map(|record| {
                let value = record.get("value")?.clone();
                Some(MobileLabeledValue {
                    label: record.get("label").cloned().unwrap_or_default(),
                    value,
                    raw_head: record.get("raw_head").cloned(),
                })
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn pim_addresses(fields: &BTreeMap<String, PimValue>) -> Vec<MobilePostalAddress> {
    match fields.get("addresses") {
        Some(PimValue::Records(records)) => records
            .iter()
            .map(|record| MobilePostalAddress {
                label: record.get("label").cloned().unwrap_or_default(),
                raw_head: record.get("raw_head").cloned(),
                po_box: record.get("po_box").cloned().unwrap_or_default(),
                extended: record.get("extended").cloned().unwrap_or_default(),
                street: record.get("street").cloned().unwrap_or_default(),
                locality: record.get("locality").cloned().unwrap_or_default(),
                region: record.get("region").cloned().unwrap_or_default(),
                postal_code: record.get("postal_code").cloned().unwrap_or_default(),
                country: record.get("country").cloned().unwrap_or_default(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_pim_kind(value: &str) -> Result<PimResourceKind, String> {
    match value.trim() {
        "calendar_event" => Ok(PimResourceKind::CalendarEvent),
        "task" => Ok(PimResourceKind::Task),
        "contact" => Ok(PimResourceKind::Contact),
        _ => Err("resource kind must be calendar_event, task, or contact".to_string()),
    }
}

fn optional_text_value(value: &Option<String>) -> PimValue {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| PimValue::Text(value.to_string()))
        .unwrap_or(PimValue::Null)
}

fn mobile_temporal_value(value: &MobilePimTemporal) -> PimValue {
    let mut record = BTreeMap::from([("kind".to_string(), value.kind.clone())]);
    for (name, value) in [
        ("date", &value.date),
        ("utc", &value.utc),
        ("local", &value.local),
        ("timezone", &value.timezone),
    ] {
        if let Some(value) = value {
            record.insert(name.to_string(), value.clone());
        }
    }
    PimValue::Record(record)
}

fn draft_fields(draft: &MobilePimDraft, title: &str) -> BTreeMap<String, PimValue> {
    let temporal = |value: &Option<MobilePimTemporal>| {
        value
            .as_ref()
            .map(mobile_temporal_value)
            .unwrap_or(PimValue::Null)
    };
    let labeled_values = |values: &[MobileLabeledValue]| {
        PimValue::Records(
            values
                .iter()
                .filter(|value| !value.value.trim().is_empty())
                .map(|value| {
                    let mut record = BTreeMap::from([
                        ("label".to_string(), value.label.trim().to_string()),
                        ("value".to_string(), value.value.trim().to_string()),
                    ]);
                    if let Some(raw_head) = &value.raw_head {
                        record.insert("raw_head".to_string(), raw_head.clone());
                    }
                    record
                })
                .collect(),
        )
    };
    let addresses = draft
        .addresses
        .iter()
        .map(|address| {
            let mut record = BTreeMap::from([
                ("label".to_string(), address.label.trim().to_string()),
                ("po_box".to_string(), address.po_box.trim().to_string()),
                ("extended".to_string(), address.extended.trim().to_string()),
                ("street".to_string(), address.street.trim().to_string()),
                ("locality".to_string(), address.locality.trim().to_string()),
                ("region".to_string(), address.region.trim().to_string()),
                ("postal_code".to_string(), address.postal_code.trim().to_string()),
                ("country".to_string(), address.country.trim().to_string()),
            ]);
            if let Some(raw_head) = &address.raw_head {
                record.insert("raw_head".to_string(), raw_head.clone());
            }
            record
        })
        .filter(|address| {
            ["po_box", "extended", "street", "locality", "region", "postal_code", "country"]
                .iter()
                .any(|key| address.get(*key).is_some_and(|value| !value.is_empty()))
        })
        .collect();
    BTreeMap::from([
        ("title".to_string(), PimValue::Text(title.to_string())),
        ("completed_at".to_string(), optional_text_value(&draft.completed_at)),
        ("notes".to_string(), optional_text_value(&draft.notes)),
        ("starts_at".to_string(), temporal(&draft.starts_at)),
        ("ends_at".to_string(), temporal(&draft.ends_at)),
        ("due_at".to_string(), temporal(&draft.due_at)),
        ("priority".to_string(), PimValue::Integer(draft.priority)),
        ("location".to_string(), optional_text_value(&draft.location)),
        (
            "recurrence_rule".to_string(),
            optional_text_value(&draft.recurrence_rule),
        ),
        (
            "reminder_minutes".to_string(),
            draft
                .reminder_minutes
                .map(PimValue::Integer)
                .unwrap_or(PimValue::Null),
        ),
        (
            "categories".to_string(),
            PimValue::TextList(
                draft
                    .categories
                    .iter()
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty())
                    .collect(),
            ),
        ),
        (
            "name".to_string(),
            PimValue::Record(BTreeMap::from([
                ("prefix".to_string(), draft.name_prefix.trim().to_string()),
                ("given".to_string(), draft.given_name.trim().to_string()),
                ("middle".to_string(), draft.middle_name.trim().to_string()),
                ("family".to_string(), draft.family_name.trim().to_string()),
                ("suffix".to_string(), draft.name_suffix.trim().to_string()),
            ])),
        ),
        ("emails".to_string(), labeled_values(&draft.emails)),
        ("phones".to_string(), labeled_values(&draft.phones)),
        ("addresses".to_string(), PimValue::Records(addresses)),
        (
            "organization".to_string(),
            optional_text_value(&draft.organization),
        ),
        ("job_title".to_string(), optional_text_value(&draft.job_title)),
        ("birthday".to_string(), optional_text_value(&draft.birthday)),
        ("url".to_string(), optional_text_value(&draft.url)),
        ("favorite".to_string(), PimValue::Boolean(draft.favorite)),
    ])
}

pub(super) async fn mobile_list_pim_items_impl() -> Result<Vec<MobilePimItem>, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let runner = mobile_runner().await?;
    let mut items = Vec::new();
    let space_ids = MOBILE_COLLECTION_KEYS
        .lock()
        .await
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    for space_id in space_ids {
        let space_id = uuid::Uuid::parse_str(&space_id)
            .map_err(|error| format!("invalid security-space id: {error}"))?;
        let branches = runner
            .list_materialized_pim_branches(space_id)
            .await
            .map_err(|error| error.to_string())?;
        items.extend(branches.into_iter().filter_map(materialize_mobile_item));
    }
    items.sort_by_key(|item| item.title.to_lowercase());
    Ok(items)
}

/// The categories as the phone's form shows them (joined with ", ") and reads them
/// back: split at every comma, trimmed, the empty ones dropped.
fn phone_form_categories(values: &[String]) -> Vec<String> {
    values
        .join(", ")
        .split(',')
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

pub(super) async fn mobile_upsert_pim_item_impl(
    draft: MobilePimDraft,
) -> Result<MobilePimItem, String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let space_id = uuid::Uuid::parse_str(&draft.space_id)
        .map_err(|error| format!("invalid security-space id: {error}"))?;
    let resource_id = draft.resource_id
        .as_deref()
        .map(uuid::Uuid::parse_str)
        .transpose()
        .map_err(|error| format!("invalid PIM resource id: {error}"))?
        .unwrap_or_else(uuid::Uuid::new_v4);
    let kind = parse_pim_kind(&draft.resource_kind)?;
    let expected_head = draft.head_operation_id
        .as_deref()
        .map(uuid::Uuid::parse_str)
        .transpose()
        .map_err(|error| format!("invalid PIM branch head: {error}"))?;
    if draft.projection_id.is_some() != expected_head.is_some() {
        return Err("projection_id and head_operation_id must be supplied together".to_string());
    }
    let title = draft.title.trim().to_string();
    if title.is_empty() || title.chars().count() > 500 {
        return Err("title must contain 1 to 500 characters".to_string());
    }
    let runner = mobile_runner().await?;
    let existing = if let Some(projection_id) = draft.projection_id.as_deref() {
        runner
            .list_materialized_pim_branches(space_id)
            .await
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|branch| branch.projection_resource_id == projection_id)
            .and_then(|branch| branch.payload)
            .map(|payload| {
                let fields = crate::pim::projection_fields(&payload, kind)?;
                let has_end = crate::pim::projection_property(&payload, kind, "DTEND")?.is_some();
                anyhow::Ok((fields, has_end))
            })
            .transpose()
            .map_err(|error| error.to_string())?
    } else {
        None
    };
    let mut fields = draft_fields(&draft, &title);
    match kind {
        PimResourceKind::Task => {
            fields.insert("completed".to_string(), PimValue::Boolean(draft.completed));
        }
        PimResourceKind::Contact => {}
        PimResourceKind::CalendarEvent => {
            draft.starts_at
                .as_ref()
                .ok_or_else(|| "calendar event start is required".to_string())?;
            if draft.projection_id.is_none() {
                draft.ends_at
                    .as_ref()
                    .ok_or_else(|| "new calendar event end is required".to_string())?;
            }
        }
    }
    if kind != PimResourceKind::Contact {
        fields.insert(
            "dtstamp".to_string(),
            PimValue::Text(
                crate::local_bridge_runner::current_ical_utc()
                    .map_err(|error| error.to_string())?,
            ),
        );
    }
    if let Some((existing_fields, has_end)) = existing.as_ref() {
        fields.retain(|name, value| {
            name == "dtstamp"
                || match existing_fields.get(name) {
                    // The form shows the stored categories joined and splits them again:
                    // when they come back as the form made them, the user did not touch
                    // them, and every CATEGORIES line stays as it was.
                    Some(PimValue::TextList(existing)) if name == "categories" => {
                        PimValue::TextList(existing.clone()) != *value
                            && PimValue::TextList(phone_form_categories(existing)) != *value
                    }
                    Some(existing) => existing != value,
                    None => !matches!(value, PimValue::Null),
                }
        });
        // The end line is there but cannot be read, so the editor did not show it. It
        // belongs to the old start: neither keep it with a new one nor drop it silently.
        if kind == PimResourceKind::CalendarEvent
            && *has_end
            && !existing_fields.contains_key("ends_at")
            && fields.contains_key("starts_at")
            && draft.ends_at.is_none()
        {
            return Err(
                "event_end_required: the stored end cannot be read, choose a new one".to_string(),
            );
        }
    }
    let result = match (draft.projection_id.as_ref(), expected_head) {
        (Some(projection_id), Some(expected_head)) => runner
            .upsert_pim_branch(
                space_id,
                resource_id,
                projection_id.clone(),
                expected_head,
                kind,
                fields.clone(),
            )
            .await,
        (None, None) => runner
            .upsert_pim_item(space_id, resource_id, kind, fields.clone())
            .await,
        _ => unreachable!("paired branch fields were validated"),
    };
    let head_operation_id = result.map_err(|error| error.to_string())?;
    runner
        .list_materialized_pim_branches(space_id)
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .find(|branch| branch.head_operation_id == head_operation_id)
        .and_then(materialize_mobile_item)
        .ok_or_else(|| "saved PIM branch could not be materialized".to_string())
}

pub(super) async fn mobile_delete_pim_item_impl(
    space_id: String,
    resource_id: String,
    projection_id: String,
    head_operation_id: String,
    resource_kind: String,
) -> Result<(), String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    let space_id = uuid::Uuid::parse_str(&space_id)
        .map_err(|error| format!("invalid security-space id: {error}"))?;
    let resource_id = uuid::Uuid::parse_str(&resource_id)
        .map_err(|error| format!("invalid PIM resource id: {error}"))?;
    let kind = parse_pim_kind(&resource_kind)?;
    let head_operation_id = uuid::Uuid::parse_str(&head_operation_id)
        .map_err(|error| format!("invalid PIM branch head: {error}"))?;
    let runner = mobile_runner().await?;
    runner
        .delete_pim_branch(
            space_id,
            resource_id,
            projection_id,
            head_operation_id,
            kind,
        )
        .await
        .map(drop)
        .map_err(|error| error.to_string())
}

pub(super) async fn mobile_register_collection_key_impl(
    collection_id: String,
    key_epoch: u32,
    sync_start_seq: u64,
    cmk: [u8; 32],
) -> Result<(), String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    if key_epoch == 0 {
        return Err("key_epoch must be positive".to_string());
    }
    install_collection_key(collection_id, key_epoch, sync_start_seq, cmk).await
}

/// Remembers a space key for later runners and gives it to the live one.
pub(super) async fn install_collection_key(
    collection_id: String,
    key_epoch: u32,
    sync_start_seq: u64,
    cmk: [u8; 32],
) -> Result<(), String> {
    MOBILE_COLLECTION_KEYS
        .lock()
        .await
        .insert(collection_id.clone(), (key_epoch, cmk));
    MOBILE_SYNC_STARTS
        .lock()
        .await
        .insert(collection_id.clone(), sync_start_seq);
    let runner = { MOBILE_RUNNER.lock().await.clone() };
    if let Some(runner) = runner {
        runner
            .register_collection_key_epoch_from(collection_id, key_epoch, cmk, sync_start_seq)
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(super) async fn mobile_unregister_collection_key_impl(
    collection_id: String,
) -> Result<(), String> {
    let _lease = MOBILE_RUNTIME_LEASE.lock().await;
    forget_collection_key(&collection_id).await;
    Ok(())
}

/// Opposite of [`install_collection_key`].
pub(super) async fn forget_collection_key(collection_id: &str) {
    MOBILE_COLLECTION_KEYS.lock().await.remove(collection_id);
    MOBILE_SYNC_STARTS.lock().await.remove(collection_id);
    let runner = { MOBILE_RUNNER.lock().await.clone() };
    if let Some(runner) = runner {
        let _ = runner.unregister_collection_key(collection_id).await;
    }
}

#[cfg(test)]
#[path = "bridge_corpus_tests.rs"]
mod corpus_tests;
