//! Writes operations together with everything derived from them.
//!
//! The functions run inside the caller's transaction and never open their own.
//! SQLite failures stay reachable with `downcast_ref::<rusqlite::Error>()`, so a
//! caller can tell a storage failure from an operation it cannot apply.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, Transaction};
use uuid::Uuid;

use super::{
    cache::{
        CachedOperationState, advance_last_seq, confirmed_versions, is_covered, load_last_seq,
        load_operation_state, load_skipped_through, quarantine_operation, quarantined_operations,
        queue_operation, reconcile_pim_stream, remove_quarantined_operation, rename_item,
        store_checkpoint, upsert_operation_state,
    },
    cloud::CloudOperationsPage,
    dav_kind, dav_resource_id, default_resource_id, operation_resource_id, outbox, sync_scope,
};
use crate::{
    operation_envelope::{EnvelopeKind, OperationEnvelopeV1},
    pim::{PimOperationV1, PimSnapshotV2, materialize_projection},
};

/// Quarantined operations with this reason may become applicable later.
const UNRESOLVED_PIM_GRAPH: &str = "unresolved_pim_graph";

#[cfg(test)]
thread_local! {
    /// How often this thread tried a quarantined operation again.
    pub(super) static QUARANTINE_RETRIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) struct PageOutcome {
    pub(crate) applied: u64,
    pub(crate) cursor: u64,
    /// Why the page was not finished. Everything before that point is stored.
    pub(crate) stopped: Option<anyhow::Error>,
}

/// The log continues with a key this device does not have. It may arrive later.
#[derive(Debug, thiserror::Error)]
#[error("missing security-space key epoch {key_epoch} before cursor {space_seq}")]
pub(crate) struct MissingKey {
    key_epoch: u32,
    space_seq: u64,
}

enum Payload {
    Operation(PimOperationV1),
    Snapshot(PimSnapshotV2),
}

/// Why an operation from the log was not applied.
enum Refusal {
    /// Only this operation is unusable. It is kept aside and the page goes on.
    Quarantine(&'static str, anyhow::Error),
    /// The operation may be fine, but this device cannot handle it yet. Skipping
    /// it would lose it, so the cursor must stay in front of it.
    Stop(anyhow::Error),
}

/// Applies a page of the cloud log, then retries quarantined operations that were
/// waiting for something. The caller's transaction commits the projection and the
/// cursor together, so an interrupted page is downloaded and applied again.
///
/// Returns an error only for a storage failure. The caller must then roll back:
/// moving on would quarantine good operations because of a full disk.
pub(crate) fn apply_page(
    tx: &mut Transaction<'_>,
    space_id: Uuid,
    keys: &BTreeMap<u32, [u8; 32]>,
    directory: &HashMap<Uuid, Vec<u8>>,
    page: &CloudOperationsPage,
) -> Result<PageOutcome> {
    let mut applied = 0_u64;
    let mut changed_items = HashSet::new();
    let mut handled_through = None;
    let mut stopped = None;
    for stored in &page.operations {
        let (envelope, space_seq) = (&stored.envelope, stored.space_seq);
        let result = match open_envelope(envelope, space_seq, keys, directory) {
            Ok(Payload::Operation(operation)) => attempt(tx, |tx| {
                apply_operation(tx, space_id, space_seq, envelope, operation)
            })?
            .map_err(|error| Refusal::Quarantine(UNRESOLVED_PIM_GRAPH, error)),
            Ok(Payload::Snapshot(snapshot)) => attempt(tx, |tx| {
                apply_snapshot(tx, space_id, space_seq, envelope, snapshot)
            })?
            .map_err(Refusal::Stop),
            Err(refusal) => Err(refusal),
        };
        match result {
            Ok(()) => {
                applied += 1;
                changed_items.insert(envelope.stream_id);
            }
            Err(Refusal::Quarantine(reason_code, error)) => {
                tracing::warn!(
                    %space_id,
                    client_op_id = %envelope.client_op_id,
                    space_seq,
                    reason_code,
                    %error,
                    "quarantined an authenticated operation that cannot be applied"
                );
                quarantine_operation(tx, envelope, space_seq, reason_code)?;
            }
            Err(Refusal::Stop(error)) => {
                stopped = Some(error);
                break;
            }
        }
        handled_through = Some(space_seq);
    }
    if stopped.is_none() && !page.operations.is_empty() {
        handled_through = Some(page.next_cursor);
    }
    let scope = sync_scope(space_id);
    if let Some(space_seq) = handled_through {
        advance_last_seq(tx, &scope, space_seq)?;
    }
    applied += retry_unresolved(tx, space_id, keys, directory, &changed_items)?;
    Ok(PageOutcome {
        applied,
        // Another sync of the same space may already be further ahead.
        cursor: load_last_seq(tx, &scope)?,
        stopped,
    })
}

/// Runs `f` so that it either completes or leaves nothing behind in `tx`. The
/// outer error is a storage failure, the inner one says why `f` cannot be applied.
fn attempt(
    tx: &mut Transaction<'_>,
    f: impl FnOnce(&Connection) -> Result<()>,
) -> Result<Result<()>> {
    let savepoint = tx.savepoint()?;
    match f(&savepoint) {
        Ok(()) => {
            savepoint.commit()?;
            Ok(Ok(()))
        }
        Err(error) if is_storage_failure(&error) => Err(error),
        Err(error) => {
            // Rolls back and releases, and unlike a drop reports a failure.
            savepoint.finish()?;
            Ok(Err(error))
        }
    }
}

/// `rusqlite` also reports a row it cannot convert. That concerns one operation,
/// while a failure of SQLite itself would hit every following one as well.
fn is_storage_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref(),
            Some(rusqlite::Error::SqliteFailure(..))
        )
    })
}

/// Verifies, decrypts and decodes an envelope.
fn open_envelope(
    envelope: &OperationEnvelopeV1,
    space_seq: u64,
    keys: &BTreeMap<u32, [u8; 32]>,
    directory: &HashMap<Uuid, Vec<u8>>,
) -> Result<Payload, Refusal> {
    let public_key = directory
        .get(&envelope.author_device_id)
        .ok_or_else(|| Refusal::Stop(anyhow!("operation author key is missing")))?;
    envelope
        .verify(public_key)
        .context("verify operation author signature")
        .map_err(Refusal::Stop)?;
    let key = keys.get(&envelope.key_epoch).ok_or_else(|| {
        let key_epoch = envelope.key_epoch;
        Refusal::Stop(
            MissingKey {
                key_epoch,
                space_seq,
            }
            .into(),
        )
    })?;
    let plaintext = envelope
        .open(key)
        .map_err(|error| Refusal::Quarantine("invalid_ciphertext", error))?;
    match envelope.envelope_kind {
        EnvelopeKind::Operation => {
            let operation = PimOperationV1::decode(&plaintext)
                .map_err(|error| Refusal::Quarantine("invalid_operation", error))?;
            if operation_resource_id(&operation) != envelope.stream_id {
                return Err(Refusal::Quarantine(
                    "operation_stream_mismatch",
                    anyhow!("operation stream mismatch"),
                ));
            }
            Ok(Payload::Operation(operation))
        }
        EnvelopeKind::Snapshot => {
            let snapshot = PimSnapshotV2::decode(&plaintext)
                .map_err(|error| Refusal::Quarantine("invalid_snapshot", error))?;
            if snapshot.resource_id != envelope.stream_id
                || snapshot.covers_through_space_seq > space_seq
            {
                return Err(Refusal::Quarantine(
                    "invalid_snapshot_context",
                    anyhow!("snapshot does not match its envelope"),
                ));
            }
            Ok(Payload::Snapshot(snapshot))
        }
        EnvelopeKind::Control => Err(Refusal::Stop(anyhow!(
            "unsupported mandatory key-control envelope version"
        ))),
    }
}

/// Applies quarantined operations whose missing parent has arrived since. The parent
/// belongs to the same item, so the other items are left alone. One operation may be
/// the parent of another, so it goes on while any of them succeeds.
///
/// What a snapshot covers is settled whatever was wrong with it. Opening it first
/// would fail on a device that has only the current key.
fn retry_unresolved(
    tx: &mut Transaction<'_>,
    space_id: Uuid,
    keys: &BTreeMap<u32, [u8; 32]>,
    directory: &HashMap<Uuid, Vec<u8>>,
    changed_items: &HashSet<Uuid>,
) -> Result<u64> {
    if changed_items.is_empty() {
        return Ok(0);
    }
    let mut waiting = Vec::new();
    let collection_id = space_id.to_string();
    for (envelope, space_seq, reason_code) in quarantined_operations(tx, space_id)? {
        if !changed_items.contains(&envelope.stream_id) {
            continue;
        }
        if is_covered(tx, &collection_id, envelope.stream_id, space_seq)? {
            remove_quarantined_operation(tx, space_id, envelope.client_op_id)?;
            continue;
        }
        if reason_code != UNRESOLVED_PIM_GRAPH {
            continue;
        }
        #[cfg(test)]
        QUARANTINE_RETRIES.set(QUARANTINE_RETRIES.get() + 1);
        if let Ok(Payload::Operation(operation)) =
            open_envelope(&envelope, space_seq, keys, directory)
        {
            waiting.push((envelope, space_seq, operation));
        }
    }
    let mut applied = 0_u64;
    loop {
        let mut still_waiting = Vec::new();
        let mut made_progress = false;
        for (envelope, space_seq, operation) in waiting {
            let result = attempt(tx, |tx| {
                apply_operation(tx, space_id, space_seq, &envelope, operation.clone())?;
                remove_quarantined_operation(tx, space_id, envelope.client_op_id)
            })?;
            if result.is_ok() {
                applied += 1;
                made_progress = true;
            } else {
                still_waiting.push((envelope, space_seq, operation));
            }
        }
        if !made_progress {
            return Ok(applied);
        }
        waiting = still_waiting;
    }
}

/// Queues a local operation and makes it visible. Outside one transaction a crash
/// could leave an edit that is sent to other devices but missing on this one.
pub(super) fn commit_local_operation(
    tx: &Connection,
    envelope: &OperationEnvelopeV1,
    state: &CachedOperationState,
    created_at_ms: i64,
) -> Result<()> {
    queue_operation(tx, envelope, created_at_ms)?;
    if let Some(parent) = state.parent_operation_id {
        outbox::inherit_hold(tx, envelope.space_id, envelope.client_op_id, parent)?;
    }
    store_and_reconcile(tx, state)
}

/// Applies an operation from the cloud log. Delivering it again is harmless and
/// rebuilds the stream's projection if that is missing. An operation covered by a
/// snapshot of its stream is already part of it.
pub(super) fn apply_operation(
    tx: &Connection,
    space_id: Uuid,
    space_seq: u64,
    envelope: &OperationEnvelopeV1,
    operation: PimOperationV1,
) -> Result<()> {
    anyhow::ensure!(
        operation_resource_id(&operation) == envelope.stream_id,
        "operation stream mismatch"
    );
    let collection_id = space_id.to_string();
    if let Some(known) = load_operation_state(tx, &collection_id, envelope.client_op_id)? {
        outbox::confirm(tx, space_id, known.client_op_id, space_seq)?;
        return reconcile(tx, &known);
    }
    if is_covered(tx, &collection_id, envelope.stream_id, space_seq)? {
        return Ok(());
    }
    let (resource_kind, resource_id, dependencies) = match &operation {
        PimOperationV1::Upsert(value) => (
            value.resource_kind,
            dav_resource_id(value),
            value.dependencies.as_slice(),
        ),
        PimOperationV1::Delete(value) => (
            value.resource_kind,
            value
                .projection_resource_id
                .clone()
                .unwrap_or_else(|| default_resource_id(value.resource_kind, value.resource_id)),
            value.dependencies.as_slice(),
        ),
    };
    let mut dependency_states = Vec::new();
    for dependency in dependencies {
        dependency_states.extend(load_operation_state(tx, &collection_id, *dependency)?);
    }
    anyhow::ensure!(
        dependency_states.len() == dependencies.len(),
        "PIM operation dependency is missing"
    );
    // Nobody else can build on an edit that the server does not have. Its own
    // position was in a part of the log that this device skipped. The end of that
    // part is the closest known one, and marks the item as known only in part. If a
    // snapshot covers it, the edit would be removed and the new one lose its parent.
    for unsent in dependency_states
        .iter()
        .filter(|state| state.space_seq == 0)
    {
        let mut position = space_seq;
        if let Some(skipped) = load_skipped_through(tx, space_id)?
            && skipped < space_seq
            && !is_covered(tx, &collection_id, envelope.stream_id, skipped)?
        {
            position = skipped;
        }
        outbox::confirm(tx, space_id, unsent.client_op_id, position)?;
    }
    let parent_operation_id = dependencies.first().copied();
    let base_state = dependency_states.first();
    let payload = match &operation {
        PimOperationV1::Upsert(upsert) => Some(materialize_projection(
            upsert,
            base_state.and_then(|state| state.payload.as_deref()),
        )?),
        PimOperationV1::Delete(_) => None,
    };
    let canonical_resource_id = base_state
        .map(|state| state.logical_resource_id.clone())
        .unwrap_or(resource_id);
    store_and_reconcile(
        tx,
        &CachedOperationState {
            client_op_id: envelope.client_op_id,
            space_seq,
            collection_id,
            stream_id: envelope.stream_id,
            logical_resource_id: canonical_resource_id.clone(),
            materialized_resource_id: canonical_resource_id,
            kind: dav_kind(resource_kind),
            deleted: payload.is_none(),
            payload,
            parent_operation_id,
            seed_projection_resource_id: None,
        },
    )
}

/// Applies a snapshot: the full state of an item that the server had confirmed up
/// to `covers_through_space_seq`. It replaces the older confirmed versions, and the
/// unsent edits stay next to it.
pub(super) fn apply_snapshot(
    tx: &Connection,
    space_id: Uuid,
    space_seq: u64,
    envelope: &OperationEnvelopeV1,
    snapshot: PimSnapshotV2,
) -> Result<()> {
    anyhow::ensure!(
        snapshot.resource_id == envelope.stream_id,
        "snapshot stream mismatch"
    );
    let covered = snapshot.covers_through_space_seq;
    anyhow::ensure!(
        covered <= space_seq,
        "snapshot coverage exceeds its transport position"
    );
    let collection_id = space_id.to_string();
    let stream_id = envelope.stream_id;
    if is_covered(tx, &collection_id, stream_id, covered)? {
        return Ok(());
    }
    let kind = dav_kind(snapshot.resource_kind);
    let logical_resource_id = main_name(&snapshot);
    let heads = snapshot
        .branches
        .iter()
        .map(|branch| branch.head_operation_id)
        .collect::<HashSet<_>>();
    let mut replaced = confirmed_versions(tx, &collection_id, stream_id, covered)?;
    replaced.retain(|operation_id| !heads.contains(operation_id));
    store_checkpoint(tx, &collection_id, stream_id, covered)?;
    let mut item = None;
    for branch in snapshot.branches {
        let known = load_operation_state(tx, &collection_id, branch.head_operation_id)?;
        anyhow::ensure!(
            known
                .as_ref()
                .is_none_or(|known| known.stream_id == stream_id),
            "snapshot head belongs to another item"
        );
        let payload = if branch.deleted {
            None
        } else {
            let projection = String::from_utf8(branch.materialized_projection)
                .context("snapshot projection is not UTF-8")?;
            Some(projection)
        };
        let head = CachedOperationState {
            client_op_id: branch.head_operation_id,
            space_seq: covered,
            collection_id: collection_id.clone(),
            stream_id,
            logical_resource_id: logical_resource_id.clone(),
            // The rebuild below has to find the row under its old name.
            materialized_resource_id: known.map_or_else(
                || branch.projection_resource_id.clone(),
                |known| known.materialized_resource_id,
            ),
            kind,
            deleted: branch.deleted,
            payload,
            parent_operation_id: None,
            seed_projection_resource_id: Some(branch.projection_resource_id),
        };
        upsert_operation_state(tx, &head)?;
        outbox::confirm(tx, space_id, head.client_op_id, covered)?;
        item = Some(head);
    }
    let item = item.context("snapshot has no branches")?;
    rename_item(tx, &collection_id, stream_id, &logical_resource_id)?;
    outbox::remove_versions(tx, space_id, &item, &replaced, envelope.key_epoch)
}

/// The name of the item itself, as opposed to its conflict copies. Every device has
/// to find the same one, including those that never saw how the item was created.
fn main_name(snapshot: &PimSnapshotV2) -> String {
    let default_name = default_resource_id(snapshot.resource_kind, snapshot.resource_id);
    let names = || {
        let branches = snapshot.branches.iter();
        branches.map(|branch| &branch.projection_resource_id)
    };
    if names().any(|name| *name == default_name) {
        return default_name;
    }
    names()
        .filter(|name| !name.contains(".conflict-"))
        .min()
        .cloned()
        .unwrap_or(default_name)
}

fn store_and_reconcile(tx: &Connection, state: &CachedOperationState) -> Result<()> {
    upsert_operation_state(tx, state)?;
    reconcile(tx, state)
}

fn reconcile(tx: &Connection, state: &CachedOperationState) -> Result<()> {
    reconcile_pim_stream(
        tx,
        &state.collection_id,
        state.stream_id,
        &state.logical_resource_id,
        state.kind,
    )
}
