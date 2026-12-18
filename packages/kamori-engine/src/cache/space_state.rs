use super::uuid_column;
use crate::cloud::CloudStorageUsage;
use crate::types::{ItemCount, SpaceFull, SpaceStorage};
use crate::{HoldState, SpaceStatus, SyncStopReason};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Records that the whole log of a space was received with `key_epoch`.
pub(crate) fn store_synced(
    conn: &Connection,
    space_id: Uuid,
    key_epoch: u32,
    now_ms: i64,
) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO space_sync_status (space_id, synced_epoch, synced_at_ms, stopped_reason)
        VALUES (?1, ?2, ?3, NULL)
        ON CONFLICT(space_id) DO UPDATE SET
            synced_epoch = excluded.synced_epoch,
            synced_at_ms = excluded.synced_at_ms,
            stopped_reason = NULL
        "#,
        params![space_id.to_string(), key_epoch, now_ms],
    )?;
    Ok(())
}

/// Records why a space stopped. When it was last complete stays known.
pub(crate) fn store_stopped(
    conn: &Connection,
    space_id: Uuid,
    reason: SyncStopReason,
) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO space_sync_status (space_id, stopped_reason) VALUES (?1, ?2)
        ON CONFLICT(space_id) DO UPDATE SET stopped_reason = excluded.stopped_reason
        "#,
        params![space_id.to_string(), reason.as_str()],
    )?;
    Ok(())
}

/// What the server charges a row of the log beside the row's nonce, ciphertext and
/// signature (`OPERATION_STORAGE_OVERHEAD_BYTES` of the server).
pub(crate) const OPERATION_STORAGE_OVERHEAD_BYTES: i64 = 192;

/// Stores what an answer that arrived at `received_at_ms` says about a space's log, in
/// place of what an earlier one said. Not compared by time: a clock set back would keep
/// a stale answer for as long. SQLite holds no number above `i64::MAX`, and no log comes
/// near it: a larger one is kept as that.
pub(crate) fn store_space_storage(
    conn: &Connection,
    space_id: Uuid,
    usage: &CloudStorageUsage,
    received_at_ms: i64,
) -> Result<()> {
    let clamped = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    conn.execute(
        r#"
        INSERT INTO space_storage (space_id, space_used, space_soft, account_state, updated_at_ms)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(space_id) DO UPDATE SET
            space_used = excluded.space_used,
            space_soft = excluded.space_soft,
            account_state = excluded.account_state,
            updated_at_ms = excluded.updated_at_ms
        "#,
        params![
            space_id.to_string(),
            clamped(usage.space_used_bytes),
            clamped(usage.space_soft_limit_bytes),
            usage.account_state,
            received_at_ms
        ],
    )?;
    Ok(())
}

pub(crate) fn load_space_storage(
    conn: &Connection,
    space_id: Uuid,
) -> Result<Option<SpaceStorage>> {
    let storage = conn
        .query_row(
            "SELECT space_used, space_soft, account_state, updated_at_ms FROM space_storage WHERE space_id = ?1",
            [space_id.to_string()],
            |row| {
                Ok(SpaceStorage {
                    space_used: row.get::<_, i64>(0)?.max(0) as u64,
                    space_soft: row.get::<_, i64>(1)?.max(0) as u64,
                    account_state: row.get(2)?,
                    updated_at_ms: row.get(3)?,
                })
            },
        )
        .optional()?;
    Ok(storage)
}

/// At least what the server will charge for the space's edits that wait to be sent,
/// whoever signed them: the whole stored envelope of each, which holds its nonce,
/// ciphertext and signature, and the server's overhead per row. Nothing is decoded.
pub(crate) fn unsent_charge(conn: &Connection, space_id: Uuid) -> Result<u64> {
    let charge: i64 = conn.query_row(
        "SELECT COALESCE(SUM(length(envelope) + ?2), 0) FROM operation_outbox WHERE space_id = ?1",
        params![space_id.to_string(), OPERATION_STORAGE_OVERHEAD_BYTES],
        |row| row.get(0),
    )?;
    Ok(charge.max(0) as u64)
}

/// Refuses a new or changed item before anything is written when the owner's account
/// is over its soft limit, or when the space's log would be with the edits that wait to
/// be sent: a device without a network must not queue more than the room that is left.
/// Without any answer about the space, it is allowed.
pub(crate) fn ensure_room(conn: &Connection, space_id: Uuid) -> Result<()> {
    let Some(storage) = load_space_storage(conn, space_id)? else {
        return Ok(());
    };
    // A new space would not escape the account's limit, so this is said first.
    if storage.account_state != "ok" {
        return Err(SpaceFull::OwnerAccount.into());
    }
    let unsent = unsent_charge(conn, space_id)?;
    if storage.space_used.saturating_add(unsent) >= storage.space_soft {
        return Err(SpaceFull::Space.into());
    }
    Ok(())
}

pub(crate) fn load_synced_epoch(conn: &Connection, space_id: Uuid) -> Result<Option<u32>> {
    let epoch = conn
        .query_row(
            "SELECT synced_epoch FROM space_sync_status WHERE space_id = ?1",
            [space_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(epoch.flatten())
}

/// The status of the `registered` spaces and of the others that have queued edits.
pub(crate) fn space_statuses(
    conn: &Connection,
    registered: &BTreeSet<Uuid>,
    author: Option<Uuid>,
) -> Result<Vec<SpaceStatus>> {
    let unknown = |space_id: Uuid| SpaceStatus {
        space_id,
        available: registered.contains(&space_id),
        synced_at_ms: None,
        stopped: None,
        pending: 0,
        blocked: 0,
        waiting_for_keys: 0,
    };
    let mut statuses = registered
        .iter()
        .map(|space_id| (*space_id, unknown(*space_id)))
        .collect::<BTreeMap<_, _>>();
    // Only this device's edits are counted, in SQL and without a look at them: the cache
    // is shared by the accounts of the phone. Without an identity nothing is counted.
    let mut statement = conn.prepare(
        r#"
        SELECT queued.space_id, held.state, count(*) FROM operation_outbox queued
        JOIN outbox_authors written
          ON written.space_id = queued.space_id AND written.client_op_id = queued.client_op_id
        LEFT JOIN outbox_holds held
          ON held.space_id = queued.space_id AND held.client_op_id = queued.client_op_id
        WHERE written.author_device_id = ?1
        GROUP BY queued.space_id, held.state
        "#,
    )?;
    let mut rows = statement.query(params![author.map(|author| author.to_string())])?;
    while let Some(row) = rows.next()? {
        let space_id = uuid_column(0, &row.get::<_, String>(0)?)?;
        let status = statuses
            .entry(space_id)
            .or_insert_with(|| unknown(space_id));
        let count: u32 = row.get(2)?;
        match row.get::<_, Option<HoldState>>(1)? {
            None => status.pending += count,
            Some(HoldState::Blocked) => status.blocked += count,
            Some(HoldState::WaitingForKeys) => status.waiting_for_keys += count,
        }
    }
    let mut statement =
        conn.prepare("SELECT space_id, synced_at_ms, stopped_reason FROM space_sync_status")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let space_id = uuid_column(0, &row.get::<_, String>(0)?)?;
        if let Some(status) = statuses.get_mut(&space_id) {
            status.synced_at_ms = row.get(1)?;
            let stopped: Option<String> = row.get(2)?;
            status.stopped = stopped.as_deref().and_then(SyncStopReason::parse);
        }
    }
    Ok(statuses.into_values().collect())
}

/// How many items of a space have a branch that is not deleted, and how many branches
/// are deleted: what the item list and the trash show.
pub(crate) fn item_count(conn: &Connection, space_id: Uuid) -> Result<ItemCount> {
    let (items, deleted) = conn.query_row(
        r#"
        SELECT count(DISTINCT CASE WHEN state.deleted = 0 THEN state.stream_id END),
               count(CASE WHEN state.deleted = 1 THEN 1 END)
        FROM operation_states state
        JOIN resource_heads head
          ON head.collection_id = state.collection_id
         AND head.resource_id = state.materialized_resource_id
         AND head.client_op_id = state.client_op_id
        WHERE state.collection_id = ?1
        "#,
        [space_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(ItemCount {
        space_id,
        items,
        deleted,
    })
}
