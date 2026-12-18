//! The queue of local edits and what is known about the ones the server refused.
//!
//! An edit depends on the version it was made from, so a refused edit is held
//! together with every queued edit that descends from it, and independent edits
//! still go out. Everything here runs inside the caller's transaction.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use rusqlite::{
    Connection, OptionalExtension, params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};
use uuid::Uuid;

use super::{
    DeletedPimItem, EditChanged, HeldEdit,
    cache::{
        CachedOperationState, acknowledge_operation, delete_resource, is_covered,
        load_live_version, load_operation_state, reconcile_pim_stream, stream_names, uuid_column,
    },
    now_unix_ms, pim_kind_from_cached_state,
};
use crate::{
    operation_envelope::OperationEnvelopeV1,
    pim::{PimValue, projection_fields},
};

/// Refusals that can go away without anybody doing something on this device: a role
/// comes back, a space leaves the trash, a limit is raised.
pub(super) const RETRIED_REASONS: [&str; 6] = [
    "space_read_only",
    "space_membership_ended",
    "space_trashed",
    "forbidden",
    "quota_exceeded",
    // Older servers say this for a changed role, a stale key and a reused id alike.
    "conflict",
];

/// How long a refused edit waits for the next automatic attempt.
pub(super) const RETRY_PAUSE_MS: i64 = 15 * 60 * 1000;

/// How far the clock may be set back without ending the pause. After a larger
/// correction, waiting for the old time again could take very long.
const CLOCK_TOLERANCE_MS: i64 = 60 * 1000;

const STALE_KEY_EPOCH: &str = "stale_key_epoch";

/// Why a queued edit is not being sent. An edit without a hold waits for its turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldState {
    /// The server refused it.
    Blocked,
    /// It was encrypted with a key that the server no longer accepts.
    WaitingForKeys,
}

impl HoldState {
    /// The stable code the app shows and stores.
    pub fn code(&self) -> &str {
        self.as_str()
    }

    #[doc(hidden)] // for crypto-core-lib bindings
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::WaitingForKeys => "waiting_for_keys",
        }
    }
}

impl FromSql for HoldState {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "blocked" => Ok(Self::Blocked),
            "waiting_for_keys" => Ok(Self::WaitingForKeys),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// The oldest edit that is not held and whose parent has left the queue.
pub(super) fn next_sendable(
    conn: &Connection,
    space_id: Uuid,
    author: Uuid,
) -> Result<Option<OperationEnvelopeV1>> {
    oldest_edit(conn, space_id, None, author)
}

/// The oldest edit that is held for `reason`, if none of them was tried in the last
/// [`RETRY_PAUSE_MS`]. One attempt stands for all edits of a space with the reason.
pub(super) fn due_retry(
    conn: &Connection,
    space_id: Uuid,
    reason: &str,
    now_ms: i64,
    author: Uuid,
) -> Result<Option<OperationEnvelopeV1>> {
    let tried_at_ms: Option<i64> = conn.query_row(
        "SELECT MAX(tried_at_ms) FROM outbox_holds WHERE space_id = ?1 AND reason_code = ?2",
        params![space_id.to_string(), reason],
        |row| row.get(0),
    )?;
    let is_due =
        |tried_at_ms| !(-CLOCK_TOLERANCE_MS..RETRY_PAUSE_MS).contains(&(now_ms - tried_at_ms));
    if !tried_at_ms.is_some_and(is_due) {
        return Ok(None);
    }
    oldest_edit(conn, space_id, Some(reason), author)
}

/// The oldest edit of `author` that is held for `reason`, or that is not held, and
/// whose parent has left the queue. Other authors' edits stay where they are: the cache
/// is shared by the accounts of a phone, and each account sends its own. The parent is checked by itself, because holds of one chain can
/// be released separately and other devices cannot apply an edit without its parent.
fn oldest_edit(
    conn: &Connection,
    space_id: Uuid,
    reason: Option<&str>,
    author: Uuid,
) -> Result<Option<OperationEnvelopeV1>> {
    let encoded: Option<Vec<u8>> = conn
        .query_row(
            r#"
            SELECT queued.envelope FROM operation_outbox queued
            WHERE queued.space_id = ?1 AND EXISTS (
                SELECT 1 FROM outbox_authors written
                WHERE written.space_id = queued.space_id
                  AND written.client_op_id = queued.client_op_id
                  AND written.author_device_id = ?3
            ) AND (
                SELECT held.reason_code FROM outbox_holds held
                WHERE held.space_id = queued.space_id
                  AND held.client_op_id = queued.client_op_id
            ) IS ?2 AND NOT EXISTS (
                SELECT 1 FROM operation_states state
                JOIN operation_outbox parent
                  ON parent.space_id = state.collection_id
                 AND parent.client_op_id = state.parent_operation_id
                WHERE state.collection_id = queued.space_id
                  AND state.client_op_id = queued.client_op_id
            )
            ORDER BY queued.queue_order LIMIT 1
            "#,
            params![space_id.to_string(), reason, author.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    encoded
        .map(|encoded| rmp_serde::from_slice(&encoded).context("decode operation outbox item"))
        .transpose()
}

/// The queued versions of the item that an edit belongs to, with their parents.
const QUEUED_CHILDREN_SQL: &str = r#"
    SELECT state.client_op_id, state.parent_operation_id
    FROM operation_states root
    CROSS JOIN operation_states state
        ON state.collection_id = root.collection_id AND state.stream_id = root.stream_id
    CROSS JOIN operation_outbox queued
        ON queued.space_id = state.collection_id AND queued.client_op_id = state.client_op_id
    WHERE root.collection_id = ?1 AND root.client_op_id = ?2
      AND state.parent_operation_id IS NOT NULL
"#;

/// An edit and its queued descendants. Empty if the edit itself is not queued.
///
/// Descendants belong to the same item, so only its versions are read. The queue can
/// be much longer, and nobody else can use the cache meanwhile.
fn queued_chain(conn: &Connection, space_id: Uuid, root: Uuid) -> Result<Vec<Uuid>> {
    let key = params![space_id.to_string(), root.to_string()];
    let is_queued: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM operation_outbox WHERE space_id = ?1 AND client_op_id = ?2)",
        key,
        |row| row.get(0),
    )?;
    if !is_queued {
        return Ok(Vec::new());
    }
    let mut children = HashMap::<Uuid, Vec<Uuid>>::new();
    let mut statement = conn.prepare(QUEUED_CHILDREN_SQL)?;
    let mut rows = statement.query(key)?;
    while let Some(row) = rows.next()? {
        let child = uuid_column(0, &row.get::<_, String>(0)?)?;
        let parent = uuid_column(1, &row.get::<_, String>(1)?)?;
        children.entry(parent).or_default().push(child);
    }
    let mut chain = vec![root];
    let mut position = 0;
    while let Some(parent) = chain.get(position) {
        let next = children.remove(parent).unwrap_or_default();
        chain.extend(next);
        position += 1;
    }
    Ok(chain)
}

/// Holds an edit together with its queued descendants. Does nothing if the edit has
/// left the queue: the server has it then, and its descendants can be sent.
pub(super) fn hold(
    tx: &Connection,
    space_id: Uuid,
    root: Uuid,
    state: HoldState,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    let mut statement = tx.prepare(
        r#"
        INSERT INTO outbox_holds (
            space_id, client_op_id, root_op_id, state, reason_code, tried_at_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(space_id, client_op_id) DO UPDATE SET
            root_op_id = excluded.root_op_id,
            state = excluded.state,
            reason_code = excluded.reason_code,
            tried_at_ms = excluded.tried_at_ms
        "#,
    )?;
    for operation_id in queued_chain(tx, space_id, root)? {
        statement.execute(params![
            space_id.to_string(),
            operation_id.to_string(),
            root.to_string(),
            state.as_str(),
            reason,
            now_ms
        ])?;
    }
    Ok(())
}

/// Holds an edit that the server refused with `code`.
pub(super) fn hold_refused(
    tx: &Connection,
    space_id: Uuid,
    operation_id: Uuid,
    code: &str,
    now_ms: i64,
) -> Result<()> {
    let state = match code {
        STALE_KEY_EPOCH => HoldState::WaitingForKeys,
        _ => HoldState::Blocked,
    };
    hold(tx, space_id, operation_id, state, code, now_ms)
}

/// Gives a new edit the hold of the version it was made from, if there is one.
pub(super) fn inherit_hold(
    tx: &Connection,
    space_id: Uuid,
    operation_id: Uuid,
    parent: Uuid,
) -> Result<()> {
    tx.execute(
        r#"
        INSERT INTO outbox_holds (
            space_id, client_op_id, root_op_id, state, reason_code, tried_at_ms
        )
        SELECT space_id, ?2, root_op_id, state, reason_code, tried_at_ms
        FROM outbox_holds WHERE space_id = ?1 AND client_op_id = ?3
        "#,
        params![
            space_id.to_string(),
            operation_id.to_string(),
            parent.to_string()
        ],
    )?;
    Ok(())
}

/// Frees the edits of a space that are held for `reason`.
pub(super) fn release_reason(tx: &Connection, space_id: Uuid, reason: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM outbox_holds WHERE space_id = ?1 AND reason_code = ?2",
        params![space_id.to_string(), reason],
    )?;
    Ok(())
}

/// Records a failed attempt for every edit of a space that is held for `reason`.
pub(super) fn pause_reason(
    tx: &Connection,
    space_id: Uuid,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    tx.execute(
        "UPDATE outbox_holds SET tried_at_ms = ?3 WHERE space_id = ?1 AND reason_code = ?2",
        params![space_id.to_string(), reason, now_ms],
    )?;
    Ok(())
}

/// Frees the blocked edits of a space that `author` signed, or all of them without an
/// author. Those that wait for keys stay held.
pub(super) fn release_blocked(tx: &Connection, space_id: Uuid, author: Option<Uuid>) -> Result<()> {
    let mut roots = tx.prepare(
        "SELECT DISTINCT root_op_id FROM outbox_holds WHERE space_id = ?1 AND state = ?2",
    )?;
    let roots = roots
        .query_map(
            params![space_id.to_string(), HoldState::Blocked.as_str()],
            |row| row.get::<_, String>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for root in roots {
        let root_id = uuid_column(0, &root)?;
        if author.is_some() && queued_author(tx, space_id, root_id)? != author {
            continue;
        }
        tx.execute(
            "DELETE FROM outbox_holds WHERE space_id = ?1 AND root_op_id = ?2 AND state = ?3",
            params![space_id.to_string(), root, HoldState::Blocked.as_str()],
        )?;
    }
    Ok(())
}

/// The device that signed a queued edit.
pub(super) fn queued_author(
    conn: &Connection,
    space_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<Uuid>> {
    let encoded: Option<Vec<u8>> = conn
        .query_row(
            "SELECT envelope FROM operation_outbox WHERE space_id = ?1 AND client_op_id = ?2",
            params![space_id.to_string(), operation_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    encoded
        .map(|encoded| {
            let envelope: OperationEnvelopeV1 =
                rmp_serde::from_slice(&encoded).context("decode operation outbox item")?;
            Ok(envelope.author_device_id)
        })
        .transpose()
}

/// Holds the edits of `author` that no hold covers yet, in spaces that the server did
/// not list. They are blocked as `forbidden`, which the automatic retry sends at once
/// if the space comes back, and which the user can delete meanwhile.
pub(super) fn hold_unlisted(
    tx: &Connection,
    listed: &std::collections::BTreeSet<Uuid>,
    author: Uuid,
) -> Result<()> {
    // The spaces first, so that nothing is decoded for a listed one.
    let spaces = tx
        .prepare("SELECT DISTINCT space_id FROM operation_outbox")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut statement = tx.prepare(
        r#"
        SELECT queued.client_op_id, queued.envelope FROM operation_outbox queued
        WHERE queued.space_id = ?1 AND NOT EXISTS (
            SELECT 1 FROM outbox_holds held
            WHERE held.space_id = queued.space_id AND held.client_op_id = queued.client_op_id
        ) AND NOT EXISTS (
            SELECT 1 FROM operation_states state
            JOIN operation_outbox parent
              ON parent.space_id = state.collection_id
             AND parent.client_op_id = state.parent_operation_id
            WHERE state.collection_id = queued.space_id
              AND state.client_op_id = queued.client_op_id
        )
        ORDER BY queued.queue_order
        "#,
    )?;
    for space in spaces {
        let space_id = uuid_column(0, &space)?;
        if listed.contains(&space_id) {
            continue;
        }
        let roots = statement
            .query_map(params![space], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (operation_id, encoded) in roots {
            let envelope: OperationEnvelopeV1 =
                rmp_serde::from_slice(&encoded).context("decode operation outbox item")?;
            if envelope.author_device_id == author {
                let root = uuid_column(1, &operation_id)?;
                hold(tx, space_id, root, HoldState::Blocked, "forbidden", 0)?;
            }
        }
    }
    Ok(())
}

/// Records that the server has an edit at `space_seq`: the edit leaves the queue and
/// the ones held because of it are free. The answer to an upload and the log both
/// report this, in any order, so every part may already be done.
///
/// A snapshot that covers `space_seq` already contains what became of the edit, so
/// its version goes as well, unless it is one of the snapshot's own.
pub(super) fn confirm(
    tx: &Connection,
    space_id: Uuid,
    operation_id: Uuid,
    space_seq: u64,
) -> Result<()> {
    let collection_id = space_id.to_string();
    let key_epoch = queued_key_epoch(tx, space_id, operation_id)?;
    acknowledge_operation(tx, &collection_id, operation_id, space_seq)?;
    remove_queued(tx, space_id, operation_id)?;
    tx.execute(
        "DELETE FROM outbox_holds WHERE space_id = ?1 AND root_op_id = ?2",
        params![collection_id, operation_id.to_string()],
    )?;
    let (Some(key_epoch), Some(version)) = (
        key_epoch,
        load_operation_state(tx, &collection_id, operation_id)?,
    ) else {
        return Ok(());
    };
    let covered = is_covered(tx, &collection_id, version.stream_id, space_seq)?;
    if covered && version.seed_projection_resource_id.is_none() {
        // The snapshot's key is newer than the one of an edit it covers. A later edit
        // with a key between the two would be refused by the server anyway.
        remove_versions(tx, space_id, &version, &[operation_id], key_epoch + 1)?;
    }
    Ok(())
}

/// Removes versions of `item` that a snapshot has replaced and shows what is left.
///
/// A version made from a removed one becomes a root, that is a visible copy. If it
/// is unsent, the server would accept it with `snapshot_epoch` or a newer key, but
/// devices without the old history could not apply it, so it waits for new keys.
pub(super) fn remove_versions(
    tx: &Connection,
    space_id: Uuid,
    item: &CachedOperationState,
    removed: &[Uuid],
    snapshot_epoch: u32,
) -> Result<()> {
    let collection_id = &item.collection_id;
    let old_names = stream_names(tx, collection_id, item.stream_id)?;
    for operation_id in removed {
        tx.execute(
            "DELETE FROM operation_states WHERE collection_id = ?1 AND client_op_id = ?2",
            params![collection_id, operation_id.to_string()],
        )?;
    }
    let orphans = tx
        .prepare(
            r#"
            SELECT client_op_id FROM operation_states orphan
            WHERE collection_id = ?1 AND stream_id = ?2 AND parent_operation_id IS NOT NULL
              AND NOT EXISTS (
                SELECT 1 FROM operation_states parent
                WHERE parent.collection_id = orphan.collection_id
                  AND parent.client_op_id = orphan.parent_operation_id
            )
            "#,
        )?
        .query_map(params![collection_id, item.stream_id.to_string()], |row| {
            row.get::<_, String>(0)
        })?
        .map(|id| Uuid::parse_str(&id?).context("invalid cached operation id"))
        .collect::<Result<Vec<_>>>()?;
    for orphan in orphans {
        tx.execute(
            "UPDATE operation_states SET parent_operation_id = NULL WHERE collection_id = ?1 AND client_op_id = ?2",
            params![collection_id, orphan.to_string()],
        )?;
        if queued_key_epoch(tx, space_id, orphan)?.is_some_and(|epoch| epoch >= snapshot_epoch) {
            let (state, now_ms) = (HoldState::WaitingForKeys, now_unix_ms());
            hold(tx, space_id, orphan, state, STALE_KEY_EPOCH, now_ms)?;
        }
    }
    reconcile_pim_stream(
        tx,
        collection_id,
        item.stream_id,
        &item.logical_resource_id,
        item.kind,
    )?;
    // The rebuild does not know the names that only removed versions had.
    for name in old_names.difference(&stream_names(tx, collection_id, item.stream_id)?) {
        delete_resource(tx, item.kind, collection_id, name)?;
        tx.execute(
            "DELETE FROM resource_heads WHERE collection_id = ?1 AND resource_id = ?2",
            params![collection_id, name],
        )?;
    }
    Ok(())
}

/// The epoch of the key a queued edit was encrypted with.
fn queued_key_epoch(conn: &Connection, space_id: Uuid, operation_id: Uuid) -> Result<Option<u32>> {
    let encoded: Option<Vec<u8>> = conn
        .query_row(
            "SELECT envelope FROM operation_outbox WHERE space_id = ?1 AND client_op_id = ?2",
            params![space_id.to_string(), operation_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    encoded
        .map(|encoded| {
            let envelope: OperationEnvelopeV1 =
                rmp_serde::from_slice(&encoded).context("decode operation outbox item")?;
            Ok(envelope.key_epoch)
        })
        .transpose()
}

/// Gives up a blocked edit and its queued descendants, and shows what is left of the
/// item. Returns the edits that are lost. This is the only way to lose an unsent one.
pub(super) fn discard(
    tx: &Connection,
    space_id: Uuid,
    operation_id: Uuid,
    author: Option<Uuid>,
    shown_chain: Option<&str>,
) -> Result<Vec<Uuid>> {
    let collection_id = space_id.to_string();
    anyhow::ensure!(
        author.is_none() || queued_author(tx, space_id, operation_id)? == author,
        "the edit is not blocked and was not discarded"
    );
    let blocked: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM outbox_holds WHERE space_id = ?1 AND client_op_id = ?2 AND state = ?3)",
        params![
            collection_id,
            operation_id.to_string(),
            HoldState::Blocked.as_str()
        ],
        |row| row.get(0),
    )?;
    anyhow::ensure!(blocked, "the edit is not blocked and was not discarded");

    let chain = queued_chain(tx, space_id, operation_id)?;
    if author.is_some() {
        // The edits made from this one may be somebody else's work.
        for id in &chain {
            anyhow::ensure!(
                is_confirmed(tx, &collection_id, *id)?
                    || queued_author(tx, space_id, *id)? == author,
                "the chain holds an edit of another account and was not discarded"
            );
        }
    }
    // The user confirmed the edits that go with this one, and a DAV app may have added
    // one since, or one may have left: the same number is not the same chain.
    if let Some(shown) = shown_chain {
        let found = dependent_ids(tx, &collection_id, operation_id, &chain)?;
        if chain_digest_of(&found) != shown {
            return Err(EditChanged {
                found: u32::try_from(found.len())?,
            }
            .into());
        }
    }
    let mut discarded = Vec::new();
    let mut item = None;
    for id in chain {
        if !is_confirmed(tx, &collection_id, id)? {
            discarded.push(id);
        }
        remove_queued(tx, space_id, id)?;
        let Some(version) = load_operation_state(tx, &collection_id, id)? else {
            continue;
        };
        // The rebuild only knows the names of the versions that remain, so it would
        // leave the row of a removed conflict copy or of a new item behind.
        let name = &version.materialized_resource_id;
        delete_resource(tx, version.kind, &collection_id, name)?;
        tx.execute(
            "DELETE FROM resource_heads WHERE collection_id = ?1 AND resource_id = ?2",
            params![collection_id, name],
        )?;
        tx.execute(
            "DELETE FROM operation_states WHERE collection_id = ?1 AND client_op_id = ?2 AND space_seq = 0",
            params![collection_id, id.to_string()],
        )?;
        item = Some(version);
    }
    if let Some(item) = item {
        reconcile_pim_stream(
            tx,
            &collection_id,
            item.stream_id,
            &item.logical_resource_id,
            item.kind,
        )?;
    }
    Ok(discarded)
}

/// The edits of `chain`, the queued chain of `root`, that are lost with it besides
/// `root` itself.
fn dependent_ids(
    conn: &Connection,
    collection_id: &str,
    root: Uuid,
    chain: &[Uuid],
) -> Result<Vec<Uuid>> {
    let mut dependents = Vec::new();
    for id in chain {
        if *id != root && !is_confirmed(conn, collection_id, *id)? {
            dependents.push(*id);
        }
    }
    Ok(dependents)
}

/// What a user is shown and confirms of the edits lost with a blocked one: the
/// SHA-256 of their ids (16 bytes each, sorted), in lower-case hex. It names the set,
/// so another chain of the same size has another digest.
pub(crate) fn chain_digest_of(ids: &[Uuid]) -> String {
    use sha2::Digest as _;
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    let mut hasher = sha2::Sha256::new();
    for id in sorted {
        hasher.update(id.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Stage 2A could leave an edit in the queue after the server confirmed it.
fn is_confirmed(conn: &Connection, collection_id: &str, operation_id: Uuid) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM operation_states WHERE collection_id = ?1 AND client_op_id = ?2 AND space_seq > 0)",
        params![collection_id, operation_id.to_string()],
        |row| row.get(0),
    )?)
}

/// The refused edits of all spaces, oldest first, without those that only depend on one.
pub(super) fn held_edits(conn: &Connection, author: Option<Uuid>) -> Result<Vec<HeldEdit>> {
    let Some(author) = author else {
        return Ok(Vec::new());
    };
    let mut statement = conn.prepare(
        r#"
        SELECT held.space_id, held.client_op_id, held.state, held.reason_code
        FROM outbox_holds held
        JOIN operation_outbox queued
          ON queued.space_id = held.space_id AND queued.client_op_id = held.client_op_id
        WHERE held.client_op_id = held.root_op_id
        ORDER BY queued.queue_order
        "#,
    )?;
    let mut rows = statement.query([])?;
    let mut edits = Vec::new();
    while let Some(row) = rows.next()? {
        let collection_id: String = row.get(0)?;
        let space_id = uuid_column(0, &collection_id)?;
        let operation_id = uuid_column(1, &row.get::<_, String>(1)?)?;
        if queued_author(conn, space_id, operation_id)? != Some(author) {
            continue;
        }
        let chain = queued_chain(conn, space_id, operation_id)?;
        let dependents = dependent_ids(conn, &collection_id, operation_id, &chain)?;
        let version = load_operation_state(conn, &collection_id, operation_id)?;
        edits.push(HeldEdit {
            space_id,
            operation_id,
            deletes_item: version.as_ref().is_some_and(|version| version.deleted),
            title: match version {
                Some(version) => edit_title(conn, version)?,
                None => String::new(),
            },
            state: row.get(2)?,
            reason_code: row.get(3)?,
            dependents: u32::try_from(dependents.len())?,
            chain_digest: chain_digest_of(&dependents),
        });
    }
    Ok(edits)
}

/// The title of the item after the edit. A deletion has none, so it takes the one of
/// the version it removes, or of any other if a snapshot has replaced that.
fn edit_title(conn: &Connection, edit: CachedOperationState) -> Result<String> {
    let (collection_id, stream_id) = (edit.collection_id.clone(), edit.stream_id);
    let mut named = Some(edit);
    if let Some(deletion) = named.take_if(|edit| edit.deleted) {
        named = restorable_version(conn, &deletion)?;
        if named.is_none() {
            named = load_live_version(conn, &collection_id, stream_id)?;
        }
    }
    let title = named.and_then(|version| {
        let kind = pim_kind_from_cached_state(&version);
        let mut fields = projection_fields(version.payload.as_deref()?, kind).ok()?;
        fields.remove("title")
    });
    Ok(match title {
        Some(PimValue::Text(title)) => title,
        _ => String::new(),
    })
}

/// The version a deletion removed: the nearest one before it that has contents. A
/// deletion of a deletion looks further back. `None` if this device has no such
/// version, as when a snapshot has replaced the history before the deletion.
pub(super) fn restorable_version(
    conn: &Connection,
    deletion: &CachedOperationState,
) -> Result<Option<CachedOperationState>> {
    let collection_id = &deletion.collection_id;
    let mut seen = HashSet::from([deletion.client_op_id]);
    let mut parent = deletion.parent_operation_id;
    while let Some(id) = parent.filter(|id| seen.insert(*id)) {
        let Some(version) = load_operation_state(conn, collection_id, id)? else {
            break;
        };
        if version.stream_id != deletion.stream_id {
            break;
        }
        if !version.deleted && version.payload.is_some() {
            return Ok(Some(version));
        }
        parent = version.parent_operation_id;
    }
    Ok(None)
}

/// The deleted branches of a space, newest first: those still waiting to be sent, then
/// the others by their place in the log.
pub(super) fn deleted_items(conn: &Connection, space_id: Uuid) -> Result<Vec<DeletedPimItem>> {
    let collection_id = space_id.to_string();
    let mut statement = conn.prepare(
        r#"
        SELECT state.client_op_id
        FROM operation_states state
        JOIN resource_heads head
          ON head.collection_id = state.collection_id
         AND head.resource_id = state.materialized_resource_id
         AND head.client_op_id = state.client_op_id
        WHERE state.collection_id = ?1 AND state.deleted = 1
        "#,
    )?;
    let ids = statement
        .query_map([&collection_id], |row| row.get::<_, String>(0))?
        .map(|id| uuid_column(0, &id?))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut deleted = Vec::with_capacity(ids.len());
    for id in ids {
        let tombstone = load_operation_state(conn, &collection_id, id)?
            .context("the deleted branch's head is missing")?;
        let version = restorable_version(conn, &tombstone)?;
        let kind = pim_kind_from_cached_state(version.as_ref().unwrap_or(&tombstone));
        let fields = version
            .as_ref()
            .and_then(|version| projection_fields(version.payload.as_deref()?, kind).ok());
        let queued: Option<(i64, i64)> = conn
            .query_row(
                "SELECT queue_order, created_at_ms FROM operation_outbox WHERE space_id = ?1 AND client_op_id = ?2",
                params![collection_id, id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (queue_order, deleted_at_ms) = queued.unzip();
        // Unsent deletions have no place in the log yet and are the newest.
        let newest_first = (queue_order.is_some(), queue_order, tombstone.space_seq, id);
        deleted.push((
            newest_first,
            DeletedPimItem {
                space_id,
                item_id: tombstone.stream_id,
                projection_id: tombstone.materialized_resource_id,
                kind,
                tombstone_operation_id: id,
                restorable: version.is_some(),
                fields,
                deleted_at_ms,
            },
        ));
    }
    deleted.sort_by(|(left, _), (right, _)| right.cmp(left));
    Ok(deleted.into_iter().map(|(_, item)| item).collect())
}

/// What a discard under `client_op_id` answered before: the number of edits it lost.
/// The id of a discard of another edit is refused.
pub(super) fn earlier_discard(
    conn: &Connection,
    space_id: Uuid,
    client_op_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<u32>> {
    let earlier: Option<(String, u32)> = conn
        .query_row(
            "SELECT operation_id, discarded FROM discarded_edits WHERE space_id = ?1 AND client_op_id = ?2",
            params![space_id.to_string(), client_op_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((discarded_id, discarded)) = earlier else {
        return Ok(None);
    };
    anyhow::ensure!(
        uuid_column(0, &discarded_id)? == operation_id,
        "the operation id {client_op_id} belongs to the discard of another edit"
    );
    Ok(Some(discarded))
}

/// Keeps the answer of a discard for a repeat. The discard removes the edits and their
/// versions, so the answer is kept apart from them.
pub(super) fn remember_discard(
    tx: &Connection,
    space_id: Uuid,
    client_op_id: Uuid,
    operation_id: Uuid,
    discarded: u32,
) -> Result<()> {
    tx.execute(
        "INSERT INTO discarded_edits (space_id, client_op_id, operation_id, discarded) VALUES (?1, ?2, ?3, ?4)",
        params![
            space_id.to_string(),
            client_op_id.to_string(),
            operation_id.to_string(),
            discarded
        ],
    )?;
    Ok(())
}

/// The foreign key removes the edit's hold as well.
fn remove_queued(tx: &Connection, space_id: Uuid, operation_id: Uuid) -> Result<()> {
    tx.execute(
        "DELETE FROM operation_outbox WHERE space_id = ?1 AND client_op_id = ?2",
        params![space_id.to_string(), operation_id.to_string()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rusqlite::types::Value;

    use super::*;
    use crate::{
        DavResourceKind,
        apply::{apply_operation, apply_snapshot, commit_local_operation},
        cache::{
            CachedOperationState, LocalCache, load_operation_state, load_resource_head, open_keyed,
            queue_operation, reconcile_pim_stream, upsert_operation_state,
        },
        operation_envelope::{EnvelopeCipherSuite, EnvelopeKind},
        pim::{PimDeleteV1, PimOperationV1, PimResourceKind, PimSnapshotBranchV2, PimSnapshotV2},
    };

    const SPACE: Uuid = Uuid::from_u128(1);
    const AUTHOR: Uuid = Uuid::from_u128(4);
    const ITEM: Uuid = Uuid::from_u128(2);
    const OTHER_ITEM: Uuid = Uuid::from_u128(3);
    const CONFIRMED: Uuid = Uuid::from_u128(9);
    const A: Uuid = Uuid::from_u128(0xa);
    const B: Uuid = Uuid::from_u128(0xb);
    const C: Uuid = Uuid::from_u128(0xc);
    const D: Uuid = Uuid::from_u128(0xd);

    struct TestCache {
        cache: LocalCache,
        path: PathBuf,
    }

    impl TestCache {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("kamori-outbox-{}.sqlite3", Uuid::new_v4()));
            Self {
                cache: LocalCache::new(path.clone(), None).unwrap(),
                path,
            }
        }

        /// An item the server already has.
        fn with_confirmed_item() -> Self {
            let test = Self::new();
            let mut confirmed = version(ITEM, CONFIRMED, None, Some("confirmed"));
            confirmed.space_seq = 7;
            test.write(|tx| {
                upsert_operation_state(tx, &confirmed)?;
                reconcile_pim_stream(
                    tx,
                    &confirmed.collection_id,
                    ITEM,
                    &confirmed.logical_resource_id,
                    confirmed.kind,
                )
            });
            test
        }

        fn write<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> T {
            self.cache.write(|tx| f(tx)).unwrap()
        }

        fn try_edit(
            &self,
            stream_id: Uuid,
            operation_id: Uuid,
            parent: Option<Uuid>,
            text: Option<&str>,
        ) -> Result<()> {
            let state = version(stream_id, operation_id, parent, text);
            self.cache.write(|tx| {
                commit_local_operation(tx, &envelope(stream_id, operation_id), &state, 1)
            })
        }

        /// A local edit of an item. Without `text` it deletes the item.
        fn edit(
            &self,
            stream_id: Uuid,
            operation_id: Uuid,
            parent: Option<Uuid>,
            text: Option<&str>,
        ) {
            self.try_edit(stream_id, operation_id, parent, text)
                .unwrap();
        }

        fn hold(&self, root: Uuid, state: HoldState, reason: &str) {
            self.write(|tx| hold(tx, SPACE, root, state, reason, 100));
        }

        fn block(&self, root: Uuid) {
            self.hold(root, HoldState::Blocked, "space_read_only");
        }

        fn next(&self) -> Option<Uuid> {
            self.cache
                .read(|conn| next_sendable(conn, SPACE, AUTHOR))
                .unwrap()
                .map(|envelope| envelope.client_op_id)
        }

        fn queued(&self) -> Vec<Uuid> {
            self.cache
                .list_queued_operations()
                .unwrap()
                .into_iter()
                .map(|envelope| envelope.client_op_id)
                .collect()
        }

        fn space_seq(&self, operation_id: Uuid) -> Option<u64> {
            self.cache
                .read(|conn| load_operation_state(conn, &SPACE.to_string(), operation_id))
                .unwrap()
                .map(|state| state.space_seq)
        }

        fn visible(&self) -> Vec<(String, String)> {
            self.cache
                .list_resources(DavResourceKind::Calendar, &SPACE.to_string())
                .unwrap()
                .into_iter()
                .map(|resource| (resource.resource_id, resource.payload))
                .collect()
        }

        fn head(&self, stream_id: Uuid) -> Option<Uuid> {
            self.cache
                .read(|conn| load_resource_head(conn, &SPACE.to_string(), &name(stream_id)))
                .unwrap()
        }

        fn rows(&self, query: &str) -> Vec<Vec<Value>> {
            self.cache
                .read(|conn| {
                    let mut statement = conn.prepare(query)?;
                    let columns = statement.column_count();
                    let rows = statement.query_map([], |row| {
                        (0..columns).map(|column| row.get(column)).collect()
                    })?;
                    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
                })
                .unwrap()
        }

        /// Every hold as edit, refused edit, state, reason and time.
        fn holds(&self) -> Vec<HoldRow> {
            self.cache
                .read(|conn| {
                    let mut statement = conn.prepare(
                        "SELECT client_op_id, root_op_id, state, reason_code, tried_at_ms
                         FROM outbox_holds ORDER BY client_op_id",
                    )?;
                    let rows = statement.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?.parse().unwrap(),
                            row.get::<_, String>(1)?.parse().unwrap(),
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    })?;
                    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
                })
                .unwrap()
        }

        fn everything(&self) -> Vec<Vec<Vec<Value>>> {
            [
                "operation_outbox",
                "outbox_holds",
                "operation_states",
                "resource_heads",
                "calendars",
                "dav_changes",
            ]
            .map(|table| self.rows(&format!("SELECT * FROM {table} ORDER BY rowid")))
            .into()
        }

        /// The newest entry of the DAV change log for an item: is it a deletion?
        fn last_change_is_deletion(&self, stream_id: Uuid, after: i64) -> Option<bool> {
            self.rows(&format!(
                "SELECT deleted FROM dav_changes WHERE resource_id = '{}' AND revision > {after}
                 ORDER BY revision DESC LIMIT 1",
                name(stream_id)
            ))
            .first()
            .map(|row| row[0] == Value::Integer(1))
        }

        fn dav_revision(&self) -> i64 {
            match self.rows("SELECT COALESCE(MAX(revision), 0) FROM dav_changes")[0][0] {
                Value::Integer(revision) => revision,
                _ => unreachable!(),
            }
        }

        /// Makes `statement` (for example `DELETE ON calendars`) fail.
        fn interrupt(&self, statement: &str) {
            self.write(|tx| {
                Ok(tx.execute_batch(&format!(
                    "CREATE TRIGGER interrupted BEFORE {statement}
                     BEGIN SELECT RAISE(ABORT, 'interrupted'); END;"
                ))?)
            });
        }

        fn resume(&self) {
            self.write(|tx| Ok(tx.execute_batch("DROP TRIGGER interrupted")?));
        }

        fn remove(self) {
            drop(self.cache);
            std::fs::remove_file(self.path).unwrap();
        }
    }

    fn name(stream_id: Uuid) -> String {
        format!("{stream_id}.ics")
    }

    fn version(
        stream_id: Uuid,
        operation_id: Uuid,
        parent: Option<Uuid>,
        text: Option<&str>,
    ) -> CachedOperationState {
        CachedOperationState {
            client_op_id: operation_id,
            space_seq: 0,
            collection_id: SPACE.to_string(),
            stream_id,
            logical_resource_id: name(stream_id),
            materialized_resource_id: name(stream_id),
            kind: DavResourceKind::Calendar,
            payload: text.map(Into::into),
            deleted: text.is_none(),
            parent_operation_id: parent,
            seed_projection_resource_id: None,
        }
    }

    fn envelope(stream_id: Uuid, operation_id: Uuid) -> OperationEnvelopeV1 {
        OperationEnvelopeV1 {
            space_id: SPACE,
            stream_id,
            client_op_id: operation_id,
            author_device_id: AUTHOR,
            key_epoch: 1,
            envelope_kind: EnvelopeKind::Operation,
            cipher_suite: EnvelopeCipherSuite::Xchacha20Poly1305,
            nonce: vec![1; 24],
            ciphertext: vec![2; 16],
            signature: vec![3; 64],
        }
    }

    type HoldRow = (Uuid, Uuid, String, String, i64);

    fn held(operation_id: Uuid, root: Uuid, state: &str, reason: &str) -> HoldRow {
        (operation_id, root, state.into(), reason.into(), 100)
    }

    #[test]
    fn edits_are_sent_in_queue_order() {
        let test = TestCache::new();
        // The ids sort the other way round.
        test.edit(ITEM, C, None, Some("first"));
        test.edit(ITEM, B, Some(C), Some("second"));
        test.edit(OTHER_ITEM, A, None, Some("third"));
        for (position, operation_id) in [C, B, A].into_iter().enumerate() {
            assert_eq!(test.next(), Some(operation_id));
            test.write(|tx| confirm(tx, SPACE, operation_id, position as u64 + 1));
        }
        assert_eq!(test.next(), None);
        test.remove();
    }

    #[test]
    fn holding_an_edit_holds_its_descendants() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(ITEM, C, Some(B), Some("c"));
        test.edit(OTHER_ITEM, D, None, Some("d"));
        assert_eq!(test.next(), Some(A));

        test.hold(A, HoldState::Blocked, "quota_exceeded");
        assert_eq!(
            test.holds(),
            [A, B, C].map(|id| held(id, A, "blocked", "quota_exceeded"))
        );
        assert_eq!(test.next(), Some(D));
        assert_eq!(test.queued(), [A, B, C, D]);

        // A later refusal of the same edit replaces the first one.
        test.hold(A, HoldState::WaitingForKeys, "stale_key_epoch");
        assert_eq!(
            test.holds(),
            [A, B, C].map(|id| held(id, A, "waiting_for_keys", "stale_key_epoch"))
        );
        test.remove();
    }

    /// The other edits in the queue must not matter: the cache is locked meanwhile.
    #[test]
    fn chain_is_found_without_reading_the_queue() {
        let test = TestCache::new();
        let plan = test.cache.read(|conn| {
            let mut statement =
                conn.prepare(&format!("EXPLAIN QUERY PLAN {QUEUED_CHILDREN_SQL}"))?;
            let steps = statement.query_map(["space", "edit"], |row| row.get::<_, String>(3))?;
            Ok(steps.collect::<rusqlite::Result<Vec<_>>>()?)
        });
        let plan = plan.unwrap();
        assert_eq!(plan.len(), 3, "{plan:?}");
        assert!(
            plan.iter().all(|step| step.starts_with("SEARCH ")),
            "{plan:?}"
        );
        assert!(plan[1].contains("idx_operation_states_stream"), "{plan:?}");
        assert!(plan[2].contains("client_op_id=?"), "{plan:?}");
        test.remove();
    }

    #[test]
    fn long_chain_is_held_completely() {
        const CHAIN: u128 = 1_000;
        let test = TestCache::new();
        let id = |number: u128| Uuid::from_u128(0x1_0000 + number);
        test.write(|tx| {
            for number in 0..CHAIN {
                let parent = number.checked_sub(1).map(id);
                queue_operation(tx, &envelope(ITEM, id(number)), 1)?;
                upsert_operation_state(tx, &version(ITEM, id(number), parent, Some("text")))?;
            }
            Ok(())
        });
        test.block(id(0));
        assert_eq!(test.holds().len() as u128, CHAIN);
        test.remove();
    }

    #[test]
    fn an_edit_is_never_sent_before_its_queued_parent() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(ITEM, C, Some(B), Some("c"));
        test.block(A);
        // B and C now belong to another root, so they can be freed without A.
        test.hold(B, HoldState::WaitingForKeys, "stale_key_epoch");
        test.write(|tx| release_reason(tx, SPACE, "stale_key_epoch"));
        assert_eq!(test.holds(), [held(A, A, "blocked", "space_read_only")]);
        assert_eq!(test.next(), None);

        test.edit(OTHER_ITEM, D, None, Some("d"));
        assert_eq!(test.next(), Some(D));

        test.write(|tx| confirm(tx, SPACE, A, 5));
        assert_eq!(test.next(), Some(B));
        test.remove();
    }

    /// The refusal can arrive after the log has already delivered the edit.
    #[test]
    fn holding_an_edit_that_left_the_outbox_changes_nothing() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.write(|tx| confirm(tx, SPACE, A, 5));
        test.block(A);
        assert!(test.holds().is_empty());
        assert_eq!(test.next(), Some(B));
        test.remove();
    }

    #[test]
    fn new_edit_on_a_held_item_is_held_at_once() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.block(A);
        let before = test.everything();

        test.interrupt("INSERT ON outbox_holds");
        test.try_edit(ITEM, B, Some(A), Some("b")).unwrap_err();
        assert_eq!(test.everything(), before);
        test.resume();

        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(ITEM, C, Some(B), Some("c"));
        assert_eq!(
            test.holds(),
            [A, B, C].map(|id| held(id, A, "blocked", "space_read_only"))
        );
        assert_eq!(test.next(), None);
        // An edit of another item is not affected.
        test.edit(OTHER_ITEM, D, None, Some("d"));
        assert_eq!(test.next(), Some(D));
        test.remove();
    }

    #[test]
    fn confirming_an_edit_removes_it_and_frees_its_descendants() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(OTHER_ITEM, D, None, Some("d"));
        test.block(A);
        test.block(D);
        let before = test.everything();

        for statement in [
            "UPDATE ON operation_states",
            "DELETE ON operation_outbox",
            "DELETE ON outbox_holds",
        ] {
            test.interrupt(statement);
            test.cache
                .write(|tx| confirm(tx, SPACE, A, 5))
                .expect_err(statement);
            assert_eq!(test.everything(), before, "{statement}");
            test.resume();
        }

        test.write(|tx| confirm(tx, SPACE, A, 5));
        assert_eq!(test.queued(), [B, D]);
        assert_eq!(test.space_seq(A), Some(5));
        assert_eq!(test.space_seq(B), Some(0));
        // Only the edits that waited for this one are free.
        assert_eq!(test.holds(), [held(D, D, "blocked", "space_read_only")]);
        assert_eq!(test.next(), Some(B));
        test.remove();
    }

    #[test]
    fn confirming_twice_or_without_a_version_is_harmless() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.write(|tx| confirm(tx, SPACE, A, 5));
        let before = test.everything();
        test.write(|tx| confirm(tx, SPACE, A, 5));
        test.write(|tx| confirm(tx, SPACE, A, 3));
        test.write(|tx| confirm(tx, SPACE, B, 6));
        assert_eq!(test.everything(), before);

        test.write(|tx| queue_operation(tx, &envelope(ITEM, C), 1));
        test.write(|tx| confirm(tx, SPACE, C, 7));
        assert!(test.queued().is_empty());
        test.remove();
    }

    /// The answer to the upload was lost, and the edit comes back with the log.
    #[test]
    fn edits_that_come_back_from_the_log_leave_the_outbox() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(OTHER_ITEM, C, None, Some("c"));
        test.edit(OTHER_ITEM, D, Some(C), Some("d"));
        test.block(A);
        test.block(C);

        let operation = PimOperationV1::Delete(PimDeleteV1 {
            schema_version: 1,
            resource_kind: PimResourceKind::Task,
            resource_id: ITEM,
            dependencies: Vec::new(),
            projection_resource_id: None,
        });
        test.write(|tx| apply_operation(tx, SPACE, 5, &envelope(ITEM, A), operation));
        assert_eq!(test.queued(), [B, C, D]);
        assert_eq!(test.space_seq(A), Some(5));
        assert_eq!(test.next(), Some(B));

        let snapshot = PimSnapshotV2 {
            schema_version: PimSnapshotV2::SCHEMA_VERSION,
            covers_through_space_seq: 6,
            resource_kind: PimResourceKind::Task,
            resource_id: OTHER_ITEM,
            branches: vec![PimSnapshotBranchV2 {
                projection_resource_id: name(OTHER_ITEM),
                head_operation_id: C,
                deleted: false,
                materialized_projection: b"c".to_vec(),
            }],
        };
        let sealed = envelope(OTHER_ITEM, Uuid::from_u128(0xff));
        test.write(|tx| apply_snapshot(tx, SPACE, 7, &sealed, snapshot));
        assert_eq!(test.queued(), [B, D]);
        assert_eq!(test.space_seq(C), Some(6));
        assert!(test.holds().is_empty());
        assert_eq!(
            test.visible(),
            [
                (name(ITEM), "b".to_string()),
                (name(OTHER_ITEM), "d".to_string())
            ]
        );
        test.remove();
    }

    #[test]
    fn a_hold_disappears_with_its_edit() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.block(A);
        assert_eq!(test.holds().len(), 1);
        test.write(|tx| Ok(tx.execute("DELETE FROM operation_outbox", [])?));
        assert!(test.holds().is_empty());
        test.remove();
    }

    #[test]
    fn releasing_frees_only_the_chosen_holds() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(OTHER_ITEM, C, None, Some("c"));
        test.edit(Uuid::from_u128(5), D, None, Some("d"));
        test.hold(A, HoldState::Blocked, "quota_exceeded");
        test.hold(C, HoldState::Blocked, "space_read_only");
        test.hold(D, HoldState::WaitingForKeys, "stale_key_epoch");

        let elsewhere = Uuid::from_u128(99);
        test.write(|tx| release_reason(tx, elsewhere, "quota_exceeded"));
        test.write(|tx| release_blocked(tx, elsewhere, None));
        assert_eq!(test.holds().len(), 4);

        test.write(|tx| release_reason(tx, SPACE, "quota_exceeded"));
        let waiting = held(D, D, "waiting_for_keys", "stale_key_epoch");
        assert_eq!(
            test.holds(),
            [held(C, C, "blocked", "space_read_only"), waiting.clone()]
        );
        assert_eq!(test.next(), Some(A));

        test.write(|tx| release_blocked(tx, SPACE, None));
        assert_eq!(test.holds(), [waiting]);
        assert_eq!(test.queued(), [A, B, C, D]);
        test.remove();
    }

    #[test]
    fn discard_restores_the_confirmed_version() {
        let test = TestCache::with_confirmed_item();
        test.edit(ITEM, A, Some(CONFIRMED), Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.edit(OTHER_ITEM, D, None, Some("d"));
        test.block(A);
        assert_eq!(test.visible()[0].1, "b");
        let revision = test.dav_revision();
        let before = test.everything();

        for statement in [
            "DELETE ON operation_outbox",
            "DELETE ON operation_states",
            "INSERT ON calendars",
        ] {
            test.interrupt(statement);
            test.cache
                .write(|tx| discard(tx, SPACE, A, None, None))
                .expect_err(statement);
            assert_eq!(test.everything(), before, "{statement}");
            test.resume();
        }

        let mut removed = test.write(|tx| discard(tx, SPACE, A, None, None));
        removed.sort_unstable();
        assert_eq!(removed, [A, B]);
        assert_eq!(
            test.visible(),
            [
                (name(ITEM), "confirmed".to_string()),
                (name(OTHER_ITEM), "d".to_string())
            ]
        );
        assert_eq!(test.head(ITEM), Some(CONFIRMED));
        assert_eq!(test.space_seq(CONFIRMED), Some(7));
        assert_eq!((test.space_seq(A), test.space_seq(B)), (None, None));
        assert_eq!(test.last_change_is_deletion(ITEM, revision), Some(false));
        assert_eq!(test.last_change_is_deletion(OTHER_ITEM, revision), None);
        assert_eq!((test.queued(), test.holds()), (vec![D], vec![]));

        test.edit(ITEM, C, Some(CONFIRMED), Some("c"));
        assert_eq!(test.visible()[0].1, "c");
        test.remove();
    }

    #[test]
    fn discard_of_a_descendant_keeps_the_edit_before_it() {
        let test = TestCache::with_confirmed_item();
        test.edit(ITEM, A, Some(CONFIRMED), Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.block(A);
        assert_eq!(test.write(|tx| discard(tx, SPACE, B, None, None)), [B]);
        assert_eq!(test.visible(), [(name(ITEM), "a".to_string())]);
        assert_eq!(test.head(ITEM), Some(A));
        assert_eq!(test.queued(), [A]);
        assert_eq!(test.holds(), [held(A, A, "blocked", "space_read_only")]);
        test.remove();
    }

    #[test]
    fn discard_of_a_never_sent_item_removes_it() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.block(A);
        let revision = test.dav_revision();
        assert_eq!(test.write(|tx| discard(tx, SPACE, A, None, None)).len(), 2);
        assert!(test.visible().is_empty());
        assert_eq!(test.head(ITEM), None);
        assert_eq!(test.last_change_is_deletion(ITEM, revision), Some(true));
        assert_eq!(test.rows("SELECT * FROM operation_states").len(), 0);
        assert!(test.queued().is_empty());
        test.remove();
    }

    #[test]
    fn discard_of_a_deletion_brings_the_item_back() {
        let test = TestCache::with_confirmed_item();
        test.edit(ITEM, A, Some(CONFIRMED), None);
        test.block(A);
        assert!(test.visible().is_empty());
        let revision = test.dav_revision();
        assert_eq!(test.write(|tx| discard(tx, SPACE, A, None, None)), [A]);
        assert_eq!(test.visible(), [(name(ITEM), "confirmed".to_string())]);
        assert_eq!(test.head(ITEM), Some(CONFIRMED));
        assert_eq!(test.last_change_is_deletion(ITEM, revision), Some(false));
        test.remove();
    }

    /// Whichever of the two versions has the item's own name, the one from the
    /// other device stays and has it afterwards.
    #[test]
    fn discard_of_a_conflicting_edit_leaves_only_the_other_version() {
        for (local, remote) in [(A, B), (B, A)] {
            let test = TestCache::with_confirmed_item();
            test.edit(ITEM, local, Some(CONFIRMED), Some("local"));
            let mut state = version(ITEM, remote, Some(CONFIRMED), Some("remote"));
            state.space_seq = 8;
            test.write(|tx| {
                upsert_operation_state(tx, &state)?;
                reconcile_pim_stream(tx, &SPACE.to_string(), ITEM, &name(ITEM), state.kind)
            });
            assert_eq!(test.visible().len(), 2);

            test.block(local);
            assert_eq!(
                test.write(|tx| discard(tx, SPACE, local, None, None)),
                [local]
            );
            assert_eq!(test.visible(), [(name(ITEM), "remote".to_string())]);
            assert_eq!(test.head(ITEM), Some(remote));
            assert_eq!(test.rows("SELECT * FROM resource_heads").len(), 1);
            test.remove();
        }
    }

    /// Stage 2A confirmed an edit and removed it from the queue in two steps, so
    /// the queue may still hold an edit that the server has.
    #[test]
    fn discard_never_removes_a_confirmed_version() {
        let test = TestCache::new();
        test.edit(ITEM, A, None, Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.write(|tx| {
            Ok(tx.execute(
                "UPDATE operation_states SET space_seq = 5 WHERE client_op_id = ?1",
                [A.to_string()],
            )?)
        });
        test.block(A);
        assert_eq!(test.write(|tx| discard(tx, SPACE, A, None, None)), [B]);
        assert!(test.queued().is_empty());
        assert_eq!(test.space_seq(A), Some(5));
        assert_eq!(test.visible(), [(name(ITEM), "a".to_string())]);
        assert_eq!(test.head(ITEM), Some(A));
        test.remove();
    }

    /// A DAV app can add an edit on top of the blocked one while the user decides. The
    /// user confirmed the chain shown, so a chain that differs is left whole.
    #[test]
    fn discard_refuses_a_chain_that_changed_since_it_was_shown() {
        let test = TestCache::with_confirmed_item();
        test.edit(ITEM, A, Some(CONFIRMED), Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.block(A);
        // The user is shown one edit made from A, and meanwhile another one arrives.
        let shown = chain_digest_of(&[B]);
        test.edit(ITEM, C, Some(B), Some("c"));
        let before = test.everything();

        let error = test
            .cache
            .write(|tx| discard(tx, SPACE, A, None, Some(&shown)))
            .unwrap_err();

        assert_eq!(
            error.downcast_ref::<EditChanged>(),
            Some(&EditChanged { found: 2 }),
            "{error:#}"
        );
        assert_eq!(test.everything(), before);
        let now = chain_digest_of(&[C, B]);
        let mut removed = test.write(|tx| discard(tx, SPACE, A, None, Some(&now)));
        removed.sort_unstable();
        assert_eq!(removed, [A, B, C]);
        test.remove();
    }

    /// One edit made from the blocked one leaves (the server delivers it) and a DAV app
    /// adds another: the number is the same, the chain is not, and nothing is deleted.
    #[test]
    fn discard_refuses_another_chain_of_the_same_size() {
        let test = TestCache::with_confirmed_item();
        test.edit(ITEM, A, Some(CONFIRMED), Some("a"));
        test.edit(ITEM, B, Some(A), Some("b"));
        test.block(A);
        let shown = chain_digest_of(&[B]);
        test.write(|tx| {
            Ok(tx.execute(
                "UPDATE operation_states SET space_seq = 6 WHERE client_op_id = ?1",
                [B.to_string()],
            )?)
        });
        test.edit(ITEM, C, Some(B), Some("c"));
        let before = test.everything();

        let error = test
            .cache
            .write(|tx| discard(tx, SPACE, A, None, Some(&shown)))
            .unwrap_err();

        assert_eq!(
            error.downcast_ref::<EditChanged>(),
            Some(&EditChanged { found: 1 }),
            "{error:#}"
        );
        assert_eq!(test.everything(), before);
        test.remove();
    }

    /// The digest is of the ids, in no particular order.
    #[test]
    fn the_chain_digest_names_the_set_of_ids() {
        assert_eq!(chain_digest_of(&[B, C]), chain_digest_of(&[C, B]));
        assert_ne!(chain_digest_of(&[B]), chain_digest_of(&[C]));
        assert_eq!(chain_digest_of(&[B]).len(), 64);
    }

    #[test]
    fn discard_refuses_edits_that_are_not_blocked() {
        let test = TestCache::with_confirmed_item();
        test.edit(ITEM, A, Some(CONFIRMED), Some("a"));
        test.edit(OTHER_ITEM, B, None, Some("b"));
        test.hold(B, HoldState::WaitingForKeys, "stale_key_epoch");
        let before = test.everything();
        for operation_id in [A, B, CONFIRMED, C] {
            let error = test
                .cache
                .write(|tx| discard(tx, SPACE, operation_id, None, None))
                .unwrap_err();
            assert!(error.to_string().contains("not blocked"), "{error}");
            assert_eq!(test.everything(), before);
        }
        test.remove();
    }

    /// The schema of stage 2A, as it was in commit `bcda844`.
    const STAGE_2A_SCHEMA: &str = r#"
        CREATE TABLE IF NOT EXISTS contacts (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            vcard TEXT NOT NULL,
            etag TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS calendars (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            ical TEXT NOT NULL,
            etag TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS notes (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            note_text TEXT NOT NULL,
            etag TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS sync_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_seq_id INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sync_cursors (
            scope TEXT PRIMARY KEY,
            last_seq_id INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS resource_heads (
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            PRIMARY KEY (collection_id, resource_id)
        );

        CREATE TABLE IF NOT EXISTS operation_states (
            collection_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            stream_id TEXT NOT NULL,
            logical_resource_id TEXT NOT NULL,
            materialized_resource_id TEXT NOT NULL,
            resource_kind TEXT NOT NULL,
            payload TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
            space_seq INTEGER NOT NULL DEFAULT 0,
            parent_operation_id TEXT,
            seed_projection_resource_id TEXT,
            PRIMARY KEY (collection_id, client_op_id)
        );

        CREATE INDEX IF NOT EXISTS idx_operation_states_resource
            ON operation_states (collection_id, logical_resource_id);

        CREATE INDEX IF NOT EXISTS idx_operation_states_stream
            ON operation_states (collection_id, stream_id);

        CREATE TABLE IF NOT EXISTS operation_outbox (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            envelope BLOB NOT NULL,
            created_at_ms INTEGER NOT NULL,
            queue_order INTEGER NOT NULL,
            PRIMARY KEY (space_id, client_op_id)
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_operation_outbox_queue_order
            ON operation_outbox (queue_order);

        CREATE TABLE IF NOT EXISTS quarantined_operations (
            space_id TEXT NOT NULL,
            client_op_id TEXT NOT NULL,
            space_seq INTEGER NOT NULL,
            reason_code TEXT NOT NULL,
            envelope BLOB NOT NULL,
            quarantined_at_ms INTEGER NOT NULL,
            PRIMARY KEY (space_id, client_op_id)
        );

        CREATE TABLE IF NOT EXISTS dav_changes (
            revision INTEGER PRIMARY KEY AUTOINCREMENT,
            resource_kind TEXT NOT NULL,
            collection_id TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            etag TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0, 1))
        );

        CREATE INDEX IF NOT EXISTS idx_dav_changes_collection_revision
            ON dav_changes (resource_kind, collection_id, revision);

        CREATE TABLE IF NOT EXISTS runtime_credentials (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            access_token TEXT NOT NULL,
            refresh_token TEXT NOT NULL,
            previous_refresh_hash BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS refresh_credential_scope (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            endpoint TEXT NOT NULL,
            account TEXT
        );

        CREATE TABLE IF NOT EXISTS refresh_rotation_attempt (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            refresh_token_hash BLOB NOT NULL,
            rotation_request_id TEXT NOT NULL
        );

        INSERT OR IGNORE INTO sync_state (id, last_seq_id) VALUES (1, 0);
        INSERT INTO sync_cursors (scope, last_seq_id)
        SELECT 'workspace:personal', last_seq_id
        FROM sync_state
        WHERE id = 1
        ON CONFLICT(scope) DO NOTHING;
    "#;

    #[test]
    fn cache_from_stage_2a_keeps_its_outbox() {
        let path = std::env::temp_dir().join(format!("kamori-outbox-{}.sqlite3", Uuid::new_v4()));
        let key = Some(crate::CacheKey::new([0x5a; 32]));
        let queued = envelope(ITEM, A);
        let conn = open_keyed(&path, key.as_ref()).unwrap();
        conn.execute_batch(STAGE_2A_SCHEMA).unwrap();
        conn.execute(
            "INSERT INTO operation_outbox (space_id, client_op_id, envelope, created_at_ms, queue_order)
             VALUES (?1, ?2, ?3, 1, 1)",
            rusqlite::params![
                SPACE.to_string(),
                A.to_string(),
                rmp_serde::to_vec_named(&queued).unwrap()
            ],
        )
        .unwrap();
        drop(conn);

        let test = TestCache {
            cache: LocalCache::new(path.clone(), key).unwrap(),
            path,
        };
        // Nothing is moved from an older cache: an edit without an author is not sent.
        assert_eq!(test.next(), None);
        assert_eq!(test.queued(), [A]);
        test.write(|tx| queue_operation(tx, &queued, 1));
        assert_eq!(test.next(), Some(A));
        test.block(A);
        assert_eq!(test.next(), None);
        assert_eq!(test.holds().len(), 1);
        test.write(|tx| confirm(tx, SPACE, A, 5));
        assert_eq!((test.queued(), test.holds()), (vec![], vec![]));
        test.remove();
    }

    const ANOTHER_AUTHOR: Uuid = Uuid::from_u128(5);

    /// A new item version that `author` signed.
    fn edit_by(test: &TestCache, author: Uuid, stream_id: Uuid, operation_id: Uuid) {
        let mut signed = envelope(stream_id, operation_id);
        signed.author_device_id = author;
        let state = version(stream_id, operation_id, None, Some("text"));
        test.cache
            .write(|tx| commit_local_operation(tx, &signed, &state, 1))
            .unwrap();
    }

    fn next_of(test: &TestCache, author: Uuid) -> Option<Uuid> {
        let next = test.cache.read(|conn| next_sendable(conn, SPACE, author));
        next.unwrap().map(|edit| edit.client_op_id)
    }

    #[test]
    fn next_sendable_skips_edits_of_another_author() {
        let test = TestCache::new();
        // The other account's edit is older, and still not ours to send.
        edit_by(&test, ANOTHER_AUTHOR, ITEM, A);
        edit_by(&test, AUTHOR, OTHER_ITEM, B);
        assert_eq!(next_of(&test, AUTHOR), Some(B));
        assert_eq!(next_of(&test, ANOTHER_AUTHOR), Some(A));
        assert_eq!(next_of(&test, Uuid::from_u128(6)), None);
        // It stays in the queue until its author signs in again.
        test.write(|tx| confirm(tx, SPACE, B, 1));
        assert_eq!(next_of(&test, AUTHOR), None);
        assert_eq!(test.queued(), [A]);
        test.remove();
    }

    #[test]
    fn due_retry_skips_edits_of_another_author() {
        let test = TestCache::new();
        edit_by(&test, ANOTHER_AUTHOR, ITEM, A);
        edit_by(&test, AUTHOR, OTHER_ITEM, B);
        test.hold(A, HoldState::Blocked, "space_read_only");
        test.hold(B, HoldState::Blocked, "space_read_only");
        let due = |author| {
            let now_ms = 100 + RETRY_PAUSE_MS;
            let due = test
                .cache
                .read(|conn| due_retry(conn, SPACE, "space_read_only", now_ms, author));
            due.unwrap().map(|edit| edit.client_op_id)
        };
        assert_eq!(due(AUTHOR), Some(B));
        assert_eq!(due(ANOTHER_AUTHOR), Some(A));
        test.remove();
    }

    #[test]
    fn the_author_of_an_edit_follows_it_when_it_is_queued_again() {
        let test = TestCache::new();
        edit_by(&test, ANOTHER_AUTHOR, ITEM, A);
        let mut again = envelope(ITEM, A);
        again.author_device_id = AUTHOR;
        test.write(|tx| queue_operation(tx, &again, 2));
        assert_eq!(next_of(&test, AUTHOR), Some(A));
        assert_eq!(next_of(&test, ANOTHER_AUTHOR), None);
        test.remove();
    }
}
