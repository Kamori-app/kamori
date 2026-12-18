use super::{DEFAULT_SYNC_SCOPE, normalize_sync_scope};
use crate::sync_scope;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

/// Reads `sync_cursors.last_seq_id` for a workspace scope.
pub(crate) fn load_last_seq(conn: &Connection, scope: &str) -> Result<u64> {
    let scope = normalize_sync_scope(scope);
    let value: Option<i64> = conn
        .query_row(
            "SELECT last_seq_id FROM sync_cursors WHERE scope = ?1",
            params![scope],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(value) = value {
        return Ok(value.max(0) as u64);
    }
    if scope == DEFAULT_SYNC_SCOPE {
        let legacy_value: i64 = conn.query_row(
            "SELECT last_seq_id FROM sync_state WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        return Ok(legacy_value.max(0) as u64);
    }
    Ok(0)
}

/// Raises a cursor and never moves it backwards: a membership boundary or a page
/// applied a second time may be older than what is already stored.
pub(crate) fn advance_last_seq(conn: &Connection, scope: &str, seq: u64) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO sync_cursors (scope, last_seq_id)
        VALUES (?1, ?2)
        ON CONFLICT(scope) DO UPDATE SET
            last_seq_id = MAX(sync_cursors.last_seq_id, excluded.last_seq_id)
        "#,
        params![
            normalize_sync_scope(scope),
            i64::try_from(seq).unwrap_or(i64::MAX)
        ],
    )?;
    Ok(())
}

/// Raises the cursor of a space without pulling the log in between, and remembers
/// how far. A device that has already pulled that far skips nothing.
pub(crate) fn skip_log(conn: &Connection, space_id: Uuid, through_seq: u64) -> Result<()> {
    let scope = sync_scope(space_id);
    if through_seq <= load_last_seq(conn, &scope)? {
        return Ok(());
    }
    conn.execute(
        r#"
        INSERT INTO skipped_log (space_id, through_seq) VALUES (?1, ?2)
        ON CONFLICT(space_id) DO UPDATE SET through_seq = excluded.through_seq
        "#,
        params![
            space_id.to_string(),
            i64::try_from(through_seq).unwrap_or(i64::MAX)
        ],
    )?;
    advance_last_seq(conn, &scope, through_seq)
}

/// Where the last skipped part of a space's log ends, if there was one.
pub(crate) fn load_skipped_through(conn: &Connection, space_id: Uuid) -> Result<Option<u64>> {
    let through: Option<i64> = conn
        .query_row(
            "SELECT through_seq FROM skipped_log WHERE space_id = ?1",
            [space_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(through.map(|through| through.max(0) as u64))
}

/// Records the server position of an operation. A stored position never goes down.
pub(crate) fn acknowledge_operation(
    conn: &Connection,
    collection_id: &str,
    client_op_id: Uuid,
    space_seq: u64,
) -> Result<()> {
    conn.execute(
        "UPDATE operation_states SET space_seq = MAX(space_seq, ?3) WHERE collection_id = ?1 AND client_op_id = ?2",
        params![
            collection_id,
            client_op_id.to_string(),
            i64::try_from(space_seq).unwrap_or(i64::MAX)
        ],
    )?;
    Ok(())
}

/// The position covered by the newest snapshot of a stream, if there was one.
pub(crate) fn load_checkpoint(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
) -> Result<Option<u64>> {
    let covered: Option<i64> = conn
        .query_row(
            "SELECT covers_through_seq FROM stream_checkpoints WHERE collection_id = ?1 AND stream_id = ?2",
            params![collection_id, stream_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(covered.map(|covered| covered.max(0) as u64))
}

/// Whether the newest snapshot of a stream contains what happened at `space_seq`.
pub(crate) fn is_covered(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
    space_seq: u64,
) -> Result<bool> {
    let covered = load_checkpoint(conn, collection_id, stream_id)?;
    Ok(covered.is_some_and(|covered| space_seq <= covered))
}

pub(crate) fn store_checkpoint(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
    covers_through_seq: u64,
) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO stream_checkpoints (collection_id, stream_id, covers_through_seq)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(collection_id, stream_id) DO UPDATE SET
            covers_through_seq = excluded.covers_through_seq
        "#,
        params![
            collection_id,
            stream_id.to_string(),
            i64::try_from(covers_through_seq).unwrap_or(i64::MAX)
        ],
    )?;
    Ok(())
}
