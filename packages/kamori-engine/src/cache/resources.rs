use super::{CachedOperationState, map_operation_state, uuid_column};
use crate::operation_envelope::OperationEnvelopeV1;
use crate::{DavResourceKind, LocalResource};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

pub(crate) fn get_resource(
    conn: &Connection,
    kind: DavResourceKind,
    collection_id: &str,
    resource_id: &str,
) -> Result<Option<LocalResource>> {
    let table = kind.table_name();
    let payload_col = kind.payload_column();
    let query = format!(
        "SELECT {payload_col}, etag, updated_at_ms FROM {table} WHERE collection_id = ?1 AND resource_id = ?2"
    );
    let row = conn
        .query_row(&query, params![collection_id, resource_id], |row| {
            Ok(LocalResource {
                kind,
                collection_id: collection_id.to_string(),
                resource_id: resource_id.to_string(),
                payload: row.get(0)?,
                etag: row.get(1)?,
                updated_at_ms: row.get(2)?,
            })
        })
        .optional()?;
    Ok(row)
}

pub(crate) fn load_resource_head(
    conn: &Connection,
    collection_id: &str,
    resource_id: &str,
) -> Result<Option<Uuid>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT client_op_id FROM resource_heads WHERE collection_id = ?1 AND resource_id = ?2",
            params![collection_id, resource_id],
            |row| row.get(0),
        )
        .optional()?;
    value
        .map(|value| Uuid::parse_str(&value).context("invalid cached operation head"))
        .transpose()
}

pub(crate) fn load_operation_state(
    conn: &Connection,
    collection_id: &str,
    client_op_id: Uuid,
) -> Result<Option<CachedOperationState>> {
    conn.query_row(
        r#"
        SELECT client_op_id, collection_id, stream_id, logical_resource_id,
               materialized_resource_id, resource_kind, payload, deleted, space_seq,
               parent_operation_id, seed_projection_resource_id
        FROM operation_states WHERE collection_id = ?1 AND client_op_id = ?2
        "#,
        params![collection_id, client_op_id.to_string()],
        map_operation_state,
    )
    .optional()
    .map_err(Into::into)
}

/// Any version of a stream that has contents.
pub(crate) fn load_live_version(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
) -> Result<Option<CachedOperationState>> {
    let operation_id: Option<String> = conn
        .query_row(
            "SELECT client_op_id FROM operation_states WHERE collection_id = ?1 AND stream_id = ?2 AND deleted = 0 AND payload IS NOT NULL LIMIT 1",
            params![collection_id, stream_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(operation_id) = operation_id else {
        return Ok(None);
    };
    load_operation_state(conn, collection_id, uuid_column(0, &operation_id)?)
}

pub(crate) fn store_resource_head(
    conn: &Connection,
    collection_id: &str,
    resource_id: &str,
    client_op_id: Uuid,
) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO resource_heads (collection_id, resource_id, client_op_id)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(collection_id, resource_id) DO UPDATE SET
            client_op_id = excluded.client_op_id
        WHERE resource_heads.client_op_id != excluded.client_op_id
        "#,
        params![collection_id, resource_id, client_op_id.to_string()],
    )?;
    Ok(())
}

pub(crate) fn delete_resource(
    conn: &Connection,
    kind: DavResourceKind,
    collection_id: &str,
    resource_id: &str,
) -> Result<bool> {
    let deleted = conn.execute(
        &format!(
            "DELETE FROM {} WHERE collection_id = ?1 AND resource_id = ?2",
            kind.table_name()
        ),
        params![collection_id, resource_id],
    )?;
    if deleted == 1 {
        conn.execute(
            "INSERT INTO dav_changes (resource_kind, collection_id, resource_id, etag, deleted) VALUES (?1, ?2, ?3, NULL, 1)",
            params![kind.route_prefix(), collection_id, resource_id],
        )?;
    }
    Ok(deleted == 1)
}

pub(crate) fn queue_operation(
    conn: &Connection,
    envelope: &OperationEnvelopeV1,
    created_at_ms: i64,
) -> Result<()> {
    let encoded = rmp_serde::to_vec_named(envelope).context("encode operation outbox item")?;
    let queue_order: i64 = conn.query_row(
        "SELECT COALESCE(MAX(queue_order), 0) + 1 FROM operation_outbox",
        [],
        |row| row.get(0),
    )?;
    conn.execute(
        r#"
        INSERT INTO operation_outbox (
            space_id, client_op_id, envelope, created_at_ms, queue_order
        ) VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(space_id, client_op_id) DO UPDATE SET
            envelope = excluded.envelope,
            created_at_ms = excluded.created_at_ms
        "#,
        params![
            envelope.space_id.to_string(),
            envelope.client_op_id.to_string(),
            encoded,
            created_at_ms,
            queue_order
        ],
    )?;
    conn.execute(
        r#"
        INSERT INTO outbox_authors (space_id, client_op_id, author_device_id)
        VALUES (?1, ?2, ?3)
        ON CONFLICT(space_id, client_op_id) DO UPDATE SET
            author_device_id = excluded.author_device_id
        "#,
        params![
            envelope.space_id.to_string(),
            envelope.client_op_id.to_string(),
            envelope.author_device_id.to_string()
        ],
    )?;
    Ok(())
}
