use super::{
    CachedOperationState, ConfirmedItem, is_covered, load_operation_state, load_skipped_through,
    store_resource_head,
};
use crate::DavResourceKind;
use crate::operation_envelope::OperationEnvelopeV1;
use crate::pim::{PimBranchAssignmentV1, PimBranchNodeV1, assign_pim_branches};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

// Building blocks for transactions that span several tables. They never open a
// transaction of their own.

/// See [`LocalCache::list_confirmed_items`].
pub(super) fn confirmed_items(
    conn: &Connection,
    space_id: Uuid,
    through_space_seq: u64,
) -> Result<Vec<ConfirmedItem>> {
    let collection_id = &space_id.to_string();
    let incomplete = incomplete_streams(conn, space_id, through_space_seq)?;
    let mut statement = conn.prepare(
        r#"
            SELECT client_op_id, parent_operation_id, seed_projection_resource_id,
                   stream_id, logical_resource_id
            FROM operation_states
            WHERE collection_id = ?1 AND space_seq > 0
            ORDER BY space_seq
            "#,
    )?;
    let mut rows = statement.query([collection_id])?;
    // The name comes from the newest version, as after replaying the log.
    let mut streams = BTreeMap::<Uuid, (String, Vec<PimBranchNodeV1>)>::new();
    while let Some(row) = rows.next()? {
        let node = map_branch_node(row)?;
        let stream_id = uuid_column(3, &row.get::<_, String>(3)?)?;
        if incomplete.contains(&stream_id) {
            continue;
        }
        let (name, nodes) = streams.entry(stream_id).or_default();
        *name = row.get(4)?;
        nodes.push(node);
    }
    streams
        .into_iter()
        .map(|(stream_id, (name, nodes))| {
            let mut branches = Vec::new();
            for branch in assign_pim_branches(&name, &nodes)? {
                if !branch.head {
                    continue;
                }
                let mut head = load_operation_state(conn, collection_id, branch.operation_id)?
                    .context("PIM branch head operation is missing")?;
                head.materialized_resource_id = branch.projection_resource_id;
                branches.push(head);
            }
            branches.sort_by(|a, b| a.materialized_resource_id.cmp(&b.materialized_resource_id));
            let mut last_content = None;
            if branches.iter().all(|branch| branch.deleted) {
                for node in nodes.iter().rev() {
                    let version = load_operation_state(conn, collection_id, node.operation_id)?;
                    last_content = version.filter(|version| version.payload.is_some());
                    if last_content.is_some() {
                        break;
                    }
                }
            }
            Ok(ConfirmedItem {
                stream_id,
                branches,
                last_content,
            })
        })
        .collect()
}

/// See [`LocalCache::quarantined_stream_ids`].
pub(super) fn quarantined_streams(
    conn: &Connection,
    space_id: Uuid,
    through_space_seq: u64,
) -> Result<Vec<Uuid>> {
    let mut streams = Vec::from_iter(incomplete_streams(conn, space_id, through_space_seq)?);
    streams.sort_unstable();
    Ok(streams)
}

/// The streams whose state at `through_space_seq` this device knows only in part:
/// something in quarantine, or a skipped part of the log, is newer than the last
/// snapshot. Sent as the full state, they would erase versions on other devices.
fn incomplete_streams(
    conn: &Connection,
    space_id: Uuid,
    through_space_seq: u64,
) -> Result<HashSet<Uuid>> {
    let collection_id = space_id.to_string();
    let mut streams = HashSet::new();
    let mut statement = conn.prepare(
        "SELECT envelope, space_seq FROM quarantined_operations WHERE space_id = ?1 AND space_seq <= ?2",
    )?;
    let mut rows = statement.query(params![
        collection_id,
        i64::try_from(through_space_seq).unwrap_or(i64::MAX)
    ])?;
    while let Some(row) = rows.next()? {
        let envelope: OperationEnvelopeV1 = rmp_serde::from_slice(&row.get::<_, Vec<u8>>(0)?)
            .context("decode quarantined envelope")?;
        let space_seq = row.get::<_, i64>(1)?.max(0) as u64;
        if !is_covered(conn, &collection_id, envelope.stream_id, space_seq)? {
            streams.insert(envelope.stream_id);
        }
    }
    if let Some(skipped_through) = load_skipped_through(conn, space_id)? {
        let mut statement = conn.prepare(
            r#"
            SELECT DISTINCT state.stream_id FROM operation_states state
            LEFT JOIN stream_checkpoints checkpoint
              ON checkpoint.collection_id = state.collection_id
             AND checkpoint.stream_id = state.stream_id
            WHERE state.collection_id = ?1 AND state.space_seq BETWEEN 1 AND ?2
              AND COALESCE(checkpoint.covers_through_seq, 0) < ?2
            "#,
        )?;
        let through = i64::try_from(skipped_through).unwrap_or(i64::MAX);
        let skipped = statement.query_map(params![collection_id, through], |row| {
            uuid_column(0, &row.get::<_, String>(0)?)
        })?;
        for stream_id in skipped {
            streams.insert(stream_id?);
        }
    }
    Ok(streams)
}

/// Persists an authenticated but unusable envelope so one poisoned entry
/// cannot permanently block the space cursor. The local database is
/// encrypted in production and no decrypted payload is retained here.
pub(crate) fn quarantine_operation(
    conn: &Connection,
    envelope: &OperationEnvelopeV1,
    space_seq: u64,
    reason_code: &str,
) -> Result<()> {
    let encoded = rmp_serde::to_vec_named(envelope).context("encode quarantined envelope")?;
    let quarantined_at_ms = crate::rt::now_unix_ms();
    conn.execute(
        r#"
        INSERT INTO quarantined_operations (
            space_id, client_op_id, space_seq, reason_code, envelope, quarantined_at_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(space_id, client_op_id) DO UPDATE SET
            space_seq = MAX(quarantined_operations.space_seq, excluded.space_seq),
            reason_code = excluded.reason_code,
            envelope = excluded.envelope,
            quarantined_at_ms = excluded.quarantined_at_ms
        "#,
        params![
            envelope.space_id.to_string(),
            envelope.client_op_id.to_string(),
            i64::try_from(space_seq).unwrap_or(i64::MAX),
            reason_code,
            encoded,
            quarantined_at_ms,
        ],
    )?;
    Ok(())
}

pub(crate) fn quarantined_operations(
    conn: &Connection,
    space_id: Uuid,
) -> Result<Vec<(OperationEnvelopeV1, u64, String)>> {
    let mut statement = conn.prepare(
        "SELECT envelope, space_seq, reason_code FROM quarantined_operations WHERE space_id = ?1 ORDER BY space_seq, client_op_id",
    )?;
    let rows = statement.query_map([space_id.to_string()], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, i64>(1)?,
            row.get(2)?,
        ))
    })?;
    let mut operations = Vec::new();
    for row in rows {
        let (encoded, space_seq, reason_code) = row?;
        match rmp_serde::from_slice(&encoded) {
            Ok(envelope) => operations.push((envelope, space_seq.max(0) as u64, reason_code)),
            // It stays quarantined. Failing here would stop the whole space.
            Err(error) => tracing::warn!(%space_id, %error, "skipped an unreadable quarantine row"),
        }
    }
    Ok(operations)
}

pub(crate) fn remove_quarantined_operation(
    conn: &Connection,
    space_id: Uuid,
    client_op_id: Uuid,
) -> Result<()> {
    conn.execute(
        "DELETE FROM quarantined_operations WHERE space_id = ?1 AND client_op_id = ?2",
        params![space_id.to_string(), client_op_id.to_string()],
    )?;
    Ok(())
}

/// The versions of a stream that the server confirmed no later than at `space_seq`.
pub(crate) fn confirmed_versions(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
    space_seq: u64,
) -> Result<Vec<Uuid>> {
    let mut statement = conn.prepare(
        "SELECT client_op_id FROM operation_states WHERE collection_id = ?1 AND stream_id = ?2 AND space_seq BETWEEN 1 AND ?3",
    )?;
    let ids = statement.query_map(
        params![
            collection_id,
            stream_id.to_string(),
            i64::try_from(space_seq).unwrap_or(i64::MAX)
        ],
        |row| uuid_column(0, &row.get::<_, String>(0)?),
    )?;
    Ok(ids.collect::<rusqlite::Result<_>>()?)
}

/// Changes the name that new conflict copies of an item are derived from.
pub(crate) fn rename_item(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
    logical_resource_id: &str,
) -> Result<()> {
    conn.execute(
        "UPDATE operation_states SET logical_resource_id = ?3 WHERE collection_id = ?1 AND stream_id = ?2",
        params![collection_id, stream_id.to_string(), logical_resource_id],
    )?;
    Ok(())
}

/// The names that the versions of a stream are stored under.
pub(crate) fn stream_names(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
) -> Result<HashSet<String>> {
    let mut statement = conn.prepare(
        "SELECT DISTINCT materialized_resource_id FROM operation_states WHERE collection_id = ?1 AND stream_id = ?2",
    )?;
    let names = statement.query_map(params![collection_id, stream_id.to_string()], |row| {
        row.get(0)
    })?;
    Ok(names.collect::<rusqlite::Result<_>>()?)
}

/// Rebuilds one stream's projection rows from its complete known version
/// graph. Arrival order cannot influence branch identity or which branch
/// inherits the canonical DAV resource name. The caller's transaction keeps the
/// rows and the graph they were built from together.
///
/// Every edit of a long stream comes through here, so contents are read only for
/// the branch heads and a row is written only when its value changes.
pub(crate) fn reconcile_pim_stream(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
    default_projection_resource_id: &str,
    kind: DavResourceKind,
) -> Result<()> {
    let versions = load_validated_pim_stream(
        conn,
        collection_id,
        stream_id,
        default_projection_resource_id,
    )?;
    let previous_projection_ids = versions
        .iter()
        .map(|(_, stored_name)| stored_name)
        .collect::<HashSet<_>>();
    let desired_projection_ids = versions
        .iter()
        .filter(|(assignment, _)| assignment.head)
        .map(|(assignment, _)| &assignment.projection_resource_id)
        .collect::<HashSet<_>>();
    let table = kind.table_name();
    for projection_id in previous_projection_ids.difference(&desired_projection_ids) {
        let deleted = conn.execute(
            &format!("DELETE FROM {table} WHERE collection_id = ?1 AND resource_id = ?2"),
            params![collection_id, projection_id],
        )?;
        conn.execute(
            "DELETE FROM resource_heads WHERE collection_id = ?1 AND resource_id = ?2",
            params![collection_id, projection_id],
        )?;
        if deleted > 0 {
            conn.execute(
                "INSERT INTO dav_changes (resource_kind, collection_id, resource_id, etag, deleted) VALUES (?1, ?2, ?3, NULL, 1)",
                params![kind.route_prefix(), collection_id, projection_id],
            )?;
        }
    }

    for (assignment, stored_name) in &versions {
        if assignment.projection_resource_id != *stored_name {
            conn.execute(
                "UPDATE operation_states SET materialized_resource_id = ?3 WHERE collection_id = ?1 AND client_op_id = ?2",
                params![
                    collection_id,
                    assignment.operation_id.to_string(),
                    assignment.projection_resource_id,
                ],
            )?;
        }
        if !assignment.head {
            continue;
        }
        store_resource_head(
            conn,
            collection_id,
            &assignment.projection_resource_id,
            assignment.operation_id,
        )?;
        let state = load_operation_state(conn, collection_id, assignment.operation_id)?
            .context("PIM branch head operation is missing")?;
        let Some(payload) = state.payload.as_deref().filter(|_| !state.deleted) else {
            let deleted = conn.execute(
                &format!("DELETE FROM {table} WHERE collection_id = ?1 AND resource_id = ?2"),
                params![collection_id, assignment.projection_resource_id],
            )?;
            if deleted > 0 {
                conn.execute(
                    "INSERT INTO dav_changes (resource_kind, collection_id, resource_id, etag, deleted) VALUES (?1, ?2, ?3, NULL, 1)",
                    params![kind.route_prefix(), collection_id, assignment.projection_resource_id],
                )?;
            }
            continue;
        };
        let payload_column = kind.payload_column();
        let etag = hex::encode(Sha256::digest(payload.as_bytes()));
        let existing: Option<(String, String)> = conn
            .query_row(
                &format!(
                    "SELECT {payload_column}, etag FROM {table} WHERE collection_id = ?1 AND resource_id = ?2"
                ),
                params![collection_id, assignment.projection_resource_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if existing
            .as_ref()
            .is_some_and(|(existing_payload, existing_etag)| {
                existing_payload == payload && existing_etag == &etag
            })
        {
            continue;
        }
        conn.execute(
            &format!(
                "INSERT INTO {table} (collection_id, resource_id, {payload_column}, etag, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(collection_id, resource_id) DO UPDATE SET
                   {payload_column} = excluded.{payload_column},
                   etag = excluded.etag,
                   updated_at_ms = excluded.updated_at_ms"
            ),
            params![
                collection_id,
                assignment.projection_resource_id,
                payload,
                etag,
                i64::try_from(state.space_seq).unwrap_or(i64::MAX),
            ],
        )?;
        conn.execute(
            "INSERT INTO dav_changes (resource_kind, collection_id, resource_id, etag, deleted) VALUES (?1, ?2, ?3, ?4, 0)",
            params![kind.route_prefix(), collection_id, assignment.projection_resource_id, etag],
        )?;
    }
    Ok(())
}

/// The version graph of one stream, without the contents of its versions.
pub(crate) const PIM_GRAPH_SQL: &str = r#"
    SELECT client_op_id, parent_operation_id, seed_projection_resource_id,
           materialized_resource_id
    FROM operation_states
    WHERE collection_id = ?1 AND stream_id = ?2
"#;

/// Reads and validates the complete graph used to rebuild a stream. Every version
/// comes with the projection name that is stored for it now.
pub(crate) fn load_validated_pim_stream(
    conn: &Connection,
    collection_id: &str,
    stream_id: Uuid,
    default_projection_resource_id: &str,
) -> Result<Vec<(PimBranchAssignmentV1, String)>> {
    let mut nodes = Vec::new();
    let mut stored_names = HashMap::new();
    let mut statement = conn.prepare(PIM_GRAPH_SQL)?;
    let mut rows = statement.query(params![collection_id, stream_id.to_string()])?;
    while let Some(row) = rows.next()? {
        let node = map_branch_node(row)?;
        stored_names.insert(node.operation_id, row.get(3)?);
        nodes.push(node);
    }
    assign_pim_branches(default_projection_resource_id, &nodes)?
        .into_iter()
        .map(|assignment| {
            let stored_name = stored_names
                .remove(&assignment.operation_id)
                .context("PIM branch assignment has no stored version")?;
            Ok((assignment, stored_name))
        })
        .collect()
}

pub(crate) fn upsert_operation_state(
    conn: &Connection,
    state: &CachedOperationState,
) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO operation_states (
            client_op_id, collection_id, stream_id, logical_resource_id,
            materialized_resource_id, resource_kind, payload, deleted, space_seq,
            parent_operation_id, seed_projection_resource_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
        ON CONFLICT(collection_id, client_op_id) DO UPDATE SET
            stream_id = excluded.stream_id,
            logical_resource_id = excluded.logical_resource_id,
            materialized_resource_id = excluded.materialized_resource_id,
            resource_kind = excluded.resource_kind,
            payload = excluded.payload,
            deleted = excluded.deleted,
            parent_operation_id = excluded.parent_operation_id,
            seed_projection_resource_id = COALESCE(
                excluded.seed_projection_resource_id,
                operation_states.seed_projection_resource_id
            ),
            space_seq = MAX(operation_states.space_seq, excluded.space_seq)
        "#,
        params![
            state.client_op_id.to_string(),
            state.collection_id,
            state.stream_id.to_string(),
            state.logical_resource_id,
            state.materialized_resource_id,
            state.kind.route_prefix(),
            state.payload,
            i64::from(state.deleted),
            i64::try_from(state.space_seq).unwrap_or(i64::MAX),
            state.parent_operation_id.map(|value| value.to_string()),
            state.seed_projection_resource_id,
        ],
    )?;
    Ok(())
}

pub(crate) fn uuid_column(column: usize, value: &str) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

/// Reads the id, the parent and the snapshot name from the first three columns.
fn map_branch_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<PimBranchNodeV1> {
    Ok(PimBranchNodeV1 {
        operation_id: uuid_column(0, &row.get::<_, String>(0)?)?,
        parent_operation_id: row
            .get::<_, Option<String>>(1)?
            .map(|value| uuid_column(1, &value))
            .transpose()?,
        seed_projection_resource_id: row.get(2)?,
    })
}

pub(super) fn map_operation_state(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<CachedOperationState> {
    let kind: String = row.get(5)?;
    let kind = match kind.as_str() {
        "carddav" => DavResourceKind::Contact,
        "caldav" => DavResourceKind::Calendar,
        "notes" => DavResourceKind::Note,
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                format!("unsupported cached resource kind {kind:?}").into(),
            ));
        }
    };
    Ok(CachedOperationState {
        client_op_id: uuid_column(0, &row.get::<_, String>(0)?)?,
        space_seq: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
        collection_id: row.get(1)?,
        stream_id: uuid_column(2, &row.get::<_, String>(2)?)?,
        logical_resource_id: row.get(3)?,
        materialized_resource_id: row.get(4)?,
        kind,
        payload: row.get(6)?,
        deleted: row.get::<_, i64>(7)? != 0,
        parent_operation_id: row
            .get::<_, Option<String>>(9)?
            .map(|value| uuid_column(9, &value))
            .transpose()?,
        seed_projection_resource_id: row.get(10)?,
    })
}
