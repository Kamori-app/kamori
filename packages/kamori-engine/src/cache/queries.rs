use super::{
    CachedOperationState, ConfirmedItem, LocalCache, confirmed_items, load_last_seq,
    map_operation_state, quarantined_streams,
};
#[cfg(test)]
use super::{advance_last_seq, load_operation_state};
#[cfg(test)]
use crate::UpsertOutcome;
#[cfg(test)]
use crate::dav::journal::record_dav_change;
#[cfg(test)]
use crate::operation_envelope::OperationEnvelopeV1;
use crate::{DavResourceKind, LocalResource};
#[cfg(test)]
use anyhow::Context;
use anyhow::Result;
#[cfg(test)]
use rusqlite::OptionalExtension;
use rusqlite::params;
use uuid::Uuid;

impl LocalCache {
    /// Inserts/updates a resource using LWW timestamp semantics.
    #[cfg(test)]
    pub(crate) fn upsert_lww(&self, resource: &LocalResource) -> Result<UpsertOutcome> {
        self.write(|transaction| {
            let table = resource.kind.table_name();
            let payload_col = resource.kind.payload_column();

            let select_sql = format!(
                "SELECT updated_at_ms FROM {table} WHERE collection_id = ?1 AND resource_id = ?2"
            );
            let current_ts: Option<i64> = transaction
                .query_row(
                    &select_sql,
                    params![resource.collection_id, resource.resource_id],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?;

            if let Some(existing) = current_ts {
                if resource.updated_at_ms < existing {
                    return Ok(UpsertOutcome::IgnoredStale);
                }
                let update_sql = format!(
                    "UPDATE {table} SET {payload_col} = ?1, etag = ?2, updated_at_ms = ?3 WHERE collection_id = ?4 AND resource_id = ?5"
                );
                transaction.execute(
                    &update_sql,
                    params![
                        resource.payload,
                        resource.etag,
                        resource.updated_at_ms,
                        resource.collection_id,
                        resource.resource_id
                    ],
                )?;
                record_dav_change(transaction, resource, false)?;
                return Ok(UpsertOutcome::Updated);
            }

            let insert_sql = format!(
                "INSERT INTO {table} (collection_id, resource_id, {payload_col}, etag, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)"
            );
            transaction.execute(
                &insert_sql,
                params![
                    resource.collection_id,
                    resource.resource_id,
                    resource.payload,
                    resource.etag,
                    resource.updated_at_ms
                ],
            )?;
            record_dav_change(transaction, resource, false)?;
            Ok(UpsertOutcome::Inserted)
        })
    }

    /// Returns all resources for the specified collection/kind.
    pub(crate) fn list_resources(
        &self,
        kind: DavResourceKind,
        collection_id: &str,
    ) -> Result<Vec<LocalResource>> {
        self.read(|conn| {
            let table = kind.table_name();
            let payload_col = kind.payload_column();
            let query = format!(
                "SELECT resource_id, {payload_col}, etag, updated_at_ms FROM {table} WHERE collection_id = ?1 ORDER BY resource_id"
            );

            let mut stmt = conn.prepare(&query)?;
            let rows = stmt.query_map(params![collection_id], |row| {
                Ok(LocalResource {
                    kind,
                    collection_id: collection_id.to_string(),
                    resource_id: row.get(0)?,
                    payload: row.get(1)?,
                    etag: row.get(2)?,
                    updated_at_ms: row.get(3)?,
                })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
        })
    }

    /// Returns a single resource row for the specified key.
    #[cfg(any(test, feature = "dav"))]
    pub(crate) fn get_resource(
        &self,
        kind: DavResourceKind,
        collection_id: &str,
        resource_id: &str,
    ) -> Result<Option<LocalResource>> {
        self.read(|conn| super::get_resource(conn, kind, collection_id, resource_id))
    }

    pub(crate) fn load_last_seq(&self, scope: &str) -> Result<u64> {
        self.read(|conn| load_last_seq(conn, scope))
    }

    #[cfg(test)]
    pub(crate) fn advance_last_seq(&self, scope: &str, seq: u64) -> Result<()> {
        self.write(|tx| advance_last_seq(tx, scope, seq))
    }

    #[cfg(test)]
    pub(crate) fn load_operation_state(
        &self,
        collection_id: &str,
        client_op_id: Uuid,
    ) -> Result<Option<CachedOperationState>> {
        self.read(|conn| load_operation_state(conn, collection_id, client_op_id))
    }

    pub(crate) fn list_materialized_head_states(
        &self,
        collection_id: &str,
    ) -> Result<Vec<CachedOperationState>> {
        self.read(|conn| {
            let mut statement = conn.prepare(
                r#"
            SELECT state.client_op_id, state.collection_id, state.stream_id,
                   state.logical_resource_id, state.materialized_resource_id,
                   state.resource_kind, state.payload, state.deleted, state.space_seq,
                   state.parent_operation_id, state.seed_projection_resource_id
            FROM operation_states state
            JOIN resource_heads head
              ON head.collection_id = state.collection_id
             AND head.resource_id = state.materialized_resource_id
             AND head.client_op_id = state.client_op_id
            WHERE state.collection_id = ?1
            ORDER BY state.stream_id, state.materialized_resource_id
            "#,
            )?;
            statement
                .query_map(params![collection_id], map_operation_state)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        })
    }

    /// The state of every item as the server knows it, without the items this device
    /// knows only in part. Branches are found and named without the unsent edits, so
    /// the names are those on the other devices.
    pub(crate) fn list_confirmed_items(
        &self,
        space_id: Uuid,
        through_space_seq: u64,
    ) -> Result<Vec<ConfirmedItem>> {
        self.read(|conn| confirmed_items(conn, space_id, through_space_seq))
    }

    /// What a key rotation of a space sends, read at once in one read transaction:
    /// how far its log has been received (`base`), its confirmed items through
    /// `base`, and the items known only in part through `base`. Nothing written
    /// meanwhile can give the two lists different bases.
    pub(crate) fn rotation_inputs(
        &self,
        space_id: Uuid,
        scope: &str,
    ) -> Result<(u64, Vec<ConfirmedItem>, Vec<Uuid>)> {
        self.read(|conn| {
            let read = conn.unchecked_transaction()?;
            let base = load_last_seq(&read, scope)?;
            let items = confirmed_items(&read, space_id, base)?;
            let quarantined = quarantined_streams(&read, space_id, base)?;
            read.finish()?;
            Ok((base, items, quarantined))
        })
    }
}

impl LocalCache {
    #[cfg(test)]
    pub(crate) fn list_queued_operations(&self) -> Result<Vec<OperationEnvelopeV1>> {
        self.read(|conn| {
            let mut statement =
                conn.prepare("SELECT envelope FROM operation_outbox ORDER BY queue_order ASC")?;
            let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            let mut operations = Vec::new();
            for row in rows {
                operations
                    .push(rmp_serde::from_slice(&row?).context("decode operation outbox item")?);
            }
            Ok(operations)
        })
    }

    /// The items that a key rotation has to report instead of sending a snapshot.
    pub(crate) fn quarantined_stream_ids(
        &self,
        space_id: Uuid,
        through_space_seq: u64,
    ) -> Result<Vec<Uuid>> {
        self.read(|conn| quarantined_streams(conn, space_id, through_space_seq))
    }

    #[cfg(test)]
    pub(crate) fn quarantined_reason(
        &self,
        space_id: Uuid,
        client_op_id: Uuid,
    ) -> Result<Option<String>> {
        self.read(|conn| {
            conn.query_row(
                "SELECT reason_code FROM quarantined_operations WHERE space_id = ?1 AND client_op_id = ?2",
                params![space_id.to_string(), client_op_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
    }
}
