#[cfg(test)]
use crate::LocalResource;
#[cfg(feature = "dav")]
use crate::{
    DavResourceKind,
    cache::{LocalCache, scope_account},
};
use anyhow::Result;
#[cfg(feature = "dav")]
use rusqlite::OptionalExtension;
use rusqlite::{Connection, params};
#[cfg(feature = "dav")]
use uuid::Uuid;

/// A durable local DAV collection change used by RFC 6578 sync reports.
#[cfg(feature = "dav")]
#[derive(Clone, Debug)]
pub(crate) struct DavChange {
    pub(crate) revision: u64,
    pub(crate) resource_id: String,
    pub(crate) deleted: bool,
}

#[cfg(feature = "dav")]
impl LocalCache {
    pub(crate) fn latest_dav_revision(
        &self,
        kind: DavResourceKind,
        collection_id: &str,
    ) -> Result<u64> {
        self.read(|conn| {
            let revision: Option<i64> = conn.query_row(
                "SELECT MAX(revision) FROM dav_changes WHERE resource_kind = ?1 AND collection_id = ?2",
                params![kind.route_prefix(), collection_id],
                |row| row.get(0),
            )?;
            Ok(revision.unwrap_or(0).max(0) as u64)
        })
    }

    pub(crate) fn list_dav_changes_since(
        &self,
        kind: DavResourceKind,
        collection_id: &str,
        revision: u64,
    ) -> Result<Vec<DavChange>> {
        self.read(|conn| {
            let mut statement = conn.prepare(
                r#"
            SELECT revision, resource_id, deleted
            FROM dav_changes
            WHERE resource_kind = ?1 AND collection_id = ?2 AND revision > ?3
            ORDER BY revision ASC
            "#,
            )?;
            let rows = statement.query_map(
                params![kind.route_prefix(), collection_id, revision as i64],
                |row| {
                    Ok(DavChange {
                        revision: row.get::<_, i64>(0)?.max(0) as u64,
                        resource_id: row.get(1)?,
                        deleted: row.get::<_, i64>(2)? != 0,
                    })
                },
            )?;
            let mut changes = Vec::new();
            for row in rows {
                changes.push(row?);
            }
            Ok(changes)
        })
    }
}

#[cfg(test)]
pub(crate) fn record_dav_change(
    conn: &Connection,
    resource: &LocalResource,
    deleted: bool,
) -> Result<()> {
    conn.execute(
        "INSERT INTO dav_changes (resource_kind, collection_id, resource_id, etag, deleted) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            resource.kind.route_prefix(),
            resource.collection_id,
            resource.resource_id,
            resource.etag,
            i64::from(deleted)
        ],
    )?;
    Ok(())
}

#[cfg(feature = "dav")]
pub(crate) fn space_is_read_only(conn: &Connection, server: &str, space_id: Uuid) -> Result<bool> {
    let account = scope_account(conn)?;
    Ok(conn
        .query_row(
            "SELECT read_only FROM remembered_spaces
             WHERE server = ?1 AND account = ?2 AND space_id = ?3",
            params![server, account, space_id.to_string()],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false))
}

#[cfg(all(test, feature = "dav"))]
mod tests {
    use crate::cache::tests::temp_db_path;
    use crate::cache::{
        CachedOperationState, LocalCache, delete_resource, reconcile_pim_stream,
        upsert_operation_state,
    };
    use crate::{DavResourceKind, LocalResource};
    use uuid::Uuid;

    #[test]
    fn graph_reconciliation_does_not_emit_noop_dav_changes() {
        let db_path = temp_db_path("graph_reconciliation_changes");
        let cache = LocalCache::new(db_path.clone(), None).expect("cache");
        let stream_id = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let payload =
            format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{stream_id}\r\nFN:Alice\r\nEND:VCARD\r\n");
        cache
            .write(|tx| {
                upsert_operation_state(
                    tx,
                    &CachedOperationState {
                        client_op_id: operation_id,
                        space_seq: 1,
                        collection_id: "space".to_string(),
                        stream_id,
                        logical_resource_id: format!("{stream_id}.vcf"),
                        materialized_resource_id: format!("{stream_id}.vcf"),
                        kind: DavResourceKind::Contact,
                        payload: Some(payload),
                        deleted: false,
                        parent_operation_id: None,
                        seed_projection_resource_id: None,
                    },
                )
            })
            .expect("store state");
        cache
            .write(|tx| {
                reconcile_pim_stream(
                    tx,
                    "space",
                    stream_id,
                    &format!("{stream_id}.vcf"),
                    DavResourceKind::Contact,
                )
            })
            .expect("first reconcile");
        let first_revision = cache
            .latest_dav_revision(DavResourceKind::Contact, "space")
            .expect("first revision");
        cache
            .write(|tx| {
                reconcile_pim_stream(
                    tx,
                    "space",
                    stream_id,
                    &format!("{stream_id}.vcf"),
                    DavResourceKind::Contact,
                )
            })
            .expect("second reconcile");
        assert_eq!(
            cache
                .latest_dav_revision(DavResourceKind::Contact, "space")
                .expect("second revision"),
            first_revision
        );
        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn dav_change_journal_records_updates_and_tombstones_atomically() {
        let db_path = temp_db_path("dav_change_journal");
        let cache = LocalCache::new(db_path.clone(), None).expect("cache");
        let original = LocalResource {
            kind: DavResourceKind::Calendar,
            collection_id: "space".to_string(),
            resource_id: "meeting.ics".to_string(),
            payload: "BEGIN:VCALENDAR\nEND:VCALENDAR".to_string(),
            etag: "one".to_string(),
            updated_at_ms: 1,
        };
        let updated = LocalResource {
            etag: "two".to_string(),
            updated_at_ms: 2,
            ..original.clone()
        };

        cache.upsert_lww(&original).expect("insert");
        let first_revision = cache
            .latest_dav_revision(DavResourceKind::Calendar, "space")
            .expect("first revision");
        cache.upsert_lww(&updated).expect("update");
        cache
            .write(|tx| delete_resource(tx, DavResourceKind::Calendar, "space", "meeting.ics"))
            .expect("delete");

        let changes = cache
            .list_dav_changes_since(DavResourceKind::Calendar, "space", first_revision)
            .expect("changes");
        assert_eq!(changes.len(), 2);
        assert!(!changes[0].deleted);
        assert!(changes[1].deleted);
        assert!(changes[1].revision > changes[0].revision);

        let _ = std::fs::remove_file(db_path);
    }
}
