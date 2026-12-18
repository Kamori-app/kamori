use super::*;
use crate::outbox;
use crate::sqlite::open_connection;
use crate::types::CacheKey;
use crate::{DavResourceKind, LocalResource};
use uuid::Uuid;

#[test]
fn concurrent_writers_do_not_fail() {
    let db_path = temp_db_path("concurrent_writers");
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|threads| {
        for writer in 0..8 {
            let (db_path, start) = (&db_path, &start);
            threads.spawn(move || {
                // The first opens race too, not only the writes.
                start.wait();
                let cache =
                    LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("open");
                for seq in 1..=100 {
                    cache
                        .advance_last_seq(&format!("space:{writer}"), seq)
                        .expect("store cursor");
                }
            });
        }
    });
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("reopen");
    for writer in 0..8 {
        assert_eq!(
            cache.load_last_seq(&format!("space:{writer}")).unwrap(),
            100
        );
    }
    drop(cache);
    remove_cache(&db_path);
}

#[test]
fn cache_uses_the_raw_key() {
    let db_path = temp_db_path("raw_key");
    let key = [0xab; 32];
    let cache =
        LocalCache::new(db_path.clone(), Some(CacheKey::new(key))).expect("encrypted cache");
    cache
        .upsert_lww(&LocalResource {
            collection_id: "personal".into(),
            resource_id: "alice.vcf".into(),
            kind: DavResourceKind::Contact,
            payload: "BEGIN:VCARD".into(),
            etag: "etag1".into(),
            updated_at_ms: 1000,
        })
        .unwrap();
    drop(cache);

    // A raw key skips PBKDF2, so an independent connection must read the file
    // with exactly the `x'<hex>'` form and nothing else.
    let conn = open_connection(&db_path).unwrap();
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex::encode(key)))
        .unwrap();
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM contacts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    drop(conn);
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn sync_cursor_is_scoped_per_workspace() {
    let db_path = temp_db_path("sync_cursor_is_scoped_per_workspace");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");

    cache
        .advance_last_seq("workspace:personal", 10)
        .expect("store personal");
    cache
        .advance_last_seq("workspace:11111111-1111-1111-1111-111111111111", 77)
        .expect("store workspace");

    let personal = cache
        .load_last_seq("workspace:personal")
        .expect("load personal");
    let workspace = cache
        .load_last_seq("workspace:11111111-1111-1111-1111-111111111111")
        .expect("load workspace");
    let unknown = cache
        .load_last_seq("workspace:22222222-2222-2222-2222-222222222222")
        .expect("load unknown");

    assert_eq!(personal, 10);
    assert_eq!(workspace, 77);
    assert_eq!(unknown, 0);

    let _ = std::fs::remove_file(db_path);
}

#[test]
fn advancing_sync_cursor_never_moves_it_backwards() {
    let db_path = temp_db_path("advance_sync_cursor");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");
    let scope = "space:current-state";

    cache.advance_last_seq(scope, 40).expect("advance cursor");
    cache
        .advance_last_seq(scope, 12)
        .expect("ignore older boundary");

    assert_eq!(cache.load_last_seq(scope).expect("load cursor"), 40);
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn operation_acknowledgement_preserves_highest_server_sequence() {
    let db_path = temp_db_path("operation_acknowledgement");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");
    let client_op_id = Uuid::new_v4();
    cache
        .write(|tx| {
            upsert_operation_state(
                tx,
                &CachedOperationState {
                    client_op_id,
                    space_seq: 0,
                    collection_id: "space".to_string(),
                    stream_id: Uuid::new_v4(),
                    logical_resource_id: "task.ics".to_string(),
                    materialized_resource_id: "task.ics".to_string(),
                    kind: DavResourceKind::Calendar,
                    payload: Some("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".to_string()),
                    deleted: false,
                    parent_operation_id: None,
                    seed_projection_resource_id: None,
                },
            )
        })
        .expect("store local operation");
    cache
        .write(|tx| {
            upsert_operation_state(
                tx,
                &CachedOperationState {
                    client_op_id,
                    space_seq: 9,
                    collection_id: "other-space".to_string(),
                    stream_id: Uuid::new_v4(),
                    logical_resource_id: "other.ics".to_string(),
                    materialized_resource_id: "other.ics".to_string(),
                    kind: DavResourceKind::Calendar,
                    payload: Some("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".to_string()),
                    deleted: false,
                    parent_operation_id: None,
                    seed_projection_resource_id: None,
                },
            )
        })
        .expect("store same operation id in another space");

    cache
        .write(|tx| acknowledge_operation(tx, "space", client_op_id, 42))
        .expect("acknowledge operation");
    cache
        .write(|tx| acknowledge_operation(tx, "space", client_op_id, 7))
        .expect("ignore stale acknowledgement");

    let stored = cache
        .load_operation_state("space", client_op_id)
        .expect("load operation")
        .expect("operation exists");
    assert_eq!(stored.space_seq, 42);
    assert_eq!(
        cache
            .load_operation_state("other-space", client_op_id)
            .expect("load other operation")
            .expect("other operation exists")
            .space_seq,
        9
    );

    let _ = std::fs::remove_file(db_path);
}

#[test]
fn outbox_is_scoped_per_space() {
    let db_path = temp_db_path("outbox_scope");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");
    let client_op_id = Uuid::new_v4();
    let first = test_envelope(Uuid::new_v4(), client_op_id);
    let second = test_envelope(Uuid::new_v4(), client_op_id);
    cache
        .write(|tx| queue_operation(tx, &first, 1))
        .expect("queue first space");
    cache
        .write(|tx| queue_operation(tx, &second, 2))
        .expect("queue same id in another space");
    let queued = cache.list_queued_operations().expect("list scoped outbox");
    assert_eq!(queued.len(), 2);
    assert!(queued.iter().any(|item| item.space_id == first.space_id));
    assert!(queued.iter().any(|item| item.space_id == second.space_id));

    cache
        .write(|tx| outbox::confirm(tx, first.space_id, client_op_id, 1))
        .expect("remove only first space item");
    let remaining = cache
        .list_queued_operations()
        .expect("list remaining outbox");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].space_id, second.space_id);

    let _ = std::fs::remove_file(db_path);
}

#[test]
fn outbox_preserves_insertion_order_when_timestamps_match() {
    let db_path = temp_db_path("outbox_insertion_order");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");
    let space_id = Uuid::new_v4();
    let first = test_envelope(space_id, Uuid::new_v4());
    let second = test_envelope(space_id, Uuid::new_v4());

    cache
        .write(|tx| queue_operation(tx, &first, 7))
        .expect("queue parent");
    cache
        .write(|tx| queue_operation(tx, &second, 7))
        .expect("queue child");

    let queued = cache.list_queued_operations().expect("list outbox");
    assert_eq!(queued.len(), 2);
    assert_eq!(queued[0].client_op_id, first.client_op_id);
    assert_eq!(queued[1].client_op_id, second.client_op_id);
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn quarantined_envelope_is_deduplicated_per_space_and_operation() {
    let db_path = temp_db_path("quarantined_envelope");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");
    let space_id = Uuid::new_v4();
    let client_op_id = Uuid::new_v4();
    let envelope = test_envelope(space_id, client_op_id);

    cache
        .write(|tx| quarantine_operation(tx, &envelope, 4, "invalid_ciphertext"))
        .expect("quarantine first");
    cache
        .write(|tx| quarantine_operation(tx, &envelope, 7, "invalid_operation"))
        .expect("update quarantine");

    assert_eq!(
        cache
            .quarantined_reason(space_id, client_op_id)
            .expect("read quarantine")
            .as_deref(),
        Some("invalid_operation")
    );
    let pending = cache
        .read(|conn| quarantined_operations(conn, space_id))
        .expect("list quarantine");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0.client_op_id, client_op_id);
    assert_eq!(pending[0].1, 7);
    assert_eq!(pending[0].2, "invalid_operation");
    cache
        .write(|tx| remove_quarantined_operation(tx, space_id, client_op_id))
        .expect("remove quarantine");
    assert!(
        cache
            .read(|conn| quarantined_operations(conn, space_id))
            .expect("list removed quarantine")
            .is_empty()
    );
    let _ = std::fs::remove_file(db_path);
}
