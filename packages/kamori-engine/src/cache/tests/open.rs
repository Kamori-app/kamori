use super::*;
use crate::DavResourceKind;
use crate::sqlite::{open_caches, registry_path};
use crate::types::{CacheKey, CacheOpenError};
use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[test]
fn wrong_key_is_reported_and_leaves_the_file_unchanged() {
    let db_path = temp_db_path("wrong_key");
    drop(LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("encrypted cache"));
    let before = std::fs::read(&db_path).unwrap();
    let error = LocalCache::new(db_path.clone(), Some(CacheKey::new([2; 32])))
        .err()
        .expect("wrong key must fail");
    assert_unreadable(&error);
    assert_eq!(std::fs::read(&db_path).unwrap(), before);
    assert!(sidecars(&db_path).iter().all(|file| !file.exists()));
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn encrypted_cache_without_a_key_is_reported_and_left_unchanged() {
    let db_path = temp_db_path("missing_key");
    drop(LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("encrypted cache"));
    let before = std::fs::read(&db_path).unwrap();
    let error = LocalCache::new(db_path.clone(), None)
        .err()
        .expect("missing key must fail");
    assert_unreadable(&error);
    assert_eq!(std::fs::read(&db_path).unwrap(), before);
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn plaintext_cache_is_rejected_without_creating_a_backup_copy() {
    let db_path = temp_db_path("plaintext_rejected");
    drop(LocalCache::new(db_path.clone(), None).expect("plaintext cache"));
    let before = std::fs::read(&db_path).unwrap();
    let error = LocalCache::new(db_path.clone(), Some(CacheKey::new([9; 32])))
        .err()
        .expect("plaintext cache must fail closed");
    assert_unreadable(&error);
    assert_eq!(std::fs::read(&db_path).unwrap(), before);
    assert!(sidecars(&db_path).iter().all(|file| !file.exists()));
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn rejected_key_leaves_main_file_and_wal_unchanged() {
    for (with_shm, supplied) in [
        (false, Some(CacheKey::new([2; 32]))),
        (true, Some(CacheKey::new([2; 32]))),
        (false, None),
    ] {
        let path = cache_with_leftover_wal("leftover_wal", [1; 32], with_shm);
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let main_before = std::fs::read(&path).unwrap();
        let wal_before = std::fs::read(&wal).unwrap();
        assert!(!wal_before.is_empty());

        let error = LocalCache::new(path.clone(), supplied)
            .err()
            .expect("rejected key must fail");
        assert_unreadable(&error);
        assert_eq!(std::fs::read(&path).unwrap(), main_before);
        assert_eq!(std::fs::read(&wal).unwrap(), wal_before);

        // The rows that only lived in the WAL are still there for the right key.
        let cache = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("right key");
        assert!(
            cache
                .get_resource(DavResourceKind::Contact, "personal", "wal.vcf")
                .unwrap()
                .is_some()
        );
        drop(cache);
        for file in std::iter::once(path.clone()).chain(sidecars(&path)) {
            let _ = std::fs::remove_file(file);
        }
    }
}

#[test]
fn other_open_failures_are_not_reported_as_unreadable() {
    let db_path = temp_db_path("missing_folder")
        .join("nested")
        .join("cache.sqlite3");
    let error = LocalCache::new(db_path, Some(CacheKey::new([9; 32])))
        .err()
        .expect("missing folder must fail");
    assert!(error.downcast_ref::<CacheOpenError>().is_none());
    assert!(!format!("{error:#}").contains("cache_unreadable"));
}

#[test]
fn same_file_shares_one_connection() {
    let folder = std::env::temp_dir().join(format!("kamori-shared-{}", Uuid::new_v4()));
    std::fs::create_dir_all(folder.join("nested")).unwrap();
    let first =
        LocalCache::new(folder.join("cache.sqlite"), Some(CacheKey::new([1; 32]))).expect("open");
    // `Path` already ignores an inner `.`, so `..` is what proves that the
    // folder is resolved and not only compared.
    for spelling in ["./cache.sqlite", "nested/../cache.sqlite"] {
        let second = LocalCache::new(folder.join(spelling), Some(CacheKey::new([1; 32])))
            .expect("open again");
        assert!(Arc::ptr_eq(first.shared(), second.shared()), "{spelling}");
    }
    let other =
        LocalCache::new(folder.join("other.sqlite"), Some(CacheKey::new([1; 32]))).expect("other");
    assert!(!Arc::ptr_eq(first.shared(), other.shared()));
    drop((first, other));
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn failed_write_is_rolled_back() {
    let db_path = temp_db_path("failed_write");
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("cache");
    let insert = "INSERT INTO sync_cursors (scope, last_seq_id) VALUES ('space:one', 5)";
    let error = cache
        .write(|tx| {
            tx.execute(insert, [])?;
            Err::<(), _>(anyhow::anyhow!("interrupted"))
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "interrupted");
    assert_eq!(cache.load_last_seq("space:one").unwrap(), 0);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cache.write(|tx| -> Result<()> {
            tx.execute(insert, [])?;
            panic!("synthetic panic inside a write");
        })
    }));
    assert!(panicked.is_err());
    assert_eq!(cache.load_last_seq("space:one").unwrap(), 0);
    cache.advance_last_seq("space:one", 7).unwrap();
    assert_eq!(cache.load_last_seq("space:one").unwrap(), 7);
    drop(cache);
    remove_cache(&db_path);
}

#[test]
fn sqlite_errors_stay_downcastable() {
    let db_path = temp_db_path("downcast");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");
    let sql = "INSERT INTO missing_table VALUES (1)";
    let written = cache.write(|tx| Ok(tx.execute(sql, [])?)).unwrap_err();
    assert!(written.downcast_ref::<rusqlite::Error>().is_some());
    let read = cache
        .read(|conn| Ok(conn.prepare(sql).map(drop)?))
        .unwrap_err();
    assert!(read.downcast_ref::<rusqlite::Error>().is_some());
    drop(cache);
    remove_cache(&db_path);
}

#[test]
fn writes_survive_power_loss_settings() {
    let db_path = temp_db_path("power_loss");
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("cache");
    for (pragma, expected) in [("synchronous", 2), ("fullfsync", 1), ("busy_timeout", 5000)] {
        let value: i64 = cache
            .read(|conn| Ok(conn.pragma_query_value(None, pragma, |row| row.get(0))?))
            .unwrap();
        assert_eq!(value, expected, "{pragma}");
    }
    drop(cache);
    remove_cache(&db_path);
}

#[test]
fn rejected_first_open_does_not_block_the_right_key() {
    let db_path = temp_db_path("rejected_first_open");
    drop(LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("create"));
    assert!(LocalCache::new(db_path.clone(), Some(CacheKey::new([2; 32]))).is_err());
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("right key");
    drop(cache);
    // The last owner closed the connection, which removes the WAL files.
    assert!(sidecars(&db_path).iter().all(|file| !file.exists()));
    remove_cache(&db_path);
}

#[test]
fn open_racing_with_the_last_close_succeeds() {
    let db_path = temp_db_path("open_close_race");
    std::thread::scope(|threads| {
        for owner in 0..4 {
            let db_path = &db_path;
            threads.spawn(move || {
                for seq in 1..=50 {
                    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32])))
                        .expect("open");
                    let scope = format!("space:{owner}");
                    assert_eq!(cache.load_last_seq(&scope).unwrap(), seq - 1);
                    cache.advance_last_seq(&scope, seq).expect("store cursor");
                }
            });
        }
    });
    remove_cache(&db_path);
}

#[test]
fn open_file_rejects_another_key() {
    let db_path = temp_db_path("open_other_key");
    let cache =
        LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("encrypted cache");
    cache.advance_last_seq("space:one", 1).unwrap();
    for other in [Some(CacheKey::new([2; 32])), None] {
        let error = LocalCache::new(db_path.clone(), other)
            .err()
            .expect("another key must fail");
        assert_unreadable(&error);
        assert_eq!(cache.load_last_seq("space:one").unwrap(), 1);
    }
    cache.advance_last_seq("space:one", 2).unwrap();
    assert_eq!(cache.load_last_seq("space:one").unwrap(), 2);
    drop(cache);
    remove_cache(&db_path);
}

/// `reset_unreadable_cache` relies on this: while it holds the registry lock, no
/// live entry must mean that the file is closed, not that it is being closed.
#[test]
fn last_handle_closes_under_the_registry_lock() {
    let db_path = temp_db_path("close_under_lock");
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("cache");
    cache.advance_last_seq("space:one", 1).unwrap();
    let wal = PathBuf::from(format!("{}-wal", db_path.display()));
    assert!(wal.exists());

    let entry = registry_path(&db_path).unwrap();
    let caches = open_caches();
    let closer = std::thread::spawn(move || drop(cache));
    let deadline = std::time::Instant::now() + Duration::from_millis(200);
    while std::time::Instant::now() < deadline {
        // Only the count is read: an upgraded handle could become the last one.
        assert_eq!(caches[&entry].strong_count(), 1, "closed without the lock");
        assert!(wal.exists());
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(caches);
    closer.join().unwrap();
    assert!(!open_caches().contains_key(&entry));
    assert!(
        !wal.exists(),
        "the close is complete when the entry is gone"
    );
    remove_cache(&db_path);
}
