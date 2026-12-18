use super::*;
use crate::types::{CacheKey, CacheOpenError};
use std::path::PathBuf;

#[test]
fn web_cache_key_and_salt_are_derived_and_distinct() {
    let master = [0x42; 32];
    // HKDF-SHA256 with an empty salt, computed independently with Node's
    // `hkdfSync('sha256', master, Buffer.alloc(0), label, length)`.
    let expected_key = "ddbb1f13621bdc46168bdb98ecf601cd7887c277df097ec4307a19b8997c13f5";
    let expected_salt = "1539fdd52d32b5be161dc3693f92a9be";
    let key = web_cache_key(&master);
    assert_eq!(hex::encode(key.key()), expected_key);
    assert_eq!(hex::encode(web_cache_salt(&master)), expected_salt);
    assert_eq!(key.salt(), Some(&web_cache_salt(&master)));
    assert_ne!(key.key(), &master);
    assert_ne!(&key.key()[..16], web_cache_salt(&master).as_slice());
    let other = web_cache_key(&[0x43; 32]);
    assert_ne!(other.key(), key.key());
    assert_ne!(other.salt(), key.salt());
}

#[test]
fn explicit_salt_is_used_by_sqlcipher() {
    let path = temp_db_path("explicit_salt");
    let salt = [0xa5; 16];
    let key = CacheKey::with_salt([0x11; 32], salt);
    let cache = LocalCache::new(path.clone(), Some(key)).unwrap();
    let stored: String = cache
        .read(|conn| Ok(conn.pragma_query_value(None, "cipher_salt", |row| row.get(0))?))
        .unwrap();
    assert_eq!(stored, hex::encode(salt));
    drop(cache);
    assert_eq!(&std::fs::read(&path).unwrap()[..16], salt.as_slice());
    // The file keeps its salt: the key alone opens it as well.
    drop(LocalCache::new(path.clone(), Some(CacheKey::new([0x11; 32]))).unwrap());
    drop(LocalCache::new(path.clone(), Some(key)).unwrap());
    for file in std::iter::once(path.clone()).chain(sidecars(&path)) {
        let _ = std::fs::remove_file(file);
    }
}

/// The browser's cache keeps a rollback journal. A key is proven without
/// replaying it, so a cache that the key does not open stays as it was.
#[test]
fn a_wrong_key_is_proven_without_touching_a_hot_journal() {
    let path = temp_db_path("hot_journal");
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    let right = CacheKey::with_salt([0x21; 32], [0x22; 16]);
    {
        let conn = open_keyed(&path, Some(&right)).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE; CREATE TABLE filler (value BLOB);
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
                 INSERT INTO filler SELECT randomblob(1000) FROM n;",
        )
        .unwrap();
        // A small page cache writes changed pages before the commit, as a crash
        // in the middle of a large write leaves them.
        conn.execute_batch(
            "PRAGMA cache_size = 5; BEGIN IMMEDIATE; UPDATE filler SET value = randomblob(1000);",
        )
        .unwrap();
        let crashed = temp_db_path("hot_journal_crashed");
        std::fs::copy(&path, &crashed).unwrap();
        std::fs::copy(&journal, format!("{}-journal", crashed.display())).unwrap();
        conn.execute_batch("ROLLBACK").unwrap();
        drop(conn);
        for file in [path.clone(), journal.clone()] {
            let _ = std::fs::remove_file(file);
        }
        std::fs::rename(&crashed, &path).unwrap();
        std::fs::rename(format!("{}-journal", crashed.display()), &journal).unwrap();
    }
    let before = (
        std::fs::read(&path).unwrap(),
        std::fs::read(&journal).unwrap(),
    );
    let wrong = CacheKey::with_salt([0x31; 32], [0x22; 16]);
    for _ in 0..2 {
        let error = prove_key_without_writing(&path, &wrong).unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(CacheOpenError::Unreadable)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before.0);
        assert_eq!(std::fs::read(&journal).unwrap(), before.1);
    }
    prove_key_without_writing(&path, &right).unwrap();
    assert_eq!(std::fs::read(&journal).unwrap(), before.1);
    // The right key then replays the journal as SQLite always does.
    let conn = open_keyed(&path, Some(&right)).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM filler", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 300);
    drop(conn);
    assert!(!journal.exists());
    // A file that is not there yet is proven by nothing and stays absent.
    let missing = temp_db_path("hot_journal_missing");
    prove_key_without_writing(&missing, &right).unwrap();
    assert!(!missing.exists());
    let _ = std::fs::remove_file(path);
}
