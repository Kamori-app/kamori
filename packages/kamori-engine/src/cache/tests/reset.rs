use super::super::open::{TEST_BUSY_TIMEOUT, TEST_OPEN_CALLS, TEST_OPEN_HOOK};
use super::*;
use crate::DavResourceKind;
use crate::types::{CacheKey, CacheOpenError};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

#[test]
fn reset_sets_an_unreadable_cache_aside() {
    let path = cache_with_leftover_wal("reset_unreadable", [1; 32], true);
    let [wal, shm] = ["-wal", "-shm"].map(|end| format!("{}{end}", path.display()));
    assert!(Path::new(&wal).exists() && Path::new(&shm).exists());

    let aside = reset_unreadable_cache(&path, Some(CacheKey::new([2; 32]))).expect("reset");
    for file in [path.as_path(), Path::new(&wal), Path::new(&shm)] {
        assert!(!file.exists(), "{} is still there", file.display());
    }
    for file in [&wal, &shm] {
        assert!(Path::new(&format!("{file}{}", aside.suffix)).exists());
    }

    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([2; 32]))).expect("new cache");
    assert!(
        cache
            .get_resource(DavResourceKind::Contact, "personal", "wal.vcf")
            .unwrap()
            .is_none()
    );
    drop(cache);
    remove_cache(&path);
}

/// The file at `path` plus its sidecars, under `suffix`.
fn aside_name(path: &Path, extra: &str, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{extra}{suffix}", path.display()))
}

#[test]
fn reset_without_a_key_sets_the_cache_aside() {
    let path = cache_with_leftover_wal("reset_no_key", [1; 32], true);
    let main = std::fs::read(&path).unwrap();
    let wal = std::fs::read(format!("{}-wal", path.display())).unwrap();

    let aside = reset_unreadable_cache(&path, None).expect("reset");
    assert!(aside.suffix.starts_with(".unreadable-"));
    assert!(aside.suffix[".unreadable-".len()..].parse::<u64>().is_ok());
    for extra in ["", "-wal", "-shm"] {
        assert!(!aside_name(&path, extra, "").exists(), "{extra}");
    }
    assert_eq!(
        std::fs::read(aside_name(&path, "", &aside.suffix)).unwrap(),
        main
    );
    assert_eq!(
        std::fs::read(aside_name(&path, "-wal", &aside.suffix)).unwrap(),
        wal
    );
    assert!(aside_name(&path, "-shm", &aside.suffix).exists());

    // The next open starts over.
    drop(LocalCache::new(path.clone(), Some(CacheKey::new([9; 32]))).expect("new cache"));
    remove_cache(&path);
    for extra in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(aside_name(&path, extra, &aside.suffix));
    }
}

#[test]
fn reset_without_a_key_refuses_an_open_cache() {
    let db_path = temp_db_path("reset_no_key_open");
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("cache");
    cache.advance_last_seq("space:one", 7).unwrap();

    let error = reset_unreadable_cache(&db_path, None).expect_err("open file");
    assert!(!format!("{error:#}").contains("cache_unreadable"));
    assert!(db_path.exists());
    assert_eq!(cache.load_last_seq("space:one").unwrap(), 7);
    drop(cache);
    remove_cache(&db_path);
}

#[test]
fn reset_with_a_key_refuses_a_readable_cache() {
    let path = cache_with_leftover_wal("reset_key_readable", [1; 32], false);
    let error = reset_unreadable_cache(&path, Some(CacheKey::new([1; 32]))).expect_err("readable");
    assert!(!format!("{error:#}").contains("cache_unreadable"));
    assert!(path.exists());
    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("still opens");
    assert!(
        cache
            .get_resource(DavResourceKind::Contact, "personal", "wal.vcf")
            .unwrap()
            .is_some()
    );
    drop(cache);
    remove_cache(&path);
}

#[test]
fn reset_refuses_a_cache_that_cannot_be_read_from_disk() {
    let path = cache_with_leftover_wal("reset_eio", [1; 32], true);
    let files: Vec<_> = ["", "-wal", "-shm"]
        .iter()
        .map(|extra| std::fs::read(aside_name(&path, extra, "")).unwrap())
        .collect();
    TEST_OPEN_CALLS.set(0);
    TEST_OPEN_HOOK.with_borrow_mut(|hook| {
        *hook = Some(Box::new(|_| {
            Some(std::io::Error::from_raw_os_error(5).into())
        }));
    });
    let error = reset_unreadable_cache(&path, Some(CacheKey::new([2; 32]))).expect_err("I/O error");
    TEST_OPEN_HOOK.with_borrow_mut(|hook| *hook = None);
    assert!(
        error.downcast_ref::<CacheOpenError>().is_none(),
        "{error:#}"
    );
    assert!(!format!("{error:#}").contains("cache_unreadable"));
    for (extra, bytes) in ["", "-wal", "-shm"].iter().zip(files) {
        assert_eq!(std::fs::read(aside_name(&path, extra, "")).unwrap(), bytes);
    }
    remove_cache(&path);
}

#[test]
fn reset_without_a_key_refuses_a_wal_that_cannot_be_read() {
    let path = temp_db_path("reset_no_key_wal_eio");
    drop(LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("cache"));
    // A folder in place of the log cannot be read as a file.
    let wal = aside_name(&path, "-wal", "");
    std::fs::create_dir(&wal).unwrap();
    let before = std::fs::read(&path).unwrap();

    let error = reset_unreadable_cache(&path, None).expect_err("unreadable log");
    assert!(!format!("{error:#}").contains("cache_unreadable"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(wal.is_dir());
    std::fs::remove_dir(&wal).unwrap();
    remove_cache(&path);
}

#[test]
fn reset_opens_the_cache_twice_before_setting_it_aside() {
    let path = cache_with_leftover_wal("reset_twice", [1; 32], false);
    let readable = {
        let copy = temp_db_path("reset_twice_readable");
        drop(LocalCache::new(copy.clone(), Some(CacheKey::new([2; 32]))).expect("readable"));
        copy
    };
    let target = path.clone();
    let source = readable.clone();
    TEST_OPEN_CALLS.set(0);
    TEST_OPEN_HOOK.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move |call| {
            // The second look finds a file that opens.
            if call == 1 {
                std::fs::copy(&source, &target).unwrap();
                let _ = std::fs::remove_file(aside_name(&target, "-wal", ""));
            }
            None
        }));
    });
    let error =
        reset_unreadable_cache(&path, Some(CacheKey::new([2; 32]))).expect_err("second open");
    TEST_OPEN_HOOK.with_borrow_mut(|hook| *hook = None);
    assert!(error.to_string().contains("can be opened"), "{error:#}");
    assert!(path.exists());
    drop(LocalCache::new(path.clone(), Some(CacheKey::new([2; 32]))).expect("still opens"));
    remove_cache(&path);
    remove_cache(&readable);
}

#[test]
fn reset_refuses_a_readable_cache() {
    let assert_refused = |path: &Path| {
        let error =
            reset_unreadable_cache(path, Some(CacheKey::new([1; 32]))).expect_err("readable");
        assert!(!format!("{error:#}").contains("cache_unreadable"));
    };
    // The contact lives only in the leftover WAL, as after a killed process.
    let path = cache_with_leftover_wal("reset_readable", [1; 32], false);
    assert_refused(&path);

    let unsent = test_envelope(Uuid::new_v4(), Uuid::new_v4());
    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("still opens");
    cache.write(|tx| queue_operation(tx, &unsent, 1)).unwrap();
    drop(cache);
    assert_refused(&path);

    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("still opens");
    assert!(
        cache
            .get_resource(DavResourceKind::Contact, "personal", "wal.vcf")
            .unwrap()
            .is_some()
    );
    let queued = cache.list_queued_operations().unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].client_op_id, unsent.client_op_id);
    drop(cache);
    remove_cache(&path);
}

/// The wrong key alone would call this file unreadable, although its owner is
/// still writing to it.
#[test]
fn reset_refuses_a_cache_that_is_open() {
    let db_path = temp_db_path("reset_open");
    let cache = LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("cache");
    cache.advance_last_seq("space:one", 7).unwrap();

    let error =
        reset_unreadable_cache(&db_path, Some(CacheKey::new([2; 32]))).expect_err("open file");
    assert!(!format!("{error:#}").contains("cache_unreadable"));
    assert!(db_path.exists());

    drop(cache);
    let cache =
        LocalCache::new(db_path.clone(), Some(CacheKey::new([1; 32]))).expect("still opens");
    assert_eq!(cache.load_last_seq("space:one").unwrap(), 7);
    drop(cache);
    remove_cache(&db_path);
}

#[test]
fn reset_refuses_when_the_key_could_not_be_checked() {
    // A folder in place of the file fails to open for a reason other than the key.
    let path = temp_db_path("reset_other_error");
    std::fs::create_dir(&path).unwrap();
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    std::fs::write(&wal, b"leftover").unwrap();

    let error =
        reset_unreadable_cache(&path, Some(CacheKey::new([1; 32]))).expect_err("cannot be opened");
    assert!(error.downcast_ref::<CacheOpenError>().is_none());
    assert!(path.exists());
    assert_eq!(std::fs::read(&wal).unwrap(), b"leftover");
    std::fs::remove_dir(&path).unwrap();
    std::fs::remove_file(&wal).unwrap();
}

#[test]
fn reset_refuses_a_busy_cache() {
    // The reset keeps every other cache from being opened while it waits.
    TEST_BUSY_TIMEOUT.set(Duration::from_millis(50));
    let db_path = temp_db_path("reset_busy");
    // Not opened through the registry, like a connection of another process.
    let other = open_keyed(&db_path, Some(&CacheKey::new([1; 32]))).unwrap();
    other
        .execute_batch("CREATE TABLE probe (id INTEGER); BEGIN EXCLUSIVE;")
        .unwrap();
    let error =
        reset_unreadable_cache(&db_path, Some(CacheKey::new([2; 32]))).expect_err("busy file");
    let code = error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code);
    assert_eq!(code, Some(rusqlite::ErrorCode::DatabaseBusy), "{error:#}");
    assert!(db_path.exists());
    drop(other);
    remove_cache(&db_path);
}

/// SQLCipher's default, which the cache does not change.
const PAGE_SIZE: usize = 4096;
/// Queries that name a page of a new cache, by when an open needs that page.
const READ_WITH_THE_SCHEMA: &str =
    "SELECT max(pageno) FROM dbstat WHERE name = 'sqlite_schema' AND pagetype = 'leaf'";
const READ_BY_THE_SCHEMA_SETUP: &str =
    "SELECT rootpage FROM sqlite_master WHERE name = 'sync_cursors'";

/// Flips one byte inside a page. The page number comes from a cache of its own,
/// because opening `path` to ask would already merge its WAL.
fn damage_page(path: &Path, page_query: &str) {
    let reference = temp_db_path("page_numbers");
    let cache =
        LocalCache::new(reference.clone(), Some(CacheKey::new([1; 32]))).expect("reference");
    let page: u32 = cache
        .read(|conn| Ok(conn.query_row(page_query, [], |row| row.get(0))?))
        .unwrap();
    drop(cache);
    remove_cache(&reference);
    let mut bytes = std::fs::read(path).unwrap();
    bytes[(page as usize - 1) * PAGE_SIZE + PAGE_SIZE / 2] ^= 0xff;
    std::fs::write(path, bytes).unwrap();
}

fn assert_reset_starts_over(path: &Path) {
    reset_unreadable_cache(path, Some(CacheKey::new([1; 32]))).expect("reset");
    assert!(!path.exists());
    assert!(sidecars(path).iter().all(|file| !file.exists()));
    let cache =
        LocalCache::new(path.to_path_buf(), Some(CacheKey::new([1; 32]))).expect("new cache");
    assert!(
        cache
            .list_resources(DavResourceKind::Contact, "personal")
            .unwrap()
            .is_empty()
    );
    drop(cache);
    remove_cache(path);
}

#[test]
fn damaged_cache_is_unreadable_unchanged_and_can_be_reset() {
    type Damage = fn(&Path);
    let damages: [(&str, Damage); 3] = [
        ("first page", |path| damage_page(path, "SELECT 1")),
        ("schema page", |path| {
            damage_page(path, READ_WITH_THE_SCHEMA)
        }),
        ("truncated", |path| {
            let bytes = std::fs::read(path).unwrap();
            std::fs::write(path, &bytes[..PAGE_SIZE]).unwrap();
        }),
    ];
    for (name, damage) in damages {
        let path = cache_with_leftover_wal("damaged", [1; 32], false);
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        damage(&path);
        let main_before = std::fs::read(&path).unwrap();
        let wal_before = std::fs::read(&wal).unwrap();

        let error = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32])))
            .err()
            .unwrap_or_else(|| panic!("{name}: a damaged file must fail"));
        assert_unreadable(&error);
        assert_eq!(std::fs::read(&path).unwrap(), main_before, "{name}");
        assert_eq!(std::fs::read(&wal).unwrap(), wal_before, "{name}");
        assert_reset_starts_over(&path);
    }
}

#[test]
fn damage_found_by_the_schema_setup_is_unreadable_and_can_be_reset() {
    let path = temp_db_path("damaged_setup");
    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("cache");
    // Gives the setup something to write before it meets the damaged page.
    cache
        .write(|tx| Ok(tx.execute_batch("DROP TABLE refresh_rotation_attempt")?))
        .unwrap();
    drop(cache);
    damage_page(&path, READ_BY_THE_SCHEMA_SETUP);
    let before = std::fs::read(&path).unwrap();

    let error = LocalCache::new(path.clone(), Some(CacheKey::new([1; 32])))
        .err()
        .expect("a damaged file must fail");
    assert_unreadable(&error);
    assert_eq!(std::fs::read(&path).unwrap(), before, "not rolled back");
    assert_reset_starts_over(&path);
}

#[test]
fn reset_refuses_a_busy_damaged_cache() {
    TEST_BUSY_TIMEOUT.set(Duration::from_millis(50));
    let path = temp_db_path("damaged_busy");
    drop(LocalCache::new(path.clone(), Some(CacheKey::new([1; 32]))).expect("cache"));
    damage_page(&path, READ_BY_THE_SCHEMA_SETUP);
    let before = std::fs::read(&path).unwrap();
    // Not opened through the registry, like a connection of another process.
    let other = open_keyed(&path, Some(&CacheKey::new([1; 32]))).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();

    let error = reset_unreadable_cache(&path, Some(CacheKey::new([1; 32]))).expect_err("busy file");
    let code = error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code);
    assert_eq!(code, Some(rusqlite::ErrorCode::DatabaseBusy), "{error:#}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(other);
    assert_reset_starts_over(&path);
}

/// The main file goes last, so a stop between the renames leaves a file that the
/// next reset still recognizes.
#[test]
fn reset_can_be_repeated_after_a_stop_between_the_renames() {
    let path = cache_with_leftover_wal("reset_halfway", [1; 32], true);
    let main = std::fs::read(&path).unwrap();
    for extra in ["-wal", "-shm"] {
        std::fs::rename(
            aside_name(&path, extra, ""),
            aside_name(&path, extra, ".unreadable-1"),
        )
        .unwrap();
    }

    let aside = reset_unreadable_cache(&path, Some(CacheKey::new([2; 32]))).expect("repeated");
    assert!(!path.exists());
    assert_eq!(
        std::fs::read(aside_name(&path, "", &aside.suffix)).unwrap(),
        main
    );
    for file in std::fs::read_dir(path.parent().unwrap()).unwrap().flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        let base = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with(&base) {
            let _ = std::fs::remove_file(file.path());
        }
    }
}

/// What is left of a cache whose main file is gone is still a cache: the phone and
/// the desktop count it, and would offer the reset again and again.
#[test]
fn reset_sets_leftover_sidecars_aside_and_the_cache_is_gone() {
    // With the key that made it, without a key, and with only the `-wal`.
    for (key, with_shm) in [
        (Some(CacheKey::new([1; 32])), true),
        (None, true),
        (None, false),
    ] {
        let path = cache_with_leftover_wal("reset_leftovers", [1; 32], with_shm);
        std::fs::remove_file(&path).unwrap();
        let wal = std::fs::read(aside_name(&path, "-wal", "")).unwrap();
        let shm = with_shm.then(|| std::fs::read(aside_name(&path, "-shm", "")).unwrap());

        let aside = reset_unreadable_cache(&path, key).expect("reset");
        for extra in ["", "-wal", "-shm"] {
            let file = aside_name(&path, extra, "");
            assert!(!file.try_exists().unwrap(), "{}", file.display());
        }
        assert!(!aside_name(&path, "", &aside.suffix).exists());
        let moved = std::fs::read(aside_name(&path, "-wal", &aside.suffix)).unwrap();
        assert_eq!(moved, wal);
        let moved = std::fs::read(aside_name(&path, "-shm", &aside.suffix)).ok();
        assert_eq!(moved, shm);
        for extra in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(aside_name(&path, extra, &aside.suffix));
        }
    }
}

#[test]
fn reset_of_leftover_sidecars_refuses_a_wal_that_cannot_be_read() {
    let path = temp_db_path("reset_leftover_unreadable");
    let wal = aside_name(&path, "-wal", "");
    std::fs::create_dir(&wal).unwrap();
    let error = reset_unreadable_cache(&path, None).expect_err("a folder is no log");
    assert!(format!("{error:#}").contains("read"), "{error:#}");
    assert!(wal.is_dir());
    std::fs::remove_dir(&wal).unwrap();
}

#[test]
fn reset_of_a_missing_cache_creates_nothing() {
    let folder = std::env::temp_dir().join(format!("kamori-reset-{}", Uuid::new_v4()));
    reset_unreadable_cache(&folder.join("cache.sqlite"), Some(CacheKey::new([1; 32])))
        .expect("no folder");
    assert!(!folder.exists());
    std::fs::create_dir(&folder).unwrap();
    reset_unreadable_cache(&folder.join("cache.sqlite"), Some(CacheKey::new([1; 32])))
        .expect("no file");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    std::fs::remove_dir(&folder).unwrap();
}
