use super::keys::open_keyed;
use super::schema::init_schema;
#[cfg(target_arch = "wasm32")]
use crate::sqlite::{open_caches, registry_path};
use crate::types::{CacheKey, CacheOpenError};
use anyhow::Result;
use rusqlite::Connection;
use std::path::Path;
use std::time::Duration;

/// A stand-in for the disk: an error from it replaces the open.
#[cfg(test)]
type OpenHook = Box<dyn FnMut(usize) -> Option<anyhow::Error>>;

#[cfg(test)]
thread_local! {
    /// Called at the start of every [`open_cache`] with the number of earlier calls;
    /// an error stands in for a failing disk.
    pub(super) static TEST_OPEN_HOOK: std::cell::RefCell<Option<OpenHook>> =
        const { std::cell::RefCell::new(None) };
    pub(super) static TEST_OPEN_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Opens a cache file for use: key, durability settings and schema.
///
/// The setup reads pages that the proof of the key did not need. Damage found there
/// makes the file just as unreadable, and the schema transaction is rolled back.
pub(super) fn open_cache(path: &Path, key: Option<&CacheKey>) -> Result<Connection> {
    #[cfg(test)]
    {
        let call = TEST_OPEN_CALLS.get();
        TEST_OPEN_CALLS.set(call + 1);
        let fault =
            TEST_OPEN_HOOK.with_borrow_mut(|hook| hook.as_mut().and_then(|hook| hook(call)));
        if let Some(error) = fault {
            return Err(error);
        }
    }
    let mut conn = open_keyed(path, key)?;
    prepare_connection(&mut conn).map_err(|error| {
        match error
            .downcast_ref()
            .and_then(rusqlite::Error::sqlite_error_code)
        {
            Some(rusqlite::ErrorCode::DatabaseCorrupt) => CacheOpenError::Unreadable.into(),
            _ => error,
        }
    })?;
    Ok(conn)
}

/// Other processes are not covered by our mutex and may hold the file briefly.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
thread_local! {
    pub(super) static TEST_BUSY_TIMEOUT: std::cell::Cell<Duration> = const { std::cell::Cell::new(BUSY_TIMEOUT) };
}

pub(super) fn busy_timeout() -> Duration {
    #[cfg(test)]
    return TEST_BUSY_TIMEOUT.get();
    #[cfg(not(test))]
    BUSY_TIMEOUT
}

fn prepare_connection(conn: &mut Connection) -> Result<()> {
    // Apple systems flush the drive's own cache only with `fullfsync`.
    #[cfg(not(target_arch = "wasm32"))]
    const SETTINGS: &str = r#"
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        PRAGMA fullfsync = ON;
        PRAGMA foreign_keys = ON;
        "#;
    // The browser's storage has no shared memory for a WAL: a rollback journal,
    // which every commit flushes.
    #[cfg(target_arch = "wasm32")]
    const SETTINGS: &str = r#"
        PRAGMA journal_mode = DELETE;
        PRAGMA synchronous = FULL;
        PRAGMA foreign_keys = ON;
        "#;
    conn.execute_batch(SETTINGS)?;
    init_schema(conn)
}

/// Whether `key` does not open the cache, asked twice, as [`reset_unreadable_cache`]
/// does, so that one failed read does not decide. A cache that opens is `false`; any
/// other answer is an error. The cache must exist: opening creates a missing one.
#[cfg(target_arch = "wasm32")]
pub fn confirm_unreadable(path: &Path, key: &CacheKey) -> Result<bool> {
    let caches = open_caches();
    let path = registry_path(path)?;
    anyhow::ensure!(
        caches
            .get(&path)
            .is_none_or(|inner| inner.strong_count() == 0),
        "the local cache is in use and was not set aside"
    );
    for _ in 0..2 {
        match open_cache(&path, Some(key)) {
            Ok(_) => return Ok(false),
            Err(error) if matches!(error.downcast_ref(), Some(CacheOpenError::Unreadable)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}
