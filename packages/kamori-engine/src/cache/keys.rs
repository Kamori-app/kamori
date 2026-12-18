use super::open::busy_timeout;
use super::schema::{apply_key, read_schema};
use crate::sqlite::open_connection;
use crate::types::CacheKey;
use anyhow::{Context, Result};
use rusqlite::{Connection, config::DbConfig};
use sha2::Sha256;
use std::path::Path;
use zeroize::Zeroizing;

/// The key of an account's web cache: HKDF-SHA256 of its master key, with the salt
/// of [`web_cache_salt`]. Both come from the master key, so nothing is stored.
pub fn web_cache_key(master_key: &[u8; 32]) -> CacheKey {
    let mut key = Zeroizing::new([0_u8; 32]);
    hkdf_expand(master_key, b"kamori-web-cache-v1", &mut *key);
    CacheKey::with_salt(*key, web_cache_salt(master_key))
}

/// The SQLCipher salt of an account's web cache. The browser's storage would give a
/// new file an all-zero one.
pub fn web_cache_salt(master_key: &[u8; 32]) -> [u8; 16] {
    let mut salt = [0_u8; 16];
    hkdf_expand(master_key, b"kamori-web-cache-salt-v1", &mut salt);
    salt
}

fn hkdf_expand(master_key: &[u8; 32], label: &[u8], output: &mut [u8]) {
    hkdf::Hkdf::<Sha256>::new(None, master_key)
        .expand(label, output)
        .expect("HKDF-SHA256 gives up to 8160 bytes");
}

/// Opens the database and applies the key, then proves the key by reading the
/// schema. Nothing is written before that read succeeds, and a leftover WAL is
/// not checkpointed when the connection closes, so a file that cannot be opened
/// stays byte-for-byte unchanged.
///
/// Only SQLite's "not a database" (wrong key or damaged first page) and "malformed"
/// (damage further on) answers mean unreadable; missing folders, I/O errors,
/// permissions or a busy file keep their own text. The returned error is not
/// wrapped in context: callers must not hide `CacheOpenError` behind it.
pub(crate) fn open_keyed(path: &Path, key: Option<&CacheKey>) -> Result<Connection> {
    // The browser's cache keeps a rollback journal, and the first read replays a
    // leftover one whatever the key. Prove the key first without touching it.
    #[cfg(target_arch = "wasm32")]
    if let Some(key) = key {
        prove_key_without_writing(path, key)?;
    }
    let conn =
        open_connection(path).with_context(|| format!("open sqlite db at {}", path.display()))?;
    // Closing a connection checkpoints a leftover WAL into the main file and
    // deletes it, even when the key was wrong. Keep that off until the key is
    // proven, so a rejected open changes neither file.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .context("keep the wal untouched until the key is verified")?;
    conn.busy_timeout(busy_timeout())?;
    if let Some(key) = key {
        apply_key(&conn, key)?;
    }
    read_schema(&conn)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)
        .context("restore checkpoint on close")?;
    Ok(conn)
}

/// Proves that `key` opens the file, with a connection that neither writes nor replays
/// a rollback journal. A file that does not exist yet proves nothing and stays absent.
#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) fn prove_key_without_writing(path: &Path, key: &CacheKey) -> Result<()> {
    let conn = match crate::sqlite::open_immutable(path) {
        Ok(conn) => conn,
        Err(rusqlite::Error::SqliteFailure(failure, _))
            if failure.code == rusqlite::ErrorCode::CannotOpen =>
        {
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open sqlite db at {}", path.display()));
        }
    };
    apply_key(&conn, key)?;
    read_schema(&conn)
}
