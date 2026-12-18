use super::*;
use crate::operation_envelope::OperationEnvelopeV1;
use crate::operation_envelope::{EnvelopeCipherSuite, EnvelopeKind};
use crate::types::{CacheKey, CacheOpenError};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod credentials;
mod keys;
mod log;
mod open;
mod reset;

pub(crate) fn temp_db_path(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    path.push(format!(
        "kamori_local_bridge_{name}_{}_{}.sqlite",
        std::process::id(),
        now
    ));
    path
}

fn test_envelope(space_id: Uuid, client_op_id: Uuid) -> OperationEnvelopeV1 {
    OperationEnvelopeV1 {
        space_id,
        stream_id: Uuid::new_v4(),
        client_op_id,
        author_device_id: Uuid::new_v4(),
        key_epoch: 1,
        envelope_kind: EnvelopeKind::Operation,
        cipher_suite: EnvelopeCipherSuite::Xchacha20Poly1305,
        nonce: vec![1; 24],
        ciphertext: vec![2; 16],
        signature: vec![3; 64],
    }
}

fn assert_unreadable(error: &anyhow::Error) {
    assert!(
        matches!(error.downcast_ref(), Some(CacheOpenError::Unreadable)),
        "expected Unreadable as the root error, got {error:#}"
    );
    // FRB prints only the outermost layer, so the marker must be in it.
    assert!(error.to_string().starts_with("cache_unreadable:"));
}

fn sidecars(path: &std::path::Path) -> Vec<PathBuf> {
    ["-wal", "-shm", "-journal", ".plain-backup"]
        .iter()
        .map(|suffix| PathBuf::from(format!("{}{suffix}", path.display())))
        .collect()
}

/// Builds what a killed process leaves behind: a main file plus a `-wal`
/// holding committed rows that were never checkpointed.
fn cache_with_leftover_wal(name: &str, key: [u8; 32], with_shm: bool) -> PathBuf {
    let key = CacheKey::new(key);
    let live = temp_db_path(name);
    let cache = LocalCache::new(live.clone(), Some(key)).expect("encrypted cache");
    drop(cache);
    let conn = open_keyed(&live, Some(&key)).unwrap();
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    conn.execute(
        "INSERT INTO contacts VALUES ('personal', 'wal.vcf', 'BEGIN:VCARD', 'e', 1)",
        [],
    )
    .unwrap();
    let copy = temp_db_path(&format!("{name}_copy"));
    std::fs::copy(&live, &copy).unwrap();
    std::fs::copy(
        format!("{}-wal", live.display()),
        format!("{}-wal", copy.display()),
    )
    .unwrap();
    if with_shm {
        std::fs::copy(
            format!("{}-shm", live.display()),
            format!("{}-shm", copy.display()),
        )
        .unwrap();
    }
    drop(conn);
    for file in std::iter::once(live.clone()).chain(sidecars(&live)) {
        let _ = std::fs::remove_file(file);
    }
    copy
}

fn remove_cache(path: &Path) {
    for file in std::iter::once(path.to_path_buf()).chain(sidecars(path)) {
        let _ = std::fs::remove_file(file);
    }
}
