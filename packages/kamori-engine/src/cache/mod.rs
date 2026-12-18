use crate::DavResourceKind;
use crate::sqlite::{CacheInner, open_caches, registry_path};
use crate::types::{CacheKey, CacheOpenError};
use anyhow::Result;
use open::open_cache;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use uuid::Uuid;

mod credentials;
mod keys;
mod log;
mod open;
mod queries;
mod reset;
mod resources;
mod schema;
mod space_state;
mod spaces;
mod streams;

pub use keys::{web_cache_key, web_cache_salt};
#[cfg(target_arch = "wasm32")]
pub use open::confirm_unreadable;
pub use reset::{SetAside, reset_unreadable_cache};

#[cfg(test)]
pub(crate) use keys::{open_keyed, prove_key_without_writing};
pub(crate) use log::*;
pub(crate) use resources::*;
pub(crate) use space_state::*;
pub(crate) use spaces::*;
pub(crate) use streams::*;

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
pub(crate) mod tests;

pub(super) const DEFAULT_SYNC_SCOPE: &str = "workspace:personal";

#[derive(Clone, Debug)]
pub(crate) struct CachedOperationState {
    pub(crate) client_op_id: Uuid,
    /// Server-assigned transport sequence. Zero denotes a local operation not yet acknowledged.
    pub(crate) space_seq: u64,
    pub(crate) collection_id: String,
    pub(crate) stream_id: Uuid,
    pub(crate) logical_resource_id: String,
    pub(crate) materialized_resource_id: String,
    pub(crate) kind: DavResourceKind,
    pub(crate) payload: Option<String>,
    pub(crate) deleted: bool,
    pub(crate) parent_operation_id: Option<Uuid>,
    pub(crate) seed_projection_resource_id: Option<String>,
}

/// The confirmed branches of one item.
pub(crate) struct ConfirmedItem {
    pub(crate) stream_id: Uuid,
    pub(crate) branches: Vec<CachedOperationState>,
    /// The newest version with contents, if every branch is deleted.
    pub(crate) last_content: Option<CachedOperationState>,
}

pub(super) fn normalize_sync_scope(scope: &str) -> &str {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        DEFAULT_SYNC_SCOPE
    } else {
        trimmed
    }
}

/// SQLite cache access layer for decrypted DAV resources.
///
/// Every handle to the same file in this process shares one connection, so its
/// owners (the runner, the credential store, background sync) take turns instead
/// of competing for SQLite's file lock.
#[derive(Clone)]
pub(crate) struct LocalCache {
    /// `None` only while the handle is being dropped.
    inner: Option<Arc<CacheInner>>,
}

impl Drop for LocalCache {
    /// The last owner closes the connection. Doing that under the registry lock
    /// makes a concurrent open wait for the close instead of meeting it halfway.
    fn drop(&mut self) {
        let mut caches = open_caches();
        drop(self.inner.take());
        caches.retain(|_, inner| inner.strong_count() > 0);
    }
}

impl LocalCache {
    /// Returns a handle to the file's shared connection, opening it if needed.
    ///
    /// The registry stays locked for the whole open, so two first opens cannot
    /// create two connections, and a failed open leaves nothing behind.
    pub(crate) fn new(path: PathBuf, key: Option<CacheKey>) -> Result<Self> {
        let path = registry_path(&path)?;
        let mut caches = open_caches();
        if let Some(inner) = caches.get(&path).and_then(|inner| inner.upgrade()) {
            if inner.key != key {
                return Err(CacheOpenError::Unreadable.into());
            }
            return Ok(Self { inner: Some(inner) });
        }
        let inner = Arc::new(CacheInner {
            conn: Mutex::new(open_cache(&path, key.as_ref())?),
            key,
        });
        caches.insert(path, Arc::downgrade(&inner));
        Ok(Self { inner: Some(inner) })
    }

    fn shared(&self) -> &Arc<CacheInner> {
        self.inner.as_ref().expect("cache handle is in use")
    }

    fn has_key(&self) -> bool {
        self.shared().key.is_some()
    }

    /// A panic in an earlier closure must not lock the cache for good. Unwinding
    /// already rolled its transaction back, so the connection is still usable.
    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.shared()
            .conn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs a read on the shared connection.
    ///
    /// The lock is not reentrant: `f` must not call any `LocalCache` method, not
    /// even on another handle. Share helpers that take `&Connection` instead.
    pub(crate) fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.lock())
    }

    /// Runs `f` in one `IMMEDIATE` transaction and commits it only on `Ok`.
    ///
    /// `IMMEDIATE` takes the write lock up front: a transaction that starts with a
    /// read and upgrades later can fail without waiting for `busy_timeout`. The
    /// same rule about `LocalCache` methods applies as in [`Self::read`].
    pub(crate) fn write<T>(&self, f: impl FnOnce(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.lock();
        let mut tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = f(&mut tx)?;
        tx.commit()?;
        Ok(value)
    }
}
