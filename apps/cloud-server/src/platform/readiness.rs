//! Short-lived, single-flight cache for the readiness probe.
//!
//! `/health/ready` is public and reaches PostgreSQL, so its cost must not
//! depend on the request rate: at most one probe runs at a time, and its
//! result, success or failure, is reused for about a second.
//!
//! The shutdown flag is not part of this cache: the handler reads
//! `Lifecycle::is_shutting_down` first and answers "draining" without asking
//! the cache, so a cached "ready" can never keep a draining node in rotation.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use tokio::sync::Mutex;

/// How long a probe result is reused. Failures are cached for the same time.
pub const READINESS_CACHE_TTL: Duration = Duration::from_secs(1);

/// Cached readiness result.
#[derive(Default)]
pub struct ReadinessCache {
    last: Mutex<Option<(Instant, bool)>>,
}

impl ReadinessCache {
    /// Returns the cached result while it is fresh; otherwise runs `probe`.
    /// Callers that arrive during a probe wait for it and share its result.
    pub async fn check(&self, probe: impl Future<Output = bool>) -> bool {
        let mut last = self.last.lock().await;
        if let Some((at, ready)) = *last
            && at.elapsed() < READINESS_CACHE_TTL
        {
            return ready;
        }
        let ready = probe.await;
        *last = Some((Instant::now(), ready));
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    async fn probe(calls: &AtomicU32, result: bool) -> bool {
        calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        result
    }

    #[tokio::test]
    async fn concurrent_readiness_checks_share_one_probe() {
        let cache = ReadinessCache::default();
        let calls = AtomicU32::new(0);
        let results =
            futures_util::future::join_all((0..50).map(|_| cache.check(probe(&calls, true)))).await;
        assert!(results.iter().all(|ready| *ready));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_cached_result_expires_after_about_a_second() {
        let cache = ReadinessCache::default();
        let calls = AtomicU32::new(0);
        assert!(!cache.check(probe(&calls, false)).await);
        // A failure is served from the cache for a moment only.
        assert!(!cache.check(probe(&calls, true)).await);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::sleep(READINESS_CACHE_TTL + Duration::from_millis(100)).await;
        assert!(cache.check(probe(&calls, true)).await);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
