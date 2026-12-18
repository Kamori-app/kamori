//! Process lifecycle: one flag that says the node is draining.
//!
//! `begin_shutdown` is called once on SIGTERM or Ctrl-C. Readiness reports
//! "draining" at once, so the proxy stops sending new requests, and the
//! maintenance loop stops starting new cycles. Requests already accepted run
//! to completion inside the grace period.

use tokio::sync::watch;

/// Shutdown flag shared by the HTTP server, readiness and maintenance.
pub struct Lifecycle {
    shutting_down: watch::Sender<bool>,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            shutting_down: watch::channel(false).0,
        }
    }
}

impl Lifecycle {
    /// Marks the node as draining. Calling it again changes nothing.
    pub fn begin_shutdown(&self) {
        self.shutting_down.send_replace(true);
    }

    /// Whether `begin_shutdown` has been called.
    pub fn is_shutting_down(&self) -> bool {
        *self.shutting_down.borrow()
    }

    /// Completes once `begin_shutdown` has been called, even if that was
    /// before this future was created.
    pub fn shutdown_requested(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut receiver = self.shutting_down.subscribe();
        async move {
            // The sender lives as long as `self`; an error means it is gone,
            // which also ends any waiting.
            let _ = receiver.wait_for(|draining| *draining).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn shutdown_requested_completes_after_and_before_the_call() {
        let lifecycle = Lifecycle::default();
        assert!(!lifecycle.is_shutting_down());
        let early = lifecycle.shutdown_requested();
        tokio::pin!(early);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut early)
                .await
                .is_err()
        );
        lifecycle.begin_shutdown();
        lifecycle.begin_shutdown();
        assert!(lifecycle.is_shutting_down());
        early.await;
        // A waiter created after the call completes at once.
        tokio::time::timeout(Duration::from_secs(5), lifecycle.shutdown_requested())
            .await
            .unwrap();
    }
}
