use crate::cloud::CloudSyncClient;
use std::sync::Arc;
use tokio::sync::watch;

/// Whether a [`CloudSyncClient`] is stopped, for code that cannot hold the client.
#[derive(Clone)]
pub(crate) struct StopSignal(Arc<watch::Sender<bool>>);

impl StopSignal {
    pub(crate) fn is_stopped(&self) -> bool {
        *self.0.borrow()
    }
}

impl CloudSyncClient {
    /// Tells whether this client is stopped, also inside a blocking task.
    pub(crate) fn stop_signal(&self) -> StopSignal {
        StopSignal(self.stopped.clone())
    }
}
