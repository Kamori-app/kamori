//! The desktop's local CalDAV/CardDAV bridge. The module is always there: without the
//! `dav` feature the runner and the state keep an empty part, and nothing else.

#[cfg(feature = "dav")]
mod background;
#[cfg(all(test, feature = "dav"))]
#[allow(clippy::disallowed_methods)]
mod durability_tests;
#[cfg(all(test, feature = "dav"))]
#[allow(clippy::disallowed_methods)]
mod identity_tests;
#[cfg(any(test, feature = "dav"))]
pub(crate) mod journal;
#[cfg(feature = "dav")]
mod kinds;
#[cfg(feature = "dav")]
mod listener;
#[cfg(feature = "dav")]
mod protocol;
#[cfg(feature = "dav")]
mod resources;
#[cfg(feature = "dav")]
mod runner;
#[cfg(feature = "dav")]
mod stop;
#[cfg(all(test, feature = "dav"))]
#[allow(clippy::disallowed_methods)]
mod sync_tests;
#[cfg(test)]
pub(crate) mod test_support;

#[cfg(feature = "dav")]
pub(crate) use resources::{DavPutRequest, PutResult};

/// What the crate exports of the DAV bridge, re-exported at its root.
pub(crate) mod public {
    #[cfg(feature = "dav")]
    pub use super::DAV_STOP_GRACE;
}

#[cfg(feature = "dav")]
const MAX_DAV_REQUEST_BYTES: usize = 960 * 1024;

/// How long a stop of the DAV listener waits for the requests that have begun. A DAV
/// app that sends its body slowly, or never ends it, must not hold a sign-out: after
/// this the listener closes their connections.
#[cfg(feature = "dav")]
pub const DAV_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// How long a stop waits, after it closed the connections, for the listener to end.
#[cfg(feature = "dav")]
const DAV_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(feature = "dav")]
#[derive(Debug, thiserror::Error)]
pub(crate) enum DavWriteError {
    #[error("If-Match is required for an existing DAV resource")]
    PreconditionRequired,
    #[error("DAV resource precondition failed")]
    PreconditionFailed,
    #[error("DAV resource was not found")]
    NotFound,
    #[error("the signed-in account may only read this space")]
    ReadOnlySpace,
    #[error("the session of this DAV bridge is ending")]
    Stopped,
}

#[cfg(feature = "dav")]
#[derive(Clone, Debug)]
pub(crate) enum DavIfMatch {
    Any,
    StrongTags(Vec<String>),
}

#[cfg(feature = "dav")]
impl DavIfMatch {
    fn matches(&self, current_etag: &str) -> bool {
        match self {
            Self::Any => true,
            Self::StrongTags(tags) => tags.iter().any(|tag| tag == current_etag),
        }
    }
}

#[cfg(feature = "dav")]
#[derive(Default)]
struct ServerLifecycle {
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    /// Closes every connection of the listener, also those with a request in progress.
    close_connections: Option<tokio::sync::watch::Sender<bool>>,
    handle: Option<tokio::task::JoinHandle<()>>,
    local_addr: Option<std::net::SocketAddr>,
}

/// The runner's part of the bridge: where its listener binds and the listener itself.
#[cfg(feature = "dav")]
#[derive(Clone)]
pub(crate) struct DavRunner {
    bind_addr: std::net::SocketAddr,
    lifecycle: std::sync::Arc<tokio::sync::Mutex<ServerLifecycle>>,
}

#[cfg(feature = "dav")]
impl DavRunner {
    pub(crate) fn new(bind_addr: std::net::SocketAddr) -> Self {
        Self {
            bind_addr,
            lifecycle: std::sync::Arc::new(tokio::sync::Mutex::new(ServerLifecycle::default())),
        }
    }
}

/// Without the `dav` feature the runner has no listener.
#[cfg(not(feature = "dav"))]
#[derive(Clone)]
pub(crate) struct DavRunner;

#[cfg(not(feature = "dav"))]
impl DavRunner {
    pub(crate) fn new(_bind_addr: std::net::SocketAddr) -> Self {
        Self
    }
}

/// The state's part of the bridge: the task that sends what the DAV handlers saved and
/// the pair of credentials the listener accepts.
#[cfg(feature = "dav")]
pub(crate) struct DavState {
    background: std::sync::Mutex<background::BackgroundSending>,
    credentials: std::sync::RwLock<Option<(String, String)>>,
}

#[cfg(feature = "dav")]
impl DavState {
    pub(crate) fn new(credentials: Option<(String, String)>) -> Self {
        Self {
            background: std::sync::Mutex::default(),
            credentials: std::sync::RwLock::new(credentials),
        }
    }
}

/// Without the `dav` feature the state has no listener to serve.
#[cfg(not(feature = "dav"))]
pub(crate) struct DavState;

#[cfg(not(feature = "dav"))]
impl DavState {
    pub(crate) fn new(_credentials: Option<(String, String)>) -> Self {
        Self
    }
}
