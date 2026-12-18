use super::{
    DAV_CLOSE_WAIT, DAV_STOP_GRACE, MAX_DAV_REQUEST_BYTES, listener, protocol::dav_dispatch,
};
use crate::LocalBridgeRunner;
use anyhow::{Context, Result, anyhow};
use axum::{Router, extract::DefaultBodyLimit, routing::any};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
};
use tracing::{error, info, warn};

impl LocalBridgeRunner {
    pub fn set_dav_credentials(&self, username: String, password: String) {
        let mut credentials = self
            .state
            .dav
            .credentials
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *credentials = Some((username, password));
    }

    pub fn bind_addr(&self) -> std::net::SocketAddr {
        self.dav.bind_addr
    }

    #[allow(clippy::disallowed_methods)] // The DAV listener is native only.
    pub async fn start(&self) -> Result<()> {
        let mut lifecycle = self.dav.lifecycle.lock().await;
        if lifecycle.handle.is_some() {
            return Ok(());
        }
        if self.state.dav_credentials().is_none() {
            return Err(anyhow!("dedicated DAV credentials are required"));
        }
        if !self.dav.bind_addr.ip().is_loopback() {
            return Err(anyhow!(
                "the local DAV bridge may only bind to a loopback address"
            ));
        }
        let listener = TcpListener::bind(self.dav.bind_addr)
            .await
            .with_context(|| format!("bind local bridge to {}", self.dav.bind_addr))?;
        let addr = listener.local_addr().context("read local listener addr")?;
        let app = Router::new()
            .route("/", any(dav_dispatch))
            .route("/{*path}", any(dav_dispatch))
            .layer(DefaultBodyLimit::max(MAX_DAV_REQUEST_BYTES))
            .with_state(self.state.clone());
        let (tx, rx) = oneshot::channel::<()>();
        let (close_connections, closed) = watch::channel(false);
        let listener = listener::DavListener::new(listener, closed);
        let handle = tokio::spawn(async move {
            info!(%addr, "local DAV bridge started");
            if let Err(error) = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
            {
                error!(?error, "local DAV bridge exited with an error");
            }
        });
        lifecycle.shutdown_tx = Some(tx);
        lifecycle.close_connections = Some(close_connections);
        lifecycle.handle = Some(handle);
        lifecycle.local_addr = Some(addr);
        Ok(())
    }

    /// Stops the listener. Requests that have begun get [`DAV_STOP_GRACE`] to end; then
    /// their connections are closed. A write that still arrives is refused once
    /// [`Self::stop_sending`] was called, so a sign-out queues nothing after it.
    #[allow(clippy::disallowed_methods)] // The DAV listener is native only.
    pub async fn stop(&self) -> Result<()> {
        let mut lifecycle = self.dav.lifecycle.lock().await;
        if let Some(tx) = lifecycle.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let close_connections = lifecycle.close_connections.take();
        if let Some(mut handle) = lifecycle.handle.take()
            && tokio::time::timeout(DAV_STOP_GRACE, &mut handle)
                .await
                .is_err()
        {
            warn!("requests to the local DAV bridge did not end in time: closing them");
            if let Some(close) = &close_connections {
                close.send_replace(true);
            }
            if tokio::time::timeout(DAV_CLOSE_WAIT, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
        lifecycle.local_addr = None;
        Ok(())
    }

    pub async fn is_running(&self) -> bool {
        self.dav.lifecycle.lock().await.handle.is_some()
    }

    /// Returns the address currently used by the embedded DAV listener.
    ///
    /// This can differ from [`Self::bind_addr`] when the configured port is
    /// zero and the operating system selects an available ephemeral port.
    pub async fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.dav.lifecycle.lock().await.local_addr
    }
}
