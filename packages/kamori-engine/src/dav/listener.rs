//! The connections of the local DAV listener, which a stop can close.
//!
//! A graceful shutdown keeps every connection whose request has begun until that request
//! ends, and nothing limits how long a request body may take. So each connection also
//! watches a signal of its listener: once it is given, the connection fails its next read
//! or write, and the task that serves it ends.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
};

/// Accepts as a [`TcpListener`] does; its connections close when `closed` turns true, or
/// when its sender is gone.
pub(super) struct DavListener {
    inner: TcpListener,
    closed: watch::Receiver<bool>,
}

impl DavListener {
    pub(super) fn new(inner: TcpListener, closed: watch::Receiver<bool>) -> Self {
        Self { inner, closed }
    }
}

impl axum::serve::Listener for DavListener {
    type Io = DavConnection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, address) = axum::serve::Listener::accept(&mut self.inner).await;
        let mut closed = self.closed.clone();
        let closing = Box::pin(async move {
            // A sender that is gone can no longer close: that counts as closed.
            let _ = closed.wait_for(|closed| *closed).await;
        });
        let connection = DavConnection {
            stream,
            closing: Some(closing),
        };
        (connection, address)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A connection of [`DavListener`].
pub(super) struct DavConnection {
    stream: TcpStream,
    /// Completes when the listener closes its connections; `None` once it has.
    closing: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl DavConnection {
    /// Whether the listener has closed its connections. Until then the task is woken
    /// when it does.
    fn is_closed(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(closing) = self.closing.as_mut() else {
            return true;
        };
        if closing.as_mut().poll(cx).is_pending() {
            return false;
        }
        self.closing = None;
        true
    }
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the local DAV bridge has stopped",
    )
}

impl AsyncRead for DavConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.is_closed(cx) {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DavConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.is_closed(cx) {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.is_closed(cx) {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut this.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.is_closed(cx) {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
