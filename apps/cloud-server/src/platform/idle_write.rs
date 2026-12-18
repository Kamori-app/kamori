//! Closes a connection whose socket takes no byte of a pending write for
//! `KAMORI_IDLE_WRITE_TIMEOUT_SECONDS`.
//!
//! hyper keeps pulling a response's frames while its write buffer holds
//! less than about 408 KiB, so a client that stops reading leaves that much,
//! plus the socket's send buffer, outside the response budget and its
//! deadlines. The timer starts when a write finds the socket full and stops
//! at the next write the socket takes; a paced or slow reader that keeps
//! taking bytes is never cut, whatever the response's length.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::serve::Listener;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::Sleep,
};

/// Accepts TCP connections and wraps each in an `IdleWriteStream`.
pub struct IdleWriteListener {
    inner: TcpListener,
    idle: Duration,
}

impl IdleWriteListener {
    pub fn new(inner: TcpListener, idle: Duration) -> Self {
        Self { inner, idle }
    }
}

impl Listener for IdleWriteListener {
    type Io = IdleWriteStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = Listener::accept(&mut self.inner).await;
        // A streamed body's frames come from a task, so hyper often flushes
        // the headers alone; with Nagle on, the first frame would then wait
        // for the client's delayed ACK of them (40 ms or more on Linux).
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(%error, "cannot set TCP_NODELAY on a connection");
        }
        (IdleWriteStream::new(stream, self.idle), addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Listener::local_addr(&self.inner)
    }
}

/// A stream whose writes fail once the socket has taken no byte for `idle`
/// while a write was pending.
pub struct IdleWriteStream<S> {
    inner: S,
    idle: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<S> IdleWriteStream<S> {
    pub fn new(inner: S, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            stalled: None,
        }
    }

    /// Passes a ready write through and stops the timer; on a pending one,
    /// starts the timer if it is not running and fails once it fires.
    fn watch<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.stalled = None;
            return poll;
        }
        let idle = self.idle;
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                tracing::warn!(
                    idle_seconds = idle.as_secs(),
                    "closing a connection whose client took no bytes"
                );
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the client took no bytes for the idle write timeout",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleWriteStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleWriteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.watch(cx, poll)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.watch(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        this.watch(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.watch(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A write the other end never takes fails after `idle`; one it takes
    /// in time stops the timer, so pauses shorter than `idle` add up freely.
    #[tokio::test]
    async fn a_pending_write_fails_after_the_idle_timeout_only() {
        let idle = Duration::from_millis(400);
        let (client, mut server) = tokio::io::duplex(8);
        let mut stream = IdleWriteStream::new(client, idle);
        // Four pauses of 250 ms, 1 s in all, while the reader takes 8 bytes
        // at a time.
        let reader = tokio::spawn(async move {
            let mut taken = Vec::new();
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let mut chunk = [0_u8; 8];
                server.read_exact(&mut chunk).await.unwrap();
                taken.extend_from_slice(&chunk);
            }
            (server, taken)
        });
        stream.write_all(&[7; 40]).await.unwrap();
        let (_server, taken) = reader.await.unwrap();
        assert_eq!(taken, vec![7; 32]);
        // Nobody reads now: the write fails after `idle`, not before.
        let started = std::time::Instant::now();
        let error = stream.write_all(&[8; 16]).await.unwrap_err();
        let waited = started.elapsed();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(waited >= idle, "failed after {waited:?}");
        assert!(waited < idle * 5, "failed after {waited:?}");
    }

    /// An accepted connection sends small writes at once: a streamed body's
    /// first frame follows its headers without waiting for the client's
    /// delayed ACK (about 40 ms on Linux).
    #[tokio::test]
    async fn accepted_connections_send_without_nagle_delay() {
        let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = inner.local_addr().unwrap();
        let mut listener = IdleWriteListener::new(inner, Duration::from_secs(5));
        let _client = TcpStream::connect(address).await.unwrap();
        let (stream, _) = listener.accept().await;
        assert!(stream.inner.nodelay().unwrap());
    }
}
