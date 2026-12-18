//! Reads within the server's response budget.
//!
//! The server refuses a read with 503 `server_busy` while the session or the account
//! holds as many answers as it may, and gives a body it sends its own deadline:
//! 90 s and the body's time at 40 000 B/s, at most 660 s, and no more than 30 s
//! without a byte. A read waits out `server_busy` a few times and gives a body the
//! same deadline, so that the client never gives up first. Writes keep their own
//! rules: an edit or a rotation is never sent again for a `server_busy` here.

use std::time::Duration;

use anyhow::Result;

use super::cloud::{CloudError, request_failure};

/// No headers in this long is a server that does not answer.
const HEADERS_SECS: u32 = 20;
/// The longest pause in a body, as the server's idle write time.
const IDLE_SECS: u32 = 30;
/// A body is given this long, and the time it takes at [`BYTES_PER_SECOND`]...
const BODY_BASE_SECS: u32 = 90;
const BYTES_PER_SECOND: u64 = 40_000;
/// ...at most this long.
const BODY_MAX_SECS: u32 = 660;
/// A `server_busy` is waited out for `Retry-After`, within these bounds...
const BUSY_MIN_PAUSE_SECS: u32 = 5;
const BUSY_MAX_PAUSE_SECS: u32 = 30;
/// ...and at most this much more, so that devices refused together do not come back
/// together.
const BUSY_MAX_JITTER_SECS: u32 = 2;
/// A read is sent at most this often while the server is busy.
#[doc(hidden)] // for crypto-core-lib bindings
pub const BUSY_ATTEMPTS: u32 = 3;

/// The most operations a page of the log may hold, as the server allows.
pub(crate) const PAGE_LIMIT: u32 = 200;
/// How often a pass reads again with a smaller page after a cut.
pub(crate) const CUT_RETRIES_PER_PASS: u32 = 3;

/// The rules of a read. Every length is counted in `second`, which tests shorten;
/// `jitter` gives a number from 0 to 1 for the random part of a pause; `max_body` is
/// the most bytes of a body that are held ([`crate::read_bounds::READ_BODY_MAX_BYTES`]).
#[derive(Clone, Copy, Debug)]
pub struct ReadTiming {
    pub(crate) second: Duration,
    pub(crate) jitter: fn() -> f64,
    pub(crate) max_body: u64,
}

impl ReadTiming {
    /// The rules as the server keeps them.
    pub const REAL: Self = Self {
        second: Duration::from_secs(1),
        jitter: random_fraction,
        max_body: crate::read_bounds::READ_BODY_MAX_BYTES,
    };

    /// The same rules with every length counted in `second`, and `jitter` for the random
    /// part of a pause: for tests that cannot wait real seconds.
    pub fn new(second: Duration, jitter: fn() -> f64) -> Self {
        Self {
            second,
            jitter,
            ..Self::REAL
        }
    }

    /// How long the headers of an answer may take.
    pub(crate) fn headers(&self) -> Duration {
        self.second * HEADERS_SECS
    }

    /// The longest pause in a body. The browser's `fetch` shows no pauses
    /// ([`read_body`]), so only native reads keep to it.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn idle(&self) -> Duration {
        self.second * IDLE_SECS
    }

    /// How long a body of `content_length` bytes may take after its headers: the
    /// server's own deadline. Without a length, the longest one.
    pub(crate) fn body_total(&self, content_length: Option<u64>) -> Duration {
        let Some(length) = content_length else {
            return self.second * BODY_MAX_SECS;
        };
        let seconds = f64::from(BODY_BASE_SECS) + length as f64 / BYTES_PER_SECOND as f64;
        self.second.mul_f64(seconds.min(f64::from(BODY_MAX_SECS)))
    }

    /// The pause before a read the server was too busy for is sent again.
    #[doc(hidden)] // for crypto-core-lib bindings
    pub fn busy_pause(&self, retry_after: Option<u32>) -> Duration {
        let asked = retry_after
            .unwrap_or(BUSY_MIN_PAUSE_SECS)
            .clamp(BUSY_MIN_PAUSE_SECS, BUSY_MAX_PAUSE_SECS);
        let jitter = (self.jitter)().clamp(0.0, 1.0) * f64::from(BUSY_MAX_JITTER_SECS);
        self.second * asked + self.second.mul_f64(jitter)
    }

    /// A last bound for the whole request, past every rule above, for the HTTP client.
    pub(crate) fn request_cap(&self) -> Duration {
        self.second * (HEADERS_SECS + BODY_MAX_SECS + IDLE_SECS)
    }
}

fn random_fraction() -> f64 {
    use rand_core::RngCore;
    f64::from(rand_core::OsRng.next_u32()) / f64::from(u32::MAX)
}

/// The server answered 503 with Kamori's `server_busy`: its response budget is full
/// for now. `retry_after` is the header's number of seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)] // for crypto-core-lib bindings
pub struct ServerBusy {
    pub retry_after: Option<u32>,
}

/// The body of an answer was cut: it ended short, stalled longer than the server
/// would, or took longer than the server's deadline. A smaller page may still come
/// through, which no answer at all does not say. It sits under
/// [`CloudError::Unavailable`] in the chain.
#[derive(Debug, thiserror::Error)]
#[error("the answer was cut: {0}")]
#[doc(hidden)] // for crypto-core-lib bindings
pub struct ReadCut(String);

/// The body of an answer is longer than any the server sends
/// ([`ReadTiming::max_body`]): it is not read on. Not a cut, since a smaller page does
/// not make a list smaller. It sits under [`CloudError::Unavailable`] in the chain.
#[derive(Debug, thiserror::Error)]
#[error("the answer is longer than the server sends ({0} bytes at most)")]
pub(crate) struct ReadTooLarge(u64);

fn too_large(cap: u64) -> anyhow::Error {
    let kind = CloudError::Unavailable;
    let text = format!("read response body: {kind}");
    anyhow::Error::new(ReadTooLarge(cap))
        .context(kind)
        .context(text)
}

fn cut(why: impl Into<String>) -> anyhow::Error {
    let kind = CloudError::Unavailable;
    let text = format!("read response body: {kind}");
    anyhow::Error::new(ReadCut(why.into()))
        .context(kind)
        .context(text)
}

/// Sends a read and waits for its headers at most [`ReadTiming::headers`]. The HTTP
/// client's own time of 20 s, which counts the body as well, gives way to a bound past
/// the server's longest deadline; [`read_body`] keeps to the real one.
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn send_read(
    request: reqwest::RequestBuilder,
    timing: &ReadTiming,
    operation: &str,
) -> Result<reqwest::Response> {
    let sent = request.timeout(timing.request_cap()).send();
    tokio::select! {
        biased;
        response = sent => response.map_err(|error| request_failure(error, operation)),
        () = super::rt::sleep(timing.headers()) => {
            let kind = CloudError::Unavailable;
            Err(anyhow::Error::from(kind.clone())
                .context(format!("{operation}: no answer in time: {kind}")))
        }
    }
}

/// Reads the body of a read's answer within the server's own deadline.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn read_body(mut response: reqwest::Response, timing: &ReadTiming) -> Result<Vec<u8>> {
    let expected = response.content_length();
    if expected.is_some_and(|expected| expected > timing.max_body) {
        return Err(too_large(timing.max_body));
    }
    let total = super::rt::sleep(timing.body_total(expected));
    tokio::pin!(total);
    let capacity = expected.unwrap_or(0).min(16 * 1024 * 1024) as usize;
    let mut body = Vec::with_capacity(capacity);
    loop {
        let chunk = tokio::select! {
            biased;
            () = &mut total => return Err(cut("past the server's deadline")),
            chunk = response.chunk() => chunk,
            () = super::rt::sleep(timing.idle()) => return Err(cut("no byte for too long")),
        };
        match chunk {
            Ok(Some(chunk)) if (body.len() + chunk.len()) as u64 > timing.max_body => {
                return Err(too_large(timing.max_body));
            }
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(error) => return Err(cut(error.without_url().to_string())),
        }
    }
    if expected.is_some_and(|expected| (body.len() as u64) < expected) {
        return Err(cut("the body ended early"));
    }
    Ok(body)
}

/// `fetch` in reqwest gives the body only as a whole, so no pause in it can be seen:
/// only the server's whole deadline applies. Giving up drops the answer, which aborts
/// the `fetch`. Only a length the head names can be checked against the cap before
/// the body is taken; the server always names it.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn read_body(response: reqwest::Response, timing: &ReadTiming) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|expected| expected > timing.max_body)
    {
        return Err(too_large(timing.max_body));
    }
    let total = timing.body_total(response.content_length());
    tokio::select! {
        biased;
        body = response.bytes() => match body {
            Ok(body) if body.len() as u64 > timing.max_body => Err(too_large(timing.max_body)),
            Ok(body) => Ok(body.to_vec()),
            Err(error) => Err(cut(error.without_url().to_string())),
        },
        () = super::rt::sleep(total) => Err(cut("past the server's deadline")),
    }
}
