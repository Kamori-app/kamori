//! MessagePack client for the signed security-space operation API.

use anyhow::{Context, Result};
use bytes::Bytes;
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{cell::Cell, future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::{Mutex, RwLock, watch};
use tracing::warn;
use uuid::Uuid;

use super::reads::{self, BUSY_ATTEMPTS, ReadTiming, ServerBusy};
use crate::operation_envelope::OperationEnvelopeV1;

const MSGPACK_CONTENT_TYPE: &str = "application/msgpack";
#[cfg(not(target_arch = "wasm32"))]
const HTTP_CONNECT_TIMEOUT_SECS: u64 = 5;
const HTTP_REQUEST_TIMEOUT_SECS: u64 = 20;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// How long a stopped client still waits for the answer to a token refresh. After that
/// the stored attempt is all that is left, and whoever comes next can repeat it.
const ROTATION_GRACE: Duration = Duration::from_secs(5);

tokio::task_local! {
    /// How many times the current pass has needed a new token.
    static ROTATIONS_NEEDED: Cell<u32>;
}

/// Allows `pass` one token refresh. The secure storage of a phone learns of a new token
/// only between two passes and must not fall behind by two.
pub(crate) async fn rotating_once<T>(pass: impl Future<Output = T>) -> T {
    ROTATIONS_NEEDED.scope(Cell::new(0), pass).await
}

/// Whether the surrounding [`rotating_once`] has refused a second refresh.
pub(crate) fn met_rotation_limit() -> bool {
    ROTATIONS_NEEDED
        .try_with(|needed| needed.get() > 1)
        .unwrap_or(false)
}

/// The queue stays as it is, as after any other temporary failure.
fn sending_stopped() -> anyhow::Error {
    anyhow::Error::from(CloudError::Unavailable).context("the session is being replaced")
}

/// A new access token, or why there is none: [`CloudError::SessionEnded`] when the
/// session is over, any other error when it cannot be had now.
#[cfg(not(target_arch = "wasm32"))]
pub type AccessTokenFuture = Pin<Box<dyn Future<Output = Result<String, CloudError>> + Send>>;
/// In the browser the answer waits on the page, through a `JsFuture`, which is not `Send`.
#[cfg(target_arch = "wasm32")]
pub type AccessTokenFuture = Pin<Box<dyn Future<Output = Result<String, CloudError>>>>;

/// Where a runner without a refresh token gets access tokens: the web page, which keeps
/// the session. It is called with the token the server has just refused, or with an
/// empty one for the first request.
///
/// The answer is `+ MaybeSend` spelled out per target, since a trait object takes only
/// auto traits beside its main one. The function itself is `Send` in the browser too:
/// the runner's state is shared through an `Arc`, and the page's function stays in
/// the worker, outside of it.
pub type AccessTokenSource = Arc<dyn Fn(String) -> AccessTokenFuture + Send + Sync>;

type CredentialRotationSink = dyn Fn(&str, &str, &str) -> Result<()> + Send + Sync;
type CredentialRotationAttemptSource = dyn Fn(&str) -> Result<Uuid> + Send + Sync;

/// Why a request to the server failed. It tells a temporary failure from a
/// refusal; reach it with `downcast_ref` through any `anyhow` context.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CloudError {
    #[error("the server cannot be reached")]
    Offline,
    #[error("the server limits requests")]
    RateLimited,
    #[error("the server is temporarily unavailable")]
    Unavailable,
    #[error("the session has ended")]
    SessionEnded,
    /// The server refused the access token the page has just given. Only the page can
    /// tell whether the session has ended, so this does not say it has.
    #[error("the server refused the new access token")]
    AccessRefused,
    #[error("the server refused the request: {code}")]
    Refused { status: u16, code: String },
}

impl CloudError {
    /// The server's code for a refusal, otherwise a stable word for the failure.
    pub fn code(&self) -> &str {
        match self {
            Self::Offline => "offline",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
            Self::SessionEnded => "session_ended",
            Self::AccessRefused => "access_refused",
            Self::Refused { code, .. } => code,
        }
    }
}

/// Whether `code` can be one of Kamori's error codes: `^[a-z0-9_]{1,64}$`. A body
/// whose code is anything else (free text, say) is not Kamori's, so no text of a
/// server ever reaches a screen as a code.
#[doc(hidden)] // for crypto-core-lib bindings
pub fn is_kamori_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The body every Kamori error carries. All three fields are required, so a
/// proxy's body that merely resembles it is not taken for one.
#[derive(Deserialize)]
struct ServerErrorBody {
    code: String,
    #[allow(dead_code)]
    message: String,
    #[allow(dead_code)]
    request_id: String,
}

/// Classifies a failure to get any response. Anything but a refused connection
/// (timeouts included) may still be a slow server, so it is not "offline".
pub(crate) fn classify_transport_error(error: &reqwest::Error) -> CloudError {
    if !error.is_timeout() && refused_connection(error) {
        CloudError::Offline
    } else {
        CloudError::Unavailable
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn refused_connection(error: &reqwest::Error) -> bool {
    error.is_connect()
}

/// A failed `fetch` tells nothing about the cause, so only a browser that says it
/// has no network counts as refused. Any other failure is a temporary one.
///
/// That includes a 429 of the rate limiter: until stage 3 it comes without CORS
/// headers, so the browser hides it as a failed `fetch`, and the engine reports it as
/// `Unavailable` rather than `RateLimited`.
#[cfg(target_arch = "wasm32")]
fn refused_connection(_error: &reqwest::Error) -> bool {
    super::rt::browser_offline()
}

/// Passes a successful response through and turns any other into a typed error.
/// A refusal code, or a 401, counts only if the body decodes as a Kamori error;
/// a status alone never makes one, so a proxy's 401 is a temporary failure.
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn check_response(response: reqwest::Response) -> Result<reqwest::Response, CloudError> {
    check_answer(response).await.map_err(|(error, _)| error)
}

/// The same, and whether the failure is Kamori's `server_busy`, which a read may wait
/// out. For every other caller it stays [`CloudError::Unavailable`]: a 503 is the
/// server's own failure, whatever its body says.
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn check_answer(
    response: reqwest::Response,
) -> Result<reqwest::Response, (CloudError, Option<ServerBusy>)> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        let retry_after = retry_after_of(&response);
        let body = read_error_body(response).await;
        let error = body.and_then(|body| rmp_serde::from_slice::<ServerErrorBody>(&body).ok());
        let busy = error
            .filter(|error| error.code == "server_busy")
            .map(|_| ServerBusy { retry_after });
        return Err((CloudError::Unavailable, busy));
    }
    if !status.is_client_error() {
        return Err((CloudError::Unavailable, None));
    }
    let Some(body) = read_error_body(response).await else {
        return Err((CloudError::Unavailable, None));
    };
    let Ok(error) = rmp_serde::from_slice::<ServerErrorBody>(&body) else {
        return Err((CloudError::Unavailable, None));
    };
    if !is_kamori_code(&error.code) {
        return Err((CloudError::Unavailable, None));
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err((CloudError::SessionEnded, None));
    }
    if status == StatusCode::TOO_MANY_REQUESTS && error.code == "rate_limited" {
        return Err((CloudError::RateLimited, None));
    }
    let refused = CloudError::Refused {
        status: status.as_u16(),
        code: error.code,
    };
    Err((refused, None))
}

/// The `Retry-After` of an answer in seconds, if it has one in that form.
fn retry_after_of(response: &reqwest::Response) -> Option<u32> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u32>().ok())
}

/// How long the server asked to wait before the request is sent again: the
/// `Retry-After` of a refused answer, in seconds. It is in the chain of a failure of
/// [`send_checked`] whose answer had one; reach it with `downcast_ref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the server asks to wait {0} s")]
pub struct RetryAfter(pub u32);

/// The body of an error answer, unless it could not be read or is over
/// [`MAX_ERROR_BODY_BYTES`]: then it is no Kamori error.
#[cfg(not(target_arch = "wasm32"))]
async fn read_error_body(mut response: reqwest::Response) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= MAX_ERROR_BODY_BYTES => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Some(body),
            _ => return None,
        }
    }
}

/// `fetch` in reqwest reads no chunks, so the whole body is read before the limit
/// applies. The request timeout still bounds how long that takes.
#[cfg(target_arch = "wasm32")]
async fn read_error_body(response: reqwest::Response) -> Option<Vec<u8>> {
    let body = response.bytes().await.ok()?;
    (body.len() <= MAX_ERROR_BODY_BYTES).then(|| body.to_vec())
}

/// A refused token refresh is no answer to the request that needed the new token, so
/// it must not be taken for a refusal of that. The refresh can be repeated as it is.
#[doc(hidden)] // for crypto-core-lib bindings
pub fn refresh_failure(error: CloudError) -> CloudError {
    match error {
        CloudError::Refused { status, code } => {
            warn!(status, %code, "the server refused the token refresh");
            CloudError::Unavailable
        }
        other => other,
    }
}

#[doc(hidden)] // for crypto-core-lib bindings
pub fn with_operation(error: CloudError, operation: &str) -> anyhow::Error {
    let text = format!("{operation}: {error}");
    anyhow::Error::from(error).context(text)
}

/// The text of [`with_operation`] over the [`CloudError`] of an answer, and whether
/// the answer was Kamori's `server_busy`. The mark adds nothing to the text, so a
/// busy server reads like any other failure of the server.
#[derive(Debug)]
struct FailedAnswer {
    text: String,
    busy: Option<ServerBusy>,
}

impl std::fmt::Display for FailedAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// The same as [`with_operation`] for an answer of [`check_answer`], which keeps a
/// `server_busy` in the chain for [`server_busy`].
fn failed_answer(
    (error, busy): (CloudError, Option<ServerBusy>),
    operation: &str,
) -> anyhow::Error {
    let text = format!("{operation}: {error}");
    anyhow::Error::from(error).context(FailedAnswer { text, busy })
}

/// Whether a failure of the runner's request was Kamori's `server_busy`.
pub(crate) fn server_busy(error: &anyhow::Error) -> bool {
    let failed = error.downcast_ref::<FailedAnswer>();
    failed.is_some_and(|failed| failed.busy.is_some())
}

/// The text shown to people names no URL; the cause stays in the chain, without
/// its URL, for diagnostics. `downcast_ref::<CloudError>()` finds the context.
#[doc(hidden)] // for crypto-core-lib bindings
pub fn request_failure(error: reqwest::Error, what: &str) -> anyhow::Error {
    let kind = classify_transport_error(&error);
    let text = format!("{what}: {kind}");
    anyhow::Error::new(error.without_url())
        .context(kind)
        .context(text)
}

/// Sends one request and types its failure like the runner does, for callers that
/// have no runner yet. Only the status and the cause stay in the text, not the URL.
pub async fn send_checked(request: reqwest::RequestBuilder) -> anyhow::Result<reqwest::Response> {
    let response = with_request_policy(request)
        .send()
        .await
        .map_err(|error| request_failure(error, "request"))?;
    let status = response.status();
    let retry_after = retry_after_of(&response);
    check_response(response).await.map_err(|error| {
        let text = format!("{status}: {error}");
        let failure = anyhow::Error::from(error);
        match retry_after {
            Some(seconds) => failure.context(RetryAfter(seconds)).context(text),
            None => failure.context(text),
        }
    })
}

/// A `GET` for a caller that has no runner, under the rules of a read ([`reads`]):
/// Kamori's `server_busy` is waited out, at most [`BUSY_ATTEMPTS`] sends, and the body
/// is given the server's own deadline. Failures are typed as those of [`send_checked`].
pub async fn read_checked(
    build_request: impl Fn() -> reqwest::RequestBuilder,
    timing: &ReadTiming,
) -> Result<Vec<u8>> {
    let mut attempt = 1;
    loop {
        let request = with_request_policy(build_request());
        let response = reads::send_read(request, timing, "request").await?;
        let status = response.status();
        match check_answer(response).await {
            Ok(response) => return reads::read_body(response, timing).await,
            Err((_, Some(busy))) if attempt < BUSY_ATTEMPTS => {
                super::rt::sleep(timing.busy_pause(busy.retry_after)).await;
                attempt += 1;
            }
            Err((error, _)) => return Err(with_operation(error, &status.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[doc(hidden)] // for crypto-core-lib bindings
pub struct CloudStoredOperation {
    pub space_seq: u64,
    pub received_at_unix_ms: i64,
    pub envelope: OperationEnvelopeV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CloudSpaceDevice {
    pub(crate) device_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub(crate) signing_public_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct CloudOperationsPage {
    pub(crate) operations: Vec<CloudStoredOperation>,
    pub(crate) next_cursor: u64,
    pub(crate) storage: Option<CloudStorageUsage>,
}

/// What an answer of `/operations` says about the space's log: its usage, its soft
/// limit and the state of its owner's account. Only the owner is told the account's
/// numbers; the client reads none of them, so their absence and nil read alike. An
/// answer without any usage (an older server) says nothing about it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct CloudStorageUsage {
    pub(crate) space_used_bytes: u64,
    pub(crate) space_soft_limit_bytes: u64,
    /// `ok`, `soft` or `hard`. Text, so that a state a newer server adds is no reason
    /// to refuse the whole answer: anything but `ok` stops new edits.
    pub(crate) account_state: String,
}

/// The server has an edit at `space_seq`, and says this about the log now.
#[derive(Debug, Clone)]
pub(crate) struct CloudAppended {
    pub(crate) space_seq: u64,
    pub(crate) storage: Option<CloudStorageUsage>,
}

#[derive(Clone)]
#[doc(hidden)] // for crypto-core-lib bindings
pub struct CloudSyncClient {
    base_url: String,
    tokens: Arc<RwLock<CloudAuthTokens>>,
    refresh_lock: Arc<Mutex<()>>,
    pub(crate) stopped: Arc<watch::Sender<bool>>,
    /// Where the server has gone, for tests in which it disappears.
    #[cfg(test)]
    pub(crate) moved_to: Arc<std::sync::Mutex<Option<String>>>,
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)] // for crypto-core-lib bindings
    pub rotation_grace: Arc<std::sync::Mutex<Duration>>,
    /// Stops the client between the answer 401 and the rotation.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)] // for crypto-core-lib bindings
    pub stop_before_rotation: Arc<std::sync::atomic::AtomicBool>,
    http: Client,
    /// The rules of every `GET`.
    read_timing: ReadTiming,
    rotation_attempt_source: Arc<CredentialRotationAttemptSource>,
    rotation_sink: Arc<CredentialRotationSink>,
    /// Replaces the token refresh when set.
    access_token_source: Option<AccessTokenSource>,
}

impl CloudSyncClient {
    pub(crate) fn new(
        base_url: String,
        access_token: String,
        refresh_token: Option<String>,
        rotation_attempt_source: Arc<CredentialRotationAttemptSource>,
        rotation_sink: Arc<CredentialRotationSink>,
    ) -> Result<Self> {
        Self::with_builder(
            cloud_http_client_builder(),
            base_url,
            access_token,
            refresh_token,
            rotation_attempt_source,
            rotation_sink,
        )
    }

    fn with_builder(
        builder: reqwest::ClientBuilder,
        base_url: String,
        access_token: String,
        refresh_token: Option<String>,
        rotation_attempt_source: Arc<CredentialRotationAttemptSource>,
        rotation_sink: Arc<CredentialRotationSink>,
    ) -> Result<Self> {
        let http = builder.build().context("build cloud sync HTTP client")?;
        Ok(Self {
            base_url,
            tokens: Arc::new(RwLock::new(CloudAuthTokens {
                access_token,
                refresh_token,
            })),
            refresh_lock: Arc::new(Mutex::new(())),
            stopped: Arc::new(watch::Sender::new(false)),
            #[cfg(test)]
            moved_to: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            rotation_grace: Arc::new(std::sync::Mutex::new(ROTATION_GRACE)),
            #[cfg(any(test, feature = "test-support"))]
            stop_before_rotation: Arc::default(),
            http,
            read_timing: ReadTiming::REAL,
            rotation_attempt_source,
            rotation_sink,
            access_token_source: None,
        })
    }

    /// From now on new access tokens come from `source`, and no refresh token is used.
    pub(crate) fn with_access_token_source(mut self, source: Option<AccessTokenSource>) -> Self {
        self.access_token_source = source;
        self
    }

    #[cfg(test)]
    pub(crate) fn set_timeout(&mut self, timeout: Duration) {
        self.http = cloud_http_client_builder()
            .timeout(timeout)
            .build()
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn set_read_timing(&mut self, timing: ReadTiming) {
        self.read_timing = timing;
    }

    #[cfg(test)]
    pub(crate) fn tokens_are_free(&self) -> bool {
        self.tokens.try_read().is_ok()
    }

    /// Gives up every request and refuses new ones. After that this client changes no
    /// stored credentials any more.
    pub(crate) async fn stop(&self) {
        self.stopped.send_replace(true);
        // A refresh that was already sent is complete or given up once this is free.
        let _rotation = self.refresh_lock.lock().await;
        // Its caller may be gone, while the blocking task goes on with the tokens.
        let _tokens = self.tokens.write().await;
    }

    fn rotation_grace(&self) -> Duration {
        #[cfg(any(test, feature = "test-support"))]
        return *self.rotation_grace.lock().unwrap();
        #[cfg(not(any(test, feature = "test-support")))]
        ROTATION_GRACE
    }

    pub(crate) fn is_stopped(&self) -> bool {
        *self.stopped.borrow()
    }

    /// Completes when the client is stopped.
    async fn stopping(&self) {
        // The sender lives as long as `self`.
        let _ = self.stopped.subscribe().wait_for(|stopped| *stopped).await;
    }

    /// Waits for the network. Giving up is safe: the server takes every request of this
    /// client a second time.
    async fn unless_stopped<T>(&self, request: impl Future<Output = T>) -> Result<T> {
        tokio::select! {
            biased;
            () = self.stopping() => Err(sending_stopped()),
            answer = request => Ok(answer),
        }
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    fn endpoint(&self, path: &str) -> String {
        #[cfg(test)]
        if let Some(base_url) = &*self.moved_to.lock().unwrap() {
            return format!("{base_url}{path}");
        }
        format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    /// One page of the log of a space after `since`, of at most `limit` operations.
    /// A body that is cut carries [`reads::ReadCut`].
    pub(crate) async fn fetch_operations(
        &self,
        space_id: Uuid,
        since: u64,
        limit: u32,
    ) -> Result<CloudOperationsPage> {
        let mut url = Url::parse(&self.endpoint("/operations")).context("build operations URL")?;
        url.query_pairs_mut()
            .append_pair("space_id", &space_id.to_string())
            .append_pair("since", &since.to_string())
            .append_pair("limit", &limit.to_string());
        let body = self
            .read(
                move |access_token| {
                    self.http
                        .get(url.clone())
                        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                        .bearer_auth(access_token)
                },
                "cloud operations fetch",
            )
            .await?;
        let response: CloudListOperationsResponse = decode_msgpack_bytes(&body)?;
        Ok(CloudOperationsPage {
            operations: response.operations,
            next_cursor: response.next_cursor,
            storage: response.storage,
        })
    }

    pub(crate) async fn fetch_space_devices(
        &self,
        space_id: Uuid,
    ) -> Result<Vec<CloudSpaceDevice>> {
        let url = self.endpoint(&format!("/spaces/{space_id}/devices"));
        let body = self
            .read(
                move |access_token| {
                    self.http
                        .get(&url)
                        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                        .bearer_auth(access_token)
                },
                "cloud space device directory fetch",
            )
            .await?;
        let response: CloudListSpaceDevicesResponse = decode_msgpack_bytes(&body)?;
        Ok(response.devices)
    }

    pub(crate) async fn append_operation(
        &self,
        envelope: &OperationEnvelopeV1,
    ) -> Result<CloudAppended> {
        let url = self.endpoint("/operations");
        let body = Bytes::from(encode_msgpack(&CloudAppendOperationRequest { envelope })?);
        let response = self
            .send_with_access_retry(
                move |access_token| {
                    self.http
                        .post(&url)
                        .bearer_auth(access_token)
                        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
                        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                        .body(body.clone())
                },
                "cloud operation append",
                None,
            )
            .await?;
        let payload: CloudAppendOperationResponse =
            self.unless_stopped(decode_msgpack(response)).await??;
        // Kamori refuses with an error status, and its positions start at one.
        if !payload.accepted || payload.space_seq == 0 {
            return Err(anyhow::Error::from(CloudError::Unavailable)
                .context("cloud operation append: the answer confirms nothing"));
        }
        Ok(CloudAppended {
            space_seq: payload.space_seq,
            storage: payload.storage,
        })
    }

    pub(crate) async fn current_refresh_token(&self) -> Option<String> {
        self.tokens.read().await.refresh_token.clone()
    }

    /// Runs `check` away from the async threads with the current refresh token, which
    /// cannot be replaced meanwhile, neither here nor in the cache.
    pub(crate) async fn with_refresh_token<T: Send + 'static>(
        &self,
        check: impl FnOnce(Option<&str>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let tokens = self.tokens.clone().read_owned().await;
        super::rt::spawn_blocking(move || check(tokens.refresh_token.as_deref())).await?
    }

    pub(crate) async fn current_access_token(&self) -> String {
        self.tokens.read().await.access_token.clone()
    }

    pub(crate) async fn get_msgpack(&self, path: &str) -> Result<Vec<u8>> {
        let url = self.endpoint(path);
        let body = self
            .read(
                move |access_token| {
                    self.http
                        .get(&url)
                        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                        .bearer_auth(access_token)
                },
                "authenticated MessagePack GET",
            )
            .await?;
        check_map(&body)?;
        Ok(body)
    }

    /// A `GET` under the rules of [`reads`]: `server_busy` waited out, and the body
    /// given the server's deadline.
    async fn read<F>(&self, build_request: F, operation: &str) -> Result<Vec<u8>>
    where
        F: Fn(&str) -> reqwest::RequestBuilder,
    {
        let timing = self.read_timing;
        let response = self
            .send_with_access_retry(build_request, operation, Some(&timing))
            .await?;
        self.unless_stopped(reads::read_body(response, &timing))
            .await?
    }

    pub(crate) async fn post_msgpack(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let url = self.endpoint(path);
        let body = Bytes::from(body);
        let response = self
            .send_with_access_retry(
                move |access_token| {
                    self.http
                        .post(&url)
                        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
                        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                        .bearer_auth(access_token)
                        .body(body.clone())
                },
                "authenticated MessagePack POST",
                None,
            )
            .await?;
        self.unless_stopped(read_answer(response)).await?
    }

    /// Sends a request with the current access token, and once more with a new one if
    /// the server ended the session. A read (`read` given) has its own deadlines and
    /// waits out `server_busy`, at most [`BUSY_ATTEMPTS`] sends per token.
    async fn send_with_access_retry<F>(
        &self,
        build_request: F,
        operation: &str,
        read: Option<&ReadTiming>,
    ) -> Result<reqwest::Response>
    where
        F: Fn(&str) -> reqwest::RequestBuilder,
    {
        let send = async |access_token: &str| -> Result<_> {
            let mut attempt = 1;
            loop {
                let request = with_request_policy(build_request(access_token));
                let answer = async {
                    let response = match read {
                        Some(timing) => reads::send_read(request, timing, operation).await?,
                        None => request
                            .send()
                            .await
                            .map_err(|error| request_failure(error, operation))?,
                    };
                    anyhow::Ok(check_answer(response).await)
                };
                match (self.unless_stopped(answer).await??, read) {
                    (Err((_, Some(busy))), Some(timing)) if attempt < BUSY_ATTEMPTS => {
                        let pause = timing.busy_pause(busy.retry_after);
                        self.unless_stopped(super::rt::sleep(pause)).await?;
                        attempt += 1;
                    }
                    (answer, _) => return Ok(answer),
                }
            }
        };
        let mut access_token = self.tokens.read().await.access_token.clone();
        // The page's first token may have expired already, so a 401 to it asks again.
        if access_token.is_empty() && self.access_token_source.is_some() {
            self.try_refresh_tokens(&access_token)
                .await
                .map_err(|error| ended_or(error, operation))?;
            access_token = self.tokens.read().await.access_token.clone();
        }
        // Without an access token the refresh comes first: an empty one is never sent.
        if !access_token.is_empty() {
            match send(&access_token).await? {
                Ok(response) => return Ok(response),
                Err((CloudError::SessionEnded, _)) => {}
                Err(failure) => return Err(failed_answer(failure, operation)),
            }
        }
        self.try_refresh_tokens(&access_token)
            .await
            .map_err(|error| ended_or(error, operation))?;
        let access_token = self.tokens.read().await.access_token.clone();
        send(&access_token).await?.map_err(|failure| match failure {
            // The page's refresh worked, so the page, not this 401, says whether the
            // session is over.
            (CloudError::SessionEnded, _) if self.access_token_source.is_some() => {
                with_operation(CloudError::AccessRefused, operation)
            }
            (CloudError::SessionEnded, _) => session_ended(operation),
            other => failed_answer(other, operation),
        })
    }

    /// Rotates the refresh token unless another caller already replaced the access
    /// token that failed. Any failure leaves the prepared rotation in place, so
    /// the next attempt replays it with the same request id.
    async fn try_refresh_tokens(&self, failed_access_token: &str) -> Result<()> {
        let _guard = self.refresh_lock.lock().await;
        if self.tokens.read().await.access_token != failed_access_token {
            return Ok(());
        }
        if let Some(source) = &self.access_token_source {
            return self.ask_for_access_token(source, failed_access_token).await;
        }
        let _ = ROTATIONS_NEEDED.try_with(|needed| needed.set(needed.get() + 1));
        if met_rotation_limit() {
            return Err(anyhow::Error::from(CloudError::Unavailable)
                .context("the new access token has expired as well"));
        }
        #[cfg(any(test, feature = "test-support"))]
        if self
            .stop_before_rotation
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.stopped.send_replace(true);
        }
        let Some((_, refresh_token, rotation_request_id)) = self
            .begin_rotation()
            .await
            .context("persist refresh rotation attempt before request")?
        else {
            return Err(CloudError::SessionEnded.into());
        };
        let body = encode_msgpack(&CloudRefreshRequest {
            refresh_token: Some(refresh_token.clone()),
            rotation_request_id,
        })?;
        let answer = async {
            let request = self
                .http
                .post(self.endpoint("/auth/refresh"))
                .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
                .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
                .body(body);
            let response = with_request_policy(request)
                .send()
                .await
                .map_err(|error| request_failure(error, "auth refresh"))?;
            let response = check_response(response)
                .await
                .map_err(|error| with_operation(refresh_failure(error), "auth refresh"))?;
            decode_msgpack::<CloudRefreshResponse>(response).await
        };
        let too_late = async {
            self.stopping().await;
            super::rt::sleep(self.rotation_grace()).await;
        };
        let payload = tokio::select! {
            answer = answer => answer?,
            () = too_late => return Err(sending_stopped()),
        };
        let Some(new_refresh_token) = payload.refresh_token else {
            return Err(anyhow::Error::from(CloudError::Unavailable)
                .context("body refresh transport returned no refresh token"));
        };
        self.replace_tokens(refresh_token, payload.access_token, new_refresh_token)
            .await
            .context("persist rotated credentials before request retry")?;
        Ok(())
    }

    /// Gets a new access token from the source; the caller holds `refresh_lock`. Nothing
    /// is stored, so a stop gives up at once: `stop` waits for that lock, and the page
    /// may take its time. The rotation limit of a pass is for the secure storage of a
    /// phone, which this token never reaches, so it does not count here.
    async fn ask_for_access_token(&self, source: &AccessTokenSource, rejected: &str) -> Result<()> {
        let answer = self.unless_stopped(source(rejected.to_owned())).await?;
        let token = answer.map_err(|error| with_operation(error, "access token"))?;
        if token.trim().is_empty() {
            return Err(anyhow::Error::from(CloudError::Unavailable)
                .context("access token: the page gave an empty token"));
        }
        self.tokens.write().await.access_token = token;
        Ok(())
    }

    /// Takes the access token the page got by refreshing the session, which ended the
    /// token held here: the next request carries it, with no 401 to learn of it. It
    /// waits for a request to the source under way. That request's answer is not
    /// always older: a rotated token adopted behind a page ask answered with a newer
    /// one writes the older one afterwards, which heals with one 401 and one refresh.
    /// An empty token, or a stopped client, changes nothing.
    pub(crate) async fn adopt_access_token(&self, token: String) {
        let _guard = self.refresh_lock.lock().await;
        if self.is_stopped() || token.trim().is_empty() {
            return;
        }
        self.tokens.write().await.access_token = token;
    }

    /// Takes over a rotation another transport made with the same attempt id. A
    /// pair this client already has, or has moved past, changes nothing.
    pub(crate) async fn adopt_rotated_tokens(
        &self,
        previous: String,
        access: String,
        refresh: String,
    ) -> Result<()> {
        let _guard = self.refresh_lock.lock().await;
        if self.is_stopped() {
            return Err(sending_stopped());
        }
        self.replace_tokens(previous, access, refresh).await
    }

    /// Stores the pair that replaced `previous` and switches to it, if `previous`
    /// is still the current token. The caller holds `refresh_lock`.
    async fn replace_tokens(
        &self,
        previous: String,
        access: String,
        refresh: String,
    ) -> Result<()> {
        // The caller may be cancelled here. Once the blocking task has started it
        // finishes, so memory never keeps a token the cache has already replaced:
        // sending the old one again would look like token theft to the server.
        let mut tokens = self.tokens.clone().write_owned().await;
        if tokens.refresh_token.as_ref() != Some(&previous) {
            return Ok(());
        }
        let sink = self.rotation_sink.clone();
        super::rt::spawn_blocking(move || {
            sink(&previous, &access, &refresh)?;
            tokens.access_token = access;
            tokens.refresh_token = Some(refresh);
            Ok(())
        })
        .await?
    }

    /// Returns the current access and refresh token and the stored attempt id of the
    /// latter, which is created if needed. Without a refresh token there is nothing.
    ///
    /// The blocking task keeps the read guard, so the token cannot be replaced
    /// before its attempt is stored, even if the caller is cancelled. An id for a token
    /// that was already replaced would overwrite the attempt of its successor.
    pub(crate) async fn begin_rotation(&self) -> Result<Option<(String, String, Uuid)>> {
        let tokens = self.tokens.clone().read_owned().await;
        // With the guard: `stop` waits for it after it has set the flag.
        if self.is_stopped() {
            return Err(sending_stopped());
        }
        let attempt_source = self.rotation_attempt_source.clone();
        super::rt::spawn_blocking(move || {
            let Some(refresh) = tokens.refresh_token.clone() else {
                return Ok(None);
            };
            let request_id = attempt_source(&refresh)?;
            Ok(Some((tokens.access_token.clone(), refresh, request_id)))
        })
        .await?
    }
}

#[derive(Debug, Clone)]
struct CloudAuthTokens {
    access_token: String,
    refresh_token: Option<String>,
}

#[derive(Serialize)]
struct CloudAppendOperationRequest<'a> {
    envelope: &'a OperationEnvelopeV1,
}

#[derive(Deserialize)]
struct CloudAppendOperationResponse {
    accepted: bool,
    #[allow(dead_code)]
    duplicate: bool,
    space_seq: u64,
    #[serde(default)]
    storage: Option<CloudStorageUsage>,
}

#[derive(Deserialize)]
struct CloudListOperationsResponse {
    operations: Vec<CloudStoredOperation>,
    next_cursor: u64,
    #[serde(default)]
    storage: Option<CloudStorageUsage>,
}

#[derive(Deserialize)]
struct CloudListSpaceDevicesResponse {
    devices: Vec<CloudSpaceDevice>,
}

#[derive(Serialize)]
struct CloudRefreshRequest {
    refresh_token: Option<String>,
    rotation_request_id: Uuid,
}

#[derive(Deserialize)]
struct CloudRefreshResponse {
    access_token: String,
    refresh_token: Option<String>,
}

fn encode_msgpack<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut bytes)
                .with_struct_map()
                .with_human_readable(),
        )
        .context("serialize msgpack payload")?;
    Ok(bytes)
}

fn session_ended(operation: &str) -> anyhow::Error {
    anyhow::Error::from(CloudError::SessionEnded)
        .context(format!("{operation}: unauthorized and refresh failed"))
}

/// A refresh that ended the session is reported as the request's own failure.
fn ended_or(error: anyhow::Error, operation: &str) -> anyhow::Error {
    match error.downcast_ref::<CloudError>() {
        Some(CloudError::SessionEnded) => session_ended(operation),
        _ => error,
    }
}

async fn read_body(response: reqwest::Response) -> Result<Vec<u8>> {
    let bytes = response
        .bytes()
        .await
        .map_err(|error| request_failure(error, "read response body"))?;
    Ok(bytes.to_vec())
}

/// Every answer of the server is a MessagePack map. Callers of the raw methods
/// decode it later or ignore it, so a portal's page must be refused here.
async fn read_answer(response: reqwest::Response) -> Result<Vec<u8>> {
    let bytes = read_body(response).await?;
    check_map(&bytes)?;
    Ok(bytes)
}

fn check_map(bytes: &[u8]) -> Result<()> {
    type Answer = std::collections::BTreeMap<String, serde::de::IgnoredAny>;
    rmp_serde::from_slice::<Answer>(bytes).map_err(|error| {
        anyhow::Error::from(CloudError::Unavailable)
            .context(format!("the answer is not a MessagePack map: {error}"))
    })?;
    Ok(())
}

/// A success status whose body is not what Kamori sends (a captive portal's page,
/// for one) is not an answer from the server, so it is a temporary failure.
/// The decoder's own text can quote the body, so it stays in the chain.
#[doc(hidden)] // for crypto-core-lib bindings
pub async fn decode_msgpack<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let bytes = read_body(response).await?;
    decode_msgpack_bytes(&bytes)
}

/// [`decode_msgpack`] for a body that was read already.
#[doc(hidden)] // for crypto-core-lib bindings
pub fn decode_msgpack_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let mut deserializer = rmp_serde::Deserializer::new(bytes).with_human_readable();
    T::deserialize(&mut deserializer).map_err(|error| {
        let kind = CloudError::Unavailable;
        let text = format!("decode msgpack payload: {kind}");
        anyhow::Error::new(error).context(kind).context(text)
    })
}

/// The client every request to the server goes through: request timeout 20 s, and
/// natively a connection timeout of 5 s.
pub fn cloud_http_client() -> Result<reqwest::Client> {
    cloud_http_client_builder()
        .build()
        .context("build cloud HTTP client")
}

#[cfg(not(target_arch = "wasm32"))]
fn cloud_http_client_builder() -> reqwest::ClientBuilder {
    crate::native_http::client_builder()
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(HTTP_REQUEST_TIMEOUT_SECS))
}

/// `fetch` has no client-wide or connection timeout: [`with_request_policy`] gives
/// each request its own.
#[cfg(target_arch = "wasm32")]
fn cloud_http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
}

/// Every request to the server passes here. Natively the client's own timeouts apply.
#[cfg(not(target_arch = "wasm32"))]
fn with_request_policy(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    request
}

/// In the browser reqwest aborts the `fetch` through an `AbortController` when the
/// request timeout ends, connecting included. The engine sends its token in a header
/// and never a cookie: the page's cookies hold the refresh session.
#[cfg(target_arch = "wasm32")]
fn with_request_policy(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    request
        .timeout(Duration::from_secs(HTTP_REQUEST_TIMEOUT_SECS))
        .fetch_credentials_omit()
}

#[cfg(test)]
mod tls_tests {
    #[tokio::test]
    async fn cloud_factory_verifies_synthetic_ca_and_hostname() {
        crate::native_http::tests::assert_https_policy(super::cloud_http_client_builder).await;
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod rotation_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        sync::mpsc,
    };

    #[tokio::test]
    async fn cancelled_caller_still_gets_the_rotated_token_into_memory() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            while !request.windows(2).any(|bytes| bytes == b"T0") {
                let count = socket.read(&mut buffer).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&buffer[..count]);
            }
            let body = encode_msgpack(&serde_json::json!({
                "access_token": "A1",
                "refresh_token": "T1",
            }))
            .unwrap();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(&body).unwrap();
        });

        let (started, mut sink_started) = tokio::sync::mpsc::unbounded_channel();
        let (release, released) = mpsc::channel();
        let released = std::sync::Mutex::new(released);
        let client = CloudSyncClient::new(
            endpoint,
            "A0".into(),
            Some("T0".into()),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(move |_: &str, _: &str, _: &str| {
                started.send(())?;
                released.lock().unwrap().recv()?;
                Ok(())
            }),
        )
        .unwrap();
        let caller = tokio::spawn({
            let client = client.clone();
            async move { client.try_refresh_tokens("A0").await }
        });
        sink_started.recv().await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();

        assert_eq!(client.current_refresh_token().await.as_deref(), Some("T1"));
        assert_eq!(client.current_access_token().await, "A1");
        server.join().unwrap();
    }

    type Commits = Arc<std::sync::Mutex<Vec<(String, String, String)>>>;

    fn recording_client() -> (CloudSyncClient, Commits) {
        let commits = Commits::default();
        let recorded = commits.clone();
        let client = CloudSyncClient::new(
            "http://127.0.0.1:9".into(),
            "A0".into(),
            Some("T0".into()),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(move |previous: &str, access: &str, refresh: &str| {
                recorded
                    .lock()
                    .unwrap()
                    .push((previous.into(), access.into(), refresh.into()));
                Ok(())
            }),
        )
        .unwrap();
        (client, commits)
    }

    #[tokio::test]
    async fn adopting_a_known_or_older_pair_changes_nothing() {
        let (client, commits) = recording_client();
        let adopt = |previous: &str, access: &str, refresh: &str| {
            client.adopt_rotated_tokens(previous.into(), access.into(), refresh.into())
        };
        adopt("T0", "A1", "T1").await.unwrap();
        adopt("T0", "A1-repeated", "T1").await.unwrap();
        assert_eq!(client.current_access_token().await, "A1");
        adopt("T1", "A2", "T2").await.unwrap();
        adopt("T0", "A1", "T1").await.unwrap();
        assert_eq!(client.current_refresh_token().await.as_deref(), Some("T2"));
        assert_eq!(client.current_access_token().await, "A2");
        assert_eq!(
            *commits.lock().unwrap(),
            [
                ("T0".into(), "A1".into(), "T1".into()),
                ("T1".into(), "A2".into(), "T2".into())
            ]
        );
    }

    #[tokio::test]
    async fn cancelled_adoption_still_reaches_memory() {
        let (started, mut sink_started) = tokio::sync::mpsc::unbounded_channel();
        let (release, released) = mpsc::channel();
        let released = std::sync::Mutex::new(released);
        let client = CloudSyncClient::new(
            "http://127.0.0.1:9".into(),
            "A0".into(),
            Some("T0".into()),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(move |_: &str, _: &str, _: &str| {
                started.send(())?;
                released.lock().unwrap().recv()?;
                Ok(())
            }),
        )
        .unwrap();
        let caller = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .adopt_rotated_tokens("T0".into(), "A1".into(), "T1".into())
                    .await
            }
        });
        sink_started.recv().await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();

        assert_eq!(client.current_refresh_token().await.as_deref(), Some("T1"));
        assert_eq!(client.current_access_token().await, "A1");
    }

    #[tokio::test]
    async fn a_replaced_token_gets_no_new_attempt() {
        let (client, _) = recording_client();
        let id = Uuid::from_u128(1);
        let credentials = |access: &str, refresh: &str| Some((access.into(), refresh.into(), id));
        assert_eq!(
            client.begin_rotation().await.unwrap(),
            credentials("A0", "T0")
        );
        client
            .adopt_rotated_tokens("T0".into(), "A1".into(), "T1".into())
            .await
            .unwrap();
        assert_eq!(
            client.begin_rotation().await.unwrap(),
            credentials("A1", "T1")
        );
    }

    /// A pair that arrives too late belongs to a session that may have ended.
    #[tokio::test]
    async fn stopped_client_changes_no_stored_credentials() {
        let (client, commits) = recording_client();
        client.stop().await;
        assert!(client.begin_rotation().await.is_err());
        let adopted = client.adopt_rotated_tokens("T0".into(), "A1".into(), "T1".into());
        assert!(adopted.await.is_err());
        assert!(client.try_refresh_tokens("A0").await.is_err());
        assert!(commits.lock().unwrap().is_empty());
        assert_eq!(client.current_refresh_token().await.as_deref(), Some("T0"));
    }
}

/// A scripted HTTP/1.1 keep-alive server for tests, so responses are exact.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)] // for crypto-core-lib bindings
#[allow(clippy::disallowed_methods)]
pub mod test_server {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    pub struct Request {
        // Read by the rotation tests of the FRB surface.
        #[cfg_attr(not(feature = "test-support"), allow(dead_code))]
        pub method: String,
        pub path: String,
        pub bearer: Option<String>,
        pub body: Vec<u8>,
    }

    #[derive(Clone)]
    pub struct Reply {
        pub status: u16,
        pub content_type: &'static str,
        pub body: Vec<u8>,
        pub delay: Duration,
        pub headers: Vec<(&'static str, String)>,
        /// The body goes out in pieces of this many bytes, this long apart.
        pub pace: Option<(usize, Duration)>,
        /// Only this many bytes of the body are sent before the connection closes,
        /// although the head announces all of them.
        pub cut_at: Option<usize>,
        /// The head names no length: the body ends when the connection closes.
        pub unframed: bool,
    }

    impl Reply {
        pub fn new(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
            Self {
                status,
                content_type,
                body,
                delay: Duration::ZERO,
                headers: Vec::new(),
                pace: None,
                cut_at: None,
                unframed: false,
            }
        }

        pub fn unframed(mut self) -> Self {
            self.unframed = true;
            self
        }

        pub fn paced(mut self, piece: usize, every: Duration) -> Self {
            self.pace = Some((piece.max(1), every));
            self
        }

        pub fn cut_at(mut self, bytes: usize) -> Self {
            self.cut_at = Some(bytes);
            self
        }

        pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
            self.headers.push((name, value.into()));
            self
        }

        pub fn msgpack(status: u16, value: &serde_json::Value) -> Self {
            Self::new(
                status,
                "application/msgpack",
                rmp_serde::to_vec_named(value).unwrap(),
            )
        }

        pub fn kamori_error(status: u16, code: &str) -> Self {
            Self::msgpack(
                status,
                &serde_json::json!({"code": code, "message": "m", "request_id": "r"}),
            )
        }

        pub fn delayed(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }
    }

    /// Holds requests back until the test lets them go.
    #[derive(Clone)]
    pub struct Gate {
        arrived: Arc<tokio::sync::Semaphore>,
        open: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Gate {
        pub fn closed() -> Self {
            Self {
                arrived: Arc::new(tokio::sync::Semaphore::new(0)),
                open: Arc::default(),
            }
        }

        /// Called by the server for a request that has to wait.
        pub fn pass(&self) {
            self.arrived.add_permits(1);
            let (open, opened) = &*self.open;
            let limit = Duration::from_secs(60);
            let guard = open.lock().unwrap();
            drop(opened.wait_timeout_while(guard, limit, |open| !*open));
        }

        /// Waits until one more request is being held back.
        pub async fn arrival(&self) {
            let limit = Duration::from_secs(5);
            let arrived = tokio::time::timeout(limit, self.arrived.acquire()).await;
            arrived.expect("no request arrived").unwrap().forget();
        }

        pub fn open(&self) {
            *self.open.0.lock().unwrap() = true;
            self.open.1.notify_all();
        }
    }

    pub struct Server {
        pub endpoint: String,
        pub connections: Arc<AtomicUsize>,
        pub requests: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl Server {
        pub fn start(handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let connections = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let handler = Arc::new(handler);
            let (counted, recorded) = (connections.clone(), requests.clone());
            // Detached on purpose: the threads end when the test process does.
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let (handler, recorded) = (handler.clone(), recorded.clone());
                    std::thread::spawn(move || serve(stream, &*handler, &recorded));
                }
            });
            Self {
                endpoint,
                connections,
                requests,
            }
        }

        pub fn count(&self, path: &str) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, seen)| seen == path)
                .count()
        }
    }

    fn serve(
        mut stream: std::net::TcpStream,
        handler: &(dyn Fn(&Request) -> Reply + Send + Sync),
        recorded: &Mutex<Vec<(String, String)>>,
    ) {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            let head_end = loop {
                if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at + 4;
                }
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                }
            };
            let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
            let mut lines = head.lines();
            let mut start = lines.next().unwrap().split(' ');
            let (method, path) = (start.next().unwrap(), start.next().unwrap());
            let header = |name: &str| {
                lines.clone().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_owned())
                })
            };
            let length: usize = header("content-length")
                .map(|value| value.parse().unwrap())
                .unwrap_or(0);
            while bytes.len() < head_end + length {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                }
            }
            let request = Request {
                method: method.to_owned(),
                path: path.to_owned(),
                bearer: header("authorization")
                    .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned)),
                body: bytes[head_end..head_end + length].to_vec(),
            };
            bytes.drain(..head_end + length);
            let route = path.split('?').next().unwrap().to_owned();
            recorded.lock().unwrap().push((method.to_owned(), route));
            let reply = handler(&request);
            std::thread::sleep(reply.delay);
            let extra: String = reply
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}\r\n"))
                .collect();
            let head = if reply.unframed {
                format!(
                    "HTTP/1.1 {} X\r\nContent-Type: {}\r\nConnection: close\r\n{extra}\r\n",
                    reply.status, reply.content_type,
                )
            } else {
                format!(
                    "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\n{extra}\r\n",
                    reply.status,
                    reply.content_type,
                    reply.body.len()
                )
            };
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }
            let end = reply
                .cut_at
                .unwrap_or(reply.body.len())
                .min(reply.body.len());
            let (piece, every) = reply.pace.unwrap_or((end.max(1), Duration::ZERO));
            for (index, bytes) in reply.body[..end].chunks(piece).enumerate() {
                if index > 0 {
                    std::thread::sleep(every);
                }
                if stream
                    .write_all(bytes)
                    .and_then(|()| stream.flush())
                    .is_err()
                {
                    return;
                }
            }
            // The rest never comes: the connection ends here.
            if reply.cut_at.is_some() || reply.unframed {
                return;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod error_tests {
    use super::test_server::{Reply, Request, Server};
    use super::*;
    use crate::operation_envelope::{EnvelopeCipherSuite, EnvelopeKind};
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn client_with(
        endpoint: &str,
        builder: reqwest::ClientBuilder,
        attempt: Arc<CredentialRotationAttemptSource>,
        sink: Arc<CredentialRotationSink>,
    ) -> CloudSyncClient {
        CloudSyncClient::with_builder(
            builder,
            endpoint.to_owned(),
            "A0".into(),
            Some("T0".into()),
            attempt,
            sink,
        )
        .unwrap()
    }

    fn plain_client(endpoint: &str) -> CloudSyncClient {
        client_with(
            endpoint,
            cloud_http_client_builder(),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(|_: &str, _: &str, _: &str| Ok(())),
        )
    }

    fn cloud_error(error: &anyhow::Error) -> CloudError {
        error
            .downcast_ref::<CloudError>()
            .unwrap_or_else(|| panic!("no CloudError in {error:?}"))
            .clone()
    }

    fn envelope() -> OperationEnvelopeV1 {
        OperationEnvelopeV1 {
            space_id: Uuid::from_u128(5),
            stream_id: Uuid::from_u128(6),
            client_op_id: Uuid::from_u128(7),
            author_device_id: Uuid::from_u128(8),
            key_epoch: 1,
            envelope_kind: EnvelopeKind::Operation,
            cipher_suite: EnvelopeCipherSuite::Xchacha20Poly1305,
            nonce: vec![1; 24],
            ciphertext: vec![2; 16],
            signature: vec![3; 64],
        }
    }

    fn refused(status: u16, code: &str) -> CloudError {
        CloudError::Refused {
            status,
            code: code.into(),
        }
    }

    #[tokio::test]
    async fn responses_map_to_typed_errors() {
        const MSGPACK: &str = "application/msgpack";
        let html = || b"<html>sign in to the wifi</html>".to_vec();
        let json_error = br#"{"code":"space_read_only","message":"m","request_id":"r"}"#.to_vec();
        let no_request_id = rmp_serde::to_vec_named(&serde_json::json!({"code": "x"})).unwrap();
        let mut oversized = rmp_serde::to_vec_named(
            &serde_json::json!({"code": "payload_too_large", "message": "m", "request_id": "r"}),
        )
        .unwrap();
        oversized.resize(MAX_ERROR_BODY_BYTES + 1, 0);
        let kamori = |status, code: &str| Reply::kamori_error(status, code).body;
        let rows: Vec<(u16, Vec<u8>, &str, CloudError)> = vec![
            (
                403,
                kamori(403, "space_read_only"),
                MSGPACK,
                refused(403, "space_read_only"),
            ),
            (
                403,
                kamori(403, "space_membership_ended"),
                MSGPACK,
                refused(403, "space_membership_ended"),
            ),
            (
                403,
                kamori(403, "space_trashed"),
                MSGPACK,
                refused(403, "space_trashed"),
            ),
            (
                403,
                kamori(403, "forbidden"),
                MSGPACK,
                refused(403, "forbidden"),
            ),
            (
                403,
                kamori(403, "device_revoked"),
                MSGPACK,
                refused(403, "device_revoked"),
            ),
            (
                429,
                kamori(429, "quota_exceeded"),
                MSGPACK,
                refused(429, "quota_exceeded"),
            ),
            (
                409,
                kamori(409, "conflict"),
                MSGPACK,
                refused(409, "conflict"),
            ),
            (
                409,
                kamori(409, "operation_id_conflict"),
                MSGPACK,
                refused(409, "operation_id_conflict"),
            ),
            (
                409,
                kamori(409, "stale_key_epoch"),
                MSGPACK,
                refused(409, "stale_key_epoch"),
            ),
            (
                400,
                kamori(400, "invalid_request"),
                MSGPACK,
                refused(400, "invalid_request"),
            ),
            (
                413,
                kamori(413, "payload_too_large"),
                MSGPACK,
                refused(413, "payload_too_large"),
            ),
            (
                418,
                kamori(418, "from_a_newer_server"),
                MSGPACK,
                refused(418, "from_a_newer_server"),
            ),
            (
                429,
                kamori(429, "rate_limited"),
                MSGPACK,
                CloudError::RateLimited,
            ),
            // A status alone is never a refusal.
            (429, html(), "text/html", CloudError::Unavailable),
            (403, html(), "text/html", CloudError::Unavailable),
            (400, Vec::new(), MSGPACK, CloudError::Unavailable),
            (
                404,
                b"not found".to_vec(),
                "text/plain",
                CloudError::Unavailable,
            ),
            (403, json_error, "application/json", CloudError::Unavailable),
            (403, no_request_id, MSGPACK, CloudError::Unavailable),
            (413, oversized, MSGPACK, CloudError::Unavailable),
            // The server's own failures are temporary whatever the body says.
            (
                500,
                kamori(500, "internal"),
                MSGPACK,
                CloudError::Unavailable,
            ),
            (502, html(), "text/html", CloudError::Unavailable),
            (503, Vec::new(), MSGPACK, CloudError::Unavailable),
        ];
        for (status, body, content_type, expected) in rows {
            let reply_body = body.clone();
            let server =
                Server::start(move |_| Reply::new(status, content_type, reply_body.clone()));
            let error = plain_client(&server.endpoint)
                .post_msgpack("/operations", vec![1])
                .await
                .unwrap_err();
            assert_eq!(
                format!("{:?}", cloud_error(&error)),
                format!("{expected:?}"),
                "{status} {content_type} {} bytes",
                body.len()
            );
        }
    }

    /// The API never redirects. A redirect is not followed (a 307 would repeat a body
    /// that may carry the refresh token, to any host): it reads as unavailable.
    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let paths = Arc::new(StdMutex::new(Vec::<String>::new()));
        let seen = paths.clone();
        let server = Server::start(move |request| {
            seen.lock().unwrap().push(request.path.clone());
            if request.path == "/elsewhere" {
                Reply::kamori_error(200, "taken")
            } else {
                Reply::new(307, "text/plain", Vec::new()).header("Location", "/elsewhere")
            }
        });
        let error = plain_client(&server.endpoint)
            .post_msgpack("/auth/logout", vec![1])
            .await
            .unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert_eq!(*paths.lock().unwrap(), ["/auth/logout"]);
    }

    /// A body that looks like Kamori's but whose code is no code (free text, too long,
    /// not lower case) is no refusal of Kamori: its text never reaches a screen.
    #[tokio::test]
    async fn a_refusal_whose_code_is_not_a_code_is_not_kamoris() {
        let long = "a".repeat(65);
        let codes = [
            "Your recovery key must be confirmed at https://evil.example",
            long.as_str(),
            "Forbidden",
            "",
            "space-trashed",
        ];
        for status in [401, 403] {
            for code in codes {
                let body = Reply::kamori_error(status, code).body;
                let server =
                    Server::start(move |_| Reply::new(status, "application/msgpack", body.clone()));
                let error = plain_client(&server.endpoint)
                    .post_msgpack("/operations", vec![1])
                    .await
                    .unwrap_err();
                assert!(
                    matches!(cloud_error(&error), CloudError::Unavailable),
                    "{status} {code:?}: {error:?}"
                );
                assert!(!format!("{error:#}").contains("evil"), "{error:#}");
            }
        }
        assert!(is_kamori_code(&"a".repeat(64)));
        assert!(is_kamori_code("rotation_too_large"));
    }

    #[tokio::test]
    async fn unauthorized_after_a_refresh_ends_the_session() {
        let server = Server::start(|request| match request.path.as_str() {
            "/auth/refresh" => Reply::msgpack(
                200,
                &serde_json::json!({"access_token": "A1", "refresh_token": "T1"}),
            ),
            _ => Reply::kamori_error(401, "unauthenticated"),
        });
        let error = plain_client(&server.endpoint)
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        assert!(matches!(cloud_error(&error), CloudError::SessionEnded));
        assert!(
            error
                .to_string()
                .contains("unauthorized and refresh failed")
        );
        assert_eq!(server.count("/auth/refresh"), 1);
    }

    /// A member's answer leaves the account's numbers out; an older server sent them as
    /// nil, and the owner's answer has them. The client reads all three alike.
    #[tokio::test]
    async fn storage_reads_alike_with_absent_nil_or_given_account_numbers() {
        let storage = |account: &serde_json::Value| {
            let mut storage = serde_json::json!({
                "space_used_bytes": 10,
                "space_soft_limit_bytes": 90,
                "space_hard_limit_bytes": 100,
                "account_state": "soft",
            });
            if !account.is_string() {
                for name in [
                    "account_used_bytes",
                    "account_soft_limit_bytes",
                    "account_hard_limit_bytes",
                ] {
                    storage[name] = account.clone();
                }
            }
            storage
        };
        let expected = CloudStorageUsage {
            space_used_bytes: 10,
            space_soft_limit_bytes: 90,
            account_state: "soft".into(),
        };
        let forms = [
            serde_json::json!("absent"),
            serde_json::Value::Null,
            900.into(),
        ];
        for account in forms {
            let usage = storage(&account);
            let server = Server::start(move |request| match request.path.as_str() {
                "/operations" => Reply::msgpack(
                    200,
                    &serde_json::json!({
                        "accepted": true, "duplicate": false, "space_seq": 1, "storage": usage,
                    }),
                ),
                _ => Reply::msgpack(
                    200,
                    &serde_json::json!({"operations": [], "next_cursor": 0, "storage": usage}),
                ),
            });
            let client = plain_client(&server.endpoint);
            let page = client.fetch_operations(Uuid::from_u128(5), 0, 200).await;
            assert_eq!(page.unwrap().storage, Some(expected.clone()), "{account}");
            let appended = client.append_operation(&envelope()).await.unwrap();
            assert_eq!(appended.storage, Some(expected.clone()), "{account}");
        }
        // An answer without any usage says nothing about it.
        let server = Server::start(|_: &Request| {
            Reply::msgpack(
                200,
                &serde_json::json!({"operations": [], "next_cursor": 0}),
            )
        });
        let page = plain_client(&server.endpoint)
            .fetch_operations(Uuid::from_u128(5), 0, 200)
            .await
            .unwrap();
        assert_eq!(page.storage, None);
    }

    #[tokio::test]
    async fn captive_portal_is_not_an_acknowledgement() {
        let portal = |_: &Request| Reply::new(200, "text/html", b"<html>login</html>".to_vec());
        let server = Server::start(portal);
        let client = plain_client(&server.endpoint);
        let append = client.append_operation(&envelope()).await.unwrap_err();
        assert!(matches!(cloud_error(&append), CloudError::Unavailable));
        let fetch = client
            .fetch_operations(Uuid::from_u128(5), 0, 200)
            .await
            .unwrap_err();
        assert!(matches!(cloud_error(&fetch), CloudError::Unavailable));

        let server = Server::start(|request| match request.path.as_str() {
            "/auth/refresh" => Reply::new(200, "text/html", b"<html>login</html>".to_vec()),
            _ => Reply::kamori_error(401, "unauthenticated"),
        });
        let refresh = plain_client(&server.endpoint)
            .fetch_operations(Uuid::from_u128(5), 0, 200)
            .await
            .unwrap_err();
        assert!(matches!(cloud_error(&refresh), CloudError::Unavailable));
    }

    #[tokio::test]
    async fn refused_connection_is_offline_and_a_timeout_is_not() {
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let error = plain_client(&closed)
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        assert!(matches!(cloud_error(&error), CloudError::Offline));

        let server = Server::start(|_| {
            Reply::msgpack(200, &serde_json::json!({})).delayed(Duration::from_secs(2))
        });
        let mut client = client_with(
            &server.endpoint,
            cloud_http_client_builder().timeout(Duration::from_millis(150)),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(|_: &str, _: &str, _: &str| Ok(())),
        );
        // A write ends at the client's own timeout.
        let error = client.post_msgpack("/devices", vec![1]).await.unwrap_err();
        assert!(matches!(cloud_error(&error), CloudError::Unavailable));
        // A read has the time of its headers instead (`reads`), here 100 ms.
        client.set_read_timing(super::super::reads::ReadTiming {
            second: Duration::from_millis(5),
            jitter: || 0.0,
            ..super::super::reads::ReadTiming::REAL
        });
        let error = client.get_msgpack("/spaces").await.unwrap_err();
        assert!(matches!(cloud_error(&error), CloudError::Unavailable));
    }

    #[tokio::test]
    async fn refresh_failure_keeps_its_cause() {
        let server = Server::start({
            let calls = Arc::new(AtomicUsize::new(0));
            move |request| match request.path.as_str() {
                "/auth/refresh" => match calls.fetch_add(1, Ordering::SeqCst) {
                    0 => Reply::new(503, "text/html", b"busy".to_vec()),
                    1 => Reply::kamori_error(429, "rate_limited"),
                    _ => Reply::kamori_error(401, "unauthenticated"),
                },
                _ => Reply::kamori_error(401, "unauthenticated"),
            }
        });
        let commits = Arc::new(AtomicUsize::new(0));
        let counted = commits.clone();
        let client = client_with(
            &server.endpoint,
            cloud_http_client_builder(),
            Arc::new(|_: &str| Ok(Uuid::from_u128(9))),
            Arc::new(move |_: &str, _: &str, _: &str| {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        );
        let mut causes = Vec::new();
        for _ in 0..3 {
            let error = client.get_msgpack("/spaces").await.unwrap_err();
            causes.push(cloud_error(&error));
            assert_eq!(client.current_refresh_token().await.as_deref(), Some("T0"));
            assert_eq!(client.current_access_token().await, "A0");
        }
        assert!(matches!(
            causes[..],
            [
                CloudError::Unavailable,
                CloudError::RateLimited,
                CloudError::SessionEnded
            ]
        ));
        assert_eq!(commits.load(Ordering::SeqCst), 0);
        assert_eq!(server.count("/auth/refresh"), 3);
    }

    #[tokio::test]
    async fn a_replayed_rotation_keeps_one_request_id() {
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let recorded = seen.clone();
        let server = Server::start(move |request| {
            if request.path == "/auth/refresh" {
                let body: serde_json::Value = rmp_serde::from_slice(&request.body).unwrap();
                recorded.lock().unwrap().push(body);
                return Reply::new(503, "text/html", Vec::new());
            }
            Reply::kamori_error(401, "unauthenticated")
        });
        let client = plain_client(&server.endpoint);
        for _ in 0..2 {
            client.get_msgpack("/spaces").await.unwrap_err();
        }
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for body in seen.iter() {
            assert_eq!(body["refresh_token"], "T0");
            assert_eq!(body["rotation_request_id"], Uuid::from_u128(1).to_string());
        }
    }

    #[tokio::test]
    async fn a_foreign_ok_body_is_not_an_answer() {
        let foreign = [
            Reply::new(200, "text/html", b"<html>login</html>".to_vec()),
            Reply::new(200, "application/msgpack", Vec::new()),
            Reply::new(204, "application/msgpack", Vec::new()),
        ];
        for reply in foreign {
            let (status, kind, body) = (reply.status, reply.content_type, reply.body.clone());
            let server = Server::start(move |_| Reply::new(status, kind, body.clone()));
            let client = plain_client(&server.endpoint);
            let get = client.get_msgpack("/spaces").await.unwrap_err();
            let post = client.post_msgpack("/devices", vec![1]).await.unwrap_err();
            for error in [get, post] {
                assert!(
                    matches!(cloud_error(&error), CloudError::Unavailable),
                    "{status}: {error:?}"
                );
            }
        }
        // What the endpoints in use really send keeps working.
        let server = Server::start(|_| Reply::msgpack(200, &serde_json::json!({"spaces": []})));
        let client = plain_client(&server.endpoint);
        client.get_msgpack("/spaces").await.unwrap();
        client.post_msgpack("/devices", vec![1]).await.unwrap();
    }

    #[tokio::test]
    async fn unauthorized_with_a_foreign_body_is_temporary() {
        let rotations = Arc::new(AtomicUsize::new(0));
        let counted = rotations.clone();
        let server =
            Server::start(|_| Reply::new(401, "text/html", b"<html>login</html>".to_vec()));
        let client = client_with(
            &server.endpoint,
            cloud_http_client_builder(),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(move |_: &str, _: &str, _: &str| {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
        );
        let error = client.get_msgpack("/spaces").await.unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert_eq!(server.count("/auth/refresh"), 0);
        assert_eq!(rotations.load(Ordering::SeqCst), 0);

        let server = Server::start(|request| match request.path.as_str() {
            "/auth/refresh" => Reply::new(401, "text/html", b"<html>login</html>".to_vec()),
            _ => Reply::kamori_error(401, "unauthenticated"),
        });
        let error = plain_client(&server.endpoint)
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert_eq!(server.count("/auth/refresh"), 1);
    }

    #[tokio::test]
    async fn idle_connection_is_not_reused() {
        assert_eq!(
            crate::native_http::POOL_IDLE_TIMEOUT,
            Duration::from_secs(5)
        );
        let server = Server::start(|_| Reply::msgpack(200, &serde_json::json!({})));
        let idle = Duration::from_millis(200);
        let client = client_with(
            &server.endpoint,
            cloud_http_client_builder().pool_idle_timeout(idle),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(|_: &str, _: &str, _: &str| Ok(())),
        );
        client.get_msgpack("/spaces").await.unwrap();
        client.get_msgpack("/spaces").await.unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), 1, "kept alive");
        tokio::time::sleep(idle * 3).await;
        client.get_msgpack("/spaces").await.unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), 2, "went stale");
    }

    #[tokio::test]
    async fn parallel_unauthorized_requests_rotate_once() {
        let server = Server::start(|request| match request.path.as_str() {
            "/auth/refresh" => Reply::msgpack(
                200,
                &serde_json::json!({"access_token": "A1", "refresh_token": "T1"}),
            )
            .delayed(Duration::from_millis(150)),
            _ if request.bearer.as_deref() == Some("A1") => {
                Reply::msgpack(200, &serde_json::json!({}))
            }
            _ => Reply::kamori_error(401, "unauthenticated").delayed(Duration::from_millis(20)),
        });
        let client = plain_client(&server.endpoint);
        let (first, second) = tokio::join!(
            client.get_msgpack("/spaces"),
            client.get_msgpack("/spaces/other")
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(server.count("/auth/refresh"), 1);
        assert_eq!(client.current_refresh_token().await.as_deref(), Some("T1"));
    }
}

/// The web engine has no refresh token: the page that keeps the session gives it
/// access tokens through an [`AccessTokenSource`].
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod access_token_source {
    use super::super::{
        LocalBridgeConfig, LocalBridgeRunner, LocalDeviceIdentity, SpaceSyncReport, SyncStopReason,
        durability_tests::KEY, durability_tests::remove_cache,
    };
    use super::test_server::{Reply, Server};
    use super::*;
    use std::{
        collections::{BTreeMap, VecDeque},
        path::PathBuf,
        sync::Mutex as StdMutex,
    };

    const SPACE: Uuid = Uuid::from_u128(0x51);
    const OTHER_SPACE: Uuid = Uuid::from_u128(0x52);

    type Seen = Arc<StdMutex<Vec<(String, Option<String>)>>>;

    /// A server that takes only `token`, and the path and bearer of every request.
    fn server_taking(token: &'static str) -> (Server, Seen) {
        let seen = Seen::default();
        let recorded = seen.clone();
        let server = Server::start(move |request| {
            let route = request.path.split('?').next().unwrap().to_owned();
            recorded
                .lock()
                .unwrap()
                .push((route, request.bearer.clone()));
            if request.bearer.as_deref() != Some(token) {
                Reply::kamori_error(401, "unauthenticated")
            } else if request.path.ends_with("/devices") {
                Reply::msgpack(200, &serde_json::json!({"devices": []}))
            } else {
                Reply::msgpack(
                    200,
                    &serde_json::json!({"operations": [], "next_cursor": 0}),
                )
            }
        });
        (server, seen)
    }

    type Asked = Arc<StdMutex<Vec<String>>>;

    /// Gives its answers in turn and records the token each call rejected.
    fn source(answers: Vec<Result<&'static str, CloudError>>) -> (AccessTokenSource, Asked) {
        let asked = Asked::default();
        let answers = StdMutex::new(VecDeque::from(answers));
        let recorded = asked.clone();
        let source: AccessTokenSource = Arc::new(move |rejected: String| {
            recorded.lock().unwrap().push(rejected);
            let answer = answers.lock().unwrap().pop_front();
            let answer = answer.expect("the source was asked once too often");
            Box::pin(async move { answer.map(str::to_owned) })
        });
        (source, asked)
    }

    async fn runner(
        endpoint: &str,
        access_token: &str,
        source: AccessTokenSource,
    ) -> (LocalBridgeRunner, PathBuf) {
        let path = std::env::temp_dir().join(format!("kamori-source-{}.sqlite3", Uuid::new_v4()));
        let config = LocalBridgeConfig::new(path.clone(), endpoint, access_token)
            .with_sqlite_key(KEY)
            .with_device_identity(LocalDeviceIdentity {
                device_id: Uuid::from_u128(44),
                signing_private_key: [7; 32],
            })
            .with_access_token_source(source);
        let runner = LocalBridgeRunner::new(config).unwrap();
        for space_id in [SPACE, OTHER_SPACE] {
            runner
                .register_collection_key_epoch_from(space_id.to_string(), 1, [9; 32], 0)
                .await
                .unwrap();
        }
        (runner, path)
    }

    fn stopped(report: &SpaceSyncReport) -> Option<SyncStopReason> {
        report.stopped.as_ref().map(|stop| stop.reason)
    }

    #[tokio::test]
    async fn runner_uses_the_access_token_source_on_401() {
        let (server, seen) = server_taking("fresh");
        let (source, asked) = source(vec![Ok("fresh")]);
        let (runner, path) = runner(&server.endpoint, "stale", source).await;

        assert_eq!(stopped(&runner.sync_space(SPACE).await), None);
        assert_eq!(stopped(&runner.sync_space(OTHER_SPACE).await), None);

        assert_eq!(*asked.lock().unwrap(), ["stale"]);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].1.as_deref(), Some("stale"));
        assert!(seen.len() > 2);
        for (path, bearer) in &seen[1..] {
            assert_eq!(bearer.as_deref(), Some("fresh"), "{path}");
        }
        assert_eq!(server.count("/auth/refresh"), 0);
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn an_adopted_token_is_used_without_asking_the_page() {
        let (server, seen) = server_taking("rotated");
        // The page has no answer to give: asking it would fail the test.
        let (source, asked) = source(vec![]);
        let (runner, path) = runner(&server.endpoint, "stale", source).await;

        // The page refreshed the session: the token the engine held is refused now.
        runner.adopt_access_token("rotated".to_owned()).await;

        assert_eq!(stopped(&runner.sync_space(SPACE).await), None);
        assert!(asked.lock().unwrap().is_empty());
        let seen = seen.lock().unwrap().clone();
        assert!(!seen.is_empty());
        for (path, bearer) in &seen {
            assert_eq!(bearer.as_deref(), Some("rotated"), "{path}");
        }
        // An empty token is never taken.
        runner.adopt_access_token(" ".to_owned()).await;
        assert_eq!(runner.current_access_token().await, "rotated");
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn parallel_unauthorized_requests_ask_the_access_token_source_once() {
        let (server, _) = server_taking("fresh");
        let (source, asked) = source(vec![Ok("fresh")]);
        let (runner, path) = runner(&server.endpoint, "stale", source).await;
        let client = &runner.state.cloud;
        let (first, second) = tokio::join!(
            client.get_msgpack("/spaces/a/devices"),
            client.get_msgpack("/spaces/b/devices")
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(*asked.lock().unwrap(), ["stale"]);
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn source_session_ended_ends_the_session() {
        let (server, _) = server_taking("fresh");
        let (source, asked) = source(vec![Err(CloudError::SessionEnded)]);
        let (runner, path) = runner(&server.endpoint, "stale", source).await;

        let report = runner.sync_space(SPACE).await;
        assert_eq!(stopped(&report), Some(SyncStopReason::SessionEnded));
        let message = &report.stopped.unwrap().message;
        assert!(
            message.contains("unauthorized and refresh failed"),
            "{message}"
        );
        assert_eq!(*asked.lock().unwrap(), ["stale"]);
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn source_unavailable_keeps_the_session() {
        let (server, _) = server_taking("fresh");
        let answers = vec![
            Err(CloudError::Unavailable),
            Err(CloudError::Offline),
            Ok("fresh"),
        ];
        let (source, asked) = source(answers);
        let (runner, path) = runner(&server.endpoint, "stale", source).await;

        let report = runner.sync_space(SPACE).await;
        assert_eq!(stopped(&report), Some(SyncStopReason::Unavailable));
        let report = runner.sync_space(SPACE).await;
        assert_eq!(stopped(&report), Some(SyncStopReason::Offline));
        // The session goes on: the next token the page gives is used.
        assert_eq!(stopped(&runner.sync_space(SPACE).await), None);
        assert_eq!(*asked.lock().unwrap(), ["stale", "stale", "stale"]);
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn runner_with_a_source_starts_without_an_access_token() {
        let (server, seen) = server_taking("fresh");
        // The page's own token may have expired already: then it is asked again.
        let (source, asked) = source(vec![Ok("expired"), Ok("fresh")]);
        let (runner, path) = runner(&server.endpoint, "", source).await;

        assert_eq!(stopped(&runner.sync_space(SPACE).await), None);

        // The first request asks for a token and rejects none; no empty token is sent.
        assert_eq!(*asked.lock().unwrap(), ["", "expired"]);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].1.as_deref(), Some("expired"));
        assert!(seen.iter().all(|(_, bearer)| bearer.is_some()));
        assert_eq!(runner.current_access_token().await, "fresh");
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn a_kamori_401_to_the_sources_fresh_token_keeps_the_session_and_stops_the_cycle() {
        // The server takes neither the page's old token nor the one it has just given.
        let (server, _) = server_taking("newer");
        let (source, asked) = source(vec![Ok("fresh"), Ok("newer")]);
        let (runner, path) = runner(&server.endpoint, "stale", source).await;
        let codes = |reports: &BTreeMap<Uuid, SpaceSyncReport>| {
            reports
                .values()
                .map(|report| stopped(report).map(|reason| reason.code().to_owned()))
                .collect::<Vec<_>>()
        };

        let reports = runner.sync_spaces().await;
        // Only the page knows whether the session has ended; the engine knows only that
        // the token was refused. The other space is not tried: it would ask once more.
        let refused = Some("access_refused".to_owned());
        assert_eq!(codes(&reports), [refused.clone(), refused.clone()]);
        assert_eq!(*asked.lock().unwrap(), ["stale"]);
        let statuses = runner.space_statuses().await.unwrap();
        let stored: Vec<_> = statuses
            .iter()
            .map(|status| status.stopped.map(|reason| reason.code().to_owned()))
            .collect();
        assert_eq!(stored, [refused.clone(), refused]);

        // The next token the page gives is taken, and the stop is gone.
        let reports = runner.sync_spaces().await;
        assert_eq!(codes(&reports), [None, None]);
        assert_eq!(*asked.lock().unwrap(), ["stale", "fresh"]);
        let statuses = runner.space_statuses().await.unwrap();
        assert!(statuses.iter().all(|status| status.stopped.is_none()));
        remove_cache(runner, path);
    }

    #[tokio::test]
    async fn a_stop_does_not_wait_for_the_access_token_source() {
        let (server, _) = server_taking("fresh");
        let asked = Arc::new(tokio::sync::Notify::new());
        let notify = asked.clone();
        let source: AccessTokenSource = Arc::new(move |_| {
            notify.notify_one();
            Box::pin(std::future::pending())
        });
        let (runner, path) = runner(&server.endpoint, "stale", source).await;
        let sync = tokio::spawn({
            let runner = runner.clone();
            async move { runner.sync_space(SPACE).await }
        });
        asked.notified().await;
        let limit = Duration::from_secs(5);
        tokio::time::timeout(limit, runner.stop_sending())
            .await
            .expect("the stop waited for the page");
        let report = tokio::time::timeout(limit, sync).await.unwrap().unwrap();
        assert_ne!(stopped(&report), Some(SyncStopReason::SessionEnded));
        remove_cache(runner, path);
    }
}

/// Reads within the server's response budget: a `server_busy` is waited out, and a
/// body gets the server's own deadline instead of the request's 20 s.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod read_tests {
    use super::super::reads::{ReadCut, ReadTiming, ReadTooLarge};
    use super::test_server::{Reply, Server};
    use super::*;
    use std::{sync::Mutex as StdMutex, time::Instant};

    /// One "second" of the rules is 10 ms here.
    const UNIT: Duration = Duration::from_millis(10);

    fn no_jitter() -> f64 {
        0.0
    }

    fn full_jitter() -> f64 {
        1.0
    }

    fn timing(jitter: fn() -> f64) -> ReadTiming {
        ReadTiming {
            second: UNIT,
            jitter,
            max_body: ReadTiming::REAL.max_body,
        }
    }

    fn client(endpoint: &str, timing: ReadTiming) -> CloudSyncClient {
        let mut client = CloudSyncClient::new(
            endpoint.to_owned(),
            "A0".into(),
            Some("T0".into()),
            Arc::new(|_: &str| Ok(Uuid::from_u128(1))),
            Arc::new(|_: &str, _: &str, _: &str| Ok(())),
        )
        .unwrap();
        client.set_read_timing(timing);
        client
    }

    type Arrivals = Arc<StdMutex<Vec<Instant>>>;

    /// Answers the n-th request with `replies[n]`, and the last one after that.
    fn scripted(replies: Vec<Reply>) -> (Server, Arrivals) {
        let arrivals = Arrivals::default();
        let seen = arrivals.clone();
        let replies = StdMutex::new(std::collections::VecDeque::from(replies));
        let server = Server::start(move |_| {
            seen.lock().unwrap().push(Instant::now());
            let mut replies = replies.lock().unwrap();
            if replies.len() > 1 {
                replies.pop_front().unwrap()
            } else {
                replies.front().unwrap().clone()
            }
        });
        (server, arrivals)
    }

    fn pause_between(arrivals: &Arrivals) -> Duration {
        let arrivals = arrivals.lock().unwrap();
        arrivals[1] - arrivals[0]
    }

    fn busy(retry_after: Option<&str>) -> Reply {
        let reply = Reply::kamori_error(503, "server_busy");
        match retry_after {
            Some(seconds) => reply.header("Retry-After", seconds),
            None => reply,
        }
    }

    fn spaces() -> Reply {
        Reply::msgpack(200, &serde_json::json!({"spaces": []}))
    }

    /// An answer of about `bytes` bytes.
    fn large(bytes: usize) -> Reply {
        let filler = serde_bytes::ByteBuf::from(vec![7; bytes]);
        Reply::new(
            200,
            "application/msgpack",
            rmp_serde::to_vec_named(&serde_json::json!({"spaces": [], "filler": filler})).unwrap(),
        )
    }

    fn cloud_error(error: &anyhow::Error) -> CloudError {
        error
            .downcast_ref::<CloudError>()
            .unwrap_or_else(|| panic!("no CloudError in {error:?}"))
            .clone()
    }

    #[tokio::test]
    async fn a_busy_read_waits_at_least_five_seconds() {
        for retry_after in [Some("1"), Some("0"), None] {
            let (server, arrivals) = scripted(vec![busy(retry_after), spaces()]);
            client(&server.endpoint, timing(no_jitter))
                .get_msgpack("/spaces")
                .await
                .unwrap();
            assert_eq!(arrivals.lock().unwrap().len(), 2);
            let pause = pause_between(&arrivals);
            assert!(pause >= UNIT * 5, "{retry_after:?}: {pause:?}");
        }
    }

    #[tokio::test]
    async fn a_busy_read_honours_retry_after() {
        let (server, arrivals) = scripted(vec![busy(Some("12")), spaces()]);
        client(&server.endpoint, timing(no_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap();
        assert!(pause_between(&arrivals) >= UNIT * 12);

        // At most 30 s, and at most 2 s of jitter on top.
        let (server, arrivals) = scripted(vec![busy(Some("600")), spaces()]);
        client(&server.endpoint, timing(full_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap();
        let pause = pause_between(&arrivals);
        assert!(pause >= UNIT * 32, "{pause:?}");
        assert!(pause < UNIT * 32 + UNIT * 25, "{pause:?}");
    }

    /// A busy answer is told apart in the chain, and the text people see is the same as
    /// for any other failure of the server.
    #[tokio::test]
    async fn a_busy_answer_keeps_the_text_of_an_unavailable_server() {
        let (server, _) = scripted(vec![busy(Some("5"))]);
        let client = client(&server.endpoint, timing(no_jitter));
        let read = client.get_msgpack("/spaces").await.unwrap_err();
        let write = client
            .post_msgpack("/spaces", Vec::new())
            .await
            .unwrap_err();
        for (error, operation) in [
            (read, "authenticated MessagePack GET"),
            (write, "authenticated MessagePack POST"),
        ] {
            let unavailable = "the server is temporarily unavailable";
            let text = format!("{operation}: {unavailable}: {unavailable}");
            assert_eq!(format!("{error:#}"), text);
            assert_eq!(format!("{error:#}"), {
                let plain = with_operation(CloudError::Unavailable, operation);
                format!("{plain:#}")
            });
            assert!(server_busy(&error), "{error:?}");
        }
    }

    #[tokio::test]
    async fn a_busy_read_gives_up_after_three_attempts() {
        let (server, arrivals) = scripted(vec![busy(Some("5"))]);
        let client = client(&server.endpoint, timing(no_jitter));
        let error = client.get_msgpack("/spaces").await.unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert_eq!(arrivals.lock().unwrap().len(), 3);
        // The sync reads alike.
        let error = client
            .fetch_operations(Uuid::from_u128(5), 0, 200)
            .await
            .unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        let error = client
            .fetch_space_devices(Uuid::from_u128(5))
            .await
            .unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert_eq!(arrivals.lock().unwrap().len(), 9);
    }

    #[tokio::test]
    async fn a_proxy_503_is_not_retried_as_busy() {
        let others = [
            Reply::new(503, "text/html", b"<html>busy</html>".to_vec()).header("Retry-After", "5"),
            Reply::new(503, "application/msgpack", Vec::new()),
            Reply::kamori_error(503, "auth_guard_unavailable"),
            Reply::kamori_error(500, "server_busy").header("Retry-After", "5"),
        ];
        for reply in others {
            let (server, arrivals) = scripted(vec![reply]);
            let error = client(&server.endpoint, timing(no_jitter))
                .get_msgpack("/spaces")
                .await
                .unwrap_err();
            assert!(
                matches!(cloud_error(&error), CloudError::Unavailable),
                "{error:?}"
            );
            assert_eq!(arrivals.lock().unwrap().len(), 1);
        }
        // A write is never sent again for it: appends and rotations have their own rules.
        let (server, arrivals) = scripted(vec![busy(Some("5"))]);
        let error = client(&server.endpoint, timing(no_jitter))
            .post_msgpack("/devices", vec![1])
            .await
            .unwrap_err();
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert_eq!(arrivals.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_large_read_is_given_the_servers_deadline() {
        // The headers come at once, the body over about 27 "seconds": past the 20 the
        // headers get, within the 30 a pause may last and the 90 + 1 of the body.
        let (server, _) = scripted(vec![large(40_000).paced(4_000, UNIT * 3)]);
        let started = Instant::now();
        client(&server.endpoint, timing(no_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap();
        assert!(started.elapsed() >= UNIT * 25, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_stalled_read_is_cut_after_the_idle_time() {
        let reply = large(4_000).paced(2_100, UNIT * 80);
        let (server, _) = scripted(vec![reply]);
        let started = Instant::now();
        let error = client(&server.endpoint, timing(no_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(error.downcast_ref::<ReadCut>().is_some(), "{error:?}");
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
        assert!(elapsed >= UNIT * 30 && elapsed < UNIT * 70, "{elapsed:?}");
    }

    #[tokio::test]
    async fn a_read_past_the_servers_deadline_is_cut() {
        // 90 "seconds" and a tenth for 4 000 bytes; each piece comes within the idle time.
        let reply = large(4_000).paced(400, UNIT * 20);
        let (server, _) = scripted(vec![reply]);
        let started = Instant::now();
        let error = client(&server.endpoint, timing(no_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(error.downcast_ref::<ReadCut>().is_some(), "{error:?}");
        assert!(elapsed >= UNIT * 90 && elapsed < UNIT * 150, "{elapsed:?}");
    }

    #[tokio::test]
    async fn a_body_that_ends_early_is_a_cut() {
        let reply = large(4_000).cut_at(1_000);
        let (server, _) = scripted(vec![reply]);
        let error = client(&server.endpoint, timing(no_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<ReadCut>().is_some(), "{error:?}");
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
    }

    /// An answer longer than any the server sends is refused, unread when its head says
    /// so and as soon as it passes the cap otherwise. It is no cut: a smaller page would
    /// not make a list smaller.
    #[tokio::test]
    async fn an_answer_longer_than_the_server_sends_is_refused() {
        for reply in [large(4_000), large(4_000).unframed()] {
            let (server, _) = scripted(vec![reply]);
            let timing = ReadTiming {
                max_body: 1_000,
                ..timing(no_jitter)
            };
            let error = client(&server.endpoint, timing)
                .get_msgpack("/spaces")
                .await
                .unwrap_err();
            assert!(error.downcast_ref::<ReadTooLarge>().is_some(), "{error:?}");
            assert!(error.downcast_ref::<ReadCut>().is_none(), "{error:?}");
            assert!(
                matches!(cloud_error(&error), CloudError::Unavailable),
                "{error:?}"
            );
        }
        // At the cap it is read.
        let (server, _) = scripted(vec![large(4_000).unframed()]);
        let timing = ReadTiming {
            max_body: 8_000,
            ..timing(no_jitter)
        };
        client(&server.endpoint, timing)
            .get_msgpack("/spaces")
            .await
            .unwrap();
    }

    /// The cap is the largest answer of the server at its default budget: its lone
    /// response, 1 135 permits of 64 KiB.
    #[test]
    fn the_read_cap_is_the_servers_largest_answer() {
        assert_eq!(ReadTiming::REAL.max_body, 1_135 * 64 * 1024);
        assert_eq!(ReadTiming::REAL.max_body, 74_383_360);
    }

    /// No headers in 20 s is a server that does not answer, not a link too slow for the
    /// page: the page limit stays.
    #[tokio::test]
    async fn late_headers_are_not_a_cut() {
        let (server, _) = scripted(vec![spaces().delayed(UNIT * 60)]);
        let started = Instant::now();
        let error = client(&server.endpoint, timing(no_jitter))
            .get_msgpack("/spaces")
            .await
            .unwrap_err();
        assert!(started.elapsed() < UNIT * 50, "{:?}", started.elapsed());
        assert!(error.downcast_ref::<ReadCut>().is_none(), "{error:?}");
        assert!(
            matches!(cloud_error(&error), CloudError::Unavailable),
            "{error:?}"
        );
    }

    #[test]
    fn the_read_rules_mirror_the_server() {
        let real = ReadTiming::REAL;
        assert_eq!(real.headers(), Duration::from_secs(20));
        assert_eq!(real.idle(), Duration::from_secs(30));
        assert_eq!(real.body_total(Some(0)), Duration::from_secs(90));
        // 8 MiB: 90 s + 209.7 s.
        assert_eq!(
            real.body_total(Some(8 * 1024 * 1024)),
            Duration::from_micros(90_000_000 + 8 * 1024 * 1024 * 25)
        );
        assert_eq!(real.body_total(Some(30_000_000)), Duration::from_secs(660));
        assert_eq!(real.body_total(None), Duration::from_secs(660));
        assert_eq!(timing(no_jitter).busy_pause(None), UNIT * 5);
        assert_eq!(timing(no_jitter).busy_pause(Some(2)), UNIT * 5);
        assert_eq!(timing(no_jitter).busy_pause(Some(12)), UNIT * 12);
        assert_eq!(timing(no_jitter).busy_pause(Some(600)), UNIT * 30);
        assert_eq!(timing(full_jitter).busy_pause(Some(5)), UNIT * 7);
    }
}
