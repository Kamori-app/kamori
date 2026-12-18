use reqwest::Client;
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;

use crate::local_bridge_runner::cloud::{
    CloudError, check_answer, check_response, decode_msgpack as decode_msgpack_typed,
    decode_msgpack_bytes, refresh_failure, request_failure, with_operation,
};
use crate::local_bridge_runner::reads::{self, BUSY_ATTEMPTS, ReadTiming};

use super::types::{MobileRefreshRequest, MobileRefreshResponse};

pub(super) const MSGPACK_CONTENT_TYPE: &str = "application/msgpack";
const MOBILE_HTTP_CONNECT_TIMEOUT_SECS: u64 = 5;
const MOBILE_HTTP_REQUEST_TIMEOUT_SECS: u64 = 20;

pub(super) fn mobile_http_client() -> Result<Client, String> {
    mobile_http_client_builder()
        .build()
        .map_err(|error| format!("failed to build HTTP client: {error}"))
}

pub(super) fn endpoint(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

pub(super) fn encode_msgpack<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut bytes)
                .with_struct_map()
                .with_human_readable(),
        )
        .map_err(|error| error.to_string())?;
    Ok(bytes)
}

/// The length [`encode_msgpack`] would give `value`, counted as the bytes are written,
/// without holding them.
pub(super) fn msgpack_len<T: Serialize>(value: &T) -> Result<usize, String> {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut counter)
                .with_struct_map()
                .with_human_readable(),
        )
        .map_err(|error| error.to_string())?;
    Ok(counter.0)
}

pub(super) async fn decode_msgpack<T: DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, String> {
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    let mut deserializer =
        rmp_serde::Deserializer::new(bytes.as_ref()).with_human_readable();
    T::deserialize(&mut deserializer).map_err(|error| error.to_string())
}

type Rotated = Option<(String, String)>;

/// Sends a request and turns a non-success response into the shared typed error,
/// keeping the status in the text. Callers find the type with
/// `downcast_ref::<CloudError>()`. A read (`read` given) has the deadlines of
/// [`reads`] and waits out `server_busy`, at most [`BUSY_ATTEMPTS`] sends.
async fn send_checked(
    request: impl Fn() -> reqwest::RequestBuilder,
    read: Option<&ReadTiming>,
) -> anyhow::Result<reqwest::Response> {
    let mut attempt = 1;
    loop {
        let response = match read {
            Some(timing) => reads::send_read(request(), timing, "request").await?,
            None => request()
                .send()
                .await
                .map_err(|error| request_failure(error, "request"))?,
        };
        let status = response.status();
        match (check_answer(response).await, read) {
            (Ok(response), _) => return Ok(response),
            (Err((_, Some(busy))), Some(timing)) if attempt < BUSY_ATTEMPTS => {
                let pause = timing.busy_pause(busy.retry_after);
                crate::local_bridge_runner::rt::sleep(pause).await;
                attempt += 1;
            }
            (Err((error, _)), _) => return Err(with_operation(error, &status.to_string())),
        }
    }
}

fn session_ended(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<CloudError>(),
        Some(CloudError::SessionEnded)
    )
}

/// The text of an error for the layers that only carry strings: no URL, no ids.
pub(super) fn ui_error(error: anyhow::Error) -> String {
    error.to_string()
}

async fn rotate_tokens(
    http: &Client,
    cloud_base_url: &str,
    refresh_token: &str,
) -> anyhow::Result<(String, String)> {
    let rotation_request_id = super::state::mobile_refresh_rotation_request_id(refresh_token)
        .await
        .map_err(anyhow::Error::msg)?;
    let body = encode_msgpack(&MobileRefreshRequest {
        refresh_token: refresh_token.to_string(),
        rotation_request_id: rotation_request_id.to_string(),
    })
    .map_err(anyhow::Error::msg)?;
    let response = http
        .post(endpoint(cloud_base_url, "/auth/refresh"))
        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
        .body(body)
        .send()
        .await
        .map_err(|error| request_failure(error, "auth refresh"))?;
    let status = response.status();
    let response = check_response(response)
        .await
        .map_err(|error| with_operation(refresh_failure(error), &status.to_string()))?;
    let refreshed: MobileRefreshResponse = decode_msgpack_typed(response).await?;
    super::state::persist_mobile_rotated_credentials(
        refresh_token,
        &refreshed.access_token,
        &refreshed.refresh_token,
    )
    .await
    .map_err(anyhow::Error::msg)?;
    Ok((refreshed.access_token, refreshed.refresh_token))
}

#[cfg(test)]
pub(super) async fn refresh_mobile_tokens(
    cloud_base_url: &str,
    refresh_token: &str,
) -> Result<(String, String), String> {
    let http = mobile_http_client()?;
    rotate_tokens(&http, cloud_base_url, refresh_token)
        .await
        .map_err(ui_error)
}

/// Sends a request and, if the server ends the session with a Kamori 401,
/// rotates the refresh token once and sends it again.
async fn send_with_auth_refresh(
    cloud_base_url: &str,
    access_token: &str,
    refresh_token: Option<&str>,
    build: impl Fn(&Client, &str) -> reqwest::RequestBuilder,
    read: Option<&ReadTiming>,
) -> anyhow::Result<(reqwest::Response, Rotated)> {
    let http = mobile_http_client().map_err(anyhow::Error::msg)?;
    match send_checked(|| build(&http, access_token), read).await {
        Ok(response) => Ok((response, None)),
        Err(error) if session_ended(&error) => {
            let Some(refresh_token) = refresh_token else {
                return Err(error.context("request unauthorized and refresh token is unavailable"));
            };
            let (new_access_token, new_refresh_token) =
                rotate_tokens(&http, cloud_base_url, refresh_token).await?;
            let retried = send_checked(|| build(&http, &new_access_token), read).await?;
            Ok((retried, Some((new_access_token, new_refresh_token))))
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn post_msgpack_with_auth_refresh<T>(
    cloud_base_url: &str,
    path: &str,
    body: Vec<u8>,
    access_token: &str,
    refresh_token: Option<&str>,
) -> anyhow::Result<(T, Rotated)>
where
    T: DeserializeOwned,
{
    let build = |http: &Client, token: &str| {
        http.post(endpoint(cloud_base_url, path))
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
            .body(body.clone())
    };
    let (response, rotated) =
        send_with_auth_refresh(cloud_base_url, access_token, refresh_token, build, None).await?;
    Ok((decode_msgpack_typed(response).await?, rotated))
}

/// A `GET` under the rules of every read ([`reads`]): `server_busy` waited out, and
/// the body given the server's deadline.
pub(super) async fn get_msgpack_with_auth_refresh<T>(
    cloud_base_url: &str,
    path: &str,
    access_token: &str,
    refresh_token: Option<&str>,
) -> anyhow::Result<(T, Rotated)>
where
    T: DeserializeOwned,
{
    get_msgpack_with_auth_refresh_timed(
        cloud_base_url,
        path,
        access_token,
        refresh_token,
        ReadTiming::REAL,
    )
    .await
}

pub(super) async fn get_msgpack_with_auth_refresh_timed<T>(
    cloud_base_url: &str,
    path: &str,
    access_token: &str,
    refresh_token: Option<&str>,
    timing: ReadTiming,
) -> anyhow::Result<(T, Rotated)>
where
    T: DeserializeOwned,
{
    let build = |http: &Client, token: &str| {
        http.get(endpoint(cloud_base_url, path))
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
    };
    let (response, rotated) =
        send_with_auth_refresh(cloud_base_url, access_token, refresh_token, build, Some(&timing))
            .await?;
    let body = reads::read_body(response, &timing).await?;
    Ok((decode_msgpack_bytes(&body)?, rotated))
}

pub(super) async fn delete_msgpack_with_auth_refresh<T>(
    cloud_base_url: &str,
    path: &str,
    access_token: &str,
    refresh_token: Option<&str>,
) -> anyhow::Result<(T, Rotated)>
where
    T: DeserializeOwned,
{
    let build = |http: &Client, token: &str| {
        http.delete(endpoint(cloud_base_url, path))
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
    };
    let (response, rotated) =
        send_with_auth_refresh(cloud_base_url, access_token, refresh_token, build, None).await?;
    Ok((decode_msgpack_typed(response).await?, rotated))
}

/// The whole of one key rotation once its first body is built: its sends, waits, any
/// rebuild and the check that ends it.
pub(super) const ROTATION_TOTAL_BUDGET_SECS: u32 = 15 * 60;
/// A rotation body is given 90 s, one more second for each 125 000 bytes, at most 600 s.
const ROTATION_BASE_TIMEOUT_SECS: u32 = 90;
const ROTATION_BYTES_PER_SECOND: usize = 125_000;
const ROTATION_MAX_TIMEOUT_SECS: u32 = 600;
/// The shortest pause before a rotation body is sent again.
const ROTATION_MIN_PAUSE_SECS: u32 = 5;
/// One body goes out at most this often, and at most twice after a timeout.
const ROTATION_MAX_SENDS: u32 = 3;
const ROTATION_MAX_TIMED_OUT_SENDS: u32 = 2;
/// An error body, and the answer of a rotation, are read only this far: Kamori's
/// answer to a rotation is two fields.
const ROTATION_MAX_ERROR_BODY: usize = 64 * 1024;

/// The rules of a key rotation. Every length is counted in `second`, which tests
/// shorten to milliseconds; `total` is the whole operation; `bounds` are what one
/// rotation may carry, which tests make smaller.
#[derive(Clone, Copy, Debug)]
pub(super) struct RotationTiming {
    pub(super) second: Duration,
    pub(super) total: Duration,
    pub(super) bounds: crate::rotation_bounds::RotationBounds,
}

impl RotationTiming {
    pub(super) const REAL: Self = Self {
        second: Duration::from_secs(1),
        total: Duration::from_secs(ROTATION_TOTAL_BUDGET_SECS as u64),
        bounds: crate::rotation_bounds::RotationBounds::SERVER,
    };

    /// How long one send of a body of `body_len` bytes may take.
    fn timeout(&self, body_len: usize) -> Duration {
        let seconds = (body_len / ROTATION_BYTES_PER_SECOND)
            .saturating_add(ROTATION_BASE_TIMEOUT_SECS as usize)
            .min(ROTATION_MAX_TIMEOUT_SECS as usize);
        self.second * seconds as u32
    }

    /// The pause before a body is sent again: what `Retry-After` asks, at least 5 s.
    fn pause(&self, retry_after: Option<u32>) -> Duration {
        self.second * retry_after.unwrap_or(0).max(ROTATION_MIN_PAUSE_SECS)
    }
}

/// How long one send of a rotation body of `body_len` bytes may take: 90 s and a second
/// for each 125 000 bytes, at most 600 s. [`RotationTiming::REAL`] applies it.
#[cfg(test)]
pub(super) fn rotation_timeout(body_len: usize) -> Duration {
    RotationTiming::REAL.timeout(body_len)
}

/// The rules of a rotation and the moment its whole budget ends. It starts when the
/// first body is built: a long build does not eat the time of the sends.
pub(super) struct RotationClock {
    pub(super) timing: RotationTiming,
    deadline: std::time::Instant,
}

// The FRB surface runs only natively, where the monotonic clock is there.
#[allow(clippy::disallowed_methods)]
impl RotationClock {
    pub(super) fn start(timing: RotationTiming) -> Self {
        Self {
            timing,
            deadline: std::time::Instant::now() + timing.total,
        }
    }

    pub(super) fn remaining(&self) -> Duration {
        self.deadline
            .saturating_duration_since(std::time::Instant::now())
    }
}

/// Why a rotation body was not answered with success.
#[derive(Debug)]
pub(super) enum RotationFailure {
    /// No answer said whether the server made the change: the sends or the budget ran
    /// out on timeouts, lost connections or a busy server.
    Unconfirmed,
    /// The body was never sent: what was left of the budget could not hold one send.
    /// The server has nothing of it.
    NotStarted,
    /// Kamori refused it; `code` tells why.
    Refused { status: u16, code: String },
    /// Nothing can be sent: the session ended or a token could not be refreshed.
    Failed(String),
}

/// What one send of a rotation body came to.
enum RotationSend<T> {
    Done(T),
    TimedOut,
    /// Worth sending again after the pause the server asked for, if any.
    Again(Option<u32>),
    Unauthorized,
    Refused { status: u16, code: String },
}

/// Sends one rotation body, the same bytes every time, until the server answers it.
/// After a timeout or a 408 it is sent once more; after a lost connection, a 5xx (a
/// `server_busy` may cut the body short) or a `rate_limited`, after `Retry-After`, at
/// least 5 s. At most three sends, each only when what is left of the clock holds its
/// whole time: a send cut short might still be taken, and is not started. A 409, a 429
/// other than `rate_limited` and any other Kamori 4xx are never sent again.
pub(super) async fn post_rotation<T: DeserializeOwned>(
    cloud_base_url: &str,
    access_token: &mut String,
    path: &str,
    body: Vec<u8>,
    clock: &RotationClock,
) -> Result<T, RotationFailure> {
    let http = mobile_http_client().map_err(RotationFailure::Failed)?;
    let timeout = clock.timing.timeout(body.len());
    let mut sends = 0;
    let mut timed_out = 0;
    loop {
        if sends == ROTATION_MAX_SENDS || clock.remaining() < timeout {
            return Err(if sends == 0 {
                RotationFailure::NotStarted
            } else {
                RotationFailure::Unconfirmed
            });
        }
        sends += 1;
        let request = http
            .post(endpoint(cloud_base_url, path))
            .bearer_auth(access_token.as_str())
            .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
            .timeout(timeout)
            .body(body.clone());
        let pause = match send_rotation_once(request).await {
            RotationSend::Done(answer) => return Ok(answer),
            RotationSend::Refused { status, code } => {
                return Err(RotationFailure::Refused { status, code });
            }
            RotationSend::TimedOut => {
                timed_out += 1;
                if timed_out == ROTATION_MAX_TIMED_OUT_SENDS {
                    return Err(RotationFailure::Unconfirmed);
                }
                Duration::ZERO
            }
            RotationSend::Again(retry_after) => clock.timing.pause(retry_after),
            RotationSend::Unauthorized => {
                *access_token = refreshed_access_token(cloud_base_url)
                    .await
                    .map_err(RotationFailure::Failed)?;
                Duration::ZERO
            }
        };
        // The next send would not be started: no need to wait for it.
        if pause.saturating_add(timeout) > clock.remaining() {
            return Err(RotationFailure::Unconfirmed);
        }
        crate::local_bridge_runner::rt::sleep(pause).await;
    }
}

async fn send_rotation_once<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> RotationSend<T> {
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => return RotationSend::TimedOut,
        Err(_) => return RotationSend::Again(None),
    };
    let status = response.status();
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u32>().ok());
    if status.is_success() {
        return match read_capped(response, ROTATION_MAX_ERROR_BODY).await {
            Ok(Some(bytes)) => {
                let mut deserializer =
                    rmp_serde::Deserializer::new(bytes.as_slice()).with_human_readable();
                match T::deserialize(&mut deserializer) {
                    Ok(answer) => RotationSend::Done(answer),
                    // Not Kamori's answer: a proxy's page says nothing about the change.
                    Err(_) => RotationSend::Again(None),
                }
            }
            // Longer than Kamori's answer can be: not Kamori's.
            Ok(None) => RotationSend::Again(None),
            Err(error) if error.is_timeout() => RotationSend::TimedOut,
            Err(_) => RotationSend::Again(None),
        };
    }
    if status == reqwest::StatusCode::REQUEST_TIMEOUT {
        return RotationSend::TimedOut;
    }
    let code = read_rotation_error_code(response).await;
    match (status.as_u16(), code) {
        (401, Some(_)) => RotationSend::Unauthorized,
        (429, Some(code)) if code == "rate_limited" => RotationSend::Again(retry_after),
        (500..=599, _) => RotationSend::Again(retry_after),
        (status @ 400..=499, Some(code)) => RotationSend::Refused { status, code },
        // A refusal without Kamori's body is a proxy's: it says nothing about the change.
        _ => RotationSend::Again(retry_after),
    }
}

/// The code of a Kamori error body, which carries `code`, `message` and `request_id`.
async fn read_rotation_error_code(response: reqwest::Response) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct KamoriError {
        code: String,
        #[allow(dead_code)]
        message: String,
        #[allow(dead_code)]
        request_id: String,
    }
    let body = read_capped(response, ROTATION_MAX_ERROR_BODY).await.ok()??;
    rmp_serde::from_slice::<KamoriError>(&body)
        .ok()
        .map(|error| error.code)
        .filter(|code| crate::local_bridge_runner::cloud::is_kamori_code(code))
}

/// The body of an answer, or `None` when it is longer than `cap`: no more than `cap`
/// bytes are ever held.
async fn read_capped(
    mut response: reqwest::Response,
    cap: usize,
) -> Result<Option<Vec<u8>>, reqwest::Error> {
    if response.content_length().is_some_and(|length| length > cap as u64) {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > cap {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// A new access token from the stored refresh token, which is replaced with it. Without
/// a refresh token, the configured access token.
pub(super) async fn refreshed_access_token(cloud_base_url: &str) -> Result<String, String> {
    let refresh_token = super::state::MOBILE_REFRESH_TOKEN.lock().await.clone();
    let Some(refresh_token) = refresh_token else {
        return super::state::MOBILE_BRIDGE_RUNTIME
            .lock()
            .await
            .last_config
            .as_ref()
            .map(|config| config.access_token.clone())
            .ok_or_else(|| "mobile sync has not been configured yet".to_string());
    };
    let http = mobile_http_client()?;
    let (access_token, _) = rotate_tokens(&http, cloud_base_url, &refresh_token)
        .await
        .map_err(ui_error)?;
    Ok(access_token)
}

fn mobile_http_client_builder() -> reqwest::ClientBuilder {
    crate::native_http::client_builder()
        .connect_timeout(Duration::from_secs(MOBILE_HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(MOBILE_HTTP_REQUEST_TIMEOUT_SECS))
}

#[cfg(test)]
mod tls_tests {
    #[tokio::test]
    async fn mobile_factory_verifies_synthetic_ca_and_hostname() {
        crate::native_http::tests::assert_https_policy(super::mobile_http_client_builder).await;
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;
    use crate::local_bridge_runner::cloud::test_server::{Reply, Server};

    async fn lease() -> crate::frb_generated::RustOpaque<super::super::MobileSessionLease> {
        let lease = super::super::mobile_new_session_lease();
        super::super::mobile_acquire_session_lease(lease.clone()).await;
        lease
    }

    type Answer = std::collections::BTreeMap<String, serde_json::Value>;

    fn html() -> Reply {
        Reply::new(200, "text/html", b"<html>wifi</html>".to_vec())
    }

    #[tokio::test]
    async fn direct_transport_treats_a_foreign_answer_as_temporary() {
        let _lease = lease().await;
        let server = Server::start(|request| match request.path.as_str() {
            "/auth/refresh" => html(),
            "/portal" => html(),
            _ => Reply::kamori_error(401, "unauthenticated"),
        });
        let get = get_msgpack_with_auth_refresh::<Answer>(
            &server.endpoint, "/portal", "A0", None,
        )
        .await
        .unwrap_err();
        let post = post_msgpack_with_auth_refresh::<Answer>(
            &server.endpoint, "/portal", vec![1], "A0", None,
        )
        .await
        .unwrap_err();
        for error in [get, post] {
            assert!(matches!(
                error.downcast_ref::<CloudError>(),
                Some(CloudError::Unavailable)
            ));
        }

        // A portal answering the refresh must not consume or change the rotation.
        super::super::state::set_mobile_refresh_token(Some("T0".into())).await;
        let attempt = super::super::state::mobile_refresh_rotation_request_id("T0").await.unwrap();
        let error = get_msgpack_with_auth_refresh::<Answer>(
            &server.endpoint, "/spaces", "A0", Some("T0"),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<CloudError>(),
            Some(CloudError::Unavailable)
        ));
        assert_eq!(server.count("/auth/refresh"), 1);
        assert_eq!(
            super::super::state::MOBILE_REFRESH_TOKEN.lock().await.as_deref(),
            Some("T0")
        );
        assert_eq!(
            super::super::state::mobile_refresh_rotation_request_id("T0").await.unwrap(),
            attempt
        );
        super::super::state::set_mobile_refresh_token(None).await;
    }

    /// The refusal is about the refresh, not about what the caller asked for.
    #[tokio::test]
    async fn direct_transport_treats_a_refused_refresh_as_temporary() {
        let _lease = lease().await;
        for (status, code) in [(400, "invalid_request"), (403, "forbidden")] {
            let server = Server::start(move |request| match request.path.as_str() {
                "/auth/refresh" => Reply::kamori_error(status, code),
                _ => Reply::kamori_error(401, "unauthenticated"),
            });
            super::super::state::set_mobile_refresh_token(Some("T0".into())).await;
            let attempt = super::super::state::mobile_refresh_rotation_request_id("T0").await.unwrap();
            let get = get_msgpack_with_auth_refresh::<Answer>(
                &server.endpoint, "/spaces", "A0", Some("T0"),
            )
            .await
            .unwrap_err();
            let post = post_msgpack_with_auth_refresh::<Answer>(
                &server.endpoint, "/devices", vec![1], "A0", Some("T0"),
            )
            .await
            .unwrap_err();
            for error in [get, post] {
                assert!(
                    matches!(
                        error.downcast_ref::<CloudError>(),
                        Some(CloudError::Unavailable)
                    ),
                    "{status}: {error:?}"
                );
            }
            assert_eq!(server.count("/auth/refresh"), 2);
            assert_eq!(
                super::super::state::MOBILE_REFRESH_TOKEN.lock().await.as_deref(),
                Some("T0")
            );
            assert_eq!(
                super::super::state::mobile_refresh_rotation_request_id("T0").await.unwrap(),
                attempt
            );
            super::super::state::set_mobile_refresh_token(None).await;
        }
    }

    #[tokio::test]
    async fn direct_transport_tells_a_refused_connection_from_a_server_answer() {
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let error = get_msgpack_with_auth_refresh::<Answer>(&closed, "/spaces", "A0", None)
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<CloudError>(),
            Some(CloudError::Offline)
        ));
        assert!(!format!("{error}").contains("127.0.0.1"), "{error}");
    }

    #[tokio::test]
    async fn direct_transport_reads_the_error_code_like_the_sync_client() {
        let server = Server::start(|request| match request.path.as_str() {
            "/refused" => Reply::kamori_error(403, "space_trashed"),
            "/portal" => Reply::new(403, "text/html", b"<html>wifi</html>".to_vec()),
            _ => Reply::kamori_error(401, "unauthenticated"),
        });
        let get = |path: &'static str| {
            get_msgpack_with_auth_refresh::<Answer>(&server.endpoint, path, "A0", None)
        };
        let refused = get("/refused").await.unwrap_err();
        assert!(refused.to_string().contains("403 Forbidden"), "{refused}");
        assert!(matches!(
            refused.downcast_ref::<CloudError>(),
            Some(CloudError::Refused { status: 403, code }) if code == "space_trashed"
        ));
        let portal = get("/portal").await.unwrap_err();
        assert!(matches!(
            portal.downcast_ref::<CloudError>(),
            Some(CloudError::Unavailable)
        ));
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod rotation_tests {
    use super::*;
    use crate::local_bridge_runner::cloud::test_server::{Reply, Server};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    type Answer = std::collections::BTreeMap<String, serde_json::Value>;

    /// One "second" of the rules is 10 ms here.
    const UNIT: Duration = Duration::from_millis(10);

    fn clock() -> RotationClock {
        RotationClock::start(RotationTiming {
            second: UNIT,
            total: UNIT * 900,
            ..RotationTiming::REAL
        })
    }

    fn rotated() -> Reply {
        Reply::msgpack(200, &serde_json::json!({"rotated": true, "key_epoch": 2}))
    }

    /// Each body a server got, with the moment it arrived.
    type Arrivals = Arc<Mutex<Vec<(Instant, Vec<u8>)>>>;

    /// A server that answers the n-th send with `replies[n]`, the last one after that,
    /// and keeps each body with the moment it arrived.
    fn scripted(replies: Vec<Reply>) -> (Server, Arrivals) {
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let seen = bodies.clone();
        let replies = Mutex::new(replies.into_iter().collect::<std::collections::VecDeque<_>>());
        let server = Server::start(move |request| {
            seen.lock().unwrap().push((Instant::now(), request.body.clone()));
            let mut replies = replies.lock().unwrap();
            if replies.len() > 1 {
                replies.pop_front().unwrap()
            } else {
                replies.front().unwrap().clone()
            }
        });
        (server, bodies)
    }

    async fn post(
        server: &Server,
        clock: &RotationClock,
    ) -> Result<Answer, RotationFailure> {
        let mut token = "A1".to_string();
        post_rotation(&server.endpoint, &mut token, "/spaces/s/rotate-key", vec![7; 300], clock)
            .await
    }

    fn busy(retry_after: &str) -> Reply {
        Reply::kamori_error(503, "server_busy").header("Retry-After", retry_after)
    }

    #[test]
    fn rotation_timeout_grows_with_the_body() {
        assert_eq!(rotation_timeout(0), Duration::from_secs(90));
        assert_eq!(rotation_timeout(29_000_000), Duration::from_secs(322));
        assert_eq!(rotation_timeout(100_000_000), Duration::from_secs(600));
        assert_eq!(
            RotationTiming::REAL.total,
            Duration::from_secs(15 * 60),
            "ROTATION_TOTAL_BUDGET"
        );
    }

    #[tokio::test]
    async fn a_timed_out_rotation_is_retried_once() {
        // Silent for longer than the 90 "seconds" a small body gets.
        let (server, bodies) = scripted(vec![rotated().delayed(UNIT * 150)]);
        let error = post(&server, &clock()).await.unwrap_err();
        assert!(matches!(error, RotationFailure::Unconfirmed), "{error:?}");
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0].1, bodies[1].1);
    }

    #[tokio::test]
    async fn a_request_timeout_counts_as_a_timed_out_send() {
        let (server, bodies) = scripted(vec![Reply::kamori_error(408, "request_timeout")]);
        let error = post(&server, &clock()).await.unwrap_err();
        assert!(matches!(error, RotationFailure::Unconfirmed), "{error:?}");
        assert_eq!(bodies.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn rotation_retries_after_server_busy() {
        let (server, bodies) = scripted(vec![busy("5"), rotated()]);
        let answer = post(&server, &clock()).await.unwrap();
        assert_eq!(answer["key_epoch"], 2);
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0].1, bodies[1].1);
    }

    #[tokio::test]
    async fn rotation_waits_at_least_five_seconds_after_server_busy() {
        let (server, bodies) = scripted(vec![busy("1"), rotated()]);
        post(&server, &clock()).await.unwrap();
        let bodies = bodies.lock().unwrap();
        let pause = bodies[1].0 - bodies[0].0;
        assert!(pause >= UNIT * 5, "{pause:?}");
    }

    #[tokio::test]
    async fn rotation_does_not_retry_a_conflict() {
        let (server, bodies) = scripted(vec![Reply::kamori_error(409, "conflict")]);
        let error = post(&server, &clock()).await.unwrap_err();
        assert!(
            matches!(&error, RotationFailure::Refused { status: 409, code } if code == "conflict"),
            "{error:?}"
        );
        assert_eq!(bodies.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn rotation_does_not_retry_quota_exceeded() {
        for code in ["quota_exceeded", "removal_too_large"] {
            let (server, bodies) = scripted(vec![Reply::kamori_error(429, code)]);
            let error = post(&server, &clock()).await.unwrap_err();
            assert!(
                matches!(&error, RotationFailure::Refused { status: 429, code: got } if got == code),
                "{error:?}"
            );
            assert_eq!(bodies.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn rotation_retries_rate_limited() {
        let limited = Reply::kamori_error(429, "rate_limited").header("Retry-After", "60");
        let (server, bodies) = scripted(vec![limited, rotated()]);
        post(&server, &clock()).await.unwrap();
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[1].0 - bodies[0].0 >= UNIT * 60);
    }

    #[tokio::test]
    async fn a_rotation_sends_its_body_at_most_three_times() {
        let (server, bodies) = scripted(vec![busy("5")]);
        let error = post(&server, &clock()).await.unwrap_err();
        assert!(matches!(error, RotationFailure::Unconfirmed), "{error:?}");
        assert_eq!(bodies.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn a_proxy_answer_is_sent_again() {
        let proxy = Reply::new(502, "text/html", b"<html>bad gateway</html>".to_vec());
        let (server, bodies) = scripted(vec![proxy, rotated()]);
        post(&server, &clock()).await.unwrap();
        assert_eq!(bodies.lock().unwrap().len(), 2);
    }

    /// Kamori's answer to a rotation is two fields: one longer than 64 KiB is not its
    /// answer, and is not held. It says nothing about the change.
    #[tokio::test]
    async fn an_answer_longer_than_kamoris_is_not_taken() {
        let filler = serde_bytes::ByteBuf::from(vec![7; 64 * 1024]);
        let long = serde_json::json!({"rotated": true, "key_epoch": 2, "filler": filler});
        for reply in [Reply::msgpack(200, &long), Reply::msgpack(200, &long).unframed()] {
            let (server, bodies) = scripted(vec![reply, rotated()]);
            post(&server, &clock()).await.unwrap();
            assert_eq!(bodies.lock().unwrap().len(), 2);
        }
    }

    #[tokio::test]
    async fn a_rotation_stops_at_the_total_budget() {
        // 90 "seconds" for the body and 120 in all: after one timed-out send the 30
        // left cannot hold another.
        let clock = RotationClock::start(RotationTiming {
            second: UNIT,
            total: UNIT * 120,
            ..RotationTiming::REAL
        });
        let (server, bodies) = scripted(vec![rotated().delayed(UNIT * 200)]);
        let started = Instant::now();
        let error = post(&server, &clock).await.unwrap_err();
        assert!(matches!(error, RotationFailure::Unconfirmed), "{error:?}");
        assert!(started.elapsed() < UNIT * 120, "{:?}", started.elapsed());
        assert_eq!(bodies.lock().unwrap().len(), 1);
        // And a pause that would end past it is not waited out.
        let clock = RotationClock::start(RotationTiming {
            second: UNIT,
            total: UNIT * 100,
            ..RotationTiming::REAL
        });
        let (server, bodies) = scripted(vec![busy("60"), rotated()]);
        let started = Instant::now();
        assert!(matches!(
            post(&server, &clock).await.unwrap_err(),
            RotationFailure::Unconfirmed
        ));
        assert!(started.elapsed() < UNIT * 60);
        assert_eq!(bodies.lock().unwrap().len(), 1);
    }

    /// A send that the rest of the budget could cut short is not started: cut, it
    /// might still be taken, and the rotation would end unconfirmed.
    #[tokio::test]
    async fn a_send_with_too_little_time_left_is_not_started() {
        // 90 "seconds" for the body, only 30 left: nothing goes out, and that is known.
        let clock = RotationClock::start(RotationTiming {
            second: UNIT,
            total: UNIT * 30,
            ..RotationTiming::REAL
        });
        let (server, bodies) = scripted(vec![rotated()]);
        let error = post(&server, &clock).await.unwrap_err();
        assert!(matches!(error, RotationFailure::NotStarted), "{error:?}");
        assert!(bodies.lock().unwrap().is_empty());
        // After a busy server's pause of 20, the 80 or so left cannot hold the 90 a
        // send needs: it is neither waited for nor started.
        let clock = RotationClock::start(RotationTiming {
            second: UNIT,
            total: UNIT * 100,
            ..RotationTiming::REAL
        });
        let (server, bodies) = scripted(vec![busy("20"), rotated()]);
        let started = Instant::now();
        let error = post(&server, &clock).await.unwrap_err();
        assert!(matches!(error, RotationFailure::Unconfirmed), "{error:?}");
        assert!(started.elapsed() < UNIT * 20, "{:?}", started.elapsed());
        assert_eq!(bodies.lock().unwrap().len(), 1);
    }
}

/// The phone's own reads follow the sync's rules (`local_bridge_runner::reads`).
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod read_tests {
    use super::*;
    use crate::local_bridge_runner::{
        cloud::test_server::{Reply, Server},
        reads::{ReadCut, ReadTiming},
    };
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    type Answer = std::collections::BTreeMap<String, serde_json::Value>;

    const UNIT: Duration = Duration::from_millis(10);

    fn timing() -> ReadTiming {
        ReadTiming::new(UNIT, || 0.0)
    }

    fn scripted(replies: Vec<Reply>) -> (Server, Arc<Mutex<Vec<Instant>>>) {
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        let seen = arrivals.clone();
        let replies = Mutex::new(std::collections::VecDeque::from(replies));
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

    async fn get(server: &Server) -> anyhow::Result<Answer> {
        get_msgpack_with_auth_refresh_timed::<Answer>(
            &server.endpoint,
            "/spaces",
            "A0",
            None,
            timing(),
        )
        .await
        .map(|(answer, _)| answer)
    }

    fn busy() -> Reply {
        Reply::kamori_error(503, "server_busy").header("Retry-After", "1")
    }

    fn spaces() -> Reply {
        Reply::msgpack(200, &serde_json::json!({"spaces": []}))
    }

    fn large() -> Reply {
        let filler = serde_bytes::ByteBuf::from(vec![7; 40_000]);
        Reply::new(
            200,
            "application/msgpack",
            rmp_serde::to_vec_named(&serde_json::json!({"spaces": [], "filler": filler})).unwrap(),
        )
    }

    #[tokio::test]
    async fn direct_transport_waits_out_a_busy_read() {
        let (server, arrivals) = scripted(vec![busy(), spaces()]);
        get(&server).await.unwrap();
        let arrivals = arrivals.lock().unwrap().clone();
        assert_eq!(arrivals.len(), 2);
        assert!(arrivals[1] - arrivals[0] >= UNIT * 5);

        let (server, arrivals) = scripted(vec![busy()]);
        let error = get(&server).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<CloudError>(),
            Some(CloudError::Unavailable)
        ));
        assert_eq!(arrivals.lock().unwrap().len(), 3);

        let proxy = Reply::new(503, "text/html", b"<html>busy</html>".to_vec());
        let (server, arrivals) = scripted(vec![proxy]);
        get(&server).await.unwrap_err();
        assert_eq!(arrivals.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn direct_transport_gives_a_read_the_servers_deadline() {
        let (server, _) = scripted(vec![large().paced(4_000, UNIT * 3)]);
        let started = Instant::now();
        get(&server).await.unwrap();
        assert!(started.elapsed() >= UNIT * 25);

        let (server, _) = scripted(vec![large().paced(21_000, UNIT * 80)]);
        let error = get(&server).await.unwrap_err();
        assert!(error.downcast_ref::<ReadCut>().is_some(), "{error:?}");
    }
}
