//! HTTP/API error type and error response helpers.

use axum::{
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use super::msgpack::MsgPack;

/// Error response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// Stable machine-readable error code.
    pub code: String,
    /// Safe user-facing error message.
    pub message: String,
    /// Correlation id for server-side diagnostics.
    pub request_id: String,
    /// When it makes sense to ask again. Not in the body: `with_retry_after`
    /// sends it as `Retry-After`.
    #[serde(skip)]
    pub retry_after_seconds: Option<u64>,
}

/// Common API error shape used by handlers.
pub type ApiError = (StatusCode, MsgPack<ErrorResponse>);

impl ErrorResponse {
    pub(crate) fn new(code: &str, message: &str) -> Self {
        Self {
            code: code.to_owned(),
            message: message.to_owned(),
            request_id: uuid::Uuid::new_v4().to_string(),
            retry_after_seconds: None,
        }
    }
}

/// Builds a 400 response with a message.
pub fn bad_request(message: &str) -> ApiError {
    (
        StatusCode::BAD_REQUEST,
        MsgPack(ErrorResponse::new("invalid_request", message)),
    )
}

/// Builds a 401 response with a message.
pub fn unauthenticated(message: &str) -> ApiError {
    (
        StatusCode::UNAUTHORIZED,
        MsgPack(ErrorResponse::new("unauthenticated", message)),
    )
}

/// Builds a 403 response with a message.
pub fn unauthorized(message: &str) -> ApiError {
    (
        StatusCode::FORBIDDEN,
        MsgPack(ErrorResponse::new("forbidden", message)),
    )
}

/// Builds a 409 response with a message.
pub fn conflict(message: &str) -> ApiError {
    (
        StatusCode::CONFLICT,
        MsgPack(ErrorResponse::new("conflict", message)),
    )
}

/// Builds a 409 response for a client operation id reused with other bytes.
pub(crate) fn operation_id_conflict(message: &str) -> ApiError {
    (
        StatusCode::CONFLICT,
        MsgPack(ErrorResponse::new("operation_id_conflict", message)),
    )
}

/// Builds a 429 response for a strict storage or egress quota.
pub fn quota_exceeded(message: &str) -> ApiError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        MsgPack(ErrorResponse::new("quota_exceeded", message)),
    )
}

/// Builds a 429 response for an account that owns its limit of spaces.
pub(crate) fn space_limit_reached(message: &str) -> ApiError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        MsgPack(ErrorResponse::new("space_limit_reached", message)),
    )
}

/// Builds a 429 response for a member removal whose snapshots do not fit the
/// storage limits. The client repeats the removal without snapshots, naming
/// every stream as quarantined, which is never refused for storage.
pub(crate) fn removal_too_large(message: &str) -> ApiError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        MsgPack(ErrorResponse::new("removal_too_large", message)),
    )
}

/// Builds a 400 response for a key rotation past the bounds of one key change (too
/// many snapshots, or too much snapshot ciphertext). A removal is then repeated
/// without snapshots; an invite cannot be made in this version.
pub(crate) fn rotation_too_large(message: &str) -> ApiError {
    (
        StatusCode::BAD_REQUEST,
        MsgPack(ErrorResponse::new("rotation_too_large", message)),
    )
}

/// Builds a 408 response for a request body that did not arrive in time.
pub(crate) fn request_timeout() -> ApiError {
    (
        StatusCode::REQUEST_TIMEOUT,
        MsgPack(ErrorResponse::new(
            "request_timeout",
            "the request body did not arrive in time",
        )),
    )
}

/// Builds a 413 response for a request body over the route's limit.
pub(crate) fn payload_too_large(message: &str) -> ApiError {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        MsgPack(ErrorResponse::new("payload_too_large", message)),
    )
}

/// Builds a 404 response without revealing resources outside authorization.
pub fn not_found(message: &str) -> ApiError {
    (
        StatusCode::NOT_FOUND,
        MsgPack(ErrorResponse::new("not_found", message)),
    )
}

/// Why a space operation was refused, so clients can tell a transient
/// condition from one that needs a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpaceRefusal {
    /// The caller never belonged to the space, or it does not exist.
    NoAccess,
    MembershipEnded,
    SpaceTrashed,
    DeviceRevoked,
    ReadOnly,
    StaleEpoch,
}

/// Maps a refusal to its status and stable code. `NoAccess` keeps the write
/// message of the endpoints that existed before refusal codes.
pub(crate) fn refusal_error(refusal: SpaceRefusal) -> ApiError {
    let (status, code, message) = match refusal {
        SpaceRefusal::NoAccess => (
            StatusCode::FORBIDDEN,
            "forbidden",
            "security-space write access denied",
        ),
        SpaceRefusal::MembershipEnded => (
            StatusCode::FORBIDDEN,
            "space_membership_ended",
            "membership in this security-space has ended",
        ),
        SpaceRefusal::SpaceTrashed => (
            StatusCode::FORBIDDEN,
            "space_trashed",
            "security-space is in the trash",
        ),
        SpaceRefusal::DeviceRevoked => (
            StatusCode::FORBIDDEN,
            "device_revoked",
            "the authoring device has been revoked",
        ),
        SpaceRefusal::ReadOnly => (
            StatusCode::FORBIDDEN,
            "space_read_only",
            "security-space is read-only for this member",
        ),
        SpaceRefusal::StaleEpoch => (
            StatusCode::CONFLICT,
            "stale_key_epoch",
            "operation key epoch is stale",
        ),
    };
    (status, MsgPack(ErrorResponse::new(code, message)))
}

/// Like `refusal_error`, with the read-side message for `NoAccess`.
pub(crate) fn read_refusal_error(refusal: SpaceRefusal) -> ApiError {
    match refusal {
        SpaceRefusal::NoAccess => unauthorized("security-space read access denied"),
        other => refusal_error(other),
    }
}

/// Seconds a client waits before it repeats a request answered `server_busy`.
const SERVER_BUSY_RETRY_AFTER_SECONDS: u64 = 5;

/// Builds a 503 response for work the server cannot finish right now; the
/// client repeats the same request later.
pub(crate) fn server_busy(message: &str) -> ApiError {
    let mut response = ErrorResponse::new("server_busy", message);
    response.retry_after_seconds = Some(SERVER_BUSY_RETRY_AFTER_SECONDS);
    (StatusCode::SERVICE_UNAVAILABLE, MsgPack(response))
}

/// Maps a failed database call: a lock wait (SQLSTATE `55P03`) or a statement
/// (`57014`) that ran out of time is `server_busy`, anything else internal.
pub(crate) fn database_error(error: anyhow::Error) -> ApiError {
    let timed_out = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<sqlx::Error>(),
            Some(sqlx::Error::Database(database))
                if matches!(database.code().as_deref(), Some("55P03" | "57014"))
        )
    });
    if timed_out {
        tracing::warn!(error = %error, "database work timed out");
        server_busy("the server is busy, retry later")
    } else {
        internal_error(error)
    }
}

/// Turns an error into its response, with the `Retry-After` of one that has it:
/// `server_busy` and the refusal of too many two-factor codes.
pub(crate) fn with_retry_after(error: ApiError) -> Response {
    let retry_after = error.1.0.retry_after_seconds;
    let mut response = error.into_response();
    if let Some(seconds) = retry_after {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

/// Builds a 409 response for a cursor of another history of the v2 log: the
/// client reads the log from its beginning.
#[cfg(feature = "log-v2")]
pub fn cursor_unknown(message: &str) -> ApiError {
    (
        StatusCode::CONFLICT,
        MsgPack(ErrorResponse::new("cursor_unknown", message)),
    )
}

/// Builds a 429 response for key packages asked for again within a minute.
#[cfg(feature = "log-v2")]
pub fn package_request_too_soon(message: &str) -> ApiError {
    let mut response = ErrorResponse::new("package_request_too_soon", message);
    response.retry_after_seconds = Some(60);
    (StatusCode::TOO_MANY_REQUESTS, MsgPack(response))
}

/// Builds a 500 response from an error.
pub fn internal_error<E: std::fmt::Display>(err: E) -> ApiError {
    let response = ErrorResponse::new("internal_error", "Unexpected server error");
    tracing::error!(request_id = %response.request_id, error = %err, "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, MsgPack(response))
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, response::IntoResponse};

    use super::*;

    #[tokio::test]
    async fn api_errors_use_the_messagepack_contract() {
        let response = bad_request("invalid input").into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/msgpack")
        );
        let body = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("read response");
        let error: ErrorResponse = rmp_serde::from_slice(&body).expect("decode MessagePack");
        assert_eq!(error.code, "invalid_request");
        assert_eq!(error.message, "invalid input");
    }

    #[cfg(feature = "log-v2")]
    #[test]
    fn the_v2_log_refusals_have_their_codes() {
        let unknown = with_retry_after(cursor_unknown("read from the beginning"));
        assert_eq!(unknown.status(), StatusCode::CONFLICT);
        assert_eq!(unknown.headers().get(RETRY_AFTER), None);
        assert_eq!(cursor_unknown("").1.0.code, "cursor_unknown");

        let too_soon = with_retry_after(package_request_too_soon("asked already"));
        assert_eq!(too_soon.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            too_soon.headers().get(RETRY_AFTER),
            Some(&HeaderValue::from_static("60"))
        );
        assert_eq!(
            package_request_too_soon("").1.0.code,
            "package_request_too_soon"
        );
    }
}
