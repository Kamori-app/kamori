//! Admission control for authenticated endpoints with large request bodies,
//! and read deadlines for every request body.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_http::timeout::{DeadlineBody, TimeoutBody};
use uuid::Uuid;

use crate::{
    features::common::{
        AdmittedSession, ErrorResponse, MsgPack, authorize_principal, payload_too_large,
        server_busy, with_retry_after,
    },
    platform::{inflight::ShareRefusal, state::AppState},
};

const BYTE_PERMIT_SIZE: u64 = 64 * 1024;

fn is_large_protected_request(method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    path == "/operations"
        || (path.starts_with("/spaces/") && path.ends_with("/blobs"))
        || is_rotation(path)
        || is_log_v2_write(path)
}

/// Key rotations: `rotate-key` and the member revocation that rotates.
fn is_rotation(path: &str) -> bool {
    path.starts_with("/spaces/") && (path.ends_with("/rotate-key") || path.ends_with("/revoke"))
}

/// The two large writes of the v2 log, which only a stand server has.
#[cfg(feature = "log-v2")]
fn is_log_v2_write(path: &str) -> bool {
    path.starts_with("/v2/spaces/") && (path.ends_with("/entries") || path.ends_with("/packages"))
}

#[cfg(not(feature = "log-v2"))]
fn is_log_v2_write(_path: &str) -> bool {
    false
}

/// The body limit of a large route (`is_large_protected_request`), the same
/// constant its router passes to `DefaultBodyLimit`.
fn route_body_limit(path: &str) -> u64 {
    #[cfg(feature = "log-v2")]
    if is_log_v2_write(path) {
        return crate::features::log_v2::router::LOG_V2_BODY_LIMIT as u64;
    }
    let limit = if is_rotation(path) {
        crate::features::spaces::router::ROTATION_BODY_LIMIT
    } else if path == "/operations" {
        crate::features::operations::router::APPEND_BODY_LIMIT
    } else {
        crate::features::cas::router::UPLOAD_BODY_LIMIT
    };
    limit as u64
}

/// The largest body any large route accepts.
pub(crate) fn largest_request_body() -> u64 {
    [
        crate::features::spaces::router::ROTATION_BODY_LIMIT,
        crate::features::operations::router::APPEND_BODY_LIMIT,
        crate::features::cas::router::UPLOAD_BODY_LIMIT,
        #[cfg(feature = "log-v2")]
        crate::features::log_v2::router::LOG_V2_BODY_LIMIT,
    ]
    .into_iter()
    .max()
    .unwrap_or_default() as u64
}

/// A refusal for a budget in use: 503 `server_busy` with `Retry-After`.
fn busy(message: &'static str) -> Response {
    with_retry_after(server_busy(message))
}

impl ShareRefusal {
    fn large_request_message(self) -> &'static str {
        match self {
            ShareRefusal::Session => "this session has too many large requests in flight",
            ShareRefusal::Account => "this account has too many large requests in flight",
            ShareRefusal::AccountBytes => {
                "this account's share of the request body budget is in use"
            }
        }
    }
}

fn rejection(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    (status, MsgPack(ErrorResponse::new(code, message))).into_response()
}

/// Bounds a request body: `idle` between two parts and `total` for all of it,
/// counted from now. Either answers 408 through `MsgPack`.
fn with_body_deadline(request: Request, idle: Duration, total: Duration) -> Request {
    request.map(|body| Body::new(DeadlineBody::new(total, TimeoutBody::new(idle, body))))
}

/// Marks a session as having a key rotation in flight until dropped.
struct SessionMark {
    sessions: Arc<Mutex<HashSet<Uuid>>>,
    session_id: Uuid,
}

impl SessionMark {
    fn take(sessions: &Arc<Mutex<HashSet<Uuid>>>, session_id: Uuid) -> Option<Self> {
        let inserted = sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(session_id);
        inserted.then(|| Self {
            sessions: sessions.clone(),
            session_id,
        })
    }
}

impl Drop for SessionMark {
    fn drop(&mut self) {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.session_id);
    }
}

/// How long a rotation whose body has arrived waits for a slot before it is
/// answered `server_busy`.
const ROTATION_SLOT_WAIT: Duration = Duration::from_secs(10);

/// One of the process's rotation slots, held by a rotation from the end of
/// its body until its last part ends: the request, or a blocking job of it
/// that outlives the request after a timeout or a dropped connection. The
/// session's mark goes with it.
struct RotationSlot {
    _permit: OwnedSemaphorePermit,
    _session: SessionMark,
}

/// A shared hold on a rotation slot; the slot is freed when the last clone
/// is dropped.
#[derive(Clone)]
pub struct RotationPermit {
    _slot: Arc<RotationSlot>,
}

/// Takes a rotation slot for `session_id`: one rotation per session, refused
/// at once, and at most `slots` per process, waited for up to `wait`. Past
/// either the answer is 503 `server_busy` with `Retry-After`.
async fn acquire_rotation_slot(
    slots: &Arc<Semaphore>,
    sessions: &Arc<Mutex<HashSet<Uuid>>>,
    session_id: Uuid,
    wait: Duration,
) -> Result<RotationPermit, Response> {
    let Some(session) = SessionMark::take(sessions, session_id) else {
        return Err(busy(
            "a key rotation of this session is already in progress",
        ));
    };
    let Ok(Ok(permit)) = tokio::time::timeout(wait, slots.clone().acquire_owned()).await else {
        return Err(busy("key rotation concurrency limit reached"));
    };
    Ok(RotationPermit {
        _slot: Arc::new(RotationSlot {
            _permit: permit,
            _session: session,
        }),
    })
}

/// Takes the rotation slot of an admitted rotation whose body has been read,
/// before its database work: a slow body holds only its share of the request
/// budget, never one of the `KAMORI_MAX_CONCURRENT_ROTATIONS` slots.
pub(crate) async fn take_rotation_slot(
    state: &AppState,
    admitted: &AdmittedSession,
) -> Result<RotationPermit, Response> {
    acquire_rotation_slot(
        &state.rotation_semaphore,
        &state.active_rotation_sessions,
        admitted.session_id,
        ROTATION_SLOT_WAIT,
    )
    .await
}

pub async fn enforce(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let timeouts = state.config.body_timeouts;
    if !is_large_protected_request(request.method(), request.uri().path()) {
        let request = with_body_deadline(request, timeouts.idle, timeouts.small_total);
        return next.run(request).await;
    }
    // Admission: the access token and the session are checked once, before
    // the body. After the body, the handler re-checks the session in the
    // database but not the token's expiry (C53).
    let principal = match authorize_principal(&state, request.headers()).await {
        Ok(principal) => principal,
        Err(error) => return error.into_response(),
    };
    let Some(content_length) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return rejection(
            StatusCode::LENGTH_REQUIRED,
            "length_required",
            "Content-Length is required for this endpoint",
        );
    };
    // A declared length above the route's own limit would be refused by the
    // body reader anyway; refusing it here keeps it from taking a rotation
    // slot, the byte budget and a long body deadline first.
    if content_length > route_body_limit(request.uri().path()) {
        return payload_too_large("request body exceeds this endpoint's limit").into_response();
    }
    if content_length > state.config.max_inflight_request_bytes {
        return rejection(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "request exceeds the process body budget",
        );
    }
    // One session's and one account's shares before the process's budgets,
    // so that no principal can take all of them.
    let _share = match state.large_request_shares.take(
        principal.session_id,
        principal.user_id,
        content_length,
    ) {
        Ok(share) => share,
        Err(refusal) => return busy(refusal.large_request_message()),
    };
    let Ok(_request_permit) = state.large_request_semaphore.clone().try_acquire_owned() else {
        return busy("large request concurrency limit reached");
    };
    let permits = content_length.div_ceil(BYTE_PERMIT_SIZE).max(1);
    let Ok(permits) = u32::try_from(permits) else {
        return rejection(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "request is too large",
        );
    };
    let Ok(_byte_permits) = state
        .request_byte_semaphore
        .clone()
        .try_acquire_many_owned(permits)
    else {
        return busy("request body memory budget is exhausted");
    };
    let mut request = request;
    request
        .extensions_mut()
        .insert(AdmittedSession::from(&principal));
    // The body's deadline counts from admission and follows the declared
    // length: a small body gets the small routes' deadline.
    let request = with_body_deadline(
        request,
        timeouts.idle,
        timeouts.request_deadline(content_length),
    );
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy_message(refusal: Response) -> (StatusCode, Option<String>) {
        (
            refusal.status(),
            refusal
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        )
    }

    #[tokio::test]
    async fn a_rotation_waits_for_a_slot_at_most_its_bound() {
        let slots = Arc::new(Semaphore::new(1));
        let sessions = Arc::new(Mutex::new(HashSet::new()));
        let first = Uuid::new_v4();
        let held = acquire_rotation_slot(&slots, &sessions, first, Duration::from_millis(50))
            .await
            .unwrap();

        // The same session is refused at once, without waiting.
        let started = tokio::time::Instant::now();
        let same = acquire_rotation_slot(&slots, &sessions, first, Duration::from_secs(5))
            .await
            .err()
            .expect("one rotation per session");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            busy_message(same),
            (StatusCode::SERVICE_UNAVAILABLE, Some("5".to_string()))
        );

        // Another session waits for the bound, then is busy and unmarked.
        let second = Uuid::new_v4();
        let started = tokio::time::Instant::now();
        let refused = acquire_rotation_slot(&slots, &sessions, second, Duration::from_millis(200))
            .await
            .err()
            .expect("no slot within the bound");
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert_eq!(
            busy_message(refused),
            (StatusCode::SERVICE_UNAVAILABLE, Some("5".to_string()))
        );
        assert!(!sessions.lock().unwrap().contains(&second));

        // A slot freed during the wait is taken.
        let waiter = tokio::spawn({
            let (slots, sessions) = (slots.clone(), sessions.clone());
            async move {
                acquire_rotation_slot(&slots, &sessions, second, Duration::from_secs(5))
                    .await
                    .is_ok()
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(held);
        assert!(waiter.await.unwrap(), "a freed slot is taken by the waiter");
        assert!(!sessions.lock().unwrap().contains(&first));
    }

    #[test]
    fn only_large_authenticated_writes_are_guarded() {
        assert!(is_large_protected_request(&Method::POST, "/operations"));
        assert!(is_large_protected_request(
            &Method::POST,
            "/spaces/00000000-0000-0000-0000-000000000001/blobs"
        ));
        assert!(is_large_protected_request(
            &Method::POST,
            "/spaces/00000000-0000-0000-0000-000000000001/rotate-key"
        ));
        assert!(is_large_protected_request(
            &Method::POST,
            "/spaces/00000000-0000-0000-0000-000000000001/members/00000000-0000-0000-0000-000000000002/revoke"
        ));
        assert!(!is_large_protected_request(&Method::GET, "/operations"));
        assert!(!is_large_protected_request(
            &Method::POST,
            "/auth/signin/start"
        ));
        assert!(!is_large_protected_request(
            &Method::POST,
            "/spaces/00000000-0000-0000-0000-000000000001/blobs/not-a-route"
        ));
    }

    /// A shipped server treats the paths of the v2 log as any unknown ones.
    #[test]
    fn only_a_stand_guards_the_v2_log() {
        let stand = cfg!(feature = "log-v2");
        let space = "/v2/spaces/00000000-0000-0000-0000-000000000001";
        for write in ["entries", "packages"] {
            let path = format!("{space}/{write}");
            assert_eq!(is_large_protected_request(&Method::POST, &path), stand);
            assert!(!is_large_protected_request(&Method::GET, &path));
        }
        for small in ["packages/request", "packages/missing", "heads"] {
            let path = format!("{space}/{small}");
            assert!(!is_large_protected_request(&Method::POST, &path));
        }
    }
}
