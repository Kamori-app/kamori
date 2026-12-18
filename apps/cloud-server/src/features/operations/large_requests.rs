// Large requests: admission before the body, the database re-check after it,
// body read deadlines and the rotation budget. Included by
// `operations/lock_regressions.rs` for its PostgreSQL fixtures.
use crate::features::{
    cas::dto::CasUploadRequest,
    common::{AdmittedSession, authorize_admitted},
};
use crate::platform::{config::BodyTimeouts, jwt::JwtClaims};
use axum::body::Bytes;
use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use std::{convert::Infallible, time::Instant};
use tokio::sync::oneshot;

use super::rotation_bench::{
    error_code, rotation_request_body, sleeping, snapshot_of, space_state,
};

/// The longest any request of these tests may take to be answered.
const ANSWER: Duration = Duration::from_secs(20);

/// A pool for the server under test, separate from the fixture pool.
async fn server_pool() -> PgPool {
    let url = required_test_database_url();
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    pool
}

/// A server whose access tokens are checked against the database, like
/// production, with its own configuration.
async fn checked_api(adjust: impl FnOnce(&mut crate::platform::config::Config)) -> Http {
    let mut config = test_config();
    config.database_url = required_test_database_url();
    adjust(&mut config);
    let store = Arc::new(InMemoryStore::new(Duration::from_secs(
        config.valkey_ttl_seconds,
    )));
    let state = AppState::new(server_pool().await, config, store).expect("app state");
    assert!(state.account_state_checks_enabled);
    let app = build_router(state.clone()).expect("router");
    Http { app, state }
}

/// A server that trusts any well-signed access token, for tests that need
/// many sessions and no session rows.
async fn unchecked_api(adjust: impl FnOnce(&mut crate::platform::config::Config)) -> Http {
    let mut api = checked_api(adjust).await;
    api.state.account_state_checks_enabled = false;
    api.app = build_router(api.state.clone()).expect("router");
    api
}

/// A live refresh session of `user` bound to `device`.
async fn session_row(pool: &PgPool, user: Uuid, device: Uuid) -> Uuid {
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, device_id) VALUES ($1, $2, $3, now() + interval '1 day', $4)")
        .bind(session)
        .bind(user)
        .bind(Uuid::new_v4().as_bytes().repeat(2))
        .bind(device)
        .execute(pool)
        .await
        .unwrap();
    session
}

fn fresh_token(api: &Http, user: Uuid, session: Uuid) -> String {
    api.state
        .issue_access_token(user, &format!("oplog-{user}"), session)
        .unwrap()
}

/// An access token that passes the JWT check for about two more seconds:
/// it expired 58 s ago, and the check allows 60 s of clock skew.
fn expiring_token(user: Uuid, session: Uuid) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = JwtClaims {
        sub: user.to_string(),
        kind: crate::platform::jwt::TokenKind::Session,
        iss: "kamori".to_string(),
        aud: "kamori-clients".to_string(),
        exp: usize::try_from(now - 58).unwrap(),
        iat: usize::try_from(now - 358).unwrap(),
        jti: Uuid::new_v4(),
        username: Some(format!("oplog-{user}")),
        session_id: Some(session),
    };
    jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(b"test-secret").unwrap(),
    )
    .unwrap()
}

/// A body that sends its first half, tells the test that the server pulled
/// it, and sends the rest only when the test releases it.
struct Gate {
    pulled: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

impl Gate {
    /// Waits until the server reads the body, that is, after admission.
    async fn pulled(&mut self) {
        tokio::time::timeout(ANSWER, &mut self.pulled)
            .await
            .expect("the server must start reading the body")
            .expect("the body must be pulled");
    }

    fn release(self) {
        let _ = self.release.send(());
    }
}

fn gated(body: Vec<u8>) -> (Body, Gate) {
    let (pulled_tx, pulled) = oneshot::channel();
    let (release, release_rx) = oneshot::channel::<()>();
    let split = body.len() / 2;
    let rest = Bytes::copy_from_slice(&body[split..]);
    let first = Bytes::copy_from_slice(&body[..split]);
    let stream = stream::once(async move {
        let _ = pulled_tx.send(());
        Ok::<_, Infallible>(first)
    })
    .chain(stream::once(async move {
        let _ = release_rx.await;
        Ok::<_, Infallible>(rest)
    }));
    (Body::from_stream(stream), Gate { pulled, release })
}

/// A body that sends its first half and then nothing, ever.
fn stalled(body: Vec<u8>) -> (Body, Gate) {
    let (pulled_tx, pulled) = oneshot::channel();
    let (release, _release_rx) = oneshot::channel::<()>();
    let first = Bytes::copy_from_slice(&body[..body.len() / 2]);
    let stream = stream::once(async move {
        let _ = pulled_tx.send(());
        Ok::<_, Infallible>(first)
    })
    .chain(stream::pending());
    (Body::from_stream(stream), Gate { pulled, release })
}

/// A body that sends `body` in `parts` equal pieces, `every` apart.
fn trickled(body: Vec<u8>, parts: usize, every: Duration) -> Body {
    let size = body.len().div_ceil(parts);
    let chunks: Vec<Bytes> = body.chunks(size).map(Bytes::copy_from_slice).collect();
    Body::from_stream(stream::iter(chunks).then(move |chunk| async move {
        tokio::time::sleep(every).await;
        Ok::<_, Infallible>(chunk)
    }))
}

/// A body of one byte every `every`, for ever.
fn endless_trickle(every: Duration) -> Body {
    Body::from_stream(stream::repeat(()).then(move |()| async move {
        tokio::time::sleep(every).await;
        Ok::<_, Infallible>(Bytes::from_static(&[0]))
    }))
}

type Answer = (StatusCode, axum::http::HeaderMap, Vec<u8>);

/// Sends a request in its own task, so the test can act while the body flows.
fn send(
    api: &Http,
    uri: String,
    token: &str,
    length: usize,
    body: Body,
) -> tokio::task::JoinHandle<Answer> {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/msgpack")
        .header(header::ACCEPT, "application/msgpack")
        .header(header::CONTENT_LENGTH, length)
        .body(body)
        .unwrap();
    let app = api.app.clone();
    tokio::spawn(async move {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, headers, bytes.to_vec())
    })
}

async fn answer(request: tokio::task::JoinHandle<Answer>) -> Answer {
    tokio::time::timeout(ANSWER, request)
        .await
        .expect("the request must be answered")
        .unwrap()
}

fn append_body(envelope: &OperationEnvelopeV1) -> Vec<u8> {
    let mut body = Vec::new();
    AppendOperationRequest {
        envelope: envelope.clone(),
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    body
}

fn blob_body() -> (Uuid, Vec<u8>) {
    let data = vec![5_u8; 1024 * 1024];
    let blob_id = Uuid::new_v4();
    let mut body = Vec::new();
    CasUploadRequest {
        blob_id,
        ciphertext_sha256: Sha256::digest(&data).to_vec(),
        size_padded: data.len() as u64,
        data,
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    (blob_id, body)
}

/// A space with one accepted operation, a rotation body for it and a live
/// session of its owner's device.
struct Fixture {
    workspace: Uuid,
    owner: Uuid,
    base: OperationEnvelopeV1,
    session: Uuid,
}

impl Fixture {
    async fn new(pool: &PgPool) -> Self {
        let owner = Uuid::new_v4();
        let (workspace, base) = operation_fixture(pool, owner).await;
        append_operation(pool, owner, &base, 1_000_000, 1_000_000)
            .await
            .unwrap();
        let session = session_row(pool, owner, base.author_device_id).await;
        Self {
            workspace,
            owner,
            base,
            session,
        }
    }

    fn space(&self) -> Uuid {
        self.base.space_id
    }

    fn rotation_body(&self) -> Vec<u8> {
        let snapshot = snapshot_of(&self.base, self.base.stream_id, vec![3; 32]);
        rotation_request_body(&self.base, self.owner, Uuid::new_v4(), 1, vec![snapshot])
    }

    fn rotation_uri(&self) -> String {
        format!("/spaces/{}/rotate-key", self.space())
    }

    /// A new operation of the owner's device.
    fn operation(&self) -> OperationEnvelopeV1 {
        authored(
            &self.base,
            self.base.author_device_id,
            &SigningKey::from_bytes(&[17; 32]),
        )
    }

    async fn remove(&self, pool: &PgPool) {
        remove_fixture(pool, self.workspace, self.owner).await;
    }
}

async fn operation_count(pool: &PgPool, space: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM operation_log WHERE space_id=$1")
        .bind(space)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn blob_count(pool: &PgPool, space: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM space_blobs WHERE space_id=$1")
        .bind(space)
        .fetch_one(pool)
        .await
        .unwrap()
}

// --- Key rotation -----------------------------------------------------------

#[tokio::test]
async fn a_rotation_whose_token_expires_mid_upload_succeeds() {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let body = fixture.rotation_body();
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = expiring_token(fixture.owner, fixture.session);
    let request = send(&api, fixture.rotation_uri(), &token, length, body);
    gate.pulled().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    gate.release();
    let (status, _, response) = answer(request).await;
    let state = space_state(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_eq!(state.0, 2, "the rotation must be committed");
}

/// Runs a rotation whose upload pauses while `change` runs, and checks that
/// it is refused with `expected` and that nothing of it is written.
async fn rotation_after_mid_upload_change(change: &str, bind_session: bool, expected: (u16, &str)) {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let before = space_state(&pool, fixture.space()).await;
    let body = fixture.rotation_body();
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = fresh_token(&api, fixture.owner, fixture.session);
    let request = send(&api, fixture.rotation_uri(), &token, length, body);
    gate.pulled().await;
    let target = if bind_session {
        fixture.session
    } else {
        fixture.base.author_device_id
    };
    let changed = sqlx::query(sqlx::AssertSqlSafe(change.to_string()))
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    gate.release();
    let (status, _, response) = answer(request).await;
    let after = space_state(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        expected
    );
    assert_eq!(after, before, "nothing of the rotation may be written");
}

#[tokio::test]
async fn a_rotation_whose_session_is_revoked_mid_upload_is_refused() {
    rotation_after_mid_upload_change(
        "UPDATE refresh_tokens SET revoked_at=now() WHERE id=$1",
        true,
        (401, "unauthenticated"),
    )
    .await;
}

#[tokio::test]
async fn a_rotation_whose_device_is_revoked_mid_upload_is_refused() {
    rotation_after_mid_upload_change(
        "UPDATE devices SET status='revoked', revoked_at=now() WHERE id=$1",
        false,
        (401, "unauthenticated"),
    )
    .await;
}

#[tokio::test]
async fn a_membership_change_mid_upload_is_refused() {
    rotation_after_mid_upload_change(
        "UPDATE security_space_members SET status='revoked' WHERE user_id=(SELECT user_id FROM devices WHERE id=$1)",
        false,
        (403, "forbidden"),
    )
    .await;
}

// --- The admitted session's refresh chain ------------------------------------

/// What happens to the admitted session's refresh chain during the upload.
#[derive(Clone, Copy, Debug)]
enum ChainChange {
    /// The client refreshes: the admitted row is rotated.
    Refresh,
    /// The client refreshes, then the old token is presented again.
    RefreshThenReuse,
    /// The client refreshes, then logs out with the new token.
    RefreshThenLogout,
    /// The client refreshes, and the new row belongs to another device.
    RefreshToAnotherDevice,
}

/// A live refresh session of `user` bound to `device`, and its token.
async fn token_session(pool: &PgPool, user: Uuid, device: Uuid) -> (Uuid, String) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let raw: [u8; 32] = rand::random();
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, device_id) VALUES ($1, $2, $3, now() + interval '1 day', $4)")
        .bind(session)
        .bind(user)
        .bind(Sha256::digest(raw).to_vec())
        .bind(device)
        .execute(pool)
        .await
        .unwrap();
    (session, URL_SAFE_NO_PAD.encode(raw))
}

/// Presents `token` to the refresh rotation, as `/auth/refresh` does, and
/// returns the new session and its token.
async fn rotate_token(
    pool: &PgPool,
    token: &str,
) -> Result<(Uuid, String), crate::features::common::ApiError> {
    use crate::features::auth::repositories::{RefreshRotation, rotate_refresh_token};
    let hash = crate::features::auth::transport::hash_refresh_token(token).unwrap();
    rotate_refresh_token(
        pool,
        RefreshRotation {
            current_token_hash: &hash,
            current_token: token,
            rotation_request_id: Uuid::new_v4(),
            rotation_key: &[0x5a; 32],
            user_agent: None,
            ip_address: None,
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(1),
        },
    )
    .await
    .map(|rotated| (rotated.new_token_id, rotated.new_token))
}

/// Runs a rotation whose upload pauses while its session's refresh chain
/// changes; returns the answer and the space's epoch afterwards.
async fn rotation_after_mid_upload_refresh(change: ChainChange) -> ((u16, String), i32) {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let device = fixture.base.author_device_id;
    let (session, refresh_token) = token_session(&pool, fixture.owner, device).await;
    let body = fixture.rotation_body();
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = fresh_token(&api, fixture.owner, session);
    let request = send(&api, fixture.rotation_uri(), &token, length, body);
    gate.pulled().await;

    let (new_session, new_token) = rotate_token(&pool, &refresh_token)
        .await
        .expect("the refresh must pass");
    match change {
        ChainChange::Refresh => {}
        ChainChange::RefreshThenReuse => {
            assert!(rotate_token(&pool, &refresh_token).await.is_err());
        }
        ChainChange::RefreshThenLogout => {
            let hash = crate::features::auth::transport::hash_refresh_token(&new_token)
                .unwrap();
            let result = crate::features::auth::repositories::logout_refresh_session(
                &pool,
                crate::features::auth::repositories::LogoutTarget::RefreshToken(&hash),
                true,
                crate::features::auth::repositories::LogoutClient::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                result,
                crate::features::auth::repositories::LogoutResult::Revoked
            );
        }
        ChainChange::RefreshToAnotherDevice => {
            let other = Uuid::new_v4();
            sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform) VALUES ($1, $2, $3, $4, $5, 'web')")
                .bind(other)
                .bind(fixture.owner)
                .bind(Uuid::new_v4().as_bytes().repeat(2))
                .bind(vec![5_u8; 32])
                .bind(vec![6_u8])
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("UPDATE refresh_tokens SET device_id = $2 WHERE id = $1")
                .bind(new_session)
                .bind(other)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
    gate.release();
    let (status, _, response) = answer(request).await;
    let state = space_state(&pool, fixture.space()).await;
    fixture.remove(&pool).await;
    ((status.as_u16(), error_code(&response)), state.0)
}

#[tokio::test]
async fn a_refresh_during_a_large_upload_leaves_it_accepted() {
    let (answer, epoch) = rotation_after_mid_upload_refresh(ChainChange::Refresh).await;
    assert_eq!(answer, (200, String::new()));
    assert_eq!(epoch, 2, "the rotation must be committed");
}

#[tokio::test]
async fn reuse_detection_during_a_large_upload_refuses_it() {
    let (answer, epoch) = rotation_after_mid_upload_refresh(ChainChange::RefreshThenReuse).await;
    assert_eq!(answer, (401, "unauthenticated".to_owned()));
    assert_eq!(epoch, 1, "nothing of the rotation may be written");
}

#[tokio::test]
async fn a_logout_during_a_large_upload_refuses_it() {
    let (answer, epoch) = rotation_after_mid_upload_refresh(ChainChange::RefreshThenLogout).await;
    assert_eq!(answer, (401, "unauthenticated".to_owned()));
    assert_eq!(epoch, 1, "nothing of the rotation may be written");
}

#[tokio::test]
async fn another_devices_chain_refuses_a_large_upload() {
    let (answer, epoch) =
        rotation_after_mid_upload_refresh(ChainChange::RefreshToAnotherDevice).await;
    assert_eq!(answer, (401, "unauthenticated".to_owned()));
    assert_eq!(epoch, 1, "nothing of the rotation may be written");
}

// --- Appends and blob uploads -----------------------------------------------

#[tokio::test]
async fn an_append_whose_token_expires_mid_upload_succeeds() {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let body = append_body(&fixture.operation());
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = expiring_token(fixture.owner, fixture.session);
    let request = send(&api, "/operations".to_string(), &token, length, body);
    gate.pulled().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    gate.release();
    let (status, _, response) = answer(request).await;
    let operations = operation_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_eq!(operations, 2);
}

#[tokio::test]
async fn a_blob_upload_whose_token_expires_mid_upload_succeeds() {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let (_, body) = blob_body();
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = expiring_token(fixture.owner, fixture.session);
    let request = send(
        &api,
        format!("/spaces/{}/blobs", fixture.space()),
        &token,
        length,
        body,
    );
    gate.pulled().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    gate.release();
    let (status, _, response) = answer(request).await;
    let blobs = blob_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_eq!(blobs, 1);
}

/// The large routes refuse a request that did not pass the request guard,
/// even with a valid access token.
#[tokio::test]
async fn a_large_route_without_admission_is_refused() {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let unguarded = axum::Router::new()
        .merge(crate::features::operations::router::router())
        .merge(crate::features::cas::router::router())
        .merge(crate::features::spaces::router::router())
        .with_state(api.state.clone());
    let unguarded = Http {
        app: unguarded,
        state: api.state.clone(),
    };
    let (_, blob) = blob_body();
    let (member, _, _) = other_user(&pool, [41; 32]).await;
    join(&pool, fixture.space(), member, "editor", "active").await;
    let mut answers = Vec::new();
    for (uri, body) in [
        ("/operations".to_string(), append_body(&fixture.operation())),
        (format!("/spaces/{}/blobs", fixture.space()), blob),
        (fixture.rotation_uri(), fixture.rotation_body()),
        (
            format!("/spaces/{}/members/{member}/revoke", fixture.space()),
            fixture.rotation_body(),
        ),
    ] {
        let token = fresh_token(&api, fixture.owner, fixture.session);
        let length = body.len();
        let (status, _, response) =
            answer(send(&unguarded, uri.clone(), &token, length, Body::from(body))).await;
        answers.push((uri, status.as_u16(), error_code(&response)));
    }
    let operations = operation_count(&pool, fixture.space()).await;
    let blobs = blob_count(&pool, fixture.space()).await;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(member)
        .execute(&pool)
        .await
        .unwrap();
    fixture.remove(&pool).await;

    for (uri, status, code) in answers {
        assert_eq!(
            (status, code.as_str()),
            (401, "unauthenticated"),
            "{uri} must refuse a request without admission"
        );
    }
    assert_eq!((operations, blobs), (1, 0));
}

#[tokio::test]
async fn an_expired_session_row_is_refused_after_upload() {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let body = append_body(&fixture.operation());
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = fresh_token(&api, fixture.owner, fixture.session);
    let request = send(&api, "/operations".to_string(), &token, length, body);
    gate.pulled().await;
    sqlx::query("UPDATE refresh_tokens SET expires_at=now() - interval '1 second' WHERE id=$1")
        .bind(fixture.session)
        .execute(&pool)
        .await
        .unwrap();
    gate.release();
    let (status, _, response) = answer(request).await;
    let recheck = authorize_admitted(
        &api.state,
        &AdmittedSession {
            user_id: fixture.owner,
            session_id: fixture.session,
            device_id: Some(fixture.base.author_device_id),
        },
    )
    .await;
    let operations = operation_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        (401, "unauthenticated")
    );
    assert_eq!(operations, 1);
    let refusal = recheck.expect_err("an expired session row must be refused");
    assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_oversized_body_is_413() {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    // Above every large route's limit and below the process budget.
    let body = vec![0_u8; 27 * 1024 * 1024];
    let length = body.len();
    let token = fresh_token(&api, fixture.owner, fixture.session);
    let (status, _, response) = answer(send(
        &api,
        "/operations".to_string(),
        &token,
        length,
        Body::from(body),
    ))
    .await;
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        (413, "payload_too_large")
    );
}

/// A declared length above the route's own limit is refused before any
/// slot, permit or body byte, so it cannot hold the process's byte budget;
/// a large request beside it is admitted as usual.
#[tokio::test]
async fn a_declared_length_over_the_route_limit_is_refused_at_once() {
    let pool = test_pool().await;
    // Long timeouts: a refusal that waited for the body would hang here.
    let api = unchecked_api(patient).await;
    let fixture = Fixture::new(&pool).await;
    let all_permits = api.state.request_byte_semaphore.available_permits();

    // A legitimate append, paused mid-body, holds one byte permit.
    let body = append_body(&fixture.operation());
    let length = body.len();
    let (body, mut gate) = gated(body);
    let append = send(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, fixture.owner, Uuid::new_v4()),
        length,
        body,
    );
    gate.pulled().await;

    let mut refusals = Vec::new();
    for (uri, declared) in [
        // The whole process budget, as one request.
        ("/operations".to_string(), api.state.config.max_inflight_request_bytes),
        // Just above each route's own limit.
        (
            "/operations".to_string(),
            crate::features::operations::router::APPEND_BODY_LIMIT as u64 + 1,
        ),
        (
            format!("/spaces/{}/blobs", fixture.space()),
            crate::features::cas::router::UPLOAD_BODY_LIMIT as u64 + 1,
        ),
        (
            fixture.rotation_uri(),
            crate::features::spaces::router::ROTATION_BODY_LIMIT as u64 + 1,
        ),
    ] {
        let (never, _gate) = stalled(vec![0; 2]);
        let started = Instant::now();
        let refusal = tokio::time::timeout(
            Duration::from_secs(5),
            send(
                &api,
                uri.clone(),
                &fresh_token(&api, fixture.owner, Uuid::new_v4()),
                usize::try_from(declared).unwrap(),
                never,
            ),
        )
        .await;
        refusals.push((uri, declared, refusal, started.elapsed()));
    }
    let free_beside_append = api.state.request_byte_semaphore.available_permits();
    let rotation_slots = api.state.rotation_semaphore.available_permits();
    gate.release();
    let append = answer(append).await;
    let operations = operation_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    for (uri, declared, refusal, elapsed) in refusals {
        let (status, _, response) = refusal
            .unwrap_or_else(|_| panic!("{uri} declaring {declared} must be refused at once"))
            .unwrap();
        assert_eq!(
            (status.as_u16(), error_code(&response).as_str()),
            (413, "payload_too_large"),
            "{uri} declaring {declared} after {elapsed:?}"
        );
    }
    assert_eq!(free_beside_append, all_permits - 1, "no refusal took byte permits");
    assert_eq!(rotation_slots, 2, "no refusal took a rotation slot");
    assert_eq!(append.0, StatusCode::OK, "{}", error_code(&append.2));
    assert_eq!(operations, 2);
}

/// A write whose upload pauses while `change` runs on `target`.
async fn write_after_mid_upload_change(
    blob: bool,
    change: &str,
    target: fn(&Fixture) -> Uuid,
    expected: (u16, &str),
) {
    let pool = test_pool().await;
    let api = checked_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    let (uri, body) = if blob {
        (format!("/spaces/{}/blobs", fixture.space()), blob_body().1)
    } else {
        ("/operations".to_string(), append_body(&fixture.operation()))
    };
    let length = body.len();
    let (body, mut gate) = gated(body);
    let token = fresh_token(&api, fixture.owner, fixture.session);
    let request = send(&api, uri, &token, length, body);
    gate.pulled().await;
    let changed = sqlx::query(sqlx::AssertSqlSafe(change.to_string()))
        .bind(target(&fixture))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    gate.release();
    let (status, _, response) = answer(request).await;
    let written = (
        operation_count(&pool, fixture.space()).await,
        blob_count(&pool, fixture.space()).await,
    );
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        expected
    );
    assert_eq!(written, (1, 0), "nothing may be written");
}

const REVOKE_SESSION: &str = "UPDATE refresh_tokens SET revoked_at=now() WHERE id=$1";
const REVOKE_DEVICE: &str = "UPDATE devices SET status='revoked', revoked_at=now() WHERE id=$1";
const DEMOTE: &str = "UPDATE security_space_members SET role='reader' WHERE space_id=$1";

fn session_of(fixture: &Fixture) -> Uuid {
    fixture.session
}

fn device_of(fixture: &Fixture) -> Uuid {
    fixture.base.author_device_id
}

fn space_of(fixture: &Fixture) -> Uuid {
    fixture.space()
}

#[tokio::test]
async fn an_append_whose_device_is_revoked_mid_upload_is_refused() {
    write_after_mid_upload_change(false, REVOKE_DEVICE, device_of, (401, "unauthenticated")).await;
}

#[tokio::test]
async fn an_append_after_a_demotion_mid_upload_is_read_only() {
    write_after_mid_upload_change(false, DEMOTE, space_of, (403, "space_read_only")).await;
}

#[tokio::test]
async fn an_append_whose_session_is_revoked_mid_upload_is_refused() {
    write_after_mid_upload_change(false, REVOKE_SESSION, session_of, (401, "unauthenticated"))
        .await;
}

#[tokio::test]
async fn a_blob_upload_whose_session_is_revoked_mid_upload_is_refused() {
    write_after_mid_upload_change(true, REVOKE_SESSION, session_of, (401, "unauthenticated")).await;
}

#[tokio::test]
async fn a_blob_upload_whose_device_is_revoked_mid_upload_is_refused() {
    write_after_mid_upload_change(true, REVOKE_DEVICE, device_of, (401, "unauthenticated")).await;
}

#[tokio::test]
async fn a_blob_upload_after_a_demotion_mid_upload_is_refused() {
    write_after_mid_upload_change(true, DEMOTE, space_of, (403, "forbidden")).await;
}

// --- Rotation budget ---------------------------------------------------------

/// Bodies that hang here must not be cut by the idle timeout first.
fn patient(config: &mut crate::platform::config::Config) {
    config.body_timeouts = BodyTimeouts {
        idle: Duration::from_secs(600),
        small_total: Duration::from_secs(600),
        max_total: Duration::from_secs(600),
    };
}

fn assert_busy(answer: &Answer, what: &str) {
    assert_eq!(
        (answer.0, error_code(&answer.2).as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "server_busy"),
        "{what}"
    );
    assert_eq!(
        answer
            .1
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("5"),
        "{what}"
    );
}

/// A rotation whose body is still arriving holds no rotation slot and no
/// session mark: two slow bodies do not keep a complete rotation out, and an
/// append of another space is not busy beside them.
#[tokio::test]
async fn slow_rotation_bodies_do_not_block_a_complete_rotation() {
    let pool = test_pool().await;
    let api = unchecked_api(patient).await;
    assert_eq!(api.state.config.max_concurrent_rotations, 2);
    let fixture = Fixture::new(&pool).await;
    let neighbour = Fixture::new(&pool).await;
    let owner = fixture.owner;
    let length = fixture.rotation_body().len();

    // Two rotations of two sessions hang on their bodies.
    let mut slow = Vec::new();
    for _ in 0..2 {
        let (body, mut gate) = stalled(fixture.rotation_body());
        slow.push(send(
            &api,
            fixture.rotation_uri(),
            &fresh_token(&api, owner, Uuid::new_v4()),
            length,
            body,
        ));
        gate.pulled().await;
    }
    let free_slots = api.state.rotation_semaphore.available_permits();
    let marked = api.state.active_rotation_sessions.lock().unwrap().len();
    let append_body = append_body(&neighbour.operation());
    let append = answer(send(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, neighbour.owner, Uuid::new_v4()),
        append_body.len(),
        Body::from(append_body),
    ))
    .await;
    // A third rotation whose body is complete is committed beside them.
    let third = answer(send(
        &api,
        fixture.rotation_uri(),
        &fresh_token(&api, owner, Uuid::new_v4()),
        length,
        Body::from(fixture.rotation_body()),
    ))
    .await;
    for request in &slow {
        request.abort();
    }
    for request in slow {
        let _ = request.await;
    }
    let epoch = space_state(&pool, fixture.space()).await.0;
    fixture.remove(&pool).await;
    neighbour.remove(&pool).await;

    assert_eq!(free_slots, 2, "a body being read holds no rotation slot");
    assert_eq!(marked, 0, "a body being read marks no session");
    assert_eq!(append.0, StatusCode::OK, "{}", error_code(&append.2));
    assert_eq!(third.0, StatusCode::OK, "{}", error_code(&third.2));
    assert_eq!(epoch, 2, "the complete rotation is committed");
}

/// A rotation dropped while its body arrives gives back its session's and
/// account's places and the process's budgets; it never held a slot.
#[tokio::test]
async fn a_rotation_dropped_mid_body_frees_its_shares() {
    let pool = test_pool().await;
    let api = unchecked_api(patient).await;
    let fixture = Fixture::new(&pool).await;
    let all_bytes = api.state.request_byte_semaphore.available_permits();
    let all_large = api.state.large_request_semaphore.available_permits();
    let length = fixture.rotation_body().len();
    let (body, mut gate) = stalled(fixture.rotation_body());
    let dropped = send(
        &api,
        fixture.rotation_uri(),
        &fresh_token(&api, fixture.owner, Uuid::new_v4()),
        length,
        body,
    );
    gate.pulled().await;
    let shares_while_held = api.state.large_request_shares.tracked();
    let slots_while_held = api.state.rotation_semaphore.available_permits();

    // The client goes away: the request's future is dropped mid-body.
    dropped.abort();
    let _ = dropped.await;
    let shares_after = api.state.large_request_shares.tracked();
    let budgets_after = (
        api.state.request_byte_semaphore.available_permits(),
        api.state.large_request_semaphore.available_permits(),
    );
    fixture.remove(&pool).await;

    assert_eq!(shares_while_held, (1, 1), "the session and account hold a place");
    assert_eq!(slots_while_held, 2, "a body being read holds no rotation slot");
    assert_eq!(shares_after, (0, 0), "a dropped rotation frees its places");
    assert_eq!(budgets_after, (all_bytes, all_large));
}

/// Stops every rotation of `pool`'s schema right after its epoch row, inside
/// its transaction, until `rotation_gate` gets a row.
async fn gate_rotations(pool: &PgPool) {
    sqlx::raw_sql(
        r#"
        CREATE TABLE rotation_gate (opened BOOLEAN NOT NULL);
        CREATE FUNCTION hold_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            WHILE NOT EXISTS (SELECT 1 FROM rotation_gate) LOOP
                PERFORM pg_sleep(0.01);
            END LOOP;
            RETURN NULL;
        END;
        $$;
        CREATE TRIGGER hold_rotation AFTER INSERT ON security_space_epochs
        FOR EACH ROW EXECUTE FUNCTION hold_rotation();
        "#,
    )
    .execute(pool)
    .await
    .unwrap();
}

async fn open_rotation_gate(pool: &PgPool) {
    sqlx::query("INSERT INTO rotation_gate VALUES (true)")
        .execute(pool)
        .await
        .unwrap();
}

/// Waits until `count` backends of `label` sleep at the rotation gate.
async fn asleep_at_gate(pool: &PgPool, label: &str, count: i64) {
    tokio::time::timeout(ANSWER, async {
        loop {
            let asleep: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event = 'PgSleep'",
            )
            .bind(label)
            .fetch_one(pool)
            .await
            .unwrap();
            if asleep >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{count} rotations of {label} must reach the gate"));
}

/// A space of its own owner with one operation, and that owner's rotation
/// body for it.
async fn rotation_space(pool: &PgPool) -> (Uuid, Uuid, Vec<u8>) {
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(pool, owner).await;
    append_operation(pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let snapshot = snapshot_of(&base, base.stream_id, vec![3; 32]);
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 1, vec![snapshot]);
    (owner, base.space_id, body)
}

/// A rotation dropped inside its transaction gives back its slot and its
/// session's mark at once; the same session's retry then goes through.
/// (Protective: the slot was held through the transaction before too.)
#[tokio::test]
async fn a_rotation_dropped_in_its_transaction_frees_its_slot() {
    let (admin, pool, schema) = admission_database().await;
    gate_rotations(&pool).await;
    let (owner, space, body) = rotation_space(&pool).await;
    let label = format!("dropped-in-transaction-{owner}");
    let server = admission_pool(&schema, &label, 4).await;
    let api = http(&server).await;
    let session = Uuid::new_v4();
    let uri = format!("/spaces/{space}/rotate-key");

    let dropped = send(
        &api,
        uri.clone(),
        &fresh_token(&api, owner, session),
        body.len(),
        Body::from(body.clone()),
    );
    asleep_at_gate(&pool, &label, 1).await;
    let held = api
        .state
        .active_rotation_sessions
        .lock()
        .unwrap()
        .contains(&session);
    let free_while_held = api.state.rotation_semaphore.available_permits();
    dropped.abort();
    let _ = dropped.await;
    let held_after_drop = api
        .state
        .active_rotation_sessions
        .lock()
        .unwrap()
        .contains(&session);
    let free_after_drop = api.state.rotation_semaphore.available_permits();
    open_rotation_gate(&pool).await;
    let retried = answer(send(
        &api,
        uri,
        &fresh_token(&api, owner, session),
        body.len(),
        Body::from(body),
    ))
    .await;
    let epoch: i32 = sqlx::query_scalar("SELECT current_key_epoch FROM security_spaces WHERE id=$1")
        .bind(space)
        .fetch_one(&pool)
        .await
        .unwrap();
    server.close().await;
    drop_admission_database(&admin, pool, &schema).await;

    assert!(held, "the session is marked during the transaction");
    assert_eq!(free_while_held, 1);
    assert!(!held_after_drop, "a dropped rotation frees its session");
    assert_eq!(free_after_drop, 2, "a dropped rotation frees its slot");
    assert_eq!(retried.0, StatusCode::OK, "{}", error_code(&retried.2));
    assert_eq!(epoch, 2);
}

/// A rotation whose body has arrived waits for a slot while both are taken,
/// instead of being refused at once after its upload.
#[tokio::test]
async fn a_complete_rotation_waits_for_a_free_slot() {
    let (admin, pool, schema) = admission_database().await;
    gate_rotations(&pool).await;
    let label = format!("slot-wait-{}", Uuid::new_v4());
    let server = admission_pool(&schema, &label, 6).await;
    let api = http(&server).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (owner, space, body) = rotation_space(&pool).await;
        held.push(send(
            &api,
            format!("/spaces/{space}/rotate-key"),
            &fresh_token(&api, owner, Uuid::new_v4()),
            body.len(),
            Body::from(body),
        ));
    }
    asleep_at_gate(&pool, &label, 2).await;
    let free_while_held = api.state.rotation_semaphore.available_permits();
    let (owner, space, body) = rotation_space(&pool).await;
    let mut waiting = send(
        &api,
        format!("/spaces/{space}/rotate-key"),
        &fresh_token(&api, owner, Uuid::new_v4()),
        body.len(),
        Body::from(body),
    );
    // Still unanswered after a second: it waits for a slot.
    let early = tokio::time::timeout(Duration::from_secs(1), &mut waiting).await;
    open_rotation_gate(&pool).await;
    let (early, waited) = match early {
        Ok(answered) => {
            let answered = answered.unwrap();
            (Some((answered.0, error_code(&answered.2))), answered)
        }
        Err(_) => (None, answer(waiting).await),
    };
    for request in held {
        let held = answer(request).await;
        assert_eq!(held.0, StatusCode::OK, "{}", error_code(&held.2));
    }
    server.close().await;
    drop_admission_database(&admin, pool, &schema).await;

    assert_eq!(free_while_held, 0);
    assert_eq!(early, None, "a complete rotation waits for a slot");
    assert_eq!(waited.0, StatusCode::OK, "{}", error_code(&waited.2));
}

/// A complete rotation that finds both slots taken for its whole wait, 10 s,
/// is answered 503 `server_busy` with `Retry-After: 5`, not earlier.
#[tokio::test]
async fn a_complete_rotation_without_a_slot_is_busy_after_its_wait() {
    let (admin, pool, schema) = admission_database().await;
    gate_rotations(&pool).await;
    let label = format!("slot-busy-{}", Uuid::new_v4());
    let server = admission_pool(&schema, &label, 6).await;
    let api = http(&server).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (owner, space, body) = rotation_space(&pool).await;
        held.push(send(
            &api,
            format!("/spaces/{space}/rotate-key"),
            &fresh_token(&api, owner, Uuid::new_v4()),
            body.len(),
            Body::from(body),
        ));
    }
    asleep_at_gate(&pool, &label, 2).await;
    let (owner, space, body) = rotation_space(&pool).await;
    let started = Instant::now();
    let refused = answer(send(
        &api,
        format!("/spaces/{space}/rotate-key"),
        &fresh_token(&api, owner, Uuid::new_v4()),
        body.len(),
        Body::from(body),
    ))
    .await;
    let waited = started.elapsed();
    let state = space_state(&pool, space).await;
    open_rotation_gate(&pool).await;
    for request in held {
        let held = answer(request).await;
        assert_eq!(held.0, StatusCode::OK, "{}", error_code(&held.2));
    }
    server.close().await;
    drop_admission_database(&admin, pool, &schema).await;

    assert_busy_with(&refused, "key rotation concurrency limit reached");
    assert_eq!(
        refused.1.get(header::RETRY_AFTER).map(|value| value.as_bytes()),
        Some(b"5".as_slice())
    );
    assert!(
        waited >= Duration::from_secs(10),
        "refused after {waited:?}, before its 10 s wait"
    );
    assert!(waited < Duration::from_secs(15), "refused after {waited:?}");
    assert_eq!(state.0, 1, "the refused rotation wrote nothing");
}

/// A rotation keeps its slot and its session's mark for its whole request,
/// including its transaction, not only while its body is read.
#[tokio::test]
async fn a_rotation_keeps_its_slot_through_its_transaction() {
    let (admin, pool, schema) = admission_database().await;
    // The rotation stops right after its epoch row, inside its transaction,
    // until the gate opens.
    sqlx::raw_sql(
        r#"
        CREATE TABLE rotation_gate (opened BOOLEAN NOT NULL);
        CREATE FUNCTION hold_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            WHILE NOT EXISTS (SELECT 1 FROM rotation_gate) LOOP
                PERFORM pg_sleep(0.01);
            END LOOP;
            RETURN NULL;
        END;
        $$;
        CREATE TRIGGER hold_rotation AFTER INSERT ON security_space_epochs
        FOR EACH ROW EXECUTE FUNCTION hold_rotation();
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let space = base.space_id;
    let snapshot = snapshot_of(&base, base.stream_id, vec![3; 32]);
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 1, vec![snapshot]);
    let label = format!("slot-through-transaction-{owner}");
    let server = admission_pool(&schema, &label, 4).await;
    let api = http(&server).await;
    let session = Uuid::new_v4();
    let uri = format!("/spaces/{space}/rotate-key");

    let first = send(
        &api,
        uri.clone(),
        &fresh_token(&api, owner, session),
        body.len(),
        Body::from(body.clone()),
    );
    sleeping(&pool, &label).await;
    let held = api
        .state
        .active_rotation_sessions
        .lock()
        .unwrap()
        .contains(&session);
    let free = api.state.rotation_semaphore.available_permits();
    let same_session = answer(send(
        &api,
        uri,
        &fresh_token(&api, owner, session),
        body.len(),
        Body::from(body),
    ))
    .await;
    sqlx::query("INSERT INTO rotation_gate VALUES (true)")
        .execute(&pool)
        .await
        .unwrap();
    let first = answer(first).await;
    let held_after = api
        .state
        .active_rotation_sessions
        .lock()
        .unwrap()
        .contains(&session);
    let free_after = api.state.rotation_semaphore.available_permits();
    server.close().await;
    drop_admission_database(&admin, pool, &schema).await;

    assert!(held, "the session stays marked during the transaction");
    assert_eq!(free, 1, "the slot stays taken during the transaction");
    assert_busy(&same_session, "the same session during the transaction");
    assert_eq!(
        rmp_serde::from_slice::<ErrorResponse>(&same_session.2)
            .unwrap()
            .message,
        "a key rotation of this session is already in progress"
    );
    assert_eq!(first.0, StatusCode::OK, "{}", error_code(&first.2));
    assert!(!held_after, "a finished rotation frees its session");
    assert_eq!(free_after, 2, "a finished rotation frees its slot");
}

// --- Per-principal shares ----------------------------------------------------

/// A request whose body hangs; the test waits until the server reads it,
/// that is, until it was admitted.
async fn admitted(
    api: &Http,
    uri: String,
    token: &str,
    length: usize,
) -> tokio::task::JoinHandle<Answer> {
    let (body, mut gate) = stalled(vec![0; 2]);
    let request = send(api, uri, token, length, body);
    gate.pulled().await;
    request
}

/// A request that must be refused before its body: it is answered within
/// 5 s although its body never arrives and the deadlines are long.
async fn refused_at_once(api: &Http, uri: String, token: &str, length: usize, what: &str) -> Answer {
    let (body, _gate) = stalled(vec![0; 2]);
    tokio::time::timeout(Duration::from_secs(5), send(api, uri, token, length, body))
        .await
        .unwrap_or_else(|_| panic!("{what} must be refused before its body"))
        .unwrap()
}

/// One session holds at most two large requests and one account at most
/// eight; the rest of the process's slots stay free for others.
#[tokio::test]
async fn one_session_cannot_hold_every_large_slot() {
    let pool = test_pool().await;
    let api = unchecked_api(patient).await;
    let fixture = Fixture::new(&pool).await;
    let owner = fixture.owner;
    let append = append_body(&fixture.operation()).len();
    let session = Uuid::new_v4();
    let token = fresh_token(&api, owner, session);
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(admitted(&api, "/operations".to_string(), &token, append).await);
    }
    let third_of_session =
        refused_at_once(&api, "/operations".to_string(), &token, append, "a third request of one session").await;

    // Three more sessions of the same account: eight requests in all.
    for _ in 0..3 {
        let token = fresh_token(&api, owner, Uuid::new_v4());
        for _ in 0..2 {
            held.push(admitted(&api, "/operations".to_string(), &token, append).await);
        }
    }
    let ninth_of_account = refused_at_once(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, owner, Uuid::new_v4()),
        append,
        "a ninth request of one account",
    )
    .await;
    // Another account is admitted beside them.
    let (other, _, _) = other_user(&pool, [43; 32]).await;
    held.push(
        admitted(
            &api,
            "/operations".to_string(),
            &fresh_token(&api, other, Uuid::new_v4()),
            append,
        )
        .await,
    );
    let free_slots = api.state.large_request_semaphore.available_permits();
    for request in &held {
        request.abort();
    }
    for request in held {
        let _ = request.await;
    }
    let free_after = api.state.large_request_semaphore.available_permits();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    fixture.remove(&pool).await;

    assert_busy(&third_of_session, "a third large request of one session");
    assert_busy(&ninth_of_account, "a ninth large request of one account");
    assert_eq!(
        free_slots,
        usize::try_from(api.state.config.max_concurrent_large_requests).unwrap() - 9
    );
    assert_eq!(
        free_after,
        usize::try_from(api.state.config.max_concurrent_large_requests).unwrap(),
        "dropped requests free their slots"
    );
}

/// One account's declared bodies may hold at most 40 MiB of the process's
/// byte budget: a rotation body and room for appends, not a second rotation.
#[tokio::test]
async fn one_account_cannot_hold_the_byte_budget() {
    let pool = test_pool().await;
    let api = unchecked_api(patient).await;
    let fixture = Fixture::new(&pool).await;
    let owner = fixture.owner;
    let all_permits = api.state.request_byte_semaphore.available_permits();
    let rotation = crate::features::spaces::router::ROTATION_BODY_LIMIT;

    let held_rotation = admitted(
        &api,
        fixture.rotation_uri(),
        &fresh_token(&api, owner, Uuid::new_v4()),
        rotation,
    )
    .await;
    // 32 MiB + 9 MiB is over the account's 40 MiB.
    let blob = refused_at_once(
        &api,
        format!("/spaces/{}/blobs", fixture.space()),
        &fresh_token(&api, owner, Uuid::new_v4()),
        9 * 1024 * 1024,
        "a blob beside the account's rotation",
    )
    .await;
    // An append still fits beside the rotation.
    let body = append_body(&fixture.operation());
    let append = answer(send(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, owner, Uuid::new_v4()),
        body.len(),
        Body::from(body),
    ))
    .await;
    // Another account's rotation is admitted beside the first.
    let (other, _, _) = other_user(&pool, [44; 32]).await;
    let other_rotation = admitted(
        &api,
        fixture.rotation_uri(),
        &fresh_token(&api, other, Uuid::new_v4()),
        rotation,
    )
    .await;
    let free_while_held = api.state.request_byte_semaphore.available_permits();
    held_rotation.abort();
    other_rotation.abort();
    let _ = held_rotation.await;
    let _ = other_rotation.await;
    let free_after = api.state.request_byte_semaphore.available_permits();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    fixture.remove(&pool).await;

    assert_busy(&blob, "a blob over the account's byte share");
    assert_eq!(
        rmp_serde::from_slice::<ErrorResponse>(&blob.2).unwrap().message,
        "this account's share of the request body budget is in use"
    );
    assert_eq!(append.0, StatusCode::OK, "{}", error_code(&append.2));
    assert_eq!(free_while_held, all_permits - 2 * (rotation / (64 * 1024)));
    assert_eq!(free_after, all_permits);
}

// --- Body read deadlines ----------------------------------------------------

/// A body of at most 256 KiB has the small routes' whole-body deadline, on a
/// large route too: a trickle cannot hold a large slot for 90 s.
#[tokio::test]
async fn a_small_declared_body_gets_the_small_deadline() {
    let pool = test_pool().await;
    let api = unchecked_api(timeouts(1, 1, 30)).await;
    let fixture = Fixture::new(&pool).await;
    let body = append_body(&fixture.operation());
    let length = body.len();
    assert!(length <= 256 * 1024);
    let started = Instant::now();
    // About 2 s in all, a part every 200 ms: never idle for 1 s.
    let (status, _, response) = answer(send(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, fixture.owner, Uuid::new_v4()),
        length,
        trickled(body, 10, Duration::from_millis(200)),
    ))
    .await;
    let elapsed = started.elapsed();
    let operations = operation_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        (408, "request_timeout"),
        "after {elapsed:?}"
    );
    assert_eq!(operations, 1);
}

fn timeouts(idle: u64, small_total: u64, max_total: u64) -> impl FnOnce(&mut crate::platform::config::Config) {
    move |config| {
        config.body_timeouts = BodyTimeouts {
            idle: Duration::from_secs(idle),
            small_total: Duration::from_secs(small_total),
            max_total: Duration::from_secs(max_total),
        };
    }
}

#[tokio::test]
async fn a_stalled_body_is_cut_after_the_idle_timeout() {
    let pool = test_pool().await;
    let api = unchecked_api(timeouts(1, 60, 60)).await;
    let fixture = Fixture::new(&pool).await;
    let body = append_body(&fixture.operation());
    let length = body.len();
    let (body, _gate) = stalled(body);
    let started = Instant::now();
    let (status, _, response) = answer(send(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, fixture.owner, Uuid::new_v4()),
        length,
        body,
    ))
    .await;
    let elapsed = started.elapsed();
    let operations = operation_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        (408, "request_timeout")
    );
    // Well before the 60 s total deadline: the pause cut it.
    assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
    assert_eq!(operations, 1);
}

#[tokio::test]
async fn a_trickling_body_is_cut_at_the_total_deadline() {
    let pool = test_pool().await;
    let api = unchecked_api(timeouts(1, 3, 3)).await;
    let fixture = Fixture::new(&pool).await;
    let started = Instant::now();
    // A byte every 200 ms never trips the 1 s idle timeout.
    let (status, _, response) = answer(send(
        &api,
        "/operations".to_string(),
        &fresh_token(&api, fixture.owner, Uuid::new_v4()),
        1024 * 1024,
        endless_trickle(Duration::from_millis(200)),
    ))
    .await;
    let elapsed = started.elapsed();
    fixture.remove(&pool).await;

    assert_eq!(
        (status.as_u16(), error_code(&response).as_str()),
        (408, "request_timeout")
    );
    assert!(
        elapsed >= Duration::from_millis(2500),
        "the body must be read until the 3 s deadline, not cut early: {elapsed:?}"
    );
}

#[tokio::test]
async fn a_large_body_gets_a_deadline_by_its_size() {
    let defaults = test_config().body_timeouts;
    assert_eq!(defaults.large_body_deadline(0), Duration::from_secs(90));
    assert_eq!(defaults.large_body_deadline(125_000), Duration::from_secs(91));
    // 25 MiB at 1 Mbit/s.
    assert_eq!(
        defaults.large_body_deadline(26_214_400),
        Duration::from_micros(299_715_200)
    );
    assert_eq!(
        defaults.large_body_deadline(71_250_000),
        Duration::from_secs(660)
    );
    assert_eq!(
        defaults.large_body_deadline(71_375_000),
        Duration::from_secs(660)
    );
    assert_eq!(
        defaults.large_body_deadline(u64::MAX),
        Duration::from_secs(660)
    );

    // A body that takes about 2 s is cut on a small route with a 1 s total,
    // and accepted on a large one when it is larger than 256 KiB.
    let pool = test_pool().await;
    let api = unchecked_api(timeouts(1, 1, 30)).await;
    let fixture = Fixture::new(&pool).await;
    let token = fresh_token(&api, fixture.owner, Uuid::new_v4());
    let small = vec![0x80_u8; 64];
    let small = answer(send(
        &api,
        "/spaces".to_string(),
        &token,
        small.len(),
        trickled(small, 10, Duration::from_millis(200)),
    ))
    .await;
    let (_, body) = blob_body();
    assert!(body.len() as u64 > crate::platform::config::SMALL_BODY_THRESHOLD);
    let large = answer(send(
        &api,
        format!("/spaces/{}/blobs", fixture.space()),
        &token,
        body.len(),
        trickled(body, 10, Duration::from_millis(200)),
    ))
    .await;
    let blobs = blob_count(&pool, fixture.space()).await;
    fixture.remove(&pool).await;

    assert_eq!(
        (small.0.as_u16(), error_code(&small.2).as_str()),
        (408, "request_timeout")
    );
    assert_eq!(large.0, StatusCode::OK, "{}", error_code(&large.2));
    assert_eq!(blobs, 1);
}

// --- Read budget ------------------------------------------------------------

/// Appends an operation of the owner's device with `bytes` of ciphertext,
/// past the page limit of these tests, so that a page holds it alone.
async fn large_operation(pool: &PgPool, fixture: &Fixture, bytes: usize) {
    let mut operation = fixture.operation();
    operation.ciphertext = vec![0x5a; bytes];
    operation.sign(&SigningKey::from_bytes(&[17; 32]));
    let appended = append_operation(pool, fixture.owner, &operation, 1 << 40, 1 << 40)
        .await
        .unwrap();
    assert!(matches!(appended, AppendResult::Accepted(2)));
}

/// A server whose pages hold 64 KiB, so a 200 KiB operation is an oversized
/// first row, with `adjust` on top.
async fn reading_api(adjust: impl FnOnce(&mut crate::platform::config::Config)) -> Http {
    unchecked_api(|config| {
        patient(config);
        config.max_operation_bytes = 64 * 1024;
        config.max_operation_page_bytes = 64 * 1024;
        adjust(config);
    })
    .await
}

/// Sends a read and returns its response without reading the body.
async fn read(api: &Http, user: Uuid, session: Uuid, uri: &str) -> axum::response::Response {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", fresh_token(api, user, session)),
        )
        .header(header::ACCEPT, "application/msgpack")
        .body(Body::empty())
        .unwrap();
    tokio::time::timeout(ANSWER, api.app.clone().oneshot(request))
        .await
        .expect("a read must be answered")
        .unwrap()
}

fn page_uri(fixture: &Fixture, since: u64) -> String {
    format!("/operations?space_id={}&since={since}", fixture.space())
}

/// The status, headers and body of a response answered at once.
async fn read_answer(response: axum::response::Response) -> Answer {
    let status = response.status();
    let headers = response.headers().clone();
    let body = tokio::time::timeout(ANSWER, to_bytes(response.into_body(), 64 << 20))
        .await
        .expect("a body must arrive")
        .unwrap();
    (status, headers, body.to_vec())
}

/// Waits until the response budget has `expected` free permits.
async fn response_permits(api: &Http, expected: usize, what: &str) {
    tokio::time::timeout(ANSWER, async {
        while api.state.response_byte_semaphore.available_permits() != expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{what}: {} free response permits, expected {expected}",
            api.state.response_byte_semaphore.available_permits()
        )
    });
}

/// Decodes a response as clients do: UUIDs as strings.
fn decoded<T: serde::de::DeserializeOwned>(body: &[u8]) -> T {
    let mut deserializer = rmp_serde::Deserializer::new(body).with_human_readable();
    T::deserialize(&mut deserializer).unwrap()
}

fn assert_busy_with(answer: &Answer, message: &str) {
    assert_busy(answer, message);
    assert_eq!(
        rmp_serde::from_slice::<ErrorResponse>(&answer.2)
            .unwrap()
            .message,
        message
    );
}

/// A page takes permits for its exact size, an oversized first row
/// included, holds them until its body is read or dropped, and a read past
/// the budget is refused with 503.
#[tokio::test]
async fn concurrent_reads_are_bounded_by_the_response_budget() {
    let pool = test_pool().await;
    // Eight permits of 64 KiB.
    let api = reading_api(|config| config.max_inflight_response_bytes = 512 * 1024).await;
    let all = api.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 200 * 1024).await;
    let owner = fixture.owner;

    // 200 KiB and its encoding: four permits each.
    let first = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let second = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let free_while_held = api.state.response_byte_semaphore.available_permits();
    let third = read_answer(read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await).await;

    // The first is read to its end and frees its permits.
    let first = read_answer(first).await;
    response_permits(&api, all - 4, "after the first page was read").await;
    let page: crate::features::operations::dto::ListOperationsResponse = decoded(&first.2);
    // A fourth read gets them, and frees them when it is dropped unread.
    let fourth = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let fourth_status = fourth.status();
    let free_with_fourth = api.state.response_byte_semaphore.available_permits();
    drop(fourth);
    response_permits(&api, all - 4, "after the fourth page was dropped").await;
    drop(second);
    response_permits(&api, all, "after every page was dropped").await;
    // An empty poll is answered and keeps nothing.
    let empty = read_answer(read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 2)).await).await;
    let free_after_empty = api.state.response_byte_semaphore.available_permits();
    fixture.remove(&pool).await;

    assert_eq!(free_while_held, all - 8, "two pages hold four permits each");
    assert_busy_with(&third, "response memory budget is exhausted");
    assert_eq!(first.0, StatusCode::OK, "{}", error_code(&first.2));
    assert_eq!(
        first
            .1
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some(first.2.len().to_string().as_str())
    );
    assert_eq!(page.operations.len(), 1);
    assert_eq!(page.operations[0].envelope.ciphertext.len(), 200 * 1024);
    assert_eq!(page.next_cursor, 2);
    assert_eq!(fourth_status, StatusCode::OK);
    assert_eq!(free_with_fourth, all - 8);
    assert_eq!(empty.0, StatusCode::OK, "{}", error_code(&empty.2));
    assert_eq!(free_after_empty, all);
}

/// One session reads at most four pages at once; its other sessions and the
/// session's next read after one ends are served.
#[tokio::test]
async fn one_session_reads_at_most_four_pages_at_once() {
    let pool = test_pool().await;
    let api = reading_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 200 * 1024).await;
    let owner = fixture.owner;
    let session = Uuid::new_v4();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(read(&api, owner, session, &page_uri(&fixture, 1)).await);
    }
    let held_statuses = held.iter().map(|page| page.status()).collect::<Vec<_>>();
    let fifth = read_answer(read(&api, owner, session, &page_uri(&fixture, 1)).await).await;
    let other_session =
        read_answer(read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await).await;
    // One page is read: the session may read again.
    let read_page = read_answer(held.pop().unwrap()).await;
    let again = read_answer(read(&api, owner, session, &page_uri(&fixture, 1)).await).await;
    drop(held);
    tokio::time::timeout(ANSWER, async {
        while api.state.read_shares.tracked() != (0, 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("finished reads leave no entries");
    fixture.remove(&pool).await;

    assert_eq!(held_statuses, vec![StatusCode::OK; 4]);
    assert_busy_with(&fifth, "this session has too many reads in flight");
    assert_eq!(other_session.0, StatusCode::OK);
    assert_eq!(read_page.0, StatusCode::OK);
    assert_eq!(again.0, StatusCode::OK, "{}", error_code(&again.2));
}

/// One account's pages hold at most its share of the response budget;
/// another account reads beside it.
#[tokio::test]
async fn one_account_cannot_hold_the_response_budget() {
    let pool = test_pool().await;
    let api = reading_api(|config| config.read_shares.account_bytes = 512 * 1024).await;
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 200 * 1024).await;
    let (member, _, _) = other_user(&pool, [45; 32]).await;
    join(&pool, fixture.space(), member, "reader", "active").await;
    let owner = fixture.owner;
    let first = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let second = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let third = read_answer(read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await).await;
    let other_account =
        read_answer(read(&api, member, Uuid::new_v4(), &page_uri(&fixture, 1)).await).await;
    let statuses = (first.status(), second.status());
    drop((first, second));
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(member)
        .execute(&pool)
        .await
        .unwrap();
    fixture.remove(&pool).await;

    assert_eq!(statuses, (StatusCode::OK, StatusCode::OK));
    assert_busy_with(&third, "this account's share of the response budget is in use");
    assert_eq!(other_account.0, StatusCode::OK, "{}", error_code(&other_account.2));
}

/// A reader that takes no frame for the idle timeout is cut: its permits go
/// back, and its body ends with an error, not as a short page.
#[tokio::test]
async fn a_stalled_reader_is_cut_after_the_idle_timeout() {
    let pool = test_pool().await;
    let api = reading_api(|config| {
        config.body_timeouts = BodyTimeouts {
            idle: Duration::from_secs(1),
            small_total: Duration::from_secs(600),
            max_total: Duration::from_secs(600),
        };
    })
    .await;
    let all = api.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 200 * 1024).await;
    let started = Instant::now();
    let stalled = read(&api, fixture.owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let status = stalled.status();
    let held = api.state.response_byte_semaphore.available_permits();
    response_permits(&api, all, "after the idle timeout").await;
    let freed_after = started.elapsed();
    let body = to_bytes(stalled.into_body(), 64 << 20).await;
    fixture.remove(&pool).await;

    assert_eq!(status, StatusCode::OK);
    assert!(held < all, "the page holds permits while it is sent");
    assert!(freed_after < Duration::from_secs(10), "{freed_after:?}");
    assert!(body.is_err(), "a cut page must not look complete");
}

/// A reader that keeps taking frames, too slowly for the whole page's
/// deadline, is cut at that deadline.
#[tokio::test]
async fn a_trickling_reader_is_cut_at_the_total_deadline() {
    let pool = test_pool().await;
    let api = reading_api(|config| {
        config.body_timeouts = BodyTimeouts {
            idle: Duration::from_secs(1),
            small_total: Duration::from_secs(2),
            max_total: Duration::from_secs(2),
        };
    })
    .await;
    let all = api.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 1024 * 1024).await;
    let response = read(&api, fixture.owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let started = Instant::now();
    let mut body = response.into_body().into_data_stream();
    let mut received = 0;
    let mut failed = false;
    // A frame every 300 ms: 17 frames take about 5 s, past the 2 s total.
    while let Some(frame) = body.next().await {
        match frame {
            Ok(frame) => received += frame.len(),
            Err(_) => {
                failed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let elapsed = started.elapsed();
    response_permits(&api, all, "after the total deadline").await;
    fixture.remove(&pool).await;

    assert!(failed, "the page must end with an error after {received} bytes");
    assert!(received < 1024 * 1024);
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

/// `GET /spaces` and `GET /spaces/trash` carry metadata and key packages of
/// every epoch: they take the same budget.
#[tokio::test]
async fn space_lists_are_bounded_by_the_response_budget() {
    let pool = test_pool().await;
    // Four permits: one list of about 200 KiB.
    let api = reading_api(|config| config.max_inflight_response_bytes = 256 * 1024).await;
    let all = api.state.response_byte_semaphore.available_permits();
    let active = Fixture::new(&pool).await;
    let owner = active.owner;
    // A second space of the same owner, in the trash.
    let trashed = Uuid::new_v4();
    sqlx::query("INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata, status, deleted_at) VALUES ($1, $2, $3, $3, $4, 'deleted', now())")
        .bind(trashed)
        .bind(active.workspace)
        .bind(owner)
        .bind(vec![8_u8; 150 * 1024])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1, $2, $3, 'owner', 1)")
        .bind(Uuid::new_v4())
        .bind(trashed)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE security_spaces SET encrypted_metadata=$2 WHERE id=$1")
        .bind(active.space())
        .bind(vec![9_u8; 150 * 1024])
        .execute(&pool)
        .await
        .unwrap();

    let spaces = read(&api, owner, Uuid::new_v4(), "/spaces").await;
    let spaces_status = spaces.status();
    let trash_while_held = read_answer(read(&api, owner, Uuid::new_v4(), "/spaces/trash").await).await;
    drop(spaces);
    response_permits(&api, all, "after the list was dropped").await;
    let trash = read(&api, owner, Uuid::new_v4(), "/spaces/trash").await;
    let spaces_while_held = read_answer(read(&api, owner, Uuid::new_v4(), "/spaces").await).await;
    let trash = read_answer(trash).await;
    let listed: crate::features::spaces::dto::ListSpacesResponse = decoded(&trash.2);
    response_permits(&api, all, "after the trash was read").await;
    active.remove(&pool).await;

    assert_eq!(spaces_status, StatusCode::OK);
    assert_busy_with(&trash_while_held, "response memory budget is exhausted");
    assert_busy_with(&spaces_while_held, "response memory budget is exhausted");
    assert_eq!(trash.0, StatusCode::OK, "{}", error_code(&trash.2));
    assert_eq!(listed.spaces.len(), 1);
    assert_eq!(listed.spaces[0].space_id, trashed);
    assert_eq!(listed.spaces[0].encrypted_metadata.len(), 150 * 1024);
}

/// An empty poll costs nothing: it is served while the response budget is
/// exhausted.
#[tokio::test]
async fn an_empty_poll_is_served_under_an_exhausted_budget() {
    let pool = test_pool().await;
    // Four permits: one 200 KiB page takes them all.
    let api = reading_api(|config| config.max_inflight_response_bytes = 256 * 1024).await;
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 200 * 1024).await;
    let owner = fixture.owner;
    let held = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let free_while_held = api.state.response_byte_semaphore.available_permits();
    let empty = read_answer(read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 2)).await).await;
    drop(held);
    fixture.remove(&pool).await;

    assert_eq!(free_while_held, 0, "the page holds the whole budget");
    assert_eq!(empty.0, StatusCode::OK, "{}", error_code(&empty.2));
    let page: crate::features::operations::dto::ListOperationsResponse = decoded(&empty.2);
    assert!(page.operations.is_empty());
    assert_eq!(page.next_cursor, 2);
}

/// Spaces of `owner` with `metadata` bytes each: one active, beside the
/// fixture's, so that `GET /spaces` carries both.
async fn widen_space_list(pool: &PgPool, fixture: &Fixture, metadata: usize) {
    sqlx::query("UPDATE security_spaces SET encrypted_metadata=$2 WHERE id=$1")
        .bind(fixture.space())
        .bind(vec![9_u8; metadata])
        .execute(pool)
        .await
        .unwrap();
}

/// An account that holds no other response may take one response above its
/// share, from the process's budget; while it holds another, it may not.
#[tokio::test]
async fn one_response_may_pass_the_account_share_when_it_is_alone() {
    let pool = test_pool().await;
    let api = reading_api(|config| config.read_shares.account_bytes = 160 * 1024).await;
    let all = api.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    // A 100 KiB page: within the share, two frames, so it stays held unread.
    large_operation(&pool, &fixture, 100 * 1024).await;
    // A 200 KiB list: over the share.
    widen_space_list(&pool, &fixture, 200 * 1024).await;
    let owner = fixture.owner;

    let page = read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await;
    let page_status = page.status();
    let beside_page = read_answer(read(&api, owner, Uuid::new_v4(), "/spaces").await).await;
    drop(page);
    response_permits(&api, all, "after the page was dropped").await;
    let alone = read(&api, owner, Uuid::new_v4(), "/spaces").await;
    let alone_status = alone.status();
    // While the over-share list is held, nothing else of the account fits.
    let beside_list = read_answer(read(&api, owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await).await;
    let alone = read_answer(alone).await;
    fixture.remove(&pool).await;

    assert_eq!(page_status, StatusCode::OK);
    assert_busy_with(&beside_page, "this account's share of the response budget is in use");
    assert_eq!(alone_status, StatusCode::OK, "{}", error_code(&alone.2));
    let listed: crate::features::spaces::dto::ListSpacesResponse = decoded(&alone.2);
    assert_busy_with(&beside_list, "this account's share of the response budget is in use");
    assert_eq!(listed.spaces[0].encrypted_metadata.len(), 200 * 1024);
}

/// Gives `fixture`'s owner a recovery package of its space at the current
/// epoch, a passkey, and an ownership offer of its space to `target`.
async fn fill_small_lists(pool: &PgPool, fixture: &Fixture, target: Uuid) {
    sqlx::query(
        "INSERT INTO security_space_recovery_keys (space_id, user_id, key_epoch, encrypted_key_package) \
         SELECT id, $2, current_key_epoch, $3 FROM security_spaces WHERE id = $1",
    )
    .bind(fixture.space())
    .bind(fixture.owner)
    .bind(vec![4_u8; 64])
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_passkeys (id, user_id, credential_id, passkey_data, encrypted_name) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(fixture.owner)
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .bind(vec![1_u8])
    .bind(vec![2_u8; 16])
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ownership_transfer_offers (id, resource_kind, resource_id, current_owner_id, target_user_id, expires_at) \
         VALUES ($1, 'security_space', $2, $3, $4, now() + interval '1 day')",
    )
    .bind(Uuid::new_v4())
    .bind(fixture.space())
    .bind(fixture.owner)
    .bind(target)
    .execute(pool)
    .await
    .unwrap();
}

/// The other lists that can grow past about 1 MiB are under the response
/// budget too: under an exhausted budget a non-empty list is refused with
/// 503 and an empty one is served; a non-member is refused with the single
/// 403 of the space routes, never told that the budget is in use.
#[tokio::test]
async fn small_lists_are_bounded_by_the_response_budget() {
    let pool = test_pool().await;
    let api = reading_api(|config| config.max_inflight_response_bytes = 256 * 1024).await;
    let reader = Fixture::new(&pool).await;
    large_operation(&pool, &reader, 200 * 1024).await;
    let filled = Fixture::new(&pool).await;
    let empty = Fixture::new(&pool).await;
    fill_small_lists(&pool, &filled, empty.owner).await;
    let space = filled.space();
    let held = read(&api, reader.owner, Uuid::new_v4(), &page_uri(&reader, 1)).await;
    let free_while_held = api.state.response_byte_semaphore.available_permits();

    let lists = [
        "/spaces/recovery-key-packages".to_owned(),
        format!("/spaces/{space}/members"),
        format!("/spaces/{space}/devices"),
        "/devices".to_owned(),
        "/auth/passkeys".to_owned(),
        "/ownership-transfers/outgoing".to_owned(),
    ];
    let mut refused = Vec::new();
    for uri in &lists {
        refused.push((
            uri.clone(),
            read_answer(read(&api, filled.owner, Uuid::new_v4(), uri).await).await,
        ));
    }
    let incoming = read_answer(
        read(&api, empty.owner, Uuid::new_v4(), "/ownership-transfers/incoming").await,
    )
    .await;
    let mut served = Vec::new();
    for uri in [
        "/spaces/recovery-key-packages",
        "/auth/passkeys",
        "/ownership-transfers/outgoing",
    ] {
        served.push((
            uri,
            read_answer(read(&api, empty.owner, Uuid::new_v4(), uri).await).await,
        ));
    }
    let mut outsider = Vec::new();
    for uri in [
        format!("/spaces/{space}/members"),
        format!("/spaces/{space}/devices"),
    ] {
        outsider.push((
            uri.clone(),
            read_answer(read(&api, empty.owner, Uuid::new_v4(), &uri).await).await,
        ));
    }
    drop(held);
    for fixture in [&reader, &filled, &empty] {
        fixture.remove(&pool).await;
    }

    assert_eq!(free_while_held, 0, "the page holds the whole budget");
    for (uri, answer) in &refused {
        assert_eq!(
            answer.0,
            StatusCode::SERVICE_UNAVAILABLE,
            "{uri}: {}",
            error_code(&answer.2)
        );
        assert_busy_with(answer, "response memory budget is exhausted");
    }
    assert_busy_with(&incoming, "response memory budget is exhausted");
    for (uri, answer) in &served {
        assert_eq!(answer.0, StatusCode::OK, "{uri}: {}", error_code(&answer.2));
    }
    for (uri, answer) in &outsider {
        assert_eq!(
            answer.0,
            StatusCode::FORBIDDEN,
            "{uri}: {}",
            error_code(&answer.2)
        );
    }
}

// --- Idle write timeout ------------------------------------------------------

/// A server on a real socket, through `bootstrap::serve`, that trusts any
/// well-signed access token.
struct Served {
    addr: std::net::SocketAddr,
    state: AppState,
    stop: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Served {
    async fn start(adjust: impl FnOnce(&mut crate::platform::config::Config)) -> Self {
        let mut config = test_config();
        config.database_url = required_test_database_url();
        adjust(&mut config);
        let store = Arc::new(InMemoryStore::new(Duration::from_secs(
            config.valkey_ttl_seconds,
        )));
        let mut state = AppState::new(server_pool().await, config, store).expect("app state");
        state.account_state_checks_enabled = false;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let handle = tokio::spawn(crate::app::bootstrap::serve(
            listener,
            state.clone(),
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            addr,
            state,
            stop: Some(stop),
            handle,
        }
    }

    /// Sends `GET uri` from a socket with a 4 KiB receive buffer and returns
    /// it with the response head read, and the body's `Content-Length`.
    async fn get(&self, user: Uuid, uri: &str) -> (tokio::net::TcpStream, usize, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut stream = socket.connect(self.addr).await.unwrap();
        let token = self
            .state
            .issue_access_token(user, &format!("oplog-{user}"), Uuid::new_v4())
            .unwrap();
        let head = format!(
            "GET {uri} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nAccept: application/msgpack\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut received = Vec::new();
        let mut chunk = [0_u8; 1024];
        let end = loop {
            if let Some(end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
            let read = tokio::time::timeout(ANSWER, stream.read(&mut chunk))
                .await
                .expect("a response head must arrive")
                .unwrap();
            assert!(read > 0, "the connection closed before the response head");
            received.extend_from_slice(&chunk[..read]);
        };
        let head = String::from_utf8_lossy(&received[..end]).to_lowercase();
        assert!(head.starts_with("http/1.1 200"), "{head}");
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .expect("a framed body has a length")
            .trim()
            .parse()
            .unwrap();
        (stream, length, received[end..].to_vec())
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        let _ = tokio::time::timeout(ANSWER, self.handle).await;
    }
}

/// Reads what is left of a response until the connection ends.
async fn drain(stream: &mut tokio::net::TcpStream) -> usize {
    use tokio::io::AsyncReadExt;
    let mut total = 0;
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        match tokio::time::timeout(ANSWER, stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) => return total,
            Ok(Ok(read)) => total += read,
            Err(_) => panic!("the connection must end"),
        }
    }
}

/// A client that stops reading mid-response has its connection closed once
/// the socket has taken no byte for the idle write timeout, and the
/// response's bytes go back to the budget. The body deadlines are far
/// longer, so only the write timeout can close it.
#[tokio::test]
async fn a_stalled_connection_is_closed_after_the_idle_write_timeout() {
    let pool = test_pool().await;
    let server = Served::start(|config| {
        patient(config);
        config.max_operation_bytes = 64 * 1024;
        config.max_operation_page_bytes = 64 * 1024;
        config.idle_write_timeout = Duration::from_secs(1);
    })
    .await;
    let all = server.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    // More than hyper's buffer and both sockets' buffers hold.
    large_operation(&pool, &fixture, 16 * 1024 * 1024).await;
    let (mut stream, length, first) = server.get(fixture.owner, &page_uri(&fixture, 1)).await;
    let stalled = Instant::now();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held_while_stalled = server.state.response_byte_semaphore.available_permits();
    let freed = tokio::time::timeout(ANSWER, async {
        while server.state.response_byte_semaphore.available_permits() != all {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let closed_after = stalled.elapsed();
    // A connection left open would keep sending once read again.
    let rest = if freed.is_ok() {
        drain(&mut stream).await
    } else {
        0
    };
    server.stop().await;
    fixture.remove(&pool).await;

    assert!(held_while_stalled < all, "the response is held while stalled");
    assert!(freed.is_ok(), "the stalled connection must be closed");
    assert!(
        closed_after >= Duration::from_secs(1),
        "closed after {closed_after:?}, before the idle write timeout"
    );
    assert!(
        closed_after < Duration::from_secs(10),
        "closed after {closed_after:?}"
    );
    assert!(
        first.len() + rest < length,
        "the client took {} of {length} bytes: the body was cut",
        first.len() + rest
    );
}

/// A client that reads slowly but steadily, never pausing for the idle
/// write timeout, gets the whole response however long it takes.
#[tokio::test]
async fn a_slow_steady_reader_is_not_cut_by_the_idle_write_timeout() {
    use tokio::io::AsyncReadExt;
    let pool = test_pool().await;
    let server = Served::start(|config| {
        patient(config);
        config.max_operation_bytes = 64 * 1024;
        config.max_operation_page_bytes = 64 * 1024;
        config.idle_write_timeout = Duration::from_secs(1);
    })
    .await;
    let all = server.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    // More than hyper's buffer and both sockets' buffers hold, so that the
    // server's writes wait for the reader again and again.
    large_operation(&pool, &fixture, 16 * 1024 * 1024).await;
    let started = Instant::now();
    let (mut stream, length, first) = server.get(fixture.owner, &page_uri(&fixture, 1)).await;
    let mut received = first.len();
    let mut chunk = vec![0_u8; 64 * 1024];
    // 256 KiB every 100 ms: about 6 s for the body, six idle timeouts.
    while received < length {
        let mut tick = 0;
        while tick < 256 * 1024 && received < length {
            let read = tokio::time::timeout(ANSWER, stream.read(&mut chunk))
                .await
                .expect("the body must keep coming")
                .unwrap();
            assert!(read > 0, "cut after {received} of {length} bytes");
            tick += read;
            received += read;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let took = started.elapsed();
    let freed = tokio::time::timeout(ANSWER, async {
        while server.state.response_byte_semaphore.available_permits() != all {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    server.stop().await;
    fixture.remove(&pool).await;

    assert_eq!(received, length);
    assert!(freed.is_ok(), "the read gives its bytes back");
    assert!(
        took > Duration::from_secs(3),
        "the read took {took:?}: it must outlast the idle write timeout"
    );
}

/// The small lists are budgeted by bytes, not by the session's count of
/// reads: a session holding its four pages still lists its devices, its
/// passkeys, a space's members and its offers (the web settings page asks
/// for six such lists at once). They still count against the account's
/// bytes and the process's budget.
#[tokio::test]
async fn small_lists_do_not_take_the_session_read_places() {
    let pool = test_pool().await;
    let api = reading_api(|_| {}).await;
    let fixture = Fixture::new(&pool).await;
    large_operation(&pool, &fixture, 200 * 1024).await;
    let other = Fixture::new(&pool).await;
    fill_small_lists(&pool, &fixture, other.owner).await;
    let owner = fixture.owner;
    let space = fixture.space();
    let session = Uuid::new_v4();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(read(&api, owner, session, &page_uri(&fixture, 1)).await);
    }
    let fifth = read_answer(read(&api, owner, session, &page_uri(&fixture, 1)).await).await;
    let mut lists = Vec::new();
    for uri in [
        "/spaces/recovery-key-packages".to_owned(),
        format!("/spaces/{space}/members"),
        format!("/spaces/{space}/devices"),
        "/devices".to_owned(),
        "/auth/passkeys".to_owned(),
        "/ownership-transfers/incoming".to_owned(),
        "/ownership-transfers/outgoing".to_owned(),
    ] {
        lists.push((
            uri.clone(),
            read_answer(read(&api, owner, session, &uri).await).await,
        ));
    }
    drop(held);
    for fixture in [&fixture, &other] {
        fixture.remove(&pool).await;
    }

    assert_busy_with(&fifth, "this session has too many reads in flight");
    for (uri, answer) in &lists {
        assert_eq!(answer.0, StatusCode::OK, "{uri}: {}", error_code(&answer.2));
    }
}

/// A response above the process's whole budget is refused even for an
/// account that holds nothing else.
#[tokio::test]
async fn a_response_above_the_process_budget_is_refused() {
    let pool = test_pool().await;
    let api = reading_api(|config| {
        config.max_inflight_response_bytes = 256 * 1024;
        config.read_shares.account_bytes = 160 * 1024;
    })
    .await;
    let fixture = Fixture::new(&pool).await;
    widen_space_list(&pool, &fixture, 300 * 1024).await;
    let refused = read_answer(read(&api, fixture.owner, Uuid::new_v4(), "/spaces").await).await;
    let free = api.state.response_byte_semaphore.available_permits();
    fixture.remove(&pool).await;

    // The lone cap is never below the share; here both are 160 KiB.
    assert_busy_with(&refused, "this account's share of the response budget is in use");
    assert_eq!(free, 4, "a refused read holds nothing");
}

// --- The lone over-share cap ------------------------------------------------

/// A process budget of 834 permits (52.1 MiB). The largest single page, one
/// rotation snapshot row, takes 401 of them, and each account's share is
/// that page (401 permits, as the configuration requires), so a lone
/// over-share response may take at most 834 - 401 = 433 permits (27.1 MiB).
async fn capped_api() -> Http {
    reading_api(|config| {
        config.max_inflight_response_bytes = 834 * 64 * 1024;
        config.read_shares.account_bytes = 401 * 64 * 1024;
    })
    .await
}

/// The lone cap of `capped_api`, in bytes.
const LONE_CAP: usize = 433 * 64 * 1024;

/// A lone list above the cap is refused while the budget is otherwise empty.
#[tokio::test]
async fn a_lone_list_above_the_cap_is_refused() {
    let pool = test_pool().await;
    let api = capped_api().await;
    let all = api.state.response_byte_semaphore.available_permits();
    let fixture = Fixture::new(&pool).await;
    widen_space_list(&pool, &fixture, LONE_CAP + 1).await;
    let refused = read_answer(read(&api, fixture.owner, Uuid::new_v4(), "/spaces").await).await;
    let free = api.state.response_byte_semaphore.available_permits();
    fixture.remove(&pool).await;

    assert_eq!(all, 834);
    assert_busy_with(&refused, "this account's share of the response budget is in use");
    assert_eq!(free, all, "a refused read holds nothing");
}

/// A lone list just under the cap is served; while it is held, another
/// account's page of one maximum-size row is served too.
#[tokio::test]
async fn a_lone_list_under_the_cap_leaves_room_for_the_largest_page() {
    let pool = test_pool().await;
    let api = capped_api().await;
    let lone = Fixture::new(&pool).await;
    widen_space_list(&pool, &lone, LONE_CAP - 8 * 1024).await;
    let other = Fixture::new(&pool).await;
    large_operation(
        &pool,
        &other,
        crate::features::spaces::services::ROTATION_SNAPSHOT_MAX_BYTES,
    )
    .await;
    let list = read(&api, lone.owner, Uuid::new_v4(), "/spaces").await;
    let list_status = list.status();
    let page = read(&api, other.owner, Uuid::new_v4(), &page_uri(&other, 1)).await;
    let page_status = page.status();
    let page = if page_status == StatusCode::OK {
        None
    } else {
        Some(read_answer(page).await)
    };
    drop(list);
    for fixture in [&lone, &other] {
        fixture.remove(&pool).await;
    }

    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(
        page_status,
        StatusCode::OK,
        "{}",
        page.map(|page| error_code(&page.2)).unwrap_or_default()
    );
}

/// While an account holds an over-share response, its own empty poll is
/// still served: a read of zero bytes passes the share.
#[tokio::test]
async fn an_empty_poll_is_served_beside_the_accounts_over_share_response() {
    let pool = test_pool().await;
    let api = capped_api().await;
    let fixture = Fixture::new(&pool).await;
    // Over the share, within the cap.
    widen_space_list(&pool, &fixture, LONE_CAP - 8 * 1024).await;
    let list = read(&api, fixture.owner, Uuid::new_v4(), "/spaces").await;
    let list_status = list.status();
    let empty = read_answer(read(&api, fixture.owner, Uuid::new_v4(), &page_uri(&fixture, 1)).await).await;
    drop(list);
    fixture.remove(&pool).await;

    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(empty.0, StatusCode::OK, "{}", error_code(&empty.2));
    let page: crate::features::operations::dto::ListOperationsResponse = decoded(&empty.2);
    assert!(page.operations.is_empty());
}

/// Whatever lone list an account asks for, the page of one maximum-size row
/// of another account still fits beside it: here the list (40 MiB) is over
/// the cap but within the process's budget.
#[tokio::test]
async fn the_largest_page_is_served_beside_any_lone_list() {
    let pool = test_pool().await;
    let api = capped_api().await;
    let lone = Fixture::new(&pool).await;
    widen_space_list(&pool, &lone, 40 * 1024 * 1024).await;
    let other = Fixture::new(&pool).await;
    large_operation(
        &pool,
        &other,
        crate::features::spaces::services::ROTATION_SNAPSHOT_MAX_BYTES,
    )
    .await;
    let list = read(&api, lone.owner, Uuid::new_v4(), "/spaces").await;
    let page = read(&api, other.owner, Uuid::new_v4(), &page_uri(&other, 1)).await;
    let page_status = page.status();
    let page = if page_status == StatusCode::OK {
        None
    } else {
        Some(read_answer(page).await)
    };
    drop(list);
    for fixture in [&lone, &other] {
        fixture.remove(&pool).await;
    }

    assert_eq!(
        page_status,
        StatusCode::OK,
        "{}",
        page.map(|page| error_code(&page.2)).unwrap_or_default()
    );
}
