//! Rate-limiter behaviour seen from outside: CORS and metrics on rejected
//! requests, and the per-attempt limit of the browser sign-in poll.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, Response, StatusCode, header},
};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::postgres::PgPoolOptions;
use tower::util::ServiceExt;
use uuid::Uuid;

use crate::{
    app::router::build_router,
    features::auth::dto::{
        DeviceAuthorizationStartRequest, DeviceAuthorizationStartResponse,
        DeviceAuthorizationStatus, DeviceAuthorizationTokenRequest,
        DeviceAuthorizationTokenResponse,
    },
    platform::{
        config::Config,
        state::AppState,
        test_support::{required_test_database_url, test_config, test_valkey_store},
    },
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

const CONSUMER_ORIGIN: &str = "http://localhost:4173";
const ADMIN_ORIGIN: &str = "https://admin.example.com";

async fn app_with(configure: impl FnOnce(&mut Config)) -> (Router, AppState) {
    let mut config = test_config();
    config.database_url = required_test_database_url();
    configure(&mut config);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&config.database_url)
        .await
        .expect("connect postgres");
    MIGRATOR.run(&pool).await.expect("run migrations");
    let mut state = AppState::new(pool, config, Arc::new(test_valkey_store())).expect("app state");
    state.account_state_checks_enabled = false;
    (build_router(state.clone()).expect("router"), state)
}

async fn send(app: &Router, request: Request<Body>) -> Response<Body> {
    app.clone().oneshot(request).await.expect("response")
}

fn msgpack_post<T: Serialize>(path: &str, payload: &T) -> Request<Body> {
    let mut body = Vec::new();
    payload
        .serialize(
            &mut rmp_serde::Serializer::new(&mut body)
                .with_struct_map()
                .with_human_readable(),
        )
        .expect("encode msgpack");
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/msgpack")
        .header(header::ACCEPT, "application/msgpack")
        .body(Body::from(body))
        .expect("request")
}

async fn decode<T: DeserializeOwned>(response: Response<Body>) -> T {
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let mut deserializer = rmp_serde::Deserializer::new(&bytes[..]).with_human_readable();
    T::deserialize(&mut deserializer).expect("decode msgpack")
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn get_with_origin(path: &str, origin: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header(header::ORIGIN, origin)
        .body(Body::empty())
        .expect("request")
}

#[tokio::test]
async fn a_rate_limited_answer_carries_cors_and_exposes_retry_after() {
    let (app, _) = app_with(|config| config.api_rate_limit_per_minute = 1).await;
    let first = send(&app, get_with_origin("/operations", CONSUMER_ORIGIN)).await;
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
    let second = send(&app, get_with_origin("/operations", CONSUMER_ORIGIN)).await;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        header_str(second.headers(), "access-control-allow-origin"),
        Some(CONSUMER_ORIGIN)
    );
    assert!(
        header_str(second.headers(), "access-control-expose-headers")
            .is_some_and(|value| value.to_ascii_lowercase().contains("retry-after")),
        "Retry-After must be readable by the page: {:?}",
        second.headers()
    );
    assert!(second.headers().get(header::RETRY_AFTER).is_some());
}

#[tokio::test]
async fn a_request_guard_refusal_carries_cors() {
    let (app, state) = app_with(|_| {}).await;
    let token = state
        .issue_access_token(Uuid::new_v4(), "guard-cors", Uuid::new_v4())
        .expect("access token");
    let response = send(
        &app,
        Request::builder()
            .method("POST")
            .uri("/operations")
            .header(header::ORIGIN, CONSUMER_ORIGIN)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::LENGTH_REQUIRED);
    assert_eq!(
        header_str(response.headers(), "access-control-allow-origin"),
        Some(CONSUMER_ORIGIN)
    );
}

#[tokio::test]
async fn rejected_requests_are_counted() {
    let (app, state) = app_with(|config| config.api_rate_limit_per_minute = 1).await;
    // The first answer is a 404, the second a 429.
    let first = send(&app, get_with_origin("/no-such-path", CONSUMER_ORIGIN)).await;
    assert_eq!(first.status(), StatusCode::NOT_FOUND);
    let second = send(&app, get_with_origin("/no-such-path", CONSUMER_ORIGIN)).await;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    let rendered = state.http_metrics.render();
    assert!(
        rendered
            .lines()
            .any(|line| line == "kamori_http_responses_4xx_total 2"),
        "the 429 must be counted: {rendered}"
    );
    assert!(
        rendered
            .lines()
            .any(|line| line == "kamori_http_requests_total 2"),
        "rejected requests must be counted: {rendered}"
    );
    assert!(!rendered.contains('{'), "metrics carry labels: {rendered}");
}

#[tokio::test]
async fn a_guard_refusal_is_counted_as_a_4xx() {
    let (app, state) = app_with(|_| {}).await;
    let token = state
        .issue_access_token(Uuid::new_v4(), "guard-count", Uuid::new_v4())
        .expect("access token");
    let response = send(
        &app,
        Request::builder()
            .method("POST")
            .uri("/operations")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::LENGTH_REQUIRED);
    assert!(
        state
            .http_metrics
            .render()
            .lines()
            .any(|line| line == "kamori_http_responses_4xx_total 1")
    );
}

#[tokio::test]
async fn admin_origin_gets_no_consumer_cors_on_rejection() {
    let (app, _) = app_with(|config| config.api_rate_limit_per_minute = 1).await;
    let _ = send(&app, get_with_origin("/operations", ADMIN_ORIGIN)).await;
    let limited = send(&app, get_with_origin("/operations", ADMIN_ORIGIN)).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        limited
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "an operator origin must not be allowed by the consumer policy"
    );
}

#[tokio::test]
async fn operator_paths_get_the_operator_policy_on_rejection() {
    let (app, _) = app_with(|config| config.api_rate_limit_per_minute = 1).await;
    let _ = send(&app, get_with_origin("/admin-api/auth/start", ADMIN_ORIGIN)).await;
    let limited = send(&app, get_with_origin("/admin-api/auth/start", ADMIN_ORIGIN)).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        header_str(limited.headers(), "access-control-allow-origin"),
        Some(ADMIN_ORIGIN)
    );
    let consumer = send(
        &app,
        get_with_origin("/admin-api/auth/start", CONSUMER_ORIGIN),
    )
    .await;
    assert!(
        consumer
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "a consumer origin must not be allowed on operator paths"
    );
}

async fn start_flow(app: &Router) -> DeviceAuthorizationStartResponse {
    let response = send(
        app,
        msgpack_post(
            "/auth/device-authorization/start",
            &DeviceAuthorizationStartRequest {
                hpke_public_key: kamori_crypto::CryptoEngine::generate_x25519_keypair()
                    .public_key
                    .to_vec(),
            },
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    decode(response).await
}

fn poll(flow_id: Uuid, secret: &str) -> Request<Body> {
    msgpack_post(
        "/auth/device-authorization/token",
        &DeviceAuthorizationTokenRequest {
            flow_id,
            device_secret: secret.to_string(),
        },
    )
}

#[tokio::test]
async fn browser_sign_in_polls_are_limited_per_attempt_not_per_ip() {
    let (app, _) = app_with(|config| config.auth_rate_limit_per_minute = 30).await;
    let attempt_a = start_flow(&app).await;
    let attempt_b = start_flow(&app).await;
    for number in 1..=40 {
        let response = send(&app, poll(attempt_a.flow_id, &attempt_a.device_secret)).await;
        assert_eq!(response.status(), StatusCode::OK, "poll {number} of A");
        let body: DeviceAuthorizationTokenResponse = decode(response).await;
        assert_eq!(body.status, DeviceAuthorizationStatus::Pending);
    }
    let limited = send(&app, poll(attempt_a.flow_id, &attempt_a.device_secret)).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header_str(limited.headers(), "retry-after"), Some("2"));
    let error: crate::features::common::ErrorResponse = decode(limited).await;
    assert_eq!(error.code, "rate_limited");

    let other = send(&app, poll(attempt_b.flow_id, &attempt_b.device_secret)).await;
    assert_eq!(other.status(), StatusCode::OK);
    let signin = send(
        &app,
        msgpack_post("/auth/signin/start", &serde_json::json!({})),
    )
    .await;
    assert_ne!(signin.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn polls_with_a_wrong_secret_do_not_use_the_attempt_budget() {
    let (app, state) = app_with(|config| config.api_rate_limit_per_minute = 10_000).await;
    let attempt = start_flow(&app).await;
    for _ in 0..50 {
        let response = send(&app, poll(attempt.flow_id, "not-the-secret")).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let response = send(&app, poll(attempt.flow_id, &attempt.device_secret)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: DeviceAuthorizationTokenResponse = decode(response).await;
    assert_eq!(body.status, DeviceAuthorizationStatus::Pending);

    let unknown = Uuid::new_v4();
    for _ in 0..3 {
        let response = send(&app, poll(unknown, "whatever")).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let counter = state
        .state_store
        .get(&format!("rate:device-flow:{unknown}"))
        .await
        .expect("read counter");
    assert!(counter.is_none(), "no counter for an unknown attempt");
}
