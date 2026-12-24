//! Readiness and outage behaviour with PostgreSQL up and Valkey down or silent.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::util::ServiceExt;

use crate::{
    app::router::build_router,
    platform::{
        state::AppState,
        state_store::{StateStore, ValkeyConfig, ValkeyStore},
        test_support::{required_test_database_url, test_config},
    },
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

async fn pool() -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&required_test_database_url())
        .await
        .expect("connect postgres");
    MIGRATOR.run(&pool).await.expect("run migrations");
    pool
}

fn valkey_store(url: &str) -> Arc<ValkeyStore> {
    Arc::new(
        ValkeyStore::new(ValkeyConfig::new(
            url,
            "kamori:test:outage:",
            Duration::from_secs(300),
        ))
        .expect("valkey store"),
    )
}

fn app(pool: PgPool, store: Arc<dyn StateStore>) -> (Router, AppState) {
    let mut config = test_config();
    config.database_url = required_test_database_url();
    let mut state = AppState::new(pool, config, store).expect("app state");
    state.account_state_checks_enabled = false;
    (build_router(state.clone()).expect("router"), state)
}

async fn get(app: &Router, uri: &str, bearer: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn post_signin_start(app: &Router) -> StatusCode {
    let request = Request::builder()
        .method("POST")
        .uri("/auth/signin/start")
        .header(header::CONTENT_TYPE, "application/msgpack")
        .header(header::ACCEPT, "application/msgpack")
        .body(Body::from(Vec::new()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn readiness_ignores_valkey() {
    let (app, state) = app(pool().await, valkey_store("valkey://127.0.0.1:1/0"));
    let (status, _) = get(&app, "/health/ready", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, metrics) = get(
        &app,
        "/metrics",
        Some(&state.config.metrics_bearer_token.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        metrics.lines().any(|line| line == "kamori_valkey_up 0"),
        "metrics must report Valkey down: {metrics}"
    );
}

#[tokio::test]
async fn readiness_is_unavailable_while_draining() {
    let (app, state) = app(pool().await, valkey_store("valkey://127.0.0.1:1/0"));
    // A first answer warms the one-second cache with "ready".
    let (status, _) = get(&app, "/health/ready", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!state.lifecycle.is_shutting_down());

    state.lifecycle.begin_shutdown();
    // The very next call, still inside the cache window, must be draining.
    let (status, body) = get(&app, "/health/ready", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("\"status\":\"draining\""), "{body}");
    // Liveness stays up so the orchestrator does not kill a draining node.
    let (status, _) = get(&app, "/health/live", None).await;
    assert_eq!(status, StatusCode::OK);
}

async fn metrics_text(app: &Router, state: &AppState) -> String {
    let (status, metrics) = get(
        app,
        "/metrics",
        Some(&state.config.metrics_bearer_token.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    metrics
}

#[tokio::test]
async fn metrics_report_the_wal_archiver() {
    let (app, state) = app(pool().await, valkey_store("valkey://127.0.0.1:1/0"));
    let metrics = metrics_text(&app, &state).await;
    for name in [
        "kamori_postgres_wal_archive_last_success_timestamp_seconds",
        "kamori_postgres_wal_archive_last_failure_timestamp_seconds",
        "kamori_postgres_wal_archive_pending_segments",
    ] {
        assert!(
            metrics.contains(&format!("# TYPE {name} gauge\n")),
            "missing TYPE for {name}: {metrics}"
        );
        assert!(
            metrics
                .lines()
                .any(|line| line.starts_with(&format!("{name} "))),
            "missing sample for {name}: {metrics}"
        );
    }
    // The test database does not archive WAL.
    assert!(
        metrics
            .lines()
            .any(|line| line == "kamori_postgres_wal_archive_pending_segments 0"),
        "pending segments must be 0 without archiving: {metrics}"
    );
}

#[tokio::test]
async fn metrics_report_the_cleanup_counters() {
    let (app, state) = app(pool().await, valkey_store("valkey://127.0.0.1:1/0"));
    let metrics = metrics_text(&app, &state).await;
    for name in [
        "kamori_cleanup_skipped_total",
        "kamori_cleanup_stopped_total",
    ] {
        assert!(
            metrics.contains(&format!("# TYPE {name} counter\n")),
            "missing TYPE for {name}: {metrics}"
        );
        assert!(
            metrics.lines().any(|line| line == format!("{name} 0")),
            "missing sample for {name}: {metrics}"
        );
    }
}

#[tokio::test]
async fn metrics_endpoint_has_no_dynamic_labels() {
    let (app, state) = app(pool().await, valkey_store("valkey://127.0.0.1:1/0"));
    let metrics = metrics_text(&app, &state).await;
    for name in [
        "kamori_valkey_up",
        "kamori_cleanup_skipped_total",
        "kamori_cleanup_stopped_total",
        "kamori_postgres_wal_archive_last_success_timestamp_seconds",
        "kamori_postgres_wal_archive_last_failure_timestamp_seconds",
        "kamori_postgres_wal_archive_pending_segments",
    ] {
        assert!(
            metrics
                .lines()
                .any(|line| line.starts_with(&format!("{name} "))),
            "missing {name}: {metrics}"
        );
    }
    // The only label is the step of a refused operator sign-in, one of three.
    let labelled: Vec<_> = metrics.lines().filter(|line| line.contains('{')).collect();
    assert_eq!(
        labelled,
        ["name", "passkey", "code"]
            .map(|step| format!("kamori_operator_sign_in_failures_total{{step=\"{step}\"}} 0"))
    );
}

#[tokio::test]
async fn readiness_is_unavailable_without_postgres() {
    let dead_pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(1))
        .connect_lazy("postgres://kamori:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let store = Arc::new(crate::platform::state_store::InMemoryStore::new(
        Duration::from_secs(60),
    ));
    let (app, _) = app(dead_pool, store);
    let (status, _) = get(&app, "/health/ready", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_hanging_valkey_does_not_stall_requests() {
    // A listener that accepts connections and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            sockets.push(socket);
        }
    });
    let store = valkey_store(&format!("valkey://127.0.0.1:{port}/0"));
    let (app, _) = app(pool().await, store);

    // Readiness is the first call, so it would pay for the first connection
    // attempt if it went through the Valkey request guard.
    let started = Instant::now();
    let (status, _) = get(&app, "/health/ready", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "GET /health/ready took {:?} with a silent Valkey",
        started.elapsed()
    );

    let started = Instant::now();
    let (status, _) = get(&app, "/operations", None).await;
    let elapsed = started.elapsed();
    assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        elapsed < Duration::from_secs(2),
        "GET /operations took {elapsed:?} with a silent Valkey"
    );
    let started = Instant::now();
    assert_eq!(
        post_signin_start(&app).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "signin/start took {:?} with a silent Valkey",
        started.elapsed()
    );
    held.abort();
}

#[tokio::test]
async fn a_failed_connection_is_remembered_briefly() {
    let store = valkey_store("valkey://127.0.0.1:1/0");
    let (app, _) = app(pool().await, store.clone());
    for _ in 0..10 {
        let (status, _) = get(&app, "/operations", None).await;
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
    assert_eq!(
        store.connection_attempts(),
        1,
        "ten requests inside two seconds must make one connection attempt"
    );
}
