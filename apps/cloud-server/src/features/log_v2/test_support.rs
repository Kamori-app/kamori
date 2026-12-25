//! A database of its own for each test of the v2 log: the schema has a fixed
//! name, so tests in one database would see each other's rows. And a server
//! over it.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tower::ServiceExt;
use uuid::Uuid;

use super::schema;
use crate::{
    app::router::build_router,
    platform::{
        config::Config,
        state::AppState,
        state_store::InMemoryStore,
        test_support::{required_test_database_url, test_config},
    },
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub(crate) struct TestDatabase {
    pub pool: PgPool,
    name: String,
}

impl TestDatabase {
    /// The release migrations and the schema of the log.
    pub(crate) async fn create() -> TestDatabase {
        let database = Self::migrated().await;
        schema::install(&database.pool).await.expect("install");
        database
    }

    /// The release migrations only.
    pub(super) async fn migrated() -> TestDatabase {
        let name = format!("kamori_v2_{}", Uuid::new_v4().simple());
        administer(format!("CREATE DATABASE {name}")).await;
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options().database(&name))
            .await
            .expect("connect to the test database");
        MIGRATOR.run(&pool).await.expect("run migrations");
        TestDatabase { pool, name }
    }

    pub(crate) async fn close(self) {
        self.pool.close().await;
        administer(format!("DROP DATABASE {} WITH (FORCE)", self.name)).await;
    }
}

fn options() -> PgConnectOptions {
    required_test_database_url().parse().expect("database URL")
}

/// Runs one statement in the database the tests were given.
async fn administer(statement: String) {
    use sqlx::{ConnectOptions as _, Connection as _};
    let mut connection = options().connect().await.expect("connect postgres");
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(&mut connection)
        .await
        .expect("administer the test database");
    connection.close().await.expect("close the connection");
}

/// The whole server over a database of its own. Sessions are checked against
/// the database, as in production.
pub(crate) struct TestServer {
    pub database: TestDatabase,
    pub state: AppState,
}

/// A live session of a new account's device.
pub(crate) struct Session {
    pub device_id: Uuid,
    pub token: String,
}

#[derive(Debug, PartialEq)]
pub(crate) struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl TestServer {
    pub(crate) async fn start(adjust: impl FnOnce(&mut Config)) -> TestServer {
        let database = TestDatabase::create().await;
        let mut config = test_config();
        adjust(&mut config);
        let store = Arc::new(InMemoryStore::new(Duration::from_secs(
            config.valkey_ttl_seconds,
        )));
        let state = AppState::new(database.pool.clone(), config, store).expect("app state");
        assert!(state.account_state_checks_enabled);
        TestServer { database, state }
    }

    pub(crate) async fn close(self) {
        self.database.close().await;
    }

    fn app(&self) -> Router {
        build_router(self.state.clone()).expect("router")
    }

    pub(crate) async fn session(&self) -> Session {
        self.session_of(Some(Uuid::new_v4())).await
    }

    /// Without a device it is a session before enrollment, its `device_id` nil.
    pub(crate) async fn session_of(&self, device_id: Option<Uuid>) -> Session {
        let pool = &self.database.pool;
        let (user_id, session_id) = (Uuid::new_v4(), Uuid::new_v4());
        let username = format!("log-{user_id}");
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, encrypted_master_key, \
             public_key_bundle, recovery_verifier_hash) VALUES ($1, $2, $3, $4, $3, $5)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(vec![1_u8])
        .bind(vec![2_u8; 49])
        .bind(vec![3_u8; 32])
        .execute(pool)
        .await
        .expect("insert user");
        if let Some(device_id) = device_id {
            sqlx::query(
                "INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, \
                 encrypted_name, platform) VALUES ($1, $2, $3, $3, $4, 'web')",
            )
            .bind(device_id)
            .bind(user_id)
            .bind(vec![4_u8; 32])
            .bind(vec![5_u8])
            .execute(pool)
            .await
            .expect("insert device");
        }
        sqlx::query(
            "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, device_id) \
             VALUES ($1, $2, $3, now() + interval '1 day', $4)",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(session_id.as_bytes().repeat(2))
        .bind(device_id)
        .execute(pool)
        .await
        .expect("insert session");
        let token = self
            .state
            .issue_access_token(user_id, &username, session_id)
            .expect("access token");
        let device_id = device_id.unwrap_or_default();
        Session { device_id, token }
    }

    /// Sends a request; `length` is the `Content-Length` it declares.
    pub(crate) async fn send(
        &self,
        session: &Session,
        (method, path): (&str, &str),
        length: Option<usize>,
        body: Body,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", session.token))
            .header(header::CONTENT_TYPE, "application/msgpack");
        if let Some(length) = length {
            request = request.header(header::CONTENT_LENGTH, length);
        }
        let response = self
            .app()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        Answer {
            status: response.status(),
            headers: response.headers().clone(),
            body: to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("response body")
                .to_vec(),
        }
    }
}
