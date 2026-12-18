// Graceful shutdown and start-up checks against real repositories in disposable schemas.
use crate::platform::{
    config::Config,
    security::opaque::OpaqueServer,
    test_support::required_test_valkey_url,
};
use base64::Engine as _;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};

struct Running {
    addr: SocketAddr,
    state: AppState,
    stop: Option<oneshot::Sender<()>>,
    handle: JoinHandle<anyhow::Result<()>>,
}

impl Running {
    async fn start(pool: PgPool, grace_seconds: u64) -> Self {
        let mut config = test_config();
        config.database_url = required_test_database_url();
        config.shutdown_grace_seconds = grace_seconds;
        let store = Arc::new(InMemoryStore::new(Duration::from_secs(
            config.valkey_ttl_seconds,
        )));
        let mut state = AppState::new(pool, config, store).expect("app state");
        state.account_state_checks_enabled = false;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let handle = tokio::spawn(crate::app::bootstrap::serve(
            listener,
            state.clone(),
            async move {
                if stopped.await.is_err() {
                    std::future::pending::<()>().await;
                }
            },
        ));
        Self {
            addr,
            state,
            stop: Some(stop),
            handle,
        }
    }

    fn token(&self, user: Uuid) -> String {
        self.state
            .issue_access_token(user, &format!("oplog-{user}"), Uuid::new_v4())
            .unwrap()
    }

    /// Delivers the stop signal and waits until the lifecycle has seen it.
    async fn signal(&mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !self.state.lifecycle.is_shutting_down() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the stop signal must reach the lifecycle");
    }
}

async fn raw_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Vec<u8>,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/msgpack\r\nAccept: application/msgpack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut response = Vec::new();
    // A reset after the server is gone ends the read; the status line is what counts.
    let _ = stream.read_to_end(&mut response).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, response)
}

#[tokio::test]
async fn shutdown_waits_for_a_request_in_flight() {
    let (admin, pool, schema) = admission_database().await;
    let owner = Uuid::new_v4();
    let (_, envelope) = operation_fixture(&pool, owner).await;
    let space = envelope.space_id;
    let label = format!("drain-{owner}");
    let mut server = Running::start(admission_pool(&schema, &label, 4).await, 20).await;
    let token = server.token(owner);

    // The write waits for the space lock that the test holds.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM security_spaces WHERE id=$1 FOR UPDATE")
        .bind(space)
        .execute(&mut *gate)
        .await
        .unwrap();
    let addr = server.addr;
    let request = tokio::spawn(async move {
        raw_request(addr, "DELETE", &format!("/spaces/{space}"), &token, Vec::new()).await
    });
    waiting(&pool, &label).await;

    server.signal().await;
    // Draining must not cut the request short, and serve must keep waiting for it.
    assert!(!request.is_finished());
    assert!(!server.handle.is_finished());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !server.handle.is_finished(),
        "serve must still be waiting for the request"
    );
    gate.commit().await.unwrap();

    let (status, _) = tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .expect("the in-flight request must finish")
        .unwrap();
    assert_eq!(status, 200);
    tokio::time::timeout(Duration::from_secs(10), server.handle)
        .await
        .expect("serve must return once the request is done")
        .unwrap()
        .expect("serve must end cleanly");
    let status: String = sqlx::query_scalar("SELECT status FROM security_spaces WHERE id=$1")
        .bind(space)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "deleted");
    drop_admission_database(&admin, pool, &schema).await;
}

#[tokio::test]
async fn shutdown_gives_up_after_the_grace_period() {
    let (admin, pool, schema) = admission_database().await;
    let owner = Uuid::new_v4();
    let (_, envelope) = operation_fixture(&pool, owner).await;
    let space = envelope.space_id;
    let label = format!("grace-{owner}");
    let mut server = Running::start(admission_pool(&schema, &label, 4).await, 1).await;
    let token = server.token(owner);

    // This request never finishes while the test holds the lock.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM security_spaces WHERE id=$1 FOR UPDATE")
        .bind(space)
        .execute(&mut *gate)
        .await
        .unwrap();
    let addr = server.addr;
    let request = tokio::spawn(async move {
        raw_request(addr, "DELETE", &format!("/spaces/{space}"), &token, Vec::new()).await
    });
    waiting(&pool, &label).await;

    let started = Instant::now();
    server.signal().await;
    tokio::time::timeout(Duration::from_secs(10), &mut server.handle)
        .await
        .expect("serve must return after the grace period")
        .unwrap()
        .expect("serve must end cleanly");
    // A sleep never ends early, so the lower bound holds under load too.
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "serve returned after {:?}, before the grace period ended",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "serve took {:?} with a one-second grace period",
        started.elapsed()
    );
    // Clean up: let the abandoned request finish.
    gate.rollback().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), request).await;
    server.state.pool.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}

fn rotation_body(base: &OperationEnvelopeV1, owner: Uuid, rotation_id: Uuid) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut snapshot = base.clone();
    snapshot.key_epoch = 2;
    snapshot.envelope_kind = EnvelopeKind::Snapshot;
    snapshot.client_op_id = Uuid::new_v4();
    snapshot.sign(&key);
    let mut body = Vec::new();
    RotateSpaceKeyRequest {
        rotation_id,
        expected_key_epoch: 1,
        new_key_epoch: 2,
        base_space_seq: 1,
        new_encrypted_metadata: vec![1],
        remaining_device_packages: vec![DeviceKeyPackage {
            device_id: base.author_device_id,
            key_epoch: 2,
            encrypted_key_package: vec![1],
        }],
        remaining_recovery_packages: vec![MemberRecoveryKeyPackage {
            user_id: owner,
            key_epoch: 2,
            encrypted_key_package: vec![2; 49],
        }],
        snapshots: vec![snapshot],
        quarantined_streams: Vec::new(),
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    body
}

/// Current epoch, stored snapshots and rotation (epoch) rows of a space.
async fn rotation_state(pool: &PgPool, space: Uuid) -> (i32, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT current_key_epoch FROM security_spaces WHERE id=$1), (SELECT count(*) FROM operation_log WHERE space_id=$1 AND envelope_kind='snapshot'), (SELECT count(*) FROM security_space_epochs WHERE space_id=$1)",
    )
    .bind(space)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn shutdown_during_a_rotation_commits_or_rolls_back_whole() {
    let (admin, pool, schema) = admission_database().await;
    // `true`: the rotation finishes inside the grace period and commits.
    // `false`: the grace period ends first and the process exits, which ends
    // the database session; PostgreSQL then rolls the rotation back.
    for finishes_in_time in [true, false] {
        let owner = Uuid::new_v4();
        let (_, envelope) = operation_fixture(&pool, owner).await;
        let space = envelope.space_id;
        append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
            .await
            .unwrap();
        let rotation_id = Uuid::new_v4();
        let body = rotation_body(&envelope, owner, rotation_id);
        let label = format!("rotate-drain-{owner}");
        let mut server = Running::start(
            admission_pool(&schema, &label, 4).await,
            if finishes_in_time { 30 } else { 1 },
        )
        .await;
        let token = server.token(owner);

        // The rotation writes its epoch row and snapshot, then waits for the
        // member row at its first member update. A share lock does not block
        // the earlier foreign-key checks, so the writes are really pending.
        let mut gate = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM security_space_members WHERE space_id=$1 AND user_id=$2 FOR SHARE")
            .bind(space)
            .bind(owner)
            .execute(&mut *gate)
            .await
            .unwrap();
        let addr = server.addr;
        let request_body = body.clone();
        let request = tokio::spawn(async move {
            raw_request(
                addr,
                "POST",
                &format!("/spaces/{space}/rotate-key"),
                &token,
                request_body,
            )
            .await
        });
        waiting(&pool, &label).await;
        server.signal().await;

        if finishes_in_time {
            gate.commit().await.unwrap();
            let (status, _) = tokio::time::timeout(Duration::from_secs(10), request)
                .await
                .expect("the rotation must finish")
                .unwrap();
            assert_eq!(status, 200);
            tokio::time::timeout(Duration::from_secs(10), server.handle)
                .await
                .expect("serve must return once the rotation is done")
                .unwrap()
                .expect("serve must end cleanly");
            assert_eq!(rotation_state(&pool, space).await, (2, 1, 1));
        } else {
            tokio::time::timeout(Duration::from_secs(10), &mut server.handle)
                .await
                .expect("serve must return after the grace period")
                .unwrap()
                .expect("serve must end cleanly");
            // The process is gone: its database sessions end with it.
            sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name=$1")
                .bind(&label)
                .fetch_all(&pool)
                .await
                .unwrap();
            gate.rollback().await.unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(10), request).await;
            server.state.pool.close().await;
            // All old: no epoch row, no snapshot and the epoch did not move.
            assert_eq!(rotation_state(&pool, space).await, (1, 0, 0));
        }

        // An exact retry after a restart succeeds and leaves both new.
        let api = http(&pool).await;
        let request = Request::builder()
            .method("POST")
            .uri(format!("/spaces/{space}/rotate-key"));
        let (status, _, message) = api.call(owner, request, body).await;
        assert_eq!(status, StatusCode::OK, "{message}");
        assert_eq!(rotation_state(&pool, space).await, (2, 1, 1));
    }
    drop_admission_database(&admin, pool, &schema).await;
}

/// Writes a persistent OPAQUE setup, as `opaque-setup generate` would, and
/// returns its path with the fingerprint the server derives from it.
fn persistent_setup_file() -> (String, [u8; 32]) {
    let bytes = OpaqueServer::generate_serialized_setup();
    let path = std::env::temp_dir().join(format!("kamori-opaque-{}.b64", Uuid::new_v4()));
    std::fs::write(
        &path,
        base64::engine::general_purpose::STANDARD.encode(&bytes),
    )
    .unwrap();
    let fingerprint = OpaqueServer::from_serialized_setup(
        Arc::new(InMemoryStore::new(Duration::from_secs(60))),
        &bytes,
    )
    .unwrap()
    .setup_fingerprint();
    (path.to_string_lossy().into_owned(), fingerprint)
}

fn prepare_config(schema: &str, setup_path: Option<String>) -> Config {
    let mut config = test_config();
    let url = required_test_database_url();
    let separator = if url.contains('?') { '&' } else { '?' };
    config.database_url = format!("{url}{separator}options=-csearch_path%3D{schema}");
    config.valkey_url = required_test_valkey_url();
    config.valkey_key_prefix = format!("kamori:test:{}:", Uuid::new_v4());
    config.allow_ephemeral_opaque_setup = setup_path.is_none();
    config.opaque_server_setup_path = setup_path;
    config
}

async fn stored_fingerprint(pool: &PgPool) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT opaque_setup_fingerprint FROM server_security_config")
        .fetch_optional(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn prepare_records_the_first_opaque_fingerprint() {
    let (admin, pool, schema) = admission_database().await;
    let (path, fingerprint) = persistent_setup_file();
    assert_eq!(stored_fingerprint(&pool).await, None);
    let state = crate::app::bootstrap::prepare(prepare_config(&schema, Some(path.clone())))
        .await
        .map_err(|error| error.to_string())
        .expect("a first start records the setup");
    assert_eq!(stored_fingerprint(&pool).await, Some(fingerprint.to_vec()));
    state.pool.close().await;
    // A second start with the same setup is accepted.
    let state = crate::app::bootstrap::prepare(prepare_config(&schema, Some(path.clone())))
        .await
        .map_err(|error| error.to_string())
        .expect("a restart with the same setup passes");
    state.pool.close().await;
    let _ = std::fs::remove_file(path);
    drop_admission_database(&admin, pool, &schema).await;
}

#[tokio::test]
async fn prepare_refuses_a_mismatched_opaque_setup() {
    let (admin, pool, schema) = admission_database().await;
    let (path, _) = persistent_setup_file();
    sqlx::query("INSERT INTO server_security_config (singleton, opaque_setup_version, opaque_setup_fingerprint) VALUES (TRUE, 1, $1)")
        .bind([9_u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let error = match crate::app::bootstrap::prepare(prepare_config(&schema, Some(path.clone())))
        .await
    {
        Ok(_) => panic!("a different setup must be refused"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("fingerprint"), "{error}");
    assert_eq!(stored_fingerprint(&pool).await, Some(vec![9_u8; 32]));
    let _ = std::fs::remove_file(path);
    drop_admission_database(&admin, pool, &schema).await;
}

#[tokio::test]
async fn prepare_skips_the_check_for_an_ephemeral_setup() {
    let (admin, pool, schema) = admission_database().await;
    sqlx::query("INSERT INTO server_security_config (singleton, opaque_setup_version, opaque_setup_fingerprint) VALUES (TRUE, 1, $1)")
        .bind([9_u8; 32].as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let state = crate::app::bootstrap::prepare(prepare_config(&schema, None))
        .await
        .map_err(|error| error.to_string())
        .expect("an ephemeral setup is not checked");
    assert_eq!(stored_fingerprint(&pool).await, Some(vec![9_u8; 32]));
    state.pool.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}
