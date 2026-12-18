// Key rotation at its limits: batched writes, usage counters and the
// measurements that decide the rotation limits. Included by
// `operations/lock_regressions.rs` for its PostgreSQL fixtures.
use crate::features::spaces::dto::RotateSpaceKeyResponse;
use std::time::Instant;

/// The client's budget for the server's part of a rotation, and the share
/// the server may use of it.
const CLIENT_SERVER_BUDGET: Duration = Duration::from_secs(90);
const SERVER_ROTATION_BUDGET: Duration = Duration::from_secs(30);
/// The route's body limit for `rotate-key`.
const ROTATE_ROUTE_BODY_LIMIT: usize = crate::features::spaces::router::ROTATION_BODY_LIMIT;

/// Peak resident set size of this process, in bytes.
fn peak_rss_bytes() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `getrusage` fills the struct it is given and reports errors in
    // its return value; the struct is zeroed, so it is initialized either way.
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(result, 0, "getrusage failed");
    // SAFETY: zeroed above and filled by a successful call.
    let max = u64::try_from(unsafe { usage.assume_init() }.ru_maxrss).unwrap();
    // macOS reports bytes, Linux kibibytes.
    if cfg!(target_os = "macos") {
        max
    } else {
        max * 1024
    }
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Puts `count` operations, one per new stream, into the space's log with one
/// statement, and moves the space's sequence past them. Returns the streams.
async fn seed_streams(pool: &PgPool, envelope: &OperationEnvelopeV1, count: usize) -> Vec<Uuid> {
    let streams: Vec<Uuid> = (0..count).map(|_| Uuid::new_v4()).collect();
    let operations: Vec<Uuid> = (0..count).map(|_| Uuid::new_v4()).collect();
    sqlx::query(
        r#"
        INSERT INTO operation_log (
            space_id, space_seq, stream_id, client_op_id, author_device_id,
            key_epoch, envelope_kind, cipher_suite, nonce, ciphertext, signature
        )
        SELECT $1, seeded.ordinality, seeded.stream_id, seeded.client_op_id, $2,
               1, 'operation', 'xchacha20_poly1305', $3, $4, $5
        FROM unnest($6::uuid[], $7::uuid[]) WITH ORDINALITY
             AS seeded(stream_id, client_op_id, ordinality)
        "#,
    )
    .bind(envelope.space_id)
    .bind(envelope.author_device_id)
    .bind(&envelope.nonce)
    .bind(&envelope.ciphertext)
    .bind(vec![1_u8; 64])
    .bind(&streams)
    .bind(&operations)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE security_spaces SET next_sequence = $2 WHERE id = $1")
        .bind(envelope.space_id)
        .bind(i64::try_from(count).unwrap())
        .execute(pool)
        .await
        .unwrap();
    streams
}

/// A signed epoch-2 snapshot of `stream` from the fixture's device.
pub(super) fn snapshot_of(
    base: &OperationEnvelopeV1,
    stream: Uuid,
    ciphertext: Vec<u8>,
) -> OperationEnvelopeV1 {
    let mut snapshot = base.clone();
    snapshot.stream_id = stream;
    snapshot.client_op_id = Uuid::new_v4();
    snapshot.key_epoch = 2;
    snapshot.envelope_kind = EnvelopeKind::Snapshot;
    snapshot.ciphertext = ciphertext;
    snapshot.sign(&SigningKey::from_bytes(&[17; 32]));
    snapshot
}

/// The MessagePack body of an owner-only rotation from epoch 1 to 2.
pub(super) fn rotation_request_body(
    base: &OperationEnvelopeV1,
    owner: Uuid,
    rotation_id: Uuid,
    base_space_seq: u64,
    snapshots: Vec<OperationEnvelopeV1>,
) -> Vec<u8> {
    rotation_request_body_quarantined(base, owner, rotation_id, base_space_seq, snapshots, Vec::new())
}

/// As [`rotation_request_body`], naming `quarantined_streams` instead of
/// snapshotting them.
pub(super) fn rotation_request_body_quarantined(
    base: &OperationEnvelopeV1,
    owner: Uuid,
    rotation_id: Uuid,
    base_space_seq: u64,
    snapshots: Vec<OperationEnvelopeV1>,
    quarantined_streams: Vec<Uuid>,
) -> Vec<u8> {
    let mut body = Vec::new();
    RotateSpaceKeyRequest {
        rotation_id,
        expected_key_epoch: 1,
        new_key_epoch: 2,
        base_space_seq,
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
        snapshots,
        quarantined_streams,
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    body
}

/// Sends a rotation through the router and returns status, headers and body.
pub(super) async fn send_rotation(
    api: &Http,
    owner: Uuid,
    space: Uuid,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let token = api
        .state
        .issue_access_token(owner, &format!("oplog-{owner}"), Uuid::new_v4())
        .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(format!("/spaces/{space}/rotate-key"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/msgpack")
        .header(header::ACCEPT, "application/msgpack")
        .header(header::CONTENT_LENGTH, body.len())
        .body(Body::from(body))
        .unwrap();
    let response = api.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, headers, bytes.to_vec())
}

pub(super) fn error_code(body: &[u8]) -> String {
    rmp_serde::from_slice::<ErrorResponse>(body)
        .map(|error| error.code)
        .unwrap_or_default()
}

fn rotated_epoch(body: &[u8]) -> u32 {
    rmp_serde::from_slice::<RotateSpaceKeyResponse>(body)
        .expect("a rotation response")
        .key_epoch
}

/// Prints one rotation measurement in the format the plan records.
fn report_rotation(
    case: &str,
    body_bytes: usize,
    elapsed: Duration,
    status: StatusCode,
    code: &str,
) {
    let seconds = elapsed.as_secs_f64();
    println!(
        "ROTATION case={case} status={} code={code:?} body_bytes={body_bytes} body_mib={:.2} route_limit_mib={:.0} elapsed_s={seconds:.2} margin_to_30s={:.2} margin_to_90s={:.2} peak_rss_mib={:.1}",
        status.as_u16(),
        mib(body_bytes as u64),
        mib(ROTATE_ROUTE_BODY_LIMIT as u64),
        SERVER_ROTATION_BUDGET.as_secs_f64() - seconds,
        CLIENT_SERVER_BUDGET.as_secs_f64() - seconds,
        mib(peak_rss_bytes()),
    );
}

/// One rotation of a seeded space through the router; returns the status and
/// the elapsed time of the request alone.
async fn rotate_at_limit(
    api: &Http,
    pool: &PgPool,
    case: &str,
    streams: usize,
    ciphertext_bytes: usize,
) {
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(pool, owner).await;
    let stream_ids = seed_streams(pool, &base, streams).await;
    let snapshots: Vec<OperationEnvelopeV1> = stream_ids
        .iter()
        .map(|stream| snapshot_of(&base, *stream, vec![42; ciphertext_bytes]))
        .collect();
    // The envelopes are dropped here: only the body stays alive on this side.
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), streams as u64, snapshots);
    let body_bytes = body.len();
    let started = Instant::now();
    let (status, _, response) = send_rotation(api, owner, base.space_id, body).await;
    let elapsed = started.elapsed();
    let code = error_code(&response);
    report_rotation(case, body_bytes, elapsed, status, &code);
    if status == StatusCode::OK {
        assert_eq!(rotated_epoch(&response), 2);
        let stored: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM operation_log WHERE space_id = $1 AND envelope_kind = 'snapshot'",
        )
        .bind(base.space_id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(stored, i64::try_from(streams).unwrap());
    } else {
        assert!(
            body_bytes > ROTATE_ROUTE_BODY_LIMIT,
            "a rotation within the route limit must succeed: {status} {code}"
        );
    }
}

/// Measures a rotation at both limits through the router: 10 000 streams of
/// 2 621 bytes (25 MiB in total) and one stream of 25 MiB. Run each
/// measurement alone (`--exact --test-threads=1`): the peak RSS is the whole
/// process's, including this test's own copy of the body.
#[tokio::test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn rotation_at_the_limits_fits_the_client_timeout() {
    let (admin, pool, schema) = admission_database().await;
    let server_pool = admission_pool(&schema, "rotation-bench", 4).await;
    let api = http(&server_pool).await;
    println!("ROTATION start peak_rss_mib={:.1}", mib(peak_rss_bytes()));
    rotate_at_limit(&api, &pool, "streams_10000x2621", 10_000, 2_621).await;
    rotate_at_limit(&api, &pool, "stream_1x25MiB", 1, 25 * 1024 * 1024).await;
    server_pool.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}

/// Sends four rotations of `streams` snapshots of `ciphertext_bytes` each,
/// from four accounts, at once: two take the process's rotation slots and
/// two wait for one. Prints each answer and the peak RSS, which includes this
/// test's own copies of the four bodies until the server has read them.
async fn four_rotations_at_once(case: &str, streams: usize, ciphertext_bytes: usize) {
    let (admin, pool, schema) = admission_database().await;
    let server_pool = admission_pool(&schema, "rotation-bench-four", 8).await;
    let api = http(&server_pool).await;
    let mut bodies = Vec::new();
    for _ in 0..4 {
        let owner = Uuid::new_v4();
        let (_, base) = operation_fixture(&pool, owner).await;
        let stream_ids = seed_streams(&pool, &base, streams).await;
        let snapshots = stream_ids
            .iter()
            .map(|stream| snapshot_of(&base, *stream, vec![42; ciphertext_bytes]))
            .collect();
        let body = rotation_request_body(&base, owner, Uuid::new_v4(), streams as u64, snapshots);
        bodies.push((owner, base.space_id, body));
    }
    println!(
        "ROTATION4 case={case} start body_mib={:.2} bodies_mib={:.1} peak_rss_mib={:.1}",
        mib(bodies[0].2.len() as u64),
        mib(bodies.iter().map(|(_, _, body)| body.len() as u64).sum()),
        mib(peak_rss_bytes())
    );
    let started = Instant::now();
    let requests = bodies
        .into_iter()
        .map(|(owner, space, body)| {
            let api = Http {
                app: api.app.clone(),
                state: api.state.clone(),
            };
            tokio::spawn(async move {
                let answer = send_rotation(&api, owner, space, body).await;
                (answer.0, error_code(&answer.2), started.elapsed())
            })
        })
        .collect::<Vec<_>>();
    for request in requests {
        let (status, code, elapsed) = request.await.unwrap();
        println!(
            "ROTATION4 case={case} status={} code={code:?} elapsed_s={:.2} peak_rss_mib={:.1}",
            status.as_u16(),
            elapsed.as_secs_f64(),
            mib(peak_rss_bytes())
        );
    }
    server_pool.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}

/// Four valid rotations of the largest body, 10 000 snapshots of 2 621
/// bytes (28.7 MiB each), at once. Run alone (`--exact --test-threads=1`).
#[tokio::test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn four_rotations_at_the_limit_in_flight() {
    four_rotations_at_once("streams_10000x2621", 10_000, 2_621).await;
}

/// Four rotations of almost 32 MiB, the route limit, at once: one snapshot
/// over the 25 MiB limit, which the server refuses only after it has taken
/// a slot and decoded the body. Run alone (`--exact --test-threads=1`).
#[tokio::test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn four_oversized_rotations_in_flight() {
    four_rotations_at_once("stream_1x31MiB", 1, 31 * 1024 * 1024).await;
}

/// The row-level usage trigger that `202612070001` replaced, for the A/B of
/// `append_throughput_with_the_statement_trigger`.
const ROW_LEVEL_USAGE_TRIGGER: &str = r#"
DROP TRIGGER operation_storage_usage_insert ON operation_log;
DROP TRIGGER operation_storage_usage_delete ON operation_log;
CREATE FUNCTION adjust_operation_storage_usage() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    charged_bytes BIGINT;
    owner_id UUID;
BEGIN
    IF TG_OP = 'INSERT' THEN
        charged_bytes := octet_length(NEW.nonce) + octet_length(NEW.ciphertext) + octet_length(NEW.signature) + 192;
        SELECT owner_user_id INTO owner_id FROM security_spaces WHERE id = NEW.space_id;
        UPDATE security_spaces SET operation_bytes = operation_bytes + charged_bytes WHERE id = NEW.space_id;
        UPDATE users SET operation_bytes = operation_bytes + charged_bytes WHERE id = owner_id;
        RETURN NEW;
    END IF;
    charged_bytes := octet_length(OLD.nonce) + octet_length(OLD.ciphertext) + octet_length(OLD.signature) + 192;
    SELECT owner_user_id INTO owner_id FROM security_spaces WHERE id = OLD.space_id;
    UPDATE security_spaces SET operation_bytes = GREATEST(0, operation_bytes - charged_bytes) WHERE id = OLD.space_id;
    UPDATE users SET operation_bytes = GREATEST(0, operation_bytes - charged_bytes) WHERE id = owner_id;
    RETURN OLD;
END;
$$;
CREATE TRIGGER operation_storage_usage_insert AFTER INSERT ON operation_log
FOR EACH ROW EXECUTE FUNCTION adjust_operation_storage_usage();
CREATE TRIGGER operation_storage_usage_delete AFTER DELETE ON operation_log
FOR EACH ROW EXECUTE FUNCTION adjust_operation_storage_usage();
"#;

/// Appends per second with the usage trigger: 10 000 appends by one writer
/// into one space, then 10 000 by 16 writers, each into a space of its own
/// account (625 each).
///
/// With `KAMORI_BENCH_ROW_TRIGGER=1` the bench's own schema gets the old
/// row-level trigger instead, so the two can be compared on one machine in
/// one session. Separate sessions drift by more than the difference; run the
/// two alternately, each alone, and compare the medians:
///
/// ```sh
/// T=features::operations::integration_tests::final_lock_regressions::rotation_bench::append_throughput_with_the_statement_trigger
/// for i in 1 2 3; do
///   KAMORI_BENCH_ROW_TRIGGER=1 cargo test -p cloud-server --release -- --ignored --nocapture --exact --test-threads=1 $T
///   cargo test -p cloud-server --release -- --ignored --nocapture --exact --test-threads=1 $T
/// done
/// ```
#[tokio::test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn append_throughput_with_the_statement_trigger() {
    const TOTAL: usize = 10_000;
    const WRITERS: usize = 16;
    let (admin, pool, schema) = admission_database().await;
    let writers = admission_pool(&schema, "append-bench", WRITERS as u32).await;
    let row_trigger = std::env::var("KAMORI_BENCH_ROW_TRIGGER").is_ok_and(|value| value == "1");
    if row_trigger {
        sqlx::raw_sql(ROW_LEVEL_USAGE_TRIGGER)
            .execute(&pool)
            .await
            .unwrap();
    }
    let trigger = if row_trigger { "row" } else { "statement" };
    let key = SigningKey::from_bytes(&[17; 32]);
    let prepare = |base: &OperationEnvelopeV1, count: usize| -> Vec<OperationEnvelopeV1> {
        (0..count)
            .map(|_| {
                let mut operation = base.clone();
                operation.client_op_id = Uuid::new_v4();
                operation.sign(&key);
                operation
            })
            .collect()
    };

    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let operations = prepare(&base, TOTAL);
    let started = Instant::now();
    for operation in &operations {
        assert!(matches!(
            append_operation(&writers, owner, operation, u64::MAX >> 2, u64::MAX >> 2)
                .await
                .unwrap(),
            AppendResult::Accepted(_)
        ));
    }
    let single = started.elapsed();

    let mut batches = Vec::new();
    for _ in 0..WRITERS {
        let owner = Uuid::new_v4();
        let (_, base) = operation_fixture(&pool, owner).await;
        batches.push((owner, prepare(&base, TOTAL / WRITERS)));
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(WRITERS + 1));
    let mut tasks = tokio::task::JoinSet::new();
    for (owner, operations) in batches {
        let writers = writers.clone();
        let barrier = barrier.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            for operation in &operations {
                assert!(matches!(
                    append_operation(&writers, owner, operation, u64::MAX >> 2, u64::MAX >> 2)
                        .await
                        .unwrap(),
                    AppendResult::Accepted(_)
                ));
            }
        });
    }
    barrier.wait().await;
    let started = Instant::now();
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    let sixteen = started.elapsed();

    let (charged, real): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT sum(operation_bytes)::bigint FROM users), (SELECT sum(octet_length(nonce)+octet_length(ciphertext)+octet_length(signature)+192)::bigint FROM operation_log)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(charged, real);
    println!(
        "APPEND trigger={trigger} single_writer appends={TOTAL} elapsed_s={:.2} per_second={:.0}; writers={WRITERS} appends={TOTAL} elapsed_s={:.2} per_second={:.0}",
        single.as_secs_f64(),
        TOTAL as f64 / single.as_secs_f64(),
        sixteen.as_secs_f64(),
        TOTAL as f64 / sixteen.as_secs_f64(),
    );
    writers.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}

/// Row updates of `security_spaces` and `users` and inserts into
/// `operation_log` in `schema`, after `writer` has flushed its statistics.
async fn table_counters(reader: &PgPool, writer: &PgPool, schema: &str) -> (i64, i64, i64) {
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(writer)
        .await
        .unwrap();
    let mut connection = reader.acquire().await.unwrap();
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query_as(
        r#"
        SELECT (SELECT n_tup_upd FROM pg_stat_user_tables WHERE schemaname = $1 AND relname = 'security_spaces'),
               (SELECT n_tup_upd FROM pg_stat_user_tables WHERE schemaname = $1 AND relname = 'users'),
               (SELECT n_tup_ins FROM pg_stat_user_tables WHERE schemaname = $1 AND relname = 'operation_log')
        "#,
    )
    .bind(schema)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_rotation_updates_the_space_and_account_rows_a_fixed_number_of_times() {
    let (admin, observer, schema) = admission_database().await;
    observer.close().await;
    // One connection seeds, rotates and flushes, so no other backend's
    // statistics arrive between the two readings.
    let pool = admission_pool(&schema, "rotation-row-updates", 1).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let streams = seed_streams(&pool, &base, 500).await;
    let snapshots = streams
        .iter()
        .map(|stream| snapshot_of(&base, *stream, vec![7; 64]))
        .collect();
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 500, snapshots);
    let api = http(&pool).await;

    let before = table_counters(&admin, &pool, &schema).await;
    let (status, _, response) = send_rotation(&api, owner, base.space_id, body).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    let after = table_counters(&admin, &pool, &schema).await;

    assert!(
        after.2 - before.2 >= 500,
        "the rotation's statistics must have been flushed: {before:?} -> {after:?}"
    );
    let space_updates = after.0 - before.0;
    let account_updates = after.1 - before.1;
    assert!(
        space_updates <= 4 && account_updates <= 4,
        "500 snapshots updated the space row {space_updates} times and the account row {account_updates} times"
    );
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

/// Waits until a backend of `label` sleeps in `pg_sleep`.
pub(super) async fn sleeping(pool: &PgPool, label: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let asleep: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name = $1 AND wait_event = 'PgSleep')",
            )
            .bind(label)
            .fetch_one(pool)
            .await
            .unwrap();
            if asleep {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} must reach the gate"));
}

#[tokio::test]
async fn a_retry_behind_a_running_rotation_is_busy_not_internal() {
    let (admin, pool, schema) = admission_database().await;
    // A gate of this schema only: the first rotation stops right after its
    // epoch row, under the space lock, in `pg_sleep` and not in a lock wait,
    // so it keeps the lock for as long as the gate stays shut.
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
    let label = format!("busy-retry-{owner}");
    let server = admission_pool(&schema, &label, 4).await;
    let api = Arc::new(http(&server).await);

    let first = {
        let api = api.clone();
        let body = body.clone();
        tokio::spawn(async move { send_rotation(&api, owner, space, body).await })
    };
    sleeping(&pool, &label).await;
    let started = Instant::now();
    let retry = tokio::time::timeout(
        Duration::from_secs(10),
        send_rotation(&api, owner, space, body.clone()),
    )
    .await;
    let waited = started.elapsed();
    sqlx::query("INSERT INTO rotation_gate VALUES (true)")
        .execute(&pool)
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .expect("the first rotation must finish once the gate opens")
        .unwrap();

    let (status, headers, response) =
        retry.expect("a retry behind a running rotation must be answered, not hang");
    assert_eq!(
        (status, error_code(&response).as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "server_busy"),
        "after {waited:?}"
    );
    // The database's refusal, not the rotation budget's: the retry has a
    // session of its own and the second slot.
    assert_eq!(
        rmp_serde::from_slice::<ErrorResponse>(&response)
            .unwrap()
            .message,
        "the server is busy, retry later"
    );
    assert_eq!(
        headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("5")
    );
    assert_eq!(first.0, StatusCode::OK, "{}", error_code(&first.2));
    assert_eq!(rotated_epoch(&first.2), 2);

    // The same bytes again now answer the committed epoch.
    let (status, _, response) = send_rotation(&api, owner, space, body).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_eq!(rotated_epoch(&response), 2);
    let state: (i32, i64, i64) = sqlx::query_as(
        "SELECT (SELECT current_key_epoch FROM security_spaces WHERE id=$1), (SELECT count(*) FROM operation_log WHERE space_id=$1 AND envelope_kind='snapshot'), (SELECT count(*) FROM security_space_epochs WHERE space_id=$1)",
    )
    .bind(space)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, (2, 1, 1));
    server.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}

/// Epoch, snapshots, epoch rows, next sequence and the space's charge.
pub(super) async fn space_state(pool: &PgPool, space: Uuid) -> (i32, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT current_key_epoch, (SELECT count(*) FROM operation_log WHERE space_id=$1 AND envelope_kind='snapshot'), (SELECT count(*) FROM security_space_epochs WHERE space_id=$1), next_sequence, operation_bytes FROM security_spaces WHERE id=$1",
    )
    .bind(space)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// How the snapshot's author changes between the signature check and the
/// rotation's transaction.
#[derive(Clone, Copy)]
enum AuthorChange {
    /// The only device, also the only package recipient, is revoked: the
    /// package coverage check refuses first.
    RevokeOnlyDevice,
    /// The author is revoked while a second device of the owner receives the
    /// only package: coverage passes, and only the signer re-check refuses.
    RevokeAuthorBesideSecondDevice,
    /// The author's signing key is replaced: coverage passes, and only the
    /// key comparison of the re-check refuses.
    ReplaceAuthorKey,
}

/// Runs a rotation that verifies its snapshot, waits for the space while the
/// author changes, and must then be refused with nothing written.
async fn rotation_after_author_change(change: AuthorChange) {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let space = base.space_id;
    let snapshot = snapshot_of(&base, base.stream_id, vec![3; 32]);
    // The device that receives the new epoch's only package.
    let mut recipient = base.clone();
    if let AuthorChange::RevokeAuthorBesideSecondDevice = change {
        recipient.author_device_id = Uuid::new_v4();
        sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform) VALUES ($1, $2, $3, $4, $5, 'web')")
            .bind(recipient.author_device_id)
            .bind(owner)
            .bind(SigningKey::from_bytes(&[18; 32]).verifying_key().as_bytes().as_slice())
            .bind(vec![5_u8; 32])
            .bind(vec![6_u8])
            .execute(&pool)
            .await
            .unwrap();
    }
    let body = rotation_request_body(&recipient, owner, Uuid::new_v4(), 1, vec![snapshot.clone()]);
    let label = format!("changed-signer-{owner}");
    let api = Arc::new(http(&named_pool(&label).await).await);
    let before = space_state(&pool, space).await;

    // The rotation checks the signature, then waits for the space; the
    // author changes meanwhile.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM security_spaces WHERE id=$1 FOR UPDATE")
        .bind(space)
        .execute(&mut *gate)
        .await
        .unwrap();
    let rotation = {
        let api = api.clone();
        tokio::spawn(async move { send_rotation(&api, owner, space, body).await })
    };
    waiting(&pool, &label).await;
    let change = match change {
        AuthorChange::RevokeOnlyDevice | AuthorChange::RevokeAuthorBesideSecondDevice => {
            sqlx::query("UPDATE devices SET status='revoked', revoked_at=now() WHERE id=$1")
                .bind(snapshot.author_device_id)
        }
        AuthorChange::ReplaceAuthorKey => {
            sqlx::query("UPDATE devices SET signing_public_key=$2 WHERE id=$1")
                .bind(snapshot.author_device_id)
                .bind(
                    SigningKey::from_bytes(&[19; 32])
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                )
        }
    };
    assert_eq!(change.execute(&mut *gate).await.unwrap().rows_affected(), 1);
    gate.commit().await.unwrap();
    let (status, _, response) = tokio::time::timeout(Duration::from_secs(10), rotation)
        .await
        .expect("the rotation must finish")
        .unwrap();
    let after = space_state(&pool, space).await;
    let (charged, real) = usage(&pool, owner).await;
    api.state.pool.close().await;
    remove_fixture(&pool, workspace, owner).await;

    assert_eq!(
        (status, error_code(&response).as_str()),
        (StatusCode::BAD_REQUEST, "invalid_request")
    );
    assert_eq!(after, before, "nothing of the rotation may be written");
    assert_eq!(charged, real);
}

#[tokio::test]
async fn a_snapshot_from_a_device_revoked_after_verification_is_refused() {
    rotation_after_author_change(AuthorChange::RevokeOnlyDevice).await;
}

#[tokio::test]
async fn a_snapshot_from_an_author_revoked_after_verification_is_refused_despite_coverage() {
    rotation_after_author_change(AuthorChange::RevokeAuthorBesideSecondDevice).await;
}

#[tokio::test]
async fn a_snapshot_whose_author_key_changed_after_verification_is_refused() {
    rotation_after_author_change(AuthorChange::ReplaceAuthorKey).await;
}

/// What the log charges for one envelope.
fn charge_of(envelope: &OperationEnvelopeV1) -> i64 {
    i64::try_from(envelope.nonce.len() + envelope.ciphertext.len() + envelope.signature.len() + 192)
        .unwrap()
}

/// Every space of `owner` is charged exactly its log, and the account exactly
/// the log of all its spaces.
async fn assert_usage_exact(pool: &PgPool, owner: Uuid, when: &str) {
    let drifted: Vec<(Uuid, i64, i64)> = sqlx::query_as(
        "SELECT s.id, s.operation_bytes, COALESCE((SELECT sum(octet_length(o.nonce)+octet_length(o.ciphertext)+octet_length(o.signature)+192)::bigint FROM operation_log o WHERE o.space_id=s.id),0) AS real FROM security_spaces s WHERE s.owner_user_id=$1 AND s.operation_bytes <> COALESCE((SELECT sum(octet_length(o.nonce)+octet_length(o.ciphertext)+octet_length(o.signature)+192)::bigint FROM operation_log o WHERE o.space_id=s.id),0)",
    )
    .bind(owner)
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(drifted.is_empty(), "{when}: drifted spaces {drifted:?}");
    let (charged, real) = usage(pool, owner).await;
    assert_eq!(charged, real, "{when}: account charge");
}

#[tokio::test]
async fn a_rotation_charges_its_snapshots_exactly() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let streams = seed_streams(&pool, &base, 3).await;
    let snapshots: Vec<OperationEnvelopeV1> = streams
        .iter()
        .zip([1_usize, 700, 4096])
        .map(|(stream, size)| snapshot_of(&base, *stream, vec![5; size]))
        .collect();
    let snapshot_charge: i64 = snapshots.iter().map(charge_of).sum();
    let before = usage(&pool, owner).await;
    let space_before = space_state(&pool, base.space_id).await.4;
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 3, snapshots);
    let (status, _, response) = send_rotation(&api, owner, base.space_id, body).await;
    let after = usage(&pool, owner).await;
    let space_after = space_state(&pool, base.space_id).await.4;
    remove_fixture(&pool, workspace, owner).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_eq!(after.0 - before.0, snapshot_charge);
    assert_eq!(space_after - space_before, snapshot_charge);
    assert_eq!(after.0, after.1);
}

/// A second space in the fixture's workspace, owned by the same account.
async fn second_space(
    pool: &PgPool,
    workspace: Uuid,
    owner: Uuid,
    base: &OperationEnvelopeV1,
) -> OperationEnvelopeV1 {
    let space = Uuid::new_v4();
    sqlx::query("INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata) VALUES ($1,$2,$3,$3,$4)")
        .bind(space).bind(workspace).bind(owner).bind(b"metadata".as_slice()).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1,$2,$3,'owner',1)")
        .bind(Uuid::new_v4()).bind(space).bind(owner).execute(pool).await.unwrap();
    let mut envelope = base.clone();
    envelope.space_id = space;
    envelope.client_op_id = Uuid::new_v4();
    envelope.sign(&SigningKey::from_bytes(&[17; 32]));
    envelope
}

#[tokio::test]
async fn a_space_purge_releases_usage_once() {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, first) = operation_fixture(&pool, owner).await;
    let second = second_space(&pool, workspace, owner, &first).await;
    for envelope in [&first, &second] {
        for _ in 0..3 {
            let mut operation = envelope.clone();
            operation.client_op_id = Uuid::new_v4();
            operation.sign(&SigningKey::from_bytes(&[17; 32]));
            append_operation(&pool, owner, &operation, 1_000_000, 1_000_000)
                .await
                .unwrap();
        }
    }
    let kept = 3 * charge_of(&second);
    assert_eq!(usage(&pool, owner).await, (2 * kept, 2 * kept));
    sqlx::query("DELETE FROM security_spaces WHERE id=$1")
        .bind(first.space_id)
        .execute(&pool)
        .await
        .unwrap();
    let after = usage(&pool, owner).await;
    let kept_space = space_state(&pool, second.space_id).await.4;
    remove_fixture(&pool, workspace, owner).await;
    assert_eq!(
        after,
        (kept, kept),
        "the purged space is released exactly once"
    );
    assert_eq!(kept_space, kept);
}

#[tokio::test]
async fn usage_counters_equal_the_real_sum() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let other = second_space(&pool, workspace, owner, &base).await;
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut streams = Vec::new();
    for (index, envelope) in [&base, &other, &base, &other, &base]
        .into_iter()
        .enumerate()
    {
        let mut operation = envelope.clone();
        operation.client_op_id = Uuid::new_v4();
        operation.stream_id = Uuid::new_v4();
        operation.ciphertext = vec![1; 10 + index * 300];
        operation.sign(&key);
        append_operation(&pool, owner, &operation, 1_000_000, 1_000_000)
            .await
            .unwrap();
        if operation.space_id == base.space_id {
            streams.push(operation.stream_id);
        }
    }
    assert_usage_exact(&pool, owner, "after appends").await;

    let snapshots = streams
        .iter()
        .map(|stream| snapshot_of(&base, *stream, vec![9; 333]))
        .collect();
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 3, snapshots);
    let (status, _, response) = send_rotation(&api, owner, base.space_id, body).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_usage_exact(&pool, owner, "after a rotation").await;

    sqlx::query("DELETE FROM security_spaces WHERE id=$1")
        .bind(other.space_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_usage_exact(&pool, owner, "after a space is deleted").await;
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn busy_database_errors_answer_server_busy() {
    use crate::features::common::database_error;
    let pool = test_pool().await;
    let busy = |error: sqlx::Error| {
        let (status, body) = database_error(anyhow::Error::from(error).context("rotation"));
        (status, body.0.code)
    };

    let mut slow = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL statement_timeout = '10ms'")
        .execute(&mut *slow)
        .await
        .unwrap();
    let error = sqlx::query("SELECT pg_sleep(1)")
        .execute(&mut *slow)
        .await
        .unwrap_err();
    slow.rollback().await.unwrap();
    assert_eq!(
        busy(error),
        (StatusCode::SERVICE_UNAVAILABLE, "server_busy".to_string()),
        "57014"
    );

    let key = i64::from_le_bytes(Uuid::new_v4().as_bytes()[..8].try_into().unwrap());
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut *holder)
        .await
        .unwrap();
    let mut waiter = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '10ms'")
        .execute(&mut *waiter)
        .await
        .unwrap();
    let error = sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut *waiter)
        .await
        .unwrap_err();
    waiter.rollback().await.unwrap();
    holder.rollback().await.unwrap();
    assert_eq!(
        busy(error),
        (StatusCode::SERVICE_UNAVAILABLE, "server_busy".to_string()),
        "55P03"
    );

    let error = sqlx::query("SELECT 1/0").execute(&pool).await.unwrap_err();
    assert_eq!(
        busy(error),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error".to_string()
        )
    );
}

#[tokio::test]
async fn recount_fixes_a_drifted_counter() {
    use crate::features::spaces::repositories::recount_storage_usage;
    let (admin, pool, schema) = admission_database().await;
    let key = SigningKey::from_bytes(&[17; 32]);
    let owner = Uuid::new_v4();
    let (workspace, first) = operation_fixture(&pool, owner).await;
    let second = second_space(&pool, workspace, owner, &first).await;
    for envelope in [&first, &second, &second] {
        let mut operation = envelope.clone();
        operation.client_op_id = Uuid::new_v4();
        operation.sign(&key);
        append_operation(&pool, owner, &operation, 1_000_000, 1_000_000)
            .await
            .unwrap();
    }
    // An account whose spaces are gone, with a charge left behind.
    let spaceless = Uuid::new_v4();
    let (spaceless_workspace, _) = operation_fixture(&pool, spaceless).await;
    sqlx::query("DELETE FROM workspaces WHERE id=$1")
        .bind(spaceless_workspace)
        .execute(&pool)
        .await
        .unwrap();
    let spaceless_charge = || async {
        sqlx::query_scalar::<_, i64>("SELECT operation_bytes FROM users WHERE id=$1")
            .bind(spaceless)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    sqlx::query("UPDATE users SET operation_bytes = 555 WHERE id=$1")
        .bind(spaceless)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE security_spaces SET operation_bytes = operation_bytes + 777 WHERE id=$1")
        .bind(first.space_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET operation_bytes = operation_bytes + 999 WHERE id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();

    let summary = recount_storage_usage(&pool, Some(first.space_id))
        .await
        .unwrap();
    assert_eq!((summary.spaces, summary.corrected_spaces), (1, 1));
    assert_usage_exact(&pool, owner, "after recounting the drifted space").await;
    assert_eq!(
        spaceless_charge().await,
        555,
        "one space touches only its owner"
    );

    sqlx::query("UPDATE security_spaces SET operation_bytes = 1 WHERE id=$1")
        .bind(second.space_id)
        .execute(&pool)
        .await
        .unwrap();
    let summary = recount_storage_usage(&pool, None).await.unwrap();
    assert_eq!((summary.spaces, summary.corrected_spaces), (2, 1));
    assert_usage_exact(&pool, owner, "after recounting every space").await;
    assert_eq!(spaceless_charge().await, 0);
    assert_eq!(
        recount_storage_usage(&pool, None)
            .await
            .unwrap()
            .corrected_spaces,
        0,
        "a second pass finds nothing to correct"
    );
    drop_admission_database(&admin, pool, &schema).await;
}

#[tokio::test]
async fn recount_beside_concurrent_appends_is_exact() {
    use crate::features::spaces::repositories::recount_storage_usage;
    use std::sync::atomic::{AtomicBool, Ordering};
    const WRITERS: usize = 16;
    let (admin, pool, schema) = admission_database().await;
    let writers = admission_pool(&schema, "recount-writers", WRITERS as u32).await;
    let recounter = admission_pool(&schema, "recounter", 1).await;
    // Four accounts with two spaces each, two writers per space.
    let mut owners = Vec::new();
    let mut spaces = Vec::new();
    for _ in 0..4 {
        let owner = Uuid::new_v4();
        let (workspace, first) = operation_fixture(&pool, owner).await;
        let second = second_space(&pool, workspace, owner, &first).await;
        owners.push(owner);
        spaces.push((owner, first));
        spaces.push((owner, second));
    }
    // Every counter starts wrong, so the recount has to write each one while
    // the appends run.
    sqlx::query("UPDATE security_spaces SET operation_bytes = operation_bytes + 1000")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET operation_bytes = operation_bytes + 1000")
        .execute(&pool)
        .await
        .unwrap();

    let recounting = Arc::new(AtomicBool::new(true));
    let barrier = Arc::new(tokio::sync::Barrier::new(WRITERS + 1));
    let mut tasks = tokio::task::JoinSet::new();
    for writer in 0..WRITERS {
        let (owner, base) = spaces[writer % spaces.len()].clone();
        let (writers, recounting, barrier) = (writers.clone(), recounting.clone(), barrier.clone());
        tasks.spawn(async move {
            let key = SigningKey::from_bytes(&[17; 32]);
            barrier.wait().await;
            // Write until the recount is done, then a few more, so no later
            // pass could hide a charge the recount lost.
            let mut after_recount = 0;
            for _ in 0..100_000 {
                let mut operation = base.clone();
                operation.client_op_id = Uuid::new_v4();
                operation.sign(&key);
                assert!(matches!(
                    append_operation(&writers, owner, &operation, u64::MAX >> 2, u64::MAX >> 2)
                        .await
                        .unwrap(),
                    AppendResult::Accepted(_)
                ));
                if !recounting.load(Ordering::SeqCst) {
                    after_recount += 1;
                    if after_recount == 5 {
                        return;
                    }
                }
            }
            panic!("the recount did not finish");
        });
    }
    {
        let recounting = recounting.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            for _ in 0..3 {
                recount_storage_usage(&recounter, None).await.unwrap();
            }
            recounting.store(false, Ordering::SeqCst);
            recounter.close().await;
        });
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .expect("appends and the recount must finish without deadlock");
    for owner in owners {
        assert_usage_exact(&pool, owner, "after a recount beside appends").await;
    }
    writers.close().await;
    drop_admission_database(&admin, pool, &schema).await;
}
