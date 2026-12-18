//! Process-crash coverage, not a claim of physical power-loss durability.
use super::*;
use cloud::{CloudOperationsPage, CloudStoredOperation};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) const KEY: CacheKey = CacheKey::new([0x5a; 32]);
pub(crate) const SPACE: Uuid = Uuid::from_u128(41);
pub(crate) const RESOURCE: Uuid = Uuid::from_u128(42);
const ATTEMPT: Uuid = Uuid::from_u128(43);

pub(super) fn config(path: PathBuf, endpoint: &str, refresh: &str) -> LocalBridgeConfig {
    LocalBridgeConfig::new(path, endpoint, "A0")
        .with_sqlite_key(KEY)
        .with_refresh_token(refresh)
        .with_device_identity(LocalDeviceIdentity {
            device_id: Uuid::from_u128(44),
            signing_private_key: [7; 32],
        })
}

// Invoked in a fresh OS process by the parent test. Never exits normally after
// the acknowledgement: the parent kills it without running Rust destructors.
#[tokio::test]
async fn crash_child() {
    let Ok(path) = std::env::var("KAMORI_DURABILITY_CHILD_PATH") else {
        return;
    };
    let endpoint = std::env::var("KAMORI_DURABILITY_CHILD_ENDPOINT").unwrap();
    let mode = std::env::var("KAMORI_DURABILITY_CHILD_MODE").unwrap();
    if mode == "pending" {
        let store =
            RefreshCredentialStore::start_session(&path, KEY, &endpoint, "alice", "A0", "T0")
                .unwrap();
        assert_eq!(store.begin_with_fallback("T0", ATTEMPT).unwrap(), ATTEMPT);
        // Keep the SQLCipher database open across the following committed writes.
        let _connection = cache::open_keyed(std::path::Path::new(&path), Some(&KEY)).unwrap();
        let runner = LocalBridgeRunner::new(config(PathBuf::from(&path), &endpoint, "T0")).unwrap();
        runner
            .register_collection_key_epoch_from(SPACE.to_string(), 1, [9; 32], 0)
            .await
            .unwrap();
        mark_received(&runner);
        runner
            .upsert_pim_item(
                SPACE,
                RESOURCE,
                PimResourceKind::Task,
                BTreeMap::from([("title".into(), PimValue::Text("Confirmed".into()))]),
            )
            .await
            .unwrap();
        runner.send_pending().await;
        assert_eq!(
            runner.state.cache.list_queued_operations().unwrap().len(),
            1
        );
        // Pull through the real verifier/materializer without retrying the
        // deliberately unavailable upload, retaining the local durable outbox.
        runner.state.receive(SPACE, &mut 0).await.unwrap();
        assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 73);
        // The log confirmed the first edit. The second one stays queued.
        assert!(
            runner
                .state
                .cache
                .list_queued_operations()
                .unwrap()
                .is_empty()
        );
        upsert_title(&runner, "Committed before SIGKILL")
            .await
            .unwrap();
        println!("committed:{mode}");
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::park();
        }
    } else {
        let store = RefreshCredentialStore::open(&path, KEY, &endpoint, "T0", "alice").unwrap();
        assert_eq!(store.begin("T0").unwrap(), ATTEMPT);
        store.commit("T0", "A1", "T1").unwrap();
        store.commit("T1", "A2", "T2").unwrap();
        println!("committed:{mode}");
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::park();
        }
    }
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn crash_after_commit(path: &std::path::Path, endpoint: &str, mode: &str) {
    let mut child = KillOnDrop(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "durability_tests::crash_child", "--nocapture"])
            .env("KAMORI_DURABILITY_CHILD_PATH", path)
            .env("KAMORI_DURABILITY_CHILD_ENDPOINT", endpoint)
            .env("KAMORI_DURABILITY_CHILD_MODE", mode)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let reader = BufReader::new(child.0.stdout.take().unwrap());
    let expected = format!("committed:{mode}");
    assert!(
        reader
            .lines()
            .map(|line| line.unwrap())
            .any(|line| line == expected),
        "child must acknowledge the committed production write before it is killed"
    );
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    assert!(!status.success());
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9), "actual abrupt SIGKILL");
    }
}

#[tokio::test]
async fn encrypted_commits_survive_sigkill_and_reject_unsupported_old_credentials() {
    let directory = std::env::temp_dir().join(format!("kamori-crash-{}", Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("synthetic.sqlite3");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let probe = listener.try_clone().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let captured = requests.clone();
    let stopped = stop.clone();
    let server = std::thread::spawn(move || {
        let mut uploaded = None;
        while !stopped.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    let mut bytes = Vec::new();
                    let mut buffer = [0; 8192];
                    let end = loop {
                        let count = socket.read(&mut buffer).unwrap();
                        assert!(count > 0);
                        bytes.extend_from_slice(&buffer[..count]);
                        if let Some(end) = bytes.windows(4).position(|chunk| chunk == b"\r\n\r\n") {
                            break end + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&bytes[..end]).into_owned();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    while bytes.len() < end + length {
                        let count = socket.read(&mut buffer).unwrap();
                        assert!(count > 0);
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    captured.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = if headers.starts_with("POST /operations ") {
                        #[derive(Deserialize)]
                        struct Append {
                            envelope: OperationEnvelopeV1,
                        }
                        let request = Append::deserialize(
                            &mut rmp_serde::Deserializer::new(&bytes[end..end + length])
                                .with_human_readable(),
                        )
                        .unwrap();
                        uploaded = Some(request.envelope);
                        ("503 Service Unavailable", Vec::new())
                    } else if headers.starts_with(&format!("GET /spaces/{SPACE}/devices ")) {
                        #[derive(Serialize)]
                        struct Devices {
                            devices: Vec<cloud::CloudSpaceDevice>,
                        }
                        (
                            "200 OK",
                            msgpack(&Devices {
                                devices: vec![cloud::CloudSpaceDevice {
                                    device_id: Uuid::from_u128(44),
                                    signing_public_key: SigningKey::from_bytes(&[7; 32])
                                        .verifying_key()
                                        .to_bytes()
                                        .to_vec(),
                                }],
                            }),
                        )
                    } else {
                        assert!(headers.starts_with("GET /operations?"));
                        let after = headers.contains("since=73&");
                        assert!(after || headers.contains("since=0&"));
                        #[derive(Serialize)]
                        struct Page {
                            operations: Vec<cloud::CloudStoredOperation>,
                            next_cursor: u64,
                        }
                        (
                            "200 OK",
                            msgpack(&Page {
                                operations: if after {
                                    vec![]
                                } else {
                                    vec![cloud::CloudStoredOperation {
                                        space_seq: 73,
                                        received_at_unix_ms: 1,
                                        envelope: uploaded
                                            .clone()
                                            .expect("local operation reached peer"),
                                    }]
                                },
                                // A stale subsequent page must never move applied cursor backwards.
                                next_cursor: if after { 12 } else { 73 },
                            }),
                        )
                    };
                    write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/msgpack\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                    socket.write_all(&body).unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2))
                }
                Err(error) => panic!("{error}"),
            }
        }
    });
    crash_after_commit(&path, &endpoint, "pending");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        4,
        "one upload, device directory and two cursor pages"
    );
    assert_ne!(&std::fs::read(&path).unwrap()[..16], b"SQLite format 3\0");
    let plaintext = sqlite::open_connection(&path).unwrap();
    assert!(
        plaintext
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row
                .get::<_, i64>(0))
            .is_err()
    );
    drop(plaintext);
    let store = RefreshCredentialStore::open(&path, KEY, &endpoint, "T0", "alice").unwrap();
    assert_eq!(
        store.begin_with_fallback("T0", Uuid::new_v4()).unwrap(),
        ATTEMPT
    );
    assert!(RefreshCredentialStore::open(&path, KEY, &endpoint, "T0", "bob").is_err());
    assert!(RefreshCredentialStore::open(&path, KEY, "http://127.0.0.1:9", "T0", "alice").is_err());
    let runner = LocalBridgeRunner::new(config(path.clone(), &endpoint, "T0")).unwrap();
    let resources = runner
        .list_cached_resources(SPACE, DavResourceKind::Calendar)
        .await
        .unwrap();
    assert_eq!(resources.len(), 1);
    assert!(
        resources[0]
            .payload
            .contains("SUMMARY:Committed before SIGKILL")
    );
    let queued = runner.state.cache.list_queued_operations().unwrap();
    assert_eq!(queued.len(), 1);
    println!(
        "durability: pending={ATTEMPT}, queued={}, applied_cursor=73",
        queued[0].client_op_id
    );
    let operation = PimOperationV1::decode(&queued[0].open(&[9; 32]).unwrap()).unwrap();
    assert!(matches!(operation, PimOperationV1::Upsert(ref item) if item.resource_id == RESOURCE));
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 73);
    runner
        .register_collection_key_epoch_from(SPACE.to_string(), 1, [9; 32], 12)
        .await
        .unwrap();
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 73);
    drop(runner);
    drop(store);
    crash_after_commit(&path, &endpoint, "rotated");
    assert!(LocalBridgeRunner::new(config(path.clone(), &endpoint, "T0")).is_err());
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    assert_eq!(
        probe.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "no unsupported-token connection may be queued for acceptance"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        4,
        "unsupported secure-store token must emit zero additional requests"
    );
    let store = RefreshCredentialStore::open(&path, KEY, &endpoint, "T1", "alice").unwrap();
    assert_eq!(
        store.recover("T1").unwrap(),
        Some(("A2".into(), "T2".into()))
    );
    let runner = LocalBridgeRunner::new(config(path.clone(), &endpoint, "T2")).unwrap();
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 73);
    assert_eq!(
        runner.state.cache.list_queued_operations().unwrap()[0].client_op_id,
        queued[0].client_op_id
    );
    drop(runner);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

pub(super) fn msgpack(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut bytes)
                .with_struct_map()
                .with_human_readable(),
        )
        .unwrap();
    bytes
}

/// Everything one edit writes: the queue, the version graph and the projection.
const WRITTEN_TABLES: [&str; 5] = [
    "operation_outbox",
    "operation_states",
    "resource_heads",
    "calendars",
    "dav_changes",
];

/// A runner whose cloud endpoint refuses connections, so edits stay queued.
pub(crate) async fn offline_runner() -> (LocalBridgeRunner, PathBuf) {
    let path = std::env::temp_dir().join(format!("kamori-atomic-{}.sqlite3", Uuid::new_v4()));
    let runner = LocalBridgeRunner::new(config(path.clone(), "http://127.0.0.1:9", "T0")).unwrap();
    runner
        .register_collection_key_epoch_from(SPACE.to_string(), 1, [9; 32], 0)
        .await
        .unwrap();
    (runner, path)
}

pub(crate) async fn upsert_title(runner: &LocalBridgeRunner, title: &str) -> Result<Uuid> {
    runner
        .upsert_pim_item(
            SPACE,
            RESOURCE,
            PimResourceKind::Task,
            BTreeMap::from([("title".into(), PimValue::Text(title.into()))]),
        )
        .await
}

pub(crate) async fn visible_payloads(runner: &LocalBridgeRunner) -> Vec<String> {
    runner
        .list_cached_resources(SPACE, DavResourceKind::Calendar)
        .await
        .unwrap()
        .into_iter()
        .map(|resource| resource.payload)
        .collect()
}

type WrittenRows = Vec<(&'static str, Vec<rusqlite::types::Value>)>;

fn written_rows(runner: &LocalBridgeRunner) -> WrittenRows {
    runner
        .state
        .cache
        .read(|conn| {
            let mut rows = Vec::new();
            for table in WRITTEN_TABLES {
                let mut statement =
                    conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
                let columns = statement.column_count();
                let found = statement.query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get(column))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?;
                for row in found {
                    rows.push((table, row?));
                }
            }
            Ok(rows)
        })
        .unwrap()
}

fn assert_rows_unchanged(runner: &LocalBridgeRunner, before: &WrittenRows, context: &str) {
    let after = written_rows(runner);
    let count = |rows: &WrittenRows| {
        WRITTEN_TABLES.map(|table| rows.iter().filter(|(name, _)| *name == table).count())
    };
    assert!(
        after == *before,
        "{context}: rows in {WRITTEN_TABLES:?} were {:?}, now {:?}",
        count(before),
        count(&after)
    );
}

/// Makes the next write to `table` fail. Deleting an item removes its projection
/// row without inserting one, so deletions are covered as well.
fn interrupt_writes_to(runner: &LocalBridgeRunner, table: &str) {
    runner
        .state
        .cache
        .write(|tx| {
            Ok(tx.execute_batch(&format!(
                "CREATE TRIGGER interrupted BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'interrupted'); END;
                 CREATE TRIGGER interrupted_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'interrupted'); END;"
            ))?)
        })
        .unwrap();
}

fn resume_writes(runner: &LocalBridgeRunner) {
    runner
        .state
        .cache
        .write(|tx| {
            Ok(tx.execute_batch("DROP TRIGGER interrupted; DROP TRIGGER interrupted_delete;")?)
        })
        .unwrap();
}

/// The sync code tells a storage failure from bad data by this type.
fn assert_interrupted(error: &anyhow::Error, context: &str) {
    assert!(
        error.downcast_ref::<rusqlite::Error>().is_some(),
        "{context}: {error:?}"
    );
    assert!(error.to_string().contains("interrupted"), "{context}");
}

pub(super) fn remove_cache(runner: LocalBridgeRunner, path: PathBuf) {
    drop(runner);
    std::fs::remove_file(path).unwrap();
}

#[derive(Clone, Copy)]
enum LocalEdit {
    Create,
    Delete,
    Dav(dav::test_support::DavEdit),
}

/// Names a DAV edit as before it had its own type, in the context of every failure.
impl std::fmt::Debug for LocalEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Create => f.write_str("Create"),
            Self::Delete => f.write_str("Delete"),
            Self::Dav(edit) => edit.fmt(f),
        }
    }
}

impl LocalEdit {
    fn all() -> Vec<Self> {
        [Self::Create, Self::Delete]
            .into_iter()
            .chain(dav::test_support::DAV_EDITS.iter().copied().map(Self::Dav))
            .collect()
    }

    async fn run(self, runner: &LocalBridgeRunner) -> Result<()> {
        match self {
            Self::Create => upsert_title(runner, "Created").await.map(drop),
            Self::Delete => runner
                .delete_pim_item(SPACE, RESOURCE, PimResourceKind::Task)
                .await
                .map(drop),
            Self::Dav(edit) => edit.run(runner).await,
        }
    }

    fn visible_title(self) -> Option<&'static str> {
        match self {
            Self::Create => Some("SUMMARY:Created"),
            Self::Delete => None,
            Self::Dav(edit) => edit.visible_title(),
        }
    }
}

#[tokio::test]
async fn interrupted_local_write_leaves_nothing_behind() {
    for edit in LocalEdit::all() {
        for table in WRITTEN_TABLES {
            let context = format!("{edit:?} interrupted at {table}");
            let (runner, path) = offline_runner().await;
            if !matches!(edit, LocalEdit::Create) {
                upsert_title(&runner, "Original").await.unwrap();
            }
            let before = written_rows(&runner);
            let queued_before = runner.state.cache.list_queued_operations().unwrap().len();

            interrupt_writes_to(&runner, table);
            let error = edit.run(&runner).await.expect_err(&context);
            assert_rows_unchanged(&runner, &before, &context);
            assert_interrupted(&error, &context);

            resume_writes(&runner);
            edit.run(&runner).await.expect(&context);
            assert_eq!(
                runner.state.cache.list_queued_operations().unwrap().len(),
                queued_before + 1,
                "{context}"
            );
            let visible = visible_payloads(&runner).await;
            match edit.visible_title() {
                Some(title) => {
                    assert_eq!(visible.len(), 1, "{context}");
                    assert!(visible[0].contains(title), "{context}");
                }
                None => assert!(visible.is_empty(), "{context}"),
            }
            remove_cache(runner, path);
        }
    }
}

/// Every edit must build on the one before it. Two edits that read the same head
/// would turn one person's typing into a conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_local_edits_form_one_chain() {
    let (runner, path) = offline_runner().await;
    let edits = (0..12)
        .map(|index| {
            let runner = runner.clone();
            tokio::spawn(async move { upsert_title(&runner, &format!("Edit {index}")).await })
        })
        .collect::<Vec<_>>();
    for edit in edits {
        edit.await.unwrap().unwrap();
    }
    assert_eq!(visible_payloads(&runner).await.len(), 1);
    let mut parent = None;
    for envelope in runner.state.cache.list_queued_operations().unwrap() {
        let PimOperationV1::Upsert(upsert) =
            PimOperationV1::decode(&envelope.open(&[9; 32]).unwrap()).unwrap()
        else {
            panic!("upsert")
        };
        assert_eq!(upsert.dependencies, Vec::from_iter(parent));
        parent = Some(envelope.client_op_id);
    }
    remove_cache(runner, path);
}

/// Edits are sent only after the space was received with its current key.
fn mark_received(runner: &LocalBridgeRunner) {
    runner
        .state
        .cache
        .write(|tx| cache::store_synced(tx, SPACE, 1, 1))
        .unwrap();
}

/// Waits for a client, but not forever: a missing request must fail the test.
fn accept(listener: &TcpListener) -> TcpStream {
    let timeout = Duration::from_secs(10);
    let deadline = Instant::now() + timeout;
    listener.set_nonblocking(true).unwrap();
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "no request arrived");
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("{error}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(timeout)).unwrap();
    socket
}

/// Reads one request to `POST /operations`, answers it and returns the edit's id.
fn answer_append(listener: &TcpListener, status: &str, space_seq: u64) -> Uuid {
    #[derive(Deserialize)]
    struct Append {
        envelope: OperationEnvelopeV1,
    }
    #[derive(Serialize)]
    struct Appended {
        accepted: bool,
        duplicate: bool,
        space_seq: u64,
    }
    let mut socket = accept(listener);
    let mut request = BufReader::new(socket.try_clone().unwrap());
    let mut length = 0;
    loop {
        let mut line = String::new();
        request.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    request.read_exact(&mut body).unwrap();
    let append = Append::deserialize(
        &mut rmp_serde::Deserializer::new(body.as_slice()).with_human_readable(),
    )
    .unwrap();
    let body = msgpack(&Appended {
        accepted: true,
        duplicate: false,
        space_seq,
    });
    write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/msgpack\r\nConnection: close\r\n\r\n", body.len()).unwrap();
    socket.write_all(&body).unwrap();
    append.envelope.client_op_id
}

#[tokio::test]
async fn held_edits_do_not_stop_the_outbox() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        [("503 Service Unavailable", 0), ("200 OK", 5)]
            .map(|(status, space_seq)| answer_append(&listener, status, space_seq))
    });
    let path = std::env::temp_dir().join(format!("kamori-held-{}.sqlite3", Uuid::new_v4()));
    let runner = LocalBridgeRunner::new(config(path.clone(), &endpoint, "T0")).unwrap();
    runner
        .register_collection_key_epoch_from(SPACE.to_string(), 1, [9; 32], 0)
        .await
        .unwrap();
    mark_received(&runner);
    let refused = upsert_title(&runner, "Refused").await.unwrap();
    runner.send_pending().await;
    hold_edit(&runner, refused);
    let dependent = upsert_title(&runner, "Dependent").await.unwrap();
    let independent = runner
        .upsert_pim_item(
            SPACE,
            A,
            PimResourceKind::Task,
            BTreeMap::from([("title".into(), PimValue::Text("Independent".into()))]),
        )
        .await
        .unwrap();
    runner.send_pending().await;
    assert_eq!(server.join().unwrap(), [refused, independent]);
    // Nothing is left to send, so the closed server is not asked.
    let mut sent = 0;
    let flushed = runner.state.flush_outbox(SPACE, false, &mut sent).await;
    flushed.unwrap();
    assert_eq!(sent, 0);

    let queued = runner.state.cache.list_queued_operations().unwrap();
    let queued = queued.iter().map(|envelope| envelope.client_op_id);
    assert!(queued.eq([refused, dependent]));
    let sent = runner
        .state
        .cache
        .load_operation_state(&SPACE.to_string(), independent)
        .unwrap()
        .unwrap();
    assert_eq!(sent.space_seq, 5);
    remove_cache(runner, path);
}

pub(crate) fn hold_edit(runner: &LocalBridgeRunner, operation_id: Uuid) {
    runner
        .state
        .cache
        .write(|tx| {
            let state = outbox::HoldState::Blocked;
            outbox::hold(tx, SPACE, operation_id, state, "space_read_only", 1)
        })
        .unwrap();
}

fn remote_envelope(
    stream_id: Uuid,
    client_op_id: Uuid,
    key_epoch: u32,
    envelope_kind: EnvelopeKind,
    plaintext: &[u8],
) -> OperationEnvelopeV1 {
    OperationEnvelopeV1::seal_xchacha(
        OperationSealContext {
            space_id: SPACE,
            stream_id,
            client_op_id,
            author_device_id: Uuid::from_u128(45),
            key_epoch,
            envelope_kind,
        },
        plaintext,
        &[9; 32],
        &SigningKey::from_bytes(&[8; 32]),
    )
    .unwrap()
}

fn task_upsert(stream_id: Uuid, parent: Option<Uuid>, title: &str) -> PimOperationV1 {
    PimOperationV1::Upsert(PimUpsertV1 {
        schema_version: CURRENT_PIM_SCHEMA_VERSION,
        resource_kind: PimResourceKind::Task,
        resource_id: stream_id,
        dependencies: Vec::from_iter(parent),
        fields: BTreeMap::from([
            ("title".into(), PimValue::Text(title.into())),
            ("dtstamp".into(), PimValue::Text("20260823T120000Z".into())),
        ]),
        raw_projection: Vec::new(),
    })
}

fn remote_upsert(title: &str) -> (OperationEnvelopeV1, PimOperationV1) {
    let operation = task_upsert(RESOURCE, None, title);
    let envelope = remote_envelope(
        RESOURCE,
        Uuid::new_v4(),
        1,
        EnvelopeKind::Operation,
        &operation.encode().unwrap(),
    );
    (envelope, operation)
}

#[tokio::test]
async fn interrupted_remote_operation_leaves_nothing_behind() {
    let (envelope, operation) = remote_upsert("Remote");
    for table in WRITTEN_TABLES {
        if table == "operation_outbox" {
            continue;
        }
        let (runner, path) = offline_runner().await;
        interrupt_writes_to(&runner, table);
        let error = runner
            .state
            .cache
            .write(|tx| apply::apply_operation(tx, SPACE, 5, &envelope, operation.clone()))
            .expect_err(table);
        assert_rows_unchanged(&runner, &Vec::new(), table);
        assert_interrupted(&error, table);

        resume_writes(&runner);
        runner
            .state
            .cache
            .write(|tx| apply::apply_operation(tx, SPACE, 5, &envelope, operation.clone()))
            .unwrap();
        assert_eq!(visible_payloads(&runner).await.len(), 1, "{table}");
        remove_cache(runner, path);
    }
}

/// A checkpoint of [`RESOURCE`] with a head this device has never seen.
fn remote_snapshot() -> (OperationEnvelopeV1, PimSnapshotV2) {
    let projection = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:{RESOURCE}\r\nDTSTAMP:20260823T120000Z\r\nSUMMARY:Snapshot\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    );
    let snapshot = PimSnapshotV2 {
        schema_version: PimSnapshotV2::SCHEMA_VERSION,
        covers_through_space_seq: 4,
        resource_kind: PimResourceKind::Task,
        resource_id: RESOURCE,
        branches: vec![PimSnapshotBranchV2 {
            projection_resource_id: format!("{RESOURCE}.ics"),
            head_operation_id: Uuid::from_u128(u128::MAX),
            deleted: false,
            materialized_projection: projection.into_bytes(),
        }],
    };
    let envelope = remote_envelope(
        RESOURCE,
        Uuid::new_v4(),
        1,
        EnvelopeKind::Snapshot,
        &snapshot.encode().unwrap(),
    );
    (envelope, snapshot)
}

#[tokio::test]
async fn interrupted_snapshot_leaves_nothing_behind() {
    let (envelope, snapshot) = remote_snapshot();
    for table in WRITTEN_TABLES.into_iter().chain(["stream_checkpoints"]) {
        if table == "operation_outbox" {
            continue;
        }
        let (runner, path) = offline_runner().await;
        interrupt_writes_to(&runner, table);
        let error = runner
            .state
            .cache
            .write(|tx| apply::apply_snapshot(tx, SPACE, 5, &envelope, snapshot.clone()))
            .expect_err(table);
        assert_rows_unchanged(&runner, &Vec::new(), table);
        assert_interrupted(&error, table);

        resume_writes(&runner);
        runner
            .state
            .cache
            .write(|tx| apply::apply_snapshot(tx, SPACE, 5, &envelope, snapshot.clone()))
            .unwrap();
        assert_eq!(visible_payloads(&runner).await.len(), 1, "{table}");
        remove_cache(runner, path);
    }
}

#[tokio::test]
async fn redelivered_operation_restores_a_missing_projection() {
    let (runner, path) = offline_runner().await;
    let (envelope, operation) = remote_upsert("Redelivered");
    runner
        .state
        .cache
        .write(|tx| apply::apply_operation(tx, SPACE, 5, &envelope, operation.clone()))
        .unwrap();
    let complete = visible_payloads(&runner).await;
    assert_eq!(complete.len(), 1);
    runner
        .state
        .cache
        .write(|tx| Ok(tx.execute_batch("DELETE FROM calendars; DELETE FROM resource_heads;")?))
        .unwrap();
    assert!(visible_payloads(&runner).await.is_empty());

    // An older position must not replace the stored one.
    runner
        .state
        .cache
        .write(|tx| apply::apply_operation(tx, SPACE, 3, &envelope, operation))
        .unwrap();
    assert_eq!(visible_payloads(&runner).await, complete);
    let branches = runner.list_materialized_pim_branches(SPACE).await.unwrap();
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].head_operation_id, envelope.client_op_id);
    let stored = runner
        .state
        .cache
        .load_operation_state(&SPACE.to_string(), envelope.client_op_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.space_seq, 5);
    remove_cache(runner, path);
}

/// Streams used by the page tests.
pub(crate) const A: Uuid = Uuid::from_u128(0xa);
const B: Uuid = Uuid::from_u128(0xb);
const C: Uuid = Uuid::from_u128(0xc);

fn operation_id(space_seq: u64) -> Uuid {
    Uuid::from_u128(0x1000 + u128::from(space_seq))
}

fn stored(space_seq: u64, envelope: OperationEnvelopeV1) -> CloudStoredOperation {
    CloudStoredOperation {
        space_seq,
        received_at_unix_ms: 1,
        envelope,
    }
}

/// An edit of `stream_id` on top of the operation at position `parent_seq`.
fn edit_in_epoch(
    key_epoch: u32,
    space_seq: u64,
    stream_id: Uuid,
    parent_seq: Option<u64>,
) -> CloudStoredOperation {
    let operation = task_upsert(
        stream_id,
        parent_seq.map(operation_id),
        &format!("Edit {space_seq}"),
    );
    stored(
        space_seq,
        remote_envelope(
            stream_id,
            operation_id(space_seq),
            key_epoch,
            EnvelopeKind::Operation,
            &operation.encode().unwrap(),
        ),
    )
}

fn edit(space_seq: u64, stream_id: Uuid, parent_seq: Option<u64>) -> CloudStoredOperation {
    edit_in_epoch(1, space_seq, stream_id, parent_seq)
}

fn page(operations: Vec<CloudStoredOperation>) -> CloudOperationsPage {
    CloudOperationsPage {
        next_cursor: operations.last().map_or(0, |last| last.space_seq),
        operations,
        storage: None,
    }
}

fn author_key() -> Vec<u8> {
    SigningKey::from_bytes(&[8; 32])
        .verifying_key()
        .to_bytes()
        .to_vec()
}

fn apply_page(
    runner: &LocalBridgeRunner,
    page: &CloudOperationsPage,
) -> Result<apply::PageOutcome> {
    apply_page_with_epochs(runner, 1, page)
}

fn apply_page_with_epochs(
    runner: &LocalBridgeRunner,
    newest_epoch: u32,
    page: &CloudOperationsPage,
) -> Result<apply::PageOutcome> {
    apply_page_with_keys(runner, 1..=newest_epoch, page)
}

fn apply_page_with_keys(
    runner: &LocalBridgeRunner,
    epochs: impl IntoIterator<Item = u32>,
    page: &CloudOperationsPage,
) -> Result<apply::PageOutcome> {
    let keys = epochs.into_iter().map(|epoch| (epoch, [9; 32])).collect();
    // The second key belongs to the runners themselves.
    let own_key = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    let directory = HashMap::from([
        (Uuid::from_u128(45), author_key()),
        (Uuid::from_u128(44), own_key.to_vec()),
    ]);
    runner
        .state
        .cache
        .write(|tx| apply::apply_page(tx, SPACE, &keys, &directory, page))
}

fn quarantine_reason(runner: &LocalBridgeRunner, space_seq: u64) -> Option<String> {
    runner
        .state
        .cache
        .quarantined_reason(SPACE, operation_id(space_seq))
        .unwrap()
}

fn quarantine_size(runner: &LocalBridgeRunner) -> i64 {
    runner
        .state
        .cache
        .read(|conn| {
            Ok(
                conn.query_row("SELECT count(*) FROM quarantined_operations", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .unwrap()
}

pub(super) fn execute(runner: &LocalBridgeRunner, sql: &str) {
    runner
        .state
        .cache
        .write(|tx| Ok(tx.execute_batch(sql)?))
        .unwrap();
}

/// Makes writing one particular operation to `table` fail.
fn interrupt_operation(runner: &LocalBridgeRunner, table: &str, space_seq: u64) {
    execute(
        runner,
        &format!(
            "CREATE TRIGGER interrupted BEFORE INSERT ON {table} WHEN NEW.client_op_id = '{}'
             BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
            operation_id(space_seq)
        ),
    );
}

#[tokio::test]
async fn interrupted_page_is_replayed_without_gaps() {
    let page = page(vec![edit(1, A, None), edit(2, B, None), edit(3, C, None)]);
    let (runner, path) = offline_runner().await;
    let before = written_rows(&runner);
    interrupt_operation(&runner, "operation_states", 3);
    let error = apply_page(&runner, &page).err().expect("page must fail");
    assert_interrupted(&error, "page");
    assert_rows_unchanged(&runner, &before, "page");
    assert_eq!(quarantine_size(&runner), 0);
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 0);

    execute(&runner, "DROP TRIGGER interrupted");
    let outcome = apply_page(&runner, &page).unwrap();
    assert!(outcome.stopped.is_none());
    assert_eq!((outcome.applied, outcome.cursor), (3, 3));
    assert_eq!(visible_payloads(&runner).await.len(), 3);
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 3);
    remove_cache(runner, path);
}

/// Background sync and the open app may download the same page.
#[tokio::test]
async fn page_applied_twice_changes_nothing() {
    let (runner, path) = offline_runner().await;
    let first = page(vec![edit(1, A, None), edit(2, A, Some(1))]);
    apply_page(&runner, &first).unwrap();
    apply_page(&runner, &page(vec![edit(3, B, None)])).unwrap();
    let before = written_rows(&runner);

    let outcome = apply_page(&runner, &first).unwrap();
    assert_eq!(outcome.cursor, 3);
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 3);
    assert_rows_unchanged(&runner, &before, "second delivery");
    remove_cache(runner, path);
}

#[tokio::test]
async fn missing_key_keeps_the_applied_prefix() {
    let (runner, path) = offline_runner().await;
    let outcome = apply_page(
        &runner,
        &page(vec![
            edit(1, A, None),
            edit(2, B, None),
            edit_in_epoch(2, 3, C, None),
            edit(4, B, Some(2)),
        ]),
    )
    .unwrap();
    assert_eq!((outcome.applied, outcome.cursor), (2, 2));
    let reason = outcome.stopped.expect("stopped").to_string();
    assert!(
        reason.contains("missing security-space key epoch 2"),
        "{reason}"
    );
    assert_eq!(visible_payloads(&runner).await.len(), 2);
    assert_eq!(quarantine_size(&runner), 0);
    remove_cache(runner, path);
}

/// The caller of a sync still learns why it stopped, and the next one continues
/// behind the saved part instead of downloading it again.
#[tokio::test]
async fn stopped_sync_reports_the_reason_after_saving_the_prefix() {
    #[derive(Serialize)]
    struct Devices {
        devices: Vec<cloud::CloudSpaceDevice>,
    }
    #[derive(Serialize)]
    struct Page {
        operations: Vec<CloudStoredOperation>,
        next_cursor: u64,
    }
    let responses = [
        msgpack(&Devices {
            devices: vec![cloud::CloudSpaceDevice {
                device_id: Uuid::from_u128(45),
                signing_public_key: author_key(),
            }],
        }),
        msgpack(&Page {
            operations: vec![
                edit(1, A, None),
                edit(2, B, None),
                edit_in_epoch(2, 3, C, None),
            ],
            next_cursor: 3,
        }),
    ];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for body in responses {
            let mut socket = accept(&listener);
            let mut request = BufReader::new(socket.try_clone().unwrap()).lines();
            while !request.next().unwrap().unwrap().is_empty() {}
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/msgpack\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            socket.write_all(&body).unwrap();
        }
    });
    let path = std::env::temp_dir().join(format!("kamori-stopped-{}.sqlite3", Uuid::new_v4()));
    let runner = LocalBridgeRunner::new(config(path.clone(), &endpoint, "T0")).unwrap();
    runner
        .register_collection_key_epoch_from(SPACE.to_string(), 1, [9; 32], 0)
        .await
        .unwrap();
    let stop = runner.state.receive(SPACE, &mut 0).await.unwrap_err();
    assert_eq!(stop.reason, SyncStopReason::MissingKey);
    assert_eq!(
        stop.message,
        "missing security-space key epoch 2 before cursor 3"
    );
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), 2);
    assert_eq!(visible_payloads(&runner).await.len(), 2);
    server.join().unwrap();
    remove_cache(runner, path);
}

#[tokio::test]
async fn unresolved_operation_does_not_spoil_the_page() {
    let (runner, path) = offline_runner().await;
    let outcome = apply_page(
        &runner,
        &page(vec![
            edit(1, A, None),
            edit(2, B, Some(99)),
            edit(3, C, None),
        ]),
    )
    .unwrap();
    assert!(outcome.stopped.is_none());
    assert_eq!((outcome.applied, outcome.cursor), (2, 3));
    assert_eq!(visible_payloads(&runner).await.len(), 2);
    assert_eq!(quarantine_size(&runner), 1);
    assert_eq!(
        quarantine_reason(&runner, 2).as_deref(),
        Some("unresolved_pim_graph")
    );
    remove_cache(runner, path);
}

/// Operation 2 names a parent that exists, but in another stream. Its row is
/// written before the stream's graph turns out to be broken.
#[tokio::test]
async fn parent_in_another_stream_leaves_only_a_quarantine_row() {
    let (good_first, bad, good_last) = (edit(1, A, None), edit(2, B, Some(1)), edit(3, C, None));
    let (expected, expected_path) = offline_runner().await;
    apply_page(
        &expected,
        &page(vec![good_first.clone(), good_last.clone()]),
    )
    .unwrap();

    let (runner, path) = offline_runner().await;
    let outcome = apply_page(&runner, &page(vec![good_first, bad.clone(), good_last])).unwrap();
    assert!(outcome.stopped.is_none());
    assert_eq!((outcome.applied, outcome.cursor), (2, 3));
    assert_rows_unchanged(&runner, &written_rows(&expected), "page with a bad parent");
    assert_eq!(quarantine_size(&runner), 1);
    assert_eq!(
        quarantine_reason(&runner, 2).as_deref(),
        Some("unresolved_pim_graph")
    );

    let error = runner
        .state
        .cache
        .write(|tx| {
            let operation = PimOperationV1::decode(&bad.envelope.open(&[9; 32])?)?;
            apply::apply_operation(tx, SPACE, 2, &bad.envelope, operation)
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "PIM operation dependency is missing");
    assert!(error.chain().all(|cause| !cause.is::<rusqlite::Error>()));
    remove_cache(runner, path);
    remove_cache(expected, expected_path);
}

/// `rusqlite` reports an unreadable row with its own error type. It must not stop
/// the whole space.
#[tokio::test]
async fn unreadable_local_row_affects_only_its_own_stream() {
    let (runner, path) = offline_runner().await;
    apply_page(&runner, &page(vec![edit(1, A, None)])).unwrap();
    execute(
        &runner,
        "UPDATE operation_states SET resource_kind = 'unknown'",
    );
    let outcome = apply_page(&runner, &page(vec![edit(2, A, Some(1)), edit(3, B, None)])).unwrap();
    assert!(outcome.stopped.is_none());
    assert_eq!((outcome.applied, outcome.cursor), (1, 3));
    assert_eq!(
        quarantine_reason(&runner, 2).as_deref(),
        Some("unresolved_pim_graph")
    );

    // The same holds for a quarantine row that can no longer be decoded.
    execute(
        &runner,
        "UPDATE quarantined_operations SET envelope = x'00'",
    );
    let outcome = apply_page(&runner, &page(vec![edit(4, C, None)])).unwrap();
    assert_eq!((outcome.applied, outcome.cursor), (1, 4));
    assert_eq!(quarantine_size(&runner), 1);
    remove_cache(runner, path);
}

/// Skipping a snapshot would leave the old version here, and the next key rotation
/// would send it to the others as the current one.
#[tokio::test]
async fn failed_snapshot_stops_the_page_without_a_trace() {
    let (runner, path) = offline_runner().await;
    let first = edit(1, A, None);
    apply_page(&runner, &page(vec![first.clone()])).unwrap();
    let before = all_rows(&runner);

    // The first branch is fine. The second one claims a version of another item.
    let branches = [
        (item_name(), R, Some("Good")),
        (conflict_name(LATER), operation_id(1), Some("Bad")),
    ];
    let outcome = apply_page(
        &runner,
        &page(vec![first, snapshot(5, 1, 4, &branches), edit(6, B, None)]),
    )
    .unwrap();
    assert_eq!((outcome.applied, outcome.cursor), (1, 1));
    assert_eq!(
        outcome.stopped.expect("stopped").to_string(),
        "snapshot head belongs to another item"
    );
    assert!(all_rows(&runner) == before, "failed snapshot");
    assert_eq!(quarantine_size(&runner), 0);
    remove_cache(runner, path);
}

/// The item used by the snapshot tests and its confirmed version.
const ITEM: Uuid = Uuid::from_u128(0x17e);
pub(crate) const H: Uuid = Uuid::from_u128(0x50);
pub(crate) const E: Uuid = Uuid::from_u128(0x60);
const F: Uuid = Uuid::from_u128(0x70);
pub(crate) const R: Uuid = Uuid::from_u128(0x80);
const LATER: Uuid = Uuid::from_u128(0x90);

pub(crate) fn item_name() -> String {
    format!("{ITEM}.ics")
}

pub(crate) fn conflict_name(operation_id: Uuid) -> String {
    format!("{ITEM}.conflict-{operation_id}.ics")
}

/// An edit of [`ITEM`] by another device. Without `title` it deletes the branch.
pub(crate) fn remote_edit(
    space_seq: u64,
    key_epoch: u32,
    operation_id: Uuid,
    parent: Option<Uuid>,
    title: Option<&str>,
) -> CloudStoredOperation {
    let operation = item_operation(parent, title);
    stored(
        space_seq,
        remote_envelope(
            ITEM,
            operation_id,
            key_epoch,
            EnvelopeKind::Operation,
            &operation.encode().unwrap(),
        ),
    )
}

fn item_operation(parent: Option<Uuid>, title: Option<&str>) -> PimOperationV1 {
    match title {
        Some(title) => task_upsert(ITEM, parent, title),
        None => PimOperationV1::Delete(PimDeleteV1 {
            schema_version: CURRENT_PIM_SCHEMA_VERSION,
            resource_kind: PimResourceKind::Task,
            resource_id: ITEM,
            dependencies: Vec::from_iter(parent),
            projection_resource_id: None,
        }),
    }
}

pub(crate) fn todo_payload(title: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Kamori//EN\r\nBEGIN:VTODO\r\nUID:{ITEM}\r\nDTSTAMP:20260823T120000Z\r\nSUMMARY:{title}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
}

/// A snapshot of [`ITEM`] with branches given as name, head and title.
pub(crate) fn snapshot(
    space_seq: u64,
    key_epoch: u32,
    covers_through_space_seq: u64,
    branches: &[(String, Uuid, Option<&str>)],
) -> CloudStoredOperation {
    let snapshot = PimSnapshotV2 {
        schema_version: PimSnapshotV2::SCHEMA_VERSION,
        covers_through_space_seq,
        resource_kind: PimResourceKind::Task,
        resource_id: ITEM,
        branches: branches
            .iter()
            .map(|(name, head, title)| PimSnapshotBranchV2 {
                projection_resource_id: name.clone(),
                head_operation_id: *head,
                deleted: title.is_none(),
                materialized_projection: title.map(todo_payload).unwrap_or_default().into_bytes(),
            })
            .collect(),
    };
    stored(
        space_seq,
        remote_envelope(
            ITEM,
            Uuid::new_v4(),
            key_epoch,
            EnvelopeKind::Snapshot,
            &snapshot.encode().unwrap(),
        ),
    )
}

/// An unsent edit of [`ITEM`] by this device, with a chosen id and key.
fn local_edit(
    runner: &LocalBridgeRunner,
    key_epoch: u32,
    operation_id: Uuid,
    parent: Option<Uuid>,
    title: Option<&str>,
) {
    let envelope = OperationEnvelopeV1::seal_xchacha(
        OperationSealContext {
            space_id: SPACE,
            stream_id: ITEM,
            client_op_id: operation_id,
            author_device_id: Uuid::from_u128(44),
            key_epoch,
            envelope_kind: EnvelopeKind::Operation,
        },
        &item_operation(parent, title).encode().unwrap(),
        &[9; 32],
        &SigningKey::from_bytes(&[7; 32]),
    )
    .unwrap();
    runner
        .state
        .cache
        .write(|tx| {
            let collection_id = SPACE.to_string();
            let logical_resource_id = match parent {
                Some(parent) => {
                    cache::load_operation_state(tx, &collection_id, parent)?
                        .expect("parent")
                        .logical_resource_id
                }
                None => item_name(),
            };
            apply::commit_local_operation(
                tx,
                &envelope,
                &CachedOperationState {
                    client_op_id: operation_id,
                    space_seq: 0,
                    collection_id,
                    stream_id: ITEM,
                    materialized_resource_id: logical_resource_id.clone(),
                    logical_resource_id,
                    kind: DavResourceKind::Calendar,
                    payload: title.map(todo_payload),
                    deleted: title.is_none(),
                    parent_operation_id: parent,
                    seed_projection_resource_id: None,
                },
                1,
            )
        })
        .unwrap();
}

/// What the server answered to an upload.
pub(crate) fn confirm(runner: &LocalBridgeRunner, operation_id: Uuid, space_seq: u64) {
    runner
        .state
        .cache
        .write(|tx| outbox::confirm(tx, SPACE, operation_id, space_seq))
        .unwrap();
}

/// Applies operations that must not stop the space or end up in quarantine.
pub(crate) fn receive(runner: &LocalBridgeRunner, operations: Vec<CloudStoredOperation>) {
    let quarantined = quarantine_size(runner);
    let outcome = apply_page_with_epochs(runner, 9, &page(operations)).unwrap();
    assert!(outcome.stopped.is_none(), "{:?}", outcome.stopped);
    assert_eq!(quarantine_size(runner), quarantined);
}

/// Visible names and titles, sorted by name.
pub(crate) async fn visible_titles(runner: &LocalBridgeRunner) -> Vec<(String, String)> {
    runner
        .list_cached_resources(SPACE, DavResourceKind::Calendar)
        .await
        .unwrap()
        .into_iter()
        .map(|resource| {
            let (_, title) = resource.payload.split_once("SUMMARY:").unwrap();
            (resource.resource_id, title.lines().next().unwrap().into())
        })
        .collect()
}

pub(crate) fn titles<const N: usize>(expected: [(String, &str); N]) -> Vec<(String, String)> {
    let mut expected = expected.map(|(name, title)| (name, title.to_string()));
    expected.sort();
    expected.into()
}

pub(crate) fn queued_ids(runner: &LocalBridgeRunner) -> Vec<Uuid> {
    let queued = runner.state.cache.list_queued_operations().unwrap();
    queued.iter().map(|edit| edit.client_op_id).collect()
}

fn next_sendable(runner: &LocalBridgeRunner) -> Option<Uuid> {
    let next = runner
        .state
        .cache
        .read(|conn| outbox::next_sendable(conn, SPACE, Uuid::from_u128(44)));
    next.unwrap().map(|edit| edit.client_op_id)
}

/// Edits that wait for new keys, which is the only hold these tests expect.
fn waiting_edits(runner: &LocalBridgeRunner) -> Vec<Uuid> {
    let held = runner.state.cache.read(|conn| {
        let mut statement = conn.prepare(
            "SELECT client_op_id, state, reason_code FROM outbox_holds ORDER BY client_op_id",
        )?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<(String, String, String)>>>()?)
    });
    held.unwrap()
        .into_iter()
        .map(|(id, state, reason)| {
            assert_eq!(
                (state.as_str(), reason.as_str()),
                ("waiting_for_keys", "stale_key_epoch")
            );
            id.parse().unwrap()
        })
        .collect()
}

fn version(runner: &LocalBridgeRunner, operation_id: Uuid) -> Option<CachedOperationState> {
    runner
        .state
        .cache
        .load_operation_state(&SPACE.to_string(), operation_id)
        .unwrap()
}

/// Every row a snapshot or a confirmation may write.
pub(crate) fn all_rows(runner: &LocalBridgeRunner) -> (WrittenRows, Vec<(String, i64)>) {
    let checkpoints = runner.state.cache.read(|conn| {
        let mut statement =
            conn.prepare("SELECT stream_id, covers_through_seq FROM stream_checkpoints")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    });
    (written_rows(runner), checkpoints.unwrap())
}

/// The order of the ids must not matter: it used to decide between a stopped space
/// and an old version that stays visible as a conflict.
#[tokio::test]
async fn snapshot_keeps_both_the_remote_and_the_unsent_version() {
    for (old, remote) in [(H, R), (R, H)] {
        let (runner, path) = offline_runner().await;
        receive(&runner, vec![remote_edit(1, 1, old, None, Some("Old"))]);
        local_edit(&runner, 1, E, Some(old), Some("Unsent"));
        receive(
            &runner,
            vec![snapshot(5, 2, 4, &[(item_name(), remote, Some("Remote"))])],
        );
        assert_eq!(
            visible_titles(&runner).await,
            titles([(item_name(), "Remote"), (conflict_name(E), "Unsent")])
        );
        assert!(version(&runner, old).is_none());
        assert_eq!(queued_ids(&runner), [E]);
        // Its key is old, so the server decides what happens to it.
        assert_eq!(next_sendable(&runner), Some(E));

        receive(
            &runner,
            vec![remote_edit(6, 2, LATER, Some(remote), Some("Later"))],
        );
        assert_eq!(
            visible_titles(&runner).await,
            titles([(item_name(), "Later"), (conflict_name(E), "Unsent")])
        );
        remove_cache(runner, path);
    }
}

#[tokio::test]
async fn own_head_in_a_snapshot_leaves_the_outbox() {
    let (runner, path) = offline_runner().await;
    receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    local_edit(&runner, 1, E, Some(H), Some("Own"));
    local_edit(&runner, 2, F, Some(E), Some("Own next"));
    receive(
        &runner,
        vec![snapshot(5, 2, 4, &[(item_name(), E, Some("Own"))])],
    );
    assert_eq!(queued_ids(&runner), [F]);
    assert!(waiting_edits(&runner).is_empty());
    assert_eq!(next_sendable(&runner), Some(F));
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Own next")])
    );

    // The answer that was lost names the real position.
    let before = all_rows(&runner);
    confirm(&runner, E, 2);
    assert!(all_rows(&runner) == before);
    confirm(&runner, F, 6);
    assert!(queued_ids(&runner).is_empty());
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Own next")])
    );
    remove_cache(runner, path);
}

#[tokio::test]
async fn lost_response_followed_by_rotation_leaves_no_edit_behind() {
    // Without a later edit, with one made before the new key came, and after it.
    for later_epoch in [None, Some(1), Some(2)] {
        let (runner, path) = offline_runner().await;
        receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
        local_edit(&runner, 1, E, Some(H), Some("Accepted"));
        if let Some(epoch) = later_epoch {
            local_edit(&runner, epoch, F, Some(E), Some("Later"));
        }
        receive(
            &runner,
            vec![snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))])],
        );
        assert_eq!(next_sendable(&runner), Some(E));
        confirm(&runner, E, 2);

        assert!(version(&runner, E).is_none());
        let Some(epoch) = later_epoch else {
            assert!(queued_ids(&runner).is_empty());
            assert_eq!(
                visible_titles(&runner).await,
                titles([(item_name(), "Remote")])
            );
            remove_cache(runner, path);
            continue;
        };
        assert_eq!(queued_ids(&runner), [F]);
        assert_eq!(
            visible_titles(&runner).await,
            titles([(item_name(), "Remote"), (conflict_name(F), "Later")])
        );
        if epoch == 2 {
            assert_eq!(waiting_edits(&runner), [F]);
            assert_eq!(next_sendable(&runner), None);
        } else {
            assert!(waiting_edits(&runner).is_empty());
            assert_eq!(next_sendable(&runner), Some(F));
        }
        remove_cache(runner, path);
    }
}

/// The edit became a conflict copy on the server, and another device continued it.
/// The snapshot then uses the name that the edit has here.
#[tokio::test]
async fn snapshot_may_use_the_conflict_name_of_an_unsent_edit() {
    let (runner, path) = offline_runner().await;
    receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    local_edit(&runner, 1, E, Some(H), Some("Accepted"));
    let branches = [
        (item_name(), R, Some("Remote")),
        (conflict_name(E), LATER, Some("Continued")),
    ];
    receive(&runner, vec![snapshot(5, 2, 4, &branches)]);
    let visible = visible_titles(&runner).await;
    assert_eq!(visible.len(), 3);
    assert!(visible.contains(&(item_name(), "Remote".into())));
    assert!(visible.contains(&(conflict_name(E), "Continued".into())));

    confirm(&runner, E, 2);
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Remote"), (conflict_name(E), "Continued")])
    );
    assert!(queued_ids(&runner).is_empty());
    remove_cache(runner, path);
}

#[tokio::test]
async fn new_epoch_edit_on_a_replaced_version_waits_for_keys() {
    let (runner, path) = offline_runner().await;
    receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    local_edit(&runner, 2, E, Some(H), Some("First"));
    local_edit(&runner, 2, F, Some(E), Some("Second"));
    receive(
        &runner,
        vec![snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))])],
    );
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Remote"), (conflict_name(E), "Second")])
    );
    assert_eq!(queued_ids(&runner), [E, F]);
    assert_eq!(waiting_edits(&runner), [E, F]);
    assert_eq!(next_sendable(&runner), None);

    // Edits of the version from the snapshot are not affected.
    local_edit(&runner, 2, LATER, Some(R), Some("On top"));
    assert_eq!(next_sendable(&runner), Some(LATER));
    remove_cache(runner, path);
}

#[tokio::test]
async fn unsent_deletion_does_not_hide_the_snapshot() {
    for (epoch, edited_before) in [(1, false), (2, false), (1, true), (2, true)] {
        let (runner, path) = offline_runner().await;
        receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
        if edited_before {
            local_edit(&runner, epoch, E, Some(H), Some("Unsent"));
            local_edit(&runner, epoch, F, Some(E), None);
        } else {
            local_edit(&runner, epoch, F, Some(H), None);
        }
        let queued = queued_ids(&runner);
        assert!(visible_titles(&runner).await.is_empty());
        receive(
            &runner,
            vec![snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))])],
        );
        assert_eq!(
            visible_titles(&runner).await,
            titles([(item_name(), "Remote")])
        );
        // The deletion is never dropped silently: it is sent or held.
        assert_eq!(queued_ids(&runner), queued);
        if epoch == 2 {
            assert_eq!(waiting_edits(&runner), queued);
            assert_eq!(next_sendable(&runner), None);
        } else {
            assert_eq!(next_sendable(&runner), Some(queued[0]));
        }
        remove_cache(runner, path);
    }

    // A deletion of the snapshot's own version still hides it.
    let (runner, path) = offline_runner().await;
    receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    local_edit(&runner, 1, F, Some(H), None);
    receive(
        &runner,
        vec![snapshot(5, 2, 4, &[(item_name(), H, Some("Old"))])],
    );
    assert!(visible_titles(&runner).await.is_empty());
    assert_eq!(next_sendable(&runner), Some(F));
    remove_cache(runner, path);
}

/// An item of which another device's checkpoint kept only one of several versions.
#[tokio::test]
async fn snapshot_replaces_every_older_confirmed_branch() {
    let (runner, path) = offline_runner().await;
    let (low, high) = (Uuid::from_u128(0x51), Uuid::from_u128(0x52));
    receive(
        &runner,
        vec![
            remote_edit(1, 1, H, None, Some("Old")),
            remote_edit(2, 1, low, Some(H), Some("Low")),
            remote_edit(3, 1, high, Some(H), Some("High")),
        ],
    );
    local_edit(&runner, 1, E, Some(low), Some("Merged"));
    local_edit(&runner, 1, F, Some(high), None);
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Merged")])
    );
    let branches = [
        (item_name(), low, Some("Low")),
        (conflict_name(high), R, None),
    ];
    receive(&runner, vec![snapshot(5, 2, 4, &branches)]);
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Merged")])
    );
    assert_eq!(version(&runner, E).unwrap().parent_operation_id, Some(low));
    assert_eq!(version(&runner, F).unwrap().parent_operation_id, None);
    for removed in [H, high] {
        assert!(version(&runner, removed).is_none());
    }
    assert_eq!(queued_ids(&runner), [E, F]);
    remove_cache(runner, path);
}

#[tokio::test]
async fn snapshot_of_an_item_that_exists_only_here() {
    let (runner, path) = offline_runner().await;
    local_edit(&runner, 2, E, None, Some("Local"));
    receive(
        &runner,
        vec![snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))])],
    );
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Remote"), (conflict_name(E), "Local")])
    );
    // It was not made from another version, so every device can apply it.
    assert_eq!(next_sendable(&runner), Some(E));
    remove_cache(runner, path);
}

#[tokio::test]
async fn snapshot_keeps_the_dav_name() {
    let mut created = task_upsert(ITEM, None, "Created");
    let PimOperationV1::Upsert(upsert) = &mut created else {
        unreachable!()
    };
    upsert
        .fields
        .insert("dav_resource_id".into(), PimValue::Text("abc.ics".into()));
    let history = stored(
        1,
        remote_envelope(
            ITEM,
            H,
            1,
            EnvelopeKind::Operation,
            &created.encode().unwrap(),
        ),
    );
    let (with_history, history_path) = offline_runner().await;
    receive(&with_history, vec![history]);
    let (empty, empty_path) = offline_runner().await;

    let checkpoint = snapshot(
        5,
        2,
        4,
        &[
            (format!("abc.conflict-{LATER}.ics"), LATER, Some("Conflict")),
            ("abc.ics".into(), R, Some("Remote")),
        ],
    );
    for runner in [&with_history, &empty] {
        receive(runner, vec![checkpoint.clone()]);
        assert_eq!(
            visible_titles(runner).await,
            titles([
                ("abc.ics".into(), "Remote"),
                (format!("abc.conflict-{LATER}.ics"), "Conflict")
            ])
        );
        receive(
            runner,
            vec![
                remote_edit(6, 2, E, Some(R), Some("One")),
                remote_edit(7, 2, F, Some(R), Some("Two")),
            ],
        );
        assert_eq!(
            visible_titles(runner).await,
            titles([
                ("abc.ics".into(), "One"),
                (format!("abc.conflict-{F}.ics"), "Two"),
                (format!("abc.conflict-{LATER}.ics"), "Conflict")
            ])
        );
    }
    remove_cache(with_history, history_path);
    remove_cache(empty, empty_path);
}

#[tokio::test]
async fn older_snapshot_and_covered_operations_change_nothing() {
    let (runner, path) = offline_runner().await;
    let newer = snapshot(9, 3, 8, &[(item_name(), R, Some("Newest"))]);
    let old_log = vec![
        remote_edit(1, 1, H, None, Some("Old")),
        remote_edit(2, 1, LATER, Some(H), Some("Old next")),
        // Its parent is unknown here. It must not end up in quarantine.
        remote_edit(
            3,
            1,
            Uuid::from_u128(0x91),
            Some(Uuid::from_u128(0x92)),
            None,
        ),
        snapshot(5, 2, 4, &[(item_name(), LATER, Some("Old next"))]),
    ];
    // Both snapshots in one page, as after two rotations.
    receive(
        &runner,
        [
            old_log[..2].to_vec(),
            vec![old_log[3].clone(), newer.clone()],
        ]
        .concat(),
    );
    local_edit(&runner, 3, E, Some(R), Some("Unsent"));
    let before = all_rows(&runner);
    receive(&runner, old_log);
    receive(&runner, vec![newer]);
    assert!(all_rows(&runner) == before);
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Unsent")])
    );
    remove_cache(runner, path);
}

#[tokio::test]
async fn snapshot_settles_the_quarantined_operations_it_covers() {
    let (runner, path) = offline_runner().await;
    let waiting = remote_edit(3, 1, F, Some(E), Some("Covered"));
    apply_page(&runner, &page(vec![waiting])).unwrap();
    assert_eq!(quarantine_size(&runner), 1);
    let checkpoint = snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))]);
    apply_page_with_epochs(&runner, 2, &page(vec![checkpoint])).unwrap();
    assert_eq!(quarantine_size(&runner), 0);
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Remote")])
    );
    remove_cache(runner, path);
}

/// The log skipped the accepted edit, and then an edit made on top of it arrived.
/// That proves the server has the first one. While it stayed queued, it could not
/// be discarded and blocked every key rotation.
#[tokio::test]
async fn edit_from_another_device_confirms_the_edit_it_was_made_from() {
    let (runner, path) = offline_runner().await;
    receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    local_edit(&runner, 1, E, Some(H), Some("Accepted"));
    local_edit(&runner, 1, F, Some(E), Some("Unsent"));
    hold_edit(&runner, E);
    receive(&runner, vec![remote_edit(9, 1, R, Some(E), Some("Remote"))]);
    assert_eq!(queued_ids(&runner), [F]);
    assert_eq!(next_sendable(&runner), Some(F));
    assert!(version(&runner, E).unwrap().space_seq > 0);

    hold_edit(&runner, F);
    let discarded = runner
        .state
        .cache
        .write(|tx| outbox::discard(tx, SPACE, F, None, None));
    assert_eq!(discarded.unwrap(), [F]);
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Remote")])
    );
    assert_eq!(rotation_branches(&runner).await.len(), 1);
    remove_cache(runner, path);
}

/// The branches in the snapshots this device would send, with name, head and
/// whether it is deleted.
pub(crate) async fn rotation_branches(
    runner: &LocalBridgeRunner,
) -> Vec<(Uuid, PimResourceKind, Vec<(String, Uuid, bool)>)> {
    let cursor = runner.space_cursor(SPACE).await.unwrap();
    let snapshots = runner
        .build_rotation_snapshots(SPACE, 2, [10; 32], cursor)
        .await
        .unwrap();
    snapshots
        .iter()
        .map(|envelope| {
            let snapshot = PimSnapshotV2::decode(&envelope.open(&[10; 32]).unwrap()).unwrap();
            let branches = snapshot.branches.into_iter().map(|branch| {
                (
                    branch.projection_resource_id,
                    branch.head_operation_id,
                    branch.deleted,
                )
            });
            (
                envelope.stream_id,
                snapshot.resource_kind,
                branches.collect(),
            )
        })
        .collect()
}

#[tokio::test]
async fn rotation_snapshots_contain_only_confirmed_versions() {
    let (runner, path) = offline_runner().await;
    receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    // Two local branches share the confirmed version. The lower id has its name.
    local_edit(&runner, 1, E, Some(H), Some("Blocked"));
    hold_edit(&runner, E);
    local_edit(&runner, 1, F, Some(H), Some("Not sent yet"));
    assert_eq!(visible_titles(&runner).await.len(), 2);
    // The server has never accepted this item.
    upsert_title(&runner, "Never sent").await.unwrap();
    let expected = vec![(ITEM, PimResourceKind::Task, vec![(item_name(), H, false)])];
    assert_eq!(rotation_branches(&runner).await, expected);

    // A remote edit has a conflict name here, but not on the other devices.
    receive(&runner, vec![remote_edit(2, 1, R, Some(H), Some("Remote"))]);
    let shown = visible_titles(&runner).await;
    assert!(shown.contains(&(conflict_name(R), "Remote".into())));
    runner
        .state
        .cache
        .write(|tx| {
            let state = outbox::HoldState::WaitingForKeys;
            outbox::hold(tx, SPACE, F, state, "stale_key_epoch", 1)
        })
        .unwrap();
    let expected = vec![(ITEM, PimResourceKind::Task, vec![(item_name(), R, false)])];
    assert_eq!(rotation_branches(&runner).await, expected);
    assert_eq!(queued_ids(&runner).len(), 3);
    remove_cache(runner, path);
}

#[tokio::test]
async fn rotation_accepts_a_task_with_a_deleted_branch() {
    let (runner, path) = offline_runner().await;
    receive(
        &runner,
        vec![
            remote_edit(1, 1, H, None, Some("Old")),
            remote_edit(2, 1, E, Some(H), Some("Live")),
            remote_edit(3, 1, F, Some(H), None),
        ],
    );
    let mut expected = vec![(item_name(), E, false), (conflict_name(F), F, true)];
    expected.sort();
    assert_eq!(
        rotation_branches(&runner).await,
        [(ITEM, PimResourceKind::Task, expected)]
    );

    // A fully deleted task is still a task.
    receive(&runner, vec![remote_edit(4, 1, R, Some(E), None)]);
    let branches = rotation_branches(&runner).await;
    assert_eq!(branches[0].1, PimResourceKind::Task);
    assert!(branches[0].2.iter().all(|(_, _, deleted)| *deleted));
    remove_cache(runner, path);
}

/// What this device would send in a rotation to `key_epoch`: its snapshots as they
/// appear in the log, and the items it reports as quarantined.
async fn rotate(
    runner: &LocalBridgeRunner,
    key_epoch: u32,
) -> (Vec<CloudStoredOperation>, Vec<Uuid>) {
    let base = runner.space_cursor(SPACE).await.unwrap();
    let snapshots = runner
        .build_rotation_snapshots(SPACE, key_epoch, [9; 32], base)
        .await
        .unwrap();
    let quarantined = runner.quarantined_stream_ids(SPACE, base).await.unwrap();
    let log = (base + 1..).zip(snapshots);
    let log = log.map(|(space_seq, envelope)| stored(space_seq, envelope));
    (log.collect(), quarantined)
}

fn streams(snapshots: &[CloudStoredOperation]) -> Vec<Uuid> {
    let mut streams = snapshots
        .iter()
        .map(|snapshot| snapshot.envelope.stream_id)
        .collect::<Vec<_>>();
    streams.sort();
    streams
}

/// An edit of [`ITEM`] that this version of the app cannot decode.
fn undecodable_edit(space_seq: u64, operation_id: Uuid) -> CloudStoredOperation {
    let kind = EnvelopeKind::Operation;
    stored(
        space_seq,
        remote_envelope(ITEM, operation_id, 1, kind, b"from a newer app"),
    )
}

#[tokio::test]
async fn item_with_a_quarantined_edit_is_not_sent_as_a_snapshot() {
    let (rotating, rotating_path) = offline_runner().await;
    let (other, other_path) = offline_runner().await;
    let start = vec![remote_edit(1, 1, H, None, Some("Old")), edit(2, A, None)];
    receive(&rotating, start.clone());
    receive(&other, start);
    apply_page(&rotating, &page(vec![undecodable_edit(3, R)])).unwrap();
    assert_eq!(quarantine_size(&rotating), 1);
    receive(&other, vec![remote_edit(3, 1, R, Some(H), Some("New"))]);

    let (snapshots, quarantined) = rotate(&rotating, 2).await;
    receive(&other, snapshots.clone());
    let visible = visible_titles(&other).await;
    assert!(
        visible.contains(&(item_name(), "New".into())),
        "{visible:?}"
    );
    assert_eq!(streams(&snapshots), [A]);
    assert_eq!(quarantined, [ITEM]);
    // The device that rotated keeps what it had.
    let visible = visible_titles(&rotating).await;
    assert!(
        visible.contains(&(item_name(), "Old".into())),
        "{visible:?}"
    );
    remove_cache(rotating, rotating_path);
    remove_cache(other, other_path);
}

/// A key rotation's base, its snapshots and its quarantined items come from one read
/// of the cache: the snapshots cover the log through that base, and the items left
/// out are exactly those quarantined through it.
#[tokio::test]
async fn rotation_inputs_share_one_base() {
    let (runner, path) = offline_runner().await;
    receive(
        &runner,
        vec![remote_edit(1, 1, H, None, Some("Old")), edit(2, A, None)],
    );
    apply_page(&runner, &page(vec![undecodable_edit(3, R)])).unwrap();

    let inputs = runner.rotation_inputs(SPACE, 2, [9; 32]).await.unwrap();

    assert_eq!(inputs.base, runner.space_cursor(SPACE).await.unwrap());
    assert_eq!(inputs.base, 3);
    for envelope in &inputs.snapshots {
        let snapshot = PimSnapshotV2::decode(&envelope.open(&[9; 32]).unwrap()).unwrap();
        assert_eq!(snapshot.covers_through_space_seq, inputs.base);
        assert_eq!(envelope.key_epoch, 2);
    }
    let log = (inputs.base + 1..).zip(inputs.snapshots.clone());
    let log: Vec<_> = log
        .map(|(space_seq, envelope)| stored(space_seq, envelope))
        .collect();
    assert_eq!(streams(&log), [A]);
    assert_eq!(inputs.quarantined_streams, [ITEM]);
    assert_eq!(
        inputs.quarantined_streams,
        runner
            .quarantined_stream_ids(SPACE, inputs.base)
            .await
            .unwrap()
    );

    // After more of the log, both parts move to the new base together.
    receive(&runner, vec![edit(4, B, None)]);
    let later = runner.rotation_inputs(SPACE, 3, [9; 32]).await.unwrap();
    assert_eq!(later.base, 4);
    for envelope in &later.snapshots {
        let snapshot = PimSnapshotV2::decode(&envelope.open(&[9; 32]).unwrap()).unwrap();
        assert_eq!(snapshot.covers_through_space_seq, 4);
    }
    let log = (later.base + 1..).zip(later.snapshots);
    let log: Vec<_> = log
        .map(|(space_seq, envelope)| stored(space_seq, envelope))
        .collect();
    assert_eq!(streams(&log), [A, B]);
    assert_eq!(later.quarantined_streams, [ITEM]);
    remove_cache(runner, path);
}

/// An earlier rotation left the item out, so nothing replaced the skipped edit.
#[tokio::test]
async fn item_changed_in_a_skipped_part_of_the_log_is_not_sent_as_a_snapshot() {
    let (rotating, rotating_path) = offline_runner().await;
    let (other, other_path) = offline_runner().await;
    receive(&rotating, vec![remote_edit(1, 1, H, None, Some("Old"))]);
    receive(
        &other,
        vec![
            remote_edit(1, 1, H, None, Some("Old")),
            remote_edit(3, 1, R, Some(H), Some("New")),
        ],
    );
    rotating
        .register_collection_key_epoch_from(SPACE.to_string(), 2, [9; 32], 5)
        .await
        .unwrap();
    // Made after the skipped part, so this device knows all of it.
    let later = edit_in_epoch(2, 6, A, None);
    receive(&rotating, vec![later.clone()]);
    receive(&other, vec![later]);

    let (snapshots, quarantined) = rotate(&rotating, 3).await;
    receive(&other, snapshots.clone());
    let visible = visible_titles(&other).await;
    assert!(
        visible.contains(&(item_name(), "New".into())),
        "{visible:?}"
    );
    assert_eq!(streams(&snapshots), [A]);
    assert_eq!(quarantined, [ITEM]);

    // A snapshot that covers the skipped part makes the item complete.
    receive(
        &rotating,
        vec![snapshot(9, 3, 8, &[(item_name(), R, Some("New"))])],
    );
    let (snapshots, quarantined) = rotate(&rotating, 4).await;
    assert_eq!(streams(&snapshots), [A, ITEM]);
    assert!(quarantined.is_empty());
    remove_cache(rotating, rotating_path);
    remove_cache(other, other_path);
}

/// The boundary of every rotation is registered, also by devices that are up to date.
#[tokio::test]
async fn registering_a_position_already_pulled_skips_nothing() {
    let (runner, path) = offline_runner().await;
    receive(
        &runner,
        vec![remote_edit(1, 1, H, None, Some("Old")), edit(5, A, None)],
    );
    for boundary in [3, 5] {
        runner
            .register_collection_key_epoch_from(SPACE.to_string(), 2, [9; 32], boundary)
            .await
            .unwrap();
    }
    let (snapshots, quarantined) = rotate(&runner, 3).await;
    assert_eq!(streams(&snapshots), [A, ITEM]);
    assert!(quarantined.is_empty());
    remove_cache(runner, path);
}

/// The edit that another device continued was accepted in the skipped part. What else
/// happened to the item there is unknown.
#[tokio::test]
async fn edit_confirmed_by_its_child_keeps_the_item_incomplete() {
    let (runner, path) = offline_runner().await;
    local_edit(&runner, 1, E, None, Some("Accepted"));
    runner
        .register_collection_key_epoch_from(SPACE.to_string(), 2, [9; 32], 5)
        .await
        .unwrap();
    receive(&runner, vec![remote_edit(6, 2, R, Some(E), Some("Next"))]);
    assert!(queued_ids(&runner).is_empty());
    let (snapshots, quarantined) = rotate(&runner, 3).await;
    assert!(snapshots.is_empty());
    assert_eq!(quarantined, [ITEM]);
    remove_cache(runner, path);
}

/// A phone has only the current key, so it cannot open the covered operation again.
#[tokio::test]
async fn covered_operation_leaves_the_quarantine_without_its_key() {
    let unresolved = remote_edit(3, 1, F, Some(E), Some("Covered"));
    for (reason, operation) in [
        ("unresolved_pim_graph", unresolved),
        ("invalid_operation", undecodable_edit(3, F)),
    ] {
        let (runner, path) = offline_runner().await;
        receive(&runner, vec![remote_edit(1, 1, H, None, Some("Old"))]);
        apply_page(&runner, &page(vec![operation])).unwrap();
        let stored_reason = runner.state.cache.quarantined_reason(SPACE, F).unwrap();
        assert_eq!(stored_reason.as_deref(), Some(reason));
        let (snapshots, quarantined) = rotate(&runner, 2).await;
        assert_eq!((snapshots.len(), quarantined), (0, vec![ITEM]), "{reason}");

        let checkpoint = snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))]);
        apply_page_with_keys(&runner, [2], &page(vec![checkpoint])).unwrap();
        assert_eq!(quarantine_size(&runner), 0, "{reason}");
        let (snapshots, quarantined) = rotate(&runner, 3).await;
        assert_eq!(streams(&snapshots), [ITEM], "{reason}");
        assert!(quarantined.is_empty(), "{reason}");
        remove_cache(runner, path);
    }
}

/// Each device confirms its own edit first and gets the other one from the log.
#[tokio::test]
async fn devices_agree_after_competing_edits_of_a_snapshot() {
    for (first, second) in [(E, F), (F, E)] {
        let checkpoint = snapshot(5, 2, 4, &[(item_name(), R, Some("Remote"))]);
        let log = vec![
            remote_edit(6, 2, first, Some(R), Some("First")),
            remote_edit(7, 2, second, Some(R), Some("Second")),
        ];
        let history = remote_edit(1, 1, H, None, Some("Old"));
        let (a, a_path) = offline_runner().await;
        let (b, b_path) = offline_runner().await;
        let (fresh, fresh_path) = offline_runner().await;
        for runner in [&a, &b] {
            receive(runner, vec![history.clone(), checkpoint.clone()]);
        }
        local_edit(&a, 2, first, Some(R), Some("First"));
        local_edit(&b, 2, second, Some(R), Some("Second"));
        confirm(&a, first, 6);
        confirm(&b, second, 7);
        receive(&a, log.clone());
        receive(&b, log.clone());
        receive(&fresh, [vec![checkpoint], log].concat());

        let mut states = Vec::new();
        for runner in [&a, &b, &fresh] {
            assert!(queued_ids(runner).is_empty());
            let branches = runner.list_materialized_pim_branches(SPACE).await.unwrap();
            let shown = branches
                .into_iter()
                .map(|branch| {
                    (
                        branch.projection_resource_id,
                        branch.head_operation_id,
                        branch.payload.is_some(),
                    )
                })
                .collect::<Vec<_>>();
            states.push((
                visible_titles(runner).await,
                shown,
                rotation_branches(runner).await,
            ));
        }
        let (low, high) = (E.min(F), E.max(F));
        assert_eq!(
            states[0].1,
            [(conflict_name(high), high, true), (item_name(), low, true)]
        );
        assert_eq!(states[0], states[1]);
        assert_eq!(states[0], states[2]);
        remove_cache(a, a_path);
        remove_cache(b, b_path);
        remove_cache(fresh, fresh_path);
    }
}

#[tokio::test]
async fn unrelated_page_does_not_retry_the_quarantine() {
    const QUARANTINED: u64 = 500;
    let (runner, path) = offline_runner().await;
    let waiting = (2..2 + QUARANTINED)
        .map(|space_seq| edit(space_seq, A, Some(1)))
        .collect();
    apply_page(&runner, &page(waiting)).unwrap();
    assert_eq!(quarantine_size(&runner), QUARANTINED as i64);

    apply::QUARANTINE_RETRIES.set(0);
    apply_page(&runner, &page(vec![edit(600, B, None)])).unwrap();
    apply_page(&runner, &page(Vec::new())).unwrap();
    assert_eq!(apply::QUARANTINE_RETRIES.get(), 0);
    assert_eq!(quarantine_size(&runner), QUARANTINED as i64);

    apply_page(&runner, &page(vec![edit(1, A, None)])).unwrap();
    assert!(apply::QUARANTINE_RETRIES.get() >= QUARANTINED);
    assert_eq!(quarantine_size(&runner), 0);
    remove_cache(runner, path);
}

#[tokio::test]
async fn storage_error_is_not_quarantined() {
    // The operation itself, a quarantine row, and an operation that is retried.
    let waiting = || page(vec![edit(2, A, Some(1))]);
    for (table, failing, earlier, interrupted) in [
        ("operation_states", 1, None, page(vec![edit(1, A, None)])),
        ("quarantined_operations", 2, None, waiting()),
        (
            "operation_states",
            2,
            Some(waiting()),
            page(vec![edit(3, B, None), edit(1, A, None)]),
        ),
    ] {
        let context = format!("operation {failing} interrupted at {table}");
        let (runner, path) = offline_runner().await;
        if let Some(earlier) = earlier {
            apply_page(&runner, &earlier).unwrap();
        }
        let before = written_rows(&runner);
        let cursor = runner.space_cursor(SPACE).await.unwrap();
        let quarantined = quarantine_size(&runner);

        interrupt_operation(&runner, table, failing);
        let error = apply_page(&runner, &interrupted).err().expect(&context);
        assert_interrupted(&error, &context);
        assert_rows_unchanged(&runner, &before, &context);
        assert_eq!(quarantine_size(&runner), quarantined, "{context}");
        assert_eq!(
            runner.space_cursor(SPACE).await.unwrap(),
            cursor,
            "{context}"
        );
        remove_cache(runner, path);
    }
}

#[tokio::test]
async fn quarantined_operations_are_applied_once_their_parent_arrives() {
    let (runner, path) = offline_runner().await;
    // Each one waits for the next, so a single pass over them is not enough.
    let waiting = apply_page(
        &runner,
        &page(vec![edit(2, A, Some(3)), edit(3, A, Some(4))]),
    )
    .unwrap();
    assert_eq!((waiting.applied, waiting.cursor), (0, 3));
    assert_eq!(quarantine_size(&runner), 2);

    let resolved = apply_page(&runner, &page(vec![edit(4, A, None)])).unwrap();
    assert_eq!((resolved.applied, resolved.cursor), (3, 4));
    assert_eq!(quarantine_size(&runner), 0);
    let visible = visible_payloads(&runner).await;
    assert_eq!(visible.len(), 1);
    assert!(visible[0].contains("SUMMARY:Edit 2"));
    remove_cache(runner, path);
}

#[tokio::test]
async fn reconcile_touches_only_changed_rows() {
    let (runner, path) = offline_runner().await;
    let history = (1..=50)
        .map(|space_seq| edit(space_seq, A, (space_seq > 1).then(|| space_seq - 1)))
        .collect();
    assert_eq!(apply_page(&runner, &page(history)).unwrap().applied, 50);

    let next = edit(51, A, Some(50));
    let operation = PimOperationV1::decode(&next.envelope.open(&[9; 32]).unwrap()).unwrap();
    let changed = runner
        .state
        .cache
        .write(|tx| {
            let before = tx.total_changes();
            apply::apply_operation(tx, SPACE, 51, &next.envelope, operation)?;
            Ok(tx.total_changes() - before)
        })
        .unwrap();
    assert!(changed <= 5, "{changed} rows were written for one edit");
    assert!(visible_payloads(&runner).await[0].contains("SUMMARY:Edit 51"));
    remove_cache(runner, path);
}

#[tokio::test]
async fn stream_lookup_uses_an_index() {
    let (runner, path) = offline_runner().await;
    let plan = runner
        .state
        .cache
        .read(|conn| {
            let mut statement =
                conn.prepare(&format!("EXPLAIN QUERY PLAN {}", cache::PIM_GRAPH_SQL))?;
            let steps = statement.query_map(["space", "stream"], |row| row.get::<_, String>(3))?;
            Ok(steps.collect::<rusqlite::Result<Vec<_>>>()?.join("\n"))
        })
        .unwrap();
    assert!(plan.contains("idx_operation_states_stream"), "{plan}");
    remove_cache(runner, path);
}

/// Run with `--release -- --ignored --nocapture`. Each page is timed as a whole,
/// because other users of the cache wait for exactly that long.
#[tokio::test]
#[ignore = "benchmark for the first sync of a large space"]
async fn applies_ten_thousand_operations() {
    const OPERATIONS: u64 = 10_000;
    const STREAMS: u64 = 2_000;
    const PAGE: usize = 200;
    let operations = (1..=OPERATIONS)
        .map(|space_seq| {
            let stream = Uuid::from_u128(0x10_0000 + u128::from(space_seq % STREAMS));
            edit(
                space_seq,
                stream,
                space_seq.checked_sub(STREAMS).filter(|seq| *seq > 0),
            )
        })
        .collect::<Vec<_>>();
    let pages = operations
        .chunks(PAGE)
        .map(|operations| page(operations.to_vec()))
        .collect::<Vec<_>>();
    let (runner, path) = offline_runner().await;

    let mut applied = 0;
    let mut page_times = Vec::new();
    for page in &pages {
        let started = std::time::Instant::now();
        let outcome = apply_page(&runner, page).unwrap();
        page_times.push(started.elapsed());
        assert!(outcome.stopped.is_none());
        applied += outcome.applied;
    }
    let total = page_times.iter().sum::<std::time::Duration>();
    page_times.sort_unstable();
    println!(
        "{OPERATIONS} operations: {total:.2?}, {:.3} ms each; a page of {PAGE}: median {:.1?}, longest {:.1?}",
        total.as_secs_f64() * 1000.0 / OPERATIONS as f64,
        page_times[page_times.len() / 2],
        page_times[page_times.len() - 1],
    );

    assert_eq!(applied, OPERATIONS);
    assert_eq!(runner.space_cursor(SPACE).await.unwrap(), OPERATIONS);
    assert_eq!(quarantine_size(&runner), 0);
    let mut titles = visible_payloads(&runner)
        .await
        .iter()
        .map(|payload| {
            let (_, title) = payload.split_once("SUMMARY:Edit ").unwrap();
            title.lines().next().unwrap().parse::<u64>().unwrap()
        })
        .collect::<Vec<_>>();
    titles.sort_unstable();
    assert!(titles.into_iter().eq(OPERATIONS - STREAMS + 1..=OPERATIONS));
    assert!(total < std::time::Duration::from_secs(60), "{total:?}");
    remove_cache(runner, path);
}

/// The charge an invite is checked against before upload is the server's: each
/// snapshot's nonce, ciphertext and signature, and 192 bytes per row.
#[tokio::test]
async fn rotation_inputs_charge_what_the_server_charges() {
    let (runner, path) = offline_runner().await;
    receive(
        &runner,
        vec![remote_edit(1, 1, H, None, Some("Old")), edit(2, A, None)],
    );
    let inputs = runner.rotation_inputs(SPACE, 2, [9; 32]).await.unwrap();
    let expected: u64 = inputs
        .snapshots
        .iter()
        .map(|s| (s.nonce.len() + s.ciphertext.len() + s.signature.len() + 192) as u64)
        .sum();
    assert_eq!(inputs.snapshots.len(), 2);
    assert_eq!(inputs.snapshot_charge(), expected);
    assert_eq!(snapshot_charge(&[]), 0);
    remove_cache(runner, path);
}
