// Real SQLCipher and native FRB orchestration; only HTTP is synthetic.
use super::{types::MobilePimTemporal, *};
use crate::local_bridge_runner::{LocalBridgeConfig, LocalBridgeRunner, RefreshCredentialStore};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use uuid::Uuid;

/// JSON cannot hold MessagePack bytes; of such bodies only the key epoch of an
/// appended envelope is kept.
fn parse_body(bytes: &[u8]) -> serde_json::Value {
    #[derive(serde::Deserialize)]
    struct Append {
        envelope: Envelope,
    }
    #[derive(serde::Deserialize)]
    struct Envelope {
        key_epoch: u32,
    }
    rmp_serde::from_slice(bytes).unwrap_or_else(|_| {
        rmp_serde::from_slice::<Append>(bytes).map_or(
            serde_json::Value::Null,
            |body| serde_json::json!({"key_epoch": body.envelope.key_epoch}),
        )
    })
}

struct Server {
    endpoint: String,
    requests: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
    /// Request line and bearer token (lower case) of every authenticated request.
    bearers: Arc<Mutex<Vec<(String, String)>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn new() -> Self {
        Self::with_refresh_failure(false)
    }
    fn with_refresh_failure(fail_refresh: bool) -> Self {
        Self::with_responses(fail_refresh, Vec::new())
    }
    /// `responses` replaces the default payload for request lines with that text.
    fn with_responses(
        fail_refresh: bool,
        responses: Vec<(&'static str, serde_json::Value)>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let bearers = Arc::new(Mutex::new(Vec::new()));
        let captured_bearers = bearers.clone();
        let responses = Arc::new(responses);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stopping.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                // BSD/macOS accepts can inherit the nonblocking listener flag.
                // The worker uses blocking Read; normalize the accepted socket.
                stream.set_nonblocking(false).unwrap();
                let captured = captured.clone();
                let captured_bearers = captured_bearers.clone();
                let responses = responses.clone();
                workers.push(std::thread::spawn(move || {
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut bytes = Vec::new();
                let mut buf = [0; 8192];
                let (end, length) = loop {
                    let n = match stream.read(&mut buf) { Ok(0) | Err(_) => return, Ok(n) => n };
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers.lines().find_map(|s| s.to_ascii_lowercase().strip_prefix("content-length:").map(|s| s.trim().parse::<usize>().unwrap())).unwrap_or(0);
                        break (end + 4, length);
                    }
                };
                while bytes.len() < end + length { let n=stream.read(&mut buf).unwrap(); assert!(n>0); bytes.extend_from_slice(&buf[..n]); }
                let headers = String::from_utf8_lossy(&bytes[..end]);
                let line = headers.lines().next().unwrap().to_string();
                let body = if length == 0 { serde_json::Value::Null } else { parse_body(&bytes[end..end+length]) };
                captured.lock().unwrap().push((line.clone(), body.clone()));
                if let Some(token) = headers.lines().find_map(|s| s.to_ascii_lowercase().strip_prefix("authorization: bearer ").map(str::to_string)) {
                    captured_bearers.lock().unwrap().push((line.clone(), token));
                }
                let refresh = line.contains("/auth/refresh");
                let authorized = (refresh && !fail_refresh) || line.contains("/auth/signin/") || headers.to_ascii_lowercase().contains("bearer a1") || headers.to_ascii_lowercase().contains("bearer a2");
                // The real server answers a 401 with a Kamori error body.
                let payload = if !authorized { serde_json::json!({"code":"unauthenticated", "message":"m", "request_id":"r"}) }
                    // A real server never hands out the same pair twice: T1 is followed by T2.
                    else if refresh && body.get("refresh_token").and_then(|token| token.as_str()) == Some("T1") { serde_json::json!({"access_token":"A2", "refresh_token":"T2"}) }
                    else if refresh { serde_json::json!({"access_token":"A1", "refresh_token":"T1"}) }
                    else if let Some((_, payload)) = responses.iter().find(|(part, _)| line.contains(part)) { payload.clone() }
                    else if line.contains("/devices") { serde_json::json!({"devices":[]}) }
                    else if line.contains("/operations") { serde_json::json!({"operations":[], "next_cursor":0}) }
                    else if line.contains("recovery-key-packages") { serde_json::json!({"packages":[]}) }
                    else { serde_json::json!({"spaces":[]}) };
                let body = rmp_serde::to_vec_named(&payload).unwrap();
                write!(stream,"HTTP/1.1 {}\r\nContent-Length: {}\r\nContent-Type: application/msgpack\r\nConnection: close\r\n\r\n",if authorized {"200 OK"} else {"401 Unauthorized"},body.len()).unwrap();
                stream.write_all(&body).unwrap();
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            endpoint,
            requests,
            bearers,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}

async fn session() -> crate::frb_generated::RustOpaque<MobileSessionLease> {
    let lease = mobile_new_session_lease();
    mobile_acquire_session_lease(lease.clone()).await;
    // Simulate process loss without logout (which deliberately erases credentials).
    state::MOBILE_RUNNER.lock().await.take();
    state::MOBILE_BRIDGE_RUNTIME.lock().await.last_config = None;
    state::MOBILE_COLLECTION_KEYS.lock().await.clear();
    state::MOBILE_DEVICE_SECRETS.lock().await.take();
    state::set_mobile_refresh_token(None).await;
    lease
}
fn path() -> String {
    std::env::temp_dir()
        .join(format!("mobile-native-{}.sqlite3", Uuid::new_v4()))
        .to_str()
        .unwrap()
        .to_string()
}
async fn configure(
    lease: crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
    path: &str,
) -> Result<(), String> {
    mobile_configure_sync(
        lease,
        server.endpoint.clone(),
        path.into(),
        "A0".into(),
        [7; 32],
        None,
        "alice".into(),
        false,
    )
    .await
}

#[tokio::test]
async fn native_restore_rejects_token_older_than_predecessor_before_network() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let runner = LocalBridgeRunner::new(
        LocalBridgeConfig::new(path.clone(), server.endpoint.clone(), "A0")
            .with_sqlite_key([7; 32])
            .with_refresh_token("T0"),
    )
    .unwrap();
    runner
        .persist_rotated_credentials("T0".into(), "A1".into(), "T1".into())
        .await
        .unwrap();
    runner
        .persist_rotated_credentials("T1".into(), "A2".into(), "T2".into())
        .await
        .unwrap();
    drop(runner);
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    let result = configure(lease.clone(), &server, &path).await;
    assert!(
        result.is_err(),
        "unsupported T0 must require fresh signin before provisioning"
    );
    assert!(server.requests.lock().unwrap().is_empty());
    let store = RefreshCredentialStore::open(
        path.clone(),
        [7; 32],
        &server.endpoint,
        "T2",
        "alice",
    )
    .unwrap();
    assert_eq!(
        store.recover("T2").unwrap(),
        Some(("A2".into(), "T2".into()))
    );
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn native_cold_configure_then_import_refreshes_with_imported_attempt() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let request = Uuid::new_v4();
    configure(lease.clone(), &server, &path).await.unwrap();
    mobile_import_refresh_token(lease.clone(), "T0".into(), request.to_string())
        .await
        .unwrap();
    mobile_register_collection_key(lease.clone(), Uuid::new_v4().to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    let result = mobile_sync_now(lease.clone()).await;
    assert!(result.is_ok(), "cold native sync must refresh: {result:?}");
    let requests = server.requests.lock().unwrap().clone();
    let refresh = requests
        .iter()
        .find(|(line, _)| line.contains("/auth/refresh"))
        .expect("refresh request");
    assert_eq!(refresh.1["refresh_token"], "T0");
    assert_eq!(refresh.1["rotation_request_id"], request.to_string());
    drop(requests);
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("T1")
    );
    assert!(
        mobile_export_refresh_rotation_request_id(lease.clone())
            .await
            .unwrap()
            .is_some()
    );
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn native_predecessor_restore_reconciles_globals_and_pending_attempt() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let store = RefreshCredentialStore::start_session(
        path.clone(),
        [7; 32],
        &server.endpoint,
        "alice",
        "A0",
        "T0",
    )
    .unwrap();
    store.commit("T0", "A1", "T1").unwrap();
    let pending = store.begin("T1").unwrap();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    configure(lease.clone(), &server, &path).await.unwrap();
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("T1")
    );
    assert_eq!(
        mobile_export_refresh_rotation_request_id(lease.clone())
            .await
            .unwrap(),
        Some(pending.to_string())
    );
    let provisioned = mobile_provision_device_and_spaces(
        lease.clone(),
        server.endpoint.clone(),
        "A0".into(),
        [9; 32],
        "android".into(),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(provisioned.access_token, "A1");
    assert!(
        !server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line.contains("/auth/refresh"))
    );
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn native_pending_attempt_survives_import_failure_and_direct_transport_retry() {
    let lease = session().await;
    let server = Server::with_refresh_failure(true);
    let path = path();
    let store = RefreshCredentialStore::start_session(
        path.clone(),
        [7; 32],
        &server.endpoint,
        "alice",
        "A0",
        "T0",
    )
    .unwrap();
    let pending = store.begin("T0").unwrap();
    // A lost native response leaves a durable attempt distinct from the OS copy.
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    configure(lease.clone(), &server, &path).await.unwrap();
    mobile_register_collection_key(lease.clone(), Uuid::new_v4().to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    let sync_error = mobile_sync_now(lease.clone()).await.unwrap_err();
    assert!(
        sync_error.contains("unauthorized and refresh failed"),
        "{sync_error}"
    );
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("T0")
    );
    assert_eq!(
        mobile_export_refresh_rotation_request_id(lease.clone())
            .await
            .unwrap(),
        Some(pending.to_string())
    );
    let direct = transport::refresh_mobile_tokens(&server.endpoint, "T0").await;
    assert!(direct.unwrap_err().contains("401 Unauthorized"));
    let requests = server.requests.lock().unwrap().clone();
    let refreshes: Vec<_> = requests
        .iter()
        .filter(|(line, _)| line.contains("/auth/refresh"))
        .collect();
    assert_eq!(refreshes.len(), 2, "captured requests: {requests:?}");
    for (_, body) in refreshes {
        assert_eq!(body["refresh_token"], "T0");
        assert_eq!(body["rotation_request_id"], pending.to_string());
    }
    drop(requests);
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

fn encrypted_cache(path: &str) -> rusqlite::Connection {
    let conn = crate::local_bridge_runner::sqlite::open_connection(path).unwrap();
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex::encode([7; 32])))
        .unwrap();
    conn
}

#[tokio::test]
async fn native_fresh_signin_replaces_only_credentials_preserving_pim_and_cursor() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let store = RefreshCredentialStore::start_session(
        path.clone(),
        [7; 32],
        &server.endpoint,
        "alice",
        "A0",
        "T0",
    )
    .unwrap();
    store.commit("T0", "A1", "T1").unwrap();
    store.commit("T1", "A2", "T2").unwrap();
    encrypted_cache(&path).execute_batch("INSERT INTO contacts VALUES('space','alice.vcf','BEGIN:VCARD','etag',1000); INSERT INTO sync_cursors VALUES('space:space',23);").unwrap();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    assert!(configure(lease.clone(), &server, &path).await.is_err());
    // Successful password signin discards the old in-memory configuration.
    state::MOBILE_BRIDGE_RUNTIME.lock().await.last_config = None;
    let fresh_id = Uuid::new_v4();
    mobile_import_refresh_token(lease.clone(), "U0".into(), fresh_id.to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "B0".into(),
        [7; 32],
        None,
        "alice".into(),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("U0")
    );
    assert_eq!(
        mobile_export_refresh_rotation_request_id(lease.clone())
            .await
            .unwrap(),
        Some(fresh_id.to_string())
    );
    assert_eq!(
        store.recover("U0").unwrap(),
        Some(("B0".into(), "U0".into()))
    );
    assert!(store.recover("T2").unwrap().is_none());
    let conn = encrypted_cache(&path);
    assert_eq!(
        conn.query_row("SELECT vcard FROM contacts", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "BEGIN:VCARD"
    );
    assert_eq!(
        conn.query_row(
            "SELECT last_seq_id FROM sync_cursors WHERE scope='space:space'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        23
    );
    drop(conn);
    assert!(server.requests.lock().unwrap().is_empty());
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn native_restore_rejects_account_or_endpoint_mismatch_without_replacing_cache() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let store = RefreshCredentialStore::start_session(
        path.clone(),
        [7; 32],
        &server.endpoint,
        "alice",
        "A1",
        "T1",
    )
    .unwrap();
    mobile_import_refresh_token(lease.clone(), "T1".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    for (endpoint, account) in [
        (server.endpoint.clone(), "bob"),
        ("http://127.0.0.1:1".into(), "alice"),
    ] {
        assert!(
            mobile_configure_sync(
                lease.clone(),
                endpoint,
                path.clone(),
                "A1".into(),
                [7; 32],
                None,
                account.into(),
                false
            )
            .await
            .is_err()
        );
        assert_eq!(
            store.recover("T1").unwrap(),
            Some(("A1".into(), "T1".into()))
        );
    }
    assert!(server.requests.lock().unwrap().is_empty());
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

// Production HTTP timeout and full-operation ownership, with an accepted TCP
// connection that deliberately never sends a response. No timeout override.
#[tokio::test]
async fn readiness_slow_http_retains_disposed_owner_and_bounds_queued_engines() {
    // Other parallel tests intentionally use the same process-global lease.
    // Give this measured three-engine schedule its own process, retaining the
    // production coordinator and HTTP client rather than substituting a mutex.
    const ISOLATED: &str = "KAMORI_ISOLATED_LEASE_MEASUREMENT";
    if std::env::var_os(ISOLATED).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "frb_api::credential_tests::readiness_slow_http_retains_disposed_owner_and_bounds_queued_engines",
                "--nocapture",
            ])
            .env(ISOLATED, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("running 1 test"), "{stdout} {stderr}");
        assert!(output.status.success(), "{stdout} {stderr}");
        assert!(
            stdout.contains("READINESS native samples=1 timeout_ms=")
                && stdout.contains("order=foreground,background leaked_permits=0"),
            "child must finish every measured lease assertion: {stdout} {stderr}"
        );
        print!("{stdout}");
        return;
    }
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    use std::time::Instant;
    let owner = session().await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let url = format!("http://{}/slow", listener.local_addr().unwrap());
    let client = transport::mobile_http_client().unwrap();
    let started = Instant::now();
    let operation = tokio::spawn(with_mobile_session(owner.clone(), async move {
        client.get(url).send().await
    }));
    let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let foreground = mobile_new_session_lease();
    let background = mobile_new_session_lease();
    let mut foreground_wait = Box::pin(mobile_acquire_session_lease(foreground.clone()));
    let mut background_wait = Box::pin(mobile_acquire_session_lease(background.clone()));
    let queued = Instant::now();
    {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            foreground_wait.as_mut().poll(&mut cx),
            Poll::Pending
        ));
        assert!(matches!(
            background_wait.as_mut().poll(&mut cx),
            Poll::Pending
        ));
    }
    drop(owner); // Native operation still owns its Arc and permit.
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            foreground_wait.as_mut().poll(&mut cx),
            Poll::Pending
        ));
        assert!(matches!(
            background_wait.as_mut().poll(&mut cx),
            Poll::Pending
        ));
    }
    let error = tokio::time::timeout(Duration::from_secs(25), operation)
        .await
        .expect("existing 20s HTTP timeout must finish")
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        error.is_timeout(),
        "actual network boundary must time out: {error}"
    );
    let http_ms = started.elapsed().as_millis();
    assert!(
        http_ms >= 19_000,
        "exercise real timeout, not an immediate socket error"
    );
    tokio::time::timeout(Duration::from_secs(1), &mut foreground_wait)
        .await
        .unwrap();
    let foreground_ms = queued.elapsed().as_millis();
    drop(foreground_wait);
    {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            background_wait.as_mut().poll(&mut cx),
            Poll::Pending
        ));
    }
    drop(foreground);
    tokio::time::timeout(Duration::from_secs(1), &mut background_wait)
        .await
        .unwrap();
    let background_ms = queued.elapsed().as_millis();
    drop(background_wait);
    drop(background);
    drop(socket);
    let final_owner = mobile_new_session_lease();
    tokio::time::timeout(
        Duration::from_secs(1),
        mobile_acquire_session_lease(final_owner.clone()),
    )
    .await
    .unwrap();
    drop(final_owner);
    println!(
        "READINESS native samples=1 timeout_ms={http_ms} foreground_wait_ms={foreground_ms} background_wait_ms={background_ms} order=foreground,background leaked_permits=0"
    );
}

#[tokio::test]
async fn native_configure_creates_the_cache_folder() {
    let lease = session().await;
    let folder = std::env::temp_dir().join(format!("mobile-folder-{}", Uuid::new_v4()));
    let file = folder.join(".kamori").join("mobile-cache.sqlite3");
    assert!(!folder.exists());
    mobile_configure_sync(
        lease.clone(),
        "http://127.0.0.1:9".into(),
        file.to_str().unwrap().into(),
        "A0".into(),
        [7; 32],
        None,
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    assert!(file.exists());
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_dir_all(folder).unwrap();
}

#[tokio::test]
async fn native_configure_rejects_a_relative_cache_path() {
    let lease = session().await;
    let relative = format!("relative-{}/.kamori/mobile-cache.sqlite3", Uuid::new_v4());
    let error = mobile_configure_sync(
        lease.clone(),
        "http://127.0.0.1:9".into(),
        relative.clone(),
        "A0".into(),
        [7; 32],
        None,
        "alice".into(),
        false,
    )
    .await
    .unwrap_err();
    assert!(error.contains("absolute"), "{error}");
    assert!(!std::path::Path::new(&relative).parent().unwrap().exists());
    drop(lease);
}

/// Configures with a key that does not have to be the one the file was created with.
async fn configure_with_key(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
    path: &str,
    key: [u8; 32],
    fresh_session: bool,
) -> Result<(), String> {
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string()).await?;
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.into(),
        "A0".into(),
        key,
        None,
        "alice".into(),
        fresh_session,
    )
    .await
}

#[tokio::test]
async fn native_configure_reports_an_unreadable_cache() {
    let path = path();
    let server = Server::new();
    let lease = session().await;
    configure_with_key(&lease, &server, &path, [1; 32], true)
        .await
        .unwrap();
    drop(lease);
    for fresh_session in [true, false] {
        // Closes the runner, as a new start of the app would.
        let lease = session().await;
        let before = std::fs::read(&path).unwrap();
        let error = configure_with_key(&lease, &server, &path, [2; 32], fresh_session)
            .await
            .unwrap_err();
        assert!(error.contains("cache_unreadable:"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(lease);
    }
    assert!(server.requests.lock().unwrap().is_empty());
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn native_reset_lets_the_next_sign_in_create_a_new_cache() {
    let path = path();
    let server = Server::new();
    let lease = session().await;
    configure_with_key(&lease, &server, &path, [1; 32], true)
        .await
        .unwrap();
    drop(lease);
    let lease = session().await;
    configure_with_key(&lease, &server, &path, [2; 32], false)
        .await
        .unwrap_err();

    mobile_reset_unreadable_cache(lease.clone(), path.clone(), Some([2; 32]))
        .await
        .unwrap();
    assert!(!std::path::Path::new(&path).exists());
    // The reset is not a sign-out.
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("T0")
    );
    configure_with_key(&lease, &server, &path, [2; 32], true)
        .await
        .unwrap();
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_reset_without_a_key_sets_the_cache_aside() {
    let path = path();
    let server = Server::new();
    let lease = session().await;
    configure_with_key(&lease, &server, &path, [1; 32], true)
        .await
        .unwrap();
    drop(lease);
    let lease = session().await;
    let before = std::fs::read(&path).unwrap();

    let suffix = mobile_reset_unreadable_cache(lease.clone(), path.clone(), None)
        .await
        .unwrap();
    assert!(suffix.starts_with(".unreadable-"), "{suffix}");
    assert!(!std::path::Path::new(&path).exists());
    assert_eq!(std::fs::read(format!("{path}{suffix}")).unwrap(), before);
    configure_with_key(&lease, &server, &path, [2; 32], true)
        .await
        .unwrap();
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_damaged_cache_is_reported_and_can_be_reset() {
    let path = path();
    let server = Server::new();
    let lease = session().await;
    configure_with_key(&lease, &server, &path, [1; 32], true)
        .await
        .unwrap();
    drop(lease);
    let lease = session().await;
    // The key still fits the first page, but the rest of the file is gone.
    let damaged = std::fs::read(&path).unwrap()[..4096].to_vec();
    std::fs::write(&path, &damaged).unwrap();
    for fresh_session in [true, false] {
        let error = configure_with_key(&lease, &server, &path, [1; 32], fresh_session)
            .await
            .unwrap_err();
        assert!(error.contains("cache_unreadable:"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
    }

    mobile_reset_unreadable_cache(lease.clone(), path.clone(), Some([1; 32]))
        .await
        .unwrap();
    assert!(!std::path::Path::new(&path).exists());
    configure_with_key(&lease, &server, &path, [1; 32], true)
        .await
        .unwrap();
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_refused_reset_keeps_the_cache_and_the_session_usable() {
    let path = path();
    let server = Server::new();
    let lease = session().await;
    let space = Uuid::new_v4().to_string();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A0".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.clone(), 1, 0, [8; 32])
        .await
        .unwrap();
    mobile_upsert_pim_item(lease.clone(), task(&space, "Buy milk"))
        .await
        .unwrap();

    // The live runner is closed first, so the answer is about the key.
    let error = mobile_reset_unreadable_cache(lease.clone(), path.clone(), Some([7; 32]))
        .await
        .unwrap_err();
    assert!(error.contains("can be opened"), "{error}");
    assert!(!error.contains("cache_unreadable"), "{error}");

    let items = mobile_list_pim_items(lease.clone()).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Buy milk");
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_reset_sets_leftover_sidecars_aside() {
    let path = path();
    let lease = session().await;
    for end in ["-wal", "-shm"] {
        std::fs::write(format!("{path}{end}"), b"synthetic leftover").unwrap();
    }
    assert!(mobile_cache_file_exists(path.clone()).await.unwrap());

    let suffix = mobile_reset_unreadable_cache(lease.clone(), path.clone(), None)
        .await
        .unwrap();
    // Otherwise the phone would offer the reset again at the next start.
    assert!(!mobile_cache_file_exists(path.clone()).await.unwrap());
    for end in ["-wal", "-shm"] {
        let moved = std::fs::read(format!("{path}{end}{suffix}")).unwrap();
        assert_eq!(moved, b"synthetic leftover");
        std::fs::remove_file(format!("{path}{end}{suffix}")).unwrap();
    }
    drop(lease);
}

#[tokio::test]
async fn native_cache_file_exists_counts_sidecars_and_reports_errors() {
    let path = path();
    assert!(!mobile_cache_file_exists(path.clone()).await.unwrap());
    // A leftover log alone is still data of a cache.
    for end in ["-wal", "-shm"] {
        let sidecar = format!("{path}{end}");
        std::fs::write(&sidecar, b"x").unwrap();
        assert!(mobile_cache_file_exists(path.clone()).await.unwrap(), "{end}");
        std::fs::remove_file(sidecar).unwrap();
    }
    std::fs::write(&path, b"x").unwrap();
    assert!(mobile_cache_file_exists(path.clone()).await.unwrap());
    // A stat error is not "no file".
    let under_a_file = format!("{path}/cache.sqlite3");
    mobile_cache_file_exists(under_a_file).await.unwrap_err();
    mobile_cache_file_exists("relative/cache".into())
        .await
        .unwrap_err();
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn native_reset_rejects_a_relative_cache_path() {
    let lease = session().await;
    let relative = format!("relative-{}/.kamori/mobile-cache.sqlite3", Uuid::new_v4());
    let error = mobile_reset_unreadable_cache(lease.clone(), relative, Some([7; 32]))
        .await
        .unwrap_err();
    assert!(error.contains("absolute"), "{error}");
    drop(lease);
}

async fn live_runner() -> LocalBridgeRunner {
    state::MOBILE_RUNNER.lock().await.clone().unwrap()
}

fn refreshes(server: &Server) -> Vec<serde_json::Value> {
    server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(line, _)| line.contains("/auth/refresh"))
        .map(|(_, body)| body.clone())
        .collect()
}

/// The exported pair must be the one the runner would send, with the attempt id
/// that is already stored for it.
async fn assert_exported_credentials(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
    path: &str,
    token: &str,
) -> String {
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some(token)
    );
    assert_eq!(
        live_runner().await.current_refresh_token().await.as_deref(),
        Some(token)
    );
    let exported = mobile_export_refresh_rotation_request_id(lease.clone())
        .await
        .unwrap()
        .unwrap();
    let stored = RefreshCredentialStore::open(path, [7; 32], &server.endpoint, token, "alice")
        .unwrap()
        .begin(token)
        .unwrap();
    assert_eq!(exported, stored.to_string());
    exported
}

fn task(space_id: &str, title: &str) -> MobilePimDraft {
    MobilePimDraft {
        space_id: space_id.into(),
        resource_kind: "task".into(),
        title: title.into(),
        resource_id: None,
        projection_id: None,
        head_operation_id: None,
        completed: false,
        completed_at: None,
        notes: None,
        starts_at: None,
        ends_at: None,
        due_at: None,
        priority: 0,
        location: None,
        recurrence_rule: None,
        reminder_minutes: None,
        categories: Vec::new(),
        name_prefix: String::new(),
        given_name: String::new(),
        middle_name: String::new(),
        family_name: String::new(),
        name_suffix: String::new(),
        emails: Vec::new(),
        phones: Vec::new(),
        addresses: Vec::new(),
        organization: None,
        job_title: None,
        birthday: None,
        url: None,
        favorite: false,
    }
}

async fn finish(lease: crate::frb_generated::RustOpaque<MobileSessionLease>, path: &str) {
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    std::fs::remove_file(path).unwrap();
}

/// Imports `T0`, configures without a device and returns the imported attempt id.
async fn restore(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
    path: &str,
) -> Uuid {
    let imported = Uuid::new_v4();
    mobile_import_refresh_token(lease.clone(), "T0".into(), imported.to_string())
        .await
        .unwrap();
    configure(lease.clone(), server, path).await.unwrap();
    imported
}

async fn provision(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
) -> MobileProvisionResult {
    mobile_provision_device_and_spaces(
        lease.clone(),
        server.endpoint.clone(),
        "A0".into(),
        [9; 32],
        "android".into(),
        None,
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn native_operations_reuse_one_runner() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = Uuid::new_v4().to_string();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A1".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.clone(), 1, 0, [8; 32])
        .await
        .unwrap();
    let runner = live_runner().await;

    mobile_sync_now(lease.clone()).await.unwrap();
    assert!(live_runner().await.same_instance(&runner), "after sync");
    mobile_upsert_pim_item(lease.clone(), task(&space, "Buy milk"))
        .await
        .unwrap();
    assert!(live_runner().await.same_instance(&runner), "after upsert");
    let items = mobile_list_pim_items(lease.clone()).await.unwrap();
    assert_eq!(items.len(), 1);
    assert!(live_runner().await.same_instance(&runner), "after list");
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_statuses_are_read_from_the_cache_without_a_network() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = Uuid::new_v4();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A1".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    mobile_upsert_pim_item(lease.clone(), task(&space.to_string(), "Buy milk"))
        .await
        .unwrap();
    let requests_before = server.requests.lock().unwrap().len();

    let statuses = mobile_space_statuses(lease.clone()).await.unwrap();
    let [status] = statuses.as_slice() else {
        panic!("one space expected: {statuses:?}");
    };
    assert_eq!(status.space_id, space.to_string());
    assert!(status.available);
    assert_eq!(status.synced_at_ms, None);
    assert_eq!(status.stopped, None);
    assert_eq!((status.pending, status.blocked, status.waiting_for_keys), (1, 0, 0));
    assert!(mobile_held_edits(lease.clone()).await.unwrap().is_empty());
    mobile_release_blocked_edits(lease.clone(), space.to_string())
        .await
        .unwrap();
    let error = mobile_discard_blocked_edit(
        lease.clone(),
        space.to_string(),
        Uuid::new_v4().to_string(),
        String::new(),
    )
    .await
    .unwrap_err();
    assert!(error.contains("not blocked"), "{error}");
    mobile_release_blocked_edits(lease.clone(), "not-a-uuid".into())
        .await
        .unwrap_err();
    assert_eq!(server.requests.lock().unwrap().len(), requests_before);
    finish(lease, &path).await;
}

/// An edit made offline in a space that the server no longer lists is held by the
/// provisioning. Without a live runner nothing is held: the next provisioning does it.
#[tokio::test]
async fn native_provisioning_holds_the_edits_of_a_space_that_left_the_list() {
    let (lease, server, path, space, device) = provisioned_offline_edit().await;
    provision_without_spaces(&lease, &server, device).await.unwrap();

    let held = mobile_held_edits(lease.clone()).await.unwrap();
    let [edit] = held.as_slice() else {
        panic!("one held edit expected: {held:?}");
    };
    assert_eq!((edit.state.as_str(), edit.reason_code.as_str()), ("blocked", "forbidden"));
    let statuses = mobile_space_statuses(lease.clone()).await.unwrap();
    assert_eq!((statuses[0].available, statuses[0].blocked), (false, 1));
    // A second list changes nothing, and the edit can be deleted.
    let again = mobile_held_edits(lease.clone()).await.unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(
        mobile_discard_blocked_edit(
            lease.clone(),
            space.to_string(),
            edit.operation_id.clone(),
            edit.chain_digest.clone(),
        )
        .await
        .unwrap(),
        1
    );
    finish(lease, &path).await;
}

/// One row that cannot be read must not keep every update of the account from ending.
#[tokio::test]
async fn native_provisioning_survives_an_edit_it_cannot_decode() {
    let (lease, server, path, _space, device) = provisioned_offline_edit().await;
    encrypted_cache(&path)
        .execute(
            "INSERT INTO operation_outbox (space_id, client_op_id, envelope, created_at_ms, queue_order)
             VALUES (?1, ?2, X'c1', 0, 1000000)",
            [Uuid::new_v4().to_string(), Uuid::new_v4().to_string()],
        )
        .unwrap();
    provision_without_spaces(&lease, &server, device).await.unwrap();
    finish(lease, &path).await;
}

async fn provisioned_offline_edit() -> (
    crate::frb_generated::RustOpaque<MobileSessionLease>,
    Server,
    String,
    Uuid,
    MobileDeviceSecrets,
) {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = Uuid::new_v4();
    let device = mobile_generate_device_secrets();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A1".into(),
        [7; 32],
        Some(device.clone()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    mobile_upsert_pim_item(lease.clone(), task(&space.to_string(), "Offline"))
        .await
        .unwrap();
    (lease, server, path, space, device)
}

/// The server lists no space.
async fn provision_without_spaces(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
    device: MobileDeviceSecrets,
) -> Result<MobileProvisionResult, String> {
    mobile_provision_device_and_spaces(
        lease.clone(),
        server.endpoint.clone(),
        "A1".into(),
        [9; 32],
        "android".into(),
        None,
        Some(device),
    )
    .await
}

#[tokio::test]
async fn native_rotation_during_sync_updates_credentials_without_a_new_runner() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let imported = restore(&lease, &server, &path).await;
    mobile_register_collection_key(lease.clone(), Uuid::new_v4().to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    let runner = live_runner().await;

    mobile_sync_now(lease.clone()).await.unwrap();
    assert!(live_runner().await.same_instance(&runner));
    let next = assert_exported_credentials(&lease, &server, &path, "T1").await;
    assert_ne!(next, imported.to_string());
    let config = state::MOBILE_BRIDGE_RUNTIME.lock().await.last_config.clone();
    assert_eq!(config.unwrap().access_token, "A1");
    assert_eq!(refreshes(&server).len(), 1);
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_direct_rotation_reaches_the_runner() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let imported = restore(&lease, &server, &path).await;
    let runner = live_runner().await;

    // Provisioning uses the direct transport: 401 on A0, then T0 is replaced.
    assert_eq!(provision(&lease, &server).await.access_token, "A1");
    let sent = refreshes(&server);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["rotation_request_id"], imported.to_string());
    assert!(live_runner().await.same_instance(&runner));
    let next = assert_exported_credentials(&lease, &server, &path, "T1").await;
    assert_ne!(next, imported.to_string());

    mobile_register_collection_key(lease.clone(), Uuid::new_v4().to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    server.bearers.lock().unwrap().clear();
    mobile_sync_now(lease.clone()).await.unwrap();
    let bearers = server.bearers.lock().unwrap().clone();
    assert!(!bearers.is_empty());
    assert!(bearers.iter().all(|(_, token)| token == "a1"), "{bearers:?}");
    assert_eq!(refreshes(&server).len(), 1);
    assert!(live_runner().await.same_instance(&runner));
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_space_and_device_changes_reach_the_live_runner() {
    let lease = session().await;
    let server = Server::with_responses(
        false,
        vec![
            (
                "POST /spaces ",
                serde_json::json!({"space": {
                    "space_id": Uuid::new_v4(), "workspace_id": Uuid::new_v4(), "role": "owner",
                    "key_epoch": 1, "history_start_seq": 0, "current_state_start_seq": 0,
                    "encrypted_metadata": [], "device_key_packages": [], "created_at_unix_ms": 0,
                }}),
            ),
            ("DELETE /spaces/", serde_json::json!({"changed": true})),
        ],
    );
    let path = path();
    restore(&lease, &server, &path).await;
    let dropped = Uuid::new_v4().to_string();
    mobile_register_collection_key(lease.clone(), dropped.clone(), 1, 0, [8; 32])
        .await
        .unwrap();
    let runner = live_runner().await;

    // The server no longer lists the space, and the device is created here.
    provision(&lease, &server).await;
    let kept = mobile_create_collection(lease.clone(), "Kept".into())
        .await
        .unwrap()
        .collection_id;
    let trashed = mobile_create_collection(lease.clone(), "Trashed".into())
        .await
        .unwrap()
        .collection_id;
    mobile_upsert_pim_item(lease.clone(), task(&trashed, "Signed by the new device"))
        .await
        .unwrap();
    mobile_move_collection_to_trash(lease.clone(), trashed.clone())
        .await
        .unwrap();

    server.requests.lock().unwrap().clear();
    mobile_sync_now(lease.clone()).await.unwrap();
    let lines: Vec<_> = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(line, _)| line.clone())
        .collect();
    assert!(lines.iter().any(|line| line.contains(&kept)), "{lines:?}");
    for gone in [&dropped, &trashed] {
        assert!(!lines.iter().any(|line| line.contains(gone)), "{lines:?}");
    }
    assert!(live_runner().await.same_instance(&runner));
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_invite_moves_the_live_runner_to_the_new_key_epoch() {
    let lease = session().await;
    let space = Uuid::new_v4();
    let key = [8; 32];
    let metadata = crate::secret_vault::encrypt(&key, b"metadata").unwrap();
    let server = Server::with_responses(
        false,
        vec![
            (
                "GET /spaces ",
                serde_json::json!({"spaces": [{
                    "space_id": space, "workspace_id": Uuid::new_v4(), "role": "owner",
                    "key_epoch": 1, "history_start_seq": 0, "current_state_start_seq": 0,
                    "encrypted_metadata": metadata, "device_key_packages": [],
                    "created_at_unix_ms": 0,
                }]}),
            ),
            ("/members", serde_json::json!({"members": []})),
            (
                "/rotate-key",
                serde_json::json!({"rotated": true, "key_epoch": 2}),
            ),
            ("POST /invite-codes", serde_json::json!({"id": Uuid::new_v4()})),
        ],
    );
    let path = path();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A0".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.to_string(), 1, 0, key)
        .await
        .unwrap();
    let runner = live_runner().await;

    let issued = mobile_create_invite_code(lease.clone(), space.to_string(), key, 60)
        .await
        .unwrap();
    assert_eq!(issued.key_epoch, 2);
    // The sync replaced T0, and the rotation took a fresh token before its upload.
    assert_exported_credentials(&lease, &server, &path, "T2").await;
    mobile_upsert_pim_item(lease.clone(), task(&space.to_string(), "After the invite"))
        .await
        .unwrap();
    let sealed = || -> Vec<_> {
        let requests = server.requests.lock().unwrap();
        let appends = requests
            .iter()
            .filter(|(line, _)| line.starts_with("POST /operations"));
        appends.map(|(_, body)| body["key_epoch"].clone()).collect()
    };
    // Nothing is sent before the space was received with the new key.
    assert!(sealed().is_empty());
    // This server has no answer to an upload: a space that stops is no error of the
    // sync, and the pass is to be repeated.
    let sync = mobile_sync_now(lease.clone()).await.unwrap();
    assert!(sync.retry_later);
    assert_eq!(sealed(), [2]);
    assert!(live_runner().await.same_instance(&runner));
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_redeemed_invite_gives_the_live_runner_the_key_of_the_new_space() {
    let lease = session().await;
    let space = Uuid::new_v4();
    let key = [8; 32];
    let code = "ABCD-EFGH-JKLM-NPQR";
    let server = Server::with_responses(
        false,
        vec![
            (
                "POST /invite-codes/redeem ",
                serde_json::json!({
                    "space_id": space, "role": "editor", "key_epoch": 3,
                    "history_start_seq": 2, "current_state_start_seq": 5,
                    "encrypted_key_package":
                        invites::wrap_collection_key_with_invite_code(key, code).unwrap(),
                    "encrypted_note": null,
                }),
            ),
            ("/device-key-packages ", serde_json::json!({"stored": true})),
            ("/recovery-key-package ", serde_json::json!({"stored": true})),
        ],
    );
    let path = path();
    restore(&lease, &server, &path).await;
    // Redeeming needs a device and the account master key.
    provision(&lease, &server).await;
    let runner = live_runner().await;

    let redeemed = mobile_redeem_invite_code(lease.clone(), code.into())
        .await
        .unwrap();
    assert_eq!(redeemed.collection_id, space.to_string());
    assert_eq!(redeemed.collection_key, key);
    mobile_sync_now(lease.clone()).await.unwrap();
    mobile_upsert_pim_item(lease.clone(), task(&space.to_string(), "In the shared space"))
        .await
        .unwrap();
    // This server has no answer to an upload.
    mobile_send_pending().await.unwrap_err();
    let requests = server.requests.lock().unwrap().clone();
    let read: Vec<_> = requests
        .iter()
        .filter(|(line, _)| line.starts_with("GET /operations?"))
        .map(|(line, _)| line.as_str())
        .collect();
    assert_eq!(read.len(), 1, "{read:?}");
    assert!(read[0].contains(&space.to_string()), "{read:?}");
    // Nothing before this position can be decrypted with the new key.
    assert!(read[0].contains("since=5&"), "{read:?}");
    let sealed: Vec<_> = requests
        .iter()
        .filter(|(line, _)| line.starts_with("POST /operations"))
        .map(|(_, body)| body["key_epoch"].clone())
        .collect();
    assert_eq!(sealed, [3]);
    assert!(live_runner().await.same_instance(&runner));
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_failed_invite_keeps_the_pair_rotated_by_its_sync() {
    let lease = session().await;
    // T0 is replaced while the sync runs, then the sync itself fails.
    let server = Server::with_responses(false, vec![("GET /operations", serde_json::json!({}))]);
    let path = path();
    let space = Uuid::new_v4().to_string();
    restore(&lease, &server, &path).await;
    mobile_register_collection_key(lease.clone(), space.clone(), 1, 0, [8; 32])
        .await
        .unwrap();

    let failed = mobile_create_invite_code(lease.clone(), space, [8; 32], 60).await;
    assert!(failed.is_err());
    assert_exported_credentials(&lease, &server, &path, "T1").await;
    finish(lease, &path).await;
}

fn rotations(server: &Server) -> usize {
    let requests = server.requests.lock().unwrap();
    let rotated = requests.iter().filter(|(line, _)| line.contains("/rotate-key"));
    rotated.count()
}

#[tokio::test]
async fn native_invite_ignores_other_stopped_spaces() {
    let lease = session().await;
    let key = [8; 32];
    let metadata = crate::secret_vault::encrypt(&key, b"metadata").unwrap();
    // Spaces are synced in the order of their ids, so the broken one comes first.
    let (broken, space) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let summary = |space_id: Uuid| {
        serde_json::json!({
            "space_id": space_id, "workspace_id": Uuid::new_v4(), "role": "owner",
            "key_epoch": 1, "history_start_seq": 0, "current_state_start_seq": 0,
            "encrypted_metadata": metadata, "device_key_packages": [],
            "created_at_unix_ms": 0,
        })
    };
    let server = Server::with_responses(
        false,
        vec![
            ("GET /spaces ", serde_json::json!({"spaces": [summary(broken), summary(space)]})),
            // The answer of something that is not Kamori.
            (
                "/spaces/00000000-0000-0000-0000-000000000001/devices",
                serde_json::json!({}),
            ),
            ("/members", serde_json::json!({"members": []})),
            (
                "/rotate-key",
                serde_json::json!({"rotated": true, "key_epoch": 2}),
            ),
            ("POST /invite-codes", serde_json::json!({"id": Uuid::new_v4()})),
        ],
    );
    let path = path();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A1".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    for space_id in [broken, space] {
        mobile_register_collection_key(lease.clone(), space_id.to_string(), 1, 0, key)
            .await
            .unwrap();
    }
    let invite = |space_id: Uuid| {
        let lease = lease.clone();
        async move { mobile_create_invite_code(lease, space_id.to_string(), key, 60).await }
    };
    assert!(mobile_sync_now(lease.clone()).await.unwrap().retry_later);

    let error = invite(broken).await.unwrap_err();
    assert!(error.contains("temporarily unavailable"), "{error}");
    assert_eq!(rotations(&server), 0);

    // An edit that the server has not answered yet.
    for title in ["Root", "Child"] {
        let mut draft = task(&space.to_string(), title);
        if let Some(item) = mobile_list_pim_items(lease.clone()).await.unwrap().pop() {
            draft = renamed(&item, title);
        }
        mobile_upsert_pim_item(lease.clone(), draft).await.unwrap();
    }
    invite(space).await.unwrap_err();
    assert_eq!(rotations(&server), 0);

    // Only the first of the two edits is held, so the other one is still to be sent.
    let conn = encrypted_cache(&path);
    let hold = "INSERT INTO outbox_holds
                    (space_id, client_op_id, root_op_id, state, reason_code, tried_at_ms)
                SELECT space_id, client_op_id, client_op_id, 'blocked', 'payload_too_large', 1
                FROM operation_outbox";
    conn.execute(&format!("{hold} ORDER BY queue_order LIMIT 1"), [])
        .unwrap();
    let error = invite(space).await.unwrap_err();
    assert!(error.contains("not been sent"), "{error}");
    assert_eq!(rotations(&server), 0);

    // Held edits may stay behind.
    conn.execute(&format!("{hold} WHERE true ON CONFLICT DO NOTHING"), [])
        .unwrap();
    drop(conn);
    assert_eq!(invite(space).await.unwrap().key_epoch, 2);
    assert_eq!(rotations(&server), 1);
    finish(lease, &path).await;
}

#[tokio::test]
async fn invite_guard_ignores_the_edits_of_another_account() {
    let lease = session().await;
    let space = Uuid::new_v4();
    let key = [8; 32];
    let metadata = crate::secret_vault::encrypt(&key, b"metadata").unwrap();
    let server = Server::with_responses(
        false,
        vec![
            (
                "GET /spaces ",
                serde_json::json!({"spaces": [{
                    "space_id": space, "workspace_id": Uuid::new_v4(), "role": "owner",
                    "key_epoch": 1, "history_start_seq": 0, "current_state_start_seq": 0,
                    "encrypted_metadata": metadata, "device_key_packages": [],
                    "created_at_unix_ms": 0,
                }]}),
            ),
            ("/members", serde_json::json!({"members": []})),
            (
                "/rotate-key",
                serde_json::json!({"rotated": true, "key_epoch": 2}),
            ),
            ("POST /invite-codes", serde_json::json!({"id": Uuid::new_v4()})),
        ],
    );
    let path = path();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.clone(),
        "A0".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.to_string(), 1, 0, key)
        .await
        .unwrap();
    // An edit that another account of this phone signed and has not sent yet. It is
    // not Alice's to send, so it cannot keep her from rotating the key.
    let conn = encrypted_cache(&path);
    let other = Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO operation_outbox (space_id, client_op_id, envelope, created_at_ms, queue_order)
         VALUES (?1, ?2, X'c1', 0, 1)",
        rusqlite::params![space.to_string(), other],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbox_authors (space_id, client_op_id, author_device_id)
         VALUES (?1, ?2, ?3)",
        rusqlite::params![space.to_string(), other, Uuid::new_v4().to_string()],
    )
    .unwrap();
    drop(conn);

    let issued = mobile_create_invite_code(lease.clone(), space.to_string(), key, 60)
        .await
        .unwrap();
    assert_eq!(issued.key_epoch, 2);
    assert_eq!(rotations(&server), 1);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_direct_transport_repeats_the_rotation_the_runner_just_made() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;
    let runner = live_runner().await;

    // The runner is past T0, while the direct transport has not heard of it yet.
    runner.cloud_get_msgpack("/spaces").await.unwrap();
    transport::refresh_mobile_tokens(&server.endpoint, "T0")
        .await
        .unwrap();
    let sent = refreshes(&server);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same token with the same attempt id");
    assert!(live_runner().await.same_instance(&runner));
    assert_exported_credentials(&lease, &server, &path, "T1").await;
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_rotation_finishing_after_signout_does_not_restore_the_token() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;
    mobile_clear_refresh_token(lease.clone()).await.unwrap();

    state::persist_mobile_rotated_credentials("T0", "A1", "T1")
        .await
        .unwrap();
    assert_eq!(mobile_export_refresh_token(lease.clone()).await.unwrap(), None);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_concurrent_callers_build_one_runner() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;
    // Registering a key makes the build wait, which lets the other caller in.
    mobile_register_collection_key(lease.clone(), Uuid::new_v4().to_string(), 1, 0, [8; 32])
        .await
        .unwrap();
    state::MOBILE_RUNNER.lock().await.take();
    let (first, second) = tokio::join!(bridge::mobile_runner(), bridge::mobile_runner());
    assert!(first.unwrap().same_instance(&second.unwrap()));
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_second_sign_in_step_finishes_and_clears_the_pending_state() {
    let lease = session().await;
    let export_key = vec![5; 64];
    let master_key = [6; 32];
    let server = Server::with_responses(
        false,
        vec![(
            "POST /auth/signin/totp",
            serde_json::json!({
                "access_token": "A1", "refresh_token": "T1", "totp_verified": true,
                "totp_continuation_token": null, "device_enrollment_token": "E1",
                "encrypted_master_key":
                    crate::account_keys::wrap(&export_key, &master_key).unwrap(),
                "public_key_bundle": [],
            }),
        )],
    );
    *state::MOBILE_PENDING_TOTP_LOGIN.lock().await = Some(state::MobilePendingTotpLogin {
        username: "alice".into(),
        continuation_token: "C1".into(),
        export_key,
    });

    let login = tokio::time::timeout(
        Duration::from_secs(10),
        mobile_password_login(
            lease.clone(),
            server.endpoint.clone(),
            "alice".into(),
            "password".into(),
            Some("123456".into()),
        ),
    )
    .await
    .expect("the second step must not hang")
    .unwrap();
    assert_eq!(login.username.as_deref(), Some("alice"));
    assert_eq!(login.access_token.as_deref(), Some("A1"));
    assert_eq!(login.account_master_key, Some(master_key));
    assert!(state::MOBILE_PENDING_TOTP_LOGIN.lock().await.is_none());
    assert_eq!(
        mobile_export_refresh_token(lease.clone())
            .await
            .unwrap()
            .as_deref(),
        Some("T1")
    );
    let requests = server.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1["continuation_token"], "C1");
    assert_eq!(requests[0].1["totp_code"], "123456");
}

/// What the app does before most operations, with whatever the OS store holds.
async fn import(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    token: &str,
) -> Result<(), String> {
    mobile_import_refresh_token(lease.clone(), token.into(), Uuid::new_v4().to_string()).await
}

async fn configured_access_token() -> String {
    let runtime = state::MOBILE_BRIDGE_RUNTIME.lock().await;
    runtime.last_config.as_ref().unwrap().access_token.clone()
}

#[tokio::test]
async fn native_import_of_the_current_token_keeps_the_runner_and_its_attempt() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let stored = restore(&lease, &server, &path).await;
    let runner = live_runner().await;

    import(&lease, "T0").await.unwrap();
    assert!(live_runner().await.same_instance(&runner));
    let exported = assert_exported_credentials(&lease, &server, &path, "T0").await;
    assert_eq!(exported, stored.to_string());
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_import_of_the_predecessor_keeps_the_runner_and_its_current_token() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;
    let runner = live_runner().await;
    // The runner rotates alone, so the import also has to bring the globals up to date.
    runner.cloud_get_msgpack("/spaces").await.unwrap();

    import(&lease, "T0").await.unwrap();
    assert!(live_runner().await.same_instance(&runner));
    let attempt = assert_exported_credentials(&lease, &server, &path, "T1").await;
    assert_eq!(configured_access_token().await, "A1");

    import(&lease, "T0").await.unwrap();
    assert!(live_runner().await.same_instance(&runner));
    assert_eq!(
        assert_exported_credentials(&lease, &server, &path, "T1").await,
        attempt
    );
    assert_eq!(refreshes(&server).len(), 1);
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_import_of_an_unrelated_token_drops_the_runner() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;

    let error = import(&lease, "U0").await.unwrap_err();
    assert!(error.contains("Fresh sign-in required"), "{error}");
    assert!(state::MOBILE_RUNNER.lock().await.is_none());
    assert!(server.requests.lock().unwrap().is_empty());
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_import_rebuilds_a_runner_the_cache_has_moved_past() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;
    let runner = live_runner().await;
    RefreshCredentialStore::open(&path, [7; 32], &server.endpoint, "T0", "alice")
        .unwrap()
        .commit("T0", "A1", "T1")
        .unwrap();

    import(&lease, "T0").await.unwrap();
    assert!(!live_runner().await.same_instance(&runner));
    assert_exported_credentials(&lease, &server, &path, "T1").await;
    assert_eq!(configured_access_token().await, "A1");
    assert!(refreshes(&server).is_empty());
    drop(runner);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_import_rejects_a_token_the_cache_replaced_twice() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    restore(&lease, &server, &path).await;
    let store =
        RefreshCredentialStore::open(&path, [7; 32], &server.endpoint, "T0", "alice").unwrap();
    store.commit("T0", "A1", "T1").unwrap();
    store.commit("T1", "A2", "T2").unwrap();

    // The live runner still has T0, which must not be sent again.
    let error = import(&lease, "T0").await.unwrap_err();
    assert!(error.contains("Fresh sign-in required"), "{error}");
    assert!(state::MOBILE_RUNNER.lock().await.is_none());
    assert!(server.requests.lock().unwrap().is_empty());
    assert_eq!(
        store.recover("T2").unwrap(),
        Some(("A2".into(), "T2".into()))
    );
    drop(store);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_imports_between_operations_keep_one_runner() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = Uuid::new_v4().to_string();
    restore(&lease, &server, &path).await;
    provision(&lease, &server).await;
    mobile_register_collection_key(lease.clone(), space.clone(), 1, 0, [8; 32])
        .await
        .unwrap();
    let runner = live_runner().await;

    import(&lease, "T1").await.unwrap();
    mobile_sync_now(lease.clone()).await.unwrap();
    import(&lease, "T1").await.unwrap();
    mobile_upsert_pim_item(lease.clone(), task(&space, "Buy milk"))
        .await
        .unwrap();
    assert!(live_runner().await.same_instance(&runner));
    assert_exported_credentials(&lease, &server, &path, "T1").await;
    // The only one is the rotation made by provisioning.
    assert_eq!(refreshes(&server).len(), 1);
    drop(runner);
    finish(lease, &path).await;
}

/// The stored text of the only calendar item and the number of unsent operations.
fn stored_calendar(path: &str) -> (String, u32) {
    let conn = encrypted_cache(path);
    (
        conn.query_row("SELECT ical FROM calendars", [], |row| row.get(0))
            .unwrap(),
        conn.query_row("SELECT COUNT(*) FROM operation_outbox", [], |row| {
            row.get(0)
        })
        .unwrap(),
    )
}

/// Saves `draft` as the only item, then puts `foreign` in place of `written`, as if
/// another client had written that line.
async fn item_from_another_client(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    path: &str,
    draft: MobilePimDraft,
    written: &str,
    foreign: &str,
) -> MobilePimItem {
    mobile_upsert_pim_item(lease.clone(), draft).await.unwrap();
    let conn = encrypted_cache(path);
    for (table, column) in [("calendars", "ical"), ("operation_states", "payload")] {
        conn.execute(
            &format!("UPDATE {table} SET {column} = replace({column}, ?1, ?2)"),
            [written, foreign],
        )
        .unwrap();
    }
    drop(conn);
    assert!(stored_calendar(path).0.contains(foreign));
    mobile_list_pim_items(lease.clone())
        .await
        .unwrap()
        .pop()
        .unwrap()
}

/// What the editor sends when the user changes only the title.
fn renamed(item: &MobilePimItem, title: &str) -> MobilePimDraft {
    MobilePimDraft {
        resource_id: Some(item.resource_id.clone()),
        projection_id: Some(item.projection_id.clone()),
        head_operation_id: Some(item.head_operation_id.clone()),
        resource_kind: item.resource_kind.clone(),
        starts_at: item.starts_at.clone(),
        ends_at: item.ends_at.clone(),
        due_at: item.due_at.clone(),
        ..task(&item.space_id, title)
    }
}

fn utc(value: &str) -> Option<MobilePimTemporal> {
    Some(MobilePimTemporal {
        kind: "utc".into(),
        date: None,
        utc: Some(value.into()),
        local: None,
        timezone: None,
    })
}

async fn configure_writable_space(
    lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    server: &Server,
    path: &str,
) -> String {
    let space = Uuid::new_v4().to_string();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        server.endpoint.clone(),
        path.into(),
        "A1".into(),
        [7; 32],
        Some(mobile_generate_device_secrets()),
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    mobile_register_collection_key(lease.clone(), space.clone(), 1, 0, [8; 32])
        .await
        .unwrap();
    space
}

/// What the phone editor sends when the user changes only the title of a task: the
/// categories as its form shows them (joined with ", ") and splits them again.
fn renamed_in_the_form(item: &MobilePimItem, title: &str) -> MobilePimDraft {
    MobilePimDraft {
        categories: item
            .categories
            .join(", ")
            .split(',')
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect(),
        ..renamed(item, title)
    }
}

#[tokio::test]
async fn native_title_only_edit_keeps_every_categories_line() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = configure_writable_space(&lease, &server, &path).await;
    let lines = "CATEGORIES:A\r\nCATEGORIES;LANGUAGE=en:B\\, C\r\n";
    let item = item_from_another_client(
        &lease,
        &path,
        MobilePimDraft {
            categories: vec!["X".into()],
            ..task(&space, "Taxes")
        },
        "CATEGORIES:X\r\n",
        lines,
    )
    .await;
    assert_eq!(item.categories, ["A", "B, C"]);

    mobile_upsert_pim_item(lease.clone(), renamed_in_the_form(&item, "File taxes"))
        .await
        .unwrap();

    let (stored, _) = stored_calendar(&path);
    assert!(stored.contains("SUMMARY:File taxes\r\n"), "{stored}");
    assert!(stored.contains(lines), "{stored}");
}

#[tokio::test]
async fn native_title_only_edit_of_more_than_fifty_categories_is_saved_and_keeps_the_lines() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = configure_writable_space(&lease, &server, &path).await;
    let first = (1..=30).map(|n| format!("c{n}")).collect::<Vec<_>>().join(",");
    let second = (31..=60).map(|n| format!("c{n}")).collect::<Vec<_>>().join(",");
    // A category with a comma: the phone form shows it split in two.
    let lines = format!("CATEGORIES:Work\\, team,{first}\r\nCATEGORIES:{second}\r\n");
    let item = item_from_another_client(
        &lease,
        &path,
        MobilePimDraft {
            categories: vec!["X".into()],
            ..task(&space, "Taxes")
        },
        "CATEGORIES:X\r\n",
        &lines,
    )
    .await;
    assert_eq!(item.categories.len(), 61);

    mobile_upsert_pim_item(lease.clone(), renamed_in_the_form(&item, "File taxes"))
        .await
        .unwrap();

    let (stored, _) = stored_calendar(&path);
    assert!(stored.contains("SUMMARY:File taxes\r\n"), "{stored}");
    assert!(stored.contains(&lines), "{stored}");
}

#[tokio::test]
async fn native_moving_an_event_with_an_unreadable_end_asks_for_the_end() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = configure_writable_space(&lease, &server, &path).await;
    let item = item_from_another_client(
        &lease,
        &path,
        MobilePimDraft {
            resource_kind: "calendar_event".into(),
            starts_at: utc("20260828T120000Z"),
            ends_at: utc("20260828T130000Z"),
            ..task(&space, "Planning")
        },
        "DTEND:20260828T130000Z\r\n",
        "DTEND:20260828T130000\r\n",
    )
    .await;
    assert!(item.ends_at.is_none());

    // Without a new start the end stays as the other client wrote it.
    let item = mobile_upsert_pim_item(lease.clone(), renamed(&item, "Review"))
        .await
        .unwrap();
    let before = stored_calendar(&path);
    assert!(before.0.contains("SUMMARY:Review\r\n"), "{}", before.0);
    assert!(before.0.contains("DTEND:20260828T130000\r\n"), "{}", before.0);

    let mut moved = renamed(&item, "Moved");
    moved.starts_at = utc("20260901T080000Z");
    let error = mobile_upsert_pim_item(lease.clone(), moved.clone())
        .await
        .unwrap_err();
    assert!(error.contains("event_end_required:"), "{error}");
    assert_eq!(stored_calendar(&path), before);
    let listed = mobile_list_pim_items(lease.clone()).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].title, "Review");
    assert_eq!(listed[0].head_operation_id, item.head_operation_id);

    moved.ends_at = utc("20260901T090000Z");
    let saved = mobile_upsert_pim_item(lease.clone(), moved).await.unwrap();
    assert_eq!(saved.ends_at.unwrap().utc.as_deref(), Some("20260901T090000Z"));
    let after = stored_calendar(&path);
    assert!(after.0.contains("DTSTART:20260901T080000Z\r\n"), "{}", after.0);
    assert_eq!(after.0.matches("DTEND").count(), 1, "{}", after.0);
    assert_eq!(after.1, before.1 + 1);
    finish(lease, &path).await;
}

#[tokio::test]
async fn native_title_edit_keeps_a_floating_due_date() {
    let lease = session().await;
    let server = Server::new();
    let path = path();
    let space = configure_writable_space(&lease, &server, &path).await;
    let item = item_from_another_client(
        &lease,
        &path,
        MobilePimDraft {
            due_at: utc("20260828T120000Z"),
            ..task(&space, "Pay rent")
        },
        "DUE:20260828T120000Z\r\n",
        "DUE:20260828T120000\r\n",
    )
    .await;

    // The phone cannot read a floating time, so its editor has no due date to send.
    let mut draft = renamed(&item, "Pay the rent");
    draft.due_at = None;
    mobile_upsert_pim_item(lease.clone(), draft).await.unwrap();
    let (payload, _) = stored_calendar(&path);
    assert!(payload.contains("SUMMARY:Pay the rent\r\n"), "{payload}");
    assert!(payload.contains("DUE:20260828T120000\r\n"), "{payload}");
    finish(lease, &path).await;
}

mod key_package_tests {
    use super::*;
    use crate::local_bridge_runner::cloud::test_server::{Reply, Server as CloudServer};
    use crate::{CryptoEngine, secret_vault};
    use std::collections::HashMap;
    use transport::encode_msgpack;
    use kamori_engine::catalog::{
        DeviceKeyPackage, ListRecoveryKeyPackagesResponse, ListSpacesResponse,
        RecoverySpaceKeyPackage, SpaceSummary, wrap_recovery_space_key,
    };
    use types::{MobileCollection, MobileDeviceSecrets};

    const MASTER: [u8; 32] = [9; 32];

    /// What the synthetic server answers; tests change it between updates.
    #[derive(Default)]
    struct Cloud {
        spaces: Vec<SpaceSummary>,
        recovery: Vec<RecoverySpaceKeyPackage>,
        /// Status for the device package upload of a space; 200 when absent.
        device_upload: HashMap<Uuid, u16>,
        /// The same for the recovery package upload.
        recovery_upload: HashMap<Uuid, u16>,
        /// Every `/operations` request line path, with its query.
        operations: Vec<String>,
        /// 401 for this bearer on everything but the refresh itself.
        expired_bearer: Option<&'static str>,
        /// List the spaces without their `role` field.
        omit_role: bool,
    }

    struct World {
        cloud: Arc<Mutex<Cloud>>,
        server: CloudServer,
        device: MobileDeviceSecrets,
    }

    fn world() -> World {
        let cloud = Arc::new(Mutex::new(Cloud::default()));
        let shared = cloud.clone();
        let server = CloudServer::start(move |request| {
            let mut cloud = shared.lock().unwrap();
            let path = request.path.as_str();
            if path == "/auth/refresh" {
                return Reply::msgpack(
                    200,
                    &serde_json::json!({"access_token": "A1", "refresh_token": "T1"}),
                );
            }
            if cloud.expired_bearer.is_some() && request.bearer.as_deref() == cloud.expired_bearer {
                return Reply::kamori_error(401, "unauthenticated");
            }
            let msgpack = |bytes| Reply::new(200, "application/msgpack", bytes);
            if path.starts_with("/operations") {
                cloud.operations.push(path.to_string());
                return Reply::msgpack(200, &serde_json::json!({"operations": [], "next_cursor": 0}));
            }
            if path == "/spaces" && cloud.omit_role {
                let mut listing = serde_json::to_value(ListSpacesResponse {
                    spaces: cloud.spaces.clone(),
                })
                .unwrap();
                for space in listing["spaces"].as_array_mut().unwrap() {
                    space.as_object_mut().unwrap().remove("role");
                }
                return Reply::msgpack(200, &listing);
            }
            if path == "/spaces" {
                return msgpack(
                    encode_msgpack(&ListSpacesResponse {
                        spaces: cloud.spaces.clone(),
                    })
                    .unwrap(),
                );
            }
            if path == "/spaces/recovery-key-packages" {
                return msgpack(
                    encode_msgpack(&ListRecoveryKeyPackagesResponse {
                        packages: cloud.recovery.clone(),
                    })
                    .unwrap(),
                );
            }
            let upload = |suffix: &str, answers: &HashMap<Uuid, u16>| {
                let id = path.strip_prefix("/spaces/")?.strip_suffix(suffix)?;
                answers.get(&id.parse::<Uuid>().unwrap()).copied()
            };
            for status in [
                upload("/device-key-packages", &cloud.device_upload),
                upload("/recovery-key-package", &cloud.recovery_upload),
            ] {
                match status.as_ref() {
                    Some(503) => return Reply::new(503, "text/plain", b"down".to_vec()),
                    Some(status) if *status != 200 => {
                        return Reply::kamori_error(*status, "forbidden");
                    }
                    _ => {}
                }
            }
            if path.ends_with("/devices") {
                return Reply::msgpack(200, &serde_json::json!({"devices": []}));
            }
            Reply::msgpack(200, &serde_json::json!({"stored": true}))
        });
        World {
            cloud,
            server,
            device: mobile_generate_device_secrets(),
        }
    }

    impl World {
        fn device_package(&self, key: &[u8; 32], epoch: u32) -> DeviceKeyPackage {
            let encrypted =
                CryptoEngine::encrypt_group_key_for_peer(key, &self.device.hpke_public_key)
                    .unwrap();
            DeviceKeyPackage {
                device_id: Uuid::parse_str(&self.device.device_id).unwrap(),
                key_epoch: epoch,
                encrypted_key_package: rmp_serde::to_vec_named(&encrypted).unwrap(),
            }
        }

        /// A space whose current key is `key`; the device package is the one the
        /// caller passes (or none).
        fn space(
            &self,
            id: Uuid,
            epoch: u32,
            start: u64,
            key: &[u8; 32],
            package: Option<DeviceKeyPackage>,
        ) -> SpaceSummary {
            let name = serde_json::json!({"name": format!("Space {start}")});
            SpaceSummary {
                space_id: id,
                role: "owner".into(),
                key_epoch: epoch,
                history_start_seq: start,
                current_state_start_seq: 0,
                encrypted_metadata: secret_vault::encrypt(
                    key,
                    &rmp_serde::to_vec_named(&name).unwrap(),
                )
                .unwrap(),
                device_key_packages: package.into_iter().collect(),
            }
        }

        fn recovery(&self, id: Uuid, epoch: u32, key: &[u8; 32]) -> RecoverySpaceKeyPackage {
            RecoverySpaceKeyPackage {
                space_id: id,
                key_epoch: epoch,
                encrypted_key_package: wrap_recovery_space_key(&MASTER, key).unwrap(),
            }
        }

        fn serve(&self, spaces: Vec<SpaceSummary>, recovery: Vec<RecoverySpaceKeyPackage>) {
            let mut cloud = self.cloud.lock().unwrap();
            cloud.spaces = spaces;
            cloud.recovery = recovery;
        }

        async fn provision(
            &self,
            lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
        ) -> Result<MobileProvisionResult, String> {
            mobile_provision_device_and_spaces(
                lease.clone(),
                self.server.endpoint.clone(),
                "A0".into(),
                MASTER,
                "android".into(),
                None,
                Some(self.device.clone()),
            )
            .await
        }
    }

    async fn clean_session() -> crate::frb_generated::RustOpaque<MobileSessionLease> {
        let lease = session().await;
        state::MOBILE_SYNC_STARTS.lock().await.clear();
        lease
    }

    async fn kept_keys() -> (state::MobileCollectionKeys, HashMap<String, u64>) {
        (
            state::MOBILE_COLLECTION_KEYS.lock().await.clone(),
            state::MOBILE_SYNC_STARTS.lock().await.clone(),
        )
    }

    fn by_id(result: &MobileProvisionResult) -> HashMap<String, &MobileCollection> {
        result
            .collections
            .iter()
            .map(|collection| (collection.collection_id.clone(), collection))
            .collect()
    }

    /// Three spaces at epoch 1 with usable device packages.
    async fn three_spaces(
        world: &World,
        lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
    ) -> ([Uuid; 3], [[u8; 32]; 3]) {
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let keys = [[1; 32], [2; 32], [3; 32]];
        let spaces = (0..3)
            .map(|i| {
                let package = world.device_package(&keys[i], 1);
                world.space(ids[i], 1, i as u64 + 1, &keys[i], Some(package))
            })
            .collect();
        world.serve(spaces, Vec::new());
        assert_eq!(world.provision(lease).await.unwrap().collections.len(), 3);
        (ids, keys)
    }

    #[test]
    fn a_role_that_only_reads_reaches_the_app_as_reader() {
        for (role, expected) in [
            ("owner", "owner"),
            ("editor", "editor"),
            ("reader", "reader"),
            ("", "reader"),
            ("auditor", "reader"),
        ] {
            assert_eq!(devices::collection_role(role.into()), expected, "{role:?}");
        }
    }

    #[tokio::test]
    async fn a_space_listed_without_a_role_is_read_only() {
        let lease = clean_session().await;
        let world = world();
        let (ids, keys) = three_spaces(&world, &lease).await;

        // The first space keeps its key; the second moves to an epoch this device has no
        // package for, so it keeps its previous key. Neither is listed with a role.
        let spaces = vec![
            world.space(ids[0], 1, 1, &keys[0], Some(world.device_package(&keys[0], 1))),
            world.space(ids[1], 2, 20, &[22; 32], None),
        ];
        world.serve(spaces, Vec::new());
        world.cloud.lock().unwrap().omit_role = true;
        let result = world.provision(&lease).await.unwrap();

        let records = by_id(&result);
        assert_eq!(records.len(), 2);
        let keyed = records[&ids[0].to_string()];
        assert_eq!((keyed.key_epoch, keyed.collection_key), (1, keys[0]));
        assert_eq!(keyed.role, "reader");
        let kept = records[&ids[1].to_string()];
        assert_eq!((kept.key_epoch, kept.collection_key), (1, keys[1]));
        assert_eq!(kept.role, "reader");
    }

    #[tokio::test]
    async fn one_damaged_key_package_keeps_the_other_spaces() {
        let lease = clean_session().await;
        let world = world();
        let (ids, keys) = three_spaces(&world, &lease).await;

        // The first and the third move to epoch 2; the second one's package is garbage.
        let new = [[11; 32], [12; 32], [13; 32]];
        let spaces = vec![
            world.space(ids[0], 2, 10, &new[0], Some(world.device_package(&new[0], 2))),
            world.space(
                ids[1],
                2,
                50,
                &new[1],
                Some(DeviceKeyPackage {
                    device_id: Uuid::parse_str(&world.device.device_id).unwrap(),
                    key_epoch: 2,
                    encrypted_key_package: vec![1, 2, 3],
                }),
            ),
            world.space(ids[2], 2, 30, &new[2], Some(world.device_package(&new[2], 2))),
        ];
        world.serve(spaces, Vec::new());
        let result = world.provision(&lease).await.unwrap();

        let records = by_id(&result);
        assert_eq!(records.len(), 3);
        for i in [0, 2] {
            let record = records[&ids[i].to_string()];
            assert_eq!((record.key_epoch, record.collection_key), (2, new[i]));
        }
        let kept = records[&ids[1].to_string()];
        assert_eq!((kept.key_epoch, kept.collection_key), (1, keys[1]));
        // Dart registers a record at its start fields; the new epoch's start must not leak in.
        assert_eq!((kept.history_start_seq, kept.current_state_start_seq), (2, 2));
        // The new metadata cannot be opened with the old key; Dart keeps the name it has.
        assert_eq!(kept.name, "");
        let (runtime_keys, starts) = kept_keys().await;
        assert_eq!(runtime_keys[&ids[1].to_string()], (1, keys[1]));
        assert_eq!(runtime_keys[&ids[0].to_string()], (2, new[0]));
        assert_eq!(starts[&ids[1].to_string()], 2);
        assert_eq!(starts[&ids[2].to_string()], 30);
        drop(lease);
    }

    #[tokio::test]
    async fn missing_key_package_keeps_the_previous_record_or_skips_the_space() {
        let lease = clean_session().await;
        let world = world();
        let (ids, keys) = three_spaces(&world, &lease).await;

        // The second space moved on without a package for this device; a new space has none either;
        // the first is no longer listed.
        let fresh = Uuid::new_v4();
        world.serve(
            vec![
                world.space(ids[1], 2, 50, &[22; 32], None),
                world.space(fresh, 1, 7, &[44; 32], None),
            ],
            Vec::new(),
        );
        let result = world.provision(&lease).await.unwrap();

        let records = by_id(&result);
        assert_eq!(records.len(), 1);
        let kept = records[&ids[1].to_string()];
        assert_eq!((kept.key_epoch, kept.collection_key), (1, keys[1]));
        let (runtime_keys, starts) = kept_keys().await;
        assert_eq!(runtime_keys.len(), 1);
        assert_eq!(runtime_keys[&ids[1].to_string()], (1, keys[1]));
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[&ids[1].to_string()], 2);
        drop(lease);
    }

    #[tokio::test]
    async fn refused_key_package_upload_keeps_the_space_and_is_repeated() {
        let lease = clean_session().await;
        let world = world();
        let id = Uuid::new_v4();
        let key = [5; 32];
        // Only the recovery package exists, so the device package is uploaded.
        world.serve(
            vec![world.space(id, 1, 4, &key, None)],
            vec![world.recovery(id, 1, &key)],
        );
        world.cloud.lock().unwrap().device_upload.insert(id, 403);
        let upload = format!("/spaces/{id}/device-key-packages");

        let result = world.provision(&lease).await.unwrap();
        assert_eq!(result.collections.len(), 1);
        assert_eq!(result.collections[0].collection_key, key);
        assert_eq!(world.server.count(&upload), 1);
        assert_eq!(kept_keys().await.0[&id.to_string()], (1, key));

        world.cloud.lock().unwrap().device_upload.clear();
        world.provision(&lease).await.unwrap();
        assert_eq!(world.server.count(&upload), 2);
        drop(lease);
    }

    #[tokio::test]
    async fn refused_recovery_key_package_upload_keeps_the_space_and_is_repeated() {
        let lease = clean_session().await;
        let world = world();
        let id = Uuid::new_v4();
        let key = [5; 32];
        world.serve(
            vec![world.space(id, 1, 4, &key, Some(world.device_package(&key, 1)))],
            Vec::new(),
        );
        world.cloud.lock().unwrap().recovery_upload.insert(id, 403);
        let upload = format!("/spaces/{id}/recovery-key-package");

        let result = world.provision(&lease).await.unwrap();
        assert_eq!(result.collections[0].collection_key, key);
        assert_eq!(world.server.count(&upload), 1);
        assert_eq!(kept_keys().await.0[&id.to_string()], (1, key));

        world.cloud.lock().unwrap().recovery_upload.clear();
        world.provision(&lease).await.unwrap();
        assert_eq!(world.server.count(&upload), 2);
        drop(lease);
    }

    #[tokio::test]
    async fn temporary_key_package_failure_changes_no_keys() {
        let lease = clean_session().await;
        let world = world();
        let (ids, _) = three_spaces(&world, &lease).await;
        let before = kept_keys().await;
        let listed_before = before.0.keys().cloned().collect::<std::collections::BTreeSet<_>>();

        // The first space has new keys; the second needs an upload that the server cannot take.
        let new = [[11; 32], [12; 32]];
        world.serve(
            vec![
                world.space(ids[0], 2, 10, &new[0], Some(world.device_package(&new[0], 2))),
                world.space(ids[1], 2, 20, &new[1], None),
            ],
            vec![world.recovery(ids[1], 2, &new[1])],
        );
        world.cloud.lock().unwrap().device_upload.insert(ids[1], 503);
        let error = world.provision(&lease).await.unwrap_err();

        assert!(error.contains("unavailable"), "{error}");
        let after = kept_keys().await;
        assert_eq!(after.0, before.0);
        assert_eq!(after.1, before.1);
        assert_eq!(after.0.keys().cloned().collect::<std::collections::BTreeSet<_>>(), listed_before);
        drop(lease);
    }

    async fn configure_live(
        lease: &crate::frb_generated::RustOpaque<MobileSessionLease>,
        world: &World,
        path: &str,
    ) -> LocalBridgeRunner {
        mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
            .await
            .unwrap();
        mobile_configure_sync(
            lease.clone(),
            world.server.endpoint.clone(),
            path.into(),
            "A0".into(),
            [7; 32],
            Some(world.device.clone()),
            "alice".into(),
            false,
        )
        .await
        .unwrap();
        live_runner().await
    }

    #[tokio::test]
    async fn failed_key_package_update_keeps_the_rotated_pair_and_no_keys() {
        let lease = clean_session().await;
        let world = world();
        let path = path();
        let id = Uuid::new_v4();
        let key = [5; 32];
        world.serve(
            vec![world.space(id, 1, 4, &key, None)],
            vec![world.recovery(id, 1, &key)],
        );
        {
            let mut cloud = world.cloud.lock().unwrap();
            cloud.expired_bearer = Some("A0");
            cloud.device_upload.insert(id, 503);
        }
        let runner = configure_live(&lease, &world, &path).await;

        // The token is rotated by the first request; the upload then fails.
        world.provision(&lease).await.unwrap_err();

        assert_eq!(
            mobile_export_refresh_token(lease.clone()).await.unwrap().as_deref(),
            Some("T1")
        );
        assert_eq!(runner.current_refresh_token().await.as_deref(), Some("T1"));
        assert!(kept_keys().await.0.is_empty());
        runner.unregister_collection_key(id.to_string()).await.unwrap_err();
        drop(runner);
        finish(lease, &path).await;
    }

    #[tokio::test]
    async fn kept_key_package_record_keeps_the_runner_key_and_start() {
        let lease = clean_session().await;
        let world = world();
        let path = path();
        let runner = configure_live(&lease, &world, &path).await;
        let (ids, keys) = three_spaces(&world, &lease).await;
        assert_eq!(runner.space_cursor(ids[1]).await.unwrap(), 2);

        // The second space moves to epoch 2 with a start far past the old one, but its
        // package cannot be read.
        let new = [12; 32];
        world.serve(
            vec![
                world.space(ids[0], 1, 1, &keys[0], Some(world.device_package(&keys[0], 1))),
                world.space(
                    ids[1],
                    2,
                    50,
                    &new,
                    Some(DeviceKeyPackage {
                        device_id: Uuid::parse_str(&world.device.device_id).unwrap(),
                        key_epoch: 2,
                        encrypted_key_package: vec![9],
                    }),
                ),
            ],
            Vec::new(),
        );
        let result = world.provision(&lease).await.unwrap();

        // Register the record the way the app does, then sync.
        let kept = by_id(&result)[&ids[1].to_string()].clone();
        let start = kept.history_start_seq.max(kept.current_state_start_seq);
        assert_eq!(start, 2);
        mobile_register_collection_key(
            lease.clone(),
            kept.collection_id.clone(),
            kept.key_epoch,
            start,
            kept.collection_key,
        )
        .await
        .unwrap();
        assert_eq!(runner.space_cursor(ids[1]).await.unwrap(), 2);
        mobile_sync_now(lease.clone()).await.unwrap();
        let requested = world.cloud.lock().unwrap().operations.clone();
        let own: Vec<_> = requested
            .iter()
            .filter(|path| path.contains(&ids[1].to_string()))
            .collect();
        assert!(!own.is_empty() && own.iter().all(|path| path.contains("since=2&")), "{requested:?}");
        runner.unregister_collection_key(ids[1].to_string()).await.unwrap();
        // The space that is no longer listed leaves the runner.
        runner.unregister_collection_key(ids[2].to_string()).await.unwrap_err();
        drop(runner);
        finish(lease, &path).await;
    }
}

/// Edits are sent without the session lease, at the same time as everything else.
mod sending_tests {
    use super::*;
    use crate::local_bridge_runner::{
        cloud::test_server::{Gate, Reply, Request, Server as CloudServer},
    };
    use std::collections::{BTreeMap, BTreeSet};

    type Lease = crate::frb_generated::RustOpaque<MobileSessionLease>;
    type Sending = tokio::task::JoinHandle<Result<(), String>>;

    /// Longer than any local work, and far from the 20 seconds that a request may take.
    async fn soon<T>(future: impl Future<Output = T>) -> T {
        let limit = Duration::from_secs(5);
        tokio::time::timeout(limit, future).await.expect("too slow")
    }

    /// For what must not wait for the server at all.
    async fn at_once<T>(future: impl Future<Output = T>) -> T {
        let limit = Duration::from_secs(1);
        tokio::time::timeout(limit, future).await.expect("too slow")
    }

    #[derive(Default)]
    struct CloudState {
        /// Access tokens below this number are refused.
        valid_from: u64,
        /// Requests to paths that start like this wait until the gate is opened.
        held: Option<(&'static str, Gate)>,
        /// The attempt ids that came with every refresh token.
        attempts: BTreeMap<String, BTreeSet<String>>,
        refreshes: usize,
        uploads: u64,
        signed_out: Vec<String>,
        /// So many uploads fail before any is accepted or held back.
        failing_uploads: usize,
        sign_out_fails: bool,
        /// Uploads are refused with this code.
        refusal: Option<&'static str>,
    }

    struct Cloud {
        state: Arc<Mutex<CloudState>>,
        server: CloudServer,
        path: String,
        space: String,
    }

    fn number(token: &str) -> u64 {
        token[1..].parse().unwrap()
    }

    fn answer(state: &Mutex<CloudState>, request: &Request) -> Reply {
        if request.path == "/operations" {
            let mut state = state.lock().unwrap();
            if let Some(code) = state.refusal {
                return Reply::kamori_error(403, code);
            }
            if state.failing_uploads > 0 {
                state.failing_uploads -= 1;
                return Reply::kamori_error(503, "unavailable");
            }
        }
        let held = state.lock().unwrap().held.clone();
        if let Some((path, gate)) = held
            && request.path.starts_with(path)
        {
            gate.pass();
        }
        let mut state = state.lock().unwrap();
        if request.path == "/auth/refresh" {
            let body: serde_json::Value = rmp_serde::from_slice(&request.body).unwrap();
            let token = body["refresh_token"].as_str().unwrap().to_string();
            let next = number(&token) + 1;
            let attempt = body["rotation_request_id"].as_str().unwrap().to_string();
            state.refreshes += 1;
            state.attempts.entry(token).or_default().insert(attempt);
            return Reply::msgpack(
                200,
                &serde_json::json!({
                    "access_token": format!("A{next}"), "refresh_token": format!("T{next}"),
                }),
            );
        }
        if request.path == "/auth/logout" {
            let body: serde_json::Value = rmp_serde::from_slice(&request.body).unwrap();
            let token = body["refresh_token"].as_str().unwrap().to_string();
            state.signed_out.push(token);
            if state.sign_out_fails {
                return Reply::kamori_error(503, "unavailable");
            }
            return Reply::msgpack(200, &serde_json::json!({"revoked": true}));
        }
        if request.path == "/auth/signin/totp" {
            let wrapped = crate::account_keys::wrap(&[5; 64], &[6; 32]).unwrap();
            return Reply::msgpack(
                200,
                &serde_json::json!({
                    "access_token": "B0", "refresh_token": "U0", "totp_verified": true,
                    "totp_continuation_token": null, "device_enrollment_token": "E1",
                    "encrypted_master_key": wrapped, "public_key_bundle": [],
                }),
            );
        }
        if number(request.bearer.as_deref().unwrap()) < state.valid_from {
            return Reply::kamori_error(401, "unauthenticated");
        }
        if request.path == "/operations" {
            state.uploads += 1;
            return Reply::msgpack(
                200,
                &serde_json::json!({
                    "accepted": true, "duplicate": false, "space_seq": state.uploads,
                }),
            );
        }
        if request.path == "/spaces" {
            return Reply::msgpack(200, &serde_json::json!({"spaces": []}));
        }
        if request.path == "/spaces/recovery-key-packages" {
            return Reply::msgpack(200, &serde_json::json!({"packages": []}));
        }
        Reply::msgpack(
            200,
            &serde_json::json!({"devices": [], "operations": [], "next_cursor": 0}),
        )
    }

    impl Cloud {
        /// A signed-in device with one space that was received completely.
        async fn start(lease: &Lease) -> Self {
            let state = Arc::new(Mutex::new(CloudState::default()));
            let shared = state.clone();
            let cloud = Self {
                state,
                server: CloudServer::start(move |request| answer(&shared, request)),
                path: path(),
                space: Uuid::new_v4().to_string(),
            };
            import(lease, "T0").await.unwrap();
            cloud.configure(lease).await.unwrap();
            mobile_register_collection_key(lease.clone(), cloud.space.clone(), 1, 0, [8; 32])
                .await
                .unwrap();
            mobile_sync_now(lease.clone()).await.unwrap();
            cloud
        }

        async fn configure(&self, lease: &Lease) -> Result<(), String> {
            let device = state::MOBILE_DEVICE_SECRETS.lock().await.clone();
            mobile_configure_sync(
                lease.clone(),
                self.server.endpoint.clone(),
                self.path.clone(),
                "A0".into(),
                [7; 32],
                Some(device.unwrap_or_else(mobile_generate_device_secrets)),
                "alice".into(),
                false,
            )
            .await?;
            let grace = live_runner().await.cloud().rotation_grace.clone();
            *grace.lock().unwrap() = Duration::from_millis(100);
            Ok(())
        }

        fn state(&self) -> std::sync::MutexGuard<'_, CloudState> {
            self.state.lock().unwrap()
        }

        fn hold(&self, path: &'static str) -> Gate {
            let gate = Gate::closed();
            self.state().held = Some((path, gate.clone()));
            gate
        }

        async fn save(&self, lease: &Lease, title: &str) {
            let saved = mobile_upsert_pim_item(lease.clone(), task(&self.space, title));
            soon(saved).await.unwrap();
        }

        /// Starts to send and returns when the server holds a request to `path` back.
        async fn send_until(&self, path: &'static str) -> (Sending, Gate) {
            let gate = self.hold(path);
            let sending = tokio::spawn(mobile_send_pending());
            gate.arrival().await;
            (sending, gate)
        }

        fn count(&self, table: &str) -> u32 {
            let count = format!("SELECT COUNT(*) FROM {table}");
            let conn = encrypted_cache(&self.path);
            conn.query_row(&count, [], |row| row.get(0)).unwrap()
        }

        fn assert_one_attempt_per_token(&self) {
            for (token, attempts) in &self.state().attempts {
                assert_eq!(attempts.len(), 1, "{token} was sent with {attempts:?}");
            }
        }
    }

    async fn exported(lease: &Lease) -> Option<String> {
        mobile_export_refresh_token(lease.clone()).await.unwrap()
    }

    fn assert_interrupted(result: Result<(), String>) {
        let error = result.unwrap_err();
        assert!(error.contains(bridge::SEND_AGAIN), "{error}");
    }

    #[tokio::test]
    async fn native_second_save_does_not_wait_for_the_first_to_be_sent() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.save(&lease, "First").await;
        let (sending, gate) = cloud.send_until("/operations").await;
        at_once(cloud.save(&lease, "Second")).await;
        let items = soon(mobile_list_pim_items(lease.clone())).await.unwrap();
        assert_eq!(items.len(), 2);
        let item = items.iter().find(|item| item.title == "First").unwrap();
        let deleted = mobile_delete_pim_item(
            lease.clone(),
            item.space_id.clone(),
            item.resource_id.clone(),
            item.projection_id.clone(),
            item.head_operation_id.clone(),
            item.resource_kind.clone(),
        );
        at_once(deleted).await.unwrap();
        assert_eq!(cloud.count("operation_outbox"), 3);
        assert_eq!(cloud.state().uploads, 0);

        gate.open();
        soon(sending).await.unwrap().unwrap();
        assert_eq!(cloud.state().uploads, 3);
        assert_eq!(cloud.count("operation_outbox"), 0);
        finish(lease, &cloud.path).await;
    }

    #[tokio::test]
    async fn native_held_edit_is_listed_counted_and_deleted() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.state().refusal = Some("space_read_only");
        let first = soon(mobile_upsert_pim_item(
            lease.clone(),
            task(&cloud.space, "Refused"),
        ))
        .await
        .unwrap();
        let mut again = task(&cloud.space, "Made from it");
        again.resource_id = Some(first.resource_id.clone());
        again.projection_id = Some(first.projection_id.clone());
        again.head_operation_id = Some(first.head_operation_id.clone());
        soon(mobile_upsert_pim_item(lease.clone(), again)).await.unwrap();
        soon(mobile_send_pending()).await.unwrap();

        let held = mobile_held_edits(lease.clone()).await.unwrap();
        let [edit] = held.as_slice() else {
            panic!("one root expected: {held:?}");
        };
        assert_eq!(edit.space_id, cloud.space);
        assert_eq!(edit.operation_id, first.head_operation_id);
        assert_eq!(edit.title, "Refused");
        assert_eq!(edit.state, "blocked");
        assert_eq!(edit.reason_code, "space_read_only");
        assert_eq!((edit.deletes_item, edit.dependents), (false, 1));
        let statuses = mobile_space_statuses(lease.clone()).await.unwrap();
        assert_eq!(statuses[0].blocked, 2);
        let nothing = mobile_discard_blocked_edit(
            lease.clone(),
            cloud.space.clone(),
            Uuid::new_v4().to_string(),
            String::new(),
        )
        .await;
        assert!(nothing.is_err());

        let lost = mobile_discard_blocked_edit(
            lease.clone(),
            cloud.space.clone(),
            edit.operation_id.clone(),
            edit.chain_digest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(lost, 2);
        assert!(mobile_held_edits(lease.clone()).await.unwrap().is_empty());
        let statuses = mobile_space_statuses(lease.clone()).await.unwrap();
        assert_eq!((statuses[0].blocked, statuses[0].pending), (0, 0));
        assert!(mobile_list_pim_items(lease.clone()).await.unwrap().is_empty());
        assert_eq!(cloud.count("operation_outbox"), 0);
        finish(lease, &cloud.path).await;
    }

    /// The user confirmed the chain that the dialog showed. An edit made from the
    /// blocked one after that refuses the discard, and nothing is deleted: the app reads
    /// the edits again and asks with the new number.
    #[tokio::test]
    async fn mobile_discard_with_a_changed_chain_is_edit_changed() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.state().refusal = Some("space_read_only");
        let first = soon(mobile_upsert_pim_item(
            lease.clone(),
            task(&cloud.space, "Refused"),
        ))
        .await
        .unwrap();
        soon(mobile_send_pending()).await.unwrap();
        let held = mobile_held_edits(lease.clone()).await.unwrap();
        let [edit] = held.as_slice() else {
            panic!("one root expected: {held:?}");
        };
        assert_eq!((edit.state.as_str(), edit.dependents), ("blocked", 0));

        // Shown with no edits made from it; one is made before the user confirms.
        let mut later = task(&cloud.space, "Made from it later");
        later.resource_id = Some(first.resource_id.clone());
        later.projection_id = Some(first.projection_id.clone());
        later.head_operation_id = Some(first.head_operation_id.clone());
        soon(mobile_upsert_pim_item(lease.clone(), later))
            .await
            .unwrap();
        let heads = |items: Vec<MobilePimItem>| {
            let mut heads: Vec<_> = items
                .into_iter()
                .map(|item| (item.head_operation_id, item.title))
                .collect();
            heads.sort();
            heads
        };
        let items_before = heads(mobile_list_pim_items(lease.clone()).await.unwrap());
        assert_eq!(items_before.len(), 1);
        assert_eq!(cloud.count("operation_outbox"), 2);

        let error = mobile_discard_blocked_edit(
            lease.clone(),
            cloud.space.clone(),
            edit.operation_id.clone(),
            edit.chain_digest.clone(),
        )
        .await
        .unwrap_err();
        assert!(error.starts_with("edit_changed:"), "{error}");

        // Nothing was deleted, and the list says the new number.
        assert_eq!(cloud.count("operation_outbox"), 2);
        assert_eq!(
            heads(mobile_list_pim_items(lease.clone()).await.unwrap()),
            items_before
        );
        let held = mobile_held_edits(lease.clone()).await.unwrap();
        let [again] = held.as_slice() else {
            panic!("one root expected: {held:?}");
        };
        assert_eq!(again.operation_id, edit.operation_id);
        assert_eq!(again.dependents, 1);

        // Confirmed with the new number, the whole chain goes.
        let lost = mobile_discard_blocked_edit(
            lease.clone(),
            cloud.space.clone(),
            again.operation_id.clone(),
            again.chain_digest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(lost, 2);
        assert!(mobile_held_edits(lease.clone()).await.unwrap().is_empty());
        assert!(mobile_list_pim_items(lease.clone()).await.unwrap().is_empty());
        assert_eq!(cloud.count("operation_outbox"), 0);
        finish(lease, &cloud.path).await;
    }

    /// The update of the spaces holds the session and the runner. It must not wait for a
    /// pass that waits for the server.
    #[tokio::test]
    async fn native_provisioning_does_not_wait_for_sending() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.save(&lease, "In flight").await;
        let (sending, gate) = cloud.send_until("/operations").await;
        let device = state::MOBILE_DEVICE_SECRETS.lock().await.clone().unwrap();
        let provisioning = mobile_provision_device_and_spaces(
            lease.clone(),
            cloud.server.endpoint.clone(),
            "A0".into(),
            [9; 32],
            "android".into(),
            None,
            Some(device),
        );
        at_once(provisioning).await.unwrap();
        // The server took the edit meanwhile, and the hold went with it.
        gate.open();
        soon(sending).await.unwrap().unwrap();
        assert!(mobile_held_edits(lease.clone()).await.unwrap().is_empty());
        assert_eq!(cloud.count("operation_outbox"), 0);
        finish(lease, &cloud.path).await;
    }

    #[tokio::test]
    async fn native_sending_without_a_session_does_nothing() {
        let lease = session().await;
        mobile_send_pending().await.unwrap();
        assert!(state::MOBILE_RUNNER.lock().await.is_none());
        drop(lease);
    }

    /// The pair is in the cache at once, and the next export finds it.
    #[tokio::test]
    async fn native_export_returns_the_pair_that_sending_got() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        for (round, token) in [(1, "T1"), (2, "T2")] {
            cloud.save(&lease, "Edit").await;
            cloud.state().valid_from = round;
            mobile_send_pending().await.unwrap();
            assert_eq!(exported(&lease).await.as_deref(), Some(token));
            let attempt = mobile_export_refresh_rotation_request_id(lease.clone())
                .await
                .unwrap()
                .unwrap();
            let store = RefreshCredentialStore::open(
                &cloud.path, [7; 32], &cloud.server.endpoint, token, "alice",
            )
            .unwrap();
            assert_eq!(store.begin(token).unwrap().to_string(), attempt);
        }
        assert_eq!(cloud.count("operation_outbox"), 0);
        cloud.assert_one_attempt_per_token();
        finish(lease, &cloud.path).await;
    }

    #[tokio::test]
    async fn native_signout_during_sending_leaves_no_credentials() {
        // The server answers the refresh while the user signs out, or much later.
        for answered in [true, false] {
            let lease = session().await;
            let cloud = Cloud::start(&lease).await;
            cloud.save(&lease, "Edit").await;
            cloud.state().valid_from = 1;
            let (sending, gate) = cloud.send_until("/auth/refresh").await;
            let opened = async {
                if answered {
                    gate.open();
                }
            };
            let (signed_out, ()) =
                soon(async { tokio::join!(mobile_clear_refresh_token(lease.clone()), opened) })
                    .await;
            signed_out.unwrap();
            gate.open();
            assert_interrupted(soon(sending).await.unwrap());
            assert!(state::MOBILE_REFRESH_TOKEN.lock().await.is_none());
            assert_eq!(exported(&lease).await, None);
            assert_eq!(cloud.count("runtime_credentials"), 0);
            assert_eq!(cloud.count("refresh_rotation_attempt"), 0);
            // The edit waits for the next session.
            assert_eq!(cloud.count("operation_outbox"), 1);
            mobile_send_pending().await.unwrap();
            assert_eq!(cloud.state().uploads, 0);
            finish(lease, &cloud.path).await;
        }
    }

    /// The app knows only the token that was stored before the pass.
    #[tokio::test]
    async fn native_revocation_names_the_token_that_sending_got() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.save(&lease, "Edit").await;
        cloud.state().valid_from = 1;
        let (sending, gate) = cloud.send_until("/auth/refresh").await;
        let revoked = mobile_revoke_refresh_session(
            lease.clone(), cloud.server.endpoint.clone(), "T0".into(),
        );
        let (revoked, ()) = soon(async { tokio::join!(revoked, async { gate.open() }) }).await;
        assert!(revoked.unwrap());
        assert_interrupted(soon(sending).await.unwrap());
        assert_eq!(cloud.state().signed_out, ["T1"]);
        assert_eq!(exported(&lease).await.as_deref(), Some("T1"));
        // A later pass must not be told that it was interrupted: it would be repeated.
        mobile_send_pending().await.unwrap();

        mobile_clear_refresh_token(lease.clone()).await.unwrap();
        assert_eq!(cloud.count("runtime_credentials"), 0);
        // The token of a session that ended long ago is taken as it is.
        let old = mobile_revoke_refresh_session(
            lease.clone(), cloud.server.endpoint.clone(), "T7".into(),
        );
        assert!(old.await.unwrap());
        assert_eq!(cloud.state().signed_out, ["T1", "T7"]);
        finish(lease, &cloud.path).await;
    }

    #[tokio::test]
    async fn native_reconfigure_during_sending_never_repeats_a_token() {
        for answered in [true, false] {
            let lease = session().await;
            let cloud = Cloud::start(&lease).await;
            cloud.save(&lease, "Edit").await;
            cloud.state().valid_from = 1;
            let (sending, gate) = cloud.send_until("/auth/refresh").await;
            let opened = async {
                if answered {
                    gate.open();
                }
            };
            let (configured, ()) =
                soon(async { tokio::join!(cloud.configure(&lease), opened) }).await;
            configured.unwrap();
            gate.open();
            assert_interrupted(soon(sending).await.unwrap());
            soon(mobile_send_pending()).await.unwrap();
            assert_eq!(cloud.count("operation_outbox"), 0);
            assert_eq!(exported(&lease).await.as_deref(), Some("T1"));
            assert_eq!(cloud.state().refreshes, if answered { 1 } else { 2 });

            cloud.save(&lease, "Next").await;
            cloud.state().valid_from = 2;
            mobile_send_pending().await.unwrap();
            assert_eq!(exported(&lease).await.as_deref(), Some("T2"));
            cloud.assert_one_attempt_per_token();
            finish(lease, &cloud.path).await;
        }
    }

    /// The pass of the session before ends before the new credentials are used.
    #[tokio::test]
    async fn native_new_session_ends_sending_of_the_one_before() {
        for signs_in in [true, false] {
            let lease = session().await;
            let cloud = Cloud::start(&lease).await;
            cloud.save(&lease, "Edit").await;
            let (sending, gate) = cloud.send_until("/operations").await;
            if signs_in {
                *state::MOBILE_PENDING_TOTP_LOGIN.lock().await =
                    Some(state::MobilePendingTotpLogin {
                        username: "bob".into(),
                        continuation_token: "C1".into(),
                        export_key: vec![5; 64],
                    });
                let login = mobile_password_login(
                    lease.clone(),
                    cloud.server.endpoint.clone(),
                    "bob".into(),
                    "password".into(),
                    Some("123456".into()),
                );
                soon(login).await.unwrap();
            } else {
                soon(import(&lease, "U0")).await.unwrap_err();
            }
            assert_interrupted(soon(sending).await.unwrap());
            gate.open();
            assert!(state::MOBILE_RUNNER.lock().await.is_none());
            assert_eq!(exported(&lease).await.as_deref(), Some("U0"));
            assert_eq!(cloud.count("operation_outbox"), 1);
            finish(lease, &cloud.path).await;
        }
    }

    /// The space that comes first fails, and the app resumes during the upload of the
    /// other one.
    #[tokio::test]
    async fn native_interrupted_pass_is_repeated_whatever_failed_before() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        let other = Uuid::new_v4().to_string();
        mobile_register_collection_key(lease.clone(), other.clone(), 1, 0, [9; 32])
            .await
            .unwrap();
        mobile_sync_now(lease.clone()).await.unwrap();
        cloud.save(&lease, "One").await;
        let saved = mobile_upsert_pim_item(lease.clone(), task(&other, "Two"));
        soon(saved).await.unwrap();
        cloud.state().failing_uploads = 1;
        let (sending, gate) = cloud.send_until("/operations").await;
        soon(cloud.configure(&lease)).await.unwrap();
        gate.open();
        assert_interrupted(soon(sending).await.unwrap());
        soon(mobile_send_pending()).await.unwrap();
        assert_eq!(cloud.count("operation_outbox"), 0);
        finish(lease, &cloud.path).await;
    }

    /// The message of the failure names the rotation that could not begin.
    #[tokio::test]
    async fn native_pass_stopped_before_its_rotation_is_repeated() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.save(&lease, "Edit").await;
        cloud.state().valid_from = 1;
        let stop = live_runner().await.cloud().stop_before_rotation.clone();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_interrupted(soon(mobile_send_pending()).await);
        assert_eq!(cloud.state().refreshes, 0);
        cloud.configure(&lease).await.unwrap();
        soon(mobile_send_pending()).await.unwrap();
        assert_eq!(cloud.count("operation_outbox"), 0);
        finish(lease, &cloud.path).await;
    }

    /// The revocation stopped the runner, and then the app could not sign out: it goes on
    /// with the same session.
    #[tokio::test]
    async fn native_failed_signout_leaves_a_session_that_sends() {
        for (answered, reconfigured) in [(true, false), (false, false), (true, true)] {
            let lease = session().await;
            let cloud = Cloud::start(&lease).await;
            cloud.save(&lease, "Edit").await;
            cloud.state().valid_from = 1;
            cloud.state().sign_out_fails = true;
            let (sending, gate) = cloud.send_until("/auth/refresh").await;
            let revoked = mobile_revoke_refresh_session(
                lease.clone(), cloud.server.endpoint.clone(), "T0".into(),
            );
            let opened = async {
                if answered {
                    gate.open();
                }
            };
            let (revoked, ()) = soon(async { tokio::join!(revoked, opened) }).await;
            revoked.unwrap_err();
            gate.open();
            assert_interrupted(soon(sending).await.unwrap());
            let current = if answered { "T1" } else { "T0" };
            assert_eq!(exported(&lease).await.as_deref(), Some(current));
            // The direct transport may use the pair at once.
            let attempt = mobile_export_refresh_rotation_request_id(lease.clone())
                .await
                .unwrap()
                .unwrap();
            let store = RefreshCredentialStore::open(
                &cloud.path, [7; 32], &cloud.server.endpoint, current, "alice",
            )
            .unwrap();
            assert_eq!(store.begin(current).unwrap().to_string(), attempt);
            drop(store);

            if reconfigured {
                cloud.configure(&lease).await.unwrap();
            }
            import(&lease, "T0").await.unwrap();
            soon(mobile_send_pending()).await.unwrap();
            assert_eq!(cloud.count("operation_outbox"), 0);
            assert_eq!(exported(&lease).await.as_deref(), Some("T1"));
            cloud.state().valid_from = 2;
            soon(mobile_sync_now(lease.clone())).await.unwrap();
            assert_eq!(exported(&lease).await.as_deref(), Some("T2"));
            cloud.assert_one_attempt_per_token();
            finish(lease, &cloud.path).await;
        }
    }

    /// The file counts as in use for as long as a pass has it open.
    #[tokio::test]
    async fn native_reset_waits_for_sending() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.save(&lease, "Edit").await;
        let (sending, gate) = cloud.send_until("/operations").await;
        // Nobody can read the file with this key.
        let reset = mobile_reset_unreadable_cache(lease.clone(), cloud.path.clone(), Some([2; 32]));
        soon(reset).await.unwrap();
        assert!(!std::path::Path::new(&cloud.path).exists());
        assert_interrupted(soon(sending).await.unwrap());
        gate.open();
        drop(lease);
    }

    #[tokio::test]
    async fn native_sending_rotates_at_most_once_per_call() {
        let lease = session().await;
        let cloud = Cloud::start(&lease).await;
        cloud.save(&lease, "First").await;
        cloud.save(&lease, "Second").await;
        cloud.state().valid_from = u64::MAX;
        soon(mobile_send_pending()).await.unwrap_err();
        assert_eq!(cloud.state().refreshes, 1);
        assert_eq!(cloud.count("operation_outbox"), 2);
        assert_eq!(exported(&lease).await.as_deref(), Some("T1"));

        cloud.state().valid_from = 2;
        soon(mobile_send_pending()).await.unwrap();
        assert_eq!(cloud.state().refreshes, 2);
        assert_eq!(cloud.count("operation_outbox"), 0);
        cloud.assert_one_attempt_per_token();
        finish(lease, &cloud.path).await;
    }
}

mod sync_result_tests {
    use super::bridge::sync_result;
    use crate::local_bridge_runner::{SpaceSyncReport, SyncStop, SyncStopReason};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn reports(stops: &[Option<SyncStopReason>]) -> BTreeMap<Uuid, SpaceSyncReport> {
        stops
            .iter()
            .enumerate()
            .map(|(number, reason)| {
                let stopped = reason.map(|reason| SyncStop {
                    reason,
                    message: "stopped".into(),
                    server_busy: false,
                });
                let report = SpaceSyncReport {
                    applied: 2,
                    stopped,
                    send_again: false,
                };
                (Uuid::from_u128(number as u128), report)
            })
            .collect()
    }

    #[test]
    fn only_a_temporary_stop_asks_for_another_pass() {
        use SyncStopReason::*;
        for reason in [AccessLost, SpaceTrashed, MissingKey, InvalidHistory, Storage] {
            let result = sync_result(reports(&[None, Some(reason)])).unwrap();
            assert!(!result.retry_later, "{reason:?}");
            assert_eq!(result.applied, 4);
        }
        // A link too slow for one entry is tried again with the normal pause.
        for reason in [Offline, RateLimited, Unavailable, ReadTooSlow] {
            let result = sync_result(reports(&[None, Some(reason)])).unwrap();
            assert!(result.retry_later, "{reason:?}");
        }
        assert!(!sync_result(reports(&[None, None])).unwrap().retry_later);
    }

    #[test]
    fn an_ended_session_is_still_an_error() {
        let result = sync_result(reports(&[None, Some(SyncStopReason::SessionEnded)]));
        assert_eq!(result.unwrap_err(), "stopped");
    }
}
