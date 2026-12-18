//! The sync cycle against an HTTP server that keeps a log per space.
use std::{
    collections::{BTreeSet, HashSet},
    path::PathBuf,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};

use super::{
    cloud::{
        CloudSpaceDevice, CloudStoredOperation,
        test_server::{Gate, Reply, Request, Server},
    },
    durability_tests::{config, execute, msgpack, remove_cache},
    *,
};

/// Spaces are synced in the order of their ids.
pub(crate) const FIRST: Uuid = Uuid::from_u128(1);
pub(crate) const SECOND: Uuid = Uuid::from_u128(2);
const THIRD: Uuid = Uuid::from_u128(3);
pub(crate) const ITEM: Uuid = Uuid::from_u128(0x11);
pub(crate) const OTHER_ITEM: Uuid = Uuid::from_u128(0x12);
const REMOTE_ITEM: Uuid = Uuid::from_u128(0x13);
const REMOTE_DEVICE: Uuid = Uuid::from_u128(45);
const REMOTE_SIGNER: [u8; 32] = [8; 32];

pub(crate) const NOW: i64 = 1_800_000_000_000;
const PAUSE: i64 = 15 * 60 * 1000;

type Answer = Arc<dyn Fn() -> Reply + Send + Sync>;
type Hook = Box<dyn FnOnce() + Send>;

fn refusal(status: u16, code: &'static str) -> Answer {
    Arc::new(move || Reply::kamori_error(status, code))
}

fn foreign(status: u16) -> Answer {
    Arc::new(move || Reply::new(status, "text/html", b"<html>busy</html>".to_vec()))
}

#[derive(Default)]
pub(crate) struct CloudState {
    log: BTreeMap<Uuid, Vec<CloudStoredOperation>>,
    /// Answers given instead of the log of a space.
    reads: HashMap<Uuid, Answer>,
    /// Answers given instead of accepting an edit.
    writes: HashMap<Uuid, Answer>,
    pub(crate) every_write: Option<Answer>,
    /// The same for one edit, without keeping other requests from being answered.
    silent_write: Option<(Uuid, Answer)>,
    /// The answer to a token refresh. Without one the session has ended.
    refresh: Option<Answer>,
    /// The attempt ids of all token refreshes.
    refresh_ids: Vec<String>,
    /// Requests to paths that start like this wait until the gate is opened.
    held: Option<(&'static str, Gate)>,
    /// Requests to this path are refused until the access token is replaced.
    expired_at: Option<&'static str>,
    /// `GET` with the space and `POST` with the edit, as far as `/operations` goes.
    pub(crate) requests: Vec<(&'static str, Uuid)>,
    /// Runs while the next read of the log waits for its answer.
    pub(crate) during_next_read: Option<Hook>,
    /// Every request in order, with the token it carried.
    seen: Vec<(String, Option<String>)>,
    /// What the answers of `/operations` say about the log of a space.
    storage: HashMap<Uuid, serde_json::Value>,
    /// The `limit` of every read of the log, in order.
    limits: Vec<u64>,
    /// So many reads of the log are cut in the middle of their body.
    cut_reads: usize,
    /// Spaces whose every read is cut, whatever `cut_reads` says.
    cut_spaces: HashSet<Uuid>,
    /// The limit each read of `/operations` asked for, with its space.
    space_limits: Vec<(Uuid, u64)>,
    /// Every request to `/operations` takes a while, so that overlapping ones are seen.
    slow_operations: bool,
    /// Reads and uploads of the log being answered now, and the most there were at once.
    reading: usize,
    most_reading: usize,
    appending: usize,
    most_appending: usize,
}

pub(crate) struct Cloud {
    pub(crate) server: Server,
    state: Arc<StdMutex<CloudState>>,
}

impl Cloud {
    pub(crate) fn start() -> Self {
        let state = Arc::new(StdMutex::new(CloudState::default()));
        let shared = state.clone();
        Self {
            server: Server::start(move |request| answer(&shared, request)),
            state,
        }
    }

    pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, CloudState> {
        self.state.lock().unwrap()
    }

    pub(crate) fn device(&self) -> Device {
        Device::new(&self.server.endpoint)
    }

    /// Adds an edit by another device to the log of a space.
    fn remote_edit(
        &self,
        space_id: Uuid,
        key_epoch: u32,
        stream_id: Uuid,
        parent: Option<Uuid>,
        title: &str,
    ) -> Uuid {
        let operation = PimOperationV1::Upsert(PimUpsertV1 {
            schema_version: CURRENT_PIM_SCHEMA_VERSION,
            resource_kind: PimResourceKind::Task,
            resource_id: stream_id,
            dependencies: Vec::from_iter(parent),
            fields: BTreeMap::from([
                ("title".into(), PimValue::Text(title.into())),
                ("dtstamp".into(), PimValue::Text("20260823T120000Z".into())),
            ]),
            raw_projection: Vec::new(),
        });
        let plaintext = operation.encode().unwrap();
        self.remote(
            space_id,
            key_epoch,
            stream_id,
            EnvelopeKind::Operation,
            &plaintext,
            REMOTE_SIGNER,
        )
    }

    fn remote(
        &self,
        space_id: Uuid,
        key_epoch: u32,
        stream_id: Uuid,
        envelope_kind: EnvelopeKind,
        plaintext: &[u8],
        signer: [u8; 32],
    ) -> Uuid {
        let client_op_id = Uuid::new_v4();
        let envelope = OperationEnvelopeV1::seal_xchacha(
            OperationSealContext {
                space_id,
                stream_id,
                client_op_id,
                author_device_id: REMOTE_DEVICE,
                key_epoch,
                envelope_kind,
            },
            plaintext,
            &space_key(key_epoch),
            &SigningKey::from_bytes(&signer),
        )
        .unwrap();
        append(self.state().log.entry(space_id).or_default(), envelope);
        client_op_id
    }

    /// Requests to paths that start with `path` get no answer before the gate opens.
    pub(crate) fn hold(&self, path: &'static str) -> Gate {
        let gate = Gate::closed();
        self.state().held = Some((path, gate.clone()));
        gate
    }

    /// From now on a token refresh succeeds. The pairs are numbered.
    pub(crate) fn allow_refresh(&self) {
        let count = AtomicUsize::new(0);
        self.state().refresh = Some(Arc::new(move || {
            let next = count.fetch_add(1, Ordering::SeqCst) + 1;
            Reply::msgpack(
                200,
                &serde_json::json!({
                    "access_token": format!("A{next}"), "refresh_token": format!("T{next}"),
                }),
            )
        }));
    }

    /// The edits uploaded since the last call, in order.
    pub(crate) fn take_uploads(&self) -> Vec<Uuid> {
        let requests = std::mem::take(&mut self.state().requests);
        let uploads = requests.into_iter().filter(|(method, _)| *method == "POST");
        uploads.map(|(_, operation_id)| operation_id).collect()
    }

    /// Every edit in the log of a space.
    pub(crate) fn log(&self, space_id: Uuid) -> Vec<Uuid> {
        let state = self.state();
        let log = state.log.get(&space_id).into_iter().flatten();
        log.map(|stored| stored.envelope.client_op_id).collect()
    }
}

fn append(log: &mut Vec<CloudStoredOperation>, envelope: OperationEnvelopeV1) -> u64 {
    let space_seq = log.len() as u64 + 1;
    log.push(CloudStoredOperation {
        space_seq,
        received_at_unix_ms: 1,
        envelope,
    });
    space_seq
}

fn ok(value: &impl Serialize) -> Reply {
    Reply::new(200, "application/msgpack", msgpack(value))
}

fn answer(state: &StdMutex<CloudState>, request: &Request) -> Reply {
    let seen = (request.path.clone(), request.bearer.clone());
    state.lock().unwrap().seen.push(seen);
    let held = state.lock().unwrap().held.clone();
    if let Some((path, gate)) = held
        && request.path.starts_with(path)
    {
        gate.pass();
    }
    if request.path == "/auth/refresh" {
        let body: serde_json::Value = rmp_serde::from_slice(&request.body).unwrap();
        let mut state = state.lock().unwrap();
        let id = body["rotation_request_id"].as_str().unwrap();
        state.refresh_ids.push(id.into());
        return match &state.refresh {
            Some(answer) => answer(),
            None => Reply::kamori_error(401, "unauthenticated"),
        };
    }
    let expired_at = state.lock().unwrap().expired_at;
    let is_expired =
        |path| request.path.starts_with(path) && request.bearer.as_deref() == Some("A0");
    // An upload has no query, so its path has to match completely.
    if expired_at.is_some_and(|path| match path {
        "/operations" => request.path == path && is_expired(path),
        _ => is_expired(path),
    }) {
        return Reply::kamori_error(401, "unauthenticated");
    }
    if request.path.starts_with("/operations") && state.lock().unwrap().slow_operations {
        let write = request.path == "/operations";
        {
            let mut state = state.lock().unwrap();
            let state = &mut *state;
            let (now, most) = match write {
                true => (&mut state.appending, &mut state.most_appending),
                false => (&mut state.reading, &mut state.most_reading),
            };
            *now += 1;
            *most = (*most).max(*now);
        }
        std::thread::sleep(Duration::from_millis(20));
        let mut state = state.lock().unwrap();
        match write {
            true => state.appending -= 1,
            false => state.reading -= 1,
        }
    }
    if request.path == "/operations" {
        let silent = state.lock().unwrap().silent_write.clone();
        if let Some((operation_id, answer)) = silent
            && uploaded_edit(&request.body).client_op_id == operation_id
        {
            return answer();
        }
        return answer_upload(&mut state.lock().unwrap(), &request.body);
    }
    if let Some(rest) = request.path.strip_prefix("/spaces/") {
        #[derive(Serialize)]
        struct Devices {
            devices: Vec<CloudSpaceDevice>,
        }
        let space_id = rest.split('/').next().unwrap().parse().unwrap();
        if let Some(answer) = state.lock().unwrap().reads.get(&space_id) {
            return answer();
        }
        let device = |id, signer| CloudSpaceDevice {
            device_id: Uuid::from_u128(id),
            signing_public_key: SigningKey::from_bytes(&signer)
                .verifying_key()
                .to_bytes()
                .to_vec(),
        };
        return ok(&Devices {
            devices: vec![
                device(44, [7; 32]),
                device(45, REMOTE_SIGNER),
                // The second account of a shared phone, see `restart_as`.
                device(BOB, [9; 32]),
            ],
        });
    }
    let hook = state.lock().unwrap().during_next_read.take();
    if let Some(hook) = hook {
        hook();
    }
    answer_read(&mut state.lock().unwrap(), &request.path)
}

/// Pages hold two operations, so that most reads need more than one.
fn answer_read(state: &mut CloudState, path: &str) -> Reply {
    #[derive(Serialize)]
    struct Page {
        operations: Vec<CloudStoredOperation>,
        next_cursor: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        storage: Option<serde_json::Value>,
    }
    let url = Url::parse(&format!("http://cloud{path}")).unwrap();
    let query = url.query_pairs().collect::<HashMap<_, _>>();
    let space_id = query["space_id"].parse().unwrap();
    let since = query["since"].parse().unwrap();
    let limit: u64 = query["limit"].parse().unwrap();
    state.requests.push(("GET", space_id));
    state.limits.push(limit);
    state.space_limits.push((space_id, limit));
    let log = state.log.get(&space_id).cloned().unwrap_or_default();
    let newer = log.into_iter().filter(|stored| stored.space_seq > since);
    let operations = newer.take(limit.min(2) as usize).collect::<Vec<_>>();
    let page = ok(&Page {
        next_cursor: operations.last().map_or(since, |last| last.space_seq),
        operations,
        storage: state.storage.get(&space_id).cloned(),
    });
    if state.cut_spaces.contains(&space_id) || state.cut_reads > 0 {
        state.cut_reads = state.cut_reads.saturating_sub(1);
        let half = page.body.len() / 2;
        return page.cut_at(half);
    }
    page
}

fn uploaded_edit(body: &[u8]) -> OperationEnvelopeV1 {
    #[derive(Deserialize)]
    struct Append {
        envelope: OperationEnvelopeV1,
    }
    let mut body = rmp_serde::Deserializer::new(body).with_human_readable();
    Append::deserialize(&mut body).unwrap().envelope
}

fn answer_upload(state: &mut CloudState, body: &[u8]) -> Reply {
    #[derive(Serialize)]
    struct Appended {
        accepted: bool,
        duplicate: bool,
        space_seq: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        storage: Option<serde_json::Value>,
    }
    let envelope = uploaded_edit(body);
    let operation_id = envelope.client_op_id;
    state.requests.push(("POST", operation_id));
    if let Some(answer) = state
        .writes
        .get(&operation_id)
        .or(state.every_write.as_ref())
    {
        return answer();
    }
    let log = state.log.entry(envelope.space_id).or_default();
    let known = log
        .iter()
        .find(|stored| stored.envelope.client_op_id == operation_id)
        .map(|stored| stored.space_seq);
    let space_id = envelope.space_id;
    let space_seq = known.unwrap_or_else(|| append(log, envelope));
    ok(&Appended {
        accepted: true,
        duplicate: known.is_some(),
        space_seq,
        storage: state.storage.get(&space_id).cloned(),
    })
}

pub(crate) fn space_key(key_epoch: u32) -> [u8; 32] {
    [100 + key_epoch as u8; 32]
}

pub(crate) struct Device {
    pub(crate) runner: LocalBridgeRunner,
    pub(crate) path: PathBuf,
}

impl Device {
    fn new(endpoint: &str) -> Self {
        let path = std::env::temp_dir().join(format!("kamori-sync-{}.sqlite3", Uuid::new_v4()));
        let runner = LocalBridgeRunner::new(config(path.clone(), endpoint, "T0")).unwrap();
        Self { runner, path }
    }

    pub(crate) async fn register(&self, space_id: Uuid, key_epoch: u32) {
        self.runner
            .register_collection_key_epoch_from(
                space_id.to_string(),
                key_epoch,
                space_key(key_epoch),
                0,
            )
            .await
            .unwrap();
    }

    pub(crate) async fn edit(&self, space_id: Uuid, item: Uuid, title: &str) -> Uuid {
        let fields = BTreeMap::from([("title".into(), PimValue::Text(title.into()))]);
        self.runner
            .upsert_pim_item(space_id, item, PimResourceKind::Task, fields)
            .await
            .unwrap()
    }

    pub(crate) async fn delete(&self, space_id: Uuid, item: Uuid) -> Uuid {
        self.runner
            .delete_pim_item(space_id, item, PimResourceKind::Task)
            .await
            .unwrap()
    }

    /// Only possible before anything else uses the runner.
    fn set_timeout(&mut self, timeout: Duration) {
        let state = Arc::get_mut(&mut self.runner.state).unwrap();
        state.cloud.set_timeout(timeout);
    }

    /// The same.
    fn set_read_timing(&mut self, timing: reads::ReadTiming) {
        let state = Arc::get_mut(&mut self.runner.state).unwrap();
        state.cloud.set_read_timing(timing);
    }

    fn set_clock(&self, now_ms: i64) {
        set_clock(&self.runner, now_ms);
    }

    async fn sync(&self, now_ms: i64) -> BTreeMap<Uuid, SpaceSyncReport> {
        self.set_clock(now_ms);
        self.runner.sync_spaces().await
    }

    /// Syncs and expects that no space stops.
    pub(crate) async fn sync_fully(&self, now_ms: i64) {
        for (space_id, report) in self.sync(now_ms).await {
            assert!(report.stopped.is_none(), "{space_id}: {report:?}");
        }
    }

    async fn status(&self, space_id: Uuid) -> SpaceStatus {
        let statuses = self.runner.space_statuses().await.unwrap();
        let found = statuses.into_iter().find(|one| one.space_id == space_id);
        found.expect("space has a status")
    }

    /// The numbers of pending, blocked and waiting edits.
    pub(crate) async fn counts(&self, space_id: Uuid) -> (u32, u32, u32) {
        let status = self.status(space_id).await;
        (status.pending, status.blocked, status.waiting_for_keys)
    }

    async fn held(&self) -> Vec<HeldEdit> {
        self.runner.held_edits().await.unwrap()
    }

    pub(crate) fn queued(&self) -> Vec<Uuid> {
        let queued = self.runner.state.cache.list_queued_operations().unwrap();
        queued.iter().map(|edit| edit.client_op_id).collect()
    }

    pub(crate) async fn titles(&self, space_id: Uuid) -> Vec<String> {
        let mut titles = self
            .runner
            .list_cached_resources(space_id, DavResourceKind::Calendar)
            .await
            .unwrap()
            .into_iter()
            .map(|resource| {
                let (_, title) = resource.payload.split_once("SUMMARY:").unwrap();
                title.lines().next().unwrap().to_string()
            })
            .collect::<Vec<_>>();
        titles.sort();
        titles
    }

    /// Closes the cache and opens it again, as after a restart without any key.
    fn restart(self, endpoint: &str) -> Self {
        let Self { runner, path } = self;
        drop(runner);
        let runner = LocalBridgeRunner::new(config(path.clone(), endpoint, "T0")).unwrap();
        Self { runner, path }
    }

    /// Opens the same cache file as another account's device, which has its own signer.
    fn restart_as(self, endpoint: &str, device_id: u128) -> Self {
        let Self { runner, path } = self;
        drop(runner);
        let config =
            config(path.clone(), endpoint, "T0").with_device_identity(LocalDeviceIdentity {
                device_id: Uuid::from_u128(device_id),
                signing_private_key: [9; 32],
            });
        let runner = LocalBridgeRunner::new(config).unwrap();
        Self { runner, path }
    }

    pub(crate) fn remove(self) {
        remove_cache(self.runner, self.path);
    }
}

fn set_clock(runner: &LocalBridgeRunner, now_ms: i64) {
    *runner.state.clock.fixed.lock().unwrap() = Some(now_ms);
}

fn reasons(reports: &BTreeMap<Uuid, SpaceSyncReport>) -> Vec<Option<SyncStopReason>> {
    let stops = reports.values().map(|report| report.stopped.as_ref());
    stops.map(|stop| stop.map(|stop| stop.reason)).collect()
}

#[tokio::test]
async fn broken_space_does_not_stop_the_others() {
    let cloud = Cloud::start();
    let device = cloud.device();
    let spaces = (1..=7).map(Uuid::from_u128).collect::<Vec<_>>();
    for space_id in &spaces {
        device.register(*space_id, 1).await;
        cloud.remote_edit(*space_id, 1, REMOTE_ITEM, None, "Remote");
    }
    cloud.remote_edit(spaces[0], 2, OTHER_ITEM, None, "With a new key");
    let forged = (EnvelopeKind::Operation, [6; 32]);
    cloud.remote(spaces[1], 1, OTHER_ITEM, forged.0, b"forged", forged.1);
    for (space_id, answer) in [
        (spaces[2], refusal(403, "space_membership_ended")),
        (spaces[3], refusal(403, "forbidden")),
        (spaces[4], refusal(403, "space_trashed")),
        (spaces[5], foreign(503)),
    ] {
        cloud.state().reads.insert(space_id, answer);
    }
    let mut edits = Vec::new();
    for space_id in &spaces {
        edits.push(device.edit(*space_id, ITEM, "Local").await);
    }

    let reports = device.sync(NOW).await;
    let expected = [
        Some(SyncStopReason::MissingKey),
        Some(SyncStopReason::InvalidHistory),
        Some(SyncStopReason::AccessLost),
        Some(SyncStopReason::AccessLost),
        Some(SyncStopReason::SpaceTrashed),
        Some(SyncStopReason::Unavailable),
        None,
    ];
    assert_eq!(reasons(&reports), expected);
    // What came before the bad operation is kept and counted.
    let applied = reports.values().map(|report| report.applied);
    assert!(applied.eq([1, 1, 0, 0, 0, 0, 2]), "{reports:?}");
    assert_eq!(device.titles(spaces[0]).await, ["Local", "Remote"]);
    assert_eq!(device.titles(spaces[6]).await, ["Local", "Remote"]);
    // A space that could not be received sends nothing.
    assert_eq!(cloud.take_uploads(), [edits[6]]);
    assert_eq!(device.queued(), edits[..6]);

    for (space_id, stopped) in spaces.iter().zip(expected) {
        let status = device.status(*space_id).await;
        assert_eq!(status.stopped, stopped);
        assert_eq!(status.synced_at_ms, stopped.is_none().then_some(NOW));
        assert!(status.available);
        assert_eq!(status.pending, u32::from(stopped.is_some()));
    }
    for stop in reports
        .values()
        .filter_map(|report| report.stopped.as_ref())
    {
        assert!(!stop.message.is_empty());
        for secret in ["http", "127.0.0.1", "A0", "T0", "Remote", "Local"] {
            assert!(!stop.message.contains(secret), "{stop:?}");
        }
    }

    // The reasons disappear as soon as the spaces work again.
    device.register(spaces[0], 2).await;
    cloud.state().reads.clear();
    let reports = device.sync(NOW + 1).await;
    assert_eq!(
        reports[&spaces[1]].stopped.as_ref().unwrap().reason,
        SyncStopReason::InvalidHistory
    );
    for space_id in spaces.iter().filter(|id| **id != spaces[1]) {
        assert!(reports[space_id].stopped.is_none(), "{reports:?}");
        let status = device.status(*space_id).await;
        assert_eq!((status.stopped, status.pending), (None, 0));
        assert_eq!(status.synced_at_ms, Some(NOW + 1));
    }
    device.remove();
}

/// The connection fails while it is being set up, as with a closed port, but this
/// way the attempts can be counted.
fn unreachable_server() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("https://{}", listener.local_addr().unwrap());
    let attempts = Arc::new(AtomicUsize::new(0));
    let counted = attempts.clone();
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(connection);
        }
    });
    (endpoint, attempts)
}

#[tokio::test]
async fn offline_ends_the_cycle_after_one_attempt() {
    let (endpoint, attempts) = unreachable_server();
    let device = Device::new(&endpoint);
    for space_id in [FIRST, SECOND, THIRD] {
        device.register(space_id, 1).await;
    }
    let edit = device.edit(THIRD, ITEM, "Local").await;
    let reports = device.sync(NOW).await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::Offline); 3]);
    assert_eq!(device.queued(), [edit]);
    for space_id in [FIRST, SECOND, THIRD] {
        let status = device.status(space_id).await;
        assert_eq!(status.stopped, Some(SyncStopReason::Offline));
        assert_eq!(status.synced_at_ms, None);
    }
    device.remove();
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

/// The decoder would quote what it found instead of the list.
#[tokio::test]
async fn stop_message_does_not_quote_the_answer() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let odd = || Reply::msgpack(200, &serde_json::json!({"devices": "private text"}));
    cloud.state().reads.insert(FIRST, Arc::new(odd));
    let reports = device.sync(NOW).await;
    let stop = reports[&FIRST].stopped.as_ref().unwrap();
    assert_eq!(stop.reason, SyncStopReason::Unavailable);
    assert!(!stop.message.contains("private"), "{stop:?}");
    device.remove();
}

/// The space before the one that met the limit keeps its own result.
#[tokio::test]
async fn rate_limit_and_ended_session_end_the_cycle_after_one_attempt() {
    for (answer, reason, requests) in [
        (
            refusal(429, "rate_limited"),
            SyncStopReason::RateLimited,
            [1, 0],
        ),
        (
            refusal(401, "unauthenticated"),
            SyncStopReason::SessionEnded,
            [1, 1],
        ),
    ] {
        let cloud = Cloud::start();
        let device = cloud.device();
        for space_id in [FIRST, SECOND, THIRD] {
            device.register(space_id, 1).await;
        }
        cloud.state().reads.insert(SECOND, answer);
        let edit = device.edit(THIRD, ITEM, "Local").await;
        let reports = device.sync(NOW).await;
        assert_eq!(reasons(&reports), [None, Some(reason), Some(reason)]);
        assert_eq!(device.status(FIRST).await.synced_at_ms, Some(NOW));
        assert_eq!(device.status(THIRD).await.stopped, Some(reason));
        assert_eq!(device.queued(), [edit]);
        let count = |path: String| cloud.server.count(&path);
        assert_eq!(count(format!("/spaces/{SECOND}/devices")), requests[0]);
        assert_eq!(count("/auth/refresh".into()), requests[1]);
        assert_eq!(count(format!("/spaces/{THIRD}/devices")), 0);
        assert_eq!(cloud.state().requests, [("GET", FIRST)]);
        device.remove();
    }
}

/// The server's budget belongs to the session, not to a space: the next space would
/// wait for it as long, and `sync_cycle_lock` would be held for every one of them.
#[tokio::test]
async fn a_busy_server_stops_the_cycle_after_one_space() {
    let cloud = Cloud::start();
    let mut device = cloud.device();
    let timing = reads::ReadTiming::new(Duration::from_millis(50), || 0.0);
    device.set_read_timing(timing);
    for space_id in [FIRST, SECOND, THIRD] {
        device.register(space_id, 1).await;
    }
    cloud
        .state()
        .reads
        .insert(FIRST, refusal(503, "server_busy"));
    let edit = device.edit(THIRD, ITEM, "Local").await;
    let started = std::time::Instant::now();
    let reports = device.sync(NOW).await;
    let held = started.elapsed();
    assert_eq!(reasons(&reports), [Some(SyncStopReason::Unavailable); 3]);
    let first = reports[&FIRST].stopped.as_ref().unwrap();
    for space_id in [SECOND, THIRD] {
        let stop = reports[&space_id].stopped.as_ref().unwrap();
        assert_eq!(stop.message, first.message);
        assert!(stop.server_busy, "{stop:?}");
        let status = device.status(space_id).await;
        assert_eq!(status.stopped, Some(SyncStopReason::Unavailable));
    }
    let count = |path: String| cloud.server.count(&path);
    let attempts = reads::BUSY_ATTEMPTS as usize;
    assert_eq!(count(format!("/spaces/{FIRST}/devices")), attempts);
    assert_eq!(count(format!("/spaces/{SECOND}/devices")), 0);
    assert_eq!(count(format!("/spaces/{THIRD}/devices")), 0);
    assert!(cloud.state().requests.is_empty());
    assert_eq!(device.queued(), [edit]);
    // One space waits out the server this long; a second one would double it.
    let one_space = timing.busy_pause(None) * (reads::BUSY_ATTEMPTS - 1);
    assert!(
        held < one_space * 2 + one_space / 2,
        "{held:?} for {one_space:?}"
    );
    device.remove();
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    RetriesItself,
    OnlyByHand,
    WaitsForKeys,
    /// Nothing changes in the queue.
    Stops(SyncStopReason),
}

/// One row per answer to an upload. The edit that gets it has a dependent one, and
/// there are independent edits in its own and in the next space.
#[tokio::test]
async fn refused_edit_does_not_stop_the_queue() {
    use Outcome::*;
    let rejected = || -> Answer {
        Arc::new(|| {
            let body = serde_json::json!({"accepted": false, "duplicate": false, "space_seq": 1});
            Reply::msgpack(200, &body)
        })
    };
    let unavailable = Stops(SyncStopReason::Unavailable);
    let rows: Vec<(&str, Answer, Outcome)> = [
        (403, "space_read_only", RetriesItself),
        (403, "space_membership_ended", RetriesItself),
        (403, "space_trashed", RetriesItself),
        (403, "forbidden", RetriesItself),
        (429, "quota_exceeded", RetriesItself),
        (409, "conflict", RetriesItself),
        (403, "device_revoked", OnlyByHand),
        (409, "operation_id_conflict", OnlyByHand),
        (400, "invalid_request", OnlyByHand),
        (413, "payload_too_large", OnlyByHand),
        (418, "from_a_newer_server", OnlyByHand),
        (409, "stale_key_epoch", WaitsForKeys),
        (429, "rate_limited", Stops(SyncStopReason::RateLimited)),
        (401, "unauthenticated", Stops(SyncStopReason::SessionEnded)),
        (500, "internal_error", unavailable),
    ]
    .into_iter()
    .map(|(status, code, outcome)| (code, refusal(status, code), outcome))
    .chain([
        ("busy proxy", foreign(503), unavailable),
        ("foreign refusal", foreign(403), unavailable),
        ("captive portal", foreign(200), unavailable),
        ("accepted: false", rejected(), unavailable),
    ])
    .collect();

    for (code, answer, outcome) in rows {
        let cloud = Cloud::start();
        let device = cloud.device();
        device.register(FIRST, 1).await;
        device.register(SECOND, 1).await;
        let refused = device.edit(FIRST, ITEM, "Refused").await;
        let dependent = device.edit(FIRST, ITEM, "Dependent").await;
        let independent = device.edit(FIRST, OTHER_ITEM, "Independent").await;
        let elsewhere = device.edit(SECOND, ITEM, "Elsewhere").await;
        cloud.state().writes.insert(refused, answer);

        let reports = device.sync(NOW).await;
        let uploads = cloud.take_uploads();
        if let Stops(reason) = outcome {
            assert_eq!(device.counts(FIRST).await, (3, 0, 0), "{code}");
            assert!(device.held().await.is_empty(), "{code}");
            if reason == SyncStopReason::Unavailable {
                assert_eq!(reasons(&reports), [Some(reason), None], "{code}");
                assert_eq!(uploads, [refused, elsewhere], "{code}");
            } else {
                assert_eq!(reasons(&reports), [Some(reason); 2], "{code}");
                assert_eq!(uploads, [refused], "{code}");
            }
            // Nothing has to wait once the server works again.
            cloud.state().writes.clear();
            device.sync_fully(NOW).await;
            assert!(device.queued().is_empty(), "{code}");
            assert_eq!(cloud.log(FIRST), [refused, dependent, independent]);
            device.remove();
            continue;
        }

        assert_eq!(reasons(&reports), [None, None], "{code}");
        assert_eq!(uploads, [refused, independent, elsewhere], "{code}");
        assert_eq!(device.queued(), [refused, dependent], "{code}");
        let (state, counts) = match outcome {
            WaitsForKeys => (HoldState::WaitingForKeys, (0, 0, 2)),
            _ => (HoldState::Blocked, (0, 2, 0)),
        };
        assert_eq!(device.counts(FIRST).await, counts, "{code}");
        assert_eq!(
            device.held().await,
            [HeldEdit {
                space_id: FIRST,
                operation_id: refused,
                title: "Refused".into(),
                deletes_item: false,
                state,
                reason_code: code.into(),
                dependents: 1,
                chain_digest: super::outbox::chain_digest_of(&[dependent]),
            }]
        );

        cloud.state().writes.clear();
        device.sync_fully(NOW + PAUSE - 1).await;
        assert!(cloud.take_uploads().is_empty(), "{code}");
        device.sync_fully(NOW + PAUSE).await;
        if outcome != RetriesItself {
            assert!(cloud.take_uploads().is_empty(), "{code}");
            device.runner.release_blocked_edits(FIRST).await.unwrap();
            device.sync_fully(NOW + PAUSE).await;
        }
        if outcome == WaitsForKeys {
            assert!(cloud.take_uploads().is_empty(), "{code}");
            assert_eq!(device.counts(FIRST).await, counts, "{code}");
        } else {
            assert_eq!(cloud.take_uploads(), [refused, dependent], "{code}");
            assert!(device.queued().is_empty(), "{code}");
        }
        device.remove();
    }
}

#[tokio::test]
async fn stuck_space_still_receives_changes() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let refused = device.edit(FIRST, ITEM, "Refused").await;
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(refused, read_only);
    device.sync_fully(NOW).await;
    assert_eq!(device.counts(FIRST).await, (0, 1, 0));

    cloud.remote_edit(FIRST, 1, REMOTE_ITEM, None, "Remote");
    device.sync_fully(NOW + 1).await;
    assert_eq!(device.titles(FIRST).await, ["Refused", "Remote"]);
    assert_eq!(device.counts(FIRST).await, (0, 1, 0));
    device.remove();
}

/// What is sent raises the log, and a key rotation needs its exact end.
#[tokio::test]
async fn cursor_reaches_the_edits_that_were_just_sent() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    cloud.remote_edit(FIRST, 1, REMOTE_ITEM, None, "Remote");
    for title in ["One", "Two", "Three"] {
        device.edit(FIRST, ITEM, title).await;
    }
    device.sync_fully(NOW).await;
    assert_eq!(device.runner.space_cursor(FIRST).await.unwrap(), 4);

    // Without anything to send one read is enough.
    cloud.state().requests.clear();
    device.sync_fully(NOW).await;
    assert_eq!(cloud.state().requests, [("GET", FIRST)]);
    device.remove();
}

#[tokio::test]
async fn returned_role_sends_the_chain_in_order() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let mut chain = Vec::new();
    for title in ["One", "Two", "Three"] {
        chain.push(device.edit(FIRST, ITEM, title).await);
    }
    let independent = device.edit(FIRST, OTHER_ITEM, "Independent").await;
    for operation_id in chain.iter().chain([&independent]) {
        let read_only = refusal(403, "space_read_only");
        cloud.state().writes.insert(*operation_id, read_only);
    }
    device.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), [chain[0], independent]);
    assert_eq!(device.counts(FIRST).await, (0, 4, 0));

    // One attempt stands for all edits with this reason, and the pause starts again.
    device.sync_fully(NOW + PAUSE - 1).await;
    assert!(cloud.take_uploads().is_empty());
    device.sync_fully(NOW + PAUSE).await;
    assert_eq!(cloud.take_uploads(), [chain[0]]);
    cloud.state().writes.clear();
    device.sync_fully(NOW + 2 * PAUSE - 1).await;
    assert!(cloud.take_uploads().is_empty());

    device.sync_fully(NOW + 2 * PAUSE).await;
    let expected = [chain[0], chain[1], chain[2], independent];
    assert_eq!(cloud.take_uploads(), expected);
    assert!(device.queued().is_empty());
    assert_eq!(device.titles(FIRST).await, ["Independent", "Three"]);
    device.remove();
}

/// The oldest edit may be refused for another reason now. That says nothing about
/// the next one, but it still waits for its turn.
#[tokio::test]
async fn failed_retry_pauses_every_edit_with_the_same_reason() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let first = device.edit(FIRST, ITEM, "First").await;
    let child = device.edit(FIRST, ITEM, "Child").await;
    let second = device.edit(FIRST, OTHER_ITEM, "Second").await;
    for operation_id in [first, second] {
        let read_only = refusal(403, "space_read_only");
        cloud.state().writes.insert(operation_id, read_only);
    }
    device.sync_fully(NOW).await;
    cloud.take_uploads();

    let invalid = refusal(400, "invalid_request");
    cloud.state().writes.insert(first, invalid);
    device.sync_fully(NOW + PAUSE).await;
    device.sync_fully(NOW + PAUSE + 1).await;
    assert_eq!(cloud.take_uploads(), [first]);
    let held = device.held().await;
    let held = held.iter().map(|edit| {
        let reason = edit.reason_code.as_str();
        (edit.operation_id, reason, edit.dependents)
    });
    assert!(held.eq([
        (first, "invalid_request", 1),
        (second, "space_read_only", 0)
    ]));

    cloud.state().writes.clear();
    device.sync_fully(NOW + 2 * PAUSE).await;
    assert_eq!(cloud.take_uploads(), [second]);
    assert_eq!(device.queued(), [first, child]);
    device.remove();
}

/// A temporary failure says nothing about the reason, so it costs no pause.
#[tokio::test]
async fn interrupted_retry_is_repeated_in_the_next_cycle() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let quota = refusal(429, "quota_exceeded");
    cloud.state().writes.insert(edit, quota);
    device.sync_fully(NOW).await;

    cloud.state().writes.insert(edit, foreign(503));
    let reports = device.sync(NOW + PAUSE).await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::Unavailable)]);
    assert_eq!(device.counts(FIRST).await, (0, 1, 0));
    cloud.state().writes.clear();
    device.sync_fully(NOW + PAUSE + 1).await;
    assert!(device.queued().is_empty());
    device.remove();
}

/// The access token expires and the server does not take the refresh. It has not
/// judged the edit then, and it has not closed the space either.
#[tokio::test]
async fn refused_token_refresh_says_nothing_about_the_edit_or_the_space() {
    for (status, code) in [(400, "invalid_request"), (403, "forbidden")] {
        for expired_at in ["/operations", "/operations?", "/spaces/"] {
            let case = format!("{status} for {expired_at}");
            let cloud = Cloud::start();
            let device = cloud.device();
            device.register(FIRST, 1).await;
            let edit = device.edit(FIRST, ITEM, "One").await;
            let other = device.edit(FIRST, OTHER_ITEM, "Two").await;
            cloud.state().expired_at = Some(expired_at);
            cloud.state().refresh = Some(refusal(status, code));

            for _ in 0..2 {
                let reports = device.sync(NOW).await;
                let unavailable = Some(SyncStopReason::Unavailable);
                assert_eq!(reasons(&reports), [unavailable], "{case}");
                assert!(device.held().await.is_empty(), "{case}");
                assert_eq!(device.counts(FIRST).await, (2, 0, 0), "{case}");
                let token = device.runner.current_refresh_token().await;
                assert_eq!(token.as_deref(), Some("T0"), "{case}");
            }
            assert!(cloud.log(FIRST).is_empty(), "{case}");

            let rotated = || {
                let tokens = serde_json::json!({"access_token": "A1", "refresh_token": "T1"});
                Reply::msgpack(200, &tokens)
            };
            cloud.state().refresh = Some(Arc::new(rotated));
            device.sync_fully(NOW).await;
            assert_eq!(cloud.log(FIRST), [edit, other], "{case}");
            let token = device.runner.current_refresh_token().await;
            assert_eq!(token.as_deref(), Some("T1"), "{case}");
            // All three attempts were the same one for the server.
            let ids = cloud.state().refresh_ids.clone();
            assert_eq!(ids.len(), 3, "{case}");
            assert!(ids.iter().all(|id| *id == ids[0]), "{case}");
            device.remove();
        }
    }
}

/// The edit is saved while the cycle is still receiving.
#[tokio::test]
async fn edit_refused_during_a_cycle_is_not_repeated_by_it() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    cloud.state().every_write = Some(refusal(403, "space_read_only"));
    let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
    cloud.state().during_next_read = Some(Box::new(move || {
        blocking(&runtime, async {
            set_clock(&runner, NOW + 5_000);
            let fields = BTreeMap::from([("title".into(), PimValue::Text("Local".into()))]);
            let kind = PimResourceKind::Task;
            let edit = runner.upsert_pim_item(FIRST, ITEM, kind, fields).await;
            edit.unwrap();
        });
    }));
    device.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), device.queued());
    assert_eq!(device.counts(FIRST).await, (0, 1, 0));
    device.sync_fully(NOW + 5_000 + PAUSE - 1).await;
    assert!(cloud.take_uploads().is_empty());
    device.sync_fully(NOW + 5_000 + PAUSE).await;
    assert_eq!(cloud.take_uploads(), device.queued());
    device.remove();
}

/// The pause starts with the refusal, and not with the cycle that met it.
#[tokio::test]
async fn pause_after_a_long_cycle_is_complete() {
    const LONG: i64 = 20 * 60 * 1000;
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(edit, read_only);
    let runner = device.runner.clone();
    cloud.state().during_next_read = Some(Box::new(move || set_clock(&runner, NOW + LONG)));
    device.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), [edit]);
    let received_at = device.status(FIRST).await.synced_at_ms;

    device.sync_fully(NOW + LONG + 60_000).await;
    assert!(cloud.take_uploads().is_empty());
    device.sync_fully(NOW + LONG + PAUSE).await;
    assert_eq!(cloud.take_uploads(), [edit]);
    assert_eq!(received_at, Some(NOW + LONG));
    device.remove();
}

/// Clocks are corrected by a few seconds all the time. That is no reason to repeat an
/// edit, but a hold must not last for the day that a wrong clock was ahead either.
#[tokio::test]
async fn clock_that_is_set_back_neither_skips_nor_prolongs_the_pause() {
    const DAY: i64 = 24 * 60 * 60 * 1000;
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(edit, read_only);
    device.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), [edit]);

    device.sync_fully(NOW - 5_000).await;
    assert!(cloud.take_uploads().is_empty());

    device.sync_fully(NOW - DAY).await;
    device.sync_fully(NOW - DAY + PAUSE - 1).await;
    assert_eq!(cloud.take_uploads(), [edit]);
    device.sync_fully(NOW - DAY + PAUSE).await;
    assert_eq!(cloud.take_uploads(), [edit]);
    device.remove();
}

/// New edits must not wait for the retry of an old one, however that ends.
#[tokio::test]
async fn failing_retry_does_not_keep_new_edits_from_being_sent() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let held = device.edit(FIRST, ITEM, "Held").await;
    let quota = refusal(429, "quota_exceeded");
    cloud.state().writes.insert(held, quota);
    device.sync_fully(NOW).await;

    cloud.state().writes.insert(held, foreign(503));
    let new = device.edit(FIRST, OTHER_ITEM, "New").await;
    cloud.take_uploads();
    for uploads in [vec![new, held], vec![held]] {
        let reports = device.sync(NOW + PAUSE).await;
        assert_eq!(cloud.take_uploads(), uploads);
        assert_eq!(reasons(&reports), [Some(SyncStopReason::Unavailable)]);
        assert_eq!(device.queued(), [held]);
        assert_eq!(device.counts(FIRST).await, (0, 1, 0));
    }
    device.remove();
}

/// Holds written while the clock was wrong must not last until that date.
#[tokio::test]
async fn retry_does_not_wait_for_a_clock_that_was_ahead() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let quota = refusal(429, "quota_exceeded");
    cloud.state().writes.insert(edit, quota);
    device.sync_fully(NOW + 1000 * PAUSE).await;
    cloud.state().writes.clear();
    device.sync_fully(NOW).await;
    assert!(device.queued().is_empty());
    device.remove();
}

/// The server takes the edit back, but not the one made from it.
#[tokio::test]
async fn child_of_an_accepted_retry_can_be_refused_for_another_reason() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let root = device.edit(FIRST, ITEM, "Root").await;
    let child = device.edit(FIRST, ITEM, "Child").await;
    let grandchild = device.edit(FIRST, ITEM, "Grandchild").await;
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(root, read_only);
    device.sync_fully(NOW).await;
    cloud.take_uploads();

    cloud.state().writes.clear();
    let too_large = refusal(413, "payload_too_large");
    cloud.state().writes.insert(child, too_large);
    device.sync_fully(NOW + PAUSE).await;
    assert_eq!(cloud.take_uploads(), [root, child]);
    assert_eq!(device.queued(), [child, grandchild]);
    let held = device.held().await;
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].operation_id, held[0].dependents), (child, 1));
    assert_eq!(held[0].reason_code, "payload_too_large");
    device.remove();
}

#[tokio::test]
async fn manual_release_sends_at_once() {
    for (status, code) in [(403, "space_read_only"), (403, "device_revoked")] {
        let cloud = Cloud::start();
        let device = cloud.device();
        device.register(FIRST, 1).await;
        device.register(SECOND, 1).await;
        let edit = device.edit(FIRST, ITEM, "Local").await;
        let elsewhere = device.edit(SECOND, ITEM, "Elsewhere").await;
        for operation_id in [edit, elsewhere] {
            let refused = refusal(status, code);
            cloud.state().writes.insert(operation_id, refused);
        }
        device.sync_fully(NOW).await;
        cloud.state().writes.clear();
        cloud.take_uploads();

        device.runner.release_blocked_edits(FIRST).await.unwrap();
        assert_eq!(device.counts(FIRST).await, (1, 0, 0));
        device.sync_fully(NOW).await;
        assert_eq!(cloud.take_uploads(), [edit], "{code}");
        assert_eq!(device.counts(SECOND).await, (0, 1, 0));
        device.remove();
    }
}

/// The rotation replaced the version this edit was made from. The server would take
/// the edit, and the other devices would lose it with the next rotation.
#[tokio::test]
async fn cycle_pulls_with_a_new_key_before_it_sends_an_edit() {
    edit_made_before_the_first_pull_with_a_new_key_waits_for_it(true).await;
}

#[tokio::test]
async fn sending_pulls_with_a_new_key_before_it_sends_an_edit() {
    edit_made_before_the_first_pull_with_a_new_key_waits_for_it(false).await;
}

async fn edit_made_before_the_first_pull_with_a_new_key_waits_for_it(cycle: bool) {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let old = cloud.remote_edit(FIRST, 1, ITEM, None, "Old");
    device.sync_fully(NOW).await;
    assert_eq!(device.status(FIRST).await.synced_at_ms, Some(NOW));

    let new = cloud.remote_edit(FIRST, 1, ITEM, Some(old), "New");
    let projection = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Kamori//EN\r\nBEGIN:VTODO\r\nUID:item\r\nDTSTAMP:20260823T120000Z\r\nSUMMARY:New\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let snapshot = PimSnapshotV2 {
        schema_version: PimSnapshotV2::SCHEMA_VERSION,
        covers_through_space_seq: 2,
        resource_kind: PimResourceKind::Task,
        resource_id: ITEM,
        branches: vec![PimSnapshotBranchV2 {
            projection_resource_id: format!("{ITEM}.ics"),
            head_operation_id: new,
            deleted: false,
            materialized_projection: projection.as_bytes().to_vec(),
        }],
    };
    let plaintext = snapshot.encode().unwrap();
    let kind = EnvelopeKind::Snapshot;
    cloud.remote(FIRST, 2, ITEM, kind, &plaintext, REMOTE_SIGNER);
    device.register(FIRST, 2).await;
    cloud.state().requests.clear();

    let replaced = device.edit(FIRST, ITEM, "Made from the old version").await;
    let independent = device.edit(FIRST, OTHER_ITEM, "Independent").await;
    assert!(cloud.state().requests.is_empty());
    assert_eq!(device.counts(FIRST).await, (2, 0, 0));

    match cycle {
        true => device.sync_fully(NOW + 1).await,
        false => device.send_fully().await,
    }
    assert_eq!(cloud.state().requests[0], ("GET", FIRST));
    assert_eq!(cloud.take_uploads(), [independent]);
    assert_eq!(device.queued(), [replaced]);
    assert_eq!(device.counts(FIRST).await, (0, 0, 1));
    assert_eq!(
        device.titles(FIRST).await,
        ["Independent", "Made from the old version", "New"]
    );

    let next = device.edit(FIRST, OTHER_ITEM, "Next").await;
    device.send_fully().await;
    assert_eq!(cloud.take_uploads(), [next]);
    device.remove();
}

#[tokio::test]
async fn sending_holds_a_refused_edit() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    cloud.state().every_write = Some(refusal(403, "space_read_only"));
    let refused = device.edit(FIRST, ITEM, "Refused").await;
    device.send_fully().await;
    let dependent = device.edit(FIRST, ITEM, "Dependent").await;
    device.send_fully().await;
    assert_eq!(cloud.take_uploads(), [refused]);
    assert_eq!(device.counts(FIRST).await, (0, 2, 0));

    cloud.state().every_write = Some(foreign(503));
    let unsent = device.edit(FIRST, OTHER_ITEM, "Not sent").await;
    device.runner.send_pending().await;
    assert_eq!(cloud.take_uploads(), [unsent]);
    assert_eq!(device.counts(FIRST).await, (1, 2, 0));

    // Only a sync repeats a refused edit, however long ago that was.
    cloud.state().every_write = None;
    execute(&device.runner, "UPDATE outbox_holds SET tried_at_ms = 0");
    let next = device.edit(FIRST, OTHER_ITEM, "Next").await;
    device.send_fully().await;
    assert_eq!(cloud.take_uploads(), [unsent, next]);
    assert_eq!(device.queued(), [refused, dependent]);
    device.remove();
}

/// The server has the edit and the cache does not know it yet.
#[tokio::test]
async fn crash_between_the_answer_and_the_dequeue_is_harmless() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    execute(
        &device.runner,
        "CREATE TRIGGER interrupted BEFORE DELETE ON operation_outbox
         BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
    );
    let reports = device.sync(NOW).await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::Storage)]);
    assert_eq!(cloud.log(FIRST), [edit]);
    assert_eq!(device.queued(), [edit]);
    let status = device.status(FIRST).await;
    assert_eq!(status.stopped, Some(SyncStopReason::Storage));
    // Sending failed, but everything was received before.
    assert_eq!(status.synced_at_ms, Some(NOW));

    // The log would report the edit as well, so the answer has to come first.
    execute(&device.runner, "DROP TRIGGER interrupted");
    cloud.take_uploads();
    device.edit(FIRST, OTHER_ITEM, "Next").await;
    device.send_fully().await;
    assert_eq!(cloud.take_uploads()[0], edit);
    assert!(device.queued().is_empty());
    device.sync_fully(NOW + 1).await;
    assert_eq!(device.titles(FIRST).await, ["Local", "Next"]);
    assert_eq!(cloud.log(FIRST).len(), 2);
    assert_eq!(device.status(FIRST).await.stopped, None);
    device.remove();
}

/// The same for a retry: the edit stays held, or is sent and frees the others.
#[tokio::test]
async fn crash_while_a_retry_is_recorded_is_harmless() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let first = device.edit(FIRST, ITEM, "First").await;
    let second = device.edit(FIRST, OTHER_ITEM, "Second").await;
    for operation_id in [first, second] {
        let quota = refusal(429, "quota_exceeded");
        cloud.state().writes.insert(operation_id, quota);
    }
    device.sync_fully(NOW).await;
    cloud.state().writes.clear();
    cloud.take_uploads();
    execute(
        &device.runner,
        &format!(
            "CREATE TRIGGER interrupted BEFORE DELETE ON outbox_holds
             WHEN OLD.client_op_id = '{second}'
             BEGIN SELECT RAISE(ABORT, 'interrupted'); END;"
        ),
    );
    let reports = device.sync(NOW + PAUSE).await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::Storage)]);
    assert_eq!(device.counts(FIRST).await, (0, 2, 0));
    execute(&device.runner, "DROP TRIGGER interrupted");

    // The log confirms the first edit, so only the second one is left to retry.
    device.sync_fully(NOW + PAUSE).await;
    assert!(device.queued().is_empty());
    assert_eq!(cloud.log(FIRST), [first, second]);
    device.remove();
}

#[tokio::test]
async fn status_survives_a_restart() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.register(SECOND, 1).await;
    device.register(THIRD, 1).await;
    let edit = device.edit(FIRST, ITEM, "Refused").await;
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(edit, read_only);
    device.sync_fully(NOW).await;
    let trashed = refusal(403, "space_trashed");
    cloud.state().reads.insert(SECOND, trashed);
    device.sync(NOW + 1).await;
    let before = device.runner.space_statuses().await.unwrap();
    let held = device.held().await;
    assert_eq!(before.len(), 3);
    assert_eq!(held.len(), 1);
    assert_eq!(before[0].synced_at_ms, Some(NOW + 1));
    assert_eq!(before[0].blocked, 1);
    // A stop does not hide when the space was last complete.
    assert_eq!(before[1].stopped, Some(SyncStopReason::SpaceTrashed));
    assert_eq!(before[1].synced_at_ms, Some(NOW));

    let device = device.restart(&cloud.server.endpoint);
    for space_id in [FIRST, SECOND, THIRD] {
        device.register(space_id, 1).await;
    }
    assert_eq!(device.runner.space_statuses().await.unwrap(), before);
    assert_eq!(device.held().await, held);
    // The space was received with this key, so nothing has to be received again.
    cloud.take_uploads();
    let next = device.edit(THIRD, ITEM, "Next").await;
    device.send_fully().await;
    assert_eq!(cloud.take_uploads(), [next]);
    device.remove();
}

#[tokio::test]
async fn cache_without_a_status_shows_its_queue_and_waits_for_the_first_pull() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let unknown = SpaceStatus {
        space_id: FIRST,
        available: true,
        synced_at_ms: None,
        stopped: None,
        pending: 1,
        blocked: 0,
        waiting_for_keys: 0,
    };
    assert_eq!(device.runner.space_statuses().await.unwrap(), [unknown]);
    assert!(cloud.state().requests.is_empty());
    device.sync_fully(NOW).await;
    let requests = cloud.state().requests[..2].to_vec();
    assert_eq!(requests, [("GET", FIRST), ("POST", edit)]);
    device.remove();
}

#[tokio::test]
async fn edits_of_a_lost_space_stay_listed() {
    let cloud = Cloud::start();
    let device = cloud.device();
    for space_id in [FIRST, SECOND, THIRD] {
        device.register(space_id, 1).await;
    }
    let edit = device.edit(FIRST, ITEM, "Refused").await;
    let read_only = refusal(403, "space_membership_ended");
    cloud.state().writes.insert(edit, read_only);
    device.sync_fully(NOW).await;
    for space_id in [FIRST, SECOND] {
        let space_id = space_id.to_string();
        device
            .runner
            .unregister_collection_key(space_id)
            .await
            .unwrap();
    }

    let check = async |device: &Device| {
        let statuses = device.runner.space_statuses().await.unwrap();
        let lost = statuses.iter().find(|status| !status.available).unwrap();
        assert_eq!((lost.space_id, lost.blocked), (FIRST, 1));
        // The second space has nothing left to show.
        assert!(statuses.iter().all(|status| status.space_id != SECOND));
        let held = device.held().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].title, "Refused");
        statuses.len()
    };
    assert_eq!(check(&device).await, 2);
    let reports = device.sync(NOW + PAUSE).await;
    assert!(reports.keys().eq([&THIRD]));
    let device = device.restart(&cloud.server.endpoint);
    assert_eq!(check(&device).await, 1);
    let discarded = device.runner.discard_blocked_edit(FIRST, edit, None).await;
    assert_eq!(discarded.unwrap(), 1);
    assert!(device.runner.space_statuses().await.unwrap().is_empty());
    device.remove();
}

#[tokio::test]
async fn held_edits_name_what_they_change() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, OTHER_ITEM, "Shopping").await;
    device.sync_fully(NOW).await;
    device.register(FIRST, 2).await;
    let fields = BTreeMap::from([("title".into(), PimValue::Text("Ann, Lee".into()))]);
    let contact = device
        .runner
        .upsert_pim_item(FIRST, REMOTE_ITEM, PimResourceKind::Contact, fields)
        .await
        .unwrap();
    let deletion = device.delete(FIRST, OTHER_ITEM).await;
    let edit = device.edit(FIRST, ITEM, "Before").await;
    device.edit(FIRST, ITEM, "After").await;
    device.delete(FIRST, ITEM).await;
    for operation_id in [contact, deletion, edit] {
        let read_only = refusal(403, "space_read_only");
        cloud.state().writes.insert(operation_id, read_only);
    }
    device.sync_fully(NOW).await;
    let held = device.held().await;
    let held = held.iter().map(|edit| {
        let title = edit.title.as_str();
        (edit.operation_id, title, edit.deletes_item, edit.dependents)
    });
    assert!(held.eq([
        (contact, "Ann, Lee", false, 0),
        (deletion, "Shopping", true, 0),
        (edit, "Before", false, 2),
    ]));
    assert_eq!(device.counts(FIRST).await, (0, 5, 0));

    let discarded = device.runner.discard_blocked_edit(FIRST, edit, None).await;
    assert_eq!(discarded.unwrap(), 3);
    assert_eq!(device.counts(FIRST).await, (0, 2, 0));
    assert!(device.titles(FIRST).await.is_empty());
    let discarded = device
        .runner
        .discard_blocked_edit(FIRST, deletion, None)
        .await;
    assert_eq!(discarded.unwrap(), 1);
    assert_eq!(device.titles(FIRST).await, ["Shopping"]);
    let again = device
        .runner
        .discard_blocked_edit(FIRST, deletion, None)
        .await;
    assert!(again.is_err());
    device.remove();
}

/// Stage 2A could leave an edit in the queue that the server has. It is not lost by
/// discarding, so it is in neither of the two numbers.
#[tokio::test]
async fn discarding_counts_only_edits_the_server_does_not_have() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let root = device.edit(FIRST, ITEM, "Root").await;
    device.edit(FIRST, ITEM, "Child").await;
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(root, read_only);
    device.sync_fully(NOW).await;
    execute(
        &device.runner,
        &format!("UPDATE operation_states SET space_seq = 5 WHERE client_op_id = '{root}'"),
    );
    assert_eq!(device.held().await[0].dependents, 1);
    let discarded = device.runner.discard_blocked_edit(FIRST, root, None).await;
    assert_eq!(discarded.unwrap(), 1);
    assert_eq!(device.titles(FIRST).await, ["Root"]);
    device.remove();
}

pub(crate) fn blocking(runtime: &tokio::runtime::Handle, future: impl Future<Output = ()>) {
    runtime.block_on(future);
}

/// The key arrives after the last page was asked for, so the snapshots of the
/// rotation may be missing.
#[tokio::test]
async fn key_replaced_during_a_cycle_stops_sending() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
    cloud.state().during_next_read = Some(Box::new(move || {
        blocking(&runtime, async {
            let id = FIRST.to_string();
            let key = space_key(2);
            runner.register_collection_key_epoch(id, 2, key).await;
        });
    }));
    device.sync(NOW).await;
    assert!(cloud.take_uploads().is_empty());
    assert_eq!(device.queued(), [edit]);
    device.sync_fully(NOW + 1).await;
    assert_eq!(cloud.take_uploads(), [edit]);
    device.remove();
}

/// A key that arrives in time is used for the pages after it.
#[tokio::test]
async fn key_added_between_two_pages_is_used_at_once() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    for title in ["One", "Two"] {
        cloud.remote_edit(FIRST, 1, Uuid::new_v4(), None, title);
    }
    cloud.remote_edit(FIRST, 2, Uuid::new_v4(), None, "With a new key");
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
    cloud.state().during_next_read = Some(Box::new(move || {
        blocking(&runtime, async {
            let id = FIRST.to_string();
            let key = space_key(2);
            runner.register_collection_key_epoch(id, 2, key).await;
        });
    }));
    device.sync_fully(NOW).await;
    assert_eq!(device.titles(FIRST).await.len(), 4);
    assert_eq!(cloud.take_uploads(), [edit]);
    device.remove();
}

#[tokio::test]
async fn space_removed_during_a_cycle_sends_nothing() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.register(SECOND, 1).await;
    cloud.remote_edit(FIRST, 1, REMOTE_ITEM, None, "Remote");
    let lost = device.edit(FIRST, ITEM, "Lost").await;
    let kept = device.edit(SECOND, ITEM, "Kept").await;
    let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
    cloud.state().during_next_read = Some(Box::new(move || {
        blocking(&runtime, async {
            let id = FIRST.to_string();
            runner.unregister_collection_key(id).await.unwrap();
        });
    }));
    let reports = device.sync(NOW).await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::MissingKey), None]);
    assert_eq!(cloud.take_uploads(), [kept]);
    assert_eq!(device.queued(), [lost]);
    assert!(!device.status(FIRST).await.available);
    device.remove();
}

/// The cycle has emptied the queue and reads the end of the log, so it does not send the
/// edit any more. The pass that the save asks for waits for the cycle and sends it.
#[tokio::test]
async fn edit_made_during_a_cycle_is_sent_once() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let first = device.edit(FIRST, OTHER_ITEM, "First").await;
    let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
    let (saved, is_saved) = std::sync::mpsc::channel();
    let save = move || {
        blocking(&runtime, async {
            let fields = BTreeMap::from([("title".into(), PimValue::Text("Local".into()))]);
            let kind = PimResourceKind::Task;
            let edit = runner.upsert_pim_item(FIRST, ITEM, kind, fields).await;
            let sending = tokio::spawn(runner.send_pending());
            saved.send((edit.unwrap(), sending)).unwrap();
        });
    };
    // The first read comes before the upload and the second one after it.
    let state = cloud.state.clone();
    cloud.state().during_next_read = Some(Box::new(move || {
        state.lock().unwrap().during_next_read = Some(Box::new(save));
    }));
    cloud.take_uploads();
    device.sync_fully(NOW).await;
    let (edit, sending) = is_saved.recv_timeout(Duration::from_secs(5)).unwrap();
    soon(sending).await.unwrap();
    device.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), [first, edit]);
    assert!(device.queued().is_empty());
    device.remove();
}

#[tokio::test]
async fn two_cycles_at_the_same_time_send_every_edit_once() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let refused = device.edit(FIRST, ITEM, "Refused").await;
    let mut edits = vec![refused];
    for item in 0..5 {
        edits.push(
            device
                .edit(FIRST, Uuid::from_u128(0x100 + item), "Edit")
                .await,
        );
    }
    let read_only = refusal(403, "space_read_only");
    cloud.state().writes.insert(refused, read_only);
    tokio::join!(device.sync_fully(NOW), device.sync_fully(NOW));
    assert_eq!(cloud.take_uploads(), edits);
    tokio::join!(
        device.sync_fully(NOW + PAUSE),
        device.sync_fully(NOW + PAUSE)
    );
    assert_eq!(cloud.take_uploads(), [refused]);
    device.remove();
}

/// The rest of the queue does not wait for spaces that have nothing to do with it.
#[tokio::test]
async fn one_space_can_be_synced_alone() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.register(SECOND, 1).await;
    let limited = refusal(429, "rate_limited");
    cloud.state().reads.insert(FIRST, limited);
    device.edit(SECOND, ITEM, "Local").await;
    let report = device.runner.sync_space(SECOND).await;
    assert!(report.stopped.is_none(), "{report:?}");
    assert_eq!(report.applied, 1);
    assert!(device.queued().is_empty());
    assert_eq!(device.status(FIRST).await.stopped, None);

    let report = device.runner.sync_space(THIRD).await;
    let reason = report.stopped.map(|stop| stop.reason);
    assert_eq!(reason, Some(SyncStopReason::MissingKey));
    device.remove();
}

/// Longer than any local work, and far from the 20 seconds that a request may take.
pub(crate) async fn soon<T>(future: impl Future<Output = T>) -> T {
    let limit = Duration::from_secs(5);
    tokio::time::timeout(limit, future).await.expect("too slow")
}

/// For what must not wait for the server at all.
pub(crate) async fn at_once<T>(future: impl Future<Output = T>) -> T {
    let limit = Duration::from_secs(1);
    tokio::time::timeout(limit, future).await.expect("too slow")
}

impl Device {
    /// Sends the queue and expects that no space stops.
    pub(crate) async fn send_fully(&self) {
        for (space_id, report) in self.runner.send_pending().await {
            assert!(report.stopped.is_none(), "{space_id}: {report:?}");
        }
    }

    pub(crate) fn send_in_parallel(
        &self,
    ) -> tokio::task::JoinHandle<BTreeMap<Uuid, SpaceSyncReport>> {
        tokio::spawn(self.runner.send_pending())
    }

    /// The refresh token and the attempt that the cache keeps for the next start.
    fn stored_credentials(&self) -> (Option<String>, bool) {
        let cache = &self.runner.state.cache;
        let read = cache.read(|conn| {
            let token = "SELECT MAX(refresh_token) FROM runtime_credentials";
            let attempt = "SELECT EXISTS(SELECT 1 FROM refresh_rotation_attempt)";
            Ok((
                conn.query_row(token, [], |row| row.get(0))?,
                conn.query_row(attempt, [], |row| row.get(0))?,
            ))
        });
        read.unwrap()
    }
}

/// Nothing is received where nothing waits to be sent.
#[tokio::test]
async fn sending_receives_a_space_only_before_its_first_edit_with_a_key() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.register(SECOND, 1).await;
    device.sync_fully(NOW).await;
    device.register(FIRST, 2).await;
    cloud.remote_edit(FIRST, 2, REMOTE_ITEM, None, "Remote");
    cloud.state().requests.clear();

    device.send_fully().await;
    assert!(cloud.state().requests.is_empty());
    let edit = device.edit(FIRST, ITEM, "Local").await;
    device.send_fully().await;
    let expected = [("GET", FIRST), ("GET", FIRST), ("POST", edit)];
    assert_eq!(cloud.state().requests, expected);
    assert_eq!(device.titles(FIRST).await, ["Local", "Remote"]);

    cloud.state().requests.clear();
    let next = device.edit(FIRST, ITEM, "Next").await;
    device.send_fully().await;
    assert_eq!(cloud.state().requests, [("POST", next)]);
    device.remove();
}

/// A pass that receives nothing could not take the reason back either.
#[tokio::test]
async fn failed_sending_leaves_the_queue_and_the_state_of_the_space() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    cloud.state().every_write = Some(foreign(503));
    let reports = device.runner.send_pending().await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::Unavailable)]);
    assert_eq!(device.queued(), [edit]);
    assert_eq!(device.status(FIRST).await.stopped, None);

    // A failed pull does: the next pass begins with one.
    device.register(FIRST, 2).await;
    let lost = refusal(403, "space_membership_ended");
    cloud.state().reads.insert(FIRST, lost);
    device.runner.send_pending().await;
    let stopped = device.status(FIRST).await.stopped;
    assert_eq!(stopped, Some(SyncStopReason::AccessLost));
    cloud.state().reads.clear();
    cloud.state().every_write = None;
    device.send_fully().await;
    assert_eq!(device.status(FIRST).await.stopped, None);
    assert!(device.queued().is_empty());
    device.remove();
}

#[tokio::test]
async fn sending_rotates_at_most_once_per_call() {
    let cloud = Cloud::start();
    let device = cloud.device();
    for space_id in [FIRST, SECOND] {
        device.register(space_id, 1).await;
    }
    device.sync_fully(NOW).await;
    let first = device.edit(FIRST, ITEM, "First").await;
    let second = device.edit(SECOND, ITEM, "Second").await;
    cloud.allow_refresh();

    // Every access token expires after one upload.
    let uses = AtomicUsize::new(0);
    let state = cloud.state.clone();
    cloud.state().every_write = Some(Arc::new(move || {
        let _ = &state;
        match uses.fetch_add(1, Ordering::SeqCst) {
            0 | 2 => Reply::kamori_error(401, "unauthenticated"),
            1 => Reply::msgpack(
                200,
                &serde_json::json!({"accepted": true, "duplicate": false, "space_seq": 1}),
            ),
            _ => panic!("too many uploads"),
        }
    }));
    let reports = device.runner.send_pending().await;
    let unavailable = Some(SyncStopReason::Unavailable);
    assert_eq!(reasons(&reports), [None, unavailable]);
    assert_eq!(wait_for_another(&reports), [SECOND]);
    assert_eq!(cloud.server.count("/auth/refresh"), 1);
    assert_eq!(cloud.take_uploads(), [first, first, second]);
    assert_eq!(device.queued(), [second]);
    assert_eq!(device.stored_credentials().0.as_deref(), Some("T1"));

    // The next call may rotate again, and the new token is refused at once.
    cloud.state().every_write = Some(refusal(401, "unauthenticated"));
    let reports = device.runner.send_pending().await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::SessionEnded)]);
    assert!(wait_for_another(&reports).is_empty());
    assert_eq!(cloud.server.count("/auth/refresh"), 2);
    assert_eq!(device.queued(), [second]);
    device.remove();
}

/// Other requests are given up at once, and nothing is sent after that.
#[tokio::test]
async fn stopping_gives_up_a_hanging_request_and_ends_sending() {
    // The answer to the key directory, to a page of the log, and to an upload.
    for (held, pulled) in [("/spaces/", false), ("/operations?", false), ("/op", true)] {
        let cloud = Cloud::start();
        let device = cloud.device();
        device.register(FIRST, 1).await;
        device.register(SECOND, 1).await;
        if pulled {
            device.sync_fully(NOW).await;
        }
        device.edit(FIRST, ITEM, "First").await;
        device.edit(SECOND, ITEM, "Second").await;
        let before = device.runner.space_statuses().await.unwrap();
        let gate = cloud.hold(held);
        let sending = device.send_in_parallel();
        gate.arrival().await;
        at_once(device.runner.stop_sending()).await;
        // The pass has ended, and not only been told to.
        assert_eq!(Arc::strong_count(&device.runner.state), 1, "{held}");
        let reports = soon(sending).await.unwrap();
        assert!(reports.values().all(|report| report.send_again), "{held}");
        assert_eq!(reports.len(), 2, "{held}");

        gate.open();
        let requests = cloud.server.requests.lock().unwrap().len();
        device.runner.send_pending().await;
        device.sync(NOW).await;
        device.runner.stop_sending().await;
        assert_eq!(cloud.server.requests.lock().unwrap().len(), requests);
        // We stopped the spaces. That is no reason to show.
        assert_eq!(device.runner.space_statuses().await.unwrap(), before);
        assert_eq!(device.queued().len(), 2, "{held}");
        device.remove();
    }
}

#[tokio::test]
async fn stopping_waits_for_a_rotation_that_was_sent() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Local").await;
    cloud.state().expired_at = Some("/");
    cloud.allow_refresh();
    let gate = cloud.hold("/auth/refresh");
    let sending = device.send_in_parallel();
    gate.arrival().await;
    tokio::join!(device.runner.stop_sending(), async { gate.open() });
    assert_eq!(device.stored_credentials(), (Some("T1".into()), false));
    let token = device.runner.current_refresh_token().await;
    assert_eq!(token.as_deref(), Some("T1"));
    // Nothing that still runs can bring the pair back.
    device.runner.clear_persisted_credentials().await.unwrap();
    soon(sending).await.unwrap();
    assert_eq!(device.stored_credentials(), (None, false));
    assert!(cloud.take_uploads().is_empty());
    device.remove();
}

/// The task that stores a pair goes on when its caller is cancelled.
#[tokio::test]
async fn stopping_waits_for_a_cancelled_caller_that_stores_a_pair() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Local").await;
    cloud.state().expired_at = Some("/");
    cloud.allow_refresh();
    // The cache is busy, so the rotation cannot be stored yet.
    let (cache, gate) = (device.runner.state.cache.clone(), Gate::closed());
    let refresh = cloud.hold("/auth/refresh");
    let sending = device.send_in_parallel();
    refresh.arrival().await;
    let busy = {
        let gate = gate.clone();
        tokio::task::spawn_blocking(move || {
            cache.write(|_| {
                gate.pass();
                Ok(())
            })
        })
    };
    gate.arrival().await;
    refresh.open();
    // The pair is in the hands of the blocking task as soon as nobody can read tokens.
    soon(async {
        let cloud = &device.runner.state.cloud;
        while cloud.tokens_are_free() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    sending.abort();
    assert!(sending.await.unwrap_err().is_cancelled());
    tokio::join!(device.runner.stop_sending(), async { gate.open() });
    busy.await.unwrap().unwrap();
    assert_eq!(device.stored_credentials().0.as_deref(), Some("T1"));
    device.runner.clear_persisted_credentials().await.unwrap();
    assert_eq!(device.stored_credentials(), (None, false));
    device.remove();
}

/// The attempt stays in the cache, so the next runner repeats the same one.
#[tokio::test]
async fn stopping_gives_up_a_hanging_rotation_that_can_be_repeated() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    cloud.state().expired_at = Some("/");
    cloud.allow_refresh();
    let grace = device.runner.state.cloud.rotation_grace.clone();
    *grace.lock().unwrap() = Duration::from_millis(100);
    let gate = cloud.hold("/auth/refresh");
    let sending = device.send_in_parallel();
    gate.arrival().await;
    at_once(device.runner.stop_sending()).await;
    assert_eq!(device.stored_credentials(), (None, true));
    soon(sending).await.unwrap();
    gate.open();

    let device = device.restart(&cloud.server.endpoint);
    device.register(FIRST, 1).await;
    device.send_fully().await;
    assert_eq!(cloud.take_uploads(), [edit]);
    let ids = cloud.state().refresh_ids.clone();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1]);
    device.remove();
}

#[tokio::test]
async fn space_that_gives_no_answer_does_not_keep_the_next_one_from_sending() {
    for cycle in [true, false] {
        let cloud = Cloud::start();
        let mut device = cloud.device();
        device.set_timeout(Duration::from_millis(500));
        device.register(FIRST, 1).await;
        device.register(SECOND, 1).await;
        device.sync_fully(NOW).await;
        let stuck = device.edit(FIRST, ITEM, "Stuck").await;
        let sent = device.edit(SECOND, ITEM, "Sent").await;
        let gate = Gate::closed();
        let held = gate.clone();
        let silence = move || {
            held.pass();
            Reply::kamori_error(500, "too late")
        };
        cloud.state().silent_write = Some((stuck, Arc::new(silence)));
        let reports = match cycle {
            true => device.sync(NOW + 1).await,
            false => device.runner.send_pending().await,
        };
        let unavailable = Some(SyncStopReason::Unavailable);
        assert_eq!(reasons(&reports), [unavailable, None]);
        assert_eq!(device.queued(), [stuck]);
        assert_eq!(cloud.log(SECOND), [sent]);
        let expected = unavailable.filter(|_| cycle);
        assert_eq!(device.status(FIRST).await.stopped, expected);
        gate.open();
        device.remove();
    }
}

/// The connection is lost between receiving and sending.
#[tokio::test]
async fn offline_after_a_complete_pull_keeps_the_edit_for_later() {
    for cycle in [true, false] {
        let cloud = Cloud::start();
        let device = cloud.device();
        device.register(FIRST, 1).await;
        device.register(SECOND, 1).await;
        let first = device.edit(FIRST, ITEM, "First").await;
        let second = device.edit(SECOND, ITEM, "Second").await;
        let (unreachable, attempts) = unreachable_server();
        let moved_to = device.runner.state.cloud.moved_to.clone();
        // The only read of an empty log is also the last request of the pull.
        cloud.state().during_next_read = Some(Box::new(move || {
            *moved_to.lock().unwrap() = Some(unreachable);
        }));
        device.set_clock(NOW);
        let reports = match cycle {
            true => device.sync(NOW).await,
            false => device.runner.send_pending().await,
        };
        assert_eq!(reasons(&reports), [Some(SyncStopReason::Offline); 2]);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(device.queued(), [first, second]);
        assert!(device.held().await.is_empty());
        assert_eq!(device.status(FIRST).await.synced_at_ms, Some(NOW));
        assert_eq!(device.status(SECOND).await.synced_at_ms, None);
        device.remove();
    }
}

/// The spaces whose edits another pass would send.
fn wait_for_another(reports: &BTreeMap<Uuid, SpaceSyncReport>) -> Vec<Uuid> {
    let waiting = reports.iter().filter(|(_, report)| report.send_again);
    waiting.map(|(space_id, _)| *space_id).collect()
}

/// The first space failed for a reason of its own, and the second was interrupted. The
/// next runner can send both.
#[tokio::test]
async fn stopped_pass_asks_for_another_whatever_failed_before() {
    let cloud = Cloud::start();
    let device = cloud.device();
    for space_id in [FIRST, SECOND] {
        device.register(space_id, 1).await;
    }
    device.sync_fully(NOW).await;
    let failed = device.edit(FIRST, ITEM, "First").await;
    let interrupted = device.edit(SECOND, ITEM, "Second").await;
    let gate = Gate::closed();
    cloud.state().writes.insert(failed, foreign(503));
    let held = gate.clone();
    let silence = move || {
        held.pass();
        Reply::kamori_error(500, "too late")
    };
    cloud.state().silent_write = Some((interrupted, Arc::new(silence)));
    let sending = device.send_in_parallel();
    gate.arrival().await;
    at_once(device.runner.stop_sending()).await;
    let reports = soon(sending).await.unwrap();
    gate.open();
    assert_eq!(wait_for_another(&reports), [FIRST, SECOND]);
    assert_eq!(device.queued(), [failed, interrupted]);
    device.remove();
}

/// Nothing is left to do for a pass that was stopped after its last edit, and a pass
/// that the runner no longer begins is not repeated: the same runner would answer again.
#[tokio::test]
async fn stopped_runner_without_a_pass_asks_for_nothing() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Local").await;
    device.runner.stop_sending().await;
    assert!(device.runner.send_pending().await.is_empty());
    device.remove();
}

/// The key arrives after the last page was asked for, or too late for the edits of
/// another device that need it. Nothing else would send the edit before the next save.
#[tokio::test]
async fn key_registered_during_a_pass_asks_for_another() {
    for needed in [false, true] {
        let cloud = Cloud::start();
        let device = cloud.device();
        device.register(FIRST, 1).await;
        let edit = device.edit(FIRST, ITEM, "Local").await;
        if needed {
            cloud.remote_edit(FIRST, 2, REMOTE_ITEM, None, "With the new key");
        }
        let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
        cloud.state().during_next_read = Some(Box::new(move || {
            blocking(&runtime, async {
                let id = FIRST.to_string();
                let key = space_key(2);
                runner.register_collection_key_epoch(id, 2, key).await;
            });
        }));
        let reports = device.runner.send_pending().await;
        assert!(cloud.take_uploads().is_empty());
        assert_eq!(wait_for_another(&reports), [FIRST], "{reports:?}");

        let reports = device.runner.send_pending().await;
        assert_eq!(cloud.take_uploads(), [edit]);
        assert!(wait_for_another(&reports).is_empty());
        device.remove();
    }
}

/// A space whose key is missing for good fails in every pass.
#[tokio::test]
async fn missing_key_asks_for_no_other_pass() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Local").await;
    cloud.remote_edit(FIRST, 2, REMOTE_ITEM, None, "With a key we do not have");
    let reports = device.runner.send_pending().await;
    assert_eq!(reasons(&reports), [Some(SyncStopReason::MissingKey)]);
    assert!(wait_for_another(&reports).is_empty());
    device.remove();
}

const BOB: u128 = 77;

#[tokio::test]
async fn another_account_sees_and_deletes_nothing_of_the_first_ones_edits() {
    let cloud = Cloud::start();
    let device = cloud.device();
    for space_id in [FIRST, SECOND] {
        device.register(space_id, 1).await;
    }
    let blocked = device.edit(FIRST, ITEM, "Alice's secret").await;
    cloud
        .state()
        .writes
        .insert(blocked, refusal(403, "space_read_only"));
    device.sync_fully(NOW).await;
    device.edit(SECOND, ITEM, "Alice's queue").await;
    let queue = device.queued();
    let alice = (
        device.runner.space_statuses().await.unwrap(),
        device.held().await,
    );
    assert_eq!(alice.1.len(), 1);

    let bob = device.restart_as(&cloud.server.endpoint, BOB);
    // Bob has no key for either space: no row, no title, no count.
    assert!(bob.runner.space_statuses().await.unwrap().is_empty());
    assert!(bob.held().await.is_empty());
    // A space that Bob shares shows nothing of Alice's edits either.
    bob.register(FIRST, 1).await;
    bob.register(SECOND, 1).await;
    // Neither of Alice's edits is counted for Bob, blocked or waiting.
    assert_eq!(bob.counts(FIRST).await, (0, 0, 0));
    assert_eq!(bob.counts(SECOND).await, (0, 0, 0));
    assert!(bob.held().await.is_empty());
    assert!(
        bob.runner
            .discard_blocked_edit(FIRST, blocked, None)
            .await
            .is_err()
    );
    bob.runner.release_blocked_edits(FIRST).await.unwrap();
    assert_eq!(bob.queued(), queue);

    let alice_again = bob.restart_as(&cloud.server.endpoint, 44);
    alice_again.register(FIRST, 1).await;
    alice_again.register(SECOND, 1).await;
    assert_eq!(alice_again.held().await, alice.1);
    assert_eq!(alice_again.runner.space_statuses().await.unwrap(), alice.0);
    alice_again.remove();
}

#[tokio::test]
async fn a_runner_without_a_device_sees_no_edits_and_no_lost_spaces() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Refused").await;
    cloud
        .state()
        .writes
        .insert(edit, refusal(403, "space_read_only"));
    device.sync_fully(NOW).await;
    device
        .runner
        .unregister_collection_key(FIRST.to_string())
        .await
        .unwrap();
    let Device { runner, path } = device;
    drop(runner);
    let bare = LocalBridgeConfig::new(path.clone(), cloud.server.endpoint.clone(), "A0")
        .with_sqlite_key(super::durability_tests::KEY);
    let runner = LocalBridgeRunner::new(bare).unwrap();
    assert!(runner.space_statuses().await.unwrap().is_empty());
    assert!(runner.held_edits().await.unwrap().is_empty());
    remove_cache(runner, path);
}

#[tokio::test]
async fn release_of_a_space_without_a_key_is_refused_and_changes_nothing() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Refused").await;
    cloud
        .state()
        .writes
        .insert(edit, refusal(403, "space_membership_ended"));
    device.sync_fully(NOW).await;
    device
        .runner
        .unregister_collection_key(FIRST.to_string())
        .await
        .unwrap();
    let before = device.held().await;

    assert!(device.runner.release_blocked_edits(FIRST).await.is_err());
    assert_eq!(device.held().await, before);
    assert_eq!(device.counts(FIRST).await, (0, 1, 0));
    device.remove();
}

#[tokio::test]
async fn offline_edit_of_a_space_that_left_the_list_is_held_and_can_come_back() {
    let cloud = Cloud::start();
    let device = cloud.device();
    for space_id in [FIRST, SECOND] {
        device.register(space_id, 1).await;
    }
    let lost = device.edit(FIRST, ITEM, "Offline").await;
    let child = device.edit(FIRST, ITEM, "Offline again").await;
    let kept = device.edit(SECOND, ITEM, "Listed").await;
    for space_id in [FIRST] {
        device
            .runner
            .unregister_collection_key(space_id.to_string())
            .await
            .unwrap();
    }
    // The listed space is not touched, even if its key is missing.
    device
        .runner
        .hold_edits_of_missing_spaces(&BTreeSet::from([SECOND]))
        .await
        .unwrap();
    device
        .runner
        .hold_edits_of_missing_spaces(&BTreeSet::from([SECOND]))
        .await
        .unwrap();

    let held = device.held().await;
    assert_eq!(held.len(), 1);
    let edit = &held[0];
    assert_eq!((edit.operation_id, edit.state), (lost, HoldState::Blocked));
    assert_eq!(
        (edit.reason_code.as_str(), edit.dependents),
        ("forbidden", 1)
    );
    let status = device.status(FIRST).await;
    assert_eq!((status.available, status.blocked), (false, 2));
    assert_eq!(device.counts(SECOND).await, (1, 0, 0));

    // The space comes back: the automatic retry sends the chain at once.
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), [lost, child, kept]);
    device.remove();
}

#[tokio::test]
async fn offline_edit_of_a_space_that_left_the_list_can_be_deleted() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let lost = device.edit(FIRST, ITEM, "Offline").await;
    device
        .runner
        .unregister_collection_key(FIRST.to_string())
        .await
        .unwrap();
    device
        .runner
        .hold_edits_of_missing_spaces(&BTreeSet::new())
        .await
        .unwrap();
    assert_eq!(
        device
            .runner
            .discard_blocked_edit(FIRST, lost, None)
            .await
            .unwrap(),
        1
    );
    assert!(device.runner.space_statuses().await.unwrap().is_empty());
    device.remove();
}

#[tokio::test]
async fn a_fresh_session_clears_only_the_ended_session() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.register(SECOND, 1).await;
    for (space_id, reason) in [
        (FIRST, SyncStopReason::SessionEnded),
        (SECOND, SyncStopReason::MissingKey),
    ] {
        let stop = SyncStop {
            reason,
            message: String::new(),
            server_busy: false,
        };
        device.runner.state.store_stop(space_id, &stop).await;
    }
    let key = super::durability_tests::KEY;
    RefreshCredentialStore::start_session(
        &device.path,
        key,
        &cloud.server.endpoint,
        "alice",
        "A1",
        "T1",
    )
    .unwrap();
    assert_eq!(device.status(FIRST).await.stopped, None);
    assert_eq!(
        device.status(SECOND).await.stopped,
        Some(SyncStopReason::MissingKey)
    );
    device.remove();
}

#[tokio::test]
async fn holding_the_edits_of_lost_spaces_does_not_wait_for_sending() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let root = device.edit(FIRST, ITEM, "In flight").await;
    device.edit(FIRST, ITEM, "Made from it").await;
    let gate = cloud.hold("/operations");
    let sending = device.send_in_parallel();
    gate.arrival().await;
    device
        .runner
        .unregister_collection_key(FIRST.to_string())
        .await
        .unwrap();

    // The upload is in flight, and the hold does not wait for it.
    let none = BTreeSet::new();
    at_once(device.runner.hold_edits_of_missing_spaces(&none))
        .await
        .unwrap();
    let held = device.held().await;
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].operation_id, held[0].dependents), (root, 1));

    // The server took it meanwhile: it leaves the queue, and with it the hold of the
    // chain. Only the edit made from it is left, and it is free.
    gate.open();
    soon(sending).await.unwrap();
    assert!(cloud.take_uploads().starts_with(&[root]));
    assert!(device.held().await.is_empty());
    assert_eq!(device.status(FIRST).await.blocked, 0);
    device.remove();
}

#[tokio::test]
async fn pending_edits_are_counted_without_decoding_them() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device
        .runner
        .state
        .cache
        .write(|tx| {
            let mut insert = tx.prepare(
                "INSERT INTO operation_outbox (space_id, client_op_id, envelope, created_at_ms, queue_order)
                 VALUES (?1, ?2, ?3, 0, ?4)",
            )?;
            for number in 0..10_000_i64 {
                let id = Uuid::from_u128(1_000 + number as u128).to_string();
                // Not an envelope: whoever decodes it fails.
                insert.execute(rusqlite::params![FIRST.to_string(), id, [0xc1_u8], number])?;
                tx.execute(
                    "INSERT INTO outbox_authors (space_id, client_op_id, author_device_id)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![FIRST.to_string(), id, Uuid::from_u128(44).to_string()],
                )?;
            }
            Ok(())
        })
        .unwrap();

    assert_eq!(device.counts(FIRST).await, (10_000, 0, 0));
    device.remove();
}

#[tokio::test]
async fn an_edit_of_another_account_in_the_chain_keeps_the_discard_from_deleting_it() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let root = device.edit(FIRST, ITEM, "Alice's").await;
    cloud
        .state()
        .writes
        .insert(root, refusal(403, "space_read_only"));
    device.sync_fully(NOW).await;
    let bob = device.restart_as(&cloud.server.endpoint, BOB);
    bob.register(FIRST, 1).await;
    // Bob changes the item that Alice's refused edit made, and his edit joins its chain.
    bob.edit(FIRST, ITEM, "Bob's").await;
    let queue = bob.queued();
    let alice = bob.restart_as(&cloud.server.endpoint, 44);
    alice.register(FIRST, 1).await;
    assert_eq!(alice.held().await[0].dependents, 1);

    assert!(
        alice
            .runner
            .discard_blocked_edit(FIRST, root, None)
            .await
            .is_err()
    );
    assert_eq!(alice.queued(), queue);
    assert_eq!(alice.held().await.len(), 1);
    alice.remove();
}

#[tokio::test]
async fn shared_phone_does_not_send_the_other_accounts_edits() {
    let cloud = Cloud::start();
    let alice = cloud.device();
    alice.register(FIRST, 1).await;
    alice.sync_fully(NOW).await;
    let alices = alice.edit(FIRST, ITEM, "Alice's").await;
    cloud.take_uploads();

    let bob = alice.restart_as(&cloud.server.endpoint, BOB);
    bob.register(FIRST, 1).await;
    let bobs = bob.edit(FIRST, OTHER_ITEM, "Bob's").await;
    bob.sync_fully(NOW).await;
    // The server never gets Alice's edit, and it is not Bob's to count or to hold.
    assert_eq!(cloud.take_uploads(), [bobs]);
    assert_eq!(cloud.log(FIRST), [bobs]);
    assert_eq!(bob.queued(), [alices]);
    assert_eq!(bob.counts(FIRST).await, (0, 0, 0));

    // It waits for its author.
    let alice = bob.restart_as(&cloud.server.endpoint, 44);
    alice.register(FIRST, 1).await;
    assert_eq!(alice.counts(FIRST).await, (1, 0, 0));
    alice.sync_fully(NOW).await;
    assert_eq!(cloud.take_uploads(), [alices]);
    assert!(alice.queued().is_empty());
    alice.remove();
}

#[tokio::test]
async fn nothing_is_sendable_without_a_device_identity() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    cloud.take_uploads();
    let Device { runner, path } = device;
    drop(runner);
    let mut bare = config(path.clone(), &cloud.server.endpoint, "T0");
    bare.device_identity = None;
    let device = Device {
        runner: LocalBridgeRunner::new(bare).unwrap(),
        path,
    };
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    device.runner.send_pending().await;
    assert!(cloud.take_uploads().is_empty());
    assert_eq!(device.queued(), [edit]);
    assert_eq!(device.counts(FIRST).await, (0, 0, 0));
    device.remove();
}

#[tokio::test]
async fn pending_counts_only_own_edits() {
    let cloud = Cloud::start();
    let alice = cloud.device();
    alice.register(FIRST, 1).await;
    alice.edit(FIRST, ITEM, "Alice's").await;
    assert_eq!(alice.counts(FIRST).await, (1, 0, 0));

    let bob = alice.restart_as(&cloud.server.endpoint, BOB);
    bob.register(FIRST, 1).await;
    assert_eq!(bob.counts(FIRST).await, (0, 0, 0));
    bob.edit(FIRST, OTHER_ITEM, "Bob's").await;
    bob.edit(FIRST, REMOTE_ITEM, "Bob's too").await;
    assert_eq!(bob.counts(FIRST).await, (2, 0, 0));
    bob.remove();
}

pub(crate) fn tokenless(path: PathBuf, endpoint: &str, refresh: Option<&str>) -> LocalBridgeConfig {
    let config = LocalBridgeConfig::new(path, endpoint, "")
        .with_sqlite_key(durability_tests::KEY)
        .with_device_identity(LocalDeviceIdentity {
            device_id: Uuid::from_u128(44),
            signing_private_key: [7; 32],
        });
    match refresh {
        Some(token) => config.with_refresh_token(token),
        None => config,
    }
}

#[tokio::test]
async fn runner_without_an_access_token_refreshes_on_the_first_request() {
    let cloud = Cloud::start();
    cloud.allow_refresh();
    let path = std::env::temp_dir().join(format!("kamori-sync-{}.sqlite3", Uuid::new_v4()));
    let runner =
        LocalBridgeRunner::new(tokenless(path.clone(), &cloud.server.endpoint, Some("T0")))
            .unwrap();
    let device = Device { runner, path };
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let seen = cloud.state().seen.clone();
    assert_eq!(seen[0], ("/auth/refresh".to_string(), None));
    assert!(seen.len() > 1);
    for (path, bearer) in &seen[1..] {
        assert_eq!(bearer.as_deref(), Some("A1"), "{path}");
    }
    assert_eq!(cloud.server.count("/auth/refresh"), 1);
    assert_eq!(device.stored_credentials().0.as_deref(), Some("T1"));
    // The cache keeps the pair, so a start without an access token needs no own one.
    let Device { runner, path } = device;
    drop(runner);
    let config = tokenless(path.clone(), &cloud.server.endpoint, Some("T0"));
    let runner = LocalBridgeRunner::new(config).unwrap();
    assert_eq!(runner.current_access_token().await, "A1");
    remove_cache(runner, path);
}

#[test]
fn runner_without_any_token_is_refused() {
    let path = std::env::temp_dir().join(format!("kamori-sync-{}.sqlite3", Uuid::new_v4()));
    let refused = LocalBridgeRunner::new(tokenless(path.clone(), "http://127.0.0.1:1", None));
    assert!(refused.is_err());
    let config = tokenless(path.clone(), "http://127.0.0.1:1", Some(""));
    assert!(LocalBridgeRunner::new(config).is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn codes_are_stable() {
    let reasons = [
        (SyncStopReason::Offline, "offline"),
        (SyncStopReason::RateLimited, "rate_limited"),
        (SyncStopReason::Unavailable, "unavailable"),
        (SyncStopReason::SessionEnded, "session_ended"),
        (SyncStopReason::AccessRefused, "access_refused"),
        (SyncStopReason::AccessLost, "access_lost"),
        (SyncStopReason::SpaceTrashed, "space_trashed"),
        (SyncStopReason::MissingKey, "missing_key"),
        (SyncStopReason::InvalidHistory, "invalid_history"),
        (SyncStopReason::Storage, "storage"),
    ];
    for (reason, code) in reasons {
        assert_eq!(reason.code(), code);
    }
    assert_eq!(HoldState::Blocked.code(), "blocked");
    assert_eq!(HoldState::WaitingForKeys.code(), "waiting_for_keys");
    let refused = CloudError::Refused {
        status: 403,
        code: "space_read_only".into(),
    };
    let errors = [
        (CloudError::Offline, "offline"),
        (CloudError::Unavailable, "unavailable"),
        (CloudError::RateLimited, "rate_limited"),
        (CloudError::SessionEnded, "session_ended"),
        (CloudError::AccessRefused, "access_refused"),
        (refused, "space_read_only"),
    ];
    for (error, code) in errors {
        assert_eq!(error.code(), code);
    }
}

// --- The soft limit of a space's log ------------------------------------------------

/// What a member is told about a space's log: its numbers and the state of the owner's
/// account, without the account's numbers.
fn usage(used: u64, soft: u64, account_state: &str) -> serde_json::Value {
    serde_json::json!({
        "space_used_bytes": used,
        "space_soft_limit_bytes": soft,
        "space_hard_limit_bytes": soft.saturating_add(soft / 9),
        "account_state": account_state,
    })
}

/// What the owner is told: the account's numbers as well.
fn owner_usage(used: u64, soft: u64, account_state: &str) -> serde_json::Value {
    let mut usage = usage(used, soft, account_state);
    usage["account_used_bytes"] = 1_800.into();
    usage["account_soft_limit_bytes"] = 1_800.into();
    usage["account_hard_limit_bytes"] = 2_000.into();
    usage
}

impl Cloud {
    /// From now on the answers of `/operations` say this of the space's log.
    fn report(&self, space_id: Uuid, usage: serde_json::Value) {
        self.state().storage.insert(space_id, usage);
    }
}

impl Device {
    async fn try_edit(&self, space_id: Uuid, item: Uuid, title: &str) -> Result<Uuid> {
        let fields = BTreeMap::from([("title".into(), PimValue::Text(title.into()))]);
        self.runner
            .upsert_pim_item(space_id, item, PimResourceKind::Task, fields)
            .await
    }
}

fn code(error: &anyhow::Error) -> String {
    error_code(error).expect("the refusal has a code").code
}

fn titled(title: &str) -> BTreeMap<String, PimValue> {
    BTreeMap::from([("title".into(), PimValue::Text(title.into()))])
}

#[tokio::test]
async fn a_create_over_the_soft_limit_is_refused() {
    let cloud = Cloud::start();
    let device = cloud.device();
    for space_id in [FIRST, SECOND, THIRD] {
        device.register(space_id, 1).await;
    }
    cloud.report(FIRST, usage(900, 900, "ok"));
    cloud.report(SECOND, usage(899, 900, "ok"));
    device.sync_fully(NOW).await;

    let refused = device.try_edit(FIRST, ITEM, "Over").await.unwrap_err();
    assert_eq!(code(&refused), "space_full");
    // The phone reads only the outermost layer of an error.
    assert!(refused.to_string().starts_with("space_full:"), "{refused}");
    // Below the limit, and without any answer about the space, a save goes on.
    device.try_edit(SECOND, ITEM, "Below").await.unwrap();
    device.try_edit(THIRD, ITEM, "Unknown").await.unwrap();
    assert_eq!(device.titles(FIRST).await, Vec::<String>::new());
    device.remove();
}

#[tokio::test]
async fn an_edit_over_the_soft_limit_is_refused() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    cloud.report(FIRST, usage(0, 900, "ok"));
    let saved = device
        .runner
        .upsert_pim_branch_as(
            FIRST,
            ITEM,
            None,
            None,
            PimResourceKind::Task,
            titled("Before"),
            Uuid::new_v4(),
        )
        .await
        .unwrap();
    device.sync_fully(NOW).await;
    cloud.report(FIRST, usage(900, 900, "ok"));
    device.sync_fully(NOW).await;

    let edit = |title: &str, client_op_id| {
        device.runner.upsert_pim_branch_as(
            FIRST,
            ITEM,
            Some(saved.projection_id.clone()),
            Some(saved.operation_id),
            PimResourceKind::Task,
            titled(title),
            client_op_id,
        )
    };
    let refused = edit("After", Uuid::new_v4()).await.unwrap_err();
    assert_eq!(code(&refused), "space_full");
    assert_eq!(device.titles(FIRST).await, ["Before"]);
    // A repeat of the save made before the limit is answered as the first time.
    let repeated = device
        .runner
        .upsert_pim_branch_as(
            FIRST,
            ITEM,
            None,
            None,
            PimResourceKind::Task,
            titled("Before"),
            saved.operation_id,
        )
        .await
        .unwrap();
    assert_eq!(repeated, saved);
    assert!(device.queued().is_empty());
    device.remove();
}

#[tokio::test]
async fn a_deletion_over_the_soft_limit_is_accepted() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Doomed").await;
    device.sync_fully(NOW).await;
    cloud.report(FIRST, usage(900, 900, "ok"));
    device.sync_fully(NOW).await;

    let deletion = device.delete(FIRST, ITEM).await;
    assert_eq!(device.queued(), [deletion]);
    device.sync_fully(NOW).await;
    assert_eq!(cloud.log(FIRST).last(), Some(&deletion));
    assert!(device.queued().is_empty());
    // Bringing it back creates it again.
    let deleted = device.runner.list_deleted_pim_items(FIRST).await.unwrap();
    assert!(deleted[0].restorable);
    let refused = device
        .runner
        .restore_pim_item_as(FIRST, deleted[0].tombstone_operation_id, Uuid::new_v4())
        .await
        .unwrap_err();
    assert_eq!(code(&refused), "space_full");
    assert!(device.queued().is_empty());
    device.remove();
}

#[tokio::test]
async fn an_owner_account_over_the_soft_limit_refuses_writes() {
    for (account_state, usage) in [
        ("soft", owner_usage(0, 900, "soft")),
        ("hard", usage(0, 900, "hard")),
        // The space is full as well, but a new space would not help.
        ("both", usage(900, 900, "soft")),
    ] {
        let cloud = Cloud::start();
        let device = cloud.device();
        device.register(FIRST, 1).await;
        device.edit(FIRST, ITEM, "Kept").await;
        device.sync_fully(NOW).await;
        cloud.report(FIRST, usage);
        device.sync_fully(NOW).await;

        let refused = device.try_edit(FIRST, OTHER_ITEM, "New").await.unwrap_err();
        assert_eq!(code(&refused), "owner_storage_full", "{account_state}");
        assert!(
            refused.to_string().starts_with("owner_storage_full:"),
            "{refused}"
        );
        let refused = device.try_edit(FIRST, ITEM, "Changed").await.unwrap_err();
        assert_eq!(code(&refused), "owner_storage_full", "{account_state}");
        let deletion = device.delete(FIRST, ITEM).await;
        assert_eq!(device.queued(), [deletion], "{account_state}");
        device.remove();
    }
}

#[tokio::test]
async fn the_soft_limit_follows_the_latest_answer() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    cloud.report(FIRST, usage(900, 900, "ok"));
    device.sync_fully(NOW).await;
    assert_eq!(
        code(&device.try_edit(FIRST, ITEM, "Refused").await.unwrap_err()),
        "space_full"
    );

    // The owner of the server raised the limit: the next read says so.
    cloud.report(FIRST, usage(900, 1_800, "ok"));
    device.sync_fully(NOW).await;
    device.try_edit(FIRST, ITEM, "Allowed").await.unwrap();

    // The answer to an upload says it as well.
    cloud.report(FIRST, usage(1_800, 1_800, "ok"));
    device.runner.send_pending().await;
    assert!(device.queued().is_empty());
    assert_eq!(
        code(&device.try_edit(FIRST, ITEM, "Refused").await.unwrap_err()),
        "space_full"
    );

    let storage = device.runner.space_storage(FIRST).await.unwrap().unwrap();
    assert_eq!((storage.space_used, storage.space_soft), (1_800, 1_800));
    assert_eq!(storage.account_state, "ok");
    assert_eq!(storage.updated_at_ms, NOW);
    assert_eq!(device.runner.space_storage(SECOND).await.unwrap(), None);

    // The newest answer counts even if the device's clock was set back meanwhile.
    cloud.report(FIRST, usage(1_800, 3_600, "ok"));
    device.sync_fully(NOW - 86_400_000).await;
    device.try_edit(FIRST, ITEM, "Allowed again").await.unwrap();
    let storage = device.runner.space_storage(FIRST).await.unwrap().unwrap();
    assert_eq!(storage.space_soft, 3_600);
    assert_eq!(storage.updated_at_ms, NOW - 86_400_000);
    device.remove();
}

#[tokio::test]
async fn a_soft_limit_beyond_what_sqlite_holds_is_kept() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    // A server without a practical limit.
    cloud.report(FIRST, usage(1_000, u64::MAX, "ok"));
    device.sync_fully(NOW).await;
    device.try_edit(FIRST, ITEM, "Allowed").await.unwrap();
    device.sync_fully(NOW).await;
    let storage = device.runner.space_storage(FIRST).await.unwrap().unwrap();
    assert_eq!(storage.space_used, 1_000);
    assert_eq!(storage.space_soft, i64::MAX as u64);
    device.remove();
}

#[tokio::test]
async fn a_refused_create_writes_nothing() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Before").await;
    device.sync_fully(NOW).await;
    cloud.report(FIRST, usage(900, 900, "ok"));
    device.sync_fully(NOW).await;
    let revision = dav::test_support::latest_dav_revision(
        &device.runner.state,
        DavResourceKind::Calendar,
        FIRST.to_string(),
    )
    .await;

    device
        .try_edit(FIRST, OTHER_ITEM, "Refused")
        .await
        .unwrap_err();
    assert!(device.queued().is_empty());
    assert_eq!(device.counts(FIRST).await, (0, 0, 0));
    assert_eq!(device.titles(FIRST).await, ["Before"]);
    let branches = device
        .runner
        .list_materialized_pim_branches(FIRST)
        .await
        .unwrap();
    assert_eq!(branches.len(), 1);
    let after = dav::test_support::latest_dav_revision(
        &device.runner.state,
        DavResourceKind::Calendar,
        FIRST.to_string(),
    )
    .await;
    assert_eq!(after, revision);
    device.remove();
}

#[tokio::test]
async fn unsent_edits_count_toward_the_soft_limit() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    cloud.report(FIRST, usage(899, 900, "ok"));
    // Nothing reaches the server from now on.
    cloud.state().every_write = Some(foreign(503));
    device.sync_fully(NOW).await;

    // The log has room for one more byte, and nothing waits.
    let waiting = device.try_edit(FIRST, ITEM, "Waits").await.unwrap();
    device.sync(NOW).await;
    assert_eq!(device.queued(), [waiting]);
    // The edit that waits takes that room.
    let refused = device
        .try_edit(FIRST, OTHER_ITEM, "Too many")
        .await
        .unwrap_err();
    assert_eq!(code(&refused), "space_full");
    assert_eq!(device.queued(), [waiting]);
    device.remove();
}

/// A removal the server had no room for: the epoch changes, no snapshot enters the
/// log, and the new epoch's state starts at the end of the old log. Every device that
/// takes the new key registers it from there, as the rotating one and provisioning do.
async fn take_the_key_of_a_removal_without_snapshots(device: &Device, base: u64) {
    device
        .runner
        .register_collection_key_epoch_from(FIRST.to_string(), 2, space_key(2), base)
        .await
        .unwrap();
}

#[tokio::test]
async fn devices_online_through_it_keep_every_item_readable_and_editable() {
    let cloud = Cloud::start();
    let (rotating, other) = (cloud.device(), cloud.device());
    for device in [&rotating, &other] {
        device.register(FIRST, 1).await;
    }
    rotating.edit(FIRST, ITEM, "Mine").await;
    rotating.sync_fully(NOW).await;
    cloud.remote_edit(FIRST, 1, REMOTE_ITEM, None, "Theirs");
    for device in [&rotating, &other] {
        device.sync_fully(NOW).await;
    }

    let base = cloud.log(FIRST).len() as u64;
    for device in [&rotating, &other] {
        take_the_key_of_a_removal_without_snapshots(device, base).await;
        device.sync_fully(NOW).await;
        assert_eq!(device.titles(FIRST).await, ["Mine", "Theirs"]);
    }

    // An item from before the removal is changed under the new key and read elsewhere.
    other.edit(FIRST, ITEM, "Mine edited").await;
    other.sync_fully(NOW).await;
    rotating.sync_fully(NOW).await;
    assert_eq!(rotating.titles(FIRST).await, ["Mine edited", "Theirs"]);
    let state = cloud.state();
    let last = state.log[&FIRST].last().unwrap();
    assert_eq!(last.envelope.key_epoch, 2);
    drop(state);
    rotating.remove();
    other.remove();
}

#[tokio::test]
async fn a_device_offline_through_it_keeps_its_local_items() {
    let cloud = Cloud::start();
    let (online, offline) = (cloud.device(), cloud.device());
    for device in [&online, &offline] {
        device.register(FIRST, 1).await;
    }
    cloud.remote_edit(FIRST, 1, REMOTE_ITEM, None, "Before");
    for device in [&online, &offline] {
        device.sync_fully(NOW).await;
    }
    // Made without a network, so not sent when the removal happens.
    let unsent = offline.edit(FIRST, ITEM, "Offline").await;

    let base = cloud.log(FIRST).len() as u64;
    take_the_key_of_a_removal_without_snapshots(&online, base).await;
    online.edit(FIRST, OTHER_ITEM, "After").await;
    online.sync_fully(NOW).await;

    // Back online, the device gets the new key from the rotation on, as provisioning
    // gives it: what it had stays, and its own edit is still there.
    take_the_key_of_a_removal_without_snapshots(&offline, base).await;
    offline.sync(NOW).await;
    assert_eq!(offline.titles(FIRST).await, ["After", "Before", "Offline"]);
    let log = cloud.log(FIRST);
    assert!(
        offline.queued().contains(&unsent) || log.contains(&unsent),
        "the offline edit is neither queued nor sent"
    );
    online.remove();
    offline.remove();
}

/// Remote edits in a space, one stream each.
fn remote_edits(cloud: &Cloud, space_id: Uuid, count: u128) -> Vec<Uuid> {
    (0..count)
        .map(|n| cloud.remote_edit(space_id, 1, Uuid::from_u128(0x500 + n), None, "Remote"))
        .collect()
}

#[tokio::test]
async fn the_core_asks_for_the_servers_page_limit() {
    let cloud = Cloud::start();
    remote_edits(&cloud, FIRST, 5);
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let limits = cloud.state().limits.clone();
    assert!(limits.len() > 1, "{limits:?}");
    assert!(limits.iter().all(|limit| *limit == 200), "{limits:?}");
    device.remove();
}

#[tokio::test]
async fn a_cut_read_is_retried_with_half_the_limit() {
    let cloud = Cloud::start();
    remote_edits(&cloud, FIRST, 2);
    cloud.state().cut_reads = 3;
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let reports = device.sync(NOW).await;
    assert!(reports[&FIRST].stopped.is_none(), "{reports:?}");
    assert_eq!(reports[&FIRST].applied, 2);
    assert_eq!(cloud.state().limits[..4], [200, 100, 50, 25]);

    // Three times in a pass: the fourth cut ends it, and the next pass goes on halving.
    remote_edits(&cloud, FIRST, 1);
    cloud.state().limits.clear();
    cloud.state().cut_reads = 4;
    let reports = device.sync(NOW).await;
    let stop = reports[&FIRST].stopped.clone().expect("the pass stopped");
    assert_eq!(stop.reason, SyncStopReason::Unavailable);
    // The first pass ended at 25 and grew back once, to 50: its last page was empty,
    // which says nothing about the link.
    assert_eq!(cloud.state().limits, [50, 25, 12, 6]);
    device.sync_fully(NOW).await;
    assert_eq!(cloud.state().limits[4], 3);
    device.remove();
}

#[tokio::test]
async fn the_page_limit_grows_back_after_a_full_page() {
    let cloud = Cloud::start();
    remote_edits(&cloud, FIRST, 8);
    cloud.state().cut_reads = 3;
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    assert_eq!(
        cloud.state().limits,
        [200, 100, 50, 25, 50, 100, 200, 200],
        "one bad minute does not leave the run at small pages"
    );
    device.remove();
}

#[tokio::test]
async fn a_cut_single_row_stops_with_read_too_slow_and_keeps_edits() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    let remote = remote_edits(&cloud, FIRST, 2);
    let mine = device.edit(FIRST, ITEM, "Mine").await;
    cloud.state().limits.clear();
    cloud.state().cut_reads = usize::MAX;

    let first = device.sync(NOW).await[&FIRST].stopped.clone().unwrap();
    assert_eq!(first.reason, SyncStopReason::Unavailable);
    let second = device.sync(NOW).await[&FIRST].stopped.clone().unwrap();
    assert_eq!(second.reason, SyncStopReason::ReadTooSlow, "{second:?}");
    assert_eq!(second.reason.code(), "read_too_slow");
    assert_eq!(cloud.state().limits, [200, 100, 50, 25, 12, 6, 3, 1]);
    // Stored like any stop, and nothing local is gone: the edit still waits.
    let status = device.status(FIRST).await;
    assert_eq!(status.stopped, Some(SyncStopReason::ReadTooSlow));
    assert_eq!(status.pending, 1);
    assert_eq!(device.queued(), [mine]);
    assert!(cloud.take_uploads().is_empty());

    // On a better link the same pass goes on from where it was.
    cloud.state().cut_reads = 0;
    let reports = device.sync(NOW).await;
    assert!(reports[&FIRST].stopped.is_none(), "{reports:?}");
    // Both remote edits, which the cut reads had not moved past, and the own one back.
    assert_eq!(reports[&FIRST].applied, remote.len() as u64 + 1);
    assert_eq!(cloud.take_uploads(), [mine]);
    assert_eq!(device.status(FIRST).await.stopped, None);
    device.remove();
}

/// A space whose reads are always cut does not shrink the pages of the others, and
/// they do not grow its pages back: it reaches `read_too_slow` in its second pass.
#[tokio::test]
async fn one_slow_space_keeps_its_own_page_limit() {
    let stuck = Uuid::from_u128(0x5106);
    let healthy = (0..5)
        .map(|n| Uuid::from_u128(0x6000 + n))
        .collect::<Vec<_>>();
    let cloud = Cloud::start();
    remote_edits(&cloud, stuck, 2);
    for space_id in &healthy {
        remote_edits(&cloud, *space_id, 3);
    }
    let device = cloud.device();
    device.register(stuck, 1).await;
    for space_id in &healthy {
        device.register(*space_id, 1).await;
    }
    cloud.state().cut_spaces.insert(stuck);

    let first = device.sync(NOW).await;
    assert_eq!(
        first[&stuck].stopped.clone().unwrap().reason,
        SyncStopReason::Unavailable
    );
    // The healthy spaces get new edits between the passes, so every pass reads them.
    for space_id in &healthy {
        remote_edits(&cloud, *space_id, 1);
    }
    let second = device.sync(NOW).await;
    let stop = second[&stuck]
        .stopped
        .clone()
        .expect("the slow space stopped");
    assert_eq!(stop.reason, SyncStopReason::ReadTooSlow, "{stop:?}");
    for space_id in &healthy {
        assert!(first[space_id].stopped.is_none(), "{first:?}");
        assert!(second[space_id].stopped.is_none(), "{second:?}");
    }
    let limits = cloud.state().space_limits.clone();
    let of = |wanted: Uuid| {
        limits
            .iter()
            .filter(|(space_id, _)| *space_id == wanted)
            .map(|(_, limit)| *limit)
            .collect::<Vec<_>>()
    };
    assert_eq!(of(stuck), [200, 100, 50, 25, 12, 6, 3, 1]);
    for space_id in &healthy {
        assert!(
            of(*space_id).iter().all(|limit| *limit == 200),
            "{limits:?}"
        );
    }
    device.remove();
}

/// An empty page says nothing about the link: it does not grow a cut space's pages.
#[tokio::test]
async fn an_empty_page_does_not_grow_the_page_limit() {
    let cloud = Cloud::start();
    remote_edits(&cloud, FIRST, 1);
    let device = cloud.device();
    device.register(FIRST, 1).await;
    cloud.state().cut_reads = 2;
    device.sync_fully(NOW).await;
    // 200 and 100 were cut; 50 brought the one edit.
    assert_eq!(cloud.state().limits[..3], [200, 100, 50]);
    cloud.state().limits.clear();
    // Passes with nothing new keep it where it is; a page with an edit doubles it.
    device.sync(NOW).await;
    device.sync(NOW).await;
    remote_edits(&cloud, FIRST, 1);
    device.sync(NOW).await;
    device.sync(NOW).await;
    let limits = cloud.state().limits.clone();
    assert_eq!(limits.first(), Some(&100), "{limits:?}");
    assert!(
        limits.windows(2).all(|pair| pair[0] <= pair[1]),
        "{limits:?}"
    );
    assert_eq!(limits.last(), Some(&200), "{limits:?}");
    assert!(
        limits.iter().filter(|limit| **limit == 100).count() >= 2,
        "{limits:?}"
    );
    device.remove();
}

/// Overlapping sync, sending and a sync of one space.
async fn busy_device(cloud: &Cloud) -> Device {
    for space_id in [FIRST, SECOND, THIRD] {
        remote_edits(cloud, space_id, 4);
    }
    let device = cloud.device();
    for space_id in [FIRST, SECOND, THIRD] {
        device.register(space_id, 1).await;
    }
    device.sync_fully(NOW).await;
    for space_id in [FIRST, SECOND, THIRD] {
        device.edit(space_id, ITEM, "Mine").await;
        device.edit(space_id, OTHER_ITEM, "Mine too").await;
    }
    remote_edits(cloud, SECOND, 3);
    cloud.state().slow_operations = true;
    let runner = &device.runner;
    let (all, _, one) = tokio::join!(
        runner.sync_spaces(),
        runner.send_pending(),
        runner.sync_space(SECOND)
    );
    assert!(
        all.values().all(|report| report.stopped.is_none()),
        "{all:?}"
    );
    assert!(one.stopped.is_none(), "{one:?}");
    device
}

/// The server keeps at most four budgeted reads of a session; the engine needs one.
#[tokio::test]
async fn the_engine_reads_one_page_at_a_time() {
    let cloud = Cloud::start();
    let device = busy_device(&cloud).await;
    assert!(cloud.state().limits.len() > 3);
    assert_eq!(cloud.state().most_reading, 1);
    device.remove();
}

/// The server takes two large uploads of a session at once, and a rotation needs one.
#[tokio::test]
async fn the_engine_appends_one_edit_at_a_time() {
    let cloud = Cloud::start();
    let device = busy_device(&cloud).await;
    assert_eq!(cloud.take_uploads().len(), 6);
    assert_eq!(cloud.state().most_appending, 1);
    device.remove();
}
