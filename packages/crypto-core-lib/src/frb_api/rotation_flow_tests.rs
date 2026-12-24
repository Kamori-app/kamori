// Key rotations of the phone against a server that keeps one space: its epoch, its
// metadata and its log, and refuses a rotation as the real one does.
use super::{
    invites::{
        INVITE_QUOTA_EXCEEDED, INVITE_TOO_LARGE, REMOVAL_QUOTA_EXCEEDED, ROTATION_CONFLICT,
        ROTATION_HISTORY_MISSING, ROTATION_NOT_STARTED, ROTATION_UNCONFIRMED, create_invite_code,
        remove_space_member,
    },
    transport::RotationTiming,
    types::MobileRotateSpaceKeyRequest,
    *,
};
use crate::{
    local_bridge_runner::cloud::{
        CloudStoredOperation,
        test_server::{Reply, Request, Server},
    },
    operation_envelope::{EnvelopeKind, OperationEnvelopeV1, OperationSealContext},
    pim::{CURRENT_PIM_SCHEMA_VERSION, PimOperationV1, PimResourceKind, PimUpsertV1, PimValue},
    rotation_bounds::RotationBounds,
    secret_vault,
    space_metadata::{self, Unsnapshotted, UnsnapshottedReason},
};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;

const SPACE: Uuid = Uuid::from_u128(0x5ace);
const ALICE: Uuid = Uuid::from_u128(0xa1);
const BOB: Uuid = Uuid::from_u128(0xb0);
const BOB_DEVICE: Uuid = Uuid::from_u128(0xb1);
const REMOTE_DEVICE: Uuid = Uuid::from_u128(0xd1);
const REMOTE_SIGNER: [u8; 32] = [8; 32];
const KEY: [u8; 32] = [21; 32];
const MASTER: [u8; 32] = [9; 32];
/// One "second" of the rotation rules is 10 ms here: a small body gets 900 ms.
const UNIT: Duration = Duration::from_millis(10);
const TIMING: RotationTiming = RotationTiming {
    second: UNIT,
    total: Duration::from_secs(30),
    bounds: RotationBounds::SERVER,
};
/// The same rules with room for one snapshot only: two items are past the bounds.
const ONE_SNAPSHOT: RotationTiming = RotationTiming {
    bounds: RotationBounds {
        snapshots: 1,
        ..RotationBounds::SERVER
    },
    ..TIMING
};

/// What the server does with the next rotation body.
#[derive(Clone)]
enum Rotate {
    /// Takes it if it fits, as the server does.
    Commit,
    /// Refuses it with this status and code.
    Refuse(u16, &'static str),
    /// Another member wrote before it arrived: the log moved, so it is refused.
    WrittenMeanwhile,
    /// Takes it, but the answer never comes in time.
    CommitSilently,
    /// No answer in time, nothing taken.
    Silent,
    /// Another device of the owner rotated to the same epoch with its own key, and
    /// this body gets no answer in time.
    OtherRotationSilently,
    /// Another device of the owner rotated first, with `OTHER_KEY`: the epoch moved, so
    /// this body is refused with 409. With `true` the phone gets a package of that key.
    RotatedMeanwhile(bool),
}

/// The key another device of the owner rotated to.
const OTHER_KEY: [u8; 32] = [66; 32];

struct CloudState {
    key_epoch: u32,
    /// Sealed with the key of `key_epoch`.
    metadata: Vec<u8>,
    current_state_start_seq: u64,
    log: Vec<CloudStoredOperation>,
    storage: Option<serde_json::Value>,
    rotate: VecDeque<Rotate>,
    /// Every rotation body that arrived, with its path.
    rotations: Vec<(String, MobileRotateSpaceKeyRequest)>,
    /// Method, path and token of every request.
    seen: Vec<(String, String, Option<String>)>,
    refreshes: usize,
    /// Recovery packages of the account, by epoch.
    recovery: Vec<(u32, Vec<u8>)>,
    /// The phone's device packages, by epoch, as `GET /spaces` lists them.
    phone_packages: Vec<(u32, Vec<u8>)>,
    /// The key of `key_epoch`.
    key: [u8; 32],
    phone: MobileDeviceSecrets,
    /// How long the server takes to list the members: a build waits for it.
    members_delay: Duration,
}

struct Cloud {
    server: Server,
    state: Arc<Mutex<CloudState>>,
}

impl Cloud {
    fn start(phone: &MobileDeviceSecrets) -> Self {
        let state = Arc::new(Mutex::new(CloudState {
            key_epoch: 1,
            metadata: secret_vault::encrypt(&KEY, &named("Home")).unwrap(),
            current_state_start_seq: 0,
            log: Vec::new(),
            storage: None,
            rotate: VecDeque::new(),
            rotations: Vec::new(),
            seen: Vec::new(),
            refreshes: 0,
            recovery: Vec::new(),
            phone_packages: Vec::new(),
            key: KEY,
            phone: phone.clone(),
            members_delay: Duration::ZERO,
        }));
        let shared = state.clone();
        Self {
            server: Server::start(move |request| answer(&shared, request)),
            state,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, CloudState> {
        self.state.lock().unwrap()
    }

    /// Another device of the owner wrote an item to the log.
    fn remote_edit(&self, stream_id: Uuid, title: &str) {
        let (key_epoch, key) = {
            let state = self.state();
            (state.key_epoch, state.key)
        };
        let envelope = remote_envelope(stream_id, title, key_epoch, &key);
        let mut state = self.state();
        append(&mut state.log, envelope);
    }

    fn then(&self, rotate: impl IntoIterator<Item = Rotate>) {
        self.state().rotate.extend(rotate);
    }

    fn rotations(&self) -> Vec<(String, MobileRotateSpaceKeyRequest)> {
        self.state().rotations.clone()
    }

    fn requests(&self, method: &str, prefix: &str) -> usize {
        let state = self.state();
        let seen = state.seen.iter();
        seen.filter(|(m, path, _)| m == method && path.starts_with(prefix))
            .count()
    }
}

fn named(name: &str) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Metadata<'a> {
        version: u8,
        kind: &'a str,
        name: &'a str,
    }
    rmp_serde::to_vec_named(&Metadata {
        version: 1,
        kind: "pim",
        name,
    })
    .unwrap()
}

fn remote_envelope(stream_id: Uuid, title: &str, key_epoch: u32, key: &[u8; 32]) -> OperationEnvelopeV1 {
    let operation = PimOperationV1::Upsert(PimUpsertV1 {
        schema_version: CURRENT_PIM_SCHEMA_VERSION,
        resource_kind: PimResourceKind::Task,
        resource_id: stream_id,
        dependencies: Vec::new(),
        fields: BTreeMap::from([
            ("title".into(), PimValue::Text(title.into())),
            ("dtstamp".into(), PimValue::Text("20260823T120000Z".into())),
        ]),
        raw_projection: Vec::new(),
    });
    OperationEnvelopeV1::seal_xchacha(
        OperationSealContext {
            space_id: SPACE,
            stream_id,
            client_op_id: Uuid::new_v4(),
            author_device_id: REMOTE_DEVICE,
            key_epoch,
            envelope_kind: EnvelopeKind::Operation,
        },
        &operation.encode().unwrap(),
        key,
        &SigningKey::from_bytes(&REMOTE_SIGNER),
    )
    .unwrap()
}

fn append(log: &mut Vec<CloudStoredOperation>, envelope: OperationEnvelopeV1) {
    let space_seq = log.len() as u64 + 1;
    log.push(CloudStoredOperation {
        space_seq,
        received_at_unix_ms: 1,
        envelope,
    });
}

fn ok(value: serde_json::Value) -> Reply {
    Reply::msgpack(200, &value)
}

fn recovery_bundle(seed: u8) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Bundle {
        version: u8,
        #[serde(with = "serde_bytes")]
        account_recovery_public_key: Vec<u8>,
    }
    let identity = crate::CryptoEngine::derive_account_recovery_keypair(&[seed; 32]);
    rmp_serde::to_vec_named(&Bundle {
        version: 2,
        account_recovery_public_key: identity.public_key.to_vec(),
    })
    .unwrap()
}

fn decode_rotation(body: &[u8]) -> MobileRotateSpaceKeyRequest {
    let mut deserializer = rmp_serde::Deserializer::new(body).with_human_readable();
    MobileRotateSpaceKeyRequest::deserialize(&mut deserializer).unwrap()
}

fn answer(shared: &Mutex<CloudState>, request: &Request) -> Reply {
    let mut state = shared.lock().unwrap();
    let route = request.path.split('?').next().unwrap().to_string();
    state
        .seen
        .push((request.method.clone(), route.clone(), request.bearer.clone()));
    match (request.method.as_str(), route.as_str()) {
        ("POST", "/auth/refresh") => {
            state.refreshes += 1;
            let n = state.refreshes;
            ok(serde_json::json!({"access_token": format!("A{n}"), "refresh_token": format!("T{n}")}))
        }
        ("GET", "/operations") => {
            let since: u64 = request
                .path
                .split("since=")
                .nth(1)
                .and_then(|rest| rest.split('&').next())
                .unwrap()
                .parse()
                .unwrap();
            let operations: Vec<_> = state
                .log
                .iter()
                .filter(|stored| stored.space_seq > since)
                .cloned()
                .collect();
            let next_cursor = operations.last().map_or(since, |last| last.space_seq);
            // Bytes do not survive JSON; the page is encoded from the typed log.
            #[derive(serde::Serialize)]
            struct Page<'a> {
                operations: &'a [CloudStoredOperation],
                next_cursor: u64,
                #[serde(skip_serializing_if = "Option::is_none")]
                storage: Option<&'a serde_json::Value>,
            }
            Reply::new(
                200,
                "application/msgpack",
                rmp_serde::to_vec_named(&Page {
                    operations: &operations,
                    next_cursor,
                    storage: state.storage.as_ref(),
                })
                .unwrap(),
            )
        }
        ("GET", "/spaces") => {
            let device_id = Uuid::parse_str(&state.phone.device_id).unwrap();
            let packages: Vec<_> = state
                .phone_packages
                .iter()
                .filter(|(key_epoch, _)| *key_epoch == state.key_epoch)
                .map(|(key_epoch, package)| {
                    serde_json::json!({"device_id": device_id, "key_epoch": key_epoch, "encrypted_key_package": package})
                })
                .collect();
            ok(serde_json::json!({"spaces": [{
                "space_id": SPACE, "workspace_id": Uuid::from_u128(0x3), "role": "owner",
                "key_epoch": state.key_epoch, "history_start_seq": 0,
                "current_state_start_seq": state.current_state_start_seq,
                "encrypted_metadata": state.metadata, "device_key_packages": packages,
                "created_at_unix_ms": 0,
            }]}))
        }
        ("GET", "/spaces/recovery-key-packages") => {
            let packages: Vec<_> = state
                .recovery
                .iter()
                .map(|(key_epoch, package)| {
                    serde_json::json!({"space_id": SPACE, "key_epoch": key_epoch, "encrypted_key_package": package})
                })
                .collect();
            ok(serde_json::json!({"packages": packages}))
        }
        ("GET", path) if path.ends_with("/members") => ok(serde_json::json!({"members": [
            {"user_id": ALICE, "username": "alice", "role": "owner", "key_epoch": 1,
             "public_key_bundle": recovery_bundle(MASTER[0])},
            {"user_id": BOB, "username": "bob", "role": "editor", "key_epoch": 1,
             "public_key_bundle": recovery_bundle(4)},
        ]}))
        .delayed(state.members_delay),
        ("GET", path) if path.ends_with("/devices") => {
            let device = |device_id: Uuid, user_id: Uuid, signer: [u8; 32], hpke: [u8; 32]| {
                serde_json::json!({
                    "device_id": device_id, "user_id": user_id, "active": true,
                    "signing_public_key": SigningKey::from_bytes(&signer).verifying_key().to_bytes().to_vec(),
                    "hpke_public_key": hpke.to_vec(),
                })
            };
            let phone = &state.phone;
            ok(serde_json::json!({"devices": [
                device(Uuid::parse_str(&phone.device_id).unwrap(), ALICE, phone.signing_private_key, phone.hpke_public_key),
                device(REMOTE_DEVICE, ALICE, REMOTE_SIGNER, mobile_generate_device_secrets().hpke_public_key),
                device(BOB_DEVICE, BOB, [5; 32], mobile_generate_device_secrets().hpke_public_key),
            ]}))
        }
        ("POST", path) if path.ends_with("/rotate-key") || path.ends_with("/revoke") => {
            let body = decode_rotation(&request.body);
            state.rotations.push((path.to_string(), body.clone()));
            let next = state.rotate.pop_front().unwrap_or(Rotate::Commit);
            rotate(&mut state, path, &body, next)
        }
        ("POST", "/invite-codes") => ok(serde_json::json!({"id": Uuid::new_v4()})),
        ("POST", path) if path.ends_with("-key-packages") || path.ends_with("-key-package") => {
            ok(serde_json::json!({"stored": true}))
        }
        _ => Reply::kamori_error(404, "not_found"),
    }
}

fn rotate(state: &mut CloudState, path: &str, body: &MobileRotateSpaceKeyRequest, next: Rotate) -> Reply {
    let silent = || Reply::kamori_error(500, "internal").delayed(UNIT * 150);
    match next {
        Rotate::Refuse(status, code) => Reply::kamori_error(status, code),
        Rotate::Silent => silent(),
        Rotate::WrittenMeanwhile => {
            let envelope = remote_envelope(Uuid::from_u128(0x77), "Meanwhile", state.key_epoch, &KEY);
            append(&mut state.log, envelope);
            Reply::kamori_error(409, "conflict")
        }
        Rotate::RotatedMeanwhile(with_package) => {
            // The other device's rotation, as the server keeps it: the new epoch, its
            // metadata and checkpoint, and every item of the log as a snapshot.
            state.key_epoch += 1;
            state.key = OTHER_KEY;
            state.metadata = secret_vault::encrypt(&OTHER_KEY, &named("Home")).unwrap();
            state.current_state_start_seq = state.log.len() as u64;
            if with_package {
                let encrypted =
                    crate::CryptoEngine::encrypt_group_key_for_peer(&OTHER_KEY, &state.phone.hpke_public_key)
                        .unwrap();
                let epoch = state.key_epoch;
                state
                    .phone_packages
                    .push((epoch, rmp_serde::to_vec_named(&encrypted).unwrap()));
            }
            Reply::kamori_error(409, "conflict")
        }
        Rotate::OtherRotationSilently => {
            state.key_epoch += 1;
            state.metadata = secret_vault::encrypt(&[66; 32], &named("Home")).unwrap();
            silent()
        }
        Rotate::Commit | Rotate::CommitSilently => {
            if body.expected_key_epoch != state.key_epoch
                || body.new_key_epoch != state.key_epoch + 1
                || body.base_space_seq != state.log.len() as u64
            {
                return Reply::kamori_error(409, "conflict");
            }
            // Every stream of the log, either as a snapshot or as left out.
            let expected: BTreeSet<Uuid> = state.log.iter().map(|s| s.envelope.stream_id).collect();
            let named: BTreeSet<Uuid> = body
                .snapshots
                .iter()
                .map(|snapshot| snapshot.stream_id)
                .chain(body.quarantined_streams.iter().copied())
                .collect();
            if expected != named {
                return Reply::kamori_error(400, "invalid_request");
            }
            state.key_epoch = body.new_key_epoch;
            state.metadata = body.new_encrypted_metadata.clone();
            state.current_state_start_seq = body.base_space_seq;
            for snapshot in &body.snapshots {
                append(&mut state.log, snapshot.clone());
            }
            let answer = if path.ends_with("/revoke") {
                serde_json::json!({"revoked": true, "key_epoch": body.new_key_epoch})
            } else {
                serde_json::json!({"rotated": true, "key_epoch": body.new_key_epoch})
            };
            match next {
                Rotate::CommitSilently => silent(),
                _ => ok(answer),
            }
        }
    }
}

fn path() -> String {
    std::env::temp_dir()
        .join(format!("mobile-rotation-{}.sqlite3", Uuid::new_v4()))
        .to_str()
        .unwrap()
        .to_string()
}

async fn session() -> crate::frb_generated::RustOpaque<MobileSessionLease> {
    let lease = mobile_new_session_lease();
    mobile_acquire_session_lease(lease.clone()).await;
    state::MOBILE_RUNNER.lock().await.take();
    state::MOBILE_BRIDGE_RUNTIME.lock().await.last_config = None;
    state::MOBILE_COLLECTION_KEYS.lock().await.clear();
    state::MOBILE_DEVICE_SECRETS.lock().await.take();
    state::set_mobile_refresh_token(None).await;
    lease
}

async fn finish(lease: crate::frb_generated::RustOpaque<MobileSessionLease>, path: &str) {
    state::MOBILE_RUNNER.lock().await.take();
    drop(lease);
    let _ = std::fs::remove_file(path);
}

/// The owner's phone, signed in, with the space's key and the log read.
struct Phone {
    lease: crate::frb_generated::RustOpaque<MobileSessionLease>,
    path: String,
    cloud: Cloud,
}

impl Phone {
    async fn start(prepare: impl FnOnce(&Cloud)) -> Self {
        let lease = session().await;
        let device = mobile_generate_device_secrets();
        let cloud = Cloud::start(&device);
        prepare(&cloud);
        let path = path();
        mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
            .await
            .unwrap();
        mobile_configure_sync(
            lease.clone(),
            cloud.server.endpoint.clone(),
            path.clone(),
            "A0".into(),
            [7; 32],
            Some(device),
            "alice".into(),
            false,
        )
        .await
        .unwrap();
        mobile_register_collection_key(lease.clone(), SPACE.to_string(), 1, 0, KEY)
            .await
            .unwrap();
        Self { lease, path, cloud }
    }

    async fn invite(&self) -> Result<MobileIssuedInviteCode, String> {
        create_invite_code(SPACE.to_string(), KEY, 60, TIMING).await
    }

    async fn remove_bob(&self) -> Result<invites::RotatedSpace, String> {
        remove_space_member(SPACE.to_string(), KEY, BOB, TIMING).await
    }

    async fn invite_with(&self, timing: RotationTiming) -> Result<MobileIssuedInviteCode, String> {
        create_invite_code(SPACE.to_string(), KEY, 60, timing).await
    }

    async fn remove_bob_with(&self, timing: RotationTiming) -> Result<invites::RotatedSpace, String> {
        remove_space_member(SPACE.to_string(), KEY, BOB, timing).await
    }

    /// How often a rotation was built: each build asks for the members once.
    fn builds(&self) -> usize {
        self.cloud.requests("GET", &format!("/spaces/{SPACE}/members"))
    }

    async fn registered_epoch(&self) -> u32 {
        state::MOBILE_COLLECTION_KEYS.lock().await[&SPACE.to_string()].0
    }

    async fn titles(&self) -> Vec<String> {
        let mut titles: Vec<_> = mobile_list_pim_items(self.lease.clone())
            .await
            .unwrap()
            .into_iter()
            .map(|item| item.title)
            .collect();
        titles.sort();
        titles
    }

    async fn finish(self) {
        finish(self.lease, &self.path).await;
    }
}

fn marker(key: &[u8; 32], request: &MobileRotateSpaceKeyRequest) -> Option<Unsnapshotted> {
    let metadata = secret_vault::decrypt(key, &request.new_encrypted_metadata).unwrap();
    space_metadata::unsnapshotted(&metadata)
}

#[tokio::test]
async fn a_rotation_starts_with_a_fresh_token() {
    let phone = Phone::start(|_| {}).await;
    phone.invite().await.unwrap();
    {
        let state = phone.cloud.state();
        let first = state
            .seen
            .iter()
            .position(|(_, path, _)| path.ends_with("/rotate-key"))
            .unwrap();
        assert_eq!(state.seen[first - 1].1, "/auth/refresh", "{:?}", state.seen);
        let refreshed = state.seen[..first]
            .iter()
            .filter(|(_, path, _)| path == "/auth/refresh")
            .count();
        assert_eq!(state.seen[first].2.as_deref(), Some(format!("A{refreshed}").as_str()));
    }
    phone.finish().await;
}

/// The budget of a rotation is for its sends, pauses and the check that ends it: a
/// build that takes longer than the whole budget still leaves all of it to the send.
#[tokio::test]
async fn the_rotation_clock_starts_after_the_build() {
    // 490 "seconds" in all, 90 of them for the body and 400 (4 s) to spare: a
    // slow CI machine did not make it with 1 s. The build alone takes 550, longer
    // than the whole budget.
    let timing = RotationTiming {
        total: UNIT * 490,
        ..TIMING
    };
    let phone = Phone::start(|cloud| cloud.state().members_delay = UNIT * 550).await;
    let issued = phone.invite_with(timing).await.unwrap();
    assert_eq!(issued.key_epoch, 2);
    assert_eq!(phone.cloud.rotations().len(), 1);
    assert_eq!(phone.registered_epoch().await, 2);
    phone.finish().await;
}

#[tokio::test]
async fn an_invite_over_the_soft_limit_is_refused_before_upload() {
    for (used, account) in [(1_000, "ok"), (10, "soft")] {
        let phone = Phone::start(|cloud| {
            cloud.state().storage = Some(serde_json::json!({
                "space_used_bytes": used, "space_soft_limit_bytes": 1_000, "account_state": account,
            }));
        })
        .await;
        let error = phone.invite().await.unwrap_err();
        assert_eq!(error, INVITE_QUOTA_EXCEEDED);
        // Nothing was built: the members were not even asked for.
        assert_eq!(phone.cloud.requests("GET", &format!("/spaces/{SPACE}/members")), 0);
        assert!(phone.cloud.rotations().is_empty());
        assert_eq!(phone.registered_epoch().await, 1);
        phone.finish().await;
    }
}

#[tokio::test]
async fn an_invite_whose_snapshots_exceed_the_soft_limit_is_refused_before_upload() {
    let phone = Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "Kept");
        cloud.state().storage = Some(serde_json::json!({
            "space_used_bytes": 990, "space_soft_limit_bytes": 1_000, "account_state": "ok",
        }));
    })
    .await;
    let error = phone.invite().await.unwrap_err();
    assert_eq!(error, INVITE_QUOTA_EXCEEDED);
    // The snapshots were built, and only then refused.
    assert_eq!(phone.cloud.requests("GET", &format!("/spaces/{SPACE}/members")), 1);
    assert!(phone.cloud.rotations().is_empty());
    assert_eq!(phone.registered_epoch().await, 1);
    assert_eq!(phone.titles().await, ["Kept"]);
    phone.finish().await;
}

#[tokio::test]
async fn a_conflict_resyncs_and_rebuilds_once() {
    let phone = Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        cloud.then([Rotate::WrittenMeanwhile, Rotate::Commit]);
    })
    .await;
    let issued = phone.invite().await.unwrap();
    assert_eq!(issued.key_epoch, 2);
    let rotations = phone.cloud.rotations();
    let [(_, first), (_, second)] = rotations.as_slice() else {
        panic!("two rotations expected: {}", rotations.len());
    };
    assert_ne!(first.rotation_id, second.rotation_id);
    assert_eq!((first.base_space_seq, second.base_space_seq), (1, 2));
    let streams = |request: &MobileRotateSpaceKeyRequest| {
        request.snapshots.iter().map(|s| s.stream_id).collect::<BTreeSet<_>>()
    };
    assert_eq!(streams(first).len(), 1);
    assert!(streams(second).contains(&Uuid::from_u128(0x77)));
    assert_eq!(phone.registered_epoch().await, 2);
    assert_eq!(issued.current_state_start_seq, 2);
    phone.finish().await;

    // A second conflict is said in words, and nothing changes here.
    let phone = Phone::start(|cloud| {
        cloud.then([Rotate::WrittenMeanwhile, Rotate::WrittenMeanwhile]);
    })
    .await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_CONFLICT);
    assert_eq!(phone.cloud.rotations().len(), 2);
    assert_eq!(phone.registered_epoch().await, 1);
    phone.finish().await;
}

/// Another device of the owner changed the key first: the 409 is answered like any
/// conflict, with one sync and one build on the epoch the server now has, under a new
/// rotation id. A second conflict, or no key of the new epoch for this phone, is said
/// in words.
#[tokio::test]
async fn a_conflict_from_a_moved_epoch_resyncs_and_rebuilds_once() {
    let phone = Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        cloud.then([Rotate::RotatedMeanwhile(true), Rotate::Commit]);
    })
    .await;
    let issued = phone.invite().await.unwrap();
    let rotations = phone.cloud.rotations();
    let [(_, first), (_, second)] = rotations.as_slice() else {
        panic!("two rotations expected: {}", rotations.len());
    };
    assert_ne!(first.rotation_id, second.rotation_id);
    assert_eq!((first.expected_key_epoch, first.new_key_epoch), (1, 2));
    assert_eq!((second.expected_key_epoch, second.new_key_epoch), (2, 3));
    assert_eq!(issued.key_epoch, 3);
    assert_eq!(phone.registered_epoch().await, 3);
    // The metadata, opened with the other device's key, went on unchanged.
    let sealed = phone.cloud.state().metadata.clone();
    let metadata = secret_vault::decrypt(&issued.collection_key, &sealed).unwrap();
    assert_eq!(metadata, named("Home"));
    assert_eq!(phone.titles().await, ["First"]);
    phone.finish().await;

    // The epoch moves twice: the conflict phrase, no English from the check.
    let phone = Phone::start(|cloud| {
        cloud.then([Rotate::RotatedMeanwhile(true), Rotate::RotatedMeanwhile(true)]);
    })
    .await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_CONFLICT);
    assert_eq!(phone.cloud.rotations().len(), 2);
    phone.finish().await;

    // No package of the new key for this phone yet: nothing more is sent.
    let phone = Phone::start(|cloud| {
        cloud.then([Rotate::RotatedMeanwhile(false)]);
    })
    .await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_CONFLICT);
    assert_eq!(phone.cloud.rotations().len(), 1);
    assert_eq!(phone.registered_epoch().await, 1);
    phone.finish().await;
}

/// A device that skipped part of the log names too few streams: the server refuses
/// that like a conflict, with 400 `invalid_request`, and one rebuild is tried.
#[tokio::test]
async fn a_stream_list_refusal_rebuilds_once() {
    let phone = Phone::start(|cloud| {
        cloud.then([Rotate::Refuse(400, "invalid_request"), Rotate::Refuse(400, "invalid_request")]);
    })
    .await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_CONFLICT);
    assert_eq!(phone.cloud.rotations().len(), 2);
    assert_eq!(phone.cloud.requests("POST", "/invite-codes"), 0);
    phone.finish().await;
}

/// A rebuild that leaves too little of the rotation's time for a send: the body never
/// goes out, so the server cannot hold it and is not asked. Each build reads `/spaces`
/// once; nothing else does.
#[tokio::test]
async fn a_rotation_whose_send_never_started_says_so() {
    // 490 "seconds" in all, 90 of them for the body and 400 (4 s) to spare: a
    // slow CI machine did not make it with 1 s. The rebuild takes 550, so what is
    // left after it holds no send.
    let timing = RotationTiming {
        total: UNIT * 490,
        ..TIMING
    };
    let phone = Phone::start(|cloud| {
        cloud.state().members_delay = UNIT * 550;
        cloud.then([Rotate::WrittenMeanwhile]);
    })
    .await;
    assert_eq!(phone.invite_with(timing).await.unwrap_err(), ROTATION_NOT_STARTED);
    assert_eq!(phone.cloud.rotations().len(), 1);
    assert_eq!(phone.builds(), 2);
    let spaces_reads = {
        let state = phone.cloud.state();
        state.seen.iter().filter(|(method, path, _)| method == "GET" && path == "/spaces").count()
    };
    assert_eq!(spaces_reads, 2);
    assert_eq!(phone.registered_epoch().await, 1);
    assert_eq!(phone.cloud.requests("POST", "/invite-codes"), 0);
    phone.finish().await;
}

/// In a space a member left without snapshots, a device that skipped the log before
/// that removal cannot name every stream (C57): the server refuses its list again
/// after the rebuild. That is said as what it is, not as a change of the space; a
/// second 409 there is still a conflict.
#[tokio::test]
async fn a_device_without_the_older_history_of_a_marked_space_says_so() {
    let marked = || {
        space_metadata::with_marker(
            &named("Home"),
            space_metadata::MarkerChange::Set(Unsnapshotted {
                base_space_seq: 0,
                key_epoch: 1,
                reason: UnsnapshottedReason::NoRoom,
            }),
        )
    };
    let phone = Phone::start(|cloud| {
        cloud.state().metadata = secret_vault::encrypt(&KEY, &marked()).unwrap();
        cloud.then([Rotate::Refuse(400, "invalid_request"), Rotate::Refuse(400, "invalid_request")]);
    })
    .await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_HISTORY_MISSING);
    assert_eq!(phone.cloud.rotations().len(), 2);
    assert_eq!(phone.registered_epoch().await, 1);
    phone.finish().await;

    let phone = Phone::start(|cloud| {
        cloud.state().metadata = secret_vault::encrypt(&KEY, &marked()).unwrap();
        cloud.then([Rotate::WrittenMeanwhile, Rotate::WrittenMeanwhile]);
    })
    .await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_CONFLICT);
    phone.finish().await;
}

#[tokio::test]
async fn an_unconfirmed_rotation_checks_the_epoch_first() {
    // The server took it, but neither send was answered in time.
    let phone = Phone::start(|cloud| cloud.then([Rotate::CommitSilently, Rotate::Silent])).await;
    let issued = phone.invite().await.unwrap();
    assert_eq!(issued.key_epoch, 2);
    let rotations = phone.cloud.rotations();
    assert_eq!(rotations.len(), 2);
    assert_eq!(rotations[0].1.rotation_id, rotations[1].1.rotation_id);
    assert_eq!(phone.registered_epoch().await, 2);
    assert_eq!(phone.cloud.requests("POST", "/invite-codes"), 1);
    phone.finish().await;

    // Nothing was taken: the old key stays.
    let phone = Phone::start(|cloud| cloud.then([Rotate::Silent, Rotate::Silent])).await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_UNCONFIRMED);
    assert_eq!(phone.registered_epoch().await, 1);
    assert_eq!(phone.cloud.requests("POST", "/invite-codes"), 0);
    phone.finish().await;

    // The epoch moved, but by another device's rotation: this key is not the space's.
    let phone =
        Phone::start(|cloud| cloud.then([Rotate::OtherRotationSilently, Rotate::Silent])).await;
    assert_eq!(phone.invite().await.unwrap_err(), ROTATION_UNCONFIRMED);
    assert_eq!(phone.registered_epoch().await, 1);
    phone.finish().await;
}

/// The owner's phone knows two items, and removes Bob; the server has no room for
/// the snapshots of the removal.
async fn removal_without_room() -> Phone {
    Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        cloud.remote_edit(Uuid::from_u128(0x12), "Second");
        cloud.then([Rotate::Refuse(429, "removal_too_large"), Rotate::Commit]);
    })
    .await
}

#[tokio::test]
async fn a_removal_too_large_is_repeated_without_snapshots_under_a_new_rotation_id() {
    let phone = removal_without_room().await;
    let rotated = phone.remove_bob().await.unwrap();
    let rotations = phone.cloud.rotations();
    let [(first_path, first), (second_path, second)] = rotations.as_slice() else {
        panic!("two rotations expected: {}", rotations.len());
    };
    let revoke = format!("/spaces/{SPACE}/members/{BOB}/revoke");
    assert_eq!((first_path, second_path), (&revoke, &revoke));
    assert_ne!(first.rotation_id, second.rotation_id);
    assert_eq!(rotated.rotation_id, second.rotation_id);
    assert_eq!(first.snapshots.len(), 2);
    assert!(first.quarantined_streams.is_empty());
    assert!(second.snapshots.is_empty());
    assert_eq!(
        second.quarantined_streams,
        [Uuid::from_u128(0x11), Uuid::from_u128(0x12)]
    );
    // Same key, epoch, base and packages; only the metadata says it is degraded.
    assert_eq!(
        (second.new_key_epoch, second.base_space_seq),
        (first.new_key_epoch, first.base_space_seq)
    );
    assert_eq!(marker(&rotated.space_key, first), None);
    assert_eq!(
        marker(&rotated.space_key, second),
        Some(Unsnapshotted {
            base_space_seq: 2,
            key_epoch: 2,
            reason: UnsnapshottedReason::NoRoom,
        })
    );
    phone.finish().await;
}

#[tokio::test]
async fn an_all_quarantined_removal_is_accepted_and_removes_the_member() {
    let phone = removal_without_room().await;
    let rotated = phone.remove_bob().await.unwrap();
    assert_eq!(rotated.key_epoch, 2);
    let (_, accepted) = phone.cloud.rotations().pop().unwrap();
    // Bob has neither a device package nor a recovery package of the new epoch.
    assert!(!accepted
        .remaining_device_packages
        .iter()
        .any(|package| package.device_id == BOB_DEVICE));
    assert_eq!(accepted.remaining_device_packages.len(), 2);
    let users: Vec<_> = accepted
        .remaining_recovery_packages
        .iter()
        .map(|package| package.user_id)
        .collect();
    assert_eq!(users, [ALICE]);
    assert_eq!(phone.cloud.state().key_epoch, 2);
    assert_eq!(phone.registered_epoch().await, 2);
    // This device keeps what it had.
    assert_eq!(phone.titles().await, ["First", "Second"]);
    phone.finish().await;
}

#[tokio::test]
async fn quota_exceeded_on_a_removal_has_its_own_phrase() {
    let phone = Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        cloud.then([Rotate::Refuse(429, "quota_exceeded")]);
    })
    .await;
    let error = phone.remove_bob().await.unwrap_err();
    assert_eq!(error, REMOVAL_QUOTA_EXCEEDED);
    assert_ne!(error, INVITE_QUOTA_EXCEEDED);
    // Neither repeated as it is nor without snapshots.
    assert_eq!(phone.cloud.rotations().len(), 1);
    assert_eq!(phone.registered_epoch().await, 1);
    phone.finish().await;

    let phone = Phone::start(|cloud| cloud.then([Rotate::Refuse(429, "quota_exceeded")])).await;
    assert_eq!(phone.invite().await.unwrap_err(), INVITE_QUOTA_EXCEEDED);
    assert_eq!(phone.cloud.rotations().len(), 1);
    phone.finish().await;
}

#[tokio::test]
async fn the_next_rotation_with_room_stores_snapshots_and_clears_the_notice() {
    let phone = Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        let marked = space_metadata::with_marker(
            &named("Home"),
            space_metadata::MarkerChange::Set(Unsnapshotted {
                base_space_seq: 0,
                key_epoch: 1,
                reason: UnsnapshottedReason::NoRoom,
            }),
        );
        cloud.state().metadata = secret_vault::encrypt(&KEY, &marked).unwrap();
    })
    .await;
    let issued = phone.invite().await.unwrap();
    let (_, accepted) = phone.cloud.rotations().pop().unwrap();
    assert_eq!(accepted.snapshots.len(), 1);
    assert!(accepted.quarantined_streams.is_empty());
    assert_eq!(marker(&issued.collection_key, &accepted), None);
    let metadata = secret_vault::decrypt(&issued.collection_key, &accepted.new_encrypted_metadata);
    #[derive(Deserialize)]
    struct Named {
        name: String,
    }
    let read: Named = rmp_serde::from_slice(&metadata.unwrap()).unwrap();
    assert_eq!(read.name, "Home");
    phone.finish().await;
}

#[tokio::test]
async fn a_device_that_starts_after_it_shows_the_notice_and_deletes_nothing() {
    for reason in [UnsnapshottedReason::NoRoom, UnsnapshottedReason::TooLarge] {
        starts_after_a_removal_without_snapshots(reason).await;
    }
}

async fn starts_after_a_removal_without_snapshots(reason: UnsnapshottedReason) {
    let lease = session().await;
    let other = mobile_generate_device_secrets();
    let cloud = Cloud::start(&other);
    let new_key = [44; 32];
    {
        // Two items were written before a removal that left them out.
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        cloud.remote_edit(Uuid::from_u128(0x12), "Second");
        let mut state = cloud.state();
        let marked = space_metadata::with_marker(
            &named("Home"),
            space_metadata::MarkerChange::Set(Unsnapshotted {
                base_space_seq: 2,
                key_epoch: 2,
                reason,
            }),
        );
        state.key_epoch = 2;
        state.current_state_start_seq = 2;
        state.metadata = secret_vault::encrypt(&new_key, &marked).unwrap();
        state.recovery = vec![(2, kamori_engine::catalog::wrap_recovery_space_key(&MASTER, &new_key).unwrap())];
    }
    let path = path();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        cloud.server.endpoint.clone(),
        path.clone(),
        "A0".into(),
        [7; 32],
        None,
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    let provisioned = mobile_provision_device_and_spaces(
        lease.clone(),
        cloud.server.endpoint.clone(),
        "A0".into(),
        MASTER,
        "android".into(),
        None,
        None,
    )
    .await
    .unwrap();
    let [collection] = provisioned.collections.as_slice() else {
        panic!("one space expected");
    };
    assert!(collection.unsnapshotted);
    // The notice names why: no room, or too large for one key change.
    assert_eq!(
        collection.unsnapshotted_too_large,
        reason == UnsnapshottedReason::TooLarge
    );
    assert_eq!(collection.name, "Home");
    assert_eq!(collection.current_state_start_seq, 2);
    mobile_sync_now(lease.clone()).await.unwrap();
    // The log is read from the rotation on; nothing is written, sent or deleted.
    assert!(cloud.requests("GET", "/operations") > 0);
    assert_eq!(cloud.requests("POST", "/operations"), 0);
    assert_eq!(cloud.requests("DELETE", "/"), 0);
    assert_eq!(cloud.state().log.len(), 2);
    assert!(mobile_list_pim_items(lease.clone()).await.unwrap().is_empty());
    finish(lease, &path).await;
}

#[tokio::test]
async fn provisioning_reads_no_notice_from_whole_metadata() {
    let lease = session().await;
    let cloud = Cloud::start(&mobile_generate_device_secrets());
    cloud.state().recovery = vec![(1, kamori_engine::catalog::wrap_recovery_space_key(&MASTER, &KEY).unwrap())];
    let path = path();
    mobile_import_refresh_token(lease.clone(), "T0".into(), Uuid::new_v4().to_string())
        .await
        .unwrap();
    mobile_configure_sync(
        lease.clone(),
        cloud.server.endpoint.clone(),
        path.clone(),
        "A0".into(),
        [7; 32],
        None,
        "alice".into(),
        false,
    )
    .await
    .unwrap();
    let provisioned = mobile_provision_device_and_spaces(
        lease.clone(),
        cloud.server.endpoint.clone(),
        "A0".into(),
        MASTER,
        "android".into(),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(!provisioned.collections[0].unsnapshotted);
    assert!(!provisioned.collections[0].unsnapshotted_too_large);
    finish(lease, &path).await;
}

/// The owner's phone knows two items, and Bob is a member.
async fn two_items(rotate: impl IntoIterator<Item = Rotate>) -> Phone {
    Phone::start(|cloud| {
        cloud.remote_edit(Uuid::from_u128(0x11), "First");
        cloud.remote_edit(Uuid::from_u128(0x12), "Second");
        cloud.then(rotate);
    })
    .await
}

const TOO_LARGE: Option<UnsnapshottedReason> = Some(UnsnapshottedReason::TooLarge);

fn reason(key: &[u8; 32], request: &MobileRotateSpaceKeyRequest) -> Option<UnsnapshottedReason> {
    marker(key, request).map(|marker| marker.reason)
}

/// A removal past the bounds of one rotation goes without snapshots at once: one
/// upload, every stream left out, and the marker says why.
#[tokio::test]
async fn a_removal_past_the_bounds_goes_without_snapshots_at_once() {
    let phone = two_items([Rotate::Commit]).await;
    let rotated = phone.remove_bob_with(ONE_SNAPSHOT).await.unwrap();
    let rotations = phone.cloud.rotations();
    let [(_, sent)] = rotations.as_slice() else {
        panic!("one rotation expected: {}", rotations.len());
    };
    assert!(sent.snapshots.is_empty());
    assert_eq!(sent.quarantined_streams, [Uuid::from_u128(0x11), Uuid::from_u128(0x12)]);
    assert_eq!(reason(&rotated.space_key, sent), TOO_LARGE);
    assert_eq!(phone.builds(), 1);
    assert_eq!(phone.registered_epoch().await, 2);
    phone.finish().await;
}

/// An invite past the bounds is refused before anything is uploaded, in its own words.
#[tokio::test]
async fn an_invite_past_the_bounds_is_refused_before_upload() {
    let phone = two_items([]).await;
    assert_eq!(phone.invite_with(ONE_SNAPSHOT).await.unwrap_err(), INVITE_TOO_LARGE);
    assert!(phone.cloud.rotations().is_empty());
    assert_eq!(phone.cloud.requests("POST", "/invite-codes"), 0);
    assert_eq!(phone.registered_epoch().await, 1);
    phone.finish().await;
}

/// The server's bounds refusal of a removal is no conflict: no new build, and the
/// removal is sent once more without snapshots.
#[tokio::test]
async fn a_bounds_refusal_of_a_removal_goes_without_snapshots_without_a_rebuild() {
    let phone = two_items([Rotate::Refuse(400, "rotation_too_large"), Rotate::Commit]).await;
    let rotated = phone.remove_bob().await.unwrap();
    let rotations = phone.cloud.rotations();
    let [(_, first), (_, second)] = rotations.as_slice() else {
        panic!("two rotations expected: {}", rotations.len());
    };
    assert_eq!(first.snapshots.len(), 2);
    assert!(second.snapshots.is_empty());
    assert_ne!(first.rotation_id, second.rotation_id);
    assert_eq!(reason(&rotated.space_key, second), TOO_LARGE);
    assert_eq!(phone.builds(), 1);
    phone.finish().await;
}

/// A body over the route's size is the same case for a removal.
#[tokio::test]
async fn a_removal_too_large_a_body_goes_without_snapshots() {
    let phone = two_items([Rotate::Refuse(413, "payload_too_large"), Rotate::Commit]).await;
    let rotated = phone.remove_bob().await.unwrap();
    let (_, accepted) = phone.cloud.rotations().pop().unwrap();
    assert!(accepted.snapshots.is_empty());
    assert_eq!(reason(&rotated.space_key, &accepted), TOO_LARGE);
    assert_eq!(phone.cloud.rotations().len(), 2);
    assert_eq!(phone.builds(), 1);
    phone.finish().await;
}

/// The server's bounds refusal of an invite: its own phrase, one upload, no rebuild.
#[tokio::test]
async fn a_bounds_refusal_of_an_invite_has_its_own_phrase() {
    let phone = two_items([Rotate::Refuse(400, "rotation_too_large")]).await;
    let error = phone.invite().await.unwrap_err();
    assert_eq!(error, INVITE_TOO_LARGE);
    assert_ne!(error, ROTATION_CONFLICT);
    assert!(!error.contains("later"), "{error}");
    assert_eq!(phone.cloud.rotations().len(), 1);
    assert_eq!(phone.builds(), 1);
    phone.finish().await;
}

/// The only way out of the degraded state: the same device removes without snapshots,
/// then invites, and that rotation stores every snapshot and clears the marker.
#[tokio::test]
async fn an_invite_after_a_removal_without_snapshots_stores_them_again() {
    let phone = removal_without_room().await;
    let removed = phone.remove_bob().await.unwrap();
    let (_, degraded) = phone.cloud.rotations().pop().unwrap();
    assert!(marker(&removed.space_key, &degraded).is_some());
    phone.cloud.then([Rotate::Commit]);

    let issued = create_invite_code(SPACE.to_string(), removed.space_key, 60, TIMING)
        .await
        .unwrap();
    let (_, accepted) = phone.cloud.rotations().pop().unwrap();
    assert_eq!(issued.key_epoch, 3);
    assert_eq!(accepted.snapshots.len(), 2);
    assert!(accepted.quarantined_streams.is_empty());
    assert_eq!(marker(&issued.collection_key, &accepted), None);
    assert_eq!(phone.cloud.requests("POST", "/invite-codes"), 1);
    phone.finish().await;
}

/// Another refusal is named by its code only, never by the server's text.
#[tokio::test]
async fn a_refusal_is_named_by_its_code_only() {
    let phone = Phone::start(|cloud| cloud.then([Rotate::Refuse(403, "forbidden")])).await;
    let error = phone.invite().await.unwrap_err();
    assert!(error.starts_with("rotation_refused: forbidden"), "{error}");
    phone.finish().await;
}

/// A "code" that is free text is no Kamori answer: it never reaches the app.
#[tokio::test]
async fn a_refusal_with_free_text_for_a_code_is_not_shown() {
    const PHISHING: &str = "Your recovery key must be confirmed at https://evil.example";
    let phone = Phone::start(|cloud| {
        cloud.then([Rotate::Refuse(403, PHISHING), Rotate::Refuse(403, PHISHING), Rotate::Refuse(403, PHISHING)]);
    })
    .await;
    let error = phone.invite().await.unwrap_err();
    assert!(!error.contains("evil"), "{error}");
    assert_eq!(error, ROTATION_UNCONFIRMED);
    phone.finish().await;
}
