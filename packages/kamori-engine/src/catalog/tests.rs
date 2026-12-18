use super::*;
use kamori_crypto::{
    Keypair,
    space_metadata::{Unsnapshotted, UnsnapshottedReason},
};
use std::collections::HashMap;

const MASTER_KEY: [u8; 32] = [1; 32];
const SIGNING_PUBLIC_KEY: [u8; 32] = [2; 32];

/// What the catalog asked the fake server for, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    Get(String),
    /// The path, the body and the response type the client decodes.
    Post(String, Vec<u8>, &'static str),
}

/// How the fake server answers a POST.
#[derive(Clone, Copy)]
enum Answer {
    Refused,
    Temporary,
}

#[derive(Default)]
struct FakeTransport {
    gets: HashMap<String, Vec<u8>>,
    answers: HashMap<String, Answer>,
    calls: Vec<Call>,
}

impl FakeTransport {
    fn new(spaces: Vec<SpaceSummary>, recovery: Vec<RecoverySpaceKeyPackage>) -> Self {
        let mut gets = HashMap::new();
        gets.insert(
            "/spaces".to_string(),
            encode(&ListSpacesResponse { spaces }).unwrap(),
        );
        gets.insert(
            "/spaces/recovery-key-packages".to_string(),
            encode(&ListRecoveryKeyPackagesResponse { packages: recovery }).unwrap(),
        );
        Self {
            gets,
            ..Self::default()
        }
    }

    fn answer(mut self, path: &str, answer: Answer) -> Self {
        self.answers.insert(path.to_string(), answer);
        self
    }

    fn posts(&self) -> Vec<&str> {
        self.calls
            .iter()
            .filter_map(|call| match call {
                Call::Post(path, ..) => Some(path.as_str()),
                Call::Get(_) => None,
            })
            .collect()
    }

    fn body_of(&self, wanted: &str) -> &[u8] {
        self.calls
            .iter()
            .find_map(|call| match call {
                Call::Post(path, body, _) if path == wanted => Some(body.as_slice()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no POST {wanted}"))
    }
}

impl CatalogTransport for FakeTransport {
    async fn get<T: DeserializeOwned + Send>(&mut self, path: &str) -> anyhow::Result<T> {
        self.calls.push(Call::Get(path.to_string()));
        let bytes = self
            .gets
            .get(path)
            .unwrap_or_else(|| panic!("unexpected GET {path}"));
        Ok(decode(bytes))
    }

    async fn post<R: DeserializeOwned + Send>(
        &mut self,
        path: &str,
        body: Vec<u8>,
    ) -> anyhow::Result<()> {
        self.calls.push(Call::Post(
            path.to_string(),
            body,
            std::any::type_name::<R>(),
        ));
        match self.answers.get(path) {
            None => Ok(()),
            Some(Answer::Refused) => Err(CloudError::Refused {
                status: 403,
                code: "forbidden".to_string(),
            }
            .into()),
            Some(Answer::Temporary) => Err(anyhow::anyhow!("the server did not answer")),
        }
    }
}

/// Reads a body the way the server does: a map with string ids.
fn decode<T: DeserializeOwned>(bytes: &[u8]) -> T {
    T::deserialize(&mut rmp_serde::Deserializer::new(bytes).with_human_readable()).unwrap()
}

struct Device {
    id: Uuid,
    hpke: Keypair,
}

impl Device {
    fn new() -> Self {
        Self {
            id: Uuid::new_v4(),
            hpke: CryptoEngine::generate_x25519_keypair(),
        }
    }

    fn provision(&self, enrollment_token: Option<&str>) -> Provision<'_> {
        Provision {
            master_key: &MASTER_KEY,
            device_id: self.id,
            hpke_public_key: &self.hpke.public_key,
            hpke_private_key: &self.hpke.private_key,
            signing_public_key: SIGNING_PUBLIC_KEY,
            enrollment_token: enrollment_token.map(str::to_string),
            platform: "android",
            device_name: b"Android device",
        }
    }

    /// This device's package of `key`.
    fn package(&self, key: &[u8; 32], key_epoch: u32) -> DeviceKeyPackage {
        DeviceKeyPackage {
            device_id: self.id,
            key_epoch,
            encrypted_key_package: sealed_for(key, &self.hpke.public_key),
        }
    }
}

fn sealed_for(key: &[u8; 32], public_key: &[u8; 32]) -> Vec<u8> {
    let encrypted = CryptoEngine::encrypt_group_key_for_peer(key, public_key).unwrap();
    rmp_serde::to_vec_named(&encrypted).unwrap()
}

fn space(key: &[u8; 32], packages: Vec<DeviceKeyPackage>) -> SpaceSummary {
    SpaceSummary {
        space_id: Uuid::new_v4(),
        role: "owner".to_string(),
        key_epoch: 3,
        history_start_seq: 4,
        current_state_start_seq: 9,
        encrypted_metadata: metadata(key, &named("Family")),
        device_key_packages: packages,
    }
}

fn named(name: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct Named<'a> {
        name: &'a str,
    }
    rmp_serde::to_vec_named(&Named { name }).unwrap()
}

fn metadata(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    secret_vault::encrypt(key, plaintext).unwrap()
}

fn recovery_package(space: &SpaceSummary, key: &[u8; 32]) -> RecoverySpaceKeyPackage {
    RecoverySpaceKeyPackage {
        space_id: space.space_id,
        key_epoch: space.key_epoch,
        encrypted_key_package: wrap_recovery_space_key(&MASTER_KEY, key).unwrap(),
    }
}

fn device_path(space: &SpaceSummary) -> String {
    format!("/spaces/{}/device-key-packages", space.space_id)
}

fn recovery_path(space: &SpaceSummary) -> String {
    format!("/spaces/{}/recovery-key-package", space.space_id)
}

const STORED: &str = "kamori_engine::catalog::StoredResponse";

#[tokio::test]
async fn a_device_package_gives_the_key_and_nothing_is_uploaded() {
    let device = Device::new();
    let key = [7; 32];
    let space = space(&key, vec![device.package(&key, 3)]);
    let mut transport = FakeTransport::new(vec![space.clone()], Vec::new());

    let catalog = provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .unwrap();

    assert_eq!(catalog.spaces.len(), 1);
    let entry = &catalog.spaces[0];
    assert_eq!(entry.key, Some((key, true)));
    assert_eq!(entry.summary.space_id, space.space_id);
    assert_eq!(entry.summary.key_epoch, 3);
    assert_eq!(entry.summary.history_start_seq, 4);
    assert_eq!(entry.summary.current_state_start_seq, 9);
    assert!(
        entry.summary.device_key_packages.is_empty(),
        "the packages are read already"
    );
    // No device package goes up: the device has its own. The recovery package is
    // stored again at every update, as both clients did, so a lost one comes back.
    assert_eq!(transport.posts(), vec![recovery_path(&space).as_str()]);
    let stored: PutRecoveryKeyPackageRequest = decode(transport.body_of(&recovery_path(&space)));
    assert_eq!(stored.key_epoch, 3);
    assert_eq!(
        unwrap_recovery_space_key(&MASTER_KEY, &stored.encrypted_key_package).unwrap(),
        key
    );
}

#[tokio::test]
async fn a_recovery_package_gives_the_key_and_the_device_package_is_uploaded() {
    let device = Device::new();
    let other = Device::new();
    let key = [8; 32];
    // The only device package is another device's.
    let space = space(&key, vec![other.package(&key, 3)]);
    let mut transport =
        FakeTransport::new(vec![space.clone()], vec![recovery_package(&space, &key)]);

    let catalog = provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .unwrap();

    assert_eq!(catalog.spaces[0].key, Some((key, false)));
    assert_eq!(
        transport.calls,
        vec![
            Call::Get("/spaces".to_string()),
            Call::Get("/spaces/recovery-key-packages".to_string()),
            Call::Post(
                device_path(&space),
                transport.body_of(&device_path(&space)).to_vec(),
                STORED
            ),
            Call::Post(
                recovery_path(&space),
                transport.body_of(&recovery_path(&space)).to_vec(),
                STORED
            ),
        ]
    );
    let uploaded: PutDeviceKeyPackageRequest = decode(transport.body_of(&device_path(&space)));
    assert_eq!(uploaded.package.device_id, device.id);
    assert_eq!(uploaded.package.key_epoch, 3);
    let encrypted: kamori_crypto::EncryptedGroupKey =
        rmp_serde::from_slice(&uploaded.package.encrypted_key_package).unwrap();
    assert_eq!(
        CryptoEngine::decrypt_group_key_from_peer(&encrypted, &device.hpke.private_key).unwrap(),
        key
    );
}

#[tokio::test]
async fn a_space_without_a_usable_package_is_listed_without_a_key() {
    let device = Device::new();
    let other = Device::new();
    let lost_key = [9; 32];
    // Another device's package, this device's package of an older epoch, and a
    // recovery package sealed with another account's master key.
    let mut lost = space(
        &lost_key,
        vec![other.package(&lost_key, 3), device.package(&lost_key, 2)],
    );
    lost.role = "reader".to_string();
    let foreign = RecoverySpaceKeyPackage {
        encrypted_key_package: wrap_recovery_space_key(&[5; 32], &lost_key).unwrap(),
        ..recovery_package(&lost, &lost_key)
    };
    let kept_key = [10; 32];
    let kept = space(&kept_key, vec![device.package(&kept_key, 3)]);
    let mut transport = FakeTransport::new(vec![lost.clone(), kept.clone()], vec![foreign]);

    let catalog = provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .unwrap();

    assert_eq!(
        catalog.listed,
        BTreeSet::from([lost.space_id, kept.space_id])
    );
    let entry = &catalog.spaces[0];
    assert_eq!(entry.summary.space_id, lost.space_id);
    assert_eq!(entry.summary.role, "reader");
    assert_eq!(entry.summary.encrypted_metadata, lost.encrypted_metadata);
    assert_eq!(entry.key, None);
    assert_eq!(entry.name, None);
    assert_eq!(entry.unsnapshotted, None);
    // The space after it is updated all the same.
    assert_eq!(catalog.spaces[1].key, Some((kept_key, true)));
    assert_eq!(transport.posts(), vec![recovery_path(&kept).as_str()]);
}

#[tokio::test]
async fn a_refused_package_upload_keeps_the_key() {
    let device = Device::new();
    let key = [11; 32];
    let space = space(&key, Vec::new());
    let mut transport =
        FakeTransport::new(vec![space.clone()], vec![recovery_package(&space, &key)])
            .answer(&device_path(&space), Answer::Refused)
            .answer(&recovery_path(&space), Answer::Refused);

    let catalog = provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .unwrap();

    assert_eq!(catalog.spaces[0].key, Some((key, false)));
    assert_eq!(catalog.spaces[0].name.as_deref(), Some("Family"));
    assert_eq!(
        transport.posts(),
        vec![device_path(&space).as_str(), recovery_path(&space).as_str()]
    );
}

#[tokio::test]
async fn a_temporary_upload_failure_ends_the_update() {
    let device = Device::new();
    let first_key = [12; 32];
    let first = space(&first_key, Vec::new());
    let second_key = [13; 32];
    let second = space(&second_key, vec![device.package(&second_key, 3)]);
    let mut transport = FakeTransport::new(
        vec![first.clone(), second.clone()],
        vec![recovery_package(&first, &first_key)],
    )
    .answer(&device_path(&first), Answer::Temporary);

    let error = provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .expect_err("a temporary failure ends the update");

    // The client's own error, unchanged: the client maps it as before.
    assert_eq!(error.to_string(), "the server did not answer");
    assert!(error.downcast_ref::<CloudError>().is_none());
    assert_eq!(transport.posts(), vec![device_path(&first).as_str()]);

    // A failed recovery upload ends it too, also after a refused device upload.
    let mut transport = FakeTransport::new(
        vec![first.clone(), second.clone()],
        vec![recovery_package(&first, &first_key)],
    )
    .answer(&device_path(&first), Answer::Refused)
    .answer(&recovery_path(&first), Answer::Temporary);
    assert!(
        provision_device_and_spaces(&mut transport, device.provision(None))
            .await
            .is_err()
    );
    assert_eq!(
        transport.posts(),
        vec![device_path(&first).as_str(), recovery_path(&first).as_str()]
    );
}

#[tokio::test]
async fn registration_comes_first_and_only_with_a_token() {
    let device = Device::new();
    let mut transport = FakeTransport::new(Vec::new(), Vec::new());

    let run = provision_device_and_spaces(&mut transport, device.provision(Some("enroll-1")));
    assert_send(&run);
    let catalog = run.await.unwrap();

    assert!(catalog.spaces.is_empty());
    assert!(catalog.listed.is_empty());
    let Call::Post(path, body, response) = &transport.calls[0] else {
        panic!("the registration is not first: {:?}", transport.calls);
    };
    assert_eq!(path, "/devices");
    assert_eq!(*response, "kamori_engine::catalog::RegisterDeviceResponse");
    assert_eq!(
        transport.calls[1..],
        [
            Call::Get("/spaces".to_string()),
            Call::Get("/spaces/recovery-key-packages".to_string()),
        ]
    );
    let registered: RegisterDeviceRequest = decode(body);
    assert_eq!(registered.enrollment_token, "enroll-1");
    assert_eq!(registered.device_id, device.id);
    assert_eq!(registered.signing_public_key, SIGNING_PUBLIC_KEY);
    assert_eq!(registered.hpke_public_key, device.hpke.public_key);
    assert_eq!(registered.platform, "android");
    assert_eq!(
        secret_vault::decrypt(&MASTER_KEY, &registered.encrypted_name).unwrap(),
        b"Android device"
    );
    // The device id goes as a string, as the clients have always sent it.
    #[derive(Deserialize)]
    struct TextId {
        device_id: String,
    }
    let raw: TextId = decode(body);
    assert_eq!(raw.device_id, device.id.to_string());

    let mut transport = FakeTransport::new(Vec::new(), Vec::new());
    provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .unwrap();
    assert_eq!(
        transport.calls,
        [
            Call::Get("/spaces".to_string()),
            Call::Get("/spaces/recovery-key-packages".to_string()),
        ]
    );
}

fn assert_send<T: Send>(_: &T) {}

#[tokio::test]
async fn the_metadata_name_and_marker_are_read() {
    let device = Device::new();
    let key = [14; 32];
    let marker = Unsnapshotted {
        base_space_seq: 40,
        key_epoch: 3,
        reason: UnsnapshottedReason::TooLarge,
    };
    // The desktop's form: a name and the marker.
    #[derive(Serialize)]
    struct Marked<'a> {
        name: &'a str,
        unsnapshotted: Unsnapshotted,
    }
    let marked = SpaceSummary {
        encrypted_metadata: metadata(
            &key,
            &rmp_serde::to_vec_named(&Marked {
                name: "Work",
                unsnapshotted: marker,
            })
            .unwrap(),
        ),
        ..space(&key, vec![device.package(&key, 3)])
    };
    // The phone's form: a version, a kind and a name, without a marker.
    #[derive(Serialize)]
    struct Versioned<'a> {
        version: u8,
        kind: &'a str,
        name: &'a str,
    }
    let versioned = SpaceSummary {
        encrypted_metadata: metadata(
            &key,
            &rmp_serde::to_vec_named(&Versioned {
                version: 1,
                kind: "pim",
                name: "Home",
            })
            .unwrap(),
        ),
        ..space(&key, vec![device.package(&key, 3)])
    };
    // Metadata that is no map has neither.
    let unreadable = SpaceSummary {
        encrypted_metadata: metadata(&key, b"not a map"),
        ..space(&key, vec![device.package(&key, 3)])
    };
    let mut transport = FakeTransport::new(
        vec![marked.clone(), versioned.clone(), unreadable],
        Vec::new(),
    );

    let catalog = provision_device_and_spaces(&mut transport, device.provision(None))
        .await
        .unwrap();

    assert_eq!(catalog.spaces[0].name.as_deref(), Some("Work"));
    assert_eq!(catalog.spaces[0].unsnapshotted, Some(marker));
    assert_eq!(catalog.spaces[1].name.as_deref(), Some("Home"));
    assert_eq!(catalog.spaces[1].unsnapshotted, None);
    assert_eq!(catalog.spaces[2].name, None);
    assert_eq!(catalog.spaces[2].unsnapshotted, None);
    // The name of a space read with a key the device kept.
    assert_eq!(
        space_name(&key, &versioned.encrypted_metadata).as_deref(),
        Some("Home")
    );
    assert_eq!(space_name(&[15; 32], &versioned.encrypted_metadata), None);
    // A blank name is returned as it is: each client picks its fallback.
    assert_eq!(
        space_name(&key, &metadata(&key, &named(" "))).as_deref(),
        Some(" ")
    );
}

#[test]
fn an_unknown_role_only_reads() {
    assert!(!reads_only("owner"));
    assert!(!reads_only("editor"));
    assert!(reads_only("reader"));
    assert!(reads_only("admin"));
    assert!(reads_only(""));
    // A server that sends no role lists a space that can only be read.
    #[derive(Serialize)]
    struct WithoutRole {
        space_id: Uuid,
        key_epoch: u32,
        history_start_seq: u64,
        current_state_start_seq: u64,
        #[serde(with = "serde_bytes")]
        encrypted_metadata: Vec<u8>,
        device_key_packages: Vec<DeviceKeyPackage>,
    }
    let summary: SpaceSummary = decode(
        &encode(&WithoutRole {
            space_id: Uuid::new_v4(),
            key_epoch: 1,
            history_start_seq: 0,
            current_state_start_seq: 0,
            encrypted_metadata: vec![1, 2],
            device_key_packages: Vec::new(),
        })
        .unwrap(),
    );
    assert_eq!(summary.role, "");
    assert!(reads_only(&summary.role));
}

#[test]
fn the_listing_reads_the_fields_the_server_adds() {
    // The server's summary has more than the catalog reads; they are ignored.
    #[derive(Serialize)]
    struct ServerSummary {
        space_id: Uuid,
        workspace_id: Uuid,
        role: &'static str,
        key_epoch: u32,
        history_start_seq: u64,
        current_state_start_seq: u64,
        #[serde(with = "serde_bytes")]
        encrypted_metadata: Vec<u8>,
        device_key_packages: Vec<DeviceKeyPackage>,
        created_at_unix_ms: i64,
    }
    #[derive(Serialize)]
    struct ServerList {
        spaces: Vec<ServerSummary>,
    }
    let space_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let listed: ListSpacesResponse = decode(
        &encode(&ServerList {
            spaces: vec![ServerSummary {
                space_id,
                workspace_id: Uuid::new_v4(),
                role: "editor",
                key_epoch: 2,
                history_start_seq: 5,
                current_state_start_seq: 6,
                encrypted_metadata: vec![3; 4],
                device_key_packages: vec![DeviceKeyPackage {
                    device_id,
                    key_epoch: 2,
                    encrypted_key_package: vec![4; 5],
                }],
                created_at_unix_ms: 1,
            }],
        })
        .unwrap(),
    );
    let summary = &listed.spaces[0];
    assert_eq!(summary.space_id, space_id);
    assert_eq!(summary.role, "editor");
    assert_eq!(summary.encrypted_metadata, vec![3; 4]);
    assert_eq!(summary.device_key_packages[0].device_id, device_id);
    assert_eq!(
        summary.device_key_packages[0].encrypted_key_package,
        vec![4; 5]
    );
    // A stored answer and a registration answer decode as the phone reads them.
    let stored: StoredResponse = decode(&encode(&StoredResponse { stored: true }).unwrap());
    assert!(stored.stored);
}

#[test]
fn usable_space_key_prefers_the_device_package_of_the_current_epoch() {
    let device = Device::new();
    let own = [16; 32];
    let recovered = [17; 32];
    let summary = space(&own, vec![device.package(&own, 3)]);
    let recovery = HashMap::from([(
        (summary.space_id, 3),
        wrap_recovery_space_key(&MASTER_KEY, &recovered).unwrap(),
    )]);

    let found = usable_space_key(
        &summary,
        device.id,
        &device.hpke.private_key,
        &recovery,
        &MASTER_KEY,
    );
    assert_eq!(found, Some((own, true)));

    // An undecodable device package falls back to the recovery package.
    let mut broken = summary.clone();
    broken.device_key_packages[0].encrypted_key_package = vec![0xc1];
    let found = usable_space_key(
        &broken,
        device.id,
        &device.hpke.private_key,
        &recovery,
        &MASTER_KEY,
    );
    assert_eq!(found, Some((recovered, false)));
    assert!(unwrap_recovery_space_key(&MASTER_KEY, &[0xc1]).is_err());
}
