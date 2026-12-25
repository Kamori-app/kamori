//! A database of its own for each test of the v2 log: the schema has a fixed
//! name, so tests in one database would see each other's rows. A server over
//! it. And whole logs, signed by devices and put there past the routes.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use kamori_crypto::v2::{
    epoch,
    error::ErrorCode,
    identity::{
        AccountIdentity, DeviceCertificate, sign_account_identity, sign_device_certificate,
    },
    kdf,
    kem_key::KemPublicKey,
    key_package::KEY_PACKAGE_BYTES,
    log::{
        bounds::CHECKPOINT_STATE_MAX_BYTES,
        checkpoint::{CheckpointSection, REPLACES_PREFIX_NONE, checkpoint_genesis},
        entry::{
            self, AEAD_SUITE_XCHACHA20_POLY1305, ChainId, EntryRef, KIND_CHECKPOINT, KIND_MANIFEST,
            KIND_OPERATION, LogEntry, OrdinarySection, Section,
        },
        manifest::{
            Closed, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind, manifest_genesis,
        },
        rights,
        server::{Appended, ServerSpace},
        state::compute_state,
        transition::EntryLookup,
    },
    log_kind,
    sig::{SigAlg, SigningKey},
    tlv::Tlv,
};
use sqlx::{
    PgPool, Postgres, Transaction,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tower::ServiceExt;
use uuid::Uuid;

use super::{schema, store::Certificates};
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
    pub device: Device,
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
        self.session_of(Device::random(), true).await
    }

    /// One that is not enrolled has a session without a device.
    pub(crate) async fn session_of(&self, device: Device, enrolled: bool) -> Session {
        let pool = &self.database.pool;
        let device_id = enrolled.then_some(device.id);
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
        Session { device, token }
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

const SCOPE: &str = "https://api.kamori.app";
const MODULE: &str = "calendar";

/// The kinds of `log_v2.named`.
pub(super) const NAMED_CERTIFICATE: i16 = 1;
pub(super) const NAMED_IDENTITY: i16 = 2;

/// A body and its signature.
type Signed = (Vec<u8>, Vec<u8>);

/// A device with its keys and certificate, and the identity of its account.
pub(crate) struct Device {
    pub id: Uuid,
    /// The hash of the account's identity.
    pub account: [u8; 32],
    pub certificate_hash: [u8; 32],
    account_seed: [u8; 32],
    key: SigningKey,
    certificate: DeviceCertificate,
    signed_certificate: Signed,
    signed_identity: Signed,
}

impl Device {
    /// The device of `seed`, of an account of its own.
    pub(crate) fn new(seed: u8) -> Device {
        Device::of(&[seed; 32], &[seed; 32], Uuid::from_bytes([seed; 16]))
    }

    /// A new device of a new account.
    pub(crate) fn random() -> Device {
        let id = Uuid::new_v4();
        let seed = kdf::sha256(id.as_bytes());
        Device::of(&seed, &seed, id)
    }

    /// The device of `seed`, of the same account.
    pub(crate) fn sibling(&self, seed: u8) -> Device {
        Device::of(
            &self.account_seed,
            &[seed; 32],
            Uuid::from_bytes([seed; 16]),
        )
    }

    fn of(account_seed: &[u8; 32], seed: &[u8; 32], id: Uuid) -> Device {
        let account_key = SigningKey::from_seed(&kdf::sha256(account_seed));
        let identity = AccountIdentity {
            service_scope: SCOPE.to_owned(),
            identity_generation: 1,
            sig_public_key: account_key.public_key(),
            recovery_kem_public_key: KemPublicKey::from_private_seed(account_seed),
            ext: Tlv::default(),
        };
        let (body, signature) = sign_account_identity(&account_key, &identity).expect("identity");
        let signed_identity = (body, signature.to_bytes());
        let key = SigningKey::from_seed(seed);
        let certificate = DeviceCertificate {
            service_scope: SCOPE.to_owned(),
            account_identity_hash: identity.hash(),
            identity_generation: 1,
            device_id: id,
            cert_generation: 1,
            sig_public_key: key.public_key(),
            kem_generation: 1,
            kem_public_key: KemPublicKey::from_private_seed(seed),
            device_modules: vec![MODULE.to_owned()],
            issued_at: 0,
            ext: Tlv::default(),
        };
        let (body, signature) =
            sign_device_certificate(&account_key, &certificate).expect("certificate");
        Device {
            id,
            account: identity.hash(),
            certificate_hash: certificate.hash(),
            account_seed: *account_seed,
            key,
            certificate,
            signed_certificate: (body, signature.to_bytes()),
            signed_identity,
        }
    }

    /// Stores its certificate and the identity of its account, as the stand
    /// does before a device writes.
    pub(crate) async fn publish(&self, pool: &PgPool) {
        for (statement, hash, (body, signature)) in [
            (
                "INSERT INTO log_v2.certificates VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                &self.certificate_hash,
                &self.signed_certificate,
            ),
            (
                "INSERT INTO log_v2.identities VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                &self.account,
                &self.signed_identity,
            ),
        ] {
            sqlx::query(statement)
                .bind(&hash[..])
                .bind(body)
                .bind(signature)
                .execute(pool)
                .await
                .expect("publish the device");
        }
    }

    fn slot(&self, chain_segment: u64) -> DeviceSlot {
        DeviceSlot {
            device_id: self.id,
            chain_segment,
            device_certificate_hash: self.certificate_hash,
        }
    }
}

/// An entry with all that came beside it but the key packages.
#[derive(Clone)]
pub(crate) struct Stored {
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
    pub ciphertext: Option<Vec<u8>>,
    /// The entries a fork closure proves with.
    pub evidence: Vec<Signed>,
}

impl Stored {
    pub(crate) fn hash(&self) -> [u8; 32] {
        entry::entry_hash(&self.body)
    }

    pub(crate) fn entry(&self) -> LogEntry {
        LogEntry::parse(&self.body).expect("a stored entry")
    }

    pub(crate) fn entry_ref(&self) -> EntryRef {
        self.entry().entry_ref(self.hash())
    }

    /// The answer of `space` to a request of this entry, with a package for
    /// each recipient of the epoch it opens.
    pub(crate) fn offer(&self, space: &mut ServerSpace, certificates: &Certificates) -> Appended {
        // Of the right form: the server does not open them.
        let mut package = vec![7; KEY_PACKAGE_BYTES];
        package[..3].copy_from_slice(&[0x02, 0x00, 0x01]);
        let entry = self.entry();
        let recipients = entry.opens_epoch().into_iter();
        let packages: Vec<_> = recipients
            .flat_map(ManifestSection::recipients)
            .map(|to| (to, &package[..]))
            .collect();
        let evidence: Vec<_> = self
            .evidence
            .iter()
            .map(|(b, s)| (&b[..], &s[..]))
            .collect();
        let uploaded = self.ciphertext.as_deref();
        space.append(
            &[(&self.body, &self.signature)],
            &evidence,
            &packages,
            certificates,
            &|sha256| {
                uploaded
                    .filter(|bytes| kdf::sha256(bytes) == *sha256)
                    .map(|bytes| bytes.len() as u64)
            },
        )
    }
}

/// A log the core took entry by entry, and the space that took it.
pub(crate) struct Log {
    pub space_id: Uuid,
    pub space: ServerSpace,
    pub entries: Vec<Stored>,
    pub certificates: Certificates,
    /// The hash of the last checkpoint and its number.
    checkpoint: Option<([u8; 32], u64)>,
}

impl Log {
    /// The log of a space that `owner` begins; the other devices of its account
    /// are owners too, the rest editors.
    pub(crate) fn begin(space_id: Uuid, owner: &Device, others: &[&Device]) -> Log {
        let mut log = Log {
            space_id,
            space: ServerSpace::genesis(space_id, 1, [0; 32], None, CHECKPOINT_STATE_MAX_BYTES)
                .expect("a new space"),
            entries: vec![],
            certificates: Certificates(HashMap::new()),
            checkpoint: None,
        };
        let genesis = manifest_genesis(&space_id, 1, &[0; 32]);
        let mut section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: genesis,
            key_epoch: 1,
            epoch_key_commitment: commitment(&space_id, 1),
            module_id: MODULE.to_owned(),
            members: vec![],
            closed_chains: vec![],
        };
        add(&mut section, owner, Role::Owner);
        for device in others {
            log.know(device);
            add(&mut section, device, Role::Editor);
        }
        log.know(owner);
        let genesis = log.draft(owner, KIND_MANIFEST, Section::Manifest(section));
        log.take(genesis);
        log
    }

    /// Lets the core find the certificate of `device`.
    pub(crate) fn know(&mut self, device: &Device) {
        self.certificates
            .0
            .insert(device.certificate_hash, device.certificate.clone());
    }

    /// Adds an entry; the core has to accept it.
    pub(crate) fn take(&mut self, stored: Stored) -> EntryRef {
        let entry_ref = stored.entry_ref();
        let answers = stored.offer(&mut self.space, &self.certificates).answers;
        assert_eq!(answers, [Ok::<_, ErrorCode>(entry_ref)]);
        if let Section::Checkpoint(section) = stored.entry().section {
            self.checkpoint = Some((entry_ref.entry_hash, section.checkpoint_seq));
        }
        self.entries.push(stored);
        entry_ref
    }

    /// The next entry of `author`, signed and not added.
    fn draft(&self, author: &Device, content_kind: u8, section: Section) -> Stored {
        let (manifest_hash, key_epoch, chain_segment) = match self.space.current_manifest() {
            Some((hash, manifest)) => {
                let slot = manifest.device(&author.id).map(|(_, slot)| slot);
                // One taken out goes on in its first segment.
                let segment = slot.map_or(1, |slot| slot.chain_segment);
                (hash, manifest.key_epoch, segment)
            }
            None => (manifest_genesis(&self.space_id, 1, &[0; 32]), 1, 1),
        };
        let chain = ChainId {
            device_id: author.id,
            chain_segment,
        };
        let head = self.head(&chain);
        let entry = LogEntry {
            content_kind,
            space_id: self.space_id,
            log_generation: 1,
            chain,
            position: head.position + 1,
            prev_entry_hash: head.entry_hash,
            device_certificate_hash: author.certificate_hash,
            op_id: Uuid::new_v4(),
            key_epoch,
            manifest_hash,
            checkpoint_ref: self.checkpoint.map(|(hash, _)| hash),
            seen_heads: vec![],
            section,
            ext: Tlv::default(),
        };
        let body = entry.encode().expect("a well-formed entry");
        let alg = match content_kind {
            0x80.. => SigAlg::Hybrid,
            _ => SigAlg::Ed25519,
        };
        let signature = log_kind::sign(&author.key, alg, &body).expect("a signable entry");
        Stored {
            body,
            signature: signature.to_bytes(),
            ciphertext: None,
            evidence: vec![],
        }
    }

    /// The head of `chain`, at position 0 before its first entry.
    pub(crate) fn head(&self, chain: &ChainId) -> EntryRef {
        self.space.head(chain).unwrap_or_else(|| EntryRef {
            chain: *chain,
            position: 0,
            entry_hash: entry::chain_genesis(&self.space_id, 1, chain),
        })
    }

    /// An operation of `author` in a stream of its own.
    pub(crate) fn operation(&self, author: &Device) -> Stored {
        let stream_id = Uuid::new_v4();
        let ciphertext = stream_id.as_bytes().repeat(4);
        let section = OrdinarySection {
            stream_id,
            parents: vec![],
            aead_suite: AEAD_SUITE_XCHACHA20_POLY1305,
            nonce: [4; 24],
            ciphertext_len: ciphertext.len() as u64,
            ciphertext_sha256: kdf::sha256(&ciphertext),
        };
        Stored {
            ciphertext: Some(ciphertext),
            ..self.draft(author, KIND_OPERATION, Section::Ordinary(section))
        }
    }

    /// The next manifest, the current one with `change`.
    pub(crate) fn manifest(
        &self,
        author: &Device,
        change: impl FnOnce(&mut ManifestSection),
    ) -> Stored {
        let (hash, current) = self.space.current_manifest().expect("a manifest");
        let mut next = current.clone();
        next.manifest_seq += 1;
        next.prev_manifest_hash = hash;
        change(&mut next);
        self.draft(author, KIND_MANIFEST, Section::Manifest(next))
    }

    /// The next manifest, which opens an epoch without `removed`: their chains
    /// are closed at their heads.
    pub(crate) fn rotation(&self, author: &Device, removed: &[&Device]) -> Stored {
        self.manifest(author, |next| {
            for device in removed {
                let head = self.head(&take_out(next, device));
                close(
                    next,
                    Closed {
                        chain: head.chain,
                        position: head.position,
                        entry_hash: head.entry_hash,
                        fork: None,
                    },
                );
            }
            self.open_epoch(next);
        })
    }

    /// Moves a manifest to the next epoch.
    pub(crate) fn open_epoch(&self, next: &mut ManifestSection) {
        next.key_epoch += 1;
        next.epoch_key_commitment = commitment(&self.space_id, next.key_epoch);
    }

    /// The next checkpoint, over all the log has.
    pub(crate) fn checkpoint(&self, author: &Device) -> Stored {
        let (_, manifest) = self.space.current_manifest().expect("a manifest");
        let slots = manifest.members.iter().flat_map(|m| &m.devices);
        let mut frontier: Vec<EntryRef> = slots.map(|slot| self.head(&slot.chain())).collect();
        frontier.extend(manifest.closed_chains.iter().map(|closed| EntryRef {
            chain: closed.chain,
            position: closed.position,
            entry_hash: closed.entry_hash,
        }));
        frontier.sort();
        let set = rights::checkpoint_set(&[], &frontier, &self.space).expect("the set");
        let counted: Vec<(EntryRef, &LogEntry)> = set
            .iter()
            .map(|at| (*at, self.space.by_hash(&at.entry_hash).expect("an entry")))
            .filter(|(_, entry)| {
                entry.content_kind < 0x80
                    && rights::check_entry_rights(entry, &self.space, &self.space).is_ok()
            })
            .collect();
        let state = compute_state(&counted, None).encode().expect("the state");
        let section = CheckpointSection {
            checkpoint_seq: self.checkpoint.map_or(1, |(_, seq)| seq + 1),
            prev_checkpoint_hash: self
                .checkpoint
                .map_or_else(|| checkpoint_genesis(&self.space_id, 1), |(hash, _)| hash),
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        };
        self.draft(author, KIND_CHECKPOINT, Section::Checkpoint(section))
    }
}

/// The commitment of `space_id` to the key of `key_epoch`.
fn commitment(space_id: &Uuid, key_epoch: u32) -> [u8; 32] {
    let key = kdf::sha256(&key_epoch.to_be_bytes());
    epoch::key_commitment(&key, space_id, key_epoch)
}

/// Puts `device` in the manifest, with `role` if its account is new there.
pub(crate) fn add(manifest: &mut ManifestSection, device: &Device, role: Role) {
    let slot = device.slot(manifest.manifest_seq);
    let members = &mut manifest.members;
    match members.binary_search_by_key(&device.account, |m| m.account_identity_hash) {
        Ok(at) => {
            let devices = &mut members[at].devices;
            devices.push(slot);
            devices.sort_by_key(|slot| slot.device_id);
        }
        Err(at) => members.insert(
            at,
            Member {
                account_identity_hash: device.account,
                identity_generation: 1,
                sources: vec![Source {
                    kind: SourceKind::Direct,
                    role,
                    category_space_id: None,
                }],
                devices: vec![slot],
            },
        ),
    }
}

/// Takes `device` out of the manifest and gives its chain, which the manifest
/// has to close.
pub(crate) fn take_out(manifest: &mut ManifestSection, device: &Device) -> ChainId {
    let (_, slot) = manifest.device(&device.id).expect("a device of the space");
    let chain = slot.chain();
    for member in &mut manifest.members {
        member.devices.retain(|slot| slot.device_id != device.id);
    }
    chain
}

pub(crate) fn close(manifest: &mut ManifestSection, closed: Closed) {
    manifest.closed_chains.push(closed);
    manifest.closed_chains.sort_by_key(|closed| closed.chain);
}

/// Writes a whole log past the routes: all the rows that accepting its entries
/// would leave, but the key packages. `Device::publish` stores the certificates.
pub(crate) async fn seed(pool: &PgPool, space_id: Uuid, log: &[Stored]) {
    let mut tx = pool.begin().await.expect("begin");
    seed_in(&mut tx, space_id, log).await;
    tx.commit().await.expect("commit the log");
}

/// `seed` in a transaction of the caller. Of a log that is there in part it
/// adds the rest.
pub(crate) async fn seed_in(tx: &mut Transaction<'_, Postgres>, space_id: Uuid, log: &[Stored]) {
    let entries: Vec<LogEntry> = log.iter().map(Stored::entry).collect();
    let hashes: Vec<[u8; 32]> = log.iter().map(Stored::hash).collect();
    // By the first entry that names it.
    let mut named: Vec<((i16, [u8; 32]), usize)> = vec![];
    let mut evidence: Vec<(usize, &Signed)> = vec![];
    let mut readers: HashMap<Uuid, Option<i64>> = HashMap::new();
    let mut op_taken = vec![true; log.len()];
    let mut chains: HashMap<ChainId, Vec<usize>> = HashMap::new();
    let mut closed_before: Vec<Closed> = vec![];
    for (at, entry) in entries.iter().enumerate() {
        chains.entry(entry.chain).or_default().push(at);
        named.push(((NAMED_CERTIFICATE, entry.device_certificate_hash), at));
        let Section::Manifest(manifest) = &entry.section else {
            continue;
        };
        // The author stands in a manifest, so its identity is named with it.
        for member in &manifest.members {
            named.push(((NAMED_IDENTITY, member.account_identity_hash), at));
            named.extend(
                member
                    .devices
                    .iter()
                    .map(|slot| ((NAMED_CERTIFICATE, slot.device_certificate_hash), at)),
            );
        }
        for closed in &manifest.closed_chains {
            // A closure only carried over frees nothing and proves nothing.
            if closed_before.contains(closed) {
                continue;
            }
            for &cut in chains.get(&closed.chain).into_iter().flatten() {
                if entries[cut].position > closed.position && cut != at {
                    op_taken[cut] = false;
                }
            }
            for signed in &log[at].evidence {
                let hash = entry::entry_hash(&signed.0);
                let proves = closed
                    .fork
                    .is_some_and(|fork| [fork.hash_a, fork.hash_b].contains(&hash));
                if proves && !hashes[..at].contains(&hash) {
                    let proof = LogEntry::parse(&signed.0).expect("the evidence");
                    named.push(((NAMED_CERTIFICATE, proof.device_certificate_hash), at));
                    evidence.push((at, signed));
                }
            }
        }
        closed_before.clone_from(&manifest.closed_chains);
        for last_seq in readers.values_mut() {
            *last_seq = last_seq.or(Some(seq(at)));
        }
        let slots = manifest.members.iter().flat_map(|m| &m.devices);
        readers.extend(slots.map(|slot| (slot.device_id, None)));
    }

    let mut log_hashes = vec![];
    let mut log_hash = [0; 32];
    for hash in &hashes {
        log_hash = kdf::sha256(&[log_hash, *hash].concat());
        log_hashes.push(log_hash);
    }
    sqlx::query(
        "INSERT INTO log_v2.spaces VALUES ($1, 1, $2, $3, $4) ON CONFLICT (space_id) \
         DO UPDATE SET head_seq = excluded.head_seq, head_log_hash = excluded.head_log_hash",
    )
    .bind(space_id)
    .bind(vec![0_u8; 32])
    .bind(log.len() as i64)
    .bind(&log_hash[..])
    .execute(&mut **tx)
    .await
    .expect("insert the space");
    for (at, entry) in entries.iter().enumerate() {
        sqlx::query(
            "INSERT INTO log_v2.entries VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
             ON CONFLICT (space_id, space_seq) DO UPDATE SET op_taken = excluded.op_taken",
        )
        .bind(space_id)
        .bind(seq(at))
        .bind(&log_hashes[at][..])
        .bind(&hashes[at][..])
        .bind(entry.chain.device_id)
        .bind(entry.chain.chain_segment.cast_signed())
        .bind(entry.position.cast_signed())
        .bind(i16::from(entry.content_kind))
        .bind(entry.op_id)
        .bind(op_taken[at])
        .bind(&log[at].body)
        .bind(&log[at].signature)
        .bind(&log[at].ciphertext)
        .execute(&mut **tx)
        .await
        .expect("insert an entry");
    }
    for (device_id, last_seq) in readers {
        sqlx::query(
            "INSERT INTO log_v2.readers VALUES ($1, $2, $3) ON CONFLICT (space_id, device_id) \
             DO UPDATE SET last_seq = excluded.last_seq",
        )
        .bind(space_id)
        .bind(device_id)
        .bind(last_seq)
        .execute(&mut **tx)
        .await
        .expect("insert a reader");
    }
    let mut first: HashMap<(i16, [u8; 32]), usize> = HashMap::new();
    for (name, at) in named {
        first.entry(name).or_insert(at);
    }
    for ((kind, hash), at) in first {
        sqlx::query("INSERT INTO log_v2.named VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
            .bind(space_id)
            .bind(kind)
            .bind(&hash[..])
            .bind(seq(at))
            .execute(&mut **tx)
            .await
            .expect("insert a name");
    }
    for (at, (body, signature)) in evidence {
        sqlx::query(
            "INSERT INTO log_v2.evidence VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(space_id)
        .bind(seq(at))
        .bind(&entry::entry_hash(body)[..])
        .bind(body)
        .bind(signature)
        .execute(&mut **tx)
        .await
        .expect("insert the evidence");
    }
}

/// The `space_seq` of the entry at `at` of a log.
fn seq(at: usize) -> i64 {
    at as i64 + 1
}
