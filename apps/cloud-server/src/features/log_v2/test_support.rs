//! A database of its own for each test of the v2 log: the schema has a fixed
//! name, so tests in one database would see each other's rows. A server over
//! it. And whole logs, signed by devices and put there past the routes.

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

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
            self, AEAD_SUITE_XCHACHA20_POLY1305, ChainId, EntryRef, KIND_CHECKPOINT,
            KIND_GENERATION_CLOSE, KIND_MANIFEST, KIND_OPERATION, LogEntry, OrdinarySection,
            Section,
        },
        manifest::{
            Closed, DeviceSlot, ForkProof, ManifestSection, Member, Role, Source, SourceKind,
            manifest_genesis,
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

use super::{
    append::{self, Batch, Uploaded},
    schema,
    store::{Certificates, NAMED_CERTIFICATE, NAMED_IDENTITY},
};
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
        Self::create_with(8).await
    }

    /// The same behind a pool of so many connections.
    pub(super) async fn create_with(connections: u32) -> TestDatabase {
        let database = Self::migrated_with(connections).await;
        schema::install(&database.pool).await.expect("install");
        database
    }

    /// The release migrations only.
    pub(super) async fn migrated() -> TestDatabase {
        Self::migrated_with(8).await
    }

    async fn migrated_with(connections: u32) -> TestDatabase {
        let name = format!("kamori_v2_{}", Uuid::new_v4().simple());
        administer(format!("CREATE DATABASE {name}")).await;
        let pool = PgPoolOptions::new()
            .max_connections(connections)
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
        TestServer::start_with(8, adjust).await
    }

    /// `start` over a pool of so many connections; `start` itself has 8.
    pub(crate) async fn start_with(
        connections: u32,
        adjust: impl FnOnce(&mut Config),
    ) -> TestServer {
        let database = TestDatabase::create_with(connections).await;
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

/// What the server logs under the subscriber of this log.
#[derive(Clone, Default)]
pub(crate) struct CapturedLog(Arc<Mutex<Vec<u8>>>);

impl CapturedLog {
    pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
    }

    /// The lines with `part`.
    pub(crate) fn lines_with(&self, part: &str) -> Vec<String> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        let lines = text.lines().filter(|line| line.contains(part));
        lines.map(str::to_owned).collect()
    }
}

impl io::Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) const SCOPE: &str = "https://api.kamori.app";
const MODULE: &str = "calendar";

/// A body and its signature.
pub(super) type Signed = (Vec<u8>, Vec<u8>);

/// A device with its keys and certificate, and the identity of its account.
pub(crate) struct Device {
    pub id: Uuid,
    /// The hash of the account's identity.
    pub account: [u8; 32],
    pub certificate_hash: [u8; 32],
    account_seed: [u8; 32],
    seed: [u8; 32],
    key: SigningKey,
    certificate: DeviceCertificate,
    signed_certificate: Signed,
    signed_identity: Signed,
}

impl Device {
    /// The device of `seed`, of an account of its own.
    pub(crate) fn new(seed: u8) -> Device {
        Device::of(&[seed; 32], &[seed; 32], Uuid::from_bytes([seed; 16]), 1)
    }

    /// A new device of a new account.
    pub(crate) fn random() -> Device {
        let id = Uuid::new_v4();
        let seed = kdf::sha256(id.as_bytes());
        Device::of(&seed, &seed, id, 1)
    }

    /// The device of `seed`, of the same account.
    pub(crate) fn sibling(&self, seed: u8) -> Device {
        Device::of(
            &self.account_seed,
            &[seed; 32],
            Uuid::from_bytes([seed; 16]),
            1,
        )
    }

    /// A new device of the same account. Those of `sibling` have one id for one
    /// seed, whatever the account.
    pub(crate) fn random_sibling(&self) -> Device {
        let id = Uuid::new_v4();
        Device::of(&self.account_seed, &kdf::sha256(id.as_bytes()), id, 1)
    }

    /// The same device under its next certificate.
    pub(crate) fn renewed(&self) -> Device {
        let cert_generation = self.certificate.cert_generation + 1;
        Device::of(&self.account_seed, &self.seed, self.id, cert_generation)
    }

    fn of(account_seed: &[u8; 32], seed: &[u8; 32], id: Uuid, cert_generation: u32) -> Device {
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
            cert_generation,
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
            seed: *seed,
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

    /// The request of this entry alone, with a package for each recipient of the
    /// epoch it opens.
    pub(crate) fn request(&self) -> (Batch, Uploaded) {
        request_of(&[self])
    }

    /// The answer of `space` to that request.
    pub(crate) fn offer(&self, space: &mut ServerSpace, certificates: &Certificates) -> Appended {
        let (batch, uploaded) = self.request();
        batch.offer(space, certificates, &uploaded)
    }
}

/// A key package of the right form, all that a server sees of one; past its
/// header it is `mark`.
pub(crate) fn sealed(mark: u8) -> Vec<u8> {
    let mut package = vec![mark; KEY_PACKAGE_BYTES];
    package[..3].copy_from_slice(&[0x02, 0x00, 0x01]);
    package
}

/// One request of `entries`, with all that each has beside it. Its packages have
/// the mark 7.
pub(crate) fn request_of(entries: &[&Stored]) -> (Batch, Uploaded) {
    let package = sealed(7);
    let signed = |body: &[u8], signature: &[u8]| append::Signed {
        body: body.to_vec(),
        signature: signature.to_vec(),
    };
    let mut batch = Batch {
        entries: vec![],
        evidence: vec![],
        packages: vec![],
    };
    for stored in entries {
        batch.entries.push(signed(&stored.body, &stored.signature));
        batch
            .evidence
            .extend(stored.evidence.iter().map(|(b, s)| signed(b, s)));
        // One that does not parse is a test's too: it opens nothing.
        if let Ok(entry) = LogEntry::parse(&stored.body) {
            let opened = entry.opens_epoch().into_iter();
            let recipients = opened.flat_map(ManifestSection::recipients);
            batch
                .packages
                .extend(recipients.map(|to| (to, package.clone())));
        }
    }
    let ciphertexts = entries
        .iter()
        .filter_map(|stored| stored.ciphertext.clone());
    (batch, Uploaded::of(ciphertexts.collect()))
}

/// The cursor of a device that has nothing yet.
pub(crate) const START: (u64, [u8; 32]) = (0, [0; 32]);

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

    /// The cursor behind the first `count` entries: the number and `log_hash`.
    pub(crate) fn cursor(&self, count: usize) -> (u64, [u8; 32]) {
        let mut log_hash = START.1;
        for stored in &self.entries[..count] {
            log_hash = kdf::sha256(&[log_hash, stored.hash()].concat());
        }
        (count as u64, log_hash)
    }

    /// Lets the core find the certificate of `device`.
    pub(crate) fn know(&mut self, device: &Device) {
        self.certificates
            .0
            .insert(device.certificate_hash, device.certificate.clone());
    }

    /// Adds an entry; the core has to accept it.
    pub(crate) fn take(&mut self, stored: Stored) -> EntryRef {
        self.try_take(stored).expect("an entry the core accepts")
    }

    /// The same, unless the core refuses the entry.
    pub(crate) fn try_take(&mut self, stored: Stored) -> Result<EntryRef, ErrorCode> {
        let entry_ref = stored.entry_ref();
        let answers = stored.offer(&mut self.space, &self.certificates).answers;
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0]?, entry_ref);
        if let Section::Checkpoint(section) = stored.entry().section {
            self.checkpoint = Some((entry_ref.entry_hash, section.checkpoint_seq));
        }
        self.entries.push(stored);
        Ok(entry_ref)
    }

    /// The next entry of `author`, signed and not added.
    fn draft(&self, author: &Device, content_kind: u8, section: Section) -> Stored {
        self.draft_with(author, content_kind, section, |_| {})
    }

    /// The same with `change`, signed after it.
    fn draft_with(
        &self,
        author: &Device,
        content_kind: u8,
        section: Section,
        change: impl FnOnce(&mut LogEntry),
    ) -> Stored {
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
        let mut entry = LogEntry {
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
        change(&mut entry);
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
        self.operation_with(author, |_| {})
    }

    /// The same with `change`, signed after it.
    pub(crate) fn operation_with(
        &self,
        author: &Device,
        change: impl FnOnce(&mut LogEntry),
    ) -> Stored {
        let ciphertext = Uuid::new_v4().as_bytes().repeat(4);
        self.operation_of(author, ciphertext, change)
    }

    /// The same with a ciphertext of the test's own.
    pub(crate) fn operation_of(
        &self,
        author: &Device,
        ciphertext: Vec<u8>,
        change: impl FnOnce(&mut LogEntry),
    ) -> Stored {
        let section = OrdinarySection {
            stream_id: Uuid::new_v4(),
            parents: vec![],
            aead_suite: AEAD_SUITE_XCHACHA20_POLY1305,
            nonce: [4; 24],
            ciphertext_len: ciphertext.len() as u64,
            ciphertext_sha256: kdf::sha256(&ciphertext),
        };
        Stored {
            ciphertext: Some(ciphertext),
            ..self.draft_with(author, KIND_OPERATION, Section::Ordinary(section), change)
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

    /// The next manifest, with the certificate of `renewed` in the place of the
    /// one its device had.
    pub(crate) fn renewal(&self, author: &Device, renewed: &Device) -> Stored {
        self.manifest(author, |next| {
            let slots = next.members.iter_mut().flat_map(|m| &mut m.devices);
            for slot in slots.filter(|slot| slot.device_id == renewed.id) {
                slot.device_certificate_hash = renewed.certificate_hash;
            }
        })
    }

    /// The next manifest, which closes the chain of `device` at its head and
    /// gives the device a new one.
    pub(crate) fn reopening(&self, author: &Device, device: &Device) -> Stored {
        self.manifest(author, |next| {
            let head = self.head(&take_out(next, device));
            add(next, device, Role::Editor);
            close(
                next,
                Closed {
                    chain: head.chain,
                    position: head.position,
                    entry_hash: head.entry_hash,
                    fork: None,
                },
            );
        })
    }

    /// The next manifest, which closes the chain of `forked` right before
    /// `taken`, an entry of the log, by the proof of `other`, an entry of the same
    /// place. The device gets a new chain if it is to stay.
    pub(crate) fn fork_closure(
        &self,
        author: &Device,
        forked: &Device,
        (taken, other): (&Stored, &Stored),
        stays: bool,
    ) -> Stored {
        let mut hashes = [taken.hash(), other.hash()];
        hashes.sort();
        let fork = taken.entry();
        let closure = self.manifest(author, |next| {
            take_out(next, forked);
            if stays {
                add(next, forked, Role::Editor);
            }
            close(
                next,
                Closed {
                    chain: fork.chain,
                    position: fork.position - 1,
                    entry_hash: fork.prev_entry_hash,
                    fork: Some(ForkProof {
                        fork_position: fork.position,
                        hash_a: hashes[0],
                        hash_b: hashes[1],
                    }),
                },
            );
        });
        Stored {
            evidence: vec![(other.body.clone(), other.signature.clone())],
            ..closure
        }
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

    /// The entry that closes the generation behind the last checkpoint. The log
    /// itself takes none: it comes only with the genesis of the next generation.
    pub(crate) fn generation_close(&self, author: &Device) -> Stored {
        self.draft(author, KIND_GENERATION_CLOSE, Section::GenerationClose)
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
                devices: vec![slot],
                ..without_devices(device.account, role)
            },
        ),
    }
}

/// A member of `account` with no devices.
pub(crate) fn without_devices(account: [u8; 32], role: Role) -> Member {
    Member {
        account_identity_hash: account,
        identity_generation: 1,
        sources: vec![Source {
            kind: SourceKind::Direct,
            role,
            category_space_id: None,
        }],
        devices: vec![],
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

/// Until a statement of this database waits for a lock.
pub(crate) async fn somebody_waits(pool: &PgPool) {
    all_wait(pool, 1).await;
}

/// Until `count` statements of this database wait for locks.
pub(crate) async fn all_wait(pool: &PgPool, count: i64) {
    wait_for(pool, count, "0 seconds").await;
}

/// Until a statement of this database has run for `term` and waits for a lock.
pub(crate) async fn waits_for(pool: &PgPool, term: &str) {
    wait_for(pool, 1, term).await;
}

async fn wait_for(pool: &PgPool, count: i64, term: &str) {
    let waiting = async {
        loop {
            let waits: bool = sqlx::query_scalar(
                "SELECT count(*) >= $2 FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock' \
                     AND clock_timestamp() - query_start >= $1::text::interval",
            )
            .bind(term)
            .bind(count)
            .fetch_one(pool)
            .await
            .unwrap();
            if waits {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("a wait for the lock");
}

/// Runs `statement`, whose `$1` is the space, on one row.
pub(crate) async fn spoil(pool: &PgPool, space_id: Uuid, statement: &'static str) {
    let done = sqlx::query(statement)
        .bind(space_id)
        .execute(pool)
        .await
        .expect(statement);
    assert_eq!(done.rows_affected(), 1, "{statement}");
}

/// Makes every `entry_hash` and `log_hash` right for the bodies that are there now.
pub(crate) async fn rehash(pool: &PgPool, space_id: Uuid) {
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT space_seq, body FROM log_v2.entries WHERE space_id = $1 ORDER BY space_seq",
    )
    .bind(space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let mut log_hash = [0; 32];
    for (space_seq, body) in rows {
        let entry_hash = entry::entry_hash(&body);
        log_hash = kdf::sha256(&[log_hash, entry_hash].concat());
        sqlx::query(
            "UPDATE log_v2.entries SET log_hash = $3, entry_hash = $4 \
             WHERE space_id = $1 AND space_seq = $2",
        )
        .bind(space_id)
        .bind(space_seq)
        .bind(&log_hash[..])
        .bind(&entry_hash[..])
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE log_v2.spaces SET head_log_hash = $2 WHERE space_id = $1")
        .bind(space_id)
        .bind(&log_hash[..])
        .execute(pool)
        .await
        .unwrap();
}
