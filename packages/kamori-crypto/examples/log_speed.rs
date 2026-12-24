//! How long the client's view of a log takes to read it:
//! `log_speed [entries] [batch] [checkpoint every]`, by default 1000 entries
//! one by one and no checkpoints.

use std::time::Instant;

use kamori_crypto::v2::identity::DeviceCertificate;
use kamori_crypto::v2::kdf::sha256;
use kamori_crypto::v2::log::checkpoint::{
    CheckpointSection, REPLACES_PREFIX_NONE, checkpoint_genesis,
};
use kamori_crypto::v2::log::client::{EntryOutcome, OwnIdentity, Pins, SpaceView};
use kamori_crypto::v2::log::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use kamori_crypto::v2::log::manifest::{
    self, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::state::compute_state;
use kamori_crypto::v2::log::testkit::{Draft, LogBuilder, Signed, Signer, epoch_commitment};
use kamori_crypto::v2::log::transition::{CertificateLookup, Profile};
use uuid::Uuid;

const ACCOUNT: [u8; 32] = [0xA1; 32];

struct Certs(Vec<([u8; 32], DeviceCertificate)>);

impl CertificateLookup for Certs {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.iter().find(|c| c.0 == *hash).map(|c| &c.1)
    }
}

/// The clock is banned from the core for the browser's sake; this example only
/// ever runs natively.
#[allow(clippy::disallowed_methods)]
fn now() -> Instant {
    Instant::now()
}

fn argument(n: usize, default: usize) -> usize {
    match std::env::args().nth(n) {
        None => default,
        Some(a) => a
            .parse()
            .expect("usage: log_speed [entries] [batch] [checkpoint every]"),
    }
}

fn main() {
    let count = argument(1, 1000);
    let batch = argument(2, 1).max(1);
    let every = argument(3, 0);
    let space = Uuid::from_u128(1);
    let first = Signer::new(1, ACCOUNT, Uuid::from_u128(0x10), &["pim"]);
    let second = Signer::new(2, ACCOUNT, Uuid::from_u128(0x20), &["pim"]);
    let slot = |s: &Signer| DeviceSlot {
        device_id: s.device_id(),
        chain_segment: 1,
        device_certificate_hash: s.certificate_hash,
    };
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&space, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&space, 1),
        module_id: "pim".into(),
        members: vec![Member {
            account_identity_hash: ACCOUNT,
            identity_generation: 1,
            sources: vec![Source {
                kind: SourceKind::Direct,
                role: Role::Owner,
                category_space_id: None,
            }],
            devices: vec![slot(&first), slot(&second)],
        }],
        closed_chains: vec![],
    };
    let certs = Certs(
        [&first, &second]
            .map(|s| (s.certificate_hash, s.certificate.clone()))
            .into(),
    );
    let mut log = LogBuilder::new(space, 1);
    let draft = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    let genesis = log.append(&first, 1, draft);
    let genesis_hash = genesis.entry_ref.entry_hash;
    // Two devices of one account write in turn; every record gets two
    // versions. The last entry is the new one, given on top of the rest.
    let mut all: Vec<Signed> = Vec::with_capacity(count + 1);
    let mut given: Vec<Signed> = Vec::new();
    let mut point: Option<[u8; 32]> = None;
    for i in 0..=count {
        let stream = Uuid::from_u128(0x1000 + (i / 2) as u128);
        let (who, parents) = if i % 2 == 0 {
            (&first, vec![])
        } else {
            let prev = &all[i - 1].entry;
            let parent = OpRef {
                device_id: prev.chain.device_id,
                op_id: prev.op_id,
            };
            (&second, vec![parent])
        };
        let mut draft = Draft::ordinary(genesis_hash, stream, parents);
        draft.checkpoint_ref = point;
        let entry = log.append(who, 1, draft);
        all.push(entry.clone());
        given.push(entry);
        if every == 0 || (i + 1) % every != 0 || i + 1 > count {
            continue;
        }
        // A checkpoint over everything so far.
        let list: Vec<(EntryRef, &LogEntry)> =
            all.iter().map(|s| (s.entry_ref, &s.entry)).collect();
        let state = compute_state(&list, None).encode().expect("a state");
        let section = CheckpointSection {
            checkpoint_seq: ((i + 1) / every) as u64,
            prev_checkpoint_hash: point.unwrap_or_else(|| checkpoint_genesis(&space, 1)),
            frontier: [&first, &second]
                .map(|s| {
                    log.head(&ChainId {
                        device_id: s.device_id(),
                        chain_segment: 1,
                    })
                })
                .into(),
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: sha256(&state),
        };
        let mut draft = Draft::control(
            entry::KIND_CHECKPOINT,
            genesis_hash,
            Section::Checkpoint(section),
        );
        draft.checkpoint_ref = point;
        let entry = log.append(&first, 1, draft);
        point = Some(entry.entry_ref.entry_hash);
        given.push(entry);
    }
    let new = given.pop().expect("the new entry");

    let pins =
        Pins::created(Profile::Cloud, &genesis.entry, genesis_hash, &ACCOUNT).expect("the pins");
    let own = OwnIdentity {
        device_id: second.device_id(),
        account_identity_hash: ACCOUNT,
    };
    let mut view = SpaceView::new(
        Profile::Cloud,
        space,
        1,
        [0; 32],
        None,
        Some(own),
        Some(pins),
    )
    .expect("a view");
    view.ingest(&genesis.body, &genesis.signature, &certs)
        .expect("the genesis");

    let entries: Vec<(&[u8], &[u8])> = given
        .iter()
        .map(|s| (&s.body[..], &s.signature[..]))
        .collect();
    let start = now();
    for part in entries.chunks(batch) {
        for answer in view.ingest_batch(part, &certs) {
            answer.expect("an entry");
        }
    }
    println!(
        "{count} entries and {} checkpoints in batches of {batch}: {:.2} s",
        given.len() - count,
        start.elapsed().as_secs_f64()
    );
    // An entry given again changes nothing: the time is one full pass.
    let start = now();
    view.ingest(&genesis.body, &genesis.signature, &certs)
        .expect("the genesis again");
    println!(
        "one full pass: {:.1} ms",
        start.elapsed().as_secs_f64() * 1e3
    );
    let start = now();
    view.ingest(&new.body, &new.signature, &certs)
        .expect("the new entry");
    println!(
        "one new entry: {:.1} ms",
        start.elapsed().as_secs_f64() * 1e3
    );
    let applied = given
        .iter()
        .chain([&new])
        .filter(|s| view.outcome(&s.entry_ref) == Some(EntryOutcome::Applied))
        .count();
    assert_eq!(applied, given.len() + 1, "every entry applies");
    println!("health {:?}, applied {applied}", view.health());
}
