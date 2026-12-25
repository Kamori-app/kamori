//! Memory use on hostile input: a count or a length that promises more than the
//! bytes hold costs nothing, and copies of one entry cost a few signatures.
#![cfg(feature = "vectors")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use kamori_crypto::v2::error::ErrorCode;
use kamori_crypto::v2::identity::DeviceCertificate;
use kamori_crypto::v2::log::checkpoint::{CheckpointSection, CheckpointState};
use kamori_crypto::v2::log::client::SpaceView;
use kamori_crypto::v2::log::entry::{self, LogEntry, OpRef, Section};
use kamori_crypto::v2::log::manifest::{
    self, Closed, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::state::compute_state;
use kamori_crypto::v2::log::testkit::{Draft, LogBuilder, Signed, Signer, epoch_commitment};
use kamori_crypto::v2::log::transition::{CertificateLookup, Profile};
use kamori_crypto::v2::sig::SIGNATURE_HYBRID_LEN;
use uuid::Uuid;

/// The system allocator, counting what each thread holds and held at most.
struct Counting;

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    let _ = HELD.try_with(|held| {
        held.set(held.get() + bytes);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(held.get())));
    });
}

// SAFETY: every call goes to `System` unchanged; only thread-local counts are kept.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// What `run` gave, the most bytes held while it ran and those it left held.
fn measure<T>(run: impl FnOnce() -> T) -> (T, isize, isize) {
    let before = HELD.with(Cell::get);
    PEAK.with(|peak| peak.set(before));
    let value = run();
    let (peak, held) = (PEAK.with(Cell::get), HELD.with(Cell::get));
    (value, peak - before, held - before)
}

const SPACE: Uuid = Uuid::from_u128(1);
const STREAM: Uuid = Uuid::from_u128(0x50);

struct Certs(Vec<DeviceCertificate>);

impl CertificateLookup for Certs {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.iter().find(|c| c.hash() == *hash)
    }
}

/// An owner's log: its genesis, an operation, a manifest that closes a chain and
/// a checkpoint.
struct Log {
    owner: Signer,
    entries: Vec<Signed>,
}

fn log() -> Log {
    let owner = Signer::new(1, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![Member {
            account_identity_hash: [0xA1; 32],
            identity_generation: 1,
            sources: vec![Source {
                kind: SourceKind::Direct,
                role: Role::Owner,
                category_space_id: None,
            }],
            devices: vec![DeviceSlot {
                device_id: owner.device_id(),
                chain_segment: 1,
                device_certificate_hash: owner.certificate_hash,
            }],
        }],
        closed_chains: vec![],
    };
    let mut log = LogBuilder::new(SPACE, 1);
    let named = section.prev_manifest_hash;
    let draft = Draft::control(
        entry::KIND_MANIFEST,
        named,
        Section::Manifest(section.clone()),
    );
    let genesis = log.append(&owner, 1, draft);
    let hash = genesis.entry_ref.entry_hash;
    let parent = OpRef {
        device_id: owner.device_id(),
        op_id: Uuid::from_u128(0x77),
    };
    let operation = log.append(&owner, 1, Draft::ordinary(hash, STREAM, vec![parent]));
    let mut next = section;
    next.manifest_seq = 2;
    next.prev_manifest_hash = hash;
    next.closed_chains.push(Closed {
        chain: operation.entry_ref.chain,
        position: 2,
        entry_hash: operation.entry_ref.entry_hash,
        fork: None,
    });
    let next = Draft::control(entry::KIND_MANIFEST, hash, Section::Manifest(next));
    let next = log.append(&owner, 1, next);
    let point = Section::Checkpoint(CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: [4; 32],
        frontier: vec![operation.entry_ref],
        replaces_prefix: 0,
        state_len: 0,
        state_sha256: [0; 32],
    });
    let point = log.append(
        &owner,
        1,
        Draft::control(entry::KIND_CHECKPOINT, hash, point),
    );
    Log {
        owner,
        entries: vec![genesis, operation, next, point],
    }
}

/// `bytes` cut at every place, and with four bytes of all ones at every place:
/// each length and count among them promises the most.
fn hostile(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> {
    let cut = (0..bytes.len()).map(|at| bytes[..at].to_vec());
    let lies = (0..bytes.len()).map(|at| {
        let mut bytes = bytes.to_vec();
        bytes.iter_mut().skip(at).take(4).for_each(|b| *b = 0xFF);
        bytes
    });
    let cut_lies = (4..bytes.len()).map(|at| [&bytes[..at - 4], &[0xFF; 4]].concat());
    cut.chain(lies).chain(cut_lies)
}

/// The structures in memory are a few times larger than their bytes, a list has
/// room for four elements at first, and one that grows holds its old half too.
fn cheap(len: usize) -> isize {
    (8 * len + 1_024) as isize
}

#[test]
fn an_entry_that_promises_more_than_it_holds_costs_its_bytes() {
    for s in log().entries {
        for body in std::iter::once(s.body.clone()).chain(hostile(&s.body)) {
            let (_, peak, _) = measure(|| LogEntry::parse(&body));
            let (kind, len) = (s.entry.content_kind, body.len());
            assert!(peak <= cheap(len), "kind {kind}: {peak} for {len} bytes");
        }
    }
}

#[test]
fn a_state_that_promises_more_than_it_holds_costs_its_bytes() {
    let operation = &log().entries[1];
    let state = compute_state(&[(operation.entry_ref, &operation.entry)], None);
    let state = state.encode().unwrap();
    for bytes in std::iter::once(state.clone()).chain(hostile(&state)) {
        let (_, peak, _) = measure(|| CheckpointState::parse(&bytes));
        assert!(peak <= cheap(bytes.len()), "{peak} for {}", bytes.len());
    }
}

/// More than the signatures a view keeps for one entry.
const MAX_COPIES: usize = 5;

type Give = fn(&mut SpaceView, &[u8], &[u8], &Certs) -> Result<(), ErrorCode>;

/// A server may send one entry again and again, each time with another signature
/// that nobody can check yet, or with one of a megabyte.
#[test]
fn copies_of_an_entry_cost_a_few_signatures() {
    let Log { owner, entries } = log();
    let mut next = LogBuilder::new(SPACE, 2);
    let genesis = &entries[0];
    let mut draft = Draft::control(
        entry::KIND_MANIFEST,
        genesis.entry.manifest_hash,
        genesis.entry.section.clone(),
    );
    draft.op_id = Some(Uuid::from_u128(0x99));
    let next = next.append(&owner, 1, draft);
    let ways: [(&str, &Signed, Give); 3] = [
        ("entry", genesis, |v, b, s, c| v.ingest(b, s, c)),
        ("evidence", genesis, |v, b, s, c| v.ingest_evidence(b, s, c)),
        ("next", &next, |v, b, s, c| v.ingest_next_genesis(b, s, c)),
    ];
    let none = Certs(vec![]);
    for (name, s, give) in ways {
        let mut v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None).unwrap();
        let most = (MAX_COPIES * SIGNATURE_HYBRID_LEN + 4 * s.body.len() + 4_096) as isize;
        let long = vec![1; 1 << 20];
        let short = (0..200).map(|n| vec![n; SIGNATURE_HYBRID_LEN]);
        let mut held = 0;
        for (n, signature) in std::iter::once(long).chain(short).enumerate() {
            let given = || give(&mut v, &s.body, &signature, &none).unwrap();
            held += measure(given).2;
            assert!(held <= most, "{name}: {held} bytes held after {n} more");
        }
        // A good one is still taken.
        give(&mut v, &s.body, &s.signature, &none).unwrap();
    }
}
