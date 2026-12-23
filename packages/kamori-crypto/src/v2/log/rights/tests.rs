use std::collections::BTreeMap;

use uuid::Uuid;

use super::*;
use crate::v2::error::ErrorCode::*;
use crate::v2::kdf;
use crate::v2::log::bounds::CHECKPOINT_STATE_MAX_BYTES;
use crate::v2::log::checkpoint::{self, REPLACES_PREFIX_NONE, REPLACES_PREFIX_SET};
use crate::v2::log::entry::{self, ChainId, Section};
use crate::v2::log::manifest::{self, DeviceSlot, Member, Role, Source, SourceKind};
use crate::v2::log::state::compute_state;
use crate::v2::log::testkit::{Draft, LogBuilder, Signed, Signer, epoch_commitment};
use crate::v2::tlv::Tlv;

const SPACE: Uuid = Uuid::from_u128(1);
const STREAM: Uuid = Uuid::from_u128(0x50);

#[derive(Default)]
struct Store {
    entries: BTreeMap<[u8; 32], LogEntry>,
    manifests: BTreeMap<[u8; 32], ManifestSection>,
}

impl EntryLookup for Store {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.entries
            .values()
            .find(|e| e.chain == *chain && e.position == position)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.entries.get(hash)
    }
}

impl ManifestHistory for Store {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.manifests.get(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.manifests
            .values()
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.manifests
            .values()
            .any(|m| carries_below(m, closed, seq))
    }
}

impl Store {
    fn keep(&mut self, signed: &Signed) {
        self.entries
            .insert(signed.entry_ref.entry_hash, signed.entry.clone());
    }
}

fn direct(role: Role) -> Source {
    Source {
        kind: SourceKind::Direct,
        role,
        category_space_id: None,
    }
}

fn slot(signer: &Signer) -> DeviceSlot {
    DeviceSlot {
        device_id: signer.device_id(),
        chain_segment: 1,
        device_certificate_hash: signer.certificate_hash,
    }
}

/// Owner A with devices `o` and `o2`, editor B with `m`, reader C with `r`.
struct World {
    o: Signer,
    o2: Signer,
    m: Signer,
    r: Signer,
    log: LogBuilder,
    store: Store,
    /// The manifest entry at position 1 of `o`'s chain.
    manifest: Signed,
}

fn world() -> World {
    let o = Signer::new(1, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
    let o2 = Signer::new(2, [0xA1; 32], Uuid::from_u128(0x11), &["pim"]);
    let m = Signer::new(3, [0xB2; 32], Uuid::from_u128(0x20), &["pim"]);
    let r = Signer::new(4, [0xC3; 32], Uuid::from_u128(0x30), &["pim"]);
    let genesis = manifest::manifest_genesis(&SPACE, 1, &[0; 32]);
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: genesis,
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![
            Member {
                account_identity_hash: [0xA1; 32],
                identity_generation: 1,
                sources: vec![direct(Role::Owner)],
                devices: vec![slot(&o), slot(&o2)],
            },
            Member {
                account_identity_hash: [0xB2; 32],
                identity_generation: 1,
                sources: vec![direct(Role::Editor)],
                devices: vec![slot(&m)],
            },
            Member {
                account_identity_hash: [0xC3; 32],
                identity_generation: 1,
                sources: vec![direct(Role::Reader)],
                devices: vec![slot(&r)],
            },
        ],
        closed_chains: vec![],
    };
    let mut log = LogBuilder::new(SPACE, 1);
    let manifest = log.append(
        &o,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            genesis,
            Section::Manifest(section.clone()),
        ),
    );
    let mut store = Store::default();
    store.keep(&manifest);
    store
        .manifests
        .insert(manifest.entry_ref.entry_hash, section);
    World {
        o,
        o2,
        m,
        r,
        log,
        store,
        manifest,
    }
}

impl World {
    fn mh(&self) -> [u8; 32] {
        self.manifest.entry_ref.entry_hash
    }

    fn write(&mut self, who: Who) -> Signed {
        let draft = Draft::ordinary(self.mh(), STREAM, vec![]);
        self.append(who, draft)
    }

    fn append(&mut self, who: Who, draft: Draft) -> Signed {
        let signer = match who {
            Who::O => &self.o,
            Who::M => &self.m,
            Who::R => &self.r,
        };
        let signed = self.log.append(signer, 1, draft);
        self.store.keep(&signed);
        signed
    }

    fn rights(&self, entry: &LogEntry) -> Result<(), ErrorCode> {
        check_entry_rights(entry, &self.store, &self.store)
    }
}

#[derive(Clone, Copy)]
enum Who {
    O,
    M,
    R,
}

// Rule 1: the chain.

#[test]
fn rights_rule_1_chain() {
    let mut w = world();
    let first = w.write(Who::M);
    assert_eq!(w.rights(&first.entry), Ok(()));
    let second = w.write(Who::M);
    assert_eq!(w.rights(&second.entry), Ok(()));
    // Another hash than the entry at the position before.
    let mut other = second.entry.clone();
    other.prev_entry_hash = [0x42; 32];
    assert_eq!(w.rights(&other), Err(LogChainMismatch));
    // Nothing known at the position before: wait.
    let mut ahead = second.entry.clone();
    ahead.position = 5;
    ahead.prev_entry_hash = [0x42; 32];
    assert_eq!(w.rights(&ahead), Err(LogReferenceUnknown));
    // The hash before is another chain's entry.
    let mut crossed = second.entry.clone();
    crossed.prev_entry_hash = w.mh();
    assert_eq!(w.rights(&crossed), Err(LogChainMismatch));
    // Position 1 names the chain's genesis.
    let mut start = first.entry.clone();
    start.prev_entry_hash = [0x42; 32];
    assert_eq!(w.rights(&start), Err(LogChainMismatch));
}

// Rule 2: the rights by the named manifest.

#[test]
fn rights_rule_2_manifest() {
    let mut w = world();
    let written = w.write(Who::M);
    let e = &written.entry;
    let mut unknown = e.clone();
    unknown.manifest_hash = [0x77; 32];
    assert_eq!(w.rights(&unknown), Err(LogReferenceUnknown));
    let mut segment = e.clone();
    segment.chain.chain_segment = 2;
    segment.prev_entry_hash = entry::chain_genesis(&SPACE, 1, &segment.chain);
    assert_eq!(w.rights(&segment), Err(LogAuthorNotPermitted));
    let mut certificate = e.clone();
    certificate.device_certificate_hash = w.r.certificate_hash;
    assert_eq!(w.rights(&certificate), Err(LogAuthorNotPermitted));
    let mut epoch = e.clone();
    epoch.key_epoch = 2;
    assert_eq!(w.rights(&epoch), Err(LogAuthorNotPermitted));
}

#[test]
fn rights_rule_2_role_and_kind() {
    let mut w = world();
    // A reader may not write operations.
    let read = w.write(Who::R);
    assert_eq!(w.rights(&read.entry), Err(LogAuthorNotPermitted));
    // An editor may not sign a checkpoint or a generation close, but may a
    // manifest (what it may change is the transition's to check).
    let edit = w.write(Who::M);
    let as_kind = |kind: u8, section: Section| LogEntry {
        content_kind: kind,
        section,
        ..edit.entry.clone()
    };
    let close = as_kind(entry::KIND_GENERATION_CLOSE, Section::GenerationClose);
    assert_eq!(w.rights(&close), Err(LogAuthorNotPermitted));
    let point = as_kind(
        entry::KIND_CHECKPOINT,
        Section::Checkpoint(CheckpointSection {
            checkpoint_seq: 1,
            prev_checkpoint_hash: [0; 32],
            frontier: vec![],
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: 8,
            state_sha256: [0; 32],
        }),
    );
    assert_eq!(w.rights(&point), Err(LogAuthorNotPermitted));
    let Section::Manifest(m) = &w.manifest.entry.section else {
        unreachable!()
    };
    let manifest = as_kind(entry::KIND_MANIFEST, Section::Manifest(m.clone()));
    assert_eq!(w.rights(&manifest), Ok(()));
    let unknown = as_kind(0x87, Section::UnknownControl(vec![]));
    assert_eq!(w.rights(&unknown), Err(LogControlKindUnknown));
    // The chain seal: any device of the manifest with its open segment, the
    // role does not matter (2b «Печать цепочки»).
    let sealed = as_kind(
        entry::KIND_CHAIN_SEAL,
        Section::ChainSeal(w.manifest.entry_ref),
    );
    assert_eq!(w.rights(&sealed), Ok(()));
    let read = w.write(Who::R);
    let reader_seal = LogEntry {
        content_kind: entry::KIND_CHAIN_SEAL,
        section: Section::ChainSeal(w.manifest.entry_ref),
        ..read.entry.clone()
    };
    assert_eq!(w.rights(&reader_seal), Ok(()));
    // The owner may sign a checkpoint.
    let owner_point = LogEntry {
        chain: w.manifest.entry.chain,
        position: 2,
        prev_entry_hash: w.mh(),
        device_certificate_hash: w.o.certificate_hash,
        ..point
    };
    assert_eq!(w.rights(&owner_point), Ok(()));
}

// Rule 3: closures in later manifests.

/// Accepts a later manifest that closes `m`'s segment at `position`.
fn close_m_at(w: &mut World, position: u64, entry_hash: [u8; 32]) {
    let mut later = w.store.manifests[&w.mh()].clone();
    later.manifest_seq = 2;
    later.members[1].devices.clear();
    later.closed_chains = vec![Closed {
        chain: ChainId {
            device_id: w.m.device_id(),
            chain_segment: 1,
        },
        position,
        entry_hash,
        fork: None,
    }];
    w.store.manifests.insert([0x88; 32], later);
}

#[test]
fn rights_rule_3_closures() {
    let mut w = world();
    let first = w.write(Who::M);
    let second = w.write(Who::M);
    let third = w.write(Who::M);
    close_m_at(&mut w, 2, second.entry_ref.entry_hash);
    assert_eq!(w.rights(&first.entry), Ok(()));
    assert_eq!(w.rights(&second.entry), Ok(()));
    assert_eq!(w.rights(&third.entry), Err(LogAfterCut));
}

#[test]
fn rights_rule_3_other_hash_at_the_closure_is_a_fork() {
    let mut w = world();
    w.write(Who::M);
    let second = w.write(Who::M);
    close_m_at(&mut w, 2, [0x99; 32]);
    assert_eq!(w.rights(&second.entry), Err(LogFork));
}

#[test]
fn rights_rule_3_below_a_closure_waits_for_its_anchor() {
    let mut w = world();
    let first = w.write(Who::M);
    // The closure names position 3, which nobody has delivered.
    close_m_at(&mut w, 3, [0x99; 32]);
    assert_eq!(w.rights(&first.entry), Err(LogReferenceUnknown));
    // Delivered, the prefix applies.
    w.write(Who::M);
    let third = w.write(Who::M);
    close_m_at(&mut w, 3, third.entry_ref.entry_hash);
    assert_eq!(w.rights(&first.entry), Ok(()));
}

#[test]
fn after_cut_is_log_after_cut() {
    let mut w = world();
    let first = w.write(Who::M);
    close_m_at(&mut w, 1, first.entry_ref.entry_hash);
    let second = w.write(Who::M);
    assert_eq!(w.rights(&second.entry), Err(LogAfterCut));
}

#[test]
fn self_closing_manifest_allowed() {
    let mut w = world();
    let first = w.write(Who::M);
    // `m` closes its own segment right before its manifest entry.
    let mut own = w.store.manifests[&w.mh()].clone();
    own.manifest_seq = 2;
    own.prev_manifest_hash = w.mh();
    own.members[1].devices.clear();
    let m_chain = first.entry.chain;
    own.closed_chains = vec![Closed {
        chain: m_chain,
        position: 1,
        entry_hash: first.entry_ref.entry_hash,
        fork: None,
    }];
    let closing = w.append(
        Who::M,
        Draft::control(entry::KIND_MANIFEST, w.mh(), Section::Manifest(own.clone())),
    );
    w.store.manifests.insert(closing.entry_ref.entry_hash, own);
    assert_eq!(w.rights(&closing.entry), Ok(()));
    // The same closure carried by an ordinary entry is not a self-closure.
    let after = w.write(Who::M);
    assert_eq!(w.rights(&after.entry), Err(LogAfterCut));
}

#[test]
fn self_closing_manifest_names_the_entry_before_it() {
    let mut w = world();
    let first = w.write(Who::M);
    // The closure names another hash at position 1 than the entry the
    // manifest follows: a fork, not a self-closure.
    let mut own = w.store.manifests[&w.mh()].clone();
    own.manifest_seq = 2;
    own.prev_manifest_hash = w.mh();
    own.members[1].devices.clear();
    own.closed_chains = vec![Closed {
        chain: first.entry.chain,
        position: 1,
        entry_hash: [0x77; 32],
        fork: None,
    }];
    let closing = w.append(
        Who::M,
        Draft::control(entry::KIND_MANIFEST, w.mh(), Section::Manifest(own.clone())),
    );
    w.store.manifests.insert(closing.entry_ref.entry_hash, own);
    assert_eq!(w.rights(&closing.entry), Err(LogAfterCut));
}

/// `m`'s manifest of level `seq` after `prev`, at position 2, that closes
/// its own segment at `first`; with `more`, it changes the key epoch too.
fn own_closure(w: &mut World, first: &Signed, prev: [u8; 32], seq: u64, more: bool) -> Signed {
    let mut own = w.store.manifests[&prev].clone();
    own.manifest_seq = seq;
    own.prev_manifest_hash = prev;
    own.members[1].devices.clear();
    own.closed_chains = vec![Closed {
        chain: first.entry.chain,
        position: 1,
        entry_hash: first.entry_ref.entry_hash,
        fork: None,
    }];
    if more {
        own.key_epoch += 1;
    }
    let draft = Draft::control(entry::KIND_MANIFEST, prev, Section::Manifest(own.clone()));
    let signed = w.append(Who::M, draft);
    w.store.manifests.insert(signed.entry_ref.entry_hash, own);
    signed
}

/// Whether a frontier at `first` covers `closing` with its segment.
fn covered_with_segment(w: &World, first: &Signed, closing: &Signed) -> bool {
    let set = Covered::of(&[first.entry_ref]);
    let set = set.up_to(&[first.entry_ref], &w.store, &w.store).unwrap();
    set.contains(&closing.entry_ref)
}

/// Past a revocation of a lower level only a pure self-closure escapes the
/// cut and is covered with its segment; past one of its own level, or with
/// no revocation at all, any self-closing manifest does (2a rule 3).
#[test]
fn only_a_pure_self_closure_escapes_a_lower_revocation() {
    for (revoked, level, more, escapes) in [
        (false, 2, true, true),
        (true, 2, true, true),
        (true, 3, false, true),
        (true, 3, true, false),
    ] {
        let mut w = world();
        let first = w.write(Who::M);
        let prev = if level == 3 {
            let mut keep = w.store.manifests[&w.mh()].clone();
            keep.manifest_seq = 2;
            keep.prev_manifest_hash = w.mh();
            let draft = Draft::control(
                entry::KIND_MANIFEST,
                w.mh(),
                Section::Manifest(keep.clone()),
            );
            let signed = w.append(Who::O, draft);
            w.store.manifests.insert(signed.entry_ref.entry_hash, keep);
            signed.entry_ref.entry_hash
        } else {
            w.mh()
        };
        if revoked {
            close_m_at(&mut w, 1, first.entry_ref.entry_hash);
        }
        let closing = own_closure(&mut w, &first, prev, level, more);
        let case = (revoked, level, more);
        let want = if escapes { Ok(()) } else { Err(LogAfterCut) };
        assert_eq!(w.rights(&closing.entry), want, "{case:?}");
        assert_eq!(
            covered_with_segment(&w, &first, &closing),
            escapes,
            "{case:?}"
        );
    }
}

// The checkpoint.

struct Point {
    entry: LogEntry,
    section: CheckpointSection,
    set: Vec<EntryRef>,
}

fn frontier_of(w: &World) -> Vec<EntryRef> {
    [&w.o, &w.o2, &w.m, &w.r]
        .iter()
        .map(|s| {
            w.log.head(&ChainId {
                device_id: s.device_id(),
                chain_segment: 1,
            })
        })
        .collect()
}

/// The state bytes over the admissible ordinary entries of `set`.
fn state_over(w: &World, set: &[EntryRef]) -> Vec<u8> {
    let resolved: Vec<(EntryRef, &LogEntry)> = set
        .iter()
        .map(|r| (*r, w.store.by_hash(&r.entry_hash).unwrap()))
        .filter(|(_, e)| e.content_kind < 0x80 && w.rights(e).is_ok())
        .collect();
    compute_state(&resolved, None).encode().unwrap()
}

/// The checkpoint of `seq` after `prev` over the current heads, signed by
/// `o` at its next position (the chain does not advance).
fn sign_point(w: &mut World, seq: u64, prev: Option<([u8; 32], &[EntryRef])>) -> Point {
    let frontier = frontier_of(w);
    let set = checkpoint_set(prev.map_or(&[][..], |p| p.1), &frontier, &w.store).unwrap();
    let state = state_over(w, &set);
    let section = CheckpointSection {
        checkpoint_seq: seq,
        prev_checkpoint_hash: prev.map_or(checkpoint::checkpoint_genesis(&SPACE, 1), |p| p.0),
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    let mut draft = Draft::control(
        entry::KIND_CHECKPOINT,
        w.mh(),
        Section::Checkpoint(section.clone()),
    );
    draft.checkpoint_ref = prev.map(|p| p.0);
    let signed = w.log.sign(&w.o, 1, draft);
    Point {
        entry: signed.entry,
        section,
        set,
    }
}

/// `m` writes two entries; `o` signs the checkpoint of seq 1 at position 2.
fn point(w: &mut World) -> Point {
    w.write(Who::M);
    w.write(Who::M);
    sign_point(w, 1, None)
}

fn check_with(
    w: &World,
    entry: &LogEntry,
    section: &CheckpointSection,
    prev: Option<PrevCheckpoint<'_>>,
) -> Result<(), ErrorCode> {
    check_checkpoint(entry, section, prev, &w.store, &w.store, None).map(|_| ())
}

fn check(w: &World, p: &Point, section: &CheckpointSection) -> Result<(), ErrorCode> {
    check_with(w, &p.entry, section, None)
}

#[test]
fn checkpoint_set_takes_every_entry_up_to_the_frontier() {
    let mut w = world();
    let p = point(&mut w);
    // The manifest entry and m's two entries; o2 and r stand at position 0.
    assert_eq!(p.set.len(), 3);
    // A chain left out of a later frontier keeps the earlier positions.
    let later = checkpoint_set(&p.set, &p.section.frontier[..1], &w.store);
    assert_eq!(later, Ok(p.set.clone()));
    // What `check_checkpoint` accepts is the set it gives.
    assert_eq!(
        check_checkpoint(&p.entry, &p.section, None, &w.store, &w.store, None),
        Ok(p.set)
    );
}

#[test]
fn checkpoint_set_refuses_gaps_and_forks() {
    let mut w = world();
    let first = w.write(Who::M);
    let second = w.write(Who::M);
    let third = w.write(Who::M);
    // An ancestor nobody delivered: wait, never a shorter set.
    w.store.entries.remove(&second.entry_ref.entry_hash);
    assert_eq!(
        checkpoint_set(&[], &[third.entry_ref], &w.store),
        Err(LogReferenceUnknown)
    );
    w.store.keep(&second);
    // The set before holds another entry at position 2: a fork.
    let other = EntryRef {
        entry_hash: [0x42; 32],
        ..second.entry_ref
    };
    assert_eq!(
        checkpoint_set(&[first.entry_ref, other], &[third.entry_ref], &w.store),
        Err(LogFork)
    );
    // A known hash that stands elsewhere is not this chain.
    let misplaced = EntryRef {
        position: 3,
        ..second.entry_ref
    };
    assert_eq!(
        checkpoint_set(&[], &[misplaced], &w.store),
        Err(LogChainMismatch)
    );
}

#[test]
fn checkpoint_accepted() {
    let mut w = world();
    let p = point(&mut w);
    assert_eq!(check(&w, &p, &p.section), Ok(()));
}

#[test]
fn checkpoint_signed_by_an_owner_only() {
    let mut w = world();
    let mut p = point(&mut w);
    let m = w.store.at(&p.section.frontier[2].chain, 2).unwrap().clone();
    p.entry.chain = m.chain;
    p.entry.position = 3;
    p.entry.device_certificate_hash = m.device_certificate_hash;
    assert_eq!(check(&w, &p, &p.section), Err(LogAuthorNotPermitted));
}

#[test]
fn checkpoint_names_a_known_manifest_of_its_epoch() {
    let mut w = world();
    let p = point(&mut w);
    let mut e = p.entry.clone();
    e.manifest_hash = [0x55; 32];
    assert_eq!(
        check_with(&w, &e, &p.section, None),
        Err(LogReferenceUnknown)
    );
    let mut e = p.entry.clone();
    e.key_epoch = 2;
    assert_eq!(
        check_with(&w, &e, &p.section, None),
        Err(LogAuthorNotPermitted)
    );
}

#[test]
fn replaces_prefix_is_refused_until_4b() {
    let mut w = world();
    let p = point(&mut w);
    let s = CheckpointSection {
        replaces_prefix: REPLACES_PREFIX_SET,
        ..p.section.clone()
    };
    assert_eq!(check(&w, &p, &s), Err(LogKindNotAccepted));
}

#[test]
fn frontier_complete() {
    let mut w = world();
    let p = point(&mut w);
    let mut s = p.section.clone();
    s.frontier.remove(3);
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
    let mut s = p.section.clone();
    s.frontier.push(EntryRef {
        chain: ChainId {
            device_id: Uuid::from_u128(0x99),
            chain_segment: 1,
        },
        position: 0,
        entry_hash: [0; 32],
    });
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
}

/// Makes the manifest of the checkpoint close `m`'s chain at `position`.
/// The device stays, so that `m`'s entries, which name this manifest, keep
/// their rights: only the frontier rules are under test.
fn close_in_place(w: &mut World, position: u64, entry_hash: [u8; 32]) {
    let mh = w.mh();
    let manifest = w.store.manifests.get_mut(&mh).unwrap();
    manifest.closed_chains = vec![Closed {
        chain: ChainId {
            device_id: w.m.device_id(),
            chain_segment: 1,
        },
        position,
        entry_hash,
        fork: None,
    }];
}

#[test]
fn frontier_of_a_closed_chain_stops_at_its_closure() {
    let mut w = world();
    let first = w.write(Who::M);
    let second = w.write(Who::M);
    let third = w.write(Who::M);
    let p = sign_point(&mut w, 1, None);
    close_in_place(&mut w, 3, third.entry_ref.entry_hash);
    assert_eq!(check(&w, &p, &p.section), Ok(()));
    // Past the closure.
    close_in_place(&mut w, 2, second.entry_ref.entry_hash);
    assert_eq!(check(&w, &p, &p.section), Err(CheckpointMismatch));
    // At the closure with another hash.
    close_in_place(&mut w, 3, [0x42; 32]);
    assert_eq!(check(&w, &p, &p.section), Err(LogFork));
    // Below the closure on another branch: the entry at the closure does not
    // descend from the head.
    let mut log = LogBuilder::new(SPACE, 1);
    let mut other = Draft::ordinary(w.mh(), STREAM, vec![]);
    other.op_id = Some(Uuid::from_u128(0x7777));
    let fork_one = log.append(&w.m, 1, other);
    let fork_two = log.append(&w.m, 1, Draft::ordinary(w.mh(), STREAM, vec![]));
    let fork_three = log.append(&w.m, 1, Draft::ordinary(w.mh(), STREAM, vec![]));
    for s in [&fork_one, &fork_two, &fork_three] {
        w.store.keep(s);
    }
    assert_ne!(fork_one.entry_ref, first.entry_ref);
    let mut s = p.section.clone();
    s.frontier[2] = second.entry_ref;
    close_in_place(&mut w, 3, fork_three.entry_ref.entry_hash);
    assert_eq!(check(&w, &p, &s), Err(LogFork));
    // The closure's entry not delivered: wait.
    close_in_place(&mut w, 3, [0x43; 32]);
    assert_eq!(check(&w, &p, &s), Err(LogReferenceUnknown));
}

#[test]
fn frontier_heads_are_known() {
    let mut w = world();
    let p = point(&mut w);
    let mut s = p.section.clone();
    s.frontier[2].entry_hash = [0x42; 32];
    assert_eq!(check(&w, &p, &s), Err(LogReferenceUnknown));
}

#[test]
fn own_chain_head_before_entry() {
    let mut w = world();
    let p = point(&mut w);
    let mut s = p.section.clone();
    s.frontier[0] = EntryRef {
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &s.frontier[0].chain),
        ..s.frontier[0]
    };
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
    // The right position with another hash.
    let mut s = p.section.clone();
    s.frontier[0].entry_hash = [0x42; 32];
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
}

/// Seq 1 accepted at `o`'s position 2, the chain advanced, `m` writes once
/// more; returns seq 1 with its hash.
fn first_point(w: &mut World) -> (Point, [u8; 32]) {
    let p = point(w);
    let draft = Draft {
        content_kind: entry::KIND_CHECKPOINT,
        op_id: Some(p.entry.op_id),
        key_epoch: 1,
        manifest_hash: w.mh(),
        checkpoint_ref: None,
        seen_heads: vec![],
        section: Section::Checkpoint(p.section.clone()),
        ext: Tlv::default(),
    };
    let signed = w.append(Who::O, draft);
    assert_eq!(signed.entry, p.entry);
    w.write(Who::M);
    (p, signed.entry_ref.entry_hash)
}

#[test]
fn second_checkpoint_accepted() {
    let mut w = world();
    let (first, hash) = first_point(&mut w);
    let q = sign_point(&mut w, 2, Some((hash, &first.set)));
    let prev = PrevCheckpoint {
        entry_hash: hash,
        section: &first.section,
        set: &first.set,
    };
    let set = check_checkpoint(&q.entry, &q.section, Some(prev), &w.store, &w.store, None);
    // The set grew by the first checkpoint and m's third entry.
    assert_eq!(set.map(|s| s.len()), Ok(5));
}

#[test]
fn checkpoint_regressed() {
    let mut w = world();
    let (first, hash) = first_point(&mut w);
    let q = sign_point(&mut w, 2, Some((hash, &first.set)));
    let mut prev_section = first.section.clone();
    prev_section.frontier[2].position = 9;
    let prev = PrevCheckpoint {
        entry_hash: hash,
        section: &prev_section,
        set: &first.set,
    };
    assert_eq!(
        check_with(&w, &q.entry, &q.section, Some(prev)),
        Err(CheckpointRegressed)
    );
    // The same position with another hash: a fork.
    let mut prev_section = first.section.clone();
    prev_section.frontier[2] = EntryRef {
        entry_hash: [0x42; 32],
        ..q.section.frontier[2]
    };
    let prev = PrevCheckpoint {
        entry_hash: hash,
        section: &prev_section,
        set: &first.set,
    };
    assert_eq!(
        check_with(&w, &q.entry, &q.section, Some(prev)),
        Err(LogFork)
    );
}

#[test]
fn checkpoint_follows_the_previous_one() {
    let mut w = world();
    let (first, hash) = first_point(&mut w);
    let p = point_copy(&first);
    let mut s = p.section.clone();
    s.checkpoint_seq = 2;
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
    let mut s = p.section.clone();
    s.prev_checkpoint_hash = [0x33; 32];
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
    // After seq 1: the header and the section both name the checkpoint
    // before, by its entry hash.
    let q = sign_point(&mut w, 2, Some((hash, &first.set)));
    let prev = |entry_hash| PrevCheckpoint {
        entry_hash,
        section: &first.section,
        set: &first.set,
    };
    assert_eq!(
        check_with(&w, &q.entry, &q.section, Some(prev([0x34; 32]))),
        Err(CheckpointMismatch)
    );
    let mut e = q.entry.clone();
    e.checkpoint_ref = Some([0x34; 32]);
    assert_eq!(
        check_with(&w, &e, &q.section, Some(prev(hash))),
        Err(CheckpointMismatch)
    );
    let mut s = q.section.clone();
    s.checkpoint_seq = 3;
    assert_eq!(
        check_with(&w, &q.entry, &s, Some(prev(hash))),
        Err(CheckpointMismatch)
    );
}

fn point_copy(p: &Point) -> Point {
    Point {
        entry: p.entry.clone(),
        section: p.section.clone(),
        set: p.set.clone(),
    }
}

/// A set whose `m` entry names something outside the set.
fn unclosed(w: &mut World, change: impl FnOnce(&mut Draft, &Signed)) -> Result<(), ErrorCode> {
    // `o2` writes an entry the checkpoint leaves out (its head stays at 0).
    let mut outside_log = LogBuilder::new(SPACE, 1);
    let outside = outside_log.append(&w.o2, 1, Draft::ordinary(w.mh(), STREAM, vec![]));
    w.store.keep(&outside);
    let mut draft = Draft::ordinary(w.mh(), STREAM, vec![]);
    change(&mut draft, &outside);
    w.append(Who::M, draft);
    let p = point(w);
    // The frontier leaves `o2` at 0: the builder never saw `outside`.
    assert_eq!(p.section.frontier[1].position, 0);
    check(w, &p, &p.section)
}

#[test]
fn frontier_causally_closed_manifest() {
    let mut w = world();
    let result = unclosed(&mut w, |d, outside| {
        d.manifest_hash = outside.entry_ref.entry_hash
    });
    assert_eq!(result, Err(CheckpointNotClosed));
}

#[test]
fn frontier_causally_closed_checkpoint() {
    let mut w = world();
    let result = unclosed(&mut w, |d, outside| {
        d.checkpoint_ref = Some(outside.entry_ref.entry_hash)
    });
    assert_eq!(result, Err(CheckpointNotClosed));
}

#[test]
fn frontier_causally_closed_seen_head() {
    let mut w = world();
    let result = unclosed(&mut w, |d, outside| d.seen_heads = vec![outside.entry_ref]);
    assert_eq!(result, Err(CheckpointNotClosed));
}

#[test]
fn causal_closure_refuses_unknown_references() {
    let mut w = world();
    let result = unclosed(&mut w, |d, _| d.checkpoint_ref = Some([0x61; 32]));
    assert_eq!(result, Err(LogReferenceUnknown));
    let mut w = world();
    let result = unclosed(&mut w, |d, _| d.manifest_hash = [0x62; 32]);
    assert_eq!(result, Err(LogReferenceUnknown));
    // A seen head whose hash is in the set at another place.
    let mut w = world();
    let first = w.write(Who::M);
    let mut draft = Draft::ordinary(w.mh(), STREAM, vec![]);
    draft.seen_heads = vec![EntryRef {
        chain: w.manifest.entry.chain,
        position: 1,
        entry_hash: first.entry_ref.entry_hash,
    }];
    w.append(Who::R, draft);
    let p = sign_point(&mut w, 1, None);
    assert_eq!(check(&w, &p, &p.section), Err(LogReferenceUnknown));
}

#[test]
fn inadmissible_entries_are_not_in_the_state() {
    let mut w = world();
    w.write(Who::M);
    // A reader's entry under the frontier: in the set, not in the state.
    w.write(Who::R);
    let p = sign_point(&mut w, 1, None);
    assert_eq!(p.set.len(), 3);
    assert_eq!(check(&w, &p, &p.section), Ok(()));
    let all: Vec<(EntryRef, &LogEntry)> = p
        .set
        .iter()
        .map(|r| (*r, w.store.by_hash(&r.entry_hash).unwrap()))
        .collect();
    let state = compute_state(&all, None).encode().unwrap();
    let mut s = p.section.clone();
    s.state_len = state.len() as u64;
    s.state_sha256 = kdf::sha256(&state);
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
}

#[test]
fn state_mismatch() {
    let mut w = world();
    let p = point(&mut w);
    let mut s = p.section.clone();
    s.state_sha256 = [0x42; 32];
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
    let mut s = p.section.clone();
    s.state_len += 1;
    assert_eq!(check(&w, &p, &s), Err(CheckpointMismatch));
}

#[test]
fn state_too_large() {
    let mut w = world();
    let p = point(&mut w);
    let mut s = p.section.clone();
    s.state_len = CHECKPOINT_STATE_MAX_BYTES + 1;
    assert_eq!(check(&w, &p, &s), Err(CheckpointStateTooLarge));
}

#[test]
fn a_checkpoint_of_the_next_generation_counts_the_base() {
    use crate::v2::log::checkpoint::{Branch, CheckpointState, StreamState, StreamView};
    use crate::v2::log::entry::OpRef;
    use crate::v2::log::state::{BaseView, carry_op_id};

    let mut w = world();
    let anchor = [0x11; 32];
    let earlier = |op: u128| OpRef {
        device_id: Uuid::from_u128(0x99),
        op_id: Uuid::from_u128(op),
    };
    let branch = |op: u128| Branch {
        op: earlier(op),
        entry: EntryRef {
            chain: ChainId {
                device_id: Uuid::from_u128(0x99),
                chain_segment: 1,
            },
            position: op as u64,
            entry_hash: [op as u8; 32],
        },
    };
    let base = CheckpointState {
        streams: vec![StreamState {
            stream_id: STREAM,
            view: StreamView::Graph {
                branches: vec![branch(1), branch(2)],
                snapshot: None,
            },
        }],
        ext: Tlv::default(),
    };
    // The owner's carry, and the editor's edit over both base branches.
    let mut d = Draft::ordinary(w.mh(), STREAM, vec![]);
    d.content_kind = entry::KIND_SNAPSHOT;
    d.op_id = Some(carry_op_id(&anchor, &STREAM));
    w.append(Who::O, d);
    let mut d = Draft::ordinary(w.mh(), STREAM, vec![earlier(1), earlier(2)]);
    d.op_id = Some(Uuid::from_u128(0x7001));
    w.append(Who::M, d);
    let owner = |e: &LogEntry| owner_signed(&w.store, e);
    let view = BaseView {
        anchor: &anchor,
        state: &base,
        owner_signed: &owner,
    };
    let frontier = frontier_of(&w);
    let set = checkpoint_set(&[], &frontier, &w.store).unwrap();
    let admitted: Vec<(EntryRef, &LogEntry)> = set
        .iter()
        .map(|r| (*r, w.store.by_hash(&r.entry_hash).unwrap()))
        .filter(|(_, e)| e.content_kind < 0x80)
        .collect();
    let state = crate::v2::log::state::compute_state(&admitted, Some(&view))
        .encode()
        .unwrap();
    let section = CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: checkpoint::checkpoint_genesis(&SPACE, 1),
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    let draft = Draft::control(
        entry::KIND_CHECKPOINT,
        w.mh(),
        Section::Checkpoint(section.clone()),
    );
    let point = w.log.sign(&w.o, 1, draft).entry;
    assert_eq!(
        check_checkpoint(&point, &section, None, &w.store, &w.store, Some(&view)),
        Ok(set)
    );
    assert_eq!(
        check_checkpoint(&point, &section, None, &w.store, &w.store, None),
        Err(CheckpointMismatch)
    );
}
