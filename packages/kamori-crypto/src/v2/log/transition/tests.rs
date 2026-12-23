use std::collections::BTreeMap;

use uuid::Uuid;

use super::*;
use crate::v2::error::ErrorCode::*;
use crate::v2::log::entry::{self, Section};
use crate::v2::log::manifest::{
    self, Closed, DeviceSlot, ForkProof, Member, Role, Source, SourceKind,
};
use crate::v2::log::testkit::{Signer, epoch_commitment, set_epoch};
use crate::v2::tlv::Tlv;

const SPACE: Uuid = Uuid::from_u128(1);
const PREV_HASH: [u8; 32] = [0x70; 32];
const ACCOUNT_A: [u8; 32] = [0xA1; 32];
const ACCOUNT_B: [u8; 32] = [0xB2; 32];
const ACCOUNT_C: [u8; 32] = [0xC3; 32];
const ACCOUNT_D: [u8; 32] = [0xD4; 32];

mod changed;

/// The devices of the tests: the owner `o` (account A), the editor `m` and its
/// second device `m2` (account B), the reader `r` (account C), a device `d`
/// of account D, and `n` of account B that serves another module.
struct World {
    o: Signer,
    m: Signer,
    m2: Signer,
    r: Signer,
    d: Signer,
    n: Signer,
    certs: Certs,
}

struct Certs(BTreeMap<[u8; 32], DeviceCertificate>);

impl CertificateLookup for Certs {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.get(hash)
    }
}

#[derive(Default)]
struct Entries {
    by_hash: BTreeMap<[u8; 32], LogEntry>,
}

impl EntryLookup for Entries {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.by_hash
            .values()
            .find(|e| e.chain == *chain && e.position == position)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.by_hash.get(hash)
    }
}

fn world() -> World {
    let o = Signer::new(1, ACCOUNT_A, Uuid::from_u128(0x10), &["pim"]);
    let m = Signer::new(2, ACCOUNT_B, Uuid::from_u128(0x20), &["pim"]);
    let m2 = Signer::new(3, ACCOUNT_B, Uuid::from_u128(0x21), &["pim"]);
    let r = Signer::new(4, ACCOUNT_C, Uuid::from_u128(0x30), &["pim"]);
    let d = Signer::new(5, ACCOUNT_D, Uuid::from_u128(0x40), &["pim"]);
    let n = Signer::new(6, ACCOUNT_B, Uuid::from_u128(0x22), &["notes"]);
    let certs = Certs(
        [&o, &m, &m2, &r, &d, &n]
            .iter()
            .map(|s| (s.certificate_hash, s.certificate.clone()))
            .collect(),
    );
    World {
        o,
        m,
        m2,
        r,
        d,
        n,
        certs,
    }
}

fn direct(role: Role) -> Source {
    Source {
        kind: SourceKind::Direct,
        role,
        category_space_id: None,
    }
}

fn slot(signer: &Signer, segment: u64) -> DeviceSlot {
    DeviceSlot {
        device_id: signer.device_id(),
        chain_segment: segment,
        device_certificate_hash: signer.certificate_hash,
    }
}

fn chain(signer: &Signer, segment: u64) -> ChainId {
    ChainId {
        device_id: signer.device_id(),
        chain_segment: segment,
    }
}

fn member(account: [u8; 32], role: Role, devices: Vec<DeviceSlot>) -> Member {
    Member {
        account_identity_hash: account,
        identity_generation: 1,
        sources: vec![direct(role)],
        devices,
    }
}

/// The manifest of seq 2: owner A with `o` (segment 1), editor B with `m`
/// (segment 2), reader C with `r` (segment 1).
fn prev(w: &World) -> ManifestSection {
    ManifestSection {
        manifest_seq: 2,
        prev_manifest_hash: [0x60; 32],
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![
            member(ACCOUNT_A, Role::Owner, vec![slot(&w.o, 1)]),
            member(ACCOUNT_B, Role::Editor, vec![slot(&w.m, 2)]),
            member(ACCOUNT_C, Role::Reader, vec![slot(&w.r, 1)]),
        ],
        closed_chains: vec![],
    }
}

/// `prev` as the next manifest, seq 3, with nothing changed yet.
fn next_of(prev: &ManifestSection) -> ManifestSection {
    ManifestSection {
        manifest_seq: 3,
        prev_manifest_hash: PREV_HASH,
        ..prev.clone()
    }
}

/// The entry that carries `next`, signed by `signer` at position 10 of its
/// segment in `prev`.
fn entry_by(signer: &Signer, prev: &ManifestSection, next: &ManifestSection) -> LogEntry {
    let segment = prev
        .device(&signer.device_id())
        .map_or(1, |(_, slot)| slot.chain_segment);
    LogEntry {
        content_kind: entry::KIND_MANIFEST,
        space_id: SPACE,
        log_generation: 1,
        chain: chain(signer, segment),
        position: 10,
        prev_entry_hash: [0x99; 32],
        device_certificate_hash: signer.certificate_hash,
        op_id: Uuid::from_u128(0x500),
        // The header stays in the epoch of `prev`, whatever `next` opens.
        key_epoch: prev.key_epoch,
        manifest_hash: PREV_HASH,
        checkpoint_ref: None,
        seen_heads: vec![],
        section: Section::Manifest(next.clone()),
        ext: Tlv::default(),
    }
}

struct Ctx {
    profile: Profile,
    prev_passed: bool,
    entries: Entries,
    frontiers: Vec<Vec<EntryRef>>,
    history: Vec<(ChainId, u64)>,
    seen: Vec<(ChainId, u64)>,
    heads: Option<Vec<EntryRef>>,
    inherited: Vec<Closed>,
    listed: LineDevices,
}

impl Ctx {
    fn new() -> Ctx {
        Ctx {
            profile: Profile::Cloud,
            prev_passed: false,
            entries: Entries::default(),
            frontiers: vec![],
            history: Vec::new(),
            seen: Vec::new(),
            heads: None,
            inherited: Vec::new(),
            listed: LineDevices::default(),
        }
    }
}

fn check(w: &World, c: &Ctx, prev: &ManifestSection, entry: &LogEntry) -> Result<(), ErrorCode> {
    let frontiers: Vec<&[EntryRef]> = c.frontiers.iter().map(Vec::as_slice).collect();
    let ctx = TransitionContext {
        profile: c.profile,
        space_id: SPACE,
        log_generation: 1,
        certificates: &w.certs,
        entries: &c.entries,
        accepted_frontiers: &frontiers,
        history_positions: &c.history,
        signer_seen: &c.seen,
        server_heads: c.heads.as_deref(),
        inherited: &c.inherited,
        device_accounts: &c.listed.accounts,
        last_certificates: &c.listed.certificates,
        prev_passed: c.prev_passed,
    };
    let Section::Manifest(next) = &entry.section else {
        unreachable!()
    };
    check_transition(prev, entry, next, &ctx)
}

/// Signs `next` by `signer` against `prev` and checks it with no history.
fn run(
    w: &World,
    signer: &Signer,
    prev: &ManifestSection,
    next: &ManifestSection,
) -> Result<(), ErrorCode> {
    check(w, &Ctx::new(), prev, &entry_by(signer, prev, next))
}

fn sort(next: &mut ManifestSection) {
    next.members.sort_by_key(|m| m.account_identity_hash);
    next.closed_chains.sort_by_key(|c| c.chain);
}

fn plain_closure(chain: ChainId, position: u64, entry_hash: [u8; 32]) -> Closed {
    Closed {
        chain,
        position,
        entry_hash,
        fork: None,
    }
}

fn member_of(next: &mut ManifestSection, account: [u8; 32]) -> &mut Member {
    next.members
        .iter_mut()
        .find(|m| m.account_identity_hash == account)
        .unwrap()
}

// Invariant 1 and the signer (invariant 2).

#[test]
fn unchanged_manifest_by_owner_is_accepted() {
    let w = world();
    let p = prev(&w);
    assert_eq!(run(&w, &w.o, &p, &next_of(&p)), Ok(()));
}

#[test]
fn seq_and_prev_hash_follow_the_previous_manifest() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    n.manifest_seq = 4;
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestStale));
    let mut n = next_of(&p);
    n.prev_manifest_hash = [0x71; 32];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestStale));
}

#[test]
fn module_never_changes() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    n.module_id = "notes".into();
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn signer_must_act_in_the_previous_manifest() {
    let w = world();
    let p = prev(&w);
    let n = next_of(&p);
    // Not a device of the manifest.
    assert_eq!(run(&w, &w.d, &p, &n), Err(LogAuthorNotPermitted));
    // Another certificate than the slot's.
    let mut e = entry_by(&w.o, &p, &n);
    e.device_certificate_hash = w.m.certificate_hash;
    assert_eq!(check(&w, &Ctx::new(), &p, &e), Err(LogAuthorNotPermitted));
    // A segment that is not the open one.
    let mut e = entry_by(&w.m, &p, &n);
    e.chain.chain_segment = 1;
    assert_eq!(check(&w, &Ctx::new(), &p, &e), Err(LogAuthorNotPermitted));
}

// «Кто меняет состав».

#[test]
fn owner_may_add_a_member() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    n.members
        .push(member(ACCOUNT_D, Role::Editor, vec![slot(&w.d, 3)]));
    sort(&mut n);
    set_epoch(&SPACE, &mut n, 2);
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
}

#[test]
fn owner_may_remove_a_member_by_closing_its_segments() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    n.members.retain(|m| m.account_identity_hash != ACCOUNT_C);
    n.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
}

#[test]
fn owner_may_not_remove_the_last_owner() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).sources = vec![direct(Role::Editor)];
    member_of(&mut n, ACCOUNT_A).devices = vec![slot(&w.o, 3)];
    n.closed_chains = vec![plain_closure(chain(&w.o, 1), 9, [0x99; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn owner_may_not_close_the_last_device_of_the_owners() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.o, 1), 9, [0x99; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // Another owner without an open device does not help.
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).devices.clear();
    member_of(&mut n, ACCOUNT_B).sources = vec![direct(Role::Owner)];
    member_of(&mut n, ACCOUNT_B).devices.clear();
    n.closed_chains = vec![
        plain_closure(chain(&w.o, 1), 9, [0x99; 32]),
        plain_closure(chain(&w.m, 2), 4, [0x44; 32]),
    ];
    sort(&mut n);
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn owner_may_close_its_last_device_while_another_owner_keeps_one() {
    let w = world();
    let mut p = prev(&w);
    member_of(&mut p, ACCOUNT_B).sources = vec![direct(Role::Owner)];
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.o, 1), 9, [0x99; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
}

#[test]
fn an_owner_closes_its_device_and_reopens_it_in_a_new_segment() {
    // The only owner, with one device, closes its segment right before the
    // manifest and opens the device again in the segment `seq`.
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).devices = vec![slot(&w.o, 3)];
    n.closed_chains = vec![plain_closure(chain(&w.o, 1), 9, [0x99; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
}

#[test]
fn the_last_owner_check_comes_before_the_closures() {
    // The manifest takes the last device of the owners and its closure stands
    // below the history: the owner's refusal, not the closure's.
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.o, 1), 9, [0x99; 32])];
    let mut c = Ctx::new();
    c.history = [(chain(&w.o, 1), 10)].into();
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
        Err(ManifestChangeNotPermitted)
    );
}

#[test]
fn member_may_add_its_own_device() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.m2, 3));
    assert_eq!(run(&w, &w.m, &p, &n), Ok(()));
    // A reader may too: the right belongs to every member.
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.push(slot(&w.d, 3));
    // `d` is account D's: not the reader's own device.
    assert_eq!(run(&w, &w.r, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn member_may_not_add_a_device_of_another_account() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    // A certificate of account D under member B.
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.d, 3));
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn member_may_not_change_another_member() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
    let mut n = next_of(&p);
    n.members.push(member(ACCOUNT_D, Role::Reader, vec![]));
    sort(&mut n);
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
}

#[test]
fn member_may_not_change_its_role_or_sources() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).sources = vec![direct(Role::Owner)];
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).sources.push(Source {
        kind: SourceKind::Category,
        role: Role::Reader,
        category_space_id: Some(Uuid::from_u128(0x77)),
    });
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
}

#[test]
fn member_may_close_its_own_segment() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.m, 2), 9, [0x99; 32])];
    assert_eq!(run(&w, &w.m, &p, &n), Ok(()));
}

#[test]
fn member_may_not_close_a_segment_of_another_account() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
}

/// `prev` with `count` plain closures of chains no one uses.
fn with_closures(mut p: ManifestSection, count: u128) -> ManifestSection {
    p.closed_chains = (0..count)
        .map(|i| {
            plain_closure(
                ChainId {
                    device_id: Uuid::from_u128(0x1000 + i),
                    chain_segment: 1,
                },
                1,
                [0x55; 32],
            )
        })
        .collect();
    p
}

#[test]
fn member_may_not_add_a_device_at_448_closures_but_may_close_itself() {
    let w = world();
    let p = with_closures(prev(&w), 448);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.m2, 3));
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
    let p = with_closures(prev(&w), 447);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.m2, 3));
    assert_eq!(run(&w, &w.m, &p, &n), Ok(()));
    let p = with_closures(prev(&w), 448);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.clear();
    n.closed_chains
        .push(plain_closure(chain(&w.m, 2), 9, [0x99; 32]));
    sort(&mut n);
    assert_eq!(run(&w, &w.m, &p, &n), Ok(()));
}

// Segments (invariants 4 and 6).

#[test]
fn downgrade_requires_close_and_new_segment() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).sources = vec![direct(Role::Reader)];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // Closed but kept on the old segment.
    n.closed_chains = vec![plain_closure(chain(&w.m, 2), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // A new segment without the closure.
    n.closed_chains.clear();
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&w.m, 3)];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    n.closed_chains = vec![plain_closure(chain(&w.m, 2), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
}

#[test]
fn removing_a_device_requires_its_closure() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn promotion_keeps_the_segment() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).sources = vec![direct(Role::Editor)];
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
}

#[test]
fn new_segment_equals_seq() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    n.members
        .push(member(ACCOUNT_D, Role::Editor, vec![slot(&w.d, 4)]));
    sort(&mut n);
    set_epoch(&SPACE, &mut n, 2);
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).sources = vec![direct(Role::Reader)];
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&w.m, 5)];
    n.closed_chains = vec![plain_closure(chain(&w.m, 2), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn unchanged_device_keeps_segment() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices = vec![slot(&w.r, 3)];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn a_device_may_not_move_to_another_member() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.r, 3));
    n.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

// The fate of a closure (invariant 3).

#[test]
fn closure_is_immutable() {
    let w = world();
    let mut p = prev(&w);
    p.closed_chains = vec![plain_closure(chain(&w.d, 1), 5, [0x55; 32])];
    let mut n = next_of(&p);
    n.closed_chains[0].position = 6;
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    let mut n = next_of(&p);
    n.closed_chains[0].entry_hash = [0x56; 32];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn closure_removed_only_when_covered() {
    let w = world();
    let mut p = prev(&w);
    p.closed_chains = vec![plain_closure(chain(&w.d, 1), 5, [0x55; 32])];
    let mut n = next_of(&p);
    n.closed_chains.clear();
    let e = entry_by(&w.o, &p, &n);
    let mut c = Ctx::new();
    assert_eq!(check(&w, &c, &p, &e), Err(ManifestChangeNotPermitted));
    let at = |position| EntryRef {
        chain: chain(&w.d, 1),
        position,
        entry_hash: [0x55; 32],
    };
    c.frontiers = vec![vec![at(4)]];
    assert_eq!(check(&w, &c, &p, &e), Err(ManifestChangeNotPermitted));
    c.frontiers = vec![vec![at(4)], vec![at(5)]];
    assert_eq!(check(&w, &c, &p, &e), Ok(()));
    // A member may not remove a closure even when it is covered.
    let e = entry_by(&w.m, &p, &n);
    assert_eq!(check(&w, &c, &p, &e), Err(LogAuthorNotPermitted));
}

// Where a closure may stand (invariant 5 and `cut_stale`), Review Focus 4.

#[test]
fn closure_boundaries() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let at = |position: u64| EntryRef {
        chain: r,
        position,
        entry_hash: [position as u8; 32],
    };
    let closing = |position: u64| {
        let mut n = next_of(&p);
        member_of(&mut n, ACCOUNT_C).devices.clear();
        n.closed_chains = vec![plain_closure(r, position, [position as u8; 32])];
        entry_by(&w.o, &p, &n)
    };
    let mut c = Ctx::new();
    c.heads = Some(vec![at(7)]);
    assert_eq!(check(&w, &c, &p, &closing(7)), Ok(()));
    assert_eq!(check(&w, &c, &p, &closing(6)), Err(CutStale));
    // The server's head matches, the history is higher.
    c.frontiers = vec![vec![at(2)], vec![at(8)]];
    assert_eq!(check(&w, &c, &p, &closing(7)), Err(CutBelowHistory));
    c.frontiers = vec![vec![at(7)]];
    assert_eq!(check(&w, &c, &p, &closing(7)), Ok(()));
    c.history = [(r, 8)].into();
    assert_eq!(check(&w, &c, &p, &closing(7)), Err(CutBelowHistory));
    c.history = [(r, 7)].into();
    c.seen = [(r, 8)].into();
    assert_eq!(check(&w, &c, &p, &closing(7)), Err(CutBelowHistory));
    c.seen = [(r, 7)].into();
    assert_eq!(check(&w, &c, &p, &closing(7)), Ok(()));
    // A client has no server heads: only the history bounds the closure.
    c.heads = None;
    assert_eq!(check(&w, &c, &p, &closing(7)), Ok(()));
    assert_eq!(check(&w, &c, &p, &closing(6)), Err(CutBelowHistory));
}

// Inherited closures (2b «Унаследованное закрытие и инвариант 5»).

/// The reader's chain closed at `position` with hash `[position; 32]`.
fn reader_closure(w: &World, position: u64) -> Closed {
    plain_closure(chain(&w.r, 1), position, [position as u8; 32])
}

/// The owner closes the reader's chain by `closed`.
fn closing_by_owner(w: &World, p: &ManifestSection, closed: Closed) -> LogEntry {
    let mut n = next_of(p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![closed];
    entry_by(&w.o, p, &n)
}

#[test]
fn an_inherited_closure_below_what_the_signer_saw_passes() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let mut c = Ctx::new();
    c.history = [(r, 8)].into();
    c.seen = [(r, 9)].into();
    let e = closing_by_owner(&w, &p, reader_closure(&w, 7));
    assert_eq!(check(&w, &c, &p, &e), Err(CutBelowHistory));
    c.history = Vec::new();
    assert_eq!(check(&w, &c, &p, &e), Err(CutBelowHistory));
    c.history = [(r, 8)].into();
    c.inherited = vec![reader_closure(&w, 7)];
    assert_eq!(check(&w, &c, &p, &e), Ok(()));
}

#[test]
fn an_inherited_closure_still_respects_the_checkpoint_frontier() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let mut c = Ctx::new();
    c.inherited = vec![reader_closure(&w, 7)];
    c.frontiers = vec![vec![EntryRef {
        chain: r,
        position: 8,
        entry_hash: [8; 32],
    }]];
    let e = closing_by_owner(&w, &p, reader_closure(&w, 7));
    assert_eq!(check(&w, &c, &p, &e), Err(CutBelowHistory));
}

#[test]
fn an_inherited_closure_must_match_in_every_field() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let mut c = Ctx::new();
    c.history = [(r, 8)].into();
    c.seen = [(r, 8)].into();
    let e = closing_by_owner(&w, &p, reader_closure(&w, 7));
    let inherited = reader_closure(&w, 7);
    let mut at_another_position = inherited;
    at_another_position.position = 6;
    let mut with_another_hash = inherited;
    with_another_hash.entry_hash = [0x77; 32];
    let mut of_another_kind = inherited;
    of_another_kind.fork = Some(ForkProof {
        fork_position: 8,
        hash_a: [1; 32],
        hash_b: [2; 32],
    });
    for other in [at_another_position, with_another_hash, of_another_kind] {
        c.inherited = vec![other];
        assert_eq!(check(&w, &c, &p, &e), Err(CutBelowHistory), "{other:?}");
    }
    c.inherited = vec![inherited];
    assert_eq!(check(&w, &c, &p, &e), Ok(()));
}

#[test]
fn self_closure_names_previous_position() {
    let w = world();
    let p = prev(&w);
    let close_at = |position: u64, entry_hash: [u8; 32]| {
        let mut n = next_of(&p);
        member_of(&mut n, ACCOUNT_B).devices.clear();
        n.closed_chains = vec![plain_closure(chain(&w.m, 2), position, entry_hash)];
        n
    };
    // The entry stands at position 10 after [0x99; 32].
    assert_eq!(run(&w, &w.m, &p, &close_at(9, [0x99; 32])), Ok(()));
    assert_eq!(run(&w, &w.m, &p, &close_at(8, [0x99; 32])), Err(CutStale));
    assert_eq!(run(&w, &w.m, &p, &close_at(9, [0x98; 32])), Err(CutStale));
    assert_eq!(run(&w, &w.m, &p, &close_at(10, [0x99; 32])), Err(CutStale));
}

// Fork closures.

/// Two entries of `signer`'s segment `segment` at `position` after `prev_hash`.
fn fork_pair(
    signer: &Signer,
    segment: u64,
    position: u64,
    prev_hash: [u8; 32],
) -> ([u8; 32], [u8; 32], Entries) {
    let make = |op: u128| LogEntry {
        content_kind: entry::KIND_OPERATION,
        space_id: SPACE,
        log_generation: 1,
        chain: chain(signer, segment),
        position,
        prev_entry_hash: prev_hash,
        device_certificate_hash: signer.certificate_hash,
        op_id: Uuid::from_u128(op),
        key_epoch: 1,
        manifest_hash: PREV_HASH,
        checkpoint_ref: None,
        seen_heads: vec![],
        section: Section::Ordinary(entry::OrdinarySection {
            stream_id: Uuid::from_u128(0x50),
            parents: vec![],
            aead_suite: entry::AEAD_SUITE_XCHACHA20_POLY1305,
            nonce: [0; 24],
            ciphertext_len: 1,
            ciphertext_sha256: [0; 32],
        }),
        ext: Tlv::default(),
    };
    let (a, b) = (make(0x601), make(0x602));
    let ha = entry::entry_hash(&a.encode().unwrap());
    let hb = entry::entry_hash(&b.encode().unwrap());
    let mut entries = Entries::default();
    // The entry the pair follows, under the hash they name.
    if position > 1 {
        let mut anchor = make(0x600);
        anchor.position = position - 1;
        anchor.prev_entry_hash = [0x21; 32];
        entries.by_hash.insert(prev_hash, anchor);
    }
    entries.by_hash.insert(ha, a);
    entries.by_hash.insert(hb, b);
    let (lo, hi) = if ha < hb { (ha, hb) } else { (hb, ha) };
    (lo, hi, entries)
}

fn fork_closure(
    chain: ChainId,
    position: u64,
    entry_hash: [u8; 32],
    fork_position: u64,
    a: [u8; 32],
    b: [u8; 32],
) -> Closed {
    Closed {
        chain,
        position,
        entry_hash,
        fork: Some(ForkProof {
            fork_position,
            hash_a: a,
            hash_b: b,
        }),
    }
}

#[test]
fn fork_closure_at_the_position_before_the_fork_is_accepted() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let (a, b, entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    let mut n = next_of(&p);
    // The reader stays, in a new segment.
    member_of(&mut n, ACCOUNT_C).devices = vec![slot(&w.r, 3)];
    n.closed_chains = vec![fork_closure(r, 2, [0x22; 32], 3, a, b)];
    let e = entry_by(&w.o, &p, &n);
    let mut c = Ctx::new();
    c.entries = entries;
    // `cut_stale` and what the signer saw do not bind a fork closure.
    c.heads = Some(vec![EntryRef {
        chain: r,
        position: 7,
        entry_hash: [7; 32],
    }]);
    c.seen = [(r, 7)].into();
    assert_eq!(check(&w, &c, &p, &e), Ok(()));
    // The history of manifests and checkpoints still does.
    c.history = [(r, 5)].into();
    assert_eq!(check(&w, &c, &p, &e), Err(CutBelowHistory));
}

#[test]
fn fork_closure_at_position_one_names_the_genesis() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let genesis = entry::chain_genesis(&SPACE, 1, &r);
    let (a, b, entries) = fork_pair(&w.r, 1, 1, genesis);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![fork_closure(r, 0, genesis, 1, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    assert_eq!(check(&w, &c, &p, &entry_by(&w.o, &p, &n)), Ok(()));
}

#[test]
fn fork_closure_deeper_or_of_another_device_is_refused() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let (a, b, entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    let closing = |closed: Closed| {
        let mut n = next_of(&p);
        member_of(&mut n, ACCOUNT_C).devices.clear();
        n.closed_chains = vec![closed];
        entry_by(&w.o, &p, &n)
    };
    let mut c = Ctx::new();
    c.entries = entries;
    // Deeper than the fork.
    let e = closing(fork_closure(r, 1, [0x11; 32], 3, a, b));
    assert_eq!(check(&w, &c, &p, &e), Err(ForkProofInvalid));
    // Another prev hash than the pair's.
    let e = closing(fork_closure(r, 2, [0x23; 32], 3, a, b));
    assert_eq!(check(&w, &c, &p, &e), Err(ForkProofInvalid));
    // A fork position the pair does not stand at.
    let e = closing(fork_closure(r, 3, [0x22; 32], 4, a, b));
    assert_eq!(check(&w, &c, &p, &e), Err(ForkProofInvalid));
    // The pair is another device's.
    let (ma, mb, more) = fork_pair(&w.m, 2, 3, [0x22; 32]);
    c.entries.by_hash.extend(more.by_hash);
    let e = closing(fork_closure(r, 2, [0x22; 32], 3, ma, mb));
    assert_eq!(check(&w, &c, &p, &e), Err(ForkProofInvalid));
    // One of the pair is not known: the check cannot be made yet.
    let e = closing(fork_closure(r, 2, [0x22; 32], 3, a, [0xFF; 32]));
    assert_eq!(check(&w, &c, &p, &e), Err(LogReferenceUnknown));
}

#[test]
fn fork_proof_is_signed_with_the_key_of_its_segment() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    // Entries of `r`'s chain under another device's certificate: the
    // signatures may check, yet the segment's device did not sign them.
    let (a, b, mut entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    for forked in entries.by_hash.values_mut() {
        forked.device_certificate_hash = w.m.certificate_hash;
    }
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![fork_closure(r, 2, [0x22; 32], 3, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
        Err(ForkProofInvalid)
    );
}

#[test]
fn member_may_close_a_fork_of_its_own_device() {
    let w = world();
    let p = prev(&w);
    let m = chain(&w.m, 2);
    let (a, b, entries) = fork_pair(&w.m, 2, 3, [0x22; 32]);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&w.m, 3)];
    n.closed_chains = vec![fork_closure(m, 2, [0x22; 32], 3, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    // Signed from the member's other device, restored from a backup.
    let mut pp = p.clone();
    member_of(&mut pp, ACCOUNT_B).devices.push(slot(&w.m2, 2));
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.m2, 2));
    assert_eq!(check(&w, &c, &pp, &entry_by(&w.m2, &pp, &n)), Ok(()));
    // Another member's fork is not the reader's to close.
    let r = chain(&w.r, 1);
    let (ra, rb, more) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    c.entries.by_hash.extend(more.by_hash);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices = vec![slot(&w.r, 3)];
    n.closed_chains = vec![fork_closure(r, 2, [0x22; 32], 3, ra, rb)];
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.m, &p, &n)),
        Err(LogAuthorNotPermitted)
    );
}

// Limits and the module (invariant 7, Э4).

/// `section` with members that have no device, up to `count` recipients.
fn filled(mut section: ManifestSection, count: usize) -> ManifestSection {
    for i in 0..(count - recipients(&section)) as u128 {
        let mut account = [0xE0; 32];
        account[16..].copy_from_slice(&i.to_be_bytes());
        section.members.push(member(account, Role::Reader, vec![]));
    }
    sort(&mut section);
    section
}

#[test]
fn recipients_at_the_limit_and_one_over() {
    let w = world();
    let p = prev(&w);
    // Members and devices together: the members alone fit in both.
    let mut n = filled(next_of(&p), 2048);
    set_epoch(&SPACE, &mut n, 2);
    assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
    let mut n = filled(next_of(&p), 2049);
    set_epoch(&SPACE, &mut n, 2);
    assert!(n.members.len() < 2048);
    assert_eq!(run(&w, &w.o, &p, &n), Err(SpaceRecipientLimit));
    // An editor adds its device: the rule is the same.
    for (before, want) in [(2047, Ok(())), (2048, Err(SpaceRecipientLimit))] {
        let p = filled(prev(&w), before);
        let mut n = next_of(&p);
        member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.m2, 3));
        assert_eq!(run(&w, &w.m, &p, &n), want);
    }
    // The manifest of seq 1.
    let zero = [0; 32];
    for (count, want) in [(2048, Ok(())), (2049, Err(SpaceRecipientLimit))] {
        let s = filled(genesis_section(&w, 1, &zero), count);
        let e = genesis_entry(&w.o, 1, &s);
        assert_eq!(genesis(&w, 1, &zero, &e, None), want);
    }
}

#[test]
fn the_recipient_limit_comes_before_an_unknown_certificate() {
    let mut w = world();
    w.certs.0.remove(&w.m2.certificate_hash);
    let p = filled(prev(&w), 2048);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.m2, 3));
    for signer in [&w.o, &w.m] {
        assert_eq!(run(&w, signer, &p, &n), Err(SpaceRecipientLimit));
    }
}

#[test]
fn device_limit_32() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B)
        .devices
        .extend((0..32u128).map(|i| DeviceSlot {
            device_id: Uuid::from_u128(0x2000 + i),
            chain_segment: 3,
            device_certificate_hash: w.m2.certificate_hash,
        }));
    assert_eq!(run(&w, &w.o, &p, &n), Err(EncodingLengthExceeded));
}

#[test]
fn module_must_be_in_certificate() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.n, 3));
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn unknown_certificate_waits() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    let mut stranger = slot(&w.m2, 3);
    stranger.device_certificate_hash = [0xAB; 32];
    member_of(&mut n, ACCOUNT_B).devices.push(stranger);
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogReferenceUnknown));
}

/// What a member may not do is refused at once: no certificate changes that.
#[test]
fn a_member_that_may_not_is_refused_before_an_unknown_certificate() {
    let w = world();
    let p = prev(&w);
    let mut adding = next_of(&p);
    let mut stranger = slot(&w.m2, 3);
    stranger.device_certificate_hash = [0xAB; 32];
    member_of(&mut adding, ACCOUNT_B).devices.push(stranger);
    // Another member's role, after its own account in the list.
    let mut n = adding.clone();
    member_of(&mut n, ACCOUNT_C).sources = vec![direct(Role::Editor)];
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
    // Its own open device out of the space without a closure.
    let mut n = adding.clone();
    let mine = &mut member_of(&mut n, ACCOUNT_B).devices;
    mine.retain(|d| d.device_id != w.m.device_id());
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
    assert_eq!(run(&w, &w.m, &p, &adding), Err(LogReferenceUnknown));
}

// What waits for document 2b.

#[test]
fn an_epoch_and_its_commitment_change_together_and_by_one() {
    let w = world();
    let mut p = prev(&w);
    set_epoch(&SPACE, &mut p, 3);
    let run_with = |signer: &Signer, epoch: u32, commitment: [u8; 32]| {
        let mut n = next_of(&p);
        n.key_epoch = epoch;
        n.epoch_key_commitment = commitment;
        run(&w, signer, &p, &n)
    };
    let kept = p.epoch_key_commitment;
    let new = epoch_commitment(&SPACE, 4);
    assert_eq!(run_with(&w.o, 3, kept), Ok(()));
    assert_eq!(run_with(&w.o, 4, new), Ok(()));
    for (epoch, commitment) in [
        (3, new),
        (4, kept),
        (5, new),
        (5, kept),
        (2, new),
        (2, kept),
        (0, new),
        (u32::MAX, new),
    ] {
        assert_eq!(
            run_with(&w.o, epoch, commitment),
            Err(ManifestChangeNotPermitted),
            "epoch {epoch}"
        );
    }
    // No epoch follows the last number.
    set_epoch(&SPACE, &mut p, u32::MAX);
    let mut n = next_of(&p);
    set_epoch(&SPACE, &mut n, 0);
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn only_an_owner_opens_an_epoch() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    set_epoch(&SPACE, &mut n, 2);
    for signer in [&w.m, &w.r] {
        assert_eq!(run(&w, signer, &p, &n), Err(ManifestChangeNotPermitted));
        // With a change of its own it may make as well.
        let mut own = n.clone();
        let account = signer.certificate.account_identity_hash;
        member_of(&mut own, account).devices.clear();
        let closed = p.device(&signer.device_id()).unwrap().1.chain();
        own.closed_chains = vec![plain_closure(closed, 9, [0x99; 32])];
        assert_eq!(run(&w, signer, &p, &own), Err(ManifestChangeNotPermitted));
        (own.key_epoch, own.epoch_key_commitment) = (1, p.epoch_key_commitment);
        assert_eq!(run(&w, signer, &p, &own), Ok(()));
    }
}

/// The entry that opens an epoch is still in the one before (2a).
#[test]
fn the_header_of_an_epoch_change_names_the_epoch_before() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    set_epoch(&SPACE, &mut n, 2);
    let mut e = entry_by(&w.o, &p, &n);
    assert_eq!(e.key_epoch, 1);
    assert_eq!(check(&w, &Ctx::new(), &p, &e), Ok(()));
    e.key_epoch = 2;
    assert_eq!(
        check(&w, &Ctx::new(), &p, &e),
        Err(ManifestChangeNotPermitted)
    );
}

#[test]
fn the_own_store_keeps_its_epoch() {
    let w = world();
    let p = prev(&w);
    let mut c = Ctx::new();
    c.profile = Profile::OwnStore;
    let n = next_of(&p);
    assert_eq!(check(&w, &c, &p, &entry_by(&w.o, &p, &n)), Ok(()));
    let mut n = next_of(&p);
    set_epoch(&SPACE, &mut n, 2);
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
        Err(ManifestChangeNotPermitted)
    );
    // The same change in the cloud.
    c.profile = Profile::Cloud;
    assert_eq!(check(&w, &c, &p, &entry_by(&w.o, &p, &n)), Ok(()));
}

/// Invariant 10: a new account comes with a new epoch only, whatever its
/// role and devices, and in place of another one too.
#[test]
fn a_new_account_needs_a_new_epoch() {
    let w = world();
    let p = prev(&w);
    let mut with_device = next_of(&p);
    with_device
        .members
        .push(member(ACCOUNT_D, Role::Editor, vec![slot(&w.d, 3)]));
    let mut bare = next_of(&p);
    bare.members.push(member(ACCOUNT_D, Role::Reader, vec![]));
    let mut in_place = next_of(&p);
    member_of(&mut in_place, ACCOUNT_C).devices.clear();
    member_of(&mut in_place, ACCOUNT_C).account_identity_hash = [0xC4; 32];
    in_place.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    for mut n in [with_device, bare, in_place] {
        assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
        set_epoch(&SPACE, &mut n, 2);
        assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
    }
    // It needs no certificate to be refused.
    let mut n = next_of(&p);
    let mut unknown = slot(&w.d, 3);
    unknown.device_certificate_hash = [0xAB; 32];
    n.members
        .push(member(ACCOUNT_D, Role::Editor, vec![unknown]));
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    set_epoch(&SPACE, &mut n, 2);
    assert_eq!(run(&w, &w.o, &p, &n), Err(LogReferenceUnknown));
}

#[test]
fn a_device_of_a_member_and_an_exclusion_need_no_new_epoch() {
    let w = world();
    let p = prev(&w);
    let mut added = next_of(&p);
    member_of(&mut added, ACCOUNT_B)
        .devices
        .push(slot(&w.m2, 3));
    let mut excluded = next_of(&p);
    excluded
        .members
        .retain(|m| m.account_identity_hash != ACCOUNT_C);
    excluded.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    for mut n in [added, excluded] {
        assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
        set_epoch(&SPACE, &mut n, 2);
        assert_eq!(run(&w, &w.o, &p, &n), Ok(()));
    }
}

/// A member's `identity_generation` is that of the certificates of its
/// devices (2b «Допуск»), of those the manifest before held too.
#[test]
fn a_member_names_the_identity_generation_of_its_certificates() {
    let mut w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).identity_generation = 2;
    for prev_passed in [false, true] {
        let mut c = Ctx::new();
        c.prev_passed = prev_passed;
        assert_eq!(
            check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
            Err(ManifestChangeNotPermitted)
        );
    }
    // A member without devices names no certificate.
    let mut bare = p.clone();
    member_of(&mut bare, ACCOUNT_C).devices.clear();
    let mut n = next_of(&bare);
    member_of(&mut n, ACCOUNT_C).identity_generation = 2;
    assert_eq!(run(&w, &w.o, &bare, &n), Ok(()));
    // An added device of another generation than the member's.
    let later = Signer::new(3, ACCOUNT_B, w.m2.device_id(), &["pim"])
        .reissued(|c| c.identity_generation = 2);
    w.certs
        .0
        .insert(later.certificate_hash, later.certificate.clone());
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&later, 3));
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // In the manifest of seq 1.
    let zero = [0; 32];
    let mut s = genesis_section(&w, 1, &zero);
    s.members[1].identity_generation = 2;
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.o, 1, &s), None),
        Err(ManifestChangeNotPermitted)
    );
}

// The certificate of a device replaced by a manifest (2b «Замена сертификата
// в составе»).

/// `signer` with its next certificate, `edit` applied, known to the checks.
fn reissue(
    certs: &mut Certs,
    signer: &Signer,
    edit: impl FnOnce(&mut DeviceCertificate),
) -> Signer {
    let new = signer.reissued(edit);
    certs
        .0
        .insert(new.certificate_hash, new.certificate.clone());
    new
}

/// `p`'s next manifest with `new`'s certificate in its device's slot.
fn replacing(p: &ManifestSection, new: &Signer) -> ManifestSection {
    let mut n = next_of(p);
    n.members
        .iter_mut()
        .flat_map(|m| &mut m.devices)
        .filter(|d| d.device_id == new.device_id())
        .for_each(|d| d.device_certificate_hash = new.certificate_hash);
    n
}

#[test]
fn a_member_replaces_its_own_certificate() {
    let mut w = world();
    let p = prev(&w);
    let m = reissue(&mut w.certs, &w.m, |c| {
        c.device_modules = vec!["pim".into(), "notes".into()];
    });
    let n = replacing(&p, &m);
    assert_eq!(n.device(&m.device_id()).unwrap().1.chain_segment, 2);
    assert!(n.closed_chains.is_empty());
    assert_eq!(run(&w, &w.m, &p, &n), Ok(()));
    // The manifest is signed under the certificate the one before names.
    assert_eq!(run(&w, &m, &p, &n), Err(LogAuthorNotPermitted));
}

#[test]
fn an_owner_replaces_a_members_certificate() {
    let mut w = world();
    let p = prev(&w);
    let m = reissue(&mut w.certs, &w.m, |_| {});
    assert_eq!(run(&w, &w.o, &p, &replacing(&p, &m)), Ok(()));
}

#[test]
fn a_member_replaces_anothers_certificate() {
    let mut w = world();
    let p = prev(&w);
    let r = reissue(&mut w.certs, &w.r, |_| {});
    let n = replacing(&p, &r);
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
}

#[test]
fn a_replacement_that_does_not_succeed_is_refused() {
    let mut w = world();
    let p = prev(&w);
    let refused = [
        // The same generation.
        reissue(&mut w.certs, &w.m, |c| {
            c.cert_generation = 1;
            c.issued_at = 1;
        }),
        // The KEM key of the same generation changed.
        reissue(&mut w.certs, &w.m, |c| {
            c.kem_public_key = w.r.certificate.kem_public_key.clone();
        }),
        // Another signing key.
        reissue(&mut w.certs, &w.m, |c| {
            c.sig_public_key = w.r.certificate.sig_public_key.clone();
        }),
    ];
    for new in &refused {
        let n = replacing(&p, new);
        assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
        assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
    }
    // Another device's certificate.
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices[0].device_certificate_hash = w.m2.certificate_hash;
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
    // Back to the certificate before.
    let m = reissue(&mut w.certs, &w.m, |_| {});
    let mut p = p;
    member_of(&mut p, ACCOUNT_B).devices[0] = slot(&m, 2);
    let n = replacing(&p, &w.m);
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn a_replacement_without_the_module_is_refused() {
    let mut w = world();
    let p = prev(&w);
    let m = reissue(&mut w.certs, &w.m, |c| {
        c.device_modules = vec!["notes".into()]
    });
    let n = replacing(&p, &m);
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn a_replacement_with_a_downgrade_still_needs_a_new_segment() {
    let mut w = world();
    let p = prev(&w);
    let m = reissue(&mut w.certs, &w.m, |_| {});
    let mut n = replacing(&p, &m);
    member_of(&mut n, ACCOUNT_B).sources = vec![direct(Role::Reader)];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // It needs no certificate to be refused.
    w.certs.0.remove(&m.certificate_hash);
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn a_replacement_waits_for_both_certificates() {
    for old in [false, true] {
        let mut w = world();
        let p = prev(&w);
        let m = reissue(&mut w.certs, &w.m, |_| {});
        let unknown = if old {
            w.m.certificate_hash
        } else {
            m.certificate_hash
        };
        w.certs.0.remove(&unknown);
        let n = replacing(&p, &m);
        assert_eq!(run(&w, &w.o, &p, &n), Err(LogReferenceUnknown));
    }
}

#[test]
fn a_fork_proof_under_an_earlier_certificate_of_the_segment_holds() {
    let mut w = world();
    let r = reissue(&mut w.certs, &w.r, |_| {});
    let mut p = prev(&w);
    // The manifest before replaced the certificate the fork is signed under.
    member_of(&mut p, ACCOUNT_C).devices = vec![slot(&r, 1)];
    let c1 = chain(&w.r, 1);
    let (a, b, entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices = vec![slot(&r, 3)];
    n.closed_chains = vec![fork_closure(c1, 2, [0x22; 32], 3, a, b)];
    let e = entry_by(&w.o, &p, &n);
    let mut c = Ctx::new();
    c.entries = entries;
    assert_eq!(check(&w, &c, &p, &e), Ok(()));
    // One of the pair under the segment's own certificate, one under the
    // earlier one.
    let forked = c.entries.by_hash.get_mut(&a).unwrap();
    forked.device_certificate_hash = r.certificate_hash;
    assert_eq!(check(&w, &c, &p, &e), Ok(()));
    // A certificate of the device with another signing key, of another
    // device or of another account is not the segment's.
    let others = [
        reissue(&mut w.certs, &w.r, |c| {
            c.sig_public_key = w.d.certificate.sig_public_key.clone();
        }),
        reissue(&mut w.certs, &w.r, |c| c.device_id = w.d.device_id()),
        reissue(&mut w.certs, &w.r, |c| c.account_identity_hash = ACCOUNT_D),
    ];
    for other in &others {
        let forked = c.entries.by_hash.get_mut(&a).unwrap();
        forked.device_certificate_hash = other.certificate_hash;
        assert_eq!(check(&w, &c, &p, &e), Err(ForkProofInvalid));
    }
    // An unknown one: the check waits.
    let forked = c.entries.by_hash.get_mut(&a).unwrap();
    forked.device_certificate_hash = [0xAB; 32];
    assert_eq!(check(&w, &c, &p, &e), Err(LogReferenceUnknown));
}

// The devices the line of manifests listed before (invariant 9 and «Откат
// сертификата запрещён»).

/// Checks `n` after `line`, whose last manifest is the one before it.
fn run_after(
    w: &World,
    signer: &Signer,
    line: &[&ManifestSection],
    n: &ManifestSection,
) -> Result<(), ErrorCode> {
    let p = line.last().expect("a manifest before");
    let mut c = Ctx::new();
    c.listed = devices_of_line(line, n);
    check(w, &c, p, &entry_by(signer, p, n))
}

#[test]
fn a_reopened_segment_names_no_older_certificate() {
    let mut w = world();
    let m = reissue(&mut w.certs, &w.m, |_| {});
    let newer = reissue(&mut w.certs, &m, |_| {});
    let first = prev(&w);
    let mut p = first.clone();
    member_of(&mut p, ACCOUNT_B).devices = vec![slot(&m, 2)];
    let reopened = |with: &Signer| {
        let mut n = next_of(&p);
        member_of(&mut n, ACCOUNT_B).devices = vec![slot(with, 3)];
        n.closed_chains = vec![plain_closure(chain(&w.m, 2), 4, [0x44; 32])];
        n
    };
    let after = |with: &Signer| run_after(&w, &w.o, &[&first, &p], &reopened(with));
    assert_eq!(after(&w.m), Err(ManifestChangeNotPermitted));
    assert_eq!(after(&m), Ok(()));
    assert_eq!(after(&newer), Ok(()));
}

#[test]
fn a_returned_device_names_no_older_certificate() {
    let mut w = world();
    let m = reissue(&mut w.certs, &w.m, |_| {});
    let newer = reissue(&mut w.certs, &m, |_| {});
    let rekeyed = reissue(&mut w.certs, &m, |c| {
        c.sig_public_key = w.r.certificate.sig_public_key.clone();
    });
    // The device with its first certificate, then with the next one, then
    // gone: the last certificate is the one it left with.
    let first = prev(&w);
    let mut second = first.clone();
    member_of(&mut second, ACCOUNT_B).devices = vec![slot(&m, 2)];
    let mut p = first.clone();
    member_of(&mut p, ACCOUNT_B).devices.clear();
    let line = [&first, &second, &p];
    let returned = |with: &Signer| {
        let mut n = next_of(&p);
        member_of(&mut n, ACCOUNT_B).devices = vec![slot(with, 3)];
        n
    };
    let after = |with: &Signer| run_after(&w, &w.o, &line, &returned(with));
    assert_eq!(after(&w.m), Err(ManifestChangeNotPermitted));
    assert_eq!(after(&rekeyed), Err(ManifestChangeNotPermitted));
    assert_eq!(after(&m), Ok(()));
    assert_eq!(after(&newer), Ok(()));
}

#[test]
fn a_returned_device_waits_for_its_last_certificate_after_every_refusal() {
    let mut w = world();
    let newer = reissue(&mut w.certs, &w.m, |_| {});
    let first = prev(&w);
    let mut p = first.clone();
    member_of(&mut p, ACCOUNT_B).devices.clear();
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&newer, 3)];
    w.certs.0.remove(&w.m.certificate_hash);
    let line = [&first, &p];
    assert_eq!(run_after(&w, &w.o, &line, &n), Err(LogReferenceUnknown));
    // A device after it whose certificate lacks the module: refused.
    member_of(&mut n, ACCOUNT_B).devices.push(slot(&w.n, 3));
    assert_eq!(
        run_after(&w, &w.o, &line, &n),
        Err(ManifestChangeNotPermitted)
    );
    // The same certificate needs no other to be compared with.
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&w.m2, 3)];
    let mut had = first.clone();
    member_of(&mut had, ACCOUNT_B).devices = vec![slot(&w.m2, 2)];
    assert_eq!(run_after(&w, &w.o, &[&had, &p], &n), Ok(()));
}

#[test]
fn a_device_id_of_a_removed_member_cannot_join_another_account() {
    let mut w = world();
    let taken = Signer::new(9, ACCOUNT_B, w.d.device_id(), &["pim"]);
    w.certs
        .0
        .insert(taken.certificate_hash, taken.certificate.clone());
    // `d` of account D in the manifest 1, gone from 2 on, back in 4.
    let mut first = prev(&w);
    first.manifest_seq = 1;
    first
        .members
        .push(member(ACCOUNT_D, Role::Editor, vec![slot(&w.d, 1)]));
    let second = prev(&w);
    let mut p = prev(&w);
    p.manifest_seq = 3;
    let line = [&first, &second, &p];
    let mut n = next_of(&p);
    n.manifest_seq = 4;
    let mut joined = n.clone();
    member_of(&mut joined, ACCOUNT_B)
        .devices
        .push(slot(&taken, 4));
    for signer in [&w.o, &w.m] {
        assert_eq!(
            run_after(&w, signer, &line, &joined),
            Err(ManifestChangeNotPermitted)
        );
    }
    // It needs no certificate to be refused by the owner.
    let mut certs = Certs(w.certs.0.clone());
    certs.0.remove(&taken.certificate_hash);
    let bare = World { certs, ..world() };
    assert_eq!(
        run_after(&bare, &bare.o, &line, &joined),
        Err(ManifestChangeNotPermitted)
    );
    let mut back = n;
    back.members
        .push(member(ACCOUNT_D, Role::Editor, vec![slot(&w.d, 4)]));
    set_epoch(&SPACE, &mut back, 2);
    assert_eq!(run_after(&w, &w.o, &line, &back), Ok(()));
}

// The manifest of seq 1.

/// In the epoch `generation`: one more with each generation of the cloud.
fn genesis_section(w: &World, generation: u32, anchor: &[u8; 32]) -> ManifestSection {
    ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, generation, anchor),
        key_epoch: generation,
        epoch_key_commitment: epoch_commitment(&SPACE, generation),
        module_id: "pim".into(),
        members: vec![
            member(ACCOUNT_A, Role::Owner, vec![slot(&w.o, 1)]),
            member(ACCOUNT_B, Role::Editor, vec![slot(&w.m, 1)]),
        ],
        closed_chains: vec![],
    }
}

fn genesis_entry(signer: &Signer, generation: u32, section: &ManifestSection) -> LogEntry {
    LogEntry {
        content_kind: entry::KIND_MANIFEST,
        space_id: SPACE,
        log_generation: generation,
        chain: chain(signer, 1),
        position: 1,
        prev_entry_hash: entry::chain_genesis(&SPACE, generation, &chain(signer, 1)),
        device_certificate_hash: signer.certificate_hash,
        op_id: Uuid::from_u128(0x501),
        key_epoch: section.key_epoch,
        manifest_hash: section.prev_manifest_hash,
        checkpoint_ref: None,
        seen_heads: vec![],
        section: Section::Manifest(section.clone()),
        ext: Tlv::default(),
    }
}

fn genesis(
    w: &World,
    generation: u32,
    anchor: &[u8; 32],
    e: &LogEntry,
    previous: Option<&PreviousClose<'_>>,
) -> Result<(), ErrorCode> {
    genesis_in(Profile::Cloud, w, generation, anchor, e, previous)
}

fn genesis_in(
    profile: Profile,
    w: &World,
    generation: u32,
    anchor: &[u8; 32],
    e: &LogEntry,
    previous: Option<&PreviousClose<'_>>,
) -> Result<(), ErrorCode> {
    let c = Ctx::new();
    let ctx = TransitionContext {
        profile,
        space_id: SPACE,
        log_generation: generation,
        certificates: &w.certs,
        entries: &c.entries,
        accepted_frontiers: &[],
        history_positions: &c.history,
        signer_seen: &c.seen,
        server_heads: None,
        inherited: &[],
        device_accounts: &c.listed.accounts,
        last_certificates: &c.listed.certificates,
        prev_passed: false,
    };
    let Section::Manifest(section) = &e.section else {
        unreachable!()
    };
    check_genesis_manifest(e, section, anchor, previous, &ctx)
}

#[test]
fn genesis_of_generation_one() {
    let w = world();
    let zero = [0; 32];
    let s = genesis_section(&w, 1, &zero);
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.o, 1, &s), None),
        Ok(())
    );
    // Not the owner.
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.m, 1, &s), None),
        Err(LogAuthorNotPermitted)
    );
    // Another anchor in the header.
    let mut e = genesis_entry(&w.o, 1, &s);
    e.manifest_hash = manifest::manifest_genesis(&SPACE, 1, &[1; 32]);
    assert_eq!(genesis(&w, 1, &zero, &e, None), Err(ManifestStale));
    // Not at position 1.
    let mut e = genesis_entry(&w.o, 1, &s);
    e.position = 2;
    assert_eq!(genesis(&w, 1, &zero, &e, None), Err(LogChainMismatch));
    // A segment other than 1.
    let mut t = s.clone();
    t.members[1].devices[0].chain_segment = 2;
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.o, 1, &t), None),
        Err(ManifestChangeNotPermitted)
    );
    // An epoch other than the header's.
    let mut e = genesis_entry(&w.o, 1, &s);
    e.key_epoch = 2;
    assert_eq!(
        genesis(&w, 1, &zero, &e, None),
        Err(ManifestChangeNotPermitted)
    );
    // A closure.
    let mut t = s.clone();
    t.closed_chains = vec![plain_closure(chain(&w.d, 1), 1, [1; 32])];
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.o, 1, &t), None),
        Err(ManifestChangeNotPermitted)
    );
    // A seq other than 1.
    let mut t = s.clone();
    t.manifest_seq = 2;
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.o, 1, &t), None),
        Err(ManifestStale)
    );
    // A device whose certificate lacks the module.
    let mut t = s.clone();
    t.members[1].devices.push(slot(&w.n, 1));
    assert_eq!(
        genesis(&w, 1, &zero, &genesis_entry(&w.o, 1, &t), None),
        Err(ManifestChangeNotPermitted)
    );
}

/// What the genesis after `close` of `signer` is checked against.
fn previous_by<'a>(signer: &'a Signer, close: &'a LogEntry) -> PreviousClose<'a> {
    PreviousClose {
        close,
        certificate: &signer.certificate,
        last_commitment: epoch_commitment(&SPACE, close.key_epoch),
    }
}

/// The `generation-close` of generation 1 by `signer`, at `epoch`.
fn close_by(signer: &Signer, epoch: u32) -> LogEntry {
    LogEntry {
        content_kind: entry::KIND_GENERATION_CLOSE,
        space_id: SPACE,
        log_generation: 1,
        chain: chain(signer, 1),
        position: 7,
        prev_entry_hash: [0x7C; 32],
        device_certificate_hash: signer.certificate_hash,
        op_id: Uuid::from_u128(0x5C1),
        key_epoch: epoch,
        manifest_hash: PREV_HASH,
        checkpoint_ref: Some([0x7D; 32]),
        seen_heads: vec![],
        section: Section::GenerationClose,
        ext: Tlv::default(),
    }
}

#[test]
fn genesis_of_a_later_generation_is_signed_by_an_owner_of_the_last_manifest() {
    let w = world();
    let anchor = [0xC5; 32];
    let s = genesis_section(&w, 2, &anchor);
    let close = close_by(&w.o, 1);
    let by_o = previous_by(&w.o, &close);
    assert_eq!(
        genesis(&w, 2, &anchor, &genesis_entry(&w.o, 2, &s), Some(&by_o)),
        Ok(())
    );
    // The close of the generation before is not known.
    assert_eq!(
        genesis(&w, 2, &anchor, &genesis_entry(&w.o, 2, &s), None),
        Err(LogReferenceUnknown)
    );
    // The signer did not sign the close.
    let mut owners = s.clone();
    owners.members[1].sources = vec![direct(Role::Owner)];
    assert_eq!(
        genesis(
            &w,
            2,
            &anchor,
            &genesis_entry(&w.m, 2, &owners),
            Some(&by_o)
        ),
        Err(LogAuthorNotPermitted)
    );
    // Another device signed the close.
    let other = close_by(&w.m2, 1);
    let by_m2 = previous_by(&w.m2, &other);
    assert_eq!(
        genesis(&w, 2, &anchor, &genesis_entry(&w.o, 2, &s), Some(&by_m2)),
        Err(LogAuthorNotPermitted)
    );
}

// Found by the security review of the first version.

#[test]
fn genesis_signer_must_be_the_same_owner_device_of_the_last_manifest() {
    let w = world();
    let anchor = [0xC5; 32];
    let close = close_by(&w.o, 1);
    // Account D issues a certificate with the owner's device id and names
    // itself owner of the new generation.
    let thief = Signer::new(9, ACCOUNT_D, w.o.device_id(), &["pim"]);
    let mut certs = Certs(w.certs.0.clone());
    certs
        .0
        .insert(thief.certificate_hash, thief.certificate.clone());
    let w = World { certs, ..w };
    let by_o = previous_by(&w.o, &close);
    let mut s = genesis_section(&w, 2, &anchor);
    s.members[0] = member(ACCOUNT_A, Role::Reader, vec![]);
    s.members
        .push(member(ACCOUNT_D, Role::Owner, vec![slot(&thief, 1)]));
    sort(&mut s);
    assert_eq!(
        genesis(&w, 2, &anchor, &genesis_entry(&thief, 2, &s), Some(&by_o)),
        Err(LogAuthorNotPermitted)
    );
}

#[test]
fn the_next_genesis_is_signed_by_the_close_author() {
    let w = world();
    let anchor = [0xC5; 32];
    let close = close_by(&w.o, 1);
    let author = w.o.certificate.clone();
    let previous = PreviousClose {
        close: &close,
        certificate: &author,
        last_commitment: epoch_commitment(&SPACE, 1),
    };
    let s = genesis_section(&w, 2, &anchor);
    // The same device and key.
    assert_eq!(
        genesis(&w, 2, &anchor, &genesis_entry(&w.o, 2, &s), Some(&previous)),
        Ok(())
    );
    // A new certificate of the same device with the same signing key: its
    // hash is another.
    let again = w.o.reissued(|_| {});
    assert_ne!(again.certificate_hash, w.o.certificate_hash);
    let mut certs = Certs(w.certs.0.clone());
    certs
        .0
        .insert(again.certificate_hash, again.certificate.clone());
    let w = World { certs, ..w };
    let mut t = s.clone();
    t.members[0].devices = vec![slot(&again, 1)];
    assert_eq!(
        genesis(
            &w,
            2,
            &anchor,
            &genesis_entry(&again, 2, &t),
            Some(&previous)
        ),
        Ok(())
    );
    // Another owner of the last manifest.
    let mut t = s.clone();
    t.members
        .push(member(ACCOUNT_D, Role::Owner, vec![slot(&w.d, 1)]));
    sort(&mut t);
    assert_eq!(
        genesis(&w, 2, &anchor, &genesis_entry(&w.d, 2, &t), Some(&previous)),
        Err(LogAuthorNotPermitted)
    );
    // The same device id with another key.
    let rekeyed = Signer::new(7, ACCOUNT_A, w.o.device_id(), &["pim"]);
    let mut certs = Certs(w.certs.0.clone());
    certs
        .0
        .insert(rekeyed.certificate_hash, rekeyed.certificate.clone());
    let w = World { certs, ..w };
    let mut t = s.clone();
    t.members[0].devices = vec![slot(&rekeyed, 1)];
    assert_eq!(
        genesis(
            &w,
            2,
            &anchor,
            &genesis_entry(&rekeyed, 2, &t),
            Some(&previous)
        ),
        Err(LogAuthorNotPermitted)
    );
}

/// After a close in `epoch`: the epoch and the commitment the next genesis may
/// carry, of those tried.
fn next_genesis_accepts(profile: Profile, epoch: u32, tried: &[u32]) -> Vec<(u32, bool)> {
    let w = world();
    let anchor = [0xC5; 32];
    let close = close_by(&w.o, epoch);
    let previous = previous_by(&w.o, &close);
    let mut accepted = Vec::new();
    for &next in tried {
        for kept in [false, true] {
            let mut s = genesis_section(&w, 2, &anchor);
            s.key_epoch = next;
            s.epoch_key_commitment = if kept {
                previous.last_commitment
            } else {
                [0xEE; 32]
            };
            let e = genesis_entry(&w.o, 2, &s);
            match genesis_in(profile, &w, 2, &anchor, &e, Some(&previous)) {
                Ok(()) => accepted.push((next, kept)),
                Err(code) => assert_eq!(code, ManifestChangeNotPermitted, "epoch {next}"),
            }
        }
    }
    accepted
}

#[test]
fn the_next_genesis_of_the_cloud_opens_the_next_epoch() {
    let tried = [0, 1, 2, 3, 4, 5, u32::MAX];
    assert_eq!(
        next_genesis_accepts(Profile::Cloud, 3, &tried),
        [(4, false)]
    );
    // No epoch follows the last number.
    assert_eq!(
        next_genesis_accepts(Profile::Cloud, u32::MAX, &[0, 1, u32::MAX]),
        []
    );
}

#[test]
fn the_next_genesis_of_the_own_store_keeps_the_epoch() {
    let tried = [0, 1, 2, 3, 4, 5, u32::MAX];
    assert_eq!(
        next_genesis_accepts(Profile::OwnStore, 3, &tried),
        [(3, true)]
    );
}

#[test]
fn the_first_epoch_is_one() {
    let w = world();
    let zero = [0; 32];
    for profile in [Profile::Cloud, Profile::OwnStore] {
        for epoch in [0, 1, 2, u32::MAX] {
            let mut s = genesis_section(&w, 1, &zero);
            set_epoch(&SPACE, &mut s, epoch);
            let want = if epoch == 1 {
                Ok(())
            } else {
                Err(ManifestChangeNotPermitted)
            };
            let e = genesis_entry(&w.o, 1, &s);
            assert_eq!(
                genesis_in(profile, &w, 1, &zero, &e, None),
                want,
                "epoch {epoch}"
            );
        }
    }
}

#[test]
fn a_new_closure_names_an_open_segment() {
    let w = world();
    let p = prev(&w);
    // A segment no one holds.
    let mut n = next_of(&p);
    n.closed_chains = vec![plain_closure(chain(&w.d, 1), 1, [1; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // An old segment of a device that holds another one now.
    let mut n = next_of(&p);
    n.closed_chains = vec![plain_closure(chain(&w.m, 1), 1, [1; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn member_reopening_its_device_takes_a_place() {
    let w = world();
    let p = with_closures(prev(&w), 448);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&w.m, 3)];
    n.closed_chains
        .push(plain_closure(chain(&w.m, 2), 9, [0x99; 32]));
    sort(&mut n);
    assert_eq!(run(&w, &w.m, &p, &n), Err(ManifestChangeNotPermitted));
}

#[test]
fn a_fork_closure_of_the_signers_own_chain_is_a_self_closure() {
    let w = world();
    let p = prev(&w);
    let m = chain(&w.m, 2);
    // The fork stands at 3, far below the manifest entry at 10.
    let (a, b, entries) = fork_pair(&w.m, 2, 3, [0x22; 32]);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices = vec![slot(&w.m, 3)];
    n.closed_chains = vec![fork_closure(m, 2, [0x22; 32], 3, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    assert_eq!(check(&w, &c, &p, &entry_by(&w.m, &p, &n)), Err(CutStale));
    assert_eq!(check(&w, &c, &p, &entry_by(&w.o, &p, &n)), Ok(()));
}

// Minor findings of the review of task 4.

#[test]
fn counters_at_their_maximum_do_not_overflow() {
    let w = world();
    let mut p = prev(&w);
    p.manifest_seq = u64::MAX;
    let mut n = next_of(&prev(&w));
    n.manifest_seq = 1;
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestStale));
    let p = prev(&w);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![plain_closure(chain(&w.r, 1), u64::MAX, [1; 32])];
    let mut e = entry_by(&w.r, &p, &n);
    e.position = 1;
    // Signed by the reader itself: its own chain, a self-closure.
    assert_eq!(check(&w, &Ctx::new(), &p, &e), Err(CutStale));
    let r = chain(&w.r, 1);
    let (a, b, entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![fork_closure(r, u64::MAX, [0x22; 32], 3, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
        Err(ForkProofInvalid)
    );
}

#[test]
fn covering_checkpoint_at_the_closure_names_its_hash() {
    let w = world();
    let mut p = prev(&w);
    p.closed_chains = vec![plain_closure(chain(&w.d, 1), 5, [0x55; 32])];
    let mut n = next_of(&p);
    n.closed_chains.clear();
    let e = entry_by(&w.o, &p, &n);
    let mut c = Ctx::new();
    c.frontiers = vec![vec![EntryRef {
        chain: chain(&w.d, 1),
        position: 5,
        entry_hash: [0x56; 32],
    }]];
    assert_eq!(check(&w, &c, &p, &e), Err(ManifestChangeNotPermitted));
}

#[test]
fn fork_proof_entries_are_of_this_space_and_generation() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let (a, b, mut entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    for e in entries.by_hash.values_mut() {
        e.log_generation = 2;
    }
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![fork_closure(r, 2, [0x22; 32], 3, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
        Err(ForkProofInvalid)
    );
}

#[test]
fn refusals_come_before_waiting_for_a_certificate() {
    let w = world();
    let p = prev(&w);
    let mut stranger = slot(&w.m2, 3);
    stranger.device_certificate_hash = [0xAB; 32];
    // No owner left: refused, not waiting.
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_A).sources = vec![direct(Role::Editor)];
    member_of(&mut n, ACCOUNT_B).devices.push(stranger);
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
    // A member closing another's segment: refused, not waiting.
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_B).devices.push(stranger);
    n.closed_chains = vec![plain_closure(chain(&w.o, 1), 1, [1; 32])];
    assert_eq!(run(&w, &w.m, &p, &n), Err(LogAuthorNotPermitted));
}

#[test]
fn past_the_limit_a_member_closes_its_fork_but_an_owner_reopens_the_device() {
    let w = world();
    let p = with_closures(prev(&w), 448);
    let m = chain(&w.m, 2);
    let (a, b, entries) = fork_pair(&w.m, 2, 3, [0x22; 32]);
    let mut c = Ctx::new();
    c.entries = entries;
    let mut pp = p.clone();
    member_of(&mut pp, ACCOUNT_B).devices.push(slot(&w.m2, 2));
    let closing = |reopen: bool| {
        let mut n = next_of(&pp);
        let devices = &mut member_of(&mut n, ACCOUNT_B).devices;
        devices.retain(|d| d.device_id != w.m.device_id());
        if reopen {
            devices.insert(0, slot(&w.m, 3));
        }
        n.closed_chains
            .push(fork_closure(m, 2, [0x22; 32], 3, a, b));
        sort(&mut n);
        n
    };
    let n = closing(true);
    assert_eq!(
        check(&w, &c, &pp, &entry_by(&w.m2, &pp, &n)),
        Err(ManifestChangeNotPermitted)
    );
    assert_eq!(check(&w, &c, &pp, &entry_by(&w.o, &pp, &n)), Ok(()));
    let n = closing(false);
    assert_eq!(check(&w, &c, &pp, &entry_by(&w.m2, &pp, &n)), Ok(()));
}

#[test]
fn fork_closure_anchor_is_a_known_entry_of_the_chain() {
    let w = world();
    let p = prev(&w);
    let r = chain(&w.r, 1);
    let (a, b, entries) = fork_pair(&w.r, 1, 3, [0x22; 32]);
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices.clear();
    n.closed_chains = vec![fork_closure(r, 2, [0x22; 32], 3, a, b)];
    let mut c = Ctx::new();
    c.entries = entries;
    c.entries.by_hash.remove(&[0x22; 32]);
    // The entry at position 2 with that hash is not known: the check waits.
    assert_eq!(
        check(&w, &c, &p, &entry_by(&w.o, &p, &n)),
        Err(LogReferenceUnknown)
    );
}

/// What keeps a revoked device out of the current manifest, so the server
/// never meets a manifest of it past its revocation's closure (rule 3):
/// a closure takes the segment out of the manifest.
#[test]
fn a_closure_that_leaves_its_segment_open_is_refused() {
    let w = world();
    let p = prev(&w);
    let mut n = next_of(&p);
    n.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

/// ... and the closed segment never opens again under its number.
#[test]
fn a_closed_segment_is_not_opened_again() {
    let w = world();
    let mut p = prev(&w);
    member_of(&mut p, ACCOUNT_C).devices.clear();
    p.closed_chains = vec![plain_closure(chain(&w.r, 1), 4, [0x44; 32])];
    let mut n = next_of(&p);
    member_of(&mut n, ACCOUNT_C).devices = vec![slot(&w.r, 1)];
    assert_eq!(run(&w, &w.o, &p, &n), Err(ManifestChangeNotPermitted));
}

// The closing manifest (2b «Печать цепочки»): above a seal only a manifest
// that closes other devices' segments, the close author's excepted.

#[test]
fn closing_manifest_shape() {
    let w = world();
    let p = prev(&w);
    let author = chain(&w.o, 1);
    // Closes `r`'s segment and takes its device out: closing.
    let closing = |p: &ManifestSection| {
        let mut n = next_of(p);
        member_of(&mut n, ACCOUNT_C).devices.clear();
        n.closed_chains
            .push(plain_closure(chain(&w.r, 1), 4, [0x44; 32]));
        sort(&mut n);
        n
    };
    let n = closing(&p);
    assert!(is_closing_manifest(&p, &n, &author));
    // Two other devices at once: still closing.
    let mut two = n.clone();
    member_of(&mut two, ACCOUNT_B).devices.clear();
    two.closed_chains
        .push(plain_closure(chain(&w.m, 2), 0, [0x45; 32]));
    sort(&mut two);
    assert!(is_closing_manifest(&p, &two, &author));
    // Closes the segment of the close's author.
    let mut of_author = next_of(&p);
    member_of(&mut of_author, ACCOUNT_A).devices.clear();
    of_author
        .closed_chains
        .push(plain_closure(author, 7, [0x46; 32]));
    sort(&mut of_author);
    assert!(!is_closing_manifest(&p, &of_author, &author));
    // Adds a device.
    let mut adds = n.clone();
    let seq = adds.manifest_seq;
    member_of(&mut adds, ACCOUNT_A)
        .devices
        .push(slot(&w.d, seq));
    assert!(!is_closing_manifest(&p, &adds, &author));
    // Changes a role.
    let mut role = n.clone();
    member_of(&mut role, ACCOUNT_B).sources = vec![direct(Role::Reader)];
    assert!(!is_closing_manifest(&p, &role, &author));
    // Changes the epoch, or the commitment to its key.
    let mut epoch = n.clone();
    epoch.key_epoch += 1;
    assert!(!is_closing_manifest(&p, &epoch, &author));
    let mut commitment = n.clone();
    commitment.epoch_key_commitment = epoch_commitment(&SPACE, 2);
    assert!(!is_closing_manifest(&p, &commitment, &author));
    // Takes away a closure of the manifest before.
    let mut earlier = p.clone();
    earlier
        .closed_chains
        .push(plain_closure(chain(&w.n, 1), 2, [0x47; 32]));
    sort(&mut earlier);
    let kept = closing(&earlier);
    assert!(is_closing_manifest(&earlier, &kept, &author));
    let mut dropped = kept.clone();
    dropped.closed_chains.retain(|c| c.chain != chain(&w.n, 1));
    assert!(!is_closing_manifest(&earlier, &dropped, &author));
    // Closes nothing: no closing manifest.
    assert!(!is_closing_manifest(&p, &next_of(&p), &author));
    // Keeps the closed device in its members.
    let mut stays = next_of(&p);
    stays
        .closed_chains
        .push(plain_closure(chain(&w.r, 1), 4, [0x44; 32]));
    assert!(!is_closing_manifest(&p, &stays, &author));
}
