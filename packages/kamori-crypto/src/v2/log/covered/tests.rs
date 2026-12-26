//! [`Covered`] against the check over the whole set (`rights::whole`), on logs no
//! honest server gives: forks, references that lie, closures below what a
//! checkpoint covers.

use std::collections::BTreeMap;

use super::*;
use crate::v2::log::checkpoint::{Branch, CheckpointState, REPLACES_PREFIX_NONE};
use crate::v2::log::checkpoint::{StreamState, StreamView};
use crate::v2::log::entry::{ChainId, OpRef, OrdinarySection};
use crate::v2::log::manifest::{Closed, DeviceSlot, ManifestSection, Member};
use crate::v2::log::manifest::{Role, Source, SourceKind};
use crate::v2::log::rights::{carries_below, owner_signed, whole};
use crate::v2::log::state::{BaseView, carry_op_id};
use crate::v2::tlv::Tlv;

const SPACE: Uuid = Uuid::from_u128(1);
const ANCHOR: [u8; 32] = [0xAC; 32];

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }
}

/// Entries of four devices, and a line of manifests of which `shown` are
/// accepted.
#[derive(Default)]
struct World {
    list: Vec<EntryRef>,
    entries: BTreeMap<[u8; 32], LogEntry>,
    places: BTreeMap<(ChainId, u64), [u8; 32]>,
    manifests: Vec<([u8; 32], ManifestSection)>,
    shown: usize,
    /// One of them that is of another branch.
    beside: Option<[u8; 32]>,
}

impl EntryLookup for World {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.entries.get(self.places.get(&(*chain, position))?)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.entries.get(hash)
    }
}

impl ManifestHistory for World {
    fn manifest(&self, hash: &[u8; 32]) -> Option<&ManifestSection> {
        let mut shown = self.manifests[..self.shown].iter();
        shown.find(|(h, _)| h == hash).map(|(_, m)| m)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        let shown = self.manifests[..self.shown].iter();
        shown
            .flat_map(|(_, m)| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        let mut shown = self.manifests[..self.shown].iter();
        shown.any(|(_, m)| carries_below(m, closed, seq))
    }
    fn in_line(&self, hash: &[u8; 32]) -> bool {
        self.manifest(hash).is_some() && self.beside != Some(*hash)
    }
}

fn chain(n: usize) -> ChainId {
    ChainId {
        device_id: Uuid::from_u128(0x10 + n as u128),
        chain_segment: 1,
    }
}

fn op(n: usize) -> Uuid {
    Uuid::from_u128(0x1000 + n as u128)
}

fn stream(n: usize) -> Uuid {
    Uuid::from_u128(0x50 + n as u128)
}

/// Two branches of each of the first two streams.
fn base_branch(stream: usize, n: usize) -> OpRef {
    OpRef {
        device_id: chain(n).device_id,
        op_id: op(900 + 2 * stream + n),
    }
}

fn base_state() -> CheckpointState {
    let entry = |n: usize| EntryRef {
        chain: chain(n),
        position: 1,
        entry_hash: [9; 32],
    };
    let of = |s: usize| StreamState {
        stream_id: stream(s),
        view: StreamView::Graph {
            branches: (0..2)
                .map(|n| Branch {
                    op: base_branch(s, n),
                    entry: entry(n),
                })
                .collect(),
            snapshot: None,
        },
    };
    CheckpointState {
        streams: vec![of(0), of(1)],
        ext: Tlv::default(),
    }
}

impl World {
    fn add(&mut self, entry: LogEntry) -> EntryRef {
        let r = entry.entry_ref(entry::entry_hash(&entry.encode().unwrap()));
        self.places
            .entry((r.chain, r.position))
            .or_insert(r.entry_hash);
        self.entries.insert(r.entry_hash, entry);
        self.list.push(r);
        r
    }

    /// The place after `below`, or the first of `chain`.
    fn after(&self, chain: ChainId, below: Option<EntryRef>) -> (u64, [u8; 32]) {
        below.map_or_else(
            || (1, entry::chain_genesis(&SPACE, 1, &chain)),
            |r| (r.position + 1, r.entry_hash),
        )
    }

    fn of_chain(&self, chain: ChainId) -> Vec<EntryRef> {
        let mut of = self.list.clone();
        of.retain(|r| r.chain == chain);
        of
    }
}

fn blank(chain: ChainId, (position, prev_entry_hash): (u64, [u8; 32]), n: usize) -> LogEntry {
    LogEntry {
        content_kind: entry::KIND_OPERATION,
        space_id: SPACE,
        log_generation: 1,
        chain,
        position,
        prev_entry_hash,
        device_certificate_hash: [7; 32],
        op_id: op(n),
        key_epoch: 1,
        manifest_hash: [0; 32],
        checkpoint_ref: None,
        seen_heads: Vec::new(),
        section: Section::Ordinary(OrdinarySection {
            stream_id: stream(0),
            parents: Vec::new(),
            aead_suite: entry::AEAD_SUITE_XCHACHA20_POLY1305,
            nonce: [0; 24],
            ciphertext_len: 64,
            ciphertext_sha256: [n as u8; 32],
        }),
        ext: Tlv::default(),
    }
}

/// A manifest on top of the last one, with a closure of a random entry, of its
/// own segment or of an entry that is not here.
fn next_manifest(
    r: &mut Random,
    w: &World,
    chain: ChainId,
    at: (u64, [u8; 32]),
) -> ManifestSection {
    let (hash, last) = w.manifests.last().unwrap();
    let mut m = last.clone();
    m.manifest_seq += 1;
    m.prev_manifest_hash = *hash;
    let mut target = r.of(&w.list);
    let own = r.one_in(2) && at.0 > 1;
    if own {
        target = EntryRef {
            chain,
            position: at.0 - 1,
            entry_hash: at.1,
        };
    } else if r.one_in(8) {
        target.position += 3;
        target.entry_hash = [0xEE; 32];
    }
    if m.closure(&target.chain).is_none() && !r.one_in(4) {
        m.closed_chains.push(Closed {
            chain: target.chain,
            position: target.position,
            entry_hash: target.entry_hash,
            fork: None,
        });
        m.closed_chains.sort_by_key(|c| c.chain);
    }
    if own {
        // A pure self-closure, as one may stand past a revocation.
        for member in &mut m.members {
            member.devices.retain(|d| d.chain() != chain);
        }
    }
    m
}

/// The genesis alone, with `last` for the role of the fourth device.
fn start(last: Role) -> World {
    let member = |n: usize, role: Role| Member {
        account_identity_hash: [n as u8; 32],
        identity_generation: 1,
        sources: vec![Source {
            kind: SourceKind::Direct,
            role,
            category_space_id: None,
        }],
        devices: vec![DeviceSlot {
            device_id: chain(n).device_id,
            chain_segment: 1,
            device_certificate_hash: [7; 32],
        }],
    };
    let genesis = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: [1; 32],
        key_epoch: 1,
        epoch_key_commitment: [0xEC; 32],
        module_id: "pim".into(),
        members: vec![
            member(0, Role::Owner),
            member(1, Role::Owner),
            member(2, Role::Editor),
            member(3, last),
        ],
        closed_chains: Vec::new(),
    };
    let mut w = World::default();
    let first = w.after(chain(0), None);
    let mut e = blank(chain(0), first, 0);
    e.content_kind = entry::KIND_MANIFEST;
    e.manifest_hash = genesis.prev_manifest_hash;
    e.section = Section::Manifest(genesis.clone());
    let hash = w.add(e).entry_hash;
    w.manifests.push((hash, genesis));
    w
}

fn world(r: &mut Random, base: bool) -> World {
    let mut w = start(r.of(&[Role::Editor, Role::Reader]));
    for n in 1..12 + r.below(40) {
        let c = chain(r.below(4));
        let here = w.of_chain(c);
        // Mostly after the last of the chain, else beside an entry: a fork.
        let below = if here.is_empty() || r.one_in(14) {
            None
        } else if r.one_in(9) {
            Some(r.of(&here))
        } else {
            here.last().copied()
        };
        let at = w.after(c, below);
        let mut e = blank(c, at, n);
        let line = &w.manifests;
        e.manifest_hash = if r.one_in(5) {
            line[r.below(line.len())].0
        } else {
            line[line.len() - 1].0
        };
        if r.one_in(7) {
            e.checkpoint_ref = Some(r.of(&w.list).entry_hash);
        }
        if r.one_in(3) {
            let mut head = r.of(&w.list);
            match r.below(12) {
                0 => head.position += 1,
                1 => head.entry_hash = [0xDD; 32],
                _ => {}
            }
            if head.chain != c {
                e.seen_heads.push(head);
            }
        }
        if r.one_in(5) {
            let m = next_manifest(r, &w, c, at);
            e.content_kind = entry::KIND_MANIFEST;
            e.section = Section::Manifest(m.clone());
            // The other side of a fork at its place.
            let beside = r.one_in(3).then(|| blank(c, at, 500 + n));
            let hash = w.add(e).entry_hash;
            w.manifests.push((hash, m));
            if let Some(mut beside) = beside {
                beside.manifest_hash = w.manifests[0].0;
                w.add(beside);
            }
            continue;
        }
        let s = r.below(4);
        let Section::Ordinary(section) = &mut e.section else {
            unreachable!()
        };
        section.stream_id = stream(s);
        let mut parents: Vec<OpRef> = Vec::new();
        for _ in 0..r.below(3) {
            let named = &w.entries[&r.of(&w.list).entry_hash];
            let same = matches!(&named.section, Section::Ordinary(o) if o.stream_id == stream(s));
            if same || r.one_in(12) {
                parents.push(OpRef {
                    device_id: named.chain.device_id,
                    op_id: named.op_id,
                });
            }
        }
        match r.below(10) {
            0 => e.content_kind = entry::KIND_SNAPSHOT,
            1 if s == 3 => e.content_kind = 0x05,
            2 => e.op_id = op(r.below(n)),
            3 | 4 if base && s < 2 => {
                parents = vec![base_branch(s, 0), base_branch(s, 1)];
                parents.truncate(1 + r.below(3));
            }
            5 | 6 if base => {
                e.content_kind = entry::KIND_SNAPSHOT;
                e.op_id = carry_op_id(&ANCHOR, &stream(s));
                parents.clear();
            }
            _ => {}
        }
        parents.sort();
        parents.dedup();
        section.parents = parents;
        w.add(e);
    }
    w
}

/// The set of the last checkpoint taken, kept both ways.
#[derive(Default)]
struct Both {
    covered: Covered,
    set: Vec<EntryRef>,
    /// The manifests it was read with.
    read: usize,
    /// How many states were not compared again.
    held: usize,
}

impl Both {
    /// A checkpoint with `frontier` and the state the whole set gives, or with
    /// another one: both ways answer alike. Taken when it holds.
    fn check(
        &mut self,
        w: &World,
        frontier: Vec<EntryRef>,
        base: Option<&CheckpointState>,
        other_state: bool,
    ) -> Result<Addition, ErrorCode> {
        let owner = |e: &LogEntry| owner_signed(w, e);
        let view = base.map(|state| BaseView {
            anchor: &ANCHOR,
            state,
            owner_signed: &owner,
        });
        let view = view.as_ref();
        let mut closed: Vec<EntryRef> = Vec::new();
        for k in self.read..w.shown {
            let before = k.checked_sub(1).map(|b| &w.manifests[b].1);
            let new = w.manifests[k].1.closed_chains.iter();
            let new = new.filter(|c| before.and_then(|b| b.closure(&c.chain)) != Some(c));
            closed.extend(new.map(Closed::anchor));
        }
        // The section a frontier signs with the state the whole set gives.
        let signed = |frontier: &[EntryRef]| {
            let state = whole::next_state(&self.set, frontier, &closed, w, w, view);
            let state = state.map_or_else(|_| Vec::new(), |(_, state)| state);
            CheckpointSection {
                checkpoint_seq: 1,
                prev_checkpoint_hash: [5; 32],
                frontier: frontier.to_vec(),
                replaces_prefix: REPLACES_PREFIX_NONE,
                state_len: state.len() as u64,
                state_sha256: kdf::sha256(&state),
            }
        };
        // Another state: none at all, or the one of a head less.
        let honest = signed(match other_state {
            true => &frontier[..frontier.len().saturating_sub(1)],
            false => &frontier,
        });
        let mut section = CheckpointSection {
            frontier,
            ..honest.clone()
        };
        if other_state {
            match section.frontier.len() % 3 {
                0 => section.state_sha256 = [6; 32],
                1 => section.state_len += 1,
                _ => {}
            }
        }
        let whole = whole::next_set(&self.set, &section, &closed, w, w, view);
        let next = |section: &CheckpointSection, held| {
            BaseView::resolved(view, |base| {
                self.covered.next(section, w, w, base, &closed, held)
            })
        };
        // That a comparison held is known here, of this very state or of the
        // other one.
        let held = next(&honest, None).ok().and_then(|added| added.step);
        let added = next(&section, held);
        let given = added.as_ref().map(|added| self.covered.with(added));
        assert_eq!(given, whole.as_ref().cloned());
        self.set = whole?;
        self.read = w.shown;
        let added = added?;
        self.held += usize::from(held.is_some() && added.step == held);
        Ok(added)
    }
}

/// How often the checkpoints came through each branch of [`Covered`].
#[derive(Debug, Default)]
struct Seen {
    taken: usize,
    refused: usize,
    /// Entries a later closure took out of the state.
    lost: usize,
    /// The set was read anew: an entry named as past a closure came into it.
    came_in: usize,
    /// Entries of a chain the frontier does not name: a closure let it go.
    let_go: usize,
    held: usize,
}

fn line_of_checkpoints(seed: u64, seen: &mut Seen) {
    let r = &mut Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let base = r.one_in(3).then(base_state);
    let mut w = world(r, base.is_some());
    let mut both = Both::default();
    w.shown = 1;
    for step in 0..10 {
        w.shown = (w.shown + r.below(3)).min(w.manifests.len());
        // Mostly what was there at one moment, which is causally closed.
        let until = (w.list.len() * (step + 2) / 11).max(1);
        let mut frontier = Vec::new();
        for c in (0..4).map(chain) {
            let mut here = w.list[..until].to_vec();
            here.retain(|r| r.chain == c);
            if !here.is_empty() && !r.one_in(20) {
                let last = here[here.len() - 1];
                frontier.push(if r.one_in(8) { r.of(&here) } else { last });
            }
        }
        let other_state = r.one_in(12);
        let named: Vec<ChainId> = frontier.iter().map(|head| head.chain).collect();
        let Ok(added) = both.check(&w, frontier, base.as_ref(), other_state) else {
            seen.refused += 1;
            continue;
        };
        seen.taken += 1;
        let let_go = added.refs.iter().filter(|r| !named.contains(&r.chain));
        seen.let_go += let_go.count();
        if added.whole {
            seen.came_in += 1;
        } else {
            let before = |j: usize| j < both.covered.set.len();
            let lost = added.admitted.iter().filter(|(_, counts)| !counts);
            seen.lost += lost.filter(|(j, _)| before(*j)).count();
        }
        assert_eq!(both.covered.take_set(added), both.set);
    }
    seen.held += both.held;
}

#[test]
fn each_checkpoint_adds_what_the_whole_set_gives() {
    let mut seen = Seen::default();
    for seed in 0..2_000 {
        line_of_checkpoints(seed, &mut seen);
    }
    let each = [seen.lost, seen.came_in, seen.let_go, seen.held];
    assert!(
        seen.taken > 2_000 && each.iter().all(|n| *n > 0),
        "{seen:?}"
    );
}

/// A checkpoint that goes back behind a fork holds both sides of it, the
/// self-closing manifest and the entry an older one took; the next one holds
/// the manifest alone.
#[test]
fn both_sides_of_a_fork_stay_for_one_checkpoint() {
    let mut w = start(Role::Reader);
    let (genesis, c) = (w.list[0], chain(0));
    let mut last = blank(c, w.after(c, Some(genesis)), 1);
    last.manifest_hash = genesis.entry_hash;
    let last = w.add(last);
    let at = w.after(c, Some(last));
    let mut m = w.manifests[0].1.clone();
    m.manifest_seq = 2;
    m.prev_manifest_hash = genesis.entry_hash;
    m.members[0].devices.clear();
    m.closed_chains = vec![Closed {
        chain: c,
        position: last.position,
        entry_hash: last.entry_hash,
        fork: None,
    }];
    let mut closing = blank(c, at, 2);
    closing.content_kind = entry::KIND_MANIFEST;
    closing.manifest_hash = genesis.entry_hash;
    closing.section = Section::Manifest(m.clone());
    let closing = w.add(closing);
    w.manifests.push((closing.entry_hash, m));
    let mut other = blank(c, at, 3);
    other.manifest_hash = genesis.entry_hash;
    let other = w.add(other);

    let mut both = Both::default();
    w.shown = 1;
    let added = both.check(&w, vec![other], None, false).unwrap();
    both.covered.take(added);
    assert_eq!(both.set, [genesis, last, other]);
    w.shown = 2;
    let added = both.check(&w, vec![last], None, false).unwrap();
    assert!(added.doubled);
    assert_eq!(both.covered.take_set(added), both.set);
    assert_eq!(both.set, [genesis, last, other, closing]);
    assert!(both.covered.hashes().get(&other.entry_hash).is_some());
    let added = both.check(&w, vec![last], None, false).unwrap();
    both.covered.take(added);
    assert_eq!(both.set, [genesis, last, closing]);
    assert!(both.covered.hashes().get(&other.entry_hash).is_none());
}

/// The first of the chain 0 is the genesis; the chain 2 ends with a manifest
/// that closes it right before itself, and the entry of the chain 1 names that
/// manifest. Gives them all, the manifest shown.
fn leaving() -> (World, [EntryRef; 4]) {
    let mut w = start(Role::Reader);
    let (genesis, c) = (w.list[0], chain(2));
    let mut last = blank(c, w.after(c, None), 1);
    last.manifest_hash = genesis.entry_hash;
    let last = w.add(last);
    let mut m = w.manifests[0].1.clone();
    m.manifest_seq = 2;
    m.prev_manifest_hash = genesis.entry_hash;
    m.members[2].devices.clear();
    m.closed_chains = vec![Closed {
        chain: c,
        position: last.position,
        entry_hash: last.entry_hash,
        fork: None,
    }];
    let mut closing = blank(c, w.after(c, Some(last)), 2);
    closing.content_kind = entry::KIND_MANIFEST;
    closing.manifest_hash = genesis.entry_hash;
    closing.section = Section::Manifest(m.clone());
    let closing = w.add(closing);
    w.manifests.push((closing.entry_hash, m));
    let mut under = blank(chain(1), w.after(chain(1), None), 3);
    under.manifest_hash = closing.entry_hash;
    let under = w.add(under);
    w.shown = 2;
    (w, [genesis, last, closing, under])
}

/// The chain that a frontier does not name is covered up to its closure, with
/// the manifest that closed it; the frontier that names it at the closure gives
/// the same set, and one that names it below has no such manifest.
#[test]
fn a_chain_let_go_is_covered_with_the_manifest_that_closed_it() {
    let (w, [genesis, last, closing, under]) = leaving();
    let below = EntryRef {
        chain: last.chain,
        position: 0,
        entry_hash: w.after(last.chain, None).1,
    };
    for frontier in [vec![genesis, under], vec![genesis, under, last]] {
        let mut both = Both::default();
        both.check(&w, frontier, None, false).unwrap();
        assert_eq!(both.set, [genesis, under, last, closing]);
    }
    let refused = Both::default().check(&w, vec![genesis, under, below], None, false);
    assert_eq!(refused.err(), Some(ErrorCode::CheckpointNotClosed));
}

/// A manifest of another branch is as any entry past its closure: not of the
/// set, and not asked for, until it is of the checkpoint's own line.
#[test]
fn a_manifest_beside_the_line_is_not_asked_for() {
    let (mut w, [genesis, last, closing, under]) = leaving();
    w.beside = Some(closing.entry_hash);
    let below = EntryRef {
        chain: last.chain,
        position: 0,
        entry_hash: w.after(last.chain, None).1,
    };
    let low = vec![genesis, under, below];
    let mut both = Both::default();
    let added = both.check(&w, low.clone(), None, false).unwrap();
    both.covered.take(added);
    assert_eq!(both.set, [genesis, under]);
    let mut other = Both::default();
    other
        .check(&w, vec![genesis, under, last], None, false)
        .unwrap();
    assert_eq!(other.set, [genesis, under, last]);
    // The set before is read again with the line it came into.
    w.beside = None;
    let refused = both.check(&w, low, None, false);
    assert_eq!(refused.err(), Some(ErrorCode::CheckpointNotClosed));
    both.check(&w, vec![genesis, under, last], None, false)
        .unwrap();
    assert_eq!(both.set, [genesis, under, last, closing]);
}

/// The same streams change in the same way over two states: what held over one
/// says nothing of the other.
#[test]
fn a_comparison_that_held_says_nothing_of_another_state_before() {
    let mut w = start(Role::Editor);
    let genesis = w.list[0];
    let mut write = |c: usize| {
        let mut e = blank(chain(c), w.after(chain(c), None), c);
        e.manifest_hash = genesis.entry_hash;
        if let Section::Ordinary(section) = &mut e.section {
            section.stream_id = stream(c);
        }
        w.add(e)
    };
    let (one, two, next) = (write(1), write(2), write(3));
    w.shown = 1;
    let section = |frontier: Vec<EntryRef>, before: &[EntryRef]| {
        let state = whole::next_state(before, &frontier, &[], &w, &w, None);
        let state = state.unwrap().1;
        CheckpointSection {
            checkpoint_seq: 1,
            prev_checkpoint_hash: [5; 32],
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        }
    };
    let after = |first: EntryRef| {
        let mut covered = Covered::default();
        let section = section(vec![genesis, first], &[]);
        covered.take(covered.next(&section, &w, &w, None, &[], None).unwrap());
        covered
    };
    let (over_one, over_two) = (after(one), after(two));
    let right = section(vec![genesis, one, next], &over_one.set());
    let added = over_one.next(&right, &w, &w, None, &[], None).unwrap();
    assert!(added.step.is_some());
    let held = CheckpointSection {
        frontier: vec![genesis, two, next],
        ..right
    };
    let refused = over_two.next(&held, &w, &w, None, &[], added.step);
    assert_eq!(refused.err(), Some(ErrorCode::CheckpointMismatch));
}

/// The same checkpoint over the same state before, once a closure has cut the
/// newest entry of a stream: the changed stream has the same length and other
/// bytes.
#[test]
fn a_comparison_that_held_says_nothing_after_a_cut() {
    let mut w = start(Role::Editor);
    let genesis = w.list[0];
    let c = chain(2);
    let write = |w: &mut World, below: Option<EntryRef>, n: usize| {
        let mut e = blank(c, w.after(c, below), n);
        e.manifest_hash = genesis.entry_hash;
        if let Section::Ordinary(section) = &mut e.section {
            section.stream_id = stream(3);
            section.parents = below
                .map(|r| OpRef {
                    device_id: c.device_id,
                    op_id: w.entries[&r.entry_hash].op_id,
                })
                .into_iter()
                .collect();
        }
        w.add(e)
    };
    let first = write(&mut w, None, 1);
    let second = write(&mut w, Some(first), 2);
    let mut m = w.manifests[0].1.clone();
    m.manifest_seq = 2;
    m.prev_manifest_hash = genesis.entry_hash;
    m.closed_chains = vec![Closed {
        chain: c,
        position: first.position,
        entry_hash: first.entry_hash,
        fork: None,
    }];
    let mut closing = blank(chain(0), w.after(chain(0), Some(genesis)), 3);
    closing.content_kind = entry::KIND_MANIFEST;
    closing.manifest_hash = genesis.entry_hash;
    closing.section = Section::Manifest(m.clone());
    let closing = w.add(closing);
    w.manifests.push((closing.entry_hash, m));

    w.shown = 1;
    let section = |frontier: Vec<EntryRef>, before: &[EntryRef]| {
        let state = whole::next_state(before, &frontier, &[], &w, &w, None);
        let state = state.unwrap().1;
        CheckpointSection {
            checkpoint_seq: 1,
            prev_checkpoint_hash: [5; 32],
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        }
    };
    let before = section(vec![genesis], &[]);
    let point = section(vec![genesis, second], &[genesis]);
    let mut covered = Covered::default();
    covered.take(covered.next(&before, &w, &w, None, &[], None).unwrap());
    let held = covered.next(&point, &w, &w, None, &[], None).unwrap().step;
    assert!(held.is_some());
    w.shown = 2;
    let refused = covered.next(&point, &w, &w, None, &[], held);
    assert_eq!(refused.err(), Some(ErrorCode::CheckpointMismatch));
}
