//! A space that comes back from the entries it accepted: `keep` compares it with
//! the live one after every request of the other tests; here is what they do not
//! reach.

use std::collections::BTreeMap;

use super::*;
use crate::v2::log::entry::OpRef;

fn from(w: &World, accepted: &[Vec<u8>]) -> Result<ServerSpace, ErrorCode> {
    let bodies: Vec<&[u8]> = accepted.iter().map(Vec::as_slice).collect();
    let limit = w.space.state_limit;
    ServerSpace::restore(SPACE, 1, [0; 32], None, limit, &bodies)
}

/// How the generation was closed is not in its entries: the genesis of the next
/// one is another log's.
#[test]
fn a_closed_generation_is_not_restored() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
    let mut bodies = w.accepted.clone();
    bodies.push(point.body);
    assert!(from(&w, &bodies).is_ok());
    bodies.push(close.body);
    assert_eq!(from(&w, &bodies).err(), Some(GenerationClosed));
}

#[test]
fn an_unreadable_body_is_an_error() {
    let mut w = world();
    let op = w.write(Who::M);
    let last = w.accepted.len() - 1;
    let mut cut = w.accepted.clone();
    cut[last].truncate(40);
    assert_eq!(from(&w, &cut).err(), Some(EncodingTruncated));
    let mut longer = w.accepted.clone();
    longer[last].push(0);
    assert_eq!(from(&w, &longer).err(), Some(EncodingTrailingBytes));
    // At any place, not only the last.
    cut.push(op.body);
    assert_eq!(from(&w, &cut).err(), Some(EncodingTruncated));
}

#[test]
fn an_empty_log_restores_the_space_before_genesis() {
    let w = world();
    let mut space = from(&w, &[]).unwrap();
    let limit = w.space.state_limit;
    let new = ServerSpace::genesis(SPACE, 1, [0; 32], None, limit).unwrap();
    assert_eq!(whole(&space), whole(&new));
    assert!(space.current_manifest().is_none() && space.epochs().is_empty());
    // It takes the genesis as a new one does.
    let genesis = resign(&w.o, &w.space.entries[0].1);
    let packages = packages_of(&genesis, 0);
    let sent = carried(&packages);
    let got = space.append(&[pair_of(&genesis)], &[], &sent, &w.certs, &|_| Some(64));
    assert_eq!(got.answers, [Ok(genesis.entry_ref)]);
    assert!(whole(&space) == whole(&w.space));
}

#[test]
fn epochs_are_the_manifests_that_opened_one() {
    let mut w = world();
    let genesis = w.mh;
    assert_eq!(w.space.epochs(), [genesis]);
    let rotation = w.rotate(Who::O, |_| {}).entry_ref.entry_hash;
    let plain = w.manifest(Who::O, |_| {});
    assert_eq!(w.send(&plain), Ok(plain.entry_ref));
    let again = from(&w, &w.accepted).unwrap();
    for space in [&w.space, &again] {
        assert_eq!(space.epochs(), [genesis, rotation]);
        let (hash, section) = space.current_manifest().expect("a manifest");
        assert_eq!(hash, plain.entry_ref.entry_hash);
        assert_eq!((section.manifest_seq, section.key_epoch), (3, 2));
    }
}

/// Over a base, whether an owner signed the carry of a stream changes the state
/// size: the role is read again, not forgotten.
#[test]
fn an_owners_carry_counts_the_same_over_a_base() {
    let mut w = world();
    let (mut next, mut log, genesis, _) = second_generation(&mut w, 0x7103);
    let anchor = next.base.as_ref().unwrap().anchor();
    let mh = genesis.entry_ref.entry_hash;
    let mut d = Draft::ordinary(mh, STREAM, vec![]).in_epoch(2);
    d.content_kind = entry::KIND_SNAPSHOT;
    d.op_id = Some(crate::v2::log::state::carry_op_id(&anchor, &STREAM));
    let carry = log.append(&w.o, 1, d);
    let got = next.append(&[pair_of(&carry)], &[], &[], &w.certs, &|_| Some(64));
    assert_eq!(got.answers, [Ok(carry.entry_ref)]);
    let again = next.restored(&[genesis.body, carry.body]).unwrap();
    assert!(whole(&again) == whole(&next), "restored another space");
}

/// Two manifests after the genesis, the second of the next epoch and of another
/// chain: only the manifests tell their order.
fn two_manifests() -> World {
    let mut w = world();
    let plain = w.manifest(Who::O, |_| {});
    assert_eq!(w.send(&plain), Ok(plain.entry_ref));
    w.mh = plain.entry_ref.entry_hash;
    w.rotate(Who::O2, |_| {});
    w
}

#[test]
fn a_log_without_one_of_its_manifests_is_an_error() {
    let w = two_manifests();
    let mut bodies = w.accepted.clone();
    bodies.remove(1);
    assert_eq!(from(&w, &bodies).err(), Some(LogReferenceUnknown));
}

/// With the earlier manifest as the current one the server would take entries of
/// an epoch that is over.
#[test]
fn a_log_with_two_manifests_swapped_is_an_error() {
    let w = two_manifests();
    let mut bodies = w.accepted.clone();
    bodies.swap(1, 2);
    assert_eq!(from(&w, &bodies).err(), Some(LogReferenceUnknown));
}

#[test]
fn a_chain_without_one_of_its_entries_is_an_error() {
    let mut w = world();
    for _ in 0..3 {
        w.write(Who::M);
    }
    let mut bodies = w.accepted.clone();
    bodies.remove(2);
    assert_eq!(from(&w, &bodies).err(), Some(LogChainMismatch));
}

#[test]
fn a_log_of_another_space_or_generation_is_an_error() {
    let w = world();
    let bodies: Vec<&[u8]> = w.accepted.iter().map(Vec::as_slice).collect();
    let limit = w.space.state_limit;
    let other = Uuid::from_u128(9);
    let got = ServerSpace::restore(other, 1, [0; 32], None, limit, &bodies);
    assert_eq!(got.err(), Some(LogChainMismatch));
    let mut w = world();
    let (next, _, genesis, _) = second_generation(&mut w, 0x7104);
    let log = [genesis.body];
    assert!(next.restored(&log).is_some());
    assert_eq!(from(&w, &log).err(), Some(LogChainMismatch));
}

/// No server of this version accepted such an entry: it is not passed over.
#[test]
fn a_kind_the_server_does_not_take_is_an_error() {
    let mut w = world();
    let mut ordinary = Draft::ordinary(w.mh, STREAM, vec![]);
    ordinary.content_kind = 0x02;
    let unknown = Draft::control(0x83, w.mh, Section::UnknownControl(vec![]));
    for (draft, code) in [
        (ordinary, LogKindNotAccepted),
        (unknown, LogControlKindUnknown),
    ] {
        let entry = w.sign(Who::O, draft);
        let mut bodies = w.accepted.clone();
        bodies.push(entry.body);
        assert_eq!(from(&w, &bodies).err(), Some(code));
    }
}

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
}

/// What the generated logs came through.
#[derive(Debug, Default)]
struct Seen {
    /// The manifests accepted, by what they change.
    manifests: BTreeMap<&'static str, usize>,
    /// The checkpoints accepted, by their `checkpoint_seq`.
    points: BTreeMap<u64, usize>,
    /// The refusals of a checkpoint, by code.
    refused: BTreeMap<String, usize>,
}

impl World {
    fn open_segment(&self, who: Who) -> Option<u64> {
        let (_, m) = self.space.current().expect("a manifest");
        let slot = m.device(&self.signer(who).device_id());
        slot.map(|(_, slot)| slot.chain_segment)
    }

    fn last_point(&self) -> Option<[u8; 32]> {
        self.space.checkpoints.last().map(|c| c.entry_hash)
    }

    /// An ordinary entry of a random device, with random references.
    fn write_any(&mut self, r: &mut Random) {
        let who = [Who::O, Who::O2, Who::M, Who::M][r.below(4)];
        let Some(segment) = self.open_segment(who) else {
            return;
        };
        let stream = Uuid::from_u128(0x50 + r.below(3) as u128);
        let (_, named) = &self.space.entries[r.below(self.space.entries.len())];
        let same = matches!(&named.section, Section::Ordinary(o) if o.stream_id == stream);
        let parent = same.then_some(OpRef {
            device_id: named.chain.device_id,
            op_id: named.op_id,
        });
        let mut draft = Draft::ordinary(self.mh, stream, parent.into_iter().collect());
        let head = self.space.chains[r.below(self.space.chains.len())].head;
        if head.chain.device_id != self.signer(who).device_id() && r.one_in(2) {
            draft.seen_heads.push(head);
        }
        if r.one_in(3) {
            draft.checkpoint_ref = self.last_point();
        }
        let signed = self.sign_in(segment, who, draft);
        // The server may refuse it: then the log goes on without.
        let _ = self.send(&signed);
    }

    /// The next manifest: the device of the editor leaves, by its own hand or
    /// the owner's, also behind a fork that cuts its last entry; it comes back;
    /// the owner opens its own device again; closures are let go.
    fn change_any(&mut self, r: &mut Random, seen: &mut Seen) {
        let mut next = self.space.current().expect("a manifest").1.clone();
        next.manifest_seq += 1;
        next.prev_manifest_hash = self.mh;
        let closures = next.closed_chains.len();
        if let Some(last) = self.space.checkpoints.last()
            && !r.one_in(3)
        {
            next.drop_covered(&last.section.frontier);
        }
        let lets_go = next.closed_chains.len() < closures;
        let mut evidence = None;
        let mut who = Who::O;
        let mut what;
        let leaving = [Who::M, Who::O][usize::from(r.one_in(4))];
        match (leaving, self.open_segment(leaving)) {
            (_, Some(chain_segment)) => {
                let chain = ChainId {
                    device_id: self.signer(leaving).device_id(),
                    chain_segment,
                };
                let head = self.space.head(&chain).unwrap_or(self.log.head(&chain));
                let mut closed = Closed {
                    chain,
                    position: head.position,
                    entry_hash: head.entry_hash,
                    fork: None,
                };
                if matches!(leaving, Who::O) {
                    what = "reopens";
                    next.members[0].devices[0].chain_segment = next.manifest_seq;
                } else {
                    next.members[1].devices.clear();
                    what = "leaves";
                    if r.one_in(3) {
                        (who, what) = (Who::M, "closes itself");
                    } else if head.position > 1 && r.one_in(2) {
                        what = "cut";
                        let cut = self.space.by_hash(&head.entry_hash).expect("the head");
                        let anchor = cut.prev_entry_hash;
                        let mut rival = cut.clone();
                        rival.op_id = Uuid::from_u128(0x9_0000 + u128::from(next.manifest_seq));
                        let rival = resign(&self.m, &rival);
                        let mut pair = [head.entry_hash, rival.entry_ref.entry_hash];
                        pair.sort();
                        closed.position -= 1;
                        closed.entry_hash = anchor;
                        closed.fork = Some(ForkProof {
                            fork_position: head.position,
                            hash_a: pair[0],
                            hash_b: pair[1],
                        });
                        evidence = Some(rival);
                    }
                }
                next.closed_chains.push(closed);
                next.closed_chains.sort_by_key(|c| c.chain);
            }
            (_, None) => {
                what = "comes back";
                let mut back = slot(&self.m);
                back.chain_segment = next.manifest_seq;
                next.members[1].devices.push(back);
            }
        }
        let mut draft = Draft::control(entry::KIND_MANIFEST, self.mh, Section::Manifest(next));
        draft.checkpoint_ref = self.last_point();
        let segment = self.open_segment(who).expect("an open segment");
        let signed = self.sign_in(segment, who, draft);
        let evidence: Vec<&Signed> = evidence.iter().collect();
        if self.send_with(&[&signed], &evidence, &|_| Some(64)) == [Ok(signed.entry_ref)] {
            self.mh = signed.entry_ref.entry_hash;
            *seen.manifests.entry(what).or_default() += 1;
            if lets_go {
                *seen.manifests.entry("lets go").or_default() += 1;
            }
        }
    }

    /// The next checkpoint, over the heads or, for one chain, below the head.
    fn point_any(&mut self, r: &mut Random) -> Signed {
        let (_, m) = self.space.current().expect("a manifest");
        let slots = m.members.iter().flat_map(|m| &m.devices);
        let open = slots.map(|slot| self.log.head(&slot.chain()));
        let mut frontier: Vec<EntryRef> = m.closed_chains.iter().map(Closed::anchor).collect();
        frontier.extend(open);
        frontier.sort_by_key(|head| head.chain);
        if r.one_in(3) {
            let i = r.below(frontier.len());
            if frontier[i].chain.device_id != self.o.device_id() {
                frontier[i] = self.below(frontier[i]);
            }
        }
        let last = self.space.checkpoints.last();
        let (before, closed) = last.map_or((&[][..], &[][..]), |c| (&c.set, &c.section.frontier));
        let space = &self.space;
        let state = rights::whole::next_state(before, &frontier, closed, space, space, None);
        let state = state.map_or_else(|_| Vec::new(), |(_, state)| state);
        let section = CheckpointSection {
            checkpoint_seq: last.map_or(0, |c| c.section.checkpoint_seq) + 1,
            prev_checkpoint_hash: last
                .map_or(checkpoint::checkpoint_genesis(&SPACE, 1), |c| c.entry_hash),
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        };
        let mut draft = Draft::control(
            entry::KIND_CHECKPOINT,
            self.mh,
            Section::Checkpoint(section),
        );
        draft.checkpoint_ref = self.last_point();
        let segment = self.open_segment(Who::O).expect("the owner's segment");
        self.sign_in(segment, Who::O, draft)
    }

    /// The entry before `head` in its chain, or `head` where there is none.
    fn below(&self, head: EntryRef) -> EntryRef {
        self.space
            .by_hash(&head.entry_hash)
            .map_or(head, |e| EntryRef {
                position: head.position - 1,
                entry_hash: e.prev_entry_hash,
                ..head
            })
    }

    /// `point` with something else in it, each to be refused for its own reason
    /// (or, with a lower head that changes no state, taken).
    fn spoiled(&mut self, r: &mut Random, point: &Signed) -> Vec<Vec<u8>> {
        let Section::Checkpoint(right) = &point.entry.section else {
            unreachable!()
        };
        let i = r.below(right.frontier.len());
        let lower = self.below(right.frontier[i]);
        type Edit<'a> = &'a dyn Fn(&mut CheckpointSection);
        let edits: [Edit<'_>; 11] = [
            &|s| s.state_sha256[0] ^= 1,
            &|s| s.state_len += 1,
            &|s| s.state_len = CHECKPOINT_STATE_MAX_BYTES + 1,
            &|s| s.checkpoint_seq += 1,
            &|s| s.prev_checkpoint_hash[0] ^= 1,
            &|s| s.replaces_prefix = REPLACES_PREFIX_SET,
            &|s| {
                s.frontier
                    .retain(|head| head.chain != right.frontier[i].chain)
            },
            &|s| s.frontier[i].entry_hash[0] ^= 1,
            &|s| s.frontier[i].position += 1,
            &|s| s.frontier[i] = lower,
            // The state before, whatever came since.
            &|s| (s.state_len, s.state_sha256) = (8, kdf::sha256(&[0; 8])),
        ];
        let with = |section: CheckpointSection| LogEntry {
            section: Section::Checkpoint(section),
            ..point.entry.clone()
        };
        let mut spoiled: Vec<LogEntry> = Vec::new();
        for edit in edits {
            let mut section = right.clone();
            edit(&mut section);
            spoiled.push(with(section));
        }
        spoiled.push(LogEntry {
            checkpoint_ref: None,
            ..point.entry.clone()
        });
        // By one who is no owner.
        if let Some(segment) = self.open_segment(Who::M) {
            let section = Section::Checkpoint(right.clone());
            let mut draft = Draft::control(entry::KIND_CHECKPOINT, self.mh, section);
            draft.checkpoint_ref = self.last_point();
            spoiled.push(self.sign_in(segment, Who::M, draft).entry);
        }
        spoiled.iter().filter_map(|e| e.encode().ok()).collect()
    }
}

/// The space from `accepted` and `last`, or the refusal: the same whether each
/// checkpoint is checked over the set kept so far or over the one before, made
/// anew (`check_checkpoint`).
fn both_ways(w: &World, last: &[u8]) -> Result<ServerSpace, ErrorCode> {
    let mut bodies: Vec<&[u8]> = w.accepted.iter().map(Vec::as_slice).collect();
    bodies.push(last);
    let new = || ServerSpace::genesis(SPACE, 1, [0; 32], None, w.space.state_limit).unwrap();
    let kept = new().with_accepted(&bodies);
    let anew = new().replayed(&bodies, |space, entry, section| {
        space.checkpoint_set(entry, section)
    });
    let answer = |got: &Result<ServerSpace, ErrorCode>| got.as_ref().map(whole).map_err(|c| *c);
    assert!(
        answer(&kept) == answer(&anew),
        "{:?} over the set kept, {:?} over the one made anew",
        kept.err(),
        anew.err()
    );
    kept
}

#[test]
fn checkpoints_of_a_restored_log_are_checked_as_one_by_one() {
    let mut seen = Seen::default();
    for seed in 1..=24_u64 {
        let r = &mut Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut w = world();
        for _ in 0..50 {
            match r.below(12) {
                0..=6 => w.write_any(r),
                7 | 8 => w.change_any(r, &mut seen),
                _ => {
                    let point = w.point_any(r);
                    for body in w.spoiled(r, &point) {
                        if let Err(code) = both_ways(&w, &body) {
                            *seen.refused.entry(format!("{code:?}")).or_default() += 1;
                        }
                    }
                    let answer = both_ways(&w, &point.body).map(|_| point.entry_ref);
                    assert_eq!(w.send(&point), answer);
                    match answer {
                        Ok(_) => {
                            let seq = w.space.checkpoints.len() as u64;
                            *seen.points.entry(seq).or_default() += 1;
                        }
                        Err(code) => *seen.refused.entry(format!("{code:?}")).or_default() += 1,
                    }
                }
            }
        }
    }
    // Every kind of manifest, many checkpoints in one log, and every refusal.
    let codes = [
        CheckpointMismatch,
        CheckpointNotClosed,
        CheckpointRegressed,
        CheckpointStateTooLarge,
        LogAuthorNotPermitted,
        LogFork,
        LogKindNotAccepted,
        LogReferenceUnknown,
    ];
    let refused = |code: &ErrorCode| seen.refused.contains_key(&format!("{code:?}"));
    assert!(
        seen.manifests.len() == 6 && seen.points.contains_key(&10) && codes.iter().all(refused),
        "{seen:?}"
    );
}
