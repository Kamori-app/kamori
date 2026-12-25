//! Chains that the last manifest of the cloud no longer names: closed, covered
//! by a checkpoint, let go. The pins hold no head of theirs, so their number
//! has a bound, and what holds the entries is the pinned manifest alone.

use super::batch::{give_batch, parts};
use super::batch_random::Random;
use super::honest::{Honest, hash};
use super::*;

/// The member `m`: its place among the signers of [`Honest`].
const M: usize = 2;

/// Gives `list` to `v` in one call, up to the server's head.
fn in_one_call(v: &mut SpaceView, h: &Honest, list: &[Signed]) {
    let list: Vec<&Signed> = list.iter().collect();
    give_batch(v, &h.w.certs, &parts(&list));
    v.reached_server_head();
}

fn read(h: &Honest, pins: Option<Pins>, list: &[Signed]) -> SpaceView {
    let mut v = h.view(pins);
    in_one_call(&mut v, h, list);
    v
}

/// `m` writes, closes its segment and goes on in the next one; an owner covers
/// it and lets it go.
fn round(h: &mut Honest, r: &mut Random) {
    round_closed_by(h, r, M);
}

/// The same, the segment closed by the device `by`.
fn round_closed_by(h: &mut Honest, r: &mut Random, by: usize) {
    for _ in 0..1 + r.below(3) {
        h.write(r, M);
    }
    let end = h.head(M).unwrap();
    assert!(h.next(by, |m| closes(m, end)));
    let who = r.below(2);
    assert!(h.let_go(r, who));
}

/// Another entry of `m` at the place of its entry `s`.
fn rival_of(h: &Honest, s: &Signed) -> Signed {
    let mut beside = LogBuilder::new(SPACE, 1);
    beside.advance(&EntryRef {
        position: s.entry.position - 1,
        entry_hash: s.entry.prev_entry_hash,
        ..s.entry_ref
    });
    let mut other = Draft::ordinary(s.entry.manifest_hash, STREAM, vec![]);
    other.op_id = Some(Uuid::from_u128(0x9_0000));
    other.checkpoint_ref = s.entry.checkpoint_ref;
    let other = other.in_epoch(s.entry.key_epoch);
    beside.append(&h.w.m, s.entry_ref.chain.chain_segment, other)
}

fn is_open(v: &SpaceView) -> bool {
    (v.health(), v.write_gate()) == (SpaceHealth::Ok, WriteGate::Open)
}

/// A member closes and opens its own segment without an end, and an owner lets
/// go of each: the pins of a device that starts again each time, of one that
/// never does and of a new one hold a head for each chain the last manifest
/// names and stay within that number.
#[test]
fn chains_that_come_and_go_do_not_fill_the_pins() {
    let r = &mut Random::new(0x90);
    let mut h = Honest::new("rounds".into());
    let mut steady = h.view(None);
    // Four devices; one more while a closure of `m` stands.
    steady.limit_heads(5);
    let (mut pins, mut at) = (None, 0);
    for _ in 0..12 {
        round(&mut h, r);
        while at < h.all.len() {
            let to = (at + 1 + r.below(4)).min(h.all.len());
            let call: Vec<&Signed> = h.all[at..to].iter().collect();
            give_batch(&mut steady, &h.w.certs, &parts(&call));
            steady.reached_server_head();
            let mut v = h.view(pins);
            v.limit_heads(5);
            in_one_call(&mut v, &h, &h.all[..to]);
            assert!(is_open(&v) && is_open(&steady));
            assert_eq!(v.pins(), steady.pins());
            (pins, at) = (v.pins(), to);
        }
        let heads = &pins.as_ref().unwrap().chain_heads;
        let named = h.section().chains();
        let is_named = |e: &EntryRef| named.get(&chain_key(&e.chain)).is_some();
        assert!(heads.iter().all(is_named));
        assert_eq!(pins, read(&h, None, &h.all).pins());
    }
}

/// However many chains came and went, a removal that was read stays pinned: a
/// device that starts again with a server that hides it does not go on with
/// the members from before, who would get the key of the epoch from it.
#[test]
fn a_removal_after_many_chains_cannot_be_hidden() {
    let r = &mut Random::new(0x93);
    let mut h = Honest::new("removal".into());
    for _ in 0..8 {
        round(&mut h, r);
    }
    let known = h.all.len();
    let (end, reader) = (h.head(3).unwrap(), h.w.r.device_id());
    assert!(h.next(0, |m| {
        closes(m, end);
        m.members
            .retain(|m| m.devices.iter().all(|d| d.device_id != reader));
    }));
    let mut pins = None;
    for to in [known, h.all.len()] {
        let mut v = h.view(pins);
        v.limit_heads(5);
        in_one_call(&mut v, &h, &h.all[..to]);
        assert!(is_open(&v));
        let (_, m) = v.current_manifest().unwrap();
        assert_eq!(m.device(&reader).is_some(), to == known);
        pins = v.pins();
    }
    let mut v = h.view(pins.clone());
    v.limit_heads(5);
    in_one_call(&mut v, &h, &h.all[..known]);
    assert_eq!(v.write_gate(), WriteGate::ManifestPending);
    assert!(v.current_manifest().is_none());
    assert_eq!(v.pins(), pins);
}

/// The server hides an entry of a chain let go, or puts another one of the
/// same device at its place, beside it or instead of it: a device that starts
/// again without a base of its own does not go on, forgets nothing, and is
/// sound once the honest log is back.
#[test]
fn the_pinned_manifest_holds_every_entry_of_a_chain_let_go() {
    let r = &mut Random::new(0x91);
    let mut h = Honest::new("held".into());
    for _ in 0..3 {
        round(&mut h, r);
    }
    h.write(r, M);
    let pins = read(&h, None, &h.all).pins();
    let named = h.section().chains();
    let gone = |s: &&Signed| named.get(&chain_key(&s.entry_ref.chain)).is_none();
    let gone: Vec<Signed> = h.all.iter().filter(gone).cloned().collect();
    assert!(gone.len() > 6);
    let heads = &pins.as_ref().unwrap().chain_heads;
    for s in &gone {
        let chain = s.entry_ref.chain;
        assert!(heads.iter().all(|e| e.chain != chain));
        let other = rival_of(&h, s);
        let at = h.all.iter().position(|x| hash(x) == hash(s)).unwrap();
        let mut hidden = h.all.clone();
        hidden.remove(at);
        let mut instead = h.all.clone();
        instead[at] = other.clone();
        let [mut before, mut after] = [h.all.clone(), h.all.clone()];
        before.insert(at, other.clone());
        after.push(other);
        for list in [&hidden, &instead, &before, &after] {
            let mut v = read(&h, pins.clone(), list);
            assert!(v.health() != SpaceHealth::Ok && v.write_gate() != WriteGate::Open);
            assert_eq!(v.pins(), pins);
            if list.len() < h.all.len() {
                give(&mut v, &h.w, s);
                v.reached_server_head();
                assert!(is_open(&v));
            }
        }
        assert!(is_open(&read(&h, pins.clone(), &h.all)));
    }
}

/// A server that stops the space first, with a fork of a chain let go or of one
/// that goes on, hides from a device that starts again nothing of what it had
/// applied: the pinned manifest vouches for the chains let go.
#[test]
fn a_restart_beside_a_stop_shows_the_chains_let_go() {
    let r = &mut Random::new(0x94);
    let mut h = Honest::new("stopped".into());
    // The manifest that closes a chain stands in it, or in the owner's: then the
    // closure alone vouches for the entries.
    for by in [M, 0, M] {
        round_closed_by(&mut h, r, by);
    }
    h.write(r, M);
    let v = read(&h, None, &h.all);
    let pins = v.pins();
    let applied =
        |v: &SpaceView, s: &Signed| v.outcome(&s.entry_ref) == Some(EntryOutcome::Applied);
    assert!(h.all.iter().all(|s| applied(&v, s)));
    let of_m = |s: &&Signed| s.entry_ref.chain.device_id == h.w.m.device_id();
    let of_m: Vec<&Signed> = h.all.iter().filter(of_m).collect();
    for s in [of_m[0], of_m[of_m.len() - 1]] {
        let rival = rival_of(&h, s);
        let first = [&[rival.clone()][..], &h.all].concat();
        let back: Vec<Signed> = first.iter().rev().cloned().collect();
        let mut beside: Vec<Signed> = h.all.iter().rev().cloned().collect();
        beside.insert(0, rival.clone());
        for list in [first, back, beside] {
            for head_first in [false, true] {
                let mut v = h.view(pins.clone());
                if head_first {
                    v.reached_server_head();
                }
                list.iter().for_each(|s| give(&mut v, &h.w, s));
                v.reached_server_head();
                assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
                assert!(h.all.iter().all(|s| applied(&v, s)));
                assert!(!applied(&v, &rival));
                assert_eq!(v.pins(), pins);
            }
        }
    }
}

/// Nor is a chain that was closed for its fork: named, it has its head in the
/// pins; let go, it is held by what the manifest stands on, both sides of the
/// fork too.
#[test]
fn a_forked_chain_that_was_closed_is_let_go_as_any() {
    let mut w = world();
    let g = w.genesis.clone();
    let edit = |op| opd(g.entry_ref.entry_hash, op, vec![]);
    let one = w.log.append(&w.m, 1, edit(0x9A01));
    let sides = [0x9A02, 0x9A03].map(|op| w.log.clone().append(&w.m, 1, edit(op)));
    let end = one.entry_ref;
    let closed = fork_closed(end.chain, 1, end.entry_hash, &sides[0], &sides[1]);
    let closing = next_manifest(&w, &g, |m| {
        m.members[1].devices[0].chain_segment = m.manifest_seq;
        m.closed_chains.push(closed);
    });
    let closing = w.log.append(&w.o, 1, closing);
    let mut section = point_over(&w, 1, None, &[&one]);
    let slot = manifest_section(&closing.entry).unwrap().members[1].devices[0].chain();
    section.frontier.push(w.log.head(&slot));
    section.frontier.sort_by_key(|r| r.chain);
    let point = under(
        &closing,
        entry::KIND_CHECKPOINT,
        Section::Checkpoint(section),
    );
    let point = w.log.append(&w.o, 1, point);
    let mut letting = next_manifest(&w, &closing, |m| m.closed_chains.clear());
    letting.checkpoint_ref = Some(hash(&point));
    let letting = w.log.append(&w.p, 1, letting);
    let all = [&g, &one, &sides[0], &sides[1], &closing, &point, &letting];
    let read = |pins: Option<Pins>, list: &[&Signed]| {
        let mut v = sv(&w, Profile::Cloud, None, pins);
        list.iter().for_each(|s| give(&mut v, &w, s));
        v.reached_server_head();
        v
    };
    let named = read(None, &all[..5]);
    assert!(is_open(&named));
    let named = named.pins();
    assert!(named.as_ref().unwrap().chain_heads.contains(&end));
    let v = read(named, &all);
    assert!(is_open(&v));
    let pins = v.pins();
    let heads = &pins.as_ref().unwrap().chain_heads;
    assert!(heads.iter().all(|h| h.chain != end.chain));
    for hidden in 1..all.len() {
        let mut list = all.to_vec();
        list.remove(hidden);
        let v = read(pins.clone(), &list);
        assert_eq!(v.write_gate(), WriteGate::ManifestPending, "{hidden}");
        assert_eq!(v.pins(), pins, "{hidden}");
    }
    assert!(is_open(&read(pins, &all)));
}

/// Pins that still hold the heads of chains let go are read as before, and
/// leave them behind.
#[test]
fn pins_with_the_head_of_a_chain_let_go_are_good_pins() {
    let r = &mut Random::new(0x92);
    let mut h = Honest::new("older pins".into());
    let writes = h.head(M).unwrap().chain;
    round(&mut h, r);
    let end = h.w.log.head(&writes);
    let pins = read(&h, None, &h.all).pins();
    let mut more = pins.clone().unwrap();
    more.chain_heads.push(end);
    more.chain_heads.sort_by_key(|e| e.chain);
    let v = read(&h, Some(more.clone()), &h.all);
    assert!(is_open(&v));
    assert_eq!(v.pins(), pins);
    let mut hidden = h.all.clone();
    hidden.retain(|s| s.entry_ref != end);
    let v = read(&h, Some(more.clone()), &hidden);
    assert!(!is_open(&v));
    assert_eq!(v.pins(), Some(more));
}
