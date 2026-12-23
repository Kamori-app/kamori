//! A revocation and a manifest of its own level that closes its signer's
//! chain: closures of one level do not cut (2a, rule 3), so whoever is taken
//! out cannot hide the revocation by one more manifest, with the server's
//! help. A closure of a lower level does cut.

use super::batch::{give_batch, parts, state};
use super::withheld::orders;
use super::*;

const OPEN: WriteGate = WriteGate::Open;
const PENDING: WriteGate = WriteGate::ManifestPending;
const STOPPED: WriteGate = WriteGate::SpaceStopped;

struct Rivals {
    w: World,
    /// What the revocation stands on, and what the rival does.
    below: Vec<Signed>,
    /// `p` takes `o` out.
    revocation: Signed,
    /// `o` closes `p`'s chain right under that.
    rival: Signed,
    /// What the revocation waits for.
    missing: Vec<Signed>,
}

/// The manifest after `prev` without the member of `out`, its chain closed at
/// `at`.
fn out(prev: &Signed, out: &Signer, at: EntryRef) -> Draft {
    own::nm(prev, |m| {
        let account = out.certificate.account_identity_hash;
        m.members.retain(|x| x.account_identity_hash != account);
        m.closed_chains.push(Closed {
            chain: at.chain,
            position: at.position,
            entry_hash: at.entry_hash,
            fork: None,
        });
        m.closed_chains.sort_by_key(|c| c.chain);
    })
}

/// `q`'s checkpoint, which the server keeps back.
fn point(w: &mut World, q: &Signer) -> Signed {
    let mut section = first_point(w);
    section.frontier.push(start_of(q));
    let mh = w.genesis.entry_ref.entry_hash;
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    w.log.append(q, 1, draft)
}

/// The revocation names a checkpoint that is not given.
fn over_a_checkpoint(newer: bool) -> Rivals {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let c = point(&mut w, &q);
    let mut draft = out(&g, &w.o, g.entry_ref);
    draft.checkpoint_ref = Some(c.entry_ref.entry_hash);
    if newer {
        draft.ext.set(0x8007, vec![1]);
    }
    let revocation = w.log.append(&w.p, 1, draft);
    let rival = out(&g, &w.p, start_of(&w.p));
    let rival = w.log.append(&w.o, 1, rival);
    Rivals {
        w,
        below: vec![],
        revocation,
        rival,
        missing: vec![c],
    }
}

/// The manifest under the revocation is not accepted yet: it waits for the
/// checkpoint, or is not given either. The rival stands on another one.
fn over_a_manifest(given: bool) -> Rivals {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let c = point(&mut w, &q);
    let mut under = next_manifest(&w, &g, |_| {});
    under.checkpoint_ref = Some(c.entry_ref.entry_hash);
    let under = w.log.append(&q, 1, under);
    let mut draft = out(&under, &w.o, g.entry_ref);
    draft.checkpoint_ref = Some(c.entry_ref.entry_hash);
    let revocation = w.log.append(&w.p, 1, draft);
    let other = next_manifest(&w, &g, |_| {});
    let other = w.log.append(&w.o, 1, other);
    let rival = out(&other, &w.p, start_of(&w.p));
    let rival = w.log.append(&w.o, 1, rival);
    let (below, missing) = if given {
        (vec![other, under], vec![c])
    } else {
        (vec![other], vec![c, under])
    };
    Rivals {
        w,
        below,
        revocation,
        rival,
        missing,
    }
}

/// Nothing is missing, but the rival closes the chain under an edit that the
/// revocation stands on.
fn over_a_cut_edit(newer: bool) -> Rivals {
    let mut w = world();
    let g = w.genesis.clone();
    let edit = w
        .log
        .append(&w.p, 1, opd(g.entry_ref.entry_hash, 0xD01, vec![]));
    let mut draft = out(&g, &w.o, g.entry_ref);
    if newer {
        draft.ext.set(0x8007, vec![1]);
    }
    let revocation = w.log.append(&w.p, 1, draft);
    let rival = out(&g, &w.p, start_of(&w.p));
    let rival = w.log.append(&w.o, 1, rival);
    Rivals {
        w,
        below: vec![edit],
        revocation,
        rival,
        missing: vec![],
    }
}

/// Whatever the order, one by one or in one call, before the server's head or
/// after it: the gate is open only while the revocation is not here or
/// applies. The gate once all is given.
fn never_open(k: &Rivals, waits: bool) {
    let g = k.w.genesis.clone();
    let mut list: Vec<&Signed> = vec![&g, &k.revocation, &k.rival];
    list.extend(&k.below);
    for order in orders(&list) {
        for head in [None, Some(0), Some(2)] {
            let mut v = view(&k.w);
            let shut = |v: &SpaceView, what: &str| {
                let outcome = v.outcome(&k.revocation.entry_ref);
                let gone = outcome.is_none() || outcome == Some(EntryOutcome::Applied);
                assert!(gone || v.write_gate() != OPEN, "{what}, head {head:?}");
            };
            for (n, s) in order.iter().enumerate() {
                if head == Some(n) {
                    v.reached_server_head();
                }
                give(&mut v, &k.w, s);
                shut(&v, "on the way");
            }
            let gate = v.write_gate();
            assert_ne!(gate, OPEN, "head {head:?}");
            if waits {
                assert_eq!(gate, PENDING, "head {head:?}");
                let outcome = v.outcome(&k.revocation.entry_ref);
                assert_eq!(outcome, Some(EntryOutcome::Waiting));
            }
            let mut batch = view(&k.w);
            if head == Some(0) {
                batch.reached_server_head();
            }
            give_batch(&mut batch, &k.w.certs, &parts(&order));
            if head != Some(2) {
                assert_eq!(state(&batch), state(&v));
            }
            v.reached_server_head();
            assert_ne!(v.write_gate(), OPEN);
            assert_ne!(v.health(), SpaceHealth::Ok);
            // What it waited for comes: two manifests of one level.
            for s in &k.missing {
                give(&mut v, &k.w, s);
                assert_ne!(v.write_gate(), OPEN);
                assert_ne!(v.health(), SpaceHealth::Ok);
            }
        }
    }
}

#[test]
fn a_closure_of_the_same_level_does_not_cut_a_manifest_that_waits() {
    never_open(&over_a_checkpoint(false), true);
}

#[test]
fn nor_one_whose_own_manifest_is_not_accepted_yet() {
    never_open(&over_a_manifest(true), true);
    never_open(&over_a_manifest(false), true);
}

#[test]
fn nor_one_that_stands_on_an_edit_it_cuts() {
    let k = over_a_cut_edit(false);
    never_open(&k, false);
    let mut v = view(&k.w);
    let g = k.w.genesis.clone();
    for s in [&g, &k.rival, &k.below[0], &k.revocation] {
        give(&mut v, &k.w, s);
    }
    let stale = SpaceHealth::IntegrityError(ErrorCode::ManifestStale);
    assert_eq!(v.health(), stale);
    assert_eq!(v.write_gate(), STOPPED);
}

#[test]
fn nor_one_of_a_newer_writer() {
    never_open(&over_a_checkpoint(true), true);
    never_open(&over_a_cut_edit(true), true);
}

/// The own device's manifest is not sent back to its queue either.
#[test]
fn the_own_devices_manifest_waits_as_any_other() {
    let k = over_a_checkpoint(false);
    let g = k.w.genesis.clone();
    let mut v = sv(&k.w, Profile::Cloud, Some(k.w.p.device_id()), None);
    for s in [&g, &k.revocation, &k.rival] {
        give(&mut v, &k.w, s);
    }
    let waits = Some(EntryOutcome::Waiting);
    assert_eq!(v.outcome(&k.revocation.entry_ref), waits);
    assert_eq!(v.write_gate(), PENDING);
}

/// `p`, whom `o`'s manifest took out, signs one a level higher: it is past a
/// closure of a lower level, and only dropped, whether it is whole, waits for
/// a checkpoint, or stands on a manifest nobody gave or that waits. In the last
/// two the gate waits for the manifest under it, which may be a revocation.
#[test]
fn a_closure_of_a_lower_level_cuts_a_manifest_that_waits() {
    for way in 0..5 {
        let mut w = world();
        let g = w.genesis.clone();
        let x = w.log.append(&w.o, 1, out(&g, &w.p, start_of(&w.p)));
        let mut hidden = next_manifest(&w, &g, |_| {});
        hidden.checkpoint_ref = Some([0x77; 32]);
        let hidden = w.log.append(&w.m, 1, hidden);
        let under = if way < 3 { &x } else { &hidden };
        let mut z = out(under, &w.r, start_of(&w.r));
        if way == 1 || way == 2 {
            z.checkpoint_ref = Some([0x77; 32]);
        }
        if way == 2 {
            z.ext.set(0x8007, vec![1]);
        }
        let z = w.log.append(&w.p, 1, z);
        let mut list = vec![&g, &x, &z];
        if way == 4 {
            list.push(&hidden);
        }
        for order in orders(&list) {
            let mut v = view(&w);
            order.iter().for_each(|s| give(&mut v, &w, s));
            let after_cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
            assert_eq!(v.outcome(&z.entry_ref), after_cut, "way {way}");
            assert_eq!(v.health(), SpaceHealth::Ok, "way {way}");
            let gate = if way >= 3 { PENDING } else { OPEN };
            assert_eq!(v.write_gate(), gate, "way {way}");
            v.reached_server_head();
            assert_eq!(v.write_gate(), gate, "way {way}");
        }
    }
}

/// Of the closures of a lower level only a pure self-closure is not cut: `p`
/// takes itself out where `o` has closed its chain.
#[test]
fn a_self_closure_waits_past_a_closure_of_a_lower_level() {
    for given in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let x = w.log.append(&w.o, 1, out(&g, &w.p, start_of(&w.p)));
        let mut under = next_manifest(&w, &g, |_| {});
        under.checkpoint_ref = Some([0x77; 32]);
        let under = w.log.append(&w.m, 1, under);
        let z = own::nm(&under, |m| {
            m.members[3].devices.clear();
            m.closed_chains.push(Closed {
                chain: chain_of(&w.p),
                position: 0,
                entry_hash: start_of(&w.p).entry_hash,
                fork: None,
            });
        });
        let z = w.log.append(&w.p, 1, z);
        let mut list = vec![&g, &x, &z];
        // Without the manifest it stands on nobody can tell.
        let mut outcome = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        if given {
            list.push(&under);
            outcome = Some(EntryOutcome::Waiting);
        }
        for order in orders(&list) {
            let mut v = view(&w);
            order.iter().for_each(|s| give(&mut v, &w, s));
            assert_eq!(v.outcome(&z.entry_ref), outcome);
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(v.write_gate(), PENDING);
        }
    }
}

/// The level is that of the manifest it stands on, not what it says itself: a
/// device that is taken out does not stop the space by a false one.
#[test]
fn a_manifest_does_not_choose_its_level() {
    let mut w = world();
    let g = w.genesis.clone();
    let x = w.log.append(&w.o, 1, out(&g, &w.p, start_of(&w.p)));
    for newer in [false, true] {
        let mut z = next_manifest(&w, &x, |m| m.manifest_seq = 2);
        if newer {
            z.ext.set(0x8007, vec![1]);
        }
        let z = w.log.sign(&w.p, 1, z);
        for order in orders(&[&g, &x, &z]) {
            let mut v = view(&w);
            order.iter().for_each(|s| give(&mut v, &w, s));
            let outcome = v.outcome(&z.entry_ref);
            assert!(matches!(outcome, Some(EntryOutcome::Rejected(_))));
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(v.write_gate(), OPEN);
        }
    }
}
