//! Another entry than a closure names, at its place or under it: a fork,
//! whatever else is here (2a, rule 3).

use super::batch::{give_batch, parts, state};
use super::withheld::orders;
use super::*;

const FORK: SpaceHealth = SpaceHealth::IntegrityError(ErrorCode::LogFork);

/// `list` in every order, one by one and in one call, before the server's
/// head and after it.
fn in_every_order(w: &World, list: &[&Signed], judge: impl Fn(&SpaceView)) {
    for order in orders(list) {
        for head in [false, true] {
            let [mut one, mut v] = [view(w), view(w)];
            for x in [&mut one, &mut v] {
                give(x, w, &w.genesis);
                if head {
                    x.reached_server_head();
                }
            }
            order.iter().for_each(|s| give(&mut one, w, s));
            give_batch(&mut v, &w.certs, &parts(&order));
            assert_eq!(state(&v), state(&one));
            for x in [&mut one, &mut v] {
                judge(x);
                x.reached_server_head();
                judge(x);
            }
        }
    }
}

/// `m`'s two entries, `o`'s manifest that closes the chain on the second, and
/// what else `m` signed in the place of each.
struct Swapped {
    w: World,
    first: Signed,
    second: Signed,
    close: Signed,
    other_first: Signed,
    other_second: Signed,
}

fn swapped() -> Swapped {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let mut other = w.log.clone();
    let first = w.log.append(&w.m, 1, opd(mh, 0xA01, vec![]));
    let other_second = w.log.sign(&w.m, 1, opd(mh, 0xA03, vec![]));
    let second = w.log.append(&w.m, 1, opd(mh, 0xA02, vec![]));
    let other_first = other.append(&w.m, 1, opd(mh, 0xA04, vec![]));
    let close = next_manifest(&w, &g, |m| closes(m, second.entry_ref));
    let close = w.log.append(&w.o, 1, close);
    Swapped {
        w,
        first,
        second,
        close,
        other_first,
        other_second,
    }
}

/// The server puts another entry under the one the closure names. What the
/// closure says of the whole prefix must not be lost (N-3).
#[test]
fn another_entry_under_a_closure_is_a_fork() {
    let k = swapped();
    in_every_order(&k.w, &[&k.other_first, &k.second, &k.close], |v| {
        assert_eq!(v.health(), FORK);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
    });
}

/// It is one before what is under it comes, and before the entry the closure
/// names does.
#[test]
fn another_entry_at_a_closure_is_a_fork_while_it_waits() {
    let k = swapped();
    in_every_order(&k.w, &[&k.other_second, &k.close], |v| {
        assert_eq!(v.health(), FORK);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
    });
}

/// The entry the closure names tells what is under it even while it waits for
/// its manifest or its certificate.
#[test]
fn an_entry_that_waits_tells_what_is_under_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut other = w.log.clone();
    let mh = g.entry_ref.entry_hash;
    w.log.append(&w.m, 1, opd(mh, 0xA01, vec![]));
    let last = w.log.append(&w.m, 1, opd([0x77; 32], 0xA02, vec![]));
    let other = other.append(&w.m, 1, opd(mh, 0xA04, vec![]));
    let close = next_manifest(&w, &g, |m| closes(m, last.entry_ref));
    let close = w.log.append(&w.o, 1, close);
    in_every_order(&w, &[&other, &last, &close], |v| {
        assert_eq!(v.health(), FORK);
    });
}

/// The right entries, whatever is missing of them, are none.
#[test]
fn the_entries_a_closure_names_are_no_fork() {
    let k = swapped();
    let ok = |v: &SpaceView| {
        let health = v.health();
        assert!(matches!(health, SpaceHealth::Ok | SpaceHealth::Withheld));
    };
    in_every_order(&k.w, &[&k.first, &k.second, &k.close], |v| {
        assert_eq!(v.health(), SpaceHealth::Ok);
    });
    in_every_order(&k.w, &[&k.first, &k.close], ok);
    in_every_order(&k.w, &[&k.second, &k.close], ok);
}

/// The chain is read down from every closure, not from those of the first
/// manifest alone.
#[test]
fn another_entry_under_a_later_closure_is_a_fork() {
    let mut k = swapped();
    let mh = k.w.genesis.entry_ref.entry_hash;
    let mut log = k.w.log.clone();
    let other = log.append(&k.w.p, 1, opd(mh, 0xA11, vec![]));
    k.w.log.append(&k.w.p, 1, opd(mh, 0xA12, vec![]));
    let last = k.w.log.append(&k.w.p, 1, opd(mh, 0xA13, vec![]));
    let next = next_manifest(&k.w, &k.close, |m| closes(m, last.entry_ref));
    let next = k.w.log.append(&k.w.o, 1, next);
    let read = |list: &[&Signed]| {
        let mut v = view(&k.w);
        give(&mut v, &k.w, &k.w.genesis);
        list.iter().for_each(|s| give(&mut v, &k.w, s));
        v.health()
    };
    let own = [&k.first, &k.second, &k.close];
    assert_eq!(
        read(&[&own[..], &[&other, &next]].concat()),
        SpaceHealth::Ok
    );
    in_every_order(&k.w, &[&k.close, &other, &last, &next], |v| {
        assert_eq!(v.health(), FORK);
    });
}

/// In the own store as well.
#[test]
fn another_entry_under_a_closure_of_the_own_store_is_a_fork() {
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let mut other = w.log.clone();
    w.log.append(&w.b, 1, opd(mh, 0xA01, vec![]));
    let second = w.log.append(&w.b, 1, opd(mh, 0xA02, vec![]));
    let other = other.append(&w.b, 1, opd(mh, 0xA04, vec![]));
    let close = own::revoking(&g, own::ch(&w.b, 1), second.entry_ref);
    let close = w.log.append(&w.a, 1, close);
    for order in orders(&[&g, &other, &second, &close]) {
        let mut v = own::ov(None, None);
        order.iter().for_each(|s| own::gv(&mut v, &w, s));
        assert_eq!(v.health(), FORK);
    }
}

/// Past the lowest closure of a chain everything is dropped, even where it
/// differs from what a higher closure names: only one of two devices saw it.
#[test]
fn another_entry_past_the_lowest_closure_is_no_fork() {
    for lower_first in [true, false] {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let first = w.log.append(&w.c, 1, opd(mh, 0xA01, vec![]));
        let other = w.log.sign(&w.c, 1, opd(mh, 0xA03, vec![]));
        let second = w.log.append(&w.c, 1, opd(mh, 0xA02, vec![]));
        let chain = own::ch(&w.c, 1);
        let low = own::revoking(&g, chain, first.entry_ref);
        let high = own::revoking(&g, chain, second.entry_ref);
        let [by_a, by_b] = if lower_first {
            [low, high]
        } else {
            [high, low]
        };
        let by_a = w.log.append(&w.a, 1, by_a);
        let by_b = w.log.append(&w.b, 1, by_b);
        for order in orders(&[&first, &other, &by_a, &by_b]) {
            let mut v = own::ov(None, None);
            own::gv(&mut v, &w, &g);
            order.iter().for_each(|s| own::gv(&mut v, &w, s));
            assert_eq!(v.health(), SpaceHealth::Syncing);
            let after_cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
            assert_eq!(v.outcome(&other.entry_ref), after_cut);
            own::gv(&mut v, &w, &second);
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}
