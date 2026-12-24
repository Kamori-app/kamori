//! A stop holds back what is new and nothing else: what was applied stays, also
//! what stands on an entry the rules took and no stream has a place for (2a
//! «Обнаружение сокрытия»: «применённое не откатывает»).

use super::batch::{give_batch, parts, state};
use super::*;

/// `m`'s first entry stands on one of `r` that is not given; `m` and `p` go on.
struct Blocked {
    w: World,
    blocked: Signed,
    after: Vec<Signed>,
}

fn blocked() -> Blocked {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let blocked = w
        .log
        .append(&w.m, 1, opd(mh, 0xE01, vec![opref(&w.o, 0xE00)]));
    let mut after = vec![w.log.append(&w.m, 1, opd(mh, 0xE02, vec![]))];
    let on = vec![opref(&w.m, 0xE02)];
    after.push(w.log.append(&w.m, 1, opd(mh, 0xE03, on.clone())));
    after.push(w.log.append(&w.p, 1, opd(mh, 0xE04, on)));
    Blocked { w, blocked, after }
}

/// What stops the space: a control entry of an unknown kind, a gap, two entries
/// at one place.
fn stops(w: &World) -> [(SpaceHealth, Vec<Signed>); 3] {
    let mh = w.genesis.entry_ref.entry_hash;
    let mut log = w.log.clone();
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = log.append(&w.p, 1, unknown);
    let mut log = w.log.clone();
    let _gap = log.append(&w.p, 1, opd(mh, 0xE11, vec![]));
    let past = log.append(&w.p, 1, opd(mh, 0xE12, vec![]));
    let mut log = w.log.clone();
    let a = log.sign(&w.p, 1, opd(mh, 0xE13, vec![]));
    let b = log.append(&w.p, 1, opd(mh, 0xE14, vec![]));
    [
        (SpaceHealth::StoppedUntilUpdate, vec![unknown]),
        (SpaceHealth::Withheld, vec![past]),
        (SpaceHealth::IntegrityError(ErrorCode::LogFork), vec![a, b]),
    ]
}

#[test]
fn a_stop_keeps_what_stands_on_a_blocked_entry() {
    let k = blocked();
    let of = |v: &SpaceView, s: &Signed| v.outcome(&s.entry_ref).unwrap();
    for (health, stop) in stops(&k.w) {
        let mut v = view(&k.w);
        let list = [&k.w.genesis, &k.blocked].into_iter().chain(&k.after);
        let list: Vec<&Signed> = list.collect();
        list.iter().for_each(|s| give(&mut v, &k.w, s));
        v.reached_server_head();
        // The first of two entries at one place is as good as any other.
        let (last, first) = stop.split_last().unwrap();
        first.iter().for_each(|s| give(&mut v, &k.w, s));
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(of(&v, &k.blocked), EntryOutcome::BlockedCausalHistory);
        let pins = end(&mut v);
        let before = v.outcomes.clone();
        v.take_changes();
        give(&mut v, &k.w, last);
        assert_eq!(v.health(), health);
        assert_eq!(v.outcomes[..before.len()], before, "{health:?}");
        assert_eq!(v.take_changes(), Changes::default(), "{health:?}");
        assert_eq!(end(&mut v), pins);
        // In one call, and after a restart.
        let all: Vec<&Signed> = list.iter().copied().chain(&stop).collect();
        for pins in [None, v.pins()] {
            let mut next = sv(&k.w, Profile::Cloud, None, pins);
            next.reached_server_head();
            give_batch(&mut next, &k.w.certs, &parts(&all));
            assert_eq!(state(&next).0, state(&v).0, "{health:?}");
            assert_eq!(next.health(), health);
        }
    }
}

#[test]
fn a_stop_before_the_servers_head_keeps_what_stands_on_an_entry_that_waits() {
    let k = blocked();
    let [(health, unknown), ..] = stops(&k.w);
    let mut v = view(&k.w);
    give(&mut v, &k.w, &k.w.genesis);
    give(&mut v, &k.w, &k.blocked);
    k.after.iter().for_each(|s| give(&mut v, &k.w, s));
    let of = |v: &SpaceView| v.outcome(&k.blocked.entry_ref);
    assert_eq!(of(&v), Some(EntryOutcome::Waiting));
    v.take_changes();
    give(&mut v, &k.w, &unknown[0]);
    assert_eq!(v.health(), health);
    assert_eq!(of(&v), Some(EntryOutcome::Waiting));
    assert_eq!(v.take_changes(), Changes::default());
    // At the head nobody has its parent, stopped or not.
    v.reached_server_head();
    assert_eq!(of(&v), Some(EntryOutcome::BlockedCausalHistory));
    for s in &k.after {
        assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
    }
}

#[test]
fn a_parent_that_comes_to_a_stopped_space_places_nothing() {
    let mut k = blocked();
    let mh = k.w.genesis.entry_ref.entry_hash;
    let gap = k.w.log.append(&k.w.p, 1, opd(mh, 0xE21, vec![]));
    let past = k.w.log.append(&k.w.p, 1, opd(mh, 0xE22, vec![]));
    let parent = k.w.log.append(&k.w.o, 1, opd(mh, 0xE00, vec![]));
    let mut v = view(&k.w);
    v.reached_server_head();
    give(&mut v, &k.w, &k.w.genesis);
    give(&mut v, &k.w, &k.blocked);
    k.after.iter().for_each(|s| give(&mut v, &k.w, s));
    let applied = |v: &SpaceView| {
        let all = [&k.blocked, &parent].into_iter().chain(&k.after);
        all.map(|s| v.outcome(&s.entry_ref) == Some(EntryOutcome::Applied))
            .collect::<Vec<_>>()
    };
    let before = applied(&v);
    assert_eq!(before, [false, false, true, true, true]);
    for s in [&past, &parent] {
        give(&mut v, &k.w, s);
        assert_eq!(v.health(), SpaceHealth::Withheld);
        assert_eq!(applied(&v), before);
    }
    // What was missing comes: all of it applies.
    give(&mut v, &k.w, &gap);
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(applied(&v), [true; 5]);
}

/// Gives `list` one by one, and in two calls parted at every place: the views
/// are the same.
fn one_by_one(w: &World, certs: [&Certs; 2], list: &[&Signed]) -> SpaceView {
    let (last, first) = list.split_last().unwrap();
    let mut one = view(w);
    for s in first {
        one.ingest(&s.body, &s.signature, certs[0]).unwrap();
    }
    assert_eq!(one.health(), SpaceHealth::Ok);
    let before = one.outcomes.clone();
    one.take_changes();
    one.ingest(&last.body, &last.signature, certs[1]).unwrap();
    assert_eq!(
        one.health(),
        SpaceHealth::IntegrityError(ErrorCode::LogFork)
    );
    assert_eq!(one.take_changes(), Changes::default());
    for (now, before) in one.outcomes.iter().zip(&before) {
        let applied = EntryOutcome::Applied;
        assert_eq!(*now == applied, *before == applied);
    }
    // The pins of a device that never saw the entry without a place.
    let mut before = view(w);
    for s in [first[0], first[2], first[3]] {
        give(&mut before, w, s);
    }
    let pins = end(&mut before);
    let heads = &pins.as_ref().unwrap().chain_heads;
    assert!(heads.contains(&first[3].entry_ref));
    for at in 0..first.len() {
        for pins in [None, pins.clone()] {
            let mut v = sv(w, Profile::Cloud, None, pins);
            give_batch(&mut v, certs[0], &parts(&first[..at]));
            give_batch(&mut v, certs[0], &parts(&first[at..]));
            give_batch(&mut v, certs[1], &parts(&[*last]));
            assert_eq!(state(&v).0, state(&one).0, "at {at}");
        }
    }
    one
}

/// The place of an applied entry stays its own (2a «Развилка»: what is
/// confirmed is not overwritten), though the other one was given first: with a
/// bad signature, before the manifest it names, before its certificate.
#[test]
fn an_entry_that_could_not_take_its_place_does_not_take_it_from_an_applied_one() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let next = next_manifest(&w, &g, |_| {});
    let next = w.log.append(&w.o, 1, next);
    let renewed = w.m.reissued(|_| {});
    let other = w.log.sign(&w.m, 1, opd(mh, 0xE31, vec![]));
    let under_next = opd(next.entry_ref.entry_hash, 0xE32, vec![]);
    let under_next = w.log.sign(&w.m, 1, under_next);
    let of_renewed = w.log.sign(&renewed, 1, opd(mh, 0xE33, vec![]));
    let mut all = Certs(w.certs.0.clone());
    all.0.push(renewed.certificate.clone());
    let own = [0xE34, 0xE35].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    let mut bad = other.clone();
    bad.signature = vec![7; bad.signature.len()];
    let more = w.log.append(&w.p, 1, opd(mh, 0xE36, vec![]));
    let [a, b] = [&own[0], &own[1]];
    for (certs, list) in [
        (&w.certs, [&g, &bad, a, b, &other]),
        (&w.certs, [&g, &under_next, a, b, &next]),
        (&all, [&g, &of_renewed, a, b, &more]),
    ] {
        let v = one_by_one(&w, [&w.certs, certs], &list);
        for s in [a, b] {
            assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
        }
    }
}
