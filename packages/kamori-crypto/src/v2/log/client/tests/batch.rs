//! Entries given in batches: one check and one evaluation for a call.

use super::*;

pub(super) fn parts(list: &[&Signed]) -> Vec<(Vec<u8>, Vec<u8>)> {
    list.iter()
        .map(|s| (s.body.clone(), s.signature.clone()))
        .collect()
}

pub(super) fn give_batch(
    v: &mut SpaceView,
    certs: &Certs,
    list: &[(Vec<u8>, Vec<u8>)],
) -> Vec<Result<(), ErrorCode>> {
    let entries: Vec<(&[u8], &[u8])> = list.iter().map(|(b, s)| (&b[..], &s[..])).collect();
    v.ingest_batch(&entries, certs)
}

/// Three entries of `m`, the genesis first.
fn history(w: &mut World) -> Vec<Signed> {
    let mh = w.genesis.entry_ref.entry_hash;
    let mut all = vec![w.genesis.clone()];
    for op in 0..3 {
        all.push(w.log.append(&w.m, 1, opd(mh, 0xC01 + op, vec![])));
    }
    all
}

#[test]
fn a_batch_with_one_broken_entry_applies_the_rest() {
    let mut w = world();
    let mut all = history(&mut w);
    let mh = w.genesis.entry_ref.entry_hash;
    all.push(w.log.append(&w.o, 1, opd(mh, 0xC09, vec![])));
    let applied = Some(EntryOutcome::Applied);
    // Bytes that are no entry in the place of `m`'s second one: only what
    // stands above it in its chain waits.
    let mut list = parts(&all.iter().collect::<Vec<_>>());
    list[2] = (vec![0xFF; 7], vec![]);
    let mut v = view(&w);
    let alone = v.ingest(&list[2].0, &[], &w.certs);
    assert!(alone.is_err());
    let answers = give_batch(&mut v, &w.certs, &list);
    assert_eq!(answers, vec![Ok(()), Ok(()), alone, Ok(()), Ok(())]);
    assert_eq!(v.outcome(&all[1].entry_ref), applied);
    assert_eq!(v.outcome(&all[2].entry_ref), None);
    assert_eq!(v.outcome(&all[3].entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(v.outcome(&all[4].entry_ref), applied);
    // A bad signature there is the entry's outcome, not an error.
    let mut list = parts(&all.iter().collect::<Vec<_>>());
    list[2].1 = vec![7; crate::v2::sig::SIGNATURE_HYBRID_LEN];
    let mut v = view(&w);
    assert_eq!(give_batch(&mut v, &w.certs, &list), vec![Ok(()); 5]);
    assert!(matches!(
        v.outcome(&all[2].entry_ref),
        Some(EntryOutcome::Rejected(_))
    ));
    assert_eq!(v.outcome(&all[3].entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(v.outcome(&all[4].entry_ref), applied);
}

#[test]
fn a_stopping_entry_keeps_the_good_prefix_of_its_batch() {
    let mut w = world();
    let mut all = history(&mut w);
    let mh = w.genesis.entry_ref.entry_hash;
    // The revocation of `m` after its first entry stands before the entry
    // that stops the space, and an entry of `p` after it.
    all.push(closing_m(&mut w, &all[1].clone()));
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.o, 1, unknown);
    all.push(unknown);
    all.push(w.log.append(&w.p, 1, opd(mh, 0xC09, vec![])));
    let mut one = view(&w);
    for s in &all {
        give(&mut one, &w, s);
    }
    let list = parts(&all.iter().collect::<Vec<_>>());
    let mut v = view(&w);
    assert_eq!(give_batch(&mut v, &w.certs, &list), vec![Ok(()); 7]);
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(state(&v), state(&one));
    let pins = end(&mut v);
    assert_eq!(pins, end(&mut one));
    let last = all[4].entry_ref.entry_hash;
    assert!(pins.unwrap().manifests.contains(&(2, last)));
    assert_eq!(v.outcome(&all[1].entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(
        v.outcome(&all[2].entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert_eq!(v.outcome(&all[4].entry_ref), Some(EntryOutcome::Applied));
    // What was taken back is not reported.
    assert_eq!(v.take_changes().blocked, vec![]);
    // Stopped before the call: one evaluation, whatever the batch.
    let before = v.evaluations;
    let more: Vec<Signed> = (0..4)
        .map(|op| w.log.append(&w.p, 1, opd(mh, 0xC11 + op, vec![])))
        .collect();
    give_batch(&mut v, &w.certs, &parts(&more.iter().collect::<Vec<_>>()));
    assert_eq!(v.evaluations, before + 1);
}

#[test]
fn a_batch_that_stops_goes_on_and_stops_again_equals_its_entries() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    // Past the server's head a gap withholds: `m`'s second entry stops the
    // space, its first lets it go on, and a gap of `p` stops it again.
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xE01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xE02, vec![]));
    let mut o = (0..5).map(|k| w.log.append(&w.o, 1, opd(mh, 0xE11 + k, vec![])));
    let mut all = vec![m2];
    all.extend(o.by_ref().take(3));
    all.push(m1);
    all.extend(o);
    let _gap = w.log.append(&w.p, 1, opd(mh, 0xE21, vec![]));
    all.push(w.log.append(&w.p, 1, opd(mh, 0xE22, vec![])));
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        give(x, &w, &g);
        x.reached_server_head();
    }
    for s in &all {
        give(&mut one, &w, s);
    }
    give_batch(&mut v, &w.certs, &parts(&all.iter().collect::<Vec<_>>()));
    assert_eq!(one.health(), SpaceHealth::Withheld);
    assert_eq!(state(&v), state(&one));
    for s in &all[..7] {
        assert_eq!(one.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
    }
}

#[test]
fn a_batch_evaluates_once() {
    let mut w = world();
    let all = history(&mut w);
    let mut v = view(&w);
    give_batch(&mut v, &w.certs, &parts(&all.iter().collect::<Vec<_>>()));
    assert_eq!(v.evaluations, 1);
    give(&mut v, &w, &all[1]);
    assert_eq!(v.evaluations, 2);
}

#[test]
fn an_empty_batch_changes_nothing() {
    let mut w = world();
    let all = history(&mut w);
    let mut v = view(&w);
    give_batch(&mut v, &w.certs, &parts(&all.iter().collect::<Vec<_>>()));
    let left = state(&v);
    v.take_changes();
    assert_eq!(give_batch(&mut v, &w.certs, &[]), vec![]);
    // Nothing but bytes that are no entry is no entry either.
    let broken = give_batch(&mut v, &w.certs, &[(vec![1], vec![])]);
    assert!(matches!(broken[..], [Err(_)]));
    assert_eq!(v.evaluations, 1);
    assert_eq!((state(&v), v.take_changes()), (left, Changes::default()));
    assert_eq!(v.items.len(), all.len());
}

#[test]
fn an_entry_repeated_in_a_batch_is_taken_once() {
    let mut w = world();
    let all = history(&mut w);
    let mut v = view(&w);
    let list = parts(&[&all[0], &all[1], &all[1], &all[2], &all[1]]);
    assert_eq!(give_batch(&mut v, &w.certs, &list), vec![Ok(()); 5]);
    assert_eq!(v.items.len(), 3);
    assert_eq!(v.outcome(&all[1].entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
}

#[test]
fn copies_with_bad_signatures_in_a_batch_do_not_push_out_the_good_one() {
    let mut w = world();
    let all = history(&mut w);
    let good = parts(&[&all[0], &all[1]]);
    let bad: Vec<(Vec<u8>, Vec<u8>)> = (0..=MAX_SIGNATURES as u8)
        .map(|n| {
            let signature = vec![n; crate::v2::sig::SIGNATURE_HYBRID_LEN];
            (all[1].body.clone(), signature)
        })
        .collect();
    let first = [good.clone(), bad.clone()].concat();
    let last = [vec![good[0].clone()], bad, vec![good[1].clone()]].concat();
    for list in [first, last] {
        let mut v = view(&w);
        let answers = give_batch(&mut v, &w.certs, &list);
        assert!(answers.iter().all(Result::is_ok));
        assert_eq!(v.outcome(&all[1].entry_ref), Some(EntryOutcome::Applied));
    }
}

/// Nothing blocked: no parent is looked for. Blocked: `child` waits for
/// `parent`, then applies.
fn waits_then_applies(mut v: SpaceView, certs: &Certs, sent: [&Signed; 4]) {
    let [genesis, first, child, parent] = sent;
    let mut give = |s: &Signed| {
        v.ingest(&s.body, &s.signature, certs).unwrap();
        (v.outcome(&s.entry_ref), v.parent_searches.get())
    };
    assert_eq!(give(genesis), (Some(EntryOutcome::Applied), 0));
    assert_eq!(give(first), (Some(EntryOutcome::Applied), 0));
    let (outcome, searches) = give(child);
    assert_eq!(outcome, Some(EntryOutcome::Waiting));
    assert!(searches > 0);
    assert_eq!(give(parent), (Some(EntryOutcome::Applied), searches));
    assert_eq!(v.outcome(&child.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn a_blocked_entry_still_waits_for_its_parent() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, opd(mh, 0xD01, vec![]));
    let child = opd(mh, 0xD02, vec![opref(&w.p, 0xD03)]);
    let child = w.log.append(&w.m, 1, child);
    let parent = w.log.append(&w.p, 1, opd(mh, 0xD03, vec![]));
    waits_then_applies(view(&w), &w.certs, [&w.genesis, &first, &child, &parent]);

    let mut w = own::ow();
    let mh = w.g.entry_ref.entry_hash;
    let first = w.log.append(&w.a, 1, opd(mh, 0xD01, vec![]));
    let child = opd(mh, 0xD02, vec![opref(&w.b, 0xD03)]);
    let child = w.log.append(&w.a, 1, child);
    let parent = w.log.append(&w.b, 1, opd(mh, 0xD03, vec![]));
    let v = own::ov(None, None);
    waits_then_applies(v, &w.certs, [&w.g, &first, &child, &parent]);
}

/// Gives the parts of `calls` to a view one by one and to another a call at
/// a time; after each call both must be the same.
fn same_after_each_call(mut one: SpaceView, mut v: SpaceView, certs: &Certs, calls: &[&[&Signed]]) {
    for call in calls {
        for s in *call {
            one.ingest(&s.body, &s.signature, certs).unwrap();
        }
        give_batch(&mut v, certs, &parts(call));
        assert_eq!(state(&v), state(&one));
    }
}

pub(super) type State = (
    Vec<(EntryRef, EntryOutcome)>,
    SpaceHealth,
    Option<Alarm>,
    [Option<Pins>; 2],
    WriteGate,
    Vec<(Uuid, Vec<[u8; 32]>)>,
);

/// What a view tells of its entries and of the space.
pub(super) fn state(v: &SpaceView) -> State {
    let refs = v.items.iter().map(|i| i.entry_ref);
    // With an error the own store goes by the pins, not by what it applied.
    let good = v.profile == Profile::Cloud || sound(v.health());
    (
        refs.zip(v.outcomes.iter().copied()).collect(),
        v.health(),
        v.alarm(),
        // Those of the last read, and of what is applied now.
        [v.pins(), v.last_good.clone().filter(|_| good)],
        v.write_gate(),
        v.orders.clone(),
    )
}

#[test]
fn a_batch_given_to_a_withheld_space_lets_it_go_on_inside() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF02, vec![]));
    let o = [0xF11, 0xF12, 0xF13].map(|op| w.log.append(&w.o, 1, opd(mh, op, vec![])));
    let _p1 = w.log.append(&w.p, 1, opd(mh, 0xF21, vec![]));
    let p2 = w.log.append(&w.p, 1, opd(mh, 0xF22, vec![]));
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        give(x, &w, &w.genesis);
        x.reached_server_head();
        give(x, &w, &m2);
        assert_eq!(x.health(), SpaceHealth::Withheld);
    }
    give_batch(&mut v, &w.certs, &parts(&[&m1, &o[0], &o[1], &o[2], &p2]));
    assert_eq!(v.outcome(&o[2].entry_ref), Some(EntryOutcome::Applied));
    let more = w.log.append(&w.o, 1, opd(mh, 0xF14, vec![]));
    for s in [&m1, &o[0], &o[1], &o[2], &p2] {
        give(&mut one, &w, s);
    }
    assert_eq!(state(&v), state(&one));
    same_after_each_call(one, v, &w.certs, &[&[&more, &p2]]);
}

#[test]
fn a_closure_of_a_fork_acts_in_a_batch_that_stops_again() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let a = w.log.sign(&w.m, 1, opd(mh, 0xF01, vec![]));
    let b = w.log.sign(&w.m, 1, opd(mh, 0xF02, vec![]));
    let start = entry::chain_genesis(&SPACE, 1, &mchain(&w));
    let closed = fork_closed(mchain(&w), 0, start, &a, &b);
    let draft = next_manifest(&w, &g, |m| {
        m.members[1].devices[0].chain_segment = 2;
        m.closed_chains = vec![closed];
    });
    let close = w.log.append(&w.o, 1, draft);
    let p = [0xF21, 0xF22, 0xF23].map(|op| w.log.append(&w.p, 1, opd(mh, op, vec![])));
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.o, 1, unknown);
    let mut v = view(&w);
    for s in [&g, &a, &b] {
        give(&mut v, &w, s);
    }
    assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    let batch = [&close, &p[0], &p[1], &p[2], &unknown];
    give_batch(&mut v, &w.certs, &parts(&batch));
    assert_eq!(
        v.outcome(&a.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert_eq!(v.outcome(&p[2].entry_ref), Some(EntryOutcome::Applied));
    let calls: [&[&Signed]; 2] = [&[&g, &a, &b], &batch];
    same_after_each_call(view(&w), view(&w), &w.certs, &calls);
}

#[test]
fn a_closure_without_its_anchor_keeps_what_came_before_it_in_its_batch() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m = [0xF01, 0xF02, 0xF03, 0xF04].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    let close = closing_m(&mut w, &m[3]);
    let mut v = view(&w);
    give_batch(&mut v, &w.certs, &parts(&[&g, &m[0], &m[1], &close]));
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&m[1].entry_ref), Some(EntryOutcome::Applied));
    let calls: [&[&Signed]; 2] = [&[&g, &m[0], &m[1], &close], &[&m[2], &m[3]]];
    same_after_each_call(view(&w), view(&w), &w.certs, &calls);
}

#[test]
fn a_bad_copy_given_with_the_certificate_leaves_the_entry_waiting() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let mut v = view(&w);
    give(&mut v, &w, &w.genesis);
    let none = Certs(vec![]);
    let bad = |n: u8| [n; crate::v2::sig::SIGNATURE_HYBRID_LEN];
    v.ingest(&op.body, &op.signature, &none).unwrap();
    for n in 0..MAX_SIGNATURES as u8 {
        v.ingest(&op.body, &bad(n), &none).unwrap();
    }
    v.ingest(&op.body, &bad(9), &w.certs).unwrap();
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Waiting));
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
}

#[test]
fn a_good_signature_held_when_the_certificate_comes_is_not_pushed_out() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, opd(mh, 0xF02, vec![]));
    let other = w.log.append(&w.o, 1, opd(mh, 0xF03, vec![]));
    let none = Certs(vec![]);
    let bad = |n: u8| {
        let signature = vec![n; crate::v2::sig::SIGNATURE_HYBRID_LEN];
        (op.body.clone(), signature)
    };
    let one = parts(&[&other]).remove(0);
    let calls = [
        vec![bad(9)],
        vec![bad(9), one.clone()],
        vec![one.clone(), bad(9)],
        vec![bad(9), bad(10), one],
    ];
    for (k, call) in calls.iter().enumerate() {
        let mut v = view(&w);
        give(&mut v, &w, &w.genesis);
        v.ingest(&op.body, &op.signature, &none).unwrap();
        for n in 1..MAX_SIGNATURES as u8 {
            let (body, signature) = bad(n);
            v.ingest(&body, &signature, &none).unwrap();
        }
        assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Waiting));
        give_batch(&mut v, &w.certs, call);
        let outcome = v.outcome(&op.entry_ref);
        assert_eq!(outcome, Some(EntryOutcome::Applied), "call {k}");
    }
}

/// Every copy held was checked and none pushed out unchecked: refused.
#[test]
fn one_bad_copy_too_many_given_with_the_certificate_is_refused() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, opd(mh, 0xF04, vec![]));
    let mut v = view(&w);
    give(&mut v, &w, &w.genesis);
    let none = Certs(vec![]);
    let bad = |n: u8| [n; crate::v2::sig::SIGNATURE_HYBRID_LEN];
    for n in 0..MAX_SIGNATURES as u8 {
        v.ingest(&op.body, &bad(n), &none).unwrap();
    }
    v.ingest(&op.body, &bad(9), &w.certs).unwrap();
    let outcome = v.outcome(&op.entry_ref);
    assert!(
        matches!(outcome, Some(EntryOutcome::Rejected(_))),
        "{outcome:?}"
    );
    give(&mut v, &w, &op);
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
}

/// The search for the last sound state takes the same entries again and again:
/// each signature is checked once in a call, a good one, a bad one and one
/// that waited for the certificate.
#[test]
fn a_call_checks_each_signature_once() {
    for stop in [0, 9, 19] {
        let mut w = world();
        let mh = w.genesis.entry_ref.entry_hash;
        let early = w.log.append(&w.m, 1, opd(mh, 0xF10, vec![]));
        let mut all: Vec<Signed> = (0..20u128)
            .map(|n| w.log.append(&w.o, 1, opd(mh, 0xF20 + n, vec![])))
            .collect();
        all[stop] = unknown(&mut w);
        all.insert(4, unsigned(w.log.append(&w.m, 1, opd(mh, 0xF11, vec![]))));
        let mut v = view(&w);
        give(&mut v, &w, &w.genesis);
        let none = Certs(vec![]);
        v.ingest(&early.body, &early.signature, &none).unwrap();
        let before = (v.signatures.checked, v.evaluations);
        let list: Vec<&Signed> = all.iter().collect();
        give_batch(&mut v, &w.certs, &parts(&list));
        assert!(v.stopped());
        assert!(
            v.evaluations - before.1 > 2,
            "stop {stop}: {}",
            v.evaluations - before.1
        );
        // The entries of the call and the one that waited.
        let checked = v.signatures.checked - before.0;
        assert_eq!(checked, all.len() + 1, "stop {stop}");
        assert!(v.signatures.found.is_none());
        // Nothing is kept for the next call.
        let before = v.signatures.checked;
        give_batch(&mut v, &w.certs, &parts(&[&all[4], &all[4]]));
        assert_eq!(v.signatures.checked, before + 1, "stop {stop}");
    }
}

/// Entries that wait for a signature may be many and large: a call that is
/// taken back changes their signatures and status, and copies no body.
#[test]
fn a_call_taken_back_copies_no_body() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let early = w.log.append(&w.m, 1, opd(mh, 0xF12, vec![]));
    let bad = unsigned(w.log.append(&w.m, 1, opd(mh, 0xF13, vec![])));
    let ops: Vec<Signed> = (0..3u128)
        .map(|n| w.log.append(&w.o, 1, opd(mh, 0xF14 + n, vec![])))
        .collect();
    let stop = unknown(&mut w);
    let mut v = view(&w);
    give(&mut v, &w, &w.genesis);
    v.ingest(&early.body, &early.signature, &Certs(vec![]))
        .unwrap();
    give(&mut v, &w, &bad);
    let bodies =
        |v: &SpaceView| -> Vec<_> { v.items[1..3].iter().map(|i| i.body.as_ptr()).collect() };
    let (before, evaluations) = (bodies(&v), v.evaluations);
    let list = parts(&[&ops[0], &ops[1], &stop, &ops[2]]);
    give_batch(&mut v, &w.certs, &list);
    assert!(v.stopped() && v.evaluations - evaluations > 2);
    assert_eq!(bodies(&v), before);
    assert_eq!(v.outcome(&early.entry_ref), Some(EntryOutcome::Applied));
    let outcome = v.outcome(&bad.entry_ref);
    assert!(
        matches!(outcome, Some(EntryOutcome::Rejected(_))),
        "{outcome:?}"
    );
}

/// A call taken back leaves nothing of what it took.
#[test]
fn a_call_taken_back_forgets_what_it_took() {
    let mut w = world();
    let g = w.genesis.clone();
    let next = next_manifest(&w, &g, |_| {});
    let next = w.log.append(&w.o, 1, next);
    let waits = opd(next.entry_ref.entry_hash, 0xF18, vec![]);
    let waits = w.log.append(&w.m, 1, waits);
    let mut v = view(&w);
    give(&mut v, &w, &g);
    give(&mut v, &w, &waits);
    let (before, was) = (v.before(), (v.taken.clone(), state(&v)));
    assert_eq!(was.0, [true, false]);
    give(&mut v, &w, &next);
    assert_eq!(v.taken, [true; 3]);
    v.take_back(&before);
    assert_eq!((v.taken.clone(), state(&v)), was);
}

/// `n` entries of `o` over the genesis with the control entries `make` gives
/// at some places, and the evaluations a view with the genesis takes for them
/// in one call; the call leaves it as they would one by one.
fn evaluations(
    n: usize,
    withheld: bool,
    mut make: impl FnMut(&mut World, usize) -> Option<Signed>,
) -> usize {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let mut all: Vec<Signed> = Vec::new();
    for at in 0..n {
        let made = make(&mut w, at);
        all.push(made.unwrap_or_else(|| {
            let draft = opd(mh, 0x1_0000 + at as u128, vec![]);
            w.log.append(&w.o, 1, draft)
        }));
    }
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        give(x, &w, &w.genesis);
        if withheld {
            x.reached_server_head();
        }
    }
    let before = v.evaluations;
    let list: Vec<&Signed> = all.iter().collect();
    give_batch(&mut v, &w.certs, &parts(&list));
    let spent = v.evaluations - before;
    // One by one, in calls that hold no state but the last sound one.
    for s in &all {
        give(&mut one, &w, s);
    }
    if v.limited == 0 {
        assert_eq!(state(&v), state(&one));
    }
    spent
}

/// An entry of a control kind this version does not know, in `p`'s chain.
fn unknown(w: &mut World) -> Signed {
    let mh = w.genesis.entry_ref.entry_hash;
    let draft = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    w.log.append(&w.p, 1, draft)
}

#[test]
fn a_stop_in_a_batch_of_500_takes_a_few_evaluations() {
    let first = evaluations(500, false, |w, at| (at == 0).then(|| unknown(w)));
    let middle = evaluations(500, false, |w, at| (at == 250).then(|| unknown(w)));
    // A gap of `m` at 50, filled at 100; then a gap of `p` at 400.
    let mut gap = None;
    let again = evaluations(500, true, |w, at| {
        let mh = w.genesis.entry_ref.entry_hash;
        match at {
            50 => {
                gap = Some(w.log.append(&w.m, 1, opd(mh, 0xF01, vec![])));
                Some(w.log.append(&w.m, 1, opd(mh, 0xF02, vec![])))
            }
            100 => gap.take(),
            400 => {
                w.log.append(&w.p, 1, opd(mh, 0xF03, vec![]));
                Some(w.log.append(&w.p, 1, opd(mh, 0xF04, vec![])))
            }
            _ => None,
        }
    });
    // The whole, nine or ten halvings, the prefix and the rest.
    assert!(first <= 14, "{first}");
    assert!(middle <= 14, "{middle}");
    assert!(again <= 14, "{again}");
}

/// `s` with a signature nobody made.
fn unsigned(s: Signed) -> Signed {
    let signature = vec![3; crate::v2::sig::SIGNATURE_HYBRID_LEN];
    Signed { signature, ..s }
}

/// An unsigned entry far up `o`'s chain.
fn far_up(w: &World) -> Signed {
    let mh = w.genesis.entry_ref.entry_hash;
    let mut log = w.log.clone();
    log.advance(&EntryRef {
        position: 1 << 40,
        ..w.genesis.entry_ref
    });
    unsigned(log.append(&w.o, 1, opd(mh, 0xF00, vec![])))
}

#[test]
fn an_unsigned_entry_far_up_a_chain_does_not_make_the_search_dear() {
    let first = |far: bool| {
        evaluations(500, false, |w, at| match at {
            0 if far => Some(far_up(w)),
            1 => Some(unknown(w)),
            _ => None,
        })
    };
    assert_eq!(first(true), first(false));
}

#[test]
fn unsigned_entries_do_not_spend_the_search() {
    // `p` stops the space, and `o` writes on. Then it closes `p`'s chain below
    // the stop and `m`'s after `m1`, stops the space again, and writes on: in
    // between it was sound, for two entries.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF02, vec![]));
    let mut call = vec![unknown(&mut w)];
    call.extend((0..11).map(|op| w.log.append(&w.o, 1, opd(mh, 0xF11 + op, vec![]))));
    let away = next_manifest(&w, &g, |m| closes(m, start_of(&w.p)));
    let away = w.log.append(&w.o, 1, away);
    let revokes = next_manifest(&w, &away, |m| closes(m, m1.entry_ref));
    let revokes = w.log.append(&w.o, 1, revokes);
    let again = Section::UnknownControl(vec![]);
    let again = Draft::control(0x83, revokes.entry_ref.entry_hash, again);
    let again = w.log.append(&w.o, 1, again);
    let mh = revokes.entry_ref.entry_hash;
    call.extend([away, revokes, again]);
    call.extend((0..5).map(|op| w.log.append(&w.o, 1, opd(mh, 0xF31 + op, vec![]))));
    let mut log = w.log.clone();
    for op in 0..40 {
        let mut draft = next_manifest(&w, &g, |_| {});
        draft.op_id = Some(Uuid::from_u128(0x9000 + op));
        call.push(unsigned(log.append(&w.r, 1, draft)));
    }
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        let given = [&g, &m1, &m2, &far_up(&w)];
        given.iter().for_each(|s| give(x, &w, s));
    }
    call.iter().for_each(|s| give(&mut one, &w, s));
    let before = v.evaluations;
    give_batch(&mut v, &w.certs, &parts(&call.iter().collect::<Vec<_>>()));
    assert_eq!(state(&v), state(&one));
    let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
    assert_eq!(v.outcome(&m2.entry_ref), cut);
    assert_eq!(v.limited, 0);
    // The whole, twice what the last entries that may change something leave,
    // and the two parts.
    let spent = v.evaluations - before;
    assert!(spent <= 5, "{spent}");
}

#[test]
fn a_copy_that_settles_an_entry_lets_the_space_go_on_inside_a_batch() {
    // At the server's head `m`'s second entry waits, and the space with it.
    // A bad copy too many was given for it before its certificate: the next
    // one refuses it. Or it waits for the first, which came with a bad
    // signature, until that comes with its own. In the same call `o` writes
    // and closes `m`'s chain, and `p` stops the space.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF02, vec![]));
    let op = w.log.append(&w.o, 1, opd(mh, 0xF11, vec![]));
    let revokes = next_manifest(&w, &g, |m| closes(m, start_of(&w.m)));
    let revokes = w.log.append(&w.o, 1, revokes);
    let stop = unknown(&mut w);
    let bad = |s: &Signed, n: u8| {
        let signature = vec![n; crate::v2::sig::SIGNATURE_HYBRID_LEN];
        Signed {
            signature,
            ..s.clone()
        }
    };
    let none = Certs(vec![]);
    for refused in [true, false] {
        let settles = if refused { bad(&m2, 9) } else { m1.clone() };
        let call = [&settles, &op, &revokes, &stop];
        for order in 0..24 {
            let mut left = call.to_vec();
            let call: Vec<&Signed> = [order / 6, order / 2 % 3, order % 2, 0]
                .map(|at| left.remove(at))
                .to_vec();
            let [mut one, mut v] = [view(&w), view(&w)];
            for x in [&mut one, &mut v] {
                give(x, &w, &g);
                if refused {
                    for n in 0..=MAX_SIGNATURES as u8 {
                        x.ingest(&m2.body, &bad(&m2, n).signature, &none).unwrap();
                    }
                    give(x, &w, &m1);
                } else {
                    give(x, &w, &bad(&m1, 9));
                    give(x, &w, &m2);
                }
                assert_eq!(x.outcome(&m2.entry_ref), Some(EntryOutcome::Waiting));
                x.reached_server_head();
                assert_eq!(x.health(), SpaceHealth::Withheld);
            }
            call.iter().for_each(|s| give(&mut one, &w, s));
            give_batch(&mut v, &w.certs, &parts(&call));
            assert_eq!(state(&v), state(&one), "{refused} {order}");
        }
    }
}

#[test]
fn a_hostile_order_takes_no_more_than_the_limit() {
    // The space stops at once, and every second entry of `m` comes before
    // the one under it: any of them could let the space go on.
    let mut under = None;
    let spent = evaluations(300, true, |w, at| {
        let mh = w.genesis.entry_ref.entry_hash;
        if at == 0 {
            return Some(unknown(w));
        }
        under.take().or_else(|| {
            let op = 0x2_0000 + 2 * at as u128;
            under = Some(w.log.append(&w.m, 1, opd(mh, op, vec![])));
            Some(w.log.append(&w.m, 1, opd(mh, op + 1, vec![])))
        })
    });
    assert!(spent > BATCH_PROBES_MAX / 2, "{spent}");
    assert!(spent <= BATCH_PROBES_MAX + 1, "{spent}");
}

#[test]
fn a_closure_that_holds_back_the_checkpoint_under_it_keeps_what_came_before() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let section = first_point(&w);
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let point = w.log.append(&w.o, 1, draft);
    // Past the checkpoint: the anchor of the closure, which is not given.
    let mut draft = opd(mh, 0xF01, vec![]);
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let anchor = w.log.append(&w.o, 1, draft);
    let mut draft = next_manifest(&w, &g, |m| {
        m.members[0].devices[0].chain_segment = 2;
        m.closed_chains = vec![Closed {
            chain: anchor.entry_ref.chain,
            position: anchor.entry_ref.position,
            entry_hash: anchor.entry_ref.entry_hash,
            fork: None,
        }];
    });
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.p, 1, draft);
    let calls: [&[&Signed]; 2] = [&[&g], &[&point, &close]];
    same_after_each_call(view(&w), view(&w), &w.certs, &calls);
}

#[test]
fn a_certificate_that_comes_with_a_batch_lets_the_space_go_on() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let o = [0xF11, 0xF12, 0xF13].map(|op| w.log.append(&w.o, 1, opd(mh, op, vec![])));
    let _p1 = w.log.append(&w.p, 1, opd(mh, 0xF21, vec![]));
    let p2 = w.log.append(&w.p, 1, opd(mh, 0xF22, vec![]));
    // The certificate of `m` is not known yet: its entry and the genesis,
    // which names it, wait, and that stops the space.
    let mut few = Certs(w.certs.0.clone());
    few.0.retain(|c| c.device_id != w.m.device_id());
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        for s in [&w.genesis, &m1] {
            x.ingest(&s.body, &s.signature, &few).unwrap();
        }
        x.reached_server_head();
        assert!(x.stopped());
    }
    for s in [&o[0], &o[1], &o[2], &p2] {
        give(&mut one, &w, s);
    }
    give_batch(&mut v, &w.certs, &parts(&[&o[0], &o[1], &o[2], &p2]));
    for s in [&m1, &o[0], &o[1], &o[2]] {
        assert_eq!(one.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
    }
    assert_eq!(state(&v), state(&one));
}

/// `p`'s manifest after a gap in its chain, closing `o`'s chain at an anchor
/// that is not given, and the entry that fills the gap.
fn a_closure_behind_a_gap(w: &mut World, point: Option<&Signed>) -> (Signed, Signed) {
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let point = point.map(|p| p.entry_ref.entry_hash);
    let mut draft = opd(mh, 0xF91, vec![]);
    draft.checkpoint_ref = point;
    let anchor = w.log.append(&w.o, 1, draft).entry_ref;
    let filler = w.log.append(&w.p, 1, opd(mh, 0xF92, vec![]));
    let mut draft = next_manifest(w, &g, |m| {
        m.members[0].devices[0].chain_segment = 2;
        m.closed_chains = vec![Closed {
            chain: anchor.chain,
            position: anchor.position,
            entry_hash: anchor.entry_hash,
            fork: None,
        }];
    });
    draft.checkpoint_ref = point;
    (w.log.append(&w.p, 1, draft), filler)
}

#[test]
fn a_closure_that_waited_before_the_call_keeps_what_came_before_it_acts() {
    let mut w = world();
    let g = w.genesis.clone();
    let op = opd(g.entry_ref.entry_hash, 0xF01, vec![]);
    let o1 = w.log.append(&w.o, 1, op);
    let (close, filler) = a_closure_behind_a_gap(&mut w, None);
    let mh = g.entry_ref.entry_hash;
    let more = [0xF11, 0xF12].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    // It acts in the last part of the call, or in the first.
    let short: &[&Signed] = &[&o1, &filler];
    for call in [short, &[&o1, &filler, &more[0], &more[1]]] {
        let calls = [&[&g, &close], call];
        same_after_each_call(view(&w), view(&w), &w.certs, &calls);
    }
}

#[test]
fn a_closure_that_waits_before_and_after_keeps_what_came_before_it_acts() {
    let mut w = world();
    let g = w.genesis.clone();
    let section = first_point(&w);
    let mh = g.entry_ref.entry_hash;
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let point = w.log.append(&w.o, 1, draft);
    let (close, filler) = a_closure_behind_a_gap(&mut w, Some(&point));
    let calls: [&[&Signed]; 2] = [&[&g, &close], &[&point, &filler]];
    same_after_each_call(view(&w), view(&w), &w.certs, &calls);
}

/// A stopped space, `call` one by one and in a batch: an entry lets it
/// go on, so `kept` applies, and the last entry of the call stops it again.
fn goes_on_inside(
    w: &World,
    here: &[&Signed],
    call: &[&Signed],
    stops: SpaceHealth,
    kept: &Signed,
) -> SpaceView {
    let [mut one, mut v] = [view(w), view(w)];
    for x in [&mut one, &mut v] {
        give(x, w, &w.genesis.clone());
        x.reached_server_head();
        here.iter().for_each(|s| give(x, w, s));
        assert_eq!(x.health(), stops);
    }
    call.iter().for_each(|s| give(&mut one, w, s));
    give_batch(&mut v, &w.certs, &parts(call));
    assert_eq!(one.outcome(&kept.entry_ref), Some(EntryOutcome::Applied));
    assert!(!sound(one.health()));
    assert_eq!(state(&v), state(&one));
    one
}

#[test]
fn an_entry_only_a_seen_head_names_lets_the_space_go_on_inside_a_batch() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let mut sees = opd(mh, 0xF11, vec![]);
    sees.seen_heads = vec![m1.entry_ref];
    let sees = w.log.append(&w.o, 1, sees);
    let [p1, p2, _gap, p4] =
        [0xF21, 0xF22, 0xF23, 0xF24].map(|op| w.log.append(&w.p, 1, opd(mh, op, vec![])));
    let call = [&p1, &m1, &p2, &p4];
    goes_on_inside(&w, &[&sees], &call, SpaceHealth::Withheld, &p2);
}

#[test]
fn an_entry_under_one_of_another_branch_lets_the_space_go_on_inside_a_batch() {
    // `m`'s second entry follows a first one that is not here; another first
    // one takes the place below it, and then the second is refused.
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let mut other = w.log.clone();
    let _first = other.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let second = other.append(&w.m, 1, opd(mh, 0xF02, vec![]));
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF03, vec![]));
    let o1 = w.log.append(&w.o, 1, opd(mh, 0xF11, vec![]));
    let _gap = w.log.append(&w.p, 1, opd(mh, 0xF21, vec![]));
    let p2 = w.log.append(&w.p, 1, opd(mh, 0xF22, vec![]));
    let one = goes_on_inside(&w, &[&second], &[&m1, &o1, &p2], SpaceHealth::Withheld, &o1);
    assert_eq!(
        one.outcome(&second.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogChainMismatch))
    );
}

#[test]
fn an_operation_that_comes_first_lets_the_space_go_on_inside_a_batch() {
    // The entry that stops the space names a checkpoint of a later chain, so
    // it is decided after the first entry of `m`'s next segment. That one
    // takes its operation, and it is refused instead of stopping the space.
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let point = Section::Checkpoint(first_point(&w));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, point);
    let point = w.log.append(&w.p, 1, point);
    let mut stop = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    stop.op_id = Some(Uuid::from_u128(0xF01));
    stop.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let stop = w.log.append(&w.m, 1, stop);
    let closure = closing_m(&mut w, &stop);
    let mh = closure.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 2, opd(mh, 0xF01, vec![]));
    let o2 = w.log.append(&w.o, 1, opd(mh, 0xF11, vec![]));
    let again = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let again = w.log.append(&w.o, 1, again);
    let one = goes_on_inside(
        &w,
        &[&point, &closure, &stop],
        &[&first, &o2, &again],
        SpaceHealth::StoppedUntilUpdate,
        &o2,
    );
    assert_eq!(
        one.outcome(&stop.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogOpIdConflict))
    );
}

#[test]
fn an_operation_sent_again_does_not_take_the_place_of_one_held_back() {
    // The closure of `m`'s segment stands on an entry that is not here, and
    // `m` sends an operation from below it again in its next segment. One by
    // one the first copy applies before the closure acts, and stays.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xC01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xC02, vec![]));
    let closure = closing_m(&mut w, &m2);
    let again = opd(closure.entry_ref.entry_hash, 0xC01, vec![]);
    let again = w.log.append(&w.m, 2, again);
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        give(x, &w, &g);
    }
    let call = [&m1, &closure, &again];
    call.iter().for_each(|s| give(&mut one, &w, s));
    give_batch(&mut v, &w.certs, &parts(&call));
    assert_eq!(one.outcome(&m1.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(state(&v), state(&one));
    same_after_each_call(one, v, &w.certs, &[&[&m2]]);
}

#[test]
fn a_closure_without_its_anchor_lets_the_space_go_on_inside_a_batch() {
    // `p` signs two manifests and then what stops the space; `o` closes the
    // segment of `p` on an entry that is not here. One by one the manifests
    // are applied by then and stay, so the closure acts and the space goes on
    // until `o` stops it too.
    let mut w = world();
    let g = w.genesis.clone();
    let m2 = w.log.append(&w.p, 1, own::nm(&g, |_| {}));
    let m3 = w.log.append(&w.p, 1, own::nm(&m2, |_| {}));
    let mh = m3.entry_ref.entry_hash;
    let stop = |mh| Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let o1 = w.log.append(&w.o, 1, opd(mh, 0xC01, vec![]));
    let first_stop = w.log.append(&w.p, 1, stop(mh));
    let anchor = w.log.append(&w.p, 1, opd(mh, 0xC02, vec![]));
    let closure = own::nm(&m3, |m| {
        m.members[3].devices[0].chain_segment = 4;
        m.closed_chains = vec![Closed {
            chain: anchor.entry_ref.chain,
            position: anchor.entry_ref.position,
            entry_hash: anchor.entry_ref.entry_hash,
            fork: None,
        }];
    });
    let closure = w.log.append(&w.o, 1, closure);
    let second_stop = stop(closure.entry_ref.entry_hash);
    let second_stop = w.log.append(&w.o, 1, second_stop);
    let call = [&g, &m2, &m3, &o1, &first_stop, &closure, &second_stop];
    // The anchor never comes, or at the end of the same call.
    for call in [call.to_vec(), [&call[..], &[&anchor]].concat()] {
        let [mut one, mut v] = [view(&w), view(&w)];
        call.iter().for_each(|s| give(&mut one, &w, s));
        give_batch(&mut v, &w.certs, &parts(&call));
        assert_eq!(one.health(), SpaceHealth::StoppedUntilUpdate);
        assert_eq!(one.outcome(&closure.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(state(&v), state(&one));
    }
}

/// `p`'s checkpoint is applied when `m` stops the space. `o` closes `p`'s
/// chain past it, and then `m`'s below what stopped the space, in a manifest
/// that names the checkpoint. While the anchor of the first closure, given
/// beside the call, is not here, the checkpoint would wait if read from the
/// state before the call, and `o` with it. `other` is the manifest the anchor
/// names, if not the genesis.
fn a_manifest_on_what_a_closure_holds_back(
    mut w: World,
    other: Option<&Signed>,
) -> (World, [Signed; 6], Signed) {
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let stop = |mh| Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let section = Section::Checkpoint(first_point(&w));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.p, 1, point);
    let named = Some(point.entry_ref.entry_hash);
    let under = other.map_or(mh, |o| o.entry_ref.entry_hash);
    let mut anchor = opd(under, 0xF01, vec![]);
    anchor.checkpoint_ref = named;
    let anchor = w.log.append(&w.p, 1, anchor);
    let first_stop = w.log.append(&w.m, 1, stop(mh));
    let closed = |r: EntryRef| Closed {
        chain: r.chain,
        position: r.position,
        entry_hash: r.entry_hash,
        fork: None,
    };
    let first = next_manifest(&w, &g, |m| {
        m.members[3].devices[0].chain_segment = 2;
        m.closed_chains = vec![closed(anchor.entry_ref)];
    });
    let first = w.log.append(&w.o, 1, first);
    let mut second = next_manifest(&w, &first, |m| {
        let chain = mchain(&w);
        m.members[1].devices[0].chain_segment = 3;
        m.closed_chains.insert(
            0,
            closed(EntryRef {
                chain,
                position: 0,
                entry_hash: entry::chain_genesis(&SPACE, 1, &chain),
            }),
        );
    });
    second.checkpoint_ref = named;
    let second = w.log.append(&w.o, 1, second);
    let mut second_stop = stop(second.entry_ref.entry_hash);
    second_stop.checkpoint_ref = named;
    let second_stop = w.log.append(&w.o, 1, second_stop);
    let call = [g, point, first_stop, first, second, second_stop];
    (w, call, anchor)
}

/// Gives `call` after `given` one by one and in a batch. The second manifest
/// applies, and the space stops again.
fn goes_on_past_the_closure(
    w: &World,
    second: &Signed,
    given: Option<(&Signed, &Certs)>,
    call: &[&Signed],
) {
    let [mut one, mut v] = [view(w), view(w)];
    for x in [&mut one, &mut v] {
        if let Some((s, certs)) = given {
            x.ingest(&s.body, &s.signature, certs).unwrap();
        }
    }
    call.iter().for_each(|s| give(&mut one, w, s));
    give_batch(&mut v, &w.certs, &parts(call));
    assert_eq!(one.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(one.outcome(&second.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(state(&v), state(&one));
}

#[test]
fn a_manifest_on_what_a_closure_holds_back_lets_the_space_go_on_inside_a_batch() {
    let (w, call, anchor) = a_manifest_on_what_a_closure_holds_back(world(), None);
    let second = &call[4];
    let call: Vec<&Signed> = call.iter().collect();
    // The anchor never comes, or at the end of the same call.
    goes_on_past_the_closure(&w, second, None, &call);
    let call = [&call[..], &[&anchor]].concat();
    goes_on_past_the_closure(&w, second, None, &call);
}

#[test]
fn an_anchor_first_given_with_a_bad_signature_was_not_here_before() {
    let (w, call, anchor) = a_manifest_on_what_a_closure_holds_back(world(), None);
    let mut bad = anchor.clone();
    bad.signature = vec![7; crate::v2::sig::SIGNATURE_HYBRID_LEN];
    let mut list: Vec<&Signed> = call.iter().collect();
    list.push(&anchor);
    goes_on_past_the_closure(&w, &call[4], Some((&bad, &w.certs)), &list);
}

#[test]
fn an_anchor_whose_certificate_comes_with_the_call_is_here_from_its_start() {
    // One by one too the first entry of the call has it checked.
    let (w, call, anchor) = a_manifest_on_what_a_closure_holds_back(world(), None);
    let given = Some((&anchor, &Certs(vec![])));
    let mut list: Vec<&Signed> = call.iter().collect();
    goes_on_past_the_closure(&w, &call[4], given, &list);
    list.push(&anchor);
    goes_on_past_the_closure(&w, &call[4], given, &list);
}

#[test]
fn an_anchor_whose_manifest_comes_inside_the_call_was_not_here_before() {
    // The manifest the anchor names waits for a gap in its chain and is never
    // accepted, but until it is here nobody knows what the anchor stands on.
    let w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let mut log = w.log.clone();
    let _gap = log.append(&w.r, 1, opd(mh, 0xF11, vec![]));
    let other = next_manifest(&w, &w.genesis, |_| {});
    let other = log.append(&w.r, 1, other);
    let (w, call, anchor) = a_manifest_on_what_a_closure_holds_back(w, Some(&other));
    let mut list: Vec<&Signed> = call.iter().collect();
    list.push(&other);
    goes_on_past_the_closure(&w, &call[4], Some((&anchor, &w.certs)), &list);
}

#[test]
fn a_manifest_that_closes_the_chain_of_its_rival_stops_a_batch_at_its_place() {
    // `p` closes `m`'s chain past what is given. `o` closes `p`'s chain below
    // that manifest, at the same level, and then `m`'s chain at the same
    // place itself: the entry of `m` between the two is not applied.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m = [0xF01, 0xF02].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    let p1 = w.log.append(&w.p, 1, opd(mh, 0xF11, vec![]));
    let first = closing_m_by(&mut w, &m[1], true);
    let start = Closed {
        chain: chain_of(&w.p),
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &chain_of(&w.p)),
        fork: None,
    };
    let away = next_manifest(&w, &g, |m| {
        m.members[3].devices[0].chain_segment = 2;
        m.closed_chains = vec![start];
    });
    let away = w.log.append(&w.o, 1, away);
    let again = next_manifest(&w, &away, |n| {
        n.members[1].devices[0].chain_segment = 3;
        n.closed_chains
            .insert(0, manifest_section(&first.entry).unwrap().closed_chains[0]);
    });
    let again = w.log.append(&w.o, 1, again);
    let given: [&Signed; 3] = [&g, &p1, &first];
    let call: [&Signed; 3] = [&away, &m[0], &again];
    let mut one = view(&w);
    for s in given.iter().chain(&call) {
        give(&mut one, &w, s);
    }
    let stale = SpaceHealth::IntegrityError(ErrorCode::ManifestStale);
    assert_eq!(one.health(), stale);
    assert_eq!(one.outcome(&first.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(one.outcome(&m[0].entry_ref), Some(EntryOutcome::Waiting));
    same_after_each_call(view(&w), view(&w), &w.certs, &[&given, &call]);
}

/// `o`'s manifest after `prev` that closes the segment of `m` with `last` at
/// `position`, on an entry that is not here.
fn closed_past(w: &mut World, prev: &Signed, last: &Signed, position: u64) -> Signed {
    let draft = next_manifest(w, prev, |m| {
        m.members[1].devices[0].chain_segment = m.manifest_seq;
        m.closed_chains.push(Closed {
            chain: last.entry_ref.chain,
            position,
            entry_hash: [0x42; 32],
            fork: None,
        });
    });
    w.log.append(&w.o, 1, draft)
}

/// `o` closes `m`'s segments one after another, each past what is given; the
/// last closure names another second entry than the one given.
#[test]
fn a_fork_behind_two_open_closures_is_found_in_a_batch_of_500() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut tip = g.clone();
    let mut op = 0x3_0000;
    let mut next = |mh| {
        op += 1;
        opd(mh, op, vec![])
    };
    let mut batch: Vec<Signed> = Vec::new();
    for (segment, fill) in [(1, 126), (2, 268), (3, 99)] {
        let mh = tip.entry_ref.entry_hash;
        let mut last = w.log.append(&w.m, segment, next(mh));
        batch.push(last.clone());
        if segment == 3 {
            last = w.log.append(&w.m, segment, next(mh));
            batch.push(last.clone());
        }
        tip = closed_past(&mut w, &tip, &last, if segment == 3 { 2 } else { 5 });
        batch.push(tip.clone());
        let mh = tip.entry_ref.entry_hash;
        for _ in 0..fill {
            batch.push(w.log.append(&w.p, 1, next(mh)));
        }
    }
    let calls: [&[&Signed]; 2] = [&[&g], &batch.iter().collect::<Vec<_>>()];
    same_after_each_call(view(&w), view(&w), &w.certs, &calls);
}

#[test]
fn a_search_that_runs_out_is_exact_up_to_there() {
    // More closures without anchors than the limit is for: an entry of `m`
    // before each of them.
    let mut w = world();
    let g = w.genesis.clone();
    let mut tip = g.clone();
    let mut batch: Vec<Signed> = Vec::new();
    for segment in 1..=14 {
        let draft = opd(tip.entry_ref.entry_hash, 0x5_0000 + segment, vec![]);
        let m = w.log.append(&w.m, segment as u64, draft);
        tip = closed_past(&mut w, &tip, &m, 5);
        batch.extend([m, tip.clone()]);
    }
    let [mut one, mut v] = [view(&w), view(&w)];
    for x in [&mut one, &mut v] {
        give(x, &w, &g);
    }
    batch.iter().for_each(|s| give(&mut one, &w, s));
    let before = v.evaluations;
    give_batch(&mut v, &w.certs, &parts(&batch.iter().collect::<Vec<_>>()));
    assert!(v.evaluations - before <= BATCH_PROBES_MAX + 1);
    let outcomes = |x: &SpaceView| {
        batch
            .iter()
            .map(|s| x.outcome(&s.entry_ref))
            .collect::<Vec<_>>()
    };
    let (one_by_one, in_a_batch) = (outcomes(&one), outcomes(&v));
    assert_eq!(one_by_one, vec![Some(EntryOutcome::Applied); batch.len()]);
    let exact = in_a_batch
        .iter()
        .take_while(|o| **o == Some(EntryOutcome::Applied))
        .count();
    assert!((2 * 8..batch.len()).contains(&exact), "{exact}");
    assert_eq!(v.health(), one.health());
}

#[test]
fn an_entry_that_waits_does_not_make_every_batch_dear() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    // The server leaves out the first entries of `m` and of `p`: the closure
    // waits. With the one of `p` it acts, its anchor is not here, and an entry
    // below it still waits.
    let p1 = w.log.append(&w.p, 1, opd(mh, 0xF01, vec![]));
    let m = [0xF11, 0xF12, 0xF13].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    let close = closing_m_by(&mut w, &m[2], true);
    let mut v = view(&w);
    for s in [&g, &m[1], &close] {
        give(&mut v, &w, s);
    }
    let good: Vec<Signed> = (0..200)
        .map(|k| w.log.append(&w.o, 1, opd(mh, 0x4_0000 + k, vec![])))
        .collect();
    for call in good.chunks(100) {
        let before = v.evaluations;
        give_batch(&mut v, &w.certs, &parts(&call.iter().collect::<Vec<_>>()));
        assert_eq!(v.evaluations, before + 1);
        assert_eq!(v.outcome(&m[1].entry_ref), Some(EntryOutcome::Waiting));
        give(&mut v, &w, &p1);
        assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Applied));
    }
}

/// Gives `calls` to two equal views, one by one and in batches; what the
/// changes of the last call tell of each.
fn told_after(
    [mut one, mut v]: [SpaceView; 2],
    certs: &Certs,
    calls: [&[&Signed]; 2],
) -> [(SpaceView, Changes); 2] {
    for call in calls {
        one.take_changes();
        v.take_changes();
        for s in call {
            one.ingest(&s.body, &s.signature, certs).unwrap();
        }
        give_batch(&mut v, certs, &parts(call));
    }
    assert_eq!(state(&v), state(&one));
    [one, v].map(|mut x| {
        let told = x.take_changes();
        (x, told)
    })
}

#[test]
fn an_entry_blocked_before_a_stop_is_told_as_blocked() {
    // A closure takes the parent of `p`'s entry away, so that it is blocked;
    // the next entry stops the space, which changes nothing before it: the
    // parent is cut, so nothing is left to wait for (2a «Ретроактивность»,
    // «Граф потока»).
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xC01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xC02, vec![]));
    let parents = vec![opref(&w.m, 0xC02)];
    let child = w.log.append(&w.p, 1, opd(mh, 0xC03, parents));
    let closure = closing_m(&mut w, &m1);
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.o, 1, unknown);
    let calls: [&[&Signed]; 2] = [&[&g, &m1, &m2, &child], &[&closure, &unknown]];
    for (v, told) in told_after([view(&w), view(&w)], &w.certs, calls) {
        assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
        let blocked = Some(EntryOutcome::BlockedCausalHistory);
        assert_eq!(v.outcome(&child.entry_ref), blocked);
        assert_eq!(told.rolled_back, vec![m2.entry_ref]);
        assert_eq!(told.blocked, vec![child.entry_ref]);
        assert_eq!(told.reordered_streams, vec![STREAM]);
    }
}

#[test]
fn an_entry_applied_again_is_not_told_as_rolled_back() {
    // The own store: an unknown control entry stops the space, and only what
    // the pins cover stays; the closure below that entry lets it go on.
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let b1 = w.log.append(&w.b, 1, opd(mh, 0xC01, vec![]));
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.b, 1, unknown);
    let closure = own::revoking(&g, b1.entry_ref.chain, b1.entry_ref);
    let closure = w.log.append(&w.a, 1, closure);
    let calls: [&[&Signed]; 2] = [&[&g, &b1], &[&unknown, &closure]];
    let views = [own::ov(None, None), own::ov(None, None)];
    for (v, told) in told_after(views, &w.certs, calls) {
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&b1.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(told, Changes::default());
    }
}
