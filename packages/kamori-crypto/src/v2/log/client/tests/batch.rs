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
    assert_eq!(v.health(), one.health());
    assert_eq!(v.pins(), one.pins());
    for s in &all {
        assert_eq!(v.outcome(&s.entry_ref), one.outcome(&s.entry_ref));
    }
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
    assert_eq!(v.health(), one.health());
    assert_eq!(v.pins(), one.pins());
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
    let pins = v.pins();
    v.take_changes();
    assert_eq!(give_batch(&mut v, &w.certs, &[]), vec![]);
    // Nothing but bytes that are no entry is no entry either.
    let broken = give_batch(&mut v, &w.certs, &[(vec![1], vec![])]);
    assert!(matches!(broken[..], [Err(_)]));
    assert_eq!(v.evaluations, 1);
    assert_eq!((v.pins(), v.take_changes()), (pins, Changes::default()));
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
    Option<Pins>,
    WriteGate,
    Vec<(Uuid, Vec<[u8; 32]>)>,
);

/// What a view tells of its entries and of the space.
pub(super) fn state(v: &SpaceView) -> State {
    let refs = v.items.iter().map(|i| i.entry_ref);
    (
        refs.zip(v.outcomes.iter().copied()).collect(),
        v.health(),
        v.alarm(),
        v.pins(),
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
    assert!(spent <= BATCH_PROBES_MAX + 3, "{spent}");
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
    let calls: [&[&Signed]; 2] = [&[&g, &close], &[&o1, &filler]];
    same_after_each_call(view(&w), view(&w), &w.certs, &calls);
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
fn an_entry_blocked_and_then_held_back_is_told_as_rolled_back() {
    // A closure takes the parent of `p`'s entry away, so that it is blocked;
    // the next entry stops the space, and what is not applied then waits.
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
        assert_eq!(v.outcome(&child.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(told.rolled_back, vec![m2.entry_ref, child.entry_ref]);
        assert_eq!(told.blocked, vec![]);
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
