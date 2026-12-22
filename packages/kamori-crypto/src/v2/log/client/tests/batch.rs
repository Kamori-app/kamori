//! Entries given in batches: one check and one evaluation for a call.

use super::*;

fn parts(list: &[&Signed]) -> Vec<(Vec<u8>, Vec<u8>)> {
    list.iter()
        .map(|s| (s.body.clone(), s.signature.clone()))
        .collect()
}

fn give_batch(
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
    assert_eq!(v.changes.blocked, vec![]);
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
    let (pins, changes) = (v.pins(), v.changes.clone());
    assert_eq!(give_batch(&mut v, &w.certs, &[]), vec![]);
    // Nothing but bytes that are no entry is no entry either.
    let broken = give_batch(&mut v, &w.certs, &[(vec![1], vec![])]);
    assert!(matches!(broken[..], [Err(_)]));
    assert_eq!(v.evaluations, 1);
    assert_eq!((v.pins(), v.changes.clone()), (pins, changes));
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
