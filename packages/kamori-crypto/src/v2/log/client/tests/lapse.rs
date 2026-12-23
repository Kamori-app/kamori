//! A closure without its anchor that stops acting inside a batch and acts
//! again at its end: what came in between is applied one by one.

use super::batch::{give_batch, parts, state};
use super::*;

/// Another entry than the one at `at`, which is not here.
fn missing_at(at: EntryRef) -> EntryRef {
    EntryRef {
        entry_hash: [0x66; 32],
        ..at
    }
}

/// `call` after `given`, one by one and in a batch: the same.
fn one_by_one(w: &World, given: &[&Signed], call: &[&Signed]) -> SpaceView {
    let [mut one, mut v] = [view(w), view(w)];
    for x in [&mut one, &mut v] {
        given.iter().for_each(|s| give(x, w, s));
        assert_eq!(x.health(), SpaceHealth::Ok);
    }
    call.iter().for_each(|s| give(&mut one, w, s));
    give_batch(&mut v, &w.certs, &parts(call));
    assert_eq!(state(&v), state(&one));
    one
}

struct TakenOver {
    w: World,
    given: Vec<Signed>,
    over: Signed,
    m1: Signed,
    m2: Signed,
    anchor: Signed,
}

/// `q` closes `o`'s segment on `anchor`, which is not here, and `p` stands on
/// that and closes `m`'s chain on another second entry than `m2`. `o`'s
/// manifest `over` closes `p`'s chain instead, and `m`'s with `cuts_m`; it has
/// the operation of `anchor`, so once that comes, the rules accept `p`'s
/// manifest again and refuse `over`, which stops the space.
fn taken_over(cuts_m: bool) -> TakenOver {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let anchor = w.log.append(&w.o, 1, opd(mh, 0xF01, vec![]));
    let base = next_manifest(&w, &g, |m| closes(m, anchor.entry_ref));
    let base = w.log.append(&q, 1, base);
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF11, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF12, vec![]));
    let p1 = opd(base.entry_ref.entry_hash, 0xF21, vec![]);
    let p1 = w.log.append(&w.p, 1, p1);
    let closed = next_manifest(&w, &base, |m| closes(m, missing_at(m2.entry_ref)));
    let closed = w.log.append(&w.p, 1, closed);
    let mut over = next_manifest(&w, &base, |m| {
        closes(m, start_of(&w.p));
        if cuts_m {
            closes(m, start_of(&w.m));
        }
    });
    over.op_id = Some(Uuid::from_u128(0xF01));
    let over = w.log.append(&w.o, 2, over);
    TakenOver {
        w,
        given: vec![g, base, p1, closed],
        over,
        m1,
        m2,
        anchor,
    }
}

#[test]
fn an_entry_that_came_while_a_closure_did_not_act_stays() {
    let t = taken_over(false);
    let given: Vec<&Signed> = t.given.iter().collect();
    let one = one_by_one(&t.w, &given, &[&t.over, &t.m1, &t.anchor]);
    let applied = Some(EntryOutcome::Applied);
    assert_eq!(one.outcome(&t.m1.entry_ref), applied);
    // Past it, another entry at the place of the closure: a fork.
    let one = one_by_one(&t.w, &given, &[&t.over, &t.m1, &t.m2, &t.anchor]);
    let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
    assert_eq!(one.health(), fork);
}

#[test]
fn an_entry_cut_while_a_closure_did_not_act_stays_cut_when_the_space_stops() {
    let t = taken_over(true);
    let mut given: Vec<&Signed> = t.given.iter().collect();
    given.insert(1, &t.m1);
    let one = one_by_one(&t.w, &given, &[&t.over, &t.anchor]);
    let after_cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
    assert_eq!(one.outcome(&t.m1.entry_ref), after_cut);
    let conflict = SpaceHealth::IntegrityError(ErrorCode::LogOpIdConflict);
    assert_eq!(one.health(), conflict);
}

#[test]
fn a_manifest_refused_for_a_while_stops_the_space_and_not_its_closures() {
    // `q` closes `o`'s first segment on `e`, which is not here, and its second
    // on `b`, which comes in the call. `o`'s manifest in the third closes
    // `m`'s chain; it has the operation of `b`, and `e` that of `a`, the entry
    // before `b`. With `b` the manifest is refused, and with `e` it is back:
    // `a` is refused then, and `b` after it. In between the space is stopped,
    // so `m`'s entry is not applied while the closure is away.
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let e = w.log.append(&w.o, 1, opd(mh, 0xF01, vec![]));
    let first = next_manifest(&w, &g, |m| closes(m, e.entry_ref));
    let first = w.log.append(&q, 1, first);
    let mh1 = first.entry_ref.entry_hash;
    let a = w.log.append(&w.o, 2, opd(mh1, 0xF01, vec![]));
    let b = w.log.append(&w.o, 2, opd(mh1, 0xF02, vec![]));
    let second = next_manifest(&w, &first, |m| closes(m, b.entry_ref));
    let second = w.log.append(&q, 1, second);
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF11, vec![]));
    let mut closed = next_manifest(&w, &second, |m| {
        let at = EntryRef {
            position: 2,
            ..m1.entry_ref
        };
        closes(m, missing_at(at));
    });
    closed.op_id = Some(Uuid::from_u128(0xF02));
    let closed = w.log.append(&w.o, 3, closed);
    let given = [&g, &first, &a, &second, &closed];
    let one = one_by_one(&w, &given, &[&b, &m1, &e]);
    assert_eq!(one.health(), SpaceHealth::Ok);
    let applied = Some(EntryOutcome::Applied);
    assert_eq!(one.outcome(&closed.entry_ref), applied);
    assert_eq!(one.outcome(&m1.entry_ref), Some(EntryOutcome::Waiting));
    let taken = Some(EntryOutcome::Rejected(ErrorCode::LogOpIdConflict));
    assert_eq!(one.outcome(&a.entry_ref), taken);
}

#[test]
fn entries_cut_before_and_after_keep_a_closure_from_acting_for_a_while() {
    // `q` closes `o`'s first segment on `z`; `p` stands on that and closes
    // `m`'s chain on an entry that is not here, and then `o`'s second segment
    // on `y`. What follows `z` and `y` is cut. The rules take `b` after `y`,
    // and `o`'s manifest `over` after `b`, before they know `p`'s: once all
    // three are here, `over` is in the place of `p`'s. With `a`, behind `z`
    // and of the same operation as `b`, they take that before it: `p`'s
    // manifests are back, and `a`, `b` and `over` are cut again.
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let z = w.log.append(&w.o, 1, opd(mh, 0xF01, vec![]));
    let cut = w.log.append(&w.o, 1, opd(mh, 0xF04, vec![]));
    let a = w.log.append(&w.o, 1, opd(mh, 0xF02, vec![]));
    let base = next_manifest(&w, &g, |m| closes(m, z.entry_ref));
    let base = w.log.append(&q, 1, base);
    let mh = base.entry_ref.entry_hash;
    let y = w.log.append(&w.o, 2, opd(mh, 0xF03, vec![]));
    let b = w.log.append(&w.o, 2, opd(mh, 0xF02, vec![]));
    let over = next_manifest(&w, &base, |m| closes(m, start_of(&w.p)));
    let over_m = next_manifest(&w, &base, |m| {
        closes(m, start_of(&w.p));
        closes(m, start_of(&w.m));
    });
    let over_m = w.log.sign(&w.o, 2, over_m);
    let over = w.log.append(&w.o, 2, over);
    let p1 = w.log.append(&w.p, 1, opd(mh, 0xF21, vec![]));
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF11, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF12, vec![]));
    let first = next_manifest(&w, &base, |m| closes(m, m2.entry_ref));
    let first = w.log.append(&w.p, 1, first);
    let second = next_manifest(&w, &first, |m| closes(m, y.entry_ref));
    let second = w.log.append(&w.p, 1, second);
    let more = [0xF31, 0xF32, 0xF33].map(|op| w.log.append(&q, 1, opd(mh, op, vec![])));
    let ordinary = [&z, &cut, &a, &y, &b, &over];
    // The gaps the call fills: before `b` and `over` and then before `a`; or
    // `over` comes last in its chain, and `a` behind an entry that is cut too.
    for (late, back) in [(&y, &z), (&over, &a)] {
        let mut given = vec![&g, &base, &p1, &first, &second];
        given.extend(ordinary.iter().filter(|s| {
            let r = s.entry_ref;
            r != late.entry_ref && r != back.entry_ref
        }));
        let one = one_by_one(&w, &given, &[late, &m1, back]);
        assert_eq!(one.outcome(&m1.entry_ref), Some(EntryOutcome::Applied));
        let after_cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        for s in [&a, &b, &over] {
            assert_eq!(one.outcome(&s.entry_ref), after_cut);
        }
        // All of it in the first half of a call.
        let call = [&[late, &m1, back][..], &more.each_ref()[..]].concat();
        one_by_one(&w, &given, &call);
    }
    // `m`'s entry came before, and `o`'s manifest cuts it for a while: then it
    // waits for the anchor of `p`'s closure.
    let given = [&g, &m1, &base, &p1, &first, &second, &z, &cut, &y, &b];
    let one = one_by_one(&w, &given, &[&over_m, &a]);
    assert_eq!(one.outcome(&m1.entry_ref), Some(EntryOutcome::Waiting));
}

#[test]
fn a_later_run_alone_tells_that_a_closure_did_not_act_for_a_while() {
    // `q` closes `o`'s first segment on the genesis, and `y` after it is cut;
    // then the second on `anchor`, which is not here. `p` stands on that and
    // closes `m`'s chain on an entry that is not here. `o`'s third segment has
    // `again`, of the same operation as `y`, and then `over`, of the same as
    // `anchor`, in the place of `p`'s manifest. The first run of the rules
    // still takes `y` and refuses `again`, so `over` has its turn in the next.
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let y = w.log.append(&w.o, 1, opd(mh, 0xF02, vec![]));
    let first = next_manifest(&w, &g, |m| closes(m, g.entry_ref));
    let first = w.log.append(&q, 1, first);
    let mh1 = first.entry_ref.entry_hash;
    let anchor = w.log.append(&w.o, 2, opd(mh1, 0xF01, vec![]));
    let base = next_manifest(&w, &first, |m| closes(m, anchor.entry_ref));
    let base = w.log.append(&q, 1, base);
    let mh2 = base.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF11, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF12, vec![]));
    let p1 = w.log.append(&w.p, 1, opd(mh2, 0xF21, vec![]));
    let closed = next_manifest(&w, &base, |m| closes(m, m2.entry_ref));
    let closed = w.log.append(&w.p, 1, closed);
    let again = w.log.append(&w.o, 3, opd(mh2, 0xF02, vec![]));
    let mut over = next_manifest(&w, &base, |m| closes(m, start_of(&w.p)));
    over.op_id = Some(Uuid::from_u128(0xF01));
    let over = w.log.append(&w.o, 3, over);
    let given = [&g, &y, &first, &base, &p1, &closed, &again];
    let applied = Some(EntryOutcome::Applied);
    let one = one_by_one(&w, &given, &[&over, &m1, &anchor]);
    assert_eq!(one.outcome(&m1.entry_ref), applied);
    // `p` closes the reader's chain so too.
    let more = next_manifest(&w, &closed, |m| {
        let first = EntryRef {
            position: 1,
            ..start_of(&w.r)
        };
        closes(m, missing_at(first));
    });
    let more = w.log.append(&w.p, 1, more);
    let one = one_by_one(&w, &given, &[&over, &m1, &anchor, &more]);
    assert_eq!(one.outcome(&m1.entry_ref), applied);
}

#[test]
fn a_refused_chain_or_a_manifest_does_not_make_every_batch_dear() {
    // `p` closes `m`'s chain on an entry that is not here; `r` is a reader.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF02, vec![]));
    let closed = next_manifest(&w, &g, |m| closes(m, m2.entry_ref));
    let closed = w.log.append(&w.p, 1, closed);
    let mut v = view(&w);
    [&g, &closed, &m1].iter().for_each(|s| give(&mut v, &w, s));
    assert_eq!(v.outcome(&m1.entry_ref), Some(EntryOutcome::Waiting));
    let mut chain = |n: u128, signer: &Signer, op: u128| -> Vec<Signed> {
        let drafts = (0..n).map(|k| opd(mh, op + k, vec![]));
        drafts.map(|d| w.log.append(signer, 1, d)).collect()
    };
    let refused = chain(100, &w.r, 0x3_0000);
    let mut good = chain(100, &w.o, 0x4_0000);
    let next = next_manifest(&w, &closed, |_| {});
    let next = w.log.append(&w.p, 1, next);
    let mut unsigned = next.clone();
    unsigned.signature[0] ^= 1;
    good.insert(20, unsigned);
    good.insert(50, next);
    // The whole; what came before the first refused entry, if anything, that
    // entry and the others. So for a manifest, unless its signature is bad;
    // any other call once.
    let calls = [
        (&refused[..50], 3),
        (&refused[50..], 1),
        (&good[..40], 1),
        (&good[40..60], 4),
        (&good[60..], 1),
    ];
    for (call, evaluations) in calls {
        let before = v.evaluations;
        let call: Vec<&Signed> = call.iter().collect();
        give_batch(&mut v, &w.certs, &parts(&call));
        assert_eq!(v.evaluations, before + evaluations);
    }
}

#[test]
fn manifests_before_the_first_closure_without_its_anchor_do_not_make_a_batch_dear() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut call = Vec::new();
    let mut last = g.clone();
    for _ in 0..5 {
        let next = next_manifest(&w, &last, |_| {});
        last = w.log.append(&w.o, 1, next);
        call.push(last.clone());
    }
    let closed = next_manifest(&w, &last, |m| {
        let first = EntryRef {
            position: 1,
            ..start_of(&w.m)
        };
        closes(m, missing_at(first));
    });
    call.push(w.log.append(&w.o, 1, closed));
    let mut v = view(&w);
    give(&mut v, &w, &g);
    let before = v.evaluations;
    give_batch(&mut v, &w.certs, &parts(&call.iter().collect::<Vec<_>>()));
    // The whole; what came before the closure, and that alone.
    assert_eq!(v.evaluations, before + 3);
}

struct OnTheWay {
    w: World,
    given: Vec<Signed>,
    call: [Signed; 3],
}

/// `o`'s entry `a` is cut by `q`, and `o` sends it again as `b` in its next
/// segment. Then `p` closes that segment below `b`, `q` closes `p`'s chain on
/// an entry that is not here, and `o`, who knows of neither, closes `p`'s
/// chain. Every signer is honest.
fn on_the_way() -> OnTheWay {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let z = w.log.append(&w.o, 1, opd(mh, 0xF01, vec![]));
    let a = w.log.append(&w.o, 1, opd(mh, 0xF02, vec![]));
    let base = next_manifest(&w, &g, |m| closes(m, z.entry_ref));
    let base = w.log.append(&q, 1, base);
    let mh = base.entry_ref.entry_hash;
    let y = w.log.append(&w.o, 2, opd(mh, 0xF03, vec![]));
    let b = w.log.append(&w.o, 2, opd(mh, 0xF02, vec![]));
    let over = next_manifest(&w, &base, |m| closes(m, start_of(&w.p)));
    let over = w.log.append(&w.o, 2, over);
    let p1 = w.log.append(&w.p, 1, opd(mh, 0xF21, vec![]));
    let first = next_manifest(&w, &base, |m| closes(m, y.entry_ref));
    let first = w.log.append(&w.p, 1, first);
    let anchor = opd(first.entry_ref.entry_hash, 0xF22, vec![]);
    let anchor = w.log.append(&w.p, 1, anchor);
    let second = next_manifest(&w, &first, |m| closes(m, anchor.entry_ref));
    let second = w.log.append(&q, 1, second);
    OnTheWay {
        w,
        given: vec![g, z, a, base, y, b, p1],
        call: [first, second, over],
    }
}

#[test]
fn a_closure_only_a_run_on_the_way_accepts_keeps_the_order_of_a_batch() {
    let t = on_the_way();
    let given: Vec<&Signed> = t.given.iter().collect();
    let call: Vec<&Signed> = t.call.iter().collect();
    // In one evaluation `over` takes the place of `p`'s manifest, and no
    // closure is left without its anchor.
    let one = one_by_one(&t.w, &given, &call);
    let [first, second, over] = &t.call;
    let applied = Some(EntryOutcome::Applied);
    assert_eq!(one.outcome(&first.entry_ref), applied);
    assert_eq!(one.outcome(&second.entry_ref), applied);
    let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
    assert_eq!(one.outcome(&over.entry_ref), cut);
}

#[test]
fn a_manifest_accepted_again_tells_that_a_closure_did_not_act_for_a_while() {
    // As in the test of a later run alone, `over` has its turn in the second
    // run and takes the place of `p`'s manifest. `q` stands on that one and
    // closes `p`'s chain on `anchor`, which comes last, and `o`'s third segment
    // on another entry than `over`. `over` came first and stays: with the
    // anchor the two are a fork.
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let y = w.log.append(&w.o, 1, opd(mh, 0xF02, vec![]));
    let first = next_manifest(&w, &g, |m| closes(m, g.entry_ref));
    let first = w.log.append(&q, 1, first);
    let mh1 = first.entry_ref.entry_hash;
    let gone = w.log.append(&w.o, 2, opd(mh1, 0xF01, vec![]));
    let base = next_manifest(&w, &first, |m| closes(m, gone.entry_ref));
    let base = w.log.append(&q, 1, base);
    let mh2 = base.entry_ref.entry_hash;
    let p1 = w.log.append(&w.p, 1, opd(mh2, 0xF21, vec![]));
    let closed = w.log.append(&w.p, 1, next_manifest(&w, &base, |_| {}));
    let again = w.log.append(&w.o, 3, opd(mh2, 0xF02, vec![]));
    let over = next_manifest(&w, &base, |m| closes(m, start_of(&w.p)));
    let over = w.log.append(&w.o, 3, over);
    let anchor = opd(closed.entry_ref.entry_hash, 0xF22, vec![]);
    let anchor = w.log.append(&w.p, 1, anchor);
    let last = next_manifest(&w, &closed, |m| {
        closes(m, missing_at(over.entry_ref));
        closes(m, anchor.entry_ref);
    });
    let last = w.log.append(&q, 1, last);
    let given = [&g, &last, &first, &p1, &closed, &again, &y, &base];
    let one = one_by_one(&w, &given, &[&over, &anchor]);
    let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
    assert_eq!(one.health(), fork);
}
