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

/// The checkpoint after `before` (the first without it) under `manifest`, over
/// what is written of the chains that names, no ordinary entry among it. It
/// has the operation `op`.
fn point_with(w: &World, manifest: &Signed, before: Option<&Signed>, op: u128) -> Draft {
    let section = manifest_section(&manifest.entry).unwrap();
    let slots = section.members.iter().flat_map(|m| &m.devices);
    let open = slots.map(|slot| w.log.head(&slot.chain()));
    let closed = section.closed_chains.iter().map(|c| EntryRef {
        chain: c.chain,
        position: c.position,
        entry_hash: c.entry_hash,
    });
    let mut frontier: Vec<EntryRef> = open.chain(closed).collect();
    frontier.sort_by_key(|r| r.chain);
    let mut section = CpS {
        frontier,
        ..first_point(w)
    };
    if let Some(before) = before {
        section.checkpoint_seq = 2;
        section.prev_checkpoint_hash = before.entry_ref.entry_hash;
    }
    let mh = manifest.entry_ref.entry_hash;
    let mut draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    draft.checkpoint_ref = before.map(|p| p.entry_ref.entry_hash);
    draft.op_id = Some(Uuid::from_u128(op));
    draft
}

const APPLIED: Option<EntryOutcome> = Some(EntryOutcome::Applied);
const WAITING: Option<EntryOutcome> = Some(EntryOutcome::Waiting);
const STALE: Option<EntryOutcome> = Some(EntryOutcome::Rejected(ErrorCode::ManifestStale));

fn stopped_by(code: ErrorCode) -> SpaceHealth {
    SpaceHealth::IntegrityError(code)
}

/// A closure without its anchor that is gone for a while, and every signer and
/// the server honest but for the order in which it gives the entries.
struct Lapse {
    w: World,
    given: Vec<Signed>,
    /// `q` closes `m`'s chain on another second entry than the one here.
    closed: Signed,
    /// Puts the checkpoint `closed` names out,
    b: Signed,
    /// and then the entry before `b`, and so `b` itself.
    e: Signed,
    m: [Signed; 2],
}

/// `o`'s checkpoint waits a round of the walk for the one of `p` before it, so
/// `b`, in a later segment, takes the operation of both first. `e`, in the
/// segment between, has the operation of `a`, right before `b`.
///
/// With `later` the first run of the rules sees none of it: `y`, which `q`'s
/// first manifest cuts, is applied there, and has the operation of the entry
/// before `a`.
fn lapse(later: bool) -> Lapse {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let y = w.log.sign(&w.o, 1, opd(mh, 0xF05, vec![]));
    let base = next_manifest(&w, &g, |m| {
        if later {
            closes(m, g.entry_ref);
        }
    });
    let base = w.log.append(&q, 1, base);
    let one = point_with(&w, &base, None, 0xF21);
    let one = w.log.append(&w.p, 1, one);
    let two = point_with(&w, &base, Some(&one), 0xF02);
    let two = w.log.append(&w.o, if later { 2 } else { 1 }, two);
    let next = next_manifest(&w, &base, |m| closes(m, two.entry_ref));
    let next = w.log.append(&q, 1, next);
    let e = opd(next.entry_ref.entry_hash, 0xF01, vec![]);
    let e = w.log.append(&w.o, 3, e);
    let last = next_manifest(&w, &next, |m| closes(m, e.entry_ref));
    let last = w.log.append(&q, 1, last);
    let mut given = vec![g, base, one, two.clone(), next, last.clone()];
    if later {
        let again = opd(last.entry_ref.entry_hash, 0xF05, vec![]);
        given.extend([y, w.log.append(&w.o, 4, again)]);
    }
    let [a, b] = [0xF01, 0xF02].map(|op| {
        let draft = opd(last.entry_ref.entry_hash, op, vec![]);
        w.log.append(&w.o, 4, draft)
    });
    let m = [0xF11, 0xF12].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    let mut closed = next_manifest(&w, &last, |n| closes(n, missing_at(m[1].entry_ref)));
    closed.checkpoint_ref = Some(two.entry_ref.entry_hash);
    let closed = w.log.append(&q, 1, closed);
    given.extend([a, closed.clone()]);
    Lapse {
        w,
        given,
        closed,
        b,
        e,
        m,
    }
}

#[test]
fn an_entry_that_came_while_a_closure_did_not_act_stays() {
    let k = lapse(false);
    let given: Vec<&Signed> = k.given.iter().collect();
    let closed = &k.closed.entry_ref;
    let [m1, m2] = &k.m;
    let one = one_by_one(&k.w, &given, &[]);
    assert_eq!(one.outcome(closed), APPLIED);
    let one = one_by_one(&k.w, &given, &[&k.b, m1]);
    assert_eq!(one.outcome(closed), WAITING);
    assert_eq!(one.health(), SpaceHealth::Ok);
    let one = one_by_one(&k.w, &given, &[&k.b, m1, &k.e]);
    assert_eq!(one.outcome(closed), APPLIED);
    assert_eq!(one.health(), SpaceHealth::Ok);
    assert_eq!(one.outcome(&m1.entry_ref), APPLIED);
    // Had it come after, it would wait for the anchor.
    let one = one_by_one(&k.w, &given, &[&k.b, &k.e, m1]);
    assert_eq!(one.outcome(&m1.entry_ref), WAITING);
    // Past it, another entry at the place of the closure: a fork.
    let one = one_by_one(&k.w, &given, &[&k.b, m1, m2, &k.e]);
    assert_eq!(one.health(), stopped_by(ErrorCode::LogFork));
}

#[test]
fn an_entry_a_second_manifest_of_a_level_would_cut_stays() {
    // `q` closes `o`'s segment on `anchor`, which is not here; `p` stands on
    // that, and `o` on the same: its manifest closes `p`'s chain and `m`'s,
    // and has the operation of `anchor`.
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let anchor = w.log.append(&w.o, 1, opd(mh, 0xF01, vec![]));
    let base = next_manifest(&w, &g, |m| closes(m, anchor.entry_ref));
    let base = w.log.append(&q, 1, base);
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xF11, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0xF12, vec![]));
    let closed = next_manifest(&w, &base, |m| closes(m, m2.entry_ref));
    let closed = w.log.append(&w.p, 1, closed);
    let mut over = next_manifest(&w, &base, |m| {
        closes(m, start_of(&w.p));
        closes(m, start_of(&w.m));
    });
    over.op_id = Some(Uuid::from_u128(0xF01));
    let over = w.log.append(&w.o, 2, over);
    let given = [&g, &m1, &base];
    let one = one_by_one(&w, &given, &[&over, &closed]);
    assert_eq!(one.health(), stopped_by(ErrorCode::ManifestStale));
    let one = one_by_one(&w, &given, &[&closed, &over, &anchor]);
    assert_eq!(one.health(), stopped_by(ErrorCode::LogOpIdConflict));
    assert_eq!(one.outcome(&m1.entry_ref), APPLIED);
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
fn entries_cut_before_and_after_a_second_manifest_of_a_level_stopped_the_space() {
    // `q` closes `o`'s first segment on `z`; `p` stands on that and closes
    // `m`'s chain on an entry that is not here, and then `o`'s second segment
    // on `y`. What follows `z` and `y` is cut. The rules take `b` after `y`,
    // and `o`'s manifest `over` after `b`, before they know `p`'s: once all
    // three are here, these are two of one level. With `a`, behind `z` and of
    // the same operation as `b`, they take that before it.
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
        assert_eq!(one.health(), stopped_by(ErrorCode::ManifestStale));
        assert_ne!(one.outcome(&over.entry_ref), APPLIED);
        assert_eq!(one.outcome(&m1.entry_ref), WAITING);
        // All of it in the first half of a call.
        let call = [&[late, &m1, back][..], &more.each_ref()[..]].concat();
        one_by_one(&w, &given, &call);
    }
    // `m`'s entry came before, and `o`'s manifest closes its chain too.
    let given = [&g, &m1, &base, &p1, &first, &second, &z, &cut, &y, &b];
    let one = one_by_one(&w, &given, &[&over_m, &a]);
    assert_eq!(one.health(), stopped_by(ErrorCode::ManifestStale));
    assert_eq!(one.outcome(&m1.entry_ref), APPLIED);
}

#[test]
fn a_later_run_alone_tells_that_a_closure_did_not_act_for_a_while() {
    let k = lapse(true);
    let given: Vec<&Signed> = k.given.iter().collect();
    let closed = &k.closed.entry_ref;
    let m1 = &k.m[0];
    assert_eq!(one_by_one(&k.w, &given, &[]).outcome(closed), APPLIED);
    let one = one_by_one(&k.w, &given, &[&k.b, m1]);
    assert_eq!(one.outcome(closed), WAITING);
    let one = one_by_one(&k.w, &given, &[&k.b, m1, &k.e]);
    assert_eq!(one.outcome(closed), APPLIED);
    assert_eq!(one.health(), SpaceHealth::Ok);
    assert_eq!(one.outcome(&m1.entry_ref), APPLIED);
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
/// chain. Every signer is honest; the server took two manifests of one level.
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
    assert_eq!(one.health(), stopped_by(ErrorCode::ManifestStale));
    assert_eq!(one.outcome(&first.entry_ref), APPLIED);
    assert_eq!(one.outcome(&second.entry_ref), APPLIED);
    assert_eq!(one.outcome(&over.entry_ref), STALE);
}
