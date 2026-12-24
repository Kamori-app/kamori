//! The own device's entry the server took and an accepted manifest cuts (2a
//! «Закрытие»): back to its queue, not an integrity error. So it is when the
//! server lost a removal and took it again after an edit of the device.

use super::batch::{give_batch, parts, state};
use super::withheld::orders;
use super::*;

const RETURNED: Option<EntryOutcome> = Some(EntryOutcome::ReturnedToQueue);
const APPLIED: Option<EntryOutcome> = Some(EntryOutcome::Applied);

struct Cut {
    w: World,
    kept: Signed,
    cut: Signed,
    /// Closes `m`'s segment at `kept`.
    close: Signed,
}

/// With `reopened` the manifest opens `m` its next segment, else it takes the
/// device out.
fn cut(reopened: bool) -> Cut {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let kept = w.log.append(&w.m, 1, opd(mh, 0xE01, vec![]));
    let cut = w.log.append(&w.m, 1, opd(mh, 0xE02, vec![]));
    let close = next_manifest(&w, &g, |m| {
        closes(m, kept.entry_ref);
        if !reopened {
            m.members[1].devices.clear();
        }
    });
    let close = w.log.append(&w.o, 1, close);
    Cut {
        w,
        kept,
        cut,
        close,
    }
}

fn of(k: &Cut, own: &Signer, pins: Option<Pins>) -> SpaceView {
    sv(&k.w, Profile::Cloud, Some(own.device_id()), pins)
}

#[test]
fn an_own_entry_a_closure_cuts_goes_back_to_the_queue() {
    for reopened in [true, false] {
        let k = cut(reopened);
        let g = &k.w.genesis;
        for order in orders(&[g, &k.kept, &k.cut, &k.close]) {
            let mut v = of(&k, &k.w.m, None);
            order.iter().for_each(|s| give(&mut v, &k.w, s));
            let mut batch = of(&k, &k.w.m, None);
            give_batch(&mut batch, &k.w.certs, &parts(&order));
            assert_eq!(state(&batch), state(&v));
            for _ in 0..2 {
                assert_eq!(v.outcome(&k.cut.entry_ref), RETURNED);
                assert_eq!(v.outcome(&k.kept.entry_ref), APPLIED);
                assert_eq!(v.outcome(&k.close.entry_ref), APPLIED);
                assert_eq!(v.health(), SpaceHealth::Ok);
                assert_eq!(v.write_gate(), WriteGate::Open);
                v.reached_server_head();
            }
            // Of another device it is cut, and no more.
            let mut v = of(&k, &k.w.o, None);
            order.iter().for_each(|s| give(&mut v, &k.w, s));
            let after_cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
            assert_eq!(v.outcome(&k.cut.entry_ref), after_cut);
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}

/// The device had pinned it, and reads the manifest in the same session or in
/// the next one; then it sends the entry again in its next segment.
#[test]
fn a_pinned_own_entry_a_closure_cuts_goes_back_and_goes_again() {
    let mut k = cut(true);
    let g = k.w.genesis.clone();
    let mut v = of(&k, &k.w.m, None);
    for s in [&g, &k.kept, &k.cut] {
        give(&mut v, &k.w, s);
    }
    v.reached_server_head();
    let pins = v.pins().expect("pins");
    let mut next = of(&k, &k.w.m, Some(pins.clone()));
    for s in [&g, &k.kept, &k.cut] {
        give(&mut next, &k.w, s);
    }
    let again = opd(k.close.entry_ref.entry_hash, 0xE02, vec![]);
    let again = k.w.log.append(&k.w.m, 2, again);
    for v in [&mut v, &mut next] {
        v.take_changes();
        give(v, &k.w, &k.close);
        v.reached_server_head();
        assert_eq!(v.outcome(&k.cut.entry_ref), RETURNED);
        assert_eq!(v.health(), SpaceHealth::Ok);
        let changes = v.take_changes();
        assert_eq!(changes.rolled_back, [k.cut.entry_ref]);
        give(v, &k.w, &again);
        assert_eq!(v.outcome(&again.entry_ref), APPLIED);
        assert_eq!(v.write_gate(), WriteGate::Open);
    }
    // A pinned head does not go back, in the same session either.
    let ends = [&mut v, &mut next].map(|v| end(v).expect("pins"));
    assert_eq!(ends[0], ends[1]);
    assert!(ends[0].chain_heads.contains(&k.cut.entry_ref));
    // And once more, from these pins.
    for pins in ends {
        let mut last = of(&k, &k.w.m, Some(pins));
        for s in [&g, &k.kept, &k.cut, &k.close, &again] {
            give(&mut last, &k.w, s);
        }
        last.reached_server_head();
        assert_eq!(last.outcome(&k.cut.entry_ref), RETURNED);
        assert_eq!(last.outcome(&again.entry_ref), APPLIED);
        assert_eq!(last.health(), SpaceHealth::Ok);
        assert_eq!(last.write_gate(), WriteGate::Open);
    }
}

/// Past the frontier of a generation close no closure of a manifest cuts it:
/// the server took the entry and closed the generation without it, an integrity
/// error, and nothing goes back.
#[test]
fn an_own_entry_past_a_generation_close_does_not_go_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let section = Section::Checkpoint(first_point(&w));
    let edit = w.log.append(&w.m, 1, opd(mh, 0xE11, vec![]));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.o, 1, point);
    let close = w.log.append(&w.o, 1, own::closed(mh, &point));
    for order in orders(&[&g, &edit, &point, &close]) {
        let mut v = sv(&w, Profile::Cloud, Some(w.m.device_id()), None);
        order.iter().for_each(|s| give(&mut v, &w, s));
        let error = SpaceHealth::IntegrityError(ErrorCode::CheckpointMismatch);
        assert_eq!(v.health(), error);
        // What was applied before the stop stays.
        let outcome = v.outcome(&edit.entry_ref);
        assert_ne!(outcome, RETURNED);
        if order[3].entry_ref == edit.entry_ref {
            let after_cut = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
            assert_eq!(outcome, Some(after_cut));
        }
    }
}

/// What a closure of a manifest cuts is dropped, or goes back to the own
/// queue, in a closed generation as in an open one: behind a gap too, and
/// pinned or not.
#[test]
fn a_generation_close_is_no_error_for_what_a_manifest_cuts() {
    let mut k = cut(false);
    let g = k.w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let over = k.w.log.append(&k.w.m, 1, opd(mh, 0xE03, vec![]));
    let now = k.close.entry_ref.entry_hash;
    let mut section = point_over(&k.w, 1, None, &[&k.kept]);
    for head in &mut section.frontier {
        if head.chain == chain_of(&k.w.m) {
            *head = k.kept.entry_ref;
        }
    }
    let point = Draft::control(entry::KIND_CHECKPOINT, now, Section::Checkpoint(section));
    let point = k.w.log.append(&k.w.o, 1, point);
    let last = k.w.log.append(&k.w.o, 1, own::closed(now, &point));
    let pinned = earlier(&k.w, vec![over.entry_ref]);
    for (own, pins, outcome) in [
        (&k.w.m, None, RETURNED),
        (&k.w.m, Some(pinned.clone()), RETURNED),
        (
            &k.w.r,
            Some(pinned),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
        ),
    ] {
        for order in orders(&[&k.close, &point, &last, &over]) {
            let mut v = of(&k, own, pins.clone());
            [&g, &k.kept]
                .into_iter()
                .chain(order)
                .for_each(|s| give(&mut v, &k.w, s));
            assert_eq!(v.outcome(&last.entry_ref), APPLIED);
            assert_eq!(v.outcome(&over.entry_ref), outcome);
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}
