//! A closure whose anchor is not here and which holds back what its own
//! manifest stands on: the rules alternate between two runs, with and without
//! that manifest, and what they make of the space must not depend on which of
//! them came last.

use super::*;

/// The checkpoint `p` signs as the first entry of its chain.
fn point_of_p(w: &mut World) -> Signed {
    let mh = w.genesis.entry_ref.entry_hash;
    let section = Section::Checkpoint(first_point(w));
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    w.log.append(&w.p, 1, draft)
}

/// `o`'s manifest after `prev` that names `point` and closes `p`'s chain
/// right after it, on the entry `anchor`.
fn closed_past(w: &mut World, prev: &Signed, point: &Signed, anchor: [u8; 32]) -> Signed {
    let mut draft = next_manifest(w, prev, |m| {
        m.members[3].devices[0].chain_segment = m.manifest_seq;
        m.closed_chains = vec![Closed {
            chain: point.entry_ref.chain,
            position: 2,
            entry_hash: anchor,
            fork: None,
        }];
    });
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    w.log.append(&w.o, 1, draft)
}

/// `o`'s checkpoint after `point` over a state that is not the log's: an
/// integrity error where `point` applies.
fn wrong_point(w: &mut World, point: &Signed) -> Signed {
    let named = point.entry_ref.entry_hash;
    let mut section = point_over(w, 2, Some(named), &[]);
    section.state_sha256 = [0x5A; 32];
    let mh = w.genesis.entry_ref.entry_hash;
    let mut draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    draft.checkpoint_ref = Some(named);
    w.log.append(&w.o, 1, draft)
}

/// Gives manifests that are never accepted, some that nobody signed and some
/// that wait for a gap in their chain: the space stays what it was.
fn stays_the_same_with_more_manifests(v: &mut SpaceView, w: &World) {
    let health = v.health();
    let outcomes = v.outcomes.clone();
    let mh = w.genesis.entry_ref.entry_hash;
    let mut log = w.log.clone();
    let _gap = log.append(&w.r, 1, opd(mh, 0xF20, vec![]));
    for op in 0xF21..0xF27 {
        let mut draft = next_manifest(w, &w.genesis, |_| {});
        draft.op_id = Some(Uuid::from_u128(op));
        let mut more = log.append(&w.r, 1, draft);
        if op % 3 != 0 {
            more.signature = vec![3; crate::v2::sig::SIGNATURE_HYBRID_LEN];
        }
        give(v, w, &more);
        assert_eq!(v.health(), health, "{op:#x}");
        assert_eq!(v.outcomes[..outcomes.len()], outcomes);
    }
}

#[test]
fn a_fork_at_a_closure_is_told_before_the_anchor_comes() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let point = point_of_p(&mut w);
    // The closure names one second entry of `p`, another one is given.
    let after = |op| {
        let mut draft = opd(mh, op, vec![]);
        draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
        draft
    };
    let anchor = w.log.sign(&w.p, 1, after(0xF01));
    let second = w.log.append(&w.p, 1, after(0xF02));
    let close = closed_past(&mut w, &g, &point, anchor.entry_ref.entry_hash);
    let wrong = wrong_point(&mut w, &point);
    let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
    // Only one of the two runs gets as far as the fork; in the second log it
    // finds another error first.
    for log in [
        vec![&g, &close, &point, &second],
        vec![&g, &close, &wrong, &point, &second],
    ] {
        let mut v = view(&w);
        for s in &log {
            give(&mut v, &w, s);
        }
        assert_eq!(v.health(), fork);
        stays_the_same_with_more_manifests(&mut v, &w);
        give(&mut v, &w, &anchor);
        assert_eq!(v.health(), fork);
    }
}

#[test]
fn a_fork_seen_only_after_its_closure_is_told_before_the_anchor_comes() {
    // `o` signs two manifests on `p`'s checkpoint, the second closes `p`'s
    // chain on an entry that is not here. What `p` signed there instead
    // stands on the first manifest, so it is decided after both.
    let mut w = world();
    let g = w.genesis.clone();
    let point = point_of_p(&mut w);
    let named = Some(point.entry_ref.entry_hash);
    let mut first = next_manifest(&w, &g, |_| {});
    first.checkpoint_ref = named;
    let first = w.log.append(&w.o, 1, first);
    let mut other = opd(first.entry_ref.entry_hash, 0xF01, vec![]);
    other.checkpoint_ref = named;
    let other = w.log.append(&w.p, 1, other);
    let close = closed_past(&mut w, &first, &point, [0x66; 32]);
    let mut v = view(&w);
    for s in [&g, &first, &close, &point, &other] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
    stays_the_same_with_more_manifests(&mut v, &w);
}

#[test]
fn a_fork_at_the_place_of_the_closing_manifest_is_told_before_the_anchor_comes() {
    // `p` closes its own chain before its manifest, and `o`'s past the
    // checkpoint that manifest names. Another entry of `p` in its place is a
    // fork only where the manifest is applied: in one of the two runs.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let section = Section::Checkpoint(first_point(&w));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.o, 1, point);
    let named = Some(point.entry_ref.entry_hash);
    let p1 = w.log.append(&w.p, 1, opd(mh, 0xF01, vec![]));
    let mut close = next_manifest(&w, &g, |m| {
        let closed = |at: &Signed, position, entry_hash| Closed {
            chain: at.entry_ref.chain,
            position,
            entry_hash,
            fork: None,
        };
        m.members[0].devices[0].chain_segment = 2;
        m.members[3].devices[0].chain_segment = 2;
        m.closed_chains = vec![
            closed(&point, 3, [0x66; 32]),
            closed(&p1, 1, p1.entry_ref.entry_hash),
        ];
    });
    close.checkpoint_ref = named;
    let close = w.log.sign(&w.p, 1, close);
    // Whichever of the two the place goes to.
    for op in 0xF11..0xF19 {
        let mut other = opd(mh, op, vec![]);
        other.checkpoint_ref = named;
        let other = w.log.sign(&w.p, 1, other);
        let mut v = view(&w);
        for s in [&g, &p1, &close, &other, &point] {
            give(&mut v, &w, s);
        }
        assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
        stays_the_same_with_more_manifests(&mut v, &w);
    }
}

#[test]
fn what_one_of_two_runs_finds_waits_for_the_anchor() {
    let mut w = world();
    let g = w.genesis.clone();
    let point = point_of_p(&mut w);
    let close = closed_past(&mut w, &g, &point, [0x66; 32]);
    let wrong = wrong_point(&mut w, &point);
    let mut v = view(&w);
    for s in [&g, &close, &point, &wrong] {
        give(&mut v, &w, s);
    }
    for s in [&close, &point, &wrong] {
        assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Waiting));
    }
    assert_eq!(v.health(), SpaceHealth::Ok);
    stays_the_same_with_more_manifests(&mut v, &w);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
}

#[test]
fn a_fork_closed_by_a_manifest_that_waits_for_an_anchor_goes_with_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let start = entry::chain_genesis(&SPACE, 1, &mchain(&w));
    let point = point_of_p(&mut w);
    let anchor = w.log.append(&w.p, 1, opd(mh, 0xF01, vec![]));
    let a = w.log.sign(&w.m, 1, opd(mh, 0xF11, vec![]));
    let b = w.log.sign(&w.m, 1, opd(mh, 0xF12, vec![]));
    // The first manifest closes `p`'s chain past its checkpoint, the second
    // stands on that checkpoint and closes the fork.
    let first = next_manifest(&w, &g, |m| {
        m.members[3].devices[0].chain_segment = 2;
        m.closed_chains = vec![Closed {
            chain: anchor.entry_ref.chain,
            position: anchor.entry_ref.position,
            entry_hash: anchor.entry_ref.entry_hash,
            fork: None,
        }];
    });
    let first = w.log.append(&w.o, 1, first);
    let mut second = next_manifest(&w, &first, |m| {
        m.members[1].devices[0].chain_segment = 3;
        m.closed_chains
            .insert(0, fork_closed(mchain(&w), 0, start, &a, &b));
    });
    second.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let second = w.log.append(&w.o, 1, second);
    let mut v = view(&w);
    for s in [&g, &a, &b, &first, &second, &point] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&second.entry_ref), Some(EntryOutcome::Waiting));
    let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
    assert_eq!(v.health(), fork);
    stays_the_same_with_more_manifests(&mut v, &w);
    give(&mut v, &w, &anchor);
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&second.entry_ref), Some(EntryOutcome::Applied));
    for s in [&a, &b] {
        let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        assert_eq!(v.outcome(&s.entry_ref), cut);
    }
}
