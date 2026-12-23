//! A closure whose anchor is not here and which holds back what its own
//! manifest stands on: the rules go round several runs, with and without that
//! manifest, and what they make of the space must not depend on which of them
//! came last.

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
    let orders = v.orders.clone();
    let closing = v.open_closures.values();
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
        assert_eq!(v.orders, orders);
        assert_eq!(v.open_closures.values(), closing);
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
fn a_stop_and_an_order_of_one_of_two_runs_wait_for_the_anchor() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let point = point_of_p(&mut w);
    let named = |mut draft: Draft| {
        draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
        draft
    };
    // `m` writes in one stream before it knows the checkpoint and after, then
    // in another, and then what stops the space.
    let first = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let second = named(opd(mh, 0xF02, vec![]));
    let second = w.log.append(&w.m, 1, second);
    let mut other = named(opd(mh, 0xF03, vec![]));
    if let Section::Ordinary(o) = &mut other.section {
        o.stream_id = Uuid::from_u128(0xF5);
    }
    let other = w.log.append(&w.m, 1, other);
    let stop = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let stop = w.log.append(&w.m, 1, named(stop));
    let close = closed_past(&mut w, &g, &point, [0x66; 32]);
    let mut v = view(&w);
    for s in [&g, &close, &point, &first, &second, &other, &stop] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.orders, [(STREAM, vec![first.entry_ref.entry_hash])]);
    stays_the_same_with_more_manifests(&mut v, &w);
}

#[test]
fn a_round_that_no_missing_anchor_can_end_is_an_error() {
    // The entry `o` closes `p`'s chain on is here, but in another chain.
    let mut w = world();
    let g = w.genesis.clone();
    let point = point_of_p(&mut w);
    let close = closed_past(&mut w, &g, &point, g.entry_ref.entry_hash);
    let mut v = view(&w);
    [&g, &close, &point]
        .iter()
        .for_each(|s| give(&mut v, &w, s));
    assert_eq!(round_of(&v).len(), 2);
    let undone = SpaceHealth::IntegrityError(ErrorCode::LogAfterCut);
    assert_eq!(v.health(), undone);
}

/// The manifests each run of the view's round accepts.
fn round_of(v: &SpaceView) -> Vec<Vec<usize>> {
    let ix = v.index(&v.pins.as_ref().unwrap().trusted_genesis);
    let none = Keys::default();
    let order = Order {
        levels: None,
        stuck: &none,
        prefer: &none,
        close: CloseRule::Served,
    };
    let mut path = vec![Vec::new()];
    loop {
        let next = v.walk(&ix, path.last().unwrap(), None, &order).manifests;
        if let Some(at) = path.iter().position(|set| *set == next) {
            return path.split_off(at);
        }
        path.push(next);
    }
}

struct GoingRound {
    w: World,
    /// All but the anchor, first what is not of the round.
    given: Vec<Signed>,
    /// The entry `m` sent again.
    again: Signed,
    /// What ends the round.
    anchor: Signed,
    /// Another entry of `q` at the place of its first that is cut, and one of
    /// `p` at the place of the anchor: forks that some of the runs find, the
    /// one the last alone and the other all but the last.
    forks: [Signed; 2],
}

/// A space whose rules go round `runs` runs; every signer is honest.
///
/// `p` signs the first manifest of the round, then `o` and `q` by turns. Each
/// manifest cuts an entry of the signer whose turn is next, who sends it again
/// in the segment opened for it and signs the next manifest there. While the
/// entry still counts, the one sent again does not, nor what follows it: each
/// run accepts one manifest more. The last closes `p`'s chain on an entry that
/// is not here, which holds back the first, and all is to be done again.
///
/// Before that `q` cuts an entry of `m`, sent again too. The very first run,
/// which is not of the round, refuses the second one.
fn going_round(runs: u64) -> GoingRound {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let sent = opd(g.entry_ref.entry_hash, 0xF00, vec![]);
    let sent = w.log.append(&w.m, 1, sent);
    let base = next_manifest(&w, &g, |m| closes(m, start_of(&w.m)));
    let base = w.log.append(&q, 1, base);
    let mh = base.entry_ref.entry_hash;
    let again = w.log.append(&w.m, 2, opd(mh, 0xF00, vec![]));
    let of_q = w.log.clone().append(&q, 1, opd(mh, 0xD00, vec![]));
    // The last entry of the open segment of each, and the segment's number.
    let mut ends = [(g.entry_ref, 1), (base.entry_ref, 1), (start_of(&w.p), 1)];
    let mut given = vec![g, sent, base.clone(), again.clone()];
    let mut last = base.clone();
    let mut by = 2;
    for seq in 3..=runs {
        let turn = (seq % 2) as usize ^ 1;
        let op = 0xF00 + u128::from(seq);
        let (end, segment) = ends[turn];
        let known = if seq == 4 { &base } else { &last };
        let cut = opd(known.entry_ref.entry_hash, op, vec![]);
        given.push(w.log.append([&w.o, &q][turn], segment, cut));
        let draft = next_manifest(&w, &last, |m| closes(m, end));
        last = w.log.append([&w.o, &q, &w.p][by], ends[by].1, draft);
        given.push(last.clone());
        ends[by].0 = last.entry_ref;
        let again = opd(last.entry_ref.entry_hash, op, vec![]);
        given.push(w.log.append([&w.o, &q][turn], seq, again));
        ends[turn].1 = seq;
        by = turn;
    }
    let of_p = w.log.clone().append(&w.p, 1, opd(mh, 0xD01, vec![]));
    let anchor = opd(last.entry_ref.entry_hash, 0xE00, vec![]);
    let anchor = w.log.append(&w.p, 1, anchor);
    let draft = next_manifest(&w, &last, |m| closes(m, anchor.entry_ref));
    given.push(w.log.append([&w.o, &q][by], ends[by].1, draft));
    // Applied before the last manifest came, the first would stay so.
    let first = given.remove(5);
    given.push(first);
    GoingRound {
        w,
        given,
        again,
        anchor,
        forks: [of_q, of_p],
    }
}

#[test]
fn a_round_of_many_runs_does_not_depend_on_more_manifests() {
    // `q` has an entry that is cut in a round of four runs and more.
    let cases = (3..8).flat_map(|runs| {
        let forks = if runs > 3 { 0..2 } else { 0..0 };
        [(runs, false, None), (runs, true, None)]
            .into_iter()
            .chain(forks.map(move |fork| (runs, false, Some(fork))))
    });
    for (runs, at_the_head, fork) in cases {
        let t = going_round(runs);
        let (w, mut given) = (t.w, t.given);
        if let Some(fork) = fork {
            given.insert(given.len() - 1, t.forks[fork].clone());
        }
        let mut v = view(&w);
        given.iter().for_each(|s| give(&mut v, &w, s));
        let waits = |s: &Signed| v.outcome(&s.entry_ref) == Some(EntryOutcome::Waiting);
        assert!(given.last().is_some_and(waits), "{runs}");
        assert_eq!(round_of(&v).len() as u64, runs);
        if at_the_head {
            v.reached_server_head();
        }
        let health = match (fork, at_the_head) {
            (Some(_), _) => SpaceHealth::IntegrityError(ErrorCode::LogFork),
            (_, true) => SpaceHealth::Withheld,
            _ => SpaceHealth::Ok,
        };
        assert_eq!(v.health(), health, "{runs} {fork:?}");
        stays_the_same_with_more_manifests(&mut v, &w);
        let applied = Some(EntryOutcome::Applied);
        assert_eq!(v.outcome(&t.again.entry_ref), applied);
        // The fork at the place of the anchor stays one.
        if at_the_head || fork == Some(1) {
            continue;
        }
        give(&mut v, &w, &t.anchor);
        assert_eq!(v.health(), SpaceHealth::Ok);
        for s in given
            .iter()
            .filter(|s| manifest_section(&s.entry).is_some())
        {
            assert_eq!(v.outcome(&s.entry_ref), applied);
        }
    }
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
