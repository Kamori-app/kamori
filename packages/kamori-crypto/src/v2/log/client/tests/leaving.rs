//! A device leaves by its own manifest, right past what the last checkpoint
//! covers, and a later manifest lets that closure go: the checkpoints and the
//! close of the generation after it hold (2a «Набор точки»).

use super::own::{Ow, applied, ch, closed, cpd, gen0, grind, gv, nm, ov, ow, pt, revoking};
use super::*;

#[cfg(feature = "log-server")]
mod cloud {
    use super::super::batch_random::Random;
    use super::super::honest::{Honest, hash, stops_no_device};
    use super::*;

    /// Two owners, an editor and a reader, each with one device.
    const O: usize = 0;
    const P: usize = 1;
    const M: usize = 2;
    const R: usize = 3;

    #[derive(Clone, Copy)]
    enum Step {
        Writes(usize),
        /// A checkpoint of `o` over every head.
        Point,
        /// The device closes its segment and takes itself out.
        Leaves(usize),
        /// It closes its segment and goes on in the next one.
        Reopens(usize),
        /// An owner makes itself an editor, in a new segment.
        StepsDown(usize),
        /// The last manifest is a seen head of this device's entry.
        Sees(usize),
        /// A manifest of the first lets go of so many closures.
        LetsGo(usize, usize),
        /// The device comes back, by `o`.
        Returns(usize),
    }
    use Step::*;

    impl Honest {
        fn takes(&mut self, step: Step) -> bool {
            match step {
                Writes(who) | Sees(who) => {
                    let at = self.manifest();
                    let epoch = self.section().key_epoch;
                    let mut draft = Draft::ordinary(hash(at), STREAM, vec![]).in_epoch(epoch);
                    draft.checkpoint_ref = self.points.last().map(|(p, _)| hash(p));
                    if matches!(step, Sees(_)) {
                        draft.seen_heads.push(at.entry_ref);
                    }
                    self.send(who, draft).is_some()
                }
                Point => self.point(&mut Random::new(1), O, true),
                Leaves(who) => {
                    let end = self.head(who).unwrap();
                    self.next(who, |m| {
                        closes(m, end);
                        for member in &mut m.members {
                            let device = end.chain.device_id;
                            member.devices.retain(|slot| slot.device_id != device);
                        }
                    })
                }
                Reopens(who) => {
                    let end = self.head(who).unwrap();
                    self.next(who, |m| closes(m, end))
                }
                StepsDown(who) => {
                    let end = self.head(who).unwrap();
                    self.next(who, |m| {
                        closes(m, end);
                        let mut members = m.members.iter_mut();
                        let me = members.find(|m| m.devices[0].device_id == end.chain.device_id);
                        me.unwrap().sources[0].role = Role::Editor;
                    })
                }
                LetsGo(who, n) => self.next(who, |m| {
                    m.closed_chains.drain(..n);
                }),
                Returns(who) => self.back(O, who),
            }
        }
    }

    #[test]
    fn a_closure_let_go_stops_no_checkpoint() {
        let logs: [(&str, &[Step]); 11] = [
            ("its first entry", &[Point, Leaves(M), LetsGo(O, 1)]),
            (
                "it wrote before",
                &[Writes(M), Point, Leaves(M), LetsGo(O, 1)],
            ),
            (
                "three in a row",
                &[
                    Writes(P),
                    Writes(M),
                    Point,
                    Leaves(M),
                    Leaves(R),
                    Leaves(P),
                    LetsGo(O, 3),
                ],
            ),
            (
                "one by one",
                &[Point, Leaves(M), Leaves(R), LetsGo(O, 1), LetsGo(P, 1)],
            ),
            (
                "it lets its own old segment go",
                &[Writes(P), Point, Reopens(P), LetsGo(P, 1)],
            ),
            (
                "two segments of one device",
                &[
                    Point,
                    Reopens(P),
                    Reopens(P),
                    LetsGo(O, 1),
                    Point,
                    LetsGo(P, 1),
                ],
            ),
            (
                "an owner no more",
                &[Writes(P), Point, StepsDown(P), LetsGo(O, 1), Writes(P)],
            ),
            (
                "a seen head too",
                &[Writes(M), Point, Leaves(M), Sees(P), LetsGo(O, 1)],
            ),
            (
                "it comes back",
                &[Writes(M), Point, Leaves(M), LetsGo(O, 1), Returns(M)],
            ),
            (
                "it comes back and leaves again",
                &[
                    Point,
                    Leaves(M),
                    LetsGo(O, 1),
                    Returns(M),
                    Point,
                    Leaves(M),
                    LetsGo(O, 1),
                ],
            ),
            (
                "a checkpoint between",
                &[Point, Leaves(M), Point, LetsGo(O, 1)],
            ),
        ];
        for (name, steps) in logs {
            // A checkpoint after it, or the close at once.
            let after: [&[Step]; 2] = [&[Point, Writes(O), LetsGo(O, 0), Point], &[]];
            for after in after {
                let mut h = Honest::new(format!("{name}, {} more", after.len()));
                for (i, step) in steps.iter().chain(after).enumerate() {
                    assert!(h.takes(*step), "{name}: step {i}");
                }
                let r = &mut Random::new(1);
                let end = h.close(r);
                assert!(end.is_some(), "{name}");
                stops_no_device(&h, &end, r);
            }
        }
    }

    /// The closure of a leaving device may carry the proof of a fork at the
    /// very place of its manifest.
    #[test]
    fn a_leaving_with_a_fork_proof_stops_no_checkpoint() {
        let mut h = Honest::new("a fork".into());
        for step in [Writes(M), Point] {
            assert!(h.takes(step));
        }
        let end = h.head(M).unwrap();
        let g = h.w.genesis.entry_ref.entry_hash;
        // The server took neither.
        let forked = [0x9101, 0x9102].map(|op| h.w.log.sign(&h.w.m, 1, opd(g, op, vec![])));
        let mut draft = next_manifest(&h.w, h.manifest(), |m| {
            let [a, b] = &forked;
            m.closed_chains = vec![fork_closed(end.chain, end.position, end.entry_hash, a, b)];
            m.members[1].devices.clear();
        });
        draft.checkpoint_ref = h.points.last().map(|(p, _)| hash(p));
        let left = h.w.log.append(&h.w.m, 1, draft);
        let evidence = forked.each_ref().map(|s| (&s.body[..], &s.signature[..]));
        let one = [(&left.body[..], &left.signature[..])];
        let got = h
            .server
            .append(&one, &evidence, &[], &h.w.certs, &|_| Some(64));
        assert_eq!(got.answers, [Ok(left.entry_ref)]);
        h.all.push(left.clone());
        h.manifests.push(left);
        for step in [LetsGo(O, 1), Point] {
            assert!(h.takes(step));
        }
        assert!(h.close(&mut Random::new(1)).is_some());
        for rev in [false, true] {
            let mut v = view(&h.w);
            for s in &forked {
                v.ingest_evidence(&s.body, &s.signature, &h.w.certs)
                    .unwrap();
            }
            let mut order: Vec<&Signed> = h.all.iter().collect();
            if rev {
                order.reverse();
            }
            for s in order {
                give(&mut v, &h.w, s);
            }
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}

/// `draft`, over the checkpoint `point`.
fn over(point: &Signed, mut draft: Draft) -> Draft {
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    draft
}

/// `section` with the head `at` of its chain.
fn at_head(mut section: CpS, at: EntryRef) -> CpS {
    for head in &mut section.frontier {
        if head.chain == at.chain {
            *head = at;
        }
    }
    section
}

fn hash_of(s: &Signed) -> [u8; 32] {
    s.entry_ref.entry_hash
}

/// Every entry of `all` but `refused` applies, in the order given, in the
/// other one, and to a device that starts again after each entry.
fn all_apply(w: &Ow, all: &[&Signed], refused: &[&Signed]) {
    let holds = |v: &SpaceView, what: &str| {
        for (i, s) in all.iter().enumerate() {
            let fine = applied(v, s) != refused.iter().any(|r| r.entry_ref == s.entry_ref);
            assert!(fine, "{what}: entry {i} is {:?}", v.outcome(&s.entry_ref));
        }
        assert_eq!(v.health(), SpaceHealth::Ok, "{what}");
    };
    let mut other: Vec<&Signed> = all.to_vec();
    other.reverse();
    for order in [all, &other] {
        let mut v = ov(None, None);
        for (i, s) in order.iter().enumerate() {
            gv(&mut v, w, s);
            let mut again = ov(None, v.pins());
            for s in &order[..=i] {
                gv(&mut again, w, s);
            }
            v = again;
        }
        v.reached_server_head();
        holds(&v, "started again");
        let mut v = ov(None, None);
        for s in order {
            gv(&mut v, w, s);
        }
        v.reached_server_head();
        holds(&v, "at once");
    }
}

/// In the own store too: `c` leaves right past a checkpoint, `a` lets the
/// closure go and writes the next checkpoint; the same with `b` past that one,
/// which alone covers it, and `a` closes the generation.
#[test]
fn an_own_store_goes_on_after_a_closure_let_go() {
    let mut w = ow();
    let (g, cb, cc) = (w.g.clone(), ch(&w.b, 1), ch(&w.c, 1));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let two = [ch(&w.a, 1), cb];
    let point = pt(&w.log, &[two[0], two[1], cc], 1, None, &[&c1]);
    let k1 = w.log.append(&w.a, 1, cpd(hash_of(&g), point, None));
    let left = over(&k1, revoking(&g, cc, c1.entry_ref));
    let left = w.log.append(&w.c, 1, left);
    let next = over(&k1, nm(&left, |m| m.closed_chains.clear()));
    let next = w.log.append(&w.a, 1, next);
    let b1 = opd(hash_of(&next), 0x7002, vec![]);
    let b1 = w.log.append(&w.b, 1, over(&k1, b1));
    let point = pt(&w.log, &two, 2, Some(hash_of(&k1)), &[&c1, &b1]);
    let point = cpd(hash_of(&next), point, Some(hash_of(&k1)));
    let k2 = w.log.append(&w.a, 1, point);
    let left_too = over(&k2, revoking(&next, cb, b1.entry_ref));
    let left_too = w.log.append(&w.b, 1, left_too);
    let last = over(&k2, nm(&left_too, |m| m.closed_chains.clear()));
    let last = w.log.append(&w.a, 1, last);
    let point = pt(&w.log, &two[..1], 3, Some(hash_of(&k2)), &[&c1, &b1]);
    let point = cpd(hash_of(&last), point, Some(hash_of(&k2)));
    let k3 = w.log.append(&w.a, 1, point);
    let x = w.log.append(&w.a, 1, closed(hash_of(&last), &k3));
    let first = [&g, &c1, &k1, &left, &next, &b1, &k2];
    let all: Vec<&Signed> = first
        .into_iter()
        .chain([&left_too, &last, &k3, &x])
        .collect();
    all_apply(&w, &all, &[]);
    // Its pins keep the heads of the chains let go, as the cloud's do not:
    // here the last manifest does not hold them alone.
    let mut v = ov(None, None);
    all.iter().for_each(|s| gv(&mut v, &w, s));
    let heads = end(&mut v).unwrap().chain_heads;
    assert!(heads.contains(&left.entry_ref) && heads.contains(&left_too.entry_ref));
}

/// The checkpoint that covered the closure lost its level to one that does
/// not: the next one covers what was let go all the same, and is itself the
/// ground for letting go of the closure of `b`.
#[test]
fn a_closure_let_go_over_a_checkpoint_that_lost_is_covered() {
    // `c` leaves by itself or `a` takes it out, after the checkpoints or before.
    for (by_itself, before) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut w = ow();
        let (g, cc) = (w.g.clone(), ch(&w.c, 1));
        let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
        let two = [ch(&w.a, 1), ch(&w.b, 1)];
        let all = [two[0], two[1], cc];
        let out = revoking(&g, cc, c1.entry_ref);
        let by = if by_itself { &w.c } else { &w.a };
        let early = before.then(|| w.log.append(by, 1, out.clone()));
        let named = hash_of(early.as_ref().unwrap_or(&g));
        // The one of `b` has not `c1`.
        let of_b = at_head(pt(&w.log, &all, 1, None, &[]), gen0(&cc));
        let of_a = at_head(pt(&w.log, &all, 1, None, &[&c1]), c1.entry_ref);
        let wins = w.log.append(&w.b, 1, cpd(named, of_b, None));
        let loses = grind(&mut w.log, &w.a, 1, &cpd(named, of_a, None), |k| {
            hash_of(k) > hash_of(&wins)
        });
        let left = early.unwrap_or_else(|| w.log.append(by, 1, over(&loses, out)));
        let next = over(&loses, nm(&left, |m| m.closed_chains.clear()));
        let next = w.log.append(&w.a, 1, next);
        let point = pt(&w.log, &two, 2, Some(hash_of(&wins)), &[&c1]);
        let point = cpd(hash_of(&next), point, Some(hash_of(&wins)));
        let k2 = w.log.append(&w.a, 1, point);
        let out = over(&k2, revoking(&next, two[1], wins.entry_ref));
        let out = w.log.append(&w.a, 1, out);
        let last = over(&k2, nm(&out, |m| m.closed_chains.clear()));
        let last = w.log.append(&w.a, 1, last);
        let point = pt(&w.log, &two[..1], 3, Some(hash_of(&k2)), &[&c1]);
        let point = cpd(hash_of(&last), point, Some(hash_of(&k2)));
        let k3 = w.log.append(&w.a, 1, point);
        let x = w.log.append(&w.a, 1, closed(hash_of(&last), &k3));
        let first = [&g, &c1, &wins, &loses, &left, &next, &k2];
        let all: Vec<&Signed> = first.into_iter().chain([&out, &last, &k3, &x]).collect();
        all_apply(&w, &all, &[&loses]);
    }
}

/// A device leaves right past a checkpoint others went on from, under a
/// manifest that one does not name: the checkpoint stays what it was.
#[test]
fn a_leaving_newer_than_a_checkpoint_does_not_undo_it() {
    let mut w = ow();
    let (g, cc) = (w.g.clone(), ch(&w.c, 1));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let all = [ch(&w.a, 1), ch(&w.b, 1), cc];
    let point = pt(&w.log, &all, 1, None, &[&c1]);
    let k1 = w.log.append(&w.a, 1, cpd(hash_of(&g), point, None));
    let next = w.log.append(&w.a, 1, over(&k1, nm(&g, |_| {})));
    let left = over(&k1, revoking(&next, cc, c1.entry_ref));
    let left = w.log.append(&w.c, 1, left);
    let point = pt(&w.log, &all, 2, Some(hash_of(&k1)), &[&c1]);
    let point = at_head(point, c1.entry_ref);
    let point = cpd(hash_of(&left), point, Some(hash_of(&k1)));
    let k2 = w.log.append(&w.a, 1, point);
    let x = w.log.append(&w.a, 1, closed(hash_of(&left), &k2));
    all_apply(&w, &[&g, &c1, &k1, &next, &left, &k2, &x], &[]);
}

/// A device leaves at the level of a manifest others went on from, over an entry
/// their checkpoint has not, and wins the level: the checkpoint, which names the
/// other manifest, stays what it was.
#[test]
fn a_leaving_that_wins_its_level_does_not_undo_a_checkpoint() {
    let mut w = ow();
    let (g, cc) = (w.g.clone(), ch(&w.c, 1));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let b1 = w.log.append(&w.b, 1, opd(hash_of(&g), 0x7002, vec![]));
    let mut left = revoking(&g, cc, c1.entry_ref);
    left.seen_heads = vec![b1.entry_ref];
    let left = w.log.sign(&w.c, 1, left);
    let next = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |m| {
        hash_of(m) > hash_of(&left)
    });
    let all = [ch(&w.a, 1), ch(&w.b, 1), cc];
    let point = at_head(pt(&w.log, &all, 1, None, &[&c1]), gen0(&ch(&w.b, 1)));
    let k1 = w.log.append(&w.a, 1, cpd(hash_of(&next), point, None));
    let a1 = opd(hash_of(&next), 0x7003, vec![]);
    let a1 = w.log.append(&w.a, 1, over(&k1, a1));
    all_apply(&w, &[&g, &c1, &b1, &next, &k1, &a1, &left], &[]);
}

/// A revoked device answers with a manifest of its own at the very place of its
/// revocation, over an entry the checkpoint has not, or that nobody has. It
/// loses its level, and no checkpoint of the main branch covers it.
#[test]
fn a_revoked_devices_late_leaving_undoes_no_checkpoint() {
    for unknown in [false, true] {
        let mut w = ow();
        let (g, cc) = (w.g.clone(), ch(&w.c, 1));
        let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
        let b1 = w.log.append(&w.b, 1, opd(hash_of(&g), 0x7002, vec![]));
        let mut late = revoking(&g, cc, c1.entry_ref);
        let nobody = EntryRef {
            position: 9,
            entry_hash: [0x99; 32],
            ..b1.entry_ref
        };
        late.seen_heads = vec![if unknown { nobody } else { b1.entry_ref }];
        let late = w.log.sign(&w.c, 1, late);
        let out = revoking(&g, cc, c1.entry_ref);
        let out = grind(&mut w.log, &w.a, 1, &out, |m| hash_of(m) < hash_of(&late));
        let all = [ch(&w.a, 1), ch(&w.b, 1), cc];
        let point = at_head(pt(&w.log, &all, 1, None, &[&c1]), gen0(&ch(&w.b, 1)));
        let point = cpd(hash_of(&out), point, None);
        let k1 = w.log.append(&w.a, 1, point);
        let next = over(&k1, nm(&out, |m| m.closed_chains.clear()));
        let next = w.log.append(&w.a, 1, next);
        let a1 = opd(hash_of(&next), 0x7003, vec![]);
        let a1 = w.log.append(&w.a, 1, over(&k1, a1));
        let entries = [&g, &c1, &b1, &out, &k1, &next, &a1];
        for rev in [false, true] {
            let mut v = ov(None, None);
            let mut order: Vec<&Signed> = entries.into_iter().chain([&late]).collect();
            if rev {
                order.reverse();
            }
            for s in order {
                gv(&mut v, &w, s);
            }
            for s in entries {
                assert!(applied(&v, s), "{:?}", v.outcome(&s.entry_ref));
            }
        }
    }
}

/// A checkpoint whose frontier is below the place `c` left at is not causally
/// closed: it is no ground for letting another closure go.
#[test]
fn a_checkpoint_below_a_leaving_lets_no_other_closure_go() {
    for whole in [false, true] {
        let mut w = ow();
        let (g, cb, cc) = (w.g.clone(), ch(&w.b, 1), ch(&w.c, 1));
        let b1 = w.log.append(&w.b, 1, opd(hash_of(&g), 0x7001, vec![]));
        let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7002, vec![]));
        let left = w.log.append(&w.c, 1, revoking(&g, cc, c1.entry_ref));
        let out = w.log.append(&w.a, 1, revoking(&left, cb, b1.entry_ref));
        let chains = [ch(&w.a, 1), cb, cc];
        let point = if whole {
            at_head(pt(&w.log, &chains, 1, None, &[&b1, &c1]), c1.entry_ref)
        } else {
            at_head(pt(&w.log, &chains, 1, None, &[&b1]), gen0(&cc))
        };
        let k = w.log.append(&w.a, 1, cpd(hash_of(&out), point, None));
        let next = nm(&out, |m| m.closed_chains.retain(|c| c.chain != cb));
        let next = w.log.append(&w.a, 1, over(&k, next));
        let all = [&g, &b1, &c1, &left, &out, &k, &next];
        let refused = [&k, &next];
        all_apply(&w, &all, if whole { &[] } else { &refused });
    }
}

/// A manifest that lost closes the segment of `c` below the place `c` left at:
/// no checkpoint can cover the leaving, and none is asked to.
#[test]
fn a_leaving_past_a_lower_closure_is_not_asked_for() {
    let mut w = ow();
    let (g, cc) = (w.g.clone(), ch(&w.c, 1));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let c2 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7002, vec![]));
    let left = w.log.append(&w.c, 1, revoking(&g, cc, c2.entry_ref));
    // `b` saw only `c1`.
    let lower = grind(&mut w.log, &w.b, 1, &revoking(&g, cc, c1.entry_ref), |m| {
        hash_of(m) > hash_of(&left)
    });
    let a1 = w.log.append(&w.a, 1, opd(hash_of(&left), 0x7003, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), cc];
    let point = at_head(pt(&w.log, &chains, 1, None, &[&c1, &a1]), c1.entry_ref);
    let k = w.log.append(&w.a, 1, cpd(hash_of(&left), point, None));
    all_apply(&w, &[&g, &c1, &c2, &left, &lower, &a1, &k], &[&c2]);
}

/// `c` closes its segment on a branch that loses, and goes on in the next one:
/// `more` times over, each time with `between` entries before it. `b` writes
/// under the last of these manifests, and `a`, whose branch wins, closes the
/// generation: the close takes nothing of the checkpoint's set away.
#[test]
fn a_close_keeps_the_manifests_of_a_losing_branch_its_set_names() {
    for (more, between) in [(0, 0), (1, 0), (1, 1), (2, 1)] {
        let mut w = ow();
        let (g, cc) = (w.g.clone(), ch(&w.c, 1));
        let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
        let of_b = w.log.append(&w.b, 1, nm(&g, |_| {}));
        let left = nm(&of_b, |m| closes(m, c1.entry_ref));
        let mut left = vec![w.log.append(&w.c, 1, left)];
        // Written in segments that only the losing branch opened.
        let mut lost = vec![];
        for n in 0..more {
            let last = left[n].clone();
            let segment = ch(&w.c, 3 + n as u64);
            let mut end = gen0(&segment);
            for _ in 0..between {
                let op = opd(hash_of(&last), 0x7010 + n as u128, vec![]);
                lost.push(w.log.append(&w.c, segment.chain_segment, op));
                end = lost.last().unwrap().entry_ref;
            }
            let next = nm(&last, |m| closes(m, end));
            left.push(w.log.append(&w.c, segment.chain_segment, next));
        }
        let b1 = opd(hash_of(left.last().unwrap()), 0x7002, vec![]);
        let b1 = w.log.append(&w.b, 1, b1);
        // `a` was away and wins the level; its next manifest has the closure.
        let wins = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |m| {
            hash_of(m) < hash_of(&of_b)
        });
        let out = w.log.append(&w.a, 1, revoking(&wins, cc, c1.entry_ref));
        let chains = [ch(&w.a, 1), ch(&w.b, 1), cc];
        let point = at_head(pt(&w.log, &chains, 1, None, &[&c1, &b1]), c1.entry_ref);
        let k = w.log.append(&w.a, 1, cpd(hash_of(&out), point, None));
        let x = w.log.append(&w.a, 1, closed(hash_of(&out), &k));
        let mut all = vec![&g, &c1, &of_b];
        all.extend(&left);
        all.extend(&lost);
        all.extend([&b1, &wins, &out, &k, &x]);
        let refused: Vec<&Signed> = lost.iter().collect();
        all_apply(&w, &all, &refused);
    }
}

/// `a` takes `c` out below a manifest of `c`, at its level: that manifest stays a
/// candidate, though no frontier reaches it. The checkpoint names it, or only an
/// entry of its set does, on the main branch or beside it, and the close takes
/// away neither the manifest nor what stands under it.
#[test]
fn a_close_keeps_a_manifest_past_a_closure_of_its_level() {
    for (on_main, by_an_entry) in [(true, false), (true, true), (false, true)] {
        let mut w = ow();
        let (g, cc) = (w.g.clone(), ch(&w.c, 1));
        let of_c = w.log.append(&w.c, 1, nm(&g, |_| {}));
        let out = grind(&mut w.log, &w.a, 1, &revoking(&g, cc, gen0(&cc)), |m| {
            (hash_of(&of_c) < hash_of(m)) == on_main
        });
        let named = if on_main { &of_c } else { &out };
        let b1 = opd(hash_of(&of_c), 0x7001, vec![]);
        let b1 = by_an_entry.then(|| w.log.append(&w.b, 1, b1));
        let set: Vec<&Signed> = b1.iter().collect();
        let chains = [ch(&w.a, 1), ch(&w.b, 1), cc];
        let point = at_head(pt(&w.log, &chains, 1, None, &set), gen0(&cc));
        let k = w.log.append(&w.a, 1, cpd(hash_of(named), point, None));
        let x = w.log.append(&w.a, 1, closed(hash_of(named), &k));
        let mut all = vec![&g, &of_c, &out];
        all.extend(&b1);
        all.extend([&k, &x]);
        all_apply(&w, &all, &[]);
    }
}

/// `b` had not seen the close and went on under a manifest of its own: no entry
/// of the checkpoint's set names it, and the close cuts it with what stands
/// under it.
#[test]
fn a_close_cuts_a_manifest_that_only_later_entries_name() {
    let mut w = ow();
    let g = w.g.clone();
    let b1 = w.log.append(&w.b, 1, opd(hash_of(&g), 0x7001, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let point = pt(&w.log, &chains, 1, None, &[&b1]);
    let k = w.log.append(&w.a, 1, cpd(hash_of(&g), point, None));
    let x = w.log.append(&w.a, 1, closed(hash_of(&g), &k));
    let late = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let b2 = w.log.append(&w.b, 1, opd(hash_of(&late), 0x7002, vec![]));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&late), 0x7003, vec![]));
    let all = [&g, &b1, &k, &x, &late, &b2, &c1];
    all_apply(&w, &all, &[&late, &b2, &c1]);
}

/// `c` had not seen the close and moved to its next segment, right past the
/// frontier or after one more entry; the manifest it moved by may lose its level.
/// All it wrote past the frontier goes back to its queue, what stands in the
/// segment that only the cut manifest opened too.
#[test]
fn what_a_device_wrote_in_a_segment_a_close_cut_goes_back_to_its_queue() {
    for (more, beaten) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut w = ow();
        let g = w.g.clone();
        let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
        let next = beaten.then(|| w.log.append(&w.a, 1, nm(&g, |_| {})));
        let named = hash_of(next.as_ref().unwrap_or(&g));
        let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
        let point = pt(&w.log, &chains, 1, None, &[&c1]);
        let k = w.log.append(&w.a, 1, cpd(named, point, None));
        let x = w.log.append(&w.a, 1, closed(named, &k));
        let c2 = more.then(|| w.log.append(&w.c, 1, opd(hash_of(&g), 0x7002, vec![])));
        let end = c2.as_ref().unwrap_or(&c1).entry_ref;
        let moved = grind(&mut w.log, &w.c, 1, &nm(&g, |m| closes(m, end)), |m| {
            !beaten || hash_of(m) > named
        });
        let c3 = w.log.append(&w.c, 2, opd(hash_of(&moved), 0x7003, vec![]));
        let kept: Vec<&Signed> = [&g, &c1].into_iter().chain(&next).chain([&k, &x]).collect();
        let back: Vec<&Signed> = c2.iter().chain([&moved, &c3]).collect();
        let mut order: Vec<&Signed> = kept.iter().chain(&back).copied().collect();
        for _ in 0..2 {
            let mut v = ov(Some(w.c.device_id()), None);
            for s in &order {
                gv(&mut v, &w, s);
            }
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert!(kept.iter().all(|s| applied(&v, s)));
            for (i, s) in back.iter().enumerate() {
                let outcome = v.outcome(&s.entry_ref);
                let returned = Some(EntryOutcome::ReturnedToQueue);
                assert_eq!(outcome, returned, "{more} {beaten}: entry {i}");
            }
            order.reverse();
        }
    }
}

/// `a` signs the checkpoint, reads a newer manifest of `b` and closes under that
/// one, as `check_draft_close` asks: the manifest is past the frontier, on top of
/// the checkpoint's or beside it, and the close keeps what it names itself.
#[test]
fn a_close_keeps_the_newer_manifest_it_names() {
    for beside in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let b1 = w.log.append(&w.b, 1, opd(hash_of(&g), 0x7001, vec![]));
        let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
        let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
        let point = pt(&w.log, &chains, 1, None, &[&b1]);
        let k = w.log.append(&w.a, 1, cpd(hash_of(&m2), point, None));
        // `b` has not seen the checkpoint.
        let on = if beside { &g } else { &m2 };
        let late = grind(&mut w.log, &w.b, 1, &nm(on, |_| {}), |m| {
            hash_of(m) < hash_of(&m2)
        });
        let mut v = ov(Some(w.a.device_id()), None);
        for s in [&g, &b1, &m2, &k, &late] {
            gv(&mut v, &w, s);
        }
        v.reached_server_head();
        let x = w.log.append(&w.a, 1, closed(hash_of(&late), &k));
        assert_eq!(v.check_draft_close(&x.entry), Ok(()));
        all_apply(&w, &[&g, &b1, &m2, &k, &late, &x], &[]);
    }
}

/// `a` signs the checkpoint under a manifest of `c` past a closure, reads a newer
/// one of another branch and closes under that: the first is held by the
/// checkpoint alone, and the close keeps both.
#[test]
fn a_close_keeps_the_manifest_only_its_checkpoint_names() {
    let mut w = ow();
    let (g, cc) = (w.g.clone(), ch(&w.c, 1));
    let of_c = w.log.append(&w.c, 1, nm(&g, |_| {}));
    let out = grind(&mut w.log, &w.a, 1, &revoking(&g, cc, gen0(&cc)), |m| {
        hash_of(m) > hash_of(&of_c)
    });
    let chains = [ch(&w.a, 1), ch(&w.b, 1), cc];
    let point = at_head(pt(&w.log, &chains, 1, None, &[]), gen0(&cc));
    let k = w.log.append(&w.a, 1, cpd(hash_of(&of_c), point, None));
    let late = grind(&mut w.log, &w.b, 1, &nm(&g, |_| {}), |m| {
        hash_of(m) < hash_of(&of_c)
    });
    let x = w.log.append(&w.a, 1, closed(hash_of(&late), &k));
    all_apply(&w, &[&g, &of_c, &out, &k, &late, &x], &[]);
}

/// `c` moved to its next segment by a manifest that lost its level, and others
/// saw that: it is a seen head of an entry of the set, of the checkpoint or of
/// the close. None of them stands on it, so the close cuts it.
#[test]
fn a_close_cuts_a_manifest_that_is_only_seen() {
    for by in 0..3 {
        let mut w = ow();
        let g = w.g.clone();
        let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
        let moved = nm(&g, |m| closes(m, c1.entry_ref));
        let moved = w.log.append(&w.c, 1, moved);
        let wins = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |m| {
            hash_of(m) < hash_of(&moved)
        });
        let sees = |n: usize, mut draft: Draft| {
            draft.seen_heads = (n == by).then_some(moved.entry_ref).into_iter().collect();
            draft
        };
        let b1 = sees(0, opd(hash_of(&wins), 0x7002, vec![]));
        let b1 = w.log.append(&w.b, 1, b1);
        let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
        let point = at_head(pt(&w.log, &chains, 1, None, &[&c1, &b1]), c1.entry_ref);
        let k = sees(1, cpd(hash_of(&wins), point, None));
        let k = w.log.append(&w.a, 1, k);
        let x = w.log.append(&w.a, 1, sees(2, closed(hash_of(&wins), &k)));
        let before = [&g, &c1, &moved, &wins, &b1, &k];
        all_apply(&w, &before, &[]);
        let all: Vec<&Signed> = before.into_iter().chain([&x]).collect();
        all_apply(&w, &all, &[&moved]);
    }
}

/// The outcome of `s` in the store of `c`, both ways round.
fn to_c(w: &Ow, all: &[&Signed], s: &Signed) -> [Option<EntryOutcome>; 2] {
    [false, true].map(|rev| {
        let mut order = all.to_vec();
        if rev {
            order.reverse();
        }
        let mut v = ov(Some(w.c.device_id()), None);
        for s in order {
            gv(&mut v, w, s);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        v.outcome(&s.entry_ref)
    })
}

/// `c` moved to its next segment by the manifest the close names. A manifest `b`
/// wrote without seeing the close would win the level, but the close cuts it:
/// what `c` wrote in the new segment goes back to its queue all the same.
#[test]
fn a_manifest_the_close_cuts_keeps_no_entry_from_the_queue() {
    let mut w = ow();
    let g = w.g.clone();
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let point = pt(&w.log, &chains, 1, None, &[&c1]);
    let k = w.log.append(&w.a, 1, cpd(hash_of(&g), point, None));
    let moved = nm(&g, |m| closes(m, c1.entry_ref));
    let moved = w.log.append(&w.c, 1, moved);
    let x = w.log.append(&w.a, 1, closed(hash_of(&moved), &k));
    let c2 = w.log.append(&w.c, 2, opd(hash_of(&moved), 0x7002, vec![]));
    let late = grind(&mut w.log, &w.b, 1, &nm(&g, |_| {}), |m| {
        hash_of(m) < hash_of(&moved)
    });
    let all = [&g, &c1, &k, &moved, &x, &c2, &late];
    let returned = Some(EntryOutcome::ReturnedToQueue);
    assert_eq!(to_c(&w, &all, &c2), [returned; 2]);
}

/// `c` wrote on a branch that lost, then on the main one, in the same segment,
/// and `a` takes it out past both: the second entry stands behind the first,
/// which nobody admits, and goes back to the queue with it.
#[test]
fn an_entry_behind_one_of_a_losing_branch_goes_back_to_the_queue() {
    let mut w = ow();
    let g = w.g.clone();
    let l2 = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let l3 = w.log.append(&w.b, 1, nm(&l2, |_| {}));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&l3), 0x7001, vec![]));
    let m2 = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |m| {
        hash_of(m) < hash_of(&l2)
    });
    let c2 = w.log.append(&w.c, 1, opd(hash_of(&m2), 0x7002, vec![]));
    let out = revoking(&m2, ch(&w.c, 1), c2.entry_ref);
    let out = w.log.append(&w.a, 1, out);
    let all = [&g, &l2, &l3, &c1, &m2, &c2, &out];
    let returned = Some(EntryOutcome::ReturnedToQueue);
    for s in [&c1, &c2] {
        assert_eq!(to_c(&w, &all, s), [returned; 2]);
    }
}

/// A file of `c` has not come, so its checkpoint waits. A larger one of `b` lost
/// to `a`'s, and `b` wrote a manifest behind it. The close `a` signs under that
/// manifest cuts the checkpoint of `c`: `b`'s does not wait for it any more.
#[test]
fn a_checkpoint_the_close_cuts_holds_no_sibling_back() {
    let mut w = ow();
    let g = w.g.clone();
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let point = cpd(hash_of(&g), pt(&w.log, &chains, 1, None, &[]), None);
    let mut of_c = w.log.clone();
    of_c.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let waits = of_c.append(&w.c, 1, point.clone());
    let wins = w.log.append(&w.a, 1, point.clone());
    let lost = grind(&mut w.log, &w.b, 1, &point, |p| {
        hash_of(p) > hash_of(&waits).max(hash_of(&wins))
    });
    let on = over(&wins, nm(&g, |m| closes(m, lost.entry_ref)));
    let on = w.log.append(&w.b, 1, on);
    let chains = [chains[0], chains[1], ch(&w.b, 2), chains[2]];
    let point = pt(&w.log, &chains, 2, Some(hash_of(&wins)), &[]);
    let point = at_head(point, lost.entry_ref);
    let point = cpd(hash_of(&on), point, Some(hash_of(&wins)));
    let k = w.log.append(&w.a, 1, point);
    let x = w.log.append(&w.a, 1, closed(hash_of(&on), &k));
    let all = [&g, &waits, &wins, &lost, &on, &k, &x];
    all_apply(&w, &all, &[&waits, &lost]);
}

/// The same one level above the checkpoint of the close, which holds only its
/// own: `b` and `c` signed theirs on top of it, before they read the close.
#[test]
fn a_checkpoint_the_close_cuts_above_its_own_holds_no_sibling_back() {
    let mut w = ow();
    let g = w.g.clone();
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let point = cpd(hash_of(&g), pt(&w.log, &chains, 1, None, &[]), None);
    let k = w.log.append(&w.a, 1, point);
    let hk = Some(hash_of(&k));
    let point = cpd(hash_of(&g), pt(&w.log, &chains, 2, hk, &[]), hk);
    let mut of_c = w.log.clone();
    of_c.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let waits = of_c.append(&w.c, 1, point.clone());
    let lost = grind(&mut w.log, &w.b, 1, &point, |p| {
        hash_of(p) > hash_of(&waits)
    });
    let on = w.log.append(&w.b, 1, over(&k, nm(&g, |_| {})));
    let x = w.log.append(&w.a, 1, closed(hash_of(&on), &k));
    let all = [&g, &k, &waits, &lost, &on, &x];
    all_apply(&w, &all, &[&waits, &lost]);
}

/// A closure made the first checkpoint of `a` unused, so it signed another one
/// of the same level behind it and closed the generation. `b` had not seen that
/// and signs one of that level too, before the first by its hash: the close holds
/// all the same.
#[test]
fn a_late_checkpoint_undoes_no_close() {
    let mut w = ow();
    let (g, cc) = (w.g.clone(), ch(&w.c, 1));
    let c1 = w.log.append(&w.c, 1, opd(hash_of(&g), 0x7001, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), cc];
    let point = pt(&w.log, &chains, 1, None, &[&c1]);
    let first = w.log.append(&w.a, 1, cpd(hash_of(&g), point, None));
    let out = w.log.append(&w.b, 1, revoking(&g, cc, gen0(&cc)));
    let point = at_head(pt(&w.log, &chains, 1, None, &[]), gen0(&cc));
    let point = cpd(hash_of(&out), point, None);
    let k = w.log.append(&w.a, 1, point.clone());
    let x = w.log.append(&w.a, 1, closed(hash_of(&out), &k));
    let late = grind(&mut w.log, &w.b, 1, &point, |p| {
        hash_of(p) < hash_of(&first)
    });
    let all = [&g, &c1, &first, &out, &k, &x, &late];
    all_apply(&w, &all[..6], &[&c1, &first]);
    all_apply(&w, &all, &[&c1, &first, &late]);
}
