//! The last checkpoint of a cloud generation and its close are under the last
//! manifest: the server takes both in one step, under the current one (2b
//! «Закрытие»).

use super::batch::{give_batch, parts};
use super::withheld::orders;
use super::*;

const STALE: SpaceHealth = SpaceHealth::IntegrityError(ErrorCode::ManifestStale);
const MISMATCH: SpaceHealth = SpaceHealth::IntegrityError(ErrorCode::CheckpointMismatch);

/// A manifest `m2` of `p` over the genesis; then `o` signs the last
/// checkpoint `k`, over `m2`, and the close `x`, each under `m2` or not.
struct Ended {
    w: World,
    m2: Signed,
    k: Signed,
    x: Signed,
    /// A genesis of the next generation by the rules of `seq 1`.
    next: Signed,
}

fn ended(rotates: bool, k_under_new: bool, x_under_new: bool) -> Ended {
    let mut w = world();
    let g = w.genesis.clone();
    let draft = next_manifest(&w, &g, |m| {
        if rotates {
            set_epoch(&SPACE, m, 2);
        }
    });
    let m2 = w.log.append(&w.p, 1, draft);
    let at = |new: bool| if new { &m2 } else { &g };
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let k = under(at(k_under_new), entry::KIND_CHECKPOINT, section);
    let k = w.log.append(&w.o, 1, k);
    let x = close_of(at(x_under_new), &k);
    let x = w.log.append(&w.o, 1, x);
    let next = cloud_genesis_of(&g, &x, &w.o, 0x7841);
    Ended { w, m2, k, x, next }
}

/// The view of `p` from `pins` after `list`, one by one or as one batch, with
/// `next` given to it.
fn read(w: &World, pins: Option<Pins>, next: &Signed, list: &[&Signed], batch: bool) -> SpaceView {
    let mut v = sv(w, Profile::Cloud, Some(w.p.device_id()), pins);
    v.ingest_next_genesis(&next.body, &next.signature, &w.certs)
        .unwrap();
    if batch {
        give_batch(&mut v, &w.certs, &parts(list));
    } else {
        list.iter().for_each(|s| give(&mut v, w, s));
    }
    v
}

/// What every order of `list` gives, one by one and in a batch, before the
/// server's head and at it; each time from the pins of another place on the
/// way.
fn in_every_order(w: &World, next: &Signed, list: &[&Signed], check: impl Fn(&SpaceView)) {
    for (n, order) in orders(list).iter().enumerate() {
        for batch in [false, true] {
            let cut = (n + usize::from(batch)) % (order.len() + 1);
            let pins = end(&mut read(w, None, next, &order[..cut], batch));
            let mut v = read(w, pins, next, order, batch);
            check(&v);
            v.reached_server_head();
            check(&v);
        }
    }
}

#[test]
fn a_checkpoint_or_a_close_under_an_older_manifest_is_an_integrity_error() {
    for rotates in [false, true] {
        for (k_new, x_new) in [(false, false), (false, true), (true, false)] {
            let c = ended(rotates, k_new, x_new);
            let g = c.w.genesis.clone();
            in_every_order(&c.w, &c.next, &[&g, &c.m2, &c.k, &c.x], |v| {
                let what = format!("rotates {rotates}, K {k_new}, X {x_new}");
                assert_eq!(v.health(), STALE, "{what}");
                assert_eq!(v.write_gate(), WriteGate::SpaceStopped, "{what}");
                assert_eq!(v.next_genesis(), None, "{what}");
                assert_ne!(v.outcome(&c.x.entry_ref), Some(EntryOutcome::Applied));
                assert!(!v.last_good.iter().any(|p| p.generation_close.is_some()));
            });
        }
        let c = ended(rotates, true, true);
        let g = c.w.genesis.clone();
        in_every_order(&c.w, &c.next, &[&g, &c.m2, &c.k, &c.x], |v| {
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(v.next_genesis(), Some(c.next.entry_ref.entry_hash));
        });
    }
}

/// The space goes on once an owner takes out the device that signed them: its
/// chain ends at the last entry the rules take, the checkpoint only when that
/// is under the last manifest.
#[test]
fn a_close_under_an_older_manifest_goes_with_its_author() {
    for (k_new, x_new) in [(false, false), (false, true), (true, false)] {
        let mut c = ended(true, k_new, x_new);
        let g = c.w.genesis.clone();
        let what = format!("K {k_new}, X {x_new}");
        let mut v = sv(&c.w, Profile::Cloud, Some(c.w.p.device_id()), None);
        for s in [&g, &c.m2, &c.k, &c.x] {
            give(&mut v, &c.w, s);
        }
        v.reached_server_head();
        let stop = v.stop().unwrap();
        assert_eq!(stop.causes, [StopCause::HistoryInvalid], "{what}");
        assert_eq!(
            stop.offers,
            [StopAction::RemoveAccess { own_only: false }],
            "{what}"
        );
        let last = if k_new { &c.k } else { &g };
        let out = next_manifest(&c.w, &c.m2, |m| {
            closes(m, last.entry_ref);
            m.members.remove(0);
        });
        let out = c.w.log.append(&c.w.p, 1, out);
        in_every_order(&c.w, &c.next, &[&g, &c.m2, &c.k, &c.x, &out], |v| {
            assert_eq!(v.health(), SpaceHealth::Ok, "{what}");
            assert_eq!(v.outcome(&out.entry_ref), Some(EntryOutcome::Applied));
            let kept = v.outcome(&c.k.entry_ref) == Some(EntryOutcome::Applied);
            assert_eq!(kept, k_new, "{what}");
            assert_eq!(v.next_genesis(), None, "{what}");
        });
    }
}

/// A manifest the last checkpoint does not cover, before the two or after them:
/// the server had taken everything it holds.
#[test]
fn a_manifest_beside_the_last_checkpoint_is_an_integrity_error() {
    let mut w = world();
    let g = w.genesis.clone();
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let k = under(&g, entry::KIND_CHECKPOINT, section);
    let k = w.log.append(&w.o, 1, k);
    let x = w.log.append(&w.o, 1, close_of(&g, &k));
    let next = cloud_genesis_of(&g, &x, &w.o, 0x7841);
    let late = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
    let late = w.log.append(&w.p, 1, late);
    in_every_order(&w, &next, &[&g, &late, &k, &x], |v| {
        assert_eq!(v.health(), MISMATCH);
    });
}

/// Two manifests of one level, at one place or in two chains, and the two
/// under either: an error whatever comes first. Which code it has at one place
/// depends on the entry that took it (2a «Развилка»).
#[test]
fn a_fork_of_manifests_under_a_close_is_an_integrity_error() {
    for (same_place, under_rival) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut w = world();
        let g = w.genesis.clone();
        let m2 = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
        let mut rival = next_manifest(&w, &g, |_| {});
        rival.op_id = Some(Uuid::from_u128(0x7851));
        let rival = if same_place {
            w.log.sign(&w.p, 1, rival)
        } else {
            w.log.append(&w.o, 1, rival)
        };
        let m2 = w.log.append(&w.p, 1, m2);
        let at = if under_rival { &rival } else { &m2 };
        let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
        let k = under(at, entry::KIND_CHECKPOINT, section);
        let k = w.log.append(&w.o, 1, k);
        let x = w.log.append(&w.o, 1, close_of(at, &k));
        let next = cloud_genesis_of(&g, &x, &w.o, 0x7841);
        in_every_order(&w, &next, &[&g, &m2, &rival, &k, &x], |v| {
            let what = format!("one place {same_place}, under the rival {under_rival}");
            let error = matches!(v.health(), SpaceHealth::IntegrityError(_));
            assert!(error, "{what}: {:?}", v.health());
            if !same_place {
                assert_eq!((v.health(), v.next_genesis()), (STALE, None), "{what}");
            }
        });
    }
}

/// A checkpoint names the last manifest of its set, the last one of the
/// generation or not: the server takes it only under the current one.
#[test]
fn a_checkpoint_under_an_older_manifest_than_its_set_is_an_integrity_error() {
    for (n, what) in [
        "over the manifest",
        "over an entry of another under it",
        "over its author's own entry under it",
        "after a checkpoint of another under it",
        "after a checkpoint of its author under it",
    ]
    .into_iter()
    .enumerate()
    {
        let mut w = world();
        let g = w.genesis.clone();
        let m2 = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
        let m2 = w.log.append(&w.p, 1, m2);
        let op = opd(m2.entry_ref.entry_hash, 0x7861, vec![]).in_epoch(2);
        let before = Section::Checkpoint(point_over(&w, 1, None, &[]));
        let before = under(&m2, entry::KIND_CHECKPOINT, before);
        let between = match n {
            0 => None,
            1 => Some(w.log.append(&w.m, 1, op)),
            2 => Some(w.log.append(&w.o, 1, op)),
            3 => Some(w.log.append(&w.p, 1, before)),
            _ => Some(w.log.append(&w.o, 1, before)),
        };
        let prev = between.as_ref().filter(|_| n > 2);
        let prev = prev.map(|k| k.entry_ref.entry_hash);
        let ops: Vec<&Signed> = between.iter().filter(|_| n < 3).collect();
        let section = point_over(&w, 1 + u64::from(n > 2), prev, &ops);
        let mut k = under(&g, entry::KIND_CHECKPOINT, Section::Checkpoint(section));
        k.checkpoint_ref = prev;
        let k = w.log.append(&w.o, 1, k);
        let next = cloud_genesis_of(&g, &k, &w.o, 0x7841);
        let mut list = vec![&g, &m2];
        list.extend(&between);
        list.push(&k);
        let remove = StopAction::RemoveAccess { own_only: false };
        in_every_order(&w, &next, &list, |v| {
            assert_eq!(v.health(), STALE, "{what}");
            assert_ne!(v.outcome(&k.entry_ref), Some(EntryOutcome::Applied));
            assert_eq!(v.stop().unwrap().offers, [remove], "{what}");
        });
    }
}

/// The manifest took an editor out below its entry, and an owner counts that
/// entry in a checkpoint under the manifest before: whichever chain is read
/// first, the checkpoint is the error, and not the manifest. Its author goes,
/// and the next checkpoint stands on the set the manifest left.
#[test]
fn a_checkpoint_under_an_older_manifest_counts_nothing_the_later_one_cut() {
    for (out, by) in [(0, 3), (3, 0)] {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let start = w.log.head(&chain_of(&w.m));
        let op = w.log.append(&w.m, 1, opd(mh, 0x7871, vec![]));
        let signers = [&w.o, &w.m, &w.r, &w.p];
        let m2 = next_manifest(&w, &g, |m| {
            closes(m, start);
            m.members.remove(1);
        });
        let m2 = w.log.append(signers[by], 1, m2);
        let last = w.log.head(&chain_of(signers[out]));
        let section = Section::Checkpoint(point_over(&w, 1, None, &[&op]));
        let k = under(&g, entry::KIND_CHECKPOINT, section);
        let k = w.log.append(signers[out], 1, k);
        let next = cloud_genesis_of(&g, &k, &w.o, 0x7841);
        in_every_order(&w, &next, &[&g, &op, &m2, &k], |v| {
            assert_eq!(v.health(), STALE, "{out} signs");
            assert_ne!(v.outcome(&k.entry_ref), Some(EntryOutcome::Applied));
            // `p` reads: past its own refused checkpoint it signs nothing.
            assert_eq!(v.stop().unwrap().offers.is_empty(), out == 3);
        });
        let m3 = next_manifest(&w, &m2, |m| {
            closes(m, last);
            m.members.remove([0, 0, 0, 2][out]);
        });
        let m3 = w.log.append(signers[by], 1, m3);
        let mut section = point_over(&w, 1, None, &[]);
        for r in &mut section.frontier {
            for end in [start, last] {
                if r.chain == end.chain {
                    *r = end;
                }
            }
        }
        let honest = under(&m3, entry::KIND_CHECKPOINT, Section::Checkpoint(section));
        let honest = w.log.append(signers[by], 1, honest);
        let list = [&g, &op, &m2, &k, &m3, &honest];
        for (n, order) in orders(&list).iter().enumerate().filter(|(n, _)| n % 5 == 0) {
            let mut v = read(&w, None, &next, order, n % 2 == 0);
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok, "{out} signs");
            assert_eq!(v.outcome(&honest.entry_ref), Some(EntryOutcome::Applied));
        }
    }
}

/// The server refused a checkpoint under the manifest before, its author signed
/// it again under the current one, and the server shows both. The fork is
/// closed below them: the first never counted, so it is no history to cut.
/// The server that took the second does not take this closure.
#[test]
fn a_fork_with_a_refused_checkpoint_can_be_closed() {
    let mut w = world();
    let g = w.genesis.clone();
    let m2 = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
    let m2 = w.log.append(&w.p, 1, m2);
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let refused = under(&g, entry::KIND_CHECKPOINT, section.clone());
    let refused = w.log.sign(&w.o, 1, refused);
    let k = under(&m2, entry::KIND_CHECKPOINT, section);
    let k = w.log.append(&w.o, 1, k);
    let next = cloud_genesis_of(&g, &k, &w.o, 0x7841);
    let start = g.entry_ref;
    let out = next_manifest(&w, &m2, |m| {
        closes(m, start);
        let hash = start.entry_hash;
        m.closed_chains = vec![fork_closed(start.chain, 1, hash, &refused, &k)];
    });
    let out = w.log.append(&w.p, 1, out);
    for order in orders(&[&g, &m2, &refused, &k, &out]) {
        for batch in [false, true] {
            let mut v = read(&w, None, &next, &order, batch);
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(v.outcome(&out.entry_ref), Some(EntryOutcome::Applied));
        }
    }
}

/// An owner the manifest took out signs past the end of its chain, over that
/// manifest and under the one before: dropped as any entry past a closure,
/// whichever of the two chains is read first.
#[test]
fn an_owner_out_of_the_space_does_not_stop_it_with_a_close() {
    for first in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let (out, by) = if first { (&w.o, &w.p) } else { (&w.p, &w.o) };
        let head = w.log.head(&chain_of(out));
        let m2 = next_manifest(&w, &g, |m| {
            set_epoch(&SPACE, m, 2);
            closes(m, head);
            m.members.remove(if first { 0 } else { 3 });
        });
        let m2 = w.log.append(by, 1, m2);
        let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
        let k = under(&g, entry::KIND_CHECKPOINT, section);
        let k = w.log.append(out, 1, k);
        let x = w.log.append(out, 1, close_of(&g, &k));
        let next = cloud_genesis_of(&g, &x, out, 0x7841);
        for list in [vec![&g, &m2, &k], vec![&g, &m2, &k, &x]] {
            for order in orders(&list) {
                let mut v = read(&w, None, &next, &order, false);
                v.reached_server_head();
                assert_eq!(v.health(), SpaceHealth::Ok, "read first: {first}");
                assert_eq!(v.outcome(&m2.entry_ref), Some(EntryOutcome::Applied));
                assert_eq!(v.next_genesis(), None);
            }
        }
    }
}

/// The later manifest is of a newer writer: this version cannot read it, and
/// takes no close under the one before for the end.
#[test]
fn a_close_under_a_newer_writers_predecessor_is_not_the_end() {
    let mut w = world();
    let g = w.genesis.clone();
    let newer = next_manifest(&w, &g, |_| {});
    let newer = tagged(&mut w.log, &w.p, newer, 0x8007);
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let k = under(&g, entry::KIND_CHECKPOINT, section);
    let k = w.log.append(&w.o, 1, k);
    let x = w.log.append(&w.o, 1, close_of(&g, &k));
    let next = cloud_genesis_of(&g, &x, &w.o, 0x7841);
    in_every_order(&w, &next, &[&g, &newer, &k, &x], |v| {
        assert_eq!(v.health(), STALE);
        assert!(!v.last_good.iter().any(|p| p.generation_close.is_some()));
        assert_eq!(v.next_genesis(), None);
    });
}

/// The server took the checkpoint before, as any other, and since then a
/// manifest that closes its own chain where the frontier of that checkpoint
/// stands: the frontier does not tell it, the manifest the checkpoint names
/// does. A new checkpoint closes the generation.
#[cfg(feature = "log-server")]
#[test]
fn a_checkpoint_under_the_manifest_before_closes_no_generation() {
    for (leaves, rotates) in [(true, false), (true, true), (false, false)] {
        let what = format!("leaves {leaves}, rotates {rotates}");
        let mut w = world();
        let g = w.genesis.clone();
        let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
        let old = under(&g, entry::KIND_CHECKPOINT, section);
        let old = w.log.append(&w.o, 1, old);
        let end = w.log.head(&chain_of(&w.p));
        let mut own = next_manifest(&w, &g, |m| {
            closes(m, end);
            if leaves {
                m.members.remove(3);
            }
            if rotates {
                set_epoch(&SPACE, m, 2);
            }
        });
        own.checkpoint_ref = Some(old.entry_ref.entry_hash);
        let own = w.log.append(&w.p, 1, own);
        let mut server = ServerSpace::genesis(SPACE, 1, [0; 32], None, 1 << 24).unwrap();
        for s in [&g, &old, &own] {
            let taken = send_to(&mut server, &w.certs, s);
            assert_eq!(taken, Ok(s.entry_ref), "{what}");
        }
        let mut closed = |k: &Signed, x: &Signed| {
            let next = cloud_genesis_of(&g, x, &w.o, 0x7841);
            let packages = packages_of(&next, 0);
            let pair = |s: &Signed| (s.body.clone(), s.signature.clone());
            let [k, x, next] = [k, x, &next].map(pair);
            server
                .close_generation(
                    (&k.0, &k.1),
                    (&x.0, &x.1),
                    (&next.0, &next.1),
                    &carried(&packages),
                    &w.certs,
                    &|_| None,
                )
                .err()
        };
        let mut log = w.log.clone();
        let x = log.append(&w.o, 1, close_of(&own, &old));
        assert_eq!(closed(&old, &x), Some(ErrorCode::ManifestStale), "{what}");
        let mut section = point_over(&w, 2, Some(old.entry_ref.entry_hash), &[]);
        if !leaves {
            // The new segment of `p`, with nothing in it.
            let chain = ChainId {
                chain_segment: 2,
                ..chain_of(&w.p)
            };
            let at = section.frontier.partition_point(|r| r.chain < chain);
            section.frontier.insert(at, w.log.head(&chain));
        }
        for r in &mut section.frontier {
            if r.chain == end.chain {
                *r = end;
            }
        }
        let mut k = under(&own, entry::KIND_CHECKPOINT, Section::Checkpoint(section));
        k.checkpoint_ref = Some(old.entry_ref.entry_hash);
        let k = w.log.append(&w.o, 1, k);
        let x = w.log.append(&w.o, 1, close_of(&own, &k));
        assert_eq!(closed(&k, &x), None, "{what}");
    }
}

/// A device without the files of the generation before has only its base: in
/// the cloud its checkpoint and its close name one manifest. In the own store
/// a closing manifest may come between them.
#[test]
fn a_base_of_two_manifests_is_only_the_own_stores() {
    for (k_new, x_new) in [(false, true), (true, false), (true, true)] {
        let c = ended(false, k_new, x_new);
        let g = &c.w.genesis;
        let state = crate::v2::log::state::compute_state(&[], None)
            .encode()
            .expect("a state");
        let anchor = c.x.entry_ref.entry_hash;
        let base = GenerationBase::verify(
            &anchor,
            (&c.x.body, &c.x.signature),
            (&c.k.body, &c.k.signature),
            &state,
            &[if k_new { &c.m2.body } else { &g.body }],
            None,
            &c.w.certs,
        )
        .unwrap();
        for profile in [Profile::Cloud, Profile::OwnStore] {
            let v = SpaceView::new(profile, SPACE, 2, anchor, Some(base.clone()), None, None);
            let refused = profile == Profile::Cloud && k_new != x_new;
            let expected = refused.then_some(ErrorCode::CheckpointMismatch);
            assert_eq!(v.err(), expected, "K {k_new}, X {x_new}, {profile:?}");
        }
        #[cfg(feature = "log-server")]
        {
            let space = ServerSpace::genesis(SPACE, 2, anchor, Some(base), 1 << 24);
            let expected = (k_new != x_new).then_some(ErrorCode::CheckpointMismatch);
            assert_eq!(space.err(), expected, "K {k_new}, X {x_new}, the server");
        }
    }
}

/// In the own store the files come one by one: a closing manifest may stand
/// between the last checkpoint and the close, which names it then.
#[test]
fn the_own_store_closes_over_a_manifest_past_the_checkpoint() {
    let mut w = own::ow();
    let g = w.g.clone();
    let chains = [own::ch(&w.a, 1), own::ch(&w.b, 1), own::ch(&w.c, 1)];
    let section = own::pt(&w.log, &chains, 1, None, &[]);
    let k = own::cpd(g.entry_ref.entry_hash, section, None);
    let k = w.log.append(&w.a, 1, k);
    let end = w.log.head(&own::ch(&w.c, 1));
    let mut out = own::nm(&g, |m| {
        closes(m, end);
        m.members[0].devices.remove(2);
    });
    out.checkpoint_ref = Some(k.entry_ref.entry_hash);
    let out = w.log.append(&w.b, 1, out);
    let x = w.log.append(&w.a, 1, close_of(&out, &k));
    for order in orders(&[&g, &k, &out, &x]) {
        let mut v = own::ov(Some(w.b.device_id()), None);
        order.iter().for_each(|s| own::gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&x.entry_ref), Some(EntryOutcome::Applied));
    }
}
