//! A server shows a device what its pins do not bear out, in any order. Before
//! the pinned manifest is read nothing but the genesis is applied, and only a
//! read to the server's head that finds nothing wrong moves the pins (2b
//! «Закрепления»). So the next session on the honest log is sound.

use super::alarm::reply;
use super::batch::{give_batch, parts, state};
use super::own::{gv, nm, ov, ow};
use super::stop::causes;
use super::withheld::{case, forked, mending, orders, without};
use super::*;
use crate::v2::log::base::GenerationBase;

const APPLIED: Option<EntryOutcome> = Some(EntryOutcome::Applied);
const WAITING: Option<EntryOutcome> = Some(EntryOutcome::Waiting);

fn hash(s: &Signed) -> [u8; 32] {
    s.entry_ref.entry_hash
}

/// An edit under the manifest `at`.
fn edit(at: &Signed, op: u128) -> Draft {
    let epoch = manifest_section(&at.entry).unwrap().key_epoch;
    opd(hash(at), op, vec![]).in_epoch(epoch)
}

/// What the server shows beside the honest log: entries that members signed
/// and the server refused while it was honest.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Lie {
    /// A manifest below the pinned one, and an edit of the device that the
    /// pinned line took out.
    Below,
    /// A line from below the pinned manifest to above it.
    Past,
    /// A manifest at the level of the pinned one, with an edit under it.
    Level,
    /// Only an edit: past the closure of the pinned line, under the genesis.
    Removed,
    /// Another entry at a pinned place.
    Fork,
    /// Another checkpoint in the place of the pinned one.
    Point,
    /// A manifest above the pinned one, with an edit under it.
    Above,
    /// An edit above a pinned head.
    Edit,
}

const LIES: [Lie; 8] = [
    Lie::Below,
    Lie::Past,
    Lie::Level,
    Lie::Removed,
    Lie::Fork,
    Lie::Point,
    Lie::Above,
    Lie::Edit,
];

struct Case {
    w: World,
    /// In generation 2: its base.
    base: Option<GenerationBase>,
    /// The pins of a device that has read nothing yet.
    trusting: Pins,
    /// The honest log in the server's order: the genesis, an edit of `m`, its
    /// removal, the pinned manifest and what is written under it, and one more
    /// manifest.
    log: Vec<Signed>,
    lie: Vec<Signed>,
}

const PINNED: usize = 3;

impl Case {
    /// `later`: the honest line is of the owner whose chain comes later, so
    /// the rules alone would take the other one.
    fn new(lie: Lie, later: bool, generation_2: bool) -> Case {
        let mut w = world();
        let (mut base, mut trusting) = (None, trusting(&w));
        if generation_2 {
            let (start, log, genesis, _) = cloud_generation_2(&mut w, &[0x7A1]);
            (w.log, w.genesis) = (log, genesis);
            (base, trusting) = (start.base.clone(), start.pins().unwrap());
        }
        let g = w.genesis.clone();
        let (by, other) = if later { (&w.p, &w.o) } else { (&w.o, &w.p) };
        let first = w.log.append(&w.m, 1, edit(&g, 0x901));
        let removal = without(&w, &g, &w.m);
        let removal = w.log.append(by, 1, removal);
        let pinned = w.log.append(by, 1, next_manifest(&w, &removal, |_| {}));
        // The same checkpoint under two op ids.
        let [point, rival] = [0x902, 0x915].map(|op| {
            let section = Section::Checkpoint(point_over(&w, 1, None, &[&first]));
            let mut draft = under(&pinned, entry::KIND_CHECKPOINT, section);
            draft.op_id = Some(Uuid::from_u128(op));
            draft
        });
        let mut log = vec![g.clone(), first, removal.clone(), pinned.clone()];
        let mut away = w.log.clone();
        let mut named = None;
        if lie == Lie::Point {
            let point = w.log.append(by, 1, point);
            named = Some(hash(&point));
            log.push(point);
        }
        let mut last = edit(&pinned, 0x903);
        last.checkpoint_ref = named;
        let last = w.log.append(by, 1, last);
        log.push(last);
        let next = |at: &Signed| next_manifest(&w, at, |_| {});
        let lie = match lie {
            Lie::Below => {
                let one = away.append(other, 1, next(&g));
                let under = away.append(&w.m, 1, edit(&one, 0x911));
                vec![one, under]
            }
            Lie::Past => {
                let one = away.append(other, 1, next(&g));
                let two = away.append(other, 1, next(&one));
                let three = away.append(other, 1, next(&two));
                vec![one, two, three]
            }
            Lie::Level => {
                let one = away.append(other, 1, next(&removal));
                let under = away.append(other, 1, edit(&one, 0x912));
                vec![one, under]
            }
            Lie::Removed => vec![away.append(&w.m, 1, edit(&g, 0x913))],
            Lie::Fork => vec![away.append(by, 1, edit(&pinned, 0x914))],
            Lie::Point => vec![away.append(other, 1, rival)],
            Lie::Above => {
                let one = away.append(other, 1, next(&pinned));
                let under = away.append(other, 1, edit(&one, 0x916));
                vec![one, under]
            }
            Lie::Edit => vec![w.log.clone().append(by, 1, edit(&pinned, 0x917))],
        };
        let mut next = next(&pinned);
        next.checkpoint_ref = named;
        log.push(w.log.append(by, 1, next));
        Case {
            w,
            base,
            trusting,
            log,
            lie,
        }
    }

    fn view(&self, pins: Option<Pins>) -> SpaceView {
        let (generation, anchor) = match &self.base {
            Some(base) => (2, base.anchor()),
            None => (1, [0; 32]),
        };
        let pins = Some(pins.unwrap_or_else(|| self.trusting.clone()));
        let base = self.base.clone();
        SpaceView::new(Profile::Cloud, SPACE, generation, anchor, base, None, pins).unwrap()
    }

    /// A device that has read the log up to its last manifest, or whole.
    fn reader(&self, whole: bool) -> SpaceView {
        let mut v = self.view(None);
        let read = &self.log[..self.log.len() - usize::from(!whole)];
        read.iter().for_each(|s| give(&mut v, &self.w, s));
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        v
    }

    /// The next session: the server is honest.
    fn goes_on(&self, pins: Pins, what: &str) {
        let mut v = self.view(Some(pins));
        for s in &self.log {
            give(&mut v, &self.w, s);
            assert_eq!(v.health(), SpaceHealth::Ok, "{what}");
        }
        v.reached_server_head();
        let at_head = (v.health(), v.write_gate());
        assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open), "{what}");
        for s in &self.log {
            assert_eq!(v.outcome(&s.entry_ref), APPLIED, "{what}");
        }
    }

    /// The pins of a device that has read the log up to its last manifest.
    fn pins(&self) -> Pins {
        self.reader(false).pins().unwrap()
    }

    /// The deceived read: `order`, one by one and in a batch, to a device that
    /// starts again from `pins` or, `live`, has just read the log up to them.
    fn deceived(&self, lie: Lie, order: &[&Signed], pins: &Pins, live: bool, what: &str) -> Pins {
        let g = &self.w.genesis;
        // Above the pins nothing tells a lie before its rival comes.
        let refused = !matches!(lie, Lie::Above | Lie::Edit);
        let device = || match live {
            true => self.reader(false),
            false => self.view(Some(pins.clone())),
        };
        let mut v = device();
        for s in order {
            give(&mut v, &self.w, s);
            assert_eq!(v.pins().as_ref(), Some(pins), "{what}: before the head");
            let applied = |s: &&Signed| v.outcome(&s.entry_ref) == APPLIED;
            let pinned = &self.log[PINNED];
            if v.lost_manifest() == Some(hash(pinned)) && !applied(&pinned) {
                let early = order.iter().filter(|s| hash(s) != hash(g)).any(applied);
                assert!(!early, "{what}: before the pinned manifest");
                assert_ne!(v.write_gate(), WriteGate::Open, "{what}");
            }
            assert!(!refused || !self.lie.iter().any(|s| applied(&s)), "{what}");
        }
        let mut batch = device();
        give_batch(&mut batch, &self.w.certs, &parts(order));
        assert_eq!(state(&batch), state(&v), "{what}");
        v.reached_server_head();
        batch.reached_server_head();
        assert_eq!(state(&batch), state(&v), "{what}");
        // An edit that a closure cuts is refused, and the rest is an honest log.
        let found = matches!(v.health(), SpaceHealth::IntegrityError(_));
        assert_eq!(found, lie != Lie::Removed, "{what}: {:?}", v.health());
        if found || !live {
            assert_eq!(v.pins().as_ref(), Some(pins), "{what}");
        } else {
            assert_eq!(v.pins(), self.reader(true).pins(), "{what}");
        }
        v.pins().unwrap()
    }
}

/// About how many of the orders of a lie are tried.
const ORDERS: usize = 24;

/// Every lie beside the honest log, in many orders, to a device that starts
/// again and to one in the middle of its session: before the server's head the
/// pins stay as they are, at it too once the lie is found, and the next session
/// has the honest log whole.
fn deceived(generation_2: bool) {
    for lie in LIES {
        // The state of a checkpoint there holds the base.
        if generation_2 && lie == Lie::Point {
            continue;
        }
        for later in [false, true] {
            let k = Case::new(lie, later, generation_2);
            let pins = k.pins();
            k.goes_on(pins.clone(), "with no lie");
            // Above the pins only the entry that takes its place tells a lie.
            let above = matches!(lie, Lie::Above | Lie::Edit);
            let last = k.log.len() - 1;
            for live in [false, true] {
                let (known, new) = if live {
                    (0, &k.log[last..])
                } else {
                    (2, &k.log[2..last + usize::from(above)])
                };
                let all = orders(&new.iter().chain(&k.lie).collect::<Vec<_>>());
                let step = (all.len() / ORDERS) | 1;
                for (n, mut order) in all.into_iter().enumerate().step_by(step) {
                    order.splice(0..0, &k.log[..known]);
                    let what = format!("{lie:?}, later {later}, live {live}, order {n}");
                    let end = k.deceived(lie, &order, &pins, live, &what);
                    if n == 0 {
                        k.goes_on(end, &what);
                    }
                }
            }
        }
    }
}

#[test]
fn a_lie_beside_the_pins_leaves_no_trace_in_them() {
    deceived(false);
}

#[test]
fn a_lie_beside_the_pins_leaves_no_trace_in_generation_2() {
    deceived(true);
}

/// In the server's order: what comes before the pinned manifest waits for it,
/// and then acts at once.
#[test]
fn all_that_came_before_the_pinned_manifest_acts_with_it() {
    let k = Case::new(Lie::Below, false, false);
    let mut v = k.view(Some(k.pins()));
    for (at, s) in k.log.iter().enumerate() {
        give(&mut v, &k.w, s);
        let changes = v.take_changes();
        assert!(changes.rolled_back.is_empty() && changes.blocked.is_empty());
        assert_eq!(v.health(), SpaceHealth::Ok);
        let read = at >= PINNED;
        for (n, s) in k.log[..=at].iter().enumerate() {
            let outcome = if read || n == 0 { APPLIED } else { WAITING };
            assert_eq!(v.outcome(&s.entry_ref), outcome, "entry {n} after {at}");
        }
        let gate = [WriteGate::ManifestPending, WriteGate::Open][usize::from(read)];
        assert_eq!(v.write_gate(), gate);
    }
}

/// What came before the pinned manifest was not applied, so nothing confirms
/// it: a closure of the pinned line whose anchor is not here holds it back as
/// an entry that comes after. The device was invited: its pins name the two
/// manifests and no head.
#[test]
fn a_closure_without_its_anchor_spares_nothing_that_came_too_early() {
    let mut w = world();
    let g = w.genesis.clone();
    let lie = w.log.sign(&w.m, 1, edit(&g, 0x941));
    for op in [0x942, 0x943] {
        w.log.append(&w.m, 1, edit(&g, op));
    }
    let removal = w.log.append(&w.o, 1, without(&w, &g, &w.m));
    let pinned = w.log.append(&w.o, 1, next_manifest(&w, &removal, |_| {}));
    let mut pins = trusting(&w);
    pins.manifests.push((3, hash(&pinned)));
    for order in orders(&[&lie, &removal, &pinned]) {
        let mut v = sv(&w, Profile::Cloud, None, Some(pins.clone()));
        give(&mut v, &w, &g);
        order.iter().for_each(|s| give(&mut v, &w, s));
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&pinned.entry_ref), APPLIED);
        assert_eq!(v.outcome(&lie.entry_ref), WAITING);
    }
}

/// A close of the generation under a manifest beside the pinned one, with the
/// next genesis: the device goes on to no generation of that line.
#[test]
fn a_close_beside_the_pinned_line_opens_no_generation() {
    for later in [false, true] {
        let k = Case::new(Lie::Below, later, false);
        let (w, g, pins) = (&k.w, &k.w.genesis, k.pins());
        let by = if later { &w.o } else { &w.p };
        let (rival, mut log) = (&k.lie[0], LogBuilder::new(SPACE, 1));
        for s in [g, &k.log[1], rival] {
            log.advance(&s.entry_ref);
        }
        let mut section = point_over(w, 1, None, &[&k.log[1]]);
        section
            .frontier
            .iter_mut()
            .for_each(|r| *r = log.head(&r.chain));
        let mut point = under(rival, entry::KIND_CHECKPOINT, Section::Checkpoint(section));
        point.op_id = Some(Uuid::from_u128(0x918));
        let point = log.append(by, 1, point);
        let mut close = close_of(rival, &point);
        close.op_id = Some(Uuid::from_u128(0x919));
        let close = log.append(by, 1, close);
        let next = cloud_genesis_of(g, &close, by, 0x7841);
        let opened = |pins: Option<Pins>| {
            let mut v = k.view(pins);
            v.ingest_next_genesis(&next.body, &next.signature, &w.certs)
                .unwrap();
            for s in [g, &k.log[1], rival, &point, &close] {
                give(&mut v, w, s);
            }
            assert_eq!(v.health(), SpaceHealth::Ok);
            (v.next_genesis(), v.pins().unwrap().generation_close)
        };
        // A device that has not read the pinned line would go on with it.
        assert_eq!(opened(None).0, Some(hash(&next)));
        assert_eq!(opened(Some(pins)), (None, None));
    }
}

/// Up to an entry of a newer version the space is applied, and what comes after
/// it waits. At the server's head all of it is pinned: the removal that waits
/// too, which the server may not hide any more. After a restart the old version
/// shows the same as before, and nothing that the removal forbids.
#[test]
fn a_space_stopped_until_an_update_pins_what_it_holds_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let one = w.log.append(&w.m, 1, edit(&g, 0x921));
    let second = w.log.append(&w.o, 1, next_manifest(&w, &g, |_| {}));
    let two = w.log.append(&w.m, 1, edit(&second, 0x922));
    let place = w.log.clone();
    let past = place.clone().append(&w.m, 1, edit(&second, 0x923));
    let rival = place.clone().append(&w.p, 1, edit(&second, 0x924));
    let unknown = Draft::control(0x83, hash(&second), Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    let third = w.log.append(&w.o, 1, without(&w, &second, &w.m));
    let three = w.log.append(&w.o, 1, edit(&third, 0x925));
    let list = [&g, &one, &second, &two, &unknown, &third, &three];
    let stopped = (SpaceHealth::StoppedUntilUpdate, WriteGate::SpaceStopped);
    let read = |v: &mut SpaceView, list: &[&Signed]| {
        list.iter().for_each(|s| give(v, &w, s));
        v.reached_server_head();
        (v.health(), v.write_gate())
    };

    let mut v = view(&w);
    assert_eq!(read(&mut v, &list[..3]), (SpaceHealth::Ok, WriteGate::Open));
    let first = v.pins().unwrap();
    assert_eq!(first.chain_heads, [second.entry_ref, one.entry_ref]);
    list[3..].iter().for_each(|s| give(&mut v, &w, s));
    assert_eq!(v.pins(), Some(first));
    assert_eq!(read(&mut v, &[]), stopped);
    let shown = |v: &SpaceView| list.map(|s| v.outcome(&s.entry_ref) == APPLIED);
    assert_eq!(shown(&v), [true, true, true, true, false, false, false]);
    let pins = v.pins().unwrap();
    assert_eq!(pins.manifests, [(1, hash(&g)), (3, hash(&third))]);
    assert_eq!(pins.chain_heads, [three.entry_ref, two.entry_ref]);

    let again = || sv(&w, Profile::Cloud, None, Some(pins.clone()));
    let mut next = again();
    assert_eq!(read(&mut next, &list), stopped);
    assert_eq!(shown(&next), shown(&v));
    assert_eq!(next.pins(), Some(pins.clone()));
    let mut batch = again();
    give_batch(&mut batch, &w.certs, &parts(&list));
    batch.reached_server_head();
    assert_eq!(state(&batch), state(&next));
    // What the removal forbids comes first, and is not applied.
    let mut next = again();
    for s in [&g, &one, &second, &two, &past, &unknown, &third, &three] {
        give(&mut next, &w, s);
        assert_ne!(next.outcome(&past.entry_ref), APPLIED);
    }
    assert_eq!(read(&mut next, &[]), stopped);
    assert_eq!(shown(&next), shown(&v));
    // The server hides the removal, with the entry before it or without.
    let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
    for left in [5, 4] {
        let mut next = again();
        let hidden = read(&mut next, &list[..left]);
        assert_eq!(hidden, (regressed, WriteGate::ManifestPending));
        assert_eq!(next.pins(), Some(pins.clone()));
    }
    // Another entry in the place of the unknown one.
    assert_eq!(
        read(&mut v, &[&rival]).0,
        SpaceHealth::IntegrityError(ErrorCode::LogFork)
    );
    assert_eq!(v.pins(), Some(pins.clone()));
    // As after an update to which the entry says nothing new.
    let known = [&g, &one, &second, &two, &third, &three];
    let mut next = again();
    assert_eq!(read(&mut next, &known), (SpaceHealth::Ok, WriteGate::Open));
    assert!(known.iter().all(|s| next.outcome(&s.entry_ref) == APPLIED));
}

/// The removal that a stop holds back is pinned at the head. When its rival
/// comes after that, which the rules alone would go on with, the device signs
/// nothing on top of that one, in the same session as in the next.
#[test]
fn a_rival_of_what_a_stop_pinned_is_no_ground_to_write_on() {
    let mut w = world();
    let g = w.genesis.clone();
    let unknown = Draft::control(0x83, hash(&g), Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.m, 1, unknown);
    let rival = next_manifest(&w, &g, |_| {});
    let rival = w.log.clone().append(&w.o, 1, rival);
    let removal = without(&w, &g, &w.r);
    let removal = w.log.append(&w.p, 1, removal);
    let own = Some(w.p.device_id());
    let mut v = sv(&w, Profile::Cloud, own, None);
    let honest = [&g, &unknown, &removal];
    honest.iter().for_each(|s| give(&mut v, &w, s));
    let pins = end(&mut v);
    assert_eq!(pins.as_ref().unwrap().manifests[1], (2, hash(&removal)));
    let mut next = sv(&w, Profile::Cloud, own, pins.clone());
    honest.iter().for_each(|s| give(&mut next, &w, s));
    for v in [&mut v, &mut next] {
        give(v, &w, &rival);
        let stale = SpaceHealth::IntegrityError(ErrorCode::ManifestStale);
        assert_eq!(v.health(), stale);
        assert_eq!(v.write_gate(), WriteGate::ManifestPending);
        assert_eq!(v.current_manifest(), None);
        assert_eq!(end(v), pins);
    }
}

/// What was applied before the stop stays applied and pinned, also when a
/// removal that waits behind it cuts that.
#[test]
fn a_stop_pins_what_it_applied_though_a_removal_behind_it_cuts_that() {
    let mut w = world();
    let g = w.genesis.clone();
    let removal = without(&w, &g, &w.m);
    let one = w.log.append(&w.m, 1, edit(&g, 0x926));
    let unknown = Draft::control(0x83, hash(&g), Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    let removal = w.log.append(&w.o, 1, removal);
    let mut v = view(&w);
    for s in [&g, &one, &unknown, &removal] {
        give(&mut v, &w, s);
    }
    let pins = end(&mut v).unwrap();
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(v.outcome(&one.entry_ref), APPLIED);
    assert_eq!(pins.chain_heads, [removal.entry_ref, one.entry_ref]);
    assert_eq!(pins.manifests[1], (2, hash(&removal)));
}

/// Two owners made the third manifest at once, and the server took the pinned
/// one. The other comes after it, and the rules alone would go on with that:
/// its chain comes first. What was applied before the stop stays all the same.
#[test]
fn a_rival_of_the_pinned_manifest_takes_nothing_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let second = w.log.append(&w.o, 1, next_manifest(&w, &g, |_| {}));
    let next = || next_manifest(&w, &second, |_| {});
    let rival = w.log.clone().append(&w.o, 1, next());
    let third = next();
    let third = w.log.append(&w.p, 1, third);
    let last = w.log.append(&w.m, 1, edit(&third, 0x927));
    let mut pins = trusting(&w);
    pins.manifests.push((3, hash(&third)));
    let mut v = sv(&w, Profile::Cloud, None, Some(pins));
    let honest = [&g, &second, &third, &last];
    for s in honest.into_iter().chain([&rival]) {
        give(&mut v, &w, s);
    }
    let stale = SpaceHealth::IntegrityError(ErrorCode::ManifestStale);
    assert_eq!(v.health(), stale);
    assert_eq!(v.lost_manifest(), Some(hash(&third)));
    assert!(honest.iter().all(|s| v.outcome(&s.entry_ref) == APPLIED));
    assert_ne!(v.outcome(&rival.entry_ref), APPLIED);
}

/// Each entry the pins cover is applied in a stopped space after a restart, as
/// it was before, in whatever order the server gives it: before the entry that
/// stops the space or after it, with the head told first or last. A rival of a
/// pinned entry does not take its place.
#[test]
fn a_restart_hides_nothing_of_a_stopped_space() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut early = w.log.clone();
    let one = w.log.append(&w.m, 1, edit(&g, 0x931));
    let second = w.log.append(&w.o, 1, next_manifest(&w, &g, |_| {}));
    let mut before = w.log.clone();
    let two = w.log.append(&w.m, 1, edit(&second, 0x932));
    let other = w.log.append(&w.p, 1, edit(&g, 0x933));
    let third = w.log.append(&w.o, 1, without(&w, &second, &w.r));
    let three = w.log.append(&w.m, 1, edit(&third, 0x934));
    let honest = [&g, &one, &second, &two, &other, &third, &three];

    let mut sees = edit(&third, 0x935);
    sees.seen_heads = vec![EntryRef {
        position: 4,
        ..three.entry_ref
    }];
    let rival = next_manifest(&w, &second, |_| {});
    let stops = [
        ("a missing entry", w.log.clone().append(&w.p, 1, sees)),
        ("a fork below", early.append(&w.m, 1, edit(&g, 0x936))),
        ("a fork", before.append(&w.m, 1, edit(&second, 0x937))),
        ("a fork of manifests", before.append(&w.o, 1, rival)),
    ];
    for (what, stop) in &stops {
        let mut v = view(&w);
        honest.iter().for_each(|s| give(&mut v, &w, s));
        let pins = end(&mut v).unwrap();
        assert_eq!(v.health(), SpaceHealth::Ok);
        let shown = |v: &SpaceView| honest.map(|s| v.outcome(&s.entry_ref) == APPLIED);
        give(&mut v, &w, stop);
        let health = v.health();
        assert!(v.stopped() && shown(&v) == [true; 7], "{what}");
        let mut list = [&[stop][..], &honest].concat();
        for turn in 0..2 * list.len() {
            list.rotate_left(1);
            if turn == list.len() {
                list.reverse();
            }
            for head_first in [false, true] {
                let what = format!("{what}, order {turn}, head first: {head_first}");
                let mut next = sv(&w, Profile::Cloud, None, Some(pins.clone()));
                if head_first {
                    next.reached_server_head();
                }
                for (at, s) in list.iter().enumerate() {
                    give(&mut next, &w, s);
                    // Before the pinned manifest only the genesis applies.
                    let here = |s: &Signed| list[..=at].iter().any(|x| hash(x) == hash(s));
                    let read = here(&g) && here(&second) && here(&third);
                    assert!(read || !shown(&next)[1..].contains(&true), "{what}");
                }
                next.reached_server_head();
                assert_eq!(next.health(), health, "{what}");
                assert_eq!(shown(&next), [true; 7], "{what}");
                let taken = next.outcome(&stop.entry_ref) == APPLIED;
                assert!(!taken || !stop.entry.seen_heads.is_empty(), "{what}");
                assert_eq!(next.pins(), Some(pins.clone()), "{what}");
            }
        }
    }
}

/// The genesis comes last, and with it the space stops at once: it applies all
/// the same, and what waited for it stays as the stop leaves it.
#[test]
fn the_genesis_applies_though_the_space_stops_with_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let unknown = Draft::control(0x83, hash(&g), Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    let early = w.log.append(&w.m, 1, edit(&g, 0x93A));
    let mut v = view(&w);
    for s in [&unknown, &early, &g] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    let shown = [&g, &early].map(|s| v.outcome(&s.entry_ref));
    assert_eq!(shown, [APPLIED, WAITING]);
}

/// The pinned manifest stands under a pinned head that is not read yet, and a
/// removal closes its chain above both. The pins confirm it: it does not wait
/// for the entry the removal names, and the space goes on once all is here.
#[test]
fn a_closure_above_the_pinned_manifest_does_not_take_it_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let second = w.log.append(&w.o, 1, next_manifest(&w, &g, |_| {}));
    let pinned = w.log.append(&w.o, 1, edit(&second, 0x938));
    let mut v = view(&w);
    for s in [&g, &second, &pinned] {
        give(&mut v, &w, s);
    }
    let pins = end(&mut v);
    let last = w.log.append(&w.o, 1, edit(&second, 0x939));
    let removal = w.log.append(&w.p, 1, without(&w, &second, &w.o));

    let mut next = sv(&w, Profile::Cloud, None, pins);
    next.reached_server_head();
    let mut given = Vec::new();
    for s in [&g, &second, &removal, &pinned, &last] {
        give(&mut next, &w, s);
        given.push(s);
        let read = given.len() >= 2;
        let applied = |s: &Signed| next.outcome(&s.entry_ref) == APPLIED;
        assert_eq!(applied(&second), read, "{}", given.len());
    }
    assert_eq!(next.health(), SpaceHealth::Ok);
    assert!(given.iter().all(|s| next.outcome(&s.entry_ref) == APPLIED));
}

/// The same of a manifest under the pinned one, in the chain of another device.
#[test]
fn a_closure_above_the_pinned_line_does_not_take_it_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let second = w.log.append(&w.o, 1, next_manifest(&w, &g, |_| {}));
    let pinned = w.log.append(&w.p, 1, next_manifest(&w, &second, |_| {}));
    let last = w.log.append(&w.o, 1, edit(&second, 0x93A));
    let mut v = view(&w);
    for s in [&g, &second, &pinned, &last] {
        give(&mut v, &w, s);
    }
    let pins = end(&mut v);
    let removal = w.log.append(&w.p, 1, without(&w, &pinned, &w.o));

    let mut next = sv(&w, Profile::Cloud, None, pins);
    next.reached_server_head();
    let mut given = Vec::new();
    for s in [&g, &second, &pinned, &removal, &last] {
        give(&mut next, &w, s);
        given.push(s);
        let read = given.len() >= 3;
        let line = [&second, &pinned];
        let applied = line.map(|s| next.outcome(&s.entry_ref) == APPLIED);
        assert_eq!(applied, [read; 2], "{}", given.len());
    }
    assert_eq!(next.health(), SpaceHealth::Ok);
    assert!(given.iter().all(|s| next.outcome(&s.entry_ref) == APPLIED));
}

/// The space stops before the pinned manifest is read. Then the order in which
/// the rest of that line comes tells nothing: what a later removal cuts is not
/// applied, whichever of the two was read first.
#[test]
fn after_a_stop_the_order_of_the_pinned_line_tells_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let second = w.log.append(&w.o, 1, next_manifest(&w, &g, |_| {}));
    let third = w.log.append(&w.o, 1, without(&w, &second, &w.m));
    let cut = w.log.append(&w.m, 1, edit(&g, 0x928));
    let left = w.log.append(&w.p, 1, edit(&g, 0x929));
    let unknown = Draft::control(0x83, hash(&g), Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    let mut pins = trusting(&w);
    pins.manifests.push((2, hash(&second)));
    for rest in orders(&[&second, &third]) {
        let mut v = sv(&w, Profile::Cloud, None, Some(pins.clone()));
        for s in [&g, &cut, &left, &unknown].into_iter().chain(rest) {
            give(&mut v, &w, s);
        }
        assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
        let shown = [&g, &left, &cut, &second, &third];
        let shown = shown.map(|s| v.outcome(&s.entry_ref) == APPLIED);
        assert_eq!(shown, [true, true, false, false, false]);
    }
}

/// The server was restored from a copy: it has not the pinned manifest. The
/// device shows nothing of what is left, and goes on when the rest is back.
#[test]
fn a_server_that_is_behind_shows_nothing_until_it_has_the_pinned_manifest() {
    let k = Case::new(Lie::Below, false, false);
    let pins = k.pins();
    for back in 1..=PINNED {
        let mut v = k.view(Some(pins.clone()));
        k.log[..back].iter().for_each(|s| give(&mut v, &k.w, s));
        assert_eq!(v.health(), SpaceHealth::Ok);
        v.reached_server_head();
        let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
        assert_eq!(v.health(), regressed);
        assert_eq!(v.write_gate(), WriteGate::ManifestPending);
        assert_eq!(causes(&v)[0], "server_behind");
        for (n, s) in k.log[..back].iter().enumerate() {
            let outcome = if n == 0 { APPLIED } else { WAITING };
            assert_eq!(v.outcome(&s.entry_ref), outcome);
        }
        k.log[back..].iter().for_each(|s| give(&mut v, &k.w, s));
        assert_eq!(v.pins().as_ref(), Some(&pins));
        v.reached_server_head();
        let at_head = (v.health(), v.write_gate());
        assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open));
        assert_eq!(v.outcome(&k.log[1].entry_ref), APPLIED);
        assert_eq!(v.pins().unwrap().manifests[1], (4, hash(&k.log[5])));
    }
}

/// The limit of all this: nothing tells an attempt above the pins, given as
/// the server's last entry, from an entry the server will hide. It is pinned,
/// and a log without it is an error: so a device finds out what was hidden.
#[test]
fn what_the_server_gave_as_its_last_entry_is_pinned() {
    for lie in [Lie::Above, Lie::Edit] {
        let k = Case::new(lie, false, false);
        let honest = &k.log[..k.log.len() - 1];
        let mut v = k.view(Some(k.pins()));
        for s in honest.iter().chain(&k.lie) {
            give(&mut v, &k.w, s);
        }
        assert_eq!(v.pins(), Some(k.pins()));
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        let pins = v.pins().unwrap();
        let last = k.lie.last().unwrap().entry_ref;
        assert!(pins.chain_heads.contains(&last));
        let mut v = k.view(Some(pins));
        k.log.iter().for_each(|s| give(&mut v, &k.w, s));
        v.reached_server_head();
        assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
        // The other line above the pins stands behind the gate of a manifest.
        let gate = match lie {
            Lie::Above => WriteGate::ManifestPending,
            _ => WriteGate::SpaceStopped,
        };
        assert_eq!(v.write_gate(), gate);
    }
}

/// The way out of that limit, and of an entry the server lost: a closure of the
/// line below the pinned entry. It is not missed then, whether the closure came
/// in the same session or in the next one, and the pins move on.
#[test]
fn a_pinned_entry_that_a_closure_cuts_is_not_missed() {
    for removed in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let one = w.log.append(&w.m, 1, edit(&g, 0x961));
        // Two on top of it, which the server has no more.
        let mut away = w.log.clone();
        let gone = [0x962, 0x963].map(|op| away.append(&w.m, 1, edit(&g, op)));
        let closing = match removed {
            true => without(&w, &g, &w.m),
            false => next_manifest(&w, &g, |m| closes(m, one.entry_ref)),
        };
        let closing = w.log.append(&w.o, 1, closing);
        let last = w.log.append(&w.o, 1, edit(&closing, 0x964));
        let at_it = next_manifest(&w, &g, |m| closes(m, gone[1].entry_ref));
        let at_it = away.append(&w.p, 1, at_it);
        let session = |pins: Option<Pins>, list: &[&Signed]| {
            let mut v = sv(&w, Profile::Cloud, None, pins);
            list.iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            v
        };
        let mut v = session(None, &[&g, &one, &gone[0], &gone[1]]);
        let before = v.pins();
        give(&mut v, &w, &closing);
        let same_session = end(&mut v);
        assert_eq!(v.health(), SpaceHealth::Ok);
        let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
        // One that names the pinned entry does not cut it.
        let v = session(before.clone(), &[&g, &one, &at_it]);
        assert_eq!(v.health(), regressed);
        for pins in [before, same_session] {
            let heads = &pins.as_ref().unwrap().chain_heads;
            assert!(heads.contains(&gone[1].entry_ref));
            // While the closure is not here, the server is behind.
            let v = session(pins.clone(), &[&g, &one]);
            assert_eq!(v.health(), regressed);
            assert!(v.stop().unwrap().missing.contains(&gone[1].entry_ref));
            let mut v = session(pins, &[&g, &one, &closing]);
            for _ in 0..2 {
                let at_head = (v.health(), v.write_gate());
                assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open));
                v = session(v.pins(), &[&g, &one, &closing, &last]);
                let heads = v.pins().unwrap().chain_heads;
                assert!(heads.contains(&last.entry_ref));
            }
            // A server that is behind later on is asked for the rest alone.
            let v = session(v.pins(), &[&g, &one, &closing]);
            assert_eq!(v.health(), regressed);
            assert_eq!(v.stop().unwrap().missing, [last.entry_ref]);
        }
    }
}

/// So is an edit of a removed device, refused after its removal and shown
/// before an entry of a newer version that holds the removal back.
#[test]
fn an_entry_before_a_stop_that_a_held_back_removal_cuts_is_not_missed() {
    let mut w = world();
    let g = w.genesis.clone();
    let one = w.log.append(&w.m, 1, edit(&g, 0x965));
    let late = w.log.clone().append(&w.m, 1, edit(&g, 0x966));
    let unknown = Draft::control(0x83, hash(&g), Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    let removal = without(&w, &g, &w.m);
    let removal = w.log.append(&w.o, 1, removal);
    let mut v = view(&w);
    for s in [&g, &one, &late, &unknown, &removal] {
        give(&mut v, &w, s);
    }
    let pins = end(&mut v);
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    let known = [&g, &one, &removal];
    let all = [&g, &one, &unknown, &removal];
    for (list, health) in [
        (&all[..], SpaceHealth::StoppedUntilUpdate),
        (&known[..], SpaceHealth::Ok),
    ] {
        let mut v = sv(&w, Profile::Cloud, None, pins.clone());
        list.iter().for_each(|s| give(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.health(), health);
    }
}

/// A fork closed below the side the device pinned: the server gives that side
/// only as the proof (2a «Развилка»: past the closure there is no fork).
#[test]
fn the_pinned_side_of_a_closed_fork_is_not_missed() {
    let mut w = world();
    let g = w.genesis.clone();
    let sides = forked(&w, |w| &w.m, 0x967);
    let mending = mending(&w, &g, 1, &sides);
    let mending = w.log.append(&w.o, 1, mending);
    let mut v = view(&w);
    [&g, &sides[1]].iter().for_each(|s| give(&mut v, &w, s));
    let pins = end(&mut v);
    let mut v = sv(&w, Profile::Cloud, None, pins);
    let proof = &sides[1];
    v.ingest_evidence(&proof.body, &proof.signature, &w.certs)
        .unwrap();
    give(&mut v, &w, &g);
    give(&mut v, &w, &sides[0]);
    assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
    give(&mut v, &w, &mending);
    v.reached_server_head();
    let at_head = (v.health(), v.write_gate());
    assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open));
}

/// But an entry of a chain that closed itself is missed: the manifest that did
/// it holds, and its device signed the pinned entry for that place too, or for
/// one on top of it. No closure ends such a fork, and hiding one side of it
/// does not either.
#[test]
fn a_pinned_entry_of_a_chain_that_closed_itself_is_missed() {
    let mut w = world();
    let g = w.genesis.clone();
    let [left, removed] = [&w.m, &w.o].map(|by| {
        let leaving = next_manifest(&w, &g, |m| {
            closes(m, start_of(&w.m));
            m.members[1].devices.clear();
        });
        w.log.clone().append(by, 1, leaving)
    });
    let edits = [0x969, 0x96A].map(|op| w.log.append(&w.m, 1, edit(&g, op)));
    let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
    let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
    // The manifest at the place of the pinned head, and one place under it.
    for (known, hidden) in [(1, fork), (2, regressed)] {
        let mut v = view(&w);
        give(&mut v, &w, &g);
        edits[..known].iter().for_each(|s| give(&mut v, &w, s));
        let pins = end(&mut v);
        let ok = SpaceHealth::Ok;
        for (closing, hidden, shown) in [(&removed, ok, ok), (&left, hidden, fork)] {
            let mut v = sv(&w, Profile::Cloud, None, pins.clone());
            [&g, closing].iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.health(), hidden);
            edits[..known].iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.health(), shown);
            assert_eq!(v.pins() == pins, shown == fork);
        }
    }
}

/// Of its own chain alone: the entry of another one that the same manifest closes
/// is let go, as by any other closure.
#[test]
fn a_manifest_that_closes_its_own_chain_lets_go_of_another_ones_entry() {
    let mut w = world();
    let g = w.genesis.clone();
    let one = w.log.append(&w.m, 1, edit(&g, 0x974));
    let gone = w.log.clone().append(&w.m, 1, edit(&g, 0x975));
    let leaving = next_manifest(&w, &g, |m| {
        closes(m, one.entry_ref);
        closes(m, start_of(&w.p));
        m.members[3].devices.clear();
    });
    let leaving = w.log.append(&w.p, 1, leaving);
    let mut v = view(&w);
    [&g, &one, &gone].iter().for_each(|s| give(&mut v, &w, s));
    let pins = end(&mut v);
    let mut v = sv(&w, Profile::Cloud, None, pins);
    [&g, &one, &leaving]
        .iter()
        .for_each(|s| give(&mut v, &w, s));
    v.reached_server_head();
    let at_head = (v.health(), v.write_gate());
    assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open));
    assert_eq!(v.outcome(&leaving.entry_ref), APPLIED);
}

/// Nor does a closure let go of a pinned manifest or checkpoint: the pins hold
/// the last of each by itself.
#[test]
fn a_closure_hides_no_pinned_manifest_or_checkpoint() {
    let w = world();
    let g = w.genesis.clone();
    let removal = without(&w, &g, &w.p);
    let removal = w.log.clone().append(&w.o, 1, removal);
    let manifest = next_manifest(&w, &g, |_| {});
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let point = under(&g, entry::KIND_CHECKPOINT, section);
    for hidden in [manifest, point].map(|d| w.log.clone().append(&w.p, 1, d)) {
        let mut v = view(&w);
        [&g, &hidden].iter().for_each(|s| give(&mut v, &w, s));
        let pins = end(&mut v);
        assert!(
            pins.as_ref()
                .unwrap()
                .chain_heads
                .contains(&hidden.entry_ref)
        );
        let mut v = sv(&w, Profile::Cloud, None, pins.clone());
        [&g, &removal].iter().for_each(|s| give(&mut v, &w, s));
        v.reached_server_head();
        assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
        assert_eq!(v.pins(), pins);
    }
}

/// The server gives a pinned head and, under it, another entry than the pinned
/// one: the rules refuse the head and all from that place on, so this is an
/// error, as another entry at the place of the head is.
#[test]
fn another_entry_under_a_pinned_head_is_a_fork() {
    let mut w = world();
    let g = w.genesis.clone();
    let [one, two, last] = [0x96B, 0x96C, 0x96D].map(|op| w.log.append(&w.m, 1, edit(&g, op)));
    let mut v = view(&w);
    let honest = [&g, &one, &two, &last];
    honest.iter().for_each(|s| give(&mut v, &w, s));
    let pins = end(&mut v);
    let instead = |under: &[&Signed], op| {
        let mut log = LogBuilder::new(SPACE, 1);
        under.iter().for_each(|s| log.advance(&s.entry_ref));
        log.append(&w.m, 1, edit(&g, op))
    };
    // The last one is refused for its own op id, and the head after it.
    let others = [
        [&g, &instead(&[], 0x96E), &two, &last],
        [&g, &one, &instead(&[&one], 0x96F), &last],
        [&g, &one, &instead(&[&one], 0x96B), &last],
    ];
    for shown in others {
        for order in orders(&shown) {
            let mut v = sv(&w, Profile::Cloud, None, pins.clone());
            order.iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
            assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
            assert_eq!(v.pins(), pins);
        }
    }
}

/// A closure takes the pinned entry away, and its anchor has not come: until it
/// does, the rules accept that closure in one run and not in the next. In no
/// order of the read is the entry an error, nor is another one in its place that
/// the closure cuts as well.
#[test]
fn a_cut_entry_is_no_error_while_its_closure_waits_for_the_anchor() {
    let k = case();
    let g = k.w.genesis.clone();
    let [lost, other] = [0x971, 0x976].map(|op| {
        let mut draft = edit(&g, op);
        draft.checkpoint_ref = Some(hash(&k.c));
        k.w.log.clone().append(&k.w.o, 1, draft)
    });
    let mut v = view(&k.w);
    [&g, &k.o1, &k.c, &k.a, &lost]
        .iter()
        .for_each(|s| give(&mut v, &k.w, s));
    let pins = end(&mut v);
    assert!(pins.as_ref().unwrap().chain_heads.contains(&lost.entry_ref));
    let all_right = |v: &mut SpaceView| {
        assert_ne!(end(v), pins);
        let at_head = (v.health(), v.write_gate());
        assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open));
    };
    for order in orders(&[&g, &k.o1, &k.c, &k.a, &k.x, &lost]) {
        let mut v = sv(&k.w, Profile::Cloud, None, pins.clone());
        for s in order {
            give(&mut v, &k.w, s);
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
        all_right(&mut v);
    }
    for shown in [&lost, &other] {
        let without_the_anchor = || {
            let mut v = sv(&k.w, Profile::Cloud, None, pins.clone());
            for s in [&g, &k.x, &k.o1, &k.c, shown] {
                give(&mut v, &k.w, s);
                assert_eq!(v.health(), SpaceHealth::Ok);
            }
            assert_eq!(v.outcome(&k.x.entry_ref), WAITING);
            v
        };
        let mut v = without_the_anchor();
        give(&mut v, &k.w, &k.a);
        all_right(&mut v);
        // When it never comes, the server is behind.
        let mut v = without_the_anchor();
        assert_eq!(end(&mut v), pins);
        let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
        assert_eq!(v.health(), regressed);
    }
}

/// But it is no excuse for an entry of another chain: the server could hold the
/// anchor back for as long as it likes.
#[test]
fn a_closure_that_waits_for_the_anchor_hides_no_fork_of_another_chain() {
    let mut k = case();
    let g = k.w.genesis.clone();
    let rival = k.w.log.clone().append(&k.w.m, 1, edit(&g, 0x977));
    let [one, two] = [0x978, 0x979].map(|op| k.w.log.append(&k.w.m, 1, edit(&g, op)));
    let mut v = view(&k.w);
    [&g, &one, &two].iter().for_each(|s| give(&mut v, &k.w, s));
    let pins = end(&mut v);
    for order in orders(&[&k.o1, &k.c, &k.x, &rival, &two]) {
        let mut v = sv(&k.w, Profile::Cloud, None, pins.clone());
        give(&mut v, &k.w, &g);
        order.iter().for_each(|s| give(&mut v, &k.w, s));
        for _ in 0..2 {
            assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
            assert_eq!(end(&mut v), pins);
        }
    }
}

/// Nor for one of a chain that closed itself before: the closure that waits carries
/// that one on, and the manifest that did it is accepted in every run.
#[test]
fn a_closure_that_waits_for_the_anchor_hides_no_fork_with_an_accepted_manifest() {
    let mut w = world();
    let g = w.genesis.clone();
    let pinned = w.log.clone().append(&w.m, 1, edit(&g, 0x97B));
    let leaving = next_manifest(&w, &g, |m| {
        closes(m, start_of(&w.m));
        m.members[1].devices.clear();
    });
    let left = w.log.append(&w.m, 1, leaving);
    let one = w.log.append(&w.o, 1, edit(&left, 0x97C));
    let mut section = point_over(&w, 1, None, &[&one]);
    let start = start_of(&w.m);
    let heads = section.frontier.iter_mut();
    heads
        .filter(|r| r.chain == start.chain)
        .for_each(|r| *r = start);
    let section = Section::Checkpoint(section);
    let point = Draft::control(entry::KIND_CHECKPOINT, hash(&left), section);
    let point = w.log.append(&w.o, 1, point);
    let mut anchor = edit(&left, 0x97D);
    anchor.checkpoint_ref = Some(hash(&point));
    let anchor = w.log.append(&w.o, 1, anchor);
    let mut closing = without(&w, &left, &w.o);
    closing.checkpoint_ref = Some(hash(&point));
    let closing = w.log.append(&w.p, 1, closing);
    let mut v = view(&w);
    [&g, &pinned].iter().for_each(|s| give(&mut v, &w, s));
    let pins = end(&mut v);
    let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
    for order in orders(&[&one, &point, &closing, &anchor]) {
        // With the head told after each entry, or not at all.
        for early in [false, true] {
            let mut v = sv(&w, Profile::Cloud, None, pins.clone());
            [&g, &left].iter().for_each(|s| give(&mut v, &w, s));
            for s in &order {
                give(&mut v, &w, s);
                assert_eq!(v.health(), fork);
                if early {
                    assert_eq!(end(&mut v), pins);
                    assert_eq!(v.health(), fork);
                }
            }
        }
    }
    // For who pinned nothing there the log is sound.
    let mut v = view(&w);
    [&g, &left, &one, &point, &anchor, &closing]
        .iter()
        .for_each(|s| give(&mut v, &w, s));
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&closing.entry_ref), APPLIED);
}

/// Nor for an entry that is not given at all: at the head the closure is still not
/// accepted, so the server owes what the pins hold.
#[test]
fn a_closure_that_waits_for_the_anchor_excuses_no_missing_entry() {
    let k = case();
    let g = k.w.genesis.clone();
    let mut log = LogBuilder::new(SPACE, 1);
    for s in [&g, &k.o1, &k.c, &k.a] {
        log.advance(&s.entry_ref);
    }
    let gone = log.clone().append(&k.w.m, 1, edit(&g, 0x97A));
    let mut closing = next_manifest(&k.w, &g, |m| {
        closes(m, k.a.entry_ref);
        closes(m, start_of(&k.w.m));
    });
    closing.checkpoint_ref = Some(hash(&k.c));
    let closing = log.append(&k.w.p, 1, closing);
    let mut v = view(&k.w);
    [&g, &gone].iter().for_each(|s| give(&mut v, &k.w, s));
    let pins = end(&mut v);
    let mut v = sv(&k.w, Profile::Cloud, None, pins.clone());
    for s in [&g, &closing, &k.o1, &k.c] {
        give(&mut v, &k.w, s);
        assert_eq!(v.health(), SpaceHealth::Ok);
    }
    assert_eq!(v.outcome(&closing.entry_ref), WAITING);
    assert_eq!(end(&mut v), pins);
    let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
    assert_eq!(v.health(), regressed);
    give(&mut v, &k.w, &k.a);
    assert_ne!(end(&mut v), pins);
    let at_head = (v.health(), v.write_gate());
    assert_eq!(at_head, (SpaceHealth::Ok, WriteGate::Open));
}

/// A pinned close of the generation is final: a closure below it does not let
/// the server hide it, whether the device has it or not.
#[test]
fn a_pinned_close_that_a_closure_cuts_is_missed() {
    let mut w = world();
    let g = w.genesis.clone();
    let (op, point, close, _) = closed_first_generation(&mut w);
    let mut v = view(&w);
    for s in [&g, &op, &point, &close] {
        give(&mut v, &w, s);
    }
    let pins = end(&mut v);
    assert!(pins.as_ref().unwrap().generation_close.is_some());
    let mut removal = next_manifest(&w, &g, |m| {
        m.members.remove(0);
        m.closed_chains = vec![Closed {
            chain: point.entry_ref.chain,
            position: point.entry_ref.position,
            entry_hash: hash(&point),
            fork: None,
        }];
    });
    removal.checkpoint_ref = Some(hash(&point));
    let removal = w.log.append(&w.p, 1, removal);
    let hidden = [&g, &op, &point, &removal];
    let mut new = view(&w);
    hidden.iter().for_each(|s| give(&mut new, &w, s));
    new.reached_server_head();
    assert_eq!(new.health(), SpaceHealth::Ok);
    for shown in [false, true] {
        let mut v = sv(&w, Profile::Cloud, None, pins.clone());
        hidden.iter().for_each(|s| give(&mut v, &w, s));
        if shown {
            give(&mut v, &w, &close);
        }
        v.reached_server_head();
        assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
        assert_eq!(v.pins(), pins);
    }
}

/// More chains than the pins can hold come in one session: the pins stay as
/// they were last given out, not as the session found them.
#[test]
fn pins_that_no_longer_fit_stay_as_they_are() {
    let mut w = world();
    let g = w.genesis.clone();
    let list = [&w.o, &w.m, &w.p].map(|by| w.log.append(by, 1, edit(&g, 0x931)));
    let mut v = view(&w);
    v.limit_heads(2);
    for s in [&g, &list[0], &list[1]] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    let pins = v.pins().unwrap();
    assert_eq!(pins.chain_heads, [list[0].entry_ref, list[1].entry_ref]);
    give(&mut v, &w, &list[2]);
    v.reached_server_head();
    assert!(v.pins_frozen());
    assert_eq!(v.pins(), Some(pins));
}

/// The own store: a read that is cut off after a revocation and before the
/// answer of the revoked device moves no pins, so the next one, of all the
/// files, raises no alarm over an answer that was there all the time.
#[test]
fn a_read_cut_off_moves_no_pins_of_the_own_store() {
    let r = reply();
    let mut v = ov(None, None);
    let before = v.pins();
    for s in &r.first {
        gv(&mut v, &r.w, s);
        assert_eq!(v.pins(), before);
    }
    let mut v = ov(None, v.pins());
    let all: Vec<&Signed> = r.first.iter().chain(&r.late).collect();
    all.iter().for_each(|s| gv(&mut v, &r.w, s));
    assert_eq!(v.pins(), before);
    v.reached_server_head();
    assert_eq!(v.alarm(), None);
    assert_ne!(v.pins(), before);
}

/// Nor does one with a gap under a pinned head: a part of the files is not here.
#[test]
fn a_read_with_a_gap_under_a_pinned_head_moves_no_pins_of_the_own_store() {
    let mut w = ow();
    let g = w.g.clone();
    let [one, two] = [0x951, 0x952].map(|op| w.log.append(&w.c, 1, edit(&g, op)));
    let other = w.log.append(&w.b, 1, edit(&g, 0x953));
    let mut v = ov(None, None);
    [&g, &one, &two].iter().for_each(|s| gv(&mut v, &w, s));
    let pins = end(&mut v);
    let mut v = ov(None, pins.clone());
    [&g, &two, &other].iter().for_each(|s| gv(&mut v, &w, s));
    assert_eq!(end(&mut v), pins);
    assert_eq!(v.health(), SpaceHealth::Syncing);
    gv(&mut v, &w, &one);
    assert_eq!(v.pins(), pins);
    let pins = end(&mut v).unwrap();
    assert!(pins.chain_heads.contains(&two.entry_ref));
    assert!(pins.chain_heads.contains(&other.entry_ref));
}

/// Nor one without a pinned entry, though a closure cuts it: the files are the
/// devices' own there, and the device that has the entry writes it back.
#[test]
fn a_cut_entry_that_is_gone_moves_no_pins_of_the_own_store() {
    let mut w = ow();
    let g = w.g.clone();
    let [one, two] = [0x954, 0x955].map(|op| w.log.append(&w.c, 1, edit(&g, op)));
    let closing = w.log.append(&w.b, 1, nm(&g, |m| closes(m, one.entry_ref)));
    let mut v = ov(None, None);
    [&g, &one, &two].iter().for_each(|s| gv(&mut v, &w, s));
    let pins = end(&mut v);
    let mut v = ov(None, pins.clone());
    [&g, &one, &closing].iter().for_each(|s| gv(&mut v, &w, s));
    assert_eq!(end(&mut v), pins);
    assert_eq!(v.missing_pinned(), [two.entry_ref]);
    gv(&mut v, &w, &two);
    let pins = end(&mut v).unwrap();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(pins.chain_heads.contains(&closing.entry_ref));
}

/// The pinned line is of a newer version, so the space stops at it, and nothing
/// tells what the server gave beside it. It is not applied, and not pinned as
/// what a stop holds back is.
#[test]
fn a_stop_below_the_pinned_manifest_moves_no_pins() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut line = vec![g.clone()];
    for _ in 0..2 {
        let next = next_manifest(&w, line.last().unwrap(), |_| {});
        line.push(tagged(&mut w.log, &w.o, next, 0x8007));
    }
    let mut pins = earlier(&w, vec![line[2].entry_ref]);
    pins.manifests.push((3, hash(&line[2])));
    let mut away = LogBuilder::new(SPACE, 1);
    away.advance(&g.entry_ref);
    let rival = next_manifest(&w, &g, |m| {
        m.members.remove(0);
        m.closed_chains = vec![Closed {
            chain: g.entry_ref.chain,
            position: 1,
            entry_hash: hash(&g),
            fork: None,
        }];
    });
    let rival = away.append(&w.p, 1, rival);
    let mut v = sv(&w, Profile::Cloud, None, Some(pins.clone()));
    for s in [&g, &rival, &line[1], &line[2]] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(v.pins(), Some(pins));
}
