//! The epochs a view gives (2b «Ключ эпохи принимается только так»): of the
//! manifests it applied and of no other; and when the key is due to change.

use super::batch::{give_batch, parts};
use super::stop::{at_head, of, remade, second_device, slot_of};
use super::withheld::{forked, mending, orders, withheld, without};
use super::*;
use crate::v2::epoch;
use crate::v2::log::testkit;

type Told = (u32, [u8; 32]);

fn told(epoch: &VerifiedEpoch) -> Told {
    (epoch.key_epoch(), *epoch.manifest_hash())
}

fn epochs(v: &SpaceView) -> Vec<Told> {
    v.epochs().iter().map(told).collect()
}

fn epoch_of(v: &SpaceView, s: &Signed) -> Option<Told> {
    v.epoch_of(&s.entry_ref.entry_hash).as_ref().map(told)
}

fn opened(epoch: u32, by: &Signed) -> Told {
    (epoch, by.entry_ref.entry_hash)
}

/// The next manifest after `prev`, in the epoch `epoch`.
fn rotating(w: &World, prev: &Signed, epoch: u32) -> Draft {
    next_manifest(w, prev, |m| set_epoch(&SPACE, m, epoch))
}

/// The genesis, a manifest in its epoch, a rotation, a manifest in the new
/// epoch and another rotation.
fn two_rotations() -> (World, [Signed; 5]) {
    let mut w = world();
    let g = w.genesis.clone();
    let plain = next_manifest(&w, &g, |_| {});
    let plain = w.log.append(&w.p, 1, plain);
    let second = rotating(&w, &plain, 2);
    let second = w.log.append(&w.o, 1, second);
    let later = next_manifest(&w, &second, |_| {});
    let later = w.log.append(&w.m, 1, later);
    let third = rotating(&w, &later, 3);
    let third = w.log.append(&w.p, 1, third);
    (w, [g, plain, second, later, third])
}

#[test]
fn every_rotation_opens_an_epoch() {
    let (w, line) = two_rotations();
    let [g, plain, second, later, third] = &line;
    let all = vec![opened(1, g), opened(2, second), opened(3, third)];
    for order in orders(&line.each_ref()) {
        let mut one = view(&w);
        order.iter().for_each(|s| give(&mut one, &w, s));
        let mut batch = view(&w);
        give_batch(&mut batch, &w.certs, &parts(&order));
        for v in [&one, &batch] {
            assert_eq!(epochs(v), all);
            // The epoch of an entry under each of them.
            assert_eq!(epoch_of(v, g), Some(all[0]));
            assert_eq!(epoch_of(v, plain), Some(all[0]));
            assert_eq!(epoch_of(v, second), Some(all[1]));
            assert_eq!(epoch_of(v, later), Some(all[1]));
            assert_eq!(epoch_of(v, third), Some(all[2]));
        }
    }
}

#[test]
fn an_epoch_knows_its_key() {
    let (w, line) = two_rotations();
    let v = of(&w, &w.o, None, &line.each_ref());
    for (n, epoch) in (1..).zip(v.epochs()) {
        for key in 1..4 {
            assert_eq!(epoch.matches_key(&testkit::epoch_key(key)), n == key);
        }
    }
}

/// A late entry under the manifest before a rotation is of the epoch before.
#[test]
fn an_entry_is_of_the_epoch_of_the_manifest_it_names() {
    let (mut w, line) = two_rotations();
    let [g, plain, second, ..] = &line;
    let early = opd(plain.entry_ref.entry_hash, 0xF01, vec![]);
    let early = w.log.append(&w.r, 1, early);
    let v = of(&w, &w.o, None, &line.each_ref());
    let named = v.epoch_of(&early.entry.manifest_hash).unwrap();
    assert_eq!(named.key_epoch(), early.entry.key_epoch);
    assert_eq!(told(&named), opened(1, g));
    // The header of a rotation is still in the epoch before.
    let named = v.epoch_of(&second.entry.manifest_hash).unwrap();
    assert_eq!(named.key_epoch(), second.entry.key_epoch);
    // Not a manifest, and one that is not here.
    assert_eq!(epoch_of(&v, &early), None);
    assert_eq!(v.epoch_of(&[0x77; 32]), None);
}

#[test]
fn a_manifest_not_applied_gives_no_epoch() {
    // Without its place in the line.
    let (w, line) = two_rotations();
    let [g, plain, second, later, _] = &line;
    let v = of(&w, &w.o, None, &[g, second, later]);
    assert_eq!(epochs(&v), [opened(1, g)]);
    assert_eq!(epoch_of(&v, second), None);
    // Without the trusted genesis, and without any pins.
    let v = of(&w, &w.o, None, &[plain, second]);
    assert_eq!(epochs(&v), []);
    let mut v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None).unwrap();
    line.iter().for_each(|s| give(&mut v, &w, s));
    assert_eq!(epochs(&v), []);
    assert_eq!(epoch_of(&v, g), None);
    // By an editor: refused.
    let (mut w, g) = (w, g.clone());
    let mine = rotating(&w, &g, 2);
    let mine = w.log.sign(&w.m, 2, mine);
    let v = of(&w, &w.o, None, &[&g, &mine]);
    assert_eq!(epochs(&v), [opened(1, &g)]);
    // Come after the stop, though the rules accept it.
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xF11);
    let second = rotating(&w, &g, 2);
    let second = w.log.append(&w.o, 1, second);
    let v = of(&w, &w.o, None, &[&g, &f[0], &f[1], &second]);
    assert_eq!(epochs(&v), [opened(1, &g)]);
    assert_eq!(epoch_of(&v, &second), None);
}

/// Two rotations at one level, by two owners or by one device at one place:
/// the first is applied, the other opens nothing. Against the pins the first
/// opens nothing either.
#[test]
fn a_forked_manifest_gives_no_epoch() {
    for same_place in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let first = rotating(&w, &g, 2);
        let first = w.log.sign(&w.o, 1, first);
        let other = next_manifest(&w, &g, |m| {
            m.key_epoch = 2;
            m.epoch_key_commitment = [0x66; 32];
        });
        let by = if same_place { &w.o } else { &w.p };
        let other = w.log.sign(by, 1, other);
        for (a, b) in [(&first, &other), (&other, &first)] {
            let mut v = at_head(&w, &w.m, &[&g, a]);
            let pins = v.pins();
            assert_eq!(epochs(&v), [opened(1, &g), opened(2, a)]);
            give(&mut v, &w, b);
            assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
            assert_eq!(epochs(&v), [opened(1, &g), opened(2, a)]);
            assert_eq!(epoch_of(&v, b), None);
            // The server gives the other one to a device that has `a` pinned.
            let v = of(&w, &w.m, pins, &[&g, b]);
            assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
            assert_eq!(epochs(&v), [opened(1, &g)]);
            assert_eq!(epoch_of(&v, b), None);
        }
    }
}

/// The pins hold a manifest above a rotation. The server gives instead of both
/// another rotation at the place of the first: it does not lead to the pinned
/// one, and neither its epoch nor what is written in it is of this space.
#[test]
fn a_line_beside_the_pinned_manifest_gives_no_epoch() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut first = without(&w, &g, &w.m);
    if let Section::Manifest(next) = &mut first.section {
        set_epoch(&SPACE, next, 2);
    }
    let first = w.log.append(&w.o, 1, first);
    let last = next_manifest(&w, &first, |_| {});
    let last = w.log.append(&w.o, 1, last);
    let rival = next_manifest(&w, &g, |m| {
        m.key_epoch = 2;
        m.epoch_key_commitment = [0x66; 32];
    });
    let rival = w.log.append(&w.p, 1, rival);
    let pins = at_head(&w, &w.r, &[&g, &first, &last]).pins();
    let mut v = of(&w, &w.r, pins.clone(), &[&g, &rival]);
    for head in [false, true] {
        if head {
            v.reached_server_head();
        }
        assert_eq!(epochs(&v), [opened(1, &g)], "{head}");
        assert_eq!(epoch_of(&v, &rival), None, "{head}");
    }
    // The pinned line comes after all: it is applied as before the restart,
    // though the space is stopped, and the rival still opens nothing.
    [&first, &last].iter().for_each(|s| give(&mut v, &w, s));
    assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    assert_eq!(epochs(&v), [opened(1, &g), opened(2, &first)]);
    assert_eq!(epoch_of(&v, &rival), None);
    // The honest order gives each epoch once the pinned manifest is here.
    let mut v = of(&w, &w.r, pins, &[&g, &first]);
    assert_eq!(epochs(&v), [opened(1, &g)]);
    give(&mut v, &w, &last);
    assert_eq!(epochs(&v), [opened(1, &g), opened(2, &first)]);
    assert_eq!(epoch_of(&v, &last), Some(opened(2, &first)));
}

/// In the cloud a view gives an epoch only of a manifest in one line with the
/// last one its pins hold, or the last it applied with nothing wrong; read from
/// the entries alone. In the own store only of the trusted genesis, and that one
/// for every manifest applied with all those under it: one of them may still
/// wait for its chain.
pub(super) fn its_epochs_are_in_the_pinned_line(v: &SpaceView, what: &str) {
    let given = epochs(v);
    let Some(pins) = v.pins() else {
        assert_eq!(given, [], "{what}");
        return;
    };
    let down = |from: [u8; 32]| {
        let named = |hash: &[u8; 32]| {
            let i = v.by_body.get(hash)?;
            manifest_section(&v.items[i].entry).map(|m| m.prev_manifest_hash)
        };
        core::iter::successors(Some(from), named).collect::<Vec<_>>()
    };
    let last = [&pins].into_iter().chain(&v.last_good);
    let last = last.flat_map(|p| &p.manifests).max_by_key(|(seq, _)| *seq);
    let last = last.map_or(pins.trusted_genesis, |(_, hash)| *hash);
    for (n, hash) in given {
        let in_line = v.profile == Profile::Cloud
            && (down(last).contains(&hash) || down(hash).contains(&last));
        let known = in_line || hash == pins.trusted_genesis;
        assert!(known, "{what}: epoch {n} of a line beside the pinned one");
    }
    if v.profile == Profile::OwnStore {
        for (item, outcome) in v.items.iter().zip(&v.outcomes) {
            if manifest_section(&item.entry).is_some() && *outcome == EntryOutcome::Applied {
                let line = down(item.entry_ref.entry_hash);
                let mut here = line.iter().filter_map(|hash| v.by_body.get(hash));
                let whole = line.contains(&pins.trusted_genesis)
                    && here.all(|i| v.outcomes[i] == EntryOutcome::Applied);
                let of = v.epoch_of(&item.entry_ref.entry_hash);
                let of = of.map(|epoch| *epoch.manifest_hash());
                assert_eq!(of, whole.then_some(pins.trusted_genesis), "{what}");
            }
        }
    }
}

/// The pinned line, `first` with a rotation and `last`, and beside it a line
/// of another owner: a rotation under the old key, a removal without one at
/// the level of `last`, and a rotation past that.
struct Beside {
    w: World,
    first: Signed,
    last: Signed,
    rivals: [Signed; 3],
    /// Another rotation on `first`, at the level of `last`.
    level: Signed,
}

/// `later`: the pinned line is of the owner whose chain comes later, so the
/// rules alone take the other one.
fn beside(later: bool) -> Beside {
    let mut w = world();
    let g = w.genesis.clone();
    let (by, other) = if later { (&w.p, &w.o) } else { (&w.o, &w.p) };
    let first = w.log.append(by, 1, rotating(&w, &g, 2));
    let last = w.log.append(by, 1, next_manifest(&w, &first, |_| {}));
    let level = w.log.sign(other, 1, rotating(&w, &first, 3));
    let one = next_manifest(&w, &g, |m| {
        m.key_epoch = 2;
        m.epoch_key_commitment = epoch::key_commitment(&testkit::epoch_key(1), &SPACE, 2);
    });
    let one = w.log.append(other, 1, one);
    let two = w.log.append(other, 1, without(&w, &one, &w.r));
    let three = w.log.append(other, 1, rotating(&w, &two, 3));
    Beside {
        w,
        first,
        last,
        rivals: [one, two, three],
        level,
    }
}

/// `first`, then `list` in every order.
fn after<'s>(first: &'s Signed, list: &[&'s Signed]) -> Vec<Vec<&'s Signed>> {
    let mut all = orders(list);
    all.iter_mut().for_each(|order| order.insert(0, first));
    all
}

impl Beside {
    /// The pins of a device that has read the pinned line.
    fn pins(&self) -> Pins {
        let v = at_head(
            &self.w,
            &self.w.m,
            &[&self.w.genesis, &self.first, &self.last],
        );
        assert_eq!(v.health(), SpaceHealth::Ok);
        v.pins().unwrap()
    }

    /// What holds of a device with the pinned line, whatever it is given.
    fn stays_in_line(&self, v: &SpaceView, what: &str) {
        its_epochs_are_in_the_pinned_line(v, what);
        let known = [opened(1, &self.w.genesis), opened(2, &self.first)];
        for epoch in v.epochs() {
            assert!(known.contains(&told(&epoch)), "{what}: {epoch:?}");
            assert!(!epoch.reuses_key(&testkit::epoch_key(epoch.key_epoch() - 1)));
        }
        for s in self.rivals.iter().chain([&self.level]) {
            assert_eq!(epoch_of(v, s), None, "{what}");
        }
        if v.outcome(&self.last.entry_ref) == Some(EntryOutcome::Applied) {
            assert_eq!(epochs(v), known, "{what}");
            assert_eq!(epoch_of(v, &self.last), Some(known[1]), "{what}");
        }
        assert!(!v.rotation_due(), "{what}");
    }

    /// Each of `orders` to a device with the pinned line, one by one and in a
    /// batch, before the server's head and at it. The next session reads the
    /// honest line in full.
    fn in_every_order(&self, orders: &[Vec<&Signed>]) {
        let (w, pins) = (&self.w, self.pins());
        let mut ends: Vec<Pins> = Vec::new();
        for (n, order) in orders.iter().enumerate() {
            for head in [false, true] {
                let mut one = of(w, &w.o, Some(pins.clone()), &[]);
                let mut batch = of(w, &w.o, Some(pins.clone()), &[]);
                if head {
                    one.reached_server_head();
                    batch.reached_server_head();
                }
                for (at, s) in order.iter().enumerate() {
                    give(&mut one, w, s);
                    self.stays_in_line(&one, &format!("order {n}, {at}, head {head}"));
                }
                give_batch(&mut batch, &w.certs, &parts(order));
                self.stays_in_line(&batch, &format!("order {n}, a batch, head {head}"));
                assert_eq!(epochs(&one), epochs(&batch), "order {n}, head {head}");
                let end = end(&mut one).unwrap();
                self.stays_in_line(&one, &format!("order {n}, at its end"));
                if !ends.contains(&end) {
                    ends.push(end);
                }
            }
        }
        let g = &w.genesis;
        for end in ends {
            let mut v = of(w, &w.o, Some(end), &[g, &self.first]);
            assert_eq!(epochs(&v), [opened(1, g)]);
            give(&mut v, w, &self.last);
            assert_eq!(epochs(&v), [opened(1, g), opened(2, &self.first)]);
        }
    }
}

#[test]
fn a_line_below_the_pinned_manifest_gives_no_epoch_in_any_order() {
    for later in [false, true] {
        let b = beside(later);
        let [one, two, _] = &b.rivals;
        b.in_every_order(&after(&b.w.genesis, &[&b.first, &b.last, one, two]));
        // A device without the pinned line takes the other one for the space.
        let v = at_head(&b.w, &b.w.p, &[&b.w.genesis, one, two]);
        assert_eq!(epochs(&v), [opened(1, &b.w.genesis), opened(2, one)]);
        assert!(v.epochs()[1].reuses_key(&testkit::epoch_key(1)));
        assert!(v.rotation_due());
    }
}

#[test]
fn a_line_past_the_pinned_manifest_gives_no_epoch_in_any_order() {
    for later in [false, true] {
        let b = beside(later);
        let [one, two, three] = &b.rivals;
        b.in_every_order(&after(&b.w.genesis, &[one, two, three, &b.last]));
    }
}

#[test]
fn a_rival_of_the_pinned_manifest_gives_no_epoch_in_any_order() {
    for later in [false, true] {
        let b = beside(later);
        b.in_every_order(&orders(&[&b.w.genesis, &b.first, &b.last, &b.level]));
    }
}

/// Without a pinned manifest the first line read is the one, and it stays in
/// this session. The other one is an error, which pins nothing: the next session
/// is given one line and takes it.
#[test]
fn the_first_line_read_gives_its_epochs_and_the_other_none() {
    for later in [false, true] {
        let b = beside(later);
        let (w, [rival, above, _]) = (&b.w, &b.rivals);
        for order in after(&w.genesis, &[&b.first, &b.last, rival, above]) {
            let mut v = view(w);
            let mut opener = None;
            for s in &order {
                give(&mut v, w, s);
                its_epochs_are_in_the_pinned_line(&v, "without a pinned manifest");
                let given = epochs(&v);
                assert!(given.len() <= 2);
                assert!(opener.is_none() || opener == given.get(1).copied());
                opener = given.get(1).copied();
            }
            let by = opener.expect("the epoch of one of the lines");
            assert!([opened(2, rival), opened(2, &b.first)].contains(&by));
            let pins = end(&mut v);
            assert_eq!(epochs(&v), [opened(1, &w.genesis), by]);
            for (one, two) in [(rival, above), (&b.first, &b.last)] {
                let next = of(w, &w.o, pins.clone(), &[&w.genesis, one, two]);
                let known = [opened(1, &w.genesis), opened(2, one)];
                assert_eq!(epochs(&next), known);
            }
        }
    }
}

#[test]
fn a_line_beside_the_pinned_one_gives_no_epoch_in_generation_2() {
    let mut w = world();
    let (start, mut log, g, anchor) = cloud_generation_2(&mut w, &[0x7A1]);
    let first = log.append(&w.p, 1, rotating(&w, &g, 3));
    let last = log.append(&w.p, 1, next_manifest(&w, &first, |_| {}));
    let rival = next_manifest(&w, &g, |m| {
        m.key_epoch = 3;
        m.epoch_key_commitment = [0x66; 32];
    });
    let rival = log.append(&w.o, 1, rival);
    let from = |pins: Option<Pins>, list: &[&Signed]| {
        let base = start.base.clone();
        let v = SpaceView::new(Profile::Cloud, SPACE, 2, anchor, base, None, pins);
        let mut v = v.unwrap();
        list.iter().for_each(|s| give(&mut v, &w, s));
        v
    };
    let known = [opened(2, &g), opened(3, &first)];
    let mut seen = from(start.pins(), &[&g, &first, &last]);
    seen.reached_server_head();
    assert_eq!(epochs(&seen), known);
    for order in orders(&[&g, &first, &last, &rival]) {
        for n in 1..=order.len() {
            let v = from(seen.pins(), &order[..n]);
            its_epochs_are_in_the_pinned_line(&v, "generation 2");
            assert!(epochs(&v).iter().all(|e| known.contains(e)));
            assert_eq!(epoch_of(&v, &rival), None);
        }
    }
    assert_eq!(epochs(&from(seen.pins(), &[&g, &rival])), known[..1]);
    assert_eq!(epochs(&from(seen.pins(), &[&g, &first, &last])), known);
}

/// The own store rotates no key yet, so nothing but its trusted genesis opens
/// an epoch: not a candidate that rotates, not one of another epoch by its
/// header, not another genesis, also where a pinned candidate is lost.
#[test]
fn the_own_store_gives_the_epoch_of_its_genesis_alone() {
    let mut w = own::ow();
    let g = w.g.clone();
    let one = w.log.sign(&w.a, 1, own::nm(&g, |_| {}));
    let two = w.log.append(&w.b, 1, own::nm(&g, |_| {}));
    let rotates = own::nm(&g, |m| set_epoch(&SPACE, m, 2));
    let rotates = w.log.sign(&w.c, 1, rotates);
    let ahead = own::nm(&two, |_| {}).in_epoch(2);
    let ahead = w.log.sign(&w.b, 1, ahead);
    let mut other = manifest_section(&g.entry).unwrap().clone();
    set_epoch(&SPACE, &mut other, 5);
    let before = other.prev_manifest_hash;
    let other = Draft::control(entry::KIND_MANIFEST, before, Section::Manifest(other));
    let other = LogBuilder::new(SPACE, 1).sign(&w.c, 1, other.in_epoch(5));
    let mut v = own::ov(None, None);
    [&g, &one, &two].iter().for_each(|s| own::gv(&mut v, &w, s));
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    let pins = v.pins();
    let mut lost = false;
    for order in after(&g, &[&two, &rotates, &ahead, &other]) {
        for pins in [None, pins.clone()] {
            let mut v = own::ov(None, pins);
            for s in &order {
                own::gv(&mut v, &w, s);
                its_epochs_are_in_the_pinned_line(&v, "the own store");
            }
            v.reached_server_head();
            lost |= matches!(v.health(), SpaceHealth::IntegrityError(_));
            assert_eq!(epochs(&v), [opened(1, &g)]);
            for s in [&rotates, &ahead, &other] {
                assert_ne!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
                assert_eq!(epoch_of(&v, s), None);
            }
        }
    }
    assert!(lost);
}

// The key is due to change.

/// `o` takes `r` out without a rotation.
fn removal(w: &mut World) -> Signed {
    let g = w.genesis.clone();
    let draft = without(w, &g, &w.r);
    w.log.append(&w.o, 1, draft)
}

#[test]
fn a_removal_leaves_the_key_due_to_change() {
    let mut w = world();
    let g = w.genesis.clone();
    let out = removal(&mut w);
    assert!(!at_head(&w, &w.o, &[&g]).rotation_due());
    let mut v = of(&w, &w.o, None, &[&g, &out]);
    // Not before the server's head: the rotation may be further on.
    assert!(!v.rotation_due());
    v.reached_server_head();
    assert!(v.rotation_due());
    // Every open device of an owner is told, and nobody else.
    assert!(at_head(&w, &w.p, &[&g, &out]).rotation_due());
    assert!(!at_head(&w, &w.m, &[&g, &out]).rotation_due());
    assert!(!at_head(&w, &w.r, &[&g, &out]).rotation_due());
    let mut v = view(&w);
    [&g, &out].iter().for_each(|s| give(&mut v, &w, s));
    v.reached_server_head();
    assert!(!v.rotation_due());
    // It stays so under later manifests, until one of them rotates.
    let later = next_manifest(&w, &out, |_| {});
    let later = w.log.append(&w.p, 1, later);
    assert!(at_head(&w, &w.o, &[&g, &out, &later]).rotation_due());
    let done = rotating(&w, &later, 2);
    let done = w.log.append(&w.p, 1, done);
    assert!(!at_head(&w, &w.o, &[&g, &out, &later, &done]).rotation_due());
    // And again after the next removal.
    let more = without(&w, &done, &w.m);
    let more = w.log.append(&w.p, 1, more);
    assert!(at_head(&w, &w.o, &[&g, &out, &later, &done, &more]).rotation_due());
}

/// A certificate names any device id: another owner's one with the id of this
/// device, which is in no manifest yet, makes this one no owner's.
#[test]
fn the_id_of_this_device_under_another_account_is_not_its_own() {
    let mut w = world();
    let g = w.genesis.clone();
    let id = Uuid::from_u128(0x60);
    let own = Signer::new(9, [0xE5; 32], id, &["pim"]);
    let namesake = Signer::new(10, [0xD4; 32], id, &["pim"]);
    w.certs.0.push(namesake.certificate.clone());
    let mut out = without(&w, &g, &w.r);
    if let Section::Manifest(m) = &mut out.section {
        let mut slot = slot_of(&namesake);
        slot.chain_segment = 2;
        m.members.last_mut().unwrap().devices.push(slot);
    }
    let out = w.log.append(&w.p, 1, out);
    let v = at_head(&w, &own, &[&g, &out]);
    assert_eq!(v.outcome(&out.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(at_head(&w, &w.p, &[&g, &out]).rotation_due());
    assert!(!v.rotation_due());
}

#[test]
fn a_removal_that_rotates_leaves_nothing_due() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut draft = without(&w, &g, &w.r);
    let Section::Manifest(next) = &mut draft.section else {
        unreachable!()
    };
    set_epoch(&SPACE, next, 2);
    let out = w.log.append(&w.o, 1, draft);
    let v = at_head(&w, &w.o, &[&g, &out]);
    assert_eq!(v.outcome(&out.entry_ref), Some(EntryOutcome::Applied));
    assert!(!v.rotation_due());
}

/// A device of a member who stays, and a member without a device: each held
/// the key.
#[test]
fn a_device_or_a_recovery_key_taken_out_is_a_recipient_less() {
    let w = world();
    let more = second_device(&w.m);
    let mut w = remade(w, &[&more], |members| {
        members[1].devices.push(slot_of(&more));
        members[2].devices.clear();
    });
    let g = w.genesis.clone();
    let one = next_manifest(&w, &g, |m| {
        m.members[1].devices.pop();
        m.closed_chains = vec![closed_at(start_of(&more))];
    });
    let one = w.log.sign(&w.o, 1, one);
    assert!(at_head(&w, &w.o, &[&g, &one]).rotation_due());
    let other = next_manifest(&w, &g, |m| drop(m.members.remove(2)));
    let other = w.log.sign(&w.o, 1, other);
    assert!(at_head(&w, &w.o, &[&g, &other]).rotation_due());
}

fn closed_at(r: EntryRef) -> Closed {
    Closed {
        chain: r.chain,
        position: r.position,
        entry_hash: r.entry_hash,
        fork: None,
    }
}

/// Who had the key has it still: a lower role, a new segment, a new
/// certificate.
#[test]
fn nobody_out_leaves_nothing_due() {
    let mut w = world();
    let g = w.genesis.clone();
    let renewed = w.m.reissued(|_| {});
    w.certs.0.push(renewed.certificate.clone());
    let lower = next_manifest(&w, &g, |m| {
        m.members[1].sources[0].role = Role::Reader;
        closes(m, start_of(&w.m));
    });
    let segment = next_manifest(&w, &g, |m| closes(m, start_of(&w.m)));
    let certificate = next_manifest(&w, &g, |m| {
        m.members[1].devices[0].device_certificate_hash = renewed.certificate_hash;
    });
    for draft in [lower, segment, certificate] {
        let next = w.log.sign(&w.o, 1, draft);
        let v = at_head(&w, &w.o, &[&g, &next]);
        assert_eq!(v.outcome(&next.entry_ref), Some(EntryOutcome::Applied));
        assert!(!v.rotation_due());
    }
}

/// A device let in again has the key it had; who took part meanwhile does not
/// matter: the key was out of the space.
#[test]
fn a_device_let_in_again_leaves_the_key_due() {
    let mut w = world();
    let g = w.genesis.clone();
    let out = next_manifest(&w, &g, |m| {
        m.members[2].devices.clear();
        m.closed_chains = vec![closed_at(start_of(&w.r))];
    });
    let out = w.log.append(&w.o, 1, out);
    let back = next_manifest(&w, &out, |m| {
        let slot = slot_of(&w.r);
        m.members[2].devices.push(DeviceSlot {
            chain_segment: m.manifest_seq,
            ..slot
        });
    });
    let back = w.log.append(&w.o, 1, back);
    let v = at_head(&w, &w.o, &[&g, &out, &back]);
    assert_eq!(v.outcome(&back.entry_ref), Some(EntryOutcome::Applied));
    assert!(v.rotation_due());
}

/// The manifest that would rotate could not be signed, or another space is
/// asked.
#[test]
fn nothing_is_due_in_a_stopped_or_closed_space_or_the_own_store() {
    let mut w = world();
    let g = w.genesis.clone();
    let out = removal(&mut w);
    let [seen, _] = withheld(&mut w);
    let v = at_head(&w, &w.o, &[&g, &out, &seen]);
    assert_eq!(v.health(), SpaceHealth::Withheld);
    assert!(!v.rotation_due());
    // The next generation starts with a new key anyway.
    let mut w = world();
    let out = removal(&mut w);
    let mh = out.entry_ref.entry_hash;
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.p, 1, point);
    let mut v = at_head(&w, &w.o, &[&w.genesis, &out, &point]);
    assert_eq!(v.outcome(&point.entry_ref), Some(EntryOutcome::Applied));
    assert!(v.rotation_due());
    let close = close_of(&out, &point);
    let close = w.log.append(&w.p, 1, close);
    give(&mut v, &w, &close);
    assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(!v.rotation_due());
    // The own store rotates no key yet.
    let w = remade(world(), &[], |members| members.truncate(1));
    let more = second_device(&w.o);
    let mut w = remade(w, &[&more], |members| {
        members.truncate(1);
        members[0].devices.push(slot_of(&more));
    });
    let g = w.genesis.clone();
    let out = next_manifest(&w, &g, |m| {
        m.members[0].devices.pop();
        m.closed_chains = vec![closed_at(start_of(&more))];
    });
    let out = w.log.append(&w.o, 1, out);
    for (profile, due) in [(Profile::Cloud, true), (Profile::OwnStore, false)] {
        let pins = Pins::created(profile, &g.entry, g.entry_ref.entry_hash, &[0xA1; 32]);
        let own = Some(w.o.device_id());
        let mut v = sv(&w, profile, own, Some(pins.unwrap()));
        [&g, &out].iter().for_each(|s| give(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&out.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.rotation_due(), due);
        assert_eq!(epochs(&v), [opened(1, &g)]);
        assert_eq!(current(&v), Some(out.entry_ref.entry_hash));
    }
}

// The manifest a draft stands on.

fn current(v: &SpaceView) -> Option<[u8; 32]> {
    let (hash, section) = v.current_manifest()?;
    let s = v.epoch_of(&hash);
    assert!(s.is_none_or(|e| e.key_epoch() == section.key_epoch));
    Some(hash)
}

#[test]
fn the_current_manifest_is_the_last_the_rules_accept() {
    let (w, line) = two_rotations();
    let [g, plain, second, later, third] = &line;
    let hash = |s: &Signed| Some(s.entry_ref.entry_hash);
    assert_eq!(current(&view(&w)), None);
    for order in orders(&line.each_ref()) {
        assert_eq!(current(&of(&w, &w.o, None, &order)), hash(third));
    }
    // One that waits for the one before it is not current.
    let v = of(&w, &w.o, None, &[g, plain, later]);
    assert_eq!(current(&v), hash(plain));
    // A device with a later one pinned knows that this is not the last.
    let pins = at_head(&w, &w.o, &line.each_ref()).pins();
    let v = of(&w, &w.o, pins, &[g, plain, second]);
    assert_eq!(current(&v), None);
    // A stop holds back what the rules accept; the next one stands on it.
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xF21);
    let one = mending(&w, &g, 1, &f);
    let two = without(&w, &g, &w.r);
    let one = w.log.sign(&w.o, 1, one);
    let two = w.log.sign(&w.o, 1, two);
    let v = of(&w, &w.p, None, &[&g, &f[0], &f[1], &two]);
    assert_eq!(v.outcome(&two.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(current(&v), hash(&two));
    let v = of(&w, &w.p, None, &[&g, &f[0], &f[1], &one]);
    assert_eq!(current(&v), hash(&one));
}
