//! The epochs a view gives (2b «Ключ эпохи принимается только так»): of the
//! manifests it applied and of no other; and when the key is due to change.

use super::batch::{give_batch, parts};
use super::stop::{at_head, of, remade, second_device, slot_of};
use super::withheld::{forked, mending, orders, withheld, without};
use super::*;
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
            let mut v = of(&w, &w.m, None, &[&g, a]);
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
    let pins = of(&w, &w.o, None, &line.each_ref()).pins();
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
