//! Whether this device may give packages outside a rotation (2b «Выдача
//! пакетов вне смены ключей»). The order of the codes is the server's: the
//! scenarios with a `grant` step hold both to it. What is sealed and to whom,
//! `rotation::tests::grants` tells.

use super::draft::stops;
use super::own::{ACC, Ow, ch, gv, inherited_world, nm, ov, ow};
use super::stop::{at_head, of, remade, second_device, slot_of, unknown_kind};
use super::withheld::case;
use super::*;
use crate::v2::key_package::PackageFor;
use crate::v2::log::testkit::{Directory, epoch_key, package};

const NOT_HIS: Result<(), ErrorCode> = Err(ErrorCode::LogAuthorNotPermitted);

/// What `v` says of one package for `to`, of the epoch `s` opened.
fn one(v: &SpaceView, s: &Signed, to: PackageFor) -> Result<(), ErrorCode> {
    v.check_grant(&[(s.entry_ref.entry_hash, to, &package(1))])
}

fn device(signer: &Signer) -> PackageFor {
    PackageFor::Device(signer.certificate_hash)
}

#[test]
fn an_owner_gives_to_anyone_and_a_member_to_its_own_account() {
    let w = world();
    let g = &w.genesis;
    let all = [&w.o, &w.p, &w.m, &w.r];
    for by in all {
        let v = at_head(&w, by, &[g]);
        for to in all {
            let account = to.certificate.account_identity_hash;
            let is_his = by.certificate.account_identity_hash == account;
            let owner = [&w.o, &w.p].iter().any(|s| s.device_id() == by.device_id());
            let want = if owner || is_his { Ok(()) } else { NOT_HIS };
            for to in [device(to), PackageFor::Recovery(account)] {
                assert_eq!(one(&v, g, to), want);
            }
        }
    }
    // A view of nobody's gives nothing.
    let mut v = view(&w);
    give(&mut v, &w, g);
    v.reached_server_head();
    assert_eq!(one(&v, g, device(&w.o)), NOT_HIS);
}

/// 2a «Запись при остановке»: the request waits for this device, or for
/// another one.
#[test]
fn a_device_that_may_not_write_gives_no_packages() {
    for (w, list) in stops() {
        let g = &w.genesis;
        let mut given = vec![g];
        given.extend(&list);
        let v = at_head(&w, &w.o, &given);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        assert_eq!(one(&v, g, device(&w.o)), NOT_HIS, "{:?}", v.health());
        let v = at_head(&w, &w.o, &[g]);
        assert_eq!(one(&v, g, device(&w.o)), Ok(()));
    }
    let k = case();
    let g = &k.w.genesis;
    let v = of(&k.w, &k.w.o, None, &[g, &k.x]);
    assert_eq!(v.write_gate(), WriteGate::ManifestPending);
    let stale = Err(ErrorCode::ManifestStale);
    assert_eq!(one(&v, g, device(&k.w.o)), stale);
    let own = me(&k.w, Some(k.w.o.device_id()));
    let v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, own, None);
    let unknown = Err(ErrorCode::LogReferenceUnknown);
    assert_eq!(one(&v.unwrap(), g, device(&k.w.o)), unknown);
}

/// The way out of full pins is the next generation, and before the close
/// everybody is to have the keys of this one.
#[test]
fn full_pins_hold_no_package_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, opd(mh, 0xC01, vec![]));
    let mut v = of(&w, &w.o, None, &[&g, &op]);
    v.limit_heads(1);
    v.reached_server_head();
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    assert_eq!(one(&v, &g, device(&w.m)), Ok(()));
}

/// There the gate stays open in a stopped space, and the health tells.
#[test]
fn a_stopped_own_store_gives_no_packages() {
    let w = world();
    let other = second_device(&w.o);
    let mut w = remade(w, &[&other], |members| {
        members.truncate(1);
        members[0].devices.push(slot_of(&other));
    });
    let g = w.genesis.clone();
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&other, 1, unknown);
    let hash = g.entry_ref.entry_hash;
    let pins = Pins::created(Profile::OwnStore, &g.entry, hash, &[0xA1; 32]).unwrap();
    let mut v = sv(&w, Profile::OwnStore, Some(w.o.device_id()), Some(pins));
    give(&mut v, &w, &g);
    v.reached_server_head();
    assert_eq!(one(&v, &g, device(&other)), Ok(()));
    give(&mut v, &w, &unknown);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(v.write_gate(), WriteGate::Open);
    assert_eq!(one(&v, &g, device(&other)), NOT_HIS);
}

/// `b` took `c` out by a manifest that lost to one of `a`: the closure acts,
/// and the main branch still names `c`.
#[test]
fn a_device_taken_out_beside_the_main_branch_gets_no_key() {
    let (w, all, _) = inherited_world();
    let g = &all[0];
    let mut v = ov(Some(w.a.device_id()), None);
    let known = Directory {
        devices: w.certs.0.clone(),
        accounts: vec![],
    };
    let seal = |v: &SpaceView, to: &Signer| {
        let hash = &g.entry_ref.entry_hash;
        let sealed = v.seal_epoch(hash, &epoch_key(1), &[device(to)], &known);
        sealed.map(|sealed| sealed.len())
    };
    // Without `b`'s manifest `c` is a device as any other.
    let (loser, rest) = (&all[4], [&all[0], &all[1], &all[2], &all[3], &all[5]]);
    let read = |v: &mut SpaceView, list: &[&Signed]| {
        for s in list {
            v.ingest(&s.body, &s.signature, &w.certs).unwrap();
        }
        v.reached_server_head();
        assert_eq!(v.write_gate(), WriteGate::Open);
        assert_eq!(v.health(), SpaceHealth::Ok);
    };
    read(&mut v, &rest);
    for to in [&w.b, &w.c] {
        assert_eq!((one(&v, g, device(to)), seal(&v, to)), (Ok(()), Ok(1)));
    }
    read(&mut v, &[loser]);
    let (_, current) = v.current_manifest().expect("a manifest");
    assert!(current.device(&w.c.device_id()).is_some());
    let refused = ErrorCode::KeyPackageRecipientMismatch;
    let got = (one(&v, g, device(&w.c)), seal(&v, &w.c));
    assert_eq!(got, (Err(refused), Err(refused)));
    assert_eq!(seal(&v, &w.b), Ok(1));
}

/// The key of the first epoch for `to` by the device of `v`, sealed and then
/// asked of again.
fn both(v: &SpaceView, w: &Ow, to: &Signer) -> [Result<(), ErrorCode>; 2] {
    let known = Directory {
        devices: w.certs.0.clone(),
        accounts: vec![],
    };
    let opened_by = &w.g.entry_ref.entry_hash;
    let sealed = v.seal_epoch(opened_by, &epoch_key(1), &[device(to)], &known);
    [sealed.map(|_| ()), one(v, &w.g, device(to))]
}

/// Takes the device of `signer` out, before it wrote anything.
fn without(w: &Ow, next: &mut ManifestSection, signer: &Signer) {
    let head = w.log.head(&ch(signer, 1));
    let devices = &mut next.members[0].devices;
    devices.retain(|d| d.device_id != signer.device_id());
    next.closed_chains.push(Closed {
        chain: head.chain,
        position: head.position,
        entry_hash: head.entry_hash,
        fork: None,
    });
}

const GIVEN: [Result<(), ErrorCode>; 2] = [Ok(()); 2];
const STALE: [Result<(), ErrorCode>; 2] = [Err(ErrorCode::ManifestStale); 2];

/// In a shared folder a file may take weeks: the gate stays open meanwhile, and
/// only who the waiting manifest takes out has to wait for it.
#[test]
fn a_device_that_a_waiting_manifest_takes_out_gets_no_key() {
    let mut w = ow();
    let g = w.g.clone();
    let before = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let removal = nm(&before, |next| without(&w, next, &w.c));
    let removal = w.log.append(&w.b, 1, removal);
    let mut v = ov(Some(w.a.device_id()), None);
    gv(&mut v, &w, &g);
    v.reached_server_head();
    assert_eq!(both(&v, &w, &w.c), GIVEN);
    gv(&mut v, &w, &removal);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Syncing);
    assert_eq!(v.write_gate(), WriteGate::Open);
    assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &w.c), STALE);
    assert_eq!(both(&v, &w, &w.b), GIVEN);
    assert_eq!(one(&v, &g, PackageFor::Recovery(ACC)), Ok(()));
    // One of them in a request is enough.
    let hash = g.entry_ref.entry_hash;
    let request = [&w.b, &w.c].map(|to| (hash, device(to), package(1)));
    let request = request.each_ref().map(|(e, to, p)| (*e, *to, &p[..]));
    assert_eq!(v.check_grant(&request), Err(ErrorCode::ManifestStale));
    gv(&mut v, &w, &before);
    v.reached_server_head();
    let gone = [Err(ErrorCode::KeyPackageRecipientMismatch); 2];
    assert_eq!(both(&v, &w, &w.c), gone);
    assert_eq!(both(&v, &w, &w.b), GIVEN);
}

/// A manifest below the segment of a device was signed before that device came.
#[test]
fn a_waiting_manifest_says_nothing_of_a_device_that_came_later() {
    let mut w = ow();
    let g = w.g.clone();
    let before = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let waits = w.log.append(&w.b, 1, nm(&before, |_| {}));
    let new = Signer::new(7, ACC, Uuid::from_u128(0x70), &["pim"]);
    w.certs.0.push(new.certificate.clone());
    // `a` lets the device in by its manifest of seq `at`.
    for (at, want) in [(3, STALE), (4, GIVEN)] {
        let mut log = w.log.clone();
        let mut line = vec![g.clone()];
        for seq in 2..=at {
            let next = nm(&line[line.len() - 1], |next| {
                if seq == at {
                    let mut slot = slot_of(&new);
                    slot.chain_segment = at;
                    next.members[0].devices.push(slot);
                }
            });
            line.push(log.append(&w.a, 1, next));
        }
        let mut v = ov(Some(w.a.device_id()), None);
        line.iter().chain([&waits]).for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Syncing);
        assert_eq!(both(&v, &w, &new), want, "let in at {at}");
        assert_eq!(both(&v, &w, &w.b), GIVEN);
    }
}

/// Nor does one whose author nobody can tell: anybody could write it.
#[test]
fn a_manifest_not_verified_holds_no_key_back() {
    let mut w = ow();
    let g = w.g.clone();
    let before = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let removal = nm(&before, |next| without(&w, next, &w.c));
    let removal = w.log.append(&w.b, 1, removal);
    let mut v = ov(Some(w.a.device_id()), None);
    gv(&mut v, &w, &g);
    let poor = Certs(vec![w.a.certificate.clone()]);
    v.ingest(&removal.body, &removal.signature, &poor).unwrap();
    v.reached_server_head();
    assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &w.c), GIVEN);
    // The same bytes again, with the certificate.
    gv(&mut v, &w, &removal);
    v.reached_server_head();
    assert_eq!(both(&v, &w, &w.c), STALE);
}

/// A device that is out already holds nobody's key back.
#[test]
fn a_waiting_manifest_of_a_removed_device_does_not_count() {
    let mut w = ow();
    let g = w.g.clone();
    let removal = w.log.sign(&w.a, 1, nm(&g, |next| without(&w, next, &w.c)));
    let before = w.log.append(&w.c, 1, nm(&g, |_| {}));
    let revenge = nm(&before, |next| without(&w, next, &w.b));
    let revenge = w.log.append(&w.c, 1, revenge);
    let mut v = ov(Some(w.a.device_id()), None);
    gv(&mut v, &w, &g);
    gv(&mut v, &w, &revenge);
    v.reached_server_head();
    assert_eq!(both(&v, &w, &w.b), STALE);
    gv(&mut v, &w, &removal);
    v.reached_server_head();
    assert_ne!(v.outcome(&revenge.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &w.b), GIVEN);
}
