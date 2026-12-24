//! Whether this device may give packages outside a rotation (2b «Выдача
//! пакетов вне смены ключей»). The order of the codes is the server's: the
//! scenarios with a `grant` step hold both to it. What is sealed and to whom,
//! `rotation::tests::grants` tells.

use super::draft::stops;
use super::own::{inherited_world, ov};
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
