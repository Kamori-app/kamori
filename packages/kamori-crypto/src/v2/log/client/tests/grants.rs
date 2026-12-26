//! Whether this device may give packages outside a rotation (2b «Выдача
//! пакетов вне смены ключей»). The order of the codes is the server's: the
//! scenarios with a `grant` step hold both to it. What is sealed and to whom,
//! `rotation::tests::grants` tells.

use super::draft::stops;
use super::own::{ACC, Ow, ch, cpd, gen0, grind, gv, inherited_world, nm, ov, ow, pt, revoking};
use super::stop::{at_head, of, remade, second_device, slot_of, unknown_kind};
use super::withheld::{case, orders};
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

/// Heads that do not fit stand still, and the manifests with them: a removal
/// read since is in no pins. Once its file is gone, a device that starts again
/// finds nothing wrong, and would give the key to the device taken out.
#[test]
fn pins_that_stand_still_give_no_packages() {
    let mut w = ow();
    let g = w.g.clone();
    let edit = |op| opd(g.entry_ref.entry_hash, op, vec![]);
    let edits = [(&w.a, 0xC01), (&w.b, 0xC02), (&w.c, 0xC03)];
    let edits = edits.map(|(by, op)| w.log.append(by, 1, edit(op)));
    let removal = revoking(&g, ch(&w.c, 1), edits[2].entry_ref);
    let removal = w.log.append(&w.a, 1, removal);
    let read = |pins: Option<Pins>, list: &[&Signed]| {
        let mut v = ov(Some(w.b.device_id()), pins);
        v.limit_heads(2);
        list.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!((v.health(), v.alarm()), (SpaceHealth::Ok, None));
        v
    };
    let known = [&g, &edits[0], &edits[1]];
    let v = read(None, &known);
    assert_eq!(v.write_gate(), WriteGate::Open);
    assert_eq!(both(&v, &w, &w.c), GIVEN);
    let pins = v.pins();
    let all = [&g, &edits[0], &edits[1], &edits[2], &removal];
    for list in [&all[..], &all[..4]] {
        let v = read(pins.clone(), list);
        assert_eq!(v.write_gate(), WriteGate::PinsFull);
        assert_eq!(v.pins(), pins);
        for to in [&w.a, &w.c] {
            assert_eq!(both(&v, &w, to), [NOT_HIS; 2], "{}", list.len());
        }
    }
}

/// A full list of candidates holds nobody back: the heads go on, and hold a
/// removal that has no place in the list.
#[test]
fn a_full_list_of_candidates_holds_no_package_back() {
    let mut w = ow();
    let g = w.g.clone();
    let removal = revoking(&g, ch(&w.c, 1), w.log.head(&ch(&w.c, 1)));
    let removal = w.log.append(&w.a, 1, removal);
    let read = |pins: Option<Pins>, list: &[&Signed]| {
        let mut v = ov(Some(w.b.device_id()), pins);
        v.limit_candidates(1);
        list.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        v
    };
    let v = read(None, &[&g, &removal]);
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    assert_eq!(v.pins().unwrap().manifests.len(), 1);
    assert_eq!(both(&v, &w, &w.a), GIVEN);
    let gone = [Err(ErrorCode::KeyPackageRecipientMismatch); 2];
    assert_eq!(both(&v, &w, &w.c), gone);
    let v = read(v.pins(), &[&g]);
    let lost = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
    assert_eq!(v.health(), lost);
    assert_eq!(both(&v, &w, &w.c), [NOT_HIS; 2]);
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

/// A manifest it has read is gone from the store: it may be a removal.
#[test]
fn a_device_with_an_alarm_gives_no_packages() {
    let mut w = ow();
    let g = w.g.clone();
    let next = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let mut v = ov(Some(w.a.device_id()), None);
    [&g, &next].iter().for_each(|s| gv(&mut v, &w, s));
    v.reached_server_head();
    assert_eq!(both(&v, &w, &w.c), GIVEN);
    let mut v = ov(Some(w.a.device_id()), v.pins());
    gv(&mut v, &w, &g);
    v.reached_server_head();
    assert_eq!(v.write_gate(), WriteGate::Alarm);
    assert_eq!(both(&v, &w, &w.c), [NOT_HIS; 2]);
    gv(&mut v, &w, &next);
    v.reached_server_head();
    assert_eq!(both(&v, &w, &w.c), GIVEN);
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

/// The device of `signer` closes its segment `from` where it stands and goes on
/// in the one of `next`.
fn moves(w: &Ow, next: &mut ManifestSection, signer: &Signer, from: u64) {
    let head = w.log.head(&ch(signer, from));
    let mut slots = next.members[0].devices.iter_mut();
    let slot = slots.find(|d| d.device_id == signer.device_id());
    slot.expect("a device").chain_segment = next.manifest_seq;
    next.closed_chains.push(Closed {
        chain: head.chain,
        position: head.position,
        entry_hash: head.entry_hash,
        fork: None,
    });
}

/// A manifest over one that nobody has; it names the device `a` alone.
fn over_nothing(w: &Ow) -> Draft {
    let mut draft = nm(&w.g, |next| {
        next.manifest_seq = 1 << 40;
        next.prev_manifest_hash = [0x99; 32];
        let devices = &mut next.members[0].devices;
        devices.retain(|d| d.device_id == w.a.device_id());
    });
    draft.manifest_hash = [0x99; 32];
    draft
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
    // What the server would refuse comes first.
    let cut = [
        (hash, device(&w.c), &package(1)[..]),
        (hash, device(&w.b), &[2][..]),
    ];
    assert_eq!(v.check_grant(&cut), Err(ErrorCode::KeyPackageMalformed));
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

/// It names the device by the certificate it had then.
#[test]
fn a_waiting_manifest_does_not_take_out_a_device_that_renewed_its_certificate() {
    let mut w = ow();
    let g = w.g.clone();
    let before = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let waits = w.log.append(&w.b, 1, nm(&before, |_| {}));
    let new = w.c.reissued(|_| {});
    w.certs.0.push(new.certificate.clone());
    let renewal = nm(&g, |next| {
        let mut slots = next.members[0].devices.iter_mut();
        let slot = slots.find(|d| d.device_id == new.device_id());
        slot.expect("a device").device_certificate_hash = new.certificate_hash;
    });
    let renewal = w.log.append(&w.a, 1, renewal);
    let mut v = ov(Some(w.a.device_id()), None);
    [&g, &renewal, &waits]
        .iter()
        .for_each(|s| gv(&mut v, &w, s));
    v.reached_server_head();
    assert_eq!(v.outcome(&waits.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &new), GIVEN);
}

/// The device being taken out goes on writing manifests, each with a new segment
/// of its own, past the number of the one that waits.
#[test]
fn a_new_segment_does_not_hide_a_device_from_a_waiting_removal() {
    let mut w = ow();
    let g = w.g.clone();
    let before = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let removal = nm(&before, |next| without(&w, next, &w.c));
    let removal = w.log.append(&w.b, 1, removal);
    let mut v = ov(Some(w.a.device_id()), None);
    [&g, &removal].iter().for_each(|s| gv(&mut v, &w, s));
    let mut last = g.clone();
    for (segment, seq) in [(1, 2), (2, 3), (3, 4)] {
        let draft = nm(&last, |next| moves(&w, next, &w.c, segment));
        // `b`'s branch is the main one as soon as it is whole.
        last = grind(&mut w.log, &w.c, segment, &draft, |s| {
            seq > 2 || s.entry_ref.entry_hash > before.entry_ref.entry_hash
        });
        gv(&mut v, &w, &last);
        v.reached_server_head();
        assert_eq!(v.outcome(&last.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(both(&v, &w, &w.c), STALE, "in segment {seq}");
        assert_eq!(both(&v, &w, &w.b), GIVEN);
    }
    gv(&mut v, &w, &before);
    v.reached_server_head();
    let gone = [Err(ErrorCode::KeyPackageRecipientMismatch); 2];
    assert_eq!(both(&v, &w, &w.c), gone);
}

/// Neither a stranger nor a removed device, in a segment nobody opened, holds
/// back a key: no closure would end that wait. A device nobody here has heard
/// of may have been let in by the manifest that is not here.
#[test]
fn a_waiting_manifest_counts_only_from_a_device_of_the_space() {
    let mut w = ow();
    let g = w.g.clone();
    let removal = w.log.sign(&w.a, 1, nm(&g, |next| without(&w, next, &w.c)));
    let stranger = Signer::new(9, [0xEE; 32], Uuid::from_u128(0x90), &["pim"]);
    let new = Signer::new(7, ACC, Uuid::from_u128(0x70), &["pim"]);
    for s in [&stranger, &new] {
        w.certs.0.push(s.certificate.clone());
    }
    for (by, segment, want) in [(&w.c, 77, GIVEN), (&stranger, 1, GIVEN), (&new, 2, STALE)] {
        let made_up = w.log.clone().append(by, segment, over_nothing(&w));
        let mut v = ov(Some(w.a.device_id()), None);
        [&g, &removal, &made_up]
            .iter()
            .for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&made_up.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(both(&v, &w, &w.b), want);
        assert_eq!(both(&v, &w, &w.a), GIVEN);
    }
}

/// `c` opens a segment on a branch that loses, and the main one takes it out.
/// No manifest can close a segment that its line has not opened, so what waits
/// there would hold the keys back for good.
#[test]
fn a_segment_of_a_losing_branch_holds_nothing_back_once_its_device_is_out() {
    let mut w = ow();
    let g = w.g.clone();
    let main = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let beside = nm(&g, |next| moves(&w, next, &w.c, 1));
    let beside = grind(&mut w.log, &w.c, 1, &beside, |s| {
        s.entry_ref.entry_hash > main.entry_ref.entry_hash
    });
    let mut v = ov(Some(w.a.device_id()), None);
    let log = [&g, &main, &beside];
    log.iter().for_each(|s| gv(&mut v, &w, s));
    v.reached_server_head();
    let made_up = w.log.append(&w.c, 2, over_nothing(&w));
    gv(&mut v, &w, &made_up);
    v.reached_server_head();
    // As long as `c` is of the space, it may know what is not here.
    assert_eq!(both(&v, &w, &w.b), STALE);

    let closed = v.accumulated_closures();
    let gone = nm(&main, |next| {
        let devices = &mut next.members[0].devices;
        devices.retain(|d| d.device_id != w.c.device_id());
        next.closed_chains.extend(closed);
    });
    let gone = w.log.append(&w.a, 1, gone);
    gv(&mut v, &w, &gone);
    v.reached_server_head();
    assert_eq!(v.outcome(&beside.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&made_up.entry_ref), Some(EntryOutcome::Waiting));
    let close = nm(&gone, |next| {
        let chain = ch(&w.c, 2);
        next.closed_chains.push(Closed {
            chain,
            position: 0,
            entry_hash: entry::chain_genesis(&SPACE, 1, &chain),
            fork: None,
        });
    });
    let close = w.log.sign(&w.a, 1, close);
    let refused = Err(ErrorCode::ManifestChangeNotPermitted);
    assert_eq!(v.check_draft_manifest(&close.entry, &w.certs), refused);
    assert_eq!(both(&v, &w, &w.b), GIVEN);
}

/// Let in by a branch that lost, or by a manifest that is not here: the device
/// may know of a removal. The way out is to let it in and take it out.
#[test]
fn a_waiting_manifest_counts_until_its_author_was_in_the_main_branch() {
    let mut w = ow();
    let g = w.g.clone();
    let new = Signer::new(7, ACC, Uuid::from_u128(0x70), &["pim"]);
    w.certs.0.push(new.certificate.clone());
    let lets_in = |next: &mut ManifestSection| {
        let mut slot = slot_of(&new);
        slot.chain_segment = next.manifest_seq;
        next.members[0].devices.push(slot);
    };
    let main = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let beside = grind(&mut w.log, &w.b, 1, &nm(&g, lets_in), |s| {
        s.entry_ref.entry_hash > main.entry_ref.entry_hash
    });
    let made_up = w.log.append(&new, 2, over_nothing(&w));
    let in_again = w.log.append(&w.a, 1, nm(&main, lets_in));
    let gone = nm(&in_again, |next| {
        let chain = ch(&new, 3);
        let devices = &mut next.members[0].devices;
        devices.retain(|d| d.device_id != new.device_id());
        next.closed_chains.push(Closed {
            chain,
            position: 0,
            entry_hash: entry::chain_genesis(&SPACE, 1, &chain),
            fork: None,
        });
    });
    let gone = w.log.append(&w.a, 1, gone);
    for heard in [true, false] {
        let mut v = ov(Some(w.a.device_id()), None);
        let beside = heard.then_some(&beside);
        let log = [&g, &main, &made_up].into_iter().chain(beside);
        log.for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(both(&v, &w, &w.b), STALE);
        for (s, want) in [(&in_again, STALE), (&gone, GIVEN)] {
            gv(&mut v, &w, s);
            v.reached_server_head();
            assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
            assert_eq!(both(&v, &w, &w.b), want);
        }
        assert_eq!(v.outcome(&made_up.entry_ref), Some(EntryOutcome::Waiting));
    }
}

/// The way out of a file that never comes: the closure stands below the
/// manifest that waits. One above it leaves it waiting.
#[test]
fn a_closure_below_a_waiting_manifest_ends_the_wait() {
    let mut w = ow();
    let g = w.g.clone();
    let below = w.log.head(&ch(&w.c, 1));
    let made_up = w.log.append(&w.c, 1, over_nothing(&w));
    let above = made_up.entry_ref;
    for (at, want) in [(below, GIVEN), (above, STALE)] {
        let gone = nm(&g, |next| {
            let devices = &mut next.members[0].devices;
            devices.retain(|d| d.device_id != w.c.device_id());
            next.closed_chains.push(Closed {
                chain: at.chain,
                position: at.position,
                entry_hash: at.entry_hash,
                fork: None,
            });
        });
        let gone = w.log.sign(&w.a, 1, gone);
        let mut v = ov(Some(w.a.device_id()), None);
        [&g, &made_up].iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(both(&v, &w, &w.b), STALE);
        assert_eq!(v.check_draft_manifest(&gone.entry, &w.certs), Ok(()));
        gv(&mut v, &w, &gone);
        v.reached_server_head();
        assert_eq!(both(&v, &w, &w.b), want, "closed at {}", at.position);
    }
}

/// `b` takes `c` out over a checkpoint that is not here, while `a` takes `b` out by
/// a manifest of the same level. That closure does not cut the removal (2a, rule
/// 3), which acts once the checkpoint comes: until then `c` gets no key.
#[test]
fn a_rival_of_its_level_does_not_hide_a_removal_that_waits() {
    let mut w = ow();
    let g = w.g.clone();
    let chains = [&w.a, &w.b, &w.c].map(|s| ch(s, 1));
    let point = cpd(
        g.entry_ref.entry_hash,
        pt(&w.log, &chains, 1, None, &[]),
        None,
    );
    let rival = nm(&g, |next| without(&w, next, &w.b));
    let rival = w.log.append(&w.a, 1, rival);
    let point = w.log.append(&w.b, 1, point);
    let mut removal = nm(&g, |next| without(&w, next, &w.c));
    removal.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let removal = w.log.append(&w.b, 1, removal);
    for order in orders(&[&rival, &removal]) {
        let mut v = ov(Some(w.a.device_id()), None);
        gv(&mut v, &w, &g);
        order.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(v.health(), SpaceHealth::Syncing);
        assert_eq!(both(&v, &w, &w.c), STALE);
        assert_eq!(both(&v, &w, &w.a), GIVEN);
        gv(&mut v, &w, &point);
        v.reached_server_head();
        assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.health(), SpaceHealth::Ok);
        let gone = [Err(ErrorCode::KeyPackageRecipientMismatch); 2];
        assert_eq!(both(&v, &w, &w.c), gone);
    }
}

/// The same, and the removal stands on a manifest that is not here: a closure of
/// its level leaves it waiting too.
#[test]
fn a_rival_of_its_level_does_not_hide_a_removal_over_a_missing_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let missing = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let removal = nm(&missing, |next| without(&w, next, &w.c));
    let removal = w.log.append(&w.b, 1, removal);
    let before = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let rival = nm(&before, |next| closes(next, gen0(&ch(&w.b, 1))));
    let rival = w.log.append(&w.a, 1, rival);
    for order in orders(&[&before, &rival, &removal]) {
        let mut v = ov(Some(w.a.device_id()), None);
        gv(&mut v, &w, &g);
        order.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(both(&v, &w, &w.c), STALE);
    }
    // A device that starts here with all of them.
    for order in orders(&[&before, &rival, &removal, &missing]) {
        let mut v = ov(Some(w.a.device_id()), None);
        gv(&mut v, &w, &g);
        order.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Applied));
        let gone = [Err(ErrorCode::KeyPackageRecipientMismatch); 2];
        assert_eq!(both(&v, &w, &w.c), gone);
    }
}

/// `a` took `b` out; `b` did not know and went on, and `c` stands on what the
/// removal cut. No file would ever let that manifest act, so any closure of the
/// segment of `c` ends the wait, of its own level and above it too.
#[test]
fn a_closure_ends_the_wait_of_a_manifest_on_a_refused_one() {
    for level in [3, 4, 5] {
        let mut w = ow();
        let g = w.g.clone();
        let removal = nm(&g, |next| without(&w, next, &w.b));
        let removal = w.log.append(&w.a, 1, removal);
        // The removal wins its level.
        let second = grind(&mut w.log, &w.b, 1, &nm(&g, |_| {}), |s| {
            s.entry_ref.entry_hash > removal.entry_ref.entry_hash
        });
        let cut = w.log.append(&w.b, 1, nm(&second, |_| {}));
        let end = w.log.head(&ch(&w.c, 1));
        // It saw what the removal cut: that is here, and ends no wait either.
        let mut stuck = nm(&cut, |_| {});
        stuck.seen_heads = vec![cut.entry_ref];
        let stuck = w.log.append(&w.c, 1, stuck);
        let mut v = ov(Some(w.a.device_id()), None);
        for s in [&g, &removal, &second, &cut, &stuck] {
            gv(&mut v, &w, s);
        }
        v.reached_server_head();
        assert_eq!(v.outcome(&stuck.entry_ref), Some(EntryOutcome::Waiting));
        // The next segment of `c`, from the manifest of `level`.
        let mut last = removal;
        for seq in 3..=level {
            let next = nm(&last, |next| {
                if seq == level {
                    closes(next, end);
                }
            });
            last = w.log.append(&w.a, 1, next);
            gv(&mut v, &w, &last);
        }
        v.reached_server_head();
        let cut = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
        assert_eq!(v.outcome(&stuck.entry_ref), Some(cut), "{level}");
        assert_eq!(v.outcome(&last.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(both(&v, &w, &w.c), GIVEN);
    }
}

/// The manifest that the removal cut let a device in, and its certificate is not
/// here: the one on top of it lacks that, whatever became of the other, and waits
/// until it comes.
#[test]
fn a_manifest_on_a_refused_one_waits_for_a_certificate() {
    let mut w = ow();
    let g = w.g.clone();
    let new = Signer::new(7, ACC, Uuid::from_u128(0x70), &["pim"]);
    let removal = w
        .log
        .append(&w.a, 1, nm(&g, |next| without(&w, next, &w.b)));
    let second = grind(&mut w.log, &w.b, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash > removal.entry_ref.entry_hash
    });
    let lets_in = nm(&second, |next| {
        let mut slot = slot_of(&new);
        slot.chain_segment = next.manifest_seq;
        next.members[0].devices.push(slot);
    });
    let lets_in = w.log.append(&w.b, 1, lets_in);
    let end = w.log.head(&ch(&w.c, 1));
    let stuck = w.log.append(&w.c, 1, nm(&lets_in, |_| {}));
    let third = w.log.append(&w.a, 1, nm(&removal, |_| {}));
    let last = w.log.append(&w.a, 1, nm(&third, |next| closes(next, end)));
    let cut = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
    for want in [EntryOutcome::Waiting, cut] {
        let mut v = ov(Some(w.a.device_id()), None);
        for s in [&g, &removal, &second, &lets_in, &stuck, &third, &last] {
            gv(&mut v, &w, s);
        }
        assert_eq!(v.outcome(&stuck.entry_ref), Some(want));
        w.certs.0.push(new.certificate.clone());
    }
}

/// `draft` by a newer writer: this version cannot read it.
fn by_newer(mut draft: Draft) -> Draft {
    draft.ext.set(0x8007, vec![1]);
    draft
}

/// A newer writer's control entry waits for a file: the entry under it, one below
/// that, or its manifest. Whom it takes out this version cannot tell, so nobody
/// gets a key. With the file the space stops until an update.
#[test]
fn what_a_newer_writer_signed_holds_every_key_back_while_it_waits() {
    for (way, kind) in [(0, true), (1, true), (2, true), (0, false)] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let late = match way {
            2 => w.log.append(&w.a, 1, nm(&g, |_| {})),
            _ => w.log.append(&w.b, 1, opd(mh, 0x7A6, vec![])),
        };
        let more = (way == 1).then(|| w.log.append(&w.b, 1, opd(mh, 0x7A7, vec![])));
        let over = if way == 2 { &late } else { &g };
        let unread = match kind {
            true => by_newer(nm(over, |next| without(&w, next, &w.c))),
            false => Draft::control(0x83, mh, Section::UnknownControl(vec![])),
        };
        let unread = w.log.append(&w.b, 1, unread);
        let mut v = ov(Some(w.a.device_id()), None);
        let here = [&g, &unread].into_iter().chain(&more);
        here.for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&unread.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(v.health(), SpaceHealth::Syncing);
        for to in [&w.a, &w.b, &w.c] {
            assert_eq!(both(&v, &w, to), STALE, "way {way}");
        }
        let account = one(&v, &g, PackageFor::Recovery(ACC));
        assert_eq!(account, Err(ErrorCode::ManifestStale));
        gv(&mut v, &w, &late);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
        assert_eq!(both(&v, &w, &w.c), [NOT_HIS; 2]);
    }
}

/// Nobody holds the keys back for good like that. A closure under the entry ends the
/// wait, by a manifest of its level or of a higher one, whether another entry holds the
/// place of the one it names or none does; and a device that is out holds nothing. The
/// price is a limit of the own store (2b «Выдача в своём хранилище»): an honest removal
/// cut like that is not seen by an old version, and `c` gets the key.
#[test]
fn a_closure_ends_the_wait_of_what_a_newer_writer_signed() {
    for (taken, level) in [(false, 2), (false, 3), (true, 2), (true, 3)] {
        let mut w = ow();
        let g = w.g.clone();
        let edit = |op| opd(g.entry_ref.entry_hash, op, vec![]);
        let first = taken.then(|| w.log.sign(&w.b, 1, edit(0x7A8)));
        let end = first.as_ref().map_or(gen0(&ch(&w.b, 1)), |s| s.entry_ref);
        let made_up = |w: &mut Ow| {
            w.log.append(&w.b, 1, edit(0x7A9));
            let removal = by_newer(nm(&g, |next| without(w, next, &w.c)));
            w.log.append(&w.b, 1, removal)
        };
        let removal = made_up(&mut w);
        let mut v = ov(Some(w.a.device_id()), None);
        let here = [&g, &removal].into_iter().chain(&first);
        here.for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(both(&v, &w, &w.c), STALE);
        let mut line = vec![g.clone()];
        for seq in 2..=level {
            let last = &line[line.len() - 1];
            let next = match seq == level {
                true => revoking(last, end.chain, end),
                false => nm(last, |_| {}),
            };
            line.push(w.log.append(&w.a, 1, next));
        }
        line.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        // A device that starts here, with one more from the same author.
        let again = made_up(&mut w);
        let mut other = ov(Some(w.a.device_id()), None);
        let here = [&again, &removal].into_iter().chain(&first).chain(&line);
        here.for_each(|s| gv(&mut other, &w, s));
        other.reached_server_head();
        let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        assert_eq!(other.outcome(&again.entry_ref), cut);
        for v in [&v, &other] {
            let outcome = v.outcome(&removal.entry_ref);
            assert_eq!(outcome, cut, "taken {taken}, {level}");
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(both(v, &w, &w.c), GIVEN);
        }
    }
}

/// The device of `b` was restored from a copy and signed twice at one place, and
/// then took `c` out over the second entry, at once or one more above it. That
/// entry is late: the removal waits for it, whoever holds the place, and by a newer
/// writer too. The first one names a checkpoint, which the others know nothing of.
#[test]
fn a_removal_waits_for_the_entry_under_it_whoever_holds_the_place() {
    for (newer, between) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = [&w.a, &w.b, &w.c].map(|s| ch(s, 1));
        let point = cpd(mh, pt(&w.log, &chains, 1, None, &[]), None);
        let point = w.log.append(&w.a, 1, point);
        let mut first = opd(mh, 0x7A3, vec![]);
        first.checkpoint_ref = Some(point.entry_ref.entry_hash);
        let first = w.log.sign(&w.b, 1, first);
        let second = w.log.append(&w.b, 1, opd(mh, 0x7A4, vec![]));
        let more = between.then(|| w.log.append(&w.b, 1, opd(mh, 0x7A5, vec![])));
        let mut removal = nm(&g, |next| without(&w, next, &w.c));
        if newer {
            removal = by_newer(removal);
        }
        let removal = w.log.append(&w.b, 1, removal);
        let here: Vec<&Signed> = [&first, &removal].into_iter().chain(&more).collect();
        for order in orders(&here) {
            let mut v = ov(Some(w.a.device_id()), None);
            [&g, &point].iter().for_each(|s| gv(&mut v, &w, s));
            order.iter().for_each(|s| gv(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
            assert_eq!(v.health(), SpaceHealth::Syncing);
            assert_eq!(both(&v, &w, &w.c), STALE, "newer {newer}");
            assert_eq!(both(&v, &w, &w.b), if newer { STALE } else { GIVEN });
            gv(&mut v, &w, &second);
            v.reached_server_head();
            let fork = SpaceHealth::IntegrityError(ErrorCode::LogFork);
            assert_eq!(v.health(), fork);
            assert_ne!(both(&v, &w, &w.c), GIVEN);
        }
    }
}

/// `a` takes `c` out, and beside that `c` opens its next segment by a manifest that
/// wins the level. It is out all the same, until the main branch lets it in again.
#[test]
fn a_new_segment_beside_its_removal_gets_a_device_no_key() {
    let mut w = ow();
    let g = w.g.clone();
    let removal = nm(&g, |next| without(&w, next, &w.c));
    let removal = w.log.append(&w.a, 1, removal);
    let moved = nm(&g, |next| moves(&w, next, &w.c, 1));
    let moved = grind(&mut w.log, &w.c, 1, &moved, |s| {
        s.entry_ref.entry_hash < removal.entry_ref.entry_hash
    });
    let gone = [Err(ErrorCode::KeyPackageRecipientMismatch); 2];
    let mut v = ov(Some(w.a.device_id()), None);
    [&g, &removal, &moved]
        .iter()
        .for_each(|s| gv(&mut v, &w, s));
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&moved.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(both(&v, &w, &w.c), gone);
    assert_eq!(both(&v, &w, &w.b), GIVEN);
    let again = nm(&moved, |next| {
        let devices = &mut next.members[0].devices;
        devices.retain(|d| d.device_id != w.c.device_id());
        closes(next, gen0(&ch(&w.c, 2)));
    });
    let again = w.log.append(&w.a, 1, again);
    gv(&mut v, &w, &again);
    v.reached_server_head();
    assert_eq!(both(&v, &w, &w.c), gone);
    let back = nm(&again, |next| {
        let mut slot = slot_of(&w.c);
        slot.chain_segment = next.manifest_seq;
        next.members[0].devices.push(slot);
        next.members[0].devices.sort_by_key(|d| d.device_id);
    });
    let back = w.log.append(&w.a, 1, back);
    gv(&mut v, &w, &back);
    v.reached_server_head();
    assert_eq!(v.outcome(&back.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(both(&v, &w, &w.c), GIVEN);
}

/// `c` took `a` out by a file that is late, and then `b`, over a manifest that a
/// closure of `a` cut. The file takes that closure away and the removal acts:
/// until it comes no closure of the levels above ends the wait.
#[test]
fn a_removal_past_a_gap_waits_though_the_one_under_it_is_refused() {
    let mut w = ow();
    let g = w.g.clone();
    let late = nm(&g, |next| without(&w, next, &w.a));
    let late = w.log.append(&w.c, 1, late);
    // The manifest of `a` wins the level.
    let first = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < late.entry_ref.entry_hash
    });
    let cuts = nm(&first, |next| moves(&w, next, &w.b, 1));
    let cuts = w.log.append(&w.a, 1, cuts);
    let third = grind(&mut w.log, &w.b, 1, &nm(&first, |_| {}), |s| {
        s.entry_ref.entry_hash > cuts.entry_ref.entry_hash
    });
    let cut = w.log.append(&w.b, 1, nm(&third, |_| {}));
    let removal = nm(&cut, |next| without(&w, next, &w.b));
    let removal = w.log.append(&w.c, 1, removal);
    let mut v = ov(Some(w.a.device_id()), None);
    for s in [&g, &first, &cuts, &third, &cut, &removal] {
        gv(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &w.b), STALE);
    // `a` closes the segment of `c` below what it has not got.
    let fourth = w.log.append(&w.a, 1, nm(&cuts, |_| {}));
    let ends = nm(&fourth, |next| {
        let slots = next.members[0].devices.iter_mut();
        for slot in slots.filter(|d| d.device_id == w.c.device_id()) {
            slot.chain_segment = next.manifest_seq;
        }
        closes(next, gen0(&ch(&w.c, 1)));
    });
    let ends = w.log.append(&w.a, 1, ends);
    for s in [&fourth, &ends] {
        gv(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.outcome(&ends.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &w.b), STALE);
    // Everything but the late file, and then all: the removal acts.
    let mut v = ov(Some(w.b.device_id()), None);
    for s in [&g, &first, &cuts, &third, &cut, &removal, &fourth, &ends] {
        gv(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Waiting));
    gv(&mut v, &w, &late);
    v.reached_server_head();
    assert_eq!(v.outcome(&removal.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
}

/// The same removal by `d`, which has nothing of its own missing: that it read the
/// late file, only the heads tell that are named by it, by its entry before, or by
/// the manifest under it, and the manifest that its entry before stands on.
#[test]
fn a_removal_waits_for_a_file_that_its_author_saw() {
    for told in 0..11 {
        let mut w = ow();
        let g = w.g.clone();
        let d = Signer::new(7, ACC, Uuid::from_u128(0x70), &["pim"]);
        w.certs.0.push(d.certificate.clone());
        let late = nm(&g, |next| without(&w, next, &w.a));
        let late = w.log.append(&w.c, 1, late);
        let lets_in = nm(&g, |next| {
            let mut slot = slot_of(&d);
            slot.chain_segment = next.manifest_seq;
            next.members[0].devices.push(slot);
        });
        // The manifest of `a` wins the level.
        let first = grind(&mut w.log, &w.a, 1, &lets_in, |s| {
            s.entry_ref.entry_hash < late.entry_ref.entry_hash
        });
        let mh = first.entry_ref.entry_hash;
        let cuts = nm(&first, |next| moves(&w, next, &w.b, 1));
        let cuts = w.log.append(&w.a, 1, cuts);
        // Of the chain of `c` only this is here: the late file is right below.
        let above = match told {
            8 => nm(&first, |_| {}),
            10 => cpd(mh, pt(&w.log, &[ch(&w.c, 1)], 1, None, &[]), None),
            _ => opd(mh, 0x7E0, vec![]),
        };
        let above = w.log.append(&w.c, 1, above);
        let third = grind(&mut w.log, &w.b, 1, &nm(&first, |_| {}), |s| {
            s.entry_ref.entry_hash > cuts.entry_ref.entry_hash
        });
        let head = if told % 2 == 0 { &late } else { &above }.entry_ref;
        let mut cut = nm(&third, |next| {
            if told == 5 {
                closes(next, head);
            }
        });
        if told == 4 {
            cut.seen_heads = vec![head];
        }
        let cut = w.log.append(&w.b, 1, cut);
        let mut edit = opd(mh, 0x7E1, vec![]);
        if told == 6 {
            // Its frontier is the head of `c`.
            let point = pt(&w.log, &[ch(&w.c, 1)], 1, None, &[]);
            edit = cpd(mh, point, None);
        }
        match told {
            8 => edit = opd(above.entry_ref.entry_hash, 0x7E1, vec![]),
            9 => edit = nm(&first, |next| closes(next, head)),
            _ => {}
        }
        let mut removal = nm(&cut, |next| {
            without(&w, next, &w.b);
            if told == 7 {
                closes(next, head);
            }
            next.closed_chains.sort_by_key(|c| c.chain);
        });
        match told {
            0 | 1 => removal.seen_heads = vec![head],
            2 | 3 => edit.seen_heads = vec![head],
            10 => removal.checkpoint_ref = Some(above.entry_ref.entry_hash),
            _ => {}
        }
        // As a manifest it loses its level.
        let edit = grind(&mut w.log, &d, 2, &edit, |s| {
            told != 9 || s.entry_ref.entry_hash > cuts.entry_ref.entry_hash
        });
        let removal = w.log.append(&d, 2, removal);
        let fourth = w.log.append(&w.a, 1, nm(&cuts, |_| {}));
        let ends = nm(&fourth, |next| closes(next, edit.entry_ref));
        let ends = w.log.append(&w.a, 1, ends);
        let mut all = vec![
            &g, &first, &cuts, &above, &third, &cut, &edit, &removal, &fourth, &ends,
        ];
        for want in [EntryOutcome::Waiting, EntryOutcome::Applied] {
            let mut v = ov(Some(w.a.device_id()), None);
            all.iter().for_each(|s| gv(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.outcome(&removal.entry_ref), Some(want), "{told}");
            if want == EntryOutcome::Waiting {
                assert_eq!(v.outcome(&ends.entry_ref), Some(EntryOutcome::Applied));
                assert_eq!(both(&v, &w, &w.b), STALE, "{told}");
            } else {
                assert_eq!(v.health(), SpaceHealth::Ok);
            }
            all.push(&late);
        }
    }
}

/// What `d` read is here, but it needs a file that is not, and `d` had to have that
/// one too: a manifest needs the chains of those under it, the checkpoint it names
/// and the certificates of the devices it lets in. So it is with an entry here that
/// only an update reads (the last case).
#[test]
fn a_removal_waits_for_a_file_that_what_its_author_saw_needs() {
    for told in 0..6 {
        let mut w = ow();
        let g = w.g.clone();
        let [d, e, new] = [7, 8, 9].map(|n: u8| {
            let id = Uuid::from_u128(u128::from(n) << 4);
            Signer::new(n, ACC, id, &["pim"])
        });
        w.certs.0.push(d.certificate.clone());
        w.certs.0.push(e.certificate.clone());
        let lets_in = |next: &mut ManifestSection, signer: &Signer| {
            let mut slot = slot_of(signer);
            slot.chain_segment = next.manifest_seq;
            next.members[0].devices.push(slot);
        };
        let base = nm(&g, |next| {
            lets_in(next, &d);
            lets_in(next, &e);
        });
        let base = w.log.append(&w.a, 1, base);
        let mut all = vec![g, base.clone()];
        let point = pt(&w.log, &[ch(&w.c, 1), ch(&e, 2)], 1, None, &[]);
        let point = cpd(base.entry_ref.entry_hash, point, None);
        let point = (told == 2).then(|| w.log.append(&e, 2, point));
        if told == 5 {
            let unknown = Section::UnknownControl(vec![]);
            let unknown = Draft::control(0x83, base.entry_ref.entry_hash, unknown);
            all.push(w.log.append(&w.c, 1, unknown));
        }
        let mut takes_out = nm(&base, |next| {
            without(&w, next, &w.a);
            if told == 3 || told == 4 {
                lets_in(next, &new);
            }
        });
        takes_out.checkpoint_ref = point.as_ref().map(|p| p.entry_ref.entry_hash);
        let takes_out = w.log.append(&w.c, 1, takes_out);
        // The manifest of `a` wins the level.
        let first = grind(&mut w.log, &w.a, 1, &nm(&base, |_| {}), |s| {
            s.entry_ref.entry_hash < takes_out.entry_ref.entry_hash
        });
        let mh = first.entry_ref.entry_hash;
        let cuts = nm(&first, |next| moves(&w, next, &w.b, 1));
        let cuts = w.log.append(&w.a, 1, cuts);
        // `c` goes on over it, and `e` over that.
        let above = w.log.append(&w.c, 1, nm(&first, |_| {}));
        let over = w.log.append(&e, 2, nm(&above, |_| {}));
        let theirs = opd(above.entry_ref.entry_hash, 0x7E0, vec![]);
        let theirs = w.log.append(&e, 2, theirs);
        let third = grind(&mut w.log, &w.b, 1, &nm(&first, |_| {}), |s| {
            s.entry_ref.entry_hash > cuts.entry_ref.entry_hash
        });
        let cut = w.log.append(&w.b, 1, nm(&third, |_| {}));
        let mut edit = opd(mh, 0x7E1, vec![]);
        let mut removal = nm(&cut, |next| without(&w, next, &w.b));
        match told {
            0 | 4 => edit.manifest_hash = over.entry_ref.entry_hash,
            1 => removal.seen_heads = vec![theirs.entry_ref],
            _ => removal.seen_heads = vec![takes_out.entry_ref],
        }
        let edit = w.log.append(&d, 2, edit);
        let removal = w.log.append(&d, 2, removal);
        // Only a closure below what is unknown lets the others go on.
        let fourth = nm(&cuts, |next| {
            if told == 5 {
                let devices = &mut next.members[0].devices;
                devices.retain(|slot| slot.device_id != w.c.device_id());
                closes(next, gen0(&ch(&w.c, 1)));
            }
        });
        let fourth = w.log.append(&w.a, 1, fourth);
        let ends = nm(&fourth, |next| closes(next, edit.entry_ref));
        let ends = w.log.append(&w.a, 1, ends);
        // Late are the manifest that takes `a` out, its checkpoint, or the
        // certificate of the device it lets in.
        let late = match (told, point) {
            (0 | 1, _) => Some(takes_out),
            (_, point) => {
                all.push(takes_out);
                point
            }
        };
        all.extend([first, cuts, above, over, theirs, third, cut, edit]);
        all.extend([removal.clone(), fourth, ends.clone()]);
        for want in [EntryOutcome::Waiting, EntryOutcome::Applied] {
            let mut v = ov(Some(w.a.device_id()), None);
            all.iter().for_each(|s| gv(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.outcome(&removal.entry_ref), Some(want), "{told}");
            if want == EntryOutcome::Waiting {
                assert_eq!(v.outcome(&ends.entry_ref), Some(EntryOutcome::Applied));
                assert_eq!(both(&v, &w, &w.b), STALE, "{told}");
            } else {
                assert_eq!(v.health(), SpaceHealth::Ok);
            }
            if told == 5 {
                break;
            }
            all.extend(late.clone());
            w.certs.0.push(new.certificate.clone());
        }
    }
}

/// The removal repeats a closure of a manifest that is not here yet, below what the
/// history of its own branch says. It waits when `d` tells of that manifest;
/// otherwise the closure is only wrong, and holds nobody.
#[test]
fn a_removal_waits_for_a_late_manifest_whose_closure_it_repeats() {
    let mut w = ow();
    let g = w.g.clone();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x70), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let base = nm(&g, |next| {
        let mut slot = slot_of(&d);
        slot.chain_segment = next.manifest_seq;
        next.members[0].devices.push(slot);
    });
    let base = w.log.append(&w.a, 1, base);
    // `c` takes `a` out, and a manifest of `a` wins the level.
    let late = nm(&base, |next| without(&w, next, &w.a));
    let late = w.log.append(&w.c, 1, late);
    let first = grind(&mut w.log, &w.a, 1, &nm(&base, |_| {}), |s| {
        s.entry_ref.entry_hash < late.entry_ref.entry_hash
    });
    // `d` carries that over, and takes `b` out too.
    let mut removal = nm(&first, |next| {
        let devices = &mut next.members[0].devices;
        devices.retain(|slot| slot.device_id != w.a.device_id());
        closes(next, base.entry_ref);
        without(&w, next, &w.b);
    });
    for (told, want, key) in [
        (false, EntryOutcome::Discarded, [Ok(()); 2]),
        (true, EntryOutcome::Waiting, STALE),
    ] {
        removal.seen_heads = told.then_some(late.entry_ref).into_iter().collect();
        let removal = w.log.sign(&d, 2, removal.clone());
        let mut v = ov(Some(w.c.device_id()), None);
        for s in [&g, &base, &first, &removal] {
            gv(&mut v, &w, s);
        }
        v.reached_server_head();
        assert_eq!(v.outcome(&removal.entry_ref), Some(want));
        assert_eq!(both(&v, &w, &w.b), key);
        gv(&mut v, &w, &late);
        v.reached_server_head();
        let outcome = v.outcome(&removal.entry_ref);
        assert_eq!(outcome, Some(EntryOutcome::Applied));
        assert_eq!(v.health(), SpaceHealth::Ok);
    }
}

/// A closure that a manifest only repeats does not tell what its author read: its
/// anchor may be lost, and the wait on a refused manifest still ends.
#[test]
fn a_repeated_closure_holds_no_manifest_on_a_refused_one() {
    let mut w = ow();
    let g = w.g.clone();
    let lost = opd(g.entry_ref.entry_hash, 0x7E0, vec![]);
    w.log.append(&w.c, 1, lost);
    let base = nm(&g, |next| moves(&w, next, &w.c, 1));
    let base = w.log.append(&w.a, 1, base);
    let removal = nm(&base, |next| {
        without(&w, next, &w.b);
        next.closed_chains.sort_by_key(|c| c.chain);
    });
    let removal = w.log.append(&w.a, 1, removal);
    let third = grind(&mut w.log, &w.b, 1, &nm(&base, |_| {}), |s| {
        s.entry_ref.entry_hash > removal.entry_ref.entry_hash
    });
    let refused = w.log.append(&w.b, 1, nm(&third, |_| {}));
    let stuck = w.log.append(&w.c, 2, nm(&refused, |_| {}));
    let fourth = w.log.append(&w.a, 1, nm(&removal, |_| {}));
    let ends = nm(&fourth, |next| closes(next, gen0(&ch(&w.c, 2))));
    let ends = w.log.append(&w.a, 1, ends);
    let mut v = ov(Some(w.a.device_id()), None);
    for s in [
        &g, &base, &removal, &third, &refused, &stuck, &fourth, &ends,
    ] {
        gv(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&ends.entry_ref), Some(EntryOutcome::Applied));
    let cut = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
    assert_eq!(v.outcome(&stuck.entry_ref), Some(cut));
}

/// `c` was taken out and let in again: a removal of a lower number is of the
/// device it was before.
#[test]
fn a_waiting_manifest_says_nothing_of_a_device_that_came_back_later() {
    let mut w = ow();
    let g = w.g.clone();
    let before = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let waits = nm(&before, |next| without(&w, next, &w.c));
    let waits = w.log.append(&w.b, 1, waits);
    let same = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let out = nm(&same, |next| without(&w, next, &w.c));
    let out = w.log.append(&w.a, 1, out);
    let back = nm(&out, |next| {
        let mut slot = slot_of(&w.c);
        slot.chain_segment = next.manifest_seq;
        next.members[0].devices.push(slot);
    });
    let back = w.log.append(&w.a, 1, back);
    let mut v = ov(Some(w.a.device_id()), None);
    let log = [&g, &waits, &same, &out, &back];
    log.iter().for_each(|s| gv(&mut v, &w, s));
    v.reached_server_head();
    assert_eq!(v.outcome(&waits.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(both(&v, &w, &w.c), GIVEN);
}

#[test]
fn a_waiting_manifest_without_the_account_holds_its_recovery_key_back() {
    let mut w = ow();
    let g = w.g.clone();
    let recovery = PackageFor::Recovery(ACC);
    for (named, want) in [(true, Ok(())), (false, Err(ErrorCode::ManifestStale))] {
        let mut draft = over_nothing(&w);
        if let Section::Manifest(next) = &mut draft.section
            && !named
        {
            next.members[0].account_identity_hash = [0xEE; 32];
        }
        let waits = w.log.sign(&w.b, 1, draft);
        let mut v = ov(Some(w.a.device_id()), None);
        [&g, &waits].iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert_eq!(v.outcome(&waits.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(one(&v, &g, recovery), want);
    }
}
