//! The key of an epoch given outside a rotation (2b «Выдача пакетов вне смены
//! ключей»): the view finds the epoch and who is in the space now, and the
//! caller has no way to say it instead.

use super::*;
use ErrorCode::*;

const NOT_NAMED: Option<ErrorCode> = Some(KeyPackageRecipientMismatch);

/// The view of the device `by`, at the server's head.
pub(super) fn at_head(w: &World, by: &Signer, list: &[&Signed]) -> SpaceView {
    let mut v = view_by(w, Some(identity(by)), list);
    v.reached_server_head();
    v
}

fn identity(signer: &Signer) -> OwnIdentity {
    OwnIdentity {
        device_id: signer.device_id(),
        account_identity_hash: signer.certificate.account_identity_hash,
    }
}

pub(super) fn of_device(signer: &Signer) -> PackageFor {
    PackageFor::Device(signer.certificate_hash)
}

/// `v` seals the key of the first epoch to each of `to`.
fn first_to(v: &SpaceView, w: &World, to: &[PackageFor]) -> Result<usize, ErrorCode> {
    let opened_by = &w.genesis.entry_ref.entry_hash;
    let sealed = v.seal_epoch(opened_by, &w.first.key, to, &w.known);
    sealed.map(|sealed| sealed.len())
}

/// The manifest after `prev` in which `b` adds its device `new`.
pub(super) fn adds(w: &mut World, prev: &Signed, new: &Signer) -> Signed {
    let b = w.b.hash;
    let draft = after(prev, |next| {
        let segment = next.manifest_seq;
        let mut members = next.members.iter_mut();
        let of_b = members.find(|m| m.account_identity_hash == b);
        of_b.expect("a member").devices.push(slot(new, segment));
    });
    w.known.devices.push(new.certificate.clone());
    w.log.append(&w.b1, 1, draft)
}

/// Epoch 2 is open, and `b` has added the device `b2` since.
struct Later {
    b2: Signer,
    second: Signed,
    second_key: SealedEpoch,
    added: Signed,
}

fn later(w: &mut World) -> Later {
    let new = NewEpoch::generate(SPACE, 2);
    let second = rotation(&w.genesis, &new);
    let second = w.log.append(&w.c1, 1, second);
    let second_key = new.seal(&second.entry, &w.known).expect("sealed");
    let b2 = Signer::new(5, w.b.hash, Uuid::from_u128(0x21), &["pim"]);
    let added = adds(w, &second, &b2);
    Later {
        b2,
        second,
        second_key,
        added,
    }
}

impl Later {
    fn log<'a>(&'a self, w: &'a World) -> [&'a Signed; 3] {
        [&w.genesis, &self.second, &self.added]
    }
}

/// Each package names the manifest that opened its epoch, not the one that let
/// the recipient in.
#[test]
fn a_key_is_sealed_to_each_recipient_asked_for() {
    let mut w = world();
    let l = later(&mut w);
    let v = at_head(&w, &w.a1, &l.log(&w));
    let asked = [device(&l.b2), recovery(&w.b), device(&w.a2)];
    let to: Vec<PackageFor> = asked.iter().map(|(to, _)| to.package_for()).collect();
    for (s, key) in [(&w.genesis, &w.first.key), (&l.second, &l.second_key.key)] {
        let sealed = v.seal_epoch(&s.entry_ref.entry_hash, key, &to, &w.known);
        let sealed = sealed.expect("sealed");
        let named: Vec<PackageFor> = sealed.iter().map(|(to, _)| *to).collect();
        assert_eq!(named, to);
        for ((to, sk), (_, package)) in asked.iter().zip(&sealed) {
            assert_eq!(accept(&epoch(&v, s), to, sk, package), Ok(key.clone()));
        }
    }
    assert_eq!(first_to(&v, &w, &[]), Ok(0));
}

#[test]
fn a_key_the_epoch_does_not_commit_to_is_not_sealed() {
    let mut w = world();
    let l = later(&mut w);
    let v = at_head(&w, &w.a1, &l.log(&w));
    let (first, second) = (&w.genesis.entry_ref, &l.second.entry_ref);
    for (opened_by, key) in [
        (first, &*l.second_key.key),
        (second, &*w.first.key),
        (second, &[7; 32]),
    ] {
        for to in [&[of_device(&l.b2)][..], &[]] {
            let got = v.seal_epoch(&opened_by.entry_hash, key, to, &w.known);
            assert_eq!(got, Err(EpochKeyCommitmentMismatch));
        }
    }
    // An epoch is named by the manifest that opened it, and by no other.
    for hash in [l.added.entry_ref.entry_hash, [0x55; 32]] {
        for to in [&[of_device(&l.b2)][..], &[]] {
            let got = v.seal_epoch(&hash, &l.second_key.key, to, &w.known);
            assert_eq!(got, Err(LogReferenceUnknown));
        }
    }
}

/// The lookup knows every one of them: only the manifest tells.
#[test]
fn a_key_is_sealed_to_nobody_beside_the_manifest() {
    let mut w = world();
    let l = later(&mut w);
    let v = at_head(&w, &w.a1, &l.log(&w));
    let good = [of_device(&l.b2), of_device(&w.b1)];
    assert_eq!(first_to(&v, &w, &good), Ok(2));
    let bad = [
        PackageFor::Device([0x77; 32]),
        // Of the other kind.
        PackageFor::Recovery(l.b2.certificate_hash),
        PackageFor::Device(w.b.hash),
        // Named already.
        good[0],
    ];
    for one in bad {
        for at in 1..=good.len() {
            let mut to = good.to_vec();
            to.insert(at, one);
            let got = first_to(&v, &w, &to);
            assert_eq!(got.err(), NOT_NAMED, "{one:?} at {at}");
        }
    }
    // An editor's device gives to its own account alone.
    let v = at_head(&w, &w.b1, &l.log(&w));
    assert_eq!(first_to(&v, &w, &good), Ok(2));
    let to = [good[0], of_device(&w.a2)];
    assert_eq!(first_to(&v, &w, &to), Err(LogAuthorNotPermitted));
}

/// `a2` had every key once. A rotation is due then, and who is left gets the
/// key of the epoch all the same.
#[test]
fn a_removed_device_gets_no_key() {
    let mut w = world();
    let l = later(&mut w);
    let gone = after(&l.added, |next| take_out(&w, next, &w.a2));
    let gone = w.log.append(&w.c1, 1, gone);
    let to = [of_device(&l.b2), of_device(&w.a2)];
    // The same view, before and after it reads of the removal.
    let mut v = at_head(&w, &w.a1, &l.log(&w));
    assert_eq!(first_to(&v, &w, &to), Ok(2));
    give(&mut v, &w, &gone);
    assert!(v.rotation_due());
    assert_eq!(first_to(&v, &w, &to).err(), NOT_NAMED);
    assert_eq!(first_to(&v, &w, &to[1..]).err(), NOT_NAMED);
    assert_eq!(first_to(&v, &w, &to[..1]), Ok(1));
    // Nor does it give one.
    let v = at_head(&w, &w.a2, &[&w.genesis, &l.second, &l.added, &gone]);
    assert_eq!(first_to(&v, &w, &to[..1]), Err(LogAuthorNotPermitted));
}

/// Until the server's head the removal may be still to come.
#[test]
fn no_key_is_sealed_before_the_whole_log_is_read() {
    let mut w = world();
    let l = later(&mut w);
    let mut v = view_by(&w, Some(identity(&w.a1)), &l.log(&w));
    assert_eq!(v.write_gate(), WriteGate::Open);
    let to = [of_device(&l.b2)];
    assert_eq!(first_to(&v, &w, &to), Err(LogReferenceUnknown));
    v.reached_server_head();
    assert_eq!(first_to(&v, &w, &to), Ok(1));
}

/// The cloud holds back every key while it knows of a manifest that waits, or
/// has one it cannot check, whoever that takes out.
#[test]
fn a_removal_not_accepted_yet_holds_every_key_back() {
    let mut w = world();
    let g = w.genesis.clone();
    let before = w.log.append(&w.c1, 1, after(&g, |_| {}));
    let gone = after(&before, |next| take_out(&w, next, &w.a2));
    let gone = w.log.append(&w.c1, 1, gone);
    let everyone = [&w.a1, &w.a2, &w.b1].map(of_device);
    let refused = |v: &SpaceView, code: ErrorCode| {
        for to in everyone {
            assert_eq!(first_to(v, &w, &[to]), Err(code));
        }
    };
    let mut v = at_head(&w, &w.a1, &[&g]);
    assert_eq!(first_to(&v, &w, &everyone), Ok(3));
    // At once, and at the next head.
    give(&mut v, &w, &gone);
    refused(&v, ManifestStale);
    v.reached_server_head();
    refused(&v, ManifestStale);
    give(&mut v, &w, &before);
    assert_eq!(first_to(&v, &w, &everyone[1..2]).err(), NOT_NAMED);
    assert_eq!(first_to(&v, &w, &everyone[2..]), Ok(1));
    // Without the certificate of its author.
    let mut poor = Directory {
        devices: w.known.devices.clone(),
        accounts: vec![],
    };
    poor.devices.retain(|c| c.hash() != w.c1.certificate_hash);
    let mut v = at_head(&w, &w.a1, &[&g]);
    for s in [&before, &gone] {
        v.ingest(&s.body, &s.signature, &poor).unwrap();
    }
    refused(&v, LogAuthorNotPermitted);
}

/// Two spaces of the same people: nothing of one passes in the other.
#[test]
fn a_view_seals_nothing_of_another_space() {
    let mut w = world();
    let l = later(&mut w);
    let other = world_of(Uuid::from_u128(2));
    let v = at_head(&other, &other.a1, &[&other.genesis]);
    let (here, there) = (&other.genesis.entry_ref, &w.genesis.entry_ref);
    let b1 = [of_device(&w.b1)];
    let seal = |opened_by: &[u8; 32], key: &[u8; 32], to: &[PackageFor]| {
        let sealed = v.seal_epoch(opened_by, key, to, &w.known);
        sealed.map(|sealed| sealed.len())
    };
    assert_eq!(seal(&here.entry_hash, &other.first.key, &b1), Ok(1));
    // Its device, its epoch, its key.
    let b2 = [of_device(&l.b2)];
    let got = seal(&here.entry_hash, &other.first.key, &b2);
    assert_eq!(got.err(), NOT_NAMED);
    let got = seal(&there.entry_hash, &w.first.key, &b1);
    assert_eq!(got, Err(LogReferenceUnknown));
    let got = seal(&here.entry_hash, &w.first.key, &b1);
    assert_eq!(got, Err(EpochKeyCommitmentMismatch));
}

/// The rules accept a manifest and a stop holds it back: `current_manifest`
/// gives it, for a draft to stand on, and no key is sealed over it.
#[test]
fn a_manifest_held_back_by_a_stop_gets_nobody_a_key() {
    for removes in [false, true] {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        // Two entries at one place of `c1`.
        let fork = [0x70, 0x71].map(|stream| {
            let draft = Draft::ordinary(mh, Uuid::from_u128(stream), vec![]);
            w.log.sign(&w.c1, 1, draft)
        });
        let b2 = Signer::new(5, w.b.hash, Uuid::from_u128(0x21), &["pim"]);
        let held = if removes {
            let draft = after(&g, |next| take_out(&w, next, &w.b1));
            w.log.append(&w.a1, 1, draft)
        } else {
            adds(&mut w, &g, &b2)
        };
        let mut v = at_head(&w, &w.a1, &[&g]);
        assert_eq!(first_to(&v, &w, &[of_device(&w.a2)]), Ok(1));
        for s in [&fork[0], &fork[1], &held] {
            give(&mut v, &w, s);
        }
        v.reached_server_head();
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        let current = v.current_manifest().map(|(hash, _)| hash);
        assert_eq!(current, Some(held.entry_ref.entry_hash));
        assert_eq!(v.outcome(&held.entry_ref), Some(EntryOutcome::Waiting));
        for to in [&b2, &w.b1, &w.a2] {
            let got = first_to(&v, &w, &[of_device(to)]);
            assert_eq!(got, Err(LogAuthorNotPermitted), "removes: {removes}");
        }
    }
}

#[test]
fn a_lying_or_poor_lookup_gets_no_key_sealed() {
    let mut w = world();
    let l = later(&mut w);
    let v = at_head(&w, &w.b1, &l.log(&w));
    let (new, b) = (l.b2.certificate_hash, w.b.hash);
    let to = [
        of_device(&w.b1),
        PackageFor::Device(new),
        PackageFor::Recovery(b),
    ];
    let seal = |keys: &dyn RecipientKeys| {
        let opened_by = &w.genesis.entry_ref.entry_hash;
        let sealed = v.seal_epoch(opened_by, &w.first.key, &to, keys);
        sealed.map(|sealed| sealed.len())
    };
    assert_eq!(seal(&w.known), Ok(3));
    // The device of the right id with keys of somebody else.
    let attacker = Signer::new(9, w.b.hash, l.b2.device_id(), &["pim"]);
    let mut stolen = w.b.identity.clone();
    stolen.recovery_kem_public_key = attacker.certificate.kem_public_key.clone();
    let lies = [
        (Some((new, attacker.certificate.clone())), None),
        (None, Some((b, stolen))),
    ];
    for (device, account) in lies {
        let honest = &w.known;
        let lying = Lying {
            honest,
            device,
            account,
        };
        assert_eq!(seal(&lying), Err(IdentityMismatch));
    }
    let known = &w.known;
    let (mut devices, mut accounts) = (known.devices.clone(), known.accounts.clone());
    devices.retain(|c| c.hash() != new);
    accounts.retain(|a| a.hash() != b);
    let poor = [
        (devices, known.accounts.clone()),
        (known.devices.clone(), accounts),
    ];
    for (devices, accounts) in poor {
        let got = seal(&Directory { devices, accounts });
        assert_eq!(got, Err(LogReferenceUnknown));
    }
}
