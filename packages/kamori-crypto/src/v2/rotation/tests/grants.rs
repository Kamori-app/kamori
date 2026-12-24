//! The key of an epoch given outside a rotation (2b «Выдача пакетов вне смены
//! ключей»): sealed under the epoch of a view, to recipients of the current
//! manifest alone.

use super::*;

/// Epoch 2 is open, and `b` has added the device `b2` since. Gives `b2`, the
/// key of epoch 2, that rotation and the manifest that added the device.
fn with_new_device(w: &mut World) -> (Signer, SealedEpoch, Signed, Signed) {
    let new = NewEpoch::generate(SPACE, 2);
    let second = rotation(&w.genesis, &new);
    let second = w.log.append(&w.c1, 1, second);
    let sealed = new.seal(&second.entry, &w.known).expect("sealed");
    let b2 = Signer::new(5, w.b.hash, Uuid::from_u128(0x21), &["pim"]);
    let added = adds(w, &second, &b2);
    (b2, sealed, second, added)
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

/// Each package names the manifest that opened its epoch, not the one that let
/// the recipient in.
#[test]
fn a_key_is_sealed_to_each_recipient_asked_for() {
    let mut w = world();
    let (b2, second_key, second, added) = with_new_device(&mut w);
    let v = view(&w, &[&w.genesis, &second, &added]);
    let (_, current) = v.current_manifest().expect("a manifest");
    let asked = [device(&b2), recovery(&w.b), device(&w.a2)];
    let to: Vec<PackageFor> = asked.iter().map(|(to, _)| to.package_for()).collect();
    for (s, key) in [(&w.genesis, &w.first.key), (&second, &second_key.key)] {
        let epoch = epoch(&v, s);
        let sealed = seal_epoch(&epoch, key, &to, current, &w.known).expect("sealed");
        let named: Vec<PackageFor> = sealed.iter().map(|(to, _)| *to).collect();
        assert_eq!(named, to);
        for ((to, sk), (_, package)) in asked.iter().zip(&sealed) {
            assert_eq!(accept(&epoch, to, sk, package), Ok(key.clone()));
        }
    }
    let epoch = epoch(&v, &added);
    let none = seal_epoch(&epoch, &second_key.key, &[], current, &w.known);
    assert_eq!(none, Ok(vec![]));
}

#[test]
fn a_key_the_epoch_does_not_commit_to_is_not_sealed() {
    let mut w = world();
    let (b2, second_key, second, added) = with_new_device(&mut w);
    let v = view(&w, &[&w.genesis, &second, &added]);
    let (_, current) = v.current_manifest().expect("a manifest");
    let to = [PackageFor::Device(b2.certificate_hash)];
    let stranger = PackageFor::Device([0x77; 32]);
    let mismatch = Err(ErrorCode::EpochKeyCommitmentMismatch);
    let wrong = [
        (&w.genesis, *second_key.key),
        (&second, *w.first.key),
        (&second, [7; 32]),
    ];
    for (s, key) in wrong {
        // Whoever it is for.
        for to in [&to[..], &[stranger], &[]] {
            let got = seal_epoch(&epoch(&v, s), &key, to, current, &w.known);
            assert_eq!(got, mismatch);
        }
    }
}

/// The lookup knows every one of them: only the manifest tells.
#[test]
fn a_key_is_sealed_to_nobody_beside_the_manifest() {
    let mut w = world();
    let (b2, _, second, added) = with_new_device(&mut w);
    let gone = after(&added, |next| take_out(&w, next, &w.a2));
    let gone = w.log.append(&w.c1, 1, gone);
    let v = view(&w, &[&w.genesis, &second, &added, &gone]);
    let (_, current) = v.current_manifest().expect("a manifest");
    let first = epoch(&v, &w.genesis);
    let seal = |to: &[PackageFor], section: &ManifestSection| {
        let sealed = seal_epoch(&first, &w.first.key, to, section, &w.known);
        sealed.map(|sealed| sealed.len())
    };
    let (new, b1) = (b2.certificate_hash, w.b1.certificate_hash);
    let good = [PackageFor::Device(new), PackageFor::Device(b1)];
    assert_eq!(seal(&good, current), Ok(2));
    let bad = [
        // Out of the space, and named in it before.
        PackageFor::Device(w.a2.certificate_hash),
        PackageFor::Device([0x77; 32]),
        // Of the other kind.
        PackageFor::Recovery(new),
        PackageFor::Device(w.b.hash),
        // Named already.
        good[0],
    ];
    for one in bad {
        for at in 1..=good.len() {
            let mut to = good.to_vec();
            to.insert(at, one);
            let refused = Err(ErrorCode::KeyPackageRecipientMismatch);
            assert_eq!(seal(&to, current), refused, "{one:?} at {at}");
        }
    }
    // Not in the manifest before the one that added it either.
    let refused = Err(ErrorCode::KeyPackageRecipientMismatch);
    assert_eq!(seal(&good, section_of(&second)), refused);
}

#[test]
fn a_lying_or_poor_lookup_gets_no_key_sealed() {
    let mut w = world();
    let (b2, _, second, added) = with_new_device(&mut w);
    let v = view(&w, &[&w.genesis, &second, &added]);
    let (_, current) = v.current_manifest().expect("a manifest");
    let first = epoch(&v, &w.genesis);
    let (new, b) = (b2.certificate_hash, w.b.hash);
    let to = [
        PackageFor::Device(w.b1.certificate_hash),
        PackageFor::Device(new),
        PackageFor::Recovery(b),
    ];
    let seal = |keys: &dyn RecipientKeys| {
        let sealed = seal_epoch(&first, &w.first.key, &to, current, keys);
        sealed.map(|sealed| sealed.len())
    };
    assert_eq!(seal(&w.known), Ok(3));
    // The device of the right id with keys of somebody else.
    let attacker = Signer::new(9, w.b.hash, b2.device_id(), &["pim"]);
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
        assert_eq!(seal(&lying), Err(ErrorCode::IdentityMismatch));
    }
    let (known, unknown) = (&w.known, Err(ErrorCode::LogReferenceUnknown));
    let (mut devices, mut accounts) = (known.devices.clone(), known.accounts.clone());
    devices.retain(|c| c.hash() != new);
    accounts.retain(|a| a.hash() != b);
    let poor = [
        (devices, known.accounts.clone()),
        (known.devices.clone(), accounts),
    ];
    for (devices, accounts) in poor {
        assert_eq!(seal(&Directory { devices, accounts }), unknown);
    }
}
