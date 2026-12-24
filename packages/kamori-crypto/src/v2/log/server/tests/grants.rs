//! Packages outside a rotation (2b «Выдача пакетов вне смены ключей»): who may
//! give one to whom, for which epoch, and nothing kept of a refused request.

use super::*;
use crate::rotation_bounds::{ROTATION_PACKAGE_MAX_COUNT, ROTATION_REQUEST_MAX_BYTES};
use crate::v2::log::bounds::PACKAGE_GRANT_EPOCH_MAX;

type Grant = Vec<([u8; 32], PackageFor, Vec<u8>)>;

impl World {
    fn grant(&mut self, issuer: Uuid, list: &Grant) -> Result<Vec<AcceptedPackages>, ErrorCode> {
        let list: Vec<_> = list.iter().map(|(e, to, p)| (*e, *to, &p[..])).collect();
        self.space.grant_packages(&issuer, &list)
    }

    /// The request is refused with `code` and leaves nothing.
    fn refuses(&mut self, issuer: Uuid, list: &Grant, code: ErrorCode, what: &str) {
        let before = whole(&self.space);
        assert_eq!(self.grant(issuer, list), Err(code), "{what}");
        assert!(whole(&self.space) == before, "{what} left something");
    }

    /// The editor adds a device by a manifest without a rotation: it has no
    /// package yet.
    fn new_device(&mut self) -> Signer {
        let new = Signer::new(9, [0xB2; 32], Uuid::from_u128(0x22), &["pim"]);
        self.certs.0.push(new.certificate.clone());
        let added = self.manifest(Who::M, |m| {
            let chain_segment = m.manifest_seq;
            m.members[1].devices.push(DeviceSlot {
                chain_segment,
                ..slot(&new)
            });
        });
        assert_eq!(self.send(&added), Ok(added.entry_ref));
        self.mh = added.entry_ref.entry_hash;
        new
    }
}

fn device(signer: &Signer) -> PackageFor {
    PackageFor::Device(signer.certificate_hash)
}

const EDITOR: PackageFor = PackageFor::Recovery([0xB2; 32]);

#[test]
fn a_new_device_gets_every_epoch() {
    let mut w = world();
    let first = w.mh;
    let second = w.rotate(Who::O, |_| {}).entry_ref.entry_hash;
    let new = device(&w.new_device());
    let m = w.m.device_id();
    assert!(!w.space.holds(&first, &new) && !w.space.holds(&second, &new));
    let list = vec![
        (second, new, package(1)),
        (first, new, package(2)),
        (second, EDITOR, package(3)),
    ];
    let taken = |epoch_manifest, packages| AcceptedPackages {
        epoch_manifest,
        issuer: m,
        packages,
    };
    // One for each epoch, a pair that has a package already too.
    let both = [
        taken(second, vec![(new, package(1)), (EDITOR, package(3))]),
        taken(first, vec![(new, package(2))]),
    ];
    assert_eq!(w.grant(m, &list), Ok(both.to_vec()));
    assert!(w.space.holds(&first, &new) && w.space.holds(&second, &new));
    // Again: the caller keeps the last one beside the first.
    let again = vec![(first, new, package(4))];
    let last = taken(first, vec![(new, package(4))]);
    assert_eq!(w.grant(m, &again), Ok(vec![last]));
    assert_eq!(w.grant(m, &vec![]), Ok(vec![]));
}

#[test]
fn an_owner_gives_to_anyone_and_a_member_to_its_own_account() {
    let mut w = world();
    let epoch = w.mh;
    let all: Vec<PackageFor> = w.genesis.recipients().collect();
    let own = |who: Who| match who {
        Who::O | Who::O2 => all.clone(),
        Who::M => vec![EDITOR, device(&w.m)],
        Who::R => vec![PackageFor::Recovery([0xC3; 32]), device(&w.r)],
        Who::N => vec![],
    };
    let own = [Who::O, Who::O2, Who::M, Who::R].map(|who| (who, own(who)));
    for (who, own) in own {
        let issuer = w.signer(who).device_id();
        for to in &all {
            let list = vec![(epoch, *to, package(1))];
            match own.contains(to) {
                true => assert!(w.grant(issuer, &list).is_ok()),
                false => w.refuses(issuer, &list, LogAuthorNotPermitted, "another account"),
            }
        }
    }
}

#[test]
fn a_device_not_in_the_manifest_gives_nothing() {
    let mut w = world();
    let epoch = w.mh;
    let (r, to) = (w.r.device_id(), device(&w.r));
    let editor = vec![(epoch, EDITOR, package(1))];
    // Of the editor's account, but in no manifest.
    w.refuses(w.n.device_id(), &editor, LogAuthorNotPermitted, "not added");
    w.refuses(Uuid::nil(), &editor, LogAuthorNotPermitted, "unknown");
    let heads = w.frontier();
    let removal = w.manifest(Who::O, |m| takes_out(m, 2, &heads));
    assert_eq!(w.send(&removal), Ok(removal.entry_ref));
    let list = vec![(epoch, to, package(1))];
    w.refuses(r, &list, LogAuthorNotPermitted, "removed");
    // Nor does it get one, from an owner either.
    w.refuses(
        w.o.device_id(),
        &list,
        KeyPackageRecipientMismatch,
        "to a removed one",
    );
    // A space without a manifest has no devices.
    w.space = ServerSpace::genesis(SPACE, 1, [0; 32], None, CHECKPOINT_STATE_MAX_BYTES).unwrap();
    w.refuses(
        w.o.device_id(),
        &editor,
        LogAuthorNotPermitted,
        "no genesis",
    );
}

/// One package refused, and none of the request is taken.
#[test]
fn a_refused_grant_changes_nothing() {
    let mut w = world();
    let op = w.write(Who::M).entry_ref.entry_hash;
    let first = w.mh;
    let second = w.rotate(Who::O, |_| {}).entry_ref.entry_hash;
    let new = device(&w.new_device());
    // A manifest that opened no epoch.
    let plain = w.mh;
    let PackageFor::Device(hash) = new else {
        unreachable!()
    };
    let cut = package(1)[..KEY_PACKAGE_BYTES - 1].to_vec();
    let mut suite = package(1);
    suite[2] = 2;
    let good: Grant = vec![(first, new, package(1)), (second, new, package(1))];
    let one = |epoch, to, bytes| (epoch, to, bytes);
    let bad = [
        (
            "a plain manifest",
            one(plain, EDITOR, package(1)),
            LogReferenceUnknown,
        ),
        ("an entry", one(op, EDITOR, package(1)), LogReferenceUnknown),
        (
            "no entry",
            one([0x55; 32], EDITOR, package(1)),
            LogReferenceUnknown,
        ),
        (
            "a stranger",
            one(first, PackageFor::Device([0x77; 32]), package(1)),
            KeyPackageRecipientMismatch,
        ),
        (
            "a device as an account",
            one(first, PackageFor::Recovery(hash), package(1)),
            KeyPackageRecipientMismatch,
        ),
        (
            "one twice",
            one(first, new, package(2)),
            KeyPackageRecipientMismatch,
        ),
        ("a byte less", one(first, EDITOR, cut), KeyPackageMalformed),
        ("no bytes", one(first, EDITOR, vec![]), KeyPackageMalformed),
        ("another suite", one(first, EDITOR, suite), UnsupportedSuite),
        (
            "another account",
            one(first, device(&w.r), package(1)),
            LogAuthorNotPermitted,
        ),
    ];
    let m = w.m.device_id();
    for (what, bad, code) in bad {
        // At any place of the request.
        for at in 0..=good.len() {
            let mut list = good.clone();
            list.insert(at, bad.clone());
            w.refuses(m, &list, code, what);
        }
    }
    assert!(!w.space.holds(&first, &new) && !w.space.holds(&second, &new));
    assert_eq!(w.grant(m, &good).map(|taken| taken.len()), Ok(2));
}

#[test]
fn a_grant_has_at_most_64_epochs() {
    let mut w = world();
    let mut epochs = vec![w.mh];
    for _ in 0..PACKAGE_GRANT_EPOCH_MAX {
        epochs.push(w.rotate(Who::O, |_| {}).entry_ref.entry_hash);
    }
    let new = device(&w.new_device());
    let of = |epochs: &[[u8; 32]]| -> Grant {
        let one = |epoch: &[u8; 32]| (*epoch, new, package(1));
        epochs.iter().map(one).collect()
    };
    let m = w.m.device_id();
    assert_eq!(epochs.len(), 65);
    w.refuses(m, &of(&epochs), EncodingLengthExceeded, "65 epochs");
    let taken = w.grant(m, &of(&epochs[..64])).expect("64 epochs");
    assert_eq!(taken.len(), 64);
    // Two packages of one epoch count it once.
    let mut list = of(&epochs[1..]);
    list.push((epochs[64], EDITOR, package(1)));
    assert_eq!(w.grant(m, &list).map(|taken| taken.len()), Ok(64));
}

#[test]
fn a_grant_over_its_bounds_is_refused() {
    let mut w = world();
    let first = w.mh;
    let second = w.rotation(Who::O, |m| admit(m, ROTATION_PACKAGE_MAX_COUNT - 7));
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    let second = second.entry_ref.entry_hash;
    let all: Vec<PackageFor> = w.space.current().unwrap().1.recipients().collect();
    let mut list: Grant = all.iter().map(|to| (second, *to, package(1))).collect();
    assert_eq!(list.len(), ROTATION_PACKAGE_MAX_COUNT);
    let o = w.o.device_id();
    list.push((first, EDITOR, package(1)));
    w.refuses(o, &list, EncodingLengthExceeded, "2 049 packages");
    list.pop();
    assert!(w.grant(o, &list).is_ok());
    // 64 bytes for the epoch and the recipient of each. At the bound the
    // package is looked at, past it nothing is.
    for (bytes, code) in [
        (ROTATION_REQUEST_MAX_BYTES, KeyPackageMalformed),
        (ROTATION_REQUEST_MAX_BYTES + 1, EncodingLengthExceeded),
    ] {
        let mut long = package(1);
        long.resize(bytes - 64, 0);
        let list = vec![(first, EDITOR, long)];
        w.refuses(o, &list, code, "a long package");
    }
}

/// A closed generation takes nothing more, and the next one knows only its own
/// epochs.
#[test]
fn a_grant_is_for_the_epochs_of_an_open_generation() {
    let mut w = world();
    let first = w.mh;
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    let Ok(Closing::Opened(next, _)) = w.close_generation(&point, &close, &genesis) else {
        panic!("generation 2 is opened");
    };
    let o = w.o.device_id();
    let old = vec![(first, EDITOR, package(1))];
    w.refuses(o, &old, GenerationClosed, "a closed generation");
    w.space = *next;
    w.refuses(o, &old, LogReferenceUnknown, "an epoch of generation 1");
    let own = vec![(genesis.entry_ref.entry_hash, EDITOR, package(1))];
    assert!(w.grant(o, &own).is_ok());
}
