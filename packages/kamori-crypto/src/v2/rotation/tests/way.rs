//! A key all the way: sealed by one device, taken by the server, stored by its
//! caller, accepted by the view of another device.

use super::grants::{adds, at_head, of_device};
use super::*;
use crate::v2::log::bounds::CHECKPOINT_STATE_MAX_BYTES;
use crate::v2::log::server::ServerSpace;
use crate::v2::vectors::Stored;

type Packages = Vec<([u8; 32], PackageFor, Vec<u8>)>;

/// The server with the log it took and what its caller stores.
struct Way {
    w: World,
    space: ServerSpace,
    stored: Stored,
    log: Vec<Signed>,
}

impl Way {
    fn new() -> Way {
        let mut w = world();
        let limit = CHECKPOINT_STATE_MAX_BYTES;
        let space = ServerSpace::genesis(SPACE, 1, [0; 32], None, limit).unwrap();
        let (genesis, first) = (w.genesis.clone(), core::mem::take(&mut w.first.packages));
        let mut way = Way {
            w,
            space,
            stored: Stored::default(),
            log: vec![],
        };
        way.send(&genesis, &first);
        way
    }

    /// The server takes `s` with `packages`.
    fn send(&mut self, s: &Signed, packages: &[(PackageFor, [u8; KEY_PACKAGE_BYTES])]) {
        let packages: Vec<_> = packages.iter().map(|(to, p)| (*to, &p[..])).collect();
        let request = [(&s.body[..], &s.signature[..])];
        let (space, known) = (&mut self.space, &self.w.known);
        let got = space.append(&request, &[], &packages, known, &|_| None);
        assert_eq!(got.answers, [Ok(s.entry_ref)]);
        got.packages.into_iter().for_each(|p| self.stored.store(p));
        self.log.push(s.clone());
    }

    /// `c1` opens the next epoch.
    fn rotate(&mut self) -> Zeroizing<[u8; 32]> {
        let last = self.log.last().expect("a manifest").clone();
        let new = NewEpoch::generate(SPACE, section_of(&last).key_epoch + 1);
        let next = self.w.log.append(&self.w.c1, 1, rotation(&last, &new));
        let sealed = new.seal(&next.entry, &self.w.known).expect("sealed");
        self.send(&next, &sealed.packages);
        sealed.key
    }

    /// `b` adds the device `b2`.
    fn add_b2(&mut self) -> Signer {
        let b2 = Signer::new(5, self.w.b.hash, Uuid::from_u128(0x21), &["pim"]);
        let last = self.log.last().expect("a manifest").clone();
        let added = adds(&mut self.w, &last, &b2);
        self.send(&added, &[]);
        b2
    }

    /// The view of `by`, which read all of the log.
    fn view(&self, by: &Signer) -> SpaceView {
        at_head(&self.w, by, &self.log.iter().collect::<Vec<_>>())
    }

    /// The key of `epoch` that `who` finds among its packages.
    fn read(&self, epoch: &VerifiedEpoch, who: &(Recipient, KemSecretKey)) -> Option<[u8; 32]> {
        let (to, sk) = who;
        let held = self
            .stored
            .packages(epoch.manifest_hash(), &to.package_for());
        let mut keys = held.iter().filter_map(|p| accept(epoch, to, sk, p).ok());
        keys.next().map(|key| *key)
    }

    /// Every key `by` can read, sealed to each of `to` again.
    fn seal(&self, v: &SpaceView, by: &Signer, to: &[PackageFor]) -> Packages {
        let mut list = vec![];
        for epoch in v.epochs() {
            let opened_by = *epoch.manifest_hash();
            let key = self.read(&epoch, &device(by)).expect("the key");
            let sealed = v.seal_epoch(&opened_by, &key, to, &self.w.known);
            let sealed = sealed.expect("sealed").into_iter();
            list.extend(sealed.map(|(to, p)| (opened_by, to, p.to_vec())));
        }
        list
    }

    /// The device `issuer` sends `list`.
    fn grant(&mut self, issuer: &Signer, list: &Packages) -> Result<(), ErrorCode> {
        let taken = self
            .space
            .grant_packages(&issuer.device_id(), &lent(list))?;
        taken.into_iter().for_each(|p| self.stored.store(p));
        Ok(())
    }
}

fn lent(list: &Packages) -> Vec<([u8; 32], PackageFor, &[u8])> {
    list.iter().map(|(e, to, p)| (*e, *to, &p[..])).collect()
}

/// `signer` by value: the world changes while it gives and reads.
fn same(signer: &Signer) -> Signer {
    signer.reissued(|c| c.cert_generation -= 1)
}

/// Of the right form, and it opens for nobody.
fn garbage(fill: u8) -> Vec<u8> {
    crate::v2::log::testkit::package(fill)
}

#[test]
fn a_new_device_reads_every_epoch() {
    let mut way = Way::new();
    let mut keys = vec![way.w.first.key.clone()];
    keys.push(way.rotate());
    keys.push(way.rotate());
    let b2 = way.add_b2();
    let v = way.view(&b2);
    let epochs = v.epochs();
    assert_eq!(epochs.len(), 3);
    for epoch in &epochs {
        assert_eq!(way.read(epoch, &device(&b2)), None);
    }
    // Another device of its account, an editor's, gives it all three.
    let b1 = same(&way.w.b1);
    let of_b1 = way.view(&b1);
    let list = way.seal(&of_b1, &b1, &[of_device(&b2)]);
    assert_eq!(list.len(), 3);
    assert_eq!(of_b1.check_grant(&lent(&list)), Ok(()));
    assert_eq!(way.grant(&b1, &list), Ok(()));
    for (epoch, key) in epochs.iter().zip(&keys) {
        assert_eq!(way.read(epoch, &device(&b2)), Some(**key));
    }
}

/// The server cannot tell a package that opens from one that does not. It keeps
/// the first and the last, and the recipient tries both.
#[test]
fn a_bad_later_grant_does_not_hide_the_good_package() {
    let mut way = Way::new();
    let b2 = way.add_b2();
    let (b1, a2) = (same(&way.w.b1), same(&way.w.a2));
    let v = way.view(&b2);
    let epoch = &v.epochs()[0];
    let key = *way.w.first.key;
    let opened_by = *epoch.manifest_hash();
    let good = way.seal(&way.view(&b1), &b1, &[of_device(&b2)]);
    assert_eq!(way.grant(&b1, &good), Ok(()));
    // An owner's device may give to anyone. The recovery key of `b` has its
    // package since the genesis.
    let both = [device(&b2), recovery(&way.w.b)];
    for fill in 1..=3 {
        let bad = both
            .iter()
            .map(|(to, _)| (opened_by, to.package_for(), garbage(fill)));
        let bad: Packages = bad.collect();
        assert_eq!(way.grant(&a2, &bad), Ok(()));
        for who in &both {
            let held = way.stored.packages(&opened_by, &who.0.package_for());
            assert_eq!(held.len(), 2);
            assert_eq!(held[1], garbage(fill));
            assert_eq!(way.read(epoch, who), Some(key));
        }
    }
    // Nor does a bad first one keep out a good one after it.
    let mut way = Way::new();
    let b2 = way.add_b2();
    let v = way.view(&b2);
    let epoch = &v.epochs()[0];
    let (opened_by, key) = (*epoch.manifest_hash(), *way.w.first.key);
    let bad = vec![(opened_by, of_device(&b2), garbage(1))];
    assert_eq!(way.grant(&a2, &bad), Ok(()));
    assert_eq!(way.read(epoch, &device(&b2)), None);
    let good = way.seal(&way.view(&b1), &b1, &[of_device(&b2)]);
    assert_eq!(way.grant(&b1, &good), Ok(()));
    assert_eq!(way.read(epoch, &device(&b2)), Some(key));
}

/// `a1` seals the key to two devices, and one of them is taken out before the
/// request comes.
#[test]
fn a_grant_to_a_device_removed_meanwhile_is_refused() {
    let mut way = Way::new();
    let b2 = way.add_b2();
    let a1 = same(&way.w.a1);
    let to = [of_device(&way.w.b1), of_device(&b2)];
    let mut v = way.view(&a1);
    let list = way.seal(&v, &a1, &to);
    assert_eq!(v.check_grant(&lent(&list)), Ok(()));

    let last = way.log.last().expect("a manifest").clone();
    let gone = after(&last, |next| take_out(&way.w, next, &way.w.b1));
    let gone = way.w.log.append(&way.w.c1, 1, gone);
    way.send(&gone, &[]);
    let refused = Err(ErrorCode::KeyPackageRecipientMismatch);
    assert_eq!(way.grant(&a1, &list), refused);
    // Not even the good one of the request is kept.
    let opened_by = list[0].0;
    assert_eq!(way.stored.packages(&opened_by, &to[0]).len(), 1);
    assert!(way.stored.packages(&opened_by, &to[1]).is_empty());

    // The device reads on, and gives the rest.
    give(&mut v, &way.w, &gone);
    assert_eq!(v.check_grant(&lent(&list)), refused);
    let rest: Packages = list.into_iter().filter(|p| p.1 == to[1]).collect();
    assert_eq!(v.check_grant(&lent(&rest)), Ok(()));
    assert_eq!(way.grant(&a1, &rest), Ok(()));
    let of_b2 = way.view(&b2);
    let key = way.read(&of_b2.epochs()[0], &device(&b2));
    assert_eq!(key, Some(*way.w.first.key));
}
