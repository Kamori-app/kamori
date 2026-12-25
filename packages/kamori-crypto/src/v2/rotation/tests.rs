//! The key of an epoch from its owner to each recipient: sealed over the
//! signed manifest, accepted by the epoch that the recipient's own view gives.

use super::*;
use crate::v2::kem::KemSecretKey;
use crate::v2::key_package::{Kind, Recipient, accept};
use crate::v2::log::client::{
    EntryOutcome, OwnIdentity, SpaceHealth, SpaceView, VerifiedEpoch, WriteGate,
};
use crate::v2::log::entry::{ChainId, Section};
use crate::v2::log::manifest::{self, Closed, DeviceSlot, Member, Role, Source, SourceKind};
use crate::v2::log::p08::{Attempt, LostReply, needs_repack, resolve_lost_reply};
use crate::v2::log::pins::Pins;
use crate::v2::log::testkit::{Account, Directory, Draft, LogBuilder, Signed, Signer};
use crate::v2::log::transition::Profile;

mod grants;
#[cfg(feature = "log-server")]
mod way;

const SPACE: Uuid = Uuid::from_u128(1);
const STREAM: Uuid = Uuid::from_u128(0x50);

/// Owner `a` with the devices `a1` and `a2`, editor `b` with `b1`, owner `c`
/// with `c1`.
struct World {
    a: Account,
    b: Account,
    c: Account,
    a1: Signer,
    a2: Signer,
    b1: Signer,
    c1: Signer,
    known: Directory,
    log: LogBuilder,
    genesis: Signed,
    /// The first epoch, sealed to everyone.
    first: SealedEpoch,
}

fn slot(signer: &Signer, chain_segment: u64) -> DeviceSlot {
    DeviceSlot {
        device_id: signer.device_id(),
        chain_segment,
        device_certificate_hash: signer.certificate_hash,
    }
}

fn member(account: &Account, role: Role, devices: Vec<DeviceSlot>) -> Member {
    Member {
        account_identity_hash: account.hash,
        identity_generation: 1,
        sources: vec![Source {
            kind: SourceKind::Direct,
            role,
            category_space_id: None,
        }],
        devices,
    }
}

fn world() -> World {
    world_of(SPACE)
}

fn world_of(space: Uuid) -> World {
    let [a, b, c] = [0x21, 0x22, 0x23].map(Account::new);
    let device = |seed, of: &Account, id| Signer::new(seed, of.hash, Uuid::from_u128(id), &["pim"]);
    let (a1, a2) = (device(1, &a, 0x10), device(2, &a, 0x11));
    let (b1, c1) = (device(3, &b, 0x20), device(4, &c, 0x30));
    let mut members = vec![
        member(&a, Role::Owner, vec![slot(&a1, 1), slot(&a2, 1)]),
        member(&b, Role::Editor, vec![slot(&b1, 1)]),
        member(&c, Role::Owner, vec![slot(&c1, 1)]),
    ];
    members.sort_by_key(|m| m.account_identity_hash);
    let known = Directory {
        devices: [&a1, &a2, &b1, &c1].map(|s| s.certificate.clone()).into(),
        accounts: [&a, &b, &c].map(|x| x.identity.clone()).into(),
    };
    let new = NewEpoch::generate(space, 1);
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&space, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: new.commitment(),
        module_id: "pim".into(),
        members,
        closed_chains: vec![],
    };
    let mut log = LogBuilder::new(space, 1);
    let before = section.prev_manifest_hash;
    let draft = Draft::control(entry::KIND_MANIFEST, before, Section::Manifest(section));
    let genesis = log.append(&a1, 1, draft);
    let first = new.seal(&genesis.entry, &known).expect("sealed");
    World {
        a,
        b,
        c,
        a1,
        a2,
        b1,
        c1,
        known,
        log,
        genesis,
        first,
    }
}

fn section_of(s: &Signed) -> &ManifestSection {
    let Section::Manifest(section) = &s.entry.section else {
        unreachable!()
    };
    section
}

/// The manifest after `prev`.
fn after(prev: &Signed, edit: impl FnOnce(&mut ManifestSection)) -> Draft {
    let before = section_of(prev);
    let mut next = before.clone();
    next.manifest_seq += 1;
    next.prev_manifest_hash = prev.entry_ref.entry_hash;
    edit(&mut next);
    let hash = prev.entry_ref.entry_hash;
    Draft::control(entry::KIND_MANIFEST, hash, Section::Manifest(next)).in_epoch(before.key_epoch)
}

/// The manifest after `prev` that opens the epoch of `new`.
fn rotation(prev: &Signed, new: &NewEpoch) -> Draft {
    after(prev, |next| {
        next.key_epoch += 1;
        next.epoch_key_commitment = new.commitment();
    })
}

fn chain_of(signer: &Signer) -> ChainId {
    ChainId {
        device_id: signer.device_id(),
        chain_segment: 1,
    }
}

/// Takes `signer`'s device out where its chain stands now.
fn take_out(w: &World, next: &mut ManifestSection, signer: &Signer) {
    let head = w.log.head(&chain_of(signer));
    for m in &mut next.members {
        m.devices.retain(|d| d.device_id != signer.device_id());
    }
    next.closed_chains.push(Closed {
        chain: head.chain,
        position: head.position,
        entry_hash: head.entry_hash,
        fork: None,
    });
}

fn view(w: &World, list: &[&Signed]) -> SpaceView {
    view_by(w, None, list)
}

fn view_by(w: &World, own: Option<OwnIdentity>, list: &[&Signed]) -> SpaceView {
    let g = &w.genesis;
    let pins = Pins::created(Profile::Cloud, &g.entry, g.entry_ref.entry_hash, &w.a.hash);
    let pins = Some(pins.unwrap());
    let space = g.entry.space_id;
    let mut v = SpaceView::new(Profile::Cloud, space, 1, [0; 32], None, own, pins).unwrap();
    list.iter().for_each(|s| give(&mut v, w, s));
    v
}

fn give(v: &mut SpaceView, w: &World, s: &Signed) {
    v.ingest(&s.body, &s.signature, &w.known).unwrap();
}

/// The epoch that `s` opened, by the view's word.
fn epoch(v: &SpaceView, s: &Signed) -> VerifiedEpoch {
    v.epoch_of(&s.entry_ref.entry_hash).expect("an epoch")
}

fn device(signer: &Signer) -> (Recipient, KemSecretKey) {
    let to = Recipient {
        kind: Kind::Device,
        account_identity_hash: signer.certificate.account_identity_hash,
        identity_generation: signer.certificate.identity_generation,
        key_hash: signer.certificate_hash,
    };
    (to, KemSecretKey::from_seed(&signer.kem_seed()))
}

fn recovery(account: &Account) -> (Recipient, KemSecretKey) {
    let to = Recipient {
        kind: Kind::Recovery,
        account_identity_hash: account.hash,
        identity_generation: account.identity.identity_generation,
        key_hash: account.hash,
    };
    (to, KemSecretKey::from_seed(&account.recovery_seed()))
}

fn package_for(sealed: &SealedEpoch, to: &Recipient) -> [u8; KEY_PACKAGE_BYTES] {
    let to = match to.kind {
        Kind::Device => PackageFor::Device(to.key_hash),
        Kind::Recovery => PackageFor::Recovery(to.key_hash),
    };
    let found = sealed.packages.iter().find(|(of, _)| *of == to);
    found.expect("a package").1
}

#[test]
fn every_recipient_opens_its_package() {
    let mut w = world();
    let new = NewEpoch::generate(SPACE, 2);
    let second = rotation(&w.genesis, &new);
    let second = w.log.append(&w.c1, 1, second);
    let sealed = new.seal(&second.entry, &w.known).expect("sealed");
    let v = view(&w, &[&w.genesis, &second]);
    let everyone = [
        device(&w.a1),
        device(&w.a2),
        device(&w.b1),
        device(&w.c1),
        recovery(&w.a),
        recovery(&w.b),
        recovery(&w.c),
    ];
    for (s, sealed) in [(&w.genesis, &w.first), (&second, &sealed)] {
        let named: Vec<PackageFor> = sealed.packages.iter().map(|(to, _)| *to).collect();
        assert_eq!(named, section_of(s).recipients().collect::<Vec<_>>());
        assert_eq!(named.len(), everyone.len());
        let epoch = epoch(&v, s);
        for (i, (to, sk)) in everyone.iter().enumerate() {
            let package = package_for(sealed, to);
            assert_eq!(accept(&epoch, to, sk, &package), Ok(sealed.key.clone()));
            // Nobody opens another's.
            let (_, other) = &everyone[(i + 1) % everyone.len()];
            let refused = Err(ErrorCode::KeyPackageOpenFailed);
            assert_eq!(accept(&epoch, to, other, &package), refused);
        }
    }
    assert_ne!(*w.first.key, *sealed.key);
}

/// Lies of one recipient: finds something else under its hash.
struct Lying<'a> {
    honest: &'a Directory,
    device: Option<([u8; 32], DeviceCertificate)>,
    account: Option<([u8; 32], AccountIdentity)>,
}

impl RecipientKeys for Lying<'_> {
    fn device(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        let lie = self.device.as_ref().filter(|(of, _)| of == hash);
        lie.map(|(_, found)| found)
            .or_else(|| self.honest.device(hash))
    }
    fn account(&self, hash: &[u8; 32]) -> Option<&AccountIdentity> {
        let lie = self.account.as_ref().filter(|(of, _)| of == hash);
        lie.map(|(_, found)| found)
            .or_else(|| self.honest.account(hash))
    }
}

#[test]
fn a_lying_key_lookup_seals_nothing() {
    let mut w = world();
    let mut seal = |edit: &dyn Fn(&mut ManifestSection), keys: &dyn RecipientKeys| {
        let new = NewEpoch::generate(SPACE, 2);
        let mut draft = rotation(&w.genesis, &new);
        let Section::Manifest(next) = &mut draft.section else {
            unreachable!()
        };
        edit(next);
        let signed = w.log.sign(&w.a1, 1, draft);
        new.seal(&signed.entry, keys)
            .map(|sealed| sealed.packages.len())
    };
    assert_eq!(seal(&|_| {}, &w.known), Ok(7));
    // Another certificate or identity than the hash names. The first of each
    // kind differs in its keys alone: only the hash tells.
    let attacker = Signer::new(9, w.b.hash, w.b1.device_id(), &["pim"]);
    let mut stolen = w.b.identity.clone();
    stolen.recovery_kem_public_key = attacker.certificate.kem_public_key.clone();
    let (b1, b) = (w.b1.certificate_hash, w.b.hash);
    let lies = [
        (Some((b1, attacker.certificate.clone())), None),
        (Some((b1, w.a2.certificate.clone())), None),
        (None, Some((b, stolen))),
        (None, Some((b, w.a.identity.clone()))),
    ];
    for (device, account) in lies {
        let honest = &w.known;
        let lying = Lying {
            honest,
            device,
            account,
        };
        assert_eq!(seal(&|_| {}, &lying), Err(ErrorCode::IdentityMismatch));
    }
    // The hash is right, and the manifest says something else of its holder.
    let of_b = |m: &ManifestSection| {
        let hash = w.b.hash;
        m.members
            .iter()
            .position(|x| x.account_identity_hash == hash)
    };
    let other_device: &dyn Fn(&mut ManifestSection) = &|m| {
        let b = of_b(m).unwrap();
        m.members[b].devices[0].device_id = Uuid::from_u128(0x99);
    };
    let other_account: &dyn Fn(&mut ManifestSection) = &|m| {
        let b = of_b(m).unwrap();
        m.members[b].devices[0].device_certificate_hash = foreign_hash(&attacker);
    };
    let other_generation: &dyn Fn(&mut ManifestSection) = &|m| {
        let b = of_b(m).unwrap();
        m.members[b].identity_generation = 2;
    };
    let mut more = Directory {
        devices: w.known.devices.clone(),
        accounts: w.known.accounts.clone(),
    };
    more.devices.push(foreign(&attacker));
    for edit in [other_device, other_account, other_generation] {
        assert_eq!(seal(edit, &more), Err(ErrorCode::IdentityMismatch));
    }
    // The identity agrees with the member, the certificate is of another
    // generation.
    let next_generation: &dyn Fn(&mut ManifestSection) = &|m| {
        let b = of_b(m).unwrap();
        m.members[b].devices[0].device_certificate_hash = later(&w.b1).hash();
    };
    more.devices.push(later(&w.b1));
    let refused = Err(ErrorCode::IdentityMismatch);
    assert_eq!(seal(next_generation, &more), refused);
}

/// The certificate of `signer` for an account that is not in the space.
fn foreign(signer: &Signer) -> DeviceCertificate {
    let mut certificate = signer.certificate.clone();
    certificate.account_identity_hash = [0xEE; 32];
    certificate
}

fn foreign_hash(signer: &Signer) -> [u8; 32] {
    foreign(signer).hash()
}

fn later(signer: &Signer) -> DeviceCertificate {
    let mut certificate = signer.certificate.clone();
    certificate.identity_generation = 2;
    certificate
}

#[test]
fn a_manifest_of_another_key_is_not_sealed() {
    let mut w = world();
    let mismatch = Some(ErrorCode::EpochKeyCommitmentMismatch);
    // Another key, the right key in another epoch, the epoch of another space.
    let (asked, signed) = (NewEpoch::generate(SPACE, 2), NewEpoch::generate(SPACE, 2));
    let draft = rotation(&w.genesis, &signed);
    let by_other = w.log.sign(&w.a1, 1, draft);
    assert_eq!(asked.seal(&by_other.entry, &w.known).err(), mismatch);
    let new = NewEpoch::generate(SPACE, 3);
    let draft = rotation(&w.genesis, &new);
    let early = w.log.sign(&w.a1, 1, draft);
    assert_eq!(new.seal(&early.entry, &w.known).err(), mismatch);
    let new = NewEpoch::generate(Uuid::from_u128(2), 2);
    let draft = rotation(&w.genesis, &new);
    let elsewhere = w.log.sign(&w.a1, 1, draft);
    assert_eq!(new.seal(&elsewhere.entry, &w.known).err(), mismatch);
}

#[test]
fn an_unknown_recipient_is_not_left_out() {
    let mut w = world();
    let unknown = Some(ErrorCode::LogReferenceUnknown);
    for (device, account) in [(Some(1), None), (None, Some(1))] {
        let new = NewEpoch::generate(SPACE, 2);
        let draft = rotation(&w.genesis, &new);
        let second = w.log.sign(&w.a1, 1, draft);
        let mut known = Directory {
            devices: w.known.devices.clone(),
            accounts: w.known.accounts.clone(),
        };
        device.map(|i| known.devices.remove(i));
        account.map(|i| known.accounts.remove(i));
        assert_eq!(new.seal(&second.entry, &known).err(), unknown);
    }
}

/// `info` names the manifest that opened the epoch, and the server takes
/// packages beside no other entry.
#[test]
fn only_a_manifest_that_opens_an_epoch_is_sealed() {
    let mut w = world();
    let refused = Some(ErrorCode::KeyPackageRecipientMismatch);
    let new = NewEpoch::generate(SPACE, 1);
    let draft = after(&w.genesis, |m| m.epoch_key_commitment = new.commitment());
    let plain = w.log.sign(&w.a1, 1, draft);
    assert_eq!(new.seal(&plain.entry, &w.known).err(), refused);
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.sign(&w.a1, 1, Draft::ordinary(mh, STREAM, vec![]));
    let new = NewEpoch::generate(SPACE, 1);
    assert_eq!(new.seal(&op.entry, &w.known).err(), refused);
}

/// The server saw the packages of the refused attempt, and one of its
/// recipients is out since: the second attempt has another key.
#[test]
fn a_retried_rotation_takes_a_new_key() {
    let mut w = world();
    let g = w.genesis.clone();
    let new = NewEpoch::generate(SPACE, 2);
    let refused = rotation(&g, &new);
    let refused = w.log.sign(&w.a1, 1, refused);
    let old = new.seal(&refused.entry, &w.known).expect("sealed");
    // `c` takes `b1` out first.
    let removal = after(&g, |next| take_out(&w, next, &w.b1));
    let removal = w.log.append(&w.c1, 1, removal);
    let new = NewEpoch::generate(SPACE, 2);
    let retried = rotation(&removal, &new);
    let retried = w.log.append(&w.a1, 1, retried);
    let sealed = new.seal(&retried.entry, &w.known).expect("sealed");
    assert_ne!(*old.key, *sealed.key);
    assert_ne!(section_of(&refused).epoch(), section_of(&retried).epoch());
    let gone = PackageFor::Device(w.b1.certificate_hash);
    assert!(old.packages.iter().any(|(to, _)| *to == gone));
    assert!(sealed.packages.iter().all(|(to, _)| *to != gone));
    // The key of the refused attempt is the key of no epoch.
    let v = view(&w, &[&g, &removal, &retried]);
    let epoch = epoch(&v, &retried);
    assert!(epoch.matches_key(&sealed.key));
    assert!(!epoch.matches_key(&old.key));
    let (to, sk) = device(&w.a2);
    let refused = Err(ErrorCode::KeyPackageOpenFailed);
    assert_eq!(accept(&epoch, &to, &sk, &package_for(&old, &to)), refused);
}

#[test]
fn a_revocation_acts_before_the_package_arrives() {
    let mut w = world();
    let g = w.genesis.clone();
    let new = NewEpoch::generate(SPACE, 2);
    let mut draft = rotation(&g, &new);
    let Section::Manifest(next) = &mut draft.section else {
        unreachable!()
    };
    take_out(&w, next, &w.b1);
    let mh = g.entry_ref.entry_hash;
    let late = w.log.sign(&w.b1, 1, Draft::ordinary(mh, STREAM, vec![]));
    let removal = w.log.append(&w.a1, 1, draft);
    let hash = removal.entry_ref.entry_hash;
    let op = Draft::ordinary(hash, STREAM, vec![]).in_epoch(2);
    let op = w.log.append(&w.c1, 1, op);
    // `a2` has no package of the new epoch yet.
    let mut v = view(&w, &[&g, &removal, &late, &op]);
    v.reached_server_head();
    let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
    assert_eq!(v.outcome(&late.entry_ref), cut);
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
    let sealed = new.seal(&removal.entry, &w.known).expect("sealed");
    let (to, sk) = device(&w.a2);
    let got = accept(&epoch(&v, &removal), &to, &sk, &package_for(&sealed, &to));
    assert_eq!(got, Ok(sealed.key.clone()));
    // The device taken out has none.
    let gone = PackageFor::Device(w.b1.certificate_hash);
    assert!(sealed.packages.iter().all(|(to, _)| *to != gone));
}

#[test]
fn a_swapped_package_is_refused_and_the_right_one_still_opens() {
    let mut w = world();
    let new = NewEpoch::generate(SPACE, 2);
    let second = rotation(&w.genesis, &new);
    let second = w.log.append(&w.a1, 1, second);
    let sealed = new.seal(&second.entry, &w.known).expect("sealed");
    let mut v = view(&w, &[&w.genesis, &second]);
    v.reached_server_head();
    let pins = v.pins();
    let epoch = epoch(&v, &second);
    let (to, sk) = device(&w.b1);
    let right = package_for(&sealed, &to);
    // The server knows every public key and all of `info`, not the key.
    let context = to.context(SPACE, 2, second.entry_ref.entry_hash);
    let public = sk.public_key();
    let forged = key_package::seal(&context, &public, &[7; 32]).unwrap();
    let mut broken = right;
    broken[KEY_PACKAGE_BYTES - 1] ^= 1;
    let swapped: [(&[u8], ErrorCode); 6] = [
        (&forged, ErrorCode::EpochKeyCommitmentMismatch),
        // Of another recipient, of the epoch before.
        (&sealed.packages[0].1, ErrorCode::KeyPackageOpenFailed),
        (&package_for(&w.first, &to), ErrorCode::KeyPackageOpenFailed),
        (&broken, ErrorCode::KeyPackageOpenFailed),
        (&right[1..], ErrorCode::KeyPackageMalformed),
        (&[], ErrorCode::KeyPackageMalformed),
    ];
    assert_ne!(sealed.packages[0].1, right);
    for (package, code) in swapped {
        assert_eq!(accept(&epoch, &to, &sk, package), Err(code));
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.pins(), pins);
        assert_eq!(accept(&epoch, &to, &sk, &right), Ok(sealed.key.clone()));
    }
}

/// The number of an epoch is in its commitment, so the rules see another one:
/// only who has the key before can tell.
#[test]
fn a_rotation_with_the_old_key_is_seen() {
    let mut w = world();
    let g = w.genesis.clone();
    let old = w.first.key.clone();
    let lazy = after(&g, |next| {
        next.key_epoch = 2;
        next.epoch_key_commitment = crate::v2::epoch::key_commitment(&old, &SPACE, 2);
    });
    let lazy = w.log.append(&w.c1, 1, lazy);
    let new = NewEpoch::generate(SPACE, 3);
    let honest = rotation(&lazy, &new);
    let honest = w.log.append(&w.a1, 1, honest);
    let v = view(&w, &[&g, &lazy, &honest]);
    assert_eq!(v.outcome(&lazy.entry_ref), Some(EntryOutcome::Applied));
    assert!(epoch(&v, &lazy).reuses_key(&old));
    assert!(!epoch(&v, &lazy).reuses_key(&[7; 32]));
    assert!(!epoch(&v, &honest).reuses_key(&old));
}

/// P08 by the manifest's entry: taken, it is taken with its packages, and the
/// key kept with that attempt is the epoch's.
#[test]
fn a_rotation_whose_answer_is_lost_is_closed_by_its_manifest() {
    let mut w = world();
    let g = w.genesis.clone();
    let attempt = |s: &Signed| Attempt {
        body: s.body.clone(),
        entry_hash: s.entry_ref.entry_hash,
        prev_entry_hash: s.entry.prev_entry_hash,
        position: s.entry.position,
    };
    let mut tried = Vec::new();
    for _ in 0..2 {
        let new = NewEpoch::generate(SPACE, 2);
        let mut draft = rotation(&g, &new);
        draft.op_id = Some(Uuid::from_u128(0x77));
        let signed = w.log.sign(&w.a1, 1, draft);
        let sealed = new.seal(&signed.entry, &w.known).expect("sealed");
        tried.push((signed, sealed));
    }
    let attempts: Vec<Attempt> = tried.iter().map(|(s, _)| attempt(s)).collect();
    for (k, (signed, sealed)) in tried.iter().enumerate() {
        let taken = LostReply::Accepted { attempt: k };
        assert_eq!(
            resolve_lost_reply(Some(&signed.entry_ref), &attempts),
            taken
        );
        let v = view(&w, &[&g, signed]);
        let (to, sk) = device(&w.a1);
        for (other, (_, kept)) in tried.iter().enumerate() {
            assert_eq!(epoch(&v, signed).matches_key(&kept.key), other == k);
        }
        let got = accept(&epoch(&v, signed), &to, &sk, &package_for(sealed, &to));
        assert_eq!(got, Ok(sealed.key.clone()));
    }
    // Not taken, and another manifest is the current one: all of it again.
    let head = w.log.head(&chain_of(&w.a1));
    let not_taken = LostReply::NotAccepted;
    assert_eq!(resolve_lost_reply(Some(&head), &attempts), not_taken);
    let (last, _) = &tried[1];
    assert!(!needs_repack(&last.entry, &g.entry_ref.entry_hash, 1, None));
    assert!(needs_repack(&last.entry, &[9; 32], 1, None));
}
