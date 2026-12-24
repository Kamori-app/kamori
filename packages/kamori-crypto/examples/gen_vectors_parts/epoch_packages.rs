//! The cases of `epoch-packages.json` (document 2b «Ключ эпохи принимается
//! только так»): a view reads the log, and a recipient takes a package of an
//! epoch that a manifest of that log opened.

use kamori_crypto::v2::key_package::{self, Context, KEY_PACKAGE_BYTES, Kind, PackageFor};
use kamori_crypto::v2::log::client::{OwnIdentity, SpaceView};
use kamori_crypto::v2::log::entry::{self, Section};
use kamori_crypto::v2::log::manifest::{
    self, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::pins::Pins;
use kamori_crypto::v2::log::testkit::{Account, Directory, Draft, LogBuilder, Signed, Signer};
use kamori_crypto::v2::log::transition::Profile;
use kamori_crypto::v2::rotation::{NewEpoch, SealedEpoch};
use kamori_crypto::v2::{epoch, kem::KemSecretKey};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{case, fixed32, randomness64};

const SPACE: Uuid = Uuid::from_u128(0x6b61_6d6f_7269_0000_0000_0000_0000_0102);

/// Owner `a` and editor `b` with a device each; the genesis, a plain manifest
/// and a rotation.
struct World {
    a: Account,
    b: Account,
    a1: Signer,
    b1: Signer,
    known: Directory,
    pins: Pins,
    builder: LogBuilder,
    log: Value,
    manifests: [Signed; 3],
    /// The packages of the epochs 1 and 2.
    sealed: [SealedEpoch; 2],
}

fn member(account: &Account, role: Role, device: &Signer) -> Member {
    Member {
        account_identity_hash: account.hash,
        identity_generation: 1,
        sources: vec![Source {
            kind: SourceKind::Direct,
            role,
            category_space_id: None,
        }],
        devices: vec![DeviceSlot {
            device_id: device.device_id(),
            chain_segment: 1,
            device_certificate_hash: device.certificate_hash,
        }],
    }
}

/// The key of `epoch`, the same at each run.
fn key_of(epoch: u32) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(fixed32(90, epoch as usize))
}

fn sealed(manifest: &Signed, epoch: u32, known: &Directory) -> SealedEpoch {
    let mut n = 90 + 10 * epoch as u8;
    let randomness = || {
        n += 1;
        randomness64(n)
    };
    let new = NewEpoch::from_key(SPACE, epoch, key_of(epoch));
    let sealed = new.seal_with_randomness(&manifest.entry, known, randomness);
    sealed.expect("packages for everyone")
}

impl World {
    fn new() -> World {
        let (a, b) = (Account::new(0x51), Account::new(0x52));
        let a1 = Signer::new(0x53, a.hash, Uuid::from_u128(0x10), &["pim"]);
        let b1 = Signer::new(0x54, b.hash, Uuid::from_u128(0x20), &["pim"]);
        let mut members = vec![member(&a, Role::Owner, &a1), member(&b, Role::Editor, &b1)];
        members.sort_by_key(|m| m.account_identity_hash);
        let commitment = |n| epoch::key_commitment(&key_of(n), &SPACE, n);
        let mut section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
            key_epoch: 1,
            epoch_key_commitment: commitment(1),
            module_id: "pim".into(),
            members,
            closed_chains: vec![],
        };
        let mut log = LogBuilder::new(SPACE, 1);
        let mut named = section.prev_manifest_hash;
        let mut next = |section: &mut ManifestSection, epoch: u32| {
            let header = section.key_epoch;
            section.key_epoch = epoch;
            section.epoch_key_commitment = commitment(epoch);
            let draft = Section::Manifest(section.clone());
            let draft = Draft::control(entry::KIND_MANIFEST, named, draft).in_epoch(header);
            let signed = log.append(&a1, 1, draft);
            named = signed.entry_ref.entry_hash;
            section.manifest_seq += 1;
            section.prev_manifest_hash = named;
            signed
        };
        let manifests = [
            next(&mut section, 1),
            next(&mut section, 1),
            next(&mut section, 2),
        ];
        let known = Directory {
            devices: vec![a1.certificate.clone(), b1.certificate.clone()],
            accounts: vec![a.identity.clone(), b.identity.clone()],
        };
        let sealed = [
            sealed(&manifests[0], 1, &known),
            sealed(&manifests[2], 2, &known),
        ];
        let genesis = &manifests[0];
        let hash = genesis.entry_ref.entry_hash;
        let pins = Pins::created(Profile::Cloud, &genesis.entry, hash, &a.hash);
        let pins = pins.expect("pins of own creation");
        let log_json = log_of(&pins, &[&a1, &b1], &manifests.each_ref());
        World {
            a,
            b,
            a1,
            b1,
            known,
            pins,
            builder: log,
            log: log_json,
            manifests,
            sealed,
        }
    }

    /// `b` adds the device `b2` after the last manifest, and `b1` gives it the
    /// key of epoch 1 out of its view: the log now, the device and the package.
    fn given(&mut self) -> (Value, Signer, [u8; KEY_PACKAGE_BYTES]) {
        let b2 = Signer::new(0x55, self.b.hash, Uuid::from_u128(0x21), &["pim"]);
        let Section::Manifest(last) = &self.manifests[2].entry.section else {
            unreachable!("a manifest")
        };
        let mut section = last.clone();
        section.manifest_seq += 1;
        section.prev_manifest_hash = self.hash(2);
        let of_b = section.members.iter_mut();
        let mut of_b = of_b.filter(|m| m.account_identity_hash == self.b.hash);
        of_b.next().expect("a member").devices.push(DeviceSlot {
            device_id: b2.device_id(),
            chain_segment: section.manifest_seq,
            device_certificate_hash: b2.certificate_hash,
        });
        let draft = Section::Manifest(section);
        let draft = Draft::control(entry::KIND_MANIFEST, self.hash(2), draft).in_epoch(2);
        let added = self.builder.append(&self.b1, 1, draft);
        self.known.devices.push(b2.certificate.clone());

        let [first, plain, second] = &self.manifests;
        let all = [first, plain, second, &added];
        let own = OwnIdentity {
            device_id: self.b1.device_id(),
            account_identity_hash: self.b.hash,
        };
        let (own, pins) = (Some(own), Some(self.pins.clone()));
        let view = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, own, pins);
        let mut view = view.expect("a view");
        for s in all {
            let read = view.ingest(&s.body, &s.signature, &self.known);
            read.expect("an entry");
        }
        view.reached_server_head();
        let to = [PackageFor::Device(b2.certificate_hash)];
        let randomness = || randomness64(130);
        let known = &self.known;
        let sealed =
            view.seal_epoch_with_randomness(&self.hash(0), &key_of(1), &to, known, randomness);
        let package = sealed.expect("a package")[0].1;
        let log = log_of(&self.pins, &[&self.a1, &self.b1, &b2], &all);
        (log, b2, package)
    }

    fn hash(&self, k: usize) -> [u8; 32] {
        self.manifests[k].entry_ref.entry_hash
    }

    /// The `info` of the package of `b`'s device of epoch 2.
    fn context(&self) -> Context {
        Context {
            kind: Kind::Device,
            space_id: SPACE,
            key_epoch: 2,
            recipient_identity_hash: self.b.hash,
            identity_generation: 1,
            recipient_key_hash: self.b1.certificate_hash,
            manifest_hash: self.hash(2),
        }
    }
}

/// The input of a scenario whose view reads `manifests` to the server's head.
fn log_of(pins: &Pins, signers: &[&Signer], manifests: &[&Signed]) -> Value {
    let mut steps: Vec<Value> = manifests
        .iter()
        .map(|s| json!({ "entry": { "body": hex::encode(&s.body), "signature": hex::encode(&s.signature) } }))
        .collect();
    steps.push(json!({ "event": "reached_server_head" }));
    let certificates = signers.iter();
    let certificates = certificates.map(|s| hex::encode(s.certificate.encode_body()));
    json!({
        "profile": "cloud",
        "space_id": SPACE.to_string(),
        "log_generation": 1,
        "anchor": hex::encode([0u8; 32]),
        "certificates": certificates.collect::<Vec<_>>(),
        "ciphertexts": [],
        "pins": hex::encode(pins.encode().expect("the bytes of the pins")),
        "steps": steps,
    })
}

/// Who takes a package, with the seed of its KEM key.
struct Taker {
    kind: Kind,
    account: [u8; 32],
    key_hash: [u8; 32],
    seed: [u8; 32],
}

fn device(signer: &Signer) -> Taker {
    Taker {
        kind: Kind::Device,
        account: signer.certificate.account_identity_hash,
        key_hash: signer.certificate_hash,
        seed: signer.kem_seed(),
    }
}

fn recovery(account: &Account) -> Taker {
    Taker {
        kind: Kind::Recovery,
        account: account.hash,
        key_hash: account.hash,
        seed: account.recovery_seed(),
    }
}

/// `to` takes `package` of the epoch of the entries under `manifest`.
fn accept(w: &World, manifest: usize, to: &Taker, package: &[u8]) -> Value {
    accept_in(&w.log, &w.hash(manifest), to, package)
}

fn accept_in(log: &Value, manifest: &[u8; 32], to: &Taker, package: &[u8]) -> Value {
    json!({
        "fn": "accept",
        "log": log,
        "manifest": hex::encode(manifest),
        "recipient": {
            "kind": to.kind as u8,
            "account_identity_hash": hex::encode(to.account),
            "identity_generation": 1,
            "key_hash": hex::encode(to.key_hash),
        },
        "recipient_seed": hex::encode(to.seed),
        "package": hex::encode(package),
    })
}

fn package_of(sealed: &SealedEpoch, to: PackageFor) -> [u8; KEY_PACKAGE_BYTES] {
    let found = sealed.packages.iter().find(|(of, _)| *of == to);
    found.expect("a package").1
}

pub fn epoch_package_cases() -> Vec<Value> {
    let mut w = World::new();
    let (later, b2, given) = w.given();
    let w = w;
    let [first, second] = &w.sealed;
    let of_device = PackageFor::Device(w.b1.certificate_hash);
    let of_account = PackageFor::Recovery(w.b.hash);
    let mut cases = Vec::new();
    let taken = [
        (
            "a device takes its package of the epoch that the first manifest opened",
            (0, 1),
            device(&w.b1),
            package_of(first, of_device),
        ),
        (
            "a recovery key opens its package of the epoch that the first manifest opened",
            (0, 1),
            recovery(&w.b),
            package_of(first, of_account),
        ),
        (
            "a device takes its package of the epoch that a rotation opened",
            (2, 2),
            device(&w.b1),
            package_of(second, of_device),
        ),
        (
            "a recovery key opens its package of the epoch that a rotation opened",
            (2, 2),
            recovery(&w.b),
            package_of(second, of_account),
        ),
        (
            "the entries under a manifest that opened no epoch are in the one of the first manifest, and its package names that one",
            (1, 1),
            device(&w.b1),
            package_of(first, of_device),
        ),
    ];
    for (n, (description, (manifest, epoch), to, package)) in taken.into_iter().enumerate() {
        cases.push(case(
            format!("epoch-package-{:03}", n + 1),
            "deterministic",
            description,
            accept(&w, manifest, &to, &package),
            json!({ "ok": { "key_epoch": epoch, "epoch_key": hex::encode(&key_of(epoch)[..]) } }),
        ));
    }

    cases.push(case(
        format!("epoch-package-{:03}", cases.len() + 1),
        "deterministic",
        "a device that a later manifest let in takes the package another device of its account gave it outside a rotation: the info names the manifest that opened the epoch, not the one that named the device",
        accept_in(&later, &w.hash(0), &device(&b2), &given),
        json!({ "ok": { "key_epoch": 1, "epoch_key": hex::encode(&key_of(1)[..]) } }),
    ));

    // Sealed to the device's own key by somebody who knows all of `info`.
    let public = KemSecretKey::from_seed(&w.b1.kem_seed()).public_key();
    let seal = |context: &Context, key: &[u8; 32]| {
        let package = key_package::seal_with_randomness(context, &public, key, &randomness64(120));
        package.expect("a package").to_vec()
    };
    let (right, key) = (w.context(), key_of(2));
    let changed = |edit: &dyn Fn(&mut Context)| {
        let mut context = right.clone();
        edit(&mut context);
        seal(&context, &key)
    };
    let (mismatch, unopened) = ("epoch_key_commitment_mismatch", "key_package_open_failed");
    let refused = [
        (
            "another key sealed under the right info: it opens, and the manifest commits to a different one",
            seal(&right, &fixed32(91, 0)),
            mismatch,
        ),
        (
            "the key of the epoch before sealed under the right info",
            seal(&right, &key_of(1)),
            mismatch,
        ),
        (
            "the info names the manifest before the rotation",
            changed(&|c| c.manifest_hash = w.hash(1)),
            unopened,
        ),
        (
            "the info names another epoch",
            changed(&|c| c.key_epoch = 1),
            unopened,
        ),
        (
            "the info names the certificate of another device",
            changed(&|c| c.recipient_key_hash = w.a1.certificate_hash),
            unopened,
        ),
        (
            "the info names another account",
            changed(&|c| c.recipient_identity_hash = w.a.hash),
            unopened,
        ),
        (
            "the info names the kind of a recovery package",
            changed(&|c| c.kind = Kind::Recovery),
            unopened,
        ),
        (
            "the device's package of the epoch before",
            package_of(first, of_device).to_vec(),
            unopened,
        ),
        (
            "the package of another device",
            package_of(second, PackageFor::Device(w.a1.certificate_hash)).to_vec(),
            unopened,
        ),
        (
            "the recovery package of the same account",
            package_of(second, of_account).to_vec(),
            unopened,
        ),
        (
            "the last byte cut off",
            seal(&right, &key)[..KEY_PACKAGE_BYTES - 1].to_vec(),
            "key_package_malformed",
        ),
    ];
    for (n, (description, package, code)) in refused.into_iter().enumerate() {
        cases.push(case(
            format!("epoch-package-neg-{:03}", n + 1),
            "deterministic",
            description,
            accept(&w, 2, &device(&w.b1), &package),
            json!({ "error": code }),
        ));
    }
    cases
}
