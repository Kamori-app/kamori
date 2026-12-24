//! Builds signed log entries from fixed seeds, for the tests and the vector
//! generator. Never in a shipped build.

use std::collections::BTreeMap;

use uuid::Uuid;

use super::entry::{self, ChainId, EntryRef, LogEntry, OpRef, OrdinarySection, Section};
use super::manifest::ManifestSection;
use super::transition::CertificateLookup;
use crate::purpose::Purpose;
use crate::v2::identity::{AccountIdentity, DeviceCertificate};
use crate::v2::kem_key::KemPublicKey;
use crate::v2::key_package::{KEY_PACKAGE_BYTES, PackageFor};
use crate::v2::rotation::RecipientKeys;
use crate::v2::sig::{self, SigAlg, SigningKey};
use crate::v2::tlv::Tlv;
use crate::v2::{epoch, kdf, log_kind};

/// The service scope of every test certificate.
pub const SCOPE: &str = "https://api.kamori.app";

/// The key of epoch `epoch` of every test space.
pub fn epoch_key(epoch: u32) -> [u8; 32] {
    kdf::sha256(&epoch.to_be_bytes())
}

/// The commitment of `space_id` to the key of `epoch`.
pub fn epoch_commitment(space_id: &Uuid, epoch: u32) -> [u8; 32] {
    epoch::key_commitment(&epoch_key(epoch), space_id, epoch)
}

/// Moves `section` of `space_id` to `epoch`, its commitment with it.
pub fn set_epoch(space_id: &Uuid, section: &mut ManifestSection, epoch: u32) {
    section.key_epoch = epoch;
    section.epoch_key_commitment = epoch_commitment(space_id, epoch);
}

/// A device with a key from a fixed seed and its certificate.
pub struct Signer {
    seed: u8,
    pub key: SigningKey,
    pub certificate: DeviceCertificate,
    pub certificate_hash: [u8; 32],
}

impl Signer {
    /// The device `device_id` of account `account`, with the key from `seed`.
    pub fn new(seed: u8, account: [u8; 32], device_id: Uuid, modules: &[&str]) -> Signer {
        let key = SigningKey::from_seed(&[seed; 32]);
        let certificate = DeviceCertificate {
            service_scope: SCOPE.into(),
            account_identity_hash: account,
            identity_generation: 1,
            device_id,
            cert_generation: 1,
            sig_public_key: key.public_key(),
            kem_generation: 1,
            kem_public_key: KemPublicKey::from_private_seed(&kem_seed(seed)),
            device_modules: modules.iter().map(|m| (*m).to_owned()).collect(),
            issued_at: 0,
            ext: Tlv::default(),
        };
        let certificate_hash = certificate.hash();
        Signer {
            seed,
            key,
            certificate,
            certificate_hash,
        }
    }

    pub fn device_id(&self) -> Uuid {
        self.certificate.device_id
    }

    /// The secret half of the KEM key of its certificate.
    pub fn kem_seed(&self) -> [u8; 32] {
        kem_seed(self.seed)
    }

    /// The same device and key with its next certificate, `edit` applied.
    pub fn reissued(&self, edit: impl FnOnce(&mut DeviceCertificate)) -> Signer {
        let mut certificate = self.certificate.clone();
        certificate.cert_generation += 1;
        edit(&mut certificate);
        let certificate_hash = certificate.hash();
        Signer {
            seed: self.seed,
            key: SigningKey::from_seed(&[self.seed; 32]),
            certificate,
            certificate_hash,
        }
    }
}

fn kem_seed(seed: u8) -> [u8; 32] {
    [seed ^ 0x5A; 32]
}

/// An account with keys from a fixed seed, for what reads its identity: most
/// tests name an account by any 32 bytes.
pub struct Account {
    seed: u8,
    pub identity: AccountIdentity,
    pub hash: [u8; 32],
}

impl Account {
    pub fn new(seed: u8) -> Account {
        let identity = AccountIdentity {
            service_scope: SCOPE.into(),
            identity_generation: 1,
            sig_public_key: SigningKey::from_seed(&[seed; 32]).public_key(),
            recovery_kem_public_key: KemPublicKey::from_private_seed(&kem_seed(seed)),
            ext: Tlv::default(),
        };
        let hash = identity.hash();
        Account {
            seed,
            identity,
            hash,
        }
    }

    /// The secret half of its recovery key.
    pub fn recovery_seed(&self) -> [u8; 32] {
        kem_seed(self.seed)
    }
}

/// The certificates and identities somebody holds, found by hash.
#[derive(Default)]
pub struct Directory {
    pub devices: Vec<DeviceCertificate>,
    pub accounts: Vec<AccountIdentity>,
}

impl RecipientKeys for Directory {
    fn device(&self, certificate_hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.devices.iter().find(|c| c.hash() == *certificate_hash)
    }

    fn account(&self, identity_hash: &[u8; 32]) -> Option<&AccountIdentity> {
        self.accounts.iter().find(|a| a.hash() == *identity_hash)
    }
}

impl CertificateLookup for Directory {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.device(hash)
    }
}

/// A signed entry with its parsed form and reference.
#[derive(Clone, Debug)]
pub struct Signed {
    pub entry: LogEntry,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
    pub entry_ref: EntryRef,
}

/// Signs `body` with the purpose its kind gives: Ed25519 for ordinary kinds,
/// hybrid for control kinds, with `rnd` derived from the body so that a second
/// run gives the same bytes.
pub fn sign_body(key: &SigningKey, body: &[u8]) -> Vec<u8> {
    let purpose = log_kind::purpose_for_kind(body[0]).expect("a valid kind");
    let alg = if purpose == Purpose::LogControl {
        SigAlg::Hybrid
    } else {
        SigAlg::Ed25519
    };
    sig::sign_with_rnd(key, purpose, alg, body, &entry::entry_hash(body))
        .expect("a signable body")
        .to_bytes()
}

/// What the caller sets on an entry; the builder sets the chain fields.
#[derive(Clone, Debug)]
pub struct Draft {
    pub content_kind: u8,
    pub op_id: Option<Uuid>,
    pub key_epoch: u32,
    pub manifest_hash: [u8; 32],
    pub checkpoint_ref: Option<[u8; 32]>,
    pub seen_heads: Vec<EntryRef>,
    pub section: Section,
    pub ext: Tlv,
}

impl Draft {
    /// An ordinary operation (`0x01`) of `stream_id` with `parents`.
    pub fn ordinary(manifest_hash: [u8; 32], stream_id: Uuid, parents: Vec<OpRef>) -> Draft {
        Draft {
            content_kind: entry::KIND_OPERATION,
            op_id: None,
            key_epoch: 1,
            manifest_hash,
            checkpoint_ref: None,
            seen_heads: Vec::new(),
            section: Section::Ordinary(OrdinarySection {
                stream_id,
                parents,
                aead_suite: entry::AEAD_SUITE_XCHACHA20_POLY1305,
                nonce: [0x24; 24],
                ciphertext_len: 64,
                ciphertext_sha256: crate::v2::kdf::sha256(stream_id.as_bytes()),
            }),
            ext: Tlv::default(),
        }
    }

    /// A control entry of `content_kind` with `section`.
    pub fn control(content_kind: u8, manifest_hash: [u8; 32], section: Section) -> Draft {
        Draft {
            content_kind,
            op_id: None,
            key_epoch: 1,
            manifest_hash,
            checkpoint_ref: None,
            seen_heads: Vec::new(),
            section,
            ext: Tlv::default(),
        }
    }
}

impl Draft {
    /// The same draft in `epoch`; without this a draft is in the first one.
    pub fn in_epoch(self, epoch: u32) -> Draft {
        Draft {
            key_epoch: epoch,
            ..self
        }
    }

    /// A chain seal (`0x85`) of the generation close `close`: its section
    /// names the close, its header the close's checkpoint (2b «Печать
    /// цепочки»).
    pub fn seal(manifest_hash: [u8; 32], close: &Signed) -> Draft {
        let mut d = Draft::control(
            entry::KIND_CHAIN_SEAL,
            manifest_hash,
            Section::ChainSeal(close.entry_ref),
        );
        d.checkpoint_ref = close.entry.checkpoint_ref;
        d
    }
}

/// A package of the right form filled with `fill`: no recipient opens it, the
/// server does not try.
pub fn package(fill: u8) -> Vec<u8> {
    let mut package = vec![fill; KEY_PACKAGE_BYTES];
    package[..3].copy_from_slice(&[0x02, 0x00, 0x01]);
    package
}

/// A package for each recipient of the epoch `s` opens; none if it opens none.
pub fn packages_of(s: &Signed, fill: u8) -> Vec<(PackageFor, Vec<u8>)> {
    let opened = s.entry.opens_epoch().into_iter();
    let all = opened.flat_map(ManifestSection::recipients);
    all.map(|to| (to, package(fill))).collect()
}

/// `packages` as a request carries them.
pub fn carried(packages: &[(PackageFor, Vec<u8>)]) -> Vec<(PackageFor, &[u8])> {
    packages.iter().map(|(to, p)| (*to, &p[..])).collect()
}

/// Keeps the head of every chain and appends signed entries to them.
#[derive(Clone)]
pub struct LogBuilder {
    pub space_id: Uuid,
    pub log_generation: u32,
    heads: BTreeMap<ChainId, (u64, [u8; 32])>,
    next_op: u128,
}

impl LogBuilder {
    pub fn new(space_id: Uuid, log_generation: u32) -> LogBuilder {
        LogBuilder {
            space_id,
            log_generation,
            heads: BTreeMap::new(),
            next_op: 1,
        }
    }

    /// The head of `chain`: position 0 with `chain_genesis` if it has none.
    pub fn head(&self, chain: &ChainId) -> EntryRef {
        let (position, entry_hash) = self.heads.get(chain).copied().unwrap_or((
            0,
            entry::chain_genesis(&self.space_id, self.log_generation, chain),
        ));
        EntryRef {
            chain: *chain,
            position,
            entry_hash,
        }
    }

    /// Moves the head of `entry_ref`'s chain to it: an entry signed with
    /// [`LogBuilder::sign`] that was accepted after all.
    pub fn advance(&mut self, entry_ref: &EntryRef) {
        self.heads
            .insert(entry_ref.chain, (entry_ref.position, entry_ref.entry_hash));
    }

    /// The entry `draft` at the next position of `signer`'s segment `segment`,
    /// signed; the chain advances.
    pub fn append(&mut self, signer: &Signer, segment: u64, draft: Draft) -> Signed {
        let signed = self.sign(signer, segment, draft);
        self.heads.insert(
            signed.entry.chain,
            (signed.entry.position, signed.entry_ref.entry_hash),
        );
        signed
    }

    /// Like [`LogBuilder::append`], but the chain does not advance: a second
    /// entry at the same position makes a fork.
    pub fn sign(&mut self, signer: &Signer, segment: u64, draft: Draft) -> Signed {
        let chain = ChainId {
            device_id: signer.device_id(),
            chain_segment: segment,
        };
        let head = self.head(&chain);
        let op_id = draft.op_id.unwrap_or_else(|| {
            self.next_op += 1;
            Uuid::from_u128(self.next_op)
        });
        let entry = LogEntry {
            content_kind: draft.content_kind,
            space_id: self.space_id,
            log_generation: self.log_generation,
            chain,
            position: head.position + 1,
            prev_entry_hash: head.entry_hash,
            device_certificate_hash: signer.certificate_hash,
            op_id,
            key_epoch: draft.key_epoch,
            manifest_hash: draft.manifest_hash,
            checkpoint_ref: draft.checkpoint_ref,
            seen_heads: draft.seen_heads,
            section: draft.section,
            ext: draft.ext,
        };
        let body = entry.encode().expect("a well-formed draft");
        let signature = sign_body(&signer.key, &body);
        let entry_ref = entry.entry_ref(entry::entry_hash(&body));
        Signed {
            entry,
            body,
            signature,
            entry_ref,
        }
    }
}

/// The bytes of `pins` as they stand, without the checks of
/// [`Pins::encode`](super::pins::Pins::encode): for the refusals of the parser.
pub fn pins_bytes(pins: &super::pins::Pins) -> Vec<u8> {
    pins.write()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_chains_entries_and_signs_them() {
        let signer = Signer::new(1, [9; 32], Uuid::from_u128(7), &["pim"]);
        let mut log = LogBuilder::new(Uuid::from_u128(1), 1);
        let first = log.append(
            &signer,
            1,
            Draft::ordinary([3; 32], Uuid::from_u128(5), vec![]),
        );
        assert_eq!(first.entry.position, 1);
        assert_eq!(
            first.entry.prev_entry_hash,
            entry::chain_genesis(&log.space_id, 1, &first.entry.chain)
        );
        let second = log.append(
            &signer,
            1,
            Draft::ordinary([3; 32], Uuid::from_u128(5), vec![]),
        );
        assert_eq!(second.entry.position, 2);
        assert_eq!(second.entry.prev_entry_hash, first.entry_ref.entry_hash);
        assert_ne!(second.entry.op_id, first.entry.op_id);
        let key = signer.key.public_key();
        assert_eq!(
            entry::verify_entry(&key, &second.body, &second.signature),
            Ok(second.entry.clone())
        );
        // The same draft gives the same bytes.
        let mut again = LogBuilder::new(Uuid::from_u128(1), 1);
        let replay = again.append(
            &signer,
            1,
            Draft::ordinary([3; 32], Uuid::from_u128(5), vec![]),
        );
        assert_eq!(
            (replay.body, replay.signature),
            (first.body, first.signature)
        );
    }
}
