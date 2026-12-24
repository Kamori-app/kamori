//! The key package of document 1 («Пакет ключа»): an epoch key sealed with
//! HPKE `Base` to one recipient, every bit of context in `info`.
//!
//! ```text
//! key_package = 0x02 ‖ u16(kem_suite) ‖ enc (1 120) ‖ ct (48)   = 1 171 bytes
//! ```
//!
//! A package is used only after the three steps of «Приём пакета»: its hash in
//! the signed set, opened, and its key matching `epoch_key_commitment`.

use uuid::Uuid;
use zeroize::Zeroizing;

use super::epoch;
use super::error::ErrorCode;
use super::kdf;
use super::kem::{self, ENC_LEN, KemSecretKey};
use super::kem_key::{KEM_SUITE_XWING, KemPublicKey};
use crate::labels;

const VERSION: u8 = 0x02;
/// The epoch key (32 bytes) and the AEAD tag (16 bytes).
const CT_LEN: usize = 48;
pub const KEY_PACKAGE_BYTES: usize = 1 + 2 + ENC_LEN + CT_LEN;
pub const INFO_LEN: usize = 149;
/// The most packages one signed set names.
pub const PACKAGE_SET_MAX: usize = 2048;

/// The exact wire length of a package of `kem_suite`.
pub fn wire_len(kem_suite: u16) -> Result<usize, ErrorCode> {
    match kem_suite {
        KEM_SUITE_XWING => Ok(KEY_PACKAGE_BYTES),
        _ => Err(ErrorCode::UnsupportedSuite),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// To a device certificate: `recipient_key_hash` is `device_certificate_hash`.
    Device = 1,
    /// To the account's recovery key: `recipient_key_hash` is `account_identity_hash`.
    Recovery = 2,
}

/// Who a package is for, by the `recipient_key_hash` of its `info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageFor {
    /// A device: the hash of its certificate.
    Device([u8; 32]),
    /// The recovery key of an account: the hash of its identity.
    Recovery([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub kind: Kind,
    pub space_id: Uuid,
    pub key_epoch: u32,
    pub recipient_identity_hash: [u8; 32],
    pub identity_generation: u32,
    pub recipient_key_hash: [u8; 32],
    pub manifest_hash: [u8; 32],
}

impl Context {
    /// `0x02 ‖ u8(len) ‖ label ‖ u8(kind) ‖ space_id ‖ u32(key_epoch) ‖
    /// recipient_identity_hash ‖ u32(identity_generation) ‖ recipient_key_hash ‖
    /// manifest_hash`.
    pub fn info(&self) -> [u8; INFO_LEN] {
        let label = labels::HPKE_KEY_PACKAGE.as_bytes();
        let mut info = Vec::with_capacity(INFO_LEN);
        info.push(VERSION);
        info.push(u8::try_from(label.len()).expect("labels are short"));
        info.extend_from_slice(label);
        info.push(self.kind as u8);
        info.extend_from_slice(self.space_id.as_bytes());
        info.extend_from_slice(&self.key_epoch.to_be_bytes());
        info.extend_from_slice(&self.recipient_identity_hash);
        info.extend_from_slice(&self.identity_generation.to_be_bytes());
        info.extend_from_slice(&self.recipient_key_hash);
        info.extend_from_slice(&self.manifest_hash);
        info.try_into().expect("info is 149 bytes")
    }
}

fn assemble(enc: &[u8], ct: &[u8]) -> [u8; KEY_PACKAGE_BYTES] {
    let mut package = [0; KEY_PACKAGE_BYTES];
    package[0] = VERSION;
    package[1..3].copy_from_slice(&KEM_SUITE_XWING.to_be_bytes());
    package[3..3 + ENC_LEN].copy_from_slice(enc);
    package[3 + ENC_LEN..].copy_from_slice(ct);
    package
}

/// Seals `epoch_key` for `to` under `ctx`.
pub fn seal(
    ctx: &Context,
    to: &KemPublicKey,
    epoch_key: &[u8; 32],
) -> Result<[u8; KEY_PACKAGE_BYTES], ErrorCode> {
    let (enc, ct) = kem::seal_base(to, &ctx.info(), epoch_key)?;
    Ok(assemble(&enc, &ct))
}

/// `seal` with the 64 bytes of encapsulation randomness given (vectors).
#[cfg(feature = "vectors")]
pub fn seal_with_randomness(
    ctx: &Context,
    to: &KemPublicKey,
    epoch_key: &[u8; 32],
    randomness: &[u8; 64],
) -> Result<[u8; KEY_PACKAGE_BYTES], ErrorCode> {
    let (enc, ct) = kem::seal_base_with_randomness(to, &ctx.info(), epoch_key, randomness)?;
    Ok(assemble(&enc, &ct))
}

/// The form: version, suite, exact length. Any other is `key_package_malformed`,
/// an unknown suite `unsupported_suite`.
pub(crate) fn check_form(package: &[u8]) -> Result<(), ErrorCode> {
    let header = package.get(..3).ok_or(ErrorCode::KeyPackageMalformed)?;
    if header[0] != VERSION {
        return Err(ErrorCode::KeyPackageMalformed);
    }
    if package.len() != wire_len(u16::from_be_bytes([header[1], header[2]]))? {
        return Err(ErrorCode::KeyPackageMalformed);
    }
    Ok(())
}

/// Opens a package: the epoch key, or `key_package_open_failed` when the
/// context or the key is not the sealer's. Crate-private: outside the crate a
/// key comes only through `accept`, after all three steps.
pub(crate) fn open(
    ctx: &Context,
    sk: &KemSecretKey,
    package: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    check_form(package)?;
    // The shared HPKE layer's codes, in the key package's own words.
    let plaintext = kem::open_base(
        sk,
        &package[3..3 + ENC_LEN],
        &ctx.info(),
        &package[3 + ENC_LEN..],
    )
    .map_err(|code| match code {
        ErrorCode::HpkeMalformed => ErrorCode::KeyPackageMalformed,
        ErrorCode::HpkeOpenFailed => ErrorCode::KeyPackageOpenFailed,
        other => other,
    })?;
    if plaintext.len() != 32 {
        return Err(ErrorCode::KeyPackageOpenFailed);
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

/// `open` without the set and commitment checks, for the vector generator only.
#[cfg(feature = "vectors")]
pub fn open_unverified(
    ctx: &Context,
    sk: &KemSecretKey,
    package: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    open(ctx, sk, package)
}

/// `key_package_hash = H(labels::HASH_KEY_PACKAGE, key_package)`.
pub fn hash(package: &[u8]) -> [u8; 32] {
    kdf::h(labels::HASH_KEY_PACKAGE, package)
}

/// The signed set of package hashes: 32-byte hashes in strictly ascending
/// order, at most 2 048.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashList {
    bytes: Vec<u8>,
}

impl HashList {
    pub fn parse(bytes: &[u8]) -> Result<HashList, ErrorCode> {
        let (hashes, rest) = bytes.as_chunks::<32>();
        if !rest.is_empty() {
            return Err(ErrorCode::EncodingTruncated);
        }
        if hashes.len() > PACKAGE_SET_MAX {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        if !hashes.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        Ok(HashList {
            bytes: bytes.to_vec(),
        })
    }

    /// `H(labels::HASH_PACKAGE_SET, list)`.
    pub fn set_hash(&self) -> [u8; 32] {
        kdf::h(labels::HASH_PACKAGE_SET, &self.bytes)
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.bytes.as_chunks::<32>().0.contains(hash)
    }
}

fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// «Приём пакета»: (1) the list is the signed one and holds this package, (2)
/// the package opens, (3) its key matches the signed commitment. The signature
/// over `signed_set_hash` and `epoch_key_commitment` is the caller's (document 2).
///
/// `key_epoch` and `space_id` are checked where document 2 parses them (an
/// epoch counts from 1); this function takes them as given.
pub fn accept(
    ctx: &Context,
    sk: &KemSecretKey,
    package: &[u8],
    list: &HashList,
    signed_set_hash: &[u8; 32],
    epoch_key_commitment: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    if !equal(&list.set_hash(), signed_set_hash) {
        return Err(ErrorCode::PackageSetHashMismatch);
    }
    check_form(package)?;
    if !list.contains(&hash(package)) {
        return Err(ErrorCode::KeyPackageNotInSet);
    }
    let key = open(ctx, sk, package)?;
    if !equal(
        &epoch::key_commitment(&key, &ctx.space_id, ctx.key_epoch),
        epoch_key_commitment,
    ) {
        return Err(ErrorCode::EpochKeyCommitmentMismatch);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(kind: Kind) -> Context {
        Context {
            kind,
            space_id: Uuid::from_u128(0x1234),
            key_epoch: 3,
            recipient_identity_hash: [1; 32],
            identity_generation: 1,
            recipient_key_hash: [2; 32],
            manifest_hash: [3; 32],
        }
    }

    fn recipient() -> KemSecretKey {
        KemSecretKey::from_seed(&[9; 32])
    }

    #[test]
    fn info_is_149_bytes() {
        let info = context(Kind::Device).info();
        assert_eq!(info.len(), 149);
        assert_eq!(&info[..2], &[0x02, 26]);
        assert_eq!(&info[2..28], labels::HPKE_KEY_PACKAGE.as_bytes());
        assert_eq!(info[28], 1);
        assert_eq!(context(Kind::Recovery).info()[28], 2);
    }

    #[test]
    fn package_is_1171_bytes() {
        let package = seal(&context(Kind::Device), &recipient().public_key(), &[7; 32]).unwrap();
        assert_eq!(package.len(), 1171);
        assert_eq!(&package[..3], &[0x02, 0x00, 0x01]);
        assert_eq!(wire_len(1), Ok(1171));
    }

    #[test]
    fn roundtrip_device_and_recovery() {
        for kind in [Kind::Device, Kind::Recovery] {
            let ctx = context(kind);
            let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
            assert_eq!(*open(&ctx, &recipient(), &package).unwrap(), [7; 32]);
        }
        // A device package does not open as a recovery package.
        let package = seal(&context(Kind::Device), &recipient().public_key(), &[7; 32]).unwrap();
        assert_eq!(
            open(&context(Kind::Recovery), &recipient(), &package),
            Err(ErrorCode::KeyPackageOpenFailed)
        );
    }

    #[test]
    fn substitution_of_each_context_field_fails_to_open() {
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        let changes: [(&str, Context); 7] = [
            (
                "kind",
                Context {
                    kind: Kind::Recovery,
                    ..ctx.clone()
                },
            ),
            (
                "space_id",
                Context {
                    space_id: Uuid::from_u128(0x1235),
                    ..ctx.clone()
                },
            ),
            (
                "key_epoch",
                Context {
                    key_epoch: 4,
                    ..ctx.clone()
                },
            ),
            (
                "recipient_identity_hash",
                Context {
                    recipient_identity_hash: [9; 32],
                    ..ctx.clone()
                },
            ),
            (
                "identity_generation",
                Context {
                    identity_generation: 2,
                    ..ctx.clone()
                },
            ),
            (
                "recipient_key_hash",
                Context {
                    recipient_key_hash: [9; 32],
                    ..ctx.clone()
                },
            ),
            (
                "manifest_hash",
                Context {
                    manifest_hash: [9; 32],
                    ..ctx.clone()
                },
            ),
        ];
        for (name, changed) in changes {
            assert_ne!(changed.info(), ctx.info(), "{name}");
            assert_eq!(
                open(&changed, &recipient(), &package),
                Err(ErrorCode::KeyPackageOpenFailed),
                "{name}"
            );
        }
        let stranger = KemSecretKey::from_seed(&[10; 32]);
        assert_eq!(
            open(&ctx, &stranger, &package),
            Err(ErrorCode::KeyPackageOpenFailed)
        );
    }

    #[test]
    fn length_other_than_1171_rejected() {
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        let mut longer = package.to_vec();
        longer.push(0);
        assert_eq!(
            open(&ctx, &recipient(), &longer),
            Err(ErrorCode::KeyPackageMalformed)
        );
        let mut version = package;
        version[0] = 0x01;
        assert_eq!(
            open(&ctx, &recipient(), &version),
            Err(ErrorCode::KeyPackageMalformed)
        );
    }

    #[test]
    fn unknown_suite_rejected() {
        let ctx = context(Kind::Device);
        let mut package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        package[2] = 0x02;
        assert_eq!(
            open(&ctx, &recipient(), &package),
            Err(ErrorCode::UnsupportedSuite)
        );
        assert_eq!(wire_len(2), Err(ErrorCode::UnsupportedSuite));
    }

    #[test]
    fn every_cut_is_malformed() {
        // Review Focus 3.
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        for len in 0..package.len() {
            assert_eq!(
                open(&ctx, &recipient(), &package[..len]),
                Err(ErrorCode::KeyPackageMalformed),
                "{len}"
            );
        }
    }

    #[test]
    fn info_fields_sit_at_their_offsets() {
        let ctx = Context {
            kind: Kind::Recovery,
            space_id: Uuid::from_bytes([0x11; 16]),
            key_epoch: 0x0102_0304,
            recipient_identity_hash: [0x22; 32],
            identity_generation: 0x0506_0708,
            recipient_key_hash: [0x33; 32],
            manifest_hash: [0x44; 32],
        };
        let info = ctx.info();
        assert_eq!(info[28], 2);
        assert_eq!(&info[29..45], &[0x11; 16]);
        assert_eq!(&info[45..49], &[1, 2, 3, 4]);
        assert_eq!(&info[49..81], &[0x22; 32]);
        assert_eq!(&info[81..85], &[5, 6, 7, 8]);
        assert_eq!(&info[85..117], &[0x33; 32]);
        assert_eq!(&info[117..149], &[0x44; 32]);
    }

    fn sorted_list(hashes: &[[u8; 32]]) -> HashList {
        let mut hashes = hashes.to_vec();
        hashes.sort();
        HashList::parse(&hashes.concat()).unwrap()
    }

    #[test]
    fn accept_runs_the_three_steps() {
        let ctx = context(Kind::Device);
        let key = [7; 32];
        let package = seal(&ctx, &recipient().public_key(), &key).unwrap();
        let list = sorted_list(&[hash(&package), [0; 32], [0xFF; 32]]);
        let commitment = epoch::key_commitment(&key, &ctx.space_id, ctx.key_epoch);
        assert_eq!(
            *accept(
                &ctx,
                &recipient(),
                &package,
                &list,
                &list.set_hash(),
                &commitment
            )
            .unwrap(),
            key
        );
    }

    #[test]
    fn accept_rejects_package_outside_list() {
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        let list = sorted_list(&[[0; 32], [0xFF; 32]]);
        let commitment = epoch::key_commitment(&[7; 32], &ctx.space_id, ctx.key_epoch);
        assert_eq!(
            accept(
                &ctx,
                &recipient(),
                &package,
                &list,
                &list.set_hash(),
                &commitment
            ),
            Err(ErrorCode::KeyPackageNotInSet)
        );
    }

    #[test]
    fn accept_rejects_a_listed_package_under_another_context_or_cut() {
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        let commitment = epoch::key_commitment(&[7; 32], &ctx.space_id, ctx.key_epoch);
        let list = sorted_list(&[hash(&package)]);
        let other = Context {
            manifest_hash: [9; 32],
            ..ctx.clone()
        };
        assert_eq!(
            accept(
                &other,
                &recipient(),
                &package,
                &list,
                &list.set_hash(),
                &commitment
            ),
            Err(ErrorCode::KeyPackageOpenFailed)
        );
        let cut = &package[..1170];
        let list = sorted_list(&[hash(cut)]);
        assert_eq!(
            accept(
                &ctx,
                &recipient(),
                cut,
                &list,
                &list.set_hash(),
                &commitment
            ),
            Err(ErrorCode::KeyPackageMalformed)
        );
    }

    #[test]
    fn accept_rejects_wrong_set_hash() {
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        let list = sorted_list(&[hash(&package)]);
        let commitment = epoch::key_commitment(&[7; 32], &ctx.space_id, ctx.key_epoch);
        assert_eq!(
            accept(&ctx, &recipient(), &package, &list, &[0; 32], &commitment),
            Err(ErrorCode::PackageSetHashMismatch)
        );
    }

    #[test]
    fn accept_rejects_wrong_commitment() {
        let ctx = context(Kind::Device);
        let package = seal(&ctx, &recipient().public_key(), &[7; 32]).unwrap();
        let list = sorted_list(&[hash(&package)]);
        // The commitment of another key, and of the right key for another epoch.
        for commitment in [
            epoch::key_commitment(&[8; 32], &ctx.space_id, ctx.key_epoch),
            epoch::key_commitment(&[7; 32], &ctx.space_id, ctx.key_epoch + 1),
        ] {
            assert_eq!(
                accept(
                    &ctx,
                    &recipient(),
                    &package,
                    &list,
                    &list.set_hash(),
                    &commitment
                ),
                Err(ErrorCode::EpochKeyCommitmentMismatch)
            );
        }
    }

    #[test]
    fn hash_list_unsorted_or_over_2048_rejected() {
        assert_eq!(
            HashList::parse(&[[2; 32], [1; 32]].concat()),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            HashList::parse(&[[1; 32], [1; 32]].concat()),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(HashList::parse(&[0; 33]), Err(ErrorCode::EncodingTruncated));
        let at_most: Vec<u8> = (0..2048u32)
            .flat_map(|n| {
                let mut h = [0; 32];
                h[28..].copy_from_slice(&n.to_be_bytes());
                h
            })
            .collect();
        assert!(HashList::parse(&at_most).is_ok());
        let mut over = at_most;
        let mut h = [0; 32];
        h[28..].copy_from_slice(&2048u32.to_be_bytes());
        over.extend_from_slice(&h);
        assert_eq!(
            HashList::parse(&over),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        assert!(HashList::parse(&[]).is_ok());
    }
}
