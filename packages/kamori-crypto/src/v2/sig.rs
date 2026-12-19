//! The hybrid signature of document 1: Ed25519 + ML-DSA-65 on one message `m`,
//! keys from a 32-byte seed, and the containers of the public key and the
//! signature («Гибридная подпись», «Сообщение `m`», «Открытый ключ и контейнер
//! подписи», «Ключ подписи из зерна»).
//!
//! Verification computes both halves every time and returns one error without
//! saying which half failed. The ML-DSA half is hedged: 32 fresh random bytes of
//! `rnd` for every signature; a given `rnd` exists only under the `vectors`
//! feature, for the vector generator.

use std::fmt;

use ed25519_dalek::Signer as _;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::error::ErrorCode;
use super::kdf;
use crate::labels;
use crate::purpose::Purpose;

/// The version byte that starts every signed message.
const MESSAGE_VERSION: u8 = 0x02;

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// `u16(0x0002) ‖ ed25519_pk (32) ‖ mldsa65_pk (1 952)`.
pub const PUBLIC_KEY_LEN: usize = 2 + ED25519_PUBLIC_KEY_LEN + MLDSA65_PUBLIC_KEY_LEN;
/// `u16(0x0001) ‖ ed25519_sig (64)`.
pub const SIGNATURE_ED25519_LEN: usize = 2 + ED25519_SIGNATURE_LEN;
/// `u16(0x0002) ‖ ed25519_sig (64) ‖ mldsa65_sig (3 309)`.
pub const SIGNATURE_HYBRID_LEN: usize = 2 + ED25519_SIGNATURE_LEN + MLDSA65_SIGNATURE_LEN;

/// The signature algorithms of the `sig_alg` registry; the order is strength.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum SigAlg {
    Ed25519 = 0x0001,
    Hybrid = 0x0002,
}

impl SigAlg {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Option<SigAlg> {
        match code {
            0x0001 => Some(SigAlg::Ed25519),
            0x0002 => Some(SigAlg::Hybrid),
            _ => None,
        }
    }
}

/// The post-quantum half, behind one implementation for the library the spike
/// chose (`ml-dsa`), so a change of library touches this trait's impl only.
trait SignatureScheme {
    type SigningKey;
    type VerifyingKey: Clone;

    fn from_seed(xi: &[u8; 32]) -> Self::SigningKey;
    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey;
    fn encode_verifying_key(key: &Self::VerifyingKey) -> Vec<u8>;
    /// `None` when `bytes` is not an encoded key of this scheme.
    fn decode_verifying_key(bytes: &[u8]) -> Option<Self::VerifyingKey>;
    /// External (pure) signing with context `ctx` and the given `rnd`.
    fn sign(key: &Self::SigningKey, message: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Vec<u8>;
    fn verify(key: &Self::VerifyingKey, message: &[u8], ctx: &[u8], signature: &[u8]) -> bool;
}

struct MlDsa65Scheme;

impl SignatureScheme for MlDsa65Scheme {
    type SigningKey = ml_dsa::SigningKey<ml_dsa::MlDsa65>;
    type VerifyingKey = ml_dsa::VerifyingKey<ml_dsa::MlDsa65>;

    fn from_seed(xi: &[u8; 32]) -> Self::SigningKey {
        // FIPS 204 algorithm 6, ML-DSA.KeyGen_internal(ξ).
        ml_dsa::SigningKey::from_seed(&Zeroizing::new(ml_dsa::Seed::from(*xi)))
    }

    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey {
        key.expanded_key().verifying_key()
    }

    fn encode_verifying_key(key: &Self::VerifyingKey) -> Vec<u8> {
        key.encode().to_vec()
    }

    fn decode_verifying_key(bytes: &[u8]) -> Option<Self::VerifyingKey> {
        let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(bytes).ok()?;
        Some(ml_dsa::VerifyingKey::decode(&encoded))
    }

    fn sign(key: &Self::SigningKey, message: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        // FIPS 204 algorithm 2 with the given rnd: M' = 0 ‖ len(ctx) ‖ ctx ‖ M.
        let ctx_len = u8::try_from(ctx.len()).expect("the context is the 9-byte label");
        let rnd = Zeroizing::new(ml_dsa::B32::from(*rnd));
        key.expanded_key()
            .sign_internal(&[&[0, ctx_len], ctx, message], &rnd)
            .encode()
            .to_vec()
    }

    fn verify(key: &Self::VerifyingKey, message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        match ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature) {
            Ok(signature) => key.verify_with_context(message, ctx, &signature),
            Err(_) => false,
        }
    }
}

/// A hybrid public key (`sig_alg` 0x0002); version 2 has no other form.
#[derive(Clone)]
pub struct PublicKey {
    bytes: Box<[u8; PUBLIC_KEY_LEN]>,
    ed25519: ed25519_dalek::VerifyingKey,
    mldsa: <MlDsa65Scheme as SignatureScheme>::VerifyingKey,
}

impl PublicKey {
    /// Exactly 1 986 bytes with number 0x0002; both halves must decode, and the
    /// Ed25519 half must not be a small-order point.
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, ErrorCode> {
        let bytes: [u8; PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| ErrorCode::PublicKeyInvalid)?;
        if u16::from_be_bytes([bytes[0], bytes[1]]) != SigAlg::Hybrid.code() {
            return Err(ErrorCode::PublicKeyInvalid);
        }
        let ed25519_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = bytes[2..2 + ED25519_PUBLIC_KEY_LEN]
            .try_into()
            .expect("fixed slice");
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&ed25519_bytes)
            .map_err(|_| ErrorCode::PublicKeyInvalid)?;
        if ed25519.is_weak() {
            return Err(ErrorCode::PublicKeyInvalid);
        }
        let mldsa = MlDsa65Scheme::decode_verifying_key(&bytes[2 + ED25519_PUBLIC_KEY_LEN..])
            .ok_or(ErrorCode::PublicKeyInvalid)?;
        Ok(PublicKey {
            bytes: Box::new(bytes),
            ed25519,
            mldsa,
        })
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        *self.bytes
    }

    /// `H(labels::HASH_PUBLIC_KEY, public_key)` over both halves.
    pub fn key_hash(&self) -> [u8; 32] {
        kdf::h(labels::HASH_PUBLIC_KEY, self.bytes.as_slice())
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &PublicKey) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("key_hash", &hex::encode(self.key_hash()))
            .finish()
    }
}

/// A signing key from a 32-byte seed. This type does not keep the seed, but
/// the ML-DSA half (`ml_dsa::SigningKey`) keeps its ξ inside; both halves wipe
/// themselves, ξ included, on drop, and `Debug` shows only the public key hash.
pub struct SigningKey {
    ed25519: ed25519_dalek::SigningKey,
    mldsa: <MlDsa65Scheme as SignatureScheme>::SigningKey,
    public: PublicKey,
}

impl SigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> SigningKey {
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&kdf::derive(
            seed,
            labels::SIG_ED25519_SEED,
            b"",
        ));
        let mldsa = MlDsa65Scheme::from_seed(&kdf::derive(seed, labels::SIG_MLDSA65_SEED, b""));
        let mut bytes = [0u8; PUBLIC_KEY_LEN];
        bytes[..2].copy_from_slice(&SigAlg::Hybrid.code().to_be_bytes());
        bytes[2..2 + ED25519_PUBLIC_KEY_LEN].copy_from_slice(ed25519.verifying_key().as_bytes());
        let mldsa_public = MlDsa65Scheme::verifying_key(&mldsa);
        bytes[2 + ED25519_PUBLIC_KEY_LEN..]
            .copy_from_slice(&MlDsa65Scheme::encode_verifying_key(&mldsa_public));
        let public = PublicKey {
            bytes: Box::new(bytes),
            ed25519: ed25519.verifying_key(),
            mldsa: mldsa_public,
        };
        SigningKey {
            ed25519,
            mldsa,
            public,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }
}

#[cfg(test)]
impl SigningKey {
    /// The Ed25519 half alone, for tests that build a signature the API refuses
    /// to make.
    pub(crate) fn sign_ed25519_for_tests(&self, message: &[u8]) -> [u8; 64] {
        self.ed25519.sign(message).to_bytes()
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("public_key", &self.public)
            .finish_non_exhaustive()
    }
}

/// A signature container; its length is fixed by its number.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    alg: SigAlg,
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa: Option<Box<[u8; MLDSA65_SIGNATURE_LEN]>>,
}

impl Signature {
    /// 66 bytes for 0x0001, 3 375 for 0x0002; any other length or number is
    /// `signature_malformed`, before any verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Signature, ErrorCode> {
        let malformed = ErrorCode::SignatureMalformed;
        let (code, rest) = bytes.split_first_chunk::<2>().ok_or(malformed)?;
        let alg = SigAlg::from_code(u16::from_be_bytes(*code)).ok_or(malformed)?;
        let expected = match alg {
            SigAlg::Ed25519 => SIGNATURE_ED25519_LEN,
            SigAlg::Hybrid => SIGNATURE_HYBRID_LEN,
        };
        if bytes.len() != expected {
            return Err(malformed);
        }
        let (ed25519, mldsa) = rest.split_at(ED25519_SIGNATURE_LEN);
        Ok(Signature {
            alg,
            ed25519: ed25519.try_into().expect("checked length"),
            mldsa: match alg {
                SigAlg::Ed25519 => None,
                SigAlg::Hybrid => Some(Box::new(mldsa.try_into().expect("checked length"))),
            },
        })
    }

    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SIGNATURE_HYBRID_LEN);
        bytes.extend_from_slice(&self.alg.code().to_be_bytes());
        bytes.extend_from_slice(&self.ed25519);
        if let Some(mldsa) = &self.mldsa {
            bytes.extend_from_slice(mldsa.as_slice());
        }
        bytes
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// `m = 0x02 ‖ u8(len(purpose)) ‖ purpose ‖ u16(sig_alg) ‖ key_hash ‖ body`.
pub(crate) fn message(purpose: Purpose, alg: SigAlg, key: &PublicKey, body: &[u8]) -> Vec<u8> {
    let label = purpose.label().as_bytes();
    let mut m = Vec::with_capacity(1 + 1 + label.len() + 2 + 32 + body.len());
    m.push(MESSAGE_VERSION);
    m.push(u8::try_from(label.len()).expect("labels are at most 64 bytes"));
    m.extend_from_slice(label);
    m.extend_from_slice(&alg.code().to_be_bytes());
    m.extend_from_slice(&key.key_hash());
    m.extend_from_slice(body);
    m
}

/// «`body` не длиннее 256 КиБ»: the largest signed body (the rotation
/// manifest's, by the C41 table, is exactly this long).
pub const BODY_MAX_LEN: usize = 262_144;

/// The first check of signing and verification: a longer body is
/// `encoding_length_exceeded` before the kind byte, the container or any hash.
/// `log_kind` and the self-signed account identity call it first too, since
/// they read the body before [`verify`] does.
pub(super) fn check_body_len(body: &[u8]) -> Result<(), ErrorCode> {
    if body.len() > BODY_MAX_LEN {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    Ok(())
}

pub(super) fn sign_inner(
    key: &SigningKey,
    purpose: Purpose,
    alg: SigAlg,
    body: &[u8],
    rnd: &[u8; 32],
) -> Result<Signature, ErrorCode> {
    check_body_len(body)?;
    if alg < purpose.min_alg() {
        return Err(ErrorCode::SignatureAlgorithmTooWeak);
    }
    let m = message(purpose, alg, &key.public, body);
    let ed25519 = key.ed25519.sign(&m).to_bytes();
    let mldsa = match alg {
        SigAlg::Ed25519 => None,
        SigAlg::Hybrid => {
            let signature =
                MlDsa65Scheme::sign(&key.mldsa, &m, labels::MLDSA_CONTEXT.as_bytes(), rnd);
            Some(Box::new(
                signature
                    .try_into()
                    .expect("ML-DSA-65 signatures are 3 309 bytes"),
            ))
        }
    };
    Ok(Signature {
        alg,
        ed25519,
        mldsa,
    })
}

/// «Вызывающий код назначение записи журнала не выбирает»: asked for
/// `log-entry` or `log-control`, [`sign`] and [`verify`] take the purpose from
/// the kind in the first byte of `body` (see `log_kind`), so a control entry is
/// never signed or accepted under the weaker `log-entry` minimum. [`verify`]
/// then refuses when the kind's purpose is not the one asked for.
fn log_purpose_from_kind(purpose: Purpose, body: &[u8]) -> Result<Purpose, ErrorCode> {
    match purpose {
        Purpose::LogEntry | Purpose::LogControl => {
            let kind = *body.first().ok_or(ErrorCode::EncodingTruncated)?;
            super::log_kind::purpose_for_kind(kind)
        }
        other => Ok(other),
    }
}

/// Signs `body` for `purpose`; the ML-DSA half takes 32 fresh random bytes.
/// An algorithm below the purpose's minimum is `signature_algorithm_too_weak`.
///
/// Stack: an optimized build signs within 128 KiB, an unoptimized one needs about
/// 276 KiB (stage 4 spike, gate В3). Callers sign on a Rust-owned thread: a
/// `std::thread` or tokio worker (2 MiB each), the FRB worker pool; never in a
/// `#[frb(sync)]` function on a platform thread whose stack the core does not set.
pub fn sign(
    key: &SigningKey,
    purpose: Purpose,
    alg: SigAlg,
    body: &[u8],
) -> Result<Signature, ErrorCode> {
    // Also in `sign_inner`; here so that the length comes before the kind.
    check_body_len(body)?;
    let purpose = log_purpose_from_kind(purpose, body)?;
    let mut rnd = Zeroizing::new([0u8; 32]);
    if alg == SigAlg::Hybrid {
        OsRng.fill_bytes(rnd.as_mut());
    }
    sign_inner(key, purpose, alg, body, &rnd)
}

/// `sign` with a given `rnd`: only for the vector generator and the tests.
#[cfg(any(test, feature = "vectors"))]
pub fn sign_with_rnd(
    key: &SigningKey,
    purpose: Purpose,
    alg: SigAlg,
    body: &[u8],
    rnd: &[u8; 32],
) -> Result<Signature, ErrorCode> {
    sign_inner(key, purpose, alg, body, rnd)
}

/// The signed message of `body`, for the vector generator.
#[cfg(feature = "vectors")]
pub fn signed_message(purpose: Purpose, alg: SigAlg, key: &PublicKey, body: &[u8]) -> Vec<u8> {
    message(purpose, alg, key, body)
}

/// Verifies `signature` over `body` for `purpose` with `key`, in the order of
/// document 1: body length, container, algorithm against the purpose table,
/// then both halves. Asked for `log-entry` or `log-control`, the purpose is the
/// kind's; if it is not the one asked for, after the algorithm check, the
/// answer is `signature_invalid`, as for a signature of another purpose.
pub fn verify(
    key: &PublicKey,
    purpose: Purpose,
    body: &[u8],
    signature: &[u8],
) -> Result<(), ErrorCode> {
    check_body_len(body)?;
    let asked = purpose;
    let purpose = log_purpose_from_kind(purpose, body)?;
    let signature = Signature::from_bytes(signature)?;
    if signature.alg < purpose.min_alg() {
        return Err(ErrorCode::SignatureAlgorithmTooWeak);
    }
    if purpose != asked {
        return Err(ErrorCode::SignatureInvalid);
    }
    let m = message(purpose, signature.alg, key, body);
    let ed25519 = ed25519_dalek::Signature::from_bytes(&signature.ed25519);
    let ed25519_ok = key.ed25519.verify_strict(&m, &ed25519).is_ok();
    let mldsa_ok = match &signature.mldsa {
        Some(mldsa) => MlDsa65Scheme::verify(
            &key.mldsa,
            &m,
            labels::MLDSA_CONTEXT.as_bytes(),
            mldsa.as_slice(),
        ),
        None => true,
    };
    // Both halves are always computed; the error does not name the failing one.
    if ed25519_ok & mldsa_ok {
        Ok(())
    } else {
        Err(ErrorCode::SignatureInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_over_256_kib_is_refused_before_the_signature() {
        let key = SigningKey::from_seed(&[3; 32]);
        let purpose = Purpose::AccountIdentity;
        let at_limit = vec![7u8; BODY_MAX_LEN];
        let over = vec![7u8; BODY_MAX_LEN + 1];
        let signature = sign(&key, purpose, SigAlg::Hybrid, &at_limit)
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), purpose, &at_limit, &signature),
            Ok(())
        );
        // A well-formed signature that does not fit: the length decides first.
        assert_eq!(
            verify(&key.public_key(), purpose, &over, &signature),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        // Even before the container and the log kind.
        assert_eq!(
            verify(&key.public_key(), Purpose::LogEntry, &over, &[]),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        assert_eq!(
            sign(&key, purpose, SigAlg::Hybrid, &over).err(),
            Some(ErrorCode::EncodingLengthExceeded)
        );
        assert_eq!(
            sign_inner(&key, purpose, SigAlg::Hybrid, &over, &[0; 32]).err(),
            Some(ErrorCode::EncodingLengthExceeded)
        );
    }

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_seed(&[byte; 32])
    }

    #[test]
    fn message_layout() {
        let key = key(1);
        let public = key.public_key();
        let m = message(Purpose::DeviceCertificate, SigAlg::Hybrid, &public, &[0xAA]);
        // The label is 32 bytes long, so its length byte is 0x20.
        assert_eq!(labels::SIG_DEVICE_CERTIFICATE.len(), 32);
        let mut expected = vec![0x02, 0x20];
        expected.extend_from_slice(labels::SIG_DEVICE_CERTIFICATE.as_bytes());
        expected.extend_from_slice(&[0x00, 0x02]);
        expected.extend_from_slice(&public.key_hash());
        expected.push(0xAA);
        assert_eq!(m, expected);
        assert_eq!(
            public.key_hash(),
            kdf::h(labels::HASH_PUBLIC_KEY, &public.to_bytes())
        );
    }

    #[test]
    fn sizes_are_the_documents() {
        assert_eq!(
            (PUBLIC_KEY_LEN, SIGNATURE_ED25519_LEN, SIGNATURE_HYBRID_LEN),
            (1986, 66, 3375)
        );
        let key = key(2);
        let public = key.public_key();
        assert_eq!(
            PublicKey::from_bytes(&public.to_bytes()),
            Ok(public.clone())
        );
        let signature = sign(&key, Purpose::Checkpoint, SigAlg::Hybrid, b"body").unwrap();
        assert_eq!(signature.to_bytes().len(), 3375);
        assert_eq!(Signature::from_bytes(&signature.to_bytes()), Ok(signature));
        let signature = sign(&key, Purpose::LogEntry, SigAlg::Ed25519, b"body").unwrap();
        assert_eq!(signature.to_bytes().len(), 66);
    }

    #[test]
    fn hybrid_roundtrip_for_every_purpose() {
        let key = key(3);
        let public = key.public_key();
        for purpose in Purpose::ALL {
            // A log body's kind must name the purpose: 0x80 is a control kind.
            let (body, other): (&[u8], &[u8]) = if *purpose == Purpose::LogControl {
                (b"\x80body", b"\x80other")
            } else {
                (b"body", b"other")
            };
            let signature = sign(&key, *purpose, SigAlg::Hybrid, body).unwrap();
            assert_eq!(
                verify(&public, *purpose, body, &signature.to_bytes()),
                Ok(()),
                "{purpose:?}"
            );
            assert_eq!(
                verify(&public, *purpose, other, &signature.to_bytes()),
                Err(ErrorCode::SignatureInvalid),
                "{purpose:?}"
            );
        }
    }

    #[test]
    fn ed25519_only_allowed_only_for_log_entry() {
        let key = key(4);
        let public = key.public_key();
        for purpose in Purpose::ALL {
            // A log purpose follows the kind byte: a control kind for log-control.
            let body: &[u8] = if *purpose == Purpose::LogControl {
                &[0x80, 1]
            } else {
                b"body"
            };
            let result = sign(&key, *purpose, SigAlg::Ed25519, body);
            if *purpose == Purpose::LogEntry {
                let signature = result.unwrap();
                assert_eq!(
                    verify(&public, *purpose, body, &signature.to_bytes()),
                    Ok(())
                );
            } else {
                assert_eq!(
                    result.err(),
                    Some(ErrorCode::SignatureAlgorithmTooWeak),
                    "{purpose:?}"
                );
            }
        }
    }

    #[test]
    fn cut_mldsa_half_is_malformed() {
        let key = key(5);
        let bytes = sign(&key, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(
                &key.public_key(),
                Purpose::Checkpoint,
                b"body",
                &bytes[..66]
            ),
            Err(ErrorCode::SignatureMalformed)
        );
        for len in [0, 1, 2, 65, 67, 3374, 3376] {
            let mut cut = bytes.clone();
            cut.resize(len, 0);
            assert_eq!(
                Signature::from_bytes(&cut).err(),
                Some(ErrorCode::SignatureMalformed),
                "{len}"
            );
        }
        for code in [0x0000u16, 0x0003, 0xFFFF] {
            let mut renumbered = bytes.clone();
            renumbered[..2].copy_from_slice(&code.to_be_bytes());
            assert_eq!(
                Signature::from_bytes(&renumbered).err(),
                Some(ErrorCode::SignatureMalformed)
            );
        }
    }

    #[test]
    fn downgrade_is_rejected_before_verification() {
        let key = key(6);
        let public = key.public_key();
        // A valid Ed25519-only signature of the membership manifest's message.
        let m = message(
            Purpose::MembershipManifest,
            SigAlg::Ed25519,
            &public,
            b"body",
        );
        let mut bytes = SigAlg::Ed25519.code().to_be_bytes().to_vec();
        bytes.extend_from_slice(&key.ed25519.sign(&m).to_bytes());
        assert_eq!(
            verify(&public, Purpose::MembershipManifest, b"body", &bytes),
            Err(ErrorCode::SignatureAlgorithmTooWeak)
        );
        // The hybrid cut to its Ed25519 half and renumbered 0x0001 is refused the same way.
        let hybrid = sign(&key, Purpose::MembershipManifest, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        let mut cut = hybrid[..66].to_vec();
        cut[..2].copy_from_slice(&SigAlg::Ed25519.code().to_be_bytes());
        assert_eq!(
            verify(&public, Purpose::MembershipManifest, b"body", &cut),
            Err(ErrorCode::SignatureAlgorithmTooWeak)
        );
    }

    #[test]
    fn hybrid_cut_to_ed25519_fails_where_ed25519_is_allowed() {
        // m carries the algorithm: the Ed25519 half of a hybrid signature, renumbered
        // 0x0001, does not verify even for the log entry, which allows 0x0001.
        let key = key(14);
        let hybrid = sign(&key, Purpose::LogEntry, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), Purpose::LogEntry, b"body", &hybrid),
            Ok(())
        );
        let mut cut = hybrid[..66].to_vec();
        cut[..2].copy_from_slice(&SigAlg::Ed25519.code().to_be_bytes());
        assert_eq!(
            verify(&key.public_key(), Purpose::LogEntry, b"body", &cut),
            Err(ErrorCode::SignatureInvalid)
        );
    }

    #[test]
    fn wrong_purpose_fails() {
        let key = key(7);
        let signature = sign(&key, Purpose::InviteGrant, SigAlg::Hybrid, b"body").unwrap();
        assert_eq!(
            verify(
                &key.public_key(),
                Purpose::MembershipManifest,
                b"body",
                &signature.to_bytes()
            ),
            Err(ErrorCode::SignatureInvalid)
        );
    }

    #[test]
    fn halves_from_different_keys_fail() {
        let (a, b) = (key(8), key(9));
        let from_a = sign(&a, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        let from_b = sign(&b, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        let mut mixed = from_a[..66].to_vec();
        mixed.extend_from_slice(&from_b[66..]);
        assert_eq!(
            verify(&a.public_key(), Purpose::Checkpoint, b"body", &mixed),
            Err(ErrorCode::SignatureInvalid)
        );
        assert_eq!(
            verify(&b.public_key(), Purpose::Checkpoint, b"body", &mixed),
            Err(ErrorCode::SignatureInvalid)
        );
    }

    #[test]
    fn bit_flip_in_each_half_fails() {
        let key = key(10);
        let public = key.public_key();
        let bytes = sign(&key, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        // One position in the Ed25519 half (R and S) and several in the ML-DSA half
        // (c̃, z, the hint); every one gives the same error.
        for position in [2, 40, 65, 66, 100, 2000, 3374] {
            let mut flipped = bytes.clone();
            flipped[position] ^= 0x01;
            assert_eq!(
                verify(&public, Purpose::Checkpoint, b"body", &flipped),
                Err(ErrorCode::SignatureInvalid),
                "{position}"
            );
        }
    }

    /// An Ed25519 signature with the identity as R: `verify` accepts it,
    /// `verify_strict` refuses its small-order R.
    fn small_order_r_signature(seed: &[u8; 32], public: &PublicKey, m: &[u8]) -> [u8; 64] {
        use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
        use curve25519_dalek::scalar::Scalar;
        use sha2::{Digest, Sha512};

        let ed_seed = kdf::derive(seed, labels::SIG_ED25519_SEED, b"");
        let expanded = Sha512::digest(ed_seed.as_slice());
        let mut a = [0u8; 32];
        a.copy_from_slice(&expanded[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let a = Scalar::from_bytes_mod_order(a);
        let public_a = &public.to_bytes()[2..34];
        assert_eq!(
            (ED25519_BASEPOINT_POINT * a).compress().as_bytes(),
            public_a
        );
        let mut r = [0u8; 32];
        r[0] = 1;
        let mut hasher = Sha512::new();
        hasher.update(r);
        hasher.update(public_a);
        hasher.update(m);
        let k: [u8; 64] = hasher.finalize().into();
        let s = Scalar::from_bytes_mod_order_wide(&k) * a;
        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&r);
        signature[32..].copy_from_slice(s.as_bytes());
        signature
    }

    #[test]
    fn non_strict_ed25519_signature_fails() {
        use ed25519_dalek::Verifier as _;
        let seed = [11u8; 32];
        let key = SigningKey::from_seed(&seed);
        let public = key.public_key();
        let m = message(Purpose::Checkpoint, SigAlg::Hybrid, &public, b"body");
        let weak = small_order_r_signature(&seed, &public, &m);
        let weak_signature = ed25519_dalek::Signature::from_bytes(&weak);
        assert!(
            public.ed25519.verify(&m, &weak_signature).is_ok(),
            "verify accepts it"
        );
        assert!(
            public.ed25519.verify_strict(&m, &weak_signature).is_err(),
            "verify_strict refuses it"
        );
        let mut bytes = sign(&key, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        bytes[2..66].copy_from_slice(&weak);
        assert_eq!(
            verify(&public, Purpose::Checkpoint, b"body", &bytes),
            Err(ErrorCode::SignatureInvalid)
        );
    }

    #[test]
    fn hedged_signatures_differ() {
        let key = key(12);
        let public = key.public_key();
        let first = sign(&key, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        let second = sign(&key, Purpose::Checkpoint, SigAlg::Hybrid, b"body")
            .unwrap()
            .to_bytes();
        assert_eq!(first[..66], second[..66], "Ed25519 is deterministic");
        assert_ne!(first[66..], second[66..], "ML-DSA is hedged");
        for bytes in [first, second] {
            assert_eq!(
                verify(&public, Purpose::Checkpoint, b"body", &bytes),
                Ok(())
            );
        }
    }

    #[test]
    fn signing_key_has_no_debug_bytes() {
        let seed = [0x5Au8; 32];
        let key = SigningKey::from_seed(&seed);
        let text = format!("{key:?}");
        for secret in [
            hex::encode(seed),
            hex::encode(*kdf::derive(&seed, labels::SIG_ED25519_SEED, b"")),
            hex::encode(*kdf::derive(&seed, labels::SIG_MLDSA65_SEED, b"")),
        ] {
            assert!(!text.contains(&secret[..16]), "{text}");
        }
        assert!(
            text.contains(&hex::encode(key.public_key().key_hash())),
            "{text}"
        );
    }

    #[test]
    fn public_key_parse_refuses_bad_forms() {
        let bytes = key(13).public_key().to_bytes();
        for len in [0, 2, 34, 1985, 1987] {
            let mut cut = bytes.to_vec();
            cut.resize(len, 0);
            assert_eq!(
                PublicKey::from_bytes(&cut).err(),
                Some(ErrorCode::PublicKeyInvalid),
                "{len}"
            );
        }
        for code in [0x0000u16, 0x0001, 0x0003] {
            let mut renumbered = bytes;
            renumbered[..2].copy_from_slice(&code.to_be_bytes());
            assert_eq!(
                PublicKey::from_bytes(&renumbered).err(),
                Some(ErrorCode::PublicKeyInvalid)
            );
        }
        // The identity point is a valid encoding but of small order.
        let mut weak = bytes;
        weak[2..34].copy_from_slice(&{
            let mut identity = [0u8; 32];
            identity[0] = 1;
            identity
        });
        assert_eq!(
            PublicKey::from_bytes(&weak).err(),
            Some(ErrorCode::PublicKeyInvalid)
        );
    }
}
