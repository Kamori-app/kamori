//! HPKE (RFC 9180) with X-Wing, HKDF-SHA256 and ChaCha20-Poly1305 — `kem_suite`
//! 0x0001 of document 1 («HPKE и X-Wing»). Two modes only: `Base` for key
//! packages and `Psk` for desktop pairing (document 3). The KEM refuses a zero
//! X25519 shared secret (`XWingRejectNonContrib`).

use std::fmt;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, PskBundle, Serializable};
use zeroize::Zeroizing;

use super::error::ErrorCode;
use super::kem_key::KemPublicKey;

type Kem = XWingRejectNonContrib;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

/// The encapsulated key of X-Wing: ML-KEM-768 ciphertext and X25519 point.
pub const ENC_LEN: usize = 1120;
/// The pre-shared key of `Psk` mode is exactly 32 bytes.
pub const PSK_LEN: usize = 32;

/// An X-Wing private key: the 32-byte seed itself.
pub struct KemSecretKey(PrivateKey);

impl KemSecretKey {
    pub fn from_seed(seed: &[u8; 32]) -> KemSecretKey {
        KemSecretKey(
            PrivateKey::from_bytes(seed).expect("every 32-byte seed is an X-Wing private key"),
        )
    }

    pub fn public_key(&self) -> KemPublicKey {
        KemPublicKey::from_inner(Kem::sk_to_pk(&self.0))
    }
}

impl fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KemSecretKey(..)")
    }
}

fn encapped(enc: &[u8]) -> Result<EncappedKey, ErrorCode> {
    if enc.len() != ENC_LEN {
        return Err(ErrorCode::HpkeMalformed);
    }
    EncappedKey::from_bytes(enc).map_err(|_| ErrorCode::HpkeMalformed)
}

fn psk_bundle<'a>(psk: &'a [u8; PSK_LEN], psk_id: &'a [u8]) -> Result<PskBundle<'a>, ErrorCode> {
    if psk_id.is_empty() {
        return Err(ErrorCode::PskInvalid);
    }
    PskBundle::new(psk, psk_id).map_err(|_| ErrorCode::PskInvalid)
}

/// A pre-shared key received as bytes: exactly 32, else `psk_invalid`.
pub fn psk_from_slice(bytes: &[u8]) -> Result<Zeroizing<[u8; PSK_LEN]>, ErrorCode> {
    if bytes.len() != PSK_LEN {
        return Err(ErrorCode::PskInvalid);
    }
    let mut psk = Zeroizing::new([0; PSK_LEN]);
    psk.copy_from_slice(bytes);
    Ok(psk)
}

fn seal(
    mode: &OpModeS<'_, Kem>,
    to: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
        mode,
        to.inner(),
        info,
        plaintext,
        b"",
    )
    .map_err(|_| ErrorCode::PublicKeyInvalid)?;
    Ok((enc.to_bytes().to_vec(), ct))
}

fn open(
    mode: &OpModeR<'_, Kem>,
    sk: &KemSecretKey,
    enc: &[u8],
    info: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    let enc = encapped(enc)?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(mode, &sk.0, &enc, info, ct, b"")
        .map(Zeroizing::new)
        .map_err(|_| ErrorCode::HpkeOpenFailed)
}

/// `Base` mode, one `seal`, empty AAD: `(enc, ct)`. The sender does not refuse
/// a public key whose X25519 half has small order: such a key weakens only its
/// own holder's classical half, ML-KEM-768 still protects the secret.
/// Crate-private, as `open_base`: the mode is that of the key packages alone.
pub(crate) fn seal_base(
    to: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    seal(&OpModeS::Base, to, info, plaintext)
}

pub(crate) fn open_base(
    sk: &KemSecretKey,
    enc: &[u8],
    info: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    open(&OpModeR::Base, sk, enc, info, ct)
}

/// `Psk` mode with a 32-byte key and a non-empty `psk_id`.
pub fn seal_psk(
    to: &KemPublicKey,
    info: &[u8],
    psk: &[u8; PSK_LEN],
    psk_id: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    seal(&OpModeS::Psk(psk_bundle(psk, psk_id)?), to, info, plaintext)
}

pub fn open_psk(
    sk: &KemSecretKey,
    enc: &[u8],
    info: &[u8],
    psk: &[u8; PSK_LEN],
    psk_id: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    open(&OpModeR::Psk(psk_bundle(psk, psk_id)?), sk, enc, info, ct)
}

/// A generator that hands out exactly the 64 bytes X-Wing encapsulation draws,
/// and panics if asked for more.
#[cfg(feature = "vectors")]
struct FixedRandomness {
    bytes: [u8; 64],
    used: usize,
}

#[cfg(feature = "vectors")]
impl hpke::rand_core::TryRng for FixedRandomness {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.used + dst.len();
        assert!(
            end <= self.bytes.len(),
            "HPKE drew more than the fixed 64 bytes"
        );
        dst.copy_from_slice(&self.bytes[self.used..end]);
        self.used = end;
        Ok(())
    }
}

#[cfg(feature = "vectors")]
impl hpke::rand_core::TryCryptoRng for FixedRandomness {}

#[cfg(feature = "vectors")]
fn seal_with_randomness(
    mode: &OpModeS<'_, Kem>,
    to: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; 64],
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    let mut rng = FixedRandomness {
        bytes: *randomness,
        used: 0,
    };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        mode,
        to.inner(),
        info,
        plaintext,
        b"",
        &mut rng,
    )
    .map_err(|_| ErrorCode::PublicKeyInvalid)?;
    assert_eq!(rng.used, 64, "X-Wing draws exactly 64 bytes");
    Ok((enc.to_bytes().to_vec(), ct))
}

/// `seal_base` with the 64 bytes of encapsulation randomness given (vectors).
#[cfg(feature = "vectors")]
pub(crate) fn seal_base_with_randomness(
    to: &KemPublicKey,
    info: &[u8],
    plaintext: &[u8],
    randomness: &[u8; 64],
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    seal_with_randomness(&OpModeS::Base, to, info, plaintext, randomness)
}

/// `seal_psk` with the 64 bytes of encapsulation randomness given (vectors).
#[cfg(feature = "vectors")]
pub fn seal_psk_with_randomness(
    to: &KemPublicKey,
    info: &[u8],
    psk: &[u8; PSK_LEN],
    psk_id: &[u8],
    plaintext: &[u8],
    randomness: &[u8; 64],
) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    seal_with_randomness(
        &OpModeS::Psk(psk_bundle(psk, psk_id)?),
        to,
        info,
        plaintext,
        randomness,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_roundtrip_and_sizes() {
        let sk = KemSecretKey::from_seed(&[1; 32]);
        let (enc, ct) = seal_base(&sk.public_key(), b"info", b"secret").unwrap();
        assert_eq!((enc.len(), ct.len()), (ENC_LEN, 6 + 16));
        assert_eq!(&open_base(&sk, &enc, b"info", &ct).unwrap()[..], b"secret");
        assert_eq!(
            open_base(&sk, &enc, b"other", &ct),
            Err(ErrorCode::HpkeOpenFailed)
        );
        let other = KemSecretKey::from_seed(&[2; 32]);
        assert_eq!(
            open_base(&other, &enc, b"info", &ct),
            Err(ErrorCode::HpkeOpenFailed)
        );
        assert_eq!(
            open_base(&sk, &enc[1..], b"info", &ct),
            Err(ErrorCode::HpkeMalformed)
        );
    }

    #[test]
    fn psk_empty_id_rejected() {
        let sk = KemSecretKey::from_seed(&[1; 32]);
        assert_eq!(
            seal_psk(&sk.public_key(), b"i", &[7; 32], b"", b"x"),
            Err(ErrorCode::PskInvalid)
        );
        let (enc, ct) = seal_psk(&sk.public_key(), b"i", &[7; 32], b"id", b"x").unwrap();
        assert_eq!(
            open_psk(&sk, &enc, b"i", &[7; 32], b"", &ct),
            Err(ErrorCode::PskInvalid)
        );
        assert_eq!(
            &open_psk(&sk, &enc, b"i", &[7; 32], b"id", &ct).unwrap()[..],
            b"x"
        );
        assert_eq!(
            open_psk(&sk, &enc, b"i", &[8; 32], b"id", &ct),
            Err(ErrorCode::HpkeOpenFailed)
        );
        assert_eq!(
            open_psk(&sk, &enc[1..], b"i", &[7; 32], b"id", &ct),
            Err(ErrorCode::HpkeMalformed)
        );
    }

    #[test]
    fn psk_short_slice_rejected() {
        assert_eq!(psk_from_slice(&[0; 31]), Err(ErrorCode::PskInvalid));
        assert_eq!(psk_from_slice(&[0; 33]), Err(ErrorCode::PskInvalid));
        assert_eq!(psk_from_slice(&[]), Err(ErrorCode::PskInvalid));
        assert_eq!(psk_from_slice(&[9; 32]), Ok(Zeroizing::new([9; 32])));
    }

    #[test]
    fn psk_ciphertext_does_not_open_in_base() {
        let sk = KemSecretKey::from_seed(&[1; 32]);
        let (enc, ct) = seal_psk(&sk.public_key(), b"i", &[7; 32], b"id", b"x").unwrap();
        assert_eq!(
            open_base(&sk, &enc, b"i", &ct),
            Err(ErrorCode::HpkeOpenFailed)
        );
        let (enc, ct) = seal_base(&sk.public_key(), b"i", b"x").unwrap();
        assert_eq!(
            open_psk(&sk, &enc, b"i", &[7; 32], b"id", &ct),
            Err(ErrorCode::HpkeOpenFailed)
        );
    }

    #[test]
    fn zero_x25519_shared_secret_rejected_by_the_kem() {
        // The X25519 half of `enc` set to the identity point: the accepting X-Wing
        // decapsulates it, the strict one refuses (document 1: the strict variant
        // pins the behaviour).
        let sk = KemSecretKey::from_seed(&[1; 32]);
        let (mut enc, ct) = seal_base(&sk.public_key(), b"i", b"x").unwrap();
        enc[1088..].fill(0);
        let tampered = encapped(&enc).unwrap();
        assert!(Kem::decap(&sk.0, None, &tampered).is_err());
        let lenient = <hpke::kem::XWing as hpke::Kem>::PrivateKey::from_bytes(&[1; 32]).unwrap();
        let lenient_enc = <hpke::kem::XWing as hpke::Kem>::EncappedKey::from_bytes(&enc).unwrap();
        assert!(hpke::kem::XWing::decap(&lenient, None, &lenient_enc).is_ok());
        assert_eq!(
            open_base(&sk, &enc, b"i", &ct),
            Err(ErrorCode::HpkeOpenFailed)
        );
    }

    #[cfg(feature = "vectors")]
    #[test]
    fn fixed_randomness_is_reproducible() {
        let sk = KemSecretKey::from_seed(&[1; 32]);
        let a = seal_base_with_randomness(&sk.public_key(), b"i", b"x", &[5; 64]).unwrap();
        let b = seal_base_with_randomness(&sk.public_key(), b"i", b"x", &[5; 64]).unwrap();
        assert_eq!(a, b);
        assert_eq!(&open_base(&sk, &a.0, b"i", &a.1).unwrap()[..], b"x");
    }
}
