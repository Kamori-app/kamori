//! The X-Wing public key of `kem_suite` 0x0001 (document 1, «HPKE и X-Wing»):
//! 1 216 bytes, ML-KEM-768 encapsulation key and X25519 key. Parsing validates
//! the ML-KEM half (FIPS 203 modulus check) through `hpke`.

use std::fmt;

use hpke::{Deserializable, Kem as _, Serializable, kem::XWingRejectNonContrib};

use super::error::ErrorCode;

/// The only `kem_suite` of version 2: HPKE with X-Wing, HKDF-SHA256 and
/// ChaCha20-Poly1305.
pub const KEM_SUITE_XWING: u16 = 0x0001;
pub const KEM_PUBLIC_KEY_LEN: usize = 1216;

pub(crate) type XWingPublicKey = <XWingRejectNonContrib as hpke::Kem>::PublicKey;

#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey(XWingPublicKey);

impl KemPublicKey {
    /// Exactly 1 216 bytes whose ML-KEM encapsulation key passes validation;
    /// anything else is `public_key_invalid`.
    pub fn from_bytes(bytes: &[u8]) -> Result<KemPublicKey, ErrorCode> {
        if bytes.len() != KEM_PUBLIC_KEY_LEN {
            return Err(ErrorCode::PublicKeyInvalid);
        }
        XWingPublicKey::from_bytes(bytes)
            .map(KemPublicKey)
            .map_err(|_| ErrorCode::PublicKeyInvalid)
    }

    /// The public key of the private key that is the 32-byte seed itself
    /// (`PrivateKeyRejectNonContrib::from_bytes(seed)`, then `sk_to_pk`).
    pub fn from_private_seed(seed: &[u8; 32]) -> KemPublicKey {
        let private = <XWingRejectNonContrib as hpke::Kem>::PrivateKey::from_bytes(seed)
            .expect("every 32-byte seed is an X-Wing private key");
        KemPublicKey(XWingRejectNonContrib::sk_to_pk(&private))
    }

    pub(crate) fn inner(&self) -> &XWingPublicKey {
        &self.0
    }

    pub(crate) fn from_inner(key: XWingPublicKey) -> KemPublicKey {
        KemPublicKey(key)
    }

    pub fn to_bytes(&self) -> [u8; KEM_PUBLIC_KEY_LEN] {
        self.0.to_bytes().into()
    }
}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KemPublicKey")
            .field(&hex::encode(&self.to_bytes()[..8]))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_bad_lengths() {
        let key = KemPublicKey::from_private_seed(&[7; 32]);
        assert_eq!(KemPublicKey::from_bytes(&key.to_bytes()), Ok(key.clone()));
        let bytes = key.to_bytes();
        for len in [0, 1215, 1217] {
            let mut cut = bytes.to_vec();
            cut.resize(len, 0);
            assert_eq!(
                KemPublicKey::from_bytes(&cut),
                Err(ErrorCode::PublicKeyInvalid),
                "{len}"
            );
        }
    }

    #[test]
    fn invalid_mlkem_encapsulation_key_rejected() {
        // The first coefficient set to 0xFFF, above q = 3 329.
        let mut bytes = KemPublicKey::from_private_seed(&[7; 32]).to_bytes();
        bytes[0] = 0xFF;
        bytes[1] |= 0x0F;
        assert_eq!(
            KemPublicKey::from_bytes(&bytes),
            Err(ErrorCode::PublicKeyInvalid)
        );
    }
}
