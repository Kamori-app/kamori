//! The master key wrapped under the OPAQUE `export_key` (document 1, «Упаковка
//! мастер-ключа под OPAQUE»):
//!
//! ```text
//! wrap_key   = derive(export_key, OPAQUE_MASTER_KEY_WRAP_KEY, "")
//! wrapped_mk = 0x02 ‖ nonce (24) ‖ ct (48)                                = 73 B
//! aad        = 0x02 ‖ u8(len) ‖ AEAD_MASTER_KEY_WRAP
//!            ‖ u16(len) ‖ service_scope ‖ account_identity_hash ‖ u32(identity_generation)
//! ```

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::account;
use super::error::ErrorCode;
use super::identity::AccountIdentity;
use super::identity::check_scope;
use super::kdf::derive;
use crate::labels;

const VERSION: u8 = 0x02;
const NONCE_LEN: usize = 24;
pub const WRAPPED_LEN: usize = 1 + NONCE_LEN + 32 + 16;
/// The shortest `export_key` accepted, as in the stage 3 wrap.
pub const EXPORT_KEY_MIN_LEN: usize = 32;

fn wrap_key(export_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    if export_key.len() < EXPORT_KEY_MIN_LEN {
        return Err(ErrorCode::ExportKeyTooShort);
    }
    Ok(derive(export_key, labels::OPAQUE_MASTER_KEY_WRAP_KEY, b""))
}

fn aad(
    scope: &str,
    account_identity_hash: &[u8; 32],
    identity_generation: u32,
) -> Result<Vec<u8>, ErrorCode> {
    check_scope(scope.as_bytes())?;
    let label = labels::AEAD_MASTER_KEY_WRAP.as_bytes();
    let mut aad = vec![
        VERSION,
        u8::try_from(label.len()).expect("labels are short"),
    ];
    aad.extend_from_slice(label);
    aad.extend_from_slice(&u16::try_from(scope.len()).expect("checked").to_be_bytes());
    aad.extend_from_slice(scope.as_bytes());
    aad.extend_from_slice(account_identity_hash);
    aad.extend_from_slice(&identity_generation.to_be_bytes());
    Ok(aad)
}

fn seal(
    export_key: &[u8],
    mk: &[u8; 32],
    scope: &str,
    account_identity_hash: &[u8; 32],
    identity_generation: u32,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; WRAPPED_LEN], ErrorCode> {
    let key = wrap_key(export_key)?;
    let aad = aad(scope, account_identity_hash, identity_generation)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).expect("32-byte key");
    let ct = cipher
        .encrypt(&XNonce::from(*nonce), Payload { msg: mk, aad: &aad })
        .expect("XChaCha20-Poly1305 seals 32 bytes");
    let mut wrapped = [0; WRAPPED_LEN];
    wrapped[0] = VERSION;
    wrapped[1..1 + NONCE_LEN].copy_from_slice(nonce);
    wrapped[1 + NONCE_LEN..].copy_from_slice(&ct);
    Ok(wrapped)
}

/// Wraps MK under `export_key` with a fresh random nonce.
pub fn wrap(
    export_key: &[u8],
    mk: &[u8; 32],
    scope: &str,
    account_identity_hash: &[u8; 32],
    identity_generation: u32,
) -> Result<[u8; WRAPPED_LEN], ErrorCode> {
    let mut nonce = [0; NONCE_LEN];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    seal(
        export_key,
        mk,
        scope,
        account_identity_hash,
        identity_generation,
        &nonce,
    )
}

/// `wrap` with the nonce given (vectors).
#[cfg(feature = "vectors")]
pub fn wrap_with_nonce(
    export_key: &[u8],
    mk: &[u8; 32],
    scope: &str,
    account_identity_hash: &[u8; 32],
    identity_generation: u32,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; WRAPPED_LEN], ErrorCode> {
    seal(
        export_key,
        mk,
        scope,
        account_identity_hash,
        identity_generation,
        nonce,
    )
}

/// Unwraps MK. The caller then derives the account keys and compares them with
/// the identity (`account::check_identity_matches`).
pub fn unwrap(
    export_key: &[u8],
    wrapped: &[u8],
    scope: &str,
    account_identity_hash: &[u8; 32],
    identity_generation: u32,
) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    let key = wrap_key(export_key)?;
    let aad = aad(scope, account_identity_hash, identity_generation)?;
    if wrapped.len() != WRAPPED_LEN || wrapped[0] != VERSION {
        return Err(ErrorCode::MasterKeyWrapMalformed);
    }
    let nonce = XNonce::try_from(&wrapped[1..1 + NONCE_LEN]).expect("24 bytes");
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).expect("32-byte key");
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &wrapped[1 + NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| ErrorCode::MasterKeyWrapOpenFailed)?,
    );
    let mut mk = Zeroizing::new([0; 32]);
    mk.copy_from_slice(&plaintext);
    Ok(mk)
}

/// Wraps MK for `identity`: scope, hash and generation all come from it, and
/// its scope must be the build's.
pub fn wrap_for_identity(
    export_key: &[u8],
    mk: &[u8; 32],
    expected_scope: &str,
    identity: &AccountIdentity,
) -> Result<[u8; WRAPPED_LEN], ErrorCode> {
    if identity.service_scope != expected_scope {
        return Err(ErrorCode::ServiceScopeMismatch);
    }
    wrap(
        export_key,
        mk,
        expected_scope,
        &identity.hash(),
        identity.identity_generation,
    )
}

/// Unwraps MK for `identity` and checks that the identity's keys are MK's.
/// Scope, hash and generation of the AAD come from the same identity that is
/// checked, so a server cannot pair a real wrap with another generation of the
/// identity or with an identity of another scope. Clients use this, not
/// `unwrap` and `check_identity_matches` separately.
pub fn unwrap_for_identity(
    export_key: &[u8],
    wrapped: &[u8],
    expected_scope: &str,
    identity: &AccountIdentity,
) -> Result<Zeroizing<[u8; 32]>, ErrorCode> {
    if identity.service_scope != expected_scope {
        return Err(ErrorCode::ServiceScopeMismatch);
    }
    let mk = unwrap(
        export_key,
        wrapped,
        expected_scope,
        &identity.hash(),
        identity.identity_generation,
    )?;
    account::check_identity_matches(&mk, identity)?;
    Ok(mk)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = "https://api.kamori.app";
    const EXPORT: [u8; 64] = [7; 64];
    const MK: [u8; 32] = [3; 32];
    const HASH: [u8; 32] = [9; 32];

    fn wrapped() -> [u8; WRAPPED_LEN] {
        wrap(&EXPORT, &MK, SCOPE, &HASH, 1).unwrap()
    }

    #[test]
    fn wrapped_is_73_bytes() {
        let w = wrapped();
        assert_eq!(w[0], 0x02);
        // A fresh nonce each time.
        assert_ne!(w, wrapped());
    }

    #[test]
    fn roundtrip() {
        assert_eq!(*unwrap(&EXPORT, &wrapped(), SCOPE, &HASH, 1).unwrap(), MK);
        // OPAQUE export keys are 64 bytes; exactly 32 is enough.
        let w = wrap(&[7; 32], &MK, SCOPE, &HASH, 1).unwrap();
        assert_eq!(*unwrap(&[7; 32], &w, SCOPE, &HASH, 1).unwrap(), MK);
    }

    #[test]
    fn foreign_export_key_fails() {
        assert_eq!(
            unwrap(&[8; 64], &wrapped(), SCOPE, &HASH, 1),
            Err(ErrorCode::MasterKeyWrapOpenFailed)
        );
        // A prefix of the right key is another key.
        assert_eq!(
            unwrap(&EXPORT[..63], &wrapped(), SCOPE, &HASH, 1),
            Err(ErrorCode::MasterKeyWrapOpenFailed)
        );
    }

    #[test]
    fn changed_identity_hash_or_generation_or_scope_fails() {
        let w = wrapped();
        let failed = Err(ErrorCode::MasterKeyWrapOpenFailed);
        assert_eq!(unwrap(&EXPORT, &w, SCOPE, &[8; 32], 1), failed);
        assert_eq!(unwrap(&EXPORT, &w, SCOPE, &HASH, 2), failed);
        assert_eq!(
            unwrap(&EXPORT, &w, "https://api.kamori.dev", &HASH, 1),
            failed
        );
        assert_eq!(
            unwrap(&EXPORT, &w, "https://api.kamori.ap", &HASH, 1),
            failed
        );
    }

    #[test]
    fn tampered_bytes_fail() {
        let w = wrapped();
        for i in 1..WRAPPED_LEN {
            let mut t = w;
            t[i] ^= 1;
            assert_eq!(
                unwrap(&EXPORT, &t, SCOPE, &HASH, 1),
                Err(ErrorCode::MasterKeyWrapOpenFailed),
                "{i}"
            );
        }
        let mut version = w;
        version[0] = 0x01;
        assert_eq!(
            unwrap(&EXPORT, &version, SCOPE, &HASH, 1),
            Err(ErrorCode::MasterKeyWrapMalformed)
        );
    }

    #[test]
    fn length_other_than_73_rejected() {
        let mut longer = wrapped().to_vec();
        longer.push(0);
        assert_eq!(
            unwrap(&EXPORT, &longer, SCOPE, &HASH, 1),
            Err(ErrorCode::MasterKeyWrapMalformed)
        );
    }

    #[test]
    fn every_cut_is_malformed() {
        // Review Focus 3.
        let w = wrapped();
        for len in 0..WRAPPED_LEN {
            assert_eq!(
                unwrap(&EXPORT, &w[..len], SCOPE, &HASH, 1),
                Err(ErrorCode::MasterKeyWrapMalformed),
                "{len}"
            );
        }
    }

    #[test]
    fn export_key_shorter_than_32_rejected() {
        assert_eq!(
            wrap(&[7; 31], &MK, SCOPE, &HASH, 1),
            Err(ErrorCode::ExportKeyTooShort)
        );
        assert_eq!(
            unwrap(&[7; 31], &wrapped(), SCOPE, &HASH, 1),
            Err(ErrorCode::ExportKeyTooShort)
        );
        assert_eq!(
            wrap(&[], &MK, SCOPE, &HASH, 1),
            Err(ErrorCode::ExportKeyTooShort)
        );
    }

    #[test]
    fn malformed_scope_rejected() {
        for scope in [
            "",
            "https://api.kamori.app/",
            "https://API.kamori.app",
            "a b",
        ] {
            assert_eq!(
                wrap(&EXPORT, &MK, scope, &HASH, 1),
                Err(ErrorCode::EncodingNonCanonical),
                "{scope:?}"
            );
            assert_eq!(
                unwrap(&EXPORT, &wrapped(), scope, &HASH, 1),
                Err(ErrorCode::EncodingNonCanonical),
                "{scope:?}"
            );
        }
        let long = "a".repeat(256);
        assert_eq!(
            wrap(&EXPORT, &MK, &long, &HASH, 1),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        assert!(wrap(&EXPORT, &MK, &"a".repeat(255), &HASH, 1).is_ok());
    }

    #[test]
    fn existing_account_keys_wrap_still_roundtrips() {
        let old = crate::account_keys::wrap(&EXPORT, &MK).unwrap();
        assert_eq!(crate::account_keys::unwrap(&EXPORT, &old).unwrap(), MK);
        // The two formats do not open each other.
        assert!(crate::account_keys::unwrap(&EXPORT, &wrapped()).is_err());
        assert_eq!(
            unwrap(&EXPORT, &old, SCOPE, &HASH, 1),
            Err(ErrorCode::MasterKeyWrapMalformed)
        );
    }

    fn identity(mk: &[u8; 32], scope: &str, generation: u32) -> AccountIdentity {
        let keys = account::AccountKeys::from_master_key(mk);
        AccountIdentity {
            service_scope: scope.into(),
            identity_generation: generation,
            sig_public_key: keys.signing.public_key(),
            recovery_kem_public_key: keys.recovery_kem.public_key(),
            ext: Default::default(),
        }
    }

    #[test]
    fn unwrap_for_identity_binds_the_checked_identity() {
        let current = identity(&MK, SCOPE, 2);
        let w = wrap_for_identity(&EXPORT, &MK, SCOPE, &current).unwrap();
        assert_eq!(
            *unwrap_for_identity(&EXPORT, &w, SCOPE, &current).unwrap(),
            MK
        );
        // An older generation of the same identity: same keys, other AAD.
        let stale = identity(&MK, SCOPE, 1);
        assert_eq!(
            unwrap_for_identity(&EXPORT, &w, SCOPE, &stale),
            Err(ErrorCode::MasterKeyWrapOpenFailed)
        );
        // The same identity with another ext has another hash.
        let mut other_ext = current.clone();
        other_ext.ext.set(0x0100, vec![1]);
        assert_eq!(
            unwrap_for_identity(&EXPORT, &w, SCOPE, &other_ext),
            Err(ErrorCode::MasterKeyWrapOpenFailed)
        );
        // An identity of another scope, and a build of another scope.
        let foreign = identity(&MK, "https://api.kamori.dev", 2);
        assert_eq!(
            unwrap_for_identity(&EXPORT, &w, SCOPE, &foreign),
            Err(ErrorCode::ServiceScopeMismatch)
        );
        assert_eq!(
            wrap_for_identity(&EXPORT, &MK, SCOPE, &foreign),
            Err(ErrorCode::ServiceScopeMismatch)
        );
        // A wrap made for an identity whose keys are not MK's.
        let impostor = identity(&[4; 32], SCOPE, 2);
        let w = wrap_for_identity(&EXPORT, &MK, SCOPE, &impostor).unwrap();
        assert_eq!(
            unwrap_for_identity(&EXPORT, &w, SCOPE, &impostor),
            Err(ErrorCode::IdentityKeyMismatch)
        );
    }
}
