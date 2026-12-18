//! The account keys under the master key MK (document 1, «Дерево»). MK is 32
//! random bytes; every account key is a `derive` of it, and the device keys
//! are not.

use zeroize::Zeroizing;

use super::error::ErrorCode;
use super::identity::AccountIdentity;
use super::kdf::derive;
use super::kem::KemSecretKey;
use super::sig::SigningKey;
use crate::labels;

/// The account's signing key and the recovery KEM key, both from MK.
pub struct AccountKeys {
    pub signing: SigningKey,
    pub recovery_kem: KemSecretKey,
}

impl AccountKeys {
    pub fn from_master_key(mk: &[u8; 32]) -> AccountKeys {
        AccountKeys {
            signing: SigningKey::from_seed(&derive(mk, labels::ACCOUNT_SIGNING_SEED, b"")),
            recovery_kem: KemSecretKey::from_seed(&derive(
                mk,
                labels::ACCOUNT_RECOVERY_KEM_SEED,
                b"",
            )),
        }
    }
}

/// `settings_key = derive(MK, settings-key, "")` (document 2).
pub fn settings_key(mk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive(mk, labels::ACCOUNT_SETTINGS_KEY, b"")
}

/// `trust_export_key = derive(MK, trust-export-key, "")` (document 3).
pub fn trust_export_key(mk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive(mk, labels::ACCOUNT_TRUST_EXPORT_KEY, b"")
}

/// After unwrapping MK the client derives the account keys and compares them
/// with the identity the server gave: a server cannot pair a real MK with a
/// foreign identity. Only the keys are compared; clients call
/// `master_key_wrap::unwrap_for_identity`, which also binds scope, hash and
/// generation of the same identity.
pub fn check_identity_matches(mk: &[u8; 32], identity: &AccountIdentity) -> Result<(), ErrorCode> {
    let keys = AccountKeys::from_master_key(mk);
    if keys.signing.public_key() != identity.sig_public_key
        || keys.recovery_kem.public_key() != identity.recovery_kem_public_key
    {
        return Err(ErrorCode::IdentityKeyMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::kdf;
    use crate::v2::tlv::Tlv;

    fn identity_of(mk: &[u8; 32]) -> AccountIdentity {
        let keys = AccountKeys::from_master_key(mk);
        AccountIdentity {
            service_scope: "https://api.kamori.app".into(),
            identity_generation: 1,
            sig_public_key: keys.signing.public_key(),
            recovery_kem_public_key: keys.recovery_kem.public_key(),
            ext: Tlv::default(),
        }
    }

    #[test]
    fn account_keys_follow_the_tree() {
        let mk = [5; 32];
        let keys = AccountKeys::from_master_key(&mk);
        let seed = kdf::derive(&mk, labels::ACCOUNT_SIGNING_SEED, b"");
        assert_eq!(
            keys.signing.public_key(),
            SigningKey::from_seed(&seed).public_key()
        );
        let kem_seed = kdf::derive(&mk, labels::ACCOUNT_RECOVERY_KEM_SEED, b"");
        assert_eq!(
            keys.recovery_kem.public_key(),
            KemSecretKey::from_seed(&kem_seed).public_key()
        );
        assert_eq!(
            *settings_key(&mk),
            *kdf::derive(&mk, labels::ACCOUNT_SETTINGS_KEY, b"")
        );
        assert_eq!(
            *trust_export_key(&mk),
            *kdf::derive(&mk, labels::ACCOUNT_TRUST_EXPORT_KEY, b"")
        );
        assert_ne!(*settings_key(&mk), *trust_export_key(&mk));
    }

    #[test]
    fn identity_from_own_master_key_matches() {
        assert_eq!(
            check_identity_matches(&[5; 32], &identity_of(&[5; 32])),
            Ok(())
        );
    }

    #[test]
    fn identity_from_other_master_key_is_mismatch() {
        assert_eq!(
            check_identity_matches(&[5; 32], &identity_of(&[6; 32])),
            Err(ErrorCode::IdentityKeyMismatch)
        );
        // Only one of the two keys foreign is a mismatch too.
        let mut half = identity_of(&[5; 32]);
        half.recovery_kem_public_key = AccountKeys::from_master_key(&[6; 32])
            .recovery_kem
            .public_key();
        assert_eq!(
            check_identity_matches(&[5; 32], &half),
            Err(ErrorCode::IdentityKeyMismatch)
        );
        let mut half = identity_of(&[5; 32]);
        half.sig_public_key = AccountKeys::from_master_key(&[6; 32]).signing.public_key();
        assert_eq!(
            check_identity_matches(&[5; 32], &half),
            Err(ErrorCode::IdentityKeyMismatch)
        );
    }
}
