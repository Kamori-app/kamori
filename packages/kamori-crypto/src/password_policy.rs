//! Password normalization and the strength threshold (document 1, «Порог
//! стойкости пароля»). The server never sees the password, so every client
//! runs these two functions itself:
//!
//! - `normalize` before every OPAQUE call: registration, sign-in, password
//!   change, confirmation by password and recovery by kit;
//! - `check` only where a new password is set: registration, password change
//!   and recovery by kit. Never at sign-in.

use precis_profiles::OpaqueString;
use precis_profiles::precis_core::profile::Profile;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::v2::error::ErrorCode;

/// Rule 1: at least 15 Unicode scalar values after normalization (NIST SP
/// 800-63B-4, 3.1.1.2: a password used as a single factor).
pub const MIN_CHARS: usize = 15;
/// Rule 1: at most 1 024 bytes of UTF-8, before and after normalization.
pub const MAX_BYTES: usize = 1024;
/// Rule 2: shorter user names are not looked for.
const MIN_USERNAME_CHARS: usize = 4;

/// Rule 3: the name of the service, looked for with ASCII letters folded.
const SERVICE_NAME: &str = "kamori";

/// Rule 4: 10 000 entries of 6 bytes, ascending (see the SOURCE.md beside it).
const COMMON: &[u8; 60_000] = include_bytes!("../data/common-passwords-15.bin");
const COMMON_PREFIX: usize = 6;

/// ASCII letters lower-cased; every other character as it is.
fn fold_ascii(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_ascii_lowercase())
}

/// Rule 4: the first 6 bytes of SHA-256 of the ASCII-folded password, looked up
/// by binary search.
fn is_common(normalized: &str) -> bool {
    let folded = fold_ascii(normalized);
    let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(folded.as_bytes())));
    let (entries, _) = COMMON.as_chunks::<COMMON_PREFIX>();
    let key: &[u8; COMMON_PREFIX] = digest[..COMMON_PREFIX].try_into().expect("6 bytes");
    entries.binary_search(key).is_ok()
}

/// OpaqueString (RFC 8265), NFC. An input over `MAX_BYTES` is refused before
/// any work; a string the profile forbids is `password_invalid`.
pub fn normalize(password: &str) -> Result<Zeroizing<String>, ErrorCode> {
    if password.len() > MAX_BYTES {
        return Err(ErrorCode::PasswordTooLong);
    }
    let normalized = Zeroizing::new(
        OpaqueString::new()
            .enforce(password)
            .map_err(|_| ErrorCode::PasswordInvalid)?
            .into_owned(),
    );
    // NFC can more than double a string (U+0958 is 3 bytes, its NFC 6).
    if normalized.len() > MAX_BYTES {
        return Err(ErrorCode::PasswordTooLong);
    }
    Ok(normalized)
}

/// Rules 1–4 in order; the first rule broken gives the code. `normalized` is
/// the output of `normalize`.
pub fn check(normalized: &str, username: &str) -> Result<(), ErrorCode> {
    // Over 1 024 bytes is at least 256 characters, never too short: the byte
    // bound goes first, before any copy.
    if normalized.len() > MAX_BYTES {
        return Err(ErrorCode::PasswordTooLong);
    }
    if normalized.chars().count() < MIN_CHARS {
        return Err(ErrorCode::PasswordTooShort);
    }
    if username.len() <= normalized.len()
        && username.chars().count() >= MIN_USERNAME_CHARS
        && fold_ascii(normalized).contains(fold_ascii(username).as_str())
    {
        return Err(ErrorCode::PasswordContainsUsername);
    }
    if fold_ascii(normalized).contains(SERVICE_NAME) {
        return Err(ErrorCode::PasswordContainsServiceName);
    }
    if is_common(normalized) {
        return Err(ErrorCode::PasswordTooCommon);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(password: &str, username: &str) -> Result<(), ErrorCode> {
        check(&normalize(password)?, username)
    }

    #[test]
    fn nfd_and_nfc_normalize_to_same_string() {
        let nfd = "caf\u{0065}\u{0301} au lait!";
        let nfc = "caf\u{00E9} au lait!";
        assert_ne!(nfd, nfc);
        assert_eq!(*normalize(nfd).unwrap(), *normalize(nfc).unwrap());
        assert_eq!(normalize(nfc).unwrap().as_str(), nfc);
    }

    #[test]
    fn length_counts_scalars_after_normalization() {
        // 14 characters, 15 code points before normalization.
        let fourteen = "re\u{0301}sume-timings";
        assert_eq!(fourteen.chars().count(), 15);
        assert_eq!(normalize(fourteen).unwrap().chars().count(), 14);
        assert_eq!(checked(fourteen, "bob"), Err(ErrorCode::PasswordTooShort));
        let fifteen = "re\u{0301}sume-timings!";
        assert_eq!(checked(fifteen, "bob"), Ok(()));
    }

    #[test]
    fn each_code() {
        assert_eq!(
            normalize("tab\there-is-fifteen"),
            Err(ErrorCode::PasswordInvalid)
        );
        assert_eq!(
            checked("violet-harbour", "bob"),
            Err(ErrorCode::PasswordTooShort)
        );
        assert_eq!(
            check(&"ab3$Zq".repeat(171), "bob"),
            Err(ErrorCode::PasswordTooLong)
        );
        assert_eq!(
            checked("my-alice-password", "alice"),
            Err(ErrorCode::PasswordContainsUsername)
        );
        assert_eq!(
            checked("my-Kamori-password", "bob"),
            Err(ErrorCode::PasswordContainsServiceName)
        );
        assert_eq!(
            checked("1qaz2wsx3edc4rfv", "bob"),
            Err(ErrorCode::PasswordTooCommon)
        );
        assert_eq!(
            checked("1QAZ2WSX3EDC4RFV", "bob"),
            Err(ErrorCode::PasswordTooCommon)
        );
        assert_eq!(
            checked("qazwsxedcrfvtgb", "bob"),
            Err(ErrorCode::PasswordTooCommon)
        );
        assert_eq!(checked("violet-harbour-31", "bob"), Ok(()));
    }

    #[test]
    fn rules_apply_in_order() {
        // Short and containing the user name: rule 1 first.
        assert_eq!(check("aaaa", "aaaa"), Err(ErrorCode::PasswordTooShort));
        // The user name and the service name: rule 2 first.
        assert_eq!(
            check("alice-at-kamori-1", "alice"),
            Err(ErrorCode::PasswordContainsUsername)
        );
        // A repeated service name: rule 3 (no entry of the list holds it).
        assert_eq!(
            check("kamorikamorikamori", "bob"),
            Err(ErrorCode::PasswordContainsServiceName)
        );
        // The user name and common: rule 2 first.
        assert_eq!(
            check("qazwsxedcrfvtgb", "qazwsx"),
            Err(ErrorCode::PasswordContainsUsername)
        );
    }

    #[test]
    fn no_composition_rules() {
        // NIST SP 800-63B-4 forbids composition rules: few distinct
        // characters, repeats and sequences are no rule of their own.
        assert_eq!(check("aaaaabbbbbccccc", "bob"), Ok(()));
        assert_eq!(check("k7#pq2k7#pq2k7#", "bob"), Ok(()));
        assert_eq!(check("onlylowercaseletters", "bob"), Ok(()));
        // Common ones still fall to the list.
        assert_eq!(
            check("123456789987654321", "bob"),
            Err(ErrorCode::PasswordTooCommon)
        );
    }

    #[test]
    fn username_ascii_case_folded() {
        assert_eq!(
            check("xxALICExx-1234567", "Alice"),
            Err(ErrorCode::PasswordContainsUsername)
        );
        assert_eq!(
            check("xxalicexx-1234567", "ALICE"),
            Err(ErrorCode::PasswordContainsUsername)
        );
    }

    #[test]
    fn username_shorter_than_4_ignored() {
        assert_eq!(check("xxbobxx-12345678", "bob"), Ok(()));
        assert_eq!(check("xxbobxx-12345678", ""), Ok(()));
        assert_eq!(
            check("xxbobaxx-1234567", "boba"),
            Err(ErrorCode::PasswordContainsUsername)
        );
    }

    #[test]
    fn service_name_ascii_case_folded() {
        for password in ["KAMORI-is-my-vault", "myKamori2027!!!!", "xx.kamori.app.xx"] {
            assert_eq!(
                check(password, "bob"),
                Err(ErrorCode::PasswordContainsServiceName),
                "{password}"
            );
        }
        // Only the whole name: a part of it is no match.
        assert_eq!(check("kamor-and-more-words", "bob"), Ok(()));
        // Non-ASCII look-alikes are not folded.
        assert_eq!(check("k\u{0430}mori-is-my-vault", "bob"), Ok(()));
    }

    #[test]
    fn non_ascii_case_not_folded() {
        assert_eq!(check("xx\u{00C9}MILIExx-12345", "\u{00e9}milie"), Ok(()));
        assert_eq!(
            check("xx\u{00E9}MILIExx-12345", "\u{00e9}milie"),
            Err(ErrorCode::PasswordContainsUsername)
        );
    }

    #[test]
    fn common_list_is_60000_bytes_sorted_unique() {
        assert_eq!(COMMON.len(), 60_000);
        let (entries, rest) = COMMON.as_chunks::<COMMON_PREFIX>();
        assert!(rest.is_empty());
        assert_eq!(entries.len(), 10_000);
        assert!(entries.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn check_is_not_called_at_sign_in() {
        // Sign-in normalizes and goes to OPAQUE; a password weak by the new
        // rules still signs in.
        assert_eq!(normalize("password").unwrap().as_str(), "password");
        assert_eq!(check("password", "bob"), Err(ErrorCode::PasswordTooShort));
    }

    #[test]
    fn hostile_inputs() {
        // Review Focus 2.
        assert_eq!(check("", ""), Err(ErrorCode::PasswordTooShort));
        assert_eq!(normalize(""), Err(ErrorCode::PasswordInvalid));
        assert_eq!(
            normalize(&"a".repeat(1 << 20)),
            Err(ErrorCode::PasswordTooLong)
        );
        assert_eq!(normalize(&"a".repeat(1024)).unwrap().len(), 1024);
        assert_eq!(
            normalize(&"a".repeat(1025)),
            Err(ErrorCode::PasswordTooLong)
        );
        // 1 023 bytes in, 2 046 after NFC: the bound after normalization.
        let grows = "\u{958}".repeat(341);
        assert_eq!(grows.len(), 1023);
        assert_eq!(normalize(&grows), Err(ErrorCode::PasswordTooLong));
        assert_eq!(
            normalize(&"e\u{0301}".repeat(2000)),
            Err(ErrorCode::PasswordTooLong)
        );
        let combining = "e\u{0301}".repeat(300);
        assert_eq!(normalize(&combining).unwrap().chars().count(), 300);
        assert_eq!(
            normalize("password\u{0000}12345"),
            Err(ErrorCode::PasswordInvalid)
        );
        assert_eq!(check("xx-bob-xx-12345", ""), Ok(()));
    }
}
