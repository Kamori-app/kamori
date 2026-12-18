//! The content kind of a log entry (document 1, «Вид содержимого записи
//! журнала»): the first byte of `body` decides the purpose, never the caller.
//! `0x00` is invalid, `0x01…0x7F` are ordinary (`log-entry`), `0x80…0xFF`
//! control (`log-control`, minimum 0x0002).

use super::error::ErrorCode;
use super::sig::{self, PublicKey, SigAlg, Signature, SigningKey};
use crate::purpose::Purpose;

/// The purpose of a log entry of kind `kind`.
pub fn purpose_for_kind(kind: u8) -> Result<Purpose, ErrorCode> {
    match kind {
        0x00 => Err(ErrorCode::EncodingUnknownEnum),
        0x80..=0xFF => Ok(Purpose::LogControl),
        _ => Ok(Purpose::LogEntry),
    }
}

/// Steps 0 to 2 of the verification order for a log entry: the body length,
/// the kind, the purpose it gives, the container and the algorithm against the
/// table, before any signature check. A control kind signed with 0x0001 is
/// `signature_algorithm_too_weak` here.
pub fn precheck(body: &[u8], signature: &[u8]) -> Result<Purpose, ErrorCode> {
    sig::check_body_len(body)?;
    let kind = *body.first().ok_or(ErrorCode::EncodingTruncated)?;
    let purpose = purpose_for_kind(kind)?;
    let signature = Signature::from_bytes(signature)?;
    if signature.alg() < purpose.min_alg() {
        return Err(ErrorCode::SignatureAlgorithmTooWeak);
    }
    Ok(purpose)
}

/// Signs a log entry under the purpose its kind gives: a control kind needs
/// [`SigAlg::Hybrid`], else `signature_algorithm_too_weak`.
pub fn sign(key: &SigningKey, alg: SigAlg, body: &[u8]) -> Result<Signature, ErrorCode> {
    sig::check_body_len(body)?;
    let kind = *body.first().ok_or(ErrorCode::EncodingTruncated)?;
    sig::sign(key, purpose_for_kind(kind)?, alg, body)
}

/// `precheck`, then the signature under the purpose the kind gives. Document 2
/// adds the strict parse and the check that the parsed kind gives the same
/// purpose.
pub fn verify(key: &PublicKey, body: &[u8], signature: &[u8]) -> Result<Purpose, ErrorCode> {
    let purpose = precheck(body, signature)?;
    sig::verify(key, purpose, body, signature)?;
    Ok(purpose)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_map_to_purposes() {
        assert_eq!(purpose_for_kind(0x00), Err(ErrorCode::EncodingUnknownEnum));
        for kind in [0x01, 0x02, 0x03, 0x04, 0x7F] {
            assert_eq!(purpose_for_kind(kind), Ok(Purpose::LogEntry), "{kind}");
        }
        for kind in [0x80, 0xC0, 0xFF] {
            assert_eq!(purpose_for_kind(kind), Ok(Purpose::LogControl), "{kind}");
        }
    }

    #[test]
    fn kind_zero_rejected() {
        let key = SigningKey::from_seed(&[1; 32]);
        let body = [0x00, 1, 2];
        assert_eq!(
            sig::sign(&key, Purpose::LogEntry, SigAlg::Ed25519, &body).err(),
            Some(ErrorCode::EncodingUnknownEnum)
        );
        let signature = sig::sign_inner(&key, Purpose::LogEntry, SigAlg::Ed25519, &body, &[0; 32])
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), &body, &signature),
            Err(ErrorCode::EncodingUnknownEnum)
        );
        assert_eq!(precheck(&[], &signature), Err(ErrorCode::EncodingTruncated));
    }

    #[test]
    fn control_kind_with_ed25519_rejected() {
        // A valid Ed25519-only signature of a control entry's message: refused
        // before verification.
        let key = SigningKey::from_seed(&[2; 32]);
        let body = [0x80, 1, 2];
        let m = sig::message(
            Purpose::LogControl,
            SigAlg::Ed25519,
            &key.public_key(),
            &body,
        );
        let mut signature = SigAlg::Ed25519.code().to_be_bytes().to_vec();
        signature.extend_from_slice(&key.sign_ed25519_for_tests(&m));
        assert_eq!(
            verify(&key.public_key(), &body, &signature),
            Err(ErrorCode::SignatureAlgorithmTooWeak)
        );
    }

    #[test]
    fn ordinary_kind_signed_as_control_fails() {
        let key = SigningKey::from_seed(&[3; 32]);
        let body = [0x01, 1, 2];
        // A signature under `log-control` of an ordinary body; `sig::sign` would
        // take `log-entry` from the kind, so it is made below the public API.
        let signature = sig::sign_inner(&key, Purpose::LogControl, SigAlg::Hybrid, &body, &[0; 32])
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), &body, &signature),
            Err(ErrorCode::SignatureInvalid)
        );
        let right = sig::sign(&key, Purpose::LogEntry, SigAlg::Hybrid, &body)
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), &body, &right),
            Ok(Purpose::LogEntry)
        );
    }

    #[test]
    fn control_kind_with_hybrid_verifies() {
        let key = SigningKey::from_seed(&[4; 32]);
        let body = [0xFF, 9];
        let signature = sig::sign(&key, Purpose::LogControl, SigAlg::Hybrid, &body)
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), &body, &signature),
            Ok(Purpose::LogControl)
        );
    }

    /// The generic functions do not let a caller choose a log purpose either:
    /// for `log-entry` and `log-control` they take it from the kind.
    #[test]
    fn generic_sign_and_verify_take_the_purpose_from_the_kind() {
        let key = SigningKey::from_seed(&[5; 32]);
        let control = [0x80, 1, 2];
        assert_eq!(
            sig::sign(&key, Purpose::LogEntry, SigAlg::Ed25519, &control).err(),
            Some(ErrorCode::SignatureAlgorithmTooWeak)
        );
        // An Ed25519-only signature of the control body under `log-entry`.
        let forged = sig::sign_inner(&key, Purpose::LogEntry, SigAlg::Ed25519, &control, &[0; 32])
            .unwrap()
            .to_bytes();
        for purpose in [Purpose::LogEntry, Purpose::LogControl] {
            assert_eq!(
                sig::verify(&key.public_key(), purpose, &control, &forged),
                Err(ErrorCode::SignatureAlgorithmTooWeak)
            );
        }
        // Asked for `log-control` over an ordinary body, sign signs `log-entry`.
        let ordinary = [0x01, 1, 2];
        let signature = sig::sign(&key, Purpose::LogControl, SigAlg::Hybrid, &ordinary)
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify(&key.public_key(), &ordinary, &signature),
            Ok(Purpose::LogEntry)
        );
        // Asked for one log purpose, the kind giving the other: refused (fm1).
        assert_eq!(
            sig::verify(
                &key.public_key(),
                Purpose::LogControl,
                &ordinary,
                &signature
            ),
            Err(ErrorCode::SignatureInvalid)
        );
        assert_eq!(
            sig::verify(&key.public_key(), Purpose::LogEntry, &ordinary, &signature),
            Ok(())
        );
        let control_signature = sig::sign(&key, Purpose::LogControl, SigAlg::Hybrid, &control)
            .unwrap()
            .to_bytes();
        assert_eq!(
            sig::verify(
                &key.public_key(),
                Purpose::LogEntry,
                &control,
                &control_signature
            ),
            Err(ErrorCode::SignatureInvalid)
        );
        assert_eq!(
            sig::verify(
                &key.public_key(),
                Purpose::LogControl,
                &control,
                &control_signature
            ),
            Ok(())
        );
        assert_eq!(
            sig::verify(&key.public_key(), Purpose::LogControl, &[], &signature),
            Err(ErrorCode::EncodingTruncated)
        );
        assert_eq!(
            sig::verify(&key.public_key(), Purpose::LogEntry, &[0x00], &signature),
            Err(ErrorCode::EncodingUnknownEnum)
        );
    }

    /// The body limit is the first check on the log path too (R14).
    #[test]
    fn log_path_checks_the_body_length_first() {
        let key = SigningKey::from_seed(&[7; 32]);
        for kind in [0x00u8, 0x01, 0x80] {
            let mut over = vec![kind; sig::BODY_MAX_LEN + 1];
            over[1] = 1;
            assert_eq!(
                precheck(&over, &[]).err(),
                Some(ErrorCode::EncodingLengthExceeded),
                "{kind:#x}"
            );
            assert_eq!(
                verify(&key.public_key(), &over, &[]).err(),
                Some(ErrorCode::EncodingLengthExceeded),
                "{kind:#x}"
            );
            assert_eq!(
                sign(&key, SigAlg::Ed25519, &over).err(),
                Some(ErrorCode::EncodingLengthExceeded),
                "{kind:#x}"
            );
        }
    }

    #[test]
    fn log_kind_sign_round_trips() {
        let key = SigningKey::from_seed(&[6; 32]);
        for (body, purpose) in [
            (&[0x02u8, 7][..], Purpose::LogEntry),
            (&[0xC0u8, 7][..], Purpose::LogControl),
        ] {
            let signature = sign(&key, SigAlg::Hybrid, body).unwrap().to_bytes();
            assert_eq!(verify(&key.public_key(), body, &signature), Ok(purpose));
        }
        assert_eq!(
            sign(&key, SigAlg::Ed25519, &[0xC0, 7]).err(),
            Some(ErrorCode::SignatureAlgorithmTooWeak)
        );
    }
}
