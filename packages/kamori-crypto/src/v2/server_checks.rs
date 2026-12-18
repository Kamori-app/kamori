//! The checks the server makes at sign-up and when a device is added (document
//! 1, «Что проверяет сервер»): exact lengths and both halves of every signature.
//! They are defence in depth: clients check everything themselves. The server
//! does not call them until the layer is wired (document 2).

use uuid::Uuid;

use super::error::ErrorCode;
use super::identity;

/// Body lengths without `service_scope`, with an empty `ext`.
const IDENTITY_FIXED_LEN: usize = 3236 - 22;
const BINDING_FIXED_LEN: usize = 80 - 22;
/// The certificate without `service_scope` and without its module list, whose
/// length varies (document 1, «Модули устройства»).
const CERTIFICATE_FIXED_LEN: usize = 3300 - 22;
/// The longest module list: `u32(count)` and 16 × `u16(len) ‖ 32 bytes`.
const DEVICE_MODULES_MAX_LEN: usize =
    4 + identity::DEVICE_MODULES_MAX * (2 + identity::MODULE_ID_MAX_LEN);

/// A certificate within the upper bound of its fields, before its signature is
/// checked; the strict parse and an empty `ext` make its length exact after
/// (a short body is the parse's error, with the code document 1 names).
fn certificate_len_bound(body: &[u8]) -> Result<(), ErrorCode> {
    let scope = body.get(..2).ok_or(ErrorCode::EncodingTruncated)?;
    let base = CERTIFICATE_FIXED_LEN + usize::from(u16::from_be_bytes([scope[0], scope[1]]));
    if body.len() > base + DEVICE_MODULES_MAX_LEN {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    Ok(())
}

/// A verified certificate with an empty `ext`: version 2 takes no extension.
fn certificate_without_ext(
    certificate_body: &[u8],
    certificate_signature: &[u8],
    identity: &identity::AccountIdentity,
    build_scope: &str,
) -> Result<(), ErrorCode> {
    let certificate = identity::verify_device_certificate(
        certificate_body,
        certificate_signature,
        identity,
        build_scope,
    )?;
    if certificate.ext.tags().next().is_some() {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    Ok(())
}

/// The exact length of a body with its own scope length and an empty `ext`:
/// the server takes no extension of version 2 (a later version names its own
/// lengths).
fn exact_len(body: &[u8], fixed: usize) -> Result<(), ErrorCode> {
    let scope = body.get(..2).ok_or(ErrorCode::EncodingTruncated)?;
    let expected = fixed + usize::from(u16::from_be_bytes([scope[0], scope[1]]));
    match body.len().cmp(&expected) {
        std::cmp::Ordering::Less => Err(ErrorCode::EncodingTruncated),
        std::cmp::Ordering::Greater => Err(ErrorCode::EncodingLengthExceeded),
        std::cmp::Ordering::Equal => Ok(()),
    }
}

/// Sign-up: the self-signed account identity, the routing binding for the
/// server-issued `user_id`, and the first device certificate.
#[allow(clippy::too_many_arguments)]
pub fn signup(
    identity_body: &[u8],
    identity_signature: &[u8],
    binding_body: &[u8],
    binding_signature: &[u8],
    certificate_body: &[u8],
    certificate_signature: &[u8],
    build_scope: &str,
    user_id: Uuid,
) -> Result<(), ErrorCode> {
    exact_len(identity_body, IDENTITY_FIXED_LEN)?;
    exact_len(binding_body, BINDING_FIXED_LEN)?;
    certificate_len_bound(certificate_body)?;
    let identity =
        identity::verify_account_identity(identity_body, identity_signature, build_scope)?;
    let binding =
        identity::verify_routing_binding(binding_body, binding_signature, &identity, build_scope)?;
    // The transport's user id is an outer field that the binding signs.
    if binding.user_id != user_id {
        return Err(ErrorCode::OuterFieldMismatch);
    }
    certificate_without_ext(
        certificate_body,
        certificate_signature,
        &identity,
        build_scope,
    )
}

/// A device added to an existing account: the account identity on record and
/// the new certificate it signed.
pub fn device_enrollment(
    identity_body: &[u8],
    identity_signature: &[u8],
    certificate_body: &[u8],
    certificate_signature: &[u8],
    build_scope: &str,
) -> Result<(), ErrorCode> {
    exact_len(identity_body, IDENTITY_FIXED_LEN)?;
    certificate_len_bound(certificate_body)?;
    let identity =
        identity::verify_account_identity(identity_body, identity_signature, build_scope)?;
    certificate_without_ext(
        certificate_body,
        certificate_signature,
        &identity,
        build_scope,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::identity::tests::{SCOPE, fixture};
    use crate::v2::identity::{
        AccountIdentity, DeviceCertificate, RoutingBinding, sign_account_identity,
        sign_device_certificate, sign_routing_binding,
    };

    struct Signed {
        identity: (Vec<u8>, Vec<u8>),
        binding: (Vec<u8>, Vec<u8>),
        certificate: (Vec<u8>, Vec<u8>),
        user_id: Uuid,
    }

    fn signed() -> Signed {
        let f = fixture();
        let pair =
            |(body, signature): (Vec<u8>, crate::v2::sig::Signature)| (body, signature.to_bytes());
        Signed {
            identity: pair(sign_account_identity(&f.account, &f.identity).unwrap()),
            binding: pair(sign_routing_binding(&f.account, &f.binding).unwrap()),
            certificate: pair(sign_device_certificate(&f.account, &f.certificate).unwrap()),
            user_id: f.binding.user_id,
        }
    }

    fn run_signup(s: &Signed) -> Result<(), ErrorCode> {
        signup(
            &s.identity.0,
            &s.identity.1,
            &s.binding.0,
            &s.binding.1,
            &s.certificate.0,
            &s.certificate.1,
            SCOPE,
            s.user_id,
        )
    }

    fn run_enrollment(s: &Signed) -> Result<(), ErrorCode> {
        device_enrollment(
            &s.identity.0,
            &s.identity.1,
            &s.certificate.0,
            &s.certificate.1,
            SCOPE,
        )
    }

    #[test]
    fn server_refuses_bodies_with_extensions() {
        // Exact lengths: a validly signed body with a non-empty ext is refused.
        let f = fixture();
        let mut ext = crate::v2::tlv::Tlv::default();
        ext.set(1, vec![0; 64]);
        let pair =
            |(body, signature): (Vec<u8>, crate::v2::sig::Signature)| (body, signature.to_bytes());
        let identity = AccountIdentity {
            ext: ext.clone(),
            ..f.identity.clone()
        };
        let mut s = signed();
        s.identity = pair(sign_account_identity(&f.account, &identity).unwrap());
        assert_eq!(run_signup(&s), Err(ErrorCode::EncodingLengthExceeded));
        let mut s = signed();
        s.binding = pair(
            sign_routing_binding(
                &f.account,
                &RoutingBinding {
                    ext: ext.clone(),
                    ..f.binding.clone()
                },
            )
            .unwrap(),
        );
        assert_eq!(run_signup(&s), Err(ErrorCode::EncodingLengthExceeded));
        let mut s = signed();
        s.certificate = pair(
            sign_device_certificate(
                &f.account,
                &DeviceCertificate {
                    ext,
                    ..f.certificate.clone()
                },
            )
            .unwrap(),
        );
        assert_eq!(run_signup(&s), Err(ErrorCode::EncodingLengthExceeded));
        assert_eq!(run_enrollment(&s), Err(ErrorCode::EncodingLengthExceeded));
        let mut s = signed();
        s.binding.0.pop();
        assert_eq!(run_signup(&s), Err(ErrorCode::EncodingTruncated));
    }

    #[test]
    fn certificate_bound_is_checked_before_the_signature() {
        // A body past the largest module list keeps its old (now wrong)
        // signature: the bound answers first, so the code is not signature_invalid.
        let mut s = signed();
        let base = s.certificate.0.len() - 16;
        s.certificate.0.resize(base + DEVICE_MODULES_MAX_LEN + 1, 0);
        assert_eq!(run_enrollment(&s), Err(ErrorCode::EncodingLengthExceeded));
        // An empty list at the bottom is the parse's error, as document 1 names it.
        let f = fixture();
        let mut s = signed();
        let at = s.certificate.0.len() - 4 - 8 - 16;
        let mut body = s.certificate.0[..at].to_vec();
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&s.certificate.0[at + 16..]);
        let signature = crate::v2::sig::sign(
            &f.account,
            crate::purpose::Purpose::DeviceCertificate,
            crate::v2::sig::SigAlg::Hybrid,
            &body,
        )
        .unwrap();
        s.certificate = (body, signature.to_bytes());
        assert_eq!(run_enrollment(&s), Err(ErrorCode::EncodingNonCanonical));
    }

    #[test]
    fn server_accepts_one_and_sixteen_modules() {
        let f = fixture();
        let sixteen: Vec<String> = (0..16)
            .map(|n| format!("m{n:02}{}", "x".repeat(29)))
            .collect();
        for modules in [vec!["drive".to_owned()], sixteen] {
            let certificate = DeviceCertificate {
                device_modules: modules,
                ..f.certificate.clone()
            };
            let (body, signature) = sign_device_certificate(&f.account, &certificate).unwrap();
            let mut s = signed();
            s.certificate = (body, signature.to_bytes());
            assert_eq!(run_enrollment(&s), Ok(()));
            assert_eq!(run_signup(&s), Ok(()));
        }
    }

    #[test]
    fn enrollment_rejects_cut_flipped_and_foreign_certificates() {
        let mut cut = signed();
        cut.certificate.1.truncate(66);
        cut.certificate.1[..2].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(
            run_enrollment(&cut),
            Err(ErrorCode::SignatureAlgorithmTooWeak)
        );
        let mut flipped = signed();
        let last = flipped.certificate.1.len() - 1;
        flipped.certificate.1[last] ^= 0x01;
        assert_eq!(run_enrollment(&flipped), Err(ErrorCode::SignatureInvalid));
        let f = fixture();
        let other = AccountIdentity {
            identity_generation: 2,
            ..f.identity.clone()
        };
        let mut foreign = signed();
        let certificate = DeviceCertificate {
            account_identity_hash: other.hash(),
            ..f.certificate.clone()
        };
        let (body, signature) = sign_device_certificate(&f.account, &certificate).unwrap();
        foreign.certificate = (body, signature.to_bytes());
        assert_eq!(run_enrollment(&foreign), Err(ErrorCode::IdentityMismatch));
        let mut bad_identity = signed();
        bad_identity.identity.1[2] ^= 0x01;
        assert_eq!(
            run_enrollment(&bad_identity),
            Err(ErrorCode::SignatureInvalid)
        );
    }

    #[test]
    fn accepts_a_valid_signup_and_enrollment() {
        let s = signed();
        assert_eq!(run_signup(&s), Ok(()));
        assert_eq!(
            device_enrollment(
                &s.identity.0,
                &s.identity.1,
                &s.certificate.0,
                &s.certificate.1,
                SCOPE
            ),
            Ok(())
        );
    }

    #[test]
    fn server_checks_reject_cut_and_swapped_halves() {
        let s = signed();
        // Each signature cut to its Ed25519 half.
        for which in 0..3 {
            let mut cut = signed();
            let signature = match which {
                0 => &mut cut.identity.1,
                1 => &mut cut.binding.1,
                _ => &mut cut.certificate.1,
            };
            signature.truncate(66);
            assert_eq!(
                run_signup(&cut),
                Err(ErrorCode::SignatureMalformed),
                "{which}"
            );
            let signature = match which {
                0 => &mut cut.identity.1,
                1 => &mut cut.binding.1,
                _ => &mut cut.certificate.1,
            };
            signature[..2].copy_from_slice(&1u16.to_be_bytes());
            assert_eq!(
                run_signup(&cut),
                Err(ErrorCode::SignatureAlgorithmTooWeak),
                "{which}"
            );
        }
        // The ML-DSA halves of the binding and the certificate swapped.
        let mut swapped = signed();
        swapped.binding.1[66..].copy_from_slice(&s.certificate.1[66..]);
        assert_eq!(run_signup(&swapped), Err(ErrorCode::SignatureInvalid));
        // The certificate's signature on the binding.
        let mut crossed = signed();
        crossed.binding.1 = s.certificate.1.clone();
        assert_eq!(run_signup(&crossed), Err(ErrorCode::SignatureInvalid));
    }

    #[test]
    fn outer_user_id_must_match_the_binding() {
        let mut s = signed();
        s.user_id = Uuid::from_u128(42);
        assert_eq!(run_signup(&s), Err(ErrorCode::OuterFieldMismatch));
    }
}
