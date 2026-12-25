//! The account identity, the routing binding and the device certificate of
//! document 1 («Форматы»), with their verification in the order of «Порядок
//! проверки»: minimal extraction, container and algorithm, signature over the
//! received bytes, strict parse with re-encoding, then `service_scope`.

use uuid::Uuid;

use super::codec::{Reader, Writer};
use super::error::ErrorCode;
use super::kdf;
use super::kem_key::{KEM_PUBLIC_KEY_LEN, KEM_SUITE_XWING, KemPublicKey};
use super::sig::{self, PUBLIC_KEY_LEN, PublicKey, SigAlg, Signature, SigningKey};
use super::tlv::Tlv;
use crate::labels;
use crate::purpose::Purpose;

/// The longest `service_scope`.
pub const SERVICE_SCOPE_MAX_LEN: usize = 255;

/// `service_scope`: ASCII without spaces or capitals, 1 to 255 bytes, no
/// trailing slash (the build's canonical API address).
pub(crate) fn check_scope(bytes: &[u8]) -> Result<String, ErrorCode> {
    if bytes.len() > SERVICE_SCOPE_MAX_LEN {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    let well_formed = !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| (0x21..=0x7E).contains(b) && !b.is_ascii_uppercase())
        && bytes.last() != Some(&b'/');
    if !well_formed {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    Ok(String::from_utf8(bytes.to_vec()).expect("checked ASCII"))
}

fn read_scope(r: &mut Reader<'_>) -> Result<String, ErrorCode> {
    check_scope(r.bytes16(SERVICE_SCOPE_MAX_LEN)?)
}

/// The most modules one certificate names.
pub const DEVICE_MODULES_MAX: usize = 16;
/// The longest module id.
pub const MODULE_ID_MAX_LEN: usize = 32;

/// `module_id`: 1 to 32 bytes of `a-z`, `0-9` and `-`, a letter first.
pub fn is_module_id(bytes: &[u8]) -> bool {
    (1..=MODULE_ID_MAX_LEN).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// The rules `read_device_modules` applies, for a list about to be signed: a
/// list the parse would refuse is never signed, and a repeat never reaches the
/// writer's assertion.
fn check_device_modules(modules: &[String]) -> Result<(), ErrorCode> {
    if modules.len() > DEVICE_MODULES_MAX || modules.iter().any(|m| m.len() > MODULE_ID_MAX_LEN) {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    let mut sorted: Vec<&String> = modules.iter().collect();
    sorted.sort_by_key(|m| (m.len(), m.as_bytes()));
    if modules.is_empty()
        || !modules.iter().all(|m| is_module_id(m.as_bytes()))
        || sorted.windows(2).any(|pair| pair[0] == pair[1])
    {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    Ok(())
}

fn read_device_modules(r: &mut Reader<'_>) -> Result<Vec<String>, ErrorCode> {
    let modules = r.list(DEVICE_MODULES_MAX, |r| {
        let id = r.bytes16(MODULE_ID_MAX_LEN)?;
        if !is_module_id(id) {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        Ok(String::from_utf8(id.to_vec()).expect("checked ASCII"))
    })?;
    if modules.is_empty() {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    Ok(modules)
}

fn read_public_key(r: &mut Reader<'_>) -> Result<PublicKey, ErrorCode> {
    PublicKey::from_bytes(r.fixed(PUBLIC_KEY_LEN)?)
}

fn read_kem_key(r: &mut Reader<'_>) -> Result<KemPublicKey, ErrorCode> {
    if r.u16()? != KEM_SUITE_XWING {
        return Err(ErrorCode::UnsupportedSuite);
    }
    KemPublicKey::from_bytes(r.fixed(KEM_PUBLIC_KEY_LEN)?)
}

fn hash32(r: &mut Reader<'_>) -> Result<[u8; 32], ErrorCode> {
    Ok(r.fixed(32)?.try_into().expect("32 bytes"))
}

fn check_build_scope(scope: &str, build_scope: &str) -> Result<(), ErrorCode> {
    if scope == build_scope {
        Ok(())
    } else {
        Err(ErrorCode::ServiceScopeMismatch)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIdentity {
    pub service_scope: String,
    pub identity_generation: u32,
    pub sig_public_key: PublicKey,
    pub recovery_kem_public_key: KemPublicKey,
    pub ext: Tlv,
}

impl AccountIdentity {
    pub fn encode_body(&self) -> Vec<u8> {
        Writer::new()
            .bytes16(self.service_scope.as_bytes())
            .counter(self.identity_generation)
            .fixed(&self.sig_public_key.to_bytes())
            .u16(KEM_SUITE_XWING)
            .fixed(&self.recovery_kem_public_key.to_bytes())
            .ext(&self.ext)
            .finish()
    }

    /// `account_identity_hash` of this identity.
    pub fn hash(&self) -> [u8; 32] {
        account_identity_hash(&self.encode_body())
    }

    fn decode(body: &[u8]) -> Result<AccountIdentity, ErrorCode> {
        let mut r = Reader::new(body);
        let identity = AccountIdentity {
            service_scope: read_scope(&mut r)?,
            identity_generation: r.counter()?,
            sig_public_key: read_public_key(&mut r)?,
            recovery_kem_public_key: read_kem_key(&mut r)?,
            ext: r.ext(&[])?,
        };
        r.finish()?;
        super::codec::check_canonical(body, &identity.encode_body())?;
        Ok(identity)
    }
}

/// `H(labels::HASH_ACCOUNT_IDENTITY, body)`.
pub fn account_identity_hash(body: &[u8]) -> [u8; 32] {
    kdf::h(labels::HASH_ACCOUNT_IDENTITY, body)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingBinding {
    pub service_scope: String,
    pub account_identity_hash: [u8; 32],
    pub identity_generation: u32,
    pub user_id: Uuid,
    pub ext: Tlv,
}

impl RoutingBinding {
    pub fn encode_body(&self) -> Vec<u8> {
        Writer::new()
            .bytes16(self.service_scope.as_bytes())
            .fixed(&self.account_identity_hash)
            .counter(self.identity_generation)
            .uuid(&self.user_id)
            .ext(&self.ext)
            .finish()
    }

    fn decode(body: &[u8]) -> Result<RoutingBinding, ErrorCode> {
        let mut r = Reader::new(body);
        let binding = RoutingBinding {
            service_scope: read_scope(&mut r)?,
            account_identity_hash: hash32(&mut r)?,
            identity_generation: r.counter()?,
            user_id: r.uuid()?,
            ext: r.ext(&[])?,
        };
        r.finish()?;
        super::codec::check_canonical(body, &binding.encode_body())?;
        Ok(binding)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    pub service_scope: String,
    pub account_identity_hash: [u8; 32],
    pub identity_generation: u32,
    pub device_id: Uuid,
    pub cert_generation: u32,
    pub sig_public_key: PublicKey,
    pub kem_generation: u32,
    pub kem_public_key: KemPublicKey,
    /// The modules this installation serves (document 1, «Модули устройства»):
    /// 1 to 16 module ids. A decoded certificate holds them in wire order.
    pub device_modules: Vec<String>,
    /// For display only; no decision is taken on it.
    pub issued_at: u64,
    pub ext: Tlv,
}

impl DeviceCertificate {
    pub fn encode_body(&self) -> Vec<u8> {
        Writer::new()
            .bytes16(self.service_scope.as_bytes())
            .fixed(&self.account_identity_hash)
            .counter(self.identity_generation)
            .uuid(&self.device_id)
            .counter(self.cert_generation)
            .fixed(&self.sig_public_key.to_bytes())
            .u16(KEM_SUITE_XWING)
            .counter(self.kem_generation)
            .fixed(&self.kem_public_key.to_bytes())
            .list(&self.device_modules, |w, module| {
                w.bytes16(module.as_bytes());
            })
            .u64(self.issued_at)
            .ext(&self.ext)
            .finish()
    }

    /// `device_certificate_hash` of this certificate.
    pub fn hash(&self) -> [u8; 32] {
        device_certificate_hash(&self.encode_body())
    }

    /// A certificate whose signature was checked when it was stored: the form is
    /// checked again, the signature and the scope are not.
    #[cfg(any(test, feature = "log-server"))]
    pub fn from_verified(body: &[u8]) -> Result<DeviceCertificate, ErrorCode> {
        DeviceCertificate::decode(body)
    }

    pub(crate) fn decode(body: &[u8]) -> Result<DeviceCertificate, ErrorCode> {
        let mut r = Reader::new(body);
        let service_scope = read_scope(&mut r)?;
        let account_identity_hash = hash32(&mut r)?;
        let identity_generation = r.counter()?;
        let device_id = r.uuid()?;
        let cert_generation = r.counter()?;
        let sig_public_key = read_public_key(&mut r)?;
        if r.u16()? != KEM_SUITE_XWING {
            return Err(ErrorCode::UnsupportedSuite);
        }
        let kem_generation = r.counter()?;
        let kem_public_key = KemPublicKey::from_bytes(r.fixed(KEM_PUBLIC_KEY_LEN)?)?;
        let device_modules = read_device_modules(&mut r)?;
        let certificate = DeviceCertificate {
            service_scope,
            account_identity_hash,
            identity_generation,
            device_id,
            cert_generation,
            sig_public_key,
            kem_generation,
            kem_public_key,
            device_modules,
            issued_at: r.u64()?,
            ext: r.ext(&[])?,
        };
        r.finish()?;
        super::codec::check_canonical(body, &certificate.encode_body())?;
        Ok(certificate)
    }
}

/// `H(labels::HASH_DEVICE_CERTIFICATE, body)`.
pub fn device_certificate_hash(body: &[u8]) -> [u8; 32] {
    kdf::h(labels::HASH_DEVICE_CERTIFICATE, body)
}

/// Step 1 for the account identity: `u16(len)` of `service_scope` (1 to 255),
/// then the 1 986-byte key at `2 + len + 4`, read by offset and length only.
fn identity_key(body: &[u8]) -> Result<PublicKey, ErrorCode> {
    let len = usize::from(u16::from_be_bytes(
        body.get(..2)
            .ok_or(ErrorCode::EncodingTruncated)?
            .try_into()
            .expect("2 bytes"),
    ));
    if len == 0 {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    if len > SERVICE_SCOPE_MAX_LEN {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    let offset = 2 + len + 4;
    let key = body
        .get(offset..offset + PUBLIC_KEY_LEN)
        .ok_or(ErrorCode::EncodingTruncated)?;
    PublicKey::from_bytes(key)
}

/// Verifies a self-signed account identity for a build whose scope is
/// `build_scope`.
pub fn verify_account_identity(
    body: &[u8],
    signature: &[u8],
    build_scope: &str,
) -> Result<AccountIdentity, ErrorCode> {
    super::sig::check_body_len(body)?;
    let key = identity_key(body)?;
    sig::verify(&key, Purpose::AccountIdentity, body, signature)?;
    let identity = AccountIdentity::decode(body)?;
    check_build_scope(&identity.service_scope, build_scope)?;
    Ok(identity)
}

/// Verifies a routing binding signed by `identity`'s key and naming it.
pub fn verify_routing_binding(
    body: &[u8],
    signature: &[u8],
    identity: &AccountIdentity,
    build_scope: &str,
) -> Result<RoutingBinding, ErrorCode> {
    sig::verify(
        &identity.sig_public_key,
        Purpose::RoutingBinding,
        body,
        signature,
    )?;
    let binding = RoutingBinding::decode(body)?;
    if binding.account_identity_hash != identity.hash()
        || binding.identity_generation != identity.identity_generation
    {
        return Err(ErrorCode::IdentityMismatch);
    }
    check_build_scope(&binding.service_scope, build_scope)?;
    Ok(binding)
}

/// Verifies a device certificate signed by `identity`'s key and naming it.
pub fn verify_device_certificate(
    body: &[u8],
    signature: &[u8],
    identity: &AccountIdentity,
    build_scope: &str,
) -> Result<DeviceCertificate, ErrorCode> {
    sig::verify(
        &identity.sig_public_key,
        Purpose::DeviceCertificate,
        body,
        signature,
    )?;
    let certificate = DeviceCertificate::decode(body)?;
    if certificate.account_identity_hash != identity.hash()
        || certificate.identity_generation != identity.identity_generation
    {
        return Err(ErrorCode::IdentityMismatch);
    }
    check_build_scope(&certificate.service_scope, build_scope)?;
    Ok(certificate)
}

/// Whether `new` succeeds `old` as the certificate of one device (document 2b
/// «Преемство сертификатов»); both are verified already. The account hash
/// covers the identity generation. The modules and the date change freely.
/// What succeeds a certificate after the account's master key is replaced
/// (another account hash) is document 3's to decide: here it is refused.
pub fn check_certificate_succession(
    old: &DeviceCertificate,
    new: &DeviceCertificate,
) -> Result<(), ErrorCode> {
    if new.device_id != old.device_id
        || new.account_identity_hash != old.account_identity_hash
        || new.service_scope != old.service_scope
    {
        return Err(ErrorCode::IdentityMismatch);
    }
    if new.sig_public_key != old.sig_public_key {
        return Err(ErrorCode::DeviceKeyChanged);
    }
    if new.cert_generation <= old.cert_generation || new.kem_generation < old.kem_generation {
        return Err(ErrorCode::GenerationNotIncreasing);
    }
    // The same KEM key exactly when the same generation.
    if (new.kem_generation == old.kem_generation) != (new.kem_public_key == old.kem_public_key) {
        return Err(ErrorCode::KemGenerationMismatch);
    }
    Ok(())
}

/// Signs the identity with its own key (`key` must be the one in it).
pub fn sign_account_identity(
    key: &SigningKey,
    identity: &AccountIdentity,
) -> Result<(Vec<u8>, Signature), ErrorCode> {
    if key.public_key() != identity.sig_public_key {
        return Err(ErrorCode::IdentityMismatch);
    }
    let body = identity.encode_body();
    let signature = sig::sign(key, Purpose::AccountIdentity, SigAlg::Hybrid, &body)?;
    Ok((body, signature))
}

/// Signs a routing binding with the account key.
pub fn sign_routing_binding(
    key: &SigningKey,
    binding: &RoutingBinding,
) -> Result<(Vec<u8>, Signature), ErrorCode> {
    let body = binding.encode_body();
    let signature = sig::sign(key, Purpose::RoutingBinding, SigAlg::Hybrid, &body)?;
    Ok((body, signature))
}

/// Signs a device certificate with the account key.
pub fn sign_device_certificate(
    key: &SigningKey,
    certificate: &DeviceCertificate,
) -> Result<(Vec<u8>, Signature), ErrorCode> {
    check_device_modules(&certificate.device_modules)?;
    let body = certificate.encode_body();
    let signature = sig::sign(key, Purpose::DeviceCertificate, SigAlg::Hybrid, &body)?;
    Ok((body, signature))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn account_identity_checks_the_body_length_before_its_key() {
        // A short scope, then a public key of zeros: the key alone would be refused.
        let mut over = vec![0u8; crate::v2::sig::BODY_MAX_LEN + 1];
        over[..3].copy_from_slice(&[0x00, 0x01, b'a']);
        assert!(identity_key(&over[..3 + 4 + 1986]).is_err());
        assert_eq!(
            verify_account_identity(&over, &[], "https://api.kamori.app").err(),
            Some(ErrorCode::EncodingLengthExceeded)
        );
    }

    pub(crate) const SCOPE: &str = "https://api.kamori.app";

    pub(crate) struct Fixture {
        pub account: SigningKey,
        pub identity: AccountIdentity,
        pub binding: RoutingBinding,
        pub certificate: DeviceCertificate,
    }

    pub(crate) fn fixture() -> Fixture {
        let account = SigningKey::from_seed(&[1; 32]);
        let device = SigningKey::from_seed(&[2; 32]);
        let identity = AccountIdentity {
            service_scope: SCOPE.into(),
            identity_generation: 1,
            sig_public_key: account.public_key(),
            recovery_kem_public_key: KemPublicKey::from_private_seed(&[3; 32]),
            ext: Tlv::default(),
        };
        let binding = RoutingBinding {
            service_scope: SCOPE.into(),
            account_identity_hash: identity.hash(),
            identity_generation: 1,
            user_id: Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888),
            ext: Tlv::default(),
        };
        let certificate = DeviceCertificate {
            service_scope: SCOPE.into(),
            account_identity_hash: identity.hash(),
            identity_generation: 1,
            device_id: Uuid::from_u128(0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0001),
            cert_generation: 1,
            sig_public_key: device.public_key(),
            kem_generation: 1,
            kem_public_key: KemPublicKey::from_private_seed(&[4; 32]),
            device_modules: vec!["pim".into(), "notes".into()],
            issued_at: 1_766_000_000,
            ext: Tlv::default(),
        };
        Fixture {
            account,
            identity,
            binding,
            certificate,
        }
    }

    #[test]
    fn sizes_are_the_documents() {
        let f = fixture();
        let (identity, identity_sig) = sign_account_identity(&f.account, &f.identity).unwrap();
        let (binding, binding_sig) = sign_routing_binding(&f.account, &f.binding).unwrap();
        let (certificate, certificate_sig) =
            sign_device_certificate(&f.account, &f.certificate).unwrap();
        assert_eq!(
            (identity.len(), binding.len(), certificate.len()),
            (3236, 80, 3316)
        );
        assert_eq!(
            (
                identity.len() + identity_sig.to_bytes().len(),
                binding.len() + binding_sig.to_bytes().len(),
                certificate.len() + certificate_sig.to_bytes().len()
            ),
            (6611, 3455, 6691)
        );
    }

    #[test]
    fn all_three_verify() {
        let f = fixture();
        let (body, signature) = sign_account_identity(&f.account, &f.identity).unwrap();
        let identity = verify_account_identity(&body, &signature.to_bytes(), SCOPE).unwrap();
        assert_eq!(identity, f.identity);
        let (body, signature) = sign_routing_binding(&f.account, &f.binding).unwrap();
        assert_eq!(
            verify_routing_binding(&body, &signature.to_bytes(), &identity, SCOPE),
            Ok(f.binding.clone())
        );
        let (body, signature) = sign_device_certificate(&f.account, &f.certificate).unwrap();
        assert_eq!(
            verify_device_certificate(&body, &signature.to_bytes(), &identity, SCOPE),
            Ok(f.certificate.clone())
        );
    }

    #[test]
    fn a_stored_certificate_reads_back() {
        let f = fixture();
        let (body, _) = sign_device_certificate(&f.account, &f.certificate).unwrap();
        assert_eq!(DeviceCertificate::from_verified(&body), Ok(f.certificate));
    }

    #[test]
    fn a_stored_certificate_with_a_tail_is_refused() {
        let f = fixture();
        let (mut body, _) = sign_device_certificate(&f.account, &f.certificate).unwrap();
        body.push(0);
        assert_eq!(
            DeviceCertificate::from_verified(&body),
            Err(ErrorCode::EncodingTrailingBytes)
        );
    }

    #[test]
    fn identity_shorter_than_key_offset_rejected_before_verification() {
        let f = fixture();
        let (body, signature) = sign_account_identity(&f.account, &f.identity).unwrap();
        let signature = signature.to_bytes();
        // Every cut that leaves the key incomplete fails at extraction, before the
        // signature: the code is encoding_truncated, not signature_invalid.
        for len in [0, 1, 2, 27, 28, 28 + 1985] {
            assert_eq!(
                verify_account_identity(&body[..len], &signature, SCOPE),
                Err(ErrorCode::EncodingTruncated),
                "{len}"
            );
        }
        let mut empty_scope = body.clone();
        empty_scope[..2].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            verify_account_identity(&empty_scope, &signature, SCOPE),
            Err(ErrorCode::EncodingNonCanonical)
        );
        let mut long_scope = body.clone();
        long_scope[..2].copy_from_slice(&256u16.to_be_bytes());
        assert_eq!(
            verify_account_identity(&long_scope, &signature, SCOPE),
            Err(ErrorCode::EncodingLengthExceeded)
        );
    }

    #[test]
    fn identity_key_alg_not_hybrid_rejected() {
        let f = fixture();
        let (mut body, signature) = sign_account_identity(&f.account, &f.identity).unwrap();
        let offset = 2 + SCOPE.len() + 4;
        body[offset..offset + 2].copy_from_slice(&SigAlg::Ed25519.code().to_be_bytes());
        assert_eq!(
            verify_account_identity(&body, &signature.to_bytes(), SCOPE),
            Err(ErrorCode::PublicKeyInvalid)
        );
    }

    /// The byte ranges of each field of a body, by field name.
    fn fields(
        scope_len: usize,
        layout: &[(&'static str, usize)],
    ) -> Vec<(&'static str, std::ops::Range<usize>)> {
        let mut start = 0;
        let mut out = Vec::new();
        for (name, len) in layout {
            let len = if *name == "service_scope" {
                2 + scope_len
            } else {
                *len
            };
            out.push((*name, start..start + len));
            start += len;
        }
        out
    }

    #[test]
    fn each_field_substitution_breaks_signature() {
        let f = fixture();
        let identity_layout = [
            ("service_scope", 0),
            ("identity_generation", 4),
            ("sig_public_key", 1986),
            ("kem_suite", 2),
            ("recovery_kem_public_key", 1216),
            ("ext", 4),
        ];
        let binding_layout = [
            ("service_scope", 0),
            ("account_identity_hash", 32),
            ("identity_generation", 4),
            ("user_id", 16),
            ("ext", 4),
        ];
        let certificate_layout = [
            ("service_scope", 0),
            ("account_identity_hash", 32),
            ("identity_generation", 4),
            ("device_id", 16),
            ("cert_generation", 4),
            ("device_sig_public_key", 1986),
            ("kem_suite", 2),
            ("kem_generation", 4),
            ("device_kem_public_key", 1216),
            ("device_modules", 16),
            ("issued_at", 8),
            ("ext", 4),
        ];
        let identity = f.identity.clone();
        type Verify = Box<dyn Fn(&[u8], &[u8]) -> Result<(), ErrorCode>>;
        type Fields = Vec<(&'static str, std::ops::Range<usize>)>;
        let cases: Vec<(Vec<u8>, Vec<u8>, Fields, Verify)> = vec![
            {
                let (body, signature) = sign_account_identity(&f.account, &f.identity).unwrap();
                (
                    body,
                    signature.to_bytes(),
                    fields(SCOPE.len(), &identity_layout),
                    Box::new(|b: &[u8], s: &[u8]| verify_account_identity(b, s, SCOPE).map(|_| ())),
                )
            },
            {
                let (body, signature) = sign_routing_binding(&f.account, &f.binding).unwrap();
                let identity = identity.clone();
                (
                    body,
                    signature.to_bytes(),
                    fields(SCOPE.len(), &binding_layout),
                    Box::new(move |b: &[u8], s: &[u8]| {
                        verify_routing_binding(b, s, &identity, SCOPE).map(|_| ())
                    }),
                )
            },
            {
                let (body, signature) =
                    sign_device_certificate(&f.account, &f.certificate).unwrap();
                let identity = identity.clone();
                (
                    body,
                    signature.to_bytes(),
                    fields(SCOPE.len(), &certificate_layout),
                    Box::new(move |b: &[u8], s: &[u8]| {
                        verify_device_certificate(b, s, &identity, SCOPE).map(|_| ())
                    }),
                )
            },
        ];
        for (body, signature, fields, verify) in cases {
            assert_eq!(fields.last().unwrap().1.end, body.len());
            assert_eq!(verify(&body, &signature), Ok(()));
            for (name, range) in fields {
                // The last byte of each field changes; for the identity's own key
                // the key itself changes, so the signature does not verify either.
                let mut changed = body.clone();
                changed[range.end - 1] ^= 0x01;
                let result = verify(&changed, &signature);
                assert!(
                    matches!(result, Err(ErrorCode::SignatureInvalid)),
                    "{name}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn scope_other_than_build_rejected() {
        let f = fixture();
        let other = "https://api.example.org";
        let (body, signature) = sign_account_identity(&f.account, &f.identity).unwrap();
        assert_eq!(
            verify_account_identity(&body, &signature.to_bytes(), other),
            Err(ErrorCode::ServiceScopeMismatch)
        );
        let (body, signature) = sign_routing_binding(&f.account, &f.binding).unwrap();
        assert_eq!(
            verify_routing_binding(&body, &signature.to_bytes(), &f.identity, other),
            Err(ErrorCode::ServiceScopeMismatch)
        );
        let (body, signature) = sign_device_certificate(&f.account, &f.certificate).unwrap();
        assert_eq!(
            verify_device_certificate(&body, &signature.to_bytes(), &f.identity, other),
            Err(ErrorCode::ServiceScopeMismatch)
        );
    }

    #[test]
    fn service_scope_byte_rule() {
        for scope in [
            "https://API.kamori.app",
            "https://api.kamori.app/",
            "https://api kamori.app",
            "https://api.kamori.app\u{e9}",
        ] {
            let f = fixture();
            let identity = AccountIdentity {
                service_scope: scope.into(),
                ..f.identity
            };
            let (body, signature) = sign_account_identity(&f.account, &identity).unwrap();
            assert_eq!(
                verify_account_identity(&body, &signature.to_bytes(), scope),
                Err(ErrorCode::EncodingNonCanonical),
                "{scope}"
            );
        }
    }

    #[test]
    fn invalid_mlkem_encapsulation_key_rejected() {
        let f = fixture();
        // A signed identity whose recovery key's first ML-KEM coefficient is 0xFFF.
        let mut body = f.identity.encode_body();
        let offset = 2 + SCOPE.len() + 4 + 1986 + 2;
        body[offset] = 0xFF;
        body[offset + 1] |= 0x0F;
        let signature =
            sig::sign(&f.account, Purpose::AccountIdentity, SigAlg::Hybrid, &body).unwrap();
        assert_eq!(
            verify_account_identity(&body, &signature.to_bytes(), SCOPE),
            Err(ErrorCode::PublicKeyInvalid)
        );
        let mut body = f.certificate.encode_body();
        let offset = 2 + SCOPE.len() + 32 + 4 + 16 + 4 + 1986 + 2 + 4;
        body[offset] = 0xFF;
        body[offset + 1] |= 0x0F;
        let signature = sig::sign(
            &f.account,
            Purpose::DeviceCertificate,
            SigAlg::Hybrid,
            &body,
        )
        .unwrap();
        assert_eq!(
            verify_device_certificate(&body, &signature.to_bytes(), &f.identity, SCOPE),
            Err(ErrorCode::PublicKeyInvalid)
        );
    }

    #[test]
    fn counter_zero_rejected() {
        let f = fixture();
        let signed = |purpose, body: &[u8]| {
            sig::sign(&f.account, purpose, SigAlg::Hybrid, body)
                .unwrap()
                .to_bytes()
        };
        let at =
            |offset: usize, body: &mut Vec<u8>| body[offset..offset + 4].copy_from_slice(&[0; 4]);
        let mut body = f.identity.encode_body();
        at(2 + SCOPE.len(), &mut body);
        assert_eq!(
            verify_account_identity(&body, &signed(Purpose::AccountIdentity, &body), SCOPE),
            Err(ErrorCode::EncodingNonCanonical)
        );
        for offset in [
            2 + SCOPE.len() + 32,
            2 + SCOPE.len() + 32 + 4 + 16,
            2 + SCOPE.len() + 32 + 4 + 16 + 4 + 1986 + 2,
        ] {
            let mut body = f.certificate.encode_body();
            at(offset, &mut body);
            assert_eq!(
                verify_device_certificate(
                    &body,
                    &signed(Purpose::DeviceCertificate, &body),
                    &f.identity,
                    SCOPE
                ),
                Err(ErrorCode::EncodingNonCanonical),
                "{offset}"
            );
        }
    }

    #[test]
    fn device_modules_rules() {
        let f = fixture();
        let encoded = |modules: &[&str]| {
            let certificate = DeviceCertificate {
                device_modules: modules.iter().map(|m| (*m).to_owned()).collect(),
                ..f.certificate.clone()
            };
            certificate.encode_body()
        };
        let body = encoded(&["pim", "notes"]);
        let at = body.len() - 4 - 8 - 16;
        assert_eq!(
            hex::encode(&body[at..at + 16]),
            "00000002000370696d00056e6f746573"
        );
        // A list written by hand: count, then u16(len) ‖ id for each element.
        let with_list = |elements: &[&[u8]], count: u32| {
            let mut out = body[..at].to_vec();
            out.extend_from_slice(&count.to_be_bytes());
            for element in elements {
                out.extend_from_slice(&u16::try_from(element.len()).unwrap().to_be_bytes());
                out.extend_from_slice(element);
            }
            out.extend_from_slice(&body[at + 16..]);
            out
        };
        let long = [b'a'; 33];
        let seventeen: Vec<String> = (0..17).map(|n| format!("m{n:02}")).collect();
        let seventeen: Vec<&[u8]> = seventeen.iter().map(|m| m.as_bytes()).collect();
        for (name, list, count, code) in [
            ("empty", vec![], 0, ErrorCode::EncodingNonCanonical),
            (
                "repeated",
                vec![&b"pim"[..], b"pim"],
                2,
                ErrorCode::EncodingNonCanonical,
            ),
            (
                "unordered",
                vec![&b"notes"[..], b"pim"],
                2,
                ErrorCode::EncodingNonCanonical,
            ),
            (
                "capital",
                vec![&b"Pim"[..]],
                1,
                ErrorCode::EncodingNonCanonical,
            ),
            (
                "digit first",
                vec![&b"2fa"[..]],
                1,
                ErrorCode::EncodingNonCanonical,
            ),
            (
                "length 0",
                vec![&b""[..]],
                1,
                ErrorCode::EncodingNonCanonical,
            ),
            (
                "length 33",
                vec![&long[..]],
                1,
                ErrorCode::EncodingLengthExceeded,
            ),
            (
                "17 elements",
                seventeen.clone(),
                17,
                ErrorCode::EncodingLengthExceeded,
            ),
        ] {
            let body = with_list(&list, count);
            let signature = sig::sign(
                &f.account,
                Purpose::DeviceCertificate,
                SigAlg::Hybrid,
                &body,
            )
            .unwrap();
            assert_eq!(
                verify_device_certificate(&body, &signature.to_bytes(), &f.identity, SCOPE),
                Err(code),
                "{name}"
            );
        }
        // The largest list: 16 ids of 32 bytes.
        let sixteen: Vec<String> = (0..16)
            .map(|n| format!("m{n:02}{}", "x".repeat(29)))
            .collect();
        let certificate = DeviceCertificate {
            device_modules: sixteen,
            ..f.certificate.clone()
        };
        let (body, signature) = sign_device_certificate(&f.account, &certificate).unwrap();
        assert_eq!(
            verify_device_certificate(&body, &signature.to_bytes(), &f.identity, SCOPE)
                .map(|c| c.device_modules.len()),
            Ok(16)
        );
    }

    #[test]
    fn sign_refuses_modules_it_would_not_verify() {
        let f = fixture();
        let seventeen: Vec<String> = (0..17).map(|n| format!("m{n:02}")).collect();
        for (modules, code) in [
            (vec![], ErrorCode::EncodingNonCanonical),
            (vec!["Pim".to_owned()], ErrorCode::EncodingNonCanonical),
            (
                vec!["pim".to_owned(), "pim".to_owned()],
                ErrorCode::EncodingNonCanonical,
            ),
            (vec!["x".repeat(33)], ErrorCode::EncodingLengthExceeded),
            (seventeen, ErrorCode::EncodingLengthExceeded),
        ] {
            let certificate = DeviceCertificate {
                device_modules: modules.clone(),
                ..f.certificate.clone()
            };
            assert_eq!(
                sign_device_certificate(&f.account, &certificate).err(),
                Some(code),
                "{modules:?}"
            );
        }
    }

    #[test]
    fn module_id_rule() {
        for good in ["pim", "notes", "a", "drive-2", &"x".repeat(32)] {
            assert!(is_module_id(good.as_bytes()), "{good}");
        }
        for bad in ["", "Pim", "2fa", "-a", "a_b", "a b", "é", &"x".repeat(33)] {
            assert!(!is_module_id(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn certificate_succession_follows_the_table() {
        let old = DeviceCertificate {
            cert_generation: 4,
            kem_generation: 4,
            ..fixture().certificate
        };
        let other_kem = KemPublicKey::from_private_seed(&[5; 32]);
        // The modules and the date alone.
        let reissued = DeviceCertificate {
            cert_generation: 5,
            device_modules: vec!["drive".into()],
            issued_at: 1,
            ..old.clone()
        };
        let renewed = DeviceCertificate {
            cert_generation: 5,
            kem_generation: 5,
            kem_public_key: other_kem.clone(),
            ..old.clone()
        };
        let skipped = DeviceCertificate {
            cert_generation: 9,
            kem_generation: 9,
            ..renewed.clone()
        };
        for new in [&reissued, &renewed, &skipped] {
            assert_eq!(check_certificate_succession(&old, new), Ok(()));
        }
        let check = |edit: &dyn Fn(&mut DeviceCertificate)| {
            let mut new = renewed.clone();
            edit(&mut new);
            check_certificate_succession(&old, &new)
        };
        // Row 1.
        for edit in [
            &(|c: &mut DeviceCertificate| c.device_id = Uuid::from_u128(5))
                as &dyn Fn(&mut DeviceCertificate),
            &|c| c.account_identity_hash = [7; 32],
            &|c| c.service_scope = "https://api.example.org".into(),
        ] {
            assert_eq!(check(edit), Err(ErrorCode::IdentityMismatch));
        }
        // Row 2.
        let other_key = SigningKey::from_seed(&[9; 32]).public_key();
        assert_eq!(
            check(&|c| c.sig_public_key = other_key.clone()),
            Err(ErrorCode::DeviceKeyChanged)
        );
        // Rows 3 and 4.
        for edit in [
            &(|c: &mut DeviceCertificate| c.cert_generation = 4) as &dyn Fn(&mut DeviceCertificate),
            &|c| c.cert_generation = 3,
            &|c| c.kem_generation = 3,
        ] {
            assert_eq!(check(edit), Err(ErrorCode::GenerationNotIncreasing));
        }
        // Row 5: another key of the same generation, the same key of a
        // higher one.
        assert_eq!(
            check(&|c| c.kem_generation = 4),
            Err(ErrorCode::KemGenerationMismatch)
        );
        assert_eq!(
            check(&|c| c.kem_public_key = old.kem_public_key.clone()),
            Err(ErrorCode::KemGenerationMismatch)
        );
    }

    #[test]
    fn binding_for_other_identity_rejected() {
        let f = fixture();
        let other = AccountIdentity {
            identity_generation: 2,
            ..f.identity.clone()
        };
        // Signed by the right key but naming another identity, or another generation.
        let binding = RoutingBinding {
            account_identity_hash: other.hash(),
            ..f.binding.clone()
        };
        let (body, signature) = sign_routing_binding(&f.account, &binding).unwrap();
        assert_eq!(
            verify_routing_binding(&body, &signature.to_bytes(), &f.identity, SCOPE),
            Err(ErrorCode::IdentityMismatch)
        );
        let binding = RoutingBinding {
            identity_generation: 2,
            ..f.binding.clone()
        };
        let (body, signature) = sign_routing_binding(&f.account, &binding).unwrap();
        assert_eq!(
            verify_routing_binding(&body, &signature.to_bytes(), &f.identity, SCOPE),
            Err(ErrorCode::IdentityMismatch)
        );
        let certificate = DeviceCertificate {
            account_identity_hash: other.hash(),
            ..f.certificate.clone()
        };
        let (body, signature) = sign_device_certificate(&f.account, &certificate).unwrap();
        assert_eq!(
            verify_device_certificate(&body, &signature.to_bytes(), &f.identity, SCOPE),
            Err(ErrorCode::IdentityMismatch)
        );
    }

    #[test]
    fn every_cut_is_an_error_not_a_panic() {
        // Review Focus 3, for all three bodies. Past a public key every parse
        // expands the ML-DSA matrix, slow in a debug build, so the strict parse runs
        // at every length up to the first key, around every field boundary and at
        // every 31st byte; the whole verification (with a signature of the uncut
        // body) around the boundaries and at every 97th byte.
        let f = fixture();
        let (identity, identity_sig) = sign_account_identity(&f.account, &f.identity).unwrap();
        let (binding, binding_sig) = sign_routing_binding(&f.account, &f.binding).unwrap();
        let (certificate, certificate_sig) =
            sign_device_certificate(&f.account, &f.certificate).unwrap();
        let near =
            |len: usize, boundaries: &[usize]| boundaries.iter().any(|b| b.abs_diff(len) <= 1);
        let parsed = |len: usize, first_key: usize, boundaries: &[usize]| {
            len <= first_key || len.is_multiple_of(31) || near(len, boundaries)
        };
        let sampled =
            |len: usize, boundaries: &[usize]| len.is_multiple_of(97) || near(len, boundaries);
        let scope = 2 + SCOPE.len();
        let identity_boundaries = [
            scope,
            scope + 4,
            scope + 4 + 1986,
            scope + 4 + 1986 + 2,
            scope + 4 + 1986 + 2 + 1216,
        ];
        for len in 0..identity.len() {
            if parsed(len, scope + 4, &identity_boundaries) {
                assert!(AccountIdentity::decode(&identity[..len]).is_err(), "{len}");
            }
            if sampled(len, &identity_boundaries) {
                assert!(
                    verify_account_identity(&identity[..len], &identity_sig.to_bytes(), SCOPE)
                        .is_err(),
                    "{len}"
                );
            }
        }
        for len in 0..binding.len() {
            assert!(RoutingBinding::decode(&binding[..len]).is_err(), "{len}");
            assert!(
                verify_routing_binding(
                    &binding[..len],
                    &binding_sig.to_bytes(),
                    &f.identity,
                    SCOPE
                )
                .is_err()
            );
        }
        let certificate_boundaries = [
            scope + 32 + 4 + 16 + 4,
            scope + 32 + 4 + 16 + 4 + 1986 + 2 + 4 + 1216,
        ];
        for len in 0..certificate.len() {
            if parsed(len, certificate_boundaries[0], &certificate_boundaries) {
                assert!(
                    DeviceCertificate::decode(&certificate[..len]).is_err(),
                    "{len}"
                );
            }
            if sampled(len, &certificate_boundaries) {
                assert!(
                    verify_device_certificate(
                        &certificate[..len],
                        &certificate_sig.to_bytes(),
                        &f.identity,
                        SCOPE
                    )
                    .is_err(),
                    "{len}"
                );
            }
        }
    }
}
