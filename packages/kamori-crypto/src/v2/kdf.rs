//! Key derivation and the labelled hash of document 1 («Функция вывода»).

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::labels;

/// `HKDF-SHA256(salt = 32 zero bytes, IKM = ikm, info = label ‖ 0x00 ‖ context, L = 32)`.
///
/// `label` is a constant of `kamori_crypto::labels`; the zero byte cannot occur in
/// it, so the info string parses one way only. A label of another form panics:
/// it is a programming error, never input.
pub fn derive(ikm: &[u8], label: &str, context: &[u8]) -> Zeroizing<[u8; 32]> {
    assert!(labels::is_well_formed(label), "malformed label {label:?}");
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[label.as_bytes(), &[0u8], context], okm.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    okm
}

/// Plain SHA-256, without a label: the `ciphertext_sha256` of a log entry and
/// the `state_sha256` of a checkpoint (document 2a).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `H(label, data) = SHA-256(u8(len(label)) ‖ label ‖ data)`.
pub fn h(label: &str, data: &[u8]) -> [u8; 32] {
    assert!(labels::is_well_formed(label), "malformed label {label:?}");
    let mut hasher = Sha256::new();
    hasher.update([label.len() as u8]);
    hasher.update(label.as_bytes());
    hasher.update(data);
    hasher.finalize().into()
}
