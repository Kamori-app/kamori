//! The registry of v2 domain labels (document 1, «Реестр меток»).
//!
//! Every `kamori/v2…` string of the core crates lives here and nowhere else: a
//! test walks `packages/*/src` and fails on such a literal outside this file.
//! A label is ASCII from `a–z`, `0–9`, `/`, `-`, 1 to 64 bytes, so
//! `label ‖ 0x00 ‖ context` in `derive` parses one way only.

/// The ML-DSA-65 context string.
pub const MLDSA_CONTEXT: &str = "kamori/v2";

pub const ACCOUNT_SIGNING_SEED: &str = "kamori/v2/account/signing-seed";
pub const ACCOUNT_RECOVERY_KEM_SEED: &str = "kamori/v2/account/recovery-kem-seed";
pub const ACCOUNT_SETTINGS_KEY: &str = "kamori/v2/account/settings-key";
pub const ACCOUNT_TRUST_EXPORT_KEY: &str = "kamori/v2/account/trust-export-key";

pub const SIG_ED25519_SEED: &str = "kamori/v2/sig/ed25519-seed";
pub const SIG_MLDSA65_SEED: &str = "kamori/v2/sig/ml-dsa-65-seed";

// The prefixes of signed messages, one per purpose of `kamori_crypto::purpose`.
pub const SIG_ACCOUNT_IDENTITY: &str = "kamori/v2/sig/account-identity";
pub const SIG_ROUTING_BINDING: &str = "kamori/v2/sig/routing-binding";
pub const SIG_DEVICE_CERTIFICATE: &str = "kamori/v2/sig/device-certificate";
pub const SIG_DEVICE_REVOCATION: &str = "kamori/v2/sig/device-revocation";
pub const SIG_MEMBERSHIP_MANIFEST: &str = "kamori/v2/sig/membership-manifest";
pub const SIG_INVITE_GRANT: &str = "kamori/v2/sig/invite-grant";
pub const SIG_INVITE_CLAIM: &str = "kamori/v2/sig/invite-claim";
pub const SIG_INVITE_REVOCATION: &str = "kamori/v2/sig/invite-revocation";
pub const SIG_ROTATION_COMMITMENT: &str = "kamori/v2/sig/rotation-commitment";
pub const SIG_PACKAGE_GRANT: &str = "kamori/v2/sig/package-grant";
pub const SIG_CHECKPOINT: &str = "kamori/v2/sig/checkpoint";
pub const SIG_LOG_CONTROL: &str = "kamori/v2/sig/log-control";
pub const SIG_LOG_ENTRY: &str = "kamori/v2/sig/log-entry";
pub const SIG_OWNERSHIP_OFFER: &str = "kamori/v2/sig/ownership-offer";
pub const SIG_OWNERSHIP_ACCEPTANCE: &str = "kamori/v2/sig/ownership-acceptance";
pub const SIG_RECOVERY_INTENT: &str = "kamori/v2/sig/recovery-intent";
pub const SIG_RECOVERY_FINALIZE: &str = "kamori/v2/sig/recovery-finalize";
pub const SIG_RECOVERY_ABORT: &str = "kamori/v2/sig/recovery-abort";
pub const SIG_RECOVERY_PROOF: &str = "kamori/v2/sig/recovery-proof";
pub const SIG_TRUST_EXPORT: &str = "kamori/v2/sig/trust-export";

pub const OPAQUE_MASTER_KEY_WRAP_KEY: &str = "kamori/v2/opaque/master-key-wrap-key";
/// Reserved: a future optional MK wrap under a passkey's WebAuthn PRF output
/// (document 1, «Другие упаковки MK»). Nothing uses it in stage 4.
pub const PASSKEY_PRF_MASTER_KEY_WRAP_KEY: &str = "kamori/v2/passkey-prf/master-key-wrap-key";

pub const INVITE_LOOKUP_ID: &str = "kamori/v2/invite/lookup-id";
pub const INVITE_PAYLOAD_KEY: &str = "kamori/v2/invite/payload-key";
pub const INVITE_SIGNING_SEED: &str = "kamori/v2/invite/signing-seed";

pub const EPOCH_STREAM_KEY: &str = "kamori/v2/epoch/stream-key";
pub const EPOCH_METADATA_KEY: &str = "kamori/v2/epoch/metadata-key";
pub const EPOCH_EPHEMERAL_KEY: &str = "kamori/v2/epoch/ephemeral-key";
pub const EPOCH_KEY_COMMITMENT: &str = "kamori/v2/epoch/key-commitment";

pub const HPKE_KEY_PACKAGE: &str = "kamori/v2/hpke/key-package";
pub const HPKE_PAIRING: &str = "kamori/v2/hpke/pairing";
pub const PAIRING_PSK_ID: &str = "kamori/v2/pairing/psk-id";

pub const AEAD_MASTER_KEY_WRAP: &str = "kamori/v2/aead/master-key-wrap";
/// Reserved: the AAD of that future passkey wrap. Nothing uses it in stage 4.
pub const AEAD_MASTER_KEY_WRAP_PASSKEY: &str = "kamori/v2/aead/master-key-wrap-passkey";
pub const AEAD_INVITE_PAYLOAD: &str = "kamori/v2/aead/invite-payload";
pub const AEAD_LOG_ENTRY: &str = "kamori/v2/aead/log-entry";
pub const AEAD_SPACE_METADATA: &str = "kamori/v2/aead/space-metadata";
pub const AEAD_EPHEMERAL: &str = "kamori/v2/aead/ephemeral";
pub const AEAD_SETTINGS: &str = "kamori/v2/aead/settings";
pub const AEAD_SECRET_VAULT: &str = "kamori/v2/aead/secret-vault";

pub const HASH_PUBLIC_KEY: &str = "kamori/v2/hash/public-key";
pub const HASH_ACCOUNT_IDENTITY: &str = "kamori/v2/hash/account-identity";
pub const HASH_DEVICE_CERTIFICATE: &str = "kamori/v2/hash/device-certificate";
pub const HASH_LOG_ENTRY: &str = "kamori/v2/hash/log-entry";
pub const HASH_CHAIN_GENESIS: &str = "kamori/v2/hash/chain-genesis";
pub const HASH_MANIFEST_GENESIS: &str = "kamori/v2/hash/manifest-genesis";
pub const HASH_CHECKPOINT_GENESIS: &str = "kamori/v2/hash/checkpoint-genesis";
pub const HASH_DERIVED_RECORD_ID: &str = "kamori/v2/hash/derived-record-id";
/// The `op_id` of a stream carried into the next generation (2b «Открытие
/// следующего поколения»).
pub const HASH_GENERATION_CARRY: &str = "kamori/v2/hash/generation-carry";
pub const HASH_INVITE_GRANT: &str = "kamori/v2/hash/invite-grant";

// Reserved for the objects of document 2c (2b «Резервы для 2c»). Nothing uses
// them in stage 4.
pub const OBJECT_PART_KEY: &str = "kamori/v2/object/part-key";
pub const OBJECT_PART_NONCE: &str = "kamori/v2/object/part-nonce";
pub const HASH_OBJECT: &str = "kamori/v2/hash/object";
pub const HASH_OBJECT_PART: &str = "kamori/v2/hash/object-part";
pub const AEAD_OBJECT_PART: &str = "kamori/v2/aead/object-part";

/// Every label of the registry, in its order.
pub const ALL: &[&str] = &[
    MLDSA_CONTEXT,
    ACCOUNT_SIGNING_SEED,
    ACCOUNT_RECOVERY_KEM_SEED,
    ACCOUNT_SETTINGS_KEY,
    ACCOUNT_TRUST_EXPORT_KEY,
    SIG_ED25519_SEED,
    SIG_MLDSA65_SEED,
    SIG_ACCOUNT_IDENTITY,
    SIG_ROUTING_BINDING,
    SIG_DEVICE_CERTIFICATE,
    SIG_DEVICE_REVOCATION,
    SIG_MEMBERSHIP_MANIFEST,
    SIG_INVITE_GRANT,
    SIG_INVITE_CLAIM,
    SIG_INVITE_REVOCATION,
    SIG_ROTATION_COMMITMENT,
    SIG_PACKAGE_GRANT,
    SIG_CHECKPOINT,
    SIG_LOG_CONTROL,
    SIG_LOG_ENTRY,
    SIG_OWNERSHIP_OFFER,
    SIG_OWNERSHIP_ACCEPTANCE,
    SIG_RECOVERY_INTENT,
    SIG_RECOVERY_FINALIZE,
    SIG_RECOVERY_ABORT,
    SIG_RECOVERY_PROOF,
    SIG_TRUST_EXPORT,
    OPAQUE_MASTER_KEY_WRAP_KEY,
    PASSKEY_PRF_MASTER_KEY_WRAP_KEY,
    INVITE_LOOKUP_ID,
    INVITE_PAYLOAD_KEY,
    INVITE_SIGNING_SEED,
    EPOCH_STREAM_KEY,
    EPOCH_METADATA_KEY,
    EPOCH_EPHEMERAL_KEY,
    EPOCH_KEY_COMMITMENT,
    HPKE_KEY_PACKAGE,
    HPKE_PAIRING,
    PAIRING_PSK_ID,
    AEAD_MASTER_KEY_WRAP,
    AEAD_MASTER_KEY_WRAP_PASSKEY,
    AEAD_INVITE_PAYLOAD,
    AEAD_LOG_ENTRY,
    AEAD_SPACE_METADATA,
    AEAD_EPHEMERAL,
    AEAD_SETTINGS,
    AEAD_SECRET_VAULT,
    HASH_PUBLIC_KEY,
    HASH_ACCOUNT_IDENTITY,
    HASH_DEVICE_CERTIFICATE,
    HASH_LOG_ENTRY,
    HASH_CHAIN_GENESIS,
    HASH_MANIFEST_GENESIS,
    HASH_CHECKPOINT_GENESIS,
    HASH_DERIVED_RECORD_ID,
    HASH_GENERATION_CARRY,
    HASH_INVITE_GRANT,
    OBJECT_PART_KEY,
    OBJECT_PART_NONCE,
    HASH_OBJECT,
    HASH_OBJECT_PART,
    AEAD_OBJECT_PART,
];

/// The signature purposes: the labels that prefix a signed message.
pub const SIG_PURPOSES: &[&str] = &[
    SIG_ACCOUNT_IDENTITY,
    SIG_ROUTING_BINDING,
    SIG_DEVICE_CERTIFICATE,
    SIG_DEVICE_REVOCATION,
    SIG_MEMBERSHIP_MANIFEST,
    SIG_INVITE_GRANT,
    SIG_INVITE_CLAIM,
    SIG_INVITE_REVOCATION,
    SIG_ROTATION_COMMITMENT,
    SIG_PACKAGE_GRANT,
    SIG_CHECKPOINT,
    SIG_LOG_CONTROL,
    SIG_LOG_ENTRY,
    SIG_OWNERSHIP_OFFER,
    SIG_OWNERSHIP_ACCEPTANCE,
    SIG_RECOVERY_INTENT,
    SIG_RECOVERY_FINALIZE,
    SIG_RECOVERY_ABORT,
    SIG_RECOVERY_PROOF,
    SIG_TRUST_EXPORT,
];

/// Whether `label` has the registry's form: 1 to 64 bytes of `a–z`, `0–9`, `/`, `-`.
pub fn is_well_formed(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'/' || b == b'-')
}

/// Whether `label` is one of the registry's labels.
pub fn is_registered(label: &str) -> bool {
    ALL.contains(&label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn log_labels_of_document_2a_are_registered() {
        for (label, text) in [
            (HASH_CHAIN_GENESIS, "kamori/v2/hash/chain-genesis"),
            (HASH_MANIFEST_GENESIS, "kamori/v2/hash/manifest-genesis"),
            (HASH_CHECKPOINT_GENESIS, "kamori/v2/hash/checkpoint-genesis"),
            (HASH_DERIVED_RECORD_ID, "kamori/v2/hash/derived-record-id"),
        ] {
            assert_eq!(label, text);
            assert!(is_well_formed(label), "{label}");
            assert!(is_registered(label), "{label}");
        }
    }

    #[test]
    fn log_labels_of_document_2b_are_registered() {
        assert_eq!(HASH_GENERATION_CARRY, "kamori/v2/hash/generation-carry");
        assert!(is_well_formed(HASH_GENERATION_CARRY));
        assert!(is_registered(HASH_GENERATION_CARRY));
    }

    #[test]
    fn membership_labels_and_the_reserves_for_2c_are_registered() {
        for (label, text) in [
            (HASH_INVITE_GRANT, "kamori/v2/hash/invite-grant"),
            (OBJECT_PART_KEY, "kamori/v2/object/part-key"),
            (OBJECT_PART_NONCE, "kamori/v2/object/part-nonce"),
            (HASH_OBJECT, "kamori/v2/hash/object"),
            (HASH_OBJECT_PART, "kamori/v2/hash/object-part"),
            (AEAD_OBJECT_PART, "kamori/v2/aead/object-part"),
        ] {
            assert_eq!(label, text);
            assert!(is_well_formed(label), "{label}");
            assert!(is_registered(label), "{label}");
        }
    }

    /// The hash of a manifest, a checkpoint and a snapshot is their `entry_hash`
    /// (2a and 2b «Новые метки»).
    #[test]
    fn labels_the_log_does_without_are_gone() {
        for name in ["snapshot", "snapshot-set", "manifest", "checkpoint"] {
            let label = format!("{MLDSA_CONTEXT}/hash/{name}");
            assert!(!is_registered(&label), "{label}");
        }
    }

    /// The epoch keys go through the manifest: nothing hashes a package or a set
    /// of them. The two signature purposes stay reserved.
    #[test]
    fn labels_of_the_rotation_commitment_are_gone() {
        for name in ["key-package", "package-set", "rotation-commitment"] {
            let label = format!("{MLDSA_CONTEXT}/hash/{name}");
            assert!(!is_registered(&label), "{label}");
        }
        for purpose in [SIG_ROTATION_COMMITMENT, SIG_PACKAGE_GRANT] {
            assert!(SIG_PURPOSES.contains(&purpose), "{purpose}");
        }
    }

    #[test]
    fn labels_are_unique_and_in_alphabet() {
        let unique: BTreeSet<&str> = ALL.iter().copied().collect();
        assert_eq!(unique.len(), ALL.len(), "a label repeats");
        for label in ALL {
            assert!(is_well_formed(label), "{label}");
            assert!(label.starts_with(MLDSA_CONTEXT), "{label}");
        }
        // Twenty purposes, each also in the registry.
        assert_eq!(SIG_PURPOSES.len(), 20);
        for purpose in SIG_PURPOSES {
            assert!(is_registered(purpose), "{purpose}");
            assert!(purpose.starts_with("kamori/v2/sig/"), "{purpose}");
        }
        assert!(!is_well_formed(""));
        assert!(!is_well_formed("Kamori/v2"));
        assert!(!is_well_formed("kamori/v2\0x"));
        assert!(!is_well_formed(&"a".repeat(65)));
        assert!(is_well_formed(&"a".repeat(64)));
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("read source directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn no_v2_label_literal_outside_labels() {
        let packages = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("packages directory");
        let this_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/labels.rs");
        let mut files = Vec::new();
        for entry in fs::read_dir(packages).expect("read packages") {
            let src = entry.expect("package entry").path().join("src");
            if src.is_dir() {
                rust_files(&src, &mut files);
            }
        }
        assert!(
            files.len() > 10,
            "the walk found too few sources: {}",
            files.len()
        );
        let needle = concat!("\"kamori", "/v2");
        let offenders: Vec<String> = files
            .iter()
            .filter(|path| **path != this_file)
            .filter(|path| {
                fs::read_to_string(path)
                    .expect("read source")
                    .contains(needle)
            })
            .map(|path| path.display().to_string())
            .collect();
        assert_eq!(offenders, Vec::<String>::new());
    }
}
