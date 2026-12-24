//! Runs every committed v2 vector file through the core's own runner, and checks
//! that the runner refuses input that is not a vector file.

use std::fs;
use std::path::PathBuf;

use kamori_crypto::CryptoEngine;
use kamori_crypto::v2::error::ErrorCode;
use kamori_crypto::v2::kdf;
use kamori_crypto::v2::vectors::run;

fn vector_files() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("vectors/v2 exists")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

/// The account code's vector files, which only a build with the
/// `vectors-account` feature runs (the web engine module has it off).
const ACCOUNT_FILES: [&str; 4] = [
    "password-policy.json",
    "invite-secret.json",
    "kit-invite.json",
    "master-key-wrap.json",
];

fn in_this_build(file: &str) -> bool {
    cfg!(feature = "vectors-account") || !ACCOUNT_FILES.contains(&file)
}

#[test]
fn every_vector_file_passes() {
    let files = vector_files();
    assert!(!files.is_empty(), "no vector files under vectors/v2");
    for path in files {
        let bytes = fs::read(&path).expect("read vector file");
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("name");
        if !in_this_build(name) {
            // A build without the account code refuses the file by its own
            // code, never with a report of zero failures.
            assert_eq!(
                run(&bytes).err(),
                Some(ErrorCode::VectorFileNotInModule),
                "{name}"
            );
            continue;
        }
        let report =
            run(&bytes).unwrap_or_else(|code| panic!("{}: {}", path.display(), code.as_str()));
        assert_eq!(
            Some(report.file.as_str()),
            path.file_stem().and_then(|stem| stem.to_str())
        );
        assert!(report.passed > 0, "{}: no case ran", path.display());
        assert_eq!(report.failed, Vec::<String>::new(), "{}", path.display());
        if cfg!(feature = "vectors") {
            assert_eq!(report.skipped, 0, "{}", path.display());
        }
    }
}

#[test]
fn derive_matches_hkdf_shape() {
    let ikm: Vec<u8> = (0u8..32).collect();
    let expected = CryptoEngine::hkdf_sha256(&ikm, None, b"kamori/v2/account/signing-seed\0");
    assert_eq!(
        *kdf::derive(&ikm, "kamori/v2/account/signing-seed", b""),
        expected
    );
    // A context follows the zero byte, and a zero salt of 32 bytes is HKDF's default.
    let expected =
        CryptoEngine::hkdf_sha256(&ikm, Some(&[0u8; 32]), b"kamori/v2/epoch/stream-key\0ctx");
    assert_eq!(
        *kdf::derive(&ikm, "kamori/v2/epoch/stream-key", b"ctx"),
        expected
    );
}

#[test]
fn h_prefixes_the_label_length() {
    use sha2::{Digest, Sha256};
    let mut input = vec![26u8];
    input.extend_from_slice(b"kamori/v2/hash/key-package");
    input.extend_from_slice(b"data");
    let expected: [u8; 32] = Sha256::digest(&input).into();
    assert_eq!(kdf::h("kamori/v2/hash/key-package", b"data"), expected);
}

#[test]
fn runner_refuses_what_is_not_a_vector_file() {
    let not_files: [&[u8]; 8] = [
        b"",
        b"not json",
        br#"[]"#,
        br#"{"format":1,"file":"kdf"}"#,
        br#"{"format":1,"file":"unknown","cases":[]}"#,
        br#"{"format":2,"file":"kdf","cases":[]}"#,
        br#"{"format":1,"file":"kdf","cases":[]}"#,
        br#"{"format":1,"file":"kdf","cases":[{"id":"x","class":"sometimes","input":{},"expect":{}}]}"#,
    ];
    for bytes in not_files {
        assert_eq!(
            run(bytes).err(),
            Some(ErrorCode::VectorFileMalformed),
            "{}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn runner_refuses_a_schema_nested_too_deep_or_too_long() {
    let deep = format!("{}u8", "optional:".repeat(200_000));
    let five = format!("{}u8", "optional:".repeat(5));
    let long = format!("bytes16:{}", "1".repeat(300));
    for schema in [deep, five, long] {
        let bytes = tampered("transcript.json", "transcript-001", |case| {
            case["input"]["schema"] = serde_json::json!([schema]);
        });
        assert_eq!(run(&bytes).err(), Some(ErrorCode::VectorFileMalformed));
    }
    // Four levels is the most a schema of transcript.json uses, and it still parses.
    let four = format!("{}u8", "optional:".repeat(4));
    let bytes = tampered("transcript.json", "transcript-001", |case| {
        case["input"]["schema"] = serde_json::json!([four]);
    });
    assert!(run(&bytes).is_ok());
}

#[test]
fn runner_refuses_odd_length_hex() {
    let file = br#"{"format":1,"file":"kdf","cases":[{"id":"kdf-odd","class":"deterministic","description":"odd hex",
        "input":{"fn":"h","label":"kamori/v2/hash/key-package","data":"abc"},
        "expect":{"ok":{"hash":"00"}}}]}"#;
    assert_eq!(run(file).err(), Some(ErrorCode::VectorFileMalformed));
}

#[test]
fn runner_reports_a_wrong_answer_as_failed_not_as_malformed() {
    let file = br#"{"format":1,"file":"kdf","cases":[{"id":"kdf-wrong","class":"deterministic","description":"wrong",
        "input":{"fn":"h","label":"kamori/v2/hash/key-package","data":""},
        "expect":{"ok":{"hash":"0000000000000000000000000000000000000000000000000000000000000000"}}}]}"#;
    let report = run(file).expect("well-formed file");
    assert_eq!(report.failed, vec!["kdf-wrong".to_string()]);
    assert_eq!(report.passed, 0);
}

#[test]
fn runner_refuses_a_class_the_file_does_not_have() {
    // kdf has deterministic cases only: a fixed-randomness case would be skipped in a
    // shipped build and leave a report without failures.
    let file = br#"{"format":1,"file":"kdf","cases":[{"id":"x","class":"fixed-randomness","input":{},"expect":{"ok":{}}}]}"#;
    assert_eq!(run(file).err(), Some(ErrorCode::VectorFileMalformed));
}

#[test]
fn runner_refuses_duplicate_case_ids() {
    let case = r#"{"id":"kdf-dup","class":"deterministic","description":"d",
        "input":{"fn":"h","label":"kamori/v2/hash/key-package","data":""},
        "expect":{"ok":{"hash":"00"}}}"#;
    let file = format!(r#"{{"format":1,"file":"kdf","cases":[{case},{case}]}}"#);
    assert_eq!(
        run(file.as_bytes()).err(),
        Some(ErrorCode::VectorFileMalformed)
    );
}

/// Changes one expected value of a committed file and returns the new bytes.
fn tampered(file: &str, id: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/v2")
        .join(file);
    let mut root: serde_json::Value =
        serde_json::from_slice(&fs::read(path).expect("read")).expect("json");
    let case = root["cases"]
        .as_array_mut()
        .expect("cases")
        .iter_mut()
        .find(|case| case["id"] == id)
        .expect("case id");
    edit(case);
    serde_json::to_vec(&root).expect("serialize")
}

fn flip_hex(value: &mut serde_json::Value) {
    let text = value.as_str().expect("hex").to_owned();
    let last = if text.ends_with('0') { '1' } else { '0' };
    *value = serde_json::Value::String(format!("{}{last}", &text[..text.len() - 1]));
}

#[test]
fn tampered_cases_are_reported_failed() {
    let cases = [
        ("sig-keys.json", "sig-keys-001", "/expect/ok/key_hash"),
        ("sig-hybrid.json", "sig-verify-001", "/input/body"),
        ("sig-hybrid.json", "sig-ed25519-001", "/expect/ok/signature"),
        ("transcript.json", "transcript-005", "/expect/ok/values/0"),
        ("transcript.json", "transcript-007", "/input/bytes"),
        ("tlv.json", "tlv-006", "/expect/ok/plaintext"),
        ("tlv.json", "tlv-001", "/input/block"),
        (
            "account-identity.json",
            "identity-001",
            "/expect/ok/account_identity_hash",
        ),
        ("account-identity.json", "identity-003", "/input/body"),
        ("routing-binding.json", "binding-001", "/input/signature"),
        (
            "routing-binding.json",
            "server-001",
            "/input/certificate_body",
        ),
        (
            "device-certificate.json",
            "certificate-001",
            "/expect/ok/device_certificate_hash",
        ),
        (
            "certificate-succession.json",
            "renewal-001",
            "/input/new/signature",
        ),
        (
            "transcript.json",
            "transcript-identity-001",
            "/expect/ok/key_hash",
        ),
        ("key-package.json", "package-open-001", "/input/package"),
        ("key-package.json", "package-info-002", "/expect/ok/info"),
        ("epoch-packages.json", "epoch-package-001", "/input/package"),
        (
            "epoch-packages.json",
            "epoch-package-003",
            "/expect/ok/epoch_key",
        ),
        (
            "key-package.json",
            "epoch-keys-001",
            "/expect/ok/key_commitment",
        ),
        ("hpke-psk.json", "psk-open-001", "/input/ct"),
        (
            "master-key-wrap.json",
            "unwrap-001",
            "/input/account_identity_hash",
        ),
        (
            "master-key-wrap.json",
            "account-keys-001",
            "/expect/ok/trust_export_key",
        ),
        (
            "invite-secret.json",
            "invite-secret-001",
            "/expect/ok/lookup_id",
        ),
        ("invite-secret.json", "link-001", "/expect/ok/secret"),
        ("kit-invite.json", "kit-as-kit-001", "/expect/ok/master_key"),
        (
            "password-policy.json",
            "normalize-002",
            "/expect/ok/normalized",
        ),
        (
            "password-policy.json",
            "sign-in-001",
            "/expect/ok/opaque_input",
        ),
    ];
    for (file, id, pointer) in cases {
        if !in_this_build(file) {
            continue;
        }
        let bytes = tampered(file, id, |case| {
            flip_hex(case.pointer_mut(pointer).expect("field"))
        });
        let report = run(&bytes).expect("still well-formed");
        assert_eq!(report.failed, vec![id.to_string()], "{file} {id}");
    }
    // A negative case whose expected code is another one fails too: "any error" never counts.
    for (file, id) in [
        ("sig-hybrid.json", "sig-neg-001"),
        ("sig-hybrid.json", "sig-log-001"),
        ("routing-binding.json", "server-neg-001"),
        ("certificate-succession.json", "renewal-neg-001"),
        ("routing-binding.json", "server-neg-009"),
        ("device-certificate.json", "certificate-field-006"),
        ("key-package.json", "package-neg-001"),
        ("hpke-psk.json", "psk-neg-004"),
        ("master-key-wrap.json", "unwrap-neg-002"),
        ("invite-secret.json", "invite-words-neg-003"),
        ("kit-invite.json", "kit-as-invite-001"),
        ("password-policy.json", "check-neg-008"),
    ] {
        if !in_this_build(file) {
            continue;
        }
        let bytes = tampered(file, id, |case| {
            case["expect"]["error"] = serde_json::Value::String("identity_mismatch".into());
        });
        assert_eq!(
            run(&bytes).expect("well-formed").failed,
            vec![id.to_string()],
            "{file} {id}"
        );
    }
}

#[test]
fn server_checks_accept_generated_vectors() {
    // The server's sign-up and enrollment vectors: one of each accepted, each refusal with its own code.
    let bytes =
        fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2/routing-binding.json"))
            .expect("read");
    let file: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let server: Vec<_> = file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|case| {
            case["input"]["fn"] == "signup" || case["input"]["fn"] == "device_enrollment"
        })
        .collect();
    assert_eq!(server.len(), 15);
    assert_eq!(
        server
            .iter()
            .filter(|case| case["expect"].get("ok").is_some())
            .count(),
        4
    );
    let report = run(&bytes).expect("well-formed");
    assert!(report.failed.is_empty(), "{report:?}");
}

#[test]
fn runner_refuses_a_scope_it_would_not_verify() {
    let long_scopes = ["a".repeat(256), "a".repeat(70_000)];
    let scopes = ["https://API.kamori.app", "https://api.kamori.app/", ""]
        .into_iter()
        .chain(long_scopes.iter().map(String::as_str));
    for scope in scopes {
        let bytes = tampered("account-identity.json", "identity-001", |case| {
            case["input"]["service_scope"] = serde_json::Value::String(scope.into());
        });
        assert_eq!(
            run(&bytes).err(),
            Some(ErrorCode::VectorFileMalformed),
            "{scope:?}"
        );
    }
}

#[test]
fn every_field_of_each_structure_has_a_substitution_case() {
    for (file, prefix, fields) in [
        ("account-identity.json", "identity-field-", 6),
        ("routing-binding.json", "binding-field-", 5),
        ("device-certificate.json", "certificate-field-", 12),
    ] {
        let bytes = fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("vectors/v2")
                .join(file),
        )
        .expect("read");
        let file_json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let cases: Vec<_> = file_json["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .filter(|case| case["id"].as_str().is_some_and(|id| id.starts_with(prefix)))
            .collect();
        assert_eq!(cases.len(), fields, "{file}");
        assert!(
            cases
                .iter()
                .all(|case| case["expect"]["error"] == "signature_invalid"),
            "{file}"
        );
    }
}

#[test]
fn a_context_identity_that_does_not_verify_is_malformed() {
    // A structure case rests on its identity; a broken one is a broken file, not
    // a failed case.
    let bytes = tampered("routing-binding.json", "binding-001", |case| {
        flip_hex(&mut case["input"]["identity_signature"])
    });
    assert_eq!(run(&bytes).err(), Some(ErrorCode::VectorFileMalformed));
}

#[test]
fn package_seal_cases_are_fixed_randomness_and_nothing_else_is() {
    // A seal marked deterministic, and an open marked fixed-randomness, make the
    // file malformed in both builds.
    for (file, id, class) in [
        ("key-package.json", "package-seal-001", "deterministic"),
        ("key-package.json", "package-open-001", "fixed-randomness"),
        ("hpke-psk.json", "psk-seal-001", "deterministic"),
        ("hpke-psk.json", "psk-neg-001", "fixed-randomness"),
        ("master-key-wrap.json", "wrap-001", "deterministic"),
        ("master-key-wrap.json", "unwrap-001", "fixed-randomness"),
    ] {
        if !in_this_build(file) {
            continue;
        }
        let bytes = tampered(file, id, |case| {
            case["class"] = serde_json::Value::String(class.into());
        });
        assert_eq!(
            run(&bytes).err(),
            Some(ErrorCode::VectorFileMalformed),
            "{file} {id}"
        );
    }
    // A shipped build skips exactly the seals and runs everything else.
    for (file, seals) in [
        ("key-package.json", 2),
        ("hpke-psk.json", 1),
        ("master-key-wrap.json", 2),
    ] {
        if !in_this_build(file) {
            continue;
        }
        let bytes = fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("vectors/v2")
                .join(file),
        )
        .expect("read");
        let report = run(&bytes).expect("well-formed");
        assert!(report.failed.is_empty(), "{file}");
        assert_eq!(
            report.skipped,
            if cfg!(feature = "vectors") { 0 } else { seals },
            "{file}"
        );
    }
}

#[cfg(feature = "vectors")]
#[test]
fn tampered_package_seal_is_reported_failed() {
    for (file, id, field) in [
        ("key-package.json", "package-seal-001", "randomness"),
        ("hpke-psk.json", "psk-seal-001", "randomness"),
        ("master-key-wrap.json", "wrap-001", "nonce"),
    ] {
        let bytes = tampered(file, id, |case| flip_hex(&mut case["input"][field]));
        assert_eq!(
            run(&bytes).expect("well-formed").failed,
            vec![id.to_string()],
            "{file}"
        );
    }
}

#[cfg(feature = "vectors")]
#[test]
fn tampered_fixed_randomness_case_is_reported_failed() {
    let bytes = tampered("sig-hybrid.json", "sig-hybrid-001", |case| {
        flip_hex(&mut case["input"]["rnd"])
    });
    assert_eq!(
        run(&bytes).expect("well-formed").failed,
        vec!["sig-hybrid-001".to_string()]
    );
}

#[test]
fn shipped_build_skips_only_fixed_randomness() {
    let bytes =
        fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2/sig-hybrid.json"))
            .expect("read");
    let report = run(&bytes).expect("well-formed");
    let expected_skipped = if cfg!(feature = "vectors") { 0 } else { 20 };
    assert_eq!(report.skipped, expected_skipped);
    assert_eq!(report.passed + report.skipped, 20 + 20 + 2 + 13 + 8);
}

#[test]
fn runner_refuses_a_negative_case_marked_fixed_randomness() {
    // A shipped build skips fixed-randomness cases; a negative case marked so would
    // never run in browsers and on phones. Both builds refuse the file.
    let bytes = tampered("sig-hybrid.json", "sig-neg-003", |case| {
        case["class"] = serde_json::Value::String("fixed-randomness".into());
    });
    assert_eq!(run(&bytes).err(), Some(ErrorCode::VectorFileMalformed));
}

#[test]
fn runner_reads_a_skipped_case_before_skipping_it() {
    // Garbage in a fixed-randomness case is malformed in every build, not only
    // where the case runs.
    for (pointer, value) in [
        ("/input/rnd", "zz"),
        ("/expect/ok/signature", "abc"),
        ("/input/seed", "00"),
    ] {
        let bytes = tampered("sig-hybrid.json", "sig-hybrid-001", |case| {
            *case.pointer_mut(pointer).expect("field") = serde_json::Value::String(value.into());
        });
        assert_eq!(
            run(&bytes).err(),
            Some(ErrorCode::VectorFileMalformed),
            "{pointer}"
        );
    }
}
