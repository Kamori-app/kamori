//! Writes the v2 vector files under `vectors/v2/` from fixed inputs:
//! `cargo run -p kamori-crypto --example gen_vectors --features vectors`.
//! A second run leaves every byte as it was; CI checks that.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::Signer as _;
use kamori_crypto::labels;
use kamori_crypto::purpose::Purpose;
use kamori_crypto::v2::codec::Writer;
use kamori_crypto::v2::identity::{self, AccountIdentity, DeviceCertificate, RoutingBinding};
use kamori_crypto::v2::invite_secret::InviteSecret;
use kamori_crypto::v2::kdf;
use kamori_crypto::v2::kem_key::KemPublicKey;
use kamori_crypto::v2::sig::{self, PublicKey, SigAlg, SigningKey};
use kamori_crypto::v2::tlv::Tlv;
use kamori_crypto::v2::words;
use kamori_crypto::v2::{
    account, epoch, kem, key_package, log_kind, master_key_wrap, server_checks,
};
use serde_json::{Value, json};
use uuid::Uuid;

#[path = "gen_vectors_parts/log_rules.rs"]
mod log_rules;
#[path = "gen_vectors_parts/log_scenarios.rs"]
mod log_scenarios;
#[path = "gen_vectors_parts/log.rs"]
mod log_vectors;
#[path = "gen_vectors_parts/pins.rs"]
mod pins_vectors;

fn bytes(range: std::ops::Range<u8>) -> Vec<u8> {
    range.collect()
}

/// Writes `vectors/v2/<name>.json` and returns `name`.
fn write(name: &'static str, cases: Vec<Value>) -> &'static str {
    let file = json!({ "format": 1, "file": name, "cases": cases });
    let mut text = serde_json::to_string_pretty(&file).expect("serialize vector file");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/v2")
        .join(format!("{name}.json"));
    fs::create_dir_all(path.parent().expect("vector directory")).expect("create vector directory");
    fs::write(&path, text).expect("write vector file");
    // Every file the generator writes passes the runner of this build.
    let report =
        kamori_crypto::v2::vectors::run(&fs::read(&path).expect("read back")).expect("well-formed");
    assert_eq!(
        (report.failed.len(), report.skipped),
        (0, 0),
        "{name}: {report:?}"
    );
    println!("{}", path.display());
    name
}

/// One `derive` and one `H` case for every label of the registry. The context
/// is empty for every second label, so both shapes of `info` are covered.
fn kdf_cases() -> Vec<Value> {
    let ikm = bytes(0x00..0x20);
    let data = bytes(0x00..0x30);
    let mut cases = Vec::new();
    for (index, label) in labels::ALL.iter().enumerate() {
        let context = if index % 2 == 0 {
            Vec::new()
        } else {
            bytes(0xa0..0xa8)
        };
        cases.push(json!({
            "id": format!("kdf-derive-{:03}", index + 1),
            "class": "deterministic",
            "description": format!("derive with {label}"),
            "input": { "fn": "derive", "ikm": hex::encode(&ikm), "label": label, "context": hex::encode(&context) },
            "expect": { "ok": { "okm": hex::encode(*kdf::derive(&ikm, label, &context)) } },
        }));
        cases.push(json!({
            "id": format!("kdf-h-{:03}", index + 1),
            "class": "deterministic",
            "description": format!("H with {label}"),
            "input": { "fn": "h", "label": label, "data": hex::encode(&data) },
            "expect": { "ok": { "hash": hex::encode(kdf::h(label, &data)) } },
        }));
    }
    cases
}

/// A fixed 32-byte value for the n-th seed or rnd of a file.
fn fixed32(domain: u8, n: usize) -> [u8; 32] {
    std::array::from_fn(|j| {
        domain
            .wrapping_mul(37)
            .wrapping_add((n as u8).wrapping_mul(29))
            .wrapping_add(j as u8 * 7)
    })
}

fn case(id: String, class: &str, description: &str, input: Value, expect: Value) -> Value {
    json!({ "id": id, "class": class, "description": description, "input": input, "expect": expect })
}

fn sig_keys_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let seeds = [[0u8; 32], std::array::from_fn(|j| j as u8), [0xff; 32]];
    for (n, seed) in seeds.iter().enumerate() {
        let public = SigningKey::from_seed(seed).public_key();
        cases.push(case(
            format!("sig-keys-{:03}", n + 1),
            "deterministic",
            "seed to both keys and the key hash",
            json!({ "fn": "from_seed", "seed": hex::encode(seed) }),
            json!({ "ok": { "public_key": hex::encode(public.to_bytes()), "key_hash": hex::encode(public.key_hash()) } }),
        ));
    }
    let valid = SigningKey::from_seed(&seeds[1]).public_key().to_bytes();
    cases.push(case(
        "sig-keys-004".into(),
        "deterministic",
        "a valid public key parses",
        json!({ "fn": "parse_public_key", "public_key": hex::encode(valid) }),
        json!({ "ok": {} }),
    ));
    let mut negatives: Vec<(&str, Vec<u8>)> = Vec::new();
    negatives.push(("public key one byte short", valid[..1985].to_vec()));
    negatives.push((
        "public key one byte long",
        [valid.as_slice(), &[0]].concat(),
    ));
    negatives.push(("empty public key", Vec::new()));
    for (code, description) in [
        (0x0000u16, "public key number 0x0000"),
        (0x0001, "public key number 0x0001"),
    ] {
        let mut renumbered = valid;
        renumbered[..2].copy_from_slice(&code.to_be_bytes());
        negatives.push((description, renumbered.to_vec()));
    }
    let mut weak = valid;
    weak[2..34].copy_from_slice(&{
        let mut identity = [0u8; 32];
        identity[0] = 1;
        identity
    });
    negatives.push(("Ed25519 half of small order (the identity)", weak.to_vec()));
    // The first y coordinate with no point on the curve.
    let off_curve = (2u8..=255)
        .map(|y| {
            let mut point = [0u8; 32];
            point[0] = y;
            point
        })
        .find(|point| ed25519_dalek::VerifyingKey::from_bytes(point).is_err())
        .expect("some small y is off the curve");
    let mut off = valid;
    off[2..34].copy_from_slice(&off_curve);
    negatives.push(("Ed25519 half not on the curve", off.to_vec()));
    for (n, (description, bytes)) in negatives.into_iter().enumerate() {
        assert_eq!(
            PublicKey::from_bytes(&bytes)
                .err()
                .map(|code| code.as_str()),
            Some("public_key_invalid")
        );
        cases.push(case(
            format!("sig-keys-neg-{:03}", n + 1),
            "deterministic",
            description,
            json!({ "fn": "parse_public_key", "public_key": hex::encode(bytes) }),
            json!({ "error": "public_key_invalid" }),
        ));
    }
    cases
}

fn verify_case(
    id: String,
    description: &str,
    purpose: Purpose,
    public: &PublicKey,
    body: &[u8],
    signature: &[u8],
    expect: Value,
) -> Value {
    if let Some(code) = expect.get("error").and_then(Value::as_str) {
        assert_eq!(
            sig::verify(public, purpose, body, signature)
                .err()
                .map(|c| c.as_str()),
            Some(code),
            "{id}"
        );
    } else {
        assert_eq!(
            sig::verify(public, purpose, body, signature),
            Ok(()),
            "{id}"
        );
    }
    case(
        id,
        "deterministic",
        description,
        json!({ "fn": "verify", "purpose": purpose.label(), "public_key": hex::encode(public.to_bytes()),
                "body": hex::encode(body), "signature": hex::encode(signature) }),
        expect,
    )
}

/// An Ed25519 signature with the identity as R, which `verify` accepts and
/// `verify_strict` refuses.
fn small_order_r_signature(seed: &[u8; 32], public: &PublicKey, m: &[u8]) -> [u8; 64] {
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha512};
    let expanded = Sha512::digest(kdf::derive(seed, labels::SIG_ED25519_SEED, b"").as_slice());
    let mut a = [0u8; 32];
    a.copy_from_slice(&expanded[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let a = Scalar::from_bytes_mod_order(a);
    let mut r = [0u8; 32];
    r[0] = 1;
    let mut hasher = Sha512::new();
    hasher.update(r);
    hasher.update(&public.to_bytes()[2..34]);
    hasher.update(m);
    let k: [u8; 64] = hasher.finalize().into();
    let s = Scalar::from_bytes_mod_order_wide(&k) * a;
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r);
    signature[32..].copy_from_slice(s.as_bytes());
    signature
}

fn sig_hybrid_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    // One signature per purpose with a given rnd, and its verification.
    for (n, purpose) in Purpose::ALL.iter().enumerate() {
        let seed = fixed32(1, n);
        let rnd = fixed32(2, n);
        let mut body: Vec<u8> = (0..16 + n as u8).collect();
        // A log purpose comes from the kind in the first byte, so these bodies
        // carry the kind their purpose belongs to.
        match purpose {
            Purpose::LogEntry => body[0] = 0x01,
            Purpose::LogControl => body[0] = 0x80,
            _ => {}
        }
        let key = SigningKey::from_seed(&seed);
        let public = key.public_key();
        let signature = sig::sign_with_rnd(&key, *purpose, SigAlg::Hybrid, &body, &rnd)
            .expect("hybrid is allowed")
            .to_bytes();
        cases.push(case(
            format!("sig-hybrid-{:03}", n + 1),
            "fixed-randomness",
            &format!("hybrid signature for {}", purpose.label()),
            json!({ "fn": "sign", "purpose": purpose.label(), "alg": 2, "seed": hex::encode(seed),
                    "body": hex::encode(&body), "rnd": hex::encode(rnd) }),
            json!({ "ok": { "public_key": hex::encode(public.to_bytes()),
                            "message": hex::encode(sig::signed_message(*purpose, SigAlg::Hybrid, &public, &body)),
                            "signature": hex::encode(&signature) } }),
        ));
        cases.push(verify_case(
            format!("sig-verify-{:03}", n + 1),
            &format!("hybrid signature for {} verifies", purpose.label()),
            *purpose,
            &public,
            &body,
            &signature,
            json!({ "ok": {} }),
        ));
    }
    // Ed25519 alone, allowed for the ordinary log entry only.
    let seed = fixed32(3, 0);
    let key = SigningKey::from_seed(&seed);
    let public = key.public_key();
    let body = b"ordinary operation".to_vec();
    let ed_only = sig::sign(&key, Purpose::LogEntry, SigAlg::Ed25519, &body)
        .expect("log-entry allows Ed25519")
        .to_bytes();
    cases.push(case(
        "sig-ed25519-001".into(),
        "deterministic",
        "Ed25519 signature of an ordinary log entry",
        json!({ "fn": "sign", "purpose": Purpose::LogEntry.label(), "alg": 1, "seed": hex::encode(seed), "body": hex::encode(&body) }),
        json!({ "ok": { "public_key": hex::encode(public.to_bytes()),
                        "message": hex::encode(sig::signed_message(Purpose::LogEntry, SigAlg::Ed25519, &public, &body)),
                        "signature": hex::encode(&ed_only) } }),
    ));
    cases.push(verify_case(
        "sig-ed25519-002".into(),
        "Ed25519 signature of an ordinary log entry verifies",
        Purpose::LogEntry,
        &public,
        &body,
        &ed_only,
        json!({ "ok": {} }),
    ));

    // Negative cases, all on one key.
    let seed = fixed32(4, 0);
    let key = SigningKey::from_seed(&seed);
    let public = key.public_key();
    let other = SigningKey::from_seed(&fixed32(4, 1));
    let body = b"signed body".to_vec();
    let rnd = fixed32(5, 0);
    let signed = |purpose, key: &SigningKey| {
        sig::sign_with_rnd(key, purpose, SigAlg::Hybrid, &body, &rnd)
            .expect("hybrid")
            .to_bytes()
    };
    let checkpoint = signed(Purpose::Checkpoint, &key);
    let manifest = signed(Purpose::MembershipManifest, &key);
    let mut negatives: Vec<(&str, Purpose, Vec<u8>, &str)> = Vec::new();
    negatives.push((
        "ML-DSA half cut off",
        Purpose::Checkpoint,
        checkpoint[..66].to_vec(),
        "signature_malformed",
    ));
    let mut cut = manifest[..66].to_vec();
    cut[..2].copy_from_slice(&SigAlg::Ed25519.code().to_be_bytes());
    negatives.push((
        "ML-DSA half cut off and the number set to 0x0001",
        Purpose::MembershipManifest,
        cut,
        "signature_algorithm_too_weak",
    ));
    let ed_key =
        ed25519_dalek::SigningKey::from_bytes(&kdf::derive(&seed, labels::SIG_ED25519_SEED, b""));
    let m = sig::signed_message(Purpose::MembershipManifest, SigAlg::Ed25519, &public, &body);
    let downgrade = [
        SigAlg::Ed25519.code().to_be_bytes().as_slice(),
        &ed_key.sign(&m).to_bytes(),
    ]
    .concat();
    negatives.push((
        "downgrade: valid 0x0001 signature where the minimum is 0x0002",
        Purpose::MembershipManifest,
        downgrade,
        "signature_algorithm_too_weak",
    ));
    negatives.push((
        "foreign purpose: invite-grant signature checked as membership-manifest",
        Purpose::MembershipManifest,
        signed(Purpose::InviteGrant, &key),
        "signature_invalid",
    ));
    let mut flipped = checkpoint.clone();
    flipped[40] ^= 0x01;
    negatives.push((
        "bit flipped in the Ed25519 half",
        Purpose::Checkpoint,
        flipped,
        "signature_invalid",
    ));
    let mut flipped = checkpoint.clone();
    flipped[2000] ^= 0x01;
    negatives.push((
        "bit flipped in the ML-DSA half",
        Purpose::Checkpoint,
        flipped,
        "signature_invalid",
    ));
    let foreign = signed(Purpose::Checkpoint, &other);
    let mixed = [&checkpoint[..66], &foreign[66..]].concat();
    negatives.push((
        "halves from different keys",
        Purpose::Checkpoint,
        mixed,
        "signature_invalid",
    ));
    // The ML-DSA half under another context string.
    let m = sig::signed_message(Purpose::Checkpoint, SigAlg::Hybrid, &public, &body);
    let xi = kdf::derive(&seed, labels::SIG_MLDSA65_SEED, b"");
    let mldsa = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from(*xi));
    let ctx = b"kamori/v1";
    let wrong_ctx = mldsa
        .expanded_key()
        .sign_internal(&[&[0, ctx.len() as u8], ctx, &m], &ml_dsa::B32::from(rnd))
        .encode();
    // Premise: the half verifies under kamori/v1.
    let decoded =
        ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(wrong_ctx.as_slice()).expect("decodes");
    assert!(
        mldsa
            .expanded_key()
            .verifying_key()
            .verify_with_context(&m, ctx, &decoded)
    );
    let wrong_ctx = [&checkpoint[..66], wrong_ctx.as_slice()].concat();
    negatives.push((
        "ML-DSA half under the context kamori/v1",
        Purpose::Checkpoint,
        wrong_ctx,
        "signature_invalid",
    ));
    let weak = small_order_r_signature(&seed, &public, &m);
    // Premise: the non-strict check accepts this half, the strict one refuses it.
    {
        use ed25519_dalek::Verifier as _;
        let weak_signature = ed25519_dalek::Signature::from_bytes(&weak);
        assert!(ed_key.verifying_key().verify(&m, &weak_signature).is_ok());
        assert!(
            ed_key
                .verifying_key()
                .verify_strict(&m, &weak_signature)
                .is_err()
        );
    }
    let mut non_strict = checkpoint.clone();
    non_strict[2..66].copy_from_slice(&weak);
    negatives.push((
        "Ed25519 half with a small-order R: only verify_strict refuses it",
        Purpose::Checkpoint,
        non_strict,
        "signature_invalid",
    ));
    let mut unknown = checkpoint.clone();
    unknown[..2].copy_from_slice(&0x0003u16.to_be_bytes());
    negatives.push((
        "unknown signature number 0x0003",
        Purpose::Checkpoint,
        unknown,
        "signature_malformed",
    ));
    // Appended after the first ten, so their ids stay.
    let mixed = [&foreign[..66], &checkpoint[66..]].concat();
    negatives.push((
        "halves from different keys: the Ed25519 half is another key's",
        Purpose::Checkpoint,
        mixed,
        "signature_invalid",
    ));
    let mut cut = signed(Purpose::LogEntry, &key)[..66].to_vec();
    cut[..2].copy_from_slice(&SigAlg::Ed25519.code().to_be_bytes());
    negatives.push((
        "hybrid log-entry signature cut to its Ed25519 half and renumbered 0x0001: m binds the algorithm",
        Purpose::LogEntry,
        cut,
        "signature_invalid",
    ));
    for (n, (description, purpose, signature, error)) in negatives.into_iter().enumerate() {
        cases.push(verify_case(
            format!("sig-neg-{:03}", n + 1),
            description,
            purpose,
            &public,
            &body,
            &signature,
            json!({ "error": error }),
        ));
    }
    cases.push(case(
        "sig-neg-013".into(),
        "deterministic",
        "Ed25519 alone refused at signing where the minimum is 0x0002",
        json!({ "fn": "sign", "purpose": Purpose::Checkpoint.label(), "alg": 1, "seed": hex::encode(seed), "body": hex::encode(&body) }),
        json!({ "error": "signature_algorithm_too_weak" }),
    ));
    cases.extend(log_entry_cases());
    cases
}

/// The kind of a log entry picks the purpose: a control kind signed with
/// Ed25519 alone, and an ordinary kind signed as control.
fn log_entry_cases() -> Vec<Value> {
    let seed = fixed32(40, 0);
    let key = SigningKey::from_seed(&seed);
    let public = key.public_key();
    let ed_key =
        ed25519_dalek::SigningKey::from_bytes(&kdf::derive(&seed, labels::SIG_ED25519_SEED, b""));
    let control = [0x80, 0x01, 0x02, 0x03];
    let m = sig::signed_message(Purpose::LogControl, SigAlg::Ed25519, &public, &control);
    let mut ed25519 = SigAlg::Ed25519.code().to_be_bytes().to_vec();
    ed25519.extend_from_slice(&ed_key.sign(&m).to_bytes());
    let ordinary = [0x01, 0x01, 0x02, 0x03];
    let as_control = sig::sign_with_rnd(
        &key,
        Purpose::LogControl,
        SigAlg::Hybrid,
        &ordinary,
        &fixed32(41, 0),
    )
    .expect("sign")
    .to_bytes();
    let mut out = Vec::new();
    let ordinary_max = [0x7F, 0x09];
    let control_max = [0xFF, 0x09];
    let zero = [0x00, 0x09];
    let ed25519_of = |purpose: Purpose, body: &[u8]| {
        let m = sig::signed_message(purpose, SigAlg::Ed25519, &public, body);
        let mut signature = SigAlg::Ed25519.code().to_be_bytes().to_vec();
        signature.extend_from_slice(&ed_key.sign(&m).to_bytes());
        signature
    };
    let hybrid_control = sig::sign_with_rnd(
        &key,
        Purpose::LogControl,
        SigAlg::Hybrid,
        &control_max,
        &fixed32(41, 1),
    )
    .expect("sign")
    .to_bytes();
    type LogCase<'a> = (&'a str, &'a str, Purpose, &'a [u8], Vec<u8>);
    let positives: [LogCase<'_>; 2] = [
        (
            "sig-log-003",
            "the last ordinary kind (0x7F) with Ed25519 alone: log-entry",
            Purpose::LogEntry,
            &ordinary_max,
            ed25519_of(Purpose::LogEntry, &ordinary_max),
        ),
        (
            "sig-log-004",
            "the last control kind (0xFF) with a hybrid signature: log-control",
            Purpose::LogControl,
            &control_max,
            hybrid_control,
        ),
    ];
    for (id, description, purpose, body, signature) in positives {
        assert_eq!(
            log_kind::verify(&public, body, &signature),
            Ok(purpose),
            "{id}"
        );
        out.push(case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "verify_log_entry", "purpose": purpose.label(), "public_key": hex::encode(public.to_bytes()),
                    "body": hex::encode(body), "signature": hex::encode(&signature) }),
            json!({ "ok": {} }),
        ));
    }
    let ed25519_zero = ed25519_of(Purpose::LogEntry, &zero);
    assert_eq!(
        log_kind::verify(&public, &zero, &ed25519_zero)
            .err()
            .map(|c| c.as_str()),
        Some("encoding_unknown_enum")
    );
    out.push(case(
        "sig-log-005".into(),
        "deterministic",
        "kind 0x00 is invalid, whatever the signature",
        json!({ "fn": "verify_log_entry", "purpose": Purpose::LogEntry.label(), "public_key": hex::encode(public.to_bytes()),
                "body": hex::encode(zero), "signature": hex::encode(&ed25519_zero) }),
        json!({ "error": "encoding_unknown_enum" }),
    ));
    for (id, description, purpose, body, signature, error) in [
        (
            "sig-log-001",
            "a control kind (0x80) with a valid Ed25519-only signature: refused before verification",
            Purpose::LogControl,
            &control,
            &ed25519,
            "signature_algorithm_too_weak",
        ),
        (
            "sig-log-002",
            "an ordinary kind (0x01) with a hybrid signature made for log-control",
            Purpose::LogEntry,
            &ordinary,
            &as_control,
            "signature_invalid",
        ),
    ] {
        assert_eq!(
            log_kind::verify(&public, body, signature)
                .err()
                .map(|c| c.as_str()),
            Some(error),
            "{id}"
        );
        out.push(case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "verify_log_entry", "purpose": purpose.label(), "public_key": hex::encode(public.to_bytes()),
                    "body": hex::encode(body), "signature": hex::encode(signature) }),
            json!({ "error": error }),
        ));
    }
    // The generic verify, asked for log-entry, takes log-control from the kind
    // and refuses an Ed25519-only signature of the control body under log-entry.
    let m = sig::signed_message(Purpose::LogEntry, SigAlg::Ed25519, &public, &control);
    let mut as_entry = SigAlg::Ed25519.code().to_be_bytes().to_vec();
    as_entry.extend_from_slice(&ed_key.sign(&m).to_bytes());
    out.push(verify_case(
        "sig-log-006".into(),
        "verify asked for log-entry over a control kind (0x80) takes log-control: an Ed25519-only signature is refused",
        Purpose::LogEntry,
        &public,
        &control,
        &as_entry,
        json!({ "error": "signature_algorithm_too_weak" }),
    ));
    // Asked for one log purpose, the kind gives the other: refused even when
    // the signature is valid for the kind's purpose.
    let ordinary_entry = ed25519_of(Purpose::LogEntry, &ordinary);
    assert_eq!(
        log_kind::verify(&public, &ordinary, &ordinary_entry),
        Ok(Purpose::LogEntry)
    );
    out.push(verify_case(
        "sig-log-007".into(),
        "verify asked for log-control over an ordinary kind (0x01) with a valid Ed25519-only log-entry signature: refused",
        Purpose::LogControl,
        &public,
        &ordinary,
        &ordinary_entry,
        json!({ "error": "signature_invalid" }),
    ));
    let control_hybrid = sig::sign_with_rnd(
        &key,
        Purpose::LogControl,
        SigAlg::Hybrid,
        &control,
        &fixed32(41, 2),
    )
    .expect("sign")
    .to_bytes();
    assert_eq!(
        log_kind::verify(&public, &control, &control_hybrid),
        Ok(Purpose::LogControl)
    );
    out.push(verify_case(
        "sig-log-008".into(),
        "verify asked for log-entry over a control kind (0x80) with a valid hybrid log-control signature: refused",
        Purpose::LogEntry,
        &public,
        &control,
        &control_hybrid,
        json!({ "error": "signature_invalid" }),
    ));
    out
}

fn hex_of(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn transcript(id: &str, description: &str, schema: &[&str], bytes: &[u8], expect: Value) -> Value {
    case(
        id.into(),
        "deterministic",
        description,
        json!({ "fn": "decode", "schema": schema, "bytes": hex::encode(bytes) }),
        expect,
    )
}

fn tlv_entry(tag: u16, value: &[u8]) -> Vec<u8> {
    [
        tag.to_be_bytes().as_slice(),
        &(value.len() as u32).to_be_bytes(),
        value,
    ]
    .concat()
}

fn transcript_cases() -> Vec<Value> {
    let id_a = [0x01u8; 16];
    let id_b = [0x02u8; 16];
    let id_c = [0x03u8; 16];
    let ext = [tlv_entry(0x0001, b"a"), tlv_entry(0x0100, b"later")].concat();
    let mut cases = vec![
        transcript(
            "transcript-001",
            "rule 1: integers fixed width, big-endian",
            &["u8", "u16", "u32", "u64"],
            &Writer::new()
                .u8(0xAB)
                .u16(0x0102)
                .u32(0x0304_0506)
                .u64(0x0708_090A_0B0C_0D0E)
                .finish(),
            json!({ "ok": { "values": [0xAB, 0x0102, 0x0304_0506u32, 0x0708_090A_0B0C_0D0Eu64] } }),
        ),
        transcript(
            "transcript-002",
            "rule 1: a counter starts at 1",
            &["counter"],
            &[0, 0, 0, 1],
            json!({ "ok": { "values": [1] } }),
        ),
        transcript(
            "transcript-003",
            "rule 2: UUID, 16 bytes in RFC 4122 order",
            &["uuid"],
            &hex::decode("00112233445566778899aabbccddeeff").unwrap(),
            json!({ "ok": { "values": ["00112233445566778899aabbccddeeff"] } }),
        ),
        transcript(
            "transcript-004",
            "rule 3: a hash without a prefix",
            &["fixed:32"],
            &[0x5A; 32],
            json!({ "ok": { "values": [hex_of(&[0x5A; 32])] } }),
        ),
        transcript(
            "transcript-005",
            "rule 4: short and long byte strings",
            &["bytes16:255", "bytes32:1024"],
            &Writer::new().bytes16(b"abc").bytes32(&[0x22; 300]).finish(),
            json!({ "ok": { "values": [hex_of(b"abc"), hex_of(&[0x22; 300])] } }),
        ),
        transcript(
            "transcript-006",
            "rule 4: empty byte strings",
            &["bytes16:255", "bytes32:1024"],
            &Writer::new().bytes16(b"").bytes32(b"").finish(),
            json!({ "ok": { "values": ["", ""] } }),
        ),
        transcript(
            "transcript-007",
            "rule 6: a list ascending by the encoded elements",
            &["list:8:uuid"],
            &[[0, 0, 0, 3].as_slice(), &id_a, &id_b, &id_c].concat(),
            json!({ "ok": { "values": [[hex_of(&id_a), hex_of(&id_b), hex_of(&id_c)]] } }),
        ),
        transcript(
            "transcript-008",
            "rule 6: an empty list",
            &["list:8:uuid"],
            &[0, 0, 0, 0],
            json!({ "ok": { "values": [[]] } }),
        ),
        transcript(
            "transcript-009",
            "rule 7: an enumeration and both forms of an optional field",
            &["enum:1,2", "optional:u16", "optional:u16"],
            &[0x02, 0x00, 0x01, 0x12, 0x34],
            json!({ "ok": { "values": [2, null, 0x1234] } }),
        ),
        transcript(
            "transcript-010",
            "the ext block: an unknown non-critical entry parses",
            &["ext"],
            &Writer::new().bytes32(&ext).finish(),
            json!({ "ok": { "values": [hex_of(&ext)] } }),
        ),
    ];
    let negatives: Vec<(&str, &[&str], Vec<u8>, &str)> = vec![
        (
            "trailing bytes after the last field",
            &["u16"],
            vec![0, 1, 0],
            "encoding_trailing_bytes",
        ),
        (
            "input cut inside a field",
            &["u32"],
            vec![0, 0, 1],
            "encoding_truncated",
        ),
        (
            "unordered list",
            &["list:8:uuid"],
            [[0, 0, 0, 2].as_slice(), &id_b, &id_a].concat(),
            "encoding_non_canonical",
        ),
        (
            "repeated list element",
            &["list:8:uuid"],
            [[0, 0, 0, 2].as_slice(), &id_a, &id_a].concat(),
            "encoding_non_canonical",
        ),
        (
            "the nil UUID",
            &["uuid"],
            vec![0; 16],
            "encoding_non_canonical",
        ),
        (
            "unknown enumeration value",
            &["enum:1,2"],
            vec![3],
            "encoding_unknown_enum",
        ),
        (
            "byte string longer than its limit",
            &["bytes16:4"],
            Writer::new().bytes16(b"12345").finish(),
            "encoding_length_exceeded",
        ),
        (
            "list longer than its limit",
            &["list:1:u8"],
            vec![0, 0, 0, 2, 1, 2],
            "encoding_length_exceeded",
        ),
        (
            "optional field with the byte 0x02",
            &["optional:u16"],
            vec![0x02, 0x12, 0x34],
            "encoding_non_canonical",
        ),
        (
            "counter with the value 0",
            &["counter"],
            vec![0, 0, 0, 0],
            "encoding_non_canonical",
        ),
        (
            "length 0xFFFFFFFF with 3 bytes left",
            &["bytes32:4294967295"],
            vec![0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3],
            "encoding_truncated",
        ),
        (
            "list count 0xFFFFFFFF with 3 bytes left",
            &["list:4294967295:u8"],
            vec![0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3],
            "encoding_truncated",
        ),
        (
            "ext longer than 16 384 bytes",
            &["ext"],
            Writer::new()
                .bytes32(&tlv_entry(0x0100, &vec![0; 16_384 - 6 + 1]))
                .finish(),
            "encoding_length_exceeded",
        ),
        (
            "ext with an unknown critical entry",
            &["ext"],
            Writer::new().bytes32(&tlv_entry(0x8001, b"x")).finish(),
            "tlv_unknown_critical",
        ),
        (
            "rule 6: a repeated key of a keyed list element, the other fields differ",
            &["keyed-list:8:16:fixed:17"],
            [[0, 0, 0, 2].as_slice(), &id_a, &[1], &id_a, &[2]].concat(),
            "encoding_non_canonical",
        ),
    ];
    let ext_at_limit = tlv_entry(0x0100, &vec![0; 16_384 - 6]);
    cases.push(transcript(
        "transcript-011",
        "ext of exactly 16 384 bytes (the limit counts entry*, not the u32 prefix)",
        &["ext"],
        &Writer::new().bytes32(&ext_at_limit).finish(),
        json!({ "ok": { "values": [hex_of(&ext_at_limit)] } }),
    ));
    cases.push(transcript(
        "transcript-012",
        "rule 6: a keyed list, one key per element, ascending",
        &["keyed-list:8:16:fixed:17"],
        &[[0, 0, 0, 2].as_slice(), &id_a, &[2], &id_b, &[1]].concat(),
        json!({ "ok": { "values": [[
            hex_of(&[id_a.as_slice(), &[2]].concat()),
            hex_of(&[id_b.as_slice(), &[1]].concat()),
        ]] } }),
    ));
    for (n, (description, schema, bytes, error)) in negatives.into_iter().enumerate() {
        cases.push(transcript(
            &format!("transcript-neg-{:03}", n + 1),
            description,
            schema,
            &bytes,
            json!({ "error": error }),
        ));
    }
    cases.extend(Structures::new().transcript_cases());
    cases
}

fn metadata_case(id: &str, description: &str, plaintext: &[u8], expect: Value) -> Value {
    case(
        id.into(),
        "deterministic",
        description,
        json!({ "fn": "metadata", "plaintext": hex::encode(plaintext) }),
        expect,
    )
}

fn tlv_cases() -> Vec<Value> {
    let parse = |id: &str, description: &str, known: &[u16], block: &[u8], expect: Value| {
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "parse", "known": known, "max_len": 16_384, "block": hex::encode(block) }),
            expect,
        )
    };
    let marker = [42u64.to_be_bytes().as_slice(), &3u32.to_be_bytes(), &[0x02]].concat();
    let plaintext = [
        vec![0x02],
        tlv_entry(1, b"calendar"),
        tlv_entry(2, "Семья".as_bytes()),
        tlv_entry(0x0100, b"\x00later\xff"),
    ]
    .concat();
    let rewritten = [
        vec![0x02],
        tlv_entry(1, b"calendar"),
        tlv_entry(2, "Семья".as_bytes()),
        tlv_entry(3, &marker),
        tlv_entry(0x0100, b"\x00later\xff"),
    ]
    .concat();
    let marker_json = json!({ "base_space_seq": 42, "key_epoch": 3, "reason": "too_large" });
    let mut cases = vec![
        parse(
            "tlv-001",
            "known and unknown non-critical entries in order",
            &[1],
            &[
                tlv_entry(1, b"a"),
                tlv_entry(0x0100, b"later"),
                tlv_entry(0x7FFF, b""),
            ]
            .concat(),
            json!({ "ok": { "tags": [1, 0x0100, 0x7FFF] } }),
        ),
        parse(
            "tlv-002",
            "a known critical entry",
            &[0x8001],
            &tlv_entry(0x8001, b"x"),
            json!({ "ok": { "tags": [0x8001] } }),
        ),
        parse(
            "tlv-003",
            "an empty block",
            &[],
            &[],
            json!({ "ok": { "tags": [] } }),
        ),
        metadata_case(
            "tlv-004",
            "space metadata with kind, name and an unknown entry",
            &plaintext,
            json!({ "ok": { "kind": "calendar", "name": "Семья", "unsnapshotted": null } }),
        ),
        metadata_case(
            "tlv-005",
            "space metadata with the unsnapshotted marker",
            &rewritten,
            json!({ "ok": { "kind": "calendar", "name": "Семья", "unsnapshotted": marker_json } }),
        ),
        case(
            "tlv-006".into(),
            "deterministic",
            "an unknown non-critical entry survives setting the marker, byte for byte in its place",
            json!({ "fn": "metadata_rewrite", "plaintext": hex::encode(&plaintext), "unsnapshotted": marker_json }),
            json!({ "ok": { "plaintext": hex::encode(&rewritten) } }),
        ),
        case(
            "tlv-007".into(),
            "deterministic",
            "clearing the marker removes only its entry",
            json!({ "fn": "metadata_rewrite", "plaintext": hex::encode(&rewritten), "unsnapshotted": null }),
            json!({ "ok": { "plaintext": hex::encode(&plaintext) } }),
        ),
    ];
    let negatives: Vec<(&str, &[u16], Vec<u8>, &str)> = vec![
        (
            "unknown critical entry",
            &[],
            tlv_entry(0x8001, b"x"),
            "tlv_unknown_critical",
        ),
        (
            "entries out of order",
            &[],
            [tlv_entry(2, b""), tlv_entry(1, b"")].concat(),
            "tlv_malformed",
        ),
        (
            "repeated tag",
            &[],
            [tlv_entry(1, b""), tlv_entry(1, b"")].concat(),
            "tlv_malformed",
        ),
        ("tag 0x0000", &[], tlv_entry(0, b"x"), "tlv_malformed"),
        (
            "length past the end of the block",
            &[],
            vec![0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3],
            "tlv_malformed",
        ),
        (
            "header cut short",
            &[],
            vec![0x00, 0x01, 0x00],
            "tlv_malformed",
        ),
    ];
    for (n, (description, known, block, error)) in negatives.into_iter().enumerate() {
        cases.push(parse(
            &format!("tlv-neg-{:03}", n + 1),
            description,
            known,
            &block,
            json!({ "error": error }),
        ));
    }
    let metadata_negatives: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "metadata longer than 65 536 bytes",
            [vec![0x02], tlv_entry(0x0100, &vec![0; 65_536 - 7 + 1])].concat(),
            "encoding_length_exceeded",
        ),
        (
            "name that is not UTF-8",
            [vec![0x02], tlv_entry(2, b"\xff\xfe")].concat(),
            "tlv_malformed",
        ),
        (
            "kind that is not UTF-8: not a module id",
            [vec![0x02], tlv_entry(1, b"\xc3")].concat(),
            "encoding_non_canonical",
        ),
        ("unknown version byte", vec![0x01], "encoding_unknown_enum"),
        (
            "marker with an unknown reason",
            [vec![0x02], tlv_entry(3, &[&marker[..12], &[0x03]].concat())].concat(),
            "encoding_unknown_enum",
        ),
        (
            "marker with key epoch 0",
            [
                vec![0x02],
                tlv_entry(3, &[&42u64.to_be_bytes()[..], &[0, 0, 0, 0, 1]].concat()),
            ]
            .concat(),
            "encoding_non_canonical",
        ),
    ];
    let at_limit = [vec![0x02], tlv_entry(0x0100, &vec![0; 65_536 - 7])].concat();
    assert_eq!(at_limit.len(), 65_536);
    cases.push(metadata_case(
        "tlv-008",
        "metadata of exactly 65 536 bytes, the version byte included",
        &at_limit,
        json!({ "ok": { "kind": null, "name": null, "unsnapshotted": null } }),
    ));
    let renamed = [
        vec![0x02],
        tlv_entry(1, b"calendar"),
        tlv_entry(2, "Работа".as_bytes()),
        tlv_entry(0x0100, b"\x00later\xff"),
    ]
    .concat();
    cases.push(case("tlv-009".into(), "deterministic", "renaming keeps the unknown entry in its place",
        json!({ "fn": "metadata_rewrite", "plaintext": hex::encode(&plaintext), "unsnapshotted": null, "name": "Работа" }),
        json!({ "ok": { "plaintext": hex::encode(&renamed) } })));
    let metadata_negatives = [
        metadata_negatives,
        vec![
            (
                "marker of 12 bytes",
                [vec![0x02], tlv_entry(3, &marker[..12])].concat(),
                "tlv_malformed",
            ),
            (
                "metadata with an unknown critical entry",
                [vec![0x02], tlv_entry(0x8001, b"x")].concat(),
                "tlv_unknown_critical",
            ),
            (
                "a kind with a capital: not a module id",
                [vec![0x02], tlv_entry(0x0001, b"Calendar")].concat(),
                "encoding_non_canonical",
            ),
            (
                "a kind that starts with a digit",
                [vec![0x02], tlv_entry(0x0001, b"2fa")].concat(),
                "encoding_non_canonical",
            ),
        ],
    ]
    .concat();
    for (n, (description, plaintext, error)) in metadata_negatives.into_iter().enumerate() {
        cases.push(metadata_case(
            &format!("tlv-neg-{:03}", n + 7),
            description,
            &plaintext,
            json!({ "error": error }),
        ));
    }
    cases
}

fn main() {
    let s = Structures::new();
    let names = [
        write("kdf", kdf_cases()),
        write("sig-keys", sig_keys_cases()),
        write("sig-hybrid", sig_hybrid_cases()),
        write("log-entry", {
            let mut cases = log_vectors::log_entry_cases();
            cases.extend(log_rules::log_rule_cases());
            cases
        }),
        write("log-scenarios", log_scenarios::log_scenario_cases()),
        write("keys-scenarios", log_scenarios::keys_scenario_cases()),
        write("pins", pins_vectors::pins_cases()),
        write("transcript", transcript_cases()),
        write("tlv", tlv_cases()),
        write("account-identity", s.account_identity_cases()),
        write("routing-binding", s.routing_binding_cases()),
        write("device-certificate", s.device_certificate_cases()),
        write("certificate-succession", s.certificate_succession_cases()),
        write("key-package", key_package_cases()),
        write("hpke-psk", hpke_psk_cases()),
        write("master-key-wrap", master_key_wrap_cases()),
        write("invite-secret", invite_secret_cases()),
        write("kit-invite", kit_invite_cases()),
        write("password-policy", password_policy_cases()),
    ];
    // A vector file this generator no longer writes would still be read by every
    // runner: delete it. Subfolders (kat/) are not the generator's.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2");
    for entry in fs::read_dir(&dir).expect("vector directory") {
        let path = entry.expect("entry").path();
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if path.extension().is_some_and(|e| e == "json") && !names.contains(&stem) {
            fs::remove_file(&path).expect("delete a stale vector file");
            println!("deleted {}", path.display());
        }
    }
}

const SCOPE: &str = "https://api.kamori.app";

/// The signed structures of document 1, from fixed seeds; every signature is
/// hybrid with a fixed `rnd`, so a second run gives the same bytes.
struct Structures {
    account: SigningKey,
    identity: AccountIdentity,
    binding: RoutingBinding,
    certificate: DeviceCertificate,
}

/// A body and its signature, as hex in a case.
struct Signed {
    body: Vec<u8>,
    signature: Vec<u8>,
}

fn signed(key: &SigningKey, purpose: Purpose, body: Vec<u8>, rnd: u8) -> Signed {
    let signature = sig::sign_with_rnd(key, purpose, SigAlg::Hybrid, &body, &fixed32(rnd, 0))
        .expect("sign")
        .to_bytes();
    Signed { body, signature }
}

/// The first coefficient of the ML-KEM encapsulation key at `offset` set to
/// 0xFFF, above q.
fn break_mlkem(body: &mut [u8], offset: usize) {
    body[offset] = 0xFF;
    body[offset + 1] |= 0x0F;
}

impl Structures {
    fn new() -> Structures {
        let account = SigningKey::from_seed(&fixed32(50, 0));
        let identity = AccountIdentity {
            service_scope: SCOPE.into(),
            identity_generation: 1,
            sig_public_key: account.public_key(),
            recovery_kem_public_key: KemPublicKey::from_private_seed(&fixed32(51, 0)),
            ext: Tlv::default(),
        };
        let binding = RoutingBinding {
            service_scope: SCOPE.into(),
            account_identity_hash: identity.hash(),
            identity_generation: 1,
            user_id: Uuid::from_u128(0x0193_f3a1_7c00_7000_8000_0000_0000_0001),
            ext: Tlv::default(),
        };
        let certificate = DeviceCertificate {
            service_scope: SCOPE.into(),
            account_identity_hash: identity.hash(),
            identity_generation: 1,
            device_id: Uuid::from_u128(0x0193_f3a1_7c00_7000_8000_0000_0000_0002),
            cert_generation: 1,
            sig_public_key: SigningKey::from_seed(&fixed32(52, 0)).public_key(),
            kem_generation: 1,
            kem_public_key: KemPublicKey::from_private_seed(&fixed32(53, 0)),
            device_modules: vec!["pim".into(), "notes".into()],
            issued_at: 1_766_000_000,
            ext: Tlv::default(),
        };
        Structures {
            account,
            identity,
            binding,
            certificate,
        }
    }

    fn identity_signed(&self) -> Signed {
        signed(
            &self.account,
            Purpose::AccountIdentity,
            self.identity.encode_body(),
            60,
        )
    }

    fn binding_signed(&self, binding: &RoutingBinding, rnd: u8) -> Signed {
        signed(
            &self.account,
            Purpose::RoutingBinding,
            binding.encode_body(),
            rnd,
        )
    }

    fn certificate_signed(&self, certificate: &DeviceCertificate, rnd: u8) -> Signed {
        signed(
            &self.account,
            Purpose::DeviceCertificate,
            certificate.encode_body(),
            rnd,
        )
    }

    /// A `verify_account_identity` case, checked here first.
    fn identity_case(
        &self,
        id: &str,
        description: &str,
        s: &Signed,
        build_scope: &str,
        error: Option<&str>,
    ) -> Value {
        let result = identity::verify_account_identity(&s.body, &s.signature, build_scope);
        let expect = match (error, result) {
            (None, Ok(identity)) => json!({ "ok": {
                "service_scope": identity.service_scope,
                "identity_generation": identity.identity_generation,
                "key_hash": hex::encode(identity.sig_public_key.key_hash()),
                "account_identity_hash": hex::encode(identity.hash()),
            } }),
            (Some(code), Err(actual)) if actual.as_str() == code => json!({ "error": code }),
            (_, other) => panic!("{id}: {other:?}"),
        };
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "verify_account_identity", "build_scope": build_scope,
                    "body": hex::encode(&s.body), "signature": hex::encode(&s.signature) }),
            expect,
        )
    }

    /// The identity the routing-binding and certificate cases check against.
    fn context(&self, input: &mut serde_json::Map<String, Value>) {
        let s = self.identity_signed();
        input.insert("identity_body".into(), hex_of(&s.body));
        input.insert("identity_signature".into(), hex_of(&s.signature));
    }

    fn account_identity_cases(&self) -> Vec<Value> {
        let mut cases = Vec::new();
        let build = |id: &str,
                     description: &str,
                     scope: &str,
                     generation: u32,
                     sig_seed: [u8; 32],
                     kem_seed: [u8; 32]| {
            let identity = AccountIdentity {
                service_scope: scope.into(),
                identity_generation: generation,
                sig_public_key: SigningKey::from_seed(&sig_seed).public_key(),
                recovery_kem_public_key: KemPublicKey::from_private_seed(&kem_seed),
                ext: Tlv::default(),
            };
            case(
                id.into(),
                "deterministic",
                description,
                json!({ "fn": "build_account_identity", "service_scope": scope, "identity_generation": generation,
                        "account_sig_seed": hex::encode(sig_seed), "recovery_kem_seed": hex::encode(kem_seed) }),
                json!({ "ok": { "body": hex::encode(identity.encode_body()), "account_identity_hash": hex::encode(identity.hash()) } }),
            )
        };
        cases.push(build(
            "identity-001",
            "the body (3 236 bytes) and account_identity_hash from fixed seeds",
            SCOPE,
            1,
            fixed32(50, 0),
            fixed32(51, 0),
        ));
        cases.push(build(
            "identity-002",
            "a second generation, another scope and other seeds",
            "http://127.0.0.1:8080",
            2,
            fixed32(54, 0),
            fixed32(55, 0),
        ));
        let good = self.identity_signed();
        cases.push(self.identity_case(
            "identity-003",
            "a self-signed identity verifies (6 611 bytes with the signature)",
            &good,
            SCOPE,
            None,
        ));
        cases.push(self.identity_case(
            "identity-neg-001",
            "the scope of another build",
            &good,
            "https://api.example.org",
            Some("service_scope_mismatch"),
        ));
        let cut = Signed {
            body: good.body[..2 + SCOPE.len() + 4 + 1985].to_vec(),
            signature: good.signature.clone(),
        };
        cases.push(self.identity_case(
            "identity-neg-002",
            "a body that ends one byte before the end of the key",
            &cut,
            SCOPE,
            Some("encoding_truncated"),
        ));
        let mut ed25519_key = self.identity_signed();
        let offset = 2 + SCOPE.len() + 4;
        ed25519_key.body[offset..offset + 2].copy_from_slice(&1u16.to_be_bytes());
        cases.push(self.identity_case(
            "identity-neg-003",
            "the identity key's number is 0x0001, not hybrid",
            &ed25519_key,
            SCOPE,
            Some("public_key_invalid"),
        ));
        let mut mlkem = self.identity.encode_body();
        break_mlkem(&mut mlkem, 2 + SCOPE.len() + 4 + 1986 + 2);
        let mlkem = signed(&self.account, Purpose::AccountIdentity, mlkem, 61);
        cases.push(self.identity_case(
            "identity-neg-004",
            "a signed identity whose recovery ML-KEM key fails the modulus check",
            &mlkem,
            SCOPE,
            Some("public_key_invalid"),
        ));
        let mut zero = self.identity.encode_body();
        zero[2 + SCOPE.len()..2 + SCOPE.len() + 4].copy_from_slice(&[0; 4]);
        let zero = signed(&self.account, Purpose::AccountIdentity, zero, 62);
        cases.push(self.identity_case(
            "identity-neg-005",
            "identity_generation 0",
            &zero,
            SCOPE,
            Some("encoding_non_canonical"),
        ));
        let upper = AccountIdentity {
            service_scope: "https://API.kamori.app".into(),
            ..self.identity.clone()
        };
        let upper = signed(
            &self.account,
            Purpose::AccountIdentity,
            upper.encode_body(),
            63,
        );
        cases.push(self.identity_case(
            "identity-neg-006",
            "a service_scope with capitals",
            &upper,
            "https://API.kamori.app",
            Some("encoding_non_canonical"),
        ));
        for (n, (description, scope)) in [
            ("a service_scope with a space", "https://api kamori.app"),
            (
                "a service_scope with a byte above 0x7E",
                "https://api.kamori.app\u{7f}",
            ),
            (
                "a service_scope ending in a slash",
                "https://api.kamori.app/",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let bad = AccountIdentity {
                service_scope: scope.into(),
                ..self.identity.clone()
            };
            let bad = signed(
                &self.account,
                Purpose::AccountIdentity,
                bad.encode_body(),
                100 + n as u8,
            );
            cases.push(self.identity_case(
                &format!("identity-neg-{:03}", 10 + n),
                description,
                &bad,
                scope,
                Some("encoding_non_canonical"),
            ));
        }
        let high = AccountIdentity {
            service_scope: "https://api.kamori.app\u{e9}".into(),
            ..self.identity.clone()
        };
        let high = signed(
            &self.account,
            Purpose::AccountIdentity,
            high.encode_body(),
            104,
        );
        cases.push(self.identity_case(
            "identity-neg-015",
            "a service_scope with bytes above 0x7F (UTF-8 of e-acute)",
            &high,
            "https://api.kamori.app\u{e9}",
            Some("encoding_non_canonical"),
        ));
        let mut suite = self.identity.encode_body();
        let at = 2 + SCOPE.len() + 4 + 1986;
        assert_eq!(&suite[at..at + 2], &[0x00, 0x01]);
        suite[at + 1] = 0x02;
        let suite = signed(&self.account, Purpose::AccountIdentity, suite, 105);
        cases.push(self.identity_case(
            "identity-neg-016",
            "a signed identity whose recovery_kem_suite is 0x0002",
            &suite,
            SCOPE,
            Some("unsupported_suite"),
        ));
        let store = AccountIdentity {
            service_scope: "kamori-store:3f2a9c".into(),
            ..self.identity.clone()
        };
        let store = signed(
            &self.account,
            Purpose::AccountIdentity,
            store.encode_body(),
            103,
        );
        cases.push(self.identity_case(
            "identity-neg-013",
            "an own-storage identity checked in the cloud profile",
            &store,
            SCOPE,
            Some("service_scope_mismatch"),
        ));
        cases.push(self.identity_case(
            "identity-neg-014",
            "a cloud identity checked in the own-storage profile",
            &good,
            "kamori-store:3f2a9c",
            Some("service_scope_mismatch"),
        ));
        cases.push(self.identity_case(
            "identity-004",
            "an own-storage identity verifies in its own profile",
            &store,
            "kamori-store:3f2a9c",
            None,
        ));
        let other = SigningKey::from_seed(&fixed32(56, 0));
        let foreign = signed(
            &other,
            Purpose::AccountIdentity,
            self.identity.encode_body(),
            64,
        );
        cases.push(self.identity_case(
            "identity-neg-007",
            "signed by a key other than the one in the body",
            &foreign,
            SCOPE,
            Some("signature_invalid"),
        ));
        let mut short = good.signature.clone();
        short.truncate(66);
        short[..2].copy_from_slice(&1u16.to_be_bytes());
        let short = Signed {
            body: good.body.clone(),
            signature: short,
        };
        cases.push(self.identity_case(
            "identity-neg-008",
            "the signature cut to its Ed25519 half",
            &short,
            SCOPE,
            Some("signature_algorithm_too_weak"),
        ));
        let mut extra = good.body.clone();
        extra.push(0);
        let extra = signed(&self.account, Purpose::AccountIdentity, extra, 65);
        cases.push(self.identity_case(
            "identity-neg-009",
            "a signed body with a byte after ext",
            &extra,
            SCOPE,
            Some("encoding_trailing_bytes"),
        ));
        let layout = [
            ("service_scope", 0),
            ("identity_generation", 4),
            ("account_sig_public_key", 1986),
            ("recovery_kem_suite", 2),
            ("recovery_kem_public_key", 1216),
            ("ext", 4),
        ];
        cases.extend(
            self.substitutions("identity", &good, &layout, |id, description, s| {
                self.identity_case(id, description, s, SCOPE, Some("signature_invalid"))
            }),
        );
        cases
    }

    fn binding_case(
        &self,
        id: &str,
        description: &str,
        s: &Signed,
        build_scope: &str,
        error: Option<&str>,
    ) -> Value {
        let identity = identity::verify_account_identity(
            &self.identity_signed().body,
            &self.identity_signed().signature,
            SCOPE,
        )
        .expect("context");
        let result =
            identity::verify_routing_binding(&s.body, &s.signature, &identity, build_scope);
        let expect = match (error, result) {
            (None, Ok(binding)) => json!({ "ok": {
                "service_scope": binding.service_scope,
                "account_identity_hash": hex::encode(binding.account_identity_hash),
                "identity_generation": binding.identity_generation,
                "user_id": hex::encode(binding.user_id.as_bytes()),
            } }),
            (Some(code), Err(actual)) if actual.as_str() == code => json!({ "error": code }),
            (_, other) => panic!("{id}: {other:?}"),
        };
        let mut input = serde_json::Map::new();
        input.insert("fn".into(), "verify_routing_binding".into());
        input.insert("build_scope".into(), build_scope.into());
        self.context(&mut input);
        input.insert("body".into(), hex_of(&s.body));
        input.insert("signature".into(), hex_of(&s.signature));
        case(
            id.into(),
            "deterministic",
            description,
            Value::Object(input),
            expect,
        )
    }

    fn signup_case(
        &self,
        id: &str,
        description: &str,
        binding: &Signed,
        certificate: &Signed,
        user_id: Uuid,
        error: Option<&str>,
    ) -> Value {
        let identity = self.identity_signed();
        let result = server_checks::signup(
            &identity.body,
            &identity.signature,
            &binding.body,
            &binding.signature,
            &certificate.body,
            &certificate.signature,
            SCOPE,
            user_id,
        );
        assert_eq!(result.err().map(|c| c.as_str()), error, "{id}");
        let mut input = serde_json::Map::new();
        input.insert("fn".into(), "signup".into());
        input.insert("build_scope".into(), SCOPE.into());
        self.context(&mut input);
        input.insert("binding_body".into(), hex_of(&binding.body));
        input.insert("binding_signature".into(), hex_of(&binding.signature));
        input.insert("certificate_body".into(), hex_of(&certificate.body));
        input.insert(
            "certificate_signature".into(),
            hex_of(&certificate.signature),
        );
        input.insert("user_id".into(), hex_of(user_id.as_bytes()));
        let expect = match error {
            None => json!({ "ok": {} }),
            Some(code) => json!({ "error": code }),
        };
        case(
            id.into(),
            "deterministic",
            description,
            Value::Object(input),
            expect,
        )
    }

    fn routing_binding_cases(&self) -> Vec<Value> {
        let mut cases = Vec::new();
        let good = self.binding_signed(&self.binding, 70);
        assert_eq!(good.body.len() + good.signature.len(), 3455);
        cases.push(self.binding_case(
            "binding-001",
            "a routing binding (80 bytes, 3 455 with the signature) verifies",
            &good,
            SCOPE,
            None,
        ));
        let other_scope = self.binding_signed(
            &RoutingBinding {
                service_scope: "https://api.example.org".into(),
                ..self.binding.clone()
            },
            75,
        );
        cases.push(self.binding_case(
            "binding-neg-001",
            "a binding signed for the scope of another build",
            &other_scope,
            SCOPE,
            Some("service_scope_mismatch"),
        ));
        let other = AccountIdentity {
            identity_generation: 2,
            ..self.identity.clone()
        };
        let wrong_hash = self.binding_signed(
            &RoutingBinding {
                account_identity_hash: other.hash(),
                ..self.binding.clone()
            },
            71,
        );
        cases.push(self.binding_case(
            "binding-neg-002",
            "signed by the account key, naming another identity",
            &wrong_hash,
            SCOPE,
            Some("identity_mismatch"),
        ));
        let wrong_generation = self.binding_signed(
            &RoutingBinding {
                identity_generation: 2,
                ..self.binding.clone()
            },
            72,
        );
        cases.push(self.binding_case(
            "binding-neg-003",
            "naming another identity_generation",
            &wrong_generation,
            SCOPE,
            Some("identity_mismatch"),
        ));
        let mut nil = good.body.clone();
        let at = 2 + SCOPE.len() + 32 + 4;
        nil[at..at + 16].copy_from_slice(&[0; 16]);
        let nil = signed(&self.account, Purpose::RoutingBinding, nil, 73);
        cases.push(self.binding_case(
            "binding-neg-004",
            "a nil user_id",
            &nil,
            SCOPE,
            Some("encoding_non_canonical"),
        ));
        let foreign = signed(
            &SigningKey::from_seed(&fixed32(56, 0)),
            Purpose::RoutingBinding,
            good.body.clone(),
            74,
        );
        cases.push(self.binding_case(
            "binding-neg-005",
            "signed by another key",
            &foreign,
            SCOPE,
            Some("signature_invalid"),
        ));
        // Server vectors (document 1, «Что проверяет сервер»).
        let certificate = self.certificate_signed(&self.certificate, 80);
        cases.push(self.signup_case(
            "server-001",
            "sign-up: identity, binding and first certificate accepted",
            &good,
            &certificate,
            self.binding.user_id,
            None,
        ));
        cases.push(self.signup_case(
            "server-neg-001",
            "sign-up for a user_id other than the binding's",
            &good,
            &certificate,
            Uuid::from_u128(7),
            Some("outer_field_mismatch"),
        ));
        let mut cut = Signed {
            body: good.body.clone(),
            signature: good.signature[..66].to_vec(),
        };
        cases.push(self.signup_case(
            "server-neg-002",
            "the binding's signature cut to 66 bytes, number left at 0x0002",
            &cut,
            &certificate,
            self.binding.user_id,
            Some("signature_malformed"),
        ));
        cut.signature[..2].copy_from_slice(&1u16.to_be_bytes());
        cases.push(self.signup_case(
            "server-neg-003",
            "the binding's signature cut to its Ed25519 half",
            &cut,
            &certificate,
            self.binding.user_id,
            Some("signature_algorithm_too_weak"),
        ));
        let mut swapped = Signed {
            body: good.body.clone(),
            signature: good.signature.clone(),
        };
        swapped.signature[66..].copy_from_slice(&certificate.signature[66..]);
        cases.push(self.signup_case(
            "server-neg-004",
            "the binding's ML-DSA half taken from the certificate's signature",
            &swapped,
            &certificate,
            self.binding.user_id,
            Some("signature_invalid"),
        ));
        let mut flipped = Signed {
            body: certificate.body.clone(),
            signature: certificate.signature.clone(),
        };
        flipped.signature[2] ^= 0x01;
        cases.push(self.signup_case(
            "server-neg-005",
            "one bit of the certificate's Ed25519 half flipped",
            &good,
            &flipped,
            self.binding.user_id,
            Some("signature_invalid"),
        ));
        let mut ext = Tlv::default();
        ext.set(1, vec![0; 64]);
        let with_ext = self.binding_signed(
            &RoutingBinding {
                ext,
                ..self.binding.clone()
            },
            76,
        );
        cases.push(self.signup_case(
            "server-neg-006",
            "a validly signed binding with a non-empty ext: the server takes exact lengths",
            &with_ext,
            &certificate,
            self.binding.user_id,
            Some("encoding_length_exceeded"),
        ));
        let identity = self.identity_signed();
        cases.push(self.enrollment_case(
            "server-007",
            "a device added: the identity on record and a new certificate",
            &identity,
            &certificate,
            None,
        ));
        let mut cut = Signed {
            body: certificate.body.clone(),
            signature: certificate.signature[..66].to_vec(),
        };
        cut.signature[..2].copy_from_slice(&1u16.to_be_bytes());
        cases.push(self.enrollment_case(
            "server-neg-008",
            "the certificate's signature cut to its Ed25519 half",
            &identity,
            &cut,
            Some("signature_algorithm_too_weak"),
        ));
        let mut flipped = Signed {
            body: certificate.body.clone(),
            signature: certificate.signature.clone(),
        };
        let last = flipped.signature.len() - 1;
        flipped.signature[last] ^= 0x01;
        cases.push(self.enrollment_case(
            "server-neg-009",
            "one bit of the certificate's ML-DSA half flipped",
            &identity,
            &flipped,
            Some("signature_invalid"),
        ));
        let other = AccountIdentity {
            identity_generation: 2,
            ..self.identity.clone()
        };
        let foreign = self.certificate_signed(
            &DeviceCertificate {
                account_identity_hash: other.hash(),
                ..self.certificate.clone()
            },
            77,
        );
        cases.push(self.enrollment_case(
            "server-neg-010",
            "a certificate naming another identity",
            &identity,
            &foreign,
            Some("identity_mismatch"),
        ));
        let mut ext = Tlv::default();
        ext.set(1, vec![0; 64]);
        let with_ext = self.certificate_signed(
            &DeviceCertificate {
                ext,
                ..self.certificate.clone()
            },
            78,
        );
        cases.push(self.enrollment_case(
            "server-neg-011",
            "a validly signed certificate with a non-empty ext",
            &identity,
            &with_ext,
            Some("encoding_length_exceeded"),
        ));
        let sixteen: Vec<String> = (0..16)
            .map(|n| format!("m{n:02}{}", "x".repeat(29)))
            .collect();
        let largest = self.certificate_signed(
            &DeviceCertificate {
                device_modules: sixteen,
                ..self.certificate.clone()
            },
            121,
        );
        cases.push(self.enrollment_case(
            "server-012",
            "the largest module list (16 ids of 32 bytes) is accepted",
            &identity,
            &largest,
            None,
        ));
        let one = self.certificate_signed(
            &DeviceCertificate {
                device_modules: vec!["drive".into()],
                ..self.certificate.clone()
            },
            122,
        );
        cases.push(self.enrollment_case(
            "server-013",
            "a certificate with one module is accepted",
            &identity,
            &one,
            None,
        ));
        let mut over = Signed {
            body: largest.body.clone(),
            signature: largest.signature.clone(),
        };
        let at = over.body.len() - 4 - 8;
        over.body.insert(at, 0);
        cases.push(self.enrollment_case("server-neg-014", "one byte past the largest certificate, with its old signature: the bound answers before the signature", &identity, &over, Some("encoding_length_exceeded")));
        let layout = [
            ("service_scope", 0),
            ("account_identity_hash", 32),
            ("identity_generation", 4),
            ("user_id", 16),
            ("ext", 4),
        ];
        cases.extend(
            self.substitutions("binding", &good, &layout, |id, description, s| {
                self.binding_case(id, description, s, SCOPE, Some("signature_invalid"))
            }),
        );
        cases
    }

    fn certificate_case(
        &self,
        id: &str,
        description: &str,
        s: &Signed,
        build_scope: &str,
        error: Option<&str>,
    ) -> Value {
        let identity = identity::verify_account_identity(
            &self.identity_signed().body,
            &self.identity_signed().signature,
            SCOPE,
        )
        .expect("context");
        let result =
            identity::verify_device_certificate(&s.body, &s.signature, &identity, build_scope);
        let expect = match (error, result) {
            (None, Ok(c)) => json!({ "ok": {
                "account_identity_hash": hex::encode(c.account_identity_hash),
                "identity_generation": c.identity_generation,
                "device_id": hex::encode(c.device_id.as_bytes()),
                "cert_generation": c.cert_generation,
                "kem_generation": c.kem_generation,
                "kem_public_key": hex::encode(c.kem_public_key.to_bytes()),
                "device_modules": c.device_modules,
                "issued_at": c.issued_at,
                "key_hash": hex::encode(c.sig_public_key.key_hash()),
                "device_certificate_hash": hex::encode(c.hash()),
            } }),
            (Some(code), Err(actual)) if actual.as_str() == code => json!({ "error": code }),
            (_, other) => panic!("{id}: {other:?}"),
        };
        let mut input = serde_json::Map::new();
        input.insert("fn".into(), "verify_device_certificate".into());
        input.insert("build_scope".into(), build_scope.into());
        self.context(&mut input);
        input.insert("body".into(), hex_of(&s.body));
        input.insert("signature".into(), hex_of(&s.signature));
        case(
            id.into(),
            "deterministic",
            description,
            Value::Object(input),
            expect,
        )
    }

    fn device_certificate_cases(&self) -> Vec<Value> {
        let mut cases = Vec::new();
        let good = self.certificate_signed(&self.certificate, 80);
        assert_eq!(good.body.len() + good.signature.len(), 6691);
        cases.push(self.certificate_case(
            "certificate-001",
            "a device certificate (3 316 bytes with pim and notes, 6 691 with the signature) verifies",
            &good,
            SCOPE,
            None,
        ));
        let other_scope = self.certificate_signed(
            &DeviceCertificate {
                service_scope: "https://api.example.org".into(),
                ..self.certificate.clone()
            },
            88,
        );
        cases.push(self.certificate_case(
            "certificate-neg-001",
            "a certificate signed for the scope of another build",
            &other_scope,
            SCOPE,
            Some("service_scope_mismatch"),
        ));
        let mut mlkem = self.certificate.encode_body();
        break_mlkem(&mut mlkem, 2 + SCOPE.len() + 32 + 4 + 16 + 4 + 1986 + 2 + 4);
        let mlkem = signed(&self.account, Purpose::DeviceCertificate, mlkem, 81);
        cases.push(self.certificate_case(
            "certificate-neg-002",
            "a signed certificate whose ML-KEM key fails the modulus check",
            &mlkem,
            SCOPE,
            Some("public_key_invalid"),
        ));
        for (n, (name, offset)) in [
            ("identity_generation", 2 + SCOPE.len() + 32),
            ("cert_generation", 2 + SCOPE.len() + 32 + 4 + 16),
            (
                "kem_generation",
                2 + SCOPE.len() + 32 + 4 + 16 + 4 + 1986 + 2,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut zero = self.certificate.encode_body();
            zero[offset..offset + 4].copy_from_slice(&[0; 4]);
            let zero = signed(
                &self.account,
                Purpose::DeviceCertificate,
                zero,
                82 + n as u8,
            );
            cases.push(self.certificate_case(
                &format!("certificate-neg-{:03}", 3 + n),
                &format!("{name} 0"),
                &zero,
                SCOPE,
                Some("encoding_non_canonical"),
            ));
        }
        let other = AccountIdentity {
            identity_generation: 2,
            ..self.identity.clone()
        };
        let foreign_identity = self.certificate_signed(
            &DeviceCertificate {
                account_identity_hash: other.hash(),
                ..self.certificate.clone()
            },
            85,
        );
        cases.push(self.certificate_case(
            "certificate-neg-006",
            "signed by the account key, naming another identity",
            &foreign_identity,
            SCOPE,
            Some("identity_mismatch"),
        ));
        let foreign = signed(
            &SigningKey::from_seed(&fixed32(56, 0)),
            Purpose::DeviceCertificate,
            good.body.clone(),
            86,
        );
        cases.push(self.certificate_case(
            "certificate-neg-007",
            "signed by a key other than the account's",
            &foreign,
            SCOPE,
            Some("signature_invalid"),
        ));
        let mut suite = good.body.clone();
        let at = 2 + SCOPE.len() + 32 + 4 + 16 + 4 + 1986;
        suite[at..at + 2].copy_from_slice(&2u16.to_be_bytes());
        let suite = signed(&self.account, Purpose::DeviceCertificate, suite, 87);
        cases.push(self.certificate_case(
            "certificate-neg-008",
            "kem_suite 0x0002",
            &suite,
            SCOPE,
            Some("unsupported_suite"),
        ));
        // device_modules written by hand: u32(count), then u16(len) ‖ id each.
        let at = good.body.len() - 4 - 8 - 16;
        let with_list = |elements: &[&[u8]], count: u32| {
            let mut body = good.body[..at].to_vec();
            body.extend_from_slice(&count.to_be_bytes());
            for element in elements {
                body.extend_from_slice(&u16::try_from(element.len()).expect("short").to_be_bytes());
                body.extend_from_slice(element);
            }
            body.extend_from_slice(&good.body[at + 16..]);
            body
        };
        let long = [b'a'; 33];
        let seventeen: Vec<String> = (0..17).map(|n| format!("m{n:02}")).collect();
        let seventeen: Vec<&[u8]> = seventeen.iter().map(|m| m.as_bytes()).collect();
        for (n, (description, list, count, error)) in [
            ("device_modules empty", vec![], 0, "encoding_non_canonical"),
            (
                "device_modules with a repeat",
                vec![&b"pim"[..], b"pim"],
                2,
                "encoding_non_canonical",
            ),
            (
                "device_modules not in ascending order (notes before pim)",
                vec![&b"notes"[..], b"pim"],
                2,
                "encoding_non_canonical",
            ),
            (
                "a module id with a capital",
                vec![&b"Pim"[..]],
                1,
                "encoding_non_canonical",
            ),
            (
                "a module id that starts with a digit",
                vec![&b"2fa"[..]],
                1,
                "encoding_non_canonical",
            ),
            (
                "a module id of length 0",
                vec![&b""[..]],
                1,
                "encoding_non_canonical",
            ),
            (
                "a module id of 33 bytes",
                vec![&long[..]],
                1,
                "encoding_length_exceeded",
            ),
            ("17 modules", seventeen, 17, "encoding_length_exceeded"),
        ]
        .into_iter()
        .enumerate()
        {
            let bad = signed(
                &self.account,
                Purpose::DeviceCertificate,
                with_list(&list, count),
                110 + n as u8,
            );
            cases.push(self.certificate_case(
                &format!("certificate-neg-{:03}", 9 + n),
                description,
                &bad,
                SCOPE,
                Some(error),
            ));
        }
        let one = self.certificate_signed(
            &DeviceCertificate {
                device_modules: vec!["drive".into()],
                ..self.certificate.clone()
            },
            120,
        );
        cases.push(self.certificate_case(
            "certificate-002",
            "a certificate of a drive installation (one module)",
            &one,
            SCOPE,
            None,
        ));
        let layout = [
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
        cases.extend(
            self.substitutions("certificate", &good, &layout, |id, description, s| {
                self.certificate_case(id, description, s, SCOPE, Some("signature_invalid"))
            }),
        );
        cases
    }

    /// One certificate of a succession case with its identity and scope.
    fn succession_side(&self, identity: &AccountIdentity, s: &Signed) -> Value {
        let signed = signed(
            &self.account,
            Purpose::AccountIdentity,
            identity.encode_body(),
            60,
        );
        json!({
            "build_scope": identity.service_scope,
            "identity_body": hex_of(&signed.body),
            "identity_signature": hex_of(&signed.signature),
            "body": hex_of(&s.body),
            "signature": hex_of(&s.signature),
        })
    }

    /// The table of document 2b «Преемство сертификатов»; `renewal-*` were in
    /// device-certificate.json before it.
    fn certificate_succession_cases(&self) -> Vec<Value> {
        let old = &self.certificate;
        let later = DeviceCertificate {
            cert_generation: 3,
            kem_generation: 3,
            ..old.clone()
        };
        let other_kem = KemPublicKey::from_private_seed(&fixed32(57, 0));
        let renewed = DeviceCertificate {
            cert_generation: 2,
            kem_generation: 2,
            kem_public_key: other_kem.clone(),
            ..old.clone()
        };
        let second_identity = AccountIdentity {
            identity_generation: 2,
            ..self.identity.clone()
        };
        let other_scope = AccountIdentity {
            service_scope: "https://api.example.org".into(),
            ..self.identity.clone()
        };
        let mine = &self.identity;
        let cases = [
            (
                "renewal-001",
                "the KEM key renewed: same device_id and signing key, both generations higher",
                old,
                mine,
                renewed.clone(),
                None,
            ),
            (
                "renewal-neg-001",
                "the same device_id with another signing key",
                old,
                mine,
                DeviceCertificate {
                    sig_public_key: SigningKey::from_seed(&fixed32(58, 0)).public_key(),
                    ..renewed.clone()
                },
                Some("device_key_changed"),
            ),
            (
                "renewal-neg-002",
                "another KEM key under the same kem_generation",
                old,
                mine,
                DeviceCertificate {
                    kem_generation: 1,
                    ..renewed.clone()
                },
                Some("kem_generation_mismatch"),
            ),
            (
                "renewal-neg-003",
                "cert_generation not higher",
                old,
                mine,
                DeviceCertificate {
                    cert_generation: 1,
                    ..renewed.clone()
                },
                Some("generation_not_increasing"),
            ),
            (
                "succession-001",
                "only device_modules changed: the KEM key and its generation stay",
                old,
                mine,
                DeviceCertificate {
                    cert_generation: 2,
                    device_modules: vec!["drive".into()],
                    ..old.clone()
                },
                None,
            ),
            (
                "succession-002",
                "generations skipped: both higher by 5",
                old,
                mine,
                DeviceCertificate {
                    cert_generation: 6,
                    kem_generation: 6,
                    ..renewed.clone()
                },
                None,
            ),
            (
                "succession-neg-001",
                "another device_id",
                old,
                mine,
                DeviceCertificate {
                    device_id: Uuid::from_u128(0x0193_f3a1_7c00_7000_8000_0000_0000_0003),
                    ..renewed.clone()
                },
                Some("identity_mismatch"),
            ),
            (
                "succession-neg-002",
                "another account identity (its generation 2)",
                old,
                &second_identity,
                DeviceCertificate {
                    account_identity_hash: second_identity.hash(),
                    identity_generation: 2,
                    ..renewed.clone()
                },
                Some("identity_mismatch"),
            ),
            (
                "succession-neg-003",
                "another service_scope, valid in its own build",
                old,
                &other_scope,
                DeviceCertificate {
                    service_scope: other_scope.service_scope.clone(),
                    account_identity_hash: other_scope.hash(),
                    ..renewed.clone()
                },
                Some("identity_mismatch"),
            ),
            (
                "succession-neg-004",
                "cert_generation lower",
                &later,
                mine,
                DeviceCertificate {
                    kem_generation: 4,
                    ..renewed.clone()
                },
                Some("generation_not_increasing"),
            ),
            (
                "succession-neg-005",
                "kem_generation lower",
                &later,
                mine,
                DeviceCertificate {
                    cert_generation: 4,
                    ..renewed.clone()
                },
                Some("generation_not_increasing"),
            ),
            (
                "succession-neg-006",
                "the same KEM key under a higher kem_generation",
                old,
                mine,
                DeviceCertificate {
                    kem_public_key: old.kem_public_key.clone(),
                    ..renewed.clone()
                },
                Some("kem_generation_mismatch"),
            ),
            (
                "succession-neg-007",
                "another signing key and a lower cert_generation: the key is checked first",
                &later,
                mine,
                DeviceCertificate {
                    sig_public_key: SigningKey::from_seed(&fixed32(58, 0)).public_key(),
                    kem_generation: 4,
                    ..renewed
                },
                Some("device_key_changed"),
            ),
        ];
        cases
            .into_iter()
            .zip(90..)
            .map(|((id, description, old, identity, new, error), rnd)| {
                assert_eq!(
                    identity::check_certificate_succession(old, &new)
                        .err()
                        .map(|c| c.as_str()),
                    error,
                    "{id}"
                );
                case(
                    id.into(),
                    "deterministic",
                    description,
                    json!({
                        "fn": "certificate_succession",
                        "old": self.succession_side(mine, &self.certificate_signed(old, 80)),
                        "new": self.succession_side(identity, &self.certificate_signed(&new, rnd)),
                    }),
                    match error {
                        None => json!({ "ok": {} }),
                        Some(code) => json!({ "error": code }),
                    },
                )
            })
            .collect()
    }

    /// One case per field: its last byte flipped under the original signature.
    fn substitutions(
        &self,
        prefix: &str,
        signed: &Signed,
        layout: &[(&str, usize)],
        make: impl Fn(&str, &str, &Signed) -> Value,
    ) -> Vec<Value> {
        let mut start = 0;
        let mut out = Vec::new();
        for (n, (name, len)) in layout.iter().enumerate() {
            let len = if *name == "service_scope" {
                2 + SCOPE.len()
            } else {
                *len
            };
            let mut body = signed.body.clone();
            body[start + len - 1] ^= 0x01;
            let changed = Signed {
                body,
                signature: signed.signature.clone(),
            };
            out.push(make(
                &format!("{prefix}-field-{:03}", n + 1),
                &format!("{name} changed (its last byte) under the original signature"),
                &changed,
            ));
            start += len;
        }
        assert_eq!(start, signed.body.len(), "{prefix} layout");
        out
    }

    fn enrollment_case(
        &self,
        id: &str,
        description: &str,
        identity: &Signed,
        certificate: &Signed,
        error: Option<&str>,
    ) -> Value {
        let result = server_checks::device_enrollment(
            &identity.body,
            &identity.signature,
            &certificate.body,
            &certificate.signature,
            SCOPE,
        );
        assert_eq!(result.err().map(|c| c.as_str()), error, "{id}");
        let expect = match error {
            None => json!({ "ok": {} }),
            Some(code) => json!({ "error": code }),
        };
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "device_enrollment", "build_scope": SCOPE,
                    "identity_body": hex::encode(&identity.body), "identity_signature": hex::encode(&identity.signature),
                    "certificate_body": hex::encode(&certificate.body), "certificate_signature": hex::encode(&certificate.signature) }),
            expect,
        )
    }

    /// The structure cases of transcript.json: where the key sits, the scope's
    /// length, and the ML-KEM key.
    fn transcript_cases(&self) -> Vec<Value> {
        let mut cases = Vec::new();
        let long_scope = "https://sync.kamori.example:8443";
        let identity = AccountIdentity {
            service_scope: long_scope.into(),
            ..self.identity.clone()
        };
        let s = signed(
            &self.account,
            Purpose::AccountIdentity,
            identity.encode_body(),
            66,
        );
        let mut c = self.identity_case(
            "transcript-identity-001",
            "a 32-byte scope moves the key to offset 2 + 32 + 4 = 38",
            &s,
            long_scope,
            None,
        );
        c["id"] = "transcript-identity-001".into();
        cases.push(c);
        let mut long = vec![0x01, 0x00];
        long.extend(std::iter::repeat_n(b'a', 256));
        long.extend_from_slice(&self.identity.encode_body()[2 + SCOPE.len()..]);
        let s = Signed {
            body: long,
            signature: self.identity_signed().signature,
        };
        cases.push(self.identity_case(
            "transcript-identity-002",
            "a scope length of 256 is refused before the key is read",
            &s,
            SCOPE,
            Some("encoding_length_exceeded"),
        ));
        let empty = Signed {
            body: [
                &[0u8, 0][..],
                &self.identity.encode_body()[2 + SCOPE.len()..],
            ]
            .concat(),
            signature: self.identity_signed().signature,
        };
        cases.push(self.identity_case(
            "transcript-identity-003",
            "an empty scope",
            &empty,
            SCOPE,
            Some("encoding_non_canonical"),
        ));
        let mut mlkem = self.identity.encode_body();
        let at = 2 + SCOPE.len() + 4 + 1986 + 2;
        mlkem[at + 1] |= 0xF0;
        mlkem[at + 2] = 0xFF;
        let mlkem = signed(&self.account, Purpose::AccountIdentity, mlkem, 67);
        cases.push(self.identity_case(
            "transcript-identity-004",
            "the second ML-KEM coefficient 0xFFF",
            &mlkem,
            SCOPE,
            Some("public_key_invalid"),
        ));
        cases
    }
}

fn package_context(kind: u8) -> (key_package::Context, Value) {
    let ctx = key_package::Context {
        kind: if kind == 1 {
            key_package::Kind::Device
        } else {
            key_package::Kind::Recovery
        },
        space_id: Uuid::from_u128(0x0193_f3a1_7c00_7000_8000_0000_0000_0010),
        key_epoch: 3,
        recipient_identity_hash: fixed32(70, 0),
        identity_generation: 1,
        recipient_key_hash: fixed32(71, 0),
        manifest_hash: fixed32(72, 0),
    };
    let json = context_json(&ctx);
    (ctx, json)
}

fn context_json(ctx: &key_package::Context) -> Value {
    json!({
        "kind": ctx.kind as u8,
        "space_id": hex::encode(ctx.space_id.as_bytes()),
        "key_epoch": ctx.key_epoch,
        "recipient_identity_hash": hex::encode(ctx.recipient_identity_hash),
        "identity_generation": ctx.identity_generation,
        "recipient_key_hash": hex::encode(ctx.recipient_key_hash),
        "manifest_hash": hex::encode(ctx.manifest_hash),
    })
}

fn randomness64(domain: u8) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&fixed32(domain, 0));
    out[32..].copy_from_slice(&fixed32(domain, 1));
    out
}

fn key_package_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let seed = fixed32(73, 0);
    let sk = kem::KemSecretKey::from_seed(&seed);
    let epoch_key = fixed32(74, 0);
    let mut packages = Vec::new();
    for (n, kind) in [1u8, 2].into_iter().enumerate() {
        let (ctx, json) = package_context(kind);
        cases.push(case(
            format!("package-info-{:03}", n + 1),
            "deterministic",
            "info: 149 bytes naming kind, space, epoch, recipient, generation, key and manifest",
            json!({ "fn": "info", "context": json }),
            json!({ "ok": { "info": hex::encode(ctx.info()) } }),
        ));
        let randomness = randomness64(75 + n as u8);
        let package =
            key_package::seal_with_randomness(&ctx, &sk.public_key(), &epoch_key, &randomness)
                .expect("seal");
        assert_eq!(
            *key_package::open_unverified(&ctx, &sk, &package).expect("open"),
            epoch_key
        );
        cases.push(case(
            format!("package-seal-{:03}", n + 1),
            "fixed-randomness",
            if kind == 1 { "a device package, sealed with 64 given bytes of randomness (1 171 bytes)" } else { "a recovery package, sealed with 64 given bytes of randomness" },
            json!({ "fn": "seal", "context": json, "recipient_seed": hex::encode(seed), "epoch_key": hex::encode(epoch_key), "randomness": hex::encode(randomness) }),
            json!({ "ok": { "package": hex::encode(package), "package_hash": hex::encode(key_package::hash(&package)) } }),
        ));
        cases.push(case(
            format!("package-open-{:03}", n + 1),
            "deterministic",
            if kind == 1 { "the device package opens" } else { "the recovery package opens" },
            json!({ "fn": "open", "context": json, "recipient_seed": hex::encode(seed), "package": hex::encode(package) }),
            json!({ "ok": { "epoch_key": hex::encode(epoch_key) } }),
        ));
        packages.push((ctx, json, package));
    }
    let (ctx, json, package) = packages[0].clone();
    let open_case = |id: &str, description: &str, context: Value, package: &[u8], error: &str| {
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "open", "context": context, "recipient_seed": hex::encode(seed), "package": hex::encode(package) }),
            json!({ "error": error }),
        )
    };
    let substitutions: [(&str, key_package::Context); 7] = [
        (
            "kind",
            key_package::Context {
                kind: key_package::Kind::Recovery,
                ..ctx.clone()
            },
        ),
        (
            "space_id",
            key_package::Context {
                space_id: Uuid::from_u128(0x0193_f3a1_7c00_7000_8000_0000_0000_0011),
                ..ctx.clone()
            },
        ),
        (
            "key_epoch",
            key_package::Context {
                key_epoch: 4,
                ..ctx.clone()
            },
        ),
        (
            "recipient_identity_hash",
            key_package::Context {
                recipient_identity_hash: fixed32(76, 9),
                ..ctx.clone()
            },
        ),
        (
            "identity_generation",
            key_package::Context {
                identity_generation: 2,
                ..ctx.clone()
            },
        ),
        (
            "recipient_key_hash",
            key_package::Context {
                recipient_key_hash: fixed32(77, 9),
                ..ctx.clone()
            },
        ),
        (
            "manifest_hash",
            key_package::Context {
                manifest_hash: fixed32(78, 9),
                ..ctx.clone()
            },
        ),
    ];
    for (n, (name, changed)) in substitutions.into_iter().enumerate() {
        assert_eq!(
            key_package::open_unverified(&changed, &sk, &package)
                .err()
                .map(|c| c.as_str()),
            Some("key_package_open_failed")
        );
        cases.push(open_case(
            &format!("package-neg-{:03}", n + 1),
            &format!("{name} substituted: the package does not open"),
            context_json(&changed),
            &package,
            "key_package_open_failed",
        ));
    }
    let mut longer = package.to_vec();
    longer.push(0);
    let mut suite = package;
    suite[2] = 0x02;
    let mut version = package;
    version[0] = 0x01;
    let zero_x25519 = zero_x25519_package(&ctx, &seed, &epoch_key, &package);
    let stranger = fixed32(79, 0);
    for (n, (description, bytes, error)) in [
        (
            "one byte longer than 1 171",
            longer,
            "key_package_malformed",
        ),
        (
            "one byte shorter than 1 171",
            package[..1170].to_vec(),
            "key_package_malformed",
        ),
        ("version 0x01", version.to_vec(), "key_package_malformed"),
        ("kem_suite 0x0002", suite.to_vec(), "unsupported_suite"),
        (
            "the X25519 half of enc is the identity point: the accepting X-Wing opens this package, the strict one refuses it",
            zero_x25519.to_vec(),
            "key_package_open_failed",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            key_package::open_unverified(&ctx, &sk, &bytes)
                .err()
                .map(|c| c.as_str()),
            Some(error),
            "{description}"
        );
        cases.push(open_case(
            &format!("package-neg-{:03}", 8 + n),
            description,
            json.clone(),
            &bytes,
            error,
        ));
    }
    // Another recipient's key.
    let other = kem::KemSecretKey::from_seed(&stranger);
    assert!(key_package::open_unverified(&ctx, &other, &package).is_err());
    cases.push(case(
        "package-neg-013".into(),
        "deterministic",
        "another recipient's key",
        json!({ "fn": "open", "context": json, "recipient_seed": hex::encode(stranger), "package": hex::encode(package) }),
        json!({ "error": "key_package_open_failed" }),
    ));
    // Acceptance: the three steps.
    let mut hashes = vec![
        key_package::hash(&package),
        key_package::hash(&packages[1].2),
        fixed32(80, 0),
    ];
    hashes.sort();
    let list = key_package::HashList::parse(&hashes.concat()).expect("list");
    let without = {
        let mut h = [key_package::hash(&packages[1].2), fixed32(80, 0)];
        h.sort();
        key_package::HashList::parse(&h.concat()).expect("list")
    };
    let commitment = epoch::key_commitment(&epoch_key, &ctx.space_id, ctx.key_epoch);
    let accept_case = |id: &str,
                       description: &str,
                       list: &key_package::HashList,
                       list_bytes: &[u8],
                       set_hash: [u8; 32],
                       commitment: [u8; 32],
                       error: Option<&str>| {
        let result = key_package::accept(&ctx, &sk, &package, list, &set_hash, &commitment);
        let expect = match (error, result) {
            (None, Ok(key)) => json!({ "ok": { "epoch_key": hex::encode(&key[..]) } }),
            (Some(code), Err(actual)) if actual.as_str() == code => json!({ "error": code }),
            (_, other) => panic!("{id}: {other:?}"),
        };
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "accept", "context": json, "recipient_seed": hex::encode(seed), "package": hex::encode(package),
                    "list": hex::encode(list_bytes), "signed_set_hash": hex::encode(set_hash), "epoch_key_commitment": hex::encode(commitment) }),
            expect,
        )
    };
    cases.push(accept_case(
        "accept-001",
        "in the signed set, opens, matches the commitment",
        &list,
        &hashes.concat(),
        list.set_hash(),
        commitment,
        None,
    ));
    let without_bytes = {
        let mut h = [key_package::hash(&packages[1].2), fixed32(80, 0)];
        h.sort();
        h.concat()
    };
    cases.push(accept_case(
        "accept-neg-001",
        "the package's hash is not in the list",
        &without,
        &without_bytes,
        without.set_hash(),
        commitment,
        Some("key_package_not_in_set"),
    ));
    cases.push(accept_case(
        "accept-neg-002",
        "the list's hash is not the signed one",
        &list,
        &hashes.concat(),
        fixed32(81, 0),
        commitment,
        Some("package_set_hash_mismatch"),
    ));
    let other_epoch = epoch::key_commitment(&epoch_key, &ctx.space_id, ctx.key_epoch + 1);
    cases.push(accept_case(
        "accept-neg-003",
        "the commitment of another epoch",
        &list,
        &hashes.concat(),
        list.set_hash(),
        other_epoch,
        Some("epoch_key_commitment_mismatch"),
    ));
    let other_key = epoch::key_commitment(&fixed32(82, 0), &ctx.space_id, ctx.key_epoch);
    cases.push(accept_case(
        "accept-neg-004",
        "the commitment of another key",
        &list,
        &hashes.concat(),
        list.set_hash(),
        other_key,
        Some("epoch_key_commitment_mismatch"),
    ));
    // Hash lists.
    cases.push(case(
        "hash-list-001".into(),
        "deterministic",
        "three hashes in ascending order",
        json!({ "fn": "hash_list", "list": hex::encode(hashes.concat()) }),
        json!({ "ok": { "set_hash": hex::encode(list.set_hash()) } }),
    ));
    let mut unsorted = hashes.clone();
    unsorted.swap(0, 1);
    let max: Vec<u8> = (0..2049u32)
        .flat_map(|n| {
            let mut h = [0; 32];
            h[28..].copy_from_slice(&n.to_be_bytes());
            h
        })
        .collect();
    for (n, (description, bytes, error)) in [
        (
            "hashes not in ascending order",
            unsorted.concat(),
            "encoding_non_canonical",
        ),
        (
            "a repeated hash",
            [hashes[0], hashes[0]].concat(),
            "encoding_non_canonical",
        ),
        (
            "a length that is not a multiple of 32",
            hashes.concat()[..95].to_vec(),
            "encoding_truncated",
        ),
        ("2 049 hashes", max, "encoding_length_exceeded"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            key_package::HashList::parse(&bytes)
                .err()
                .map(|c| c.as_str()),
            Some(error)
        );
        cases.push(case(
            format!("hash-list-neg-{:03}", n + 1),
            "deterministic",
            description,
            json!({ "fn": "hash_list", "list": hex::encode(bytes) }),
            json!({ "error": error }),
        ));
    }
    // Epoch keys.
    let stream = Uuid::from_u128(0x0193_f3a1_7c00_7000_8000_0000_0000_0020);
    cases.push(case("epoch-keys-001".into(), "deterministic", "stream, metadata and ephemeral keys and the commitment of one epoch key",
        json!({ "fn": "epoch_keys", "epoch_key": hex::encode(epoch_key), "space_id": hex::encode(ctx.space_id.as_bytes()), "stream_id": hex::encode(stream.as_bytes()), "key_epoch": ctx.key_epoch }),
        json!({ "ok": {
            "stream_key": hex::encode(&epoch::stream_key(&epoch_key, &ctx.space_id, &stream, ctx.key_epoch)[..]),
            "metadata_key": hex::encode(&epoch::metadata_key(&epoch_key, &ctx.space_id, ctx.key_epoch)[..]),
            "ephemeral_key": hex::encode(&epoch::ephemeral_key(&epoch_key, &ctx.space_id, ctx.key_epoch)[..]),
            "key_commitment": hex::encode(commitment),
        } })));
    cases
}

fn hpke_psk_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let seed = fixed32(85, 0);
    let sk = kem::KemSecretKey::from_seed(&seed);
    let info = b"kamori pairing test info".to_vec();
    let psk = fixed32(86, 0);
    let psk_id = b"pairing-1".to_vec();
    let plaintext = b"desktop pairing payload".to_vec();
    let randomness = randomness64(87);
    let (enc, ct) = kem::seal_psk_with_randomness(
        &sk.public_key(),
        &info,
        &psk,
        &psk_id,
        &plaintext,
        &randomness,
    )
    .expect("seal");
    cases.push(case("psk-seal-001".into(), "fixed-randomness", "Psk mode with a 32-byte key, sealed with 64 given bytes of randomness",
        json!({ "fn": "seal_psk", "recipient_seed": hex::encode(seed), "info": hex::encode(&info), "psk": hex::encode(psk), "psk_id": hex::encode(&psk_id), "plaintext": hex::encode(&plaintext), "randomness": hex::encode(randomness) }),
        json!({ "ok": { "enc": hex::encode(&enc), "ct": hex::encode(&ct) } })));
    let open = |id: &str, description: &str, psk: &[u8], psk_id: &[u8], expect: Value| {
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "open_psk", "recipient_seed": hex::encode(seed), "info": hex::encode(&info), "psk": hex::encode(psk), "psk_id": hex::encode(psk_id), "enc": hex::encode(&enc), "ct": hex::encode(&ct) }),
            expect,
        )
    };
    cases.push(open(
        "psk-open-001",
        "opens with the same key and id",
        &psk,
        &psk_id,
        json!({ "ok": { "plaintext": hex::encode(&plaintext) } }),
    ));
    cases.push(open(
        "psk-neg-001",
        "an empty psk_id",
        &psk,
        b"",
        json!({ "error": "psk_invalid" }),
    ));
    cases.push(open(
        "psk-neg-002",
        "a 31-byte psk",
        &psk[..31],
        &psk_id,
        json!({ "error": "psk_invalid" }),
    ));
    cases.push(open(
        "psk-neg-003",
        "an empty psk",
        &[],
        &psk_id,
        json!({ "error": "psk_invalid" }),
    ));
    cases.push(open(
        "psk-neg-004",
        "another psk",
        &fixed32(88, 0),
        &psk_id,
        json!({ "error": "hpke_open_failed" }),
    ));
    cases.push(open(
        "psk-neg-005",
        "another psk_id",
        &psk,
        b"pairing-2",
        json!({ "error": "hpke_open_failed" }),
    ));
    cases.push(case("psk-neg-006".into(), "deterministic", "a Psk ciphertext opened in Base mode",
        json!({ "fn": "open_base", "recipient_seed": hex::encode(seed), "info": hex::encode(&info), "enc": hex::encode(&enc), "ct": hex::encode(&ct) }),
        json!({ "error": "hpke_open_failed" })));
    cases.push(case("psk-neg-007".into(), "deterministic", "an enc one byte short: hpke_malformed",
        json!({ "fn": "open_psk", "recipient_seed": hex::encode(seed), "info": hex::encode(&info), "psk": hex::encode(psk), "psk_id": hex::encode(&psk_id), "enc": hex::encode(&enc[..enc.len() - 1]), "ct": hex::encode(&ct) }),
        json!({ "error": "hpke_malformed" })));
    cases
}

/// RFC 9180 Base-mode key schedule for X-Wing, HKDF-SHA256, ChaCha20-Poly1305,
/// written out by hand: `(key, base_nonce)` for a shared secret and `info`.
fn hpke_base_schedule(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let mut suite_id = b"HPKE".to_vec();
    suite_id.extend_from_slice(&[0x64, 0x7a, 0x00, 0x01, 0x00, 0x03]);
    let labeled = |label: &[u8], rest: &[u8]| -> Vec<u8> {
        [b"HPKE-v1".as_slice(), &suite_id, label, rest].concat()
    };
    let extract = |salt: &[u8], label: &[u8], ikm: &[u8]| -> Vec<u8> {
        Hkdf::<Sha256>::extract(Some(salt), &labeled(label, ikm))
            .0
            .to_vec()
    };
    let expand = |prk: &[u8], label: &[u8], context: &[u8], out: &mut [u8]| {
        let length = u16::try_from(out.len()).expect("short").to_be_bytes();
        let full = [length.as_slice(), &labeled(label, context)].concat();
        Hkdf::<Sha256>::from_prk(prk)
            .expect("prk")
            .expand(&full, out)
            .expect("expand");
    };
    let psk_id_hash = extract(b"", b"psk_id_hash", b"");
    let info_hash = extract(b"", b"info_hash", info);
    let context = [[0u8].as_slice(), &psk_id_hash, &info_hash].concat();
    let secret = extract(shared_secret, b"secret", b"");
    let mut key = [0; 32];
    let mut nonce = [0; 12];
    expand(&secret, b"key", &context, &mut key);
    expand(&secret, b"base_nonce", &context, &mut nonce);
    (key, nonce)
}

/// A package whose X25519 half of `enc` is the identity point, sealed so that
/// the accepting X-Wing (`hpke::kem::XWing`) opens it: only the strict variant
/// refuses it, so the vector tells the two apart.
fn zero_x25519_package(
    ctx: &key_package::Context,
    seed: &[u8; 32],
    epoch_key: &[u8; 32],
    real: &[u8],
) -> Vec<u8> {
    use chacha20poly1305::ChaCha20Poly1305;
    use chacha20poly1305::aead::{Aead, KeyInit};
    use hpke::{Deserializable, Kem as _};
    type Lenient = hpke::kem::XWing;
    let sk = <Lenient as hpke::Kem>::PrivateKey::from_bytes(seed).expect("seed");
    let info = ctx.info();
    let lenient_secret = |enc: &[u8]| {
        let enc = <Lenient as hpke::Kem>::EncappedKey::from_bytes(enc).expect("enc");
        Lenient::decap(&sk, None, &enc)
            .expect("the accepting X-Wing decapsulates")
            .0
            .to_vec()
    };
    // The hand schedule first opens a real package: it is RFC 9180's.
    let (key, nonce) = hpke_base_schedule(&lenient_secret(&real[3..1123]), &info);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("key");
    let opened = cipher
        .decrypt(&nonce.into(), &real[1123..])
        .expect("the hand schedule opens a real package");
    assert_eq!(opened.as_slice(), epoch_key);
    let mut package = real.to_vec();
    package[3 + 1088..1123].fill(0);
    let (key, nonce) = hpke_base_schedule(&lenient_secret(&package[3..1123]), &info);
    let ct = ChaCha20Poly1305::new_from_slice(&key)
        .expect("key")
        .encrypt(&nonce.into(), epoch_key.as_slice())
        .expect("seal");
    package[1123..].copy_from_slice(&ct);
    // The accepting X-Wing opens it; ours refuses.
    let enc = <Lenient as hpke::Kem>::EncappedKey::from_bytes(&package[3..1123]).expect("enc");
    let lenient_open =
        hpke::single_shot_open::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, Lenient>(
            &hpke::OpModeR::Base,
            &sk,
            &enc,
            &info,
            &package[1123..],
            b"",
        )
        .expect("the accepting X-Wing opens it");
    assert_eq!(lenient_open.as_slice(), epoch_key);
    package
}

fn master_key_wrap_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let scope = "https://api.kamori.app";
    let mk = fixed32(90, 0);
    let export_key: Vec<u8> = [fixed32(91, 0), fixed32(91, 1)].concat();
    let identity_hash = fixed32(92, 0);
    let nonce: [u8; 24] = fixed32(93, 0)[..24].try_into().expect("24");
    let wrapped =
        master_key_wrap::wrap_with_nonce(&export_key, &mk, scope, &identity_hash, 1, &nonce)
            .expect("wrap");
    cases.push(case("wrap-001".into(), "fixed-randomness", "MK under a 64-byte OPAQUE export_key, nonce given: 73 bytes",
        json!({ "fn": "wrap", "export_key": hex::encode(&export_key), "master_key": hex::encode(mk), "service_scope": scope,
                "account_identity_hash": hex::encode(identity_hash), "identity_generation": 1, "nonce": hex::encode(nonce) }),
        json!({ "ok": { "wrapped": hex::encode(wrapped) } })));
    let unwrap_case = |id: &str,
                       description: &str,
                       export_key: &[u8],
                       wrapped: &[u8],
                       scope: &str,
                       identity_hash: [u8; 32],
                       generation: u32| {
        let expect =
            match master_key_wrap::unwrap(export_key, wrapped, scope, &identity_hash, generation) {
                Ok(mk) => json!({ "ok": { "master_key": hex::encode(&mk[..]) } }),
                Err(code) => json!({ "error": code.as_str() }),
            };
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "unwrap", "export_key": hex::encode(export_key), "wrapped": hex::encode(wrapped), "service_scope": scope,
                    "account_identity_hash": hex::encode(identity_hash), "identity_generation": generation }),
            expect,
        )
    };
    cases.push(unwrap_case(
        "unwrap-001",
        "unwraps with the same export_key and context",
        &export_key,
        &wrapped,
        scope,
        identity_hash,
        1,
    ));
    let short_key = fixed32(97, 0);
    let wrapped_32 =
        master_key_wrap::wrap_with_nonce(&short_key, &mk, scope, &identity_hash, 1, &nonce)
            .expect("wrap");
    cases.push(case("wrap-002".into(), "fixed-randomness", "an export_key of exactly 32 bytes is enough",
        json!({ "fn": "wrap", "export_key": hex::encode(short_key), "master_key": hex::encode(mk), "service_scope": scope,
                "account_identity_hash": hex::encode(identity_hash), "identity_generation": 1, "nonce": hex::encode(nonce) }),
        json!({ "ok": { "wrapped": hex::encode(wrapped_32) } })));
    cases.push(unwrap_case(
        "unwrap-002",
        "unwraps under a 32-byte export_key",
        &short_key,
        &wrapped_32,
        scope,
        identity_hash,
        1,
    ));
    let mut negatives = vec![
        (
            "another export_key",
            [fixed32(94, 0), fixed32(94, 1)].concat(),
            wrapped.to_vec(),
            scope,
            identity_hash,
            1,
            "master_key_wrap_open_failed",
        ),
        (
            "account_identity_hash substituted",
            export_key.clone(),
            wrapped.to_vec(),
            scope,
            fixed32(95, 0),
            1,
            "master_key_wrap_open_failed",
        ),
        (
            "identity_generation substituted",
            export_key.clone(),
            wrapped.to_vec(),
            scope,
            identity_hash,
            2,
            "master_key_wrap_open_failed",
        ),
        (
            "service_scope substituted",
            export_key.clone(),
            wrapped.to_vec(),
            "https://api.kamori.dev",
            identity_hash,
            1,
            "master_key_wrap_open_failed",
        ),
        (
            "72 bytes",
            export_key.clone(),
            wrapped[..72].to_vec(),
            scope,
            identity_hash,
            1,
            "master_key_wrap_malformed",
        ),
        (
            "74 bytes",
            export_key.clone(),
            [wrapped.as_slice(), &[0]].concat(),
            scope,
            identity_hash,
            1,
            "master_key_wrap_malformed",
        ),
        (
            "an export_key of 31 bytes",
            export_key[..31].to_vec(),
            wrapped.to_vec(),
            scope,
            identity_hash,
            1,
            "export_key_too_short",
        ),
        (
            "a service_scope with a trailing slash",
            export_key.clone(),
            wrapped.to_vec(),
            "https://api.kamori.app/",
            identity_hash,
            1,
            "encoding_non_canonical",
        ),
    ];
    let long_scope = "a".repeat(256);
    negatives.push((
        "a service_scope of 256 bytes",
        export_key.clone(),
        wrapped.to_vec(),
        long_scope.as_str(),
        identity_hash,
        1,
        "encoding_length_exceeded",
    ));
    let mut tag = wrapped;
    tag[72] ^= 1;
    negatives.push((
        "one bit of the tag flipped",
        export_key.clone(),
        tag.to_vec(),
        scope,
        identity_hash,
        1,
        "master_key_wrap_open_failed",
    ));
    let mut nonce_flip = wrapped;
    nonce_flip[1] ^= 1;
    negatives.push((
        "one bit of the nonce flipped",
        export_key.clone(),
        nonce_flip.to_vec(),
        scope,
        identity_hash,
        1,
        "master_key_wrap_open_failed",
    ));
    let mut version = wrapped;
    version[0] = 0x01;
    negatives.push((
        "version 0x01",
        export_key.clone(),
        version.to_vec(),
        scope,
        identity_hash,
        1,
        "master_key_wrap_malformed",
    ));
    for (n, (description, export_key, bytes, scope, identity_hash, generation, error)) in
        negatives.into_iter().enumerate()
    {
        let made = unwrap_case(
            &format!("unwrap-neg-{:03}", n + 1),
            description,
            &export_key,
            &bytes,
            scope,
            identity_hash,
            generation,
        );
        assert_eq!(made["expect"]["error"], error, "{description}");
        cases.push(made);
    }
    // The account keys under MK, and the identity check after unwrapping.
    let keys = account::AccountKeys::from_master_key(&mk);
    cases.push(case(
        "account-keys-001".into(),
        "deterministic",
        "the account's signing key, recovery KEM key, settings and trust-export keys from MK",
        json!({ "fn": "account_keys", "master_key": hex::encode(mk) }),
        json!({ "ok": {
            "sig_public_key": hex::encode(keys.signing.public_key().to_bytes()),
            "recovery_kem_public_key": hex::encode(keys.recovery_kem.public_key().to_bytes()),
            "settings_key": hex::encode(&account::settings_key(&mk)[..]),
            "trust_export_key": hex::encode(&account::trust_export_key(&mk)[..]),
        } }),
    ));
    let other = account::AccountKeys::from_master_key(&fixed32(96, 0));
    let identity_case = |id: &str,
                         description: &str,
                         sig: &PublicKey,
                         kem: &KemPublicKey,
                         expect: Value| {
        case(
            id.into(),
            "deterministic",
            description,
            json!({ "fn": "check_identity", "master_key": hex::encode(mk), "sig_public_key": hex::encode(sig.to_bytes()), "recovery_kem_public_key": hex::encode(kem.to_bytes()) }),
            expect,
        )
    };
    let mismatch = json!({ "error": "identity_key_mismatch" });
    cases.push(identity_case(
        "check-identity-001",
        "the identity's keys are MK's",
        &keys.signing.public_key(),
        &keys.recovery_kem.public_key(),
        json!({ "ok": {} }),
    ));
    cases.push(identity_case(
        "check-identity-neg-001",
        "the identity of another MK",
        &other.signing.public_key(),
        &other.recovery_kem.public_key(),
        mismatch.clone(),
    ));
    cases.push(identity_case(
        "check-identity-neg-002",
        "the signing key of another MK",
        &other.signing.public_key(),
        &keys.recovery_kem.public_key(),
        mismatch.clone(),
    ));
    cases.push(identity_case(
        "check-identity-neg-003",
        "the recovery KEM key of another MK",
        &keys.signing.public_key(),
        &other.recovery_kem.public_key(),
        mismatch,
    ));
    cases
}

/// A case whose expectation is whatever the library returns, checked against
/// the code the generator means.
fn word_case(
    id: &str,
    description: &str,
    input: Value,
    result: Result<Value, &'static str>,
    meant: Option<&str>,
) -> Value {
    let expect = match result {
        Ok(fields) => {
            assert!(meant.is_none(), "{id}: expected {meant:?}");
            json!({ "ok": fields })
        }
        Err(code) => {
            assert_eq!(Some(code), meant, "{id}");
            json!({ "error": code })
        }
    };
    case(id.into(), "deterministic", description, input, expect)
}

fn from_link_case(id: &str, description: &str, link: &str, meant: Option<&str>) -> Value {
    let result = InviteSecret::from_link(link)
        .map(|s| json!({ "secret": hex::encode(s.as_bytes()) }))
        .map_err(|c| c.as_str());
    word_case(
        id,
        description,
        json!({ "fn": "from_link", "link": link }),
        result,
        meant,
    )
}

fn decode_invite_case(id: &str, description: &str, phrase: &str, meant: Option<&str>) -> Value {
    let result = words::decode_invite(phrase)
        .map(|s| json!({ "secret": hex::encode(&s[..]) }))
        .map_err(|c| c.as_str());
    word_case(
        id,
        description,
        json!({ "fn": "decode_invite", "words": phrase }),
        result,
        meant,
    )
}

fn decode_kit_case(id: &str, description: &str, phrase: &str, meant: Option<&str>) -> Value {
    let result = words::decode_kit(phrase)
        .map(|mk| json!({ "master_key": hex::encode(&mk[..]) }))
        .map_err(|c| c.as_str());
    word_case(
        id,
        description,
        json!({ "fn": "decode_kit", "words": phrase }),
        result,
        meant,
    )
}

/// Replaces the first `a` inside a word (not its first or last letter) with a
/// Cyrillic а: the word splits into two runs, so the phrase has 25.
fn cyrillic_a_inside(phrase: &str) -> String {
    let words: Vec<&str> = phrase.split(' ').collect();
    let (index, at) = words
        .iter()
        .enumerate()
        .find_map(|(i, w)| {
            let at = w.find('a')?;
            (at > 0 && at + 1 < w.len()).then_some((i, at))
        })
        .expect("a word with an a inside");
    let mut out: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    out[index].replace_range(at..at + 1, "\u{0430}");
    out.join(" ")
}

/// Replaces word `index` with the next word of the BIP-39 list.
fn next_word_at(phrase: &str, index: usize) -> String {
    let list = bip39::Language::English.word_list();
    let mut words: Vec<&str> = phrase.split(' ').collect();
    let n = list
        .iter()
        .position(|w| *w == words[index])
        .expect("a list word");
    words[index] = list[(n + 1) % 2048];
    words.join(" ")
}

fn invite_secret_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let origin = "https://kamori.app";
    let secrets = [fixed32(100, 0), [0; 32], [0xFF; 32]];
    for (n, bytes) in secrets.iter().enumerate() {
        let secret = InviteSecret::from_bytes(*bytes);
        cases.push(case(
            format!("invite-secret-{:03}", n + 1),
            "deterministic",
            "secret to link, 24 words, lookup_id, payload_key and the invite's public key",
            json!({ "fn": "invite_secret", "secret": hex::encode(bytes), "web_origin": origin }),
            json!({ "ok": {
                "link": secret.to_link(origin).as_str().to_owned(),
                "words": secret.to_words().as_str().to_owned(),
                "lookup_id": hex::encode(secret.lookup_id()),
                "payload_key": hex::encode(&secret.payload_key()[..]),
                "invite_public_key": hex::encode(secret.signing_key().public_key().to_bytes()),
            } }),
        ));
    }
    let secret = InviteSecret::from_bytes(secrets[0]);
    let link = secret.to_link(origin).as_str().to_owned();
    let chars = link
        .split_once("#invite-v2=")
        .expect("fragment")
        .1
        .to_string();
    let base = format!("{origin}/app#invite-v2=");
    cases.push(from_link_case(
        "link-001",
        "the link reads back to the secret",
        &link,
        None,
    ));
    cases.push(from_link_case(
        "link-002",
        "surrounding whitespace and a line break are ignored",
        &format!("  {link}\n"),
        None,
    ));
    let pasted = [
        ("text after the link", format!("{link} see you there")),
        ("a trailing period", format!("{link}.")),
        ("the link in angle brackets", format!("<{link}>")),
        (
            "a zero-width space inside the 43 characters, bidi isolates around",
            format!(
                "\u{2068}{base}{}\u{200b}{}\u{2069}",
                &chars[..20],
                &chars[20..]
            ),
        ),
        ("a # earlier in the text", format!("Invite #2: {link}")),
        (
            "a tracker's &x=y after the 43 characters",
            format!("{link}&x=y"),
        ),
        (
            "two # before invite-v2=: the marker is found",
            format!("{origin}/app##invite-v2={chars}"),
        ),
    ];
    for (n, (description, text)) in pasted.iter().enumerate() {
        cases.push(from_link_case(
            &format!("link-{:03}", n + 3),
            description,
            text,
            None,
        ));
    }
    let mut low = chars.clone();
    let last = low.pop().expect("43");
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let value = alphabet.find(last).expect("alphabet");
    low.push(alphabet.as_bytes()[value | 1] as char);
    let mut second = chars.clone();
    second.pop();
    second.push(alphabet.as_bytes()[value | 2] as char);
    let mut plus = chars.clone();
    plus.replace_range(0..1, "+");
    let negatives = [
        ("base64url with padding", format!("{base}{chars}=")),
        (
            "the two low bits of the last character are not zero",
            format!("{base}{low}"),
        ),
        ("42 characters", format!("{base}{}", &chars[..42])),
        ("44 characters", format!("{base}{chars}A")),
        (
            "a character of the standard alphabet (+)",
            format!("{base}{plus}"),
        ),
        (
            "a line break inside the 43 characters: visible pieces are not joined",
            format!("{base}{}\n{}", &chars[..20], &chars[20..]),
        ),
        (
            "no invite-v2= in the fragment",
            format!("{origin}/app#{chars}"),
        ),
        (
            "the second-lowest bit of the last character is not zero",
            format!("{base}{second}"),
        ),
        ("an empty string", String::new()),
        (
            "the secret in the query, not the fragment",
            format!("{origin}/app?invite-v2={chars}"),
        ),
        (
            "a space inside the 43 characters: visible pieces are not joined",
            format!("{base}{} {}", &chars[..20], &chars[20..]),
        ),
        (
            "the 43 characters followed directly by /",
            format!("{base}{chars}/"),
        ),
    ];
    for (n, (description, bad)) in negatives.iter().enumerate() {
        cases.push(from_link_case(
            &format!("link-neg-{:03}", n + 1),
            description,
            bad,
            Some("invite_link_malformed"),
        ));
    }
    let phrase = secret.to_words().as_str().to_owned();
    cases.push(decode_invite_case(
        "invite-words-001",
        "the 24 words read back to the secret",
        &phrase,
        None,
    ));
    cases.push(decode_invite_case(
        "invite-words-002",
        "capitals, tabs, line breaks, a no-break space and an ideographic space between words",
        &phrase
            .to_uppercase()
            .replacen(' ', "\t", 3)
            .replacen(' ', "\n", 3)
            .replacen(' ', "\u{a0}", 3)
            .replacen(' ', "\u{3000}", 3),
        None,
    ));
    let numbered: Vec<String> = phrase
        .split(' ')
        .enumerate()
        .map(|(i, w)| format!("{}. {w}", i + 1))
        .collect();
    let mut zero_width_inside = phrase.clone();
    zero_width_inside.insert(2, '\u{200b}');
    let accepted = [
        ("words separated by commas", phrase.replace(' ', ",")),
        ("numbered words", numbered.join(" ")),
        (
            "the words in quotes with a final period",
            format!("\"{phrase}\"."),
        ),
        (
            "a byte order mark before the first word",
            format!("\u{feff}{phrase}"),
        ),
        ("a zero-width space inside one word", zero_width_inside),
    ];
    for (n, (description, text)) in accepted.iter().enumerate() {
        cases.push(decode_invite_case(
            &format!("invite-words-{:03}", n + 3),
            description,
            text,
            None,
        ));
    }
    let words23: Vec<&str> = phrase.split(' ').take(23).collect();
    let unknown = phrase.replacen(phrase.split(' ').next().expect("word"), "kamori", 1);
    let typo = (0..24)
        .rev()
        .map(|i| next_word_at(&phrase, i))
        .find(|p| words::decode_invite(p).err().map(|c| c.as_str()) == Some("invite_code_checksum"))
        .expect("a typo");
    let kit_like = (0..24)
        .flat_map(|i| (1..2048).map(move |step| (i, step)))
        .map(|(i, step)| {
            let list = bip39::Language::English.word_list();
            let mut words: Vec<&str> = phrase.split(' ').collect();
            let n = list
                .iter()
                .position(|w| *w == words[i])
                .expect("a list word");
            words[i] = list[(n + step) % 2048];
            words.join(" ")
        })
        .find(|p| {
            words::decode_invite(p).err().map(|c| c.as_str()) == Some("invite_code_is_recovery_kit")
        })
        .expect("a one-word change that carries a kit checksum");
    let invite_negatives = [
        ("23 words", words23.join(" "), "invite_code_malformed"),
        ("a word not on the list", unknown, "invite_code_malformed"),
        (
            "one word changed: the checksum fits neither kind",
            typo,
            "invite_code_checksum",
        ),
        (
            "25 words",
            format!("{} abandon", phrase.as_str()),
            "invite_code_malformed",
        ),
        ("an empty string", String::new(), "invite_code_malformed"),
        (
            "words separated only by a zero-width space: invisible, so they read as one word",
            phrase.replace(' ', "\u{200b}"),
            "invite_code_malformed",
        ),
        (
            "a sentence before the words",
            format!("My code is {phrase}"),
            "invite_code_malformed",
        ),
        (
            "one word with a Cyrillic a inside: the run of ASCII letters breaks",
            cyrillic_a_inside(&phrase),
            "invite_code_malformed",
        ),
        (
            "one word changed so that the checksum is a kit's: the text says \"looks like\"",
            kit_like,
            "invite_code_is_recovery_kit",
        ),
    ];
    for (n, (description, bad, code)) in invite_negatives.iter().enumerate() {
        cases.push(decode_invite_case(
            &format!("invite-words-neg-{:03}", n + 1),
            description,
            bad,
            Some(code),
        ));
    }
    cases
}

fn kit_invite_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let counting: [u8; 32] = std::array::from_fn(|i| i as u8);
    let mk = fixed32(101, 0);
    for (n, key) in [counting, mk].iter().enumerate() {
        let kit = words::encode_kit(key).as_str().to_owned();
        assert_eq!(
            kit,
            kamori_crypto::recovery::encode_master_key(key).expect("stage 3 kit")
        );
        cases.push(case(
            format!("kit-encode-{:03}", n + 1),
            "deterministic",
            "the kit's 24 words, as the stage 3 recovery kit",
            json!({ "fn": "encode_kit", "master_key": hex::encode(key) }),
            json!({ "ok": { "words": kit } }),
        ));
    }
    let kit = words::encode_kit(&mk);
    let invite = words::encode_invite(&mk);
    cases.push(decode_kit_case(
        "kit-as-kit-001",
        "a kit read as a kit",
        &kit,
        None,
    ));
    let kit_file_lines: Vec<String> = kit
        .split(' ')
        .enumerate()
        .map(|(i, w)| format!("{}. {w}", i + 1))
        .collect();
    cases.push(decode_kit_case(
        "kit-as-kit-002",
        "the 24 lines as the recovery kit file writes them: 1. word ... 24. word",
        &kit_file_lines.join("\n"),
        None,
    ));
    cases.push(decode_invite_case(
        "invite-as-invite-001",
        "an invite code read as an invite code",
        &invite,
        None,
    ));
    cases.push(decode_invite_case(
        "kit-as-invite-001",
        "a kit entered as an invite code: nothing is sent",
        &kit,
        Some("invite_code_is_recovery_kit"),
    ));
    cases.push(decode_kit_case(
        "invite-as-kit-001",
        "an invite code entered as a kit",
        &invite,
        Some("recovery_kit_is_invite_code"),
    ));
    let typo = (0..24)
        .rev()
        .map(|i| next_word_at(&kit, i))
        .find(|p| words::decode_kit(p).err().map(|c| c.as_str()) == Some("recovery_kit_checksum"))
        .expect("a typo");
    cases.push(decode_kit_case(
        "kit-neg-001",
        "one word changed: the checksum fits neither kind",
        &typo,
        Some("recovery_kit_checksum"),
    ));
    let words23: Vec<&str> = kit.split(' ').take(23).collect();
    cases.push(decode_kit_case(
        "kit-neg-002",
        "23 words",
        &words23.join(" "),
        Some("recovery_kit_malformed"),
    ));
    cases.push(decode_kit_case(
        "kit-neg-003",
        "the kit file's heading line before the 24 lines: prose is refused",
        &format!(
            "Recovery words / \u{421}\u{43b}\u{43e}\u{432}\u{430} \u{432}\u{43e}\u{441}\u{441}\u{442}\u{430}\u{43d}\u{43e}\u{432}\u{43b}\u{435}\u{43d}\u{438}\u{44f}:\n{}",
            kit_file_lines.join("\n")
        ),
        Some("recovery_kit_malformed"),
    ));
    cases.push(decode_kit_case(
        "kit-neg-004",
        "one word with a Cyrillic a inside: the run of ASCII letters breaks",
        &cyrillic_a_inside(&kit),
        Some("recovery_kit_malformed"),
    ));
    // A look-alike at a word's edge leaves a list word: the checksum decides.
    let edge = kit.replacen("ahead", "\u{0430}head", 1);
    assert_ne!(edge, *kit, "the kit has the word ahead");
    cases.push(decode_kit_case(
        "kit-neg-005",
        "a Cyrillic a starting the word ahead leaves head, a list word: a checksum error",
        &edge,
        Some("recovery_kit_checksum"),
    ));
    cases
}

fn password_policy_cases() -> Vec<Value> {
    use kamori_crypto::password_policy::{check, normalize};
    let mut cases = Vec::new();
    let hexs = |s: &str| hex::encode(s.as_bytes());
    let normalize_case = |id: &str, description: &str, password: &str, meant: Option<&str>| {
        let result = normalize(password)
            .map(|n| json!({ "normalized": hex::encode(n.as_bytes()) }))
            .map_err(|c| c.as_str());
        word_case(
            id,
            description,
            json!({ "fn": "normalize", "password": hexs(password) }),
            result,
            meant,
        )
    };
    let check_case = |id: &str,
                      description: &str,
                      normalized: &str,
                      username: &str,
                      meant: Option<&str>| {
        let result = check(normalized, username)
            .map(|()| json!({}))
            .map_err(|c| c.as_str());
        word_case(
            id,
            description,
            json!({ "fn": "check", "normalized": hexs(normalized), "username": hexs(username) }),
            result,
            meant,
        )
    };
    // normalize
    let nfc = "caf\u{e9} au lait 42";
    let nfd = "cafe\u{301} au lait 42";
    cases.push(normalize_case(
        "normalize-001",
        "NFC input stays as it is",
        nfc,
        None,
    ));
    cases.push(normalize_case(
        "normalize-002",
        "NFD input gives the same string as NFC",
        nfd,
        None,
    ));
    cases.push(normalize_case(
        "normalize-003",
        "a no-break space becomes a space (OpaqueString additional mapping rule)",
        "correct\u{a0}horse battery",
        None,
    ));
    cases.push(normalize_case(
        "normalize-004",
        "full-width letters stay as they are (OpaqueString maps no width)",
        "\u{ff21}\u{ff22}\u{ff23}-pass-word-1234",
        None,
    ));
    cases.push(normalize_case(
        "normalize-005",
        "exactly 1 024 bytes: accepted",
        &"a".repeat(1024),
        None,
    ));
    cases.push(normalize_case(
        "normalize-neg-001",
        "a control character (tab) is forbidden by OpaqueString",
        "tab\there-is-twelve",
        Some("password_invalid"),
    ));
    cases.push(normalize_case(
        "normalize-neg-002",
        "U+0000",
        "password\u{0}12345",
        Some("password_invalid"),
    ));
    cases.push(normalize_case(
        "normalize-neg-003",
        "the empty string",
        "",
        Some("password_invalid"),
    ));
    cases.push(normalize_case(
        "normalize-neg-004",
        "1 025 bytes, refused before normalization",
        &"a".repeat(1025),
        Some("password_too_long"),
    ));
    let grows = "\u{958}".repeat(341);
    cases.push(normalize_case(
        "normalize-neg-005",
        "1 023 bytes in, 2 046 after NFC: refused after normalization",
        &grows,
        Some("password_too_long"),
    ));
    cases.push(normalize_case(
        "normalize-neg-006",
        "Korean in conjoining jamo (NFD): RFC 8265 refuses them before NFC",
        "\u{1100}\u{1161}\u{1102}\u{1161}\u{1103}\u{1161}\u{1105}\u{1161}\u{1106}\u{1161}\u{1107}\u{1161}",
        Some("password_invalid"),
    ));
    cases.push(normalize_case(
        "normalize-neg-007",
        "an emoji with a zero-width joiner",
        "family-\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}-12",
        Some("password_invalid"),
    ));
    // check: accepted
    let fifteen = normalize("re\u{301}sume-timings!").expect("ok");
    let fourteen = normalize("re\u{301}sume-timings").expect("ok");
    let long = "ab3$Zq".repeat(171);
    let at_limit = format!("{}ab3$", "ab3$Zq".repeat(170));
    assert_eq!(at_limit.len(), 1024);
    let accepted: [(&str, &str, &str, &str); 8] = [
        (
            "check-001",
            "a passphrase of four words",
            "violet harbour candle 31",
            "alice",
        ),
        (
            "check-002",
            "15 characters exactly, with a composed letter (15 scalars after NFC)",
            fifteen.as_str(),
            "bob",
        ),
        (
            "check-003",
            "few distinct characters: no composition rule",
            "aaaaabbbbbccccc",
            "bob",
        ),
        (
            "check-004",
            "a user name of 3 characters is not looked for",
            "xxbobxx-12345678",
            "bob",
        ),
        (
            "check-005",
            "only ASCII letters fold: \u{c9} and \u{e9} differ",
            "xx\u{c9}MILIExx-12345",
            "\u{e9}milie",
        ),
        (
            "check-007",
            "a part of the service name is no match",
            "kamor-and-more-words",
            "bob",
        ),
        (
            "check-006",
            "a Cyrillic look-alike of the service name is not folded",
            "k\u{430}mori-is-my-vault",
            "bob",
        ),
        (
            "check-008",
            "exactly 1 024 bytes: accepted",
            at_limit.as_str(),
            "bob",
        ),
    ];
    for (id, description, password, username) in accepted {
        cases.push(check_case(id, description, password, username, None));
    }
    let weak = normalize("p\u{e4}ssword").expect("ok");
    let refused: [(&str, &str, &str, &str, &str); 12] = [
        (
            "check-neg-001",
            "14 characters after normalization (15 code points in NFD)",
            fourteen.as_str(),
            "bob",
            "password_too_short",
        ),
        (
            "check-neg-002",
            "1 026 bytes",
            long.as_str(),
            "bob",
            "password_too_long",
        ),
        (
            "check-neg-003",
            "the empty string",
            "",
            "",
            "password_too_short",
        ),
        (
            "check-neg-004",
            "the password of sign-in-002 is refused as a new password",
            weak.as_str(),
            "bob",
            "password_too_short",
        ),
        (
            "check-neg-005",
            "the user name in another ASCII case",
            "xxALICExx-1234567",
            "Alice",
            "password_contains_username",
        ),
        (
            "check-neg-006",
            "the service name in another ASCII case",
            "my-Kamori-password",
            "bob",
            "password_contains_service_name",
        ),
        (
            "check-neg-007",
            "the user name and the service name: the user name comes first",
            "alice-at-kamori-1",
            "alice",
            "password_contains_username",
        ),
        (
            "check-neg-008",
            "on the list of common passwords",
            "1qaz2wsx3edc4rfv",
            "bob",
            "password_too_common",
        ),
        (
            "check-neg-009",
            "on the list in another ASCII case",
            "1QAZ2WSX3EDC4RFV",
            "bob",
            "password_too_common",
        ),
        (
            "check-neg-010",
            "the service name repeated: 18 characters, refused by the service name rule",
            "kamorikamorikamori",
            "bob",
            "password_contains_service_name",
        ),
        (
            "check-neg-012",
            "15 characters exactly, long enough, with the service name",
            "kamori-12345678",
            "bob",
            "password_contains_service_name",
        ),
        (
            "check-neg-011",
            "the user name and the list: the user name comes first",
            "qazwsxedcrfvtgb",
            "qazwsx",
            "password_contains_username",
        ),
    ];
    for (id, description, password, username, code) in refused {
        cases.push(check_case(id, description, password, username, Some(code)));
    }
    // Sign-in: set in NFC, typed in NFD; check is not called, so a password
    // weak by the new rules still signs in.
    for (id, description, set, typed) in [
        (
            "sign-in-001",
            "set in NFC, typed in NFD: the same OPAQUE input",
            nfc,
            nfd,
        ),
        (
            "sign-in-002",
            "a password the threshold would refuse still signs in (check is not called)",
            "p\u{e4}ssword",
            "pa\u{308}ssword",
        ),
    ] {
        let a = normalize(set).expect("ok");
        let b = normalize(typed).expect("ok");
        assert_eq!(*a, *b);
        cases.push(case(id.into(), "deterministic", description,
            json!({ "fn": "sign_in", "set_password": hexs(set), "typed_password": hexs(typed) }),
            json!({ "ok": { "opaque_input": hex::encode(b.as_bytes()), "matches_registration": true } })));
    }
    assert!(check(&normalize("p\u{e4}ssword").expect("ok"), "bob").is_err());
    cases
}
