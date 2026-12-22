//! The vector runner (document 1, «Тестовые векторы»).
//!
//! It gets the bytes of one vector file from outside (a test reads it from disk,
//! the web stand and the FRB test pass it in) and checks every case against this
//! build. Bytes that are not a well-formed vector file are one refusal,
//! `vector_file_malformed`, never a report of zero failures.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

#[cfg(feature = "vectors-account")]
use super::account;
use super::codec::{self, Reader, Writer};
use super::epoch;
use super::error::ErrorCode;
use super::identity::{self, AccountIdentity, DeviceCertificate};
#[cfg(feature = "vectors-account")]
use super::invite_secret::InviteSecret;
use super::kdf;
use super::kem::{self, KemSecretKey};
use super::kem_key::KemPublicKey;
use super::key_package;
use super::log_kind;
#[cfg(feature = "vectors-account")]
use super::master_key_wrap;
use super::server_checks;
use super::sig::{self, PublicKey, SigAlg, SigningKey};
use super::space_metadata::SpaceMetadataV2;
use super::tlv::Tlv;
#[cfg(feature = "vectors-account")]
use super::words;
use crate::labels;
#[cfg(feature = "vectors-account")]
use crate::password_policy;
use crate::purpose::Purpose;
use crate::space_metadata::{Unsnapshotted, UnsnapshottedReason};

#[path = "vectors_log.rs"]
mod log_cases;
#[path = "vectors_scenarios.rs"]
mod log_scenarios;
/// The field spelling of the log vector files, for the vector generator.
#[cfg(feature = "vectors")]
pub use log_cases::{log_entry_json, log_state_json, pins_json};
#[cfg(feature = "vectors")]
pub use log_scenarios::run_server_steps;
/// The client and server runs of a log scenario, for the permutation tests.
#[cfg(feature = "vectors")]
pub use log_scenarios::{run_client_batches, run_client_steps};

/// The only format number of the vector files.
const FORMAT: u64 = 1;

/// What one case gave. `Skip` is returned only for a fixed-randomness case in a
/// build without the `vectors` feature, or for the server case of a log
/// scenario in a build without `log-server`, and only after its inputs and
/// expected values are read, so both builds find the same files malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    Skip,
}

impl From<bool> for Verdict {
    fn from(passed: bool) -> Verdict {
        if passed { Verdict::Pass } else { Verdict::Fail }
    }
}

type CaseRunner = fn(&Case<'_>) -> Result<Verdict, ErrorCode>;

/// A vector file this runner knows: its `file` field, the classes its cases may
/// have, and the function that runs one case.
struct FileKind {
    name: &'static str,
    classes: &'static [Class],
    run_case: CaseRunner,
}

/// The vector files of the account code, run only with the `vectors-account`
/// feature; without it they are refused with their own code, not as malformed.
const ACCOUNT_FILES: &[&str] = &[
    "password-policy",
    "invite-secret",
    "kit-invite",
    "master-key-wrap",
];

const FILES: &[FileKind] = &[
    FileKind {
        name: "kdf",
        classes: &[Class::Deterministic],
        run_case: |case| kdf_case(case).map(Verdict::from),
    },
    FileKind {
        name: "sig-keys",
        classes: &[Class::Deterministic],
        run_case: |case| sig_keys_case(case).map(Verdict::from),
    },
    FileKind {
        name: "transcript",
        classes: &[Class::Deterministic],
        run_case: |case| transcript_case(case).map(Verdict::from),
    },
    FileKind {
        name: "tlv",
        classes: &[Class::Deterministic],
        run_case: |case| tlv_case(case).map(Verdict::from),
    },
    #[cfg(feature = "vectors-account")]
    FileKind {
        name: "password-policy",
        classes: &[Class::Deterministic],
        run_case: password_policy_case,
    },
    #[cfg(feature = "vectors-account")]
    FileKind {
        name: "invite-secret",
        classes: &[Class::Deterministic],
        run_case: words_case,
    },
    #[cfg(feature = "vectors-account")]
    FileKind {
        name: "kit-invite",
        classes: &[Class::Deterministic],
        run_case: words_case,
    },
    #[cfg(feature = "vectors-account")]
    FileKind {
        name: "master-key-wrap",
        classes: &[Class::Deterministic, Class::FixedRandomness],
        run_case: master_key_wrap_case,
    },
    FileKind {
        name: "key-package",
        classes: &[Class::Deterministic, Class::FixedRandomness],
        run_case: key_package_case,
    },
    FileKind {
        name: "hpke-psk",
        classes: &[Class::Deterministic, Class::FixedRandomness],
        run_case: hpke_psk_case,
    },
    FileKind {
        name: "account-identity",
        classes: &[Class::Deterministic],
        run_case: |case| structure_case(case).map(Verdict::from),
    },
    FileKind {
        name: "routing-binding",
        classes: &[Class::Deterministic],
        run_case: |case| structure_case(case).map(Verdict::from),
    },
    FileKind {
        name: "device-certificate",
        classes: &[Class::Deterministic],
        run_case: |case| structure_case(case).map(Verdict::from),
    },
    FileKind {
        name: "certificate-succession",
        classes: &[Class::Deterministic],
        run_case: |case| structure_case(case).map(Verdict::from),
    },
    FileKind {
        name: "log-entry",
        classes: &[Class::Deterministic],
        run_case: |case| log_cases::log_entry_case(case).map(Verdict::from),
    },
    FileKind {
        name: "pins",
        classes: &[Class::Deterministic],
        run_case: |case| log_cases::pins_case(case).map(Verdict::from),
    },
    FileKind {
        name: "log-scenarios",
        classes: &[Class::Deterministic],
        run_case: log_scenario_case,
    },
    FileKind {
        name: "keys-scenarios",
        classes: &[Class::Deterministic],
        run_case: log_scenario_case,
    },
    FileKind {
        name: "sig-hybrid",
        classes: &[Class::Deterministic, Class::FixedRandomness],
        run_case: sig_hybrid_case,
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VectorReport {
    pub file: String,
    pub passed: u32,
    pub skipped: u32,
    /// The ids of the cases whose result differs from the expected one.
    pub failed: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Runs everywhere: needs no chosen randomness.
    Deterministic,
    /// ML-DSA with a given `rnd`, HPKE with given randomness: runs only with
    /// the `vectors` feature, and is skipped otherwise.
    FixedRandomness,
}

enum Expect<'a> {
    Ok(&'a Map<String, Value>),
    Error(ErrorCode),
}

struct Case<'a> {
    id: &'a str,
    class: Class,
    input: Input<'a>,
    expect: Expect<'a>,
}

/// The `input` object of a case, with typed reads that refuse a malformed value.
struct Input<'a>(&'a Map<String, Value>);

impl<'a> Input<'a> {
    fn str(&self, name: &str) -> Result<&'a str, ErrorCode> {
        self.0
            .get(name)
            .and_then(Value::as_str)
            .ok_or(ErrorCode::VectorFileMalformed)
    }

    fn hex(&self, name: &str) -> Result<Vec<u8>, ErrorCode> {
        decode_hex(self.str(name)?)
    }

    fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    fn hex32(&self, name: &str) -> Result<[u8; 32], ErrorCode> {
        self.hex(name)?
            .try_into()
            .map_err(|_| ErrorCode::VectorFileMalformed)
    }

    fn counter(&self, name: &str) -> Result<u32, ErrorCode> {
        let value = self
            .0
            .get(name)
            .and_then(Value::as_u64)
            .ok_or(ErrorCode::VectorFileMalformed)?;
        u32::try_from(value)
            .ok()
            .filter(|value| *value != 0)
            .ok_or(ErrorCode::VectorFileMalformed)
    }

    fn purpose(&self, name: &str) -> Result<Purpose, ErrorCode> {
        Purpose::from_label(self.str(name)?).ok_or(ErrorCode::VectorFileMalformed)
    }

    fn alg(&self, name: &str) -> Result<SigAlg, ErrorCode> {
        let code = self
            .0
            .get(name)
            .and_then(Value::as_u64)
            .ok_or(ErrorCode::VectorFileMalformed)?;
        u16::try_from(code)
            .ok()
            .and_then(SigAlg::from_code)
            .ok_or(ErrorCode::VectorFileMalformed)
    }

    /// A public key that the case relies on, not the subject of the case: one
    /// that does not parse makes the file malformed.
    fn public_key(&self, name: &str) -> Result<PublicKey, ErrorCode> {
        PublicKey::from_bytes(&self.hex(name)?).map_err(|_| ErrorCode::VectorFileMalformed)
    }

    fn label(&self, name: &str) -> Result<&'a str, ErrorCode> {
        let label = self.str(name)?;
        if labels::is_registered(label) {
            Ok(label)
        } else {
            Err(ErrorCode::VectorFileMalformed)
        }
    }
}

/// Lowercase hexadecimal of even length, as document 1 fixes it.
fn decode_hex(text: &str) -> Result<Vec<u8>, ErrorCode> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ErrorCode::VectorFileMalformed);
    }
    hex::decode(text).map_err(|_| ErrorCode::VectorFileMalformed)
}

fn expected_hex(expect: &Map<String, Value>, name: &str) -> Result<Vec<u8>, ErrorCode> {
    decode_hex(
        expect
            .get(name)
            .and_then(Value::as_str)
            .ok_or(ErrorCode::VectorFileMalformed)?,
    )
}

/// Whether `result` is the case's expectation, for cases whose success has no
/// fields to compare (`"ok": {}`).
fn outcome(expect: &Expect<'_>, result: Result<(), ErrorCode>) -> Result<bool, ErrorCode> {
    match (expect, result) {
        (Expect::Ok(fields), result) if fields.is_empty() => Ok(result.is_ok()),
        (Expect::Ok(_), _) => Err(ErrorCode::VectorFileMalformed),
        (Expect::Error(code), result) => Ok(result == Err(*code)),
    }
}

fn parse_case(value: &Value) -> Result<Case<'_>, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let case = value.as_object().ok_or(malformed)?;
    let id = case
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or(malformed)?;
    let class = match case.get("class").and_then(Value::as_str) {
        Some("deterministic") => Class::Deterministic,
        Some("fixed-randomness") => Class::FixedRandomness,
        _ => return Err(malformed),
    };
    let input = Input(
        case.get("input")
            .and_then(Value::as_object)
            .ok_or(malformed)?,
    );
    let expect = case
        .get("expect")
        .and_then(Value::as_object)
        .ok_or(malformed)?;
    let expect = match (expect.get("ok"), expect.get("error"), expect.len()) {
        (Some(Value::Object(ok)), None, 1) => Expect::Ok(ok),
        (None, Some(Value::String(name)), 1) => {
            Expect::Error(ErrorCode::from_name(name).ok_or(malformed)?)
        }
        _ => return Err(malformed),
    };
    Ok(Case {
        id,
        class,
        input,
        expect,
    })
}

/// Runs every case of one vector file.
pub fn run(file: &[u8]) -> Result<VectorReport, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let root: Value = serde_json::from_slice(file).map_err(|_| malformed)?;
    let root = root.as_object().ok_or(malformed)?;
    if root.get("format").and_then(Value::as_u64) != Some(FORMAT) {
        return Err(malformed);
    }
    let name = root.get("file").and_then(Value::as_str).ok_or(malformed)?;
    let Some(kind) = FILES.iter().find(|kind| kind.name == name) else {
        return Err(if ACCOUNT_FILES.contains(&name) {
            ErrorCode::VectorFileNotInModule
        } else {
            malformed
        });
    };
    let cases = root
        .get("cases")
        .and_then(Value::as_array)
        .filter(|cases| !cases.is_empty())
        .ok_or(malformed)?;
    let cases = cases
        .iter()
        .map(parse_case)
        .collect::<Result<Vec<_>, _>>()?;
    if !cases.iter().all(|case| kind.classes.contains(&case.class)) {
        return Err(malformed);
    }
    let mut ids = BTreeSet::new();
    if !cases.iter().all(|case| ids.insert(case.id)) {
        return Err(malformed);
    }

    let mut report = VectorReport {
        file: kind.name.to_owned(),
        passed: 0,
        skipped: 0,
        failed: Vec::new(),
    };
    for case in &cases {
        match (kind.run_case)(case)? {
            Verdict::Pass => report.passed += 1,
            Verdict::Fail => report.failed.push(case.id.to_owned()),
            Verdict::Skip if case.class == Class::FixedRandomness && !cfg!(feature = "vectors") => {
                report.skipped += 1
            }
            // A server case of a log scenario, in a build without the server.
            Verdict::Skip
                if SCENARIO_FILES.contains(&kind.name) && !cfg!(feature = "log-server") =>
            {
                report.skipped += 1
            }
            Verdict::Skip => return Err(malformed),
        }
    }
    // A file of which this build runs no case proves nothing: one refusal, not a
    // report without failures.
    if report.passed == 0 && report.failed.is_empty() {
        return Err(malformed);
    }
    Ok(report)
}

fn kdf_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let Expect::Ok(expect) = case.expect else {
        return Err(ErrorCode::VectorFileMalformed);
    };
    let input = &case.input;
    match input.str("fn")? {
        "derive" => {
            let okm = kdf::derive(
                &input.hex("ikm")?,
                input.label("label")?,
                &input.hex("context")?,
            );
            Ok(okm.as_slice() == expected_hex(expect, "okm")?.as_slice())
        }
        "h" => {
            let hash = kdf::h(input.label("label")?, &input.hex("data")?);
            Ok(hash.as_slice() == expected_hex(expect, "hash")?.as_slice())
        }
        _ => Err(ErrorCode::VectorFileMalformed),
    }
}

fn sig_keys_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let input = &case.input;
    match input.str("fn")? {
        "from_seed" => {
            let Expect::Ok(expect) = case.expect else {
                return Err(ErrorCode::VectorFileMalformed);
            };
            let public = SigningKey::from_seed(&input.hex32("seed")?).public_key();
            let reparsed = PublicKey::from_bytes(&public.to_bytes()).as_ref() == Ok(&public);
            Ok(reparsed
                && public.to_bytes().as_slice() == expected_hex(expect, "public_key")?.as_slice()
                && public.key_hash().as_slice() == expected_hex(expect, "key_hash")?.as_slice())
        }
        "parse_public_key" => outcome(
            &case.expect,
            PublicKey::from_bytes(&input.hex("public_key")?).map(|_| ()),
        ),
        _ => Err(ErrorCode::VectorFileMalformed),
    }
}

/// `sign_with_rnd` exists only under the `vectors` feature; without it the
/// runner skips the cases that need it before they get here.
#[cfg(feature = "vectors")]
fn sign_with_rnd(
    key: &SigningKey,
    purpose: Purpose,
    alg: SigAlg,
    body: &[u8],
    rnd: &[u8; 32],
) -> Result<sig::Signature, ErrorCode> {
    sig::sign_with_rnd(key, purpose, alg, body, rnd)
}

#[cfg(not(feature = "vectors"))]
fn sign_with_rnd(
    _: &SigningKey,
    _: Purpose,
    _: SigAlg,
    _: &[u8],
    _: &[u8; 32],
) -> Result<sig::Signature, ErrorCode> {
    Err(ErrorCode::VectorFileMalformed)
}

fn sig_hybrid_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let input = &case.input;
    let purpose = input.purpose("purpose")?;
    let body = input.hex("body")?;
    match input.str("fn")? {
        "sign" => {
            let key = SigningKey::from_seed(&input.hex32("seed")?);
            let alg = input.alg("alg")?;
            // The expected values are read before any skip, in every build.
            let expected = match &case.expect {
                Expect::Ok(expect) => Some((
                    expected_hex(expect, "public_key")?,
                    expected_hex(expect, "message")?,
                    expected_hex(expect, "signature")?,
                )),
                Expect::Error(_) => None,
            };
            // A fixed-randomness case is exactly a hybrid signature with a given
            // rnd and an expected result; everything else is deterministic: an
            // Ed25519 signature, or a refusal before signing.
            let result = match (input.has("rnd"), case.class) {
                (true, Class::FixedRandomness) => {
                    let rnd = input.hex32("rnd")?;
                    if alg != SigAlg::Hybrid || expected.is_none() {
                        return Err(malformed);
                    }
                    if !cfg!(feature = "vectors") {
                        return Ok(Verdict::Skip);
                    }
                    sign_with_rnd(&key, purpose, alg, &body, &rnd)
                }
                (false, Class::Deterministic) => {
                    if alg == SigAlg::Hybrid && expected.is_some() {
                        return Err(malformed);
                    }
                    sig::sign(&key, purpose, alg, &body)
                }
                _ => return Err(malformed),
            };
            let passed = match (&case.expect, expected, result) {
                (_, Some((public_key, message, signature)), Ok(made)) => {
                    let public = key.public_key();
                    let bytes = made.to_bytes();
                    public.to_bytes().as_slice() == public_key.as_slice()
                        && sig::message(purpose, alg, &public, &body) == message
                        && bytes == signature
                        && sig::verify(&public, purpose, &body, &bytes).is_ok()
                }
                (_, Some(_), Err(_)) => false,
                (Expect::Error(code), None, result) => result.err() == Some(*code),
                (Expect::Ok(_), None, _) => return Err(malformed),
            };
            Ok(passed.into())
        }
        "verify_log_entry" => {
            if case.class != Class::Deterministic {
                return Err(malformed);
            }
            let public = input.public_key("public_key")?;
            outcome(
                &case.expect,
                log_kind::verify(&public, &body, &input.hex("signature")?).and_then(|derived| {
                    if derived == purpose {
                        Ok(())
                    } else {
                        Err(ErrorCode::VectorFileMalformed)
                    }
                }),
            )
            .map(Verdict::from)
        }
        "verify" => {
            if case.class != Class::Deterministic {
                return Err(malformed);
            }
            let public = input.public_key("public_key")?;
            outcome(
                &case.expect,
                sig::verify(&public, purpose, &body, &input.hex("signature")?),
            )
            .map(Verdict::from)
        }
        _ => Err(malformed),
    }
}

/// The type of one field in a `transcript` case's schema: `u8`, `u16`, `u32`,
/// `u64`, `counter`, `uuid`, `fixed:N`, `bytes16:MAX`, `bytes32:MAX`,
/// `enum:A,B,…`, `optional:T`, `list:MAX:T`, `keyed-list:MAX:KEYLEN:T` (each
/// element starts with a `KEYLEN`-byte key, rule 6), `ext`.
enum Field {
    U8,
    U16,
    U32,
    U64,
    Counter,
    Uuid,
    Fixed(usize),
    Bytes16(usize),
    Bytes32(usize),
    Enum(Vec<u8>),
    Optional(Box<Field>),
    List(usize, Box<Field>),
    KeyedList(usize, usize, Box<Field>),
    Ext,
}

/// The longest schema string and the deepest nesting of `optional:` and
/// `list:` a vector file may use; the schemas of transcript.json stay far below.
const SCHEMA_MAX_LEN: usize = 64;
const SCHEMA_MAX_DEPTH: usize = 4;

impl Field {
    fn parse(text: &str) -> Result<Field, ErrorCode> {
        if text.len() > SCHEMA_MAX_LEN {
            return Err(ErrorCode::VectorFileMalformed);
        }
        Field::parse_at(text, 0)
    }

    fn parse_at(text: &str, depth: usize) -> Result<Field, ErrorCode> {
        let malformed = ErrorCode::VectorFileMalformed;
        let nested = |inner: &str| {
            if depth == SCHEMA_MAX_DEPTH {
                return Err(malformed);
            }
            Field::parse_at(inner, depth + 1).map(Box::new)
        };
        // u32, so a 32-bit and a 64-bit build read the same schemas.
        let number = |text: &str| {
            text.parse::<u32>()
                .map(|n| n as usize)
                .map_err(|_| malformed)
        };
        let (head, rest) = text.split_once(':').unwrap_or((text, ""));
        Ok(match (head, rest) {
            ("u8", "") => Field::U8,
            ("u16", "") => Field::U16,
            ("u32", "") => Field::U32,
            ("u64", "") => Field::U64,
            ("counter", "") => Field::Counter,
            ("uuid", "") => Field::Uuid,
            ("ext", "") => Field::Ext,
            ("fixed", n) => Field::Fixed(number(n)?),
            ("bytes16", n) => Field::Bytes16(number(n)?),
            ("bytes32", n) => Field::Bytes32(number(n)?),
            ("enum", values) => Field::Enum(
                values
                    .split(',')
                    .map(|v| v.parse::<u8>().map_err(|_| malformed))
                    .collect::<Result<_, _>>()?,
            ),
            ("optional", inner) => Field::Optional(nested(inner)?),
            ("list", rest) => {
                let (max, inner) = rest.split_once(':').ok_or(malformed)?;
                Field::List(number(max)?, nested(inner)?)
            }
            ("keyed-list", rest) => {
                let (max, rest) = rest.split_once(':').ok_or(malformed)?;
                let (key_len, inner) = rest.split_once(':').ok_or(malformed)?;
                let key_len = number(key_len)?;
                if key_len == 0 {
                    return Err(malformed);
                }
                Field::KeyedList(number(max)?, key_len, nested(inner)?)
            }
            _ => return Err(malformed),
        })
    }

    fn read(&self, r: &mut Reader<'_>) -> Result<Value, ErrorCode> {
        Ok(match self {
            Field::U8 => r.u8()?.into(),
            Field::U16 => r.u16()?.into(),
            Field::U32 => r.u32()?.into(),
            Field::U64 => r.u64()?.into(),
            Field::Counter => r.counter()?.into(),
            Field::Uuid => hex::encode(r.uuid()?.as_bytes()).into(),
            Field::Fixed(n) => hex::encode(r.fixed(*n)?).into(),
            Field::Bytes16(max) => hex::encode(r.bytes16(*max)?).into(),
            Field::Bytes32(max) => hex::encode(r.bytes32(*max)?).into(),
            Field::Enum(allowed) => r.enumeration(allowed)?.into(),
            Field::Optional(inner) => r.optional(|r| inner.read(r))?.unwrap_or(Value::Null),
            Field::List(max, inner) => Value::Array(r.list(*max, |r| inner.read(r))?),
            Field::KeyedList(max, key_len, inner) => {
                Value::Array(r.keyed_list(*max, *key_len, |r| inner.read(r))?)
            }
            Field::Ext => hex::encode(r.ext(&[])?.encode()).into(),
        })
    }

    /// Writes an expected value back; a value of the wrong shape is a malformed file.
    fn write(&self, w: &mut Writer, value: &Value) -> Result<(), ErrorCode> {
        let malformed = ErrorCode::VectorFileMalformed;
        let int = |value: &Value| value.as_u64().ok_or(malformed);
        let bytes = |value: &Value| decode_hex(value.as_str().ok_or(malformed)?);
        match self {
            Field::U8 => w.u8(u8::try_from(int(value)?).map_err(|_| malformed)?),
            Field::U16 => w.u16(u16::try_from(int(value)?).map_err(|_| malformed)?),
            Field::U32 => w.u32(u32::try_from(int(value)?).map_err(|_| malformed)?),
            Field::U64 => w.u64(int(value)?),
            Field::Counter => match u32::try_from(int(value)?) {
                Ok(0) | Err(_) => return Err(malformed),
                Ok(counter) => w.counter(counter),
            },
            Field::Uuid => {
                let uuid = uuid::Uuid::from_slice(&bytes(value)?).map_err(|_| malformed)?;
                if uuid.is_nil() {
                    return Err(malformed);
                }
                w.uuid(&uuid)
            }
            Field::Fixed(n) => {
                let value = bytes(value)?;
                if value.len() != *n {
                    return Err(malformed);
                }
                w.fixed(&value)
            }
            Field::Bytes16(_) => {
                let value = bytes(value)?;
                if value.len() > usize::from(u16::MAX) {
                    return Err(malformed);
                }
                w.bytes16(&value)
            }
            Field::Bytes32(_) | Field::Ext => {
                let value = bytes(value)?;
                if u32::try_from(value.len()).is_err() {
                    return Err(malformed);
                }
                w.bytes32(&value)
            }
            Field::Enum(_) => w.u8(u8::try_from(int(value)?).map_err(|_| malformed)?),
            Field::Optional(inner) => {
                if value.is_null() {
                    w.u8(0x00)
                } else {
                    w.u8(0x01);
                    inner.write(w, value)?;
                    w
                }
            }
            Field::List(_, inner) | Field::KeyedList(_, _, inner) => {
                let items = value.as_array().ok_or(malformed)?;
                let mut encoded = Vec::with_capacity(items.len());
                for item in items {
                    let mut element = Writer::new();
                    inner.write(&mut element, item)?;
                    encoded.push(element.finish());
                }
                encoded.sort();
                if encoded.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(malformed);
                }
                if let Field::KeyedList(_, key_len, _) = self {
                    let key = |element: &[u8]| element.get(..*key_len).map(<[u8]>::to_vec);
                    if encoded.iter().any(|element| key(element).is_none())
                        || encoded
                            .windows(2)
                            .any(|pair| key(&pair[0]) == key(&pair[1]))
                    {
                        return Err(malformed);
                    }
                }
                w.u32(u32::try_from(encoded.len()).map_err(|_| malformed)?);
                for element in &encoded {
                    w.fixed(element);
                }
                w
            }
        };
        Ok(())
    }
}

fn transcript_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let input = &case.input;
    if input.str("fn")? != "decode" {
        return structure_case(case);
    }
    let schema = input
        .0
        .get("schema")
        .and_then(Value::as_array)
        .ok_or(malformed)?
        .iter()
        .map(|field| Field::parse(field.as_str().ok_or(malformed)?))
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = input.hex("bytes")?;
    let decoded = (|| {
        let mut r = Reader::new(&bytes);
        let values = schema
            .iter()
            .map(|field| field.read(&mut r))
            .collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        Ok(values)
    })();
    match (&case.expect, decoded) {
        (Expect::Ok(expect), Ok(values)) => {
            let expected = expect
                .get("values")
                .and_then(Value::as_array)
                .ok_or(malformed)?;
            if expected.len() != schema.len() {
                return Err(malformed);
            }
            // The expected values written back must give the bytes again.
            let mut w = Writer::new();
            for (field, value) in schema.iter().zip(expected) {
                field.write(&mut w, value)?;
            }
            Ok(values == *expected && codec::check_canonical(&bytes, &w.finish()).is_ok())
        }
        (Expect::Ok(_), Err(_)) => Ok(false),
        (Expect::Error(code), result) => Ok(result.err() == Some(*code)),
    }
}

fn tags(value: Option<&Value>) -> Result<Vec<u16>, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    value
        .and_then(Value::as_array)
        .ok_or(malformed)?
        .iter()
        .map(|tag| {
            tag.as_u64()
                .and_then(|tag| u16::try_from(tag).ok())
                .ok_or(malformed)
        })
        .collect()
}

fn marker_json(marker: Option<&Unsnapshotted>) -> Value {
    match marker {
        None => Value::Null,
        Some(marker) => serde_json::json!({
            "base_space_seq": marker.base_space_seq,
            "key_epoch": marker.key_epoch,
            "reason": match marker.reason {
                UnsnapshottedReason::NoRoom => "no_room",
                UnsnapshottedReason::TooLarge => "too_large",
            },
        }),
    }
}

fn marker_from_json(value: &Value) -> Result<Option<Unsnapshotted>, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    if value.is_null() {
        return Ok(None);
    }
    let reason = match value.get("reason").and_then(Value::as_str) {
        Some("no_room") => UnsnapshottedReason::NoRoom,
        Some("too_large") => UnsnapshottedReason::TooLarge,
        _ => return Err(malformed),
    };
    Ok(Some(Unsnapshotted {
        base_space_seq: value
            .get("base_space_seq")
            .and_then(Value::as_u64)
            .ok_or(malformed)?,
        key_epoch: value
            .get("key_epoch")
            .and_then(Value::as_u64)
            .and_then(|epoch| u32::try_from(epoch).ok())
            .filter(|epoch| *epoch != 0)
            .ok_or(malformed)?,
        reason,
    }))
}

fn tlv_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let input = &case.input;
    let text_json =
        |text: Option<&String>| text.map_or(Value::Null, |text| Value::String(text.clone()));
    match input.str("fn")? {
        "parse" => {
            let known = tags(input.0.get("known"))?;
            let max_len = input
                .0
                .get("max_len")
                .and_then(Value::as_u64)
                .ok_or(malformed)?;
            let max_len = u32::try_from(max_len).map_err(|_| malformed)? as usize;
            let block = input.hex("block")?;
            match (&case.expect, Tlv::parse(&block, &known, max_len)) {
                (Expect::Ok(expect), Ok(tlv)) => {
                    let expected = tags(expect.get("tags"))?;
                    Ok(tlv.tags().collect::<Vec<_>>() == expected && tlv.encode() == block)
                }
                (Expect::Ok(_), Err(_)) => Ok(false),
                (Expect::Error(code), result) => Ok(result.err() == Some(*code)),
            }
        }
        "metadata" => {
            let plaintext = input.hex("plaintext")?;
            match (&case.expect, SpaceMetadataV2::decode(&plaintext)) {
                (Expect::Ok(expect), Ok(metadata)) => {
                    let get = |name: &str| expect.get(name).cloned().ok_or(malformed);
                    Ok(text_json(metadata.kind.as_ref()) == get("kind")?
                        && text_json(metadata.name.as_ref()) == get("name")?
                        && marker_json(metadata.unsnapshotted.as_ref()) == get("unsnapshotted")?
                        && metadata.encode().as_deref() == Ok(plaintext.as_slice()))
                }
                (Expect::Ok(_), Err(_)) => Ok(false),
                (Expect::Error(code), result) => Ok(result.err() == Some(*code)),
            }
        }
        "metadata_rewrite" => {
            let Expect::Ok(expect) = case.expect else {
                return Err(malformed);
            };
            let marker = marker_from_json(input.0.get("unsnapshotted").ok_or(malformed)?)?;
            let expected = expected_hex(expect, "plaintext")?;
            let Ok(mut metadata) = SpaceMetadataV2::decode(&input.hex("plaintext")?) else {
                return Ok(false);
            };
            metadata.unsnapshotted = marker;
            for (field, slot) in [("kind", &mut metadata.kind), ("name", &mut metadata.name)] {
                if let Some(value) = input.0.get(field) {
                    *slot = Some(value.as_str().ok_or(malformed)?.to_owned());
                }
            }
            Ok(metadata.encode().as_deref() == Ok(expected.as_slice()))
        }
        _ => Err(malformed),
    }
}

/// An identity that a structure case relies on; one that does not verify makes
/// the file malformed.
fn context_identity(input: &Input<'_>, build_scope: &str) -> Result<AccountIdentity, ErrorCode> {
    identity::verify_account_identity(
        &input.hex("identity_body")?,
        &input.hex("identity_signature")?,
        build_scope,
    )
    .map_err(|_| ErrorCode::VectorFileMalformed)
}

/// The certificate in the object `name` of a succession case, verified with
/// its own identity and scope: a refusal of the certificate itself is the inner
/// result.
fn certificate_of(
    input: &Input<'_>,
    name: &str,
) -> Result<Result<DeviceCertificate, ErrorCode>, ErrorCode> {
    let side = input
        .0
        .get(name)
        .and_then(Value::as_object)
        .map(Input)
        .ok_or(ErrorCode::VectorFileMalformed)?;
    let scope = side.str("build_scope")?;
    Ok(identity::verify_device_certificate(
        &side.hex("body")?,
        &side.hex("signature")?,
        &context_identity(&side, scope)?,
        scope,
    ))
}

fn compare_fields(
    expect: &Map<String, Value>,
    actual: &[(&str, Value)],
) -> Result<bool, ErrorCode> {
    // Every expected key is one this branch produces, and every value matches.
    if expect.len() != actual.len() {
        return Err(ErrorCode::VectorFileMalformed);
    }
    for (name, value) in actual {
        if expect.get(*name).ok_or(ErrorCode::VectorFileMalformed)? != value {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The files whose cases are log scenarios (`log_scenarios`).
const SCENARIO_FILES: [&str; 2] = ["log-scenarios", "keys-scenarios"];

fn log_scenario_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    log_scenarios::log_scenarios_case(case)
        .map(|passed| passed.map_or(Verdict::Skip, Verdict::from))
}

/// The cases of account-identity.json, routing-binding.json,
/// device-certificate.json, certificate-succession.json, and the structure
/// cases of transcript.json.
fn structure_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let input = &case.input;
    let hex_of = |bytes: &[u8]| Value::String(hex::encode(bytes));
    let fields = |result: Result<Vec<(&str, Value)>, ErrorCode>| match (&case.expect, result) {
        (Expect::Ok(expect), Ok(actual)) => compare_fields(expect, &actual),
        (Expect::Ok(_), Err(_)) => Ok(false),
        (Expect::Error(code), result) => Ok(result.err() == Some(*code)),
    };
    match input.str("fn")? {
        "build_account_identity" => {
            let identity = AccountIdentity {
                service_scope: identity::check_scope(input.str("service_scope")?.as_bytes())
                    .map_err(|_| malformed)?,
                identity_generation: input.counter("identity_generation")?,
                sig_public_key: SigningKey::from_seed(&input.hex32("account_sig_seed")?)
                    .public_key(),
                recovery_kem_public_key: KemPublicKey::from_private_seed(
                    &input.hex32("recovery_kem_seed")?,
                ),
                ext: Tlv::default(),
            };
            let body = identity.encode_body();
            fields(Ok(vec![
                ("body", hex_of(&body)),
                ("account_identity_hash", hex_of(&identity.hash())),
            ]))
        }
        "verify_account_identity" => {
            let result = identity::verify_account_identity(
                &input.hex("body")?,
                &input.hex("signature")?,
                input.str("build_scope")?,
            );
            fields(result.map(|identity| {
                vec![
                    (
                        "service_scope",
                        Value::String(identity.service_scope.clone()),
                    ),
                    ("identity_generation", identity.identity_generation.into()),
                    ("key_hash", hex_of(&identity.sig_public_key.key_hash())),
                    ("account_identity_hash", hex_of(&identity.hash())),
                ]
            }))
        }
        "verify_routing_binding" => {
            let scope = input.str("build_scope")?;
            let identity = context_identity(input, scope)?;
            let result = identity::verify_routing_binding(
                &input.hex("body")?,
                &input.hex("signature")?,
                &identity,
                scope,
            );
            fields(result.map(|binding| {
                vec![
                    (
                        "service_scope",
                        Value::String(binding.service_scope.clone()),
                    ),
                    (
                        "account_identity_hash",
                        hex_of(&binding.account_identity_hash),
                    ),
                    ("identity_generation", binding.identity_generation.into()),
                    ("user_id", hex_of(binding.user_id.as_bytes())),
                ]
            }))
        }
        "verify_device_certificate" => {
            let scope = input.str("build_scope")?;
            let identity = context_identity(input, scope)?;
            let result = identity::verify_device_certificate(
                &input.hex("body")?,
                &input.hex("signature")?,
                &identity,
                scope,
            );
            fields(result.map(|certificate| {
                vec![
                    (
                        "account_identity_hash",
                        hex_of(&certificate.account_identity_hash),
                    ),
                    (
                        "identity_generation",
                        certificate.identity_generation.into(),
                    ),
                    ("device_id", hex_of(certificate.device_id.as_bytes())),
                    ("cert_generation", certificate.cert_generation.into()),
                    ("kem_generation", certificate.kem_generation.into()),
                    (
                        "kem_public_key",
                        hex_of(&certificate.kem_public_key.to_bytes()),
                    ),
                    ("device_modules", certificate.device_modules.clone().into()),
                    ("issued_at", certificate.issued_at.into()),
                    ("key_hash", hex_of(&certificate.sig_public_key.key_hash())),
                    ("device_certificate_hash", hex_of(&certificate.hash())),
                ]
            }))
        }
        "certificate_succession" => {
            // The previous certificate is context; the new one is under test.
            let old = certificate_of(input, "old")?.map_err(|_| malformed)?;
            let result = certificate_of(input, "new")?
                .and_then(|new| identity::check_certificate_succession(&old, &new));
            outcome(&case.expect, result)
        }
        "device_enrollment" => outcome(
            &case.expect,
            server_checks::device_enrollment(
                &input.hex("identity_body")?,
                &input.hex("identity_signature")?,
                &input.hex("certificate_body")?,
                &input.hex("certificate_signature")?,
                input.str("build_scope")?,
            ),
        ),
        "signup" => {
            let user_id = uuid::Uuid::from_slice(&input.hex("user_id")?).map_err(|_| malformed)?;
            outcome(
                &case.expect,
                server_checks::signup(
                    &input.hex("identity_body")?,
                    &input.hex("identity_signature")?,
                    &input.hex("binding_body")?,
                    &input.hex("binding_signature")?,
                    &input.hex("certificate_body")?,
                    &input.hex("certificate_signature")?,
                    input.str("build_scope")?,
                    user_id,
                ),
            )
        }
        _ => Err(malformed),
    }
}

/// The `context` object of a key-package case.
fn package_context(input: &Input<'_>) -> Result<key_package::Context, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let ctx = Input(
        input
            .0
            .get("context")
            .and_then(Value::as_object)
            .ok_or(malformed)?,
    );
    let kind = match ctx.0.get("kind").and_then(Value::as_u64) {
        Some(1) => key_package::Kind::Device,
        Some(2) => key_package::Kind::Recovery,
        _ => return Err(malformed),
    };
    Ok(key_package::Context {
        kind,
        space_id: uuid::Uuid::from_slice(&ctx.hex("space_id")?).map_err(|_| malformed)?,
        key_epoch: ctx.counter("key_epoch")?,
        recipient_identity_hash: ctx.hex32("recipient_identity_hash")?,
        identity_generation: ctx.counter("identity_generation")?,
        recipient_key_hash: ctx.hex32("recipient_key_hash")?,
        manifest_hash: ctx.hex32("manifest_hash")?,
    })
}

/// Compares an ok case's fields, or an error case's code.
fn fields_or_code(
    case: &Case<'_>,
    result: Result<Vec<(&str, Value)>, ErrorCode>,
) -> Result<bool, ErrorCode> {
    match (&case.expect, result) {
        (Expect::Ok(expect), Ok(actual)) => compare_fields(expect, &actual),
        (Expect::Ok(_), Err(_)) => Ok(false),
        (Expect::Error(code), result) => Ok(result.err() == Some(*code)),
    }
}

/// Only a seal with given randomness is fixed-randomness, and it expects a
/// result; it is read in full before a shipped build skips it.
fn check_class(case: &Case<'_>, sealing: bool) -> Result<(), ErrorCode> {
    let fixed = case.class == Class::FixedRandomness;
    if fixed != sealing || (sealing && matches!(case.expect, Expect::Error(_))) {
        return Err(ErrorCode::VectorFileMalformed);
    }
    Ok(())
}

fn hex_value(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

/// The cases of key-package.json.
fn key_package_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    let input = &case.input;
    let name = input.str("fn")?;
    check_class(case, name == "seal")?;
    let result = match name {
        "info" => Ok(vec![("info", hex_value(&package_context(input)?.info()))]),
        "seal" => {
            let ctx = package_context(input)?;
            let to = KemSecretKey::from_seed(&input.hex32("recipient_seed")?).public_key();
            let epoch_key = input.hex32("epoch_key")?;
            let randomness: [u8; 64] = input
                .hex("randomness")?
                .try_into()
                .map_err(|_| ErrorCode::VectorFileMalformed)?;
            if !cfg!(feature = "vectors") {
                return Ok(Verdict::Skip);
            }
            #[cfg(feature = "vectors")]
            {
                key_package::seal_with_randomness(&ctx, &to, &epoch_key, &randomness).map(
                    |package| {
                        vec![
                            ("package", hex_value(&package)),
                            ("package_hash", hex_value(&key_package::hash(&package))),
                        ]
                    },
                )
            }
            #[cfg(not(feature = "vectors"))]
            {
                let _ = (ctx, to, epoch_key, randomness);
                unreachable!("skipped above")
            }
        }
        "open" => {
            let ctx = package_context(input)?;
            let sk = KemSecretKey::from_seed(&input.hex32("recipient_seed")?);
            key_package::open(&ctx, &sk, &input.hex("package")?)
                .map(|key| vec![("epoch_key", hex_value(&key[..]))])
        }
        "accept" => {
            let ctx = package_context(input)?;
            let sk = KemSecretKey::from_seed(&input.hex32("recipient_seed")?);
            let list = key_package::HashList::parse(&input.hex("list")?)
                .map_err(|_| ErrorCode::VectorFileMalformed)?;
            key_package::accept(
                &ctx,
                &sk,
                &input.hex("package")?,
                &list,
                &input.hex32("signed_set_hash")?,
                &input.hex32("epoch_key_commitment")?,
            )
            .map(|key| vec![("epoch_key", hex_value(&key[..]))])
        }
        "hash_list" => key_package::HashList::parse(&input.hex("list")?)
            .map(|list| vec![("set_hash", hex_value(&list.set_hash()))]),
        "epoch_keys" => {
            let malformed = ErrorCode::VectorFileMalformed;
            let key = input.hex32("epoch_key")?;
            let space = uuid::Uuid::from_slice(&input.hex("space_id")?).map_err(|_| malformed)?;
            let stream = uuid::Uuid::from_slice(&input.hex("stream_id")?).map_err(|_| malformed)?;
            let epoch_number = input.counter("key_epoch")?;
            Ok(vec![
                (
                    "stream_key",
                    hex_value(&epoch::stream_key(&key, &space, &stream, epoch_number)[..]),
                ),
                (
                    "metadata_key",
                    hex_value(&epoch::metadata_key(&key, &space, epoch_number)[..]),
                ),
                (
                    "ephemeral_key",
                    hex_value(&epoch::ephemeral_key(&key, &space, epoch_number)[..]),
                ),
                (
                    "key_commitment",
                    hex_value(&epoch::key_commitment(&key, &space, epoch_number)),
                ),
            ])
        }
        _ => return Err(ErrorCode::VectorFileMalformed),
    };
    fields_or_code(case, result).map(Verdict::from)
}

/// The cases of hpke-psk.json.
fn hpke_psk_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    let input = &case.input;
    let name = input.str("fn")?;
    check_class(case, name == "seal_psk")?;
    let sk = KemSecretKey::from_seed(&input.hex32("recipient_seed")?);
    let info = input.hex("info")?;
    let result = match name {
        "seal_psk" => {
            let psk = input.hex32("psk")?;
            let psk_id = input.hex("psk_id")?;
            let plaintext = input.hex("plaintext")?;
            let randomness: [u8; 64] = input
                .hex("randomness")?
                .try_into()
                .map_err(|_| ErrorCode::VectorFileMalformed)?;
            if !cfg!(feature = "vectors") {
                return Ok(Verdict::Skip);
            }
            #[cfg(feature = "vectors")]
            {
                kem::seal_psk_with_randomness(
                    &sk.public_key(),
                    &info,
                    &psk,
                    &psk_id,
                    &plaintext,
                    &randomness,
                )
                .map(|(enc, ct)| vec![("enc", hex_value(&enc)), ("ct", hex_value(&ct))])
            }
            #[cfg(not(feature = "vectors"))]
            {
                let _ = (psk, psk_id, plaintext, randomness);
                unreachable!("skipped above")
            }
        }
        "open_psk" => kem::psk_from_slice(&input.hex("psk")?).and_then(|psk| {
            kem::open_psk(
                &sk,
                &input.hex("enc")?,
                &info,
                &psk,
                &input.hex("psk_id")?,
                &input.hex("ct")?,
            )
            .map(|plaintext| vec![("plaintext", hex_value(&plaintext))])
        }),
        "open_base" => kem::open_base(&sk, &input.hex("enc")?, &info, &input.hex("ct")?)
            .map(|plaintext| vec![("plaintext", hex_value(&plaintext))]),
        _ => return Err(ErrorCode::VectorFileMalformed),
    };
    fields_or_code(case, result).map(Verdict::from)
}

/// The cases of master-key-wrap.json: wrapping, unwrapping and the account keys
/// under MK.
#[cfg(feature = "vectors-account")]
fn master_key_wrap_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    let malformed = ErrorCode::VectorFileMalformed;
    let input = &case.input;
    let name = input.str("fn")?;
    check_class(case, name == "wrap")?;
    let result = match name {
        "wrap" => {
            let export_key = input.hex("export_key")?;
            let mk = input.hex32("master_key")?;
            let scope = input.str("service_scope")?;
            let identity_hash = input.hex32("account_identity_hash")?;
            let generation = input.counter("identity_generation")?;
            let nonce: [u8; 24] = input.hex("nonce")?.try_into().map_err(|_| malformed)?;
            if !cfg!(feature = "vectors") {
                return Ok(Verdict::Skip);
            }
            #[cfg(feature = "vectors")]
            {
                master_key_wrap::wrap_with_nonce(
                    &export_key,
                    &mk,
                    scope,
                    &identity_hash,
                    generation,
                    &nonce,
                )
                .map(|wrapped| vec![("wrapped", hex_value(&wrapped))])
            }
            #[cfg(not(feature = "vectors"))]
            {
                let _ = (export_key, mk, scope, identity_hash, generation, nonce);
                unreachable!("skipped above")
            }
        }
        "unwrap" => master_key_wrap::unwrap(
            &input.hex("export_key")?,
            &input.hex("wrapped")?,
            input.str("service_scope")?,
            &input.hex32("account_identity_hash")?,
            input.counter("identity_generation")?,
        )
        .map(|mk| vec![("master_key", hex_value(&mk[..]))]),
        "account_keys" => {
            let mk = input.hex32("master_key")?;
            let keys = account::AccountKeys::from_master_key(&mk);
            Ok(vec![
                (
                    "sig_public_key",
                    hex_value(&keys.signing.public_key().to_bytes()),
                ),
                (
                    "recovery_kem_public_key",
                    hex_value(&keys.recovery_kem.public_key().to_bytes()),
                ),
                ("settings_key", hex_value(&account::settings_key(&mk)[..])),
                (
                    "trust_export_key",
                    hex_value(&account::trust_export_key(&mk)[..]),
                ),
            ])
        }
        "check_identity" => {
            let mk = input.hex32("master_key")?;
            // Only the two keys take part in the comparison.
            let identity = AccountIdentity {
                service_scope: String::new(),
                identity_generation: 1,
                sig_public_key: sig::PublicKey::from_bytes(&input.hex("sig_public_key")?)
                    .map_err(|_| malformed)?,
                recovery_kem_public_key: KemPublicKey::from_bytes(
                    &input.hex("recovery_kem_public_key")?,
                )
                .map_err(|_| malformed)?,
                ext: Default::default(),
            };
            account::check_identity_matches(&mk, &identity).map(|()| Vec::new())
        }
        _ => return Err(malformed),
    };
    fields_or_code(case, result).map(Verdict::from)
}

/// The cases of invite-secret.json and kit-invite.json; all deterministic.
#[cfg(feature = "vectors-account")]
fn words_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    let input = &case.input;
    let secret_field = |bytes: &[u8]| vec![("secret", hex_value(bytes))];
    let result = match input.str("fn")? {
        "invite_secret" => {
            let secret = InviteSecret::from_bytes(input.hex32("secret")?);
            Ok(vec![
                (
                    "link",
                    Value::String(secret.to_link(input.str("web_origin")?).as_str().to_owned()),
                ),
                (
                    "words",
                    Value::String(secret.to_words().as_str().to_owned()),
                ),
                ("lookup_id", hex_value(&secret.lookup_id())),
                ("payload_key", hex_value(&secret.payload_key()[..])),
                (
                    "invite_public_key",
                    hex_value(&secret.signing_key().public_key().to_bytes()),
                ),
            ])
        }
        "from_link" => {
            InviteSecret::from_link(input.str("link")?).map(|s| secret_field(s.as_bytes()))
        }
        "decode_invite" => words::decode_invite(input.str("words")?).map(|s| secret_field(&s[..])),
        "encode_kit" => Ok(vec![(
            "words",
            Value::String(
                words::encode_kit(&input.hex32("master_key")?)
                    .as_str()
                    .to_owned(),
            ),
        )]),
        "decode_kit" => words::decode_kit(input.str("words")?)
            .map(|mk| vec![("master_key", hex_value(&mk[..]))]),
        _ => return Err(ErrorCode::VectorFileMalformed),
    };
    fields_or_code(case, result).map(Verdict::from)
}

/// The cases of password-policy.json; all deterministic. Passwords and user
/// names are given as UTF-8 hex, so NFC and NFD stay apart in any JSON tool.
#[cfg(feature = "vectors-account")]
fn password_policy_case(case: &Case<'_>) -> Result<Verdict, ErrorCode> {
    let input = &case.input;
    let text = |name: &str| -> Result<String, ErrorCode> {
        String::from_utf8(input.hex(name)?).map_err(|_| ErrorCode::VectorFileMalformed)
    };
    let result = match input.str("fn")? {
        "normalize" => password_policy::normalize(&text("password")?)
            .map(|n| vec![("normalized", hex_value(n.as_bytes()))]),
        "check" => {
            password_policy::check(&text("normalized")?, &text("username")?).map(|()| Vec::new())
        }
        "sign_in" => {
            // Set at registration (normalized, checked), typed at sign-in
            // (normalized only): the two OPAQUE inputs must be equal.
            let set = password_policy::normalize(&text("set_password")?)?;
            let typed = password_policy::normalize(&text("typed_password")?)?;
            Ok(vec![
                ("opaque_input", hex_value(typed.as_bytes())),
                ("matches_registration", Value::Bool(set == typed)),
            ])
        }
        _ => return Err(ErrorCode::VectorFileMalformed),
    };
    fields_or_code(case, result).map(Verdict::from)
}
