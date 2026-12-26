//! The bodies of the v2 log routes. Bytes travel as MessagePack binaries: a
//! byte field without `serde_bytes` would go out as an array of numbers. The
//! lists of a request are bounded as they are read: an item may take 3 bytes
//! of the body and far more of the memory.

use std::{fmt, marker::PhantomData};

use kamori_crypto::{
    rotation_bounds::ROTATION_PACKAGE_MAX_COUNT,
    v2::log::bounds::{FORK_PROOF_MAX_ENTRIES, LOG_BATCH_MAX_ENTRIES, PACKAGE_GRANT_EPOCH_MAX},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, IgnoredAny, SeqAccess, Visitor},
};
use serde_bytes::ByteArray;

/// Reads a list of at most `MAX` items. Neither a longer list nor one that
/// only declares a greater length takes memory for more than `MAX`.
fn at_most<'de, T, D, const MAX: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct Bounded<T, const MAX: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Bounded<T, MAX> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a list of at most {MAX} items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
            while items.len() < MAX {
                let Some(item) = seq.next_element()? else {
                    return Ok(items);
                };
                items.push(item);
            }
            match seq.next_element::<IgnoredAny>()? {
                None => Ok(items),
                Some(_) => Err(A::Error::custom(format_args!("more than {MAX} items"))),
            }
        }
    }

    deserializer.deserialize_seq(Bounded::<T, MAX>(PhantomData))
}

/// `POST /entries`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct AppendRequest {
    #[serde(deserialize_with = "at_most::<_, _, LOG_BATCH_MAX_ENTRIES>")]
    pub entries: Vec<NewEntry>,
    /// Entries that prove the forks a manifest of this request closes.
    #[serde(deserialize_with = "at_most::<_, _, FORK_PROOF_MAX_ENTRIES>")]
    pub evidence: Vec<SignedBody>,
    /// The packages of the epoch that the one entry of this request opens.
    #[serde(deserialize_with = "at_most::<_, _, ROTATION_PACKAGE_MAX_COUNT>")]
    pub packages: Vec<EpochPackage>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct NewEntry {
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// Only an ordinary entry has one.
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<Vec<u8>>,
}

/// A signed body: an entry of the evidence, a certificate or an identity.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct SignedBody {
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// What a package is sealed to, and what its `to` is the hash of.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipientKind {
    /// A device certificate.
    Device,
    /// An account identity.
    Recovery,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct EpochPackage {
    pub to_kind: RecipientKind,
    #[serde(with = "serde_bytes")]
    pub to: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub package: Vec<u8>,
}

/// The answers in the order of the entries, up to the first refused one.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct AppendResponse {
    pub answers: Vec<EntryAnswer>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryAnswer {
    Accepted {
        #[serde(with = "serde_bytes")]
        entry_hash: [u8; 32],
        space_seq: u64,
    },
    /// The code of the core.
    Refused(String),
}

/// The query of `GET /entries`: the last entry the device has, by its number
/// and the hash of the log up to it, 0 and 64 zeros before the first.
#[derive(Clone, Debug, Deserialize)]
pub struct EntriesQuery {
    pub after: u64,
    pub log_hash: String,
    pub limit: u16,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct EntriesPage {
    pub head_seq: u64,
    pub entries: Vec<LoggedEntry>,
    /// The certificates and identities that no entry before this page names.
    pub certificates: Vec<SignedBody>,
    pub identities: Vec<SignedBody>,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct LoggedEntry {
    pub space_seq: u64,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<Vec<u8>>,
}

/// An entry that proves a fork, beside the manifest that closes it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Evidence {
    #[serde(with = "serde_bytes")]
    pub manifest_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// `GET /heads/{device}/{segment}`: nil for a chain without entries.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct HeadResponse {
    pub head: Option<ChainHead>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ChainHead {
    pub position: u64,
    #[serde(with = "serde_bytes")]
    pub entry_hash: [u8; 32],
}

/// `GET /packages`: those of the device that asks.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct OwnPackagesResponse {
    pub packages: Vec<OwnPackage>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct OwnPackage {
    #[serde(with = "serde_bytes")]
    pub epoch_manifest: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub first: Vec<u8>,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    pub last: Option<Vec<u8>>,
}

/// `POST /packages`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct GrantRequest {
    #[serde(deserialize_with = "at_most::<_, _, ROTATION_PACKAGE_MAX_COUNT>")]
    pub packages: Vec<GrantedPackage>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct GrantedPackage {
    #[serde(with = "serde_bytes")]
    pub epoch_manifest: [u8; 32],
    pub to_kind: RecipientKind,
    #[serde(with = "serde_bytes")]
    pub to: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub package: Vec<u8>,
}

/// The answer of `POST /packages` and `POST /packages/request`: the code of
/// the core, or nothing if the request was taken.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct OutcomeResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// `GET /packages/missing`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct MissingPackagesResponse {
    pub missing: Vec<MissingPackage>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct MissingPackage {
    #[serde(with = "serde_bytes")]
    pub epoch_manifest: [u8; 32],
    pub to_kind: RecipientKind,
    #[serde(with = "serde_bytes")]
    pub to: [u8; 32],
    /// The recipient asked for the package again.
    pub asked: bool,
}

/// `POST /packages/request`: the epochs whose packages the device wants again.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct PackageRequest {
    #[serde(deserialize_with = "at_most::<_, _, PACKAGE_GRANT_EPOCH_MAX>")]
    pub epochs: Vec<ByteArray<32>>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::{body::Body, extract::FromRequest, http::Request};
    use serde::de::{self, DeserializeOwned, MapAccess};

    use super::*;
    use crate::features::common::{MsgPack, encode_msgpack};

    /// A MessagePack value as it is on the wire: `Bin` is no `List` of numbers.
    #[derive(Debug, PartialEq)]
    enum Wire {
        Nil,
        Bool(bool),
        Int(u64),
        Str(String),
        Bin(Vec<u8>),
        List(Vec<Wire>),
        Map(BTreeMap<String, Wire>),
    }

    impl<'de> Deserialize<'de> for Wire {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Wire, D::Error> {
            struct Any;
            impl<'de> Visitor<'de> for Any {
                type Value = Wire;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a MessagePack value")
                }
                fn visit_unit<E: de::Error>(self) -> Result<Wire, E> {
                    Ok(Wire::Nil)
                }
                fn visit_bool<E: de::Error>(self, value: bool) -> Result<Wire, E> {
                    Ok(Wire::Bool(value))
                }
                fn visit_u64<E: de::Error>(self, value: u64) -> Result<Wire, E> {
                    Ok(Wire::Int(value))
                }
                fn visit_str<E: de::Error>(self, value: &str) -> Result<Wire, E> {
                    Ok(Wire::Str(value.to_owned()))
                }
                fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Wire, E> {
                    Ok(Wire::Bin(value.to_vec()))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Wire, A::Error> {
                    let mut items = Vec::new();
                    while let Some(item) = seq.next_element()? {
                        items.push(item);
                    }
                    Ok(Wire::List(items))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Wire, A::Error> {
                    let mut fields = BTreeMap::new();
                    while let Some((name, value)) = map.next_entry()? {
                        assert!(fields.insert(name, value).is_none(), "a repeated field");
                    }
                    Ok(Wire::Map(fields))
                }
            }
            deserializer.deserialize_any(Any)
        }
    }

    fn map<const N: usize>(fields: [(&str, Wire); N]) -> Wire {
        Wire::Map(fields.map(|(name, value)| (name.to_owned(), value)).into())
    }

    fn bin(bytes: &[u8]) -> Wire {
        Wire::Bin(bytes.to_vec())
    }

    fn text(value: &str) -> Wire {
        Wire::Str(value.to_owned())
    }

    /// `value` goes out as `wire`, and comes back from it.
    fn travels<T>(value: T, wire: Wire)
    where
        T: Serialize + DeserializeOwned + PartialEq + fmt::Debug,
    {
        let body = encode_msgpack(&value).expect("encode");
        assert_eq!(rmp_serde::from_slice::<Wire>(&body).expect("a value"), wire);
        let mut reader = rmp_serde::Deserializer::new(body.as_slice()).with_human_readable();
        assert_eq!(T::deserialize(&mut reader).expect("decode"), value);
    }

    #[test]
    fn bytes_travel_as_bin() {
        let signed = |n: u8| SignedBody {
            body: vec![n; 3],
            signature: vec![n + 1; 2],
        };
        let signed_wire = |n: u8| map([("body", bin(&[n; 3])), ("signature", bin(&[n + 1; 2]))]);

        travels(
            AppendRequest {
                entries: vec![
                    NewEntry {
                        body: vec![1; 3],
                        signature: vec![2; 2],
                        ciphertext: Some(vec![]),
                    },
                    NewEntry {
                        body: vec![3],
                        signature: vec![4],
                        ciphertext: None,
                    },
                ],
                evidence: vec![signed(5)],
                packages: vec![
                    EpochPackage {
                        to_kind: RecipientKind::Device,
                        to: [7; 32],
                        package: vec![8; 4],
                    },
                    EpochPackage {
                        to_kind: RecipientKind::Recovery,
                        to: [9; 32],
                        package: vec![10; 4],
                    },
                ],
            },
            map([
                (
                    "entries",
                    Wire::List(vec![
                        map([
                            ("body", bin(&[1; 3])),
                            ("signature", bin(&[2; 2])),
                            ("ciphertext", bin(&[])),
                        ]),
                        map([("body", bin(&[3])), ("signature", bin(&[4]))]),
                    ]),
                ),
                ("evidence", Wire::List(vec![signed_wire(5)])),
                (
                    "packages",
                    Wire::List(vec![
                        map([
                            ("to_kind", text("device")),
                            ("to", bin(&[7; 32])),
                            ("package", bin(&[8; 4])),
                        ]),
                        map([
                            ("to_kind", text("recovery")),
                            ("to", bin(&[9; 32])),
                            ("package", bin(&[10; 4])),
                        ]),
                    ]),
                ),
            ]),
        );
        travels(
            AppendResponse {
                answers: vec![
                    EntryAnswer::Accepted {
                        entry_hash: [1; 32],
                        space_seq: 7,
                    },
                    EntryAnswer::Refused("manifest_stale".to_owned()),
                ],
            },
            map([(
                "answers",
                Wire::List(vec![
                    map([(
                        "accepted",
                        map([("entry_hash", bin(&[1; 32])), ("space_seq", Wire::Int(7))]),
                    )]),
                    map([("refused", text("manifest_stale"))]),
                ]),
            )]),
        );
        travels(
            EntriesPage {
                head_seq: 9,
                entries: vec![
                    LoggedEntry {
                        space_seq: 8,
                        body: vec![1; 3],
                        signature: vec![2; 2],
                        ciphertext: Some(vec![3; 5]),
                    },
                    LoggedEntry {
                        space_seq: 9,
                        body: vec![4],
                        signature: vec![5],
                        ciphertext: None,
                    },
                ],
                certificates: vec![signed(6)],
                identities: vec![signed(8)],
                evidence: vec![Evidence {
                    manifest_hash: [10; 32],
                    body: vec![11; 3],
                    signature: vec![12; 2],
                }],
            },
            map([
                ("head_seq", Wire::Int(9)),
                (
                    "entries",
                    Wire::List(vec![
                        map([
                            ("space_seq", Wire::Int(8)),
                            ("body", bin(&[1; 3])),
                            ("signature", bin(&[2; 2])),
                            ("ciphertext", bin(&[3; 5])),
                        ]),
                        map([
                            ("space_seq", Wire::Int(9)),
                            ("body", bin(&[4])),
                            ("signature", bin(&[5])),
                        ]),
                    ]),
                ),
                ("certificates", Wire::List(vec![signed_wire(6)])),
                ("identities", Wire::List(vec![signed_wire(8)])),
                (
                    "evidence",
                    Wire::List(vec![map([
                        ("manifest_hash", bin(&[10; 32])),
                        ("body", bin(&[11; 3])),
                        ("signature", bin(&[12; 2])),
                    ])]),
                ),
            ]),
        );
        travels(
            HeadResponse {
                head: Some(ChainHead {
                    position: 3,
                    entry_hash: [1; 32],
                }),
            },
            map([(
                "head",
                map([("position", Wire::Int(3)), ("entry_hash", bin(&[1; 32]))]),
            )]),
        );
        travels(HeadResponse { head: None }, map([("head", Wire::Nil)]));
        travels(
            OwnPackagesResponse {
                packages: vec![
                    OwnPackage {
                        epoch_manifest: [1; 32],
                        first: vec![2; 3],
                        last: Some(vec![3; 3]),
                    },
                    OwnPackage {
                        epoch_manifest: [4; 32],
                        first: vec![5; 3],
                        last: None,
                    },
                ],
            },
            map([(
                "packages",
                Wire::List(vec![
                    map([
                        ("epoch_manifest", bin(&[1; 32])),
                        ("first", bin(&[2; 3])),
                        ("last", bin(&[3; 3])),
                    ]),
                    map([("epoch_manifest", bin(&[4; 32])), ("first", bin(&[5; 3]))]),
                ]),
            )]),
        );
        travels(
            GrantRequest {
                packages: vec![GrantedPackage {
                    epoch_manifest: [1; 32],
                    to_kind: RecipientKind::Recovery,
                    to: [2; 32],
                    package: vec![3; 4],
                }],
            },
            map([(
                "packages",
                Wire::List(vec![map([
                    ("epoch_manifest", bin(&[1; 32])),
                    ("to_kind", text("recovery")),
                    ("to", bin(&[2; 32])),
                    ("package", bin(&[3; 4])),
                ])]),
            )]),
        );
        travels(OutcomeResponse { refused: None }, map([]));
        travels(
            OutcomeResponse {
                refused: Some("log_reference_unknown".to_owned()),
            },
            map([("refused", text("log_reference_unknown"))]),
        );
        travels(
            MissingPackagesResponse {
                missing: vec![MissingPackage {
                    epoch_manifest: [1; 32],
                    to_kind: RecipientKind::Device,
                    to: [2; 32],
                    asked: true,
                }],
            },
            map([(
                "missing",
                Wire::List(vec![map([
                    ("epoch_manifest", bin(&[1; 32])),
                    ("to_kind", text("device")),
                    ("to", bin(&[2; 32])),
                    ("asked", Wire::Bool(true)),
                ])]),
            )]),
        );
        travels(
            PackageRequest {
                epochs: vec![ByteArray::new([1; 32]), ByteArray::new([2; 32])],
            },
            map([("epochs", Wire::List(vec![bin(&[1; 32]), bin(&[2; 32])]))]),
        );
    }

    /// Through the extractor of the routes, with every length of a binary.
    #[tokio::test]
    async fn an_append_request_reads_back() {
        let request = AppendRequest {
            entries: [0, 255, 256, 65_535, 65_536]
                .map(|length| NewEntry {
                    body: vec![0xC1; length],
                    signature: vec![0xFF; 64],
                    ciphertext: (length % 2 == 0).then(|| vec![0; length]),
                })
                .into(),
            evidence: vec![SignedBody {
                body: vec![1],
                signature: vec![2],
            }],
            packages: vec![EpochPackage {
                to_kind: RecipientKind::Recovery,
                to: [3; 32],
                package: vec![4; 1_171],
            }],
        };
        let body = encode_msgpack(&request).expect("encode");
        let received = Request::builder()
            .header("content-type", "application/msgpack")
            .body(Body::from(body))
            .expect("request");
        let MsgPack(read) = MsgPack::<AppendRequest>::from_request(received, &())
            .await
            .expect("read back");
        assert_eq!(read, request);
    }

    #[test]
    fn a_hash_of_another_length_does_not_parse() {
        for length in [0, 31, 33] {
            let body = encode_msgpack(&BTreeMap::from([(
                "epochs",
                vec![serde_bytes::ByteBuf::from(vec![1; length])],
            )]))
            .expect("encode");
            assert!(
                rmp_serde::from_slice::<PackageRequest>(&body).is_err(),
                "{length} bytes"
            );
        }
    }

    /// `{name: [item; count], …}` with the other lists empty.
    fn with_list<T: Serialize>(names: &[&str], name: &str, item: &T, count: usize) -> Vec<u8> {
        let item = encode_msgpack(item).expect("encode");
        let mut body = vec![0x80 | u8::try_from(names.len()).unwrap()];
        for field in names {
            body.extend(encode_msgpack(field).unwrap());
            let count = if *field == name { count } else { 0 };
            body.push(0xDD);
            body.extend(u32::try_from(count).unwrap().to_be_bytes());
            body.extend(item.repeat(count));
        }
        body
    }

    fn holds<T: DeserializeOwned>(names: &[&str], name: &str, item: &impl Serialize, most: usize) {
        let parses = |count| rmp_serde::from_slice::<T>(&with_list(names, name, item, count));
        assert!(parses(most).is_ok(), "{name}: {most}");
        assert!(parses(most + 1).is_err(), "{name}: {}", most + 1);
    }

    #[test]
    fn a_list_past_its_bound_does_not_parse() {
        let signed = SignedBody {
            body: vec![],
            signature: vec![],
        };
        let package = GrantedPackage {
            epoch_manifest: [1; 32],
            to_kind: RecipientKind::Device,
            to: [2; 32],
            package: vec![],
        };
        let append = ["entries", "evidence", "packages"];
        holds::<AppendRequest>(&append, "entries", &signed, 1_024);
        holds::<AppendRequest>(&append, "evidence", &signed, 1_024);
        holds::<AppendRequest>(&append, "packages", &package, 2_048);
        holds::<GrantRequest>(&["packages"], "packages", &package, 2_048);
        holds::<PackageRequest>(&["epochs"], "epochs", &ByteArray::new([1; 32]), 64);
    }
}
