//! The cases of `log-entry.json` (document 2a, «Тестовые векторы»).

use kamori_crypto::labels;
use kamori_crypto::v2::error::ErrorCode;
use kamori_crypto::v2::kdf;
use kamori_crypto::v2::log::checkpoint::{
    self, Branch, CheckpointSection, CheckpointState, StreamState, StreamView,
};
use kamori_crypto::v2::log::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use kamori_crypto::v2::log::manifest::{
    self, Closed, DeviceSlot, ForkProof, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::testkit::{
    Draft, LogBuilder, Signed, Signer, epoch_commitment, sign_body,
};
use kamori_crypto::v2::tlv::Tlv;
use kamori_crypto::v2::vectors::{log_entry_json, log_state_json};
use serde_json::{Value, json};
use uuid::Uuid;

use super::case;

fn hex_of(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x6b61_6d6f_7269_0000_0000_0000_0000_0000 + n)
}

const SPACE: u128 = 1;
const OWNER_ACCOUNT: [u8; 32] = [0xA1; 32];
const MEMBER_ACCOUNT: [u8; 32] = [0xB2; 32];

fn owner() -> Signer {
    Signer::new(0x11, OWNER_ACCOUNT, id(0x10), &["pim"])
}

fn member() -> Signer {
    Signer::new(0x22, MEMBER_ACCOUNT, id(0x20), &["pim"])
}

fn direct(role: Role) -> Source {
    Source {
        kind: SourceKind::Direct,
        role,
        category_space_id: None,
    }
}

fn slot(signer: &Signer, segment: u64) -> DeviceSlot {
    DeviceSlot {
        device_id: signer.device_id(),
        chain_segment: segment,
        device_certificate_hash: signer.certificate_hash,
    }
}

/// The manifest of seq 1: the owner and one editor with one device each.
fn genesis_manifest() -> ManifestSection {
    ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&id(SPACE), 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&id(SPACE), 1),
        module_id: "pim".into(),
        members: vec![
            Member {
                account_identity_hash: OWNER_ACCOUNT,
                identity_generation: 1,
                sources: vec![direct(Role::Owner)],
                devices: vec![slot(&owner(), 1)],
            },
            Member {
                account_identity_hash: MEMBER_ACCOUNT,
                identity_generation: 1,
                sources: vec![
                    direct(Role::Editor),
                    Source {
                        kind: SourceKind::Category,
                        role: Role::Reader,
                        category_space_id: Some(id(0x70)),
                    },
                ],
                devices: vec![slot(&member(), 1)],
            },
        ],
        closed_chains: vec![],
    }
}

fn parse_case(id: &str, description: &str, body: &[u8]) -> Value {
    let entry = LogEntry::parse(body).expect("a positive case parses");
    case(
        id.into(),
        "deterministic",
        description,
        json!({ "fn": "parse_entry", "body": hex_of(body) }),
        json!({ "ok": expected(&entry, body) }),
    )
}

fn expected(entry: &LogEntry, body: &[u8]) -> Value {
    json!({
        "entry": log_entry_json(entry),
        "entry_hash": hex_of(&entry::entry_hash(body)),
        "aad": entry::entry_aad(entry).map_or(Value::Null, |a| hex_of(&a)),
    })
}

fn verify_case(id: &str, description: &str, signed: &Signed, signer: &Signer) -> Value {
    case(
        id.into(),
        "deterministic",
        description,
        json!({
            "fn": "verify_entry",
            "body": hex_of(&signed.body),
            "signature": hex_of(&signed.signature),
            "public_key": hex_of(&signer.key.public_key().to_bytes()),
        }),
        json!({ "ok": expected(&signed.entry, &signed.body) }),
    )
}

/// A negative `parse_entry` case; the generator checks that the code is the
/// one the plan names.
fn reject(id: &str, description: &str, body: &[u8], code: ErrorCode) -> Value {
    assert_eq!(LogEntry::parse(body).err(), Some(code), "{id}");
    case(
        id.into(),
        "deterministic",
        description,
        json!({ "fn": "parse_entry", "body": hex_of(body) }),
        json!({ "error": code.as_str() }),
    )
}

/// Where the section of `entry` starts in its body.
fn section_at(entry: &LogEntry) -> usize {
    let header = LogEntry {
        content_kind: entry::KIND_GENERATION_CLOSE,
        section: Section::GenerationClose,
        ext: Tlv::default(),
        ..entry.clone()
    };
    header.encode().expect("a header").len() - 4
}

/// Where `seen_heads` starts: after 169 fixed bytes and `checkpoint_ref`.
fn seen_heads_at(entry: &LogEntry) -> usize {
    169 + if entry.checkpoint_ref.is_some() {
        33
    } else {
        1
    }
}

fn patch(body: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    body[at..at + bytes.len()].copy_from_slice(bytes);
    body
}

fn swap(body: &[u8], at: usize, len: usize) -> Vec<u8> {
    let mut out = body.to_vec();
    out[at..at + len].copy_from_slice(&body[at + len..at + 2 * len]);
    out[at + len..at + 2 * len].copy_from_slice(&body[at..at + len]);
    out
}

fn head_of(n: u128, position: u64) -> EntryRef {
    EntryRef {
        chain: ChainId {
            device_id: id(0x100 + n),
            chain_segment: 1,
        },
        position,
        entry_hash: kdf::sha256(&n.to_be_bytes()),
    }
}

fn parent(n: u128) -> OpRef {
    OpRef {
        device_id: id(0x20),
        op_id: id(0x200 + n),
    }
}

/// An unsigned entry of the owner's chain with `draft`, for byte cases.
fn unsigned(draft: Draft) -> LogEntry {
    let mut log = LogBuilder::new(id(SPACE), 1);
    log.sign(&owner(), 1, draft).entry
}

pub fn log_entry_cases() -> Vec<Value> {
    let owner = owner();
    let member = member();
    let mut log = LogBuilder::new(id(SPACE), 1);
    let mut cases = Vec::new();

    // The manifest of seq 1 opens the log.
    let genesis = genesis_manifest();
    let first = log.append(
        &owner,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            genesis.prev_manifest_hash,
            Section::Manifest(genesis.clone()),
        ),
    );
    let manifest_hash = first.entry_ref.entry_hash;
    cases.push(verify_case(
        "log-entry-001",
        "the manifest of seq 1 at position 1 of the owner's chain, hybrid signature",
        &first,
        &owner,
    ));

    // Ordinary entries: 263, 295 and 391 bytes.
    let stream = id(0x50);
    let plain = log.append(&member, 1, Draft::ordinary(manifest_hash, stream, vec![]));
    assert_eq!(plain.body.len(), 263);
    cases.push(verify_case(
        "log-entry-002",
        "an ordinary entry without checkpoint, heads or parents: 263 bytes, Ed25519",
        &plain,
        &member,
    ));
    let with_checkpoint = log.append(
        &member,
        1,
        Draft {
            checkpoint_ref: Some([0xC1; 32]),
            ..Draft::ordinary(manifest_hash, stream, vec![])
        },
    );
    assert_eq!(with_checkpoint.body.len(), 295);
    cases.push(verify_case(
        "log-entry-003",
        "an ordinary entry with a checkpoint reference: 295 bytes",
        &with_checkpoint,
        &member,
    ));
    let typical = log.append(
        &member,
        1,
        Draft {
            checkpoint_ref: Some([0xC1; 32]),
            seen_heads: vec![first.entry_ref],
            ..Draft::ordinary(
                manifest_hash,
                stream,
                vec![OpRef {
                    device_id: member.device_id(),
                    op_id: plain.entry.op_id,
                }],
            )
        },
    );
    assert_eq!(typical.body.len(), 391);
    assert_eq!(typical.body.len() + typical.signature.len(), 457);
    cases.push(verify_case(
        "log-entry-004",
        "the typical entry (checkpoint, one head, one parent): 391 bytes, 457 with the Ed25519 signature",
        &typical,
        &member,
    ));
    let snapshot = log.append(
        &member,
        1,
        Draft {
            content_kind: entry::KIND_SNAPSHOT,
            ..Draft::ordinary(manifest_hash, stream, vec![])
        },
    );
    cases.push(verify_case(
        "log-entry-005",
        "a snapshot entry (0x03): the ordinary section",
        &snapshot,
        &member,
    ));

    // A manifest with a fork closure, a device of a new segment and a
    // category source; a checkpoint; the generation close.
    let mut next = genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = manifest_hash;
    next.members[1].devices[0].chain_segment = 2;
    next.closed_chains = vec![Closed {
        chain: ChainId {
            device_id: member.device_id(),
            chain_segment: 1,
        },
        position: 2,
        entry_hash: with_checkpoint.entry_ref.entry_hash,
        fork: Some(ForkProof {
            fork_position: 3,
            hash_a: [0x0A; 32],
            hash_b: [0x0B; 32],
        }),
    }];
    let second = log.append(
        &owner,
        1,
        Draft::control(entry::KIND_MANIFEST, manifest_hash, Section::Manifest(next)),
    );
    cases.push(verify_case(
        "log-entry-006",
        "a manifest of seq 2: a fork closure with its proof and a new segment for the member's device",
        &second,
        &owner,
    ));
    let state = CheckpointState {
        streams: vec![StreamState {
            stream_id: stream,
            view: StreamView::Graph {
                branches: vec![Branch {
                    op: OpRef {
                        device_id: member.device_id(),
                        op_id: typical.entry.op_id,
                    },
                    entry: typical.entry_ref,
                }],
                snapshot: Some(snapshot.entry_ref),
            },
        }],
        ext: Tlv::default(),
    };
    let state_bytes = state.encode().expect("a state");
    let point = log.append(
        &owner,
        1,
        Draft::control(
            entry::KIND_CHECKPOINT,
            second.entry_ref.entry_hash,
            Section::Checkpoint(CheckpointSection {
                checkpoint_seq: 1,
                prev_checkpoint_hash: checkpoint::checkpoint_genesis(&id(SPACE), 1),
                frontier: vec![log.head(&first.entry.chain), log.head(&plain.entry.chain)],
                replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
                state_len: state_bytes.len() as u64,
                state_sha256: kdf::sha256(&state_bytes),
            }),
        ),
    );
    cases.push(verify_case(
        "log-entry-007",
        "a checkpoint of seq 1 with a two-chain frontier",
        &point,
        &owner,
    ));
    let close = log.append(
        &owner,
        1,
        Draft {
            checkpoint_ref: Some(point.entry_ref.entry_hash),
            ..Draft::control(
                entry::KIND_GENERATION_CLOSE,
                second.entry_ref.entry_hash,
                Section::GenerationClose,
            )
        },
    );
    cases.push(verify_case(
        "log-entry-008",
        "the generation close right after the checkpoint it names: an empty section",
        &close,
        &owner,
    ));

    // Kinds this version stores without applying.
    let mut unknown = close.body.clone();
    unknown[0] = 0x87;
    unknown.extend_from_slice(&[0xEE, 0xFF]);
    cases.push(parse_case(
        "log-entry-009",
        "an unknown control kind (0x87): the header parses, the rest is kept whole",
        &unknown,
    ));
    let mut other = plain.body.clone();
    other[0] = 0x04;
    cases.push(parse_case(
        "log-entry-010",
        "an unknown ordinary kind (0x04): the ordinary section",
        &other,
    ));

    // Signatures under the wrong purpose or algorithm.
    let mut wrong = verify_case("log-entry-011", "", &close, &owner);
    wrong["description"] =
        "a control entry checked with another device's key: invalid (Ed25519 alone on a control kind is in sig-hybrid.json)".into();
    wrong["input"]["public_key"] = hex_of(&member.key.public_key().to_bytes());
    wrong["expect"] = json!({ "error": "signature_invalid" });
    cases.push(wrong);
    let mut swapped = verify_case("log-entry-012", "", &plain, &member);
    let control_signature = sign_body(&member.key, &close.body);
    swapped["description"] =
        "an ordinary body with a signature its author made over a control body: invalid".into();
    swapped["input"]["signature"] = hex_of(&control_signature);
    swapped["expect"] = json!({ "error": "signature_invalid" });
    cases.push(swapped);

    // Positions 0 and replaces_prefix 0x01: a plain closure, a fork at the
    // first entry of a chain (its closure at position 0, the chain's genesis),
    // and a checkpoint whose frontier holds a chain with no entry yet.
    let plain_chain = ChainId {
        device_id: id(0x30),
        chain_segment: 1,
    };
    let forked_chain = ChainId {
        device_id: id(0x31),
        chain_segment: 1,
    };
    let mut third = genesis.clone();
    third.manifest_seq = 3;
    third.prev_manifest_hash = second.entry_ref.entry_hash;
    third.closed_chains = vec![
        Closed {
            chain: plain_chain,
            position: 4,
            entry_hash: [0x4C; 32],
            fork: None,
        },
        Closed {
            chain: forked_chain,
            position: 0,
            entry_hash: entry::chain_genesis(&id(SPACE), 1, &forked_chain),
            fork: Some(ForkProof {
                fork_position: 1,
                hash_a: [0x1A; 32],
                hash_b: [0x1B; 32],
            }),
        },
    ];
    let closures = log.append(
        &owner,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            second.entry_ref.entry_hash,
            Section::Manifest(third),
        ),
    );
    cases.push(verify_case(
        "log-entry-013",
        "a manifest with a plain closure and a fork at position 1: that closure stands at position 0 with the chain's genesis",
        &closures,
        &owner,
    ));
    let empty_chain = ChainId {
        device_id: id(0x32),
        chain_segment: 1,
    };
    let mut frontier = vec![log.head(&first.entry.chain), log.head(&empty_chain)];
    frontier.sort_by_key(|head| head.chain);
    assert_eq!(frontier.iter().filter(|h| h.position == 0).count(), 1);
    let replacing = log.append(
        &owner,
        1,
        Draft::control(
            entry::KIND_CHECKPOINT,
            closures.entry_ref.entry_hash,
            Section::Checkpoint(CheckpointSection {
                checkpoint_seq: 2,
                prev_checkpoint_hash: point.entry_ref.entry_hash,
                frontier,
                replaces_prefix: checkpoint::REPLACES_PREFIX_SET,
                state_len: state_bytes.len() as u64,
                state_sha256: kdf::sha256(&state_bytes),
            }),
        ),
    );
    cases.push(verify_case(
        "log-entry-014",
        "a checkpoint with replaces_prefix 0x01 whose frontier names a chain at position 0: the bytes parse; who may send it is a transition rule",
        &replacing,
        &owner,
    ));

    // A newer writer's entry (2b M-4): it parses and is kept; what it means
    // is the reader's to say, and the server refuses it.
    let suite_at = section_at(&typical.entry) + 16 + 4 + 32;
    cases.push(parse_case(
        "log-entry-015",
        "an ordinary entry with aead_suite 0x02: it parses; the client applies it without its content",
        &patch(&typical.body, suite_at, &[0x02]),
    ));
    let mut tagged = typical.entry.clone();
    tagged.ext.set(0x8007, b"newer".to_vec());
    cases.push(parse_case(
        "log-entry-016",
        "an ordinary entry with the unknown critical ext tag 0x8007: it parses; the client applies it without its content",
        &tagged.encode().expect("a body"),
    ));
    let mut tagged = second.entry.clone();
    tagged.ext.set(0x0007, b"kept".to_vec());
    tagged.ext.set(0x8007, b"newer".to_vec());
    cases.push(parse_case(
        "log-entry-017",
        "a manifest with the tags 0x0007 and 0x8007 in its ext: it parses; the client stops the space until an update",
        &tagged.encode().expect("a body"),
    ));

    // The own store's chain seal (2b): the close it names, with the close's
    // checkpoint; 274 bytes without seen_heads, 3 649 with the hybrid
    // signature. An Ed25519 signature (0x0001) is refused before it is read.
    let seal = log.append(&member, 1, Draft::seal(manifest_hash, &close));
    assert_eq!(seal.body.len(), 274);
    assert_eq!(seal.body.len() + seal.signature.len(), 3_649);
    cases.push(verify_case(
        "log-entry-018",
        "a chain seal (0x85) naming the generation close, with the close's checkpoint and no seen_heads: 274 bytes, 3 649 with the hybrid signature",
        &seal,
        &member,
    ));
    let mut weak = verify_case("log-entry-019", "", &seal, &member);
    let mut ed25519 = vec![0x00, 0x01];
    ed25519.extend_from_slice(&[0x5E; 64]);
    weak["description"] =
        "a chain seal under an Ed25519 signature (0x0001): a control kind, too weak".into();
    weak["input"]["signature"] = hex_of(&ed25519);
    weak["expect"] = json!({ "error": "signature_algorithm_too_weak" });
    cases.push(weak);

    cases.extend(negative_entry_cases(&first, &typical, &second, &point));
    cases.extend(hash_cases());
    cases.extend(state_cases(&state_bytes));
    cases.extend(plaintext_cases());
    cases
}

fn negative_entry_cases(
    manifest_entry: &Signed,
    typical: &Signed,
    manifest_two: &Signed,
    point: &Signed,
) -> Vec<Value> {
    use ErrorCode::*;
    let mut cases = Vec::new();
    let mut n = 100;
    let mut push = |description: &str, body: Vec<u8>, code: ErrorCode| {
        n += 1;
        cases.push(reject(&format!("log-entry-{n}"), description, &body, code));
    };

    // seen_heads and parents.
    let two_heads = unsigned(Draft {
        seen_heads: vec![head_of(1, 1), head_of(2, 1)],
        ..Draft::ordinary([3; 32], id(0x50), vec![parent(1), parent(2)])
    });
    let body = two_heads.encode().expect("a body");
    let heads_at = seen_heads_at(&two_heads) + 4;
    push(
        "seen_heads out of order",
        swap(&body, heads_at, 64),
        EncodingNonCanonical,
    );
    push(
        "two seen_heads of one chain",
        patch(&body, heads_at + 64, &body[heads_at..heads_at + 24]),
        EncodingNonCanonical,
    );
    let parents_at = section_at(&two_heads) + 16 + 4;
    push(
        "parents out of order",
        swap(&body, parents_at, 32),
        EncodingNonCanonical,
    );
    let full = unsigned(Draft {
        seen_heads: (1..=64).map(|i| head_of(i, 1)).collect(),
        ..Draft::ordinary([3; 32], id(0x50), (1..=16).map(parent).collect())
    });
    let body = full.encode().expect("a body");
    let at = seen_heads_at(&full);
    push(
        "65 seen_heads",
        patch(&body, at, &65u32.to_be_bytes()),
        EncodingLengthExceeded,
    );
    let at = section_at(&full) + 16;
    push(
        "17 parents",
        patch(&body, at, &17u32.to_be_bytes()),
        EncodingLengthExceeded,
    );
    let one = unsigned(Draft {
        seen_heads: vec![head_of(1, 1)],
        ..Draft::ordinary([3; 32], id(0x50), vec![])
    });
    let body = one.encode().expect("a body");
    let at = seen_heads_at(&one) + 4;
    push(
        "a seen head at position 0",
        patch(&body, at + 24, &0u64.to_be_bytes()),
        EncodingNonCanonical,
    );
    let own = EntryRef {
        chain: one.chain,
        ..head_of(1, 1)
    };
    push(
        "the entry's own chain in seen_heads",
        patch(&body, at, &own.encode()),
        EncodingNonCanonical,
    );

    // Zero counters and enumerations.
    let body = typical.body.clone();
    push(
        "log_generation 0",
        patch(&body, 17, &[0; 4]),
        EncodingNonCanonical,
    );
    push(
        "chain_segment 0",
        patch(&body, 37, &[0; 8]),
        EncodingNonCanonical,
    );
    push(
        "position 0",
        patch(&body, 45, &[0; 8]),
        EncodingNonCanonical,
    );
    let mut longer = body.clone();
    longer.push(0);
    push("a byte after ext", longer, EncodingTrailingBytes);

    // The manifest.
    let body = manifest_entry.body.clone();
    let at = section_at(&manifest_entry.entry);
    push(
        "manifest_seq 0",
        patch(&body, at, &[0; 8]),
        EncodingNonCanonical,
    );
    push(
        "a module id with a capital",
        patch(&body, at + 8 + 32 + 4 + 32 + 2, b"P"),
        EncodingNonCanonical,
    );
    // The owner's member: hash, generation, then the sources list.
    let sources_at = at + 8 + 32 + 4 + 32 + 2 + 3 + 4 + 32 + 4;
    let Section::Manifest(section) = &manifest_entry.entry.section else {
        unreachable!()
    };
    // Zero sources in bytes: the count 0 leaves the source as stray bytes.
    push(
        "a member with no sources",
        patch(&body, sources_at, &0u32.to_be_bytes()),
        EncodingNonCanonical,
    );
    push(
        "a source of unknown kind 0x03",
        patch(&body, sources_at + 4, &[0x03]),
        EncodingUnknownEnum,
    );
    push(
        "a source of unknown role 0x04",
        patch(&body, sources_at + 4 + 1, &[0x04]),
        EncodingUnknownEnum,
    );
    let members_count_at = at + 8 + 32 + 4 + 32 + 2 + 3;
    push(
        "members out of order",
        patch(&body, members_count_at + 4, &[0xC3; 32]),
        EncodingNonCanonical,
    );
    let member_device = id(0x20);
    let device_at = body
        .windows(16)
        .position(|w| w == member_device.as_bytes())
        .expect("the member's device");
    push(
        "one device under two members",
        patch(&body, device_at, id(0x10).as_bytes()),
        EncodingNonCanonical,
    );
    push(
        "a member with three sources",
        patch(&body, sources_at, &3u32.to_be_bytes()),
        EncodingLengthExceeded,
    );
    // The editor's category source without its category id, the editor last
    // and without devices: the parser reads the device count and the closure
    // count as the id and runs out of bytes. A parser that took the field as
    // absent would accept these bytes.
    let editor = &section.members[1];
    let mut cut = LogEntry {
        section: Section::Manifest(ManifestSection {
            members: vec![section.members[0].clone()],
            ..section.clone()
        }),
        ..manifest_entry.entry.clone()
    }
    .encode()
    .expect("a body");
    let editor_bytes = member_bytes_without_category(editor);
    cut = patch(&cut, members_count_at, &2u32.to_be_bytes());
    let ext_at = cut.len() - 4 - 4;
    cut.splice(ext_at..ext_at, editor_bytes);
    push(
        "a category source (0x02) without category_space_id: the id is read from what follows, the body ends first",
        cut,
        EncodingTruncated,
    );
    let mut many = section.clone();
    many.members[0].devices = (0..32u128)
        .map(|i| DeviceSlot {
            device_id: id(0x300 + i),
            chain_segment: 1,
            device_certificate_hash: [0x33; 32],
        })
        .collect();
    let entry = LogEntry {
        section: Section::Manifest(many),
        ..manifest_entry.entry.clone()
    };
    let body = entry.encode().expect("32 devices");
    let devices_at = sources_at + 4 + 2;
    push(
        "devices out of order",
        swap(&body, devices_at + 4, 56),
        EncodingNonCanonical,
    );
    push(
        "33 devices of one member",
        patch(&body, devices_at, &33u32.to_be_bytes()),
        EncodingLengthExceeded,
    );
    let mut closures = section.clone();
    closures.closed_chains = (0..512u128)
        .map(|i| Closed {
            chain: ChainId {
                device_id: id(0x400 + i),
                chain_segment: 1,
            },
            position: 1,
            entry_hash: [0x44; 32],
            fork: None,
        })
        .collect();
    let entry = LogEntry {
        section: Section::Manifest(closures),
        ..manifest_entry.entry.clone()
    };
    let body = entry.encode().expect("512 closures");
    let closed_at = body.len() - 4 - 512 * 65 - 4;
    push(
        "closures out of order",
        swap(&body, closed_at + 4, 65),
        EncodingNonCanonical,
    );
    push(
        "513 closures",
        patch(&body, closed_at, &513u32.to_be_bytes()),
        EncodingLengthExceeded,
    );
    let body = manifest_two.body.clone();
    let hash_a_at = body.len() - 4 - 64;
    let mut reversed = patch(&body, hash_a_at, &[0x0B; 32]);
    reversed = patch(&reversed, hash_a_at + 32, &[0x0A; 32]);
    push(
        "a fork proof with hash_a > hash_b",
        reversed,
        EncodingNonCanonical,
    );
    push(
        "a fork proof with hash_a = hash_b",
        patch(&body, hash_a_at + 32, &[0x0A; 32]),
        EncodingNonCanonical,
    );
    push(
        "a fork proof at fork_position 0",
        patch(&body, hash_a_at - 8, &[0; 8]),
        EncodingNonCanonical,
    );

    // The checkpoint.
    let body = point.body.clone();
    let at = section_at(&point.entry);
    push(
        "checkpoint_seq 0",
        patch(&body, at, &[0; 8]),
        EncodingNonCanonical,
    );
    push(
        "a frontier out of order",
        swap(&body, at + 8 + 32 + 4, 64),
        EncodingNonCanonical,
    );
    push(
        "2 561 frontier heads",
        patch(&body, at + 8 + 32, &2561u32.to_be_bytes()),
        EncodingLengthExceeded,
    );
    push(
        "replaces_prefix 0x02",
        patch(&body, at + 8 + 32 + 4 + 128, &[0x02]),
        EncodingUnknownEnum,
    );

    // An epoch counts from 1, in the header and in the manifest.
    push(
        "key_epoch 0",
        patch(&typical.body, 133, &[0; 4]),
        EncodingNonCanonical,
    );
    push(
        "a manifest with key_epoch 0",
        patch(
            &manifest_entry.body,
            section_at(&manifest_entry.entry) + 8 + 32,
            &[0; 4],
        ),
        EncodingNonCanonical,
    );
    cases
}

/// A member whose category source lacks its id, in bytes.
fn member_bytes_without_category(member: &Member) -> Vec<u8> {
    let mut bytes = member.account_identity_hash.to_vec();
    bytes.extend_from_slice(&member.identity_generation.to_be_bytes());
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&[0x01, member.sources[0].role as u8]);
    bytes.extend_from_slice(&[0x02, member.sources[1].role as u8]);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes
}

fn hash_cases() -> Vec<Value> {
    let space = id(SPACE);
    let hash_case = |n: u32, description: &str, input: Value, ok: Value| {
        case(
            format!("log-entry-{}", 200 + n),
            "deterministic",
            description,
            input,
            json!({ "ok": ok }),
        )
    };
    let chain = ChainId {
        device_id: id(0x20),
        chain_segment: 3,
    };
    // The secret of a derived id is the first 16 bytes of its inputs.
    let inputs = b"\x01\x02random-calendar-id";
    let (base_secret, rest) = inputs.split_first_chunk().expect("16 bytes");
    vec![
        hash_case(
            1,
            "chain_genesis",
            json!({
                "fn": "chain_genesis",
                "space_id": hex_of(space.as_bytes()),
                "log_generation": 2,
                "device_id": hex_of(chain.device_id.as_bytes()),
                "chain_segment": 3,
            }),
            json!({ "hash": hex_of(&entry::chain_genesis(&space, 2, &chain)) }),
        ),
        hash_case(
            2,
            "manifest_genesis of generation 1: a zero anchor",
            json!({
                "fn": "manifest_genesis",
                "space_id": hex_of(space.as_bytes()),
                "log_generation": 1,
                "anchor": hex_of(&[0; 32]),
            }),
            json!({ "hash": hex_of(&manifest::manifest_genesis(&space, 1, &[0; 32])) }),
        ),
        hash_case(
            3,
            "manifest_genesis of generation 2: the anchor is the close of generation 1",
            json!({
                "fn": "manifest_genesis",
                "space_id": hex_of(space.as_bytes()),
                "log_generation": 2,
                "anchor": hex_of(&[0xC5; 32]),
            }),
            json!({ "hash": hex_of(&manifest::manifest_genesis(&space, 2, &[0xC5; 32])) }),
        ),
        hash_case(
            4,
            "checkpoint_genesis",
            json!({
                "fn": "checkpoint_genesis",
                "space_id": hex_of(space.as_bytes()),
                "log_generation": 1,
            }),
            json!({ "hash": hex_of(&checkpoint::checkpoint_genesis(&space, 1)) }),
        ),
        hash_case(
            5,
            "derived_stream_id",
            json!({
                "fn": "derived_stream_id",
                "space_id": hex_of(space.as_bytes()),
                "schema_id": "pim/event",
                "inputs": hex_of(inputs),
            }),
            json!({ "stream_id": hex_of(entry::derived_stream_id(&space, "pim/event", base_secret, rest).as_bytes()) }),
        ),
        hash_case(
            6,
            "derived_stream_id: another space, other id",
            json!({
                "fn": "derived_stream_id",
                "space_id": hex_of(id(2).as_bytes()),
                "schema_id": "pim/event",
                "inputs": hex_of(inputs),
            }),
            json!({ "stream_id": hex_of(entry::derived_stream_id(&id(2), "pim/event", base_secret, rest).as_bytes()) }),
        ),
        hash_case(
            7,
            "carry_op_id: the op id of a stream's carry into the generation of an anchor",
            json!({
                "fn": "carry_op_id",
                "anchor": hex_of(&[0xC5; 32]),
                "stream_id": hex_of(id(0x50).as_bytes()),
            }),
            json!({ "op_id": hex_of(carry(&[0xC5; 32], &id(0x50)).as_bytes()) }),
        ),
        hash_case(
            8,
            "carry_op_id: another anchor, another op id",
            json!({
                "fn": "carry_op_id",
                "anchor": hex_of(&[0xC6; 32]),
                "stream_id": hex_of(id(0x50).as_bytes()),
            }),
            json!({ "op_id": hex_of(carry(&[0xC6; 32], &id(0x50)).as_bytes()) }),
        ),
    ]
}

/// `carry_op_id` as 2b writes it: the first 16 bytes of the labelled hash
/// of `anchor ‖ stream_id`.
fn carry(anchor: &[u8; 32], stream_id: &Uuid) -> Uuid {
    let mut input = anchor.to_vec();
    input.extend_from_slice(stream_id.as_bytes());
    let hash = kdf::h(labels::HASH_GENERATION_CARRY, &input);
    let id = Uuid::from_slice(&hash[..16]).expect("16 bytes");
    assert_eq!(
        id,
        kamori_crypto::v2::log::state::carry_op_id(anchor, stream_id)
    );
    id
}

fn state_cases(state_bytes: &[u8]) -> Vec<Value> {
    let state = CheckpointState::parse(state_bytes).expect("a state");
    let mixed = CheckpointState {
        streams: vec![
            StreamState {
                stream_id: id(0x51),
                view: StreamView::Graph {
                    branches: vec![],
                    snapshot: None,
                },
            },
            StreamState {
                stream_id: id(0x52),
                view: StreamView::VersionVector {
                    heads: vec![head_of(1, 2), head_of(2, 5)],
                },
            },
        ],
        ext: Tlv::default(),
    };
    let mixed_bytes = mixed.encode().expect("a state");
    let ok = |n: u32, description: &str, bytes: &[u8], state: &CheckpointState| {
        case(
            format!("log-entry-{}", 300 + n),
            "deterministic",
            description,
            json!({ "fn": "parse_state", "state": hex_of(bytes) }),
            json!({ "ok": {
                "streams": log_state_json(state),
                "state_len": bytes.len(),
                "state_sha256": hex_of(&kdf::sha256(bytes)),
            }}),
        )
    };
    let bad = |n: u32, description: &str, bytes: Vec<u8>, code: ErrorCode| {
        assert_eq!(
            CheckpointState::parse(&bytes).err(),
            Some(code),
            "{description}"
        );
        case(
            format!("log-entry-{}", 300 + n),
            "deterministic",
            description,
            json!({ "fn": "parse_state", "state": hex_of(&bytes) }),
            json!({ "error": code.as_str() }),
        )
    };
    // Each empty graph stream: 16 + 1 + 4 + 1 bytes after the count.
    let mut swapped = mixed_bytes.clone();
    let first = mixed_bytes[4..26].to_vec();
    let second_len = mixed_bytes.len() - 4 - 22 - 4;
    swapped.splice(
        4..4 + 22 + second_len,
        mixed_bytes[26..26 + second_len]
            .iter()
            .copied()
            .chain(first),
    );
    vec![
        ok(
            1,
            "a graph stream with one branch and a snapshot",
            state_bytes,
            &state,
        ),
        ok(
            2,
            "a graph stream without placed entries and a version-vector stream",
            &mixed_bytes,
            &mixed,
        ),
        ok(
            3,
            "the empty state",
            &CheckpointState::default().encode().unwrap(),
            &CheckpointState::default(),
        ),
        bad(
            4,
            "streams out of order",
            swapped,
            ErrorCode::EncodingNonCanonical,
        ),
        bad(
            5,
            "an unknown stream mode",
            patch(&mixed_bytes, 20, &[0x03]),
            ErrorCode::EncodingUnknownEnum,
        ),
        // The version-vector stream's heads start after its id, mode and count.
        bad(
            6,
            "version-vector heads out of order",
            swap(&mixed_bytes, 26 + 21, 64),
            ErrorCode::EncodingNonCanonical,
        ),
        bad(
            7,
            "a version-vector head at position 0",
            patch(&mixed_bytes, 26 + 21 + 24, &[0; 8]),
            ErrorCode::EncodingNonCanonical,
        ),
    ]
}

fn plaintext_cases() -> Vec<Value> {
    let bytes = |schema: &str| {
        let mut b = (schema.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(schema.as_bytes());
        b.extend_from_slice(&3u16.to_be_bytes());
        b.extend_from_slice(&3u32.to_be_bytes());
        b.extend_from_slice(&[1, 2, 3]);
        b.extend_from_slice(&0u32.to_be_bytes());
        b
    };
    let ok = |n: u32, description: &str, schema: &str, in_module: bool| {
        case(
            format!("log-entry-{}", 400 + n),
            "deterministic",
            description,
            json!({ "fn": "parse_plaintext", "plaintext": hex_of(&bytes(schema)), "module_id": "pim" }),
            json!({ "ok": {
                "schema_id": schema,
                "schema_version": 3,
                "payload": "010203",
                "in_module": in_module,
            }}),
        )
    };
    let bad = |n: u32, description: &str, schema: &str| {
        assert_eq!(
            entry::OperationPlaintext::parse(&bytes(schema)).err(),
            Some(ErrorCode::EncodingNonCanonical),
            "{description}"
        );
        case(
            format!("log-entry-{}", 400 + n),
            "deterministic",
            description,
            json!({ "fn": "parse_plaintext", "plaintext": hex_of(&bytes(schema)), "module_id": "pim" }),
            json!({ "error": "encoding_non_canonical" }),
        )
    };
    // The same plaintext with `tail` after its last field.
    let padded = |n: u32, description: &str, tail: &[u8], expect: Value| {
        let plaintext = [bytes("pim/event"), tail.to_vec()].concat();
        case(
            format!("log-entry-{}", 400 + n),
            "deterministic",
            description,
            json!({ "fn": "parse_plaintext", "plaintext": hex_of(&plaintext), "module_id": "pim" }),
            expect,
        )
    };
    let read = json!({ "ok": {
        "schema_id": "pim/event",
        "schema_version": 3,
        "payload": "010203",
        "in_module": true,
    }});
    let zeros = vec![0; 1_024 - bytes("pim/event").len()];
    let mut other = zeros.clone();
    *other.last_mut().expect("a tail") = 1;
    vec![
        ok(1, "a schema of the space's module", "pim/event", true),
        ok(
            2,
            "a well-formed schema of another module: stored, not applied",
            "notes/page",
            false,
        ),
        bad(3, "a record with a capital", "pim/Event"),
        bad(4, "a record that starts with a digit", "pim/1x"),
        bad(5, "no record", "pim/"),
        padded(6, "nothing after the last field", &[], read.clone()),
        padded(7, "zeros up to 1 KiB: read as without them", &zeros, read),
        padded(
            8,
            "zeros up to 1 KiB, the last byte is another",
            &other,
            json!({ "error": "encoding_trailing_bytes" }),
        ),
    ]
}
