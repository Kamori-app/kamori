//! The cases of `log-entry.json` (document 2a, «Тестовые векторы»): the bytes
//! of log entries, manifests, checkpoints and their states, the genesis hashes,
//! the AAD and the derived record id; and the cases of `pins.json` (document
//! 2b, «Закрепления»). A child of `vectors`, so it shares the case types of
//! the runner.

use serde_json::{Value, json};
use uuid::Uuid;

use super::{Case, ErrorCode, Expect, Input, compare_fields};
use crate::v2::identity::DeviceCertificate;
use crate::v2::log::checkpoint::{self, CheckpointSection, CheckpointState, StreamView};
use crate::v2::log::entry::{self, ChainId, EntryRef, LogEntry, OperationPlaintext, Section};
use crate::v2::log::manifest::{self, Closed, ManifestSection};
use crate::v2::log::pins::Pins;
use crate::v2::log::rebase;
use crate::v2::log::rights;
use crate::v2::log::state::{BaseView, StateSize, carry_op_id, compute_state};
use crate::v2::log::transition::{
    self, CertificateLookup, EntryLookup, Profile, TransitionContext,
};
use crate::v2::sig::PublicKey;

fn hex_of(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn uuid_of(id: &Uuid) -> Value {
    hex_of(id.as_bytes())
}

fn entry_ref_json(r: &EntryRef) -> Value {
    hex_of(&r.encode())
}

fn closed_json(c: &Closed) -> Value {
    json!({
        "device_id": uuid_of(&c.chain.device_id),
        "chain_segment": c.chain.chain_segment,
        "position": c.position,
        "entry_hash": hex_of(&c.entry_hash),
        "fork": c.fork.map(|f| json!({
            "fork_position": f.fork_position,
            "hash_a": hex_of(&f.hash_a),
            "hash_b": hex_of(&f.hash_b),
        })),
    })
}

fn manifest_json(m: &ManifestSection) -> Value {
    json!({
        "manifest_seq": m.manifest_seq,
        "prev_manifest_hash": hex_of(&m.prev_manifest_hash),
        "key_epoch": m.key_epoch,
        "epoch_key_commitment": hex_of(&m.epoch_key_commitment),
        "module_id": m.module_id,
        "members": m.members.iter().map(|member| json!({
            "account_identity_hash": hex_of(&member.account_identity_hash),
            "identity_generation": member.identity_generation,
            "sources": member.sources.iter().map(|s| json!({
                "kind": s.kind as u8,
                "role": s.role as u8,
                "category_space_id": s.category_space_id.as_ref().map(uuid_of),
            })).collect::<Vec<_>>(),
            "devices": member.devices.iter().map(|d| json!({
                "device_id": uuid_of(&d.device_id),
                "chain_segment": d.chain_segment,
                "device_certificate_hash": hex_of(&d.device_certificate_hash),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "closed_chains": m.closed_chains.iter().map(closed_json).collect::<Vec<_>>(),
    })
}

/// Every field of a parsed entry, as the vector file spells it.
pub fn log_entry_json(e: &LogEntry) -> Value {
    let section = match &e.section {
        Section::Ordinary(s) => json!({
            "ordinary": {
                "stream_id": uuid_of(&s.stream_id),
                "parents": s.parents.iter().map(|p| {
                    let mut bytes = p.device_id.as_bytes().to_vec();
                    bytes.extend_from_slice(p.op_id.as_bytes());
                    hex_of(&bytes)
                }).collect::<Vec<_>>(),
                "aead_suite": s.aead_suite,
                "nonce": hex_of(&s.nonce),
                "ciphertext_len": s.ciphertext_len,
                "ciphertext_sha256": hex_of(&s.ciphertext_sha256),
            }
        }),
        Section::GenerationClose => json!({ "generation_close": {} }),
        Section::Manifest(m) => json!({ "manifest": manifest_json(m) }),
        Section::Checkpoint(c) => json!({
            "checkpoint": {
                "checkpoint_seq": c.checkpoint_seq,
                "prev_checkpoint_hash": hex_of(&c.prev_checkpoint_hash),
                "frontier": c.frontier.iter().map(entry_ref_json).collect::<Vec<_>>(),
                "replaces_prefix": c.replaces_prefix,
                "state_len": c.state_len,
                "state_sha256": hex_of(&c.state_sha256),
            }
        }),
        Section::ChainSeal(close) => json!({ "chain_seal": entry_ref_json(close) }),
        Section::UnknownControl(rest) => json!({ "unknown_control": hex_of(rest) }),
    };
    json!({
        "content_kind": e.content_kind,
        "space_id": uuid_of(&e.space_id),
        "log_generation": e.log_generation,
        "device_id": uuid_of(&e.chain.device_id),
        "chain_segment": e.chain.chain_segment,
        "position": e.position,
        "prev_entry_hash": hex_of(&e.prev_entry_hash),
        "device_certificate_hash": hex_of(&e.device_certificate_hash),
        "op_id": uuid_of(&e.op_id),
        "key_epoch": e.key_epoch,
        "manifest_hash": hex_of(&e.manifest_hash),
        "checkpoint_ref": e.checkpoint_ref.as_ref().map(|h| hex_of(h)),
        "seen_heads": e.seen_heads.iter().map(entry_ref_json).collect::<Vec<_>>(),
        "section": section,
        "ext": hex_of(&e.ext.encode()),
    })
}

pub fn log_state_json(state: &CheckpointState) -> Value {
    Value::Array(
        state
            .streams
            .iter()
            .map(|s| match &s.view {
                StreamView::Graph { branches, snapshot } => json!({
                    "stream_id": uuid_of(&s.stream_id),
                    "branches": branches.iter().map(|b| json!({
                        "device_id": uuid_of(&b.op.device_id),
                        "op_id": uuid_of(&b.op.op_id),
                        "entry": entry_ref_json(&b.entry),
                    })).collect::<Vec<_>>(),
                    "snapshot": snapshot.as_ref().map(entry_ref_json),
                }),
                StreamView::VersionVector { heads } => json!({
                    "stream_id": uuid_of(&s.stream_id),
                    "heads": heads.iter().map(entry_ref_json).collect::<Vec<_>>(),
                }),
            })
            .collect(),
    )
}

/// Every field of parsed pins, as `pins.json` spells it.
pub fn pins_json(p: &Pins) -> Value {
    json!({
        "space_id": uuid_of(&p.space_id),
        "log_generation": p.log_generation,
        "anchor": hex_of(&p.anchor),
        "genesis_source": p.genesis_source as u8,
        "trusted_genesis": hex_of(&p.trusted_genesis),
        "manifests": p.manifests.iter().map(|(seq, hash)| json!({
            "manifest_seq": seq,
            "manifest_hash": hex_of(hash),
        })).collect::<Vec<_>>(),
        "acknowledged": p.acknowledged.iter().map(|h| hex_of(h)).collect::<Vec<_>>(),
        "chain_heads": p.chain_heads.iter().map(entry_ref_json).collect::<Vec<_>>(),
        "checkpoint": p.checkpoint.map(|(seq, hash)| json!({
            "checkpoint_seq": seq,
            "checkpoint_hash": hex_of(&hash),
        })),
        "generation_close": p.generation_close.map(|(hash, finality)| json!({
            "entry_hash": hex_of(&hash),
            "finality": finality as u8,
        })),
        "ext": hex_of(&p.ext.encode()),
    })
}

fn uuid_input(input: &Input<'_>, name: &str) -> Result<Uuid, ErrorCode> {
    let bytes: [u8; 16] = input
        .hex(name)?
        .try_into()
        .map_err(|_| ErrorCode::VectorFileMalformed)?;
    Ok(Uuid::from_bytes(bytes))
}

fn u64_input(input: &Input<'_>, name: &str) -> Result<u64, ErrorCode> {
    input
        .0
        .get(name)
        .and_then(Value::as_u64)
        .ok_or(ErrorCode::VectorFileMalformed)
}

/// The fields a check gives, or the code it refuses with.
type Checked = Result<Vec<(&'static str, Value)>, ErrorCode>;

/// The entries and certificates a case names, by hash.
#[derive(Default)]
struct Known {
    entries: Vec<(EntryRef, LogEntry)>,
    certificates: Vec<([u8; 32], DeviceCertificate)>,
}

impl EntryLookup for Known {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.entries
            .iter()
            .find(|(r, _)| r.chain == *chain && r.position == position)
            .map(|(_, e)| e)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.entries
            .iter()
            .find(|(r, _)| r.entry_hash == *hash)
            .map(|(_, e)| e)
    }
}

impl rights::ManifestHistory for Known {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.entries
            .iter()
            .find(|(r, _)| r.entry_hash == *manifest_hash)
            .and_then(|(_, e)| manifest_of(e).ok())
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.entries
            .iter()
            .filter_map(|(_, e)| manifest_of(e).ok())
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.entries
            .iter()
            .filter_map(|(_, e)| manifest_of(e).ok())
            .any(|m| rights::carries_below(m, closed, seq))
    }
}

impl CertificateLookup for Known {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.certificates
            .iter()
            .find(|(h, _)| h == hash)
            .map(|(_, c)| c)
    }
}

/// The entry body under `name`, with its reference.
fn entry_input(input: &Input<'_>, name: &str) -> Result<(EntryRef, LogEntry), ErrorCode> {
    entry_of(&input.hex(name)?)
}

fn entry_of(body: &[u8]) -> Result<(EntryRef, LogEntry), ErrorCode> {
    let e = LogEntry::parse(body).map_err(|_| ErrorCode::VectorFileMalformed)?;
    Ok((e.entry_ref(entry::entry_hash(body)), e))
}

/// The hex bodies listed under `name`, absent as an empty list.
fn bodies(input: &Input<'_>, name: &str) -> Result<Vec<Vec<u8>>, ErrorCode> {
    let Some(list) = input.0.get(name) else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or(ErrorCode::VectorFileMalformed)?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(|h| hex::decode(h).ok())
                .ok_or(ErrorCode::VectorFileMalformed)
        })
        .collect()
}

fn known(input: &Input<'_>) -> Result<Known, ErrorCode> {
    let mut known = Known::default();
    for body in bodies(input, "entries")? {
        known.entries.push(entry_of(&body)?);
    }
    for body in bodies(input, "certificates")? {
        let c = DeviceCertificate::decode(&body).map_err(|_| ErrorCode::VectorFileMalformed)?;
        known.certificates.push((c.hash(), c));
    }
    Ok(known)
}

fn manifest_of(e: &LogEntry) -> Result<&ManifestSection, ErrorCode> {
    match &e.section {
        Section::Manifest(m) => Ok(m),
        _ => Err(ErrorCode::VectorFileMalformed),
    }
}

fn checkpoint_of(e: &LogEntry) -> Result<&CheckpointSection, ErrorCode> {
    match &e.section {
        Section::Checkpoint(c) => Ok(c),
        _ => Err(ErrorCode::VectorFileMalformed),
    }
}

/// `check_transition` in the cloud profile, from the manifest entry `prev` to
/// the manifest entry `entry`; `server_heads`, when present, lists the
/// entries at the server's heads.
fn transition_case(input: &Input<'_>) -> Result<Checked, ErrorCode> {
    let (_, prev) = entry_input(input, "prev")?;
    let (_, e) = entry_input(input, "entry")?;
    let known = known(input)?;
    let heads: Option<Vec<EntryRef>> = match input.0.get("server_heads") {
        None => None,
        Some(_) => Some(
            bodies(input, "server_heads")?
                .iter()
                .map(|b| entry_of(b).map(|(r, _)| r))
                .collect::<Result<_, _>>()?,
        ),
    };
    let ctx = TransitionContext {
        profile: Profile::Cloud,
        space_id: e.space_id,
        log_generation: e.log_generation,
        certificates: &known,
        entries: &known,
        accepted_frontiers: &[],
        history_positions: &[],
        signer_seen: &[],
        server_heads: heads.as_deref(),
        inherited: &[],
        device_accounts: &[],
        last_certificates: &[],
        prev_passed: false,
    };
    let next = manifest_of(&e)?;
    Ok(
        transition::check_transition(manifest_of(&prev)?, &e, next, &ctx).map(|()| {
            vec![(
                "recipients",
                Value::from(transition::recipients(next) as u64),
            )]
        }),
    )
}

/// The state over the listed entries, and the size `StateSize` keeps for it.
/// With `base` (`anchor`, `state`, `owners`: the devices whose entries an
/// owner signed), the state of a generation after the first.
fn state_case(input: &Input<'_>) -> Result<Vec<(&'static str, Value)>, ErrorCode> {
    let known = known(input)?;
    let base = match input.0.get("base") {
        None => None,
        Some(Value::Object(b)) => {
            let b = Input(b);
            let state = CheckpointState::parse(&b.hex("state")?)?;
            let mut owners = Vec::new();
            for hex in bodies(&b, "owners")? {
                let bytes: [u8; 16] = hex.try_into().map_err(|_| ErrorCode::VectorFileMalformed)?;
                owners.push(Uuid::from_bytes(bytes));
            }
            Some((b.hex32("anchor")?, state, owners))
        }
        Some(_) => return Err(ErrorCode::VectorFileMalformed),
    };
    let owner = |e: &LogEntry| {
        base.as_ref()
            .is_some_and(|(_, _, owners)| owners.contains(&e.chain.device_id))
    };
    let view = base.as_ref().map(|(anchor, state, _)| BaseView {
        anchor,
        state,
        owner_signed: &owner,
    });
    let mut size = match &base {
        Some((anchor, state, _)) => StateSize::with_base(*anchor, state),
        None => StateSize::default(),
    };
    for (r, e) in &known.entries {
        size.add(*r, e, owner(e));
    }
    let set: Vec<(EntryRef, &LogEntry)> = known.entries.iter().map(|(r, e)| (*r, e)).collect();
    let state = compute_state(&set, view.as_ref());
    let bytes = state.encode()?;
    Ok(vec![
        ("streams", log_state_json(&state)),
        ("state_len", Value::from(bytes.len() as u64)),
        ("state_size", Value::from(size.total())),
        ("state_sha256", hex_of(&crate::v2::kdf::sha256(&bytes))),
    ])
}

/// `check_checkpoint` of the checkpoint entry `entry`, after the checkpoint
/// entry `prev` when present (whose set is the one `checkpoint_set` gives
/// over its frontier). The manifests are the manifest entries listed.
fn checkpoint_case(input: &Input<'_>) -> Result<Checked, ErrorCode> {
    let (_, e) = entry_input(input, "entry")?;
    let known = known(input)?;
    let prev = match input.0.get("prev") {
        None => None,
        Some(_) => Some(entry_input(input, "prev")?),
    };
    let prev_set = match &prev {
        None => Vec::new(),
        Some((_, p)) => match rights::checkpoint_set(&[], &checkpoint_of(p)?.frontier, &known) {
            Ok(set) => set,
            Err(code) => return Ok(Err(code)),
        },
    };
    let prev = match &prev {
        None => None,
        Some((r, p)) => Some(rights::PrevCheckpoint {
            entry_hash: r.entry_hash,
            section: checkpoint_of(p)?,
            set: &prev_set,
        }),
    };
    Ok(
        rights::check_checkpoint(&e, checkpoint_of(&e)?, prev, &known, &known, None)
            .map(|set| vec![("set_len", Value::from(set.len() as u64))]),
    )
}

/// `rebase_manifest` of the manifest entry `lost` after the manifest entry
/// `lost_prev`, on top of the manifest entry `tip` (by its hash), with the
/// closures of the manifest entries `accumulated` in their order: the bytes
/// of the section, or null when nothing is carried.
fn rebase_case(input: &Input<'_>) -> Result<Vec<(&'static str, Value)>, ErrorCode> {
    let (_, lost_prev) = entry_input(input, "lost_prev")?;
    let (_, lost) = entry_input(input, "lost")?;
    let (tip_ref, tip) = entry_input(input, "tip")?;
    let mut accumulated = Vec::new();
    for body in bodies(input, "accumulated")? {
        let (_, e) = entry_of(&body)?;
        accumulated.extend(manifest_of(&e)?.closed_chains.iter().copied());
    }
    let section = rebase::rebase_manifest(
        manifest_of(&lost_prev)?,
        manifest_of(&lost)?,
        &tip_ref.entry_hash,
        manifest_of(&tip)?,
        &accumulated,
    );
    Ok(vec![(
        "section",
        match section {
            Some(s) => hex_of(&s.encode()?),
            None => Value::Null,
        },
    )])
}

/// One case of `log-entry.json`.
pub(super) fn log_entry_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let input = &case.input;
    let fields = |result: Result<Vec<(&str, Value)>, ErrorCode>| match (&case.expect, result) {
        (Expect::Ok(expect), Ok(actual)) => compare_fields(expect, &actual),
        (Expect::Ok(_), Err(_)) => Ok(false),
        (Expect::Error(code), result) => Ok(result.err() == Some(*code)),
    };
    let parsed = |e: LogEntry, body: &[u8]| {
        vec![
            ("entry", log_entry_json(&e)),
            ("entry_hash", hex_of(&entry::entry_hash(body))),
            (
                "aad",
                entry::entry_aad(&e).map_or(Value::Null, |a| hex_of(&a)),
            ),
        ]
    };
    match input.str("fn")? {
        "parse_entry" => {
            let body = input.hex("body")?;
            fields(LogEntry::parse(&body).map(|e| parsed(e, &body)))
        }
        "verify_entry" => {
            let body = input.hex("body")?;
            let key = PublicKey::from_bytes(&input.hex("public_key")?)
                .map_err(|_| ErrorCode::VectorFileMalformed)?;
            fields(
                entry::verify_entry(&key, &body, &input.hex("signature")?)
                    .map(|e| parsed(e, &body)),
            )
        }
        "chain_genesis" => {
            let chain = ChainId {
                device_id: uuid_input(input, "device_id")?,
                chain_segment: u64_input(input, "chain_segment")?,
            };
            let hash = entry::chain_genesis(
                &uuid_input(input, "space_id")?,
                input.counter("log_generation")?,
                &chain,
            );
            fields(Ok(vec![("hash", hex_of(&hash))]))
        }
        "manifest_genesis" => {
            let hash = manifest::manifest_genesis(
                &uuid_input(input, "space_id")?,
                input.counter("log_generation")?,
                &input.hex32("anchor")?,
            );
            fields(Ok(vec![("hash", hex_of(&hash))]))
        }
        "checkpoint_genesis" => {
            let hash = checkpoint::checkpoint_genesis(
                &uuid_input(input, "space_id")?,
                input.counter("log_generation")?,
            );
            fields(Ok(vec![("hash", hex_of(&hash))]))
        }
        "carry_op_id" => {
            let id = carry_op_id(&input.hex32("anchor")?, &uuid_input(input, "stream_id")?);
            fields(Ok(vec![("op_id", uuid_of(&id))]))
        }
        "derived_stream_id" => {
            let inputs = input.hex("inputs")?;
            let (base_secret, rest) = inputs
                .split_first_chunk()
                .ok_or(ErrorCode::VectorFileMalformed)?;
            let id = entry::derived_stream_id(
                &uuid_input(input, "space_id")?,
                input.str("schema_id")?,
                base_secret,
                rest,
            );
            fields(Ok(vec![("stream_id", uuid_of(&id))]))
        }
        "parse_state" => {
            let bytes = input.hex("state")?;
            fields(CheckpointState::parse(&bytes).map(|state| {
                vec![
                    ("streams", log_state_json(&state)),
                    ("state_len", Value::from(bytes.len() as u64)),
                    ("state_sha256", hex_of(&crate::v2::kdf::sha256(&bytes))),
                ]
            }))
        }
        "parse_plaintext" => {
            let bytes = input.hex("plaintext")?;
            let module = input.str("module_id")?;
            fields(OperationPlaintext::parse(&bytes).map(|p| {
                vec![
                    ("schema_id", Value::String(p.schema_id.clone())),
                    ("schema_version", Value::from(p.schema_version)),
                    ("payload", hex_of(&p.payload)),
                    (
                        "in_module",
                        Value::Bool(entry::is_schema_id(p.schema_id.as_bytes(), module)),
                    ),
                ]
            }))
        }
        "check_transition" => fields(transition_case(input)?),
        "compute_state" => fields(Ok(state_case(input)?)),
        "check_checkpoint" => fields(checkpoint_case(input)?),
        "rebase_manifest" => fields(rebase_case(input)),
        _ => Err(ErrorCode::VectorFileMalformed),
    }
}

/// One case of `pins.json`: the parse of the bytes, or their check on load.
pub(super) fn pins_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let input = &case.input;
    let bytes = input.hex("bytes")?;
    match input.str("operation")? {
        "parse_pins" => Ok(match (&case.expect, Pins::parse(&bytes)) {
            (Expect::Ok(expect), Ok(pins)) => {
                compare_fields(expect, &[("pins", pins_json(&pins))])?
            }
            (Expect::Ok(_), Err(_)) => false,
            (Expect::Error(code), result) => result.err() == Some(*code),
        }),
        "check_pins" => {
            let profile = match input.str("profile")? {
                "cloud" => Profile::Cloud,
                "own_store" => Profile::OwnStore,
                _ => return Err(ErrorCode::VectorFileMalformed),
            };
            let space_id = uuid_input(input, "space_id")?;
            let log_generation = input.counter("log_generation")?;
            let anchor = input.hex32("anchor")?;
            let result = Pins::parse(&bytes)
                .and_then(|pins| pins.check_for(profile, &space_id, log_generation, &anchor));
            super::outcome(&case.expect, result)
        }
        _ => Err(ErrorCode::VectorFileMalformed),
    }
}
