//! The cases of log-scenarios.json and keys-scenarios.json: each scenario
//! twice, as `<name>/client` (a `SpaceView` takes the steps) and
//! `<name>/server` (a `ServerSpace` takes them, only with the `log-server`
//! feature).

use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{Case, ErrorCode, Expect, Input, fields_or_code, package_kind};
use crate::v2::identity::DeviceCertificate;
use crate::v2::kem::KemSecretKey;
use crate::v2::key_package::{self, KEY_PACKAGE_BYTES, PackageFor, Recipient};
use crate::v2::log::base::GenerationBase;
use crate::v2::log::client::{
    ALARM_CANDIDATE_LOST, ALARM_CLOSURE_LOST, ALARM_LATE_MANIFEST, Changes, EntryOutcome,
    OwnIdentity, Pins, SpaceHealth, SpaceView, WriteGate,
};
use crate::v2::log::entry::{self, EntryRef, LogEntry};
use crate::v2::log::p08::{
    Attempt, LostReply, attempt_to_resend, needs_repack, resolve_lost_batch, resolve_lost_reply,
};
#[cfg(feature = "log-server")]
use crate::v2::log::server::{AcceptedPackages, ServerSpace};
use crate::v2::log::transition::{CertificateLookup, Profile};

const MALFORMED: ErrorCode = ErrorCode::VectorFileMalformed;

fn hex_of(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn hex_field(map: &Map<String, Value>, name: &str) -> Result<Vec<u8>, ErrorCode> {
    map.get(name)
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h).ok())
        .ok_or(MALFORMED)
}

fn hex32(map: &Map<String, Value>, name: &str) -> Result<[u8; 32], ErrorCode> {
    hex_field(map, name)?.try_into().map_err(|_| MALFORMED)
}

fn uuid_field(map: &Map<String, Value>, name: &str) -> Result<Uuid, ErrorCode> {
    map.get(name)
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(MALFORMED)
}

/// The name of an outcome in the files.
pub fn outcome_name(outcome: EntryOutcome) -> String {
    match outcome {
        EntryOutcome::Applied => "applied".into(),
        EntryOutcome::Rejected(code) => format!("rejected:{}", code.as_str()),
        EntryOutcome::Waiting => "waiting".into(),
        EntryOutcome::BlockedCausalHistory => "blocked_causal_history".into(),
        EntryOutcome::ReturnedToQueue => "returned_to_queue".into(),
        EntryOutcome::Discarded => "discarded".into(),
    }
}

/// The name of a health in the files.
pub fn health_name(health: SpaceHealth) -> String {
    match health {
        SpaceHealth::Ok => "ok".into(),
        SpaceHealth::IntegrityError(code) => format!("integrity_error:{}", code.as_str()),
        SpaceHealth::Withheld => "withheld".into(),
        SpaceHealth::StoppedUntilUpdate => "stopped_until_update".into(),
        SpaceHealth::Syncing => "syncing".into(),
        SpaceHealth::GenesisUntrusted => "genesis_untrusted".into(),
    }
}

/// The name of a write gate in the files.
fn write_name(gate: WriteGate) -> &'static str {
    match gate {
        WriteGate::Open => "open",
        WriteGate::GenesisUntrusted => "genesis_untrusted",
        WriteGate::ManifestPending => "manifest_pending",
        WriteGate::SpaceStopped => "space_stopped",
        WriteGate::Alarm => "alarm",
        WriteGate::OwnSegmentClosed => "own_segment_closed",
        WriteGate::PinsFull => "pins_full",
    }
}

fn entry_ref_value(r: &EntryRef) -> Value {
    hex_of(&r.encode())
}

#[derive(Default)]
struct Certificates(Vec<([u8; 32], DeviceCertificate)>);

impl CertificateLookup for Certificates {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.iter().find(|(h, _)| h == hash).map(|(_, c)| c)
    }
}

/// An entry of a request to the server.
#[cfg_attr(not(feature = "log-server"), allow(dead_code))]
struct Sent {
    body: Vec<u8>,
    signature: Vec<u8>,
    /// Steps of one `batch`, one after another, are one request.
    batch: Option<u64>,
    /// The packages the step adds to the request, by recipient and filler.
    /// Not named: one for each recipient of the epoch the entry opens.
    packages: Option<Vec<(PackageFor, u8)>>,
}

enum Step {
    Entry(Sent),
    Evidence {
        body: Vec<u8>,
        signature: Vec<u8>,
    },
    ReachedServerHead,
    /// «It is my device, continue» (2b).
    Continue,
    /// The genesis of generation `g + 1`, given to the view of `g`; the
    /// server takes it with the checkpoint and the close of its batch.
    NextGenesis(Sent),
    /// The device `issuer` gives packages of this generation outside a
    /// rotation: the server takes them, and the view of that very device is
    /// asked whether it may.
    Grant {
        issuer: Uuid,
        packages: Vec<([u8; 32], PackageFor, Vec<u8>)>,
    },
}

/// The packages of a grant as the core takes them.
fn borrowed(packages: &[([u8; 32], PackageFor, Vec<u8>)]) -> Vec<([u8; 32], PackageFor, &[u8])> {
    let packages = packages.iter();
    packages.map(|(e, to, p)| (*e, *to, &p[..])).collect()
}

/// The input of one scenario.
struct Scenario {
    profile: Profile,
    space_id: Uuid,
    log_generation: u32,
    anchor: [u8; 32],
    base: Option<GenerationBase>,
    own: Option<OwnIdentity>,
    pins: Option<Pins>,
    /// The own store's limit of candidates, below `PINS_MANIFEST_MAX`.
    candidate_limit: Option<usize>,
    #[cfg_attr(not(feature = "log-server"), allow(dead_code))]
    state_limit: Option<u64>,
    certificates: Certificates,
    #[cfg_attr(not(feature = "log-server"), allow(dead_code))]
    ciphertexts: Vec<([u8; 32], u64)>,
    steps: Vec<Step>,
}

fn signed(map: &Map<String, Value>) -> Result<(Vec<u8>, Vec<u8>), ErrorCode> {
    Ok((hex_field(map, "body")?, hex_field(map, "signature")?))
}

/// The entry `name` of a step.
fn sent(step: &Map<String, Value>, name: &str) -> Result<Sent, ErrorCode> {
    let (body, signature) = signed(step.get(name).and_then(Value::as_object).ok_or(MALFORMED)?)?;
    let packages = match step.get("packages") {
        None => None,
        Some(list) => {
            let list = list.as_array().ok_or(MALFORMED)?;
            Some(list.iter().map(package).collect::<Result<_, _>>()?)
        }
    };
    let batch = step.get("batch").map(|b| b.as_u64().ok_or(MALFORMED));
    Ok(Sent {
        body,
        signature,
        batch: batch.transpose()?,
        packages,
    })
}

/// `{device | recovery: hex, fill}`.
fn package(value: &Value) -> Result<(PackageFor, u8), ErrorCode> {
    let map = value.as_object().ok_or(MALFORMED)?;
    match map.len() {
        2 => Ok((recipient_of(map)?, fill_of(map)?)),
        _ => Err(MALFORMED),
    }
}

/// `{epoch, device | recovery: hex, fill}`, the epoch by the manifest that
/// opened it; `bytes` in place of `fill` for a package of a wrong form.
fn granted(value: &Value) -> Result<([u8; 32], PackageFor, Vec<u8>), ErrorCode> {
    let map = value.as_object().ok_or(MALFORMED)?;
    let bytes = match map.contains_key("bytes") {
        true => hex_field(map, "bytes")?,
        false => filler(fill_of(map)?),
    };
    match map.len() {
        3 => Ok((hex32(map, "epoch")?, recipient_of(map)?, bytes)),
        _ => Err(MALFORMED),
    }
}

fn recipient_of(map: &Map<String, Value>) -> Result<PackageFor, ErrorCode> {
    Ok(match map.contains_key("device") {
        true => PackageFor::Device(hex32(map, "device")?),
        false => PackageFor::Recovery(hex32(map, "recovery")?),
    })
}

fn fill_of(map: &Map<String, Value>) -> Result<u8, ErrorCode> {
    let fill = map.get("fill").and_then(Value::as_u64);
    fill.and_then(|f| u8::try_from(f).ok()).ok_or(MALFORMED)
}

/// A package of the right form filled with `fill`; neither the server nor the
/// device that gives it opens one.
fn filler(fill: u8) -> Vec<u8> {
    let mut package = vec![fill; KEY_PACKAGE_BYTES];
    package[..3].copy_from_slice(&[0x02, 0x00, 0x01]);
    package
}

/// The base of the generation (2b «База поколения»), checked by its hashes:
/// a base that does not check is a malformed scenario.
fn base(
    map: &Map<String, Value>,
    anchor: &[u8; 32],
    certificates: &Certificates,
) -> Result<GenerationBase, ErrorCode> {
    let pair = |name: &str| signed(map.get(name).and_then(Value::as_object).ok_or(MALFORMED)?);
    let (close, point) = (pair("close")?, pair("point")?);
    let manifests = map
        .get("point_manifests")
        .and_then(Value::as_array)
        .ok_or(MALFORMED)?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(|h| hex::decode(h).ok())
                .ok_or(MALFORMED)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let manifests: Vec<&[u8]> = manifests.iter().map(Vec::as_slice).collect();
    let previous_pins = match map.get("previous_pins") {
        None | Some(Value::Null) => None,
        Some(_) => Some(Pins::parse(&hex_field(map, "previous_pins")?).map_err(|_| MALFORMED)?),
    };
    GenerationBase::verify(
        anchor,
        (&close.0, &close.1),
        (&point.0, &point.1),
        &hex_field(map, "state")?,
        &manifests,
        previous_pins.as_ref(),
        certificates,
    )
    .map_err(|_| MALFORMED)
}

fn scenario(input: &Map<String, Value>) -> Result<Scenario, ErrorCode> {
    let profile = match input.get("profile").and_then(Value::as_str) {
        Some("cloud") => Profile::Cloud,
        Some("own_store") => Profile::OwnStore,
        _ => return Err(MALFORMED),
    };
    let mut certificates = Certificates::default();
    for v in input
        .get("certificates")
        .and_then(Value::as_array)
        .ok_or(MALFORMED)?
    {
        let bytes = v
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .ok_or(MALFORMED)?;
        let c = DeviceCertificate::decode(&bytes).map_err(|_| MALFORMED)?;
        certificates.0.push((c.hash(), c));
    }
    let mut ciphertexts = Vec::new();
    for v in input
        .get("ciphertexts")
        .and_then(Value::as_array)
        .ok_or(MALFORMED)?
    {
        let map = v.as_object().ok_or(MALFORMED)?;
        ciphertexts.push((
            hex32(map, "sha256")?,
            map.get("len").and_then(Value::as_u64).ok_or(MALFORMED)?,
        ));
    }
    let mut steps = Vec::new();
    for v in input
        .get("steps")
        .and_then(Value::as_array)
        .ok_or(MALFORMED)?
    {
        let map = v.as_object().ok_or(MALFORMED)?;
        let step = if map.contains_key("entry") {
            Step::Entry(sent(map, "entry")?)
        } else if map.contains_key("next_genesis") {
            Step::NextGenesis(sent(map, "next_genesis")?)
        } else if let Some(e) = map.get("evidence") {
            let (body, signature) = signed(e.as_object().ok_or(MALFORMED)?)?;
            Step::Evidence { body, signature }
        } else if let Some(list) = map.get("grant") {
            let list = list.as_array().ok_or(MALFORMED)?;
            Step::Grant {
                issuer: uuid_field(map, "issuer")?,
                packages: list.iter().map(granted).collect::<Result<_, _>>()?,
            }
        } else if map.get("event").and_then(Value::as_str) == Some("reached_server_head") {
            Step::ReachedServerHead
        } else if map.get("event").and_then(Value::as_str) == Some("continue") {
            Step::Continue
        } else {
            return Err(MALFORMED);
        };
        steps.push(step);
    }
    Ok(Scenario {
        profile,
        space_id: uuid_field(input, "space_id")?,
        log_generation: input
            .get("log_generation")
            .and_then(Value::as_u64)
            .and_then(|g| u32::try_from(g).ok())
            .filter(|g| *g != 0)
            .ok_or(MALFORMED)?,
        anchor: hex32(input, "anchor")?,
        base: match input.get("base") {
            None | Some(Value::Null) => None,
            Some(b) => Some(base(
                b.as_object().ok_or(MALFORMED)?,
                &hex32(input, "anchor")?,
                &certificates,
            )?),
        },
        // The own device and its account come together.
        own: match (input.get("own_device"), input.get("own_account")) {
            (None | Some(Value::Null), None | Some(Value::Null)) => None,
            (Some(_), Some(_)) => Some(OwnIdentity {
                device_id: uuid_field(input, "own_device")?,
                account_identity_hash: hex32(input, "own_account")?,
            }),
            _ => return Err(MALFORMED),
        },
        pins: match input.get("pins") {
            None | Some(Value::Null) => None,
            Some(_) => Some(Pins::parse(&hex_field(input, "pins")?).map_err(|_| MALFORMED)?),
        },
        candidate_limit: match input.get("candidate_limit") {
            None => None,
            Some(l) => Some(
                l.as_u64()
                    .and_then(|l| usize::try_from(l).ok())
                    .ok_or(MALFORMED)?,
            ),
        },
        state_limit: match input.get("state_limit") {
            None => None,
            Some(l) => Some(l.as_u64().ok_or(MALFORMED)?),
        },
        certificates,
        ciphertexts,
        steps,
    })
}

/// The view of the scenario `s`, with nothing given yet.
fn client_view(s: &Scenario) -> Result<SpaceView, ErrorCode> {
    let mut view = SpaceView::new(
        s.profile,
        s.space_id,
        s.log_generation,
        s.anchor,
        s.base.clone(),
        s.own,
        s.pins.clone(),
    )
    .map_err(|_| MALFORMED)?;
    if let Some(limit) = s.candidate_limit {
        view.limit_candidates(limit);
    }
    Ok(view)
}

/// The entry of a step.
fn entry_ref_of(body: &[u8]) -> Result<EntryRef, ErrorCode> {
    let e = LogEntry::parse(body).map_err(|_| MALFORMED)?;
    Ok(e.entry_ref(entry::entry_hash(body)))
}

/// Gives `view`, the one of the scenario `s`, one step; what it did.
fn client_step(view: &mut SpaceView, step: &Step, s: &Scenario) -> Result<Value, ErrorCode> {
    let certificates = &s.certificates;
    Ok(match step {
        Step::Entry(e) => {
            view.ingest(&e.body, &e.signature, certificates)
                .map_err(|_| MALFORMED)?;
            let outcome = view.outcome(&entry_ref_of(&e.body)?).ok_or(MALFORMED)?;
            Value::String(outcome_name(outcome))
        }
        Step::Evidence { body, signature } => {
            view.ingest_evidence(body, signature, certificates)
                .map_err(|_| MALFORMED)?;
            Value::Null
        }
        Step::ReachedServerHead => {
            view.reached_server_head();
            Value::Null
        }
        Step::NextGenesis(e) => match view.ingest_next_genesis(&e.body, &e.signature, certificates)
        {
            Ok(()) => Value::Null,
            Err(code) => Value::String(code.as_str().into()),
        },
        // Refused when not offered: its code.
        Step::Continue => match view.continue_after_alarm() {
            Ok(()) => Value::Null,
            Err(code) => Value::String(code.as_str().into()),
        },
        // Another device's request says nothing to this one.
        Step::Grant { issuer, packages } if s.own.is_some_and(|o| o.device_id == *issuer) => {
            match view.check_grant(&borrowed(packages)) {
                Ok(()) => "allowed".into(),
                Err(code) => code.as_str().into(),
            }
        }
        Step::Grant { .. } => Value::Null,
    })
}

/// Adds `next` to what the changes told so far.
fn add_changes(told: &mut Changes, next: Changes) {
    told.rolled_back.extend(next.rolled_back);
    told.blocked.extend(next.blocked);
    for id in next.reordered_streams {
        if !told.reordered_streams.contains(&id) {
            told.reordered_streams.push(id);
        }
    }
    told.generation_reopened |= next.generation_reopened;
}

/// What `view` tells of `entries` and of the space, and `changes`.
fn client_state(
    view: &SpaceView,
    entries: &[EntryRef],
    changes: &Changes,
) -> Result<Value, ErrorCode> {
    let mut outcomes = Map::new();
    for r in entries {
        let outcome = view.outcome(r).ok_or(MALFORMED)?;
        outcomes.insert(hex::encode(r.entry_hash), outcome_name(outcome).into());
    }
    let mut states = Map::new();
    for (seq, hash) in view.checkpoint_states() {
        states.insert(seq.to_string(), Value::String(hex::encode(hash)));
    }
    let refs = |list: &[EntryRef]| list.iter().map(entry_ref_value).collect::<Vec<_>>();
    let pins = match view.pins() {
        Some(p) => hex_of(&p.encode().map_err(|_| MALFORMED)?),
        None => Value::Null,
    };
    // The conditions by their numbers in 2b: 1, 2, 3.
    let alarm = match view.alarm() {
        None => Value::Null,
        Some(a) => {
            let conditions: Vec<Value> = [
                (ALARM_CANDIDATE_LOST, 1),
                (ALARM_CLOSURE_LOST, 2),
                (ALARM_LATE_MANIFEST, 3),
            ]
            .iter()
            .filter(|(bit, _)| a.conditions & bit != 0)
            .map(|(_, n)| json!(n))
            .collect();
            json!({ "conditions": conditions, "continue": a.can_continue })
        }
    };
    let rebase = match view.rebase_pending() {
        Some(section) => hex_of(&section.encode().map_err(|_| MALFORMED)?),
        None => Value::Null,
    };
    let second_genesis: Vec<Value> = view
        .second_geneses()
        .iter()
        .map(|g| json!({"hash": hex_of(&g.manifest_hash), "own": g.own_account}))
        .collect();
    Ok(json!({
        "outcomes": outcomes,
        "health": health_name(view.health()),
        "changes": {
            "rolled_back": refs(&changes.rolled_back),
            "blocked": refs(&changes.blocked),
            "reordered_streams": changes
                .reordered_streams
                .iter()
                .map(|id| Value::String(id.to_string()))
                .collect::<Vec<_>>(),
            "generation_reopened": changes.generation_reopened,
        },
        "states": states,
        "pins": pins,
        "second_genesis": second_genesis,
        "alarm": alarm,
        "restore": refs(&view.missing_pinned()),
        "write": write_name(view.write_gate()),
        "rebase": rebase,
        "next_genesis": view.next_genesis().map(|h| hex_of(&h)),
        "epochs": view
            .epochs()
            .iter()
            .map(|e| json!({"epoch": e.key_epoch(), "manifest": hex_of(e.manifest_hash())}))
            .collect::<Vec<_>>(),
        "rotation_due": view.rotation_due(),
    }))
}

/// The client's run of the scenario `input` with its steps in `order` (a
/// permutation of their indices): `{after_step, final}`.
pub fn run_client_steps(input: &Map<String, Value>, order: &[usize]) -> Result<Value, ErrorCode> {
    let s = scenario(input)?;
    if order.len() != s.steps.len() {
        return Err(MALFORMED);
    }
    let mut view = client_view(&s)?;
    let mut after = Vec::with_capacity(order.len());
    let mut entries: Vec<EntryRef> = Vec::new();
    // The changes of every step.
    let mut changes = Changes::default();
    for &k in order {
        let step = s.steps.get(k).ok_or(MALFORMED)?;
        after.push(client_step(&mut view, step, &s)?);
        add_changes(&mut changes, view.take_changes());
        if let Step::Entry(e) = step {
            let r = entry_ref_of(&e.body)?;
            if !entries.contains(&r) {
                entries.push(r);
            }
        }
    }
    let last = client_state(&view, &entries, &changes)?;
    Ok(json!({ "after_step": after, "final": last }))
}

/// The client's state (`final` of [`run_client_steps`]) after each of
/// `calls`: steps of `input`, by index. The entries that follow one another
/// in a call are given in one batch, or one by one.
#[cfg(feature = "vectors")]
pub fn run_client_calls(
    input: &Map<String, Value>,
    calls: &[Vec<usize>],
    in_batches: bool,
) -> Result<Vec<Value>, ErrorCode> {
    let s = scenario(input)?;
    let mut view = client_view(&s)?;
    let mut entries: Vec<EntryRef> = Vec::new();
    let mut states = Vec::with_capacity(calls.len());
    for call in calls {
        let mut batch: Vec<(&[u8], &[u8])> = Vec::new();
        for &k in call {
            let step = s.steps.get(k).ok_or(MALFORMED)?;
            if let Step::Entry(e) = step {
                let r = entry_ref_of(&e.body)?;
                if !entries.contains(&r) {
                    entries.push(r);
                }
                if in_batches {
                    batch.push((&e.body, &e.signature));
                    continue;
                }
            }
            view.ingest_batch(&core::mem::take(&mut batch), &s.certificates);
            client_step(&mut view, step, &s)?;
        }
        view.ingest_batch(&batch, &s.certificates);
        let changes = view.take_changes();
        states.push(client_state(&view, &entries, &changes)?);
    }
    Ok(states)
}

#[cfg(feature = "log-server")]
impl Sent {
    fn pair(&self) -> (&[u8], &[u8]) {
        (&self.body, &self.signature)
    }

    /// The packages this entry adds to its request.
    fn packages(&self) -> Vec<(PackageFor, Vec<u8>)> {
        let filled = |(to, fill): (PackageFor, u8)| (to, filler(fill));
        if let Some(named) = &self.packages {
            return named.iter().copied().map(filled).collect();
        }
        let entry = LogEntry::parse(&self.body).ok();
        let opened = entry.as_ref().and_then(LogEntry::opens_epoch);
        let all = opened.into_iter().flat_map(|m| m.recipients());
        all.map(|to| filled((to, 0))).collect()
    }
}

/// What the server's caller stores of the packages it took (2b «Выдача пакетов
/// вне смены ключей»): for each epoch and recipient the first one, and the last
/// one given after it. The recipient gets both, so nobody hides a good package
/// behind a bad one.
#[cfg(feature = "log-server")]
#[derive(Default)]
pub(crate) struct Stored(Vec<Held>);

#[cfg(feature = "log-server")]
struct Held {
    epoch_manifest: [u8; 32],
    to: PackageFor,
    first: Given,
    last: Option<Given>,
}

/// A package and the device that gave it.
#[cfg(feature = "log-server")]
struct Given {
    issuer: Uuid,
    package: Vec<u8>,
}

#[cfg(feature = "log-server")]
impl Stored {
    pub(crate) fn store(&mut self, taken: AcceptedPackages) {
        let AcceptedPackages {
            epoch_manifest,
            issuer,
            packages,
        } = taken;
        for (to, package) in packages {
            let given = Given { issuer, package };
            let mut held = self.0.iter_mut();
            match held.find(|h| h.epoch_manifest == epoch_manifest && h.to == to) {
                Some(held) => held.last = Some(given),
                None => self.0.push(Held {
                    epoch_manifest,
                    to,
                    first: given,
                    last: None,
                }),
            }
        }
    }

    /// The packages for `to` of the epoch that `epoch_manifest` opened.
    #[cfg(test)]
    pub(crate) fn packages(&self, epoch_manifest: &[u8; 32], to: &PackageFor) -> Vec<&[u8]> {
        let mut held = self.0.iter();
        let held = held.find(|h| h.epoch_manifest == *epoch_manifest && h.to == *to);
        let given = held.into_iter().flat_map(Held::given);
        given.map(|g| &g.package[..]).collect()
    }

    /// Every recipient with the fillers of its packages, in the order taken.
    fn value(&self) -> Value {
        self.0.iter().map(Held::value).collect()
    }
}

#[cfg(feature = "log-server")]
impl Held {
    fn given(&self) -> impl Iterator<Item = &Given> {
        [&self.first].into_iter().chain(&self.last)
    }

    fn value(&self) -> Value {
        let (name, hash) = match &self.to {
            PackageFor::Device(hash) => ("device", hash),
            PackageFor::Recovery(hash) => ("recovery", hash),
        };
        // `null` for bytes that are not the filler sent.
        let fill = |g: &Given| {
            g.package
                .get(3)
                .copied()
                .filter(|f| filler(*f) == g.package)
        };
        let mut value = json!({
            "epoch": hex_of(&self.epoch_manifest),
            "issuer": self.first.issuer.to_string(),
            name: hex_of(hash),
            "fills": self.given().map(fill).collect::<Vec<_>>(),
        });
        if let Some(last) = &self.last {
            value["last_issuer"] = last.issuer.to_string().into();
        }
        value
    }
}

/// The server's run of the steps of `input`, in the given order:
/// `after_step`, its answers (`accepted`, a code, or `not_sent`: an event,
/// evidence, the own store, an entry of a request that stopped before it), and
/// `packages`, what its caller holds at the end.
#[cfg(feature = "log-server")]
pub fn run_server_steps(input: &Map<String, Value>) -> Result<Value, ErrorCode> {
    server_steps(input, &|_, _| {})
}

/// `run_server_steps`, with `before` called for the space that takes a request
/// and the bodies it accepted, right before each one.
#[cfg(feature = "log-server")]
fn server_steps(
    input: &Map<String, Value>,
    before: &dyn Fn(&mut ServerSpace, &[Vec<u8>]),
) -> Result<Value, ErrorCode> {
    use crate::v2::log::bounds::CHECKPOINT_STATE_MAX_BYTES;
    use crate::v2::log::server::Closing;

    let s = scenario(input)?;
    let mut answers = vec![Value::String("not_sent".into()); s.steps.len()];
    if s.profile == Profile::OwnStore {
        return Ok(json!({ "after_step": answers, "packages": [] }));
    }
    let answer = |got: Result<(), ErrorCode>| -> Value {
        got.map_or_else(ErrorCode::as_str, |()| "accepted").into()
    };
    let mut stored = Stored::default();
    let mut space = ServerSpace::genesis(
        s.space_id,
        s.log_generation,
        s.anchor,
        s.base.clone(),
        s.state_limit.unwrap_or(CHECKPOINT_STATE_MAX_BYTES),
    )?;
    let ciphertexts = |hash: &[u8; 32]| {
        s.ciphertexts
            .iter()
            .find(|(h, _)| h == hash)
            .map(|(_, len)| *len)
    };
    // The space of the next generation, once a close is taken.
    let mut next: Option<ServerSpace> = None;
    // What each of the two accepted.
    let (mut accepted, mut accepted_next) = (Vec::new(), Vec::new());
    let mut k = 0;
    let mut evidence: Vec<(&[u8], &[u8])> = Vec::new();
    while k < s.steps.len() {
        let batch = match &s.steps[k] {
            Step::Evidence { body, signature } => {
                evidence.push((body, signature));
                k += 1;
                continue;
            }
            Step::ReachedServerHead | Step::Continue => {
                k += 1;
                continue;
            }
            Step::Grant { issuer, packages } => {
                before(&mut space, &accepted);
                let got = space.grant_packages(issuer, &borrowed(packages));
                answers[k] = answer(got.as_ref().map(|_| ()).map_err(|code| *code));
                got.into_iter().flatten().for_each(|p| stored.store(p));
                k += 1;
                continue;
            }
            Step::Entry(e) | Step::NextGenesis(e) => e.batch,
        };
        // The steps of one request: the same batch, one after another.
        let mut end = k + 1;
        while let (Some(_), Some(Step::Entry(e) | Step::NextGenesis(e))) = (batch, s.steps.get(end))
        {
            if e.batch != batch {
                break;
            }
            end += 1;
        }
        let sent: Vec<&Sent> = s.steps[k..end]
            .iter()
            .map(|step| match step {
                Step::Entry(e) | Step::NextGenesis(e) => Ok(e),
                _ => Err(MALFORMED),
            })
            .collect::<Result<_, _>>()?;
        let request: Vec<(&[u8], &[u8])> = sent.iter().map(|e| e.pair()).collect();
        let packages: Vec<_> = sent.iter().flat_map(|e| e.packages()).collect();
        let packages: Vec<_> = packages.iter().map(|(to, p)| (*to, &p[..])).collect();
        let with_genesis = s.steps[k..end]
            .iter()
            .any(|step| matches!(step, Step::NextGenesis(_)));
        let got: Vec<Result<(), ErrorCode>> = match request[..] {
            // The checkpoint, the close and the next genesis: one
            // transaction.
            [point, close, genesis] if with_genesis => {
                if !matches!(s.steps[end - 1], Step::NextGenesis(_)) {
                    return Err(MALFORMED);
                }
                before(&mut space, &accepted);
                let answer = space
                    .close_generation(
                        point,
                        close,
                        genesis,
                        &packages,
                        &s.certificates,
                        &ciphertexts,
                    )
                    .map(|closing| {
                        if let Closing::Opened(space, taken) = closing {
                            next = Some(*space);
                            accepted_next = vec![genesis.0.to_vec()];
                            stored.store(taken);
                        }
                    });
                vec![answer, answer, answer]
            }
            _ if with_genesis => return Err(MALFORMED),
            _ => {
                // An entry of the next generation goes to its space.
                let later = LogEntry::parse(request[0].0)
                    .is_ok_and(|e| e.log_generation != s.log_generation);
                let (target, accepted) = match (&mut next, later) {
                    (Some(n), true) => (n, &mut accepted_next),
                    _ => (&mut space, &mut accepted),
                };
                before(target, accepted);
                let got = target.append(
                    &request,
                    &evidence,
                    &packages,
                    &s.certificates,
                    &ciphertexts,
                );
                for ((body, _), answer) in request.iter().zip(&got.answers) {
                    // The answer to a replay is no new entry.
                    if answer.is_ok() && !accepted.iter().any(|a| a == body) {
                        accepted.push(body.to_vec());
                    }
                }
                got.packages.into_iter().for_each(|p| stored.store(p));
                got.answers.into_iter().map(|a| a.map(|_| ())).collect()
            }
        };
        for (j, got) in got.into_iter().enumerate() {
            answers[k + j] = answer(got);
        }
        evidence.clear();
        k = end;
    }
    Ok(json!({ "after_step": answers, "packages": stored.value() }))
}

/// The attempts of one operation, as bodies.
fn attempts_of(value: &Value) -> Result<Vec<Attempt>, ErrorCode> {
    value
        .as_array()
        .ok_or(MALFORMED)?
        .iter()
        .map(|v| {
            let body = v
                .as_str()
                .and_then(|h| hex::decode(h).ok())
                .ok_or(MALFORMED)?;
            let e = LogEntry::parse(&body).map_err(|_| MALFORMED)?;
            Ok(Attempt {
                entry_hash: entry::entry_hash(&body),
                prev_entry_hash: e.prev_entry_hash,
                position: e.position,
                body,
            })
        })
        .collect()
}

/// A case of epoch-packages.json: a view reads `log` (the input of a
/// scenario), and `recipient` takes the package of the epoch that the entries
/// under `manifest` are in.
pub(super) fn epoch_package_case(case: &Case<'_>) -> Result<bool, ErrorCode> {
    let input = &case.input;
    if input.str("fn")? != "accept" {
        return Err(MALFORMED);
    }
    let object = |name: &str| {
        input
            .0
            .get(name)
            .and_then(Value::as_object)
            .ok_or(MALFORMED)
    };
    let s = scenario(object("log")?)?;
    let mut view = client_view(&s)?;
    for step in &s.steps {
        client_step(&mut view, step, &s)?;
    }
    let epoch = view.epoch_of(&input.hex32("manifest")?).ok_or(MALFORMED)?;
    let to = Input(object("recipient")?);
    let to = Recipient {
        kind: package_kind(&to)?,
        account_identity_hash: to.hex32("account_identity_hash")?,
        identity_generation: to.counter("identity_generation")?,
        key_hash: to.hex32("key_hash")?,
    };
    let sk = KemSecretKey::from_seed(&input.hex32("recipient_seed")?);
    let key = key_package::accept(&epoch, &to, &sk, &input.hex("package")?);
    let told = key.map(|key| {
        vec![
            ("key_epoch", json!(epoch.key_epoch())),
            ("epoch_key", hex_of(&key[..])),
        ]
    });
    fields_or_code(case, told)
}

/// A `/p08` case: what the own chain's head says after a lost reply, and
/// whether the attempt is sent again as it is.
fn p08_case(input: &Map<String, Value>) -> Result<Value, ErrorCode> {
    let lost = input
        .get("lost_reply")
        .and_then(Value::as_object)
        .ok_or(MALFORMED)?;
    let head = match lost.get("head") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| EntryRef::parse(&b).ok())
                .ok_or(MALFORMED)?,
        ),
    };
    let (index, attempts, decision) = match lost.get("batch") {
        None | Some(Value::Null) => {
            let attempts = attempts_of(lost.get("attempts").ok_or(MALFORMED)?)?;
            let decision = resolve_lost_reply(head.as_ref(), &attempts);
            (None, attempts, decision)
        }
        Some(batch) => {
            let batch = batch
                .as_array()
                .ok_or(MALFORMED)?
                .iter()
                .map(attempts_of)
                .collect::<Result<Vec<_>, _>>()?;
            let (index, decision) = resolve_lost_batch(head.as_ref(), &batch);
            let attempts = batch.get(index).cloned().unwrap_or_default();
            (Some(index), attempts, decision)
        }
    };
    let current = lost
        .get("current")
        .and_then(Value::as_object)
        .ok_or(MALFORMED)?;
    let key_epoch = current
        .get("key_epoch")
        .and_then(Value::as_u64)
        .and_then(|e| u32::try_from(e).ok())
        .ok_or(MALFORMED)?;
    let checkpoint_ref = match current.get("checkpoint_ref") {
        None | Some(Value::Null) => None,
        Some(_) => Some(hex32(current, "checkpoint_ref")?),
    };
    let manifest_hash = hex32(current, "manifest_hash")?;
    let repack = match decision {
        LostReply::NotAccepted => match attempt_to_resend(head.as_ref(), &attempts) {
            Some(i) => needs_repack(
                &LogEntry::parse(&attempts[i].body).map_err(|_| MALFORMED)?,
                &manifest_hash,
                key_epoch,
                checkpoint_ref.as_ref(),
            ),
            None => true,
        },
        _ => false,
    };
    let mut got = json!({
        "p08": match decision {
            LostReply::Accepted { attempt } => format!("accepted:{attempt}"),
            LostReply::NotAccepted => "not_accepted".into(),
            LostReply::IntegrityError => "integrity_error".into(),
        },
        "repack": repack,
    });
    if let Some(index) = index {
        got["batch_index"] = json!(index);
    }
    Ok(got)
}

/// One case of log-scenarios.json or keys-scenarios.json.
pub(super) fn log_scenarios_case(case: &Case<'_>) -> Result<Option<bool>, ErrorCode> {
    let Expect::Ok(expect) = case.expect else {
        return Err(MALFORMED);
    };
    let input = case.input.0;
    if case.id.ends_with("/p08") {
        let got = p08_case(input)?;
        return Ok(Some(got.as_object() == Some(expect)));
    }
    if input
        .get("order_sensitive")
        .and_then(Value::as_bool)
        .is_none()
    {
        return Err(MALFORMED);
    }
    if case.id.ends_with("/client") {
        let order: Vec<usize> = (0..input
            .get("steps")
            .and_then(Value::as_array)
            .ok_or(MALFORMED)?
            .len())
            .collect();
        let got = run_client_steps(input, &order)?;
        let got = got.as_object().ok_or(MALFORMED)?;
        if expect.len() != 2 || !expect.contains_key("after_step") || !expect.contains_key("final")
        {
            return Err(MALFORMED);
        }
        return Ok(Some(
            expect.get("after_step") == got.get("after_step")
                && expect.get("final") == got.get("final"),
        ));
    }
    if case.id.ends_with("/server") {
        // A case with packages of its own says what the server holds, too.
        let steps = input.get("steps").and_then(Value::as_array);
        let gives = |step: &Value| ["packages", "grant"].iter().any(|k| step.get(k).is_some());
        let own = steps.is_some_and(|s| s.iter().any(gives));
        if expect.len() != 1 + usize::from(own)
            || !expect.contains_key("after_step")
            || own != expect.contains_key("packages")
        {
            return Err(MALFORMED);
        }
        #[cfg(feature = "log-server")]
        {
            let got = run_server_steps(input)?;
            return Ok(Some(expect.iter().all(|(k, v)| got.get(k) == Some(v))));
        }
        #[cfg(not(feature = "log-server"))]
        {
            scenario(input)?;
            return Ok(None);
        }
    }
    Err(MALFORMED)
}

#[cfg(all(test, feature = "log-server"))]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// The cloud's server cases of both files, from a space that comes back from
    /// its accepted entries before every request.
    #[test]
    fn every_server_case_passes_from_restored_spaces() {
        let files = [
            &include_bytes!("../../vectors/v2/log-scenarios.json")[..],
            &include_bytes!("../../vectors/v2/keys-scenarios.json")[..],
        ];
        for file in files {
            let file: Value = serde_json::from_slice(file).expect("a JSON file");
            let (mut cases, restored) = (0, Cell::new(0));
            for case in file["cases"].as_array().expect("cases") {
                let id = case["id"].as_str().expect("id");
                if !id.ends_with("/server") || case["input"]["profile"] != "cloud" {
                    continue;
                }
                let input = case["input"].as_object().expect("input");
                let got = server_steps(input, &|space, accepted| {
                    // A closed generation stays as it is.
                    if let Some(again) = space.restored(accepted) {
                        *space = again;
                        restored.set(restored.get() + 1);
                    }
                });
                let got = got.expect(id);
                for (name, value) in case["expect"]["ok"].as_object().expect("ok") {
                    assert_eq!(got.get(name), Some(value), "{id}: {name}");
                }
                cases += 1;
            }
            assert!(cases > 0 && restored.get() > cases, "{cases}, {restored:?}");
        }
    }
}
