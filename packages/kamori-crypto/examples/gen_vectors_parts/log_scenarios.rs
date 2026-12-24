//! The cases of `log-scenarios.json` (document 2a «Роли и закрытие»,
//! «Порядок и причинная история», «Обнаружение сокрытия», «Что проверяет
//! сервер») and `keys-scenarios.json` (document 2b, part B): each scenario as
//! `<name>/client` and `<name>/server`. The outcomes and the server's answers
//! are written here by hand from the documents; the runner of this build has
//! to agree with them.

use kamori_crypto::v2::epoch;
use kamori_crypto::v2::kdf;
use kamori_crypto::v2::key_package::PackageFor;
use kamori_crypto::v2::log::checkpoint::{self, CheckpointSection, REPLACES_PREFIX_SET};
use kamori_crypto::v2::log::entry::{self, ChainId, EntryRef, OpRef, Section};
use kamori_crypto::v2::log::manifest::{
    self, Closed, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::pins::{Finality, GenesisSource, Pins};
use kamori_crypto::v2::log::rebase;
use kamori_crypto::v2::log::state;
use kamori_crypto::v2::log::testkit::{self, Draft, LogBuilder, Signed, Signer};
use kamori_crypto::v2::log::transition::Profile;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::case;

#[path = "grants.rs"]
mod grants;

fn hex_of(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x6b61_6d6f_7269_0000_0000_0000_0000_0000 + n)
}

const SPACE: u128 = 2;
const STREAM: u128 = 0x50;

/// Owner A (`o`), owner D (`p`), editor B (`m`), reader C (`r`).
struct World {
    o: Signer,
    p: Signer,
    m: Signer,
    r: Signer,
    log: LogBuilder,
    genesis_section: ManifestSection,
    /// The first genesis signed: the one the scenario's device trusts.
    first: Option<Signed>,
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

fn member(account: [u8; 32], role: Role, devices: Vec<DeviceSlot>) -> Member {
    Member {
        account_identity_hash: account,
        identity_generation: 1,
        sources: vec![direct(role)],
        devices,
    }
}

fn chain(signer: &Signer, segment: u64) -> ChainId {
    ChainId {
        device_id: signer.device_id(),
        chain_segment: segment,
    }
}

impl World {
    /// The key of `epoch` of the scenarios' space.
    fn epoch_key(epoch: u32) -> [u8; 32] {
        testkit::epoch_key(epoch)
    }

    /// What a manifest in `epoch` commits to.
    fn commitment(epoch: u32) -> [u8; 32] {
        epoch::key_commitment(&World::epoch_key(epoch), &id(SPACE), epoch)
    }

    fn new() -> World {
        let o = Signer::new(0x41, [0xA1; 32], id(0x10), &["pim"]);
        let p = Signer::new(0x42, [0xD4; 32], id(0x11), &["pim"]);
        let m = Signer::new(0x43, [0xB2; 32], id(0x20), &["pim"]);
        let r = Signer::new(0x44, [0xC3; 32], id(0x30), &["pim"]);
        let genesis_section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: manifest::manifest_genesis(&id(SPACE), 1, &[0; 32]),
            key_epoch: 1,
            epoch_key_commitment: World::commitment(1),
            module_id: "pim".into(),
            members: vec![
                member([0xA1; 32], Role::Owner, vec![slot(&o, 1)]),
                member([0xB2; 32], Role::Editor, vec![slot(&m, 1)]),
                member([0xC3; 32], Role::Reader, vec![slot(&r, 1)]),
                member([0xD4; 32], Role::Owner, vec![slot(&p, 1)]),
            ],
            closed_chains: vec![],
        };
        World {
            o,
            p,
            m,
            r,
            log: LogBuilder::new(id(SPACE), 1),
            genesis_section,
            first: None,
        }
    }

    fn genesis(&mut self) -> Signed {
        let section = self.genesis_section.clone();
        let draft = Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        );
        let genesis = self.log.append(&self.o, 1, draft);
        self.first.get_or_insert_with(|| genesis.clone());
        genesis
    }

    /// A checkpoint section over the given heads, of any state: the checks
    /// these scenarios reach refuse it before the state.
    fn point_section(&self, mut frontier: Vec<EntryRef>, replaces_prefix: u8) -> CheckpointSection {
        frontier.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
        CheckpointSection {
            checkpoint_seq: 1,
            prev_checkpoint_hash: checkpoint::checkpoint_genesis(&id(SPACE), 1),
            frontier,
            replaces_prefix,
            state_len: 30,
            state_sha256: [0x5A; 32],
        }
    }
}

/// One scenario, built step by step with what the client and the server
/// answer to each.
struct Scenario {
    name: &'static str,
    description: &'static str,
    order_sensitive: bool,
    world_certificates: Vec<Value>,
    steps: Vec<Value>,
    client_after: Vec<Value>,
    server_after: Vec<Value>,
    entries: Vec<Signed>,
    outcomes: Vec<String>,
    /// Entries the rules admit that a stop holds back: pinned all the same.
    held: Vec<EntryRef>,
    /// The device reading the space and its account.
    own: Option<(Uuid, [u8; 32])>,
    /// The genesis the device signed itself: its pins of own creation,
    /// unless the input names other pins.
    trusted: Option<Signed>,
    /// No pins at all: nothing applies.
    untrusted: bool,
    /// The own store's candidates at the end, when not the manifests pinned.
    candidates: Option<Vec<Signed>>,
    /// `final.second_genesis`.
    second_genesis: Vec<Value>,
    /// `changes` at the end, when not empty.
    changes: Option<Value>,
    /// The pins at the end, when not those of the applied entries, or with an
    /// error those of an earlier head.
    pins_from: Option<Vec<Signed>>,
    /// The steps end before the server's head: what waits is not withheld yet,
    /// and the pins stay those of the input.
    unfinished: bool,
    /// Input fields beyond the world's: generation, anchor, the last manifest
    /// of the generation before, pins, state limit, certificates.
    input: Map<String, Value>,
    /// `final.states`: the state hash of each checkpoint the client applies.
    states: Map<String, Value>,
    /// `final.alarm` of the own store.
    alarm: Value,
    /// `final.restore`: what the device writes back.
    restore: Vec<EntryRef>,
    /// Manifests the end's pins acknowledge beyond those of the input.
    acknowledged: Vec<[u8; 32]>,
    /// `final.write`, when not the one the trust and the alarm give.
    write: Option<&'static str>,
    /// `final.rebase`: the own device's manifest to carry, if any.
    rebase: Option<ManifestSection>,
    /// `final.next_genesis`: the genesis of `g + 1` the view takes.
    next_genesis: Option<[u8; 32]>,
    /// `final.rotation_due`: the device is an owner's, and somebody was taken
    /// out without a rotation since.
    rotation_due: bool,
    /// The own store's close at the end is final: every chain sealed it.
    close_final: bool,
    /// The close of the input's pins is lifted and none takes its place.
    close_lifted: bool,
    /// The packages the server takes, in the order of the requests: the device
    /// that gave them and the manifest that opened the epoch; an expectation of
    /// the case only when a step names packages.
    taken: Vec<(Uuid, [u8; 32], Packages)>,
    names_packages: bool,
}

/// The packages of a request: a recipient and the filler of its package.
type Packages = Vec<(PackageFor, u8)>;

/// One package for each recovery key and each device of `s`.
fn everyone(s: &Signed, fill: u8) -> Packages {
    let mut all = Vec::new();
    for member in &section_of(s).members {
        all.push((PackageFor::Recovery(member.account_identity_hash), fill));
        for slot in &member.devices {
            all.push((PackageFor::Device(slot.device_certificate_hash), fill));
        }
    }
    all
}

/// Whether `s` is a manifest that opens an epoch: the first of its generation,
/// or one of another epoch than the one it is signed in.
fn opens_epoch(s: &Signed) -> bool {
    match &s.entry.section {
        Section::Manifest(m) => m.manifest_seq == 1 || m.key_epoch != s.entry.key_epoch,
        _ => false,
    }
}

/// `to` and its fillers under the names of the vectors.
fn package_value(to: &PackageFor, name: &str, fill: Value) -> Value {
    let (kind, hash) = match to {
        PackageFor::Device(hash) => ("device", hash),
        PackageFor::Recovery(hash) => ("recovery", hash),
    };
    json!({ kind: hex_of(hash), name: fill })
}

impl Scenario {
    fn new(name: &'static str, description: &'static str, w: &World) -> Scenario {
        Scenario {
            name,
            description,
            order_sensitive: false,
            world_certificates: [&w.o, &w.p, &w.m, &w.r]
                .iter()
                .map(|s| hex_of(&s.certificate.encode_body()))
                .collect(),
            steps: Vec::new(),
            client_after: Vec::new(),
            server_after: Vec::new(),
            entries: Vec::new(),
            outcomes: Vec::new(),
            held: Vec::new(),
            own: None,
            trusted: w.first.clone(),
            untrusted: false,
            candidates: None,
            second_genesis: Vec::new(),
            changes: None,
            pins_from: None,
            unfinished: false,
            input: Map::new(),
            states: Map::new(),
            alarm: Value::Null,
            restore: Vec::new(),
            acknowledged: Vec::new(),
            write: None,
            rebase: None,
            next_genesis: None,
            rotation_due: false,
            close_final: false,
            close_lifted: false,
            taken: Vec::new(),
            names_packages: false,
        }
    }

    /// The last step's request gives `packages`, for the epoch `s` opens or
    /// for none; without them it has one for everyone, not named in the input.
    /// The server keeps those of the request it takes first.
    fn packages(&mut self, s: &Signed, packages: Option<&Packages>, server: &str) {
        if let (Some(packages), Some(last)) = (packages, self.steps.last_mut()) {
            let list = packages.iter();
            let list = list.map(|(to, fill)| package_value(to, "fill", json!(fill)));
            last["packages"] = list.collect();
            self.names_packages = true;
        }
        let epoch = s.entry_ref.entry_hash;
        if server == ACCEPTED && opens_epoch(s) && self.taken.iter().all(|t| t.1 != epoch) {
            let packages = packages.cloned().unwrap_or_else(|| everyone(s, 0));
            let issuer = s.entry_ref.chain.device_id;
            self.taken.push((issuer, epoch, packages));
        }
    }

    /// The entry `s` with `packages` in its request.
    fn entry_with(&mut self, s: &Signed, packages: &Packages, client: &str, server: &str) {
        self.step(s, client, server);
        self.packages(s, Some(packages), server);
    }

    /// `next_genesis` with `packages` in its request.
    fn next_genesis_with(&mut self, s: &Signed, packages: &Packages, server: &str, batch: u64) {
        self.next_step(s, server, batch);
        self.packages(s, Some(packages), server);
    }

    /// The device of `signer` reads the space.
    fn own(&mut self, signer: &Signer) {
        self.own = Some((signer.device_id(), signer.certificate.account_identity_hash));
    }

    /// The entry `s` sent with the entries next to it of the same `batch`.
    fn entry_in(&mut self, s: &Signed, client: &str, server: &str, batch: u64) {
        self.entry(s, client, server);
        if let Some(last) = self.steps.last_mut() {
            last["batch"] = json!(batch);
        }
    }

    /// The entry `s` given beside the next manifest, as proof of a fork.
    fn evidence(&mut self, s: &Signed) {
        self.steps.push(json!({
            "evidence": { "body": hex::encode(&s.body), "signature": hex::encode(&s.signature) },
        }));
        self.client_after.push(Value::Null);
        self.server_after.push(Value::String("not_sent".into()));
    }

    /// The entry `s`; the client's outcome right after it; the server's
    /// answer. Its final outcome is the last one given for it.
    fn entry(&mut self, s: &Signed, client: &str, server: &str) {
        self.step(s, client, server);
        self.packages(s, None, server);
    }

    fn step(&mut self, s: &Signed, client: &str, server: &str) {
        self.steps.push(json!({
            "entry": { "body": hex::encode(&s.body), "signature": hex::encode(&s.signature) },
        }));
        self.client_after.push(Value::String(client.into()));
        self.server_after.push(Value::String(server.into()));
        self.settle(s, client);
    }

    /// The final outcome of `s`, when a later step changes it.
    fn settle(&mut self, s: &Signed, outcome: &str) {
        match self.entries.iter().position(|e| e.entry_ref == s.entry_ref) {
            Some(i) => self.outcomes[i] = outcome.into(),
            None => {
                self.entries.push(s.clone());
                self.outcomes.push(outcome.into());
            }
        }
    }

    /// The genesis of generation `g + 1` `s`, given to the view of `g`; the
    /// server takes it in one request with the checkpoint and the close of
    /// `batch`.
    fn next_genesis(&mut self, s: &Signed, server: &str, batch: u64) {
        self.next_step(s, server, batch);
        self.packages(s, None, server);
    }

    fn next_step(&mut self, s: &Signed, server: &str, batch: u64) {
        self.steps.push(json!({
            "next_genesis": { "body": hex::encode(&s.body), "signature": hex::encode(&s.signature) },
            "batch": batch,
        }));
        self.client_after.push(Value::Null);
        self.server_after.push(Value::String(server.into()));
    }

    fn reached_server_head(&mut self) {
        self.steps.push(json!({ "event": "reached_server_head" }));
        self.client_after.push(Value::Null);
        self.server_after.push(Value::String("not_sent".into()));
    }

    /// The action «continue»; `refused` is its code when it is not offered.
    fn continue_after_alarm(&mut self, refused: Option<&str>) {
        self.steps.push(json!({ "event": "continue" }));
        self.client_after
            .push(refused.map_or(Value::Null, |c| json!(c)));
        self.server_after.push(Value::String("not_sent".into()));
    }

    /// The two cases, with the space's final health.
    fn cases(mut self, health: &str) -> Vec<Value> {
        // A read ends at the server's head. Only there the pins move, and only
        // with nothing wrong; in the own store not while it is stopped. So a
        // sound case ends with the head, unless with another event.
        let own_store = self.input.get("profile") == Some(&json!("own_store"));
        let sound =
            matches!(health, "ok" | "syncing") || (health == "stopped_until_update" && !own_store);
        let pins_move = sound && !self.unfinished;
        let ends = self.steps.last().is_some_and(|s| s.get("event").is_some());
        if pins_move && !ends {
            self.reached_server_head();
        }
        let mut outcomes = Map::new();
        let mut heads: Vec<EntryRef> = Vec::new();
        let mut manifests: Vec<(u64, [u8; 32])> = Vec::new();
        let mut point: Option<(u64, [u8; 32])> = None;
        let mut close: Option<[u8; 32]> = None;
        for (s, outcome) in self.entries.iter().zip(&self.outcomes) {
            outcomes.insert(hex::encode(s.entry_ref.entry_hash), outcome.as_str().into());
        }
        let pinned: Vec<&Signed> = match &self.pins_from {
            Some(list) => list.iter().collect(),
            None => self
                .entries
                .iter()
                .zip(&self.outcomes)
                .filter(|(s, outcome)| *outcome == "applied" || self.held.contains(&s.entry_ref))
                .map(|(s, _)| s)
                .collect(),
        };
        for s in pinned {
            let r = s.entry_ref;
            match heads.iter_mut().find(|h| h.chain == r.chain) {
                // At one place, the smaller hash (a closed fork's candidates).
                Some(h) if (h.position, r.entry_hash) < (r.position, h.entry_hash) => *h = r,
                Some(_) => {}
                None => heads.push(r),
            }
            if let Section::Manifest(m) = &s.entry.section {
                manifests.push((m.manifest_seq, r.entry_hash));
            }
            if let Section::Checkpoint(c) = &s.entry.section
                && point.is_none_or(|(seq, _)| seq < c.checkpoint_seq)
            {
                point = Some((c.checkpoint_seq, r.entry_hash));
            }
            if matches!(s.entry.section, Section::GenerationClose) {
                close = Some(r.entry_hash);
            }
        }
        heads.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
        // Of what is applied alone: a stop holds an epoch back.
        let applied = self.entries.iter().zip(&self.outcomes);
        let mut epochs: Vec<(u32, String)> = applied
            .filter(|(s, outcome)| *outcome == APPLIED && opens_epoch(s))
            .map(|(s, _)| (section_of(s).key_epoch, hex::encode(s.entry_ref.entry_hash)))
            .collect();
        epochs.sort();
        let epochs: Vec<Value> = epochs
            .iter()
            .map(|(epoch, manifest)| json!({ "epoch": epoch, "manifest": manifest }))
            .collect();
        let mut ciphertexts = vec![];
        for stream in STREAM..STREAM + 6 {
            ciphertexts.push(json!({
                "sha256": hex::encode(kdf::sha256(id(stream).as_bytes())),
                "len": 64,
            }));
        }
        let mut input = json!({
            "profile": "cloud",
            "space_id": id(SPACE).to_string(),
            "log_generation": 1,
            "anchor": hex::encode([0u8; 32]),
            "certificates": self.world_certificates,
            "ciphertexts": ciphertexts,
            "steps": self.steps,
            "order_sensitive": self.order_sensitive,
        });
        if let Some((device, account)) = self.own {
            input["own_device"] = Value::String(device.to_string());
            input["own_account"] = hex_of(&account);
        }
        for (k, v) in &self.input {
            input[k.as_str()] = v.clone();
        }
        let profile = match input["profile"].as_str() {
            Some("own_store") => Profile::OwnStore,
            _ => Profile::Cloud,
        };
        // The pins the device starts with: those the input names, or those
        // of its own creation of the world's genesis.
        let start = match input.get("pins").and_then(Value::as_str) {
            Some(bytes) => Some(Pins::parse(&hex::decode(bytes).unwrap()).expect("pins")),
            None if self.untrusted => None,
            None => {
                let genesis = self.trusted.as_ref().expect("a genesis");
                let account = self.own.map_or([0xA1; 32], |(_, a)| a);
                let pins = Pins::created(
                    profile,
                    &genesis.entry,
                    genesis.entry_ref.entry_hash,
                    &account,
                )
                .expect("pins of own creation");
                input["pins"] = hex_of(&pins.encode().unwrap());
                Some(pins)
            }
        };
        // Who may write: no pins, the alarm, else what the case says; without
        // that nobody in a stopped space in the cloud.
        let stopped = profile == Profile::Cloud && health != "ok";
        let write = match (&start, &self.alarm) {
            (None, _) => "genesis_untrusted",
            (Some(_), Value::Null) => match self.write {
                Some(write) => write,
                None if stopped => "space_stopped",
                None => "open",
            },
            (Some(_), _) => "alarm",
        };
        let mut changes = self.changes.clone().unwrap_or_else(
            || json!({ "rolled_back": [], "blocked": [], "reordered_streams": [] }),
        );
        // A reopened generation is the own store's, and only a case that
        // lifts a pinned preliminary close says so.
        if changes.get("generation_reopened").is_none() {
            changes["generation_reopened"] = json!(false);
        }
        let pins = match start {
            None => Value::Null,
            Some(_) if !pins_move && self.pins_from.is_none() => input["pins"].clone(),
            Some(start) => {
                // The cloud: the genesis and the last manifest; the own
                // store: every candidate, those of the earlier session too.
                let mut list = start.manifests.clone();
                match profile {
                    Profile::Cloud => {
                        list.extend(manifests.iter().filter(|(seq, _)| *seq > 1));
                        let last = list.iter().copied().filter(|(seq, _)| *seq > 1).max();
                        list = vec![(1, start.trusted_genesis)];
                        list.extend(last);
                    }
                    Profile::OwnStore => {
                        match &self.candidates {
                            Some(c) => list.extend(c.iter().map(|s| {
                                let Section::Manifest(m) = &s.entry.section else {
                                    panic!("a manifest")
                                };
                                (m.manifest_seq, s.entry_ref.entry_hash)
                            })),
                            None => list.extend(manifests),
                        }
                        list.sort();
                        list.dedup();
                    }
                }
                let finality = match profile {
                    Profile::OwnStore if !self.close_final => Finality::Preliminary,
                    _ => Finality::Final,
                };
                // The heads read before stay.
                for pinned in &start.chain_heads {
                    match heads.iter_mut().find(|h| h.chain == pinned.chain) {
                        Some(h) if h.position >= pinned.position => {}
                        Some(h) => *h = *pinned,
                        None => heads.push(*pinned),
                    }
                }
                // The cloud: of the chains that the last manifest names.
                let last = list.last().filter(|_| profile == Profile::Cloud);
                let mut entries = self.entries.iter();
                let last = last.and_then(|(_, h)| entries.find(|s| s.entry_ref.entry_hash == *h));
                if let Some(m) = last.map(section_of) {
                    let is_open = |c: &ChainId| {
                        let slot = m.device(&c.device_id).map(|(_, slot)| slot.chain());
                        slot == Some(*c)
                    };
                    heads.retain(|h| is_open(&h.chain) || m.closure(&h.chain).is_some());
                }
                heads.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
                let mut acknowledged = start.acknowledged.clone();
                acknowledged.extend(&self.acknowledged);
                acknowledged.sort();
                acknowledged.dedup();
                let end = Pins {
                    manifests: list,
                    acknowledged,
                    chain_heads: heads,
                    checkpoint: point.or(start.checkpoint),
                    generation_close: close
                        .map(|h| (h, finality))
                        .or(start.generation_close.filter(|_| !self.close_lifted)),
                    ..start
                };
                hex_of(&end.encode().expect("pins"))
            }
        };
        let mut served = json!({ "after_step": self.server_after });
        if self.names_packages {
            // Of an epoch and a recipient the first one and the last.
            let mut held: Vec<(&[u8; 32], &PackageFor)> = Vec::new();
            let mut all: Vec<Value> = Vec::new();
            for (issuer, epoch, packages) in &self.taken {
                for (to, fill) in packages {
                    if let Some(i) = held.iter().position(|h| *h == (epoch, to)) {
                        all[i]["fills"] = json!([all[i]["fills"][0], fill]);
                        all[i]["last_issuer"] = json!(issuer.to_string());
                        continue;
                    }
                    let mut one = package_value(to, "fills", json!([fill]));
                    one["epoch"] = hex_of(epoch);
                    one["issuer"] = json!(issuer.to_string());
                    held.push((epoch, to));
                    all.push(one);
                }
            }
            served["packages"] = Value::Array(all);
        }
        vec![
            case(
                format!("{}/client", self.name),
                "deterministic",
                self.description,
                input.clone(),
                json!({ "ok": {
                    "after_step": self.client_after,
                    "final": {
                        "outcomes": outcomes,
                        "health": health,
                        "changes": changes,
                        "states": self.states,
                        "pins": pins,
                        "second_genesis": self.second_genesis,
                        "alarm": self.alarm,
                        "restore": self.restore.iter().map(|r| hex_of(&r.encode())).collect::<Vec<_>>(),
                        "write": write,
                        "rebase": self.rebase.as_ref().map(|m| hex_of(&m.encode().expect("a section"))),
                        "next_genesis": self.next_genesis.map(|h| hex_of(&h)),
                        "epochs": epochs,
                        "rotation_due": self.rotation_due,
                    },
                }}),
            ),
            case(
                format!("{}/server", self.name),
                "deterministic",
                self.description,
                input,
                json!({ "ok": served }),
            ),
        ]
    }
}

const APPLIED: &str = "applied";
/// The server's answer to a second manifest of seq 1.
const SERVER_SECOND_GENESIS: &str = "log_reference_unknown";
const WAITING: &str = "waiting";
const ACCEPTED: &str = "accepted";

fn waits_for_unknown_manifest_then_applies() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let op = w.log.append(
        &w.m,
        1,
        Draft::ordinary(genesis.entry_ref.entry_hash, id(STREAM), vec![]),
    );
    let mut s = Scenario::new(
        "waits_for_unknown_manifest_then_applies",
        "an entry naming a manifest not yet given waits, and applies once it comes; the server took the manifest first",
        &w,
    );
    s.entry(&op, WAITING, "log_reference_unknown");
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.settle(&op, APPLIED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn waits_for_parent_then_applies() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let mut draft = Draft::ordinary(mh, id(STREAM), vec![]);
    draft.op_id = Some(id(0x700));
    let parent = w.log.append(&w.m, 1, draft);
    let parents = vec![OpRef {
        device_id: w.m.device_id(),
        op_id: id(0x700),
    }];
    let child = w
        .log
        .append(&w.o, 1, Draft::ordinary(mh, id(STREAM), parents));
    let mut s = Scenario::new(
        "waits_for_parent_then_applies",
        "an operation whose parent has not come waits outside the order of its stream and takes its place when the parent comes",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&child, WAITING, ACCEPTED);
    s.entry(&parent, APPLIED, ACCEPTED);
    s.settle(&child, APPLIED);
    // Nothing waits at the server's head: the space stays sound.
    s.reached_server_head();
    s.cases("ok")
}

fn duplicate_delivery_is_idempotent() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let op = w.log.append(
        &w.m,
        1,
        Draft::ordinary(genesis.entry_ref.entry_hash, id(STREAM), vec![]),
    );
    let mut s = Scenario::new(
        "duplicate_delivery_is_idempotent",
        "the same entry given twice applies once; the server answers the same bytes the same way",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn same_op_id_two_devices() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let mut draft = Draft::ordinary(mh, id(STREAM), vec![]);
    draft.op_id = Some(id(0x701));
    let by_m = w.log.append(&w.m, 1, draft.clone());
    let by_o = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "same_op_id_two_devices",
        "an operation id is unique per device: two devices may use the same one",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&by_m, APPLIED, ACCEPTED);
    s.entry(&by_o, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn same_op_id_one_device() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let mut draft = Draft::ordinary(mh, id(STREAM), vec![]);
    draft.op_id = Some(id(0x702));
    let first = w.log.append(&w.m, 1, draft.clone());
    let second = w.log.append(&w.m, 1, draft);
    let mut s = Scenario::new(
        "same_op_id_one_device",
        "a second entry of one operation of one device is refused (log_op_id_conflict)",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&first, APPLIED, ACCEPTED);
    s.entry(&second, "rejected:log_op_id_conflict", "log_op_id_conflict");
    s.cases("ok")
}

fn chain_monotonic_references() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let mut next = w.genesis_section.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = first;
    let second = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_MANIFEST, first, Section::Manifest(next)),
    );
    let newer = w.log.append(
        &w.m,
        1,
        Draft::ordinary(second.entry_ref.entry_hash, id(STREAM), vec![]),
    );
    let older = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "chain_monotonic_references",
        "an entry naming an older manifest than the entry before it in its chain is refused (log_reference_regressed); the server finds it stale first",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&newer, APPLIED, ACCEPTED);
    s.entry(&older, "rejected:log_reference_regressed", "manifest_stale");
    s.cases("ok")
}

fn unknown_manifest_hash_withheld_after_server_head() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let op = w
        .log
        .append(&w.m, 1, Draft::ordinary([0x99; 32], id(STREAM), vec![]));
    let mut s = Scenario::new(
        "unknown_manifest_hash_withheld_after_server_head",
        "an entry naming a manifest nobody gave waits; once the client has read the server's head the space is withheld",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, WAITING, "log_reference_unknown");
    s.reached_server_head();
    s.write = Some("manifest_pending");
    s.cases("withheld")
}

fn dangling_reference_cloud() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let mut draft = Draft::ordinary(mh, id(STREAM), vec![]);
    draft.seen_heads = vec![EntryRef {
        chain: chain(&w.o, 1),
        position: 2,
        entry_hash: [0x98; 32],
    }];
    let op = w.log.append(&w.m, 1, draft);
    let mut s = Scenario::new(
        "dangling_reference_cloud",
        "an entry whose seen heads name an entry nobody gave: the server refuses it; a client that got it anyway is withheld at the server's head",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, "log_reference_unknown");
    s.reached_server_head();
    s.cases("withheld")
}

fn downgrade_to_reader() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let before = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut next = w.genesis_section.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = first;
    next.members[1] = member([0xB2; 32], Role::Reader, vec![slot(&w.m, 2)]);
    next.closed_chains = vec![Closed {
        chain: chain(&w.m, 1),
        position: 1,
        entry_hash: before.entry_ref.entry_hash,
        fork: None,
    }];
    let second = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_MANIFEST, first, Section::Manifest(next)),
    );
    let as_reader = w.log.append(
        &w.m,
        2,
        Draft::ordinary(second.entry_ref.entry_hash, id(STREAM), vec![]),
    );
    let past_cut = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "downgrade_to_reader",
        "an editor made a reader: its old segment closes at its head, the new one may not write, and its old one admits nothing past the closure",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&before, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(
        &as_reader,
        "rejected:log_author_not_permitted",
        "log_author_not_permitted",
    );
    s.entry(&past_cut, "rejected:log_after_cut", "manifest_stale");
    s.cases("ok")
}

fn downgrade_owner_to_editor() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let mut next = w.genesis_section.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = first;
    next.members[3] = member([0xD4; 32], Role::Editor, vec![slot(&w.p, 2)]);
    next.closed_chains = vec![Closed {
        chain: chain(&w.p, 1),
        position: 0,
        entry_hash: entry::chain_genesis(&id(SPACE), 1, &chain(&w.p, 1)),
        fork: None,
    }];
    let second = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_MANIFEST, first, Section::Manifest(next)),
    );
    let mh = second.entry_ref.entry_hash;
    let as_editor = w
        .log
        .append(&w.p, 2, Draft::ordinary(mh, id(STREAM), vec![]));
    let heads = vec![
        w.log.head(&chain(&w.o, 1)),
        w.log.head(&chain(&w.p, 1)),
        w.log.head(&chain(&w.p, 2)),
        w.log.head(&chain(&w.m, 1)),
        w.log.head(&chain(&w.r, 1)),
    ];
    let section = w.point_section(heads, checkpoint::REPLACES_PREFIX_NONE);
    let point = w.log.append(
        &w.p,
        2,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let mut s = Scenario::new(
        "downgrade_owner_to_editor",
        "an owner made an editor writes operations in its new segment but may no longer sign a checkpoint",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&as_editor, APPLIED, ACCEPTED);
    s.entry(
        &point,
        "rejected:log_author_not_permitted",
        "log_author_not_permitted",
    );
    s.cases("ok")
}

/// The genesis and one entry of `kind` by `who`.
fn server_kind(
    name: &'static str,
    description: &'static str,
    kind: u8,
    owner: bool,
    client: &str,
    server: &str,
    health: &str,
) -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;

    let draft = if kind < 0x80 {
        let mut d = Draft::ordinary(mh, id(STREAM), vec![]);
        d.content_kind = kind;
        d
    } else if kind == entry::KIND_CHAIN_SEAL {
        // A seal of the genesis' place: the cloud refuses it by its kind
        // alone, whatever it names.
        Draft::control(kind, mh, Section::ChainSeal(genesis.entry_ref))
    } else {
        Draft::control(kind, mh, Section::UnknownControl(vec![]))
    };
    let who = if owner { &w.o } else { &w.m };
    let e = w.log.append(who, 1, draft);
    let mut s = Scenario::new(name, description, &w);
    s.order_sensitive = health != "ok";
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&e, client, server);
    s.reached_server_head();
    s.cases(health)
}

fn checkpoint_replaces_prefix_1() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let heads = vec![
        w.log.head(&chain(&w.o, 1)),
        w.log.head(&chain(&w.p, 1)),
        w.log.head(&chain(&w.m, 1)),
        w.log.head(&chain(&w.r, 1)),
    ];
    let section = w.point_section(heads, REPLACES_PREFIX_SET);
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let mut s = Scenario::new(
        "checkpoint_replaces_prefix_1",
        "a checkpoint that replaces a prefix comes from a version after this one (4Б): it stops the whole space until an update; the server refuses it",
        &w,
    );
    // A stop keeps what it had from that place on.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&point, WAITING, "log_kind_not_accepted");
    s.cases("stopped_until_update")
}

fn unknown_control_kind_stops_space() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let control = w.log.append(
        &w.o,
        1,
        Draft::control(0x83, mh, Section::UnknownControl(vec![])),
    );
    let after = w
        .log
        .append(&w.m, 1, Draft::ordinary(mh, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "unknown_control_kind_stops_space",
        "an unknown control kind stops the whole space from that place until an update; the server refuses it",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&control, WAITING, "log_control_kind_unknown");
    s.entry(&after, WAITING, ACCEPTED);
    s.held.push(after.entry_ref);
    // A stop waits for an update, not for the server: the head changes nothing.
    s.reached_server_head();
    s.cases("stopped_until_update")
}

// A newer writer (2b M-4, «Совместимость вперёд»): the client keeps the
// entry and its author's chain goes on; the server of version 2 refuses it.

/// `draft` with `tag` in its `ext`.
fn with_tag(mut draft: Draft, tag: u16) -> Draft {
    draft.ext.set(tag, b"newer".to_vec());
    draft
}

fn ext_noncritical_tag_applies() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let tagged = w.log.append(&w.m, 1, with_tag(op_draft(mh, 0x701), 0x0007));
    // A child of the tagged operation: the entry stays a node of its graph.
    let mut child = Draft::ordinary(
        mh,
        id(STREAM),
        vec![OpRef {
            device_id: w.m.device_id(),
            op_id: id(0x701),
        }],
    );
    child.op_id = Some(id(0x702));
    let next = w.log.append(&w.m, 1, child);
    let mut s = Scenario::new(
        "ext_noncritical_tag_applies",
        "an unknown non-critical ext tag is kept and the entry applies as usual, and so does the next one of its chain; the server requires an empty ext",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&tagged, APPLIED, "encoding_non_canonical");
    s.entry(&next, APPLIED, "log_chain_mismatch");
    s.reached_server_head();
    s.cases("ok")
}

fn ordinary_needs_newer_version_is_kept() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let tagged = w.log.append(&w.m, 1, with_tag(op_draft(mh, 0x701), 0x8007));
    let mut suite = op_draft(mh, 0x702);
    let Section::Ordinary(section) = &mut suite.section else {
        unreachable!("an ordinary section")
    };
    section.aead_suite = 0x02;
    let suite = w.log.append(&w.m, 1, suite);
    let next = w.log.append(&w.m, 1, op_draft(mh, 0x703));
    let mut s = Scenario::new(
        "ordinary_needs_newer_version_is_kept",
        "an ordinary entry with an unknown critical ext tag or an unknown aead_suite is kept and applied without its content, outside the stream graph; its chain goes on; the server refuses both",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&tagged, APPLIED, "encoding_non_canonical");
    s.entry(&suite, APPLIED, "encoding_unknown_enum");
    s.entry(&next, APPLIED, "log_chain_mismatch");
    s.reached_server_head();
    s.cases("ok")
}

fn control_unknown_critical_tag_stops_space() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let manifest = w
        .log
        .append(&w.o, 1, with_tag(after(&w, &genesis, |_| {}), 0x8007));
    let next = w.log.append(&w.m, 1, op_draft(mh, 0x701));
    let mut s = Scenario::new(
        "control_unknown_critical_tag_stops_space",
        "a manifest with an unknown critical ext tag stops the space until an update, as an unknown control kind; the server requires an empty ext",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&manifest, WAITING, "encoding_non_canonical");
    s.entry(&next, WAITING, ACCEPTED);
    s.held.push(next.entry_ref);
    s.reached_server_head();
    s.write = Some("manifest_pending");
    s.cases("stopped_until_update")
}

fn newer_revocation_over_a_refused_checkpoint() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let section = w.point_section(heads_of(&w, &genesis_chains(&w)), REPLACES_PREFIX_SET);
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let point = w.log.append(&w.p, 1, point);
    let [revocation, _] = revocation_and_rival(&w, &genesis);
    let revocation = w.log.append(&w.p, 1, with_tag(revocation, 0x8007));
    let mut s = Scenario::new(
        "newer_revocation_over_a_refused_checkpoint",
        "a newer writer signs a checkpoint that replaces a prefix, which the server refuses and this version cannot read, and a revocation over it: the revocation is judged by itself all the same, so the space stops until an update and the device writes nothing",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&point, WAITING, "log_kind_not_accepted");
    s.entry(&revocation, WAITING, "encoding_non_canonical");
    s.reached_server_head();
    s.write = Some("manifest_pending");
    s.cases("stopped_until_update")
}

fn newer_revocation_over_another_attempt() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let attempt = w.log.sign(&w.p, 1, op_draft(mh, 0x906));
    // The one the server took; not given.
    w.log.append(&w.p, 1, op_draft(mh, 0x907));
    let [revocation, _] = revocation_and_rival(&w, &genesis);
    let revocation = w.log.append(&w.p, 1, with_tag(revocation, 0x8007));
    let mut s = Scenario::new(
        "newer_revocation_over_another_attempt",
        "a server gives a refused attempt of a device for the place of the entry it took, and over it a newer writer's revocation that stands on the other one: that entry is missing, so the revocation waits as past a gap and the device writes nothing",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&attempt, APPLIED, ACCEPTED);
    s.entry(&revocation, WAITING, "encoding_non_canonical");
    s.unfinished = true;
    s.write = Some("manifest_pending");
    s.cases("ok")
}

pub fn log_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(waits_for_unknown_manifest_then_applies());
    cases.extend(waits_for_parent_then_applies());
    cases.extend(duplicate_delivery_is_idempotent());
    cases.extend(same_op_id_two_devices());
    cases.extend(same_op_id_one_device());
    cases.extend(chain_monotonic_references());
    cases.extend(unknown_manifest_hash_withheld_after_server_head());
    cases.extend(dangling_reference_cloud());
    cases.extend(downgrade_to_reader());
    cases.extend(downgrade_owner_to_editor());
    cases.extend(unknown_control_kind_stops_space());
    cases.extend(server_kind(
        "server_kinds_02",
        "a CRDT update (0x02) applies at the client outside the graph; the server does not take it before 4Б",
        0x02,
        false,
        APPLIED,
        "log_kind_not_accepted",
        "ok",
    ));
    cases.extend(server_kind(
        "server_kinds_04",
        "an unknown ordinary kind applies without its content; the server does not take it",
        0x04,
        false,
        APPLIED,
        "log_kind_not_accepted",
        "ok",
    ));
    for (name, kind, owner) in [
        ("server_kinds_83", 0x83, true),
        ("server_kinds_84", 0x84, false),
    ] {
        cases.extend(server_kind(
            name,
            "a control kind the server does not take yet stops the client's space",
            kind,
            owner,
            WAITING,
            "log_control_kind_unknown",
            "stopped_until_update",
        ));
    }
    // 2b: the chain seal is the own store's; the cloud does not use it, so
    // one the server served is an integrity error.
    cases.extend(server_kind(
        "server_kinds_85",
        "a chain seal (0x85) the server does not take; served to the cloud client, it is an integrity error",
        entry::KIND_CHAIN_SEAL,
        true,
        "rejected:log_kind_not_accepted",
        "log_kind_not_accepted",
        "integrity_error:log_kind_not_accepted",
    ));
    // The object release (a device that may write) is a known kind the
    // server of version 2 does not take; this client does not apply it yet.
    cases.extend(server_kind(
        "server_kinds_86",
        "a control kind of document 2b the server does not take; the client of this layer does not know it yet and stops the space",
        entry::KIND_OBJECT_RELEASE,
        false,
        WAITING,
        "log_kind_not_accepted",
        "stopped_until_update",
    ));
    cases.extend(checkpoint_replaces_prefix_1());
    cases.extend(ext_noncritical_tag_applies());
    cases.extend(ordinary_needs_newer_version_is_kept());
    cases.extend(control_unknown_critical_tag_stops_space());
    cases.extend(newer_revocation_over_a_refused_checkpoint());
    cases.extend(newer_revocation_over_another_attempt());
    cases.extend(closure_scenario_cases());
    cases.extend(point_scenario_cases());
    cases.extend(own_store_scenario_cases());
    cases
}

// Closures, rollback and forks (2a «Закрытие», «Развилка», «Обнаружение
// сокрытия»).

const AFTER_CUT: &str = "rejected:log_after_cut";
const REQUEUED: &str = "returned_to_queue";

fn plain_closure(chain: ChainId, at: &EntryRef) -> Closed {
    Closed {
        chain,
        position: at.position,
        entry_hash: at.entry_hash,
        fork: None,
    }
}

/// A fork closure of `chain` at `position` (hash `entry_hash`) with the two
/// entries of `fork_position` as proof.
fn fork_closure(
    chain: ChainId,
    position: u64,
    entry_hash: [u8; 32],
    fork_position: u64,
    a: &Signed,
    b: &Signed,
) -> Closed {
    let (x, y) = if a.entry_ref.entry_hash < b.entry_ref.entry_hash {
        (a, b)
    } else {
        (b, a)
    };
    Closed {
        chain,
        position,
        entry_hash,
        fork: Some(manifest::ForkProof {
            fork_position,
            hash_a: x.entry_ref.entry_hash,
            hash_b: y.entry_ref.entry_hash,
        }),
    }
}

fn refs(list: &[&Signed]) -> Value {
    Value::Array(list.iter().map(|s| hex_of(&s.entry_ref.encode())).collect())
}

/// The manifest after `prev` (`seq`), with `edit` applied to the members and
/// closures of the genesis.
fn after(w: &World, prev: &Signed, edit: impl FnOnce(&mut ManifestSection)) -> Draft {
    let Section::Manifest(before) = &prev.entry.section else {
        unreachable!("a manifest")
    };
    let mut next = before.clone();
    next.manifest_seq = before.manifest_seq + 1;
    next.prev_manifest_hash = prev.entry_ref.entry_hash;
    edit(&mut next);
    let _ = w;
    Draft::control(
        entry::KIND_MANIFEST,
        prev.entry_ref.entry_hash,
        Section::Manifest(next),
    )
    .in_epoch(before.key_epoch)
}

fn op_draft(manifest_hash: [u8; 32], op: u128) -> Draft {
    let mut d = Draft::ordinary(manifest_hash, id(STREAM), vec![]);
    d.op_id = Some(id(op));
    d
}

fn self_closure_owner_downgrades_self() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let op = w
        .log
        .append(&w.o, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[0] = member([0xA1; 32], Role::Editor, vec![slot(&w.o, 2)]);
        next.closed_chains = vec![plain_closure(chain(&w.o, 1), &op.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mh = second.entry_ref.entry_hash;
    let as_editor = w
        .log
        .append(&w.o, 2, Draft::ordinary(mh, id(STREAM), vec![]));
    let past_cut = w
        .log
        .append(&w.o, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "self_closure_owner_downgrades_self",
        "an owner makes itself an editor: its manifest closes its own segment right before itself and is the last entry of it; the new segment writes",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&as_editor, APPLIED, ACCEPTED);
    s.entry(&past_cut, AFTER_CUT, "manifest_stale");
    s.cases("ok")
}

fn self_closure_last_device() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let op = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &op.entry_ref)];
    });
    let second = w.log.append(&w.m, 1, draft);
    let past_cut = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "self_closure_last_device",
        "an editor closes its last device itself: its manifest is the last entry of the segment, nothing after it counts",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&past_cut, AFTER_CUT, "manifest_stale");
    s.cases("ok")
}

fn entry_after_cut_old_manifest_hash() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let op = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &op.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let late = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "entry_after_cut_old_manifest_hash",
        "an excluded device writes on in its closed segment, naming the manifest from before: rule 3 refuses it, whatever manifest it names",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&late, AFTER_CUT, "manifest_stale");
    s.cases("ok")
}

fn cut_below_owner_seen() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    // Below `m1` in the stream: the second root goes first.
    let d = Draft::ordinary(first, id(STREAM), vec![]);
    let m2 = grind_by(&mut w.log, &w.m, &d, 0x1_0000, |s| below(s, &m1));
    let mut d = Draft::ordinary(first, id(STREAM + 1), vec![]);
    d.seen_heads = vec![m2.entry_ref];
    let seen = w.log.append(&w.o, 1, d);
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "cut_below_owner_seen",
        "an owner closes a segment below the position its own chain has seen: invariant 5, an integrity error at the client",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&m2, APPLIED, ACCEPTED);
    s.entry(&seen, APPLIED, ACCEPTED);
    s.entry(&second, "rejected:cut_below_history", "cut_below_history");
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("integrity_error:cut_below_history")
}

fn readmit_new_segment() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let op = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &op.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let draft = after(&w, &second, |next| {
        next.members[1].devices = vec![slot(&w.m, 3)];
    });
    let third = w.log.append(&w.o, 1, draft);
    let back = w.log.append(
        &w.m,
        3,
        Draft::ordinary(third.entry_ref.entry_hash, id(STREAM), vec![]),
    );
    let stale = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "readmit_new_segment",
        "a device removed and admitted again writes in a new segment of the readmitting manifest; its old segment stays closed",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&third, APPLIED, ACCEPTED);
    s.entry(&back, APPLIED, ACCEPTED);
    s.entry(&stale, AFTER_CUT, "manifest_stale");
    // A new entry whose hash is lower than an applied one's goes before it
    // in Kahn's order: the stream is ordered again.
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn chain_fork_integrity_error() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let a = w.log.sign(&w.m, 1, op_draft(first, 0x800));
    let b = w.log.sign(&w.m, 1, op_draft(first, 0x801));
    let mut s = Scenario::new(
        "chain_fork_integrity_error",
        "two entries at one position of a chain: a fork, an integrity error; the server refuses the second by its chain head",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.entry(&b, WAITING, "log_chain_mismatch");
    s.cases("integrity_error:log_fork")
}

/// `m`'s entry at position 1 and a second one there, with the same `op_id`
/// (a repack, as in P08): the first is in the log.
fn forked_first(w: &mut World, genesis: &Signed, op: u128) -> (Signed, Signed) {
    let first = genesis.entry_ref.entry_hash;
    let a = w.log.sign(&w.m, 1, op_draft(first, op));
    let mut repack = op_draft(first, op);
    repack.seen_heads = vec![genesis.entry_ref];
    let b = w.log.sign(&w.m, 1, repack);
    w.log.advance(&a.entry_ref);
    (a, b)
}

/// The owner's manifest closing `m`'s segment 1 before the fork at position
/// 1, `m` going on in segment 2.
fn close_fork_at_start(w: &mut World, genesis: &Signed, a: &Signed, b: &Signed) -> Signed {
    let start = entry::chain_genesis(&id(SPACE), 1, &chain(&w.m, 1));
    let draft = after(w, genesis, |next| {
        next.members[1].devices = vec![slot(&w.m, 2)];
        next.closed_chains = vec![fork_closure(chain(&w.m, 1), 0, start, 1, a, b)];
    });
    w.log.append(&w.o, 1, draft)
}

fn fork_closure_with_proof() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let (a, b) = forked_first(&mut w, &genesis, 0x800);
    let second = close_fork_at_start(&mut w, &genesis, &a, &b);
    let resent = w
        .log
        .append(&w.m, 2, op_draft(second.entry_ref.entry_hash, 0x800));
    let mut s = Scenario::new(
        "fork_closure_with_proof",
        "the owner closes a forked segment below the fork with both entries as proof, the other one given beside the manifest: the fork is gone, the device goes on in a new segment with the same op_id",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.evidence(&b);
    s.entry(&second, APPLIED, ACCEPTED);
    s.settle(&a, AFTER_CUT);
    s.entry(&resent, APPLIED, ACCEPTED);
    s.changes = Some(json!({
        "rolled_back": refs(&[&a]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn fork_closure_without_evidence() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let (a, b) = forked_first(&mut w, &genesis, 0x800);
    let second = close_fork_at_start(&mut w, &genesis, &a, &b);
    let mut s = Scenario::new(
        "fork_closure_without_evidence",
        "a fork closure whose proof entry was not given: the client waits for it, and past the server's head the space is withheld; the server refuses it",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.entry(&second, WAITING, "fork_proof_invalid");
    s.reached_server_head();
    s.write = Some("manifest_pending");
    s.cases("withheld")
}

fn fork_closure_too_deep() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let b = w.log.sign(&w.m, 1, op_draft(first, 0x801));
    // Below `m1` in the stream: the second root goes first.
    let d = op_draft(first, 0);
    let a = grind_by(&mut w.log, &w.m, &d, 0x1_0000, |s| below(s, &m1));
    let start = entry::chain_genesis(&id(SPACE), 1, &chain(&w.m, 1));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices = vec![slot(&w.m, 2)];
        next.closed_chains = vec![fork_closure(chain(&w.m, 1), 0, start, 2, &a, &b)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "fork_closure_too_deep",
        "a fork closure below the position right before the fork: not a valid proof, an integrity error at the client",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.evidence(&b);
    s.entry(&second, "rejected:fork_proof_invalid", "fork_proof_invalid");
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("integrity_error:fork_proof_invalid")
}

fn fork_from_p08_attempts_requeues_records() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let (a, b) = forked_first(&mut w, &genesis, 0x810);
    let second = close_fork_at_start(&mut w, &genesis, &a, &b);
    let resent = w
        .log
        .append(&w.m, 2, op_draft(second.entry_ref.entry_hash, 0x810));
    let mut s = Scenario::new(
        "fork_from_p08_attempts_requeues_records",
        "the taken and the refused attempt of one P08 repack serve as fork proof: the author's entry cut by the closure goes back to its queue and is sent again with the same op_id",
        &w,
    );
    s.own(&w.m);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.evidence(&b);
    s.entry(&second, APPLIED, ACCEPTED);
    s.settle(&a, REQUEUED);
    s.entry(&resent, APPLIED, ACCEPTED);
    s.changes = Some(json!({
        "rolled_back": refs(&[&a]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn restore_from_backup() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let mut backup = w.log.clone();
    let a = w.log.append(&w.m, 1, op_draft(first, 0x820));
    // The device, restored from a backup taken after `m1`, writes position 2
    // again.
    let c = backup.append(&w.m, 1, op_draft(first, 0x821));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices = vec![slot(&w.m, 2)];
        next.closed_chains = vec![fork_closure(
            chain(&w.m, 1),
            1,
            m1.entry_ref.entry_hash,
            2,
            &a,
            &c,
        )];
    });
    let second = w.log.append(&w.o, 1, draft);
    let resent = w
        .log
        .append(&w.m, 2, op_draft(second.entry_ref.entry_hash, 0x821));
    let mut s = Scenario::new(
        "restore_from_backup",
        "a device restored from a backup writes a position it had written before: the fork is closed right before it, and the device's cut entry goes back to its queue",
        &w,
    );
    s.own(&w.m);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.evidence(&c);
    s.entry(&second, APPLIED, ACCEPTED);
    s.settle(&a, REQUEUED);
    s.entry(&resent, APPLIED, ACCEPTED);
    s.changes = Some(json!({
        "rolled_back": refs(&[&a]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn retroactive_closure_rolls_back() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let m2 = w.log.append(&w.m, 1, op_draft(first, 0x830));
    let parents = vec![OpRef {
        device_id: w.m.device_id(),
        op_id: id(0x830),
    }];
    let child = w
        .log
        .append(&w.o, 1, Draft::ordinary(first, id(STREAM), parents));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "retroactive_closure_rolls_back",
        "a closure below entries the client applied: they are rolled back, their descendants in the stream are blocked, the stream is ordered again; the server refuses it as stale",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&m2, APPLIED, ACCEPTED);
    s.entry(&child, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, "cut_stale");
    s.settle(&m2, AFTER_CUT);
    s.settle(&child, "blocked_causal_history");
    s.changes = Some(json!({
        "rolled_back": refs(&[&m2]),
        "blocked": refs(&[&child]),
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

/// The author of the entry a closure cuts.
fn cut_below_an_own_entry_requeues_it() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, op_draft(first, 0x831));
    let m2 = w.log.append(&w.m, 1, op_draft(first, 0x832));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices = vec![slot(&w.m, 2)];
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let again = op_draft(second.entry_ref.entry_hash, 0x832);
    let again = w.log.append(&w.m, 2, again);
    let mut s = Scenario::new(
        "cut_below_an_own_entry_requeues_it",
        "a server that lost a manifest takes it again below an entry it has accepted since: at the author of that entry it goes back to the queue, the space is sound, and the entry goes again in the new segment with its op_id",
        &w,
    );
    s.own(&w.m);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&m2, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, "cut_stale");
    s.settle(&m2, REQUEUED);
    s.entry(&again, APPLIED, "log_reference_unknown");
    s.changes = Some(json!({
        "rolled_back": refs(&[&m2]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn late_placement_reorders_stream() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let a = w
        .log
        .append(&w.o, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let b = w
        .log
        .append(&w.p, 1, Draft::ordinary(first, id(STREAM), vec![]));
    // The late one comes first in Kahn's order.
    let (early, late) = if a.entry_ref.entry_hash < b.entry_ref.entry_hash {
        (b, a)
    } else {
        (a, b)
    };
    let parents = vec![OpRef {
        device_id: late.entry.chain.device_id,
        op_id: late.entry.op_id,
    }];
    let child = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), parents));
    let mut s = Scenario::new(
        "late_placement_reorders_stream",
        "a parent that comes late takes its place in Kahn's order before entries already applied: the stream is ordered again",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&early, APPLIED, ACCEPTED);
    s.entry(&child, WAITING, ACCEPTED);
    s.entry(&late, APPLIED, ACCEPTED);
    s.settle(&child, APPLIED);
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn withheld_closure_reference() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    // Not given to the client.
    let unseen = w
        .log
        .append(&w.m, 1, Draft::ordinary(first, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &unseen.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "withheld_closure_reference",
        "a manifest closes a segment at an entry the client never got: past the server's head the space is withheld",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, "cut_stale");
    s.reached_server_head();
    s.cases("withheld")
}

/// `m` signs two entries, and another one in the place of the first (`under`)
/// or of the second; `o` closes the chain on the second.
fn another_entry_and_a_closure(under: bool) -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let draft = |op| Draft {
        op_id: Some(id(op)),
        ..Draft::ordinary(first, id(STREAM), vec![])
    };
    let mut other_first = w.log.clone();
    let other_first = other_first.append(&w.m, 1, draft(0x911));
    // Not given to the client.
    w.log.append(&w.m, 1, draft(0x912));
    let other_second = w.log.sign(&w.m, 1, draft(0x913));
    let second = w.log.append(&w.m, 1, draft(0x914));
    let close = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &second.entry_ref)];
    });
    let close = w.log.append(&w.o, 1, close);
    let mut s = if under {
        Scenario::new(
            "another_entry_under_a_closure",
            "a server serves another first entry of a segment than the one under the entry its closure names: a fork, not only an entry refused for its link",
            &w,
        )
    } else {
        Scenario::new(
            "another_entry_at_a_closure_over_a_gap",
            "a server serves another entry at the place of a closure than the one it names, and not the entry under both: a fork at once, not only once the gap is filled",
            &w,
        )
    };
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    if under {
        s.entry(&other_first, APPLIED, ACCEPTED);
        s.entry(&second, "rejected:log_chain_mismatch", "log_chain_mismatch");
    } else {
        s.entry(&other_second, WAITING, "log_chain_mismatch");
    }
    s.entry(&close, WAITING, "cut_stale");
    s.cases("integrity_error:log_fork")
}

/// `o`'s checkpoint, and `p`'s manifest over it that takes `o` out, closing
/// its chain at an entry the client is never given.
fn revocation_over_a_checkpoint(w: &mut World) -> [Signed; 3] {
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let frontier = heads_of(w, &genesis_chains(w));
    let point = point_by_o(w, 1, None, mh, frontier, &[&genesis]);
    let mut draft = op_draft(mh, 0x901);
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let unseen = w.log.append(&w.o, 1, draft);
    let mut draft = after(w, &genesis, |next| {
        next.members.remove(0);
        next.closed_chains = vec![plain_closure(chain(&w.o, 1), &unseen.entry_ref)];
    });
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let revocation = w.log.append(&w.p, 1, draft);
    [genesis, point, revocation]
}

fn revocation_waits_for_its_checkpoint(at_head: bool) -> Vec<Value> {
    let mut w = World::new();
    let [genesis, _, revocation] = revocation_over_a_checkpoint(&mut w);
    let (name, description, health) = if at_head {
        (
            "revocation_without_its_checkpoint_withheld",
            "a revocation whose checkpoint was not given waits; past the server's head the space is withheld, and the device writes nothing",
            "withheld",
        )
    } else {
        (
            "revocation_without_its_checkpoint",
            "a revocation whose checkpoint was not given yet waits: before the server's head too the device writes nothing under the manifest before it",
            "ok",
        )
    };
    let mut s = Scenario::new(name, description, &w);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&revocation, WAITING, "log_reference_unknown");
    if at_head {
        s.reached_server_head();
    }
    s.unfinished = !at_head;
    s.write = Some("manifest_pending");
    s.cases(health)
}

fn revocation_with_a_withheld_anchor(checkpoint_first: bool) -> Vec<Value> {
    let mut w = World::new();
    let [genesis, point, revocation] = revocation_over_a_checkpoint(&mut w);
    let mut s = if checkpoint_first {
        Scenario::new(
            "revocation_with_a_withheld_anchor",
            "a revocation closes the chain of its own checkpoint at an entry the client is never given; the checkpoint came first, so both apply, and past the server's head the space is withheld and stopped",
            &w,
        )
    } else {
        Scenario::new(
            "revocation_with_a_withheld_anchor_before_its_checkpoint",
            "the same revocation given before its checkpoint: both wait for the anchor, and the device writes nothing",
            &w,
        )
    };
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    if checkpoint_first {
        s.entry(&point, APPLIED, ACCEPTED);
        s.entry(&revocation, APPLIED, "cut_stale");
        s.states.insert("1".into(), state_hash(&point));
    } else {
        s.entry(&revocation, WAITING, "log_reference_unknown");
        s.entry(&point, WAITING, ACCEPTED);
        s.write = Some("manifest_pending");
    }
    s.reached_server_head();
    s.cases("withheld")
}

/// `p` takes `o` out, and `o` closes `p`'s chain at its start, both over
/// `genesis`: two manifests of one level.
fn revocation_and_rival(w: &World, genesis: &Signed) -> [Draft; 2] {
    let revocation = after(w, genesis, |next| {
        next.members.remove(0);
        next.closed_chains = vec![plain_closure(chain(&w.o, 1), &w.log.head(&chain(&w.o, 1)))];
    });
    let rival = after(w, genesis, |next| {
        next.members[3].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.p, 1), &chain_start(chain(&w.p, 1)))];
    });
    [revocation, rival]
}

fn revocation_waits_beside_its_rival(at_head: bool) -> Vec<Value> {
    let mut w = World::new();
    w.genesis_section.members[1] = member([0xB2; 32], Role::Owner, vec![slot(&w.m, 1)]);
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    // Not given to the client.
    let frontier = heads_of(&w, &genesis_chains(&w));
    let point = point_draft(1, None, mh, frontier, &[&genesis]);
    let point = w.log.append(&w.m, 1, point);
    let [mut revocation, rival] = revocation_and_rival(&w, &genesis);
    revocation.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let revocation = w.log.append(&w.p, 1, revocation);
    let rival = w.log.append(&w.o, 1, rival);
    let (name, description, health) = if at_head {
        (
            "revocation_beside_its_rival_withheld",
            "a revocation waits for its checkpoint, and the device it takes out has closed the chain of its signer at the same level: that does not cut it, so past the server's head the space is withheld and the device writes nothing",
            "withheld",
        )
    } else {
        (
            "revocation_beside_its_rival",
            "a revocation waits for its checkpoint, and the device it takes out has closed the chain of its signer at the same level: closures of one level do not cut, so the revocation waits on and the device writes nothing",
            "ok",
        )
    };
    let mut s = Scenario::new(name, description, &w);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&revocation, WAITING, "log_reference_unknown");
    s.entry(&rival, APPLIED, ACCEPTED);
    if at_head {
        s.reached_server_head();
    }
    s.unfinished = !at_head;
    s.write = Some("manifest_pending");
    s.cases(health)
}

fn revocation_over_an_edit_its_rival_cuts() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let edit = op_draft(genesis.entry_ref.entry_hash, 0x902);
    let edit = w.log.append(&w.p, 1, edit);
    let [revocation, rival] = revocation_and_rival(&w, &genesis);
    let revocation = w.log.append(&w.p, 1, revocation);
    let rival = w.log.append(&w.o, 1, rival);
    let mut s = Scenario::new(
        "revocation_over_an_edit_its_rival_cuts",
        "a server serves a revocation and a manifest of the same level by the device it takes out, which closes the chain of the revocation's signer below an edit under it: that does not cut the revocation, and two manifests of one level are an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&edit, APPLIED, ACCEPTED);
    s.entry(&revocation, APPLIED, ACCEPTED);
    s.entry(&rival, "rejected:manifest_stale", "manifest_stale");
    // The rules alone take the rival first: the last manifest the device had
    // is not among those they accept.
    s.write = Some("manifest_pending");
    s.cases("integrity_error:manifest_stale")
}

fn cut_entry_names_a_revocation_not_given() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let [revocation, rival] = revocation_and_rival(&w, &genesis);
    // Given to nobody.
    let revocation = w.log.append(&w.p, 1, revocation);
    let edit = op_draft(revocation.entry_ref.entry_hash, 0x905);
    let edit = w.log.append(&w.p, 1, edit);
    let rival = w.log.append(&w.o, 1, rival);
    let mut s = Scenario::new(
        "cut_entry_names_a_revocation_not_given",
        "the server keeps a revocation back, and the device it takes out closes the chain of its signer: the closure cuts the edit that names the revocation, but the edit still tells of a manifest that is not here, so the device writes nothing",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&edit, WAITING, "log_reference_unknown");
    s.entry(&rival, APPLIED, ACCEPTED);
    s.settle(&edit, AFTER_CUT);
    s.write = Some("manifest_pending");
    s.cases("ok")
}

fn fork_closure_over_a_revocation() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let edit = op_draft(genesis.entry_ref.entry_hash, 0x903);
    let edit = w.log.sign(&w.p, 1, edit);
    let [revocation, mut rival] = revocation_and_rival(&w, &genesis);
    let revocation = w.log.sign(&w.p, 1, revocation);
    w.log.advance(&edit.entry_ref);
    if let Section::Manifest(next) = &mut rival.section {
        let c = chain(&w.p, 1);
        let start = entry::chain_genesis(&id(SPACE), 1, &c);
        next.closed_chains = vec![fork_closure(c, 0, start, 1, &edit, &revocation)];
    }
    let rival = w.log.append(&w.o, 1, rival);
    let mut s = Scenario::new(
        "fork_closure_over_a_revocation",
        "the device a revocation takes out closes the chain of its signer as forked, with the revocation as one of the two entries of the proof: a closure cuts no manifest of its own level, so it does not end such a fork; the server refuses it, and one it served is an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&edit, APPLIED, ACCEPTED);
    s.evidence(&revocation);
    s.entry(&rival, "rejected:fork_proof_invalid", "fork_proof_invalid");
    s.cases("integrity_error:fork_proof_invalid")
}

/// The same after a restart, and the device is taken out.
fn cut_below_a_pinned_own_entry_requeues_it() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, op_draft(first, 0x833));
    let m2 = w.log.append(&w.m, 1, op_draft(first, 0x834));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "cut_below_a_pinned_own_entry_requeues_it",
        "a closure cuts an entry that its author had confirmed in an earlier session, and leaves the device no segment: the entry goes back to the queue all the same, and that is no integrity error; the server refuses such a closure as stale",
        &w,
    );
    s.own(&w.m);
    let heads = [genesis.entry_ref, m2.entry_ref];
    s.input.insert("pins".into(), pins_value(&heads, &genesis));
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&m2, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, "cut_stale");
    s.settle(&m2, REQUEUED);
    // The head of an earlier session never goes back.
    s.pins_from = Some(vec![genesis, m1, m2.clone(), second]);
    s.reached_server_head();
    s.changes = Some(json!({
        "rolled_back": refs(&[&m2]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn closure_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(self_closure_owner_downgrades_self());
    cases.extend(self_closure_last_device());
    cases.extend(entry_after_cut_old_manifest_hash());
    cases.extend(cut_below_owner_seen());
    cases.extend(readmit_new_segment());
    cases.extend(chain_fork_integrity_error());
    cases.extend(fork_closure_with_proof());
    cases.extend(fork_closure_without_evidence());
    cases.extend(fork_closure_too_deep());
    cases.extend(fork_from_p08_attempts_requeues_records());
    cases.extend(restore_from_backup());
    cases.extend(retroactive_closure_rolls_back());
    cases.extend(cut_below_an_own_entry_requeues_it());
    cases.extend(cut_below_a_pinned_own_entry_requeues_it());
    cases.extend(late_placement_reorders_stream());
    cases.extend(withheld_closure_reference());
    cases.extend(another_entry_and_a_closure(true));
    cases.extend(another_entry_and_a_closure(false));
    cases.extend(revocation_waits_for_its_checkpoint(false));
    cases.extend(revocation_waits_for_its_checkpoint(true));
    cases.extend(revocation_with_a_withheld_anchor(true));
    cases.extend(revocation_with_a_withheld_anchor(false));
    cases.extend(revocation_waits_beside_its_rival(false));
    cases.extend(revocation_waits_beside_its_rival(true));
    cases.extend(revocation_over_an_edit_its_rival_cuts());
    cases.extend(cut_entry_names_a_revocation_not_given());
    cases.extend(fork_closure_over_a_revocation());
    cases
}

// Checkpoints, generation close and pins (2a «Контрольная точка»,
// «generation-close», «Закрепления клиента»).

/// The heads of `chains` now, in chain order.
fn heads_of(w: &World, chains: &[ChainId]) -> Vec<EntryRef> {
    let mut heads: Vec<EntryRef> = chains.iter().map(|c| w.log.head(c)).collect();
    heads.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
    heads
}

/// The open chains of the world's genesis.
fn genesis_chains(w: &World) -> Vec<ChainId> {
    vec![
        chain(&w.o, 1),
        chain(&w.p, 1),
        chain(&w.m, 1),
        chain(&w.r, 1),
    ]
}

/// The state of a set: its admissible ordinary entries.
fn state_of(set: &[&Signed]) -> Vec<u8> {
    let mut list: Vec<(EntryRef, &entry::LogEntry)> = set
        .iter()
        .filter(|s| s.entry.content_kind < 0x80)
        .map(|s| (s.entry_ref, &s.entry))
        .collect();
    list.sort_by_key(|(r, _)| (r.chain.device_id, r.chain.chain_segment, r.position));
    state::compute_state(&list, None).encode().expect("a state")
}

/// A checkpoint after `prev` (its hash), naming `manifest_hash`, over
/// `frontier`, whose set holds `set`.
fn point_draft(
    seq: u64,
    prev: Option<[u8; 32]>,
    manifest_hash: [u8; 32],
    frontier: Vec<EntryRef>,
    set: &[&Signed],
) -> Draft {
    let state = state_of(set);
    let section = CheckpointSection {
        checkpoint_seq: seq,
        prev_checkpoint_hash: prev.unwrap_or(checkpoint::checkpoint_genesis(&id(SPACE), 1)),
        frontier,
        replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    let mut d = Draft::control(
        entry::KIND_CHECKPOINT,
        manifest_hash,
        Section::Checkpoint(section),
    );
    d.checkpoint_ref = prev;
    d
}

/// The same by `o`.
fn point_by_o(
    w: &mut World,
    seq: u64,
    prev: Option<[u8; 32]>,
    manifest_hash: [u8; 32],
    frontier: Vec<EntryRef>,
    set: &[&Signed],
) -> Signed {
    let draft = point_draft(seq, prev, manifest_hash, frontier, set);
    w.log.append(&w.o, 1, draft)
}

/// Two roots of the stream: the second, with the lower hash, goes first.
fn reordered_stream() -> Value {
    json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    })
}

fn state_hash(s: &Signed) -> Value {
    let Section::Checkpoint(c) = &s.entry.section else {
        unreachable!("a checkpoint")
    };
    hex_of(&c.state_sha256)
}

fn in_stream(manifest_hash: [u8; 32], stream: u128, op: u128, parents: Vec<OpRef>) -> Draft {
    let mut d = Draft::ordinary(manifest_hash, id(stream), parents);
    d.op_id = Some(id(op));
    d
}

fn op_ref(signer: &Signer, op: u128) -> OpRef {
    OpRef {
        device_id: signer.device_id(),
        op_id: id(op),
    }
}

fn checkpoint_state_full() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    // Stream 0x50: two roots, a branch on one, a snapshot on the branch, and
    // an entry whose parent never came. They are given in the order of the
    // stream.
    let a = w.log.append(&w.m, 1, in_stream(g, STREAM, 0xA1, vec![]));
    let d = in_stream(g, STREAM, 0, vec![]);
    let b = grind_by(&mut w.log, &w.m, &d, 0x1_0000, |s| below(&a, s));
    let d = in_stream(g, STREAM, 0, vec![op_ref(&w.m, 0xA1)]);
    let c = grind_by(&mut w.log, &w.p, &d, 0x2_0000, |s| below(&b, s));
    let on_c = OpRef {
        device_id: w.p.device_id(),
        op_id: c.entry.op_id,
    };
    let mut snap = in_stream(g, STREAM, 0xA4, vec![on_c]);
    snap.content_kind = entry::KIND_SNAPSHOT;
    let snap = w.log.append(&w.o, 1, snap);
    let unplaced = w.log.append(
        &w.m,
        1,
        in_stream(g, STREAM, 0xA5, vec![op_ref(&w.m, 0xFF)]),
    );
    // Stream 0x51: a cycle.
    let e = w.log.append(
        &w.m,
        1,
        in_stream(g, STREAM + 1, 0xB1, vec![op_ref(&w.p, 0xB2)]),
    );
    let f = w.log.append(
        &w.p,
        1,
        in_stream(g, STREAM + 1, 0xB2, vec![op_ref(&w.m, 0xB1)]),
    );
    // Stream 0x52: a parent of another stream.
    let cross = w.log.append(
        &w.p,
        1,
        in_stream(g, STREAM + 2, 0xC1, vec![op_ref(&w.m, 0xA1)]),
    );
    // Stream 0x53: a CRDT update, out of the graph; 0x54: an unknown kind.
    let mut crdt = in_stream(g, STREAM + 3, 0xD1, vec![]);
    crdt.content_kind = 0x02;
    let crdt = w.log.append(&w.m, 1, crdt);
    let mut unknown = in_stream(g, STREAM + 4, 0xE1, vec![]);
    unknown.content_kind = 0x04;
    let unknown = w.log.append(&w.p, 1, unknown);
    let frontier = heads_of(&w, &genesis_chains(&w));
    let set = [
        &genesis, &a, &b, &c, &snap, &unplaced, &e, &f, &cross, &crdt, &unknown,
    ];
    let point = point_by_o(&mut w, 1, None, g, frontier, &set);
    let mut s = Scenario::new(
        "checkpoint_state_branches_unplaced_cycle_cross_stream_version_vector_unknown_kind_snapshot",
        "a checkpoint whose state has branches, an entry whose parent never came, a cycle, a parent of another stream, a stream out of the graph, an unknown kind and a snapshot; the server takes neither 0x02 nor 0x04, and so not the checkpoint",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    for x in [&a, &b, &c, &snap] {
        s.entry(x, APPLIED, ACCEPTED);
    }
    s.entry(&unplaced, WAITING, ACCEPTED);
    s.entry(&e, WAITING, ACCEPTED);
    s.entry(&f, "blocked_causal_history", ACCEPTED);
    s.settle(&e, "blocked_causal_history");
    s.entry(&cross, "blocked_causal_history", ACCEPTED);
    s.entry(&crdt, APPLIED, "log_kind_not_accepted");
    s.entry(&unknown, APPLIED, "log_kind_not_accepted");
    s.entry(&point, APPLIED, "log_reference_unknown");
    s.states.insert("1".into(), state_hash(&point));
    // The parent of `unplaced` would be withheld at the head.
    s.unfinished = true;
    // Only `e` moved into blocked: `f` and `cross` were blocked from the start.
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": refs(&[&e]),
        "reordered_streams": [],
    }));
    s.cases("ok")
}

fn checkpoint_after_closure_removed() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let mh2 = second.entry_ref.entry_hash;
    let frontier = heads_of(&w, &genesis_chains(&w));
    let p1 = point_by_o(&mut w, 1, None, mh2, frontier, &[&genesis, &m1, &second]);
    let mut draft = after(&w, &second, |next| next.closed_chains.clear());
    draft.checkpoint_ref = Some(p1.entry_ref.entry_hash);
    let third = w.log.append(&w.o, 1, draft);
    let open = vec![chain(&w.o, 1), chain(&w.p, 1), chain(&w.r, 1)];
    let frontier = heads_of(&w, &open);
    let p2 = point_by_o(
        &mut w,
        2,
        Some(p1.entry_ref.entry_hash),
        third.entry_ref.entry_hash,
        frontier,
        &[&genesis, &m1, &second, &p1, &third],
    );
    let mut s = Scenario::new(
        "checkpoint_after_closure_removed",
        "a checkpoint covers a closed segment up to its closure; a manifest removes the covered closure, and the next checkpoint leaves the segment out of its frontier",
        &w,
    );
    for x in [&genesis, &m1, &second, &p1, &third, &p2] {
        s.entry(x, APPLIED, ACCEPTED);
    }
    s.states.insert("1".into(), state_hash(&p1));
    s.states.insert("2".into(), state_hash(&p2));
    s.cases("ok")
}

/// `m` leaves by its own manifest right past the last checkpoint, and the next
/// manifest removes that closure; with `back` it admits `m` again, which writes
/// in its new segment. The next checkpoint and the close of the generation.
fn checkpoint_after_self_closure_removed(back: bool) -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let frontier = heads_of(&w, &genesis_chains(&w));
    let p1 = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &m1]);
    let over = Some(p1.entry_ref.entry_hash);
    let mut draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    draft.checkpoint_ref = over;
    let second = w.log.append(&w.m, 1, draft);
    let mut draft = after(&w, &second, |next| {
        next.closed_chains.clear();
        if back {
            next.members[1].devices = vec![slot(&w.m, 3)];
        }
    });
    draft.checkpoint_ref = over;
    let third = w.log.append(&w.o, 1, draft);
    let mh3 = third.entry_ref.entry_hash;
    let mut open = vec![chain(&w.o, 1), chain(&w.p, 1), chain(&w.r, 1)];
    let mut set = vec![&genesis, &m1, &p1, &second, &third];
    let m2;
    if back {
        m2 = w
            .log
            .append(&w.m, 3, in_stream(mh3, STREAM + 1, 0xA70, vec![]));
        open.push(chain(&w.m, 3));
        set.push(&m2);
    }
    let frontier = heads_of(&w, &open);
    let p2 = point_by_o(&mut w, 2, over, mh3, frontier, &set);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh3, Section::GenerationClose);
    d.checkpoint_ref = Some(p2.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let next = next_genesis_edited(&w, &close, &w.o, 2, 0xA71, |next| {
        if !back {
            next.members[1].devices.clear();
        }
    });
    let (name, description) = if back {
        (
            "checkpoint_after_self_closure_removed_by_a_return",
            "a device leaves by its own manifest right past the last checkpoint, and the manifest that admits it again removes the closure: the next checkpoint covers the old segment with that manifest, though its frontier names only the new one, and the generation closes",
        )
    } else {
        (
            "checkpoint_after_self_closure_removed",
            "a device leaves by its own manifest right past the last checkpoint, and the next manifest removes the closure: the next checkpoint covers the segment with that manifest, though its frontier does not name it, and the generation closes",
        )
    };
    let mut s = Scenario::new(name, description, &w);
    for x in set {
        s.entry(x, APPLIED, ACCEPTED);
    }
    s.entry_in(&p2, APPLIED, ACCEPTED, 1);
    s.entry_in(&close, APPLIED, ACCEPTED, 1);
    s.next_genesis(&next, ACCEPTED, 1);
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.states.insert("1".into(), state_hash(&p1));
    s.states.insert("2".into(), state_hash(&p2));
    s.cases("ok")
}

fn checkpoint_below_a_self_closure() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let start = w.log.head(&chain(&w.m, 1));
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let second = w.log.append(&w.m, 1, draft);
    let third = w.log.append(&w.o, 1, after(&w, &second, |_| {}));
    let mut frontier = heads_of(&w, &genesis_chains(&w));
    for head in frontier.iter_mut() {
        if head.chain == start.chain {
            *head = start;
        }
    }
    let mh3 = third.entry_ref.entry_hash;
    let point = point_by_o(&mut w, 1, None, mh3, frontier, &[&genesis, &third]);
    let mut s = Scenario::new(
        "checkpoint_below_a_self_closure",
        "a frontier below the place a device closed its own segment at covers no manifest of that segment, and the next manifest names it: not causally closed",
        &w,
    );
    s.order_sensitive = true;
    for x in [&genesis, &m1, &second, &third] {
        s.entry(x, APPLIED, ACCEPTED);
    }
    s.entry(
        &point,
        "rejected:checkpoint_not_closed",
        "checkpoint_not_closed",
    );
    s.cases("integrity_error:checkpoint_not_closed")
}

fn fork_below_checkpoint_frontier() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let mut backup = w.log.clone();
    // Below `m1` in the stream: the second root goes first.
    let d = op_draft(g, 0);
    let a = grind_by(&mut w.log, &w.m, &d, 0x1_0000, |s| below(s, &m1));
    let frontier = heads_of(&w, &genesis_chains(&w));
    let p1 = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &m1, &a]);
    let b = backup.append(&w.m, 1, op_draft(g, 0x841));
    let mut draft = after(&w, &genesis, |next| {
        next.members[1].devices = vec![slot(&w.m, 2)];
        next.closed_chains = vec![fork_closure(
            chain(&w.m, 1),
            1,
            m1.entry_ref.entry_hash,
            2,
            &a,
            &b,
        )];
    });
    draft.checkpoint_ref = Some(p1.entry_ref.entry_hash);
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "fork_below_checkpoint_frontier",
        "a fork at a position a checkpoint's frontier covers cannot be closed: the closure is below the history, and only a new generation ends the fork",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.entry(&p1, APPLIED, ACCEPTED);
    s.entry(&b, WAITING, "log_chain_mismatch");
    s.evidence(&b);
    s.entry(&second, "rejected:cut_below_history", "cut_below_history");
    s.states.insert("1".into(), state_hash(&p1));
    s.changes = Some(reordered_stream());
    s.cases("integrity_error:cut_below_history")
}

/// A checkpoint by `o` over the genesis heads, with `edit` applied to its
/// section before it is signed.
fn edited_point(
    w: &mut World,
    genesis: &Signed,
    set: &[&Signed],
    edit: impl FnOnce(&mut CheckpointSection),
) -> Signed {
    let state = state_of(set);
    let mut section = CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: checkpoint::checkpoint_genesis(&id(SPACE), 1),
        frontier: heads_of(w, &genesis_chains(w)),
        replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    edit(&mut section);
    let d = Draft::control(
        entry::KIND_CHECKPOINT,
        genesis.entry_ref.entry_hash,
        Section::Checkpoint(section),
    );
    w.log.append(&w.o, 1, d)
}

fn mismatching_checkpoint_cloud() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let point = edited_point(&mut w, &genesis, &[&genesis, &m1], |c| {
        c.state_sha256 = [0x5A; 32];
    });
    let mut s = Scenario::new(
        "mismatching_checkpoint_cloud",
        "a checkpoint whose state is not the one its set gives: the server refuses it, and one served anyway is an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(
        &point,
        "rejected:checkpoint_mismatch",
        "checkpoint_mismatch",
    );
    s.cases("integrity_error:checkpoint_mismatch")
}

fn checkpoint_not_owner() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let state = state_of(&[&genesis]);
    let section = CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: checkpoint::checkpoint_genesis(&id(SPACE), 1),
        frontier: heads_of(&w, &genesis_chains(&w)),
        replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    let point = w.log.append(
        &w.m,
        1,
        Draft::control(entry::KIND_CHECKPOINT, g, Section::Checkpoint(section)),
    );
    let mut s = Scenario::new(
        "checkpoint_not_owner",
        "an editor's checkpoint: only an owner's device makes one",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(
        &point,
        "rejected:log_author_not_permitted",
        "log_author_not_permitted",
    );
    s.cases("ok")
}

fn checkpoint_regressed() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let lower = heads_of(&w, &genesis_chains(&w));
    // Below `m1` in the stream: the second root goes first.
    let d = Draft::ordinary(g, id(STREAM), vec![]);
    let m2 = grind_by(&mut w.log, &w.m, &d, 0x1_0000, |s| below(s, &m1));
    let frontier = heads_of(&w, &genesis_chains(&w));
    let p1 = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &m1, &m2]);
    // The second frontier names `m` lower than the first; the own chain moves on.
    let mut frontier = lower;
    for head in frontier.iter_mut() {
        if head.chain == chain(&w.o, 1) {
            *head = w.log.head(&chain(&w.o, 1));
        }
    }
    let p2 = point_by_o(
        &mut w,
        2,
        Some(p1.entry_ref.entry_hash),
        g,
        frontier,
        &[&genesis, &m1, &m2, &p1],
    );
    let mut s = Scenario::new(
        "checkpoint_regressed",
        "a checkpoint whose frontier names a chain lower than the checkpoint before",
        &w,
    );
    s.order_sensitive = true;
    for x in [&genesis, &m1, &m2, &p1] {
        s.entry(x, APPLIED, ACCEPTED);
    }
    s.entry(&p2, "rejected:checkpoint_regressed", "checkpoint_regressed");
    s.states.insert("1".into(), state_hash(&p1));
    s.changes = Some(reordered_stream());
    s.cases("integrity_error:checkpoint_regressed")
}

fn checkpoint_not_closed() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let p1 = w
        .log
        .append(&w.p, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let lower = heads_of(&w, &genesis_chains(&w));
    // The three roots are given in the order of the stream.
    let mut d = Draft::ordinary(g, id(STREAM), vec![]);
    let p2 = grind_by(&mut w.log, &w.p, &d, 0x1_0000, |s| below(&p1, s));
    d.seen_heads = vec![p2.entry_ref];
    let m1 = grind_by(&mut w.log, &w.m, &d, 0x2_0000, |s| below(&p2, s));
    // `m`'s head is in the frontier, `p`'s is not: `m1` names what the set lacks.
    let mut frontier = lower;
    for head in frontier.iter_mut() {
        if head.chain == chain(&w.m, 1) {
            *head = m1.entry_ref;
        }
    }
    let point = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &p1, &m1]);
    let mut s = Scenario::new(
        "checkpoint_not_closed",
        "a checkpoint whose set holds an entry naming one outside the set: not causally closed",
        &w,
    );
    s.order_sensitive = true;
    for x in [&genesis, &p1, &p2, &m1] {
        s.entry(x, APPLIED, ACCEPTED);
    }
    s.entry(
        &point,
        "rejected:checkpoint_not_closed",
        "checkpoint_not_closed",
    );
    s.cases("integrity_error:checkpoint_not_closed")
}

fn space_state_full() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let first = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let second = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM + 1), vec![]));
    // Room for the state with the first stream, not for a second one.
    let limit = state_of(&[&genesis, &first]).len() as u64;
    let mut s = Scenario::new(
        "space_state_full",
        "the server refuses an entry after which the state of the next checkpoint would pass the limit; the client has no limit to keep",
        &w,
    );
    s.input.insert("state_limit".into(), json!(limit));
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&first, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, "space_state_full");
    s.cases("ok")
}

/// The last checkpoint and the generation close of generation 1, with `m`'s
/// entry after it; the world and its genesis.
fn closed_generation() -> (World, Signed, Signed, Signed, Signed, Signed) {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let frontier = heads_of(&w, &genesis_chains(&w));
    let point = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &m1]);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let mut d = Draft::ordinary(g, id(STREAM), vec![]);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let late = w.log.append(&w.m, 1, d);
    (w, genesis, m1, point, close, late)
}

/// The genesis of generation 2 after `close`: the members of the world's
/// genesis at `epoch`, signed by `signer` with the op id `op`.
fn next_genesis_of(w: &World, close: &Signed, signer: &Signer, epoch: u32, op: u128) -> Signed {
    next_genesis_edited(w, close, signer, epoch, op, |_| {})
}

/// The same, changed by `edit`.
fn next_genesis_edited(
    w: &World,
    close: &Signed,
    signer: &Signer,
    epoch: u32,
    op: u128,
    edit: impl FnOnce(&mut ManifestSection),
) -> Signed {
    let mut section = w.genesis_section.clone();
    section.prev_manifest_hash =
        manifest::manifest_genesis(&id(SPACE), 2, &close.entry_ref.entry_hash);
    section.key_epoch = epoch;
    section.epoch_key_commitment = World::commitment(epoch);
    edit(&mut section);
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    )
    .in_epoch(epoch);
    d.op_id = Some(id(op));
    LogBuilder::new(id(SPACE), 2).append(signer, 1, d)
}

/// The steps of generation 1 up to its close, with `next` in the close's
/// request.
fn close_steps(
    s: &mut Scenario,
    genesis: &Signed,
    m1: &Signed,
    point: &Signed,
    close: &Signed,
    next: &Signed,
    server: &str,
) {
    s.entry(genesis, APPLIED, ACCEPTED);
    s.entry(m1, APPLIED, ACCEPTED);
    s.entry_in(point, APPLIED, server, 1);
    s.entry_in(close, APPLIED, server, 1);
    s.next_genesis(next, server, 1);
    s.states.insert("1".into(), state_hash(point));
}

fn generation_close() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9C0);
    let mut s = Scenario::new(
        "generation_close",
        "the last checkpoint, the generation close and the genesis of the next generation by the close's author, sent together: the server takes all three at once, nothing past the checkpoint's frontier counts in this generation, and the view names the genesis it takes",
        &w,
    );
    close_steps(&mut s, &genesis, &m1, &point, &close, &next, ACCEPTED);
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.cases("ok")
}

fn entry_past_generation_close_served() -> Vec<Value> {
    let (w, genesis, m1, point, close, late) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9C1);
    let mut s = Scenario::new(
        "entry_past_generation_close_served",
        "an entry past the final checkpoint's frontier, which the server refused as of a closed generation, served anyway: the rules would admit it, and an honest server holds nothing past the frontier, an integrity error",
        &w,
    );
    s.order_sensitive = true;
    close_steps(&mut s, &genesis, &m1, &point, &close, &next, ACCEPTED);
    s.entry(&late, AFTER_CUT, "generation_closed");
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.cases("integrity_error:checkpoint_mismatch")
}

fn generation_close_below_a_revocation() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let frontier = heads_of(&w, &genesis_chains(&w));
    // It names a checkpoint that is given to nobody.
    let [mut revocation, _] = revocation_and_rival(&w, &genesis);
    revocation.checkpoint_ref = Some([0x77; 32]);
    let revocation = w.log.append(&w.p, 1, revocation);
    let point = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &m1]);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x904);
    let mut s = Scenario::new(
        "generation_close_below_a_revocation",
        "a revocation waits for its checkpoint, and the device it takes out closes the generation below it: no closure of a manifest cuts the revocation, and an honest server holds nothing past the final frontier, so it is an integrity error while the revocation waits too",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&revocation, WAITING, "log_reference_unknown");
    s.entry_in(&point, APPLIED, ACCEPTED, 1);
    s.entry_in(&close, WAITING, ACCEPTED, 1);
    s.next_genesis(&next, ACCEPTED, 1);
    s.states.insert("1".into(), state_hash(&point));
    s.cases("integrity_error:checkpoint_mismatch")
}

fn generation_close_without_genesis_refused_cloud() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let mut s = Scenario::new(
        "generation_close_without_genesis_refused_cloud",
        "the last checkpoint and the generation close without the genesis of the next generation: the server refuses both, a closed generation without the next one does not exist; the view, which has no genesis either, takes none",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry_in(&point, APPLIED, "checkpoint_mismatch", 1);
    s.entry_in(&close, APPLIED, "checkpoint_mismatch", 1);
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

fn generation_closed_refuses_entries() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9C2);
    let mut w = w;
    // The other owner's manifest after the close, naming the last
    // checkpoint.
    let mut section = w.genesis_section.clone();
    section.manifest_seq = 2;
    section.prev_manifest_hash = genesis.entry_ref.entry_hash;
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        genesis.entry_ref.entry_hash,
        Section::Manifest(section),
    );
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let late = w.log.append(&w.p, 1, d);
    let mut s = Scenario::new(
        "generation_closed_refuses_entries",
        "after the close of a generation the server answers every entry of it with generation_closed, a manifest as well: the device moves to the next generation instead of mending its chain; served anyway, the manifest past the frontier is an integrity error",
        &w,
    );
    s.order_sensitive = true;
    close_steps(&mut s, &genesis, &m1, &point, &close, &next, ACCEPTED);
    s.entry(&late, AFTER_CUT, "generation_closed");
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.cases("integrity_error:checkpoint_mismatch")
}

fn next_generation_genesis_not_by_close_author() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.p, 2, 0x9C3);
    let mut s = Scenario::new(
        "next_generation_genesis_not_by_close_author",
        "the genesis of the next generation signed by another owner of the last manifest, not by the close's author: the server refuses all three entries of the request, the view takes no genesis",
        &w,
    );
    close_steps(
        &mut s,
        &genesis,
        &m1,
        &point,
        &close,
        &next,
        "log_author_not_permitted",
    );
    s.cases("ok")
}

fn next_generation_epoch_out_of_range() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.o, 3, 0x9C4);
    let mut s = Scenario::new(
        "next_generation_epoch_out_of_range",
        "the genesis of the next generation two key epochs above the last one: in the cloud it opens the next epoch, so the server refuses all three entries of the request and the view takes no genesis",
        &w,
    );
    close_steps(
        &mut s,
        &genesis,
        &m1,
        &point,
        &close,
        &next,
        "manifest_change_not_permitted",
    );
    s.cases("ok")
}

/// `p` opens epoch 2 and `o` writes in it; then `o` signs a checkpoint over all
/// of that under the manifest before.
fn checkpoint_under_an_older_manifest() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let rotation = after(&w, &genesis, |next| {
        next.key_epoch = 2;
        next.epoch_key_commitment = World::commitment(2);
    });
    let rotation = w.log.append(&w.p, 1, rotation);
    let op = Draft::ordinary(rotation.entry_ref.entry_hash, id(STREAM), vec![]);
    let op = w.log.append(&w.o, 1, op.in_epoch(2));
    let frontier = heads_of(&w, &genesis_chains(&w));
    let point = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &rotation, &op]);
    let mut s = Scenario::new(
        "checkpoint_under_an_older_manifest",
        "a checkpoint over a manifest that opened epoch 2 and over its author's own entry in it, under the manifest before: the server takes a checkpoint only under the current manifest, and served anyway it is an integrity error, not only an entry whose references go back",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&rotation, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&point, "rejected:manifest_stale", "manifest_stale");
    s.cases("integrity_error:manifest_stale")
}

/// The other owner opens epoch 2; then `o` closes the generation, with the
/// last checkpoint, the close or both under the manifest before that.
fn generation_close_under_an_older_manifest() -> Vec<Value> {
    let ways = [
        (
            "generation_close_under_an_older_manifest",
            "the last checkpoint covers a manifest that opened epoch 2, and it and the close are both under the manifest before; the genesis of the next generation opens the same epoch 2 again: the server refuses all three as stale, and served anyway the checkpoint is an integrity error, so the view takes no genesis",
            false,
            false,
        ),
        (
            "generation_close_checkpoint_under_an_older_manifest",
            "the last checkpoint covers a manifest that opened epoch 2 and is under the one before, the close is under the new one: the server refuses all three as stale, and served anyway the checkpoint is an integrity error",
            false,
            true,
        ),
        (
            "generation_close_alone_under_an_older_manifest",
            "the last checkpoint is under the last manifest, the close right after it under the one before: the server refuses all three as stale, and served anyway the close is an integrity error, not only an entry whose references go back",
            true,
            false,
        ),
    ];
    let mut cases = Vec::new();
    for (n, (name, description, k_new, x_new)) in ways.into_iter().enumerate() {
        let mut w = World::new();
        let genesis = w.genesis();
        let g = genesis.entry_ref.entry_hash;
        let m1 = w
            .log
            .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
        let rotation = after(&w, &genesis, |next| {
            next.key_epoch = 2;
            next.epoch_key_commitment = World::commitment(2);
        });
        let rotation = w.log.append(&w.p, 1, rotation);
        let under = |new: bool| match new {
            true => (rotation.entry_ref.entry_hash, 2),
            false => (g, 1),
        };
        let frontier = heads_of(&w, &genesis_chains(&w));
        let (named, epoch) = under(k_new);
        let point = point_draft(1, None, named, frontier, &[&genesis, &m1, &rotation]);
        let point = w.log.append(&w.o, 1, point.in_epoch(epoch));
        let (named, epoch) = under(x_new);
        let mut d = Draft::control(
            entry::KIND_GENERATION_CLOSE,
            named,
            Section::GenerationClose,
        );
        d.checkpoint_ref = Some(point.entry_ref.entry_hash);
        let close = w.log.append(&w.o, 1, d.in_epoch(epoch));
        let next = next_genesis_of(&w, &close, &w.o, epoch + 1, 0x9D0 + n as u128);
        let mut s = Scenario::new(name, description, &w);
        // The space stops: what came before the close stays applied.
        s.order_sensitive = true;
        s.entry(&genesis, APPLIED, ACCEPTED);
        s.entry(&m1, APPLIED, ACCEPTED);
        s.entry(&rotation, APPLIED, ACCEPTED);
        let refused = "rejected:manifest_stale";
        let taken = if k_new { APPLIED } else { refused };
        s.entry_in(&point, taken, "manifest_stale", 1);
        s.entry_in(&close, refused, "manifest_stale", 1);
        s.next_genesis(&next, "manifest_stale", 1);
        if k_new {
            s.states.insert("1".into(), state_hash(&point));
        }
        cases.extend(s.cases("integrity_error:manifest_stale"));
    }
    cases
}

/// `o` closes the generation with a checkpoint the server had before; since
/// then `p` closed its own chain where the frontier of that checkpoint stands.
fn generation_close_with_an_earlier_checkpoint() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let frontier = heads_of(&w, &genesis_chains(&w));
    let point = point_by_o(&mut w, 1, None, g, frontier, &[&genesis, &m1]);
    let end = w.log.head(&chain(&w.p, 1));
    let mut own = after(&w, &genesis, |next| {
        let slots = next.members.iter_mut().flat_map(|m| &mut m.devices);
        for slot in slots.filter(|slot| slot.device_id == end.chain.device_id) {
            slot.chain_segment = 2;
        }
        next.closed_chains.push(Closed {
            chain: end.chain,
            position: end.position,
            entry_hash: end.entry_hash,
            fork: None,
        });
    });
    own.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let own = w.log.append(&w.p, 1, own);
    let named = own.entry_ref.entry_hash;
    let mut d = Draft::control(
        entry::KIND_GENERATION_CLOSE,
        named,
        Section::GenerationClose,
    );
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9D8);
    let mut s = Scenario::new(
        "generation_close_with_an_earlier_checkpoint",
        "the server took a checkpoint, and then a manifest that closes its own chain where the frontier of that checkpoint stands; the generation is closed with the same checkpoint and a close under the new manifest: the server refuses all three as stale, though nothing stands past the frontier, and served anyway the close is an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&point, APPLIED, ACCEPTED);
    s.entry(&own, APPLIED, ACCEPTED);
    s.entry_in(&point, APPLIED, "manifest_stale", 1);
    s.entry_in(&close, "rejected:manifest_stale", "manifest_stale", 1);
    s.next_genesis(&next, "manifest_stale", 1);
    s.states.insert("1".into(), state_hash(&point));
    s.cases("integrity_error:manifest_stale")
}

fn generation_close_by_ordinary_entries_refused() -> Vec<Value> {
    let (mut w, genesis, m1, _, _, _) = closed_generation();
    let g = genesis.entry_ref.entry_hash;
    // A fresh world: the checkpoint and the close of `closed_generation`
    // are not in this log; the editor writes in their places.
    w.log = LogBuilder::new(id(SPACE), 1);
    w.log.advance(&genesis.entry_ref);
    w.log.advance(&m1.entry_ref);
    let ordinary = |op: u128| {
        let mut d = Draft::ordinary(g, id(STREAM), vec![]);
        d.op_id = Some(id(op));
        d
    };
    let a = w.log.append(&w.m, 1, ordinary(0x9CB));
    let b = w.log.append(&w.m, 1, ordinary(0x9CC));
    let next = next_genesis_of(&w, &b, &w.m, 2, 0x9C8);
    let mut s = Scenario::new(
        "generation_close_by_ordinary_entries_refused",
        "an editor's two ordinary entries in the places of the checkpoint and the close, with a genesis of the next generation by the editor anchored at the second: the server closes nothing and refuses all three with checkpoint_mismatch; the view applies both entries and takes no genesis",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry_in(&a, APPLIED, "checkpoint_mismatch", 1);
    s.entry_in(&b, APPLIED, "checkpoint_mismatch", 1);
    s.next_genesis(&next, "checkpoint_mismatch", 1);
    // Three roots of the stream: the order of the reading changes it.
    s.order_sensitive = true;
    s.changes = Some(reordered_stream());
    s.cases("ok")
}

fn generation_close_replayed() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9C9);
    // The view takes the smaller hash: the genesis of the request, not this.
    let other = (0x1_0000..)
        .map(|op| next_genesis_of(&w, &close, &w.o, 2, op))
        .find(|other| below(&next, other))
        .expect("a larger hash");
    let mut s = Scenario::new(
        "generation_close_replayed",
        "the request that closed the generation sent again: the server answers the same three entries as accepted and opens no second generation 2; the same checkpoint and close with another genesis of the close's author are refused with generation_closed; the view, given both geneses, takes the one with the smaller hash",
        &w,
    );
    s.order_sensitive = true;
    close_steps(&mut s, &genesis, &m1, &point, &close, &next, ACCEPTED);
    s.entry_in(&point, APPLIED, ACCEPTED, 2);
    s.entry_in(&close, APPLIED, ACCEPTED, 2);
    s.next_genesis(&next, ACCEPTED, 2);
    s.entry_in(&point, APPLIED, "generation_closed", 3);
    s.entry_in(&close, APPLIED, "generation_closed", 3);
    s.next_genesis(&other, "generation_closed", 3);
    s.next_genesis = Some(next.entry_ref.entry_hash.min(other.entry_ref.entry_hash));
    s.cases("ok")
}

/// The base of generation 2 after `close` and `point`: the state of the
/// checkpoint over `set` and the manifest the checkpoint names.
fn base_value(point: &Signed, close: &Signed, set: &[&Signed], named: &Signed) -> Value {
    let pair = |s: &Signed| json!({ "body": hex::encode(&s.body), "signature": hex::encode(&s.signature) });
    json!({
        "close": pair(close),
        "point": pair(point),
        "state": hex::encode(state_of(set)),
        "point_manifests": [hex::encode(&named.body)],
    })
}

fn next_generation_genesis() -> Vec<Value> {
    let (w1, genesis1, m1, point, close, _) = closed_generation();
    let anchor = close.entry_ref.entry_hash;
    let genesis = next_genesis_of(&w1, &close, &w1.o, 2, 0x9C5);
    let mut w = World::new();
    w.log = LogBuilder::new(id(SPACE), 2);
    w.log.advance(&genesis.entry_ref);
    let op = w.log.append(
        &w.m,
        1,
        Draft::ordinary(genesis.entry_ref.entry_hash, id(STREAM), vec![]).in_epoch(2),
    );
    let mut s = Scenario::new(
        "next_generation_genesis",
        "generation 2 starts from its base (the close, its checkpoint, the checkpoint's state and the manifest it names), checked by their hashes: its genesis names the close as its anchor and is signed by the close's author, the pins of the close hand the trust over",
        &w,
    );
    s.input.insert("log_generation".into(), json!(2));
    s.input.insert("anchor".into(), hex_of(&anchor));
    s.input.insert(
        "base".into(),
        base_value(&point, &close, &[&genesis1, &m1], &genesis1),
    );
    // The pinned close of generation 1 names its successor's genesis.
    let mut earlier = pins_of(GenesisSource::OwnCreation, &genesis1, &[]);
    earlier.generation_close = Some((anchor, Finality::Final));
    let pins = Pins::succeeding(&earlier, genesis.entry_ref.entry_hash).expect("pins");
    s.input
        .insert("pins".into(), hex_of(&pins.encode().expect("pins")));
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.cases("ok")
}

/// Generation 1 closed over `m`'s roots of the stream with the op ids `ops`
/// (the branches of the base): the world of generation 2 past its genesis,
/// signed by the close's author `o`, the genesis, the anchor and the input of
/// a view of generation 2 (generation, anchor, base, pins).
fn generation_2(ops: &[u128], genesis_op: u128) -> (World, Signed, [u8; 32], Map<String, Value>) {
    let mut w1 = World::new();
    let genesis1 = w1.genesis();
    let g = genesis1.entry_ref.entry_hash;
    let roots: Vec<Signed> = ops
        .iter()
        .map(|&op| w1.log.append(&w1.m, 1, op_draft(g, op)))
        .collect();
    let frontier = heads_of(&w1, &genesis_chains(&w1));
    let mut set = vec![&genesis1];
    set.extend(roots.iter());
    let point = point_by_o(&mut w1, 1, None, g, frontier, &set);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w1.log.append(&w1.o, 1, d);
    let anchor = close.entry_ref.entry_hash;
    let genesis = next_genesis_of(&w1, &close, &w1.o, 2, genesis_op);
    let mut w = World::new();
    w.log = LogBuilder::new(id(SPACE), 2);
    w.log.advance(&genesis.entry_ref);
    let mut input = Map::new();
    input.insert("log_generation".into(), json!(2));
    input.insert("anchor".into(), hex_of(&anchor));
    input.insert("base".into(), base_value(&point, &close, &set, &genesis1));
    let mut earlier = pins_of(GenesisSource::OwnCreation, &genesis1, &[]);
    earlier.generation_close = Some((anchor, Finality::Final));
    let pins = Pins::succeeding(&earlier, genesis.entry_ref.entry_hash).expect("pins");
    input.insert("pins".into(), hex_of(&pins.encode().expect("pins")));
    (w, genesis, anchor, input)
}

/// The carry of the stream into generation 2, which `anchor` starts, in the
/// epoch its genesis opens.
fn carry_draft(manifest_hash: [u8; 32], anchor: &[u8; 32]) -> Draft {
    let mut d = Draft::ordinary(manifest_hash, id(STREAM), vec![]).in_epoch(2);
    d.content_kind = entry::KIND_SNAPSHOT;
    d.op_id = Some(state::carry_op_id(anchor, &id(STREAM)));
    d
}

/// The scenarios of a generation's base (2b «Перенос потока»): the base
/// holds `m`'s roots as the branches of the stream.
fn carry_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(next_generation_base_op_id_conflict());
    cases.extend(next_generation_stream_carry());
    cases.extend(next_generation_edit_over_all_base_branches());
    cases.extend(next_generation_edit_over_some_base_branches());
    cases.extend(next_generation_two_carries());
    cases.extend(next_generation_carry_by_non_owner());
    cases.extend(next_generation_checkpoint_counts_the_base());
    cases
}

fn next_generation_base_op_id_conflict() -> Vec<Value> {
    let (mut w, genesis, _, input) = generation_2(&[0xA01], 0xA00);
    let mh = genesis.entry_ref.entry_hash;
    let again = w.log.append(&w.m, 1, op_draft(mh, 0xA01).in_epoch(2));
    let mut s = Scenario::new(
        "next_generation_base_op_id_conflict",
        "an entry of generation 2 whose device_id and op_id are those of a branch of the base: the server refuses it with log_op_id_conflict, and so does the client",
        &w,
    );
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&again, "rejected:log_op_id_conflict", "log_op_id_conflict");
    s.cases("ok")
}

fn next_generation_stream_carry() -> Vec<Value> {
    let (mut w, genesis, anchor, input) = generation_2(&[0xA11], 0xA10);
    let mh = genesis.entry_ref.entry_hash;
    let carry = w.log.append(&w.o, 1, carry_draft(mh, &anchor));
    let mut s = Scenario::new(
        "next_generation_stream_carry",
        "the owner's carry of the stream into generation 2: a snapshot without parents with the op id carry_op_id(anchor, stream_id), taken by both",
        &w,
    );
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&carry, APPLIED, ACCEPTED);
    s.cases("ok")
}

/// `m`'s parents over the base's branches `ops`.
fn base_parents(w: &World, ops: &[u128]) -> Vec<OpRef> {
    let mut parents: Vec<OpRef> = ops.iter().map(|&op| op_ref(&w.m, op)).collect();
    parents.sort();
    parents
}

fn next_generation_edit_over_all_base_branches() -> Vec<Value> {
    let (mut w, genesis, anchor, input) = generation_2(&[0xA21, 0xA22], 0xA20);
    let mh = genesis.entry_ref.entry_hash;
    let edit = w.log.append(
        &w.m,
        1,
        in_stream(mh, STREAM, 0xA23, base_parents(&w, &[0xA21, 0xA22])).in_epoch(2),
    );
    let carry = w.log.append(&w.o, 1, carry_draft(mh, &anchor));
    let mut s = Scenario::new(
        "next_generation_edit_over_all_base_branches",
        "an edit of generation 2 over every branch of the stream in the base waits for the carry, then stands on it: both are applied; the server takes both and does not read the graph",
        &w,
    );
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&edit, WAITING, ACCEPTED);
    s.entry(&carry, APPLIED, ACCEPTED);
    s.settle(&edit, APPLIED);
    s.cases("ok")
}

fn next_generation_edit_over_some_base_branches() -> Vec<Value> {
    let (mut w, genesis, anchor, input) = generation_2(&[0xA31, 0xA32], 0xA30);
    let mh = genesis.entry_ref.entry_hash;
    let carry = w.log.append(&w.o, 1, carry_draft(mh, &anchor));
    let edit = w.log.append(
        &w.m,
        1,
        in_stream(mh, STREAM, 0xA33, base_parents(&w, &[0xA31])).in_epoch(2),
    );
    let mut s = Scenario::new(
        "next_generation_edit_over_some_base_branches",
        "an edit of generation 2 over one of the two branches of the stream in the base is not placed: blocked-causal-history at once; the server takes it",
        &w,
    );
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&carry, APPLIED, ACCEPTED);
    // Blocked on arrival: no change to report of an entry not seen before.
    s.entry(&edit, "blocked_causal_history", ACCEPTED);
    s.cases("ok")
}

fn next_generation_two_carries() -> Vec<Value> {
    let (mut w, genesis, anchor, input) = generation_2(&[0xA41, 0xA42], 0xA40);
    let mh = genesis.entry_ref.entry_hash;
    let by_o = w.log.append(&w.o, 1, carry_draft(mh, &anchor));
    let by_p = w.log.append(&w.p, 1, carry_draft(mh, &anchor));
    let (smaller, larger) = if by_o.entry_ref.entry_hash < by_p.entry_ref.entry_hash {
        (by_o, by_p)
    } else {
        (by_p, by_o)
    };
    // The edit with a hash above both carries, the carries in hash order:
    // the given order is the order of the stream, nothing is ordered again.
    let edit = (0xA43..)
        .map(|op| {
            w.log.sign(
                &w.m,
                1,
                in_stream(mh, STREAM, op, base_parents(&w, &[0xA41, 0xA42])).in_epoch(2),
            )
        })
        .find(|e| e.entry_ref.entry_hash > larger.entry_ref.entry_hash)
        .expect("an edit");
    w.log.advance(&edit.entry_ref);
    let mut s = Scenario::new(
        "next_generation_two_carries",
        "two owners' devices each carry the stream: the one with the smaller entry_hash is the carry the edit over every base branch stands on, the other a plain root; all applied",
        &w,
    );
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&smaller, APPLIED, ACCEPTED);
    s.entry(&larger, APPLIED, ACCEPTED);
    s.entry(&edit, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn next_generation_carry_by_non_owner() -> Vec<Value> {
    let (mut w, genesis, anchor, input) = generation_2(&[0xA51, 0xA52], 0xA50);
    let mh = genesis.entry_ref.entry_hash;
    let by_m = w.log.append(&w.m, 1, carry_draft(mh, &anchor));
    let edit = w.log.append(
        &w.m,
        1,
        in_stream(mh, STREAM, 0xA53, base_parents(&w, &[0xA51, 0xA52])).in_epoch(2),
    );
    let mut s = Scenario::new(
        "next_generation_carry_by_non_owner",
        "an editor's entry of the carry's shape is a plain root of the stream, not its carry: the server takes it; an edit over every base branch waits, and past the server's head it is blocked",
        &w,
    );
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&by_m, APPLIED, ACCEPTED);
    s.entry(&edit, WAITING, ACCEPTED);
    s.reached_server_head();
    s.settle(&edit, "blocked_causal_history");
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": refs(&[&edit]),
        "reordered_streams": [],
    }));
    s.cases("ok")
}

fn next_generation_checkpoint_counts_the_base() -> Vec<Value> {
    let (mut w, genesis, anchor, mut input) = generation_2(&[0xA61, 0xA62], 0xA60);
    let mh = genesis.entry_ref.entry_hash;
    let carry = w.log.append(&w.o, 1, carry_draft(mh, &anchor));
    let edit = w.log.append(
        &w.m,
        1,
        in_stream(mh, STREAM, 0xA63, base_parents(&w, &[0xA61, 0xA62])).in_epoch(2),
    );
    // The state over the base: the edit stands on the carry.
    let base = state_base(&input);
    let owners = [w.o.device_id(), w.p.device_id()];
    let owner = |e: &entry::LogEntry| owners.contains(&e.chain.device_id);
    let view = state::BaseView {
        anchor: &anchor,
        state: &base,
        owner_signed: &owner,
    };
    let list = vec![
        (carry.entry_ref, &carry.entry),
        (edit.entry_ref, &edit.entry),
    ];
    let with_base = state::compute_state(&list, Some(&view));
    assert_ne!(with_base, state::compute_state(&list, None));
    let bytes = with_base.encode().expect("a state");
    let section = CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: checkpoint::checkpoint_genesis(&id(SPACE), 2),
        frontier: heads_of(&w, &genesis_chains(&w)),
        replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
        state_len: bytes.len() as u64,
        state_sha256: kdf::sha256(&bytes),
    };
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)).in_epoch(2),
    );
    let mut s = Scenario::new(
        "next_generation_checkpoint_counts_the_base",
        "the first checkpoint of generation 2 signs the state over the base: the edit over every base branch stands on the carry; the server and the client count it so and take it",
        &w,
    );
    input.insert("state_limit".into(), json!(CHECKPOINT_LIMIT));
    s.input = input;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&carry, APPLIED, ACCEPTED);
    s.entry(&edit, APPLIED, ACCEPTED);
    s.entry(&point, APPLIED, ACCEPTED);
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

/// The state of the base in a scenario's input.
fn state_base(input: &Map<String, Value>) -> checkpoint::CheckpointState {
    let hex = input["base"]["state"].as_str().expect("the base state");
    checkpoint::CheckpointState::parse(&hex::decode(hex).expect("hex")).expect("a state")
}

/// The state limit of a scenario whose checkpoint the size counts.
const CHECKPOINT_LIMIT: u64 = 1 << 20;

/// The pins of generation 1 that trust `genesis`, from `source`, with
/// `heads` read: the bytes of the input.
fn pins_of(source: GenesisSource, genesis: &Signed, heads: &[EntryRef]) -> Pins {
    let mut heads = heads.to_vec();
    heads.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
    Pins {
        space_id: id(SPACE),
        log_generation: 1,
        anchor: [0; 32],
        genesis_source: source,
        trusted_genesis: genesis.entry_ref.entry_hash,
        manifests: vec![(1, genesis.entry_ref.entry_hash)],
        acknowledged: vec![],
        chain_heads: heads,
        checkpoint: None,
        generation_close: None,
        ext: Default::default(),
    }
}

/// The pins an earlier session of the device that signed `genesis` kept,
/// with `heads` read.
fn pins_value(heads: &[EntryRef], genesis: &Signed) -> Value {
    hex_of(
        &pins_of(GenesisSource::OwnCreation, genesis, heads)
            .encode()
            .expect("pins"),
    )
}

fn pin_rollback_below_pin() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let m2 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "pin_rollback_below_pin",
        "the earlier session pinned a chain higher than the server now shows up to its head: an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.input.insert(
        "pins".into(),
        pins_value(&[genesis.entry_ref, m2.entry_ref], &genesis),
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.reached_server_head();
    s.cases("integrity_error:log_reference_regressed")
}

fn pin_different_content() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let pinned = w.log.sign(&w.m, 1, op_draft(g, 0x850));
    let shown = w.log.append(&w.m, 1, op_draft(g, 0x851));
    let mut s = Scenario::new(
        "pin_different_content",
        "another entry at a pinned place: an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.input.insert(
        "pins".into(),
        pins_value(&[genesis.entry_ref, pinned.entry_ref], &genesis),
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&shown, WAITING, ACCEPTED);
    s.cases("integrity_error:log_fork")
}

fn pin_different_content_below_pin() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let shown = w.log.sign(&w.m, 1, op_draft(g, 0x855));
    w.log.append(&w.m, 1, op_draft(g, 0x856));
    let pinned = w.log.append(&w.m, 1, op_draft(g, 0x857));
    let mut s = Scenario::new(
        "pin_different_content_below_pin",
        "the pinned entry is given, and under it another one than it stands on: the rules refuse the pinned entry, an integrity error",
        &w,
    );
    s.order_sensitive = true;
    s.input.insert(
        "pins".into(),
        pins_value(&[genesis.entry_ref, pinned.entry_ref], &genesis),
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&shown, APPLIED, ACCEPTED);
    s.entry(&pinned, "rejected:log_chain_mismatch", "log_chain_mismatch");
    s.cases("integrity_error:log_fork")
}

/// The earlier session pinned an entry of `m` that the server no longer gives,
/// and a manifest takes `m` out below it: the manifest of an owner, and one of
/// `m`'s own at the place of the entry.
fn a_closure_below_a_pinned_head() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, op_draft(g, 0x858));
    let gone = w.log.sign(&w.m, 1, op_draft(g, 0x859));
    let closing = after(&w, &genesis, |next| {
        next.members[1].devices.clear();
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let removal = w.log.sign(&w.o, 1, closing.clone());
    let leaving = w.log.sign(&w.m, 1, closing);
    let mut removed = Scenario::new(
        "a_closure_lets_go_of_a_pinned_head",
        "the earlier session pinned an entry that the server no longer gives, and an owner closed its chain below it: such an entry does nothing, so it is not missed; the pins move on and keep it",
        &w,
    );
    let mut left = Scenario::new(
        "a_chain_that_closed_itself_lets_go_of_no_pinned_head",
        "the same closure by the device itself, in a manifest at the place of the pinned entry: the device signed both for that place, and no closure ends a fork at the place of a manifest: an integrity error",
        &w,
    );
    left.order_sensitive = true;
    for s in [&mut removed, &mut left] {
        let pins = pins_value(&[genesis.entry_ref, gone.entry_ref], &genesis);
        s.input.insert("pins".into(), pins);
        s.entry(&genesis, APPLIED, ACCEPTED);
        s.entry(&m1, APPLIED, ACCEPTED);
    }
    removed.entry(&removal, APPLIED, ACCEPTED);
    left.entry(&leaving, WAITING, ACCEPTED);
    let mut cases = removed.cases("ok");
    cases.extend(left.cases("integrity_error:log_fork"));
    cases
}

fn pins_move_only_at_the_server_head() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, op_draft(g, 0x852));
    let first = after(&w, &genesis, |_| {});
    let first = w.log.append(&w.o, 1, first);
    let second = after(&w, &genesis, |_| {});
    let second = w.log.append(&w.p, 1, second);
    let mut s = Scenario::new(
        "pins_move_only_at_the_server_head",
        "a session that has read to the server's head goes on: it is given two manifests of seq 2, an integrity error. The one that came first applied, and between two heads that pins nothing: the pins are those of the first head",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.reached_server_head();
    s.entry(&first, APPLIED, ACCEPTED);
    s.entry(&second, "rejected:manifest_stale", "manifest_stale");
    s.reached_server_head();
    s.pins_from = Some(vec![genesis, m1]);
    s.cases("integrity_error:manifest_stale")
}

/// An entry of a newer version stops the space, and an owner takes `m` out
/// after it: the session that reads that, and the next one.
fn a_removal_behind_an_unknown_kind() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, op_draft(g, 0x853));
    let past = w.log.sign(&w.m, 1, op_draft(g, 0x854));
    let unknown = Draft::control(0x83, g, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    let removal = after(&w, &genesis, |next| {
        next.members.remove(1);
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &m1.entry_ref)];
    });
    let removal = w.log.append(&w.o, 1, removal);

    let mut first = Scenario::new(
        "a_stop_pins_what_it_holds_back",
        "a removal comes after an entry of an unknown control kind: it waits for an update, and is pinned all the same, so the server cannot hide it from the next session",
        &w,
    );
    first.order_sensitive = true;
    first.entry(&genesis, APPLIED, ACCEPTED);
    first.entry(&m1, APPLIED, ACCEPTED);
    first.entry(&unknown, WAITING, "log_control_kind_unknown");
    first.entry(&removal, WAITING, ACCEPTED);
    first.held.push(removal.entry_ref);

    let mut again = Scenario::new(
        "a_restart_in_a_stop_applies_what_came_before_it",
        "the next session starts from those pins: before the removal comes only the genesis applies, and then what came before the unknown kind, as in the session before, without an entry that the removal cuts",
        &w,
    );
    again.order_sensitive = true;
    let heads = [removal.entry_ref, m1.entry_ref];
    let mut pins = pins_of(GenesisSource::OwnCreation, &genesis, &heads);
    pins.manifests.push((2, removal.entry_ref.entry_hash));
    let pins = hex_of(&pins.encode().expect("pins"));
    again.input.insert("pins".into(), pins);
    again.entry(&genesis, APPLIED, ACCEPTED);
    again.entry(&m1, WAITING, ACCEPTED);
    again.entry(&past, WAITING, ACCEPTED);
    again.entry(&unknown, WAITING, "log_control_kind_unknown");
    again.entry(&removal, WAITING, "cut_stale");
    again.settle(&m1, APPLIED);
    again.held.push(removal.entry_ref);

    let mut cases = first.cases("stopped_until_update");
    cases.extend(again.cases("stopped_until_update"));
    cases
}

fn a_rival_of_what_a_stop_pinned() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let unknown = Draft::control(0x83, g, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.m, 1, unknown);
    let removal = after(&w, &genesis, |next| {
        next.members.remove(2);
        let end = w.log.head(&chain(&w.r, 1));
        next.closed_chains = vec![plain_closure(end.chain, &end)];
    });
    let removal = w.log.append(&w.p, 1, removal);
    let rival = after(&w, &genesis, |_| {});
    let rival = w.log.append(&w.o, 1, rival);
    let mut s = Scenario::new(
        "a_rival_of_what_a_stop_pinned",
        "a stop holds a removal back, and it is pinned at the head; then the server gives another manifest of its level, which the rules alone would go on with: the pinned one is not among the accepted, so the device signs nothing, not a removal either",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&unknown, WAITING, "log_control_kind_unknown");
    s.entry(&removal, WAITING, ACCEPTED);
    s.reached_server_head();
    s.entry(&rival, WAITING, "manifest_stale");
    s.pins_from = Some(vec![genesis, removal]);
    s.write = Some("manifest_pending");
    s.cases("integrity_error:manifest_stale")
}

fn unknown_certificate_waits_then_withheld() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    // `m`'s device with a certificate nobody gave.
    let renewed = Signer::new(0x49, [0xB2; 32], id(0x20), &["pim"]);
    let op = w
        .log
        .append(&renewed, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let mut s = Scenario::new(
        "unknown_certificate_waits_then_withheld",
        "an entry signed under a certificate the client was not given waits, and past the server's head the space is withheld",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&op, WAITING, "log_reference_unknown");
    s.reached_server_head();
    s.cases("withheld")
}

fn cloud_second_genesis_is_integrity_error() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let m1 = w
        .log
        .append(&w.m, 1, Draft::ordinary(g, id(STREAM), vec![]));
    let other = second_genesis(&mut w.log, &w.p, 1, [0xD4; 32]);
    let mut s = Scenario::new(
        "cloud_second_genesis_is_integrity_error",
        "the server serves a manifest of seq 1 other than the one the pins trust: an integrity error; the server refuses a second start of the generation",
        &w,
    );
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.entry(&other, "rejected:manifest_fork", SERVER_SECOND_GENESIS);
    s.second_genesis = second(&other, false);
    s.cases("integrity_error:manifest_fork")
}

fn cloud_genesis_of_another_anchor_is_integrity_error() -> Vec<Value> {
    let (mut w, genesis, _, input) = generation_2(&[0xA51], 0xA50);
    let mut section = w.genesis_section.clone();
    section.prev_manifest_hash = manifest::manifest_genesis(&id(SPACE), 2, &[0xEE; 32]);
    section.key_epoch = 2;
    section.epoch_key_commitment = World::commitment(2);
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    )
    .in_epoch(2);
    d.op_id = Some(id(0xA52));
    let other = w.log.append(&w.p, 1, d);
    let mut s = Scenario::new(
        "cloud_genesis_of_another_anchor_is_integrity_error",
        "in generation 2 the server serves a manifest of seq 1 on another anchor, the start of another attempt of the generation: an integrity error; the server refuses it",
        &w,
    );
    s.input = input;
    // Given first, the stop comes before the genesis applies.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&other, "rejected:manifest_fork", SERVER_SECOND_GENESIS);
    s.cases("integrity_error:manifest_fork")
}

fn point_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(checkpoint_state_full());
    cases.extend(checkpoint_after_closure_removed());
    cases.extend(checkpoint_after_self_closure_removed(false));
    cases.extend(checkpoint_after_self_closure_removed(true));
    cases.extend(checkpoint_below_a_self_closure());
    cases.extend(fork_below_checkpoint_frontier());
    cases.extend(mismatching_checkpoint_cloud());
    cases.extend(checkpoint_not_owner());
    cases.extend(checkpoint_regressed());
    cases.extend(checkpoint_not_closed());
    cases.extend(checkpoint_under_an_older_manifest());
    cases.extend(space_state_full());
    cases.extend(generation_close());
    cases.extend(entry_past_generation_close_served());
    cases.extend(generation_close_below_a_revocation());
    cases.extend(generation_close_without_genesis_refused_cloud());
    cases.extend(generation_closed_refuses_entries());
    cases.extend(next_generation_genesis_not_by_close_author());
    cases.extend(next_generation_epoch_out_of_range());
    cases.extend(generation_close_under_an_older_manifest());
    cases.extend(generation_close_with_an_earlier_checkpoint());
    cases.extend(generation_close_by_ordinary_entries_refused());
    cases.extend(generation_close_replayed());
    cases.extend(p08_cases());
    cases.extend(next_generation_genesis());
    cases.extend(carry_scenario_cases());
    cases.extend(pin_rollback_below_pin());
    cases.extend(pin_different_content());
    cases.extend(pin_different_content_below_pin());
    cases.extend(a_closure_below_a_pinned_head());
    cases.extend(pins_move_only_at_the_server_head());
    cases.extend(a_removal_behind_an_unknown_kind());
    cases.extend(a_rival_of_what_a_stop_pinned());
    cases.extend(unknown_certificate_waits_then_withheld());
    cases.extend(cloud_second_genesis_is_integrity_error());
    cases.extend(cloud_genesis_of_another_anchor_is_integrity_error());
    cases
}

// The own store (2a «Профиль „своё хранилище“»): one account, every device
// an owner; no server, so every answer of the server is `not_sent`.

const NOT_SENT: &str = "not_sent";
const DISCARDED: &str = "discarded";

/// Devices `a` (the world's `o`), `b` and `c` of one owner account.
fn own_world() -> (World, Signer, Signer) {
    let mut w = World::new();
    let b = Signer::new(0x45, [0xA1; 32], id(0x12), &["pim"]);
    let c = Signer::new(0x46, [0xA1; 32], id(0x13), &["pim"]);
    w.genesis_section.members = vec![member(
        [0xA1; 32],
        Role::Owner,
        vec![slot(&w.o, 1), slot(&b, 1), slot(&c, 1)],
    )];
    (w, b, c)
}

fn own_scenario(
    name: &'static str,
    description: &'static str,
    w: &World,
    devices: &[&Signer],
) -> Scenario {
    let mut s = Scenario::new(name, description, w);
    s.world_certificates
        .extend(devices.iter().map(|d| hex_of(&d.certificate.encode_body())));
    s.input.insert("profile".into(), json!("own_store"));
    s
}

/// Moves `device` (slot `k` of the one member) to the segment of `seq` and
/// closes its old segment at `at`.
fn move_device(next: &mut ManifestSection, k: usize, at: &EntryRef) {
    let old = next.members[0].devices[k].chain();
    next.members[0].devices[k].chain_segment = next.manifest_seq;
    next.closed_chains.push(plain_closure(old, at));
}

/// A checkpoint by `signer` (segment 1) after `prev`, naming `manifest_hash`.
fn point_by(
    log: &mut LogBuilder,
    signer: &Signer,
    seq: u64,
    prev: Option<[u8; 32]>,
    manifest_hash: [u8; 32],
    frontier: Vec<EntryRef>,
    set: &[&Signed],
) -> Signed {
    let state = state_of(set);
    let mut frontier = frontier;
    frontier.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
    let section = CheckpointSection {
        checkpoint_seq: seq,
        prev_checkpoint_hash: prev.unwrap_or(checkpoint::checkpoint_genesis(&id(SPACE), 1)),
        frontier,
        replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    let mut d = Draft::control(
        entry::KIND_CHECKPOINT,
        manifest_hash,
        Section::Checkpoint(section),
    );
    d.checkpoint_ref = prev;
    log.append(signer, 1, d)
}

fn own_chains(w: &World, b: &Signer, c: &Signer) -> Vec<ChainId> {
    vec![chain(&w.o, 1), chain(b, 1), chain(c, 1)]
}

fn own_store_dangling_reference() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x901));
    let mut d = op_draft(g, 0x902);
    d.seen_heads = vec![c1.entry_ref];
    let b1 = w.log.append(&b, 1, d);
    let mut s = own_scenario(
        "own_store_dangling_reference",
        "an entry names an entry no device has written to the store yet: as in the cloud the entry applies, and the space is syncing until the named one comes, not an error",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&b1, APPLIED, NOT_SENT);
    s.cases("syncing")
}

fn own_store_syncing_health() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x911));
    let c2 = w.log.append(&c, 1, op_draft(g, 0x912));
    let b1 = w.log.append(&b, 1, op_draft(g, 0x913));
    let mut s = own_scenario(
        "own_store_syncing_health",
        "a gap in a chain in the middle of a read: what follows it waits until the file comes, the space is syncing, and the pins do not move before the end of the read",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&b1, APPLIED, NOT_SENT);
    s.entry(&c2, WAITING, NOT_SENT);
    let _ = c1;
    s.unfinished = true;
    s.cases("syncing")
}

fn own_store_manifest_fork_union_closures() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x921));
    let c2 = w.log.append(&c, 1, op_draft(g, 0x922));
    // Two devices replace `c`'s segment at once, at different places.
    let low = after(&w, &genesis, |next| move_device(next, 2, &c1.entry_ref));
    let mut low = low;
    low.seen_heads = vec![c1.entry_ref];
    let by_a = w.log.append(&w.o, 1, low);
    let mut high = after(&w, &genesis, |next| move_device(next, 2, &c2.entry_ref));
    high.seen_heads = vec![c2.entry_ref];
    let by_b = w.log.append(&b, 1, high);
    let (main, other) = if by_a.entry_ref.entry_hash < by_b.entry_ref.entry_hash {
        (&by_a, &by_b)
    } else {
        (&by_b, &by_a)
    };
    // `c` in its new segment, naming the manifest that is not the main one.
    let next = w
        .log
        .append(&c, 2, op_draft(other.entry_ref.entry_hash, 0x923));
    let mut s = own_scenario(
        "own_store_manifest_fork_union_closures",
        "two manifests of seq 2 close the same segment at different places: both count, the lower closure holds whichever branch wins, and an entry naming the other branch is checked by the main one",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&c2, APPLIED, NOT_SENT);
    s.entry(&by_a, APPLIED, NOT_SENT);
    s.entry(&by_b, APPLIED, NOT_SENT);
    s.settle(&c2, AFTER_CUT);
    s.entry(&next, APPLIED, NOT_SENT);
    // `c2` applied before the closures came; the stream lost it.
    s.changes = Some(json!({
        "rolled_back": refs(&[&c2]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.pins_from = Some(vec![
        genesis.clone(),
        c1.clone(),
        main.clone(),
        other.clone(),
        next.clone(),
    ]);
    s.cases("ok")
}

fn own_store_revoked_device_reopens_history() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let b1 = w.log.append(&b, 1, op_draft(g, 0x931));
    let mut d = after(&w, &genesis, |next| {
        next.members[0].devices.remove(1);
        next.closed_chains = vec![plain_closure(chain(&b, 1), &b1.entry_ref)];
    });
    d.seen_heads = vec![b1.entry_ref];
    let revoke = w.log.append(&w.o, 1, d);
    // The revoked device writes a manifest of its own past its closure.
    let back = after(&w, &revoke, |next| next.closed_chains.clear());
    let back = w.log.append(&b, 1, back);
    // An owner lets it in again, in a new segment.
    let readmit = after(&w, &revoke, |next| {
        next.members[0].devices.insert(1, slot(&b, 3));
    });
    let readmit = w.log.append(&w.o, 1, readmit);
    let fresh = w
        .log
        .append(&b, 3, op_draft(readmit.entry_ref.entry_hash, 0x932));
    let mut s = own_scenario(
        "own_store_revoked_device_reopens_history",
        "a revoked device's own manifest past its closure is no candidate: it no longer may write, so the manifest is invalid and discarded; the device that pinned the revocation sees it as a late manifest (an alarm), lifts it with «continue», which acknowledges the manifest; an owner lets the device in again, and it writes in the new segment",
        &w,
        &[&b, &c],
    );
    s.input.insert(
        "pins".into(),
        own_pins(&genesis, &[&revoke], &[&genesis, &b1, &revoke]),
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&b1, APPLIED, NOT_SENT);
    s.entry(&revoke, APPLIED, NOT_SENT);
    s.entry(&back, DISCARDED, NOT_SENT);
    s.entry(&readmit, APPLIED, NOT_SENT);
    s.entry(&fresh, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.continue_after_alarm(None);
    s.acknowledged = vec![back.entry_ref.entry_hash];
    s.changes = Some(json!({
        "rolled_back": refs(&[&readmit, &fresh]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn own_store_recount_cancels_candidate() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x941));
    let level2 = after(&w, &genesis, |_| {});
    let level2 = w.log.append(&b, 1, level2);
    // `c` builds on `b`'s manifest at its position 2.
    let level3 = after(&w, &level2, |_| {});
    let level3 = w.log.append(&c, 1, level3);
    // Late: `a`'s manifest of seq 2 closes `c` at its position 1.
    let mut late = after(&w, &genesis, |next| move_device(next, 2, &c1.entry_ref));
    late.seen_heads = vec![c1.entry_ref];
    let late = w.log.append(&w.o, 1, late);
    let mut s = own_scenario(
        "own_store_recount_cancels_candidate",
        "a manifest that comes later closes the signer of a pinned candidate below its place: at the end of the read the candidate is no candidate any more, an alarm (a device may be compromised); the cause is in the store, so «continue» is offered; the pins stay, and only what they cover applies",
        &w,
        &[&b, &c],
    );
    s.input.insert(
        "pins".into(),
        own_pins(
            &genesis,
            &[&level2, &level3],
            &[&genesis, &c1, &level2, &level3],
        ),
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&level2, APPLIED, NOT_SENT);
    s.entry(&level3, APPLIED, NOT_SENT);
    s.entry(&late, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.settle(&late, WAITING);
    s.alarm = alarm(&[1], true);
    s.changes = Some(json!({
        "rolled_back": refs(&[&level3, &late]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("integrity_error:manifest_fork")
}

fn own_store_branch_race_monotonic() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let by_a = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let by_b = w.log.append(&b, 1, after(&w, &genesis, |_| {}));
    let (main, other) = if by_a.entry_ref.entry_hash < by_b.entry_ref.entry_hash {
        (&by_a, &by_b)
    } else {
        (&by_b, &by_a)
    };
    let first = w
        .log
        .append(&c, 1, op_draft(main.entry_ref.entry_hash, 0x951));
    let second = w
        .log
        .append(&c, 1, op_draft(other.entry_ref.entry_hash, 0x952));
    let back = w.log.append(&c, 1, op_draft(g, 0x953));
    let mut s = own_scenario(
        "own_store_branch_race_monotonic",
        "monotonicity counts the main branch: after the main manifest of seq 2, naming the other one of seq 2 is no step back, naming seq 1 is",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&by_a, APPLIED, NOT_SENT);
    s.entry(&by_b, APPLIED, NOT_SENT);
    s.entry(&first, APPLIED, NOT_SENT);
    s.entry(&second, APPLIED, NOT_SENT);
    s.entry(&back, "rejected:log_reference_regressed", NOT_SENT);
    s.pins_from = Some(vec![
        genesis.clone(),
        main.clone(),
        other.clone(),
        first.clone(),
        second.clone(),
    ]);
    s.cases("ok")
}

fn own_store_invalid_manifest_discarded() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    // Seq 3 after seq 1: not a manifest after its previous one.
    let mut d = after(&w, &genesis, |_| {});
    if let Section::Manifest(m) = &mut d.section {
        m.manifest_seq = 3;
    }
    let bad = w.log.append(&b, 1, d);
    let stuck = w.log.append(&b, 1, op_draft(g, 0x961));
    let other = w.log.append(&c, 1, op_draft(g, 0x962));
    let mut s = own_scenario(
        "own_store_invalid_manifest_discarded",
        "an invalid manifest in the store is discarded, with no integrity error; its author's chain does not go past it",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&bad, DISCARDED, NOT_SENT);
    s.entry(&stuck, WAITING, NOT_SENT);
    s.entry(&other, APPLIED, NOT_SENT);
    s.cases("syncing")
}

fn own_store_checkpoint_fork_smaller_hash() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let start = heads_of(&w, &own_chains(&w, &b, &c));
    let c1 = w.log.append(&c, 1, op_draft(g, 0x971));
    let above = heads_of(&w, &own_chains(&w, &b, &c));
    let pa = point_by(&mut w.log, &w.o, 1, None, g, start, &[&genesis]);
    // The later one has the smaller hash and takes the place of the first.
    let d = point_draft(1, None, g, above, &[&genesis, &c1]);
    let pb = grind_by(&mut w.log, &b, &d, 0x1_0000, |s| below(s, &pa));
    // A checkpoint on top of the losing one.
    let heads = heads_of(&w, &own_chains(&w, &b, &c));
    let on_top = point_by(
        &mut w.log,
        &w.o,
        2,
        Some(pa.entry_ref.entry_hash),
        g,
        heads,
        &[&genesis, &pa],
    );
    let mut s = own_scenario(
        "own_store_checkpoint_fork_smaller_hash",
        "two checkpoints of seq 1: the smaller hash holds; the other and those built on it are not used, with no integrity error",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    // `pa` comes first: applied until the smaller `pb` comes.
    s.entry(&pa, APPLIED, NOT_SENT);
    s.entry(&pb, APPLIED, NOT_SENT);
    s.settle(&pa, DISCARDED);
    s.changes = Some(json!({
        "rolled_back": refs(&[&pa]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.entry(&on_top, DISCARDED, NOT_SENT);
    s.states.insert("1".into(), state_hash(&pb));
    s.pins_from = Some(vec![genesis, c1, pb]);
    s.cases("ok")
}

fn own_store_checkpoint_above_branch_closure() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x981));
    let c2 = w.log.append(&c, 1, op_draft(g, 0x982));
    let mut d = after(&w, &genesis, |next| move_device(next, 2, &c1.entry_ref));
    d.seen_heads = vec![c1.entry_ref];
    let close = w.log.append(&w.o, 1, d);
    // `b` saw `c2` and puts it in its checkpoint's frontier.
    let frontier = vec![
        w.log.head(&chain(&w.o, 1)),
        w.log.head(&chain(&b, 1)),
        c2.entry_ref,
    ];
    let point = point_by(
        &mut w.log,
        &b,
        1,
        None,
        g,
        frontier,
        &[&genesis, &c1, &c2, &close],
    );
    let mut s = own_scenario(
        "own_store_checkpoint_above_branch_closure",
        "a checkpoint whose frontier stands past a closure some branch accepted is not used, with no integrity error",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&c2, APPLIED, NOT_SENT);
    s.entry(&close, APPLIED, NOT_SENT);
    s.settle(&c2, AFTER_CUT);
    s.entry(&point, DISCARDED, NOT_SENT);
    s.changes = Some(json!({
        "rolled_back": refs(&[&c2]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.pins_from = Some(vec![genesis, c1, close]);
    s.cases("ok")
}

/// The manifest after `prev` that takes out the last device of the store,
/// whose segment ends at `at`.
fn without_last(w: &World, prev: &Signed, at: &EntryRef) -> Draft {
    after(w, prev, |next| {
        next.members[0].devices.pop();
        next.closed_chains = vec![plain_closure(at.chain, at)];
    })
}

fn own_store_checkpoint_after_self_closure_removed() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0xA80));
    let frontier = heads_of(&w, &own_chains(&w, &b, &c));
    let p1 = point_by(&mut w.log, &w.o, 1, None, g, frontier, &[&genesis, &c1]);
    let over = Some(p1.entry_ref.entry_hash);
    let mut d = without_last(&w, &genesis, &c1.entry_ref);
    d.checkpoint_ref = over;
    let second = w.log.append(&c, 1, d);
    let mut d = after(&w, &second, |next| next.closed_chains.clear());
    d.checkpoint_ref = over;
    let third = w.log.append(&w.o, 1, d);
    let mh3 = third.entry_ref.entry_hash;
    let frontier = heads_of(&w, &own_chains(&w, &b, &c)[..2]);
    let set = [&genesis, &c1, &p1, &second, &third];
    let p2 = point_by(&mut w.log, &w.o, 2, over, mh3, frontier, &set);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh3, Section::GenerationClose);
    d.checkpoint_ref = Some(p2.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let mut s = own_scenario(
        "own_store_checkpoint_after_self_closure_removed",
        "a device leaves by its own manifest right past a checkpoint, which stays used, and another device removes the closure: the next checkpoint covers the segment with that manifest, and the generation closes",
        &w,
        &[&b, &c],
    );
    for x in [&genesis, &c1, &p1, &second, &third, &p2, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.states.insert("1".into(), state_hash(&p1));
    s.states.insert("2".into(), state_hash(&p2));
    s.cases("ok")
}

fn own_store_self_closure_beside_a_checkpoint() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let start = heads_of(&w, &own_chains(&w, &b, &c));
    let c1 = w.log.append(&c, 1, op_draft(g, 0xA81));
    let b1 = w.log.append(&b, 1, op_draft(g, 0xA82));
    // `c` leaves by itself and names what the checkpoint of `a` has not.
    let mut d = without_last(&w, &genesis, &c1.entry_ref);
    d.seen_heads = vec![b1.entry_ref];
    let late = w.log.append(&c, 1, d);
    let d = without_last(&w, &genesis, &c1.entry_ref);
    let second = grind_by(&mut w.log, &w.o, &d, 0x1_0000, |s| below(s, &late));
    let mut frontier = start;
    for head in frontier.iter_mut() {
        if head.chain == c1.entry_ref.chain {
            *head = c1.entry_ref;
        } else if head.chain == chain(&w.o, 1) {
            *head = second.entry_ref;
        }
    }
    let mh2 = second.entry_ref.entry_hash;
    let set = [&genesis, &c1, &second];
    let point = point_by(&mut w.log, &w.o, 1, None, mh2, frontier, &set);
    let mut s = own_scenario(
        "own_store_self_closure_beside_a_checkpoint",
        "a revoked device leaves by its own manifest at the very place of its revocation, on a branch that is not the main one, and names an entry the checkpoint of the main branch does not cover: that manifest is not of the checkpoint's set, and the checkpoint stays used",
        &w,
        &[&b, &c],
    );
    for x in [&genesis, &c1, &b1, &second, &point, &late] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

/// `c` moves to its next segment on a branch that loses; with `again` it writes
/// there and moves once more. `b` writes under the last of these manifests, and
/// `a`, whose branch wins, closes the generation.
fn own_store_close_keeps_a_losing_branch(again: bool) -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let c1 = w
        .log
        .append(&c, 1, op_draft(genesis.entry_ref.entry_hash, 0xA90));
    let second = after(&w, &genesis, |_| {});
    let loses = w.log.append(&b, 1, second.clone());
    let d = after(&w, &loses, |next| move_device(next, 2, &c1.entry_ref));
    let mut moved = w.log.append(&c, 1, d);
    let mut beside = vec![(moved.clone(), APPLIED)];
    if again {
        // In a segment the main branch never opened.
        let c2 = in_stream(moved.entry_ref.entry_hash, STREAM + 2, 0xA91, vec![]);
        let c2 = w.log.append(&c, 3, c2);
        let d = after(&w, &moved, |next| move_device(next, 2, &c2.entry_ref));
        moved = w.log.append(&c, 3, d);
        beside.push((c2, "rejected:log_author_not_permitted"));
        beside.push((moved.clone(), APPLIED));
    }
    let b1 = in_stream(moved.entry_ref.entry_hash, STREAM + 1, 0xA92, vec![]);
    let b1 = w.log.append(&b, 1, b1);
    let wins = grind_by(&mut w.log, &w.o, &second, 0x1_0000, |s| below(s, &loses));
    let d = without_last(&w, &wins, &c1.entry_ref);
    let third = w.log.append(&w.o, 1, d);
    let mh3 = third.entry_ref.entry_hash;
    let mut heads = heads_of(&w, &own_chains(&w, &b, &c)[..2]);
    heads.push(c1.entry_ref);
    let point = point_by(&mut w.log, &w.o, 1, None, mh3, heads, &[&c1, &b1]);
    let close = close_over(&mut w.log, &w.o, mh3, &point);
    let (name, description) = if again {
        (
            "own_store_close_keeps_a_manifest_past_a_lost_segment",
            "a device moves to its next segment twice on a branch that loses, and writes between: no checkpoint of the main branch reaches the second of these manifests, but an entry of the last checkpoint names it, so the close leaves both",
        )
    } else {
        (
            "own_store_close_keeps_a_self_closure_of_a_losing_branch",
            "a device moves to its next segment on a branch that loses, and another writes under that manifest: the last checkpoint of the main branch covers the entry and not the manifest, and the close leaves both",
        )
    };
    let mut s = own_scenario(name, description, &w, &[&b, &c]);
    for x in [&genesis, &c1, &wins, &third, &loses] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    for (x, outcome) in &beside {
        s.entry(x, outcome, NOT_SENT);
    }
    for x in [&b1, &point, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

fn own_store_close_keeps_its_branch_past_a_closure() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let start = w.log.head(&chain(&c, 1));
    let d = after(&w, &genesis, |_| {});
    let of_c = w.log.append(&c, 1, d);
    // `a` takes `c` out below that manifest, at its level, and loses it.
    let d = without_last(&w, &genesis, &start);
    let out = grind_by(&mut w.log, &w.o, &d, 0x1_0000, |s| below(&of_c, s));
    let b1 = op_draft(of_c.entry_ref.entry_hash, 0xA93);
    let b1 = w.log.append(&b, 1, b1);
    let d = without_last(&w, &of_c, &start);
    let third = w.log.append(&w.o, 1, d);
    let mh3 = third.entry_ref.entry_hash;
    let mut heads = heads_of(&w, &own_chains(&w, &b, &c)[..2]);
    heads.push(start);
    let point = point_by(&mut w.log, &w.o, 1, None, mh3, heads, &[&b1]);
    let close = close_over(&mut w.log, &w.o, mh3, &point);
    let mut s = own_scenario(
        "own_store_close_keeps_its_branch_past_a_closure",
        "two manifests of one level: one takes out the signer of the other below that one's place, and loses. The main branch goes over a manifest that no frontier reaches, and the close of the generation leaves it, with what stands under it",
        &w,
        &[&b, &c],
    );
    for x in [&genesis, &of_c, &out, &b1, &third, &point, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

/// `c` had not seen the close and moved to its next segment, where it wrote; so
/// did `b`, under that manifest.
fn own_store_close_cuts_a_later_manifest() -> Vec<Value> {
    let mut o = own_closed(0xA94);
    let d = after(&o.w, &o.genesis, |next| {
        move_device(next, 2, &o.c1.entry_ref)
    });
    let moved = o.w.log.append(&o.c, 1, d);
    let mh2 = moved.entry_ref.entry_hash;
    let c2 = in_stream(mh2, STREAM + 1, 0xA96, vec![]);
    let c2 = o.w.log.append(&o.c, 2, c2);
    let b1 = in_stream(mh2, STREAM + 2, 0xA97, vec![]);
    let b1 = o.w.log.append(&o.b, 1, b1);
    let mut s = o.scenario(
        "own_store_close_cuts_a_later_manifest",
        "a device that had not seen the close moved to its next segment and wrote there: neither the last checkpoint, nor an entry of its set, nor the close stands on that manifest, so the close cuts it with what is under it, and what the device wrote goes back to its queue",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&moved, REQUEUED, NOT_SENT);
    s.entry(&c2, REQUEUED, NOT_SENT);
    s.entry(&b1, AFTER_CUT, NOT_SENT);
    s.candidates = Some(vec![o.genesis.clone(), moved]);
    s.cases("ok")
}

/// `a` signs the last checkpoint under a manifest of `c` that stands past a
/// closure; `b`, which had seen neither, wrote two manifests on a branch that
/// wins, and `a` closes under the second.
fn own_store_close_under_a_newer_manifest() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let start = w.log.head(&chain(&c, 1));
    let b1 = op_draft(genesis.entry_ref.entry_hash, 0xA98);
    let b1 = w.log.append(&b, 1, b1);
    let second = after(&w, &genesis, |_| {});
    let of_c = w.log.append(&c, 1, second.clone());
    // `a` takes `c` out below that manifest, at its level, and loses it.
    let d = without_last(&w, &genesis, &start);
    let out = grind_by(&mut w.log, &w.o, &d, 0x1_0000, |s| below(&of_c, s));
    let mut heads = heads_of(&w, &own_chains(&w, &b, &c)[..2]);
    heads.push(start);
    let named = of_c.entry_ref.entry_hash;
    let point = point_by(&mut w.log, &w.o, 1, None, named, heads, &[&b1]);
    let wins = grind_by(&mut w.log, &b, &second, 0x1_0000, |s| below(s, &of_c));
    let d = after(&w, &wins, |_| {});
    let newer = w.log.append(&b, 1, d);
    let close = close_over(&mut w.log, &w.o, newer.entry_ref.entry_hash, &point);
    let mut s = own_scenario(
        "own_store_close_under_a_newer_manifest",
        "the author of the last checkpoint reads two newer manifests, of a branch that wins, and closes the generation under the second: no frontier reaches them, nor the manifest of the checkpoint, which stands past a closure; but the close stands on the first two and the checkpoint on the third, so the close leaves them all",
        &w,
        &[&b, &c],
    );
    for x in [&genesis, &b1, &of_c, &out, &point, &wins, &newer, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

/// `c` moved to its next segment by a manifest that loses its level; `b` wrote
/// on the main branch and saw that manifest.
fn own_store_close_cuts_a_manifest_only_seen() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0xA9A));
    let d = after(&w, &genesis, |next| move_device(next, 2, &c1.entry_ref));
    let moved = w.log.append(&c, 1, d);
    let d = after(&w, &genesis, |_| {});
    let wins = grind_by(&mut w.log, &w.o, &d, 0x1_0000, |s| below(s, &moved));
    let mh2 = wins.entry_ref.entry_hash;
    let mut d = in_stream(mh2, STREAM + 1, 0xA9B, vec![]);
    d.seen_heads = vec![moved.entry_ref];
    let b1 = w.log.append(&b, 1, d);
    let mut heads = heads_of(&w, &own_chains(&w, &b, &c)[..2]);
    heads.push(c1.entry_ref);
    let point = point_by(&mut w.log, &w.o, 1, None, mh2, heads, &[&c1, &b1]);
    let close = close_over(&mut w.log, &w.o, mh2, &point);
    let mut s = own_scenario(
        "own_store_close_cuts_a_manifest_only_seen",
        "an entry of the last checkpoint's set has a manifest of a losing branch among its seen heads, and nothing stands on that manifest: the close cuts it, and the entry stays applied",
        &w,
        &[&b, &c],
    );
    for x in [&genesis, &c1, &moved, &wins, &b1, &point, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.settle(&moved, AFTER_CUT);
    s.changes = Some(json!({
        "rolled_back": refs(&[&moved]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.candidates = Some(vec![genesis, moved, wins]);
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

fn own_store_single_owner_account() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    // A second account in the store's genesis: the store is not shared.
    w.genesis_section
        .members
        .push(member([0xB2; 32], Role::Editor, vec![slot(&w.m, 1)]));
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let op = w.log.append(&c, 1, op_draft(g, 0x991));
    let mut s = own_scenario(
        "own_store_single_owner_account",
        "a manifest of the store with a second account is invalid and discarded; nothing names a manifest the store accepted",
        &w,
        &[&b, &c],
    );
    // Such a genesis gives no pins of own creation: the device got them
    // from another one, and still finds the manifest invalid.
    s.input.insert(
        "pins".into(),
        hex_of(
            &pins_of(GenesisSource::TrustTransfer, &genesis, &[])
                .encode()
                .expect("pins"),
        ),
    );
    s.entry(&genesis, DISCARDED, NOT_SENT);
    s.entry(&op, WAITING, NOT_SENT);
    // At the end of the read the pinned genesis, no candidate, is an alarm.
    s.unfinished = true;
    s.cases("syncing")
}

fn own_store_generation_close() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9A1));
    let frontier = own_chains(&w, &b, &c)
        .iter()
        .map(|ch| w.log.head(ch))
        .collect::<Vec<_>>();
    let point = point_by(&mut w.log, &w.o, 1, None, g, frontier, &[&genesis, &c1]);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let own_late = w.log.append(&c, 1, op_draft(g, 0x9A2));
    let other_late = w.log.append(&b, 1, op_draft(g, 0x9A3));
    let mut s = own_scenario(
        "own_store_generation_close",
        "after the close nothing past the last checkpoint's frontier applies: the own device's entries go back to its queue, another device's are cut",
        &w,
        &[&b, &c],
    );
    s.own(&c);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&point, APPLIED, NOT_SENT);
    s.entry(&close, APPLIED, NOT_SENT);
    s.entry(&own_late, REQUEUED, NOT_SENT);
    s.entry(&other_late, AFTER_CUT, NOT_SENT);
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

fn own_store_next_generation_two_geneses() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9A6));
    let frontier = own_chains(&w, &b, &c)
        .iter()
        .map(|ch| w.log.head(ch))
        .collect::<Vec<_>>();
    let point = point_by(&mut w.log, &w.o, 1, None, g, frontier, &[&genesis, &c1]);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let x = next_genesis_of(&w, &close, &w.o, 1, 0x9C6);
    let y = next_genesis_of(&w, &close, &w.o, 1, 0x9C7);
    let smaller = x.entry_ref.entry_hash.min(y.entry_ref.entry_hash);
    let mut s = own_scenario(
        "own_store_next_generation_two_geneses",
        "two geneses of the next generation by the close's author, both naming the applied close: no fork, the view takes the smaller hash in any order",
        &w,
        &[&b, &c],
    );
    s.own(&c);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&point, APPLIED, NOT_SENT);
    s.entry(&close, APPLIED, NOT_SENT);
    s.next_genesis(&x, NOT_SENT, 1);
    s.next_genesis(&y, NOT_SENT, 2);
    s.states.insert("1".into(), state_hash(&point));
    s.next_genesis = Some(smaller);
    s.cases("ok")
}

/// A manifest of seq 1 of generation 1 whose one member is `account` with
/// `signer`'s segment `segment`, signed by `signer` in `log`.
fn second_genesis(
    log: &mut LogBuilder,
    signer: &Signer,
    segment: u64,
    account: [u8; 32],
) -> Signed {
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&id(SPACE), 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: World::commitment(1),
        module_id: "pim".into(),
        members: vec![member(account, Role::Owner, vec![slot(signer, segment)])],
        closed_chains: vec![],
    };
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    d.op_id = Some(id(0x9F0));
    log.append(signer, segment, d)
}

/// `final.second_genesis` for one genesis.
fn second(genesis: &Signed, own: bool) -> Vec<Value> {
    vec![json!({ "hash": hex::encode(genesis.entry_ref.entry_hash), "own": own })]
}

fn own_store_no_pins_applies_nothing() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9B1));
    let b1 = w.log.append(&b, 1, op_draft(g, 0x9B2));
    let mut s = own_scenario(
        "own_store_no_pins_applies_nothing",
        "a device with no pins has no trusted genesis: it applies nothing, not even the genesis, after a complete read",
        &w,
        &[&b, &c],
    );
    s.untrusted = true;
    s.entry(&genesis, WAITING, NOT_SENT);
    s.entry(&c1, WAITING, NOT_SENT);
    s.entry(&b1, WAITING, NOT_SENT);
    s.reached_server_head();
    s.cases("genesis_untrusted")
}

fn own_store_second_genesis_own_account_warns() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9C1));
    let g2 = second_genesis(&mut w.log, &b, 2, [0xA1; 32]);
    let x1 = w
        .log
        .append(&b, 2, op_draft(g2.entry_ref.entry_hash, 0x9C2));
    let mut s = own_scenario(
        "own_store_second_genesis_own_account_warns",
        "a second manifest of seq 1 of the own account alone: discarded with what stands on it, the device warns and goes on by the trusted genesis",
        &w,
        &[&b, &c],
    );
    s.own(&c);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&g2, DISCARDED, NOT_SENT);
    s.entry(&x1, DISCARDED, NOT_SENT);
    s.reached_server_head();
    s.second_genesis = second(&g2, true);
    s.cases("ok")
}

fn own_store_second_genesis_foreign_account_silent() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let x = Signer::new(0x47, [0xEE; 32], id(0x14), &["pim"]);
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9D1));
    let g2 = second_genesis(&mut w.log, &x, 1, [0xEE; 32]);
    let mut s = own_scenario(
        "own_store_second_genesis_foreign_account_silent",
        "a second manifest of seq 1 of another account: discarded, and the device shows nothing (only its diagnostics note it)",
        &w,
        &[&b, &c, &x],
    );
    s.own(&c);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&g2, DISCARDED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.second_genesis = second(&g2, false);
    s.cases("ok")
}

fn own_store_second_genesis_same_place_is_no_fork() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let a2 = w.log.append(&w.o, 1, op_draft(g, 0x9E1));
    // The same device at position 1 of the same segment, a second start.
    let mut fresh = LogBuilder::new(id(SPACE), 1);
    let g2 = second_genesis(&mut fresh, &w.o, 1, [0xA1; 32]);
    let mut s = own_scenario(
        "own_store_second_genesis_same_place_is_no_fork",
        "a second manifest of seq 1 at position 1 of the device that signed the trusted one takes no place: discarded, no fork of the chain",
        &w,
        &[&b, &c],
    );
    s.own(&c);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&g2, DISCARDED, NOT_SENT);
    s.entry(&a2, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.second_genesis = second(&g2, true);
    s.cases("ok")
}

/// The own store's pins after a whole read of `read` by a device of the
/// account that signed `genesis`: `manifests` and the genesis as candidates,
/// the heads of `read`.
fn own_pins(genesis: &Signed, manifests: &[&Signed], read: &[&Signed]) -> Value {
    let mut heads: Vec<EntryRef> = Vec::new();
    for r in read.iter().map(|s| s.entry_ref) {
        match heads.iter_mut().find(|h| h.chain == r.chain) {
            Some(h) if h.position < r.position => *h = r,
            Some(_) => {}
            None => heads.push(r),
        }
    }
    let mut pins = pins_of(GenesisSource::OwnCreation, genesis, &heads);
    for m in manifests {
        let Section::Manifest(section) = &m.entry.section else {
            panic!("a manifest")
        };
        pins.manifests
            .push((section.manifest_seq, m.entry_ref.entry_hash));
    }
    pins.manifests.sort();
    hex_of(&pins.encode().expect("pins"))
}

/// `final.alarm`: the conditions by their numbers in 2b.
fn alarm(conditions: &[u8], can_continue: bool) -> Value {
    json!({ "conditions": conditions, "continue": can_continue })
}

/// Position 0 of `chain`: a closure there closes the whole segment.
fn chain_start(c: ChainId) -> EntryRef {
    EntryRef {
        chain: c,
        position: 0,
        entry_hash: entry::chain_genesis(&id(SPACE), 1, &c),
    }
}

/// Takes `device` out of the one member and closes `c` at `at`.
fn revoke(next: &mut ManifestSection, device: Uuid, c: ChainId, at: &EntryRef) {
    next.members[0].devices.retain(|d| d.device_id != device);
    next.closed_chains.push(plain_closure(c, at));
    next.closed_chains
        .sort_by_key(|x| (x.chain.device_id, x.chain.chain_segment));
}

/// `a` revokes `b` at level 3; the revoked `b` answers a level below by
/// revoking `c`, and writes on; `a` writes on.
/// The entries: `[g, m2, a3, m3, a4]` read first, then `[m2t, b2, a5]`.
fn c2_world() -> (World, Signer, Signer, Vec<Signed>) {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let (bc, cc) = (chain(&b, 1), chain(&c, 1));
    let m2 = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let a3 = w
        .log
        .append(&w.o, 1, op_draft(m2.entry_ref.entry_hash, 0x9F1));
    let bid = b.device_id();
    let m3 = w.log.append(
        &w.o,
        1,
        after(&w, &m2, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let a4 = w
        .log
        .append(&w.o, 1, op_draft(m3.entry_ref.entry_hash, 0x9F2));
    let cid = c.device_id();
    let m2t = w.log.append(
        &b,
        1,
        after(&w, &genesis, |next| revoke(next, cid, cc, &chain_start(cc))),
    );
    let b2 = w
        .log
        .append(&b, 1, op_draft(m2t.entry_ref.entry_hash, 0x9F3));
    let a5 = w
        .log
        .append(&w.o, 1, op_draft(m3.entry_ref.entry_hash, 0x9F4));
    (w, b, c, vec![genesis, m2, a3, m3, a4, m2t, b2, a5])
}

/// The pins of the device that read `[g, m2, a3, m3, a4]` of [`c2_world`].
fn c2_pins(e: &[Signed]) -> Value {
    own_pins(&e[0], &[&e[1], &e[3]], &[&e[0], &e[1], &e[2], &e[3], &e[4]])
}

/// The steps of [`c2_world`] up to the end of the read, as the device
/// without an alarm sees them.
fn c2_steps(s: &mut Scenario, e: &[Signed]) {
    for x in &e[..6] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&e[6], AFTER_CUT, NOT_SENT);
    s.entry(&e[7], APPLIED, NOT_SENT);
    s.reached_server_head();
}

fn own_store_c2_reply_after_pin_alarms() -> Vec<Value> {
    let (w, b, c, e) = c2_world();
    let mut s = own_scenario(
        "own_store_c2_reply_after_pin_alarms",
        "rule C-2: the revoked device answers a level below its revocation, after the device pinned it; at the end of the read the manifest past the pinned closure is an alarm, «continue» is offered, the pins stay and only what they cover applies",
        &w,
        &[&b, &c],
    );
    s.input.insert("pins".into(), c2_pins(&e));
    c2_steps(&mut s, &e);
    s.settle(&e[5], AFTER_CUT);
    s.settle(&e[7], WAITING);
    s.alarm = alarm(&[3], true);
    s.changes = Some(json!({
        "rolled_back": refs(&[&e[5], &e[7]]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("integrity_error:manifest_fork")
}

fn own_store_c2_same_read_without_pins_no_alarm() -> Vec<Value> {
    let (w, b, c, e) = c2_world();
    let mut s = own_scenario(
        "own_store_c2_same_read_without_pins_no_alarm",
        "rule C-2: a device that pinned neither the revocation nor the answer reads both in one read: no alarm; both manifests are candidates, and the revoked device's later entry is cut",
        &w,
        &[&b, &c],
    );
    c2_steps(&mut s, &e);
    // `a`'s entries are concurrent: the later one goes before.
    s.changes = Some(reordered_stream());
    s.cases("ok")
}

fn own_store_continue_rewrites_pins() -> Vec<Value> {
    let (w, b, c, e) = c2_world();
    let mut s = own_scenario(
        "own_store_continue_rewrites_pins",
        "«continue» after the alarm of rule C-2: the pins become those of the read, the answer of the revoked device a candidate among them, and the state is the one every device computes",
        &w,
        &[&b, &c],
    );
    s.input.insert("pins".into(), c2_pins(&e));
    c2_steps(&mut s, &e);
    s.continue_after_alarm(None);
    s.changes = Some(json!({
        "rolled_back": refs(&[&e[5], &e[7]]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn own_store_honest_main_switch_no_alarm() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let by_a = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let by_b = w.log.append(&b, 1, after(&w, &genesis, |_| {}));
    let (smaller, larger) = if by_a.entry_ref.entry_hash < by_b.entry_ref.entry_hash {
        (&by_a, &by_b)
    } else {
        (&by_b, &by_a)
    };
    let mut s = own_scenario(
        "own_store_honest_main_switch_no_alarm",
        "two manifests of seq 2 without closures: the device pinned the larger one, the smaller one comes and takes the main branch; an honest race, no alarm",
        &w,
        &[&b, &c],
    );
    s.input.insert(
        "pins".into(),
        own_pins(&genesis, &[larger], &[&genesis, larger]),
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(larger, APPLIED, NOT_SENT);
    s.entry(smaller, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.cases("ok")
}

/// `a` revokes `b` at level 3; `b`, offline, signs three manifests in a row:
/// those of levels 2 and 3 stay candidates, the one of level 4 does not.
fn offline_world() -> (World, Signer, Signer, Vec<Signed>) {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let bc = chain(&b, 1);
    let bid = b.device_id();
    let m2 = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let m3 = w.log.append(
        &w.o,
        1,
        after(&w, &m2, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    // Of two manifests of a level the smaller hash leads: `m2` keeps the main
    // branch, so `o` has nothing to carry.
    let d = after(&w, &genesis, |_| {});
    let m2t = grind_by(&mut w.log, &b, &d, 0x1_0000, |s| below(&m2, s));
    let m3t = w.log.append(&b, 1, after(&w, &m2t, |_| {}));
    let m4t = w.log.append(&b, 1, after(&w, &m3t, |_| {}));
    (w, b, c, vec![genesis, m2, m3, m2t, m3t, m4t])
}

fn offline_pins(e: &[Signed]) -> Value {
    own_pins(&e[0], &[&e[1], &e[2]], &[&e[0], &e[1], &e[2]])
}

fn offline_steps(s: &mut Scenario, e: &[Signed]) {
    for x in &e[..5] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&e[5], AFTER_CUT, NOT_SENT);
    s.reached_server_head();
}

fn own_store_alarm_same_in_any_order() -> Vec<Value> {
    let (w, b, c, e) = offline_world();
    let mut s = own_scenario(
        "own_store_alarm_same_in_any_order",
        "the revoked device signed three manifests past its pinned closure: the alarm is judged at the end of the read from the pins and the whole set, the same in every order of the files",
        &w,
        &[&b, &c],
    );
    s.input.insert("pins".into(), offline_pins(&e));
    offline_steps(&mut s, &e);
    s.settle(&e[3], AFTER_CUT);
    s.settle(&e[4], AFTER_CUT);
    s.alarm = alarm(&[3], true);
    s.changes = Some(json!({
        "rolled_back": refs(&[&e[3], &e[4]]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("integrity_error:manifest_fork")
}

fn own_store_continue_acknowledges_non_candidate() -> Vec<Value> {
    let (w, b, c, e) = offline_world();
    let mut s = own_scenario(
        "own_store_continue_acknowledges_non_candidate",
        "«continue» after the revoked device signed three manifests past its pinned closure: the one that is no candidate goes to the acknowledged ones, and the next read is quiet",
        &w,
        &[&b, &c],
    );
    s.input.insert("pins".into(), offline_pins(&e));
    offline_steps(&mut s, &e);
    s.continue_after_alarm(None);
    s.reached_server_head();
    s.acknowledged = vec![e[5].entry_ref.entry_hash];
    s.changes = Some(json!({
        "rolled_back": refs(&[&e[3], &e[4]]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("ok")
}

/// `a`'s manifest of seq 2 and an entry on it; the device pinned both.
fn missing_world() -> (World, Signer, Signer, Signed, Signed, Signed, Value) {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let m2 = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let a3 = w
        .log
        .append(&w.o, 1, op_draft(m2.entry_ref.entry_hash, 0x9F5));
    let pins = own_pins(&genesis, &[&m2], &[&genesis, &m2, &a3]);
    (w, b, c, genesis, m2, a3, pins)
}

fn own_store_missing_pinned_manifest_alarms() -> Vec<Value> {
    let (w, b, c, genesis, m2, a3, pins) = missing_world();
    let mut s = own_scenario(
        "own_store_missing_pinned_manifest_alarms",
        "the file of a pinned manifest is gone from the store: an alarm, «continue» is not offered (it would accept a rollback), and the device names the head whose chain it writes back",
        &w,
        &[&b, &c],
    );
    s.input.insert("pins".into(), pins);
    s.entry(&a3, WAITING, NOT_SENT);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.alarm = alarm(&[1], false);
    s.restore = vec![a3.entry_ref];
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [],
    }));
    let _ = m2;
    s.cases("integrity_error:manifest_fork")
}

fn own_store_missing_pinned_manifest_restored() -> Vec<Value> {
    let (w, b, c, genesis, m2, a3, pins) = missing_world();
    let mut s = own_scenario(
        "own_store_missing_pinned_manifest_restored",
        "the file of a pinned manifest is gone: «continue» is refused; the device writes the file back from its own copy, and the next read has no alarm",
        &w,
        &[&b, &c],
    );
    s.order_sensitive = true;
    s.input.insert("pins".into(), pins);
    s.entry(&a3, WAITING, NOT_SENT);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.continue_after_alarm(Some("manifest_fork"));
    s.entry(&m2, APPLIED, NOT_SENT);
    s.settle(&a3, APPLIED);
    s.reached_server_head();
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("ok")
}

fn own_store_pins_full() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let m2 = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let m3 = w.log.append(&w.o, 1, after(&w, &m2, |_| {}));
    let m4 = w.log.append(&w.o, 1, after(&w, &m3, |_| {}));
    let a5 = w
        .log
        .append(&w.o, 1, op_draft(m4.entry_ref.entry_hash, 0x9F6));
    let mut s = own_scenario(
        "own_store_pins_full",
        "the pins hold 3 candidates here (4 096 in use): the fourth candidate and what its author wrote after it apply like any other, the fourth stays out of the pins, and the device writes only what closes the generation (pins_full); the way out is the next generation",
        &w,
        &[&b, &c],
    );
    s.input.insert("candidate_limit".into(), json!(3));
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&m3, APPLIED, NOT_SENT);
    s.entry(&m4, APPLIED, NOT_SENT);
    s.entry(&a5, APPLIED, NOT_SENT);
    s.reached_server_head();
    // The pins: the first 3 candidates in the order of the levels.
    s.candidates = Some(vec![genesis.clone(), m2.clone(), m3.clone()]);
    s.write = Some("pins_full");
    s.cases("ok")
}

/// `b` revokes `c` at `c1` (level 3) and the device pinned it with the pins
/// full; `c` signs its own manifest of level 3 past that closure.
fn own_store_late_manifest_past_full_pins_alarms() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let (cc, cid) = (chain(&c, 1), c.device_id());
    let m2 = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let c1 = w
        .log
        .append(&c, 1, op_draft(genesis.entry_ref.entry_hash, 0x9F7));
    let m3b = w.log.append(
        &b,
        1,
        after(&w, &m2, |next| revoke(next, cid, cc, &c1.entry_ref)),
    );
    let m3c = w.log.append(&c, 1, after(&w, &m2, |_| {}));
    let mut s = own_scenario(
        "own_store_late_manifest_past_full_pins_alarms",
        "the pins hold 3 candidates here and are full with the revocation of a device; the revoked device's own manifest past that closure has no place in the pins, yet no pinned head covers it: the device does not know it, so it is a late manifest and an alarm with «continue», as without a limit",
        &w,
        &[&b, &c],
    );
    s.own(&w.o);
    s.input.insert("candidate_limit".into(), json!(3));
    s.input.insert(
        "pins".into(),
        own_pins(&genesis, &[&m2, &m3b], &[&genesis, &m2, &c1, &m3b]),
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&m3b, APPLIED, NOT_SENT);
    s.entry(&m3c, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.settle(&m3c, AFTER_CUT);
    s.alarm = alarm(&[3], true);
    s.changes = Some(json!({
        "rolled_back": refs(&[&m3c]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("integrity_error:manifest_fork")
}

/// `a` revokes `b` at `b1` (level 2) and writes on; the device pinned it.
/// `c` signs a harmless manifest of level 2, and `b` answers a level above
/// the revocation, closing itself at `b1` but also taking `a` out.
fn impure_self_closure_world() -> (World, Signer, Signer, Vec<Signed>) {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let (ac, bc) = (chain(&w.o, 1), chain(&b, 1));
    let b1 = w
        .log
        .append(&b, 1, op_draft(genesis.entry_ref.entry_hash, 0x9F7));
    let bid = b.device_id();
    let m2 = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &b1.entry_ref)),
    );
    let a3 = w
        .log
        .append(&w.o, 1, op_draft(m2.entry_ref.entry_hash, 0x9F8));
    let m2c = w.log.append(&c, 1, after(&w, &genesis, |_| {}));
    let aid = w.o.device_id();
    let far = EntryRef {
        chain: ac,
        position: 100,
        entry_hash: [0x77; 32],
    };
    let m3b = w.log.append(
        &b,
        1,
        after(&w, &m2c, |next| {
            revoke(next, aid, ac, &far);
            revoke(next, bid, bc, &b1.entry_ref);
        }),
    );
    (w, b, c, vec![genesis, b1, m2, a3, m2c, m3b])
}

fn own_store_impure_self_closure_past_lower_revocation() -> Vec<Value> {
    let (w, b, c, e) = impure_self_closure_world();
    let mut s = own_scenario(
        "own_store_impure_self_closure_past_lower_revocation",
        "the revoked device answers a level above its revocation with a manifest that closes itself at the revocation's place but also takes another device out: only a pure self-closure escapes a closure of a lower level, so the manifest is cut; the device that pinned the revocation sees it as a late manifest, and «continue» acknowledges it",
        &w,
        &[&b, &c],
    );
    s.input.insert(
        "pins".into(),
        own_pins(&e[0], &[&e[2]], &[&e[0], &e[1], &e[2], &e[3]]),
    );
    for x in &e[..5] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&e[5], AFTER_CUT, NOT_SENT);
    s.reached_server_head();
    s.continue_after_alarm(None);
    s.acknowledged = vec![e[5].entry_ref.entry_hash];
    // Under the alarm only what the pins cover applies: `c`'s manifest
    // until «continue».
    s.changes = Some(json!({
        "rolled_back": refs(&[&e[4]]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

/// 2b «Запоздавший отзыв»: one set of files, the device `a` that pinned
/// the revocation first.
fn own_store_late_revocation_device_a() -> Vec<Value> {
    let (w, b, c, e) = offline_world();
    let mut s = own_scenario(
        "own_store_late_revocation_device_a",
        "a late revocation: the device that revoked and pinned it reads the revoked device's manifests signed offline past it; an alarm with «continue», which acknowledges the one that is no candidate",
        &w,
        &[&b, &c],
    );
    s.own(&w.o);
    s.input.insert("pins".into(), offline_pins(&e));
    offline_steps(&mut s, &e);
    s.continue_after_alarm(None);
    s.acknowledged = vec![e[5].entry_ref.entry_hash];
    s.changes = Some(json!({
        "rolled_back": refs(&[&e[3], &e[4]]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("ok")
}

/// The same files read by `c`, which pinned neither.
fn own_store_late_revocation_device_c() -> Vec<Value> {
    let (w, b, c, e) = offline_world();
    let mut s = own_scenario(
        "own_store_late_revocation_device_c",
        "a late revocation: a third device that pinned neither the revocation nor the late manifests reads them in one read: no alarm, the same outcomes as the revoking device after «continue»",
        &w,
        &[&b, &c],
    );
    s.own(&c);
    offline_steps(&mut s, &e);
    s.acknowledged = vec![e[5].entry_ref.entry_hash];
    s.cases("ok")
}

fn own_store_revoked_device_stops_writing() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let bc = chain(&b, 1);
    let bid = b.device_id();
    let m2 = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let b1 = w
        .log
        .append(&b, 1, op_draft(genesis.entry_ref.entry_hash, 0x9F9));
    let mut s = own_scenario(
        "own_store_revoked_device_stops_writing",
        "the device sees a candidate that closes its own segment: it writes nothing more there, and its unsent edit goes back to its queue",
        &w,
        &[&b, &c],
    );
    s.own(&b);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&b1, "returned_to_queue", NOT_SENT);
    s.reached_server_head();
    s.write = Some("own_segment_closed");
    s.cases("ok")
}

fn own_store_revoked_device_newer_manifest_does_not_stop() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let bc = chain(&b, 1);
    let bid = b.device_id();
    let m2 = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    // After its revocation `b` signs a newer writer's manifest in a segment
    // nobody opened, and an entry of its closed chain that names it.
    let newer = w
        .log
        .append(&b, 2, with_tag(after(&w, &genesis, |_| {}), 0x8007));
    let b1 = w
        .log
        .append(&b, 1, op_draft(newer.entry_ref.entry_hash, 0x9FC));
    let o1 = w
        .log
        .append(&w.o, 1, op_draft(m2.entry_ref.entry_hash, 0x9FD));
    let mut s = own_scenario(
        "own_store_revoked_device_newer_manifest_does_not_stop",
        "a revoked device signs a newer writer's manifest the rules refuse, and an entry under it: only a newer writer's manifest that passes the rules up to its unknown kind stops the space; this one stops nothing",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&newer, "rejected:log_author_not_permitted", NOT_SENT);
    s.entry(&b1, AFTER_CUT, NOT_SENT);
    s.entry(&o1, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.cases("ok")
}

fn own_store_newer_revocation_over_a_refused_unknown_kind() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let mut unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    unknown.key_epoch = 7;
    let unknown = w.log.append(&b, 1, unknown);
    let (cc, cid) = (chain(&c, 1), c.device_id());
    let revocation = after(&w, &genesis, |next| {
        revoke(next, cid, cc, &chain_start(cc));
    });
    let revocation = w.log.append(&b, 1, with_tag(revocation, 0x8007));
    let mut s = own_scenario(
        "own_store_newer_revocation_over_a_refused_unknown_kind",
        "a device signs an entry of an unknown control kind that the rules refuse for its epoch, and a newer writer's revocation over it: what is refused below does not hide the revocation, the space stops until an update",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&unknown, "rejected:log_author_not_permitted", NOT_SENT);
    s.entry(&revocation, WAITING, NOT_SENT);
    s.reached_server_head();
    s.cases("stopped_until_update")
}

fn own_store_fork_at_pinned_manifest_keeps_revocation() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let bc = chain(&b, 1);
    let bid = b.device_id();
    let mut backup = w.log.clone();
    let m2 = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let x = backup.append(&w.o, 1, op_draft(g, 0x9FA));
    let b1 = w.log.append(&b, 1, op_draft(g, 0x9FB));
    let mut s = own_scenario(
        "own_store_fork_at_pinned_manifest_keeps_revocation",
        "a second entry of the same key at the place of a pinned manifest that revokes a device: a fork, an integrity error; the pinned manifest keeps the place in any order, and its revocation is not rolled back",
        &w,
        &[&b, &c],
    );
    s.input
        .insert("pins".into(), own_pins(&genesis, &[&m2], &[&genesis, &m2]));
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&b1, AFTER_CUT, NOT_SENT);
    s.entry(&x, WAITING, NOT_SENT);
    s.reached_server_head();
    s.cases("integrity_error:log_fork")
}

fn own_store_two_manifests_at_one_place() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let (bc, cc) = (chain(&b, 1), chain(&c, 1));
    let (bid, cid) = (b.device_id(), c.device_id());
    let mut backup = w.log.clone();
    let m2a = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let m2b = backup.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, cid, cc, &chain_start(cc))),
    );
    let b1 = w.log.append(&b, 1, op_draft(g, 0x9FC));
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9FD));
    let mut s = own_scenario(
        "own_store_two_manifests_at_one_place",
        "one key signs two valid manifests at one place, each revoking another device: both are candidates of their level and a fork; the device that pinned one of them keeps it applied and has no alarm, as its candidate stays one",
        &w,
        &[&b, &c],
    );
    s.input.insert(
        "pins".into(),
        own_pins(&genesis, &[&m2a], &[&genesis, &m2a, &c1]),
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2a, APPLIED, NOT_SENT);
    s.entry(&b1, AFTER_CUT, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&m2b, WAITING, NOT_SENT);
    s.reached_server_head();
    s.cases("integrity_error:log_fork")
}

/// The fork of `own_store_fork_at_pinned_manifest_keeps_revocation`, and
/// `c`'s manifest of the same level that closes `o` below it with both
/// entries as proof: the fork is closed, the pinned manifest stays a
/// candidate and its revocation holds.
fn own_store_fork_at_manifest_place_closed() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let (oc, bc) = (chain(&w.o, 1), chain(&b, 1));
    let (oid, bid) = (w.o.device_id(), b.device_id());
    let mut backup = w.log.clone();
    let m2 = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let x = backup.append(&w.o, 1, op_draft(g, 0x9FE));
    let b1 = w.log.append(&b, 1, op_draft(g, 0x9FF));
    let fc = w.log.append(
        &c,
        1,
        after(&w, &genesis, |next| {
            next.members[0].devices.retain(|d| d.device_id != oid);
            next.closed_chains.push(fork_closure(oc, 1, g, 2, &m2, &x));
        }),
    );
    let mut s = own_scenario(
        "own_store_fork_at_manifest_place_closed",
        "a fork at the place of a pinned manifest, closed by a manifest of the same level that closes the forked chain below it with both entries as proof: the fork is gone, the pinned manifest stays a candidate and its revocation holds",
        &w,
        &[&b, &c],
    );
    s.input
        .insert("pins".into(), own_pins(&genesis, &[&m2], &[&genesis, &m2]));
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&b1, AFTER_CUT, NOT_SENT);
    s.entry(&x, WAITING, NOT_SENT);
    s.entry(&fc, APPLIED, NOT_SENT);
    s.settle(&x, AFTER_CUT);
    s.reached_server_head();
    s.cases("ok")
}

/// Two valid manifests of `o` at one place, and `c`'s fork closure of `o`
/// below them: both stay candidates, the fork is gone.
fn own_store_two_manifests_at_one_place_fork_closed() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let (oc, bc) = (chain(&w.o, 1), chain(&b, 1));
    let (oid, bid) = (w.o.device_id(), b.device_id());
    let mut backup = w.log.clone();
    let m2a = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let m2b = backup.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let b1 = w.log.append(&b, 1, op_draft(g, 0xA00));
    let fc = w.log.append(
        &c,
        1,
        after(&w, &genesis, |next| {
            next.members[0].devices.retain(|d| d.device_id != oid);
            next.closed_chains
                .push(fork_closure(oc, 1, g, 2, &m2a, &m2b));
        }),
    );
    let mut s = own_scenario(
        "own_store_two_manifests_at_one_place_fork_closed",
        "one key signs two valid manifests at one place, and a manifest of the same level closes that chain below them with both as proof: all three are candidates, the fork is gone, the revocation holds",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2a, APPLIED, NOT_SENT);
    s.entry(&b1, AFTER_CUT, NOT_SENT);
    // The closure waits for the second entry of its proof.
    s.entry(&fc, WAITING, NOT_SENT);
    s.entry(&m2b, APPLIED, NOT_SENT);
    s.settle(&fc, APPLIED);
    s.reached_server_head();
    s.cases("ok")
}

/// A sound prefix, then a fork of an ordinary chain: the pins the device
/// keeps under the integrity error are those of its last whole read, not of
/// the moment the read was sound, so no order of the files changes them.
fn own_store_fork_after_sound_prefix_keeps_pins() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let oc = chain(&w.o, 1);
    let m2 = w.log.append(&w.o, 1, after(&w, &genesis, |_| {}));
    let m3 = w.log.append(&w.o, 1, after(&w, &m2, |_| {}));
    let oid = w.o.device_id();
    let x = w.log.append(
        &b,
        1,
        after(&w, &genesis, |next| {
            revoke(next, oid, oc, &genesis.entry_ref)
        }),
    );
    let mut backup = w.log.clone();
    let c1 = w.log.append(&c, 1, op_draft(g, 0xA01));
    let c1f = backup.append(&c, 1, op_draft(g, 0xA02));
    let mut s = own_scenario(
        "own_store_fork_after_sound_prefix_keeps_pins",
        "a sound read of manifests and a revocation, then a second entry at one place of an ordinary chain: an integrity error; the pins name no head, so only the pinned genesis stays applied, and the pins are those the device started the read with, in any order of the files",
        &w,
        &[&b, &c],
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(&m3, APPLIED, NOT_SENT);
    s.entry(&x, APPLIED, NOT_SENT);
    s.settle(&m3, AFTER_CUT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.entry(&c1f, WAITING, NOT_SENT);
    for e in [&m2, &m3, &x, &c1] {
        s.settle(e, WAITING);
    }
    s.reached_server_head();
    s.changes = Some(json!({
        "rolled_back": refs(&[&m3, &m2, &x, &c1]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("integrity_error:log_fork")
}

/// The active device `a` signs an entry, then a newer writer's manifest; `c`
/// writes on the genesis, `b` on the newer writer's manifest. The device
/// pinned `a`'s entry in an earlier read.
fn own_store_stopped_applies_the_same_in_any_order() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let a1 = w.log.append(&w.o, 1, op_draft(g, 0xA03));
    let newer = w
        .log
        .append(&w.o, 1, with_tag(after(&w, &genesis, |_| {}), 0x8007));
    let c1 = w.log.append(&c, 1, op_draft(g, 0xA04));
    let b1 = w
        .log
        .append(&b, 1, op_draft(newer.entry_ref.entry_hash, 0xA05));
    let mut s = own_scenario(
        "own_store_stopped_applies_the_same_in_any_order",
        "a newer writer's manifest stops the own store until an update: under the stop only what the pins cover applies, as under an alarm and a fork, and the pins do not move: what the stop holds back waits for the update, and the outcomes and the pins are the same in any order of the files",
        &w,
        &[&b, &c],
    );
    s.input
        .insert("pins".into(), own_pins(&genesis, &[], &[&genesis, &a1]));
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&a1, APPLIED, NOT_SENT);
    s.entry(&newer, WAITING, NOT_SENT);
    s.entry(&c1, WAITING, NOT_SENT);
    s.entry(&b1, WAITING, NOT_SENT);
    s.reached_server_head();
    // The pins do not move while the store is stopped: `c`'s entry waits
    // for the update's next whole read.
    s.cases("stopped_until_update")
}

/// `a` revokes `b` at its start; the revoked `b` answers twice at one place,
/// at the level of the revocation: one manifest of its own and, in another
/// copy of the store, one that revokes `a`. The device pinned both as
/// candidates in an earlier read; the pinned head of `b`'s chain is the one
/// with the smaller hash.
fn own_store_missing_pinned_candidate_no_head_covers() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let (ac, bc) = (chain(&w.o, 1), chain(&b, 1));
    let (aid, bid) = (w.o.device_id(), b.device_id());
    let m2 = w.log.append(
        &w.o,
        1,
        after(&w, &genesis, |next| revoke(next, bid, bc, &chain_start(bc))),
    );
    let mut other = w.log.clone();
    let p = w.log.append(&b, 1, after(&w, &genesis, |_| {}));
    let q = other.append(
        &b,
        1,
        after(&w, &genesis, |next| {
            revoke(next, aid, ac, &genesis.entry_ref)
        }),
    );
    let c1 = w.log.append(&c, 1, op_draft(g, 0xA06));
    let (kept, lost) = if p.entry_ref.entry_hash < q.entry_ref.entry_hash {
        (&p, &q)
    } else {
        (&q, &p)
    };
    let mut s = own_scenario(
        "own_store_missing_pinned_candidate_no_head_covers",
        "the file of a pinned candidate no pinned head covers is gone (a second manifest at the place of a pinned head): an alarm without «continue»; its place cannot be known from the set, so the device names it by a reference with a nil device, segment 0, position 0 and its real hash, and looks for the file by the hash",
        &w,
        &[&b, &c],
    );
    s.input.insert(
        "pins".into(),
        own_pins(&genesis, &[&m2, &p, &q], &[&genesis, &m2, kept, &c1]),
    );
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.entry(&m2, APPLIED, NOT_SENT);
    s.entry(kept, APPLIED, NOT_SENT);
    s.entry(&c1, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.alarm = alarm(&[1], false);
    s.restore = vec![EntryRef {
        chain: ChainId {
            device_id: Uuid::nil(),
            chain_segment: 0,
        },
        position: 0,
        entry_hash: lost.entry_ref.entry_hash,
    }];
    s.cases("integrity_error:manifest_fork")
}

// The change of a losing manifest carried over the main branch (2b «Перенос
// изменения проигравшего состава (F6)»).

/// `draft` by `signer` (segment 1), its op id tried until its hash is below
/// `bound`: the winner of a race of manifests.
fn smaller_than(log: &mut LogBuilder, signer: &Signer, draft: &Draft, bound: &[u8; 32]) -> Signed {
    for k in 0..10_000u128 {
        let mut d = draft.clone();
        d.op_id = Some(id(0x9E00 + k));
        let e = log.sign(signer, 1, d);
        if e.entry_ref.entry_hash < *bound {
            log.advance(&e.entry_ref);
            return e;
        }
    }
    panic!("no smaller hash")
}

fn section_of(s: &Signed) -> &ManifestSection {
    match &s.entry.section {
        Section::Manifest(m) => m,
        _ => panic!("a manifest"),
    }
}

/// `b` admits `d` by a manifest that loses the race to `o`'s; `d` writes
/// under it; `b` carries the addition over `o`'s manifest and `d` sends its
/// edit again there. The entries: `[g, m2b, m2o, d1, m3b, d3]`, and what
/// `m3b` carries.
fn f6_world() -> (World, Signer, Signer, Signer, Vec<Signed>, ManifestSection) {
    let (mut w, b, c) = own_world();
    let d = Signer::new(0x47, [0xA1; 32], id(0x14), &["pim"]);
    let genesis = w.genesis();
    let m2b = w.log.append(
        &b,
        1,
        after(&w, &genesis, |next| {
            next.members[0].devices.push(slot(&d, 2))
        }),
    );
    let hb = m2b.entry_ref.entry_hash;
    let same = after(&w, &genesis, |_| {});
    let m2o = smaller_than(&mut w.log, &w.o, &same, &hb);
    let ho = m2o.entry_ref.entry_hash;
    let d1 = w.log.append(&d, 2, op_draft(hb, 0x9E1));
    let carried = rebase::rebase_manifest(
        section_of(&genesis),
        section_of(&m2b),
        &ho,
        section_of(&m2o),
        &[],
    )
    .expect("a carried addition");
    assert_eq!(carried.manifest_seq, 3);
    assert_eq!(
        carried.device(&d.device_id()).map(|(_, s)| s.chain_segment),
        Some(3)
    );
    let m3b = w.log.append(
        &b,
        1,
        Draft::control(entry::KIND_MANIFEST, ho, Section::Manifest(carried.clone())),
    );
    let d3 = w
        .log
        .append(&d, 3, op_draft(m3b.entry_ref.entry_hash, 0x9E1));
    (w, b, c, d, vec![genesis, m2b, m2o, d1, m3b, d3], carried)
}

fn own_store_f6_rebase_pending() -> Vec<Value> {
    let (w, b, c, d, e, carried) = f6_world();
    let mut s = own_scenario(
        "own_store_f6_rebase_pending",
        "the device that signed the losing manifest, which admitted a device, reads the race: the core gives it the manifest that carries the addition on top of the main branch, in the segment of the tip's seq plus one",
        &w,
        &[&b, &c, &d],
    );
    s.own(&b);
    for x in &e[..3] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&e[3], "rejected:log_author_not_permitted", NOT_SENT);
    s.reached_server_head();
    s.rebase = Some(carried);
    s.cases("ok")
}

fn own_store_f6_rebase_device_addition() -> Vec<Value> {
    let (w, b, c, d, e, _) = f6_world();
    let mut s = own_scenario(
        "own_store_f6_rebase_device_addition",
        "the losing manifest's addition is carried over the main branch: the admitted device's entry under the loser goes back to its queue, and the same op id sent again in the segment the carrying manifest opens applies",
        &w,
        &[&b, &c, &d],
    );
    s.own(&d);
    for x in &e[..3] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&e[3], REQUEUED, NOT_SENT);
    s.entry(&e[4], APPLIED, NOT_SENT);
    s.entry(&e[5], APPLIED, NOT_SENT);
    s.reached_server_head();
    s.cases("ok")
}

fn own_store_f6_empty_difference() -> Vec<Value> {
    let (w, b, c, d, e, _) = f6_world();
    let mut s = own_scenario(
        "own_store_f6_empty_difference",
        "once the carrying manifest is in the store, the loser's change against the main branch is empty: nothing is carried again, so a repeat after a restart is harmless",
        &w,
        &[&b, &c, &d],
    );
    s.own(&b);
    for x in &e[..3] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&e[3], "rejected:log_author_not_permitted", NOT_SENT);
    s.entry(&e[4], APPLIED, NOT_SENT);
    s.entry(&e[5], APPLIED, NOT_SENT);
    s.reached_server_head();
    s.cases("ok")
}

fn own_store_inherited_closure_below_signer_seen() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let cc = chain(&c, 1);
    let cid = c.device_id();
    let c1 = w.log.append(&c, 1, op_draft(g, 0x9E2));
    let c2 = w.log.append(&c, 1, op_draft(g, 0x9E3));
    let mut saw = op_draft(g, 0x9E4);
    saw.seen_heads = vec![c2.entry_ref];
    let o1 = w.log.append(&w.o, 1, saw);
    let m2b = w.log.append(
        &b,
        1,
        after(&w, &genesis, |next| revoke(next, cid, cc, &c1.entry_ref)),
    );
    let hb = m2b.entry_ref.entry_hash;
    let same = after(&w, &genesis, |_| {});
    let m2o = smaller_than(&mut w.log, &w.o, &same, &hb);
    // `o` saw `c` up to its second entry, and writes the closure after the
    // first all the same: it is inherited from `b`'s candidate.
    let m3o = w.log.append(
        &w.o,
        1,
        after(&w, &m2o, |next| revoke(next, cid, cc, &c1.entry_ref)),
    );
    let mut s = own_scenario(
        "own_store_inherited_closure_below_signer_seen",
        "a manifest writes the accumulated closure of a lower candidate below the position its signer saw: the closure is inherited, invariant 5 binds it by the checkpoints only, and the manifest is a candidate on the main branch",
        &w,
        &[&b, &c],
    );
    s.own(&w.o);
    for x in [&genesis, &c1, &m2b] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&c2, AFTER_CUT, NOT_SENT);
    for x in [&o1, &m2o, &m3o] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.reached_server_head();
    s.changes = Some(reordered_stream());
    s.cases("ok")
}

fn own_store_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(own_store_dangling_reference());
    cases.extend(own_store_syncing_health());
    cases.extend(own_store_manifest_fork_union_closures());
    cases.extend(own_store_revoked_device_reopens_history());
    cases.extend(own_store_recount_cancels_candidate());
    cases.extend(own_store_branch_race_monotonic());
    cases.extend(own_store_invalid_manifest_discarded());
    cases.extend(own_store_checkpoint_fork_smaller_hash());
    cases.extend(own_store_checkpoint_above_branch_closure());
    cases.extend(own_store_checkpoint_after_self_closure_removed());
    cases.extend(own_store_self_closure_beside_a_checkpoint());
    cases.extend(own_store_close_keeps_a_losing_branch(false));
    cases.extend(own_store_close_keeps_a_losing_branch(true));
    cases.extend(own_store_close_keeps_its_branch_past_a_closure());
    cases.extend(own_store_close_cuts_a_later_manifest());
    cases.extend(own_store_close_under_a_newer_manifest());
    cases.extend(own_store_close_cuts_a_manifest_only_seen());
    cases.extend(own_store_single_owner_account());
    cases.extend(own_store_generation_close());
    cases.extend(own_store_next_generation_two_geneses());
    cases.extend(own_store_no_pins_applies_nothing());
    cases.extend(own_store_second_genesis_own_account_warns());
    cases.extend(own_store_second_genesis_foreign_account_silent());
    cases.extend(own_store_second_genesis_same_place_is_no_fork());
    cases.extend(own_store_c2_reply_after_pin_alarms());
    cases.extend(own_store_c2_same_read_without_pins_no_alarm());
    cases.extend(own_store_honest_main_switch_no_alarm());
    cases.extend(own_store_alarm_same_in_any_order());
    cases.extend(own_store_continue_rewrites_pins());
    cases.extend(own_store_continue_acknowledges_non_candidate());
    cases.extend(own_store_missing_pinned_manifest_alarms());
    cases.extend(own_store_missing_pinned_manifest_restored());
    cases.extend(own_store_pins_full());
    cases.extend(own_store_late_manifest_past_full_pins_alarms());
    cases.extend(own_store_impure_self_closure_past_lower_revocation());
    cases.extend(own_store_late_revocation_device_a());
    cases.extend(own_store_late_revocation_device_c());
    cases.extend(own_store_revoked_device_stops_writing());
    cases.extend(own_store_revoked_device_newer_manifest_does_not_stop());
    cases.extend(own_store_newer_revocation_over_a_refused_unknown_kind());
    cases.extend(own_store_fork_at_pinned_manifest_keeps_revocation());
    cases.extend(own_store_two_manifests_at_one_place());
    cases.extend(own_store_fork_at_manifest_place_closed());
    cases.extend(own_store_two_manifests_at_one_place_fork_closed());
    cases.extend(own_store_fork_after_sound_prefix_keeps_pins());
    cases.extend(own_store_stopped_applies_the_same_in_any_order());
    cases.extend(own_store_missing_pinned_candidate_no_head_covers());
    cases.extend(own_store_f6_rebase_pending());
    cases.extend(own_store_close_preliminary());
    cases.extend(own_store_close_final_by_seals());
    cases.extend(own_store_seal_before_genesis_inert());
    cases.extend(own_store_entry_past_seal());
    cases.extend(own_store_unsealed_device_closed_above_a_seal());
    cases.extend(own_store_two_closes());
    cases.extend(own_store_preliminary_close_lifted_reopens());
    cases.extend(own_store_final_close_lifted_integrity());
    cases.extend(own_store_close_author_gone_before_genesis());
    cases.extend(own_store_closing_manifest_before_late_seal());
    cases.extend(own_store_reopened_generation_second_attempt_no_fork());
    cases.extend(own_store_preliminary_close_lifted_by_closure_resend());
    cases.extend(own_store_sealed_device_cannot_lift_close());
    cases.extend(own_store_close_past_a_waiting_checkpoint());
    cases.extend(own_store_late_checkpoint_lifts_no_close());
    cases.extend(own_store_author_cannot_lift_its_close());
    cases.extend(own_store_early_seal_bars_a_rival_close());
    cases.extend(own_store_next_genesis_of_another_account_ignored());
    cases.extend(own_store_f6_rebase_device_addition());
    cases.extend(own_store_f6_empty_difference());
    cases.extend(own_store_inherited_closure_below_signer_seen());
    cases
}

// A lost reply (2a «Повтор после потерянного ответа (P08)»): the head of the
// own chain read from the primary, the attempts kept for one operation, and
// the manifest, epoch and checkpoint the device knows now.

struct Lost<'a> {
    name: &'static str,
    description: &'static str,
    head: Option<EntryRef>,
    attempts: Vec<&'a Signed>,
    batch: Option<Vec<Vec<&'a Signed>>>,
    current: ([u8; 32], u32, Option<[u8; 32]>),
    p08: String,
    repack: bool,
    batch_index: Option<usize>,
}

fn bodies(list: &[&Signed]) -> Value {
    json!(
        list.iter()
            .map(|s| hex::encode(&s.body))
            .collect::<Vec<_>>()
    )
}

impl Lost<'_> {
    fn case(&self) -> Value {
        let mut lost = json!({
            "head": self.head.map(|h| hex_of(&h.encode())),
            "attempts": bodies(&self.attempts),
            "current": {
                "manifest_hash": hex::encode(self.current.0),
                "key_epoch": self.current.1,
                "checkpoint_ref": self.current.2.map(hex::encode),
            },
        });
        if let Some(batch) = &self.batch {
            lost["batch"] = json!(batch.iter().map(|a| bodies(a)).collect::<Vec<_>>());
        }
        let mut expect = json!({ "p08": &self.p08, "repack": self.repack });
        if let Some(i) = self.batch_index {
            expect["batch_index"] = json!(i);
        }
        case(
            format!("{}/p08", self.name),
            "deterministic",
            self.description,
            json!({ "order_sensitive": false, "lost_reply": lost }),
            json!({ "ok": expect }),
        )
    }
}

fn p08_cases() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let mh = genesis.entry_ref.entry_hash;
    let now = (mh, 1, None);
    let mut cases = Vec::new();

    // Accepted: the head is the attempt.
    let a = w.log.sign(&w.m, 1, op_draft(mh, 0x8001));
    w.log.advance(&a.entry_ref);
    cases.push(
        Lost {
            name: "p08_accepted",
            description: "the head of the own chain is the attempt: it was accepted",
            head: Some(a.entry_ref),
            attempts: vec![&a],
            batch: None,
            current: now,
            p08: "accepted:0".into(),
            repack: false,
            batch_index: None,
        }
        .case(),
    );

    // Not accepted: the head is the entry before; nothing changed, the same
    // bytes go again.
    let b = w.log.sign(&w.m, 1, op_draft(mh, 0x8002));
    let before = w.log.head(&chain(&w.m, 1));
    cases.push(
        Lost {
            name: "p08_not_accepted_same_bytes",
            description: "the head is the entry before the attempt, and the manifest, epoch and checkpoint are those of the attempt: the same bytes again",
            head: Some(before),
            attempts: vec![&b],
            batch: None,
            current: now,
            p08: "not_accepted".into(),
            repack: false,
            batch_index: None,
        }
        .case(),
    );

    // The epoch changed meanwhile: a new attempt.
    cases.push(
        Lost {
            name: "p08_repack_after_epoch_change",
            description: "not accepted, and the key epoch changed since: the same op_id, parents and position, a new ciphertext",
            head: Some(before),
            attempts: vec![&b],
            batch: None,
            current: (mh, 2, None),
            p08: "not_accepted".into(),
            repack: true,
            batch_index: None,
        }
        .case(),
    );

    // Two attempts of one operation; the second was accepted.
    let mut d = op_draft(mh, 0x8002);
    d.key_epoch = 2;
    let b2 = w.log.sign(&w.m, 1, d);
    let both = Lost {
        name: "p08_several_attempts",
        description: "two attempts of one op_id at one position: the head names the second",
        head: Some(b2.entry_ref),
        attempts: vec![&b, &b2],
        batch: None,
        current: (mh, 2, None),
        p08: "accepted:1".into(),
        repack: false,
        batch_index: None,
    };
    cases.push(both.case());

    // Another entry at the attempts' position: a fork or a server fault.
    let other = w.log.sign(&w.m, 1, op_draft(mh, 0x8003));
    let fork = Lost {
        name: "p08_other_head_integrity_error",
        description: "the head at the attempts' position is none of them: an integrity error",
        head: Some(other.entry_ref),
        attempts: vec![&b, &b2],
        batch: None,
        current: (mh, 2, None),
        p08: "integrity_error".into(),
        repack: false,
        batch_index: None,
    };
    cases.push(fork.case());

    // A batch of three: the server took the first, the reply was lost.
    w.log.advance(&b2.entry_ref);
    let c1 = w.log.append(&w.m, 1, op_draft(mh, 0x8004));
    let c2 = w.log.append(&w.m, 1, op_draft(mh, 0x8005));
    let c3 = w.log.append(&w.m, 1, op_draft(mh, 0x8006));
    cases.push(
        Lost {
            name: "p08_batch",
            description: "a batch of three, the first accepted: the decision is taken at the second, the first above the head; the rest is repacked behind it",
            head: Some(c1.entry_ref),
            attempts: vec![],
            batch: Some(vec![vec![&c1], vec![&c2], vec![&c3]]),
            current: now,
            p08: "not_accepted".into(),
            repack: false,
            batch_index: Some(1),
        }
        .case(),
    );

    // A batch of two, its reply lost and repacked after an epoch change:
    // the attempts of the second stand on different attempts of the first.
    let base = w.log.clone();
    let e0 = w.log.append(&w.m, 1, op_draft(mh, 0x8007));
    let e1 = w.log.append(&w.m, 1, op_draft(mh, 0x8008));
    w.log = base;
    let mut d = op_draft(mh, 0x8007);
    d.key_epoch = 2;
    let r0 = w.log.append(&w.m, 1, d);
    let mut d = op_draft(mh, 0x8008);
    d.key_epoch = 2;
    let r1 = w.log.append(&w.m, 1, d);
    let kept = vec![vec![&e0, &r0], vec![&e1, &r1]];
    cases.push(
        Lost {
            name: "p08_batch_repacked",
            description: "a batch of two repacked after its reply was lost, the repack accepted whole: the head is the second attempt of the second entry",
            head: Some(r1.entry_ref),
            attempts: vec![],
            batch: Some(kept.clone()),
            current: (mh, 2, None),
            p08: "accepted:1".into(),
            repack: false,
            batch_index: Some(1),
        }
        .case(),
    );
    cases.push(
        Lost {
            name: "p08_batch_delayed_original",
            description: "the delayed original of a repacked batch landed with its first entry only: the second was not accepted, and its attempt on that head is of the old epoch, so it is repacked",
            head: Some(e0.entry_ref),
            attempts: vec![],
            batch: Some(kept),
            current: (mh, 2, None),
            p08: "not_accepted".into(),
            repack: true,
            batch_index: Some(1),
        }
        .case(),
    );
    cases
}

// The chain seal and the finality of a close (2b «Печать цепочки»).

/// Generation 1 of the own world up to a close by `o` over a checkpoint of
/// the three chains: the genesis, an entry of `c`, the checkpoint `k` and
/// the close `x`, with the genesis of generation 2 by `o`.
struct OwnClosed {
    w: World,
    b: Signer,
    c: Signer,
    genesis: Signed,
    c1: Signed,
    k: Signed,
    x: Signed,
    next: Signed,
    frontier: Vec<EntryRef>,
}

fn own_closed(op: u128) -> OwnClosed {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, op));
    let frontier = own_chains(&w, &b, &c)
        .iter()
        .map(|ch| w.log.head(ch))
        .collect::<Vec<_>>();
    let k = point_by(
        &mut w.log,
        &w.o,
        1,
        None,
        g,
        frontier.clone(),
        &[&genesis, &c1],
    );
    let x = close_over(&mut w.log, &w.o, g, &k);
    let next = next_genesis_of(&w, &x, &w.o, 1, op + 1);
    OwnClosed {
        w,
        b,
        c,
        genesis,
        c1,
        k,
        x,
        next,
        frontier,
    }
}

/// Two rival closes: `o`'s over `k` and `b`'s over its own checkpoint of
/// the same frontier and state. Each stands right after its checkpoint.
struct Rivals {
    /// The checkpoint and close that apply (the smaller close), its author.
    win: (Signed, Signed),
    lose: (Signed, Signed),
    win_by_o: bool,
}

fn rivals(o: &mut OwnClosed) -> Rivals {
    let g = o.g();
    let kb = point_by(
        &mut o.w.log,
        &o.b,
        1,
        None,
        g,
        o.frontier.clone(),
        &[&o.genesis, &o.c1],
    );
    let y = close_over(&mut o.w.log, &o.b, g, &kb);
    let ours = (o.k.clone(), o.x.clone());
    let theirs = (kb, y);
    let win_by_o = ours.1.entry_ref.entry_hash < theirs.1.entry_ref.entry_hash;
    let (win, lose) = if win_by_o {
        (ours, theirs)
    } else {
        (theirs, ours)
    };
    Rivals {
        win,
        lose,
        win_by_o,
    }
}

/// A generation close by `signer` over the checkpoint `k`.
fn close_over(log: &mut LogBuilder, signer: &Signer, g: [u8; 32], k: &Signed) -> Signed {
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(k.entry_ref.entry_hash);
    log.append(signer, 1, d)
}

/// `signer`'s seal of `close`.
fn seal_by(log: &mut LogBuilder, signer: &Signer, g: [u8; 32], close: &Signed) -> Signed {
    log.append(signer, 1, Draft::seal(g, close))
}

/// The manifest after the genesis with the checkpoint `k` that closes the
/// chain of `slot` (of the one member) at `at` and takes the device out.
fn closing(o: &OwnClosed, slot: usize, at: &EntryRef) -> Draft {
    let mut d = after(&o.w, &o.genesis, |next| {
        let gone = next.members[0].devices.remove(slot).chain();
        next.closed_chains.push(plain_closure(gone, at));
    });
    d.checkpoint_ref = Some(o.k.entry_ref.entry_hash);
    d
}

impl OwnClosed {
    fn scenario(&self, name: &'static str, description: &'static str) -> Scenario {
        let mut s = own_scenario(name, description, &self.w, &[&self.b, &self.c]);
        s.states.insert("1".into(), state_hash(&self.k));
        s
    }

    fn g(&self) -> [u8; 32] {
        self.genesis.entry_ref.entry_hash
    }

    /// The first entries, all applied.
    fn base(&self, s: &mut Scenario) {
        s.entry(&self.genesis, APPLIED, NOT_SENT);
        s.entry(&self.c1, APPLIED, NOT_SENT);
        s.entry(&self.k, APPLIED, NOT_SENT);
    }
}

fn own_store_close_preliminary() -> Vec<Value> {
    let o = own_closed(0x9E0);
    let mut s = o.scenario(
        "own_store_close_preliminary",
        "an applied close with the genesis of the next generation stays preliminary while a chain open in its checkpoint's manifest has not sealed it",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.cases("ok")
}

fn own_store_close_final_by_seals() -> Vec<Value> {
    let mut o = own_closed(0x9E2);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    let mut s = o.scenario(
        "own_store_close_final_by_seals",
        "every chain open in the manifest of the close's checkpoint, the close's author's excepted, seals the close: with the genesis of the next generation the close is final",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

fn own_store_seal_before_genesis_inert() -> Vec<Value> {
    let mut o = own_closed(0x9E4);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    let mut s = o.scenario(
        "own_store_seal_before_genesis_inert",
        "seals of every chain without the genesis of the next generation: they apply, but the close stays preliminary",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.cases("ok")
}

fn own_store_entry_past_seal() -> Vec<Value> {
    let mut o = own_closed(0x9E6);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    // b closes the close's author above its own seal: no closing manifest.
    let d = closing(&o, 0, &o.x.entry_ref);
    let mb = o.w.log.append(&o.b, 1, d);
    let mut s = o.scenario(
        "own_store_entry_past_seal",
        "above an acting seal of its chain only a closing manifest stands: a manifest that closes the close's author is cut, the close applies",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&mb, AFTER_CUT, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.cases("ok")
}

fn own_store_unsealed_device_closed_above_a_seal() -> Vec<Value> {
    let mut o = own_closed(0x9E8);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    // b closes c, which does not seal, at its last entry.
    let d = closing(&o, 2, &o.c1.entry_ref);
    let mb = o.w.log.append(&o.b, 1, d);
    let mut s = o.scenario(
        "own_store_unsealed_device_closed_above_a_seal",
        "a device that does not seal is closed by a closing manifest above another device's seal: the manifest applies past the frontier, and with the genesis of the next generation the close is final",
    );
    s.own(&o.b);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&mb, APPLIED, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

fn own_store_two_closes() -> Vec<Value> {
    let mut o = own_closed(0x9EA);
    let g = o.g();
    let r = rivals(&mut o);
    let (winner, loser) = if r.win_by_o {
        (&o.w.o, &o.b)
    } else {
        (&o.b, &o.w.o)
    };
    let next = next_genesis_of(&o.w, &r.win.1, winner, 1, 0x9EB);
    // The author of the losing close seals the winner, as does c.
    let sl = o.w.log.append(loser, 1, Draft::seal(g, &r.win.1));
    let sc = seal_by(&mut o.w.log, &o.c, g, &r.win.1);
    let mut s = o.scenario(
        "own_store_two_closes",
        "two closes over two checkpoints of seq 1: the smaller close applies with its checkpoint, the other close is refused without refusing its chain, whose author seals the winner; with every seal the winner is final",
    );
    s.states.insert("1".into(), state_hash(&r.win.0));
    s.own(&o.c);
    s.entry(&o.genesis, APPLIED, NOT_SENT);
    s.entry(&o.c1, APPLIED, NOT_SENT);
    s.entry(&r.win.0, APPLIED, NOT_SENT);
    s.entry(&r.win.1, APPLIED, NOT_SENT);
    s.entry(&r.lose.0, DISCARDED, NOT_SENT);
    s.entry(&r.lose.1, "rejected:checkpoint_mismatch", NOT_SENT);
    s.entry(&sl, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.next_genesis(&next, NOT_SENT, 1);
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

/// Two rival closes: the earlier session read the losing one and pinned it
/// with `finality`; the whole read applies the smaller one.
fn own_lifted(
    name: &'static str,
    description: &'static str,
    finality: Finality,
    op: u128,
) -> (Scenario, OwnClosed, Rivals) {
    let mut o = own_closed(op);
    let r = rivals(&mut o);
    let mut s = o.scenario(name, description);
    s.states.insert("1".into(), state_hash(&r.win.0));
    s.own(&o.c);
    // The heads the earlier session read: the genesis, c's entry and the
    // losing checkpoint and close.
    let mut heads = vec![o.c1.entry_ref, r.lose.1.entry_ref];
    if r.win_by_o {
        heads.push(o.genesis.entry_ref);
    }
    let mut earlier = pins_of(GenesisSource::OwnCreation, &o.genesis, &heads);
    earlier.checkpoint = Some((1, r.lose.0.entry_ref.entry_hash));
    earlier.generation_close = Some((r.lose.1.entry_ref.entry_hash, finality));
    s.input
        .insert("pins".into(), hex_of(&earlier.encode().expect("pins")));
    s.entry(&o.genesis, APPLIED, NOT_SENT);
    s.entry(&o.c1, APPLIED, NOT_SENT);
    s.entry(&r.lose.0, APPLIED, NOT_SENT);
    s.entry(&r.lose.1, APPLIED, NOT_SENT);
    s.entry(&r.win.0, DISCARDED, NOT_SENT);
    (s, o, r)
}

fn own_store_preliminary_close_lifted_reopens() -> Vec<Value> {
    let (mut s, _, r) = own_lifted(
        "own_store_preliminary_close_lifted_reopens",
        "the earlier session pinned a preliminary close the whole read does not apply (a close with a smaller hash): the generation reopens, the pins take the close that applies, no error",
        Finality::Preliminary,
        0x9EC,
    );
    // The smaller close holds its checkpoint against the pinned one.
    s.entry(&r.win.1, APPLIED, NOT_SENT);
    s.settle(&r.win.0, APPLIED);
    s.settle(&r.lose.0, DISCARDED);
    s.settle(&r.lose.1, "rejected:checkpoint_mismatch");
    s.reached_server_head();
    s.changes = Some(json!({
        "rolled_back": refs(&[&r.lose.0, &r.lose.1]),
        "blocked": [],
        "reordered_streams": [],
        "generation_reopened": true,
    }));
    s.cases("ok")
}

fn own_store_final_close_lifted_integrity() -> Vec<Value> {
    let (mut s, _, r) = own_lifted(
        "own_store_final_close_lifted_integrity",
        "the earlier session pinned a final close the whole read does not apply: an integrity error, the pins stay",
        Finality::Final,
        0x9EE,
    );
    // The smaller close lifts the pinned final one: the space stops with
    // what it had.
    s.entry(&r.win.1, "rejected:checkpoint_mismatch", NOT_SENT);
    s.reached_server_head();
    s.order_sensitive = true;
    s.cases("integrity_error:checkpoint_mismatch")
}

/// `a` goes before `b` where the smaller hash does: among the roots of a
/// stream, and among the manifests of a level.
fn below(a: &Signed, b: &Signed) -> bool {
    a.entry_ref.entry_hash < b.entry_ref.entry_hash
}

/// Appends `d` by `signer` (segment 1) with op ids from `op` on until
/// `pred` holds.
fn grind_by(
    log: &mut LogBuilder,
    signer: &Signer,
    d: &Draft,
    op: u128,
    pred: impl Fn(&Signed) -> bool,
) -> Signed {
    for k in 0..10_000u128 {
        let mut d = d.clone();
        d.op_id = Some(id(op + k));
        let e = log.sign(signer, 1, d);
        if pred(&e) {
            log.advance(&e.entry_ref);
            return e;
        }
    }
    panic!("no hash");
}

fn own_store_close_author_gone_before_genesis() -> Vec<Value> {
    let mut o = own_closed(0x9F0);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    // The close's author is gone before the genesis of the next generation:
    // b closes its chain at the checkpoint, above its own inert seal, and
    // goes on under that manifest.
    let d = closing(&o, 0, &o.k.entry_ref);
    let ma = o.w.log.append(&o.b, 1, d);
    let mut d = op_draft(ma.entry_ref.entry_hash, 0);
    d.checkpoint_ref = Some(o.k.entry_ref.entry_hash);
    // Past `c1` in the stream, as it is given.
    let ob = grind_by(&mut o.w.log, &o.b, &d, 0x1_0000, |s| below(&o.c1, s));
    let mut s = o.scenario(
        "own_store_close_author_gone_before_genesis",
        "the close's author is gone before the genesis of the next generation: every seal is inert without it, so a device that sealed closes the author's chain at the checkpoint and goes on over its seal; the close is lifted and nothing is pinned as the generation's close",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.entry(&ma, APPLIED, NOT_SENT);
    s.settle(&o.x, AFTER_CUT);
    s.entry(&ob, APPLIED, NOT_SENT);
    s.changes = Some(json!({
        "rolled_back": refs(&[&o.x]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.cases("ok")
}

fn own_store_closing_manifest_before_late_seal() -> Vec<Value> {
    let mut o = own_closed(0x9F2);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    // b closes c at its last entry before c's seal comes.
    let d = closing(&o, 2, &o.c1.entry_ref);
    let mc = o.w.log.append(&o.b, 1, d);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    let mut s = o.scenario(
        "own_store_closing_manifest_before_late_seal",
        "a closing manifest closes c at its last entry, and c's seal comes later above the closure: the seal is cut, no alarm, and with the genesis of the next generation the close is final",
    );
    s.own(&o.b);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&mc, APPLIED, NOT_SENT);
    s.entry(&sc, AFTER_CUT, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

fn own_store_reopened_generation_second_attempt_no_fork() -> Vec<Value> {
    let mut o = own_closed(0x9F4);
    let r = rivals(&mut o);
    let (winner, loser) = if r.win_by_o {
        (&o.w.o, &o.b)
    } else {
        (&o.b, &o.w.o)
    };
    // The first attempt of generation 2 stood on the losing close, the
    // second stands on the winner: their files take the same places.
    let gen_lose = next_genesis_of(&o.w, &r.lose.1, loser, 1, 0x9F5);
    let gen_win = next_genesis_of(&o.w, &r.win.1, winner, 1, 0x9F6);
    let (hl, hw) = (gen_lose.entry_ref.entry_hash, gen_win.entry_ref.entry_hash);
    let mut first = LogBuilder::new(id(SPACE), 2);
    first.advance(&gen_lose.entry_ref);
    let w_old = first.append(winner, 1, op_draft(hl, 0x9F7));
    let c_old = first.append(&o.c, 1, op_draft(hl, 0x9F8));
    let mut second = LogBuilder::new(id(SPACE), 2);
    second.advance(&gen_win.entry_ref);
    // c sends its entry of the first attempt again with the same op id.
    let c_new = second.append(&o.c, 1, op_draft(hw, 0x9F8));
    // Given before `c_new`, which goes first in the stream.
    let d = op_draft(hw, 0);
    let l_new = grind_by(&mut second, loser, &d, 0x1_0000, |s| below(&c_new, s));
    let anchor = r.win.1.entry_ref.entry_hash;
    let mut s = own_scenario(
        "own_store_reopened_generation_second_attempt_no_fork",
        "the second attempt of generation 2 after the generation reopened, with the files of the first attempt at the same places: no fork, the first attempt's genesis and entries take no place, and the entry sent again with the same op id applies",
        &o.w,
        &[&o.b, &o.c],
    );
    s.own(&o.c);
    s.input.insert("log_generation".into(), json!(2));
    s.input.insert("anchor".into(), hex_of(&anchor));
    s.input.insert(
        "base".into(),
        base_value(&r.win.0, &r.win.1, &[&o.genesis, &o.c1], &o.genesis),
    );
    let mut earlier = pins_of(GenesisSource::OwnCreation, &o.genesis, &[]);
    earlier.generation_close = Some((anchor, Finality::Preliminary));
    let pins = Pins::succeeding(&earlier, hw).expect("pins");
    s.input
        .insert("pins".into(), hex_of(&pins.encode().expect("pins")));
    s.entry(&gen_win, APPLIED, NOT_SENT);
    s.entry(&gen_lose, DISCARDED, NOT_SENT);
    s.entry(&w_old, DISCARDED, NOT_SENT);
    s.entry(&c_old, DISCARDED, NOT_SENT);
    s.entry(&l_new, APPLIED, NOT_SENT);
    s.entry(&c_new, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.changes = Some(json!({
        "rolled_back": [],
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn own_store_preliminary_close_lifted_by_closure_resend() -> Vec<Value> {
    let mut o = own_closed(0x9FA);
    // The earlier session of c read the close and its genesis: preliminary.
    let heads = [o.x.entry_ref, o.c1.entry_ref];
    let mut earlier = pins_of(GenesisSource::OwnCreation, &o.genesis, &heads);
    earlier.checkpoint = Some((1, o.k.entry_ref.entry_hash));
    earlier.generation_close = Some((o.x.entry_ref.entry_hash, Finality::Preliminary));
    // b never saw the close and closes its author at the checkpoint.
    let mut d = closing(&o, 0, &o.k.entry_ref);
    d.checkpoint_ref = None;
    let ma = o.w.log.append(&o.b, 1, d);
    // c sends again, into generation 1, what it wrote to the lifted
    // generation 2, with the same op id; it goes below `c1` in the stream.
    let d = op_draft(ma.entry_ref.entry_hash, 0);
    let again = grind_by(&mut o.w.log, &o.c, &d, 0x1_0000, |s| below(s, &o.c1));
    let mut gen2 = LogBuilder::new(id(SPACE), 2);
    gen2.advance(&o.next.entry_ref);
    let mut d = op_draft(o.next.entry_ref.entry_hash, 0);
    d.op_id = Some(again.entry.op_id);
    let sent = gen2.append(&o.c, 1, d);
    assert_eq!(sent.entry.op_id, again.entry.op_id);
    let mut s = o.scenario(
        "own_store_preliminary_close_lifted_by_closure_resend",
        "the earlier session pinned a preliminary close; a manifest that closes the close's author at the checkpoint lifts it: the generation reopens without an error, the genesis of the next generation is not taken, and the entry sent again into this generation with its op id of the next one applies",
    );
    s.own(&o.c);
    s.input
        .insert("pins".into(), hex_of(&earlier.encode().expect("pins")));
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.entry(&ma, APPLIED, NOT_SENT);
    s.settle(&o.x, AFTER_CUT);
    s.entry(&again, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.changes = Some(json!({
        "rolled_back": refs(&[&o.x]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
        "generation_reopened": true,
    }));
    s.close_lifted = true;
    s.cases("ok")
}

/// `b` goes on above its last entry: the next checkpoint over `k`, and a close
/// with a smaller hash than that of `x`, by op ids from `op` on.
fn rival_of_b(o: &mut OwnClosed, op: u128) -> (Signed, Signed) {
    let g = o.g();
    let frontier: Vec<EntryRef> = own_chains(&o.w, &o.b, &o.c)
        .iter()
        .map(|ch| {
            if *ch == chain(&o.w.o, 1) {
                o.k.entry_ref
            } else {
                o.w.log.head(ch)
            }
        })
        .collect();
    let k2 = point_by(
        &mut o.w.log,
        &o.b,
        2,
        Some(o.k.entry_ref.entry_hash),
        g,
        frontier,
        &[&o.genesis, &o.c1],
    );
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(k2.entry_ref.entry_hash);
    let x2 = grind_by(&mut o.w.log, &o.b, &d, op, |s| below(s, &o.x));
    (k2, x2)
}

fn own_store_sealed_device_cannot_lift_close() -> Vec<Value> {
    let mut o = own_closed(0x9FC);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    // b, above its seal, and the genesis of its generation 2.
    let (k2, x2) = rival_of_b(&mut o, 0x9FD_0000);
    let gen_b = next_genesis_of(&o.w, &x2, &o.b, 1, 0x9FE);
    let mut s = o.scenario(
        "own_store_sealed_device_cannot_lift_close",
        "a device that sealed the close writes above its acting seal a checkpoint and a rival close with a smaller hash, and the genesis of its own generation 2: neither acts, the sealed close stays final with its genesis",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.next_genesis(&o.next, NOT_SENT, 1);
    s.entry(&k2, AFTER_CUT, NOT_SENT);
    // A close above its author's seal of a close that holds does not act.
    s.entry(&x2, "rejected:checkpoint_mismatch", NOT_SENT);
    s.next_genesis(&gen_b, NOT_SENT, 2);
    s.reached_server_head();
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

/// `b` and `c` sign checkpoints on top of the last one of `a`; the smaller is
/// that of `c`, past a file that has not come. `b` signs a manifest behind its
/// own, `a` closes the generation under that, and `b` seals the close.
fn own_store_close_past_a_waiting_checkpoint() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let c1 = w.log.append(&c, 1, op_draft(g, 0xAA0));
    let chains = own_chains(&w, &b, &c);
    let heads = heads_of(&w, &chains);
    let point = point_by(&mut w.log, &w.o, 1, None, g, heads, &[&c1]);
    let over = Some(point.entry_ref.entry_hash);
    let d = point_draft(2, over, g, heads_of(&w, &chains), &[&c1]);
    let mut of_c = w.log.clone();
    of_c.append(&c, 1, op_draft(g, 0xAA1));
    let waits = of_c.append(&c, 1, d.clone());
    let lost = grind_by(&mut w.log, &b, &d, 0x1_0000, |s| below(&waits, s));
    let mut d = after(&w, &genesis, |_| {});
    d.checkpoint_ref = over;
    let second = w.log.append(&b, 1, d);
    let mh2 = second.entry_ref.entry_hash;
    let close = close_over(&mut w.log, &w.o, mh2, &point);
    let seal = seal_by(&mut w.log, &b, mh2, &close);
    let next = next_genesis_of(&w, &close, &w.o, 1, 0xAA2);
    let mut s = own_scenario(
        "own_store_close_past_a_waiting_checkpoint",
        "of two checkpoints on top of the last one the smaller waits for a file of its chain, and the close cuts both: the other does not wait for it any more, so the manifest behind that, which the close stands on, and the seal stay applied",
        &w,
        &[&b, &c],
    );
    s.own(&b);
    for x in [&genesis, &c1, &point] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.entry(&waits, WAITING, NOT_SENT);
    for x in [&lost, &second, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.settle(&waits, AFTER_CUT);
    s.settle(&lost, REQUEUED);
    s.entry(&seal, APPLIED, NOT_SENT);
    s.next_genesis(&next, NOT_SENT, 1);
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.changes = Some(json!({
        "rolled_back": refs(&[&lost]),
        "blocked": [],
        "reordered_streams": [],
    }));
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

/// `b` takes `c` out below what the first checkpoint of `a` covers; `a` signs
/// another one of that level and closes the generation. `b` signs one of that
/// level too, before it has seen those.
fn own_store_late_checkpoint_lifts_no_close() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let g = genesis.entry_ref.entry_hash;
    let start = w.log.head(&chain(&c, 1));
    let c1 = w.log.append(&c, 1, op_draft(g, 0xAA4));
    let heads = heads_of(&w, &own_chains(&w, &b, &c));
    let first = point_by(&mut w.log, &w.o, 1, None, g, heads, &[&c1]);
    let d = without_last(&w, &genesis, &start);
    let out = w.log.append(&b, 1, d);
    let mh2 = out.entry_ref.entry_hash;
    let mut heads = heads_of(&w, &own_chains(&w, &b, &c)[..2]);
    heads.push(start);
    let d = point_draft(1, None, mh2, heads, &[]);
    let point = w.log.append(&w.o, 1, d.clone());
    let close = close_over(&mut w.log, &w.o, mh2, &point);
    let late = grind_by(&mut w.log, &b, &d, 0x1_0000, |s| below(s, &first));
    let mut s = own_scenario(
        "own_store_late_checkpoint_lifts_no_close",
        "the author of the close signed a checkpoint of the same level before, which a closure left unused, and another device signs one with a smaller hash than that after the close: the checkpoint of the close holds its level, and the late one is not used",
        &w,
        &[&b, &c],
    );
    for x in [&genesis, &c1, &first, &out, &point, &close] {
        s.entry(x, APPLIED, NOT_SENT);
    }
    s.settle(&c1, AFTER_CUT);
    s.settle(&first, DISCARDED);
    s.entry(&late, DISCARDED, NOT_SENT);
    s.changes = Some(json!({
        "rolled_back": refs(&[&c1, &first]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.states.insert("1".into(), state_hash(&point));
    s.cases("ok")
}

/// `a` closes the generation once more above its close, with a smaller hash, and
/// the genesis of the next generation that comes first is of that one.
fn own_store_author_cannot_lift_its_close() -> Vec<Value> {
    let mut o = own_closed(0xAA8);
    let g = o.g();
    let heads = heads_of(&o.w, &own_chains(&o.w, &o.b, &o.c));
    let over = Some(o.k.entry_ref.entry_hash);
    let set = [&o.genesis, &o.c1];
    let k2 = point_by(&mut o.w.log, &o.w.o, 2, over, g, heads, &set);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, g, Section::GenerationClose);
    d.checkpoint_ref = Some(k2.entry_ref.entry_hash);
    let x2 = grind_by(&mut o.w.log, &o.w.o, &d, 0x1_0000, |s| below(s, &o.x));
    let second = next_genesis_of(&o.w, &x2, &o.w.o, 1, 0xAAA);
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    let mut s = o.scenario(
        "own_store_author_cannot_lift_its_close",
        "the author of the close writes above it the next checkpoint and a close with a smaller hash: that one does not act, with no genesis of the next generation here or with either, and the first close is final by the seals",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&k2, AFTER_CUT, NOT_SENT);
    s.entry(&x2, "rejected:checkpoint_mismatch", NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.next_genesis(&second, NOT_SENT, 1);
    s.next_genesis(&o.next, NOT_SENT, 2);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

/// `b` seals the close of `a` before the genesis of the next generation is
/// there, which no honest device does, and closes the generation itself above
/// that seal. The genesis after its close comes first, and `c` seals when that
/// after the close of `a` is there.
fn own_store_early_seal_bars_a_rival_close() -> Vec<Value> {
    let mut o = own_closed(0xAAC);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let (k2, x2) = rival_of_b(&mut o, 0x1_0000);
    let second = next_genesis_of(&o.w, &x2, &o.b, 1, 0xAAE);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    let mut s = o.scenario(
        "own_store_early_seal_bars_a_rival_close",
        "a device seals the close before the genesis of the next generation is there and writes above the seal a checkpoint and a rival close with a smaller hash: that one does not act without that genesis either, so the genesis that comes late lifts nothing, and with it the seal counts for the finality",
    );
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&k2, AFTER_CUT, NOT_SENT);
    s.entry(&x2, "rejected:checkpoint_mismatch", NOT_SENT);
    s.next_genesis(&second, NOT_SENT, 1);
    s.next_genesis(&o.next, NOT_SENT, 2);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.next_genesis = Some(o.next.entry_ref.entry_hash);
    s.close_final = true;
    s.cases("ok")
}

fn own_store_next_genesis_of_another_account_ignored() -> Vec<Value> {
    let mut o = own_closed(0x9FF);
    // The close's author's device id and key under another account's
    // certificate, the one owner of a genesis of generation 2.
    let taken = Signer::new(0x41, [0xB2; 32], o.w.o.device_id(), &["pim"]);
    let mut section = o.w.genesis_section.clone();
    section.prev_manifest_hash =
        manifest::manifest_genesis(&id(SPACE), 2, &o.x.entry_ref.entry_hash);
    section.members = vec![member([0xB2; 32], Role::Owner, vec![slot(&taken, 1)])];
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    d.op_id = Some(id(0xA00));
    let foreign = LogBuilder::new(id(SPACE), 2).append(&taken, 1, d);
    let g = o.g();
    let sb = seal_by(&mut o.w.log, &o.b, g, &o.x);
    let sc = seal_by(&mut o.w.log, &o.c, g, &o.x);
    let mut s = own_scenario(
        "own_store_next_genesis_of_another_account_ignored",
        "a genesis of generation 2 by the close's author's device id and key, whose one owner is another account: the own store does not take it, so the seals stay inert and the close preliminary",
        &o.w,
        &[&o.b, &o.c, &taken],
    );
    s.states.insert("1".into(), state_hash(&o.k));
    s.own(&o.c);
    o.base(&mut s);
    s.entry(&o.x, APPLIED, NOT_SENT);
    s.entry(&sb, APPLIED, NOT_SENT);
    s.entry(&sc, APPLIED, NOT_SENT);
    s.next_genesis(&foreign, NOT_SENT, 1);
    s.reached_server_head();
    s.cases("ok")
}

// keys-scenarios.json: keys and membership (document 2b, part B).

pub fn keys_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(certificate_replaced_by_manifest());
    cases.extend(certificate_replaced_without_module());
    cases.extend(fork_closed_after_certificate_replaced());
    cases.extend(device_id_at_another_account());
    cases.extend(certificate_rollback_by_a_new_segment());
    cases.extend(rotation_accepted());
    cases.extend(rotation_package_missing());
    cases.extend(rotation_package_for_a_stranger());
    cases.extend(rotation_package_repeated());
    cases.extend(packages_beside_a_plain_manifest());
    cases.extend(rotation_stale_then_retried());
    cases.extend(rotation_replayed());
    cases.extend(genesis_without_packages());
    cases.extend(member_added_without_rotation());
    cases.extend(next_generation_opens_an_epoch());
    cases.extend(a_removal_before_the_close_does_not_leave_the_key());
    cases.extend(a_removal_leaves_the_key_due_to_change(false));
    cases.extend(a_removal_leaves_the_key_due_to_change(true));
    cases.extend(p08_rotation_cases());
    cases.extend(a_line_beside_the_pinned_manifest());
    cases.extend(grants::grant_scenario_cases());
    cases
}

/// The manifest after `genesis` in which the editor `m` of the world puts its
/// certificate `renewed` in place of its own, signed by `m` itself.
fn replaces_certificate(w: &mut World, genesis: &Signed, renewed: &Signer) -> Signed {
    let draft = after(w, genesis, |next| {
        next.members[1].devices = vec![slot(renewed, 1)];
    });
    w.log.append(&w.m, 1, draft)
}

fn certificate_replaced_by_manifest() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let renewed = w.m.reissued(|_| {});
    let before = w.log.append(&w.m, 1, op_draft(first, 0x701));
    let second = replaces_certificate(&mut w, &genesis, &renewed);
    let mh = second.entry_ref.entry_hash;
    let next = w.log.append(&renewed, 1, op_draft(mh, 0x702));
    let stale = w.log.sign(&w.m, 1, op_draft(mh, 0x703));
    let mut s = Scenario::new(
        "certificate_replaced_by_manifest",
        "a member replaces its certificate in the same segment: the entry under the manifest before and the manifest itself name the old certificate, the entry under the new manifest the new one; the old one no longer signs under it",
        &w,
    );
    s.world_certificates
        .push(hex_of(&renewed.certificate.encode_body()));
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&before, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&next, APPLIED, ACCEPTED);
    s.entry(
        &stale,
        "rejected:log_author_not_permitted",
        "log_author_not_permitted",
    );
    s.reached_server_head();
    s.cases("ok")
}

fn certificate_replaced_without_module() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let renewed = w.m.reissued(|c| c.device_modules = vec!["notes".into()]);
    let second = replaces_certificate(&mut w, &genesis, &renewed);
    let mut s = Scenario::new(
        "certificate_replaced_without_module",
        "a replacement certificate that does not serve the space's module: the server refuses the manifest; one it served is an integrity error",
        &w,
    );
    s.world_certificates
        .push(hex_of(&renewed.certificate.encode_body()));
    // The stop holds back whatever comes after it, so the outcomes depend on
    // the order of arrival, not only the pins, which stay those of the last
    // sound state.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(
        &second,
        "rejected:manifest_change_not_permitted",
        "manifest_change_not_permitted",
    );
    s.cases("integrity_error:manifest_change_not_permitted")
}

fn fork_closed_after_certificate_replaced() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let (a, b) = forked_first(&mut w, &genesis, 0x710);
    let renewed = w.m.reissued(|_| {});
    // The owner replaces the certificate: a manifest of `m` itself would
    // stand in the forked chain, above the closure.
    let draft = after(&w, &genesis, |next| {
        next.members[1].devices = vec![slot(&renewed, 1)];
    });
    let second = w.log.append(&w.o, 1, draft);
    let start = entry::chain_genesis(&id(SPACE), 1, &chain(&w.m, 1));
    let draft = after(&w, &second, |next| {
        next.members[1].devices = vec![slot(&renewed, 3)];
        next.closed_chains = vec![fork_closure(chain(&w.m, 1), 0, start, 1, &a, &b)];
    });
    let third = w.log.append(&w.o, 1, draft);
    let resent = w
        .log
        .append(&renewed, 3, op_draft(third.entry_ref.entry_hash, 0x710));
    let mut s = Scenario::new(
        "fork_closed_after_certificate_replaced",
        "both entries of a fork are signed under a certificate the owner has since replaced in the same segment: the signing key is the same, so they still prove the fork, and the device goes on in a new segment under the new certificate",
        &w,
    );
    s.world_certificates
        .push(hex_of(&renewed.certificate.encode_body()));
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&a, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.evidence(&b);
    s.entry(&third, APPLIED, ACCEPTED);
    s.settle(&a, AFTER_CUT);
    s.entry(&resent, APPLIED, ACCEPTED);
    s.changes = Some(json!({
        "rolled_back": refs(&[&a]),
        "blocked": [],
        "reordered_streams": [id(STREAM).to_string()],
    }));
    s.cases("ok")
}

fn device_id_at_another_account() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let before = w
        .log
        .append(&w.m, 1, op_draft(genesis.entry_ref.entry_hash, 0x720));
    let draft = after(&w, &genesis, |next| {
        next.members.remove(1);
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &before.entry_ref)];
    });
    let second = w.log.append(&w.o, 1, draft);
    // The reader's account certifies a device of its own under the id of the
    // removed editor's.
    let taken = Signer::new(0x45, [0xC3; 32], w.m.device_id(), &["pim"]);
    let draft = after(&w, &second, |next| {
        next.members[1].devices.insert(0, slot(&taken, 3));
    });
    let third = w.log.append(&w.r, 1, draft);
    let mut s = Scenario::new(
        "device_id_at_another_account",
        "a member adds a device under the id a removed member's device had in this generation: the id stays with its first account, so the server refuses the manifest; one it served is an integrity error",
        &w,
    );
    s.world_certificates
        .push(hex_of(&taken.certificate.encode_body()));
    // The stop holds back whatever comes after it, so the outcomes depend on
    // the order of arrival.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&before, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(
        &third,
        "rejected:manifest_change_not_permitted",
        "manifest_change_not_permitted",
    );
    s.cases("integrity_error:manifest_change_not_permitted")
}

fn certificate_rollback_by_a_new_segment() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let renewed = w.m.reissued(|_| {});
    let second = replaces_certificate(&mut w, &genesis, &renewed);
    // The owner closes the segment and opens the device again under the
    // certificate it had before.
    let draft = after(&w, &second, |next| {
        next.members[1].devices = vec![slot(&w.m, 3)];
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &second.entry_ref)];
    });
    let third = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "certificate_rollback_by_a_new_segment",
        "a device whose certificate was replaced is closed and opened in a new segment under the old certificate: a new segment names the last certificate or its successor, so the server refuses the manifest; one it served is an integrity error",
        &w,
    );
    s.world_certificates
        .push(hex_of(&renewed.certificate.encode_body()));
    // The stop holds back whatever comes after it, so the outcomes depend on
    // the order of arrival.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(
        &third,
        "rejected:manifest_change_not_permitted",
        "manifest_change_not_permitted",
    );
    s.cases("integrity_error:manifest_change_not_permitted")
}

const NOT_TO_EVERYONE: &str = "key_package_recipient_mismatch";

/// `next` opens epoch 2.
fn rotate(next: &mut ManifestSection) {
    next.key_epoch = 2;
    next.epoch_key_commitment = World::commitment(2);
}

/// The packages of `set` without the one at `k`.
fn without(set: &Packages, k: usize) -> Packages {
    let mut set = set.clone();
    set.remove(k);
    set
}

fn rotation_accepted() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = genesis.entry_ref.entry_hash;
    let new = Signer::new(0x46, [0xE5; 32], id(0x40), &["pim"]);
    let draft = after(&w, &genesis, |next| {
        rotate(next);
        next.members
            .push(member([0xE5; 32], Role::Editor, vec![slot(&new, 2)]));
    });
    let before = w.log.append(&w.m, 1, op_draft(first, 0x730));
    let second = w.log.append(&w.o, 1, draft);
    let mh = second.entry_ref.entry_hash;
    let op = w.log.append(&new, 2, op_draft(mh, 0x731).in_epoch(2));
    let late = w.log.append(&w.p, 1, op_draft(first, 0x732));
    let mut s = Scenario::new(
        "rotation_accepted",
        "a manifest admits an account and opens epoch 2, with one package for the recovery key of each member and for each device, the new ones too: from then on the server takes ordinary entries of epoch 2 only, and the view applies a late one of epoch 1 all the same",
        &w,
    );
    s.world_certificates
        .push(hex_of(&new.certificate.encode_body()));
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&before, APPLIED, ACCEPTED);
    s.entry_with(&second, &everyone(&second, 1), APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry(&late, APPLIED, "manifest_stale");
    s.cases("ok")
}

fn rotation_package_missing() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = after(&w, &genesis, rotate);
    let second = w.log.append(&w.o, 1, second);
    let op = w
        .log
        .append(&w.m, 1, op_draft(genesis.entry_ref.entry_hash, 0x733));
    let all = everyone(&second, 1);
    let mut s = Scenario::new(
        "rotation_package_missing",
        "a manifest that opens epoch 2 without the package of a device, without the one of a recovery key and with none: the server refuses it each time and stays in epoch 1, where it takes an entry; the same manifest with every package is taken after that. The packages are not in the log, so the view applies the manifest",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry_with(&second, &without(&all, 7), APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &without(&all, 0), APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &vec![], APPLIED, NOT_TO_EVERYONE);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry_with(&second, &all, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn rotation_package_for_a_stranger() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let removed = PackageFor::Device(w.r.certificate_hash);
    let draft = after(&w, &genesis, |next| {
        rotate(next);
        next.members.remove(2);
        next.closed_chains = vec![plain_closure(chain(&w.r, 1), &chain_start(chain(&w.r, 1)))];
    });
    let second = w.log.append(&w.o, 1, draft);
    let all = everyone(&second, 1);
    let mut more = all.clone();
    more.push((removed, 1));
    let mut instead = all.clone();
    instead[1].0 = removed;
    // A device's hash as an account's.
    let mut other_kind = all.clone();
    other_kind[1].0 = PackageFor::Recovery(w.o.certificate_hash);
    let mut s = Scenario::new(
        "rotation_package_for_a_stranger",
        "a manifest takes a member out and opens epoch 2, with a package for the removed device beside the others and in place of another, then with a device's package as a recovery one: the server refuses each, and takes the manifest with one package for everyone who is left",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry_with(&second, &more, APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &instead, APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &other_kind, APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &all, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn rotation_package_repeated() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = after(&w, &genesis, rotate);
    let second = w.log.append(&w.o, 1, second);
    let all = everyone(&second, 1);
    let mut twice = all.clone();
    twice.push((all[1].0, 2));
    let mut instead = all.clone();
    instead[2] = all[1];
    let mut s = Scenario::new(
        "rotation_package_repeated",
        "a manifest that opens epoch 2 with two packages for one device, beside all the others and in place of another: the server refuses both and takes it with one for each",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry_with(&second, &twice, APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &instead, APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&second, &all, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn packages_beside_a_plain_manifest() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = after(&w, &genesis, |next| {
        next.members[2].sources = vec![direct(Role::Editor)];
    });
    let second = w.log.append(&w.o, 1, second);
    let op = w
        .log
        .append(&w.m, 1, op_draft(second.entry_ref.entry_hash, 0x734));
    let third = after(&w, &second, rotate);
    let third = w.log.append(&w.o, 1, third);
    let all = everyone(&third, 1);
    let mut s = Scenario::new(
        "packages_beside_a_plain_manifest",
        "packages come only with the one manifest that opens an epoch: beside a manifest that opens none, beside an ordinary entry and beside an entry and a rotation together the server refuses the whole request; without the packages it takes the first two, and the rotation with them alone",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry_with(&second, &everyone(&second, 1), APPLIED, NOT_TO_EVERYONE);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry_with(&op, &all, APPLIED, NOT_TO_EVERYONE);
    s.entry_in(&op, APPLIED, NOT_TO_EVERYONE, 1);
    s.entry_with(&third, &all, APPLIED, NOT_SENT);
    s.steps.last_mut().expect("a step")["batch"] = json!(1);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry_with(&third, &all, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn rotation_stale_then_retried() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let stale = after(&w, &genesis, rotate);
    let stale = w.log.sign(&w.o, 1, stale);
    let second = after(&w, &genesis, |next| {
        next.members[2].sources = vec![direct(Role::Editor)];
    });
    let second = w.log.append(&w.p, 1, second);
    // Another key than the refused one: another commitment.
    let key = testkit::epoch_key(0x22);
    let retried = after(&w, &second, |next| {
        next.key_epoch = 2;
        next.epoch_key_commitment = epoch::key_commitment(&key, &id(SPACE), 2);
    });
    // By the other owner: `o` would sign it in the place of the refused one,
    // a fork for the view it is served to.
    let retried = w.log.append(&w.p, 1, retried);
    let op = op_draft(retried.entry_ref.entry_hash, 0x735).in_epoch(2);
    let op = w.log.append(&w.m, 1, op);
    let mut s = Scenario::new(
        "rotation_stale_then_retried",
        "another owner's manifest came first: the server refuses the rotation as stale and keeps neither its commitment nor its packages; a rotation over the new manifest opens the same epoch with another key and commitment and is taken with its own packages. The refused one served anyway is an integrity error",
        &w,
    );
    // The space stops at the refused one: what came before stays applied.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry_with(
        &stale,
        &everyone(&stale, 1),
        "rejected:manifest_stale",
        "manifest_stale",
    );
    s.entry_with(&retried, &everyone(&retried, 2), WAITING, ACCEPTED);
    s.entry(&op, WAITING, ACCEPTED);
    // The stop holds back the manifest signed again.
    s.write = Some("manifest_pending");
    s.cases("integrity_error:manifest_stale")
}

fn rotation_replayed() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = after(&w, &genesis, rotate);
    let second = w.log.append(&w.o, 1, second);
    let op = op_draft(second.entry_ref.entry_hash, 0x736).in_epoch(2);
    let op = w.log.append(&w.m, 1, op);
    let all = everyone(&second, 1);
    let mut s = Scenario::new(
        "rotation_replayed",
        "a rotation the server took comes again with the same packages, with others, without one and with none: the answer is the one of the first time, and the first packages stay",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry_with(&second, &all, APPLIED, ACCEPTED);
    s.entry_with(&second, &all, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.entry_with(&second, &everyone(&second, 2), APPLIED, ACCEPTED);
    s.entry_with(&second, &without(&all, 0), APPLIED, ACCEPTED);
    s.entry_with(&second, &vec![], APPLIED, ACCEPTED);
    s.cases("ok")
}

fn genesis_without_packages() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let op = w
        .log
        .append(&w.m, 1, op_draft(genesis.entry_ref.entry_hash, 0x737));
    let all = everyone(&genesis, 1);
    let mut s = Scenario::new(
        "genesis_without_packages",
        "the first manifest opens epoch 1, so it comes with a package for everyone too: with none and without one the server refuses it and has no manifest for the next entry to name",
        &w,
    );
    s.entry_with(&genesis, &vec![], APPLIED, NOT_TO_EVERYONE);
    s.entry_with(&genesis, &without(&all, 1), APPLIED, NOT_TO_EVERYONE);
    s.entry(&op, APPLIED, "log_reference_unknown");
    s.entry_with(&genesis, &all, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    s.cases("ok")
}

fn member_added_without_rotation() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let new = Signer::new(0x46, [0xE5; 32], id(0x40), &["pim"]);
    let draft = after(&w, &genesis, |next| {
        next.members
            .push(member([0xE5; 32], Role::Reader, vec![slot(&new, 2)]));
    });
    let second = w.log.append(&w.o, 1, draft);
    let mut s = Scenario::new(
        "member_added_without_rotation",
        "a manifest admits an account and stays in epoch 1, whose key would open what was written before: the server refuses it; one it served is an integrity error",
        &w,
    );
    s.world_certificates
        .push(hex_of(&new.certificate.encode_body()));
    // The stop holds back whatever comes after it, so the outcomes depend on
    // the order of arrival.
    s.order_sensitive = true;
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(
        &second,
        "rejected:manifest_change_not_permitted",
        "manifest_change_not_permitted",
    );
    s.cases("integrity_error:manifest_change_not_permitted")
}

/// Requests that close a generation, by `batch`: each is its last checkpoint
/// `point`, its close and a genesis of the next generation.
struct Closes<'a> {
    point: &'a Signed,
    close: &'a Signed,
    batch: u64,
}

impl Closes<'_> {
    fn send(&mut self, s: &mut Scenario, next: &Signed, packages: &Packages, server: &str) {
        self.batch += 1;
        s.entry_in(self.point, APPLIED, server, self.batch);
        s.entry_in(self.close, APPLIED, server, self.batch);
        s.next_genesis_with(next, packages, server, self.batch);
    }
}

fn next_generation_opens_an_epoch() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let same = next_genesis_of(&w, &close, &w.o, 1, 0x9E0);
    let old_key = next_genesis_edited(&w, &close, &w.o, 2, 0x9E1, |next| {
        next.epoch_key_commitment = World::commitment(1);
    });
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9E2);
    let all = everyone(&next, 1);
    let mut s = Scenario::new(
        "next_generation_opens_an_epoch",
        "in the cloud the genesis of the next generation opens the next key epoch: in the epoch before, or with the commitment before, the server refuses all three entries of the request; so it does when the packages are not one for everyone; with them it closes the generation and opens the next",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    let refused = "manifest_change_not_permitted";
    let mut closes = Closes {
        point: &point,
        close: &close,
        batch: 0,
    };
    closes.send(&mut s, &same, &everyone(&same, 1), refused);
    closes.send(&mut s, &same, &vec![], refused);
    closes.send(&mut s, &old_key, &everyone(&old_key, 1), refused);
    closes.send(&mut s, &next, &without(&all, 3), NOT_TO_EVERYONE);
    closes.send(&mut s, &next, &vec![], NOT_TO_EVERYONE);
    closes.send(&mut s, &next, &all, ACCEPTED);
    s.states.insert("1".into(), state_hash(&point));
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.cases("ok")
}

fn a_removal_before_the_close_does_not_leave_the_key() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let removed = PackageFor::Device(w.r.certificate_hash);
    let chains = genesis_chains(&w);
    let draft = after(&w, &genesis, |next| {
        next.members.remove(2);
        next.closed_chains = vec![plain_closure(chain(&w.r, 1), &chain_start(chain(&w.r, 1)))];
    });
    let second = w.log.append(&w.p, 1, draft);
    let mh = second.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, op_draft(mh, 0x738));
    let frontier = heads_of(&w, &chains);
    let point = point_by_o(&mut w, 1, None, mh, frontier, &[&genesis, &second, &op]);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let left = |next: &mut ManifestSection| drop(next.members.remove(2));
    let same = next_genesis_edited(&w, &close, &w.o, 1, 0x9E3, left);
    let next = next_genesis_edited(&w, &close, &w.o, 2, 0x9E4, left);
    let all = everyone(&next, 1);
    let mut more = all.clone();
    more.push((removed, 1));
    let mut s = Scenario::new(
        "a_removal_before_the_close_does_not_leave_the_key",
        "a member is taken out without a rotation, and then the generation is closed: the next one does not go on under the key the removed device has, nor gives it the new one, so the server refuses its genesis in the same epoch and with a package for that device",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&op, APPLIED, ACCEPTED);
    let mut closes = Closes {
        point: &point,
        close: &close,
        batch: 0,
    };
    let refused = "manifest_change_not_permitted";
    closes.send(&mut s, &same, &everyone(&same, 1), refused);
    closes.send(&mut s, &next, &more, NOT_TO_EVERYONE);
    closes.send(&mut s, &next, &all, ACCEPTED);
    s.states.insert("1".into(), state_hash(&point));
    s.next_genesis = Some(next.entry_ref.entry_hash);
    s.cases("ok")
}

/// An owner takes a member out and stays in the epoch; the device of another
/// owner reads that, and `rotated`, the rotation after it.
fn a_removal_leaves_the_key_due_to_change(rotated: bool) -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let draft = after(&w, &genesis, |next| {
        next.members.remove(2);
        next.closed_chains = vec![plain_closure(chain(&w.r, 1), &chain_start(chain(&w.r, 1)))];
    });
    let second = w.log.append(&w.p, 1, draft);
    let mut s = Scenario::new(
        if rotated {
            "a_rotation_after_a_removal_leaves_nothing_due"
        } else {
            "a_removal_leaves_the_key_due_to_change"
        },
        if rotated {
            "a member is taken out without a rotation, and the next manifest opens epoch 2: the key the removed device has opens nothing new, so nothing is left to do"
        } else {
            "a member is taken out without a rotation, and the device of an owner has read to the server's head: the removed device still has the key of the epoch, so this one is to change it"
        },
        &w,
    );
    s.own(&w.o);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    if rotated {
        let third = after(&w, &second, rotate);
        let third = w.log.append(&w.p, 1, third);
        s.entry(&third, APPLIED, ACCEPTED);
    }
    s.reached_server_head();
    s.rotation_due = !rotated;
    s.cases("ok")
}

/// The reply to a rotation is lost: its manifest answers for the packages of
/// the same request too.
fn p08_rotation_cases() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let before = genesis.entry_ref;
    let mut rotation = after(&w, &genesis, rotate);
    rotation.op_id = Some(id(0x8010));
    let tried = w.log.sign(&w.o, 1, rotation);
    let other = after(&w, &genesis, |_| {});
    let other = w.log.append(&w.p, 1, other);
    let taken = Lost {
        name: "p08_rotation_accepted",
        description: "the head of the own chain is the manifest that opens epoch 2: it was accepted, and so were its packages, in one transaction",
        head: Some(tried.entry_ref),
        attempts: vec![&tried],
        batch: None,
        current: (tried.entry_ref.entry_hash, 2, None),
        p08: "accepted:0".into(),
        repack: false,
        batch_index: None,
    };
    let refused = Lost {
        name: "p08_rotation_behind_another_manifest",
        description: "the manifest that opens epoch 2 was not accepted, and another one is current since: a new entry over it, with a new key and new packages",
        head: Some(before),
        current: (other.entry_ref.entry_hash, 1, None),
        attempts: vec![&tried],
        batch: None,
        p08: "not_accepted".into(),
        repack: true,
        batch_index: None,
    };
    vec![taken.case(), refused.case()]
}

/// The pins of an earlier session hold a manifest of seq 3, over a rotation
/// that took `m` out. The server gives the device that line, or another
/// rotation of seq 2 by an owner with an entry of `m` under it, or both.
fn a_line_beside_the_pinned_manifest() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let first = after(&w, &genesis, |next| {
        next.members.remove(1);
        next.closed_chains = vec![plain_closure(chain(&w.m, 1), &chain_start(chain(&w.m, 1)))];
        rotate(next);
    });
    let first = w.log.append(&w.o, 1, first);
    let last = after(&w, &first, |_| {});
    let last = w.log.append(&w.o, 1, last);
    let other = after(&w, &genesis, |next| {
        next.key_epoch = 2;
        next.epoch_key_commitment = [0x66; 32];
    });
    let other = w.log.append(&w.p, 1, other);
    let written = op_draft(other.entry_ref.entry_hash, 0x8020).in_epoch(2);
    let written = w.log.append(&w.m, 1, written);
    let mut pins = pins_of(GenesisSource::OwnCreation, &genesis, &[last.entry_ref]);
    pins.manifests.push((3, last.entry_ref.entry_hash));
    let pins = hex_of(&pins.encode().expect("pins"));
    let scenario = |name, description| {
        let mut s = Scenario::new(name, description, &w);
        s.own(&w.o);
        s.input.insert("pins".into(), pins.clone());
        s.entry(&genesis, APPLIED, ACCEPTED);
        s
    };

    let mut honest = scenario(
        "the_pinned_line_gives_its_epochs",
        "the device starts from the pins of an earlier session, which hold a manifest of seq 3, and reads the line up to it: before that manifest comes only the genesis applies, and then all does, and the rotation of seq 2 opens epoch 2",
    );
    honest.entry(&first, WAITING, ACCEPTED);
    honest.entry(&last, APPLIED, ACCEPTED);
    honest.settle(&first, APPLIED);
    honest.reached_server_head();

    let mut beside = scenario(
        "a_line_beside_the_pinned_manifest_gives_no_epoch",
        "the pins hold a manifest of seq 3, and the server gives another rotation of seq 2, signed by an owner, and an entry of a member whom the pinned line took out: both wait for the pinned manifest, and the epoch of that rotation is not of this space",
    );
    beside.entry(&other, WAITING, ACCEPTED);
    beside.entry(&written, WAITING, ACCEPTED);
    beside.unfinished = true;
    beside.write = Some("manifest_pending");

    let mut both = scenario(
        "the_pinned_line_after_another_one_gives_no_epoch_of_that",
        "the same, and then the pinned line comes: two manifests of one level are an integrity error, and the pinned line applies all the same, as it did before the device started again. The rotation given first opens no epoch, and nothing of it is in the pins: the next session, on the pinned line alone, is sound",
    );
    both.order_sensitive = true;
    both.entry(&other, WAITING, ACCEPTED);
    both.entry(&written, WAITING, ACCEPTED);
    both.entry(&first, WAITING, "manifest_stale");
    both.entry(&last, APPLIED, "log_reference_unknown");
    both.settle(&first, APPLIED);
    both.settle(&other, "rejected:manifest_stale");
    both.settle(&written, "rejected:log_after_cut");
    both.reached_server_head();

    let mut cases = honest.cases("ok");
    cases.extend(beside.cases("ok"));
    cases.extend(both.cases("integrity_error:manifest_stale"));
    cases
}
