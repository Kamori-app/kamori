//! The cases of `log-scenarios.json` (document 2a «Роли и закрытие»,
//! «Порядок и причинная история», «Обнаружение сокрытия», «Что проверяет
//! сервер»): each scenario as `<name>/client` and `<name>/server`. The
//! outcomes and the server's answers are written here by hand from 2a; the
//! runner of this build has to agree with them.

use kamori_crypto::v2::kdf;
use kamori_crypto::v2::log::checkpoint::{self, CheckpointSection, REPLACES_PREFIX_SET};
use kamori_crypto::v2::log::entry::{self, ChainId, EntryRef, OpRef, Section};
use kamori_crypto::v2::log::manifest::{
    self, Closed, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::testkit::{Draft, LogBuilder, Signed, Signer};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::case;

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
    fn new() -> World {
        let o = Signer::new(0x41, [0xA1; 32], id(0x10), &["pim"]);
        let p = Signer::new(0x42, [0xD4; 32], id(0x11), &["pim"]);
        let m = Signer::new(0x43, [0xB2; 32], id(0x20), &["pim"]);
        let r = Signer::new(0x44, [0xC3; 32], id(0x30), &["pim"]);
        let genesis_section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: manifest::manifest_genesis(&id(SPACE), 1, &[0; 32]),
            key_epoch: 1,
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
        }
    }

    fn genesis(&mut self) -> Signed {
        let section = self.genesis_section.clone();
        let draft = Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        );
        self.log.append(&self.o, 1, draft)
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
        }
    }

    /// The entry `s`; the client's outcome right after it; the server's
    /// answer. Its final outcome is the last one given for it.
    fn entry(&mut self, s: &Signed, client: &str, server: &str) {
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

    fn reached_server_head(&mut self) {
        self.steps.push(json!({ "event": "reached_server_head" }));
        self.client_after.push(Value::Null);
        self.server_after.push(Value::String("not_sent".into()));
    }

    /// The two cases, with the space's final health.
    fn cases(self, health: &str) -> Vec<Value> {
        let mut outcomes = Map::new();
        let mut heads: Vec<EntryRef> = Vec::new();
        let mut manifest: Option<(u64, [u8; 32])> = None;
        for (s, outcome) in self.entries.iter().zip(&self.outcomes) {
            outcomes.insert(hex::encode(s.entry_ref.entry_hash), outcome.as_str().into());
            if outcome != "applied" && !self.held.contains(&s.entry_ref) {
                continue;
            }
            let r = s.entry_ref;
            match heads.iter_mut().find(|h| h.chain == r.chain) {
                Some(h) if h.position < r.position => *h = r,
                Some(_) => {}
                None => heads.push(r),
            }
            if let Section::Manifest(m) = &s.entry.section
                && manifest.is_none_or(|(seq, _)| seq < m.manifest_seq)
            {
                manifest = Some((m.manifest_seq, r.entry_hash));
            }
        }
        heads.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
        let mut ciphertexts = vec![];
        for stream in [STREAM, STREAM + 1] {
            ciphertexts.push(json!({
                "sha256": hex::encode(kdf::sha256(id(stream).as_bytes())),
                "len": 64,
            }));
        }
        let input = json!({
            "profile": "cloud",
            "space_id": id(SPACE).to_string(),
            "log_generation": 1,
            "anchor": hex::encode([0u8; 32]),
            "certificates": self.world_certificates,
            "ciphertexts": ciphertexts,
            "steps": self.steps,
            "order_sensitive": self.order_sensitive,
        });
        let pins = json!({
            "log_generation": 1,
            "generation_close": null,
            "chain_heads": heads.iter().map(|r| hex_of(&r.encode())).collect::<Vec<_>>(),
            "manifest": manifest.map(|(seq, h)| json!({"seq": seq, "hash": hex::encode(h)})),
            "checkpoint": null,
        });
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
                        "changes": { "rolled_back": [], "blocked": [], "reordered_streams": [] },
                        "states": {},
                        "pins": pins,
                    },
                }}),
            ),
            case(
                format!("{}/server", self.name),
                "deterministic",
                self.description,
                input,
                json!({ "ok": { "after_step": self.server_after } }),
            ),
        ]
    }
}

const APPLIED: &str = "applied";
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
        "server_kinds_checkpoint_replaces_prefix_1",
        "a checkpoint that replaces a prefix is not accepted before 4Б",
        &w,
    );
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(
        &point,
        "rejected:log_kind_not_accepted",
        "log_kind_not_accepted",
    );
    s.cases("ok")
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
        ("server_kinds_85", 0x85, true),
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
    cases.extend(checkpoint_replaces_prefix_1());
    cases
}
