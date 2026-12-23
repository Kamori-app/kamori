//! The rule cases of `log-entry.json`: manifest transitions, the state of a
//! checkpoint and the checkpoint itself (document 2a, «Кто меняет состав»,
//! «Порядок и причинная история», «Контрольная точка»). Every expectation is
//! what the library gives; the generator asserts each code it names.

use kamori_crypto::v2::error::ErrorCode;
use kamori_crypto::v2::identity::DeviceCertificate;
use kamori_crypto::v2::kdf;
use kamori_crypto::v2::log::bounds::CHECKPOINT_STATE_MAX_BYTES;
use kamori_crypto::v2::log::checkpoint::{
    self, CheckpointSection, REPLACES_PREFIX_NONE, REPLACES_PREFIX_SET,
};
use kamori_crypto::v2::log::checkpoint::{CheckpointState, StreamView};
use kamori_crypto::v2::log::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use kamori_crypto::v2::log::manifest::{
    self, Closed, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
};
use kamori_crypto::v2::log::rebase;
use kamori_crypto::v2::log::rights;
use kamori_crypto::v2::log::state::{BaseView, StateSize, carry_op_id, compute_state};
use kamori_crypto::v2::log::testkit::{
    Draft, LogBuilder, Signed, Signer, epoch_commitment, set_epoch,
};
use kamori_crypto::v2::log::transition::{
    self, CertificateLookup, EntryLookup, Profile, TransitionContext,
};
use kamori_crypto::v2::vectors::log_state_json;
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
const READER_ACCOUNT: [u8; 32] = [0xC3; 32];

fn owner() -> Signer {
    Signer::new(0x11, OWNER_ACCOUNT, id(0x10), &["pim"])
}

fn member() -> Signer {
    Signer::new(0x22, MEMBER_ACCOUNT, id(0x20), &["pim"])
}

/// A second device of the editor.
fn member_second() -> Signer {
    Signer::new(0x23, MEMBER_ACCOUNT, id(0x21), &["pim"])
}

fn reader() -> Signer {
    Signer::new(0x33, READER_ACCOUNT, id(0x30), &["pim"])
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

fn chain_of(signer: &Signer) -> ChainId {
    ChainId {
        device_id: signer.device_id(),
        chain_segment: 1,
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
                sources: vec![direct(Role::Editor)],
                devices: vec![slot(&member(), 1)],
            },
        ],
        closed_chains: vec![],
    }
}

/// The entries and certificates a case lists.
#[derive(Default)]
struct Known {
    entries: Vec<Signed>,
    certificates: Vec<DeviceCertificate>,
}

impl EntryLookup for Known {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.entries
            .iter()
            .find(|s| s.entry.chain == *chain && s.entry.position == position)
            .map(|s| &s.entry)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.entries
            .iter()
            .find(|s| s.entry_ref.entry_hash == *hash)
            .map(|s| &s.entry)
    }
}

impl rights::ManifestHistory for Known {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.entries
            .iter()
            .find(|s| s.entry_ref.entry_hash == *manifest_hash)
            .and_then(|s| match &s.entry.section {
                Section::Manifest(m) => Some(m),
                _ => None,
            })
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.entries
            .iter()
            .filter_map(|s| match &s.entry.section {
                Section::Manifest(m) => Some(m),
                _ => None,
            })
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.entries
            .iter()
            .filter_map(|s| match &s.entry.section {
                Section::Manifest(m) => Some(m),
                _ => None,
            })
            .any(|m| rights::carries_below(m, closed, seq))
    }
}

impl CertificateLookup for Known {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.certificates.iter().find(|c| c.hash() == *hash)
    }
}

fn bodies(entries: &[&Signed]) -> Value {
    Value::Array(entries.iter().map(|s| hex_of(&s.body)).collect())
}

fn manifest_of(e: &LogEntry) -> &ManifestSection {
    match &e.section {
        Section::Manifest(m) => m,
        _ => panic!("a manifest entry"),
    }
}

fn checkpoint_of(e: &LogEntry) -> &CheckpointSection {
    match &e.section {
        Section::Checkpoint(c) => c,
        _ => panic!("a checkpoint entry"),
    }
}

pub fn log_rule_cases() -> Vec<Value> {
    let mut cases = transition_cases();
    cases.extend(state_cases());
    cases.extend(checkpoint_cases());
    cases.extend(rebase_cases());
    cases
}

// The change of a losing manifest carried over the main branch (2b «Перенос
// изменения проигравшего состава (F6)»).

fn rebase_case(
    n: u32,
    description: &str,
    (lost_prev, lost, tip): (&Signed, &Signed, &Signed),
    accumulated: &[&Signed],
) -> (Value, Option<ManifestSection>) {
    let closures: Vec<Closed> = accumulated
        .iter()
        .flat_map(|s| manifest_of(&s.entry).closed_chains.iter().copied())
        .collect();
    let got = rebase::rebase_manifest(
        manifest_of(&lost_prev.entry),
        manifest_of(&lost.entry),
        &tip.entry_ref.entry_hash,
        manifest_of(&tip.entry),
        &closures,
    );
    let section = got
        .as_ref()
        .map(|m| hex_of(&m.encode().expect("a section")));
    let value = case(
        format!("log-rebase-{n:03}"),
        "deterministic",
        description,
        json!({
            "fn": "rebase_manifest",
            "lost_prev": hex_of(&lost_prev.body),
            "lost": hex_of(&lost.body),
            "tip": hex_of(&tip.body),
            "accumulated": bodies(accumulated),
        }),
        json!({ "ok": { "section": section } }),
    );
    (value, got)
}

fn rebase_cases() -> Vec<Value> {
    // The own store: one owner account with five devices.
    let devices: Vec<Signer> = (0..5u8)
        .map(|k| Signer::new(0x51 + k, OWNER_ACCOUNT, id(0x50 + u128::from(k)), &["pim"]))
        .collect();
    let [o, b, c, d, e] = [0, 1, 2, 3, 4].map(|k| &devices[k]);
    let mut genesis = genesis_manifest();
    genesis.members = vec![Member {
        account_identity_hash: OWNER_ACCOUNT,
        identity_generation: 1,
        sources: vec![direct(Role::Owner)],
        devices: vec![slot(o, 1), slot(b, 1), slot(c, 1), slot(e, 1)],
    }];
    let mut log = LogBuilder::new(id(SPACE), 1);
    let g = log.append(
        o,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            genesis.prev_manifest_hash,
            Section::Manifest(genesis.clone()),
        ),
    );
    let after = |log: &mut LogBuilder,
                 signer: &Signer,
                 prev: &Signed,
                 edit: &dyn Fn(&mut ManifestSection)| {
        let mut m = manifest_of(&prev.entry).clone();
        m.manifest_seq += 1;
        m.prev_manifest_hash = prev.entry_ref.entry_hash;
        edit(&mut m);
        log.append(
            signer,
            1,
            Draft::control(
                entry::KIND_MANIFEST,
                prev.entry_ref.entry_hash,
                Section::Manifest(m),
            ),
        )
    };
    let op = |log: &mut LogBuilder, signer: &Signer| {
        log.append(
            signer,
            1,
            Draft::ordinary(g.entry_ref.entry_hash, id(0x50), vec![]),
        )
    };
    // Each losing manifest of `b` in a log of its own, right after `g`.
    let base = log.clone();
    // `o`'s branch: two manifests that change nothing.
    let t2 = after(&mut log, o, &g, &|_| {});
    let t3 = after(&mut log, o, &t2, &|_| {});
    // `b` adds `d`; `b` changes nothing.
    let added = after(&mut base.clone(), b, &g, &|m| {
        m.members[0].devices.insert(3, slot(d, 2));
    });
    let mut cases = Vec::new();
    let (value, got) = rebase_case(
        1,
        "the losing manifest added a device: it comes on top of the tip in the segment the carrying manifest opens, of the tip's seq plus one",
        (&g, &added, &t3),
        &[],
    );
    let got = got.expect("a carried addition");
    assert_eq!(got.manifest_seq, 4);
    assert_eq!(got.prev_manifest_hash, t3.entry_ref.entry_hash);
    assert_eq!(
        got.device(&d.device_id()).map(|(_, s)| s.chain_segment),
        Some(4)
    );
    cases.push(value);
    let unchanged = after(&mut base.clone(), b, &g, &|_| {});
    let (value, got) = rebase_case(
        2,
        "the losing manifest changed nothing against the manifest before it, and no accumulated closure is missing: nothing to carry",
        (&g, &unchanged, &t3),
        &[],
    );
    assert_eq!(got, None);
    cases.push(value);
    // `c` writes twice; `b` closes `c` after its second entry, and `e`'s
    // manifest closes `c` after its first and `b` after its first.
    let c1 = op(&mut log, c);
    let c2 = op(&mut log, c);
    let closing = |chain: ChainId, at: &Signed| Closed {
        chain,
        position: at.entry_ref.position,
        entry_hash: at.entry_ref.entry_hash,
        fork: None,
    };
    let (cid, bid) = (c.device_id(), b.device_id());
    let lost = after(&mut base.clone(), b, &g, &|m| {
        m.members[0].devices.retain(|x| x.device_id != cid);
        m.closed_chains = vec![closing(chain_of(c), &c2)];
    });
    let b_chain = ChainId {
        device_id: bid,
        chain_segment: 1,
    };
    let b1 = op(&mut log, b);
    let mut both = vec![closing(chain_of(c), &c1), closing(b_chain, &b1)];
    both.sort_by_key(|x| x.chain);
    let accumulated = after(&mut log, e, &g, &|m| {
        m.members[0]
            .devices
            .retain(|x| x.device_id != cid && x.device_id != bid);
        m.closed_chains = both.clone();
    });
    let (value, got) = rebase_case(
        3,
        "the losing manifest closed a device, another candidate closed it lower and closed one more: every closure the tip lacks is written as it is, the lower of two of one segment, and the closed segments leave the devices",
        (&g, &lost, &t3),
        &[&accumulated],
    );
    let got = got.expect("closures");
    assert_eq!(got.closed_chains, both);
    assert!(got.device(&cid).is_none() && got.device(&bid).is_none());
    cases.push(value);
    cases
}

// Transitions.

struct TransitionCase<'a> {
    prev: &'a Signed,
    entry: Signed,
    certificates: Vec<&'a Signer>,
    server_heads: Option<Vec<&'a Signed>>,
}

fn transition_case(
    n: u32,
    description: &str,
    c: TransitionCase<'_>,
    code: Option<ErrorCode>,
) -> Value {
    let known = Known {
        entries: vec![c.prev.clone()],
        certificates: c
            .certificates
            .iter()
            .map(|s| s.certificate.clone())
            .collect(),
    };
    let heads: Option<Vec<EntryRef>> = c
        .server_heads
        .as_ref()
        .map(|h| h.iter().map(|s| s.entry_ref).collect());
    let ctx = TransitionContext {
        profile: Profile::Cloud,
        space_id: id(SPACE),
        log_generation: 1,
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
    let next = manifest_of(&c.entry.entry);
    let result =
        transition::check_transition(manifest_of(&c.prev.entry), &c.entry.entry, next, &ctx);
    assert_eq!(result.err(), code, "log-entry-{}", 500 + n);
    let mut input = json!({
        "fn": "check_transition",
        "prev": hex_of(&c.prev.body),
        "entry": hex_of(&c.entry.body),
        "entries": bodies(&[c.prev]),
        "certificates": Value::Array(
            c.certificates.iter().map(|s| hex_of(&s.certificate.encode_body())).collect()
        ),
    });
    if let Some(heads) = &c.server_heads {
        input["server_heads"] = bodies(heads);
    }
    let expect = match code {
        None => json!({ "ok": { "recipients": transition::recipients(next) } }),
        Some(code) => json!({ "error": code.as_str() }),
    };
    case(
        format!("log-entry-{}", 500 + n),
        "deterministic",
        description,
        input,
        expect,
    )
}

fn transition_cases() -> Vec<Value> {
    let (owner, member, second, reader) = (owner(), member(), member_second(), reader());
    let mut log = LogBuilder::new(id(SPACE), 1);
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
    let current = first.entry_ref.entry_hash;
    let next = |change: &dyn Fn(&mut ManifestSection)| {
        let mut m = genesis.clone();
        m.manifest_seq = 2;
        m.prev_manifest_hash = current;
        change(&mut m);
        m
    };
    let mut sign = |signer: &Signer, m: ManifestSection| {
        log.sign(
            signer,
            1,
            Draft::control(entry::KIND_MANIFEST, current, Section::Manifest(m)),
        )
    };
    let add_reader = next(&|m| {
        m.members.push(Member {
            account_identity_hash: READER_ACCOUNT,
            identity_generation: 1,
            sources: vec![direct(Role::Reader)],
            devices: vec![slot(&reader, 2)],
        })
    });
    // A new account comes with a new epoch.
    let admit_reader = {
        let mut m = add_reader.clone();
        set_epoch(&id(SPACE), &mut m, 2);
        m
    };
    let own_device = next(&|m| {
        m.members[1].devices.push(slot(&member_second(), 2));
        m.members[1].devices.sort_by_key(|d| d.device_id);
    });
    let close_member = |position: u64, entry_hash: [u8; 32]| {
        next(&|m| {
            m.members[1].devices.clear();
            m.closed_chains = vec![Closed {
                chain: chain_of(&member),
                position,
                entry_hash,
                fork: None,
            }];
        })
    };
    let genesis_of_member = entry::chain_genesis(&id(SPACE), 1, &chain_of(&member));
    let all = || vec![&owner, &member];
    vec![
        transition_case(
            1,
            "the owner adds a reader with one device and opens the next key epoch; recipients are members and devices",
            TransitionCase {
                prev: &first,
                entry: sign(&owner, admit_reader.clone()),
                certificates: vec![&owner, &member, &reader],
                server_heads: None,
            },
            None,
        ),
        transition_case(
            2,
            "an editor adds a device of its own account",
            TransitionCase {
                prev: &first,
                entry: sign(&member, own_device.clone()),
                certificates: vec![&owner, &member, &second],
                server_heads: None,
            },
            None,
        ),
        transition_case(
            3,
            "the owner removes the editor's device and closes its chain at the server's head (position 0)",
            TransitionCase {
                prev: &first,
                entry: sign(&owner, close_member(0, genesis_of_member)),
                certificates: all(),
                server_heads: Some(vec![]),
            },
            None,
        ),
        transition_case(
            11,
            "the next manifest skips a seq",
            TransitionCase {
                prev: &first,
                entry: sign(&owner, {
                    let mut m = admit_reader.clone();
                    m.manifest_seq = 3;
                    m
                }),
                certificates: vec![&owner, &member, &reader],
                server_heads: None,
            },
            Some(ErrorCode::ManifestStale),
        ),
        transition_case(
            12,
            "an editor adds another member",
            TransitionCase {
                prev: &first,
                entry: sign(&member, add_reader),
                certificates: vec![&owner, &member, &reader],
                server_heads: None,
            },
            Some(ErrorCode::LogAuthorNotPermitted),
        ),
        transition_case(
            13,
            "a new device whose certificate is not known yet",
            TransitionCase {
                prev: &first,
                entry: sign(&owner, admit_reader),
                certificates: all(),
                server_heads: None,
            },
            Some(ErrorCode::LogReferenceUnknown),
        ),
        transition_case(
            14,
            "a closure that is not the server's head",
            TransitionCase {
                prev: &first,
                entry: sign(&owner, close_member(0, [0x42; 32])),
                certificates: all(),
                server_heads: Some(vec![]),
            },
            Some(ErrorCode::CutStale),
        ),
        transition_case(
            15,
            "the module of the space changes",
            TransitionCase {
                prev: &first,
                entry: sign(&owner, next(&|m| m.module_id = "notes".into())),
                certificates: all(),
                server_heads: None,
            },
            Some(ErrorCode::ManifestChangeNotPermitted),
        ),
        transition_case(
            16,
            "the owner closes its own last device: no owner keeps an open device",
            TransitionCase {
                prev: &first,
                entry: sign(
                    &owner,
                    next(&|m| {
                        m.members
                            .iter_mut()
                            .find(|x| x.account_identity_hash == OWNER_ACCOUNT)
                            .expect("the owner")
                            .devices
                            .clear();
                        m.closed_chains = vec![Closed {
                            chain: chain_of(&owner),
                            position: first.entry.position,
                            entry_hash: current,
                            fork: None,
                        }];
                    }),
                ),
                certificates: all(),
                server_heads: None,
            },
            Some(ErrorCode::ManifestChangeNotPermitted),
        ),
    ]
}

// The state.

fn state_case(n: u32, description: &str, entries: &[&Signed]) -> Value {
    state_case_over(n, description, entries, None)
}

/// The base of a generation for `compute_state`: its anchor, the state of
/// its checkpoint and the devices whose entries an owner signed.
struct Base<'a> {
    anchor: [u8; 32],
    state: &'a CheckpointState,
    owners: &'a [Uuid],
}

fn state_case_over(
    n: u32,
    description: &str,
    entries: &[&Signed],
    base: Option<&Base<'_>>,
) -> Value {
    let set: Vec<(EntryRef, &LogEntry)> = entries.iter().map(|s| (s.entry_ref, &s.entry)).collect();
    let owner = |e: &LogEntry| base.is_some_and(|b| b.owners.contains(&e.chain.device_id));
    let view = base.map(|b| BaseView {
        anchor: &b.anchor,
        state: b.state,
        owner_signed: &owner,
    });
    let state = compute_state(&set, view.as_ref());
    let bytes = state.encode().expect("a state within the limit");
    let mut size = match base {
        Some(b) => StateSize::with_base(b.anchor, b.state),
        None => StateSize::default(),
    };
    for (r, e) in &set {
        size.add(*r, e, owner(e));
    }
    assert_eq!(size.total(), bytes.len() as u64, "log-entry-{}", 600 + n);
    let mut input = json!({ "fn": "compute_state", "entries": bodies(entries) });
    if let Some(b) = base {
        input["base"] = json!({
            "anchor": hex::encode(b.anchor),
            "state": hex::encode(b.state.encode().expect("a state")),
            "owners": b.owners.iter().map(|d| hex::encode(d.as_bytes())).collect::<Vec<_>>(),
        });
    }
    case(
        format!("log-entry-{}", 600 + n),
        "deterministic",
        description,
        input,
        json!({ "ok": {
            "streams": log_state_json(&state),
            "state_len": bytes.len(),
            "state_size": bytes.len(),
            "state_sha256": hex_of(&kdf::sha256(&bytes)),
        }}),
    )
}

fn op(signer: &Signer, op_id: Uuid) -> OpRef {
    OpRef {
        device_id: signer.device_id(),
        op_id,
    }
}

fn state_cases() -> Vec<Value> {
    let (owner, member) = (owner(), member());
    let mut log = LogBuilder::new(id(SPACE), 1);
    let mh = [0x5A; 32];
    let (stream, other) = (id(0x50), id(0x51));
    let mut write = |signer: &Signer, kind: u8, stream: Uuid, op_id: u128, parents: Vec<OpRef>| {
        let mut parents = parents;
        parents.sort();
        let mut draft = Draft::ordinary(mh, stream, parents);
        draft.content_kind = kind;
        draft.op_id = Some(id(op_id));
        log.append(signer, 1, draft)
    };
    let root = write(&member, 0x01, stream, 0x101, vec![]);
    let left = write(&member, 0x03, stream, 0x102, vec![op(&member, id(0x101))]);
    let right = write(&owner, 0x01, stream, 0x103, vec![op(&member, id(0x101))]);
    let merge = write(
        &member,
        0x01,
        stream,
        0x104,
        vec![op(&member, id(0x102)), op(&owner, id(0x103))],
    );
    let elsewhere = write(&owner, 0x01, other, 0x105, vec![]);
    let vv_a = write(&member, 0x01, id(0x52), 0x106, vec![]);
    let vv_b = write(&member, 0x02, id(0x52), 0x107, vec![]);
    let vv_c = write(&owner, 0x02, id(0x52), 0x108, vec![]);
    let orphan = write(&owner, 0x01, id(0x53), 0x109, vec![op(&owner, id(0x1FF))]);
    let crossed = write(&member, 0x01, id(0x54), 0x10A, vec![op(&owner, id(0x105))]);
    let loop_a = write(&member, 0x01, id(0x55), 0x10B, vec![op(&owner, id(0x10C))]);
    let loop_b = write(&owner, 0x01, id(0x55), 0x10C, vec![op(&member, id(0x10B))]);
    let twin = {
        let mut draft = Draft::ordinary(mh, id(0x56), vec![]);
        draft.op_id = Some(id(0x10D));
        let first = log.append(&owner, 1, draft.clone());
        let again = log.append(&owner, 1, draft);
        (first, again)
    };
    // A newer writer's `0x01` entry over two of this version: by a critical
    // `ext` tag, or by another `aead_suite` (2b M-4).
    let mut newer = |stream: Uuid, op_id: u128, tweak: &dyn Fn(&mut Draft)| {
        let mut draft = Draft::ordinary(mh, stream, vec![]);
        draft.op_id = Some(id(op_id));
        let first = log.append(&member, 1, draft);
        let mut draft = Draft::ordinary(mh, stream, vec![op(&member, id(op_id))]);
        draft.op_id = Some(id(op_id + 1));
        let second = log.append(&member, 1, draft);
        let mut draft = Draft::ordinary(mh, stream, vec![op(&member, id(op_id + 1))]);
        draft.op_id = Some(id(op_id + 2));
        tweak(&mut draft);
        (first, second, log.append(&member, 1, draft))
    };
    let tagged = newer(id(0x57), 0x110, &|d| d.ext.set(0x8007, vec![1]));
    let suite = newer(id(0x58), 0x120, &|d| {
        if let Section::Ordinary(s) = &mut d.section {
            s.aead_suite = 0x02;
        }
    });
    vec![
        state_case(
            1,
            "one stream: a merge after two branches, the last placed 0x03 is the snapshot",
            &[&root, &left, &right, &merge],
        ),
        state_case(
            2,
            "two branches of one stream and a second stream, listed in any order",
            &[&elsewhere, &right, &left, &root],
        ),
        state_case(
            3,
            "a stream with another kind is a version vector: the highest entry of each chain",
            &[&vv_a, &vv_b, &vv_c],
        ),
        state_case(
            4,
            "a missing parent: the stream is listed without branches",
            &[&orphan],
        ),
        state_case(
            5,
            "a parent from another stream does not place the entry",
            &[&elsewhere, &crossed],
        ),
        state_case(
            6,
            "a cycle and a second entry of one operation are not placed",
            &[&loop_a, &loop_b, &twin.0, &twin.1],
        ),
        state_case(
            7,
            "a 0x01 entry with the critical ext tag 0x8007 makes its stream a version vector",
            &[&tagged.0, &tagged.1, &tagged.2, &elsewhere],
        ),
        state_case(
            8,
            "a 0x01 entry with aead_suite 0x02 makes its stream a version vector",
            &[&suite.0, &suite.1, &suite.2, &elsewhere],
        ),
    ]
    .into_iter()
    .chain(base_state_cases())
    .collect()
}

/// The state of generation 2 over the base of generation 1 (2b «Перенос
/// потока»): the base holds two roots of one stream as its branches.
fn base_state_cases() -> Vec<Value> {
    let (owner, member) = (owner(), member());
    let stream = id(0x59);
    let mut before = LogBuilder::new(id(SPACE), 1);
    let roots: Vec<Signed> = [0x130, 0x131]
        .iter()
        .map(|&op_id| {
            let mut draft = Draft::ordinary([0x5A; 32], stream, vec![]);
            draft.op_id = Some(id(op_id));
            before.append(&member, 1, draft)
        })
        .collect();
    let pairs: Vec<(EntryRef, &LogEntry)> = roots.iter().map(|s| (s.entry_ref, &s.entry)).collect();
    let state = compute_state(&pairs, None);
    let anchor = [0xA7; 32];
    let mut log = LogBuilder::new(id(SPACE), 2);
    let mh = [0x5B; 32];
    let mut write = |signer: &Signer, kind: u8, op_id: Uuid, parents: Vec<OpRef>| {
        let mut parents = parents;
        parents.sort();
        let mut draft = Draft::ordinary(mh, stream, parents);
        draft.content_kind = kind;
        draft.op_id = Some(op_id);
        log.append(signer, 1, draft)
    };
    let carry = write(
        &owner,
        entry::KIND_SNAPSHOT,
        carry_op_id(&anchor, &stream),
        vec![],
    );
    let by_member = write(
        &member,
        entry::KIND_SNAPSHOT,
        carry_op_id(&anchor, &stream),
        vec![],
    );
    let all = write(
        &member,
        0x01,
        id(0x132),
        vec![op(&member, id(0x130)), op(&member, id(0x131))],
    );
    let part = write(&member, 0x01, id(0x133), vec![op(&member, id(0x131))]);
    let base = Base {
        anchor,
        state: &state,
        owners: &[owner.device_id()],
    };
    // What 2b says the state is, checked before it is written.
    let graph = |entries: &[&Signed]| {
        let set: Vec<(EntryRef, &LogEntry)> =
            entries.iter().map(|s| (s.entry_ref, &s.entry)).collect();
        let owner_of = |e: &LogEntry| e.chain.device_id == owner.device_id();
        let view = BaseView {
            anchor: &anchor,
            state: &state,
            owner_signed: &owner_of,
        };
        match &compute_state(&set, Some(&view)).streams[..] {
            [s] => match &s.view {
                StreamView::Graph { branches, snapshot } => (
                    branches.iter().map(|b| b.entry).collect::<Vec<_>>(),
                    *snapshot,
                ),
                _ => panic!("a graph"),
            },
            _ => panic!("one stream"),
        }
    };
    assert_eq!(
        graph(&[&carry, &all]),
        (vec![all.entry_ref], Some(carry.entry_ref))
    );
    assert_eq!(graph(&[&carry, &part, &by_member]).0, {
        let mut b = vec![carry.entry_ref, by_member.entry_ref];
        b.sort_by_key(|r| (r.chain.device_id, r.position));
        b
    });
    vec![
        state_case_over(
            9,
            "generation 2 over a base whose stream has two branches: the owner's carry and an edit over both base branches, which stands on the carry: one branch, the edit; the carry is the snapshot",
            &[&carry, &all],
            Some(&base),
        ),
        state_case_over(
            10,
            "generation 2 over a base whose stream has two branches: an edit over one of them is not placed; an entry of the carry's shape by a member without the owner role is a plain root branch",
            &[&carry, &part, &by_member],
            Some(&base),
        ),
    ]
}

// The checkpoint.

fn checkpoint_case(
    n: u32,
    description: &str,
    prev: Option<&Signed>,
    entry: &Signed,
    entries: &[&Signed],
    code: Option<ErrorCode>,
) -> Value {
    let known = Known {
        entries: entries.iter().map(|s| (*s).clone()).collect(),
        certificates: vec![],
    };
    let prev_set = prev.map_or_else(Vec::new, |p| {
        rights::checkpoint_set(&[], &checkpoint_of(&p.entry).frontier, &known)
            .expect("the set before is whole")
    });
    let prev = prev.map(|p| rights::PrevCheckpoint {
        entry_hash: p.entry_ref.entry_hash,
        section: checkpoint_of(&p.entry),
        set: &prev_set,
    });
    let result = rights::check_checkpoint(
        &entry.entry,
        checkpoint_of(&entry.entry),
        prev,
        &known,
        &known,
        None,
    );
    assert_eq!(
        result.as_ref().err(),
        code.as_ref(),
        "log-entry-{}",
        700 + n
    );
    let mut input = json!({
        "fn": "check_checkpoint",
        "entry": hex_of(&entry.body),
        "entries": bodies(entries),
    });
    if let Some(prev) = prev {
        input["prev"] = hex_of(
            &entries
                .iter()
                .find(|s| s.entry_ref.entry_hash == prev.entry_hash)
                .map_or_else(|| panic!("prev listed"), |s| s.body.clone()),
        );
    }
    let expect = match result {
        Ok(set) => json!({ "ok": { "set_len": set.len() } }),
        Err(code) => json!({ "error": code.as_str() }),
    };
    case(
        format!("log-entry-{}", 700 + n),
        "deterministic",
        description,
        input,
        expect,
    )
}

/// The section of a checkpoint over `set` with `frontier`.
fn section_over(
    seq: u64,
    prev_hash: [u8; 32],
    frontier: Vec<EntryRef>,
    set: &[&Signed],
) -> CheckpointSection {
    let pairs: Vec<(EntryRef, &LogEntry)> = set.iter().map(|s| (s.entry_ref, &s.entry)).collect();
    let state = compute_state(&pairs, None)
        .encode()
        .expect("a state within the limit");
    let mut frontier = frontier;
    frontier.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
    CheckpointSection {
        checkpoint_seq: seq,
        prev_checkpoint_hash: prev_hash,
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    }
}

fn checkpoint_cases() -> Vec<Value> {
    let (owner, member) = (owner(), member());
    let mut log = LogBuilder::new(id(SPACE), 1);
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
    let mh = first.entry_ref.entry_hash;
    let stream = id(0x50);
    let empty_frontier = vec![log.head(&chain_of(&owner)), log.head(&chain_of(&member))];
    let write = |log: &mut LogBuilder, parents: Vec<OpRef>| {
        log.append(&member, 1, Draft::ordinary(mh, stream, parents))
    };
    let one = write(&mut log, vec![]);
    let two = write(&mut log, vec![op(&member, one.entry.op_id)]);
    let point = |log: &mut LogBuilder,
                 signer: &Signer,
                 section: CheckpointSection,
                 checkpoint_ref: Option<[u8; 32]>| {
        let mut draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
        draft.checkpoint_ref = checkpoint_ref;
        log.sign(signer, 1, draft)
    };
    let genesis_hash = checkpoint::checkpoint_genesis(&id(SPACE), 1);
    let frontier = vec![log.head(&chain_of(&owner)), log.head(&chain_of(&member))];
    let good = section_over(1, genesis_hash, frontier.clone(), &[&first, &one, &two]);
    let seq1 = point(&mut log, &owner, good.clone(), None);
    let all = [&first, &one, &two];
    let empty = point(
        &mut log,
        &owner,
        section_over(1, genesis_hash, empty_frontier, &[&first]),
        None,
    );
    let with = |change: &dyn Fn(&mut CheckpointSection)| {
        let mut s = good.clone();
        change(&mut s);
        s
    };
    let replacing = point(
        &mut log,
        &owner,
        with(&|s| s.replaces_prefix = REPLACES_PREFIX_SET),
        None,
    );
    let wrong_state = point(
        &mut log,
        &owner,
        with(&|s| s.state_sha256 = [0x42; 32]),
        None,
    );
    let partial = point(
        &mut log,
        &owner,
        with(&|s| s.frontier.retain(|h| h.chain != chain_of(&member))),
        None,
    );
    let too_large = point(
        &mut log,
        &owner,
        with(&|s| s.state_len = CHECKPOINT_STATE_MAX_BYTES + 1),
        None,
    );
    // The editor's own chain stands at its head before its entry.
    let by_editor = {
        let mut s = good.clone();
        s.frontier = vec![log.head(&chain_of(&owner)), log.head(&chain_of(&member))];
        point(&mut log, &member, s, None)
    };
    // The owner's checkpoint advances the owner's chain; the editor writes one
    // more entry; seq 2 follows seq 1.
    let mut log2 = LogBuilder::new(id(SPACE), 1);
    for s in [&first, &one, &two] {
        let signer = if s.entry.chain == chain_of(&owner) {
            &owner
        } else {
            &member
        };
        let again = log2.append(
            signer,
            1,
            Draft {
                content_kind: s.entry.content_kind,
                op_id: Some(s.entry.op_id),
                key_epoch: s.entry.key_epoch,
                manifest_hash: s.entry.manifest_hash,
                checkpoint_ref: s.entry.checkpoint_ref,
                seen_heads: s.entry.seen_heads.clone(),
                section: s.entry.section.clone(),
                ext: s.entry.ext.clone(),
            },
        );
        assert_eq!(again.body, s.body);
    }
    let seq1_again = log2.append(&owner, 1, {
        let mut d = Draft::control(
            entry::KIND_CHECKPOINT,
            mh,
            Section::Checkpoint(good.clone()),
        );
        d.op_id = Some(seq1.entry.op_id);
        d
    });
    assert_eq!(seq1_again.body, seq1.body);
    let three = log2.append(
        &member,
        1,
        Draft::ordinary(mh, stream, vec![op(&member, two.entry.op_id)]),
    );
    let seq1_hash = seq1.entry_ref.entry_hash;
    let later_frontier = vec![log2.head(&chain_of(&owner)), log2.head(&chain_of(&member))];
    let seq2 = point(
        &mut log2,
        &owner,
        section_over(
            2,
            seq1_hash,
            later_frontier.clone(),
            &[&first, &one, &two, &seq1, &three],
        ),
        Some(seq1_hash),
    );
    let regressed = point(
        &mut log2,
        &owner,
        {
            let mut s = section_over(2, seq1_hash, later_frontier, &[&first, &one, &seq1]);
            s.frontier[1] = one.entry_ref;
            s
        },
        Some(seq1_hash),
    );
    let later = [&first, &one, &two, &seq1, &three];
    // An entry of the editor under another key epoch: in the set, not in
    // the state.
    let stray = log2.append(&member, 1, {
        let mut d = Draft::ordinary(mh, stream, vec![op(&member, three.entry.op_id)]);
        d.key_epoch = 2;
        d
    });
    let past_stray = vec![log2.head(&chain_of(&owner)), log2.head(&chain_of(&member))];
    let filtered = point(
        &mut log2,
        &owner,
        section_over(2, seq1_hash, past_stray, &later),
        Some(seq1_hash),
    );
    let with_stray = [&first, &one, &two, &seq1, &three, &stray];
    vec![
        checkpoint_case(
            1,
            "the first checkpoint over the manifest and two entries of the editor",
            None,
            &seq1,
            &all,
            None,
        ),
        checkpoint_case(
            2,
            "the first checkpoint before any entry: the editor's chain stands at position 0",
            None,
            &empty,
            &[&first],
            None,
        ),
        checkpoint_case(
            3,
            "the second checkpoint, its set grown by the first and one more entry",
            Some(&seq1),
            &seq2,
            &later,
            None,
        ),
        checkpoint_case(
            4,
            "replaces_prefix 0x01 waits for 4B",
            None,
            &replacing,
            &all,
            Some(ErrorCode::LogKindNotAccepted),
        ),
        checkpoint_case(
            5,
            "the signed state hash is not the computed one",
            None,
            &wrong_state,
            &all,
            Some(ErrorCode::CheckpointMismatch),
        ),
        checkpoint_case(
            6,
            "the frontier leaves out an open segment",
            None,
            &partial,
            &all,
            Some(ErrorCode::CheckpointMismatch),
        ),
        checkpoint_case(
            7,
            "the state is longer than 16 MiB",
            None,
            &too_large,
            &all,
            Some(ErrorCode::CheckpointStateTooLarge),
        ),
        checkpoint_case(
            8,
            "an editor signs a checkpoint",
            None,
            &by_editor,
            &all,
            Some(ErrorCode::LogAuthorNotPermitted),
        ),
        checkpoint_case(
            9,
            "a chain behind the checkpoint before",
            Some(&seq1),
            &regressed,
            &later,
            Some(ErrorCode::CheckpointRegressed),
        ),
        checkpoint_case(
            10,
            "an entry of another key epoch under the frontier is in the set but not in the state",
            Some(&seq1),
            &filtered,
            &with_stray,
            None,
        ),
        checkpoint_case(
            11,
            "an entry below the frontier is not known: wait, never a shorter set",
            None,
            &seq1,
            &[&first, &two],
            Some(ErrorCode::LogReferenceUnknown),
        ),
    ]
}
