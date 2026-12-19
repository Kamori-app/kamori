use uuid::Uuid;

use super::*;
use crate::v2::identity::DeviceCertificate;
use crate::v2::log::manifest::{DeviceSlot, Member, Role, Source, SourceKind};
use crate::v2::log::testkit::{Draft, LogBuilder, Signed, Signer};

const SPACE: Uuid = Uuid::from_u128(1);
const STREAM: Uuid = Uuid::from_u128(0x50);

struct Certs(Vec<DeviceCertificate>);

impl CertificateLookup for Certs {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.iter().find(|c| c.hash() == *hash)
    }
}

fn member(account: [u8; 32], role: Role, signer: &Signer) -> Member {
    Member {
        account_identity_hash: account,
        identity_generation: 1,
        sources: vec![Source {
            kind: SourceKind::Direct,
            role,
            category_space_id: None,
        }],
        devices: vec![DeviceSlot {
            device_id: signer.device_id(),
            chain_segment: 1,
            device_certificate_hash: signer.certificate_hash,
        }],
    }
}

struct World {
    o: Signer,
    m: Signer,
    r: Signer,
    log: LogBuilder,
    certs: Certs,
    genesis: Signed,
}

fn world() -> World {
    let o = Signer::new(1, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
    let m = Signer::new(2, [0xB2; 32], Uuid::from_u128(0x20), &["pim"]);
    let r = Signer::new(4, [0xC3; 32], Uuid::from_u128(0x30), &["pim"]);
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        module_id: "pim".into(),
        members: vec![
            member([0xA1; 32], Role::Owner, &o),
            member([0xB2; 32], Role::Editor, &m),
            member([0xC3; 32], Role::Reader, &r),
        ],
        closed_chains: vec![],
    };
    let mut log = LogBuilder::new(SPACE, 1);
    let genesis = log.append(
        &o,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        ),
    );
    let certs = Certs(vec![
        o.certificate.clone(),
        m.certificate.clone(),
        r.certificate.clone(),
    ]);
    World {
        o,
        m,
        r,
        log,
        certs,
        genesis,
    }
}

fn view() -> SpaceView {
    SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None)
}

fn give(v: &mut SpaceView, w: &World, s: &Signed) {
    v.ingest(&s.body, &s.signature, &w.certs).unwrap();
}

#[test]
fn an_entry_waits_for_its_manifest_then_applies() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view();
    give(&mut v, &w, &op);
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Waiting));
    give(&mut v, &w, &w.genesis.clone());
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
}

#[test]
fn a_reader_entry_is_rejected_and_so_is_its_chain() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.r, 1, Draft::ordinary(mh, STREAM, vec![]));
    let second = w.log.append(&w.r, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view();
    for s in [&second, &w.genesis.clone(), &first] {
        give(&mut v, &w, s);
    }
    let refused = Some(EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted));
    assert_eq!(v.outcome(&first.entry_ref), refused);
    assert_eq!(v.outcome(&second.entry_ref), refused);
}

#[test]
fn what_still_waits_at_the_servers_head_is_withheld() {
    let mut w = world();
    let op = w
        .log
        .append(&w.m, 1, Draft::ordinary([0x99; 32], STREAM, vec![]));
    let mut v = view();
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &op);
    assert_eq!(v.health(), SpaceHealth::Ok);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
    let _ = &w.o;
}

#[test]
fn an_entry_under_another_devices_certificate_is_refused_alone() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let real = w.log.sign(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    // The same place of `m`'s chain, signed by `r` under its own certificate.
    let mut forged = real.entry.clone();
    forged.op_id = Uuid::from_u128(0x999);
    forged.device_certificate_hash = w.r.certificate_hash;
    let body = forged.encode().unwrap();
    let signature = crate::v2::log::testkit::sign_body(&w.r.key, &body);
    let forged_ref = forged.entry_ref(entry::entry_hash(&body));
    let mut v = view();
    give(&mut v, &w, &w.genesis.clone());
    v.ingest(&body, &signature, &w.certs).unwrap();
    give(&mut v, &w, &real);
    assert_eq!(
        v.outcome(&forged_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted))
    );
    assert_eq!(v.outcome(&real.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
}

#[test]
fn a_checkpoint_is_not_applied_before_it_is_checked() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let section = crate::v2::log::checkpoint::CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, 1),
        frontier: vec![w.log.head(&ChainId {
            device_id: w.o.device_id(),
            chain_segment: 1,
        })],
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: 30,
        state_sha256: [0x5A; 32],
    };
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let mut v = view();
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &point);
    assert_ne!(v.outcome(&point.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn pins_never_fall_below_the_earlier_ones() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let second = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let pins = Pins {
        log_generation: 1,
        generation_close: None,
        chain_heads: vec![second.entry_ref],
        manifest: Some((1, mh)),
        checkpoint: None,
    };
    let mut v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, Some(pins));
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &first);
    let now = v.pins();
    assert!(now.chain_heads.contains(&second.entry_ref));
    assert!(!now.chain_heads.contains(&first.entry_ref));
}

#[test]
fn a_manifest_after_an_unchecked_checkpoint_still_applies() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let section = crate::v2::log::checkpoint::CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, 1),
        frontier: vec![w.log.head(&ChainId {
            device_id: w.o.device_id(),
            chain_segment: 1,
        })],
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: 30,
        state_sha256: [0x5A; 32],
    };
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let Section::Manifest(mut next) = w.genesis.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    let mut draft = Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next));
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let second = w.log.append(&w.o, 1, draft);
    let mut v = view();
    for s in [&w.genesis.clone(), &point, &second] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&second.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn pins_hold_the_last_good_heads_through_an_error() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.sign(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let rival = {
        let mut d = Draft::ordinary(mh, STREAM, vec![]);
        d.op_id = Some(Uuid::from_u128(0x998));
        w.log.sign(&w.m, 1, d)
    };
    let mut v = view();
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &op);
    give(&mut v, &w, &rival);
    assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    assert!(v.pins().chain_heads.contains(&op.entry_ref));
}
