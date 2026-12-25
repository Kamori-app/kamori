use uuid::Uuid;

use super::*;
use crate::v2::identity::DeviceCertificate;
use crate::v2::log::checkpoint::REPLACES_PREFIX_NONE;
use crate::v2::log::manifest::{DeviceSlot, Member, Role, Source, SourceKind};
use crate::v2::log::state::order_stream;
use crate::v2::log::testkit::{Draft, LogBuilder, Signed, Signer, epoch_commitment, set_epoch};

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
    /// A second owner, whose chain comes after `m`'s.
    p: Signer,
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
    let p = Signer::new(5, [0xD4; 32], Uuid::from_u128(0x40), &["pim"]);
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![
            member([0xA1; 32], Role::Owner, &o),
            member([0xB2; 32], Role::Editor, &m),
            member([0xC3; 32], Role::Reader, &r),
            member([0xD4; 32], Role::Owner, &p),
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
        p.certificate.clone(),
    ]);
    World {
        o,
        p,
        m,
        r,
        log,
        certs,
        genesis,
    }
}

/// The pins of the device that signed the world's genesis: the trusted
/// genesis and nothing else.
fn trusting(w: &World) -> Pins {
    let g = &w.genesis;
    Pins::created(
        Profile::Cloud,
        &g.entry,
        g.entry_ref.entry_hash,
        &[0xA1; 32],
    )
    .unwrap()
}

/// The pins of an earlier session that read up to `heads`.
fn earlier(w: &World, heads: Vec<EntryRef>) -> Pins {
    let mut pins = trusting(w);
    let mut heads = heads;
    heads.sort_by_key(|r| r.chain);
    pins.chain_heads = heads;
    pins
}

/// The device `own` of the world, with its account.
fn me(w: &World, own: Option<Uuid>) -> Option<OwnIdentity> {
    let own = own?;
    let signer = [&w.o, &w.p, &w.m, &w.r]
        .into_iter()
        .find(|s| s.device_id() == own)?;
    Some(OwnIdentity {
        device_id: own,
        account_identity_hash: signer.certificate.account_identity_hash,
    })
}

/// A view of the world's space; without `pins`, those of the genesis.
fn sv(w: &World, profile: Profile, own: Option<Uuid>, pins: Option<Pins>) -> SpaceView {
    let pins = pins.unwrap_or_else(|| trusting(w));
    SpaceView::new(profile, SPACE, 1, [0; 32], None, me(w, own), Some(pins)).unwrap()
}

fn view(w: &World) -> SpaceView {
    sv(w, Profile::Cloud, None, None)
}

/// The pins `v` leaves when its read ends here.
fn end(v: &mut SpaceView) -> Option<Pins> {
    v.reached_server_head();
    v.pins()
}

fn give(v: &mut SpaceView, w: &World, s: &Signed) {
    v.ingest(&s.body, &s.signature, &w.certs).unwrap();
}

#[test]
fn an_entry_waits_for_its_manifest_then_applies() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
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
    let mut v = view(&w);
    for s in [&second, &w.genesis.clone(), &first] {
        give(&mut v, &w, s);
    }
    let refused = Some(EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted));
    assert_eq!(v.outcome(&first.entry_ref), refused);
    assert_eq!(v.outcome(&second.entry_ref), refused);
    // An author's refusal is final: another signature does not reopen it.
    v.ingest(
        &first.body,
        &[7; crate::v2::sig::SIGNATURE_ED25519_LEN],
        &w.certs,
    )
    .unwrap();
    assert_eq!(v.outcome(&first.entry_ref), refused);
    assert_eq!(v.outcome(&second.entry_ref), refused);
}

#[test]
fn what_still_waits_at_the_servers_head_is_withheld() {
    let mut w = world();
    let op = w
        .log
        .append(&w.m, 1, Draft::ordinary([0x99; 32], STREAM, vec![]));
    let mut v = view(&w);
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
    let mut v = view(&w);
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
fn an_entry_of_another_space_or_generation_is_a_chain_mismatch() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let real = w.log.sign(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut other_space = real.entry.clone();
    other_space.space_id = Uuid::from_u128(2);
    let mut other_generation = real.entry.clone();
    other_generation.log_generation = 2;
    for entry in [other_space, other_generation] {
        let body = entry.encode().unwrap();
        let signature = crate::v2::log::testkit::sign_body(&w.m.key, &body);
        let entry_ref = entry.entry_ref(entry::entry_hash(&body));
        let mut v = view(&w);
        give(&mut v, &w, &w.genesis.clone());
        v.ingest(&body, &signature, &w.certs).unwrap();
        assert_eq!(
            v.outcome(&entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogChainMismatch))
        );
        assert_eq!(
            v.health(),
            SpaceHealth::IntegrityError(ErrorCode::LogChainMismatch)
        );
    }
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
    let mut v = view(&w);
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
    let pins = earlier(&w, vec![second.entry_ref]);
    let mut v = sv(&w, Profile::Cloud, None, Some(pins));
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &first);
    let now = v.pins().unwrap();
    assert!(now.chain_heads.contains(&second.entry_ref));
    assert!(!now.chain_heads.contains(&first.entry_ref));
}

#[test]
fn a_manifest_after_a_checkpoint_applies() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let section = first_point(&w);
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
    let mut v = view(&w);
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
    let mut v = view(&w);
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &op);
    v.reached_server_head();
    let pins = v.pins().unwrap();
    assert!(pins.chain_heads.contains(&op.entry_ref));
    give(&mut v, &w, &rival);
    v.reached_server_head();
    assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    assert_eq!(v.pins(), Some(pins));
}

fn closing_m(w: &mut World, at: &Signed) -> Signed {
    closing_m_by(w, at, false)
}

fn closing_m_by(w: &mut World, at: &Signed, by_p: bool) -> Signed {
    let mh = w.genesis.entry_ref.entry_hash;
    let Section::Manifest(mut next) = w.genesis.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    next.members[1].devices[0].chain_segment = 2;
    next.closed_chains = vec![crate::v2::log::manifest::Closed {
        chain: at.entry_ref.chain,
        position: at.entry_ref.position,
        entry_hash: at.entry_ref.entry_hash,
        fork: None,
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next));
    if by_p {
        w.log.append(&w.p, 1, draft)
    } else {
        w.log.append(&w.o, 1, draft)
    }
}

#[test]
fn an_unknown_control_kind_stays_stopped_at_the_servers_head() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let unknown = w.log.append(
        &w.o,
        1,
        Draft::control(0x83, mh, Section::UnknownControl(vec![])),
    );
    let after = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &unknown, &after] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
}

#[test]
fn an_operation_resent_in_the_new_segment_applies_whatever_the_ids() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut d = Draft::ordinary(mh, STREAM, vec![]);
    d.op_id = Some(Uuid::from_u128(0x777));
    let cut = w.log.append(&w.m, 1, d);
    let m2 = closing_m_by(&mut w, &first, true);
    let mh2 = m2.entry_ref.entry_hash;
    let mut d = Draft::ordinary(mh2, STREAM, vec![]);
    d.op_id = Some(Uuid::from_u128(0x777));
    let resent = w.log.append(&w.m, 2, d);
    let next = w.log.append(&w.m, 2, Draft::ordinary(mh2, STREAM, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &first, &cut, &m2, &resent, &next] {
        give(&mut v, &w, s);
    }
    assert_eq!(
        v.outcome(&cut.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert_eq!(v.outcome(&resent.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&next.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn a_stopped_space_lets_nothing_new_act() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let second = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let lost = w
        .log
        .append(&w.r, 1, Draft::ordinary([0x99; 32], STREAM, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &first, &second, &lost] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
    let _ = v.take_changes();
    let m2 = closing_m(&mut w, &first);
    give(&mut v, &w, &m2);
    assert_eq!(v.outcome(&second.entry_ref), Some(EntryOutcome::Applied));
    assert!(v.take_changes().rolled_back.is_empty());
    assert_eq!(end(&mut v).unwrap().manifests, vec![(1, mh)]);
}

#[test]
fn an_unknown_control_kind_past_a_cut_is_after_the_cut() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let unknown = w.log.append(
        &w.m,
        1,
        Draft::control(0x87, mh, Section::UnknownControl(vec![])),
    );
    let m2 = closing_m(&mut w, &first);
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &first, &unknown, &m2] {
        give(&mut v, &w, s);
    }
    assert_eq!(
        v.outcome(&unknown.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert_eq!(v.health(), SpaceHealth::Ok);
}

#[test]
fn a_good_signature_is_not_lost_to_a_bad_copy() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    let none = Certs(vec![]);
    v.ingest(&op.body, &op.signature, &none).unwrap();
    v.ingest(&op.body, &[0u8; 8], &none).unwrap();
    give(&mut v, &w, &w.genesis.clone());
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn an_entry_of_another_space_is_rejected() {
    let mut w = world();
    let mut other = LogBuilder::new(Uuid::from_u128(2), 1);
    let mh = w.genesis.entry_ref.entry_hash;
    let foreign = other.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    give(&mut v, &w, &w.genesis.clone());
    give(&mut v, &w, &foreign);
    assert!(matches!(
        v.outcome(&foreign.entry_ref),
        Some(EntryOutcome::Rejected(_))
    ));
    let _ = &mut w;
}

#[test]
fn nothing_applies_after_a_generation_close_in_its_chain() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let close = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose),
    );
    let after = w.log.append(&w.o, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &close, &after] {
        give(&mut v, &w, s);
    }
    assert_ne!(v.outcome(&after.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn a_checkpoint_does_not_roll_back_what_follows_when_the_space_stops() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let section = first_point(&w);
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let op = w.log.append(&w.o, 1, Draft::ordinary(mh, STREAM, vec![]));
    let lost = w
        .log
        .append(&w.r, 1, Draft::ordinary([0x99; 32], STREAM, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &point, &op, &lost] {
        give(&mut v, &w, s);
    }
    let _ = v.take_changes();
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
    assert!(v.take_changes().rolled_back.is_empty());
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
}

/// `false`: the pins are those of before, and the read is not to be kept. The
/// read after it, whole again, is.
#[test]
fn the_view_says_whether_a_read_was_pinned() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, opd(mh, 0xF01, vec![]));
    let read = |pins: Option<Pins>, list: &[&Signed]| {
        let mut v = sv(&w, Profile::Cloud, None, pins);
        list.iter().for_each(|s| give(&mut v, &w, s));
        v
    };
    let mut v = read(None, &[&g, &op]);
    assert!(v.reached_server_head());
    let pins = v.pins().unwrap();
    assert!(pins.chain_heads.contains(&op.entry_ref));
    // A read that brings nothing new.
    assert!(v.reached_server_head());
    assert_eq!(v.pins().as_ref(), Some(&pins));

    // A fork, and a gap that is filled later.
    let mut log = w.log.clone();
    let gap = log.append(&w.p, 1, opd(mh, 0xF02, vec![]));
    let past = log.append(&w.p, 1, opd(mh, 0xF03, vec![]));
    let rival = w.log.clone().append(&w.p, 1, opd(mh, 0xF04, vec![]));
    give(&mut v, &w, &past);
    assert!(!v.reached_server_head());
    assert_eq!(v.health(), SpaceHealth::Withheld);
    assert_eq!(v.pins().as_ref(), Some(&pins));
    // The first head of a view, with nothing told before it.
    let mut first = read(None, &[&g, &op, &past]);
    assert!(!first.reached_server_head());
    assert_eq!(first.health(), SpaceHealth::Withheld);
    assert_eq!(first.pins(), Some(trusting(&w)));
    give(&mut v, &w, &gap);
    assert!(v.reached_server_head());
    let healed = v.pins().unwrap();
    assert!(healed.chain_heads.contains(&past.entry_ref));
    give(&mut v, &w, &rival);
    assert!(!v.reached_server_head());
    assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    assert_eq!(v.pins(), Some(healed));

    // A revocation, read in a space that stops until an update.
    let revocation = next_manifest(&w, &g, |m| {
        closes(m, w.log.head(&chain_of(&w.r)));
        m.members.retain(|m| m.account_identity_hash != [0xC3; 32]);
    });
    let revocation = w.log.clone().append(&w.o, 1, revocation);
    let revoked = (2, revocation.entry_ref.entry_hash);
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = w.log.clone().append(&w.p, 1, unknown);
    let pinned = [None, Some(pins.clone())].map(|before| {
        let mut v = read(before, &[&g, &op, &unknown, &revocation]);
        assert!(v.reached_server_head());
        assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
        v.pins().unwrap()
    });
    assert!(pinned.iter().all(|p| p.manifests.contains(&revoked)));

    // The next session without the manifest it pinned, stopped or not.
    let [_, pins] = pinned;
    for list in [&[&g, &op][..], &[&g, &op, &unknown]] {
        let mut v = read(Some(pins.clone()), list);
        assert!(!v.reached_server_head());
        assert_eq!(v.pins().as_ref(), Some(&pins));
    }
}

/// The stop is in the pinned line itself: a manifest that a newer version of the
/// app pinned is here, and this one cannot tell what it holds.
#[test]
fn a_stop_at_the_pinned_manifest_pins_no_read() {
    let mut w = world();
    let g = w.genesis.clone();
    let newer = next_manifest(&w, &g, |_| {});
    let newer = tagged(&mut w.log, &w.o, newer, 0x8007);
    let mut pins = trusting(&w);
    pins.manifests.push((2, newer.entry_ref.entry_hash));
    let mut v = sv(&w, Profile::Cloud, None, Some(pins.clone()));
    give(&mut v, &w, &g);
    give(&mut v, &w, &newer);
    assert!(!v.reached_server_head());
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(v.pins(), Some(pins));
}

/// Without a trusted genesis there are no pins to keep.
#[test]
fn a_view_without_trust_pins_no_read() {
    let w = world();
    let mut v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None).unwrap();
    give(&mut v, &w, &w.genesis);
    assert!(!v.reached_server_head());
    assert_eq!(v.pins(), None);
}

#[test]
fn a_gap_behind_a_stop_is_still_withheld() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let unknown = w.log.append(
        &w.o,
        1,
        Draft::control(0x83, mh, Section::UnknownControl(vec![])),
    );
    let _missing = w.log.append(&w.o, 1, Draft::ordinary(mh, STREAM, vec![]));
    let beyond = w.log.append(&w.o, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &unknown, &beyond] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
}

#[test]
fn signatures_kept_for_an_entry_are_bounded() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    let none = Certs(vec![]);
    for n in 0..100u8 {
        v.ingest(&op.body, &[n; 8], &none).unwrap();
    }
    v.ingest(&op.body, &op.signature, &none).unwrap();
    let i = v.by_body.get(&op.entry_ref.entry_hash).unwrap();
    assert!(v.items[i].signatures.len() <= MAX_SIGNATURES);
    give(&mut v, &w, &w.genesis.clone());
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
}

/// `draft` with `tag` in its `ext`, appended to `signer`'s chain.
fn tagged(log: &mut LogBuilder, signer: &Signer, mut draft: Draft, tag: u16) -> Signed {
    draft.ext.set(tag, vec![1]);
    log.append(signer, 1, draft)
}

#[test]
fn a_noncritical_ext_tag_changes_nothing() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = tagged(&mut w.log, &w.m, opd(mh, 0x901, vec![]), 0x0007);
    let second = w.log.append(&w.m, 1, opd(mh, 0x902, vec![]));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &first, &second] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&first.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&second.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.health(), SpaceHealth::Ok);
}

#[test]
fn an_ordinary_entry_that_needs_a_newer_version_is_kept_and_the_chain_goes_on() {
    // An unknown critical `ext` tag, then an unknown suite.
    for suite in [false, true] {
        let mut w = world();
        let mh = w.genesis.entry_ref.entry_hash;
        let mut d = opd(mh, 0x901, vec![]);
        if suite {
            let Section::Ordinary(section) = &mut d.section else {
                unreachable!()
            };
            section.aead_suite = 0x02;
        } else {
            d.ext.set(0x8007, vec![1]);
        }
        let newer = w.log.append(&w.m, 1, d);
        assert!(newer.entry.needs_newer_version());
        let next = w.log.append(&w.m, 1, opd(mh, 0x902, vec![]));
        let mut v = view(&w);
        for s in [&w.genesis.clone(), &newer, &next] {
            give(&mut v, &w, s);
        }
        assert_eq!(v.outcome(&newer.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.outcome(&next.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.health(), SpaceHealth::Ok);
        let applied = [&newer, &next].map(|s| (s.entry_ref, &s.entry));
        let order = order_stream(&applied, None);
        assert_eq!(order.placed, vec![next.entry_ref]);
        assert!(order.blocked.is_empty());
    }
}

#[test]
fn a_control_entry_with_an_unknown_critical_tag_stops_the_space() {
    let mut w = world();
    let genesis = w.genesis.clone();
    let mh = genesis.entry_ref.entry_hash;
    let draft = next_manifest(&w, &genesis, |_| {});
    let manifest = tagged(&mut w.log, &w.o, draft, 0x8007);
    let after = w.log.append(&w.m, 1, opd(mh, 0x902, vec![]));
    let mut v = view(&w);
    for s in [&genesis, &manifest, &after] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.outcome(&manifest.entry_ref), Some(EntryOutcome::Waiting));
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
}

#[test]
fn signatures_pushed_out_leave_the_entry_waiting() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let mut v = view(&w);
    let none = Certs(vec![]);
    v.ingest(&op.body, &op.signature, &none).unwrap();
    for n in 0..8u8 {
        v.ingest(&op.body, &[n; crate::v2::sig::SIGNATURE_HYBRID_LEN], &none)
            .unwrap();
    }
    give(&mut v, &w, &w.genesis.clone());
    v.ingest(&w.genesis.body, &w.genesis.signature, &w.certs)
        .unwrap();
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Waiting));
    give(&mut v, &w, &op);
    assert_eq!(v.outcome(&op.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn two_self_closing_manifests_at_one_place_are_a_fork() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, Draft::ordinary(mh, STREAM, vec![]));
    let Section::Manifest(mut next) = w.genesis.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    next.members[1].devices.clear();
    next.closed_chains = vec![crate::v2::log::manifest::Closed {
        chain: first.entry_ref.chain,
        position: 1,
        entry_hash: first.entry_ref.entry_hash,
        fork: None,
    }];
    let mut a = Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next.clone()));
    a.op_id = Some(Uuid::from_u128(0xA00));
    let mut b = Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next));
    b.op_id = Some(Uuid::from_u128(0xB00));
    let a = w.log.sign(&w.m, 1, a);
    let b = w.log.sign(&w.m, 1, b);
    for order in [[&a, &b], [&b, &a]] {
        let mut v = view(&w);
        for s in [&w.genesis.clone(), &first, order[0], order[1]] {
            give(&mut v, &w, s);
        }
        assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
    }
}

#[test]
fn a_fork_whose_first_entry_waits_is_still_closed() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    // The first entry at `m`'s position 1 names a manifest nobody gave.
    let mut d = Draft::ordinary([0x77; 32], STREAM, vec![]);
    d.op_id = Some(Uuid::from_u128(0xC01));
    let a = w.log.sign(&w.m, 1, d);
    let mut d = Draft::ordinary(mh, STREAM, vec![]);
    d.op_id = Some(Uuid::from_u128(0xC02));
    let b = w.log.sign(&w.m, 1, d);
    let (x, y) = if a.entry_ref.entry_hash < b.entry_ref.entry_hash {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let Section::Manifest(mut next) = w.genesis.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    next.members[1].devices[0].chain_segment = 2;
    next.closed_chains = vec![crate::v2::log::manifest::Closed {
        chain: a.entry_ref.chain,
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &a.entry_ref.chain),
        fork: Some(crate::v2::log::manifest::ForkProof {
            fork_position: 1,
            hash_a: x.entry_ref.entry_hash,
            hash_b: y.entry_ref.entry_hash,
        }),
    }];
    let close = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next)),
    );
    for order in [[&a, &b], [&b, &a]] {
        let mut v = view(&w);
        for s in [&w.genesis.clone(), order[0], order[1], &close] {
            give(&mut v, &w, s);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(
            v.outcome(&a.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
        );
    }
}

use crate::v2::log::manifest::{Closed, ForkProof};

fn next_manifest(w: &World, prev: &Signed, edit: impl FnOnce(&mut ManifestSection)) -> Draft {
    let Section::Manifest(before) = &prev.entry.section else {
        unreachable!()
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
fn opd(mh: [u8; 32], op: u128, parents: Vec<OpRef>) -> Draft {
    let mut d = Draft::ordinary(mh, STREAM, parents);
    d.op_id = Some(Uuid::from_u128(op));
    d
}
fn opref(s: &Signer, op: u128) -> OpRef {
    OpRef {
        device_id: s.device_id(),
        op_id: Uuid::from_u128(op),
    }
}
fn fork_closed(chain: ChainId, position: u64, hash: [u8; 32], a: &Signed, b: &Signed) -> Closed {
    let (x, y) = if a.entry_ref.entry_hash < b.entry_ref.entry_hash {
        (a, b)
    } else {
        (b, a)
    };
    Closed {
        chain,
        position,
        entry_hash: hash,
        fork: Some(ForkProof {
            fork_position: position + 1,
            hash_a: x.entry_ref.entry_hash,
            hash_b: y.entry_ref.entry_hash,
        }),
    }
}
fn mchain(w: &World) -> ChainId {
    ChainId {
        device_id: w.m.device_id(),
        chain_segment: 1,
    }
}

#[test]
fn a_placed_parent_does_not_block_an_entry_that_waits_for_another() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let p1 = w.log.append(&w.o, 1, opd(mh, 0xA01, vec![]));
    let child = w.log.append(
        &w.m,
        1,
        opd(mh, 0xA02, vec![opref(&w.o, 0xA01), opref(&w.p, 0xA99)]),
    );
    for profile in [Profile::Cloud, Profile::OwnStore] {
        let mut v = sv(&w, profile, None, None);
        for s in [&w.genesis.clone(), &p1, &child] {
            give(&mut v, &w, s);
        }
        assert_eq!(v.outcome(&child.entry_ref), Some(EntryOutcome::Waiting));
    }
}

#[test]
fn a_parent_that_waits_makes_its_child_wait() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let _gap = w.log.append(&w.p, 1, opd(mh, 0xB00, vec![]));
    let parent = w.log.append(&w.p, 1, opd(mh, 0xB01, vec![]));
    let child = w
        .log
        .append(&w.m, 1, opd(mh, 0xB02, vec![opref(&w.p, 0xB01)]));
    for profile in [Profile::Cloud, Profile::OwnStore] {
        let mut v = sv(&w, profile, None, None);
        for s in [&w.genesis.clone(), &parent, &child] {
            give(&mut v, &w, s);
        }
        assert_eq!(v.outcome(&parent.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(v.outcome(&child.entry_ref), Some(EntryOutcome::Waiting));
    }
}

#[test]
fn a_closure_with_an_unknown_anchor_keeps_what_was_applied() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0x3001, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0x3002, vec![]));
    let m3 = w.log.append(&w.m, 1, opd(mh, 0x3003, vec![]));
    let m4 = w.log.append(&w.m, 1, opd(mh, 0x3004, vec![]));
    let man = closing_m(&mut w, &m4);
    let mut v = view(&w);
    for s in [&g, &m1, &m2] {
        give(&mut v, &w, s);
    }
    let _ = v.take_changes();
    give(&mut v, &w, &man);
    assert_eq!(v.outcome(&m2.entry_ref), Some(EntryOutcome::Applied));
    assert!(v.take_changes().rolled_back.is_empty());
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
    assert_eq!(v.outcome(&m2.entry_ref), Some(EntryOutcome::Applied));
    // The read is not a whole one: the pins move with the rest of it.
    assert_eq!(v.pins(), view(&w).pins());
    for s in [&m3, &m4] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(v.pins().unwrap().chain_heads.contains(&m4.entry_ref));
}

#[test]
fn a_manifest_below_a_closure_with_an_unknown_anchor_waits() {
    let mut w = world();
    let g = w.genesis.clone();
    let m2 = {
        let d = next_manifest(&w, &g, |_| {});
        w.log.append(&w.o, 1, d)
    };
    let o3 = w
        .log
        .append(&w.o, 1, opd(m2.entry_ref.entry_hash, 0xD01, vec![]));
    let ochain = ChainId {
        device_id: w.o.device_id(),
        chain_segment: 1,
    };
    let m3 = {
        let at = o3.entry_ref;
        let d = next_manifest(&w, &m2, |n| {
            n.members[0].sources[0].role = Role::Editor;
            n.members[0].devices[0].chain_segment = 3;
            n.closed_chains = vec![Closed {
                chain: ochain,
                position: at.position,
                entry_hash: at.entry_hash,
                fork: None,
            }];
        });
        w.log.append(&w.p, 1, d)
    };
    for order in [[&g, &m2, &m3], [&g, &m3, &m2]] {
        // The own store takes one account only; this world has several.
        for (profile, at_head) in [(Profile::Cloud, SpaceHealth::Withheld)] {
            let mut v = sv(&w, profile, None, None);
            for s in order {
                give(&mut v, &w, s);
            }
            assert!(!matches!(v.health(), SpaceHealth::IntegrityError(_)));
            v.reached_server_head();
            assert_eq!(v.health(), at_head);
            give(&mut v, &w, &o3);
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(v.outcome(&m3.entry_ref), Some(EntryOutcome::Applied));
        }
    }
}

#[test]
fn a_pin_on_either_entry_of_a_closed_fork_holds() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let a = w.log.sign(&w.m, 1, opd(mh, 0x1002, vec![]));
    let b = w.log.sign(&w.m, 1, opd(mh, 0x1003, vec![]));
    let chain = mchain(&w);
    let start = entry::chain_genesis(&SPACE, 1, &chain);
    let d = next_manifest(&w, &g, |n| {
        n.members[1].devices[0].chain_segment = 2;
        n.closed_chains = vec![fork_closed(chain, 0, start, &a, &b)];
    });
    let m2 = w.log.append(&w.o, 1, d);
    for order in [[&g, &a, &b, &m2], [&g, &b, &a, &m2]] {
        for profile in [Profile::Cloud] {
            let pins = earlier(&w, vec![a.entry_ref]);
            let mut v = sv(&w, profile, None, Some(pins));
            for s in order {
                give(&mut v, &w, s);
            }
            assert_eq!(v.health(), SpaceHealth::Ok);
            assert_eq!(
                v.outcome(&a.entry_ref),
                Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
            );
        }
    }
}

#[test]
fn only_the_own_certificate_goes_back_to_the_queue() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let a = w.log.sign(&w.m, 1, opd(mh, 0x4002, vec![]));
    let b = w.log.sign(&w.m, 1, opd(mh, 0x4003, vec![]));
    w.log.advance(&a.entry_ref);
    // Another account's certificate under `m`'s device id.
    let x = Signer::new(9, [0xEE; 32], w.m.device_id(), &["pim"]);
    w.certs.0.push(x.certificate.clone());
    let forged = w.log.append(&x, 1, opd(mh, 0x4999, vec![]));
    let chain = mchain(&w);
    let start = entry::chain_genesis(&SPACE, 1, &chain);
    let d = next_manifest(&w, &g, |n| {
        n.members[1].devices[0].chain_segment = 2;
        n.closed_chains = vec![fork_closed(chain, 0, start, &a, &b)];
    });
    let m2 = w.log.append(&w.o, 1, d);
    let mut v = sv(&w, Profile::Cloud, Some(w.m.device_id()), None);
    for s in [&g, &a, &forged] {
        give(&mut v, &w, s);
    }
    v.ingest_evidence(&b.body, &b.signature, &w.certs).unwrap();
    give(&mut v, &w, &m2);
    assert_eq!(v.outcome(&a.entry_ref), Some(EntryOutcome::ReturnedToQueue));
    assert!(matches!(
        v.outcome(&forged.entry_ref),
        Some(EntryOutcome::Rejected(_))
    ));
}

#[test]
fn only_ancestors_of_a_pinned_head_pass_an_unknown_anchor() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let mut other = w.log.clone();
    let _m1 = w.log.append(&w.m, 1, opd(mh, 0x6001, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0x6002, vec![]));
    let _m3 = w.log.append(&w.m, 1, opd(mh, 0x6003, vec![]));
    let m4 = w.log.append(&w.m, 1, opd(mh, 0x6004, vec![]));
    let man = closing_m(&mut w, &m4);
    // Not an ancestor of the pinned head, at a position below it.
    let forged = other.append(&w.m, 1, opd(mh, 0x6999, vec![]));
    let pins = earlier(&w, vec![g.entry_ref, m2.entry_ref]);
    let mut v = sv(&w, Profile::Cloud, None, Some(pins));
    for s in [&g, &forged, &man] {
        give(&mut v, &w, s);
    }
    assert_ne!(v.outcome(&forged.entry_ref), Some(EntryOutcome::Applied));
}

/// The first checkpoint over the genesis heads, with nothing but the
/// genesis manifest in its set.
fn first_point(w: &World) -> crate::v2::log::checkpoint::CheckpointSection {
    let state = crate::v2::log::state::compute_state(&[], None)
        .encode()
        .expect("a state");
    let mut frontier: Vec<EntryRef> = [&w.o, &w.p, &w.m, &w.r]
        .iter()
        .map(|s| {
            w.log.head(&ChainId {
                device_id: s.device_id(),
                chain_segment: 1,
            })
        })
        .collect();
    frontier.sort_by_key(|r| r.chain.device_id);
    crate::v2::log::checkpoint::CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, 1),
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: crate::v2::kdf::sha256(&state),
    }
}

use crate::v2::log::checkpoint::CheckpointSection as CpS;
fn chain_of(s: &Signer) -> ChainId {
    ChainId {
        device_id: s.device_id(),
        chain_segment: 1,
    }
}
/// The place before the first entry of segment 1 of `signer`.
fn start_of(signer: &Signer) -> EntryRef {
    let chain = chain_of(signer);
    let entry_hash = entry::chain_genesis(&SPACE, 1, &chain);
    EntryRef {
        chain,
        position: 0,
        entry_hash,
    }
}

/// A world with one more owner, whose chain comes last.
fn world_with_q() -> (World, Signer) {
    let mut w = world();
    let q = Signer::new(6, [0xE5; 32], Uuid::from_u128(0x50), &["pim"]);
    let mut section = manifest_section(&w.genesis.entry).unwrap().clone();
    section.members.push(member([0xE5; 32], Role::Owner, &q));
    w.log = LogBuilder::new(SPACE, 1);
    let before = section.prev_manifest_hash;
    let draft = Draft::control(entry::KIND_MANIFEST, before, Section::Manifest(section));
    w.genesis = w.log.append(&w.o, 1, draft);
    w.certs.0.push(q.certificate.clone());
    (w, q)
}

/// Adds to `m` a closure at `at`; the device goes on in its next segment.
fn closes(m: &mut ManifestSection, at: EntryRef) {
    let seq = m.manifest_seq;
    for slot in m.members.iter_mut().flat_map(|member| &mut member.devices) {
        if slot.device_id == at.chain.device_id {
            slot.chain_segment = seq;
        }
    }
    m.closed_chains.push(Closed {
        chain: at.chain,
        position: at.position,
        entry_hash: at.entry_hash,
        fork: None,
    });
    m.closed_chains.sort_by_key(|c| c.chain);
}

fn point_over(w: &World, seq: u64, prev: Option<[u8; 32]>, admitted: &[&Signed]) -> CpS {
    let list: Vec<(EntryRef, &LogEntry)> =
        admitted.iter().map(|s| (s.entry_ref, &s.entry)).collect();
    let state = crate::v2::log::state::compute_state(&list, None)
        .encode()
        .expect("a state");
    let mut frontier: Vec<EntryRef> = [&w.o, &w.p, &w.m, &w.r]
        .iter()
        .map(|s| w.log.head(&chain_of(s)))
        .collect();
    frontier.sort_by_key(|r| r.chain.device_id);
    CpS {
        checkpoint_seq: seq,
        prev_checkpoint_hash: prev
            .unwrap_or(crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, 1)),
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: crate::v2::kdf::sha256(&state),
    }
}
#[cfg(feature = "log-server")]
use crate::v2::log::server::ServerSpace;
#[cfg(feature = "log-server")]
use crate::v2::log::testkit::{carried, packages_of};

/// `server`'s answer to `s`, sent with a package for each recipient of the
/// epoch it opens.
#[cfg(feature = "log-server")]
fn send_to(server: &mut ServerSpace, certs: &Certs, s: &Signed) -> Result<EntryRef, ErrorCode> {
    let packages = packages_of(s, 0);
    let one = [(&s.body[..], &s.signature[..])];
    let got = server.append(&one, &[], &carried(&packages), certs, &|_| Some(64));
    got.answers[0]
}

#[test]
fn an_entry_without_checkpoint_ref_after_one_named_is_regressed() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let cp = w.log.append(
        &w.o,
        1,
        Draft::control(
            entry::KIND_CHECKPOINT,
            mh,
            Section::Checkpoint(first_point(&w)),
        ),
    );
    let mut d1 = opd(mh, 0x7001, vec![]);
    d1.checkpoint_ref = Some(cp.entry_ref.entry_hash);
    let m1 = w.log.append(&w.m, 1, d1);
    let m2 = w.log.append(&w.m, 1, opd(mh, 0x7002, vec![]));
    let mut v = view(&w);
    for s in [&g, &cp, &m1, &m2] {
        give(&mut v, &w, s);
    }
    assert_eq!(
        v.outcome(&m2.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogReferenceRegressed))
    );
}

#[test]
fn a_close_that_cuts_a_pinned_entry_is_an_integrity_error() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0x7001, vec![]));
    // The owner sees only m1 and closes the generation there.
    let section = point_over(&w, 1, None, &[&m1]);
    let m2 = w.log.append(&w.m, 1, opd(mh, 0x7002, vec![]));
    let cp = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let mut dc = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    dc.checkpoint_ref = Some(cp.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, dc);
    for own in [None, Some(w.m.device_id())] {
        let pins = earlier(&w, vec![g.entry_ref, m2.entry_ref]);
        let mut v = sv(&w, Profile::Cloud, own, Some(pins.clone()));
        for e in [&g, &m1, &m2, &cp, &close] {
            give(&mut v, &w, e);
        }
        assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
        // Without pins, the own device's entry is enough.
        if own.is_some() {
            let mut v = sv(&w, Profile::Cloud, own, None);
            for e in [&g, &m1, &m2, &cp, &close] {
                give(&mut v, &w, e);
            }
            assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
        }
    }
}

#[test]
fn a_manifest_past_a_close_leaves_the_pins() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0x7001, vec![]));
    let section = point_over(&w, 1, None, &[&m1]);
    let cp = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let mut dc = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    dc.checkpoint_ref = Some(cp.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, dc);
    let Section::Manifest(mut next) = g.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    let man = w.log.append(
        &w.p,
        1,
        Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next)),
    );
    let all = [&g, &m1, &cp, &close, &man];
    let mut v = view(&w);
    for s in &all[..4] {
        give(&mut v, &w, s);
    }
    let pins = end(&mut v).unwrap();
    assert_eq!(pins.manifests, vec![(1, mh)]);
    assert!(pins.generation_close.is_some());
    give(&mut v, &w, &man);
    assert_eq!(end(&mut v), Some(pins.clone()));
    let mut again = sv(&w, Profile::Cloud, None, Some(pins));
    for s in all {
        give(&mut again, &w, s);
    }
    again.reached_server_head();
    assert_eq!(again.health(), v.health());
}

#[test]
fn a_checkpoint_naming_a_manifest_below_the_last_checkpoints_is_refused() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let Section::Manifest(mut next) = g.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    let m2 = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next)),
    );
    let mh2 = m2.entry_ref.entry_hash;
    let s1 = point_over(&w, 1, None, &[]);
    let cp1 = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh2, Section::Checkpoint(s1)),
    );
    let s2 = point_over(&w, 2, Some(cp1.entry_ref.entry_hash), &[]);
    let mut d = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(s2));
    d.checkpoint_ref = Some(cp1.entry_ref.entry_hash);
    let cp2 = w.log.append(&w.p, 1, d);
    let mut v = view(&w);
    for s in [&g, &m2, &cp1, &cp2] {
        give(&mut v, &w, s);
    }
    assert_eq!(v.outcome(&cp1.entry_ref), Some(EntryOutcome::Applied));
    assert_ne!(v.outcome(&cp2.entry_ref), Some(EntryOutcome::Applied));
}

#[cfg(feature = "log-server")]
#[test]
fn an_honest_history_with_checkpoints_and_a_close_does_not_depend_on_order() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.m, 1, opd(mh, 0x7001, vec![]));
    let s1 = point_over(&w, 1, None, &[&a1]);
    let cp1 = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(s1)),
    );
    let mut d = opd(mh, 0x7002, vec![opref(&w.m, 0x7001)]);
    d.checkpoint_ref = Some(cp1.entry_ref.entry_hash);
    let a2 = w.log.append(&w.m, 1, d);
    let s2 = point_over(&w, 2, Some(cp1.entry_ref.entry_hash), &[&a1, &a2]);
    let mut d = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(s2));
    d.checkpoint_ref = Some(cp1.entry_ref.entry_hash);
    let cp2 = w.log.append(&w.p, 1, d);
    let Section::Manifest(mut next) = g.entry.section.clone() else {
        unreachable!()
    };
    next.manifest_seq = 2;
    next.prev_manifest_hash = mh;
    let mut d = Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next));
    d.checkpoint_ref = Some(cp2.entry_ref.entry_hash);
    let m2 = w.log.append(&w.o, 1, d);
    let mh2 = m2.entry_ref.entry_hash;
    let mut d = opd(mh2, 0x7003, vec![opref(&w.m, 0x7002)]);
    d.checkpoint_ref = Some(cp2.entry_ref.entry_hash);
    let a3 = w.log.append(&w.m, 1, d);
    let s3 = point_over(&w, 3, Some(cp2.entry_ref.entry_hash), &[&a1, &a2, &a3]);
    let mut d = Draft::control(entry::KIND_CHECKPOINT, mh2, Section::Checkpoint(s3));
    d.checkpoint_ref = Some(cp2.entry_ref.entry_hash);
    let cp3 = w.log.append(&w.o, 1, d);
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh2, Section::GenerationClose);
    d.checkpoint_ref = Some(cp3.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let all = vec![g, a1, cp1, a2, cp2, m2, a3, cp3, close];
    // the honest server takes it
    let mut s = ServerSpace::genesis(SPACE, 1, [0; 32], None, 1 << 24).unwrap();
    for e in &all[..7] {
        assert_eq!(send_to(&mut s, &w.certs, e), Ok(e.entry_ref));
    }
    let genesis = cloud_genesis_of(&all[0], &all[8], &w.o, 0x7830);
    let r = s.close_generation(
        (&all[7].body[..], &all[7].signature[..]),
        (&all[8].body[..], &all[8].signature[..]),
        (&genesis.body[..], &genesis.signature[..]),
        &carried(&packages_of(&genesis, 0)),
        &w.certs,
        &|_| Some(64),
    );
    assert!(r.is_ok(), "{:?}", r.err());
    let run = |order: &[usize], prefix: usize| {
        let mut v = view(&w);
        for &k in &order[..prefix] {
            give(&mut v, &w, &all[k]);
        }
        let mid: Vec<_> = (0..all.len())
            .map(|k| v.outcome(&all[k].entry_ref))
            .collect();
        let mid_h = v.health();
        for &k in &order[prefix..] {
            give(&mut v, &w, &all[k]);
        }
        v.reached_server_head();
        let out: Vec<_> = all.iter().map(|e| v.outcome(&e.entry_ref)).collect();
        (v.health(), out, v.pins(), v.checkpoint_states(), mid_h, mid)
    };
    let base: Vec<usize> = (0..all.len()).collect();
    let want = run(&base, all.len());
    eprintln!("D base: {:?} {:?}", want.0, want.1);
    assert_eq!(want.0, SpaceHealth::Ok);
    let mut seed = 0x9E3779B97F4A7C15u64;
    let mut bad = 0;
    let mut midbad = 0;
    for round in 0..400 {
        let mut order = base.clone();
        for i in (1..order.len()).rev() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            order.swap(i, (seed >> 33) as usize % (i + 1));
        }
        let got = run(&order, round % (all.len() + 1));
        if (got.0, &got.1, &got.2) != (want.0, &want.1, &want.2) || {
            let mut a = got.3.clone();
            a.sort();
            let mut b = want.3.clone();
            b.sort();
            a != b
        } {
            bad += 1;
            if bad < 4 {
                eprintln!("D differs: order {order:?}: {:?} {:?}", got.0, got.1);
            }
        }
        if !matches!(got.4, SpaceHealth::Ok) {
            midbad += 1;
            if midbad < 4 {
                eprintln!(
                    "D mid health {:?} order {order:?} prefix {} {:?}",
                    got.4,
                    round % (all.len() + 1),
                    got.5
                );
            }
        }
    }
    assert_eq!((bad, midbad), (0, 0));
}
mod alarm;
mod anchor;
mod batch;
mod batch_random;
mod close;
mod copies;
mod deceived;
mod draft;
mod epochs;
#[cfg(feature = "log-server")]
mod gone;
mod grants;
#[cfg(feature = "log-server")]
mod honest;
mod kept;
mod lapse;
mod leaving;
mod next;
mod own;
mod place;
mod rest;
#[cfg(feature = "log-server")]
mod restarts;
mod returned;
mod review;
mod rival;
mod seal;
mod stop;
mod unseen;
mod withheld;

#[test]
fn a_closure_with_an_unknown_anchor_before_the_pinned_heads_are_back_keeps_what_was_applied() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let p1 = w.log.append(&w.p, 1, opd(mh, 0x3100, vec![]));
    let m1 = w.log.append(&w.m, 1, opd(mh, 0x3001, vec![]));
    let m2 = w.log.append(&w.m, 1, opd(mh, 0x3002, vec![]));
    let _m3 = w.log.append(&w.m, 1, opd(mh, 0x3003, vec![]));
    let m4 = w.log.append(&w.m, 1, opd(mh, 0x3004, vec![]));
    let man = closing_m(&mut w, &m4);
    let mut first = view(&w);
    for s in [&g, &m1, &p1] {
        give(&mut first, &w, s);
    }
    first.reached_server_head();
    let pins = first.pins().unwrap();
    for order in [[&g, &m1, &p1, &m2, &man], [&g, &m1, &m2, &man, &p1]] {
        let mut v = sv(&w, Profile::Cloud, None, Some(pins.clone()));
        let mut rolled = 0;
        for s in order {
            give(&mut v, &w, s);
            rolled += v.take_changes().rolled_back.len();
        }
        assert_eq!(rolled, 0);
        assert_eq!(v.outcome(&m2.entry_ref), Some(EntryOutcome::Applied));
    }
}

#[test]
fn an_owner_reopening_its_device_is_applied() {
    let mut w = world();
    let g = w.genesis.clone();
    // `p` leaves first: `o` is the only device of the only owner.
    let pchain = chain_of(&w.p);
    let start = entry::chain_genesis(&SPACE, 1, &pchain);
    let d = next_manifest(&w, &g, |n| {
        n.members.retain(|m| m.account_identity_hash != [0xD4; 32]);
        n.closed_chains = vec![Closed {
            chain: pchain,
            position: 0,
            entry_hash: start,
            fork: None,
        }];
    });
    let m2 = w.log.append(&w.o, 1, d);
    // `o` closes its segment right before the manifest and opens the device
    // again in the segment `seq`.
    let ochain = chain_of(&w.o);
    let head = w.log.head(&ochain);
    let d = next_manifest(&w, &m2, |n| {
        n.members[0].devices[0].chain_segment = 3;
        n.closed_chains.push(Closed {
            chain: ochain,
            position: head.position,
            entry_hash: head.entry_hash,
            fork: None,
        });
        n.closed_chains.sort_by_key(|c| c.chain);
    });
    let m3 = w.log.append(&w.o, 1, d);
    let op = w.log.append(
        &w.o,
        3,
        Draft::ordinary(m3.entry_ref.entry_hash, STREAM, vec![]),
    );
    let mut v = view(&w);
    for s in [&g, &m2, &m3, &op] {
        give(&mut v, &w, s);
    }
    for s in [&m2, &m3, &op] {
        assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
    }
    assert_eq!(v.health(), SpaceHealth::Ok);
}

#[test]
fn a_returned_entry_is_found_resent_by_its_op_id() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let a = w.log.sign(&w.m, 1, opd(mh, 0x4002, vec![]));
    let b = w.log.sign(&w.m, 1, opd(mh, 0x4003, vec![]));
    w.log.advance(&a.entry_ref);
    let chain = mchain(&w);
    let start = entry::chain_genesis(&SPACE, 1, &chain);
    let d = next_manifest(&w, &g, |n| {
        n.members[1].devices[0].chain_segment = 2;
        n.closed_chains = vec![fork_closed(chain, 0, start, &a, &b)];
    });
    let m2 = w.log.append(&w.o, 1, d);
    let resent = w
        .log
        .append(&w.m, 2, opd(m2.entry_ref.entry_hash, 0x4002, vec![]));
    let mut v = sv(&w, Profile::Cloud, Some(w.m.device_id()), None);
    for s in [&g, &a] {
        give(&mut v, &w, s);
    }
    v.ingest_evidence(&b.body, &b.signature, &w.certs).unwrap();
    give(&mut v, &w, &m2);
    let op = Uuid::from_u128(0x4002);
    assert_eq!(v.outcome(&a.entry_ref), Some(EntryOutcome::ReturnedToQueue));
    assert_eq!(v.applied_op(&w.m.device_id(), &op), None);
    give(&mut v, &w, &resent);
    assert_eq!(v.applied_op(&w.m.device_id(), &op), Some(resent.entry_ref));
    // The returned entry keeps its outcome: the pair is the contract.
    assert_eq!(v.outcome(&a.entry_ref), Some(EntryOutcome::ReturnedToQueue));
}

#[test]
fn a_cloud_server_serving_another_genesis_is_an_integrity_error() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(mh, 0x7001, vec![]));
    let Section::Manifest(mut section) = g.entry.section.clone() else {
        unreachable!()
    };
    section.members.truncate(1);
    section.members[0] = member([0xD4; 32], Role::Owner, &w.p);
    let other = w.log.append(
        &w.p,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        ),
    );
    for order in [[&g, &m1, &other], [&other, &g, &m1]] {
        let mut v = view(&w);
        for s in order {
            give(&mut v, &w, s);
        }
        assert_eq!(
            v.health(),
            SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
        );
        assert_eq!(v.second_geneses().len(), 1);
    }
}

/// A served second genesis does not take the proof of an
/// applied fork closure: the stopped space keeps the closure.
#[test]
fn a_served_second_genesis_does_not_roll_back_an_applied_fork_closure() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let Section::Manifest(mut section) = g.entry.section.clone() else {
        unreachable!()
    };
    section.members.truncate(1);
    section.members[0] = member([0xD4; 32], Role::Owner, &w.p);
    let mut side = w.log.clone();
    let other = side.append(
        &w.p,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        ),
    );
    let a = w
        .log
        .sign(&w.m, 1, opd(other.entry_ref.entry_hash, 0xC01, vec![]));
    let b = w.log.sign(&w.m, 1, opd(mh, 0xC02, vec![]));
    let chain = mchain(&w);
    let start = entry::chain_genesis(&SPACE, 1, &chain);
    let d = next_manifest(&w, &g, |n| {
        n.members[1].devices[0].chain_segment = 2;
        n.closed_chains = vec![fork_closed(chain, 0, start, &a, &b)];
    });
    let close = w.log.append(&w.o, 1, d);
    let after = w
        .log
        .append(&w.o, 1, opd(close.entry_ref.entry_hash, 0xC03, vec![]));
    let mut v = view(&w);
    for s in [&g, &a, &b, &close, &after] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&after.entry_ref), Some(EntryOutcome::Applied));
    v.take_changes();
    give(&mut v, &w, &other);
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    // A stopped space keeps what it applied.
    assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&after.entry_ref), Some(EntryOutcome::Applied));
    assert!(v.take_changes().rolled_back.is_empty());
}
#[test]
fn entries_under_a_newer_writers_manifest_wait_for_an_update() {
    let mut w = world();
    let genesis = w.genesis.clone();
    let draft = next_manifest(&w, &genesis, |_| {});
    let manifest = tagged(&mut w.log, &w.o, draft, 0x8007);
    let after = w
        .log
        .append(&w.m, 1, opd(manifest.entry_ref.entry_hash, 0x902, vec![]));
    let mut v = view(&w);
    for s in [&genesis, &manifest, &after] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
}

#[test]
fn entries_under_a_manifest_on_a_newer_writers_manifest_wait_for_an_update() {
    let mut w = world();
    let genesis = w.genesis.clone();
    let draft = next_manifest(&w, &genesis, |_| {});
    let newer = tagged(&mut w.log, &w.o, draft, 0x8007);
    let m3 = w.log.append(&w.o, 1, next_manifest(&w, &newer, |_| {}));
    let after = w
        .log
        .append(&w.m, 1, opd(m3.entry_ref.entry_hash, 0x903, vec![]));
    let mut v = view(&w);
    for s in [&genesis, &newer, &m3, &after] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
}

// The next generation (2b «Открытие следующего поколения»).

/// A control entry under the manifest `at`, in its epoch.
fn under(at: &Signed, kind: u8, section: Section) -> Draft {
    let epoch = manifest_section(&at.entry).unwrap().key_epoch;
    Draft::control(kind, at.entry_ref.entry_hash, section).in_epoch(epoch)
}

/// The close under the manifest `at`, of the checkpoint `k`.
fn close_of(at: &Signed, k: &Signed) -> Draft {
    let mut x = under(at, entry::KIND_GENERATION_CLOSE, Section::GenerationClose);
    x.checkpoint_ref = Some(k.entry_ref.entry_hash);
    x
}

/// Generation 1 closed by `o`: an operation of `m`, the last checkpoint
/// over it and the close; the state of the checkpoint.
fn closed_first_generation(w: &mut World) -> (Signed, Signed, Signed, Vec<u8>) {
    let mh = w.genesis.entry_ref.entry_hash;
    let op = w.log.append(&w.m, 1, opd(mh, 0x7801, vec![]));
    let state = crate::v2::log::state::compute_state(&[(op.entry_ref, &op.entry)], None)
        .encode()
        .expect("a state");
    let section = point_over(w, 1, None, &[&op]);
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let close = close_of(&w.genesis, &point);
    let close = w.log.append(&w.o, 1, close);
    (op, point, close, state)
}

/// The genesis of generation 2 of the own store after `close`: the members
/// of `genesis` and the epoch of `close`, signed by `signer` with `op_id`.
fn next_genesis_of(genesis: &Signed, close: &Signed, signer: &Signer, op: u128) -> Signed {
    next_genesis_in(genesis, close, close.entry.key_epoch, signer, op)
}

/// The same in the cloud, where it opens the next epoch.
fn cloud_genesis_of(genesis: &Signed, close: &Signed, signer: &Signer, op: u128) -> Signed {
    next_genesis_in(genesis, close, close.entry.key_epoch + 1, signer, op)
}

fn next_genesis_in(
    genesis: &Signed,
    close: &Signed,
    epoch: u32,
    signer: &Signer,
    op: u128,
) -> Signed {
    let of = epoch_commitment(&SPACE, epoch);
    next_genesis_with(genesis, close, (epoch, of), signer, op)
}

/// The same of the epoch and with the commitment `opened`.
fn next_genesis_with(
    genesis: &Signed,
    close: &Signed,
    opened: (u32, [u8; 32]),
    signer: &Signer,
    op: u128,
) -> Signed {
    let Section::Manifest(mut section) = genesis.entry.section.clone() else {
        unreachable!()
    };
    section.prev_manifest_hash = manifest::manifest_genesis(&SPACE, 2, &close.entry_ref.entry_hash);
    (section.key_epoch, section.epoch_key_commitment) = opened;
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    )
    .in_epoch(opened.0);
    d.op_id = Some(Uuid::from_u128(op));
    LogBuilder::new(SPACE, 2).append(signer, 1, d)
}

/// The view of generation 1 names the genesis that opens the next epoch, and
/// none that keeps the epoch, as the own store's does, or only its commitment,
/// or that skips an epoch.
#[test]
fn the_cloud_names_only_a_genesis_of_the_next_epoch() {
    let mut w = world();
    let (op, point, close, _) = closed_first_generation(&mut w);
    let g = w.genesis.clone();
    let mut v = view(&w);
    for s in [&g, &op, &point, &close] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    let kept = next_genesis_of(&g, &close, &w.o, 0x7811);
    let skipped = next_genesis_in(&g, &close, 3, &w.o, 0x7812);
    let old_key = (2, epoch_commitment(&SPACE, 1));
    let old_key = next_genesis_with(&g, &close, old_key, &w.o, 0x7814);
    for s in [&kept, &skipped, &old_key] {
        v.ingest_next_genesis(&s.body, &s.signature, &w.certs)
            .unwrap();
        assert_eq!(v.next_genesis(), None);
    }
    let next = cloud_genesis_of(&g, &close, &w.o, 0x7813);
    v.ingest_next_genesis(&next.body, &next.signature, &w.certs)
        .unwrap();
    assert_eq!(v.next_genesis(), Some(next.entry_ref.entry_hash));
}

/// The last epoch of a generation is the one its last manifest opened, not its
/// first: the next epoch with the commitment of that one is none, for the view
/// of the generation and for that of the next.
#[test]
fn the_genesis_after_a_rotation_has_another_commitment() {
    let mut w = world();
    let g = w.genesis.clone();
    let rotation = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
    let rotation = w.log.append(&w.o, 1, rotation);
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let point = under(&rotation, entry::KIND_CHECKPOINT, section);
    let point = w.log.append(&w.o, 1, point);
    let close = w.log.append(&w.o, 1, close_of(&rotation, &point));
    let state = crate::v2::log::state::compute_state(&[], None)
        .encode()
        .expect("a state");
    let mut v = view(&w);
    for s in [&g, &rotation, &point, &close] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    let pins = v.pins().unwrap();
    // Of the genesis of generation 2 in epoch 3: named by the view of
    // generation 1, and what the view of generation 2 makes of it.
    let mut taken = |commitment: [u8; 32], op: u128| {
        let next = next_genesis_with(&g, &close, (3, commitment), &w.o, op);
        let hash = next.entry_ref.entry_hash;
        v.ingest_next_genesis(&next.body, &next.signature, &w.certs)
            .unwrap();
        let base = GenerationBase::verify(
            &close.entry_ref.entry_hash,
            (&close.body, &close.signature),
            (&point.body, &point.signature),
            &state,
            &[&rotation.body],
            None,
            &w.certs,
        )
        .unwrap();
        let pins = Pins::succeeding(&pins, hash).unwrap();
        let mut of_next = SpaceView::new(
            Profile::Cloud,
            SPACE,
            2,
            close.entry_ref.entry_hash,
            Some(base),
            None,
            Some(pins),
        )
        .unwrap();
        give(&mut of_next, &w, &next);
        of_next.reached_server_head();
        (
            v.next_genesis() == Some(hash),
            of_next.outcome(&next.entry_ref),
        )
    };
    let refused = EntryOutcome::Rejected(ErrorCode::ManifestChangeNotPermitted);
    assert_eq!(
        taken(epoch_commitment(&SPACE, 2), 0x7831),
        (false, Some(refused))
    );
    assert_eq!(
        taken(epoch_commitment(&SPACE, 3), 0x7832),
        (true, Some(EntryOutcome::Applied))
    );
}

/// A manifest that opens an epoch names the epoch before in its header; what
/// comes under it is in the new one.
#[test]
fn entries_under_a_new_epoch_name_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let rotation = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
    let rotation = w.log.append(&w.o, 1, rotation);
    assert_eq!(rotation.entry.key_epoch, 1);
    let mh = rotation.entry_ref.entry_hash;
    let new = w.log.append(&w.m, 1, opd(mh, 0x7821, vec![]).in_epoch(2));
    let old = w.log.append(&w.p, 1, opd(mh, 0x7822, vec![]));
    let mut v = view(&w);
    for s in [&g, &rotation, &new] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&new.entry_ref), Some(EntryOutcome::Applied));
    give(&mut v, &w, &old);
    assert_eq!(
        v.outcome(&old.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted))
    );
}

#[test]
fn a_cloud_close_is_final_at_once() {
    let mut w = world();
    let (op, point, close, _) = closed_first_generation(&mut w);
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &op, &point, &close] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(
        v.pins().unwrap().generation_close,
        Some((close.entry_ref.entry_hash, Finality::Final))
    );
}

/// The cloud does not use the seal: the server must refuse it, so one it
/// served is an integrity error (2b «Печать цепочки»).
#[test]
fn a_seal_served_by_the_cloud_is_an_integrity_error() {
    let mut w = world();
    let (op, point, close, _) = closed_first_generation(&mut w);
    let mh = w.genesis.entry_ref.entry_hash;
    let seal = w.log.append(&w.p, 1, Draft::seal(mh, &close));
    let mut v = view(&w);
    for s in [&w.genesis.clone(), &op, &point, &close, &seal] {
        give(&mut v, &w, s);
    }
    assert_eq!(
        v.outcome(&seal.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogKindNotAccepted))
    );
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::LogKindNotAccepted)
    );
}

#[test]
fn the_next_generation_starts_from_its_base() {
    let mut w = world();
    let (op, point, close, state) = closed_first_generation(&mut w);
    let g = w.genesis.clone();
    let mut v = view(&w);
    for s in [&g, &op, &point, &close] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    let anchor = close.entry_ref.entry_hash;
    let genesis = cloud_genesis_of(&g, &close, &w.o, 0x7810);
    v.ingest_next_genesis(&genesis.body, &genesis.signature, &w.certs)
        .unwrap();
    assert_eq!(v.next_genesis(), Some(genesis.entry_ref.entry_hash));
    let mut log = LogBuilder::new(SPACE, 2);
    log.advance(&genesis.entry_ref);
    let op2 = opd(genesis.entry_ref.entry_hash, 0x7811, vec![]);
    let op2 = log.append(&w.m, 1, op2.in_epoch(2));
    let pins = Pins::succeeding(&v.pins().unwrap(), genesis.entry_ref.entry_hash).unwrap();
    let base = GenerationBase::verify(
        &anchor,
        (&close.body, &close.signature),
        (&point.body, &point.signature),
        &state,
        &[&g.body],
        None,
        &w.certs,
    )
    .unwrap();
    // Without its base no view of generation 2 is made.
    assert_eq!(
        SpaceView::new(
            Profile::Cloud,
            SPACE,
            2,
            anchor,
            None,
            None,
            Some(pins.clone())
        )
        .err(),
        Some(ErrorCode::LogReferenceUnknown)
    );
    let mut next = SpaceView::new(
        Profile::Cloud,
        SPACE,
        2,
        anchor,
        Some(base),
        None,
        Some(pins),
    )
    .unwrap();
    for s in [&genesis, &op2] {
        give(&mut next, &w, s);
    }
    next.reached_server_head();
    assert_eq!(next.health(), SpaceHealth::Ok);
    assert_eq!(
        next.outcome(&genesis.entry_ref),
        Some(EntryOutcome::Applied)
    );
    assert_eq!(next.outcome(&op2.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn two_geneses_of_one_close_are_no_fork() {
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = [own::ch(&w.a, 1), own::ch(&w.b, 1), own::ch(&w.c, 1)];
    let section = own::pt(&w.log, &chains, 1, None, &[]);
    let state = crate::v2::log::state::compute_state(&[], None)
        .encode()
        .expect("a state");
    let point = w.log.append(&w.a, 1, own::cpd(mh, section, None));
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.a, 1, d);
    let anchor = close.entry_ref.entry_hash;
    let (x, y) = (
        next_genesis_of(&g, &close, &w.a, 0x7820),
        next_genesis_of(&g, &close, &w.a, 0x7821),
    );
    let (small, large) = if x.entry_ref.entry_hash < y.entry_ref.entry_hash {
        (x, y)
    } else {
        (y, x)
    };
    // Generation 1 names the smaller, whatever comes first.
    let mut ends = Vec::new();
    for geneses_first in [false, true] {
        let mut v = own::ov(Some(w.c.device_id()), None);
        let entries = |v: &mut SpaceView| {
            for s in [&g, &point, &close] {
                own::gv(v, &w, s);
            }
        };
        if !geneses_first {
            entries(&mut v);
        }
        for s in [&large, &small] {
            v.ingest_next_genesis(&s.body, &s.signature, &w.certs)
                .unwrap();
        }
        if geneses_first {
            entries(&mut v);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(own::applied(&v, &close));
        assert_eq!(v.next_genesis(), Some(small.entry_ref.entry_hash));
        ends.push(v.pins().unwrap());
    }
    assert_eq!(ends[0], ends[1]);
    // A device that pinned the larger one: no fork, a warning.
    let pins = Pins::succeeding(&ends[0], large.entry_ref.entry_hash).unwrap();
    let base = GenerationBase::verify(
        &anchor,
        (&close.body, &close.signature),
        (&point.body, &point.signature),
        &state,
        &[&g.body],
        None,
        &w.certs,
    )
    .unwrap();
    let own = OwnIdentity {
        device_id: w.c.device_id(),
        account_identity_hash: w.c.certificate.account_identity_hash,
    };
    let mut next = SpaceView::new(
        Profile::OwnStore,
        SPACE,
        2,
        anchor,
        Some(base),
        Some(own),
        Some(pins),
    )
    .unwrap();
    for s in [&small, &large] {
        own::gv(&mut next, &w, s);
    }
    next.reached_server_head();
    assert_eq!(next.health(), SpaceHealth::Ok);
    assert_eq!(
        next.outcome(&small.entry_ref),
        Some(EntryOutcome::Discarded)
    );
    assert_eq!(next.outcome(&large.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(
        next.second_geneses(),
        vec![SecondGenesis {
            manifest_hash: small.entry_ref.entry_hash,
            own_account: true,
        }]
    );
}

// The stream carry and the base of a generation (2b «Перенос потока»).

/// Generation 1 of the cloud closed over `m`'s roots `ops`: the view of
/// generation 2 from its base with its genesis given, a builder past the
/// genesis, the genesis and the anchor.
fn cloud_generation_2(w: &mut World, ops: &[u128]) -> (SpaceView, LogBuilder, Signed, [u8; 32]) {
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let roots: Vec<Signed> = ops
        .iter()
        .map(|&op| w.log.append(&w.m, 1, opd(mh, op, vec![])))
        .collect();
    let admitted: Vec<&Signed> = roots.iter().collect();
    let list: Vec<(EntryRef, &LogEntry)> = roots.iter().map(|s| (s.entry_ref, &s.entry)).collect();
    let state = crate::v2::log::state::compute_state(&list, None)
        .encode()
        .expect("a state");
    let section = point_over(w, 1, None, &admitted);
    let point = w.log.append(
        &w.o,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section)),
    );
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.o, 1, d);
    let mut v = view(w);
    for s in [&g, &point, &close] {
        give(&mut v, w, s);
    }
    for s in &roots {
        give(&mut v, w, s);
    }
    v.reached_server_head();
    let anchor = close.entry_ref.entry_hash;
    let genesis = cloud_genesis_of(&g, &close, &w.o, 0x7290);
    v.ingest_next_genesis(&genesis.body, &genesis.signature, &w.certs)
        .unwrap();
    let pins = Pins::succeeding(&v.pins().unwrap(), genesis.entry_ref.entry_hash).unwrap();
    let base = GenerationBase::verify(
        &anchor,
        (&close.body, &close.signature),
        (&point.body, &point.signature),
        &state,
        &[&g.body],
        None,
        &w.certs,
    )
    .unwrap();
    let mut next = SpaceView::new(
        Profile::Cloud,
        SPACE,
        2,
        anchor,
        Some(base),
        None,
        Some(pins),
    )
    .unwrap();
    give(&mut next, w, &genesis);
    let mut log = LogBuilder::new(SPACE, 2);
    log.advance(&genesis.entry_ref);
    (next, log, genesis, anchor)
}

#[test]
fn an_op_id_of_a_base_branch_is_rejected_or_discarded() {
    // The cloud: the server had to refuse it.
    let mut w = world();
    let (mut v, mut log, genesis, _) = cloud_generation_2(&mut w, &[0x7201]);
    let again = opd(genesis.entry_ref.entry_hash, 0x7201, vec![]);
    let again = log.append(&w.m, 1, again.in_epoch(2));
    give(&mut v, &w, &again);
    v.reached_server_head();
    assert_eq!(
        v.outcome(&again.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogOpIdConflict))
    );
    // The own store: discarded, and the chain goes on past it.
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let first = w.log.append(&w.b, 1, opd(mh, 0x7202, vec![]));
    let chains = [own::ch(&w.a, 1), own::ch(&w.b, 1), own::ch(&w.c, 1)];
    let section = own::pt(&w.log, &chains, 1, None, &[&first]);
    let state = crate::v2::log::state::compute_state(&[(first.entry_ref, &first.entry)], None)
        .encode()
        .expect("a state");
    let point = w.log.append(&w.a, 1, own::cpd(mh, section, None));
    let close = w.log.append(&w.a, 1, own::closed(mh, &point));
    let anchor = close.entry_ref.entry_hash;
    let genesis = next_genesis_of(&g, &close, &w.a, 0x7203);
    let mut v1 = own::ov(Some(w.c.device_id()), None);
    for s in [&g, &first, &point, &close] {
        own::gv(&mut v1, &w, s);
    }
    v1.ingest_next_genesis(&genesis.body, &genesis.signature, &w.certs)
        .unwrap();
    v1.reached_server_head();
    let pins = Pins::succeeding(&v1.pins().unwrap(), genesis.entry_ref.entry_hash).unwrap();
    let base = GenerationBase::verify(
        &anchor,
        (&close.body, &close.signature),
        (&point.body, &point.signature),
        &state,
        &[&g.body],
        None,
        &w.certs,
    )
    .unwrap();
    let own = OwnIdentity {
        device_id: w.c.device_id(),
        account_identity_hash: w.c.certificate.account_identity_hash,
    };
    let mut v = SpaceView::new(
        Profile::OwnStore,
        SPACE,
        2,
        anchor,
        Some(base),
        Some(own),
        Some(pins),
    )
    .unwrap();
    let mut log = LogBuilder::new(SPACE, 2);
    log.advance(&genesis.entry_ref);
    let mh = genesis.entry_ref.entry_hash;
    let again = log.append(&w.b, 1, opd(mh, 0x7202, vec![]));
    let then = log.append(&w.b, 1, opd(mh, 0x7204, vec![]));
    for s in [&genesis, &again, &then] {
        own::gv(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&again.entry_ref), Some(EntryOutcome::Discarded));
    assert_eq!(v.outcome(&then.entry_ref), Some(EntryOutcome::Applied));
}

#[test]
fn a_partly_based_edit_is_blocked_at_once() {
    let mut w = world();
    let (mut v, mut log, genesis, anchor) = cloud_generation_2(&mut w, &[0x7301, 0x7302]);
    let mh = genesis.entry_ref.entry_hash;
    let part = opd(mh, 0x7303, vec![opref(&w.m, 0x7301)]);
    let part = log.append(&w.m, 1, part.in_epoch(2));
    let whole = opd(mh, 0x7304, vec![opref(&w.m, 0x7301), opref(&w.m, 0x7302)]);
    let whole = log.append(&w.m, 1, whole.in_epoch(2));
    give(&mut v, &w, &part);
    give(&mut v, &w, &whole);
    // Before the server's head: a part of the base is blocked at once, the
    // whole of it waits for the carry.
    assert_eq!(
        v.outcome(&part.entry_ref),
        Some(EntryOutcome::BlockedCausalHistory)
    );
    assert_eq!(v.outcome(&whole.entry_ref), Some(EntryOutcome::Waiting));
    let mut d = opd(mh, 0, vec![]).in_epoch(2);
    d.content_kind = entry::KIND_SNAPSHOT;
    d.op_id = Some(crate::v2::log::state::carry_op_id(&anchor, &STREAM));
    let carry = log.append(&w.o, 1, d);
    give(&mut v, &w, &carry);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&carry.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&whole.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(
        v.outcome(&part.entry_ref),
        Some(EntryOutcome::BlockedCausalHistory)
    );
}

/// (security review of the second attempt of a generation): in the cloud a
/// served manifest of seq 1 on another anchor is a second start of the
/// generation, which the server refuses: an integrity error, not an entry
/// that waits or is passed over. What stands on it takes no place.
#[test]
fn a_served_genesis_of_another_anchor_is_an_integrity_error() {
    let mut w = world();
    let (mut v, mut log, genesis, _) = cloud_generation_2(&mut w, &[0x7401]);
    let Section::Manifest(mut section) = genesis.entry.section.clone() else {
        unreachable!()
    };
    section.prev_manifest_hash = manifest::manifest_genesis(&SPACE, 2, &[0xEE; 32]);
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    d.op_id = Some(Uuid::from_u128(0x7402));
    let other = log.append(&w.p, 1, d.in_epoch(2));
    let under = opd(other.entry_ref.entry_hash, 0x7403, vec![]);
    let under = log.append(&w.m, 1, under.in_epoch(2));
    give(&mut v, &w, &other);
    give(&mut v, &w, &under);
    v.reached_server_head();
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    assert_eq!(
        v.outcome(&other.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::ManifestFork))
    );
    assert_ne!(v.outcome(&under.entry_ref), Some(EntryOutcome::Applied));
    assert_eq!(v.outcome(&genesis.entry_ref), Some(EntryOutcome::Applied));
}
