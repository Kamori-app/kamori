use uuid::Uuid;

use super::*;
use crate::v2::error::ErrorCode::*;
use crate::v2::identity::DeviceCertificate;
use crate::v2::kdf;
use crate::v2::key_package::KEY_PACKAGE_BYTES;
use crate::v2::log::bounds::CHECKPOINT_STATE_MAX_BYTES;
use crate::v2::log::checkpoint::{self, REPLACES_PREFIX_NONE, REPLACES_PREFIX_SET};
use crate::v2::log::manifest::{DeviceSlot, ForkProof, Member, Role, Source, SourceKind};
use crate::v2::log::state::compute_state;
use crate::v2::log::testkit::{
    Draft, LogBuilder, Signed, Signer, carried, epoch_commitment, package, packages_of, set_epoch,
    sign_body,
};

const SPACE: Uuid = Uuid::from_u128(1);
const STREAM: Uuid = Uuid::from_u128(0x50);
const OTHER: Uuid = Uuid::from_u128(0x51);

struct Certs(Vec<DeviceCertificate>);

impl CertificateLookup for Certs {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.0.iter().find(|c| c.hash() == *hash)
    }
}

fn direct(role: Role) -> Source {
    Source {
        kind: SourceKind::Direct,
        role,
        category_space_id: None,
    }
}

fn slot(signer: &Signer) -> DeviceSlot {
    DeviceSlot {
        device_id: signer.device_id(),
        chain_segment: 1,
        device_certificate_hash: signer.certificate_hash,
    }
}

fn chain(signer: &Signer) -> ChainId {
    ChainId {
        device_id: signer.device_id(),
        chain_segment: 1,
    }
}

#[derive(Clone, Copy)]
enum Who {
    O,
    O2,
    M,
    R,
    N,
}

/// Owner A with `o`; editor B with `m` and `n` (whose certificate holds only
/// the "notes" module); reader C with `r`.
struct World {
    o: Signer,
    o2: Signer,
    m: Signer,
    r: Signer,
    n: Signer,
    log: LogBuilder,
    certs: Certs,
    space: ServerSpace,
    genesis: ManifestSection,
    /// The hash of the current manifest.
    mh: [u8; 32],
    /// The bodies `space` took, in order.
    accepted: Vec<Vec<u8>>,
}

fn world_with(state_limit: u64) -> World {
    let o = Signer::new(1, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
    let o2 = Signer::new(5, [0xA1; 32], Uuid::from_u128(0x11), &["pim"]);
    let m = Signer::new(2, [0xB2; 32], Uuid::from_u128(0x20), &["pim"]);
    let n = Signer::new(3, [0xB2; 32], Uuid::from_u128(0x21), &["notes"]);
    let r = Signer::new(4, [0xC3; 32], Uuid::from_u128(0x30), &["pim"]);
    let genesis = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![
            Member {
                account_identity_hash: [0xA1; 32],
                identity_generation: 1,
                sources: vec![direct(Role::Owner)],
                devices: vec![slot(&o), slot(&o2)],
            },
            Member {
                account_identity_hash: [0xB2; 32],
                identity_generation: 1,
                sources: vec![direct(Role::Editor)],
                devices: vec![slot(&m)],
            },
            Member {
                account_identity_hash: [0xC3; 32],
                identity_generation: 1,
                sources: vec![direct(Role::Reader)],
                devices: vec![slot(&r)],
            },
        ],
        closed_chains: vec![],
    };
    let certs = Certs(vec![
        o.certificate.clone(),
        o2.certificate.clone(),
        m.certificate.clone(),
        n.certificate.clone(),
        r.certificate.clone(),
    ]);
    let mut w = World {
        o,
        o2,
        m,
        r,
        n,
        log: LogBuilder::new(SPACE, 1),
        certs,
        space: ServerSpace::genesis(SPACE, 1, [0; 32], None, state_limit).unwrap(),
        genesis: genesis.clone(),
        mh: [0; 32],
        accepted: vec![],
    };
    let first = w.sign(
        Who::O,
        Draft::control(
            entry::KIND_MANIFEST,
            genesis.prev_manifest_hash,
            Section::Manifest(genesis),
        ),
    );
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    w.mh = first.entry_ref.entry_hash;
    w
}

fn world() -> World {
    world_with(CHECKPOINT_STATE_MAX_BYTES)
}

impl World {
    /// Signs `draft` at the next position of `who`'s chain as the builder
    /// knows it; the builder follows what the server accepts in `send`.
    fn sign(&mut self, who: Who, draft: Draft) -> Signed {
        self.sign_in(1, who, draft)
    }

    /// `sign` in the segment `segment` of `who`'s device.
    fn sign_in(&mut self, segment: u64, who: Who, draft: Draft) -> Signed {
        let signer = match who {
            Who::O => &self.o,
            Who::O2 => &self.o2,
            Who::M => &self.m,
            Who::R => &self.r,
            Who::N => &self.n,
        };
        self.log.sign(signer, segment, draft)
    }

    fn signer(&self, who: Who) -> &Signer {
        match who {
            Who::O => &self.o,
            Who::O2 => &self.o2,
            Who::M => &self.m,
            Who::R => &self.r,
            Who::N => &self.n,
        }
    }

    /// The genesis of generation 2 after `close`, signed by `who`, with the
    /// members of generation 1; it opens the next epoch.
    fn next_genesis(&self, close: &Signed, who: Who) -> Signed {
        self.next_genesis_with(close, who, |_| {})
    }

    fn next_genesis_with(
        &self,
        close: &Signed,
        who: Who,
        edit: impl FnOnce(&mut ManifestSection),
    ) -> Signed {
        let mut section = self.genesis.clone();
        section.prev_manifest_hash =
            manifest::manifest_genesis(&SPACE, 2, &close.entry_ref.entry_hash);
        set_epoch(&SPACE, &mut section, close.entry.key_epoch + 1);
        edit(&mut section);
        let epoch = section.key_epoch;
        let draft = Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        );
        LogBuilder::new(SPACE, 2).append(self.signer(who), 1, draft.in_epoch(epoch))
    }

    /// `close_generation` with `point`, `close` and `genesis`, and a package for
    /// each recipient of the genesis; the builder follows what was accepted.
    fn close_generation(
        &mut self,
        point: &Signed,
        close: &Signed,
        genesis: &Signed,
    ) -> Result<Closing, ErrorCode> {
        self.close_with([point, close, genesis], &packages_of(genesis, 0))
    }

    fn close_with(
        &mut self,
        [point, close, genesis]: [&Signed; 3],
        packages: &[(PackageFor, Vec<u8>)],
    ) -> Result<Closing, ErrorCode> {
        let next = self.space.close_generation(
            (&point.body, &point.signature),
            (&close.body, &close.signature),
            (&genesis.body, &genesis.signature),
            &carried(packages),
            &self.certs,
            &|_| Some(64),
        );
        if next.is_ok() {
            self.log.advance(&point.entry_ref);
            self.log.advance(&close.entry_ref);
        }
        next
    }

    fn send_batch(&mut self, batch: &[&Signed]) -> Vec<Result<EntryRef, ErrorCode>> {
        self.send_with(batch, &[], &|_| Some(64))
    }

    fn send_with(
        &mut self,
        batch: &[&Signed],
        evidence: &[&Signed],
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
    ) -> Vec<Result<EntryRef, ErrorCode>> {
        // One entry comes with the packages of the epoch it opens.
        let packages = match batch {
            [one] => packages_of(one, 0),
            _ => vec![],
        };
        let pairs: Vec<(&[u8], &[u8])> = batch
            .iter()
            .map(|s| (s.body.as_slice(), s.signature.as_slice()))
            .collect();
        let proofs: Vec<(&[u8], &[u8])> = evidence
            .iter()
            .map(|s| (s.body.as_slice(), s.signature.as_slice()))
            .collect();
        let sent = carried(&packages);
        let certs = &self.certs;
        let before = self.space.entries.len();
        let got = self
            .space
            .append(&pairs, &proofs, &sent, certs, ciphertexts);
        self.keep(before, batch);
        let answers = got.answers;
        // The builder's chains follow what was accepted.
        for (s, answer) in batch.iter().zip(&answers) {
            if answer.is_ok() {
                self.log.advance(&s.entry_ref);
            }
        }
        answers
    }

    /// Keeps the bodies of `batch` the server took past its first `before`
    /// entries, and checks that the space comes back from all it took.
    fn keep(&mut self, before: usize, batch: &[&Signed]) {
        for (taken, _) in &self.space.entries[before..] {
            let sent = batch.iter().find(|s| s.entry_ref == *taken);
            self.accepted
                .push(sent.expect("of this request").body.clone());
        }
        if let Some(again) = self.space.restored(&self.accepted) {
            assert!(
                whole(&again) == whole(&self.space),
                "restored another space"
            );
        }
    }

    fn send(&mut self, signed: &Signed) -> Result<EntryRef, ErrorCode> {
        self.send_batch(&[signed])[0]
    }

    fn op(&mut self, who: Who) -> Signed {
        let draft = Draft::ordinary(self.mh, STREAM, vec![]);
        self.sign(who, draft)
    }

    /// An accepted operation of `who`.
    fn write(&mut self, who: Who) -> Signed {
        let signed = self.op(who);
        assert_eq!(self.send(&signed), Ok(signed.entry_ref));
        signed
    }

    /// The heads of the chains the manifest names, a closed one at its closure.
    fn frontier(&self) -> Vec<EntryRef> {
        let (_, m) = self.space.current().expect("a manifest");
        [&self.o, &self.o2, &self.m, &self.r]
            .iter()
            .filter_map(|s| match m.closure(&chain(s)) {
                Some(closed) => Some(closed.anchor()),
                None => m.device(&s.device_id()).map(|_| self.log.head(&chain(s))),
            })
            .collect()
    }

    /// The checkpoint of `seq` over the current heads, as the server will
    /// compute it, after `prev` (its hash and set).
    fn point(&mut self, seq: u64, prev: Option<([u8; 32], &[EntryRef])>) -> Signed {
        let frontier = self.frontier();
        let set =
            rights::checkpoint_set(prev.map_or(&[][..], |p| p.1), &frontier, &self.space).unwrap();
        let admitted: Vec<(EntryRef, &LogEntry)> = set
            .iter()
            .map(|r| (*r, self.space.by_hash(&r.entry_hash).unwrap()))
            .filter(|(_, e)| {
                e.content_kind < 0x80
                    && rights::check_entry_rights(e, &self.space, &self.space).is_ok()
            })
            .collect();
        let state = compute_state(&admitted, None).encode().unwrap();
        let section = CheckpointSection {
            checkpoint_seq: seq,
            prev_checkpoint_hash: prev.map_or(checkpoint::checkpoint_genesis(&SPACE, 1), |p| p.0),
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        };
        let mut draft = Draft::control(
            entry::KIND_CHECKPOINT,
            self.mh,
            Section::Checkpoint(section),
        );
        draft.checkpoint_ref = prev.map(|p| p.0);
        self.sign(Who::O, draft)
    }

    fn close_after(&mut self, point: &Signed) -> Signed {
        let mut draft = Draft::control(
            entry::KIND_GENERATION_CLOSE,
            self.mh,
            Section::GenerationClose,
        );
        draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
        // Signed right after the checkpoint, before the server took it.
        let mut log = self.log.clone();
        log.advance(&point.entry_ref);
        log.sign(&self.o, 1, draft)
    }

    /// The second manifest: the same members, seq 2.
    fn second_manifest(&mut self) -> Signed {
        let mut next = self.genesis.clone();
        next.manifest_seq = 2;
        next.prev_manifest_hash = self.mh;
        let draft = Draft::control(entry::KIND_MANIFEST, self.mh, Section::Manifest(next));
        let signed = self.sign(Who::O, draft);
        assert_eq!(self.send(&signed), Ok(signed.entry_ref));
        self.mh = signed.entry_ref.entry_hash;
        signed
    }

    /// The current manifest with the next `seq` and `edit`, by `who`.
    fn manifest(&mut self, who: Who, edit: impl FnOnce(&mut ManifestSection)) -> Signed {
        let mut next = self.space.current().expect("a manifest").1.clone();
        let epoch = next.key_epoch;
        next.manifest_seq += 1;
        next.prev_manifest_hash = self.mh;
        edit(&mut next);
        let draft = Draft::control(entry::KIND_MANIFEST, self.mh, Section::Manifest(next));
        self.sign(who, draft.in_epoch(epoch))
    }

    /// `manifest` that opens the next epoch.
    fn rotation(&mut self, who: Who, edit: impl FnOnce(&mut ManifestSection)) -> Signed {
        self.manifest(who, |m| {
            set_epoch(&SPACE, m, m.key_epoch + 1);
            edit(m);
        })
    }

    /// `rotation` of `who`, accepted.
    fn rotate(&mut self, who: Who, edit: impl FnOnce(&mut ManifestSection)) -> Signed {
        let rotation = self.rotation(who, edit);
        assert_eq!(self.send(&rotation), Ok(rotation.entry_ref));
        self.mh = rotation.entry_ref.entry_hash;
        rotation
    }
}

/// All the server keeps.
fn whole(space: &ServerSpace) -> String {
    format!("{space:?}")
}

/// Takes member `k` out of `m`, its segments closed where `heads` has them.
fn takes_out(m: &mut ManifestSection, k: usize, heads: &[EntryRef]) {
    for slot in m.members.remove(k).devices {
        let head = heads.iter().find(|h| h.chain == slot.chain());
        let head = head.expect("a head");
        m.closed_chains.push(Closed {
            chain: head.chain,
            position: head.position,
            entry_hash: head.entry_hash,
            fork: None,
        });
    }
}

/// Adds `n` accounts without devices.
fn admit(m: &mut ManifestSection, n: usize) {
    for i in 0..n as u16 {
        let mut account = [0xF0; 32];
        account[1..3].copy_from_slice(&i.to_be_bytes());
        m.members.push(Member {
            account_identity_hash: account,
            identity_generation: 1,
            sources: vec![direct(Role::Reader)],
            devices: vec![],
        });
    }
}

/// Re-signs `entry` as `signer` after a change the draft cannot make.
fn resign(signer: &Signer, entry: &LogEntry) -> Signed {
    let body = entry.encode().unwrap();
    let signature = sign_body(&signer.key, &body);
    let entry_ref = entry.entry_ref(entry::entry_hash(&body));
    Signed {
        entry: entry.clone(),
        body,
        signature,
        entry_ref,
    }
}

// The genesis and the order of checks.

#[test]
fn genesis_manifest_opens_the_space() {
    let w = world();
    assert_eq!(w.space.head(&chain(&w.o)).map(|h| h.position), Some(1));
    assert_eq!(w.space.head(&chain(&w.m)), None);
}

#[test]
fn nothing_but_the_manifest_of_seq_1_opens_it() {
    let o = Signer::new(1, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
    let mut space =
        ServerSpace::genesis(SPACE, 1, [0; 32], None, CHECKPOINT_STATE_MAX_BYTES).unwrap();
    let mut log = LogBuilder::new(SPACE, 1);
    let op = log.sign(&o, 1, Draft::ordinary([0x11; 32], STREAM, vec![]));
    let certs = Certs(vec![o.certificate.clone()]);
    let one = [(&op.body[..], &op.signature[..])];
    let got = space.append(&one, &[], &[], &certs, &|_| Some(64));
    assert_eq!(got.answers, vec![Err(LogReferenceUnknown)]);
}

// 1. Limits, parse, `ext`, signature.

#[test]
fn check_1_parse_and_signature() {
    let mut w = world();
    let op = w.op(Who::M);
    let truncated = Signed {
        body: op.body[..40].to_vec(),
        ..op.clone()
    };
    assert_eq!(w.send(&truncated), Err(EncodingTruncated));
    let mut forged = op.clone();
    let last = forged.signature.len() - 1;
    forged.signature[last] ^= 1;
    assert!(w.send(&forged).is_err_and(|c| c != LogChainMismatch));
    let by_other = Signed {
        signature: sign_body(&w.r.key, &op.body),
        ..op.clone()
    };
    assert_eq!(w.send(&by_other), Err(SignatureInvalid));
    assert_eq!(w.send(&op), Ok(op.entry_ref));
}

#[test]
fn check_1_unknown_certificate() {
    let mut w = world();
    let op = w.op(Who::M);
    w.certs.0.retain(|c| c.device_id != w.m.device_id());
    assert_eq!(w.send(&op), Err(LogReferenceUnknown));
}

#[test]
fn check_1_ext_is_empty() {
    let mut w = world();
    let mut entry = w.op(Who::M).entry;
    entry.ext.set(0x10, vec![1]);
    let signed = resign(&w.m, &entry);
    assert_eq!(w.send(&signed), Err(EncodingNonCanonical));
}

#[test]
fn an_unknown_aead_suite_is_refused() {
    let mut w = world();
    let mut entry = w.op(Who::M).entry;
    let Section::Ordinary(section) = &mut entry.section else {
        unreachable!()
    };
    section.aead_suite = 0x02;
    let signed = resign(&w.m, &entry);
    assert_eq!(w.send(&signed), Err(EncodingUnknownEnum));
}

// 2. Space, open generation, epoch.

#[test]
fn check_2_key_epoch_is_the_current_one() {
    let mut w = world();
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.key_epoch = 2;
    let signed = w.sign(Who::M, draft);
    assert_eq!(w.send(&signed), Err(ManifestStale));
}

/// A manifest that opens an epoch is still in the epoch before; what comes
/// under it is in the new one.
#[test]
fn check_2_the_epoch_a_manifest_opens_starts_after_it() {
    let mut w = world();
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    set_epoch(&SPACE, &mut next, 2);
    let rotation = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let early = w.sign(Who::O, rotation.clone().in_epoch(2));
    assert_eq!(w.send(&early), Err(ManifestStale));
    let rotation = w.sign(Who::O, rotation);
    assert_eq!(w.send(&rotation), Ok(rotation.entry_ref));
    w.mh = rotation.entry_ref.entry_hash;
    let old = w.op(Who::M);
    assert_eq!(w.send(&old), Err(ManifestStale));
    let new = w.sign(Who::M, Draft::ordinary(w.mh, STREAM, vec![]).in_epoch(2));
    assert_eq!(w.send(&new), Ok(new.entry_ref));
}

#[test]
fn an_entry_of_another_space_or_generation_is_a_chain_mismatch() {
    let mut w = world();
    let entry = w.op(Who::M).entry;
    let mut other_space = entry.clone();
    other_space.space_id = Uuid::from_u128(2);
    let mut other_generation = entry;
    other_generation.log_generation = 2;
    for entry in [other_space, other_generation] {
        let signed = resign(&w.m, &entry);
        assert_eq!(w.send(&signed), Err(LogChainMismatch));
    }
}

// 3. The current manifest.

#[test]
fn check_3_manifest_is_current() {
    let mut w = world();
    let old = w.mh;
    let named_old = {
        let draft = Draft::ordinary(old, STREAM, vec![]);
        w.sign(Who::M, draft)
    };
    w.second_manifest();
    assert_eq!(w.send(&named_old), Err(ManifestStale));
    let unknown = {
        let draft = Draft::ordinary([0x77; 32], STREAM, vec![]);
        w.sign(Who::M, draft)
    };
    assert_eq!(w.send(&unknown), Err(LogReferenceUnknown));
    // A manifest follows the current one.
    let mut next = w.genesis.clone();
    next.manifest_seq = 3;
    next.prev_manifest_hash = old;
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let behind = w.sign(Who::O, draft);
    assert_eq!(w.send(&behind), Err(ManifestStale));
}

// 4. Rights, member, module, monotonicity.

#[test]
fn check_4_rights_member_and_module() {
    let mut w = world();
    let read = w.op(Who::R);
    assert_eq!(w.send(&read), Err(LogAuthorNotPermitted));
    let notes = w.op(Who::N);
    assert_eq!(w.send(&notes), Err(LogAuthorNotPermitted));
    // A generation close outside a request with its checkpoint, by an editor.
    let draft = Draft::control(entry::KIND_GENERATION_CLOSE, w.mh, Section::GenerationClose);
    let close = w.sign(Who::M, draft);
    assert_eq!(w.send(&close), Err(LogAuthorNotPermitted));
}

#[test]
fn check_4_checkpoint_named_does_not_regress() {
    let mut w = world();
    w.write(Who::M);
    let first = w.point(1, None);
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    let first_set = w.space.checkpoints[0].set.clone();
    let second = w.point(2, Some((first.entry_ref.entry_hash, &first_set)));
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.checkpoint_ref = Some(second.entry_ref.entry_hash);
    let named_second = w.sign(Who::M, draft);
    assert_eq!(w.send(&named_second), Ok(named_second.entry_ref));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.checkpoint_ref = Some(first.entry_ref.entry_hash);
    let named_first = w.sign(Who::M, draft);
    assert_eq!(w.send(&named_first), Err(LogReferenceRegressed));
}

// 5. The chain's CAS.

#[test]
fn check_5_chain_cas() {
    let mut w = world();
    let first = w.op(Who::M);
    let mut ahead = w.log.clone();
    ahead.advance(&first.entry_ref);
    let second = ahead.sign(&w.m, 1, Draft::ordinary(w.mh, STREAM, vec![]));
    assert_eq!(w.send(&second), Err(LogChainMismatch));
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    // A second entry at a position already taken.
    let rival = {
        let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
        draft.op_id = Some(Uuid::from_u128(0x999));
        let mut log = LogBuilder::new(SPACE, 1);
        log.sign(&w.m, 1, draft)
    };
    assert_eq!(w.send(&rival), Err(LogChainMismatch));
    // The next position, after another entry.
    let mut entry = w.op(Who::M).entry;
    entry.prev_entry_hash = [0x45; 32];
    let wrong_prev = resign(&w.m, &entry);
    assert_eq!(w.send(&wrong_prev), Err(LogChainMismatch));
}

// 6. References known.

#[test]
fn check_6_references_known() {
    let mut w = world();
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.seen_heads = vec![EntryRef {
        chain: chain(&w.o),
        position: 1,
        entry_hash: [0x42; 32],
    }];
    let unknown_head = w.sign(Who::M, draft);
    assert_eq!(w.send(&unknown_head), Err(LogReferenceUnknown));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.seen_heads = vec![EntryRef {
        chain: chain(&w.o),
        position: 2,
        entry_hash: w.mh,
    }];
    let misplaced = w.sign(Who::M, draft);
    assert_eq!(w.send(&misplaced), Err(LogReferenceUnknown));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.checkpoint_ref = Some([0x43; 32]);
    let unknown_point = w.sign(Who::M, draft);
    assert_eq!(w.send(&unknown_point), Err(LogReferenceUnknown));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.seen_heads = vec![EntryRef {
        chain: chain(&w.o),
        position: 1,
        entry_hash: w.mh,
    }];
    let known = w.sign(Who::M, draft);
    assert_eq!(w.send(&known), Ok(known.entry_ref));
}

// 7. One entry per operation; the same bytes again.

#[test]
fn check_7_op_id_conflict() {
    let mut w = world();
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x500));
    let first = w.sign(Who::M, draft.clone());
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    let again = w.sign(Who::M, draft);
    assert_eq!(w.send(&again), Err(LogOpIdConflict));
}

#[test]
fn replay_same_bytes_returns_same_result() {
    let mut w = world();
    let op = w.write(Who::M);
    let size = w.space.state.total();
    assert_eq!(w.send(&op), Ok(op.entry_ref));
    assert_eq!(w.space.state.total(), size);
    assert_eq!(w.space.entries.len(), 2);
}

// 8. Kinds.

#[test]
fn kinds_from_table() {
    let mut w = world();
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.content_kind = 0x02;
    let other = w.sign(Who::M, draft);
    assert_eq!(w.send(&other), Err(LogKindNotAccepted));
    let draft = Draft::control(0x83, w.mh, Section::UnknownControl(vec![]));
    let cascade = w.sign(Who::O, draft);
    assert_eq!(w.send(&cascade), Err(LogControlKindUnknown));
    let draft = Draft::control(
        entry::KIND_OBJECT_RELEASE,
        w.mh,
        Section::UnknownControl(vec![]),
    );
    let known = w.sign(Who::M, draft);
    assert_eq!(w.send(&known), Err(LogKindNotAccepted));
    // The chain seal passes rules 2 and 3 like any entry (any role) and is
    // refused by check 8: the cloud does not use it.
    let genesis = entry::EntryRef {
        chain: entry::ChainId {
            device_id: w.o.device_id(),
            chain_segment: 1,
        },
        position: 1,
        entry_hash: w.mh,
    };
    for who in [Who::O, Who::M, Who::R] {
        let draft = Draft::control(entry::KIND_CHAIN_SEAL, w.mh, Section::ChainSeal(genesis));
        let seal = w.sign(who, draft);
        assert_eq!(w.send(&seal), Err(LogKindNotAccepted));
    }
    let snapshot = {
        let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
        draft.content_kind = entry::KIND_SNAPSHOT;
        w.sign(Who::M, draft)
    };
    assert_eq!(w.send(&snapshot), Ok(snapshot.entry_ref));
}

// 9. The ciphertext.

#[test]
fn check_9_ciphertext_uploaded_and_of_its_length() {
    let mut w = world();
    let op = w.op(Who::M);
    assert_eq!(
        w.send_with(&[&op], &[], &|_| None),
        vec![Err(LogReferenceUnknown)]
    );
    assert_eq!(
        w.send_with(&[&op], &[], &|_| Some(63)),
        vec![Err(OuterFieldMismatch)]
    );
    assert_eq!(
        w.send_with(&[&op], &[], &|_| Some(64)),
        vec![Ok(op.entry_ref)]
    );
}

// 10. Manifests.

#[test]
fn check_10_manifest_transition() {
    let mut w = world();
    // An editor may not add a member.
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[2].sources = vec![direct(Role::Editor)];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let by_editor = w.sign(Who::M, draft);
    assert_eq!(w.send(&by_editor), Err(LogAuthorNotPermitted));
    // A closure that is not the server's head.
    let first = w.write(Who::M);
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1]
        .devices
        .retain(|d| d.device_id != w.m.device_id());
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &chain(&w.m)),
        fork: None,
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next.clone()));
    let stale = w.sign(Who::O, draft);
    assert_eq!(w.send(&stale), Err(CutStale));
    next.closed_chains[0].position = 1;
    next.closed_chains[0].entry_hash = first.entry_ref.entry_hash;
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let at_head = w.sign(Who::O, draft);
    assert_eq!(w.send(&at_head), Ok(at_head.entry_ref));
    // The editor's device is closed now.
    w.mh = at_head.entry_ref.entry_hash;
    let after = w.op(Who::M);
    assert_eq!(w.send(&after), Err(LogAuthorNotPermitted));
}

#[test]
fn check_10_fork_closure_needs_its_evidence() {
    let mut w = world();
    let mine = w.write(Who::M);
    // Another entry at position 1 of `m`, which the server never saw.
    let rival = {
        let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
        draft.op_id = Some(Uuid::from_u128(0x998));
        let mut log = LogBuilder::new(SPACE, 1);
        log.sign(&w.m, 1, draft)
    };
    let (hash_a, hash_b) = if mine.entry_ref.entry_hash < rival.entry_ref.entry_hash {
        (mine.entry_ref.entry_hash, rival.entry_ref.entry_hash)
    } else {
        (rival.entry_ref.entry_hash, mine.entry_ref.entry_hash)
    };
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1]
        .devices
        .retain(|d| d.device_id != w.m.device_id());
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &chain(&w.m)),
        fork: Some(ForkProof {
            fork_position: 1,
            hash_a,
            hash_b,
        }),
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let closing = w.sign(Who::O, draft);
    assert_eq!(w.send(&closing), Err(ForkProofInvalid));
    // Evidence that does not verify is no evidence.
    let mut forged = rival.clone();
    forged.signature = sign_body(&w.r.key, &rival.body);
    assert_eq!(
        w.send_with(&[&closing], &[&forged], &|_| Some(64)),
        vec![Err(ForkProofInvalid)]
    );
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Ok(closing.entry_ref)]
    );
    // The evidence is read, never written.
    assert!(w.space.by_hash(&rival.entry_ref.entry_hash).is_none());
}

// 10. Checkpoints.

#[test]
fn check_10_evidence_under_an_unknown_certificate_is_an_unknown_reference() {
    let mut w = world();
    let mine = w.write(Who::M);
    // The rival is signed with the segment's key under a certificate of the
    // device the server has not seen.
    let renewed = w.m.reissued(|_| {});
    let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x998));
    let rival = LogBuilder::new(SPACE, 1).sign(&renewed, 1, draft);
    let start = entry::chain_genesis(&SPACE, 1, &chain(&w.m));
    let closing = fork_closing(&mut w, 0, start, [&mine, &rival]);
    // No evidence at all is still no proof.
    assert_eq!(w.send(&closing), Err(ForkProofInvalid));
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Err(LogReferenceUnknown)]
    );
    w.certs.0.push(renewed.certificate.clone());
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Ok(closing.entry_ref)]
    );
}

/// Every device gets the proof, and one that names a manifest nobody has would shut
/// their gates for good. No honest closure needs it: the segment closes at its head
/// without a proof.
#[test]
fn check_10_evidence_under_an_unknown_manifest_is_an_unknown_reference() {
    for case in 0..5 {
        let mut w = world();
        let mine = w.write(Who::M);
        let first = w.mh;
        let second = w.second_manifest().entry_ref.entry_hash;
        let mut draft = Draft::ordinary(first, OTHER, vec![]);
        draft.op_id = Some(Uuid::from_u128(0x998));
        let want = match case {
            0 => Ok(()),
            1 => {
                draft.manifest_hash = second;
                Ok(())
            }
            2 => {
                draft.manifest_hash = [0x99; 32];
                Err(LogReferenceUnknown)
            }
            // An entry that is no manifest.
            3 => {
                draft.manifest_hash = mine.entry_ref.entry_hash;
                Err(LogReferenceUnknown)
            }
            // A manifest proves no fork, whatever it names.
            _ => {
                let own = Section::Manifest(w.genesis.clone());
                draft = Draft::control(entry::KIND_MANIFEST, [0x99; 32], own);
                Err(ForkProofInvalid)
            }
        };
        let rival = LogBuilder::new(SPACE, 1).sign(&w.m, 1, draft);
        let mut pair = [mine.entry_ref.entry_hash, rival.entry_ref.entry_hash];
        pair.sort_unstable();
        let mut closed = Closed {
            chain: chain(&w.m),
            position: 0,
            entry_hash: entry::chain_genesis(&SPACE, 1, &chain(&w.m)),
            fork: Some(ForkProof {
                fork_position: 1,
                hash_a: pair[0],
                hash_b: pair[1],
            }),
        };
        let closes = |w: &mut World, closed: Closed| {
            w.manifest(Who::O, |m| {
                m.members[1].devices.clear();
                m.closed_chains = vec![closed];
            })
        };
        let by_proof = closes(&mut w, closed);
        let got = w.send_with(&[&by_proof], &[&rival], &|_| Some(64));
        assert_eq!(got, [want.map(|()| by_proof.entry_ref)], "{case}");
        if want.is_err() {
            closed.position = 1;
            closed.entry_hash = mine.entry_ref.entry_hash;
            closed.fork = None;
            let at_head = closes(&mut w, closed);
            assert_eq!(w.send(&at_head), Ok(at_head.entry_ref), "{case}");
        }
    }
}

#[test]
fn check_10_checkpoint() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    assert_eq!(w.send(&point), Ok(point.entry_ref));
    // An editor's checkpoint.
    let mut entry = w.point(2, None).entry;
    entry.chain = chain(&w.m);
    entry.device_certificate_hash = w.m.certificate_hash;
    let head = w.space.head(&chain(&w.m)).unwrap();
    entry.position = head.position + 1;
    entry.prev_entry_hash = head.entry_hash;
    let by_editor = resign(&w.m, &entry);
    assert_eq!(w.send(&by_editor), Err(LogAuthorNotPermitted));
}

#[test]
fn replaces_prefix_1_refused() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let Section::Checkpoint(mut section) = point.entry.section.clone() else {
        unreachable!()
    };
    section.replaces_prefix = REPLACES_PREFIX_SET;
    let draft = Draft::control(entry::KIND_CHECKPOINT, w.mh, Section::Checkpoint(section));
    let replacing = w.sign(Who::O, draft);
    assert_eq!(w.send(&replacing), Err(LogKindNotAccepted));
}

#[test]
fn checkpoint_state_over_the_space_limit() {
    let mut w = world_with(1_000);
    w.write(Who::M);
    let point = w.point(1, None);
    let Section::Checkpoint(mut section) = point.entry.section.clone() else {
        unreachable!()
    };
    section.state_len = 1_001;
    let draft = Draft::control(entry::KIND_CHECKPOINT, w.mh, Section::Checkpoint(section));
    let large = w.sign(Who::O, draft);
    assert_eq!(w.send(&large), Err(CheckpointStateTooLarge));
}

#[test]
fn state_limit_boundary() {
    // One graph stream with one branch: 8 + 16 + 1 + 4 + 96 + 1 bytes.
    let one = 126;
    let mut w = world_with(one);
    w.write(Who::M);
    assert_eq!(w.space.state.total(), one);
    let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x501));
    let second = w.sign(Who::M, draft);
    assert_eq!(w.send(&second), Err(SpaceStateFull));
    assert_eq!(w.space.state.total(), one);
    let mut w = world_with(one - 1);
    let first = w.op(Who::M);
    assert_eq!(w.send(&first), Err(SpaceStateFull));
    // A refused entry is not in the log: its chain did not move.
    assert_eq!(w.space.head(&chain(&w.m)), None);
}

/// An operation of `m` in the `n`th stream of the test.
fn in_stream(w: &mut World, n: u128) -> Signed {
    let mut draft = Draft::ordinary(w.mh, Uuid::from_u128(0x5000 + n), vec![]);
    let place = w.log.head(&chain(&w.m)).position;
    draft.op_id = Some(Uuid::from_u128(0x600 + (n << 32) + u128::from(place)));
    w.sign(Who::M, draft)
}

#[test]
fn a_new_stream_past_the_limit_is_refused() {
    let mut w = world();
    w.space.limit_streams(2);
    for n in 1..=2 {
        let op = in_stream(&mut w, n);
        assert_eq!(w.send(&op), Ok(op.entry_ref), "stream {n}");
    }
    let before = whole(&w.space);
    let third = in_stream(&mut w, 3);
    assert_eq!(w.send(&third), Err(SpaceStreamLimit));
    assert!(
        whole(&w.space) == before,
        "the refused entry left something"
    );
    // The streams there are go on, and still no new one.
    let op = in_stream(&mut w, 1);
    assert_eq!(w.send(&op), Ok(op.entry_ref));
    let third = in_stream(&mut w, 3);
    assert_eq!(w.send(&third), Err(SpaceStreamLimit));
}

#[test]
fn the_stream_limit_comes_before_the_state_limit() {
    // Room for one stream with one branch.
    let mut w = world_with(126);
    let op = in_stream(&mut w, 1);
    assert_eq!(w.send(&op), Ok(op.entry_ref));
    let second = in_stream(&mut w, 2);
    assert_eq!(w.send(&second), Err(SpaceStateFull));
    w.space.limit_streams(1);
    assert_eq!(w.send(&second), Err(SpaceStreamLimit));
}

/// The limits are for new entries: a log accepted under higher ones comes back.
#[test]
fn a_restored_space_over_the_limit_still_restores() {
    let mut w = world();
    for n in 1..=3 {
        let op = in_stream(&mut w, n);
        assert_eq!(w.send(&op), Ok(op.entry_ref));
    }
    w.space.limit_streams(2);
    w.space.state_limit = 126;
    let mut again = w.space.restored(&w.accepted).expect("an open generation");
    assert!(whole(&again) == whole(&w.space));
    // And takes no new stream.
    let fourth = in_stream(&mut w, 4);
    let got = again.append(&[pair_of(&fourth)], &[], &[], &w.certs, &|_| Some(64));
    assert_eq!(got.answers, [Err(SpaceStreamLimit)]);
}

#[test]
fn the_service_limit_is_65_536() {
    let mut w = world();
    assert_eq!(w.space.stream_limit, 65_536);
    let (next, _, _, _) = second_generation(&mut w, 0x7105);
    assert_eq!(next.stream_limit, 65_536);
}

// Requests.

#[test]
fn batch_stops_at_first_rejection() {
    let mut w = world();
    let first = w.op(Who::M);
    let mut ahead = w.log.clone();
    ahead.advance(&first.entry_ref);
    let read = w.op(Who::R);
    let second = ahead.sign(&w.m, 1, Draft::ordinary(w.mh, STREAM, vec![]));
    let answers = w.send_batch(&[&first, &read, &second]);
    assert_eq!(
        answers,
        vec![Ok(first.entry_ref), Err(LogAuthorNotPermitted)]
    );
    assert_eq!(w.space.head(&chain(&w.m)), Some(first.entry_ref));
}

#[test]
fn checkpoint_and_close_are_one_transaction() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    // A close that names an unknown checkpoint: all refused, nothing kept.
    let mut wrong = w.close_after(&point);
    wrong.entry.checkpoint_ref = Some([0x44; 32]);
    let wrong = resign(&w.o, &wrong.entry);
    let genesis = w.next_genesis(&wrong, Who::O);
    assert_eq!(
        w.close_generation(&point, &wrong, &genesis).err(),
        Some(LogReferenceUnknown)
    );
    assert_eq!(w.space.head(&chain(&w.o)).map(|h| h.position), Some(1));
    assert!(w.space.checkpoints.is_empty());
    // The checkpoint alone, then a close alone.
    assert_eq!(w.send(&point), Ok(point.entry_ref));
    let alone = w.close_after(&point);
    let alone = {
        let mut entry = alone.entry;
        let head = w.space.head(&chain(&w.o)).unwrap();
        entry.position = head.position + 1;
        entry.prev_entry_hash = head.entry_hash;
        resign(&w.o, &entry)
    };
    assert_eq!(w.send(&alone), Err(CheckpointMismatch));
    let set = w.space.checkpoints[0].set.clone();
    let prev = (point.entry_ref.entry_hash, set.as_slice());
    // A final checkpoint that leaves a head behind, and a close that names
    // another checkpoint: refused together, nothing kept.
    let behind = w.point(2, Some(prev));
    let elsewhere = {
        let mut entry = w.close_after(&behind).entry;
        entry.checkpoint_ref = Some(point.entry_ref.entry_hash);
        resign(&w.o, &entry)
    };
    let genesis = w.next_genesis(&elsewhere, Who::O);
    assert_eq!(
        w.close_generation(&behind, &elsewhere, &genesis).err(),
        Some(CheckpointMismatch)
    );
    w.write(Who::M);
    let close = w.close_after(&behind);
    let genesis = w.next_genesis(&close, Who::O);
    assert_eq!(
        w.close_generation(&behind, &close, &genesis).err(),
        Some(CheckpointMismatch)
    );
    assert_eq!(w.space.checkpoints.len(), 1);
    // All three, at the heads: the generation is closed.
    let last = w.point(2, Some(prev));
    let close = w.close_after(&last);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&last, &close, &genesis).is_ok());
    let after = w.op(Who::M);
    assert_eq!(w.send(&after), Err(GenerationClosed));
}

#[test]
fn close_follows_its_checkpoint_in_the_same_chain() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let mut draft = Draft::control(entry::KIND_GENERATION_CLOSE, w.mh, Section::GenerationClose);
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let by_other = w.sign(Who::O2, draft);
    let genesis = w.next_genesis(&by_other, Who::O2);
    assert_eq!(
        w.close_generation(&point, &by_other, &genesis).err(),
        Some(CheckpointMismatch)
    );
    assert!(w.space.checkpoints.is_empty());
}

#[test]
fn replay_with_another_signature_is_checked() {
    let mut w = world();
    let op = w.write(Who::M);
    let forged = Signed {
        signature: sign_body(&w.r.key, &op.body),
        ..op.clone()
    };
    assert_eq!(w.send(&forged), Err(SignatureInvalid));
}

#[test]
fn head_for_p08() {
    let mut w = world();
    assert_eq!(w.space.head(&chain(&w.m)), None);
    let op = w.write(Who::M);
    assert_eq!(w.space.head(&chain(&w.m)), Some(op.entry_ref));
}

#[test]
fn a_replayed_checkpoint_closes_only_at_the_heads() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    assert_eq!(w.send(&point), Ok(point.entry_ref));
    w.write(Who::M);
    // The checkpoint again, now behind a head, with a close after it.
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert_eq!(
        w.close_generation(&point, &close, &genesis).err(),
        Some(CheckpointMismatch)
    );
    let after = w.op(Who::M);
    assert_eq!(w.send(&after), Ok(after.entry_ref));
}

#[test]
fn state_size_follows_a_fork_closure_below_the_head() {
    let mut w = world();
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x700));
    let first = w.sign(Who::M, draft);
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x701));
    let second = w.sign(Who::M, draft);
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    // Two branches of one stream.
    assert_eq!(w.space.state.total(), 8 + 16 + 1 + 4 + 96 * 2 + 1);
    // Another entry at position 2 of `m`, and a closure before it.
    let rival = {
        let mut log = w.log.clone();
        log.advance(&first.entry_ref);
        let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
        draft.op_id = Some(Uuid::from_u128(0x702));
        log.sign(&w.m, 1, draft)
    };
    let (hash_a, hash_b) = if second.entry_ref.entry_hash < rival.entry_ref.entry_hash {
        (second.entry_ref.entry_hash, rival.entry_ref.entry_hash)
    } else {
        (rival.entry_ref.entry_hash, second.entry_ref.entry_hash)
    };
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1].devices.clear();
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position: 1,
        entry_hash: first.entry_ref.entry_hash,
        fork: Some(ForkProof {
            fork_position: 2,
            hash_a,
            hash_b,
        }),
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let closing = w.sign(Who::O, draft);
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Ok(closing.entry_ref)]
    );
    // The entry past the closure is not in the next checkpoint's state.
    assert_eq!(w.space.state.total(), 8 + 16 + 1 + 4 + 96 + 1);
}

/// A fork closure of `m`'s segment 1 at `position` after `anchor`, with
/// `pair` the two entries at the next position; `m` leaves the space.
fn fork_closing(w: &mut World, position: u64, anchor: [u8; 32], pair: [&Signed; 2]) -> Signed {
    let (x, y) = (pair[0].entry_ref.entry_hash, pair[1].entry_ref.entry_hash);
    let (hash_a, hash_b) = if x < y { (x, y) } else { (y, x) };
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1].devices.clear();
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position,
        entry_hash: anchor,
        fork: Some(ForkProof {
            fork_position: position + 1,
            hash_a,
            hash_b,
        }),
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    w.sign(Who::O, draft)
}

/// An entry of `m` at the position after `after`, which the server never saw.
fn unseen(w: &World, after: Option<&EntryRef>, op: u128, stream: Uuid) -> Signed {
    let mut log = w.log.clone();
    if let Some(after) = after {
        log.advance(after);
    }
    let mut draft = Draft::ordinary(w.mh, stream, vec![]);
    draft.op_id = Some(Uuid::from_u128(op));
    log.sign(&w.m, 1, draft)
}

#[test]
fn fork_closure_anchor_is_in_the_servers_log() {
    let mut w = world();
    let first = w.write(Who::M);
    // An entry at position 2 the server never took, and a fork after it.
    let anchor = unseen(&w, Some(&first.entry_ref), 0x710, OTHER);
    let a = unseen(&w, Some(&anchor.entry_ref), 0x711, STREAM);
    let b = unseen(&w, Some(&anchor.entry_ref), 0x712, OTHER);
    let closing = fork_closing(&mut w, 2, anchor.entry_ref.entry_hash, [&a, &b]);
    assert_eq!(
        w.send_with(&[&closing], &[&anchor, &a, &b], &|_| Some(64)),
        vec![Err(ForkProofInvalid)]
    );
}

#[test]
fn a_fork_closure_that_would_overfill_the_state_is_refused() {
    // Two roots and a merge of both by `m`, then another root: two branches.
    let mut w = world_with(8 + 16 + 1 + 4 + 96 * 2 + 1);
    let op = |w: &mut World, who: Who, id: u128, parents: Vec<OpRef>| {
        let mut draft = Draft::ordinary(w.mh, STREAM, parents);
        draft.op_id = Some(Uuid::from_u128(id));
        let signed = w.sign(who, draft);
        assert_eq!(w.send(&signed), Ok(signed.entry_ref));
        signed
    };
    let ref_of = |w: &World, id: u128| OpRef {
        device_id: w.o.device_id(),
        op_id: Uuid::from_u128(id),
    };
    op(&mut w, Who::O, 0x720, vec![]);
    op(&mut w, Who::O, 0x721, vec![]);
    let parents = {
        let mut p = vec![ref_of(&w, 0x720), ref_of(&w, 0x721)];
        p.sort_by_key(|r| (r.device_id, r.op_id));
        p
    };
    let merge = op(&mut w, Who::M, 0x722, parents);
    op(&mut w, Who::O, 0x723, vec![]);
    // Without the merge, three branches.
    let rival = {
        let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
        draft.op_id = Some(Uuid::from_u128(0x724));
        LogBuilder::new(SPACE, 1).sign(&w.m, 1, draft)
    };
    let genesis = entry::chain_genesis(&SPACE, 1, &chain(&w.m));
    let closing = fork_closing(&mut w, 0, genesis, [&merge, &rival]);
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Err(SpaceStateFull)]
    );
}

#[test]
fn a_manifest_names_the_current_checkpoint() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    assert_eq!(w.send(&point), Ok(point.entry_ref));
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next.clone()));
    let without = w.sign(Who::O, draft);
    assert_eq!(w.send(&without), Err(ManifestStale));
    let mut draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let named = w.sign(Who::O, draft);
    assert_eq!(w.send(&named), Ok(named.entry_ref));
}

#[test]
fn a_fork_closure_is_not_below_a_manifest_entry() {
    let mut w = world();
    // `o2` signs manifest 2 at position 1 of its chain.
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let second = w.sign(Who::O2, draft);
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    w.mh = second.entry_ref.entry_hash;
    let rival = {
        let mut log = LogBuilder::new(SPACE, 1);
        let mut draft = Draft::ordinary(w.mh, OTHER, vec![]);
        draft.op_id = Some(Uuid::from_u128(0x730));
        log.sign(&w.o2, 1, draft)
    };
    let (x, y) = (second.entry_ref.entry_hash, rival.entry_ref.entry_hash);
    let (hash_a, hash_b) = if x < y { (x, y) } else { (y, x) };
    let mut next = w.genesis.clone();
    next.manifest_seq = 3;
    next.prev_manifest_hash = w.mh;
    next.members[0]
        .devices
        .retain(|d| d.device_id != w.o2.device_id());
    next.closed_chains = vec![Closed {
        chain: chain(&w.o2),
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &chain(&w.o2)),
        fork: Some(ForkProof {
            fork_position: 1,
            hash_a,
            hash_b,
        }),
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let closing = w.sign(Who::O, draft);
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Err(CutBelowHistory)]
    );
}

#[test]
fn a_self_closing_entry_is_covered_with_its_segment() {
    let mut w = world();
    let last = w.write(Who::M);
    // The editor closes its own device's segment.
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1].devices.clear();
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position: last.entry_ref.position,
        entry_hash: last.entry_ref.entry_hash,
        fork: None,
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let closing = w.sign(Who::M, draft);
    assert_eq!(w.send(&closing), Ok(closing.entry_ref));
    w.mh = closing.entry_ref.entry_hash;
    w.write(Who::O);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
}

/// The checkpoint before is older than the manifest by which the device closed
/// its segment, and the frontier after it does not name the chain any more: the
/// set holds that manifest all the same.
#[test]
fn a_closure_let_go_leaves_the_closing_manifest_in_the_set() {
    let mut w = world();
    let last = w.write(Who::M);
    let first = w.point(1, None);
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    let k1 = first.entry_ref.entry_hash;
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1].devices.clear();
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position: last.entry_ref.position,
        entry_hash: last.entry_ref.entry_hash,
        fork: None,
    }];
    let section = Section::Manifest(next.clone());
    let mut draft = Draft::control(entry::KIND_MANIFEST, w.mh, section);
    draft.checkpoint_ref = Some(k1);
    let closing = w.sign(Who::M, draft);
    assert_eq!(w.send(&closing), Ok(closing.entry_ref));
    w.mh = closing.entry_ref.entry_hash;
    next.manifest_seq = 3;
    next.prev_manifest_hash = w.mh;
    next.closed_chains.clear();
    let mut draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    draft.checkpoint_ref = Some(k1);
    let lets_go = w.sign(Who::O, draft);
    assert_eq!(w.send(&lets_go), Ok(lets_go.entry_ref));
    w.mh = lets_go.entry_ref.entry_hash;

    let before = w.space.checkpoints[0].set.clone();
    assert!(!before.contains(&closing.entry_ref));
    let second = w.point(2, Some((k1, &before)));
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    let mut set = before;
    set.extend([first.entry_ref, closing.entry_ref, lets_go.entry_ref]);
    set.sort_by_key(|r| (r.chain, r.position));
    assert_eq!(w.space.checkpoints[1].set, set);
}

#[test]
fn a_frontier_below_a_self_closure_leaves_the_closing_manifest_out_of_the_set() {
    let mut w = world();
    let first = w.write(Who::M);
    let last = w.write(Who::M);
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[1].devices.clear();
    next.closed_chains = vec![Closed {
        chain: chain(&w.m),
        position: last.entry_ref.position,
        entry_hash: last.entry_ref.entry_hash,
        fork: None,
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let closing = w.sign(Who::M, draft);
    assert_eq!(w.send(&closing), Ok(closing.entry_ref));
    w.mh = closing.entry_ref.entry_hash;
    w.write(Who::O);
    let mut frontier = w.frontier();
    for f in frontier.iter_mut() {
        if f.chain == chain(&w.m) {
            *f = first.entry_ref;
        }
    }
    let set = rights::checkpoint_set(&[], &frontier, &w.space).unwrap();
    let admitted: Vec<(EntryRef, &LogEntry)> = set
        .iter()
        .map(|r| (*r, w.space.by_hash(&r.entry_hash).unwrap()))
        .filter(|(_, e)| {
            e.content_kind < 0x80 && rights::check_entry_rights(e, &w.space, &w.space).is_ok()
        })
        .collect();
    let state = compute_state(&admitted, None).encode().unwrap();
    let section = CheckpointSection {
        checkpoint_seq: 1,
        prev_checkpoint_hash: checkpoint::checkpoint_genesis(&SPACE, 1),
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: kdf::sha256(&state),
    };
    let draft = Draft::control(entry::KIND_CHECKPOINT, w.mh, Section::Checkpoint(section));
    let point = w.sign(Who::O, draft);
    assert_eq!(w.send(&point), Err(CheckpointNotClosed));
}

#[test]
fn an_owner_reopening_its_device_is_accepted() {
    let mut w = world();
    // `o2` leaves first: `o` is the only device of the only owner.
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[0]
        .devices
        .retain(|d| d.device_id != w.o2.device_id());
    next.closed_chains = vec![Closed {
        chain: chain(&w.o2),
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, &chain(&w.o2)),
        fork: None,
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next.clone()));
    let second = w.sign(Who::O, draft);
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    w.mh = second.entry_ref.entry_hash;
    // `o` closes its segment right before the manifest and opens the device
    // again in the segment `seq`.
    next.manifest_seq = 3;
    next.prev_manifest_hash = w.mh;
    next.members[0].devices[0].chain_segment = 3;
    next.closed_chains.push(Closed {
        chain: chain(&w.o),
        position: second.entry_ref.position,
        entry_hash: second.entry_ref.entry_hash,
        fork: None,
    });
    next.closed_chains.sort_by_key(|c| c.chain);
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let third = w.sign(Who::O, draft);
    assert_eq!(w.send(&third), Ok(third.entry_ref));
    w.mh = third.entry_ref.entry_hash;
    let op = w.log.sign(&w.o, 3, Draft::ordinary(w.mh, STREAM, vec![]));
    assert_eq!(w.send(&op), Ok(op.entry_ref));
}

#[test]
fn a_replay_of_a_cut_entry_is_log_after_cut_and_the_head_is_the_closure() {
    let mut w = world();
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x740));
    let first = w.sign(Who::M, draft);
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    let mut draft = Draft::ordinary(w.mh, STREAM, vec![]);
    draft.op_id = Some(Uuid::from_u128(0x741));
    let second = w.sign(Who::M, draft);
    assert_eq!(w.send(&second), Ok(second.entry_ref));
    let rival = unseen(&w, Some(&first.entry_ref), 0x742, OTHER);
    let closing = fork_closing(&mut w, 1, first.entry_ref.entry_hash, [&second, &rival]);
    assert_eq!(
        w.send_with(&[&closing], &[&rival], &|_| Some(64)),
        vec![Ok(closing.entry_ref)]
    );
    // The entry the closure cut is no longer the answer it got; the head
    // names the closure, for P08.
    assert_eq!(w.send(&second), Err(LogAfterCut));
    assert_eq!(w.space.head(&chain(&w.m)), Some(first.entry_ref));
    // What stands at or below the closure, and the closing manifest, replay.
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    assert_eq!(w.send(&closing), Ok(closing.entry_ref));
}

#[test]
fn a_closed_generation_answers_generation_closed() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
    let after = w.op(Who::M);
    assert_eq!(w.send(&after), Err(GenerationClosed));
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    let mut draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let manifest = w.sign(Who::O2, draft);
    assert_eq!(w.send(&manifest), Err(GenerationClosed));
}

#[test]
fn a_close_without_the_next_genesis_is_refused() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    assert_eq!(
        w.send_batch(&[&point, &close]),
        vec![Err(CheckpointMismatch), Err(CheckpointMismatch)]
    );
    assert!(w.space.checkpoints.is_empty());
    assert!(w.space.by_hash(&point.entry_ref.entry_hash).is_none());
    // The generation stays open.
    w.write(Who::M);
}

#[test]
fn close_generation_is_one_transaction() {
    // Refused: a genesis not by the author of the close; nothing changes.
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let by_other = w.next_genesis(&close, Who::O2);
    assert_eq!(
        w.close_generation(&point, &close, &by_other).err(),
        Some(LogAuthorNotPermitted)
    );
    assert!(w.space.checkpoints.is_empty());
    assert!(w.space.by_hash(&point.entry_ref.entry_hash).is_none());
    assert!(w.space.by_hash(&close.entry_ref.entry_hash).is_none());
    w.write(Who::M);
    // Taken: generation 1 is closed, generation 2 takes entries under its
    // genesis.
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    let Ok(Closing::Opened(mut next, _)) = w.close_generation(&point, &close, &genesis) else {
        panic!("generation 2 is opened");
    };
    let after = w.op(Who::M);
    assert_eq!(w.send(&after), Err(GenerationClosed));
    assert_eq!(
        next.head(&chain(&w.o)),
        Some(genesis.entry_ref),
        "the genesis of generation 2"
    );
    let mut log = LogBuilder::new(SPACE, 2);
    log.advance(&genesis.entry_ref);
    let op = log.append(
        &w.m,
        1,
        Draft::ordinary(genesis.entry_ref.entry_hash, STREAM, vec![]).in_epoch(2),
    );
    let one = [(&op.body[..], &op.signature[..])];
    let got = next.append(&one, &[], &[], &w.certs, &|_| Some(64));
    assert_eq!(got.answers, vec![Ok(op.entry_ref)]);
    // The base the server put together.
    let base = next.base.as_ref().unwrap();
    assert_eq!(base.anchor(), close.entry_ref.entry_hash);
    assert_eq!(base.point, point.entry);
    assert_eq!(base.close, close.entry);
    assert_eq!(base.point_manifests.len(), 1);
}

/// The genesis of the next generation opens the next epoch with another key:
/// with the epoch before, two more, or the commitment before it is refused,
/// and the generation stays open.
#[test]
fn the_next_generation_opens_the_next_epoch() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let kept = w.genesis.epoch_key_commitment;
    let refused: [fn(&mut ManifestSection, [u8; 32]); 3] = [
        |s, kept| (s.key_epoch, s.epoch_key_commitment) = (1, kept),
        |s, kept| s.epoch_key_commitment = kept,
        |s, _| s.key_epoch = 3,
    ];
    for edit in refused {
        let genesis = w.next_genesis_with(&close, Who::O, |s| edit(s, kept));
        assert_eq!(
            w.close_generation(&point, &close, &genesis).err(),
            Some(ManifestChangeNotPermitted)
        );
    }
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
}

/// The server never meets rule 3 for a revoked device's manifest past its
/// revocation: it names a manifest that no longer holds the device
/// (`transition::tests::a_closure_that_leaves_its_segment_open_is_refused`,
/// `a_closed_segment_is_not_opened_again`), or an old one.
#[test]
fn a_revoked_devices_self_closing_manifest_is_refused_before_rule_3() {
    let mut w = world();
    let first = w.write(Who::M);
    let closure = Closed {
        chain: chain(&w.m),
        position: first.entry_ref.position,
        entry_hash: first.entry_ref.entry_hash,
        fork: None,
    };
    let genesis_hash = w.mh;
    let mut revoking = w.genesis.clone();
    revoking.manifest_seq = 2;
    revoking.prev_manifest_hash = w.mh;
    revoking.members[1].devices.clear();
    revoking.closed_chains = vec![closure];
    let draft = Draft::control(
        entry::KIND_MANIFEST,
        w.mh,
        Section::Manifest(revoking.clone()),
    );
    let revocation = w.sign(Who::O, draft);
    assert_eq!(w.send(&revocation), Ok(revocation.entry_ref));
    w.mh = revocation.entry_ref.entry_hash;
    // `m`'s answer closes itself and takes the reader out as well: under the
    // manifest it knew, and under the current one.
    let mut answer = w.genesis.clone();
    answer.manifest_seq = 2;
    answer.prev_manifest_hash = genesis_hash;
    answer.members[1].devices.clear();
    answer.members[2].devices.clear();
    answer.closed_chains = vec![closure];
    let stale = w.sign(
        Who::M,
        Draft::control(
            entry::KIND_MANIFEST,
            genesis_hash,
            Section::Manifest(answer),
        ),
    );
    assert_eq!(w.send(&stale), Err(ManifestStale));
    let mut answer = revoking;
    answer.manifest_seq = 3;
    answer.prev_manifest_hash = w.mh;
    answer.members[2].devices.clear();
    let current = w.sign(
        Who::M,
        Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(answer)),
    );
    assert_eq!(w.send(&current), Err(LogAuthorNotPermitted));
}

/// An honest self-closure that does more than take the slot out (the owner
/// opens its device again in a new segment) keeps its answer when sent
/// again: its own closure does not cut it.
#[test]
fn a_resent_self_closure_that_reopens_gets_its_answer() {
    let mut w = world();
    let last = w.write(Who::O);
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    next.members[0].devices[0].chain_segment = 2;
    next.closed_chains = vec![Closed {
        chain: chain(&w.o),
        position: last.entry_ref.position,
        entry_hash: last.entry_ref.entry_hash,
        fork: None,
    }];
    let draft = Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next));
    let closing = w.sign(Who::O, draft);
    assert_eq!(w.send(&closing), Ok(closing.entry_ref));
    assert_eq!(w.send(&closing), Ok(closing.entry_ref));
}

fn pair_of(s: &Signed) -> (&[u8], &[u8]) {
    (&s.body, &s.signature)
}

fn genesis_by_editor(w: &World, anchor: &[u8; 32]) -> Signed {
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 2, anchor),
        key_epoch: 2,
        epoch_key_commitment: epoch_commitment(&SPACE, 2),
        module_id: "pim".into(),
        members: vec![Member {
            account_identity_hash: [0xB2; 32],
            identity_generation: 1,
            sources: vec![direct(Role::Owner)],
            devices: vec![slot(&w.m)],
        }],
        closed_chains: vec![],
    };
    LogBuilder::new(SPACE, 2).append(
        &w.m,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        )
        .in_epoch(2),
    )
}

#[test]
fn an_editor_does_not_open_the_next_generation() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    assert_eq!(w.send(&point), Ok(point.entry_ref));
    // An ordinary entry of the editor in the place of the close.
    let b = w.op(Who::M);
    let genesis = genesis_by_editor(&w, &b.entry_ref.entry_hash);
    let got = w.space.close_generation(
        pair_of(&point),
        pair_of(&b),
        pair_of(&genesis),
        &carried(&packages_of(&genesis, 0)),
        &w.certs,
        &|_| Some(64),
    );
    assert!(
        got.is_err(),
        "an editor opened generation 2 as its only owner"
    );
    assert!(!w.space.closed);
}

#[test]
fn replayed_old_entries_do_not_open_the_next_generation() {
    let mut w = world();
    let b = w.write(Who::M);
    let point = w.point(1, None);
    assert_eq!(w.send(&point), Ok(point.entry_ref));
    let genesis = genesis_by_editor(&w, &b.entry_ref.entry_hash);
    let got = w.space.close_generation(
        pair_of(&point),
        pair_of(&b),
        pair_of(&genesis),
        &carried(&packages_of(&genesis, 0)),
        &w.certs,
        &|_| Some(64),
    );
    assert!(got.is_err(), "two replays opened generation 2");
}

#[test]
fn a_closed_generation_is_not_closed_again_with_another_genesis() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
    // Another genesis of the same author: other members.
    let other = w.next_genesis_with(&close, Who::O, |s| s.members.truncate(1));
    assert_ne!(other.entry_ref.entry_hash, genesis.entry_ref.entry_hash);
    let again = w.close_generation(&point, &close, &other);
    assert!(again.is_err(), "a second generation 2 with another genesis");
}

#[test]
fn a_manifest_in_the_place_of_the_point_is_taken_back() {
    let mut w = world();
    w.write(Who::M);
    let mut next = w.genesis.clone();
    next.manifest_seq = 2;
    next.prev_manifest_hash = w.mh;
    let m2 = w.sign(
        Who::O,
        Draft::control(entry::KIND_MANIFEST, w.mh, Section::Manifest(next)),
    );
    let junk = w.op(Who::M);
    let genesis = w.next_genesis(&junk, Who::O);
    let before = w.space.manifests.len();
    let got = w.space.close_generation(
        pair_of(&m2),
        pair_of(&junk),
        pair_of(&genesis),
        &carried(&packages_of(&genesis, 0)),
        &w.certs,
        &|_| Some(64),
    );
    assert!(got.is_err());
    assert!(w.space.by_hash(&m2.entry_ref.entry_hash).is_none());
    assert_eq!(
        w.space.manifests.len(),
        before,
        "the manifest stayed current without its entry"
    );
}

#[test]
fn an_operation_in_the_place_of_the_point_leaves_no_state() {
    let mut w = world();
    w.write(Who::M);
    let before = w.space.state.total();
    let a = w.op(Who::M);
    let junk = w.op(Who::O);
    let genesis = w.next_genesis(&junk, Who::O);
    for _ in 0..3 {
        let got = w.space.close_generation(
            pair_of(&a),
            pair_of(&junk),
            pair_of(&genesis),
            &carried(&packages_of(&genesis, 0)),
            &w.certs,
            &|_| Some(64),
        );
        assert!(got.is_err());
    }
    assert!(w.space.by_hash(&a.entry_ref.entry_hash).is_none());
    assert_eq!(
        w.space.state.total(),
        before,
        "the state size kept a refused entry"
    );
}

#[test]
fn a_closed_generation_answers_its_own_close_as_a_replay() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(matches!(
        w.close_generation(&point, &close, &genesis),
        Ok(Closing::Opened(..))
    ));
    // The same three entries: a replay, no second space of generation 2.
    assert!(matches!(
        w.close_generation(&point, &close, &genesis),
        Ok(Closing::Replayed)
    ));
    // The same bytes with another signature are checked.
    let forged = Signed {
        signature: sign_body(&w.r.key, &genesis.body),
        ..genesis.clone()
    };
    assert_eq!(
        w.close_generation(&point, &close, &forged).err(),
        Some(SignatureInvalid)
    );
    // Another genesis after the same close: the generation is closed.
    let other = w.next_genesis_with(&close, Who::O, |s| s.members.truncate(1));
    assert_eq!(
        w.close_generation(&point, &close, &other).err(),
        Some(GenerationClosed)
    );
}

/// Generation 1 closed over `m`'s operation `op`: the space of generation 2,
/// a builder past its genesis, the genesis and the operation.
fn second_generation(w: &mut World, op: u128) -> (ServerSpace, LogBuilder, Signed, Signed) {
    let mut d = Draft::ordinary(w.mh, STREAM, vec![]);
    d.op_id = Some(Uuid::from_u128(op));
    let first = w.sign(Who::M, d);
    assert_eq!(w.send(&first), Ok(first.entry_ref));
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    let Ok(Closing::Opened(next, _)) = w.close_generation(&point, &close, &genesis) else {
        panic!("generation 2 is opened");
    };
    let mut log = LogBuilder::new(SPACE, 2);
    log.advance(&genesis.entry_ref);
    (*next, log, genesis, first)
}

#[test]
fn an_op_id_of_a_base_branch_is_refused() {
    let mut w = world();
    let (mut next, mut log, genesis, first) = second_generation(&mut w, 0x7101);
    let mh = genesis.entry_ref.entry_hash;
    let send = |next: &mut ServerSpace, s: &Signed| {
        let one = [(&s.body[..], &s.signature[..])];
        let got = next.append(&one, &[], &[], &w.certs, &|_| Some(64));
        got.answers
    };
    // `m`'s operation is a branch of the base: its op id is taken.
    let mut d = Draft::ordinary(mh, STREAM, vec![]).in_epoch(2);
    d.op_id = Some(first.entry.op_id);
    let again = log.sign(&w.m, 1, d);
    assert_eq!(send(&mut next, &again), vec![Err(LogOpIdConflict)]);
    // The op id of the carry, from a member without the owner role: a plain
    // root of the stream, taken.
    let mut d = Draft::ordinary(mh, STREAM, vec![]).in_epoch(2);
    d.content_kind = entry::KIND_SNAPSHOT;
    d.op_id = Some(crate::v2::log::state::carry_op_id(
        &next.base.as_ref().unwrap().anchor(),
        &STREAM,
    ));
    let carry = log.append(&w.m, 1, d);
    assert_eq!(send(&mut next, &carry), vec![Ok(carry.entry_ref)]);
}

#[test]
fn a_base_of_another_anchor_opens_no_space() {
    let mut w = world();
    let (next, _, _, _) = second_generation(&mut w, 0x7102);
    let base = next.base.clone().unwrap();
    assert!(ServerSpace::genesis(SPACE, 2, base.anchor(), Some(base.clone()), 1 << 20).is_ok());
    assert_eq!(
        ServerSpace::genesis(SPACE, 2, [0x42; 32], Some(base.clone()), 1 << 20).err(),
        Some(CheckpointMismatch)
    );
    assert_eq!(
        ServerSpace::genesis(SPACE, 3, base.anchor(), Some(base.clone()), 1 << 20).err(),
        Some(CheckpointMismatch)
    );
    assert_eq!(
        ServerSpace::genesis(Uuid::from_u128(9), 2, base.anchor(), Some(base), 1 << 20).err(),
        Some(CheckpointMismatch)
    );
    assert_eq!(
        ServerSpace::genesis(SPACE, 2, [0x42; 32], None, 1 << 20).err(),
        Some(LogReferenceUnknown)
    );
}

mod grants;
mod packages;
mod restore;
