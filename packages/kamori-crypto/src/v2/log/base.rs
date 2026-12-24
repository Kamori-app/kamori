//! The base of a generation (2b «Открытие следующего поколения», «База
//! поколения»): the last checkpoint `K` of generation `g − 1`, its
//! `generation-close` `X`, the state of `K` and the body of the manifest `K`
//! names. Generation `g` keeps it all its life; a device without the files
//! of `g − 1` checks it by its hashes.

use super::checkpoint::CheckpointState;
use super::entry::{self, LogEntry, Section};
use super::pins::Pins;
use super::transition::CertificateLookup;
use crate::v2::error::ErrorCode;
use crate::v2::kdf;

/// The base of a generation after the first, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationBase {
    /// `X`: the `generation-close` of the generation before.
    pub close: LogEntry,
    /// `K`: the checkpoint `X` follows.
    pub point: LogEntry,
    /// The state of `K`.
    pub state: CheckpointState,
    /// The manifest `K` names, then, in the own store, the one it comes to
    /// on the main branch, if another.
    pub point_manifests: Vec<LogEntry>,
    /// `entry_hash(X)`, the `anchor` of the generation.
    pub(crate) anchor: [u8; 32],
}

impl GenerationBase {
    /// `entry_hash(X)`: the generation's `anchor`.
    pub fn anchor(&self) -> [u8; 32] {
        self.anchor
    }

    /// Whether `K` and `X` name one manifest. In the cloud they do: the server
    /// compares them (2b «Закрытие»). In the own store a closing manifest may
    /// come between them.
    pub(crate) fn one_manifest(&self) -> bool {
        self.close.manifest_hash == self.point.manifest_hash
    }

    /// The commitment to the key of the last epoch of the generation before,
    /// from the manifest `K` names: `verify` checked that it is of the epoch
    /// of `X`, and one epoch has one commitment.
    pub(crate) fn last_commitment(&self) -> Option<[u8; 32]> {
        match &self.point_manifests.first()?.section {
            Section::Manifest(m) => Some(m.epoch_key_commitment),
            _ => None,
        }
    }

    /// Checks a base given as bytes, each signed entry as `(body,
    /// signature)`, against `anchor`. `previous_pins` are the pins of
    /// generation `g − 1`, when the device has them. That `K` and `X` name one
    /// manifest is a rule of the cloud alone, checked where the profile is
    /// known (`one_manifest`).
    pub fn verify(
        anchor: &[u8; 32],
        close: (&[u8], &[u8]),
        point: (&[u8], &[u8]),
        state: &[u8],
        point_manifests: &[&[u8]],
        previous_pins: Option<&Pins>,
        certificates: &dyn CertificateLookup,
    ) -> Result<GenerationBase, ErrorCode> {
        let close = signed_entry(close, certificates)?;
        let point = signed_entry(point, certificates)?;
        let point_hash = entry::entry_hash(point.1);
        // `X` is the close of `K`, right after it in its chain.
        let follows = matches!(close.0.section, Section::GenerationClose)
            && close.0.checkpoint_ref == Some(point_hash)
            && close.0.prev_entry_hash == point_hash
            && close.0.chain == point.0.chain
            && point.0.position.checked_add(1) == Some(close.0.position)
            && close.0.space_id == point.0.space_id
            && close.0.log_generation == point.0.log_generation;
        let Section::Checkpoint(section) = &point.0.section else {
            return Err(ErrorCode::CheckpointMismatch);
        };
        if entry::entry_hash(close.1) != *anchor
            || !follows
            || section.state_len != state.len() as u64
            || section.state_sha256 != kdf::sha256(state)
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
        // The manifest `K` names; in the own store, the one on the main
        // branch beside it, which the pins of `g − 1` hold when the device
        // has them.
        let manifests = match point_manifests {
            [named] => vec![manifest_entry(named)?],
            [named, main] => vec![manifest_entry(named)?, manifest_entry(main)?],
            _ => return Err(ErrorCode::CheckpointMismatch),
        };
        if entry::entry_hash(point_manifests[0]) != point.0.manifest_hash {
            return Err(ErrorCode::CheckpointMismatch);
        }
        // It is of the epoch `X` is in: the next genesis is checked against
        // the epoch of `X` and the commitment of this manifest.
        if !matches!(&manifests[0].section, Section::Manifest(m) if m.key_epoch == close.0.key_epoch)
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
        if let (Some(pins), Some(main)) = (previous_pins, manifests.get(1)) {
            let held = match &main.section {
                Section::Manifest(m) => (m.manifest_seq, entry::entry_hash(point_manifests[1])),
                _ => return Err(ErrorCode::CheckpointMismatch),
            };
            if !pins.manifests.contains(&held) {
                return Err(ErrorCode::CheckpointMismatch);
            }
        }
        Ok(GenerationBase {
            close: close.0,
            point: point.0,
            state: CheckpointState::parse(state)?,
            point_manifests: manifests,
            anchor: *anchor,
        })
    }
}

/// The entry of `(body, signature)`, its signature checked with the
/// certificate it names.
fn signed_entry<'a>(
    (body, signature): (&'a [u8], &[u8]),
    certificates: &dyn CertificateLookup,
) -> Result<(LogEntry, &'a [u8]), ErrorCode> {
    let parsed = LogEntry::parse(body)?;
    let certificate = certificates
        .certificate(&parsed.device_certificate_hash)
        .ok_or(ErrorCode::LogReferenceUnknown)?;
    if certificate.device_id != parsed.chain.device_id {
        return Err(ErrorCode::LogAuthorNotPermitted);
    }
    Ok((
        entry::verify_entry(&certificate.sig_public_key, body, signature)?,
        body,
    ))
}

/// A manifest entry's body; anything else does not match the base.
fn manifest_entry(body: &[u8]) -> Result<LogEntry, ErrorCode> {
    match LogEntry::parse(body) {
        Ok(e) if matches!(e.section, Section::Manifest(_)) => Ok(e),
        _ => Err(ErrorCode::CheckpointMismatch),
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::v2::error::ErrorCode::*;
    use crate::v2::identity::DeviceCertificate;
    use crate::v2::kdf;
    use crate::v2::log::checkpoint::{self, CheckpointSection, REPLACES_PREFIX_NONE};
    use crate::v2::log::entry::{self, ChainId, Section};
    use crate::v2::log::manifest::{
        self, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
    };
    use crate::v2::log::pins::{Finality, GenesisSource};
    use crate::v2::log::state::compute_state;
    use crate::v2::log::testkit::{Draft, LogBuilder, Signed, Signer, epoch_commitment, sign_body};
    use crate::v2::tlv::Tlv;

    const SPACE: Uuid = Uuid::from_u128(1);
    const STREAM: Uuid = Uuid::from_u128(0x50);

    struct Certs(Vec<DeviceCertificate>);

    impl CertificateLookup for Certs {
        fn certificate(&self, hash: &[u8; 32]) -> Option<&DeviceCertificate> {
            self.0.iter().find(|c| c.hash() == *hash)
        }
    }

    /// Generation 1 of owner `o`: its genesis, an operation, the last
    /// checkpoint over both chains and the close; a second manifest of seq
    /// 2 for the own store's second body.
    struct Closed {
        o: Signer,
        certs: Certs,
        genesis: Signed,
        second: Signed,
        point: Signed,
        close: Signed,
        state: Vec<u8>,
    }

    fn chain(s: &Signer) -> ChainId {
        ChainId {
            device_id: s.device_id(),
            chain_segment: 1,
        }
    }

    fn closed() -> Closed {
        let o = Signer::new(1, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
        let section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
            key_epoch: 1,
            epoch_key_commitment: epoch_commitment(&SPACE, 1),
            module_id: "pim".into(),
            members: vec![Member {
                account_identity_hash: [0xA1; 32],
                identity_generation: 1,
                sources: vec![Source {
                    kind: SourceKind::Direct,
                    role: Role::Owner,
                    category_space_id: None,
                }],
                devices: vec![DeviceSlot {
                    device_id: o.device_id(),
                    chain_segment: 1,
                    device_certificate_hash: o.certificate_hash,
                }],
            }],
            closed_chains: vec![],
        };
        let mut log = LogBuilder::new(SPACE, 1);
        let genesis = log.append(
            &o,
            1,
            Draft::control(
                entry::KIND_MANIFEST,
                section.prev_manifest_hash,
                Section::Manifest(section.clone()),
            ),
        );
        let mh = genesis.entry_ref.entry_hash;
        let op = log.append(&o, 1, Draft::ordinary(mh, STREAM, vec![]));
        let state = compute_state(&[(op.entry_ref, &op.entry)], None)
            .encode()
            .unwrap();
        let point_section = CheckpointSection {
            checkpoint_seq: 1,
            prev_checkpoint_hash: checkpoint::checkpoint_genesis(&SPACE, 1),
            frontier: vec![log.head(&chain(&o))],
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        };
        let point = log.append(
            &o,
            1,
            Draft::control(
                entry::KIND_CHECKPOINT,
                mh,
                Section::Checkpoint(point_section),
            ),
        );
        let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
        d.checkpoint_ref = Some(point.entry_ref.entry_hash);
        let close = log.append(&o, 1, d);
        // Another manifest of seq 2, signed aside: the body of a manifest
        // on the main branch.
        let mut next = section;
        next.manifest_seq = 2;
        next.prev_manifest_hash = mh;
        let second = log.clone().append(
            &o,
            1,
            Draft::control(entry::KIND_MANIFEST, mh, Section::Manifest(next)),
        );
        Closed {
            certs: Certs(vec![o.certificate.clone()]),
            o,
            genesis,
            second,
            point,
            close,
            state,
        }
    }

    fn pair(s: &Signed) -> (&[u8], &[u8]) {
        (&s.body, &s.signature)
    }

    /// The pins of generation 1 that hold `held` as candidates.
    fn previous_pins(c: &Closed, held: &[&Signed]) -> Pins {
        let g = c.genesis.entry_ref.entry_hash;
        let mut manifests = vec![(1, g)];
        manifests.extend(held.iter().map(|s| match &s.entry.section {
            Section::Manifest(m) => (m.manifest_seq, s.entry_ref.entry_hash),
            _ => unreachable!("a manifest"),
        }));
        manifests.sort();
        manifests.dedup();
        Pins {
            space_id: SPACE,
            log_generation: 1,
            anchor: [0; 32],
            genesis_source: GenesisSource::OwnCreation,
            trusted_genesis: g,
            manifests,
            acknowledged: vec![],
            chain_heads: vec![],
            checkpoint: None,
            generation_close: Some((c.close.entry_ref.entry_hash, Finality::Preliminary)),
            ext: Tlv::default(),
        }
    }

    fn check(
        c: &Closed,
        anchor: &[u8; 32],
        point: &Signed,
        close: &Signed,
        state: &[u8],
        manifests: &[&[u8]],
        pins: Option<&Pins>,
    ) -> Result<GenerationBase, ErrorCode> {
        GenerationBase::verify(
            anchor,
            pair(close),
            pair(point),
            state,
            manifests,
            pins,
            &c.certs,
        )
    }

    fn resign(signer: &Signer, e: &LogEntry) -> Signed {
        let body = e.encode().unwrap();
        let signature = sign_body(&signer.key, &body);
        let entry_ref = e.entry_ref(entry::entry_hash(&body));
        Signed {
            entry: e.clone(),
            body,
            signature,
            entry_ref,
        }
    }

    #[test]
    fn a_base_is_checked_by_its_hashes() {
        let c = closed();
        let anchor = c.close.entry_ref.entry_hash;
        let g: &[u8] = &c.genesis.body;
        let base = check(&c, &anchor, &c.point, &c.close, &c.state, &[g], None).unwrap();
        assert_eq!(base.anchor(), anchor);
        assert_eq!(base.close, c.close.entry);
        assert_eq!(base.point, c.point.entry);
        assert_eq!(base.state, CheckpointState::parse(&c.state).unwrap());
        assert_eq!(base.point_manifests, vec![c.genesis.entry.clone()]);
        assert_eq!(base.last_commitment(), Some(epoch_commitment(&SPACE, 1)));
        // With the pins of generation 1 that hold the second body.
        let held = previous_pins(&c, &[&c.second]);
        let s: &[u8] = &c.second.body;
        assert!(
            check(
                &c,
                &anchor,
                &c.point,
                &c.close,
                &c.state,
                &[g, s],
                Some(&held)
            )
            .is_ok()
        );
        let mismatch = Err(CheckpointMismatch);
        // Another anchor.
        assert_eq!(
            check(&c, &[0x55; 32], &c.point, &c.close, &c.state, &[g], None),
            mismatch
        );
        // `X` names another checkpoint.
        let mut e = c.close.entry.clone();
        e.checkpoint_ref = Some([0x44; 32]);
        let other = resign(&c.o, &e);
        let a = other.entry_ref.entry_hash;
        assert_eq!(
            check(&c, &a, &c.point, &other, &c.state, &[g], None),
            mismatch
        );
        // `X` in another epoch than the manifest `K` names: the genesis is
        // checked against both.
        let mut e = c.close.entry.clone();
        e.key_epoch = 2;
        let other = resign(&c.o, &e);
        let a = other.entry_ref.entry_hash;
        assert_eq!(
            check(&c, &a, &c.point, &other, &c.state, &[g], None),
            mismatch
        );
        // `X` not right after `K` in its chain.
        let mut gap = LogBuilder::new(SPACE, 1);
        gap.advance(&c.point.entry_ref);
        let _between = gap.append(
            &c.o,
            1,
            Draft::ordinary(c.genesis.entry_ref.entry_hash, STREAM, vec![]),
        );
        let mut d = Draft::control(
            entry::KIND_GENERATION_CLOSE,
            c.genesis.entry_ref.entry_hash,
            Section::GenerationClose,
        );
        d.checkpoint_ref = Some(c.point.entry_ref.entry_hash);
        let late = gap.append(&c.o, 1, d);
        assert_ne!(late.entry.prev_entry_hash, c.point.entry_ref.entry_hash);
        let a = late.entry_ref.entry_hash;
        assert_eq!(
            check(&c, &a, &c.point, &late, &c.state, &[g], None),
            mismatch
        );
        // A state one byte longer, a state with another byte.
        let mut longer = c.state.clone();
        longer.push(0);
        assert_eq!(
            check(&c, &anchor, &c.point, &c.close, &longer, &[g], None),
            mismatch
        );
        let mut changed = c.state.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(
            check(&c, &anchor, &c.point, &c.close, &changed, &[g], None),
            mismatch
        );
        // The body of another manifest first; three bodies.
        assert_eq!(
            check(&c, &anchor, &c.point, &c.close, &c.state, &[s], None),
            mismatch
        );
        assert_eq!(
            check(&c, &anchor, &c.point, &c.close, &c.state, &[g, s, s], None),
            mismatch
        );
        assert_eq!(
            check(&c, &anchor, &c.point, &c.close, &c.state, &[], None),
            mismatch
        );
        // A second body the pins of generation 1 do not hold.
        let without = previous_pins(&c, &[]);
        assert_eq!(
            check(
                &c,
                &anchor,
                &c.point,
                &c.close,
                &c.state,
                &[g, s],
                Some(&without)
            ),
            mismatch
        );
        // Another key's signature under `K`.
        let stranger = Signer::new(9, [0xA1; 32], Uuid::from_u128(0x10), &["pim"]);
        let forged = Signed {
            signature: sign_body(&stranger.key, &c.point.body),
            ..c.point.clone()
        };
        assert_eq!(
            check(&c, &anchor, &forged, &c.close, &c.state, &[g], None),
            Err(SignatureInvalid)
        );
        // An unknown certificate.
        let none = Certs(vec![]);
        assert_eq!(
            GenerationBase::verify(
                &anchor,
                pair(&c.close),
                pair(&c.point),
                &c.state,
                &[g],
                None,
                &none
            ),
            Err(LogReferenceUnknown)
        );
    }

    /// The commitment of the last epoch is of the manifest `K` names, not of
    /// the second body.
    #[test]
    fn the_last_commitment_is_of_the_manifest_of_the_point() {
        let c = closed();
        let anchor = c.close.entry_ref.entry_hash;
        let mut second = c.second.entry.clone();
        let Section::Manifest(section) = &mut second.section else {
            unreachable!()
        };
        section.epoch_key_commitment = [9; 32];
        let second = second.encode().unwrap();
        let bodies: [&[u8]; 2] = [&c.genesis.body, &second];
        let base = check(&c, &anchor, &c.point, &c.close, &c.state, &bodies, None).unwrap();
        assert_eq!(base.last_commitment(), Some(epoch_commitment(&SPACE, 1)));
    }

    #[test]
    fn a_second_manifest_body_is_taken_with_the_base_without_pins() {
        let c = closed();
        let anchor = c.close.entry_ref.entry_hash;
        let (g, s): (&[u8], &[u8]) = (&c.genesis.body, &c.second.body);
        let base = check(&c, &anchor, &c.point, &c.close, &c.state, &[g, s], None).unwrap();
        assert_eq!(
            base.point_manifests,
            vec![c.genesis.entry.clone(), c.second.entry.clone()]
        );
    }
}
