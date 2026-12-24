//! The pins of a space (2b «Закрепления (`Pins`)»): what a device keeps about
//! one generation between sessions, as bytes. Parsing knows no profile; the
//! check when the pins are loaded does.

use uuid::Uuid;

use super::bounds::{FRONTIER_MAX, PINS_ACKNOWLEDGED_MAX, PINS_MANIFEST_MAX};
use super::entry::{ENTRY_REF_KEY_LEN, EntryRef, KIND_MANIFEST, LogEntry, Section, check_ext};
use super::manifest::{self, ascending};
use super::transition::Profile;
use crate::v2::codec::{self, Reader, Writer};
use crate::v2::error::ErrorCode;
use crate::v2::tlv::Tlv;

/// The only version of the pins' format.
pub const PINS_VERSION: u8 = 0x01;

/// Where the trust in the manifest of seq 1 came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GenesisSource {
    /// The device signed the genesis itself.
    OwnCreation = 0x01,
    /// The invitation named it.
    Invitation = 0x02,
    /// Another own device or a trust export handed the pins over (document 3).
    TrustTransfer = 0x03,
    /// The pinned closure of generation `g − 1` named it.
    GenerationSuccession = 0x04,
}

impl GenesisSource {
    fn from_u8(value: u8) -> GenesisSource {
        match value {
            0x01 => GenesisSource::OwnCreation,
            0x02 => GenesisSource::Invitation,
            0x03 => GenesisSource::TrustTransfer,
            _ => GenesisSource::GenerationSuccession,
        }
    }
}

/// Whether a pinned `generation-close` may still be undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Finality {
    Preliminary = 0x01,
    Final = 0x02,
}

/// The pins of one generation of one space. Lists are kept in wire order:
/// `manifests` and `acknowledged` ascending by the whole element,
/// `chain_heads` by chain, one head a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pins {
    pub space_id: Uuid,
    pub log_generation: u32,
    /// Zero in generation 1, else the `entry_hash` of the `generation-close`
    /// of generation `g − 1`.
    pub anchor: [u8; 32],
    pub genesis_source: GenesisSource,
    /// The `manifest_hash` of the manifest of seq 1; a candidate of seq 1.
    pub trusted_genesis: [u8; 32],
    /// The candidates: `manifest_seq` and `manifest_hash`.
    pub manifests: Vec<(u64, [u8; 32])>,
    /// The manifests whose alarm the person lifted with «continue».
    pub acknowledged: Vec<[u8; 32]>,
    pub chain_heads: Vec<EntryRef>,
    /// `checkpoint_seq` and `checkpoint_hash` of the last accepted checkpoint.
    pub checkpoint: Option<(u64, [u8; 32])>,
    /// The `entry_hash` of the pinned closure of this generation.
    pub generation_close: Option<([u8; 32], Finality)>,
    pub ext: Tlv,
}

impl Pins {
    /// The bytes of these pins; refuses, with the parser's code, what
    /// [`Pins::parse`] refuses.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        self.check()?;
        Ok(self.write())
    }

    /// Strict parse of the pins' bytes, whatever the profile.
    pub fn parse(bytes: &[u8]) -> Result<Pins, ErrorCode> {
        let mut r = Reader::new(bytes);
        r.enumeration(&[PINS_VERSION])?;
        let space_id = r.uuid()?;
        let log_generation = r.counter()?;
        let anchor = read_hash(&mut r)?;
        let genesis_source = GenesisSource::from_u8(r.enumeration(&[0x01, 0x02, 0x03, 0x04])?);
        let trusted_genesis = read_hash(&mut r)?;
        let manifests = r.list(PINS_MANIFEST_MAX, |r| Ok((r.counter64()?, read_hash(r)?)))?;
        let acknowledged = r.list(PINS_ACKNOWLEDGED_MAX, read_hash)?;
        let chain_heads = r.keyed_list(FRONTIER_MAX, ENTRY_REF_KEY_LEN, EntryRef::read)?;
        let checkpoint = r.optional(|r| Ok((r.counter64()?, read_hash(r)?)))?;
        let generation_close = r.optional(|r| {
            let entry_hash = read_hash(r)?;
            let finality = match r.enumeration(&[0x01, 0x02])? {
                0x01 => Finality::Preliminary,
                _ => Finality::Final,
            };
            Ok((entry_hash, finality))
        })?;
        let ext = r.ext(&[])?;
        r.finish()?;
        let pins = Pins {
            space_id,
            log_generation,
            anchor,
            genesis_source,
            trusted_genesis,
            manifests,
            acknowledged,
            chain_heads,
            checkpoint,
            generation_close,
            ext,
        };
        pins.check()?;
        codec::check_canonical(bytes, &pins.write())?;
        Ok(pins)
    }

    /// The pins of a device that signed the genesis of generation 1 itself
    /// (`OwnCreation`): the genesis as the only candidate, no heads yet. The
    /// own store's genesis holds exactly one account, the own one (2b
    /// «Доверие к составу `seq 1`», M1); otherwise no pins are made.
    pub fn created(
        profile: Profile,
        genesis: &LogEntry,
        genesis_hash: [u8; 32],
        own_account: &[u8; 32],
    ) -> Result<Pins, ErrorCode> {
        let Section::Manifest(section) = &genesis.section else {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        };
        let start = manifest::manifest_genesis(&genesis.space_id, genesis.log_generation, &[0; 32]);
        if genesis.content_kind != KIND_MANIFEST
            || genesis.log_generation != 1
            || genesis.manifest_hash != start
            || section.manifest_seq != 1
        {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        let own_only = matches!(section.members.as_slice(),
            [only] if only.account_identity_hash == *own_account);
        if profile == Profile::OwnStore && !own_only {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        let pins = Pins {
            space_id: genesis.space_id,
            log_generation: 1,
            anchor: [0; 32],
            genesis_source: GenesisSource::OwnCreation,
            trusted_genesis: genesis_hash,
            manifests: vec![(1, genesis_hash)],
            acknowledged: Vec::new(),
            chain_heads: Vec::new(),
            checkpoint: None,
            generation_close: None,
            ext: Tlv::default(),
        };
        pins.check()?;
        Ok(pins)
    }

    /// The pins of generation `g + 1` that the pinned close of `previous`
    /// hands over (`GenerationSuccession`): its genesis `genesis_hash` the
    /// only candidate, no heads yet. `Err(LogReferenceUnknown)` without a
    /// pinned close.
    pub fn succeeding(previous: &Pins, genesis_hash: [u8; 32]) -> Result<Pins, ErrorCode> {
        let (anchor, _) = previous
            .generation_close
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        let log_generation = previous
            .log_generation
            .checked_add(1)
            .ok_or(ErrorCode::EncodingNonCanonical)?;
        let pins = Pins {
            space_id: previous.space_id,
            log_generation,
            anchor,
            genesis_source: GenesisSource::GenerationSuccession,
            trusted_genesis: genesis_hash,
            manifests: vec![(1, genesis_hash)],
            acknowledged: Vec::new(),
            chain_heads: Vec::new(),
            checkpoint: None,
            generation_close: None,
            ext: Tlv::default(),
        };
        pins.check()?;
        Ok(pins)
    }

    /// The check when pins are loaded to read `space_id` in `log_generation`
    /// after `anchor`: they are of that generation, and the cloud's pins hold
    /// at most the genesis and the last manifest, no lifted alarm and no
    /// preliminary closure.
    pub fn check_for(
        &self,
        profile: Profile,
        space_id: &Uuid,
        log_generation: u32,
        anchor: &[u8; 32],
    ) -> Result<(), ErrorCode> {
        let foreign = self.space_id != *space_id
            || self.log_generation != log_generation
            || self.anchor != *anchor;
        let cloud_only = profile == Profile::Cloud
            && (self.manifests.len() > 2
                || self.manifests.windows(2).any(|pair| pair[0].0 == pair[1].0)
                || !self.acknowledged.is_empty()
                || matches!(self.generation_close, Some((_, Finality::Preliminary))));
        if foreign || cloud_only {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        Ok(())
    }

    /// What no pins may hold, beyond what the reader refuses by itself: the
    /// limits first, so that the code does not depend on the order of checks.
    pub(crate) fn check(&self) -> Result<(), ErrorCode> {
        if self.manifests.len() > PINS_MANIFEST_MAX
            || self.acknowledged.len() > PINS_ACKNOWLEDGED_MAX
            || self.chain_heads.len() > FRONTIER_MAX
        {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        let zero_anchor = self.anchor == [0; 32];
        if self.space_id.is_nil()
            || self.log_generation == 0
            || zero_anchor != (self.log_generation == 1)
            || self.manifests.iter().any(|(seq, _)| *seq == 0)
            || !self.manifests.contains(&(1, self.trusted_genesis))
            || self
                .chain_heads
                .iter()
                .any(|r| r.chain.device_id.is_nil() || r.chain.chain_segment == 0)
            || self.checkpoint.is_some_and(|(seq, _)| seq == 0)
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        ascending(self.manifests.iter())?;
        ascending(self.acknowledged.iter())?;
        ascending(self.chain_heads.iter().map(|r| r.chain))?;
        check_ext(&self.ext)
    }

    /// The fields in order, lists as they stand; [`Pins::check`] makes this
    /// the canonical encoding.
    pub(crate) fn write(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(PINS_VERSION)
            .fixed(self.space_id.as_bytes())
            .u32(self.log_generation)
            .fixed(&self.anchor)
            .u8(self.genesis_source as u8)
            .fixed(&self.trusted_genesis)
            .u32(count(self.manifests.len()));
        for (seq, hash) in &self.manifests {
            w.u64(*seq).fixed(hash);
        }
        w.u32(count(self.acknowledged.len()));
        for hash in &self.acknowledged {
            w.fixed(hash);
        }
        w.u32(count(self.chain_heads.len()));
        for head in &self.chain_heads {
            head.write(&mut w);
        }
        w.optional(self.checkpoint.as_ref(), |w, (seq, hash)| {
            w.u64(*seq).fixed(hash);
        })
        .optional(self.generation_close.as_ref(), |w, (hash, finality)| {
            w.fixed(hash).u8(*finality as u8);
        })
        .ext(&self.ext);
        w.finish()
    }
}

fn count(len: usize) -> u32 {
    u32::try_from(len).expect("a list fits u32")
}

fn read_hash(r: &mut Reader<'_>) -> Result<[u8; 32], ErrorCode> {
    Ok(r.fixed(32)?.try_into().expect("32 bytes"))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::v2::error::ErrorCode;
    use crate::v2::log::bounds::{FRONTIER_MAX, PINS_ACKNOWLEDGED_MAX, PINS_MANIFEST_MAX};
    use crate::v2::log::entry::{ChainId, EntryRef};
    use crate::v2::log::testkit::pins_bytes;
    use crate::v2::log::transition::Profile;
    use crate::v2::tlv::Tlv;

    const GENESIS: [u8; 32] = [0x61; 32];
    const ANCHOR: [u8; 32] = [0xA7; 32];

    fn space() -> Uuid {
        Uuid::from_u128(0x5ACE)
    }

    /// Generation 1, the genesis as the only candidate, nothing else.
    fn minimal() -> Pins {
        Pins {
            space_id: space(),
            log_generation: 1,
            anchor: [0; 32],
            genesis_source: GenesisSource::OwnCreation,
            trusted_genesis: GENESIS,
            manifests: vec![(1, GENESIS)],
            acknowledged: vec![],
            chain_heads: vec![],
            checkpoint: None,
            generation_close: None,
            ext: Tlv::default(),
        }
    }

    fn head(n: u128) -> EntryRef {
        EntryRef {
            chain: ChainId {
                device_id: Uuid::from_u128(n),
                chain_segment: 1,
            },
            position: 3,
            entry_hash: [0xE0; 32],
        }
    }

    fn hash(n: usize) -> [u8; 32] {
        let mut hash = [0x11; 32];
        hash[..8].copy_from_slice(&(n as u64).to_be_bytes());
        hash
    }

    /// Generation 2 of the own store: three levels of candidates, a fork at
    /// level 2, a lifted alarm, two heads, a checkpoint and a closure.
    fn own_store(finality: Finality) -> Pins {
        Pins {
            space_id: space(),
            log_generation: 2,
            anchor: ANCHOR,
            genesis_source: GenesisSource::GenerationSuccession,
            trusted_genesis: GENESIS,
            manifests: vec![
                (1, GENESIS),
                (2, [0x02; 32]),
                (2, [0x03; 32]),
                (3, [0x04; 32]),
            ],
            acknowledged: vec![[0x03; 32]],
            chain_heads: vec![head(1), head(2)],
            checkpoint: Some((2, [0xC1; 32])),
            generation_close: Some(([0xC2; 32], finality)),
            ext: Tlv::default(),
        }
    }

    fn cloud(manifests: Vec<(u64, [u8; 32])>) -> Pins {
        Pins {
            log_generation: 2,
            anchor: ANCHOR,
            manifests,
            ..minimal()
        }
    }

    fn check(p: &Pins, profile: Profile) -> Result<(), ErrorCode> {
        p.check_for(profile, &space(), 2, &ANCHOR)
    }

    #[test]
    fn succeeding_pins_name_the_pinned_close() {
        let mut previous = minimal();
        assert_eq!(
            Pins::succeeding(&previous, [0x62; 32]),
            Err(ErrorCode::LogReferenceUnknown)
        );
        previous.generation_close = Some(([0xC2; 32], Finality::Preliminary));
        let next = Pins::succeeding(&previous, [0x62; 32]).unwrap();
        assert_eq!(next.space_id, previous.space_id);
        assert_eq!(next.log_generation, 2);
        assert_eq!(next.anchor, [0xC2; 32]);
        assert_eq!(next.genesis_source, GenesisSource::GenerationSuccession);
        assert_eq!(next.trusted_genesis, [0x62; 32]);
        assert_eq!(next.manifests, vec![(1, [0x62; 32])]);
        assert!(next.acknowledged.is_empty() && next.chain_heads.is_empty());
        assert_eq!((next.checkpoint, next.generation_close), (None, None));
        assert_eq!(
            next.check_for(Profile::OwnStore, &space(), 2, &[0xC2; 32]),
            Ok(())
        );
        // A final close hands over the same.
        previous.generation_close = Some(([0xC2; 32], Finality::Final));
        assert_eq!(Pins::succeeding(&previous, [0x62; 32]), Ok(next));
    }

    #[test]
    fn pins_sizes() {
        let mut p = minimal(); // one candidate (the genesis), the rest empty
        assert_eq!(p.encode().unwrap().len(), 104 + 40);
        p.acknowledged.push([0xAC; 32]);
        assert_eq!(p.encode().unwrap().len(), 104 + 40 + 32);
        p.chain_heads.push(head(1));
        assert_eq!(p.encode().unwrap().len(), 104 + 40 + 32 + 64);
        p.checkpoint = Some((1, [0xC1; 32]));
        p.generation_close = Some(([0xC2; 32], Finality::Preliminary));
        assert_eq!(p.encode().unwrap().len(), 104 + 40 + 32 + 64 + 40 + 33);
        assert_eq!(p.encode().unwrap()[0], 0x01);
        assert_eq!(PINS_VERSION, 0x01);
    }

    #[test]
    fn pins_round_trip() {
        let invited = Pins {
            genesis_source: GenesisSource::Invitation,
            ..cloud(vec![(1, GENESIS), (7, [0x07; 32])])
        };
        let all = [
            cloud(vec![(1, GENESIS)]),
            cloud(vec![(1, GENESIS), (5, [0x05; 32])]),
            invited,
            own_store(Finality::Preliminary),
            own_store(Finality::Final),
        ];
        for p in all {
            let bytes = p.encode().unwrap();
            // The checked encoding is the plain one: lists in their order.
            assert_eq!(bytes, pins_bytes(&p));
            assert_eq!(Pins::parse(&bytes), Ok(p));
        }
    }

    #[test]
    fn pins_reject_bad_bytes() {
        use ErrorCode::*;
        let refused = |p: &Pins, code: ErrorCode| {
            assert_eq!(Pins::parse(&pins_bytes(p)), Err(code), "{p:?}");
            assert_eq!(p.encode(), Err(code), "{p:?}");
        };
        let patched = |p: &Pins, at: usize, byte: u8| {
            let mut bytes = p.encode().unwrap();
            let at = if at == usize::MAX {
                bytes.len() - 5
            } else {
                at
            };
            bytes[at] = byte;
            Pins::parse(&bytes)
        };
        // Version, genesis source, finality.
        assert_eq!(patched(&minimal(), 0, 0x02), Err(EncodingUnknownEnum));
        assert_eq!(patched(&minimal(), 53, 0x05), Err(EncodingUnknownEnum));
        assert_eq!(patched(&minimal(), 53, 0x00), Err(EncodingUnknownEnum));
        let closed = own_store(Finality::Final);
        assert_eq!(patched(&closed, usize::MAX, 0x02), Ok(closed.clone()));
        assert_eq!(patched(&closed, usize::MAX, 0x03), Err(EncodingUnknownEnum));
        // The trusted genesis is not a candidate of seq 1.
        let mut p = minimal();
        p.manifests = vec![(1, [0x62; 32])];
        refused(&p, EncodingNonCanonical);
        p.manifests = vec![];
        refused(&p, EncodingNonCanonical);
        p.manifests = vec![(2, GENESIS)];
        refused(&p, EncodingNonCanonical);
        // Order and repeats.
        let mut p = minimal();
        p.manifests = vec![(2, [0x02; 32]), (1, GENESIS)];
        refused(&p, EncodingNonCanonical);
        p.manifests = vec![(1, GENESIS), (1, GENESIS)];
        refused(&p, EncodingNonCanonical);
        let mut p = minimal();
        p.acknowledged = vec![[0x02; 32], [0x01; 32]];
        refused(&p, EncodingNonCanonical);
        let mut p = minimal();
        let mut again = head(1);
        again.position = 4;
        p.chain_heads = vec![head(1), again];
        refused(&p, EncodingNonCanonical);
        // Zero counters.
        let mut p = minimal();
        p.log_generation = 0;
        refused(&p, EncodingNonCanonical);
        let mut p = minimal();
        p.manifests = vec![(0, [0x00; 32]), (1, GENESIS)];
        refused(&p, EncodingNonCanonical);
        let mut p = minimal();
        p.checkpoint = Some((0, [0xC1; 32]));
        refused(&p, EncodingNonCanonical);
        // The anchor is zero exactly in generation 1.
        let mut p = minimal();
        p.anchor = ANCHOR;
        refused(&p, EncodingNonCanonical);
        let mut p = minimal();
        p.log_generation = 2;
        refused(&p, EncodingNonCanonical);
        // A byte past the end.
        let mut bytes = minimal().encode().unwrap();
        bytes.push(0);
        assert_eq!(Pins::parse(&bytes), Err(EncodingTrailingBytes));
    }

    #[test]
    fn pins_limits_boundary() {
        let mut p = minimal();
        p.manifests = (1..=PINS_MANIFEST_MAX)
            .map(|seq| (seq as u64, if seq == 1 { GENESIS } else { hash(seq) }))
            .collect();
        p.acknowledged = (0..PINS_ACKNOWLEDGED_MAX).map(hash).collect();
        p.chain_heads = (1..=FRONTIER_MAX as u128).map(head).collect();
        let bytes = p.encode().unwrap();
        assert_eq!(
            bytes.len(),
            104 + 40 * PINS_MANIFEST_MAX + 32 * PINS_ACKNOWLEDGED_MAX + 64 * FRONTIER_MAX
        );
        assert_eq!(Pins::parse(&bytes), Ok(p.clone()));
        let over = |q: Pins| {
            assert_eq!(q.encode(), Err(ErrorCode::EncodingLengthExceeded));
            assert_eq!(
                Pins::parse(&pins_bytes(&q)),
                Err(ErrorCode::EncodingLengthExceeded)
            );
        };
        let mut q = p.clone();
        q.manifests.push((PINS_MANIFEST_MAX as u64 + 1, hash(0)));
        over(q);
        let mut q = p.clone();
        q.acknowledged.push(hash(PINS_ACKNOWLEDGED_MAX));
        over(q);
        let mut q = p;
        q.chain_heads.push(head(FRONTIER_MAX as u128 + 1));
        over(q);
    }

    #[test]
    fn pins_check_for() {
        use ErrorCode::EncodingNonCanonical;
        let valid = cloud(vec![(1, GENESIS), (4, [0x04; 32])]);
        assert_eq!(check(&valid, Profile::Cloud), Ok(()));
        // Another space, generation or anchor, in either profile.
        for profile in [Profile::Cloud, Profile::OwnStore] {
            let other = Uuid::from_u128(0x0BAD);
            assert_eq!(
                valid.check_for(profile, &other, 2, &ANCHOR),
                Err(EncodingNonCanonical)
            );
            assert_eq!(
                valid.check_for(profile, &space(), 3, &ANCHOR),
                Err(EncodingNonCanonical)
            );
            assert_eq!(
                valid.check_for(profile, &space(), 2, &[0xA8; 32]),
                Err(EncodingNonCanonical)
            );
        }
        // What only the own store may hold.
        let three = cloud(vec![(1, GENESIS), (2, [0x02; 32]), (3, [0x03; 32])]);
        let same_seq = cloud(vec![(1, GENESIS), (1, [0x62; 32])]);
        let acknowledged = Pins {
            acknowledged: vec![[0x02; 32]],
            ..valid.clone()
        };
        let preliminary = Pins {
            generation_close: Some(([0xC2; 32], Finality::Preliminary)),
            ..valid.clone()
        };
        for p in [three, same_seq, acknowledged, preliminary] {
            assert_eq!(
                check(&p, Profile::Cloud),
                Err(EncodingNonCanonical),
                "{p:?}"
            );
            assert_eq!(check(&p, Profile::OwnStore), Ok(()), "{p:?}");
        }
        let finale = Pins {
            generation_close: Some(([0xC2; 32], Finality::Final)),
            ..valid
        };
        assert_eq!(check(&finale, Profile::Cloud), Ok(()));
        assert_eq!(
            check(&own_store(Finality::Preliminary), Profile::OwnStore),
            Ok(())
        );
    }

    #[test]
    fn pins_keep_an_unknown_noncritical_ext_tag() {
        let mut p = minimal();
        p.ext.set(0x0007, b"later".to_vec());
        let bytes = p.encode().unwrap();
        let parsed = Pins::parse(&bytes).unwrap();
        assert_eq!(parsed.ext.get(0x0007), Some(&b"later"[..]));
        assert_eq!(parsed.encode().unwrap(), bytes);
        let mut p = minimal();
        p.ext.set(0x8007, b"must know".to_vec());
        assert_eq!(
            Pins::parse(&pins_bytes(&p)),
            Err(ErrorCode::TlvUnknownCritical)
        );
        assert_eq!(p.encode(), Err(ErrorCode::TlvUnknownCritical));
    }

    /// A genesis of generation 1 of `space()` with one member a device for
    /// each account of `accounts`.
    fn genesis_of(accounts: &[[u8; 32]]) -> crate::v2::log::testkit::Signed {
        use crate::v2::log::entry::{self, Section};
        use crate::v2::log::manifest::{
            self, DeviceSlot, ManifestSection, Member, Role, Source, SourceKind,
        };
        use crate::v2::log::testkit::{Draft, LogBuilder, Signer};
        let signers: Vec<Signer> = accounts
            .iter()
            .enumerate()
            .map(|(k, a)| Signer::new(k as u8 + 1, *a, Uuid::from_u128(0x10 + k as u128), &["pim"]))
            .collect();
        let section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: manifest::manifest_genesis(&space(), 1, &[0; 32]),
            key_epoch: 1,
            epoch_key_commitment: [0xEC; 32],
            module_id: "pim".into(),
            members: accounts
                .iter()
                .zip(&signers)
                .map(|(a, s)| Member {
                    account_identity_hash: *a,
                    identity_generation: 1,
                    sources: vec![Source {
                        kind: SourceKind::Direct,
                        role: Role::Owner,
                        category_space_id: None,
                    }],
                    devices: vec![DeviceSlot {
                        device_id: s.device_id(),
                        chain_segment: 1,
                        device_certificate_hash: s.certificate_hash,
                    }],
                })
                .collect(),
            closed_chains: vec![],
        };
        LogBuilder::new(space(), 1).append(
            &signers[0],
            1,
            Draft::control(
                entry::KIND_MANIFEST,
                section.prev_manifest_hash,
                Section::Manifest(section),
            ),
        )
    }

    #[test]
    fn created_pins_need_the_own_account() {
        let own = [0xA1; 32];
        let other = [0xB2; 32];
        let alone = genesis_of(&[own]);
        let hash = alone.entry_ref.entry_hash;
        let pins = Pins::created(Profile::OwnStore, &alone.entry, hash, &own).unwrap();
        assert_eq!(pins.genesis_source, GenesisSource::OwnCreation);
        assert_eq!(pins.trusted_genesis, hash);
        assert_eq!(pins.manifests, vec![(1, hash)]);
        assert!(pins.chain_heads.is_empty());
        assert_eq!(
            pins.check_for(Profile::OwnStore, &space(), 1, &[0; 32]),
            Ok(())
        );
        let two = genesis_of(&[own, other]);
        let two_hash = two.entry_ref.entry_hash;
        let foreign = genesis_of(&[other]);
        let foreign_hash = foreign.entry_ref.entry_hash;
        assert_eq!(
            Pins::created(Profile::OwnStore, &two.entry, two_hash, &own),
            Err(ErrorCode::ManifestChangeNotPermitted)
        );
        assert_eq!(
            Pins::created(Profile::OwnStore, &foreign.entry, foreign_hash, &own),
            Err(ErrorCode::ManifestChangeNotPermitted)
        );
        // The cloud shares a space: any accounts.
        assert!(Pins::created(Profile::Cloud, &two.entry, two_hash, &own).is_ok());
        assert!(Pins::created(Profile::Cloud, &foreign.entry, foreign_hash, &own).is_ok());
        // No genesis: an ordinary entry, or a manifest of a later seq.
        let mut later = alone.entry.clone();
        later.manifest_hash = [0x77; 32];
        assert_eq!(
            Pins::created(Profile::Cloud, &later, hash, &own),
            Err(ErrorCode::ManifestChangeNotPermitted)
        );
    }
}
