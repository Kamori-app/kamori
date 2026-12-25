//! The bytes of the membership manifest (document 2a, «Состав участников»):
//! the section of a `0x81` entry. The rules of a change are in `transition`.

use uuid::Uuid;

use super::bounds::{MANIFEST_ACCOUNT_DEVICE_MAX, MANIFEST_CLOSED_CHAIN_MAX};
use super::entry::{ChainId, ENTRY_REF_KEY_LEN, EntryRef};
use super::keys::{Keys, chain_key};
use crate::labels;
use crate::rotation_bounds::ROTATION_PACKAGE_MAX_COUNT;
use crate::v2::codec::{Reader, Writer};
use crate::v2::error::ErrorCode;
use crate::v2::identity::is_module_id;
use crate::v2::kdf;
use crate::v2::key_package::PackageFor;

/// The longest `module_id` (document 1, «Модули устройства»).
const MODULE_ID_MAX_LEN: usize = 32;
/// The most sources of one member.
const SOURCES_MAX: usize = 2;
/// The most members of one manifest: each is a recipient.
pub const MANIFEST_MEMBER_MAX: usize = ROTATION_PACKAGE_MAX_COUNT;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Reader = 1,
    Editor = 2,
    Owner = 3,
}

impl Role {
    fn from_byte(byte: u8) -> Role {
        match byte {
            1 => Role::Reader,
            2 => Role::Editor,
            _ => Role::Owner,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceKind {
    Direct = 1,
    Category = 2,
}

/// Where a member's role comes from. `category_space_id` is present exactly
/// when `kind` is `Category` (a conditional field, rule 7 of document 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub role: Role,
    pub category_space_id: Option<Uuid>,
}

/// A device with its currently open segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceSlot {
    pub device_id: Uuid,
    pub chain_segment: u64,
    pub device_certificate_hash: [u8; 32],
}

impl DeviceSlot {
    pub fn chain(&self) -> ChainId {
        ChainId {
            device_id: self.device_id,
            chain_segment: self.chain_segment,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub account_identity_hash: [u8; 32],
    pub identity_generation: u32,
    pub sources: Vec<Source>,
    pub devices: Vec<DeviceSlot>,
}

impl Member {
    /// The highest role of the sources (Н5).
    pub fn role(&self) -> Role {
        self.sources
            .iter()
            .map(|source| source.role)
            .max()
            .unwrap_or(Role::Reader)
    }

    /// Its recovery key and its devices.
    pub fn recipients(&self) -> impl Iterator<Item = PackageFor> + '_ {
        let devices = self.devices.iter();
        core::iter::once(PackageFor::Recovery(self.account_identity_hash))
            .chain(devices.map(|slot| PackageFor::Device(slot.device_certificate_hash)))
    }
}

/// The proof of a fork closure: two different entries at `fork_position`,
/// `hash_a < hash_b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkProof {
    pub fork_position: u64,
    pub hash_a: [u8; 32],
    pub hash_b: [u8; 32],
}

/// A closed segment: nothing above `position` (hash `entry_hash`) counts.
/// Position 0 (hash `chain_genesis`) is allowed: a fork at position 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    pub chain: ChainId,
    pub position: u64,
    pub entry_hash: [u8; 32],
    pub fork: Option<ForkProof>,
}

impl Closed {
    /// The last entry of the segment that counts.
    pub(crate) fn anchor(&self) -> EntryRef {
        EntryRef {
            chain: self.chain,
            position: self.position,
            entry_hash: self.entry_hash,
        }
    }
}

/// The section of a manifest entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestSection {
    pub manifest_seq: u64,
    pub prev_manifest_hash: [u8; 32],
    pub key_epoch: u32,
    /// `epoch::key_commitment` of the key of `key_epoch`: which key a package
    /// for this epoch must carry (2b «Ключ эпохи: отпечаток в составе»).
    pub epoch_key_commitment: [u8; 32],
    pub module_id: String,
    pub members: Vec<Member>,
    pub closed_chains: Vec<Closed>,
}

impl ManifestSection {
    /// Refuses, with a parser's code, what no section may hold.
    pub(crate) fn check(&self) -> Result<(), ErrorCode> {
        if self.manifest_seq == 0 || self.key_epoch == 0 || !is_module_id(self.module_id.as_bytes())
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        if self.members.len() > MANIFEST_MEMBER_MAX
            || self.closed_chains.len() > MANIFEST_CLOSED_CHAIN_MAX
        {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        ascending(self.members.iter().map(|m| m.account_identity_hash))?;
        ascending(self.closed_chains.iter().map(|c| c.chain))?;
        for member in &self.members {
            if member.identity_generation == 0 || member.sources.is_empty() {
                return Err(ErrorCode::EncodingNonCanonical);
            }
            if member.sources.len() > SOURCES_MAX
                || member.devices.len() > MANIFEST_ACCOUNT_DEVICE_MAX
            {
                return Err(ErrorCode::EncodingLengthExceeded);
            }
            ascending(member.sources.iter().map(|s| s.kind))?;
            ascending(member.devices.iter().map(|d| d.device_id))?;
            for source in &member.sources {
                let category = source.kind == SourceKind::Category;
                if category != source.category_space_id.is_some()
                    || source.category_space_id.is_some_and(|id| id.is_nil())
                {
                    return Err(ErrorCode::EncodingNonCanonical);
                }
            }
            if member
                .devices
                .iter()
                .any(|d| d.device_id.is_nil() || d.chain_segment == 0)
            {
                return Err(ErrorCode::EncodingNonCanonical);
            }
        }
        // A device belongs to one member only: two members naming one device
        // would make `device` ambiguous and let a member act through another's
        // slot. A rule of this plan; 2a names the device under its member.
        let mut devices: Vec<Uuid> = self
            .members
            .iter()
            .flat_map(|member| member.devices.iter().map(|d| d.device_id))
            .collect();
        devices.sort();
        if devices.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        for closed in &self.closed_chains {
            if closed.chain.device_id.is_nil() || closed.chain.chain_segment == 0 {
                return Err(ErrorCode::EncodingNonCanonical);
            }
            if let Some(fork) = &closed.fork
                && (fork.fork_position == 0 || fork.hash_a >= fork.hash_b)
            {
                return Err(ErrorCode::EncodingNonCanonical);
            }
        }
        Ok(())
    }

    /// The bytes of the section, as an entry carries them.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        self.check()?;
        let mut w = Writer::new();
        self.write(&mut w);
        Ok(w.finish())
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.counter64(self.manifest_seq)
            .fixed(&self.prev_manifest_hash)
            .counter(self.key_epoch)
            .fixed(&self.epoch_key_commitment)
            .bytes16(self.module_id.as_bytes())
            .keyed_list(32, &self.members, write_member)
            .keyed_list(ENTRY_REF_KEY_LEN, &self.closed_chains, write_closed);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<ManifestSection, ErrorCode> {
        let manifest_seq = r.counter64()?;
        let prev_manifest_hash = read_hash(r)?;
        let key_epoch = r.counter()?;
        let epoch_key_commitment = read_hash(r)?;
        let module_id = r.bytes16(MODULE_ID_MAX_LEN)?;
        if !is_module_id(module_id) {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        let module_id = String::from_utf8(module_id.to_vec()).expect("checked ASCII");
        let members = r.keyed_list(MANIFEST_MEMBER_MAX, 32, read_member)?;
        let closed_chains =
            r.keyed_list(MANIFEST_CLOSED_CHAIN_MAX, ENTRY_REF_KEY_LEN, read_closed)?;
        let section = ManifestSection {
            manifest_seq,
            prev_manifest_hash,
            key_epoch,
            epoch_key_commitment,
            module_id,
            members,
            closed_chains,
        };
        section.check()?;
        Ok(section)
    }

    /// The epoch with the commitment to its key: neither changes alone.
    pub(crate) fn epoch(&self) -> (u32, [u8; 32]) {
        (self.key_epoch, self.epoch_key_commitment)
    }

    /// Who gets the key of the epoch: the recovery key of each member and each
    /// device (2a «Состав участников»).
    pub fn recipients(&self) -> impl Iterator<Item = PackageFor> + '_ {
        self.members.iter().flat_map(Member::recipients)
    }

    /// The member that holds `device_id`, and its slot.
    pub fn device(&self, device_id: &Uuid) -> Option<(&Member, &DeviceSlot)> {
        self.members.iter().find_map(|member| {
            member
                .devices
                .iter()
                .find(|slot| slot.device_id == *device_id)
                .map(|slot| (member, slot))
        })
    }

    /// Lets go of the closures that a checkpoint with `frontier` covers: a head
    /// of the chain stands at the closure or above it, as the transition asks
    /// (2a, invariant 3). For a section with no new closure in it yet: one that
    /// [`draft_closing`](crate::v2::log::client::SpaceView::draft_closing) has
    /// just added stands at such a head too and would go, and nobody takes a
    /// manifest without it (`manifest_change_not_permitted`).
    pub fn drop_covered(&mut self, frontier: &[EntryRef]) {
        self.closed_chains.retain(|closed| {
            !frontier.iter().any(|head| {
                head.chain == closed.chain
                    && (head.position > closed.position || *head == closed.anchor())
            })
        });
    }

    /// The chains it names, open and closed: those of the frontier of a
    /// checkpoint under it, no more than `FRONTIER_MAX`.
    pub(crate) fn chains(&self) -> Keys {
        let slots = self.members.iter().flat_map(|m| &m.devices);
        let closed = self.closed_chains.iter().map(|c| c.chain);
        let mut chains = Keys::default();
        for chain in slots.map(DeviceSlot::chain).chain(closed) {
            chains.insert(chain_key(&chain), 0);
        }
        chains
    }

    /// The closure of `chain`, if the manifest has one: `check` refuses a list
    /// that does not ascend.
    pub fn closure(&self, chain: &ChainId) -> Option<&Closed> {
        let at = self.closed_chains.binary_search_by(|c| c.chain.cmp(chain));
        let closed = at.ok().map(|i| &self.closed_chains[i]);
        #[cfg(test)]
        assert_eq!(
            closed,
            self.closed_chains.iter().find(|c| c.chain == *chain)
        );
        closed
    }
}

/// Keys strictly ascending in their byte order, as the list is on the wire:
/// a repeat or a wrong order is `encoding_non_canonical`, never sorted silently.
pub(crate) fn ascending<T: Ord>(keys: impl Iterator<Item = T>) -> Result<(), ErrorCode> {
    let keys: Vec<T> = keys.collect();
    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    Ok(())
}

fn read_hash(r: &mut Reader<'_>) -> Result<[u8; 32], ErrorCode> {
    Ok(r.fixed(32)?.try_into().expect("32 bytes"))
}

fn write_member(w: &mut Writer, member: &Member) {
    w.fixed(&member.account_identity_hash)
        .counter(member.identity_generation)
        .keyed_list(1, &member.sources, |w, source| {
            w.u8(source.kind as u8).u8(source.role as u8);
            if let Some(category) = &source.category_space_id {
                w.uuid(category);
            }
        })
        .keyed_list(16, &member.devices, |w, device| {
            w.uuid(&device.device_id)
                .counter64(device.chain_segment)
                .fixed(&device.device_certificate_hash);
        });
}

fn read_member(r: &mut Reader<'_>) -> Result<Member, ErrorCode> {
    let account_identity_hash = read_hash(r)?;
    let identity_generation = r.counter()?;
    let sources = r.keyed_list(SOURCES_MAX, 1, |r| {
        let kind = r.enumeration(&[1, 2])?;
        let role = Role::from_byte(r.enumeration(&[1, 2, 3])?);
        Ok(if kind == 2 {
            Source {
                kind: SourceKind::Category,
                role,
                category_space_id: Some(r.uuid()?),
            }
        } else {
            Source {
                kind: SourceKind::Direct,
                role,
                category_space_id: None,
            }
        })
    })?;
    if sources.is_empty() {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    let devices = r.keyed_list(MANIFEST_ACCOUNT_DEVICE_MAX, 16, |r| {
        Ok(DeviceSlot {
            device_id: r.uuid()?,
            chain_segment: r.counter64()?,
            device_certificate_hash: read_hash(r)?,
        })
    })?;
    Ok(Member {
        account_identity_hash,
        identity_generation,
        sources,
        devices,
    })
}

fn write_closed(w: &mut Writer, closed: &Closed) {
    w.uuid(&closed.chain.device_id)
        .counter64(closed.chain.chain_segment)
        .u64(closed.position)
        .fixed(&closed.entry_hash);
    match &closed.fork {
        None => {
            w.u8(0x01);
        }
        Some(fork) => {
            w.u8(0x02)
                .counter64(fork.fork_position)
                .fixed(&fork.hash_a)
                .fixed(&fork.hash_b);
        }
    }
}

fn read_closed(r: &mut Reader<'_>) -> Result<Closed, ErrorCode> {
    let chain = ChainId {
        device_id: r.uuid()?,
        chain_segment: r.counter64()?,
    };
    let position = r.u64()?;
    let entry_hash = read_hash(r)?;
    let fork = match r.enumeration(&[0x01, 0x02])? {
        0x01 => None,
        _ => {
            let fork = ForkProof {
                fork_position: r.counter64()?,
                hash_a: read_hash(r)?,
                hash_b: read_hash(r)?,
            };
            if fork.hash_a >= fork.hash_b {
                return Err(ErrorCode::EncodingNonCanonical);
            }
            Some(fork)
        }
    };
    Ok(Closed {
        chain,
        position,
        entry_hash,
        fork,
    })
}

/// `manifest_genesis = H(HASH_MANIFEST_GENESIS, space_id ‖ u32(log_generation) ‖ anchor)`;
/// `anchor` is 32 zero bytes in generation 1.
pub fn manifest_genesis(space_id: &Uuid, log_generation: u32, anchor: &[u8; 32]) -> [u8; 32] {
    let mut w = Writer::new();
    // Written without the writer's checks, as `chain_genesis` is: a hash
    // input, not an encoding, never panics.
    w.fixed(space_id.as_bytes())
        .u32(log_generation)
        .fixed(anchor);
    kdf::h(labels::HASH_MANIFEST_GENESIS, &w.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn member(n: u8, devices: usize) -> Member {
        Member {
            account_identity_hash: [n; 32],
            identity_generation: 1,
            sources: vec![
                Source {
                    kind: SourceKind::Direct,
                    role: Role::Editor,
                    category_space_id: None,
                },
                Source {
                    kind: SourceKind::Category,
                    role: Role::Reader,
                    category_space_id: Some(uuid(0x70)),
                },
            ],
            devices: (0..devices)
                .map(|i| DeviceSlot {
                    device_id: uuid(n.wrapping_add(i as u8 + 1)),
                    chain_segment: 1,
                    device_certificate_hash: [0x33; 32],
                })
                .collect(),
        }
    }

    fn closed(n: u8, fork: bool) -> Closed {
        Closed {
            chain: ChainId {
                device_id: uuid(n),
                chain_segment: 1,
            },
            position: 4,
            entry_hash: [n; 32],
            fork: fork.then_some(ForkProof {
                fork_position: 5,
                hash_a: [1; 32],
                hash_b: [2; 32],
            }),
        }
    }

    pub(crate) fn section(members: Vec<Member>, closed: Vec<Closed>) -> ManifestSection {
        ManifestSection {
            manifest_seq: 2,
            prev_manifest_hash: [0x44; 32],
            key_epoch: 1,
            epoch_key_commitment: [0xEC; 32],
            module_id: "pim".into(),
            members,
            closed_chains: closed,
        }
    }

    fn encode(section: &ManifestSection) -> Result<Vec<u8>, ErrorCode> {
        section.check()?;
        let mut w = Writer::new();
        section.write(&mut w);
        Ok(w.finish())
    }

    fn parse(bytes: &[u8]) -> Result<ManifestSection, ErrorCode> {
        let mut r = Reader::new(bytes);
        let section = ManifestSection::read(&mut r)?;
        r.finish()?;
        Ok(section)
    }

    #[test]
    fn manifest_sizes() {
        let empty = encode(&section(vec![], vec![])).unwrap().len();
        // The constant part with a 32-byte module: 118 bytes.
        let longest = ManifestSection {
            module_id: "m".repeat(32),
            ..section(vec![], vec![])
        };
        assert_eq!(encode(&longest).unwrap().len(), 118);
        let one = encode(&section(vec![member(1, 0)], vec![])).unwrap().len();
        assert_eq!(one - empty, 64);
        let with_device = encode(&section(vec![member(1, 1)], vec![])).unwrap().len();
        assert_eq!(with_device - one, 56);
        let plain = encode(&section(vec![], vec![closed(9, false)]))
            .unwrap()
            .len();
        assert_eq!(plain - empty, 65);
        let fork = encode(&section(vec![], vec![closed(9, true)]))
            .unwrap()
            .len();
        assert_eq!(fork - empty, 137);
    }

    /// The order of the fields: the commitment stands right after its epoch.
    #[test]
    fn the_commitment_follows_the_epoch() {
        let s = ManifestSection {
            key_epoch: 7,
            ..section(vec![], vec![])
        };
        let mut w = Writer::new();
        w.u64(2)
            .fixed(&[0x44; 32])
            .u32(7)
            .fixed(&[0xEC; 32])
            .bytes16(b"pim")
            .u32(0)
            .u32(0);
        let bytes = w.finish();
        assert_eq!(encode(&s), Ok(bytes.clone()));
        assert_eq!(bytes[44..76], [0xEC; 32]);
        assert_eq!(parse(&bytes), Ok(s));
    }

    #[test]
    fn round_trip() {
        let s = section(
            vec![member(1, 2), member(9, 0)],
            vec![closed(3, false), closed(4, true)],
        );
        assert_eq!(parse(&encode(&s).unwrap()), Ok(s));
    }

    #[test]
    fn manifest_rejects_bad_members() {
        let mut empty_sources = member(1, 0);
        empty_sources.sources.clear();
        let mut three = member(1, 0);
        three.sources.push(three.sources[0]);
        let mut repeated_kind = member(1, 0);
        repeated_kind.sources[1] = Source {
            role: Role::Owner,
            ..repeated_kind.sources[0]
        };
        let mut direct_with_category = member(1, 0);
        direct_with_category.sources[0].category_space_id = Some(uuid(5));
        let mut category_without = member(1, 0);
        category_without.sources[1].category_space_id = None;
        let mut repeated_device = member(1, 2);
        repeated_device.devices[1].device_id = repeated_device.devices[0].device_id;
        for (m, code) in [
            (empty_sources, ErrorCode::EncodingNonCanonical),
            (three, ErrorCode::EncodingLengthExceeded),
            (repeated_kind, ErrorCode::EncodingNonCanonical),
            (direct_with_category, ErrorCode::EncodingNonCanonical),
            (category_without, ErrorCode::EncodingNonCanonical),
            (repeated_device, ErrorCode::EncodingNonCanonical),
            (member(1, 33), ErrorCode::EncodingLengthExceeded),
        ] {
            assert_eq!(encode(&section(vec![m], vec![])), Err(code));
        }
        assert_eq!(
            encode(&section(vec![member(1, 0), member(1, 1)], vec![])),
            Err(ErrorCode::EncodingNonCanonical)
        );
    }

    #[test]
    fn manifest_rejects_bad_bytes() {
        let one = encode(&section(vec![member(1, 0)], vec![])).unwrap();
        // The member list: its count follows the module "pim".
        let members_at = 8 + 32 + 4 + 32 + 2 + 3;
        let sources_at = members_at + 4 + 32 + 4;
        // Zero sources: the count says 0, the two elements become trailing.
        let mut zero = one.clone();
        zero[sources_at..sources_at + 4].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(parse(&zero), Err(ErrorCode::EncodingNonCanonical));
        // Three sources.
        let mut three = one.clone();
        three[sources_at..sources_at + 4].copy_from_slice(&3u32.to_be_bytes());
        assert_eq!(parse(&three), Err(ErrorCode::EncodingLengthExceeded));
        // Source kinds out of order: swap the 2-byte direct source and the
        // 18-byte category source.
        let first = sources_at + 4;
        let mut swapped = one.clone();
        let mut sources = one[first + 2..first + 20].to_vec();
        sources.extend_from_slice(&one[first..first + 2]);
        swapped[first..first + 20].copy_from_slice(&sources);
        assert_eq!(parse(&swapped), Err(ErrorCode::EncodingNonCanonical));
        // An unknown role.
        let mut role = one.clone();
        role[first + 1] = 4;
        assert_eq!(parse(&role), Err(ErrorCode::EncodingUnknownEnum));
        // Epoch zero, read and written.
        let mut epoch = one.clone();
        epoch[8 + 32..8 + 32 + 4].fill(0);
        assert_eq!(parse(&epoch), Err(ErrorCode::EncodingNonCanonical));
        let mut epoch = section(vec![member(1, 0)], vec![]);
        epoch.key_epoch = 0;
        assert_eq!(encode(&epoch), Err(ErrorCode::EncodingNonCanonical));
        // A bad module id.
        let mut module = one.clone();
        module[8 + 32 + 4 + 32 + 2] = b'P';
        assert_eq!(parse(&module), Err(ErrorCode::EncodingNonCanonical));
        // Cuts and a trailing byte.
        for cut in 0..one.len() {
            assert!(parse(&one[..cut]).is_err(), "{cut}");
        }
        let mut longer = one;
        longer.push(0);
        assert_eq!(parse(&longer), Err(ErrorCode::EncodingTrailingBytes));
    }

    #[test]
    fn manifest_rejects_bad_closures() {
        let mut equal = closed(9, true);
        equal.fork.as_mut().unwrap().hash_b = [1; 32];
        let mut reversed = closed(9, true);
        reversed.fork.as_mut().unwrap().hash_a = [3; 32];
        for c in [equal, reversed] {
            assert_eq!(
                encode(&section(vec![], vec![c])),
                Err(ErrorCode::EncodingNonCanonical)
            );
        }
        // The same in bytes: hash_a after the fork position.
        let bytes = encode(&section(vec![], vec![closed(9, true)])).unwrap();
        let hash_a = bytes.len() - 64;
        let mut flipped = bytes.clone();
        flipped[hash_a..hash_a + 32].copy_from_slice(&[2; 32]);
        flipped[hash_a + 32..].copy_from_slice(&[1; 32]);
        assert_eq!(parse(&flipped), Err(ErrorCode::EncodingNonCanonical));
        // Two closures of one segment, and 513 closures.
        let mut same = closed(9, false);
        same.position = 5;
        assert_eq!(
            encode(&section(vec![], vec![closed(9, false), same])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        let many: Vec<Closed> = (0..513u16)
            .map(|i| Closed {
                chain: ChainId {
                    device_id: Uuid::from_u128(u128::from(i) + 1),
                    chain_segment: 1,
                },
                ..closed(1, false)
            })
            .collect();
        assert_eq!(
            encode(&section(vec![], many.clone())),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        let mut bytes = encode(&section(vec![], many[..512].to_vec())).unwrap();
        let count_at = 8 + 32 + 4 + 32 + 2 + 3 + 4;
        bytes[count_at..count_at + 4].copy_from_slice(&513u32.to_be_bytes());
        assert_eq!(parse(&bytes), Err(ErrorCode::EncodingLengthExceeded));
        // A closure at position 0 is allowed.
        let mut zero = closed(9, false);
        zero.position = 0;
        let s = section(vec![], vec![zero]);
        assert_eq!(parse(&encode(&s).unwrap()), Ok(s));
    }

    #[test]
    fn one_device_under_two_members_is_refused() {
        let first = member(1, 1);
        let mut second = member(9, 0);
        second.devices = first.devices.clone();
        let s = section(vec![first, second], vec![]);
        assert_eq!(encode(&s), Err(ErrorCode::EncodingNonCanonical));
        // The same in bytes, written past the check: the parser refuses it.
        let mut w = Writer::new();
        s.write(&mut w);
        let bytes = w.finish();
        assert_eq!(parse(&bytes), Err(ErrorCode::EncodingNonCanonical));
    }

    #[test]
    fn role_is_the_highest_source() {
        assert_eq!(member(1, 0).role(), Role::Editor);
        let mut owner = member(1, 0);
        owner.sources[1].role = Role::Owner;
        assert_eq!(owner.role(), Role::Owner);
    }

    #[test]
    fn genesis_binds_anchor() {
        let g = manifest_genesis(&uuid(1), 1, &[0; 32]);
        assert_ne!(g, manifest_genesis(&uuid(1), 1, &[1; 32]));
        assert_ne!(g, manifest_genesis(&uuid(1), 2, &[0; 32]));
        assert_ne!(g, manifest_genesis(&uuid(2), 1, &[0; 32]));
    }
}
