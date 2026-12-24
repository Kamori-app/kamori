//! The epochs of a generation (2b «Ключ эпохи: отпечаток в составе»): which
//! manifest opened each, and when the key is due to change.

use super::*;
use crate::v2::epoch;
use crate::v2::log::manifest::Member;

/// An epoch that an accepted manifest opened. Only the view makes one, so the
/// key it matches is the one that manifest commits to:
///
/// ```
/// use kamori_crypto::v2::log::client::VerifiedEpoch;
/// fn copy(epoch: &VerifiedEpoch) -> VerifiedEpoch {
///     epoch.clone()
/// }
/// ```
///
/// ```compile_fail,E0451
/// use kamori_crypto::v2::log::client::VerifiedEpoch;
/// fn copy(epoch: &VerifiedEpoch) -> VerifiedEpoch {
///     VerifiedEpoch { ..epoch.clone() }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEpoch {
    space_id: Uuid,
    key_epoch: u32,
    manifest_hash: [u8; 32],
    epoch_key_commitment: [u8; 32],
}

impl VerifiedEpoch {
    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// The manifest that opened it: `info` of its packages names that one.
    pub fn manifest_hash(&self) -> &[u8; 32] {
        &self.manifest_hash
    }

    pub(crate) fn space_id(&self) -> Uuid {
        self.space_id
    }

    /// Whether `key` is the one the manifest commits to.
    pub fn matches_key(&self, key: &[u8; 32]) -> bool {
        let own = epoch::key_commitment(key, &self.space_id, self.key_epoch);
        let pairs = own.iter().zip(&self.epoch_key_commitment);
        pairs.fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }

    /// Whether the epoch goes on under `previous`, the key of the one before:
    /// the commitment holds the number too, so only who has that key can tell.
    /// An owner's device then changes the epoch again.
    pub fn reuses_key(&self, previous: &[u8; 32]) -> bool {
        self.matches_key(previous)
    }
}

impl SpaceView {
    /// The epochs of this generation, by number: of the manifests applied, not
    /// of those a stop holds back.
    pub fn epochs(&self) -> Vec<VerifiedEpoch> {
        let mut list: Vec<VerifiedEpoch> = (0..self.items.len())
            .filter_map(|i| self.opened_by(i))
            .collect();
        list.sort_by_key(|e| (e.key_epoch, e.manifest_hash));
        list
    }

    /// The epoch of the entries that name the manifest `manifest_hash`; none
    /// while that one or the one that opened the epoch is not applied.
    pub fn epoch_of(&self, manifest_hash: &[u8; 32]) -> Option<VerifiedEpoch> {
        let mut at = *manifest_hash;
        loop {
            let i = self.by_body.get(&at)?;
            let section = self.applied_manifest(i)?;
            if let Some(epoch) = self.opened_by(i) {
                return Some(epoch);
            }
            at = section.prev_manifest_hash;
        }
    }

    fn applied_manifest(&self, i: usize) -> Option<&ManifestSection> {
        let applied = self.outcomes[i] == EntryOutcome::Applied;
        manifest_section(&self.items[i].entry).filter(|_| applied)
    }

    /// The epoch that the item `i` opened.
    fn opened_by(&self, i: usize) -> Option<VerifiedEpoch> {
        let section = self.applied_manifest(i)?;
        let item = &self.items[i];
        item.entry.opens_epoch().map(|_| VerifiedEpoch {
            space_id: self.space_id,
            key_epoch: section.key_epoch,
            manifest_hash: item.entry_ref.entry_hash,
            epoch_key_commitment: section.epoch_key_commitment,
        })
    }

    /// The manifest the next one stands on: the last the rules accept, on the
    /// own store's main branch. A stop may hold it back, so it is not always
    /// applied. None in the cloud while the last pinned one is not accepted:
    /// the device knows of a later manifest than those here.
    pub fn current_manifest(&self) -> Option<([u8; 32], &ManifestSection)> {
        let tip = match self.profile {
            Profile::Cloud if self.lost_manifest().is_some() => None,
            Profile::Cloud => self.manifests.last().copied(),
            Profile::OwnStore => self.main_tip(),
        };
        let item = &self.items[tip?];
        let section = manifest_section(&item.entry)?;
        Some((item.entry_ref.entry_hash, section))
    }

    /// Whether this device, an owner's, is to change the key: a manifest took a
    /// recipient out, and neither it nor a later one opened an epoch. Only in
    /// the cloud and in a sound space read to the server's head; not past the
    /// close, since the next generation starts with a new key.
    pub fn rotation_due(&self) -> bool {
        if self.profile != Profile::Cloud
            || !self.reached_head
            || self.health != SpaceHealth::Ok
            || self.closes_generation(&self.outcomes)
        {
            return false;
        }
        let current = self.current_manifest();
        let own = current.and_then(|(_, m)| m.device(&self.own_device?));
        let owner = own.is_some_and(|(member, _)| {
            member.role() == Role::Owner && self.own_account == Some(member.account_identity_hash)
        });
        // From the last one down to the one that opened the epoch.
        let line = self.sections(&self.manifests);
        let pairs = line.windows(2).rev();
        let mut of_epoch = pairs.take_while(|p| p[0].epoch() == p[1].epoch());
        owner && of_epoch.any(|p| lets_in(p[1], p[0]))
    }

    /// Whether `out` applies a close of the generation.
    pub(super) fn closes_generation(&self, out: &[EntryOutcome]) -> bool {
        let mut all = self.items.iter().zip(out);
        all.any(|(item, o)| {
            *o == EntryOutcome::Applied && matches!(item.entry.section, Section::GenerationClose)
        })
    }
}

/// Whether `next` has a member or a device that `prev` has not. Another segment
/// or certificate of a device is no other device.
fn lets_in(prev: &ManifestSection, next: &ManifestSection) -> bool {
    next.members.iter().any(|member| {
        let Some(before) = member_of(prev, member) else {
            return true;
        };
        let held = |id: &Uuid| before.devices.iter().any(|d| d.device_id == *id);
        member.devices.iter().any(|d| !held(&d.device_id))
    })
}

/// The member of `prev` of the account of `member`.
fn member_of<'a>(prev: &'a ManifestSection, member: &Member) -> Option<&'a Member> {
    let account = &member.account_identity_hash;
    let of = |m: &Member| m.account_identity_hash.cmp(account);
    let at = prev.members.binary_search_by(of);
    at.ok().map(|i| &prev.members[i])
}

/// Whether `next` gives somebody a right that `prev` does not: it lets in, or
/// raises a role (2a «Запись при остановке»).
pub(super) fn adds_rights(prev: &ManifestSection, next: &ManifestSection) -> bool {
    let raised = |m: &Member| member_of(prev, m).is_some_and(|before| m.role() > before.role());
    lets_in(prev, next) || next.members.iter().any(raised)
}
