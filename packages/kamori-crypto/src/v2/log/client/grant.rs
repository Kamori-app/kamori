//! Keys this device gives outside a rotation (2b «Выдача пакетов вне смены
//! ключей»). The view itself finds the epoch and who is in the space now, both
//! in one state: a caller that named them could name another space's, or a
//! manifest that a removal has replaced since.

use super::*;
use crate::v2::key_package::{self, KEY_PACKAGE_BYTES, PackageFor};
use crate::v2::log::grant::{Given, Ground};
use crate::v2::rotation::{self, RecipientKeys, Seal};

/// What a device gives keys over.
struct Giving {
    issuer: Uuid,
    closed: bool,
    current: Option<ManifestSection>,
    epochs: Vec<VerifiedEpoch>,
}

impl Giving {
    /// The epoch that the manifest `hash` opened, by that one alone.
    fn epoch(&self, hash: &[u8; 32]) -> Option<&VerifiedEpoch> {
        self.epochs.iter().find(|e| e.manifest_hash() == hash)
    }

    fn check(&self, ask: impl FnOnce(&Ground) -> Result<(), ErrorCode>) -> Result<(), ErrorCode> {
        ask(&Ground {
            issuer: &self.issuer,
            closed: self.closed,
            current: self.current.as_ref(),
            opened: &|hash| self.epoch(hash).is_some(),
        })
    }
}

impl SpaceView {
    /// Seals `key`, the one of the epoch that the manifest `epoch_manifest`
    /// opened, to each of `to`, or to nobody. Refused as the server would
    /// refuse the packages, and before that, by what only this device knows:
    ///
    /// - without pins, or before the server's head, where a removal may be
    ///   still to come: `log_reference_unknown`;
    /// - while a manifest waits: `manifest_stale`;
    /// - in a stopped space, or with an alarm: `log_author_not_permitted` (2a
    ///   «Запись при остановке», «Мимо журнала»). Full pins hold nothing back:
    ///   the way out of them is the next generation, and before the close
    ///   everybody is to have the keys of this one.
    ///
    /// Then `epoch_key_commitment_mismatch` for another key, and of the keys
    /// found `log_reference_unknown` and `identity_mismatch`, as in
    /// [`NewEpoch::seal`](crate::v2::rotation::NewEpoch::seal).
    pub fn seal_epoch(
        &self,
        epoch_manifest: &[u8; 32],
        key: &[u8; 32],
        to: &[PackageFor],
        keys: &dyn RecipientKeys,
    ) -> Result<Vec<(PackageFor, [u8; KEY_PACKAGE_BYTES])>, ErrorCode> {
        self.seal_epoch_by(epoch_manifest, key, to, keys, &mut key_package::seal)
    }

    /// `seal_epoch` with the encapsulation randomness of each package drawn
    /// from `randomness` (vectors).
    #[cfg(feature = "vectors")]
    pub fn seal_epoch_with_randomness(
        &self,
        epoch_manifest: &[u8; 32],
        key: &[u8; 32],
        to: &[PackageFor],
        keys: &dyn RecipientKeys,
        mut randomness: impl FnMut() -> [u8; 64],
    ) -> Result<Vec<(PackageFor, [u8; KEY_PACKAGE_BYTES])>, ErrorCode> {
        let mut seal = |context: &key_package::Context, to: &_, key: &_| {
            key_package::seal_with_randomness(context, to, key, &randomness())
        };
        self.seal_epoch_by(epoch_manifest, key, to, keys, &mut seal)
    }

    fn seal_epoch_by(
        &self,
        epoch_manifest: &[u8; 32],
        key: &[u8; 32],
        to: &[PackageFor],
        keys: &dyn RecipientKeys,
        seal: &mut Seal,
    ) -> Result<Vec<(PackageFor, [u8; KEY_PACKAGE_BYTES])>, ErrorCode> {
        let giving = self.giving()?;
        // The packages have no bytes yet.
        let asked = to.iter().map(|to| (*epoch_manifest, *to, &[][..]));
        let asked: Vec<Given> = asked.collect();
        giving.check(|ground| ground.check_names(&asked))?;
        let epoch = giving.epoch(epoch_manifest);
        let epoch = epoch.ok_or(ErrorCode::LogReferenceUnknown)?;
        let current = giving.current.as_ref();
        let current = current.ok_or(ErrorCode::LogAuthorNotPermitted)?;
        rotation::seal_known(epoch, key, to, current, keys, seal)
    }

    /// Whether this device may send `packages` now, each as the manifest that
    /// opened its epoch, its recipient and its bytes: the codes of
    /// [`SpaceView::seal_epoch`] but for the keys, over the whole request, its
    /// bounds and the form of each package too. Somebody may have been taken
    /// out since they were sealed.
    pub fn check_grant(&self, packages: &[([u8; 32], PackageFor, &[u8])]) -> Result<(), ErrorCode> {
        self.giving()?.check(|ground| ground.check(packages))
    }

    fn giving(&self) -> Result<Giving, ErrorCode> {
        let open = match self.write_gate() {
            WriteGate::GenesisUntrusted => return Err(ErrorCode::LogReferenceUnknown),
            WriteGate::ManifestPending => return Err(ErrorCode::ManifestStale),
            WriteGate::Open | WriteGate::PinsFull => sound(self.health),
            _ => false,
        };
        let issuer = self.own_device.filter(|_| open);
        let issuer = issuer.ok_or(ErrorCode::LogAuthorNotPermitted)?;
        if !self.reached_head {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        Ok(Giving {
            issuer,
            closed: self.closes_generation(&self.outcomes),
            current: self.members_now(),
            epochs: self.epochs(),
        })
    }

    /// The current manifest without the devices taken out beside it. In the own
    /// store a closure of any candidate acts, and the main branch may still
    /// name the device it took out (2b «Перенос изменения проигравшего состава
    /// (F6)»). In the cloud there is no manifest beside the line.
    fn members_now(&self) -> Option<ManifestSection> {
        let mut current = self.current_manifest()?.1.clone();
        let candidates = self.level_candidates.iter();
        let sections = candidates.filter_map(|&i| manifest_section(&self.items[i].entry));
        let closed: Vec<&Closed> = sections.flat_map(|m| &m.closed_chains).collect();
        for member in &mut current.members {
            let stays = |d: &DeviceSlot| closed.iter().all(|c| c.chain != d.chain());
            member.devices.retain(stays);
        }
        Some(current)
    }
}
