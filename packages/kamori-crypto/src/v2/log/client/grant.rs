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
    /// Who of `current` a manifest that waits takes out.
    leaving: Vec<PackageFor>,
    epochs: Vec<VerifiedEpoch>,
}

impl Giving {
    /// The epoch that the manifest `hash` opened, by that one alone.
    fn epoch(&self, hash: &[u8; 32]) -> Option<&VerifiedEpoch> {
        self.epochs.iter().find(|e| e.manifest_hash() == hash)
    }

    /// What the server would say, by `ask`, then who is leaving.
    fn check(
        &self,
        packages: &[Given],
        ask: impl Fn(&Ground, &[Given]) -> Result<(), ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let ground = Ground {
            issuer: &self.issuer,
            closed: self.closed,
            current: self.current.as_ref(),
            opened: &|hash| self.epoch(hash).is_some(),
        };
        ask(&ground, packages)?;
        match packages.iter().any(|(_, to, _)| self.leaving.contains(to)) {
            true => Err(ErrorCode::ManifestStale),
            false => Ok(()),
        }
    }
}

impl SpaceView {
    /// Seals `key`, the one of the epoch that the manifest `epoch_manifest`
    /// opened, to each of `to`, or to nobody. Refused as the server would
    /// refuse the packages, and before that, by what only this device knows:
    ///
    /// - without pins, or before the server's head, where a removal may be
    ///   still to come: `log_reference_unknown`;
    /// - in the cloud while a manifest waits: `manifest_stale`;
    /// - in a stopped space, with an alarm, or once a candidate of the own store
    ///   closed the own segment: `log_author_not_permitted` (2a «Запись при
    ///   остановке», «Мимо журнала»; 2b «Запоздавший отзыв»). With pins that stand
    ///   still (`pins_frozen`) too: a removal read since is not in them, and once
    ///   it is lost nothing tells after a restart. A full list of candidates alone
    ///   holds nothing back: the heads go on and hold the removal.
    ///
    /// Only after a whole read, not in the middle of the next one: the view
    /// knows of the first head, not that another read has begun, and a removal
    /// may be in the part still to come. That is the caller's to keep.
    ///
    /// In the own store a file may take weeks, and a manifest that waits for one
    /// holds back only the keys of those it takes out: `manifest_stale` too,
    /// after the codes of the server. A control entry this version cannot read
    /// holds back everybody's.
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
        giving.check(&asked, |ground, asked| ground.check_names(asked))?;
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
    /// out since they were sealed. After a whole read too.
    pub fn check_grant(&self, packages: &[([u8; 32], PackageFor, &[u8])]) -> Result<(), ErrorCode> {
        self.giving()?
            .check(packages, |ground, given| ground.check(given))
    }

    fn giving(&self) -> Result<Giving, ErrorCode> {
        let open = match self.write_gate() {
            WriteGate::GenesisUntrusted => return Err(ErrorCode::LogReferenceUnknown),
            WriteGate::ManifestPending => return Err(ErrorCode::ManifestStale),
            WriteGate::Open => sound(self.health),
            WriteGate::PinsFull => sound(self.health) && !self.pins_frozen(),
            _ => false,
        };
        let issuer = self.own_device.filter(|_| open);
        let issuer = issuer.ok_or(ErrorCode::LogAuthorNotPermitted)?;
        if !self.reached_head {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        let current = self.members_now();
        Ok(Giving {
            issuer,
            closed: self.closes_generation(&self.outcomes),
            leaving: current.as_ref().map_or_else(Vec::new, |m| self.leaving(m)),
            current,
            epochs: self.epochs(),
        })
    }

    /// Who of `current` a manifest that waits takes out: it does not name the
    /// device, by whatever certificate. Its author signed it, and whether it
    /// will act shows only when what it stands on is here. One of a lower number
    /// than the manifest that let the device in is older than the device, and
    /// says nothing of it. The device's segment does not tell that: a device can
    /// open the next one for itself.
    ///
    /// Nor does one count whose author is out, as far as anybody here can tell:
    /// of an account that is no member, or a device the main branch names no
    /// more and never named in that segment. A manifest closes only a segment of
    /// its own line, so nothing would ever end such a wait. A device the main
    /// branch has not named at all may have been let in by what is not here.
    ///
    /// Whom a control entry takes out that this version cannot read, it cannot tell:
    /// while one waits, everybody counts. With its file the space stops until an
    /// update anyway, and any closure under it ends the wait.
    fn leaving(&self, current: &ManifestSection) -> Vec<PackageFor> {
        let line = self.sections(&self.main_branch(&self.level_candidates));
        let mut chains = Keys::default();
        let members = line.iter().flat_map(|m| &m.members);
        for slot in members.flat_map(|m| &m.devices) {
            chains.insert(chain_key(&slot.chain()), 0);
        }
        let of_space = |entry: &LogEntry| {
            let (author, hash) = (&entry.chain, &entry.device_certificate_hash);
            let account = self.certificates.certificate(hash);
            let account = account.map(|c| c.account_identity_hash);
            let mut members = current.members.iter();
            let tip = line.last().and_then(|m| m.device(&author.device_id));
            members.any(|m| Some(m.account_identity_hash) == account)
                && (tip.is_some()
                    || chains.get(&chain_key(author)).is_some()
                    || !chains.has_prefix(author.device_id.as_bytes()))
        };
        let items = self.items.iter().zip(&self.outcomes);
        let waiting = items.filter(|(item, outcome)| {
            **outcome == EntryOutcome::Waiting && matches!(item.status, Status::Verified)
        });
        let waiting = waiting.map(|(item, _)| &item.entry);
        let waiting: Vec<&LogEntry> = waiting.filter(|entry| of_space(entry)).collect();
        let unread = waiting.iter().any(|entry| entry.is_unknown_control());
        let waiting = waiting.into_iter().filter_map(manifest_section);
        let waiting: Vec<&ManifestSection> = waiting.collect();
        let mut leaving = Vec::new();
        for member in &current.members {
            let account = member.account_identity_hash;
            let named = |m: &ManifestSection| {
                let mut members = m.members.iter();
                members.any(|m| m.account_identity_hash == account)
            };
            if unread || !waiting.iter().all(|next| named(next)) {
                leaving.push(PackageFor::Recovery(account));
            }
            for slot in &member.devices {
                let since = let_in(&line, &slot.device_id);
                let mut later = waiting.iter().filter(|next| since <= next.manifest_seq);
                if unread || later.any(|next| next.device(&slot.device_id).is_none()) {
                    leaving.push(PackageFor::Device(slot.device_certificate_hash));
                }
            }
        }
        leaving
    }

    /// The current manifest without the devices taken out beside it. In the own
    /// store a closure of any candidate acts, and the main branch may still
    /// name the device it took out (2b «Перенос изменения проигравшего состава
    /// (F6)»), in a segment that the device has opened for itself since, too. In
    /// the cloud there is no manifest beside the line.
    fn members_now(&self) -> Option<ManifestSection> {
        let mut current = self.current_manifest()?.1.clone();
        if self.profile == Profile::Cloud {
            return Some(current);
        }
        let line = self.sections(&self.main_branch(&self.level_candidates));
        let candidates = self.sections(&self.level_candidates);
        let taken_out = |d: &DeviceSlot| {
            let since = let_in(&line, &d.device_id);
            candidates.iter().any(|m| {
                let named = m.device(&d.device_id).is_some();
                let mut closed = m.closed_chains.iter().map(|c| c.chain);
                closed.any(|c| {
                    let own = c.device_id == d.device_id && c.chain_segment >= since;
                    c == d.chain() || own && !named
                })
            })
        };
        for member in &mut current.members {
            member.devices.retain(|d| !taken_out(d));
        }
        Some(current)
    }
}

/// The number of the manifest that let the device `id` in: down the main branch
/// `line` for as long as it is named.
fn let_in(line: &[&ManifestSection], id: &Uuid) -> u64 {
    let named = line.iter().rev().map_while(|m| m.device(id));
    named.last().map_or(1, |(_, slot)| slot.chain_segment)
}
