//! What the cloud's rules say of an entry this device has not signed yet: a
//! manifest, or the close of the generation (2a «Запись при остановке»).

use super::epochs::adds_rights;
use super::stop::{Ground, close, taken};
use super::*;

impl SpaceView {
    /// [`SpaceView::check_draft_manifest`] in the cloud: the checks of the
    /// server, on top of the last manifest and the last checkpoint the rules
    /// accept, applied or held back by a stop. Some only the server makes:
    /// - a closure stands at the head of its chain (`cut_stale`);
    /// - after the closure of a fork the state of the next checkpoint is within
    ///   its limit (`space_state_full`);
    /// - the entries of a fork's proof have no `ext` and a suite the server
    ///   knows (`fork_proof_invalid`): the same draft is refused each time;
    /// - `ext` is empty (`encoding_non_canonical`; this client writes none).
    pub(super) fn check_cloud_draft(
        &self,
        ix: &Index,
        entry: &LogEntry,
        next: &ManifestSection,
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let gate = self.write_gate();
        if gate == WriteGate::ManifestPending {
            return Err(ErrorCode::ManifestStale);
        }
        let pass = self.settle(ix, None);
        let on = self.ground(ix, &pass);
        let hash = |i: usize| self.items[i].entry_ref.entry_hash;
        let tip = pass.manifests.last().ok_or(ErrorCode::ManifestStale)?;
        let current = manifest_section(&self.items[*tip].entry);
        let current = current
            .filter(|_| hash(*tip) == entry.manifest_hash)
            .ok_or(ErrorCode::ManifestStale)?;
        if self.closes_generation(&pass.out) {
            return Err(ErrorCode::GenerationClosed);
        }
        if gate == WriteGate::SpaceStopped && adds_rights(current, next) {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        let chain = entry.chain;
        let place = self.own_place(&on, &chain)?;
        if place != (entry.position, entry.prev_entry_hash) {
            return Err(ErrorCode::LogChainMismatch);
        }
        if entry.checkpoint_ref != on.points.last().map(|&p| hash(p)) {
            return Err(ErrorCode::ManifestStale);
        }
        let mut seen = entry.seen_heads.iter();
        if !seen.all(|r| self.is_here(&r.entry_hash, Some(r))) {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        let same_op = |item: &Item| {
            item.entry.op_id == entry.op_id && item.entry.chain.device_id == chain.device_id
        };
        let mut all = self.items.iter().zip(&pass.out);
        if all.any(|(item, out)| taken(*out) && same_op(item)) || self.is_base_op(entry) {
            return Err(ErrorCode::LogOpIdConflict);
        }
        let run = self.run_on(&on);
        let line = self.line(&run, &chain, entry.position);
        let certificates = Beside {
            kept: &self.certificates,
            given: certificates,
        };
        self.check_next(&run, &line, &certificates, entry, &[0; 32], false)
    }

    /// The section of the next manifest in the cloud, as the last one the rules
    /// accept: the caller changes what it means to and leaves the rest. Refused
    /// as [`SpaceView::next_entry`] refuses a manifest, which gives the place
    /// for it. Whether the change may be signed is
    /// [`SpaceView::check_draft_manifest`]'s to say.
    pub fn draft_section(&self) -> Result<ManifestSection, ErrorCode> {
        self.next_entry(entry::KIND_MANIFEST)?;
        let (hash, current) = self.current_manifest().ok_or(ErrorCode::ManifestStale)?;
        Ok(ManifestSection {
            manifest_seq: current.manifest_seq.saturating_add(1),
            prev_manifest_hash: hash,
            ..current.clone()
        })
    }

    /// [`SpaceView::draft_section`] with `chain` closed: at its last entry that
    /// has all below it here, or right before its fork, with the proof. The
    /// device goes on in a new segment with `reopen`, or is out; its person stays
    /// in the section, with no device if that was the last one, and then goes on
    /// receiving the key of each new epoch, by its recovery package. To take the
    /// person out the caller removes the member too.
    ///
    /// `manifest_change_not_permitted` when the last manifest does not have
    /// `chain` open, and `log_fork` when nobody can close its fork. One entry of
    /// the proof is not in the server's log: it goes in the request as evidence.
    /// When the chain went on since the read the server answers `cut_stale`:
    /// read on and draft again.
    pub fn draft_closing(
        &self,
        chain: &ChainId,
        reopen: bool,
    ) -> Result<ManifestSection, ErrorCode> {
        let mut next = self.draft_section()?;
        if next
            .device(&chain.device_id)
            .is_none_or(|(_, slot)| slot.chain() != *chain)
        {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        let trusted = self.pins.as_ref().map(|p| p.trusted_genesis);
        let trusted = trusted.ok_or(ErrorCode::LogReferenceUnknown)?;
        let ix = self.index(&trusted);
        let pass = self.settle(&ix, None);
        let on = self.ground(&ix, &pass);
        let closed = match self.forks(&on).iter().find(|f| f.chain == *chain) {
            Some(fork) => fork.closure.ok_or(ErrorCode::LogFork)?,
            None => self.closure_at_end(&on, *chain),
        };
        close(&mut next, closed, reopen);
        Ok(next)
    }

    /// The place of the next entry of the signer's `chain`, and the hash before
    /// it. No place:
    /// - past its own fork, while another device can close that: `log_fork`. An
    ///   entry there would put the fork below the history, and no other device
    ///   could close it any more;
    /// - while its last entry in the pins, or one under that, is not here, and
    ///   past an entry that waits: `log_reference_unknown`;
    /// - past one a closure cut, `log_after_cut`, or the rules refused: its code.
    pub(super) fn own_place(
        &self,
        on: &Ground<'_>,
        chain: &ChainId,
    ) -> Result<(u64, [u8; 32]), ErrorCode> {
        let forks = self.forks(on);
        let mut forks = forks.iter();
        if forks.any(|f| f.chain == *chain && f.closure.is_some()) {
            return Err(ErrorCode::LogFork);
        }
        if self.misses_the_head_of(chain) {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        let place = self.next_place(on, chain, taken);
        place.map_err(|i| match on.pass.out[i] {
            EntryOutcome::Rejected(code) => code,
            EntryOutcome::ReturnedToQueue => ErrorCode::LogAfterCut,
            _ => ErrorCode::LogReferenceUnknown,
        })
    }

    /// Whether this device may sign the close `entry` of the generation: under
    /// the current manifest, by an owner, and only while the space is sound
    /// and its gate open or [`WriteGate::PinsFull`]. How a stopped device
    /// closes one is not decided yet (2a «Запись при остановке»), so there it is
    /// `log_kind_not_accepted`; while a manifest waits, `manifest_stale`; and
    /// before the first head of the session, `log_reference_unknown`. The
    /// checkpoint it stands on is not signed yet either, so only that one is
    /// named is checked here: which one, and the place in the chain right
    /// after it, are the server's to compare.
    pub fn check_draft_close(&self, entry: &LogEntry) -> Result<(), ErrorCode> {
        let open = match self.write_gate() {
            WriteGate::GenesisUntrusted => return Err(ErrorCode::LogReferenceUnknown),
            WriteGate::ManifestPending => return Err(ErrorCode::ManifestStale),
            WriteGate::Open | WriteGate::PinsFull => sound(self.health),
            _ => false,
        };
        if !open || !matches!(entry.section, Section::GenerationClose) {
            return Err(ErrorCode::LogKindNotAccepted);
        }
        // Until then nothing tells that the server has lost what the pins hold,
        // and in a closed generation that is an error for good.
        if !self.reached_head {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        if entry.space_id != self.space_id || entry.log_generation != self.log_generation {
            return Err(ErrorCode::LogChainMismatch);
        }
        if self.closes_generation(&self.outcomes) {
            return Err(ErrorCode::GenerationClosed);
        }
        let current = self.current_manifest();
        let (_, manifest) = current
            .filter(|(hash, _)| *hash == entry.manifest_hash)
            .ok_or(ErrorCode::ManifestStale)?;
        match manifest.device(&entry.chain.device_id) {
            Some((member, slot))
                if member.role() == Role::Owner
                    && slot.chain() == entry.chain
                    && slot.device_certificate_hash == entry.device_certificate_hash
                    && manifest.key_epoch == entry.key_epoch => {}
            _ => return Err(ErrorCode::LogAuthorNotPermitted),
        }
        // As for any entry that goes below the checkpoint its chain named.
        match entry.checkpoint_ref {
            Some(_) => Ok(()),
            None => Err(ErrorCode::LogReferenceRegressed),
        }
    }
}
