//! Why a cloud space is stopped and what this device may still do about it
//! (2a «Запись при остановке», «Причина и выход»): words for people are the
//! clients' to choose, by the cause.

use super::*;
use crate::v2::log::manifest::{DeviceSlot, ForkProof, Member};

/// Why the space is stopped, in the order a person is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopCause {
    /// A control entry this version does not understand.
    UpdateRequired,
    /// The server does not give what the device has pinned.
    ServerBehind,
    /// A manifest waits, or an entry waits for one.
    AccessChangePending,
    /// Two entries at one place of `chain`, and a manifest can close that;
    /// `own`: the chain is this device's.
    HistoryConflict { chain: ChainId, own: bool },
    /// Any other integrity error.
    HistoryInvalid,
    /// `integrity-withheld`: an entry still waits at the server's head, as a
    /// rule for one that is not here.
    ChangeMissing,
}

impl StopCause {
    /// The name every client keeps its words by.
    pub fn as_str(&self) -> &'static str {
        match self {
            StopCause::UpdateRequired => "update_required",
            StopCause::ServerBehind => "server_behind",
            StopCause::AccessChangePending => "access_change_pending",
            StopCause::HistoryConflict { .. } => "history_conflict",
            StopCause::HistoryInvalid => "history_invalid",
            StopCause::ChangeMissing => "change_missing",
        }
    }
}

/// What this device may sign in the stopped space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAction {
    /// A manifest that takes a person or a device out; `own_only`: only a
    /// device of this account.
    RemoveAccess { own_only: bool },
    /// A manifest that closes the fork of `chain`; with `reopen` the device
    /// goes on in a new segment, without it the device is out.
    CloseFork { chain: ChainId, reopen: bool },
}

/// Why the space is stopped and what helps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceStop {
    /// Never empty.
    pub causes: Vec<StopCause>,
    /// The code of the integrity error, for diagnostics.
    pub code: Option<ErrorCode>,
    /// The entries that are named and not here. One known by its hash alone
    /// has no place to tell: the entry that names it stands for it, as one
    /// does whose own certificate is not here. It may be empty whatever the
    /// causes, [`StopCause::ChangeMissing`] too: an entry also waits for one
    /// that is here and cut, or for an update.
    pub missing: Vec<EntryRef>,
    /// By all the causes at once, the strictest answer.
    pub offers: Vec<StopAction>,
}

/// The lowest fork of a chain that no closure closes.
pub(super) struct Fork {
    pub(super) chain: ChainId,
    position: u64,
    /// The closure that ends it, where a manifest can carry it.
    pub(super) closure: Option<Closed>,
}

/// What the rules accept, as the next manifest finds it.
pub(super) struct Ground<'a> {
    pub(super) ix: &'a Index,
    pub(super) pass: &'a Pass,
    manifest_index: Keys,
    /// The checkpoints, in order.
    pub(super) points: Vec<usize>,
    none: Keys,
    nothing: Covered,
    closures: Closures<'a>,
}

/// A manifest on top of the last one the rules accept, not signed: what
/// [`SpaceView::check_next`] reads of it.
struct Draft<'a> {
    run: Run<'a>,
    line: Line<'a>,
    /// Its signer's next entry; the section is the one it follows.
    entry: LogEntry,
}

impl SpaceView {
    /// Why the space is stopped: there while the gate is
    /// [`WriteGate::ManifestPending`] or [`WriteGate::SpaceStopped`], and only
    /// then. It reads the whole generation again.
    pub fn stop(&self) -> Option<SpaceStop> {
        let pending = match self.write_gate() {
            WriteGate::ManifestPending => true,
            WriteGate::SpaceStopped => false,
            _ => return None,
        };
        let ix = self.index(&self.pins.as_ref()?.trusted_genesis);
        let pass = self.settle(&ix, None);
        let ground = self.ground(&ix, &pass);
        let forks = self.forks(&ground);
        let (causes, missing) = self.causes(&ix, &pass, &forks);
        let offers = if pending {
            Vec::new()
        } else {
            self.offers(&ground, &forks)
        };
        let code = match self.health {
            SpaceHealth::IntegrityError(code) => Some(code),
            _ => None,
        };
        Some(SpaceStop {
            causes,
            code,
            missing,
            offers,
        })
    }

    /// The causes in their order, and what is missing.
    fn causes(&self, ix: &Index, pass: &Pass, forks: &[Fork]) -> (Vec<StopCause>, Vec<EntryRef>) {
        let mut causes = Vec::new();
        if pass.stopped {
            causes.push(StopCause::UpdateRequired);
        }
        let faults = self.pin_faults(ix, pass);
        // The pinned manifest itself, or one under it.
        let lost = self.lost_manifest().is_some_and(|hash| {
            let under = self.by_body.get(&hash).is_some_and(|i| ix.unplaced[i]);
            under || !self.is_here(&hash, None)
        });
        if lost || faults.contains(&ErrorCode::LogReferenceRegressed) {
            causes.push(StopCause::ServerBehind);
        }
        // What a newer version has to read waits for that alone.
        let waiting = self.waiting_for_manifests(ix, pass);
        let proofs = self.proofs_of_manifests(ix, pass);
        if waiting.iter().any(|&i| !pass.held[i]) || !proofs.is_empty() {
            causes.push(StopCause::AccessChangePending);
        }
        let conflicts = forks.iter().filter(|f| f.closure.is_some());
        causes.extend(conflicts.map(|f| StopCause::HistoryConflict {
            chain: f.chain,
            own: self.own_device == Some(f.chain.device_id),
        }));
        // What a closed fork cuts with it is no error of its own.
        let goes_with_a_fork = |i: usize| {
            let r = &self.items[i].entry_ref;
            self.items[i].entry.content_kind != entry::KIND_MANIFEST
                && forks
                    .iter()
                    .any(|f| f.closure.is_some() && f.chain == r.chain && f.position <= r.position)
        };
        // The runs of a round may each find another error; one with none waits.
        let broken = |run: &Vec<usize>| run.iter().any(|&i| !goes_with_a_fork(i));
        let in_every_run = pass.broken.iter().all(broken);
        let invalid = ix.integrity.is_some()
            || faults.contains(&ErrorCode::LogFork)
            || self.pinned_close_lifted(ix, pass).is_some()
            || forks.iter().any(|f| f.closure.is_none())
            || !pass.at_closures.is_empty()
            || in_every_run;
        if invalid {
            causes.push(StopCause::HistoryInvalid);
        }
        let mut missing = self.missing(ix, pass);
        if self.reached_head && (self.health == SpaceHealth::Withheld || !missing.is_empty()) {
            causes.push(StopCause::ChangeMissing);
        }
        // The pinned manifest is here with all that is under it, and these
        // rules drop it.
        if causes.is_empty() {
            causes.push(StopCause::ServerBehind);
        }
        if causes.contains(&StopCause::ServerBehind) || !faults.is_empty() {
            let let_go = self.heads_let_go(&pass.manifests);
            let heads = self.pins.iter().flat_map(|p| &p.chain_heads);
            missing.extend(heads.filter(|h| !self.is_here(&h.entry_hash, Some(h)) && !let_go(h)));
        }
        missing.sort_by_key(|r| (r.chain, r.position, r.entry_hash));
        missing.dedup();
        (causes, missing)
    }

    /// The entry `hash` is here with its signature checked, at the place `at`
    /// if that is known.
    pub(super) fn is_here(&self, hash: &[u8; 32], at: Option<&EntryRef>) -> bool {
        self.by_body.get(hash).is_some_and(|i| {
            let item = &self.items[i];
            matches!(item.status, Status::Verified) && at.is_none_or(|r| item.entry_ref == *r)
        })
    }

    /// What the entries name that are applied, or wait for something else than
    /// an update, or tell of a manifest that is not here though a closure cuts
    /// them; and that is not here.
    fn missing(&self, ix: &Index, pass: &Pass) -> Vec<EntryRef> {
        let mut list: Vec<EntryRef> = Vec::new();
        // Known by the hash alone, and the entry that names it.
        let mut by_hash: Vec<([u8; 32], EntryRef)> = Vec::new();
        let given = self.given_evidence();
        for (i, item) in self.items.iter().enumerate() {
            let tells = pass.out[i] == EntryOutcome::Waiting || ix.unplaced[i];
            let waits = tells && !pass.held[i];
            if !waits && pass.out[i] != EntryOutcome::Applied {
                continue;
            }
            let (refs, hashes) = self.not_here(item, &given, waits);
            list.extend(refs);
            by_hash.extend(hashes.into_iter().map(|hash| (hash, item.entry_ref)));
        }
        // Of a proof the log has not: a manifest itself, or the one it names.
        for item in self.proofs_of_manifests(ix, pass) {
            let named = item.entry.manifest_hash;
            if self.is_here(&named, None) {
                list.push(item.entry_ref);
            } else {
                by_hash.push((named, item.entry_ref));
            }
        }
        let mut placed = Keys::default();
        for r in &list {
            placed.insert(r.entry_hash.to_vec(), 0);
        }
        by_hash.retain(|(hash, _)| placed.get(hash).is_none());
        // A pinned head is known with its place.
        let heads = self.pins.iter().flat_map(|p| &p.chain_heads);
        let pinned = |hash| heads.clone().find(|h| h.entry_hash == hash);
        list.extend(
            by_hash
                .iter()
                .map(|(hash, own)| *pinned(*hash).unwrap_or(own)),
        );
        list
    }

    /// The verified evidence, by hash.
    pub(super) fn given_evidence(&self) -> Keys {
        let mut given = Keys::default();
        for (i, e) in self.evidence.iter().enumerate() {
            if matches!(e.status, Status::Verified) {
                given.insert(e.entry_ref.entry_hash.to_vec(), i);
            }
        }
        given
    }

    /// What `item` names and is not here, by its place, and by its hash where
    /// that is all it tells. One that `waits` needs more than one the rules
    /// took: what it stands on too.
    pub(super) fn not_here(
        &self,
        item: &Item,
        given: &Keys,
        waits: bool,
    ) -> (Vec<EntryRef>, Vec<[u8; 32]>) {
        let (entry, own) = (&item.entry, item.entry_ref);
        let mut list: Vec<EntryRef> = Vec::new();
        let mut hashes = Vec::new();
        let mut name = |r: EntryRef| {
            if !self.is_here(&r.entry_hash, Some(&r)) {
                list.push(r);
            }
        };
        // Of an entry whose certificate is not here nothing is known: it
        // stands for that.
        if !matches!(item.status, Status::Verified) {
            name(own);
            return (list, hashes);
        }
        entry.seen_heads.iter().for_each(|r| name(*r));
        for c in manifest_section(entry)
            .iter()
            .flat_map(|m| &m.closed_chains)
        {
            let at = |position, entry_hash| EntryRef {
                chain: c.chain,
                position,
                entry_hash,
            };
            if c.position > 0 {
                name(at(c.position, c.entry_hash));
            }
            let Some(proof) = c.fork else { continue };
            for hash in [proof.hash_a, proof.hash_b] {
                if given.get(&hash).is_none() {
                    name(at(proof.fork_position, hash));
                }
            }
        }
        if waits {
            if entry.position > 1 {
                name(EntryRef {
                    position: entry.position - 1,
                    entry_hash: entry.prev_entry_hash,
                    ..own
                });
            }
            if let Section::Checkpoint(c) = &entry.section {
                let heads = c.frontier.iter().filter(|r| r.position > 0);
                heads.for_each(|r| name(*r));
            }
            hashes.push(entry.manifest_hash);
            hashes.extend(entry.checkpoint_ref);
            hashes.retain(|hash| !self.is_here(hash, None));
        }
        (list, hashes)
    }

    pub(super) fn ground<'a>(&'a self, ix: &'a Index, pass: &'a Pass) -> Ground<'a> {
        let mut manifest_index = Keys::default();
        for &m in &pass.manifests {
            manifest_index.insert(self.items[m].entry_ref.entry_hash.to_vec(), m);
        }
        let seq = |i: usize| point_section(&self.items[i].entry).map(|c| c.checkpoint_seq);
        let mut points: Vec<usize> = (0..self.items.len())
            .filter(|&i| pass.out[i] == EntryOutcome::Applied && seq(i).is_some())
            .collect();
        points.sort_by_key(|&i| seq(i));
        Ground {
            ix,
            pass,
            manifest_index,
            points,
            none: Keys::default(),
            nothing: Covered::default(),
            closures: self.closures_of(&pass.manifests),
        }
    }

    /// The run that the next manifest is judged in.
    pub(super) fn run_on<'a>(&'a self, on: &'a Ground<'_>) -> Run<'a> {
        let (ix, pass) = (on.ix, on.pass);
        Run {
            items: &self.items,
            by_hash: &ix.by_hash,
            places: &ix.places,
            proof_only: &ix.proof_only,
            manifests: &pass.manifests,
            manifest_index: &on.manifest_index,
            closures: &on.closures,
            accepted: &on.closures,
            allowed: None,
            confirmed: &on.none,
            points: &on.points,
            covered: &on.nothing,
            main: &[],
            decided: &[],
            stuck: &on.none,
            prefer: &on.none,
            close: CloseRule::Served,
        }
    }

    /// The first free place of `chain` and the hash before it; `Err` with the
    /// entry that does not let the chain `go_on`.
    pub(super) fn next_place(
        &self,
        on: &Ground<'_>,
        chain: &ChainId,
        go_on: fn(EntryOutcome) -> bool,
    ) -> Result<(u64, [u8; 32]), usize> {
        let (position, hash) = self.end_of(on, chain, go_on);
        match on.ix.places.get(&place_key(chain, position)) {
            Some(i) => Err(i),
            None => Ok((position, hash)),
        }
    }

    /// The first place of `chain` that is free or has an entry that does not let
    /// it `go_on`, and the hash before it.
    fn end_of(
        &self,
        on: &Ground<'_>,
        chain: &ChainId,
        go_on: fn(EntryOutcome) -> bool,
    ) -> (u64, [u8; 32]) {
        let mut position = 1;
        let mut hash = entry::chain_genesis(&self.space_id, self.log_generation, chain);
        let at = |position| on.ix.places.get(&place_key(chain, position));
        while let Some(i) = at(position).filter(|&i| go_on(on.pass.out[i])) {
            hash = self.items[i].entry_ref.entry_hash;
            position += 1;
        }
        (position, hash)
    }

    /// The plain closure of `chain` where the server has its head, as far as this
    /// device can tell: past what waits for an update too. A server takes no
    /// closure below its head (`cut_stale`), and nothing read later would raise
    /// one that stops at such an entry.
    pub(super) fn closure_at_end(&self, on: &Ground<'_>, chain: ChainId) -> Closed {
        let (next, entry_hash) = self.end_of(on, &chain, not_refused);
        Closed {
            chain,
            position: next - 1,
            entry_hash,
            fork: None,
        }
    }

    /// The pins hold a head of `chain`, the signer's, that is not here with all
    /// that is under it: the server lost it, hides it or has not given it yet. A
    /// manifest signed now would take its place, or stand past another entry in
    /// it. That is a fork for every device that pinned the head, and no closure
    /// goes below a manifest. The lost entry goes back first, in the same bytes.
    pub(super) fn misses_the_head_of(&self, chain: &ChainId) -> bool {
        let mut heads = self.pins.iter().flat_map(|p| &p.chain_heads);
        heads.any(|h| h.chain == *chain && !self.chain_whole(h))
    }

    /// The manifest the device of `slot` would sign next; none past an entry of
    /// its chain that does not let it `go_on`, or in a closed generation.
    fn draft<'a>(
        &'a self,
        on: &'a Ground<'_>,
        slot: &DeviceSlot,
        go_on: fn(EntryOutcome) -> bool,
    ) -> Option<Draft<'a>> {
        if self.closes_generation(&on.pass.out) {
            return None;
        }
        let run = self.run_on(on);
        let tip = &self.items[*on.pass.manifests.last()?];
        let chain = slot.chain();
        let (position, prev_entry_hash) = self.next_place(on, &chain, go_on).ok()?;
        let entry = LogEntry {
            chain,
            position,
            prev_entry_hash,
            device_certificate_hash: slot.device_certificate_hash,
            op_id: Uuid::nil(),
            // Of the epoch the last manifest opened, if it did: its own header
            // is in the one before.
            key_epoch: manifest_section(&tip.entry)?.key_epoch,
            manifest_hash: tip.entry_ref.entry_hash,
            seen_heads: Vec::new(),
            ..tip.entry.clone()
        };
        Some(Draft {
            line: self.line(&run, &chain, position),
            run,
            entry,
        })
    }

    /// Whether the rules accept `draft` with this change.
    fn accepts(&self, draft: &Draft<'_>, edit: impl FnOnce(&mut ManifestSection)) -> bool {
        let mut entry = draft.entry.clone();
        let Section::Manifest(mut next) = entry.section else {
            return false;
        };
        next.manifest_seq = next.manifest_seq.saturating_add(1);
        next.prev_manifest_hash = entry.manifest_hash;
        edit(&mut next);
        entry.section = Section::Manifest(next);
        let (run, line) = (&draft.run, &draft.line);
        self.check_next(run, line, &self.certificates, &entry, &[0; 32], false)
            .is_ok()
    }

    /// The forks no closure closes, by chain, the lowest of each.
    pub(super) fn forks(&self, on: &Ground<'_>) -> Vec<Fork> {
        let mut list: Vec<Fork> = Vec::new();
        for &i in &on.pass.open_forks {
            let r = &self.items[i].entry_ref;
            match list.iter_mut().find(|f| f.chain == r.chain) {
                Some(f) => f.position = f.position.min(r.position),
                None => list.push(Fork {
                    chain: r.chain,
                    position: r.position,
                    closure: None,
                }),
            }
        }
        list.sort_by_key(|f| f.chain);
        for f in &mut list {
            f.closure = self
                .fork_closure(on, f)
                .filter(|closed| self.can_be_closed(on, closed));
        }
        list
    }

    /// The closure right before `f`, with two entries that stand on the one it
    /// names; none while those are not here, nor while a manifest is at the
    /// place, which no closure of its level cuts.
    fn fork_closure(&self, on: &Ground<'_>, f: &Fork) -> Option<Closed> {
        let place = |position| on.ix.places.get(&place_key(&f.chain, position));
        let position = f.position - 1;
        let entry_hash = match position {
            0 => entry::chain_genesis(&self.space_id, self.log_generation, &f.chain),
            _ => self.items[place(position)?].entry_ref.entry_hash,
        };
        let others = on.pass.open_forks.iter().copied();
        let there: Vec<&Item> = others
            .chain(place(f.position))
            .map(|i| &self.items[i])
            .filter(|item| {
                let r = &item.entry_ref;
                (r.chain, r.position) == (f.chain, f.position)
            })
            .collect();
        let manifest = |item: &&Item| item.entry.content_kind == entry::KIND_MANIFEST;
        if there.iter().any(manifest) {
            return None;
        }
        let mut hashes: Vec<[u8; 32]> = there
            .into_iter()
            .filter(|item| item.entry.prev_entry_hash == entry_hash)
            .map(|item| item.entry_ref.entry_hash)
            .collect();
        hashes.sort_unstable();
        let [hash_a, hash_b, ..] = hashes[..] else {
            return None;
        };
        Some(Closed {
            chain: f.chain,
            position,
            entry_hash,
            fork: Some(ForkProof {
                fork_position: f.position,
                hash_a,
                hash_b,
            }),
        })
    }

    /// Whether some device can sign `closed`, now or once its chain goes on: an
    /// owner's, or another one of that account; the rules ask the same of each.
    /// Not the device itself: past the fork its place is taken, for the server
    /// and for every client.
    fn can_be_closed(&self, on: &Ground<'_>, closed: &Closed) -> bool {
        let device = closed.chain.device_id;
        let tip = on.pass.manifests.last();
        let Some(tip) = tip.and_then(|&t| manifest_section(&self.items[t].entry)) else {
            return false;
        };
        let signers = |m: &&Member| {
            m.role() == Role::Owner || m.devices.iter().any(|slot| slot.device_id == device)
        };
        let mut slots = tip.members.iter().filter(signers).flat_map(|m| &m.devices);
        slots
            .find_map(|slot| {
                (slot.device_id != device).then(|| self.draft(on, slot, not_refused))?
            })
            .is_some_and(|draft| {
                [true, false]
                    .iter()
                    .any(|&reopen| self.accepts(&draft, |next| close(next, *closed, reopen)))
            })
    }

    /// What the rules accept of this device now. While its own chain is forked
    /// and another device can close that, nothing: a manifest it signs stands
    /// past the fork, and puts that below the history for good. Nothing either
    /// while the last entry of that chain in the pins is not here.
    fn offers(&self, on: &Ground<'_>, forks: &[Fork]) -> Vec<StopAction> {
        let mut offers = Vec::new();
        let tip = on.pass.manifests.last();
        let Some((own, slot)) = tip
            .and_then(|&t| manifest_section(&self.items[t].entry))
            .and_then(|tip| tip.device(&self.own_device?))
            .filter(|(member, _)| self.own_account == Some(member.account_identity_hash))
        else {
            return offers;
        };
        let conflicts: Vec<Closed> = forks.iter().filter_map(|f| f.closure).collect();
        let chain = slot.chain();
        if conflicts.iter().any(|c| c.chain == chain) || self.misses_the_head_of(&chain) {
            return offers;
        }
        let Some(draft) = self.draft(on, slot, taken) else {
            return offers;
        };
        let own_only = own.role() != Role::Owner;
        if self.can_remove(on, &draft, own) {
            offers.push(StopAction::RemoveAccess { own_only });
        }
        for closed in conflicts {
            for reopen in [true, false] {
                if self.accepts(&draft, |next| close(next, closed, reopen)) {
                    let chain = closed.chain;
                    offers.push(StopAction::CloseFork { chain, reopen });
                }
            }
        }
        offers
    }

    /// The last entry of each chain that the rules take, by chain.
    pub(super) fn taken_heads(&self, on: &Ground<'_>) -> Keys {
        let mut heads = Keys::default();
        for (i, item) in self.items.iter().enumerate() {
            let r = &item.entry_ref;
            let key = chain_key(&r.chain);
            let last = heads.get(&key);
            let last = last.map_or(0, |j| self.items[j].entry_ref.position);
            if taken(on.pass.out[i]) && r.position > last {
                heads.insert(key, i);
            }
        }
        heads
    }

    /// The plain closure of `chain` at its last entry in `heads`, or before the
    /// first one.
    pub(super) fn closure_at_head(&self, heads: &Keys, chain: ChainId) -> Closed {
        let head = heads.get(&chain_key(&chain));
        let head = head.map(|i| &self.items[i].entry_ref);
        Closed {
            chain,
            position: head.map_or(0, |r| r.position),
            entry_hash: head.map_or_else(
                || entry::chain_genesis(&self.space_id, self.log_generation, &chain),
                |r| r.entry_hash,
            ),
            fork: None,
        }
    }

    /// Whether there is a person or a device `own` can take out. One closure is
    /// easier to carry than all of a person's.
    fn can_remove(&self, on: &Ground<'_>, draft: &Draft<'_>, own: &Member) -> bool {
        let Section::Manifest(tip) = &draft.entry.section else {
            return false;
        };
        let heads = self.taken_heads(on);
        let closure = |chain| self.closure_at_head(&heads, chain);
        let owner = own.role() == Role::Owner;
        tip.members.iter().any(|member| {
            let account = member.account_identity_hash;
            if account != own.account_identity_hash && !owner {
                return false;
            }
            if member.devices.is_empty() {
                let out = |m: &Member| m.account_identity_hash == account;
                return self.accepts(draft, |next| next.members.retain(|m| !out(m)));
            }
            let mut slots = member.devices.iter();
            slots.any(|slot| self.accepts(draft, |next| close(next, closure(slot.chain()), false)))
        })
    }
}

/// The rules refuse all that follows in the chain.
fn not_refused(outcome: EntryOutcome) -> bool {
    !matches!(outcome, EntryOutcome::Rejected(_))
}

/// The rules go on in the chain now. Past an entry that waits a manifest would
/// wait as well, and stop every write until then.
pub(super) fn taken(outcome: EntryOutcome) -> bool {
    matches!(
        outcome,
        EntryOutcome::Applied | EntryOutcome::BlockedCausalHistory
    )
}

/// Adds `closed` to `next`. The device goes on in a new segment with
/// `reopen`, or is out.
pub(super) fn close(next: &mut ManifestSection, closed: Closed, reopen: bool) {
    let seq = next.manifest_seq;
    for member in &mut next.members {
        if reopen {
            let slots = member.devices.iter_mut();
            slots
                .filter(|slot| slot.chain() == closed.chain)
                .for_each(|slot| slot.chain_segment = seq);
        } else {
            member.devices.retain(|slot| slot.chain() != closed.chain);
        }
    }
    let at = next
        .closed_chains
        .partition_point(|c| c.chain < closed.chain);
    next.closed_chains.insert(at, closed);
}
