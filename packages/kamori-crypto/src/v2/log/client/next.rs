//! Where the next entry of this device goes in the cloud: its place in the
//! chain, what its header names, and which heads it has seen since its last one
//! (2a, `seen_heads` and «Запись при остановке»).

use super::stop::{Ground, taken};
use super::*;
use crate::v2::kdf;
use crate::v2::log::bounds::SEEN_HEADS_MAX;
use crate::v2::log::checkpoint;

/// All that the header of the next entry takes from the view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextEntry {
    pub chain: ChainId,
    pub position: u64,
    pub prev_entry_hash: [u8; 32],
    pub device_certificate_hash: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub key_epoch: u32,
    pub checkpoint_ref: Option<[u8; 32]>,
    /// By chain. Past [`SEEN_HEADS_MAX`] the rest is named by the next entry.
    pub seen_heads: Vec<EntryRef>,
}

impl NextEntry {
    /// The place right after `entry`, for the next one of the same request. A
    /// manifest may move its signer to another segment or certificate: the next
    /// entry goes there. After one that takes the signer out there is none, and
    /// the server refuses what is signed for this place.
    pub fn after(&self, entry: &LogEntry, entry_hash: [u8; 32]) -> NextEntry {
        let mut next = NextEntry {
            position: entry.position.saturating_add(1),
            prev_entry_hash: entry_hash,
            // Nothing was read in between.
            seen_heads: Vec::new(),
            ..self.clone()
        };
        match &entry.section {
            Section::Manifest(m) => {
                next.manifest_hash = entry_hash;
                next.key_epoch = m.key_epoch;
                if let Some((_, slot)) = m.device(&self.chain.device_id) {
                    next.device_certificate_hash = slot.device_certificate_hash;
                    if slot.chain() != self.chain {
                        let (space, generation) = (&entry.space_id, entry.log_generation);
                        next.chain = slot.chain();
                        next.position = 1;
                        next.prev_entry_hash = entry::chain_genesis(space, generation, &next.chain);
                    }
                }
            }
            Section::Checkpoint(_) => next.checkpoint_ref = Some(entry_hash),
            _ => {}
        }
        next
    }
}

impl SpaceView {
    /// The place of the next entry of kind `content_kind` in the cloud: an
    /// ordinary one, a manifest or a checkpoint. An honest server that has
    /// nothing newer takes an entry there, as far as the header goes, if this
    /// view was given no manifest and no checkpoint that the server has not:
    /// the header names the last of each. One the server lost is the caller's
    /// to keep from the view. So is an entry of the own chain that the server
    /// lost and took another one for, while no other device can close that fork:
    /// the place given is past the lost one, and the server answers
    /// `log_chain_mismatch` each time. Refused with the first that holds:
    ///
    /// - another kind, or the own store: `log_kind_not_accepted`;
    /// - without a trusted genesis: `log_reference_unknown`;
    /// - while a manifest waits: `manifest_stale`;
    /// - in a stopped space: `log_author_not_permitted`, but for a manifest;
    /// - before the first head of the session: `log_reference_unknown`;
    /// - in a closed generation: `generation_closed`;
    /// - the device is not in the last manifest, or its role does not write this
    ///   kind: `log_author_not_permitted`;
    /// - its own chain is forked and another device can close that: `log_fork`;
    /// - its last pinned entry is not here, or one of its entries waits:
    ///   `log_reference_unknown`;
    /// - one of them was cut, `log_after_cut`, or refused: the code of that.
    ///
    /// What a manifest may change is [`SpaceView::check_draft_manifest`]'s to
    /// say. That [`SpaceView::reached_server_head`] pinned nothing holds back no
    /// manifest: a stopped space is mended by one. Ask after a whole read, not in
    /// the middle of the next one, as for [`SpaceView::seal_epoch`].
    pub fn next_entry(&self, content_kind: u8) -> Result<NextEntry, ErrorCode> {
        let manifest = content_kind == entry::KIND_MANIFEST;
        let least = match content_kind {
            0x01..=0x7F => Role::Editor,
            entry::KIND_MANIFEST => Role::Reader,
            entry::KIND_CHECKPOINT => Role::Owner,
            _ => return Err(ErrorCode::LogKindNotAccepted),
        };
        if self.profile != Profile::Cloud {
            return Err(ErrorCode::LogKindNotAccepted);
        }
        let trusted = self.pins.as_ref().map(|p| p.trusted_genesis);
        let trusted = trusted.ok_or(ErrorCode::LogReferenceUnknown)?;
        match self.write_gate() {
            WriteGate::ManifestPending => return Err(ErrorCode::ManifestStale),
            WriteGate::Open => {}
            WriteGate::SpaceStopped if manifest => {}
            _ => return Err(ErrorCode::LogAuthorNotPermitted),
        }
        if !self.reached_head {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        // What the rules accept, held back by a stop or not.
        let ix = self.index(&trusted);
        let pass = self.settle(&ix, None);
        if self.closes_generation(&pass.out) {
            return Err(ErrorCode::GenerationClosed);
        }
        let tip = pass.manifests.last().map(|&t| &self.items[t]);
        let own = tip.and_then(|tip| {
            let section = manifest_section(&tip.entry)?;
            let (member, slot) = section.device(&self.own_device?)?;
            let is_own = self.own_account == Some(member.account_identity_hash);
            (is_own && member.role() >= least).then_some((tip, section, slot))
        });
        let (tip, section, slot) = own.ok_or(ErrorCode::LogAuthorNotPermitted)?;
        let on = self.ground(&ix, &pass);
        let chain = slot.chain();
        let (position, prev_entry_hash) = self.own_place(&on, &chain)?;
        Ok(NextEntry {
            chain,
            position,
            prev_entry_hash,
            device_certificate_hash: slot.device_certificate_hash,
            manifest_hash: tip.entry_ref.entry_hash,
            key_epoch: section.key_epoch,
            checkpoint_ref: on
                .points
                .last()
                .map(|&p| self.items[p].entry_ref.entry_hash),
            seen_heads: self.heads_since(&on, section, &chain, position),
        })
    }

    /// The section of the next checkpoint, over all the rules take: each chain
    /// the last manifest has open at its last entry, each closed one at its
    /// closure. Refused as [`SpaceView::next_entry`] refuses a checkpoint, which
    /// gives the place for it: nothing goes in between, for the section names
    /// the entry before. `checkpoint_state_too_large` past the limit. When one
    /// is due is the caller's to say
    /// ([`CLOSED_CHAIN_CHECKPOINT_AT`](crate::v2::log::bounds::CLOSED_CHAIN_CHECKPOINT_AT)).
    pub fn draft_checkpoint(&self) -> Result<CheckpointSection, ErrorCode> {
        self.next_entry(entry::KIND_CHECKPOINT)?;
        let trusted = self.pins.as_ref().map(|p| p.trusted_genesis);
        let trusted = trusted.ok_or(ErrorCode::LogReferenceUnknown)?;
        let ix = self.index(&trusted);
        let pass = self.settle(&ix, None);
        let on = self.ground(&ix, &pass);
        let (_, current) = self.current_manifest().ok_or(ErrorCode::ManifestStale)?;
        let ends = self.taken_heads(&on);
        let open = current.members.iter().flat_map(|m| &m.devices);
        let open = open.map(|slot| self.closure_at_head(&ends, slot.chain()));
        let closed = current.closed_chains.iter().copied();
        let mut frontier: Vec<EntryRef> = Vec::new();
        let mut by_chain = Keys::default();
        for end in open.chain(closed) {
            by_chain.insert(chain_key(&end.chain), frontier.len());
            frontier.push(end.anchor());
        }
        let order = by_chain.values();
        let frontier: Vec<EntryRef> = order.into_iter().map(|n| frontier[n]).collect();
        // A chain whose closure was let go stays in the set, as high as a
        // checkpoint before had it.
        let mut heads = frontier.clone();
        for &p in on.points.iter().rev() {
            let before = point_section(&self.items[p].entry);
            for head in before.iter().flat_map(|c| &c.frontier) {
                let key = chain_key(&head.chain);
                if by_chain.get(&key).is_none() {
                    by_chain.insert(key, heads.len());
                    heads.push(*head);
                }
            }
        }
        let run = self.run_on(&on);
        let owner = |e: &LogEntry| rights::owner_signed(&run, e);
        let set = rights::checkpoint_set(&[], &heads, &run)?;
        let base = self.base_view(&owner);
        let state = rights::checkpoint_state(&set, &run, &run, base.as_ref())?;
        let last = on.points.last().map(|&p| &self.items[p]);
        let before = last.and_then(|p| point_section(&p.entry));
        Ok(CheckpointSection {
            checkpoint_seq: before.map_or(0, |c| c.checkpoint_seq).saturating_add(1),
            prev_checkpoint_hash: last.map_or_else(
                || checkpoint::checkpoint_genesis(&self.space_id, self.log_generation),
                |p| p.entry_ref.entry_hash,
            ),
            frontier,
            replaces_prefix: checkpoint::REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: kdf::sha256(&state),
        })
    }

    /// The heads to name at `position` of `chain`: of each other chain the last
    /// entry with all below it taken, if the entries before `position` named
    /// none as high. The chains `current` has open go first: only those go on.
    fn heads_since(
        &self,
        on: &Ground<'_>,
        current: &ManifestSection,
        chain: &ChainId,
        position: u64,
    ) -> Vec<EntryRef> {
        let mut open = Keys::default();
        for slot in current.members.iter().flat_map(|m| &m.devices) {
            open.insert(chain_key(&slot.chain()), 0);
        }
        let before = (1..position).map_while(|p| on.ix.places.get(&place_key(chain, p)));
        let named = self.signer_seen(&before.collect::<Vec<usize>>());
        let mut told = Keys::default();
        for (n, (chain, _)) in named.iter().enumerate() {
            told.insert(chain_key(chain), n);
        }
        // Of two entries at one place the server has one, and it need not be the
        // one that holds the place here: from there up nothing is named.
        let forks = on.pass.open_forks.iter().chain(&on.pass.at_closures);
        let forks: Vec<&EntryRef> = forks.map(|&i| &self.items[i].entry_ref).collect();
        let mut heads = Keys::default();
        for other in on.ix.chains.iter().filter(|other| *other != chain) {
            let head = (1..)
                .take_while(|&p| !forks.iter().any(|f| f.chain == *other && f.position == p))
                .map_while(|p| on.ix.places.get(&place_key(other, p)))
                .take_while(|&i| taken(on.pass.out[i]))
                .last();
            let Some(head) = head else { continue };
            let key = chain_key(other);
            let known = told.get(&key).map_or(0, |n| named[n].1);
            if self.items[head].entry_ref.position > known {
                let mut rank = vec![u8::from(open.get(&key).is_none())];
                rank.extend(key);
                heads.insert(rank, head);
            }
        }
        let mut first = Keys::default();
        for i in heads.values().into_iter().take(SEEN_HEADS_MAX) {
            first.insert(chain_key(&self.items[i].entry_ref.chain), i);
        }
        let first = first.values().into_iter();
        first.map(|i| self.items[i].entry_ref).collect()
    }
}
