//! The checks of the cloud server for the v2 log (document 2a «Что проверяет
//! сервер»): one space in one generation, as state over the entries it has
//! accepted. No clock, storage or routes: the rate of manifests and the
//! owner's lease are state with time and come with the server's wiring.
//!
//! The order is 2a's, with one exception: the chain's CAS (check 5) runs
//! before the rights (check 4), so that a stale position is always
//! `log_chain_mismatch`, the answer P08 rereads the head on.

use uuid::Uuid;

use super::checkpoint::CheckpointSection;
use super::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use super::keys::{Keys, chain_key, op_key, place_key};
use super::manifest::{self, Closed, ManifestSection};
use super::rights::{self, ManifestHistory, PrevCheckpoint};
use super::state::StateSize;
use super::transition::{self, CertificateLookup, EntryLookup, Profile, TransitionContext};
use crate::v2::error::ErrorCode;
use crate::v2::tlv::Tlv;

/// A chain's head and the highest checkpoint its entries named.
#[derive(Clone, Copy)]
struct ChainState {
    head: EntryRef,
    checkpoint_seq: u64,
}

/// An accepted checkpoint and its set.
struct Accepted {
    entry_hash: [u8; 32],
    section: CheckpointSection,
    set: Vec<EntryRef>,
}

/// Where an entry stands in its request.
#[derive(Clone, Copy)]
enum Pair {
    Single,
    /// The `generation-close` after the checkpoint with this hash.
    Close([u8; 32]),
}

/// What `undo` needs to take a checkpoint back when its close is refused.
struct Mark {
    entries: usize,
    chains: Vec<ChainState>,
    checkpoints: usize,
}

/// One space of one generation on the server.
pub struct ServerSpace {
    space_id: Uuid,
    log_generation: u32,
    anchor: [u8; 32],
    previous_generation_last: Option<ManifestSection>,
    state_limit: u64,
    entries: Vec<(EntryRef, LogEntry)>,
    by_hash: Keys,
    by_place: Keys,
    by_op: Keys,
    chain_index: Keys,
    chains: Vec<ChainState>,
    manifests: Vec<([u8; 32], ManifestSection)>,
    manifest_index: Keys,
    checkpoints: Vec<Accepted>,
    checkpoint_index: Keys,
    state: StateSize,
    closed: bool,
}

impl EntryLookup for ServerSpace {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.by_place
            .get(&place_key(chain, position))
            .map(|i| &self.entries[i].1)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.by_hash.get(hash).map(|i| &self.entries[i].1)
    }
}

impl ManifestHistory for ServerSpace {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.manifest_index
            .get(manifest_hash)
            .map(|i| &self.manifests[i].1)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.manifests
            .iter()
            .flat_map(|(_, m)| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
}

/// The accepted entries and the evidence of a fork, for `ForkProof` only.
struct WithEvidence<'a> {
    space: &'a ServerSpace,
    evidence: &'a [(EntryRef, LogEntry)],
}

impl EntryLookup for WithEvidence<'_> {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.space.at(chain, position)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.space.by_hash(hash).or_else(|| {
            self.evidence
                .iter()
                .find(|(r, _)| r.entry_hash == *hash)
                .map(|(_, e)| e)
        })
    }
}

impl ServerSpace {
    /// A space before its manifest of `seq 1`. `anchor` is the one
    /// `manifest_genesis` takes; `previous_generation_last` the last
    /// manifest of the generation before, from generation 2 on;
    /// `state_limit` bounds the state of the next checkpoint
    /// (`CHECKPOINT_STATE_MAX_BYTES` in service, smaller in scenarios).
    pub fn genesis(
        space_id: Uuid,
        log_generation: u32,
        anchor: [u8; 32],
        previous_generation_last: Option<ManifestSection>,
        state_limit: u64,
    ) -> ServerSpace {
        ServerSpace {
            space_id,
            log_generation,
            anchor,
            previous_generation_last,
            state_limit,
            entries: Vec::new(),
            by_hash: Keys::default(),
            by_place: Keys::default(),
            by_op: Keys::default(),
            chain_index: Keys::default(),
            chains: Vec::new(),
            manifests: Vec::new(),
            manifest_index: Keys::default(),
            checkpoints: Vec::new(),
            checkpoint_index: Keys::default(),
            state: StateSize::default(),
            closed: false,
        }
    }

    /// The head of `chain`, for P08: `None` before its first entry.
    pub fn head(&self, chain: &ChainId) -> Option<EntryRef> {
        self.chain_index
            .get(&chain_key(chain))
            .map(|i| self.chains[i].head)
    }

    /// Checks and accepts a request's entries in order, as `(body,
    /// signature)`, and stops at the first refused one: the answer is
    /// shorter than the batch then. A checkpoint followed by a
    /// `generation-close` is one transaction: a refusal of either gives both
    /// the first refusal's code. The same bytes again give the answer they
    /// got. `evidence` holds the signed entries a fork closure proves with;
    /// they are checked and read, never written. `ciphertexts` gives the
    /// length of an uploaded ciphertext by its SHA-256.
    pub fn append(
        &mut self,
        batch: &[(&[u8], &[u8])],
        evidence: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
    ) -> Vec<Result<EntryRef, ErrorCode>> {
        let mut answers = Vec::with_capacity(batch.len());
        let mut i = 0;
        while i < batch.len() {
            let (body, signature) = batch[i];
            let closes = body.first() == Some(&entry::KIND_CHECKPOINT)
                && batch
                    .get(i + 1)
                    .is_some_and(|(next, _)| next.first() == Some(&entry::KIND_GENERATION_CLOSE));
            if closes {
                let mark = self.mark();
                let pair = self
                    .accept(
                        body,
                        signature,
                        evidence,
                        certificates,
                        ciphertexts,
                        Pair::Single,
                    )
                    .and_then(|point| {
                        let (body, signature) = batch[i + 1];
                        let close = Pair::Close(point.entry_hash);
                        self.accept(body, signature, evidence, certificates, ciphertexts, close)
                            .map(|close| (point, close))
                    });
                match pair {
                    Ok((point, close)) => {
                        answers.push(Ok(point));
                        answers.push(Ok(close));
                        i += 2;
                        continue;
                    }
                    Err(code) => {
                        self.undo(mark);
                        answers.push(Err(code));
                        answers.push(Err(code));
                        break;
                    }
                }
            }
            let answer = self.accept(
                body,
                signature,
                evidence,
                certificates,
                ciphertexts,
                Pair::Single,
            );
            let refused = answer.is_err();
            answers.push(answer);
            if refused {
                break;
            }
            i += 1;
        }
        answers
    }

    fn current(&self) -> Option<&([u8; 32], ManifestSection)> {
        self.manifests.last()
    }

    fn chain_state(&self, chain: &ChainId) -> Option<ChainState> {
        self.chain_index
            .get(&chain_key(chain))
            .map(|i| self.chains[i])
    }

    fn accept(
        &mut self,
        body: &[u8],
        signature: &[u8],
        evidence: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
        pair: Pair,
    ) -> Result<EntryRef, ErrorCode> {
        // 1. Limits, strict parse, empty `ext`, signature.
        let parsed = LogEntry::parse(body)?;
        if parsed.ext != Tlv::default() {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        let certificate = certificates
            .certificate(&parsed.device_certificate_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        let entry = entry::verify_entry(&certificate.sig_public_key, body, signature)?;
        // The same bytes again: the answer they got. The signature is
        // checked first, so only the bytes that were accepted get it.
        let hash = entry::entry_hash(body);
        if let Some(i) = self.by_hash.get(&hash) {
            return Ok(self.entries[i].0);
        }
        let entry_ref = entry.entry_ref(hash);
        // 2. This space, an open generation, the current key epoch.
        if entry.space_id != self.space_id || entry.log_generation != self.log_generation {
            return Err(ErrorCode::LogChainMismatch);
        }
        if self.closed {
            return Err(ErrorCode::LogAfterCut);
        }
        let current = self.current();
        if current.is_some_and(|(_, m)| entry.key_epoch != m.key_epoch) {
            return Err(ErrorCode::ManifestStale);
        }
        // 3. The current manifest; a manifest follows it.
        match current {
            None => {
                let genesis =
                    manifest::manifest_genesis(&self.space_id, self.log_generation, &self.anchor);
                if entry.content_kind != entry::KIND_MANIFEST || entry.manifest_hash != genesis {
                    return Err(ErrorCode::LogReferenceUnknown);
                }
            }
            Some((current_hash, _)) => {
                if entry.manifest_hash != *current_hash {
                    return Err(if self.manifest_index.get(&entry.manifest_hash).is_some() {
                        ErrorCode::ManifestStale
                    } else {
                        ErrorCode::LogReferenceUnknown
                    });
                }
                if let Section::Manifest(next) = &entry.section
                    && next.prev_manifest_hash != *current_hash
                {
                    return Err(ErrorCode::ManifestStale);
                }
            }
        }
        // 5. The chain's CAS.
        let before = self.chain_state(&entry.chain);
        let head = before.map_or_else(
            || EntryRef {
                chain: entry.chain,
                position: 0,
                entry_hash: entry::chain_genesis(&self.space_id, self.log_generation, &entry.chain),
            },
            |c| c.head,
        );
        if head.position.checked_add(1) != Some(entry.position)
            || entry.prev_entry_hash != head.entry_hash
        {
            return Err(ErrorCode::LogChainMismatch);
        }
        // 4. Rules 2 and 3 by the current manifest, the certificate's member
        // and module.
        if let Some((_, manifest)) = current {
            rights::check_entry_rights(&entry, self, self)?;
            let member = manifest
                .device(&entry.chain.device_id)
                .map(|(member, _)| member)
                .ok_or(ErrorCode::LogAuthorNotPermitted)?;
            if certificate.device_id != entry.chain.device_id
                || certificate.account_identity_hash != member.account_identity_hash
                || !certificate.device_modules.contains(&manifest.module_id)
            {
                return Err(ErrorCode::LogAuthorNotPermitted);
            }
        }
        // 4 and 6. The checkpoint named, not below the chain's last; the seen
        // heads known at their places.
        let checkpoint_seq = match &entry.checkpoint_ref {
            None => 0,
            Some(named) => {
                let i = self
                    .checkpoint_index
                    .get(named)
                    .ok_or(ErrorCode::LogReferenceUnknown)?;
                self.checkpoints[i].section.checkpoint_seq
            }
        };
        if before.is_some_and(|c| checkpoint_seq < c.checkpoint_seq) {
            return Err(ErrorCode::LogReferenceRegressed);
        }
        for seen in &entry.seen_heads {
            match self.by_hash(&seen.entry_hash) {
                Some(e) if e.chain == seen.chain && e.position == seen.position => {}
                _ => return Err(ErrorCode::LogReferenceUnknown),
            }
        }
        // 7. One entry per operation in the generation.
        let op = op_key(&OpRef {
            device_id: entry.chain.device_id,
            op_id: entry.op_id,
        });
        if self.by_op.get(&op).is_some() {
            return Err(ErrorCode::LogOpIdConflict);
        }
        // 8. A kind this server takes.
        entry::server_accepts_kind(entry.content_kind)?;
        // 9 and 10.
        let mut set = None;
        match &entry.section {
            Section::Ordinary(section) => match ciphertexts(&section.ciphertext_sha256) {
                None => return Err(ErrorCode::LogReferenceUnknown),
                Some(len) if len != section.ciphertext_len => {
                    return Err(ErrorCode::OuterFieldMismatch);
                }
                Some(_) => {}
            },
            Section::Manifest(next) => {
                self.check_manifest(&entry, next, evidence, certificates)?;
            }
            Section::Checkpoint(section) => {
                if section.state_len > self.state_limit {
                    return Err(ErrorCode::CheckpointStateTooLarge);
                }
                let prev = self.checkpoints.last().map(|c| PrevCheckpoint {
                    entry_hash: c.entry_hash,
                    section: &c.section,
                    set: &c.set,
                });
                set = Some(rights::check_checkpoint(&entry, section, prev, self, self)?);
            }
            Section::GenerationClose => match pair {
                // Right after its checkpoint, in the same chain. The frontier
                // is checked here, not with the checkpoint: a checkpoint
                // accepted earlier comes back as a replay.
                Pair::Close(point)
                    if entry.checkpoint_ref == Some(point) && entry.prev_entry_hash == point =>
                {
                    self.check_final_frontier(&entry.chain, &point)?;
                }
                _ => return Err(ErrorCode::CheckpointMismatch),
            },
            Section::UnknownControl(_) => return Err(ErrorCode::LogControlKindUnknown),
        }
        // The state of the next checkpoint: the only check that changes
        // something, so the last.
        if matches!(entry.section, Section::Ordinary(_)) {
            self.state.add_within(entry_ref, &entry, self.state_limit)?;
        }
        self.commit(entry_ref, entry, op, checkpoint_seq, before, set);
        Ok(entry_ref)
    }

    /// Check 10 for a manifest: `seq 1`, or the transition from the current
    /// one. A fork closure proves with entries the server has or the request
    /// carries as evidence; without them it is `fork_proof_invalid`.
    fn check_manifest(
        &self,
        entry: &LogEntry,
        next: &ManifestSection,
        evidence: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let mut proofs = Vec::new();
        for (body, signature) in evidence {
            let parsed = LogEntry::parse(body).map_err(|_| ErrorCode::ForkProofInvalid)?;
            let certificate = certificates
                .certificate(&parsed.device_certificate_hash)
                .ok_or(ErrorCode::ForkProofInvalid)?;
            let e = entry::verify_entry(&certificate.sig_public_key, body, signature)
                .map_err(|_| ErrorCode::ForkProofInvalid)?;
            proofs.push((e.entry_ref(entry::entry_hash(body)), e));
        }
        let lookup = WithEvidence {
            space: self,
            evidence: &proofs,
        };
        let heads: Vec<EntryRef> = self.chains.iter().map(|c| c.head).collect();
        let history = self.history_positions();
        let seen = self.seen_by(&entry.chain);
        let frontier = self
            .checkpoints
            .last()
            .map(|c| c.section.frontier.as_slice());
        let frontiers: Vec<&[EntryRef]> = frontier.into_iter().collect();
        let ctx = TransitionContext {
            profile: Profile::Cloud,
            space_id: self.space_id,
            log_generation: self.log_generation,
            certificates,
            entries: &lookup,
            accepted_frontiers: &frontiers,
            history_positions: &history,
            signer_seen: &seen,
            server_heads: Some(&heads),
        };
        let Some((_, current)) = self.current() else {
            return transition::check_genesis_manifest(
                entry,
                next,
                &self.anchor,
                self.previous_generation_last.as_ref(),
                &ctx,
            );
        };
        for closed in &next.closed_chains {
            let Some(proof) = &closed.fork else { continue };
            if current.closure(&closed.chain) == Some(closed) {
                continue;
            }
            for hash in [&proof.hash_a, &proof.hash_b] {
                if lookup.by_hash(hash).is_none() {
                    return Err(ErrorCode::ForkProofInvalid);
                }
            }
        }
        transition::check_transition(current, entry, next, &ctx)
    }

    /// The highest position of each chain that an accepted manifest closes
    /// at or an accepted checkpoint's frontier names (invariant 5).
    fn history_positions(&self) -> Vec<(ChainId, u64)> {
        let mut index = Keys::default();
        let mut positions: Vec<(ChainId, u64)> = Vec::new();
        let named = self
            .manifests
            .iter()
            .flat_map(|(_, m)| m.closed_chains.iter().map(|c| (c.chain, c.position)))
            .chain(
                self.checkpoints
                    .iter()
                    .flat_map(|c| c.section.frontier.iter().map(|h| (h.chain, h.position))),
            );
        for (chain, position) in named {
            match index.get(&chain_key(&chain)) {
                Some(i) => positions[i].1 = positions[i].1.max(position),
                None => {
                    index.insert(chain_key(&chain), positions.len());
                    positions.push((chain, position));
                }
            }
        }
        positions
    }

    /// The highest position of each chain that the entries of `signer` name
    /// in their seen heads (invariant 5).
    fn seen_by(&self, signer: &ChainId) -> Vec<(ChainId, u64)> {
        let mut index = Keys::default();
        let mut positions: Vec<(ChainId, u64)> = Vec::new();
        let last = self.chain_state(signer).map_or(0, |c| c.head.position);
        for position in 1..=last {
            let Some(e) = self.at(signer, position) else {
                continue;
            };
            for seen in &e.seen_heads {
                match index.get(&chain_key(&seen.chain)) {
                    Some(i) => positions[i].1 = positions[i].1.max(seen.position),
                    None => {
                        index.insert(chain_key(&seen.chain), positions.len());
                        positions.push((seen.chain, seen.position));
                    }
                }
            }
        }
        positions
    }

    /// The checkpoint `point` that a `generation-close` in `own` follows
    /// names every other chain at the server's head; its own chain it names
    /// right before itself (`check_frontier`). A chain the frontier does not
    /// name holds only entries past a closure that a covering checkpoint
    /// removed: none of them counts.
    fn check_final_frontier(&self, own: &ChainId, point: &[u8; 32]) -> Result<(), ErrorCode> {
        let i = self
            .checkpoint_index
            .get(point)
            .ok_or(ErrorCode::CheckpointMismatch)?;
        for named in &self.checkpoints[i].section.frontier {
            if named.chain == *own {
                continue;
            }
            let at_head = match self.head(&named.chain) {
                Some(head) => head == *named,
                None => named.position == 0,
            };
            if !at_head {
                return Err(ErrorCode::CheckpointMismatch);
            }
        }
        Ok(())
    }

    fn commit(
        &mut self,
        entry_ref: EntryRef,
        entry: LogEntry,
        op: Vec<u8>,
        checkpoint_seq: u64,
        before: Option<ChainState>,
        set: Option<Vec<EntryRef>>,
    ) {
        let i = self.entries.len();
        self.by_hash.insert(entry_ref.entry_hash.to_vec(), i);
        self.by_place
            .insert(place_key(&entry_ref.chain, entry_ref.position), i);
        self.by_op.insert(op, i);
        let state = ChainState {
            head: entry_ref,
            checkpoint_seq: before.map_or(checkpoint_seq, |c| c.checkpoint_seq.max(checkpoint_seq)),
        };
        match self.chain_index.get(&chain_key(&entry_ref.chain)) {
            Some(at) => self.chains[at] = state,
            None => {
                self.chain_index
                    .insert(chain_key(&entry_ref.chain), self.chains.len());
                self.chains.push(state);
            }
        }
        match &entry.section {
            Section::Manifest(m) => {
                let new_fork = m.closed_chains.iter().any(|closed| {
                    closed.fork.is_some()
                        && self
                            .current()
                            .is_none_or(|(_, prev)| prev.closure(&closed.chain) != Some(closed))
                });
                self.manifest_index
                    .insert(entry_ref.entry_hash.to_vec(), self.manifests.len());
                self.manifests.push((entry_ref.entry_hash, m.clone()));
                if new_fork {
                    self.rebuild_state();
                }
            }
            Section::Checkpoint(c) => {
                self.checkpoint_index
                    .insert(entry_ref.entry_hash.to_vec(), self.checkpoints.len());
                self.checkpoints.push(Accepted {
                    entry_hash: entry_ref.entry_hash,
                    section: c.clone(),
                    set: set.unwrap_or_default(),
                });
            }
            Section::GenerationClose => self.closed = true,
            _ => {}
        }
        self.entries.push((entry_ref, entry));
    }

    /// The state size again from the admissible ordinary entries: a fork
    /// closure below the head takes entries out of the next checkpoint's
    /// state, and taking one out can make the state longer (its parents
    /// become branches), so the size is counted again, not lowered. Fork
    /// closures are few: one per forked segment.
    fn rebuild_state(&mut self) {
        let mut state = StateSize::default();
        for (entry_ref, entry) in &self.entries {
            if matches!(entry.section, Section::Ordinary(_))
                && rights::check_entry_rights(entry, self, self).is_ok()
            {
                state.add(*entry_ref, entry);
            }
        }
        self.state = state;
    }

    fn mark(&self) -> Mark {
        Mark {
            entries: self.entries.len(),
            chains: self.chains.clone(),
            checkpoints: self.checkpoints.len(),
        }
    }

    /// Takes back the control entries accepted since `mark`: a checkpoint
    /// whose `generation-close` was refused. Neither changes the state size
    /// or the manifests.
    fn undo(&mut self, mark: Mark) {
        while self.entries.len() > mark.entries {
            let Some((r, e)) = self.entries.pop() else {
                break;
            };
            self.by_hash.remove(&r.entry_hash);
            self.by_place.remove(&place_key(&r.chain, r.position));
            self.by_op.remove(&op_key(&OpRef {
                device_id: e.chain.device_id,
                op_id: e.op_id,
            }));
            if matches!(e.section, Section::GenerationClose) {
                self.closed = false;
            }
        }
        while self.chains.len() > mark.chains.len() {
            if let Some(c) = self.chains.pop() {
                self.chain_index.remove(&chain_key(&c.head.chain));
            }
        }
        self.chains = mark.chains;
        while self.checkpoints.len() > mark.checkpoints {
            if let Some(c) = self.checkpoints.pop() {
                self.checkpoint_index.remove(&c.entry_hash);
            }
        }
    }
}

#[cfg(test)]
mod tests;
