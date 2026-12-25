//! The checks of the cloud server for the v2 log (document 2a «Что проверяет
//! сервер»): one space in one generation, as state over the entries it has
//! accepted. No clock, storage or routes: the rate of manifests and the
//! owner's lease are state with time and come with the server's wiring.
//!
//! The order is 2a's, with two exceptions. The chain's CAS (check 5) runs
//! before the rights (check 4), so that a stale position is always
//! `log_chain_mismatch`, the answer P08 rereads the head on. And packages
//! beside an entry that opens no epoch are refused before its signature.

use uuid::Uuid;

use super::base::GenerationBase;
use super::bounds::{
    FORK_PROOF_MAX_ENTRIES, LOG_BATCH_MAX_BYTES, LOG_BATCH_MAX_ENTRIES, SPACE_STREAM_MAX,
};
use super::checkpoint::{CheckpointSection, CheckpointState};
use super::covered::Covered;
use super::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use super::grant::{Ground, recipient_key, recipient_keys};
use super::keys::{Keys, chain_key, op_key, place_key};
use super::manifest::{self, Closed, ForkProof, ManifestSection};
use super::rights::{self, ManifestHistory, PrevCheckpoint};
use super::state::{BaseBranches, BaseView, StateSize};
use super::transition::{self, CertificateLookup, EntryLookup, Profile, TransitionContext};
use crate::rotation_bounds::{ROTATION_PACKAGE_MAX_COUNT, ROTATION_REQUEST_MAX_BYTES};
use crate::v2::error::ErrorCode;
use crate::v2::key_package::{self, PackageFor};
use crate::v2::tlv::Tlv;

/// A chain's head and the highest checkpoint its entries named.
#[derive(Clone, Copy, Debug)]
struct ChainState {
    head: EntryRef,
    checkpoint_seq: u64,
}

/// An accepted checkpoint and its set.
#[derive(Debug)]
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
/// `close_generation` lets only a checkpoint and a close through, which
/// change neither the state size nor the manifests; both are kept anyway, so
/// that a refused request leaves nothing whatever stood in their place.
struct Mark {
    entries: usize,
    chains: Vec<ChainState>,
    checkpoints: usize,
    history: Vec<(ChainId, u64)>,
    state: StateSize,
    manifests: usize,
}

/// Key packages the server took, of one epoch: the caller stores them in the
/// same transaction. The core keeps nothing of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedPackages {
    /// The hash of the manifest that opened the epoch.
    pub epoch_manifest: [u8; 32],
    /// Who gave them, which nobody signs: the author of the manifest that opens
    /// the epoch, or outside a rotation the device of the session.
    pub issuer: Uuid,
    pub packages: Vec<(PackageFor, Vec<u8>)>,
}

/// What `append` answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Appended {
    /// The entries' answers in order, up to the first refused one.
    pub answers: Vec<Result<EntryRef, ErrorCode>>,
    /// The packages of the epoch this very request opened.
    pub packages: Option<AcceptedPackages>,
}

/// What an accepted `close_generation` gives.
pub enum Closing {
    /// The generation is closed now: the space of `g + 1`, its genesis
    /// accepted, and the packages of the epoch it opens.
    Opened(Box<ServerSpace>, AcceptedPackages),
    /// The same three entries again, after the generation was closed by
    /// them: nothing changes and no second space of `g + 1` comes back.
    Replayed,
}

/// One space of one generation on the server.
#[derive(Debug)]
pub struct ServerSpace {
    space_id: Uuid,
    log_generation: u32,
    anchor: [u8; 32],
    /// The base of a generation after the first.
    base: Option<GenerationBase>,
    /// The branches of the base: their op ids are taken (2b «Перенос
    /// потока»).
    base_branches: Option<BaseBranches>,
    state_limit: u64,
    /// `SPACE_STREAM_MAX`, less in the tests.
    stream_limit: usize,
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
    /// The hash of the genesis of `g + 1` accepted with the close: the only
    /// one a closed generation answers as a replay.
    next_genesis: Option<[u8; 32]>,
    /// Every closure an accepted manifest wrote, by chain, each once.
    closure_index: Keys,
    closure_lists: Vec<Vec<Closed>>,
    /// The highest position of each chain in the linear history of
    /// manifests and checkpoints: the entries themselves, their closures and
    /// frontiers (invariant 5, second condition).
    history_index: Keys,
    history: Vec<(ChainId, u64)>,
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
        self.closure_index
            .get(&chain_key(chain))
            .map(|i| self.closure_lists[i].iter().collect())
            .unwrap_or_default()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.manifests
            .iter()
            .any(|(_, m)| rights::carries_below(m, closed, seq))
    }
}

/// The accepted closures and those a manifest under check adds.
struct WithClosures<'a> {
    space: &'a ServerSpace,
    added: &'a [&'a Closed],
}

impl ManifestHistory for WithClosures<'_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.space.manifest(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        let mut all = self.space.closures(chain);
        all.extend(self.added.iter().copied().filter(|c| c.chain == *chain));
        all
    }
    // The closures added are of the manifest under check: none below it.
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.space.closed_below(closed, seq)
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
    /// `manifest_genesis` takes; `base` that of the generation before, from
    /// generation 2 on; `state_limit` bounds the state of the next
    /// checkpoint (`CHECKPOINT_STATE_MAX_BYTES` in service, smaller in
    /// scenarios). `Err` from generation 2 on without a base
    /// (`log_reference_unknown`), or with a base of another anchor, space or
    /// generation or of two manifests (`checkpoint_mismatch`), as
    /// `SpaceView::new`.
    pub fn genesis(
        space_id: Uuid,
        log_generation: u32,
        anchor: [u8; 32],
        base: Option<GenerationBase>,
        state_limit: u64,
    ) -> Result<ServerSpace, ErrorCode> {
        match &base {
            None if log_generation > 1 => return Err(ErrorCode::LogReferenceUnknown),
            Some(b)
                if b.anchor != anchor
                    || b.close.space_id != space_id
                    || b.close.log_generation.checked_add(1) != Some(log_generation)
                    || !b.one_manifest() =>
            {
                return Err(ErrorCode::CheckpointMismatch);
            }
            _ => {}
        }
        let base_branches = base.as_ref().map(|b| BaseBranches::new(b.anchor, &b.state));
        let state = match &base {
            Some(b) => StateSize::with_base(b.anchor, &b.state),
            None => StateSize::default(),
        };
        Ok(ServerSpace {
            space_id,
            log_generation,
            anchor,
            base,
            base_branches,
            state_limit,
            stream_limit: SPACE_STREAM_MAX,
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
            state,
            closed: false,
            next_genesis: None,
            closure_index: Keys::default(),
            closure_lists: Vec::new(),
            history_index: Keys::default(),
            history: Vec::new(),
        })
    }

    /// The space that accepted the entries with these bodies, in this order; the
    /// other arguments are those of [`ServerSpace::genesis`]. It decides as the
    /// space that never went down, since both keep their account by the same
    /// functions. Only for entries this very server accepted: signatures are not
    /// checked again, and the author's role and certificate only of a checkpoint.
    ///
    /// An entry missing or out of order is an error where the next ones show it
    /// (the codes of `append`). A lost tail shows nowhere, of the log or of one
    /// chain: that the bodies are all of them is up to the caller. A closed
    /// generation does not come back (`generation_closed`): its entries do not
    /// tell the genesis of the next one, which a replay of the close needs.
    pub fn restore(
        space_id: Uuid,
        log_generation: u32,
        anchor: [u8; 32],
        base: Option<GenerationBase>,
        state_limit: u64,
        accepted: &[&[u8]],
    ) -> Result<ServerSpace, ErrorCode> {
        let space = ServerSpace::genesis(space_id, log_generation, anchor, base, state_limit)?;
        space.with_accepted(accepted)
    }

    /// `restore` over a space that has taken nothing yet. The limits of the
    /// state and of the streams are not checked: they may be lower now than
    /// when these entries were accepted.
    fn with_accepted(self, accepted: &[&[u8]]) -> Result<ServerSpace, ErrorCode> {
        // One for the whole log: made anew from the set before, each checkpoint
        // would read all the entries below it again.
        let mut covered = Covered::default();
        self.replayed(accepted, |space, entry, section| {
            space.next_set(&mut covered, entry, section)
        })
    }

    /// `with_accepted`, where `set_of` checks a checkpoint and gives its set.
    fn replayed(
        self,
        accepted: &[&[u8]],
        mut set_of: impl FnMut(
            &ServerSpace,
            &LogEntry,
            &CheckpointSection,
        ) -> Result<Vec<EntryRef>, ErrorCode>,
    ) -> Result<ServerSpace, ErrorCode> {
        let mut space = self;
        for body in accepted {
            let entry = LogEntry::parse(body)?;
            space.check_place(&entry)?;
            entry::server_accepts_kind(entry.content_kind)?;
            let entry_ref = entry.entry_ref(entry::entry_hash(body));
            let checkpoint_seq = space.named_checkpoint_seq(&entry)?;
            let mut set = None;
            let mut rebuilt = None;
            match &entry.section {
                Section::Checkpoint(section) => set = Some(set_of(&space, &entry, section)?),
                Section::Manifest(next) => rebuilt = space.recounted(&space.added_closures(next)),
                Section::Ordinary(_) => {
                    let owner = rights::owner_signed(&space, &entry);
                    space.state.add(entry_ref, &entry, owner);
                }
                Section::GenerationClose => return Err(ErrorCode::GenerationClosed),
                // Refused by their kinds already.
                Section::ChainSeal(_) => return Err(ErrorCode::LogKindNotAccepted),
                Section::UnknownControl(_) => return Err(ErrorCode::LogControlKindUnknown),
            }
            space.commit(entry_ref, entry, checkpoint_seq, set, rebuilt);
        }
        Ok(space)
    }

    /// This space restored from the bodies `accepted`; `None` for a closed
    /// generation, which is not restored.
    #[cfg(test)]
    pub(crate) fn restored(&self, accepted: &[Vec<u8>]) -> Option<ServerSpace> {
        if self.closed {
            return None;
        }
        let bodies: Vec<&[u8]> = accepted.iter().map(Vec::as_slice).collect();
        let mut new = ServerSpace::genesis(
            self.space_id,
            self.log_generation,
            self.anchor,
            self.base.clone(),
            self.state_limit,
        )
        .expect("a new space");
        new.limit_streams(self.stream_limit);
        let restored = new.with_accepted(&bodies);
        Some(restored.expect("a space from what it accepted"))
    }

    /// A lower limit of streams, for the tests.
    #[cfg(test)]
    pub(crate) fn limit_streams(&mut self, max: usize) {
        self.stream_limit = max;
    }

    /// The manifest entries and members have to name now, with its hash.
    pub fn current_manifest(&self) -> Option<([u8; 32], &ManifestSection)> {
        self.current().map(|(hash, m)| (*hash, m))
    }

    /// The manifests that opened an epoch, in order.
    pub fn epochs(&self) -> Vec<[u8; 32]> {
        let manifests = self.manifests.iter().map(|(hash, _)| *hash);
        manifests.filter(|hash| self.opened(hash)).collect()
    }

    /// Whether `hash` is of an accepted manifest that opened an epoch.
    fn opened(&self, hash: &[u8; 32]) -> bool {
        self.by_hash(hash)
            .is_some_and(|e| e.opens_epoch().is_some())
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
    /// `generation-close` goes to [`ServerSpace::close_generation`] with the
    /// next genesis: here both get `checkpoint_mismatch`. The same bytes
    /// again give the answer they got. `evidence` holds the signed entries a
    /// fork closure proves with; they are checked and read, never written.
    /// `ciphertexts` gives the length of an uploaded ciphertext by its
    /// SHA-256.
    ///
    /// `packages` come with the manifest that opens their epoch, alone in its
    /// request: exactly one for each recipient (2b «Что проверяет сервер» 2).
    /// Any other request with packages is refused whole with one
    /// `key_package_recipient_mismatch`, and one over its bounds with one
    /// `encoding_length_exceeded` before anything of it is read.
    pub fn append(
        &mut self,
        batch: &[(&[u8], &[u8])],
        evidence: &[(&[u8], &[u8])],
        packages: &[(PackageFor, &[u8])],
        certificates: &dyn CertificateLookup,
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
    ) -> Appended {
        if let Err(code) = check_request(batch, evidence, packages) {
            return Appended {
                answers: vec![Err(code)],
                packages: None,
            };
        }
        let mut answers = Vec::with_capacity(batch.len());
        let mut taken = None;
        let mut i = 0;
        while i < batch.len() {
            let closes = batch[i].0.first() == Some(&entry::KIND_CHECKPOINT)
                && batch
                    .get(i + 1)
                    .is_some_and(|(next, _)| next.first() == Some(&entry::KIND_GENERATION_CLOSE));
            // A close comes only with the genesis of the next generation,
            // in `close_generation`: a closed generation without the next
            // one does not exist (2b «Открытие следующего поколения»).
            if closes {
                answers.push(Err(ErrorCode::CheckpointMismatch));
                answers.push(Err(ErrorCode::CheckpointMismatch));
                break;
            }
            let answer = self.accept(
                batch[i],
                evidence,
                packages,
                certificates,
                ciphertexts,
                Pair::Single,
            );
            match answer {
                Ok((entry_ref, opened)) => {
                    answers.push(Ok(entry_ref));
                    taken = taken.or(opened);
                }
                Err(code) => {
                    answers.push(Err(code));
                    break;
                }
            }
            i += 1;
        }
        Appended {
            answers,
            packages: taken,
        }
    }

    /// Takes packages outside a rotation (2b «Выдача пакетов вне смены
    /// ключей»), each as the manifest that opened its epoch, its recipient and
    /// its bytes: all of them, or none on any refusal, with the code of
    /// [`Ground::check`]. `issuer` is the device of the session, never a field
    /// of the request: an owner's gives to every recipient of the current
    /// manifest, any other to those of its own account. The answer has one
    /// `AcceptedPackages` for each epoch. For a pair that has a package the
    /// caller keeps the first one and the last.
    pub fn grant_packages(
        &self,
        issuer: &Uuid,
        packages: &[([u8; 32], PackageFor, &[u8])],
    ) -> Result<Vec<AcceptedPackages>, ErrorCode> {
        let ground = Ground {
            issuer,
            closed: self.closed,
            current: self.current().map(|(_, m)| m),
            opened: &|hash| self.opened(hash),
        };
        ground.check(packages)?;
        let mut taken: Vec<AcceptedPackages> = Vec::new();
        for (epoch_manifest, to, package) in packages {
            let package = (*to, package.to_vec());
            match taken
                .iter_mut()
                .find(|t| t.epoch_manifest == *epoch_manifest)
            {
                Some(of_epoch) => of_epoch.packages.push(package),
                None => taken.push(AcceptedPackages {
                    epoch_manifest: *epoch_manifest,
                    issuer: *issuer,
                    packages: vec![package],
                }),
            }
        }
        Ok(taken)
    }

    /// Closes this generation: the last checkpoint `point`, its
    /// `generation-close` and the genesis of generation `g + 1`, one
    /// transaction (2b «Открытие следующего поколения»). On success this
    /// space is closed and the space of `g + 1` comes back, with its genesis
    /// accepted and the base the server put together itself; on any refusal
    /// nothing changes. `point` must be a checkpoint and `close` a
    /// `generation-close` accepted by this very request (`checkpoint_mismatch`
    /// otherwise): old entries replayed in their places close nothing. The
    /// checkpoint may be one accepted before, while the manifest it names is
    /// still the current one (`manifest_stale` otherwise). A closed generation
    /// answers the same three entries again with [`Closing::Replayed`] and any
    /// other request with `generation_closed`. `packages` are those of the
    /// epoch the genesis opens, as in [`ServerSpace::append`]; they are checked
    /// after all three entries.
    pub fn close_generation(
        &mut self,
        point: (&[u8], &[u8]),
        close: (&[u8], &[u8]),
        next_genesis: (&[u8], &[u8]),
        packages: &[(PackageFor, &[u8])],
        certificates: &dyn CertificateLookup,
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
    ) -> Result<Closing, ErrorCode> {
        let entries = [point, close, next_genesis];
        check_bounds(entries.iter(), packages, ROTATION_REQUEST_MAX_BYTES)?;
        if point.0.first() != Some(&entry::KIND_CHECKPOINT)
            || close.0.first() != Some(&entry::KIND_GENERATION_CLOSE)
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
        if self.closed {
            return self.replayed_close(point, close, next_genesis, certificates);
        }
        let mark = self.mark();
        let next = self.close_and_open(
            point,
            close,
            next_genesis,
            packages,
            certificates,
            ciphertexts,
        );
        match next {
            Ok((next, packages)) => {
                self.next_genesis = Some(entry::entry_hash(next_genesis.0));
                Ok(Closing::Opened(Box::new(next), packages))
            }
            Err(code) => {
                self.undo(mark);
                Err(code)
            }
        }
    }

    /// A closed generation: the three entries that closed it, each with a
    /// valid signature, are a replay; anything else is `generation_closed`.
    fn replayed_close(
        &self,
        (point, point_signature): (&[u8], &[u8]),
        (close, close_signature): (&[u8], &[u8]),
        (genesis, genesis_signature): (&[u8], &[u8]),
        certificates: &dyn CertificateLookup,
    ) -> Result<Closing, ErrorCode> {
        let accepted_close = self
            .entries
            .iter()
            .find(|(_, e)| matches!(e.section, Section::GenerationClose))
            .ok_or(ErrorCode::GenerationClosed)?;
        let same = entry::entry_hash(close) == accepted_close.0.entry_hash
            && Some(entry::entry_hash(point)) == accepted_close.1.checkpoint_ref
            && Some(entry::entry_hash(genesis)) == self.next_genesis;
        if !same {
            return Err(ErrorCode::GenerationClosed);
        }
        // The same bytes: only with a valid signature, as any replay.
        for (body, signature) in [
            (point, point_signature),
            (close, close_signature),
            (genesis, genesis_signature),
        ] {
            let parsed = LogEntry::parse(body)?;
            let certificate = certificates
                .certificate(&parsed.device_certificate_hash)
                .ok_or(ErrorCode::LogReferenceUnknown)?;
            entry::verify_entry(&certificate.sig_public_key, body, signature)?;
        }
        Ok(Closing::Replayed)
    }

    fn close_and_open(
        &mut self,
        point: (&[u8], &[u8]),
        close: (&[u8], &[u8]),
        next_genesis: (&[u8], &[u8]),
        packages: &[(PackageFor, &[u8])],
        certificates: &dyn CertificateLookup,
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
    ) -> Result<(ServerSpace, AcceptedPackages), ErrorCode> {
        let single = Pair::Single;
        let (k, _) = self.accept(point, &[], &[], certificates, ciphertexts, single)?;
        let pair = Pair::Close(k.entry_hash);
        let (x, _) = self.accept(close, &[], &[], certificates, ciphertexts, pair)?;
        // The close is accepted by this request, not replayed.
        if !self.closed
            || !self
                .by_hash(&x.entry_hash)
                .is_some_and(|e| matches!(e.section, Section::GenerationClose))
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
        // The base, put together here: the state of `K` from its set.
        let accepted = self
            .checkpoints
            .iter()
            .find(|c| c.entry_hash == k.entry_hash)
            .ok_or(ErrorCode::CheckpointMismatch)?;
        let owner = |e: &LogEntry| rights::owner_signed(self, e);
        let state =
            rights::checkpoint_state(&accepted.set, self, self, self.base_view(&owner).as_ref())?;
        let entry_of = |hash: &[u8; 32]| {
            self.by_hash(hash)
                .cloned()
                .ok_or(ErrorCode::CheckpointMismatch)
        };
        let point = entry_of(&k.entry_hash)?;
        let base = GenerationBase {
            close: entry_of(&x.entry_hash)?,
            point_manifests: vec![entry_of(&point.manifest_hash)?],
            point,
            state: CheckpointState::parse(&state)?,
            anchor: x.entry_hash,
        };
        let generation = self
            .log_generation
            .checked_add(1)
            .ok_or(ErrorCode::GenerationClosed)?;
        let mut next = ServerSpace::genesis(
            self.space_id,
            generation,
            x.entry_hash,
            Some(base),
            self.state_limit,
        )?;
        let opened = next.append(&[next_genesis], &[], packages, certificates, ciphertexts);
        match (&opened.answers[..], opened.packages) {
            ([Ok(_)], Some(packages)) => Ok((next, packages)),
            ([Err(code)], _) => Err(*code),
            _ => Err(ErrorCode::CheckpointMismatch),
        }
    }

    /// The base as the state of a checkpoint reads it, with `owner` for the
    /// role of an entry's author.
    fn base_view<'a>(&'a self, owner: &'a dyn Fn(&LogEntry) -> bool) -> Option<BaseView<'a>> {
        self.base.as_ref().map(|b| BaseView {
            anchor: &b.anchor,
            state: &b.state,
            owner_signed: owner,
        })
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
        (body, signature): (&[u8], &[u8]),
        evidence: &[(&[u8], &[u8])],
        packages: &[(PackageFor, &[u8])],
        certificates: &dyn CertificateLookup,
        ciphertexts: &dyn Fn(&[u8; 32]) -> Option<u64>,
        pair: Pair,
    ) -> Result<(EntryRef, Option<AcceptedPackages>), ErrorCode> {
        // 1. Limits, strict parse, empty `ext`, a known suite, signature.
        let parsed = LogEntry::parse(body)?;
        server_format(&parsed)?;
        // Packages are of the epoch this entry opens, or of none.
        if !packages.is_empty() && parsed.opens_epoch().is_none() {
            return Err(ErrorCode::KeyPackageRecipientMismatch);
        }
        let certificate = certificates
            .certificate(&parsed.device_certificate_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        let entry = entry::verify_entry(&certificate.sig_public_key, body, signature)?;
        // The same bytes again: the answer they got. The signature is
        // checked first, so only the bytes that were accepted get it. An
        // entry a later closure cut off is no longer in the log: its author
        // hears so, as for any entry past the cut (2b M-1).
        let hash = entry::entry_hash(body);
        if let Some(i) = self.by_hash.get(&hash) {
            let (accepted, e) = &self.entries[i];
            if self.closures(&e.chain).iter().any(|closed| {
                e.position > closed.position && !rights::self_closing(e, closed, self, self)
            }) {
                return Err(ErrorCode::LogAfterCut);
            }
            return Ok((*accepted, None));
        }
        let entry_ref = entry.entry_ref(hash);
        // 2, 3 and 5.
        self.check_place(&entry)?;
        let current = self.current();
        let before = self.chain_state(&entry.chain);
        // 4. Rules 2 and 3 by the current manifest, the certificate's member
        // and module.
        if let Some((_, manifest)) = current {
            match rights::check_entry_rights(&entry, self, self) {
                // The reserved control kind `0x86`, which 2b names but this
                // server does not take, gets check 8's answer; the chain seal
                // `0x85` passes rules 2 and 3 and gets it there.
                Err(ErrorCode::LogControlKindUnknown) => {
                    entry::server_accepts_kind(entry.content_kind)?
                }
                checked => checked?,
            }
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
        let checkpoint_seq = self.named_checkpoint_seq(&entry)?;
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
        let op = OpRef {
            device_id: entry.chain.device_id,
            op_id: entry.op_id,
        };
        if self.by_op.get(&op_key(&op)).is_some() {
            return Err(ErrorCode::LogOpIdConflict);
        }
        // An op id of a branch of the base would be resolved twice: as an
        // entry of this generation and as the edge from the carry (2b
        // «Перенос потока», «Что проверяет сервер» 6).
        if self.base_branches.as_ref().is_some_and(|b| b.is_op(&op)) {
            return Err(ErrorCode::LogOpIdConflict);
        }
        // 8. A kind this server takes.
        entry::server_accepts_kind(entry.content_kind)?;
        // 9 and 10.
        let mut set = None;
        let mut rebuilt = None;
        let mut opened = None;
        match &entry.section {
            Section::Ordinary(section) => match ciphertexts(&section.ciphertext_sha256) {
                None => return Err(ErrorCode::LogReferenceUnknown),
                Some(len) if len != section.ciphertext_len => {
                    return Err(ErrorCode::OuterFieldMismatch);
                }
                Some(_) => {}
            },
            Section::Manifest(next) => {
                // In the cloud a manifest names the current checkpoint.
                if self.current().is_some()
                    && entry.checkpoint_ref != self.checkpoints.last().map(|c| c.entry_hash)
                {
                    return Err(ErrorCode::ManifestStale);
                }
                rebuilt = self.check_manifest(&entry, next, evidence, certificates)?;
                if entry.opens_epoch().is_some() {
                    check_packages(next, packages)?;
                    opened = Some(AcceptedPackages {
                        epoch_manifest: hash,
                        issuer: entry.chain.device_id,
                        packages: packages.iter().map(|(to, p)| (*to, p.to_vec())).collect(),
                    });
                }
            }
            Section::Checkpoint(section) => {
                if section.state_len > self.state_limit {
                    return Err(ErrorCode::CheckpointStateTooLarge);
                }
                set = Some(self.checkpoint_set(&entry, section)?);
            }
            Section::GenerationClose => match pair {
                // Right after its checkpoint, in the same chain. The frontier
                // is checked here, not with the checkpoint: a checkpoint
                // accepted earlier comes back as a replay.
                Pair::Close(point)
                    if entry.checkpoint_ref == Some(point) && entry.prev_entry_hash == point =>
                {
                    // Both under one manifest, the last of the generation (2b
                    // «Закрытие»). The frontier alone does not tell: one that
                    // closed its own chain right past a head of it came since.
                    let named = self.by_hash(&point).map(|k| k.manifest_hash);
                    if named != Some(entry.manifest_hash) {
                        return Err(ErrorCode::ManifestStale);
                    }
                    self.check_final_frontier(&entry.chain, &point)?;
                }
                _ => return Err(ErrorCode::CheckpointMismatch),
            },
            // Refused by check 8 already: the cloud does not use the seal.
            Section::ChainSeal(_) => return Err(ErrorCode::LogKindNotAccepted),
            Section::UnknownControl(_) => return Err(ErrorCode::LogControlKindUnknown),
        }
        // The state of the next checkpoint: the only check that changes
        // something, so the last.
        if matches!(entry.section, Section::Ordinary(_)) {
            let owner = rights::owner_signed(self, &entry);
            self.state.add_within(
                entry_ref,
                &entry,
                owner,
                self.state_limit,
                self.stream_limit,
            )?;
        }
        self.commit(entry_ref, entry, checkpoint_seq, set, rebuilt);
        Ok((entry_ref, opened))
    }

    /// Whether `entry` is the next one here, for `accept` and `restore`: checks
    /// 2, 3 and 5, which need nothing but the entry and the log before it.
    fn check_place(&self, entry: &LogEntry) -> Result<(), ErrorCode> {
        // 2. This space, an open generation, the current key epoch.
        // An entry of another space or generation is on no chain here (M-6):
        // unlike a lagging position, reading the head again does not help it.
        if entry.space_id != self.space_id || entry.log_generation != self.log_generation {
            return Err(ErrorCode::LogChainMismatch);
        }
        if self.closed {
            return Err(ErrorCode::GenerationClosed);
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
        let head = self.chain_state(&entry.chain).map_or_else(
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
        Ok(())
    }

    /// The `checkpoint_seq` of the checkpoint `entry` names, 0 without one.
    fn named_checkpoint_seq(&self, entry: &LogEntry) -> Result<u64, ErrorCode> {
        let Some(named) = &entry.checkpoint_ref else {
            return Ok(0);
        };
        let i = self
            .checkpoint_index
            .get(named)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        Ok(self.checkpoints[i].section.checkpoint_seq)
    }

    /// The set of the next checkpoint `section`, carried by `entry`, checked.
    fn checkpoint_set(
        &self,
        entry: &LogEntry,
        section: &CheckpointSection,
    ) -> Result<Vec<EntryRef>, ErrorCode> {
        let prev = self.checkpoints.last().map(|c| PrevCheckpoint {
            entry_hash: c.entry_hash,
            section: &c.section,
            set: &c.set,
        });
        let owner = |e: &LogEntry| rights::owner_signed(self, e);
        let base = self.base_view(&owner);
        rights::check_checkpoint(entry, section, prev, self, self, base.as_ref())
    }

    /// `checkpoint_set` with the set before kept in `covered`, which takes the
    /// new one.
    fn next_set(
        &self,
        covered: &mut Covered,
        entry: &LogEntry,
        section: &CheckpointSection,
    ) -> Result<Vec<EntryRef>, ErrorCode> {
        let prev = self.checkpoints.last().map(|c| (c.entry_hash, &c.section));
        let owner = |e: &LogEntry| rights::owner_signed(self, e);
        let base = self.base_view(&owner);
        let added = rights::check_next(entry, section, prev, covered, self, self, base.as_ref())?;
        Ok(covered.take_set(added))
    }

    /// The closures of the next manifest that the current one does not have.
    fn added_closures<'a>(&self, next: &'a ManifestSection) -> Vec<&'a Closed> {
        let current = self.current().map(|(_, m)| m);
        next.closed_chains
            .iter()
            .filter(|c| current.is_none_or(|m| m.closure(&c.chain) != Some(*c)))
            .collect()
    }

    /// The state size counted again under a manifest that adds the closures
    /// `added`: one for a fork takes entries out of the next checkpoint's
    /// state. `None` without such a closure: the size stays.
    fn recounted(&self, added: &[&Closed]) -> Option<StateSize> {
        added.iter().find(|c| c.fork.is_some())?;
        let with = WithClosures { space: self, added };
        let mut state = match &self.base {
            Some(b) => StateSize::with_base(b.anchor, &b.state),
            None => StateSize::default(),
        };
        for (entry_ref, e) in &self.entries {
            if matches!(e.section, Section::Ordinary(_))
                && rights::check_entry_rights(e, &with, self).is_ok()
            {
                state.add(*entry_ref, e, rights::owner_signed(self, e));
            }
        }
        Some(state)
    }

    /// Check 10 for a manifest: `seq 1`, or the transition from the current
    /// one. A fork closure proves with entries the server has or the request
    /// carries as evidence; without them it is `fork_proof_invalid`, and
    /// evidence under a certificate or a manifest the server does not know is
    /// `log_reference_unknown`. A new fork closure below the head takes
    /// entries out of the next checkpoint's state: the size counted again
    /// comes back, and a manifest after which it would pass the limit is
    /// refused (`space_state_full`).
    fn check_manifest(
        &self,
        entry: &LogEntry,
        next: &ManifestSection,
        evidence: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
    ) -> Result<Option<StateSize>, ErrorCode> {
        let current = self.current().map(|(_, m)| m);
        let added = self.added_closures(next);
        // Only the evidence a new fork closure names, each verified once; with
        // no such closure none of it is read.
        let forks: Vec<ForkProof> = added.iter().filter_map(|c| c.fork).collect();
        let named = |hash: &[u8; 32]| forks.iter().any(|p| p.hash_a == *hash || p.hash_b == *hash);
        let evidence = if forks.is_empty() { &[] } else { evidence };
        let mut proofs = Vec::new();
        for (body, signature) in evidence {
            let hash = entry::entry_hash(body);
            if !named(&hash) || self.by_hash.get(&hash).is_some() {
                continue;
            }
            let parsed = LogEntry::parse(body).map_err(|_| ErrorCode::ForkProofInvalid)?;
            let certificate = certificates
                .certificate(&parsed.device_certificate_hash)
                .ok_or(ErrorCode::LogReferenceUnknown)?;
            let e = entry::verify_entry(&certificate.sig_public_key, body, signature)
                .map_err(|_| ErrorCode::ForkProofInvalid)?;
            // The same check as for the log's own entries.
            server_format(&e).map_err(|_| ErrorCode::ForkProofInvalid)?;
            proofs.push((e.entry_ref(hash), e));
        }
        for closed in &added {
            let Some(proof) = &closed.fork else { continue };
            // The anchor is in this log, not only in the evidence.
            if closed.position > 0
                && !self
                    .by_hash(&closed.entry_hash)
                    .is_some_and(|a| a.chain == closed.chain && a.position == closed.position)
            {
                return Err(ErrorCode::ForkProofInvalid);
            }
            for hash in [&proof.hash_a, &proof.hash_b] {
                if self.by_hash(hash).is_none()
                    && !proofs.iter().any(|(r, _)| r.entry_hash == *hash)
                {
                    return Err(ErrorCode::ForkProofInvalid);
                }
            }
        }
        let lookup = WithEvidence {
            space: self,
            evidence: &proofs,
        };
        let heads: Vec<EntryRef> = self.chains.iter().map(|c| c.head).collect();
        // What the signer saw binds only a new plain closure.
        let seen = if added.iter().any(|c| c.fork.is_none()) {
            self.seen_by(&entry.chain)
        } else {
            Vec::new()
        };
        let frontiers: Vec<&[EntryRef]> = self
            .checkpoints
            .last()
            .map(|c| c.section.frontier.as_slice())
            .into_iter()
            .collect();
        let line: Vec<&ManifestSection> = self.manifests.iter().map(|(_, m)| m).collect();
        let listed = transition::devices_of_line(&line, next);
        let ctx = TransitionContext {
            profile: Profile::Cloud,
            space_id: self.space_id,
            log_generation: self.log_generation,
            certificates,
            entries: &lookup,
            accepted_frontiers: &frontiers,
            history_positions: &self.history,
            signer_seen: &seen,
            server_heads: Some(&heads),
            inherited: &[],
            device_accounts: &listed.accounts,
            last_certificates: &listed.certificates,
            // The caller's certificates may be others than they were.
            prev_passed: false,
        };
        let Some(current) = current else {
            // From generation 2 on, the author of the close of the
            // generation before signs the genesis.
            let author = match &self.base {
                Some(base) => Some(
                    certificates
                        .certificate(&base.close.device_certificate_hash)
                        .ok_or(ErrorCode::LogReferenceUnknown)?,
                ),
                None => None,
            };
            let previous = self
                .base
                .as_ref()
                .zip(author)
                .and_then(|(base, certificate)| {
                    Some(transition::PreviousClose {
                        close: &base.close,
                        certificate,
                        last_commitment: base.last_commitment()?,
                    })
                });
            transition::check_genesis_manifest(entry, next, &self.anchor, previous.as_ref(), &ctx)?;
            return Ok(None);
        };
        transition::check_transition(current, entry, next, &ctx)?;
        // A proof goes to every device. Under a manifest that nobody has it would
        // shut the gates of them all, and a member can sign one (2a «Кто может
        // остановить запись»).
        let known = |e: &LogEntry| self.manifest_index.get(&e.manifest_hash).is_some();
        if !proofs.iter().all(|(_, e)| known(e)) {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        let rebuilt = self.recounted(&added);
        if rebuilt
            .as_ref()
            .is_some_and(|state| state.total() > self.state_limit)
        {
            return Err(ErrorCode::SpaceStateFull);
        }
        Ok(rebuilt)
    }

    /// The highest position of `chain` in the history is at least `position`.
    fn note_history(&mut self, chain: ChainId, position: u64) {
        match self.history_index.get(&chain_key(&chain)) {
            Some(i) => self.history[i].1 = self.history[i].1.max(position),
            None => {
                self.history_index
                    .insert(chain_key(&chain), self.history.len());
                self.history.push((chain, position));
            }
        }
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
    /// name is covered up to the closure that a manifest let go, and with the
    /// manifest that closed it itself (2a «Набор точки»): nothing else past the
    /// closure counts.
    fn check_final_frontier(&self, own: &ChainId, point: &[u8; 32]) -> Result<(), ErrorCode> {
        let i = self
            .checkpoint_index
            .get(point)
            .ok_or(ErrorCode::CheckpointMismatch)?;
        let current = self.current().map(|(_, m)| m);
        for named in &self.checkpoints[i].section.frontier {
            if named.chain == *own {
                continue;
            }
            // A closed chain: at its closure; what stands past it does not
            // count.
            if let Some(closed) = current.and_then(|m| m.closure(&named.chain)) {
                if named.position != closed.position || named.entry_hash != closed.entry_hash {
                    return Err(ErrorCode::CheckpointMismatch);
                }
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

    /// Takes a checked entry into the account, for `accept` and `restore`: with
    /// the `set` of a checkpoint, and the state size where a manifest changed
    /// it. An ordinary entry is in the state size already.
    fn commit(
        &mut self,
        entry_ref: EntryRef,
        entry: LogEntry,
        checkpoint_seq: u64,
        set: Option<Vec<EntryRef>>,
        rebuilt: Option<StateSize>,
    ) {
        if let Some(state) = rebuilt {
            self.state = state;
        }
        let before = self.chain_state(&entry_ref.chain);
        let op = op_key(&OpRef {
            device_id: entry.chain.device_id,
            op_id: entry.op_id,
        });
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
                self.manifest_index
                    .insert(entry_ref.entry_hash.to_vec(), self.manifests.len());
                self.manifests.push((entry_ref.entry_hash, m.clone()));
                for closed in &m.closed_chains {
                    let key = chain_key(&closed.chain);
                    let new = match self.closure_index.get(&key) {
                        Some(i) if self.closure_lists[i].contains(closed) => false,
                        Some(i) => {
                            self.closure_lists[i].push(*closed);
                            true
                        }
                        None => {
                            self.closure_index.insert(key, self.closure_lists.len());
                            self.closure_lists.push(vec![*closed]);
                            true
                        }
                    };
                    if new {
                        self.free_ops_after(closed, &entry_ref);
                    }
                    self.note_history(closed.chain, closed.position);
                }
                self.note_history(entry_ref.chain, entry_ref.position);
            }
            Section::Checkpoint(c) => {
                for head in &c.frontier {
                    self.note_history(head.chain, head.position);
                }
                self.note_history(entry_ref.chain, entry_ref.position);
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

    /// The entries past a new closure no longer count: their authors send
    /// them again in a new segment with the same `op_id` (2a «Отменённые
    /// записи не теряются»). The self-closing manifest keeps its own. The
    /// chain's head goes back to the closure, for P08 (2b M-1).
    fn free_ops_after(&mut self, closed: &Closed, manifest: &EntryRef) {
        if let Some(at) = self.chain_index.get(&chain_key(&closed.chain)) {
            let head = &mut self.chains[at].head;
            if head.position > closed.position && head != manifest {
                *head = EntryRef {
                    chain: closed.chain,
                    position: closed.position,
                    entry_hash: closed.entry_hash,
                };
            }
        }
        let mut position = closed.position + 1;
        while let Some(i) = self.by_place.get(&place_key(&closed.chain, position)) {
            // The manifest itself is not in `entries` yet.
            let Some((r, e)) = self.entries.get(i) else {
                break;
            };
            if r != manifest {
                let op = op_key(&OpRef {
                    device_id: e.chain.device_id,
                    op_id: e.op_id,
                });
                if self.by_op.get(&op) == Some(i) {
                    self.by_op.remove(&op);
                }
            }
            position += 1;
        }
    }

    fn mark(&self) -> Mark {
        Mark {
            entries: self.entries.len(),
            chains: self.chains.clone(),
            checkpoints: self.checkpoints.len(),
            history: self.history.clone(),
            state: self.state.clone(),
            manifests: self.manifests.len(),
        }
    }

    /// Takes back the entries accepted since `mark`: a checkpoint whose
    /// `generation-close` was refused, with the state size and the manifests
    /// as they were.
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
        self.history_index = Keys::default();
        for (i, (chain, _)) in mark.history.iter().enumerate() {
            self.history_index.insert(chain_key(chain), i);
        }
        self.history = mark.history;
        while self.checkpoints.len() > mark.checkpoints {
            if let Some(c) = self.checkpoints.pop() {
                self.checkpoint_index.remove(&c.entry_hash);
            }
        }
        while self.manifests.len() > mark.manifests {
            if let Some((hash, _)) = self.manifests.pop() {
                self.manifest_index.remove(&hash);
            }
        }
        self.state = mark.state;
    }
}

/// What `append` checks of a request before it reads an entry.
fn check_request(
    batch: &[(&[u8], &[u8])],
    evidence: &[(&[u8], &[u8])],
    packages: &[(PackageFor, &[u8])],
) -> Result<(), ErrorCode> {
    if batch.len() > LOG_BATCH_MAX_ENTRIES || evidence.len() > FORK_PROOF_MAX_ENTRIES {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    let max = match packages.is_empty() {
        true => LOG_BATCH_MAX_BYTES,
        false => ROTATION_REQUEST_MAX_BYTES,
    };
    check_bounds(batch.iter().chain(evidence), packages, max)?;
    if !packages.is_empty() && batch.len() != 1 {
        return Err(ErrorCode::KeyPackageRecipientMismatch);
    }
    Ok(())
}

/// A request holds at most `ROTATION_PACKAGE_MAX_COUNT` packages and
/// `max_bytes`: its entries with their signatures, and each package with the
/// 32 bytes of its recipient.
fn check_bounds<'a>(
    entries: impl Iterator<Item = &'a (&'a [u8], &'a [u8])>,
    packages: &[(PackageFor, &[u8])],
    max_bytes: usize,
) -> Result<(), ErrorCode> {
    let entries = entries.map(|(body, signature)| body.len() + signature.len());
    let sealed = packages.iter().map(|(_, package)| 32 + package.len());
    let bytes: usize = entries.chain(sealed).sum();
    if packages.len() > ROTATION_PACKAGE_MAX_COUNT || bytes > max_bytes {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    Ok(())
}

/// One package for each recipient of `section`, for nobody else, and each of
/// the right form: the server does not open them.
fn check_packages(
    section: &ManifestSection,
    packages: &[(PackageFor, &[u8])],
) -> Result<(), ErrorCode> {
    let mut left = recipient_keys(section.recipients());
    for (to, _) in packages {
        // A stranger, or one that has a package already.
        left.remove(&recipient_key(to))
            .ok_or(ErrorCode::KeyPackageRecipientMismatch)?;
    }
    if !left.is_empty() {
        return Err(ErrorCode::KeyPackageRecipientMismatch);
    }
    let mut packages = packages.iter();
    packages.try_for_each(|(_, package)| key_package::check_form(package))
}

/// What the server of version 2 takes of a newer writer's format (2a check
/// 1, 2b M-4): no `ext` at all and only the suite it knows.
fn server_format(entry: &LogEntry) -> Result<(), ErrorCode> {
    if entry.ext != Tlv::default() {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    match &entry.section {
        Section::Ordinary(s) if s.aead_suite != entry::AEAD_SUITE_XCHACHA20_POLY1305 => {
            Err(ErrorCode::EncodingUnknownEnum)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
