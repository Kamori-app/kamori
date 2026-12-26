//! The set of the last checkpoint of a line, kept with what the check of the
//! next one reads of it (document 2a, «Контрольная точка»): a checkpoint
//! costs what it adds to the set and the bytes of its state, not the whole log
//! again.

use uuid::Uuid;

use super::bounds::CHECKPOINT_STATE_MAX_BYTES;
use super::checkpoint::{self, CheckpointSection};
use super::entry::{self, EntryRef, LogEntry, Section};
use super::keys::{Keys, chain_key, index_key, place_key, uuid_key};
use super::rights::{ManifestHistory, check_entry_rights, self_closing};
use super::state::{Resolver, stream_of, stream_state};
use super::transition::EntryLookup;
use crate::v2::error::ErrorCode;
use crate::v2::kdf;

/// The set of a checkpoint, and what was read of it: a function of the set,
/// of the manifests it was read with and of the entries known, which must stay
/// what they were from one checkpoint to the next.
#[derive(Default)]
pub(crate) struct Covered {
    /// The set in the order it grew, and which of it are in the state.
    set: Vec<EntryRef>,
    admitted: Vec<bool>,
    /// The positions in `set` by place and by hash.
    places: Keys,
    hashes: Keys,
    /// What entries of the set name outside of it: all past a closure.
    outside: Keys,
    /// Of that, the manifests not of the checkpoint's line.
    beside: Vec<[u8; 32]>,
    /// The state: each stream's part, by its id.
    streams: Keys,
    parts: Vec<Part>,
    /// Only the set is known: the next check reads all of it.
    unread: bool,
    /// Two entries of the set stand at one place: the next set holds the
    /// later one.
    doubled: bool,
    /// The SHA-256 of the state, once a checkpoint that holds signed it.
    signed: Option<[u8; 32]>,
}

/// One stream of the state.
struct Part {
    stream_id: Uuid,
    /// Its entries, as positions in the set.
    entries: Vec<usize>,
    /// Its bytes in the state, or why no state may hold it.
    bytes: Result<Vec<u8>, ErrorCode>,
}

/// What a checkpoint that holds adds to the set before it ([`Covered::take`]).
#[derive(Default)]
pub(crate) struct Addition {
    /// The set before, read anew; none while it is the one at hand.
    before: Option<Covered>,
    refs: Vec<EntryRef>,
    hashes: Keys,
    /// The highest `manifest_seq` of a manifest up to the frontier; zero
    /// without one.
    last_manifest: u64,
    /// The positions of the new set that were read: all, or what is new.
    whole: bool,
    admitted: Vec<(usize, bool)>,
    outside: Vec<[u8; 32]>,
    beside: Vec<[u8; 32]>,
    /// The streams that changed.
    parts: Vec<Part>,
    doubled: bool,
    signed: Option<[u8; 32]>,
    /// Names the comparison of the state that held ([`Covered::step`]).
    pub(crate) step: Option<[u8; 32]>,
}

impl Covered {
    /// The set `set`, by place, of which nothing else is known.
    pub(crate) fn of(set: &[EntryRef]) -> Covered {
        let mut covered = Covered {
            unread: true,
            ..Covered::default()
        };
        for r in set {
            covered.push(*r);
        }
        covered
    }

    fn push(&mut self, r: EntryRef) {
        let i = self.set.len();
        self.places.insert(place_key(&r.chain, r.position), i);
        self.hashes.insert(r.entry_hash.to_vec(), i);
        self.set.push(r);
        self.admitted.push(false);
    }

    /// The hashes of the set.
    pub(crate) fn hashes(&self) -> &Keys {
        &self.hashes
    }

    /// The set, by chain and position: of two entries at one place the later.
    #[cfg(any(test, feature = "log-server"))]
    pub(crate) fn set(&self) -> Vec<EntryRef> {
        self.places.values().iter().map(|&i| self.set[i]).collect()
    }

    /// The set after `added`, by chain and position.
    pub(crate) fn with(&self, added: &Addition) -> Vec<EntryRef> {
        let before = added.before.as_ref().unwrap_or(self);
        let set = before.set.iter().chain(&added.refs);
        let mut order = Keys::default();
        for (j, r) in set.clone().enumerate() {
            order.insert(place_then(r, j), j);
        }
        let set: Vec<EntryRef> = set.copied().collect();
        order.values().into_iter().map(|j| set[j]).collect()
    }

    /// The set of the next checkpoint with `frontier`.
    #[cfg(test)]
    pub(crate) fn up_to(
        &self,
        frontier: &[EntryRef],
        manifests: &dyn ManifestHistory,
        entries: &dyn EntryLookup,
    ) -> Result<Vec<EntryRef>, ErrorCode> {
        let mut added = Addition::default();
        self.reach(&mut added, frontier, entries)?;
        self.add_self_closing(&mut added, frontier, manifests, entries)?;
        Ok(self.with(&added))
    }

    /// The set and the state of the checkpoint `section` after this one: the
    /// set from its frontier, causally closed, and the state from the
    /// admissible ordinary entries of the set (rules 1–3), compared with what
    /// is signed. `closed`: the anchors, one of a chain, of the closures not in
    /// force at the checkpoint before, and of those let go since that it may
    /// not cover. The rights of the entries in these chains are read again; and
    /// a chain the frontier does not name, whose closure was let go, is covered
    /// up to the anchor (2a «Набор точки»).
    /// Any other answer a longer list of manifests leaves as it was: a closure
    /// is never lifted, and the first one in an entry's way stays the first.
    /// `held`: a comparison of the state that held before is not made again.
    pub(crate) fn next(
        &self,
        section: &CheckpointSection,
        manifests: &dyn ManifestHistory,
        entries: &dyn EntryLookup,
        base: Option<&Resolver<'_>>,
        closed: &[EntryRef],
        held: Option<[u8; 32]>,
    ) -> Result<Addition, ErrorCode> {
        if self.doubled {
            let set: Vec<EntryRef> = self.places.values().iter().map(|&i| self.set[i]).collect();
            let before = Covered::of(&set);
            let mut added = before.next(section, manifests, entries, base, closed, None)?;
            added.before = Some(before);
            return Ok(added);
        }
        let mut added = Addition {
            whole: self.unread,
            ..Addition::default()
        };
        let let_go = closed.iter().filter(|c| !section.names(&c.chain));
        let heads: Vec<EntryRef> = section.frontier.iter().chain(let_go).copied().collect();
        self.reach(&mut added, &heads, entries)?;
        // The checkpoint names the last manifest of its set (2a «Состав
        // точки»); the set before was checked so with its own.
        if manifests
            .last_of_set()
            .is_some_and(|last| added.last_manifest > last)
        {
            return Err(ErrorCode::ManifestStale);
        }
        self.add_self_closing(&mut added, &heads, manifests, entries)?;
        // What the set named as past a closure has come into it, or into the
        // line.
        added.whole |= added
            .refs
            .iter()
            .any(|r| self.outside.get(&r.entry_hash).is_some())
            || self.beside.iter().any(|hash| manifests.in_line(hash));
        let first = if added.whole { 0 } else { self.set.len() };
        let mut order = Keys::default();
        for j in first..self.set.len() + added.refs.len() {
            order.insert(place_then(&self.at(&added, j), j), j);
        }
        let mut read: Vec<(usize, &LogEntry)> = Vec::new();
        for j in order.values() {
            read.push((j, self.entry(&added, j, entries)?));
        }
        self.check_closed(&mut added, &read, manifests, entries)?;
        let lost = self.admit(&mut added, &read, manifests, entries, closed)?;
        self.order_streams(&mut added, &lost, entries, base)?;
        added.step = self.step(&added, section);
        if added.step.is_none() || added.step != held {
            self.check_state(&added, section)?;
        }
        added.signed = Some(section.state_sha256);
        Ok(added)
    }

    /// The set becomes the one of the checkpoint that gave `added`.
    pub(crate) fn take(&mut self, added: Addition) {
        if let Some(before) = added.before {
            *self = before;
        }
        if added.whole {
            self.outside = Keys::default();
            self.beside = Vec::new();
            self.streams = Keys::default();
            self.parts = Vec::new();
        }
        for r in added.refs {
            self.push(r);
        }
        for (j, admitted) in added.admitted {
            self.admitted[j] = admitted;
        }
        for hash in added.outside {
            self.outside.insert(hash.to_vec(), 0);
        }
        for hash in added.beside {
            if !self.beside.contains(&hash) {
                self.beside.push(hash);
            }
        }
        for part in added.parts {
            let key = uuid_key(&part.stream_id);
            match self.streams.get(&key) {
                Some(at) => self.parts[at] = part,
                None => {
                    self.streams.insert(key, self.parts.len());
                    self.parts.push(part);
                }
            }
        }
        self.unread = false;
        self.doubled = added.doubled;
        self.signed = added.signed;
    }

    /// `take`, and the set `with` gives for `added`, without sorting it anew.
    #[cfg(any(test, feature = "log-server"))]
    pub(crate) fn take_set(&mut self, added: Addition) -> Vec<EntryRef> {
        let doubled = added.doubled.then(|| self.with(&added));
        self.take(added);
        doubled.unwrap_or_else(|| self.set())
    }

    /// The entry at position `j` of the new set.
    fn at(&self, added: &Addition, j: usize) -> EntryRef {
        match j.checked_sub(self.set.len()) {
            None => self.set[j],
            Some(k) => added.refs[k],
        }
    }

    fn entry<'e>(
        &self,
        added: &Addition,
        j: usize,
        entries: &'e dyn EntryLookup,
    ) -> Result<&'e LogEntry, ErrorCode> {
        entries
            .by_hash(&self.at(added, j).entry_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)
    }

    /// The entry of the new set with `hash`.
    fn holds(&self, added: &Addition, hash: &[u8; 32]) -> Option<EntryRef> {
        let j = added.hashes.get(hash).or_else(|| self.hashes.get(hash))?;
        Some(self.at(added, j))
    }

    fn add(&self, added: &mut Addition, r: EntryRef) {
        let j = self.set.len() + added.refs.len();
        added.hashes.insert(r.entry_hash.to_vec(), j);
        added.refs.push(r);
    }

    /// The entries up to `heads` that the set has not, as
    /// [`checkpoint_set`](super::rights::checkpoint_set) finds them. The
    /// chains of the heads are distinct, so no head meets what another
    /// added.
    fn reach(
        &self,
        added: &mut Addition,
        heads: &[EntryRef],
        entries: &dyn EntryLookup,
    ) -> Result<(), ErrorCode> {
        for head in heads {
            let mut at = *head;
            while at.position > 0 {
                if let Some(i) = self.places.get(&place_key(&at.chain, at.position)) {
                    if self.set[i].entry_hash != at.entry_hash {
                        return Err(ErrorCode::LogFork);
                    }
                    break;
                }
                let found = entries
                    .by_hash(&at.entry_hash)
                    .ok_or(ErrorCode::LogReferenceUnknown)?;
                if found.chain != at.chain || found.position != at.position {
                    return Err(ErrorCode::LogChainMismatch);
                }
                self.add(added, at);
                // A newer writer's manifest too: its level is known.
                if let Section::Manifest(m) = &found.section {
                    added.last_manifest = added.last_manifest.max(m.manifest_seq);
                }
                if at.position == 1
                    && found.prev_entry_hash
                        != entry::chain_genesis(&found.space_id, found.log_generation, &found.chain)
                {
                    return Err(ErrorCode::LogChainMismatch);
                }
                at = EntryRef {
                    chain: at.chain,
                    position: at.position - 1,
                    entry_hash: found.prev_entry_hash,
                };
            }
        }
        Ok(())
    }

    /// A head at a closure covers the self-closing manifest entry right after
    /// it too, when that is of the checkpoint's line (2a «Набор точки»): it
    /// joins the set, so that the entries naming that manifest are causally
    /// closed.
    fn add_self_closing(
        &self,
        added: &mut Addition,
        heads: &[EntryRef],
        manifests: &dyn ManifestHistory,
        entries: &dyn EntryLookup,
    ) -> Result<(), ErrorCode> {
        for head in heads {
            for closed in manifests.closures(&head.chain) {
                if closed.position != head.position || closed.entry_hash != head.entry_hash {
                    continue;
                }
                let Some(next) = entries.at(&head.chain, head.position + 1) else {
                    continue;
                };
                if !self_closing(next, closed, entries, manifests) {
                    continue;
                }
                let r = next.entry_ref(entry::entry_hash(&next.encode()?));
                if !manifests.in_line(&r.entry_hash) || self.holds(added, &r.entry_hash) == Some(r)
                {
                    continue;
                }
                // An older checkpoint went on past the closure, along the
                // other side of a fork.
                added.doubled |= self.places.get(&place_key(&r.chain, r.position)).is_some();
                self.add(added, r);
            }
        }
        Ok(())
    }

    /// Every manifest, checkpoint and seen head the entries `read` name is in
    /// the set (`checkpoint_not_closed`), else not known at all
    /// (`log_reference_unknown`). Only the manifest of `seq 1` names a genesis
    /// value instead of an entry. A reference to an entry past a closure is not
    /// required (2a «Контрольная точка»); the manifest that closed its segment
    /// there is such an entry only when it is not of the checkpoint's line.
    fn check_closed(
        &self,
        added: &mut Addition,
        read: &[(usize, &LogEntry)],
        manifests: &dyn ManifestHistory,
        entries: &dyn EntryLookup,
    ) -> Result<(), ErrorCode> {
        let past_closure = |e: &LogEntry, hash: &[u8; 32]| {
            manifests.closures(&e.chain).iter().any(|c| {
                c.position < e.position
                    && !(self_closing(e, c, entries, manifests) && manifests.in_line(hash))
            })
        };
        let refers = |hash: &[u8; 32]| match entries.by_hash(hash) {
            Some(e) if past_closure(e, hash) => Ok(()),
            Some(_) => Err(ErrorCode::CheckpointNotClosed),
            None => Err(ErrorCode::LogReferenceUnknown),
        };
        let mut outside = Vec::new();
        for (_, e) in read {
            let genesis = matches!(&e.section, Section::Manifest(m)
                if m.manifest_seq == 1 && e.manifest_hash == m.prev_manifest_hash);
            let manifest = (!genesis).then_some(&e.manifest_hash);
            for hash in manifest.into_iter().chain(&e.checkpoint_ref) {
                if self.holds(added, hash).is_none() {
                    refers(hash)?;
                    outside.push(*hash);
                }
            }
            for head in &e.seen_heads {
                match self.holds(added, &head.entry_hash) {
                    Some(r) if r == *head => continue,
                    Some(_) => return Err(ErrorCode::LogReferenceUnknown),
                    // Past a closure: by the entry when it came (a self-closing
                    // manifest is not past its own closure), else by its place.
                    None if entries.by_hash(&head.entry_hash).is_none()
                        && manifests
                            .closures(&head.chain)
                            .iter()
                            .any(|c| c.position < head.position) => {}
                    None => refers(&head.entry_hash)?,
                }
                outside.push(head.entry_hash);
            }
        }
        let beside = outside.iter().filter(|hash| {
            let named = entries.by_hash(hash);
            named.is_some_and(|e| matches!(e.section, Section::Manifest(_)))
                && !manifests.in_line(hash)
        });
        added.beside = beside.copied().collect();
        added.outside = outside;
        Ok(())
    }

    /// Which of the entries `read` the state counts; one that waits makes the
    /// whole state wait, so the state never depends on what is missing. Gives
    /// the entries of the set before, in the chains of `closed`, that it counts
    /// no more.
    fn admit(
        &self,
        added: &mut Addition,
        read: &[(usize, &LogEntry)],
        manifests: &dyn ManifestHistory,
        entries: &dyn EntryLookup,
        closed: &[EntryRef],
    ) -> Result<Vec<usize>, ErrorCode> {
        let admits = |e: &LogEntry| match check_entry_rights(e, manifests, entries) {
            Ok(()) => Ok(true),
            Err(ErrorCode::LogReferenceUnknown) => Err(ErrorCode::LogReferenceUnknown),
            Err(_) => Ok(false),
        };
        for (j, e) in read {
            let counts = e.content_kind < 0x80 && admits(e)?;
            added.admitted.push((*j, counts));
        }
        let mut lost = Vec::new();
        if added.whole {
            return Ok(lost);
        }
        for anchor in closed {
            for j in self.places.under(&chain_key(&anchor.chain)) {
                if self.admitted[j] && !admits(self.entry(added, j, entries)?)? {
                    lost.push(j);
                }
            }
        }
        added.admitted.extend(lost.iter().map(|&j| (j, false)));
        Ok(lost)
    }

    /// The parts of the state that changed: the streams of the entries it
    /// counts now, and of those `lost`.
    fn order_streams(
        &self,
        added: &mut Addition,
        lost: &[usize],
        entries: &dyn EntryLookup,
        base: Option<&Resolver<'_>>,
    ) -> Result<(), ErrorCode> {
        let mut streams = Keys::default();
        let mut changed: Vec<(Uuid, Vec<usize>)> = Vec::new();
        let counted = added.admitted.iter().filter(|(_, counts)| *counts);
        let counted: Vec<usize> = counted.map(|(j, _)| *j).collect();
        for (new, j) in counted
            .iter()
            .map(|&j| (true, j))
            .chain(lost.iter().map(|&j| (false, j)))
        {
            let Some(stream_id) = stream_of(self.entry(added, j, entries)?) else {
                continue;
            };
            let key = uuid_key(&stream_id);
            let at = streams.get(&key).unwrap_or_else(|| {
                let before = self.streams.get(&key).filter(|_| !added.whole);
                let before = before.map_or(&[][..], |at| &self.parts[at].entries);
                streams.insert(key, changed.len());
                changed.push((stream_id, before.to_vec()));
                changed.len() - 1
            });
            if new {
                changed[at].1.push(j);
            }
        }
        let mut gone = Keys::default();
        for &j in lost {
            gone.insert(index_key(j), j);
        }
        // In the order of their ids, as the state holds them.
        for at in streams.values() {
            let (stream_id, mut of) = (changed[at].0, core::mem::take(&mut changed[at].1));
            if !gone.is_empty() {
                of.retain(|&j| gone.get(&index_key(j)).is_none());
            }
            let mut set: Vec<(EntryRef, &LogEntry)> = Vec::with_capacity(of.len());
            for &j in &of {
                set.push((self.at(added, j), self.entry(added, j, entries)?));
            }
            added.parts.push(Part {
                stream_id,
                bytes: stream_state(stream_id, &set, base).encode(),
                entries: of,
            });
        }
        Ok(())
    }

    /// The hash of all that [`Covered::check_state`] compares: the state
    /// before, by its hash, the changed parts and what `section` signs. `None`
    /// when no checkpoint signed the state before, or a changed part has no
    /// bytes.
    fn step(&self, added: &Addition, section: &CheckpointSection) -> Option<[u8; 32]> {
        if added.whole {
            return None;
        }
        let mut bytes = self.signed?.to_vec();
        bytes.extend_from_slice(&section.state_sha256);
        bytes.extend_from_slice(&section.state_len.to_be_bytes());
        for part in &added.parts {
            bytes.extend_from_slice(part.stream_id.as_bytes());
            bytes.push(u8::from(!part.entries.is_empty()));
            if !part.entries.is_empty() {
                let part = part.bytes.as_ref().ok()?;
                bytes.extend_from_slice(&index_key(part.len()));
                bytes.extend_from_slice(part);
            }
        }
        Some(kdf::sha256(&bytes))
    }

    /// The state with the changed parts is the one `section` signs.
    fn check_state(&self, added: &Addition, section: &CheckpointSection) -> Result<(), ErrorCode> {
        let kept = if added.whole {
            Vec::new()
        } else {
            self.streams.values()
        };
        let mut kept = kept.into_iter().map(|at| &self.parts[at]).peekable();
        let mut changed = added.parts.iter().peekable();
        let mut parts: Vec<&[u8]> = Vec::new();
        loop {
            // The smaller id; of one stream, the changed part.
            let part = match (kept.peek(), changed.peek()) {
                (Some(k), Some(c)) if k.stream_id < c.stream_id => kept.next(),
                (Some(k), Some(c)) => {
                    if k.stream_id == c.stream_id {
                        kept.next();
                    }
                    changed.next()
                }
                (Some(_), None) => kept.next(),
                (None, _) => changed.next(),
            };
            let Some(part) = part else { break };
            if !part.entries.is_empty() {
                parts.push(part.bytes.as_ref().map_err(|code| *code)?);
            }
        }
        let len = checkpoint::state_len(&parts);
        if len > CHECKPOINT_STATE_MAX_BYTES {
            return Err(ErrorCode::CheckpointStateTooLarge);
        }
        if len != section.state_len
            || kdf::sha256(&checkpoint::state_bytes(&parts)) != section.state_sha256
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
        Ok(())
    }
}

/// The key of `r` by its place, entry `j` of the set.
fn place_then(r: &EntryRef, j: usize) -> Vec<u8> {
    let mut key = place_key(&r.chain, r.position);
    key.extend_from_slice(&index_key(j));
    key
}

#[cfg(test)]
mod tests;
