//! The checks the client and the server share (document 2a, «Правило
//! применения записи», «Контрольная точка»): whether an entry may apply, the
//! set of a checkpoint, and the checkpoint itself.

use super::bounds::CHECKPOINT_STATE_MAX_BYTES;
use super::checkpoint::{self, CheckpointSection, REPLACES_PREFIX_NONE};
use super::entry::{self, ChainId, EntryRef, LogEntry, Section};
use super::keys::{Keys, chain_key, place_key};
use super::manifest::{Closed, ManifestSection, Role};
use super::state::{BaseView, compute_state};
use super::transition::EntryLookup;
use crate::v2::error::ErrorCode;
use crate::v2::kdf;

/// The accepted manifests a check may name.
pub trait ManifestHistory {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection>;
    /// The closures of `chain` in every accepted manifest; in the own store,
    /// their union. For a checkpoint, only the manifests up to it (2a: later
    /// closures do not count).
    fn closures(&self, chain: &ChainId) -> Vec<&Closed>;
    /// A manifest of a level below `seq` carries `closed` (`carries_below`):
    /// for a manifest of level `seq`, a closure independent of it. Its own
    /// closure and those its descendants carry on are of its level or above.
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool;
}

/// `m` is of a level below `seq` and closes `closed`'s chain at its place.
pub fn carries_below(m: &ManifestSection, closed: &Closed, seq: u64) -> bool {
    m.manifest_seq < seq
        && m.closed_chains.iter().any(|c| {
            c.chain == closed.chain
                && c.position == closed.position
                && c.entry_hash == closed.entry_hash
        })
}

/// The checkpoint before the one under check: its `entry_hash`, its section
/// and the set `check_checkpoint` gave for it.
#[derive(Clone, Copy)]
pub struct PrevCheckpoint<'a> {
    pub entry_hash: [u8; 32],
    pub section: &'a CheckpointSection,
    pub set: &'a [EntryRef],
}

/// Rules of application 1–3 for `entry` (2a «Правило применения записи»).
/// The manifest of `seq 1` names no accepted manifest: it is checked by
/// `transition::check_genesis_manifest` instead.
///
/// `entries` holds one entry per chain position (`EntryLookup`): rule 1 ties
/// an entry to the one before it, and the anchor of a closure ties the
/// prefix below it, so an entry below a closure whose anchor is not known
/// waits (`log_reference_unknown`).
pub fn check_entry_rights(
    entry: &LogEntry,
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
) -> Result<(), ErrorCode> {
    // Rule 1: the entry continues its chain.
    if entry.position == 1 {
        if entry.prev_entry_hash
            != entry::chain_genesis(&entry.space_id, entry.log_generation, &entry.chain)
        {
            return Err(ErrorCode::LogChainMismatch);
        }
    } else if entry.position == 0 {
        return Err(ErrorCode::LogChainMismatch);
    } else {
        match entries.by_hash(&entry.prev_entry_hash) {
            Some(before)
                if before.chain == entry.chain
                    && before.position.checked_add(1) == Some(entry.position) => {}
            Some(_) => return Err(ErrorCode::LogChainMismatch),
            // Another entry stands at the position before: not this chain.
            None if entries.at(&entry.chain, entry.position - 1).is_some() => {
                return Err(ErrorCode::LogChainMismatch);
            }
            None => return Err(ErrorCode::LogReferenceUnknown),
        }
    }
    // Rule 2: the rights by the named manifest.
    let manifest = manifests
        .manifest(&entry.manifest_hash)
        .ok_or(ErrorCode::LogReferenceUnknown)?;
    let member = match manifest.device(&entry.chain.device_id) {
        Some((member, slot))
            if slot.chain_segment == entry.chain.chain_segment
                && slot.device_certificate_hash == entry.device_certificate_hash
                && entry.key_epoch == manifest.key_epoch =>
        {
            member
        }
        _ => return Err(ErrorCode::LogAuthorNotPermitted),
    };
    let allowed = match entry.content_kind {
        kind if kind < 0x80 => member.role() >= Role::Editor,
        // What a manifest may change is `check_transition`'s to decide.
        entry::KIND_MANIFEST => true,
        entry::KIND_CHECKPOINT | entry::KIND_GENERATION_CLOSE => member.role() == Role::Owner,
        // The own store's chain seal: any device with its open segment (2b
        // «Печать цепочки»); the cloud refuses it by its kind.
        entry::KIND_CHAIN_SEAL => true,
        // Unknown: decided after rule 3, so one past a cut is after the cut.
        _ => true,
    };
    // A control entry of a newer writer is read as an unknown control kind
    // (2b M-4); the server refuses its `ext` before this.
    let known = || {
        if entry.content_kind >= 0x80
            && (entry.needs_newer_version()
                || !matches!(
                    entry.content_kind,
                    entry::KIND_MANIFEST
                        | entry::KIND_CHECKPOINT
                        | entry::KIND_GENERATION_CLOSE
                        | entry::KIND_CHAIN_SEAL
                ))
        {
            Err(ErrorCode::LogControlKindUnknown)
        } else {
            Ok(())
        }
    };
    if !allowed {
        return Err(ErrorCode::LogAuthorNotPermitted);
    }
    // Rule 3: closures in accepted manifests.
    let closures = manifests.closures(&entry.chain);
    if closures.is_empty() {
        return known();
    }
    let hash = entry::entry_hash(&entry.encode()?);
    for closed in closures {
        if entry.position < closed.position {
            match entries.by_hash(&closed.entry_hash) {
                Some(anchor)
                    if anchor.chain == entry.chain && anchor.position == closed.position => {}
                _ => return Err(ErrorCode::LogReferenceUnknown),
            }
        } else if entry.position == closed.position {
            if hash != closed.entry_hash {
                return Err(ErrorCode::LogFork);
            }
        } else if !self_closing(entry, closed, entries, manifests) {
            return Err(ErrorCode::LogAfterCut);
        }
    }
    known()
}

/// The manifest entry that closes its own segment right before itself: the
/// last entry the segment admits, past `closed` (2a rule 3). Past a closure
/// a manifest of a lower level carries (a revocation), only a pure
/// self-closure; past its own closure, or one its descendants carry on, any
/// self-closing manifest. `entries` gives the manifest it follows.
pub(super) fn self_closing(
    entry: &LogEntry,
    closed: &Closed,
    entries: &dyn EntryLookup,
    manifests: &dyn ManifestHistory,
) -> bool {
    let Section::Manifest(next) = &entry.section else {
        return false;
    };
    let at_its_place = closed.position.checked_add(1) == Some(entry.position)
        && closed.entry_hash == entry.prev_entry_hash
        && next.closure(&entry.chain) == Some(closed);
    if !at_its_place || !manifests.closed_below(closed, next.manifest_seq) {
        return at_its_place;
    }
    let prev = entries
        .by_hash(&next.prev_manifest_hash)
        .and_then(|e| match &e.section {
            Section::Manifest(prev) => Some(prev),
            _ => None,
        });
    pure_self_closure(entry, closed, prev)
}

/// `entry` is a manifest whose closure of its own segment is `closed`, right
/// before itself, and against `prev`, the manifest it follows, it only takes
/// out the signer's slot and adds that closure: the other members, the key
/// epoch and the other closures stay (2a rule 3, «кроме самозакрывающей
/// записи состава»). A revoked device may take itself out past the closure
/// of its revocation, and nothing more.
pub(super) fn pure_self_closure(
    entry: &LogEntry,
    closed: &Closed,
    prev: Option<&ManifestSection>,
) -> bool {
    let (Section::Manifest(next), Some(prev)) = (&entry.section, prev) else {
        return false;
    };
    if closed.position.checked_add(1) != Some(entry.position)
        || closed.entry_hash != entry.prev_entry_hash
        || next.closure(&entry.chain) != Some(closed)
        || prev.closure(&entry.chain).is_some()
    {
        return false;
    }
    let mut expected = prev.clone();
    expected.manifest_seq = next.manifest_seq;
    expected.prev_manifest_hash = next.prev_manifest_hash;
    let device = entry.chain.device_id;
    let Some(member) = expected
        .members
        .iter_mut()
        .find(|m| m.devices.iter().any(|d| d.chain() == entry.chain))
    else {
        return false;
    };
    member.devices.retain(|d| d.device_id != device);
    let at = expected
        .closed_chains
        .partition_point(|c| c.chain < closed.chain);
    expected.closed_chains.insert(at, *closed);
    expected == *next
}

/// The set of a checkpoint (2a «Набор точки»): the set of the one before and
/// every entry up to `frontier`, by chain and position. A chain left out of
/// `frontier` keeps the positions the set before had. The walk back from
/// each head ends at the chain's start or at the same entry of the set
/// before: an unknown ancestor is `log_reference_unknown` (wait, never a
/// shorter set), another hash at a place of the set before `log_fork`, a hash
/// that stands elsewhere `log_chain_mismatch`.
pub fn checkpoint_set(
    prev_set: &[EntryRef],
    frontier: &[EntryRef],
    entries: &dyn EntryLookup,
) -> Result<Vec<EntryRef>, ErrorCode> {
    let mut places = Keys::default();
    let mut set: Vec<EntryRef> = Vec::new();
    for r in prev_set {
        places.insert(place_key(&r.chain, r.position), set.len());
        set.push(*r);
    }
    for head in frontier {
        let mut at = *head;
        while at.position > 0 {
            let key = place_key(&at.chain, at.position);
            if let Some(i) = places.get(&key) {
                if set[i].entry_hash != at.entry_hash {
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
            places.insert(key, set.len());
            set.push(at);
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
    Ok(places.values().iter().map(|&i| set[i]).collect())
}

/// A frontier that covers a closure at `c` covers the self-closing manifest
/// entry right after it too (2a «Закрытие»): it joins the set, so that the
/// entries naming that manifest are causally closed.
fn add_self_closing(
    set: &mut Vec<EntryRef>,
    frontier: &[EntryRef],
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
) -> Result<(), ErrorCode> {
    for head in frontier {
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
            let key = place_key(&r.chain, r.position);
            if set.contains(&r) {
                continue;
            }
            let at = set
                .iter()
                .position(|s| place_key(&s.chain, s.position) > key)
                .unwrap_or(set.len());
            set.insert(at, r);
        }
    }
    Ok(())
}

/// The checkpoint `section`, carried by `entry`, after `prev` (2a
/// «Контрольная точка», «Что проверяет сервер» 10). The manifest is the one
/// `entry` names; `manifests` holds the manifests up to the checkpoint. The
/// set is computed here from `prev`'s set and the frontier, the state from
/// the set's admissible ordinary entries (rules 1–3), and both compared with
/// what is signed. Gives the set, for the checkpoint after. From generation
/// 2 on the state counts the `base` of the generation (2b «Перенос
/// потока»); generation 1 gives `None`.
pub fn check_checkpoint(
    entry: &LogEntry,
    section: &CheckpointSection,
    prev: Option<PrevCheckpoint<'_>>,
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
    base: Option<&BaseView<'_>>,
) -> Result<Vec<EntryRef>, ErrorCode> {
    section.check()?;
    // A decision of the plan: the prefix replacement waits for 4Б.
    if section.replaces_prefix != REPLACES_PREFIX_NONE {
        return Err(ErrorCode::LogKindNotAccepted);
    }
    let manifest = manifests
        .manifest(&entry.manifest_hash)
        .ok_or(ErrorCode::LogReferenceUnknown)?;
    match manifest.device(&entry.chain.device_id) {
        Some((member, slot))
            if member.role() == Role::Owner
                && slot.chain_segment == entry.chain.chain_segment
                && slot.device_certificate_hash == entry.device_certificate_hash
                && entry.key_epoch == manifest.key_epoch => {}
        _ => return Err(ErrorCode::LogAuthorNotPermitted),
    }
    let follows = match prev {
        None => {
            section.checkpoint_seq == 1
                && section.prev_checkpoint_hash
                    == checkpoint::checkpoint_genesis(&entry.space_id, entry.log_generation)
                && entry.checkpoint_ref.is_none()
        }
        Some(before) => {
            before.section.checkpoint_seq.checked_add(1) == Some(section.checkpoint_seq)
                && section.prev_checkpoint_hash == before.entry_hash
                && entry.checkpoint_ref == Some(before.entry_hash)
        }
    };
    if !follows {
        return Err(ErrorCode::CheckpointMismatch);
    }
    if section.state_len > CHECKPOINT_STATE_MAX_BYTES {
        return Err(ErrorCode::CheckpointStateTooLarge);
    }
    check_frontier(entry, section, prev.map(|p| p.section), manifest, entries)?;
    let mut set = checkpoint_set(prev.map_or(&[][..], |p| p.set), &section.frontier, entries)?;
    add_self_closing(&mut set, &section.frontier, manifests, entries)?;
    let named: Vec<&LogEntry> = set
        .iter()
        .map(|r| entries.by_hash(&r.entry_hash))
        .collect::<Option<_>>()
        .ok_or(ErrorCode::LogReferenceUnknown)?;
    check_causal_closure(&set, &named, manifests, entries)?;
    let state = checkpoint_state(&set, manifests, entries, base)?;
    if state.len() as u64 != section.state_len || kdf::sha256(&state) != section.state_sha256 {
        return Err(ErrorCode::CheckpointMismatch);
    }
    Ok(set)
}

/// The state bytes of a checkpoint's `set`: its admissible ordinary
/// entries, over the `base` of the generation from generation 2 on. One
/// that waits makes the whole state wait, so the state never depends on
/// what is missing.
pub(crate) fn checkpoint_state(
    set: &[EntryRef],
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
    base: Option<&BaseView<'_>>,
) -> Result<Vec<u8>, ErrorCode> {
    let mut admitted = Vec::with_capacity(set.len());
    for r in set {
        let e = entries
            .by_hash(&r.entry_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        if e.content_kind >= 0x80 {
            continue;
        }
        match check_entry_rights(e, manifests, entries) {
            Ok(()) => admitted.push((*r, e)),
            Err(ErrorCode::LogReferenceUnknown) => return Err(ErrorCode::LogReferenceUnknown),
            Err(_) => {}
        }
    }
    compute_state(&admitted, base).encode()
}

/// Whether the author of `entry` has the owner role in the manifest its
/// header names, as `manifests` reads it (2b «Перенос потока»: the carry of
/// a stream is an owner's).
pub(crate) fn owner_signed(manifests: &dyn ManifestHistory, entry: &LogEntry) -> bool {
    manifests
        .manifest(&entry.manifest_hash)
        .and_then(|m| m.device(&entry.chain.device_id))
        .is_some_and(|(member, _)| member.role() == Role::Owner)
}

/// Every manifest, checkpoint and seen head an entry of the set names is in
/// the set (`checkpoint_not_closed`), else not known at all
/// (`log_reference_unknown`). Only the manifest of `seq 1` names a genesis
/// value instead of an entry. A reference to an entry past a closure is not
/// required (2a «Контрольная точка»).
fn check_causal_closure(
    set: &[EntryRef],
    named: &[&LogEntry],
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
) -> Result<(), ErrorCode> {
    let mut in_set = Keys::default();
    for (i, r) in set.iter().enumerate() {
        in_set.insert(r.entry_hash.to_vec(), i);
    }
    let past_closure = |e: &LogEntry| {
        manifests
            .closures(&e.chain)
            .iter()
            .any(|c| c.position < e.position && !self_closing(e, c, entries, manifests))
    };
    let refers = |hash: &[u8; 32]| match in_set.get(hash) {
        Some(_) => Ok(()),
        None if entries.by_hash(hash).is_some_and(past_closure) => Ok(()),
        None if entries.by_hash(hash).is_some() => Err(ErrorCode::CheckpointNotClosed),
        None => Err(ErrorCode::LogReferenceUnknown),
    };
    for e in named {
        let genesis = matches!(&e.section, Section::Manifest(m)
            if m.manifest_seq == 1 && e.manifest_hash == m.prev_manifest_hash);
        if !genesis {
            refers(&e.manifest_hash)?;
        }
        if let Some(hash) = &e.checkpoint_ref {
            refers(hash)?;
        }
        for head in &e.seen_heads {
            match in_set.get(&head.entry_hash) {
                Some(i) if set[i] == *head => {}
                Some(_) => return Err(ErrorCode::LogReferenceUnknown),
                // Past a closure: by the entry when it came (a self-closing
                // manifest is not past its own closure), else by its place.
                None => match entries.by_hash(&head.entry_hash) {
                    Some(_) => refers(&head.entry_hash)?,
                    None if manifests
                        .closures(&head.chain)
                        .iter()
                        .any(|c| c.position < head.position) => {}
                    None => refers(&head.entry_hash)?,
                },
            }
        }
    }
    Ok(())
}

/// `frontier`: one head per open and closed segment of the manifest; a
/// closed one not past its closure, at it with its hash, below it an
/// ancestor of it; the signer's own chain at the entry before; no chain
/// behind the checkpoint before, nor at its position with another hash;
/// every head known.
fn check_frontier(
    entry: &LogEntry,
    section: &CheckpointSection,
    prev: Option<&CheckpointSection>,
    manifest: &ManifestSection,
    entries: &dyn EntryLookup,
) -> Result<(), ErrorCode> {
    // The frontier's chains are distinct (a keyed list), so the same count
    // and every chain expected make the same set.
    let mut expected = Keys::default();
    for member in &manifest.members {
        for slot in &member.devices {
            expected.insert(chain_key(&slot.chain()), 0);
        }
    }
    for closed in &manifest.closed_chains {
        expected.insert(chain_key(&closed.chain), 0);
    }
    let mut heads = Keys::default();
    for (i, head) in section.frontier.iter().enumerate() {
        heads.insert(chain_key(&head.chain), i);
    }
    if section.frontier.len() != expected.len()
        || section
            .frontier
            .iter()
            .any(|head| expected.get(&chain_key(&head.chain)).is_none())
        || heads.get(&chain_key(&entry.chain)).is_none()
    {
        return Err(ErrorCode::CheckpointMismatch);
    }
    for head in &section.frontier {
        if head.chain == entry.chain
            && (head.position.checked_add(1) != Some(entry.position)
                || head.entry_hash != entry.prev_entry_hash)
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
    }
    if let Some(before) = prev {
        for old in &before.frontier {
            if let Some(i) = heads.get(&chain_key(&old.chain)) {
                let head = &section.frontier[i];
                if head.position < old.position {
                    return Err(ErrorCode::CheckpointRegressed);
                }
                if head.position == old.position && head.entry_hash != old.entry_hash {
                    return Err(ErrorCode::LogFork);
                }
            }
        }
    }
    for head in &section.frontier {
        let known = if head.position == 0 {
            head.entry_hash
                == entry::chain_genesis(&entry.space_id, entry.log_generation, &head.chain)
        } else {
            entries
                .by_hash(&head.entry_hash)
                .is_some_and(|e| e.chain == head.chain && e.position == head.position)
        };
        if !known {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        if let Some(closed) = manifest.closure(&head.chain) {
            check_below_closure(head, closed, entries)?;
        }
    }
    Ok(())
}

/// A head of a closed chain is the closure's entry or one of its ancestors.
fn check_below_closure(
    head: &EntryRef,
    closed: &Closed,
    entries: &dyn EntryLookup,
) -> Result<(), ErrorCode> {
    if head.position > closed.position {
        return Err(ErrorCode::CheckpointMismatch);
    }
    let mut at = EntryRef {
        chain: closed.chain,
        position: closed.position,
        entry_hash: closed.entry_hash,
    };
    while at.position > head.position {
        let found = entries
            .by_hash(&at.entry_hash)
            .filter(|e| e.chain == at.chain && e.position == at.position)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        at = EntryRef {
            chain: at.chain,
            position: at.position - 1,
            entry_hash: found.prev_entry_hash,
        };
    }
    if at.entry_hash != head.entry_hash {
        return Err(ErrorCode::LogFork);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
