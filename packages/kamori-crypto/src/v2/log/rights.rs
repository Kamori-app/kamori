//! The checks the client and the server share (document 2a, «Правило
//! применения записи», «Контрольная точка»): whether an entry may apply, the
//! set of a checkpoint, and the checkpoint itself.

use super::bounds::CHECKPOINT_STATE_MAX_BYTES;
use super::checkpoint::{self, CheckpointSection, REPLACES_PREFIX_NONE};
use super::entry::{self, ChainId, EntryRef, LogEntry, Section};
use super::keys::{Keys, chain_key};
use super::manifest::{Closed, ManifestSection, Role};
use super::state::compute_state;
use super::transition::EntryLookup;
use crate::v2::error::ErrorCode;
use crate::v2::kdf;

/// The accepted manifests a check may name.
pub trait ManifestHistory {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection>;
    /// The closures of every accepted manifest; in the own store, their union.
    fn closures(&self) -> Vec<&Closed>;
}

/// Rules of application 1–3 for `entry` (2a «Правило применения записи»).
/// The manifest of `seq 1` names no accepted manifest: it is checked by
/// `transition::check_genesis_manifest` instead.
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
        _ => return Err(ErrorCode::LogControlKindUnknown),
    };
    if !allowed {
        return Err(ErrorCode::LogAuthorNotPermitted);
    }
    // Rule 3: closures in accepted manifests.
    let closures: Vec<&Closed> = manifests
        .closures()
        .into_iter()
        .filter(|closed| closed.chain == entry.chain)
        .collect();
    if closures.is_empty() {
        return Ok(());
    }
    let hash = entry::entry_hash(&entry.encode()?);
    for closed in closures {
        if entry.position == closed.position && hash != closed.entry_hash {
            return Err(ErrorCode::LogFork);
        }
        if entry.position > closed.position && !self_closing(entry, closed) {
            return Err(ErrorCode::LogAfterCut);
        }
    }
    Ok(())
}

/// The manifest entry that closes its own segment right before itself: the
/// last entry the segment admits.
fn self_closing(entry: &LogEntry, closed: &Closed) -> bool {
    let Section::Manifest(section) = &entry.section else {
        return false;
    };
    closed.position.checked_add(1) == Some(entry.position)
        && section.closure(&entry.chain) == Some(closed)
}

/// The key of a place in a chain: chain, then position.
fn place_key(chain: &ChainId, position: u64) -> Vec<u8> {
    let mut key = chain_key(chain);
    key.extend_from_slice(&position.to_be_bytes());
    key
}

/// The set of a checkpoint (2a «Набор точки»): the set of the one before and
/// every entry up to `frontier`, by chain and position. A chain left out of
/// `frontier` keeps the positions the set before had.
pub fn checkpoint_set(
    prev_set: &[EntryRef],
    frontier: &[EntryRef],
    entries: &dyn EntryLookup,
) -> Vec<EntryRef> {
    let mut places = Keys::default();
    let mut set: Vec<EntryRef> = Vec::new();
    for r in prev_set {
        places.insert(place_key(&r.chain, r.position), set.len());
        set.push(*r);
    }
    for head in frontier {
        // Back from the head by hash, to the first entry or one already in.
        let mut at = *head;
        while at.position > 0 {
            let key = place_key(&at.chain, at.position);
            if places.get(&key).is_some() {
                break;
            }
            let Some(found) = entries.by_hash(&at.entry_hash) else {
                break;
            };
            if found.chain != at.chain || found.position != at.position {
                break;
            }
            places.insert(key, set.len());
            set.push(at);
            at = EntryRef {
                chain: at.chain,
                position: at.position - 1,
                entry_hash: found.prev_entry_hash,
            };
        }
    }
    places.values().iter().map(|&i| set[i]).collect()
}

/// The checkpoint `section`, carried by `entry` under `manifest`, over `set`
/// (2a «Контрольная точка», «Что проверяет сервер» 10). The state is computed
/// here from the set and compared with the signed length and hash.
pub fn check_checkpoint(
    entry: &LogEntry,
    section: &CheckpointSection,
    prev: Option<&CheckpointSection>,
    manifest: &ManifestSection,
    set: &[EntryRef],
    entries: &dyn EntryLookup,
) -> Result<(), ErrorCode> {
    section.check()?;
    // A decision of the plan: the prefix replacement waits for 4Б.
    if section.replaces_prefix != REPLACES_PREFIX_NONE {
        return Err(ErrorCode::LogKindNotAccepted);
    }
    match manifest.device(&entry.chain.device_id) {
        Some((member, slot))
            if member.role() == Role::Owner
                && slot.chain_segment == entry.chain.chain_segment
                && slot.device_certificate_hash == entry.device_certificate_hash => {}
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
            before.checkpoint_seq.checked_add(1) == Some(section.checkpoint_seq)
                && entry.checkpoint_ref == Some(section.prev_checkpoint_hash)
        }
    };
    if !follows {
        return Err(ErrorCode::CheckpointMismatch);
    }
    if section.state_len > CHECKPOINT_STATE_MAX_BYTES {
        return Err(ErrorCode::CheckpointStateTooLarge);
    }
    check_frontier(entry, section, prev, manifest, entries)?;
    // Causal closure: what an entry of the set names is in the set.
    let mut in_set = Keys::default();
    for r in set {
        in_set.insert(r.entry_hash.to_vec(), 0);
    }
    let has = |hash: &[u8; 32]| in_set.get(hash).is_some();
    let mut resolved = Vec::with_capacity(set.len());
    for r in set {
        let named = entries
            .by_hash(&r.entry_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        // A name that is no entry is a genesis value (`manifest_genesis`).
        let outside = |hash: &[u8; 32]| entries.by_hash(hash).is_some() && !has(hash);
        if outside(&named.manifest_hash)
            || named.checkpoint_ref.as_ref().is_some_and(outside)
            || named.seen_heads.iter().any(|head| !has(&head.entry_hash))
        {
            return Err(ErrorCode::CheckpointNotClosed);
        }
        resolved.push((*r, named));
    }
    let state = compute_state(&resolved).encode()?;
    if state.len() as u64 != section.state_len || kdf::sha256(&state) != section.state_sha256 {
        return Err(ErrorCode::CheckpointMismatch);
    }
    Ok(())
}

/// `frontier`: one head per open and closed segment of the manifest, a
/// closed one not past its closure, the signer's own chain at the entry
/// before, no chain behind the checkpoint before, every head known.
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
    if section.frontier.len() != expected.len()
        || section
            .frontier
            .iter()
            .any(|head| expected.get(&chain_key(&head.chain)).is_none())
    {
        return Err(ErrorCode::CheckpointMismatch);
    }
    for head in &section.frontier {
        if manifest
            .closure(&head.chain)
            .is_some_and(|closed| head.position > closed.position)
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
        if head.chain == entry.chain
            && (head.position.checked_add(1) != Some(entry.position)
                || head.entry_hash != entry.prev_entry_hash)
        {
            return Err(ErrorCode::CheckpointMismatch);
        }
    }
    if expected.get(&chain_key(&entry.chain)).is_none() {
        return Err(ErrorCode::CheckpointMismatch);
    }
    if let Some(before) = prev {
        for old in &before.frontier {
            if section
                .frontier
                .iter()
                .any(|head| head.chain == old.chain && head.position < old.position)
            {
                return Err(ErrorCode::CheckpointRegressed);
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
    }
    Ok(())
}

#[cfg(test)]
mod tests;
