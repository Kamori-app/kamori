//! The check of a checkpoint as the documents say it, over the whole set each
//! time: what [`Covered`](super::super::covered::Covered) must answer.

use super::*;
use crate::v2::kdf;

/// A head at a closure covers the self-closing manifest entry right after it
/// too, when that is of the checkpoint's line (2a «Набор точки»): it joins the
/// set, so that the entries naming that manifest are causally closed.
fn add_self_closing(
    set: &mut Vec<EntryRef>,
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
            let key = place_key(&r.chain, r.position);
            if set.contains(&r) || !manifests.in_line(&r.entry_hash) {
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

/// Every manifest, checkpoint and seen head an entry of the set names is in
/// the set (`checkpoint_not_closed`), else not known at all
/// (`log_reference_unknown`). Only the manifest of `seq 1` names a genesis
/// value instead of an entry. A reference to an entry past a closure is not
/// required (2a «Контрольная точка»); the manifest that closed its segment
/// there is such an entry only when it is not of the checkpoint's line.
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
    let past_closure = |e: &LogEntry, hash: &[u8; 32]| {
        manifests.closures(&e.chain).iter().any(|c| {
            c.position < e.position
                && !(self_closing(e, c, entries, manifests) && manifests.in_line(hash))
        })
    };
    let refers = |hash: &[u8; 32]| match in_set.get(hash) {
        Some(_) => Ok(()),
        None if entries.by_hash(hash).is_some_and(|e| past_closure(e, hash)) => Ok(()),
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

/// The set and the state of a checkpoint with `frontier` after one with the set
/// `prev_set`. `closed`: the anchors of the closures the manifests of its line
/// carried; one of a chain the frontier does not name was let go.
pub(crate) fn next_state(
    prev_set: &[EntryRef],
    frontier: &[EntryRef],
    closed: &[EntryRef],
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
    base: Option<&BaseView<'_>>,
) -> Result<(Vec<EntryRef>, Vec<u8>), ErrorCode> {
    let mut heads = frontier.to_vec();
    let named = |c: &&EntryRef| frontier.iter().any(|head| head.chain == c.chain);
    heads.extend(closed.iter().filter(|c| !named(c)));
    let mut set = checkpoint_set(prev_set, &heads, entries)?;
    // The checkpoint names the last manifest of its set (2a «Состав точки»).
    if let Some(last) = manifests.last_of_set() {
        let mut held = set.iter().filter_map(|r| entries.by_hash(&r.entry_hash));
        if held.any(|e| matches!(&e.section, Section::Manifest(m) if m.manifest_seq > last)) {
            return Err(ErrorCode::ManifestStale);
        }
    }
    add_self_closing(&mut set, &heads, manifests, entries)?;
    let named: Vec<&LogEntry> = set
        .iter()
        .map(|r| entries.by_hash(&r.entry_hash))
        .collect::<Option<_>>()
        .ok_or(ErrorCode::LogReferenceUnknown)?;
    check_causal_closure(&set, &named, manifests, entries)?;
    let state = checkpoint_state(&set, manifests, entries, base)?;
    Ok((set, state))
}

/// The set the checkpoint `section` gives after one with the set `prev_set`.
pub(crate) fn next_set(
    prev_set: &[EntryRef],
    section: &CheckpointSection,
    closed: &[EntryRef],
    manifests: &dyn ManifestHistory,
    entries: &dyn EntryLookup,
    base: Option<&BaseView<'_>>,
) -> Result<Vec<EntryRef>, ErrorCode> {
    let frontier = &section.frontier;
    let (set, state) = next_state(prev_set, frontier, closed, manifests, entries, base)?;
    if state.len() as u64 != section.state_len || kdf::sha256(&state) != section.state_sha256 {
        return Err(ErrorCode::CheckpointMismatch);
    }
    Ok(set)
}
