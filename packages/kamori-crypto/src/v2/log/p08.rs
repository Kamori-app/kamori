//! A lost reply (2a «Повтор после потерянного ответа (P08)»): what the head
//! of the own chain, read from the primary, says about the attempts kept for
//! one operation.

use super::entry::{EntryRef, LogEntry};

/// One attempt kept for an operation, before it was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub body: Vec<u8>,
    pub entry_hash: [u8; 32],
    pub prev_entry_hash: [u8; 32],
    pub position: u64,
}

/// What the head says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LostReply {
    /// The head is this attempt: the server took it.
    Accepted { attempt: usize },
    /// The head is the entry before: none was taken.
    NotAccepted,
    /// Anything else: a fork or a server fault (2a «Развилка»).
    IntegrityError,
}

/// Steps 2–4: the attempts of one operation agree on their place, and the
/// head (`None`: the chain is empty) is one of them, the entry before them,
/// or neither.
pub fn resolve_lost_reply(head: Option<&EntryRef>, attempts: &[Attempt]) -> LostReply {
    let Some(first) = attempts.first() else {
        return LostReply::IntegrityError;
    };
    if attempts
        .iter()
        .any(|a| a.position != first.position || a.prev_entry_hash != first.prev_entry_hash)
    {
        return LostReply::IntegrityError;
    }
    match head {
        None if first.position == 1 => LostReply::NotAccepted,
        None => LostReply::IntegrityError,
        Some(h) if h.position == first.position => attempts
            .iter()
            .position(|a| a.entry_hash == h.entry_hash)
            .map_or(LostReply::IntegrityError, |attempt| LostReply::Accepted {
                attempt,
            }),
        Some(h)
            if h.position.checked_add(1) == Some(first.position)
                && h.entry_hash == first.prev_entry_hash =>
        {
            LostReply::NotAccepted
        }
        Some(_) => LostReply::IntegrityError,
    }
}

/// Step 3: the same bytes again when the manifest, the epoch and the
/// checkpoint are those of the attempt; otherwise a new attempt.
pub fn needs_repack(
    attempt: &LogEntry,
    manifest_hash: &[u8; 32],
    key_epoch: u32,
    checkpoint_ref: Option<&[u8; 32]>,
) -> bool {
    attempt.manifest_hash != *manifest_hash
        || attempt.key_epoch != key_epoch
        || attempt.checkpoint_ref.as_ref() != checkpoint_ref
}

/// A batch: steps 2–4 for its first entry above the head (or its last, when
/// none is); the entries after it are repacked behind it.
pub fn resolve_lost_batch(head: Option<&EntryRef>, batch: &[Vec<Attempt>]) -> (usize, LostReply) {
    let at = head.map_or(0, |h| h.position);
    let index = batch
        .iter()
        .position(|attempts| attempts.first().is_some_and(|a| a.position > at))
        .unwrap_or(batch.len().saturating_sub(1));
    match batch.get(index) {
        Some(attempts) => (index, resolve_lost_reply(head, attempts)),
        None => (0, LostReply::IntegrityError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::log::entry::ChainId;
    use uuid::Uuid;

    fn chain() -> ChainId {
        ChainId {
            device_id: Uuid::from_u128(1),
            chain_segment: 1,
        }
    }

    fn attempt(hash: u8, prev: u8, position: u64) -> Attempt {
        Attempt {
            body: vec![hash],
            entry_hash: [hash; 32],
            prev_entry_hash: [prev; 32],
            position,
        }
    }

    fn head(hash: u8, position: u64) -> EntryRef {
        EntryRef {
            chain: chain(),
            position,
            entry_hash: [hash; 32],
        }
    }

    #[test]
    fn the_head_names_the_attempt_taken() {
        let attempts = [attempt(5, 4, 3), attempt(6, 4, 3)];
        assert_eq!(
            resolve_lost_reply(Some(&head(6, 3)), &attempts),
            LostReply::Accepted { attempt: 1 }
        );
        assert_eq!(
            resolve_lost_reply(Some(&head(4, 2)), &attempts),
            LostReply::NotAccepted
        );
        assert_eq!(
            resolve_lost_reply(Some(&head(9, 3)), &attempts),
            LostReply::IntegrityError
        );
        assert_eq!(
            resolve_lost_reply(Some(&head(9, 2)), &attempts),
            LostReply::IntegrityError
        );
    }

    #[test]
    fn attempts_that_disagree_are_an_integrity_error() {
        let attempts = [attempt(5, 4, 3), attempt(6, 7, 3)];
        assert_eq!(
            resolve_lost_reply(Some(&head(4, 2)), &attempts),
            LostReply::IntegrityError
        );
        assert_eq!(resolve_lost_reply(None, &[]), LostReply::IntegrityError);
    }

    #[test]
    fn an_empty_chain_took_nothing() {
        assert_eq!(
            resolve_lost_reply(None, &[attempt(5, 0, 1)]),
            LostReply::NotAccepted
        );
        assert_eq!(
            resolve_lost_reply(None, &[attempt(5, 4, 2)]),
            LostReply::IntegrityError
        );
    }

    #[test]
    fn a_batch_resolves_at_its_first_entry_above_the_head() {
        let batch = vec![
            vec![attempt(5, 4, 3)],
            vec![attempt(6, 5, 4)],
            vec![attempt(7, 6, 5)],
        ];
        assert_eq!(
            resolve_lost_batch(Some(&head(5, 3)), &batch),
            (1, LostReply::NotAccepted)
        );
        assert_eq!(
            resolve_lost_batch(Some(&head(7, 5)), &batch),
            (2, LostReply::Accepted { attempt: 0 })
        );
        assert_eq!(
            resolve_lost_batch(Some(&head(4, 2)), &batch),
            (0, LostReply::NotAccepted)
        );
    }
}
