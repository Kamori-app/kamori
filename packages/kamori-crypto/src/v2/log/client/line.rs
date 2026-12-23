//! What the next manifest of the cloud is checked against: what the manifests
//! and checkpoints before it and the chain of its signer name. It is read from
//! all of them, so a walk keeps it and adds what each accepted entry brings.

use std::borrow::Cow;
use std::cell::RefCell;

use super::super::entry::{ChainId, EntryRef, LogEntry};
use super::super::keys::{Keys, chain_key, index_key};
use super::super::manifest::ManifestSection;
use super::super::transition::LineIndex;
use super::closures::new_closures;

/// The highest position named of each chain.
#[derive(Clone, Default)]
pub(super) struct Highest {
    chains: Keys,
    list: Vec<(ChainId, u64)>,
}

impl Highest {
    pub(super) fn note(&mut self, chain: ChainId, position: u64) {
        let key = chain_key(&chain);
        match self.chains.get(&key) {
            Some(i) => self.list[i].1 = self.list[i].1.max(position),
            None => {
                self.chains.insert(key, self.list.len());
                self.list.push((chain, position));
            }
        }
    }

    fn note_heads(&mut self, heads: &[EntryRef]) {
        for head in heads {
            self.note(head.chain, head.position);
        }
    }

    pub(super) fn list(self) -> Vec<(ChainId, u64)> {
        self.list
    }
}

/// What a manifest is checked against (`TransitionContext`).
pub(super) struct Line<'a> {
    pub(super) history: Cow<'a, [(ChainId, u64)]>,
    pub(super) seen: Cow<'a, [(ChainId, u64)]>,
    pub(super) frontiers: Cow<'a, [&'a [EntryRef]]>,
    /// The devices the line listed; `None`: read them from the line.
    pub(super) devices: Option<&'a LineIndex>,
}

/// The last comparison of each checkpoint's state that held
/// ([`Covered::next`](super::super::covered::Covered::next)), by item: the
/// state is hashed whole, and every walk of every evaluation asks again. One
/// hash for a checkpoint, whatever a walk makes of those before it.
#[derive(Clone, Default)]
pub(super) struct Held {
    points: Keys,
    steps: Vec<[u8; 32]>,
}

impl Held {
    pub(super) fn get(&self, i: usize) -> Option<[u8; 32]> {
        self.points.get(&index_key(i)).map(|at| self.steps[at])
    }

    pub(super) fn note(&mut self, i: usize, step: [u8; 32]) {
        match self.points.get(&index_key(i)) {
            Some(at) => self.steps[at] = step,
            None => {
                self.points.insert(index_key(i), self.steps.len());
                self.steps.push(step);
            }
        }
    }
}

/// What a walk keeps from one accepted entry to the next: in the cloud what a
/// manifest is checked against, and for both profiles [`Held`].
pub(super) struct Grown<'a> {
    pub(super) held: &'a RefCell<Held>,
    history: Highest,
    frontiers: Vec<&'a [EntryRef]>,
    /// The last accepted manifest.
    last: Option<&'a ManifestSection>,
    devices: LineIndex,
    signers: Keys,
    seen: Vec<Seen>,
}

/// What the entries of a chain below position `next` saw.
struct Seen {
    next: u64,
    heads: Highest,
}

impl<'a> Grown<'a> {
    pub(super) fn new(held: &'a RefCell<Held>) -> Grown<'a> {
        Grown {
            held,
            history: Highest::default(),
            frontiers: Vec::new(),
            last: None,
            devices: LineIndex::default(),
            signers: Keys::default(),
            seen: Vec::new(),
        }
    }

    /// Adds the accepted manifest `section` at `r`.
    pub(super) fn manifest(&mut self, r: &EntryRef, section: &'a ManifestSection) {
        self.history.note(r.chain, r.position);
        let before = self.last.map_or(&[][..], |m| &m.closed_chains);
        for closed in new_closures(before, &section.closed_chains) {
            self.history.note(closed.chain, closed.position);
        }
        self.devices.note(self.last, section);
        self.last = Some(section);
    }

    /// Adds the accepted checkpoint at `r`.
    pub(super) fn point(&mut self, r: &EntryRef, frontier: &'a [EntryRef]) {
        self.history.note(r.chain, r.position);
        self.history.note_heads(frontier);
        self.frontiers.push(frontier);
    }

    /// Reads what the entries of `chain` below `position` saw, those not read
    /// yet: `at` gives the entry of a position.
    pub(super) fn read_signer(
        &mut self,
        chain: &ChainId,
        position: u64,
        at: impl Fn(u64) -> Option<&'a LogEntry>,
    ) {
        let key = chain_key(chain);
        let i = self.signers.get(&key).unwrap_or_else(|| {
            self.signers.insert(key, self.seen.len());
            self.seen.push(Seen {
                next: 1,
                heads: Highest::default(),
            });
            self.seen.len() - 1
        });
        let seen = &mut self.seen[i];
        while seen.next < position
            && let Some(entry) = at(seen.next)
        {
            seen.heads.note_heads(&entry.seen_heads);
            seen.next += 1;
        }
    }

    /// What the next manifest, in `chain`, is checked against.
    pub(super) fn line(&self, chain: &ChainId) -> Line<'_> {
        let seen = self.signers.get(&chain_key(chain)).map(|i| &self.seen[i]);
        Line {
            history: Cow::Borrowed(&self.history.list),
            seen: Cow::Borrowed(seen.map_or(&[], |s| &s.heads.list)),
            frontiers: Cow::Borrowed(&self.frontiers),
            devices: Some(&self.devices),
        }
    }
}

#[cfg(test)]
impl Line<'_> {
    /// Both say the same of every chain.
    pub(super) fn same_as(&self, other: &Line<'_>) {
        let sorted = |list: &[(ChainId, u64)]| {
            let mut list = list.to_vec();
            list.sort();
            list
        };
        assert_eq!(sorted(&self.history), sorted(&other.history));
        assert_eq!(sorted(&self.seen), sorted(&other.seen));
        assert_eq!(self.frontiers, other.frontiers);
    }
}
