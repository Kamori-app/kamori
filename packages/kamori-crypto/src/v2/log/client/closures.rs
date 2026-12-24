//! The closures of the manifests of a run, by chain. Every manifest repeats
//! those of the one before it, so a scan of them all for each entry is what
//! makes a long line of manifests slow.

use super::super::entry::{ChainId, EntryRef};
use super::super::keys::{Keys, chain_key};
use super::super::manifest::{Closed, ManifestSection};

/// The closures of a list of manifests, in the order of the list. One that a
/// manifest before it carries, of its level or below, is not repeated: it is
/// found there first, whatever level the reader stops at.
#[derive(Default)]
pub(super) struct Closures<'a> {
    /// The manifests, by hash.
    manifests: Keys,
    sections: Vec<&'a ManifestSection>,
    chains: Keys,
    by_chain: Vec<Vec<Carried<'a>>>,
}

struct Carried<'a> {
    closed: &'a Closed,
    /// The level of the manifest that carries it.
    seq: u64,
}

/// The closures of a manifest that are not `before`, in the manifest before it:
/// both lists stand in the order of the chains.
pub(super) fn new_closures<'a>(
    before: &[Closed],
    after: &'a [Closed],
) -> impl Iterator<Item = &'a Closed> {
    let mut before = before.iter().peekable();
    after.iter().filter(move |closed| {
        while before.next_if(|b| b.chain < closed.chain).is_some() {}
        before.peek() != Some(closed)
    })
}

impl<'a> Closures<'a> {
    /// Adds the closures of the manifest `section` with `hash`, unless it is
    /// here.
    pub(super) fn add(&mut self, hash: &[u8; 32], section: &'a ManifestSection) {
        if self.manifests.get(hash).is_some() {
            return;
        }
        // Most are those of the manifest it stands on.
        let before = self.manifests.get(&section.prev_manifest_hash);
        let before = before.map(|i| self.sections[i]);
        let before = before.filter(|b| b.manifest_seq <= section.manifest_seq);
        let before = before.map_or(&[][..], |b| &b.closed_chains);
        for closed in new_closures(before, &section.closed_chains) {
            let key = chain_key(&closed.chain);
            let at = self.chains.get(&key).unwrap_or_else(|| {
                self.chains.insert(key, self.by_chain.len());
                self.by_chain.push(Vec::new());
                self.by_chain.len() - 1
            });
            let seq = section.manifest_seq;
            let list = &mut self.by_chain[at];
            if !list.iter().any(|c| c.closed == closed && c.seq <= seq) {
                list.push(Carried { closed, seq });
            }
        }
        self.manifests.insert(hash.to_vec(), self.sections.len());
        self.sections.push(section);
    }

    /// Whether these are the closures of the manifests with `hashes`: all of
    /// them, and with `only` no others.
    #[cfg(test)]
    pub(super) fn are_of(&self, hashes: &[[u8; 32]], only: bool) -> bool {
        let here = |hash: &[u8; 32]| self.manifests.get(hash).is_some();
        hashes.iter().all(here) && (!only || self.sections.len() == hashes.len())
    }

    fn of(&self, chain: &ChainId) -> &[Carried<'a>] {
        let at = self.chains.get(&chain_key(chain));
        at.map_or(&[], |at| &self.by_chain[at])
    }

    /// The closures of `chain`: all, or those that manifests below level
    /// `below` carry.
    pub(super) fn at(&self, chain: &ChainId, below: Option<u64>) -> Vec<&'a Closed> {
        let of = self.of(chain).iter();
        let of = of.filter(|c| below.is_none_or(|seq| c.seq < seq));
        let found: Vec<&Closed> = of.map(|c| c.closed).collect();
        #[cfg(test)]
        self.same_as_scan(chain, below, &found);
        found
    }

    /// Whether a manifest below level `seq` closes `closed`'s chain at its
    /// place.
    pub(super) fn carried_below(&self, closed: &Closed, seq: u64) -> bool {
        self.at(&closed.chain, Some(seq))
            .iter()
            .any(|c| c.position == closed.position && c.entry_hash == closed.entry_hash)
    }

    /// Whether `r` lies past a closure.
    pub(super) fn cuts(&self, r: &EntryRef) -> bool {
        let of = self.of(&r.chain);
        let cut = of.iter().any(|c| c.closed.position < r.position);
        #[cfg(test)]
        {
            let mut read = self.sections.iter().flat_map(|m| &m.closed_chains);
            let scan = read.any(|c| c.chain == r.chain && c.position < r.position);
            assert_eq!(cut, scan);
        }
        cut
    }

    /// Every closure, or those that manifests below level `below` carry.
    pub(super) fn each(&self, below: Option<u64>) -> impl Iterator<Item = &'a Closed> {
        let all = self.by_chain.iter().flatten();
        let all = all.filter(move |c| below.is_none_or(|seq| c.seq < seq));
        all.map(|c| c.closed)
    }

    /// What a scan of the manifests finds, each closure once, is what is
    /// `found`: the same ones, first found in the same order.
    #[cfg(test)]
    fn same_as_scan(&self, chain: &ChainId, below: Option<u64>, found: &[&'a Closed]) {
        let once = |list: &mut dyn Iterator<Item = &'a Closed>| {
            let mut once: Vec<&Closed> = Vec::new();
            for c in list {
                if !once.contains(&c) {
                    once.push(c);
                }
            }
            once
        };
        let read = self.sections.iter().copied();
        let read = read.filter(|m| below.is_none_or(|seq| m.manifest_seq < seq));
        let read = read.flat_map(|m| &m.closed_chains);
        let scan = once(&mut read.filter(|c| c.chain == *chain));
        assert_eq!(once(&mut found.iter().copied()), scan);
    }
}
