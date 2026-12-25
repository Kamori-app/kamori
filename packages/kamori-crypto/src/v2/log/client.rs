//! The client's view of one space in one generation (document 2a «Роли и
//! закрытие», «Порядок и причинная история», «Обнаружение сокрытия»).
//!
//! The view is a function of the set of entries it was given: every call that
//! adds something runs the whole generation again, so the order of arrival
//! does not change what is applied. In the cloud two things depend on the
//! moment: what stops the whole space (a control entry this version cannot
//! read, `integrity-withheld`, an integrity error), from which on nothing new
//! is applied, and a closure whose anchor is not here, which leaves what was
//! applied before it acted. [`SpaceView::ingest_batch`] tells what a batch
//! may change in that. In the cloud, too, nothing but the trusted genesis is
//! applied before the last manifest of the earlier session's pins is accepted.

use std::cell::{LazyCell, RefCell};

use uuid::Uuid;

use super::base::GenerationBase;
use super::bounds::{FRONTIER_MAX, PINS_ACKNOWLEDGED_MAX, PINS_MANIFEST_MAX};
use super::checkpoint::CheckpointSection;
use super::covered::{Addition, Covered};
use super::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use super::keys::{Keys, chain_key, op_key, place_key, uuid_key};
use super::manifest::{self, Closed, DeviceSlot, ManifestSection, Role};
pub use super::pins::{Finality, GenesisSource, Pins};
use super::rebase;
use super::rights::{self, ManifestHistory};
use super::state::{BaseBranches, Over, Resolver, StreamOrder, order_resolved};
use super::transition::{self, CertificateLookup, EntryLookup, Profile, TransitionContext};
use crate::v2::error::ErrorCode;
use crate::v2::sig;

mod closures;
mod draft;
mod epochs;
mod grant;
mod line;
mod next;
mod stop;
use closures::{Closures, new_closures};
pub use epochs::VerifiedEpoch;
use line::{Grown, Held, Highest, Line};
pub use next::NextEntry;
pub use stop::{SpaceStop, StopAction, StopCause};

/// What became of one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryOutcome {
    Applied,
    Rejected(ErrorCode),
    Waiting,
    BlockedCausalHistory,
    ReturnedToQueue,
    /// Only in the own store: an invalid manifest, a checkpoint that does
    /// not match.
    Discarded,
}

/// The state of the whole space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceHealth {
    Ok,
    IntegrityError(ErrorCode),
    Withheld,
    StoppedUntilUpdate,
    Syncing,
    /// No pins: no trusted genesis, nothing applies (2b «Доверие к составу
    /// `seq 1`»).
    GenesisUntrusted,
}

/// The device reading the space: its own chains and its account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnIdentity {
    pub device_id: Uuid,
    pub account_identity_hash: [u8; 32],
}

/// A manifest of seq 1 of this generation other than the trusted one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondGenesis {
    pub manifest_hash: [u8; 32],
    /// Its only member is the own account: the device warns.
    pub own_account: bool,
}

/// The own store's alarm (2b «Пересчёт против закреплений»): a pinned
/// candidate is no candidate any more.
pub const ALARM_CANDIDATE_LOST: u8 = 1;
/// A closure of a pinned candidate is gone from the accumulated ones.
pub const ALARM_CLOSURE_LOST: u8 = 2;
/// A manifest past a pinned closure, neither pinned nor acknowledged (C-2).
pub const ALARM_LATE_MANIFEST: u8 = 4;

/// The own store's alarm: which conditions hold, and whether «continue» is
/// offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alarm {
    pub conditions: u8,
    pub can_continue: bool,
}

/// Whether the device may write to the space. When several gates hold,
/// `write_gate` names the first of: `GenesisUntrusted`, `ManifestPending`,
/// `SpaceStopped`, `Alarm`, `OwnSegmentClosed`, `PinsFull` (a revoked device
/// writes not even a generation close). The own store's other stops (an
/// integrity error, an update needed) the engine reads from `health()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteGate {
    Open,
    /// No pins: no trusted genesis (2b «Доверие к составу `seq 1`»).
    GenesisUntrusted,
    /// The cloud: the device knows of a manifest the rules do not accept yet,
    /// or the last pinned one is not among those they accept. It may be a
    /// revocation, so the device signs and sends nothing, not even a manifest
    /// (an honest server takes none but on top of the current one), before
    /// the server's head too (2a «Запись при остановке»).
    ManifestPending,
    /// The cloud: withheld, an integrity error or an unknown control kind.
    /// The device writes nothing but a manifest that adds no rights, on top
    /// of the last manifest and with the last checkpoint the rules accept
    /// (2a «Запись при остановке»).
    SpaceStopped,
    /// The own store's alarm: nothing but the files `missing_pinned` names
    /// goes back to the store (2b «Пересчёт против закреплений»).
    Alarm,
    /// The own device's open segment is closed by a candidate of the set:
    /// its unsent entries stay unsent (2b «Запоздавший отзыв», rule 2).
    OwnSegmentClosed,
    /// The own store: a candidate of the set has no place in the pins (the
    /// limit of candidates, `PINS_MANIFEST_MAX`), or the pins no longer fit
    /// their bytes (`pins_frozen`): the device writes nothing but the final
    /// checkpoint, the generation close, the seal and the genesis of
    /// `g + 1`. The way out is the next generation. The limit bounds the
    /// pins, never a verdict: a candidate without a place is applied like
    /// any other (2b «Закрепления», решение владельца 2026-12-21). The cloud's
    /// pins hold no more than one manifest names, so they always fit.
    PinsFull,
}

/// What changed for the engine since the last `take_changes`: the state then
/// against the state now. What came and went in between is not told, so it
/// does not matter in how many calls the entries came. Any other change of an
/// outcome (an entry that is new, applies now, or waits after it was blocked)
/// is in no list: the engine asks for the outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Applied then; now neither applied nor blocked.
    pub rolled_back: Vec<EntryRef>,
    /// `BlockedCausalHistory` now and not then. One that was applied is to be
    /// undone like one rolled back.
    pub blocked: Vec<EntryRef>,
    /// Streams whose order then is not the start of their order now.
    pub reordered_streams: Vec<Uuid>,
    /// The own store's pinned preliminary close is taken away by the whole
    /// read, or replaced by another: the close the device went to `g + 1`
    /// by no longer holds (2b «Печать цепочки»). The generation may be open
    /// again, or closed by another close `X'`: the engine reads
    /// `pins().generation_close` to know which, and sends what it wrote to
    /// the lifted `g + 1` again with the same `op_id` where that says.
    pub generation_reopened: bool,
}

/// Signatures kept for one entry while its certificate is unknown.
pub(crate) const MAX_SIGNATURES: usize = 4;

/// The evaluations one [`SpaceView::ingest_batch`] may spend, beside the first,
/// on finding the states inside its batch that count.
const BATCH_PROBES_MAX: usize = 32;

/// How often one evaluation may read the entries to come to rest
/// ([`SpaceView::evaluate`]).
const REREADS_MAX: usize = 4;

#[derive(Clone, PartialEq, Eq)]
enum Status {
    /// Its certificate is not known yet.
    Unverified,
    Invalid(ErrorCode),
    Verified,
}

struct Item {
    body: Vec<u8>,
    /// Every signature given for it while none was checked.
    signatures: Vec<Vec<u8>>,
    /// Some signature was pushed out: if the rest fail, the entry waits for
    /// another copy rather than being refused.
    overflowed: bool,
    entry_ref: EntryRef,
    entry: LogEntry,
    status: Status,
    /// How many entries were verified before it was.
    verified_at: usize,
}

impl Item {
    /// The entry of `body` as it was given, not checked yet. Of a signature that
    /// is too long only so much is kept that it still is.
    fn given(body: &[u8], signature: &[u8], entry: LogEntry, hash: [u8; 32]) -> Item {
        let most = signature.len().min(sig::SIGNATURE_HYBRID_LEN + 1);
        Item {
            body: body.to_vec(),
            signatures: vec![signature[..most].to_vec()],
            overflowed: false,
            entry_ref: entry.entry_ref(hash),
            entry,
            status: Status::Unverified,
            verified_at: 0,
        }
    }
}

/// The view of the entries during one run: verified entries by hash and by
/// place, and the manifests accepted so far.
struct Run<'a> {
    items: &'a [Item],
    by_hash: &'a Keys,
    places: &'a Keys,
    /// Verified entries with no place: their manifests are not all here, or
    /// they stand on another genesis. They take no place, but a signed
    /// equivocation still proves a fork whatever manifest it names.
    proof_only: &'a Keys,
    manifests: &'a [usize],
    manifest_index: &'a Keys,
    /// The closures that hold in the run: those of the manifests given from
    /// its start, then those of `manifests`.
    closures: &'a Closures<'a>,
    /// Those of `manifests` alone.
    accepted: &'a Closures<'a>,
    /// When the space is stopped: the only entries that may apply.
    allowed: Option<&'a Keys>,
    /// The entries the pins confirm, by hash: the pinned heads (the earlier
    /// session's and the last good state of this one) and their ancestors.
    confirmed: &'a Keys,
    /// The checkpoints accepted so far, in order, and the set of the last.
    points: &'a [usize],
    covered: &'a Covered,
    /// The own store's main branch of manifests, by level; empty in the cloud.
    main: &'a [usize],
    /// The outcomes decided so far in this run.
    decided: &'a [EntryOutcome],
    /// The own store's checkpoints a whole settle left waiting: they hold
    /// back no sibling (2a «Развилка контрольных точек»).
    stuck: &'a Keys,
    /// The own store's checkpoints that go first at their level: those under
    /// the generation close of the run (2a «generation-close»).
    prefer: &'a Keys,
    close: CloseRule,
}

/// Which generation close a run may apply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseRule {
    /// The cloud: the one the server took.
    Served,
    /// The own store: this one, with the checkpoints under it going first.
    Only(usize),
    /// The same, with no other checkpoint used at their levels at all.
    Holds(usize),
    /// The own store: none.
    Unsealed,
}

impl Run<'_> {
    /// The rights of `entry` (rule 3 included). A closure whose anchor has
    /// not come yet holds back only what is past the confirmed head: what
    /// the pins confirm stays applied (2a, rule 3 and «withheld»).
    fn rights(&self, entry: &LogEntry, hash: &[u8; 32]) -> Result<(), ErrorCode> {
        if self.confirmed.get(hash).is_some() {
            let view = Confirmed {
                run: self,
                position: entry.position,
            };
            rights::check_entry_rights(entry, &view, self)
        } else {
            let view = Main {
                run: self,
                line: self.main,
            };
            rights::check_entry_rights(entry, &view, self)
        }
    }

    /// The manifest an entry names, as the rules read it: in the own store a
    /// manifest of another branch counts as the main one of its seq, or the
    /// last main one below it (2a «Развилка составов»).
    fn named(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        let m = self.manifest(manifest_hash)?;
        if self.main.is_empty() {
            return Some(m);
        }
        self.main
            .iter()
            .rev()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .find(|x| x.manifest_seq <= m.manifest_seq)
    }

    /// A manifest of the run below level `seq` closes at `closed`.
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.closures.carried_below(closed, seq)
    }

    /// The manifest the manifest `entry` stands on, accepted or not, a newer
    /// writer's too.
    fn stands_on(&self, entry: &LogEntry) -> Option<&ManifestSection> {
        let named = self.by_hash.get(&entry.manifest_hash)?;
        match &self.items[named].entry.section {
            Section::Manifest(m) => Some(m),
            _ => None,
        }
    }

    /// The level of the manifest `entry` (none for another kind): one above the
    /// manifest it names, or while that is not here what it says itself.
    fn level(&self, entry: &LogEntry) -> Option<u64> {
        let Section::Manifest(own) = &entry.section else {
            return None;
        };
        let before = self.stands_on(entry);
        Some(before.map_or(own.manifest_seq, |m| m.manifest_seq.saturating_add(1)))
    }

    /// Whether in the cloud a closure cuts `entry` from its place (rule 3): any
    /// closure under it; for a manifest only one that a manifest of a lower
    /// level carries, and it takes its own signer out past that. The closures
    /// of its own level do not cut it: of two manifests of one level neither
    /// may hide the other.
    fn cut(&self, entry: &LogEntry) -> bool {
        let closures = match self.level(entry) {
            Some(level) => self.closures_below(&entry.chain, level),
            None => self.closures(&entry.chain),
        };
        closures.iter().any(|c| {
            c.position < entry.position
                && !rights::pure_self_closure(entry, c, self.stands_on(entry))
        })
    }

    /// The closures of the manifests of a run below level `seq`.
    fn closures_below(&self, chain: &ChainId, seq: u64) -> Vec<&Closed> {
        self.closures.at(chain, Some(seq))
    }

    /// The manifest `hash` and those under it, by level.
    fn branch(&self, hash: &[u8; 32]) -> Vec<usize> {
        let mut branch: Vec<usize> = Vec::new();
        let mut at = *hash;
        while branch.len() < self.manifests.len()
            && let Some(m) = self.manifest_index.get(&at)
        {
            branch.push(m);
            match manifest_section(&self.items[m].entry) {
                Some(section) => at = section.prev_manifest_hash,
                None => break,
            }
        }
        branch.reverse();
        branch
    }

    /// Whether the entry `hash` is one of `line`.
    fn stands_in(&self, line: &[usize], hash: &[u8; 32]) -> bool {
        line.iter()
            .any(|&i| self.items[i].entry_ref.entry_hash == *hash)
    }
}

/// The manifests of a run as entries name them (`Run::named`).
struct Main<'r, 'a> {
    run: &'r Run<'a>,
    /// For a checkpoint, the branch of the manifest it names, by level up to
    /// that one: what its signer knew, whichever branch ends up the main one.
    line: &'r [usize],
}

impl ManifestHistory for Main<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.run.named(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.run.closures(chain)
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.run.closed_below(closed, seq)
    }
    fn in_line(&self, hash: &[u8; 32]) -> bool {
        self.run.stands_in(self.line, hash)
    }
}

/// The manifests of a run for one of level `seq`, whatever it says of its
/// level: only the closures of the levels below count for it (rule 3).
struct OfLevel<'r, 'a> {
    run: &'r Run<'a>,
    seq: u64,
}

impl ManifestHistory for OfLevel<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.run.named(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.run.closures_below(chain, self.seq)
    }
    fn closed_below(&self, closed: &Closed, _: u64) -> bool {
        self.run.closed_below(closed, self.seq)
    }
}

/// The manifests of a run for a manifest of level `seq` at `position` in the
/// own store: only the closures of the levels below count for its signer,
/// and of them only those that reach its place. A closure above it, whose
/// anchor may never come, does not hold a manifest back: its closures are
/// acts of security (2a «Развилка составов», «Кто меняет состав»).
struct Below<'r, 'a> {
    run: &'r Run<'a>,
    seq: u64,
    position: u64,
}

impl ManifestHistory for Below<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.run.manifest(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.run
            .closures_below(chain, self.seq)
            .into_iter()
            .filter(|c| c.position <= self.position)
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        closed.position <= self.position && self.run.closed_below(closed, seq.min(self.seq))
    }
}

/// One branch of the own store's manifests up to one of them, for a
/// checkpoint that names it, as the branch itself reads it: its own
/// manifests and closures and nothing else, so whichever branch ends up the
/// main one, and whatever comes later, the checkpoint stays what it is to
/// the branch (2a «Развилка составов»: the candidates and their closures do
/// not depend on the winner).
struct Branch<'r, 'a> {
    run: &'r Run<'a>,
    /// The branch, by level, up to the manifest the checkpoint names.
    manifests: &'r [usize],
}

impl ManifestHistory for Branch<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        let items = self.run.items;
        if let Some(&i) = self
            .manifests
            .iter()
            .find(|&&i| items[i].entry_ref.entry_hash == *manifest_hash)
        {
            return manifest_section(&items[i].entry);
        }
        // A manifest of another branch counts as this branch's one of its
        // seq, or the last one below it.
        let other = self
            .run
            .by_hash
            .get(manifest_hash)
            .and_then(|i| manifest_section(&items[i].entry))?;
        self.manifests
            .iter()
            .rev()
            .filter_map(|&i| manifest_section(&items[i].entry))
            .find(|m| m.manifest_seq <= other.manifest_seq)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.manifests
            .iter()
            .filter_map(|&i| manifest_section(&self.run.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.manifests
            .iter()
            .filter_map(|&i| manifest_section(&self.run.items[i].entry))
            .any(|m| rights::carries_below(m, closed, seq))
    }
    fn in_line(&self, hash: &[u8; 32]) -> bool {
        self.run.stands_in(self.manifests, hash)
    }
}

/// The manifests of the cloud's line up to level `seq`, for a checkpoint that
/// names the one of that level.
struct UpTo<'r, 'a> {
    run: &'r Run<'a>,
    seq: u64,
}

impl ManifestHistory for UpTo<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        let m = self.run.manifest(manifest_hash)?;
        (m.manifest_seq <= self.seq).then_some(m)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        let accepted = self.run.accepted;
        let found = accepted.at(chain, Some(self.seq.saturating_add(1)));
        #[cfg(test)]
        {
            let read = self.run.manifests.iter();
            let read = read.filter_map(|&i| manifest_section(&self.run.items[i].entry));
            let read = read.filter(|m| m.manifest_seq <= self.seq);
            let mut read = read.flat_map(|m| &m.closed_chains);
            assert!(read.all(|c| c.chain != *chain || found.contains(&c)));
        }
        found
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        let seq = seq.min(self.seq.saturating_add(1));
        self.run.accepted.carried_below(closed, seq)
    }
    fn last_of_set(&self) -> Option<u64> {
        Some(self.seq)
    }
}

/// Whether the entry the closure `closed` names is here, at its place. One of
/// another place tells nothing of the chain it closes (2a, rule 3).
fn anchored(items: &[Item], by_hash: &Keys, closed: &Closed) -> bool {
    by_hash
        .get(&closed.entry_hash)
        .is_some_and(|i| items[i].entry_ref == closed.anchor())
}

/// The manifests of a run, without the closures whose anchor is unknown and
/// stands past `position`.
struct Confirmed<'r, 'a> {
    run: &'r Run<'a>,
    position: u64,
}

impl ManifestHistory for Confirmed<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.run.named(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.run
            .closures(chain)
            .into_iter()
            .filter(|c| {
                c.position <= self.position || anchored(self.run.items, self.run.by_hash, c)
            })
            .collect()
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        self.run.closed_below(closed, seq)
    }
}

impl EntryLookup for Run<'_> {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.places
            .get(&place_key(chain, position))
            .map(|i| &self.items[i].entry)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.by_hash.get(hash).map(|i| &self.items[i].entry)
    }
}

/// The manifest of `entry`; a newer writer's manifest is none: it stops
/// the space as an unknown control kind (2b M-4).
fn manifest_section(entry: &LogEntry) -> Option<&ManifestSection> {
    match &entry.section {
        Section::Manifest(m) if !entry.needs_newer_version() => Some(m),
        _ => None,
    }
}

/// A newer writer's manifest (2b M-4): a node of the lineage of manifests,
/// never a manifest the rules read.
fn newer_manifest(entry: &LogEntry) -> bool {
    matches!(entry.section, Section::Manifest(_)) && entry.needs_newer_version()
}

impl ManifestHistory for Run<'_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.manifest_index
            .get(manifest_hash)
            .and_then(|i| manifest_section(&self.items[i].entry))
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.closures.at(chain, None)
    }
    fn closed_below(&self, closed: &Closed, seq: u64) -> bool {
        Run::closed_below(self, closed, seq)
    }
}

/// What more copies and a check may change of an item that is not verified:
/// not the entry, which may be large.
struct Unsettled {
    at: usize,
    signatures: Vec<Vec<u8>>,
    overflowed: bool,
    status: Status,
}

/// The part of a view that taking entries may change ([`SpaceView::before`]).
struct Before {
    /// How many items there were; what came after them goes.
    items: usize,
    /// Of the items, evidence and next geneses not verified.
    unsettled: [Vec<Unsettled>; 3],
    certificates: Kept,
    outcomes: Vec<EntryOutcome>,
    taken: Vec<bool>,
    admitted: Vec<bool>,
    last_good: Option<Pins>,
    health: SpaceHealth,
    manifest_pending: bool,
    frozen: Option<Keys>,
    unread: bool,
    manifests: Vec<usize>,
    level_candidates: Vec<usize>,
    orders: Vec<(Uuid, Vec<[u8; 32]>)>,
    pins_full: bool,
    sealed: Option<usize>,
    close_lifted: bool,
    open_closures: Keys,
    runs: Vec<CloudRun>,
}

/// The client's view of one space in one generation.
pub struct SpaceView {
    profile: Profile,
    space_id: Uuid,
    log_generation: u32,
    anchor: [u8; 32],
    /// The base of a generation after the first.
    base: Option<GenerationBase>,
    /// The branches of the base: their op ids are taken (2b «Перенос
    /// потока»).
    base_branches: Option<BaseBranches>,
    own_device: Option<Uuid>,
    own_account: Option<[u8; 32]>,
    /// The pins of the earlier session; without them nothing applies.
    pins: Option<Pins>,
    items: Vec<Item>,
    by_body: Keys,
    /// Entries that prove a fork, given beside a manifest; never applied.
    evidence: Vec<Item>,
    /// Geneses of generation `g + 1` given to this view of `g`; never
    /// entries of this generation.
    next_geneses: Vec<Item>,
    /// The certificates of the devices the manifests name and of the entries
    /// verified, as given.
    certificates: Kept,
    signatures: Signatures,
    reached_head: bool,
    outcomes: Vec<EntryOutcome>,
    /// The entries that act, one without a place in its stream too: what stays
    /// when the space stops ([`Pass::taken`]). While `unread`, those that would.
    taken: Vec<bool>,
    /// Which entries the rules admit, before a stop or an unread pinned
    /// manifest holds them back: what the pins record, whatever the order of
    /// arrival.
    admitted: Vec<bool>,
    /// The pins of the last sound state: what was applied then.
    last_good: Option<Pins>,
    /// The cloud: the pins this session leaves, once a whole read moved them.
    kept: Option<Pins>,
    health: SpaceHealth,
    /// The cloud: [`WriteGate::ManifestPending`] holds, by what the rules say
    /// and not by what a stop lets through.
    manifest_pending: bool,
    /// The hashes `taken` when the space stopped; nothing else is applied
    /// while it stays stopped.
    frozen: Option<Keys>,
    /// The cloud: in the last sound state, or before any, the last manifest of
    /// the earlier session's pins was not accepted yet, and nothing but the
    /// genesis acted.
    unread: bool,
    manifests: Vec<usize>,
    /// The own store's candidates of every level, before any generation
    /// close: what the pins hold.
    level_candidates: Vec<usize>,
    /// The placed order of each stream, for `reordered_streams`.
    orders: Vec<(Uuid, Vec<[u8; 32]>)>,
    /// `outcomes` and `orders` at the last `take_changes`.
    told_outcomes: Vec<EntryOutcome>,
    told_orders: Vec<(Uuid, Vec<[u8; 32]>)>,
    /// [`Changes::generation_reopened`], not told yet.
    generation_reopened: bool,
    /// The own store's alarm of the last whole read; it stands until a
    /// whole read without it, or «continue».
    alarm: Option<Alarm>,
    /// The own store's candidates the pins may hold.
    candidate_limit: usize,
    /// Over the whole set, a candidate has no place in the pins.
    pins_full: bool,
    /// The heads the pins may hold: `FRONTIER_MAX`, less in the tests.
    head_limit: usize,
    /// The own store's close whose seals acted over the whole set (an item):
    /// the recount and a draft read the levels as that run did.
    sealed: Option<usize>,
    /// The pinned generation close is here, and the whole set applies it
    /// no more (nor waits for it).
    close_lifted: bool,
    /// The closures some run of the rules accepts while their anchor is not
    /// here, by chain, position and hash, each with the first manifest of that
    /// run that carries it: those after it inherit it.
    open_closures: Keys,
    /// The runs that came to this, while there is such a closure.
    runs: Vec<CloudRun>,
    /// The comparisons of the checkpoints' states that held. A call taken back
    /// leaves them: they say nothing of what was applied, and an item that
    /// comes to the same place later puts its own there.
    held: Held,
    /// The places in the last call of the copies that had an entry refused
    /// which waited for a signature.
    refused_at: Vec<usize>,
    /// How many times the generation was evaluated.
    #[cfg(test)]
    evaluations: usize,
    /// `BATCH_PROBES_MAX`, less in the tests.
    #[cfg(test)]
    probe_limit: usize,
    /// How many times that limit cut a search short.
    #[cfg(test)]
    limited: usize,
    /// How many times the parents of a stream's blocked entries were looked
    /// for.
    #[cfg(test)]
    parent_searches: core::cell::Cell<usize>,
}

impl SpaceView {
    /// The view of `space_id` in `log_generation` after `anchor`. `Err` for
    /// pins of another space, generation or profile, and from generation 2
    /// on without the `base` of `anchor` (`log_reference_unknown`) or with
    /// another one, in the cloud one of two manifests too
    /// (`checkpoint_mismatch`).
    pub fn new(
        profile: Profile,
        space_id: Uuid,
        log_generation: u32,
        anchor: [u8; 32],
        base: Option<GenerationBase>,
        own: Option<OwnIdentity>,
        pins: Option<Pins>,
    ) -> Result<SpaceView, ErrorCode> {
        if let Some(p) = &pins {
            p.check_for(profile, &space_id, log_generation, &anchor)?;
        }
        // A generation after the first starts from its base, the base of
        // the close its anchor names (2b «База поколения»).
        match &base {
            None if log_generation > 1 => return Err(ErrorCode::LogReferenceUnknown),
            Some(b)
                if b.anchor() != anchor
                    || b.close.space_id != space_id
                    || b.close.log_generation.checked_add(1) != Some(log_generation)
                    || profile == Profile::Cloud && !b.one_manifest() =>
            {
                return Err(ErrorCode::CheckpointMismatch);
            }
            _ => {}
        }
        let health = if pins.is_some() {
            SpaceHealth::Ok
        } else {
            SpaceHealth::GenesisUntrusted
        };
        let base_branches = base
            .as_ref()
            .map(|b| BaseBranches::new(b.anchor(), &b.state));
        Ok(SpaceView {
            profile,
            space_id,
            log_generation,
            anchor,
            base,
            base_branches,
            own_device: own.map(|o| o.device_id),
            own_account: own.map(|o| o.account_identity_hash),
            pins,
            items: Vec::new(),
            by_body: Keys::default(),
            evidence: Vec::new(),
            next_geneses: Vec::new(),
            certificates: Kept::default(),
            signatures: Signatures::default(),
            reached_head: false,
            outcomes: Vec::new(),
            taken: Vec::new(),
            admitted: Vec::new(),
            last_good: None,
            kept: None,
            health,
            // The pinned manifest is not read yet.
            manifest_pending: profile == Profile::Cloud,
            frozen: None,
            unread: profile == Profile::Cloud,
            manifests: Vec::new(),
            level_candidates: Vec::new(),
            orders: Vec::new(),
            told_outcomes: Vec::new(),
            told_orders: Vec::new(),
            generation_reopened: false,
            alarm: None,
            candidate_limit: PINS_MANIFEST_MAX,
            pins_full: false,
            head_limit: FRONTIER_MAX,
            sealed: None,
            close_lifted: false,
            open_closures: Keys::default(),
            runs: Vec::new(),
            held: Held::default(),
            refused_at: Vec::new(),
            #[cfg(test)]
            evaluations: 0,
            #[cfg(test)]
            probe_limit: BATCH_PROBES_MAX,
            #[cfg(test)]
            limited: 0,
            #[cfg(test)]
            parent_searches: core::cell::Cell::new(0),
        })
    }

    /// Takes an entry, in any order. `Err` only for bytes that are not an
    /// entry; a bad signature is the entry's outcome.
    pub fn ingest(
        &mut self,
        body: &[u8],
        signature: &[u8],
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        self.ingest_batch(&[(body, signature)], certificates)
            .into_iter()
            .collect()
    }

    /// Takes entries (body, signature), each as [`SpaceView::ingest`] does,
    /// and answers in their order. What the view tells after the call is what
    /// it would tell had they come one by one, [`Changes`] included.
    ///
    /// Only in the cloud does it matter when an entry came: a stopped space
    /// keeps what was applied at its last sound state, and a closure without
    /// its anchor what was applied before it acted. A batch with neither is
    /// one check and one evaluation. In any other the moment is looked for,
    /// with at most `BATCH_PROBES_MAX` evaluations more.
    ///
    /// A server that orders or repeats the entries for it can make that too
    /// few: with many stops or closures without anchors in one call, with many
    /// manifests after one, or with gaps filled that let closures act which
    /// were here before. New entries that nobody signed do not. From there on
    /// the view is as if the closures had come before the entries of the same
    /// call and acted all the time:
    /// - entries at or below them wait that one by one are applied, or stay
    ///   applied that one by one were cut for a while and then wait, and a copy
    ///   sent again may be applied in the place of one that waits;
    /// - a fork found only past such an entry is not found, so the space may
    ///   be sound, and take what comes, where one by one it is stopped;
    /// - a stopped space may stay at an earlier sound state, with an entry
    ///   still applied that a later one revokes.
    ///
    /// The server could have led the view there by that order alone. The
    /// health is the same again once the anchors are here, and the rest once
    /// the space is sound too.
    pub fn ingest_batch(
        &mut self,
        entries: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
    ) -> Vec<Result<(), ErrorCode>> {
        #[cfg(not(test))]
        let mut probes = BATCH_PROBES_MAX;
        #[cfg(test)]
        let mut probes = self.probe_limit;
        // The own store takes all of them once, and searches nothing.
        if entries.len() > 1 && self.profile == Profile::Cloud {
            self.signatures.found = Some(Default::default());
        }
        let answers = self.take_batch(entries, certificates, &mut probes);
        self.signatures.found = None;
        answers
    }

    /// [`SpaceView::ingest_batch`] with `probes` evaluations left to spend.
    fn take_batch(
        &mut self,
        entries: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
        probes: &mut usize,
    ) -> Vec<Result<(), ErrorCode>> {
        // The own store's state is a function of the set and the pins.
        if entries.len() < 2 || self.profile == Profile::OwnStore {
            return self.take_all(entries, certificates);
        }
        let before = self.before();
        let answers = self.take_all(entries, certificates);
        if !self.stopped() {
            let Some(at) = self.held_back(&before) else {
                return answers;
            };
            // What came before that entry, it alone, and what came after it;
            // or two halves, when it was here and something in the call
            // changed what it does.
            let body = &self.items[at].body;
            let parts = match entries.iter().position(|(b, _)| b == body) {
                Some(at) => [&entries[..at], &entries[at..=at], &entries[at + 1..]],
                None => {
                    let (first, second) = entries.split_at(entries.len() / 2);
                    [first, second, &[]]
                }
            };
            let evaluations = parts.iter().filter(|part| !part.is_empty()).count();
            if self.spend(probes, evaluations) {
                self.take_back(&before);
                for part in parts {
                    self.take_batch(part, certificates, probes);
                }
            }
            return answers;
        }
        let revivals = self.revivals(&before, entries);
        if !sound(before.health) && revivals.is_empty() {
            return answers;
        }
        let open = self.closed_before_the_anchor(&before);
        // Of the two parts below; the halving counts its own.
        if !self.spend(probes, 2) {
            return answers;
        }
        self.take_back(&before);
        let last = self.last_sound(&before, entries, &revivals, certificates, probes);
        let (first, rest) = entries.split_at(last.unwrap_or(0));
        self.take_batch(first, certificates, probes);
        // Over what is applied now more of the rest may be sound than over
        // `before`: a closure without its anchor does not hold it back.
        if open && !first.is_empty() {
            self.take_batch(rest, certificates, probes);
        } else {
            self.take_all(rest, certificates);
        }
        answers
    }

    /// The entry around which a call that ends with a closure without its
    /// anchor has to be looked at more closely, if any. What was applied while
    /// the closure did not act stays applied, and what was cut then is held
    /// back after: it matters when the closure began to act, and whether it
    /// stopped for a while. So the entry is the manifest of a closure that did
    /// not act at `before`. If one did, it is also an entry the runs of the
    /// rules read in another way than at `before` ([`SpaceView::read_anew`]).
    ///
    /// Of several, the first that came in this call. To look once too often
    /// costs evaluations only. An entry is looked at in the call that changes
    /// what it does, not in every one until the anchor comes.
    fn held_back(&self, before: &Before) -> Option<usize> {
        let mut found = self.open_closures.new_since(&before.open_closures);
        self.read_anew(before, &mut found);
        found.into_iter().min_by_key(|&at| (at < before.items, at))
    }

    /// Adds to `found` where the runs of the last evaluation part from those
    /// at `before`, if both are kept: the entries a run refuses that it did
    /// not, the first of each chain, and the manifests it accepts that it did
    /// not.
    ///
    /// With none of them no entry of the call changed the others for a while.
    /// If one did, take the first run that was other in between, and in it the
    /// first entry that was applied then and is refused now. What keeps it out
    /// now did so at `before` too, since it was refused there as well. So in
    /// between something applied ahead of it had put that out, and is refused
    /// now itself: then it was not the first.
    fn read_anew(&self, before: &Before, found: &mut Vec<usize>) {
        for (run, was) in self.runs.iter().zip(&before.runs) {
            let refused = (0..run.refused.len()).filter(|&i| run.refused[i]);
            found.extend(refused.filter(|&i| {
                let below = &self.items[i].entry.prev_entry_hash;
                was.refused.get(i) != Some(&true)
                    && !self.by_body.get(below).is_some_and(|b| run.refused[b])
            }));
            // Two lines from one genesis: where they part they stay apart.
            let both = run.accepted.iter().zip(&was.accepted);
            let same = both.take_while(|(a, b)| a == b).count();
            found.extend(&run.accepted[same..]);
        }
    }

    /// Whether some closure may have been here without its anchor during the
    /// call. That the anchor was given before is not enough: until its
    /// signature and the manifests it stands on are here too, it does not
    /// count. One that was applied did; any other is taken for missing, which
    /// costs evaluations only.
    fn closed_before_the_anchor(&self, before: &Before) -> bool {
        self.items
            .iter()
            .filter(|item| matches!(item.status, Status::Verified))
            .filter_map(|item| manifest_section(&item.entry))
            .flat_map(|m| &m.closed_chains)
            .any(|c| {
                let anchor = self.by_body.get(&c.entry_hash);
                let outcome = anchor.and_then(|i| before.outcomes.get(i));
                c.position > 0 && outcome != Some(&EntryOutcome::Applied)
            })
    }

    /// Takes `n` of `probes`, if there are as many.
    fn spend(&mut self, probes: &mut usize, n: usize) -> bool {
        let enough = *probes >= n;
        if enough {
            *probes -= n;
        } else {
            #[cfg(test)]
            {
                self.limited += 1;
            }
        }
        enough
    }

    /// The length of the longest prefix of `entries` that leaves the space
    /// sound, `None` if there is none; all of them stop it. The view stands
    /// at `before`, and does again after. Between two neighbours of
    /// `revivals` a stopped space stays stopped, so one probe judges the
    /// start of a stretch, and halving finds where a sound one ends.
    fn last_sound(
        &mut self,
        before: &Before,
        entries: &[(&[u8], &[u8])],
        revivals: &[usize],
        certificates: &dyn CertificateLookup,
        probes: &mut usize,
    ) -> Option<usize> {
        // What halving takes at most.
        let halving = (usize::BITS - entries.len().leading_zeros()) as usize;
        let mut good = sound(before.health).then_some(0);
        let mut bad = entries.len();
        for start in revivals.iter().rev().map(|i| i + 1) {
            if start == bad {
                continue;
            }
            if *probes <= halving {
                #[cfg(test)]
                {
                    self.limited += 1;
                }
                break;
            }
            *probes -= 1;
            if self.probe(before, &entries[..start], certificates) {
                good = Some(start);
                break;
            }
            bad = start;
        }
        let mut good = good?;
        while bad - good > 1 && self.spend(probes, 1) {
            let middle = good + (bad - good) / 2;
            if self.probe(before, &entries[..middle], certificates) {
                good = middle;
            } else {
                bad = middle;
            }
        }
        Some(good)
    }

    /// Whether `entries` over `before` leave the space sound. Only the
    /// entries are taken, and taken back.
    fn probe(
        &mut self,
        before: &Before,
        entries: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
    ) -> bool {
        #[cfg(test)]
        {
            self.evaluations += 1;
        }
        self.take_and_verify(entries, certificates);
        let trusted = self.pins.as_ref().map(|p| p.trusted_genesis);
        let is_sound = trusted.is_none_or(|trusted| {
            let ix = self.index(&trusted);
            sound(self.health_of(&ix, &self.settle(&ix, None)))
        });
        self.take_back_entries(before);
        is_sound
    }

    /// The places in `entries`, all of them taken over `before`, of those
    /// that may make a stopped space sound. What nobody signed does nothing,
    /// and what follows it is no answer to it; but an entry that waited for a
    /// signature waits no more once a copy has it refused.
    fn revivals(&self, before: &Before, entries: &[(&[u8], &[u8])]) -> Vec<usize> {
        // A certificate first known in this call acts with its first entry,
        // whatever that is: on the items that waited for it, and on the
        // manifests that name it.
        let mut settled = self.certificates.list.len() != before.certificates.list.len();
        let lists = [&self.items, &self.evidence, &self.next_geneses];
        for (list, unsettled) in lists.into_iter().zip(&before.unsettled) {
            settled |= unsettled
                .iter()
                .any(|was| list[was.at].status != was.status);
        }
        let signed = |item: &&Item| matches!(item.status, Status::Verified);
        let mut here = Here::default();
        self.items[..before.items]
            .iter()
            .chain(&self.evidence)
            .chain(&self.next_geneses)
            .filter(signed)
            .for_each(|item| here.add(item));
        for head in self.pins.iter().flat_map(|p| &p.chain_heads) {
            here.named.insert(head.entry_hash.to_vec(), 0);
        }
        let mut revivals = Vec::new();
        for (at, (body, _)) in entries.iter().enumerate() {
            // Bytes that are no entry change nothing.
            let Some(i) = self.by_body.get(&entry::entry_hash(body)) else {
                continue;
            };
            let item = &self.items[i];
            // Given again, a better signature may be what was missing: then
            // its hash is here already.
            let acts = signed(&item) && !here.stays_stopped_with(item);
            if core::mem::take(&mut settled) || acts || self.refused_at.binary_search(&at).is_ok() {
                revivals.push(at);
            }
            if signed(&item) {
                here.add(item);
            }
        }
        revivals
    }

    /// Whether the last evaluation holds back what is new.
    fn stopped(&self) -> bool {
        !sound(self.health)
    }

    /// The entries in one check and one evaluation.
    fn take_all(
        &mut self,
        entries: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
    ) -> Vec<Result<(), ErrorCode>> {
        let answers = self.take_and_verify(entries, certificates);
        if answers.iter().any(Result::is_ok) {
            self.evaluate();
        }
        answers
    }

    /// Puts the entries among the items, checked as if each came alone: the
    /// first lets every entry that waits for its certificate be checked, and
    /// each one after it is checked as it comes.
    fn take_and_verify(
        &mut self,
        entries: &[(&[u8], &[u8])],
        certificates: &dyn CertificateLookup,
    ) -> Vec<Result<(), ErrorCode>> {
        let mut first = true;
        let mut refused_at = Vec::new();
        let answers: Vec<Result<(), ErrorCode>> = entries
            .iter()
            .enumerate()
            .map(|(at, (body, signature))| {
                let (i, waited) = self.take(body, signature, certificates)?;
                if core::mem::take(&mut first) {
                    self.verify(certificates);
                } else {
                    let (item, signatures) = (&mut self.items[i], &mut self.signatures);
                    signatures.check(item, &mut self.certificates, certificates);
                }
                if waited && matches!(self.items[i].status, Status::Invalid(_)) {
                    refused_at.push(at);
                }
                Ok(())
            })
            .collect();
        self.refused_at = refused_at;
        // The certificates the manifests taken after the first one name.
        if !first && entries.len() > 1 {
            self.verify(certificates);
        }
        answers
    }

    /// What a batch may change, to take it back.
    fn before(&self) -> Before {
        Before {
            items: self.items.len(),
            unsettled: [&self.items, &self.evidence, &self.next_geneses].map(|list| {
                list.iter()
                    .enumerate()
                    .filter(|(_, item)| !matches!(item.status, Status::Verified))
                    .map(|(at, item)| Unsettled {
                        at,
                        signatures: item.signatures.clone(),
                        overflowed: item.overflowed,
                        status: item.status.clone(),
                    })
                    .collect()
            }),
            certificates: self.certificates.clone(),
            outcomes: self.outcomes.clone(),
            taken: self.taken.clone(),
            admitted: self.admitted.clone(),
            last_good: self.last_good.clone(),
            health: self.health,
            manifest_pending: self.manifest_pending,
            frozen: self.frozen.clone(),
            unread: self.unread,
            manifests: self.manifests.clone(),
            level_candidates: self.level_candidates.clone(),
            orders: self.orders.clone(),
            pins_full: self.pins_full,
            sealed: self.sealed,
            close_lifted: self.close_lifted,
            open_closures: self.open_closures.clone(),
            runs: self.runs.clone(),
        }
    }

    /// The entries as they were at `before`, and the certificates.
    fn take_back_entries(&mut self, before: &Before) {
        for item in self.items.drain(before.items..) {
            self.by_body.remove(&item.entry_ref.entry_hash);
        }
        let lists = [&mut self.items, &mut self.evidence, &mut self.next_geneses];
        for (list, unsettled) in lists.into_iter().zip(&before.unsettled) {
            for was in unsettled {
                let item = &mut list[was.at];
                item.signatures.clone_from(&was.signatures);
                item.overflowed = was.overflowed;
                item.status = was.status.clone();
            }
        }
        self.certificates = before.certificates.clone();
    }

    /// The view as it was at `before`.
    fn take_back(&mut self, before: &Before) {
        self.take_back_entries(before);
        self.outcomes = before.outcomes.clone();
        self.taken = before.taken.clone();
        self.admitted = before.admitted.clone();
        self.last_good = before.last_good.clone();
        self.health = before.health;
        self.manifest_pending = before.manifest_pending;
        self.frozen = before.frozen.clone();
        self.unread = before.unread;
        self.manifests = before.manifests.clone();
        self.level_candidates = before.level_candidates.clone();
        self.orders = before.orders.clone();
        self.pins_full = before.pins_full;
        self.sealed = before.sealed;
        self.close_lifted = before.close_lifted;
        self.open_closures = before.open_closures.clone();
        self.runs = before.runs.clone();
    }

    /// Puts an entry among the items, neither checked nor evaluated; which
    /// item it is, and whether that was here and waited for a signature. Only
    /// a copy that would push out a signature has those held for the entry
    /// checked first.
    fn take(
        &mut self,
        body: &[u8],
        signature: &[u8],
        certificates: &dyn CertificateLookup,
    ) -> Result<(usize, bool), ErrorCode> {
        let entry = LogEntry::parse(body)?;
        let hash = entry::entry_hash(body);
        match self.by_body.get(&hash) {
            // The same entry again, or a better signature for it.
            Some(i) => {
                let known = &mut self.items[i];
                let waited = matches!(known.status, Status::Unverified);
                let (signatures, kept) = (&mut self.signatures, &mut self.certificates);
                signatures.add(known, signature, kept, certificates);
                Ok((i, waited))
            }
            None => {
                self.by_body.insert(hash.to_vec(), self.items.len());
                self.items.push(Item::given(body, signature, entry, hash));
                Ok((self.items.len() - 1, false))
            }
        }
    }

    /// Takes an entry that proves a fork, given beside a manifest. It is
    /// read for that proof only and never applied.
    pub fn ingest_evidence(
        &mut self,
        body: &[u8],
        signature: &[u8],
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let entry = LogEntry::parse(body)?;
        let hash = entry::entry_hash(body);
        let known = self
            .evidence
            .iter()
            .find(|e| e.entry_ref.entry_hash == hash);
        if known.is_some_and(|e| matches!(e.status, Status::Verified)) {
            return Ok(());
        }
        let item = Item::given(body, signature, entry, hash);
        let (signatures, kept) = (&mut self.signatures, &mut self.certificates);
        signatures.put(&mut self.evidence, item, kept, certificates);
        self.verify(certificates);
        self.evaluate();
        Ok(())
    }

    /// Takes the genesis of generation `g + 1`, given to this view of
    /// generation `g` (2b «Открытие следующего поколения»). It is never an
    /// entry of this generation; [`SpaceView::next_genesis`] tells whether it
    /// is taken.
    pub fn ingest_next_genesis(
        &mut self,
        body: &[u8],
        signature: &[u8],
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let entry = LogEntry::parse(body)?;
        if entry.space_id != self.space_id
            || Some(entry.log_generation) != self.log_generation.checked_add(1)
        {
            return Err(ErrorCode::LogChainMismatch);
        }
        let hash = entry::entry_hash(body);
        let item = Item::given(body, signature, entry, hash);
        let (signatures, kept) = (&mut self.signatures, &mut self.certificates);
        signatures.put(&mut self.next_geneses, item, kept, certificates);
        self.verify(certificates);
        self.evaluate();
        Ok(())
    }

    /// The taken genesis of generation `g + 1`: one that names the acting
    /// `generation-close` as its anchor and is signed by its author, by the
    /// rules of `seq 1` of `g + 1`; of two, the smaller hash. Two are no
    /// fork: the other one is a second genesis of `g + 1`.
    pub fn next_genesis(&self) -> Option<[u8; 32]> {
        self.genesis_of(self.applied_close()?)
    }

    /// The applied generation close: its item.
    fn applied_close(&self) -> Option<usize> {
        (0..self.items.len())
            .filter(|&i| {
                self.outcomes.get(i) == Some(&EntryOutcome::Applied)
                    && matches!(self.items[i].entry.section, Section::GenerationClose)
            })
            .min_by_key(|&i| self.items[i].entry_ref.entry_hash)
    }

    /// The smallest genesis of generation `g + 1` given to this view that
    /// the close `close` (an item) anchors, by the rules of `seq 1` of
    /// `g + 1`, whatever became of the close.
    fn genesis_of(&self, close: usize) -> Option<[u8; 32]> {
        let close = &self.items[close];
        let named = self.by_body.get(&close.entry.manifest_hash)?;
        let previous = transition::PreviousClose {
            close: &close.entry,
            certificate: self
                .certificates
                .certificate(&close.entry.device_certificate_hash)?,
            last_commitment: manifest_section(&self.items[named].entry)?.epoch_key_commitment,
        };
        let ctx = TransitionContext {
            profile: self.profile,
            space_id: self.space_id,
            log_generation: self.log_generation.checked_add(1)?,
            certificates: &self.certificates,
            entries: &NoEntries,
            accepted_frontiers: &[],
            history_positions: &[],
            signer_seen: &[],
            server_heads: None,
            inherited: &[],
            device_accounts: &[],
            last_certificates: &[],
            prev_passed: false,
        };
        self.next_geneses
            .iter()
            .filter(|g| matches!(g.status, Status::Verified))
            .filter(|g| {
                manifest_section(&g.entry).is_some_and(|m| {
                    self.own_account_only(m)
                        && transition::check_genesis_manifest(
                            &g.entry,
                            m,
                            &close.entry_ref.entry_hash,
                            Some(&previous),
                            &ctx,
                        )
                        .is_ok()
                })
            })
            .map(|g| g.entry_ref.entry_hash)
            .min()
    }

    /// In the own store a genesis names one account, the owner, and it is
    /// the account of the trusted genesis of this generation (2b «Доверие к
    /// составу `seq 1`», M1).
    fn own_account_only(&self, genesis: &ManifestSection) -> bool {
        if self.profile != Profile::OwnStore {
            return true;
        }
        let account = self.own_account.or_else(|| {
            let trusted = self.pins.as_ref()?.trusted_genesis;
            let m = manifest_section(&self.items[self.by_body.get(&trusted)?].entry)?;
            m.members.first().map(|m| m.account_identity_hash)
        });
        matches!(genesis.members.as_slice(),
            [only] if only.role() == Role::Owner
                && Some(only.account_identity_hash) == account)
    }

    /// The close the own device is to seal (2b «Печать цепочки»): the
    /// applied close, once the genesis of `g + 1` it anchors is taken, when
    /// the own device's chain in the manifest of the close's checkpoint is
    /// open, is not the close's author's, and has no applied seal of that
    /// close yet. `None` otherwise, and in the cloud. The gate `PinsFull`
    /// lets the device write the seal; the others are `write_gate`'s.
    pub fn seal_target(&self) -> Option<EntryRef> {
        let own = self
            .own_device
            .filter(|_| self.profile == Profile::OwnStore)?;
        let x = self.applied_close()?;
        self.genesis_of(x)?;
        let close = self.items[x].entry_ref;
        let open = self.sealing_chains(x)?;
        let chain = open.iter().find(|c| c.device_id == own)?;
        (!self.sealed(chain, &close)).then_some(close)
    }

    /// The chains that seal the close `x` (an item) for it to be final: the
    /// chains of every device of the manifest of the point, the one its
    /// checkpoint names brought to the main branch, that no accumulated
    /// closure closes, the close's author's excepted (2b «Печать цепочки»,
    /// «База поколения»). `None` while its checkpoint or that manifest is
    /// not here.
    fn sealing_chains(&self, x: usize) -> Option<Vec<ChainId>> {
        let close = &self.items[x].entry;
        let point = &self.items[self.by_body.get(&close.checkpoint_ref?)?].entry;
        let named = manifest_section(&self.items[self.by_body.get(&point.manifest_hash)?].entry)?;
        let on_main = self
            .main_branch(&self.level_candidates)
            .into_iter()
            .rev()
            .filter_map(|i| manifest_section(&self.items[i].entry))
            .find(|m| m.manifest_seq <= named.manifest_seq)?;
        let closures: Vec<&Closed> = self
            .level_candidates
            .iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .collect();
        let mut chains: Vec<ChainId> = Vec::new();
        for slot in on_main.members.iter().flat_map(|m| &m.devices) {
            let c = slot.chain();
            if c != close.chain && !closures.iter().any(|z| z.chain == c) && !chains.contains(&c) {
                chains.push(c);
            }
        }
        Some(chains)
    }

    /// An applied seal of `close` stands in `chain`.
    fn sealed(&self, chain: &ChainId, close: &EntryRef) -> bool {
        self.items
            .iter()
            .zip(&self.admitted)
            .any(|(item, admitted)| {
                *admitted
                    && item.entry_ref.chain == *chain
                    && matches!(&item.entry.section, Section::ChainSeal(r) if r == close)
            })
    }

    /// Whether the own store's close `x` (an item) is final: the genesis of
    /// `g + 1` it anchors is taken and every chain that seals it holds an
    /// applied seal of it (2b «Печать цепочки»).
    fn is_final(&self, x: usize) -> bool {
        let close = self.items[x].entry_ref;
        self.genesis_of(x).is_some()
            && self
                .sealing_chains(x)
                .is_some_and(|chains| chains.iter().all(|c| self.sealed(c, &close)))
    }

    /// The close of the generation before and its author's certificate,
    /// once that is known: who signs this generation's genesis.
    fn previous_close(&self) -> Option<transition::PreviousClose<'_>> {
        let base = self.base.as_ref()?;
        Some(transition::PreviousClose {
            close: &base.close,
            certificate: self
                .certificates
                .certificate(&base.close.device_certificate_hash)?,
            last_commitment: base.last_commitment()?,
        })
    }

    /// The client has read the log up to the server's head: what still waits
    /// for something the server should have given is withheld. Told at the end
    /// of every read, not of the first alone: what a read gave moves the pins
    /// here and nowhere else ([`SpaceView::pins`]).
    ///
    /// In the own store this is the end of a whole read: the alarm is judged
    /// here, by the view's pins and the whole set, and only here; a read
    /// with neither an alarm nor an integrity error makes its pins the
    /// view's (2b «Пересчёт против закреплений»). Those pins acknowledge,
    /// as «continue» does, each manifest past a closure of theirs that is no
    /// candidate: it came in the same read as the closure, so it is not late
    /// for this device.
    ///
    /// `true` when the read gave the pins ([`SpaceView::pins`]), new or the same:
    /// only then the caller keeps what it read and them, in one transaction.
    /// `false` says «do not keep this read», not «do not write»: that is
    /// [`SpaceView::write_gate`]'s, and a stopped space still takes the manifest
    /// that mends it.
    ///
    /// - Give the view all the device keeps first, the entries and the evidence.
    ///   Without them a sound log is `false` too: `log_reference_regressed`, and
    ///   [`SpaceView::stop`] names [`StopCause::ServerBehind`].
    /// - After an integrity error this view stays `false`, even once the server
    ///   has mended its log: take a new one, from the same pins. What was only
    ///   withheld heals in the same view when it comes.
    /// - In the own store stopped until an update, `true` comes with the pins of
    ///   before: what the stop holds back is not in them.
    pub fn reached_server_head(&mut self) -> bool {
        self.reached_head = true;
        let before = self.pins.as_ref().and_then(|p| p.generation_close);
        let mut extra = Vec::new();
        if self.profile == Profile::OwnStore {
            (self.alarm, extra) = self.recount();
        }
        self.evaluate();
        let whole = self.whole_read();
        let pinned = whole.is_some();
        if let Some((next, _)) = whole {
            if self.profile == Profile::Cloud {
                self.kept = Some(next);
            } else {
                self.pins = Some(acknowledging(next, &extra));
                self.evaluate();
            }
        }
        self.note_reopened(before);
        pinned
    }

    /// The pins that a read which ends here leaves, and whether those of the set
    /// fit; `None` when it moves none: with an integrity error, with something
    /// withheld, and without the history the earlier session pinned, which is a
    /// read of a part.
    ///
    /// A cloud space stopped until an update pins what the rules admit, held
    /// back or not: else the server could hide a revocation that was read, and
    /// the next session would go on without it.
    fn whole_read(&self) -> Option<(Pins, bool)> {
        if !self.pins_back(&self.manifests) {
            return None;
        }
        match (self.health, self.profile) {
            (SpaceHealth::IntegrityError(_) | SpaceHealth::Withheld, _) => None,
            // What the stop holds back waits for the update's next whole read.
            (SpaceHealth::StoppedUntilUpdate, Profile::OwnStore) => {
                let (_, fits) = self.fitted_pins(true)?;
                Some((self.pins.clone()?, fits))
            }
            // The stop is in the pinned line, and what came may stand beside it.
            (SpaceHealth::StoppedUntilUpdate, Profile::Cloud)
                if self.lost_of(self.pins.iter(), &self.admitted).is_some() =>
            {
                None
            }
            // The cloud stopped: not below what it had applied either.
            _ => self.fitted_pins(self.health == SpaceHealth::StoppedUntilUpdate),
        }
    }

    /// A preliminary close the pins held is gone from them, or another one
    /// took its place: the generation is reopened (2b «Печать цепочки»).
    fn note_reopened(&mut self, before: Option<([u8; 32], Finality)>) {
        let now = self
            .pins
            .as_ref()
            .and_then(|p| p.generation_close)
            .map(|(h, _)| h);
        if let Some((h, Finality::Preliminary)) = before
            && now != Some(h)
        {
            self.generation_reopened = true;
        }
    }

    pub fn outcome(&self, entry_ref: &EntryRef) -> Option<EntryOutcome> {
        self.by_body
            .get(&entry_ref.entry_hash)
            .filter(|&i| self.items[i].entry_ref == *entry_ref)
            .map(|i| self.outcomes[i])
    }

    pub fn health(&self) -> SpaceHealth {
        self.health
    }

    /// The own store's alarm of the last whole read, while it stands.
    pub fn alarm(&self) -> Option<Alarm> {
        self.alarm
    }

    /// Whether the device may write, by the first gate that holds in the
    /// order of [`WriteGate`].
    pub fn write_gate(&self) -> WriteGate {
        if self.pins.is_none() {
            WriteGate::GenesisUntrusted
        } else if self.manifest_pending {
            WriteGate::ManifestPending
        } else if self.profile == Profile::Cloud && self.stopped() {
            WriteGate::SpaceStopped
        } else if self.alarm.is_some() {
            WriteGate::Alarm
        } else if self.own_segment_closed() {
            WriteGate::OwnSegmentClosed
        } else if self.pins_full || self.pins_frozen() {
            WriteGate::PinsFull
        } else {
            WriteGate::Open
        }
    }

    /// The own store: the own device's open segment, the highest one a
    /// candidate gives it, is closed by a candidate of the set (2b
    /// «Запоздавший отзыв», rule 2).
    fn own_segment_closed(&self) -> bool {
        let Some(own) = self
            .own_device
            .filter(|_| self.profile == Profile::OwnStore)
        else {
            return false;
        };
        let candidates: Vec<&ManifestSection> = self
            .level_candidates
            .iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .collect();
        let Some(open) = candidates
            .iter()
            .filter_map(|m| m.device(&own))
            .map(|(_, slot)| slot.chain_segment)
            .max()
        else {
            return false;
        };
        candidates
            .iter()
            .flat_map(|m| &m.closed_chains)
            .any(|c| c.chain.device_id == own && c.chain.chain_segment == open)
    }

    /// What to write back to the store from the device's own copy: each
    /// pinned head whose chain down to position 1 is not all here, in the
    /// order of the chains; then each pinned manifest no head covers (two
    /// candidates at one place, the head takes one) whose chain down to
    /// position 1 is not all here; then each entry of the proof of a pinned
    /// fork closure that is not here (no head covers those). The own store
    /// only: in the cloud the server keeps the files.
    ///
    /// A pinned manifest that is not here while every pinned head is whole
    /// is one no head covers, and nothing in the set tells its place: it is
    /// named by its hash alone, with a nil device, segment 0 and position 0
    /// (a reference `EntryRef::parse` refuses); the device finds its bytes
    /// by the hash.
    pub fn missing_pinned(&self) -> Vec<EntryRef> {
        let Some(pins) = self
            .pins
            .as_ref()
            .filter(|_| self.profile == Profile::OwnStore)
        else {
            return Vec::new();
        };
        let mut list: Vec<EntryRef> = pins
            .chain_heads
            .iter()
            .filter(|h| !self.chain_whole(h))
            .copied()
            .collect();
        let heads_whole = list.is_empty();
        let covered = self.pinned_chains();
        for (_, hash) in &pins.manifests {
            if covered.get(hash).is_some() {
                continue;
            }
            let here = self
                .by_body
                .get(hash)
                .map(|i| &self.items[i])
                .filter(|item| matches!(item.status, Status::Verified));
            let r = match here {
                Some(item) if self.chain_whole(&item.entry_ref) => continue,
                Some(item) => item.entry_ref,
                None if heads_whole => EntryRef {
                    chain: ChainId {
                        device_id: Uuid::nil(),
                        chain_segment: 0,
                    },
                    position: 0,
                    entry_hash: *hash,
                },
                // Under a head whose chain is not whole: that head brings
                // it back, or the next read names it.
                None => continue,
            };
            if !list.contains(&r) {
                list.push(r);
            }
        }
        for (_, hash) in &pins.manifests {
            let Some(m) = self
                .by_body
                .get(hash)
                .and_then(|i| manifest_section(&self.items[i].entry))
            else {
                continue;
            };
            for (closed, proof) in m
                .closed_chains
                .iter()
                .filter_map(|c| c.fork.as_ref().map(|p| (c, p)))
            {
                for entry_hash in [proof.hash_a, proof.hash_b] {
                    let here = self.items.iter().chain(&self.evidence).any(|e| {
                        e.entry_ref.entry_hash == entry_hash && matches!(e.status, Status::Verified)
                    });
                    let r = EntryRef {
                        chain: closed.chain,
                        position: proof.fork_position,
                        entry_hash,
                    };
                    if !here && !list.contains(&r) {
                        list.push(r);
                    }
                }
            }
        }
        list
    }

    /// «It is my device, continue» (2b): the view's pins become those of
    /// the set, with every manifest past a closure of theirs that is no
    /// candidate acknowledged. Without an alarm nothing changes; when it is
    /// not offered, `manifest_fork`.
    pub fn continue_after_alarm(&mut self) -> Result<(), ErrorCode> {
        let (Some(alarm), Some(pins)) = (self.alarm, &self.pins) else {
            return Ok(());
        };
        let (now, extra) = self.recount();
        if !alarm.can_continue || now.is_some_and(|a| !a.can_continue) {
            return Err(ErrorCode::ManifestFork);
        }
        let before = pins.generation_close;
        let base = acknowledging(pins.clone(), &extra);
        let next = self.pins_of(&base, &[]);
        let next = if self.fits(&next) { next } else { pins.clone() };
        self.pins = Some(next);
        self.alarm = None;
        self.frozen = None;
        self.last_good = None;
        self.evaluate();
        self.note_reopened(before);
        Ok(())
    }

    /// The own store's limit of candidates in the pins: `PINS_MANIFEST_MAX`,
    /// less in the scenarios. A candidate past it is applied, not pinned,
    /// and the write gate is `PinsFull`.
    pub fn limit_candidates(&mut self, max: usize) {
        self.candidate_limit = max;
        self.evaluate();
    }

    /// The pins the set gives hold more than the pins' bytes can, so
    /// `pins()` keeps the earlier ones: they no longer move, and the way out
    /// is the next generation, as at the limit of candidates.
    pub fn pins_frozen(&self) -> bool {
        self.whole_read().is_some_and(|(_, fits)| !fits)
    }

    /// A lower limit of heads, for the tests.
    #[cfg(test)]
    pub(crate) fn limit_heads(&mut self, max: usize) {
        self.head_limit = max;
        self.evaluate();
    }

    /// The applied entry of this `device_id ‖ op_id` pair. An entry returned
    /// to the queue counts as sent once an entry with its `op_id` applies, in
    /// a new segment or generation (2b M-2); its own outcome stays
    /// `ReturnedToQueue`.
    pub fn applied_op(&self, device_id: &Uuid, op_id: &Uuid) -> Option<EntryRef> {
        self.items
            .iter()
            .zip(&self.outcomes)
            .find(|(item, outcome)| {
                **outcome == EntryOutcome::Applied
                    && item.entry.chain.device_id == *device_id
                    && item.entry.op_id == *op_id
            })
            .map(|(item, _)| item.entry_ref)
    }

    /// The own store's main branch tip: its item.
    fn main_tip(&self) -> Option<usize> {
        self.main_branch(&self.level_candidates).last().copied()
    }

    /// The accumulated closures of the own store that the main branch's tip
    /// lacks, of segments it holds open, that a manifest signed by the own
    /// device on top of it (level `tip.seq + 1`) can write (2b «Перенос
    /// изменения проигравшего состава (F6)»). Of two closures of one
    /// segment, the lower; in the order of the chains. Empty in the cloud.
    ///
    /// Invariant 5 binds that manifest: a closure of a candidate of the
    /// tip's level or below is inherited and passes, one of a higher level
    /// only when neither the history of the main branch nor what the own
    /// device saw stands above it. The rest the next manifest writes, as
    /// inherited then (уточнено 2026-12-21 по ревью PR 3).
    pub fn accumulated_closures(&self) -> Vec<Closed> {
        let mut list: Vec<Closed> = Vec::new();
        let Some((tip, writable)) = self.writable_closures() else {
            return list;
        };
        for c in self
            .level_candidates
            .iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
        {
            let open = tip
                .device(&c.chain.device_id)
                .is_some_and(|(_, slot)| slot.chain() == c.chain);
            if open && tip.closure(&c.chain).is_none() {
                rebase::note_lower(&mut list, c);
            }
        }
        list.retain(|c| writable.passes(c));
        list
    }

    /// The main branch's tip and what decides which closures a manifest of
    /// the own device on top of it can write (invariant 5, conditions 2 and
    /// 3, an inherited closure exempt).
    fn writable_closures(&self) -> Option<(&ManifestSection, Writable)> {
        let t = self.main_tip()?;
        let tip = manifest_section(&self.items[t].entry)?;
        let inherited: Vec<Closed> = self
            .level_candidates
            .iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .filter(|m| m.manifest_seq <= tip.manifest_seq)
            .flat_map(|m| m.closed_chains.iter().copied())
            .collect();
        let main = self.main_branch(&self.level_candidates);
        // The own chain as the signer will continue it: its entries here.
        let (before, bound) = self
            .pins
            .as_ref()
            .zip(self.own_device)
            .and_then(|(pins, own)| {
                let chain = tip.device(&own)?.1.chain();
                let ix = self.index(&pins.trusted_genesis);
                let head = self
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| {
                        item.entry_ref.chain == chain
                            && ix.by_hash.get(&item.entry_ref.entry_hash).is_some()
                    })
                    .max_by_key(|(_, item)| item.entry_ref.position)
                    .map(|(i, _)| i)?;
                let mut before = vec![head];
                before.extend(
                    self.chain_before(&ix, &self.items[head].entry)
                        .unwrap_or_default(),
                );
                let bound = self
                    .bound_points(&ix, &self.items[head].entry, &before)
                    .unwrap_or_default();
                Some((before, bound))
            })
            .unwrap_or_default();
        Some((
            tip,
            Writable {
                inherited,
                history: self.history_positions(&main, &bound),
                seen: self.signer_seen(&before),
            },
        ))
    }

    /// The own device's manifest to sign on top of the main branch's tip:
    /// the change of its first candidate off the main branch, in the order
    /// of the levels, that still carries something (`rebase_manifest`), with
    /// only the closures that manifest can write (`accumulated_closures`) and
    /// without the devices whose certificate it would roll back
    /// (`rebase::drop_rollbacks`). `None` when there is none, before a whole
    /// sound read (the list of files read to its end, `reached_server_head`),
    /// or while the device may not write (`write_gate`, its own segment
    /// closed).
    pub fn rebase_pending(&self) -> Option<ManifestSection> {
        let own = self.own_device?;
        // The list of files read to its end: a part of them may lack the
        // manifest that makes the difference empty.
        if !self.reached_head
            || self.health != SpaceHealth::Ok
            || self.write_gate() != WriteGate::Open
        {
            return None;
        }
        let main = self.main_branch(&self.level_candidates);
        let &t = main.last()?;
        let tip = manifest_section(&self.items[t].entry)?;
        let tip_hash = self.items[t].entry_ref.entry_hash;
        tip.device(&own)?;
        let (_, writable) = self.writable_closures()?;
        let accumulated = self.accumulated_closures();
        let line = self.sections(&main);
        self.level_candidates
            .iter()
            .filter(|&&i| self.items[i].entry.chain.device_id == own && !main.contains(&i))
            .find_map(|&i| {
                let entry = &self.items[i].entry;
                let prev = self
                    .level_candidates
                    .iter()
                    .find(|&&j| self.items[j].entry_ref.entry_hash == entry.manifest_hash)
                    .and_then(|&j| manifest_section(&self.items[j].entry))?;
                let mut lost = manifest_section(entry)?.clone();
                lost.closed_chains.retain(|c| writable.passes(c));
                rebase::drop_rollbacks(&mut lost, &line, &self.certificates);
                rebase::rebase_manifest(prev, &lost, &tip_hash, tip, &accumulated)
            })
    }

    /// The rules of the manifest `entry`, not signed yet: the builder calls it
    /// before it signs (2b F6, «Порядок смены»). `manifest_stale` for one that
    /// does not stand on [`SpaceView::current_manifest`];
    /// `log_reference_unknown` while something it needs is not here, or
    /// without a trusted genesis. A new certificate no manifest given names
    /// yet comes in `certificates`.
    ///
    /// In the cloud also `manifest_stale` while a manifest waits,
    /// `log_reference_unknown` while the last entry of the signer in the pins,
    /// or one under it, is not here, and `log_fork` while the signer's own
    /// chain is forked and another device can close that. A stopped space takes
    /// no manifest that adds rights (`manifest_change_not_permitted`), the own
    /// store none but through an open gate and in a sound state. The other
    /// stops of the own store are the caller's to read, from `write_gate` and
    /// `health`.
    ///
    /// Under [`WriteGate::SpaceStopped`] the same draft is not to be made again
    /// until something new is read, not after `manifest_stale` either: that may
    /// be the code of an own refused entry, and its place in the chain stays
    /// taken. After `cut_below_history` a draft whose closure stands at the true
    /// head of the chain, not below what [`SpaceStop::missing`] names there,
    /// passes.
    pub fn check_draft_manifest(
        &self,
        entry: &LogEntry,
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let Section::Manifest(next) = &entry.section else {
            return Err(ErrorCode::LogKindNotAccepted);
        };
        let trusted = self
            .pins
            .as_ref()
            .map(|p| p.trusted_genesis)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        let ix = self.index(&trusted);
        if self.profile == Profile::Cloud {
            return self.check_cloud_draft(&ix, entry, next, certificates);
        }
        let seals = self.seals_of(&ix);
        let levels = self.own_levels(&ix, None, &seals);
        let t = *self
            .main_branch(&levels.candidates)
            .last()
            .ok_or(ErrorCode::ManifestStale)?;
        if self.items[t].entry_ref.entry_hash != entry.manifest_hash {
            return Err(ErrorCode::ManifestStale);
        }
        let open = self.write_gate() == WriteGate::Open && sound(self.health);
        let current = manifest_section(&self.items[t].entry);
        if !open && current.is_some_and(|m| epochs::adds_rights(m, next)) {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        let held = |verdict: Verdict| match verdict {
            Verdict::Refused(code) => code,
            Verdict::Discarded => ErrorCode::ManifestChangeNotPermitted,
            _ => ErrorCode::LogReferenceUnknown,
        };
        let before = self.chain_before(&ix, entry).map_err(held)?;
        if let Some(verdict) = self.held_by_chain(&before, &levels.verdicts) {
            return Err(held(verdict));
        }
        if seals.cut(entry, manifest_section(&self.items[t].entry), next) {
            return Err(ErrorCode::LogAfterCut);
        }
        // The candidates of the tip's level and below.
        let tip_seq = manifest_section(&self.items[t].entry).map_or(0, |m| m.manifest_seq);
        let below: Vec<usize> = levels
            .candidates
            .iter()
            .copied()
            .filter(|&m| {
                manifest_section(&self.items[m].entry).is_some_and(|s| s.manifest_seq <= tip_seq)
            })
            .collect();
        let mut index = Keys::default();
        for &m in &below {
            index.insert(self.items[m].entry_ref.entry_hash.to_vec(), m);
        }
        let closures = self.closures_of(&below);
        let (none, nothing) = (Keys::default(), Covered::default());
        let run = Run {
            items: &self.items,
            by_hash: &ix.by_hash,
            places: &ix.places,
            proof_only: &ix.proof_only,
            manifests: &below,
            manifest_index: &index,
            closures: &closures,
            accepted: &closures,
            allowed: None,
            confirmed: &none,
            points: &[],
            covered: &nothing,
            main: &[],
            decided: &[],
            stuck: &none,
            prefer: &none,
            close: CloseRule::Unsealed,
        };
        let certificates = Beside {
            kept: &self.certificates,
            given: certificates,
        };
        self.own_rules(&run, &ix, entry, true, &before, &certificates)
    }

    /// The pins to keep: those the last whole read left, or before one those of
    /// the earlier session. A read moves them only at its end, in
    /// [`SpaceView::reached_server_head`]: what it has given so far depends on
    /// what the server, or the order of the files, put first, and a device that
    /// pinned it could find an error in every honest log after. `None` without
    /// a trusted genesis.
    pub fn pins(&self) -> Option<Pins> {
        self.kept.as_ref().or(self.pins.as_ref()).cloned()
    }

    /// `next` holds no more than the pins' bytes and the limit of heads.
    fn fits(&self, next: &Pins) -> bool {
        next.check().is_ok() && next.chain_heads.len() <= self.head_limit
    }

    /// Every verified manifest of seq 1 of this generation other than the
    /// trusted one, by hash. The device warns of those of the own account
    /// alone; it never takes one for the trusted genesis.
    pub fn second_geneses(&self) -> Vec<SecondGenesis> {
        let Some(trusted) = self.pins.as_ref().map(|p| p.trusted_genesis) else {
            return Vec::new();
        };
        let mut by_hash = Keys::default();
        for (i, item) in self.items.iter().enumerate() {
            if matches!(item.status, Status::Verified)
                && self.is_seq_one(&item.entry)
                && item.entry_ref.entry_hash != trusted
            {
                by_hash.insert(item.entry_ref.entry_hash.to_vec(), i);
            }
        }
        by_hash
            .values()
            .into_iter()
            .map(|i| SecondGenesis {
                manifest_hash: self.items[i].entry_ref.entry_hash,
                own_account: manifest_section(&self.items[i].entry).is_some_and(|m| {
                    matches!(m.members.as_slice(),
                        [only] if Some(only.account_identity_hash) == self.own_account)
                }),
            })
            .collect()
    }

    /// Whether `entry` is a manifest of seq 1 of this generation: one that
    /// names the generation's start (2a «Проверка `seq 1`»). The one place
    /// that tells a genesis.
    fn is_seq_one(&self, entry: &LogEntry) -> bool {
        entry.content_kind == entry::KIND_MANIFEST
            && entry.space_id == self.space_id
            && entry.log_generation == self.log_generation
            && entry.manifest_hash
                == manifest::manifest_genesis(&self.space_id, self.log_generation, &self.anchor)
    }

    /// Every head the earlier session pinned is read and verified, with its
    /// chain under it (or there were no pins): the read is no longer a part of the files.
    /// One that a closure of the accepted `manifests` cuts is not waited for.
    fn pins_back(&self, manifests: &[usize]) -> bool {
        let let_go = self.heads_let_go(manifests);
        self.pins.as_ref().is_none_or(|p| {
            let mut heads = p.chain_heads.iter();
            heads.all(|h| self.chain_whole(h) || let_go(h))
        })
    }

    /// Whether the server need not give a pinned head any more: in the cloud a
    /// closure of the accepted `manifests` cuts it, so it does nothing, here or
    /// not. The server may have lost it, or refused it before it showed it, and
    /// that closure is how the space goes on. Two stay:
    /// - the close of the generation: taking that away is an error of its own
    ///   ([`SpaceView::health_of`]), told only while it is here;
    /// - one of a chain that closed itself: the manifest that did it stands past
    ///   the closure and holds, so the two are a fork, and no closure ends a
    ///   fork at a manifest's place (2a «Состав участников»).
    fn heads_let_go<'s>(&'s self, manifests: &'s [usize]) -> impl Fn(&EntryRef) -> bool + 's {
        let closures = LazyCell::new(|| self.closures_of(manifests));
        let close = self.pins.as_ref().and_then(|p| p.generation_close);
        move |h| {
            let past_its_own = |&i: &usize| {
                let manifest = &self.items[i].entry_ref;
                manifest.chain == h.chain && closures.cuts(manifest)
            };
            self.profile == Profile::Cloud
                && close.is_none_or(|(hash, _)| hash != h.entry_hash)
                && closures.cuts(h)
                && !manifests.iter().any(past_its_own)
        }
    }

    /// The head `h` and every entry under it, down to position 1, are here
    /// and verified.
    fn chain_whole(&self, h: &EntryRef) -> bool {
        let (mut at, mut position) = (h.entry_hash, h.position);
        loop {
            let Some(i) = self.by_body.get(&at) else {
                return false;
            };
            let item = &self.items[i];
            if !matches!(item.status, Status::Verified)
                || item.entry_ref.chain != h.chain
                || item.entry_ref.position != position
            {
                return false;
            }
            if position <= 1 {
                return true;
            }
            position -= 1;
            at = item.entry.prev_entry_hash;
        }
    }

    /// The pins of the entries the rules admit, never below those kept already;
    /// with `hold`, nor below those of the last sound state. In a sound state
    /// they are a function of the set of entries and of what is kept. `None`
    /// without the earlier session's pins: no trusted genesis.
    fn current_pins(&self, hold: bool) -> Option<Pins> {
        self.fitted_pins(hold).map(|(pins, _)| pins)
    }

    /// `current_pins`, and whether the pins of the set fit: when they do
    /// not, those kept already stay.
    fn fitted_pins(&self, hold: bool) -> Option<(Pins, bool)> {
        let first = self.pins.as_ref()?;
        // `last_good` is a source of pins only in the cloud (see `pins`).
        let last_good = self
            .last_good
            .iter()
            .filter(|_| hold && self.profile == Profile::Cloud);
        let kept = self.pins.iter().chain(&self.kept);
        let earlier: Vec<&Pins> = kept.chain(last_good).collect();
        let next = self.pins_of(first, &earlier);
        Some(if self.fits(&next) {
            (next, true)
        } else {
            (self.pins()?, false)
        })
    }

    /// The pins of the entries the rules admit, with the space, the trust
    /// and the acknowledged manifests of `base`, never below `earlier`.
    fn pins_of(&self, base: &Pins, earlier: &[&Pins]) -> Pins {
        let mut chain_heads: Vec<EntryRef> = Vec::new();
        let mut index = Keys::default();
        for (i, item) in self.items.iter().enumerate() {
            if !self.admitted[i] {
                continue;
            }
            let key = chain_key(&item.entry_ref.chain);
            // Two admitted entries at one place (candidates of a closed
            // fork): the smaller hash, whatever the order of arrival.
            match index.get(&key) {
                Some(at)
                    if (chain_heads[at].position, item.entry_ref.entry_hash)
                        >= (item.entry_ref.position, chain_heads[at].entry_hash) => {}
                Some(at) => chain_heads[at] = item.entry_ref,
                None => {
                    index.insert(key, chain_heads.len());
                    chain_heads.push(item.entry_ref);
                }
            }
        }
        for pinned in earlier.iter().flat_map(|p| &p.chain_heads) {
            let key = chain_key(&pinned.chain);
            match index.get(&key) {
                Some(at) if chain_heads[at].position >= pinned.position => {}
                Some(at) => chain_heads[at] = *pinned,
                None => {
                    index.insert(key, chain_heads.len());
                    chain_heads.push(*pinned);
                }
            }
        }
        let mut order = Keys::default();
        for (i, head) in chain_heads.iter().enumerate() {
            order.insert(chain_key(&head.chain), i);
        }
        // The last accepted checkpoint and the generation close.
        let mut checkpoint: Option<(u64, [u8; 32])> = None;
        let mut generation_close: Option<usize> = None;
        for (i, item) in self.items.iter().enumerate() {
            if !self.admitted[i] {
                continue;
            }
            match &item.entry.section {
                Section::Checkpoint(c)
                    if checkpoint.is_none_or(|(seq, _)| seq < c.checkpoint_seq) =>
                {
                    checkpoint = Some((c.checkpoint_seq, item.entry_ref.entry_hash));
                }
                Section::GenerationClose => generation_close = Some(i),
                _ => {}
            }
        }
        // The pinned close stays, unless the whole read takes a preliminary
        // one away: the generation reopens (2b «Печать цепочки»).
        let held = earlier
            .iter()
            .copied()
            .chain([base])
            .find_map(|p| p.generation_close);
        let pinned = held.filter(|(_, finality)| {
            !(self.profile == Profile::OwnStore
                && *finality == Finality::Preliminary
                && self.reached_head
                && self.close_lifted)
        });
        let reopened = held.is_some() && pinned.is_none();
        // The cloud's close is final when the server takes it; the own
        // store's once every chain that seals it holds its seal, and it
        // never goes back.
        let finality = |i: usize| {
            let hash = self.items[i].entry_ref.entry_hash;
            if self.profile == Profile::Cloud
                || pinned == Some((hash, Finality::Final))
                || self.is_final(i)
            {
                Finality::Final
            } else {
                Finality::Preliminary
            }
        };
        let seq_hash = |i: usize| {
            manifest_section(&self.items[i].entry)
                .map(|m| (m.manifest_seq, self.items[i].entry_ref.entry_hash))
        };
        // The cloud: the genesis and the last accepted manifest. The own
        // store: every candidate of every level.
        let manifests: Vec<(u64, [u8; 32])> = match self.profile {
            Profile::Cloud => {
                let last = self
                    .manifests
                    .iter()
                    .filter_map(|&i| seq_hash(i))
                    .chain(earlier.iter().flat_map(|p| p.manifests.iter().copied()))
                    .filter(|(seq, _)| *seq > 1)
                    .max_by_key(|(seq, _)| *seq);
                Some((1, base.trusted_genesis))
                    .into_iter()
                    .chain(last)
                    .collect()
            }
            Profile::OwnStore => {
                // What is pinned stays; the candidates pinned in `base`
                // first, then the new ones fill the free places (2b
                // «Закрепления»).
                let mut list: Vec<(u64, [u8; 32])> = Vec::new();
                let mut seen = Keys::default();
                for m in earlier.iter().flat_map(|p| &p.manifests) {
                    if seen.insert(m.1.to_vec(), 0).is_none() {
                        list.push(*m);
                    }
                }
                let (pinned, fresh): (Vec<usize>, Vec<usize>) = self
                    .level_candidates
                    .iter()
                    .partition(|&&i| seq_hash(i).is_some_and(|m| base.manifests.contains(&m)));
                for i in pinned {
                    if let Some(m) = seq_hash(i)
                        && seen.insert(m.1.to_vec(), 0).is_none()
                    {
                        list.push(m);
                    }
                }
                let (fit, _) = self.fitting(&list, &fresh);
                list.extend(fit);
                // In the order of the encoded element: seq, then hash.
                let mut sorted = Keys::default();
                for (k, (seq, hash)) in list.iter().enumerate() {
                    let mut key = seq.to_be_bytes().to_vec();
                    key.extend_from_slice(hash);
                    sorted.insert(key, k);
                }
                sorted.values().into_iter().map(|k| list[k]).collect()
            }
        };
        let mut chain_heads: Vec<EntryRef> =
            order.values().into_iter().map(|i| chain_heads[i]).collect();
        // The cloud: of the chains that the last of these manifests names, open
        // or closed, no more than `FRONTIER_MAX`. Pins that no longer moved
        // would lose the next removal. Another chain was closed, then let go,
        // and the pinned manifest holds its entries up to the closure. Hash by
        // hash it stands on the one with that closure, and the rules let a
        // closure go only once they accept a checkpoint that covers the chain
        // up to it (2a, invariant 3): any such checkpoint waits for each of
        // those entries, and the manifest waits for the checkpoint.
        let last = manifests
            .last()
            .and_then(|(_, hash)| self.by_body.get(hash));
        let last = last.filter(|_| self.profile == Profile::Cloud);
        if let Some(m) = last.and_then(|i| manifest_section(&self.items[i].entry)) {
            let named = m.chains();
            chain_heads.retain(|h| named.get(&chain_key(&h.chain)).is_some());
        }
        Pins {
            space_id: base.space_id,
            log_generation: base.log_generation,
            anchor: base.anchor,
            genesis_source: base.genesis_source,
            trusted_genesis: base.trusted_genesis,
            manifests,
            acknowledged: base.acknowledged.clone(),
            chain_heads,
            checkpoint: if reopened {
                // The checkpoint of the close taken away goes with it.
                earlier
                    .iter()
                    .filter_map(|p| p.checkpoint)
                    .chain(checkpoint)
                    .max_by_key(|(seq, _)| *seq)
            } else {
                checkpoint
                    .into_iter()
                    .chain(earlier.iter().filter_map(|p| p.checkpoint))
                    .max_by_key(|(seq, _)| *seq)
            },
            generation_close: generation_close
                .map(|i| (self.items[i].entry_ref.entry_hash, finality(i)))
                .or(pinned),
            ext: base.ext.clone(),
        }
    }

    /// The applied checkpoints: their seq and the hash of their state.
    pub fn checkpoint_states(&self) -> Vec<(u64, [u8; 32])> {
        self.items
            .iter()
            .zip(&self.outcomes)
            .filter(|(_, o)| **o == EntryOutcome::Applied)
            .filter_map(|(item, _)| point_section(&item.entry))
            .map(|c| (c.checkpoint_seq, c.state_sha256))
            .collect()
    }

    pub fn take_changes(&mut self) -> Changes {
        let mut changes = Changes {
            generation_reopened: core::mem::take(&mut self.generation_reopened),
            ..Changes::default()
        };
        for (i, before) in self.told_outcomes.iter().enumerate() {
            let now = self.outcomes[i];
            if now == *before {
                continue;
            }
            if now == EntryOutcome::BlockedCausalHistory {
                changes.blocked.push(self.items[i].entry_ref);
            } else if *before == EntryOutcome::Applied {
                changes.rolled_back.push(self.items[i].entry_ref);
            }
        }
        for (stream_id, before) in &self.told_orders {
            // A stream with nothing placed any more has no order.
            let now = self.orders.iter().find(|(id, _)| id == stream_id);
            if !now.map_or(before.is_empty(), |(_, order)| order.starts_with(before)) {
                changes.reordered_streams.push(*stream_id);
            }
        }
        self.told_outcomes = self.outcomes.clone();
        self.told_orders = self.orders.clone();
        changes
    }

    fn verify(&mut self, certificates: &dyn CertificateLookup) {
        for item in self.items.iter().chain(&self.next_geneses) {
            if let Section::Manifest(m) = &item.entry.section {
                for slot in m.members.iter().flat_map(|member| &member.devices) {
                    self.certificates
                        .keep(&slot.device_certificate_hash, certificates);
                }
            }
        }
        // The author of the close of the generation before signs this
        // generation's genesis.
        if let Some(base) = &self.base {
            self.certificates
                .keep(&base.close.device_certificate_hash, certificates);
        }
        for item in self
            .items
            .iter_mut()
            .chain(self.evidence.iter_mut())
            .chain(self.next_geneses.iter_mut())
        {
            let signatures = &mut self.signatures;
            signatures.check(item, &mut self.certificates, certificates);
        }
    }

    /// The whole generation again, from the entries given so far; and again
    /// while a closure without its anchor would spare other entries over the
    /// last good state this left than over the one it was read with. So the
    /// next call finds nothing to change that it did not bring, and a restart
    /// from the pins finds the same.
    fn evaluate(&mut self) {
        #[cfg(test)]
        {
            self.evaluations += 1;
        }
        for _ in 0..REREADS_MAX {
            let before = self.last_good.clone();
            self.evaluate_once();
            if self.spared(before.as_ref()) == self.spared(self.last_good.as_ref()) {
                break;
            }
        }
    }

    /// The heads of `good` in the chains that a closure without its anchor
    /// closes: it holds back nothing they confirm ([`Run::rights`]).
    fn spared(&self, good: Option<&Pins>) -> Vec<EntryRef> {
        if self.profile != Profile::Cloud || self.open_closures.is_empty() {
            return Vec::new();
        }
        let heads = good.iter().flat_map(|pins| &pins.chain_heads);
        let closed = |h: &&EntryRef| self.open_closures.has_prefix(&chain_key(&h.chain));
        heads.filter(closed).copied().collect()
    }

    fn evaluate_once(&mut self) {
        // No trusted genesis: nothing is applied, nothing starts the
        // generation (2b «Доверие к составу `seq 1`»).
        let Some(trusted) = self.pins.as_ref().map(|p| p.trusted_genesis) else {
            self.outcomes = vec![EntryOutcome::Waiting; self.items.len()];
            self.taken = vec![false; self.items.len()];
            self.admitted = vec![false; self.items.len()];
            return;
        };
        let ix = self.index(&trusted);
        let mut full = self.settle(&ix, None);
        let health = self.health_of(&ix, &full);
        let waits_for_manifest = self.profile == Profile::Cloud
            && (!self.waiting_for_manifests(&ix, &full).is_empty()
                || !self.proofs_of_manifests(&ix, &full).is_empty());
        let admitted: Vec<bool> = full
            .out
            .iter()
            .map(|o| *o == EntryOutcome::Applied)
            .collect();
        // The pins follow what the rules admit, as the heads do.
        let admitted_manifests = full.manifests.clone();
        let level_candidates = full.candidates.clone();
        let sealed = full.sealed;
        let close_lifted = self.pinned_close_lifted(&ix, &full).is_some();
        let runs = core::mem::take(&mut full.runs);
        let mut open_closures = Keys::default();
        // Of every run, not of the last alone: what a closure holds back on
        // the way depends on what was applied before, and so may the result.
        for &i in runs.iter().rev().flat_map(|run| run.accepted.iter().rev()) {
            let closures = manifest_section(&self.items[i].entry).map(|m| &m.closed_chains);
            for c in closures.into_iter().flatten() {
                if c.position > 0 && !anchored(&self.items, &ix.by_hash, c) {
                    let mut key = place_key(&c.chain, c.position);
                    key.extend_from_slice(&c.entry_hash);
                    open_closures.insert(key, i);
                }
            }
        }
        // A candidate of the set the pins have no place for.
        let pins_full = self.profile == Profile::OwnStore
            && self
                .pins
                .as_ref()
                .is_some_and(|p| self.fitting(&p.manifests, &level_candidates).1);
        // The cloud: before the rules accept the last manifest of the earlier
        // session, nothing but the trusted genesis acts. What came so far may
        // stand on another line, which that manifest forbids (2a «Порядок
        // прихода и закреплённый состав»).
        let unread =
            self.profile == Profile::Cloud && self.lost_of(self.pins.iter(), &admitted).is_some();
        let mut genesis = Keys::default();
        genesis.insert(trusted.to_vec(), 0);
        let pass = if matches!(health, SpaceHealth::Ok | SpaceHealth::Syncing) {
            (self.frozen, self.unread) = (None, unread);
            if unread {
                Pass {
                    taken: full.taken,
                    ..self.settle(&ix, Some(&genesis))
                }
            } else {
                full
            }
        } else if self.alarm.is_some() || self.profile == Profile::OwnStore {
            // Under the own store's alarm, its fork and its stop, only what
            // the pinned heads cover is applied, not what was applied when it
            // rose: whatever the order of arrival, a fork does not roll back
            // a pinned candidate, its closures and what stands on it, and a
            // stop applies the same whatever came first (2b «Пересчёт против
            // закреплений», «Развилка на месте состава»).
            let covered = self.pinned_cover(&ix);
            self.settle(&ix, Some(&covered))
        } else {
            // From the moment the space stops nothing new is applied and
            // nothing new acts: the run takes only what was taken then, or
            // before the restart. An entry without a place in its stream was:
            // its chain went on past it, and what was applied there stays (2a
            // «Обнаружение сокрытия»).
            let frozen = match self.frozen.take() {
                Some(frozen) => frozen,
                None => {
                    let mut taken = Keys::default();
                    for (item, _) in self.items.iter().zip(&self.taken).filter(|(_, t)| **t) {
                        taken.insert(item.entry_ref.entry_hash.to_vec(), 0);
                    }
                    taken
                }
            };
            let pass = if self.unread && unread {
                self.settle(&ix, Some(&genesis))
            } else {
                self.settle(&ix, Some(&self.kept_at_a_stop(&full, &frozen, genesis)))
            };
            self.frozen = Some(frozen);
            pass
        };
        self.held = ix.held.into_inner();
        self.outcomes = pass.out;
        self.taken = pass.taken;
        self.admitted = admitted;
        self.health = health;
        self.manifests = admitted_manifests;
        self.level_candidates = level_candidates;
        self.pins_full = pins_full;
        self.sealed = sealed;
        self.close_lifted = close_lifted;
        self.runs = if open_closures.is_empty() {
            Vec::new()
        } else {
            runs
        };
        self.open_closures = open_closures;
        self.orders = pass.orders;
        // After every field above: the pins read them. In the own store,
        // remembered only from a read that has the earlier session's
        // history back; in the cloud not while the pinned manifest is unread:
        // nothing is applied then that a closure could be held to.
        if matches!(health, SpaceHealth::Ok | SpaceHealth::Syncing)
            && !unread
            && (self.profile == Profile::Cloud || self.pins_back(&[]))
        {
            self.last_good = self.current_pins(false);
        }
        self.manifest_pending = waits_for_manifest
            || (self.profile == Profile::Cloud && self.lost_manifest().is_some());
    }

    /// The only entries that may apply in a stopped space of the cloud, by hash:
    /// the `genesis`, what was taken before the stop (`frozen`), and what the
    /// pins vouch for, which a restart does not make new (2a «Обнаружение
    /// сокрытия»). `full` is what the rules say of all that is here.
    ///
    /// A stop until an update pins what it holds back too, and the pins do not
    /// tell the two apart: there only what came before the stop applies.
    fn kept_at_a_stop(&self, full: &Pass, frozen: &Keys, genesis: Keys) -> Keys {
        let mut kept = if full.stopped {
            genesis
        } else {
            self.pinned_chains()
        };
        for (item, taken) in self.items.iter().zip(&full.taken) {
            // The pinned manifest came after the stop: what was here before
            // acts, as far as the rules take it beside that one.
            let hash = &item.entry_ref.entry_hash;
            if frozen.get(hash).is_some() && (!self.unread || *taken) {
                kept.insert(hash.to_vec(), 0);
            }
        }
        kept
    }

    /// The entries that tell of a manifest the rules do not accept yet (2a
    /// «Запись при остановке», (а) and (б)): a manifest that waits, and an
    /// entry that waits under a manifest that is not here or waits itself.
    /// `pass` is what the rules say, not what a stop lets through.
    ///
    /// A manifest the rules refuse (another start of the generation too) waits
    /// for nothing, nor does one at a place still forked, above it in the chain,
    /// or on such a manifest: that is the integrity error alone. A newer writer's
    /// manifest that is only refused is no such error (2b M-4), and what stands
    /// on it waits. One past a closure of its signer's chain is dropped, and
    /// tells of nothing, unless a manifest under it is not here: that one may
    /// be a rival of the closure's own.
    fn waiting_for_manifests(&self, ix: &Index, pass: &Pass) -> Vec<usize> {
        let out = &pass.out;
        let mut list: Vec<usize> = (0..out.len())
            .filter(|&i| {
                out[i] == EntryOutcome::Waiting && matches!(self.items[i].status, Status::Verified)
            })
            .collect();
        let dropped = |&i: &usize| ix.unplaced[i] && out[i] != EntryOutcome::Waiting;
        let told = (0..out.len()).filter(dropped);
        if list.is_empty() {
            return told.collect();
        }
        let is_manifest = |i: usize| self.items[i].entry.content_kind == entry::KIND_MANIFEST;
        // The manifest an entry names, and what the rules say of it.
        let named = |i: usize| {
            self.by_body
                .get(&self.items[i].entry.manifest_hash)
                .filter(|&j| is_manifest(j) && matches!(self.items[j].status, Status::Verified))
                .map(|j| (j, out[j]))
        };
        let position = |i: usize| self.items[i].entry_ref.position;
        // By manifest: whether it waits for something, once known.
        let mut known: Vec<Option<bool>> = vec![None; out.len()];
        // A fork that a closure ended is no error: each side was judged alone.
        // Nobody knows which entry of an open one is right, so none of them
        // waits, whichever was given first; nor does what stands above the
        // lowest one of its chain, which is cut with it or refused as stale.
        let mut forked = Keys::default();
        for &i in pass.open_forks.iter().chain(&pass.at_closures) {
            let key = chain_key(&self.items[i].entry_ref.chain);
            if forked.get(&key).is_none_or(|j| position(i) < position(j)) {
                forked.insert(key, i);
            }
        }
        let placed = |i: usize| {
            let hash = &self.items[i].entry_ref.entry_hash;
            ix.by_hash.get(hash).is_some()
        };
        let past_a_fork = |i: usize| {
            let lowest = forked.get(&chain_key(&self.items[i].entry_ref.chain));
            lowest.is_some_and(|j| position(j) <= position(i))
        };
        for (i, known) in known.iter_mut().enumerate() {
            if placed(i) && past_a_fork(i) {
                *known = Some(false);
            }
        }
        // Refused as any entry, with no integrity error, as another start or
        // a fork is.
        let only_refused =
            |i: usize| newer_manifest(&self.items[i].entry) && placed(i) && !past_a_fork(i);
        let mut waits = |start: usize| {
            let mut path = Vec::new();
            let mut at = start;
            let found = loop {
                if let Some(found) = known[at] {
                    break found;
                }
                known[at] = Some(true);
                path.push(at);
                match named(at) {
                    Some((below, EntryOutcome::Waiting)) => at = below,
                    Some((below, EntryOutcome::Rejected(code)))
                        if code != ErrorCode::LogAfterCut && !only_refused(below) =>
                    {
                        break false;
                    }
                    _ => break true,
                }
            };
            for i in path {
                known[i] = Some(found);
            }
            found
        };
        list.retain(|&i| match named(i) {
            _ if is_manifest(i) => waits(i),
            Some((manifest, EntryOutcome::Waiting)) => waits(manifest),
            Some(_) => false,
            None => true,
        });
        list.extend(told);
        list
    }

    /// The same of the entries that prove a fork: one under a manifest that is
    /// not in the log, and a manifest that is not there itself, unless a closure
    /// cuts it or the log has another entry at its place, for the side of a fork
    /// waits for nothing. Those of the log speak for themselves.
    fn proofs_of_manifests(&self, ix: &Index, pass: &Pass) -> Vec<&Item> {
        let ground = LazyCell::new(|| self.ground(ix, pass));
        let proofs = self.evidence.iter().filter(|item| {
            let entry = &item.entry;
            matches!(item.status, Status::Verified)
                && (entry.space_id, entry.log_generation) == (self.space_id, self.log_generation)
                && !self.is_here(&item.entry_ref.entry_hash, None)
                && !self.is_seq_one(entry)
        });
        let is_free = |entry: &LogEntry| {
            let place = place_key(&entry.chain, entry.position);
            ix.places.get(&place).is_none()
        };
        let tells = |entry: &LogEntry| {
            !self.is_here(&entry.manifest_hash, None)
                || entry.content_kind == entry::KIND_MANIFEST
                    && is_free(entry)
                    && !self.run_on(&ground).cut(entry)
        };
        proofs.filter(|item| tells(&item.entry)).collect()
    }

    /// The last manifest the pins hold, when it is not among those the rules
    /// accept (2a «Запись при остановке», (в)): of the earlier session, of the
    /// last whole read, which pins what a stop holds back too, or of the last
    /// sound state.
    fn lost_manifest(&self) -> Option<[u8; 32]> {
        let pins = self.pins.iter().chain(&self.kept).chain(&self.last_good);
        self.lost_of(pins, &self.admitted)
    }

    /// The last manifest of `pins`, when it is not among `admitted`.
    fn lost_of<'p>(
        &self,
        pins: impl Iterator<Item = &'p Pins>,
        admitted: &[bool],
    ) -> Option<[u8; 32]> {
        let manifests = pins.flat_map(|p| &p.manifests);
        let (_, hash) = manifests.max_by_key(|(seq, _)| *seq)?;
        let is_here = self.by_body.get(hash).is_some_and(|i| admitted[i]);
        (!is_here).then_some(*hash)
    }

    /// The own store's recount against the view's pins `P` (2b «Пересчёт
    /// против закреплений»), over the whole set: the alarm, if any, and the
    /// manifests «continue» acknowledges.
    fn recount(&self) -> (Option<Alarm>, Vec<[u8; 32]>) {
        let Some(pins) = &self.pins else {
            return (None, Vec::new());
        };
        let ix = self.index(&pins.trusted_genesis);
        let levels = self.own_levels(&ix, None, &self.seals_of(&ix));
        let mut conditions = 0;
        // Something a pinned candidate needs is not here.
        let mut missing = false;
        // `Z(P)`: the closures of the pinned manifests that are here.
        let mut pinned_closures: Vec<&Closed> = Vec::new();
        for (_, hash) in &pins.manifests {
            // Here, and a newer writer's: the space stops until an update,
            // the manifest is not lost.
            if ix
                .by_hash
                .get(hash)
                .is_some_and(|i| newer_manifest(&self.items[i].entry))
            {
                continue;
            }
            let verdict = ix.by_hash.get(hash).and_then(|i| {
                pinned_closures.extend(
                    manifest_section(&self.items[i].entry)
                        .into_iter()
                        .flat_map(|m| &m.closed_chains),
                );
                levels.verdicts[i]
            });
            match verdict {
                Some(Verdict::Candidate) => {}
                None | Some(Verdict::Waits) => {
                    conditions |= ALARM_CANDIDATE_LOST;
                    missing = true;
                }
                Some(_) => conditions |= ALARM_CANDIDATE_LOST,
            }
        }
        let candidates: Vec<&[u8; 32]> = levels
            .candidates
            .iter()
            .map(|&i| &self.items[i].entry_ref.entry_hash)
            .collect();
        let accumulated: Vec<&Closed> = levels
            .candidates
            .iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .collect();
        if pinned_closures.iter().any(|z| {
            !accumulated
                .iter()
                .any(|c| c.chain == z.chain && c.position <= z.position)
        }) {
            conditions |= ALARM_CLOSURE_LOST;
        }
        let acknowledged = |h: &[u8; 32]| pins.acknowledged.contains(h);
        // A candidate the pins have no place for is applied, not pinned. It
        // is known to this device only when it lies under a pinned chain
        // head (2b «Пересчёт», condition 3): then it is no late manifest. Not
        // fitting is no such knowledge: a manifest no pin covers is late as
        // any other.
        let covered = self.pinned_chains();
        let unpinned = |h: &[u8; 32]| {
            candidates.contains(&h)
                && !pins.manifests.iter().any(|(_, p)| p == h)
                && covered.get(h).is_some()
        };
        // Their closures are known to this device as the pinned ones are.
        pinned_closures.extend(
            levels
                .candidates
                .iter()
                .filter(|&&i| unpinned(&self.items[i].entry_ref.entry_hash))
                .filter_map(|&i| manifest_section(&self.items[i].entry))
                .flat_map(|m| &m.closed_chains),
        );
        if !self
            .late(&ix, &pinned_closures, |h| {
                acknowledged(h) || pins.manifests.iter().any(|(_, p)| p == h) || unpinned(h)
            })
            .is_empty()
        {
            conditions |= ALARM_LATE_MANIFEST;
        }
        // Past a closure of the set's candidates, no candidate: what the
        // pins of the set acknowledge.
        let extra = self.late(&ix, &accumulated, |h| {
            acknowledged(h) || candidates.contains(&h)
        });
        // A pinned head or a proof file not here: «continue» would pin less.
        missing |= !self.missing_pinned().is_empty();
        // What the pins would acknowledge does not fit: the alarm rises now,
        // not on the next read with pins that left those manifests out.
        let overflow = pins.acknowledged.len() + extra.len() > PINS_ACKNOWLEDGED_MAX;
        if overflow {
            conditions |= ALARM_LATE_MANIFEST;
        }
        let alarm = (conditions != 0).then_some(Alarm {
            conditions,
            can_continue: !missing && !overflow,
        });
        (alarm, extra)
    }

    /// The candidates of `candidates` (in the order of the levels: level,
    /// chain, position) not in `kept` that the pins have places for, as many
    /// as `candidate_limit` leaves beside `kept`; and whether a candidate is
    /// left without one (the gate `pins_full`). The limit bounds the pins
    /// only, never a verdict (2b «Закрепления»).
    fn fitting(
        &self,
        kept: &[(u64, [u8; 32])],
        candidates: &[usize],
    ) -> (Vec<(u64, [u8; 32])>, bool) {
        let mut free = self.candidate_limit.saturating_sub(kept.len());
        let mut fit = Vec::new();
        let mut left_out = false;
        for m in candidates.iter().filter_map(|&i| {
            manifest_section(&self.items[i].entry)
                .map(|m| (m.manifest_seq, self.items[i].entry_ref.entry_hash))
        }) {
            if kept.iter().any(|(_, h)| *h == m.1) || fit.contains(&m) {
                continue;
            }
            if free == 0 {
                left_out = true;
            } else {
                free -= 1;
                fit.push(m);
            }
        }
        (fit, left_out)
    }

    /// The hashes of the set's manifests in a chain `closures` close, other
    /// than seq 1 and those `skip` names, in the order of the items (rule
    /// C-2): past the closure, unless a pure self-closure; at any position,
    /// where the view's pinned heads cover another entry (a fork of the
    /// closed chain, below its closure too).
    fn late(
        &self,
        ix: &Index,
        closures: &[&Closed],
        skip: impl Fn(&[u8; 32]) -> bool,
    ) -> Vec<[u8; 32]> {
        let mut pinned_places = Keys::default();
        for j in self.pinned_chains().values() {
            let r = &self.items[j].entry_ref;
            pinned_places.insert(place_key(&r.chain, r.position), j);
        }
        self.items
            .iter()
            .filter(|item| {
                let r = &item.entry_ref;
                let forked = pinned_places
                    .get(&place_key(&r.chain, r.position))
                    .is_some_and(|j| self.items[j].entry_ref.entry_hash != r.entry_hash);
                ix.by_hash.get(&r.entry_hash).is_some()
                    && item.entry.content_kind == entry::KIND_MANIFEST
                    && !self.is_seq_one(&item.entry)
                    && !skip(&r.entry_hash)
                    && closures.iter().any(|z| {
                        let prev = manifest_section(&item.entry)
                            .and_then(|m| ix.by_hash.get(&m.prev_manifest_hash))
                            .and_then(|i| manifest_section(&self.items[i].entry));
                        z.chain == r.chain
                            && (forked
                                || (r.position > z.position
                                    && !rights::pure_self_closure(&item.entry, z, prev)))
                    })
            })
            .map(|item| item.entry_ref.entry_hash)
            .collect()
    }

    /// The entries the pins confirm: each pinned head (the earlier session's
    /// pins and, in the cloud, the last good state of this session) that is
    /// here, and its ancestors by hash as far as they are here. In the cloud
    /// the pinned manifest and its line too, though the heads above them are not
    /// here yet. In the own store the middle of a read confirms nothing: what it
    /// confirms would depend on the order of the files.
    fn confirmed(&self, ix: &Index) -> Keys {
        if self.profile == Profile::OwnStore {
            return self.ancestors(ix, self.pins.iter());
        }
        let mut set = self.pinned_cover(ix);
        for r in self
            .under_the_pinned_manifest()
            .map(|i| self.items[i].entry_ref)
        {
            self.add_ancestors(ix, &mut set, &r.chain, r.entry_hash);
        }
        for head in self.last_good.iter().flat_map(|p| &p.chain_heads) {
            self.add_ancestors(ix, &mut set, &head.chain, head.entry_hash);
        }
        set
    }

    /// The pinned heads of `pins` that are here, and their ancestors by hash.
    fn ancestors<'p>(&self, ix: &Index, pins: impl Iterator<Item = &'p Pins>) -> Keys {
        let mut set = Keys::default();
        for head in pins.flat_map(|p| &p.chain_heads) {
            self.add_ancestors(ix, &mut set, &head.chain, head.entry_hash);
        }
        set
    }

    /// `hash`, if it is here in `chain`, and the entries under it.
    fn add_ancestors(&self, ix: &Index, set: &mut Keys, chain: &ChainId, hash: [u8; 32]) {
        let mut at = hash;
        while let Some(i) = ix.by_hash.get(&at) {
            let item = &self.items[i];
            if item.entry_ref.chain != *chain
                || !matches!(item.status, Status::Verified)
                || set.get(&at).is_some()
            {
                break;
            }
            set.insert(at.to_vec(), i);
            at = item.entry.prev_entry_hash;
        }
    }

    /// What the view's pins cover: the pinned heads and their ancestors,
    /// and each pinned manifest that is here with the entries under it in
    /// its chain. A pinned candidate no head covers (two candidates at one
    /// place: the head takes one) is pinned all the same, and a fork
    /// elsewhere does not roll it back (2b «Возврат пропавшего файла»).
    fn pinned_cover(&self, ix: &Index) -> Keys {
        let mut set = self.ancestors(ix, self.pins.iter());
        for (_, hash) in self.pins.iter().flat_map(|p| &p.manifests) {
            if let Some(i) = ix.by_hash.get(hash) {
                let chain = self.items[i].entry_ref.chain;
                self.add_ancestors(ix, &mut set, &chain, *hash);
            }
        }
        set
    }

    /// The verified entries the view's pins vouch for, by hash: each pinned
    /// head that is here and the entries under it in its chain, as far as they
    /// are here; in the cloud the line of the last pinned manifest too. Read
    /// before any place is given.
    fn pinned_chains(&self) -> Keys {
        let mut set = Keys::default();
        let heads = self.pins.iter().flat_map(|p| &p.chain_heads).copied();
        for head in heads.chain(self.held_by_the_pinned_manifest()) {
            let (mut at, mut position) = (head.entry_hash, head.position);
            while let Some(i) = self.by_body.get(&at) {
                let item = &self.items[i];
                if item.entry_ref.chain != head.chain
                    || item.entry_ref.position != position
                    || !matches!(item.status, Status::Verified)
                    || set.insert(at.to_vec(), i).is_some()
                {
                    break;
                }
                position = position.saturating_sub(1);
                at = item.entry.prev_entry_hash;
            }
        }
        set
    }

    /// The cloud: the last pinned manifest and those under it, as far as they
    /// are here, by item.
    fn under_the_pinned_manifest(&self) -> impl Iterator<Item = usize> {
        let pins = self.pins.iter().filter(|_| self.profile == Profile::Cloud);
        let last = pins.flat_map(|p| &p.manifests).max_by_key(|(seq, _)| *seq);
        let here = |hash: &[u8; 32]| {
            let i = self.by_body.get(hash)?;
            let is_verified = matches!(self.items[i].status, Status::Verified);
            (is_verified && manifest_section(&self.items[i].entry).is_some()).then_some(i)
        };
        core::iter::successors(last.and_then(|(_, hash)| here(hash)), move |&i| {
            here(&manifest_section(&self.items[i].entry)?.prev_manifest_hash)
        })
    }

    /// The manifests of that line, and the entries their closures name. The pins
    /// hold no head of a chain that the last manifest names no more; the closure
    /// under it holds the chain (2b «Закрепления»).
    fn held_by_the_pinned_manifest(&self) -> Vec<EntryRef> {
        let mut line = Vec::new();
        let mut above: &[Closed] = &[];
        for i in self.under_the_pinned_manifest() {
            line.push(self.items[i].entry_ref);
            let closed = self.closures_in(i);
            for c in closed {
                // Most are those of the manifest above it.
                let told = above.binary_search_by_key(&c.chain, |a| a.chain);
                if !told.is_ok_and(|k| above[k] == *c) {
                    line.push(c.anchor());
                }
            }
            above = closed;
        }
        line
    }

    /// Where the chain of manifests each verified entry names leads (2b
    /// «Доверие к составу `seq 1`»): to the trusted genesis, to another
    /// manifest of seq 1, or to a manifest not given yet. A newer writer's
    /// manifest is a node like any other (2b M-4): what stands on it takes
    /// its place and stops with it. By item, with the `verified_at` of the last
    /// of the entry and the manifests under it to be verified: since when it
    /// leads there. The lineage of each manifest is followed once.
    fn lineages(&self, trusted: &[u8; 32]) -> Vec<(Lineage, usize)> {
        let mut manifests = Keys::default();
        for (i, item) in self.items.iter().enumerate() {
            if matches!(item.status, Status::Verified)
                && item.entry.space_id == self.space_id
                && item.entry.log_generation == self.log_generation
                && matches!(item.entry.section, Section::Manifest(_))
            {
                manifests.insert(item.entry_ref.entry_hash.to_vec(), i);
            }
        }
        // By manifest item: its lineage, once known.
        let mut known: Vec<Option<(Lineage, usize)>> = vec![None; self.items.len()];
        let lineage_of = |start: usize, known: &mut Vec<Option<(Lineage, usize)>>| {
            let mut path: Vec<usize> = Vec::new();
            let mut at = Some(start);
            let (found, mut since) = loop {
                let Some(i) = at else {
                    break (Lineage::Unknown, 0);
                };
                if let Some(found) = known[i] {
                    break found;
                }
                if path.contains(&i) {
                    break (Lineage::Unknown, 0);
                }
                path.push(i);
                let item = &self.items[i];
                if self.is_seq_one(&item.entry) {
                    let is_trusted = item.entry_ref.entry_hash == *trusted;
                    break if is_trusted {
                        (Lineage::Trusted, 0)
                    } else {
                        (Lineage::Foreign, 0)
                    };
                }
                // A manifest of seq 1 on another anchor: the start of another
                // attempt of this generation (2b «Повторное открытие»).
                if matches!(&item.entry.section, Section::Manifest(m) if m.manifest_seq == 1) {
                    break (Lineage::Foreign, 0);
                }
                // A newer writer's manifest is a node too: what stands on it
                // is of its lineage and waits for an update with it.
                at = match &item.entry.section {
                    Section::Manifest(m) => manifests.get(&m.prev_manifest_hash),
                    _ => None,
                };
            };
            for i in path.into_iter().rev() {
                since = since.max(self.items[i].verified_at);
                known[i] = Some((found, since));
            }
            (found, since)
        };
        (0..self.items.len())
            .map(|i| {
                let item = &self.items[i];
                if manifests.get(&item.entry_ref.entry_hash).is_some() {
                    lineage_of(i, &mut known)
                } else {
                    match manifests.get(&item.entry.manifest_hash) {
                        Some(m) => {
                            let (lineage, since) = lineage_of(m, &mut known);
                            (lineage, since.max(item.verified_at))
                        }
                        None => (Lineage::Unknown, 0),
                    }
                }
            })
            .collect()
    }

    /// The entries by hash and by place, once per evaluation. Only an entry
    /// under the trusted genesis takes a place (2b «Доверие к составу
    /// `seq 1`»).
    fn index(&self, trusted: &[u8; 32]) -> Index {
        let lineages = self.lineages(trusted);
        // Asked only where two entries claim one place.
        let pinned = LazyCell::new(|| self.pinned_chains());
        let mut ix = Index {
            out: vec![EntryOutcome::Waiting; self.items.len()],
            by_hash: Keys::default(),
            places: Keys::default(),
            proof_only: Keys::default(),
            chains: Vec::new(),
            chain_index: Keys::default(),
            integrity: None,
            forks: Vec::new(),
            unplaced: vec![false; self.items.len()],
            confirmed: Keys::default(),
            newer: Vec::new(),
            held: RefCell::new(self.held.clone()),
        };
        for (i, item) in self.items.iter().enumerate() {
            let r = &item.entry_ref;
            let place = place_key(&r.chain, r.position);
            match item.status {
                Status::Unverified => continue,
                // An entry its verification refused (its signature, its bytes
                // or another device's certificate) speaks for no one: it takes
                // no place.
                Status::Invalid(code) => {
                    ix.out[i] = EntryOutcome::Rejected(code);
                    continue;
                }
                Status::Verified
                    if item.entry.space_id != self.space_id
                        || item.entry.log_generation != self.log_generation =>
                {
                    ix.out[i] = EntryOutcome::Rejected(ErrorCode::LogChainMismatch);
                    ix.integrity.get_or_insert(ErrorCode::LogChainMismatch);
                    continue;
                }
                // Another genesis, or what stands on one: in the cloud the
                // server served another start, an integrity error, whatever
                // anchor the start names (the server refuses a manifest of
                // seq 1 on another anchor too); in the own store it is
                // discarded. It takes no place, but a signed equivocation of
                // a segment key proves a fork whatever manifest its entries
                // name (2a), so it stays a proof.
                Status::Verified if lineages[i].0 == Lineage::Foreign => {
                    let start = self.is_seq_one(&item.entry)
                        || matches!(&item.entry.section,
                            Section::Manifest(m) if m.manifest_seq == 1);
                    match self.profile {
                        Profile::Cloud if start => {
                            ix.out[i] = EntryOutcome::Rejected(ErrorCode::ManifestFork);
                            ix.integrity.get_or_insert(ErrorCode::ManifestFork);
                        }
                        Profile::Cloud => {}
                        Profile::OwnStore => ix.out[i] = EntryOutcome::Discarded,
                    }
                    ix.proof_only.insert(r.entry_hash.to_vec(), i);
                    continue;
                }
                // Its manifests are not all here: it waits, with no place,
                // but it can prove a fork.
                Status::Verified if lineages[i].0 == Lineage::Unknown => {
                    ix.unplaced[i] = true;
                    ix.proof_only.insert(r.entry_hash.to_vec(), i);
                    continue;
                }
                Status::Verified => {
                    ix.by_hash.insert(r.entry_hash.to_vec(), i);
                    // Two entries at one place: a fork, unless a closure
                    // below it ends up cutting both. In the own store,
                    // whatever the order of arrival, the place goes to the
                    // entry the pinned heads cover, else to a manifest, else
                    // to the smaller hash (2b «Развилка на месте состава»);
                    // in the cloud to the entry the pins vouch for too,
                    // else the first one that could take it keeps it: one that
                    // was applied there is not overwritten (2a «Развилка»),
                    // though another was given before it.
                    let rank = |j: usize| {
                        let item = &self.items[j];
                        (
                            pinned.get(&item.entry_ref.entry_hash).is_none(),
                            manifest_section(&item.entry).is_none(),
                            item.entry_ref.entry_hash,
                        )
                    };
                    let since = |j: usize| (rank(j).0, lineages[j].1);
                    let goes_first = |h: usize| match self.profile {
                        Profile::Cloud => since(i) < since(h),
                        Profile::OwnStore => rank(i) < rank(h),
                    };
                    match ix.places.get(&place) {
                        Some(h) if goes_first(h) => {
                            ix.forks.push(h);
                            ix.places.insert(place, i);
                        }
                        Some(_) => ix.forks.push(i),
                        None => {
                            ix.places.insert(place, i);
                        }
                    }
                }
            }
            if ix.chain_index.get(&chain_key(&r.chain)).is_none() {
                ix.chain_index.insert(chain_key(&r.chain), ix.chains.len());
                ix.chains.push(r.chain);
            }
        }
        ix.confirmed = self.confirmed(&ix);
        ix.newer = self.newer_manifests(&ix.by_hash);
        ix
    }

    /// The whole generation, by the profile's order of decisions.
    ///
    /// In the own store nobody refuses an entry, so the order is part of the
    /// rules (2a «Профиль „своё хранилище“»), and every step is a function
    /// of the set of entries alone:
    ///
    /// 1. the manifests, level by level: the candidates and their closures
    ///    (`own_levels`), read from nothing but the levels below and the
    ///    manifest's own branch;
    /// 2. the entries, with every candidate's closures holding from the
    ///    start; a fork of checkpoints goes to the smaller hash;
    /// 3. the generation close: of the closes that apply with the checkpoints
    ///    under them going first at their levels, the one with the smallest
    ///    hash. A closure of step 1 cuts a close and its checkpoints like any
    ///    entry, so a closure beats a close, never the reverse.
    fn settle(&self, ix: &Index, allowed: Option<&Keys>) -> Pass {
        if self.profile != Profile::OwnStore {
            return self.settle_cloud(ix, allowed);
        }
        let levels = self.own_levels(ix, allowed, &Seals::default());
        let mut waiting: Option<Pass> = None;
        let closes = self.sealing_closes(ix);
        let mut closes: Vec<(usize, Option<bool>)> =
            closes.into_iter().map(|k| (k, None)).collect();
        for n in 0..closes.len() {
            let k = closes[n].0;
            let (mut trial, sealed) = self.trial(ix, allowed, &levels, k, true);
            match trial.out[k] {
                // A close above another one that holds, of its author or
                // sealed by it, does not act (2b «Печать цепочки»: a device
                // that closed or sealed cannot lift the close).
                EntryOutcome::Applied if self.barred(ix, allowed, &levels, &mut closes, k) => {}
                EntryOutcome::Applied => {
                    trial.sealed = sealed.then_some(k);
                    return trial;
                }
                // Its checkpoints still wait for something: it keeps their
                // levels for them, and whatever does not wait goes on. Its
                // seals act only once it applies.
                EntryOutcome::Waiting if waiting.is_none() => {
                    waiting = Some(self.trial(ix, allowed, &levels, k, false).0);
                }
                _ => {}
            }
        }
        waiting.unwrap_or_else(|| {
            self.settle_points(ix, allowed, &levels, &Keys::default(), CloseRule::Unsealed)
        })
    }

    /// The trial of the close `k` (an item): the run that may apply only
    /// it, its checkpoints first. When `whole`, as if it applied: they hold
    /// their levels, and its seals act (and whether any did).
    fn trial(
        &self,
        ix: &Index,
        allowed: Option<&Keys>,
        levels: &Levels,
        k: usize,
        whole: bool,
    ) -> (Pass, bool) {
        let mut prefer = Keys::default();
        let mut at = self.items[k].entry.checkpoint_ref;
        while let Some(hash) = at {
            let Some(j) = ix.by_hash.get(&hash) else {
                break;
            };
            let Some(section) = point_section(&self.items[j].entry) else {
                break;
            };
            if prefer.insert(hash.to_vec(), j).is_some() || section.checkpoint_seq <= 1 {
                break;
            }
            at = Some(section.prev_checkpoint_hash);
        }
        // The seals of this close act in its trial, once the genesis of
        // `g + 1` it anchors is here: above one, only a closing manifest
        // is a candidate (2b «Печать цепочки»).
        let (acting, close) = if whole {
            (self.acting_seals(ix, k), CloseRule::Holds(k))
        } else {
            (Seals::default(), CloseRule::Only(k))
        };
        if acting.at.is_empty() {
            let pass = self.settle_points(ix, allowed, levels, &prefer, close);
            return (pass, false);
        }
        let sealed = self.own_levels(ix, allowed, &acting);
        let pass = self.settle_points(ix, allowed, &sealed, &prefer, close);
        (pass, true)
    }

    /// The close `k` stands in its author's chain above another close that
    /// holds, its author's own or one that the chain sealed (2b «Соперничающее
    /// закрытие»). One holds that applies in its own trial and is not barred
    /// itself. The author's own needs no seal, for it is the last entry of its
    /// chain. Neither needs the genesis of `g + 1`: one that comes late would lift
    /// the close above, which others sealed meanwhile. The chain of a close names
    /// all that is under it, so no two bar each other and this ends; `closes`
    /// keeps the answer for each.
    fn barred(
        &self,
        ix: &Index,
        allowed: Option<&Keys>,
        levels: &Levels,
        closes: &mut [(usize, Option<bool>)],
        k: usize,
    ) -> bool {
        let close = &self.items[k].entry_ref;
        let mut below: Vec<(u64, usize)> = (0..closes.len())
            .filter_map(|n| {
                let other = &self.items[closes[n].0].entry_ref;
                let mut places = self.seals_at(ix, closes[n].0);
                places.push((other.chain, other.position));
                let places = places.iter().filter(|(c, _)| *c == close.chain);
                let lowest = places.map(|(_, p)| *p).min()?;
                (lowest < close.position).then_some((lowest, n))
            })
            .collect();
        // The lowest first: what bars the others is known by then.
        below.sort_unstable();
        below.into_iter().any(|(_, n)| {
            let (other, known) = closes[n];
            let holds = known.unwrap_or_else(|| {
                let applies = self.trial(ix, allowed, levels, other, true).0.out[other]
                    == EntryOutcome::Applied;
                applies && !self.barred(ix, allowed, levels, closes, other)
            });
            closes[n].1 = Some(holds);
            holds
        })
    }

    /// The seals that act in the trial of the close `k` (an item): all of its
    /// seals, when the genesis of `g + 1` it anchors is here. A seal acts only
    /// while its close does, so only in that close's trial (2b «Печать цепочки»).
    fn acting_seals(&self, ix: &Index, k: usize) -> Seals {
        if self.genesis_of(k).is_none() {
            return Seals::default();
        }
        Seals {
            at: self.seals_at(ix, k),
            author: Some(self.items[k].entry.chain),
        }
    }

    /// The places of the seals of the close `k` (an item): every verified seal
    /// at its place that names `k` with `k`'s checkpoint.
    fn seals_at(&self, ix: &Index, k: usize) -> Vec<(ChainId, u64)> {
        let close = &self.items[k];
        self.items
            .iter()
            .enumerate()
            .filter(|(i, item)| {
                let r = &item.entry_ref;
                ix.places.get(&place_key(&r.chain, r.position)) == Some(*i)
                    && item.entry.checkpoint_ref == close.entry.checkpoint_ref
                    && matches!(&item.entry.section, Section::ChainSeal(x) if *x == close.entry_ref)
            })
            .map(|(_, item)| (item.entry_ref.chain, item.entry_ref.position))
            .collect()
    }

    /// The seals that acted over the whole set, for the levels read
    /// outside a settle.
    fn seals_of(&self, ix: &Index) -> Seals {
        self.sealed
            .map(|k| self.acting_seals(ix, k))
            .unwrap_or_default()
    }

    /// The generation closes that may seal their checkpoint: each stands
    /// right after the checkpoint it names, in its chain (2a
    /// «generation-close»). In the order of their hashes: the tie of two
    /// closes that apply goes to the smaller one.
    fn sealing_closes(&self, ix: &Index) -> Vec<usize> {
        let mut closes: Vec<usize> = (0..self.items.len())
            .filter(|&i| {
                let item = &self.items[i];
                item.entry.content_kind == entry::KIND_GENERATION_CLOSE
                    && ix.by_hash.get(&item.entry_ref.entry_hash).is_some()
                    && item.entry.checkpoint_ref == Some(item.entry.prev_entry_hash)
                    && ix
                        .by_hash
                        .get(&item.entry.prev_entry_hash)
                        .is_some_and(|j| {
                            let point = &self.items[j];
                            point_section(&point.entry).is_some()
                                && point.entry_ref.chain == item.entry_ref.chain
                                && point.entry_ref.position.checked_add(1)
                                    == Some(item.entry_ref.position)
                        })
            })
            .collect();
        closes.sort_by_key(|&i| self.items[i].entry_ref.entry_hash);
        closes
    }

    /// The own store's entries to their fixed point, then again with the
    /// checkpoints that wait for anything but a sibling set aside: they hold
    /// no sibling back (2a «Развилка контрольных точек»), until the set of
    /// those stops growing.
    fn settle_points(
        &self,
        ix: &Index,
        allowed: Option<&Keys>,
        levels: &Levels,
        prefer: &Keys,
        close: CloseRule,
    ) -> Pass {
        let mut stuck = Keys::default();
        loop {
            let order = Order {
                levels: Some(levels),
                stuck: &stuck,
                prefer,
                close,
            };
            let pass = self.walk(ix, &levels.candidates, allowed, &order);
            let before = stuck.len();
            for &i in &pass.waiting_points {
                stuck.insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
            }
            if stuck.len() == before {
                return pass;
            }
        }
    }

    /// The cloud's rules to their fixed point, with the closures of the
    /// accepted manifests known from the start, so an entry past a cut never
    /// counts (its `op_id` included).
    fn settle_cloud(&self, ix: &Index, allowed: Option<&Keys>) -> Pass {
        let none = Keys::default();
        let order = Order {
            levels: None,
            stuck: &none,
            prefer: &none,
            close: CloseRule::Served,
        };
        // Each run is given the manifests the one before it accepted. They
        // are one line from the genesis, so there are not many different
        // sets, and the runs come to one that was accepted before.
        let mut runs: Vec<CloudRun> = Vec::new();
        let mut before: Option<Pass> = None;
        let (mut pass, same) = loop {
            let given = runs.last().map_or(&[][..], |run| &run.accepted);
            let mut pass = self.walk(ix, given, allowed, &order);
            let accepted = pass.manifests.clone();
            let same = runs.iter().position(|run| run.accepted == accepted);
            let refused = core::mem::take(&mut pass.refused);
            runs.push(CloudRun { accepted, refused });
            if let Some(same) = same {
                break (pass, same);
            }
            before = Some(pass);
        };
        // The runs after that one, up to the last, go round.
        let last = runs.len() - 1;
        if same + 1 == last {
            pass.runs = runs;
            return pass;
        }
        // They are read as one: which of them comes last tells nothing. The
        // last two are here, and a round is seldom longer.
        if let Some(other) = &before {
            pass.agree(other, ix);
        }
        for run in &runs[same..last - 2] {
            pass.agree(&self.walk(ix, &run.accepted, allowed, &order), ix);
        }
        pass.runs = runs;
        // A closure whose anchor has not come makes what it holds back flip
        // with the manifests that close. Without one, closures undo each
        // other: no sound state.
        let unknown_anchor = pass
            .manifests
            .iter()
            .chain(&pass.alternating)
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .any(|c| c.position > 0 && ix.by_hash.get(&c.entry_hash).is_none());
        if !unknown_anchor {
            pass.integrity.get_or_insert(ErrorCode::LogAfterCut);
            // The error of the round, whatever its runs found.
            pass.broken = vec![pass.alternating.clone()];
        }
        pass
    }

    /// One run over the chains, given the closures already known.
    fn walk(
        &self,
        ix: &Index,
        closing: &[usize],
        allowed: Option<&Keys>,
        order: &Order<'_>,
    ) -> Pass {
        let (stuck, prefer) = (order.stuck, order.prefer);
        let mut out = ix.out.clone();
        let candidates: &[usize] = order.levels.map_or(&[], |l| &l.candidates);
        // A candidate that another entry keeps from its place is applied all
        // the same: its outcome is its candidacy, wherever it stands.
        for &m in candidates {
            let r = &self.items[m].entry_ref;
            if ix.places.get(&place_key(&r.chain, r.position)) != Some(m) {
                out[m] = EntryOutcome::Applied;
            }
        }
        let mut integrity: Option<ErrorCode> = None;
        let mut forked = false;
        let mut open_forks = Vec::new();
        let mut at_closures = Vec::new();
        let mut broken = Vec::new();
        let chains = &ix.chains;
        let chain_order = ix.chain_index.values();

        // Every chain from its first position, again and again until nothing
        // moves: a manifest accepted in one chain lets others go on.
        let mut next = vec![1u64; chains.len()];
        let mut refused: Vec<Option<ErrorCode>> = vec![None; chains.len()];
        // A discarded manifest holds its author's chain where it is.
        let mut halted = vec![false; chains.len()];
        // Where an unknown control kind stopped the chain.
        let mut stop_at: Vec<Option<u64>> = vec![None; chains.len()];
        // Each stop: its entry, and the newer writer's manifest it stands on.
        let mut stops: Vec<(usize, usize, Option<usize>)> = Vec::new();
        // The newer writers' manifests that stand at their chain's stop:
        // they passed the rules up to their unknown kind (2b M-4).
        let mut newer_stopped = Keys::default();
        let mut last_seq = vec![0u64; chains.len()];
        // The own store's candidates act from the start, whatever the walk
        // makes of their chains: the levels decided them.
        let mut manifests: Vec<usize> =
            order.levels.map_or_else(Vec::new, |l| l.candidates.clone());
        let mut manifest_index = Keys::default();
        for &m in &manifests {
            manifest_index.insert(self.items[m].entry_ref.entry_hash.to_vec(), m);
        }
        let mut closures = self.closures_of(closing);
        self.add_closures(&mut closures, &manifests);
        let mut accepted = self.closures_of(&manifests);
        let mut ops = Keys::default();
        let mut points: Vec<usize> = Vec::new();
        let mut covered = Covered::default();
        let mut grown = Grown::new(&ix.held);
        let mut last_point = vec![0u64; chains.len()];
        // The own store's main branch; empty in the cloud.
        let mut main = self.main_branch(&manifests);
        let mut close: Option<Closing> = None;
        let mut behind_sibling = Keys::default();
        // The manifests of the run, by item; the last place is for one that is
        // not here. Until the manifest an entry names is there, its chain
        // waits, whatever else the walk accepts: it is not asked every round.
        let not_here = self.items.len();
        let mut acts = vec![false; not_here + 1];
        for &m in &manifests {
            acts[m] = true;
        }
        let mut waits_for: Vec<Option<usize>> = vec![None; chains.len()];
        let mut moved = true;
        while moved {
            moved = false;
            for &c in &chain_order {
                let waits = waits_for[c].is_some_and(|m| !acts[m]);
                if waits && !cfg!(test) {
                    continue;
                }
                while !halted[c] && stop_at[c].is_none() {
                    let place = place_key(&chains[c], next[c]);
                    let Some(i) = ix.places.get(&place) else {
                        break;
                    };
                    if order.levels.is_none() && manifest_section(&self.items[i].entry).is_some() {
                        grown.read_signer(&chains[c], next[c], |position| {
                            let i = ix.places.get(&place_key(&chains[c], position))?;
                            Some(&self.items[i].entry)
                        });
                    }
                    let run = Run {
                        items: &self.items,
                        by_hash: &ix.by_hash,
                        places: &ix.places,
                        proof_only: &ix.proof_only,
                        manifests: &manifests,
                        manifest_index: &manifest_index,
                        closures: &closures,
                        accepted: &accepted,
                        allowed,
                        confirmed: &ix.confirmed,
                        points: &points,
                        covered: &covered,
                        main: &main,
                        decided: &out,
                        stuck,
                        prefer,
                        close: order.close,
                    };
                    // In the own store the levels decided the manifest, and
                    // what became of the entries before it in its chain does
                    // not take its candidacy (2a «Развилка составов»).
                    let verdict = order.levels.and_then(|l| l.verdicts[i]);
                    let decision = match (verdict, refused[c]) {
                        (Some(Verdict::Candidate), _) => Decision::Apply {
                            seq: run
                                .named(&self.items[i].entry.manifest_hash)
                                .map_or(0, |m| m.manifest_seq),
                            kind: Applied::Manifest,
                        },
                        (Some(Verdict::Refused(code)), _) => Decision::Reject(code),
                        (Some(Verdict::Forked), _) => Decision::Integrity(ErrorCode::LogFork),
                        (Some(Verdict::Discarded), _) => Decision::Discard,
                        (Some(Verdict::Waits), _) => Decision::Wait,
                        // A refusal holds for the rest of the chain. But in the
                        // cloud a closure that does not cut a manifest does not
                        // hide it by cutting an entry under it either; and a
                        // control entry this version cannot read is judged by
                        // itself: what is refused under it may be good by the
                        // newer rules.
                        (None, code) => self
                            .by_chain(&run, ix, i, code, order.levels)
                            .unwrap_or_else(|| {
                                self.decide(&run, &grown, i, (last_seq[c], last_point[c]), &ops)
                            }),
                    };
                    let decision = self.served_manifest(&run, i, decision);
                    // Under a newer writer's manifest, directly or through
                    // manifests not accepted: the entry stops only when that
                    // manifest stands at its chain's stop; refused, cut or
                    // not decided yet, the entry waits as any other.
                    let entry = &self.items[i].entry;
                    let under = match decision {
                        Decision::Wait if run.named(&entry.manifest_hash).is_none() => {
                            let named = ix.by_hash.get(&entry.manifest_hash);
                            let newer = named.and_then(|j| ix.newer[j]);
                            #[cfg(test)]
                            assert_eq!(
                                newer,
                                self.newer_under(
                                    &ix.by_hash,
                                    &manifest_index,
                                    &entry.manifest_hash
                                )
                            );
                            newer
                        }
                        _ => None,
                    };
                    let decision = match under {
                        Some(n)
                            if newer_stopped
                                .get(&self.items[n].entry_ref.entry_hash)
                                .is_some() =>
                        {
                            Decision::Stop
                        }
                        _ => decision,
                    };
                    #[cfg(test)]
                    assert!(!waits || matches!(decision, Decision::Wait));
                    if matches!(decision, Decision::Wait)
                        && (verdict.is_none() && refused[c].is_none())
                        && (under.is_none() && run.named(&entry.manifest_hash).is_none())
                    {
                        let named = ix.by_hash.get(&entry.manifest_hash);
                        waits_for[c] = Some(named.unwrap_or(not_here));
                    }
                    // Why a checkpoint waits is read from its last decision:
                    // one that waited for a sibling and now waits for
                    // something else holds no sibling back.
                    if !matches!(decision, Decision::WaitForSibling) {
                        behind_sibling.remove(&self.items[i].entry_ref.entry_hash);
                    }
                    match decision {
                        Decision::Wait => break,
                        Decision::WaitForSibling => {
                            behind_sibling.insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                            break;
                        }
                        Decision::Stop => {
                            stop_at[c] = Some(next[c]);
                            stops.push((c, i, under));
                            if newer_manifest(&self.items[i].entry) {
                                newer_stopped
                                    .insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                            }
                            // What stands on it, in a chain walked before,
                            // stops with it on the next round.
                            moved = true;
                            break;
                        }
                        Decision::Discard => {
                            out[i] = EntryOutcome::Discarded;
                            halted[c] = true;
                            break;
                        }
                        Decision::Skip(outcome) => out[i] = outcome,
                        Decision::Reject(code) => {
                            out[i] = EntryOutcome::Rejected(code);
                            refused[c] = Some(code);
                        }
                        Decision::Integrity(code) => {
                            out[i] = EntryOutcome::Rejected(code);
                            refused[c] = Some(code);
                            integrity.get_or_insert(code);
                            if code == ErrorCode::LogFork {
                                forked = true;
                                at_closures.push(i);
                            } else {
                                broken.push(i);
                            }
                        }
                        Decision::Apply { seq, kind } => {
                            out[i] = EntryOutcome::Applied;
                            let entry = &self.items[i].entry;
                            // A manifest of another branch is not counted.
                            if !off_main(&main, &manifest_index, &entry.manifest_hash) {
                                last_seq[c] = seq;
                            }
                            if let Some(named) = &entry.checkpoint_ref
                                && let Some(section) = self.point_named(&points, named)
                            {
                                last_point[c] = section.checkpoint_seq;
                            }
                            ops.insert(
                                op_key(&OpRef {
                                    device_id: entry.chain.device_id,
                                    op_id: entry.op_id,
                                }),
                                i,
                            );
                            match kind {
                                Applied::Entry => {}
                                // The own store's levels listed it already.
                                Applied::Manifest if order.levels.is_some() => {}
                                Applied::Manifest => {
                                    manifest_index
                                        .insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                                    manifests.push(i);
                                    acts[i] = true;
                                    #[cfg(test)]
                                    assert_eq!(
                                        manifest_section(entry).map(|m| m.manifest_seq),
                                        Some(manifests.len() as u64),
                                        "one line from seq 1"
                                    );
                                    self.add_closures(&mut closures, &[i]);
                                    self.add_closures(&mut accepted, &[i]);
                                    if let Some(section) = manifest_section(entry) {
                                        grown.manifest(&self.items[i].entry_ref, section);
                                    }
                                }
                                Applied::Point(added) => {
                                    if let Some(step) = added.step {
                                        grown.held.borrow_mut().note(i, step);
                                    }
                                    points.push(i);
                                    covered.take(*added);
                                    if let Some(section) = point_section(entry) {
                                        grown.point(&self.items[i].entry_ref, &section.frontier);
                                    }
                                }
                                // Of the last checkpoint, whose set is at hand.
                                Applied::Close => {
                                    close = points.last().map(|&point| Closing {
                                        at: i,
                                        point,
                                        kept: covered.hashes().clone(),
                                    });
                                }
                            }
                        }
                    }
                    next[c] += 1;
                    moved = true;
                }
            }
        }

        let refused_in_place = self
            .items
            .iter()
            .zip(&out)
            .map(|(item, o)| {
                matches!(o, EntryOutcome::Rejected(_)) && matches!(item.status, Status::Verified)
            })
            .collect();

        // Which checkpoints wait for more than a sibling, before the close cuts
        // any: one it cuts was waited for as well. What is past a closure holds
        // nothing back anyway.
        let waiting_points = (0..self.items.len())
            .filter(|&i| {
                let item = &self.items[i];
                out[i] == EntryOutcome::Waiting
                    && point_section(&item.entry).is_some()
                    && behind_sibling.get(&item.entry_ref.entry_hash).is_none()
                    && !closures.cuts(&item.entry_ref)
            })
            .collect();

        // Nothing past the frontier of the generation's last checkpoint
        // counts in this generation (2a «generation-close»).
        if let Some(Closing { at, point, kept }) = close {
            let run = Run {
                items: &self.items,
                by_hash: &ix.by_hash,
                places: &ix.places,
                proof_only: &ix.proof_only,
                manifests: &manifests,
                manifest_index: &manifest_index,
                closures: &closures,
                accepted: &accepted,
                allowed,
                confirmed: &ix.confirmed,
                points: &points,
                covered: &covered,
                main: &main,
                decided: &[],
                stuck,
                prefer,
                close: order.close,
            };
            let under_it = self.manifests_under(&kept, [point, at], &manifest_index);
            for (i, item) in self.items.iter().enumerate() {
                if i == at
                    || i == point
                    || kept.get(&item.entry_ref.entry_hash).is_some()
                    || under_it[i]
                    || self.stands_past_the_frontier(ix, at, candidates, i)
                {
                    continue;
                }
                if matches!(out[i], EntryOutcome::Applied | EntryOutcome::Waiting)
                    && matches!(item.status, Status::Verified)
                {
                    // Unless a closure of a manifest cuts it, an honest
                    // server holds nothing past the final frontier: that is
                    // below what it served. What waits may be a revocation.
                    if self.profile == Profile::Cloud && !run.cut(&item.entry) {
                        integrity.get_or_insert(ErrorCode::CheckpointMismatch);
                        broken.push(i);
                    }
                    out[i] = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
                }
            }
            // What the close cut is no manifest or checkpoint of the run.
            // (An own store's candidate may still wait in its chain.)
            manifests.retain(|&m| matches!(out[m], EntryOutcome::Applied | EntryOutcome::Waiting));
            points.retain(|&p| out[p] == EntryOutcome::Applied);
            manifest_index = Keys::default();
            for &m in &manifests {
                manifest_index.insert(self.items[m].entry_ref.entry_hash.to_vec(), m);
            }
            closures = self.closures_of(closing);
            self.add_closures(&mut closures, &manifests);
            accepted = self.closures_of(&manifests);
            main = self.main_branch(&manifests);
        }

        // Every closure the run accepted is known from here on.
        #[cfg(test)]
        {
            let hash = |&m: &usize| self.items[m].entry_ref.entry_hash;
            let hashes: Vec<[u8; 32]> = manifests.iter().map(hash).collect();
            assert!(closures.are_of(&hashes, false) && accepted.are_of(&hashes, true));
        }

        // A closure accepted after an entry was applied still binds it.
        {
            let run = Run {
                items: &self.items,
                by_hash: &ix.by_hash,
                places: &ix.places,
                proof_only: &ix.proof_only,
                manifests: &manifests,
                manifest_index: &manifest_index,
                closures: &closures,
                accepted: &accepted,
                allowed,
                confirmed: &ix.confirmed,
                points: &points,
                covered: &covered,
                main: &main,
                decided: &[],
                stuck,
                prefer,
                close: order.close,
            };
            for (i, outcome) in out.iter_mut().enumerate() {
                let entry = &self.items[i].entry;
                if *outcome == EntryOutcome::Applied
                    && entry.content_kind != entry::KIND_MANIFEST
                    && let Err(code) = run.rights(entry, &self.items[i].entry_ref.entry_hash)
                {
                    *outcome = match code {
                        ErrorCode::LogReferenceUnknown => EntryOutcome::Waiting,
                        code => EntryOutcome::Rejected(code),
                    };
                    forked |= code == ErrorCode::LogFork;
                }
            }
        }

        // A fork is gone when a closure below it cuts both entries; the one
        // that did not hold the place is cut as well. Otherwise: a fork.
        // What waits past an accepted closure never comes back: it is cut.
        {
            let run = Run {
                items: &self.items,
                by_hash: &ix.by_hash,
                places: &ix.places,
                proof_only: &ix.proof_only,
                manifests: &manifests,
                manifest_index: &manifest_index,
                closures: &closures,
                accepted: &accepted,
                allowed,
                confirmed: &ix.confirmed,
                points: &points,
                covered: &covered,
                main: &main,
                decided: &[],
                stuck,
                prefer,
                close: order.close,
            };
            for (i, item) in self.items.iter().enumerate() {
                if out[i] != EntryOutcome::Waiting || !matches!(item.status, Status::Verified) {
                    continue;
                }
                // By the levels in both profiles (rule 3): a manifest that waits
                // may be a removal, and no closure of its own level or of its
                // own hides it. In the own store that is one that awaits a file,
                // and a candidate; any closure cuts the others, for nothing else
                // would end their wait, and a newer writer's one (2b
                // «Совместимость вперёд»).
                let by_any = order.levels.is_some_and(|levels| {
                    !levels.awaits[i] && levels.verdicts[i] != Some(Verdict::Candidate)
                });
                let cut = by_any && closures.cuts(&item.entry_ref) || run.cut(&item.entry);
                if cut {
                    out[i] = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
                }
            }
            // A candidate waited in its chain for an entry that is cut now: it
            // is what it would be, had that one been refused at its place.
            for &i in order.levels.map_or(&[][..], |levels| &levels.candidates) {
                let is_cut = |&j: &usize| out[j] == EntryOutcome::Rejected(ErrorCode::LogAfterCut);
                if out[i] == EntryOutcome::Waiting
                    && let Ok(before) = self.chain_before(ix, &self.items[i].entry)
                    && before.iter().any(is_cut)
                {
                    out[i] = EntryOutcome::Applied;
                }
            }
            for &i in &ix.forks {
                let r = &self.items[i].entry_ref;
                // A fork is gone when a closure cuts both. In the cloud each of
                // them is judged as any other entry: a closure that does not
                // cut a manifest does not hide it as a side of a fork either.
                // In the own store only the entry at the place that is the
                // self-closing manifest of that very closure survives it. A
                // candidate standing behind the closure does not hold the fork
                // (2b «Развилка на месте состава»).
                let holder = ix.places.get(&place_key(&r.chain, r.position));
                let closed = match self.profile {
                    Profile::Cloud => [Some(i), holder]
                        .into_iter()
                        .flatten()
                        .all(|k| run.cut(&self.items[k].entry)),
                    Profile::OwnStore => run.closures(&r.chain).into_iter().any(|c| {
                        c.position < r.position
                            && !holder.is_some_and(|h| {
                                out[h] == EntryOutcome::Applied
                                    && rights::self_closing(&self.items[h].entry, c, &run, &run)
                            })
                    }),
                };
                if !closed {
                    forked = true;
                    integrity.get_or_insert(ErrorCode::LogFork);
                    open_forks.push(i);
                } else if !candidates.contains(&i) {
                    out[i] = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
                }
            }
        }

        let others = self.others_under_closures(ix, &manifests);
        if !others.is_empty() {
            forked = true;
            integrity.get_or_insert(ErrorCode::LogFork);
            at_closures.extend(others);
        }

        // The own device's entries cut by a closure go back to its queue (2a
        // «Закрытие»). The server may have taken one before, in the cloud: it
        // broke `cut_stale`, or lost the manifest for a while.
        if let Some(own) = self.own_device {
            // In the own store every candidate counts: a manifest that the
            // generation close cut still opened the device its segment.
            let given = match self.profile {
                Profile::Cloud => &manifests[..],
                Profile::OwnStore => candidates,
            };
            // Each segment's own certificate, as an accepted manifest names
            // it: an entry of another account under the same device id is not
            // the own device's.
            let mut slots: Vec<&DeviceSlot> = Vec::new();
            for m in self.sections(given) {
                if let Some((_, slot)) = m.device(&own)
                    && !slots.contains(&slot)
                {
                    slots.push(slot);
                }
            }
            for (i, item) in self.items.iter().enumerate() {
                let certified = |slot: &&DeviceSlot| {
                    slot.chain() == item.entry.chain
                        && slot.device_certificate_hash == item.entry.device_certificate_hash
                };
                if item.entry.chain.device_id != own || !slots.iter().any(certified) {
                    continue;
                }
                // Admitted only by a manifest off the main branch; or behind
                // such an entry in its chain; or refused while a manifest that
                // the generation close cut held the level: back to the queue,
                // to go again in the segment the main branch opens.
                if self.profile == Profile::OwnStore
                    && out[i] == EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted)
                    && ix
                        .by_hash
                        .get(&item.entry.manifest_hash)
                        .is_some_and(|m| given.contains(&m))
                {
                    out[i] = EntryOutcome::ReturnedToQueue;
                    continue;
                }
                if out[i] != EntryOutcome::Rejected(ErrorCode::LogAfterCut) {
                    continue;
                }
                // Past the frontier of a generation close there is no closure:
                // in the own store nobody refused it, so it goes back as well.
                if self.profile == Profile::OwnStore || closures.cuts(&item.entry_ref) {
                    out[i] = EntryOutcome::ReturnedToQueue;
                }
            }
        }

        // A stop holds when its entry still waits after the cuts, and so
        // does the newer writer's manifest it stands on: a stop a closure
        // cut stops nothing.
        let stands = |i: usize, under: Option<usize>| {
            out[i] == EntryOutcome::Waiting && under.is_none_or(|n| out[n] == EntryOutcome::Waiting)
        };
        let stopped = stops.iter().any(|&(_, i, under)| stands(i, under));
        // Entries a stop holds back wait for an update, not for the server:
        // the chain from the stop on, as long as it has no gap, and what names
        // one of them.
        let mut held = vec![false; out.len()];
        for &(c, i, under) in &stops {
            if !stands(i, under) {
                continue;
            }
            let mut position = self.items[i].entry_ref.position;
            let mut prev: Option<[u8; 32]> = None;
            while let Some(i) = ix.places.get(&place_key(&chains[c], position)) {
                let item = &self.items[i];
                if prev.is_some_and(|h| h != item.entry.prev_entry_hash) {
                    break;
                }
                if out[i] == EntryOutcome::Waiting {
                    held[i] = true;
                }
                prev = Some(item.entry_ref.entry_hash);
                position += 1;
            }
        }
        self.hold_what_names(ix, &out, &mut held);

        let taken = out.iter().map(|o| *o == EntryOutcome::Applied).collect();

        // The graph of each stream over the applied ordinary entries.
        let mut streams = Keys::default();
        let mut members: Vec<(Uuid, Vec<usize>)> = Vec::new();
        for (i, item) in self.items.iter().enumerate() {
            if out[i] != EntryOutcome::Applied || !in_graph(&item.entry) {
                continue;
            }
            let Section::Ordinary(section) = &item.entry.section else {
                continue;
            };
            let key = uuid_key(&section.stream_id);
            match streams.get(&key) {
                Some(at) => members[at].1.push(i),
                None => {
                    streams.insert(key, members.len());
                    members.push((section.stream_id, vec![i]));
                }
            }
        }
        // From generation 2 on, over the base: the role of a carry's author
        // in the manifest its header names, on the main branch in the own
        // store (2b «Перенос потока»).
        let run = Run {
            items: &self.items,
            by_hash: &ix.by_hash,
            places: &ix.places,
            proof_only: &ix.proof_only,
            manifests: &manifests,
            manifest_index: &manifest_index,
            closures: &closures,
            accepted: &accepted,
            allowed,
            confirmed: &ix.confirmed,
            points: &points,
            covered: &covered,
            main: &main,
            decided: &[],
            stuck,
            prefer,
            close: order.close,
        };
        let main_view = Main {
            run: &run,
            line: &main,
        };
        let owner = |e: &LogEntry| rights::owner_signed(&main_view, e);
        let base = self.resolver(&owner);
        let mut orders = Vec::new();
        for at in streams.values() {
            let (stream_id, indices) = &members[at];
            let entries: Vec<(EntryRef, &LogEntry)> = indices
                .iter()
                .map(|&i| (self.items[i].entry_ref, &self.items[i].entry))
                .collect();
            let order = order_resolved(&entries, base.as_ref());
            // It reads the whole set, and most streams have nothing blocked.
            let missing = if order.blocked.is_empty() {
                Vec::new()
            } else {
                self.waits_for_parents(ix, &out, &order, &owner)
            };
            for (blocked, waits) in order.blocked.iter().zip(missing) {
                if let Some(i) = ix.by_hash.get(&blocked.entry_hash) {
                    // A parent not given yet: the entry waits; in the cloud,
                    // past the server's head, it is blocked until the parent
                    // comes. A parent given but not in the order (refused,
                    // of another stream, a cycle): blocked.
                    out[i] = if waits && !(self.reached_head && self.profile == Profile::Cloud) {
                        EntryOutcome::Waiting
                    } else {
                        EntryOutcome::BlockedCausalHistory
                    };
                }
            }
            orders.push((
                *stream_id,
                order.placed.iter().map(|r| r.entry_hash).collect(),
            ));
        }

        // References to entries that are not here: the anchors of the
        // accepted closures, and the `seen_heads` of applied entries.
        let mut dangling = accepted
            .each(None)
            .any(|c| c.position > 0 && !anchored(&self.items, &ix.by_hash, c));
        for (i, item) in self.items.iter().enumerate() {
            if out[i] != EntryOutcome::Applied {
                continue;
            }
            for seen in &item.entry.seen_heads {
                let known = ix
                    .by_hash
                    .get(&seen.entry_hash)
                    .is_some_and(|j| self.items[j].entry_ref == *seen);
                dangling |= !known;
            }
        }

        Pass {
            out,
            taken,
            refused: refused_in_place,
            runs: Vec::new(),
            waiting_points,
            integrity,
            forked,
            open_forks,
            at_closures,
            broken: vec![broken],
            stopped,
            held,
            manifests,
            alternating: Vec::new(),
            candidates: candidates.to_vec(),
            orders,
            dangling,
            sealed: None,
        }
    }

    /// Marks what waits for an update because it names an entry that does: as
    /// its manifest, its checkpoint or the entry before it, and so on. One
    /// that names an entry that is not here too waits for the server as well,
    /// and is not marked.
    fn hold_what_names(&self, ix: &Index, out: &[EntryOutcome], held: &mut [bool]) {
        let mut queue: Vec<usize> = (0..held.len()).filter(|&i| held[i]).collect();
        if queue.is_empty() {
            return;
        }
        // By entry: those that wait and name it.
        let mut named_by: Vec<Vec<usize>> = vec![Vec::new(); out.len()];
        for (i, item) in self.items.iter().enumerate() {
            let waits = out[i] == EntryOutcome::Waiting && !held[i] && !ix.unplaced[i];
            if !waits || !matches!(item.status, Status::Verified) {
                continue;
            }
            let entry = &item.entry;
            let point = entry.checkpoint_ref.as_ref();
            for hash in [&entry.manifest_hash, &entry.prev_entry_hash]
                .into_iter()
                .chain(point)
            {
                if let Some(j) = ix.by_hash.get(hash) {
                    named_by[j].push(i);
                }
            }
        }
        let given = self.given_evidence();
        while let Some(j) = queue.pop() {
            for &i in &named_by[j] {
                if held[i] {
                    continue;
                }
                let (refs, hashes) = self.not_here(&self.items[i], &given, true);
                held[i] = refs.is_empty() && hashes.is_empty();
                if held[i] {
                    queue.push(i);
                }
            }
        }
    }

    /// Whether the own store's entry `i` applies past the frontier of the
    /// applied close `at`: a seal of that close, or a closing manifest among
    /// the `candidates` (2b «Печать цепочки»: the closures of candidates
    /// accumulate past the frontier too).
    fn stands_past_the_frontier(
        &self,
        ix: &Index,
        at: usize,
        candidates: &[usize],
        i: usize,
    ) -> bool {
        if self.profile != Profile::OwnStore {
            return false;
        }
        let close = &self.items[at];
        let entry = &self.items[i].entry;
        match &entry.section {
            Section::ChainSeal(r) => *r == close.entry_ref,
            Section::Manifest(next) => {
                candidates.contains(&i)
                    && ix
                        .by_hash
                        .get(&entry.manifest_hash)
                        .and_then(|j| manifest_section(&self.items[j].entry))
                        .is_some_and(|prev| {
                            transition::is_closing_manifest(prev, next, &close.entry.chain)
                        })
            }
            _ => false,
        }
    }

    /// By item, in the own store: the manifests that the generation's last
    /// checkpoint and its close, `ends`, and the entries of the set `kept` stand
    /// on (`manifest_hash`; a seen head is not one), and those under them. One
    /// of them may stand past a closure, where no frontier reaches it: on
    /// another branch, or on the checkpoint's own when the closure is of
    /// another; and the close may name a newer one than the checkpoint. The
    /// close leaves the set as it was, and itself, so it leaves these too (2a
    /// «generation-close»).
    fn manifests_under(&self, kept: &Keys, ends: [usize; 2], manifests: &Keys) -> Vec<bool> {
        let mut found = vec![false; self.items.len()];
        if self.profile != Profile::OwnStore {
            return found;
        }
        for (i, item) in self.items.iter().enumerate() {
            if !ends.contains(&i) && kept.get(&item.entry_ref.entry_hash).is_none() {
                continue;
            }
            let mut named = &item.entry.manifest_hash;
            while let Some(m) = manifests.get(named)
                && !found[m]
            {
                found[m] = true;
                named = &self.items[m].entry.manifest_hash;
            }
        }
        found
    }

    /// By item: the newer writer's manifest under a manifest, itself or the
    /// first one down its `prev_manifest_hash` (2b M-4: what stands on it stops
    /// with it). There is none under an accepted manifest, since those under it
    /// are accepted too.
    fn newer_manifests(&self, by_hash: &Keys) -> Vec<Option<usize>> {
        let mut newer = vec![None; self.items.len()];
        let mut read = vec![false; self.items.len()];
        for i in by_hash.values() {
            let mut line = Vec::new();
            let mut at = Some(i);
            let mut found = None;
            while let Some(j) = at {
                let Section::Manifest(m) = &self.items[j].entry.section else {
                    break;
                };
                if read[j] {
                    found = newer[j];
                    break;
                }
                line.push(j);
                if newer_manifest(&self.items[j].entry) {
                    found = Some(j);
                    break;
                }
                at = by_hash.get(&m.prev_manifest_hash);
            }
            for j in line {
                (newer[j], read[j]) = (found, true);
            }
        }
        newer
    }

    /// The newer writer's manifest under the manifest `hash`: itself, or
    /// the first one down its `prev_manifest_hash` through manifests that
    /// are here and not accepted.
    #[cfg(test)]
    fn newer_under(&self, by_hash: &Keys, accepted: &Keys, hash: &[u8; 32]) -> Option<usize> {
        let mut at = *hash;
        for _ in 0..self.items.len() {
            let j = by_hash.get(&at)?;
            let entry = &self.items[j].entry;
            if newer_manifest(entry) {
                return Some(j);
            }
            if accepted.get(&at).is_some() {
                return None;
            }
            let Section::Manifest(m) = &entry.section else {
                return None;
            };
            at = m.prev_manifest_hash;
        }
        None
    }

    /// The pinned generation close, when it is here and the run `pass`
    /// neither applies it nor waits for it. Judged once every pinned head is
    /// back: while the files are read again, what is missing may still take
    /// away what cuts the close. It may wait for what is under it.
    fn pinned_close_lifted(&self, ix: &Index, pass: &Pass) -> Option<([u8; 32], Finality)> {
        let close = self.pins.as_ref()?.generation_close?;
        let held = |i: usize| matches!(pass.out[i], EntryOutcome::Applied | EntryOutcome::Waiting);
        (self.pins_back(&pass.manifests) && ix.by_hash.get(&close.0).is_some_and(|i| !held(i)))
            .then_some(close)
    }

    /// Where the entries do not bear out the pins of an earlier session:
    /// `log_fork` for another entry at a pinned place or under it, and once the
    /// head is read `log_reference_regressed` for nothing there. A head that a
    /// closure cuts binds nobody any more ([`SpaceView::heads_let_go`]).
    fn pin_faults(&self, ix: &Index, pass: &Pass) -> Vec<ErrorCode> {
        let mut list = Vec::new();
        let Some(pins) = &self.pins else {
            return list;
        };
        let let_go = self.heads_let_go(&pass.manifests);
        // A closure whose anchor has not come may be accepted in one run and not
        // in the next: an entry that it cuts is no fork yet. It carries the older
        // closures too, so whether a chain closed itself is read from them all.
        let some_run = [&pass.manifests[..], &pass.alternating].concat();
        let may_go = self.heads_let_go(&some_run);
        for pinned in &pins.chain_heads {
            // Either entry of a fork at the place may be the pinned one;
            // the fork itself is the walk's to judge.
            let either = ix.forks.iter().any(|&j| self.items[j].entry_ref == *pinned);
            let other = |i: usize| self.items[i].entry_ref.entry_hash != pinned.entry_hash;
            // The pinned entry was good by the rules, and no honest server takes
            // that back: it is refused only over another entry under it. In the
            // own store the file of the right one may still come.
            let refused = |i: usize| {
                self.profile == Profile::Cloud && matches!(pass.out[i], EntryOutcome::Rejected(_))
            };
            let fault = match ix.places.get(&place_key(&pinned.chain, pinned.position)) {
                Some(i) if !either && (other(i) || refused(i)) && !may_go(pinned) => {
                    ErrorCode::LogFork
                }
                None if self.reached_head => ErrorCode::LogReferenceRegressed,
                _ => continue,
            };
            if !let_go(pinned) {
                list.push(fault);
            }
        }
        // The pinned manifest and checkpoint: the same entry at their seq,
        // and none lower once the head is read.
        let applied = |seq_of: &dyn Fn(&LogEntry) -> Option<u64>| -> Vec<(u64, [u8; 32])> {
            self.items
                .iter()
                .zip(&pass.out)
                .filter(|(_, o)| **o == EntryOutcome::Applied)
                .filter_map(|(item, _)| seq_of(&item.entry).map(|s| (s, item.entry_ref.entry_hash)))
                .collect()
        };
        let manifests = applied(&|e| manifest_section(e).map(|m| m.manifest_seq));
        let points = applied(&|e| point_section(e).map(|c| c.checkpoint_seq));
        let pinned = pins
            .manifests
            .iter()
            .map(|m| (*m, &manifests))
            .chain(pins.checkpoint.map(|c| (c, &points)));
        for ((seq, hash), here) in pinned {
            // A newer writer's pinned manifest is here: the space stops.
            let reached = here.iter().any(|(s, _)| *s >= seq)
                || ix
                    .by_hash
                    .get(&hash)
                    .is_some_and(|i| newer_manifest(&self.items[i].entry));
            match self.profile {
                Profile::Cloud if here.iter().any(|(s, h)| *s == seq && *h != hash) => {
                    list.push(ErrorCode::LogFork);
                }
                Profile::Cloud if self.reached_head && !reached => {
                    list.push(ErrorCode::LogReferenceRegressed);
                }
                // In the own store an honest race leaves several manifests at
                // a level, and a pinned checkpoint may lose its place to a
                // sibling or to a closure, with those on top of it: the entry
                // is still there, only not used. The recount judges the
                // manifests.
                Profile::OwnStore
                    if self.reached_head && !reached && ix.by_hash.get(&hash).is_none() =>
                {
                    list.push(ErrorCode::LogReferenceRegressed);
                }
                _ => {}
            }
        }
        list
    }

    /// The state of the space after a run.
    fn health_of(&self, ix: &Index, pass: &Pass) -> SpaceHealth {
        if self.alarm.is_some() {
            return SpaceHealth::IntegrityError(ErrorCode::ManifestFork);
        }
        let mut integrity = ix.integrity.or(pass.integrity);
        integrity = integrity.or(self.pin_faults(ix, pass).first().copied());
        // A final generation close in the pins of the earlier session stays:
        // the device may have gone on to the next generation, which stands
        // on it, and may delete the files of this one. A closure that cuts
        // it, or a close with a smaller hash, takes it away only by a
        // violation: an error, not a silent change. A preliminary one taken
        // away reopens the generation at the end of the read (2b «Печать
        // цепочки»); in the cloud every close is final.
        if let Some((_, Finality::Final)) = self.pinned_close_lifted(ix, pass) {
            integrity.get_or_insert(ErrorCode::CheckpointMismatch);
        }
        let waiting = pass
            .out
            .iter()
            .zip(&pass.held)
            .any(|(o, held)| *o == EntryOutcome::Waiting && !held);
        match integrity {
            Some(code) => SpaceHealth::IntegrityError(code),
            None if self.profile == Profile::Cloud
                && self.reached_head
                && (waiting || pass.dangling) =>
            {
                SpaceHealth::Withheld
            }
            None if pass.stopped => SpaceHealth::StoppedUntilUpdate,
            None if self.profile == Profile::OwnStore && (waiting || pass.dangling) => {
                SpaceHealth::Syncing
            }
            None => SpaceHealth::Ok,
        }
    }

    /// The base as [`rights::checkpoint_state`] reads it.
    fn base_view<'a>(
        &'a self,
        owner: &'a dyn Fn(&LogEntry) -> bool,
    ) -> Option<super::state::BaseView<'a>> {
        self.base.as_ref().map(|b| super::state::BaseView {
            anchor: &b.anchor,
            state: &b.state,
            owner_signed: owner,
        })
    }

    /// The base as the state of a checkpoint reads it, with `owner` for the
    /// role of an entry's author.
    fn resolver<'a>(&'a self, owner: &'a dyn Fn(&LogEntry) -> bool) -> Option<Resolver<'a>> {
        self.base_branches.as_ref().map(|branches| Resolver {
            branches,
            owner_signed: owner,
        })
    }

    /// The pair `device_id ‖ op_id` of `entry` is a branch of the base.
    fn is_base_op(&self, entry: &LogEntry) -> bool {
        self.base_branches.as_ref().is_some_and(|b| {
            b.is_op(&OpRef {
                device_id: entry.chain.device_id,
                op_id: entry.op_id,
            })
        })
    }

    /// Whether the entry `i`, whose chain is applied up to the position before
    /// it, can be applied now.
    fn decide(
        &self,
        run: &Run<'_>,
        grown: &Grown<'_>,
        i: usize,
        last: (u64, u64),
        ops: &Keys,
    ) -> Decision {
        match self.decide_rules(run, grown, i, last, ops) {
            // A stopped space applies only what it applied when it stopped;
            // what it held, it holds still.
            Decision::Apply { .. }
                if run
                    .allowed
                    .is_some_and(|a| a.get(&self.items[i].entry_ref.entry_hash).is_none()) =>
            {
                Decision::Wait
            }
            decision => decision,
        }
    }

    fn decide_rules(
        &self,
        run: &Run<'_>,
        grown: &Grown<'_>,
        i: usize,
        last: (u64, u64),
        ops: &Keys,
    ) -> Decision {
        let (last_seq, last_point) = last;
        let entry = &self.items[i].entry;
        // The manifest it names, known and not below the chain's last.
        let named = run.named(&entry.manifest_hash);
        let is_genesis = run.manifests.is_empty() && self.is_seq_one(entry);
        let seq = match named {
            Some(m) => m.manifest_seq,
            None if is_genesis => 0,
            // Under a newer writer's manifest the walk decides whether it
            // stops (`newer_under`).
            None => return Decision::Wait,
        };
        // A checkpoint and a close in the cloud have stricter rules of their
        // own, below: breaking one is an integrity error.
        let ends_a_set = self.profile == Profile::Cloud
            && matches!(
                entry.section,
                Section::Checkpoint(_) | Section::GenerationClose
            );
        if seq < last_seq
            && !ends_a_set
            && !off_main(run.main, run.manifest_index, &entry.manifest_hash)
        {
            return Decision::Reject(ErrorCode::LogReferenceRegressed);
        }
        // The checkpoint it names, accepted and not below the chain's last.
        if let Some(named) = &entry.checkpoint_ref {
            let found = self.point_named(run.points, named);
            // In the own store a checkpoint that is not used does not count.
            let unused = || {
                let named = self.by_body.get(named);
                self.profile == Profile::OwnStore
                    && named.is_some_and(|j| run.decided.get(j) == Some(&EntryOutcome::Discarded))
            };
            match found {
                None if unused() => {}
                None => return Decision::Wait,
                Some(c) if c.checkpoint_seq < last_point => {
                    return Decision::Reject(ErrorCode::LogReferenceRegressed);
                }
                Some(_) => {}
            }
        } else if last_point > 0 {
            // No checkpoint named after the chain named one: seq 0.
            return Decision::Reject(ErrorCode::LogReferenceRegressed);
        }
        let op = op_key(&OpRef {
            device_id: entry.chain.device_id,
            op_id: entry.op_id,
        });
        if ops.get(&op).is_some() {
            return Decision::Reject(ErrorCode::LogOpIdConflict);
        }
        // An op id of a branch of the base (2b «Перенос потока»): the server
        // refuses it; the own store discards it and the chain goes on.
        if self.is_base_op(entry) {
            return match self.profile {
                Profile::Cloud => Decision::Reject(ErrorCode::LogOpIdConflict),
                Profile::OwnStore => Decision::Skip(EntryOutcome::Discarded),
            };
        }
        if manifest_section(entry).is_some() {
            return self.decide_manifest(run, grown, i, is_genesis, seq);
        }
        // A newer writer's genesis names no manifest the rules could check.
        if is_genesis {
            return Decision::Stop;
        }
        // The cloud does not use the seal: the server had to refuse it.
        if self.profile == Profile::Cloud && matches!(entry.section, Section::ChainSeal(_)) {
            return Decision::Integrity(ErrorCode::LogKindNotAccepted);
        }
        // Of a newer writer's manifest only the level is known here.
        let newer = run.level(entry).filter(|_| self.profile == Profile::Cloud);
        let checked = match newer {
            Some(seq) => rights::check_entry_rights(entry, &OfLevel { run, seq }, run),
            None => run.rights(entry, &self.items[i].entry_ref.entry_hash),
        };
        match checked {
            Ok(()) => match &entry.section {
                Section::Checkpoint(section) => self.decide_point(run, grown, i, section, seq),
                // Right after the checkpoint it names, the last accepted.
                Section::GenerationClose => {
                    let point = run.points.last().map(|&p| &self.items[p]);
                    let last = point.map(|p| p.entry_ref.entry_hash);
                    let fits = last.is_some()
                        && entry.checkpoint_ref == last
                        && Some(entry.prev_entry_hash) == last;
                    // In the own store only the close the run seals with.
                    let chosen = match run.close {
                        CloseRule::Served => true,
                        CloseRule::Only(k) | CloseRule::Holds(k) => k == i,
                        CloseRule::Unsealed => false,
                    };
                    // The cloud's close is under the manifest of its
                    // checkpoint, the last one of the set (2b «Закрытие»).
                    let stale = self.profile == Profile::Cloud
                        && point.is_some_and(|p| p.entry.manifest_hash != entry.manifest_hash);
                    if fits && stale {
                        Decision::Integrity(ErrorCode::ManifestStale)
                    } else if fits && chosen {
                        Decision::Apply {
                            seq,
                            kind: Applied::Close,
                        }
                    } else if self.profile == Profile::OwnStore {
                        // Not this run's close: its author's chain goes on,
                        // to the seal of the close that applies (2b «Печать
                        // цепочки»: the author of the losing close seals the
                        // winner).
                        Decision::Skip(EntryOutcome::Rejected(ErrorCode::CheckpointMismatch))
                    } else {
                        self.served(ErrorCode::CheckpointMismatch)
                    }
                }
                Section::ChainSeal(close) => self.decide_seal(run, entry, close, seq),
                _ => Decision::Apply {
                    seq,
                    kind: Applied::Entry,
                },
            },
            Err(ErrorCode::LogReferenceUnknown) => Decision::Wait,
            Err(ErrorCode::LogChainMismatch) if self.below_is_withheld(run, entry) => {
                Decision::Wait
            }
            Err(ErrorCode::LogControlKindUnknown) => Decision::Stop,
            // Another entry at a closure's place: a fork.
            Err(ErrorCode::LogFork) => Decision::Integrity(ErrorCode::LogFork),
            Err(code) => Decision::Reject(code),
        }
    }

    /// An own store's seal whose rules hold (2b «Печать цепочки»): it names
    /// a generation close, with that close's checkpoint; it waits while the
    /// close is not here. Whether the close applies is not the seal's to
    /// say: a seal of a close taken away means nothing.
    fn decide_seal(&self, run: &Run<'_>, entry: &LogEntry, close: &EntryRef, seq: u64) -> Decision {
        let Some(j) = run.by_hash.get(&close.entry_hash) else {
            return Decision::Wait;
        };
        let named = &self.items[j];
        if named.entry_ref != *close
            || named.entry.content_kind != entry::KIND_GENERATION_CLOSE
            || named.entry.checkpoint_ref != entry.checkpoint_ref
        {
            return Decision::Reject(ErrorCode::CheckpointMismatch);
        }
        Decision::Apply {
            seq,
            kind: Applied::Entry,
        }
    }

    /// The checkpoint with `hash` among the accepted `points`; most name the
    /// last.
    fn point_named(&self, points: &[usize], hash: &[u8; 32]) -> Option<&CheckpointSection> {
        let mut last = points.iter().rev();
        let named = last.find(|&&p| self.items[p].entry_ref.entry_hash == *hash)?;
        point_section(&self.items[*named].entry)
    }

    /// The closures of the manifest `i`, an item.
    fn closures_in(&self, i: usize) -> &[Closed] {
        manifest_section(&self.items[i].entry).map_or(&[], |m| &m.closed_chains)
    }

    /// The anchors of the closures that the manifests of the cloud's line
    /// `manifests` above level `from` and up to `to` carry and those before them
    /// do not, one of a chain: a segment closes once.
    fn newly_closed(&self, manifests: &[usize], from: u64, to: u64) -> Vec<EntryRef> {
        let mut found = Vec::new();
        for k in from as usize..to as usize {
            // Most are those of the manifest before it.
            let before = k.checked_sub(1).map(|b| self.closures_in(manifests[b]));
            let new = new_closures(before.unwrap_or_default(), self.closures_in(manifests[k]));
            found.extend(new.map(Closed::anchor));
        }
        found
    }

    /// The anchors of the closures that the manifests of `line` after the first
    /// `from` let go: the one before still carries them.
    fn let_go(&self, line: &[usize], from: usize) -> Vec<EntryRef> {
        let mut found = Vec::new();
        for pair in line.windows(2).skip(from.saturating_sub(1)) {
            let gone = new_closures(self.closures_in(pair[1]), self.closures_in(pair[0]));
            found.extend(gone.map(Closed::anchor));
        }
        found
    }

    /// What a checkpoint adds to the set before it is what the whole set gives,
    /// with all that the manifests of its line `line` let go.
    #[cfg(test)]
    fn same_as_whole(
        &self,
        run: &Run<'_>,
        line: &[usize],
        section: &CheckpointSection,
        manifests: &dyn ManifestHistory,
        owner: &dyn Fn(&LogEntry) -> bool,
        next: &Result<Addition, ErrorCode>,
    ) {
        let (covered, base) = (run.covered, self.base_view(owner));
        let set = covered.set();
        let gone = self.let_go(line, 0);
        let whole = rights::whole::next_set(&set, section, &gone, manifests, run, base.as_ref());
        let next = next.as_ref().map(|added| covered.with(added));
        assert_eq!(next, whole.as_ref().cloned());
    }

    /// A checkpoint after the last accepted one, checked as the server does
    /// (2a «Контрольная точка»): with the manifests up to the one it names.
    fn decide_point(
        &self,
        run: &Run<'_>,
        grown: &Grown<'_>,
        i: usize,
        section: &CheckpointSection,
        seq: u64,
    ) -> Decision {
        let entry = &self.items[i].entry;
        if self.profile == Profile::OwnStore
            && let Some(decision) = self.own_point_fork(run, i, section)
        {
            return decision;
        }
        let prev = run.points.last().and_then(|&p| {
            let section = point_section(&self.items[p].entry)?;
            Some((self.items[p].entry_ref.entry_hash, section))
        });
        // The cloud's manifests are one line from seq 1.
        let upto = |hash: &[u8; 32]| run.manifest(hash).map_or(0, |m| m.manifest_seq);
        let last = run.points.last();
        let last = last.map(|&p| &self.items[p].entry.manifest_hash);
        let before = last.map_or(0, upto);
        let now = upto(&entry.manifest_hash);
        // Not below the manifest of the checkpoint before (the server takes
        // a checkpoint only on the current manifest).
        if self.profile == Profile::Cloud && 0 < now && now < before {
            return self.served(ErrorCode::ManifestStale);
        }
        // The own store reads the manifests as its entries do, every branch's
        // closures included: they are the same for every checkpoint. What was
        // let go since the one before it reads in the checkpoint's branch; in
        // the cloud that one covers it, or it was closed since (invariant 3).
        let view = UpTo { run, seq: now };
        let branch = match self.profile {
            Profile::Cloud => Vec::new(),
            Profile::OwnStore => run.branch(&entry.manifest_hash),
        };
        let main = Main { run, line: &branch };
        let (manifests, closed): (&dyn ManifestHistory, _) = match self.profile {
            Profile::Cloud => (&view, self.newly_closed(run.manifests, before, now)),
            Profile::OwnStore => {
                let last = last.map(|hash| run.branch(hash)).unwrap_or_default();
                let same = last.iter().zip(&branch).take_while(|(a, b)| a == b);
                (&main, self.let_go(&branch, same.count()))
            }
        };
        let checked = rights::check_header(entry, section, prev, manifests, run).and_then(|()| {
            // The role of a carry's author as the check reads the manifests:
            // in the own store, on the main branch.
            let owner = |e: &LogEntry| rights::owner_signed(manifests, e);
            let base = self.resolver(&owner);
            let held = grown.held.borrow().get(i);
            let next = run
                .covered
                .next(section, manifests, run, base.as_ref(), &closed, held);
            #[cfg(test)]
            {
                let line = match self.profile {
                    Profile::Cloud => &run.manifests[..now as usize],
                    Profile::OwnStore => &branch[..],
                };
                self.same_as_whole(run, line, section, manifests, &owner, &next);
            }
            next
        });
        match checked {
            Ok(added) => Decision::Apply {
                seq,
                kind: Applied::Point(Box::new(added)),
            },
            Err(ErrorCode::LogReferenceUnknown) => Decision::Wait,
            Err(code @ (ErrorCode::LogAuthorNotPermitted | ErrorCode::LogKindNotAccepted)) => {
                Decision::Reject(code)
            }
            // The same person signed it: not used, no integrity error.
            Err(_) if self.profile == Profile::OwnStore => Decision::Skip(EntryOutcome::Discarded),
            Err(code) => self.served(code),
        }
    }

    /// A fork of checkpoints in the own store (2a «Развилка контрольных
    /// точек»): the smaller hash holds, a checkpoint on top of one not used is
    /// not used, nor one whose frontier stands past a closure of any branch.
    /// `None` when the checkpoint is to be checked as usual.
    fn own_point_fork(
        &self,
        run: &Run<'_>,
        i: usize,
        section: &CheckpointSection,
    ) -> Option<Decision> {
        let hash = self.items[i].entry_ref.entry_hash;
        let unused = || Some(Decision::Skip(EntryOutcome::Discarded));
        let preferred = |j: usize| {
            run.prefer
                .get(&self.items[j].entry_ref.entry_hash)
                .is_some()
        };
        let own_preferred = preferred(i);
        let same_level = |other: &CheckpointSection| {
            other.checkpoint_seq == section.checkpoint_seq
                && other.prev_checkpoint_hash == section.prev_checkpoint_hash
        };
        // One that stands before the close's own in its chain cannot wait for it.
        if matches!(run.close, CloseRule::Holds(_)) && !own_preferred {
            let of = |j: usize| point_section(&self.items[j].entry);
            if run
                .prefer
                .values()
                .into_iter()
                .any(|j| of(j).is_some_and(same_level))
            {
                return unused();
            }
        }
        for (j, item) in self.items.iter().enumerate() {
            let Some(other) = point_section(&item.entry) else {
                continue;
            };
            if j == i || !matches!(item.status, Status::Verified) || !same_level(other) {
                continue;
            }
            let goes_first = match (own_preferred, preferred(j)) {
                (true, false) => false,
                (false, true) => true,
                _ => item.entry_ref.entry_hash < hash,
            };
            if !goes_first {
                // Set aside while it waited, and the sibling went on: it
                // still waits for what it lacks, not refused for the level
                // the sibling took meanwhile.
                if run.decided.get(j) == Some(&EntryOutcome::Applied) {
                    return Some(Decision::Wait);
                }
                continue;
            }
            match run.decided.get(j) {
                Some(EntryOutcome::Applied) => return unused(),
                Some(EntryOutcome::Discarded | EntryOutcome::Rejected(_)) => {}
                // Left waiting by a whole settle, or past an accepted
                // closure: it holds nothing back.
                _ if run.stuck.get(&item.entry_ref.entry_hash).is_some() => {}
                _ if run
                    .closures(&item.entry.chain)
                    .iter()
                    .any(|c| c.position < item.entry_ref.position) => {}
                // Not decided yet: the one that goes first is decided first.
                _ => return Some(Decision::WaitForSibling),
            }
        }
        // On top of a checkpoint that is not used.
        let last = run.points.last();
        let last = last.map(|&p| self.items[p].entry_ref.entry_hash);
        if section.checkpoint_seq > 1 && last != Some(section.prev_checkpoint_hash) {
            let below_unused = self.items.iter().enumerate().any(|(j, item)| {
                item.entry_ref.entry_hash == section.prev_checkpoint_hash
                    && run.decided.get(j) == Some(&EntryOutcome::Discarded)
            });
            return Some(if below_unused {
                Decision::Skip(EntryOutcome::Discarded)
            } else {
                Decision::Wait
            });
        }
        // Past a closure some branch accepted.
        let past = section.frontier.iter().any(|head| {
            run.closures(&head.chain)
                .iter()
                .any(|c| c.position < head.position)
        });
        if past {
            return unused();
        }
        None
    }

    /// What its chain makes of the entry `i`, refused below it with `code` or not;
    /// `None` when the entry is judged by itself. In the own store a control entry
    /// this version cannot read waits for a file missing down its chain, whoever holds
    /// the place there; a manifest refused below it, or a broken link, refuses it as it
    /// does any other (rule 1 of the `levels`), and what only waits there does not.
    fn by_chain(
        &self,
        run: &Run<'_>,
        ix: &Index,
        i: usize,
        code: Option<ErrorCode>,
        levels: Option<&Levels>,
    ) -> Option<Decision> {
        let entry = &self.items[i].entry;
        let alone = match levels {
            _ if !entry.is_unknown_control() => {
                self.profile == Profile::Cloud
                    && code == Some(ErrorCode::LogAfterCut)
                    && run.level(entry).is_some()
                    && !run.cut(entry)
            }
            None => true,
            Some(levels) => match self.chain_before(ix, entry) {
                Ok(before) => !before
                    .iter()
                    .any(|&j| levels.verdicts[j].is_some_and(Verdict::refuses_chain)),
                Err(Verdict::Waits) => return Some(Decision::Wait),
                Err(_) => false,
            },
        };
        code.filter(|_| !alone).map(Decision::Reject)
    }

    /// The server gave another entry for the place before `entry`, a control
    /// entry this version cannot read, and not the one it stands on: an honest
    /// device may have signed both (2a «Повтор после потерянного ответа»). It
    /// waits, as past a gap; a manifest this version reads is an error there.
    fn below_is_withheld(&self, run: &Run<'_>, entry: &LogEntry) -> bool {
        self.profile == Profile::Cloud
            && entry.is_unknown_control()
            && entry.position > 1
            && run.by_hash.get(&entry.prev_entry_hash).is_none()
    }

    /// An entry the server never takes, served anyway: in the cloud an
    /// integrity error; in the own store, with no server, only refused.
    fn served(&self, code: ErrorCode) -> Decision {
        match self.profile {
            Profile::Cloud => Decision::Integrity(code),
            Profile::OwnStore => Decision::Reject(code),
        }
    }

    /// What the refusal of the manifest `i` means in the cloud (2a
    /// «Линейность»). Past a closure of a lower level it is only dropped,
    /// whatever else is wrong with it: a revoked device does not stop the space
    /// by one signature. Any other the server had to refuse, for its place in
    /// the log too: an integrity error. One that only a closure of its own
    /// level is in the way of came second to that level. A newer writer's
    /// manifest is refused as any entry (2b M-4).
    fn served_manifest(&self, run: &Run<'_>, i: usize, decision: Decision) -> Decision {
        let entry = &self.items[i].entry;
        match decision {
            Decision::Reject(code) | Decision::Integrity(code)
                if self.profile == Profile::Cloud && manifest_section(entry).is_some() =>
            {
                if run.cut(entry) {
                    Decision::Reject(ErrorCode::LogAfterCut)
                } else if code == ErrorCode::LogAfterCut {
                    Decision::Integrity(ErrorCode::ManifestStale)
                } else {
                    Decision::Integrity(code)
                }
            }
            decision => decision,
        }
    }

    /// A manifest in the cloud: the one after the current one, checked as
    /// the server does (2a «Инварианты перехода», «Линейность»).
    fn decide_manifest(
        &self,
        run: &Run<'_>,
        grown: &Grown<'_>,
        i: usize,
        is_genesis: bool,
        seq: u64,
    ) -> Decision {
        let Item {
            entry, entry_ref, ..
        } = &self.items[i];
        let line = grown.line(&entry.chain);
        #[cfg(test)]
        line.same_as(&self.line(run, &entry.chain, entry.position));
        let certificates = &self.certificates;
        match self.check_next(
            run,
            &line,
            certificates,
            entry,
            &entry_ref.entry_hash,
            is_genesis,
        ) {
            // Monotonicity counts the manifest an entry names (2a «Модель
            // журнала»): a manifest names the one before it.
            Ok(()) => Decision::Apply {
                seq,
                kind: Applied::Manifest,
            },
            Err(ErrorCode::LogReferenceUnknown) => Decision::Wait,
            // The server had to refuse it: an invalid manifest it served is
            // an integrity error.
            Err(code) => Decision::Integrity(code),
        }
    }

    /// What the next manifest of the cloud, at `position` of `chain`, is
    /// checked against, whatever it changes.
    fn line(&self, run: &Run<'_>, chain: &ChainId, position: u64) -> Line<'_> {
        let before: Vec<usize> = (1..position)
            .map_while(|position| run.places.get(&place_key(chain, position)))
            .collect();
        Line {
            history: self.history_positions(run.manifests, run.points).into(),
            seen: self.signer_seen(&before).into(),
            devices: None,
            frontiers: run
                .points
                .iter()
                .filter_map(|&p| point_section(&self.items[p].entry))
                .map(|c| c.frontier.as_slice())
                .collect(),
        }
    }

    /// The rules of the manifest `entry` after those `run` accepts.
    fn check_next(
        &self,
        run: &Run<'_>,
        line: &Line<'_>,
        certificates: &dyn CertificateLookup,
        entry: &LogEntry,
        hash: &[u8; 32],
        is_genesis: bool,
    ) -> Result<(), ErrorCode> {
        let Section::Manifest(next) = &entry.section else {
            return Err(ErrorCode::LogKindNotAccepted);
        };
        let listed = match line.devices {
            Some(devices) => devices.opened_by(next),
            None => self.listed_devices(run.manifests, next),
        };
        #[cfg(test)]
        listed.same_as(&self.listed_devices(run.manifests, next));
        let proofs = Proofs {
            run,
            evidence: &self.evidence,
        };
        let ctx = TransitionContext {
            profile: self.profile,
            space_id: self.space_id,
            log_generation: self.log_generation,
            certificates,
            entries: &proofs,
            accepted_frontiers: &line.frontiers,
            history_positions: &line.history,
            signer_seen: &line.seen,
            server_heads: None,
            inherited: &[],
            device_accounts: &listed.accounts,
            last_certificates: &listed.certificates,
            prev_passed: true,
        };
        if is_genesis {
            return transition::check_genesis_manifest(
                entry,
                next,
                &self.anchor,
                self.previous_close().as_ref(),
                &ctx,
            );
        }
        let tip = run
            .manifests
            .last()
            .map(|&t| self.items[t].entry_ref.entry_hash);
        if tip != Some(entry.manifest_hash) || next.prev_manifest_hash != entry.manifest_hash {
            // A second manifest after one already accepted: the server
            // takes only one on top of the current one.
            return Err(ErrorCode::ManifestStale);
        }
        let prev = run
            .manifest(&entry.manifest_hash)
            .ok_or(ErrorCode::LogReferenceUnknown)?;
        run.rights(entry, hash)?;
        transition::check_transition(prev, entry, next, &ctx)
    }

    /// The own store's manifests, level by level and without iterations (2a
    /// «Развилка составов»). A manifest is a candidate of its level when the
    /// manifest before it is a candidate of the level below, it is valid in
    /// its own branch, and no closure of a level below cuts its place. So
    /// the candidates and their closures are a function of the set of
    /// entries that no choice of a winner, no race of checkpoints, no
    /// generation close and nothing that became of other entries can change:
    /// only a manifest of a lower level that comes later takes a candidate
    /// away, which is what the recount reports.
    fn own_levels(&self, ix: &Index, allowed: Option<&Keys>, seals: &Seals) -> Levels {
        let (none, nothing) = (Keys::default(), Covered::default());
        let mut pool: Vec<(u64, ChainId, u64, usize)> = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| ix.by_hash.get(&item.entry_ref.entry_hash).is_some())
            .filter_map(|(i, item)| {
                manifest_section(&item.entry).map(|m| {
                    (
                        m.manifest_seq,
                        item.entry_ref.chain,
                        item.entry_ref.position,
                        i,
                    )
                })
            })
            .collect();
        // A level after the levels below it; within a level, a chain in its
        // own order.
        pool.sort_unstable();
        let mut levels = Levels {
            verdicts: vec![None; self.items.len()],
            awaits: self
                .items
                .iter()
                .map(|item| manifest_section(&item.entry).is_some())
                .collect(),
            saw_more: vec![false; self.items.len()],
            candidates: Vec::new(),
        };
        let read_more = LazyCell::new(|| self.read_more(ix));
        let mut index = Keys::default();
        let mut closures = Closures::default();
        // The manifests that await no file.
        let (mut settled, mut settled_index) = (Vec::new(), Keys::default());
        for (_, _, _, i) in pool {
            let run = Run {
                items: &self.items,
                by_hash: &ix.by_hash,
                places: &ix.places,
                proof_only: &ix.proof_only,
                manifests: &levels.candidates,
                manifest_index: &index,
                closures: &closures,
                accepted: &closures,
                allowed,
                confirmed: &none,
                points: &[],
                covered: &nothing,
                main: &[],
                decided: &[],
                stuck: &none,
                prefer: &none,
                close: CloseRule::Unsealed,
            };
            let told = || read_more[i];
            let verdict = self.own_verdict(&run, ix, i, &levels.verdicts, seals, told);
            let run = Run {
                manifests: &settled,
                manifest_index: &settled_index,
                ..run
            };
            // The level below has its answer already: to go down the whole line for
            // each manifest would be cubic once a file is late.
            let under = ix.by_hash.get(&self.items[i].entry.manifest_hash);
            levels.saw_more[i] = verdict != Verdict::Candidate
                && (under.is_some_and(|j| levels.saw_more[j]) || read_more[i]);
            levels.awaits[i] =
                verdict == Verdict::Waits && self.awaits_a_file(&run, ix, i, &levels);
            if !levels.awaits[i] {
                settled.push(i);
                settled_index.insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
            }
            if verdict == Verdict::Candidate {
                index.insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                self.add_closures(&mut closures, &[i]);
                levels.candidates.push(i);
            }
            levels.verdicts[i] = Some(verdict);
        }
        levels
    }

    /// One manifest of the own store against the candidates of the levels
    /// below it (`run.manifests`) and the verdicts given so far. `read_more`: its
    /// author had read what is not here.
    fn own_verdict(
        &self,
        run: &Run<'_>,
        ix: &Index,
        i: usize,
        verdicts: &[Option<Verdict>],
        seals: &Seals,
        read_more: impl Fn() -> bool,
    ) -> Verdict {
        let entry = &self.items[i].entry;
        let hash = &self.items[i].entry_ref.entry_hash;
        // Another entry at its place does not take its candidacy: two valid
        // manifests at one place are both candidates of their level, and the
        // fork itself is judged with the others, after the walk (2b
        // «Развилка на месте состава»).
        let Section::Manifest(next) = &entry.section else {
            return Verdict::Waits;
        };
        // A stopped space lets no new manifest act.
        if run.allowed.is_some_and(|a| a.get(hash).is_none()) {
            return Verdict::Waits;
        }
        // An op id of a branch of the base: discarded (2b «Перенос потока»).
        if self.is_base_op(entry) {
            return Verdict::Discarded;
        }
        // Rule 1: its chain holds from the start. What the entries before it
        // are worth as data depends on the main branch, and a candidate
        // must not; but an invalid manifest before it, of its level or a
        // lower one, holds its author's chain.
        let before = match self.chain_before(ix, entry) {
            Ok(before) => before,
            Err(verdict) => return verdict,
        };
        if let Some(verdict) = self.held_by_chain(&before, verdicts) {
            return verdict;
        }
        if seals.cut(entry, run.manifest(&entry.manifest_hash), next) {
            return Verdict::Refused(ErrorCode::LogAfterCut);
        }
        match self.own_rules(run, ix, entry, true, &before, &self.certificates) {
            Ok(()) => Verdict::Candidate,
            Err(ErrorCode::LogReferenceUnknown) => Verdict::Waits,
            Err(code @ (ErrorCode::LogAfterCut | ErrorCode::LogOpIdConflict)) => {
                Verdict::Refused(code)
            }
            Err(ErrorCode::LogFork) => Verdict::Forked,
            // A closure too low for its signer may repeat one of a manifest that is
            // not here (2b «Унаследованное закрытие и инвариант 5»).
            Err(ErrorCode::CutBelowHistory) if read_more() => Verdict::Waits,
            Err(_) => Verdict::Discarded,
        }
    }

    /// Whether the manifest `i`, which waits, needs a file that is not here, or an
    /// update that reads an entry before it. One that waits only for what is
    /// refused does not: no file it names would let it act. `run` takes for
    /// candidates all the manifests that await nothing, the refused ones too: what
    /// waits even so lacks something of its own, and that may change what the
    /// others are; so may an entry that its author read (`Levels::saw_more`). One
    /// a stop holds back needs no file either.
    fn awaits_a_file(&self, run: &Run<'_>, ix: &Index, i: usize, levels: &Levels) -> bool {
        let item = &self.items[i];
        let hash = &item.entry_ref.entry_hash;
        if run.allowed.is_some_and(|a| a.get(hash).is_none()) {
            return false;
        }
        if levels.saw_more[i] {
            return true;
        }
        let Ok(before) = self.chain_before(ix, &item.entry) else {
            return true;
        };
        let held = |&j: &usize| {
            levels.verdicts[j] == Some(Verdict::Waits) && levels.awaits[j]
                || self.items[j].entry.is_unknown_control()
        };
        if before.iter().any(held) {
            return true;
        }
        let under = run.manifest_index.get(&item.entry.manifest_hash);
        let passed = under.is_some_and(|j| levels.verdicts[j] == Some(Verdict::Candidate));
        let rules = self.own_rules(run, ix, &item.entry, passed, &before, &self.certificates);
        rules == Err(ErrorCode::LogReferenceUnknown)
    }

    /// By item: whether its author had read, when it signed it, what is not here:
    /// something that the entry or one before it in its chain needs (`whole`), or
    /// that a head they name does, in `seen_heads` or in a closure they add.
    fn read_more(&self, ix: &Index) -> Vec<bool> {
        let whole = self.whole(ix);
        let missing = |hash: &[u8; 32]| !ix.by_hash.get(hash).is_some_and(|i| whole[i]);
        let mut list = ix.by_hash.values();
        list.sort_unstable_by_key(|&i| self.items[i].entry.position);
        let mut read = vec![false; self.items.len()];
        for i in list {
            let entry = &self.items[i].entry;
            let before = ix.by_hash.get(&entry.prev_entry_hash);
            let under = ix.by_hash.get(&entry.manifest_hash);
            let under = under.and_then(|j| manifest_section(&self.items[j].entry));
            let closed = manifest_section(entry).map_or(&[][..], |m| &m.closed_chains);
            let adds = |c: &&Closed| under.is_none_or(|m| m.closure(&c.chain).is_none());
            read[i] = !whole[i]
                || before.is_some_and(|j| read[j])
                || entry.seen_heads.iter().any(|r| missing(&r.entry_hash))
                || (closed.iter().filter(adds)).any(|c| c.position > 0 && missing(&c.entry_hash));
        }
        read
    }

    /// By item: whether it is here with all that a device needs to take it, and this
    /// version reads all of that. A device needs the entry before it in its chain,
    /// the manifest it stands on and the checkpoint it names (for a checkpoint that
    /// is the one under it); for a checkpoint also the heads of its frontier, for a
    /// manifest the certificates it brings; and all that these need.
    fn whole(&self, ix: &Index) -> Vec<bool> {
        let mut known: Vec<Option<bool>> = vec![None; self.items.len()];
        let mut todo = ix.by_hash.values();
        while let Some(&i) = todo.last() {
            if known[i].is_some() {
                todo.pop();
                continue;
            }
            let entry = &self.items[i].entry;
            let depth = todo.len();
            let mut whole =
                !entry.is_unknown_control() && self.brings_known_certificates(ix, entry);
            let mut needs = |hash: &[u8; 32]| match ix.by_hash.get(hash) {
                Some(j) if known[j].is_none() => todo.push(j),
                found => whole &= found.is_some_and(|j| known[j] == Some(true)),
            };
            if entry.position > 1 {
                needs(&entry.prev_entry_hash);
            }
            if !self.is_seq_one(entry) {
                needs(&entry.manifest_hash);
            }
            entry.checkpoint_ref.iter().for_each(&mut needs);
            if let Some(c) = point_section(entry) {
                let heads = c.frontier.iter().filter(|r| r.position > 0);
                heads.for_each(|r| needs(&r.entry_hash));
            }
            // Judged when all it needs is, or at the first that is not whole.
            if !whole || todo.len() == depth {
                known[i] = Some(whole);
                todo.truncate(depth - 1);
            }
        }
        known.into_iter().map(|whole| whole == Some(true)).collect()
    }

    /// Whether the certificates of the devices that the manifest `entry` lets in, or
    /// gives another one, are here; an entry of another kind brings none.
    fn brings_known_certificates(&self, ix: &Index, entry: &LogEntry) -> bool {
        let under = ix.by_hash.get(&entry.manifest_hash);
        let under = under.and_then(|j| manifest_section(&self.items[j].entry));
        manifest_section(entry).is_none_or(|m| {
            let mut slots = transition::new_slots(under, m).into_iter();
            slots.all(|(_, slot)| {
                let hash = &slot.device_certificate_hash;
                self.certificates.certificate(hash).is_some()
            })
        })
    }

    /// Rule 1 over the entries `before` a manifest in its chain: what holds
    /// it, if anything.
    fn held_by_chain(&self, before: &[usize], verdicts: &[Option<Verdict>]) -> Option<Verdict> {
        for &j in before {
            let earlier = &self.items[j].entry;
            match verdicts[j] {
                Some(verdict) if verdict.refuses_chain() => return Some(verdict),
                None | Some(Verdict::Candidate | Verdict::Refused(_)) => {}
                Some(_) => return Some(Verdict::Waits),
            }
            // An unknown control kind, or a newer writer's control entry,
            // stops its chain until an update.
            if earlier.is_unknown_control() {
                return Some(Verdict::Waits);
            }
        }
        None
    }

    /// The rules of one own store's manifest `entry` after the entries `before`
    /// it in its chain, against the candidates of the levels below
    /// (`run.manifests`; `prev_passed`: the one under it is one, not only taken
    /// for one): `log_reference_unknown` while it
    /// waits, `log_after_cut` and `log_op_id_conflict` for a refused place,
    /// `log_fork` at a place a lower closure names for another entry, any
    /// other code for an invalid manifest. A draft is checked by the same
    /// rules before it is signed.
    fn own_rules(
        &self,
        run: &Run<'_>,
        ix: &Index,
        entry: &LogEntry,
        prev_passed: bool,
        before: &[usize],
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let Section::Manifest(next) = &entry.section else {
            return Err(ErrorCode::LogKindNotAccepted);
        };
        // Only the trusted genesis is here of all the manifests of seq 1:
        // the index left out every other (2b «Доверие к составу `seq 1`»).
        let is_genesis = self.is_seq_one(entry);
        let prev = run.manifest(&entry.manifest_hash);
        // One manifest starts the generation; any other names a candidate.
        if (is_genesis && !run.manifests.is_empty()) || (!is_genesis && prev.is_none()) {
            return Err(ErrorCode::LogReferenceUnknown);
        }
        let bound = self
            .bound_points(ix, entry, before)
            .map_err(|verdict| match verdict {
                Verdict::Waits => ErrorCode::LogReferenceUnknown,
                _ => ErrorCode::CheckpointMismatch,
            })?;
        if before
            .iter()
            .any(|&j| self.items[j].entry.op_id == entry.op_id)
        {
            return Err(ErrorCode::LogOpIdConflict);
        }
        // One account owns the store.
        if next.members.len() != 1 || next.members[0].role() != Role::Owner {
            return Err(ErrorCode::ManifestChangeNotPermitted);
        }
        // Its branch: the manifests before it, by level.
        let lineage = run.branch(&entry.manifest_hash);
        // Invariant 3 by the branch's own checkpoints: any valid one that
        // covers the closure is enough, whichever checkpoint ends up used.
        let mut covered: Vec<EntryRef> = Vec::new();
        if let Some(prev) = prev {
            let dropped: Vec<&Closed> = prev
                .closed_chains
                .iter()
                .filter(|c| next.closure(&c.chain).is_none())
                .collect();
            self.covered(run, &lineage, &dropped)?;
            covered.extend(dropped.iter().map(|c| c.anchor()));
        }
        // Invariant 5 by what the signer knew: the checkpoints its entry
        // names and those it signed. A checkpoint it never saw does not bind
        // it: past a closure of any branch that checkpoint is not used (2a
        // «Развилка контрольных точек»), so the closure wins.
        let history = self.history_positions(&lineage, &bound);
        let seen = self.signer_seen(before);
        let frontiers: Vec<&[EntryRef]> = bound
            .iter()
            .filter_map(|&p| point_section(&self.items[p].entry))
            .map(|c| c.frontier.as_slice())
            .chain(Some(covered.as_slice()).filter(|c| !c.is_empty()))
            .collect();
        // The closures of the candidates of the levels below: one repeated
        // as it is binds neither by the history nor by what the signer saw
        // (2b «Унаследованное закрытие и инвариант 5»).
        let below = run.accepted.each(Some(next.manifest_seq));
        let inherited: Vec<Closed> = below.copied().collect();
        let listed = self.listed_devices(&lineage, next);
        let proofs = Proofs {
            run,
            evidence: &self.evidence,
        };
        let ctx = TransitionContext {
            profile: self.profile,
            space_id: self.space_id,
            log_generation: self.log_generation,
            certificates,
            entries: &proofs,
            accepted_frontiers: &frontiers,
            history_positions: &history,
            signer_seen: &seen,
            server_heads: None,
            inherited: &inherited,
            device_accounts: &listed.accounts,
            last_certificates: &listed.certificates,
            prev_passed,
        };
        match prev {
            None => transition::check_genesis_manifest(
                entry,
                next,
                &self.anchor,
                self.previous_close().as_ref(),
                &ctx,
            ),
            Some(_) if next.prev_manifest_hash != entry.manifest_hash => {
                Err(ErrorCode::ManifestChangeNotPermitted)
            }
            Some(prev) => {
                let below = Below {
                    run,
                    seq: next.manifest_seq,
                    position: entry.position,
                };
                rights::check_entry_rights(entry, &below, run)
                    .and_then(|()| transition::check_transition(prev, entry, next, &ctx))
            }
        }
    }

    /// The entries before `entry` in its chain, by their hashes, from the
    /// one right before it down to the chain's first.
    fn chain_before(&self, ix: &Index, entry: &LogEntry) -> Result<Vec<usize>, Verdict> {
        let mut list = Vec::new();
        let mut at = entry;
        while at.position > 1 {
            let (chain, position) = (at.chain, at.position - 1);
            let prev = &at.prev_entry_hash;
            match ix.by_hash.get(prev) {
                Some(j)
                    if self.items[j].entry_ref.chain == chain
                        && self.items[j].entry_ref.position == position =>
                {
                    list.push(j);
                    at = &self.items[j].entry;
                }
                Some(_) => return Err(Verdict::Refused(ErrorCode::LogChainMismatch)),
                // Another entry holds the place, or none is here yet. In the own
                // store the file is late in both cases: with it there is a fork.
                None => {
                    let taken = ix.places.get(&place_key(&chain, position)).is_some();
                    return Err(match self.profile {
                        Profile::Cloud if taken => Verdict::Refused(ErrorCode::LogChainMismatch),
                        _ => Verdict::Waits,
                    });
                }
            }
        }
        if !list.is_empty()
            && at.prev_entry_hash
                != entry::chain_genesis(&self.space_id, self.log_generation, &at.chain)
        {
            return Err(Verdict::Refused(ErrorCode::LogChainMismatch));
        }
        Ok(list)
    }

    /// The checkpoints the signer of a manifest knew (invariant 5 in the own
    /// store): those its entry and the entries before it in its chain name,
    /// with those under them, and those it signed before. Waits while one of
    /// them is not here; a reference to what is no checkpoint is invalid.
    fn bound_points(
        &self,
        ix: &Index,
        entry: &LogEntry,
        before: &[usize],
    ) -> Result<Vec<usize>, Verdict> {
        let mut list: Vec<usize> = Vec::new();
        let named = before
            .iter()
            .map(|&j| &self.items[j].entry)
            .chain(Some(entry))
            .filter_map(|e| e.checkpoint_ref);
        for start in named {
            let mut at = Some(start);
            while let Some(hash) = at {
                let j = ix.by_hash.get(&hash).ok_or(Verdict::Waits)?;
                let section = point_section(&self.items[j].entry).ok_or(Verdict::Discarded)?;
                if list.contains(&j) {
                    break;
                }
                list.push(j);
                at = (section.checkpoint_seq > 1).then_some(section.prev_checkpoint_hash);
            }
        }
        for &j in before {
            if point_section(&self.items[j].entry).is_some() && !list.contains(&j) {
                list.push(j);
            }
        }
        Ok(list)
    }

    /// Invariant 3 in the own store: every closure of `dropped` is covered
    /// by some checkpoint that is valid in the branch `lineage`.
    /// `log_reference_unknown` while a checkpoint that would cover one
    /// still waits.
    fn covered(
        &self,
        run: &Run<'_>,
        lineage: &[usize],
        dropped: &[&Closed],
    ) -> Result<(), ErrorCode> {
        let mut judged: Judged = Vec::new();
        for closed in dropped {
            let mut waits = false;
            let mut found = false;
            for (j, item) in self.items.iter().enumerate() {
                let Some(section) = point_section(&item.entry) else {
                    continue;
                };
                let covers = section.frontier.iter().any(|head| {
                    head.chain == closed.chain
                        && (head.position > closed.position
                            || (head.position == closed.position
                                && head.entry_hash == closed.entry_hash))
                });
                if !covers || run.by_hash.get(&item.entry_ref.entry_hash).is_none() {
                    continue;
                }
                match self.point_in_branch(run, lineage, j, &mut judged) {
                    Ok(()) => {
                        found = true;
                        break;
                    }
                    Err(ErrorCode::LogReferenceUnknown) => waits = true,
                    Err(_) => {}
                }
            }
            if !found {
                return Err(if waits {
                    ErrorCode::LogReferenceUnknown
                } else {
                    ErrorCode::ManifestChangeNotPermitted
                });
            }
        }
        Ok(())
    }

    /// Whether checkpoint `j` is valid in the branch `lineage`: checked as
    /// the server would, were the branch the whole history (2a «Контрольная
    /// точка»), after the checkpoints under it. `judged` keeps the set of
    /// each checkpoint judged so far.
    fn point_in_branch(
        &self,
        run: &Run<'_>,
        lineage: &[usize],
        j: usize,
        judged: &mut Judged,
    ) -> Result<(), ErrorCode> {
        // The checkpoints under it, down to the first or to one judged.
        let mut todo = vec![j];
        while let Some(&at) = todo.last() {
            if judged.iter().any(|(k, _)| *k == at) {
                todo.pop();
                break;
            }
            let section =
                point_section(&self.items[at].entry).ok_or(ErrorCode::CheckpointMismatch)?;
            if section.checkpoint_seq <= 1 {
                break;
            }
            let below = run
                .by_hash
                .get(&section.prev_checkpoint_hash)
                .ok_or(ErrorCode::LogReferenceUnknown)?;
            if todo.contains(&below) {
                return Err(ErrorCode::CheckpointMismatch);
            }
            todo.push(below);
        }
        while let Some(at) = todo.pop() {
            let result = self.check_in_branch(run, lineage, at, judged);
            judged.push((at, result));
        }
        match judged.iter().find(|(k, _)| *k == j) {
            Some((_, Ok(_))) => Ok(()),
            Some((_, Err(code))) => Err(*code),
            None => Err(ErrorCode::LogReferenceUnknown),
        }
    }

    /// Checkpoint `at` in the branch `lineage`, after the one under it in
    /// `judged`.
    fn check_in_branch(
        &self,
        run: &Run<'_>,
        lineage: &[usize],
        at: usize,
        judged: &Judged,
    ) -> Result<Vec<EntryRef>, ErrorCode> {
        let entry = &self.items[at].entry;
        let section = point_section(entry).ok_or(ErrorCode::CheckpointMismatch)?;
        let prev = if section.checkpoint_seq > 1 {
            let below = run
                .by_hash
                .get(&section.prev_checkpoint_hash)
                .ok_or(ErrorCode::LogReferenceUnknown)?;
            let set = match judged.iter().find(|(k, _)| *k == below) {
                Some((_, Ok(set))) => set,
                Some((_, Err(code))) => return Err(*code),
                None => return Err(ErrorCode::LogReferenceUnknown),
            };
            Some(rights::PrevCheckpoint {
                entry_hash: self.items[below].entry_ref.entry_hash,
                section: point_section(&self.items[below].entry)
                    .ok_or(ErrorCode::CheckpointMismatch)?,
                set,
            })
        } else {
            None
        };
        // It names a manifest of the branch.
        let upto = lineage
            .iter()
            .position(|&m| self.items[m].entry_ref.entry_hash == entry.manifest_hash)
            .ok_or(ErrorCode::CheckpointMismatch)?;
        let view = Branch {
            run,
            manifests: &lineage[..=upto],
        };
        let covered = Covered::of(prev.map_or(&[][..], |p| p.set));
        let prev = prev.map(|p| (p.entry_hash, p.section));
        rights::check_header(entry, section, prev, &view, run)?;
        let owner = |e: &LogEntry| rights::owner_signed(&view, e);
        let base = self.resolver(&owner);
        // What was let go up to the manifest of the checkpoint before is in its
        // set, which was judged in this branch too.
        let before = prev.and_then(|(hash, _)| {
            let named = &self.items[run.by_hash.get(&hash)?].entry.manifest_hash;
            view.manifests
                .iter()
                .position(|&m| self.items[m].entry_ref.entry_hash == *named)
        });
        let gone = self.let_go(view.manifests, before.map_or(0, |k| k + 1));
        let next = covered.next(section, &view, run, base.as_ref(), &gone, None);
        #[cfg(test)]
        {
            let covered = &covered;
            let run = Run { covered, ..*run };
            self.same_as_whole(&run, view.manifests, section, &view, &owner, &next);
        }
        Ok(covered.with(&next?))
    }

    /// For each blocked entry, whether it only waits: some parent of it, or
    /// of a blocked ancestor, was never given, and nothing else blocks it.
    /// Over the base, an entry over a part of the base branches of its
    /// stream is blocked at once; over all of them it waits for the carry,
    /// a placed entry of its shape by an author `owner` says is an owner
    /// (2b «Перенос потока»).
    fn waits_for_parents(
        &self,
        ix: &Index,
        out: &[EntryOutcome],
        order: &StreamOrder,
        owner: &dyn Fn(&LogEntry) -> bool,
    ) -> Vec<bool> {
        #[cfg(test)]
        self.parent_searches.set(self.parent_searches.get() + 1);
        let blocked = &order.blocked;
        // Given: verified and not waiting itself. A placed parent counts as
        // neither hard nor soft.
        let mut placed = Keys::default();
        for r in &order.placed {
            if let Some(i) = ix.by_hash.get(&r.entry_hash) {
                let e = &self.items[i].entry;
                placed.insert(
                    op_key(&OpRef {
                        device_id: e.chain.device_id,
                        op_id: e.op_id,
                    }),
                    i,
                );
            }
        }
        let mut given = Keys::default();
        for (i, item) in self.items.iter().enumerate() {
            if matches!(item.status, Status::Verified) && out[i] != EntryOutcome::Waiting {
                given.insert(
                    op_key(&OpRef {
                        device_id: item.entry.chain.device_id,
                        op_id: item.entry.op_id,
                    }),
                    i,
                );
            }
        }
        // The stream's carry is placed: some placed entry has its shape.
        let carried = self.base_branches.as_ref().is_some_and(|b| {
            order.placed.iter().any(|r| {
                ix.by_hash.get(&r.entry_hash).is_some_and(|i| {
                    let e = &self.items[i].entry;
                    b.carry_shape(e) && owner(e)
                })
            })
        });
        let mut hard = vec![false; blocked.len()];
        let mut soft = vec![false; blocked.len()];
        let mut index = Keys::default();
        let parents: Vec<Vec<OpRef>> = blocked
            .iter()
            .enumerate()
            .map(|(k, r)| {
                let i = ix.by_hash.get(&r.entry_hash);
                let Some(e) = i.map(|i| &self.items[i].entry) else {
                    return Vec::new();
                };
                index.insert(
                    op_key(&OpRef {
                        device_id: e.chain.device_id,
                        op_id: e.op_id,
                    }),
                    k,
                );
                // The parents that are base branches of its stream.
                let Some(b) = &self.base_branches else {
                    return match &e.section {
                        Section::Ordinary(o) => o.parents.clone(),
                        _ => Vec::new(),
                    };
                };
                let (others, over) = b.split(e);
                match over {
                    Over::None => {}
                    Over::All if carried => {}
                    Over::All => soft[k] = true,
                    Over::Part => hard[k] = true,
                }
                others
            })
            .collect();
        // Hard: a parent given but not blocked and not placed, or a hard
        // blocked parent. Soft: a parent never given or waiting, or a soft one.
        for (k, list) in parents.iter().enumerate() {
            for p in list {
                let key = op_key(p);
                if index.get(&key).is_some() || placed.get(&key).is_some() {
                    continue;
                }
                if given.get(&key).is_some() {
                    hard[k] = true;
                } else {
                    soft[k] = true;
                }
            }
        }
        let mut moved = true;
        while moved {
            moved = false;
            for (k, list) in parents.iter().enumerate() {
                for p in list {
                    if let Some(j) = index.get(&op_key(p)) {
                        if hard[j] && !hard[k] {
                            hard[k] = true;
                            moved = true;
                        }
                        if soft[j] && !soft[k] {
                            soft[k] = true;
                            moved = true;
                        }
                    }
                }
            }
        }
        // A cycle with nothing missing never places.
        (0..blocked.len()).map(|k| soft[k] && !hard[k]).collect()
    }

    /// The closures of `manifests` (items).
    fn closures_of(&self, manifests: &[usize]) -> Closures<'_> {
        let mut closures = Closures::default();
        self.add_closures(&mut closures, manifests);
        closures
    }

    fn add_closures<'s>(&'s self, closures: &mut Closures<'s>, manifests: &[usize]) {
        for &i in manifests {
            let item = &self.items[i];
            if let Some(section) = manifest_section(&item.entry) {
                closures.add(&item.entry_ref.entry_hash, section);
            }
        }
    }

    /// The entries that hold the place of a closure or one under it and are not
    /// the one the closure names (2a, rule 3): a fork, be it that the entry
    /// named is not here or waits. A closure names every entry under it
    /// through the links of the chain, as far down as these are here. Past the
    /// lowest closure of a chain, which may stand before its first entry,
    /// everything is dropped, whatever it is.
    fn others_under_closures(&self, ix: &Index, manifests: &[usize]) -> Vec<usize> {
        let mut closures: Vec<&Closed> = Vec::new();
        let mut lowest = Keys::default();
        let mut before: &[Closed] = &[];
        for &i in manifests {
            let Some(section) = manifest_section(&self.items[i].entry) else {
                continue;
            };
            for c in &section.closed_chains {
                // Most are those of the manifest before it.
                let inherited = before.binary_search_by_key(&c.chain, |b| b.chain);
                if inherited.is_ok_and(|k| before[k] == *c) {
                    continue;
                }
                let key = chain_key(&c.chain);
                match lowest.get(&key) {
                    Some(k) if closures[k].position <= c.position => {}
                    _ => {
                        lowest.insert(key, closures.len());
                    }
                }
                closures.push(c);
            }
            before = &section.closed_chains;
        }
        let mut passed = vec![false; self.items.len()];
        let mut others = Vec::new();
        for c in &closures {
            let lowest = lowest
                .get(&chain_key(&c.chain))
                .map_or(0, |k| closures[k].position);
            let (mut position, mut hash) = (c.position, c.entry_hash);
            while position > 0 {
                if position <= lowest
                    && let Some(i) = ix.places.get(&place_key(&c.chain, position))
                    && self.items[i].entry_ref.entry_hash != hash
                {
                    others.push(i);
                }
                // The hash vouches for the link, whatever else the entry lacks.
                let Some(i) = self.by_body.get(&hash) else {
                    break;
                };
                let item = &self.items[i];
                let there = item.entry_ref.chain == c.chain && item.entry_ref.position == position;
                if !there || core::mem::replace(&mut passed[i], true) {
                    break;
                }
                hash = item.entry.prev_entry_hash;
                position -= 1;
            }
        }
        others
    }

    /// The own store's main branch (2a «Развилка составов»): at each level the
    /// manifest with the smaller hash among those after the main one below.
    /// Empty in the cloud.
    fn main_branch(&self, candidates: &[usize]) -> Vec<usize> {
        let mut main: Vec<usize> = Vec::new();
        if self.profile != Profile::OwnStore {
            return main;
        }
        let mut seq = 1;
        loop {
            let below = main.last().map(|&i| self.items[i].entry_ref.entry_hash);
            let best = candidates
                .iter()
                .filter(|&&i| {
                    manifest_section(&self.items[i].entry).is_some_and(|m| {
                        m.manifest_seq == seq && below.is_none_or(|h| m.prev_manifest_hash == h)
                    })
                })
                .min_by_key(|&&i| self.items[i].entry_ref.entry_hash);
            match best {
                Some(&i) => main.push(i),
                None => return main,
            }
            seq += 1;
        }
    }

    /// What the manifests `line` (items, by level) say of the devices `next`
    /// opens (invariant 9 and the last certificates). In the cloud every
    /// accepted manifest; in the own store the branch `next` builds on, and
    /// no other candidate.
    fn listed_devices(&self, line: &[usize], next: &ManifestSection) -> transition::LineDevices {
        transition::devices_of_line(&self.sections(line), next)
    }

    /// The sections of the manifests `line` (items).
    fn sections(&self, line: &[usize]) -> Vec<&ManifestSection> {
        line.iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .collect()
    }

    /// Invariant 5, second condition: the highest position of each chain
    /// that the linear history names: the places of the manifests `history`
    /// and their closures, the places of the checkpoints `points` and their
    /// frontiers. In the cloud every accepted one; in the own store the
    /// branch the manifest builds on and the checkpoints its signer knew.
    fn history_positions(&self, history: &[usize], points: &[usize]) -> Vec<(ChainId, u64)> {
        let mut highest = Highest::default();
        let mut note = |chain, position| highest.note(chain, position);
        for &i in history {
            let item = &self.items[i];
            note(item.entry_ref.chain, item.entry_ref.position);
            if let Some(m) = manifest_section(&item.entry) {
                for closed in &m.closed_chains {
                    note(closed.chain, closed.position);
                }
            }
        }
        for &p in points {
            let item = &self.items[p];
            note(item.entry_ref.chain, item.entry_ref.position);
            if let Some(c) = point_section(&item.entry) {
                for head in &c.frontier {
                    note(head.chain, head.position);
                }
            }
        }
        highest.list()
    }

    /// Invariant 5, third condition: the highest position of each chain the
    /// entries `before` a manifest in its signer's chain named (their
    /// `seen_heads`).
    fn signer_seen(&self, before: &[usize]) -> Vec<(ChainId, u64)> {
        let mut highest = Highest::default();
        for &i in before {
            for seen in &self.items[i].entry.seen_heads {
                highest.note(seen.chain, seen.position);
            }
        }
        highest.list()
    }
}

/// Whether a space of this health takes what is new.
fn sound(health: SpaceHealth) -> bool {
    matches!(
        health,
        SpaceHealth::Ok | SpaceHealth::Syncing | SpaceHealth::GenesisUntrusted
    )
}

/// What the entries here say that a later one could be the answer to.
#[derive(Default)]
struct Here {
    /// Each chain, and in `tops` the highest position taken in it.
    chains: Keys,
    tops: Vec<u64>,
    ops: Keys,
    /// Every hash an entry or a pinned head names, and the entries' own.
    named: Keys,
}

impl Here {
    /// Whether a stopped space stays stopped when `item` comes, whatever it
    /// is: an ordinary entry adds no manifest, closure or checkpoint, and
    /// this one is found by no lookup of the entries here, so their outcomes
    /// stay and only reasons to stop may be added. For that
    /// - its body and its hash are new and nobody names it;
    /// - its place is above every place taken in its chain. That it follows
    ///   no entry here (`prev_entry_hash`) is not enough: it could take the
    ///   place under an entry of another branch;
    /// - its `device_id ‖ op_id` is new. In a later segment it could be
    ///   applied before an entry here, which would then be refused.
    ///
    /// Its parents do not matter: past the server's head an entry without
    /// them is blocked, which stops nothing.
    fn stays_stopped_with(&self, item: &Item) -> bool {
        let e = &item.entry;
        matches!(e.section, Section::Ordinary(_))
            && self.named.get(&item.entry_ref.entry_hash).is_none()
            && self
                .chains
                .get(&chain_key(&e.chain))
                .is_none_or(|c| self.tops[c] < e.position)
            && self.ops.get(&own_op_key(e)).is_none()
    }

    fn add(&mut self, item: &Item) {
        let e = &item.entry;
        let chain = chain_key(&e.chain);
        match self.chains.get(&chain) {
            Some(c) => self.tops[c] = self.tops[c].max(e.position),
            None => {
                self.chains.insert(chain, self.tops.len());
                self.tops.push(e.position);
            }
        }
        self.ops.insert(own_op_key(e), 0);
        let mut name = |hash: &[u8; 32]| {
            self.named.insert(hash.to_vec(), 0);
        };
        name(&item.entry_ref.entry_hash);
        name(&e.prev_entry_hash);
        name(&e.manifest_hash);
        e.checkpoint_ref.iter().for_each(&mut name);
        e.seen_heads.iter().for_each(|r| name(&r.entry_hash));
        match &e.section {
            Section::Manifest(m) => {
                name(&m.prev_manifest_hash);
                for c in &m.closed_chains {
                    name(&c.entry_hash);
                    if let Some(fork) = &c.fork {
                        name(&fork.hash_a);
                        name(&fork.hash_b);
                    }
                }
            }
            Section::Checkpoint(c) => {
                name(&c.prev_checkpoint_hash);
                c.frontier.iter().for_each(|r| name(&r.entry_hash));
            }
            Section::ChainSeal(close) => name(&close.entry_hash),
            Section::Ordinary(_) | Section::GenerationClose | Section::UnknownControl(_) => {}
        }
    }
}

/// The key of the operation `entry` is.
fn own_op_key(entry: &LogEntry) -> Vec<u8> {
    op_key(&OpRef {
        device_id: entry.chain.device_id,
        op_id: entry.op_id,
    })
}

/// The checks of signatures in one view.
#[derive(Default)]
struct Signatures {
    /// How many entries were verified so far, those taken back too.
    verified: usize,
    /// In a batch that may be searched, for this call only: what the checks
    /// said, by the entry's hash and the signature. The entry names the
    /// certificate, so nothing else decides.
    found: Option<(Keys, Vec<Result<(), ErrorCode>>)>,
    /// How many signatures were checked.
    #[cfg(test)]
    checked: usize,
}

impl Signatures {
    /// `item` given again with `signature`: one more to check it by, if it is
    /// not verified yet. Only one of a possible length counts, and a few of
    /// them: the oldest goes first, once those held were checked.
    fn add(
        &mut self,
        item: &mut Item,
        signature: &[u8],
        kept: &mut Kept,
        certificates: &dyn CertificateLookup,
    ) {
        let possible = matches!(
            signature.len(),
            sig::SIGNATURE_ED25519_LEN | sig::SIGNATURE_HYBRID_LEN
        );
        if !possible
            || matches!(item.status, Status::Verified)
            || item.signatures.iter().any(|s| s == signature)
        {
            return;
        }
        if item.signatures.len() >= MAX_SIGNATURES {
            let overflowed = item.overflowed;
            self.check(item, kept, certificates);
            if matches!(item.status, Status::Verified) {
                return;
            }
            // Refused ones are gone, and what was pushed out before them is
            // still missing. Without the certificate they are all here.
            item.overflowed = overflowed;
            if item.signatures.len() >= MAX_SIGNATURES {
                item.signatures.remove(0);
                item.overflowed = true;
            }
        }
        item.signatures.push(signature.to_vec());
        item.status = Status::Unverified;
    }

    /// Puts `item` in `list`, or its signature with the entry that is there.
    fn put(
        &mut self,
        list: &mut Vec<Item>,
        item: Item,
        kept: &mut Kept,
        certificates: &dyn CertificateLookup,
    ) {
        match list.iter_mut().find(|k| k.entry_ref == item.entry_ref) {
            Some(known) => self.add(known, &item.signatures[0], kept, certificates),
            None => list.push(item),
        }
    }

    /// Checks the signatures of `item`, if it is not verified yet and its
    /// certificate is given, and keeps the certificate of a verified one.
    fn check(&mut self, item: &mut Item, kept: &mut Kept, certificates: &dyn CertificateLookup) {
        if !matches!(item.status, Status::Unverified) || item.signatures.is_empty() {
            return;
        }
        let Some(certificate) = certificates.certificate(&item.entry.device_certificate_hash)
        else {
            return;
        };
        // A certificate is the key of one device: another device's one
        // cannot sign in this chain, and such an entry takes no place.
        if certificate.device_id != item.entry.chain.device_id {
            item.status = Status::Invalid(ErrorCode::LogAuthorNotPermitted);
            return;
        }
        let mut status = Status::Invalid(ErrorCode::SignatureInvalid);
        for signature in &item.signatures {
            match self.verify(item, signature, certificate) {
                Ok(()) => {
                    status = Status::Verified;
                    item.verified_at = self.verified;
                    self.verified += 1;
                    // An entry of a fork proof may name a certificate
                    // no manifest given names (2b «Замена сертификата в
                    // составе»).
                    kept.keep(&item.entry.device_certificate_hash, certificates);
                    break;
                }
                Err(code) => status = Status::Invalid(code),
            }
        }
        // Checked and refused: a later copy is checked on its own. If a
        // signature was pushed out unchecked, the entry waits for one.
        if !matches!(status, Status::Verified) {
            item.signatures.clear();
            if item.overflowed {
                item.overflowed = false;
                return;
            }
        }
        item.status = status;
    }

    /// Whether `signature` of `item` is by the key of `certificate`.
    fn verify(
        &mut self,
        item: &Item,
        signature: &[u8],
        certificate: &crate::v2::identity::DeviceCertificate,
    ) -> Result<(), ErrorCode> {
        let mut key = Vec::new();
        if let Some((index, answers)) = &self.found {
            key = [&item.entry_ref.entry_hash, signature].concat();
            if let Some(i) = index.get(&key) {
                return answers[i];
            }
        }
        #[cfg(test)]
        {
            self.checked += 1;
        }
        let answer =
            entry::verify_entry(&certificate.sig_public_key, &item.body, signature).map(|_| ());
        if let Some((index, answers)) = &mut self.found {
            index.insert(key, answers.len());
            answers.push(answer);
        }
        answer
    }
}

/// The entries of the log and, for a fork proof only, those given beside a
/// manifest.
struct Proofs<'a> {
    run: &'a Run<'a>,
    evidence: &'a [Item],
}

impl EntryLookup for Proofs<'_> {
    fn at(&self, chain: &ChainId, position: u64) -> Option<&LogEntry> {
        self.run.at(chain, position)
    }
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&LogEntry> {
        self.run
            .by_hash(hash)
            .or_else(|| {
                self.evidence
                    .iter()
                    .find(|e| {
                        matches!(e.status, Status::Verified) && e.entry_ref.entry_hash == *hash
                    })
                    .map(|e| &e.entry)
            })
            .or_else(|| {
                self.run
                    .proof_only
                    .get(hash)
                    .map(|i| &self.run.items[i].entry)
            })
    }
}

/// The entries by hash and by place, for every run of one evaluation.
struct Index {
    /// Before any rule: refused by verification, else waiting.
    out: Vec<EntryOutcome>,
    by_hash: Keys,
    places: Keys,
    /// Verified entries with no place (manifests not all here yet, or
    /// another genesis): no place, but a signed equivocation among them
    /// still proves a fork whatever manifest it names.
    proof_only: Keys,
    chains: Vec<ChainId>,
    chain_index: Keys,
    integrity: Option<ErrorCode>,
    /// Verified entries at a place another one holds.
    forks: Vec<usize>,
    /// By item: a verified entry, the manifests under it not all here.
    unplaced: Vec<bool>,
    /// What the pins confirm (`SpaceView::confirmed`), by hash.
    confirmed: Keys,
    /// By item: the newer writer's manifest under a manifest
    /// (`SpaceView::newer_manifests`).
    newer: Vec<Option<usize>>,
    /// `SpaceView::held`, which the walks add to.
    held: RefCell<Held>,
}

/// Which closures a manifest of the own device on top of the main branch's
/// tip can write: invariant 5's conditions 2 and 3, an inherited closure
/// exempt (`accumulated_closures`).
struct Writable {
    inherited: Vec<Closed>,
    history: Vec<(ChainId, u64)>,
    seen: Vec<(ChainId, u64)>,
}

impl Writable {
    fn passes(&self, c: &Closed) -> bool {
        let above = |list: &[(ChainId, u64)]| {
            list.iter()
                .any(|(chain, position)| *chain == c.chain && c.position < *position)
        };
        self.inherited.contains(c) || !(above(&self.history) || above(&self.seen))
    }
}

/// The checkpoints judged in one branch of the own store: for each, its set
/// or why it is not valid there.
type Judged = Vec<(usize, Result<Vec<EntryRef>, ErrorCode>)>;

/// Where the manifests an entry names lead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lineage {
    /// To the trusted genesis: the entry is of the generation's set.
    Trusted,
    /// To another manifest of seq 1.
    Foreign,
    /// To a manifest not given yet.
    Unknown,
}

/// What the own store's levels make of a manifest, before any other entry
/// is read (2a «Развилка составов»).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// A candidate of its level: its closures hold in every branch.
    Candidate,
    /// Something it needs is not here yet, or the manifest before it is no
    /// candidate.
    Waits,
    /// Its place is refused: past a closure of a level below
    /// (`log_after_cut`), or after a chain that does not hold.
    Refused(ErrorCode),
    /// A closure of a level below names another entry at its place.
    Forked,
    /// Invalid: its author's chain goes no further.
    Discarded,
}

impl Verdict {
    /// Whether the manifest refuses the rest of its author's chain with it: any
    /// refusal but a cut (rule 1 of the `levels`).
    fn refuses_chain(self) -> bool {
        matches!(self, Verdict::Refused(code) if code != ErrorCode::LogAfterCut)
    }
}

/// The own store's manifests, decided level by level.
struct Levels {
    /// By item; `None` for what is no manifest of this generation.
    verdicts: Vec<Option<Verdict>>,
    /// By item: a manifest that needs a file, and may act once it comes; one
    /// whose line is not all here as well, which has no verdict.
    awaits: Vec<bool>,
    /// By item: a manifest that is no candidate, and its author read an entry
    /// that is not here, or the author of another such one under it did. That
    /// entry may take away the closure that refused what the manifest stands on.
    saw_more: Vec<bool>,
    /// By level, and within a level by chain and position.
    candidates: Vec<usize>,
}

/// How one run reads the entries: the own store's levels and the order of
/// its checkpoints and of its generation close.
struct Order<'a> {
    levels: Option<&'a Levels>,
    stuck: &'a Keys,
    prefer: &'a Keys,
    close: CloseRule,
}

/// The seals that act in one trial of a close: the place of each, and the
/// chain of the close's author (2b «Печать цепочки»).
#[derive(Default)]
struct Seals {
    at: Vec<(ChainId, u64)>,
    author: Option<ChainId>,
}

impl Seals {
    /// Above an acting seal of its chain only a closing manifest stands
    /// (2b «Печать цепочки»): the manifest `next` of `entry`, after `prev`,
    /// is cut.
    fn cut(
        &self,
        entry: &LogEntry,
        prev: Option<&ManifestSection>,
        next: &ManifestSection,
    ) -> bool {
        match (&self.author, prev) {
            (Some(author), Some(prev)) => {
                self.at
                    .iter()
                    .any(|(c, p)| *c == entry.chain && *p < entry.position)
                    && !transition::is_closing_manifest(prev, next, author)
            }
            _ => false,
        }
    }
}

/// One run of the cloud's rules: the manifests it accepted, whose closures the
/// next one knows from the start, and the entries it refused in their place.
#[derive(Clone)]
struct CloudRun {
    accepted: Vec<usize>,
    refused: Vec<bool>,
}

/// What one run of the rules gave.
struct Pass {
    out: Vec<EntryOutcome>,
    /// The entries the rules let act, before the streams are ordered: applied,
    /// or without a place in their stream, which waits or is blocked in `out`.
    taken: Vec<bool>,
    /// The entries this one run refused in their place. In `out` they cannot
    /// be told from those that never had their turn and are cut behind a
    /// closure.
    refused: Vec<bool>,
    /// The cloud's runs up to this one.
    runs: Vec<CloudRun>,
    /// The checkpoints that waited for more than a sibling when the walk ended,
    /// before the generation close cut any.
    waiting_points: Vec<usize>,
    /// The first integrity error found.
    integrity: Option<ErrorCode>,
    /// A fork was found, first or not, or on an entry applied before the
    /// closure it contradicts.
    forked: bool,
    /// The forks no closure closes: the entry without the place.
    open_forks: Vec<usize>,
    /// The entries at a closure's place that are not the one it names.
    at_closures: Vec<usize>,
    /// The entries behind any other integrity error, a list for each run.
    broken: Vec<Vec<usize>>,
    stopped: bool,
    held: Vec<bool>,
    /// The manifests of the run: in the own store the candidates, less what
    /// a generation close cut.
    manifests: Vec<usize>,
    /// The manifests only some runs of a round accept, some of them twice:
    /// they wait, and their closures act (`SpaceView::settle_cloud`).
    alternating: Vec<usize>,
    /// The own store's candidates, before any generation close: what the
    /// recount remembers.
    candidates: Vec<usize>,
    orders: Vec<(Uuid, Vec<[u8; 32]>)>,
    dangling: bool,
    /// The own store's close whose seals acted in the run (an item).
    sealed: Option<usize>,
}

impl Pass {
    /// Makes this run what it and `other` have in common, two of those the
    /// cloud's rules go round. What only one of them finds waits for the
    /// anchor, but for a fork: another hash at the place of a closure is one,
    /// anchor or not (2a, rule 3).
    ///
    /// `held` and `dangling` stay as they are. Two runs of a round differ in
    /// a manifest, and it waits now. No stop holds it back, since no run
    /// accepts what stands past a stop or names what does: the space waits,
    /// whatever they say.
    fn agree(&mut self, other: &Pass, ix: &Index) {
        for (o, x) in self.out.iter_mut().zip(&other.out) {
            if o != x {
                *o = EntryOutcome::Waiting;
            }
        }
        for (t, x) in self.taken.iter_mut().zip(&other.taken) {
            *t &= x;
        }
        self.forked |= other.forked;
        self.integrity = match (self.integrity, other.integrity) {
            _ if self.forked => Some(ErrorCode::LogFork),
            (Some(a), Some(b)) => Some(if a.as_str() < b.as_str() { a } else { b }),
            _ => None,
        };
        for (ours, theirs) in [
            (&mut self.open_forks, &other.open_forks),
            (&mut self.at_closures, &other.at_closures),
        ] {
            ours.extend(theirs);
            ours.sort_unstable();
            ours.dedup();
        }
        self.broken.extend(other.broken.iter().cloned());
        self.stopped &= other.stopped;
        let marked = |list: &[usize]| {
            let mut marks = vec![false; ix.out.len()];
            list.iter().for_each(|&m| marks[m] = true);
            marks
        };
        let (ours, theirs) = (marked(&self.manifests), marked(&other.manifests));
        let all = self.manifests.iter().chain(&other.manifests).copied();
        self.alternating
            .extend(all.filter(|&m| ours[m] != theirs[m]));
        self.manifests.retain(|&m| theirs[m]);
        // What applies in both stands in the same order in both.
        for (_, order) in &mut self.orders {
            order.retain(|hash| {
                let i = ix.by_hash.get(hash);
                i.is_some_and(|i| self.out[i] == EntryOutcome::Applied)
            });
        }
        self.orders.retain(|(_, order)| !order.is_empty());
    }
}

enum Decision {
    Wait,
    /// Waits only for a checkpoint of its level that goes first.
    WaitForSibling,
    Stop,
    Reject(ErrorCode),
    Integrity(ErrorCode),
    Discard,
    /// Not applied, and the chain goes on past it.
    Skip(EntryOutcome),
    Apply {
        seq: u64,
        kind: Applied,
    },
}

/// What an applied entry adds to the run.
enum Applied {
    Entry,
    Manifest,
    /// A checkpoint, with what it adds to the set of the one before.
    Point(Box<Addition>),
    Close,
}

/// The generation close of a run: its entry, its checkpoint and the hashes of
/// that one's set.
struct Closing {
    at: usize,
    point: usize,
    kept: Keys,
}

/// `pins` that acknowledge `extra` too, ascending and once each; `pins` as
/// they are when the list would not fit.
fn acknowledging(pins: Pins, extra: &[[u8; 32]]) -> Pins {
    let list: Vec<[u8; 32]> = pins.acknowledged.iter().chain(extra).copied().collect();
    let mut keys = Keys::default();
    for (k, hash) in list.iter().enumerate() {
        keys.insert(hash.to_vec(), k);
    }
    let mut next = pins.clone();
    next.acknowledged = keys.values().into_iter().map(|k| list[k]).collect();
    within_limits(next, &pins)
}

/// `next`, or `earlier` when `next` holds more than the pins' bytes can.
fn within_limits(next: Pins, earlier: &Pins) -> Pins {
    if next.check().is_ok() {
        next
    } else {
        earlier.clone()
    }
}

/// Whether `manifest_hash` names an accepted manifest off the own store's
/// main branch: such a reference does not count for monotonicity.
fn off_main(main: &[usize], index: &Keys, manifest_hash: &[u8; 32]) -> bool {
    !main.is_empty() && index.get(manifest_hash).is_some_and(|m| !main.contains(&m))
}

fn point_section(entry: &LogEntry) -> Option<&CheckpointSection> {
    match &entry.section {
        Section::Checkpoint(c) => Some(c),
        _ => None,
    }
}

/// Entries of the graph of a stream (2a «Граф потока»); a newer writer's
/// entry is not one (2b M-4).
fn in_graph(entry: &LogEntry) -> bool {
    matches!(
        entry.content_kind,
        entry::KIND_OPERATION | entry::KIND_SNAPSHOT
    ) && !entry.needs_newer_version()
}

/// No entries: the genesis of the next generation names none.
struct NoEntries;

impl EntryLookup for NoEntries {
    fn at(&self, _: &ChainId, _: u64) -> Option<&LogEntry> {
        None
    }
    fn by_hash(&self, _: &[u8; 32]) -> Option<&LogEntry> {
        None
    }
}

/// Certificates kept by hash.
#[derive(Clone, Default)]
struct Kept {
    index: Keys,
    list: Vec<crate::v2::identity::DeviceCertificate>,
}

impl Kept {
    fn keep(&mut self, hash: &[u8; 32], from: &dyn CertificateLookup) {
        if self.index.get(hash).is_some() {
            return;
        }
        if let Some(certificate) = from.certificate(hash) {
            self.index.insert(hash.to_vec(), self.list.len());
            self.list.push(certificate.clone());
        }
    }
}

impl CertificateLookup for Kept {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&crate::v2::identity::DeviceCertificate> {
        self.index.get(hash).map(|i| &self.list[i])
    }
}

/// The view's certificates, then those given beside a draft.
struct Beside<'a> {
    kept: &'a Kept,
    given: &'a dyn CertificateLookup,
}

impl CertificateLookup for Beside<'_> {
    fn certificate(&self, hash: &[u8; 32]) -> Option<&crate::v2::identity::DeviceCertificate> {
        self.kept
            .certificate(hash)
            .or_else(|| self.given.certificate(hash))
    }
}

#[cfg(test)]
mod tests;
