//! The client's view of one space in one generation (document 2a «Роли и
//! закрытие», «Порядок и причинная история», «Обнаружение сокрытия»).
//!
//! The view is a function of the set of entries it was given: every call that
//! adds something runs the whole generation again, so the order of arrival
//! does not change what is applied. Only what stops the whole space (an
//! unknown control kind, `integrity-withheld`, an integrity error) depends on
//! the moment: from it on nothing new is applied.

use uuid::Uuid;

use super::checkpoint::{CheckpointSection, REPLACES_PREFIX_NONE};
use super::entry::{self, ChainId, EntryRef, LogEntry, OpRef, Section};
use super::keys::{Keys, chain_key, op_key, place_key, uuid_key};
use super::manifest::{self, Closed, ManifestSection, Role};
use super::rights::{self, ManifestHistory};
use super::state::{StreamOrder, order_stream};
use super::transition::{self, CertificateLookup, EntryLookup, Profile, TransitionContext};
use crate::v2::error::ErrorCode;
use crate::v2::tlv::Tlv;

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
}

/// What the client keeps between sessions (2a «Закрепления клиента»).
/// `chain_heads` is ordered by chain, one per chain: a list, not a map, as
/// every map type costs the WASM engine module kilobytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pins {
    pub log_generation: u32,
    pub generation_close: Option<[u8; 32]>,
    pub chain_heads: Vec<EntryRef>,
    pub manifest: Option<(u64, [u8; 32])>,
    pub checkpoint: Option<(u64, [u8; 32])>,
}

/// What changed for the engine since the last `take_changes`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub rolled_back: Vec<EntryRef>,
    pub blocked: Vec<EntryRef>,
    pub reordered_streams: Vec<Uuid>,
}

/// Signatures kept for one entry while its certificate is unknown.
pub(crate) const MAX_SIGNATURES: usize = 4;

#[derive(Clone)]
enum Status {
    /// Its certificate is not known yet.
    Unverified,
    Invalid(ErrorCode),
    Verified,
}

#[derive(Clone)]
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
}

/// The view of the entries during one run: verified entries by hash and by
/// place, and the manifests accepted so far.
struct Run<'a> {
    items: &'a [Item],
    by_hash: &'a Keys,
    places: &'a Keys,
    manifests: &'a [usize],
    manifest_index: &'a Keys,
    /// Manifests whose closures hold from the start of the run.
    closing: &'a [usize],
    /// When the space is stopped: the only entries that may apply.
    allowed: Option<&'a Keys>,
    /// The entries the pins confirm, by hash: the pinned heads (the earlier
    /// session's and the last good state of this one) and their ancestors.
    confirmed: &'a Keys,
    /// The checkpoints accepted so far, in order.
    points: &'a [Point],
    /// The own store's main branch of manifests, by level; empty in the cloud.
    main: &'a [usize],
    /// The outcomes decided so far in this run.
    decided: &'a [EntryOutcome],
    /// The own store's checkpoints a whole settle left waiting: they hold
    /// back no sibling (2a «Развилка контрольных точек»).
    stuck: &'a Keys,
    /// The own store's checkpoints that go first at their level: those under
    /// a generation close that applies (2a «generation-close»).
    prefer: &'a Keys,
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
            rights::check_entry_rights(entry, &Main { run: self }, self)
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

    /// The closures of the manifests of a run below level `seq`.
    fn closures_below(&self, chain: &ChainId, seq: u64) -> Vec<&Closed> {
        self.closing
            .iter()
            .chain(self.manifests.iter().filter(|i| !self.closing.contains(i)))
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .filter(|m| m.manifest_seq < seq)
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
}

/// The manifests of a run as entries name them (`Run::named`).
struct Main<'r, 'a> {
    run: &'r Run<'a>,
}

impl ManifestHistory for Main<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.run.named(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.run.closures(chain)
    }
}

/// The manifests of a run for a manifest of level `seq` in the own store:
/// only the closures of the levels below count for its signer.
struct Below<'r, 'a> {
    run: &'r Run<'a>,
    seq: u64,
}

impl ManifestHistory for Below<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.run.manifest(manifest_hash)
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.run.closures_below(chain, self.seq)
    }
}

/// The manifests of a run up to one of them, for a checkpoint that names it.
struct UpTo<'r, 'a> {
    run: &'r Run<'a>,
    manifests: &'r [usize],
}

impl ManifestHistory for UpTo<'_, '_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.manifests
            .iter()
            .find(|&&i| self.run.items[i].entry_ref.entry_hash == *manifest_hash)
            .and_then(|&i| manifest_section(&self.run.items[i].entry))
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.manifests
            .iter()
            .filter_map(|&i| manifest_section(&self.run.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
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
                c.position <= self.position || self.run.by_hash.get(&c.entry_hash).is_some()
            })
            .collect()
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

fn manifest_section(entry: &LogEntry) -> Option<&ManifestSection> {
    match &entry.section {
        Section::Manifest(m) => Some(m),
        _ => None,
    }
}

impl ManifestHistory for Run<'_> {
    fn manifest(&self, manifest_hash: &[u8; 32]) -> Option<&ManifestSection> {
        self.manifest_index
            .get(manifest_hash)
            .and_then(|i| manifest_section(&self.items[i].entry))
    }
    fn closures(&self, chain: &ChainId) -> Vec<&Closed> {
        self.closing
            .iter()
            .chain(self.manifests.iter().filter(|i| !self.closing.contains(i)))
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.chain == *chain)
            .collect()
    }
}

/// The client's view of one space in one generation.
pub struct SpaceView {
    profile: Profile,
    space_id: Uuid,
    log_generation: u32,
    anchor: [u8; 32],
    previous_generation_last: Option<ManifestSection>,
    own_device: Option<Uuid>,
    pins: Option<Pins>,
    items: Vec<Item>,
    by_body: Keys,
    /// Entries that prove a fork, given beside a manifest; never applied.
    evidence: Vec<Item>,
    /// The certificates of the devices the manifests name, as given.
    certificates: Kept,
    reached_head: bool,
    outcomes: Vec<EntryOutcome>,
    /// Which entries the rules admit, before a stop holds them back: what the
    /// pins record, whatever the order of arrival.
    admitted: Vec<bool>,
    /// The pins of the last sound state.
    last_good: Option<Pins>,
    health: SpaceHealth,
    /// The hashes applied when the space stopped; nothing else is applied
    /// while it stays stopped.
    frozen: Option<Keys>,
    manifests: Vec<usize>,
    /// The own store's manifests that were candidates in a sound state: one
    /// that stops being one is an integrity error (2a «Пересчёт против
    /// закреплений»).
    candidates: Keys,
    /// The placed order of each stream, for `reordered_streams`.
    orders: Vec<(Uuid, Vec<[u8; 32]>)>,
    changes: Changes,
}

impl SpaceView {
    pub fn new(
        profile: Profile,
        space_id: Uuid,
        log_generation: u32,
        anchor: [u8; 32],
        previous_generation_last: Option<ManifestSection>,
        own_device: Option<Uuid>,
        pins: Option<Pins>,
    ) -> SpaceView {
        SpaceView {
            profile,
            space_id,
            log_generation,
            anchor,
            previous_generation_last,
            own_device,
            pins,
            items: Vec::new(),
            by_body: Keys::default(),
            evidence: Vec::new(),
            certificates: Kept::default(),
            reached_head: false,
            outcomes: Vec::new(),
            admitted: Vec::new(),
            last_good: None,
            candidates: Keys::default(),
            health: SpaceHealth::Ok,
            frozen: None,
            manifests: Vec::new(),
            orders: Vec::new(),
            changes: Changes::default(),
        }
    }

    /// Takes an entry, in any order. `Err` only for bytes that are not an
    /// entry; a bad signature is the entry's outcome.
    pub fn ingest(
        &mut self,
        body: &[u8],
        signature: &[u8],
        certificates: &dyn CertificateLookup,
    ) -> Result<(), ErrorCode> {
        let entry = LogEntry::parse(body)?;
        let hash = entry::entry_hash(body);
        let entry_ref = entry.entry_ref(hash);
        let item = Item {
            body: body.to_vec(),
            signatures: vec![signature.to_vec()],
            overflowed: false,
            entry_ref,
            entry,
            status: Status::Unverified,
        };
        match self.by_body.get(&hash) {
            // The same entry again, or a better signature for it.
            Some(i) => {
                let known = &mut self.items[i];
                // Only a signature of a possible length, and a few of them:
                // the oldest goes first.
                let possible = matches!(
                    signature.len(),
                    crate::v2::sig::SIGNATURE_ED25519_LEN | crate::v2::sig::SIGNATURE_HYBRID_LEN
                );
                // A refusal for the entry's content is its author's: final.
                let open = match known.status {
                    Status::Verified => false,
                    Status::Invalid(code) => code != ErrorCode::EncodingNonCanonical,
                    Status::Unverified => true,
                };
                if possible && open && !known.signatures.iter().any(|s| s == signature) {
                    if known.signatures.len() >= MAX_SIGNATURES {
                        known.signatures.remove(0);
                        known.overflowed = true;
                    }
                    known.signatures.push(signature.to_vec());
                    known.status = Status::Unverified;
                }
            }
            None => {
                self.by_body.insert(hash.to_vec(), self.items.len());
                self.items.push(item);
            }
        }
        self.verify(certificates);
        self.evaluate();
        Ok(())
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
        if self.evidence.iter().any(|e| e.entry_ref.entry_hash == hash) {
            return Ok(());
        }
        let status = match certificates.certificate(&entry.device_certificate_hash) {
            Some(c) if c.device_id != entry.chain.device_id => {
                Status::Invalid(ErrorCode::LogAuthorNotPermitted)
            }
            Some(c) => match entry::verify_entry(&c.sig_public_key, body, signature) {
                Ok(_) if entry.ext != Tlv::default() => {
                    Status::Invalid(ErrorCode::EncodingNonCanonical)
                }
                Ok(_) => Status::Verified,
                Err(code) => Status::Invalid(code),
            },
            None => Status::Unverified,
        };
        self.evidence.push(Item {
            body: body.to_vec(),
            signatures: vec![signature.to_vec()],
            overflowed: false,
            entry_ref: entry.entry_ref(hash),
            entry,
            status,
        });
        self.evaluate();
        Ok(())
    }

    /// The client has read the log up to the server's head: what still waits
    /// for something the server should have given is withheld.
    pub fn reached_server_head(&mut self) {
        self.reached_head = true;
        self.evaluate();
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

    /// The pins to keep: in an integrity error or withheld, the last ones of
    /// a sound state (or those of the earlier session), never lower.
    pub fn pins(&self) -> Pins {
        if matches!(
            self.health,
            SpaceHealth::IntegrityError(_) | SpaceHealth::Withheld
        ) && let Some(kept) = self.last_good.as_ref().or(self.pins.as_ref())
        {
            return kept.clone();
        }
        // Stopped: not below the last sound state either.
        self.current_pins(self.health == SpaceHealth::StoppedUntilUpdate)
    }

    /// The pins of the entries the rules admit, never below those of the
    /// earlier session; with `hold`, nor below those of the last sound state.
    /// In a sound state they are a function of the set of entries.
    fn current_pins(&self, hold: bool) -> Pins {
        let mut chain_heads: Vec<EntryRef> = Vec::new();
        let mut index = Keys::default();
        for (i, item) in self.items.iter().enumerate() {
            if !self.admitted[i] {
                continue;
            }
            let key = chain_key(&item.entry_ref.chain);
            match index.get(&key) {
                Some(at) if chain_heads[at].position >= item.entry_ref.position => {}
                Some(at) => chain_heads[at] = item.entry_ref,
                None => {
                    index.insert(key, chain_heads.len());
                    chain_heads.push(item.entry_ref);
                }
            }
        }
        let last_good = self.last_good.iter().filter(|_| hold);
        for earlier in self.pins.iter().chain(last_good.clone()) {
            for pinned in &earlier.chain_heads {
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
        }
        let mut order = Keys::default();
        for (i, head) in chain_heads.iter().enumerate() {
            order.insert(chain_key(&head.chain), i);
        }
        // The last accepted checkpoint and the generation close.
        let mut checkpoint: Option<(u64, [u8; 32])> = None;
        let mut generation_close: Option<[u8; 32]> = None;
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
                Section::GenerationClose => generation_close = Some(item.entry_ref.entry_hash),
                _ => {}
            }
        }
        let earlier: Vec<&Pins> = self.pins.iter().chain(last_good.clone()).collect();
        Pins {
            log_generation: self.log_generation,
            generation_close: generation_close.or(earlier.iter().find_map(|p| p.generation_close)),
            chain_heads: order.values().into_iter().map(|i| chain_heads[i]).collect(),
            manifest: self
                .main_branch(&self.manifests, &[])
                .last()
                .or(self
                    .manifests
                    .last()
                    .filter(|_| self.profile == Profile::Cloud))
                .and_then(|&i| {
                    manifest_section(&self.items[i].entry)
                        .map(|m| (m.manifest_seq, self.items[i].entry_ref.entry_hash))
                })
                .into_iter()
                .chain(self.pins.as_ref().and_then(|p| p.manifest))
                .chain(last_good.filter_map(|p| p.manifest))
                .max_by_key(|(seq, _)| *seq),
            checkpoint: checkpoint
                .into_iter()
                .chain(earlier.iter().filter_map(|p| p.checkpoint))
                .max_by_key(|(seq, _)| *seq),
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
        core::mem::take(&mut self.changes)
    }

    fn verify(&mut self, certificates: &dyn CertificateLookup) {
        for item in &self.items {
            if let Section::Manifest(m) = &item.entry.section {
                for slot in m.members.iter().flat_map(|member| &member.devices) {
                    self.certificates
                        .keep(&slot.device_certificate_hash, certificates);
                }
            }
        }
        for item in self.items.iter_mut().chain(self.evidence.iter_mut()) {
            if !matches!(item.status, Status::Unverified) || item.signatures.is_empty() {
                continue;
            }
            let Some(certificate) = certificates.certificate(&item.entry.device_certificate_hash)
            else {
                continue;
            };
            // A certificate is the key of one device: another device's one
            // cannot sign in this chain, and such an entry takes no place.
            if certificate.device_id != item.entry.chain.device_id {
                item.status = Status::Invalid(ErrorCode::LogAuthorNotPermitted);
                continue;
            }
            let mut status = Status::Invalid(ErrorCode::SignatureInvalid);
            for signature in &item.signatures {
                match entry::verify_entry(&certificate.sig_public_key, &item.body, signature) {
                    Ok(_) => {
                        status = Status::Verified;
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
                    continue;
                }
            }
            item.status = match status {
                Status::Verified if item.entry.ext != Tlv::default() => {
                    Status::Invalid(ErrorCode::EncodingNonCanonical)
                }
                status => status,
            };
        }
    }

    /// The whole generation again, from the entries given so far.
    fn evaluate(&mut self) {
        let ix = self.index();
        let full = self.settle(&ix, None);
        let health = self.health_of(&ix, &full);
        let admitted: Vec<bool> = full
            .out
            .iter()
            .map(|o| *o == EntryOutcome::Applied)
            .collect();
        // The pins follow what the rules admit, as the heads do.
        let admitted_manifests = full.manifests.clone();
        let pass = if matches!(health, SpaceHealth::Ok | SpaceHealth::Syncing) {
            self.frozen = None;
            full
        } else {
            // From the moment the space stops, nothing new is applied and
            // nothing new acts: the run takes only what was applied then.
            let frozen = match self.frozen.take() {
                Some(frozen) => frozen,
                None => {
                    let mut applied = Keys::default();
                    for (i, outcome) in self.outcomes.iter().enumerate() {
                        if *outcome == EntryOutcome::Applied {
                            applied.insert(self.items[i].entry_ref.entry_hash.to_vec(), 0);
                        }
                    }
                    applied
                }
            };
            let pass = self.settle(&ix, Some(&frozen));
            self.frozen = Some(frozen);
            pass
        };
        self.record_changes(&pass.out, &pass.orders);
        self.outcomes = pass.out;
        self.admitted = admitted;
        self.health = health;
        self.manifests = admitted_manifests;
        self.orders = pass.orders;
        // After every field above: the pins read them.
        if matches!(health, SpaceHealth::Ok | SpaceHealth::Syncing) {
            self.last_good = Some(self.current_pins(false));
            if self.profile == Profile::OwnStore {
                for &i in &self.manifests {
                    self.candidates
                        .insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                }
            }
        }
    }

    /// The entries the pins confirm: each pinned head (the earlier session's
    /// pins and the last good state of this session) that is here, and its
    /// ancestors by hash as far as they are here.
    fn confirmed(&self, ix: &Index) -> Keys {
        self.ancestors(ix, self.pins.iter().chain(&self.last_good))
    }

    /// The pinned heads of `pins` that are here, and their ancestors by hash.
    fn ancestors<'p>(&self, ix: &Index, pins: impl Iterator<Item = &'p Pins>) -> Keys {
        let mut set = Keys::default();
        for head in pins.flat_map(|p| &p.chain_heads) {
            let mut at = head.entry_hash;
            while let Some(i) = ix.by_hash.get(&at) {
                let item = &self.items[i];
                if item.entry_ref.chain != head.chain
                    || !matches!(item.status, Status::Verified)
                    || set.get(&at).is_some()
                {
                    break;
                }
                set.insert(at.to_vec(), i);
                at = item.entry.prev_entry_hash;
            }
        }
        set
    }

    /// The entries by hash and by place, once per evaluation.
    fn index(&self) -> Index {
        let mut ix = Index {
            out: vec![EntryOutcome::Waiting; self.items.len()],
            by_hash: Keys::default(),
            places: Keys::default(),
            bad: Keys::default(),
            chains: Vec::new(),
            chain_index: Keys::default(),
            integrity: None,
            forks: Vec::new(),
        };
        for (i, item) in self.items.iter().enumerate() {
            let r = &item.entry_ref;
            let place = place_key(&r.chain, r.position);
            match item.status {
                Status::Unverified => continue,
                Status::Invalid(code) => {
                    ix.out[i] = EntryOutcome::Rejected(code);
                    // Signed by its author and refused for its content: it
                    // takes its place, and the rest of the chain goes with it
                    // (rule 1). A bad signature speaks for no one.
                    if code != ErrorCode::EncodingNonCanonical
                        || item.entry.space_id != self.space_id
                        || item.entry.log_generation != self.log_generation
                    {
                        continue;
                    }
                    ix.bad.insert(place, i);
                }
                Status::Verified
                    if item.entry.space_id != self.space_id
                        || item.entry.log_generation != self.log_generation =>
                {
                    ix.out[i] = EntryOutcome::Rejected(ErrorCode::LogChainMismatch);
                    ix.integrity.get_or_insert(ErrorCode::LogChainMismatch);
                    continue;
                }
                Status::Verified => {
                    ix.by_hash.insert(r.entry_hash.to_vec(), i);
                    // Two entries at one place: a fork, unless a closure
                    // below it ends up cutting both. The first given keeps
                    // the place.
                    if ix.places.get(&place).is_some() {
                        ix.forks.push(i);
                    } else {
                        ix.places.insert(place, i);
                    }
                }
            }
            if ix.chain_index.get(&chain_key(&r.chain)).is_none() {
                ix.chain_index.insert(chain_key(&r.chain), ix.chains.len());
                ix.chains.push(r.chain);
            }
        }
        ix
    }

    /// The rules to their fixed point, with the closures of the accepted
    /// manifests known from the start, so an entry past a cut never counts
    /// (its `op_id` included).
    fn settle(&self, ix: &Index, allowed: Option<&Keys>) -> Pass {
        let none = Keys::default();
        let pass = self.settle_points(ix, allowed, &none);
        if self.profile != Profile::OwnStore {
            return pass;
        }
        // A generation close is final: when one would apply with the
        // checkpoints under it going first at their levels, they do. The
        // closes in the order of their hashes; none when one applies already.
        let close_applied = |p: &Pass| {
            self.items.iter().enumerate().any(|(i, item)| {
                item.entry.content_kind == entry::KIND_GENERATION_CLOSE
                    && p.out[i] == EntryOutcome::Applied
            })
        };
        if close_applied(&pass) {
            return pass;
        }
        let mut closes: Vec<usize> = (0..self.items.len())
            .filter(|&i| {
                let item = &self.items[i];
                item.entry.content_kind == entry::KIND_GENERATION_CLOSE
                    && matches!(item.status, Status::Verified)
                    && item.entry.checkpoint_ref.is_some()
            })
            .collect();
        closes.sort_by_key(|&i| self.items[i].entry_ref.entry_hash);
        for k in closes {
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
            let trial = self.settle_points(ix, allowed, &prefer);
            if trial.out[k] == EntryOutcome::Applied {
                return trial;
            }
        }
        pass
    }

    /// The rules to their fixed point, then again with the own store's
    /// checkpoints that wait for anything but a sibling set aside: they hold
    /// no sibling back (2a «Развилка контрольных точек»), until the set of
    /// those stops growing.
    fn settle_points(&self, ix: &Index, allowed: Option<&Keys>, prefer: &Keys) -> Pass {
        let mut stuck = Keys::default();
        loop {
            let pass = self.settle_with(ix, allowed, &stuck, prefer);
            if self.profile != Profile::OwnStore {
                return pass;
            }
            let before = stuck.len();
            for (i, item) in self.items.iter().enumerate() {
                let hash = &item.entry_ref.entry_hash;
                if pass.out[i] == EntryOutcome::Waiting
                    && point_section(&item.entry).is_some()
                    && pass.behind_sibling.get(hash).is_none()
                {
                    stuck.insert(hash.to_vec(), i);
                }
            }
            if stuck.len() == before {
                return pass;
            }
        }
    }

    fn settle_with(&self, ix: &Index, allowed: Option<&Keys>, stuck: &Keys, prefer: &Keys) -> Pass {
        let mut closing: Vec<usize> = Vec::new();
        let mut pass = self.walk(ix, &closing, allowed, stuck, prefer);
        // Each round changes the set of manifests, so there are at most as
        // many rounds as manifests; the check after the walk takes the rest.
        let rounds = self
            .items
            .iter()
            .filter(|i| i.entry.content_kind == entry::KIND_MANIFEST)
            .count();
        let mut before: Option<Pass> = None;
        for _ in 0..rounds {
            if pass.manifests == closing {
                break;
            }
            closing = pass.manifests.clone();
            before = Some(std::mem::replace(
                &mut pass,
                self.walk(ix, &closing, allowed, stuck, prefer),
            ));
        }
        if pass.manifests == closing {
            return pass;
        }
        // A closure whose anchor has not come makes what it holds back flip
        // with the manifests that close: all that differs waits for the
        // anchor. Without such a closure, closures undo each other: no sound
        // state.
        let unknown_anchor = pass
            .manifests
            .iter()
            .chain(&closing)
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .any(|c| c.position > 0 && ix.by_hash.get(&c.entry_hash).is_none());
        match before {
            Some(other) if unknown_anchor => {
                for (o, x) in pass.out.iter_mut().zip(&other.out) {
                    if o != x {
                        *o = EntryOutcome::Waiting;
                    }
                }
                pass.manifests.retain(|i| other.manifests.contains(i));
                pass.dangling = true;
            }
            _ => {
                pass.integrity.get_or_insert(ErrorCode::LogAfterCut);
            }
        }
        pass
    }

    /// One run over the chains, given the closures already known.
    fn walk(
        &self,
        ix: &Index,
        closing: &[usize],
        allowed: Option<&Keys>,
        stuck: &Keys,
        prefer: &Keys,
    ) -> Pass {
        let confirmed = self.confirmed(ix);
        let mut out = ix.out.clone();
        let mut integrity: Option<ErrorCode> = None;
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
        let mut last_seq = vec![0u64; chains.len()];
        let mut manifests: Vec<usize> = Vec::new();
        let mut manifest_index = Keys::default();
        let mut ops = Keys::default();
        let mut points: Vec<Point> = Vec::new();
        let mut last_point = vec![0u64; chains.len()];
        // The own store's main branch, over the closing manifests and those
        // accepted so far.
        let mut main = self.main_branch(closing, &[]);
        let mut close: Option<usize> = None;
        let mut behind_sibling = Keys::default();
        let mut moved = true;
        while moved {
            moved = false;
            for &c in &chain_order {
                while !halted[c] && stop_at[c].is_none() {
                    let place = place_key(&chains[c], next[c]);
                    let Some(i) = ix.places.get(&place) else {
                        // An entry of its author refused on its own, right
                        // after the entry before it.
                        if let Some(i) = ix.bad.get(&place)
                            && self.continues(ix, &chains[c], next[c], i)
                        {
                            if let EntryOutcome::Rejected(code) = ix.out[i] {
                                refused[c].get_or_insert(code);
                            }
                            next[c] += 1;
                            moved = true;
                            continue;
                        }
                        break;
                    };
                    // In the own store a closure of the manifest's level or
                    // above does not take its candidacy: only the closures
                    // below its level judge its place (2a «Развилка составов»).
                    let own_manifest = self.profile == Profile::OwnStore
                        && refused[c] == Some(ErrorCode::LogAfterCut)
                        && self.items[i].entry.content_kind == entry::KIND_MANIFEST;
                    let decision = match refused[c] {
                        // A refusal holds for the rest of the chain.
                        Some(code) if !own_manifest => Decision::Reject(code),
                        _ => {
                            let run = Run {
                                items: &self.items,
                                by_hash: &ix.by_hash,
                                places: &ix.places,
                                manifests: &manifests,
                                manifest_index: &manifest_index,
                                closing,
                                allowed,
                                confirmed: &confirmed,
                                points: &points,
                                main: &main,
                                decided: &out,
                                stuck,
                                prefer,
                            };
                            self.decide(&run, i, (last_seq[c], last_point[c]), &ops)
                        }
                    };
                    match decision {
                        Decision::Wait => break,
                        Decision::WaitForSibling => {
                            behind_sibling.insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                            break;
                        }
                        Decision::Stop => {
                            stop_at[c] = Some(next[c]);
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
                        }
                        Decision::Apply { seq, kind } => {
                            out[i] = EntryOutcome::Applied;
                            let entry = &self.items[i].entry;
                            // A manifest of another branch is not counted.
                            if !off_main(&main, &manifest_index, &entry.manifest_hash) {
                                last_seq[c] = seq;
                            }
                            if let Some(named) = &entry.checkpoint_ref
                                && let Some(p) = points
                                    .iter()
                                    .find(|p| self.items[p.i].entry_ref.entry_hash == *named)
                                && let Some(section) = point_section(&self.items[p.i].entry)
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
                                Applied::Manifest => {
                                    manifest_index
                                        .insert(self.items[i].entry_ref.entry_hash.to_vec(), i);
                                    manifests.push(i);
                                    main = self.main_branch(closing, &manifests);
                                }
                                Applied::Point(set) => points.push(Point { i, set }),
                                Applied::Close => close = Some(i),
                            }
                        }
                    }
                    next[c] += 1;
                    moved = true;
                }
            }
        }

        // Nothing past the frontier of the generation's last checkpoint
        // counts in this generation (2a «generation-close»).
        if let Some(at) = close {
            // The earlier session's pins: the server served these before.
            let pinned = self.ancestors(ix, self.pins.iter());
            let named = self.items[at].entry.checkpoint_ref;
            if let Some(p) = points
                .iter()
                .find(|p| Some(self.items[p.i].entry_ref.entry_hash) == named)
            {
                let mut kept = Keys::default();
                for r in &p.set {
                    kept.insert(r.entry_hash.to_vec(), 0);
                }
                for (i, item) in self.items.iter().enumerate() {
                    if i == at || i == p.i || kept.get(&item.entry_ref.entry_hash).is_some() {
                        continue;
                    }
                    if matches!(out[i], EntryOutcome::Applied | EntryOutcome::Waiting)
                        && matches!(item.status, Status::Verified)
                    {
                        // The rules admit it, the pins confirm it, or the server
                        // took it from the own device: an honest server holds
                        // nothing past the final frontier, so the frontier is
                        // below what it served.
                        let held = out[i] == EntryOutcome::Applied
                            || pinned.get(&item.entry_ref.entry_hash).is_some()
                            || self.own_device == Some(item.entry.chain.device_id);
                        if held && self.profile == Profile::Cloud {
                            integrity.get_or_insert(ErrorCode::CheckpointMismatch);
                        }
                        out[i] = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
                    }
                }
                // What the close cut is no manifest or checkpoint of the run.
                manifests.retain(|&m| out[m] == EntryOutcome::Applied);
                points.retain(|p| out[p.i] == EntryOutcome::Applied);
                manifest_index = Keys::default();
                for &m in &manifests {
                    manifest_index.insert(self.items[m].entry_ref.entry_hash.to_vec(), m);
                }
                main = self.main_branch(closing, &manifests);
            }
        }

        // A closure accepted after an entry was applied still binds it.
        {
            let run = Run {
                items: &self.items,
                by_hash: &ix.by_hash,
                places: &ix.places,
                manifests: &manifests,
                manifest_index: &manifest_index,
                closing,
                allowed,
                confirmed: &confirmed,
                points: &points,
                main: &main,
                decided: &[],
                stuck,
                prefer,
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
                }
            }
        }

        // A fork is gone when a closure below it cuts both entries; the one
        // that did not hold the place is cut as well. Otherwise: a fork.
        // What waits past an accepted closure never comes back: it is cut
        // (a self-closing manifest past it is applied, not waiting).
        for (i, item) in self.items.iter().enumerate() {
            if out[i] == EntryOutcome::Waiting
                && matches!(item.status, Status::Verified)
                && self.cut_of(&manifests, closing, &item.entry_ref).is_some()
            {
                out[i] = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
            }
        }
        for &i in &ix.forks {
            let r = &self.items[i].entry_ref;
            // A fork is gone when the closure cuts both: only an applied
            // entry at the place (a self-closing manifest) survives one.
            let holder = ix.places.get(&place_key(&r.chain, r.position));
            let holder_applied = holder.is_some_and(|h| out[h] == EntryOutcome::Applied);
            if !holder_applied && self.cut_of(&manifests, closing, r).is_some() {
                out[i] = EntryOutcome::Rejected(ErrorCode::LogAfterCut);
            } else {
                integrity.get_or_insert(ErrorCode::LogFork);
            }
        }

        // The own device's entries cut by a closure (2a «Закрытие»): a fork
        // closure, or any closure in the own store, sends them back to its
        // queue; in the cloud a plain closure below an entry the server took
        // broke `cut_stale`.
        if let Some(own) = self.own_device {
            for (i, item) in self.items.iter().enumerate() {
                // The segment's own certificate, as an accepted manifest
                // names it: an entry of another account under the same
                // device id is not the own device's.
                let certified = manifests
                    .iter()
                    .filter_map(|&j| manifest_section(&self.items[j].entry))
                    .filter_map(|m| m.device(&own))
                    .any(|(_, slot)| {
                        slot.chain() == item.entry.chain
                            && slot.device_certificate_hash == item.entry.device_certificate_hash
                    });
                if item.entry.chain.device_id != own || !certified {
                    continue;
                }
                // Admitted only by a manifest off the main branch: back to the
                // queue, to go again in the segment the main branch opens.
                if self.profile == Profile::OwnStore
                    && out[i] == EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted)
                    && manifest_index
                        .get(&item.entry.manifest_hash)
                        .is_some_and(|m| !main.contains(&m))
                {
                    out[i] = EntryOutcome::ReturnedToQueue;
                    continue;
                }
                if out[i] != EntryOutcome::Rejected(ErrorCode::LogAfterCut) {
                    continue;
                }
                match self.cut_of(&manifests, closing, &item.entry_ref) {
                    Some(closed) if closed.fork.is_some() || self.profile == Profile::OwnStore => {
                        out[i] = EntryOutcome::ReturnedToQueue;
                    }
                    Some(_) => {
                        integrity.get_or_insert(ErrorCode::CutStale);
                    }
                    // Past the frontier of a generation close: in the own
                    // store nobody refused it, so it goes back to the queue.
                    None if self.profile == Profile::OwnStore => {
                        out[i] = EntryOutcome::ReturnedToQueue;
                    }
                    None => {}
                }
            }
        }

        // Entries a stop holds back wait for an update, not for the server:
        // the chain from the stop on, as long as it has no gap.
        let mut held = vec![false; out.len()];
        for (c, at) in stop_at.iter().enumerate() {
            let Some(mut position) = *at else {
                continue;
            };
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
        let mut orders = Vec::new();
        for at in streams.values() {
            let (stream_id, indices) = &members[at];
            let entries: Vec<(EntryRef, &LogEntry)> = indices
                .iter()
                .map(|&i| (self.items[i].entry_ref, &self.items[i].entry))
                .collect();
            let order = order_stream(&entries);
            let missing = self.waits_for_parents(ix, &out, &order);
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
        let mut dangling = manifests
            .iter()
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .filter(|c| c.position > 0)
            .any(|c| {
                !ix.by_hash.get(&c.entry_hash).is_some_and(|j| {
                    let r = &self.items[j].entry_ref;
                    r.chain == c.chain && r.position == c.position
                })
            });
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
            behind_sibling,
            integrity,
            stopped: stop_at.iter().any(Option::is_some),
            held,
            manifests,
            orders,
            dangling,
        }
    }

    /// Whether entry `i` at `position` follows the entry before it in `chain`.
    fn continues(&self, ix: &Index, chain: &ChainId, position: u64, i: usize) -> bool {
        let prev = &self.items[i].entry.prev_entry_hash;
        if position == 1 {
            return *prev == entry::chain_genesis(&self.space_id, self.log_generation, chain);
        }
        let before = place_key(chain, position - 1);
        ix.places
            .get(&before)
            .or_else(|| ix.bad.get(&before))
            .is_some_and(|j| self.items[j].entry_ref.entry_hash == *prev)
    }

    /// The state of the space after a run.
    fn health_of(&self, ix: &Index, pass: &Pass) -> SpaceHealth {
        let mut integrity = ix.integrity.or(pass.integrity);
        // Pins of an earlier session: the same content at every pinned place,
        // nothing below a pin once the head is read.
        if let Some(pins) = &self.pins {
            for pinned in &pins.chain_heads {
                // Either entry of a fork at the place may be the pinned one;
                // the fork itself is the walk's to judge.
                let forked = ix.forks.iter().any(|&j| self.items[j].entry_ref == *pinned);
                match ix.places.get(&place_key(&pinned.chain, pinned.position)) {
                    Some(i)
                        if self.items[i].entry_ref.entry_hash != pinned.entry_hash && !forked =>
                    {
                        integrity.get_or_insert(ErrorCode::LogFork);
                    }
                    None if self.reached_head => {
                        integrity.get_or_insert(ErrorCode::LogReferenceRegressed);
                    }
                    _ => {}
                }
            }
        }
        // The pinned manifest and checkpoint: the same entry at their seq,
        // and none lower once the head is read.
        if let Some(pins) = &self.pins {
            let applied = |seq_of: &dyn Fn(&LogEntry) -> Option<u64>| -> Vec<(u64, [u8; 32])> {
                self.items
                    .iter()
                    .zip(&pass.out)
                    .filter(|(_, o)| **o == EntryOutcome::Applied)
                    .filter_map(|(item, _)| {
                        seq_of(&item.entry).map(|s| (s, item.entry_ref.entry_hash))
                    })
                    .collect()
            };
            let manifests = applied(&|e| manifest_section(e).map(|m| m.manifest_seq));
            let points = applied(&|e| point_section(e).map(|c| c.checkpoint_seq));
            for (pinned, list) in [(pins.manifest, &manifests), (pins.checkpoint, &points)] {
                let Some((seq, hash)) = pinned else { continue };
                // In the own store an honest race leaves several manifests at
                // a level, and a checkpoint may lose its place (to a sibling,
                // with the one below it, or past a closure): the recount
                // below judges the manifests, nothing the checkpoints.
                let fork = self.profile == Profile::Cloud
                    && list.iter().any(|(s, h)| *s == seq && *h != hash);
                if fork {
                    integrity.get_or_insert(ErrorCode::LogFork);
                } else if self.reached_head && !list.iter().any(|(s, _)| *s >= seq) {
                    integrity.get_or_insert(ErrorCode::LogReferenceRegressed);
                }
            }
            // A pinned generation close stays: the next generation may stand
            // on it.
            if let Some(close) = &pins.generation_close
                && ix.by_hash.get(close).is_some_and(|i| {
                    !matches!(pass.out[i], EntryOutcome::Applied | EntryOutcome::Waiting)
                })
            {
                integrity.get_or_insert(ErrorCode::CheckpointMismatch);
            }
        }
        // A candidate of a sound state (this session's, or one the pins
        // confirm) that a closure of a level below now cuts: a device may be
        // compromised (2a «Развилка составов», recount). A candidate that
        // waits, that a generation close cuts, or that a checkpoint of its
        // branch makes invalid, is no such sign.
        if self.profile == Profile::OwnStore {
            let pinned = self.ancestors(ix, self.pins.iter());
            // A generation close cuts what is past its checkpoint: closures
            // included, with no sign of compromise.
            let closed_generation = self.items.iter().enumerate().any(|(i, item)| {
                item.entry.content_kind == entry::KIND_GENERATION_CLOSE
                    && pass.out[i] == EntryOutcome::Applied
            });
            let remembered = self.candidates.values().into_iter().chain(
                self.items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| {
                        item.entry.content_kind == entry::KIND_MANIFEST
                            && pinned.get(&item.entry_ref.entry_hash).is_some()
                    })
                    .map(|(i, _)| i),
            );
            for i in remembered {
                let r = &self.items[i].entry_ref;
                let Some(level) = manifest_section(&self.items[i].entry).map(|m| m.manifest_seq)
                else {
                    continue;
                };
                let cut_below = pass
                    .manifests
                    .iter()
                    .filter_map(|&m| manifest_section(&self.items[m].entry))
                    .filter(|m| m.manifest_seq < level)
                    .flat_map(|m| &m.closed_chains)
                    .any(|c| c.chain == r.chain && c.position < r.position);
                // A closure it held that no accepted manifest holds now.
                let lost_closure = !closed_generation
                    && manifest_section(&self.items[i].entry).is_some_and(|m| {
                        m.closed_chains.iter().any(|c| {
                            !pass
                                .manifests
                                .iter()
                                .filter_map(|&k| manifest_section(&self.items[k].entry))
                                .any(|k| k.closed_chains.contains(c))
                        })
                    });
                if ix.by_hash.get(&r.entry_hash) == Some(i)
                    && !matches!(pass.out[i], EntryOutcome::Applied | EntryOutcome::Waiting)
                    && (cut_below || lost_closure)
                {
                    integrity.get_or_insert(ErrorCode::ManifestFork);
                }
            }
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

    /// Whether the entry `i`, whose chain is applied up to the position before
    /// it, can be applied now.
    fn decide(&self, run: &Run<'_>, i: usize, last: (u64, u64), ops: &Keys) -> Decision {
        match self.decide_rules(run, i, last, ops) {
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

    fn decide_rules(&self, run: &Run<'_>, i: usize, last: (u64, u64), ops: &Keys) -> Decision {
        let (last_seq, last_point) = last;
        let entry = &self.items[i].entry;
        // The manifest it names, known and not below the chain's last.
        let named = run.named(&entry.manifest_hash);
        let genesis = manifest::manifest_genesis(&self.space_id, self.log_generation, &self.anchor);
        let is_genesis = entry.content_kind == entry::KIND_MANIFEST
            && run.manifests.is_empty()
            && entry.manifest_hash == genesis;
        let seq = match named {
            Some(m) => m.manifest_seq,
            None if is_genesis => 0,
            None => return Decision::Wait,
        };
        if seq < last_seq && !off_main(run.main, run.manifest_index, &entry.manifest_hash) {
            return Decision::Reject(ErrorCode::LogReferenceRegressed);
        }
        // The checkpoint it names, accepted and not below the chain's last.
        if let Some(named) = &entry.checkpoint_ref {
            let found = run
                .points
                .iter()
                .find(|p| self.items[p.i].entry_ref.entry_hash == *named)
                .and_then(|p| point_section(&self.items[p.i].entry));
            // In the own store a checkpoint that is not used does not count.
            let unused = self.profile == Profile::OwnStore
                && self.items.iter().enumerate().any(|(j, item)| {
                    item.entry_ref.entry_hash == *named
                        && run.decided.get(j) == Some(&EntryOutcome::Discarded)
                });
            match found {
                None if unused => {}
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
        if let Section::Manifest(next) = &entry.section {
            let hash = &self.items[i].entry_ref.entry_hash;
            return self.decide_manifest(run, entry, hash, next, is_genesis, seq);
        }
        // Only a set from the start of the generation, until 4Б.
        let replaces = matches!(&entry.section,
            Section::Checkpoint(c) if c.replaces_prefix != REPLACES_PREFIX_NONE);
        let checked = match run.rights(entry, &self.items[i].entry_ref.entry_hash) {
            Ok(()) if replaces => Err(ErrorCode::LogKindNotAccepted),
            other => other,
        };
        match checked {
            Ok(()) => match &entry.section {
                Section::Checkpoint(section) => self.decide_point(run, i, section, seq),
                // Right after the checkpoint it names, the last accepted.
                Section::GenerationClose => {
                    let last = run
                        .points
                        .last()
                        .map(|p| self.items[p.i].entry_ref.entry_hash);
                    if last.is_some()
                        && entry.checkpoint_ref == last
                        && Some(entry.prev_entry_hash) == last
                    {
                        Decision::Apply {
                            seq,
                            kind: Applied::Close,
                        }
                    } else {
                        self.served(ErrorCode::CheckpointMismatch)
                    }
                }
                _ => Decision::Apply {
                    seq,
                    kind: Applied::Entry,
                },
            },
            Err(ErrorCode::LogReferenceUnknown) => Decision::Wait,
            Err(ErrorCode::LogControlKindUnknown) => Decision::Stop,
            // Another entry at a closure's place: a fork.
            Err(ErrorCode::LogFork) => Decision::Integrity(ErrorCode::LogFork),
            Err(code) => Decision::Reject(code),
        }
    }

    /// A checkpoint after the last accepted one, checked as the server does
    /// (2a «Контрольная точка»): with the manifests up to the one it names.
    fn decide_point(
        &self,
        run: &Run<'_>,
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
        let prev = run.points.last().and_then(|p| {
            point_section(&self.items[p.i].entry).map(|c| rights::PrevCheckpoint {
                entry_hash: self.items[p.i].entry_ref.entry_hash,
                section: c,
                set: &p.set,
            })
        });
        let upto = run
            .manifests
            .iter()
            .position(|&m| self.items[m].entry_ref.entry_hash == entry.manifest_hash)
            .map_or(0, |k| k + 1);
        let view = UpTo {
            run,
            manifests: &run.manifests[..upto],
        };
        // The own store reads the manifests as its entries do, every branch's
        // closures included.
        // Not below the manifest of the checkpoint before (the server takes
        // a checkpoint only on the current manifest).
        let stale = run.points.last().is_some_and(|p| {
            let before = run.manifest(&self.items[p.i].entry.manifest_hash);
            let now = run.manifest(&entry.manifest_hash);
            matches!((before, now), (Some(b), Some(n)) if n.manifest_seq < b.manifest_seq)
        });
        if stale && self.profile == Profile::Cloud {
            return self.served(ErrorCode::ManifestStale);
        }
        let checked = match self.profile {
            Profile::Cloud => rights::check_checkpoint(entry, section, prev, &view, run),
            Profile::OwnStore => rights::check_checkpoint(entry, section, prev, &Main { run }, run),
        };
        match checked {
            Ok(set) => Decision::Apply {
                seq,
                kind: Applied::Point(set),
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
        for (j, item) in self.items.iter().enumerate() {
            let Some(other) = point_section(&item.entry) else {
                continue;
            };
            if j == i
                || !matches!(item.status, Status::Verified)
                || other.checkpoint_seq != section.checkpoint_seq
                || other.prev_checkpoint_hash != section.prev_checkpoint_hash
            {
                continue;
            }
            let goes_first = match (own_preferred, preferred(j)) {
                (true, false) => false,
                (false, true) => true,
                _ => item.entry_ref.entry_hash < hash,
            };
            if !goes_first {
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
        let last = run
            .points
            .last()
            .map(|p| self.items[p.i].entry_ref.entry_hash);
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

    /// An entry the server never takes, served anyway: in the cloud an
    /// integrity error; in the own store, with no server, only refused.
    fn served(&self, code: ErrorCode) -> Decision {
        match self.profile {
            Profile::Cloud => Decision::Integrity(code),
            Profile::OwnStore => Decision::Reject(code),
        }
    }

    fn decide_manifest(
        &self,
        run: &Run<'_>,
        entry: &LogEntry,
        hash: &[u8; 32],
        next: &ManifestSection,
        is_genesis: bool,
        seq: u64,
    ) -> Decision {
        // In the own store a checkpoint past a closure this manifest adds does
        // not bind it: the closure, accepted in any branch, makes the
        // checkpoint invalid (2a «Развилка контрольных точек»).
        let added: Vec<&Closed> = match (self.profile, run.manifest(&entry.manifest_hash)) {
            (Profile::OwnStore, Some(prev)) => next
                .closed_chains
                .iter()
                .filter(|c| prev.closure(&c.chain).is_none())
                .collect(),
            _ => Vec::new(),
        };
        let binds = |p: &&Point| {
            let r = &self.items[p.i].entry_ref;
            let frontier = point_section(&self.items[p.i].entry).map_or(&[][..], |c| &c.frontier);
            !added.iter().any(|c| {
                (c.chain == r.chain && c.position < r.position)
                    || frontier
                        .iter()
                        .any(|h| h.chain == c.chain && c.position < h.position)
            })
        };
        let points: Vec<&Point> = run.points.iter().filter(binds).collect();
        let history = self.history_positions(run, &entry.manifest_hash, &points);
        let seen = self.signer_seen(run, entry);
        let frontiers: Vec<&[EntryRef]> = points
            .iter()
            .filter_map(|p| point_section(&self.items[p.i].entry))
            .map(|c| c.frontier.as_slice())
            .collect();
        let proofs = Proofs {
            run,
            evidence: &self.evidence,
        };
        let ctx = TransitionContext {
            profile: self.profile,
            space_id: self.space_id,
            log_generation: self.log_generation,
            certificates: &self.certificates,
            entries: &proofs,
            accepted_frontiers: &frontiers,
            history_positions: &history,
            signer_seen: &seen,
            server_heads: None,
        };
        if self.profile == Profile::OwnStore {
            return self.decide_own_manifest(run, entry, next, is_genesis, seq, &ctx);
        }
        let checked = if is_genesis {
            transition::check_genesis_manifest(
                entry,
                next,
                &self.anchor,
                self.previous_generation_last.as_ref(),
                &ctx,
            )
            .map(|()| 1)
        } else {
            let tip = run
                .manifests
                .last()
                .map(|&t| self.items[t].entry_ref.entry_hash);
            if tip != Some(entry.manifest_hash) || next.prev_manifest_hash != entry.manifest_hash {
                // A second manifest after one already accepted: the server
                // takes only one on top of the current one.
                return Decision::Integrity(ErrorCode::ManifestStale);
            }
            match run.manifest(&entry.manifest_hash) {
                Some(prev) => run
                    .rights(entry, hash)
                    .and_then(|()| transition::check_transition(prev, entry, next, &ctx))
                    .map(|()| seq),
                None => return Decision::Wait,
            }
        };
        match checked {
            // Monotonicity counts the manifest an entry names (2a «Модель
            // журнала»): a manifest names the one before it.
            Ok(_) => Decision::Apply {
                seq,
                kind: Applied::Manifest,
            },
            Err(ErrorCode::LogReferenceUnknown) => Decision::Wait,
            // The server had to refuse it: in the cloud an invalid manifest it
            // served is an integrity error.
            Err(code) if self.profile == Profile::Cloud => Decision::Integrity(code),
            Err(_) => Decision::Discard,
        }
    }

    /// A manifest in the own store (2a «Развилка составов»): a candidate of
    /// its level when it is valid after a candidate of the level below, and
    /// its signer is not closed at its place by the levels below. One account
    /// owns the store; an invalid manifest is discarded.
    fn decide_own_manifest(
        &self,
        run: &Run<'_>,
        entry: &LogEntry,
        next: &ManifestSection,
        is_genesis: bool,
        seq: u64,
        ctx: &TransitionContext<'_>,
    ) -> Decision {
        let single_owner = next.members.len() == 1 && next.members[0].role() == Role::Owner;
        if !single_owner {
            return Decision::Discard;
        }
        let checked = if is_genesis {
            transition::check_genesis_manifest(
                entry,
                next,
                &self.anchor,
                self.previous_generation_last.as_ref(),
                ctx,
            )
        } else if next.prev_manifest_hash != entry.manifest_hash {
            Err(ErrorCode::ManifestChangeNotPermitted)
        } else {
            match run.manifest(&entry.manifest_hash) {
                None => return Decision::Wait,
                Some(prev) => {
                    let below = Below {
                        run,
                        seq: next.manifest_seq,
                    };
                    match rights::check_entry_rights(entry, &below, run) {
                        Err(code @ ErrorCode::LogAfterCut) => return Decision::Reject(code),
                        Err(ErrorCode::LogFork) => {
                            return Decision::Integrity(ErrorCode::LogFork);
                        }
                        other => other,
                    }
                    .and_then(|()| transition::check_transition(prev, entry, next, ctx))
                }
            }
        };
        match checked {
            Ok(()) => Decision::Apply {
                seq,
                kind: Applied::Manifest,
            },
            Err(ErrorCode::LogReferenceUnknown) => Decision::Wait,
            Err(_) => Decision::Discard,
        }
    }

    /// For each blocked entry, whether it only waits: some parent of it, or
    /// of a blocked ancestor, was never given, and nothing else blocks it.
    fn waits_for_parents(
        &self,
        ix: &Index,
        out: &[EntryOutcome],
        order: &StreamOrder,
    ) -> Vec<bool> {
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
        let mut index = Keys::default();
        let parents: Vec<&[OpRef]> = blocked
            .iter()
            .enumerate()
            .map(|(k, r)| {
                let i = ix.by_hash.get(&r.entry_hash);
                if let Some(i) = i {
                    let e = &self.items[i].entry;
                    index.insert(
                        op_key(&OpRef {
                            device_id: e.chain.device_id,
                            op_id: e.op_id,
                        }),
                        k,
                    );
                }
                match i.map(|i| &self.items[i].entry.section) {
                    Some(Section::Ordinary(o)) => o.parents.as_slice(),
                    _ => &[],
                }
            })
            .collect();
        // Hard: a parent given but not blocked and not placed, or a hard
        // blocked parent. Soft: a parent never given or waiting, or a soft one.
        let mut hard = vec![false; blocked.len()];
        let mut soft = vec![false; blocked.len()];
        for (k, list) in parents.iter().enumerate() {
            for p in *list {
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
                for p in *list {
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

    /// The closure of an accepted manifest that `r` lies past, if any.
    fn cut_of<'s>(
        &'s self,
        manifests: &[usize],
        closing: &[usize],
        r: &EntryRef,
    ) -> Option<&'s Closed> {
        closing
            .iter()
            .chain(manifests.iter())
            .filter_map(|&i| manifest_section(&self.items[i].entry))
            .flat_map(|m| &m.closed_chains)
            .find(|c| c.chain == r.chain && c.position < r.position)
    }

    /// The own store's main branch (2a «Развилка составов»): at each level the
    /// manifest with the smaller hash among those after the main one below.
    /// Empty in the cloud.
    fn main_branch(&self, closing: &[usize], accepted: &[usize]) -> Vec<usize> {
        let mut main: Vec<usize> = Vec::new();
        if self.profile != Profile::OwnStore {
            return main;
        }
        let candidates: Vec<usize> = closing
            .iter()
            .chain(accepted.iter().filter(|i| !closing.contains(i)))
            .copied()
            .collect();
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

    /// Invariant 5, second condition: the highest position of each chain
    /// the linear history of manifests names (their own places and their
    /// closures; checkpoints come with task 9).
    fn history_positions(
        &self,
        run: &Run<'_>,
        named: &[u8; 32],
        points: &[&Point],
    ) -> Vec<(ChainId, u64)> {
        // In the own store only the branch the manifest builds on: the
        // manifest it names and those before it.
        let mut lineage: Vec<usize> = Vec::new();
        if self.profile == Profile::OwnStore {
            let mut at = *named;
            while let Some(i) = run.manifest_index.get(&at) {
                if lineage.contains(&i) {
                    break;
                }
                lineage.push(i);
                match manifest_section(&self.items[i].entry) {
                    Some(m) => at = m.prev_manifest_hash,
                    None => break,
                }
            }
        }
        let history: &[usize] = match self.profile {
            Profile::Cloud => run.manifests,
            Profile::OwnStore => &lineage,
        };
        let mut list: Vec<(ChainId, u64)> = Vec::new();
        let mut note =
            |chain: ChainId, position: u64| match list.iter_mut().find(|(c, _)| *c == chain) {
                Some((_, p)) => *p = (*p).max(position),
                None => list.push((chain, position)),
            };
        for &i in history {
            let item = &self.items[i];
            note(item.entry_ref.chain, item.entry_ref.position);
            if let Some(m) = manifest_section(&item.entry) {
                for closed in &m.closed_chains {
                    note(closed.chain, closed.position);
                }
            }
        }
        // The checkpoints: their places and their frontiers.
        for p in points {
            let item = &self.items[p.i];
            note(item.entry_ref.chain, item.entry_ref.position);
            if let Some(c) = point_section(&item.entry) {
                for head in &c.frontier {
                    note(head.chain, head.position);
                }
            }
        }
        list
    }

    /// Invariant 5, third condition: the highest position of each chain the
    /// signer's chain named before `entry` (its `seen_heads`).
    fn signer_seen(&self, run: &Run<'_>, entry: &LogEntry) -> Vec<(ChainId, u64)> {
        let mut list: Vec<(ChainId, u64)> = Vec::new();
        for position in 1..entry.position {
            let Some(i) = run.places.get(&place_key(&entry.chain, position)) else {
                break;
            };
            for seen in &self.items[i].entry.seen_heads {
                match list.iter_mut().find(|(c, _)| *c == seen.chain) {
                    Some((_, p)) => *p = (*p).max(seen.position),
                    None => list.push((seen.chain, seen.position)),
                }
            }
        }
        list
    }

    fn record_changes(&mut self, out: &[EntryOutcome], orders: &[(Uuid, Vec<[u8; 32]>)]) {
        for (i, before) in self.outcomes.iter().enumerate() {
            let now = out[i];
            let entry_ref = self.items[i].entry_ref;
            // Whatever leaves the applied: the engine undoes it.
            if *before == EntryOutcome::Applied
                && now != EntryOutcome::Applied
                && now != EntryOutcome::BlockedCausalHistory
            {
                self.changes.rolled_back.push(entry_ref);
            }
            if now == EntryOutcome::BlockedCausalHistory && *before != now {
                self.changes.blocked.push(entry_ref);
            }
        }
        // A stream the rollback emptied is ordered again too.
        for (stream_id, before) in &self.orders {
            if !before.is_empty()
                && !orders.iter().any(|(id, _)| id == stream_id)
                && !self.changes.reordered_streams.contains(stream_id)
            {
                self.changes.reordered_streams.push(*stream_id);
            }
        }
        for (stream_id, order) in orders {
            let Some((_, before)) = self.orders.iter().find(|(id, _)| id == stream_id) else {
                continue;
            };
            let mut earlier = Keys::default();
            for hash in before {
                earlier.insert(hash.to_vec(), 0);
            }
            let kept: Vec<&[u8; 32]> = order
                .iter()
                .filter(|h| earlier.get(h.as_slice()).is_some())
                .collect();
            let reordered = kept.len() != before.len()
                || kept.iter().zip(before).any(|(a, b)| *a != b)
                || order.iter().take(before.len()).ne(before.iter());
            if reordered && !self.changes.reordered_streams.contains(stream_id) {
                self.changes.reordered_streams.push(*stream_id);
            }
        }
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
        self.run.by_hash(hash).or_else(|| {
            self.evidence
                .iter()
                .find(|e| matches!(e.status, Status::Verified) && e.entry_ref.entry_hash == *hash)
                .map(|e| &e.entry)
        })
    }
}

/// The entries by hash and by place, for every run of one evaluation.
struct Index {
    /// Before any rule: refused by verification, else waiting.
    out: Vec<EntryOutcome>,
    by_hash: Keys,
    places: Keys,
    /// Places held by an entry of its author refused on its own.
    bad: Keys,
    chains: Vec<ChainId>,
    chain_index: Keys,
    integrity: Option<ErrorCode>,
    /// Verified entries at a place another one holds.
    forks: Vec<usize>,
}

/// What one run of the rules gave.
struct Pass {
    out: Vec<EntryOutcome>,
    /// The checkpoints that wait only for a sibling that goes first.
    behind_sibling: Keys,
    integrity: Option<ErrorCode>,
    stopped: bool,
    held: Vec<bool>,
    manifests: Vec<usize>,
    orders: Vec<(Uuid, Vec<[u8; 32]>)>,
    dangling: bool,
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
    /// A checkpoint, with its set.
    Point(Vec<EntryRef>),
    Close,
}

/// An accepted checkpoint: its entry and its set.
struct Point {
    i: usize,
    set: Vec<EntryRef>,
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

/// Entries of the graph of a stream (2a «Граф потока»).
fn in_graph(entry: &LogEntry) -> bool {
    matches!(
        entry.content_kind,
        entry::KIND_OPERATION | entry::KIND_SNAPSHOT
    )
}

/// Certificates kept by hash.
#[derive(Default)]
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

#[cfg(test)]
mod tests;
