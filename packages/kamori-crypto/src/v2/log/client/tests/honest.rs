//! Random logs that an honest server took and then closed: no device ever
//! stops at one, in the server's order or in any other, and each goes on to the
//! next generation (2a: what the client checks and the server does not may
//! not stop the space for all).

use super::batch::{give_batch, parts};
use super::batch_random::{Random, op_of};
use super::*;
use crate::v2::log::base::GenerationBase;
use crate::v2::log::server::{Appended, Closing};

/// How many logs, and the first of them; others with `KAMORI_HONEST_LOGS` and
/// `KAMORI_HONEST_FROM`.
const LOGS: u64 = 100;
const RESTORED_LOGS: u64 = 300;

/// The cloud's space and its server.
pub(super) struct Honest {
    /// The log, for a failure to name.
    name: String,
    pub w: World,
    pub server: ServerSpace,
    /// After the first generation: its base.
    base: Option<GenerationBase>,
    /// What a device that has read nothing yet trusts.
    pub trusting: Pins,
    pub all: Vec<Signed>,
    /// What the server refused, signed all the same.
    pub refused: Vec<Signed>,
    /// Of a log that parts from another one: where its op ids start.
    pub ops: Option<u128>,
    /// The place in `all` of an entry of a newer version.
    pub newer: Option<usize>,
    /// The manifests the server took, and the checkpoints with their states.
    pub manifests: Vec<Signed>,
    pub points: Vec<(Signed, Vec<u8>)>,
    /// The entries that proved the forks closed here, not in the log.
    pub evidence: Vec<Signed>,
    /// Every request goes to a server restored from `all`, too.
    restores: bool,
    seen: Seen,
}

/// How often what the test is for came up.
#[derive(Debug, Default)]
struct Seen {
    refused: usize,
    closed: usize,
    /// Closed with a checkpoint the server had before.
    earlier: usize,
    /// The server refused that: a manifest came since.
    stale: usize,
    points: usize,
    manifests: usize,
    epochs: usize,
    /// Manifests that let go of a closure the last checkpoint covers, and of
    /// one a device made of its own chain.
    dropped: usize,
    left: usize,
    /// Devices taken out that came back.
    back: usize,
    /// Chains closed for a fork.
    forks: usize,
}

impl Seen {
    fn add(&mut self, seen: &Seen) {
        self.refused += seen.refused;
        self.closed += seen.closed;
        self.earlier += seen.earlier;
        self.stale += seen.stale;
        self.points += seen.points;
        self.manifests += seen.manifests;
        self.epochs += seen.epochs;
        self.dropped += seen.dropped;
        self.left += seen.left;
        self.back += seen.back;
        self.forks += seen.forks;
    }
}

/// What closes the generation, the state of the checkpoint, the genesis of the
/// next one and its server.
pub(super) struct End {
    point: Signed,
    close: Signed,
    state: Vec<u8>,
    next: Signed,
    server: ServerSpace,
}

pub(super) fn hash(s: &Signed) -> [u8; 32] {
    s.entry_ref.entry_hash
}

impl Honest {
    pub fn new(name: String) -> Honest {
        let w = world();
        let mut server = ServerSpace::genesis(SPACE, 1, [0; 32], None, 1 << 24).unwrap();
        let g = w.genesis.clone();
        assert_eq!(send_to(&mut server, &w.certs, &g), Ok(g.entry_ref));
        Honest {
            name,
            trusting: trusting(&w),
            w,
            server,
            base: None,
            all: vec![g.clone()],
            refused: Vec::new(),
            ops: None,
            newer: None,
            manifests: vec![g],
            points: Vec::new(),
            evidence: Vec::new(),
            restores: false,
            seen: Seen::default(),
        }
    }

    /// The generation after this one, which `end` opened.
    pub fn next_generation(self, end: End) -> Honest {
        let base = self.base_after(&end);
        let mut v = self.view(None);
        let all: Vec<&Signed> = self.all.iter().collect();
        give_batch(&mut v, &self.w.certs, &parts(&all));
        v.reached_server_head();
        let (mut w, next) = (self.w, end.next);
        w.log = LogBuilder::new(SPACE, 2);
        w.log.advance(&next.entry_ref);
        Honest {
            name: self.name,
            trusting: Pins::succeeding(&v.pins().unwrap(), hash(&next)).unwrap(),
            w,
            server: end.server,
            base: Some(base),
            all: vec![next.clone()],
            refused: Vec::new(),
            ops: None,
            newer: None,
            manifests: vec![next],
            points: Vec::new(),
            evidence: Vec::new(),
            restores: self.restores,
            seen: Seen::default(),
        }
    }

    /// The base of the generation that `end` opened.
    fn base_after(&self, end: &End) -> GenerationBase {
        let named = &end.point.entry.manifest_hash;
        let named = self.manifests.iter().find(|m| hash(m) == *named).unwrap();
        GenerationBase::verify(
            &hash(&end.close),
            (&end.close.body, &end.close.signature),
            (&end.point.body, &end.point.signature),
            &end.state,
            &[&named.body],
            None,
            &self.w.certs,
        )
        .unwrap()
    }

    /// A device with `pins`, or a new one.
    pub fn view(&self, pins: Option<Pins>) -> SpaceView {
        self.view_of(None, pins)
    }

    /// The device `own`, in the generation of the log.
    pub fn view_of(&self, own: Option<OwnIdentity>, pins: Option<Pins>) -> SpaceView {
        let (generation, anchor) = match &self.base {
            Some(base) => (2, base.anchor()),
            None => (1, [0; 32]),
        };
        let pins = Some(pins.unwrap_or_else(|| self.trusting.clone()));
        let base = self.base.clone();
        SpaceView::new(Profile::Cloud, SPACE, generation, anchor, base, own, pins).unwrap()
    }

    pub fn signer(&self, who: usize) -> &Signer {
        [&self.w.o, &self.w.p, &self.w.m, &self.w.r][who]
    }

    pub fn manifest(&self) -> &Signed {
        self.manifests.last().unwrap()
    }

    pub fn section(&self) -> &ManifestSection {
        manifest_section(&self.manifest().entry).unwrap()
    }

    /// The segment `who` writes to; none for one out of the space.
    fn segment(&self, who: usize) -> Option<u64> {
        let device = self.signer(who).device_id();
        let slot = self.section().device(&device).map(|(_, slot)| slot);
        slot.map(|slot| slot.chain_segment)
    }

    /// The head of the chain `who` writes to.
    pub fn head(&self, who: usize) -> Option<EntryRef> {
        let chain = ChainId {
            device_id: self.signer(who).device_id(),
            chain_segment: self.segment(who)?,
        };
        Some(self.w.log.head(&chain))
    }

    /// Sends `draft` of `who` to the server; what it refuses is not written.
    pub fn send(&mut self, who: usize, draft: Draft) -> Option<Signed> {
        self.send_with(who, draft, &[])
    }

    /// `send`, with the `evidence` of a fork.
    fn send_with(&mut self, who: usize, draft: Draft, evidence: &[&Signed]) -> Option<Signed> {
        let segment = self.segment(who)?;
        let mut log = self.w.log.clone();
        let mut draft = draft;
        if let Some(op) = &mut self.ops {
            draft.op_id = Some(Uuid::from_u128(*op));
            *op += 1;
        }
        let s = log.append(self.signer(who), segment, draft);
        if self.ask(&s, evidence).answers[0].is_err() {
            self.seen.refused += 1;
            self.refused.push(s);
            return None;
        }
        self.w.log = log;
        self.all.push(s.clone());
        Some(s)
    }

    /// The server's answer to `s`, the same as a restored one's.
    pub(super) fn ask(&mut self, s: &Signed, evidence: &[&Signed]) -> Appended {
        let twin = self.twin();
        let packages = packages_of(s, 0);
        let proofs = evidence.iter().map(|s| (&s.body[..], &s.signature[..]));
        let proofs: Vec<(&[u8], &[u8])> = proofs.collect();
        let certs = &self.w.certs;
        let one = [(&s.body[..], &s.signature[..])];
        let ask = |server: &mut ServerSpace| {
            server.append(&one, &proofs, &carried(&packages), certs, &|_| Some(64))
        };
        let got = ask(&mut self.server);
        if let Some(mut twin) = twin {
            assert_eq!(ask(&mut twin), got, "{}: the answer", self.name);
            self.same(&twin, "after the answer");
        }
        got
    }

    /// The server restored from all it took, if the log is to compare it.
    fn twin(&self) -> Option<ServerSpace> {
        if !self.restores {
            return None;
        }
        let bodies: Vec<Vec<u8>> = self.all.iter().map(|s| s.body.clone()).collect();
        let twin = self.server.restored(&bodies).expect("an open generation");
        self.same(&twin, "restored");
        Some(twin)
    }

    fn same(&self, twin: &ServerSpace, what: &str) {
        let whole = |space: &ServerSpace| format!("{space:?}");
        assert!(whole(twin) == whole(&self.server), "{}: {what}", self.name);
    }

    /// The checkpoint an entry names: the last, or seldom the one before.
    fn named_point(&self, r: &mut Random) -> Option<[u8; 32]> {
        let behind = usize::from(r.one_in(8));
        let named = self.points.iter().rev().nth(behind);
        named.or(self.points.last()).map(|(p, _)| hash(p))
    }

    pub fn write(&mut self, r: &mut Random, who: usize) {
        let stream = Uuid::from_u128(0x50 + r.below(2) as u128);
        let of_stream =
            |s: &&Signed| matches!(&s.entry.section, Section::Ordinary(o) if o.stream_id == stream);
        let earlier: Vec<&Signed> = self.all.iter().filter(of_stream).collect();
        let mut parents = Vec::new();
        if !earlier.is_empty() && r.one_in(2) {
            parents.push(op_of(
                earlier[earlier.len() - 1 - r.below(earlier.len().min(3))],
            ));
        }
        let at = match r.one_in(10) {
            true => &self.manifests[r.below(self.manifests.len())],
            false => self.manifest(),
        };
        let epoch = manifest_section(&at.entry).unwrap().key_epoch;
        let mut draft = Draft::ordinary(hash(at), stream, parents).in_epoch(epoch);
        draft.checkpoint_ref = self.named_point(r);
        if r.one_in(3) {
            let seen = self.all[r.below(self.all.len())].entry_ref;
            if seen.chain.device_id != self.signer(who).device_id() {
                draft.seen_heads.push(seen);
            }
        }
        self.send(who, draft);
    }

    /// A checkpoint of `who`; it names the heads, or for some chains an entry
    /// below, and always all of them with `whole`.
    pub(super) fn checkpoint(&self, r: &mut Random, who: usize, whole: bool) -> (Draft, Vec<u8>) {
        let m = self.section();
        let own = self.signer(who).device_id();
        let open = m.members.iter().flat_map(|m| &m.devices);
        let mut frontier: Vec<EntryRef> = open
            .map(|slot| {
                let chain = slot.chain();
                let below = self.all.iter().map(|s| s.entry_ref);
                let below: Vec<EntryRef> = below.filter(|e| e.chain == chain).collect();
                match below.len() {
                    n if n > 0 && !whole && chain.device_id != own && r.one_in(4) => {
                        below[r.below(n)]
                    }
                    _ => self.w.log.head(&chain),
                }
            })
            .chain(m.closed_chains.iter().map(|c| EntryRef {
                chain: c.chain,
                position: c.position,
                entry_hash: c.entry_hash,
            }))
            .collect();
        frontier.sort_by_key(|e| e.chain);
        // What the frontier names, and the chains a checkpoint before did
        // that no manifest names any more.
        let before = self
            .points
            .iter()
            .filter_map(|(p, _)| point_section(&p.entry));
        let before: Vec<EntryRef> = before.flat_map(|p| p.frontier.clone()).collect();
        let covered = |e: &EntryRef| {
            let mut heads = frontier.iter().chain(&before);
            heads.any(|h| h.chain == e.chain && h.position >= e.position)
        };
        let ordinary = |s: &&Signed| matches!(s.entry.section, Section::Ordinary(_));
        let list = self.all.iter().filter(ordinary);
        let list: Vec<(EntryRef, &LogEntry)> = list
            .filter(|s| covered(&s.entry_ref))
            .map(|s| (s.entry_ref, &s.entry))
            .collect();
        let owners = [&self.w.o, &self.w.p].map(|s| s.device_id());
        let owner = |e: &LogEntry| owners.contains(&e.chain.device_id);
        let base = self.base.as_ref().map(|b| crate::v2::log::state::BaseView {
            anchor: &b.anchor,
            state: &b.state,
            owner_signed: &owner,
        });
        let state = crate::v2::log::state::compute_state(&list, base.as_ref())
            .encode()
            .expect("a state");
        let last = self.points.last().map(|(p, _)| p);
        let seq = last.and_then(|p| point_section(&p.entry));
        let generation = self.w.log.log_generation;
        let first = crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, generation);
        let section = CpS {
            checkpoint_seq: seq.map_or(1, |p| p.checkpoint_seq + 1),
            prev_checkpoint_hash: last.map_or(first, hash),
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: crate::v2::kdf::sha256(&state),
        };
        let section = Section::Checkpoint(section);
        let mut draft = under(self.manifest(), entry::KIND_CHECKPOINT, section);
        draft.checkpoint_ref = last.map(hash);
        (draft, state)
    }

    /// The [`Honest::checkpoint`] of `who`, sent; whether it was taken.
    pub fn point(&mut self, r: &mut Random, who: usize, whole: bool) -> bool {
        let (draft, state) = self.checkpoint(r, who, whole);
        let Some(p) = self.send(who, draft) else {
            return false;
        };
        self.points.push((p, state));
        self.seen.points += 1;
        true
    }

    /// The next manifest, by `who`, sent; whether it was taken.
    pub fn next(&mut self, who: usize, edit: impl FnOnce(&mut ManifestSection)) -> bool {
        self.next_with(who, &[], edit)
    }

    fn next_with(
        &mut self,
        who: usize,
        evidence: &[&Signed],
        edit: impl FnOnce(&mut ManifestSection),
    ) -> bool {
        let mut draft = next_manifest(&self.w, self.manifest(), edit);
        draft.checkpoint_ref = self.points.last().map(|(p, _)| hash(p));
        let Some(s) = self.send_with(who, draft, evidence) else {
            return false;
        };
        self.manifests.push(s);
        self.seen.manifests += 1;
        true
    }

    /// A checkpoint of `who` over every head, and its manifest that lets go of
    /// every closure; whether both were taken.
    pub fn let_go(&mut self, r: &mut Random, who: usize) -> bool {
        self.point(r, who, true) && self.next(who, |m| m.closed_chains.clear())
    }

    /// `whom`, out of the space, comes back in a new segment, by `who`.
    pub fn back(&mut self, who: usize, whom: usize) -> bool {
        let role = [Role::Owner, Role::Owner, Role::Editor, Role::Reader][whom];
        let signer = self.signer(whom);
        let account = signer.certificate.account_identity_hash;
        let mut again = member(account, role, signer);
        let back = self.next(who, |m| {
            again.devices[0].chain_segment = m.manifest_seq;
            let of = |m: &Member| m.account_identity_hash.cmp(&account);
            match m.members.binary_search_by(of) {
                Ok(at) => m.members[at] = again,
                // The key of an epoch before is not for a new account.
                Err(at) => {
                    m.members.insert(at, again);
                    set_epoch(&SPACE, m, m.key_epoch + 1);
                }
            }
        });
        self.seen.back += usize::from(back);
        back
    }

    /// Whether the device of the chain `closed` closed it itself.
    fn left(&self, closed: &Closed) -> bool {
        let mut manifests = self.manifests.iter().map(|m| m.entry_ref);
        manifests.any(|m| m.chain == closed.chain && m.position == closed.position + 1)
    }

    /// The next manifest, by `who`: closes the chain of `whom` and takes it out
    /// or opens its next segment, or renews its certificate; one that is out
    /// comes back.
    fn change(&mut self, r: &mut Random, who: usize, whom: usize) {
        let Some(end) = self.head(whom) else {
            self.back(who, whom);
            return;
        };
        let (chain, device) = (end.chain, end.chain.device_id);
        let (closes_it, stays) = (!r.one_in(5), !r.one_in(3));
        let renewed = (!closes_it || r.one_in(4)).then(|| self.signer(whom).reissued(|_| {}));
        if let Some(next) = &renewed {
            self.w.certs.0.push(next.certificate.clone());
        }
        let (rotates, drops) = (r.one_in(4), r.one_in(3));
        let mut dropped = None;
        let taken = self.next(who, |m| {
            if closes_it {
                closes(m, end);
            }
            for member in &mut m.members {
                let slots = member.devices.iter_mut().filter(|s| s.device_id == device);
                for slot in slots {
                    if let Some(next) = &renewed {
                        slot.device_certificate_hash = next.certificate_hash;
                    }
                }
                member
                    .devices
                    .retain(|s| stays || !closes_it || s.device_id != device);
            }
            // The first two are owners: no other takes an account out.
            m.members.retain(|m| who > 1 || !m.devices.is_empty());
            // One the last checkpoint covers may go (2a «Закрытие»).
            if drops && let Some(at) = m.closed_chains.iter().position(|c| c.chain != chain) {
                dropped = Some(m.closed_chains.remove(at));
            }
            if rotates {
                set_epoch(&SPACE, m, m.key_epoch + 1);
            }
        });
        if !taken {
            return;
        }
        self.seen.epochs += usize::from(rotates);
        self.seen.dropped += usize::from(dropped.is_some());
        self.seen.left += usize::from(dropped.is_some_and(|closed| self.left(&closed)));
        if let Some(next) = renewed {
            *[&mut self.w.o, &mut self.w.p, &mut self.w.m, &mut self.w.r][whom] = next;
        }
    }

    /// The owner `who` closes a chain for a fork: at an entry of its last
    /// segment the server never took another one. What comes after goes too.
    pub(super) fn fork(&mut self, r: &mut Random, who: usize) {
        let whom = r.below(4);
        let Some(end) = self.head(whom) else { return };
        let ordinary = |s: &&Signed| matches!(s.entry.section, Section::Ordinary(_));
        let taken = self.all.iter().filter(ordinary);
        let taken: Vec<&Signed> = taken.filter(|s| s.entry_ref.chain == end.chain).collect();
        if taken.is_empty() {
            return;
        }
        let s = taken[r.below(taken.len())].clone();
        let mut log = LogBuilder::new(SPACE, self.w.log.log_generation);
        let position = s.entry_ref.position - 1;
        if position > 0 {
            log.advance(&EntryRef {
                chain: end.chain,
                position,
                entry_hash: s.entry.prev_entry_hash,
            });
        }
        let draft = Draft::ordinary(s.entry.manifest_hash, STREAM, vec![]);
        let mut draft = draft.in_epoch(s.entry.key_epoch);
        draft.op_id = Some(Uuid::from_u128(0x3_0000 + self.all.len() as u128));
        let rival = log.sign(self.signer(whom), end.chain.chain_segment, draft);
        let closed = fork_closed(end.chain, position, s.entry.prev_entry_hash, &s, &rival);
        let taken = self.next_with(who, &[&rival], |m| {
            closes(m, end);
            let of = |c: &&mut Closed| c.chain == end.chain;
            *m.closed_chains.iter_mut().find(of).unwrap() = closed;
        });
        self.seen.forks += usize::from(taken);
        if taken {
            self.evidence.push(rival);
        }
    }

    /// An owner's control entry of a newer version, which a newer server took:
    /// this one does not know it, and refuses what comes after it in its chain.
    pub(super) fn write_newer(&mut self, r: &mut Random) {
        let who = r.below(2);
        if let Some(segment) = self.segment(who) {
            let unknown = Section::UnknownControl(vec![]);
            let mut draft = under(self.manifest(), 0x83, unknown);
            draft.checkpoint_ref = self.points.last().map(|(p, _)| hash(p));
            draft.op_id = Some(Uuid::from_u128(0x2_0000));
            let signer = [&self.w.o, &self.w.p][who];
            self.newer = Some(self.all.len());
            self.all.push(self.w.log.append(signer, segment, draft));
        }
    }

    pub(super) fn step(&mut self, r: &mut Random) {
        let who = r.below(4);
        match r.below(10) {
            // The first two are owners.
            0 | 1 => {
                self.point(r, who % 2, false);
            }
            2..=5 => self.write(r, who),
            _ => {
                let whom = if r.one_in(2) { who } else { r.below(4) };
                self.change(r, who, whom);
            }
        }
    }

    /// Closes the generation, as the author of the last checkpoint if it can,
    /// with that very one; refused, with a new one.
    pub fn close(&mut self, r: &mut Random) -> Option<End> {
        let owners = if r.one_in(2) { [0, 1] } else { [1, 0] };
        for (again, who) in [true, false]
            .into_iter()
            .flat_map(|a| owners.map(|w| (a, w)))
        {
            let device = self.section().device(&self.signer(who).device_id());
            let Some((_, slot)) = device.filter(|(m, _)| m.role() == Role::Owner) else {
                continue;
            };
            let (chain, segment) = (slot.chain(), slot.chain_segment);
            let mut log = self.w.log.clone();
            let (point, state) = if again {
                let head = self.w.log.head(&chain);
                match self.points.last() {
                    Some(last) if last.0.entry_ref == head => last.clone(),
                    _ => continue,
                }
            } else {
                let (draft, state) = self.checkpoint(r, who, true);
                (log.append(self.signer(who), segment, draft), state)
            };
            let close = close_of(self.manifest(), &point);
            let close = log.append(self.signer(who), segment, close);
            let next = cloud_genesis_of(self.manifest(), &close, self.signer(who), 0x7841);
            // The members go on in first segments, with nothing closed.
            let Section::Manifest(mut m) = next.entry.section.clone() else {
                unreachable!()
            };
            m.manifest_seq = 1;
            m.closed_chains.clear();
            for slot in m.members.iter_mut().flat_map(|m| &mut m.devices) {
                slot.chain_segment = 1;
            }
            let mut draft = Draft::control(
                entry::KIND_MANIFEST,
                m.prev_manifest_hash,
                Section::Manifest(m),
            );
            draft.op_id = Some(next.entry.op_id);
            draft.key_epoch = next.entry.key_epoch;
            let next = LogBuilder::new(SPACE, 2).append(self.signer(who), 1, draft);
            let twin = self.twin();
            let packages = packages_of(&next, 0);
            let certs = &self.w.certs;
            let ask = |server: &mut ServerSpace| {
                server.close_generation(
                    (&point.body, &point.signature),
                    (&close.body, &close.signature),
                    (&next.body, &next.signature),
                    &carried(&packages),
                    certs,
                    &|_| Some(64),
                )
            };
            let closing = ask(&mut self.server);
            if let Some(mut twin) = twin {
                let told = |closing: &Result<Closing, ErrorCode>| match closing {
                    Ok(Closing::Opened(next, packages)) => format!("{next:?} {packages:?}"),
                    Ok(Closing::Replayed) => "replayed".into(),
                    Err(code) => code.to_string(),
                };
                let again = ask(&mut twin);
                let same = told(&again) == told(&closing);
                assert!(same, "{}: the answer to the close", self.name);
                self.same(&twin, "after the close");
            }
            let server = match closing {
                Ok(Closing::Opened(server, _)) => *server,
                Ok(Closing::Replayed) => unreachable!("closed once"),
                Err(code) => {
                    // A new checkpoint over every head holds, whatever the
                    // server took before: never `checkpoint_not_closed`.
                    assert!(again, "{}: {code}", self.name);
                    let moved = point.entry.manifest_hash != hash(self.manifest());
                    self.seen.stale += usize::from(moved && code == ErrorCode::ManifestStale);
                    continue;
                }
            };
            if !again {
                self.all.push(point.clone());
            }
            self.all.push(close.clone());
            self.seen.closed += 1;
            self.seen.earlier += usize::from(again);
            return Some(End {
                point,
                close,
                state,
                next,
                server,
            });
        }
        None
    }
}

fn given(v: &mut SpaceView, h: &Honest, end: &Option<End>) {
    if let Some(end) = end {
        v.ingest_next_genesis(&end.next.body, &end.next.signature, &h.w.certs)
            .unwrap();
    }
}

fn run(seed: u64, all: &mut Seen) {
    let r = &mut Random::new(seed);
    let mut h = Honest::new(format!("log {seed}"));
    for _ in 0..4 + r.below(14) {
        h.step(r);
    }
    // Often a checkpoint comes last, or a device leaves right after it.
    if r.one_in(2) {
        let who = r.below(2);
        h.point(r, who, false);
        if r.one_in(2) {
            let who = r.below(4);
            h.change(r, who, who);
        }
    }
    let end = h.close(r);
    stops_no_device(&h, &end, r);
    all.add(&h.seen);
}

/// The devices read the log `h`, closed by `end`, each in its own way.
pub(super) fn stops_no_device(h: &Honest, end: &Option<End>, r: &mut Random) {
    let name = &h.name;
    let ok = |v: &SpaceView, what: &str| {
        let health = (v.health(), v.write_gate());
        assert_eq!(health, (SpaceHealth::Ok, WriteGate::Open), "{name}: {what}");
    };

    // In the server's order, by calls of any size, each up to its head; the
    // device starts again now and then.
    let mut v = view(&h.w);
    let mut at = 0;
    while at < h.all.len() {
        let to = (at + 1 + r.below(4)).min(h.all.len());
        let call: Vec<&Signed> = h.all[at..to].iter().collect();
        give_batch(&mut v, &h.w.certs, &parts(&call));
        ok(&v, "in the server's order");
        v.reached_server_head();
        ok(&v, "at the server's head");
        at = to;
        if r.one_in(4) {
            let mut again = sv(&h.w, Profile::Cloud, None, v.pins());
            let read: Vec<&Signed> = h.all[..at].iter().collect();
            give_batch(&mut again, &h.w.certs, &parts(&read));
            ok(&again, "started again");
            v = again;
        }
    }
    let pins = v.pins();

    // In any other order, from where the device was or from the start.
    let mut order: Vec<&Signed> = h.all.iter().collect();
    for i in (1..order.len()).rev() {
        order.swap(i, r.below(i + 1));
    }
    let pins = pins.filter(|_| r.one_in(2));
    let mut v = sv(&h.w, Profile::Cloud, None, pins);
    given(&mut v, h, end);
    for s in order {
        give(&mut v, &h.w, s);
        assert_eq!(v.health(), SpaceHealth::Ok, "{name}: in any order");
    }
    v.reached_server_head();
    ok(&v, "all of it, in any order");
    for s in &h.all {
        let outcome = v.outcome(&s.entry_ref);
        let fine = matches!(
            outcome,
            Some(EntryOutcome::Applied | EntryOutcome::BlockedCausalHistory)
        );
        assert!(fine, "{name}: {outcome:?}");
    }

    // A device with the pins of this generation and only the base goes on.
    if let Some(end) = end {
        assert_eq!(v.next_genesis(), Some(hash(&end.next)), "{name}");
        let base = h.base_after(end);
        let pins = Pins::succeeding(&v.pins().unwrap(), hash(&end.next)).unwrap();
        let anchor = hash(&end.close);
        let base = Some(base);
        let next = SpaceView::new(Profile::Cloud, SPACE, 2, anchor, base, None, Some(pins));
        let mut next = next.unwrap();
        give(&mut next, &h.w, &end.next);
        next.reached_server_head();
        ok(&next, "the next generation");
    }
}

/// How many logs to run, `logs` by default, and the first of them.
pub(super) fn asked(logs: u64) -> (u64, u64) {
    let number = |name| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    (
        number("KAMORI_HONEST_LOGS").unwrap_or(logs),
        number("KAMORI_HONEST_FROM").unwrap_or(0),
    )
}

#[test]
fn a_log_an_honest_server_took_stops_no_device() {
    let (logs, from) = asked(LOGS);
    let mut seen = Seen::default();
    for seed in from..from + logs {
        run(seed, &mut seen);
    }
    if logs != LOGS {
        println!("{seen:?}");
    }
    if logs < LOGS {
        return;
    }
    assert_eq!(seen.closed as u64, logs, "{seen:?}");
    assert!(seen.earlier > 0 && seen.stale > 0, "{seen:?}");
    assert!(seen.epochs > 0 && seen.back > 0, "{seen:?}");
    assert!(seen.dropped > seen.left && seen.left > 0, "{seen:?}");
}

/// A server that comes back from its accepted entries before every request
/// answers as the one that never went down and keeps the same, forks and the
/// next generation included.
#[test]
fn a_restored_server_answers_the_same() {
    let (logs, from) = asked(RESTORED_LOGS);
    let (mut seen, mut later) = (Seen::default(), Seen::default());
    for seed in from..from + logs {
        let r = &mut Random::new(seed);
        let mut h = Honest::new(format!("restored log {seed}"));
        h.restores = true;
        // Three logs of four have forks and end with this generation: the next
        // one starts from what a device has read, and none reads a fork without
        // its evidence. The fourth goes on, and has its forks there.
        let forks = !r.one_in(4);
        for _ in 0..4 + r.below(14) {
            match forks && r.one_in(5) {
                true => {
                    let who = r.below(2);
                    h.fork(r, who);
                }
                false => h.step(r),
            }
        }
        let end = h.close(r);
        seen.add(&h.seen);
        if let Some(end) = end.filter(|_| !forks) {
            let mut h = h.next_generation(end);
            for _ in 0..6 + r.below(6) {
                match r.one_in(3) {
                    true => {
                        let who = r.below(2);
                        h.fork(r, who);
                    }
                    false => h.step(r),
                }
            }
            later.add(&h.seen);
        }
    }
    if logs != RESTORED_LOGS {
        println!("{seen:?} {later:?}");
    }
    if logs < RESTORED_LOGS {
        return;
    }
    assert!(seen.forks > 0 && seen.dropped > 0, "{seen:?}");
    assert!(seen.points > 0 && seen.refused > 0, "{seen:?}");
    assert!(seen.closed > 0 && seen.stale > 0, "{seen:?}");
    assert!(later.points > 0 && later.forks > 0, "{later:?}");
}
