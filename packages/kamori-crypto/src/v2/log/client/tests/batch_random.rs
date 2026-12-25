//! Random logs, given one by one and in batches with random borders: the view
//! must be the same after every call.

use super::batch::{give_batch, parts, state};
use super::epochs::its_epochs_are_in_the_pinned_line;
use super::*;
use crate::v2::log::base::GenerationBase;

/// How many logs, and the first of them; others with `KAMORI_BATCH_LOGS` and
/// `KAMORI_BATCH_FROM`.
const LOGS: u64 = 100;
const FROM: u64 = 300;

/// A xorshift: the same logs in every run.
pub(super) struct Random(u64);

impl Random {
    pub(super) fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub(super) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 16) % n as u64) as usize
    }

    pub(super) fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// A space and what was written to it so far.
struct Writers {
    profile: Profile,
    signers: Vec<Signer>,
    log: LogBuilder,
    certs: Certs,
    all: Vec<Signed>,
    /// The segment each signer writes to.
    segments: Vec<u64>,
    manifest: Signed,
    point: Option<Signed>,
    forks: Vec<(Signed, Signed)>,
    /// Anchors of closures that come last, or never.
    late: Vec<Signed>,
    /// Who wrote what stops the space, and the entry before that.
    stop: Option<(usize, EntryRef)>,
    /// What a device that starts here trusts.
    pins: Pins,
    /// In generation 2: its base, and the operation the base holds.
    base: Option<(GenerationBase, OpRef)>,
    /// Geneses of the generation after.
    next: Vec<Signed>,
    /// Has read everything in the order it was written: tells what an honest
    /// server would take.
    reader: SpaceView,
}

fn writers(profile: Profile) -> Writers {
    let (signers, log, certs, genesis) = match profile {
        Profile::Cloud => {
            let (w, q) = world_with_q();
            (vec![w.o, w.p, w.m, w.r, q], w.log, w.certs, w.genesis)
        }
        Profile::OwnStore => {
            let w = own::ow();
            (vec![w.a, w.b, w.c], w.log, w.certs, w.g)
        }
    };
    let pins = Pins::created(
        profile,
        &genesis.entry,
        genesis.entry_ref.entry_hash,
        &signers[0].certificate.account_identity_hash,
    )
    .unwrap();
    let reader = SpaceView::new(profile, SPACE, 1, [0; 32], None, None, Some(pins.clone()));
    let mut w = Writers {
        profile,
        segments: vec![1; signers.len()],
        signers,
        log,
        certs,
        all: Vec::new(),
        manifest: genesis.clone(),
        point: None,
        forks: Vec::new(),
        late: Vec::new(),
        stop: None,
        pins,
        base: None,
        next: Vec::new(),
        reader: reader.unwrap(),
    };
    w.written(genesis);
    w
}

/// The slots of `device` in a manifest.
fn slots(m: &mut ManifestSection, device: Uuid) -> impl Iterator<Item = &mut DeviceSlot> {
    let all = m.members.iter_mut().flat_map(|member| &mut member.devices);
    all.filter(move |slot| slot.device_id == device)
}

impl Writers {
    /// The space in generation 2: the first one is closed over one operation.
    fn in_generation_2(mut self) -> Writers {
        let first = self.manifest.clone();
        let mh = first.entry_ref.entry_hash;
        let op = self.sign(1, Draft::ordinary(mh, STREAM, vec![]));
        self.written(op.clone());
        let (draft, state) = self.checkpoint_draft(&mut Random::new(0), 0);
        let point = self.sign(0, draft);
        self.written(point.clone());
        let close = self.sign(0, own::closed(mh, &point));
        self.written(close.clone());
        self.reader.reached_server_head();
        let genesis = self.next_genesis(&first, &close, 0);
        let anchor = close.entry_ref.entry_hash;
        let base = GenerationBase::verify(
            &anchor,
            (&close.body, &close.signature),
            (&point.body, &point.signature),
            &state,
            &[&first.body],
            None,
            &self.certs,
        )
        .unwrap();
        let before = self.reader.pins().unwrap();
        self.pins = Pins::succeeding(&before, genesis.entry_ref.entry_hash).unwrap();
        self.base = Some((base, op_of(&op)));
        self.log = LogBuilder::new(SPACE, 2);
        self.log.advance(&genesis.entry_ref);
        self.reader = self.view(None, self.pins.clone());
        self.all.clear();
        self.manifest = genesis.clone();
        self.written(genesis);
        self
    }

    fn chain(&self, who: usize) -> ChainId {
        ChainId {
            device_id: self.signers[who].device_id(),
            chain_segment: self.segments[who],
        }
    }

    /// The genesis of generation 2 after `close`, by `by`.
    fn next_genesis(&self, first: &Signed, close: &Signed, by: usize) -> Signed {
        let of = match self.profile {
            Profile::Cloud => cloud_genesis_of,
            Profile::OwnStore => next_genesis_of,
        };
        of(first, close, &self.signers[by], 0x7810)
    }

    /// Opens the next epoch in `m`, in the cloud and now and then: from a
    /// writer who is no owner it is refused.
    fn rotates(&self, r: &mut Random, m: &mut ManifestSection) {
        if self.profile == Profile::Cloud && r.one_in(4) {
            set_epoch(&SPACE, m, m.key_epoch + 1);
        }
    }

    /// `draft` in the epoch of the manifest it names, or of the last one: a
    /// draft of the first epoch is one whose epoch nobody set.
    fn in_its_epoch(&self, draft: Draft) -> Draft {
        if draft.key_epoch != 1 {
            return draft;
        }
        let named = self
            .all
            .iter()
            .find(|s| s.entry_ref.entry_hash == draft.manifest_hash);
        match &named.unwrap_or(&self.manifest).entry.section {
            Section::Manifest(m) => draft.in_epoch(m.key_epoch),
            _ => draft,
        }
    }

    /// The next entry of `who`; whether it is given to anybody is the
    /// caller's to say.
    fn sign(&mut self, who: usize, draft: Draft) -> Signed {
        let mut draft = self.in_its_epoch(draft);
        let point = self.point.as_ref().map(|p| p.entry_ref.entry_hash);
        draft.checkpoint_ref = draft.checkpoint_ref.or(point);
        self.log
            .append(&self.signers[who], self.segments[who], draft)
    }

    fn written(&mut self, s: Signed) {
        self.reader
            .ingest(&s.body, &s.signature, &self.certs)
            .unwrap();
        self.all.push(s);
    }

    /// Writes a control entry an honest server would take, and gives it. Of
    /// the others few are written, and the writers do not go on from them.
    fn offer(&mut self, r: &mut Random, by: usize, draft: Draft) -> Option<Signed> {
        let log = self.log.clone();
        let s = self.sign(by, draft);
        let before = self.reader.before();
        self.reader
            .ingest(&s.body, &s.signature, &self.certs)
            .unwrap();
        let taken = own::applied(&self.reader, &s);
        if !taken && !r.one_in(12) {
            self.reader.take_back(&before);
            self.log = log;
            return None;
        }
        self.all.push(s.clone());
        taken.then_some(s)
    }

    fn ordinary(&mut self, r: &mut Random) -> Draft {
        // Mostly the last manifest, or one nobody will give.
        let manifest = match r.below(60) {
            0 => [0x77; 32],
            1..=3 => self.all[0].entry_ref.entry_hash,
            _ => self.manifest.entry_ref.entry_hash,
        };
        let mut stream = Uuid::from_u128(0x50 + r.below(2) as u128);
        let mut parents = Vec::new();
        if r.one_in(3) {
            let earlier = &self.all[r.below(self.all.len())];
            if let Section::Ordinary(o) = &earlier.entry.section {
                parents.push(op_of(earlier));
                if !r.one_in(6) {
                    stream = o.stream_id;
                }
            }
        }
        let mut draft = Draft::ordinary(manifest, stream, parents);
        if let Some((base, op)) = &self.base
            && r.one_in(4)
        {
            // The carry of a stream of the base, or an edit over its branch.
            draft = Draft::ordinary(manifest, STREAM, vec![*op]);
            if r.one_in(2) {
                draft = Draft::ordinary(manifest, STREAM, vec![]);
                draft.content_kind = entry::KIND_SNAPSHOT;
                draft.op_id = Some(crate::v2::log::state::carry_op_id(&base.anchor(), &STREAM));
            }
        }
        self.in_its_epoch(draft)
    }

    /// The manifest the next one stands on: the last, seldom an earlier one,
    /// a newer writer's too.
    fn under(&self, r: &mut Random) -> Signed {
        let earlier = &self.all[r.below(self.all.len())];
        if r.one_in(10) && matches!(earlier.entry.section, Section::Manifest(_)) {
            return earlier.clone();
        }
        self.manifest.clone()
    }

    /// An entry of `who` that comes late or never.
    fn late(&mut self, r: &mut Random, who: usize) {
        let mut draft = self.ordinary(r);
        if r.one_in(4) {
            // It stands on a manifest nobody accepts, behind a gap.
            let (mut log, segment) = (self.log.clone(), self.segments[2]);
            let gap = self.ordinary(r);
            log.append(&self.signers[2], segment, gap);
            let other = own::nm(&self.manifest, |_| {});
            let other = log.append(&self.signers[2], segment, other);
            draft.manifest_hash = other.entry_ref.entry_hash;
            self.late.push(other);
        }
        let s = self.sign(who, draft);
        self.late.push(s);
    }

    /// The next manifest; one that closes the chain of `who`, and opens its
    /// next segment or takes the device out. It closes at `at`, if given.
    fn close(&mut self, r: &mut Random, by: usize, who: usize, at: Option<EntryRef>) {
        let chain = self.chain(who);
        let under = self.under(r);
        let Section::Manifest(open) = &under.entry.section else {
            unreachable!()
        };
        let mut open = open.members.iter().flat_map(|m| &m.devices);
        if !open.any(|slot| slot.chain() == chain) {
            return;
        }
        if at.is_none() && r.one_in(3) {
            self.late(r, who);
        }
        let head = self.log.head(&chain);
        let fork = self
            .forks
            .iter()
            .find(|(a, _)| a.entry_ref.chain == chain)
            .cloned();
        let closed = match fork {
            Some((a, b)) if at.is_none() && !r.one_in(8) => {
                let position = a.entry_ref.position - 1;
                fork_closed(chain, position, a.entry.prev_entry_hash, &a, &b)
            }
            _ => {
                // The head, or an entry below it.
                let below: Vec<&Signed> = self
                    .all
                    .iter()
                    .filter(|s| s.entry_ref.chain == chain)
                    .collect();
                let at = at.unwrap_or_else(|| match below.len() {
                    0 => head,
                    n if r.one_in(3) => below[r.below(n)].entry_ref,
                    _ => head,
                });
                Closed {
                    chain,
                    position: at.position,
                    entry_hash: at.entry_hash,
                    fork: None,
                }
            }
        };
        let device = self.signers[who].device_id();
        let (stays, demoted) = (!r.one_in(4), r.one_in(6));
        let draft = own::nm(&under, |m| {
            let seq = m.manifest_seq;
            slots(m, device).for_each(|slot| slot.chain_segment = seq);
            for member in &mut m.members {
                if demoted && member.devices.iter().any(|s| s.device_id == device) {
                    member.sources[0].role = Role::Reader;
                }
                member.devices.retain(|s| stays || s.device_id != device);
            }
            m.closed_chains.push(closed);
            m.closed_chains.sort_by_key(|c| c.chain);
            self.rotates(r, m);
        });
        if let Some(s) = self.offer(r, by, draft) {
            if stays {
                self.segments[who] = manifest_section(&s.entry).unwrap().manifest_seq;
            }
            self.manifest = s;
        }
    }

    /// The next manifest; one that replaces the certificate of `who`.
    fn renew(&mut self, r: &mut Random, by: usize, who: usize) {
        let next = self.signers[who].reissued(|_| {});
        self.certs.0.push(next.certificate.clone());
        let draft = own::nm(&self.under(r), |m| {
            for slot in slots(m, next.device_id()) {
                slot.device_certificate_hash = next.certificate_hash;
            }
            self.rotates(r, m);
        });
        if let Some(s) = self.offer(r, by, draft) {
            self.manifest = s;
            self.signers[who] = next;
        }
    }

    /// A checkpoint of `by` over what its reader takes, and its state.
    fn checkpoint_draft(&self, r: &mut Random, by: usize) -> (Draft, Vec<u8>) {
        let m = manifest_section(&self.manifest.entry).unwrap();
        let slots = m.members.iter().flat_map(|member| &member.devices);
        let mut frontier: Vec<EntryRef> = slots
            .map(|slot| {
                // The head, or an entry below it.
                let chain = slot.chain();
                let known = self.all.iter().map(|s| s.entry_ref);
                let known: Vec<EntryRef> = known.filter(|e| e.chain == chain).collect();
                match known.len() {
                    n if n > 0 && chain != self.chain(by) && r.one_in(4) => known[r.below(n)],
                    _ => self.log.head(&chain),
                }
            })
            .chain(m.closed_chains.iter().map(|c| EntryRef {
                chain: c.chain,
                position: c.position,
                entry_hash: c.entry_hash,
            }))
            .collect();
        frontier.sort_by_key(|e| e.chain);
        let admitted = self.all.iter().filter(|s| {
            let e = &s.entry_ref;
            use EntryOutcome::{Applied, BlockedCausalHistory};
            matches!(s.entry.section, Section::Ordinary(_))
                && matches!(self.reader.outcome(e), Some(Applied | BlockedCausalHistory))
                && frontier
                    .iter()
                    .any(|h| h.chain == e.chain && h.position >= e.position)
        });
        let list: Vec<(EntryRef, &LogEntry)> = admitted.map(|s| (s.entry_ref, &s.entry)).collect();
        let owner = |e: &LogEntry| {
            let mut signers = self.signers.iter().enumerate();
            signers.any(|(k, s)| !matches!(k, 2 | 3) && s.device_id() == e.chain.device_id)
        };
        let base = self.reader.base_view(&owner);
        let state = crate::v2::log::state::compute_state(&list, base.as_ref())
            .encode()
            .expect("a state");
        let (seq, prev) = match &self.point {
            Some(p) => {
                let seq = point_section(&p.entry).expect("a point").checkpoint_seq;
                (seq + 1, p.entry_ref.entry_hash)
            }
            None => (
                1,
                crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, self.log.log_generation),
            ),
        };
        let section = CpS {
            checkpoint_seq: seq,
            prev_checkpoint_hash: prev,
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: state.len() as u64,
            state_sha256: crate::v2::kdf::sha256(&state),
        };
        let mh = self.manifest.entry_ref.entry_hash;
        (own::cpd(mh, section, None), state)
    }

    /// The next checkpoint; seldom the generation is closed over it.
    fn checkpoint(&mut self, r: &mut Random, by: usize) {
        let (draft, _) = self.checkpoint_draft(r, by);
        let Some(point) = self.offer(r, by, draft) else {
            return;
        };
        self.point = Some(point.clone());
        if !r.one_in(5) {
            return;
        }
        let mh = self.manifest.entry_ref.entry_hash;
        let Some(close) = self.offer(r, by, own::closed(mh, &point)) else {
            return;
        };
        if self.base.is_none() {
            let genesis = self.next_genesis(&self.all[0], &close, by);
            self.next.push(genesis);
        }
        for who in 0..self.signers.len() {
            if self.profile == Profile::OwnStore && who != by && r.one_in(2) {
                self.offer(r, who, Draft::seal(mh, &close));
            }
        }
    }

    /// An entry of `who` this version cannot read, of an unknown kind or a
    /// newer writer's manifest: it stops the space, over an entry this version
    /// refuses too.
    fn unknown(&mut self, r: &mut Random, who: usize) {
        let before = self.log.head(&self.chain(who));
        if r.one_in(3) {
            let mut refused = self.ordinary(r);
            if r.one_in(3) {
                let mh = self.manifest.entry_ref.entry_hash;
                refused = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
            }
            refused.key_epoch = 7;
            let refused = self.sign(who, refused);
            self.written(refused);
        }
        let mh = self.manifest.entry_ref.entry_hash;
        let mut draft = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
        if r.one_in(2) {
            draft = own::nm(&self.manifest, |_| {});
            draft.ext.set(0x8007, vec![1]);
        }
        let s = self.sign(who, draft);
        self.written(s);
        self.stop = Some((who, before));
    }

    /// A newer writer's manifest in a segment nobody opened, which is refused
    /// and stops nothing, and an owner's manifest on top of it.
    fn over_a_refused_newer(&mut self, r: &mut Random) {
        let mut draft = own::nm(&self.manifest, |_| {});
        draft.ext.set(0x8007, vec![1]);
        let by = &self.signers[r.below(self.signers.len())];
        let newer = self.log.append(by, 1_000, draft);
        self.written(newer.clone());
        let over = self.sign(r.below(2), own::nm(&newer, |_| {}));
        self.written(over);
    }

    /// An edit of `who` and a newer writer's manifest at one place, a closure
    /// under both, which ends that fork, and mostly an owner's manifest on top
    /// of the newer one.
    fn over_a_closed_fork(&mut self, r: &mut Random) {
        let who = r.below(self.signers.len());
        let by = usize::from(who == 0);
        let (chain, draft) = (self.chain(who), self.ordinary(r));
        let edit = self
            .log
            .sign(&self.signers[who], chain.chain_segment, draft);
        self.close(r, by, who, Some(self.log.head(&chain)));
        let mut draft = own::nm(&self.manifest, |_| {});
        draft.ext.set(0x8007, vec![1]);
        let newer = self
            .log
            .append(&self.signers[who], chain.chain_segment, draft);
        self.written(edit);
        self.written(newer.clone());
        if !r.one_in(4) {
            let over = self.sign(by, own::nm(&newer, |_| {}));
            self.written(over);
        }
    }

    /// A checkpoint whose chain is closed past what is given, and a chain that
    /// stops the space, both by writers that do not know the checkpoint; then
    /// that chain is closed before the stop, by a manifest that names the
    /// checkpoint, and the space is stopped again. While the first closure has
    /// no anchor, the second acts only if the checkpoint came before the first.
    fn stopped_twice(&mut self, r: &mut Random) {
        self.checkpoint(r, 1);
        let point = self.point.take();
        self.late(r, 1);
        self.close(r, 0, 1, None);
        let who = 1 + r.below(2);
        self.unknown(r, who);
        self.point = point;
        let before = self.stop.take().map(|(_, before)| before);
        self.close(r, 0, who, before);
        if r.one_in(2) {
            self.write(r);
        }
        let who = r.below(3);
        self.unknown(r, who);
    }

    /// The next entry of `who`, and the place before it.
    fn next_entry(&mut self, r: &mut Random, who: usize) -> (Signed, EntryRef) {
        let before = self.log.head(&self.chain(who));
        let draft = self.ordinary(r);
        (self.sign(who, draft), before)
    }

    /// `q` closes `o`'s chain on an entry that is not given yet, and then `p`
    /// the member's on one more. `o`, who knows only the first of them, puts a
    /// manifest beside the second, with the operation of the entry that is
    /// missing: two of one level.
    fn taken_over(&mut self, r: &mut Random) {
        if self.profile != Profile::Cloud {
            return;
        }
        let (anchor, _) = self.next_entry(r, 0);
        self.close(r, 4, 0, Some(anchor.entry_ref));
        let under = self.manifest.clone();
        let member = [(); 2].map(|()| self.next_entry(r, 2).0);
        let (hidden, _) = self.next_entry(r, 2);
        let (segments, chain) = (self.segments.clone(), self.chain(1));
        // Between the closure of `p`'s chain and `p`'s manifest, which would
        // else be read as the one that closes it.
        let (between, head) = self.next_entry(r, 1);
        self.written(between);
        self.close(r, 1, 2, Some(hidden.entry_ref));
        let slot = manifest_section(&under.entry).and_then(|m| m.device(&chain.device_id));
        if slot.is_some_and(|(_, slot)| slot.chain() == chain) {
            let mut draft = own::nm(&under, |m| {
                let seq = m.manifest_seq;
                slots(m, chain.device_id).for_each(|slot| slot.chain_segment = seq);
                m.closed_chains.push(Closed {
                    chain,
                    position: head.position,
                    entry_hash: head.entry_hash,
                    fork: None,
                });
                m.closed_chains.sort_by_key(|c| c.chain);
            });
            draft.op_id = Some(anchor.entry.op_id);
            let over = self.sign(0, draft);
            self.written(over.clone());
            if own::applied(&self.reader, &over) {
                self.segments = segments;
                self.segments[1] = manifest_section(&over.entry).unwrap().manifest_seq;
                self.manifest = over;
            }
        }
        member.into_iter().for_each(|s| self.written(s));
        self.written(anchor);
        if r.one_in(2) {
            self.late.push(hidden);
        }
    }

    /// `q` closes the member's chain on an entry that is not given, over a
    /// checkpoint of `o` that waits for one of `p` before it. So `o`'s entry
    /// in a later segment takes the operation of both first: the closure is
    /// gone. It is back with the entry that ends the segment between: that has
    /// the operation of the one right before `o`'s. What came of the member in
    /// between stays.
    fn gone_for_a_while(&mut self, r: &mut Random) {
        if self.profile != Profile::Cloud {
            return;
        }
        let draft = own::nm(&self.manifest, |_| {});
        let Some(next) = self.offer(r, 4, draft) else {
            return;
        };
        self.manifest = next;
        for by in [1, 0] {
            let (draft, _) = self.checkpoint_draft(r, by);
            let Some(point) = self.offer(r, by, draft) else {
                return;
            };
            self.point = Some(point);
        }
        let Some(point) = self.point.take() else {
            return;
        };
        self.close(r, 4, 0, Some(point.entry_ref));
        let (last, _) = self.next_entry(r, 0);
        self.close(r, 4, 0, Some(last.entry_ref));
        let [before, takes] = [&last, &point].map(|s| {
            let mut draft = self.ordinary(r);
            draft.op_id = Some(s.entry.op_id);
            self.sign(0, draft)
        });
        self.written(before);
        let member = [(); 2].map(|()| self.next_entry(r, 2).0);
        let (hidden, _) = self.next_entry(r, 2);
        self.point = Some(point);
        self.close(r, 4, 2, Some(hidden.entry_ref));
        self.written(takes);
        member.into_iter().for_each(|s| self.written(s));
        self.written(last);
        if r.one_in(2) {
            self.late.push(hidden);
        }
    }

    /// `p` cuts an entry of `o`, who sends it again in its next segment and
    /// closes `p`'s chain on an entry that is not given; `p`'s manifest comes
    /// after that. While it is held back, the entry sent again does not
    /// count: the rules go round three runs.
    fn sent_again(&mut self, r: &mut Random) {
        let (first, before) = self.next_entry(r, 0);
        self.written(first.clone());
        self.close(r, 1, 0, Some(before));
        let cut = self.all.pop().expect("an entry");
        let mut draft = self.ordinary(r);
        draft.op_id = Some(first.entry.op_id);
        let again = self.sign(0, draft);
        self.written(again);
        let (hidden, _) = self.next_entry(r, 1);
        self.close(r, 0, 1, Some(hidden.entry_ref));
        self.written(cut);
        if r.one_in(2) {
            self.late.push(hidden);
        }
    }

    /// An edit over a parent nobody gives, or one that comes late, more of the
    /// same chain after it, and mostly what stops the space.
    fn over_a_missing_parent(&mut self, r: &mut Random) {
        let (who, other) = (r.below(3), r.below(3));
        let mut missing = OpRef {
            device_id: self.signers[other].device_id(),
            op_id: Uuid::from_u128(0x7820),
        };
        if other != who && r.one_in(2) {
            let (late, _) = self.next_entry(r, other);
            missing = op_of(&late);
            self.late.push(late);
        }
        let mut draft = self.ordinary(r);
        if let Section::Ordinary(section) = &mut draft.section {
            section.parents = vec![missing];
        }
        let over = self.sign(who, draft);
        self.written(over);
        for _ in 0..1 + r.below(3) {
            let (next, _) = self.next_entry(r, who);
            self.written(next);
        }
        if !r.one_in(4) {
            let who = r.below(3);
            self.unknown(r, who);
        }
    }

    fn write(&mut self, r: &mut Random) {
        // In the cloud the fourth is a reader: its entries are refused.
        let who = match r.below(8) {
            0 => r.below(self.signers.len()),
            _ => r.below(3),
        };
        let owner = r.below(2);
        if let Some((who, before)) = self.stop.take_if(|_| r.one_in(2)) {
            // The chain that stops the space is closed before that, and
            // sometimes another one stops it again.
            self.close(r, usize::from(who == 0), who, Some(before));
            if r.one_in(3) {
                self.unknown(r, owner);
            }
            return;
        }
        match r.below(40) {
            0..=4 => {
                // A fork is closed sooner or later; a member may close its own.
                let who = match self.forks.last() {
                    Some((a, _)) if !r.one_in(3) => {
                        let device = a.entry_ref.chain.device_id;
                        let signers = &self.signers;
                        let at = signers.iter().position(|s| s.device_id() == device);
                        at.expect("a signer")
                    }
                    _ => r.below(self.signers.len()),
                };
                let by = if r.one_in(4) { who } else { owner };
                self.close(r, by, who, None);
            }
            5 => {
                let draft = own::nm(&self.under(r), |m| self.rotates(r, m));
                self.manifest = self.offer(r, owner, draft).unwrap_or(self.manifest.clone());
            }
            6 => self.renew(r, owner, who),
            7..=10 => self.checkpoint(r, owner),
            11 => self.unknown(r, who),
            12 => {
                // Two entries at one place.
                let draft = self.ordinary(r);
                let a = self.log.sign(&self.signers[who], self.segments[who], draft);
                let draft = self.ordinary(r);
                let b = self.sign(who, draft);
                self.written(b.clone());
                self.written(a.clone());
                // Two carries of one stream are one entry.
                if a.body != b.body {
                    self.forks.push((a, b));
                }
            }
            _ => {
                let mut draft = self.ordinary(r);
                let earlier = &self.all[r.below(self.all.len())];
                if r.one_in(4) && earlier.entry.chain.device_id == self.signers[who].device_id() {
                    // Sent again, in a new segment or not.
                    draft.op_id = Some(earlier.entry.op_id);
                }
                if r.one_in(4) {
                    let other = (who + 1) % self.signers.len();
                    let head = self.log.head(&self.chain(other));
                    if head.position > 0 {
                        draft.seen_heads = vec![head];
                    }
                }
                let s = self.sign(who, draft);
                self.written(s);
            }
        }
    }

    /// The entries as they arrive: some missing, some out of place, some
    /// twice or with bad signatures, and some that nobody signed.
    fn arrival(&self, r: &mut Random) -> Vec<Signed> {
        let mut list = self.all.clone();
        for _ in 0..r.below(4).min(list.len() - 1) {
            let at = r.below(list.len());
            if at > 0 || r.one_in(8) {
                list.remove(at);
            }
        }
        let moves = [0, 1, 3, 2 * list.len()][r.below(4)];
        for _ in 0..moves {
            let [a, b] = [r.below(list.len()), r.below(list.len())];
            if a > 0 && b > 0 {
                list.swap(a, b);
            }
        }
        for _ in 0..r.below(3) {
            let mut copy = list[r.below(list.len())].clone();
            if r.one_in(2) {
                copy.signature = vec![9; copy.signature.len()];
            }
            list.insert(r.below(list.len() + 1), copy);
        }
        // More bad copies of one entry than are held for it.
        if r.one_in(3) {
            let copied = list[r.below(list.len())].clone();
            for n in 0..=MAX_SIGNATURES as u8 {
                let mut copy = copied.clone();
                copy.signature = vec![10 + n; copy.signature.len()];
                list.insert(r.below(list.len() + 1), copy);
            }
        }
        // What the closures stand on comes at the end, before it or never,
        // some of it first with a bad signature.
        for s in &self.late {
            if r.one_in(3) {
                let mut copy = s.clone();
                copy.signature = vec![9; copy.signature.len()];
                let early = [2, list.len() + 1][r.below(2)];
                list.insert(r.below(early), copy);
            }
            match r.below(4) {
                0 | 1 => list.push(s.clone()),
                2 => list.insert(r.below(list.len() + 1), s.clone()),
                _ => {}
            }
        }
        // Manifests nobody signed.
        for _ in 0..[0, 0, 2, 5][r.below(4)] {
            let (mut log, who) = (self.log.clone(), r.below(self.signers.len()));
            let draft = own::nm(&self.under(r), |_| {});
            let mut s = log.append(&self.signers[who], self.segments[who], draft);
            s.signature = vec![9; s.signature.len()];
            list.insert(r.below(list.len() + 1), s);
        }
        list
    }

    /// Leaves of one entry only bad copies: more than are held for it before
    /// its certificate comes, so it waits for one more, and that one or two.
    /// The certificate, and the place it comes at.
    fn refused_late(
        &mut self,
        r: &mut Random,
        list: &mut Vec<Signed>,
    ) -> Option<(usize, DeviceCertificate)> {
        let of = list[r.below(list.len())].clone();
        let device = of.entry.chain.device_id;
        let certificate = self.certs.0.iter().position(|c| c.device_id == device)?;
        list.retain(|s| s.entry_ref != of.entry_ref);
        let bad = |n: u8| {
            let mut copy = of.clone();
            copy.signature = vec![20 + n; copy.signature.len()];
            copy
        };
        let at = r.below(list.len() + 1);
        let held = MAX_SIGNATURES as u8 + 1;
        list.splice(at..at, (0..held).map(bad));
        let known = at + usize::from(held);
        for n in 0..1 + r.below(2) as u8 {
            list.insert(known + r.below(list.len() + 1 - known), bad(held + n));
        }
        Some((known, self.certs.0.remove(certificate)))
    }

    fn view(&self, own: Option<usize>, pins: Pins) -> SpaceView {
        let own = own.map(|who| OwnIdentity {
            device_id: self.signers[who].device_id(),
            account_identity_hash: self.signers[who].certificate.account_identity_hash,
        });
        let base = self.base.as_ref().map(|(base, _)| base.clone());
        let (generation, anchor) = match &base {
            Some(base) => (2, base.anchor()),
            None => (1, [0; 32]),
        };
        SpaceView::new(
            self.profile,
            SPACE,
            generation,
            anchor,
            base,
            own,
            Some(pins),
        )
        .unwrap()
    }

    /// The pins the device starts with: those of a new one, or of an earlier
    /// session that read the first entries, or that saw one entry.
    fn pins(&self, r: &mut Random) -> Pins {
        let mut pins = self.pins.clone();
        match r.below(4) {
            0 => pins.chain_heads = vec![self.all[r.below(self.all.len())].entry_ref],
            1 => {
                let mut v = self.view(None, pins.clone());
                let read: Vec<&Signed> = self.all[..=r.below(self.all.len())].iter().collect();
                give_batch(&mut v, &self.certs, &parts(&read));
                v.reached_server_head();
                pins = v.pins().unwrap_or(pins);
            }
            _ => {}
        }
        pins
    }
}

/// The operation `s` is.
pub(super) fn op_of(s: &Signed) -> OpRef {
    OpRef {
        device_id: s.entry.chain.device_id,
        op_id: s.entry.op_id,
    }
}

/// What a view tells beside [`state`].
fn rest(v: &SpaceView) -> impl PartialEq + core::fmt::Debug + use<> {
    (
        v.checkpoint_states(),
        v.accumulated_closures(),
        v.missing_pinned(),
        v.next_genesis(),
        v.seal_target(),
        v.rebase_pending(),
        v.stop(),
    )
}

/// A stop is told exactly behind its two gates, with a cause; a manifest that
/// waits leaves nothing to offer.
fn tells_its_stop(v: &SpaceView) {
    let gate = v.write_gate();
    let stopped = [WriteGate::ManifestPending, WriteGate::SpaceStopped].contains(&gate);
    let stop = v.stop();
    assert_eq!(stop.is_some(), stopped);
    let Some(stop) = stop else { return };
    assert!(!stop.causes.is_empty());
    let is_error = |c: &StopCause| {
        matches!(
            c,
            StopCause::ServerBehind | StopCause::HistoryConflict { .. } | StopCause::HistoryInvalid
        )
    };
    if stop.code.is_some() {
        assert!(stop.causes.iter().any(is_error), "{stop:?}");
    }
    assert!(gate == WriteGate::SpaceStopped || stop.offers.is_empty());
}

/// In the cloud an open gate hides no manifest with a good signature (2a
/// «Запись при остановке»), read from the entries alone: every manifest
/// under every entry is here, and one the rules did not take is past a closure
/// of its own line, or of an accepted manifest of a lower level where a newer
/// writer's is in that line, or is a newer writer's that breaks a rule by
/// itself: that line does not open its segment, it names less than its chain
/// did, or its op id is taken.
fn hides_no_manifest(v: &SpaceView, what: &str) {
    if v.profile != Profile::Cloud || v.write_gate() != WriteGate::Open {
        return;
    }
    let under = |e: &LogEntry| {
        let item = v.by_body.get(&e.manifest_hash).map(|i| &v.items[i])?;
        match &item.entry.section {
            Section::Manifest(m) if matches!(item.status, Status::Verified) => {
                Some((&item.entry, m))
            }
            _ => None,
        }
    };
    // What an entry names, by number: its manifest and its checkpoint.
    let named = |e: &LogEntry| {
        let point = e.checkpoint_ref.and_then(|h| v.by_body.get(&h));
        let point = point.and_then(|i| point_section(&v.items[i].entry));
        let manifest = under(e).map(|(_, m)| m.manifest_seq);
        (manifest, point.map(|c| c.checkpoint_seq))
    };
    for (item, outcome) in v.items.iter().zip(&v.outcomes) {
        if !matches!(item.status, Status::Verified) || *outcome == EntryOutcome::Applied {
            continue;
        }
        let (entry, place) = (&item.entry, &item.entry_ref);
        let mut line: Vec<&ManifestSection> = Vec::new();
        let (mut at, mut on_newer) = (entry, false);
        while !v.is_seq_one(at) {
            let Some((e, m)) = under(at) else {
                panic!("{what}: open, and a manifest under {place:?} is not here");
            };
            line.push(m);
            on_newer |= newer_manifest(e);
            at = e;
        }
        if !matches!(entry.section, Section::Manifest(_)) {
            continue;
        }
        // A refused newer manifest leaves its level to another one.
        let level = line.first().map_or(0, |m| m.manifest_seq + 1);
        let taken = v.items.iter().zip(&v.outcomes);
        let taken = taken.filter(|(_, o)| on_newer && **o == EntryOutcome::Applied);
        let taken = taken.filter_map(|(x, _)| manifest_section(&x.entry));
        let below = taken.filter(|m| m.manifest_seq < level);
        let mut closed = line
            .iter()
            .copied()
            .chain(below)
            .flat_map(|m| &m.closed_chains);
        let cut = closed.any(|c| {
            c.chain == entry.chain
                && c.position < entry.position
                && !rights::pure_self_closure(entry, c, line.first().copied())
        });
        let opened = line.first().is_some_and(|m| {
            let mut devices = m.members.iter().flat_map(|m| &m.devices);
            devices.any(|d| d.chain() == entry.chain)
        });
        let accepted = v.items.iter().zip(&v.outcomes);
        let mut accepted = accepted.filter(|(_, o)| !matches!(o, EntryOutcome::Rejected(_)));
        let (manifest, point) = named(entry);
        let worse = accepted.any(|(x, _)| {
            let r = &x.entry_ref;
            let (m, p) = named(&x.entry);
            let below = r.chain == place.chain && r.position < place.position;
            let same_op = r.chain.device_id == place.chain.device_id
                && r.entry_hash != place.entry_hash
                && x.entry.op_id == entry.op_id;
            same_op || below && (m > manifest || p > point)
        });
        let refused = newer_manifest(entry) && (!opened || worse || v.is_base_op(entry));
        assert!(cut || refused, "{what}: open over {place:?}, {outcome:?}");
    }
}

/// In the cloud an entry that stops the space, or finds it stopped, takes
/// nothing away that was applied, and nothing is applied then that was not (2a
/// «Обнаружение сокрытия»), but for what the pins of the earlier session tell:
/// - what they cover is applied, and with it what waited only for that; it takes
///   its place from a rival, and may cut what was applied or its parents;
/// - it is held back again when an entry of a newer version comes: the pins
///   may hold what that one held back;
/// - once the last manifest of the pins is accepted, so is what came before the
///   stop and the rules take beside it.
///
/// `was`: the outcomes before it, and whether that manifest was accepted.
fn keeps_what_was_applied(v: &SpaceView, was: &(Vec<EntryOutcome>, bool), what: &str) {
    if v.profile != Profile::Cloud || !v.stopped() {
        return;
    }
    let (was, read) = was;
    let place = |i: usize| &v.items[i].entry_ref;
    let applied = |o: Option<&EntryOutcome>| o == Some(&EntryOutcome::Applied);
    let comes = |i: usize| applied(v.outcomes.get(i));
    let changed = |i: &usize| comes(*i) != applied(was.get(*i));
    let changed: Vec<usize> = (0..v.items.len()).filter(changed).collect();
    let pinned = v.pinned_chains();
    let is_pinned = |i: usize| pinned.get(&place(i).entry_hash).is_some();
    let frozen = v.frozen.as_ref().unwrap();
    let taken = |i: usize| frozen.get(&place(i).entry_hash).is_some();
    let newer = v.items.iter().any(|i| i.entry.is_unknown_control());
    let displaced = |i: usize| {
        let same = |j: &usize| {
            (place(*j).chain, place(*j).position) == (place(i).chain, place(i).position)
        };
        !is_pinned(i) && (0..v.items.len()).filter(same).any(is_pinned)
    };
    let by_pins = |i: usize| match comes(i) {
        true => is_pinned(i),
        false => displaced(i) || newer && is_pinned(i) && !taken(i),
    };
    let some_by_pins = changed.iter().any(|&i| by_pins(i));
    for &i in &changed {
        let with_it = match comes(i) {
            true => taken(i),
            false => newer || !is_pinned(i) || v.outcomes[i] == EntryOutcome::BlockedCausalHistory,
        };
        let fine = by_pins(i) || some_by_pins && with_it || comes(i) && !read;
        let (place, before, now) = (place(i), was.get(i), &v.outcomes[i]);
        assert!(fine, "{what}: {place:?} was {before:?}, is {now:?}");
    }
}

/// The outcomes of `v`, and whether the last manifest of its pins is accepted.
fn applied_by(v: &SpaceView) -> (Vec<EntryOutcome>, bool) {
    let read = v.lost_of(v.pins.iter(), &v.admitted).is_none();
    (v.outcomes.clone(), read)
}

/// The own store goes on over a newer writer's manifest only for a reason of
/// that manifest: a closure or a seal of its chain, a close of the generation, a
/// broken rule of its own, a broken chain or a refused manifest below it. A
/// refused entry of another kind below it is none.
fn goes_on_for_a_reason(v: &SpaceView, what: &str) {
    let goes_on = matches!(v.health(), SpaceHealth::Ok | SpaceHealth::Syncing);
    if v.profile != Profile::OwnStore || !goes_on || v.alarm().is_some() {
        return;
    }
    let all = || v.items.iter().zip(&v.outcomes);
    let is_out = |o: &EntryOutcome| !matches!(o, EntryOutcome::Applied | EntryOutcome::Waiting);
    if all().any(|(i, _)| matches!(i.entry.section, Section::GenerationClose)) {
        return;
    }
    let sections: Vec<&ManifestSection> = all()
        .filter(|(_, o)| !is_out(o))
        .filter_map(|(i, _)| manifest_section(&i.entry))
        .collect();
    let named = |e: &LogEntry| {
        let i = v.by_body.get(&e.manifest_hash)?;
        manifest_section(&v.items[i].entry)
    };
    let seq = |e: &LogEntry| named(e).map(|m| m.manifest_seq);
    for (item, outcome) in all() {
        let (entry, place) = (&item.entry, &item.entry_ref);
        let verified = matches!(item.status, Status::Verified);
        if !verified || !newer_manifest(entry) || !is_out(outcome) {
            continue;
        }
        let closed = sections.iter().any(|m| {
            let mut closures = m.closed_chains.iter();
            closures.any(|c| c.chain == place.chain && c.position < place.position)
        });
        let opened = sections.iter().all(|m| {
            let mut devices = m.members.iter().flat_map(|m| &m.devices);
            devices.any(|d| d.chain() == place.chain)
        });
        // Down its chain by the links. One not here or not verified breaks the
        // chain only where another entry holds its place; else what stands on
        // it waits.
        let (mut at, mut held) = (entry, false);
        while at.position > 1 && !held {
            let below = v.by_body.get(&at.prev_entry_hash).filter(|i| {
                let x = &v.items[*i];
                x.entry_ref.chain == place.chain && matches!(x.status, Status::Verified)
            });
            let Some(i) = below else {
                held = v.items.iter().any(|x| {
                    let r = &x.entry_ref;
                    (r.chain, r.position) == (place.chain, at.position - 1)
                        && matches!(x.status, Status::Verified)
                });
                break;
            };
            at = &v.items[i].entry;
            held = manifest_section(at).is_some() && is_out(&v.outcomes[i]);
            // It names less than its chain did. An entry blocked for its parents
            // passed the rules, and counts there.
            let passed =
                !is_out(&v.outcomes[i]) || v.outcomes[i] == EntryOutcome::BlockedCausalHistory;
            held |= passed && (seq(at) > seq(entry) || at.checkpoint_ref != entry.checkpoint_ref);
        }
        let same_op = all().any(|(x, _)| {
            x.entry_ref.entry_hash != place.entry_hash
                && x.entry_ref.chain.device_id == place.chain.device_id
                && x.entry.op_id == entry.op_id
        });
        // A rival of the manifest it names gave its device a new certificate.
        let other_certificate = named(entry).is_some_and(|m| {
            let mut devices = m.members.iter().flat_map(|m| &m.devices);
            devices.any(|d| {
                d.chain() == place.chain
                    && d.device_certificate_hash != entry.device_certificate_hash
            })
        });
        let own_fault = other_certificate || same_op || v.is_base_op(entry);
        let reason = closed || !opened || held || own_fault;
        assert!(reason, "{what}: goes on over {place:?}, {outcome:?}");
    }
}

/// A newer writer's manifest over an entry whose certificate is not here,
/// while another entry holds that place: its chain is broken there, and the
/// own store goes on over it.
#[test]
fn an_entry_not_verified_beside_another_is_a_reason_to_go_on() {
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let renewed = Signer::new(
        5,
        w.b.certificate.account_identity_hash,
        w.b.device_id(),
        &["pim"],
    );
    let mut log = w.log.clone();
    let beside = log.append(&renewed, 1, opd(mh, 0x7D1, vec![]));
    let mut newer = own::nm(&g, |_| {});
    newer.ext.set(0x8007, vec![1]);
    let newer = log.append(&w.b, 1, newer);
    let first = w.log.append(&w.b, 1, opd(mh, 0x7D2, vec![]));
    let mut v = own::ov(None, None);
    for s in [&g, &first, &beside, &newer] {
        own::gv(&mut v, &w, s);
        goes_on_for_a_reason(&v, "one by one");
    }
    assert_eq!(v.outcome(&beside.entry_ref), Some(EntryOutcome::Waiting));
    let outcome = v.outcome(&newer.entry_ref);
    assert!(
        matches!(outcome, Some(EntryOutcome::Rejected(_))),
        "{outcome:?}"
    );
}

/// A newer writer's manifest names no checkpoint, and the entry below it does.
/// That one is blocked, for its parent is cut, but it counts in its chain.
#[test]
fn an_entry_blocked_for_its_parent_is_a_reason_to_go_on() {
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let end = w.log.head(&own::ch(&w.c, 1));
    let chains = [&w.a, &w.b, &w.c].map(|s| own::ch(s, 1));
    let point = own::cpd(mh, own::pt(&w.log, &chains, 1, None, &[]), None);
    let point = w.log.append(&w.a, 1, point);
    let removal = w.log.append(&w.a, 1, own::revoking(&g, end.chain, end));
    let gone = w.log.append(&w.c, 1, opd(mh, 0x7D3, vec![]));
    let mut blocked = opd(mh, 0x7D4, vec![opref(&w.c, 0x7D3)]);
    blocked.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let blocked = w.log.append(&w.b, 1, blocked);
    let mut newer = own::nm(&g, |_| {});
    newer.ext.set(0x8007, vec![1]);
    let newer = w.log.append(&w.b, 1, newer);
    let mut v = own::ov(None, None);
    for s in [&g, &point, &removal, &gone, &blocked, &newer] {
        own::gv(&mut v, &w, s);
        goes_on_for_a_reason(&v, "one by one");
    }
    let got = [&blocked, &newer].map(|s| v.outcome(&s.entry_ref).unwrap());
    let regressed = EntryOutcome::Rejected(ErrorCode::LogReferenceRegressed);
    assert_eq!(got, [EntryOutcome::BlockedCausalHistory, regressed]);
}

/// What the runs came through.
#[derive(Debug, Default)]
struct Seen {
    calls: usize,
    /// Calls in which a search was cut short.
    cut_short: usize,
    /// Calls the views are not compared after: a search was cut short and no
    /// sound state came since.
    not_compared: usize,
    /// Logs still apart after their last call that agree once the rest comes.
    agreed_at_the_end: usize,
    stopped: usize,
    /// Calls that found the space stopped and left it sound or stopped anew.
    given_to_a_stopped: usize,
    open_anchors: usize,
    evaluations: usize,
    most_evaluations: usize,
    /// Logs that end with closures of two chains or more, a checkpoint, a
    /// generation close, an entry of generation 2, one of a later epoch of
    /// generation 1 applied.
    closures: usize,
    points: usize,
    closes: usize,
    second: usize,
    rotated: usize,
}

fn run(seed: u64, limit: usize, seen: &mut Seen) {
    let r = &mut Random::new(seed);
    let profile = if r.one_in(5) {
        Profile::OwnStore
    } else {
        Profile::Cloud
    };
    let mut w = writers(profile);
    if r.one_in(5) {
        w = w.in_generation_2();
    }
    // While nothing else stops the space.
    match r.below(20) {
        0 => w.over_a_refused_newer(r),
        1 => w.over_a_closed_fork(r),
        2 | 3 => w.over_a_missing_parent(r),
        _ => {}
    }
    for _ in 0..6 + r.below(18) {
        match r.below(40) {
            0 => w.stopped_twice(r),
            1 => w.taken_over(r),
            2 => w.sent_again(r),
            3 => w.gone_for_a_while(r),
            _ => w.write(r),
        }
    }
    let mut list = w.arrival(r);
    // Some certificates come later than the entries they sign.
    let mut later: Vec<(usize, DeviceCertificate)> = Vec::new();
    if r.one_in(6) {
        later.extend(w.refused_late(r, &mut list));
    }
    let own = (!r.one_in(3)).then(|| r.below(w.signers.len()));
    let pins = w.pins(r);
    let [mut one, mut v] = [w.view(own, pins.clone()), w.view(own, pins)];
    v.probe_limit = limit;
    let head_at = r.below(list.len() + 1);
    let longest = [3, 8, list.len()][r.below(3)];
    for _ in 0..[0, 0, 1, 2][r.below(4)] {
        let certificate = w.certs.0.remove(r.below(w.certs.0.len()));
        later.push((r.below(list.len()), certificate));
    }
    let (mut at, mut limited, mut apart) = (0, 0, false);
    while at < list.len() {
        // The end of the server's log comes at a random place, again later.
        if at >= head_at {
            one.reached_server_head();
            v.reached_server_head();
        }
        let known: Vec<_> = later.extract_if(.., |(from, _)| *from <= at).collect();
        w.certs.0.extend(known.into_iter().map(|(_, c)| c));
        // Between the calls come the entries of a fork proof and the genesis
        // of the next generation.
        for (a, b) in &w.forks {
            for s in [a, b].into_iter().filter(|_| r.one_in(8)) {
                for x in [&mut one, &mut v] {
                    x.ingest_evidence(&s.body, &s.signature, &w.certs).unwrap();
                }
            }
        }
        for s in w.next.iter().filter(|_| r.one_in(4)) {
            let answers =
                [&mut one, &mut v].map(|x| x.ingest_next_genesis(&s.body, &s.signature, &w.certs));
            assert_eq!(answers[0], answers[1], "log {seed}");
        }
        let mut to = (at + 1 + r.below(longest)).min(list.len());
        if at < head_at {
            to = to.min(head_at);
        }
        let call: Vec<&Signed> = list[at..to].iter().collect();
        let evaluations = v.evaluations;
        seen.given_to_a_stopped += usize::from(v.stopped());
        for s in &call {
            let before = applied_by(&one);
            one.ingest(&s.body, &s.signature, &w.certs).unwrap();
            keeps_what_was_applied(&one, &before, &format!("log {seed}"));
        }
        give_batch(&mut v, &w.certs, &parts(&call));
        let spent = v.evaluations - evaluations;
        seen.calls += 1;
        seen.stopped += usize::from(one.stopped());
        seen.open_anchors += usize::from(!one.open_closures.is_empty());
        seen.evaluations += spent;
        seen.most_evaluations = seen.most_evaluations.max(spent);
        let what = format!("log {seed}, limit {limit}, entries {at}..{to}");
        let was_apart = apart;
        let told = [one.take_changes(), v.take_changes()];
        if v.limited > limited {
            limited = v.limited;
            seen.cut_short += 1;
            apart = true;
        }
        assert!(spent <= limit + 1, "{what}: {spent} evaluations");
        if apart && (one.stopped() || !one.open_closures.is_empty()) {
            seen.not_compared += 1;
            // Cut short, a search leaves the view where another order would:
            // it may apply less or more and miss a fork. But where every
            // closure has its anchor, the health is a function of the set.
            if one.open_closures.is_empty() && v.open_closures.is_empty() {
                assert_eq!(v.health(), one.health(), "{what}");
            }
        } else {
            assert_eq!(state(&v), state(&one), "{what}");
            assert_eq!(rest(&v), rest(&one), "{what}");
            // Equal states before the call and after it: equal changes.
            assert!(apart || was_apart || told[0] == told[1], "{what}: {told:?}");
            apart = false;
        }
        tells_its_stop(&one);
        hides_no_manifest(&one, &what);
        goes_on_for_a_reason(&one, &what);
        its_epochs_are_in_the_pinned_line(&one, &what);
        // At rest: what is there already changes nothing more.
        let before = (state(&one), rest(&one));
        one.evaluate();
        assert_eq!((state(&one), rest(&one)), before, "{what}: read again");
        assert_eq!(one.take_changes(), Changes::default(), "{what}: read again");
        at = to;
    }
    let applied = |f: fn(&LogEntry) -> bool| {
        let mut items = one.items.iter().zip(&one.outcomes);
        usize::from(items.any(|(i, o)| *o == EntryOutcome::Applied && f(&i.entry)))
    };
    seen.closures += applied(|e| manifest_section(e).is_some_and(|m| m.closed_chains.len() > 1));
    seen.points += applied(|e| point_section(e).is_some());
    seen.closes += applied(|e| matches!(e.section, Section::GenerationClose));
    seen.second += applied(|e| e.log_generation == 2 && matches!(e.section, Section::Ordinary(_)));
    seen.rotated += applied(|e| e.log_generation == 1 && e.key_epoch > 1);
    if apart {
        // What was missing comes: the anchors too.
        w.certs.0.extend(later.into_iter().map(|(_, c)| c));
        for s in w.all.iter().chain(&w.late) {
            one.ingest(&s.body, &s.signature, &w.certs).unwrap();
            v.ingest(&s.body, &s.signature, &w.certs).unwrap();
        }
        if !one.stopped() && one.open_closures.is_empty() {
            seen.agreed_at_the_end += 1;
            assert_eq!(
                state(&v),
                state(&one),
                "log {seed}, limit {limit}, at the end"
            );
        }
    }
}

#[test]
fn a_batch_leaves_the_view_as_its_entries_one_by_one_do() {
    let number = |name| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    let logs = number("KAMORI_BATCH_LOGS").unwrap_or(LOGS);
    let from = number("KAMORI_BATCH_FROM").unwrap_or(FROM);
    let mut seen = Seen::default();
    for seed in from..from + logs {
        run(seed, BATCH_PROBES_MAX, &mut seen);
    }
    if logs != LOGS {
        println!("{seen:?}");
    }
    if logs < LOGS {
        return;
    }
    // The material reaches what the search is for, and every kind of entry
    // the rules know is applied somewhere.
    assert!(seen.stopped * 5 > seen.calls, "{seen:?}");
    assert!(seen.given_to_a_stopped * 10 > seen.calls, "{seen:?}");
    assert!(seen.open_anchors * 40 > seen.calls, "{seen:?}");
    assert!(seen.not_compared * 100 <= seen.calls, "{seen:?}");
    // About 11 logs of 100 apply a checkpoint: the bound is half of that, or
    // any change of the bytes would ask for another window. A close is in one
    // of 100, too few to ask for in a short run.
    let [closures, points] = [seen.closures, seen.points].map(|n| n as u64);
    assert!(closures * 25 > logs && points * 20 > logs, "{seen:?}");
    assert!(seen.rotated > 0, "{seen:?}");
    assert!(
        logs < 1000 || seen.closes > 0 && seen.second > 0,
        "{seen:?}"
    );
}

#[test]
fn a_search_cut_short_agrees_again_at_the_next_sound_state() {
    let mut seen = Seen::default();
    // About one log of 20 agrees at its end: on past the window to the first.
    for seed in FROM..FROM + 10 * LOGS {
        if seed >= FROM + LOGS / 2 && seen.agreed_at_the_end > 0 {
            break;
        }
        run(seed, seed as usize % 4, &mut seen);
    }
    assert!(seen.not_compared > 0, "{seen:?}");
    assert!(seen.not_compared * 3 < seen.calls * 2, "{seen:?}");
    assert!(seen.agreed_at_the_end > 0, "{seen:?}");
}
