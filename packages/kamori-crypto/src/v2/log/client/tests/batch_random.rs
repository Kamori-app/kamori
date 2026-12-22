//! Random logs, given one by one and in batches with random borders: the view
//! must be the same after every call.

use super::batch::{give_batch, parts, state};
use super::*;

/// How many logs; more with `KAMORI_BATCH_LOGS`.
const LOGS: u64 = 100;

/// A xorshift: the same logs in every run.
struct Random(u64);

impl Random {
    fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 16) % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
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
}

fn writers(profile: Profile) -> Writers {
    let (signers, log, certs, genesis) = match profile {
        Profile::Cloud => {
            let w = world();
            (vec![w.o, w.p, w.m, w.r], w.log, w.certs, w.genesis)
        }
        Profile::OwnStore => {
            let w = own::ow();
            (vec![w.a, w.b, w.c], w.log, w.certs, w.g)
        }
    };
    Writers {
        profile,
        segments: vec![1; signers.len()],
        signers,
        log,
        certs,
        all: vec![genesis.clone()],
        manifest: genesis,
        point: None,
        forks: Vec::new(),
        late: Vec::new(),
    }
}

impl Writers {
    fn chain(&self, who: usize) -> ChainId {
        ChainId {
            device_id: self.signers[who].device_id(),
            chain_segment: self.segments[who],
        }
    }

    fn append(&mut self, who: usize, mut draft: Draft) -> Signed {
        let point = self.point.as_ref().map(|p| p.entry_ref.entry_hash);
        draft.checkpoint_ref = draft.checkpoint_ref.or(point);
        let s = self
            .log
            .append(&self.signers[who], self.segments[who], draft);
        self.all.push(s.clone());
        s
    }

    fn ordinary(&mut self, r: &mut Random) -> Draft {
        // Mostly the last manifest, or one nobody will give.
        let manifest = match r.below(20) {
            0 => [0x77; 32],
            1 | 2 => self.all[0].entry_ref.entry_hash,
            _ => self.manifest.entry_ref.entry_hash,
        };
        let earlier = &self.all[r.below(self.all.len())];
        let parents = match earlier.entry.section {
            Section::Ordinary(_) if r.one_in(3) => vec![OpRef {
                device_id: earlier.entry.chain.device_id,
                op_id: earlier.entry.op_id,
            }],
            _ => vec![],
        };
        let stream = Uuid::from_u128(0x50 + r.below(2) as u128);
        Draft::ordinary(manifest, stream, parents)
    }

    /// The next manifest; one that closes the chain of `who` and opens its
    /// next segment.
    fn close(&mut self, r: &mut Random, by: usize, who: usize) {
        let chain = self.chain(who);
        if r.one_in(3) {
            let draft = self.ordinary(r);
            self.append(who, draft);
            self.late.extend(self.all.pop());
        }
        let head = self.log.head(&chain);
        let fork = self
            .forks
            .iter()
            .find(|(a, _)| a.entry_ref.chain == chain)
            .cloned();
        let closed = match fork {
            Some((a, b)) if !r.one_in(8) => {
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
                let at = match below.len() {
                    0 => head,
                    n if r.one_in(3) => below[r.below(n)].entry_ref,
                    _ => head,
                };
                Closed {
                    chain,
                    position: at.position,
                    entry_hash: at.entry_hash,
                    fork: None,
                }
            }
        };
        let device = self.signers[who].device_id();
        let draft = own::nm(&self.manifest, |m| {
            let slots = m.members.iter_mut().flat_map(|member| &mut member.devices);
            for slot in slots.filter(|s| s.device_id == device) {
                slot.chain_segment += 1;
            }
            m.closed_chains = vec![closed];
        });
        self.manifest = self.append(by, draft);
        self.segments[who] += 1;
    }

    fn checkpoint(&mut self, by: usize) {
        let list: Vec<(EntryRef, &LogEntry)> = self
            .all
            .iter()
            .filter(|s| matches!(s.entry.section, Section::Ordinary(_)))
            .map(|s| (s.entry_ref, &s.entry))
            .collect();
        let state = crate::v2::log::state::compute_state(&list, None)
            .encode()
            .expect("a state");
        let mut frontier: Vec<EntryRef> = (0..self.signers.len())
            .map(|who| self.log.head(&self.chain(who)))
            .collect();
        frontier.sort_by_key(|r| r.chain);
        let (seq, prev) = match &self.point {
            Some(p) => {
                let seq = point_section(&p.entry).expect("a point").checkpoint_seq;
                (seq + 1, p.entry_ref.entry_hash)
            }
            None => (1, crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, 1)),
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
        let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
        self.point = Some(self.append(by, draft));
    }

    fn write(&mut self, r: &mut Random) {
        let who = r.below(self.signers.len());
        let owner = r.below(2);
        let mh = self.manifest.entry_ref.entry_hash;
        match r.below(40) {
            0..=3 => {
                let closes = r.below(self.signers.len());
                self.close(r, owner, closes);
            }
            4 => {
                let draft = own::nm(&self.manifest, |_| {});
                self.manifest = self.append(owner, draft);
            }
            5 | 6 => self.checkpoint(owner),
            7 => {
                let draft = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
                self.append(owner, draft);
            }
            8 if r.one_in(2) => {
                let kind = entry::KIND_GENERATION_CLOSE;
                let draft = Draft::control(kind, mh, Section::GenerationClose);
                self.append(owner, draft);
            }
            9 | 10 => {
                // Two entries at one place.
                let draft = self.ordinary(r);
                let a = self.log.sign(&self.signers[who], self.segments[who], draft);
                let draft = self.ordinary(r);
                let b = self.append(who, draft);
                self.all.push(a.clone());
                self.forks.push((a, b));
            }
            _ => {
                let mut draft = self.ordinary(r);
                if r.one_in(4) {
                    let other = (who + 1) % self.signers.len();
                    let head = self.log.head(&self.chain(other));
                    if head.position > 0 {
                        draft.seen_heads = vec![head];
                    }
                }
                self.append(who, draft);
            }
        }
    }

    /// The entries as they arrive: some missing, some out of place, some
    /// twice or with bad signatures.
    fn arrival(&self, r: &mut Random) -> Vec<Signed> {
        let mut list = self.all.clone();
        for _ in 0..r.below(4) {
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
        list.extend(self.late.iter().filter(|_| r.one_in(2)).cloned());
        list
    }

    fn view(&self, own: Option<usize>, heads: &[EntryRef]) -> SpaceView {
        let account = |s: &Signer| s.certificate.account_identity_hash;
        let g = &self.all[0];
        let mut pins = Pins::created(
            self.profile,
            &g.entry,
            g.entry_ref.entry_hash,
            &account(&self.signers[0]),
        )
        .unwrap();
        pins.chain_heads = heads.to_vec();
        let own = own.map(|who| OwnIdentity {
            device_id: self.signers[who].device_id(),
            account_identity_hash: account(&self.signers[who]),
        });
        SpaceView::new(self.profile, SPACE, 1, [0; 32], None, own, Some(pins)).unwrap()
    }
}

/// `got` of a batch leads where `one` of its entries does: it names every
/// entry and stream that the call left otherwise than it found, and nothing
/// that `one` does not.
fn leads_to_the_same(
    (got, one): (&Changes, &Changes),
    before: &[EntryOutcome],
    orders_before: &[(Uuid, Vec<[u8; 32]>)],
    v: &SpaceView,
) -> bool {
    use EntryOutcome::{Applied, BlockedCausalHistory as Blocked};
    let named = before.iter().enumerate().all(|(i, was)| {
        let (now, r) = (v.outcomes[i], &v.items[i].entry_ref);
        let left = *was == Applied && now != Applied && now != Blocked;
        (now != Blocked || *was == Blocked || got.blocked.contains(r))
            && (!left || got.rolled_back.contains(r))
    });
    let reordered = orders_before.iter().all(|(id, was)| {
        let now = v.orders.iter().find(|(x, _)| x == id).map(|(_, o)| o);
        now.map_or(was.is_empty(), |o| o.starts_with(was)) || got.reordered_streams.contains(id)
    });
    let known = |r: &EntryRef| one.rolled_back.contains(r) || one.blocked.contains(r);
    named
        && reordered
        && got.rolled_back.iter().all(known)
        && got.blocked.iter().all(|r| one.blocked.contains(r))
        && got
            .reordered_streams
            .iter()
            .all(|id| one.reordered_streams.contains(id))
        && got.generation_reopened == one.generation_reopened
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
}

fn run(seed: u64, limit: usize, seen: &mut Seen) {
    let r = &mut Random::new(seed);
    let profile = if r.one_in(5) {
        Profile::OwnStore
    } else {
        Profile::Cloud
    };
    let mut w = writers(profile);
    for _ in 0..6 + r.below(18) {
        w.write(r);
    }
    let list = w.arrival(r);
    let own = (!r.one_in(3)).then(|| r.below(w.signers.len()));
    // An earlier session read up to some entry.
    let heads: Vec<EntryRef> = if r.one_in(4) {
        vec![w.all[r.below(w.all.len())].entry_ref]
    } else {
        vec![]
    };
    let [mut one, mut v] = [w.view(own, &heads), w.view(own, &heads)];
    v.probe_limit = limit;
    let head_at = r.below(list.len() + 1);
    let longest = [3, 8, list.len()][r.below(3)];
    // Some certificates come later than the entries they sign.
    let mut later: Vec<(usize, DeviceCertificate)> = Vec::new();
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
        let mut to = (at + 1 + r.below(longest)).min(list.len());
        if at < head_at {
            to = to.min(head_at);
        }
        let call: Vec<&Signed> = list[at..to].iter().collect();
        let (was, orders) = (v.outcomes.clone(), v.orders.clone());
        let evaluations = v.evaluations;
        seen.given_to_a_stopped += usize::from(v.stopped());
        one.take_changes();
        v.take_changes();
        for s in &call {
            one.ingest(&s.body, &s.signature, &w.certs).unwrap();
        }
        give_batch(&mut v, &w.certs, &parts(&call));
        let spent = v.evaluations - evaluations;
        seen.calls += 1;
        seen.stopped += usize::from(one.stopped());
        seen.open_anchors += usize::from(!one.open_anchors.is_empty());
        seen.evaluations += spent;
        seen.most_evaluations = seen.most_evaluations.max(spent);
        let what = format!("log {seed}, limit {limit}, entries {at}..{to}");
        let was_apart = apart;
        if v.limited > limited {
            limited = v.limited;
            seen.cut_short += 1;
            apart = true;
        }
        if apart && (one.stopped() || !one.open_anchors.is_empty()) {
            seen.not_compared += 1;
            // Cut short, a search leaves the view behind, never ahead.
            assert_eq!(v.health(), one.health(), "{what}");
            let applied = EntryOutcome::Applied;
            for (got, want) in v.outcomes.iter().zip(&one.outcomes) {
                assert!(*got != applied || *want == applied, "{what}");
            }
        } else {
            assert_eq!(state(&v), state(&one), "{what}");
            let changes = (&v.changes, &one.changes);
            assert!(
                apart || was_apart || leads_to_the_same(changes, &was, &orders, &v),
                "{what}: {changes:?}"
            );
            apart = false;
        }
        at = to;
    }
    if apart {
        // What was missing comes: the anchors too.
        w.certs.0.extend(later.into_iter().map(|(_, c)| c));
        for s in w.all.iter().chain(&w.late) {
            one.ingest(&s.body, &s.signature, &w.certs).unwrap();
            v.ingest(&s.body, &s.signature, &w.certs).unwrap();
        }
        if !one.stopped() && one.open_anchors.is_empty() {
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
    let logs = std::env::var("KAMORI_BATCH_LOGS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(LOGS);
    let mut seen = Seen::default();
    for seed in 0..logs {
        run(seed, BATCH_PROBES_MAX, &mut seen);
    }
    // The material reaches what the search is for.
    if logs != LOGS {
        println!("{seen:?}");
    }
    assert!(seen.stopped * 5 > seen.calls, "{seen:?}");
    assert!(seen.given_to_a_stopped * 10 > seen.calls, "{seen:?}");
    assert!(seen.open_anchors * 40 > seen.calls, "{seen:?}");
    assert!(seen.not_compared * 100 <= seen.calls, "{seen:?}");
}

#[test]
fn a_search_cut_short_agrees_again_at_the_next_sound_state() {
    let mut seen = Seen::default();
    for seed in 0..LOGS / 2 {
        run(seed, seed as usize % 4, &mut seen);
    }
    assert!(seen.not_compared > 0, "{seen:?}");
    assert!(seen.not_compared * 2 < seen.calls, "{seen:?}");
    assert!(seen.agreed_at_the_end > 0, "{seen:?}");
}
