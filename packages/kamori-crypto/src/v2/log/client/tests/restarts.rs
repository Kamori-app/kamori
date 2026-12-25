//! Random logs of an honest server, read by devices that start again from
//! their pins at any moment, also from a server that shows them something else
//! for a while: entries it once refused, or a second log that parts from the
//! honest one at some place. Whatever comes, and in whatever order:
//! - an honest server stops no device but at an entry of a newer version, and
//!   lets nothing wait that a new device has applied, and to start again costs
//!   the pins nothing;
//! - nothing that the pinned line of manifests forbids is applied, and before
//!   the pinned manifest is read the device does not write and has no key of
//!   another line;
//! - the pins never go back, move only at a head that finds nothing wrong, and
//!   hold no head of a chain that their last manifest does not name;
//! - after a lie the device found, or was not shown to the end, the honest log
//!   is sound again.

use super::batch::{give_batch, parts};
use super::batch_random::Random;
use super::honest::Honest;
use super::*;

/// How many logs.
const LOGS: u64 = 60;

/// The seeds of `logs` logs, or those that `KAMORI_RESTARTS_LOGS` and
/// `KAMORI_RESTARTS_FROM` name.
fn seeds(logs: u64) -> std::ops::Range<u64> {
    let number = |name| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    let from = number("KAMORI_RESTARTS_FROM").unwrap_or(0);
    from..from + number("KAMORI_RESTARTS_LOGS").unwrap_or(logs)
}

fn hash(s: &Signed) -> [u8; 32] {
    s.entry_ref.entry_hash
}

/// The honest log of `seed`, in generation 1 or 2, whole or up to the step
/// `to`; and how many steps it has.
fn log_to(seed: u64, to: Option<usize>) -> (Honest, usize) {
    let r = &mut Random::new(seed);
    let mut h = Honest::new(format!("log {seed}"));
    if r.one_in(3) {
        for _ in 0..2 + r.below(4) {
            h.step(r);
        }
        // The server may refuse every close.
        if let Some(end) = h.close(r) {
            h = h.next_generation(end);
        }
    }
    let steps = 5 + r.below(12);
    let newer = r.one_in(4).then(|| r.below(steps));
    for at in 0..to.unwrap_or(steps) {
        if newer == Some(at) {
            h.write_newer(r);
        }
        h.step(r);
        if r.one_in(4) {
            let who = r.below(2);
            h.let_go(r, who);
        }
    }
    (h, steps)
}

/// Another log that is the same up to the step `parts_at` of that one.
fn log_beside(seed: u64, parts_at: usize) -> Honest {
    let (mut h, _) = log_to(seed, Some(parts_at));
    h.ops = Some(0x1_0000);
    let r = &mut Random::new(seed + (1 << 40));
    for _ in 0..1 + r.below(6) {
        h.step(r);
    }
    h
}

/// A device that has read `to` entries of the honest log.
fn at_end(a: &Honest, to: usize) -> (SpaceHealth, WriteGate) {
    match a.newer {
        Some(at) if at < to => (SpaceHealth::StoppedUntilUpdate, WriteGate::SpaceStopped),
        _ => (SpaceHealth::Ok, WriteGate::Open),
    }
}

/// What comes up, and what must not.
#[derive(Debug, Default)]
struct Seen {
    second: usize,
    newer: usize,
    calls: usize,
    /// Deceived sessions, those that ended with an error, and those in which
    /// the server gave the lie as its last entry and nothing told it: that
    /// one is pinned.
    deceived: usize,
    found: usize,
    not_found: usize,
    /// Calls after which something that the pinned line forbids is applied.
    shown: usize,
    /// Calls after which, the pinned manifest not read, the device may write or
    /// has the epoch of a manifest beside its line.
    open: usize,
    /// Pins that moved without a head, or at one with something wrong.
    early: usize,
    /// Pins that went back.
    lost: usize,
    /// Pins of a lie that was found, or not shown to the end, from which the
    /// honest log is an error.
    traces: usize,
    /// The first of these five.
    first: Option<String>,
}

impl Seen {
    fn wrong(&mut self, of: fn(&mut Seen) -> &mut usize, what: String) {
        *of(self) += 1;
        self.first.get_or_insert(what);
    }
}

/// What a device may apply that holds a manifest in its pins, read from the
/// entries alone.
struct Line {
    pinned: [u8; 32],
    /// From the pinned manifest down to the genesis.
    line: Vec<[u8; 32]>,
    closures: Vec<Closed>,
    /// Every manifest and the one it stands on.
    manifests: Vec<([u8; 32], [u8; 32])>,
}

impl Line {
    fn new(pins: &Pins, all: &[Signed]) -> Line {
        let sections = |s: &Signed| manifest_section(&s.entry).map(|m| (hash(s), m.clone()));
        let sections: Vec<([u8; 32], ManifestSection)> = all.iter().filter_map(sections).collect();
        let last = pins.manifests.iter().max_by_key(|(seq, _)| *seq);
        let pinned = last.unwrap().1;
        let (mut line, mut closures) = (Vec::new(), Vec::new());
        let mut at = pinned;
        while let Some((_, m)) = sections.iter().find(|(h, _)| *h == at) {
            line.push(at);
            closures.extend(m.closed_chains.iter().cloned());
            at = m.prev_manifest_hash;
        }
        let manifests = sections.iter().map(|(h, m)| (*h, m.prev_manifest_hash));
        Line {
            pinned,
            line,
            closures,
            manifests: manifests.collect(),
        }
    }

    fn forbids(&self, s: &Signed) -> bool {
        if self.line.contains(&hash(s)) {
            return false;
        }
        // A manifest, or one under an entry, that stands beside the line.
        let mut at = s.entry.manifest_hash;
        let mut beside = matches!(s.entry.section, Section::Manifest(_));
        while !self.line.contains(&at) {
            beside = true;
            match self.manifests.iter().find(|(h, _)| *h == at) {
                Some((_, prev)) => at = *prev,
                None => return true,
            }
        }
        let e = &s.entry_ref;
        let cut = |c: &Closed| c.chain == e.chain && c.position < e.position;
        beside && at != self.pinned || self.closures.iter().any(cut)
    }
}

/// The certificates of both logs.
fn certificates(a: &Honest, b: &Honest) -> Certs {
    Certs(
        [&a.w, &b.w]
            .iter()
            .flat_map(|w| w.certs.0.clone())
            .collect(),
    )
}

/// Gives `list` to `v` in calls of up to `longest` entries; `after` each.
fn in_calls(
    r: &mut Random,
    v: &mut SpaceView,
    certs: &Certs,
    list: &[Signed],
    longest: usize,
    mut after: impl FnMut(&mut Random, &mut SpaceView, usize),
) {
    let mut at = 0;
    while at < list.len() {
        let to = (at + 1 + r.below(longest)).min(list.len());
        let call: Vec<&Signed> = list[at..to].iter().collect();
        give_batch(v, certs, &parts(&call));
        after(r, v, to);
        at = to;
    }
}

/// The chains that the last manifest of `pins`, one of `all`, names.
fn named(pins: &Pins, all: &[Signed]) -> impl Fn(&EntryRef) -> bool + use<> {
    let (_, last) = pins.manifests.last().unwrap();
    let last = all.iter().find(|s| hash(s) == *last).unwrap();
    let chains = manifest_section(&last.entry).unwrap().chains();
    move |h| chains.get(&chain_key(&h.chain)).is_some()
}

/// No pin of `before` is gone from `now`, but the heads of the chains that the
/// last manifest does not name any more: those `now` does not hold.
fn keeps(before: &Pins, now: &Pins, all: &[Signed]) -> bool {
    let last = |p: &Pins| p.manifests.iter().map(|(seq, _)| *seq).max();
    let named = named(now, all);
    let head = |h: &EntryRef| {
        let mut heads = now.chain_heads.iter();
        !named(h) || heads.any(|n| n.chain == h.chain && n.position >= h.position)
    };
    now.chain_heads.iter().all(&named)
        && before.chain_heads.iter().all(head)
        && last(before) <= last(now)
        && before.checkpoint.map(|(seq, _)| seq) <= now.checkpoint.map(|(seq, _)| seq)
        && before
            .generation_close
            .is_none_or(|c| now.generation_close == Some(c))
}

/// The honest log to a device with `pins`: sound to its head, up to an entry of
/// a newer version; and as after an update to which that one says nothing new,
/// sound and open.
fn goes_on(r: &mut Random, a: &Honest, pins: &Pins) -> bool {
    let mut fine = true;
    let mut known = a.all.clone();
    if let Some(newer) = a.newer {
        let mut v = a.view(Some(pins.clone()));
        in_calls(r, &mut v, &a.w.certs, &a.all, 6, |_, v, to| {
            fine &= v.health() == at_end(a, to).0;
        });
        v.reached_server_head();
        fine &= (v.health(), v.write_gate()) == at_end(a, a.all.len());
        known.remove(newer);
    }
    let mut v = a.view(Some(pins.clone()));
    in_calls(r, &mut v, &a.w.certs, &known, 6, |_, v, _| {
        fine &= v.health() == SpaceHealth::Ok;
    });
    v.reached_server_head();
    let applied = |s: &Signed| {
        let outcome = v.outcome(&s.entry_ref);
        matches!(
            outcome,
            Some(EntryOutcome::Applied | EntryOutcome::BlockedCausalHistory)
        )
    };
    fine && v.health() == SpaceHealth::Ok
        && v.write_gate() == WriteGate::Open
        && known.iter().all(applied)
}

/// An honest server: a device that starts again after every head, and once in
/// the middle of each read, beside one that never does.
fn honest(r: &mut Random, a: &Honest, what: &str) {
    let mut steady = a.view(None);
    let mut pins = a.trusting.clone();
    let mut at = 0;
    while at < a.all.len() {
        let to = (at + 1 + r.below(5)).min(a.all.len());
        let mut v = a.view(Some(pins.clone()));
        let cut = r.below(to + 1);
        in_calls(r, &mut v, &a.w.certs, &a.all[..cut], 6, |_, v, to| {
            assert_eq!(v.health(), at_end(a, to).0, "{what}");
        });
        assert_eq!(v.pins().as_ref(), Some(&pins), "{what}: cut off");
        let line = pins.manifests.last().unwrap().1;
        let line = a.all.iter().position(|s| hash(s) == line).unwrap();
        let mut v = a.view(v.pins());
        let mut new = a.view(None);
        let mut given = 0;
        in_calls(r, &mut v, &a.w.certs, &a.all[..to], 4, |_, v, to| {
            assert_eq!(v.health(), at_end(a, to).0, "{what}");
            let call: Vec<&Signed> = a.all[given..to].iter().collect();
            give_batch(&mut new, &a.w.certs, &parts(&call));
            given = to;
            // The pinned manifest is read: nothing waits that a new device
            // has applied.
            if line < to {
                assert_eq!(v.outcomes, new.outcomes, "{what}");
                assert_eq!(v.write_gate(), at_end(a, to).1, "{what}");
            }
        });
        v.reached_server_head();
        assert_eq!((v.health(), v.write_gate()), at_end(a, to), "{what}");
        let call: Vec<&Signed> = a.all[at..to].iter().collect();
        give_batch(&mut steady, &a.w.certs, &parts(&call));
        steady.reached_server_head();
        assert_eq!(v.outcomes, steady.outcomes, "{what}");
        assert_eq!(v.pins(), steady.pins(), "{what}");
        let now = v.pins().unwrap();
        assert!(keeps(&pins, &now, &a.all), "{what}");
        assert!(goes_on(r, a, &now), "{what}");
        (pins, at) = (now, to);
    }
}

/// The server lost its last entries: to `known` it had given more. The device
/// says so at its head, forgets nothing and goes on once they are back.
fn behind(r: &mut Random, a: &Honest, known: usize, pins: &Pins, what: &str) {
    let left = 1 + r.below(known);
    let mut v = a.view(Some(pins.clone()));
    in_calls(r, &mut v, &a.w.certs, &a.all[..left], 4, |_, v, to| {
        assert_eq!(v.health(), at_end(a, to).0, "{what}");
    });
    v.reached_server_head();
    // An entry of a newer version is in no pins, and what it holds back is.
    let whole = (left..known).all(|at| a.newer == Some(at));
    assert_eq!(v.health() == at_end(a, left).0, whole, "{what}");
    in_calls(r, &mut v, &a.w.certs, &a.all[left..], 4, |_, _, _| {});
    assert_eq!(v.pins().as_ref(), Some(pins), "{what}");
    v.reached_server_head();
    let end = at_end(a, a.all.len());
    assert_eq!((v.health(), v.write_gate()), end, "{what}");
    assert!(keeps(pins, &v.pins().unwrap(), &a.all), "{what}");
}

/// What the server shows a device that has read `known` entries.
fn shown(r: &mut Random, a: &Honest, b: &Honest, known: usize) -> Vec<Signed> {
    let is_new = |s: &&Signed| !a.all.iter().any(|x| hash(x) == hash(s));
    let second: Vec<Signed> = b.all.iter().filter(is_new).cloned().collect();
    let refused = a.refused.iter().chain(&b.refused).cloned();
    let refused: Vec<Signed> = refused.filter(|_| r.one_in(2)).collect();
    let honest = known + r.below(a.all.len() + 1 - known);
    let mut list = a.all[..honest].to_vec();
    match r.below(4) {
        // The lies somewhere, each log in its order.
        0 => {
            for lies in [&second, &refused] {
                let mut at = 0;
                for s in lies {
                    at += r.below(list.len() + 1 - at);
                    list.insert(at, s.clone());
                    at += 1;
                }
            }
        }
        // The lies first.
        1 => {
            list.splice(1..1, second.iter().chain(&refused).cloned());
        }
        // The second log whole, and then the honest one.
        2 => {
            let rest = list.split_off(1);
            list = b.all.clone();
            let is_new = |s: &Signed| !b.all.iter().any(|x| hash(x) == hash(s));
            list.extend(rest.into_iter().filter(is_new));
        }
        _ => {
            list.extend(second.iter().chain(&refused).cloned());
            for i in (1..list.len()).rev() {
                list.swap(i, r.below(i + 1));
            }
        }
    }
    // Some of it is kept back.
    for _ in 0..[0, 0, 1, 3][r.below(4)].min(list.len()) {
        list.remove(r.below(list.len()));
    }
    list
}

fn deceived(r: &mut Random, a: &Honest, b: &Honest, seen: &mut Seen, what: &str) {
    let known = 1 + r.below(a.all.len());
    let mut v = a.view(None);
    in_calls(r, &mut v, &a.w.certs, &a.all[..known], 6, |_, _, _| {});
    v.reached_server_head();
    let pins = v.pins().unwrap();
    behind(r, a, known, &pins, what);
    if !goes_on(r, a, &pins) {
        panic!("{what}: with no lie");
    }

    let certs = certificates(a, b);
    let every = [&a.all, &b.all, &a.refused, &b.refused];
    let every: Vec<Signed> = every.into_iter().flatten().cloned().collect();
    let line = Line::new(&pins, &every);
    let list = shown(r, a, b, known);
    let (longest, heads) = ([1, 1, 5][r.below(3)], [0, 3, 8][r.below(3)]);
    let mut v = a.view(Some(pins.clone()));
    let (mut kept, mut not_found) = (pins.clone(), false);
    in_calls(r, &mut v, &certs, &list, longest, |r, v, to| {
        seen.calls += 1;
        let mut whole = false;
        if to == list.len() && r.one_in(2) || heads > 0 && r.one_in(heads) {
            v.reached_server_head();
            whole = matches!(
                v.health(),
                SpaceHealth::Ok | SpaceHealth::StoppedUntilUpdate
            );
        }
        let applied = |s: &&Signed| v.outcome(&s.entry_ref) == Some(EntryOutcome::Applied);
        if let Some(s) = list.iter().filter(applied).find(|s| line.forbids(s)) {
            let what = format!("{what}, {to} of {}: {:?}", list.len(), s.entry_ref);
            seen.wrong(|s| &mut s.shown, what);
        }
        let read = list.iter().filter(applied).any(|s| hash(s) == line.pinned);
        let beside = |e: &VerifiedEpoch| !line.line.contains(e.manifest_hash());
        if !read && (v.write_gate() == WriteGate::Open || v.epochs().iter().any(beside)) {
            seen.wrong(|s| &mut s.open, format!("{what}, {to} of {}", list.len()));
        }
        let now = v.pins().unwrap();
        if now == kept {
            return;
        }
        let what = format!("{what}, {to} of {}: {:?}", list.len(), v.health());
        if !keeps(&kept, &now, &every) {
            seen.wrong(|s| &mut s.lost, what.clone());
        }
        if !whole {
            seen.wrong(|s| &mut s.early, what.clone());
        }
        // An entry of a lie that nothing told at a head is pinned, and stays.
        // Its manifest too, which may have closed its own chain.
        let foreign = |h: &[u8; 32]| !a.all.iter().any(|s| hash(s) == *h);
        let heads = now.chain_heads.iter().map(|h| &h.entry_hash);
        let mut pinned = heads.chain(now.manifests.iter().map(|(_, h)| h));
        not_found |= whole && pinned.any(foreign);
        if !not_found && !goes_on(r, a, &now) {
            seen.wrong(|s| &mut s.traces, what);
        }
        kept = now;
    });
    seen.deceived += 1;
    let found = matches!(
        v.health(),
        SpaceHealth::IntegrityError(_) | SpaceHealth::Withheld
    );
    seen.found += usize::from(found);
    seen.not_found += usize::from(not_found);
}

#[test]
fn a_device_that_starts_again_is_neither_stopped_nor_deceived() {
    let mut seen = Seen::default();
    let (seeds, logs) = (seeds(LOGS), seeds(LOGS).count() as u64);
    for seed in seeds {
        let r = &mut Random::new(seed ^ 0x5EED);
        let what = format!("log {seed}");
        let (a, steps) = log_to(seed, None);
        seen.second += usize::from(a.view(None).log_generation == 2);
        seen.newer += usize::from(a.newer.is_some());
        honest(r, &a, &what);
        for _ in 0..4 {
            let b = log_beside(seed, r.below(steps));
            deceived(r, &a, &b, &mut seen, &what);
        }
    }
    if logs != LOGS {
        println!("{seen:?}");
    }
    let wrong = [seen.shown, seen.open, seen.early, seen.lost, seen.traces];
    assert_eq!(wrong, [0; 5], "{seen:?}");
    if logs >= LOGS {
        let some = [seen.second, seen.newer, seen.not_found];
        assert!(!some.contains(&0), "{seen:?}");
        assert!(seen.found * 3 > seen.deceived, "{seen:?}");
    }
}

/// What a device goes by. A refused entry is one, whatever the reason.
fn goes_by(v: &SpaceView, list: &[Signed]) -> impl PartialEq + std::fmt::Debug + use<> {
    let refused = |o: &EntryOutcome| matches!(o, EntryOutcome::Rejected(_));
    let outcomes = list.iter().map(|s| v.outcome(&s.entry_ref));
    let outcomes = outcomes.map(|o| o.filter(|o| !refused(o)));
    (
        (v.health(), v.write_gate(), v.pins()),
        outcomes.collect::<Vec<_>>(),
        (v.epochs(), v.current_manifest().map(|(hash, _)| hash)),
    )
}

/// The server lost entries that a device had read, and then an owner, or the
/// device that wrote them, closed their chains below them. The server gains
/// nothing by hiding them from a device that starts again: it goes on as with
/// them, or stops as with them.
#[test]
fn hiding_what_a_closure_cuts_changes_nothing() {
    let (mut sound, logs) = (0, seeds(LOGS / 3).count());
    for seed in seeds(LOGS / 3) {
        let r = &mut Random::new(seed ^ 0xC105E);
        let (a, steps) = log_to(seed, None);
        for _ in 0..12 {
            let (mut b, _) = log_to(seed, Some(r.below(steps)));
            let common = b.all.len();
            let known = (common + 1 + r.below(4)).min(a.all.len());
            let lost = a.all.get(common..known).unwrap_or_default();
            b.ops = Some(0x1_0000);
            for s in lost {
                let author = |w: &usize| b.signer(*w).device_id() == s.entry_ref.chain.device_id;
                let whom = (0..4).find(author).unwrap();
                let owner = usize::from(whom == 0);
                let who = if r.one_in(4) { whom } else { owner };
                if let Some(end) = b.head(whom) {
                    b.next(who, |m| closes(m, end));
                }
            }
            for _ in 0..r.below(4) {
                b.step(r);
            }
            // Some of them the server gives all the same.
            let (shown, hidden): (Vec<Signed>, Vec<Signed>) =
                lost.iter().cloned().partition(|_| r.one_in(4));
            let sections = b
                .manifests
                .iter()
                .filter_map(|m| manifest_section(&m.entry));
            let closed: Vec<&Closed> = sections.flat_map(|m| &m.closed_chains).collect();
            // An entry of a newer version is in no pins: nobody would miss it.
            let cut = |s: &Signed| {
                let (r, mut closed) = (s.entry_ref, closed.iter());
                closed.any(|c| c.chain == r.chain && c.position < r.position)
                    && !s.entry.is_unknown_control()
            };
            if hidden.is_empty() || !hidden.iter().all(cut) {
                continue;
            }
            let certs = certificates(&a, &b);
            let read = |r: &mut Random, pins, list: &[Signed]| {
                let mut v = a.view(pins);
                in_calls(r, &mut v, &certs, list, 4, |_, _, _| {});
                v.reached_server_head();
                v
            };
            let pins = read(r, None, &a.all[..known]).pins();
            let list = [&b.all[..], &shown[..]].concat();
            let mut all = list.clone();
            for s in hidden {
                all.insert(r.below(all.len() + 1), s);
            }
            let views = [&list, &all].map(|given| read(r, pins.clone(), given));
            let is_sound = |v: &SpaceView| v.pins() != pins;
            if views.iter().any(is_sound) {
                let [without, with] = views.map(|v| goes_by(&v, &list));
                assert_eq!(without, with, "log {seed}");
                sound += 1;
            }
        }
    }
    // One for a log, more or less.
    assert!(logs < 20 || sound * 2 > logs, "{sound}");
}

/// `pins` with the heads of the chains let go too, as `v`, which holds them,
/// has read them: what the pins would keep if they let go of none.
fn with_all_heads(pins: &Pins, v: &SpaceView) -> Pins {
    let mut heads = pins.chain_heads.clone();
    for (item, _) in v.items.iter().zip(&v.admitted).filter(|(_, a)| **a) {
        let at = item.entry_ref;
        if pins.chain_heads.iter().any(|h| h.chain == at.chain) {
            continue;
        }
        match heads.iter_mut().find(|h| h.chain == at.chain) {
            Some(head) if head.position < at.position => *head = at,
            Some(_) => {}
            None => heads.push(at),
        }
    }
    heads.sort_by_key(|h| h.chain);
    Pins {
        chain_heads: heads,
        ..pins.clone()
    }
}

/// Another entry of the same device at the place of `s`.
fn beside(a: &Honest, s: &Signed, op: u128) -> Signed {
    let mut log = a.w.log.clone();
    log.advance(&EntryRef {
        position: s.entry.position - 1,
        entry_hash: s.entry.prev_entry_hash,
        ..s.entry_ref
    });
    let mut draft = Draft::ordinary(s.entry.manifest_hash, STREAM, vec![]);
    draft.op_id = Some(Uuid::from_u128(op));
    draft.checkpoint_ref = s.entry.checkpoint_ref;
    let device = s.entry.chain.device_id;
    let who = (0..4).find(|w| a.signer(*w).device_id() == device).unwrap();
    let draft = draft.in_epoch(s.entry.key_epoch);
    log.append(a.signer(who), s.entry.chain.chain_segment, draft)
}

/// The heads of the chains let go would tell a device nothing more: whatever
/// the server hides of such a chain or puts at its places, a device without
/// those heads stops where one with them does, and goes on where that one
/// does, to the same pins. With any of it hidden or replaced neither goes on,
/// and neither applies what was put there.
#[test]
fn the_heads_of_chains_let_go_would_tell_nothing_more() {
    const OTHERS: u128 = 0x3_0000;
    // Sessions; those with a lie about such a chain; those that end sound; the
    // ones with a lie that end with another health than with those heads.
    let mut seen = [0; 4];
    let logs = seeds(LOGS / 2).count() as u64;
    for seed in seeds(LOGS / 2) {
        let r = &mut Random::new(seed ^ 0x1E760);
        let (a, steps) = log_to(seed, None);
        for _ in 0..8 {
            let known = 1 + r.below(a.all.len());
            let mut v = a.view(None);
            in_calls(r, &mut v, &a.w.certs, &a.all[..known], 6, |_, _, _| {});
            v.reached_server_head();
            let pins = v.pins().unwrap();
            let more = with_all_heads(&pins, &v);
            let named = named(&pins, &a.all);
            let admitted = |s: &&Signed| v.by_body.get(&hash(s)).is_some_and(|i| v.admitted[i]);
            let read = a.all[..known].iter().filter(admitted);
            let gone: Vec<Signed> = read.filter(|s| !named(&s.entry_ref)).cloned().collect();
            if gone.is_empty() {
                assert_eq!(pins, more);
                continue;
            }
            let b = log_beside(seed, r.below(steps));
            let mut list = match r.one_in(4) {
                true => shown(r, &a, &b, known),
                false => a.all[..known + r.below(a.all.len() + 1 - known)].to_vec(),
            };
            for op in 0..r.below(3) as u128 {
                let s = &gone[r.below(gone.len())];
                let other = beside(&a, s, OTHERS + op);
                match list.iter().position(|x| hash(x) == hash(s)) {
                    Some(at) if r.one_in(2) => list[at] = other,
                    _ => list.insert(1 + r.below(list.len()), other),
                }
            }
            for _ in 0..r.below(3) {
                let s = &gone[r.below(gone.len())];
                list.retain(|x| hash(x) != hash(s));
            }
            if r.one_in(3) {
                for i in (1..list.len()).rev() {
                    list.swap(i, r.below(i + 1));
                }
            }
            let other = |s: &&Signed| {
                let op = s.entry.op_id.as_u128();
                (OTHERS..OTHERS + 2).contains(&op)
            };
            let here = |s: &Signed| list.iter().any(|x| hash(x) == hash(s));
            let lie = list.iter().any(|s| other(&s)) || !gone.iter().all(here);
            seen[0] += 1;
            seen[1] += usize::from(lie);

            let certs = certificates(&a, &b);
            let mut with = a.view(Some(more.clone()));
            let mut without = a.view(Some(pins.clone()));
            let mut at = 0;
            in_calls(r, &mut without, &certs, &list, 4, |r, v, to| {
                let call: Vec<&Signed> = list[at..to].iter().collect();
                give_batch(&mut with, &certs, &parts(&call));
                at = to;
                let ends = to == list.len();
                if ends || r.one_in(8) {
                    v.reached_server_head();
                    with.reached_server_head();
                }
                let what = format!("log {seed}, {to} of {}", list.len());
                let open = |v: &SpaceView| v.write_gate() == WriteGate::Open;
                assert_eq!(open(v), open(&with), "{what}");
                let applied = |s: &Signed| v.outcome(&s.entry_ref) == Some(EntryOutcome::Applied);
                assert!(!list.iter().filter(other).any(applied), "{what}");
                if v.pins().as_ref() != Some(&pins) {
                    assert_eq!(v.pins(), with.pins(), "{what}");
                    assert_eq!(goes_by(v, &list), goes_by(&with, &list), "{what}");
                } else {
                    // A whole read that brought nothing new lets those go.
                    let kept = with.pins();
                    assert!([&more, &pins].contains(&&kept.unwrap()), "{what}");
                }
                if ends {
                    assert!(!(lie && open(v)), "{what}");
                    seen[2] += usize::from(open(v));
                    seen[3] += usize::from(lie && v.health() != with.health());
                }
            });
        }
    }
    if logs != LOGS / 2 {
        println!("{seen:?}");
    }
    assert!(logs < 20 || !seen.contains(&0), "{seen:?}");
}
