//! The cloud's write gate while the server keeps something back: a manifest
//! the device knows of and the rules do not accept stops all its writes, and
//! any other stop leaves it the manifest that adds no rights (2a «Запись при
//! остановке»).

use super::batch::{give_batch, parts};
use super::*;

const OPEN: WriteGate = WriteGate::Open;
const PENDING: WriteGate = WriteGate::ManifestPending;
const STOPPED: WriteGate = WriteGate::SpaceStopped;
const APPLIED: Option<EntryOutcome> = Some(EntryOutcome::Applied);
const WAITING: Option<EntryOutcome> = Some(EntryOutcome::Waiting);

/// `o` writes o1, the checkpoint C over it, and A; `p` takes `o` out with the
/// manifest X over C, closing `o`'s chain at A.
pub(super) struct Case {
    pub(super) w: World,
    pub(super) o1: Signed,
    pub(super) c: Signed,
    pub(super) a: Signed,
    pub(super) x: Signed,
}

fn closing(at: &Signed) -> Closed {
    Closed {
        chain: at.entry_ref.chain,
        position: at.entry_ref.position,
        entry_hash: at.entry_ref.entry_hash,
        fork: None,
    }
}

pub(super) fn case() -> Case {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let o1 = w.log.append(&w.o, 1, opd(mh, 0xE01, vec![]));
    let section = point_over(&w, 1, None, &[&o1]);
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let c = w.log.append(&w.o, 1, draft);
    let mut draft = opd(mh, 0xE02, vec![]);
    draft.checkpoint_ref = Some(c.entry_ref.entry_hash);
    let a = w.log.append(&w.o, 1, draft);
    let mut draft = next_manifest(&w, &g, |n| {
        n.members.remove(0);
        n.closed_chains = vec![closing(&a)];
    });
    draft.checkpoint_ref = Some(c.entry_ref.entry_hash);
    let x = w.log.append(&w.p, 1, draft);
    Case { w, o1, c, a, x }
}

/// Every order of `list`.
pub(super) fn orders<'s>(list: &[&'s Signed]) -> Vec<Vec<&'s Signed>> {
    if list.is_empty() {
        return vec![vec![]];
    }
    let mut all = Vec::new();
    for at in 0..list.len() {
        let mut rest = list.to_vec();
        let first = rest.remove(at);
        for mut order in orders(&rest) {
            order.insert(0, first);
            all.push(order);
        }
    }
    all
}

/// The view after `list`, one by one; at the server's head from before the
/// entry `head` on.
fn read(w: &World, head: Option<usize>, list: &[&Signed]) -> SpaceView {
    let mut v = view(w);
    for (n, s) in list.iter().enumerate() {
        if head == Some(n) {
            v.reached_server_head();
        }
        give(&mut v, w, s);
    }
    v
}

/// The view after the genesis and `list`; `head`: at the head before `list`.
fn after(k: &Case, head: bool, list: &[&Signed]) -> SpaceView {
    let mut all = vec![&k.w.genesis];
    all.extend(list);
    read(&k.w, head.then_some(1), &all)
}

/// The manifest after `prev` without the member `out`, whose chain it closes
/// at its last entry.
pub(super) fn without(w: &World, prev: &Signed, out: &Signer) -> Draft {
    let head = w.log.head(&chain_of(out));
    let account = out.certificate.account_identity_hash;
    next_manifest(w, prev, |m| {
        m.members.retain(|x| x.account_identity_hash != account);
        m.closed_chains.push(Closed {
            chain: head.chain,
            position: head.position,
            entry_hash: head.entry_hash,
            fork: None,
        });
        m.closed_chains.sort_by_key(|c| c.chain);
    })
}

/// Two entries of a signer at the first place of its chain.
pub(super) fn forked(w: &World, who: fn(&World) -> &Signer, op: u128) -> [Signed; 2] {
    let mut log = w.log.clone();
    let mh = w.genesis.entry_ref.entry_hash;
    [op, op + 1].map(|op| log.sign(who(w), 1, opd(mh, op, vec![])))
}

/// The manifest after `prev` that closes the fork `f` of the member at `at`.
pub(super) fn mending(w: &World, prev: &Signed, at: usize, f: &[Signed; 2]) -> Draft {
    let chain = f[0].entry_ref.chain;
    let start = entry::chain_genesis(&SPACE, 1, &chain);
    let closed = fork_closed(chain, 0, start, &f[0], &f[1]);
    next_manifest(w, prev, |m| {
        m.members[at].devices[0].chain_segment = m.manifest_seq;
        m.closed_chains.push(closed);
        m.closed_chains.sort_by_key(|c| c.chain);
    })
}

/// `m` names an entry of `r` that is not given: withheld at the head.
pub(super) fn withheld(w: &mut World) -> [Signed; 2] {
    let mh = w.genesis.entry_ref.entry_hash;
    let lost = w.log.append(&w.p, 1, opd(mh, 0xE13, vec![]));
    let mut draft = opd(mh, 0xE14, vec![]);
    draft.seen_heads = vec![lost.entry_ref];
    [w.log.append(&w.m, 1, draft), lost]
}

#[test]
fn a_revocation_the_rules_do_not_accept_yet_stops_every_write() {
    let k = case();
    // Kept back: the anchor, with X before its checkpoint; the checkpoint;
    // an entry under the checkpoint.
    let ways: [(&[&Signed], &Signed); 5] = [
        (&[&k.x, &k.o1, &k.c], &k.a),
        (&[&k.o1, &k.a, &k.x], &k.c),
        (&[&k.x, &k.a, &k.o1], &k.c),
        (&[&k.c, &k.a, &k.x], &k.o1),
        (&[&k.x, &k.c, &k.a], &k.o1),
    ];
    for (n, (given, kept)) in ways.into_iter().enumerate() {
        for head in [false, true] {
            let mut v = after(&k, head, given);
            let what = format!("way {n}, head first {head}");
            assert_eq!(v.outcome(&k.x.entry_ref), WAITING, "{what}");
            assert_eq!(v.write_gate(), PENDING, "{what}");
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Withheld, "{what}");
            assert_eq!(v.write_gate(), PENDING, "{what}");
            give(&mut v, &k.w, kept);
            assert_eq!(v.outcome(&k.x.entry_ref), APPLIED, "{what}");
            assert_eq!(v.health(), SpaceHealth::Ok, "{what}");
            assert_eq!(v.write_gate(), OPEN, "{what}");
        }
    }
}

/// The rules accept X, and only its anchor is missing: the space stops, and
/// X is no manifest that waits, applied or held back by the stop.
#[test]
fn a_revocation_the_rules_accept_without_its_anchor_only_stops_the_space() {
    let k = case();
    let mut v = after(&k, false, &[&k.o1, &k.c, &k.x]);
    assert_eq!(v.outcome(&k.x.entry_ref), APPLIED);
    assert_eq!(v.write_gate(), OPEN);
    v.reached_server_head();
    assert_eq!(v.write_gate(), STOPPED);
    give(&mut v, &k.w, &k.a);
    assert_eq!(v.write_gate(), OPEN);
    let mut v = after(&k, true, &[&k.o1, &k.c, &k.x]);
    assert_eq!(v.outcome(&k.x.entry_ref), WAITING);
    assert_eq!(v.write_gate(), STOPPED);
    give(&mut v, &k.w, &k.a);
    assert_eq!(v.outcome(&k.x.entry_ref), APPLIED);
    assert_eq!(v.write_gate(), OPEN);
}

#[test]
fn an_entry_under_a_manifest_not_given_or_waiting_stops_every_write() {
    let mut k = case();
    let mut draft = opd(k.x.entry_ref.entry_hash, 0xE03, vec![]);
    draft.checkpoint_ref = Some(k.c.entry_ref.entry_hash);
    let under = k.w.log.append(&k.w.m, 1, draft);
    let next = without(&k.w, &k.x, &k.w.r);
    let over = k.w.log.append(&k.w.p, 1, next);
    let far = opd(over.entry_ref.entry_hash, 0xE04, vec![]);
    let far = k.w.log.sign(&k.w.m, 1, far);
    let g = &k.w.genesis;
    // X is not given; X waits for C; X is not given and the entry names the
    // manifest that waits for it; before the genesis or after it.
    let ways: [&[&Signed]; 6] = [
        &[g, &k.o1, &k.c, &k.a, &under],
        &[&under, &k.a, &k.c, &k.o1, g],
        &[g, &k.o1, &k.a, &k.x, &under],
        &[&under, &k.x, g, &k.a, &k.o1],
        &[g, &far, &over, &k.o1],
        &[&far, &k.o1, &over, g],
    ];
    for (n, way) in ways.into_iter().enumerate() {
        for head in [None, Some(1)] {
            let mut v = read(&k.w, head, way);
            assert_eq!(v.write_gate(), PENDING, "way {n}, head {head:?}");
            v.reached_server_head();
            assert_eq!(v.write_gate(), PENDING, "way {n}, head {head:?}");
        }
    }
    let mut v = read(&k.w, None, ways[0]);
    assert_eq!(v.health(), SpaceHealth::Ok);
    give(&mut v, &k.w, &k.x);
    assert_eq!(v.outcome(&under.entry_ref), APPLIED);
    assert_eq!(v.write_gate(), OPEN);
}

/// Only a head that another device saw tells of the revocation: what is kept
/// back may be any entry, so the writes stop once the space is withheld.
#[test]
fn a_seen_head_that_is_not_given_stops_the_space() {
    let mut k = case();
    let mut draft = opd(k.w.genesis.entry_ref.entry_hash, 0xE04, vec![]);
    draft.seen_heads = vec![k.x.entry_ref];
    let seen = k.w.log.append(&k.w.m, 1, draft);
    let mut v = after(&k, false, &[&k.o1, &k.c, &k.a, &seen]);
    assert_eq!(v.write_gate(), OPEN);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Withheld);
    assert_eq!(v.write_gate(), STOPPED);
    give(&mut v, &k.w, &k.x);
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.write_gate(), OPEN);
}

/// The server was restored without X, or keeps it back: a device that has X
/// pinned writes nothing, before the head and after it, whatever other
/// manifest takes X's number.
#[test]
fn a_pinned_manifest_the_server_does_not_give_stops_every_write() {
    let mut k = case();
    let mut v = after(&k, false, &[&k.o1, &k.c, &k.a, &k.x]);
    v.reached_server_head();
    assert_eq!(v.write_gate(), OPEN);
    let pins = v.pins();
    let g = k.w.genesis.clone();
    let mut other = without(&k.w, &g, &k.w.r);
    other.checkpoint_ref = Some(k.c.entry_ref.entry_hash);
    let other = k.w.log.sign(&k.w.o, 1, other);
    for beside in [None, Some(&other)] {
        for head in [false, true] {
            let mut v = sv(&k.w, Profile::Cloud, None, pins.clone());
            assert_eq!(v.write_gate(), PENDING);
            if head {
                v.reached_server_head();
            }
            for s in [&g, &k.o1, &k.c, &k.a].into_iter().chain(beside) {
                give(&mut v, &k.w, s);
                assert_eq!(v.write_gate(), PENDING, "{head} {beside:?}");
            }
            v.reached_server_head();
            let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
            assert_eq!(v.health(), regressed);
            assert_eq!(v.write_gate(), PENDING);
            give(&mut v, &k.w, &k.x);
            // Beside another manifest of its number X is a fork; alone it is
            // the log again.
            if beside.is_some() {
                assert_ne!(v.health(), SpaceHealth::Ok);
                assert_eq!(v.write_gate(), PENDING);
            } else {
                assert_eq!(v.outcome(&k.x.entry_ref), APPLIED);
                assert_eq!(v.health(), SpaceHealth::Ok);
                assert_eq!(v.write_gate(), OPEN);
            }
        }
    }
}

/// A checkpoint is not a manifest: without a pinned one the space is stopped,
/// and a device may still be taken out.
#[test]
fn a_pinned_checkpoint_the_server_does_not_give_only_stops_the_space() {
    let k = case();
    let mut v = after(&k, false, &[&k.o1, &k.c]);
    v.reached_server_head();
    let mut again = sv(&k.w, Profile::Cloud, None, v.pins());
    give(&mut again, &k.w, &k.w.genesis);
    give(&mut again, &k.w, &k.o1);
    assert_eq!(again.write_gate(), OPEN);
    again.reached_server_head();
    let regressed = SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed);
    assert_eq!(again.health(), regressed);
    assert_eq!(again.write_gate(), STOPPED);
}

#[test]
fn a_manifest_closes_a_fork_and_opens_the_gate() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xE11);
    let close = mending(&w, &g, 1, &f);
    let close = w.log.append(&w.o, 1, close);
    let mut v = read(&w, None, &[&g, &f[0], &f[1]]);
    assert_eq!(v.write_gate(), STOPPED);
    give(&mut v, &w, &close);
    assert_eq!(v.outcome(&close.entry_ref), APPLIED);
    assert_eq!(v.write_gate(), OPEN);
}

/// One closure of two does not end the stop, and does not keep the device
/// from the second: the rules accept the first.
#[test]
fn one_closed_fork_of_two_leaves_the_second_to_close() {
    let mut w = world();
    let g = w.genesis.clone();
    let (f, h) = (forked(&w, |w| &w.m, 0xE21), forked(&w, |w| &w.p, 0xE31));
    let one = mending(&w, &g, 1, &f);
    let one = w.log.append(&w.o, 1, one);
    let two = mending(&w, &one, 3, &h);
    let two = w.log.append(&w.o, 1, two);
    for head in [None, Some(0)] {
        let mut v = read(&w, head, &[&g, &f[0], &f[1], &h[0], &h[1]]);
        assert_eq!(v.write_gate(), STOPPED);
        give(&mut v, &w, &one);
        assert_eq!(v.outcome(&one.entry_ref), WAITING);
        assert_eq!(v.write_gate(), STOPPED);
        give(&mut v, &w, &two);
        assert_eq!(v.outcome(&one.entry_ref), APPLIED);
        assert_eq!(v.outcome(&two.entry_ref), APPLIED);
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.write_gate(), OPEN);
    }
}

/// Withheld, after an integrity error or an unknown control kind: the first
/// revocation is accepted by the rules and held back by the stop alone, so
/// the second goes on top of it.
#[test]
fn a_revocation_in_a_stopped_space_leaves_the_next_one_possible() {
    let kind = Draft::control(0x87, [0; 32], Section::UnknownControl(vec![]));
    for stop in 0..3 {
        let mut w = world();
        let g = w.genesis.clone();
        let mut given = vec![g.clone()];
        match stop {
            0 => given.push(withheld(&mut w)[0].clone()),
            1 => given.extend(forked(&w, |w| &w.p, 0xE41)),
            _ => {
                let mut kind = kind.clone();
                kind.manifest_hash = g.entry_ref.entry_hash;
                given.push(w.log.append(&w.p, 1, kind));
            }
        }
        let one = without(&w, &g, &w.m);
        let one = w.log.append(&w.o, 1, one);
        let two = without(&w, &one, &w.r);
        let two = w.log.append(&w.o, 1, two);
        let mut v = view(&w);
        v.reached_server_head();
        for s in given.iter().chain([&one, &two]) {
            give(&mut v, &w, s);
        }
        for (s, n) in [(&one, 1), (&two, 2)] {
            assert_eq!(v.outcome(&s.entry_ref), WAITING, "stop {stop}, {n}");
        }
        assert_eq!(v.write_gate(), STOPPED, "stop {stop}");
    }
    let mut w = world();
    let [seen, lost] = withheld(&mut w);
    let one = without(&w, &w.genesis, &w.m);
    let one = w.log.append(&w.o, 1, one);
    let mut v = read(&w, Some(0), &[&w.genesis, &seen, &one]);
    assert_eq!(v.write_gate(), STOPPED);
    give(&mut v, &w, &lost);
    assert_eq!(v.outcome(&one.entry_ref), APPLIED);
    assert_eq!(v.write_gate(), OPEN);
}

/// A manifest the rules refuse waits for nothing: the space is stopped, and
/// neither what stands under it nor a manifest on top of it changes that,
/// whatever came first and whatever the stop shows.
#[test]
fn a_refused_manifest_is_no_manifest_that_waits() {
    let mut w = world();
    let g = w.genesis.clone();
    // An editor takes the reader out: not its right.
    let z = without(&w, &g, &w.r);
    let z = w.log.append(&w.m, 1, z);
    let under = opd(z.entry_ref.entry_hash, 0xE51, vec![]);
    let under = w.log.append(&w.p, 1, under);
    let over = next_manifest(&w, &z, |_| {});
    let over = w.log.append(&w.o, 1, over);
    let list = [&g, &z, &under, &over];
    for (n, order) in [
        [0, 1, 2, 3],
        [3, 2, 1, 0],
        [0, 2, 3, 1],
        [1, 0, 3, 2],
        [2, 0, 1, 3],
    ]
    .into_iter()
    .enumerate()
    {
        for head in [None, Some(0)] {
            let mut v = read(&w, head, &order.map(|k| list[k]));
            assert_eq!(v.write_gate(), STOPPED, "order {n}, head {head:?}");
            v.reached_server_head();
            assert_eq!(v.write_gate(), STOPPED, "order {n}, head {head:?}");
        }
    }
}

/// The server had to refuse a manifest that the rules refuse for its place in
/// the log as well: for its operation, and for what its chain holds before
/// it. The gate must not stay open beside such a manifest.
#[test]
fn a_manifest_refused_for_its_place_stops_the_space() {
    for way in 0..2 {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let first = match way {
            0 => w.log.append(&w.p, 1, opd(mh, 0xE61, vec![])),
            // A reader's edit: its chain is refused from here on.
            _ => w.log.append(&w.r, 1, opd(mh, 0xE62, vec![])),
        };
        let z = match way {
            0 => {
                let mut z = without(&w, &g, &w.m);
                z.op_id = Some(Uuid::from_u128(0xE61));
                w.log.append(&w.p, 1, z)
            }
            _ => {
                let z = without(&w, &g, &w.r);
                w.log.append(&w.r, 1, z)
            }
        };
        for order in [[&g, &first, &z], [&z, &first, &g]] {
            let v = read(&w, None, &order);
            assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
            assert_eq!(v.write_gate(), STOPPED, "{way}");
        }
    }
}

/// A manifest past the closure of its signer's chain is only dropped, of this
/// version or a newer one, in any order; one of a newer writer that the rules
/// refuse for another reason stops nothing either (2b M-4).
#[test]
fn a_cut_manifest_leaves_the_gate_open() {
    for (newer, cut) in [(false, true), (true, true), (true, false)] {
        for goes_on in [false, true] {
            let mut w = world();
            let g = w.genesis.clone();
            // `p` is out, or goes on in its next segment.
            let x = if goes_on {
                next_manifest(&w, &g, |m| closes(m, start_of(&w.p)))
            } else {
                without(&w, &g, &w.p)
            };
            let x = w.log.append(&w.o, 1, x);
            // By `p` in its closed segment; or of an epoch X has not.
            let mut z = without(&w, &x, &w.r);
            if !cut {
                z.key_epoch = 7;
            }
            if newer {
                z.ext.set(0x8007, vec![1]);
            }
            let z = w.log.append(if cut { &w.p } else { &w.m }, 1, z);
            for order in [[&g, &x, &z], [&z, &x, &g], [&g, &z, &x]] {
                let what = format!("newer {newer}, cut {cut}, goes on {goes_on}");
                let mut v = read(&w, None, &order);
                let outcome = v.outcome(&z.entry_ref);
                assert!(matches!(outcome, Some(EntryOutcome::Rejected(_))), "{what}");
                assert_eq!(v.write_gate(), OPEN, "{what}");
                v.reached_server_head();
                assert_eq!(v.health(), SpaceHealth::Ok, "{what}");
                assert_eq!(v.write_gate(), OPEN, "{what}");
            }
        }
    }
}

/// Another owner's manifest on top of a cut one: whoever signed it was served
/// another log, so the device writes nothing until the head tells more.
#[test]
fn a_manifest_on_top_of_a_cut_one_stops_every_write() {
    let mut w = world();
    let g = w.genesis.clone();
    let x = next_manifest(&w, &g, |m| closes(m, start_of(&w.m)));
    let x = w.log.append(&w.o, 1, x);
    let z = without(&w, &x, &w.r);
    let z = w.log.append(&w.m, 1, z);
    let over = next_manifest(&w, &z, |_| {});
    let over = w.log.append(&w.p, 1, over);
    for order in [[&g, &x, &z, &over], [&over, &z, &x, &g]] {
        let mut v = read(&w, None, &order);
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.write_gate(), PENDING);
        v.reached_server_head();
        assert_eq!(v.write_gate(), PENDING);
    }
}

/// Nor is one hidden by a newer writer's under it that breaks a rule by
/// itself: its op id is taken, it is of another epoch, or in a segment nobody
/// opened. That one alone stops nothing (2b M-4).
#[test]
fn a_manifest_on_top_of_a_refused_newer_one_stops_every_write() {
    for way in 0..3 {
        let mut w = world();
        let g = w.genesis.clone();
        let edit = opd(g.entry_ref.entry_hash, 0xE71, vec![]);
        let edit = w.log.append(&w.m, 1, edit);
        let mut newer = next_manifest(&w, &g, |_| {});
        newer.ext.set(0x8007, vec![1]);
        match way {
            0 => newer.op_id = Some(edit.entry.op_id),
            1 => newer.key_epoch = 7,
            _ => {}
        }
        let segment = if way == 2 { 2 } else { 1 };
        let newer = w.log.append(&w.m, segment, newer);
        let revocation = without(&w, &newer, &w.o);
        let revocation = w.log.append(&w.p, 1, revocation);
        for order in orders(&[&g, &edit, &newer]) {
            let mut v = read(&w, None, &order);
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok, "way {way}");
            assert_eq!(v.write_gate(), OPEN, "way {way}");
        }
        for order in orders(&[&g, &edit, &newer, &revocation]) {
            let mut v = read(&w, None, &order);
            assert_eq!(v.write_gate(), PENDING, "way {way}");
            let causes = v.stop().expect("a stop").causes;
            assert_eq!(causes, [StopCause::AccessChangePending], "way {way}");
            v.reached_server_head();
            assert_eq!(v.write_gate(), PENDING, "way {way}");
        }
    }
}

/// A device that is out does not stop the space so either: what it signs in
/// its closed chain on top of its own refused manifest is cut with it.
#[test]
fn a_revoked_device_stops_nothing_on_top_of_its_own_newer_manifest() {
    for segment in [1, 2] {
        let mut w = world();
        let g = w.genesis.clone();
        let out = without(&w, &g, &w.p);
        let out = w.log.append(&w.o, 1, out);
        let mut newer = next_manifest(&w, &out, |_| {});
        newer.ext.set(0x8007, vec![1]);
        let newer = w.log.append(&w.p, segment, newer);
        let over = without(&w, &newer, &w.r);
        let over = w.log.append(&w.p, 1, over);
        for order in orders(&[&g, &out, &newer, &over]) {
            let mut v = read(&w, None, &order);
            assert_eq!(v.write_gate(), OPEN, "segment {segment}");
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok, "segment {segment}");
            assert_eq!(v.write_gate(), OPEN, "segment {segment}");
        }
    }
}

/// Another start of the generation is an integrity error, a newer writer's
/// too, and what stands on it is no manifest of this space.
#[test]
fn manifests_of_another_start_only_stop_the_space() {
    for newer in [false, true] {
        let w = world();
        let mut other = world();
        let mut start = manifest_section(&w.genesis.entry).unwrap().clone();
        start.key_epoch = 2;
        let mut draft = Draft::control(
            entry::KIND_MANIFEST,
            start.prev_manifest_hash,
            Section::Manifest(start),
        );
        draft.key_epoch = 2;
        if newer {
            draft.ext.set(0x8007, vec![1]);
        }
        let mut log = LogBuilder::new(SPACE, 1);
        let start = log.append(&w.o, 1, draft);
        let next = without(&other, &start, &other.r);
        let next = other.log.append(&other.p, 1, next);
        for order in [[&w.genesis, &start, &next], [&next, &start, &w.genesis]] {
            let v = read(&w, None, &order);
            let fork = SpaceHealth::IntegrityError(ErrorCode::ManifestFork);
            assert_eq!(v.health(), fork, "newer {newer}");
            assert_eq!(v.write_gate(), STOPPED, "newer {newer}");
        }
    }
}

/// Two manifests of one number: a closure of its own level does not cut the
/// second (2a, rule 3), so this is no manifest to drop. The device that had
/// accepted the other one has it pinned, and writes nothing at all.
#[test]
fn a_second_manifest_of_the_revokers_level_stops_the_space() {
    let mut w = world();
    let g = w.genesis.clone();
    let x = without(&w, &g, &w.p);
    let x = w.log.append(&w.o, 1, x);
    let z = without(&w, &g, &w.r);
    let z = w.log.append(&w.p, 1, z);
    for (order, gate) in [
        ([&g, &x, &z], STOPPED),
        ([&z, &x, &g], STOPPED),
        ([&g, &z, &x], PENDING),
    ] {
        let v = read(&w, None, &order);
        let stale = SpaceHealth::IntegrityError(ErrorCode::ManifestStale);
        assert_eq!(v.health(), stale);
        assert_eq!(v.write_gate(), gate);
        // The next session, given the same.
        let mut again = sv(&w, Profile::Cloud, None, v.pins());
        order.iter().for_each(|s| give(&mut again, &w, s));
        assert_eq!(again.write_gate(), gate);
    }
}

/// A manifest and an edit at one place of a chain: a fork, whichever of them
/// has the place, so no manifest waits.
#[test]
fn a_manifest_at_a_forked_place_is_no_manifest_that_waits() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let edit = w.log.sign(&w.p, 1, opd(mh, 0xE71, vec![]));
    let z = without(&w, &g, &w.r);
    let z = w.log.append(&w.p, 1, z);
    let over = next_manifest(&w, &z, |_| {});
    let over = w.log.append(&w.o, 1, over);
    for order in [
        [&g, &edit, &z, &over],
        [&g, &z, &edit, &over],
        [&over, &z, &edit, &g],
    ] {
        let v = read(&w, None, &order);
        assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
        assert_eq!(v.write_gate(), STOPPED);
    }
    // Nor where it is a newer writer's that the rules refuse.
    let mut w = world();
    let edit = w.log.sign(&w.p, 1, opd(mh, 0xE72, vec![]));
    let mut z = without(&w, &g, &w.r);
    z.key_epoch = 7;
    let z = tagged(&mut w.log, &w.p, z, 0x8007);
    let over = next_manifest(&w, &z, |_| {});
    let over = w.log.append(&w.m, 1, over);
    // A closure of its own level leaves that fork open (2a «Развилка»).
    let out = next_manifest(&w, &g, |m| closes(m, start_of(&w.p)));
    let out = w.log.append(&w.o, 1, out);
    for list in [vec![&g, &edit, &z, &over], vec![&g, &edit, &z, &over, &out]] {
        for order in orders(&list) {
            let v = read(&w, None, &order);
            assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
            assert_eq!(v.write_gate(), STOPPED);
        }
    }
}

/// The same whichever of the two the device was given first, when a newer
/// writer's manifest there would wait alone: for an update, or for a
/// checkpoint that is not here.
#[test]
fn a_newer_manifest_at_a_forked_place_is_no_manifest_that_waits_in_any_order() {
    for waits in [false, true] {
        let mut w = world();
        let g = w.genesis.clone();
        let edit = opd(g.entry_ref.entry_hash, 0xE74, vec![]);
        let edit = w.log.sign(&w.p, 1, edit);
        let mut z = without(&w, &g, &w.r);
        if waits {
            z.checkpoint_ref = Some([0xE7; 32]);
        }
        let z = tagged(&mut w.log, &w.p, z, 0x8007);
        let alone = read(&w, None, &[&g, &z]);
        assert_eq!(alone.write_gate(), PENDING);
        let over = next_manifest(&w, &z, |_| {});
        let over = w.log.append(&w.o, 1, over);
        for list in [vec![&g, &edit, &z], vec![&g, &edit, &z, &over]] {
            for order in orders(&list) {
                let mut v = read(&w, None, &order);
                let places: Vec<_> = order.iter().map(|s| s.entry_ref.position).collect();
                let what = format!("waits {waits}, {places:?}");
                assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
                assert_eq!(v.write_gate(), STOPPED, "{what}");
                v.reached_server_head();
                assert_eq!(v.write_gate(), STOPPED, "{what}");
            }
        }
    }
}

/// Nor does one above a forked place in its chain: the closure that ends the
/// fork cuts it too. One that names a manifest not here still tells of that.
#[test]
fn a_manifest_above_a_forked_place_waits_for_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let edit = |op| opd(g.entry_ref.entry_hash, op, vec![]);
    let first = w.log.append(&w.p, 1, edit(0xE7B));
    let beside = w.log.sign(&w.p, 1, edit(0xE7C));
    let z = without(&w, &g, &w.r);
    let z = tagged(&mut w.log, &w.p, z, 0x8007);
    let between = w.log.append(&w.p, 1, edit(0xE7D));
    let above = next_manifest(&w, &g, |_| {});
    let above = w.log.append(&w.p, 1, above);
    let lost = without(&w, &g, &w.m);
    let lost = w.log.sign(&w.o, 1, lost);
    let on_it = next_manifest(&w, &lost, |_| {});
    let on_it = w.log.append(&w.p, 1, on_it);
    for (list, gate) in [
        (vec![&g, &first, &beside, &z, &between, &above], STOPPED),
        // Its chain has a gap.
        (vec![&g, &first, &beside, &z, &above], STOPPED),
        (vec![&g, &beside, &z, &between, &on_it], PENDING),
    ] {
        for order in orders(&list) {
            let mut v = read(&w, None, &order);
            assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
            let places: Vec<_> = order.iter().map(|s| s.entry_ref.position).collect();
            assert_eq!(v.write_gate(), gate, "{places:?}");
            v.reached_server_head();
            assert_eq!(v.write_gate(), gate, "{places:?}");
        }
    }
}

/// Another entry at the place of a closure is a fork, though the one the
/// closure names is not here (2a, rule 3): what stands on a manifest there
/// waits for nothing, however many such places there are.
#[test]
fn a_manifest_at_the_place_of_a_closure_is_no_manifest_that_waits() {
    let stopped = |w: &World, list: &[&Signed], what: &str| {
        for order in orders(list) {
            let mut v = read(w, None, &order);
            assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
            assert_eq!(v.write_gate(), STOPPED, "{what}");
            v.reached_server_head();
            assert_eq!(v.write_gate(), STOPPED, "{what}");
        }
    };
    let newer = |w: &mut World, who: fn(&World) -> &Signer| {
        let mut z = without(w, &w.genesis, &w.o);
        z.key_epoch = 7;
        z.ext.set(0x8007, vec![1]);
        let mut log = w.log.clone();
        let z = log.append(who(w), 1, z);
        w.log = log;
        z
    };
    let over = |w: &mut World, z: &Signed| {
        let over = next_manifest(w, z, |_| {});
        w.log.append(&w.m, 1, over)
    };
    let g = world().genesis;
    let edit = |op| opd(g.entry_ref.entry_hash, op, vec![]);
    // The places of two chains, the manifest at the first or at the second.
    for second in [false, true] {
        let mut w = world();
        let at_p = w.log.sign(&w.p, 1, edit(0xE75));
        let at_r = w.log.sign(&w.r, 1, edit(0xE76));
        let z = [newer(&mut w, |w| &w.p), newer(&mut w, |w| &w.r)];
        let out = next_manifest(&w, &g, |m| {
            closes(m, at_p.entry_ref);
            closes(m, at_r.entry_ref);
        });
        let out = w.log.append(&w.o, 1, out);
        let over = over(&mut w, &z[usize::from(second)]);
        if !second {
            stopped(&w, &[&g, &z[0], &out, &over], "one chain");
        }
        let what = format!("two chains, second {second}");
        stopped(&w, &[&g, &z[0], &z[1], &out, &over], &what);
    }
    // Two places of one chain: the entry the closure names came with a bad
    // signature, and names the one under it.
    let mut w = world();
    let mut log = w.log.clone();
    log.append(&w.p, 1, edit(0xE77));
    let named = log.append(&w.p, 1, edit(0xE78));
    let z = newer(&mut w, |w| &w.p);
    let above = w.log.append(&w.p, 1, edit(0xE79));
    let out = next_manifest(&w, &g, |m| closes(m, named.entry_ref));
    let out = w.log.append(&w.o, 1, out);
    let over = over(&mut w, &z);
    let mut named = named;
    named.signature = vec![3; named.signature.len()];
    let list = [&g, &z, &above, &named, &out, &over];
    stopped(&w, &list, "two places");
}

/// A manifest that names one not here has no place, so it is no side of a
/// fork: it tells of that manifest wherever it stands.
#[test]
fn a_manifest_without_a_place_beside_a_fork_still_waits() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.p, 0xE7A);
    let lost = without(&w, &g, &w.r);
    let lost = w.log.sign(&w.o, 1, lost);
    let on_it = next_manifest(&w, &lost, |_| {});
    let on_it = w.log.append(&w.p, 1, on_it);
    assert_eq!(on_it.entry_ref.position, f[0].entry_ref.position);
    for order in orders(&[&g, &f[0], &f[1], &on_it]) {
        let mut v = read(&w, None, &order);
        assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
        assert_eq!(v.write_gate(), PENDING);
        v.reached_server_head();
        assert_eq!(v.write_gate(), PENDING);
    }
}

/// Once an accepted manifest closes the chain below it, the fork is gone (2a
/// «Развилка»), and with it the integrity error: what stands on the newer
/// writer's manifest there waits as on any refused one, in any order and in any
/// calls. Without it nothing waits, and the device writes.
#[test]
fn a_closed_fork_does_not_hide_a_manifest_on_top_of_a_newer_one() {
    for goes_on in [false, true] {
        let mut w = world();
        let g = w.genesis.clone();
        let edit = opd(g.entry_ref.entry_hash, 0xE73, vec![]);
        let edit = w.log.sign(&w.m, 1, edit);
        // `m` is out, or goes on in its next segment.
        let out = if goes_on {
            next_manifest(&w, &g, |m| closes(m, start_of(&w.m)))
        } else {
            without(&w, &g, &w.m)
        };
        let out = w.log.append(&w.o, 1, out);
        let newer = next_manifest(&w, &out, |_| {});
        let newer = tagged(&mut w.log, &w.m, newer, 0x8007);
        let over = without(&w, &newer, &w.o);
        let over = w.log.append(&w.p, 1, over);
        for (list, gate) in [
            (vec![&g, &edit, &out, &newer], OPEN),
            (vec![&g, &edit, &out, &newer, &over], PENDING),
        ] {
            for order in orders(&list) {
                // Every way to cut the order into calls: a bit for each border.
                let all = (1u32 << (order.len() - 1)) - 1;
                for borders in (0..=all).filter(|b| !goes_on || [0, all].contains(b)) {
                    let mut v = view(&w);
                    let mut from = 0;
                    for to in 1..=order.len() {
                        if to == order.len() || borders >> (to - 1) & 1 == 1 {
                            give_batch(&mut v, &w.certs, &parts(&order[from..to]));
                            from = to;
                        }
                    }
                    let what = format!("goes on {goes_on}, borders {borders:b}");
                    assert_eq!(v.health(), SpaceHealth::Ok, "{what}");
                    assert_eq!(v.write_gate(), gate, "{what}");
                    v.reached_server_head();
                    assert_eq!(v.write_gate(), gate, "{what}");
                }
            }
        }
    }
}

/// The last manifest is a newer writer's: this version neither accepts nor
/// refuses it, and takes nobody out over the one before it.
#[test]
fn a_newer_writers_manifest_stops_every_write() {
    let mut w = world();
    let g = w.genesis.clone();
    let draft = without(&w, &g, &w.m);
    let newer = tagged(&mut w.log, &w.p, draft, 0x8007);
    let under = opd(newer.entry_ref.entry_hash, 0xE81, vec![]);
    let under = w.log.append(&w.o, 1, under);
    for order in [
        vec![&g, &newer],
        vec![&newer, &g],
        vec![&g, &newer, &under],
        vec![&under, &newer, &g],
    ] {
        for head in [None, Some(0)] {
            let v = read(&w, head, &order);
            assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
            assert_eq!(v.write_gate(), PENDING);
        }
    }
}

/// An unsigned copy, or one under an unknown certificate, says nothing of a
/// revocation.
#[test]
fn a_manifest_not_verified_is_no_manifest_the_device_knows() {
    let k = case();
    let bad = vec![7; crate::v2::sig::SIGNATURE_HYBRID_LEN];
    let mut v = after(&k, false, &[&k.o1, &k.c, &k.a]);
    v.ingest(&k.x.body, &bad, &k.w.certs).unwrap();
    v.reached_server_head();
    assert_eq!(v.write_gate(), OPEN);
    // But an entry that stands on it does, whatever copy of it is here.
    let mut w = k.w;
    let under = w
        .log
        .append(&w.m, 1, opd(k.x.entry_ref.entry_hash, 0xE91, vec![]));
    give(&mut v, &w, &under);
    assert_eq!(v.write_gate(), PENDING);
    let k = case();
    let mut v = after(&k, false, &[&k.o1, &k.c]);
    v.ingest(&k.x.body, &k.x.signature, &Certs(vec![])).unwrap();
    assert_eq!(v.write_gate(), OPEN);
    v.reached_server_head();
    assert_eq!(v.write_gate(), STOPPED);
}

#[test]
fn a_waiting_manifest_leaves_the_own_stores_gate_open() {
    let mut w = own::ow();
    let g = w.g.clone();
    let lost = own::nm(&g, |_| {});
    let lost = w.log.append(&w.b, 1, lost);
    let next = own::nm(&lost, |_| {});
    let next = w.log.append(&w.b, 1, next);
    let mut v = own::ov(None, None);
    for s in [&g, &next] {
        v.ingest(&s.body, &s.signature, &w.certs).unwrap();
    }
    assert_eq!(v.outcome(&next.entry_ref), WAITING);
    assert_eq!(v.write_gate(), OPEN);
}

/// Logs an honest server took, given in its order: nothing waits, and the
/// gate stays open, before and after its head.
#[cfg(feature = "log-server")]
mod honest {
    use super::*;

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            ((self.0 >> 16) % n as u64) as usize
        }
    }

    /// What the server took of `n` tries: entries, checkpoints, and
    /// manifests that take a device out or give it its next segment.
    fn taken(r: &mut Random, n: usize) -> (World, Vec<Signed>) {
        let mut w = world();
        let mut server = ServerSpace::genesis(SPACE, 1, [0; 32], None, 1 << 24).unwrap();
        let mut take = |s: &Signed, certs: &Certs| {
            let one = [(&s.body[..], &s.signature[..])];
            server.append(&one, &[], certs, &|_| Some(64))[0].is_ok()
        };
        let mut all = vec![w.genesis.clone()];
        assert!(take(&w.genesis, &w.certs));
        let mut manifest = w.genesis.clone();
        let mut point: Option<Signed> = None;
        for op in 0..n {
            let mh = manifest.entry_ref.entry_hash;
            let section = manifest_section(&manifest.entry).unwrap().clone();
            let who = r.below(4);
            let signer = [&w.o, &w.p, &w.m, &w.r][who];
            let Some(slot) = section.device(&signer.device_id()).map(|(_, s)| *s) else {
                continue;
            };
            let mut draft = match r.below(12) {
                0 | 1 if who < 2 => {
                    let ordinary: Vec<(EntryRef, &LogEntry)> = all
                        .iter()
                        .filter(|s| matches!(s.entry.section, Section::Ordinary(_)))
                        .map(|s| (s.entry_ref, &s.entry))
                        .collect();
                    let state = crate::v2::log::state::compute_state(&ordinary, None)
                        .encode()
                        .expect("a state");
                    let open = section.members.iter().flat_map(|m| &m.devices);
                    let mut frontier: Vec<EntryRef> =
                        open.map(|s| w.log.head(&s.chain())).collect();
                    frontier.extend(section.closed_chains.iter().map(|c| EntryRef {
                        chain: c.chain,
                        position: c.position,
                        entry_hash: c.entry_hash,
                    }));
                    frontier.sort_by_key(|r| r.chain);
                    let (seq, prev) = match &point {
                        Some(p) => (
                            point_section(&p.entry).unwrap().checkpoint_seq + 1,
                            p.entry_ref.entry_hash,
                        ),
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
                    Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section))
                }
                2..=4 if who < 2 => {
                    // Out, or closed and opened again, or back in.
                    let other = (who + 1 + r.below(3)) % 4;
                    let device = [&w.o, &w.p, &w.m, &w.r][other];
                    let id = device.device_id();
                    let account = device.certificate.account_identity_hash;
                    let out = r.below(2) == 0;
                    next_manifest(&w, &manifest, |m| {
                        let seq = m.manifest_seq;
                        let member = m
                            .members
                            .iter_mut()
                            .find(|x| x.account_identity_hash == account)
                            .unwrap();
                        let open = member.devices.first().map(DeviceSlot::chain);
                        member.devices.clear();
                        if open.is_none() || !out {
                            member.devices.push(DeviceSlot {
                                device_id: id,
                                chain_segment: seq,
                                device_certificate_hash: device.certificate_hash,
                            });
                        }
                        if let Some(chain) = open {
                            let head = w.log.head(&chain);
                            m.closed_chains.push(Closed {
                                chain,
                                position: head.position,
                                entry_hash: head.entry_hash,
                                fork: None,
                            });
                            m.closed_chains.sort_by_key(|c| c.chain);
                        }
                    })
                }
                _ => {
                    let mut draft = opd(mh, 0xA000 + op as u128, vec![]);
                    let seen = &all[r.below(all.len())].entry_ref;
                    if seen.chain != slot.chain() && r.below(3) == 0 {
                        draft.seen_heads = vec![*seen];
                    }
                    draft
                }
            };
            draft.checkpoint_ref = point.as_ref().map(|p| p.entry_ref.entry_hash);
            let s = w.log.sign(signer, slot.chain_segment, draft);
            if !take(&s, &w.certs) {
                continue;
            }
            w.log.advance(&s.entry_ref);
            match &s.entry.section {
                Section::Manifest(_) => manifest = s.clone(),
                Section::Checkpoint(_) => point = Some(s.clone()),
                _ => {}
            }
            all.push(s);
        }
        (w, all)
    }

    #[test]
    fn a_log_in_the_servers_order_never_closes_the_gate() {
        let (mut manifests, mut points, mut entries) = (0, 0, 0);
        for seed in 1..=60u64 {
            let r = &mut Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let (w, all) = taken(r, 60);
            let [mut one, mut v] = [view(&w), view(&w)];
            let head = r.below(all.len());
            let mut at = 0;
            while at < all.len() {
                let to = (at + 1 + r.below(7)).min(all.len());
                let call: Vec<&Signed> = all[at..to].iter().collect();
                for s in &call {
                    give(&mut one, &w, s);
                    assert_eq!(one.write_gate(), OPEN, "log {seed}");
                }
                give_batch(&mut v, &w.certs, &parts(&call));
                assert_eq!(v.health(), SpaceHealth::Ok, "log {seed}");
                assert_eq!(v.write_gate(), OPEN, "log {seed}");
                if at <= head && head < to {
                    one.reached_server_head();
                    v.reached_server_head();
                }
                at = to;
            }
            let kind = |k: u8| all.iter().filter(|s| s.entry.content_kind == k).count();
            manifests += kind(entry::KIND_MANIFEST);
            points += kind(entry::KIND_CHECKPOINT);
            entries += all.len();
        }
        assert!(manifests > 300 && points > 200, "{manifests} {points}");
        println!("{entries} entries, {manifests} manifests, {points} checkpoints");
    }

    /// One entry of such a log kept back: whatever the order, the gate is
    /// open only while every manifest given applies.
    #[test]
    fn one_entry_kept_back_never_leaves_a_manifest_behind_an_open_gate() {
        let (mut pending, mut stopped) = (0, 0);
        for seed in 1..=60u64 {
            let r = &mut Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let (w, mut all) = taken(r, 40);
            let kept = all.remove(1 + r.below(all.len() - 1));
            for _ in 0..[0, 2, 40][r.below(3)] {
                let (a, b) = (r.below(all.len()), r.below(all.len()));
                all.swap(a, b);
            }
            let mut v = view(&w);
            let head = r.below(all.len());
            for (n, s) in all.iter().enumerate() {
                give(&mut v, &w, s);
                if n == head {
                    v.reached_server_head();
                }
                let behind = v.items.iter().zip(&v.outcomes).any(|(item, o)| {
                    manifest_section(&item.entry).is_some() && *o != EntryOutcome::Applied
                });
                let gate = v.write_gate();
                assert!(!behind || gate != OPEN, "log {seed}, entry {n}");
                pending += usize::from(gate == PENDING);
                stopped += usize::from(gate == STOPPED);
            }
            // It comes: the gate opens.
            give(&mut v, &w, &kept);
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok, "log {seed}");
            assert_eq!(v.write_gate(), OPEN, "log {seed}");
        }
        assert!(pending > 100 && stopped > 20, "{pending} {stopped}");
        println!("{pending} calls with a manifest pending, {stopped} stopped");
    }
}
