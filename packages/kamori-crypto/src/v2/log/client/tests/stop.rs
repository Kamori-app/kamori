//! What a stopped cloud space tells of itself: every cause, several at once,
//! what is missing, and what this device may still sign.

use super::withheld::{case, forked, mending, orders, withheld, without};
use super::*;

const REMOVE: StopAction = StopAction::RemoveAccess { own_only: false };
const REMOVE_OWN: StopAction = StopAction::RemoveAccess { own_only: true };
const CONFLICT: &str = "history_conflict";
const INVALID: &str = "history_invalid";

fn close_fork(at: &Signed) -> [StopAction; 2] {
    let chain = at.entry_ref.chain;
    [true, false].map(|reopen| StopAction::CloseFork { chain, reopen })
}

/// The view of `own` after `list`, before the server's head.
pub(super) fn of(w: &World, own: &Signer, pins: Option<Pins>, list: &[&Signed]) -> SpaceView {
    let own = OwnIdentity {
        device_id: own.device_id(),
        account_identity_hash: own.certificate.account_identity_hash,
    };
    let pins = pins.unwrap_or_else(|| trusting(w));
    let mut v = SpaceView::new(
        Profile::Cloud,
        SPACE,
        1,
        [0; 32],
        None,
        Some(own),
        Some(pins),
    )
    .unwrap();
    list.iter().for_each(|s| give(&mut v, w, s));
    v
}

/// The same at the server's head.
pub(super) fn at_head(w: &World, own: &Signer, list: &[&Signed]) -> SpaceView {
    let mut v = of(w, own, None, list);
    v.reached_server_head();
    v
}

fn told(v: &SpaceView) -> SpaceStop {
    v.stop().expect("a stop")
}

pub(super) fn causes(v: &SpaceView) -> Vec<&'static str> {
    told(v).causes.iter().map(StopCause::as_str).collect()
}

pub(super) fn unknown_kind(w: &World) -> Draft {
    let mh = w.genesis.entry_ref.entry_hash;
    Draft::control(0x83, mh, Section::UnknownControl(vec![]))
}

/// The world with other members of its genesis; `more` devices have
/// certificates too.
pub(super) fn remade(mut w: World, more: &[&Signer], edit: impl FnOnce(&mut Vec<Member>)) -> World {
    let mut section = manifest_section(&w.genesis.entry).unwrap().clone();
    edit(&mut section.members);
    w.log = LogBuilder::new(SPACE, 1);
    let before = section.prev_manifest_hash;
    let draft = Draft::control(entry::KIND_MANIFEST, before, Section::Manifest(section));
    w.genesis = w.log.append(&w.o, 1, draft);
    let more = more.iter().map(|s| s.certificate.clone());
    w.certs.0.extend(more);
    w
}

/// A second device of the account of `of`, whose chain comes last.
pub(super) fn second_device(account: &Signer) -> Signer {
    let account = account.certificate.account_identity_hash;
    Signer::new(7, account, Uuid::from_u128(0x60), &["pim"])
}

pub(super) fn slot_of(s: &Signer) -> DeviceSlot {
    DeviceSlot {
        device_id: s.device_id(),
        chain_segment: 1,
        device_certificate_hash: s.certificate_hash,
    }
}

#[test]
fn an_open_space_and_the_own_stores_gates_have_no_stop() {
    let k = case();
    let list = [&k.w.genesis, &k.o1, &k.c, &k.a, &k.x];
    let mut v = of(&k.w, &k.w.o, None, &list);
    for _ in 0..2 {
        assert_eq!(v.write_gate(), WriteGate::Open);
        assert_eq!(v.stop(), None);
        v.reached_server_head();
    }
    let v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None).unwrap();
    assert_eq!(v.write_gate(), WriteGate::GenesisUntrusted);
    assert_eq!(v.stop(), None);
    // A manifest that waits, and a fork, in the own store.
    let [a, b] = forked(&k.w, |w| &w.m, 0xE21);
    let mut v = sv(&k.w, Profile::OwnStore, None, None);
    for s in [&k.w.genesis, &k.x, &a, &b] {
        give(&mut v, &k.w, s);
    }
    v.reached_server_head();
    assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    assert_eq!(v.stop(), None);
}

#[test]
fn an_unknown_control_kind_asks_for_an_update() {
    let mut w = world();
    let g = w.genesis.clone();
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&w.p, 1, unknown);
    for (own, offers) in [
        (&w.o, vec![REMOVE]),
        (&w.m, vec![REMOVE_OWN]),
        (&w.r, vec![REMOVE_OWN]),
        // Not a device of the space, and one of its under another account.
        (&second_device(&w.o), vec![]),
        (
            &Signer::new(2, [0xEE; 32], w.m.device_id(), &["pim"]),
            vec![],
        ),
    ] {
        let mut v = of(&w, own, None, &[&g, &unknown]);
        for _ in 0..2 {
            let expected = SpaceStop {
                causes: vec![StopCause::UpdateRequired],
                code: None,
                missing: vec![],
                offers: offers.clone(),
            };
            assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
            assert_eq!(v.stop(), Some(expected));
            v.reached_server_head();
        }
    }
}

/// What the device signs past its own entry that waits, or that the rules
/// refuse, fares as that does: a removal there would only wait too.
#[test]
fn nothing_is_offered_past_an_own_entry_the_rules_do_not_take() {
    for unknown in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let draft = if unknown {
            unknown_kind(&w)
        } else {
            // A manifest that opens a segment of no number.
            next_manifest(&w, &g, |m| m.members[1].devices[0].chain_segment = 9)
        };
        let last = w.log.append(&w.p, 1, draft);
        let v = at_head(&w, &w.p, &[&g, &last]);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        assert_eq!(told(&v).offers, []);
        let v = at_head(&w, &w.o, &[&g, &last]);
        assert_eq!(told(&v).offers, [REMOVE]);
    }
}

/// It may be a removal: the cause is the version, and yet nothing is offered.
#[test]
fn a_newer_writers_manifest_asks_for_an_update_and_offers_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let draft = next_manifest(&w, &g, |_| {});
    let newer = tagged(&mut w.log, &w.p, draft, 0x8007);
    let over = next_manifest(&w, &newer, |_| {});
    let over = w.log.append(&w.p, 1, over);
    for list in [vec![&g, &newer], vec![&g, &newer, &over]] {
        let v = at_head(&w, &w.o, &list);
        assert_eq!(v.write_gate(), WriteGate::ManifestPending);
        assert_eq!(causes(&v), ["update_required"]);
        assert_eq!(told(&v).offers, []);
    }
}

#[test]
fn a_pinned_entry_the_server_does_not_give_tells_it_is_behind() {
    let mut w = world();
    let g = w.genesis.clone();
    let m1 = w
        .log
        .append(&w.m, 1, opd(g.entry_ref.entry_hash, 0xE31, vec![]));
    let pins = earlier(&w, vec![g.entry_ref, m1.entry_ref]);
    let mut v = of(&w, &w.o, Some(pins), &[&g]);
    assert_eq!(v.stop(), None);
    v.reached_server_head();
    let expected = SpaceStop {
        causes: vec![StopCause::ServerBehind],
        code: Some(ErrorCode::LogReferenceRegressed),
        missing: vec![m1.entry_ref],
        offers: vec![REMOVE],
    };
    assert_eq!(v.stop(), Some(expected));
    give(&mut v, &w, &m1);
    assert_eq!(v.stop(), None);
}

#[test]
fn a_pinned_manifest_the_server_does_not_give_offers_nothing() {
    let k = case();
    let list = [&k.w.genesis, &k.o1, &k.c, &k.a, &k.x];
    let mut whole = of(&k.w, &k.w.p, None, &list);
    whole.reached_server_head();
    let pins = whole.pins().unwrap();
    // Nothing read yet, all but the manifest, and that at the head.
    let v = of(&k.w, &k.w.p, Some(pins.clone()), &[]);
    assert_eq!(causes(&v), ["server_behind"]);
    let mut v = of(&k.w, &k.w.p, Some(pins), &list[..4]);
    for _ in 0..2 {
        assert_eq!(v.write_gate(), WriteGate::ManifestPending);
        assert_eq!(causes(&v), ["server_behind"]);
        assert_eq!(told(&v).missing, [k.x.entry_ref]);
        assert_eq!(told(&v).offers, []);
        v.reached_server_head();
    }
    give(&mut v, &k.w, &k.x);
    assert_eq!(v.stop(), None);
    // With another cause beside it, before the head.
    let f = forked(&k.w, |w| &w.m, 0xE38);
    let mut list = list[..4].to_vec();
    list.extend(&f);
    let v = of(&k.w, &k.w.p, whole.pins(), &list);
    assert_eq!(causes(&v), ["server_behind", CONFLICT]);
    assert_eq!(told(&v).offers, []);
}

#[test]
fn a_manifest_that_waits_tells_what_it_waits_for() {
    let k = case();
    let g = &k.w.genesis;
    // The anchor, the checkpoint the manifest names, an entry under that.
    let ways = [
        (vec![g, &k.x, &k.o1, &k.c], &k.a),
        (vec![g, &k.o1, &k.a, &k.x], &k.c),
        (vec![g, &k.c, &k.a, &k.x], &k.o1),
    ];
    for (given, kept) in ways {
        let mut v = of(&k.w, &k.w.m, None, &given);
        assert_eq!(causes(&v), ["access_change_pending"]);
        assert_eq!(told(&v).missing, [kept.entry_ref]);
        v.reached_server_head();
        assert_eq!(causes(&v), ["access_change_pending", "change_missing"]);
        let stop = told(&v);
        assert_eq!(stop.missing, [kept.entry_ref]);
        assert_eq!((stop.code, stop.offers), (None, vec![]));
    }
}

/// Its hash is all that is known of the manifest: the entry under it stands
/// for it, unless another entry tells its place.
#[test]
fn a_manifest_known_by_its_hash_is_missing_at_the_entry_that_names_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let lost = next_manifest(&w, &g, |_| {});
    let lost = w.log.append(&w.p, 1, lost);
    let under = opd(lost.entry_ref.entry_hash, 0xE41, vec![]);
    let under = w.log.append(&w.m, 1, under);
    let mut seen = opd(g.entry_ref.entry_hash, 0xE42, vec![]);
    seen.seen_heads = vec![lost.entry_ref];
    let seen = w.log.append(&w.o, 1, seen);
    let v = at_head(&w, &w.o, &[&g, &under]);
    assert_eq!(causes(&v), ["access_change_pending", "change_missing"]);
    assert_eq!(told(&v).missing, [under.entry_ref]);
    let v = at_head(&w, &w.o, &[&g, &under, &seen]);
    assert_eq!(told(&v).missing, [lost.entry_ref]);
}

#[test]
fn an_entry_another_device_saw_is_a_missing_change() {
    let mut w = world();
    let g = w.genesis.clone();
    let [seen, lost] = withheld(&mut w);
    let mut v = of(&w, &w.o, None, &[&g, &seen]);
    assert_eq!(v.stop(), None);
    v.reached_server_head();
    let expected = SpaceStop {
        causes: vec![StopCause::ChangeMissing],
        code: None,
        missing: vec![lost.entry_ref],
        offers: vec![REMOVE],
    };
    assert_eq!(v.stop(), Some(expected));
}

/// Every owner and every other device of the account may close it; the device
/// itself may not: its manifest would stand in the forked chain, where neither
/// the server nor a client takes it, and any other it signs there would put
/// the fork below the history for good.
#[test]
fn a_fork_offers_its_closure_to_whoever_can_sign_it() {
    let w = world();
    let more = second_device(&w.m);
    let w = remade(w, &[&more], |members| {
        members[1].devices.push(slot_of(&more));
    });
    let g = w.genesis.clone();
    let [a, b] = forked(&w, |w| &w.m, 0xE51);
    let chain = a.entry_ref.chain;
    let [reopen, out] = close_fork(&a);
    for (own, is_own, offers) in [
        (&w.o, false, vec![REMOVE, reopen, out]),
        (&w.p, false, vec![REMOVE, reopen, out]),
        (&more, false, vec![REMOVE_OWN, reopen, out]),
        (&w.r, false, vec![REMOVE_OWN]),
        (&w.m, true, vec![]),
    ] {
        for list in [[&g, &a, &b], [&g, &b, &a]] {
            let v = at_head(&w, own, &list);
            let expected = SpaceStop {
                causes: vec![StopCause::HistoryConflict { chain, own: is_own }],
                code: Some(ErrorCode::LogFork),
                missing: vec![],
                offers: offers.clone(),
            };
            assert_eq!(v.stop(), Some(expected));
        }
    }
}

/// What is offered is accepted: the manifests of each offer open the gate,
/// or leave only the other cause.
#[test]
fn the_rules_accept_what_is_offered() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xE61);
    let list = [&g, &f[0], &f[1]];
    let mended = mending(&w, &g, 1, &f);
    let mended = w.log.clone().append(&w.o, 1, mended);
    let mut out = mending(&w, &g, 1, &f);
    let Section::Manifest(section) = &mut out.section else {
        unreachable!()
    };
    section.members.remove(1);
    let out = w.log.clone().append(&w.o, 1, out);
    for action in [&mended, &out] {
        let mut v = at_head(&w, &w.o, &list);
        give(&mut v, &w, action);
        assert_eq!(v.stop(), None);
        assert_eq!(v.write_gate(), WriteGate::Open);
    }
    let removed = without(&w, &g, &w.r);
    let removed = w.log.append(&w.o, 1, removed);
    let mut v = at_head(&w, &w.o, &list);
    let before = told(&v);
    give(&mut v, &w, &removed);
    assert_eq!(v.stop(), Some(before));
    // On top of the removal the fork is still there to close.
    let next = mending(&w, &removed, 1, &f);
    let next = w.log.append(&w.o, 1, next);
    give(&mut v, &w, &next);
    assert_eq!(v.stop(), None);
}

/// The next manifest is in the epoch the last one opened, not in the one its
/// header names.
#[test]
fn an_epoch_change_takes_nothing_from_the_offers() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xE62);
    let rotation = next_manifest(&w, &g, |m| set_epoch(&SPACE, m, 2));
    let rotation = w.log.append(&w.p, 1, rotation);
    let v = at_head(&w, &w.o, &[&g, &f[0], &f[1], &rotation]);
    let [reopen, out] = close_fork(&f[0]);
    assert_eq!(told(&v).offers, [REMOVE, reopen, out]);
    let mended = mending(&w, &rotation, 1, &f);
    let mended = w.log.append(&w.o, 1, mended);
    let mut v = at_head(&w, &w.o, &[&g, &f[0], &f[1], &rotation]);
    give(&mut v, &w, &mended);
    assert_eq!(v.stop(), None);
}

/// The last open device of the owners cannot be taken out, and with nobody
/// else in the space nobody can.
#[test]
fn nothing_is_offered_that_leaves_no_owner() {
    let mut w = remade(world(), &[], |members| members.truncate(1));
    let mut seen = opd(w.genesis.entry_ref.entry_hash, 0xE70, vec![]);
    seen.seen_heads = vec![EntryRef {
        chain: chain_of(&w.p),
        position: 1,
        entry_hash: [0x66; 32],
    }];
    let seen = w.log.append(&w.o, 1, seen);
    let v = at_head(&w, &w.o, &[&w.genesis, &seen]);
    assert_eq!(causes(&v), ["change_missing"]);
    assert_eq!(told(&v).offers, []);
    // Two devices of the only owner: the fork of one is the other's to close,
    // with or without a new segment; and either may be taken out.
    let w = world();
    let more = second_device(&w.o);
    let w = remade(w, &[&more], |members| {
        members.truncate(1);
        members[0].devices.push(slot_of(&more));
    });
    let mh = w.genesis.entry_ref.entry_hash;
    let mut log = w.log.clone();
    let f = [0xE71, 0xE72].map(|op| log.sign(&more, 1, opd(mh, op, vec![])));
    let v = at_head(&w, &w.o, &[&w.genesis, &f[0], &f[1]]);
    let [reopen, out] = close_fork(&f[0]);
    assert_eq!(told(&v).offers, [REMOVE, reopen, out]);
}

/// Nobody else can close the fork of the only device that signs manifests: it
/// is no conflict anybody can solve, and nothing is lost if that device takes
/// others out.
#[test]
fn a_fork_nobody_can_close_is_an_invalid_history() {
    let w = remade(world(), &[], |members| {
        members.pop();
    });
    let f = forked(&w, |w| &w.o, 0xE81);
    let v = at_head(&w, &w.o, &[&w.genesis, &f[0], &f[1]]);
    assert_eq!(causes(&v), [INVALID]);
    assert_eq!(told(&v).code, Some(ErrorCode::LogFork));
    assert_eq!(told(&v).offers, [REMOVE]);
}

#[test]
fn a_fork_below_the_history_is_an_invalid_history() {
    // `o`'s checkpoint names the first of `m`'s two entries.
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let b = w.log.sign(&w.m, 1, opd(mh, 0xE92, vec![]));
    let a = w.log.append(&w.m, 1, opd(mh, 0xE91, vec![]));
    let section = point_over(&w, 1, None, &[&a]);
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let point = w.log.append(&w.o, 1, draft);
    let v = at_head(&w, &w.o, &[&g, &a, &point, &b]);
    assert_eq!(causes(&v), [INVALID]);
    assert_eq!(told(&v).offers, [REMOVE]);
    // Two entries over different ones: the first that differs is not here.
    let mut w = world();
    let mut other = w.log.clone();
    let [a1, a2] = [0xEA1, 0xEA2].map(|op| w.log.append(&w.m, 1, opd(mh, op, vec![])));
    let [b1, b2] = [0xEB1, 0xEB2].map(|op| other.append(&w.m, 1, opd(mh, op, vec![])));
    let mut v = at_head(&w, &w.o, &[&g, &a1, &a2, &b2]);
    assert_eq!(causes(&v), [INVALID, "change_missing"]);
    assert_eq!(told(&v).missing, [b1.entry_ref]);
    give(&mut v, &w, &b1);
    assert_eq!(causes(&v), [CONFLICT]);
}

#[test]
fn what_the_server_had_to_refuse_is_an_invalid_history() {
    let mut w = world();
    let g = w.genesis.clone();
    // A manifest by an editor, another start of the generation.
    let refused = without(&w, &g, &w.r);
    let refused = w.log.append(&w.m, 1, refused);
    let mut start = Draft::control(
        entry::KIND_MANIFEST,
        g.entry.manifest_hash,
        g.entry.section.clone(),
    );
    start.op_id = Some(Uuid::from_u128(0xEC1));
    let start = LogBuilder::new(SPACE, 1).append(&w.p, 1, start);
    for (bad, code) in [
        (&refused, ErrorCode::LogAuthorNotPermitted),
        (&start, ErrorCode::ManifestFork),
    ] {
        for list in [[&g, bad], [bad, &g]] {
            let v = at_head(&w, &w.o, &list);
            let expected = SpaceStop {
                causes: vec![StopCause::HistoryInvalid],
                code: Some(code),
                missing: vec![],
                offers: vec![REMOVE],
            };
            assert_eq!(v.stop(), Some(expected));
        }
    }
}

/// Another entry than a closure names, at its place: no closure can go lower.
#[test]
fn another_entry_at_a_closure_is_an_invalid_history() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let other = w.log.sign(&w.m, 1, opd(mh, 0xED2, vec![]));
    let named = w.log.append(&w.m, 1, opd(mh, 0xED1, vec![]));
    let close = without(&w, &g, &w.m);
    let close = w.log.append(&w.o, 1, close);
    for list in orders(&[&named, &other, &close]) {
        let mut all = vec![&g];
        all.extend(list);
        let v = at_head(&w, &w.p, &all);
        assert_eq!(causes(&v), [INVALID]);
    }
}

/// Several causes: all are told, in their order, and one more never offers
/// more.
#[test]
fn several_causes_are_told_in_order_and_the_strictest_decides() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.r, 0xEE1);
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&w.o, 1, unknown);
    let [seen, lost] = withheld(&mut w);
    let gone = Signed {
        entry_ref: EntryRef {
            chain: chain_of(&w.m),
            position: 2,
            entry_hash: [0x77; 32],
        },
        ..seen.clone()
    };
    let chain = f[0].entry_ref.chain;
    let pins = earlier(&w, vec![g.entry_ref, gone.entry_ref]);
    let given = [&g, &f[0], &f[1], &unknown, &seen];
    let mut v = of(&w, &w.p, Some(pins.clone()), &given);
    v.reached_server_head();
    let stop = told(&v);
    let conflict = StopCause::HistoryConflict { chain, own: false };
    let four = [
        StopCause::UpdateRequired,
        StopCause::ServerBehind,
        conflict,
        StopCause::ChangeMissing,
    ];
    assert_eq!(stop.causes, four);
    let mut missing = vec![gone.entry_ref, lost.entry_ref];
    missing.sort_by_key(|r| r.chain);
    assert_eq!(stop.missing, missing);
    let [reopen, out] = close_fork(&f[0]);
    assert_eq!(stop.offers, [REMOVE, reopen, out]);
    // One of them is a manifest that waits.
    let mut waits = without(&w, &g, &w.m);
    waits.checkpoint_ref = Some([0x78; 32]);
    let waits = w.log.append(&w.p, 1, waits);
    give(&mut v, &w, &waits);
    let stop = told(&v);
    assert_eq!(stop.causes.len(), 5);
    assert_eq!(stop.causes[2], StopCause::AccessChangePending);
    assert_eq!(stop.offers, []);
    // One of them is the device's own fork.
    let v = at_head(&w, &w.r, &[&g, &f[0], &f[1], &unknown]);
    assert_eq!(causes(&v), ["update_required", CONFLICT]);
    assert_eq!(told(&v).offers, []);
}

/// Two forks are two causes, each with its own closures.
#[test]
fn each_fork_is_a_cause_of_its_own() {
    let w = world();
    let g = w.genesis.clone();
    let fm = forked(&w, |w| &w.m, 0xEF1);
    let fr = forked(&w, |w| &w.r, 0xEF3);
    for list in [
        [&g, &fm[0], &fm[1], &fr[0], &fr[1]],
        [&g, &fr[1], &fm[1], &fr[0], &fm[0]],
    ] {
        let v = at_head(&w, &w.o, &list);
        let stop = told(&v);
        let forks = [&fm[0], &fr[0]].map(|s| StopCause::HistoryConflict {
            chain: s.entry_ref.chain,
            own: false,
        });
        assert_eq!(stop.causes, forks);
        let mut offers = vec![REMOVE];
        offers.extend(close_fork(&fm[0]));
        offers.extend(close_fork(&fr[0]));
        assert_eq!(stop.offers, offers);
    }
}

/// What stands on the entry a fork leaves without a place goes with the fork.
#[test]
fn what_follows_a_fork_is_no_cause_of_its_own() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let mut other = w.log.clone();
    let a = w.log.append(&w.m, 1, opd(mh, 0xEF7, vec![]));
    let b = [0xEF8, 0xEF9].map(|op| other.append(&w.m, 1, opd(mh, op, vec![])));
    for list in orders(&[&a, &b[0], &b[1]]) {
        let mut all = vec![&g];
        all.extend(list);
        let v = at_head(&w, &w.o, &all);
        assert_eq!(causes(&v), [CONFLICT]);
    }
}

/// What the version does not understand waits for the update alone, whatever
/// it names; a refused entry waits for nothing.
#[test]
fn what_waits_for_an_update_or_is_refused_misses_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let lost = [EntryRef {
        chain: chain_of(&w.m),
        position: 1,
        entry_hash: [0x66; 32],
    }];
    let mut unknown = unknown_kind(&w);
    unknown.seen_heads = lost.to_vec();
    let unknown = w.log.append(&w.p, 1, unknown);
    let mut refused = opd(g.entry_ref.entry_hash, 0xD11, vec![]);
    refused.seen_heads = lost.to_vec();
    let refused = w.log.append(&w.r, 1, refused);
    let v = at_head(&w, &w.o, &[&g, &unknown, &refused]);
    assert_eq!(causes(&v), ["update_required"]);
    assert_eq!(told(&v).missing, []);
}

/// What an entry waits for, by every field that names one.
#[test]
fn every_reference_of_an_entry_that_waits_is_told() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let withheld = |w: &World, given: &Signed, missing: &[EntryRef]| {
        let v = at_head(w, &w.o, &[&g, given]);
        assert_eq!(v.health(), SpaceHealth::Withheld);
        assert_eq!(told(&v).missing, missing);
        assert_eq!(*causes(&v).last().unwrap(), "change_missing");
    };
    // A checkpoint: one it stands on, and a head of its frontier.
    let mut under = opd(mh, 0xD21, vec![]);
    under.checkpoint_ref = Some([0x77; 32]);
    let under = w.log.sign(&w.m, 1, under);
    withheld(&w, &under, &[under.entry_ref]);
    let m1 = w.log.append(&w.m, 1, opd(mh, 0xD22, vec![]));
    let section = Section::Checkpoint(point_over(&w, 1, None, &[&m1]));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.p, 1, point);
    withheld(&w, &point, &[m1.entry_ref]);
    // A head that names a place the entry is not at.
    let elsewhere = EntryRef {
        position: 2,
        ..m1.entry_ref
    };
    let mut seen = opd(mh, 0xD24, vec![]);
    seen.seen_heads = vec![elsewhere];
    let seen = w.log.sign(&w.o, 1, seen);
    let v = at_head(&w, &w.o, &[&g, &m1, &seen]);
    assert_eq!(told(&v).missing, [elsewhere]);
    // Its own certificate.
    let more = second_device(&w.m);
    let stranger = w.log.append(&more, 1, opd(mh, 0xD23, vec![]));
    withheld(&w, &stranger, &[stranger.entry_ref]);
}

#[test]
fn a_fork_proof_that_is_not_given_is_missing() {
    let mut w = world();
    let g = w.genesis.clone();
    let [a, b] = forked(&w, |w| &w.m, 0xD31);
    let mut draft = mending(&w, &g, 1, &[a.clone(), b.clone()]);
    let mended = w.log.clone().append(&w.p, 1, draft.clone());
    let v = at_head(&w, &w.o, &[&g, &a, &mended]);
    assert_eq!(causes(&v), ["access_change_pending", "change_missing"]);
    assert_eq!(told(&v).missing, [b.entry_ref]);
    // Given beside the manifest, which now waits for a checkpoint alone.
    draft.checkpoint_ref = Some([0x78; 32]);
    let mended = w.log.append(&w.p, 1, draft);
    let mut v = of(&w, &w.o, None, &[&g, &a]);
    v.ingest_evidence(&b.body, &b.signature, &w.certs).unwrap();
    give(&mut v, &w, &mended);
    assert_eq!(told(&v).missing, [mended.entry_ref]);
    // Evidence nobody signed is none.
    let mut v = of(&w, &w.o, None, &[&g, &a]);
    v.ingest_evidence(&b.body, &a.signature, &w.certs).unwrap();
    give(&mut v, &w, &mended);
    let mut missing = [mended.entry_ref, b.entry_ref];
    missing.sort_by_key(|r| r.chain);
    assert_eq!(told(&v).missing, missing);
}

/// The checkpoint an entry names is here and cut: the space is withheld, with
/// nothing to name.
#[test]
fn an_entry_on_a_cut_checkpoint_misses_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let kept = w.log.append(&w.p, 1, opd(mh, 0xD41, vec![]));
    let section = Section::Checkpoint(point_over(&w, 1, None, &[&kept]));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.p, 1, point);
    let mut under = opd(mh, 0xD42, vec![]);
    under.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let under = w.log.append(&w.m, 1, under);
    let close = next_manifest(&w, &g, |m| closes(m, kept.entry_ref));
    let close = w.log.append(&w.o, 1, close);
    let v = at_head(&w, &w.o, &[&g, &kept, &close, &point, &under]);
    assert_eq!(v.health(), SpaceHealth::Withheld);
    assert_eq!(causes(&v), ["change_missing"]);
    assert_eq!(told(&v).missing, []);
}

/// An entry of its own that waits for a parent does not hold the device up.
#[test]
fn a_blocked_own_entry_takes_nothing_from_the_offers() {
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&w.p, 1, unknown);
    let parents = vec![opref(&w.o, 0xD5F)];
    let own = w.log.append(&w.m, 1, opd(mh, 0xD51, parents));
    let mut v = of(&w, &w.m, None, &[&w.genesis, &own]);
    v.reached_server_head();
    let blocked = Some(EntryOutcome::BlockedCausalHistory);
    assert_eq!(v.outcome(&own.entry_ref), blocked);
    give(&mut v, &w, &unknown);
    assert_eq!(told(&v).offers, [REMOVE_OWN]);
}

/// Behind the close of the generation no manifest is taken.
#[test]
fn a_closed_generation_offers_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let (op, point, close, _) = closed_first_generation(&mut w);
    let mut late = opd(g.entry_ref.entry_hash, 0xD61, vec![]);
    late.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let late = w.log.append(&w.m, 1, late);
    let mut v = of(&w, &w.p, None, &[&g, &op, &point, &close]);
    assert_eq!(v.stop(), None);
    give(&mut v, &w, &late);
    assert_eq!(causes(&v), [INVALID]);
    assert_eq!(told(&v).code, Some(ErrorCode::CheckpointMismatch));
    assert_eq!(told(&v).offers, []);
    // Beside a pinned entry that is gone.
    let gone = EntryRef {
        chain: chain_of(&w.r),
        position: 1,
        entry_hash: [0x66; 32],
    };
    let pins = earlier(&w, vec![gone]);
    let mut v = of(&w, &w.p, Some(pins), &[&g, &op, &point, &close, &late]);
    v.reached_server_head();
    assert_eq!(causes(&v), ["server_behind", INVALID]);
}

/// A person without a device can be taken out as well.
#[test]
fn a_person_without_a_device_can_be_taken_out() {
    let mut w = remade(world(), &[], |members| {
        members.truncate(2);
        members[1].devices.clear();
    });
    let mut seen = opd(w.genesis.entry_ref.entry_hash, 0xD71, vec![]);
    seen.seen_heads = vec![EntryRef {
        chain: chain_of(&w.p),
        position: 1,
        entry_hash: [0x66; 32],
    }];
    let seen = w.log.append(&w.o, 1, seen);
    let v = at_head(&w, &w.o, &[&w.genesis, &seen]);
    assert_eq!(told(&v).offers, [REMOVE]);
}

/// The rules refuse the owner's chain, and the other device of the account can
/// sign: not a stranger's, and not the forked one. While the owner's chain only
/// waits, the owner is the one to close it later.
#[test]
fn another_device_of_the_account_closes_the_fork_without_the_owner() {
    let w = world();
    let more = second_device(&w.r);
    let mut w = remade(w, &[&more], |members| {
        members.truncate(3);
        members[2].devices.push(slot_of(&more));
    });
    let mh = w.genesis.entry_ref.entry_hash;
    let mut refused = w.log.clone();
    let refused = [(); 2].map(|()| refused.append(&w.o, 1, opd(mh, 0xD80, vec![])));
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&w.o, 1, unknown);
    let f = forked(&w, |w| &w.r, 0xD81);
    let [reopen, out] = close_fork(&f[0]);
    let list = [&w.genesis, &refused[0], &refused[1], &f[0], &f[1]];
    let v = at_head(&w, &more, &list);
    assert_eq!(causes(&v), [CONFLICT]);
    assert_eq!(told(&v).offers, [REMOVE_OWN, reopen, out]);
    let v = at_head(&w, &w.m, &list);
    assert_eq!(causes(&v), [CONFLICT]);
    assert_eq!(told(&v).offers, [REMOVE_OWN]);
    let list = [&w.genesis, &unknown, &f[0], &f[1]];
    let v = at_head(&w, &w.o, &list);
    assert_eq!(causes(&v), ["update_required", CONFLICT]);
    assert_eq!(told(&v).offers, []);
}

/// The owner is the only one who could ever close the fork, and cannot yet.
#[test]
fn a_fork_waits_for_an_owner_whose_chain_waits() {
    let mut w = remade(world(), &[], |members| members.truncate(3));
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&w.o, 1, unknown);
    let f = forked(&w, |w| &w.r, 0xD87);
    let v = at_head(&w, &w.m, &[&w.genesis, &unknown, &f[0], &f[1]]);
    assert_eq!(causes(&v), ["update_required", CONFLICT]);
}

/// The fork of the first of an owner's two devices is the second's to close.
/// What its signer saw binds a plain closure, not one that closes a fork.
#[test]
fn an_owner_that_has_seen_the_fork_closes_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xD31);
    let mut seen = opd(g.entry_ref.entry_hash, 0xD33, vec![]);
    seen.seen_heads = vec![f[0].entry_ref];
    let by_o = w.log.append(&w.o, 1, seen.clone());
    let by_p = w.log.append(&w.p, 1, seen);
    let closing = [&[REMOVE][..], &close_fork(&f[0])].concat();
    for own in [&w.o, &w.p] {
        let v = at_head(&w, own, &[&g, &f[0], &f[1], &by_o, &by_p]);
        assert_eq!(causes(&v), [CONFLICT]);
        assert_eq!(told(&v).offers, closing);
    }
}

#[test]
fn the_other_device_of_the_only_owner_closes_its_fork() {
    let w = world();
    let more = second_device(&w.o);
    let w = remade(w, &[&more], |members| {
        members.truncate(3);
        members[0].devices.push(slot_of(&more));
    });
    let f = forked(&w, |w| &w.o, 0xD91);
    let list = [&w.genesis, &f[0], &f[1]];
    let v = at_head(&w, &more, &list);
    let [reopen, out] = close_fork(&f[0]);
    assert_eq!(causes(&v), [CONFLICT]);
    assert_eq!(told(&v).offers, [REMOVE, reopen, out]);
    let v = at_head(&w, &w.o, &list);
    assert_eq!(causes(&v), [CONFLICT]);
    assert_eq!(told(&v).offers, []);
}

/// Of three entries at one place one stands on another history: the other two
/// prove the fork, whatever the hashes.
#[test]
fn the_proof_takes_two_entries_over_the_same_one() {
    for op in 0..8 {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let mut other = w.log.clone();
        let _b1 = other.append(&w.m, 1, opd(mh, 0xDA0 + op, vec![]));
        let b2 = other.append(&w.m, 1, opd(mh, 0xDB0 + op, vec![]));
        let a1 = w.log.append(&w.m, 1, opd(mh, 0xDC0 + op, vec![]));
        let a2 = [0xDD0, 0xDE0].map(|n| w.log.sign(&w.m, 1, opd(mh, n + op, vec![])));
        for list in orders(&[&a2[0], &a2[1], &b2]) {
            let mut all = vec![&g, &a1];
            all.extend(list);
            let v = at_head(&w, &w.o, &all);
            // The third misses the one it stands on, unless the rules refuse
            // it: served first, it has the place.
            assert_eq!(causes(&v)[0], CONFLICT);
            assert_eq!(told(&v).offers.len(), 3);
        }
    }
}

/// A closure cuts no manifest of its level, so none ends a fork that holds one
/// (2a: only a new generation does), whatever else is at the place.
#[test]
fn a_fork_with_a_manifest_is_an_invalid_history() {
    for edits in [1, 2] {
        let mut w = world();
        let g = w.genesis.clone();
        let f = forked(&w, |w| &w.p, 0xDE1);
        let manifest = without(&w, &g, &w.r);
        let manifest = w.log.append(&w.p, 1, manifest);
        let mut list = vec![&manifest];
        list.extend(&f[..edits]);
        for order in orders(&list) {
            let whole = [&[&g][..], &order].concat();
            let v = at_head(&w, &w.o, &whole);
            assert_eq!(causes(&v), [INVALID]);
            assert_eq!(told(&v).offers, [REMOVE]);
        }
    }
}

/// Every other error is told beside a fork that can be closed.
#[test]
fn an_error_no_closure_ends_is_told_beside_a_fork() {
    let w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let f = forked(&w, |w| &w.r, 0xDF1);
    let both = |pins: Pins, list: &[&Signed]| {
        let mut all = vec![&g, &f[0], &f[1]];
        all.extend(list);
        let mut v = of(&w, &w.p, Some(pins), &all);
        v.reached_server_head();
        causes(&v)
    };
    let mut log = w.log.clone();
    let refused = log.append(&w.m, 1, without(&w, &g, &w.r));
    let mut start = Draft::control(
        entry::KIND_MANIFEST,
        g.entry.manifest_hash,
        g.entry.section.clone(),
    );
    start.op_id = Some(Uuid::from_u128(0xDF3));
    let start = LogBuilder::new(SPACE, 1).append(&w.p, 1, start);
    let mut log = w.log.clone();
    let b = log.sign(&w.m, 1, opd(mh, 0xDF5, vec![]));
    let a = log.append(&w.m, 1, opd(mh, 0xDF4, vec![]));
    assert_eq!(both(trusting(&w), &[&a]), [CONFLICT]);
    assert_eq!(both(trusting(&w), &[&refused]), [CONFLICT, INVALID]);
    assert_eq!(both(trusting(&w), &[&start]), [CONFLICT, INVALID]);
    // A fork below the history: a manifest closes `m`'s chain above it.
    let closing = log.append(&w.o, 1, next_manifest(&w, &g, |m| closes(m, a.entry_ref)));
    let list = [&a, &closing, &b];
    assert_eq!(both(trusting(&w), &list), [CONFLICT, INVALID]);
    // Another entry than the pinned one, and a pinned close that is refused.
    let pins = earlier(&w, vec![b.entry_ref]);
    assert_eq!(both(pins.clone(), &[&a]), [CONFLICT, INVALID]);
    let v = of(&w, &w.p, Some(pins), &[&g, &a]);
    assert_eq!(causes(&v), [INVALID]);
    assert_eq!(told(&v).missing, [b.entry_ref]);
    let mut pins = trusting(&w);
    let hash = refused.entry_ref.entry_hash;
    pins.generation_close = Some((hash, Finality::Final));
    let cut = both(pins, &[&refused]);
    assert_eq!(cut, [CONFLICT, INVALID]);
    let mut pins = trusting(&w);
    pins.generation_close = Some((f[0].entry_ref.entry_hash, Finality::Final));
    assert_eq!(both(pins, &[]), [CONFLICT, INVALID]);
}

/// A manifest past a fork stays an error once the fork is closed: a closure of
/// its own level does not cut it. A checkpoint there goes with the fork.
#[test]
fn only_a_manifest_past_a_fork_is_an_error_of_its_own() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let mut log = w.log.clone();
    let b = w.log.sign(&w.p, 1, opd(mh, 0xC02, vec![]));
    let a = log.append(&w.p, 1, opd(mh, 0xC01, vec![]));
    let manifest = next_manifest(&w, &g, |m| m.members[1].devices[0].chain_segment = 9);
    let manifest = log.clone().append(&w.p, 1, manifest);
    let mut section = first_point(&w);
    section.state_sha256 = [0x5A; 32];
    let section = Section::Checkpoint(section);
    let wrong = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = log.append(&w.p, 1, wrong.clone());
    let mended = mending(&w, &g, 3, &[a.clone(), b.clone()]);
    let mended = w.log.append(&w.o, 1, mended);
    for (past, told_then, told_after) in [
        (&manifest, vec![CONFLICT, INVALID], vec![INVALID]),
        (&point, vec![CONFLICT], vec![]),
    ] {
        let mut v = at_head(&w, &w.o, &[&g, &a, &b, past]);
        assert_eq!(causes(&v), told_then);
        give(&mut v, &w, &mended);
        let after = v.stop().map(|_| causes(&v)).unwrap_or_default();
        assert_eq!(after, told_after);
    }
    // One below the fork does not go with it.
    let mut log = LogBuilder::new(SPACE, 1);
    let first = log.append(&w.p, 1, wrong);
    let f = [0xC03, 0xC04].map(|op| log.sign(&w.p, 1, opd(mh, op, vec![])));
    let v = at_head(&w, &w.o, &[&g, &first, &f[0], &f[1]]);
    assert_eq!(causes(&v), [CONFLICT, INVALID]);
}

/// The last pinned manifest is here and the rules cut it, since the one it
/// stands on is gone: the server is behind, before its head too, and nothing
/// but the genesis acts.
#[test]
fn a_pinned_manifest_that_is_cut_tells_the_server_is_behind() {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let second = next_manifest(&w, &g, |_| {});
    let second = w.log.append(&w.o, 1, second);
    let third = next_manifest(&w, &second, |_| {});
    let third = w.log.append(&w.p, 1, third);
    let mut before = of(&w, &w.m, None, &[&g, &second, &third]);
    before.reached_server_head();
    let rival = next_manifest(&w, &g, |m| closes(m, start_of(&w.p)));
    let rival = w.log.append(&q, 1, rival);
    let list = [&g, &rival, &third];
    let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
    let new = of(&w, &w.m, None, &list);
    assert_eq!(new.outcome(&third.entry_ref), cut);
    let mut v = of(&w, &w.m, before.pins(), &list);
    for _ in 0..2 {
        for s in &list[1..] {
            assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Waiting));
        }
        assert_eq!(v.write_gate(), WriteGate::ManifestPending);
        assert_eq!(causes(&v)[0], "server_behind");
        assert_eq!(told(&v).missing, [second.entry_ref]);
        v.reached_server_head();
    }
}

/// Pins kept under other rules: they hold a manifest these rules drop, with
/// everything under it here. The stop names a cause all the same.
#[test]
fn a_pinned_manifest_the_rules_drop_is_a_cause_too() {
    let mut w = world();
    let g = w.genesis.clone();
    let second = next_manifest(&w, &g, |m| {
        m.members[3].devices.clear();
        closes(m, start_of(&w.p));
    });
    let second = w.log.append(&w.o, 1, second);
    let third = next_manifest(&w, &second, |_| {});
    let third = w.log.append(&w.p, 1, third);
    let mut pins = trusting(&w);
    pins.manifests.push((3, third.entry_ref.entry_hash));
    let v = of(&w, &w.m, Some(pins), &[&g, &second, &third]);
    assert_eq!(v.write_gate(), WriteGate::ManifestPending);
    assert_eq!(causes(&v), ["server_behind"]);
    assert!(told(&v).missing.is_empty());
}

/// A closure cuts the edit; the manifest it names is not here all the same.
#[test]
fn a_cut_entry_still_tells_of_the_manifest_that_is_missing() {
    let mut w = world();
    let g = w.genesis.clone();
    let hidden = w.log.append(&w.m, 1, next_manifest(&w, &g, |_| {}));
    let edit = opd(hidden.entry_ref.entry_hash, 0xD01, vec![]);
    let edit = w.log.append(&w.p, 1, edit);
    let rival = next_manifest(&w, &g, |m| {
        m.members[3].devices.clear();
        closes(m, start_of(&w.p));
    });
    let rival = w.log.append(&w.o, 1, rival);
    let mut v = of(&w, &w.m, None, &[&g, &edit, &rival]);
    let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
    assert_eq!(v.outcome(&edit.entry_ref), cut);
    assert_eq!(causes(&v), ["access_change_pending"]);
    assert_eq!(told(&v).missing, [edit.entry_ref]);
    v.reached_server_head();
    assert_eq!(causes(&v), ["access_change_pending", "change_missing"]);
    assert_eq!(told(&v).missing, [edit.entry_ref]);
}
