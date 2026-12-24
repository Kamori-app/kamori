//! What a cloud device may sign: the draft of a manifest and of a generation
//! close, checked before it is signed (2a «Запись при остановке»).

use super::batch::{give_batch, parts};
use super::stop::{at_head, causes, of, remade, second_device, slot_of, unknown_kind};
use super::withheld::{case, forked, mending, orders, withheld, without};
use super::*;

const STALE: Result<(), ErrorCode> = Err(ErrorCode::ManifestStale);
const NOT_PERMITTED: Result<(), ErrorCode> = Err(ErrorCode::ManifestChangeNotPermitted);

/// `draft` signed by `by` where its chain stands in `w`.
fn signed(w: &World, by: &Signer, draft: Draft) -> LogEntry {
    w.log.clone().sign(by, 1, draft).entry
}

fn check(v: &SpaceView, w: &World, by: &Signer, draft: Draft) -> Result<(), ErrorCode> {
    v.check_draft_manifest(&signed(w, by, draft), &w.certs)
}

/// A person who is not in the space yet.
fn newcomer() -> Signer {
    Signer::new(8, [0xE5; 32], Uuid::from_u128(0x70), &["pim"])
}

/// A world that knows the certificates of the drafts below.
fn wide(mut w: World) -> World {
    let more = [second_device(&w.m), newcomer(), w.m.reissued(|_| {})];
    w.certs.0.extend(more.map(|s| s.certificate));
    w
}

type Edit = fn(&World, &mut ManifestSection);

/// What gives somebody a right.
const ADDING: [(&str, Edit); 3] = [
    ("a device", |w, m| {
        let chain_segment = m.manifest_seq;
        let more = slot_of(&second_device(&w.m));
        m.members[1].devices.push(DeviceSlot {
            chain_segment,
            ..more
        });
    }),
    ("a person", |_, m| {
        let mut new = member([0xE5; 32], Role::Reader, &newcomer());
        new.devices[0].chain_segment = m.manifest_seq;
        m.members.push(new);
        set_epoch(&SPACE, m, m.key_epoch + 1);
    }),
    ("a role", |_, m| {
        m.members[2].sources[0].role = Role::Editor;
    }),
];

/// What gives nobody any.
const KEEPING: [(&str, Edit); 6] = [
    ("nothing", |_, _| {}),
    ("a person out", |w, m| {
        m.members.remove(2);
        m.closed_chains.push(closed_at(start_of(&w.r)));
        m.closed_chains.sort_by_key(|c| c.chain);
    }),
    ("a role down", |w, m| {
        m.members[1].sources[0].role = Role::Reader;
        closes(m, start_of(&w.m));
    }),
    ("a new segment", |w, m| closes(m, start_of(&w.r))),
    ("an epoch", |_, m| set_epoch(&SPACE, m, m.key_epoch + 1)),
    ("a certificate", |w, m| {
        let renewed = w.m.reissued(|_| {});
        m.members[1].devices[0].device_certificate_hash = renewed.certificate_hash;
    }),
];

fn closed_at(r: EntryRef) -> Closed {
    Closed {
        chain: r.chain,
        position: r.position,
        entry_hash: r.entry_hash,
        fork: None,
    }
}

/// What the check says of each change by `by` on top of `prev`.
fn all(
    v: &SpaceView,
    w: &World,
    by: &Signer,
    prev: &Signed,
    changes: &[(&'static str, Edit)],
) -> Vec<(&'static str, Result<(), ErrorCode>)> {
    let each = changes.iter().map(|(name, edit)| {
        let draft = next_manifest(w, prev, |m| edit(w, m));
        (*name, check(v, w, by, draft))
    });
    each.collect()
}

fn each(
    changes: &[(&'static str, Edit)],
    answer: Result<(), ErrorCode>,
) -> Vec<(&'static str, Result<(), ErrorCode>)> {
    changes.iter().map(|(name, _)| (*name, answer)).collect()
}

#[test]
fn a_draft_the_check_takes_applies() {
    let mut w = wide(world());
    let g = w.genesis.clone();
    let v = at_head(&w, &w.o, &[&g]);
    for (name, edit) in ADDING.iter().chain(&KEEPING) {
        let draft = next_manifest(&w, &g, |m| edit(&w, m));
        assert_eq!(check(&v, &w, &w.o, draft.clone()), Ok(()), "{name}");
        let next = w.log.sign(&w.o, 1, draft);
        let mut v = at_head(&w, &w.o, &[&g]);
        give(&mut v, &w, &next);
        let applied = Some(EntryOutcome::Applied);
        assert_eq!(v.outcome(&next.entry_ref), applied, "{name}");
        assert_eq!(v.write_gate(), WriteGate::Open, "{name}");
    }
}

#[test]
fn a_cloud_draft_is_checked_by_the_rules() {
    let w = wide(world());
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let v = at_head(&w, &w.o, &[&g]);
    // Not an owner's to do.
    let removal = without(&w, &g, &w.r);
    let not_his = Err(ErrorCode::LogAuthorNotPermitted);
    assert_eq!(check(&v, &w, &w.m, removal.clone()), not_his);
    // Another epoch with the same key, by number and commitment.
    let same = next_manifest(&w, &g, |m| m.key_epoch = 2);
    assert_eq!(check(&v, &w, &w.o, same), NOT_PERMITTED);
    // A certificate nobody gave, then given beside the draft.
    let stranger = Signer::new(9, [0xB2; 32], Uuid::from_u128(0x61), &["pim"]);
    let draft = next_manifest(&w, &g, |m| {
        m.members[1].devices.push(DeviceSlot {
            chain_segment: 2,
            ..slot_of(&stranger)
        });
    });
    let entry = signed(&w, &w.o, draft);
    let unknown = Err(ErrorCode::LogReferenceUnknown);
    assert_eq!(v.check_draft_manifest(&entry, &w.certs), unknown);
    let given = Certs(vec![stranger.certificate.clone()]);
    assert_eq!(v.check_draft_manifest(&entry, &given), Ok(()));
    // No manifest, and no trusted genesis.
    let op = signed(&w, &w.o, opd(gh, 0xA01, vec![]));
    let no_kind = Err(ErrorCode::LogKindNotAccepted);
    assert_eq!(v.check_draft_manifest(&op, &w.certs), no_kind);
    let entry = signed(&w, &w.o, removal);
    let blind = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None).unwrap();
    assert_eq!(blind.check_draft_manifest(&entry, &w.certs), unknown);
    // Of another space.
    let mut elsewhere = entry.clone();
    elsewhere.space_id = Uuid::from_u128(2);
    let refused = v.check_draft_manifest(&elsewhere, &w.certs);
    assert_eq!(refused, Err(ErrorCode::LogChainMismatch));
    // A newer writer's: this version cannot tell.
    let mut newer = entry;
    newer.ext.set(0x8007, vec![1]);
    let refused = v.check_draft_manifest(&newer, &w.certs);
    assert_eq!(refused, Err(ErrorCode::LogControlKindUnknown));
}

/// The place and the references the server asks for.
#[test]
fn a_cloud_draft_stands_where_the_server_takes_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let before = w.log.clone();
    let op = w.log.append(&w.o, 1, opd(gh, 0xA11, vec![]));
    let section = Section::Checkpoint(point_over(&w, 1, None, &[&op]));
    let point = Draft::control(entry::KIND_CHECKPOINT, gh, section);
    let point = w.log.append(&w.p, 1, point);
    let hash = Some(point.entry_ref.entry_hash);
    let v = at_head(&w, &w.o, &[&g, &op, &point]);
    let mut right = without(&w, &g, &w.r);
    right.checkpoint_ref = hash;
    assert_eq!(check(&v, &w, &w.o, right.clone()), Ok(()));
    // The place of the entry before it.
    let taken = before.clone().sign(&w.o, 1, right.clone());
    let refused = v.check_draft_manifest(&taken.entry, &w.certs);
    assert_eq!(refused, Err(ErrorCode::LogChainMismatch));
    // Past a place that is free.
    let mut log = w.log.clone();
    log.append(&w.o, 1, opd(gh, 0xA12, vec![]));
    let far = log.sign(&w.o, 1, right.clone());
    let refused = v.check_draft_manifest(&far.entry, &w.certs);
    assert_eq!(refused, Err(ErrorCode::LogChainMismatch));
    // Not the last checkpoint.
    let mut none = right.clone();
    none.checkpoint_ref = None;
    assert_eq!(check(&v, &w, &w.o, none), STALE);
    // A head that is not here, and one at another place.
    for wrong in [
        EntryRef {
            entry_hash: [0x66; 32],
            ..point.entry_ref
        },
        EntryRef {
            position: 2,
            ..point.entry_ref
        },
    ] {
        let mut seen = right.clone();
        seen.seen_heads = vec![point.entry_ref];
        assert_eq!(check(&v, &w, &w.o, seen.clone()), Ok(()));
        seen.seen_heads = vec![wrong];
        let unknown = Err(ErrorCode::LogReferenceUnknown);
        assert_eq!(check(&v, &w, &w.o, seen), unknown);
    }
    // An operation of the device that is in the log.
    let mut again = right.clone();
    again.op_id = Some(op.entry.op_id);
    let conflict = Err(ErrorCode::LogOpIdConflict);
    assert_eq!(check(&v, &w, &w.o, again), conflict);
    // Not on the last manifest.
    let second = w.log.append(&w.p, 1, {
        let mut next = next_manifest(&w, &g, |_| {});
        next.checkpoint_ref = hash;
        next
    });
    let v = at_head(&w, &w.o, &[&g, &op, &point, &second]);
    assert_eq!(check(&v, &w, &w.o, right), STALE);
    let mut over = without(&w, &second, &w.r);
    over.checkpoint_ref = hash;
    assert_eq!(check(&v, &w, &w.o, over), Ok(()));
}

/// A device that a manifest took out, and one past its own entry that the
/// rules refuse or that waits.
#[test]
fn a_draft_past_the_end_of_its_chain_is_refused() {
    let mut w = world();
    let g = w.genesis.clone();
    let out = without(&w, &g, &w.p);
    let out = w.log.append(&w.o, 1, out);
    let v = at_head(&w, &w.p, &[&g, &out]);
    let removal = without(&w, &out, &w.r);
    let refused = Err(ErrorCode::LogAuthorNotPermitted);
    assert_eq!(check(&v, &w, &w.p, removal), refused);
    // An edit of a reader is refused, and so is all that follows in its chain.
    let mh = out.entry_ref.entry_hash;
    let own = w.log.append(&w.r, 1, opd(mh, 0xA21, vec![]));
    let v = at_head(&w, &w.r, &[&g, &out, &own]);
    let leaving = next_manifest(&w, &out, |m| {
        let r = m.members.iter_mut().find(|x| x.role() == Role::Reader);
        r.unwrap().devices.clear();
        m.closed_chains.push(closed_at(own.entry_ref));
        m.closed_chains.sort_by_key(|c| c.chain);
    });
    assert_eq!(check(&v, &w, &w.r, leaving), refused);
    // An own entry that waits for a checkpoint: the manifest would wait too.
    let mut waits = opd(mh, 0xA22, vec![]);
    waits.checkpoint_ref = Some([0x78; 32]);
    let waits = w.log.append(&w.o, 1, waits);
    let v = of(&w, &w.o, None, &[&g, &out, &waits]);
    assert_eq!(v.write_gate(), WriteGate::Open);
    let removal = without(&w, &out, &w.r);
    let unknown = Err(ErrorCode::LogReferenceUnknown);
    assert_eq!(check(&v, &w, &w.o, removal), unknown);
}

/// The server lost the last entries of the device's own chain. A manifest signed
/// for their place, or past another entry in it, stops every device that pinned
/// them, for good: the lost ones go back first.
#[test]
fn a_device_signs_no_manifest_while_its_own_pinned_entry_is_not_here() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let edit = |log: &mut LogBuilder, op| log.append(&w.o, 1, opd(gh, op, vec![]));
    let one = edit(&mut w.log, 0xA41);
    let (mut whole, mut beside) = (w.log.clone(), w.log.clone());
    let lost = [0xA42, 0xA43].map(|op| edit(&mut whole, op));
    let other = [edit(&mut beside, 0xA44)];
    let removal = |log: &LogBuilder| log.clone().sign(&w.o, 1, without(&w, &g, &w.r));
    for (lost, there, log, cause) in [
        (&lost[..1], &[][..], &w.log, "server_behind"),
        (&lost[..], &[], &w.log, "server_behind"),
        (&lost[..1], &other[..], &beside, "history_invalid"),
        // The last one is here, the one under it is not.
        (&lost[..], &lost[1..], &w.log, "change_missing"),
    ] {
        let list: Vec<&Signed> = [&g, &one].into_iter().chain(lost).collect();
        let pins = at_head(&w, &w.o, &list).pins();
        let list: Vec<&Signed> = [&g, &one].into_iter().chain(there).collect();
        let mut v = of(&w, &w.o, pins.clone(), &list);
        let removal = removal(log);
        for _ in 0..2 {
            let refused = v.check_draft_manifest(&removal.entry, &w.certs);
            assert_eq!(refused, Err(ErrorCode::LogReferenceUnknown));
            v.reached_server_head();
        }
        assert_eq!(causes(&v), [cause]);
        assert_eq!(v.stop().unwrap().offers, []);
        // What it would do to another device.
        let mut v = of(&w, &w.m, pins, &list);
        give(&mut v, &w, &removal);
        v.reached_server_head();
        assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
    }
    // They are back.
    let list = [&g, &one, &lost[0], &lost[1]];
    let pins = at_head(&w, &w.o, &list).pins();
    let v = of(&w, &w.o, pins, &list);
    let checked = v.check_draft_manifest(&removal(&whole).entry, &w.certs);
    assert_eq!(checked, Ok(()));
}

/// Nor does an entry hold it back that a closure cuts: it goes on in its next
/// segment, and signs there where something else stops the space.
#[test]
fn a_device_whose_own_pinned_entry_is_cut_signs_in_its_next_segment() {
    let mut w = world();
    let g = w.genesis.clone();
    let lost = opd(g.entry_ref.entry_hash, 0xA45, vec![]);
    let lost = w.log.clone().append(&w.o, 1, lost);
    let pins = at_head(&w, &w.o, &[&g, &lost]).pins();
    let closing = next_manifest(&w, &g, |m| closes(m, g.entry_ref));
    let closing = w.log.append(&w.p, 1, closing);
    let mut tells = opd(closing.entry_ref.entry_hash, 0xA46, vec![]);
    tells.seen_heads = vec![EntryRef {
        position: 2,
        entry_hash: [0x66; 32],
        ..closing.entry_ref
    }];
    let tells = w.log.append(&w.m, 1, tells);
    let mut v = of(&w, &w.o, pins, &[&g, &closing, &tells]);
    v.reached_server_head();
    assert_eq!(causes(&v), ["change_missing"]);
    let removes = StopAction::RemoveAccess { own_only: false };
    assert_eq!(v.stop().unwrap().offers, [removes]);
    let removal = w.log.sign(&w.o, 2, without(&w, &closing, &w.r));
    let checked = v.check_draft_manifest(&removal.entry, &w.certs);
    assert_eq!(checked, Ok(()));
}

// A manifest waits: nothing is signed.

#[test]
fn no_draft_while_a_manifest_waits() {
    let k = case();
    let w = &k.w;
    let g = &w.genesis;
    let pins = at_head(w, &w.m, &[g, &k.o1, &k.c, &k.a, &k.x]).pins();
    let under = opd(k.x.entry_ref.entry_hash, 0xA31, vec![]);
    let under = w.log.clone().sign(&w.m, 1, under);
    let views = [
        // The manifest is here and waits for what it closes over.
        of(w, &w.r, None, &[g, &k.x, &k.o1, &k.a]),
        // An entry stands under one that is not here.
        of(w, &w.r, None, &[g, &k.o1, &k.c, &k.a, &under]),
        // The last pinned manifest is not among those the rules accept.
        of(w, &w.r, pins, &[g, &k.o1, &k.c, &k.a]),
    ];
    for mut v in views {
        for _ in 0..2 {
            assert_eq!(v.write_gate(), WriteGate::ManifestPending);
            // A device leaves by itself: the least there is to sign.
            let leaving = |checkpoint_ref| {
                let mut draft = next_manifest(w, g, |m| {
                    m.members[2].devices.clear();
                    m.closed_chains = vec![closed_at(start_of(&w.r))];
                });
                draft.checkpoint_ref = checkpoint_ref;
                draft
            };
            for point in [None, Some(k.c.entry_ref.entry_hash)] {
                assert_eq!(check(&v, w, &w.r, leaving(point)), STALE);
            }
            v.reached_server_head();
        }
        // Once it has all of them, on the last one.
        for s in [&k.o1, &k.c, &k.a, &k.x] {
            give(&mut v, w, s);
        }
        assert_eq!(v.write_gate(), WriteGate::Open);
        let mut draft = without(w, &k.x, &w.r);
        draft.checkpoint_ref = Some(k.c.entry_ref.entry_hash);
        let refused = Err(ErrorCode::LogAuthorNotPermitted);
        assert_eq!(check(&v, w, &w.r, draft.clone()), refused);
        let mut log = w.log.clone();
        log.advance(&k.x.entry_ref);
        let entry = log.sign(&w.p, 1, draft).entry;
        assert_eq!(v.check_draft_manifest(&entry, &w.certs), Ok(()));
    }
}

// The space is stopped: only what gives nobody a right.

/// Each kind of stop over the genesis alone, with what makes it.
pub(super) fn stops() -> [(World, Vec<Signed>); 3] {
    let mut held = wide(world());
    let [seen, _] = withheld(&mut held);
    let conflict = wide(world());
    let f = forked(&conflict, |w| &w.p, 0xA41);
    let mut newer = wide(world());
    let unknown = unknown_kind(&newer);
    let unknown = newer.log.append(&newer.p, 1, unknown);
    [
        (held, vec![seen]),
        (conflict, f.into()),
        (newer, vec![unknown]),
    ]
}

#[test]
fn a_stopped_space_takes_only_what_adds_no_rights() {
    for (w, list) in stops() {
        let g = &w.genesis;
        let mut given = vec![g];
        given.extend(&list);
        for order in orders(&given) {
            let v = at_head(&w, &w.o, &order);
            assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
            let got = all(&v, &w, &w.o, g, &ADDING);
            assert_eq!(got, each(&ADDING, NOT_PERMITTED), "{:?}", v.health());
            let got = all(&v, &w, &w.o, g, &KEEPING);
            assert_eq!(got, each(&KEEPING, Ok(())), "{:?}", v.health());
        }
        let v = at_head(&w, &w.o, &[g]);
        let got = all(&v, &w, &w.o, g, &ADDING);
        assert_eq!(got, each(&ADDING, Ok(())));
    }
}

/// A right given beside one taken is given all the same.
#[test]
fn a_removal_hides_no_added_right() {
    let (w, list) = &stops()[2];
    let g = &w.genesis;
    let v = at_head(w, &w.o, &[g, &list[0]]);
    for (name, edit) in ADDING {
        let draft = next_manifest(w, g, |m| {
            edit(w, m);
            m.members[1].devices.remove(0);
            m.closed_chains = vec![closed_at(start_of(&w.m))];
        });
        assert_eq!(check(&v, w, &w.o, draft), NOT_PERMITTED, "{name}");
    }
}

/// The rules accept the removal and the checkpoint, and the stop holds both
/// back: the next draft stands on them, not on what is applied.
#[test]
fn a_draft_stands_on_what_the_rules_accept_under_a_stop() {
    let mut w = wide(world());
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.m, 0xA51);
    let out = without(&w, &g, &w.r);
    let out = w.log.append(&w.p, 1, out);
    for order in orders(&[&f[0], &f[1], &out]) {
        let mut v = of(&w, &w.o, None, &[&g]);
        give_batch(&mut v, &w.certs, &parts(&order));
        v.reached_server_head();
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        let over = |prev| all(&v, &w, &w.o, prev, &KEEPING[4..5]);
        assert_eq!(over(&g), each(&KEEPING[4..5], STALE));
        assert_eq!(over(&out), each(&KEEPING[4..5], Ok(())));
        assert_eq!(all(&v, &w, &w.o, &out, &ADDING[..1])[0].1, NOT_PERMITTED);
    }
    // The person is out by the last manifest: back in is a right again.
    let v = at_head(&w, &w.o, &[&g, &f[0], &f[1], &out]);
    assert_eq!(v.outcome(&out.entry_ref), Some(EntryOutcome::Waiting));
    let back = next_manifest(&w, &out, |m| {
        let mut r = member([0xC3; 32], Role::Reader, &w.r);
        r.devices[0].chain_segment = 3;
        m.members.insert(2, r);
        set_epoch(&SPACE, m, 2);
    });
    assert_eq!(check(&v, &w, &w.o, back.clone()), NOT_PERMITTED);
    let v = at_head(&w, &w.o, &[&g, &out]);
    assert_eq!(check(&v, &w, &w.o, back), Ok(()));
    // The checkpoint comes after the stop too.
    let mut w = world();
    let mh = w.genesis.entry_ref.entry_hash;
    let unknown = unknown_kind(&w);
    let unknown = w.log.clone().append(&w.m, 1, unknown);
    let section = Section::Checkpoint(point_over(&w, 1, None, &[]));
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, section);
    let point = w.log.append(&w.p, 1, point);
    let v = at_head(&w, &w.o, &[&w.genesis, &unknown, &point]);
    assert_eq!(v.outcome(&point.entry_ref), Some(EntryOutcome::Waiting));
    let mut draft = without(&w, &w.genesis, &w.r);
    assert_eq!(check(&v, &w, &w.o, draft.clone()), STALE);
    draft.checkpoint_ref = Some(point.entry_ref.entry_hash);
    assert_eq!(check(&v, &w, &w.o, draft), Ok(()));
}

/// A manifest the rules refuse does not wait, nor does an edit under it: the
/// space is stopped, and an owner may still take people out.
#[test]
fn a_refused_manifest_does_not_wait_in_either_order() {
    let mut w = world();
    let g = w.genesis.clone();
    let bad = without(&w, &g, &w.r);
    let bad = w.log.append(&w.m, 1, bad);
    let under = opd(bad.entry_ref.entry_hash, 0xA61, vec![]);
    let under = w.log.append(&w.p, 1, under);
    for order in orders(&[&g, &bad, &under]) {
        let v = at_head(&w, &w.o, &order);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        assert_ne!(v.outcome(&bad.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(check(&v, &w, &w.o, without(&w, &g, &w.r)), Ok(()));
        assert_eq!(check(&v, &w, &w.o, without(&w, &bad, &w.p)), STALE);
        let got = all(&v, &w, &w.o, &g, &ADDING[2..]);
        assert_eq!(got, each(&ADDING[2..], NOT_PERMITTED));
    }
}

/// Two owners take each other out at one level, and the rules accept `x`. Who
/// applied `y` before it came knows of a pinned manifest that is not accepted,
/// and signs nothing (2a «Запись при остановке», (в)).
#[test]
fn a_draft_stands_on_the_accepted_one_of_two_rivals() {
    let (mut w, q) = world_with_q();
    let g = w.genesis.clone();
    let x = without(&w, &g, &w.p);
    let y = without(&w, &g, &w.o);
    let x = w.log.append(&w.o, 1, x);
    let y = w.log.append(&w.p, 1, y);
    let under = opd(y.entry_ref.entry_hash, 0xA62, vec![]);
    let under = w.log.append(&w.m, 1, under);
    let removal = |prev| without(&w, prev, &w.r);
    for order in orders(&[&x, &y, &under]) {
        let mut list = vec![&g];
        list.extend(&order);
        let mut batch = of(&w, &q, None, &[]);
        give_batch(&mut batch, &w.certs, &parts(&list));
        batch.reached_server_head();
        let at = |s: &Signed| list.iter().position(|o| o.entry_ref == s.entry_ref);
        let (gate, on_x) = if at(&x) < at(&y) {
            (WriteGate::SpaceStopped, Ok(()))
        } else {
            (WriteGate::ManifestPending, STALE)
        };
        for v in [at_head(&w, &q, &list), batch] {
            assert_eq!(v.write_gate(), gate);
            assert_eq!(check(&v, &w, &q, removal(&x)), on_x);
            assert_eq!(check(&v, &w, &q, removal(&y)), STALE);
            let raised = next_manifest(&w, &x, |m| {
                let r = m.members.iter_mut().find(|x| x.role() == Role::Reader);
                r.unwrap().sources[0].role = Role::Editor;
            });
            assert_eq!(check(&v, &w, &q, raised), on_x.and(NOT_PERMITTED));
        }
    }
}

/// A device taken out signs a manifest past its closure: dropped, and the gate
/// stays open.
#[test]
fn a_manifest_past_the_closure_of_its_signer_changes_nothing() {
    let mut w = wide(world());
    let g = w.genesis.clone();
    let out = without(&w, &g, &w.p);
    let out = w.log.append(&w.o, 1, out);
    let late = next_manifest(&w, &out, |m| drop(m.members.remove(1)));
    let late = w.log.append(&w.p, 1, late);
    for order in orders(&[&g, &out, &late]) {
        let v = at_head(&w, &w.o, &order);
        assert_eq!(v.write_gate(), WriteGate::Open);
        for (name, answer) in all(&v, &w, &w.o, &out, &ADDING[..1]) {
            assert_eq!(answer, Ok(()), "{name}");
        }
    }
}

// The signer's own fork.

/// Its manifest would stand past the fork and put that below the history: no
/// closure could end it then.
#[test]
fn a_device_with_a_fork_another_can_close_signs_no_manifest() {
    let w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.p, 0xA71);
    for (first, second) in [(&f[0], &f[1]), (&f[1], &f[0])] {
        let list = [&g, first, second];
        let v = at_head(&w, &w.p, &list);
        let mut log = w.log.clone();
        log.advance(&first.entry_ref);
        let own = log.sign(&w.p, 1, without(&w, &g, &w.r));
        let refused = v.check_draft_manifest(&own.entry, &w.certs);
        assert_eq!(refused, Err(ErrorCode::LogFork));
        // The other owner closes it, or takes somebody out first.
        let v = at_head(&w, &w.o, &list);
        assert_eq!(check(&v, &w, &w.o, mending(&w, &g, 3, &f)), Ok(()));
        assert_eq!(check(&v, &w, &w.o, without(&w, &g, &w.r)), Ok(()));
    }
}

#[test]
fn a_device_with_a_fork_nobody_can_close_takes_others_out() {
    let w = remade(world(), &[], |members| drop(members.pop()));
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.o, 0xA81);
    let v = at_head(&w, &w.o, &[&g, &f[0], &f[1]]);
    assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
    let mut log = w.log.clone();
    log.advance(&f[0].entry_ref);
    let own = log.sign(&w.o, 1, without(&w, &g, &w.r));
    assert_eq!(v.check_draft_manifest(&own.entry, &w.certs), Ok(()));
}

// The draft of a generation close.

/// A checkpoint by `by` over the genesis `g` and the close on it, not in the
/// log yet.
fn closing(w: &World, g: &Signed, by: &Signer) -> LogEntry {
    let mut log = w.log.clone();
    let mh = g.entry_ref.entry_hash;
    let section = Section::Checkpoint(point_over(w, 1, None, &[]));
    let point = log.append(by, 1, Draft::control(entry::KIND_CHECKPOINT, mh, section));
    log.sign(by, 1, close_of(g, &point)).entry
}

#[test]
fn a_close_is_signed_only_through_an_open_gate() {
    let w = world();
    let g = w.genesis.clone();
    let v = at_head(&w, &w.o, &[&g]);
    assert_eq!(v.check_draft_close(&closing(&w, &g, &w.o)), Ok(()));
    // Not an owner, not a close.
    let by_editor = v.check_draft_close(&closing(&w, &g, &w.m));
    assert_eq!(by_editor, Err(ErrorCode::LogAuthorNotPermitted));
    let no_kind = Err(ErrorCode::LogKindNotAccepted);
    let removal = signed(&w, &w.o, without(&w, &g, &w.r));
    assert_eq!(v.check_draft_close(&removal), no_kind);
    // Under each stop.
    for (w, list) in stops() {
        let mut all = vec![&w.genesis];
        all.extend(&list);
        let v = at_head(&w, &w.o, &all);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        assert_eq!(v.check_draft_close(&closing(&w, &g, &w.o)), no_kind);
    }
    // While a manifest waits, and over one that is not the last.
    let k = case();
    let g = &k.w.genesis;
    let v = of(&k.w, &k.w.o, None, &[g, &k.x]);
    assert_eq!(v.write_gate(), WriteGate::ManifestPending);
    assert_eq!(v.check_draft_close(&closing(&k.w, g, &k.w.o)), STALE);
    let mut w = w;
    let second = next_manifest(&w, &w.genesis, |_| {});
    let second = w.log.append(&w.p, 1, second);
    let v = at_head(&w, &w.o, &[&w.genesis, &second]);
    assert_eq!(v.check_draft_close(&closing(&w, &w.genesis, &w.o)), STALE);
    assert_eq!(v.check_draft_close(&closing(&w, &second, &w.o)), Ok(()));
}

/// The server lost an entry that the pins hold, and only the end of the read
/// tells it.
#[test]
fn a_close_is_signed_only_after_a_read_to_the_servers_head() {
    let w = world();
    let g = w.genesis.clone();
    let lost = opd(g.entry_ref.entry_hash, 0xA47, vec![]);
    let lost = w.log.clone().append(&w.m, 1, lost);
    let pins = at_head(&w, &w.o, &[&g, &lost]).pins();
    let close = closing(&w, &g, &w.o);
    let stopped = Err(ErrorCode::LogKindNotAccepted);
    for (pins, at_head) in [(None, Ok(())), (pins, stopped)] {
        let mut v = of(&w, &w.o, pins, &[&g]);
        assert_eq!(v.write_gate(), WriteGate::Open);
        let early = Err(ErrorCode::LogReferenceUnknown);
        assert_eq!(v.check_draft_close(&close), early);
        v.reached_server_head();
        assert_eq!(v.check_draft_close(&close), at_head);
    }
}

#[test]
fn a_closed_generation_takes_no_draft() {
    let mut w = world();
    let g = w.genesis.clone();
    let (op, point, close, _) = closed_first_generation(&mut w);
    let v = at_head(&w, &w.p, &[&g, &op, &point, &close]);
    assert_eq!(v.write_gate(), WriteGate::Open);
    let closed = Err(ErrorCode::GenerationClosed);
    let mut removal = without(&w, &g, &w.r);
    removal.checkpoint_ref = Some(point.entry_ref.entry_hash);
    assert_eq!(check(&v, &w, &w.p, removal), closed);
    assert_eq!(v.check_draft_close(&closing(&w, &g, &w.p)), closed);
}

/// A stop holds the close back, and the rules accept it all the same.
#[test]
fn a_close_held_back_by_a_stop_ends_the_generation() {
    let mut w = world();
    let g = w.genesis.clone();
    let f = forked(&w, |w| &w.p, 0xF31);
    let (op, point, close, _) = closed_first_generation(&mut w);
    let v = at_head(&w, &w.o, &[&g, &f[0], &f[1], &op, &point, &close]);
    assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
    assert_eq!(v.outcome(&close.entry_ref), Some(EntryOutcome::Waiting));
    let mut removal = without(&w, &g, &w.r);
    removal.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let closed = Err(ErrorCode::GenerationClosed);
    assert_eq!(check(&v, &w, &w.o, removal), closed);
}

#[test]
fn a_close_names_the_certificate_of_the_slot() {
    let w = world();
    let g = w.genesis.clone();
    let mut log = w.log.clone();
    let point = under(
        &g,
        entry::KIND_CHECKPOINT,
        Section::Checkpoint(point_over(&w, 1, None, &[])),
    );
    let point = log.append(&w.o, 1, point);
    let mut x = log.sign(&w.o, 1, close_of(&g, &point)).entry;
    let v = at_head(&w, &w.o, &[&g]);
    assert_eq!(v.check_draft_close(&x), Ok(()));
    x.device_certificate_hash = [9; 32];
    assert_eq!(
        v.check_draft_close(&x),
        Err(ErrorCode::LogAuthorNotPermitted)
    );
}

/// What the server compares of a close by itself: the space, the generation
/// and that it stands on a checkpoint.
#[test]
fn a_close_is_of_this_generation_and_names_a_checkpoint() {
    let mut w = world();
    let g = w.genesis.clone();
    let close = closing(&w, &g, &w.o);
    let v = at_head(&w, &w.o, &[&g]);
    assert_eq!(v.check_draft_close(&close), Ok(()));
    let mut other_space = close.clone();
    other_space.space_id = Uuid::from_u128(2);
    let mut other_generation = close.clone();
    other_generation.log_generation = 2;
    let mut no_point = close.clone();
    no_point.checkpoint_ref = None;
    let elsewhere = Err(ErrorCode::LogChainMismatch);
    assert_eq!(v.check_draft_close(&other_space), elsewhere);
    assert_eq!(v.check_draft_close(&other_generation), elsewhere);
    let regressed = Err(ErrorCode::LogReferenceRegressed);
    assert_eq!(v.check_draft_close(&no_point), regressed);
    // The place comes before the end of the generation, as on the server.
    let (op, point, end, _) = closed_first_generation(&mut w);
    let v = at_head(&w, &w.o, &[&g, &op, &point, &end]);
    assert_eq!(v.check_draft_close(&other_space), elsewhere);
    let closed = Err(ErrorCode::GenerationClosed);
    assert_eq!(v.check_draft_close(&close), closed);
}

/// A closure sent an own entry back to the queue: its op_id is free again.
#[test]
fn the_op_id_of_a_cut_entry_is_free() {
    let mut w = world();
    let g = w.genesis.clone();
    let cut = w
        .log
        .append(&w.o, 1, opd(g.entry_ref.entry_hash, 0xD1, vec![]));
    let closing = next_manifest(&w, &g, |m| closes(m, g.entry_ref));
    let closing = w.log.append(&w.p, 1, closing);
    let v = at_head(&w, &w.o, &[&g, &cut, &closing]);
    assert_eq!(
        v.outcome(&cut.entry_ref),
        Some(EntryOutcome::ReturnedToQueue)
    );
    let mut draft = without(&w, &closing, &w.r);
    draft.op_id = Some(Uuid::from_u128(0xD1));
    let draft = w.log.sign(&w.o, 2, draft);
    assert_eq!(v.check_draft_manifest(&draft.entry, &w.certs), Ok(()));
}

/// Generation 2 starts from an operation of `m`: another entry of that device
/// may not take its op_id, one of another device may.
#[test]
fn the_op_id_of_an_operation_of_the_base_is_taken() {
    let mut w = world();
    let (v, log, genesis, _) = cloud_generation_2(&mut w, &[0xD2]);
    let answer = |by: &Signer, op: u128| {
        let mut draft = next_manifest(&w, &genesis, |_| {});
        draft.op_id = Some(Uuid::from_u128(op));
        v.check_draft_manifest(&log.clone().sign(by, 1, draft).entry, &w.certs)
    };
    assert_eq!(answer(&w.m, 0xD2), Err(ErrorCode::LogOpIdConflict));
    assert_eq!(answer(&w.m, 0xD3), Ok(()));
    assert_eq!(answer(&w.o, 0xD2), Ok(()));
}

// The own store.

/// A device of the only account left an entry this version does not know, and
/// is lost: closing its segment is the way out, and nothing else is signed.
#[test]
fn a_stopped_own_store_lets_a_lost_device_out_and_nobody_in() {
    let w = world();
    let lost = second_device(&w.o);
    let mut w = remade(w, &[&lost], |members| {
        members.truncate(1);
        members[0].devices.push(slot_of(&lost));
    });
    let g = w.genesis.clone();
    let new = Signer::new(9, [0xA1; 32], Uuid::from_u128(0x71), &["pim"]);
    w.certs.0.push(new.certificate.clone());
    let unknown = unknown_kind(&w);
    let unknown = w.log.append(&lost, 1, unknown);
    let f = [0xA91, 0xA92].map(|op| {
        let draft = opd(g.entry_ref.entry_hash, op, vec![]);
        LogBuilder::new(SPACE, 1).sign(&lost, 1, draft)
    });
    let own = |list: &[&Signed]| {
        let pins = Pins::created(
            Profile::OwnStore,
            &g.entry,
            g.entry_ref.entry_hash,
            &[0xA1; 32],
        );
        let pins = Some(pins.unwrap());
        let mut v = sv(&w, Profile::OwnStore, Some(w.o.device_id()), pins);
        list.iter().for_each(|s| give(&mut v, &w, s));
        v.reached_server_head();
        v
    };
    let adding = next_manifest(&w, &g, |m| {
        m.members[0].devices.push(DeviceSlot {
            chain_segment: 2,
            ..slot_of(&new)
        });
        m.members[0].devices.sort_by_key(|d| d.device_id);
    });
    let out = next_manifest(&w, &g, |m| {
        m.members[0]
            .devices
            .retain(|d| d.device_id != lost.device_id());
        m.closed_chains = vec![closed_at(start_of(&lost))];
    });
    let sound = own(&[&g]);
    assert_eq!(sound.health(), SpaceHealth::Ok);
    assert_eq!(check(&sound, &w, &w.o, adding.clone()), Ok(()));
    assert_eq!(check(&sound, &w, &w.o, out.clone()), Ok(()));
    let stopped = own(&[&g, &unknown]);
    assert_eq!(stopped.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(check(&stopped, &w, &w.o, adding.clone()), NOT_PERMITTED);
    assert_eq!(check(&stopped, &w, &w.o, out), Ok(()));
    let close = closing(&w, &g, &w.o);
    assert_eq!(sound.check_draft_close(&close), Ok(()));
    let no_kind = Err(ErrorCode::LogKindNotAccepted);
    assert_eq!(stopped.check_draft_close(&close), no_kind);
    // A fork stops it too, and its closure ends it.
    let forked = own(&[&g, &f[0], &f[1]]);
    assert_eq!(
        forked.health(),
        SpaceHealth::IntegrityError(ErrorCode::LogFork)
    );
    assert_eq!(check(&forked, &w, &w.o, adding), NOT_PERMITTED);
    let mended = next_manifest(&w, &g, |m| {
        let start = start_of(&lost);
        let slot = m.members[0].devices.iter_mut();
        slot.filter(|d| d.device_id == lost.device_id())
            .for_each(|d| d.chain_segment = 2);
        m.closed_chains = vec![fork_closed(start.chain, 0, start.entry_hash, &f[0], &f[1])];
    });
    assert_eq!(check(&forked, &w, &w.o, mended), Ok(()));
    assert_eq!(forked.check_draft_close(&close), no_kind);
}
