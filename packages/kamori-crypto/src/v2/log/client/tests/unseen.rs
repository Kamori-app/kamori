//! No closure hides a manifest with a good signature that the rules did not
//! take: the write gate stays shut whatever cuts it, or what tells of it
//! (2a «Запись при остановке»).

use super::withheld::orders;
use super::*;

/// Over `prev`: `by` is taken out, its chain closed at `at`.
fn without(prev: &Signed, by: &Signer, at: EntryRef) -> Draft {
    own::nm(prev, |m| {
        let account = by.certificate.account_identity_hash;
        m.members.retain(|x| x.account_identity_hash != account);
        closes(m, at);
    })
}

/// The entries in this order, `proof` given as evidence: shut before the
/// server's head and at it.
fn shut(w: &World, order: &[&Signed], proof: Option<&Signed>) {
    let mut v = view(w);
    if let Some(s) = proof {
        v.ingest_evidence(&s.body, &s.signature, &w.certs).unwrap();
    }
    order.iter().for_each(|s| give(&mut v, w, s));
    assert_ne!(v.write_gate(), WriteGate::Open);
    v.reached_server_head();
    assert_ne!(v.write_gate(), WriteGate::Open);
    assert!(v.stop().is_some());
}

/// `o`, whom `p` takes out, closes `p`'s chain as forked: the revocation is
/// one of the two entries of the proof.
#[test]
fn a_fork_closure_does_not_hide_the_revocation_it_proves_with() {
    for complete in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let attempt = opd(g.entry_ref.entry_hash, 0xD01, vec![]);
        let attempt = w.log.sign(&w.p, 1, attempt);
        let mut revocation = without(&g, &w.o, g.entry_ref);
        if !complete {
            revocation.checkpoint_ref = Some([0x77; 32]);
        }
        let revocation = w.log.append(&w.p, 1, revocation);
        let start = start_of(&w.p);
        let closed = fork_closed(start.chain, 0, start.entry_hash, &attempt, &revocation);
        let rival = own::nm(&g, |m| {
            m.members[3].devices[0].chain_segment = 2;
            m.closed_chains.push(closed);
        });
        let rival = w.log.append(&w.o, 1, rival);
        for order in orders(&[&g, &attempt, &revocation, &rival]) {
            shut(&w, &order, None);
        }
        for order in orders(&[&g, &attempt, &rival]) {
            shut(&w, &order, Some(&revocation));
        }
    }
}

/// Nor does a closure under the fork that proves with other entries, or with
/// none: the revocation keeps the fork open.
#[test]
fn a_closure_under_a_fork_does_not_hide_the_revocation_there() {
    for (plain, complete) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let first = w.log.append(&w.p, 1, opd(mh, 0xD11, vec![]));
        let [a, b] = [0xD12, 0xD13].map(|op| w.log.sign(&w.p, 1, opd(mh, op, vec![])));
        let mut revocation = without(&g, &w.o, g.entry_ref);
        if !complete {
            revocation.checkpoint_ref = Some([0x77; 32]);
        }
        let revocation = w.log.append(&w.p, 1, revocation);
        let mut closed = fork_closed(chain_of(&w.p), 1, first.entry_ref.entry_hash, &a, &b);
        if plain {
            closed.fork = None;
        }
        let rival = own::nm(&g, |m| {
            m.members[3].devices[0].chain_segment = 2;
            m.closed_chains.push(closed);
        });
        let rival = w.log.append(&w.o, 1, rival);
        for order in orders(&[&a, &b, &revocation, &rival]) {
            let whole = [&[&g, &first][..], &order].concat();
            shut(&w, &whole, None);
        }
    }
}

/// The revocation waits for a checkpoint; `o` closes the generation below it.
#[test]
fn a_generation_close_does_not_hide_a_revocation_that_waits() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let section = first_point(&w);
    let mut revocation = without(&g, &w.o, g.entry_ref);
    revocation.checkpoint_ref = Some([0x77; 32]);
    let revocation = w.log.append(&w.p, 1, revocation);
    let draft = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let point = w.log.append(&w.o, 1, draft);
    let close = w.log.append(&w.o, 1, own::closed(mh, &point));
    for order in orders(&[&g, &revocation, &point, &close]) {
        shut(&w, &order, None);
    }
}

/// The server keeps a manifest back; what stands on it or names it tells so,
/// even past a closure of a rival.
#[test]
fn a_closure_does_not_hide_what_tells_of_a_manifest_not_here() {
    // An edit names the revocation; another one only waits past a gap.
    let mut w = world();
    let g = w.genesis.clone();
    let revocation = without(&g, &w.o, g.entry_ref);
    let revocation = w.log.append(&w.p, 1, revocation);
    let told = opd(revocation.entry_ref.entry_hash, 0xD02, vec![]);
    let told = w.log.append(&w.p, 1, told);
    let rival = without(&g, &w.p, start_of(&w.p));
    let rival = w.log.append(&w.o, 1, rival);
    let mh = g.entry_ref.entry_hash;
    w.log.append(&w.m, 1, opd(mh, 0xD03, vec![]));
    let gap = w.log.append(&w.m, 1, opd(mh, 0xD04, vec![]));
    for order in orders(&[&g, &told, &rival, &gap]) {
        shut(&w, &order, None);
    }
    // The revocation stands on a manifest that is not here.
    let mut w = world();
    let g = w.genesis.clone();
    let under = w.log.append(&w.m, 1, own::nm(&g, |_| {}));
    let revocation = without(&under, &w.o, g.entry_ref);
    let revocation = w.log.append(&w.p, 1, revocation);
    let rival = without(&g, &w.p, start_of(&w.p));
    let rival = w.log.append(&w.o, 1, rival);
    for order in orders(&[&g, &revocation, &rival]) {
        shut(&w, &order, None);
    }
}

/// A proof is read for the fork alone, but it tells of a manifest too: the one it
/// names, or itself. The gate opens again with that manifest in the log.
#[test]
fn a_fork_proof_tells_of_a_manifest_that_is_not_here() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let first = w.log.append(&w.m, 1, opd(mh, 0xD31, vec![]));
    let hidden = w.log.append(&w.o, 1, without(&g, &w.r, start_of(&w.r)));
    let named = hidden.entry_ref.entry_hash;
    let edit = w.log.append(&w.m, 1, opd(named, 0xD32, vec![]));
    for proof in [&edit, &hidden] {
        let pins = earlier(&w, vec![g.entry_ref]);
        let mut v = sv(&w, Profile::Cloud, None, Some(pins));
        for s in [&g, &first] {
            give(&mut v, &w, s);
        }
        let mut bad = proof.signature.clone();
        bad[9] ^= 1;
        v.ingest_evidence(&proof.body, &bad, &w.certs).unwrap();
        assert_eq!(v.write_gate(), WriteGate::Open);
        v.ingest_evidence(&proof.body, &proof.signature, &w.certs)
            .unwrap();
        for head in [false, true] {
            if head {
                v.reached_server_head();
            }
            assert_eq!(v.write_gate(), WriteGate::ManifestPending);
            let stop = v.stop().unwrap();
            assert_eq!(stop.causes[0], StopCause::AccessChangePending);
            assert_eq!(stop.causes.contains(&StopCause::ChangeMissing), head);
            assert_eq!(stop.missing, [proof.entry_ref]);
        }
        give(&mut v, &w, &hidden);
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.write_gate(), WriteGate::Open);
    }
}

/// One under a manifest that is here, a manifest that a closure of a lower level
/// cuts or that is the side of a fork, another start of the generation and an
/// entry of another space tell of none.
#[test]
fn a_fork_proof_that_tells_of_no_manifest_leaves_the_gate_open() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let side = w.log.sign(&w.m, 1, own::nm(&g, |_| {}));
    let edit = w.log.append(&w.m, 1, opd(mh, 0xD33, vec![]));
    let twin = w.log.sign(&w.m, 1, opd(mh, 0xD35, vec![]));
    let taken_out = w.log.append(&w.o, 1, without(&g, &w.p, start_of(&w.p)));
    let late = w
        .log
        .append(&w.p, 1, without(&taken_out, &w.r, start_of(&w.r)));
    let mut start = g.clone();
    let Section::Manifest(other) = &mut start.entry.section else {
        unreachable!()
    };
    other.members.truncate(1);
    let start = Draft::control(
        entry::KIND_MANIFEST,
        g.entry.manifest_hash,
        start.entry.section,
    );
    let start = LogBuilder::new(SPACE, 1).append(&w.m, 1, start);
    let mut elsewhere = LogBuilder::new(Uuid::from_u128(2), 1);
    let elsewhere = elsewhere.append(&w.m, 1, opd([0x77; 32], 0xD34, vec![]));
    let mut v = view(&w);
    for s in [&side, &twin, &late, &start, &elsewhere] {
        v.ingest_evidence(&s.body, &s.signature, &w.certs).unwrap();
    }
    for s in [&g, &edit, &taken_out] {
        give(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.write_gate(), WriteGate::Open);
    assert!(v.stop().is_none());
}

/// A newer writer's revocation is judged by itself, not by an entry its chain
/// holds before it that this version refuses: an edit or a checkpoint of
/// another epoch.
#[test]
fn a_refused_entry_does_not_hide_a_newer_writers_revocation_above_it() {
    for way in 0..3 {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let mut refused = if way == 0 {
            opd(mh, 0xD21, vec![])
        } else {
            let section = Section::Checkpoint(first_point(&w));
            Draft::control(entry::KIND_CHECKPOINT, mh, section)
        };
        refused.key_epoch = 7;
        let refused = w.log.append(&w.p, 1, refused);
        let mut revocation = without(&g, &w.o, g.entry_ref);
        revocation.ext.set(0x8007, vec![1]);
        if way == 2 {
            revocation.checkpoint_ref = Some(refused.entry_ref.entry_hash);
        }
        let revocation = w.log.append(&w.p, 1, revocation);
        for order in orders(&[&g, &refused, &revocation]) {
            shut(&w, &order, None);
        }
    }
}

/// Cut by a closure of a lower level, or refused itself (nobody opened its
/// segment), it stops nothing over a refused entry either (2b M-4).
#[test]
fn a_newer_writers_manifest_that_is_refused_itself_stops_nothing() {
    for revoked in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let (by, segment) = if revoked { (&w.p, 1) } else { (&w.m, 2) };
        let mut edit = opd(g.entry_ref.entry_hash, 0xD22, vec![]);
        edit.key_epoch = 7;
        let edit = w.log.append(by, segment, edit);
        let taken_out = w.log.append(&w.o, 1, without(&g, &w.p, start_of(&w.p)));
        let mut newer = without(&taken_out, &w.r, start_of(&w.r));
        newer.ext.set(0x8007, vec![1]);
        let newer = w.log.append(by, segment, newer);
        for order in orders(&[&g, &edit, &taken_out, &newer]) {
            let mut v = view(&w);
            order.iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.health(), SpaceHealth::Ok, "revoked {revoked}");
            assert_eq!(v.write_gate(), WriteGate::Open, "revoked {revoked}");
        }
    }
}

/// An honest device may have signed two entries for one place (P08). The one
/// the server does not give is what the revocation stands on: given the other,
/// a newer writer's revocation waits, as past a gap. One that a closure of a
/// lower level cuts is only dropped.
#[test]
fn another_entry_below_does_not_hide_a_newer_writers_revocation() {
    for revoked in [false, true] {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let attempt = w.log.sign(&w.p, 1, opd(mh, 0xD25, vec![]));
        w.log.append(&w.p, 1, opd(mh, 0xD26, vec![]));
        let taken_out = w.log.append(&w.o, 1, without(&g, &w.p, start_of(&w.p)));
        let mut newer = without(&g, &w.o, g.entry_ref);
        if revoked {
            newer = without(&taken_out, &w.r, start_of(&w.r));
        }
        newer.ext.set(0x8007, vec![1]);
        let newer = w.log.append(&w.p, 1, newer);
        if !revoked {
            for order in orders(&[&g, &attempt, &newer]) {
                shut(&w, &order, None);
            }
            continue;
        }
        for order in orders(&[&g, &attempt, &taken_out, &newer]) {
            let mut v = view(&w);
            order.iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
            assert_eq!(v.outcome(&newer.entry_ref), cut);
            assert_eq!(v.write_gate(), WriteGate::Open);
        }
    }
}

/// No other entry is missing under one that names no start of its chain, or an
/// entry of another chain: the rules refuse it, and it stops nothing.
#[test]
fn a_newer_writers_manifest_on_nothing_of_its_chain_is_refused() {
    for first in [true, false] {
        let mut w = world();
        let g = w.genesis.clone();
        let mh = g.entry_ref.entry_hash;
        let elsewhere = w.log.append(&w.m, 1, opd(mh, 0xD27, vec![]));
        let below = w.log.append(&w.p, 1, opd(mh, 0xD28, vec![]));
        let (position, entry_hash) = match first {
            true => (0, [0x77; 32]),
            false => (1, elsewhere.entry_ref.entry_hash),
        };
        w.log.advance(&EntryRef {
            position,
            entry_hash,
            ..below.entry_ref
        });
        let mut newer = without(&g, &w.o, g.entry_ref);
        newer.ext.set(0x8007, vec![1]);
        let newer = w.log.append(&w.p, 1, newer);
        let mut list = vec![&g, &elsewhere, &newer];
        if !first {
            list.push(&below);
        }
        for order in orders(&list) {
            let mut v = view(&w);
            order.iter().for_each(|s| give(&mut v, &w, s));
            let refused = Some(EntryOutcome::Rejected(ErrorCode::LogChainMismatch));
            assert_eq!(v.outcome(&newer.entry_ref), refused);
            assert_eq!(v.write_gate(), WriteGate::Open);
        }
    }
}

/// The own store has no server to hold the other entry back: it refuses a
/// newer writer's manifest there. One that this version reads waits: the file under
/// it is late, and with that one there is a fork.
#[test]
fn another_entry_below_refuses_a_manifest_in_the_own_store() {
    // Right below it, or under one more entry that stands on it.
    for (newer, between) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let attempt = w.log.sign(&w.b, 1, opd(mh, 0xD25, vec![]));
        w.log.append(&w.b, 1, opd(mh, 0xD26, vec![]));
        let more = between.then(|| w.log.append(&w.b, 1, opd(mh, 0xD29, vec![])));
        let mut next = own::nm(&g, |_| {});
        if newer {
            next.ext.set(0x8007, vec![1]);
        }
        let next = w.log.append(&w.b, 1, next);
        let list: Vec<&Signed> = [&attempt, &next].into_iter().chain(&more).collect();
        let should = match newer {
            true => (
                EntryOutcome::Rejected(ErrorCode::LogChainMismatch),
                SpaceHealth::Ok,
            ),
            false => (EntryOutcome::Waiting, SpaceHealth::Syncing),
        };
        for order in orders(&list) {
            let mut v = own::ov(None, None);
            own::gv(&mut v, &w, &g);
            order.iter().for_each(|s| own::gv(&mut v, &w, s));
            assert_eq!(v.outcome(&next.entry_ref), Some(should.0), "newer {newer}");
            assert_eq!(v.health(), should.1, "newer {newer}");
        }
    }
}

/// Nor does a refused entry hide an unknown control kind above it.
#[test]
fn a_refused_entry_does_not_hide_an_unknown_control_kind_above_it() {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let mut edit = opd(mh, 0xD23, vec![]);
    edit.key_epoch = 7;
    let edit = w.log.append(&w.p, 1, edit);
    let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let unknown = w.log.append(&w.p, 1, unknown);
    for order in orders(&[&g, &edit, &unknown]) {
        shut(&w, &order, None);
    }
}

/// The own store has no gate: it stops until an update.
#[test]
fn a_refused_entry_does_not_hide_a_newer_writers_manifest_in_the_own_store() {
    for (way, revoked) in (0..3).flat_map(|way| [(way, false), (way, true)]) {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let mut refused = if way != 1 {
            opd(mh, 0xD21, vec![])
        } else {
            let chains = [&w.a, &w.b, &w.c].map(|s| own::ch(s, 1));
            own::cpd(mh, own::pt(&w.log, &chains, 1, None, &[]), None)
        };
        refused.key_epoch = 7;
        let refused = w.log.append(&w.b, 1, refused);
        let [b, c] = [&w.b, &w.c].map(|s| own::ch(s, 1));
        let closing = w.log.append(&w.a, 1, own::revoking(&g, b, own::gen0(&b)));
        let under = if revoked { &closing } else { &g };
        // A manifest that applies over the refused entry holds nothing either.
        let taken = (way == 2).then(|| w.log.append(&w.b, 1, own::nm(&g, |_| {})));
        let mut newer = own::revoking(under, c, own::gen0(&c));
        newer.ext.set(0x8007, vec![1]);
        let newer = w.log.append(&w.b, 1, newer);
        let mut list = vec![&refused, &newer];
        list.extend(&taken);
        let mut health = SpaceHealth::StoppedUntilUpdate;
        if revoked {
            list.push(&closing);
            health = SpaceHealth::Ok;
        }
        for order in orders(&list) {
            let mut v = own::ov(None, None);
            own::gv(&mut v, &w, &g);
            order.iter().for_each(|s| own::gv(&mut v, &w, s));
            assert_eq!(v.health(), health, "way {way}, revoked {revoked}");
        }
    }
}

/// What this version cannot read may lie refused below it too, alone or over a
/// refused edit: both profiles stop over the same log, as with nothing below.
/// Only the cloud has a gate for that (2a «Запись при остановке»).
#[test]
fn a_refused_unreadable_entry_hides_nothing_above_it_in_either_profile() {
    let unknown = |mh| Draft::control(0x83, mh, Section::UnknownControl(vec![]));
    let tagged = |mut draft: Draft| {
        draft.ext.set(0x8007, vec![1]);
        draft
    };
    for (below, revocation) in (0..5).flat_map(|b| [(b, true), (b, false)]) {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let mut refused = match below {
            0 => vec![],
            1 => vec![opd(mh, 0xD31, vec![])],
            2 => vec![unknown(mh)],
            3 => vec![tagged(own::nm(&g, |_| {}))],
            _ => vec![opd(mh, 0xD31, vec![]), unknown(mh)],
        };
        refused.iter_mut().for_each(|d| d.key_epoch = 7);
        let refused: Vec<Signed> = refused
            .into_iter()
            .map(|d| w.log.append(&w.b, 1, d))
            .collect();
        let c = own::ch(&w.c, 1);
        let top = match revocation {
            true => tagged(own::revoking(&g, c, own::gen0(&c))),
            false => unknown(mh),
        };
        let top = w.log.append(&w.b, 1, top);
        let list: Vec<&Signed> = refused.iter().chain([&top]).collect();
        for order in orders(&list) {
            for profile in [Profile::Cloud, Profile::OwnStore] {
                let pins = Some(own::created());
                let mut v = SpaceView::new(profile, SPACE, 1, [0; 32], None, None, pins).unwrap();
                own::gv(&mut v, &w, &g);
                order.iter().for_each(|s| own::gv(&mut v, &w, s));
                let what = format!("{profile:?}, below {below}, revocation {revocation}");
                for _ in 0..2 {
                    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate, "{what}");
                    let waits = Some(EntryOutcome::Waiting);
                    assert_eq!(v.outcome(&top.entry_ref), waits, "{what}");
                    if profile == Profile::Cloud {
                        assert_ne!(v.write_gate(), WriteGate::Open, "{what}");
                    }
                    v.reached_server_head();
                }
            }
        }
    }
}

/// A manifest that waits below it is not refused, so nothing above it is: all
/// of them wait.
#[test]
fn a_manifest_that_waits_below_leaves_a_newer_writers_one_waiting() {
    for refused in [true, false] {
        let mut w = own::ow();
        let g = w.g.clone();
        let mut edit = opd(g.entry_ref.entry_hash, 0xD32, vec![]);
        edit.key_epoch = if refused { 7 } else { 1 };
        let edit = w.log.append(&w.b, 1, edit);
        let mut waits = own::nm(&g, |_| {});
        waits.checkpoint_ref = Some([0x77; 32]);
        let waits = w.log.append(&w.b, 1, waits);
        let mut newer = own::nm(&g, |_| {});
        newer.ext.set(0x8007, vec![1]);
        let newer = w.log.append(&w.b, 1, newer);
        for order in orders(&[&edit, &waits, &newer]) {
            let mut v = own::ov(None, None);
            own::gv(&mut v, &w, &g);
            order.iter().for_each(|s| own::gv(&mut v, &w, s));
            for s in [&waits, &newer] {
                assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Waiting));
            }
            assert_eq!(v.health(), SpaceHealth::Syncing);
        }
    }
}

/// A refused manifest before it holds its author's chain (2a «Развилка
/// составов», rule 1), a newer writer's manifest as any other.
#[test]
fn a_refused_manifest_holds_a_newer_writers_one_in_the_own_store() {
    // An unreadable entry between the two is held as well, and changes nothing.
    for between in [false, true] {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let edit = w.log.append(&w.b, 1, opd(mh, 0xD24, vec![]));
        let mut again = own::nm(&g, |_| {});
        again.op_id = Some(Uuid::from_u128(0xD24));
        let mut list = vec![edit, w.log.append(&w.b, 1, again)];
        if between {
            let unknown = Draft::control(0x83, mh, Section::UnknownControl(vec![]));
            list.push(w.log.append(&w.b, 1, unknown));
        }
        let mut newer = own::nm(&g, |_| {});
        newer.ext.set(0x8007, vec![1]);
        list.push(w.log.append(&w.b, 1, newer));
        for order in orders(&list.iter().collect::<Vec<_>>()) {
            let mut v = own::ov(None, None);
            own::gv(&mut v, &w, &g);
            order.iter().for_each(|s| own::gv(&mut v, &w, s));
            for s in &list[1..] {
                let refused = Some(EntryOutcome::Rejected(ErrorCode::LogOpIdConflict));
                assert_eq!(v.outcome(&s.entry_ref), refused);
            }
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}

/// The own store: of two closures of a chain the lower one stands before its
/// first entry, and what is above it is no fork, whichever entry is served
/// first or has the smaller hash.
#[test]
fn a_closure_before_the_first_entry_is_the_lowest() {
    for op in 0..4 {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let other = w.log.sign(&w.c, 1, opd(mh, 0xA10 + op, vec![]));
        let first = w.log.append(&w.c, 1, opd(mh, 0xA01, vec![]));
        let second = w.log.append(&w.c, 1, opd(mh, 0xA02, vec![]));
        let chain = own::ch(&w.c, 1);
        let low = own::revoking(&g, chain, own::gen0(&chain));
        let low = w.log.append(&w.a, 1, low);
        let high = own::revoking(&g, chain, second.entry_ref);
        let high = w.log.append(&w.b, 1, high);
        for order in orders(&[&first, &other, &second, &low, &high]) {
            let mut v = own::ov(None, None);
            own::gv(&mut v, &w, &g);
            order.iter().for_each(|s| own::gv(&mut v, &w, s));
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}

/// A checkpoint that replaces a prefix comes from a version after this one
/// (4Б). The rules here cannot read it, so what its author and others write
/// over it is held until an update and not lost without a word. A manifest of
/// this version over it is no error of the server either.
#[test]
fn a_checkpoint_that_replaces_a_prefix_waits_for_an_update() {
    for profile in [Profile::Cloud, Profile::OwnStore] {
        for (manifest, named) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut w = own::ow();
            let g = w.g.clone();
            let mh = g.entry_ref.entry_hash;
            let chains = [&w.a, &w.b, &w.c].map(|s| own::ch(s, 1));
            let mut section = own::pt(&w.log, &chains, 1, None, &[]);
            section.replaces_prefix = 1;
            let point = w.log.append(&w.b, 1, own::cpd(mh, section, None));
            let edit = w.log.append(&w.b, 1, opd(mh, 0xD41, vec![]));
            let mut over = opd(mh, 0xD42, vec![opref(&w.b, 0xD41)]);
            // The author read the checkpoint, and names it (2a).
            over.checkpoint_ref = named.then_some(point.entry_ref.entry_hash);
            let mut list = vec![&g, &point, &edit];
            let over = w.log.append(&w.c, 1, over);
            list.push(&over);
            let next = manifest.then(|| w.log.append(&w.b, 1, own::nm(&g, |_| {})));
            list.extend(&next);
            let pins = Some(own::created());
            let mut v = SpaceView::new(profile, SPACE, 1, [0; 32], None, None, pins).unwrap();
            list.iter().for_each(|s| own::gv(&mut v, &w, s));
            let what = format!("{profile:?}, manifest {manifest}, named {named}");
            for _ in 0..2 {
                assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate, "{what}");
                for s in &list[1..] {
                    let waits = Some(EntryOutcome::Waiting);
                    assert_eq!(v.outcome(&s.entry_ref), waits, "{what}");
                }
                if profile == Profile::Cloud {
                    assert_ne!(v.write_gate(), WriteGate::Open, "{what}");
                    let causes = v.stop().expect("a stop").causes;
                    assert_eq!(causes, [StopCause::UpdateRequired], "{what}");
                }
                v.reached_server_head();
            }
        }
    }
}

/// Its author must be an owner all the same: a writer's one is refused and
/// stops nothing.
#[test]
fn a_writers_checkpoint_that_replaces_a_prefix_stops_nothing() {
    let mut w = world();
    let g = w.genesis.clone();
    let mut section = first_point(&w);
    section.replaces_prefix = 1;
    let mh = g.entry_ref.entry_hash;
    let point = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(section));
    let point = w.log.append(&w.m, 1, point);
    let mut v = view(&w);
    give(&mut v, &w, &g);
    give(&mut v, &w, &point);
    v.reached_server_head();
    let refused = EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted);
    assert_eq!(v.outcome(&point.entry_ref), Some(refused));
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.write_gate(), WriteGate::Open);
}

/// What waits because it names an entry that waits for an update waits for
/// that alone: the server gave it all, and is not blamed at its head.
#[test]
fn what_names_an_unreadable_entry_waits_for_the_update_too() {
    for way in 0..3 {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let point = replacing_point(&mut w);
        let hash = point.entry_ref.entry_hash;
        // `c` names the checkpoint; the last entry names only the one of `c`.
        let first = match way {
            0 => opd(mh, 0xD51, vec![]),
            1 => own::nm(&g, |_| {}),
            _ => {
                let chains = [&w.a, &w.b, &w.c].map(|s| own::ch(s, 1));
                own::cpd(mh, own::pt(&w.log, &chains, 2, Some(hash), &[]), None)
            }
        };
        let first = w.log.append(&w.c, 1, naming(first, hash));
        let on = first.entry_ref.entry_hash;
        let (by, last) = match way {
            // As the one before it, as its manifest, as its checkpoint.
            0 => (&w.c, opd(mh, 0xD52, vec![])),
            1 => (&w.a, opd(on, 0xD52, vec![])),
            _ => (&w.a, naming(opd(mh, 0xD52, vec![]), on)),
        };
        let last = w.log.append(by, 1, last);
        for order in orders(&[&g, &point, &first, &last]) {
            let stop = at_the_head(&w, &order, SpaceHealth::StoppedUntilUpdate);
            assert_eq!(stop.causes, [StopCause::UpdateRequired], "way {way}");
            assert_eq!(stop.missing, [], "way {way}");
        }
    }
}

/// But the server is blamed for what it does keep back, whether or not the
/// entry that tells of it names an unreadable one as well.
#[test]
fn an_unreadable_entry_does_not_hide_what_the_server_keeps_back() {
    for (way, named) in (0..5).flat_map(|way| [(way, false), (way, true)]) {
        let mut w = own::ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let point = replacing_point(&mut w);
        let kept = w.log.append(&w.c, 1, opd(mh, 0xD61, vec![]));
        let mut edit = opd(mh, 0xD62, vec![]);
        let (by, mut tells) = match way {
            // Past a gap.
            0 => (&w.c, edit),
            // A head it saw.
            1 => {
                edit.seen_heads = vec![kept.entry_ref];
                (&w.a, edit)
            }
            // Its manifest, and the one under that.
            2 => (&w.a, opd([0x77; 32], 0xD62, vec![])),
            3 => (&w.a, own::nm(&not_here(&g), |_| {})),
            // The anchor of a closure.
            _ => (&w.a, own::revoking(&g, own::ch(&w.c, 1), kept.entry_ref)),
        };
        if named {
            tells.checkpoint_ref = Some(point.entry_ref.entry_hash);
        }
        let tells = w.log.append(by, 1, tells);
        let told = match way {
            2 | 3 => tells.entry_ref,
            _ => kept.entry_ref,
        };
        for order in orders(&[&g, &point, &tells]) {
            blamed(&w, &order, told, &format!("way {way}, named {named}"));
        }
    }
}

/// Nor does an entry that names an unreadable one through another hide it.
#[test]
fn what_stands_on_an_unreadable_entry_may_lack_another_one() {
    // The entry before it names the unreadable one; its checkpoint is not here.
    let mut w = own::ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let point = replacing_point(&mut w);
    let hash = point.entry_ref.entry_hash;
    let first = naming(opd(mh, 0xD71, vec![]), hash);
    let first = w.log.append(&w.c, 1, first);
    let last = naming(opd(mh, 0xD72, vec![]), [0x77; 32]);
    let last = w.log.append(&w.c, 1, last);
    for order in orders(&[&g, &point, &first, &last]) {
        blamed(&w, &order, last.entry_ref, "a checkpoint");
    }
    // Its manifest is here and cut, and the one under that is not here.
    let mut w = own::ow();
    let point = replacing_point(&mut w);
    let lost = w.log.sign(&w.b, 1, own::nm(&g, |_| {}));
    let cut = w.log.append(&w.c, 1, own::nm(&lost, |_| {}));
    let c = own::ch(&w.c, 1);
    let closing = w.log.append(&w.a, 1, own::revoking(&g, c, own::gen0(&c)));
    let last = naming(opd(cut.entry_ref.entry_hash, 0xD73, vec![]), hash);
    let last = w.log.append(&w.a, 1, last);
    for order in orders(&[&g, &point, &cut, &closing, &last]) {
        blamed(&w, &order, cut.entry_ref, "a manifest");
    }
}

/// The cloud's view of [`own::ow`] at the server's head, after `list`.
fn at_the_head(w: &own::Ow, list: &[&Signed], health: SpaceHealth) -> SpaceStop {
    let pins = Some(own::created());
    let mut v = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, pins).unwrap();
    list.iter().for_each(|s| own::gv(&mut v, w, s));
    v.reached_server_head();
    assert_eq!(v.health(), health);
    v.stop().expect("a stop")
}

/// The update is told first, and that the server keeps `missing` back.
fn blamed(w: &own::Ow, list: &[&Signed], missing: EntryRef, what: &str) {
    let stop = at_the_head(w, list, SpaceHealth::Withheld);
    assert_eq!(stop.causes[0], StopCause::UpdateRequired, "{what}");
    let last = stop.causes.last();
    assert_eq!(last, Some(&StopCause::ChangeMissing), "{what}");
    assert_eq!(stop.missing, [missing], "{what}");
}

/// A manifest like `g` that nobody gives.
fn not_here(g: &Signed) -> Signed {
    let mut lost = g.clone();
    lost.entry_ref.entry_hash = [0x77; 32];
    lost
}

/// `b`'s checkpoint of a version after this one, right over the genesis.
fn replacing_point(w: &mut own::Ow) -> Signed {
    let chains = [&w.a, &w.b, &w.c].map(|s| own::ch(s, 1));
    let mut section = own::pt(&w.log, &chains, 1, None, &[]);
    section.replaces_prefix = 1;
    let mh = w.g.entry_ref.entry_hash;
    w.log.append(&w.b, 1, own::cpd(mh, section, None))
}

/// `draft` by an author who read the checkpoint `point`.
fn naming(mut draft: Draft, point: [u8; 32]) -> Draft {
    draft.checkpoint_ref = Some(point);
    draft
}
