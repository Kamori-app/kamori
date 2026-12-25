//! The place of the next entry this device signs: what the view refuses, that
//! an honest server takes the rest, and which heads the entry names.

use super::batch::{give_batch, parts};
use super::draft::stops;
use super::stop::{at_head, of, remade, unknown_kind};
use super::withheld::{case, forked, without};
use super::*;
use crate::v2::log::bounds::SEEN_HEADS_MAX;

const OP: u8 = entry::KIND_OPERATION;
const MANIFEST: u8 = entry::KIND_MANIFEST;
const POINT: u8 = entry::KIND_CHECKPOINT;

/// The entry of `by` at the place `at` of generation 1, signed.
fn signed_at(by: &Signer, at: &NextEntry, op: u128, what: Draft) -> Signed {
    signed_in(1, by, at, op, what)
}

fn signed_in(log_generation: u32, by: &Signer, at: &NextEntry, op: u128, what: Draft) -> Signed {
    let entry = LogEntry {
        content_kind: what.content_kind,
        space_id: SPACE,
        log_generation,
        chain: at.chain,
        position: at.position,
        prev_entry_hash: at.prev_entry_hash,
        device_certificate_hash: at.device_certificate_hash,
        op_id: Uuid::from_u128(op),
        key_epoch: at.key_epoch,
        manifest_hash: at.manifest_hash,
        checkpoint_ref: at.checkpoint_ref,
        seen_heads: at.seen_heads.clone(),
        section: what.section,
        ext: what.ext,
    };
    let body = entry.encode().expect("a well-formed entry");
    let signature = crate::v2::log::testkit::sign_body(&by.key, &body);
    let entry_ref = entry.entry_ref(entry::entry_hash(&body));
    Signed {
        entry,
        body,
        signature,
        entry_ref,
    }
}

fn edit_at(by: &Signer, at: &NextEntry, op: u128) -> Signed {
    signed_at(by, at, op, opd(at.manifest_hash, op, vec![]))
}

/// Each row of the refusals, in their order: where it can, a view that a later
/// row would refuse too, with another code.
#[test]
fn the_next_entry_is_refused_with_the_code_of() {
    let refused = |v: &SpaceView, kind: u8, code: ErrorCode, what: &str| {
        assert_eq!(v.next_entry(kind), Err(code), "{what}");
    };
    let unknown = ErrorCode::LogReferenceUnknown;
    let not_his = ErrorCode::LogAuthorNotPermitted;

    // The kind, then the trusted genesis: this view has none.
    let blind = SpaceView::new(Profile::Cloud, SPACE, 1, [0; 32], None, None, None).unwrap();
    for kind in [0x00, 0x80, 0x83, 0x85, 0x86, 0xFF] {
        refused(&blind, kind, ErrorCode::LogKindNotAccepted, "the kind");
    }
    for kind in [OP, 0x02, 0x7F, MANIFEST, POINT] {
        refused(&blind, kind, unknown, "no trusted genesis");
    }
    // The own store has its own rules.
    let w = world();
    let own = sv(&w, Profile::OwnStore, Some(w.o.device_id()), None);
    refused(&own, OP, ErrorCode::LogKindNotAccepted, "the own store");

    // A manifest waits: before the server's head and for a reader, too.
    let k = case();
    let mut v = of(&k.w, &k.w.r, None, &[&k.w.genesis, &k.x, &k.o1, &k.a]);
    for _ in 0..2 {
        assert_eq!(v.write_gate(), WriteGate::ManifestPending);
        for kind in [OP, MANIFEST, POINT] {
            refused(&v, kind, ErrorCode::ManifestStale, "a manifest waits");
        }
        v.reached_server_head();
    }

    // The space is stopped: before the head, too.
    for (w, list) in stops() {
        let mut given = vec![&w.genesis];
        given.extend(&list);
        let mut v = at_head(&w, &w.o, &given);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        refused(&v, OP, not_his, "a stopped space");
        refused(&v, POINT, not_his, "a stopped space");
        assert!(v.next_entry(MANIFEST).is_ok(), "{:?}", v.health());
        // The answer of the read says nothing of it.
        assert_eq!(
            v.reached_server_head(),
            v.health() == SpaceHealth::StoppedUntilUpdate
        );
        assert!(v.next_entry(MANIFEST).is_ok(), "{:?}", v.health());
    }
    let mut w = world();
    let g = w.genesis.clone();
    let newer = unknown_kind(&w);
    let newer = w.log.clone().append(&w.p, 1, newer);
    let v = of(&w, &w.o, None, &[&g, &newer]);
    assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
    refused(&v, OP, not_his, "stopped, not read");
    refused(&v, MANIFEST, unknown, "stopped, not read");

    // Not read to the head: a reader hears that first.
    let mut v = of(&w, &w.r, None, &[&g]);
    refused(&v, OP, unknown, "not read");
    v.reached_server_head();
    refused(&v, OP, not_his, "a reader writes");

    // A closed generation, for a reader too.
    let mut closed = world();
    let (op, point, close, _) = closed_first_generation(&mut closed);
    let next = cloud_genesis_of(&closed.genesis, &close, &closed.o, 0xB01);
    let mut v = of(&closed, &closed.r, None, &[&g, &op, &point, &close]);
    v.ingest_next_genesis(&next.body, &next.signature, &closed.certs)
        .unwrap();
    v.reached_server_head();
    assert_eq!(v.write_gate(), WriteGate::Open);
    for kind in [OP, MANIFEST, POINT] {
        refused(&v, kind, ErrorCode::GenerationClosed, "closed");
    }

    // Who may sign what.
    let mut v = view(&w);
    give(&mut v, &w, &g);
    v.reached_server_head();
    refused(&v, MANIFEST, not_his, "no device of its own");
    for (who, kinds) in [
        (&w.o, &[OP, MANIFEST, POINT][..]),
        (&w.m, &[OP, MANIFEST]),
        (&w.r, &[MANIFEST]),
    ] {
        let v = at_head(&w, who, &[&g]);
        for kind in [OP, MANIFEST, POINT] {
            let answer = v.next_entry(kind).map(|_| ());
            let expected = kinds.contains(&kind).then_some(()).ok_or(not_his);
            assert_eq!(answer, expected, "{kind:#x}");
        }
    }
    // The device id of `m` under another account.
    let stranger = Signer::new(2, [0xEE; 32], w.m.device_id(), &["pim"]);
    refused(&at_head(&w, &stranger, &[&g]), OP, not_his, "not its place");
    // Out, with an entry past the closure besides.
    let mut log = w.log.clone();
    let out = log.append(&w.o, 1, without(&w, &g, &w.p));
    let late = log.append(&w.p, 1, opd(out.entry_ref.entry_hash, 0xB02, vec![]));
    let v = at_head(&w, &w.p, &[&g, &out, &late]);
    refused(&v, MANIFEST, not_his, "out of the space");

    // The own chain is forked, and a pinned entry past the fork is not here.
    let f = forked(&w, |w| &w.p, 0xB03);
    let mut log = w.log.clone();
    log.advance(&f[0].entry_ref);
    let lost = log.append(&w.p, 1, opd(g.entry_ref.entry_hash, 0xB05, vec![]));
    let pins = earlier(&w, vec![g.entry_ref, lost.entry_ref]);
    let mut v = of(&w, &w.p, Some(pins.clone()), &[&g, &f[0], &f[1]]);
    v.reached_server_head();
    refused(&v, MANIFEST, ErrorCode::LogFork, "the own fork");
    // The pinned entry alone is missing.
    let mut v = of(&w, &w.p, Some(pins), &[&g, &f[0]]);
    v.reached_server_head();
    refused(&v, MANIFEST, unknown, "an own pinned entry");

    // An own entry waits.
    let mut waits = opd(g.entry_ref.entry_hash, 0xB06, vec![]);
    waits.checkpoint_ref = Some([0x78; 32]);
    let waits = w.log.clone().append(&w.o, 1, waits);
    let v = at_head(&w, &w.o, &[&g, &waits]);
    assert_eq!(v.outcome(&waits.entry_ref), Some(EntryOutcome::Waiting));
    refused(&v, MANIFEST, unknown, "an own entry waits");

    // An own entry is refused: its own code.
    let bad = next_manifest(&w, &g, |m| m.members[1].devices[0].chain_segment = 9);
    let bad = w.log.append(&w.p, 1, bad);
    let v = at_head(&w, &w.p, &[&g, &bad]);
    let Some(EntryOutcome::Rejected(code)) = v.outcome(&bad.entry_ref) else {
        panic!("{:?}", v.outcome(&bad.entry_ref));
    };
    assert!(![not_his, unknown].contains(&code));
    refused(&v, MANIFEST, code, "an own entry refused");
}

/// The segment the last manifest names has no closure, so the code of a cut
/// entry is asked of the chain itself; the device goes on in its next segment.
#[test]
fn a_cut_chain_gives_no_place() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let kept = w.log.append(&w.m, 1, opd(gh, 0xB11, vec![]));
    let cut = w.log.append(&w.m, 1, opd(gh, 0xB12, vec![]));
    let closing = closing_m_by(&mut w, &kept, true);
    for own in [&w.m, &w.o] {
        let v = at_head(&w, own, &[&g, &kept, &cut, &closing]);
        let ix = v.index(&gh);
        let pass = v.settle(&ix, None);
        let on = v.ground(&ix, &pass);
        let place = v.own_place(&on, &chain_of(&w.m));
        assert_eq!(place, Err(ErrorCode::LogAfterCut));
    }
    let v = at_head(&w, &w.m, &[&g, &kept, &cut, &closing]);
    let next = v.next_entry(OP).unwrap();
    assert_eq!((next.chain.chain_segment, next.position), (2, 1));
    // Not `cut`: a head is what the rules take.
    let expected = vec![closing_head(&w, &g), kept.entry_ref, closing.entry_ref];
    assert_eq!(next.seen_heads, expected);
}

fn closing_head(w: &World, g: &Signed) -> EntryRef {
    assert_eq!(w.log.head(&chain_of(&w.o)), g.entry_ref);
    g.entry_ref
}

/// `count` more people, one device each, in the genesis of the world.
fn crowd(count: u8) -> (World, Vec<Signer>) {
    let of = |n: u8| {
        let mut account = [0xF0; 32];
        account[31] = n;
        let id = Uuid::from_u128(0x1000 + u128::from(n));
        Signer::new(100 + n, account, id, &["pim"])
    };
    let more: Vec<Signer> = (0..count).map(of).collect();
    let signers: Vec<&Signer> = more.iter().collect();
    let w = remade(world(), &signers, |members| {
        let account = |s: &Signer| s.certificate.account_identity_hash;
        members.extend(more.iter().map(|s| member(account(s), Role::Editor, s)));
    });
    (w, more)
}

/// Seventy chains have heads: the open ones go first, and the rest is the next
/// entry's.
#[test]
fn heads_past_the_64th_go_into_the_next_entry() {
    let (mut w, more) = crowd(69);
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let edits = more.iter().enumerate();
    let edits: Vec<Signed> = edits
        .map(|(n, s)| w.log.append(s, 1, opd(gh, 0xB20 + n as u128, vec![])))
        .collect();
    let closing = next_manifest(&w, &g, |m| {
        for s in &edits[..6] {
            m.members
                .retain(|x| x.devices[0].device_id != s.entry_ref.chain.device_id);
            closes(m, s.entry_ref);
        }
    });
    let closing = w.log.append(&w.o, 1, closing);
    let mut all = vec![&g];
    all.extend(&edits);
    all.push(&closing);
    let mut v = of(&w, &w.p, None, &[]);
    give_batch(&mut v, &w.certs, &parts(&all));
    assert!(v.reached_server_head());

    let first = v.next_entry(OP).unwrap();
    let mut expected = vec![closing.entry_ref];
    expected.extend(edits[6..].iter().map(|s| s.entry_ref));
    assert_eq!(expected.len(), SEEN_HEADS_MAX);
    assert_eq!(first.seen_heads, expected);
    let own = edit_at(&w.p, &first, 0xB80);
    give(&mut v, &w, &own);
    let second = v.next_entry(OP).unwrap();
    let rest: Vec<EntryRef> = edits[..6].iter().map(|s| s.entry_ref).collect();
    assert_eq!(second.seen_heads, rest);
    let own = edit_at(&w.p, &second, 0xB81);
    give(&mut v, &w, &own);
    assert_eq!(v.next_entry(OP).unwrap().seen_heads, []);
    assert!(v.reached_server_head());
    assert_eq!(v.write_gate(), WriteGate::Open);
}

/// Each segment starts anew: what the one before it named does not count, and
/// that chain is one of the others now.
#[test]
fn the_first_entry_of_a_segment_names_every_head() {
    let mut w = world();
    let g = w.genesis.clone();
    let edit = |w: &mut World, op| {
        let draft = opd(g.entry_ref.entry_hash, op, vec![]);
        w.log.append(&w.p, 1, draft)
    };
    let p1 = edit(&mut w, 0xB31);
    let mut v = at_head(&w, &w.m, &[&g, &p1]);
    let first = v.next_entry(OP).unwrap();
    assert_eq!((first.position, first.chain), (1, chain_of(&w.m)));
    assert_eq!(first.seen_heads, [g.entry_ref, p1.entry_ref]);
    let own = edit_at(&w.m, &first, 0xB32);
    w.log.advance(&own.entry_ref);
    give(&mut v, &w, &own);
    assert_eq!(v.next_entry(OP).unwrap().seen_heads, []);
    // Only what came since.
    let p2 = edit(&mut w, 0xB33);
    give(&mut v, &w, &p2);
    assert_eq!(v.next_entry(OP).unwrap().seen_heads, [p2.entry_ref]);

    let closing = closing_m_by(&mut w, &own, true);
    give(&mut v, &w, &closing);
    let next = v.next_entry(OP).unwrap();
    assert_eq!((next.chain.chain_segment, next.position), (2, 1));
    let every = [g.entry_ref, own.entry_ref, closing.entry_ref];
    assert_eq!(next.seen_heads, every);
}

/// The server keeps an entry back: the chain is named below the hole, or not at
/// all.
#[test]
fn a_head_with_a_hole_below_is_not_named() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let p = [0xB41, 0xB42, 0xB43].map(|op| w.log.append(&w.p, 1, opd(gh, op, vec![])));
    for (given, named) in [
        (vec![&g, &p[0], &p[2]], vec![p[0].entry_ref]),
        (vec![&g, &p[1], &p[2]], vec![]),
    ] {
        let mut v = at_head(&w, &w.m, &given);
        assert_eq!(v.health(), SpaceHealth::Withheld);
        let seen = |v: &SpaceView, kind| v.next_entry(kind).unwrap().seen_heads;
        let mut expected = vec![g.entry_ref];
        expected.extend(&named);
        assert_eq!(seen(&v, MANIFEST), expected);
        // It is filled.
        for s in &p {
            give(&mut v, &w, s);
        }
        assert_eq!(seen(&v, OP), [g.entry_ref, p[2].entry_ref]);
    }
}

/// Of two entries at one place the server has one, and the device cannot tell
/// which: it may hold the other from an earlier session.
#[test]
fn a_forked_chain_is_named_only_below_the_fork() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let below = w.log.append(&w.m, 1, opd(gh, 0xB51, vec![]));
    let mut log = w.log.clone();
    let f = [0xB52, 0xB53].map(|op| log.sign(&w.m, 1, opd(gh, op, vec![])));
    log.advance(&f[0].entry_ref);
    let above = log.append(&w.m, 1, opd(gh, 0xB54, vec![]));
    let pins = earlier(&w, vec![g.entry_ref, above.entry_ref]);
    for pins in [None, Some(pins)] {
        for list in [[&f[0], &f[1], &above], [&f[1], &above, &f[0]]] {
            let mut v = of(&w, &w.o, pins.clone(), &[&g, &below]);
            list.iter().for_each(|s| give(&mut v, &w, s));
            v.reached_server_head();
            assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
            let next = v.next_entry(MANIFEST).unwrap();
            assert_eq!(next.seen_heads, [below.entry_ref]);
        }
    }
}

/// The manifest `section` at the place the view gives.
fn drafted(v: &SpaceView, by: &Signer, op: u128, section: ManifestSection) -> Signed {
    let at = v.next_entry(MANIFEST).unwrap();
    let section = Section::Manifest(section);
    signed_at(
        by,
        &at,
        op,
        Draft::control(MANIFEST, at.manifest_hash, section),
    )
}

fn checked(v: &SpaceView, w: &World, by: &Signer, section: ManifestSection) -> bool {
    let entry = drafted(v, by, 0xC00, section).entry;
    v.check_draft_manifest(&entry, &w.certs) == Ok(())
}

/// The next section is the last one, and one step on; a closure stands at the
/// last entry the rules take.
#[test]
fn a_draft_is_the_last_manifest_and_its_change() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let m1 = w.log.append(&w.m, 1, opd(gh, 0xC01, vec![]));
    let v = at_head(&w, &w.o, &[&g, &m1]);
    let of = |draft: Draft| match draft.section {
        Section::Manifest(section) => section,
        _ => unreachable!(),
    };
    let plain = of(next_manifest(&w, &g, |_| {}));
    assert_eq!(v.draft_section(), Ok(plain));
    for (whom, at, head) in [
        (&w.o, 0, g.entry_ref),
        (&w.m, 1, m1.entry_ref),
        (&w.r, 2, start_of(&w.r)),
    ] {
        let again = of(next_manifest(&w, &g, |m| closes(m, head)));
        assert_eq!(v.draft_closing(&chain_of(whom), true), Ok(again.clone()));
        let mut out = again;
        out.members[at].devices.clear();
        assert_eq!(v.draft_closing(&chain_of(whom), false), Ok(out));
    }
    // Not open: a segment to come, one closed, and no device of the space.
    let closing = closing_m_by(&mut w, &m1, true);
    let v = at_head(&w, &w.o, &[&g, &m1, &closing]);
    let stranger = Uuid::from_u128(0x99);
    for (device_id, chain_segment) in [(w.m.device_id(), 1), (w.m.device_id(), 3), (stranger, 1)] {
        let chain = ChainId {
            device_id,
            chain_segment,
        };
        let refused = Err(ErrorCode::ManifestChangeNotPermitted);
        assert_eq!(v.draft_closing(&chain, true), refused);
    }
    // Refused as the next manifest is, and before the chain is looked at.
    let mut v = view(&w);
    give(&mut v, &w, &g);
    v.reached_server_head();
    let refused = v.next_entry(MANIFEST).unwrap_err();
    assert_eq!(v.draft_section(), Err(refused));
    let nowhere = ChainId {
        device_id: stranger,
        chain_segment: 1,
    };
    assert_eq!(v.draft_closing(&nowhere, true), Err(refused));
}

/// In a sound space and in one that each cause stops.
#[test]
fn every_draft_passes_the_views_own_check() {
    let sound = (world(), Vec::new());
    for (w, list) in stops().into_iter().chain([sound]) {
        let mut given = vec![&w.genesis];
        given.extend(&list);
        let v = at_head(&w, &w.o, &given);
        let state = v.health();
        assert!(
            checked(&v, &w, &w.o, v.draft_section().unwrap()),
            "{state:?}"
        );
        for whom in [&w.o, &w.p, &w.m, &w.r] {
            for reopen in [true, false] {
                let draft = v.draft_closing(&chain_of(whom), reopen).unwrap();
                assert!(checked(&v, &w, &w.o, draft), "{state:?}, {reopen}");
            }
        }
        // A device leaves by itself.
        let v = at_head(&w, &w.r, &given);
        let draft = v.draft_closing(&chain_of(&w.r), false).unwrap();
        assert!(checked(&v, &w, &w.r, draft), "{state:?}");
    }
}

/// The drafts themselves add nobody; what the caller adds is refused.
#[test]
fn a_stopped_space_drafts_a_removal_and_no_admission() {
    for (w, list) in stops() {
        let mut given = vec![&w.genesis];
        given.extend(&list);
        let v = at_head(&w, &w.o, &given);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        let mut out = v.draft_closing(&chain_of(&w.r), false).unwrap();
        out.members.retain(|m| !m.devices.is_empty());
        assert!(checked(&v, &w, &w.o, out.clone()));
        out.members[1].sources[0].role = Role::Owner;
        let entry = drafted(&v, &w.o, 0xC02, out).entry;
        let refused = v.check_draft_manifest(&entry, &w.certs);
        assert_eq!(refused, Err(ErrorCode::ManifestChangeNotPermitted));
    }
}

/// What waits past a hole is not the end of the chain.
#[test]
fn a_draft_closes_a_chain_below_its_hole() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let p = [0xC05, 0xC06, 0xC07].map(|op| w.log.append(&w.p, 1, opd(gh, op, vec![])));
    for (given, end) in [
        (vec![&g, &p[0], &p[2]], p[0].entry_ref),
        (vec![&g, &p[1], &p[2]], start_of(&w.p)),
    ] {
        let v = at_head(&w, &w.o, &given);
        assert_eq!(v.health(), SpaceHealth::Withheld);
        let next = v.draft_closing(&chain_of(&w.p), false).unwrap();
        let closed = next.closed_chains[0];
        assert_eq!(
            (closed.position, closed.entry_hash),
            (end.position, end.entry_hash)
        );
    }
}

/// The server is newer and took an entry this version cannot read, and one after
/// it: the closure stands at the server's head, or it would be `cut_stale` for
/// ever. What the rules refuse no honest server took.
#[test]
fn a_draft_closes_a_chain_past_what_waits_for_an_update() {
    let mut w = world();
    let g = w.genesis.clone();
    let gh = g.entry_ref.entry_hash;
    let below = w.log.append(&w.m, 1, opd(gh, 0xC08, vec![]));
    let newer = unknown_kind(&w);
    let newer = w.log.append(&w.m, 1, newer);
    let head = w.log.append(&w.m, 1, opd(gh, 0xC09, vec![]));
    let refused = w.log.append(&w.r, 1, opd(gh, 0xC0A, vec![]));
    let v = at_head(&w, &w.o, &[&g, &below, &newer, &head, &refused]);
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(v.outcome(&head.entry_ref), Some(EntryOutcome::Waiting));
    for (whom, end) in [(&w.m, head.entry_ref), (&w.r, start_of(&w.r))] {
        for reopen in [true, false] {
            let next = v.draft_closing(&chain_of(whom), reopen).unwrap();
            assert_eq!(next.closed_chains[0].anchor(), end);
            assert!(checked(&v, &w, &w.o, next));
        }
    }
}

/// No closure ends it: a manifest stays in the history.
#[test]
fn a_fork_at_a_manifest_is_not_drafted() {
    let w = world();
    let g = w.genesis.clone();
    let edit = opd(g.entry_ref.entry_hash, 0xC03, vec![]);
    let edit = w.log.clone().append(&w.p, 1, edit);
    let manifest = next_manifest(&w, &g, |_| {});
    let manifest = w.log.clone().append(&w.p, 1, manifest);
    for list in [[&g, &edit, &manifest], [&g, &manifest, &edit]] {
        let v = at_head(&w, &w.o, &list);
        assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
        for reopen in [true, false] {
            let refused = v.draft_closing(&chain_of(&w.p), reopen);
            assert_eq!(refused, Err(ErrorCode::LogFork));
        }
        // The other chains close as ever.
        assert!(v.draft_closing(&chain_of(&w.r), false).is_ok());
    }
}

/// An owner's to sign, and an open space's.
#[test]
fn a_member_drafts_no_checkpoint() {
    let w = world();
    let g = w.genesis.clone();
    let refused = Err(ErrorCode::LogAuthorNotPermitted);
    for who in [&w.m, &w.r] {
        assert_eq!(at_head(&w, who, &[&g]).draft_checkpoint(), refused);
    }
    assert_eq!(
        of(&w, &w.o, None, &[&g]).draft_checkpoint(),
        Err(ErrorCode::LogReferenceUnknown)
    );
    for (w, list) in stops() {
        let mut given = vec![&w.genesis];
        given.extend(&list);
        assert_eq!(at_head(&w, &w.o, &given).draft_checkpoint(), refused);
    }
    let section = at_head(&w, &w.o, &[&g]).draft_checkpoint();
    assert_eq!(section, Ok(point_over(&w, 1, None, &[])));
}

#[test]
fn the_checkpoint_threshold_is_half_the_limit() {
    use crate::v2::log::bounds::{CLOSED_CHAIN_CHECKPOINT_AT, MANIFEST_CLOSED_CHAIN_MAX};
    assert_eq!(CLOSED_CHAIN_CHECKPOINT_AT, 256);
    assert_eq!(CLOSED_CHAIN_CHECKPOINT_AT * 2, MANIFEST_CLOSED_CHAIN_MAX);
}

/// A closure is let go where a head stands at it, with its hash, or above.
#[test]
fn only_what_the_frontier_covers_is_dropped() {
    let w = world();
    let at = |position, n: u8| EntryRef {
        chain: chain_of(&w.m),
        position,
        entry_hash: [n; 32],
    };
    let section = manifest_section(&w.genesis.entry).unwrap();
    for (head, dropped) in [
        (Some(at(3, 7)), true),
        (Some(at(4, 8)), true),
        (Some(at(3, 8)), false),
        (Some(at(2, 7)), false),
        (None, false),
    ] {
        let mut m = section.clone();
        closes(&mut m, at(3, 7));
        closes(&mut m, start_of(&w.r));
        let mut frontier = vec![start_of(&w.o)];
        frontier.extend(head);
        frontier.push(start_of(&w.r));
        m.drop_covered(&frontier);
        let left: Vec<EntryRef> = m.closed_chains.iter().map(Closed::anchor).collect();
        let expected = if dropped { vec![] } else { vec![at(3, 7)] };
        assert_eq!(left, expected, "{head:?}");
    }
}

#[cfg(feature = "log-server")]
mod served {
    use super::super::batch_random::Random;
    use super::super::honest::{Honest, asked, hash};
    use super::super::withheld::mending;
    use super::*;
    use crate::v2::log::testkit::{Account, Directory};
    use crate::v2::rotation::NewEpoch;
    use std::collections::BTreeMap;

    /// The device of `who`, with all of the log read.
    fn device(h: &Honest, who: &Signer) -> SpaceView {
        let mut v = h.view_of(me(&h.w, Some(who.device_id())), None);
        for s in &h.evidence {
            v.ingest_evidence(&s.body, &s.signature, &h.w.certs)
                .unwrap();
        }
        let all: Vec<&Signed> = h.all.iter().collect();
        give_batch(&mut v, &h.w.certs, &parts(&all));
        assert!(v.reached_server_head());
        v
    }

    /// The log of `seed`, as long as a random one of [`Honest`].
    fn random_log(seed: u64) -> Honest {
        let mut r = Random::new(seed);
        let mut h = Honest::new(format!("log {seed}"));
        for _ in 0..4 + r.below(14) {
            h.step(&mut r);
        }
        h
    }

    /// Each device of the space writes after a random log, one after another:
    /// the server takes it, and no device stops at it, its author neither.
    #[test]
    fn the_server_takes_the_next_entry() {
        let (logs, from) = asked(100);
        let (mut taken, mut refused) = (0, 0);
        for seed in from..from + logs {
            let mut h = random_log(seed);
            for who in 0..4 {
                let device_id = h.signer(who).device_id();
                let role = h.section().device(&device_id).map(|(m, _)| m.role());
                let mut v = device(&h, h.signer(who));
                let next = v.next_entry(OP);
                if role.is_none_or(|role| role == Role::Reader) {
                    assert_eq!(next, Err(ErrorCode::LogAuthorNotPermitted), "log {seed}");
                    refused += 1;
                    continue;
                }
                let next = next.unwrap_or_else(|code| panic!("log {seed}, {who}: {code}"));
                let s = edit_at(h.signer(who), &next, 0x4_0000 + who as u128);
                let answer = h.ask(&s, &[]).answers[0];
                assert_eq!(answer, Ok(s.entry_ref), "log {seed}, {who}");
                h.w.log.advance(&s.entry_ref);
                h.all.push(s.clone());
                give(&mut v, &h.w, &s);
                for mut v in [v, device(&h, h.signer(3))] {
                    assert!(v.reached_server_head(), "log {seed}, {who}");
                    assert_eq!(v.write_gate(), WriteGate::Open, "log {seed}, {who}");
                    let outcome = v.outcome(&s.entry_ref);
                    assert_eq!(outcome, Some(EntryOutcome::Applied), "log {seed}, {who}");
                }
                taken += 1;
            }
        }
        assert!(logs < 100 || (taken > 200 && refused > 50));
    }

    /// The heads against a count over the whole log, with no index.
    #[test]
    fn the_seen_heads_are_what_came_since_the_own_entry() {
        let (mut named, mut left_out) = (0, 0);
        for seed in 1000..1060 {
            let h = random_log(seed);
            for who in 0..3 {
                let v = device(&h, h.signer(who));
                let Ok(next) = v.next_entry(OP) else {
                    continue;
                };
                let own = h.all.iter().filter(|s| s.entry_ref.chain == next.chain);
                let told: Vec<EntryRef> = own.flat_map(|s| s.entry.seen_heads.clone()).collect();
                let mut heads: BTreeMap<ChainId, EntryRef> = BTreeMap::new();
                for s in &h.all {
                    let r = s.entry_ref;
                    let last = heads.entry(r.chain).or_insert(r);
                    if last.position < r.position {
                        *last = r;
                    }
                }
                let all = heads.len();
                let new = |r: &EntryRef| {
                    let mut told = told.iter().filter(|t| t.chain == r.chain);
                    r.chain != next.chain && told.all(|t| t.position < r.position)
                };
                let expected: Vec<EntryRef> = heads.into_values().filter(new).collect();
                assert_eq!(next.seen_heads, expected, "log {seed}, {who}");
                let seen = &next.seen_heads;
                assert!(seen.iter().all(|r| r.position > 0 && r.chain != next.chain));
                assert!(seen.is_sorted_by(|a, b| a.chain < b.chain));
                named += seen.len();
                left_out += all - seen.len();
            }
        }
        assert!(named > 100 && left_out > 100, "{named} {left_out}");
    }

    /// `batch` in one request, with the packages of the epoch it opens.
    fn send_all(server: &mut ServerSpace, certs: &Certs, batch: &[Signed]) {
        let packages: Vec<_> = batch.iter().flat_map(|s| packages_of(s, 0)).collect();
        let entries = batch.iter().map(|s| (&s.body[..], &s.signature[..]));
        let entries: Vec<(&[u8], &[u8])> = entries.collect();
        let got = server.append(&entries, &[], &carried(&packages), certs, &|_| Some(64));
        let expected: Vec<_> = batch.iter().map(|s| Ok(s.entry_ref)).collect();
        assert_eq!(got.answers, expected);
    }

    /// One request: edits, a checkpoint and a manifest, with an edit under it.
    /// Then a new key, and a manifest that moves the device itself to its next
    /// segment and certificate, with an edit there.
    #[test]
    fn a_batch_goes_on_after_each_entry() {
        let mut h = Honest::new("a batch".into());
        let mut v = device(&h, &h.w.o);
        let next = v.next_entry(OP).unwrap();
        assert_eq!(next.position, 2);
        let mut batch: Vec<Signed> = Vec::new();
        let mut at = next;
        let mut put = |at: &mut NextEntry, by: &Signer, what: Draft, log: &mut LogBuilder| {
            let op = 0xB60 + batch.len() as u128;
            let s = signed_at(by, at, op, what);
            *at = at.after(&s.entry, s.entry_ref.entry_hash);
            assert_eq!(at.seen_heads, []);
            log.advance(&s.entry_ref);
            batch.push(s);
            batch.clone()
        };
        let g = h.w.genesis.clone();
        let mut sent = Vec::new();
        for _ in 0..5 {
            let what = opd(at.manifest_hash, 0, vec![]);
            sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        }
        assert_eq!((at.position, at.checkpoint_ref), (7, None));
        let edits: Vec<&Signed> = sent.iter().collect();
        let section = Section::Checkpoint(point_over(&h.w, 1, None, &edits));
        let what = Draft::control(POINT, at.manifest_hash, section);
        sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        assert_eq!(at.checkpoint_ref, Some(sent[5].entry_ref.entry_hash));
        let what = next_manifest(&h.w, &g, |_| {});
        sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        let second = sent[6].clone();
        assert_eq!(at.manifest_hash, second.entry_ref.entry_hash);
        assert_eq!((at.key_epoch, at.position), (1, 9));
        let what = opd(at.manifest_hash, 0, vec![]);
        sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        send_all(&mut h.server, &h.w.certs, &sent);

        // A new key goes alone, with its packages.
        let what = next_manifest(&h.w, &second, |m| set_epoch(&SPACE, m, 2));
        sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        let third = sent[8].clone();
        send_all(&mut h.server, &h.w.certs, &sent[8..]);
        assert_eq!((at.key_epoch, at.position), (2, 11));

        // Its next certificate alone: the segment goes on.
        let renewed = h.w.o.reissued(|_| {});
        h.w.certs.0.push(renewed.certificate.clone());
        let what = next_manifest(&h.w, &third, |m| {
            m.members[0].devices[0].device_certificate_hash = renewed.certificate_hash;
        });
        sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        let fourth = sent[9].clone();
        h.w.o = renewed;
        assert_eq!((at.chain.chain_segment, at.position), (1, 12));
        let what = opd(at.manifest_hash, 0, vec![]);
        sent = put(&mut at, &h.w.o, what, &mut h.w.log);
        send_all(&mut h.server, &h.w.certs, &sent[9..]);

        // The device closes its segment where the manifest stands.
        let renewed = h.w.o.reissued(|_| {});
        h.w.certs.0.push(renewed.certificate.clone());
        let head = h.w.log.head(&chain_of(&h.w.o));
        let what = next_manifest(&h.w, &fourth, |m| {
            closes(m, head);
            m.members[0].devices[0].device_certificate_hash = renewed.certificate_hash;
        });
        let moved = signed_at(&h.w.o, &at, 0xB70, what);
        at = at.after(&moved.entry, moved.entry_ref.entry_hash);
        assert_eq!((at.chain.chain_segment, at.position), (5, 1));
        let last = edit_at(&renewed, &at, 0xB71);
        send_all(&mut h.server, &h.w.certs, &[moved.clone(), last.clone()]);

        sent.extend([moved, last]);
        give_batch(&mut v, &h.w.certs, &parts(&sent.iter().collect::<Vec<_>>()));
        assert!(v.reached_server_head());
        assert_eq!(v.write_gate(), WriteGate::Open);
        let applied = Some(EntryOutcome::Applied);
        assert!(sent.iter().all(|s| v.outcome(&s.entry_ref) == applied));
        // The view tells the same place as `after`, the heads apart.
        let next = v.next_entry(OP).unwrap();
        let own = sent.last().unwrap();
        let mut after = at.after(&own.entry, own.entry_ref.entry_hash);
        after.seen_heads.clone_from(&next.seen_heads);
        assert_eq!(next, after);
    }

    /// In the next generation too a device goes on in the segment it opens for
    /// itself, in the same request.
    #[test]
    fn a_batch_goes_on_in_the_next_generation() {
        let mut h = Honest::new("two generations".into());
        let end = h.close(&mut Random::new(1)).expect("closed");
        let mut h = h.next_generation(end);
        let mut v = device(&h, &h.w.o);
        let at = v.next_entry(MANIFEST).unwrap();
        let head = h.w.log.head(&at.chain);
        let what = next_manifest(&h.w, h.manifest(), |m| closes(m, head));
        let moved = signed_in(2, &h.w.o, &at, 0xB95, what);
        let at = at.after(&moved.entry, hash(&moved));
        assert_eq!((at.chain.chain_segment, at.position), (2, 1));
        let what = opd(at.manifest_hash, 0, vec![]);
        let edit = signed_in(2, &h.w.o, &at, 0xB96, what.in_epoch(at.key_epoch));
        send_all(&mut h.server, &h.w.certs, &[moved.clone(), edit.clone()]);
        give_batch(&mut v, &h.w.certs, &parts(&[&moved, &edit]));
        assert!(v.reached_server_head());
        assert_eq!(v.outcome(&edit.entry_ref), Some(EntryOutcome::Applied));
        let next = v.next_entry(OP).unwrap();
        assert_eq!((next.chain, next.position), (at.chain, 2));
        // A chain with nothing in it is closed at the start it has here.
        let empty = v.draft_closing(&chain_of(&h.w.m), true).unwrap();
        let at = v.next_entry(MANIFEST).unwrap();
        let what = Draft::control(MANIFEST, at.manifest_hash, Section::Manifest(empty));
        let closing = signed_in(2, &h.w.o, &at, 0xB97, what);
        send_all(&mut h.server, &h.w.certs, &[closing]);
    }

    /// The server lost an entry and took another one for its place. An owner
    /// that has both closes the fork: the server knows all the manifest names.
    #[test]
    fn the_server_takes_the_manifest_that_closes_a_fork() {
        let mut h = Honest::new("a fork".into());
        let g = h.w.genesis.clone();
        let f = forked(&h.w, |w| &w.m, 0xB91);
        let [kept, lost] = &f;
        assert_eq!(h.ask(kept, &[]).answers[0], Ok(kept.entry_ref));
        let pins = at_head(&h.w, &h.w.o, &[&g, lost]).pins();
        let mut v = of(&h.w, &h.w.o, pins, &[&g, kept, lost]);
        assert!(!v.reached_server_head());
        let next = v.next_entry(MANIFEST).unwrap();
        let what = mending(&h.w, &g, 1, &f);
        let mending = signed_at(&h.w.o, &next, 0xB93, what);
        let checked = v.check_draft_manifest(&mending.entry, &h.w.certs);
        assert_eq!(checked, Ok(()));
        assert_eq!(h.ask(&mending, &[lost]).answers[0], Ok(mending.entry_ref));
    }

    /// The members of [`world`] with real accounts, for their keys.
    fn with_accounts() -> (World, Directory) {
        let accounts = [0x21, 0x22, 0x23, 0x24].map(Account::new);
        let mut w = world();
        let signer =
            |n: usize, seed, id| Signer::new(seed, accounts[n].hash, Uuid::from_u128(id), &["pim"]);
        w.o = signer(0, 1, 0x10);
        w.m = signer(1, 2, 0x20);
        w.r = signer(2, 4, 0x30);
        w.p = signer(3, 5, 0x40);
        let known = Directory {
            devices: [&w.o, &w.m, &w.r, &w.p]
                .map(|s| s.certificate.clone())
                .into(),
            accounts: accounts.each_ref().map(|a| a.identity.clone()).into(),
        };
        let mut members = vec![
            member(accounts[0].hash, Role::Owner, &w.o),
            member(accounts[1].hash, Role::Editor, &w.m),
            member(accounts[2].hash, Role::Reader, &w.r),
            member(accounts[3].hash, Role::Owner, &w.p),
        ];
        members.sort_by_key(|m| m.account_identity_hash);
        w.certs = Certs(known.devices.clone());
        (remade(w, &[], |list| *list = members), known)
    }

    /// A person is out, and the key is a new one: the manifest goes alone in
    /// its request, with the package of each who stays.
    #[test]
    fn a_drafted_removal_is_taken_by_the_server() {
        let (mut w, known) = with_accounts();
        let g = w.genesis.clone();
        let mut server = ServerSpace::genesis(SPACE, 1, [0; 32], None, 1 << 24).unwrap();
        assert_eq!(send_to(&mut server, &w.certs, &g), Ok(g.entry_ref));
        let edit = w.log.append(&w.m, 1, opd(hash(&g), 0xC11, vec![]));
        assert_eq!(send_to(&mut server, &w.certs, &edit), Ok(edit.entry_ref));

        let trusted = Pins::created(
            Profile::Cloud,
            &g.entry,
            hash(&g),
            &w.o.certificate.account_identity_hash,
        );
        let mut v = of(&w, &w.o, Some(trusted.unwrap()), &[&g, &edit]);
        assert!(v.reached_server_head());
        let mut next = v.draft_closing(&chain_of(&w.m), false).unwrap();
        next.members.retain(|m| !m.devices.is_empty());
        assert_eq!(next.members.len(), 3);
        let epoch = NewEpoch::generate(SPACE, next.key_epoch + 1);
        next.key_epoch += 1;
        next.epoch_key_commitment = epoch.commitment();
        let removal = drafted(&v, &w.o, 0xC12, next);
        let refused = v.check_draft_manifest(&removal.entry, &w.certs);
        assert_eq!(refused, Ok(()));
        let sealed = epoch.seal(&removal.entry, &known).unwrap();
        assert_eq!(sealed.packages.len(), 6);
        let packages: Vec<_> = sealed
            .packages
            .iter()
            .map(|(to, p)| (*to, &p[..]))
            .collect();
        let at = v.next_entry(MANIFEST).unwrap();
        let after = edit_at(&w.o, &at.after(&removal.entry, hash(&removal)), 0xC13);
        let batch = [&removal, &after].map(|s| (&s.body[..], &s.signature[..]));
        let mut ask = |batch: &[(&[u8], &[u8])], packages: &[_]| {
            let got = server.append(batch, &[], packages, &w.certs, &|_| Some(64));
            got.answers
        };
        assert_eq!(ask(&batch[..1], &packages), [Ok(removal.entry_ref)]);
        assert_eq!(ask(&batch[1..], &[]), [Ok(after.entry_ref)]);
        for s in [&removal, &after] {
            give(&mut v, &w, s);
        }
        assert!(v.reached_server_head());
        assert_eq!(v.write_gate(), WriteGate::Open);
        assert_eq!(v.outcome(&after.entry_ref), Some(EntryOutcome::Applied));
    }

    /// `section` by `by` on what `v` read, sent and read: the view goes on.
    fn takes(h: &mut Honest, v: &mut SpaceView, by: usize, op: u128, section: ManifestSection) {
        let s = drafted(v, h.signer(by), op, section);
        let checked = v.check_draft_manifest(&s.entry, &h.w.certs);
        assert_eq!(checked, Ok(()), "{op:#x}");
        assert_eq!(h.ask(&s, &[]).answers[0], Ok(s.entry_ref), "{op:#x}");
        give(v, &h.w, &s);
        assert!(v.reached_server_head());
        assert_eq!(v.write_gate(), WriteGate::Open);
        assert_eq!(v.outcome(&s.entry_ref), Some(EntryOutcome::Applied));
    }

    /// After random logs, of each open chain, the signer's own too.
    #[test]
    fn a_drafted_new_segment_is_taken() {
        let mut drafts = 0;
        for seed in 2000..2030 {
            let mut h = random_log(seed);
            let owner = (0..2).find(|&who| h.head(who).is_some());
            let Some(by) = owner else { continue };
            let mut v = device(&h, h.signer(by));
            let slots = h.section().members.iter().flat_map(|m| &m.devices);
            let chains: Vec<ChainId> = slots.map(|slot| slot.chain()).collect();
            for (n, chain) in chains.into_iter().enumerate() {
                let next = v.draft_closing(&chain, true).unwrap();
                let segment = next.manifest_seq;
                let (_, slot) = next.device(&chain.device_id).unwrap();
                assert_eq!(slot.chain_segment, segment);
                takes(&mut h, &mut v, by, 0x5_0000 + n as u128, next);
                drafts += 1;
            }
        }
        assert!(drafts > 60, "{drafts}");
    }

    /// Both entries are read in the log; the server has one, and the other goes
    /// with the manifest.
    #[test]
    fn a_drafted_fork_closure_is_taken() {
        for reopen in [true, false] {
            let mut h = Honest::new("a fork".into());
            let g = h.w.genesis.clone();
            let below = h.send(2, opd(hash(&g), 0xC21, vec![])).unwrap();
            let mut log = h.w.log.clone();
            let lost = log.sign(&h.w.m, 1, opd(hash(&g), 0xC22, vec![]));
            let kept = h.send(2, opd(hash(&g), 0xC23, vec![])).unwrap();
            let above = h.send(2, opd(hash(&g), 0xC24, vec![])).unwrap();
            let pins = at_head(&h.w, &h.w.o, &[&g, &below, &lost]).pins();
            let mut v = of(&h.w, &h.w.o, pins, &[&g, &below, &kept, &above, &lost]);
            assert!(!v.reached_server_head());
            let next = v.draft_closing(&chain_of(&h.w.m), reopen).unwrap();
            let closed = next.closed_chains[0];
            assert_eq!((closed.position, closed.entry_hash), (1, hash(&below)));
            assert!(closed.fork.is_some());
            let mending = drafted(&v, &h.w.o, 0xC25, next);
            let checked = v.check_draft_manifest(&mending.entry, &h.w.certs);
            assert_eq!(checked, Ok(()));
            assert_eq!(h.ask(&mending, &[&lost]).answers[0], Ok(mending.entry_ref));
            give(&mut v, &h.w, &mending);
            assert!(v.reached_server_head());
            assert_eq!(v.write_gate(), WriteGate::Open);
        }
    }

    /// An entry came between the read and the request: read again, draft again.
    #[test]
    fn a_draft_after_a_late_entry_is_cut_stale() {
        let mut h = Honest::new("a late entry".into());
        let g = h.w.genesis.clone();
        let mut v = device(&h, &h.w.o);
        let draft = v.draft_closing(&chain_of(&h.w.m), false).unwrap();
        let early = drafted(&v, &h.w.o, 0xC31, draft);
        let late = h.send(2, opd(hash(&g), 0xC32, vec![])).unwrap();
        let refused = h.ask(&early, &[]).answers[0];
        assert_eq!(refused, Err(ErrorCode::CutStale));
        give(&mut v, &h.w, &late);
        assert!(v.reached_server_head());
        let draft = v.draft_closing(&chain_of(&h.w.m), false).unwrap();
        takes(&mut h, &mut v, 0, 0xC33, draft);
    }

    /// `s`, which the server is to take, in the log.
    fn sent(h: &mut Honest, s: &Signed) {
        assert_eq!(h.ask(s, &[]).answers[0], Ok(s.entry_ref), "{:?}", s.entry);
        h.w.log.advance(&s.entry_ref);
        h.all.push(s.clone());
    }

    /// The checkpoint each owner drafts is the one counted over the whole log,
    /// and the server takes it; so are the ones after it, once a manifest has
    /// let go of the closures. The logs have forks closed, closures let go,
    /// entries whose parent never came, and one of two is a second generation.
    #[test]
    fn the_server_takes_a_drafted_checkpoint() {
        let (logs, from) = asked(60);
        let (mut points, mut over_forks, mut dropped, mut later, mut blocked) = (0, 0, 0, 0, 0);
        for seed in from..from + logs {
            let r = &mut Random::new(0x6_0000 + seed);
            let mut h = Honest::new(format!("log {seed}"));
            let mut generation = 1;
            if r.one_in(2) {
                (0..6).for_each(|_| h.step(r));
                if let Some(end) = h.close(r) {
                    h = h.next_generation(end);
                    generation = 2;
                }
            }
            for round in 0..3 {
                for _ in 0..3 + r.below(6) {
                    if r.one_in(4) {
                        let who = r.below(2);
                        h.fork(r, who);
                    } else {
                        h.step(r);
                    }
                }
                // Its parent is nowhere: it waits, and the state counts it.
                let nowhere = OpRef {
                    device_id: h.w.m.device_id(),
                    op_id: Uuid::from_u128(0x7_0000 + round),
                };
                let what = Draft::ordinary(hash(h.manifest()), STREAM, vec![nowhere]);
                let what = what.in_epoch(h.section().key_epoch);
                let who = r.below(3);
                let waits = h.send(who, what);
                for who in 0..2 {
                    if h.head(who).is_none() {
                        continue;
                    }
                    let name = format!("{}, round {round}, {who}", seed);
                    let mut v = device(&h, h.signer(who));
                    if let Some(s) = &waits {
                        let outcome = v.outcome(&s.entry_ref);
                        if outcome == Some(EntryOutcome::BlockedCausalHistory) {
                            blocked += 1;
                        }
                    }
                    let section = v.draft_checkpoint().unwrap();
                    let (whole, state) = h.checkpoint(r, who, true);
                    assert_eq!(
                        Section::Checkpoint(section.clone()),
                        whole.section,
                        "{name}"
                    );
                    let op = 0x8_0000 + 8 * round + 4 * who as u128;
                    let at = v.next_entry(POINT).unwrap();
                    let what = Draft::control(POINT, at.manifest_hash, whole.section);
                    let point = signed_in(generation, h.signer(who), &at, op, what);
                    let at = at.after(&point.entry, hash(&point));
                    let mut next = v.draft_section().unwrap();
                    let before = next.closed_chains.len();
                    over_forks += next
                        .closed_chains
                        .iter()
                        .filter(|c| c.fork.is_some())
                        .count();
                    next.drop_covered(&section.frontier);
                    assert_eq!(next.closed_chains, [], "{name}");
                    sent(&mut h, &point);
                    h.points.push((point.clone(), state));
                    give(&mut v, &h.w, &point);
                    points += 1;
                    if generation == 2 {
                        later += 1;
                    }
                    // Not each time: the next checkpoint then has them to cover.
                    if r.one_in(2) {
                        let checked = {
                            let what = Section::Manifest(next.clone());
                            let what = Draft::control(MANIFEST, at.manifest_hash, what);
                            signed_in(generation, h.signer(who), &at, op + 1, what)
                        };
                        let answer = v.check_draft_manifest(&checked.entry, &h.w.certs);
                        assert_eq!(answer, Ok(()), "{name}");
                        sent(&mut h, &checked);
                        h.manifests.push(checked.clone());
                        give(&mut v, &h.w, &checked);
                        dropped += before;
                    }
                    assert!(v.reached_server_head(), "{name}");
                    assert_eq!(v.write_gate(), WriteGate::Open, "{name}");
                    assert_eq!(v.outcome(&point.entry_ref), Some(EntryOutcome::Applied));
                }
            }
        }
        let seen = [points, over_forks, dropped, later, blocked];
        assert!(logs < 60 || seen.iter().all(|&n| n > 5), "{seen:?}");
    }

    /// An edit over a branch of the generation before has its place by the base,
    /// once an owner carried the stream over. An editor's snapshot under the same
    /// `op_id` carries nothing: the server takes it, and the edit stays blocked.
    #[test]
    fn a_checkpoint_counts_the_base_of_its_generation() {
        let blocked = EntryOutcome::BlockedCausalHistory;
        for (who, outcome) in [(0, EntryOutcome::Applied), (2, blocked)] {
            let r = &mut Random::new(1);
            let mut h = Honest::new("over a base".into());
            let first = opd(hash(&h.w.genesis), 0xC41, vec![]);
            h.send(2, first).unwrap();
            let end = h.close(r).expect("closed");
            let mut h = h.next_generation(end);
            let mut carry = Draft::ordinary(hash(h.manifest()), STREAM, vec![]);
            carry.content_kind = entry::KIND_SNAPSHOT;
            let anchor = h.view(None).anchor;
            carry.op_id = Some(crate::v2::log::state::carry_op_id(&anchor, &STREAM));
            h.send(who, carry.in_epoch(h.section().key_epoch)).unwrap();
            let over = opd(hash(h.manifest()), 0xC42, vec![opref(&h.w.m, 0xC41)]);
            let over = h.send(2, over.in_epoch(h.section().key_epoch)).unwrap();
            let v = device(&h, &h.w.o);
            assert_eq!(v.outcome(&over.entry_ref), Some(outcome));
            let section = v.draft_checkpoint().unwrap();
            let (whole, _) = h.checkpoint(r, 0, true);
            assert_eq!(Section::Checkpoint(section.clone()), whole.section);
            let at = v.next_entry(POINT).unwrap();
            let what = Draft::control(POINT, at.manifest_hash, Section::Checkpoint(section));
            let point = signed_in(2, &h.w.o, &at, 0xC43, what);
            send_all(&mut h.server, &h.w.certs, &[point]);
        }
    }

    /// One request: the checkpoint, and the manifest that lets go of what it
    /// covers.
    #[test]
    fn a_checkpoint_and_the_manifest_that_drops_closures_go_together() {
        let mut h = Honest::new("closures".into());
        let mut v = device(&h, &h.w.o);
        for (n, who) in [2, 3].into_iter().enumerate() {
            let chain = h.head(who).unwrap().chain;
            let next = v.draft_closing(&chain, true).unwrap();
            takes(&mut h, &mut v, 0, 0xC51 + n as u128, next);
        }
        let section = v.draft_checkpoint().unwrap();
        let mut next = v.draft_section().unwrap();
        assert_eq!(next.closed_chains.len(), 2);
        next.drop_covered(&section.frontier);
        assert_eq!(next.closed_chains, []);
        let at = v.next_entry(POINT).unwrap();
        let what = Draft::control(POINT, at.manifest_hash, Section::Checkpoint(section));
        let point = signed_at(&h.w.o, &at, 0xC53, what);
        let at = at.after(&point.entry, hash(&point));
        let what = Draft::control(MANIFEST, at.manifest_hash, Section::Manifest(next));
        let lets_go = signed_at(&h.w.o, &at, 0xC54, what);
        send_all(&mut h.server, &h.w.certs, &[point.clone(), lets_go.clone()]);
        give_batch(&mut v, &h.w.certs, &parts(&[&point, &lets_go]));
        assert!(v.reached_server_head());
        assert_eq!(v.write_gate(), WriteGate::Open);
        assert_eq!(v.outcome(&lets_go.entry_ref), Some(EntryOutcome::Applied));
    }

    /// `m` wrote after the checkpoint, then its chain was closed: the server
    /// would refuse to let go of that closure.
    #[test]
    fn a_closure_above_the_checkpoint_stays() {
        let mut h = Honest::new("a closure above".into());
        let g = h.w.genesis.clone();
        h.send(2, opd(hash(&g), 0xC61, vec![])).unwrap();
        assert!(h.point(&mut Random::new(1), 0, true));
        let mut late = opd(hash(&g), 0xC62, vec![]);
        late.checkpoint_ref = Some(hash(&h.points[0].0));
        h.send(2, late).unwrap();
        let mut v = device(&h, &h.w.o);
        let next = v.draft_closing(&chain_of(&h.w.m), true).unwrap();
        takes(&mut h, &mut v, 0, 0xC63, next);
        let mut next = v.draft_section().unwrap();
        let point = h.points[0].0.clone();
        let old = &point_section(&point.entry).unwrap().frontier;
        next.drop_covered(old);
        assert_eq!(next, v.draft_section().unwrap());
        // Dropped all the same, it is refused.
        next.closed_chains.clear();
        let forced = drafted(&v, &h.w.o, 0xC64, next);
        let refused = h.ask(&forced, &[]).answers[0];
        assert_eq!(refused, Err(ErrorCode::ManifestChangeNotPermitted));
    }

    /// The server lost the checkpoint of `o`, and `o` wrote an edit in its place.
    /// `p`, which pinned the checkpoint, may close the chain and take people out
    /// as long as the view is not given the lost one. That is the caller's to
    /// keep: with it, the header names a checkpoint the server has not.
    #[test]
    fn a_lost_checkpoint_is_kept_from_the_view_that_drafts() {
        let mut h = Honest::new("a lost checkpoint".into());
        let g = h.w.genesis.clone();
        let section = Section::Checkpoint(point_over(&h.w, 1, None, &[]));
        let point = Draft::control(POINT, hash(&g), section);
        let point = h.w.log.sign(&h.w.o, 1, point);
        let pins = at_head(&h.w, &h.w.p, &[&g, &point]).pins();
        let edit = h.send(0, opd(hash(&g), 0xC41, vec![])).unwrap();
        for whom in [0, 3] {
            let chain = chain_of(h.signer(whom));
            let server = h.server.restored(&[g.body.clone(), edit.body.clone()]);
            let mut without = of(&h.w, &h.w.p, pins.clone(), &[&g, &edit]);
            let mut with = of(&h.w, &h.w.p, pins.clone(), &[&g, &edit, &point]);
            for v in [&mut without, &mut with] {
                assert!(!v.reached_server_head());
                assert_eq!(v.write_gate(), WriteGate::SpaceStopped);
            }
            let next = without.draft_closing(&chain, false).unwrap();
            let removal = drafted(&without, &h.w.p, 0xC42, next);
            let checked = without.check_draft_manifest(&removal.entry, &h.w.certs);
            assert_eq!(checked, Ok(()));
            let mut server = server.unwrap();
            let answer = send_to(&mut server, &h.w.certs, &removal);
            assert_eq!(answer, Ok(removal.entry_ref));

            // Given to the view: `o`'s chain cannot be closed, and what can be is
            // refused by the server.
            if whom == 0 {
                let refused = with.draft_closing(&chain, false);
                assert_eq!(refused, Err(ErrorCode::LogFork));
                continue;
            }
            let next = with.draft_closing(&chain, false).unwrap();
            let removal = drafted(&with, &h.w.p, 0xC43, next);
            assert_eq!(removal.entry.checkpoint_ref, Some(hash(&point)));
            let checked = with.check_draft_manifest(&removal.entry, &h.w.certs);
            assert_eq!(checked, Ok(()));
            let answer = h.ask(&removal, &[]).answers[0];
            assert_eq!(answer, Err(ErrorCode::LogReferenceUnknown));
        }
    }
}
