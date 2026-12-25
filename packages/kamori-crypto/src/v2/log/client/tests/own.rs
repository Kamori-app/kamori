use super::*;

pub(super) struct Ow {
    pub a: Signer,
    pub b: Signer,
    pub c: Signer,
    pub log: LogBuilder,
    pub certs: Certs,
    pub g: Signed,
}
pub(super) const ACC: [u8; 32] = [0xA1; 32];
pub(super) fn ow() -> Ow {
    let a = Signer::new(1, ACC, Uuid::from_u128(0x10), &["pim"]);
    let b = Signer::new(2, ACC, Uuid::from_u128(0x20), &["pim"]);
    let c = Signer::new(4, ACC, Uuid::from_u128(0x30), &["pim"]);
    let mut me = member(ACC, Role::Owner, &a);
    for s in [&b, &c] {
        me.devices.push(DeviceSlot {
            device_id: s.device_id(),
            chain_segment: 1,
            device_certificate_hash: s.certificate_hash,
        });
    }
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![me],
        closed_chains: vec![],
    };
    let mut log = LogBuilder::new(SPACE, 1);
    let g = log.append(
        &a,
        1,
        Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        ),
    );
    let certs = Certs(vec![
        a.certificate.clone(),
        b.certificate.clone(),
        c.certificate.clone(),
    ]);
    Ow {
        a,
        b,
        c,
        log,
        certs,
        g,
    }
}
/// The pins of the device that signed the world's genesis: the own store's
/// genesis, of the one account, and nothing else.
pub(super) fn created() -> Pins {
    let g = ow().g;
    Pins::created(Profile::OwnStore, &g.entry, g.entry_ref.entry_hash, &ACC).unwrap()
}
/// A view of the own store, of the device `own` of the world's account;
/// without `pins`, those of the world's genesis.
pub(super) fn ov(own: Option<Uuid>, pins: Option<Pins>) -> SpaceView {
    let own = own.map(|device_id| OwnIdentity {
        device_id,
        account_identity_hash: ACC,
    });
    let pins = pins.unwrap_or_else(created);
    SpaceView::new(Profile::OwnStore, SPACE, 1, [0; 32], None, own, Some(pins)).unwrap()
}
pub(super) fn gv(v: &mut SpaceView, w: &Ow, s: &Signed) {
    v.ingest(&s.body, &s.signature, &w.certs).unwrap();
}
pub(super) fn nm(prev: &Signed, edit: impl FnOnce(&mut ManifestSection)) -> Draft {
    let Section::Manifest(before) = &prev.entry.section else {
        unreachable!()
    };
    let mut next = before.clone();
    next.manifest_seq = before.manifest_seq + 1;
    next.prev_manifest_hash = prev.entry_ref.entry_hash;
    edit(&mut next);
    Draft::control(
        entry::KIND_MANIFEST,
        prev.entry_ref.entry_hash,
        Section::Manifest(next),
    )
    .in_epoch(before.key_epoch)
}
/// Appends with op ids tried until `pred` holds.
pub(super) fn grind(
    log: &mut LogBuilder,
    s: &Signer,
    seg: u64,
    d: &Draft,
    pred: impl Fn(&Signed) -> bool,
) -> Signed {
    for k in 0..10_000u128 {
        let mut d = d.clone();
        d.op_id = Some(Uuid::from_u128(
            0xF000_0000
                + k
                + (log
                    .head(&ChainId {
                        device_id: s.device_id(),
                        chain_segment: seg,
                    })
                    .position as u128)
                    * 0x10000
                + (s.device_id().as_u128() << 40),
        ));
        let e = log.sign(s, seg, d);
        if pred(&e) {
            log.advance(&e.entry_ref);
            return e;
        }
    }
    panic!("no hash");
}
pub(super) fn ch(s: &Signer, seg: u64) -> ChainId {
    ChainId {
        device_id: s.device_id(),
        chain_segment: seg,
    }
}
pub(super) fn pt(
    log: &LogBuilder,
    chains: &[ChainId],
    seq: u64,
    prev: Option<[u8; 32]>,
    admitted: &[&Signed],
) -> CpS {
    let list: Vec<(EntryRef, &LogEntry)> =
        admitted.iter().map(|s| (s.entry_ref, &s.entry)).collect();
    let state = crate::v2::log::state::compute_state(&list, None)
        .encode()
        .expect("a state");
    let mut frontier: Vec<EntryRef> = chains.iter().map(|c| log.head(c)).collect();
    frontier.sort_by_key(|r| (r.chain.device_id, r.chain.chain_segment));
    CpS {
        checkpoint_seq: seq,
        prev_checkpoint_hash: prev
            .unwrap_or(crate::v2::log::checkpoint::checkpoint_genesis(&SPACE, 1)),
        frontier,
        replaces_prefix: REPLACES_PREFIX_NONE,
        state_len: state.len() as u64,
        state_sha256: crate::v2::kdf::sha256(&state),
    }
}
fn all3(w: &Ow) -> Vec<ChainId> {
    vec![ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)]
}
fn history(variant: u32) -> (Ow, Vec<(String, Signed)>, Signer) {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let mut all: Vec<(String, Signed)> = vec![("g".into(), g.clone())];
    let a1 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
    // The race of manifests: a touches nothing, b admits d.
    let slot = |seg: u64| DeviceSlot {
        device_id: d.device_id(),
        chain_segment: seg,
        device_certificate_hash: d.certificate_hash,
    };
    let m2b = w
        .log
        .append(&w.b, 1, nm(&g, |m| m.members[0].devices.push(slot(2))));
    let hb = m2b.entry_ref.entry_hash;
    let a_wins = variant & 1 == 0;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        (s.entry_ref.entry_hash < hb) == a_wins
    });
    let d1 = w.log.append(&d, 2, opd(hb, 0x7003, vec![]));
    let c1 = w.log.append(
        &w.c,
        1,
        opd(m2a.entry_ref.entry_hash, 0x7004, vec![opref(&w.a, 0x7001)]),
    );
    let b2 = w
        .log
        .append(&w.b, 1, opd(hb, 0x7005, vec![opref(&w.b, 0x7002)]));
    // The race of checkpoints, each on its author's manifest.
    let base3 = all3(&w);
    let mut with_d = base3.clone();
    with_d.push(ch(&d, 2));
    let (ma, mb) = (m2a.entry_ref.entry_hash, hb);
    let adm_main: Vec<&Signed> = if a_wins {
        vec![&a1, &b1, &c1, &b2]
    } else {
        vec![&a1, &b1, &c1, &b2, &d1]
    };
    let sb = pt(&w.log, &with_d, 1, None, &[&a1, &b1, &c1, &b2, &d1]);
    let cpb = w.log.append(
        &w.b,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mb, Section::Checkpoint(sb)),
    );
    let hcb = cpb.entry_ref.entry_hash;
    let chains_a = if a_wins { &base3 } else { &with_d };
    let mut sa = pt(&w.log, chains_a, 1, None, &adm_main);
    // b's chain as a saw it: before b's checkpoint
    for f in sa.frontier.iter_mut() {
        if f.chain == ch(&w.b, 1) {
            *f = b2.entry_ref;
        }
    }
    let cpa_small = variant & 2 == 0;
    let cpa = grind(
        &mut w.log,
        &w.a,
        1,
        &Draft::control(entry::KIND_CHECKPOINT, ma, Section::Checkpoint(sa)),
        |s| (s.entry_ref.entry_hash < hcb) == cpa_small,
    );
    let mut dd = opd(ma, 0x7006, vec![opref(&w.c, 0x7004)]);
    dd.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let c2 = w.log.append(&w.c, 1, dd);
    let mut dd = opd(mb, 0x7007, vec![]);
    dd.checkpoint_ref = Some(hcb);
    let b3 = w.log.append(&w.b, 1, dd);
    // a goes on: a manifest on its own, that admits d if a's branch has none.
    let mut dd = nm(&m2a, |m| {
        if a_wins {
            m.members[0].devices.push(slot(3))
        }
    });
    dd.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let m3a = w.log.append(&w.a, 1, dd);
    let mut dd = opd(m3a.entry_ref.entry_hash, 0x7003, vec![]);
    dd.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let d2 = if a_wins {
        Some(w.log.append(&d, 3, dd))
    } else {
        None
    };
    for (n, s) in [
        ("a1", &a1),
        ("b1", &b1),
        ("m2a", &m2a),
        ("m2b", &m2b),
        ("d1", &d1),
        ("c1", &c1),
        ("b2", &b2),
        ("cpa", &cpa),
        ("cpb", &cpb),
        ("c2", &c2),
        ("b3", &b3),
        ("m3a", &m3a),
    ] {
        all.push((n.into(), s.clone()));
    }
    if let Some(s) = d2 {
        all.push(("d2".into(), s));
    }
    (w, all, d)
}

pub(super) fn applied(v: &SpaceView, s: &Signed) -> bool {
    v.outcome(&s.entry_ref) == Some(EntryOutcome::Applied)
}

pub(super) fn sound(v: &SpaceView) -> bool {
    matches!(v.health(), SpaceHealth::Ok | SpaceHealth::Syncing)
}

#[test]
fn an_honest_manifest_race_holds_across_a_restart() {
    let mut w = ow();
    let g = w.g.clone();
    let m2a = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m2b = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let mut v = ov(None, None);
    for s in [&g, &m2a, &m2b] {
        gv(&mut v, &w, s);
    }
    assert_eq!(v.health(), SpaceHealth::Ok);
    let mut again = ov(None, end(&mut v));
    for s in [&g, &m2a, &m2b] {
        gv(&mut again, &w, s);
    }
    assert_eq!(again.health(), SpaceHealth::Ok);
    assert!(applied(&again, &m2a) && applied(&again, &m2b));
    // The sibling first comes after the restart.
    for first in [&m2a, &m2b] {
        let mut v = ov(None, None);
        gv(&mut v, &w, &g);
        gv(&mut v, &w, first);
        let mut again = ov(None, end(&mut v));
        for s in [&g, &m2a, &m2b] {
            gv(&mut again, &w, s);
        }
        assert_eq!(again.health(), SpaceHealth::Ok);
    }
}

#[test]
fn an_honest_checkpoint_race_holds_across_a_restart() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let sa = pt(&w.log, &chains, 1, None, &[]);
    let cpa = w.log.sign(
        &w.a,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sa)),
    );
    let sb = pt(&w.log, &chains, 1, None, &[]);
    let cpb = w.log.sign(
        &w.b,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sb)),
    );
    let (small, large) = if cpa.entry_ref.entry_hash < cpb.entry_ref.entry_hash {
        (&cpa, &cpb)
    } else {
        (&cpb, &cpa)
    };
    let mut v = ov(None, None);
    gv(&mut v, &w, &g);
    gv(&mut v, &w, large);
    assert!(applied(&v, large));
    let mut again = ov(None, end(&mut v));
    for s in [&g, large, small] {
        gv(&mut again, &w, s);
    }
    assert_eq!(again.health(), SpaceHealth::Ok);
    assert!(applied(&again, small));
    assert_eq!(
        again.outcome(&large.entry_ref),
        Some(EntryOutcome::Discarded)
    );
}

#[test]
fn a_same_level_closure_leaves_the_other_manifest_a_candidate() {
    for between in [0usize, 1] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let e1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
        let bchain = ch(&w.b, 1);
        let bid = w.b.device_id();
        let m2a = w.log.append(
            &w.a,
            1,
            nm(&g, |m| {
                m.members[0].devices.retain(|d| d.device_id != bid);
                m.closed_chains.push(Closed {
                    chain: bchain,
                    position: 1,
                    entry_hash: e1.entry_ref.entry_hash,
                    fork: None,
                });
            }),
        );
        let mut all: Vec<&Signed> = vec![&g, &e1];
        let mids: Vec<Signed> = (0..between)
            .map(|k| w.log.append(&w.b, 1, opd(mh, 0x7002 + k as u128, vec![])))
            .collect();
        all.extend(mids.iter());
        let m2b = w.log.append(&w.b, 1, nm(&g, |_| {}));
        for order in [[&m2a, &m2b], [&m2b, &m2a]] {
            let mut v = ov(None, None);
            for s in all.iter().copied().chain(order) {
                gv(&mut v, &w, s);
            }
            assert!(sound(&v), "between {between}: {:?}", v.health());
            assert!(applied(&v, &m2a) && applied(&v, &m2b), "between {between}");
        }
    }
}

#[test]
fn a_mutual_closure_closes_both_in_any_order() {
    for between in [0usize, 1] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let a1 = w.log.append(&w.a, 1, opd(mh, 0x7101, vec![]));
        let b1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
        let mut mids = vec![];
        for k in 0..between {
            mids.push(w.log.append(&w.a, 1, opd(mh, 0x7200 + k as u128, vec![])));
            mids.push(w.log.append(&w.b, 1, opd(mh, 0x7300 + k as u128, vec![])));
        }
        let (aid, bid) = (w.a.device_id(), w.b.device_id());
        let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
        let m2a = w.log.append(
            &w.a,
            1,
            nm(&g, |m| {
                m.members[0].devices.retain(|d| d.device_id != bid);
                m.closed_chains.push(Closed {
                    chain: bc,
                    position: 1,
                    entry_hash: b1.entry_ref.entry_hash,
                    fork: None,
                });
            }),
        );
        let m2b = w.log.append(
            &w.b,
            1,
            nm(&g, |m| {
                m.members[0].devices.retain(|d| d.device_id != aid);
                m.closed_chains.push(Closed {
                    chain: ac,
                    position: a1.entry_ref.position,
                    entry_hash: a1.entry_ref.entry_hash,
                    fork: None,
                });
            }),
        );
        let mut all: Vec<&Signed> = vec![&g, &a1, &b1];
        all.extend(mids.iter());
        let mut seen = Vec::new();
        for order in [[&m2a, &m2b], [&m2b, &m2a]] {
            let mut v = ov(None, None);
            for s in all.iter().copied().chain(order) {
                gv(&mut v, &w, s);
            }
            assert!(sound(&v), "between {between}: {:?}", v.health());
            assert!(applied(&v, &m2a) && applied(&v, &m2b), "between {between}");
            for m in &mids {
                assert_eq!(
                    v.outcome(&m.entry_ref),
                    Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
                );
            }
            seen.push(end(&mut v));
        }
        assert_eq!(seen[0], seen[1]);
    }
}

#[test]
fn a_generation_close_that_cuts_a_candidate_is_no_compromise() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let s1 = pt(&w.log, &chains, 1, None, &[]);
    let cp = w.log.append(
        &w.a,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(s1)),
    );
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(cp.entry_ref.entry_hash);
    let close = w.log.append(&w.a, 1, d);
    let m2b = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let op = w.log.append(&w.c, 1, opd(mh, 0x7001, vec![]));
    let mut seen = Vec::new();
    for order in [[&g, &m2b, &op, &cp, &close], [&g, &cp, &close, &m2b, &op]] {
        let mut v = ov(Some(w.b.device_id()), None);
        for s in order {
            gv(&mut v, &w, s);
        }
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(applied(&v, &close));
        assert_eq!(
            v.outcome(&m2b.entry_ref),
            Some(EntryOutcome::ReturnedToQueue)
        );
        seen.push(end(&mut v));
    }
    assert_eq!(seen[0], seen[1]);
}

/// A closure of a manifest the generation close cuts asks for nothing: the
/// entry it names need not come.
#[test]
fn a_closure_cut_by_a_generation_close_waits_for_no_anchor() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let point = pt(&w.log, &chains, 1, None, &[]);
    let point = w.log.append(&w.a, 1, cpd(mh, point, None));
    let close = w.log.append(&w.a, 1, closed(mh, &point));
    // `b` closes `c` at an entry that is not here and opens it again, so its
    // manifest is no closing one, which would stand past the frontier.
    let missing = w.log.append(&w.c, 1, opd(mh, 0x7001, vec![]));
    let mut draft = revoking(&g, ch(&w.c, 1), missing.entry_ref);
    if let Section::Manifest(m) = &mut draft.section {
        m.members[0].devices.push(slot_of(&w.c, 2));
    }
    let cut = w.log.append(&w.b, 1, draft);
    let mut v = ov(None, None);
    for s in [&g, &cut] {
        gv(&mut v, &w, s);
    }
    assert!(applied(&v, &cut));
    assert_eq!(v.health(), SpaceHealth::Syncing);
    for order in [[&g, &cut, &point, &close], [&g, &point, &close, &cut]] {
        let mut v = ov(None, None);
        for s in order {
            gv(&mut v, &w, s);
        }
        assert!(applied(&v, &close));
        let refused = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        assert_eq!(v.outcome(&cut.entry_ref), refused);
        assert_eq!(v.health(), SpaceHealth::Ok);
    }
}

#[test]
fn a_reference_to_another_branch_does_not_count_for_monotonicity() {
    let mut w = ow();
    let g = w.g.clone();
    let m2b = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let m3b = w.log.append(&w.b, 1, nm(&m2b, |_| {}));
    let h = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < h
    });
    let m3a = w.log.append(&w.a, 1, nm(&m2a, |_| {}));
    let e1 = w
        .log
        .append(&w.c, 1, opd(m3b.entry_ref.entry_hash, 0x7001, vec![]));
    let e2 = w
        .log
        .append(&w.c, 1, opd(m2a.entry_ref.entry_hash, 0x7002, vec![]));
    let mut v = ov(Some(w.c.device_id()), None);
    for s in [&g, &m2b, &m3b, &e1, &m2a, &e2, &m3a] {
        gv(&mut v, &w, s);
    }
    assert!(sound(&v));
    assert!(applied(&v, &e2), "{:?}", v.outcome(&e2.entry_ref));
}

/// Late removals make the main branch shorter, and then longer again. `c` takes `b`
/// out below the last manifest that `a` has named, and `a` goes on under the one
/// before it; then comes the removal of `c`, which cuts the first one. Nobody was
/// wrong, and nothing `a` wrote is lost.
#[test]
fn a_reference_goes_back_with_the_main_branch() {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let Section::Manifest(mut start) = w.g.entry.section.clone() else {
        unreachable!()
    };
    start.members[0].devices.push(DeviceSlot {
        device_id: d.device_id(),
        chain_segment: 1,
        device_certificate_hash: d.certificate_hash,
    });
    let start = Draft::control(
        entry::KIND_MANIFEST,
        start.prev_manifest_hash,
        Section::Manifest(start),
    );
    w.log = LogBuilder::new(SPACE, 1);
    let g = w.log.append(&w.a, 1, start);
    let m2 = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.b, 1, nm(&m2, |_| {}));
    let m4 = w.log.append(&w.b, 1, nm(&m3, |_| {}));
    let larger = |than: &Signed| {
        let than = than.entry_ref.entry_hash;
        move |s: &Signed| s.entry_ref.entry_hash > than
    };
    let out_b = revoking(&m2, ch(&w.b, 1), m3.entry_ref);
    let out_b = grind(&mut w.log, &w.c, 1, &out_b, larger(&m3));
    let out_c = revoking(&g, ch(&w.c, 1), gen0(&ch(&w.c, 1)));
    let out_c = grind(&mut w.log, &d, 1, &out_c, larger(&m2));
    let genesis = g.entry_ref.entry_hash;
    let pins = Pins::created(Profile::OwnStore, &g.entry, genesis, &ACC).unwrap();
    let last = |v: &SpaceView| v.current_manifest().map(|(hash, _)| hash);

    // `a` reads, and writes under what is the last manifest for it.
    let mut v = ov(Some(w.a.device_id()), Some(pins.clone()));
    let mut all = vec![];
    for (come, under) in [
        (vec![&g, &m2, &m3, &m4], &m4),
        (vec![&out_b], &m3),
        (vec![&out_c], &m4),
    ] {
        for s in come {
            gv(&mut v, &w, s);
            all.push(s.clone());
        }
        v.reached_server_head();
        if v.alarm().is_some() {
            v.continue_after_alarm().unwrap();
        }
        assert_eq!(last(&v), Some(under.entry_ref.entry_hash));
        let op = 0x7010 + all.len() as u128;
        let edit = opd(under.entry_ref.entry_hash, op, vec![]);
        let edit = w.log.append(&w.a, 1, edit);
        gv(&mut v, &w, &edit);
        all.push(edit);
    }
    let mut other = ov(Some(d.device_id()), Some(pins));
    all.iter().rev().for_each(|s| gv(&mut other, &w, s));
    for v in [&v, &other] {
        assert!(sound(v), "{:?}", v.health());
        for s in &all {
            let is_cut = s.entry_ref == out_b.entry_ref;
            assert_eq!(applied(v, s), !is_cut, "{:?}", v.outcome(&s.entry_ref));
        }
    }
}

#[test]
fn a_smaller_checkpoint_that_cannot_come_does_not_hold_the_honest_one() {
    for revoked in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = all3(&w);
        let mut side = w.log.clone();
        let _h1 = side.append(&w.b, 1, opd(mh, 0x7801, vec![]));
        let _h2 = side.append(&w.b, 1, opd(mh, 0x7802, vec![]));
        let sa = pt(&w.log, &chains, 1, None, &[]);
        let cpa = w.log.append(
            &w.a,
            1,
            Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sa)),
        );
        let ha = cpa.entry_ref.entry_hash;
        let sb = pt(&side, &chains, 1, None, &[]);
        let cpb = grind(
            &mut side,
            &w.b,
            1,
            &Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sb)),
            |s| s.entry_ref.entry_hash < ha,
        );
        let mut v = ov(None, None);
        gv(&mut v, &w, &g);
        if revoked {
            let bid = w.b.device_id();
            let bc = ch(&w.b, 1);
            let genesis = entry::chain_genesis(&SPACE, 1, &bc);
            let m = w.log.append(
                &w.c,
                1,
                nm(&g, |m| {
                    m.members[0].devices.retain(|d| d.device_id != bid);
                    m.closed_chains.push(Closed {
                        chain: bc,
                        position: 0,
                        entry_hash: genesis,
                        fork: None,
                    });
                }),
            );
            gv(&mut v, &w, &m);
        }
        gv(&mut v, &w, &cpa);
        gv(&mut v, &w, &cpb);
        assert!(
            applied(&v, &cpa),
            "revoked {revoked}: {:?}",
            v.outcome(&cpa.entry_ref)
        );
    }
}

#[test]
fn a_checkpoint_sealed_by_a_generation_close_holds_its_level() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let sa = pt(&w.log, &chains, 1, None, &[]);
    let sb = sa.clone();
    let cpa = w.log.append(
        &w.a,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sa)),
    );
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let close = w.log.append(&w.a, 1, d);
    let ha = cpa.entry_ref.entry_hash;
    let cpb = grind(
        &mut w.log,
        &w.b,
        1,
        &Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sb)),
        |s| s.entry_ref.entry_hash < ha,
    );
    let op = w.log.append(&w.c, 1, opd(mh, 0x7001, vec![]));
    let mut v = ov(Some(w.c.device_id()), None);
    for s in [&g, &cpa, &close, &op] {
        gv(&mut v, &w, s);
    }
    v.reached_server_head();
    let pins = v.pins().unwrap();
    assert!(pins.generation_close.is_some());
    gv(&mut v, &w, &cpb);
    v.reached_server_head();
    assert!(applied(&v, &cpa) && applied(&v, &close));
    assert_eq!(v.pins(), Some(pins.clone()));
    let mut again = ov(Some(w.c.device_id()), Some(pins.clone()));
    for s in [&g, &cpa, &close, &op, &cpb] {
        gv(&mut again, &w, s);
    }
    again.reached_server_head();
    assert_eq!(again.health(), SpaceHealth::Ok);
    assert_eq!(again.pins(), Some(pins.clone()));
}

#[test]
fn a_checkpoint_set_may_hold_an_entry_that_saw_one_past_a_closure() {
    for seen in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let b1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
        let b2 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
        let mut d = opd(mh, 0x7003, vec![]);
        if seen {
            d.seen_heads = vec![b2.entry_ref];
        }
        let c1 = w.log.append(&w.c, 1, d);
        let bid = w.b.device_id();
        let bc = ch(&w.b, 1);
        let m2 = w.log.append(
            &w.a,
            1,
            nm(&g, |m| {
                m.members[0].devices.retain(|x| x.device_id != bid);
                m.closed_chains.push(Closed {
                    chain: bc,
                    position: 1,
                    entry_hash: b1.entry_ref.entry_hash,
                    fork: None,
                });
            }),
        );
        let mut s = pt(&w.log, &all3(&w), 1, None, &[&b1, &c1]);
        for f in s.frontier.iter_mut() {
            if f.chain == bc {
                *f = b1.entry_ref;
            }
        }
        let cp = w.log.append(
            &w.a,
            1,
            Draft::control(
                entry::KIND_CHECKPOINT,
                m2.entry_ref.entry_hash,
                Section::Checkpoint(s),
            ),
        );
        let mut v = ov(Some(bid), None);
        for e in [&g, &b1, &b2, &c1, &m2, &cp] {
            gv(&mut v, &w, e);
        }
        assert!(
            applied(&v, &cp),
            "seen {seen}: {:?}",
            v.outcome(&cp.entry_ref)
        );
    }
}

/// Every order of an honest history, and every prefix of it, is sound and
/// ends the same.
fn same_in_every_order(w: &Ow, all: &[(String, Signed)], owns: &[Option<Uuid>]) {
    for &own in owns {
        let run = |order: &[usize]| {
            let mut v = ov(own, None);
            for &k in order {
                gv(&mut v, w, &all[k].1);
                assert!(
                    sound(&v),
                    "{:?} after {:?}",
                    v.health(),
                    order.iter().map(|&k| &all[k].0).collect::<Vec<_>>()
                );
            }
            let out: Vec<_> = all.iter().map(|e| v.outcome(&e.1.entry_ref)).collect();
            let mut st = v.checkpoint_states();
            st.sort();
            (v.health(), out, end(&mut v), st)
        };
        let base: Vec<usize> = (0..all.len()).collect();
        let want = run(&base);
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..60 {
            let mut order = base.clone();
            for i in (1..order.len()).rev() {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                order.swap(i, (seed >> 33) as usize % (i + 1));
            }
            assert_eq!(run(&order), want);
        }
    }
}

#[test]
fn an_honest_checkpoint_race_with_a_manifest_on_it_is_sound_in_every_order() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
    let chains = all3(&w);
    let sb = pt(&w.log, &chains, 1, None, &[&b1]);
    let cpb = w.log.append(
        &w.b,
        1,
        Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sb)),
    );
    let mut sa = pt(&w.log, &chains, 1, None, &[]);
    for f in sa.frontier.iter_mut() {
        if f.chain == ch(&w.b, 1) {
            *f = EntryRef {
                chain: f.chain,
                position: 0,
                entry_hash: entry::chain_genesis(&SPACE, 1, &f.chain),
            };
        }
    }
    let hb = cpb.entry_ref.entry_hash;
    let cpa = grind(
        &mut w.log,
        &w.a,
        1,
        &Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(sa)),
        |s| s.entry_ref.entry_hash > hb,
    );
    let mut d = nm(&g, |_| {});
    d.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let m2a = w.log.append(&w.a, 1, d);
    let all: Vec<(String, Signed)> = [
        ("g", &g),
        ("b1", &b1),
        ("cpb", &cpb),
        ("cpa", &cpa),
        ("m2a", &m2a),
    ]
    .into_iter()
    .map(|(n, s)| (n.to_string(), s.clone()))
    .collect();
    same_in_every_order(&w, &all, &[None]);
}

#[test]
fn a_closure_removed_over_a_checkpoint_a_main_switch_drops_is_sound_in_every_order() {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let cid = w.c.device_id();
    let cc = ch(&w.c, 1);
    let cgen = entry::chain_genesis(&SPACE, 1, &cc);
    let m2 = w.log.append(
        &w.a,
        1,
        nm(&g, |m| {
            m.members[0].devices.retain(|x| x.device_id != cid);
            m.closed_chains.push(Closed {
                chain: cc,
                position: 0,
                entry_hash: cgen,
                fork: None,
            });
        }),
    );
    let m3a = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let ha = m3a.entry_ref.entry_hash;
    let slot = DeviceSlot {
        device_id: d.device_id(),
        chain_segment: 3,
        device_certificate_hash: d.certificate_hash,
    };
    let m3b = grind(
        &mut w.log,
        &w.b,
        1,
        &nm(&m2, |m| m.members[0].devices.push(slot)),
        |s| s.entry_ref.entry_hash < ha,
    );
    let mut sa = pt(&w.log, &all3(&w), 1, None, &[]);
    for f in sa.frontier.iter_mut() {
        if f.chain == ch(&w.b, 1) {
            *f = EntryRef {
                chain: f.chain,
                position: 0,
                entry_hash: entry::chain_genesis(&SPACE, 1, &f.chain),
            };
        }
    }
    let cpa = w.log.append(
        &w.a,
        1,
        Draft::control(entry::KIND_CHECKPOINT, ha, Section::Checkpoint(sa)),
    );
    let mut dd = nm(&m3a, |m| m.closed_chains.clear());
    dd.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let m4a = w.log.append(&w.a, 1, dd);
    let all: Vec<(String, Signed)> = [
        ("g", &g),
        ("m2", &m2),
        ("m3a", &m3a),
        ("cpa", &cpa),
        ("m4a", &m4a),
        ("m3b", &m3b),
    ]
    .into_iter()
    .map(|(n, s)| (n.to_string(), s.clone()))
    .collect();
    same_in_every_order(&w, &all, &[None]);
}

#[test]
fn an_honest_own_store_history_with_races_is_the_same_in_every_order() {
    for variant in [0, 1, 2, 3] {
        let (w, all, d) = history(variant);
        same_in_every_order(
            &w,
            &all,
            &[None, Some(d.device_id()), Some(w.c.device_id())],
        );
    }
}

pub(super) fn cpd(mh: [u8; 32], s: CpS, cref: Option<[u8; 32]>) -> Draft {
    let mut d = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(s));
    d.checkpoint_ref = cref;
    d
}

pub(super) fn closed(mh: [u8; 32], cp: &Signed) -> Draft {
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(cp.entry_ref.entry_hash);
    d
}

#[test]
fn a_checkpoint_waiting_behind_a_stuck_sibling_still_beats_a_larger_one() {
    for x_first in [true, false] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = all3(&w);
        let mut side = w.log.clone();
        side.append(&w.c, 1, opd(mh, 0x7801, vec![]));
        side.append(&w.c, 1, opd(mh, 0x7802, vec![]));
        let s = pt(&w.log, &chains, 1, None, &[]);
        let (xs, ss) = if x_first { (&w.a, &w.b) } else { (&w.b, &w.a) };
        let x = w.log.sign(xs, 1, cpd(mh, s.clone(), None));
        let hx = x.entry_ref.entry_hash;
        let mut l2 = w.log.clone();
        let sm = grind(&mut l2, ss, 1, &cpd(mh, s.clone(), None), |e| {
            e.entry_ref.entry_hash < hx
        });
        let hs = sm.entry_ref.entry_hash;
        let st = pt(&side, &chains, 1, None, &[]);
        let t = grind(&mut side, &w.c, 1, &cpd(mh, st, None), |e| {
            e.entry_ref.entry_hash < hs
        });
        let mut v = ov(None, None);
        for e in [&g, &x, &sm, &t] {
            gv(&mut v, &w, e);
        }
        assert!(
            applied(&v, &sm),
            "x_first {x_first}: {:?}",
            v.outcome(&sm.entry_ref)
        );
        assert_eq!(v.outcome(&x.entry_ref), Some(EntryOutcome::Discarded));
    }
}

#[test]
fn a_generation_close_holds_the_checkpoints_under_it() {
    for with_close in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = all3(&w);
        let s1 = pt(&w.log, &chains, 1, None, &[]);
        let cpa1 = w.log.append(&w.a, 1, cpd(mh, s1.clone(), None));
        let h1 = cpa1.entry_ref.entry_hash;
        let s2 = pt(&w.log, &chains, 2, Some(h1), &[]);
        let cpa2 = w.log.append(&w.a, 1, cpd(mh, s2, Some(h1)));
        let close = w.log.append(&w.a, 1, closed(mh, &cpa2));
        let cpb1 = grind(&mut w.log, &w.b, 1, &cpd(mh, s1, None), |e| {
            e.entry_ref.entry_hash < h1
        });
        let mut first: Vec<&Signed> = vec![&g, &cpa1, &cpa2];
        if with_close {
            first.push(&close);
        }
        let mut v = ov(Some(w.c.device_id()), None);
        for e in &first {
            gv(&mut v, &w, e);
        }
        let pins = end(&mut v).unwrap();
        gv(&mut v, &w, &cpb1);
        let mut again = ov(Some(w.c.device_id()), Some(pins.clone()));
        for e in first.iter().copied().chain([&cpb1]) {
            gv(&mut again, &w, e);
        }
        for v in [&mut v, &mut again] {
            v.reached_server_head();
            assert!(sound(v), "close {with_close}: {:?}", v.health());
            if with_close {
                assert!(applied(v, &cpa1) && applied(v, &cpa2) && applied(v, &close));
                assert_eq!(v.pins(), Some(pins.clone()));
            } else {
                assert!(applied(v, &cpb1));
            }
        }
    }
}

#[test]
fn a_pinned_close_that_comes_first_only_waits() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
    let s1 = pt(&w.log, &chains, 1, None, &[&b1]);
    let cp = w.log.append(&w.a, 1, cpd(mh, s1, None));
    let close = w.log.append(&w.a, 1, closed(mh, &cp));
    let mut v = ov(None, None);
    for e in [&g, &b1, &cp, &close] {
        gv(&mut v, &w, e);
    }
    let pins = end(&mut v).unwrap();
    for order in [
        [&g, &b1, &cp, &close],
        [&close, &cp, &g, &b1],
        [&g, &cp, &close, &b1],
    ] {
        let mut again = ov(None, Some(pins.clone()));
        for e in order {
            gv(&mut again, &w, e);
            assert!(sound(&again), "{:?}", again.health());
        }
    }
}

#[test]
fn a_checkpoint_past_a_lagging_cut_loses_to_the_cut() {
    for revoker_first in [false, true] {
        let w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = all3(&w);
        let (victim, revoker) = if revoker_first {
            (&w.c, &w.b)
        } else {
            (&w.b, &w.c)
        };
        let (vid, vc) = (victim.device_id(), ch(victim, 1));
        let vgen = entry::chain_genesis(&SPACE, 1, &vc);
        let mut l = w.log.clone();
        let v1 = l.append(victim, 1, opd(mh, 0x7001, vec![]));
        let s = pt(&l, &chains, 1, None, &[&v1]);
        let cpv = l.append(victim, 1, cpd(mh, s, None));
        let m2 = l.append(
            revoker,
            1,
            nm(&g, |m| {
                m.members[0].devices.retain(|x| x.device_id != vid);
                m.closed_chains.push(Closed {
                    chain: vc,
                    position: 0,
                    entry_hash: vgen,
                    fork: None,
                });
            }),
        );
        let r1 = l.append(revoker, 1, opd(m2.entry_ref.entry_hash, 0x7002, vec![]));
        let mut ends = Vec::new();
        for order in [vec![&g, &m2, &r1, &v1, &cpv], vec![&g, &v1, &cpv, &m2, &r1]] {
            let mut v = ov(None, None);
            for e in &order {
                gv(&mut v, &w, e);
            }
            assert!(sound(&v), "revoker_first {revoker_first}: {:?}", v.health());
            assert!(
                applied(&v, &m2) && applied(&v, &r1),
                "revoker_first {revoker_first}"
            );
            assert!(!applied(&v, &cpv));
            ends.push(end(&mut v));
        }
        assert_eq!(ends[0], ends[1]);
        let mut v = ov(None, None);
        for e in [&g, &m2, &r1] {
            gv(&mut v, &w, e);
        }
        let mut again = ov(None, end(&mut v));
        for e in [&g, &m2, &r1, &v1, &cpv] {
            gv(&mut again, &w, e);
        }
        assert!(sound(&again) && applied(&again, &m2) && !applied(&again, &cpv));
    }
}

#[test]
fn a_close_that_does_not_apply_seals_nothing() {
    for against_close in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = all3(&w);
        let b0 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
        let s = pt(&w.log, &chains, 1, None, &[&b0]);
        let cpa = w.log.append(&w.a, 1, cpd(mh, s.clone(), None));
        let ha = cpa.entry_ref.entry_hash;
        let close_a = w.log.append(&w.a, 1, closed(mh, &cpa));
        let cpb = grind(&mut w.log, &w.b, 1, &cpd(mh, s, None), |e| {
            (e.entry_ref.entry_hash < ha) == against_close
        });
        // Its "close" repeats b's own op id: refused.
        let mut bad = closed(mh, &cpb);
        bad.op_id = Some(Uuid::from_u128(0x7001));
        let close_b = w.log.append(&w.b, 1, bad);
        let mut first: Vec<&Signed> = vec![&g, &b0, &cpa];
        if against_close {
            first.push(&close_a);
        }
        let mut v = ov(None, None);
        for e in &first {
            gv(&mut v, &w, e);
        }
        let pins = end(&mut v).unwrap();
        for e in [&cpb, &close_b] {
            gv(&mut v, &w, e);
        }
        assert!(applied(&v, &cpa), "against_close {against_close}");
        assert!(!applied(&v, &close_b));
        if against_close {
            assert!(applied(&v, &close_a));
        }
        let mut again = ov(None, Some(pins));
        for e in first.iter().copied().chain([&cpb, &close_b]) {
            gv(&mut again, &w, e);
        }
        assert!(
            sound(&again),
            "against_close {against_close}: {:?}",
            again.health()
        );
    }
}

#[test]
fn a_lower_manifest_that_cuts_a_remembered_candidate_is_a_compromise() {
    let mut w = ow();
    let g = w.g.clone();
    let (aid, bid) = (w.a.device_id(), w.b.device_id());
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let bgen = entry::chain_genesis(&SPACE, 1, &bc);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(
        &w.a,
        1,
        nm(&m2, |m| {
            m.members[0].devices.retain(|x| x.device_id != bid);
            m.closed_chains.push(Closed {
                chain: bc,
                position: 0,
                entry_hash: bgen,
                fork: None,
            });
        }),
    );
    let bcert = w.b.certificate_hash;
    // b, closed at level 3, writes a level-2 manifest that closes a below m3.
    let m2t = w.log.append(
        &w.b,
        1,
        nm(&g, |m| {
            m.members[0]
                .devices
                .retain(|x| x.device_id != aid && x.device_id != bid);
            m.members[0].devices.insert(
                0,
                DeviceSlot {
                    device_id: bid,
                    chain_segment: 2,
                    device_certificate_hash: bcert,
                },
            );
            m.members[0].devices.sort_by_key(|x| x.device_id);
            m.closed_chains.push(Closed {
                chain: ac,
                position: 2,
                entry_hash: m2.entry_ref.entry_hash,
                fork: None,
            });
            m.closed_chains.push(Closed {
                chain: bc,
                position: 0,
                entry_hash: bgen,
                fork: None,
            });
        }),
    );
    // The candidate is remembered by the pins of a whole read (2b).
    let mut v = ov(Some(aid), None);
    for e in [&g, &m2, &m3] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    let pins = v.pins().unwrap();
    gv(&mut v, &w, &m2t);
    v.reached_server_head();
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    let mut again = ov(Some(aid), Some(pins));
    for e in [&m2t, &g, &m2, &m3] {
        gv(&mut again, &w, e);
    }
    again.reached_server_head();
    assert_eq!(
        again.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    // What the pins hold stays applied against the rules, in its epoch.
    assert!(applied(&again, &m3));
    epochs::its_epochs_are_in_the_pinned_line(&again, "a pinned candidate cut");
}

pub(super) fn gen0(chain: &ChainId) -> EntryRef {
    EntryRef {
        chain: *chain,
        position: 0,
        entry_hash: entry::chain_genesis(&SPACE, 1, chain),
    }
}

/// A manifest after `prev` that takes the device of `chain` out and closes
/// its chain at `at`.
pub(super) fn revoking(prev: &Signed, chain: ChainId, at: EntryRef) -> Draft {
    nm(prev, |m| {
        m.members[0]
            .devices
            .retain(|x| x.device_id != chain.device_id);
        m.closed_chains.push(Closed {
            chain,
            position: at.position,
            entry_hash: at.entry_hash,
            fork: None,
        });
        m.closed_chains
            .sort_by_key(|c| (c.chain.device_id, c.chain.chain_segment));
    })
}

pub(super) fn outcomes(v: &SpaceView, all: &[&Signed]) -> Vec<Option<EntryOutcome>> {
    all.iter().map(|s| v.outcome(&s.entry_ref)).collect()
}

#[test]
fn a_revoked_device_cannot_close_the_generation_past_its_revocation() {
    // Whichever chain is read first, and with or without an honest
    // checkpoint beside the revoked device's one.
    for (vi, ri) in [(1, 2), (2, 1), (1, 0)] {
        for honest_point in [false, true] {
            let w = ow();
            let g = w.g.clone();
            let mh = g.entry_ref.entry_hash;
            let chains = all3(&w);
            let signers = [&w.a, &w.b, &w.c];
            let (victim, revoker) = (signers[vi], signers[ri]);
            let third = signers[3 - vi - ri];
            let vc = ch(victim, 1);
            let mut l = w.log.clone();
            let mut sh = pt(&l, &chains, 1, None, &[]);
            let v1 = l.append(victim, 1, opd(mh, 0x7001, vec![]));
            let mut s = pt(&l, &chains, 1, None, &[&v1]);
            let cph = honest_point.then(|| {
                for f in sh.frontier.iter_mut() {
                    if f.chain == vc {
                        *f = gen0(&vc);
                    }
                }
                l.append(third, 1, cpd(mh, sh, None))
            });
            let floor = cph.as_ref().map(|h| h.entry_ref.entry_hash);
            for f in s.frontier.iter_mut() {
                if f.chain == vc {
                    *f = v1.entry_ref;
                }
            }
            let cpv = grind(&mut l, victim, 1, &cpd(mh, s, None), |e| {
                floor.is_none_or(|h| e.entry_ref.entry_hash > h)
            });
            let close = l.append(victim, 1, closed(mh, &cpv));
            let m2 = l.append(revoker, 1, revoking(&g, vc, gen0(&vc)));
            let r1 = l.append(revoker, 1, opd(m2.entry_ref.entry_hash, 0x7002, vec![]));
            let mut honest: Vec<&Signed> = vec![&g, &m2, &r1];
            honest.extend(cph.iter());
            let stolen = [&v1, &cpv, &close];
            let tag = format!("victim {vi}, revoker {ri}, honest point {honest_point}");
            let mut ends = Vec::new();
            let orders: [Vec<&Signed>; 2] = [
                honest.iter().chain(&stolen).copied().collect(),
                [&g].into_iter()
                    .chain(stolen)
                    .chain(honest[1..].iter().copied())
                    .collect(),
            ];
            for order in &orders {
                let mut v = ov(None, None);
                for e in order {
                    gv(&mut v, &w, e);
                }
                assert!(sound(&v), "{tag}: {:?}", v.health());
                assert!(applied(&v, &m2) && applied(&v, &r1), "{tag}");
                assert!(!applied(&v, &cpv) && !applied(&v, &close), "{tag}");
                let pins = end(&mut v);
                assert_eq!(pins.as_ref().unwrap().generation_close, None, "{tag}");
                ends.push((outcomes(&v, order), pins));
            }
            assert_eq!(ends[0].1, ends[1].1, "{tag}");
            // The revocation remembered, the rest after a restart.
            let mut v = ov(None, None);
            for e in &honest {
                gv(&mut v, &w, e);
            }
            let mut again = ov(None, end(&mut v));
            for e in stolen.iter().rev().chain(&honest) {
                gv(&mut again, &w, e);
            }
            again.reached_server_head();
            assert!(sound(&again), "{tag}: {:?}", again.health());
            assert!(applied(&again, &m2) && !applied(&again, &close), "{tag}");
        }
    }
}

#[test]
fn a_closure_with_an_unknown_anchor_does_not_undo_a_revocation() {
    // With and without an ordinary entry before the revocation in its chain.
    for with_op in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let aid = w.a.device_id();
        let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
        let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
        let a3 = with_op.then(|| {
            w.log
                .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7100, vec![]))
        });
        let m3 = w.log.append(&w.a, 1, revoking(&m2, bc, gen0(&bc)));
        let a4 = w
            .log
            .append(&w.a, 1, opd(m3.entry_ref.entry_hash, 0x7101, vec![]));
        // The revoked device answers a level below: it closes the revoker's
        // chain far above anything that will ever come.
        let far = EntryRef {
            chain: ac,
            position: 100,
            entry_hash: [0x77; 32],
        };
        // Of two manifests of a level the smaller hash leads: `m2` stays on
        // the main branch.
        let m2t = grind(&mut w.log, &w.b, 1, &revoking(&g, ac, far), |s| {
            s.entry_ref.entry_hash > m2.entry_ref.entry_hash
        });
        let b2 = w
            .log
            .append(&w.b, 1, opd(m2t.entry_ref.entry_hash, 0x7102, vec![]));
        let a5 = w
            .log
            .append(&w.a, 1, opd(m3.entry_ref.entry_hash, 0x7103, vec![]));
        let mut first: Vec<&Signed> = vec![&g, &m2];
        first.extend(a3.iter());
        first.extend([&m3, &a4]);
        let late = [&m2t, &b2, &a5];
        let holds = |v: &SpaceView, tag: &str| {
            assert!(sound(v), "{tag}, op {with_op}: {:?}", v.health());
            assert_eq!(
                v.outcome(&b2.entry_ref),
                Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
                "{tag}, op {with_op}"
            );
        };
        // The device that pinned the revocation, in the same session: the
        // revoked device's reply is an alarm (2b, C-2), and «continue»
        // undoes nothing.
        let mut v = ov(Some(aid), None);
        for e in &first {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        let pins = v.pins().unwrap();
        for e in late {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        assert_eq!(
            v.health(),
            SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
        );
        assert!(applied(&v, &m3) && applied(&v, &a4));
        v.continue_after_alarm().unwrap();
        holds(&v, "same session");
        assert!(applied(&v, &m3) && applied(&v, &a4));
        assert!(
            v.take_changes()
                .rolled_back
                .iter()
                .all(|r| *r != m3.entry_ref && *r != a4.entry_ref)
        );
        // The same device after a restart, in another order.
        let mut again = ov(Some(aid), Some(pins));
        for e in late.iter().chain(&first) {
            gv(&mut again, &w, e);
        }
        again.reached_server_head();
        assert_eq!(
            again.health(),
            SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
        );
        again.continue_after_alarm().unwrap();
        holds(&again, "restart");
        assert!(applied(&again, &m3) && applied(&again, &a4));
        // A device that never saw the revocation applied.
        for order in [
            first.iter().chain(&late).copied().collect::<Vec<_>>(),
            late.iter().chain(&first).copied().collect::<Vec<_>>(),
        ] {
            let mut fresh = ov(None, None);
            for e in order {
                gv(&mut fresh, &w, e);
            }
            holds(&fresh, "fresh");
        }
        // Read after the closure, the revocation's entry waits behind the
        // ordinary one before it, and holds all the same.
        let mut fresh = ov(None, None);
        for e in late.iter().chain(&first) {
            gv(&mut fresh, &w, e);
        }
        assert_eq!(applied(&fresh, &m3), !with_op);
        assert_eq!(fresh.health(), SpaceHealth::Syncing);
    }
}

/// The branch of `a` drops a covered closure over its own checkpoint and
/// revokes `b`, while `b`'s smaller manifest takes the main branch.
pub(super) fn main_switch_under_a_dropped_closure() -> (Ow, [Signed; 6]) {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let (bc, cc) = (ch(&w.b, 1), ch(&w.c, 1));
    let m2 = w.log.append(&w.a, 1, revoking(&g, cc, gen0(&cc)));
    let m3a = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let ha = m3a.entry_ref.entry_hash;
    let slot = DeviceSlot {
        device_id: d.device_id(),
        chain_segment: 3,
        device_certificate_hash: d.certificate_hash,
    };
    let m3b = grind(
        &mut w.log,
        &w.b,
        1,
        &nm(&m2, |m| m.members[0].devices.push(slot)),
        |s| s.entry_ref.entry_hash < ha,
    );
    let mut sa = pt(&w.log, &all3(&w), 1, None, &[]);
    for f in sa.frontier.iter_mut() {
        if f.chain == bc {
            *f = gen0(&bc);
        }
    }
    let cpa = w.log.append(&w.a, 1, cpd(ha, sa, None));
    let mut dd = revoking(&m3a, bc, gen0(&bc));
    if let Section::Manifest(m) = &mut dd.section {
        m.closed_chains.retain(|c| c.chain != cc);
    }
    dd.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let m4a = w.log.append(&w.a, 1, dd);
    (w, [g, m2, m3a, cpa, m4a, m3b])
}

#[test]
fn an_honest_main_switch_leaves_every_candidate_and_no_alarm() {
    let (w, [g, m2, m3a, cpa, m4a, m3b]) = main_switch_under_a_dropped_closure();
    let all = [&g, &m2, &m3a, &cpa, &m4a, &m3b];
    // The device that held a's branch as the main one: it pinned the
    // revocation of b, so b's manifest past it is an alarm (2b, C-2), lifted
    // with «continue».
    let mut v = ov(None, None);
    for s in &all[..5] {
        gv(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(applied(&v, &m4a) && applied(&v, &cpa));
    let pins = v.pins().unwrap();
    gv(&mut v, &w, &m3b);
    v.reached_server_head();
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    v.continue_after_alarm().unwrap();
    // The same device after a restart.
    let mut again = ov(None, Some(pins));
    for s in [&m3b, &g, &m2, &m3a, &cpa, &m4a] {
        gv(&mut again, &w, s);
    }
    again.reached_server_head();
    assert_eq!(
        again.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    again.continue_after_alarm().unwrap();
    // A device that saw b's manifest first.
    let mut other = ov(None, None);
    for s in [&g, &m2, &m3b, &m3a, &cpa, &m4a] {
        gv(&mut other, &w, s);
    }
    other.reached_server_head();
    for (tag, v) in [("session", &v), ("restart", &again), ("other", &other)] {
        assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
        // Every manifest stays a candidate, the revocation of a's branch
        // included, whichever branch is the main one.
        for m in [&m2, &m3a, &m3b, &m4a] {
            assert!(applied(v, m), "{tag}: {:?}", v.outcome(&m.entry_ref));
        }
        assert_eq!(outcomes(v, &all), outcomes(&other, &all), "{tag}");
    }
    assert_eq!(v.pins().unwrap().manifests, other.pins().unwrap().manifests);
}

#[test]
fn a_manifest_after_an_entry_the_main_branch_refuses_is_still_a_candidate() {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let cc = ch(&w.c, 1);
    let slot = DeviceSlot {
        device_id: d.device_id(),
        chain_segment: 2,
        device_certificate_hash: d.certificate_hash,
    };
    // b admits d; d writes, then revokes c. a's smaller manifest knows no d.
    let m2b = w
        .log
        .append(&w.b, 1, nm(&g, |m| m.members[0].devices.push(slot)));
    let hb = m2b.entry_ref.entry_hash;
    let d1 = w.log.append(&d, 2, opd(hb, 0x7001, vec![]));
    let m3d = w.log.append(&d, 2, revoking(&m2b, cc, gen0(&cc)));
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let c1 = w.log.append(&w.c, 1, opd(hb, 0x7002, vec![]));
    let all = [&g, &m2b, &d1, &m3d, &m2a, &c1];
    let mut v = ov(None, None);
    for s in &all[..4] {
        gv(&mut v, &w, s);
    }
    assert!(applied(&v, &d1) && applied(&v, &m3d));
    let pins = end(&mut v).unwrap();
    for s in &all[4..] {
        gv(&mut v, &w, s);
    }
    let mut again = ov(None, Some(pins));
    for s in all.iter().rev() {
        gv(&mut again, &w, s);
    }
    let mut other = ov(None, None);
    for s in [&g, &m2a, &m2b, &c1, &m3d, &d1] {
        gv(&mut other, &w, s);
    }
    for (tag, v) in [("session", &v), ("restart", &again), ("other", &other)] {
        assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
        // d's entry is not the main branch's to admit; its revocation of c
        // holds all the same.
        assert_eq!(
            v.outcome(&d1.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAuthorNotPermitted)),
            "{tag}"
        );
        assert!(applied(v, &m3d), "{tag}: {:?}", v.outcome(&m3d.entry_ref));
        assert_eq!(
            v.outcome(&c1.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
            "{tag}"
        );
    }
}

/// Two checkpoints of one level, each sealed by its author's generation
/// close; `a`'s checkpoint has the smaller hash.
pub(super) fn two_closes(close_a_smaller: bool) -> (Ow, [Signed; 5]) {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let s = pt(&w.log, &all3(&w), 1, None, &[]);
    let cpa = w.log.append(&w.a, 1, cpd(mh, s.clone(), None));
    let ha = cpa.entry_ref.entry_hash;
    let cpb = grind(&mut w.log, &w.b, 1, &cpd(mh, s, None), |e| {
        e.entry_ref.entry_hash > ha
    });
    let close_b = w.log.append(&w.b, 1, closed(mh, &cpb));
    let hb = close_b.entry_ref.entry_hash;
    let close_a = grind(&mut w.log, &w.a, 1, &closed(mh, &cpa), |e| {
        (e.entry_ref.entry_hash < hb) == close_a_smaller
    });
    (w, [g, cpa, cpb, close_b, close_a])
}

#[test]
fn a_later_generation_close_with_a_larger_hash_changes_nothing() {
    let (w, [g, cpa, cpb, close_b, close_a]) = two_closes(false);
    let mut v = ov(None, None);
    for e in [&g, &cpa, &cpb, &close_b] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert!(applied(&v, &close_b) && applied(&v, &cpb));
    let pins = v.pins().unwrap();
    assert_eq!(
        pins.generation_close,
        Some((close_b.entry_ref.entry_hash, Finality::Preliminary))
    );
    let _ = v.take_changes();
    gv(&mut v, &w, &close_a);
    let mut again = ov(None, Some(pins.clone()));
    let mut fresh = ov(None, None);
    for e in [&close_a, &cpa, &g, &cpb, &close_b] {
        gv(&mut again, &w, e);
        gv(&mut fresh, &w, e);
    }
    for (tag, v) in [
        ("session", &mut v),
        ("restart", &mut again),
        ("fresh", &mut fresh),
    ] {
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
        assert!(applied(v, &close_b) && applied(v, &cpb), "{tag}");
        assert!(!applied(v, &close_a) && !applied(v, &cpa), "{tag}");
        assert_eq!(v.pins(), Some(pins.clone()), "{tag}");
    }
    assert!(v.take_changes().rolled_back.is_empty());
}

#[test]
fn a_generation_close_with_a_smaller_hash_wins_and_stops_who_held_the_other() {
    let (w, [g, cpa, cpb, close_b, close_a]) = two_closes(true);
    // Whoever reads both from the start agrees on the smaller close.
    let mut ends = Vec::new();
    for order in [
        [&g, &cpa, &cpb, &close_b, &close_a],
        [&close_a, &close_b, &cpb, &cpa, &g],
    ] {
        let mut fresh = ov(None, None);
        for e in order {
            gv(&mut fresh, &w, e);
        }
        fresh.reached_server_head();
        assert_eq!(fresh.health(), SpaceHealth::Ok);
        assert!(applied(&fresh, &close_a) && !applied(&fresh, &close_b));
        ends.push(fresh.pins());
    }
    assert_eq!(ends[0], ends[1]);
    // The device that went on with b's close in its pins does not change it
    // silently once that close is final (a preliminary one reopens the
    // generation: `seal::a_smaller_close_replaces_a_pinned_preliminary_one`).
    let mut v = ov(None, None);
    for e in [&g, &cpa, &cpb, &close_b] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    let mut pins = v.pins().unwrap();
    assert_eq!(
        pins.generation_close,
        Some((close_b.entry_ref.entry_hash, Finality::Preliminary))
    );
    pins.generation_close = Some((close_b.entry_ref.entry_hash, Finality::Final));
    let mut again = ov(None, Some(pins.clone()));
    for e in [&g, &cpa, &cpb, &close_b] {
        gv(&mut again, &w, e);
    }
    again.reached_server_head();
    assert_eq!(again.health(), SpaceHealth::Ok);
    let _ = again.take_changes();
    gv(&mut again, &w, &close_a);
    assert_eq!(
        again.health(),
        SpaceHealth::IntegrityError(ErrorCode::CheckpointMismatch)
    );
    assert_eq!(end(&mut again), Some(pins.clone()));
    // What it applied stays applied.
    assert!(applied(&again, &close_b) && applied(&again, &cpb));
    assert!(again.take_changes().rolled_back.is_empty());
}

#[test]
fn a_held_close_whose_checkpoint_still_waits_is_no_error() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let sb = pt(&w.log, &chains, 1, None, &[]);
    let c0 = w.log.append(&w.c, 1, opd(mh, 0x7001, vec![]));
    let sa = pt(&w.log, &chains, 1, None, &[&c0]);
    let cpa = w.log.append(&w.a, 1, cpd(mh, sa, None));
    let ha = cpa.entry_ref.entry_hash;
    let close = w.log.append(&w.a, 1, closed(mh, &cpa));
    let cpb = grind(&mut w.log, &w.b, 1, &cpd(mh, sb, None), |e| {
        e.entry_ref.entry_hash < ha
    });
    let mut v = ov(None, None);
    for e in [&g, &c0, &cpa, &close, &cpb] {
        gv(&mut v, &w, e);
    }
    assert!(applied(&v, &close) && applied(&v, &cpa));
    // After a restart the entry under the close's checkpoint comes last:
    // until then the smaller sibling is the only checkpoint that is whole.
    for pins in [end(&mut v), None] {
        let mut again = ov(None, pins);
        for e in [&g, &cpa, &close, &cpb] {
            gv(&mut again, &w, e);
            assert!(sound(&again), "{:?}", again.health());
        }
        assert_eq!(again.outcome(&close.entry_ref), Some(EntryOutcome::Waiting));
        assert!(applied(&again, &cpb));
        gv(&mut again, &w, &c0);
        assert_eq!(again.health(), SpaceHealth::Ok);
        assert!(applied(&again, &close) && applied(&again, &cpa));
        assert_eq!(end(&mut again), v.pins());
    }
}

#[test]
fn a_pinned_checkpoint_that_loses_a_race_is_no_regression() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let s1 = pt(&w.log, &chains, 1, None, &[]);
    let cpa1 = w.log.append(&w.a, 1, cpd(mh, s1.clone(), None));
    let h1 = cpa1.entry_ref.entry_hash;
    let s2 = pt(&w.log, &chains, 2, Some(h1), &[]);
    let cpa2 = w.log.append(&w.a, 1, cpd(mh, s2, Some(h1)));
    let cpb1 = grind(&mut w.log, &w.b, 1, &cpd(mh, s1, None), |e| {
        e.entry_ref.entry_hash < h1
    });
    let mut v = ov(None, None);
    for e in [&g, &cpa1, &cpa2] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    let pins = v.pins().unwrap();
    assert_eq!(pins.checkpoint, Some((2, cpa2.entry_ref.entry_hash)));
    gv(&mut v, &w, &cpb1);
    let mut again = ov(None, Some(pins.clone()));
    for e in [&g, &cpa1, &cpa2, &cpb1] {
        gv(&mut again, &w, e);
    }
    for (tag, v) in [("session", &mut v), ("restart", &mut again)] {
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
        assert!(applied(v, &cpb1) && !applied(v, &cpa2), "{tag}");
    }
    // A pinned checkpoint that is not there at all is still missed.
    let mut short = ov(None, Some(pins));
    for e in [&g, &cpa1, &cpb1] {
        gv(&mut short, &w, e);
    }
    short.reached_server_head();
    assert_eq!(
        short.health(),
        SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed)
    );
}

#[test]
fn a_checkpoint_that_waits_for_more_than_a_sibling_holds_no_larger_one() {
    // X asks the smaller S to go first; S is not used; X then waits for an
    // entry that never comes. The larger Y is the honest one.
    for with_s in [true, false] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = all3(&w);
        let good = pt(&w.log, &chains, 1, None, &[]);
        let mut bad = good.clone();
        bad.state_sha256 = [9; 32];
        let mut side = w.log.clone();
        let s = side.append(&w.b, 1, cpd(mh, bad, None));
        let hs = s.entry_ref.entry_hash;
        side.append(&w.b, 1, opd(mh, 0x7801, vec![]));
        let sx = pt(&side, &chains, 1, None, &[]);
        let x = grind(&mut side, &w.a, 1, &cpd(mh, sx, None), |e| {
            e.entry_ref.entry_hash > hs
        });
        let hx = x.entry_ref.entry_hash;
        let y = grind(&mut w.log, &w.c, 1, &cpd(mh, good, None), |e| {
            e.entry_ref.entry_hash > hx
        });
        let mut v = ov(None, None);
        gv(&mut v, &w, &g);
        if with_s {
            gv(&mut v, &w, &s);
        }
        for e in [&x, &y] {
            gv(&mut v, &w, e);
        }
        assert!(sound(&v), "S given {with_s}: {:?}", v.health());
        assert!(
            applied(&v, &y),
            "S given {with_s}: {:?}",
            v.outcome(&y.entry_ref)
        );
        assert_eq!(v.outcome(&x.entry_ref), Some(EntryOutcome::Waiting));
    }
}

#[test]
fn a_manifest_cannot_cut_below_a_checkpoint_its_signer_knew() {
    // The signer names the checkpoint, signed it, or neither: only what it
    // knew binds it (invariant 5).
    for (names, signs) in [(true, false), (false, true), (false, false)] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let bc = ch(&w.b, 1);
        let b1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
        let b2 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
        let s = pt(&w.log, &all3(&w), 1, None, &[&b1, &b2]);
        let (by, cutter) = if signs { (&w.a, &w.a) } else { (&w.c, &w.a) };
        let cp = w.log.append(by, 1, cpd(mh, s, None));
        let mut d = revoking(&g, bc, gen0(&bc));
        if names {
            d.checkpoint_ref = Some(cp.entry_ref.entry_hash);
        }
        let m2 = w.log.append(cutter, 1, d);
        let tag = format!("names {names}, signs {signs}");
        let mut ends = Vec::new();
        for order in [[&g, &b1, &b2, &cp, &m2], [&m2, &cp, &b2, &b1, &g]] {
            let mut v = ov(None, None);
            for e in order {
                gv(&mut v, &w, e);
            }
            assert!(sound(&v), "{tag}: {:?}", v.health());
            if names || signs {
                assert_eq!(
                    v.outcome(&m2.entry_ref),
                    Some(EntryOutcome::Discarded),
                    "{tag}"
                );
                assert!(applied(&v, &cp) && applied(&v, &b2), "{tag}");
            } else {
                // A cut that lagged behind a checkpoint it never saw wins.
                assert!(applied(&v, &m2), "{tag}");
                assert_eq!(
                    v.outcome(&cp.entry_ref),
                    Some(EntryOutcome::Discarded),
                    "{tag}"
                );
                assert!(!applied(&v, &b1), "{tag}");
            }
            ends.push(end(&mut v));
        }
        assert_eq!(ends[0], ends[1], "{tag}");
    }
}

#[test]
fn closes_that_do_not_follow_their_checkpoint_are_never_tried() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let s = pt(&w.log, &all3(&w), 1, None, &[]);
    let cp = w.log.append(&w.b, 1, cpd(mh, s, None));
    let mut d = opd(mh, 0x7300, vec![]);
    d.checkpoint_ref = Some(cp.entry_ref.entry_hash);
    let mut all = vec![g.clone(), cp.clone(), w.log.append(&w.b, 1, d)];
    for _ in 0..20 {
        all.push(w.log.append(&w.b, 1, closed(mh, &cp)));
    }
    let mut v = ov(None, None);
    for e in &all {
        gv(&mut v, &w, e);
    }
    assert!(
        v.sealing_closes(&v.index(&v.pins.as_ref().unwrap().trusted_genesis))
            .is_empty()
    );
    assert_eq!(v.health(), SpaceHealth::Ok);
    for e in &all[3..] {
        assert_eq!(
            v.outcome(&e.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::CheckpointMismatch))
        );
    }
}

/// A revocation that lags behind its victim's chain, a race of checkpoints
/// on both sides of it, and a generation close on the checkpoint that does
/// not know the revocation: the checkpoint is signed by an honest device or
/// by the revoked one, with the smaller or the larger hash.
fn revocation_race(variant: u32) -> (Ow, Vec<(String, Signed)>) {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let bc = ch(&w.b, 1);
    let a1 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
    let c1 = w.log.append(&w.c, 1, opd(mh, 0x7003, vec![]));
    let by_revoked = variant & 4 != 0;
    let old = pt(&w.log, &chains, 1, None, &[&a1, &b1, &c1]);
    let m2 = w.log.append(&w.c, 1, revoking(&g, bc, gen0(&bc)));
    let m2h = m2.entry_ref.entry_hash;
    let mut new = pt(&w.log, &chains, 1, None, &[&a1, &c1]);
    for f in new.frontier.iter_mut() {
        if f.chain == bc {
            *f = gen0(&bc);
        }
    }
    let cpc = w.log.append(&w.c, 1, cpd(m2h, new, None));
    let hc = cpc.entry_ref.entry_hash;
    let old_small = variant & 1 == 0;
    let signer = if by_revoked { &w.b } else { &w.a };
    let cpo = grind(&mut w.log, signer, 1, &cpd(mh, old, None), |e| {
        (e.entry_ref.entry_hash < hc) == old_small
    });
    // The old checkpoint's author closes the generation on it, or writes on.
    let after = if variant & 2 != 0 {
        w.log.append(signer, 1, closed(mh, &cpo))
    } else {
        let mut d = opd(mh, 0x7004, vec![]);
        d.checkpoint_ref = Some(cpo.entry_ref.entry_hash);
        w.log.append(signer, 1, d)
    };
    let mut d = opd(m2h, 0x7005, vec![]);
    d.checkpoint_ref = Some(hc);
    let c2 = w.log.append(&w.c, 1, d);
    let other = if by_revoked { &w.a } else { &w.b };
    let o2 = w.log.append(other, 1, opd(mh, 0x7006, vec![]));
    let all = [
        ("g", &g),
        ("a1", &a1),
        ("b1", &b1),
        ("c1", &c1),
        ("m2", &m2),
        ("cpc", &cpc),
        ("cpo", &cpo),
        ("after", &after),
        ("c2", &c2),
        ("o2", &o2),
    ]
    .into_iter()
    .map(|(n, s)| (n.to_string(), s.clone()))
    .collect();
    (w, all)
}

#[test]
fn a_revocation_with_an_honest_checkpoint_over_it_ends_the_same_in_every_order() {
    revocation_race_in_every_order(0..4);
}

#[test]
fn a_revocation_with_the_revoked_devices_checkpoint_ends_the_same_in_every_order() {
    revocation_race_in_every_order(4..8);
}

/// Every order of the entries of `revocation_race`, in one session and
/// across a restart, for a device with no chain, the revoked one and an
/// honest one.
fn revocation_race_in_every_order(variants: std::ops::Range<u32>) {
    for variant in variants {
        let (w, all) = revocation_race(variant);
        let with_close = variant & 2 != 0;
        let at = |name: &str| all.iter().position(|e| e.0 == name).expect("an entry");
        let (m2, cpc, cpo, after, b1) = (at("m2"), at("cpc"), at("cpo"), at("after"), at("b1"));
        for own in [None, Some(w.b.device_id()), Some(w.a.device_id())] {
            // One session; or a restart after `restart` entries, with the
            // pins of that moment and everything given again backwards.
            let run = |order: &[usize], restart: Option<usize>| {
                let mut v = ov(own, None);
                let mut pins = None;
                for (n, &k) in order.iter().enumerate() {
                    gv(&mut v, &w, &all[k].1);
                    assert!(sound(&v), "variant {variant}: {:?}", v.health());
                    if restart == Some(n) {
                        let mut read = ov(own, None);
                        let given = order[..=n].iter();
                        given.for_each(|&k| gv(&mut read, &w, &all[k].1));
                        pins = end(&mut read);
                    }
                }
                let held_close = pins.as_ref().is_some_and(|p| p.generation_close.is_some());
                if let Some(pins) = pins {
                    v = ov(own, Some(pins));
                    for &k in order.iter().rev() {
                        gv(&mut v, &w, &all[k].1);
                        assert!(
                            held_close || sound(&v),
                            "variant {variant}: {:?}",
                            v.health()
                        );
                    }
                }
                let out: Vec<_> = all.iter().map(|e| v.outcome(&e.1.entry_ref)).collect();
                (v.health(), out, end(&mut v), held_close)
            };
            let base: Vec<usize> = (0..all.len()).collect();
            let want = run(&base, None);
            // The revocation holds whatever is signed over it: the closure
            // beats the checkpoint and the generation close.
            assert_eq!(want.0, SpaceHealth::Ok, "variant {variant}");
            for k in [m2, cpc] {
                assert_eq!(want.1[k], Some(EntryOutcome::Applied), "variant {variant}");
            }
            for k in [cpo, b1] {
                assert_ne!(want.1[k], Some(EntryOutcome::Applied), "variant {variant}");
            }
            assert_eq!(
                want.1[after] == Some(EntryOutcome::Applied),
                !with_close && variant & 4 == 0,
                "variant {variant}"
            );
            assert_eq!(want.2.as_ref().unwrap().generation_close, None);
            let mut seed = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(variant);
            for round in 0..10 {
                let mut order = base.clone();
                for i in (1..order.len()).rev() {
                    seed = seed
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    order.swap(i, (seed >> 33) as usize % (i + 1));
                }
                assert_eq!(run(&order, None), want, "variant {variant}");
                let got = run(&order, Some(round % all.len()));
                // The pins keep the earlier session's heads; the rest is the
                // same. A preliminary close in them that the whole set does
                // not keep is no error: the generation reopens at the end of
                // the read (2b «Печать цепочки»).
                assert_eq!((got.0, &got.1), (want.0, &want.1), "variant {variant}");
            }
        }
    }
}

#[test]
fn a_closure_is_dropped_only_over_a_checkpoint_valid_in_the_branch() {
    // No checkpoint; one whose state does not match; a valid one; and a
    // valid one that loses its level to a smaller sibling.
    for case in ["none", "invalid", "valid", "loser"] {
        let mut w = ow();
        let g = w.g.clone();
        let cc = ch(&w.c, 1);
        let m2 = w.log.append(&w.a, 1, revoking(&g, cc, gen0(&cc)));
        let m2h = m2.entry_ref.entry_hash;
        let mut s = pt(&w.log, &all3(&w), 1, None, &[]);
        let sibling = s.clone();
        if case == "invalid" {
            s.state_sha256 = [9; 32];
        }
        let cp = (case != "none").then(|| w.log.append(&w.a, 1, cpd(m2h, s, None)));
        let mut d = nm(&m2, |m| m.closed_chains.clear());
        d.checkpoint_ref = cp.as_ref().map(|c| c.entry_ref.entry_hash);
        let m3 = w.log.append(&w.a, 1, d);
        let smaller = (case == "loser").then(|| {
            let h = cp.as_ref().map(|c| c.entry_ref.entry_hash);
            grind(&mut w.log, &w.b, 1, &cpd(m2h, sibling, None), |e| {
                Some(e.entry_ref.entry_hash) < h
            })
        });
        let mut all: Vec<&Signed> = vec![&g, &m2, &m3];
        all.extend(cp.iter());
        all.extend(smaller.iter());
        let mut ends = Vec::new();
        for backwards in [false, true] {
            let mut order = all.clone();
            if backwards {
                order.reverse();
            }
            let mut v = ov(None, None);
            for (n, e) in order.iter().enumerate() {
                gv(&mut v, &w, e);
                assert!(sound(&v), "{case}: {:?}", v.health());
                // Until the checkpoint it names is here, the manifest waits.
                if !backwards && n == 2 && case != "none" {
                    assert_eq!(v.outcome(&m3.entry_ref), Some(EntryOutcome::Waiting));
                }
            }
            let want = match case {
                "valid" | "loser" => EntryOutcome::Applied,
                _ => EntryOutcome::Discarded,
            };
            assert_eq!(v.outcome(&m3.entry_ref), Some(want), "{case}");
            if let Some(s) = &smaller {
                assert!(applied(&v, s), "{case}");
            }
            ends.push((outcomes(&v, &all), end(&mut v)));
        }
        assert_eq!(ends[0], ends[1], "{case}");
    }
}

#[test]
fn a_second_genesis_does_not_replace_the_trusted_one() {
    for tid in [0x05u128, 0x50] {
        let mut w = ow();
        let t = Signer::new(9, ACC, Uuid::from_u128(tid), &["pim"]);
        w.certs.0.push(t.certificate.clone());
        let g = w.g.clone();
        let slot = DeviceSlot {
            device_id: t.device_id(),
            chain_segment: 2,
            device_certificate_hash: t.certificate_hash,
        };
        let m2 = w.log.append(
            &w.a,
            1,
            nm(&g, |m| {
                m.members[0].devices.push(slot);
                m.members[0].devices.sort_by_key(|x| x.device_id);
            }),
        );
        let tc = ch(&t, 2);
        let t1 = w
            .log
            .append(&t, 2, opd(m2.entry_ref.entry_hash, 0x7001, vec![]));
        let m3 = w.log.append(&w.a, 1, revoking(&m2, tc, t1.entry_ref));
        let a1 = w
            .log
            .append(&w.a, 1, opd(m3.entry_ref.entry_hash, 0x7002, vec![]));
        let b1 = w
            .log
            .append(&w.b, 1, opd(m3.entry_ref.entry_hash, 0x7003, vec![]));
        // The revoked device: a genesis of its own, in its segment 1.
        let section = ManifestSection {
            manifest_seq: 1,
            prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
            key_epoch: 1,
            epoch_key_commitment: epoch_commitment(&SPACE, 1),
            module_id: "pim".into(),
            members: vec![member(ACC, Role::Owner, &t)],
            closed_chains: vec![],
        };
        let g2 = w.log.append(
            &t,
            1,
            Draft::control(
                entry::KIND_MANIFEST,
                section.prev_manifest_hash,
                Section::Manifest(section),
            ),
        );
        let x1 = w
            .log
            .append(&t, 1, opd(g2.entry_ref.entry_hash, 0x7009, vec![]));
        let honest = [&g, &m2, &t1, &m3, &a1, &b1];
        let mut v = ov(Some(w.a.device_id()), None);
        for e in honest {
            gv(&mut v, &w, e);
        }
        let pins = end(&mut v).unwrap();
        gv(&mut v, &w, &g2);
        gv(&mut v, &w, &x1);
        let mut again = ov(Some(w.a.device_id()), Some(pins.clone()));
        for e in [&x1, &g2].into_iter().chain(honest) {
            gv(&mut again, &w, e);
        }
        for v in [&mut v, &mut again] {
            v.reached_server_head();
            assert!(
                sound(v),
                "tid {tid:#x}: {:?} g={:?} m2={:?} m3={:?} g2={:?}",
                v.health(),
                v.outcome(&g.entry_ref),
                v.outcome(&m2.entry_ref),
                v.outcome(&m3.entry_ref),
                v.outcome(&g2.entry_ref)
            );
            assert!(
                applied(v, &a1) && applied(v, &b1),
                "tid {tid:#x}: a1={:?} b1={:?} x1={:?}",
                v.outcome(&a1.entry_ref),
                v.outcome(&b1.entry_ref),
                v.outcome(&x1.entry_ref)
            );
            assert!(!applied(v, &g2) && !applied(v, &x1), "tid {tid:#x}");
            assert_eq!(v.pins().unwrap().manifests, pins.manifests);
        }
    }
}

#[test]
fn a_manifest_at_a_forked_place_is_judged_the_same_in_any_order() {
    for selfclose in [false, true] {
        let w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
        let mut l = w.log.clone();
        let m2 = l.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
        let a2 = l.append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7002, vec![]));
        let mut l1 = l.clone();
        let b1 = l1.append(&w.b, 1, opd(mh, 0x7001, vec![]));
        let mut l2 = l.clone();
        let bid = w.b.device_id();
        let m2f = if selfclose {
            l2.append(
                &w.b,
                1,
                nm(&g, |m| {
                    m.members[0].devices.retain(|x| x.device_id != bid);
                    m.closed_chains.push(Closed {
                        chain: bc,
                        position: 0,
                        entry_hash: gen0(&bc).entry_hash,
                        fork: None,
                    });
                }),
            )
        } else {
            l2.append(&w.b, 1, revoking(&g, ac, g.entry_ref))
        };
        let sets: Vec<Vec<&Signed>> = if selfclose {
            vec![vec![&g, &b1, &m2f], vec![&g, &m2f, &b1]]
        } else {
            vec![
                vec![&g, &m2, &a2, &b1, &m2f],
                vec![&g, &m2, &a2, &m2f, &b1],
                vec![&g, &b1, &m2f, &m2, &a2],
                vec![&g, &m2f, &b1, &m2, &a2],
            ]
        };
        let mut seen = Vec::new();
        for order in sets {
            let mut v = ov(None, None);
            for e in &order {
                gv(&mut v, &w, e);
            }
            // `m2` closes `b` below the fork at `m2f`'s place, so the fork
            // is closed and `m2f`, a candidate, is applied; a self-closure
            // holds the fork, and under it only the pinned genesis counts.
            assert_eq!(applied(&v, &m2f), !selfclose);
            // A neighbour does not take its candidacy (2b «Развилка на
            // месте состава»).
            assert!(candidate_hashes(&v).contains(&m2f.entry_ref.entry_hash));
            let left = (v.health(), v.outcome(&a2.entry_ref));
            seen.push((left, end(&mut v)));
        }
        assert!(
            seen.windows(2).all(|p| p[0] == p[1]),
            "selfclose {selfclose}: {seen:?}"
        );
    }
}

#[test]
fn invariant_5_binds_by_a_checkpoint_an_earlier_entry_of_the_signer_named() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let bc = ch(&w.b, 1);
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
    let b2 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
    let s = pt(&w.log, &all3(&w), 1, None, &[&b1, &b2]);
    let cpa = w.log.append(&w.a, 1, cpd(mh, s, None));
    let close = w.log.append(&w.a, 1, closed(mh, &cpa));
    let mut d = opd(mh, 0x7003, vec![]);
    d.checkpoint_ref = Some(cpa.entry_ref.entry_hash);
    let c1 = w.log.append(&w.c, 1, d);
    // c saw the checkpoint, then cuts b below its frontier without naming it.
    let m2 = w.log.append(&w.c, 1, revoking(&g, bc, b1.entry_ref));
    let mut v = ov(None, None);
    for e in [&g, &b1, &b2, &cpa, &close] {
        gv(&mut v, &w, e);
    }
    let pins = end(&mut v).unwrap();
    for e in [&c1, &m2] {
        gv(&mut v, &w, e);
    }
    assert!(!applied(&v, &m2));
    assert!(applied(&v, &cpa) && applied(&v, &close));
    let mut again = ov(None, Some(pins));
    for e in [&m2, &c1, &close, &cpa, &b2, &b1, &g] {
        gv(&mut again, &w, e);
    }
    assert!(sound(&again), "{:?}", again.health());
}

#[test]
fn a_pinned_close_is_judged_only_once_the_pinned_heads_are_back() {
    let w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = all3(&w);
    let (victim, revoker) = (&w.b, &w.c);
    let vc = ch(victim, 1);
    let mut l = w.log.clone();
    // The honest checkpoint and close, before anything of b or c.
    let sh = pt(&l, &chains, 1, None, &[]);
    let cph = l.append(&w.a, 1, cpd(mh, sh, None));
    let close_h = l.append(&w.a, 1, closed(mh, &cph));
    let hh = cph.entry_ref.entry_hash;
    // c revokes b; b, revoked, checkpoints over its own entry and closes.
    let m2 = l.append(revoker, 1, revoking(&g, vc, gen0(&vc)));
    let v1 = l.append(victim, 1, opd(mh, 0x7001, vec![]));
    let mut s = pt(&l, &chains, 1, None, &[&v1]);
    for f in s.frontier.iter_mut() {
        if f.chain == ch(revoker, 1) {
            *f = gen0(&f.chain);
        }
        if f.chain == ch(&w.a, 1) {
            *f = g.entry_ref;
        }
    }
    let cpv = grind(&mut l, victim, 1, &cpd(mh, s, None), |e| {
        e.entry_ref.entry_hash < hh
    });
    let close_v = l.append(victim, 1, closed(mh, &cpv));
    let all = [&g, &cph, &close_h, &m2, &v1, &cpv, &close_v];
    let mut v = ov(None, None);
    for e in all {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert!(sound(&v), "{:?}", v.health());
    let mut pins = v.pins().unwrap();
    assert_eq!(
        pins.generation_close,
        Some((close_h.entry_ref.entry_hash, Finality::Preliminary))
    );
    // Final: only a final close lifted stops the device (2b «Печать
    // цепочки»), so only then does the moment of the judgement matter.
    pins.generation_close = Some((close_h.entry_ref.entry_hash, Finality::Final));
    let mut again = ov(None, Some(pins));
    for e in [&g, &v1, &cpv, &close_v, &cph, &close_h, &m2] {
        gv(&mut again, &w, e);
        assert!(sound(&again), "{:?}", again.health());
    }
}

fn second_genesis(w: &mut Ow, s: &Signer, seg: u64, smaller: bool) -> Signed {
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![member(ACC, Role::Owner, s)],
        closed_chains: vec![],
    };
    let gh = w.g.entry_ref.entry_hash;
    let d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    grind(&mut w.log, s, seg, &d, |x| {
        (x.entry_ref.entry_hash < gh) == smaller
    })
}

#[test]
fn a_genesis_read_before_the_pinned_heads_waits_and_moves_no_pins() {
    for smaller in [true, false] {
        let mut w = ow();
        let g = w.g.clone();
        let a1 = w
            .log
            .append(&w.a, 1, opd(g.entry_ref.entry_hash, 0x7001, vec![]));
        let c1 = w
            .log
            .append(&w.c, 1, opd(g.entry_ref.entry_hash, 0x7002, vec![]));
        let b = Signer::new(2, ACC, Uuid::from_u128(0x20), &["pim"]);
        let g2 = second_genesis(&mut w, &b, 1, smaller);
        let x1 = w
            .log
            .append(&w.b, 1, opd(g2.entry_ref.entry_hash, 0x7009, vec![]));
        let mut v = ov(Some(w.c.device_id()), None);
        for e in [&g, &a1, &c1] {
            gv(&mut v, &w, e);
        }
        let first = end(&mut v).unwrap();
        // The second genesis comes first; the pins are saved before the rest.
        let mut next = ov(Some(w.c.device_id()), Some(first.clone()));
        for e in [&g2, &x1] {
            gv(&mut next, &w, e);
        }
        assert!(
            !applied(&next, &g2) && !applied(&next, &x1),
            "smaller {smaller}"
        );
        let early = next.pins().unwrap();
        assert_eq!(early, first, "smaller {smaller}");
        let mut last = ov(Some(w.c.device_id()), Some(early));
        for e in [&g, &a1, &c1, &g2, &x1] {
            gv(&mut last, &w, e);
        }
        last.reached_server_head();
        assert!(sound(&last), "smaller {smaller}: {:?}", last.health());
        assert!(
            applied(&last, &a1) && applied(&last, &c1) && !applied(&last, &g2),
            "smaller {smaller}"
        );
    }
}

#[test]
fn an_integrity_error_before_the_pinned_heads_are_back_keeps_the_earlier_pins() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    let c1 = w.log.append(&w.c, 1, opd(mh, 0x7002, vec![]));
    let a2 = w.log.append(&w.a, 1, opd(mh, 0x7003, vec![]));
    let mut other = w.log.clone();
    let a3 = w.log.append(&w.a, 1, opd(mh, 0x7004, vec![]));
    let a3f = other.append(&w.a, 1, opd(mh, 0x7005, vec![]));
    let mut v = ov(Some(w.c.device_id()), None);
    for e in [&g, &a1, &c1] {
        gv(&mut v, &w, e);
    }
    let earlier = end(&mut v).unwrap();
    // c1 is not back yet: what is read is a part of the files.
    let mut next = ov(Some(w.c.device_id()), Some(earlier.clone()));
    for e in [&g, &a1, &a2, &a3, &a3f] {
        gv(&mut next, &w, e);
    }
    next.reached_server_head();
    assert!(
        matches!(next.health(), SpaceHealth::IntegrityError(_)),
        "{:?}",
        next.health()
    );
    assert_eq!(next.pins(), Some(earlier.clone()));
}

#[test]
fn heads_back_with_a_hole_below_them_are_not_a_complete_read() {
    let mut w = ow();
    let g = w.g.clone();
    let ac = ch(&w.a, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    // c, at level 2, takes a out and closes its chain at m2.
    let m2c = w.log.append(&w.c, 1, revoking(&g, ac, m2.entry_ref));
    let c1 = w
        .log
        .append(&w.c, 1, opd(m2c.entry_ref.entry_hash, 0x7101, vec![]));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let mut v = ov(Some(w.b.device_id()), None);
    for e in [&g, &m2, &m2c, &c1, &m3] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert!(sound(&v), "{:?}", v.health());
    let pins = v.pins().unwrap();
    for order in [
        [&g, &m2, &m2c, &c1, &m3],
        [&g, &m2, &m3, &m2c, &c1],
        [&g, &m2, &m3, &c1, &m2c],
        [&c1, &g, &m2, &m3, &m2c],
    ] {
        let mut again = ov(Some(w.b.device_id()), Some(pins.clone()));
        for e in order {
            gv(&mut again, &w, e);
        }
        again.reached_server_head();
        assert!(sound(&again), "{:?}", again.health());
        assert_eq!(again.pins(), Some(pins.clone()));
    }
}

#[test]
fn a_fork_at_a_cut_candidate_does_not_take_away_the_recount() {
    let mut w = ow();
    let g = w.g.clone();
    let (aid, bid) = (w.a.device_id(), w.b.device_id());
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let bgen = entry::chain_genesis(&SPACE, 1, &bc);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let mut other = w.log.clone();
    let m3 = w.log.append(
        &w.a,
        1,
        nm(&m2, |m| {
            m.members[0].devices.retain(|x| x.device_id != bid);
            m.closed_chains.push(Closed {
                chain: bc,
                position: 0,
                entry_hash: bgen,
                fork: None,
            });
        }),
    );
    let m3f = other.append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7777, vec![]));
    let bcert = w.b.certificate_hash;
    let m2t = w.log.append(
        &w.b,
        1,
        nm(&g, |m| {
            m.members[0]
                .devices
                .retain(|x| x.device_id != aid && x.device_id != bid);
            m.members[0].devices.insert(
                0,
                DeviceSlot {
                    device_id: bid,
                    chain_segment: 2,
                    device_certificate_hash: bcert,
                },
            );
            m.members[0].devices.sort_by_key(|x| x.device_id);
            m.closed_chains.push(Closed {
                chain: ac,
                position: 2,
                entry_hash: m2.entry_ref.entry_hash,
                fork: None,
            });
            m.closed_chains.push(Closed {
                chain: bc,
                position: 0,
                entry_hash: bgen,
                fork: None,
            });
        }),
    );
    // The candidate is remembered by the pins of a whole read (2b).
    for order in [[&g, &m2, &m3, &m2t, &m3f], [&g, &m2, &m3, &m3f, &m2t]] {
        let mut v = ov(Some(w.c.device_id()), None);
        for e in &order[..3] {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        for e in &order[3..] {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        assert_eq!(
            v.health(),
            SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
        );
    }
}

/// A view of the own store with no pins at all: no trusted genesis.
pub(super) fn untrusted(profile: Profile) -> SpaceView {
    SpaceView::new(profile, SPACE, 1, [0; 32], None, None, None).unwrap()
}

/// The world's genesis section, with one member: `s` of `account`.
fn genesis_by(s: &Signer, account: [u8; 32]) -> Draft {
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![member(account, Role::Owner, s)],
        closed_chains: vec![],
    };
    Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    )
}

#[test]
fn a_view_without_pins_applies_nothing() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7002, vec![]));
    for profile in [Profile::Cloud, Profile::OwnStore] {
        let mut v = untrusted(profile);
        for e in [&g, &a1, &b1] {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::GenesisUntrusted, "{profile:?}");
        for e in [&g, &a1, &b1] {
            assert_eq!(v.outcome(&e.entry_ref), Some(EntryOutcome::Waiting));
        }
        assert_eq!(v.pins(), None);
        assert!(v.second_geneses().is_empty());
    }
}

#[test]
fn a_second_genesis_of_the_own_account_warns_and_stops_nothing() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    let b = Signer::new(2, ACC, Uuid::from_u128(0x20), &["pim"]);
    let g2 = w.log.append(&b, 2, genesis_by(&b, ACC));
    let x1 = w
        .log
        .append(&b, 2, opd(g2.entry_ref.entry_hash, 0x7009, vec![]));
    for order in [[&g, &a1, &g2, &x1], [&x1, &g2, &a1, &g]] {
        let mut v = ov(Some(w.c.device_id()), None);
        for e in order {
            gv(&mut v, &w, e);
        }
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&g2.entry_ref), Some(EntryOutcome::Discarded));
        assert_eq!(v.outcome(&x1.entry_ref), Some(EntryOutcome::Discarded));
        assert!(applied(&v, &g) && applied(&v, &a1));
        assert_eq!(
            v.second_geneses(),
            vec![SecondGenesis {
                manifest_hash: g2.entry_ref.entry_hash,
                own_account: true,
            }]
        );
        assert_eq!(end(&mut v).unwrap().manifests, vec![(1, mh)]);
    }
}

#[test]
fn a_second_genesis_of_another_account_is_silent() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    let x = Signer::new(9, [0xEE; 32], Uuid::from_u128(0x90), &["pim"]);
    w.certs.0.push(x.certificate.clone());
    let g2 = w.log.append(&x, 1, genesis_by(&x, [0xEE; 32]));
    let mut v = ov(Some(w.a.device_id()), None);
    for e in [&g2, &g, &a1] {
        gv(&mut v, &w, e);
    }
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.outcome(&g2.entry_ref), Some(EntryOutcome::Discarded));
    assert!(applied(&v, &a1));
    assert_eq!(
        v.second_geneses(),
        vec![SecondGenesis {
            manifest_hash: g2.entry_ref.entry_hash,
            own_account: false,
        }]
    );
}

#[test]
fn a_second_genesis_at_position_1_of_the_same_device_is_no_fork() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let a2 = w.log.append(&w.a, 1, opd(mh, 0x7001, vec![]));
    // The same device, the same segment, position 1 again.
    let mut fresh = LogBuilder::new(SPACE, 1);
    let mut d = genesis_by(&w.a, ACC);
    d.op_id = Some(Uuid::from_u128(0x7777));
    let g2 = fresh.sign(&w.a, 1, d);
    assert_eq!(g2.entry_ref.chain, g.entry_ref.chain);
    assert_eq!(g2.entry_ref.position, 1);
    for order in [[&g, &a2, &g2], [&g2, &g, &a2], [&a2, &g2, &g]] {
        let mut v = ov(None, None);
        for e in order {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&g2.entry_ref), Some(EntryOutcome::Discarded));
        assert!(applied(&v, &g) && applied(&v, &a2));
        assert_eq!(v.second_geneses().len(), 1);
    }
}

#[test]
fn entries_under_another_genesis_take_no_place() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let mut other = w.log.clone();
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7001, vec![]));
    // Under a second genesis, at `b1`'s place.
    let g2 = other.append(&w.c, 2, genesis_by(&w.c, ACC));
    let x1 = other.append(&w.b, 1, opd(g2.entry_ref.entry_hash, 0x7009, vec![]));
    assert_eq!(x1.entry_ref.chain, b1.entry_ref.chain);
    assert_eq!(x1.entry_ref.position, b1.entry_ref.position);
    for order in [[&g, &g2, &x1, &b1], [&g, &b1, &g2, &x1]] {
        let mut v = ov(None, None);
        for e in order {
            gv(&mut v, &w, e);
        }
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&x1.entry_ref), Some(EntryOutcome::Discarded));
        assert_eq!(v.outcome(&b1.entry_ref), Some(EntryOutcome::Applied));
    }
}

#[test]
fn pins_of_another_space_generation_or_profile_are_refused() {
    let w = ow();
    let own = ov(None, None).pins().unwrap();
    let refused = |profile, generation, anchor, pins: Pins| {
        SpaceView::new(profile, SPACE, generation, anchor, None, None, Some(pins)).err()
    };
    let bad = Some(ErrorCode::EncodingNonCanonical);
    let mut other_space = own.clone();
    other_space.space_id = Uuid::from_u128(0x5ACE);
    assert_eq!(refused(Profile::OwnStore, 1, [0; 32], other_space), bad);
    assert_eq!(refused(Profile::OwnStore, 2, [0xA7; 32], own.clone()), bad);
    let mut second = own.clone();
    second.log_generation = 2;
    second.anchor = [0xA7; 32];
    assert_eq!(
        refused(Profile::OwnStore, 2, [0xA8; 32], second.clone()),
        bad
    );
    // The pins of generation 2 fit; the base of that generation is missing.
    assert_eq!(
        refused(Profile::OwnStore, 2, [0xA7; 32], second),
        Some(ErrorCode::LogReferenceUnknown)
    );
    // The own store's three candidates, given to a view of the cloud.
    let mut three = own.clone();
    three.manifests.extend([(2, [0x21; 32]), (2, [0x22; 32])]);
    assert!(refused(Profile::OwnStore, 1, [0; 32], three.clone()).is_none());
    assert_eq!(refused(Profile::Cloud, 1, [0; 32], three), bad);
    let _ = w;
}

#[test]
fn cloud_pins_hold_the_genesis_and_the_last_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let mut v = SpaceView::new(
        Profile::Cloud,
        SPACE,
        1,
        [0; 32],
        None,
        None,
        ov(None, None).pins(),
    )
    .unwrap();
    for e in [&g, &m2, &m3] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(
        v.pins().unwrap().manifests,
        vec![(1, g.entry_ref.entry_hash), (3, m3.entry_ref.entry_hash)]
    );
}

#[test]
fn own_store_pins_hold_every_candidate() {
    let mut w = ow();
    let g = w.g.clone();
    let by_a = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let by_b = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let top = w.log.append(&w.c, 1, nm(&by_b, |_| {}));
    let mut v = ov(None, None);
    for e in [&top, &by_b, &g, &by_a] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert!(sound(&v), "{:?}", v.health());
    let mut want = vec![
        (1, g.entry_ref.entry_hash),
        (2, by_a.entry_ref.entry_hash),
        (2, by_b.entry_ref.entry_hash),
        (3, top.entry_ref.entry_hash),
    ];
    want.sort();
    assert_eq!(v.pins().unwrap().manifests, want);
}

/// A candidate whose fork proof names entries of unknown
/// lineage stays a candidate once a second genesis makes them foreign.
#[test]
fn a_second_genesis_does_not_take_a_fork_closure_its_proof() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let (cid, bid) = (w.c.device_id(), w.b.device_id());
    let (c1, c2, bc) = (ch(&w.c, 1), ch(&w.c, 2), ch(&w.b, 1));
    // The planted genesis of `c`, kept back.
    let mut side = w.log.clone();
    let g2 = side.append(&w.c, 9, genesis_by(&w.c, ACC));
    // Two entries of `c` at its position 1, both naming the kept-back genesis.
    let x = w
        .log
        .sign(&w.c, 1, opd(g2.entry_ref.entry_hash, 0x7101, vec![]));
    let y = w
        .log
        .sign(&w.c, 1, opd(g2.entry_ref.entry_hash, 0x7102, vec![]));
    // `c`, still an owner, closes its own fork and reopens in segment 2.
    let start = entry::chain_genesis(&SPACE, 1, &c1);
    let m2 = w.log.append(
        &w.c,
        1,
        nm(&g, |m| {
            for d in &mut m.members[0].devices {
                if d.device_id == cid {
                    d.chain_segment = 2;
                }
            }
            m.closed_chains = vec![fork_closed(c1, 0, start, &x, &y)];
        }),
    );
    // The honest `a` revokes `b` and `c`.
    let m3 = w.log.append(
        &w.a,
        1,
        nm(&m2, |m| {
            m.members[0]
                .devices
                .retain(|d| d.device_id != cid && d.device_id != bid);
            for chain in [bc, c2] {
                m.closed_chains.push(Closed {
                    chain,
                    position: 0,
                    entry_hash: entry::chain_genesis(&SPACE, 1, &chain),
                    fork: None,
                });
            }
            m.closed_chains
                .sort_by_key(|c| (c.chain.device_id, c.chain.chain_segment));
        }),
    );
    let a1 = w
        .log
        .append(&w.a, 1, opd(m3.entry_ref.entry_hash, 0x7103, vec![]));
    // The revoked `b` writes under the genesis manifest.
    let b1 = w.log.append(&w.b, 1, opd(mh, 0x7104, vec![]));
    let honest = [&g, &x, &y, &m2, &m3, &a1, &b1];
    let mut v = ov(Some(w.a.device_id()), None);
    for e in honest {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert!(applied(&v, &m2) && applied(&v, &m3) && applied(&v, &a1));
    assert_eq!(
        v.outcome(&b1.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    let pins = v.pins().unwrap();
    // One file more: the planted genesis.
    gv(&mut v, &w, &g2);
    v.reached_server_head();
    let mut again = ov(Some(w.a.device_id()), Some(pins.clone()));
    for e in [&g2].into_iter().chain(honest) {
        gv(&mut again, &w, e);
    }
    again.reached_server_head();
    let mut fresh = ov(None, None);
    for e in [&g2].into_iter().chain(honest) {
        gv(&mut fresh, &w, e);
    }
    fresh.reached_server_head();
    for (tag, v) in [("same", &v), ("again", &again), ("fresh", &fresh)] {
        assert!(
            applied(v, &m2) && applied(v, &m3) && applied(v, &a1),
            "{tag}"
        );
        assert_eq!(
            v.outcome(&b1.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
            "{tag}"
        );
    }
    assert_eq!(v.pins().unwrap().manifests, pins.manifests);
}

// 2b «Развилка на месте состава».

/// The hashes of the view's candidates of every level, over the whole set.
fn candidate_hashes(v: &SpaceView) -> Vec<[u8; 32]> {
    v.level_candidates
        .iter()
        .map(|&i| v.items[i].entry_ref.entry_hash)
        .collect()
}

/// `a` revokes `b` by `m`, and the device pinned it; a second entry of
/// `a`'s key comes at `m`'s place.
#[test]
fn a_fork_at_a_pinned_manifest_does_not_roll_back_its_revocation() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let bc = ch(&w.b, 1);
    let mut other = w.log.clone();
    let m = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    let x = other.append(&w.a, 1, opd(gh, 0x7e01, vec![]));
    let b1 = w.log.append(&w.b, 1, opd(gh, 0x7e02, vec![]));
    let mut first = ov(None, None);
    for e in [&g, &m, &b1] {
        gv(&mut first, &w, e);
    }
    first.reached_server_head();
    let pins = first.pins().unwrap();
    assert!(pins.chain_heads.contains(&m.entry_ref));
    // The same session, and a restart in both orders of `m` and `x`.
    gv(&mut first, &w, &x);
    first.reached_server_head();
    let mut views = vec![first];
    for order in [[&g, &m, &b1, &x], [&x, &b1, &m, &g]] {
        let mut v = ov(None, Some(pins.clone()));
        for e in order {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        views.push(v);
    }
    for (k, v) in views.iter_mut().enumerate() {
        assert_eq!(
            v.health(),
            SpaceHealth::IntegrityError(ErrorCode::LogFork),
            "{k}"
        );
        assert!(applied(v, &g) && applied(v, &m), "{k}");
        assert_eq!(
            v.outcome(&b1.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
            "{k}"
        );
        assert_eq!(v.take_changes().rolled_back, Vec::new(), "{k}");
    }
}

/// `a`'s key signs two manifests at one place: one revokes `b`, the other
/// `c`.
#[test]
fn two_valid_manifests_at_one_place_are_both_candidates() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let (bc, cc) = (ch(&w.b, 1), ch(&w.c, 1));
    let mut other = w.log.clone();
    let m2a = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    let m2b = other.append(&w.a, 1, revoking(&g, cc, gen0(&cc)));
    let b1 = w.log.append(&w.b, 1, opd(gh, 0x7e11, vec![]));
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7e12, vec![]));
    let smaller = m2a.entry_ref.entry_hash.min(m2b.entry_ref.entry_hash);
    for order in [
        [&g, &m2a, &m2b, &b1, &c1],
        [&c1, &b1, &m2b, &m2a, &g],
        [&m2b, &g, &c1, &m2a, &b1],
    ] {
        let mut v = ov(None, None);
        for e in order {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
        let candidates = candidate_hashes(&v);
        assert!(candidates.contains(&m2a.entry_ref.entry_hash));
        assert!(candidates.contains(&m2b.entry_ref.entry_hash));
        let main = v.main_branch(&v.level_candidates);
        assert_eq!(v.items[main[1]].entry_ref.entry_hash, smaller);
        // Over the whole set the closures of both act.
        let ix = v.index(&gh);
        let full = v.settle(&ix, None);
        for e in [&b1, &c1] {
            let i = v.by_body.get(&e.entry_ref.entry_hash).unwrap();
            assert_eq!(full.out[i], EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        }
    }
    // A device that pinned either reads the other one first: its pinned
    // candidate stays one.
    for (kept, came) in [(&m2a, &m2b), (&m2b, &m2a)] {
        let mut v = ov(None, None);
        for e in [&g, kept] {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        let mut again = ov(None, v.pins());
        for e in [came, &g, kept, &b1, &c1] {
            gv(&mut again, &w, e);
        }
        again.reached_server_head();
        assert_eq!(again.alarm(), None);
    }
}

#[test]
fn a_manifest_holds_its_place_against_an_ordinary_entry() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let mut other = w.log.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let x = other.append(&w.a, 1, opd(gh, 0x7e21, vec![]));
    for order in [[&g, &m2, &x], [&g, &x, &m2]] {
        let mut v = ov(None, None);
        for e in order {
            gv(&mut v, &w, e);
        }
        let r = m2.entry_ref;
        let ix = v.index(&gh);
        let holder = ix.places.get(&place_key(&r.chain, r.position)).unwrap();
        assert_eq!(v.items[holder].entry_ref, r);
        assert!(candidate_hashes(&v).contains(&r.entry_hash));
    }
}

#[test]
fn a_fork_at_a_manifests_place_is_closed_by_a_fork_closure() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let aid = w.a.device_id();
    let mut other = w.log.clone();
    let m = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    let x = other.append(&w.a, 1, opd(gh, 0x7e01, vec![]));
    let b1 = w.log.append(&w.b, 1, opd(gh, 0x7e02, vec![]));
    // `c` closes the fork of `a`'s chain right below the forked place.
    let fc = w.log.append(
        &w.c,
        1,
        nm(&g, |s| {
            s.members[0].devices.retain(|d| d.device_id != aid);
            s.closed_chains.push(fork_closed(ac, 1, gh, &m, &x));
            s.closed_chains
                .sort_by_key(|c| (c.chain.device_id, c.chain.chain_segment));
        }),
    );
    let mut first = ov(None, None);
    for e in [&g, &m, &b1] {
        gv(&mut first, &w, e);
    }
    first.reached_server_head();
    for pins in [first.pins(), None] {
        for order in [[&g, &m, &b1, &x, &fc], [&fc, &x, &b1, &m, &g]] {
            let mut v = ov(None, pins.clone());
            for e in order {
                gv(&mut v, &w, e);
            }
            v.reached_server_head();
            assert!(sound(&v), "{:?}", v.health());
            assert_eq!(v.alarm(), None);
            assert!(applied(&v, &m) && applied(&v, &fc));
            assert_eq!(
                v.outcome(&b1.entry_ref),
                Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
            );
        }
    }
}

#[test]
fn a_revoked_devices_manifest_at_a_forked_place_below_its_closure_alarms() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let b1 = w.log.append(&w.b, 1, opd(gh, 0x7f01, vec![]));
    let mut other = w.log.clone();
    let b2 = w.log.append(&w.b, 1, opd(gh, 0x7f02, vec![]));
    let b3 = w.log.append(&w.b, 1, opd(gh, 0x7f03, vec![]));
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, b3.entry_ref));
    // After its revocation `b` answers at level 2, closing `a`: not above
    // its closure, but at a second entry of place 2.
    let b2f = other.append(&w.b, 1, revoking(&g, ac, g.entry_ref));
    let mut v = ov(Some(w.a.device_id()), None);
    for e in [&g, &b1, &b2, &b3, &m2] {
        gv(&mut v, &w, e);
    }
    v.reached_server_head();
    assert_eq!(v.alarm(), None);
    gv(&mut v, &w, &b2f);
    v.reached_server_head();
    assert!(candidate_hashes(&v).contains(&b2f.entry_ref.entry_hash));
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
}

#[test]
fn pins_under_a_fork_do_not_depend_on_the_order_of_the_read() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let ac = ch(&w.a, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    // A level below `m3`, `b` closes `a` under it.
    let x = w.log.append(&w.b, 1, revoking(&g, ac, g.entry_ref));
    let mut other = w.log.clone();
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7a01, vec![]));
    let c1f = other.append(&w.c, 1, opd(gh, 0x7a02, vec![]));
    let mut seen = Vec::new();
    for order in [
        [&g, &m2, &m3, &c1, &c1f, &x],
        [&x, &c1f, &c1, &g, &m2, &m3],
        [&g, &m2, &m3, &x, &c1, &c1f],
    ] {
        let mut v = ov(None, None);
        for e in order {
            gv(&mut v, &w, e);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::IntegrityError(ErrorCode::LogFork));
        let pins = v.pins().unwrap();
        // The next read of the same files with what this one left.
        let mut again = ov(None, Some(pins.clone()));
        for e in [&g, &m2, &m3, &x, &c1, &c1f] {
            gv(&mut again, &w, e);
        }
        again.reached_server_head();
        assert_eq!(again.alarm(), None, "{}", seen.len());
        seen.push(pins);
    }
    assert!(seen.windows(2).all(|p| p[0] == p[1]));
}

#[test]
fn a_newer_writers_genesis_stops_the_space() {
    let a = Signer::new(1, ACC, Uuid::from_u128(0x10), &["pim"]);
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 1, &[0; 32]),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![member(ACC, Role::Owner, &a)],
        closed_chains: vec![],
    };
    let mut log = LogBuilder::new(SPACE, 1);
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    d.ext.set(0x8007, vec![1]);
    let g = log.append(&a, 1, d);
    let certs = Certs(vec![a.certificate.clone()]);
    for profile in [Profile::OwnStore, Profile::Cloud] {
        let pins = Pins::created(profile, &g.entry, g.entry_ref.entry_hash, &ACC).unwrap();
        let mut v = SpaceView::new(profile, SPACE, 1, [0; 32], None, None, Some(pins)).unwrap();
        v.ingest(&g.body, &g.signature, &certs).unwrap();
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate, "{profile:?}");
        assert_eq!(v.alarm(), None);
    }
}

#[test]
fn a_revoked_device_does_not_stop_the_space_with_a_newer_writers_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    // After its revocation `b` signs a manifest with a critical tag in a
    // segment nobody opened, and an entry of its closed chain that names it.
    let mut d = nm(&g, |_| {});
    d.ext.set(0x8007, vec![1]);
    let n = w.log.append(&w.b, 2, d);
    let e = w
        .log
        .append(&w.b, 1, opd(n.entry_ref.entry_hash, 0x7b01, vec![]));
    let a1 = w
        .log
        .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7b02, vec![]));
    for order in [[&g, &m2, &n, &e, &a1], [&a1, &e, &n, &m2, &g]] {
        let mut v = ov(None, None);
        for x in order {
            gv(&mut v, &w, x);
        }
        v.reached_server_head();
        assert!(sound(&v), "{:?}", v.health());
        assert!(applied(&v, &a1));
    }
}

#[test]
fn a_closure_with_a_missing_anchor_is_judged_the_same_in_any_order() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let bc = ch(&w.b, 1);
    let b1 = w.log.append(&w.b, 1, opd(gh, 0x7c01, vec![]));
    let b2 = w.log.append(&w.b, 1, opd(gh, 0x7c02, vec![]));
    let b3 = w.log.append(&w.b, 1, opd(gh, 0x7c03, vec![]));
    let _b4 = w.log.append(&w.b, 1, opd(gh, 0x7c04, vec![]));
    let b5 = w.log.append(&w.b, 1, opd(gh, 0x7c05, vec![]));
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, b5.entry_ref));
    let mut seen = Vec::new();
    for order in [
        [&g, &b1, &b2, &b3, &m2],
        [&g, &m2, &b1, &b2, &b3],
        [&m2, &b3, &b2, &b1, &g],
    ] {
        let mut v = ov(None, None);
        for x in order {
            gv(&mut v, &w, x);
        }
        v.reached_server_head();
        let now = (
            v.health(),
            v.outcome(&m2.entry_ref),
            v.outcome(&b1.entry_ref),
            v.outcome(&b3.entry_ref),
            v.pins().map(|p| p.chain_heads.len()),
        );
        seen.push((now, v.pins()));
    }
    assert!(seen.windows(2).all(|p| p[0] == p[1]));
}

#[test]
fn a_pinned_candidate_no_head_covers_is_kept_and_returned() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    let mut other = w.log.clone();
    // The revoked `b` answers twice at one place, at the level of `m2`.
    let p = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let q = other.append(&w.b, 1, revoking(&g, ac, g.entry_ref));
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7d01, vec![]));
    let mut other_c = w.log.clone();
    let c2 = w.log.append(&w.c, 1, opd(gh, 0x7d02, vec![]));
    let c2f = other_c.append(&w.c, 1, opd(gh, 0x7d03, vec![]));
    let mut first = ov(None, None);
    for x in [&g, &m2, &p, &q, &c1] {
        gv(&mut first, &w, x);
    }
    first.reached_server_head();
    assert!(sound(&first));
    assert!(applied(&first, &p) && applied(&first, &q));
    let pins = first.pins().unwrap();
    let head = pins.chain_heads.iter().find(|h| h.chain == bc).unwrap();
    let (kept, lost) = if head.entry_hash == p.entry_ref.entry_hash {
        (&p, &q)
    } else {
        (&q, &p)
    };
    assert!(
        pins.manifests
            .iter()
            .any(|(_, h)| *h == lost.entry_ref.entry_hash)
    );
    // (b) a fork elsewhere: the pinned candidate the heads do not cover.
    let mut v = ov(None, Some(pins.clone()));
    for x in [&g, &m2, &p, &q, &c1, &c2, &c2f] {
        gv(&mut v, &w, x);
    }
    v.reached_server_head();
    let fork_ok = applied(&v, kept) && applied(&v, lost);
    // (a) whoever writes the store takes the file of `lost` away.
    let mut v = ov(None, Some(pins.clone()));
    for x in [&g, &m2, kept, &c1] {
        gv(&mut v, &w, x);
    }
    v.reached_server_head();
    // Its place cannot be known from the set: a reference with a nil
    // device, segment 0 and position 0, and the real hash.
    let nameless = EntryRef {
        chain: ChainId {
            device_id: Uuid::nil(),
            chain_segment: 0,
        },
        position: 0,
        entry_hash: lost.entry_ref.entry_hash,
    };
    assert!(
        v.missing_pinned().contains(&nameless),
        "the device cannot return the pinned candidate: {:?}",
        v.missing_pinned()
    );
    assert!(fork_ok, "a fork elsewhere rolls back a pinned candidate");
}

fn newer_writers_manifest(g: &Signed, prev: [u8; 32]) -> Draft {
    let mut d = nm(g, |m| m.prev_manifest_hash = prev);
    d.manifest_hash = prev;
    d.ext.set(0x8007, vec![1]);
    d
}

#[test]
fn a_revoked_devices_newer_manifest_at_the_level_of_its_revocation_stops_nothing() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    let n = w.log.append(&w.b, 1, newer_writers_manifest(&g, gh));
    let a1 = w
        .log
        .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7e02, vec![]));
    for order in [[&g, &m2, &n, &a1], [&a1, &n, &m2, &g]] {
        let mut v = ov(None, None);
        for x in order {
            gv(&mut v, &w, x);
        }
        v.reached_server_head();
        assert!(sound(&v), "{:?}", v.health());
        assert!(applied(&v, &a1));
    }
}

#[test]
fn a_revoked_device_does_not_stop_the_space_through_a_second_newer_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    // Cut by the closure of `m2`, a newer writer's manifest all the same.
    let n = w.log.append(&w.b, 1, newer_writers_manifest(&g, gh));
    // On top of it, in segments nobody opened.
    let n2 = w
        .log
        .append(&w.b, 2, newer_writers_manifest(&g, n.entry_ref.entry_hash));
    let e = w
        .log
        .append(&w.b, 3, opd(n2.entry_ref.entry_hash, 0x7e01, vec![]));
    let a1 = w
        .log
        .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7e02, vec![]));
    for order in [[&g, &m2, &n, &n2, &e, &a1], [&a1, &e, &n2, &n, &m2, &g]] {
        let mut v = ov(None, None);
        for x in order {
            gv(&mut v, &w, x);
        }
        v.reached_server_head();
        assert!(sound(&v), "{:?}", v.health());
        assert!(applied(&v, &a1));
    }
}

#[test]
fn a_stopped_own_store_applies_the_same_in_any_order() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.a, 1, opd(gh, 0x7f01, vec![]));
    let n = w.log.append(&w.a, 1, newer_writers_manifest(&g, gh));
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7f02, vec![]));
    let mut seen = Vec::new();
    for order in [[&g, &a1, &n, &c1], [&g, &c1, &a1, &n], [&n, &c1, &a1, &g]] {
        let mut v = ov(None, None);
        for x in order {
            gv(&mut v, &w, x);
        }
        v.reached_server_head();
        seen.push((
            v.health(),
            v.outcome(&a1.entry_ref),
            v.outcome(&c1.entry_ref),
            v.outcome(&n.entry_ref),
            v.pins(),
        ));
    }
    assert!(seen.windows(2).all(|p| p[0] == p[1]), "{seen:?}");
}

#[test]
fn pins_do_not_move_while_an_own_store_is_stopped() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let a1 = w.log.append(&w.a, 1, opd(gh, 0x7f03, vec![]));
    let n = w.log.append(&w.a, 1, newer_writers_manifest(&g, gh));
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7f04, vec![]));
    let mut first = ov(None, None);
    for x in [&g, &a1] {
        gv(&mut first, &w, x);
    }
    first.reached_server_head();
    let before = first.pins().unwrap();
    for order in [[&g, &a1, &n, &c1], [&g, &c1, &a1, &n], [&n, &c1, &a1, &g]] {
        let mut v = ov(None, Some(before.clone()));
        for x in order {
            gv(&mut v, &w, x);
        }
        // Whole, though what it leaves is what was there.
        assert!(v.reached_server_head());
        assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
        // Held back by the stop: not pinned, so not applied until the
        // update's next whole read.
        assert_eq!(v.pins(), Some(before.clone()));
        assert_eq!(v.outcome(&a1.entry_ref), Some(EntryOutcome::Applied));
        assert_eq!(v.outcome(&c1.entry_ref), Some(EntryOutcome::Waiting));
        assert_eq!(v.outcome(&n.entry_ref), Some(EntryOutcome::Waiting));
    }
}

// The change of a losing manifest carried over the main branch (2b «Перенос
// изменения проигравшего состава (F6)»).

/// The main branch's tip of the view.
fn main_tip(v: &SpaceView) -> [u8; 32] {
    let main = v.main_branch(&v.level_candidates);
    v.items[*main.last().expect("a main branch")]
        .entry_ref
        .entry_hash
}

fn slot_of(s: &Signer, segment: u64) -> DeviceSlot {
    DeviceSlot {
        device_id: s.device_id(),
        chain_segment: segment,
        device_certificate_hash: s.certificate_hash,
    }
}

/// `b` admits `d` by a manifest that loses the race to `a`'s, and `d` writes
/// under it.
#[test]
fn the_loser_rebases_and_its_device_resends_in_the_new_segment() {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let m2b = w.log.append(
        &w.b,
        1,
        nm(&g, |m| m.members[0].devices.push(slot_of(&d, 2))),
    );
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let ha = m2a.entry_ref.entry_hash;
    let d1 = w.log.append(&d, 2, opd(hb, 0x7f21, vec![]));
    let read = [&g, &m2b, &m2a, &d1];
    let mut vb = ov(Some(w.b.device_id()), None);
    for s in read {
        gv(&mut vb, &w, s);
    }
    vb.reached_server_head();
    assert_eq!(vb.health(), SpaceHealth::Ok);
    assert_eq!(main_tip(&vb), ha);
    let section = vb.rebase_pending().expect("the loser carries its change");
    assert_eq!(section.manifest_seq, 3);
    assert_eq!(section.prev_manifest_hash, ha);
    let draft = Draft::control(entry::KIND_MANIFEST, ha, Section::Manifest(section));
    assert_eq!(
        vb.check_draft_manifest(&w.log.sign(&w.b, 1, draft.clone()).entry, &w.certs),
        Ok(())
    );
    let m3b = w.log.append(&w.b, 1, draft);
    gv(&mut vb, &w, &m3b);
    vb.reached_server_head();
    assert_eq!(vb.health(), SpaceHealth::Ok);
    assert!(applied(&vb, &m3b));
    assert_eq!(main_tip(&vb), m3b.entry_ref.entry_hash);
    assert_eq!(vb.rebase_pending(), None);
    // The admitted device: its entry goes back to the queue and again, with
    // the same op id, in the segment the carried manifest opens.
    let mut vd = ov(Some(d.device_id()), None);
    for s in read.into_iter().chain([&m3b]) {
        gv(&mut vd, &w, s);
    }
    vd.reached_server_head();
    assert_eq!(
        vd.outcome(&d1.entry_ref),
        Some(EntryOutcome::ReturnedToQueue)
    );
    let d3 = w
        .log
        .append(&d, 3, opd(m3b.entry_ref.entry_hash, 0x7f21, vec![]));
    gv(&mut vd, &w, &d3);
    vd.reached_server_head();
    assert_eq!(vd.health(), SpaceHealth::Ok);
    assert!(applied(&vd, &d3));
    assert_eq!(
        vd.applied_op(&d.device_id(), &d1.entry.op_id),
        Some(d3.entry_ref)
    );
    assert_eq!(
        vd.outcome(&d1.entry_ref),
        Some(EntryOutcome::ReturnedToQueue)
    );
}

/// `b`'s manifest admits `d` and revokes `c`; `a`'s, of the same level and
/// the smaller hash, revokes `b` right at it.
#[test]
fn a_closed_loser_does_not_rebase() {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let cc = ch(&w.c, 1);
    let c_closed = Closed {
        chain: cc,
        position: 0,
        entry_hash: gen0(&cc).entry_hash,
        fork: None,
    };
    let cid = w.c.device_id();
    let m2b = w.log.append(
        &w.b,
        1,
        nm(&g, |m| {
            m.members[0].devices.retain(|x| x.device_id != cid);
            m.members[0].devices.push(slot_of(&d, 2));
            m.closed_chains.push(c_closed);
        }),
    );
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(
        &mut w.log,
        &w.a,
        1,
        &revoking(&g, ch(&w.b, 1), m2b.entry_ref),
        |s| s.entry_ref.entry_hash < hb,
    );
    let read = [&g, &m2b, &m2a];
    let mut vb = ov(Some(w.b.device_id()), None);
    let mut va = ov(Some(w.a.device_id()), None);
    for v in [&mut vb, &mut va] {
        for s in read {
            gv(v, &w, s);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(applied(v, &m2a) && applied(v, &m2b));
    }
    assert_eq!(vb.write_gate(), WriteGate::OwnSegmentClosed);
    assert_eq!(vb.rebase_pending(), None);
    assert_eq!(va.rebase_pending(), None);
    assert_eq!(va.accumulated_closures(), vec![c_closed]);
}

/// `c` writes twice, `a` sees both, `b` revokes `c` after its first entry by
/// a manifest that loses the race to `a`'s.
pub(super) fn inherited_world() -> (Ow, Vec<Signed>, Closed) {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let cc = ch(&w.c, 1);
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7f31, vec![]));
    let c2 = w.log.append(&w.c, 1, opd(gh, 0x7f32, vec![]));
    let mut saw = opd(gh, 0x7f33, vec![]);
    saw.seen_heads = vec![c2.entry_ref];
    let a1 = w.log.append(&w.a, 1, saw);
    let m2b = w.log.append(&w.b, 1, revoking(&g, cc, c1.entry_ref));
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let closed = Closed {
        chain: cc,
        position: c1.entry_ref.position,
        entry_hash: c1.entry_ref.entry_hash,
        fork: None,
    };
    (w, vec![g, c1, c2, a1, m2b, m2a], closed)
}

#[test]
fn a_draft_is_checked_before_it_is_signed() {
    let (mut w, all, closed) = inherited_world();
    let m2a = all[5].clone();
    let mut va = ov(Some(w.a.device_id()), None);
    for s in &all {
        gv(&mut va, &w, s);
    }
    va.reached_server_head();
    assert_eq!(va.health(), SpaceHealth::Ok);
    assert_eq!(main_tip(&va), m2a.entry_ref.entry_hash);
    assert_eq!(va.accumulated_closures(), vec![closed]);
    let cid = w.c.device_id();
    let writing = |edit: Closed| {
        nm(&m2a, move |m| {
            m.members[0].devices.retain(|x| x.device_id != cid);
            m.closed_chains.push(edit);
        })
    };
    // Below what `a` saw of `c`, but inherited.
    let carry = writing(closed);
    assert_eq!(
        va.check_draft_manifest(&w.log.sign(&w.a, 1, carry.clone()).entry, &w.certs),
        Ok(())
    );
    // The same place with another hash is no inherited closure.
    let other = Closed {
        entry_hash: [0x55; 32],
        ..closed
    };
    assert_eq!(
        va.check_draft_manifest(&w.log.sign(&w.a, 1, writing(other)).entry, &w.certs),
        Err(ErrorCode::CutBelowHistory)
    );
    // The own store changes no epoch yet.
    let epoch = nm(&m2a, |m| set_epoch(&SPACE, m, 2));
    assert_eq!(
        va.check_draft_manifest(&w.log.sign(&w.a, 1, epoch).entry, &w.certs),
        Err(ErrorCode::ManifestChangeNotPermitted)
    );
    // Signed and read, it is the main branch's tip, and nothing is left.
    let m3a = w.log.append(&w.a, 1, carry);
    gv(&mut va, &w, &m3a);
    va.reached_server_head();
    assert_eq!(va.health(), SpaceHealth::Ok);
    assert_eq!(main_tip(&va), m3a.entry_ref.entry_hash);
    assert_eq!(va.accumulated_closures(), Vec::new());
}

#[test]
fn a_manifest_without_a_known_accumulated_closure_stays_a_candidate() {
    let (mut w, all, closed) = inherited_world();
    let m2a = all[5].clone();
    let c2 = all[2].clone();
    let m3a = w.log.append(&w.a, 1, nm(&m2a, |_| {}));
    let mut v = ov(None, None);
    for s in all.iter().chain([&m3a]) {
        gv(&mut v, &w, s);
    }
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(candidate_hashes(&v).contains(&m3a.entry_ref.entry_hash));
    assert_eq!(main_tip(&v), m3a.entry_ref.entry_hash);
    // The closure acts as before, and the next signer still owes it.
    assert_eq!(
        v.outcome(&c2.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert_eq!(v.accumulated_closures(), vec![closed]);
}

/// The revocation of `c` stands at level 3 of the losing branch; `a`, who saw
/// `c` above it, signs at level 3 of the main branch.
#[test]
fn an_accumulated_closure_of_the_same_level_is_written_by_the_next_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let cc = ch(&w.c, 1);
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7f31, vec![]));
    let c2 = w.log.append(&w.c, 1, opd(gh, 0x7f32, vec![]));
    let mut saw = opd(gh, 0x7f33, vec![]);
    saw.seen_heads = vec![c2.entry_ref];
    let a1 = w.log.append(&w.a, 1, saw);
    let m2b = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let m3b = w.log.append(&w.b, 1, revoking(&m2b, cc, c1.entry_ref));
    let closed = Closed {
        chain: cc,
        position: c1.entry_ref.position,
        entry_hash: c1.entry_ref.entry_hash,
        fork: None,
    };
    let mut va = ov(Some(w.a.device_id()), None);
    for s in [&g, &c1, &c2, &a1, &m2b, &m2a, &m3b] {
        gv(&mut va, &w, s);
    }
    va.reached_server_head();
    assert_eq!(va.health(), SpaceHealth::Ok);
    assert_eq!(main_tip(&va), m2a.entry_ref.entry_hash);
    assert!(candidate_hashes(&va).contains(&m3b.entry_ref.entry_hash));
    assert_eq!(
        va.outcome(&c2.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    // `a` saw `c` above the closure: a manifest of level 3 cannot write it
    // (invariant 5, what the signer saw), so it is no duty of that one...
    assert_eq!(va.accumulated_closures(), vec![]);
    let cid = w.c.device_id();
    let carry = nm(&m2a, move |m| {
        m.members[0].devices.retain(|x| x.device_id != cid);
        m.closed_chains.push(closed);
    });
    assert_eq!(
        va.check_draft_manifest(&w.log.sign(&w.a, 1, carry).entry, &w.certs),
        Err(ErrorCode::CutBelowHistory)
    );
    // ...and the core's own check lets the manifest without it sign.
    let m3a = w.log.append(&w.a, 1, nm(&m2a, |_| {}));
    gv(&mut va, &w, &m3a);
    assert_eq!(main_tip(&va), m3a.entry_ref.entry_hash);
    // The next manifest writes it, inherited from level 3.
    assert_eq!(va.accumulated_closures(), vec![closed]);
    let carry = nm(&m3a, move |m| {
        m.members[0].devices.retain(|x| x.device_id != cid);
        m.closed_chains.push(closed);
    });
    assert_eq!(
        va.check_draft_manifest(&w.log.sign(&w.a, 1, carry).entry, &w.certs),
        Ok(())
    );
}

#[test]
fn no_rebase_before_the_read_is_whole() {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let m2b = w.log.append(
        &w.b,
        1,
        nm(&g, |m| m.members[0].devices.push(slot_of(&d, 2))),
    );
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let mut vb = ov(Some(w.b.device_id()), None);
    for s in [&g, &m2b, &m2a] {
        gv(&mut vb, &w, s);
    }
    // The list of files is not read to its end.
    assert_eq!(vb.rebase_pending(), None);
}

/// Every section `rebase_pending()` gives the own device passes
/// `check_draft_manifest` once signed, whatever the order the files were
/// read in; returns how many orders gave one.
fn rebase_drafts_pass(w: &Ow, all: &[Signed], own: &Signer) -> usize {
    let n = all.len();
    let mut orders: Vec<Vec<usize>> = (0..n)
        .map(|k| (0..n).map(|i| (i + k) % n).collect())
        .collect();
    orders.push((0..n).rev().collect());
    let mut given = 0;
    for order in orders {
        let mut v = ov(Some(own.device_id()), None);
        for &i in &order {
            gv(&mut v, w, &all[i]);
        }
        v.reached_server_head();
        let Some(section) = v.rebase_pending() else {
            continue;
        };
        let segment = section
            .device(&own.device_id())
            .map(|(_, slot)| slot.chain_segment)
            .expect("the own device is in the tip");
        let draft = Draft::control(
            entry::KIND_MANIFEST,
            section.prev_manifest_hash,
            Section::Manifest(section),
        );
        assert_eq!(
            v.check_draft_manifest(&w.log.clone().sign(own, segment, draft).entry, &w.certs),
            Ok(()),
            "{order:?}"
        );
        given += 1;
    }
    given
}

/// `a` saw `c` above its first entry; `a`'s manifest admitting `d` loses
/// to `b`'s, and `b` revokes `c` at its first entry on top of `a`'s.
fn deferred_closure_world() -> (Ow, Vec<Signed>, Closed) {
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let cc = ch(&w.c, 1);
    let c1 = w.log.append(&w.c, 1, opd(gh, 0x7f41, vec![]));
    let c2 = w.log.append(&w.c, 1, opd(gh, 0x7f42, vec![]));
    let mut saw = opd(gh, 0x7f43, vec![]);
    saw.seen_heads = vec![c2.entry_ref];
    let a1 = w.log.append(&w.a, 1, saw);
    let m2a = w.log.append(
        &w.a,
        1,
        nm(&g, |m| m.members[0].devices.push(slot_of(&d, 2))),
    );
    let ha = m2a.entry_ref.entry_hash;
    let m2b = grind(&mut w.log, &w.b, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < ha
    });
    let m3b = w.log.append(&w.b, 1, revoking(&m2a, cc, c1.entry_ref));
    let closed = Closed {
        chain: cc,
        position: c1.entry_ref.position,
        entry_hash: c1.entry_ref.entry_hash,
        fork: None,
    };
    (w, vec![g, c1, c2, a1, m2a, m2b, m3b], closed)
}

/// The closure of a level above the tip that `a` saw past is left to the
/// next manifest: the carried admission of `d` goes without it.
#[test]
fn a_rebase_leaves_a_closure_it_cannot_write_to_the_next_manifest() {
    let (w, all, closed) = deferred_closure_world();
    let mut va = ov(Some(w.a.device_id()), None);
    for s in &all {
        gv(&mut va, &w, s);
    }
    va.reached_server_head();
    assert_eq!(va.health(), SpaceHealth::Ok);
    assert_eq!(main_tip(&va), all[5].entry_ref.entry_hash);
    assert!(candidate_hashes(&va).contains(&all[6].entry_ref.entry_hash));
    assert_eq!(va.accumulated_closures(), vec![]);
    let section = va.rebase_pending().expect("the admission of d is carried");
    assert!(!section.closed_chains.contains(&closed));
    assert!(section.device(&Uuid::from_u128(0x40)).is_some());
}

#[test]
fn every_rebased_section_passes_the_draft_check() {
    let mut given = 0;
    let (w, all, _) = inherited_world();
    given += rebase_drafts_pass(&w, &all, &w.a) + rebase_drafts_pass(&w, &all, &w.b);
    let (w, all, _) = deferred_closure_world();
    let deferred = rebase_drafts_pass(&w, &all, &w.a);
    assert!(deferred > 0, "the deferred world carries a change");
    given += deferred + rebase_drafts_pass(&w, &all, &w.b);
    // `b` admits `d` by a manifest that loses the race to `a`'s.
    let mut w = ow();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let m2b = w.log.append(
        &w.b,
        1,
        nm(&g, |m| m.members[0].devices.push(slot_of(&d, 2))),
    );
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let d1 = w.log.append(&d, 2, opd(hb, 0x7f21, vec![]));
    let all = vec![g, m2b, m2a, d1];
    let loser = rebase_drafts_pass(&w, &all, &w.b);
    assert!(loser > 0, "the loser carries its change");
    given += loser + rebase_drafts_pass(&w, &all, &w.a);
    assert!(given > 0);
}

// The certificate of a device replaced by a manifest (2b «Замена сертификата
// в составе»).

/// `c` renews `b`'s certificate by a manifest that loses to `a`'s of the same
/// level; `b` forks its chain under the renewed certificate, and `a`'s
/// manifest closes that fork. Gives the genesis, the renewal, the two entries
/// of the fork and the closing manifest.
fn renewal_beside_a_fork() -> (Ow, [Signed; 5]) {
    let mut w = ow();
    let g = w.g.clone();
    let renewed = w.b.reissued(|_| {});
    w.certs.0.push(renewed.certificate.clone());
    let bid = w.b.device_id();
    let renewal = w.log.append(
        &w.c,
        1,
        nm(&g, |m| {
            m.members[0]
                .devices
                .iter_mut()
                .filter(|d| d.device_id == bid)
                .for_each(|d| *d = slot_of(&renewed, 1));
        }),
    );
    let hr = renewal.entry_ref.entry_hash;
    let x = w.log.sign(&renewed, 1, opd(hr, 0x7f51, vec![]));
    let y = w.log.sign(&renewed, 1, opd(hr, 0x7f52, vec![]));
    let bc = ch(&w.b, 1);
    let b2 = slot_of(&w.b, 2);
    let closing = nm(&g, |m| {
        m.members[0]
            .devices
            .iter_mut()
            .filter(|d| d.device_id == bid)
            .for_each(|d| *d = b2);
        m.closed_chains = vec![fork_closed(bc, 0, gen0(&bc).entry_hash, &x, &y)];
    });
    let closing = grind(&mut w.log, &w.a, 1, &closing, |s| {
        s.entry_ref.entry_hash < hr
    });
    (w, [g, renewal, x, y, closing])
}

#[test]
fn a_fork_is_closed_beside_a_losing_renewal() {
    let (w, all) = renewal_beside_a_fork();
    let [_, renewal, x, y, closing] = &all;
    let mut ends = Vec::new();
    for permutation in 0..120 {
        // The permutation of the five by its number.
        let mut rest: Vec<usize> = (0..5).collect();
        let mut order = Vec::new();
        let mut k = permutation;
        for n in (1..=5).rev() {
            order.push(rest.remove(k % n));
            k /= n;
        }
        let mut v = ov(Some(w.b.device_id()), None);
        for &i in &order {
            gv(&mut v, &w, &all[i]);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok, "{order:?}");
        assert_eq!(v.alarm(), None, "{order:?}");
        assert_eq!(main_tip(&v), closing.entry_ref.entry_hash, "{order:?}");
        assert!(applied(&v, renewal) && applied(&v, closing), "{order:?}");
        assert!(!applied(&v, x) && !applied(&v, y), "{order:?}");
        ends.push((outcomes(&v, &all.each_ref()), v.pins()));
    }
    assert!(ends.iter().all(|end| *end == ends[0]));
}

#[test]
fn a_fork_proof_needs_no_manifest_that_names_its_certificate() {
    let (w, [g, renewal, x, y, closing]) = renewal_beside_a_fork();
    // The losing renewal has not come: the entries of the proof, or the
    // evidence, bring the certificate they are signed under.
    for evidence in [false, true] {
        let mut v = ov(None, None);
        gv(&mut v, &w, &g);
        for s in [&x, &y] {
            if evidence {
                v.ingest_evidence(&s.body, &s.signature, &w.certs).unwrap();
            } else {
                gv(&mut v, &w, s);
            }
        }
        gv(&mut v, &w, &closing);
        assert!(applied(&v, &closing), "evidence {evidence}");
        gv(&mut v, &w, &renewal);
        assert!(applied(&v, &closing) && applied(&v, &renewal));
        assert_eq!(v.health(), SpaceHealth::Ok);
    }
    // Evidence whose certificate comes later is verified then.
    let unknown = Certs(vec![w.a.certificate.clone()]);
    let mut v = ov(None, None);
    gv(&mut v, &w, &g);
    for s in [&x, &y] {
        v.ingest_evidence(&s.body, &s.signature, &unknown).unwrap();
    }
    v.ingest(&closing.body, &closing.signature, &unknown)
        .unwrap();
    assert!(!applied(&v, &closing));
    gv(&mut v, &w, &g);
    assert!(applied(&v, &closing));
}

#[test]
fn a_draft_that_adds_a_new_device_is_checked() {
    let mut w = ow();
    let g = w.g.clone();
    let gh = g.entry_ref.entry_hash;
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    let renewed = w.a.reissued(|_| {});
    let mut v = ov(Some(w.a.device_id()), None);
    gv(&mut v, &w, &g);
    v.reached_server_head();
    let aid = w.a.device_id();
    // No manifest given names either certificate: only the caller has them.
    let drafts = [
        (nm(&g, |m| m.members[0].devices.push(slot_of(&d, 2))), &d),
        (
            nm(&g, |m| {
                m.members[0]
                    .devices
                    .iter_mut()
                    .filter(|x| x.device_id == aid)
                    .for_each(|x| *x = slot_of(&renewed, 1));
            }),
            &renewed,
        ),
    ];
    for (draft, new) in drafts {
        assert_eq!(draft.manifest_hash, gh);
        let draft = w.log.sign(&w.a, 1, draft);
        assert_eq!(
            v.check_draft_manifest(&draft.entry, &w.certs),
            Err(ErrorCode::LogReferenceUnknown)
        );
        // The new certificate alone: the view knows the others.
        let given = Certs(vec![new.certificate.clone()]);
        assert_eq!(v.check_draft_manifest(&draft.entry, &given), Ok(()));
    }
    // A certificate given beside the draft is judged as any other.
    let stranger = d.reissued(|c| c.device_modules = vec!["notes".into()]);
    let draft = nm(&g, |m| m.members[0].devices.push(slot_of(&stranger, 2)));
    let draft = w.log.sign(&w.a, 1, draft);
    let given = Certs(vec![stranger.certificate.clone()]);
    assert_eq!(
        v.check_draft_manifest(&draft.entry, &given),
        Err(ErrorCode::ManifestChangeNotPermitted)
    );
}

// No certificate rolled back by a new segment (2b «Откат сертификата
// запрещён»).

/// The device of `new` in its slot with `new`'s certificate in `segment`.
fn with_slot(m: &mut ManifestSection, new: &Signer, segment: u64) {
    let devices = &mut m.members[0].devices;
    devices.retain(|d| d.device_id != new.device_id());
    let at = devices.partition_point(|d| d.device_id < new.device_id());
    devices.insert(at, slot_of(new, segment));
}

/// `c` closed before its first entry and opened again in `segment` with
/// `new`'s certificate.
fn reopening(prev: &Signed, new: &Signer, segment: u64) -> Draft {
    let c = ch(new, 1);
    nm(prev, |m| {
        with_slot(m, new, segment);
        m.closed_chains = vec![Closed {
            chain: c,
            position: 0,
            entry_hash: gen0(&c).entry_hash,
            fork: None,
        }];
    })
}

/// The branch that renewed `c` may not open it again under the older
/// certificate; the branch that never renewed it may, and the renewal beside
/// it, given first or last, does not change that.
#[test]
fn a_rollback_is_judged_by_the_branch_of_the_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let renewed = w.c.reissued(|_| {});
    w.certs.0.push(renewed.certificate.clone());
    let renewal = w.log.append(&w.a, 1, nm(&g, |m| with_slot(m, &renewed, 1)));
    let beside = w.log.append(&w.b, 1, reopening(&g, &w.c, 2));
    let rollback = w.log.append(&w.b, 1, reopening(&renewal, &w.c, 3));
    let all = [&g, &renewal, &beside, &rollback];
    for order in [[0, 1, 2, 3], [0, 2, 1, 3], [3, 2, 1, 0], [2, 0, 3, 1]] {
        let mut v = ov(None, None);
        for i in order {
            gv(&mut v, &w, all[i]);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok, "{order:?}");
        let candidates = candidate_hashes(&v);
        for s in [&renewal, &beside] {
            assert!(candidates.contains(&s.entry_ref.entry_hash), "{order:?}");
        }
        assert_eq!(
            v.outcome(&rollback.entry_ref),
            Some(EntryOutcome::Discarded),
            "{order:?}"
        );
    }
}

/// `b`'s losing manifest opens `c` again under its old certificate and admits
/// `d`; the tip renewed `c`.
#[test]
fn a_rebase_leaves_out_an_addition_that_rolls_the_tips_certificate_back() {
    let mut w = ow();
    let g = w.g.clone();
    let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
    let renewed = w.c.reissued(|_| {});
    for s in [&d, &renewed] {
        w.certs.0.push(s.certificate.clone());
    }
    let mut lost = reopening(&g, &w.c, 2);
    let Section::Manifest(m) = &mut lost.section else {
        unreachable!()
    };
    with_slot(m, &d, 2);
    let m2b = w.log.append(&w.b, 1, lost);
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(
        &mut w.log,
        &w.a,
        1,
        &nm(&g, |m| with_slot(m, &renewed, 1)),
        |s| s.entry_ref.entry_hash < hb,
    );
    let mut vb = ov(Some(w.b.device_id()), None);
    for s in [&g, &m2b, &m2a] {
        gv(&mut vb, &w, s);
    }
    vb.reached_server_head();
    assert_eq!(main_tip(&vb), m2a.entry_ref.entry_hash);
    let section = vb.rebase_pending().expect("the admission of d is carried");
    // The closure is never lost; the device waits for a person.
    assert_eq!(section.closed_chains.len(), 1);
    assert_eq!(section.device(&w.c.device_id()), None);
    assert!(section.device(&d.device_id()).is_some());
    let all = [g, m2b, m2a];
    assert!(rebase_drafts_pass(&w, &all, &w.b) > 0);
}

/// The main branch admitted `d` under its newer certificate, revoked it and
/// dropped the covered closure: the tip does not name `d` at all, its line
/// does. `b`'s losing manifest admits `d` under the older certificate, and
/// another device.
#[test]
fn a_rebase_leaves_out_an_addition_that_rolls_the_lines_certificate_back() {
    for older in [true, false] {
        let mut w = ow();
        let g = w.g.clone();
        let d = Signer::new(7, ACC, Uuid::from_u128(0x40), &["pim"]);
        let e = Signer::new(8, ACC, Uuid::from_u128(0x50), &["pim"]);
        let renewed = d.reissued(|_| {});
        for s in [&d, &e, &renewed] {
            w.certs.0.push(s.certificate.clone());
        }
        let lost = if older { &d } else { &renewed };
        let m2b = w.log.append(
            &w.b,
            1,
            nm(&g, |m| {
                with_slot(m, lost, 2);
                with_slot(m, &e, 2);
            }),
        );
        let hb = m2b.entry_ref.entry_hash;
        let m2a = grind(
            &mut w.log,
            &w.a,
            1,
            &nm(&g, |m| with_slot(m, &renewed, 2)),
            |s| s.entry_ref.entry_hash < hb,
        );
        let dc = ch(&d, 2);
        let m3a = w.log.append(&w.a, 1, revoking(&m2a, dc, gen0(&dc)));
        let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1), dc];
        let mut section = pt(&w.log, &chains, 1, None, &[]);
        // The checkpoint's signer has not seen the losing manifest.
        for head in &mut section.frontier {
            if head.chain == ch(&w.b, 1) {
                *head = gen0(&head.chain);
            }
        }
        let k = w.log.append(
            &w.a,
            1,
            Draft::control(
                entry::KIND_CHECKPOINT,
                m3a.entry_ref.entry_hash,
                Section::Checkpoint(section),
            ),
        );
        let mut dropping = nm(&m3a, |m| m.closed_chains.clear());
        dropping.checkpoint_ref = Some(k.entry_ref.entry_hash);
        let m4a = w.log.append(&w.a, 1, dropping);
        let all = [g, m2b, m2a, m3a, k, m4a];
        let mut vb = ov(Some(w.b.device_id()), None);
        for s in &all {
            gv(&mut vb, &w, s);
        }
        vb.reached_server_head();
        assert_eq!(vb.health(), SpaceHealth::Ok);
        assert_eq!(main_tip(&vb), all[5].entry_ref.entry_hash);
        let section = vb.rebase_pending().expect("the admission of e is carried");
        assert!(section.device(&e.device_id()).is_some());
        assert_eq!(section.device(&d.device_id()).is_none(), older);
        assert!(rebase_drafts_pass(&w, &all, &w.b) > 0);
    }
}

/// In the own store a checkpoint is no exception: under an older manifest than
/// the entry before it, it is taken as any entry is.
#[test]
fn a_checkpoint_goes_back_with_the_main_branch_too() {
    let mut w = ow();
    let g = w.g.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let op = opd(m2.entry_ref.entry_hash, 0x7881, vec![]);
    let op = w.log.append(&w.b, 1, op);
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let section = pt(&w.log, &chains, 1, None, &[&op]);
    let k = cpd(g.entry_ref.entry_hash, section, None);
    let k = w.log.append(&w.b, 1, k);
    for order in super::withheld::orders(&[&g, &m2, &op, &k]) {
        let mut v = ov(Some(w.a.device_id()), None);
        for s in order {
            gv(&mut v, &w, s);
        }
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.outcome(&k.entry_ref), Some(EntryOutcome::Applied));
    }
}

/// A manifest of `b` over an entry that waits: the checkpoint it names has an
/// entry in its set that is not here yet.
struct Late {
    w: Ow,
    missing: Signed,
    /// The operation and the checkpoint of the others, and `b`'s entry.
    below: [Signed; 3],
    /// The checkpoint's hash.
    point: [u8; 32],
}

fn late() -> Late {
    let mut w = ow();
    let mh = w.g.entry_ref.entry_hash;
    let missing = w.log.append(&w.c, 1, opd(mh, 0x7891, vec![]));
    let op = w.log.append(&w.c, 1, opd(mh, 0x7892, vec![]));
    let section = pt(&w.log, &all3(&w), 1, None, &[&missing, &op]);
    let point = w.log.append(&w.a, 1, cpd(mh, section, None));
    let mut waits = opd(mh, 0x7893, vec![]);
    waits.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let waits = w.log.append(&w.b, 1, waits);
    let hash = point.entry_ref.entry_hash;
    Late {
        w,
        missing,
        below: [op, point, waits],
        point: hash,
    }
}

impl Late {
    /// `b`'s next entry; it names the checkpoint too.
    fn next(&mut self, mut draft: Draft) -> Signed {
        draft.checkpoint_ref = Some(self.point);
        self.w.log.append(&self.w.b, 1, draft)
    }

    /// `next` is `before` in every order of `more` over what is below it, before
    /// the head and at it, and applies with what was missing.
    fn applies_after(&self, before: EntryOutcome, next: &Signed, more: &[&Signed]) {
        let Late { w, below, .. } = self;
        let list: Vec<&Signed> = below.iter().chain(more.iter().copied()).collect();
        for own in [&w.a, &w.b].map(Signer::device_id) {
            for order in super::withheld::orders(&list) {
                let mut v = ov(Some(own), None);
                gv(&mut v, w, &w.g);
                order.iter().for_each(|s| gv(&mut v, w, s));
                assert_eq!(v.outcome(&next.entry_ref), Some(before));
                v.reached_server_head();
                assert_eq!(v.outcome(&next.entry_ref), Some(before));
                gv(&mut v, w, &self.missing);
                assert_eq!(v.health(), SpaceHealth::Ok);
                assert!(applied(&v, next));
            }
        }
    }
}

/// A device takes itself out while an entry below the manifest that does it still
/// waits. The manifest waits with it: its closure cuts what follows it, not the
/// manifest.
#[test]
fn a_manifest_that_closes_its_own_chain_waits_for_what_is_below_it() {
    let mut k = late();
    let last = k.below[2].entry_ref;
    let leaving = k.next(revoking(&k.w.g.clone(), last.chain, last));
    let past = k.next(opd(leaving.entry_ref.entry_hash, 0x7894, vec![]));
    k.applies_after(EntryOutcome::Waiting, &leaving, &[&leaving, &past]);
}

/// A closure of its own level does not cut a manifest (2a, rule 3), only the
/// entry it waited for in its chain: that one never comes, and the manifest waits
/// for it no more.
#[test]
fn a_candidate_does_not_wait_for_an_entry_that_is_cut() {
    let mut k = late();
    let g = k.w.g.clone();
    let next = k.next(nm(&g, |_| {}));
    let revoking = revoking(&g, ch(&k.w.b, 1), gen0(&ch(&k.w.b, 1)));
    let rival = k.w.log.append(&k.w.a, 1, revoking);
    k.applies_after(EntryOutcome::Applied, &next, &[&next, &rival]);
}

/// `a` closed the segments of `b` and `c`, which knew nothing of it: `c` had put a
/// checkpoint on top of the one of `b`, and a manifest after it. The checkpoint
/// never applies, for the closures cut both; the manifest is a candidate of its
/// level, and with every file here nothing waits.
#[test]
fn a_candidate_past_a_checkpoint_that_never_applies_does_not_wait() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let rival = w.log.append(
        &w.a,
        1,
        nm(&g, |next| {
            for s in [&w.b, &w.c] {
                closes(next, gen0(&ch(s, 1)));
            }
        }),
    );
    let mut log = LogBuilder::new(SPACE, 1);
    log.advance(&g.entry_ref);
    let first = cpd(mh, pt(&log, &all3(&w), 1, None, &[]), None);
    let first = log.append(&w.b, 1, first);
    let hash = first.entry_ref.entry_hash;
    let second = pt(&log, &all3(&w), 2, Some(hash), &[]);
    let second = log.append(&w.c, 1, cpd(mh, second, Some(hash)));
    let mut next = nm(&g, |_| {});
    next.checkpoint_ref = Some(second.entry_ref.entry_hash);
    let next = log.append(&w.c, 1, next);
    for order in super::withheld::orders(&[&rival, &first, &second, &next]) {
        let mut v = ov(Some(w.a.device_id()), None);
        gv(&mut v, &w, &g);
        order.iter().for_each(|s| gv(&mut v, &w, s));
        v.reached_server_head();
        assert!(applied(&v, &next) && applied(&v, &rival));
        assert_eq!(v.health(), SpaceHealth::Ok);
    }
}
