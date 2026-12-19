use super::*;

pub(super) struct Ow {
    pub a: Signer,
    pub b: Signer,
    pub c: Signer,
    pub log: LogBuilder,
    pub certs: Certs,
    pub g: Signed,
}
const ACC: [u8; 32] = [0xA1; 32];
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
pub(super) fn ov(own: Option<Uuid>, pins: Option<Pins>) -> SpaceView {
    SpaceView::new(Profile::OwnStore, SPACE, 1, [0; 32], None, own, pins)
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
    let state = crate::v2::log::state::compute_state(&list)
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

fn applied(v: &SpaceView, s: &Signed) -> bool {
    v.outcome(&s.entry_ref) == Some(EntryOutcome::Applied)
}

fn sound(v: &SpaceView) -> bool {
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
    let mut again = ov(None, Some(v.pins()));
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
        let mut again = ov(None, Some(v.pins()));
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
    let mut again = ov(None, Some(v.pins()));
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
            seen.push(v.pins());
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
        seen.push(v.pins());
    }
    assert_eq!(seen[0], seen[1]);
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
    let pins = v.pins();
    assert!(pins.generation_close.is_some());
    gv(&mut v, &w, &cpb);
    assert!(applied(&v, &cpa) && applied(&v, &close));
    assert_eq!(v.pins(), pins);
    let mut again = ov(Some(w.c.device_id()), Some(pins.clone()));
    for s in [&g, &cpa, &close, &op, &cpb] {
        gv(&mut again, &w, s);
    }
    assert_eq!(again.health(), SpaceHealth::Ok);
    assert_eq!(again.pins(), pins);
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
            (v.health(), out, v.pins(), st)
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

fn cpd(mh: [u8; 32], s: CpS, cref: Option<[u8; 32]>) -> Draft {
    let mut d = Draft::control(entry::KIND_CHECKPOINT, mh, Section::Checkpoint(s));
    d.checkpoint_ref = cref;
    d
}

fn closed(mh: [u8; 32], cp: &Signed) -> Draft {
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
        let pins = v.pins();
        gv(&mut v, &w, &cpb1);
        let mut again = ov(Some(w.c.device_id()), Some(pins.clone()));
        for e in first.iter().copied().chain([&cpb1]) {
            gv(&mut again, &w, e);
        }
        for v in [&v, &again] {
            assert!(sound(v), "close {with_close}: {:?}", v.health());
            if with_close {
                assert!(applied(v, &cpa1) && applied(v, &cpa2) && applied(v, &close));
                assert_eq!(v.pins(), pins);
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
    let pins = v.pins();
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
            ends.push(v.pins());
        }
        assert_eq!(ends[0], ends[1]);
        let mut v = ov(None, None);
        for e in [&g, &m2, &r1] {
            gv(&mut v, &w, e);
        }
        let mut again = ov(None, Some(v.pins()));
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
        let pins = v.pins();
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
    let mut v = ov(Some(aid), None);
    for e in [&g, &m2, &m3] {
        gv(&mut v, &w, e);
    }
    let pins = v.pins();
    gv(&mut v, &w, &m2t);
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    let mut again = ov(Some(aid), Some(pins));
    for e in [&m2t, &g, &m2, &m3] {
        gv(&mut again, &w, e);
    }
    assert_eq!(
        again.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
}
