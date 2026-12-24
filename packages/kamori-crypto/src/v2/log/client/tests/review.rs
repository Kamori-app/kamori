//! Findings of the final review of plan A (2b part A): a sealed device, the
//! next own genesis, the second attempt of a generation and a stop of the own
//! store.

use super::batch::{give_batch, parts};
use super::own::{
    Ow, applied, ch, closed, cpd, grind, gv, nm, ov, ow, pt, revoking, sound, two_closes,
};
use super::*;

fn feed(v: &mut SpaceView, w: &Ow, list: &[&Signed]) {
    for s in list {
        gv(v, w, s);
    }
}

fn next(v: &mut SpaceView, w: &Ow, s: &Signed) {
    v.ingest_next_genesis(&s.body, &s.signature, &w.certs)
        .unwrap();
}

fn close_of(v: &SpaceView) -> Option<([u8; 32], Finality)> {
    v.pins().unwrap().generation_close
}

fn slot(s: &Signer, chain_segment: u64) -> DeviceSlot {
    DeviceSlot {
        device_id: s.device_id(),
        chain_segment,
        device_certificate_hash: s.certificate_hash,
    }
}

/// `b` seals the close `x` of `a`, then writes above its
/// own acting seal a checkpoint and a close of its own with a smaller hash,
/// and the genesis of its own generation 2. 2b: «запись той же цепочки выше
/// печати отбрасывается (log_after_cut), кроме закрывающего состава»; a
/// device that sealed cannot lift the close.
#[test]
fn a_sealed_device_cannot_lift_the_close_with_a_rival_close() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let c1 = w.log.append(&w.c, 1, opd(mh, 0x7a01, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[&c1]);
    let k = w.log.append(&w.a, 1, cpd(mh, s, None));
    let hk = k.entry_ref.entry_hash;
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    let hx = x.entry_ref.entry_hash;
    let gen_a = next_genesis_of(&g, &x, &w.a, 0x7a02);
    let sb = w.log.append(&w.b, 1, Draft::seal(mh, &x));
    let sc = w.log.append(&w.c, 1, Draft::seal(mh, &x));
    // Every chain sealed: by the set, `x` is final.
    let mut v = ov(None, None);
    feed(&mut v, &w, &[&g, &c1, &k, &x, &sb, &sc]);
    next(&mut v, &w, &gen_a);
    v.reached_server_head();
    assert_eq!(close_of(&v), Some((hx, Finality::Final)));
    let final_pins = v.pins().unwrap();
    // `b`, above its seal: the next checkpoint over `k` and its own close.
    let mut st = pt(&w.log, &chains, 2, Some(hk), &[&c1]);
    for f in st.frontier.iter_mut() {
        if f.chain == ch(&w.a, 1) {
            *f = k.entry_ref;
        }
    }
    let k2 = w.log.append(&w.b, 1, cpd(mh, st, Some(hk)));
    let x2 = grind(&mut w.log, &w.b, 1, &closed(mh, &k2), |e| {
        e.entry_ref.entry_hash < hx
    });
    let gen_b = next_genesis_of(&g, &x2, &w.b, 0x7a03);
    let all = [&g, &c1, &k, &x, &sb, &sc, &k2, &x2];
    for (tag, pins) in [("fresh", None), ("pinned final", Some(final_pins))] {
        for rev in [false, true] {
            let mut v = ov(None, pins.clone());
            let mut list = all.to_vec();
            if rev {
                list.reverse();
                next(&mut v, &w, &gen_b);
            }
            next(&mut v, &w, &gen_a);
            feed(&mut v, &w, &list);
            next(&mut v, &w, &gen_b);
            v.reached_server_head();
            assert!(
                applied(&v, &x) && !applied(&v, &x2),
                "{tag} rev={rev}: x {:?}, x2 {:?}, health {:?}",
                v.outcome(&x.entry_ref),
                v.outcome(&x2.entry_ref),
                v.health()
            );
            assert_eq!(close_of(&v), Some((hx, Finality::Final)), "{tag}");
            assert_eq!(v.next_genesis(), Some(gen_a.entry_ref.entry_hash));
        }
    }
}

/// `a` closed the generation, everyone sealed that, and `a` signs a close with a
/// smaller hash behind it, at the same level or on top of its checkpoint. 2b:
/// the author's chain needs no seal, the close is its last entry.
#[test]
fn the_author_of_a_final_close_cannot_lift_it_with_another() {
    for on_top in [false, true] {
        let mut w = ow();
        let g = w.g.clone();
        let mh = g.entry_ref.entry_hash;
        let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
        let k = w
            .log
            .append(&w.a, 1, cpd(mh, pt(&w.log, &chains, 1, None, &[]), None));
        let hk = k.entry_ref.entry_hash;
        let x = w.log.append(&w.a, 1, closed(mh, &k));
        let hx = x.entry_ref.entry_hash;
        let gen_a = next_genesis_of(&g, &x, &w.a, 0x7a02);
        let (seq, prev) = if on_top { (2, Some(hk)) } else { (1, None) };
        let point = cpd(mh, pt(&w.log, &chains, seq, prev, &[]), prev);
        let sb = w.log.append(&w.b, 1, Draft::seal(mh, &x));
        let sc = w.log.append(&w.c, 1, Draft::seal(mh, &x));
        let mut v = ov(None, None);
        feed(&mut v, &w, &[&g, &k, &x, &sb, &sc]);
        next(&mut v, &w, &gen_a);
        v.reached_server_head();
        assert_eq!(close_of(&v), Some((hx, Finality::Final)));
        let final_pins = v.pins();
        let k2 = w.log.append(&w.a, 1, point);
        let x2 = grind(&mut w.log, &w.a, 1, &closed(mh, &k2), |e| {
            e.entry_ref.entry_hash < hx
        });
        let gen_2 = next_genesis_of(&g, &x2, &w.a, 0x7a03);
        for pins in [None, final_pins] {
            for rev in [false, true] {
                let mut list = [&g, &k, &x, &sb, &sc, &k2, &x2];
                if rev {
                    list.reverse();
                }
                let mut v = ov(None, pins.clone());
                let geneses = if rev {
                    [&gen_2, &gen_a]
                } else {
                    [&gen_a, &gen_2]
                };
                next(&mut v, &w, geneses[0]);
                feed(&mut v, &w, &list);
                next(&mut v, &w, geneses[1]);
                v.reached_server_head();
                let tag = format!("on top {on_top}, pinned {}, rev {rev}", pins.is_some());
                assert_eq!(close_of(&v), Some((hx, Finality::Final)), "{tag}");
                assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
                assert!(applied(&v, &x) && !applied(&v, &x2), "{tag}");
                assert_eq!(v.next_genesis(), Some(gen_a.entry_ref.entry_hash), "{tag}");
            }
        }
    }
}

/// `a` closed twice, the second time with a smaller hash, and opened the next
/// generation from that; the others sealed it. The first close holds without a
/// genesis too: were it asked for, one that comes late would lift a final close.
#[test]
fn a_late_genesis_lifts_no_close_above_its_own() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let point = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(mh, point, None));
    let hk = Some(k.entry_ref.entry_hash);
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    let hx = x.entry_ref.entry_hash;
    let point = pt(&w.log, &chains, 2, hk, &[]);
    let k2 = w.log.append(&w.a, 1, cpd(mh, point, hk));
    let x2 = grind(&mut w.log, &w.a, 1, &closed(mh, &k2), |e| {
        e.entry_ref.entry_hash < hx
    });
    let sb = w.log.append(&w.b, 1, Draft::seal(mh, &x2));
    let sc = w.log.append(&w.c, 1, Draft::seal(mh, &x2));
    let second = next_genesis_of(&g, &x2, &w.a, 0x7a11);
    let first = next_genesis_of(&g, &x, &w.a, 0x7a12);
    let mut v = ov(None, None);
    feed(&mut v, &w, &[&g, &k, &x, &k2, &x2, &sb, &sc]);
    for (genesis, opened) in [(&second, None), (&first, Some(&first))] {
        next(&mut v, &w, genesis);
        v.reached_server_head();
        assert!(applied(&v, &x) && !applied(&v, &x2));
        assert_eq!(close_of(&v), Some((hx, Finality::Preliminary)));
        assert_eq!(v.health(), SpaceHealth::Ok);
        let opened = opened.map(|s| s.entry_ref.entry_hash);
        assert_eq!(v.next_genesis(), opened);
    }
}

/// `b` sealed the close of `a` before its genesis was there, which no honest
/// device does, closed the generation above the seal with a smaller hash, and all
/// sealed that. The seal bars it from the start: were the genesis asked for, one
/// that comes late would lift a final close.
#[test]
fn a_late_genesis_lifts_no_close_above_a_seal() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let point = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(mh, point, None));
    let hk = Some(k.entry_ref.entry_hash);
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    let hx = x.entry_ref.entry_hash;
    let early = w.log.append(&w.b, 1, Draft::seal(mh, &x));
    let mut point = pt(&w.log, &chains, 2, hk, &[]);
    point.frontier[0] = k.entry_ref;
    let k2 = w.log.append(&w.b, 1, cpd(mh, point, hk));
    let x2 = grind(&mut w.log, &w.b, 1, &closed(mh, &k2), |e| {
        e.entry_ref.entry_hash < hx
    });
    let sa = w.log.append(&w.a, 1, Draft::seal(mh, &x2));
    let sc = w.log.append(&w.c, 1, Draft::seal(mh, &x2));
    let second = next_genesis_of(&g, &x2, &w.b, 0x7a11);
    let first = next_genesis_of(&g, &x, &w.a, 0x7a12);
    let mut v = ov(None, None);
    feed(&mut v, &w, &[&g, &k, &x, &early, &k2, &x2, &sa, &sc]);
    for (genesis, opened) in [(&second, None), (&first, Some(&first))] {
        next(&mut v, &w, genesis);
        v.reached_server_head();
        assert!(applied(&v, &x) && !applied(&v, &x2));
        assert_eq!(close_of(&v), Some((hx, Finality::Preliminary)));
        assert_eq!(v.health(), SpaceHealth::Ok);
        let opened = opened.map(|s| s.entry_ref.entry_hash);
        assert_eq!(v.next_genesis(), opened);
    }
}

/// The close of `a` is lifted as it may be: a manifest of `b` that admits a
/// device wins the level of the one its checkpoint names, or `c` takes `a` out
/// and lets it back. `a` closes again, and that close acts, whatever its hash
/// and with a genesis of each.
#[test]
fn an_author_closes_again_once_its_close_is_lifted() {
    for (back, smaller) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut w = ow();
        let d = Signer::new(7, [0xA1; 32], Uuid::from_u128(0x40), &["pim"]);
        w.certs.0.push(d.certificate.clone());
        let g = w.g.clone();
        let mut chains = vec![ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
        let m = w.log.append(&w.a, 1, nm(&g, |_| {}));
        let hm = m.entry_ref.entry_hash;
        let point = cpd(hm, pt(&w.log, &chains, 1, None, &[]), None);
        let k = w.log.append(&w.a, 1, point);
        let x = w.log.append(&w.a, 1, closed(hm, &k));
        let hx = x.entry_ref.entry_hash;
        let mut all = vec![g.clone(), m.clone(), k, x.clone()];
        let segment = if back {
            let out = revoking(&m, chains[0], m.entry_ref);
            let out = w.log.append(&w.c, 1, out);
            let lets = nm(&out, |s| s.members[0].devices.insert(0, slot(&w.a, 4)));
            all.extend([out, w.log.append(&w.c, 1, lets)]);
            chains.push(ch(&w.a, 4));
            4
        } else {
            let admits = nm(&g, |s| s.members[0].devices.push(slot(&d, 2)));
            all.push(grind(&mut w.log, &w.b, 1, &admits, |s| {
                s.entry_ref.entry_hash < hm
            }));
            chains.push(ch(&d, 2));
            1
        };
        let tip = all.last().unwrap().clone();
        let ht = tip.entry_ref.entry_hash;
        let mut point = pt(&w.log, &chains, 1, None, &[]);
        if back {
            point.frontier[0] = m.entry_ref;
        }
        let k2 = w.log.append(&w.a, segment, cpd(ht, point, None));
        let x2 = grind(&mut w.log, &w.a, segment, &closed(ht, &k2), |s| {
            (s.entry_ref.entry_hash < hx) == smaller
        });
        let hx2 = x2.entry_ref.entry_hash;
        all.extend([k2, x2.clone()]);
        // A genesis names every device in its first segment.
        let mut first = tip.clone();
        let Section::Manifest(section) = &mut first.entry.section else {
            unreachable!()
        };
        section.manifest_seq = 1;
        section.closed_chains.clear();
        for device in &mut section.members[0].devices {
            device.chain_segment = 1;
        }
        let geneses = [
            next_genesis_of(&g, &x, &w.a, 0x7a21),
            next_genesis_of(&first, &x2, &w.a, 0x7a22),
        ];
        let tag = format!("back {back}, smaller {smaller}");
        for rot in 0..2 * all.len() {
            let mut list: Vec<&Signed> = all.iter().collect();
            list.rotate_left(rot % all.len());
            let mut v = ov(None, None);
            next(&mut v, &w, &geneses[rot % 2]);
            feed(&mut v, &w, &list);
            v.reached_server_head();
            next(&mut v, &w, &geneses[1 - rot % 2]);
            v.reached_server_head();
            assert_eq!(close_of(&v), Some((hx2, Finality::Preliminary)), "{tag}");
            assert!(applied(&v, &x2) && !applied(&v, &x), "{tag}");
            assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
            assert_eq!(v.next_genesis(), Some(geneses[1].entry_ref.entry_hash));
        }
    }
}

/// Every close of a chain bars those above it, if it holds itself. Each is
/// tried once for that: else each one more would double the time.
#[test]
fn many_closes_of_one_chain_take_no_longer_than_their_number() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let mut all = vec![g.clone()];
    let mut v = ov(None, None);
    for n in 0..20 {
        let point = pt(&w.log, &chains, 1, None, &[]);
        let k = w.log.append(&w.a, 1, cpd(mh, point, None));
        // The last ones come first by their hashes.
        let x = grind(&mut w.log, &w.a, 1, &closed(mh, &k), |e| {
            e.entry_ref.entry_hash[0] / 12 == 19 - n
        });
        let genesis = next_genesis_of(&g, &x, &w.a, 0x7a40 + u128::from(n));
        next(&mut v, &w, &genesis);
        all.extend([k, x]);
    }
    let list: Vec<&Signed> = all.iter().collect();
    give_batch(&mut v, &w.certs, &parts(&list));
    v.reached_server_head();
    assert!(applied(&v, &all[2]));
}

/// `c` sealed the larger close (the only one it had read, its genesis
/// taken); the smaller close comes and wins; `c` and the loser's author
/// seal the winner. 2b: «Если закрытие снято, печать ничего не значит и
/// цепочка продолжается поверх неё; следующему закрытию устройство ставит
/// новую печать».
#[test]
fn a_device_that_sealed_the_loser_seals_the_winner() {
    let (mut w, [g, cpa, cpb, close_b, close_a]) = two_closes(true);
    let mh = g.entry_ref.entry_hash;
    let gen_a = next_genesis_of(&g, &close_a, &w.a, 0x7a10);
    let gen_b = next_genesis_of(&g, &close_b, &w.b, 0x7a11);
    let sc_b = w.log.append(&w.c, 1, Draft::seal(mh, &close_b));
    let sc_a = w.log.append(&w.c, 1, Draft::seal(mh, &close_a));
    let sb_a = w.log.append(&w.b, 1, Draft::seal(mh, &close_a));
    let all = [&g, &cpa, &cpb, &close_b, &close_a, &sc_b, &sc_a, &sb_a];
    for rev in [false, true] {
        let mut v = ov(None, None);
        let mut list = all.to_vec();
        if rev {
            list.reverse();
        }
        next(&mut v, &w, &gen_b);
        feed(&mut v, &w, &list);
        next(&mut v, &w, &gen_a);
        v.reached_server_head();
        assert!(sound(&v), "{:?}", v.health());
        assert!(applied(&v, &close_a) && !applied(&v, &close_b));
        assert!(
            applied(&v, &sc_a) && applied(&v, &sb_a),
            "rev={rev}: sc_b {:?} sc_a {:?} sb_a {:?}",
            v.outcome(&sc_b.entry_ref),
            v.outcome(&sc_a.entry_ref),
            v.outcome(&sb_a.entry_ref)
        );
        assert_eq!(
            close_of(&v),
            Some((close_a.entry_ref.entry_hash, Finality::Final))
        );
    }
}

/// A pinned final close and a hidden manifest that cuts
/// it. The integrity error is right; what the stopped view applies must not
/// depend on the order of the files (under any stop of
/// the own store, only what the pins cover).
#[test]
fn a_lifted_final_close_stops_the_same_in_any_order() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let c1 = w.log.append(&w.c, 1, opd(mh, 0x7b01, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[&c1]);
    let k = w.log.append(&w.a, 1, cpd(mh, s, None));
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    let mut v = ov(None, None);
    feed(&mut v, &w, &[&g, &c1, &k, &x]);
    v.reached_server_head();
    let mut pins = v.pins().unwrap();
    pins.generation_close = Some((x.entry_ref.entry_hash, Finality::Final));
    let mut d = super::own::revoking(&g, ch(&w.a, 1), k.entry_ref);
    d.checkpoint_ref = None;
    let ma = w.log.append(&w.b, 1, d);
    let all = [&g, &c1, &k, &x, &ma];
    let mut seen: Vec<Vec<Option<EntryOutcome>>> = Vec::new();
    for rot in 0..all.len() {
        let mut list = all.to_vec();
        list.rotate_left(rot);
        let mut v = ov(None, Some(pins.clone()));
        feed(&mut v, &w, &list);
        v.reached_server_head();
        assert_eq!(
            v.health(),
            SpaceHealth::IntegrityError(ErrorCode::CheckpointMismatch)
        );
        seen.push(all.iter().map(|e| v.outcome(&e.entry_ref)).collect());
    }
    for (rot, o) in seen.iter().enumerate() {
        assert_eq!(*o, seen[0], "rotation {rot}");
    }
}

/// In the own store the view of `g` takes a genesis of
/// `g + 1` that the own store of `g + 1` discards (two accounts): its seals
/// act, honest devices are asked to seal, and the close becomes final over a
/// generation nobody can open.
#[test]
fn the_own_store_takes_only_a_genesis_the_next_own_store_would_take() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(mh, s, None));
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    // The genesis of generation 2 with a second account.
    let other = Signer::new(9, [0xB2; 32], Uuid::from_u128(0x90), &["pim"]);
    w.certs.0.push(other.certificate.clone());
    let Section::Manifest(mut section) = g.entry.section.clone() else {
        unreachable!()
    };
    section.prev_manifest_hash = manifest::manifest_genesis(&SPACE, 2, &x.entry_ref.entry_hash);
    section
        .members
        .push(member([0xB2; 32], Role::Editor, &other));
    section.members.sort_by_key(|m| m.account_identity_hash);
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    d.op_id = Some(Uuid::from_u128(0x7c01));
    let gen2 = LogBuilder::new(SPACE, 2).append(&w.a, 1, d);
    let mut v = ov(Some(w.b.device_id()), None);
    feed(&mut v, &w, &[&g, &k, &x]);
    next(&mut v, &w, &gen2);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    // The own store of generation 2 discards this genesis.
    let state = crate::v2::log::state::compute_state(&[], None)
        .encode()
        .unwrap();
    let anchor = x.entry_ref.entry_hash;
    let base = GenerationBase::verify(
        &anchor,
        (&x.body, &x.signature),
        (&k.body, &k.signature),
        &state,
        &[&g.body],
        None,
        &w.certs,
    )
    .unwrap();
    let pins = Pins::succeeding(&v.pins().unwrap(), gen2.entry_ref.entry_hash).unwrap();
    let mut v2 = SpaceView::new(
        Profile::OwnStore,
        SPACE,
        2,
        anchor,
        Some(base),
        None,
        Some(pins),
    )
    .unwrap();
    gv(&mut v2, &w, &gen2);
    v2.reached_server_head();
    assert!(
        !applied(&v2, &gen2),
        "generation 2 takes the genesis after all"
    );
    // So the view of generation 1 must not take it either.
    assert_eq!(v.next_genesis(), None, "the genesis is taken");
    assert_eq!(v.seal_target(), None, "the device is asked to seal");
}

/// (2b «Доверие к составу `seq 1`», M1, source `0x04`; plan A, task 8):
/// the genesis of generation 2 names one account, and it is not the own
/// one: the close's author's device id and key under another account's
/// certificate. The own store pins only a genesis of its own account, so a
/// device must be neither asked to seal such a close nor given pins for it.
#[test]
fn the_own_store_takes_no_genesis_of_another_account() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(mh, s, None));
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    // The same device id and signing key as `a`, certified by account B2.
    let taken = Signer::new(1, [0xB2; 32], w.a.device_id(), &["pim"]);
    w.certs.0.push(taken.certificate.clone());
    let section = ManifestSection {
        manifest_seq: 1,
        prev_manifest_hash: manifest::manifest_genesis(&SPACE, 2, &x.entry_ref.entry_hash),
        key_epoch: 1,
        epoch_key_commitment: epoch_commitment(&SPACE, 1),
        module_id: "pim".into(),
        members: vec![member([0xB2; 32], Role::Owner, &taken)],
        closed_chains: vec![],
    };
    let mut d = Draft::control(
        entry::KIND_MANIFEST,
        section.prev_manifest_hash,
        Section::Manifest(section),
    );
    d.op_id = Some(Uuid::from_u128(0x7d01));
    let gen2 = LogBuilder::new(SPACE, 2).append(&taken, 1, d);
    let mut v = ov(Some(w.b.device_id()), None);
    feed(&mut v, &w, &[&g, &k, &x]);
    next(&mut v, &w, &gen2);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(
        v.next_genesis(),
        None,
        "a genesis of another account is taken"
    );
    assert_eq!(v.seal_target(), None, "the device is asked to seal");
}

/// (2b scenario list, plan task 9 step 4,
/// `own_store_reopened_generation_second_attempt_no_fork`): the view of the
/// second attempt of generation 2 with the files of the first attempt at
/// the same places. No fork; the first attempt's entries take no place.
#[test]
fn a_second_attempt_of_the_next_generation_is_no_fork() {
    let (w, [g, cpa, _cpb, close_b, close_a]) = two_closes(true);
    // The first attempt stood on `close_b`, the second stands on `close_a`.
    let gen_b = next_genesis_of(&g, &close_b, &w.b, 0x7e01);
    let gen_a = next_genesis_of(&g, &close_a, &w.a, 0x7e02);
    let (hb, ha) = (gen_b.entry_ref.entry_hash, gen_a.entry_ref.entry_hash);
    let mut first = LogBuilder::new(SPACE, 2);
    first.advance(&gen_b.entry_ref);
    let a_old = first.append(&w.a, 1, opd(hb, 0x7e03, vec![]));
    let c_old = first.append(&w.c, 1, opd(hb, 0x7e04, vec![]));
    let mut second = LogBuilder::new(SPACE, 2);
    second.advance(&gen_a.entry_ref);
    let b_new = second.append(&w.b, 1, opd(ha, 0x7e05, vec![]));
    // The entry of the first attempt, sent again with the same op id.
    let c_new = second.append(&w.c, 1, opd(ha, 0x7e04, vec![]));
    let anchor = close_a.entry_ref.entry_hash;
    let state = crate::v2::log::state::compute_state(&[], None)
        .encode()
        .unwrap();
    let pins = Pins {
        generation_close: Some((anchor, Finality::Preliminary)),
        ..super::own::created()
    };
    let pins = Pins::succeeding(&pins, ha).unwrap();
    let all = [&gen_a, &gen_b, &a_old, &c_old, &b_new, &c_new];
    for rot in 0..all.len() {
        let base = GenerationBase::verify(
            &anchor,
            (&close_a.body, &close_a.signature),
            (&cpa.body, &cpa.signature),
            &state,
            &[&g.body],
            None,
            &w.certs,
        )
        .unwrap();
        let mut v = SpaceView::new(
            Profile::OwnStore,
            SPACE,
            2,
            anchor,
            Some(base),
            None,
            Some(pins.clone()),
        )
        .unwrap();
        let mut list = all.to_vec();
        list.rotate_left(rot);
        feed(&mut v, &w, &list);
        v.reached_server_head();
        let got: Vec<_> = all.iter().map(|e| v.outcome(&e.entry_ref)).collect();
        assert_eq!(v.health(), SpaceHealth::Ok, "rotation {rot}: {got:?}");
        assert!(applied(&v, &gen_a) && applied(&v, &b_new) && applied(&v, &c_new));
        assert!(!applied(&v, &gen_b) && !applied(&v, &a_old) && !applied(&v, &c_old));
        assert_eq!(
            v.applied_op(&w.c.device_id(), &Uuid::from_u128(0x7e04)),
            Some(c_new.entry_ref)
        );
        assert_eq!(v.second_geneses().len(), 0, "rotation {rot}");
    }
}

/// The chains that must seal leave out a chain closed by a
/// candidate off the main branch, and that same closure cuts the chain's
/// late seal: the exemption and the cut read one set of closures (2b:
/// «не закрытой накопленными закрытиями»; the closures of every candidate
/// accumulate).
#[test]
fn a_closure_of_a_candidate_off_the_main_branch_exempts_and_cuts() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let c1 = w.log.append(&w.c, 1, opd(mh, 0x7f01, vec![]));
    let m2a = w.log.append(&w.a, 1, super::own::nm(&g, |_| {}));
    let ha = m2a.entry_ref.entry_hash;
    let m2b = grind(
        &mut w.log,
        &w.b,
        1,
        &super::own::revoking(&g, ch(&w.c, 1), c1.entry_ref),
        |e| e.entry_ref.entry_hash > ha,
    );
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[&c1]);
    let k = w.log.append(&w.a, 1, cpd(ha, s, None));
    let x = w.log.append(&w.a, 1, closed(ha, &k));
    let gen2 = next_genesis_of(&g, &x, &w.a, 0x7f02);
    let sb = w.log.append(&w.b, 1, Draft::seal(ha, &x));
    let sc = w.log.append(&w.c, 1, Draft::seal(ha, &x));
    let all = [&g, &c1, &m2a, &m2b, &k, &x, &sb, &sc];
    for rot in 0..all.len() {
        let mut list = all.to_vec();
        list.rotate_left(rot);
        let mut v = ov(None, None);
        feed(&mut v, &w, &list);
        next(&mut v, &w, &gen2);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok, "rotation {rot}");
        assert!(applied(&v, &x) && applied(&v, &m2b) && applied(&v, &sb));
        assert_eq!(
            v.outcome(&sc.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
        );
        assert_eq!(
            close_of(&v),
            Some((x.entry_ref.entry_hash, Finality::Final))
        );
    }
}

/// `b` sealed the close of `a`, and that is lifted: `c` closes the chain of `a`
/// at its checkpoint, or admits a device by a manifest that wins the level of
/// the one the checkpoint names; or `b` closes that chain itself, for its seal
/// cuts nothing without the genesis. The seal bars nothing then: `b` closes the
/// generation, and that close acts, whatever its hash.
#[test]
fn a_seal_of_a_lifted_close_does_not_bar_its_device() {
    for (way, smaller) in (0..6).map(|n| (["closed", "level", "itself"][n / 2], n % 2 == 0)) {
        let mut w = ow();
        let d = Signer::new(7, [0xA1; 32], Uuid::from_u128(0x40), &["pim"]);
        w.certs.0.push(d.certificate.clone());
        let g = w.g.clone();
        let mut chains = vec![ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
        let m = w.log.append(&w.a, 1, nm(&g, |_| {}));
        let hm = m.entry_ref.entry_hash;
        let point = cpd(hm, pt(&w.log, &chains, 1, None, &[]), None);
        let k = w.log.append(&w.a, 1, point);
        let x = w.log.append(&w.a, 1, closed(hm, &k));
        let hx = x.entry_ref.entry_hash;
        let seal = w.log.append(&w.b, 1, Draft::seal(hm, &x));
        let hk = k.entry_ref.entry_hash;
        let mut out = revoking(&m, chains[0], k.entry_ref);
        out.checkpoint_ref = Some(hk);
        // The checkpoint of `a` stands where only its chain ends.
        let (tip, over) = match way {
            "closed" => (w.log.append(&w.c, 1, out), Some(hk)),
            "itself" => (w.log.append(&w.b, 1, out), Some(hk)),
            _ => {
                let admits = nm(&g, |s| s.members[0].devices.push(slot(&d, 2)));
                chains.push(ch(&d, 2));
                let wins = |s: &Signed| s.entry_ref.entry_hash < hm;
                (grind(&mut w.log, &w.c, 1, &admits, wins), None)
            }
        };
        let ht = tip.entry_ref.entry_hash;
        let mut point = pt(&w.log, &chains, 1 + u64::from(over.is_some()), over, &[]);
        if over.is_some() {
            point.frontier[0] = k.entry_ref;
        }
        let k2 = w.log.append(&w.b, 1, cpd(ht, point, over));
        let x2 = grind(&mut w.log, &w.b, 1, &closed(ht, &k2), |s| {
            (s.entry_ref.entry_hash < hx) == smaller
        });
        let hx2 = x2.entry_ref.entry_hash;
        let genesis = next_genesis_of(&g, &x, &w.a, 0x7a31);
        let all = [&g, &m, &k, &x, &seal, &tip, &k2, &x2];
        // With the genesis the seal of `b` would cut its own manifest.
        let whens: &[&str] = match way {
            "itself" => &["never"],
            _ => &["never", "first", "last"],
        };
        for when in whens {
            let tag = format!("{way}, smaller {smaller}, the genesis {when}");
            let mut v = ov(Some(w.b.device_id()), None);
            if *when == "first" {
                next(&mut v, &w, &genesis);
            }
            feed(&mut v, &w, &all[..6]);
            v.reached_server_head();
            assert_eq!(v.check_draft_close(&x2.entry), Ok(()), "{tag}");
            for rot in 0..all.len() {
                let mut list = all;
                list.rotate_left(rot);
                let mut v = ov(None, None);
                if *when == "first" {
                    next(&mut v, &w, &genesis);
                }
                feed(&mut v, &w, &list);
                if *when == "last" {
                    next(&mut v, &w, &genesis);
                }
                v.reached_server_head();
                assert!(applied(&v, &x2) && !applied(&v, &x), "{tag}");
                assert_eq!(close_of(&v), Some((hx2, Finality::Preliminary)), "{tag}");
                assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
            }
        }
    }
}

/// The checkpoint of the close names a manifest off the main branch, and
/// that manifest admits `d`, a device the main branch does not have. The
/// manifest of the point is the named one brought to the main branch (2b
/// «База поколения»), so `d` is not asked to seal: the seals of the main
/// branch's chains make the close final.
#[test]
fn a_device_only_off_the_main_branch_does_not_seal() {
    let mut w = ow();
    let d = Signer::new(7, [0xA1; 32], Uuid::from_u128(0x40), &["pim"]);
    w.certs.0.push(d.certificate.clone());
    let g = w.g.clone();
    let slot = DeviceSlot {
        device_id: d.device_id(),
        chain_segment: 2,
        device_certificate_hash: d.certificate_hash,
    };
    let m2b = w.log.append(
        &w.b,
        1,
        super::own::nm(&g, |m| m.members[0].devices.push(slot)),
    );
    let hb = m2b.entry_ref.entry_hash;
    let m2a = grind(&mut w.log, &w.a, 1, &super::own::nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < hb
    });
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(hb, s, None));
    let x = w.log.append(&w.a, 1, closed(hb, &k));
    let gen2 = next_genesis_of(&g, &x, &w.a, 0x7f21);
    let sb = w.log.append(&w.b, 1, Draft::seal(hb, &x));
    let sc = w.log.append(&w.c, 1, Draft::seal(hb, &x));
    let all = [&g, &m2b, &m2a, &k, &x, &sb, &sc];
    for rot in 0..all.len() {
        let mut list = all.to_vec();
        list.rotate_left(rot);
        let mut v = ov(Some(d.device_id()), None);
        feed(&mut v, &w, &list);
        next(&mut v, &w, &gen2);
        v.reached_server_head();
        let got: Vec<_> = all.iter().map(|e| v.outcome(&e.entry_ref)).collect();
        assert_eq!(v.health(), SpaceHealth::Ok, "rotation {rot}: {got:?}");
        assert!(
            applied(&v, &x) && applied(&v, &sb) && applied(&v, &sc),
            "rotation {rot}: {got:?}"
        );
        assert_eq!(v.seal_target(), None, "rotation {rot}");
        assert_eq!(
            close_of(&v),
            Some((x.entry_ref.entry_hash, Finality::Final)),
            "rotation {rot}: {got:?}"
        );
    }
}
