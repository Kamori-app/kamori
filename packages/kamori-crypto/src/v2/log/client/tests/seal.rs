//! The chain seal and the finality of a generation close in the own store
//! (2b «Печать цепочки (`0x85`) и окончательность `generation-close`»).

use super::own::{
    Ow, applied, ch, closed, cpd, grind, gv, nm, ov, ow, pt, revoking, sound, two_closes,
};
use super::*;

/// Devices `a`, `b` and `c` of one account: `c` writes an operation, `a`
/// the last checkpoint over every chain, the close right after it and the
/// genesis of generation 2.
struct Sw {
    w: Ow,
    g: Signed,
    c1: Signed,
    k: Signed,
    x: Signed,
    gen2: Signed,
}

fn sw() -> Sw {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let c1 = w.log.append(&w.c, 1, opd(mh, 0x7901, vec![]));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[&c1]);
    let k = w.log.append(&w.a, 1, cpd(mh, s, None));
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    let gen2 = next_genesis_of(&g, &x, &w.a, 0x7902);
    Sw {
        w,
        g,
        c1,
        k,
        x,
        gen2,
    }
}

impl Sw {
    fn mh(&self) -> [u8; 32] {
        self.g.entry_ref.entry_hash
    }

    /// The seal of `x` by `who`.
    fn seal(&mut self, who: Who) -> Signed {
        let d = Draft::seal(self.mh(), &self.x);
        let w = &mut self.w;
        match who {
            Who::B => w.log.append(&w.b, 1, d),
            Who::C => w.log.append(&w.c, 1, d),
        }
    }

    /// A manifest by `b` after the genesis that takes out the device of
    /// `chain` and closes it at `at`; it names the last checkpoint.
    fn b_closes(&mut self, chain: ChainId, at: EntryRef) -> Signed {
        let mut d = revoking(&self.g, chain, at);
        d.checkpoint_ref = Some(self.k.entry_ref.entry_hash);
        self.w.log.append(&self.w.b, 1, d)
    }

    fn base(&self) -> Vec<&Signed> {
        vec![&self.g, &self.c1, &self.k, &self.x]
    }

    fn hx(&self) -> [u8; 32] {
        self.x.entry_ref.entry_hash
    }
}

#[derive(Clone, Copy)]
enum Who {
    B,
    C,
}

/// One step of a read: an entry, or the genesis of the next generation.
#[derive(Clone, Copy)]
enum In<'a> {
    E(&'a Signed),
    Next(&'a Signed),
}

fn feed(v: &mut SpaceView, w: &Ow, steps: &[In<'_>]) {
    for step in steps {
        match step {
            In::E(s) => gv(v, w, s),
            In::Next(s) => v
                .ingest_next_genesis(&s.body, &s.signature, &w.certs)
                .unwrap(),
        }
    }
}

fn entries<'a>(list: &[&'a Signed]) -> Vec<In<'a>> {
    list.iter().map(|s| In::E(s)).collect()
}

fn close_of(v: &SpaceView) -> Option<([u8; 32], Finality)> {
    v.pins().unwrap().generation_close
}

fn pinned_manifest(v: &SpaceView, s: &Signed) -> bool {
    v.pins()
        .unwrap()
        .manifests
        .iter()
        .any(|(_, h)| *h == s.entry_ref.entry_hash)
}

/// A few orders of `steps`: as given, reversed, and two rotations.
fn orders<'a>(steps: &[In<'a>]) -> Vec<Vec<In<'a>>> {
    let n = steps.len();
    let mut all = vec![steps.to_vec(), steps.iter().rev().copied().collect()];
    for k in [n / 3, (2 * n) / 3] {
        let mut o = steps.to_vec();
        o.rotate_left(k);
        all.push(o);
    }
    all
}

#[test]
fn a_close_is_preliminary_until_every_open_chain_is_sealed() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let sc = s.seal(Who::C);
    for (seals, finality) in [
        (vec![], Finality::Preliminary),
        (vec![&sb], Finality::Preliminary),
        (vec![&sc], Finality::Preliminary),
        // The close's author needs no seal: the close is its last entry.
        (vec![&sb, &sc], Finality::Final),
    ] {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &entries(&s.base()));
        feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
        feed(&mut v, &s.w, &entries(&seals));
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(seals.iter().all(|e| applied(&v, e)));
        assert_eq!(close_of(&v), Some((s.hx(), finality)), "{}", seals.len());
    }
}

#[test]
fn a_seal_before_the_genesis_is_inert_and_acts_once_it_comes() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let sc = s.seal(Who::C);
    // Without the genesis the seals make no close final.
    let mut v = ov(None, None);
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &sc]));
    v.reached_server_head();
    assert!(applied(&v, &sb) && applied(&v, &sc));
    assert_eq!(v.next_genesis(), None);
    assert_eq!(close_of(&v), Some((s.hx(), Finality::Preliminary)));
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    v.reached_server_head();
    assert_eq!(close_of(&v), Some((s.hx(), Finality::Final)));
    // Whatever comes first.
    let steps = [
        In::E(&s.g),
        In::E(&s.c1),
        In::E(&s.k),
        In::E(&s.x),
        In::E(&sb),
        In::E(&sc),
        In::Next(&s.gen2),
    ];
    for order in orders(&steps) {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(close_of(&v), Some((s.hx(), Finality::Final)));
    }
    // The device that has not sealed is asked to only once the genesis is
    // here.
    let mut v = ov(Some(s.w.c.device_id()), None);
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &sb]));
    v.reached_server_head();
    assert_eq!(v.seal_target(), None);
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    assert_eq!(v.seal_target(), Some(s.x.entry_ref));
}

#[test]
fn an_entry_past_an_acting_seal_is_cut() {
    let mut s = sw();
    let d = Signer::new(7, [0xA1; 32], Uuid::from_u128(0x40), &["pim"]);
    s.w.certs.0.push(d.certificate.clone());
    let hk = s.k.entry_ref.entry_hash;
    let sb = s.seal(Who::B);
    let mut dd = nm(&s.g, |m| {
        m.members[0].devices.push(manifest::DeviceSlot {
            device_id: d.device_id(),
            chain_segment: 2,
            device_certificate_hash: d.certificate_hash,
        })
    });
    dd.checkpoint_ref = Some(hk);
    let mb = s.w.log.append(&s.w.b, 1, dd);
    let mut od = opd(s.mh(), 0x7903, vec![]);
    od.checkpoint_ref = Some(hk);
    let ob = s.w.log.append(&s.w.b, 1, od);
    let mut all = entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &mb, &ob]);
    // Before the genesis the seal does not act: the manifest is a candidate
    // past the frontier, cut and pinned.
    let mut v = ov(None, None);
    feed(&mut v, &s.w, &all);
    v.reached_server_head();
    assert!(pinned_manifest(&v, &mb));
    all.push(In::Next(&s.gen2));
    for own in [None, Some(s.w.b.device_id())] {
        for order in orders(&all) {
            let mut v = ov(own, None);
            feed(&mut v, &s.w, &order);
            v.reached_server_head();
            assert!(sound(&v), "{:?}", v.health());
            assert!(applied(&v, &s.x) && applied(&v, &sb));
            assert!(!pinned_manifest(&v, &mb));
            let cut = match own {
                None => EntryOutcome::Rejected(ErrorCode::LogAfterCut),
                Some(_) => EntryOutcome::ReturnedToQueue,
            };
            assert_eq!(v.outcome(&mb.entry_ref), Some(cut));
            assert_eq!(v.outcome(&ob.entry_ref), Some(cut));
        }
    }
}

#[test]
fn a_device_that_will_not_seal_is_closed_above_anothers_seal() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let mc = s.b_closes(ch(&s.w.c, 1), s.c1.entry_ref);
    let mut all = entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &mc]);
    all.push(In::Next(&s.gen2));
    for order in orders(&all) {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(applied(&v, &mc) && pinned_manifest(&v, &mc));
        assert!(applied(&v, &s.x));
        assert_eq!(close_of(&v), Some((s.hx(), Finality::Final)));
    }
}

/// A cut is no refusal of the chain: a manifest the seal cuts takes nothing
/// from the closing manifest above it.
#[test]
fn a_manifest_cut_by_a_seal_does_not_hold_a_closing_one_above_it() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let mut other = nm(&s.g, |_| {});
    other.checkpoint_ref = Some(s.k.entry_ref.entry_hash);
    let other = s.w.log.append(&s.w.b, 1, other);
    let mc = s.b_closes(ch(&s.w.c, 1), s.c1.entry_ref);
    let mut all = entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &other, &mc]);
    all.push(In::Next(&s.gen2));
    for order in orders(&all) {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &order);
        v.reached_server_head();
        let cut = Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut));
        assert_eq!(v.outcome(&other.entry_ref), cut);
        assert!(applied(&v, &mc) && pinned_manifest(&v, &mc));
    }
}

#[test]
fn a_closing_manifest_closes_a_device_whose_seal_comes_later() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let mc = s.b_closes(ch(&s.w.c, 1), s.c1.entry_ref);
    let sc = s.seal(Who::C);
    let mut all = entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &mc, &sc]);
    all.push(In::Next(&s.gen2));
    for order in orders(&all) {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.alarm(), None);
        assert_eq!(
            v.outcome(&sc.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
        );
        assert_eq!(close_of(&v), Some((s.hx(), Finality::Final)));
    }
    // `c` pinned its own seal before it read the closing manifest: no alarm,
    // its close becomes final.
    let mut v = ov(Some(s.w.c.device_id()), None);
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &sc]));
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    v.reached_server_head();
    assert!(applied(&v, &sc));
    let pins = v.pins().unwrap();
    assert_eq!(pins.generation_close, Some((s.hx(), Finality::Preliminary)));
    for order in orders(&all) {
        let mut again = ov(Some(s.w.c.device_id()), Some(pins.clone()));
        feed(&mut again, &s.w, &order);
        again.reached_server_head();
        assert_eq!(again.alarm(), None);
        assert_eq!(again.health(), SpaceHealth::Ok);
        assert_eq!(close_of(&again), Some((s.hx(), Finality::Final)));
        assert_eq!(again.write_gate(), WriteGate::OwnSegmentClosed);
    }
}

#[test]
fn a_sealed_device_cannot_lift_the_close() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let ma = s.b_closes(ch(&s.w.a, 1), s.k.entry_ref);
    let mut all = entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &ma]);
    all.push(In::Next(&s.gen2));
    for order in orders(&all) {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(
            v.outcome(&ma.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
        );
        assert!(!pinned_manifest(&v, &ma));
        assert!(applied(&v, &s.x));
        assert_eq!(v.next_genesis(), Some(s.gen2.entry_ref.entry_hash));
    }
}

#[test]
fn the_close_author_gone_before_the_genesis_is_closed_by_anyone() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let sc = s.seal(Who::C);
    let ma = s.b_closes(ch(&s.w.a, 1), s.k.entry_ref);
    let mut od = opd(ma.entry_ref.entry_hash, 0x7904, vec![]);
    od.checkpoint_ref = Some(s.k.entry_ref.entry_hash);
    let ob = s.w.log.append(&s.w.b, 1, od);
    let all = entries(&[&s.g, &s.c1, &s.k, &s.x, &sb, &sc, &ma, &ob]);
    for order in orders(&all) {
        let mut v = ov(None, None);
        feed(&mut v, &s.w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(applied(&v, &ma) && pinned_manifest(&v, &ma));
        assert!(!applied(&v, &s.x));
        // Its chain goes on over the seal, which means nothing now.
        assert!(applied(&v, &sb) && applied(&v, &ob));
        assert_eq!(close_of(&v), None);
    }
}

/// The pins of a device that read `list` whole.
fn read_pins(w: &Ow, list: &[&Signed]) -> Pins {
    let mut v = ov(None, None);
    feed(&mut v, w, &entries(list));
    v.reached_server_head();
    assert!(sound(&v), "{:?}", v.health());
    v.pins().unwrap()
}

#[test]
fn a_lifted_preliminary_close_reopens_the_generation() {
    let mut s = sw();
    let pins = read_pins(&s.w, &s.base());
    assert_eq!(pins.generation_close, Some((s.hx(), Finality::Preliminary)));
    // `b` never saw the close and closes its author below it.
    let mut d = revoking(&s.g, ch(&s.w.a, 1), s.k.entry_ref);
    d.checkpoint_ref = None;
    let ma = s.w.log.append(&s.w.b, 1, d);
    let mut v = ov(None, Some(pins));
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &ma]));
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.alarm(), None);
    assert!(applied(&v, &ma) && !applied(&v, &s.x));
    assert!(v.take_changes().generation_reopened);
    assert_eq!(close_of(&v), None);
}

#[test]
fn a_smaller_close_replaces_a_pinned_preliminary_one() {
    let (w, [g, cpa, cpb, close_b, close_a]) = two_closes(true);
    let pins = read_pins(&w, &[&g, &cpa, &cpb, &close_b]);
    assert_eq!(
        pins.generation_close,
        Some((close_b.entry_ref.entry_hash, Finality::Preliminary))
    );
    let mut v = ov(None, Some(pins));
    feed(&mut v, &w, &entries(&[&g, &cpa, &cpb, &close_b, &close_a]));
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.alarm(), None);
    assert!(applied(&v, &close_a) && !applied(&v, &close_b));
    assert!(v.take_changes().generation_reopened);
    assert_eq!(
        close_of(&v),
        Some((close_a.entry_ref.entry_hash, Finality::Preliminary))
    );
}

#[test]
fn a_lifted_final_close_is_an_integrity_error() {
    let mut s = sw();
    let mut pins = read_pins(&s.w, &s.base());
    pins.generation_close = Some((s.hx(), Finality::Final));
    // A manifest written before a seal and kept hidden cuts the close.
    let mut d = revoking(&s.g, ch(&s.w.a, 1), s.k.entry_ref);
    d.checkpoint_ref = None;
    let ma = s.w.log.append(&s.w.b, 1, d);
    let mut v = ov(None, Some(pins));
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &ma]));
    v.reached_server_head();
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::CheckpointMismatch)
    );
    assert!(!v.take_changes().generation_reopened);
    assert_eq!(close_of(&v), Some((s.hx(), Finality::Final)));
}

#[test]
fn of_two_closes_only_one_becomes_final() {
    let (mut w, [g, cpa, cpb, close_b, close_a]) = two_closes(true);
    let mh = g.entry_ref.entry_hash;
    let gen_a = next_genesis_of(&g, &close_a, &w.a, 0x7910);
    let gen_b = next_genesis_of(&g, &close_b, &w.b, 0x7911);
    let mut seals_b = w.log.clone();
    // The author of the larger close seals the smaller one, and so does `c`.
    let sb = w.log.append(&w.b, 1, Draft::seal(mh, &close_a));
    let sc = w.log.append(&w.c, 1, Draft::seal(mh, &close_a));
    let mut steps = entries(&[&g, &cpa, &cpb, &close_b, &close_a, &sb, &sc]);
    steps.extend([In::Next(&gen_a), In::Next(&gen_b)]);
    for order in orders(&steps) {
        let mut v = ov(None, None);
        feed(&mut v, &w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(applied(&v, &close_a) && !applied(&v, &close_b));
        assert!(applied(&v, &sb) && applied(&v, &sc));
        assert_eq!(
            close_of(&v),
            Some((close_a.entry_ref.entry_hash, Finality::Final))
        );
    }
    // Seals of the larger close: it does not apply, nor become final; the
    // smaller one stays preliminary.
    let sa_b = seals_b.append(&w.a, 1, Draft::seal(mh, &close_b));
    let sc_b = seals_b.append(&w.c, 1, Draft::seal(mh, &close_b));
    let mut steps = entries(&[&g, &cpa, &cpb, &close_b, &close_a, &sa_b, &sc_b]);
    steps.extend([In::Next(&gen_a), In::Next(&gen_b)]);
    for order in orders(&steps) {
        let mut v = ov(None, None);
        feed(&mut v, &w, &order);
        v.reached_server_head();
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert!(applied(&v, &close_a) && !applied(&v, &close_b));
        assert_eq!(
            close_of(&v),
            Some((close_a.entry_ref.entry_hash, Finality::Preliminary))
        );
    }
}

#[test]
fn seal_target_names_the_acting_close_once() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let mut v = ov(Some(s.w.b.device_id()), None);
    feed(&mut v, &s.w, &entries(&s.base()));
    v.reached_server_head();
    assert_eq!(v.seal_target(), None);
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    assert_eq!(v.seal_target(), Some(s.x.entry_ref));
    feed(&mut v, &s.w, &[In::E(&sb)]);
    assert!(applied(&v, &sb));
    assert_eq!(v.seal_target(), None);
    // The close's author.
    let mut v = ov(Some(s.w.a.device_id()), None);
    feed(&mut v, &s.w, &entries(&s.base()));
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    assert_eq!(v.seal_target(), None);
    // A device a closing manifest closed.
    let mc = s.b_closes(ch(&s.w.c, 1), s.c1.entry_ref);
    let mut v = ov(Some(s.w.c.device_id()), None);
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &sb]));
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    assert_eq!(v.seal_target(), Some(s.x.entry_ref));
    feed(&mut v, &s.w, &[In::E(&mc)]);
    assert!(applied(&v, &mc));
    assert_eq!(v.seal_target(), None);
}

#[test]
fn a_seal_naming_no_close_is_refused() {
    let mut s = sw();
    let mh = s.mh();
    let hk = s.k.entry_ref.entry_hash;
    let mut early = s.w.log.clone();
    // It names the checkpoint.
    let mut d = Draft::control(
        entry::KIND_CHAIN_SEAL,
        mh,
        Section::ChainSeal(s.k.entry_ref),
    );
    d.checkpoint_ref = Some(hk);
    let on_point = s.w.log.append(&s.w.b, 1, d);
    // It names the close, but not the close's checkpoint.
    let mut d = Draft::seal(mh, &s.x);
    d.checkpoint_ref = None;
    let off = s.w.log.append(&s.w.c, 1, d);
    let mut v = ov(None, None);
    feed(
        &mut v,
        &s.w,
        &entries(&[&s.g, &s.c1, &s.k, &s.x, &on_point, &off]),
    );
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    for seal in [&on_point, &off] {
        assert_eq!(
            v.outcome(&seal.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::CheckpointMismatch))
        );
    }
    assert_eq!(close_of(&v), Some((s.hx(), Finality::Preliminary)));
    // The close has not come: the seal waits for it.
    let sb = early.append(&s.w.b, 1, Draft::seal(mh, &s.x));
    let mut v = ov(None, None);
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &sb]));
    assert_eq!(v.outcome(&sb.entry_ref), Some(EntryOutcome::Waiting));
    feed(&mut v, &s.w, &[In::E(&s.x)]);
    assert!(applied(&v, &sb));
}

#[test]
fn a_seal_is_written_under_pins_full() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    // A candidate the pins have no place for: the gate is `pins_full`.
    let m2 = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let chains = [ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(mh, s, None));
    let x = w.log.append(&w.a, 1, closed(mh, &k));
    let gen2 = next_genesis_of(&g, &x, &w.a, 0x7920);
    let mut v = ov(Some(w.c.device_id()), None);
    v.limit_candidates(1);
    feed(&mut v, &w, &entries(&[&g, &m2, &k, &x]));
    feed(&mut v, &w, &[In::Next(&gen2)]);
    v.reached_server_head();
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    assert_eq!(v.seal_target(), Some(x.entry_ref));
    let sc = w.log.append(&w.c, 1, Draft::seal(mh, &x));
    feed(&mut v, &w, &[In::E(&sc)]);
    v.reached_server_head();
    assert!(applied(&v, &sc));
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    assert_eq!(v.seal_target(), None);
}

/// Task 9 (ledger): «continue» does not drop a pinned final close.
#[test]
fn continue_keeps_a_pinned_final_close() {
    let mut w = ow();
    let g = w.g.clone();
    let ac = ch(&w.a, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let h3 = m3.entry_ref.entry_hash;
    let chains = [ac, ch(&w.b, 1), ch(&w.c, 1)];
    let s = pt(&w.log, &chains, 1, None, &[]);
    let k = w.log.append(&w.a, 1, cpd(h3, s, None));
    let x = w.log.append(&w.a, 1, closed(h3, &k));
    // `c`, hidden: closes `a` at its manifest of seq 2, a level below the
    // pinned manifest of seq 3.
    let m2t = w.log.append(&w.c, 1, revoking(&g, ac, m2.entry_ref));
    let mut pins = read_pins(&w, &[&g, &m2, &m3, &k, &x]);
    let hx = x.entry_ref.entry_hash;
    pins.generation_close = Some((hx, Finality::Final));
    let mut v = ov(None, Some(pins));
    feed(&mut v, &w, &entries(&[&m2t, &g, &m2, &m3, &k, &x]));
    v.reached_server_head();
    let alarm = v.alarm().expect("an alarm");
    assert!(alarm.can_continue, "{alarm:?}");
    v.continue_after_alarm().unwrap();
    assert_eq!(close_of(&v), Some((hx, Finality::Final)));
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::CheckpointMismatch)
    );
}

#[test]
fn a_draft_past_the_own_seal_is_checked_as_a_closing_manifest() {
    let mut s = sw();
    let sb = s.seal(Who::B);
    let hk = s.k.entry_ref.entry_hash;
    let mut v = ov(Some(s.w.b.device_id()), None);
    feed(&mut v, &s.w, &entries(&[&s.g, &s.c1, &s.k, &s.x, &sb]));
    feed(&mut v, &s.w, &[In::Next(&s.gen2)]);
    v.reached_server_head();
    let mut plain = nm(&s.g, |_| {});
    plain.checkpoint_ref = Some(hk);
    let plain = s.w.log.sign(&s.w.b, 1, plain);
    assert_eq!(
        v.check_draft_manifest(&plain.entry, &s.w.certs),
        Err(ErrorCode::LogAfterCut)
    );
    let mut closing = revoking(&s.g, ch(&s.w.c, 1), s.c1.entry_ref);
    closing.checkpoint_ref = Some(hk);
    let closing = s.w.log.sign(&s.w.b, 1, closing);
    assert_eq!(v.check_draft_manifest(&closing.entry, &s.w.certs), Ok(()));
}

/// A file of `c` has not come, so its checkpoint waits. `b` signed a larger one
/// of its level, that of the close's own checkpoint or the next, before it read
/// the close, and its seal stands behind that: the seal counts, and `b` is not
/// asked for another one.
#[test]
fn a_seal_behind_a_checkpoint_that_lost_counts() {
    for next_level in [false, true] {
        let mut s = sw();
        let (seq, over, read) = if next_level {
            (2, Some(s.k.entry_ref.entry_hash), &s.k)
        } else {
            (1, None, &s.g)
        };
        let chains = [ch(&s.w.a, 1), ch(&s.w.b, 1), ch(&s.w.c, 1)];
        let mut point = pt(&s.w.log, &chains, seq, over, &[&s.c1]);
        point.frontier[0] = read.entry_ref;
        let point = cpd(s.mh(), point, over);
        let mut of_c = s.w.log.clone();
        of_c.append(&s.w.c, 1, opd(s.mh(), 0x7904, vec![]));
        let waits = of_c.append(&s.w.c, 1, point.clone());
        let lost = grind(&mut s.w.log, &s.w.b, 1, &point, |p| {
            p.entry_ref.entry_hash > waits.entry_ref.entry_hash
        });
        let sb = s.seal(Who::B);
        let mut all = entries(&[&waits, &s.g, &s.c1, &s.k, &s.x, &lost, &sb]);
        all.push(In::Next(&s.gen2));
        for order in orders(&all) {
            let mut v = ov(Some(s.w.b.device_id()), None);
            feed(&mut v, &s.w, &order);
            v.reached_server_head();
            assert!(applied(&v, &s.x));
            let outcome = v.outcome(&sb.entry_ref);
            assert_eq!(outcome, Some(EntryOutcome::Applied));
            assert_eq!(v.seal_target(), None);
            assert_eq!(v.health(), SpaceHealth::Ok);
        }
    }
}
