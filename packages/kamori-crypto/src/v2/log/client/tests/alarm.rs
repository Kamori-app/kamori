//! The own store's recount against the pins (2b «Пересчёт против
//! закреплений»): the three conditions, rule C-2, «continue», the files to
//! return and the limit of candidates.

use super::own::{
    Ow, applied, ch, cpd, created, gen0, grind, gv, main_switch_under_a_dropped_closure, nm,
    outcomes, ov, ow, pt, revoking, sound, untrusted,
};
use super::*;
use crate::v2::log::bounds::{FRONTIER_MAX, PINS_ACKNOWLEDGED_MAX};

/// `a` revokes `b` at level 3; the revoked `b` answers a level below, closing
/// `a` far above anything that will ever come, and writes on.
pub(super) struct Reply {
    pub(super) w: Ow,
    pub(super) first: Vec<Signed>,
    pub(super) late: Vec<Signed>,
    m3: Signed,
    a4: Signed,
    b2: Signed,
}

pub(super) fn reply() -> Reply {
    let mut w = ow();
    let g = w.g.clone();
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let a3 = w
        .log
        .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7100, vec![]));
    let m3 = w.log.append(&w.a, 1, revoking(&m2, bc, gen0(&bc)));
    let a4 = w
        .log
        .append(&w.a, 1, opd(m3.entry_ref.entry_hash, 0x7101, vec![]));
    let far = EntryRef {
        chain: ac,
        position: 100,
        entry_hash: [0x77; 32],
    };
    // Of two manifests of a level the smaller hash leads: `m2` stays on the
    // main branch.
    let m2t = grind(&mut w.log, &w.b, 1, &revoking(&g, ac, far), |s| {
        s.entry_ref.entry_hash > m2.entry_ref.entry_hash
    });
    let b2 = w
        .log
        .append(&w.b, 1, opd(m2t.entry_ref.entry_hash, 0x7102, vec![]));
    let a5 = w
        .log
        .append(&w.a, 1, opd(m3.entry_ref.entry_hash, 0x7103, vec![]));
    Reply {
        first: vec![g, m2, a3, m3.clone(), a4.clone()],
        late: vec![m2t, b2.clone(), a5],
        w,
        m3,
        a4,
        b2,
    }
}

fn read(v: &mut SpaceView, w: &Ow, list: &[&Signed]) {
    for e in list {
        gv(v, w, e);
    }
    v.reached_server_head();
}

/// The pins of a device of `a` after a whole read of `list`.
fn pinned(w: &Ow, list: &[&Signed]) -> Pins {
    let mut v = ov(Some(w.a.device_id()), None);
    read(&mut v, w, list);
    assert_eq!(v.alarm(), None);
    v.pins().unwrap()
}

/// Overrides `a_closure_with_an_unknown_anchor_does_not_undo_a_revocation` (2a).
#[test]
fn a_reply_of_a_revoked_device_alarms_who_pinned_the_revocation_and_undoes_nothing() {
    let r = reply();
    let first: Vec<&Signed> = r.first.iter().collect();
    let late: Vec<&Signed> = r.late.iter().collect();
    let mut v = ov(Some(r.w.a.device_id()), None);
    read(&mut v, &r.w, &first);
    assert_eq!(v.alarm(), None);
    for e in &late {
        gv(&mut v, &r.w, e);
    }
    // The read is not over.
    assert_eq!(v.alarm(), None);
    v.reached_server_head();
    assert_eq!(
        v.health(),
        SpaceHealth::IntegrityError(ErrorCode::ManifestFork)
    );
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
    assert!(applied(&v, &r.m3) && applied(&v, &r.a4));
    v.continue_after_alarm().unwrap();
    assert!(sound(&v), "{:?}", v.health());
    assert_eq!(
        v.outcome(&r.b2.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert!(applied(&v, &r.m3) && applied(&v, &r.a4));
    // A device that did not pin the revocation: the same set in one read,
    // in both orders.
    for order in [
        first.iter().chain(&late).copied().collect::<Vec<_>>(),
        late.iter().chain(&first).copied().collect::<Vec<_>>(),
    ] {
        let mut fresh = ov(None, None);
        read(&mut fresh, &r.w, &order);
        assert_eq!(fresh.alarm(), None);
        assert_eq!(
            fresh.outcome(&r.b2.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
        );
    }
}

/// Overrides `an_honest_main_switch_leaves_every_candidate_and_no_alarm` (2a).
#[test]
fn a_main_switch_by_a_revoked_devices_manifest_alarms_only_who_pinned_the_revocation() {
    let (w, [g, m2, m3a, cpa, m4a, m3b]) = main_switch_under_a_dropped_closure();
    let all = [&g, &m2, &m3a, &cpa, &m4a, &m3b];
    let late = Alarm {
        conditions: ALARM_LATE_MANIFEST,
        can_continue: true,
    };
    // The device that pinned a's branch, in the same session.
    let mut v = ov(None, None);
    read(&mut v, &w, &all[..5]);
    assert_eq!(v.health(), SpaceHealth::Ok);
    let pins = v.pins().unwrap();
    read(&mut v, &w, &[&m3b]);
    assert_eq!(v.alarm(), Some(late));
    v.continue_after_alarm().unwrap();
    // The same device after a restart.
    let mut again = ov(None, Some(pins));
    read(&mut again, &w, &[&m3b, &g, &m2, &m3a, &cpa, &m4a]);
    assert_eq!(again.alarm(), Some(late));
    again.continue_after_alarm().unwrap();
    // A device without these pins.
    let mut other = ov(None, None);
    read(&mut other, &w, &[&g, &m2, &m3b, &m3a, &cpa, &m4a]);
    assert_eq!(other.alarm(), None);
    for (tag, v) in [("session", &v), ("restart", &again), ("other", &other)] {
        assert_eq!(v.health(), SpaceHealth::Ok, "{tag}");
        let pins = v.pins().unwrap();
        assert!(
            pins.manifests.contains(&(3, m3b.entry_ref.entry_hash)),
            "{tag}"
        );
        assert!(pins.acknowledged.is_empty(), "{tag}");
        for m in [&m2, &m3a, &m3b, &m4a] {
            assert!(applied(v, m), "{tag}: {:?}", v.outcome(&m.entry_ref));
        }
        assert_eq!(outcomes(v, &all), outcomes(&other, &all), "{tag}");
    }
}

#[test]
fn an_honest_main_switch_without_a_revocation_raises_no_alarm() {
    let mut w = ow();
    let g = w.g.clone();
    let m2a = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let ha = m2a.entry_ref.entry_hash;
    let m2b = grind(&mut w.log, &w.b, 1, &nm(&g, |_| {}), |s| {
        s.entry_ref.entry_hash < ha
    });
    // c writes under the smaller manifest: it applies once that one is the
    // main branch.
    let c1 = w
        .log
        .append(&w.c, 1, opd(m2b.entry_ref.entry_hash, 0x7301, vec![]));
    let mut v = ov(None, None);
    read(&mut v, &w, &[&g, &m2a]);
    read(&mut v, &w, &[&m2b, &c1]);
    assert_eq!(v.alarm(), None);
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(applied(&v, &c1));
    let manifests = v.pins().unwrap().manifests;
    assert!(manifests.contains(&(2, ha)) && manifests.contains(&(2, m2b.entry_ref.entry_hash)));
}

const ORDERS3: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

#[test]
fn the_alarm_is_the_same_in_every_order_of_one_read() {
    let r = reply();
    let first: Vec<&Signed> = r.first.iter().collect();
    let pins = pinned(&r.w, &first);
    let mut ends = Vec::new();
    for order in ORDERS3 {
        let late: Vec<&Signed> = order.iter().map(|&k| &r.late[k]).collect();
        // The same session, and a restart that reads the whole set.
        let mut v = ov(Some(r.w.a.device_id()), None);
        read(&mut v, &r.w, &first);
        read(&mut v, &r.w, &late);
        let mut again = ov(Some(r.w.a.device_id()), Some(pins.clone()));
        read(
            &mut again,
            &r.w,
            &late
                .iter()
                .chain(first.iter().rev())
                .copied()
                .collect::<Vec<_>>(),
        );
        for v in [&v, &again] {
            ends.push((v.alarm(), v.health(), v.pins()));
        }
    }
    assert!(ends[0].0.is_some());
    assert_eq!(ends[0].2, Some(pins));
    assert!(ends.iter().all(|e| *e == ends[0]));
}

/// Review Focus 2.
#[test]
fn an_interrupted_read_raises_no_alarm_and_moves_no_pins() {
    let r = reply();
    let first: Vec<&Signed> = r.first.iter().collect();
    let pins = pinned(&r.w, &first);
    let mut v = ov(Some(r.w.a.device_id()), Some(pins.clone()));
    // Half of the files: the late ones and the genesis.
    for e in r.late.iter().chain([&r.first[0]]) {
        gv(&mut v, &r.w, e);
    }
    assert_eq!(v.alarm(), None);
    assert_eq!(v.pins(), Some(pins));
}

/// `a` revokes `b` at level 3; `c` closes `a` a level below, under `a`'s
/// manifest of level 3.
#[test]
fn a_pinned_candidate_cut_by_a_lower_level_offers_continue() {
    let mut w = ow();
    let g = w.g.clone();
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, revoking(&m2, bc, gen0(&bc)));
    let m2t = w.log.append(&w.c, 1, revoking(&g, ac, m2.entry_ref));
    let pins = pinned(&w, &[&g, &m2, &m3]);
    // Another device of the account: `a`'s own entries past the cut would
    // go back to its queue.
    let mut v = ov(None, Some(pins));
    read(&mut v, &w, &[&m2t, &g, &m2, &m3]);
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_CANDIDATE_LOST | ALARM_CLOSURE_LOST,
            can_continue: true
        })
    );
    assert!(v.missing_pinned().is_empty());
    v.continue_after_alarm().unwrap();
    assert!(sound(&v), "{:?}", v.health());
    assert_eq!(
        v.outcome(&m3.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    let manifests = v.pins().unwrap().manifests;
    assert!(manifests.contains(&(2, m2t.entry_ref.entry_hash)));
    assert!(!manifests.contains(&(3, m3.entry_ref.entry_hash)));
}

#[test]
fn a_missing_pinned_manifest_withholds_continue_and_names_what_to_restore() {
    let mut w = ow();
    let g = w.g.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let a3 = w
        .log
        .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7401, vec![]));
    let pins = pinned(&w, &[&g, &m2, &a3]);
    let mut v = ov(None, Some(pins));
    read(&mut v, &w, &[&a3, &g]);
    let alarm = v.alarm().expect("an alarm");
    assert_ne!(alarm.conditions & ALARM_CANDIDATE_LOST, 0);
    assert!(!alarm.can_continue);
    assert_eq!(v.continue_after_alarm(), Err(ErrorCode::ManifestFork));
    assert_eq!(v.missing_pinned(), vec![a3.entry_ref]);
    // The device writes the file back; the next read is quiet.
    read(&mut v, &w, &[&m2]);
    assert_eq!(v.alarm(), None);
    assert!(v.missing_pinned().is_empty());
    assert!(sound(&v) && applied(&v, &a3));
}

#[test]
fn a_missing_entry_below_a_pinned_manifest_withholds_continue() {
    let mut w = ow();
    let g = w.g.clone();
    let b1 = w
        .log
        .append(&w.b, 1, opd(g.entry_ref.entry_hash, 0x7501, vec![]));
    let m2 = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let pins = pinned(&w, &[&g, &b1, &m2]);
    let mut v = ov(None, Some(pins));
    read(&mut v, &w, &[&m2, &g]);
    let alarm = v.alarm().expect("an alarm");
    assert_ne!(alarm.conditions & ALARM_CANDIDATE_LOST, 0);
    assert!(!alarm.can_continue);
    assert_eq!(v.continue_after_alarm(), Err(ErrorCode::ManifestFork));
    assert_eq!(v.missing_pinned(), vec![m2.entry_ref]);
    read(&mut v, &w, &[&b1]);
    assert_eq!(v.alarm(), None);
}

/// `a` revokes `b` at level 3; `b`, offline, signs three manifests in a row:
/// those of levels 2 and 3 stay candidates, the one of level 4 does not.
struct Offline {
    w: Ow,
    first: Vec<Signed>,
    late: Vec<Signed>,
}

fn offline() -> Offline {
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, revoking(&m2, bc, gen0(&bc)));
    let m2t = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let m3t = w.log.append(&w.b, 1, nm(&m2t, |_| {}));
    let m4t = w.log.append(&w.b, 1, nm(&m3t, |_| {}));
    Offline {
        first: vec![g, m2, m3],
        late: vec![m2t, m3t, m4t],
        w,
    }
}

impl Offline {
    fn all(&self) -> Vec<&Signed> {
        self.first.iter().chain(&self.late).collect()
    }
}

#[test]
fn continue_acknowledges_a_manifest_that_is_no_candidate_and_the_next_read_is_quiet() {
    let o = offline();
    let first: Vec<&Signed> = o.first.iter().collect();
    let late: Vec<&Signed> = o.late.iter().collect();
    let mut v = ov(Some(o.w.a.device_id()), None);
    read(&mut v, &o.w, &first);
    read(&mut v, &o.w, &late);
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
    v.continue_after_alarm().unwrap();
    assert_eq!(v.health(), SpaceHealth::Ok);
    let pins = v.pins().unwrap();
    assert_eq!(pins.acknowledged, vec![o.late[2].entry_ref.entry_hash]);
    assert!(
        pins.manifests
            .contains(&(3, o.late[1].entry_ref.entry_hash))
    );
    // The next read, by the same session and after a restart, is quiet.
    v.reached_server_head();
    let mut again = ov(Some(o.w.a.device_id()), Some(pins.clone()));
    read(&mut again, &o.w, &o.all());
    for v in [&v, &again] {
        assert_eq!(v.alarm(), None);
        assert_eq!(v.health(), SpaceHealth::Ok);
        assert_eq!(v.pins(), Some(pins.clone()));
    }
}

/// A device that pinned nothing of it sees the revocation and the manifests
/// past it in one read: no alarm, and its pins acknowledge the one that is
/// no candidate, so the next read is quiet too.
#[test]
fn a_device_that_saw_the_late_manifests_in_one_read_stays_quiet() {
    let o = offline();
    let mut v = ov(Some(o.w.c.device_id()), None);
    read(&mut v, &o.w, &o.all());
    assert_eq!(v.alarm(), None);
    let pins = v.pins().unwrap();
    assert_eq!(pins.acknowledged, vec![o.late[2].entry_ref.entry_hash]);
    let mut again = ov(Some(o.w.c.device_id()), Some(pins.clone()));
    read(&mut again, &o.w, &o.all());
    assert_eq!(again.alarm(), None);
    assert_eq!(again.pins(), Some(pins));
}

/// Review Focus 4.
#[test]
fn continue_is_idempotent_and_a_full_acknowledged_list_withholds_it() {
    let o = offline();
    let first: Vec<&Signed> = o.first.iter().collect();
    let mut v = ov(Some(o.w.a.device_id()), None);
    read(&mut v, &o.w, &first);
    let mut full = v.pins().unwrap();
    read(&mut v, &o.w, &o.late.iter().collect::<Vec<_>>());
    v.continue_after_alarm().unwrap();
    let pins = v.pins();
    assert_eq!(v.continue_after_alarm(), Ok(()));
    assert_eq!(v.pins(), pins);
    assert_eq!(v.alarm(), None);
    // 256 lifted alarms already: one more would not fit.
    full.acknowledged = (0..PINS_ACKNOWLEDGED_MAX as u16)
        .map(|k| {
            let mut h = [0xEE; 32];
            h[..2].copy_from_slice(&k.to_be_bytes());
            h
        })
        .collect();
    let mut again = ov(Some(o.w.a.device_id()), Some(full.clone()));
    read(&mut again, &o.w, &o.all());
    assert_eq!(
        again.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: false
        })
    );
    assert_eq!(again.continue_after_alarm(), Err(ErrorCode::ManifestFork));
    assert_eq!(again.pins(), Some(full));
}

#[test]
fn the_alarm_does_not_change_the_computed_state() {
    let (w, [g, m2, m3a, cpa, m4a, m3b]) = main_switch_under_a_dropped_closure();
    let all = [&g, &m2, &m3a, &cpa, &m4a, &m3b];
    let mut v = ov(None, None);
    read(&mut v, &w, &all[..5]);
    read(&mut v, &w, &all[5..]);
    assert!(v.alarm().is_some());
    let mut other = ov(None, None);
    read(&mut other, &w, &all);
    v.continue_after_alarm().unwrap();
    assert_eq!(outcomes(&v, &all), outcomes(&other, &all));
    assert_eq!(v.checkpoint_states(), other.checkpoint_states());
    assert_eq!(v.pins(), other.pins());
}

/// `a` revokes `b` at `b1` while `b` takes itself out at the same place.
#[test]
fn a_self_closing_manifest_is_no_late_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let b1 = w
        .log
        .append(&w.b, 1, opd(g.entry_ref.entry_hash, 0x7601, vec![]));
    let m2a = w.log.append(&w.a, 1, revoking(&g, bc, b1.entry_ref));
    let m2b = w.log.append(&w.b, 1, revoking(&g, bc, b1.entry_ref));
    let mut v = ov(None, None);
    read(&mut v, &w, &[&g, &b1, &m2a]);
    read(&mut v, &w, &[&m2b]);
    assert!(applied(&v, &m2b), "{:?}", v.outcome(&m2b.entry_ref));
    assert_eq!(v.alarm(), None);
    assert_eq!(v.health(), SpaceHealth::Ok);
}

/// Review Focus 1: the third candidate is pinned and the gate stays open;
/// the fourth is applied, not pinned, and the gate is `PinsFull`.
#[test]
fn candidate_limit_boundary() {
    let mut w = ow();
    let g = w.g.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let m4 = w.log.append(&w.a, 1, nm(&m3, |_| {}));
    let a5 = w
        .log
        .append(&w.a, 1, opd(m4.entry_ref.entry_hash, 0x7701, vec![]));
    let mut v = ov(None, None);
    v.limit_candidates(3);
    read(&mut v, &w, &[&g, &m2, &m3]);
    assert_eq!(v.pins().unwrap().manifests.len(), 3);
    assert_eq!(v.write_gate(), WriteGate::Open);
    read(&mut v, &w, &[&m4, &a5]);
    assert!(applied(&v, &m3) && applied(&v, &m4) && applied(&v, &a5));
    let pins = v.pins().unwrap();
    assert_eq!(pins.manifests.len(), 3);
    assert!(!pins.manifests.contains(&(4, m4.entry_ref.entry_hash)));
    assert!(pins.chain_heads.contains(&a5.entry_ref));
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
}

/// The pinned manifests keep their places and take them from the new
/// candidates: the pins never hold more than the limit, so `encode` never
/// refuses them; the candidate that does not fit is applied all the same.
#[test]
fn pinned_candidates_count_toward_the_limit() {
    let mut w = ow();
    let g = w.g.clone();
    let by_b = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let mut before = ov(None, None);
    read(&mut before, &w, &[&g, &by_b]);
    let mut v = ov(None, before.pins());
    v.limit_candidates(3);
    // The pinned one is not back yet, and its place is taken all the same.
    for e in [&g, &m2, &m3] {
        gv(&mut v, &w, e);
    }
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    read(&mut v, &w, &[&by_b]);
    assert!([&by_b, &m2, &m3].iter().all(|m| applied(&v, m)));
    let pins = v.pins().unwrap();
    assert_eq!(pins.manifests.len(), 3);
    assert!(pins.manifests.contains(&(2, by_b.entry_ref.entry_hash)));
    assert!(pins.manifests.contains(&(2, m2.entry_ref.entry_hash)));
    assert!(!pins.manifests.contains(&(3, m3.entry_ref.entry_hash)));
    assert!(pins.encode().is_ok());
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
}

/// Pins past a limit `encode` holds do not move: the earlier ones stay.
#[test]
fn pins_past_the_limit_of_heads_do_not_move() {
    let earlier = created();
    let head = |k: u128| EntryRef {
        chain: ChainId {
            device_id: Uuid::from_u128(k + 1),
            chain_segment: 1,
        },
        position: 1,
        entry_hash: [0x55; 32],
    };
    let mut next = earlier.clone();
    next.chain_heads = (0..FRONTIER_MAX as u128).map(head).collect();
    assert_eq!(within_limits(next.clone(), &earlier), next);
    next.chain_heads.push(head(FRONTIER_MAX as u128));
    assert_eq!(within_limits(next, &earlier), earlier);
}

/// A pinned candidate whose fork closure lost a file of its proof: what is
/// missing withholds «continue», and the device names the file to return.
#[test]
fn a_pinned_fork_closure_whose_proof_file_is_gone_withholds_continue() {
    let mut w = ow();
    let g = w.g.clone();
    let mh = g.entry_ref.entry_hash;
    let cid = w.c.device_id();
    let c1 = ch(&w.c, 1);
    let x = w.log.sign(&w.c, 1, opd(mh, 0x7801, vec![]));
    let y = w.log.sign(&w.c, 1, opd(mh, 0x7802, vec![]));
    let start = entry::chain_genesis(&SPACE, 1, &c1);
    let m2 = w.log.append(
        &w.a,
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
    let pins = pinned(&w, &[&g, &x, &y, &m2]);
    assert!(pins.manifests.contains(&(2, m2.entry_ref.entry_hash)));
    for (gone, kept) in [(&y, &x), (&x, &y)] {
        let mut v = ov(None, Some(pins.clone()));
        read(&mut v, &w, &[&m2, kept, &g]);
        let alarm = v.alarm().expect("an alarm");
        assert_ne!(alarm.conditions & ALARM_CANDIDATE_LOST, 0);
        assert!(!alarm.can_continue);
        assert_eq!(v.continue_after_alarm(), Err(ErrorCode::ManifestFork));
        assert_eq!(v.missing_pinned(), vec![gone.entry_ref]);
        read(&mut v, &w, &[gone]);
        assert_eq!(v.alarm(), None);
        assert!(v.missing_pinned().is_empty());
        assert!(applied(&v, &m2));
    }
}

/// The pinned head of `c` is gone from the store while `b`'s late
/// manifests come: «continue» waits for the file, then keeps it pinned.
#[test]
fn continue_is_withheld_while_a_pinned_head_is_missing() {
    let o = offline();
    let mut w = o.w;
    let m3 = o.first[2].clone();
    let c1 = w
        .log
        .append(&w.c, 1, opd(m3.entry_ref.entry_hash, 0x7901, vec![]));
    let first: Vec<&Signed> = o.first.iter().chain([&c1]).collect();
    let pins = pinned(&w, &first);
    assert!(pins.chain_heads.contains(&c1.entry_ref));
    let mut v = ov(Some(w.a.device_id()), Some(pins.clone()));
    read(
        &mut v,
        &w,
        &o.first.iter().chain(&o.late).collect::<Vec<_>>(),
    );
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: false
        })
    );
    assert_eq!(v.continue_after_alarm(), Err(ErrorCode::ManifestFork));
    assert_eq!(v.pins(), Some(pins));
    assert_eq!(v.missing_pinned(), vec![c1.entry_ref]);
    read(&mut v, &w, &[&c1]);
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
    v.continue_after_alarm().unwrap();
    assert!(v.pins().unwrap().chain_heads.contains(&c1.entry_ref));
    assert!(applied(&v, &c1), "{:?}", v.outcome(&c1.entry_ref));
}

/// The manifests a whole read would acknowledge do not fit: the alarm
/// rises in that read, and the pins stay.
#[test]
fn a_read_whose_late_manifests_do_not_fit_alarms_at_once() {
    let o = offline();
    let mut pins = created();
    pins.acknowledged = (0..PINS_ACKNOWLEDGED_MAX as u16)
        .map(|k| {
            let mut h = [0xEE; 32];
            h[..2].copy_from_slice(&k.to_be_bytes());
            h
        })
        .collect();
    let mut v = ov(Some(o.w.c.device_id()), Some(pins.clone()));
    read(&mut v, &o.w, &o.all());
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: false
        })
    );
    assert_eq!(v.pins(), Some(pins));
}

/// Pins past the limit of heads do not move, and the view says so.
#[test]
fn pins_that_do_not_fit_are_reported() {
    let mut w = ow();
    let g = w.g.clone();
    let a1 = w
        .log
        .append(&w.a, 1, opd(g.entry_ref.entry_hash, 0x7a01, vec![]));
    let b1 = w
        .log
        .append(&w.b, 1, opd(g.entry_ref.entry_hash, 0x7a02, vec![]));
    let mut v = ov(None, None);
    read(&mut v, &w, &[&g, &a1]);
    assert!(!v.pins_frozen());
    let pins = v.pins().unwrap();
    assert_eq!(pins.chain_heads.len(), 1);
    v.limit_heads(1);
    read(&mut v, &w, &[&b1]);
    assert!(v.pins_frozen());
    assert_eq!(v.pins(), Some(pins));
}

/// `b`'s answer at `b1 + 1` to `a`'s revocation at `b1`: it closes itself
/// there but also takes `a` out, closing `a` far above; it follows `prev`,
/// with a hash above `above`.
fn impure_self_closure(w: &mut Ow, prev: &Signed, b1: &Signed, above: [u8; 32]) -> Signed {
    let (ac, bc) = (ch(&w.a, 1), ch(&w.b, 1));
    let (aid, bid) = (w.a.device_id(), w.b.device_id());
    let draft = nm(prev, |m| {
        m.members[0]
            .devices
            .retain(|d| d.device_id != aid && d.device_id != bid);
        m.closed_chains = vec![
            Closed {
                chain: ac,
                position: 100,
                entry_hash: [0x77; 32],
                fork: None,
            },
            Closed {
                chain: bc,
                position: b1.entry_ref.position,
                entry_hash: b1.entry_ref.entry_hash,
                fork: None,
            },
        ];
        m.closed_chains
            .sort_by_key(|c| (c.chain.device_id, c.chain.chain_segment));
    });
    grind(&mut w.log, &w.b, 1, &draft, |e| {
        e.entry_ref.entry_hash > above
    })
}

/// `a` revokes `b` at `b1` (level 2) and writes `a3`; the device pinned it.
/// Gives `[g, b1, m2, a3]` and their pins.
fn revoked_at_b1(w: &mut Ow) -> (Vec<Signed>, Pins) {
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let b1 = w
        .log
        .append(&w.b, 1, opd(g.entry_ref.entry_hash, 0x7b01, vec![]));
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, b1.entry_ref));
    let a3 = w
        .log
        .append(&w.a, 1, opd(m2.entry_ref.entry_hash, 0x7b02, vec![]));
    let pins = pinned(w, &[&g, &b1, &m2, &a3]);
    (vec![g, b1, m2, a3], pins)
}

/// `b`'s impure answer of the revocation's level: no pure self-closure, so
/// it is a late manifest for the device that pinned the revocation; a
/// manifest of the same level is still a candidate (2a «Развилка составов»).
#[test]
fn a_self_closing_manifest_that_changes_more_is_a_late_manifest() {
    let mut w = ow();
    let (first, pins) = revoked_at_b1(&mut w);
    let g = first[0].clone();
    // `a`'s branch stays the main one: its device's entries apply.
    let m2b = impure_self_closure(&mut w, &g, &first[1], first[2].entry_ref.entry_hash);
    let mut v = ov(Some(w.a.device_id()), Some(pins));
    read(&mut v, &w, &first.iter().chain([&m2b]).collect::<Vec<_>>());
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
    v.continue_after_alarm().unwrap();
    assert!(sound(&v), "{:?}", v.health());
    assert!(applied(&v, &m2b), "{:?}", v.outcome(&m2b.entry_ref));
    assert!(
        applied(&v, &first[3]),
        "{:?}",
        v.outcome(&first[3].entry_ref)
    );
}

/// The same answer a level above the revocation, after `c`'s harmless
/// manifest: the revocation is a closure of a lower level, and only a pure
/// self-closure escapes it.
#[test]
fn a_self_closing_manifest_that_changes_more_above_its_revocation_is_cut() {
    let mut w = ow();
    let (first, pins) = revoked_at_b1(&mut w);
    let g = first[0].clone();
    let m2c = w.log.append(&w.c, 1, nm(&g, |_| {}));
    let m3b = impure_self_closure(&mut w, &m2c, &first[1], [0; 32]);
    let mut v = ov(Some(w.a.device_id()), Some(pins));
    read(
        &mut v,
        &w,
        &first.iter().chain([&m2c, &m3b]).collect::<Vec<_>>(),
    );
    assert_eq!(
        v.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
    v.continue_after_alarm().unwrap();
    assert!(sound(&v), "{:?}", v.health());
    assert_eq!(
        v.outcome(&m3b.entry_ref),
        Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut))
    );
    assert!(
        applied(&v, &first[3]),
        "{:?}",
        v.outcome(&first[3].entry_ref)
    );
}

/// `c` closes its own segment and opens its device again in segment 2: no
/// pure self-closure, but its own act, pinned as a candidate; reading the
/// store again raises no alarm.
#[test]
fn an_honest_self_closure_that_reopens_is_no_late_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let cid = w.c.device_id();
    let c1 = w
        .log
        .append(&w.c, 1, opd(g.entry_ref.entry_hash, 0x7c01, vec![]));
    let m2 = w.log.append(
        &w.c,
        1,
        nm(&g, |m| {
            for d in &mut m.members[0].devices {
                if d.device_id == cid {
                    d.chain_segment = 2;
                }
            }
            m.closed_chains = vec![Closed {
                chain: c1.entry_ref.chain,
                position: c1.entry_ref.position,
                entry_hash: c1.entry_ref.entry_hash,
                fork: None,
            }];
        }),
    );
    let all = [&g, &c1, &m2];
    let pins = pinned(&w, &all);
    assert!(pins.manifests.contains(&(2, m2.entry_ref.entry_hash)));
    let mut v = ov(Some(cid), Some(pins.clone()));
    read(&mut v, &w, &all);
    read(&mut v, &w, &all);
    assert_eq!(v.alarm(), None);
    assert!(applied(&v, &m2), "{:?}", v.outcome(&m2.entry_ref));
    assert_eq!(v.pins(), Some(pins));
}

// 2b «Запоздавший отзыв»: who may write.

#[test]
fn a_device_that_sees_its_own_revocation_stops_writing() {
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    // `b`'s edit, not sent before it read the revocation.
    let b1 = w
        .log
        .append(&w.b, 1, opd(g.entry_ref.entry_hash, 0x7d01, vec![]));
    let mut vb = ov(Some(w.b.device_id()), None);
    read(&mut vb, &w, &[&g]);
    assert_eq!(vb.write_gate(), WriteGate::Open);
    read(&mut vb, &w, &[&m2, &b1]);
    assert_eq!(vb.write_gate(), WriteGate::OwnSegmentClosed);
    assert_eq!(
        vb.outcome(&b1.entry_ref),
        Some(EntryOutcome::ReturnedToQueue)
    );
    let mut va = ov(Some(w.a.device_id()), None);
    read(&mut va, &w, &[&g, &m2, &b1]);
    assert_eq!(va.write_gate(), WriteGate::Open);
}

#[test]
fn write_gate_follows_trust_and_alarm() {
    assert_eq!(
        untrusted(Profile::OwnStore).write_gate(),
        WriteGate::GenesisUntrusted
    );
    let o = offline();
    let mut v = ov(Some(o.w.a.device_id()), None);
    read(&mut v, &o.w, &o.first.iter().collect::<Vec<_>>());
    assert_eq!(v.write_gate(), WriteGate::Open);
    read(&mut v, &o.w, &o.late.iter().collect::<Vec<_>>());
    assert!(v.alarm().is_some());
    assert_eq!(v.write_gate(), WriteGate::Alarm);
    v.continue_after_alarm().unwrap();
    assert_eq!(v.write_gate(), WriteGate::Open);
}

/// 2b «Запоздавший отзыв», rule 3: `b`, offline, signed manifests past its
/// revocation; `a` pinned the revocation first, `c` reads it all at once.
#[test]
fn a_late_revocation_alarms_the_revoker_and_not_a_third_device() {
    let o = offline();
    let all = o.all();
    let mut va = ov(Some(o.w.a.device_id()), None);
    read(&mut va, &o.w, &o.first.iter().collect::<Vec<_>>());
    read(&mut va, &o.w, &o.late.iter().collect::<Vec<_>>());
    assert_eq!(
        va.alarm(),
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
    va.continue_after_alarm().unwrap();
    assert_eq!(va.health(), SpaceHealth::Ok);
    assert_eq!(
        va.pins().unwrap().acknowledged,
        vec![o.late[2].entry_ref.entry_hash]
    );
    let mut vc = ov(Some(o.w.c.device_id()), None);
    read(&mut vc, &o.w, &all);
    assert_eq!(vc.alarm(), None);
    assert_eq!(outcomes(&va, &all), outcomes(&vc, &all));
    assert_eq!(va.write_gate(), WriteGate::Open);
    assert_eq!(vc.write_gate(), WriteGate::Open);
}

/// `a` revokes `b` (level 2), then signs a manifest of level 3; the pins
/// hold two candidates here.
fn past_the_limit() -> (Ow, Vec<Signed>) {
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, revoking(&m2, bc, gen0(&bc)));
    (w, vec![g, m2, m3])
}

/// The revocation past the limit is applied, not pinned: the gate is
/// `PinsFull` while it stays out of the pins.
#[test]
fn a_revocation_past_the_candidate_limit_closes_the_write_gate() {
    let (w, e) = past_the_limit();
    let mut v = ov(Some(w.c.device_id()), None);
    v.limit_candidates(2);
    read(&mut v, &w, &e.iter().collect::<Vec<_>>());
    assert!(applied(&v, &e[2]), "{:?}", v.outcome(&e[2].entry_ref));
    let manifests = v.pins().unwrap().manifests;
    assert_eq!(manifests.len(), 2);
    assert!(!manifests.contains(&(3, e[2].entry_ref.entry_hash)));
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
}

#[test]
fn pins_that_do_not_fit_close_the_write_gate() {
    let mut w = ow();
    let g = w.g.clone();
    let a1 = w
        .log
        .append(&w.a, 1, opd(g.entry_ref.entry_hash, 0x7d11, vec![]));
    let b1 = w
        .log
        .append(&w.b, 1, opd(g.entry_ref.entry_hash, 0x7d12, vec![]));
    let mut v = ov(None, None);
    read(&mut v, &w, &[&g, &a1]);
    assert_eq!(v.write_gate(), WriteGate::Open);
    v.limit_heads(1);
    read(&mut v, &w, &[&b1]);
    assert!(v.pins_frozen());
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    // A stop until an update does not open it.
    let unknown = Draft::control(
        0x83,
        g.entry_ref.entry_hash,
        Section::UnknownControl(vec![]),
    );
    let unknown = w.log.append(&w.c, 1, unknown);
    read(&mut v, &w, &[&unknown]);
    assert_eq!(v.health(), SpaceHealth::StoppedUntilUpdate);
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
}

/// Two gates at once: the alarm before the own segment's closure before the
/// full pins.
#[test]
fn the_write_gates_go_in_their_order() {
    // The alarm and the own segment's closure: `b` pinned its revocation,
    // then its own late answer comes.
    let r = reply();
    let mut vb = ov(Some(r.w.b.device_id()), None);
    read(&mut vb, &r.w, &r.first.iter().collect::<Vec<_>>());
    assert_eq!(vb.write_gate(), WriteGate::OwnSegmentClosed);
    read(&mut vb, &r.w, &r.late.iter().collect::<Vec<_>>());
    assert!(vb.alarm().is_some());
    assert_eq!(vb.write_gate(), WriteGate::Alarm);
    vb.continue_after_alarm().unwrap();
    assert_eq!(vb.write_gate(), WriteGate::OwnSegmentClosed);
    // The own segment's closure and the full pins.
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.a, 1, revoking(&g, bc, gen0(&bc)));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let mut vb = ov(Some(w.b.device_id()), None);
    vb.limit_candidates(2);
    read(&mut vb, &w, &[&g, &m2, &m3]);
    assert!(applied(&vb, &m3), "{:?}", vb.outcome(&m3.entry_ref));
    assert_eq!(vb.pins().unwrap().manifests.len(), 2);
    assert_eq!(vb.write_gate(), WriteGate::OwnSegmentClosed);
    // The alarm and the full pins.
    let o = offline();
    let pins = pinned(&o.w, &o.first.iter().collect::<Vec<_>>());
    let mut v = ov(Some(o.w.a.device_id()), Some(pins));
    v.limit_candidates(4);
    read(&mut v, &o.w, &o.all());
    assert!(v.alarm().is_some());
    assert_eq!(v.write_gate(), WriteGate::Alarm);
    v.continue_after_alarm().unwrap();
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
}

/// At the limit of candidates the device writes nothing but the final
/// checkpoint and the generation close, and that close applies: its
/// checkpoint names the main branch's tip, the manifest past the limit, which
/// is applied and not pinned.
#[test]
fn a_generation_close_at_the_candidate_limit_is_applied() {
    let mut w = ow();
    let g = w.g.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.b, 1, nm(&m2, |_| {}));
    let mut v = ov(Some(w.c.device_id()), None);
    v.limit_candidates(2);
    read(&mut v, &w, &[&g, &m2, &m3]);
    assert!(applied(&v, &m3), "{:?}", v.outcome(&m3.entry_ref));
    assert_eq!(v.write_gate(), WriteGate::PinsFull);
    let mh = m3.entry_ref.entry_hash;
    let section = pt(
        &w.log,
        &[ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)],
        1,
        None,
        &[],
    );
    let point = w.log.append(&w.a, 1, cpd(mh, section, None));
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, mh, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.a, 1, d);
    read(&mut v, &w, &[&point, &close]);
    assert_eq!(v.health(), SpaceHealth::Ok);
    assert!(applied(&v, &point) && applied(&v, &close));
    assert!(applied(&v, &m3));
    let pins = v.pins().unwrap();
    assert!(!pins.manifests.contains(&(3, mh)));
    assert_eq!(
        pins.generation_close,
        Some((close.entry_ref.entry_hash, Finality::Preliminary))
    );
}

// 2b «Закрепления», the limit of candidates (решение владельца 2026-12-21):
// it bounds the pins, never the verdicts.

/// `a` signs `m2`; on it `b` signs `m3b`, with `close_c` closing `c` at its
/// start, and `a` signs `m3a` with the smaller hash: the main branch is
/// `a`'s. With a limit of 3 the pins hold one of the two manifests of level 3.
fn level_three(close_c: bool) -> (Ow, [Signed; 4]) {
    let mut w = ow();
    let g = w.g.clone();
    let cc = ch(&w.c, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let d = if close_c {
        revoking(&m2, cc, gen0(&cc))
    } else {
        nm(&m2, |_| {})
    };
    let m3b = w.log.append(&w.b, 1, d);
    let above = m3b.entry_ref.entry_hash;
    let m3a = grind(&mut w.log, &w.a, 1, &nm(&m2, |_| {}), |e| {
        e.entry_ref.entry_hash < above
    });
    (w, [g, m2, m3a, m3b])
}

/// Views of the device `own` at the limit of 3 that read `all` whole, one
/// for each `early` read that gave it its pins.
fn views_at_three(w: &Ow, own: Uuid, earlies: &[Vec<&Signed>], all: &[&Signed]) -> Vec<SpaceView> {
    earlies
        .iter()
        .map(|early| {
            let mut first = ov(Some(own), None);
            first.limit_candidates(3);
            read(&mut first, w, early);
            let pins = first.pins().unwrap();
            let mut v = ov(Some(own), Some(pins));
            v.limit_candidates(3);
            read(&mut v, w, all);
            v
        })
        .collect()
}

/// The three views of `level_three`: pinned `m3a`, pinned `m3b`, only `m2`
/// pinned.
fn three_views(w: &Ow, e: &[Signed; 4], own: Uuid, all: &[&Signed]) -> Vec<SpaceView> {
    let [g, m2, m3a, m3b] = e;
    let views = views_at_three(
        w,
        own,
        &[vec![g, m2, m3a], vec![g, m2, m3b], vec![g, m2]],
        all,
    );
    for (v, pinned) in views.iter().zip([Some(m3a), Some(m3b), None]) {
        let manifests = v.pins.as_ref().unwrap().manifests.clone();
        if let Some(m) = pinned {
            assert!(manifests.contains(&(3, m.entry_ref.entry_hash)));
        }
    }
    views
}

fn candidate_hashes(v: &SpaceView) -> Vec<[u8; 32]> {
    let mut list: Vec<[u8; 32]> = v
        .level_candidates
        .iter()
        .map(|&i| v.items[i].entry_ref.entry_hash)
        .collect();
    list.sort_unstable();
    list
}

fn tip_hash(v: &SpaceView) -> Option<[u8; 32]> {
    v.main_tip().map(|i| v.items[i].entry_ref.entry_hash)
}

#[test]
fn candidates_at_the_limit_do_not_depend_on_the_pins() {
    let (w, e) = level_three(true);
    let all: Vec<&Signed> = e.iter().collect();
    let views = three_views(&w, &e, w.a.device_id(), &all);
    let first = &views[0];
    assert_eq!(candidate_hashes(first).len(), 4);
    assert_eq!(tip_hash(first), Some(e[2].entry_ref.entry_hash));
    assert_eq!(first.accumulated_closures().len(), 1);
    for (k, v) in views.iter().enumerate() {
        assert_eq!(v.alarm(), None, "view {k}");
        assert!(sound(v), "view {k}: {:?}", v.health());
        assert_eq!(candidate_hashes(v), candidate_hashes(first), "view {k}");
        assert_eq!(tip_hash(v), tip_hash(first), "view {k}");
        assert_eq!(
            v.accumulated_closures(),
            first.accumulated_closures(),
            "view {k}"
        );
        assert_eq!(outcomes(v, &all), outcomes(first, &all), "view {k}");
        assert_eq!(v.write_gate(), WriteGate::PinsFull, "view {k}");
        assert_eq!(v.pins().unwrap().manifests.len(), 3, "view {k}");
    }
}

/// `b`'s manifests fill the pins; `a` revokes `b` with a manifest past the
/// limit, and `b`'s entry above the closure is cut at once, for every
/// device.
#[test]
fn a_revocation_past_the_limit_acts_at_once() {
    let mut w = ow();
    let g = w.g.clone();
    let bc = ch(&w.b, 1);
    let m2 = w.log.append(&w.b, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.b, 1, nm(&m2, |_| {}));
    let b4 = w
        .log
        .append(&w.b, 1, opd(m3.entry_ref.entry_hash, 0x7e01, vec![]));
    let m4 = w.log.append(&w.a, 1, revoking(&m3, bc, m3.entry_ref));
    let all = [&g, &m2, &m3, &b4, &m4];
    let mut views = views_at_three(&w, w.a.device_id(), &[vec![&g, &m2, &m3]], &all);
    views.extend(views_at_three(
        &w,
        w.c.device_id(),
        &[vec![&g, &m2, &m3, &b4]],
        &all,
    ));
    let mut bare = ov(None, None);
    bare.limit_candidates(3);
    read(&mut bare, &w, &all);
    views.push(bare);
    for (k, v) in views.iter().enumerate() {
        assert_eq!(v.health(), SpaceHealth::Ok, "view {k}");
        assert_eq!(v.alarm(), None, "view {k}");
        assert!(applied(v, &m4), "view {k}: {:?}", v.outcome(&m4.entry_ref));
        assert_eq!(
            v.outcome(&b4.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
            "view {k}"
        );
        assert_eq!(v.write_gate(), WriteGate::PinsFull, "view {k}");
    }
}

/// `b`, the author of the manifest of level 3 that is past the limit for
/// two of the three views, closes the generation: the same close for all.
#[test]
fn a_close_past_the_limit_is_the_same_for_all() {
    let (mut w, e) = level_three(true);
    let tip = e[2].entry_ref.entry_hash;
    let section = pt(
        &w.log,
        &[ch(&w.a, 1), ch(&w.b, 1), ch(&w.c, 1)],
        1,
        None,
        &[],
    );
    let point = w.log.append(&w.b, 1, cpd(tip, section, None));
    let mut d = Draft::control(entry::KIND_GENERATION_CLOSE, tip, Section::GenerationClose);
    d.checkpoint_ref = Some(point.entry_ref.entry_hash);
    let close = w.log.append(&w.b, 1, d);
    let all: Vec<&Signed> = e.iter().chain([&point, &close]).collect();
    for (k, v) in three_views(&w, &e, w.c.device_id(), &all)
        .iter()
        .enumerate()
    {
        assert!(sound(v), "view {k}: {:?}", v.health());
        assert!(
            applied(v, &point) && applied(v, &close),
            "view {k}: {:?}",
            outcomes(v, &[&point, &close])
        );
        assert_eq!(
            v.pins().unwrap().generation_close,
            Some((close.entry_ref.entry_hash, Finality::Preliminary)),
            "view {k}"
        );
    }
}

/// A manifest past the limit revokes `c` below its last entry; `a`'s
/// checkpoint on top leaves that entry out, and every view computes it.
#[test]
fn a_state_past_the_limit_is_one() {
    let (mut w, e) = level_three(false);
    let [g, m2, m3a, m3b] = &e;
    let cc = ch(&w.c, 1);
    let c1 = w
        .log
        .append(&w.c, 1, opd(g.entry_ref.entry_hash, 0x7e11, vec![]));
    let c2 = w
        .log
        .append(&w.c, 1, opd(g.entry_ref.entry_hash, 0x7e12, vec![]));
    let m4 = w.log.append(&w.a, 1, revoking(m3a, cc, c1.entry_ref));
    let mut section = pt(&w.log, &[ch(&w.a, 1), ch(&w.b, 1), cc], 1, None, &[&c1]);
    for f in section.frontier.iter_mut() {
        if f.chain == cc {
            *f = c1.entry_ref;
        }
    }
    let point = w
        .log
        .append(&w.a, 1, cpd(m4.entry_ref.entry_hash, section, None));
    let all = [g, m2, m3a, m3b, &c1, &c2, &m4, &point];
    let views = views_at_three(
        &w,
        w.b.device_id(),
        &[vec![g, m2, m3a], vec![g, m2, m3b], vec![g, m2]],
        &all,
    );
    for (k, v) in views.iter().enumerate() {
        assert!(sound(v), "view {k}: {:?}", v.health());
        assert!(applied(v, &m4), "view {k}: {:?}", v.outcome(&m4.entry_ref));
        assert!(
            applied(v, &point),
            "view {k}: {:?}",
            v.outcome(&point.entry_ref)
        );
        assert_eq!(
            v.outcome(&c2.entry_ref),
            Some(EntryOutcome::Rejected(ErrorCode::LogAfterCut)),
            "view {k}"
        );
        assert_eq!(outcomes(v, &all), outcomes(&views[0], &all), "view {k}");
    }
}

/// A candidate past the limit is applied, not pinned; its file is gone
/// from the store at the next read: the head of its chain covers it, and
/// the device names that head to write back. No pinned manifest is lost, so
/// there is no alarm (conditions 1–3 name only pinned manifests and
/// closures): the read stops as for any entry lost under a pinned head
/// (`log_reference_regressed`), and «continue» is not offered. Once the file
/// is back the next read is sound.
#[test]
fn an_unpinned_candidate_cut_from_the_store_is_restored() {
    let mut w = ow();
    let g = w.g.clone();
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let m3 = w.log.append(&w.a, 1, nm(&m2, |_| {}));
    let m4 = w.log.append(&w.a, 1, nm(&m3, |_| {}));
    let a5 = w
        .log
        .append(&w.a, 1, opd(m4.entry_ref.entry_hash, 0x7e21, vec![]));
    let mut v = ov(None, None);
    v.limit_candidates(3);
    read(&mut v, &w, &[&g, &m2, &m3, &m4, &a5]);
    assert!(applied(&v, &m4) && applied(&v, &a5));
    let pins = v.pins().unwrap();
    assert!(!pins.manifests.contains(&(4, m4.entry_ref.entry_hash)));
    assert!(pins.chain_heads.contains(&a5.entry_ref));
    let mut again = ov(None, Some(pins.clone()));
    again.limit_candidates(3);
    read(&mut again, &w, &[&g, &m2, &m3, &a5]);
    assert_eq!(again.alarm(), None);
    assert_eq!(
        again.health(),
        SpaceHealth::IntegrityError(ErrorCode::LogReferenceRegressed)
    );
    assert_eq!(again.missing_pinned(), vec![a5.entry_ref]);
    assert_eq!(again.pins(), Some(pins));
    // The device writes the file back; the next read is sound.
    read(&mut again, &w, &[&m4]);
    assert!(sound(&again), "{:?}", again.health());
    assert_eq!(again.alarm(), None);
    assert!(again.missing_pinned().is_empty());
    assert!(applied(&again, &m4) && applied(&again, &a5));
    assert_eq!(again.write_gate(), WriteGate::PinsFull);
}

/// `b`'s manifest of level 3 closes `c` at `c1`; `c`'s own manifest of the
/// same level stands past that closure and is a candidate too, but the pins
/// have no place for it: the next read of the same set is quiet, since a
/// candidate the pins cannot hold is no late manifest (condition 3).
#[test]
fn a_candidate_past_the_limit_is_no_late_manifest() {
    let mut w = ow();
    let g = w.g.clone();
    let cc = ch(&w.c, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let c1 = w
        .log
        .append(&w.c, 1, opd(g.entry_ref.entry_hash, 0x7e31, vec![]));
    let m3b = w.log.append(&w.b, 1, revoking(&m2, cc, c1.entry_ref));
    let m3c = w.log.append(&w.c, 1, nm(&m2, |_| {}));
    let all = [&g, &m2, &c1, &m3b, &m3c];
    let mut v = ov(Some(w.a.device_id()), None);
    v.limit_candidates(3);
    read(&mut v, &w, &all);
    assert_eq!(v.alarm(), None);
    assert!(applied(&v, &m3b) && applied(&v, &m3c));
    let pins = v.pins().unwrap();
    assert!(pins.manifests.contains(&(3, m3b.entry_ref.entry_hash)));
    assert!(!pins.manifests.contains(&(3, m3c.entry_ref.entry_hash)));
    assert!(pins.acknowledged.is_empty());
    let mut again = ov(Some(w.a.device_id()), Some(pins.clone()));
    again.limit_candidates(3);
    read(&mut again, &w, &all);
    assert_eq!(again.alarm(), None);
    assert!(sound(&again), "{:?}", again.health());
    assert_eq!(outcomes(&again, &all), outcomes(&v, &all));
    assert_eq!(again.pins(), Some(pins));
    assert_eq!(again.write_gate(), WriteGate::PinsFull);
}

// A late manifest past full pins (2b «Пересчёт», condition 3).
/// `b` revokes `c` at `c1` (level 3); `c` signs its own
/// manifest of level 3 past that closure.
fn revoked_late_world() -> (Ow, [Signed; 5]) {
    let mut w = ow();
    let g = w.g.clone();
    let cc = ch(&w.c, 1);
    let m2 = w.log.append(&w.a, 1, nm(&g, |_| {}));
    let c1 = w
        .log
        .append(&w.c, 1, opd(g.entry_ref.entry_hash, 0x7f31, vec![]));
    let m3b = w.log.append(&w.b, 1, revoking(&m2, cc, c1.entry_ref));
    let m3c = w.log.append(&w.c, 1, nm(&m2, |_| {}));
    (w, [g, m2, c1, m3b, m3c])
}

fn revoked_late(limit: usize) -> (Option<Alarm>, SpaceView, Ow, [Signed; 5]) {
    let (w, e) = revoked_late_world();
    let [g, m2, c1, m3b, m3c] = &e;
    let mut first = ov(Some(w.a.device_id()), None);
    first.limit_candidates(limit);
    read(&mut first, &w, &[g, m2, c1, m3b]);
    assert_eq!(first.alarm(), None);
    let pins = first.pins().unwrap();
    let mut v = ov(Some(w.a.device_id()), Some(pins));
    v.limit_candidates(limit);
    read(&mut v, &w, &[g, m2, c1, m3b, m3c]);
    (v.alarm(), v, w, e)
}

#[test]
fn a_late_manifest_of_a_revoked_device_alarms_whether_or_not_the_pins_have_a_place() {
    let want = Some(Alarm {
        conditions: ALARM_LATE_MANIFEST,
        can_continue: true,
    });
    assert_eq!(revoked_late(4096).0, want, "no limit");
    // The revocation m3b is pinned (g, m2, m3b fill the pins).
    let (alarm, mut v, w, e) = revoked_late(3);
    assert!(
        v.pins
            .as_ref()
            .unwrap()
            .manifests
            .contains(&(3, e[3].entry_ref.entry_hash))
    );
    assert_eq!(alarm, want, "at the limit");
    v.continue_after_alarm().unwrap();
    assert_eq!(v.alarm(), None);
    let pins = v.pins().unwrap();
    let mut again = ov(Some(w.a.device_id()), Some(pins));
    again.limit_candidates(3);
    read(&mut again, &w, &e.iter().collect::<Vec<_>>());
    assert_eq!(again.alarm(), None, "quiet after continue");
}

/// The revocation itself has no place in the pins.
#[test]
fn a_late_manifest_past_an_unpinned_revocation_alarms() {
    let (alarm, v, _, e) = revoked_late(2);
    assert!(
        !v.pins
            .as_ref()
            .unwrap()
            .manifests
            .contains(&(3, e[3].entry_ref.entry_hash))
    );
    assert_eq!(
        alarm,
        Some(Alarm {
            conditions: ALARM_LATE_MANIFEST,
            can_continue: true
        })
    );
}

/// An unpinned revocation whose file is taken away with nothing above it.
#[test]
fn an_unpinned_revocation_cut_from_the_store_stops_the_device() {
    let (w, e) = revoked_late_world();
    let [g, m2, c1, m3b, _] = &e;
    let mut first = ov(Some(w.a.device_id()), None);
    first.limit_candidates(2);
    read(&mut first, &w, &[g, m2, c1, m3b]);
    let pins = first.pins().unwrap();
    assert!(!pins.manifests.contains(&(3, m3b.entry_ref.entry_hash)));
    for order in [[g, m2, c1], [c1, m2, g]] {
        let mut v = ov(Some(w.a.device_id()), Some(pins.clone()));
        v.limit_candidates(2);
        read(&mut v, &w, &order);
        assert!(matches!(v.health(), SpaceHealth::IntegrityError(_)));
        assert_eq!(v.missing_pinned(), vec![m3b.entry_ref]);
    }
}
