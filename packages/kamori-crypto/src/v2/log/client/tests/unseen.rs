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
