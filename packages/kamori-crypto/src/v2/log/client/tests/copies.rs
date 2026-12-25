//! More copies of one entry, each with a signature of its own: whichever comes
//! first, and whenever the certificate does, a good one counts. An entry of the
//! log, one that proves a fork and a genesis of the next generation are alike.

use super::withheld::{forked, mending};
use super::*;
use crate::v2::sig::SIGNATURE_HYBRID_LEN;

type Give = fn(&mut SpaceView, &[u8], &[u8], &Certs);

/// A view, the entry it needs a good signature of, the way that one is given and
/// whether the view took it.
struct Needs {
    view: SpaceView,
    entry: Signed,
    give: Give,
    taken: Box<dyn Fn(&SpaceView) -> bool>,
}

type Way = fn(&mut World) -> Needs;

/// An operation, given as an entry of the log.
fn an_operation(w: &mut World) -> Needs {
    let mh = w.genesis.entry_ref.entry_hash;
    let entry = w.log.append(&w.m, 1, opd(mh, 0xCE1, vec![]));
    let mut view = view(w);
    give(&mut view, w, &w.genesis);
    let at = entry.entry_ref;
    Needs {
        view,
        entry,
        give: |v, body, signature, certs| v.ingest(body, signature, certs).unwrap(),
        taken: Box::new(move |v| v.outcome(&at) == Some(EntryOutcome::Applied)),
    }
}

/// The second entry of a fork, given as evidence for the manifest that closes it.
fn a_proof(w: &mut World) -> Needs {
    let g = w.genesis.clone();
    let [a, b] = forked(w, |w| &w.m, 0xCE2);
    let mended = mending(w, &g, 1, &[a.clone(), b.clone()]);
    let mended = w.log.append(&w.p, 1, mended);
    let mut view = view(w);
    for s in [&g, &a, &mended] {
        give(&mut view, w, s);
    }
    Needs {
        view,
        entry: b,
        give: |v, body, signature, certs| v.ingest_evidence(body, signature, certs).unwrap(),
        taken: Box::new(move |v| v.outcome(&mended.entry_ref) == Some(EntryOutcome::Applied)),
    }
}

/// The genesis of the next generation.
fn a_genesis(w: &mut World) -> Needs {
    let (op, point, close, _) = closed_first_generation(w);
    let g = w.genesis.clone();
    let entry = cloud_genesis_of(&g, &close, &w.o, 0xCE3);
    let mut view = view(w);
    for s in [&g, &op, &point, &close] {
        give(&mut view, w, s);
    }
    let hash = entry.entry_ref.entry_hash;
    Needs {
        view,
        entry,
        give: |v, body, signature, certs| v.ingest_next_genesis(body, signature, certs).unwrap(),
        taken: Box::new(move |v| v.next_genesis() == Some(hash)),
    }
}

fn each_way(judge: impl Fn(Needs, &World, &str)) {
    let ways: [(&str, Way); 3] = [
        ("operation", an_operation),
        ("proof", a_proof),
        ("genesis", a_genesis),
    ];
    for (name, way) in ways {
        let mut w = world();
        let needs = way(&mut w);
        assert!(!(needs.taken)(&needs.view), "{name}");
        judge(needs, &w, name);
    }
}

/// Copies nobody signed: of every length a signature may have, and of others.
fn bad(n: u8) -> Vec<u8> {
    match n % 3 {
        0 => vec![n; SIGNATURE_HYBRID_LEN],
        1 => vec![n; crate::v2::sig::SIGNATURE_ED25519_LEN],
        _ => vec![n; 7],
    }
}

#[test]
fn a_bad_copy_first_does_not_hold_off_the_good_one() {
    for n in 0..3 {
        each_way(|mut k, w, name| {
            (k.give)(&mut k.view, &k.entry.body, &bad(n), &w.certs);
            assert!(!(k.taken)(&k.view), "{name} {n}");
            (k.give)(&mut k.view, &k.entry.body, &k.entry.signature, &w.certs);
            assert!((k.taken)(&k.view), "{name} {n}");
        });
    }
}

/// The good one checked at once, or held for the certificate.
#[test]
fn a_bad_copy_later_does_not_push_the_good_one_out() {
    for (n, known) in [0, 1, 2].into_iter().flat_map(|n| [(n, true), (n, false)]) {
        each_way(|mut k, w, name| {
            let none = Certs(vec![]);
            let certs = if known { &w.certs } else { &none };
            (k.give)(&mut k.view, &k.entry.body, &k.entry.signature, certs);
            (k.give)(&mut k.view, &k.entry.body, &bad(n), &w.certs);
            assert!((k.taken)(&k.view), "{name} {n} {known}");
        });
    }
}

/// Without the certificate a few copies are held. What was pushed out unchecked
/// leaves the entry waiting: the next good copy is taken.
#[test]
fn the_copies_held_for_a_certificate_are_few() {
    each_way(|mut k, w, name| {
        let none = Certs(vec![]);
        (k.give)(&mut k.view, &k.entry.body, &k.entry.signature, &none);
        for n in 0..30 {
            (k.give)(&mut k.view, &k.entry.body, &bad(n), &none);
        }
        let lists = [&k.view.items, &k.view.evidence, &k.view.next_geneses];
        let held = lists.into_iter().flatten();
        let held = held.map(|item| item.signatures.len()).max().unwrap();
        assert_eq!(held, MAX_SIGNATURES, "{name}");
        (k.give)(&mut k.view, &k.entry.body, &bad(30), &w.certs);
        assert!(!(k.taken)(&k.view), "{name}");
        (k.give)(&mut k.view, &k.entry.body, &k.entry.signature, &w.certs);
        assert!((k.taken)(&k.view), "{name}");
    });
}
