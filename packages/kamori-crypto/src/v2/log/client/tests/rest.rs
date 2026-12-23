//! What a call leaves is at rest: a later message that brings nothing new
//! for an entry does not change what the view says of it, and neither does a
//! restart from the pins.

use super::batch::state;
use super::*;

/// `m`'s entry stands on `p`'s, `o`'s first manifest closes `m`'s segment
/// past it on an entry that is not here, the next one cuts all `p` signed.
struct Fallen {
    w: World,
    under: Signed,
    fallen: Signed,
    open: Signed,
    cuts: Signed,
}

fn fallen() -> Fallen {
    let mut w = world();
    let g = w.genesis.clone();
    let mh = g.entry_ref.entry_hash;
    let under = w.log.append(&w.p, 1, opd(mh, 0xD01, vec![]));
    let on = vec![opref(&w.p, 0xD01)];
    let fallen = w.log.append(&w.m, 1, opd(mh, 0xD02, on));
    let missing = EntryRef {
        chain: fallen.entry_ref.chain,
        position: 2,
        entry_hash: [0x66; 32],
    };
    let open = next_manifest(&w, &g, |m| closes(m, missing));
    let open = w.log.append(&w.o, 1, open);
    let cuts = next_manifest(&w, &open, |m| closes(m, start_of(&w.p)));
    let cuts = w.log.append(&w.o, 1, cuts);
    Fallen {
        w,
        under,
        fallen,
        open,
        cuts,
    }
}

/// The entry was applied, so the closure without its anchor spared it. Once it
/// falls with the one under it, the closure holds it back.
#[test]
fn an_entry_that_falls_is_no_longer_spared_in_the_same_call() {
    let mut k = fallen();
    let mut v = view(&k.w);
    for s in [&k.w.genesis, &k.under, &k.fallen, &k.open] {
        give(&mut v, &k.w, s);
    }
    let of = |v: &SpaceView| v.outcome(&k.fallen.entry_ref);
    assert_eq!(of(&v), Some(EntryOutcome::Applied));
    give(&mut v, &k.w, &k.cuts);
    let left = state(&v);
    assert_eq!(of(&v), Some(EntryOutcome::Waiting));
    // The same entry again, a restart, and an entry of another chain.
    give(&mut v, &k.w, &k.cuts);
    assert_eq!(state(&v), left);
    let mut next = sv(&k.w, Profile::Cloud, None, v.pins());
    for s in [&k.w.genesis, &k.under, &k.fallen, &k.open, &k.cuts] {
        give(&mut next, &k.w, s);
    }
    assert_eq!(state(&next).0, left.0);
    let mh = k.w.genesis.entry_ref.entry_hash;
    let other = k.w.log.append(&k.w.o, 1, opd(mh, 0xD03, vec![]));
    give(&mut v, &k.w, &other);
    assert_eq!(of(&v), Some(EntryOutcome::Waiting));
}
