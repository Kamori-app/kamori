//! A space that comes back from the entries it accepted: `keep` compares it with
//! the live one after every request of the other tests; here is what they do not
//! reach.

use super::*;

fn from(w: &World, accepted: &[Vec<u8>]) -> Result<ServerSpace, ErrorCode> {
    let bodies: Vec<&[u8]> = accepted.iter().map(Vec::as_slice).collect();
    let limit = w.space.state_limit;
    ServerSpace::restore(SPACE, 1, [0; 32], None, limit, &bodies)
}

/// How the generation was closed is not in its entries: the genesis of the next
/// one is another log's.
#[test]
fn a_closed_generation_is_not_restored() {
    let mut w = world();
    w.write(Who::M);
    let point = w.point(1, None);
    let close = w.close_after(&point);
    let genesis = w.next_genesis(&close, Who::O);
    assert!(w.close_generation(&point, &close, &genesis).is_ok());
    let mut bodies = w.accepted.clone();
    bodies.push(point.body);
    assert!(from(&w, &bodies).is_ok());
    bodies.push(close.body);
    assert_eq!(from(&w, &bodies).err(), Some(GenerationClosed));
}

#[test]
fn an_unreadable_body_is_an_error() {
    let mut w = world();
    let op = w.write(Who::M);
    let last = w.accepted.len() - 1;
    let mut cut = w.accepted.clone();
    cut[last].truncate(40);
    assert_eq!(from(&w, &cut).err(), Some(EncodingTruncated));
    let mut longer = w.accepted.clone();
    longer[last].push(0);
    assert_eq!(from(&w, &longer).err(), Some(EncodingTrailingBytes));
    // At any place, not only the last.
    cut.push(op.body);
    assert_eq!(from(&w, &cut).err(), Some(EncodingTruncated));
}

#[test]
fn an_empty_log_restores_the_space_before_genesis() {
    let w = world();
    let mut space = from(&w, &[]).unwrap();
    let limit = w.space.state_limit;
    let new = ServerSpace::genesis(SPACE, 1, [0; 32], None, limit).unwrap();
    assert_eq!(whole(&space), whole(&new));
    assert!(space.current_manifest().is_none() && space.epochs().is_empty());
    // It takes the genesis as a new one does.
    let genesis = resign(&w.o, &w.space.entries[0].1);
    let packages = packages_of(&genesis, 0);
    let sent = carried(&packages);
    let got = space.append(&[pair_of(&genesis)], &[], &sent, &w.certs, &|_| Some(64));
    assert_eq!(got.answers, [Ok(genesis.entry_ref)]);
    assert!(whole(&space) == whole(&w.space));
}

#[test]
fn epochs_are_the_manifests_that_opened_one() {
    let mut w = world();
    let genesis = w.mh;
    assert_eq!(w.space.epochs(), [genesis]);
    let rotation = w.rotate(Who::O, |_| {}).entry_ref.entry_hash;
    let plain = w.manifest(Who::O, |_| {});
    assert_eq!(w.send(&plain), Ok(plain.entry_ref));
    let again = from(&w, &w.accepted).unwrap();
    for space in [&w.space, &again] {
        assert_eq!(space.epochs(), [genesis, rotation]);
        let (hash, section) = space.current_manifest().expect("a manifest");
        assert_eq!(hash, plain.entry_ref.entry_hash);
        assert_eq!((section.manifest_seq, section.key_epoch), (3, 2));
    }
}

/// Over a base, whether an owner signed the carry of a stream changes the state
/// size: the role is read again, not forgotten.
#[test]
fn an_owners_carry_counts_the_same_over_a_base() {
    let mut w = world();
    let (mut next, mut log, genesis, _) = second_generation(&mut w, 0x7103);
    let anchor = next.base.as_ref().unwrap().anchor();
    let mh = genesis.entry_ref.entry_hash;
    let mut d = Draft::ordinary(mh, STREAM, vec![]).in_epoch(2);
    d.content_kind = entry::KIND_SNAPSHOT;
    d.op_id = Some(crate::v2::log::state::carry_op_id(&anchor, &STREAM));
    let carry = log.append(&w.o, 1, d);
    let got = next.append(&[pair_of(&carry)], &[], &[], &w.certs, &|_| Some(64));
    assert_eq!(got.answers, [Ok(carry.entry_ref)]);
    let again = next.restored(&[genesis.body, carry.body]).unwrap();
    assert!(whole(&again) == whole(&next), "restored another space");
}

/// Two manifests after the genesis, the second of the next epoch and of another
/// chain: only the manifests tell their order.
fn two_manifests() -> World {
    let mut w = world();
    let plain = w.manifest(Who::O, |_| {});
    assert_eq!(w.send(&plain), Ok(plain.entry_ref));
    w.mh = plain.entry_ref.entry_hash;
    w.rotate(Who::O2, |_| {});
    w
}

#[test]
fn a_log_without_one_of_its_manifests_is_an_error() {
    let w = two_manifests();
    let mut bodies = w.accepted.clone();
    bodies.remove(1);
    assert_eq!(from(&w, &bodies).err(), Some(LogReferenceUnknown));
}

/// With the earlier manifest as the current one the server would take entries of
/// an epoch that is over.
#[test]
fn a_log_with_two_manifests_swapped_is_an_error() {
    let w = two_manifests();
    let mut bodies = w.accepted.clone();
    bodies.swap(1, 2);
    assert_eq!(from(&w, &bodies).err(), Some(LogReferenceUnknown));
}

#[test]
fn a_chain_without_one_of_its_entries_is_an_error() {
    let mut w = world();
    for _ in 0..3 {
        w.write(Who::M);
    }
    let mut bodies = w.accepted.clone();
    bodies.remove(2);
    assert_eq!(from(&w, &bodies).err(), Some(LogChainMismatch));
}

#[test]
fn a_log_of_another_space_or_generation_is_an_error() {
    let w = world();
    let bodies: Vec<&[u8]> = w.accepted.iter().map(Vec::as_slice).collect();
    let limit = w.space.state_limit;
    let other = Uuid::from_u128(9);
    let got = ServerSpace::restore(other, 1, [0; 32], None, limit, &bodies);
    assert_eq!(got.err(), Some(LogChainMismatch));
    let mut w = world();
    let (next, _, genesis, _) = second_generation(&mut w, 0x7104);
    let log = [genesis.body];
    assert!(next.restored(&log).is_some());
    assert_eq!(from(&w, &log).err(), Some(LogChainMismatch));
}

/// No server of this version accepted such an entry: it is not passed over.
#[test]
fn a_kind_the_server_does_not_take_is_an_error() {
    let mut w = world();
    let mut ordinary = Draft::ordinary(w.mh, STREAM, vec![]);
    ordinary.content_kind = 0x02;
    let unknown = Draft::control(0x83, w.mh, Section::UnknownControl(vec![]));
    for (draft, code) in [
        (ordinary, LogKindNotAccepted),
        (unknown, LogControlKindUnknown),
    ] {
        let entry = w.sign(Who::O, draft);
        let mut bodies = w.accepted.clone();
        bodies.push(entry.body);
        assert_eq!(from(&w, &bodies).err(), Some(code));
    }
}
