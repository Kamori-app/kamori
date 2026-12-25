use super::*;
use crate::v2::error::ErrorCode;
use crate::v2::log::entry::{ChainId, OrdinarySection};

const STREAM: Uuid = Uuid::from_u128(0x50);
const OTHER: Uuid = Uuid::from_u128(0x51);

/// An entry of device `device`, segment 1, at `position`, with op id `op`.
fn op_entry(
    kind: u8,
    stream: Uuid,
    device: u128,
    position: u64,
    op: u128,
    parents: &[(u128, u128)],
) -> LogEntry {
    let mut parents: Vec<OpRef> = parents
        .iter()
        .map(|(d, o)| OpRef {
            device_id: Uuid::from_u128(*d),
            op_id: Uuid::from_u128(*o),
        })
        .collect();
    parents.sort_by_key(|p| (p.device_id, p.op_id));
    LogEntry {
        content_kind: kind,
        space_id: Uuid::from_u128(1),
        log_generation: 1,
        chain: ChainId {
            device_id: Uuid::from_u128(device),
            chain_segment: 1,
        },
        position,
        prev_entry_hash: [0; 32],
        device_certificate_hash: [0; 32],
        op_id: Uuid::from_u128(op),
        key_epoch: 1,
        manifest_hash: [0; 32],
        checkpoint_ref: None,
        seen_heads: vec![],
        section: Section::Ordinary(OrdinarySection {
            stream_id: stream,
            parents,
            aead_suite: entry::AEAD_SUITE_XCHACHA20_POLY1305,
            nonce: [0; 24],
            ciphertext_len: 1,
            ciphertext_sha256: [0; 32],
        }),
        ext: Tlv::default(),
    }
}

/// The reference of `e` with a chosen hash, so that a test sets the ties.
fn at(e: &LogEntry, hash: u8) -> EntryRef {
    e.entry_ref([hash; 32])
}

fn pairs(entries: &[(EntryRef, LogEntry)]) -> Vec<(EntryRef, &LogEntry)> {
    entries.iter().map(|(r, e)| (*r, e)).collect()
}

fn hashes(refs: &[EntryRef]) -> Vec<u8> {
    refs.iter().map(|r| r.entry_hash[0]).collect()
}

/// Device 7 writes ops 1..: `n` with `hash`, `parents` as (device, op).
fn mk(
    kind: u8,
    stream: Uuid,
    op: u128,
    hash: u8,
    parents: &[(u128, u128)],
) -> (EntryRef, LogEntry) {
    let e = op_entry(kind, stream, 7, op as u64, op, parents);
    (at(&e, hash), e)
}

// Order.

#[test]
fn kahn_ties_by_entry_hash() {
    // 1 is the root; 2 and 3 both follow it; 4 follows both.
    let set = vec![
        mk(0x01, STREAM, 4, 0x10, &[(7, 2), (7, 3)]),
        mk(0x01, STREAM, 3, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 2, 0x30, &[(7, 1)]),
        mk(0x01, STREAM, 1, 0x40, &[]),
    ];
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.placed), vec![0x40, 0x20, 0x30, 0x10]);
    assert!(order.blocked.is_empty());
}

#[test]
fn missing_parent_blocks_descendants() {
    let set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 9)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 2)]),
        mk(0x01, STREAM, 4, 0x40, &[(7, 1)]),
    ];
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.placed), vec![0x10, 0x40]);
    assert_eq!(hashes(&order.blocked), vec![0x20, 0x30]);
}

#[test]
fn cross_stream_parent_blocks() {
    let set = vec![
        mk(0x01, OTHER, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[]),
    ];
    let order = order_stream(&pairs(&set[1..]), None);
    assert_eq!(hashes(&order.placed), vec![0x30]);
    assert_eq!(hashes(&order.blocked), vec![0x20]);
    // Given the other stream's entry too, it is still not a parent here.
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.blocked), vec![0x20]);
}

#[test]
fn cycle_blocks() {
    let set = vec![
        mk(0x01, STREAM, 1, 0x10, &[(7, 2)]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 3)]),
        mk(0x01, STREAM, 4, 0x40, &[]),
    ];
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.placed), vec![0x40]);
    assert_eq!(hashes(&order.blocked), vec![0x10, 0x20, 0x30]);
}

#[test]
fn other_kinds_are_not_in_the_graph() {
    let set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x02, STREAM, 2, 0x20, &[(7, 1)]),
    ];
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.placed), vec![0x10]);
    assert!(order.blocked.is_empty());
}

// State.

fn streams(set: &[(EntryRef, LogEntry)]) -> Vec<StreamState> {
    compute_state(&pairs(set), None).streams
}

fn branch(r: &(EntryRef, LogEntry)) -> Branch {
    Branch {
        op: OpRef {
            device_id: r.1.chain.device_id,
            op_id: r.1.op_id,
        },
        entry: r.0,
    }
}

#[test]
fn branches_are_unparented_placed() {
    let set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 1)]),
        mk(0x01, STREAM, 4, 0x40, &[(7, 9)]),
    ];
    assert_eq!(
        streams(&set),
        vec![StreamState {
            stream_id: STREAM,
            view: StreamView::Graph {
                branches: vec![branch(&set[1]), branch(&set[2])],
                snapshot: None,
            },
        }]
    );
}

#[test]
fn stream_with_no_placed_entries_is_listed() {
    let set = vec![mk(0x01, STREAM, 1, 0x10, &[(7, 9)])];
    assert_eq!(
        streams(&set),
        vec![StreamState {
            stream_id: STREAM,
            view: StreamView::Graph {
                branches: vec![],
                snapshot: None,
            },
        }]
    );
}

#[test]
fn snapshot_is_last_placed_0x03() {
    // Order: 1, then 2 (0x03, hash 0x20) and 3 (0x03, hash 0x30), then 4.
    let set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x03, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x03, STREAM, 3, 0x30, &[(7, 1)]),
        mk(0x01, STREAM, 4, 0x40, &[(7, 2), (7, 3)]),
    ];
    let state = streams(&set);
    let StreamView::Graph { snapshot, branches } = &state[0].view else {
        panic!("a graph stream")
    };
    assert_eq!(*snapshot, Some(set[2].0));
    assert_eq!(*branches, vec![branch(&set[3])]);
}

#[test]
fn other_kind_switches_representation_only() {
    let set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x02, STREAM, 2, 0x20, &[]),
        mk(0x01, OTHER, 3, 0x30, &[]),
    ];
    let state = streams(&set);
    assert_eq!(state.len(), 2);
    assert!(matches!(state[0].view, StreamView::VersionVector { .. }));
    assert!(matches!(state[1].view, StreamView::Graph { .. }));
    // The order of the stream does not change: it is the same graph.
    assert_eq!(
        hashes(&order_stream(&pairs(&set[..2]), None).placed),
        vec![0x10]
    );
}

#[test]
fn version_vector_heads_per_chain() {
    // Device 7 at 1 and 4, device 8 at 2; another stream's entry of device 8
    // at 5 is not this stream's head.
    let e = |kind, stream, device, position, hash| {
        let e = op_entry(
            kind,
            stream,
            device,
            position,
            position as u128 + device * 100,
            &[],
        );
        (at(&e, hash), e)
    };
    let set = vec![
        e(0x01, STREAM, 7, 1, 0x10),
        e(0x02, STREAM, 7, 4, 0x40),
        e(0x01, STREAM, 8, 2, 0x20),
        e(0x01, OTHER, 8, 5, 0x50),
    ];
    let state = streams(&set);
    assert_eq!(
        state[0].view,
        StreamView::VersionVector {
            heads: vec![set[1].0, set[2].0]
        }
    );
}

/// Every permutation of `items`.
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, first.clone());
            out.push(tail);
        }
    }
    out
}

#[test]
fn same_set_any_order_same_state() {
    let set = vec![
        mk(0x01, STREAM, 1, 0x60, &[]),
        mk(0x03, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 1)]),
        mk(0x01, STREAM, 4, 0x10, &[(7, 2), (7, 3)]),
        mk(0x01, STREAM, 5, 0x50, &[(7, 8)]),
        mk(0x02, OTHER, 6, 0x40, &[]),
    ];
    let expected = compute_state(&pairs(&set), None);
    let all = permutations(&set);
    assert_eq!(all.len(), 720);
    for permuted in all {
        assert_eq!(compute_state(&pairs(&permuted), None), expected);
    }
}

#[test]
fn state_size_matches_encoding() {
    let set = [
        mk(0x01, STREAM, 1, 0x60, &[]),
        mk(0x03, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 1)]),
        mk(0x01, OTHER, 4, 0x10, &[]),
        mk(0x01, STREAM, 5, 0x50, &[(7, 9)]),
        mk(0x02, OTHER, 6, 0x40, &[]),
        mk(0x01, STREAM, 7, 0x70, &[(7, 2), (7, 3)]),
    ];
    let mut size = StateSize::default();
    assert_eq!(
        size.total(),
        CheckpointState::default().encode().unwrap().len() as u64
    );
    for n in 1..=set.len() {
        let total = size.add(set[n - 1].0, &set[n - 1].1, false);
        let encoded = compute_state(&pairs(&set[..n]), None)
            .encode()
            .unwrap()
            .len() as u64;
        assert_eq!(
            (total, size.total()),
            (encoded, encoded),
            "after {n} entries"
        );
    }
}

#[test]
fn control_entries_are_not_in_the_state() {
    let mut control = op_entry(0x01, STREAM, 7, 1, 1, &[]);
    control.content_kind = entry::KIND_GENERATION_CLOSE;
    control.section = Section::GenerationClose;
    let set = vec![(at(&control, 1), control)];
    assert_eq!(streams(&set), vec![]);
}

#[test]
fn a_second_entry_of_one_operation_is_not_placed() {
    let first = mk(0x01, STREAM, 1, 0x20, &[]);
    let mut again = first.1.clone();
    again.position = 9;
    let set = vec![first.clone(), (at(&again, 0x10), again)];
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.placed), vec![0x10]);
    assert_eq!(hashes(&order.blocked), vec![0x20]);
}

#[test]
fn the_same_entry_given_twice_is_placed_once() {
    let one = mk(0x01, STREAM, 1, 0x10, &[]);
    let set = vec![one.clone(), one];
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.placed), vec![0x10]);
    assert!(order.blocked.is_empty());
}

#[test]
fn version_vector_heads_any_order() {
    let e = |device: u128, position: u64, op: u128, hash: u8| {
        let e = op_entry(0x02, STREAM, device, position, op, &[]);
        (at(&e, hash), e)
    };
    // Chain 8 holds two entries at position 2 (a fork in the own store):
    // the smaller hash is the head, whatever the order given.
    let set = vec![
        e(7, 1, 1, 0x10),
        e(7, 3, 2, 0x30),
        e(8, 2, 3, 0x50),
        e(8, 2, 4, 0x20),
    ];
    let expected = compute_state(&pairs(&set), None);
    assert_eq!(
        expected.streams[0].view,
        StreamView::VersionVector {
            heads: vec![set[1].0, set[3].0]
        }
    );
    for permuted in permutations(&set) {
        assert_eq!(compute_state(&pairs(&permuted), None), expected);
    }
}

#[test]
fn state_size_matches_encoding_in_any_order() {
    let twin = {
        let (_, e) = mk(0x01, STREAM, 3, 0x05, &[(7, 1)]);
        let mut e = e;
        e.position = 30;
        (at(&e, 0x05), e)
    };
    let set = vec![
        // 1 waits for 2 until it comes; 3 follows 1 and has a twin with a
        // smaller hash; 4 is a snapshot after 3; 5 is in a cycle with itself.
        mk(0x01, STREAM, 1, 0x60, &[(7, 2)]),
        mk(0x01, STREAM, 2, 0x20, &[]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 1)]),
        twin,
        mk(0x03, STREAM, 4, 0x40, &[(7, 3)]),
        mk(0x01, STREAM, 5, 0x50, &[(7, 5)]),
        mk(0x01, OTHER, 6, 0x70, &[(7, 2)]),
    ];
    for permuted in permutations(&set) {
        let mut size = StateSize::default();
        for n in 1..=permuted.len() {
            let total = size.add(permuted[n - 1].0, &permuted[n - 1].1, false);
            let encoded = compute_state(&pairs(&permuted[..n]), None)
                .encode()
                .unwrap()
                .len() as u64;
            assert_eq!(
                total,
                encoded,
                "{:?}",
                hashes(&permuted[..n].iter().map(|p| p.0).collect::<Vec<_>>())
            );
        }
    }
    // A version vector after a graph.
    let mut size = StateSize::default();
    let switch = [
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x02, STREAM, 3, 0x30, &[]),
    ];
    for n in 1..=switch.len() {
        let total = size.add(switch[n - 1].0, &switch[n - 1].1, false);
        let encoded = compute_state(&pairs(&switch[..n]), None)
            .encode()
            .unwrap()
            .len() as u64;
        assert_eq!(total, encoded);
    }
}

#[test]
fn add_within_refuses_past_the_limit_and_forgets_the_entry() {
    let set = [
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, OTHER, 3, 0x30, &[]),
        mk(0x02, STREAM, 4, 0x40, &[]),
        mk(0x01, STREAM, 5, 0x50, &[(7, 2)]),
    ];
    // For every entry and every limit around the size it would give, the
    // refused entry leaves the size as if it never came.
    for skip in 0..set.len() {
        let mut before = StateSize::default();
        for (r, e) in &set[..skip] {
            before.add(*r, e, false);
        }
        let mut alone = StateSize::default();
        for (r, e) in &set[..skip] {
            alone.add(*r, e, false);
        }
        let would = {
            let mut probe = StateSize::default();
            for (r, e) in &set[..=skip] {
                probe.add(*r, e, false);
            }
            probe.total()
        };
        let (r, e) = &set[skip];
        assert_eq!(
            before.add_within(*r, e, false, would - 1, usize::MAX),
            Err(ErrorCode::SpaceStateFull)
        );
        assert_eq!(before.total(), alone.total());
        for (r, e) in &set[skip + 1..] {
            assert_eq!(
                before.add(*r, e, false),
                alone.add(*r, e, false),
                "after refusing {skip}"
            );
        }
        let mut exact = StateSize::default();
        for (r, e) in &set[..skip] {
            exact.add(*r, e, false);
        }
        let fits = exact.add_within(*r, e, false, would, usize::MAX);
        assert_eq!(fits, Ok(would));
    }
}

/// The streams of the base do not count until this generation writes to them.
#[test]
fn a_stream_of_the_base_counts_from_its_first_entry() {
    let before = [
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, OTHER, 2, 0x20, &[]),
    ];
    let base = compute_state(&pairs(&before), None);
    assert_eq!(base.streams.len(), 2);
    let mut size = StateSize::with_base([7; 32], &base);
    let empty = size.total();
    let mut add = |(r, e): (EntryRef, LogEntry)| size.add_within(r, &e, false, 1 << 20, 1);
    assert!(add(mk(0x01, STREAM, 3, 0x30, &[])).is_ok_and(|total| total > empty));
    let other = add(mk(0x01, OTHER, 4, 0x40, &[]));
    assert_eq!(other, Err(ErrorCode::SpaceStreamLimit));
    assert!(add(mk(0x01, STREAM, 5, 0x50, &[])).is_ok());
}

// A newer writer's entry in the state of a checkpoint (2b M-4). The
// predicate is inside the signed `state_sha256`: these tests freeze it.

#[test]
fn an_entry_with_a_critical_ext_tag_makes_its_stream_a_version_vector() {
    let mut set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 2)]),
        mk(0x01, OTHER, 4, 0x40, &[]),
    ];
    set[2].1.ext.set(0x8007, vec![1]);
    let state = streams(&set);
    assert_eq!(
        state[0].view,
        StreamView::VersionVector {
            heads: vec![set[2].0]
        }
    );
    assert!(matches!(state[1].view, StreamView::Graph { .. }));
    // A noncritical tag changes nothing.
    set[2].1.ext = Tlv::default();
    set[2].1.ext.set(0x0007, vec![1]);
    assert!(matches!(streams(&set)[0].view, StreamView::Graph { .. }));
}

#[test]
fn an_entry_of_another_aead_suite_makes_its_stream_a_version_vector() {
    let mut set = vec![
        mk(0x01, STREAM, 1, 0x10, &[]),
        mk(0x01, STREAM, 2, 0x20, &[(7, 1)]),
        mk(0x01, STREAM, 3, 0x30, &[(7, 2)]),
        mk(0x01, OTHER, 4, 0x40, &[]),
    ];
    let Section::Ordinary(section) = &mut set[2].1.section else {
        unreachable!()
    };
    section.aead_suite = 0x02;
    let state = streams(&set);
    assert_eq!(
        state[0].view,
        StreamView::VersionVector {
            heads: vec![set[2].0]
        }
    );
    assert!(matches!(state[1].view, StreamView::Graph { .. }));
}

// The stream carry and the base of a generation (2b «Перенос потока»).

const ANCHOR: [u8; 32] = [0x11; 32];
/// The device of the generation before, whose ops are the base's branches.
const BEFORE: u128 = 9;
/// A device without the owner role.
const NOT_OWNER: u128 = 8;

#[test]
fn carry_op_id_is_the_first_16_bytes_of_the_labelled_hash() {
    let (anchor, stream) = ([0x11; 32], Uuid::from_u128(0x50));
    let mut input = anchor.to_vec();
    input.extend_from_slice(stream.as_bytes());
    let hash = crate::v2::kdf::h(crate::labels::HASH_GENERATION_CARRY, &input);
    assert_eq!(carry_op_id(&anchor, &stream).as_bytes(), &hash[..16]);
    assert_ne!(
        carry_op_id(&[0x12; 32], &stream),
        carry_op_id(&anchor, &stream)
    );
}

fn before(op: u128) -> OpRef {
    OpRef {
        device_id: Uuid::from_u128(BEFORE),
        op_id: Uuid::from_u128(op),
    }
}

/// A base whose stream `STREAM` is a graph with the ops `branches` of the
/// device before, and whose stream `OTHER` has one branch.
fn base_with(branches: &[u128]) -> CheckpointState {
    let branch = |k: usize, op: u128| Branch {
        op: before(op),
        entry: EntryRef {
            chain: ChainId {
                device_id: Uuid::from_u128(BEFORE),
                chain_segment: 1,
            },
            position: k as u64 + 1,
            entry_hash: [0xE0 + k as u8; 32],
        },
    };
    CheckpointState {
        streams: vec![
            StreamState {
                stream_id: STREAM,
                view: StreamView::Graph {
                    branches: branches
                        .iter()
                        .enumerate()
                        .map(|(k, &op)| branch(k, op))
                        .collect(),
                    snapshot: None,
                },
            },
            StreamState {
                stream_id: OTHER,
                view: StreamView::Graph {
                    branches: vec![branch(7, 0xB7)],
                    snapshot: None,
                },
            },
        ],
        ext: Tlv::default(),
    }
}

fn owner(e: &LogEntry) -> bool {
    e.chain.device_id != Uuid::from_u128(NOT_OWNER)
}

fn view_of(state: &CheckpointState) -> BaseView<'_> {
    BaseView {
        anchor: &ANCHOR,
        state,
        owner_signed: &owner,
    }
}

/// The carry of `stream` written by `device`, with `hash`.
fn carry(stream: Uuid, device: u128, hash: u8) -> (EntryRef, LogEntry) {
    let op = carry_op_id(&ANCHOR, &stream).as_u128();
    let e = op_entry(entry::KIND_SNAPSHOT, stream, device, 1, op, &[]);
    (at(&e, hash), e)
}

/// An edit of device 7 over the base branches `over` and the ops `parents`.
fn edit(op: u128, hash: u8, over: &[u128], parents: &[(u128, u128)]) -> (EntryRef, LogEntry) {
    let mut all: Vec<(u128, u128)> = over.iter().map(|&o| (BEFORE, o)).collect();
    all.extend_from_slice(parents);
    let e = op_entry(0x01, STREAM, 7, op as u64 + 1, op, &all);
    (at(&e, hash), e)
}

fn graph_of(state: &CheckpointState, stream: Uuid) -> (Vec<OpRef>, Option<EntryRef>) {
    let s = state
        .streams
        .iter()
        .find(|s| s.stream_id == stream)
        .expect("the stream");
    match &s.view {
        StreamView::Graph { branches, snapshot } => {
            (branches.iter().map(|b| b.op).collect(), *snapshot)
        }
        other => panic!("a graph, not {other:?}"),
    }
}

#[test]
fn an_edit_over_every_base_branch_is_placed_after_the_carry() {
    let base = base_with(&[0xB1, 0xB2]);
    let set = vec![edit(2, 0x10, &[0xB1, 0xB2], &[]), carry(STREAM, 6, 0x40)];
    let order = order_stream(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(hashes(&order.placed), vec![0x40, 0x10]);
    assert!(order.blocked.is_empty());
    let state = compute_state(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(
        graph_of(&state, STREAM),
        (vec![op_of(&set[0].1)], Some(set[1].0))
    );
    // Without the base the parents are of no generation here.
    let order = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&order.blocked), vec![0x10]);
}

#[test]
fn an_edit_over_some_base_branches_is_blocked() {
    let base = base_with(&[0xB1, 0xB2]);
    let set = vec![edit(2, 0x10, &[0xB1], &[]), carry(STREAM, 6, 0x40)];
    let order = order_stream(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(hashes(&order.placed), vec![0x40]);
    assert_eq!(hashes(&order.blocked), vec![0x10]);
    let state = compute_state(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(
        graph_of(&state, STREAM),
        (vec![op_of(&set[1].1)], Some(set[1].0))
    );
    // A base branch named beside an op of this generation: blocked all the
    // same.
    let set = vec![
        edit(3, 0x20, &[0xB2], &[(7, 1)]),
        mk(0x01, STREAM, 1, 0x30, &[]),
        carry(STREAM, 6, 0x40),
    ];
    let order = order_stream(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(hashes(&order.blocked), vec![0x20]);
}

#[test]
fn an_edit_waits_for_the_carry() {
    let base = base_with(&[0xB1, 0xB2]);
    let waiting = vec![
        edit(2, 0x10, &[0xB1, 0xB2], &[]),
        mk(0x01, STREAM, 5, 0x20, &[]),
    ];
    let order = order_stream(&pairs(&waiting), Some(&view_of(&base)));
    assert_eq!(hashes(&order.placed), vec![0x20]);
    assert_eq!(hashes(&order.blocked), vec![0x10]);
    let mut set = waiting.clone();
    set.push(carry(STREAM, 6, 0x40));
    for permuted in permutations(&set) {
        let order = order_stream(&pairs(&permuted), Some(&view_of(&base)));
        assert_eq!(hashes(&order.placed), vec![0x20, 0x40, 0x10]);
        assert!(order.blocked.is_empty());
    }
}

#[test]
fn of_two_carries_the_smaller_hash_is_the_carry() {
    let base = base_with(&[0xB1, 0xB2]);
    let set = vec![
        carry(STREAM, 7, 0x50),
        edit(2, 0x10, &[0xB1, 0xB2], &[]),
        carry(STREAM, 6, 0x30),
    ];
    let expected = compute_state(&pairs(&set), Some(&view_of(&base)));
    // The edge comes from the smaller carry; the other is a root branch.
    let (branches, snapshot) = graph_of(&expected, STREAM);
    let mut want = vec![op_of(&set[1].1), op_of(&set[0].1)];
    want.sort();
    assert_eq!(branches, want);
    assert_eq!(snapshot, Some(set[0].0), "the last placed snapshot");
    for permuted in permutations(&set) {
        let order = order_stream(&pairs(&permuted), Some(&view_of(&base)));
        assert_eq!(hashes(&order.placed), vec![0x30, 0x10, 0x50]);
        assert_eq!(
            compute_state(&pairs(&permuted), Some(&view_of(&base))),
            expected
        );
    }
}

#[test]
fn a_carry_by_a_non_owner_is_a_plain_branch() {
    let base = base_with(&[0xB1, 0xB2]);
    let set = vec![
        edit(2, 0x10, &[0xB1, 0xB2], &[]),
        carry(STREAM, NOT_OWNER, 0x40),
    ];
    let order = order_stream(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(hashes(&order.placed), vec![0x40]);
    assert_eq!(hashes(&order.blocked), vec![0x10]);
    let state = compute_state(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(
        graph_of(&state, STREAM),
        (vec![op_of(&set[1].1)], Some(set[1].0))
    );
}

#[test]
fn a_base_stream_without_branches_resolves_no_parent() {
    let set = vec![edit(2, 0x10, &[0xB1], &[]), carry(STREAM, 6, 0x40)];
    let unresolved = order_stream(&pairs(&set), None);
    assert_eq!(hashes(&unresolved.blocked), vec![0x10]);
    // A base stream of mode 0x02, and a graph reduced to a snapshot.
    let mut vector = base_with(&[]);
    vector.streams[0].view = StreamView::VersionVector {
        heads: vec![EntryRef {
            chain: ChainId {
                device_id: Uuid::from_u128(BEFORE),
                chain_segment: 1,
            },
            position: 1,
            entry_hash: [0xE0; 32],
        }],
    };
    let mut snapshot = base_with(&[]);
    snapshot.streams[0].view = StreamView::Graph {
        branches: vec![],
        snapshot: Some(EntryRef {
            chain: ChainId {
                device_id: Uuid::from_u128(BEFORE),
                chain_segment: 1,
            },
            position: 1,
            entry_hash: [0xE0; 32],
        }),
    };
    for base in [vector, snapshot] {
        // The parent of the generation before is not resolved by the base:
        // the edit waits for it as in 2a, no edge comes from the carry.
        let order = order_stream(&pairs(&set), Some(&view_of(&base)));
        assert_eq!(order, unresolved);
        assert_eq!(
            compute_state(&pairs(&set), Some(&view_of(&base))),
            compute_state(&pairs(&set), None)
        );
    }
}

#[test]
fn a_base_stream_without_a_carry_is_absent() {
    let base = base_with(&[0xB1, 0xB2]);
    let set = vec![mk(0x01, OTHER, 1, 0x10, &[])];
    let state = compute_state(&pairs(&set), Some(&view_of(&base)));
    assert_eq!(
        state
            .streams
            .iter()
            .map(|s| s.stream_id)
            .collect::<Vec<_>>(),
        vec![OTHER]
    );
    assert_eq!(
        compute_state(&[], Some(&view_of(&base))),
        CheckpointState::default()
    );
}

/// Six entries over a base of two branches: two carries, a carry by a
/// device without the role, an edit over every base branch, one over a part
/// of them, and a child of the first edit.
fn carried_set() -> Vec<(EntryRef, LogEntry)> {
    vec![
        carry(STREAM, 7, 0x50),
        edit(2, 0x10, &[0xB1, 0xB2], &[]),
        carry(STREAM, 6, 0x30),
        carry(STREAM, NOT_OWNER, 0x60),
        edit(3, 0x20, &[0xB2], &[]),
        mk(0x01, STREAM, 4, 0x40, &[(7, 2)]),
    ]
}

#[test]
fn state_size_with_a_base_matches_the_encoding() {
    let base = base_with(&[0xB1, 0xB2]);
    let view = view_of(&base);
    let set = carried_set();
    let all = permutations(&set);
    assert_eq!(all.len(), 720);
    for permuted in all {
        let mut size = StateSize::with_base(ANCHOR, &base);
        for n in 1..=permuted.len() {
            let (r, e) = &permuted[n - 1];
            let total = size.add(*r, e, owner(e));
            let encoded = compute_state(&pairs(&permuted[..n]), Some(&view))
                .encode()
                .unwrap()
                .len() as u64;
            assert_eq!(
                total,
                encoded,
                "{:?}",
                hashes(&permuted[..n].iter().map(|p| p.0).collect::<Vec<_>>())
            );
        }
    }
}

#[test]
fn the_same_set_and_base_give_the_same_state_in_any_order() {
    let base = base_with(&[0xB1, 0xB2]);
    let view = view_of(&base);
    let set = carried_set();
    let expected = compute_state(&pairs(&set), Some(&view));
    let (branches, snapshot) = graph_of(&expected, STREAM);
    // The child of the edit over the carry, the larger carry and the one
    // without the role; the partial edit is not placed.
    let mut want = vec![op_of(&set[5].1), op_of(&set[0].1), op_of(&set[3].1)];
    want.sort();
    assert_eq!(branches, want);
    assert!(snapshot.is_some());
    for permuted in permutations(&set) {
        assert_eq!(compute_state(&pairs(&permuted), Some(&view)), expected);
    }
}

#[test]
fn a_base_op_is_one_of_the_base_branches() {
    let base = base_with(&[0xB1, 0xB2]);
    assert!(is_base_op(&base, &before(0xB1)));
    assert!(is_base_op(&base, &before(0xB7)));
    assert!(!is_base_op(&base, &before(0xB3)));
    assert!(!is_base_op(&CheckpointState::default(), &before(0xB1)));
}
