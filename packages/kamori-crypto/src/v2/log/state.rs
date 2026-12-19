//! The order of a stream and the open state of a checkpoint (document 2a,
//! «Порядок и причинная история», «Контрольная точка»): functions of the set
//! of entries, computed the same way by every client and the server.

use uuid::Uuid;

use super::checkpoint::{Branch, CheckpointState, StreamState, StreamView};
use super::entry::{self, EntryRef, LogEntry, OpRef, Section};
use super::keys::{Keys, chain_key, index_key, op_key, uuid_key};
use crate::v2::tlv::Tlv;

/// The entries of one stream in the order they apply, and those that do not
/// stand in it (`blocked-causal-history`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamOrder {
    pub placed: Vec<EntryRef>,
    pub blocked: Vec<EntryRef>,
}

/// Whether an entry is a node of the stream graph: kinds `0x01` and `0x03`.
fn in_graph(entry: &LogEntry) -> bool {
    matches!(
        entry.content_kind,
        entry::KIND_OPERATION | entry::KIND_SNAPSHOT
    )
}

fn op_of(entry: &LogEntry) -> OpRef {
    OpRef {
        device_id: entry.chain.device_id,
        op_id: entry.op_id,
    }
}

fn stream_of(entry: &LogEntry) -> Option<Uuid> {
    match &entry.section {
        Section::Ordinary(section) => Some(section.stream_id),
        _ => None,
    }
}

fn parents_of(entry: &LogEntry) -> &[OpRef] {
    match &entry.section {
        Section::Ordinary(section) => &section.parents,
        _ => &[],
    }
}

/// The order of the entries of one stream (2a «Порядок и причинная
/// история»): Kahn's algorithm over the placed entries, the ready entry with
/// the smallest `entry_hash` first. An entry is not placed when a parent is
/// missing, of another stream or in a cycle, nor are its descendants; nor is
/// a second entry of one operation. Only kinds `0x01` and `0x03` are nodes;
/// other entries are left out of both lists.
pub fn order_stream(entries: &[(EntryRef, &LogEntry)]) -> StreamOrder {
    let (placed, blocked) = order_indices(entries);
    StreamOrder {
        placed: placed.iter().map(|&i| entries[i].0).collect(),
        blocked: blocked.iter().map(|&i| entries[i].0).collect(),
    }
}

/// `order_stream` as positions in `entries`.
fn order_indices(entries: &[(EntryRef, &LogEntry)]) -> (Vec<usize>, Vec<usize>) {
    // The nodes in `entry_hash` order, ties in the order given.
    let mut by_hash = Keys::default();
    for (i, (r, e)) in entries.iter().enumerate() {
        if in_graph(e) && stream_of(e).is_some() {
            let mut key = r.entry_hash.to_vec();
            key.extend_from_slice(&index_key(i));
            by_hash.insert(key, i);
        }
    }
    let nodes = by_hash.values();
    // One node per operation: a second entry of the same op id (the larger
    // hash) is not placed.
    let mut by_op = Keys::default();
    let mut never = vec![false; nodes.len()];
    for (n, &i) in nodes.iter().enumerate() {
        let key = op_key(&op_of(entries[i].1));
        if by_op.get(&key).is_some() {
            never[n] = true;
        } else {
            by_op.insert(key, n);
        }
    }
    let mut waiting = vec![0usize; nodes.len()];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (n, &i) in nodes.iter().enumerate() {
        let e = entries[i].1;
        for parent in parents_of(e) {
            match by_op.get(&op_key(parent)) {
                Some(p) if stream_of(entries[nodes[p]].1) == stream_of(e) => {
                    waiting[n] += 1;
                    children[p].push(n);
                }
                _ => never[n] = true,
            }
        }
    }
    // Nodes are in hash order, so the smallest ready position is the
    // smallest ready hash.
    let mut ready = Keys::default();
    for n in 0..nodes.len() {
        if waiting[n] == 0 && !never[n] {
            ready.insert(index_key(n), n);
        }
    }
    let mut is_placed = vec![false; nodes.len()];
    let mut placed = Vec::new();
    while let Some(n) = ready.pop_first() {
        is_placed[n] = true;
        placed.push(nodes[n]);
        for &child in &children[n] {
            waiting[child] -= 1;
            if waiting[child] == 0 && !never[child] {
                ready.insert(index_key(child), child);
            }
        }
    }
    let blocked = (0..nodes.len())
        .filter(|&n| !is_placed[n])
        .map(|n| nodes[n])
        .collect();
    (placed, blocked)
}

/// The state of one stream's entries (2a «Контрольная точка», `state`).
fn stream_state(stream_id: Uuid, entries: &[(EntryRef, &LogEntry)]) -> StreamState {
    // A stream with an entry of another kind is a version vector: per chain,
    // the entry of the highest position (a decision of the plan, 2a leaves
    // `heads` open).
    if entries.iter().any(|(_, e)| !in_graph(e)) {
        let mut heads = Keys::default();
        for (i, (r, _)) in entries.iter().enumerate() {
            let key = chain_key(&r.chain);
            match heads.get(&key) {
                Some(best) if entries[best].0.position >= r.position => {}
                _ => {
                    heads.insert(key, i);
                }
            }
        }
        return StreamState {
            stream_id,
            view: StreamView::VersionVector {
                heads: heads.values().iter().map(|&i| entries[i].0).collect(),
            },
        };
    }
    let (placed, _) = order_indices(entries);
    let mut parents = Keys::default();
    for &i in &placed {
        for parent in parents_of(entries[i].1) {
            parents.insert(op_key(parent), 0);
        }
    }
    let mut branches = Keys::default();
    for &i in &placed {
        let key = op_key(&op_of(entries[i].1));
        if parents.get(&key).is_none() {
            branches.insert(key, i);
        }
    }
    let snapshot = placed
        .iter()
        .rev()
        .find(|&&i| entries[i].1.content_kind == entry::KIND_SNAPSHOT)
        .map(|&i| entries[i].0);
    StreamState {
        stream_id,
        view: StreamView::Graph {
            branches: branches
                .values()
                .iter()
                .map(|&i| Branch {
                    op: op_of(entries[i].1),
                    entry: entries[i].0,
                })
                .collect(),
            snapshot,
        },
    }
}

/// The open state of a checkpoint over `set`, already filtered by the rules
/// of application: every stream with an ordinary entry in the set, by id.
pub fn compute_state(set: &[(EntryRef, &LogEntry)]) -> CheckpointState {
    let mut by_stream = Keys::default();
    let mut streams: Vec<(Uuid, Vec<(EntryRef, &LogEntry)>)> = Vec::new();
    for (r, e) in set {
        if let Some(stream_id) = stream_of(e) {
            let key = uuid_key(&stream_id);
            let at = by_stream.get(&key).unwrap_or_else(|| {
                by_stream.insert(key, streams.len());
                streams.push((stream_id, Vec::new()));
                streams.len() - 1
            });
            streams[at].1.push((*r, e));
        }
    }
    CheckpointState {
        streams: by_stream
            .values()
            .iter()
            .map(|&at| stream_state(streams[at].0, &streams[at].1))
            .collect(),
        ext: Tlv::default(),
    }
}

/// The encoded length of one stream of the state.
fn stream_len(stream: &StreamState) -> u64 {
    let view = match &stream.view {
        // branches: count, then device ‖ op ‖ entry_ref; snapshot: flag ‖ ref.
        StreamView::Graph { branches, snapshot } => {
            4 + 96 * branches.len() as u64 + 1 + if snapshot.is_some() { 64 } else { 0 }
        }
        StreamView::VersionVector { heads } => 4 + 64 * heads.len() as u64,
    };
    16 + 1 + view
}

/// The count of `streams` and the empty `ext`.
const STATE_FRAME: u64 = 4 + 4;

/// The entries of one stream and the encoded length of its state.
struct SizedStream {
    id: Uuid,
    entries: Vec<(EntryRef, LogEntry)>,
    len: u64,
}

/// The size of the state of the next checkpoint, kept as entries arrive: an
/// entry changes only its own stream, so only that stream is computed again.
#[derive(Default)]
pub struct StateSize {
    by_stream: Keys,
    streams: Vec<SizedStream>,
    sum: u64,
}

impl StateSize {
    /// Adds an entry and returns the new total. An entry without an ordinary
    /// section does not change the state.
    pub fn add(&mut self, entry_ref: EntryRef, entry: &LogEntry) -> u64 {
        if let Some(stream_id) = stream_of(entry) {
            let key = uuid_key(&stream_id);
            let at = match self.by_stream.get(&key) {
                Some(at) => at,
                None => {
                    self.by_stream.insert(key, self.streams.len());
                    self.streams.push(SizedStream {
                        id: stream_id,
                        entries: Vec::new(),
                        len: 0,
                    });
                    self.streams.len() - 1
                }
            };
            let stream = &mut self.streams[at];
            stream.entries.push((entry_ref, entry.clone()));
            let pairs: Vec<(EntryRef, &LogEntry)> =
                stream.entries.iter().map(|(r, e)| (*r, e)).collect();
            let len = stream_len(&stream_state(stream.id, &pairs));
            self.sum = self.sum - stream.len + len;
            stream.len = len;
        }
        self.total()
    }

    /// The length of the encoded state.
    pub fn total(&self) -> u64 {
        STATE_FRAME + self.sum
    }
}

#[cfg(test)]
mod tests;
