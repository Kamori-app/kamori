//! The order of a stream and the open state of a checkpoint (document 2a,
//! «Порядок и причинная история», «Контрольная точка»): functions of the set
//! of entries, computed the same way by every client and the server.

use uuid::Uuid;

use super::checkpoint::{Branch, CheckpointState, StreamState, StreamView};
use super::entry::{self, EntryRef, LogEntry, OpRef, Section};
use super::keys::{Keys, chain_key, index_key, op_key, uuid_key};
use crate::v2::error::ErrorCode;
use crate::v2::tlv::Tlv;

/// The entries of one stream in the order they apply, and those that do not
/// stand in it (`blocked-causal-history`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamOrder {
    pub placed: Vec<EntryRef>,
    pub blocked: Vec<EntryRef>,
}

/// Whether an entry is a node of the stream graph: kinds `0x01` and `0x03`,
/// unless a newer writer made it (2b M-4: as an unknown ordinary kind).
fn in_graph(entry: &LogEntry) -> bool {
    matches!(
        entry.content_kind,
        entry::KIND_OPERATION | entry::KIND_SNAPSHOT
    ) && !by_a_newer_writer(entry)
}

/// A newer writer's entry for the state of a checkpoint: any critical `ext`
/// tag, or an ordinary entry with an `aead_suite` other than `0x01`.
///
/// Frozen: the state is inside the signed `state_sha256`, so every version
/// must compute it alike. It must never narrow, and it does not follow
/// `LogEntry::needs_newer_version`, which may change with the format.
fn by_a_newer_writer(entry: &LogEntry) -> bool {
    entry.ext.has_critical()
        || matches!(&entry.section,
            Section::Ordinary(s) if s.aead_suite != entry::AEAD_SUITE_XCHACHA20_POLY1305)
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
    // The same entry given twice is one node.
    let mut nodes: Vec<usize> = Vec::new();
    for i in by_hash.values() {
        if nodes
            .last()
            .is_none_or(|&last| entries[last].0.entry_hash != entries[i].0.entry_hash)
        {
            nodes.push(i);
        }
    }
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
                Some(best)
                    if (entries[best].0.position, r.entry_hash)
                        >= (r.position, entries[best].0.entry_hash) => {}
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

/// The count of `streams` and the empty `ext`.
const STATE_FRAME: u64 = 4 + 4;

/// What the place of one graph entry depends on.
#[derive(Clone)]
struct Node {
    hash: [u8; 32],
    op: OpRef,
    parents: Vec<OpRef>,
    snapshot: bool,
}

/// The placed part of a graph stream, kept as nodes arrive: Kahn's set
/// without its order, which the size does not need.
#[derive(Clone, Default)]
struct Graph {
    /// Each operation's node: the smallest hash.
    ops: Keys,
    placed: Keys,
    /// Operations that are a parent of a placed node.
    parented: Keys,
    /// Per node, the parents it still waits for.
    waiting: Vec<usize>,
    /// Per operation not placed yet, the nodes that wait for it.
    slots: Keys,
    waiters: Vec<Vec<usize>>,
    branches: u64,
    snapshots: u64,
}

impl Graph {
    /// Adds node `n`; false when it is a second node of an operation with a
    /// smaller hash than the first, so that the graph must be built again.
    fn add(&mut self, nodes: &[Node], n: usize) -> bool {
        let key = op_key(&nodes[n].op);
        if let Some(first) = self.ops.get(&key) {
            return nodes[n].hash >= nodes[first].hash;
        }
        self.ops.insert(key, n);
        if self.waiting.len() <= n {
            self.waiting.resize(n + 1, 0);
        }
        for parent in &nodes[n].parents {
            let parent = op_key(parent);
            if self.placed.get(&parent).is_none() {
                self.waiting[n] += 1;
                let slot = self.slots.get(&parent).unwrap_or_else(|| {
                    self.slots.insert(parent, self.waiters.len());
                    self.waiters.push(Vec::new());
                    self.waiters.len() - 1
                });
                self.waiters[slot].push(n);
            }
        }
        if self.waiting[n] == 0 {
            self.place(nodes, n);
        }
        true
    }

    fn place(&mut self, nodes: &[Node], n: usize) {
        let mut work = vec![n];
        while let Some(n) = work.pop() {
            let key = op_key(&nodes[n].op);
            self.placed.insert(key.clone(), n);
            // A node is a branch until a placed node names it.
            self.branches += 1;
            self.snapshots += u64::from(nodes[n].snapshot);
            for parent in &nodes[n].parents {
                if self.parented.insert(op_key(parent), 0).is_none() {
                    self.branches -= 1;
                }
            }
            if let Some(slot) = self.slots.get(&key) {
                for waiter in std::mem::take(&mut self.waiters[slot]) {
                    self.waiting[waiter] -= 1;
                    if self.waiting[waiter] == 0 {
                        work.push(waiter);
                    }
                }
            }
        }
    }
}

/// One stream of `StateSize`.
#[derive(Clone, Default)]
struct SizedStream {
    /// The chains of its entries: the heads of a version vector.
    chains: Keys,
    version_vector: bool,
    nodes: Vec<Node>,
    graph: Graph,
    len: u64,
}

impl SizedStream {
    /// Adds an entry; whether its chain is new to the stream.
    fn add(&mut self, entry_ref: &EntryRef, entry: &LogEntry) -> bool {
        let new_chain = self.chains.insert(chain_key(&entry_ref.chain), 0).is_none();
        if !in_graph(entry) && !self.version_vector {
            // For good: what the graph kept is no longer needed.
            self.version_vector = true;
            self.nodes = Vec::new();
            self.graph = Graph::default();
        }
        if !self.version_vector {
            self.nodes.push(Node {
                hash: entry_ref.entry_hash,
                op: op_of(entry),
                parents: parents_of(entry).to_vec(),
                snapshot: entry.content_kind == entry::KIND_SNAPSHOT,
            });
            if !self.graph.add(&self.nodes, self.nodes.len() - 1) {
                self.rebuild();
            }
        }
        self.measure();
        new_chain
    }

    /// The graph again from its nodes: in hash order, the first node of
    /// each operation wins.
    fn rebuild(&mut self) {
        self.graph = Graph::default();
        let mut by_hash = Keys::default();
        for (n, node) in self.nodes.iter().enumerate() {
            let mut key = node.hash.to_vec();
            key.extend_from_slice(&index_key(n));
            by_hash.insert(key, n);
        }
        for n in by_hash.values() {
            self.graph.add(&self.nodes, n);
        }
    }

    fn measure(&mut self) {
        // The encoded stream: id, mode, then its view (`stream_len`).
        self.len = 16
            + 1
            + if self.version_vector {
                4 + 64 * self.chains.len() as u64
            } else {
                4 + 96 * self.graph.branches + 1 + if self.graph.snapshots > 0 { 64 } else { 0 }
            };
    }
}

/// The size of the state of the next checkpoint, kept as entries arrive. An
/// entry changes only its own stream; a graph stream places it among what is
/// placed already, and a version-vector stream keeps only its chains, so an
/// entry costs the work of its own parents.
#[derive(Clone, Default)]
pub struct StateSize {
    by_stream: Keys,
    streams: Vec<SizedStream>,
    sum: u64,
}

impl StateSize {
    /// Adds an entry unless the state would then be longer than `limit`
    /// (`space_state_full`, 2a «Контрольная точка»); a refused entry leaves
    /// no trace. Undoing costs the touched stream once, on refusal only.
    pub fn add_within(
        &mut self,
        entry_ref: EntryRef,
        entry: &LogEntry,
        limit: u64,
    ) -> Result<u64, ErrorCode> {
        let Some(stream_id) = stream_of(entry) else {
            return Ok(self.total());
        };
        let key = uuid_key(&stream_id);
        let (at, created) = match self.by_stream.get(&key) {
            Some(at) => (at, false),
            None => {
                self.by_stream.insert(key.clone(), self.streams.len());
                self.streams.push(SizedStream::default());
                (self.streams.len() - 1, true)
            }
        };
        let stream = &mut self.streams[at];
        let switching = !in_graph(entry) && !stream.version_vector;
        let backup = switching.then(|| stream.clone());
        let before = stream.len;
        let new_chain = stream.add(&entry_ref, entry);
        let total = STATE_FRAME + self.sum - before + stream.len;
        if total <= limit {
            self.sum = self.sum - before + stream.len;
            return Ok(total);
        }
        if created {
            self.by_stream.remove(&key);
            self.streams.pop();
        } else if let Some(backup) = backup {
            *stream = backup;
        } else {
            if new_chain {
                stream.chains.remove(&chain_key(&entry_ref.chain));
            }
            if !stream.version_vector {
                stream.nodes.pop();
                stream.rebuild();
            }
            stream.measure();
        }
        Err(ErrorCode::SpaceStateFull)
    }

    /// Adds an entry and returns the new total. An entry without an ordinary
    /// section does not change the state.
    pub fn add(&mut self, entry_ref: EntryRef, entry: &LogEntry) -> u64 {
        if let Some(stream_id) = stream_of(entry) {
            let key = uuid_key(&stream_id);
            let at = match self.by_stream.get(&key) {
                Some(at) => at,
                None => {
                    self.by_stream.insert(key, self.streams.len());
                    self.streams.push(SizedStream::default());
                    self.streams.len() - 1
                }
            };
            let stream = &mut self.streams[at];
            let before = stream.len;
            stream.add(&entry_ref, entry);
            self.sum = self.sum - before + stream.len;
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
