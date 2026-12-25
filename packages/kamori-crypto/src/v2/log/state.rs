//! The order of a stream and the open state of a checkpoint (document 2a,
//! «Порядок и причинная история», «Контрольная точка»): functions of the set
//! of entries, computed the same way by every client and the server.

use uuid::Uuid;

use super::checkpoint::{Branch, CheckpointState, STATE_FRAME, StreamState, StreamView};
use super::entry::{self, EntryRef, LogEntry, OpRef, Section};
use super::keys::{Keys, chain_key, index_key, op_key, uuid_key};
use crate::labels;
use crate::v2::error::ErrorCode;
use crate::v2::kdf;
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

pub(crate) fn stream_of(entry: &LogEntry) -> Option<Uuid> {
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

/// The `op_id` of the carry of `stream_id` into the generation of `anchor`
/// (2b «Перенос потока»): the first 16 bytes of
/// `H(HASH_GENERATION_CARRY, anchor ‖ stream_id)`.
pub fn carry_op_id(anchor: &[u8; 32], stream_id: &Uuid) -> Uuid {
    let mut input = anchor.to_vec();
    input.extend_from_slice(stream_id.as_bytes());
    let hash = kdf::h(labels::HASH_GENERATION_CARRY, &input);
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash[..16]);
    Uuid::from_bytes(id)
}

/// The base of a generation after the first, as the state of its
/// checkpoints reads it (2b «Перенос потока»).
pub struct BaseView<'a> {
    /// The generation's `anchor`.
    pub anchor: &'a [u8; 32],
    /// The state of the last checkpoint of the generation before.
    pub state: &'a CheckpointState,
    /// Whether the author of an entry has the owner role in the manifest
    /// its header names (in the own store, as the main branch reads it).
    pub owner_signed: &'a dyn Fn(&LogEntry) -> bool,
}

/// Whether `op` is the key of a branch of any stream of the base `base`:
/// an entry of the generation with it is refused (`log_op_id_conflict`).
pub fn is_base_op(base: &CheckpointState, op: &OpRef) -> bool {
    base.streams.iter().any(|s| match &s.view {
        StreamView::Graph { branches, .. } => branches.iter().any(|b| b.op == *op),
        StreamView::VersionVector { .. } => false,
    })
}

/// The branches of a base, in one index: each graph stream's count of
/// branches (key: the stream), each branch by its stream and op (key:
/// stream ‖ op) and by its op alone (key: op). The keys differ in length.
#[derive(Clone, Debug)]
pub(crate) struct BaseBranches {
    anchor: [u8; 32],
    keys: Keys,
}

/// How the parents of an entry meet the branches of its stream in the base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Over {
    /// No base branch among them.
    None,
    /// Every base branch: one edge from the carry stands for them.
    All,
    /// A part: the entry is not placed.
    Part,
}

impl BaseBranches {
    pub(crate) fn new(anchor: [u8; 32], state: &CheckpointState) -> BaseBranches {
        let mut keys = Keys::default();
        for s in &state.streams {
            let StreamView::Graph { branches, .. } = &s.view else {
                continue;
            };
            let mut count = 0;
            for b in branches {
                let mut key = uuid_key(&s.stream_id);
                key.extend_from_slice(&op_key(&b.op));
                if keys.insert(key, 0).is_none() {
                    count += 1;
                }
                keys.insert(op_key(&b.op), 0);
            }
            keys.insert(uuid_key(&s.stream_id), count);
        }
        BaseBranches { anchor, keys }
    }

    /// `op` is a branch of some stream of the base.
    pub(crate) fn is_op(&self, op: &OpRef) -> bool {
        self.keys.get(&op_key(op)).is_some()
    }

    fn is_branch(&self, stream: &Uuid, op: &OpRef) -> bool {
        let mut key = uuid_key(stream);
        key.extend_from_slice(&op_key(op));
        self.keys.get(&key).is_some()
    }

    /// The parents of `entry` that are not branches of its stream in the
    /// base, and how the others meet them.
    pub(crate) fn split(&self, entry: &LogEntry) -> (Vec<OpRef>, Over) {
        let Some(stream) = stream_of(entry) else {
            return (Vec::new(), Over::None);
        };
        let mut named = 0;
        let mut others = Vec::new();
        for p in parents_of(entry) {
            if self.is_branch(&stream, p) {
                named += 1;
            } else {
                others.push(*p);
            }
        }
        // `parents` are canonical: ascending, each once.
        let over = match named {
            0 => Over::None,
            n if Some(n) == self.keys.get(&uuid_key(&stream)) => Over::All,
            _ => Over::Part,
        };
        (others, over)
    }

    /// `entry` has the shape of its stream's carry: a snapshot without
    /// parents, of `carry_op_id`, whose op is no base branch. The author's
    /// role is the caller's to add.
    pub(crate) fn carry_shape(&self, entry: &LogEntry) -> bool {
        entry.content_kind == entry::KIND_SNAPSHOT
            && in_graph(entry)
            && parents_of(entry).is_empty()
            && stream_of(entry).is_some_and(|s| entry.op_id == carry_op_id(&self.anchor, &s))
            && !self.is_op(&op_of(entry))
    }
}

/// A [`BaseView`] with the branches of its state in one index, which a caller
/// that reads the base more than once keeps.
pub(crate) struct Resolver<'a> {
    pub(crate) branches: &'a BaseBranches,
    pub(crate) owner_signed: &'a dyn Fn(&LogEntry) -> bool,
}

impl BaseView<'_> {
    /// `f` with the branches of `view` in one index.
    pub(crate) fn resolved<T>(
        view: Option<&BaseView<'_>>,
        f: impl FnOnce(Option<&Resolver<'_>>) -> T,
    ) -> T {
        let Some(v) = view else { return f(None) };
        f(Some(&Resolver {
            branches: &BaseBranches::new(*v.anchor, v.state),
            owner_signed: v.owner_signed,
        }))
    }
}

/// The key of a parent never placed: an edit over every base branch whose
/// carry has not come.
const NO_CARRY: &[u8] = &[];

/// The parents node `entry` waits for, as op keys, given the carry of its
/// stream; `None` when it is never placed (an op of the base, or over a
/// part of its branches).
fn wanted(
    parents: &[OpRef],
    over: Over,
    base_op: bool,
    carry: Option<&OpRef>,
) -> Option<Vec<Vec<u8>>> {
    if base_op || over == Over::Part {
        return None;
    }
    let mut keys: Vec<Vec<u8>> = parents.iter().map(op_key).collect();
    if over == Over::All {
        keys.push(carry.map_or_else(|| NO_CARRY.to_vec(), op_key));
    }
    Some(keys)
}

/// The order of the entries of one stream (2a «Порядок и причинная
/// история»): Kahn's algorithm over the placed entries, the ready entry with
/// the smallest `entry_hash` first. An entry is not placed when a parent is
/// missing, of another stream or in a cycle, nor are its descendants; nor is
/// a second entry of one operation. Only kinds `0x01` and `0x03` are nodes;
/// other entries are left out of both lists.
///
/// From generation 2 on, `base` resolves the parents that are branches of
/// the stream in the base (2b «Перенос потока»): all of them together are
/// one edge from the stream's carry (the entry waits while there is none),
/// a part of them is not placed; an entry whose op is a base branch is not
/// placed either.
pub fn order_stream(entries: &[(EntryRef, &LogEntry)], base: Option<&BaseView<'_>>) -> StreamOrder {
    BaseView::resolved(base, |base| order_resolved(entries, base))
}

/// [`order_stream`] over a base whose branches are at hand.
pub(crate) fn order_resolved(
    entries: &[(EntryRef, &LogEntry)],
    base: Option<&Resolver<'_>>,
) -> StreamOrder {
    let ordered = order_indices(entries, base);
    StreamOrder {
        placed: ordered.placed.iter().map(|&i| entries[i].0).collect(),
        blocked: ordered.blocked.iter().map(|&i| entries[i].0).collect(),
    }
}

/// `order_stream` as positions in `entries`, with the parents each placed
/// entry stands on (op keys, the carry for the base branches).
struct Ordered {
    placed: Vec<usize>,
    blocked: Vec<usize>,
    /// By position in `entries`: the parents of a placed entry.
    parents: Vec<Vec<Vec<u8>>>,
}

fn order_indices(entries: &[(EntryRef, &LogEntry)], base: Option<&Resolver<'_>>) -> Ordered {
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
    // The carry of each stream: of the entries of its shape by an owner,
    // the smallest hash that holds its operation.
    let mut carries = Keys::default();
    if let Some(b) = base {
        for (n, &i) in nodes.iter().enumerate() {
            let e = entries[i].1;
            if !never[n]
                && b.branches.carry_shape(e)
                && (b.owner_signed)(e)
                && let Some(stream) = stream_of(e)
            {
                let key = uuid_key(&stream);
                if carries.get(&key).is_none() {
                    carries.insert(key, n);
                }
            }
        }
    }
    let mut parents = vec![Vec::new(); entries.len()];
    let mut waiting = vec![0usize; nodes.len()];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (n, &i) in nodes.iter().enumerate() {
        let e = entries[i].1;
        let wants = match base {
            None => Some(parents_of(e).iter().map(op_key).collect()),
            Some(b) => {
                let (others, over) = b.branches.split(e);
                let carry = stream_of(e)
                    .and_then(|s| carries.get(&uuid_key(&s)))
                    .map(|c| op_of(entries[nodes[c]].1));
                wanted(&others, over, b.branches.is_op(&op_of(e)), carry.as_ref())
            }
        };
        let Some(wants) = wants else {
            never[n] = true;
            continue;
        };
        for parent in &wants {
            match by_op.get(parent) {
                Some(p) if stream_of(entries[nodes[p]].1) == stream_of(e) => {
                    waiting[n] += 1;
                    children[p].push(n);
                }
                _ => never[n] = true,
            }
        }
        parents[i] = wants;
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
    Ordered {
        placed,
        blocked,
        parents,
    }
}

/// The state of one stream's entries (2a «Контрольная точка», `state`).
pub(crate) fn stream_state(
    stream_id: Uuid,
    entries: &[(EntryRef, &LogEntry)],
    base: Option<&Resolver<'_>>,
) -> StreamState {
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
    let ordered = order_indices(entries, base);
    let mut parents = Keys::default();
    for &i in &ordered.placed {
        for parent in &ordered.parents[i] {
            parents.insert(parent.clone(), 0);
        }
    }
    let mut branches = Keys::default();
    for &i in &ordered.placed {
        let key = op_key(&op_of(entries[i].1));
        if parents.get(&key).is_none() {
            branches.insert(key, i);
        }
    }
    let snapshot = ordered
        .placed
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
/// From generation 2 on, with the `base` of the generation: a stream of the
/// base without an entry in the set is not in it.
pub fn compute_state(
    set: &[(EntryRef, &LogEntry)],
    base: Option<&BaseView<'_>>,
) -> CheckpointState {
    BaseView::resolved(base, |base| state_resolved(set, base))
}

fn state_resolved(set: &[(EntryRef, &LogEntry)], base: Option<&Resolver<'_>>) -> CheckpointState {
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
            .map(|&at| stream_state(streams[at].0, &streams[at].1, base))
            .collect(),
        ext: Tlv::default(),
    }
}

/// What the place of one graph entry depends on.
#[derive(Clone, Debug)]
struct Node {
    hash: [u8; 32],
    op: OpRef,
    /// Its parents that are not branches of its stream in the base.
    parents: Vec<OpRef>,
    /// How its parents meet the base branches of its stream.
    over: Over,
    /// Its op is a branch of the base.
    base_op: bool,
    /// The shape of its stream's carry, by an owner.
    carry: bool,
    snapshot: bool,
}

/// The placed part of a graph stream, kept as nodes arrive: Kahn's set
/// without its order, which the size does not need.
#[derive(Clone, Debug, Default)]
struct Graph {
    /// Each operation's node: the smallest hash.
    ops: Keys,
    placed: Keys,
    /// Operations that are a parent of a placed node.
    parented: Keys,
    /// Per node, the parents it waits for, as op keys (`None`: never
    /// placed), and how many of them it still waits for.
    wants: Vec<Option<Vec<Vec<u8>>>>,
    waiting: Vec<usize>,
    /// Per operation not placed yet, the nodes that wait for it.
    slots: Keys,
    waiters: Vec<Vec<usize>>,
    branches: u64,
    snapshots: u64,
}

impl Graph {
    /// Adds node `n` under the stream's `carry`; false when it is a second
    /// node of an operation with a smaller hash than the first, so that the
    /// graph must be built again.
    fn add(&mut self, nodes: &[Node], n: usize, carry: Option<usize>) -> bool {
        let key = op_key(&nodes[n].op);
        if let Some(first) = self.ops.get(&key) {
            return nodes[n].hash >= nodes[first].hash;
        }
        self.ops.insert(key, n);
        if self.waiting.len() <= n {
            self.waiting.resize(n + 1, 0);
            self.wants.resize(n + 1, None);
        }
        let node = &nodes[n];
        let carry = carry.map(|c| nodes[c].op);
        let Some(wants) = wanted(&node.parents, node.over, node.base_op, carry.as_ref()) else {
            // Never placed.
            self.waiting[n] = 1;
            return true;
        };
        for parent in &wants {
            if self.placed.get(parent).is_none() {
                self.waiting[n] += 1;
                let slot = self.slots.get(parent).unwrap_or_else(|| {
                    self.slots.insert(parent.clone(), self.waiters.len());
                    self.waiters.push(Vec::new());
                    self.waiters.len() - 1
                });
                self.waiters[slot].push(n);
            }
        }
        self.wants[n] = Some(wants);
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
            for parent in self.wants[n].iter().flatten() {
                if self.parented.insert(parent.clone(), 0).is_none() {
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
#[derive(Clone, Debug, Default)]
struct SizedStream {
    /// The chains of its entries: the heads of a version vector.
    chains: Keys,
    version_vector: bool,
    nodes: Vec<Node>,
    /// The node that is the stream's carry.
    carry: Option<usize>,
    graph: Graph,
    len: u64,
}

impl SizedStream {
    /// Adds an entry; whether its chain is new to the stream.
    fn add(
        &mut self,
        entry_ref: &EntryRef,
        entry: &LogEntry,
        owner_signed: bool,
        base: Option<&BaseBranches>,
    ) -> bool {
        let new_chain = self.chains.insert(chain_key(&entry_ref.chain), 0).is_none();
        if !in_graph(entry) && !self.version_vector {
            // For good: what the graph kept is no longer needed.
            self.version_vector = true;
            self.nodes = Vec::new();
            self.carry = None;
            self.graph = Graph::default();
        }
        if !self.version_vector {
            let (parents, over) = match base {
                Some(b) => b.split(entry),
                None => (parents_of(entry).to_vec(), Over::None),
            };
            let node = Node {
                hash: entry_ref.entry_hash,
                op: op_of(entry),
                parents,
                over,
                base_op: base.is_some_and(|b| b.is_op(&op_of(entry))),
                carry: owner_signed && base.is_some_and(|b| b.carry_shape(entry)),
                snapshot: entry.content_kind == entry::KIND_SNAPSHOT,
            };
            // A carry with a smaller hash than the stream's: the edges of the
            // base branches move to it.
            let carries = node.carry && self.carry.is_none_or(|c| node.hash < self.nodes[c].hash);
            self.nodes.push(node);
            if carries
                || !self
                    .graph
                    .add(&self.nodes, self.nodes.len() - 1, self.carry)
            {
                self.rebuild();
            }
        }
        self.measure();
        new_chain
    }

    /// The graph again from its nodes: in hash order, the first node of
    /// each operation wins, and the first carry that wins its operation is
    /// the stream's.
    fn rebuild(&mut self) {
        self.graph = Graph::default();
        let mut by_hash = Keys::default();
        for (n, node) in self.nodes.iter().enumerate() {
            let mut key = node.hash.to_vec();
            key.extend_from_slice(&index_key(n));
            by_hash.insert(key, n);
        }
        let order = by_hash.values();
        let mut ops = Keys::default();
        self.carry = None;
        for &n in &order {
            let first = ops.insert(op_key(&self.nodes[n].op), n).is_none();
            if first && self.nodes[n].carry && self.carry.is_none() {
                self.carry = Some(n);
            }
        }
        for n in order {
            self.graph.add(&self.nodes, n, self.carry);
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
/// entry costs the work of its own parents. From generation 2 on it counts
/// with the base, as `compute_state` does: an entry also says whether its
/// author has the owner role (`BaseView::owner_signed`).
#[derive(Clone, Debug, Default)]
pub struct StateSize {
    base: Option<BaseBranches>,
    by_stream: Keys,
    streams: Vec<SizedStream>,
    sum: u64,
}

impl StateSize {
    /// The size of the state of a generation after the first, over the
    /// state `base` of its base, under `anchor`.
    pub fn with_base(anchor: [u8; 32], base: &CheckpointState) -> StateSize {
        StateSize {
            base: Some(BaseBranches::new(anchor, base)),
            ..StateSize::default()
        }
    }

    /// The stream of `stream_id`, made if new; whether it was made.
    fn stream(&mut self, stream_id: Uuid) -> (usize, bool) {
        let key = uuid_key(&stream_id);
        match self.by_stream.get(&key) {
            Some(at) => (at, false),
            None => {
                self.by_stream.insert(key, self.streams.len());
                self.streams.push(SizedStream::default());
                (self.streams.len() - 1, true)
            }
        }
    }

    /// Adds an entry unless it is the first of a stream past the `streams` of
    /// the generation (`space_stream_limit`, 2b «Пределы пространства»), or the
    /// state would then be longer than `limit` (`space_state_full`, 2a
    /// «Контрольная точка»); a refused entry leaves no trace. A stream of the
    /// base counts from its first entry in this generation on. Undoing costs
    /// the touched stream once, on a full state only.
    pub fn add_within(
        &mut self,
        entry_ref: EntryRef,
        entry: &LogEntry,
        owner_signed: bool,
        limit: u64,
        streams: usize,
    ) -> Result<u64, ErrorCode> {
        let Some(stream_id) = stream_of(entry) else {
            return Ok(self.total());
        };
        let new = self.by_stream.get(&uuid_key(&stream_id)).is_none();
        if new && self.streams.len() >= streams {
            return Err(ErrorCode::SpaceStreamLimit);
        }
        let (at, created) = self.stream(stream_id);
        let stream = &mut self.streams[at];
        let switching = !in_graph(entry) && !stream.version_vector;
        let backup = switching.then(|| stream.clone());
        let before = stream.len;
        let new_chain = stream.add(&entry_ref, entry, owner_signed, self.base.as_ref());
        let total = STATE_FRAME + self.sum - before + stream.len;
        if total <= limit {
            self.sum = self.sum - before + stream.len;
            return Ok(total);
        }
        if created {
            self.by_stream.remove(&uuid_key(&stream_id));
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
    pub fn add(&mut self, entry_ref: EntryRef, entry: &LogEntry, owner_signed: bool) -> u64 {
        if let Some(stream_id) = stream_of(entry) {
            let (at, _) = self.stream(stream_id);
            let stream = &mut self.streams[at];
            let before = stream.len;
            stream.add(&entry_ref, entry, owner_signed, self.base.as_ref());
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
