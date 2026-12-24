//! The bytes of the checkpoint (document 2a, «Контрольная точка»): the section
//! of a `0x82` entry and its open state. The state is computed in `state`.

use uuid::Uuid;

use super::bounds::{CHECKPOINT_STATE_MAX_BYTES, FRONTIER_MAX};
use super::entry::{ChainId, ENTRY_REF_KEY_LEN, EntryRef, OpRef};
use super::manifest::ascending;
use crate::labels;
use crate::v2::codec::{self, Reader, Writer};
use crate::v2::error::ErrorCode;
use crate::v2::kdf;
use crate::v2::tlv::Tlv;

/// `replaces_prefix`: `0x00`; `0x01` is defined for 4Б and parses, but the
/// server of this version refuses it and the client waits for an update.
pub const REPLACES_PREFIX_NONE: u8 = 0x00;
pub const REPLACES_PREFIX_SET: u8 = 0x01;
/// Stream modes of the state.
const MODE_GRAPH: u8 = 0x01;
const MODE_VERSION_VECTOR: u8 = 0x02;
/// The count of the streams of a state and its empty `ext`.
pub(crate) const STATE_FRAME: u64 = 4 + 4;

/// The section of a checkpoint entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSection {
    pub checkpoint_seq: u64,
    pub prev_checkpoint_hash: [u8; 32],
    /// One head per open and closed segment; position 0 is allowed.
    pub frontier: Vec<EntryRef>,
    pub replaces_prefix: u8,
    pub state_len: u64,
    pub state_sha256: [u8; 32],
}

impl CheckpointSection {
    pub(crate) fn check(&self) -> Result<(), ErrorCode> {
        if self.checkpoint_seq == 0
            || self
                .frontier
                .iter()
                .any(|r| r.chain.device_id.is_nil() || r.chain.chain_segment == 0)
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        if self.frontier.len() > FRONTIER_MAX {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        ascending(self.frontier.iter().map(|r| r.chain))?;
        if ![REPLACES_PREFIX_NONE, REPLACES_PREFIX_SET].contains(&self.replaces_prefix) {
            return Err(ErrorCode::EncodingUnknownEnum);
        }
        Ok(())
    }

    /// Whether the frontier has a head of `chain`.
    pub(crate) fn names(&self, chain: &ChainId) -> bool {
        self.frontier
            .binary_search_by_key(chain, |head| head.chain)
            .is_ok()
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.counter64(self.checkpoint_seq)
            .fixed(&self.prev_checkpoint_hash)
            .keyed_list(ENTRY_REF_KEY_LEN, &self.frontier, |w, r| r.write(w))
            .u8(self.replaces_prefix)
            .u64(self.state_len)
            .fixed(&self.state_sha256);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<CheckpointSection, ErrorCode> {
        let section = CheckpointSection {
            checkpoint_seq: r.counter64()?,
            prev_checkpoint_hash: read_hash(r)?,
            frontier: r.keyed_list(FRONTIER_MAX, ENTRY_REF_KEY_LEN, EntryRef::read)?,
            replaces_prefix: r.enumeration(&[REPLACES_PREFIX_NONE, REPLACES_PREFIX_SET])?,
            state_len: r.u64()?,
            state_sha256: read_hash(r)?,
        };
        section.check()?;
        Ok(section)
    }
}

fn read_hash(r: &mut Reader<'_>) -> Result<[u8; 32], ErrorCode> {
    Ok(r.fixed(32)?.try_into().expect("32 bytes"))
}

/// `checkpoint_genesis = H(HASH_CHECKPOINT_GENESIS, space_id ‖ u32(log_generation))`.
pub fn checkpoint_genesis(space_id: &Uuid, log_generation: u32) -> [u8; 32] {
    let mut w = Writer::new();
    w.fixed(space_id.as_bytes()).u32(log_generation);
    kdf::h(labels::HASH_CHECKPOINT_GENESIS, &w.finish())
}

/// A placed entry that no other placed entry names as a parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    pub op: OpRef,
    pub entry: EntryRef,
}

/// How a stream is represented in the state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamView {
    /// Mode `0x01`: the branches and the last placed snapshot.
    Graph {
        branches: Vec<Branch>,
        snapshot: Option<EntryRef>,
    },
    /// Mode `0x02`: a stream with an entry of another kind.
    VersionVector { heads: Vec<EntryRef> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamState {
    pub stream_id: Uuid,
    pub view: StreamView,
}

/// The open state of a checkpoint: every stream of its set, ascending by id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointState {
    pub streams: Vec<StreamState>,
    pub ext: Tlv,
}

impl StreamState {
    fn check(&self) -> Result<(), ErrorCode> {
        let real = |r: &EntryRef| {
            r.position != 0 && !r.chain.device_id.is_nil() && r.chain.chain_segment != 0
        };
        if self.stream_id.is_nil() {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        let ok = match &self.view {
            StreamView::Graph { branches, snapshot } => {
                ascending(branches.iter().map(|b| b.op))?;
                branches
                    .iter()
                    .all(|b| real(&b.entry) && !b.op.device_id.is_nil() && !b.op.op_id.is_nil())
                    && snapshot.as_ref().is_none_or(real)
            }
            StreamView::VersionVector { heads } => {
                ascending(heads.iter().map(|h| h.chain))?;
                heads.iter().all(real)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(ErrorCode::EncodingNonCanonical)
        }
    }

    fn write(&self, w: &mut Writer) {
        w.uuid(&self.stream_id);
        match &self.view {
            StreamView::Graph { branches, snapshot } => {
                w.u8(MODE_GRAPH)
                    .keyed_list(32, branches, |w, b| {
                        w.uuid(&b.op.device_id).uuid(&b.op.op_id);
                        b.entry.write(w);
                    })
                    .optional(snapshot.as_ref(), |w, r| r.write(w));
            }
            StreamView::VersionVector { heads } => {
                w.u8(MODE_VERSION_VECTOR)
                    .keyed_list(ENTRY_REF_KEY_LEN, heads, |w, r| r.write(w));
            }
        }
    }

    /// The bytes of this stream in the state ([`state_bytes`]).
    pub(crate) fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        self.check()?;
        let mut w = Writer::new();
        self.write(&mut w);
        Ok(w.finish())
    }
}

/// The length of the state of `streams`: their count, the streams and an empty
/// `ext`.
pub(crate) fn state_len(streams: &[&[u8]]) -> u64 {
    STATE_FRAME + streams.iter().map(|s| s.len() as u64).sum::<u64>()
}

/// The bytes of the state of `streams`, each encoded by itself, ascending by
/// id: what [`CheckpointState::encode`] gives for them.
pub(crate) fn state_bytes(streams: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(streams.len() as u32);
    for stream in streams {
        w.fixed(stream);
    }
    w.ext(&Tlv::default()).finish()
}

impl CheckpointState {
    fn check(&self) -> Result<(), ErrorCode> {
        ascending(self.streams.iter().map(|s| s.stream_id))?;
        super::entry::check_ext(&self.ext)?;
        self.streams.iter().try_for_each(StreamState::check)
    }

    /// The state bytes; refuses what [`CheckpointState::parse`] refuses.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        self.check()?;
        let mut w = Writer::new();
        w.keyed_list(16, &self.streams, |w, stream| stream.write(w))
            .ext(&self.ext);
        let bytes = w.finish();
        if bytes.len() as u64 > CHECKPOINT_STATE_MAX_BYTES {
            return Err(ErrorCode::CheckpointStateTooLarge);
        }
        Ok(bytes)
    }

    /// Strict parse of state bytes of at most 16 MiB.
    pub fn parse(bytes: &[u8]) -> Result<CheckpointState, ErrorCode> {
        if bytes.len() as u64 > CHECKPOINT_STATE_MAX_BYTES {
            return Err(ErrorCode::CheckpointStateTooLarge);
        }
        let mut r = Reader::new(bytes);
        let streams = r.keyed_list(usize::MAX, 16, |r| {
            let stream_id = r.uuid()?;
            let view = match r.enumeration(&[MODE_GRAPH, MODE_VERSION_VECTOR])? {
                MODE_GRAPH => StreamView::Graph {
                    branches: r.keyed_list(usize::MAX, 32, |r| {
                        Ok(Branch {
                            op: OpRef {
                                device_id: r.uuid()?,
                                op_id: r.uuid()?,
                            },
                            entry: EntryRef::read(r)?,
                        })
                    })?,
                    snapshot: r.optional(EntryRef::read)?,
                },
                _ => StreamView::VersionVector {
                    heads: r.keyed_list(usize::MAX, ENTRY_REF_KEY_LEN, EntryRef::read)?,
                },
            };
            Ok(StreamState { stream_id, view })
        })?;
        let ext = r.ext(&[])?;
        r.finish()?;
        let state = CheckpointState { streams, ext };
        codec::check_canonical(bytes, &state.encode()?)?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::log::entry::ChainId;

    fn uuid(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn entry_ref(n: u8, position: u64) -> EntryRef {
        EntryRef {
            chain: ChainId {
                device_id: uuid(n),
                chain_segment: 1,
            },
            position,
            entry_hash: [n; 32],
        }
    }

    pub(crate) fn section(frontier: Vec<EntryRef>) -> CheckpointSection {
        CheckpointSection {
            checkpoint_seq: 1,
            prev_checkpoint_hash: [5; 32],
            frontier,
            replaces_prefix: REPLACES_PREFIX_NONE,
            state_len: 10,
            state_sha256: [6; 32],
        }
    }

    fn encode(s: &CheckpointSection) -> Result<Vec<u8>, ErrorCode> {
        s.check()?;
        let mut w = Writer::new();
        s.write(&mut w);
        Ok(w.finish())
    }

    fn parse(bytes: &[u8]) -> Result<CheckpointSection, ErrorCode> {
        let mut r = Reader::new(bytes);
        let s = CheckpointSection::read(&mut r)?;
        r.finish()?;
        Ok(s)
    }

    #[test]
    fn section_sizes_and_round_trip() {
        assert_eq!(encode(&section(vec![])).unwrap().len(), 85);
        let s = section(vec![entry_ref(1, 0), entry_ref(2, 7)]);
        let bytes = encode(&s).unwrap();
        assert_eq!(bytes.len(), 85 + 128);
        assert_eq!(parse(&bytes), Ok(s));
        let set = CheckpointSection {
            replaces_prefix: REPLACES_PREFIX_SET,
            ..section(vec![])
        };
        assert_eq!(parse(&encode(&set).unwrap()), Ok(set));
    }

    #[test]
    fn checkpoint_rejects_bad_sections() {
        let bytes = encode(&section(vec![entry_ref(1, 1), entry_ref(2, 1)])).unwrap();
        let at = 8 + 32 + 4;
        let mut swapped = bytes.clone();
        swapped[at..at + 64].copy_from_slice(&bytes[at + 64..at + 128]);
        swapped[at + 64..at + 128].copy_from_slice(&bytes[at..at + 64]);
        assert_eq!(parse(&swapped), Err(ErrorCode::EncodingNonCanonical));
        assert_eq!(
            encode(&section(vec![entry_ref(2, 1), entry_ref(1, 1)])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        let many: Vec<EntryRef> = (0..2_561u32)
            .map(|i| EntryRef {
                chain: ChainId {
                    device_id: Uuid::from_u128(u128::from(i) + 1),
                    chain_segment: 1,
                },
                ..entry_ref(1, 1)
            })
            .collect();
        assert_eq!(
            encode(&section(many.clone())),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        let mut full = encode(&section(many[..2_560].to_vec())).unwrap();
        full[at - 4..at].copy_from_slice(&2_561u32.to_be_bytes());
        assert_eq!(parse(&full), Err(ErrorCode::EncodingLengthExceeded));
        let mut prefix = bytes.clone();
        prefix[at + 128] = 0x02;
        assert_eq!(parse(&prefix), Err(ErrorCode::EncodingUnknownEnum));
        let mut zero_seq = bytes.clone();
        zero_seq[..8].copy_from_slice(&[0; 8]);
        assert_eq!(parse(&zero_seq), Err(ErrorCode::EncodingNonCanonical));
        for cut in 0..bytes.len() {
            assert!(parse(&bytes[..cut]).is_err(), "{cut}");
        }
    }

    fn graph(id: u8, branches: Vec<Branch>, snapshot: Option<EntryRef>) -> StreamState {
        StreamState {
            stream_id: uuid(id),
            view: StreamView::Graph { branches, snapshot },
        }
    }

    fn branch(n: u8) -> Branch {
        Branch {
            op: OpRef {
                device_id: uuid(n),
                op_id: uuid(n + 1),
            },
            entry: entry_ref(n, 1),
        }
    }

    #[test]
    fn state_round_trip() {
        let state = CheckpointState {
            streams: vec![
                graph(1, vec![branch(3), branch(5)], Some(entry_ref(3, 1))),
                graph(2, vec![], None),
                StreamState {
                    stream_id: uuid(4),
                    view: StreamView::VersionVector {
                        heads: vec![entry_ref(1, 2), entry_ref(2, 9)],
                    },
                },
            ],
            ext: Tlv::default(),
        };
        let bytes = state.encode().unwrap();
        assert_eq!(CheckpointState::parse(&bytes), Ok(state));
        assert_eq!(
            CheckpointState::default().encode().unwrap(),
            vec![0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn state_rejects_bad_streams() {
        let unordered = CheckpointState {
            streams: vec![graph(2, vec![], None), graph(1, vec![], None)],
            ext: Tlv::default(),
        };
        assert_eq!(unordered.encode(), Err(ErrorCode::EncodingNonCanonical));
        let bytes = CheckpointState {
            streams: vec![graph(1, vec![], None), graph(2, vec![], None)],
            ext: Tlv::default(),
        }
        .encode()
        .unwrap();
        // Each graph stream with no branches is 16 + 1 + 4 + 1 = 22 bytes.
        let mut swapped = bytes.clone();
        swapped[4..26].copy_from_slice(&bytes[26..48]);
        swapped[26..48].copy_from_slice(&bytes[4..26]);
        assert_eq!(
            CheckpointState::parse(&swapped),
            Err(ErrorCode::EncodingNonCanonical)
        );
        let mut mode = bytes.clone();
        mode[20] = 0x03;
        assert_eq!(
            CheckpointState::parse(&mode),
            Err(ErrorCode::EncodingUnknownEnum)
        );
        let zero = CheckpointState {
            streams: vec![graph(1, vec![], Some(entry_ref(3, 0)))],
            ext: Tlv::default(),
        };
        assert_eq!(zero.encode(), Err(ErrorCode::EncodingNonCanonical));
        let over = vec![0; CHECKPOINT_STATE_MAX_BYTES as usize + 1];
        assert_eq!(
            CheckpointState::parse(&over),
            Err(ErrorCode::CheckpointStateTooLarge)
        );
    }

    #[test]
    fn genesis_binds_generation() {
        assert_ne!(
            checkpoint_genesis(&uuid(1), 1),
            checkpoint_genesis(&uuid(1), 2)
        );
        assert_ne!(
            checkpoint_genesis(&uuid(1), 1),
            checkpoint_genesis(&uuid(2), 1)
        );
    }
}
