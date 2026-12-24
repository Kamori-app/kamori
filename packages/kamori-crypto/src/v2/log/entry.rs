//! A log entry (document 2a, «Модель журнала», «Запись журнала»): the signed
//! `body` of one position of one chain, its hash, references and the ordinary
//! section with the AAD and plaintext of its content.

use uuid::Uuid;

use super::bounds::{PARENTS_MAX, SEEN_HEADS_MAX};
use super::checkpoint::{CheckpointSection, REPLACES_PREFIX_NONE};
use super::manifest::ManifestSection;
use crate::labels;
use crate::v2::codec::{self, Reader, Writer};
use crate::v2::error::ErrorCode;
use crate::v2::identity::is_module_id;
use crate::v2::kdf;
use crate::v2::log_kind;
use crate::v2::sig::PublicKey;
use crate::v2::tlv::Tlv;

/// The AEAD suite of the ordinary section: XChaCha20-Poly1305.
pub const AEAD_SUITE_XCHACHA20_POLY1305: u8 = 0x01;
/// The version byte that opens the AAD.
const AAD_VERSION: u8 = 0x02;
/// The control kinds 2a defines.
pub const KIND_GENERATION_CLOSE: u8 = 0x80;
pub const KIND_MANIFEST: u8 = 0x81;
pub const KIND_CHECKPOINT: u8 = 0x82;
/// The control kinds 2b adds: the own store's chain seal, and the object
/// release whose format document 2c gives. The server of version 2 takes
/// neither.
pub const KIND_CHAIN_SEAL: u8 = 0x85;
pub const KIND_OBJECT_RELEASE: u8 = 0x86;
/// The ordinary kinds the server accepts now.
pub const KIND_OPERATION: u8 = 0x01;
pub const KIND_SNAPSHOT: u8 = 0x03;
/// The longest `schema_id`, and the longest record part of it.
pub const SCHEMA_ID_MAX: usize = 64;
pub const SCHEMA_RECORD_MAX: usize = 31;
/// The key of an `entry_ref` in a list: `device_id ‖ chain_segment`.
pub const ENTRY_REF_KEY_LEN: usize = 24;
/// The encoded length of an `entry_ref`.
pub const ENTRY_REF_LEN: usize = 64;

/// One chain: a device's segment of the log of one generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChainId {
    pub device_id: Uuid,
    pub chain_segment: u64,
}

impl ChainId {
    /// Writes the fields as they are; a nil device or segment 0 is refused by
    /// [`ChainId::read`] and by [`LogEntry::encode`], never by a panic.
    fn write(&self, w: &mut Writer) {
        w.fixed(self.device_id.as_bytes()).u64(self.chain_segment);
    }

    fn read(r: &mut Reader<'_>) -> Result<ChainId, ErrorCode> {
        Ok(ChainId {
            device_id: r.uuid()?,
            chain_segment: r.counter64()?,
        })
    }
}

/// `entry_ref = device_id ‖ u64(chain_segment) ‖ u64(position) ‖ entry_hash`.
/// Position 0 («no entries», the hash is `chain_genesis`) is allowed only in a
/// `frontier` and a closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryRef {
    pub chain: ChainId,
    pub position: u64,
    pub entry_hash: [u8; 32],
}

impl EntryRef {
    /// The 64 bytes of this reference, whatever its fields: [`EntryRef::parse`]
    /// refuses a nil device or segment 0.
    pub fn encode(&self) -> [u8; ENTRY_REF_LEN] {
        let mut w = Writer::new();
        self.write(&mut w);
        w.finish().try_into().expect("an entry_ref is 64 bytes")
    }

    pub fn parse(bytes: &[u8]) -> Result<EntryRef, ErrorCode> {
        let mut r = Reader::new(bytes);
        let entry_ref = EntryRef::read(&mut r)?;
        r.finish()?;
        Ok(entry_ref)
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        self.chain.write(w);
        w.u64(self.position).fixed(&self.entry_hash);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<EntryRef, ErrorCode> {
        Ok(EntryRef {
            chain: ChainId::read(r)?,
            position: r.u64()?,
            entry_hash: r.fixed(32)?.try_into().expect("32 bytes"),
        })
    }
}

/// A semantic parent: an operation of the same stream, `device_id ‖ op_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpRef {
    pub device_id: Uuid,
    pub op_id: Uuid,
}

/// The section of an ordinary kind (`0x01…0x7F`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdinarySection {
    pub stream_id: Uuid,
    pub parents: Vec<OpRef>,
    pub aead_suite: u8,
    pub nonce: [u8; 24],
    pub ciphertext_len: u64,
    pub ciphertext_sha256: [u8; 32],
}

/// The section of an entry, by its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Section {
    /// Kinds `0x01…0x7F`, the defined ones and the unknown ones alike: their
    /// section is the same (2a «Открытый текст»).
    Ordinary(OrdinarySection),
    /// `0x80`: an empty section.
    GenerationClose,
    /// `0x81`: the membership manifest.
    Manifest(ManifestSection),
    /// `0x82`: the checkpoint.
    Checkpoint(CheckpointSection),
    /// `0x85`: the own store's chain seal (2b «Печать цепочки»): the
    /// `entry_ref` of the generation close it acknowledges, then `ext`.
    ChainSeal(EntryRef),
    /// A control kind this version does not define: the rest of the body after
    /// `seen_heads`, kept as it came.
    UnknownControl(Vec<u8>),
}

/// One entry of the log: everything in `body` (2a «Запись журнала»).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub content_kind: u8,
    pub space_id: Uuid,
    pub log_generation: u32,
    pub chain: ChainId,
    pub position: u64,
    pub prev_entry_hash: [u8; 32],
    pub device_certificate_hash: [u8; 32],
    pub op_id: Uuid,
    pub key_epoch: u32,
    pub manifest_hash: [u8; 32],
    pub checkpoint_ref: Option<[u8; 32]>,
    pub seen_heads: Vec<EntryRef>,
    pub section: Section,
    pub ext: Tlv,
}

impl LogEntry {
    /// The entry's position as a reference to it.
    pub fn entry_ref(&self, entry_hash: [u8; 32]) -> EntryRef {
        EntryRef {
            chain: self.chain,
            position: self.position,
            entry_hash,
        }
    }

    /// The manifest of this entry, if it opens an epoch: `seq 1` of any
    /// generation, or one whose epoch is not that of its header (2b «Ключ
    /// эпохи: отпечаток в составе»).
    pub fn opens_epoch(&self) -> Option<&ManifestSection> {
        match &self.section {
            Section::Manifest(m) if m.manifest_seq == 1 || m.key_epoch != self.key_epoch => Some(m),
            _ => None,
        }
    }

    /// Whether a newer writer made this entry (2b M-4): its `ext` holds a
    /// critical tag, or an ordinary entry has an `aead_suite` this version
    /// does not know. Such an entry is kept and its chain goes on; an
    /// ordinary one is applied without its content, a control one stops the
    /// space until an update.
    pub fn needs_newer_version(&self) -> bool {
        self.ext.has_critical()
            || matches!(&self.section,
                Section::Ordinary(s) if s.aead_suite != AEAD_SUITE_XCHACHA20_POLY1305)
    }

    /// Whether this is a control entry this version cannot read: of an unknown
    /// kind, a newer writer's (2b M-4), or a checkpoint that replaces a prefix
    /// (4Б). It stops the space until an update.
    pub(crate) fn is_unknown_control(&self) -> bool {
        let known = matches!(
            self.content_kind,
            KIND_MANIFEST | KIND_CHECKPOINT | KIND_GENERATION_CLOSE | KIND_CHAIN_SEAL
        );
        let replaces = matches!(&self.section,
            Section::Checkpoint(c) if c.replaces_prefix != REPLACES_PREFIX_NONE);
        self.content_kind >= 0x80 && (self.needs_newer_version() || !known || replaces)
    }

    /// The body of this entry. Refuses, with the code a parser would give, what
    /// no body may hold: zero counters, a repeated or out-of-range reference, a
    /// section that does not match the kind.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        self.check()?;
        let mut w = Writer::new();
        w.u8(self.content_kind)
            .uuid(&self.space_id)
            .counter(self.log_generation);
        self.chain.write(&mut w);
        w.counter64(self.position)
            .fixed(&self.prev_entry_hash)
            .fixed(&self.device_certificate_hash)
            .uuid(&self.op_id)
            .counter(self.key_epoch)
            .fixed(&self.manifest_hash)
            .optional(self.checkpoint_ref.as_ref(), |w, hash| {
                w.fixed(hash);
            })
            .keyed_list(ENTRY_REF_KEY_LEN, &self.seen_heads, |w, head| head.write(w));
        match &self.section {
            Section::Ordinary(section) => {
                w.uuid(&section.stream_id)
                    .list(&section.parents, |w, parent| {
                        w.uuid(&parent.device_id).uuid(&parent.op_id);
                    })
                    .u8(section.aead_suite)
                    .fixed(&section.nonce)
                    .u64(section.ciphertext_len)
                    .fixed(&section.ciphertext_sha256);
            }
            Section::GenerationClose => {}
            Section::Manifest(section) => section.write(&mut w),
            Section::Checkpoint(section) => section.write(&mut w),
            Section::ChainSeal(close) => close.write(&mut w),
            Section::UnknownControl(rest) => {
                // The rest already ends with the entry's `ext`.
                w.fixed(rest);
                return Ok(w.finish());
            }
        }
        w.ext(&self.ext);
        Ok(w.finish())
    }

    /// What [`LogEntry::encode`] refuses.
    pub(super) fn check(&self) -> Result<(), ErrorCode> {
        let kind_matches = match &self.section {
            Section::Ordinary(_) => (0x01..=0x7F).contains(&self.content_kind),
            Section::GenerationClose => self.content_kind == KIND_GENERATION_CLOSE,
            Section::Manifest(_) => self.content_kind == KIND_MANIFEST,
            Section::Checkpoint(_) => self.content_kind == KIND_CHECKPOINT,
            Section::ChainSeal(close) => {
                self.content_kind == KIND_CHAIN_SEAL
                    && !close.chain.device_id.is_nil()
                    && close.chain.chain_segment != 0
            }
            Section::UnknownControl(_) => {
                self.content_kind > KIND_CHECKPOINT && self.content_kind != KIND_CHAIN_SEAL
            }
        };
        if !kind_matches || self.space_id.is_nil() || self.op_id.is_nil() {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        if self.log_generation == 0
            || self.chain.chain_segment == 0
            || self.chain.device_id.is_nil()
            || self.position == 0
            || self.key_epoch == 0
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        if self.seen_heads.len() > SEEN_HEADS_MAX {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        check_seen_heads(&self.chain, &self.seen_heads)?;
        // Lists are kept in wire order, ascending and without a repeated key,
        // so that `parse(encode(e)) == e` holds for every `e` that encodes.
        if self
            .seen_heads
            .windows(2)
            .any(|pair| pair[0].chain >= pair[1].chain)
        {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        match &self.section {
            // The rest of an unknown control kind already holds its `ext`.
            Section::UnknownControl(_) if self.ext != Tlv::default() => {
                return Err(ErrorCode::EncodingNonCanonical);
            }
            Section::UnknownControl(_) => {}
            Section::Manifest(section) => section.check()?,
            Section::Checkpoint(section) => section.check()?,
            _ => {}
        }
        // Any tag, a critical one too: what it means is the reader's to say.
        if self.ext.encode().len() > codec::EXT_MAX_LEN {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        if let Section::Ordinary(section) = &self.section {
            if section.parents.len() > PARENTS_MAX {
                return Err(ErrorCode::EncodingLengthExceeded);
            }
            if section.stream_id.is_nil()
                || section.parents.windows(2).any(|pair| pair[0] >= pair[1])
                || section
                    .parents
                    .iter()
                    .any(|parent| parent.device_id.is_nil() || parent.op_id.is_nil())
            {
                return Err(ErrorCode::EncodingNonCanonical);
            }
        }
        Ok(())
    }

    /// Strict parse of a `body`: every field, then the re-encoding must give
    /// the same bytes.
    pub fn parse(body: &[u8]) -> Result<LogEntry, ErrorCode> {
        let mut r = Reader::new(body);
        let content_kind = r.u8()?;
        log_kind::purpose_for_kind(content_kind)?;
        let space_id = r.uuid()?;
        let log_generation = r.counter()?;
        let chain = ChainId::read(&mut r)?;
        let position = r.counter64()?;
        let prev_entry_hash = read_hash(&mut r)?;
        let device_certificate_hash = read_hash(&mut r)?;
        let op_id = r.uuid()?;
        let key_epoch = r.counter()?;
        let manifest_hash = read_hash(&mut r)?;
        let checkpoint_ref = r.optional(read_hash)?;
        let seen_heads = r.keyed_list(SEEN_HEADS_MAX, ENTRY_REF_KEY_LEN, EntryRef::read)?;
        check_seen_heads(&chain, &seen_heads)?;
        let (section, ext) = match content_kind {
            0x01..=0x7F => {
                let section = OrdinarySection {
                    stream_id: r.uuid()?,
                    parents: r.list(PARENTS_MAX, |r| {
                        Ok(OpRef {
                            device_id: r.uuid()?,
                            op_id: r.uuid()?,
                        })
                    })?,
                    // Any suite: one this version does not know is a newer
                    // writer's (2b M-4); the server refuses it.
                    aead_suite: r.u8()?,
                    nonce: r.fixed(24)?.try_into().expect("24 bytes"),
                    ciphertext_len: r.u64()?,
                    ciphertext_sha256: read_hash(&mut r)?,
                };
                (Section::Ordinary(section), r.ext_keeping_critical()?)
            }
            KIND_GENERATION_CLOSE => (Section::GenerationClose, r.ext_keeping_critical()?),
            KIND_MANIFEST => (
                Section::Manifest(ManifestSection::read(&mut r)?),
                r.ext_keeping_critical()?,
            ),
            KIND_CHECKPOINT => (
                Section::Checkpoint(CheckpointSection::read(&mut r)?),
                r.ext_keeping_critical()?,
            ),
            KIND_CHAIN_SEAL => (
                Section::ChainSeal(EntryRef::read(&mut r)?),
                r.ext_keeping_critical()?,
            ),
            _ => {
                // An unknown control kind: its section format is not known, so
                // the rest is kept whole and not checked at all (an empty rest
                // without even an `ext` passes); the entry is only stored and
                // stops the space (2a «Неизвестный управляющий вид»).
                let rest = r.fixed(r.remaining())?.to_vec();
                (Section::UnknownControl(rest), Tlv::default())
            }
        };
        r.finish()?;
        let entry = LogEntry {
            content_kind,
            space_id,
            log_generation,
            chain,
            position,
            prev_entry_hash,
            device_certificate_hash,
            op_id,
            key_epoch,
            manifest_hash,
            checkpoint_ref,
            seen_heads,
            section,
            ext,
        };
        codec::check_canonical(body, &entry.encode()?)?;
        Ok(entry)
    }
}

/// An `ext` the parser would take: at most 16 384 bytes, no critical tag.
pub(crate) fn check_ext(ext: &Tlv) -> Result<(), ErrorCode> {
    if ext.encode().len() > codec::EXT_MAX_LEN {
        return Err(ErrorCode::EncodingLengthExceeded);
    }
    if ext.tags().any(|tag| tag >= 0x8000) {
        return Err(ErrorCode::TlvUnknownCritical);
    }
    Ok(())
}

/// `seen_heads`: no position 0, not the entry's own chain, no nil device or
/// segment 0.
fn check_seen_heads(own: &ChainId, heads: &[EntryRef]) -> Result<(), ErrorCode> {
    if heads.iter().any(|head| {
        head.position == 0
            || head.chain == *own
            || head.chain.device_id.is_nil()
            || head.chain.chain_segment == 0
    }) {
        return Err(ErrorCode::EncodingNonCanonical);
    }
    Ok(())
}

fn read_hash(r: &mut Reader<'_>) -> Result<[u8; 32], ErrorCode> {
    Ok(r.fixed(32)?.try_into().expect("32 bytes"))
}

/// `entry_hash = H(HASH_LOG_ENTRY, body)`.
pub fn entry_hash(body: &[u8]) -> [u8; 32] {
    kdf::h(labels::HASH_LOG_ENTRY, body)
}

/// `H(HASH_CHAIN_GENESIS, space_id ‖ u32(log_generation) ‖ device_id ‖ u64(chain_segment))`.
pub fn chain_genesis(space_id: &Uuid, log_generation: u32, chain: &ChainId) -> [u8; 32] {
    let mut w = Writer::new();
    w.fixed(space_id.as_bytes()).u32(log_generation);
    chain.write(&mut w);
    kdf::h(labels::HASH_CHAIN_GENESIS, &w.finish())
}

/// Verifies `signature` over `body` under the purpose the kind gives, then
/// parses `body` strictly. The parsed kind is the byte the purpose came from,
/// so a body signed for one purpose never parses as the other.
pub fn verify_entry(key: &PublicKey, body: &[u8], signature: &[u8]) -> Result<LogEntry, ErrorCode> {
    let purpose = log_kind::verify(key, body, signature)?;
    let entry = LogEntry::parse(body)?;
    if log_kind::purpose_for_kind(entry.content_kind)? != purpose {
        return Err(ErrorCode::SignatureInvalid);
    }
    Ok(entry)
}

/// The AAD of an ordinary entry's ciphertext:
/// `0x02 ‖ u8(len) ‖ label ‖ u8(content_kind) ‖ space_id ‖ u32(log_generation)
/// ‖ device_id ‖ op_id ‖ stream_id ‖ u32(key_epoch)`. `None` for a control kind.
pub fn entry_aad(entry: &LogEntry) -> Option<Vec<u8>> {
    let Section::Ordinary(section) = &entry.section else {
        return None;
    };
    let label = labels::AEAD_LOG_ENTRY.as_bytes();
    let mut w = Writer::new();
    w.u8(AAD_VERSION)
        .u8(u8::try_from(label.len()).expect("labels are short"))
        .fixed(label)
        .u8(entry.content_kind)
        .fixed(entry.space_id.as_bytes())
        .u32(entry.log_generation)
        .fixed(entry.chain.device_id.as_bytes())
        .fixed(entry.op_id.as_bytes())
        .fixed(section.stream_id.as_bytes())
        .u32(entry.key_epoch);
    Some(w.finish())
}

/// Whether the server of this version accepts an entry of `content_kind`:
/// ordinary `0x01` and `0x03`, control `0x80…0x82`. The known control kinds
/// `0x85` and `0x86` are not taken, the rest are unknown.
pub fn server_accepts_kind(content_kind: u8) -> Result<(), ErrorCode> {
    log_kind::purpose_for_kind(content_kind)?;
    match content_kind {
        KIND_OPERATION | KIND_SNAPSHOT => Ok(()),
        KIND_GENERATION_CLOSE | KIND_MANIFEST | KIND_CHECKPOINT => Ok(()),
        0x01..=0x7F | KIND_CHAIN_SEAL | KIND_OBJECT_RELEASE => Err(ErrorCode::LogKindNotAccepted),
        _ => Err(ErrorCode::LogControlKindUnknown),
    }
}

/// The plaintext of an ordinary operation (kind `0x01`, Э1):
/// `u16(len) ‖ schema_id ‖ u16(schema_version) ‖ u32(len) ‖ payload ‖ ext`,
/// then zeros or nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationPlaintext {
    pub schema_id: String,
    pub schema_version: u16,
    pub payload: Vec<u8>,
    pub ext: Tlv,
}

impl OperationPlaintext {
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        if self.schema_id.len() > SCHEMA_ID_MAX {
            return Err(ErrorCode::EncodingLengthExceeded);
        }
        if !is_schema_id_form(self.schema_id.as_bytes()) {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        let mut w = Writer::new();
        w.bytes16(self.schema_id.as_bytes())
            .u16(self.schema_version)
            .bytes32(&self.payload)
            .ext(&self.ext);
        Ok(w.finish())
    }

    /// Strict parse; the zeros a writer added against the exact length of an
    /// edit are not kept. The schema's module is checked against the space's
    /// by [`is_schema_id`]; this only checks the form.
    pub fn parse(bytes: &[u8]) -> Result<OperationPlaintext, ErrorCode> {
        let mut r = Reader::new(bytes);
        let schema_id = r.bytes16(SCHEMA_ID_MAX)?;
        if !is_schema_id_form(schema_id) {
            return Err(ErrorCode::EncodingNonCanonical);
        }
        let plaintext = OperationPlaintext {
            schema_id: String::from_utf8(schema_id.to_vec()).expect("checked ASCII"),
            schema_version: r.u16()?,
            payload: r.bytes32(u32::MAX as usize)?.to_vec(),
            ext: r.ext(&[])?,
        };
        if r.fixed(r.remaining())?.iter().any(|&byte| byte != 0) {
            return Err(ErrorCode::EncodingTrailingBytes);
        }
        Ok(plaintext)
    }
}

/// `schema_id = module_id ‖ "/" ‖ record`, at most 64 bytes, with `module_id`
/// equal to the space's module and `record` 1 to 31 bytes of `a-z`, `0-9`,
/// `-`, a letter first.
pub fn is_schema_id(bytes: &[u8], module_id: &str) -> bool {
    is_schema_id_form(bytes)
        && bytes.len() > module_id.len()
        && bytes[..module_id.len()] == *module_id.as_bytes()
        && bytes[module_id.len()] == b'/'
}

fn is_schema_id_form(bytes: &[u8]) -> bool {
    if bytes.len() > SCHEMA_ID_MAX {
        return false;
    }
    let Some(slash) = bytes.iter().position(|&b| b == b'/') else {
        return false;
    };
    let (module, record) = (&bytes[..slash], &bytes[slash + 1..]);
    is_module_id(module)
        && (1..=SCHEMA_RECORD_MAX).contains(&record.len())
        && record[0].is_ascii_lowercase()
        && record
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `derived_stream_id`: the first 16 bytes of
/// `H(HASH_DERIVED_RECORD_ID, space_id ‖ u16(len) ‖ schema_id ‖ u32(len) ‖ inputs)`,
/// where `inputs = base_secret ‖ rest`.
///
/// The server sees the id for ever, so `base_secret` is 16 random bytes made
/// for this and kept in ciphertext only. No id or hash of an entry header may
/// stand in for it, nor a value others know (a UID, a DAV name, an address):
/// the server would find `rest`, say a planned time, by trying them all.
pub fn derived_stream_id(
    space_id: &Uuid,
    schema_id: &str,
    base_secret: &[u8; 16],
    rest: &[u8],
) -> Uuid {
    let mut w = Writer::new();
    // The caller checks `schema_id` (`is_schema_id`); a longer one than u16
    // is a programming error.
    w.fixed(space_id.as_bytes())
        .bytes16(schema_id.as_bytes())
        .bytes32(&[&base_secret[..], rest].concat());
    let hash = kdf::h(labels::HASH_DERIVED_RECORD_ID, &w.finish());
    Uuid::from_bytes(hash[..16].try_into().expect("16 bytes"))
}

/// Signs `entry`'s body with the purpose its kind gives (hybrid for control
/// kinds): the helper of the tests and the vector generator.
#[cfg(any(test, feature = "vectors"))]
pub fn sign_entry(
    key: &crate::v2::sig::SigningKey,
    alg: crate::v2::sig::SigAlg,
    entry: &LogEntry,
) -> (Vec<u8>, Vec<u8>) {
    let body = entry.encode().expect("a well-formed entry");
    let signature = log_kind::sign(key, alg, &body)
        .expect("a signable entry")
        .to_bytes();
    (body, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::purpose::Purpose;
    use crate::v2::sig::{self, SigAlg, SigningKey};

    fn uuid(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn chain(n: u8, segment: u64) -> ChainId {
        ChainId {
            device_id: uuid(n),
            chain_segment: segment,
        }
    }

    fn head(n: u8, segment: u64, position: u64) -> EntryRef {
        EntryRef {
            chain: chain(n, segment),
            position,
            entry_hash: [n; 32],
        }
    }

    fn ordinary(parents: usize) -> OrdinarySection {
        OrdinarySection {
            stream_id: uuid(0x50),
            parents: (0..parents)
                .map(|i| OpRef {
                    device_id: uuid(0x60),
                    op_id: uuid(0x61 + i as u8),
                })
                .collect(),
            aead_suite: AEAD_SUITE_XCHACHA20_POLY1305,
            nonce: [0x24; 24],
            ciphertext_len: 100,
            ciphertext_sha256: [0x25; 32],
        }
    }

    fn entry(checkpoint: bool, heads: usize, parents: usize) -> LogEntry {
        LogEntry {
            content_kind: KIND_OPERATION,
            space_id: uuid(1),
            log_generation: 1,
            chain: chain(2, 1),
            position: 3,
            prev_entry_hash: [3; 32],
            device_certificate_hash: [4; 32],
            op_id: uuid(5),
            key_epoch: 1,
            manifest_hash: [6; 32],
            checkpoint_ref: checkpoint.then_some([7; 32]),
            seen_heads: (0..heads).map(|i| head(0x10 + i as u8, 1, 1)).collect(),
            section: Section::Ordinary(ordinary(parents)),
            ext: Tlv::default(),
        }
    }

    fn generation_close() -> LogEntry {
        LogEntry {
            content_kind: KIND_GENERATION_CLOSE,
            section: Section::GenerationClose,
            ..entry(true, 0, 0)
        }
    }

    /// Re-encodes `entry` and puts `patch` over the bytes at `at`.
    fn patched(entry: &LogEntry, at: usize, patch: &[u8]) -> Vec<u8> {
        let mut body = entry.encode().unwrap();
        body[at..at + patch.len()].copy_from_slice(patch);
        body
    }

    /// Where the fields sit in a body (2a «Запись журнала»).
    const AT_GENERATION: usize = 17;
    const AT_SEGMENT: usize = 37;
    const AT_POSITION: usize = 45;
    const AT_KEY_EPOCH: usize = 133;
    const AT_SEEN_HEADS_NONE: usize = 169 + 1;

    #[test]
    fn ordinary_sizes() {
        assert_eq!(entry(false, 0, 0).encode().unwrap().len(), 263);
        assert_eq!(entry(true, 0, 0).encode().unwrap().len(), 295);
        let typical = entry(true, 1, 1);
        let body = typical.encode().unwrap();
        assert_eq!(body.len(), 391);
        let key = SigningKey::from_seed(&[9; 32]);
        let signature = log_kind::sign(&key, SigAlg::Ed25519, &body)
            .unwrap()
            .to_bytes();
        assert_eq!(body.len() + signature.len(), 457);
        assert_eq!(entry(true, 2, 3).encode().unwrap().len(), 391 + 64 + 64);
    }

    fn key() -> SigningKey {
        SigningKey::from_seed(&[9; 32])
    }

    /// The generation close a seal names.
    fn close_ref() -> EntryRef {
        head(2, 1, 4)
    }

    /// A chain seal of another device naming `close`, with the close's
    /// checkpoint reference and no `seen_heads`.
    fn seal(close: EntryRef) -> LogEntry {
        LogEntry {
            content_kind: KIND_CHAIN_SEAL,
            chain: chain(3, 1),
            section: Section::ChainSeal(close),
            ..entry(true, 0, 0)
        }
    }

    #[test]
    fn chain_seal_sizes() {
        let body = seal(close_ref()).encode().unwrap(); // checkpoint_ref есть, seen_heads пуст
        assert_eq!(body.len(), 274);
        let signature = log_kind::sign(&key(), SigAlg::Hybrid, &body)
            .unwrap()
            .to_bytes();
        assert_eq!(body.len() + signature.len(), 3_649);
        assert_eq!(
            LogEntry::parse(&body).unwrap().section,
            Section::ChainSeal(close_ref())
        );
        assert_eq!(
            log_kind::sign(&key(), SigAlg::Ed25519, &body),
            Err(ErrorCode::SignatureAlgorithmTooWeak)
        );
    }

    #[test]
    fn a_chain_seal_refuses_what_no_reference_holds() {
        // A nil device or segment 0 in the reference: refused by encode and
        // by parse alike; a trailing byte after `ext` too.
        let body = seal(close_ref()).encode().unwrap();
        let at = body.len() - 4 - 64;
        for (patch, width) in [(at, 16), (at + 16, 8)] {
            assert_eq!(
                LogEntry::parse(&patched(&seal(close_ref()), patch, &vec![0; width])),
                Err(ErrorCode::EncodingNonCanonical),
                "{patch}"
            );
        }
        let mut nil = close_ref();
        nil.chain.device_id = Uuid::nil();
        assert_eq!(seal(nil).encode(), Err(ErrorCode::EncodingNonCanonical));
        let mut longer = body.clone();
        longer.push(0);
        assert!(LogEntry::parse(&longer).is_err());
        // The seal's section under another kind is no entry.
        let wrong = LogEntry {
            content_kind: 0x87,
            ..seal(close_ref())
        };
        assert_eq!(wrong.encode(), Err(ErrorCode::EncodingNonCanonical));
        assert_eq!(LogEntry::parse(&body), Ok(seal(close_ref())));
    }

    #[test]
    fn round_trip_every_section() {
        for e in [
            entry(false, 0, 0),
            entry(true, 3, 2),
            generation_close(),
            LogEntry {
                content_kind: 0x04,
                ..entry(true, 1, 0)
            },
        ] {
            let body = e.encode().unwrap();
            assert_eq!(LogEntry::parse(&body), Ok(e));
        }
        // A generation-close has an empty section: header, then `ext`.
        assert_eq!(generation_close().encode().unwrap().len(), 202 + 4 + 4);
    }

    #[test]
    fn rejects_zero_counters() {
        let e = entry(false, 0, 0);
        for (at, width) in [
            (AT_GENERATION, 4),
            (AT_SEGMENT, 8),
            (AT_POSITION, 8),
            (AT_KEY_EPOCH, 4),
        ] {
            assert_eq!(
                LogEntry::parse(&patched(&e, at, &vec![0; width])),
                Err(ErrorCode::EncodingNonCanonical),
                "{at}"
            );
        }
        for bad in [
            LogEntry {
                log_generation: 0,
                ..e.clone()
            },
            LogEntry {
                position: 0,
                ..e.clone()
            },
            LogEntry {
                chain: chain(2, 0),
                ..e.clone()
            },
            LogEntry {
                key_epoch: 0,
                ..e.clone()
            },
        ] {
            assert_eq!(bad.encode(), Err(ErrorCode::EncodingNonCanonical));
        }
    }

    #[test]
    fn rejects_bad_seen_heads() {
        let e = entry(false, 2, 0);
        let body = e.encode().unwrap();
        // Swap the two heads: unordered.
        let at = AT_SEEN_HEADS_NONE + 4;
        let mut swapped = body.clone();
        swapped[at..at + 64].copy_from_slice(&body[at + 64..at + 128]);
        swapped[at + 64..at + 128].copy_from_slice(&body[at..at + 64]);
        assert_eq!(
            LogEntry::parse(&swapped),
            Err(ErrorCode::EncodingNonCanonical)
        );
        // Two heads of one chain.
        let mut same_key = e.clone();
        same_key.seen_heads = vec![head(0x10, 1, 1), head(0x10, 1, 2)];
        assert_eq!(same_key.encode(), Err(ErrorCode::EncodingNonCanonical));
        let mut repeated = body.clone();
        repeated[at + 64..at + 88].copy_from_slice(&body[at..at + 24]);
        assert_eq!(
            LogEntry::parse(&repeated),
            Err(ErrorCode::EncodingNonCanonical)
        );
        // Position 0 and the entry's own chain.
        for bad in [
            head(0x10, 1, 0),
            EntryRef {
                chain: e.chain,
                ..head(0, 1, 1)
            },
        ] {
            let mut bad_entry = e.clone();
            bad_entry.seen_heads = vec![bad];
            assert_eq!(bad_entry.encode(), Err(ErrorCode::EncodingNonCanonical));
            let mut body = entry(false, 1, 0).encode().unwrap();
            body[at..at + 64].copy_from_slice(&bad.encode());
            assert_eq!(LogEntry::parse(&body), Err(ErrorCode::EncodingNonCanonical));
        }
        // 65 heads.
        let many = entry(false, 65, 0);
        assert_eq!(many.encode(), Err(ErrorCode::EncodingLengthExceeded));
        let mut body = entry(false, 64, 0).encode().unwrap();
        body[AT_SEEN_HEADS_NONE..AT_SEEN_HEADS_NONE + 4].copy_from_slice(&65u32.to_be_bytes());
        assert_eq!(
            LogEntry::parse(&body),
            Err(ErrorCode::EncodingLengthExceeded)
        );
    }

    #[test]
    fn rejects_bad_parents_and_suite() {
        let e = entry(false, 0, 2);
        let body = e.encode().unwrap();
        // The parents list starts after stream_id.
        let at = AT_SEEN_HEADS_NONE + 4 + 16 + 4;
        let mut swapped = body.clone();
        swapped[at..at + 32].copy_from_slice(&body[at + 32..at + 64]);
        swapped[at + 32..at + 64].copy_from_slice(&body[at..at + 32]);
        assert_eq!(
            LogEntry::parse(&swapped),
            Err(ErrorCode::EncodingNonCanonical)
        );
        let mut repeated = body.clone();
        repeated[at + 32..at + 64].copy_from_slice(&body[at..at + 32]);
        assert_eq!(
            LogEntry::parse(&repeated),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            entry(false, 0, 17).encode(),
            Err(ErrorCode::EncodingLengthExceeded)
        );
        let mut body = entry(false, 0, 16).encode().unwrap();
        body[at - 4..at].copy_from_slice(&17u32.to_be_bytes());
        assert_eq!(
            LogEntry::parse(&body),
            Err(ErrorCode::EncodingLengthExceeded)
        );
    }

    #[test]
    fn an_unknown_aead_suite_parses() {
        // The suite byte follows the parents.
        let e = entry(false, 0, 0);
        let suite_at = AT_SEEN_HEADS_NONE + 4 + 16 + 4;
        let mut newer = e.clone();
        let Section::Ordinary(section) = &mut newer.section else {
            unreachable!()
        };
        section.aead_suite = 0x02;
        let body = patched(&e, suite_at, &[0x02]);
        assert_eq!(newer.encode().as_deref(), Ok(&body[..]));
        assert_eq!(LogEntry::parse(&body), Ok(newer.clone()));
        assert!(newer.needs_newer_version());
        assert!(!e.needs_newer_version());
    }

    #[test]
    fn an_unknown_critical_ext_tag_parses_and_round_trips() {
        for mut e in [entry(false, 0, 0), generation_close()] {
            e.ext.set(0x0007, vec![9]);
            assert!(!e.needs_newer_version());
            e.ext.set(0x8007, vec![9]);
            let body = e.encode().unwrap();
            assert_eq!(LogEntry::parse(&body), Ok(e.clone()));
            assert!(e.needs_newer_version());
        }
        // The limit of 16 384 bytes stays.
        let mut e = entry(false, 0, 0);
        e.ext.set(0x8007, vec![0; codec::EXT_MAX_LEN]);
        assert_eq!(e.encode(), Err(ErrorCode::EncodingLengthExceeded));
    }

    #[test]
    fn encode_refuses_what_parse_refuses() {
        // A seen head with a nil device or segment 0: no panic, the parser's code.
        for bad in [
            EntryRef {
                chain: ChainId {
                    device_id: Uuid::nil(),
                    chain_segment: 1,
                },
                ..head(0x10, 1, 1)
            },
            head(0x10, 0, 1),
        ] {
            let mut e = entry(false, 0, 0);
            e.seen_heads = vec![bad];
            assert_eq!(e.encode(), Err(ErrorCode::EncodingNonCanonical));
            let mut body = entry(false, 1, 0).encode().unwrap();
            let at = AT_SEEN_HEADS_NONE + 4;
            body[at..at + 64].copy_from_slice(&bad.encode());
            assert_eq!(LogEntry::parse(&body), Err(ErrorCode::EncodingNonCanonical));
        }
        // Lists out of order are refused, not sorted behind the caller's back.
        let mut e = entry(false, 2, 2);
        e.seen_heads.reverse();
        assert_eq!(e.encode(), Err(ErrorCode::EncodingNonCanonical));
        let mut e = entry(false, 0, 2);
        let Section::Ordinary(section) = &mut e.section else {
            unreachable!()
        };
        section.parents.reverse();
        assert_eq!(e.encode(), Err(ErrorCode::EncodingNonCanonical));
        // An `ext` the parser would refuse.
        let mut e = entry(false, 0, 0);
        e.ext.set(1, vec![0; codec::EXT_MAX_LEN]);
        assert_eq!(e.encode(), Err(ErrorCode::EncodingLengthExceeded));
        // An unknown control kind keeps its `ext` inside the rest.
        let mut e = LogEntry {
            content_kind: 0x87,
            section: Section::UnknownControl(vec![0, 0, 0, 0]),
            ..generation_close()
        };
        e.ext.set(1, vec![1]);
        assert_eq!(e.encode(), Err(ErrorCode::EncodingNonCanonical));
    }

    #[test]
    fn rejects_bad_header_bytes() {
        let e = entry(true, 0, 1);
        // Nil space_id (at 1) and op_id (at 117).
        assert_eq!(
            LogEntry::parse(&patched(&e, 1, &[0; 16])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            LogEntry::parse(&patched(&e, 117, &[0; 16])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        // The checkpoint_ref flag is 0x00 or 0x01.
        assert_eq!(
            LogEntry::parse(&patched(&e, 169, &[0x02])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        // Nil stream_id and nil parent, after 33 bytes of checkpoint_ref and
        // the empty seen_heads.
        let stream_at = 169 + 33 + 4;
        assert_eq!(
            LogEntry::parse(&patched(&e, stream_at, &[0; 16])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        assert_eq!(
            LogEntry::parse(&patched(&e, stream_at + 16 + 4, &[0; 32])),
            Err(ErrorCode::EncodingNonCanonical)
        );
        // A non-critical ext entry is kept, and so is a critical one: the
        // entry is stored and not applied (2b M-4).
        let mut with_ext = entry(false, 0, 0);
        with_ext.ext.set(7, vec![9]);
        let body = with_ext.encode().unwrap();
        assert_eq!(LogEntry::parse(&body), Ok(with_ext.clone()));
        let mut critical = body.clone();
        let tag_at = body.len() - 7;
        critical[tag_at..tag_at + 2].copy_from_slice(&0x8007u16.to_be_bytes());
        let mut newer = with_ext;
        newer.ext = Tlv::default();
        newer.ext.set(0x8007, vec![9]);
        assert_eq!(LogEntry::parse(&critical), Ok(newer));
    }

    #[test]
    fn rejects_trailing_byte_and_cuts() {
        let body = entry(true, 1, 1).encode().unwrap();
        let mut longer = body.clone();
        longer.push(0);
        assert_eq!(
            LogEntry::parse(&longer),
            Err(ErrorCode::EncodingTrailingBytes)
        );
        for cut in 0..body.len() {
            assert!(LogEntry::parse(&body[..cut]).is_err(), "{cut}");
        }
        assert_eq!(
            LogEntry::parse(&[0x00]),
            Err(ErrorCode::EncodingUnknownEnum)
        );
    }

    #[test]
    fn unknown_control_kind_parses_header() {
        let close = generation_close().encode().unwrap();
        for kind in [0x83, 0x84, 0x87, 0xFF] {
            let mut body = close.clone();
            body[0] = kind;
            body.extend_from_slice(&[1, 2, 3]);
            let entry = LogEntry::parse(&body).unwrap();
            assert_eq!(entry.content_kind, kind);
            assert_eq!(entry.chain, chain(2, 1));
            assert_eq!(
                entry.section,
                Section::UnknownControl(vec![0, 0, 0, 0, 1, 2, 3])
            );
            assert_eq!(entry.encode().unwrap(), body);
        }
    }

    #[test]
    fn unknown_ordinary_kind_parses_as_ordinary() {
        let mut e = entry(true, 0, 1);
        e.content_kind = 0x04;
        let parsed = LogEntry::parse(&e.encode().unwrap()).unwrap();
        assert!(matches!(parsed.section, Section::Ordinary(_)));
        assert_eq!(parsed, e);
    }

    #[test]
    fn verify_rejects_kind_purpose_mismatch() {
        let key = SigningKey::from_seed(&[11; 32]);
        let public = key.public_key();
        let body = entry(true, 1, 1).encode().unwrap();
        let right = log_kind::sign(&key, SigAlg::Ed25519, &body)
            .unwrap()
            .to_bytes();
        assert_eq!(verify_entry(&public, &body, &right), LogEntry::parse(&body));
        // An ordinary body signed under log-control: refused (sig-log-007).
        let wrong = sig::sign_inner(&key, Purpose::LogControl, SigAlg::Hybrid, &body, &[0; 32])
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify_entry(&public, &body, &wrong),
            Err(ErrorCode::SignatureInvalid)
        );
        // A control body signed under log-entry: refused (sig-log-008).
        let close = generation_close().encode().unwrap();
        let wrong = sig::sign_inner(&key, Purpose::LogEntry, SigAlg::Hybrid, &close, &[0; 32])
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify_entry(&public, &close, &wrong),
            Err(ErrorCode::SignatureInvalid)
        );
        let right = log_kind::sign(&key, SigAlg::Hybrid, &close)
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify_entry(&public, &close, &right),
            Ok(generation_close())
        );
        // A good signature over bytes that do not parse.
        let mut bad = body.clone();
        bad.push(0);
        let signature = log_kind::sign(&key, SigAlg::Ed25519, &bad)
            .unwrap()
            .to_bytes();
        assert_eq!(
            verify_entry(&public, &bad, &signature),
            Err(ErrorCode::EncodingTrailingBytes)
        );
    }

    #[test]
    fn schema_id_rules() {
        assert!(is_schema_id(b"pim/event", "pim"));
        assert!(is_schema_id(b"pim/a-1", "pim"));
        for bad in [
            &b"notes/event"[..],
            b"pim/",
            b"pim/Event",
            b"pim/1x",
            b"pim/-x",
            b"pimevent",
            b"pi/event",
        ] {
            assert!(
                !is_schema_id(bad, "pim"),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // 33 + 1 + 31 = 65 bytes: the module part is too long first, so the
        // 64-byte limit cannot be reached alone; both refuse.
        let long = format!("{}/{}", "m".repeat(33), "r".repeat(31));
        assert_eq!(long.len(), 65);
        assert!(!is_schema_id(long.as_bytes(), &"m".repeat(33)));
        let longest = format!("{}/{}", "m".repeat(32), "r".repeat(31));
        assert_eq!(longest.len(), 64);
        assert!(is_schema_id(longest.as_bytes(), &"m".repeat(32)));
        assert!(!is_schema_id(
            format!("pim/{}", "r".repeat(32)).as_bytes(),
            "pim"
        ));
    }

    #[test]
    fn plaintext_round_trip_and_schema_form() {
        let plaintext = OperationPlaintext {
            schema_id: "pim/event".into(),
            schema_version: 2,
            payload: vec![1, 2, 3],
            ext: Tlv::default(),
        };
        let bytes = plaintext.encode().unwrap();
        assert_eq!(&bytes[..11], b"\x00\x09pim/event");
        assert_eq!(OperationPlaintext::parse(&bytes), Ok(plaintext.clone()));
        let bad = OperationPlaintext {
            schema_id: "pim/Event".into(),
            ..plaintext
        };
        assert_eq!(bad.encode(), Err(ErrorCode::EncodingNonCanonical));
        let mut bytes = bytes;
        bytes[6] = b'E';
        assert_eq!(
            OperationPlaintext::parse(&bytes),
            Err(ErrorCode::EncodingNonCanonical)
        );
    }

    /// The writer may fill the plaintext up to a round length: zeros to the
    /// end say nothing, any other byte there is refused.
    #[test]
    fn a_plaintext_ends_with_zeros_only() {
        let plaintext = OperationPlaintext {
            schema_id: "pim/event".into(),
            schema_version: 2,
            payload: vec![1, 2, 0],
            ext: Tlv::default(),
        };
        let bytes = plaintext.encode().unwrap();
        for zeros in [0, 1, 3, 1_024] {
            let mut padded = bytes.clone();
            padded.resize(bytes.len() + zeros, 0);
            assert_eq!(OperationPlaintext::parse(&padded), Ok(plaintext.clone()));
            for at in bytes.len()..padded.len() {
                let mut other = padded.clone();
                other[at] = 1;
                assert_eq!(
                    OperationPlaintext::parse(&other),
                    Err(ErrorCode::EncodingTrailingBytes),
                    "{at} of {zeros}"
                );
            }
        }
        // The zeros do not stand in for a field that is cut.
        for cut in 0..bytes.len() {
            assert!(OperationPlaintext::parse(&bytes[..cut]).is_err(), "{cut}");
        }
    }

    #[test]
    fn derived_id_binds_space() {
        let of = |space, schema, rest| derived_stream_id(&uuid(space), schema, &[7; 16], rest);
        let a = of(1, "pim/event", &b"rest"[..]);
        assert_eq!(a, of(1, "pim/event", b"rest"));
        assert_ne!(a, of(2, "pim/event", b"rest"));
        assert_ne!(a, of(1, "pim/task", b"rest"));
        assert_ne!(a, of(1, "pim/event", b"res"));
    }

    #[test]
    fn derived_id_needs_the_secret() {
        let of = |secret: &[u8; 16]| derived_stream_id(&uuid(1), "pim/event", secret, b"rest");
        let secret = [7; 16];
        for at in 0..secret.len() {
            let mut other = secret;
            other[at] ^= 1;
            assert_ne!(of(&secret), of(&other), "{at}");
        }
    }

    #[test]
    fn genesis_and_aad_bind_their_fields() {
        let g = chain_genesis(&uuid(1), 1, &chain(2, 1));
        assert_ne!(g, chain_genesis(&uuid(1), 2, &chain(2, 1)));
        assert_ne!(g, chain_genesis(&uuid(1), 1, &chain(2, 2)));
        assert_ne!(g, chain_genesis(&uuid(3), 1, &chain(2, 1)));
        let e = entry(true, 1, 1);
        let aad = entry_aad(&e).unwrap();
        let label = labels::AEAD_LOG_ENTRY.as_bytes();
        assert_eq!(aad[0], 0x02);
        assert_eq!(usize::from(aad[1]), label.len());
        assert_eq!(&aad[2..2 + label.len()], label);
        assert_eq!(aad.len(), 2 + label.len() + 1 + 16 + 4 + 16 + 16 + 16 + 4);
        // The chain fields and parents are not in the AAD.
        let moved = LogEntry {
            position: 9,
            chain: chain(2, 5),
            seen_heads: vec![],
            ..e.clone()
        };
        assert_eq!(entry_aad(&moved), Some(aad));
        assert_eq!(entry_aad(&generation_close()), None);
    }

    #[test]
    fn server_kind_table() {
        for kind in [0x01, 0x03, 0x80, 0x81, 0x82] {
            assert_eq!(server_accepts_kind(kind), Ok(()), "{kind}");
        }
        assert_eq!((KIND_CHAIN_SEAL, KIND_OBJECT_RELEASE), (0x85, 0x86));
        // 0x85 is the own store's chain seal, 0x86 is reserved for 2c: known
        // control kinds the server of version 2 does not take.
        for kind in [0x02, 0x04, 0x7F, 0x85, 0x86] {
            assert_eq!(
                server_accepts_kind(kind),
                Err(ErrorCode::LogKindNotAccepted),
                "{kind}"
            );
        }
        for kind in [0x83, 0x84, 0x87, 0xFF] {
            assert_eq!(
                server_accepts_kind(kind),
                Err(ErrorCode::LogControlKindUnknown),
                "{kind}"
            );
        }
        assert_eq!(
            server_accepts_kind(0x00),
            Err(ErrorCode::EncodingUnknownEnum)
        );
    }

    #[test]
    fn entry_ref_is_64_bytes_and_round_trips() {
        let r = head(9, 2, 3);
        let bytes = r.encode();
        assert_eq!(bytes.len(), ENTRY_REF_LEN);
        assert_eq!(EntryRef::parse(&bytes), Ok(r));
        assert_eq!(
            EntryRef::parse(&bytes[..63]),
            Err(ErrorCode::EncodingTruncated)
        );
    }
}
