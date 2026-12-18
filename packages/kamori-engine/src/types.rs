use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

use super::{CloudError, cloud::AccessTokenSource, outbox::HoldState};
use crate::pim::{PimResourceKind, PimValue};

/// Resource kind supported by the local DAV cache.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DavResourceKind {
    /// CardDAV contact payloads (`.vcf`).
    Contact,
    /// CalDAV calendar payloads (`.ics`).
    Calendar,
    /// Plain-text note payloads.
    Note,
}

impl DavResourceKind {
    /// Returns DAV path prefix used by local server routes.
    pub(crate) fn route_prefix(self) -> &'static str {
        match self {
            Self::Contact => "carddav",
            Self::Calendar => "caldav",
            Self::Note => "notes",
        }
    }

    /// Returns SQLite table name for the resource kind.
    pub(crate) fn table_name(self) -> &'static str {
        match self {
            Self::Contact => "contacts",
            Self::Calendar => "calendars",
            Self::Note => "notes",
        }
    }

    /// Returns SQLite payload column name for the resource kind.
    pub(crate) fn payload_column(self) -> &'static str {
        match self {
            Self::Contact => "vcard",
            Self::Calendar => "ical",
            Self::Note => "note_text",
        }
    }
}

/// Raw SQLCipher key. A ready key skips the passphrase derivation on every open.
///
/// Without a salt, SQLCipher keeps the random one it wrote into a new file. The
/// browser's storage gives a new file zeros there, so the web cache passes its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CacheKey {
    key: [u8; 32],
    salt: Option<[u8; 16]>,
}

impl CacheKey {
    /// A key whose salt SQLCipher chooses and keeps in the file.
    pub const fn new(key: [u8; 32]) -> Self {
        Self { key, salt: None }
    }

    /// A key with the salt of a new file, which the file then keeps.
    pub const fn with_salt(key: [u8; 32], salt: [u8; 16]) -> Self {
        Self {
            key,
            salt: Some(salt),
        }
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn salt(&self) -> Option<&[u8; 16]> {
        self.salt.as_ref()
    }
}

impl From<[u8; 32]> for CacheKey {
    fn from(key: [u8; 32]) -> Self {
        Self::new(key)
    }
}

impl TryFrom<&[u8]> for CacheKey {
    type Error = std::array::TryFromSliceError;

    fn try_from(key: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::new(key.try_into()?))
    }
}

impl std::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheKey")
            .field("key", &"<redacted>")
            .field("salt", &self.salt.map(hex::encode))
            .finish()
    }
}

/// The head the user edited is not the head of the branch any more: it changed since
/// the item was loaded. Nothing was written.
#[derive(Debug, thiserror::Error)]
#[error("PIM branch changed since it was loaded; sync and retry")]
pub struct BranchChanged;

/// The space has no key on this device, so nothing can be written to it.
#[derive(Debug, thiserror::Error)]
#[error("missing current key for security space {0}")]
pub struct MissingSpaceKey(pub Uuid);

/// The space's key is not registered, so there is none to forget. The web forgets the
/// keys of vanished spaces after a reload, when none is registered yet.
#[derive(Debug, thiserror::Error)]
#[error("missing key for security space {0}")]
pub struct KeyNotRegistered(pub Uuid);

/// This device has no approved identity to sign edits with.
#[derive(Debug, thiserror::Error)]
#[error("this device has not been approved for encrypted writes")]
pub struct NotApproved;

/// The deletion has no version before it on this device, so there is nothing to bring
/// back: it was never seen with contents, or a snapshot has replaced its history.
#[derive(Debug, thiserror::Error)]
#[error("the deleted item's contents are not on this device and cannot be restored")]
pub struct NothingToRestore;

/// A save is refused before anything is written: the space's log is at its soft limit
/// (counting what waits to be sent), or the owner's account is. Deletions are still
/// accepted. The text starts with the code, because the phone reads only the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpaceFull {
    #[error(
        "space_full: the space is almost out of room: items cannot be created or changed, only deleted"
    )]
    Space,
    #[error(
        "owner_storage_full: the space owner's account is almost out of room: items cannot be created or changed, only deleted"
    )]
    OwnerAccount,
}

impl SpaceFull {
    /// The code of the engine protocol.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Space => "space_full",
            Self::OwnerAccount => "owner_storage_full",
        }
    }
}

/// What the server last said about a space's log, in an answer of `/operations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceStorage {
    pub space_used: u64,
    pub space_soft: u64,
    /// The owner's account: `ok`, `soft` or `hard`.
    pub account_state: String,
    /// When the answer arrived.
    pub updated_at_ms: i64,
}

/// What a first-party client is told about an error of the runner: the code of the
/// engine protocol, and for [`EditChanged`] its counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorCode {
    pub code: String,
    pub edit_changed: Option<EditChanged>,
}

/// The code of an error the runner gives, found through any `anyhow` context. `None`
/// for a fault that has no code of its own.
pub fn error_code(error: &anyhow::Error) -> Option<ErrorCode> {
    fn find<T: std::error::Error + Send + Sync + 'static>(error: &anyhow::Error) -> Option<&T> {
        error.chain().find_map(|cause| cause.downcast_ref::<T>())
    }
    let plain = |code: &str| {
        Some(ErrorCode {
            code: code.to_owned(),
            edit_changed: None,
        })
    };
    if find::<CacheOpenError>(error).is_some() {
        plain("cache_unreadable")
    } else if find::<BranchChanged>(error).is_some() {
        plain("branch_changed")
    } else if find::<MissingSpaceKey>(error).is_some() {
        plain("missing_key")
    } else if find::<NotApproved>(error).is_some() {
        plain("not_approved")
    } else if find::<NothingToRestore>(error).is_some() {
        plain("not_restorable")
    } else if let Some(full) = find::<SpaceFull>(error) {
        plain(full.code())
    } else if let Some(changed) = find::<EditChanged>(error) {
        Some(ErrorCode {
            code: "edit_changed".to_owned(),
            edit_changed: Some(*changed),
        })
    } else {
        find::<CloudError>(error).and_then(|cloud| plain(cloud.code()))
    }
}

/// An item branch as a first-party client shows it, with the fields the core reads
/// from its text.
#[derive(Clone, Debug, PartialEq)]
pub struct PimItem {
    pub space_id: Uuid,
    pub item_id: Uuid,
    pub projection_id: String,
    pub head_operation_id: Uuid,
    pub kind: PimResourceKind,
    /// `None` if the core cannot read the text. The item is listed all the same.
    pub fields: Option<BTreeMap<String, PimValue>>,
    pub payload: Option<String>,
    /// More than one branch of the item is not deleted.
    pub conflict: bool,
}

/// A deleted branch, as the trash shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct DeletedPimItem {
    pub space_id: Uuid,
    pub item_id: Uuid,
    pub projection_id: String,
    /// The kind of the version that can be restored. Without one, a deleted calendar
    /// entry is taken for an event.
    pub kind: PimResourceKind,
    /// The deletion; a restore is made from it.
    pub tombstone_operation_id: Uuid,
    /// False if this device has no version before the deletion.
    pub restorable: bool,
    /// The fields of the version a restore brings back, if the core can read it.
    pub fields: Option<BTreeMap<String, PimValue>>,
    /// When the deletion was made, while it waits to be sent. The server's log keeps
    /// no time for it.
    pub deleted_at_ms: Option<i64>,
}

/// What a key rotation of a space sends, from one read of the cache: the log
/// position it covers, a signed snapshot under the new key for each item known in
/// full through it, and the items known only in part, which it names instead.
#[derive(Clone, Debug)]
pub struct RotationInputs {
    pub base: u64,
    pub snapshots: Vec<crate::operation_envelope::OperationEnvelopeV1>,
    pub quarantined_streams: Vec<Uuid>,
}

impl RotationInputs {
    /// What the server adds to the space's log for the snapshots: [`snapshot_charge`].
    pub fn snapshot_charge(&self) -> u64 {
        snapshot_charge(&self.snapshots)
    }
}

/// What the server charges for snapshots, as it counts them: each envelope's nonce,
/// ciphertext and signature, and its overhead per row. An invite whose snapshots would
/// take the log past its soft limit is refused.
pub fn snapshot_charge(snapshots: &[crate::operation_envelope::OperationEnvelopeV1]) -> u64 {
    let overhead = super::cache::OPERATION_STORAGE_OVERHEAD_BYTES as u64;
    snapshots
        .iter()
        .map(|snapshot| {
            (snapshot.nonce.len() + snapshot.ciphertext.len() + snapshot.signature.len()) as u64
                + overhead
        })
        .fold(0, u64::saturating_add)
}

/// How many items a space has, and how many deleted branches its trash shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemCount {
    pub space_id: Uuid,
    /// Items with at least one branch that is not deleted.
    pub items: u32,
    pub deleted: u32,
}

/// What a save or a deletion wrote, or wrote earlier under the same operation id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedEdit {
    pub operation_id: Uuid,
    pub item_id: Uuid,
    pub projection_id: String,
}

/// The cache file exists but cannot be opened: the supplied key is wrong or the file
/// is damaged. SQLCipher cannot always tell the two apart.
///
/// FRB turns errors into strings with `to_string()`, which prints only the
/// outermost anyhow layer. Keep this the root and outermost error on the whole
/// path from opening the cache to the FRB return, or clients lose the marker.
#[derive(Debug, thiserror::Error)]
pub enum CacheOpenError {
    #[error("cache_unreadable: the local cache is damaged or does not match the stored key")]
    Unreadable,
}

/// Configuration for [`super::LocalBridgeRunner`].
#[derive(Clone)]
pub struct LocalBridgeConfig {
    /// Path to the local SQLite cache file.
    pub sqlite_path: PathBuf,
    /// SQLCipher key for encrypting/decrypting the local cache file.
    pub sqlite_key: Option<CacheKey>,
    /// Local bind address for the embedded HTTP server.
    pub bind_addr: SocketAddr,
    /// Base URL of the cloud server.
    pub cloud_base_url: String,
    /// Bearer access token used for cloud API calls.
    pub access_token: String,
    /// Opaque refresh token used to rotate expired access tokens.
    pub refresh_token: Option<String>,
    /// Where new access tokens come from instead of a refresh: the web page. With it the
    /// access token may be empty, and the first request asks for one.
    pub access_token_source: Option<AccessTokenSource>,
    /// Approved device identity used to sign locally-created operations.
    pub device_identity: Option<LocalDeviceIdentity>,
    /// Dedicated random Basic Auth username for localhost DAV clients.
    pub dav_username: Option<String>,
    /// Dedicated random Basic Auth password for localhost DAV clients.
    pub dav_password: Option<String>,
}

/// As derived, except for the token source, which is only named.
impl std::fmt::Debug for LocalBridgeConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalBridgeConfig")
            .field("sqlite_path", &self.sqlite_path)
            .field("sqlite_key", &self.sqlite_key)
            .field("bind_addr", &self.bind_addr)
            .field("cloud_base_url", &self.cloud_base_url)
            .field("access_token", &self.access_token)
            .field("refresh_token", &self.refresh_token)
            .field(
                "access_token_source",
                &self.access_token_source.as_ref().map(|_| "page"),
            )
            .field("device_identity", &self.device_identity)
            .field("dav_username", &self.dav_username)
            .field("dav_password", &self.dav_password)
            .finish()
    }
}

impl LocalBridgeConfig {
    /// Builds a new configuration with default bind address `127.0.0.1:8181`.
    pub fn new(
        sqlite_path: impl Into<PathBuf>,
        cloud_base_url: impl Into<String>,
        access_token: impl Into<String>,
    ) -> Self {
        Self {
            sqlite_path: sqlite_path.into(),
            sqlite_key: None,
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 8181)),
            cloud_base_url: cloud_base_url.into(),
            access_token: access_token.into(),
            refresh_token: None,
            access_token_source: None,
            device_identity: None,
            dav_username: None,
            dav_password: None,
        }
    }

    /// Overrides the default local bind address.
    pub fn with_bind_addr(mut self, bind_addr: SocketAddr) -> Self {
        self.bind_addr = bind_addr;
        self
    }

    /// Sets SQLCipher key used for local cache encryption at rest.
    pub fn with_sqlite_key(mut self, key: impl Into<CacheKey>) -> Self {
        self.sqlite_key = Some(key.into());
        self
    }

    /// Sets refresh token used for access token rotation.
    pub fn with_refresh_token(mut self, refresh_token: impl Into<String>) -> Self {
        self.refresh_token = Some(refresh_token.into());
        self
    }

    /// Gets access tokens from `source` instead of rotating a refresh token.
    pub fn with_access_token_source(mut self, source: AccessTokenSource) -> Self {
        self.access_token_source = Some(source);
        self
    }

    /// Supplies the approved device signing identity for offline writes.
    pub fn with_device_identity(mut self, identity: LocalDeviceIdentity) -> Self {
        self.device_identity = Some(identity);
        self
    }

    /// Configures dedicated localhost DAV credentials (never the account password).
    pub fn with_dav_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.dav_username = Some(username.into());
        self.dav_password = Some(password.into());
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalDeviceIdentity {
    pub device_id: Uuid,
    pub signing_private_key: [u8; 32],
}

/// A single decrypted resource row stored in the local cache.
#[derive(Clone, Debug)]
pub struct LocalResource {
    /// DAV resource kind.
    pub kind: DavResourceKind,
    /// Collection identifier.
    pub collection_id: String,
    /// Resource identifier.
    pub resource_id: String,
    /// Resource contents in clear text.
    pub payload: String,
    /// SHA-256-based ETag for DAV responses.
    pub etag: String,
    /// Last update timestamp used by LWW conflict handling.
    pub updated_at_ms: i64,
}

/// One explicit materialized branch of a logical PIM stream.
///
/// First-party clients must use `projection_resource_id` together with
/// `head_operation_id` when mutating an existing item. This keeps conflict
/// branches distinct and provides optimistic concurrency without parsing DAV
/// filenames.
#[derive(Clone, Debug)]
pub struct MaterializedPimBranch {
    pub space_id: Uuid,
    pub logical_resource_id: Uuid,
    pub projection_resource_id: String,
    pub head_operation_id: Uuid,
    pub kind: DavResourceKind,
    pub payload: Option<String>,
    pub deleted: bool,
    pub conflict: bool,
}

/// Result of LWW upsert into the local cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// New row inserted.
    Inserted,
    /// Existing row updated.
    Updated,
    /// Incoming row ignored because it is stale.
    IgnoredStale,
}

/// Why a security space could not be synced completely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncStopReason {
    Offline,
    RateLimited,
    /// The server answered late, with a failure of its own or not at all.
    Unavailable,
    SessionEnded,
    /// The server refused the access token the web page has just given. The session
    /// may still be alive; only the page knows.
    AccessRefused,
    AccessLost,
    SpaceTrashed,
    /// The log continues with a key this device does not have.
    MissingKey,
    /// The log holds something that cannot be verified or applied.
    InvalidHistory,
    /// The local cache could not be read or written.
    Storage,
    /// One entry of the log could not be received within the server's time: the link
    /// is too slow for it. Tried again like any temporary stop; nothing is lost.
    ReadTooSlow,
}

impl SyncStopReason {
    const ALL: [Self; 11] = [
        Self::Offline,
        Self::RateLimited,
        Self::Unavailable,
        Self::SessionEnded,
        Self::AccessRefused,
        Self::AccessLost,
        Self::SpaceTrashed,
        Self::MissingKey,
        Self::InvalidHistory,
        Self::Storage,
        Self::ReadTooSlow,
    ];

    /// The stable code the app shows and stores.
    pub fn code(&self) -> &str {
        self.as_str()
    }

    /// The form the cache and the app use.
    #[doc(hidden)] // for crypto-core-lib bindings
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
            Self::SessionEnded => "session_ended",
            Self::AccessRefused => "access_refused",
            Self::AccessLost => "access_lost",
            Self::SpaceTrashed => "space_trashed",
            Self::MissingKey => "missing_key",
            Self::InvalidHistory => "invalid_history",
            Self::Storage => "storage",
            Self::ReadTooSlow => "read_too_slow",
        }
    }

    pub(super) fn parse(stored: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|reason| reason.as_str() == stored)
    }
}

/// `message` is for logs and diagnostics. It names no key, token, URL or contents.
#[derive(Clone, Debug)]
pub struct SyncStop {
    pub reason: SyncStopReason,
    pub message: String,
    /// The server answered a request with `server_busy`: a read after waiting it out as
    /// often as it may, a write at once, since writes are not sent again for it. Its
    /// budget is the session's, so the cycle ends here; the reason stays
    /// [`SyncStopReason::Unavailable`] and the app says the same.
    pub server_busy: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SpaceSyncReport {
    /// How many operations were applied, also if the space stopped afterwards.
    pub applied: u64,
    pub stopped: Option<SyncStop>,
    /// Edits are still waiting, and another pass would go on at once. Any other failure
    /// waits for the next save or sync.
    pub send_again: bool,
}

/// What is known about a space without asking the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceStatus {
    pub space_id: Uuid,
    /// False if its key is gone and only unsent edits are left.
    pub available: bool,
    /// When everything the server had was last received.
    pub synced_at_ms: Option<i64>,
    pub stopped: Option<SyncStopReason>,
    /// Edits that wait for their turn.
    pub pending: u32,
    pub blocked: u32,
    pub waiting_for_keys: u32,
}

/// An edit that is not being sent because of the server's answer to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldEdit {
    pub space_id: Uuid,
    pub operation_id: Uuid,
    /// Empty if it is not known any more.
    pub title: String,
    pub deletes_item: bool,
    pub state: HoldState,
    pub reason_code: String,
    /// How many other edits are discarded together with this one.
    pub dependents: u32,
    /// Which: the digest a discard passes back, so that only the chain the user saw
    /// is deleted.
    pub chain_digest: String,
}

/// A blocked edit that was not discarded because edits were made from it, or left the
/// queue, after the user was shown which would be deleted with it. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EditChanged {
    /// The number of edits made from it now.
    pub found: u32,
}

impl std::fmt::Display for EditChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the edit changed and was not discarded: {} edits made from it now, \
             not the ones shown",
            self.found
        )
    }
}

impl std::error::Error for EditChanged {}

/// A security space the signed-in account remembers in the encrypted cache, so that
/// the DAV bridge can serve it without the network. The key is wiped on drop.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct SpaceRecord {
    #[zeroize(skip)]
    pub space_id: Uuid,
    #[zeroize(skip)]
    pub name: String,
    #[zeroize(skip)]
    pub key_epoch: u32,
    pub cmk: [u8; 32],
    #[zeroize(skip)]
    pub sync_start_seq: u64,
    #[zeroize(skip)]
    pub read_only: bool,
}

impl std::fmt::Debug for SpaceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceRecord")
            .field("space_id", &self.space_id)
            .field("name", &self.name)
            .field("key_epoch", &self.key_epoch)
            .field("cmk", &"<redacted>")
            .field("sync_start_seq", &self.sync_start_seq)
            .field("read_only", &self.read_only)
            .finish()
    }
}
