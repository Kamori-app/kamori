//! The browser API of the sync engine, exported from the second WASM module
//! (`kamori_engine`) that the web app runs in a dedicated Worker.
//!
//! One engine serves one account, named by its `scope`. Its cache is encrypted with
//! SQLCipher and lives in OPFS, in the pool directory `kamori-web/<scope>/<generation>`.
//! An unreadable cache is never deleted: setting it aside moves the account to the
//! next generation, and the old directory stays as it was, with its journal.
//!
//! Every error is `{code, message, details?}` with the codes of the engine protocol;
//! every 64-bit number is a decimal string.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

use anyhow::{Context, anyhow};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_bytes::ByteBuf;
use sqlite_wasm_rs::vfs::VfsFilesManager;
use sqlite_wasm_vfs::sahpool::{OpfsSAHError, OpfsSAHPoolCfgBuilder, OpfsSAHPoolUtil, install};
use uuid::Uuid;
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetDirectoryOptions,
    FileSystemGetFileOptions, FileSystemReadWriteOptions, FileSystemSyncAccessHandle,
};
use zeroize::Zeroizing;

use crate::local_bridge_runner::SpaceSyncReport as RunnerSyncReport;
use crate::local_bridge_runner::{
    AccessTokenSource, CacheKey, CloudError, KeyNotRegistered, LocalBridgeConfig,
    LocalBridgeRunner, LocalDeviceIdentity, SpaceRecord, confirm_unreadable, error_code, rt,
    web_cache_key,
};
use crate::pim::{PimResourceKind, PimValue};

/// The version of the core that this engine module was built from.
#[wasm_bindgen]
pub fn engine_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// What one stage 4 vector file gave (`packages/kamori-crypto/vectors/v2`):
/// `skipped` counts the fixed-randomness cases, which a release module does not run.
#[derive(Serialize)]
struct CryptoVectorReport {
    file: String,
    passed: u32,
    skipped: u32,
    failed: Vec<String>,
}

/// Runs every case of one stage 4 vector file. Pure and stateless: no engine needs
/// to be open. Bytes that are no vector file throw `{code: "vector_file_malformed"}`;
/// the account code's files, which this module leaves out, throw
/// `{code: "vector_file_not_in_module"}`.
#[wasm_bindgen]
pub fn run_crypto_vectors(file: &[u8]) -> Result<JsValue, JsValue> {
    match kamori_crypto::v2::vectors::run(file) {
        Ok(report) => to_js(&CryptoVectorReport {
            file: report.file,
            passed: report.passed,
            skipped: report.skipped,
            failed: report.failed,
        }),
        Err(code) => Err(to_js(&EngineError {
            code: code.as_str().to_owned(),
            message: "not a stage 4 vector file".to_owned(),
            details: None,
        })?),
    }
}

/// The OPFS directory that holds every account's caches.
const ROOT: &str = "kamori-web";
/// The file beside an account's generations that names the current one.
const GENERATION_FILE: &str = "generation";
/// The database in each generation's pool.
const DATABASE: &str = "cache.sqlite3";
const VFS: &str = "kamori-web";
/// Each database and its journal take a slot.
const POOL_CAPACITY: usize = 16;
/// How long `open` waits for a worker that is ending to let go of the pool.
const POOL_WAIT_MS: i64 = 5_000;
const POOL_RETRY: Duration = Duration::from_millis(100);
/// A new item without an id is named from the save's id, so a repeat names it alike.
const NEW_ITEM: &[u8] = b"kamori-web-new-item";

thread_local! {
    /// One engine per worker: the pool is SQLite's default storage while it is open.
    static ENGINE_OPEN: Cell<bool> = const { Cell::new(false) };
    /// How the open engine asks the page for an access token. A function of the
    /// worker is neither `Send` nor `Sync`, so the runner's token source looks it up here.
    static PAGE_TOKENS: RefCell<Option<js_sys::Function>> = const { RefCell::new(None) };
}

/// The browser gives the engine no storage it can keep: it has no OPFS, the window
/// is private, another worker holds the account's pool, or the browser refused an
/// operation on its files (no space left, an I/O fault). The page tries again later;
/// nothing is set aside for it.
#[derive(Debug, thiserror::Error)]
#[error("the browser's storage is unavailable: {0}")]
struct StorageUnavailable(String);

/// The pool of the current generation cannot be taken because of what its files
/// hold: a slot header is damaged, or two slots name the same file. Like a cache the
/// key does not open, it is set aside once a second read says the same, and its
/// files stay as they are.
#[derive(Debug, thiserror::Error)]
#[error("the cache storage cannot be read: {0}")]
struct PoolUnreadable(String);

/// Why a generation's pool was not taken.
enum PoolRefused {
    /// The browser keeps no files for the engine, another worker holds them, or the
    /// browser refused an operation on them.
    Storage(StorageUnavailable),
    /// The files are there, but what they hold is not a pool the engine can take.
    Unreadable(PoolUnreadable),
}

impl PoolRefused {
    /// Only what the files themselves say makes a pool unreadable: the same answer
    /// comes back however often they are read. Every other refusal, a failure to grow
    /// the pool among them, is the browser's and may pass.
    fn of(action: &str, error: OpfsSAHError) -> Self {
        match error {
            OpfsSAHError::InvalidHeader { .. } | OpfsSAHError::DuplicateFilename(_) => {
                Self::Unreadable(PoolUnreadable(format!("{action}: {error}")))
            }
            error => Self::Storage(StorageUnavailable(format!("{action}: {error}"))),
        }
    }
}

impl From<PoolRefused> for anyhow::Error {
    fn from(refused: PoolRefused) -> Self {
        match refused {
            PoolRefused::Storage(error) => error.into(),
            PoolRefused::Unreadable(error) => error.into(),
        }
    }
}

#[derive(Serialize)]
struct EngineError {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<EditChangedDetails>,
}

#[derive(Serialize)]
struct EditChangedDetails {
    found: u32,
}

fn find<T: std::error::Error + Send + Sync + 'static>(error: &anyhow::Error) -> Option<&T> {
    error.chain().find_map(|cause| cause.downcast_ref::<T>())
}

/// The answer the page gets for an error: the browser's own storage errors, else the
/// runner's code, else `internal`.
fn engine_error(error: anyhow::Error) -> JsValue {
    let message = format!("{error:#}");
    let mut details = None;
    let code = if find::<PoolUnreadable>(&error).is_some() {
        "cache_unreadable".to_owned()
    } else if find::<StorageUnavailable>(&error).is_some() {
        "storage_unavailable".to_owned()
    } else if let Some(code) = error_code(&error) {
        details = code.edit_changed.map(|changed| EditChangedDetails {
            found: changed.found,
        });
        code.code
    } else {
        "internal".to_owned()
    };
    let answer = EngineError {
        code,
        message: message.clone(),
        details,
    };
    to_js(&answer).unwrap_or_else(|_| JsValue::from_str(&message))
}

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::new()
        .serialize_maps_as_objects(true)
        .serialize_missing_as_null(true);
    value
        .serialize(&serializer)
        .map_err(|error| JsValue::from_str(&format!("encode the answer: {error}")))
}

fn from_js<T: DeserializeOwned>(value: JsValue, what: &str) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|error| engine_error(anyhow!("{what}: {error}")))
}

fn uuid(value: &str, what: &str) -> Result<Uuid, JsValue> {
    Uuid::parse_str(value).map_err(|error| engine_error(anyhow!("{what}: {error}")))
}

/// The fields as a JavaScript value can carry them. A number holds integers up to 2^53
/// exactly, and a larger one, which another client may have written, would refuse the
/// whole answer. It is left out, as the core leaves out a date it cannot read: the
/// item is still listed, and an edit of other fields keeps its line.
fn js_fields(fields: Option<BTreeMap<String, PimValue>>) -> Option<BTreeMap<String, PimValue>> {
    const SAFE: i64 = (1 << 53) - 1;
    fields.map(|mut fields| {
        fields.retain(|_, value| {
            !matches!(value, PimValue::Integer(integer) if !(-SAFE..=SAFE).contains(integer))
        });
        fields
    })
}

/// A 64-bit number, which travels as a decimal string.
fn number(value: &str, what: &str) -> Result<u64, JsValue> {
    value
        .parse()
        .map_err(|error| engine_error(anyhow!("{what}: {error}")))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenOptions {
    scope: String,
    master_key: ByteBuf,
    cloud_base_url: String,
    device_identity: DeviceIdentity,
    account: String,
    /// The page's token, if it has one. Without it the first request asks the page.
    #[serde(default)]
    access_token: Option<String>,
}

/// Named as the protocol names it, or as the identity `generate_web_device_identity`
/// and desktop's `bridge_identity()` store it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceIdentity {
    #[serde(alias = "device_id")]
    device_id: Uuid,
    #[serde(alias = "signing_private_key")]
    signing_private_key: ByteBuf,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetAsideOptions {
    scope: String,
    master_key: ByteBuf,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemEdit {
    item_id: Option<Uuid>,
    kind: PimResourceKind,
    projection_id: Option<String>,
    expected_head_operation_id: Option<Uuid>,
    fields: BTreeMap<String, PimValue>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedEdit {
    operation_id: Uuid,
    item_id: Uuid,
    projection_id: String,
}

/// A saved edit, and whether the operation id was saved before: the answer is then
/// that earlier edit, whatever fields the repeat carried.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedUpsert {
    operation_id: Uuid,
    item_id: Uuid,
    projection_id: String,
    repeated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemDeletion {
    item_id: Uuid,
    kind: PimResourceKind,
    projection_id: Option<String>,
    expected_head_operation_id: Option<Uuid>,
}

/// A branch of an item, with the fields the core reads from its text.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemBranch {
    space_id: Uuid,
    item_id: Uuid,
    projection_id: String,
    head_operation_id: Uuid,
    kind: PimResourceKind,
    fields: Option<BTreeMap<String, PimValue>>,
    payload: Option<String>,
    conflict: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeletedItem {
    space_id: Uuid,
    item_id: Uuid,
    projection_id: String,
    kind: PimResourceKind,
    tombstone_operation_id: Uuid,
    restorable: bool,
    fields: Option<BTreeMap<String, PimValue>>,
    deleted_at_ms: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemCount {
    space_id: Uuid,
    items: u32,
    deleted: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeldEdit {
    space_id: Uuid,
    operation_id: Uuid,
    title: String,
    deletes_item: bool,
    state: String,
    reason_code: String,
    dependents: u32,
    chain_digest: String,
}

/// A space the account remembers, as the page's catalog gives it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RememberedSpace {
    space_id: Uuid,
    name: String,
    key_epoch: u32,
    key: ByteBuf,
    sync_start_seq: String,
    read_only: bool,
}

/// A remembered space as the page may see it: everything but the key.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CachedSpace {
    space_id: Uuid,
    name: String,
    key_epoch: u32,
    read_only: bool,
}

fn cached_spaces(spaces: &[SpaceRecord]) -> Vec<CachedSpace> {
    spaces
        .iter()
        .map(|space| CachedSpace {
            space_id: space.space_id,
            name: space.name.clone(),
            key_epoch: space.key_epoch,
            read_only: space.read_only,
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpaceStatus {
    space_id: Uuid,
    available: bool,
    synced_at_ms: Option<String>,
    stopped: Option<String>,
    pending: u32,
    blocked: u32,
    waiting_for_keys: u32,
}

/// What the server last said about a space's log. Every number is a decimal string.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpaceStorage {
    space_used: String,
    space_soft: String,
    account_state: String,
    updated_at_ms: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotationInputs {
    base: String,
    snapshots: Vec<crate::operation_envelope::OperationEnvelopeV1>,
    quarantined_streams: Vec<Uuid>,
    /// What the server adds to the log for the snapshots, as a decimal string.
    snapshot_charge: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncStop {
    reason: String,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpaceSyncReport {
    applied: String,
    stopped: Option<SyncStop>,
    send_again: bool,
}

impl From<RunnerSyncReport> for SpaceSyncReport {
    fn from(report: RunnerSyncReport) -> Self {
        Self {
            applied: report.applied.to_string(),
            stopped: report.stopped.map(|stop| SyncStop {
                reason: stop.reason.code().to_owned(),
                message: stop.message,
            }),
            send_again: report.send_again,
        }
    }
}

/// The reports of a pass, by space id.
fn sync_reports(reports: BTreeMap<Uuid, RunnerSyncReport>) -> Result<JsValue, JsValue> {
    let reports: BTreeMap<Uuid, SpaceSyncReport> = reports
        .into_iter()
        .map(|(space_id, report)| (space_id, report.into()))
        .collect();
    to_js(&reports)
}

#[derive(Serialize)]
struct SetAside {
    generation: String,
}

/// The scope names directories, so only the account hash of `accountScope` is one.
fn checked_scope(scope: &str) -> anyhow::Result<&str> {
    anyhow::ensure!(
        (16..=64).contains(&scope.len())
            && scope
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "the scope must be 16 to 64 lowercase hex digits"
    );
    Ok(scope)
}

fn exact_key(bytes: ByteBuf, what: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(bytes.into_vec());
    let key =
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| anyhow!("{what} must be 32 bytes"))?;
    Ok(Zeroizing::new(key))
}

/// Marks the worker's one engine as taken until it is dropped, unless it was kept.
struct EngineSlot {
    kept: bool,
}

impl EngineSlot {
    fn take() -> anyhow::Result<Self> {
        anyhow::ensure!(
            !ENGINE_OPEN.replace(true),
            "another engine is open in this worker"
        );
        Ok(Self { kept: false })
    }

    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for EngineSlot {
    fn drop(&mut self) {
        if !self.kept {
            ENGINE_OPEN.set(false);
        }
    }
}

/// The sync engine of one account in this worker.
#[wasm_bindgen]
pub struct WebEngine {
    opened: RefCell<Option<Opened>>,
    /// Calls that hold the runner, and with it the cache's connection.
    calls: Cell<u32>,
}

/// A call's hold on the runner. The pool may be let go only when none is left.
struct Call<'a> {
    runner: LocalBridgeRunner,
    calls: &'a Cell<u32>,
}

impl std::ops::Deref for Call<'_> {
    type Target = LocalBridgeRunner;

    fn deref(&self) -> &LocalBridgeRunner {
        &self.runner
    }
}

impl Drop for Call<'_> {
    fn drop(&mut self) {
        self.calls.set(self.calls.get() - 1);
    }
}

struct Opened {
    runner: LocalBridgeRunner,
    pool: OpfsSAHPoolUtil,
}

#[wasm_bindgen]
impl WebEngine {
    /// The only way to open an engine: takes the account's pool in its current
    /// generation, opens the encrypted cache and starts the runner. A cache the key
    /// does not open is `cache_unreadable` and stays as it is.
    ///
    /// `access_tokens(rejected)` gets an access token from the page. `rejected` is the
    /// token the server has just refused, or `null` for the first request. Its promise
    /// answers `{token}`, or `{code}` with `session_ended`, `offline` or another code.
    /// Any other code, `account_changed` among them, is taken as `unavailable`.
    pub async fn open(
        options: JsValue,
        access_tokens: js_sys::Function,
    ) -> Result<WebEngine, JsValue> {
        let options: OpenOptions = from_js(options, "open options")?;
        open(options, access_tokens).await.map_err(engine_error)
    }

    /// Moves the account to a new generation when its cache cannot be read, so that
    /// the next `open` starts an empty one. The old generation is left as it is. A
    /// cache that the key opens is not set aside, and one that does not exist yet
    /// needs nothing. Only a refusal that two reads confirm sets a cache aside: a
    /// fault of the browser's storage is `storage_unavailable` and changes nothing.
    /// Answers the generation that `open` uses now.
    #[wasm_bindgen(js_name = setAsideUnreadable)]
    pub async fn set_aside_unreadable(options: JsValue) -> Result<JsValue, JsValue> {
        let options: SetAsideOptions = from_js(options, "set-aside options")?;
        let generation = set_aside(options).await.map_err(engine_error)?;
        to_js(&SetAside {
            generation: generation.to_string(),
        })
    }

    #[wasm_bindgen(js_name = registerSpaceKey)]
    pub async fn register_space_key(
        &self,
        space_id: String,
        epoch: u32,
        key: Vec<u8>,
        sync_start_seq: String,
    ) -> Result<(), JsValue> {
        let runner = self.runner()?;
        let key = exact_key(ByteBuf::from(key), "the space key").map_err(engine_error)?;
        let sync_start_seq: u64 = sync_start_seq
            .parse()
            .map_err(|error| engine_error(anyhow!("the sync start: {error}")))?;
        runner
            .register_collection_key_epoch_from(space_id, epoch, *key, sync_start_seq)
            .await
            .map_err(engine_error)
    }

    /// Saves an edit under `client_op_id`. A repeat with the same id changes nothing
    /// and answers what the first save wrote, with `repeated` set.
    #[wasm_bindgen(js_name = upsertItem)]
    pub async fn upsert_item(
        &self,
        space_id: String,
        edit: JsValue,
        client_op_id: String,
    ) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let client_op_id = uuid(&client_op_id, "the operation id")?;
        let edit: ItemEdit = from_js(edit, "the edit")?;
        let item_id = edit
            .item_id
            .unwrap_or_else(|| Uuid::new_v5(&client_op_id, NEW_ITEM));
        let repeated = runner
            .has_saved_edit(space_id, client_op_id)
            .await
            .map_err(engine_error)?;
        let saved = runner
            .upsert_pim_branch_as(
                space_id,
                item_id,
                edit.projection_id,
                edit.expected_head_operation_id,
                edit.kind,
                edit.fields,
                client_op_id,
            )
            .await
            .map_err(engine_error)?;
        to_js(&SavedUpsert {
            operation_id: saved.operation_id,
            item_id: saved.item_id,
            projection_id: saved.projection_id,
            repeated,
        })
    }

    /// Deletes one branch of an item under `client_op_id`: the main one without a
    /// `projectionId`. A repeat changes nothing and answers what the first one wrote.
    #[wasm_bindgen(js_name = deleteItem)]
    pub async fn delete_item(
        &self,
        space_id: String,
        deletion: JsValue,
        client_op_id: String,
    ) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let client_op_id = uuid(&client_op_id, "the operation id")?;
        let deletion: ItemDeletion = from_js(deletion, "the deletion")?;
        let saved = runner
            .delete_pim_branch_as(
                space_id,
                deletion.item_id,
                deletion.projection_id,
                deletion.expected_head_operation_id,
                deletion.kind,
                client_op_id,
            )
            .await
            .map_err(engine_error)?;
        to_js(&SavedEdit {
            operation_id: saved.operation_id,
            item_id: saved.item_id,
            projection_id: saved.projection_id,
        })
    }

    /// The items of one space, or of every space the engine knows, without deleted ones.
    /// Their fields are read by the core; `fields` is null for a text it cannot read.
    #[wasm_bindgen(js_name = listItems)]
    pub async fn list_items(&self, space_id: Option<String>) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let mut items = Vec::new();
        for space_id in spaces(&runner, space_id).await? {
            let listed = runner
                .list_pim_items(space_id)
                .await
                .map_err(engine_error)?;
            items.extend(listed.into_iter().map(|item| ItemBranch {
                space_id: item.space_id,
                item_id: item.item_id,
                projection_id: item.projection_id,
                head_operation_id: item.head_operation_id,
                kind: item.kind,
                fields: js_fields(item.fields),
                payload: item.payload,
                conflict: item.conflict,
            }));
        }
        to_js(&items)
    }

    /// The deleted branches of one space, or of every space the engine knows, newest
    /// first within a space.
    #[wasm_bindgen(js_name = listDeletedItems)]
    pub async fn list_deleted_items(&self, space_id: Option<String>) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let mut items = Vec::new();
        for space_id in spaces(&runner, space_id).await? {
            let listed = runner
                .list_deleted_pim_items(space_id)
                .await
                .map_err(engine_error)?;
            items.extend(listed.into_iter().map(|item| DeletedItem {
                space_id: item.space_id,
                item_id: item.item_id,
                projection_id: item.projection_id,
                kind: item.kind,
                tombstone_operation_id: item.tombstone_operation_id,
                restorable: item.restorable,
                fields: js_fields(item.fields),
                deleted_at_ms: item.deleted_at_ms.map(|ms| ms.to_string()),
            }));
        }
        to_js(&items)
    }

    /// Brings a deleted branch back under `client_op_id`. A repeat changes nothing and
    /// answers what the first one wrote.
    #[wasm_bindgen(js_name = restoreItem)]
    pub async fn restore_item(
        &self,
        space_id: String,
        tombstone_operation_id: String,
        client_op_id: String,
    ) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let tombstone = uuid(&tombstone_operation_id, "the deletion's id")?;
        let client_op_id = uuid(&client_op_id, "the operation id")?;
        let saved = runner
            .restore_pim_item_as(space_id, tombstone, client_op_id)
            .await
            .map_err(engine_error)?;
        to_js(&SavedEdit {
            operation_id: saved.operation_id,
            item_id: saved.item_id,
            projection_id: saved.projection_id,
        })
    }

    /// For every space the engine knows: its items, and the deleted branches in its trash.
    #[wasm_bindgen(js_name = itemCounts)]
    pub async fn item_counts(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let counts: Vec<ItemCount> = runner
            .item_counts()
            .await
            .map_err(engine_error)?
            .into_iter()
            .map(|count| ItemCount {
                space_id: count.space_id,
                items: count.items,
                deleted: count.deleted,
            })
            .collect();
        to_js(&counts)
    }

    #[wasm_bindgen(js_name = spaceStatuses)]
    pub async fn space_statuses(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let statuses = runner.space_statuses().await.map_err(engine_error)?;
        let statuses: Vec<SpaceStatus> = statuses
            .into_iter()
            .map(|status| SpaceStatus {
                space_id: status.space_id,
                available: status.available,
                synced_at_ms: status.synced_at_ms.map(|ms| ms.to_string()),
                stopped: status.stopped.map(|reason| reason.code().to_owned()),
                pending: status.pending,
                blocked: status.blocked,
                waiting_for_keys: status.waiting_for_keys,
            })
            .collect();
        to_js(&statuses)
    }

    /// Receives and sends one space. A space that stops says why in its report.
    #[wasm_bindgen(js_name = syncSpace)]
    pub async fn sync_space(&self, space_id: String) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        to_js(&SpaceSyncReport::from(runner.sync_space(space_id).await))
    }

    /// Receives and sends every space whose key is registered. Answers a report by
    /// space id.
    #[wasm_bindgen(js_name = syncSpaces)]
    pub async fn sync_spaces(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        sync_reports(runner.sync_spaces().await)
    }

    /// Sends what is queued. Answers a report by space id for the spaces that had any.
    #[wasm_bindgen(js_name = sendPending)]
    pub async fn send_pending(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let pass = runner.send_pending();
        sync_reports(pass.await)
    }

    /// Takes the access token the page got by refreshing the session: the refresh
    /// ended the token the engine holds, and the next request carries the new one
    /// instead of learning it from a 401. An empty token changes nothing.
    #[wasm_bindgen(js_name = setAccessToken)]
    pub async fn set_access_token(&self, token: String) -> Result<(), JsValue> {
        self.runner()?.adopt_access_token(token).await;
        Ok(())
    }

    /// Forgets the key of a space, for one the account cannot reach any more. Its
    /// unsent edits stay. A key that is not registered, as after a reload, has nothing
    /// to forget: that is no error.
    #[wasm_bindgen(js_name = unregisterSpaceKey)]
    pub async fn unregister_space_key(&self, space_id: String) -> Result<(), JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        match runner.unregister_collection_key(space_id.to_string()).await {
            Err(error) if find::<KeyNotRegistered>(&error).is_some() => Ok(()),
            forgotten => forgotten.map_err(engine_error),
        }
    }

    /// Replaces the spaces the account remembers and registers their keys.
    #[wasm_bindgen(js_name = rememberSpaces)]
    pub async fn remember_spaces(&self, records: JsValue) -> Result<(), JsValue> {
        let runner = self.runner()?;
        let records: Vec<RememberedSpace> = from_js(records, "the spaces")?;
        let mut spaces = Vec::with_capacity(records.len());
        for record in records {
            spaces.push(SpaceRecord {
                space_id: record.space_id,
                name: record.name,
                key_epoch: record.key_epoch,
                cmk: *exact_key(record.key, "the space key").map_err(engine_error)?,
                sync_start_seq: number(&record.sync_start_seq, "the sync start")?,
                read_only: record.read_only,
            });
        }
        runner.remember_spaces(spaces).await.map_err(engine_error)
    }

    /// Registers the keys of the spaces the cache remembers, for a start without the
    /// server's list: what the device has stays readable and writable. The keys stay
    /// in the engine; the page gets each space's id, name, epoch and access.
    #[wasm_bindgen(js_name = registerRememberedSpaces)]
    pub async fn register_remembered_spaces(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let spaces = runner
            .register_remembered_spaces()
            .await
            .map_err(engine_error)?;
        to_js(&cached_spaces(&spaces))
    }

    /// The spaces the cache remembers, as [`Self::register_remembered_spaces`] answers
    /// them, without registering anything: a tab without the server's list shows them.
    #[wasm_bindgen(js_name = rememberedSpaces)]
    pub async fn remembered_spaces(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let spaces = runner.remembered_spaces().await.map_err(engine_error)?;
        to_js(&cached_spaces(&spaces))
    }

    /// Holds this device's unsent edits of the spaces the server's list does not
    /// name, so that they can be seen, discarded or sent if the space comes back.
    #[wasm_bindgen(js_name = holdEditsOfMissingSpaces)]
    pub async fn hold_edits_of_missing_spaces(&self, listed_ids: JsValue) -> Result<(), JsValue> {
        let runner = self.runner()?;
        let listed: BTreeSet<Uuid> = from_js(listed_ids, "the listed spaces")?;
        runner
            .hold_edits_of_missing_spaces(&listed)
            .await
            .map_err(engine_error)
    }

    /// The edits the server refused, or that wait for keys, oldest first.
    #[wasm_bindgen(js_name = heldEdits)]
    pub async fn held_edits(&self) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let held: Vec<HeldEdit> = runner
            .held_edits()
            .await
            .map_err(engine_error)?
            .into_iter()
            .map(|edit| HeldEdit {
                space_id: edit.space_id,
                operation_id: edit.operation_id,
                title: edit.title,
                deletes_item: edit.deletes_item,
                state: edit.state.code().to_owned(),
                reason_code: edit.reason_code,
                dependents: edit.dependents,
                chain_digest: edit.chain_digest,
            })
            .collect();
        to_js(&held)
    }

    /// Puts the blocked edits of a space back in the queue; the next pass sends them.
    #[wasm_bindgen(js_name = releaseBlockedEdits)]
    pub async fn release_blocked_edits(&self, space_id: String) -> Result<(), JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        runner
            .release_blocked_edits(space_id)
            .await
            .map_err(engine_error)
    }

    /// Gives up a blocked edit and the edits made from it, and answers how many were
    /// lost. `expected_chain` is the `chainDigest` of the held edit the user was shown:
    /// another chain, even of the same size, is `edit_changed`. A repeat with the same
    /// `client_op_id` answers the first count.
    #[wasm_bindgen(js_name = discardBlockedEdit)]
    pub async fn discard_blocked_edit(
        &self,
        space_id: String,
        operation_id: String,
        expected_chain: String,
        client_op_id: String,
    ) -> Result<u32, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let operation_id = uuid(&operation_id, "the edit's id")?;
        let client_op_id = uuid(&client_op_id, "the operation id")?;
        runner
            .discard_blocked_edit_as(space_id, operation_id, Some(expected_chain), client_op_id)
            .await
            .map_err(engine_error)
    }

    /// What the server last said about the space's log, or `null` before any answer
    /// said it. New and changed items are refused at its soft limit.
    #[wasm_bindgen(js_name = spaceStorage)]
    pub async fn space_storage(&self, space_id: String) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let storage = runner.space_storage(space_id).await.map_err(engine_error)?;
        to_js(&storage.map(|storage| SpaceStorage {
            space_used: storage.space_used.to_string(),
            space_soft: storage.space_soft.to_string(),
            account_state: storage.account_state,
            updated_at_ms: storage.updated_at_ms.to_string(),
        }))
    }

    /// How far the space's log has been received.
    #[wasm_bindgen(js_name = spaceCursor)]
    pub async fn space_cursor(&self, space_id: String) -> Result<String, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let cursor = runner.space_cursor(space_id).await.map_err(engine_error)?;
        Ok(cursor.to_string())
    }

    /// What a key rotation of the space sends, from one read of the cache: `base`
    /// (how far its log has been received), a signed snapshot under the new key for
    /// each item known in full through `base`, and the items known only in part
    /// (`quarantinedStreams`), which the rotation names instead.
    #[wasm_bindgen(js_name = rotationInputs)]
    pub async fn rotation_inputs(
        &self,
        space_id: String,
        new_epoch: u32,
        new_key: Vec<u8>,
    ) -> Result<JsValue, JsValue> {
        let runner = self.runner()?;
        let space_id = uuid(&space_id, "the space id")?;
        let new_key = exact_key(ByteBuf::from(new_key), "the new key").map_err(engine_error)?;
        let inputs = runner
            .rotation_inputs(space_id, new_epoch, *new_key)
            .await
            .map_err(engine_error)?;
        to_js(&RotationInputs {
            base: inputs.base.to_string(),
            snapshot_charge: inputs.snapshot_charge().to_string(),
            snapshots: inputs.snapshots,
            quarantined_streams: inputs.quarantined_streams,
        })
    }

    /// Stops sending, waits for the calls under way, closes the cache and lets go of
    /// the pool, so that another worker can open it. Closing twice does nothing.
    pub async fn close(&self) -> Result<(), JsValue> {
        self.shut().await
    }

    /// Ends the account's session in this engine: it stops sending, closes the cache
    /// and lets go of the pool. Nothing is deleted: the cache and its unsent edits wait
    /// for the next sign-in.
    #[wasm_bindgen(js_name = signOut)]
    pub async fn sign_out(&self) -> Result<(), JsValue> {
        self.shut().await
    }
}

impl WebEngine {
    async fn shut(&self) -> Result<(), JsValue> {
        // Taken first, so that no call starts meanwhile.
        let Some(opened) = self.opened.borrow_mut().take() else {
            return Ok(());
        };
        opened.runner.stop_sending().await;
        let Opened { runner, pool } = opened;
        drop(runner);
        while self.calls.get() > 0 {
            rt::sleep(POOL_RETRY).await;
        }
        let released = release(&pool);
        PAGE_TOKENS.set(None);
        ENGINE_OPEN.set(false);
        released.map_err(engine_error)
    }

    fn runner(&self) -> Result<Call<'_>, JsValue> {
        let runner = self
            .opened
            .borrow()
            .as_ref()
            .map(|opened| opened.runner.clone())
            .ok_or_else(|| engine_error(anyhow!("the engine is closed")))?;
        self.calls.set(self.calls.get() + 1);
        Ok(Call {
            runner,
            calls: &self.calls,
        })
    }
}

/// An engine that JavaScript frees without `close` lets go of what it can at once.
impl Drop for WebEngine {
    fn drop(&mut self) {
        let Some(Opened { runner, pool }) = self.opened.get_mut().take() else {
            return;
        };
        drop(runner);
        // A call under way holds the cache; then the pool stays taken until the
        // worker ends, which is safe.
        if self.calls.get() == 0 && release(&pool).is_ok() {
            PAGE_TOKENS.set(None);
            ENGINE_OPEN.set(false);
        }
    }
}

/// The space asked for, or every space the engine knows.
async fn spaces(
    runner: &LocalBridgeRunner,
    space_id: Option<String>,
) -> Result<Vec<Uuid>, JsValue> {
    match space_id {
        Some(space_id) => Ok(vec![uuid(&space_id, "the space id")?]),
        None => Ok(runner
            .space_statuses()
            .await
            .map_err(engine_error)?
            .into_iter()
            .map(|status| status.space_id)
            .collect()),
    }
}

/// Asks the page through [`PAGE_TOKENS`]. A page that cannot answer leaves the session
/// as it is: only its `session_ended` ends it.
fn page_token_source() -> AccessTokenSource {
    std::sync::Arc::new(|rejected: String| {
        Box::pin(async move {
            let Some(ask) = PAGE_TOKENS.with_borrow(Clone::clone) else {
                return Err(CloudError::Unavailable);
            };
            let rejected = if rejected.is_empty() {
                JsValue::NULL
            } else {
                JsValue::from_str(&rejected)
            };
            let promise = ask
                .call1(&JsValue::NULL, &rejected)
                .map_err(|_| CloudError::Unavailable)?;
            let answer = JsFuture::from(js_sys::Promise::resolve(&promise))
                .await
                .map_err(|_| CloudError::Unavailable)?;
            page_token(&answer)
        })
    })
}

/// `{token}` is a token; `{code}` says why there is none.
fn page_token(answer: &JsValue) -> Result<String, CloudError> {
    let field = |name: &str| {
        js_sys::Reflect::get(answer, &JsValue::from_str(name))
            .ok()
            .and_then(|value| value.as_string())
    };
    if let Some(token) = field("token").filter(|token| !token.trim().is_empty()) {
        return Ok(token);
    }
    Err(match field("code").as_deref() {
        Some("session_ended") => CloudError::SessionEnded,
        Some("offline") => CloudError::Offline,
        _ => CloudError::Unavailable,
    })
}

async fn open(options: OpenOptions, access_tokens: js_sys::Function) -> anyhow::Result<WebEngine> {
    let scope = checked_scope(&options.scope)?;
    let master_key = exact_key(options.master_key, "the master key")?;
    let signing_private_key = exact_key(
        options.device_identity.signing_private_key,
        "the signing key",
    )?;
    let slot = EngineSlot::take()?;
    let scope_directory = scope_directory(scope).await?;
    let generation = current_generation(&scope_directory).await?;
    let pool = install_pool(&pool_directory(scope, generation)).await?;
    let access_token = options.access_token.unwrap_or_default();
    let config = LocalBridgeConfig::new(DATABASE, options.cloud_base_url, access_token)
        .with_sqlite_key(web_cache_key(&master_key))
        .with_device_identity(LocalDeviceIdentity {
            device_id: options.device_identity.device_id,
            signing_private_key: *signing_private_key,
        })
        .with_access_token_source(page_token_source());
    PAGE_TOKENS.set(Some(access_tokens));
    let started = match LocalBridgeRunner::new(config) {
        Ok(runner) => match runner.start_web_session(&options.account).await {
            Ok(()) => Ok(runner),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    match started {
        Ok(runner) => {
            slot.keep();
            Ok(WebEngine {
                opened: RefCell::new(Some(Opened { runner, pool })),
                calls: Cell::new(0),
            })
        }
        Err(error) => {
            PAGE_TOKENS.set(None);
            // The runner is gone, and with it the database: the pool can go too.
            if let Err(release_error) = release(&pool) {
                tracing::warn!(%release_error, "the pool stays taken after a failed open");
            }
            Err(error)
        }
    }
}

async fn set_aside(options: SetAsideOptions) -> anyhow::Result<u64> {
    let scope = checked_scope(&options.scope)?;
    let key = web_cache_key(&*exact_key(options.master_key, "the master key")?);
    let _slot = EngineSlot::take()?;
    let scope_directory = scope_directory(scope).await?;
    let generation = current_generation(&scope_directory).await?;
    // Asked twice, as a key that does not open the cache is: one read does not decide.
    let mut refusals = 0;
    loop {
        match install_pool(&pool_directory(scope, generation)).await {
            Ok(pool) => {
                let unreadable = unreadable(&pool, &key);
                // Nothing is open on the pool now.
                release(&pool)?;
                if !unreadable? {
                    return Ok(generation);
                }
                break;
            }
            Err(PoolRefused::Unreadable(error)) => {
                refusals += 1;
                if refusals == 2 {
                    // Not taken, and not touched: the next generation starts beside it.
                    tracing::warn!(%error, generation, "setting aside a pool that cannot be taken");
                    break;
                }
            }
            Err(refused @ PoolRefused::Storage(_)) => return Err(refused.into()),
        }
    }
    // A generation that exists is never reused, even one the file does not name.
    let mut next = generation + 1;
    while directory(&scope_directory, &next.to_string(), false)
        .await?
        .is_some()
    {
        next += 1;
    }
    write_generation(&scope_directory, next).await?;
    Ok(next)
}

/// A cache that is not there, or that the key opens, needs no new generation. The
/// existence is checked first: opening a missing cache would create it.
fn unreadable(pool: &OpfsSAHPoolUtil, key: &CacheKey) -> anyhow::Result<bool> {
    let exists = pool
        .contains(DATABASE)
        .map_err(|error| StorageUnavailable(format!("look for the cache: {error}")))?;
    Ok(exists && confirm_unreadable(Path::new(DATABASE), key)?)
}

fn pool_directory(scope: &str, generation: u64) -> String {
    format!("{ROOT}/{scope}/{generation}")
}

/// Takes the pool of a generation as SQLite's default storage. Another worker that is
/// ending may still hold it for a moment, so that is retried for a while.
///
/// Only what this generation's files hold is `Unreadable` (see [`PoolRefused::of`]),
/// which a new generation leaves behind. A browser that keeps no files, files held by
/// another worker, and every other refusal of the browser are `Storage`.
async fn install_pool(directory: &str) -> Result<OpfsSAHPoolUtil, PoolRefused> {
    let started = rt::now_unix_ms();
    loop {
        let config = OpfsSAHPoolCfgBuilder::new()
            .vfs_name(VFS)
            .directory(directory)
            .initial_capacity(POOL_CAPACITY)
            .build();
        match install::<sqlite_wasm_rs::WasmOsCallback>(&config, true).await {
            Ok(pool) => {
                if let Err(error) = pool.ensure_capacity(POOL_CAPACITY).await {
                    let _ = release(&pool);
                    return Err(PoolRefused::of("grow the cache storage", error));
                }
                return Ok(pool);
            }
            Err(error)
                if held_by_another_worker(&error) && rt::now_unix_ms() - started < POOL_WAIT_MS =>
            {
                rt::sleep(POOL_RETRY).await;
            }
            Err(error @ OpfsSAHError::NotSupported) => {
                return Err(PoolRefused::Storage(StorageUnavailable(error.to_string())));
            }
            Err(error) if held_by_another_worker(&error) => {
                return Err(PoolRefused::Storage(StorageUnavailable(format!(
                    "another worker holds the cache storage: {error}"
                ))));
            }
            Err(error) => return Err(PoolRefused::of("open the cache storage", error)),
        }
    }
}

/// Chromium and Firefox refuse a second handle with `NoModificationAllowedError`,
/// WebKit with `InvalidStateError`.
fn held_by_another_worker(error: &OpfsSAHError) -> bool {
    matches!(
        error,
        OpfsSAHError::Opfs { value, .. }
            if matches!(
                error_name(value).as_deref(),
                Some("NoModificationAllowedError" | "InvalidStateError")
            )
    )
}

/// Unregisters the pool and lets go of its files.
fn release(pool: &OpfsSAHPoolUtil) -> anyhow::Result<()> {
    // SAFETY: every caller has dropped the runner, the last owner of the cache's
    // connection, and the engine opens no other connection on this storage. The
    // in-memory connection of SQLCipher's setup was closed when it was made.
    unsafe { pool.uninstall() }
        .map_err(|error| StorageUnavailable(format!("let go of the cache storage: {error}")).into())
}

fn error_name(value: &JsValue) -> Option<String> {
    js_sys::Reflect::get(value, &JsValue::from_str("name"))
        .ok()?
        .as_string()
}

fn opfs_error(action: &str, error: &JsValue) -> anyhow::Error {
    let name = error_name(error).unwrap_or_else(|| "Error".to_owned());
    let message = js_sys::Reflect::get(error, &JsValue::from_str("message"))
        .ok()
        .and_then(|message| message.as_string())
        .unwrap_or_default();
    StorageUnavailable(format!("{action}: {name}: {message}")).into()
}

async fn resolved<T: JsCast>(promise: js_sys::Promise) -> Result<T, JsValue> {
    JsFuture::from(promise).await?.dyn_into::<T>()
}

/// The root of the origin's private file system. A browser without one, or a
/// private window that refuses it, has no storage for the engine.
async fn opfs_root() -> anyhow::Result<FileSystemDirectoryHandle> {
    let global: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let storage = js_sys::Reflect::get(&global.navigator(), &JsValue::from_str("storage"))
        .ok()
        .filter(|storage| storage.is_object())
        .ok_or_else(|| StorageUnavailable("the browser has no storage manager".into()))?;
    let has_directory = js_sys::Reflect::get(&storage, &JsValue::from_str("getDirectory"))
        .is_ok_and(|method| method.is_function());
    if !has_directory {
        return Err(StorageUnavailable("the browser has no private file system".into()).into());
    }
    let storage: web_sys::StorageManager = storage.unchecked_into();
    resolved(storage.get_directory())
        .await
        .map_err(|error| opfs_error("open the private file system", &error))
}

async fn directory(
    parent: &FileSystemDirectoryHandle,
    name: &str,
    create: bool,
) -> anyhow::Result<Option<FileSystemDirectoryHandle>> {
    let options = FileSystemGetDirectoryOptions::new();
    options.set_create(create);
    match resolved(parent.get_directory_handle_with_options(name, &options)).await {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error_name(&error).as_deref() == Some("NotFoundError") => Ok(None),
        Err(error) => Err(opfs_error("open a cache directory", &error)),
    }
}

/// `kamori-web/<scope>`, which holds the generations and the file naming the current one.
async fn scope_directory(scope: &str) -> anyhow::Result<FileSystemDirectoryHandle> {
    let root = opfs_root().await?;
    let caches = directory(&root, ROOT, true)
        .await?
        .context("the cache directory was not created")?;
    directory(&caches, scope, true)
        .await?
        .context("the account's cache directory was not created")
}

async fn generation_handle(
    scope_directory: &FileSystemDirectoryHandle,
    create: bool,
) -> anyhow::Result<Option<FileSystemSyncAccessHandle>> {
    let options = FileSystemGetFileOptions::new();
    options.set_create(create);
    let file: FileSystemFileHandle =
        match resolved(scope_directory.get_file_handle_with_options(GENERATION_FILE, &options))
            .await
        {
            Ok(file) => file,
            Err(error) if error_name(&error).as_deref() == Some("NotFoundError") => {
                return Ok(None);
            }
            Err(error) => return Err(opfs_error("open the generation file", &error)),
        };
    resolved(file.create_sync_access_handle())
        .await
        .map(Some)
        .map_err(|error| opfs_error("open the generation file", &error))
}

/// The generation the account uses now: none yet is the first. A file that cannot be
/// read (a write that was cut off) means the newest generation there is.
async fn current_generation(scope_directory: &FileSystemDirectoryHandle) -> anyhow::Result<u64> {
    let Some(handle) = generation_handle(scope_directory, false).await? else {
        return Ok(0);
    };
    let mut stored = [0_u8; 32];
    let options = FileSystemReadWriteOptions::new();
    options.set_at(0.0);
    let read = handle.read_with_u8_array_and_options(&mut stored, &options);
    handle.close();
    let read = read.map_err(|error| opfs_error("read the generation file", &error))?;
    let text = std::str::from_utf8(&stored[..(read as usize).min(stored.len())]).unwrap_or("");
    match text.trim().parse() {
        Ok(generation) => Ok(generation),
        Err(_) => {
            let mut newest = 0;
            while directory(scope_directory, &(newest + 1).to_string(), false)
                .await?
                .is_some()
            {
                newest += 1;
            }
            Ok(newest)
        }
    }
}

/// Names the generation the account uses from now on. The number has a fixed width,
/// so a write that is cut off leaves digits of the old or the new one.
async fn write_generation(
    scope_directory: &FileSystemDirectoryHandle,
    generation: u64,
) -> anyhow::Result<()> {
    let handle = generation_handle(scope_directory, true)
        .await?
        .context("the generation file was not created")?;
    let text = format!("{generation:020}");
    let written = (|| {
        let options = FileSystemReadWriteOptions::new();
        options.set_at(0.0);
        handle.write_with_u8_array_and_options(text.as_bytes(), &options)?;
        handle.truncate_with_u32(text.len() as u32)?;
        handle.flush()
    })();
    handle.close();
    written.map_err(|error| opfs_error("write the generation file", &error))
}
