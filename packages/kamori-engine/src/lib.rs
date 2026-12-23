//! Encrypted local sync runtime with an optional desktop-only DAV projection.

#![allow(clippy::result_large_err)]

// The moved modules keep their `crate::pim` and `crate::operation_envelope` paths.
pub(crate) use kamori_crypto::{operation_envelope, read_bounds};
pub(crate) use kamori_pim as pim;

mod apply;
mod cache;
// The desktop and the phone list their spaces with it; the browser's catalog is
// TypeScript.
#[cfg(not(target_arch = "wasm32"))]
pub mod catalog;
#[doc(hidden)] // for crypto-core-lib bindings
pub mod cloud;
mod dav;
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod durability_tests;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_http;
mod outbox;
#[doc(hidden)] // for crypto-core-lib bindings
pub mod reads;
#[doc(hidden)] // for crypto-core-lib bindings
pub mod rt;
#[doc(hidden)] // for crypto-core-lib bindings
pub mod sqlite;
mod sync;
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod sync_tests;
mod types;
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod web_api_tests;

#[cfg(target_arch = "wasm32")]
#[doc(hidden)] // for crypto-core-lib bindings
pub use cache::confirm_unreadable;
pub use cache::{SetAside, reset_unreadable_cache, web_cache_key, web_cache_salt};
pub use cloud::{
    AccessTokenFuture, AccessTokenSource, CloudError, RetryAfter, cloud_http_client, read_checked,
    send_checked,
};
#[allow(unused_imports)] // Empty without the DAV bridge.
pub use dav::public::*;
pub use outbox::HoldState;
pub use reads::ReadTiming;
pub use rt::MaybeSend;
pub use types::{
    BranchChanged, CacheKey, CacheOpenError, DavResourceKind, DeletedPimItem, EditChanged,
    ErrorCode, HeldEdit, ItemCount, KeyNotRegistered, LocalBridgeConfig, LocalDeviceIdentity,
    LocalResource, MaterializedPimBranch, MissingSpaceKey, NotApproved, NothingToRestore, PimItem,
    RotationInputs, SavedEdit, SpaceFull, SpaceRecord, SpaceStatus, SpaceStorage, SpaceSyncReport,
    SyncStop, SyncStopReason, UpsertOutcome, error_code, snapshot_charge,
};

use rt::now_unix_ms;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow};
use cache::{CachedOperationState, LocalCache};
use cloud::CloudSyncClient;
use ed25519_dalek::SigningKey;
use rusqlite::Transaction;
use tokio::sync::{Mutex, RwLock};
use tracing::warn;
use url::{Host, Url};
use uuid::Uuid;

use crate::{
    operation_envelope::{EnvelopeKind, OperationEnvelopeV1, OperationSealContext},
    pim::{
        CURRENT_PIM_SCHEMA_VERSION, PimDeleteV1, PimOperationV1, PimResourceKind,
        PimSnapshotBranchV2, PimSnapshotV2, PimUpsertV1, PimValue, materialize_projection,
        projection_fields,
    },
};

#[derive(Clone)]
pub struct LocalBridgeRunner {
    state: Arc<LocalBridgeState>,
    #[allow(dead_code)] // Only the DAV bridge reads it.
    dav: dav::DavRunner,
}

/// Durable refresh state shared by desktop startup and the active sync runtime.
/// The supplied token must come from the configured endpoint/account's trusted
/// credential store. Exact token anchoring is required to adopt legacy rows.
pub struct RefreshCredentialStore {
    cache: LocalCache,
}

impl RefreshCredentialStore {
    pub fn open(
        path: impl Into<std::path::PathBuf>,
        key: impl Into<CacheKey>,
        endpoint: &str,
        trusted_token: &str,
        account: &str,
    ) -> Result<Self> {
        anyhow::ensure!(
            !trusted_token.trim().is_empty(),
            "trusted refresh token is required"
        );
        let cache = LocalCache::new(path.into(), Some(key.into()))?;
        anyhow::ensure!(
            !account.trim().is_empty(),
            "stored account identity is required"
        );
        cache.bind_refresh_scope(
            &normalize_cloud_base_url(endpoint)?,
            trusted_token,
            Some(account),
        )?;
        Ok(Self { cache })
    }

    /// Establish new provenance only after a successful signin/enrollment.
    /// PIM data and sync cursors are retained; credential replacement is atomic.
    pub fn start_session(
        path: impl Into<std::path::PathBuf>,
        key: impl Into<CacheKey>,
        endpoint: &str,
        account: &str,
        access: &str,
        refresh: &str,
    ) -> Result<Self> {
        anyhow::ensure!(
            !account.trim().is_empty() && !access.trim().is_empty() && !refresh.trim().is_empty(),
            "fresh session credentials are required"
        );
        let cache = LocalCache::new(path.into(), Some(key.into()))?;
        cache.start_refresh_session(
            &normalize_cloud_base_url(endpoint)?,
            account,
            access,
            refresh,
        )?;
        Ok(Self { cache })
    }

    pub fn recover(&self, token: &str) -> Result<Option<(String, String)>> {
        self.cache.recover_rotated_credentials(Some(token))
    }

    pub fn begin(&self, token: &str) -> Result<Uuid> {
        self.cache.begin_refresh_rotation(token)
    }

    /// Resume a cached attempt, or durably adopt an endpoint/account keychain
    /// attempt when no matching cache generation exists.
    pub fn begin_with_fallback(&self, token: &str, fallback: Uuid) -> Result<Uuid> {
        self.cache
            .begin_refresh_rotation_with_fallback(token, fallback)
    }

    pub fn commit(&self, previous: &str, access: &str, refresh: &str) -> Result<()> {
        self.cache
            .store_rotated_credentials(previous, access, refresh)
    }
}

impl LocalBridgeRunner {
    pub fn new(config: LocalBridgeConfig) -> Result<Self> {
        if config.cloud_base_url.trim().is_empty() {
            return Err(anyhow!("cloud URL is required"));
        }
        let LocalBridgeConfig {
            sqlite_path,
            sqlite_key,
            bind_addr,
            cloud_base_url,
            access_token,
            refresh_token,
            access_token_source,
            device_identity,
            dav_username,
            dav_password,
        } = config;
        let cloud_base_url = normalize_cloud_base_url(&cloud_base_url)?;
        let cache = LocalCache::new(sqlite_path, sqlite_key)?;
        if let Some(token) = refresh_token.as_deref() {
            cache.bind_refresh_scope(&cloud_base_url, token, None)?;
        }
        let (access_token, refresh_token) = cache
            .recover_rotated_credentials(refresh_token.as_deref())?
            .unwrap_or((access_token, refresh_token.unwrap_or_default()));
        let refresh_token = (!refresh_token.is_empty()).then_some(refresh_token);
        if access_token.trim().is_empty()
            && refresh_token.is_none()
            && access_token_source.is_none()
        {
            return Err(anyhow!("an access token or a refresh token is required"));
        }
        let attempt_cache = cache.clone();
        let rotation_attempt_source =
            Arc::new(move |refresh: &str| attempt_cache.begin_refresh_rotation(refresh));
        let token_cache = cache.clone();
        let rotation_sink = Arc::new(move |previous: &str, access: &str, refresh: &str| {
            token_cache.store_rotated_credentials(previous, access, refresh)
        });
        Ok(Self {
            state: Arc::new(LocalBridgeState {
                cache,
                collection_keys: RwLock::new(HashMap::new()),
                cloud: CloudSyncClient::new(
                    cloud_base_url,
                    access_token,
                    refresh_token,
                    rotation_attempt_source,
                    rotation_sink,
                )?
                .with_access_token_source(access_token_source),
                device_identity: RwLock::new(device_identity),
                outbox_flush_lock: Mutex::new(()),
                sync_cycle_lock: Mutex::new(()),
                page_limits: std::sync::Mutex::default(),
                passes: Arc::new(RwLock::new(())),
                clock: sync::Clock::default(),
                dav: dav::DavState::new(dav_username.zip(dav_password)),
            }),
            dav: dav::DavRunner::new(bind_addr),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)] // for crypto-core-lib bindings
    pub fn cloud(&self) -> &cloud::CloudSyncClient {
        &self.state.cloud
    }

    /// Whether [`Self::stop_sending`] was called.
    pub fn is_stopped(&self) -> bool {
        self.state.cloud.is_stopped()
    }

    /// Whether both are handles of one runner.
    pub fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    pub async fn register_collection_key(&self, collection_id: impl Into<String>, key: [u8; 32]) {
        self.register_collection_key_epoch(collection_id, 1, key)
            .await;
    }

    pub async fn register_collection_key_epoch(
        &self,
        collection_id: impl Into<String>,
        key_epoch: u32,
        key: [u8; 32],
    ) {
        if let Err(error) = self
            .register_collection_key_epoch_from(collection_id, key_epoch, key, 0)
            .await
        {
            warn!(%error, "ignored invalid security-space key registration");
        }
    }

    /// Registers a key and raises the local cursor to a server-authenticated
    /// sync boundary. The boundary may come from membership history or from a
    /// complete current-epoch snapshot checkpoint.
    pub async fn register_collection_key_epoch_from(
        &self,
        collection_id: impl Into<String>,
        key_epoch: u32,
        key: [u8; 32],
        sync_start_seq: u64,
    ) -> Result<()> {
        let collection_id = collection_id.into();
        let space_id = Uuid::parse_str(&collection_id).context("invalid security-space id")?;
        anyhow::ensure!(key_epoch > 0, "key epoch must be positive");
        self.state
            .collection_keys
            .write()
            .await
            .entry(space_id)
            .or_default()
            .insert(key_epoch, key);
        let cache = self.state.cache.clone();
        rt::spawn_blocking(move || cache.write(|tx| cache::skip_log(tx, space_id, sync_start_seq)))
            .await??;
        Ok(())
    }

    /// Replaces the spaces remembered for the signed-in account and registers their
    /// keys the way [`Self::register_collection_key_epoch_from`] does. Refused once the
    /// runner is stopped or the cache has no signed-in account.
    pub async fn remember_spaces(&self, spaces: Vec<SpaceRecord>) -> Result<()> {
        let state = self.state.clone();
        let base_url = self.state.cloud.base_url().to_string();
        let rows: Vec<SpaceRecord> = spaces.to_vec();
        rt::spawn_blocking(move || {
            state.cache.write(|tx| {
                may_remember_spaces(tx, &state)?;
                cache::replace_spaces(tx, &base_url, &rows)
            })
        })
        .await??;
        self.register_space_keys(&spaces).await
    }

    /// Remembers one more space, for example one just created. Refused as
    /// [`Self::remember_spaces`] is.
    pub async fn remember_space(&self, space: SpaceRecord) -> Result<()> {
        let state = self.state.clone();
        let base_url = self.state.cloud.base_url().to_string();
        let row = space.clone();
        rt::spawn_blocking(move || {
            state.cache.write(|tx| {
                may_remember_spaces(tx, &state)?;
                cache::put_space(tx, &base_url, &row)
            })
        })
        .await??;
        self.register_space_keys(std::slice::from_ref(&space)).await
    }

    async fn register_space_keys(&self, spaces: &[SpaceRecord]) -> Result<()> {
        for space in spaces {
            self.register_collection_key_epoch_from(
                space.space_id.to_string(),
                space.key_epoch,
                space.cmk,
                space.sync_start_seq,
            )
            .await?;
        }
        Ok(())
    }

    /// The spaces remembered for the signed-in account of this cache, and nobody else's.
    pub async fn remembered_spaces(&self) -> Result<Vec<SpaceRecord>> {
        let cache = self.state.cache.clone();
        let base_url = self.state.cloud.base_url().to_string();
        rt::spawn_blocking(move || cache.read(|conn| cache::list_spaces(conn, &base_url))).await?
    }

    /// Registers the keys of the spaces remembered for the signed-in account, as a
    /// start without the server's list of spaces does, and answers those spaces.
    pub async fn register_remembered_spaces(&self) -> Result<Vec<SpaceRecord>> {
        let spaces = self.remembered_spaces().await?;
        self.register_space_keys(&spaces).await?;
        Ok(spaces)
    }

    /// Whether the space's cache holds the operation `client_op_id`: a save repeated
    /// under that id answers it and writes nothing.
    pub async fn has_saved_edit(&self, space_id: Uuid, client_op_id: Uuid) -> Result<bool> {
        let cache = self.state.cache.clone();
        rt::spawn_blocking(move || {
            cache.read(|conn| {
                Ok(
                    cache::load_operation_state(conn, &space_id.to_string(), client_op_id)?
                        .is_some(),
                )
            })
        })
        .await?
    }

    /// Deletes the remembered spaces of the signed-in account. The queue stays.
    pub async fn forget_spaces(&self) -> Result<()> {
        let cache = self.state.cache.clone();
        let base_url = self.state.cloud.base_url().to_string();
        rt::spawn_blocking(move || cache.write(|tx| cache::delete_spaces(tx, &base_url))).await?
    }

    pub async fn set_dav_enabled(&self, on: bool) -> Result<()> {
        let cache = self.state.cache.clone();
        let base_url = self.state.cloud.base_url().to_string();
        rt::spawn_blocking(move || cache.write(|tx| cache::set_dav_enabled(tx, &base_url, on)))
            .await?
    }

    pub async fn dav_enabled(&self) -> Result<bool> {
        let cache = self.state.cache.clone();
        let base_url = self.state.cloud.base_url().to_string();
        rt::spawn_blocking(move || cache.read(|conn| cache::dav_enabled(conn, &base_url))).await?
    }

    pub async fn unregister_collection_key(&self, collection_id: impl AsRef<str>) -> Result<()> {
        let id = Uuid::parse_str(collection_id.as_ref()).context("invalid security-space id")?;
        self.state
            .collection_keys
            .write()
            .await
            .remove(&id)
            .ok_or(KeyNotRegistered(id))?;
        Ok(())
    }

    pub async fn current_refresh_token(&self) -> Option<String> {
        self.state.cloud.current_refresh_token().await
    }

    pub async fn current_access_token(&self) -> String {
        self.state.cloud.current_access_token().await
    }

    /// Takes the access token the page got by refreshing the session, for the next
    /// request, so that no 401 is needed to learn it. An empty token, or a stopped
    /// runner, changes nothing.
    pub async fn adopt_access_token(&self, token: String) {
        self.state.cloud.adopt_access_token(token).await;
    }

    /// Clears crash-recovery copies of rotated credentials during logout or an
    /// account/backend switch.
    pub async fn clear_persisted_credentials(&self) -> Result<()> {
        let cache = self.state.cache.clone();
        rt::spawn_blocking(move || cache.clear_runtime_credentials()).await?
    }

    /// Takes over a rotation another transport made with this runner's attempt id:
    /// stores the pair and continues with it. A pair the runner already has, or has
    /// moved past, changes nothing.
    pub async fn adopt_rotated_credentials(
        &self,
        previous: String,
        access: String,
        refresh: String,
    ) -> Result<()> {
        self.state
            .cloud
            .adopt_rotated_tokens(previous, access, refresh)
            .await
    }

    /// Returns the access token, the refresh token and the stored attempt id for
    /// rotating that, all of the same moment.
    pub async fn begin_refresh_rotation(&self) -> Result<Option<(String, String, Uuid)>> {
        self.state.cloud.begin_rotation().await
    }

    /// Tells whether `refresh` is the runner's current token or, by the same rule as
    /// [`RefreshCredentialStore::recover`], its direct predecessor. False if the
    /// cache holds any other pair than the runner's: the runner's token has been
    /// replaced then, and sending it again would look like token theft.
    pub async fn continues_from(&self, refresh: &str) -> Result<bool> {
        let cache = self.state.cache.clone();
        let supplied = refresh.to_string();
        let check = move |current: Option<&str>| {
            let Some(current) = current else {
                return Ok(false);
            };
            if let Some((_, stored)) = cache.recover_rotated_credentials(Some(&supplied))? {
                return Ok(stored == current);
            }
            // Either nothing is stored, as before the first rotation of a session,
            // or the stored pair does not follow from this token.
            Ok(supplied == current && !cache.has_runtime_credentials()?)
        };
        // A background pass may be replacing the token right now.
        self.state.cloud.with_refresh_token(check).await
    }

    /// Replaces the identity that signs operations created from now on.
    pub async fn set_device_identity(&self, identity: LocalDeviceIdentity) {
        *self.state.device_identity.write().await = Some(identity);
    }

    /// Writes a rotated pair to the cache only; this runner keeps its tokens. A
    /// runner that goes on working needs [`Self::adopt_rotated_credentials`].
    pub async fn persist_rotated_credentials(
        &self,
        previous_refresh_token: String,
        access_token: String,
        refresh_token: String,
    ) -> Result<()> {
        let cache = self.state.cache.clone();
        rt::spawn_blocking(move || {
            cache.store_rotated_credentials(&previous_refresh_token, &access_token, &refresh_token)
        })
        .await?
    }

    /// Performs an authenticated MessagePack request through the runner token
    /// manager, including serialized refresh-token rotation on HTTP 401.
    pub async fn cloud_get_msgpack(&self, path: &str) -> Result<Vec<u8>> {
        self.state.cloud.get_msgpack(path).await
    }

    /// Performs an authenticated MessagePack POST through the runner token
    /// manager, including serialized refresh-token rotation on HTTP 401.
    pub async fn cloud_post_msgpack(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.state.cloud.post_msgpack(path, body).await
    }

    pub async fn space_cursor(&self, space_id: Uuid) -> Result<u64> {
        self.state.load_last_seq(&sync_scope(space_id)).await
    }

    /// The streams that this device knows only in part up to `through_space_seq`. A
    /// key rotation reports them instead of sending a snapshot.
    pub async fn quarantined_stream_ids(
        &self,
        space_id: Uuid,
        through_space_seq: u64,
    ) -> Result<Vec<Uuid>> {
        let cache = self.state.cache.clone();
        rt::spawn_blocking(move || cache.quarantined_stream_ids(space_id, through_space_seq))
            .await?
    }

    /// Lists decrypted cached resources for a first-party client projection.
    pub async fn list_cached_resources(
        &self,
        space_id: Uuid,
        kind: DavResourceKind,
    ) -> Result<Vec<LocalResource>> {
        self.state.list_resources(kind, space_id.to_string()).await
    }

    /// Lists explicit branch identities for first-party PIM clients.
    pub async fn list_materialized_pim_branches(
        &self,
        space_id: Uuid,
    ) -> Result<Vec<MaterializedPimBranch>> {
        self.state.list_materialized_pim_branches(space_id).await
    }

    /// The branches of a space that are not deleted, with the fields the core reads from
    /// their text: what a first-party client shows.
    ///
    /// An item is a conflict while more than one of its branches is not deleted: a
    /// branch the user deleted is in the trash, not beside the other one.
    pub async fn list_pim_items(&self, space_id: Uuid) -> Result<Vec<PimItem>> {
        let branches = self.list_materialized_pim_branches(space_id).await?;
        let mut live = HashMap::<Uuid, usize>::new();
        for branch in branches.iter().filter(|branch| !branch.deleted) {
            *live.entry(branch.logical_resource_id).or_default() += 1;
        }
        Ok(branches
            .into_iter()
            .filter(|branch| !branch.deleted)
            .map(|branch| {
                let kind = shown_kind(branch.kind, branch.payload.as_deref());
                let fields = branch
                    .payload
                    .as_deref()
                    .and_then(|payload| projection_fields(payload, kind).ok());
                PimItem {
                    space_id: branch.space_id,
                    item_id: branch.logical_resource_id,
                    projection_id: branch.projection_resource_id,
                    head_operation_id: branch.head_operation_id,
                    kind,
                    fields,
                    conflict: live[&branch.logical_resource_id] > 1,
                    payload: branch.payload,
                }
            })
            .collect())
    }

    /// The deleted branches of a space, newest first, each with the version that
    /// [`Self::restore_pim_item_as`] brings back.
    pub async fn list_deleted_pim_items(&self, space_id: Uuid) -> Result<Vec<DeletedPimItem>> {
        self.state
            .read_cache(move |conn| outbox::deleted_items(conn, space_id))
            .await
    }

    /// What the server last said about the space's log, or `None` before any answer
    /// said it. New and changed items are refused at its soft limit ([`SpaceFull`]).
    pub async fn space_storage(&self, space_id: Uuid) -> Result<Option<SpaceStorage>> {
        self.state
            .read_cache(move |conn| cache::load_space_storage(conn, space_id))
            .await
    }

    /// The items and the deleted branches of every space in [`Self::space_statuses`].
    pub async fn item_counts(&self) -> Result<Vec<ItemCount>> {
        let spaces: Vec<Uuid> = self
            .space_statuses()
            .await?
            .into_iter()
            .map(|status| status.space_id)
            .collect();
        self.state
            .read_cache(move |conn| {
                spaces
                    .into_iter()
                    .map(|space_id| cache::item_count(conn, space_id))
                    .collect()
            })
            .await
    }

    /// Brings a deleted branch back under the operation id the caller chose: a new
    /// version made from the deletion, with the whole text of the version before it.
    /// A deletion that is not the branch's head any more is [`BranchChanged`], and one
    /// with no version before it on this device is [`NothingToRestore`].
    ///
    /// A repeat is answered as in [`Self::upsert_pim_branch_as`].
    pub async fn restore_pim_item_as(
        &self,
        space_id: Uuid,
        tombstone_operation_id: Uuid,
        client_op_id: Uuid,
    ) -> Result<SavedEdit> {
        self.state
            .restore_pim_item(space_id, tombstone_operation_id, client_op_id)
            .await
    }

    /// Writes a field-level first-party PIM operation and queues it in the encrypted
    /// outbox. [`Self::send_pending`] or the next sync sends it.
    pub async fn upsert_pim_item(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        resource_kind: PimResourceKind,
        fields: BTreeMap<String, PimValue>,
    ) -> Result<Uuid> {
        let saved = self
            .upsert_pim_branch_as(
                space_id,
                resource_id,
                None,
                None,
                resource_kind,
                fields,
                Uuid::new_v4(),
            )
            .await?;
        Ok(saved.operation_id)
    }

    /// Mutates one known materialized branch using optimistic concurrency.
    pub async fn upsert_pim_branch(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        projection_resource_id: String,
        expected_head_operation_id: Uuid,
        resource_kind: PimResourceKind,
        fields: BTreeMap<String, PimValue>,
    ) -> Result<Uuid> {
        let saved = self
            .upsert_pim_branch_as(
                space_id,
                resource_id,
                Some(projection_resource_id),
                Some(expected_head_operation_id),
                resource_kind,
                fields,
                Uuid::new_v4(),
            )
            .await?;
        Ok(saved.operation_id)
    }

    /// Saves an edit under the operation id the caller chose, so that the caller can
    /// repeat a save whose answer it did not get. Without a projection the item's main
    /// branch is meant, and without an expected head nothing is compared.
    ///
    /// An operation of the space with this id is the answer: then nothing is written,
    /// whatever the head is now, and the edit is the one that was saved first.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_pim_branch_as(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        projection_resource_id: Option<String>,
        expected_head_operation_id: Option<Uuid>,
        resource_kind: PimResourceKind,
        fields: BTreeMap<String, PimValue>,
        client_op_id: Uuid,
    ) -> Result<SavedEdit> {
        self.state
            .upsert_pim_item(
                space_id,
                resource_id,
                resource_kind,
                fields,
                projection_resource_id,
                expected_head_operation_id,
                client_op_id,
                Vec::new(),
            )
            .await
    }

    /// Tombstones a first-party PIM item and queues the signed operation.
    pub async fn delete_pim_item(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        resource_kind: PimResourceKind,
    ) -> Result<Uuid> {
        let saved = self
            .delete_pim_branch_as(
                space_id,
                resource_id,
                None,
                None,
                resource_kind,
                Uuid::new_v4(),
            )
            .await?;
        Ok(saved.operation_id)
    }

    /// Tombstones one known branch using optimistic concurrency.
    pub async fn delete_pim_branch(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        projection_resource_id: String,
        expected_head_operation_id: Uuid,
        resource_kind: PimResourceKind,
    ) -> Result<Uuid> {
        let saved = self
            .delete_pim_branch_as(
                space_id,
                resource_id,
                Some(projection_resource_id),
                Some(expected_head_operation_id),
                resource_kind,
                Uuid::new_v4(),
            )
            .await?;
        Ok(saved.operation_id)
    }

    /// Tombstones a branch under the operation id the caller chose. A repeat is
    /// answered as in [`Self::upsert_pim_branch_as`].
    pub async fn delete_pim_branch_as(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        projection_resource_id: Option<String>,
        expected_head_operation_id: Option<Uuid>,
        resource_kind: PimResourceKind,
        client_op_id: Uuid,
    ) -> Result<SavedEdit> {
        self.state
            .delete_pim_item(
                space_id,
                resource_id,
                resource_kind,
                projection_resource_id,
                expected_head_operation_id,
                client_op_id,
            )
            .await
    }

    /// Starts a session of the web app for `account`: its spaces can be remembered
    /// from now on. The page keeps the tokens, so none is stored.
    pub async fn start_web_session(&self, account: &str) -> Result<()> {
        let cache = self.state.cache.clone();
        let endpoint = self.state.cloud.base_url().to_string();
        let account = account.to_string();
        rt::spawn_blocking(move || cache.start_web_session(&endpoint, &account)).await?
    }

    /// Creates one signed encrypted current-state snapshot per active stream. Those
    /// in [`Self::quarantined_stream_ids`] get none.
    pub async fn build_rotation_snapshots(
        &self,
        space_id: Uuid,
        new_key_epoch: u32,
        new_space_key: [u8; 32],
        covers_through_space_seq: u64,
    ) -> Result<Vec<OperationEnvelopeV1>> {
        self.ensure_rotation(space_id, new_key_epoch).await?;
        let identity = self.state.device_identity.read().await;
        let identity = identity
            .as_ref()
            .ok_or_else(|| anyhow!("approved device identity is required for snapshots"))?;
        let cache = self.state.cache.clone();
        let items = rt::spawn_blocking(move || {
            cache.list_confirmed_items(space_id, covers_through_space_seq)
        })
        .await??;
        seal_rotation_snapshots(
            space_id,
            items,
            new_key_epoch,
            &new_space_key,
            covers_through_space_seq,
            identity,
        )
    }

    /// A key rotation's base, snapshots and quarantined items from one read of the
    /// cache, so that no sync between two reads can give them different bases.
    pub async fn rotation_inputs(
        &self,
        space_id: Uuid,
        new_key_epoch: u32,
        new_space_key: [u8; 32],
    ) -> Result<RotationInputs> {
        self.ensure_rotation(space_id, new_key_epoch).await?;
        let identity = self.state.device_identity.read().await;
        let identity = identity
            .as_ref()
            .ok_or_else(|| anyhow!("approved device identity is required for snapshots"))?;
        let cache = self.state.cache.clone();
        let scope = sync_scope(space_id);
        let (base, items, quarantined_streams) =
            rt::spawn_blocking(move || cache.rotation_inputs(space_id, &scope)).await??;
        let snapshots = seal_rotation_snapshots(
            space_id,
            items,
            new_key_epoch,
            &new_space_key,
            base,
            identity,
        )?;
        Ok(RotationInputs {
            base,
            snapshots,
            quarantined_streams,
        })
    }

    /// A rotation needs a positive epoch and the space's current key.
    async fn ensure_rotation(&self, space_id: Uuid, new_key_epoch: u32) -> Result<()> {
        anyhow::ensure!(new_key_epoch > 0, "new key epoch must be positive");
        anyhow::ensure!(
            self.state
                .collection_keys
                .read()
                .await
                .contains_key(&space_id),
            "security-space key is not registered"
        );
        Ok(())
    }
}

/// Normalizes a Kamori cloud endpoint to a path-free HTTPS origin.
///
/// Cleartext is accepted only for an IP/domain loopback origin so local test
/// stacks remain usable without weakening remote endpoint validation.
pub fn normalize_cloud_base_url(value: &str) -> Result<String> {
    let parsed = Url::parse(value.trim()).context("parse Kamori cloud URL")?;
    let loopback = match parsed.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    anyhow::ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback),
        "remote Kamori cloud URLs must use HTTPS"
    );
    anyhow::ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "Kamori cloud URL must not contain credentials, query, or fragment"
    );
    anyhow::ensure!(
        parsed.path().bytes().all(|byte| byte == b'/'),
        "Kamori cloud URL must be an origin without a path"
    );
    Ok(parsed.origin().ascii_serialization())
}

/// A sign-out stops the runner first and then forgets its spaces and the account of the
/// cache. Space rows written by a request of that runner afterwards would never be
/// deleted, so they are refused, in the transaction that would write them.
fn may_remember_spaces(tx: &rusqlite::Connection, state: &LocalBridgeState) -> Result<()> {
    anyhow::ensure!(
        !state.cloud.is_stopped(),
        "the runner is stopped: its spaces are not remembered"
    );
    anyhow::ensure!(
        cache::has_signed_in_account(tx)?,
        "the cache has no signed-in account: no space is remembered"
    );
    Ok(())
}

pub(crate) struct LocalBridgeState {
    cache: LocalCache,
    collection_keys: RwLock<HashMap<Uuid, BTreeMap<u32, [u8; 32]>>>,
    cloud: CloudSyncClient,
    device_identity: RwLock<Option<LocalDeviceIdentity>>,
    outbox_flush_lock: Mutex<()>,
    sync_cycle_lock: Mutex<()>,
    /// How many operations a page of each space's log is asked for, when it is less
    /// than [`reads::PAGE_LIMIT`]: smaller after a cut read of that space, growing back
    /// after each page of it that brought operations. Kept for the runner's life.
    page_limits: std::sync::Mutex<HashMap<Uuid, u32>>,
    /// Held for reading by everything that sends, and for writing to wait for its end.
    passes: Arc<RwLock<()>>,
    clock: sync::Clock,
    #[allow(dead_code)] // Only the DAV bridge reads it.
    dav: dav::DavState,
}

impl LocalBridgeState {
    async fn list_materialized_pim_branches(
        &self,
        space_id: Uuid,
    ) -> Result<Vec<MaterializedPimBranch>> {
        let cache = self.cache.clone();
        let collection_id = space_id.to_string();
        let states =
            rt::spawn_blocking(move || cache.list_materialized_head_states(&collection_id))
                .await??;
        let mut branch_counts = HashMap::<Uuid, usize>::new();
        for state in &states {
            *branch_counts.entry(state.stream_id).or_default() += 1;
        }
        Ok(states
            .into_iter()
            .map(|state| MaterializedPimBranch {
                space_id,
                logical_resource_id: state.stream_id,
                conflict: branch_counts.get(&state.stream_id).copied().unwrap_or(0) > 1,
                projection_resource_id: state.materialized_resource_id,
                head_operation_id: state.client_op_id,
                kind: state.kind,
                payload: state.payload,
                deleted: state.deleted,
            })
            .collect())
    }

    pub(crate) async fn list_resources(
        &self,
        kind: DavResourceKind,
        collection_id: String,
    ) -> Result<Vec<LocalResource>> {
        let cache = self.cache.clone();
        rt::spawn_blocking(move || cache.list_resources(kind, &collection_id)).await?
    }

    /// Runs `f` as one cache transaction, away from the async threads. Once it has
    /// started it completes or rolls back, even if the caller is cancelled.
    async fn write_cache<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let cache = self.cache.clone();
        rt::spawn_blocking(move || cache.write(f)).await?
    }

    async fn load_last_seq(&self, scope: &str) -> Result<u64> {
        let cache = self.cache.clone();
        let scope = scope.to_string();
        rt::spawn_blocking(move || cache.load_last_seq(&scope)).await?
    }

    /// With a `raw_projection`, that text is the new version, as for a restore.
    #[allow(clippy::too_many_arguments)]
    async fn upsert_pim_item(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        resource_kind: PimResourceKind,
        mut fields: BTreeMap<String, PimValue>,
        projection_resource_id: Option<String>,
        expected_head_operation_id: Option<Uuid>,
        client_op_id: Uuid,
        raw_projection: Vec<u8>,
    ) -> Result<SavedEdit> {
        // A repeat answers as the first time, even without the key or the signer.
        if let Some(saved) = self
            .saved_before(space_id, client_op_id, resource_id, false)
            .await?
        {
            return Ok(saved);
        }
        let (key_epoch, space_key) = self.current_space_key(space_id).await?;
        let (author_device_id, signing_key) = self.operation_signer().await.ok_or(NotApproved)?;
        let projection_resource_id = projection_resource_id
            .unwrap_or_else(|| default_resource_id(resource_kind, resource_id));
        validate_projection_resource_id(resource_kind, &projection_resource_id)?;
        self.write_cache(move |tx| {
            let collection_id = space_id.to_string();
            if let Some(saved) = earlier_edit(tx, &collection_id, client_op_id, resource_id, false)?
            {
                return Ok(saved);
            }
            cache::ensure_room(tx, space_id)?;
            let current_head =
                cache::load_resource_head(tx, &collection_id, &projection_resource_id)?;
            if let Some(expected_head) = expected_head_operation_id
                && current_head != Some(expected_head)
            {
                return Err(BranchChanged.into());
            }
            let logical_resource_id = if let Some(head) = current_head {
                let state = cache::load_operation_state(tx, &collection_id, head)?
                    .ok_or_else(|| anyhow!("PIM branch head operation is missing"))?;
                anyhow::ensure!(state.stream_id == resource_id, "PIM branch stream mismatch");
                state.logical_resource_id
            } else {
                default_resource_id(resource_kind, resource_id)
            };
            let dependencies = current_head.into_iter().collect();
            if raw_projection.is_empty()
                && resource_kind != PimResourceKind::Contact
                && !fields.contains_key("dtstamp")
            {
                fields.insert("dtstamp".to_string(), PimValue::Text(current_ical_utc()?));
            }
            let upsert = PimUpsertV1 {
                schema_version: CURRENT_PIM_SCHEMA_VERSION,
                resource_kind,
                resource_id,
                dependencies,
                fields,
                raw_projection,
            };
            let existing = cache::get_resource(
                tx,
                dav_kind(resource_kind),
                &collection_id,
                &projection_resource_id,
            )?;
            let payload = materialize_projection(
                &upsert,
                existing.as_ref().map(|resource| resource.payload.as_str()),
            )?;
            let operation = PimOperationV1::Upsert(upsert);
            let envelope = OperationEnvelopeV1::seal_xchacha(
                OperationSealContext {
                    space_id,
                    stream_id: resource_id,
                    client_op_id,
                    author_device_id,
                    key_epoch,
                    envelope_kind: EnvelopeKind::Operation,
                },
                &operation.encode()?,
                &space_key,
                &signing_key,
            )?;
            apply::commit_local_operation(
                tx,
                &envelope,
                &CachedOperationState {
                    client_op_id,
                    space_seq: 0,
                    collection_id,
                    stream_id: resource_id,
                    logical_resource_id,
                    materialized_resource_id: projection_resource_id.clone(),
                    kind: dav_kind(resource_kind),
                    payload: Some(payload),
                    deleted: false,
                    parent_operation_id: current_head,
                    seed_projection_resource_id: None,
                },
                now_unix_ms(),
            )?;
            Ok(SavedEdit {
                operation_id: client_op_id,
                item_id: resource_id,
                projection_id: projection_resource_id,
            })
        })
        .await
    }

    async fn restore_pim_item(
        &self,
        space_id: Uuid,
        tombstone_operation_id: Uuid,
        client_op_id: Uuid,
    ) -> Result<SavedEdit> {
        let collection_id = space_id.to_string();
        // A repeat answers as the first time, even without the key or the signer.
        let restore = self
            .read_cache(move |conn| {
                if let Some(saved) =
                    earlier_restore(conn, &collection_id, client_op_id, tombstone_operation_id)?
                {
                    return Ok(Restore::Earlier(saved));
                }
                let tombstone =
                    cache::load_operation_state(conn, &collection_id, tombstone_operation_id)?
                        .filter(|state| state.deleted)
                        .with_context(|| {
                            format!("the operation {tombstone_operation_id} is no deletion here")
                        })?;
                let version =
                    outbox::restorable_version(conn, &tombstone)?.ok_or(NothingToRestore)?;
                Ok(Restore::From {
                    item_id: tombstone.stream_id,
                    projection_id: tombstone.materialized_resource_id,
                    kind: pim_kind_from_cached_state(&version),
                    text: version.payload.unwrap_or_default(),
                })
            })
            .await?;
        let (item_id, projection_id, kind, text) = match restore {
            Restore::Earlier(saved) => return Ok(saved),
            Restore::From {
                item_id,
                projection_id,
                kind,
                text,
            } => (item_id, projection_id, kind, text),
        };
        // The deletion must still be the head: the write compares it in its transaction.
        self.upsert_pim_item(
            space_id,
            item_id,
            kind,
            BTreeMap::new(),
            Some(projection_id),
            Some(tombstone_operation_id),
            client_op_id,
            text.into_bytes(),
        )
        .await
    }

    /// The edit saved before under `client_op_id`. The write's own transaction asks
    /// again, for a repeat that arrives meanwhile.
    async fn saved_before(
        &self,
        space_id: Uuid,
        client_op_id: Uuid,
        resource_id: Uuid,
        deleted: bool,
    ) -> Result<Option<SavedEdit>> {
        let cache = self.cache.clone();
        rt::spawn_blocking(move || {
            cache.read(|conn| {
                earlier_edit(
                    conn,
                    &space_id.to_string(),
                    client_op_id,
                    resource_id,
                    deleted,
                )
            })
        })
        .await?
    }

    async fn delete_pim_item(
        &self,
        space_id: Uuid,
        resource_id: Uuid,
        resource_kind: PimResourceKind,
        projection_resource_id: Option<String>,
        expected_head_operation_id: Option<Uuid>,
        client_op_id: Uuid,
    ) -> Result<SavedEdit> {
        // A repeat answers as the first time, even without the key or the signer.
        if let Some(saved) = self
            .saved_before(space_id, client_op_id, resource_id, true)
            .await?
        {
            return Ok(saved);
        }
        let (key_epoch, space_key) = self.current_space_key(space_id).await?;
        let (author_device_id, signing_key) = self.operation_signer().await.ok_or(NotApproved)?;
        let projection_resource_id = projection_resource_id
            .unwrap_or_else(|| default_resource_id(resource_kind, resource_id));
        validate_projection_resource_id(resource_kind, &projection_resource_id)?;
        self.write_cache(move |tx| {
            let collection_id = space_id.to_string();
            if let Some(saved) = earlier_edit(tx, &collection_id, client_op_id, resource_id, true)?
            {
                return Ok(saved);
            }
            let current_head =
                cache::load_resource_head(tx, &collection_id, &projection_resource_id)?;
            if let Some(expected_head) = expected_head_operation_id
                && current_head != Some(expected_head)
            {
                return Err(BranchChanged.into());
            }
            let logical_resource_id = if let Some(head) = current_head {
                let state = cache::load_operation_state(tx, &collection_id, head)?
                    .ok_or_else(|| anyhow!("PIM branch head operation is missing"))?;
                anyhow::ensure!(state.stream_id == resource_id, "PIM branch stream mismatch");
                state.logical_resource_id
            } else {
                default_resource_id(resource_kind, resource_id)
            };
            let dependencies = current_head.into_iter().collect();
            let operation = PimOperationV1::Delete(PimDeleteV1 {
                schema_version: CURRENT_PIM_SCHEMA_VERSION,
                resource_kind,
                resource_id,
                dependencies,
                projection_resource_id: Some(projection_resource_id.clone()),
            });
            let envelope = OperationEnvelopeV1::seal_xchacha(
                OperationSealContext {
                    space_id,
                    stream_id: resource_id,
                    client_op_id,
                    author_device_id,
                    key_epoch,
                    envelope_kind: EnvelopeKind::Operation,
                },
                &operation.encode()?,
                &space_key,
                &signing_key,
            )?;
            apply::commit_local_operation(
                tx,
                &envelope,
                &CachedOperationState {
                    client_op_id,
                    space_seq: 0,
                    collection_id,
                    stream_id: resource_id,
                    logical_resource_id,
                    materialized_resource_id: projection_resource_id.clone(),
                    kind: dav_kind(resource_kind),
                    payload: None,
                    deleted: true,
                    parent_operation_id: current_head,
                    seed_projection_resource_id: None,
                },
                now_unix_ms(),
            )?;
            Ok(SavedEdit {
                operation_id: client_op_id,
                item_id: resource_id,
                projection_id: projection_resource_id,
            })
        })
        .await
    }

    /// Builds the signer in place, so the raw private key is not copied per edit.
    async fn operation_signer(&self) -> Option<(Uuid, SigningKey)> {
        self.device_identity.read().await.as_ref().map(|identity| {
            (
                identity.device_id,
                SigningKey::from_bytes(&identity.signing_private_key),
            )
        })
    }

    async fn current_space_key(&self, space_id: Uuid) -> Result<(u32, [u8; 32])> {
        self.collection_keys
            .read()
            .await
            .get(&space_id)
            .and_then(|keys| keys.last_key_value().map(|(epoch, key)| (*epoch, *key)))
            .ok_or_else(|| MissingSpaceKey(space_id).into())
    }
}

/// One signed snapshot under the new key for each confirmed item.
fn seal_rotation_snapshots(
    space_id: Uuid,
    items: Vec<cache::ConfirmedItem>,
    new_key_epoch: u32,
    new_space_key: &[u8; 32],
    covers_through_space_seq: u64,
    identity: &LocalDeviceIdentity,
) -> Result<Vec<OperationEnvelopeV1>> {
    let signing_key = SigningKey::from_bytes(&identity.signing_private_key);
    items
        .into_iter()
        .map(|item| {
            let (stream_id, states) = (item.stream_id, item.branches);
            // A deleted branch has no contents that tell an event from a task.
            let live = || states.iter().filter(|state| !state.deleted);
            let resource_kind = live()
                .next()
                .or(item.last_content.as_ref())
                .or(states.first())
                .map(pim_kind_from_cached_state)
                .ok_or_else(|| anyhow::anyhow!("snapshot stream contains no branches"))?;
            anyhow::ensure!(
                live().all(|state| pim_kind_from_cached_state(state) == resource_kind),
                "snapshot stream contains mixed PIM resource kinds"
            );
            let snapshot = PimSnapshotV2 {
                schema_version: PimSnapshotV2::SCHEMA_VERSION,
                covers_through_space_seq,
                resource_kind,
                resource_id: stream_id,
                branches: states
                    .into_iter()
                    .map(|state| PimSnapshotBranchV2 {
                        projection_resource_id: state.materialized_resource_id,
                        head_operation_id: state.client_op_id,
                        deleted: state.deleted,
                        materialized_projection: state.payload.unwrap_or_default().into_bytes(),
                    })
                    .collect(),
            };
            OperationEnvelopeV1::seal_xchacha(
                OperationSealContext {
                    space_id,
                    stream_id,
                    client_op_id: Uuid::new_v4(),
                    author_device_id: identity.device_id,
                    key_epoch: new_key_epoch,
                    envelope_kind: EnvelopeKind::Snapshot,
                },
                &snapshot.encode()?,
                new_space_key,
                &signing_key,
            )
        })
        .collect()
}

/// Name of a security space's cursor.
fn sync_scope(space_id: Uuid) -> String {
    format!("space:{space_id}")
}

fn dav_kind(kind: PimResourceKind) -> DavResourceKind {
    match kind {
        PimResourceKind::Contact => DavResourceKind::Contact,
        PimResourceKind::CalendarEvent | PimResourceKind::Task => DavResourceKind::Calendar,
    }
}

fn operation_resource_id(operation: &PimOperationV1) -> Uuid {
    match operation {
        PimOperationV1::Upsert(value) => value.resource_id,
        PimOperationV1::Delete(value) => value.resource_id,
    }
}

fn pim_kind_from_cached_state(state: &CachedOperationState) -> PimResourceKind {
    shown_kind(state.kind, state.payload.as_deref())
}

/// A calendar entry is a task or an event by its text; one that cannot be read is
/// taken for an event.
fn shown_kind(kind: DavResourceKind, payload: Option<&str>) -> PimResourceKind {
    match kind {
        DavResourceKind::Contact => PimResourceKind::Contact,
        DavResourceKind::Calendar => payload
            .and_then(|payload| crate::pim::validate_dav_projection(false, payload).ok())
            .unwrap_or(PimResourceKind::CalendarEvent),
        DavResourceKind::Note => PimResourceKind::Task,
    }
}

#[doc(hidden)] // for crypto-core-lib bindings
pub fn current_ical_utc() -> Result<String> {
    let format = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    time::OffsetDateTime::now_utc()
        .format(format)
        .map_err(Into::into)
}

fn default_resource_id(kind: PimResourceKind, resource_id: Uuid) -> String {
    match kind {
        PimResourceKind::Contact => format!("{resource_id}.vcf"),
        PimResourceKind::CalendarEvent | PimResourceKind::Task => format!("{resource_id}.ics"),
    }
}

fn validate_projection_resource_id(kind: PimResourceKind, value: &str) -> Result<()> {
    anyhow::ensure!(
        !value.is_empty()
            && value.len() <= 255
            && !value.contains('/')
            && !value.contains('\\')
            && !value.contains('\0'),
        "invalid PIM projection resource id"
    );
    let expected_suffix = match kind {
        PimResourceKind::Contact => ".vcf",
        PimResourceKind::CalendarEvent | PimResourceKind::Task => ".ics",
    };
    anyhow::ensure!(
        value.contains(expected_suffix),
        "PIM projection resource id does not match its kind"
    );
    Ok(())
}

/// The edit saved earlier under `client_op_id`, if there is one. An id that belongs to
/// another item, or to a save where a deletion is asked for, is refused.
fn earlier_edit(
    conn: &rusqlite::Connection,
    collection_id: &str,
    client_op_id: Uuid,
    resource_id: Uuid,
    deleted: bool,
) -> Result<Option<SavedEdit>> {
    let Some(state) = cache::load_operation_state(conn, collection_id, client_op_id)? else {
        return Ok(None);
    };
    anyhow::ensure!(
        state.stream_id == resource_id && state.deleted == deleted,
        "the operation id {client_op_id} belongs to another edit"
    );
    Ok(Some(SavedEdit {
        operation_id: client_op_id,
        item_id: state.stream_id,
        projection_id: state.materialized_resource_id,
    }))
}

/// What a restore starts from: the answer to an earlier one, or the deleted branch and
/// the text of the version before the deletion.
enum Restore {
    Earlier(SavedEdit),
    From {
        item_id: Uuid,
        projection_id: String,
        kind: PimResourceKind,
        text: String,
    },
}

/// The restore saved earlier under `client_op_id`: a version made from the deletion. An
/// id that belongs to any other edit is refused.
fn earlier_restore(
    conn: &rusqlite::Connection,
    collection_id: &str,
    client_op_id: Uuid,
    tombstone_operation_id: Uuid,
) -> Result<Option<SavedEdit>> {
    let Some(state) = cache::load_operation_state(conn, collection_id, client_op_id)? else {
        return Ok(None);
    };
    let made_from_the_deletion =
        match cache::load_operation_state(conn, collection_id, tombstone_operation_id)? {
            Some(tombstone) => {
                tombstone.deleted
                    && state.stream_id == tombstone.stream_id
                    && state.parent_operation_id == Some(tombstone_operation_id)
            }
            // A snapshot has taken the deletion out of the history, and the restore's
            // parent with it.
            None => state.parent_operation_id.is_none(),
        };
    anyhow::ensure!(
        !state.deleted && made_from_the_deletion,
        "the operation id {client_op_id} belongs to another edit"
    );
    Ok(Some(SavedEdit {
        operation_id: client_op_id,
        item_id: state.stream_id,
        projection_id: state.materialized_resource_id,
    }))
}

fn dav_resource_id(upsert: &PimUpsertV1) -> String {
    match upsert.fields.get("dav_resource_id") {
        Some(PimValue::Text(value)) if !value.trim().is_empty() => value.clone(),
        _ => default_resource_id(upsert.resource_kind, upsert.resource_id),
    }
}

#[cfg(test)]
mod first_party_pim_tests {
    use super::*;

    #[test]
    fn cloud_url_is_a_secure_path_free_origin() {
        assert_eq!(
            normalize_cloud_base_url(" https://api.kamori.oddbench.org/// ").expect("origin"),
            "https://api.kamori.oddbench.org"
        );
        assert_eq!(
            normalize_cloud_base_url("http://127.0.0.1:3000/").expect("loopback"),
            "http://127.0.0.1:3000"
        );
        assert!(normalize_cloud_base_url("http://api.kamori.oddbench.org").is_err());
        assert!(normalize_cloud_base_url("https://api.kamori.oddbench.org/api").is_err());
        assert!(normalize_cloud_base_url("https://user@api.kamori.oddbench.org").is_err());
    }

    #[test]
    fn partial_task_edit_preserves_existing_and_extension_properties() {
        let upsert = PimUpsertV1 {
            schema_version: 1,
            resource_kind: PimResourceKind::Task,
            resource_id: Uuid::from_u128(1),
            dependencies: Vec::new(),
            fields: BTreeMap::from([("completed".to_string(), PimValue::Boolean(true))]),
            raw_projection: Vec::new(),
        };
        let existing = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:00000000-0000-0000-0000-000000000001\r\nDTSTAMP:20260823T120000Z\r\nSUMMARY:Keep me\r\nX-KAMORI-UNKNOWN:value\r\nSTATUS:NEEDS-ACTION\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let materialized = materialize_projection(&upsert, Some(existing)).expect("materialize");
        assert!(materialized.contains("SUMMARY:Keep me\r\n"));
        assert!(materialized.contains("X-KAMORI-UNKNOWN:value\r\n"));
        assert!(materialized.contains("STATUS:COMPLETED\r\n"));
        assert!(!materialized.contains("STATUS:NEEDS-ACTION"));
    }

    #[tokio::test]
    async fn first_party_write_is_materialized_and_queued_offline() {
        let space_id = Uuid::new_v4();
        let resource_id = Uuid::new_v4();
        let mut db_path = std::env::temp_dir();
        db_path.push(format!(
            "kamori_native_pim_{}_{}.sqlite3",
            std::process::id(),
            Uuid::new_v4()
        ));
        let config =
            LocalBridgeConfig::new(db_path.clone(), "http://127.0.0.1:9", "offline-test-token")
                .with_device_identity(LocalDeviceIdentity {
                    device_id: Uuid::new_v4(),
                    signing_private_key: [7_u8; 32],
                });
        let runner = LocalBridgeRunner::new(config).expect("runner");
        runner
            .register_collection_key_epoch(space_id.to_string(), 1, [9_u8; 32])
            .await;

        runner
            .upsert_pim_item(
                space_id,
                resource_id,
                PimResourceKind::Task,
                BTreeMap::from([
                    ("title".to_string(), PimValue::Text("Ship MVP".to_string())),
                    ("completed".to_string(), PimValue::Boolean(false)),
                ]),
            )
            .await
            .expect("offline write");

        let resources = runner
            .list_cached_resources(space_id, DavResourceKind::Calendar)
            .await
            .expect("list cache");
        assert_eq!(resources.len(), 1);
        assert!(resources[0].payload.contains("SUMMARY:Ship MVP"));
        assert_eq!(
            runner.state.cache.list_queued_operations().unwrap().len(),
            1
        );

        runner
            .delete_pim_item(space_id, resource_id, PimResourceKind::Task)
            .await
            .expect("offline delete");
        assert!(
            runner
                .list_cached_resources(space_id, DavResourceKind::Calendar)
                .await
                .unwrap()
                .is_empty()
        );
        let queued = runner.state.cache.list_queued_operations().unwrap();
        assert_eq!(queued.len(), 2);
        let child = PimOperationV1::decode(&queued[1].open(&[9_u8; 32]).expect("open child"))
            .expect("decode child");
        let PimOperationV1::Delete(child) = child else {
            panic!("second queued operation must be the tombstone");
        };
        assert_eq!(child.dependencies, vec![queued[0].client_op_id]);

        let _ = std::fs::remove_file(db_path);
    }

    const SPACE: Uuid = Uuid::from_u128(0x51);
    const SPACE_KEY: [u8; 32] = [9; 32];

    /// An encrypted runner without a refresh token, as the web opens it.
    async fn web_runner(name: &str) -> (LocalBridgeRunner, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("kamori-{name}-{}.sqlite3", Uuid::new_v4()));
        let config = LocalBridgeConfig::new(path.clone(), "http://127.0.0.1:9", "web-access")
            .with_sqlite_key(CacheKey::with_salt([3; 32], [4; 16]))
            .with_device_identity(LocalDeviceIdentity {
                device_id: Uuid::from_u128(0x52),
                signing_private_key: [7; 32],
            });
        let runner = LocalBridgeRunner::new(config).unwrap();
        runner
            .register_collection_key_epoch_from(SPACE.to_string(), 1, SPACE_KEY, 0)
            .await
            .unwrap();
        (runner, path)
    }

    fn title(text: &str) -> BTreeMap<String, PimValue> {
        BTreeMap::from([("title".to_string(), PimValue::Text(text.to_string()))])
    }

    async fn titles(runner: &LocalBridgeRunner) -> Vec<String> {
        let mut titles: Vec<String> = runner
            .list_materialized_pim_branches(SPACE)
            .await
            .unwrap()
            .into_iter()
            .filter(|branch| !branch.deleted)
            .filter_map(|branch| branch.payload)
            .map(|payload| {
                let line = payload
                    .lines()
                    .find(|line| line.starts_with("SUMMARY:"))
                    .unwrap();
                line.trim_start_matches("SUMMARY:").to_string()
            })
            .collect();
        titles.sort();
        titles
    }

    fn queued(runner: &LocalBridgeRunner) -> Vec<Uuid> {
        let queue = runner.state.cache.list_queued_operations().unwrap();
        queue
            .into_iter()
            .map(|envelope| envelope.client_op_id)
            .collect()
    }

    #[tokio::test]
    async fn web_session_lets_spaces_be_remembered() {
        let (runner, path) = web_runner("web-session").await;
        let space = SpaceRecord {
            space_id: SPACE,
            name: "Home".into(),
            key_epoch: 1,
            cmk: SPACE_KEY,
            sync_start_seq: 0,
            read_only: false,
        };
        let refused = runner.remember_spaces(vec![space.clone()]).await;
        assert!(refused.is_err(), "no account has signed in yet");
        let ended = SyncStop {
            reason: SyncStopReason::SessionEnded,
            message: "the session has ended".into(),
            server_busy: false,
        };
        runner.state.store_stop(SPACE, &ended).await;

        runner.start_web_session("alice").await.unwrap();
        runner.remember_spaces(vec![space.clone()]).await.unwrap();

        assert_eq!(runner.remembered_spaces().await.unwrap(), vec![space]);
        let statuses = runner.space_statuses().await.unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(
            statuses[0].stopped, None,
            "the new session answers that stop"
        );
        // Nothing but the account was written: no token is stored.
        assert!(!runner.state.cache.has_runtime_credentials().unwrap());
        drop(runner);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn remembered_spaces_get_their_keys_back_without_the_catalog() {
        let path =
            std::env::temp_dir().join(format!("kamori-remembered-{}.sqlite3", Uuid::new_v4()));
        let config = || {
            LocalBridgeConfig::new(path.clone(), "http://127.0.0.1:9", "web-access")
                .with_sqlite_key(CacheKey::with_salt([3; 32], [4; 16]))
                .with_device_identity(LocalDeviceIdentity {
                    device_id: Uuid::from_u128(0x52),
                    signing_private_key: [7; 32],
                })
        };
        let space = SpaceRecord {
            space_id: SPACE,
            name: "Home".into(),
            key_epoch: 2,
            cmk: SPACE_KEY,
            sync_start_seq: 0,
            read_only: true,
        };
        let first = LocalBridgeRunner::new(config()).unwrap();
        first.start_web_session("alice").await.unwrap();
        first.remember_spaces(vec![space.clone()]).await.unwrap();
        drop(first);

        // The next start knows no key until something registers one.
        let runner = LocalBridgeRunner::new(config()).unwrap();
        runner.start_web_session("alice").await.unwrap();
        assert!(
            runner
                .space_statuses()
                .await
                .unwrap()
                .iter()
                .all(|status| !status.available)
        );

        let registered = runner.register_remembered_spaces().await.unwrap();

        assert_eq!(registered, vec![space]);
        let statuses = runner.space_statuses().await.unwrap();
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].available, "the cached key is registered again");
        let keys = runner.state.collection_keys.read().await;
        assert_eq!(
            keys.get(&SPACE).map(|epochs| epochs.contains_key(&2)),
            Some(true)
        );
        drop(keys);
        drop(runner);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_repeated_save_with_the_same_id_changes_nothing() {
        let (runner, path) = web_runner("repeated-save").await;
        let operation = Uuid::from_u128(0x61);
        let item = Uuid::from_u128(0x62);
        let kind = PimResourceKind::Task;
        let first = runner
            .upsert_pim_branch_as(SPACE, item, None, None, kind, title("Milk"), operation)
            .await
            .unwrap();
        assert_eq!(
            first,
            SavedEdit {
                operation_id: operation,
                item_id: item,
                projection_id: format!("{item}.ics"),
            }
        );

        let again = runner
            .upsert_pim_branch_as(SPACE, item, None, None, kind, title("Bread"), operation)
            .await
            .unwrap();

        assert_eq!(again, first);
        assert_eq!(titles(&runner).await, ["Milk"]);
        assert_eq!(queued(&runner), [operation]);
        drop(runner);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_repeated_delete_with_the_same_id_changes_nothing() {
        let (runner, path) = web_runner("repeated-delete").await;
        let item = Uuid::from_u128(0x71);
        let kind = PimResourceKind::Task;
        let created = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                None,
                None,
                kind,
                title("Milk"),
                Uuid::from_u128(0x72),
            )
            .await
            .unwrap();
        let deletion = Uuid::from_u128(0x73);
        let projection = Some(created.projection_id.clone());
        let head = Some(created.operation_id);
        let first = runner
            .delete_pim_branch_as(SPACE, item, projection.clone(), head, kind, deletion)
            .await
            .unwrap();
        assert_eq!(first.operation_id, deletion);

        let again = runner
            .delete_pim_branch_as(SPACE, item, projection, head, kind, deletion)
            .await
            .unwrap();

        assert_eq!(again, first);
        assert!(titles(&runner).await.is_empty());
        assert_eq!(queued(&runner), [created.operation_id, deletion]);
        drop(runner);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_repeated_save_after_the_space_key_was_removed_is_the_first_answer() {
        let (runner, path) = web_runner("repeat-without-key").await;
        let operation = Uuid::from_u128(0x91);
        let item = Uuid::from_u128(0x92);
        let kind = PimResourceKind::Task;
        let first = runner
            .upsert_pim_branch_as(SPACE, item, None, None, kind, title("Bread"), operation)
            .await
            .unwrap();
        // Access was lost: the space's key is gone.
        runner
            .unregister_collection_key(SPACE.to_string())
            .await
            .unwrap();

        let again = runner
            .upsert_pim_branch_as(SPACE, item, None, None, kind, title("Bread"), operation)
            .await
            .unwrap();

        assert_eq!(again, first);
        assert_eq!(queued(&runner), [operation]);
        // A new edit still needs the key.
        let new_edit = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                None,
                None,
                kind,
                title("Rye"),
                Uuid::from_u128(0x93),
            )
            .await
            .unwrap_err();
        assert!(new_edit.downcast_ref::<MissingSpaceKey>().is_some());
        drop(runner);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_repeat_before_keys_and_identity_are_back_is_the_first_answer() {
        let (runner, path) = web_runner("repeat-after-restart").await;
        let item = Uuid::from_u128(0xa1);
        let kind = PimResourceKind::Task;
        let saved = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                None,
                None,
                kind,
                title("Eggs"),
                Uuid::from_u128(0xa2),
            )
            .await
            .unwrap();
        let deletion = Uuid::from_u128(0xa3);
        let projection = Some(saved.projection_id.clone());
        let head = Some(saved.operation_id);
        let deleted = runner
            .delete_pim_branch_as(SPACE, item, projection.clone(), head, kind, deletion)
            .await
            .unwrap();
        drop(runner);

        // The worker started again: no space key is registered and no identity is set.
        let config = LocalBridgeConfig::new(path.clone(), "http://127.0.0.1:9", "web-access")
            .with_sqlite_key(CacheKey::with_salt([3; 32], [4; 16]));
        let restarted = LocalBridgeRunner::new(config).unwrap();
        let saved_again = restarted
            .upsert_pim_branch_as(
                SPACE,
                item,
                None,
                None,
                kind,
                title("Eggs"),
                Uuid::from_u128(0xa2),
            )
            .await
            .unwrap();
        let deleted_again = restarted
            .delete_pim_branch_as(SPACE, item, projection, head, kind, deletion)
            .await
            .unwrap();

        assert_eq!(saved_again, saved);
        assert_eq!(deleted_again, deleted);
        assert_eq!(queued(&restarted), [saved.operation_id, deletion]);
        drop(restarted);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_repeat_after_the_head_moved_is_still_the_first_answer() {
        let (runner, path) = web_runner("repeat-after-move").await;
        let item = Uuid::from_u128(0x81);
        let kind = PimResourceKind::Task;
        let created = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                None,
                None,
                kind,
                title("Milk"),
                Uuid::from_u128(0x82),
            )
            .await
            .unwrap();
        let projection = Some(created.projection_id.clone());
        let edit = Uuid::from_u128(0x83);
        let first = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                projection.clone(),
                Some(created.operation_id),
                kind,
                title("Oat milk"),
                edit,
            )
            .await
            .unwrap();
        let later = Uuid::from_u128(0x84);
        runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                projection.clone(),
                Some(edit),
                kind,
                title("Rice milk"),
                later,
            )
            .await
            .unwrap();

        let again = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                projection.clone(),
                Some(created.operation_id),
                kind,
                title("Oat milk"),
                edit,
            )
            .await
            .unwrap();

        assert_eq!(again, first);
        assert_eq!(titles(&runner).await, ["Rice milk"]);
        assert_eq!(queued(&runner), [created.operation_id, edit, later]);
        // A new edit of the old head is refused as it always was.
        let stale = runner
            .upsert_pim_branch_as(
                SPACE,
                item,
                projection,
                Some(created.operation_id),
                kind,
                title("Soy milk"),
                Uuid::from_u128(0x85),
            )
            .await
            .unwrap_err();
        assert!(stale.downcast_ref::<BranchChanged>().is_some(), "{stale:#}");
        assert_eq!(titles(&runner).await, ["Rice milk"]);
        drop(runner);
        let _ = std::fs::remove_file(path);
    }
}
