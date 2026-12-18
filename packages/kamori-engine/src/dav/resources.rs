use super::{DavIfMatch, DavWriteError, journal::DavChange, stop::StopSignal};
use crate::{
    DavResourceKind, LocalBridgeState, LocalResource, UpsertOutcome, apply, cache,
    cache::CachedOperationState,
    operation_envelope::{EnvelopeKind, OperationEnvelopeV1, OperationSealContext},
    pim::{
        CURRENT_PIM_SCHEMA_VERSION, PimDeleteV1, PimOperationV1, PimResourceKind, PimUpsertV1,
        PimValue,
    },
    rt::{self, now_unix_ms},
};
use anyhow::{Context, Result, anyhow};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug)]
pub(crate) struct PutResult {
    pub(crate) outcome: UpsertOutcome,
    pub(crate) etag: String,
}

pub(crate) struct DavPutRequest {
    pub(crate) kind: DavResourceKind,
    pub(crate) collection_id: String,
    pub(crate) resource_id: String,
    pub(crate) payload: String,
    pub(crate) updated_at_ms: i64,
    pub(crate) if_match: Option<DavIfMatch>,
    pub(crate) require_absence: bool,
}

/// A sign-out stops the runner before it stops the DAV listener, whose connections may
/// still deliver a write. Checked in the transaction that would queue it, so a write that
/// comes after the stop is refused.
fn refuse_once_stopped(stop: &StopSignal) -> Result<()> {
    if stop.is_stopped() {
        return Err(DavWriteError::Stopped.into());
    }
    Ok(())
}

impl LocalBridgeState {
    /// The pair the listener accepts now; a replacement takes effect at the next request.
    pub(crate) fn dav_credentials(&self) -> Option<(String, String)> {
        let credentials = self.dav.credentials.read();
        credentials
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) async fn registered_collection_ids(&self) -> Vec<String> {
        self.collection_keys
            .read()
            .await
            .keys()
            .map(Uuid::to_string)
            .collect()
    }

    pub(crate) async fn latest_dav_revision(
        &self,
        kind: DavResourceKind,
        collection_id: String,
    ) -> Result<u64> {
        let cache = self.cache.clone();
        rt::spawn_blocking(move || cache.latest_dav_revision(kind, &collection_id)).await?
    }

    pub(crate) async fn list_dav_changes_since(
        &self,
        kind: DavResourceKind,
        collection_id: String,
        revision: u64,
    ) -> Result<Vec<DavChange>> {
        let cache = self.cache.clone();
        rt::spawn_blocking(move || cache.list_dav_changes_since(kind, &collection_id, revision))
            .await?
    }

    pub(crate) async fn get_resource(
        &self,
        kind: DavResourceKind,
        collection_id: String,
        resource_id: String,
    ) -> Result<Option<LocalResource>> {
        let cache = self.cache.clone();
        rt::spawn_blocking(move || cache.get_resource(kind, &collection_id, &resource_id)).await?
    }

    /// The DAV write paths refuse a space the account may only read, before anything
    /// is queued. The first-party paths leave the role to their interfaces.
    async fn ensure_may_write(&self, space_id: Uuid) -> Result<()> {
        if self.is_read_only_space(space_id).await? {
            return Err(DavWriteError::ReadOnlySpace.into());
        }
        Ok(())
    }

    pub(crate) async fn is_read_only_collection(&self, collection_id: &str) -> Result<bool> {
        match Uuid::parse_str(collection_id) {
            Ok(id) => self.is_read_only_space(id).await,
            Err(_) => Ok(false),
        }
    }

    pub(crate) async fn read_only_collection_ids(
        &self,
        collection_ids: &[String],
    ) -> Result<std::collections::HashSet<String>> {
        let mut read_only = std::collections::HashSet::new();
        for id in collection_ids {
            if self.is_read_only_collection(id).await? {
                read_only.insert(id.clone());
            }
        }
        Ok(read_only)
    }

    pub(crate) async fn is_read_only_space(&self, space_id: Uuid) -> Result<bool> {
        let cache = self.cache.clone();
        let base_url = self.cloud.base_url().to_string();
        rt::spawn_blocking(move || {
            cache.read(|conn| super::journal::space_is_read_only(conn, &base_url, space_id))
        })
        .await?
    }

    pub(crate) async fn put_resource(&self, request: DavPutRequest) -> Result<PutResult> {
        let DavPutRequest {
            kind,
            collection_id,
            resource_id,
            payload,
            updated_at_ms,
            if_match,
            require_absence,
        } = request;
        let space_id = Uuid::parse_str(&collection_id).context("invalid security-space id")?;
        self.ensure_may_write(space_id).await?;
        let (key_epoch, space_key) = self.current_space_key(space_id).await?;
        let (author_device_id, signing_key) = self
            .operation_signer()
            .await
            .ok_or_else(|| anyhow!("this DAV bridge device has not been approved"))?;
        let response_etag = compute_etag(payload.as_bytes());
        let stop = self.cloud.stop_signal();
        let outcome = self
            .write_cache(move |tx| {
                refuse_once_stopped(&stop)?;
                let existing_resource =
                    cache::get_resource(tx, kind, &collection_id, &resource_id)?;
                match existing_resource.as_ref() {
                    Some(existing) => {
                        if require_absence {
                            return Err(DavWriteError::PreconditionFailed.into());
                        }
                        let expected = if_match
                            .as_ref()
                            .ok_or(DavWriteError::PreconditionRequired)?;
                        if !expected.matches(&existing.etag) {
                            return Err(DavWriteError::PreconditionFailed.into());
                        }
                    }
                    None if if_match.is_some() => {
                        return Err(DavWriteError::PreconditionFailed.into());
                    }
                    None => {}
                }
                cache::ensure_room(tx, space_id)?;
                let (head, head_kind) =
                    validated_dav_head(tx, &collection_id, &resource_id, kind)?.unzip();
                let head_kind = head_kind.flatten();
                anyhow::ensure!(
                    existing_resource.is_none() || head.is_some(),
                    "existing DAV resource head is missing"
                );
                let stream_id = head
                    .as_ref()
                    .map(|state| state.stream_id)
                    .unwrap_or_else(|| stable_stream_id(space_id, &resource_id));
                let logical_resource_id = head
                    .as_ref()
                    .map(|state| state.logical_resource_id.clone())
                    .unwrap_or_else(|| resource_id.clone());
                let parent_operation_id = head.as_ref().map(|state| state.client_op_id);
                let dependencies = parent_operation_id.into_iter().collect();
                let resource_kind = pim_kind(kind, &payload)?;
                if let Some(head_kind) = head_kind {
                    anyhow::ensure!(
                        resource_kind == head_kind,
                        "DAV resource kind cannot change"
                    );
                }
                cache::load_validated_pim_stream(
                    tx,
                    &collection_id,
                    stream_id,
                    &logical_resource_id,
                )?;
                let operation = PimOperationV1::Upsert(PimUpsertV1 {
                    schema_version: CURRENT_PIM_SCHEMA_VERSION,
                    resource_kind,
                    resource_id: stream_id,
                    dependencies,
                    fields: BTreeMap::from([(
                        "dav_resource_id".to_string(),
                        PimValue::Text(resource_id.clone()),
                    )]),
                    raw_projection: payload.as_bytes().to_vec(),
                });
                let client_op_id = Uuid::new_v4();
                let envelope = OperationEnvelopeV1::seal_xchacha(
                    OperationSealContext {
                        space_id,
                        stream_id,
                        client_op_id,
                        author_device_id,
                        key_epoch,
                        envelope_kind: EnvelopeKind::Operation,
                    },
                    &operation.encode()?,
                    &space_key,
                    &signing_key,
                )?;
                let outcome = if existing_resource.is_some() {
                    UpsertOutcome::Updated
                } else {
                    UpsertOutcome::Inserted
                };
                apply::commit_local_operation(
                    tx,
                    &envelope,
                    &CachedOperationState {
                        client_op_id,
                        space_seq: 0,
                        collection_id,
                        stream_id,
                        logical_resource_id,
                        materialized_resource_id: resource_id,
                        kind,
                        payload: Some(payload),
                        deleted: false,
                        parent_operation_id,
                        seed_projection_resource_id: None,
                    },
                    updated_at_ms,
                )?;
                Ok(outcome)
            })
            .await?;
        Ok(PutResult {
            outcome,
            etag: response_etag,
        })
    }

    pub(crate) async fn delete_resource(
        &self,
        kind: DavResourceKind,
        collection_id: String,
        resource_id: String,
        if_match: DavIfMatch,
    ) -> Result<()> {
        let space_id = Uuid::parse_str(&collection_id).context("invalid security-space id")?;
        self.ensure_may_write(space_id).await?;
        let (key_epoch, space_key) = self.current_space_key(space_id).await?;
        let (author_device_id, signing_key) = self
            .operation_signer()
            .await
            .ok_or_else(|| anyhow!("this DAV bridge device has not been approved"))?;
        let stop = self.cloud.stop_signal();
        self.write_cache(move |tx| {
            refuse_once_stopped(&stop)?;
            let existing = cache::get_resource(tx, kind, &collection_id, &resource_id)?
                .ok_or(DavWriteError::NotFound)?;
            if !if_match.matches(&existing.etag) {
                return Err(DavWriteError::PreconditionFailed.into());
            }
            let (head, resource_kind) = validated_dav_head(tx, &collection_id, &resource_id, kind)?
                .ok_or_else(|| anyhow!("existing DAV resource head is missing"))?;
            let resource_kind =
                resource_kind.ok_or_else(|| anyhow!("DAV branch has no resource kind"))?;
            let stream_id = head.stream_id;
            let logical_resource_id = head.logical_resource_id;
            let parent_operation_id = Some(head.client_op_id);
            let dependencies = vec![head.client_op_id];
            cache::load_validated_pim_stream(tx, &collection_id, stream_id, &logical_resource_id)?;
            let operation = PimOperationV1::Delete(PimDeleteV1 {
                schema_version: CURRENT_PIM_SCHEMA_VERSION,
                resource_kind,
                resource_id: stream_id,
                dependencies,
                projection_resource_id: Some(resource_id.clone()),
            });
            let client_op_id = Uuid::new_v4();
            let envelope = OperationEnvelopeV1::seal_xchacha(
                OperationSealContext {
                    space_id,
                    stream_id,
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
                    stream_id,
                    logical_resource_id,
                    materialized_resource_id: resource_id,
                    kind,
                    payload: None,
                    deleted: true,
                    parent_operation_id,
                    seed_projection_resource_id: None,
                },
                now_unix_ms(),
            )
        })
        .await
    }
}

/// Resolve the selected projection branch and validate its ancestry before queueing.
/// The kind is unknown if a snapshot left only deletions of an item.
fn validated_dav_head(
    conn: &Connection,
    collection_id: &str,
    resource_id: &str,
    kind: DavResourceKind,
) -> Result<Option<(CachedOperationState, Option<PimResourceKind>)>> {
    let Some(operation_id) = cache::load_resource_head(conn, collection_id, resource_id)? else {
        return Ok(None);
    };
    let head = cache::load_operation_state(conn, collection_id, operation_id)?
        .ok_or_else(|| anyhow!("DAV head operation is missing"))?;
    anyhow::ensure!(
        head.kind == kind && head.materialized_resource_id == resource_id,
        "DAV head does not match projection"
    );
    let mut resource_kind = head
        .payload
        .as_deref()
        .map(|payload| pim_kind(kind, payload))
        .transpose()?;
    let mut visited = std::collections::HashSet::from([operation_id]);
    let mut parent = head.parent_operation_id;
    while let Some(operation_id) = parent {
        anyhow::ensure!(visited.insert(operation_id), "DAV dependency cycle");
        let state = cache::load_operation_state(conn, collection_id, operation_id)?
            .ok_or_else(|| anyhow!("DAV dependency is missing"))?;
        anyhow::ensure!(
            state.stream_id == head.stream_id && state.kind == kind,
            "DAV dependency stream or kind mismatch"
        );
        if resource_kind.is_none() {
            resource_kind = state
                .payload
                .as_deref()
                .map(|payload| pim_kind(kind, payload))
                .transpose()?;
        }
        parent = state.parent_operation_id;
    }
    if resource_kind.is_none() {
        // All branches of an item have one kind, or no snapshot of it can be made.
        resource_kind = cache::load_live_version(conn, collection_id, head.stream_id)?
            .and_then(|state| state.payload)
            .map(|payload| pim_kind(kind, &payload))
            .transpose()?;
    }
    Ok(Some((head, resource_kind)))
}

fn pim_kind(kind: DavResourceKind, payload: &str) -> Result<PimResourceKind> {
    match kind {
        DavResourceKind::Contact => crate::pim::validate_dav_projection(true, payload),
        DavResourceKind::Calendar => crate::pim::validate_dav_projection(false, payload),
        DavResourceKind::Note => Err(anyhow!("DAV notes are unsupported")),
    }
}

fn stable_stream_id(space_id: Uuid, resource_id: &str) -> Uuid {
    Uuid::new_v5(&space_id, resource_id.as_bytes())
}

fn compute_etag(payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hex::encode(hasher.finalize())
}
