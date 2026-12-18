//! Security-space service rules.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use axum::{http::HeaderMap, response::Response};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    features::{
        common::{
            AdmittedSession, ApiError, authorize_admitted, authorize_principal, authorize_session,
            bad_request, conflict, database_error, internal_error, quota_exceeded,
            removal_too_large, rotation_too_large, space_limit_reached, storage::StorageLimits,
            unauthorized, with_retry_after,
        },
        operations::repositories::{begin_read_snapshot, read_access},
        workspaces::repositories::ensure_personal_workspace_for_user,
    },
    platform::{
        request_guard::RotationPermit,
        response_budget::{ResponseHold, framed_msgpack, respond, take_list_slot, take_read_slot},
        state::AppState,
    },
};

use super::{
    dto::{
        CreateSpaceRequest, CreateSpaceResponse, ListRecoveryKeyPackagesResponse,
        ListSpaceDevicesResponse, ListSpaceMembersResponse, ListSpacesResponse,
        PutDeviceKeyPackageRequest, PutDeviceKeyPackageResponse, PutRecoveryKeyPackageRequest,
        PutRecoveryKeyPackageResponse, RevokeSpaceMemberRequest, RevokeSpaceMemberResponse,
        RotateSpaceKeyRequest, RotateSpaceKeyResponse, SpaceLifecycleResponse, SpaceSummary,
    },
    repositories,
};

pub(crate) use kamori_crypto::rotation_bounds::{
    ROTATION_SNAPSHOT_MAX_BYTES, ROTATION_SNAPSHOT_MAX_COUNT,
};
/// The largest device key package accepted anywhere. A real package (an
/// `EncryptedGroupKey`) is about 135 bytes; 8 KiB leaves room for the stage 4
/// hybrid while keeping a hostile owner's packages small (S3-SEC-15).
pub(crate) const DEVICE_KEY_PACKAGE_MAX_BYTES: usize = 8 * 1024;
const DEVICE_KEY_PACKAGE_TOO_LARGE: &str = "device key package is larger than 8 KiB";
const MAX_DATABASE_KEY_EPOCH: u32 = i32::MAX as u32;

pub(crate) async fn create(
    state: &AppState,
    headers: &HeaderMap,
    request: CreateSpaceRequest,
) -> Result<CreateSpaceResponse, ApiError> {
    let user_id = authorize_session(state, headers).await?;
    if request.space_id.is_nil() || request.workspace_id.is_some_and(|id| id.is_nil()) {
        return Err(bad_request(
            "space_id and workspace_id must be non-nil UUIDs",
        ));
    }
    if request.encrypted_metadata.is_empty() || request.encrypted_metadata.len() > 64 * 1024 {
        return Err(bad_request("encrypted space metadata has invalid size"));
    }
    if request
        .device_key_packages
        .iter()
        .any(|package| package.encrypted_key_package.len() > DEVICE_KEY_PACKAGE_MAX_BYTES)
    {
        return Err(bad_request(DEVICE_KEY_PACKAGE_TOO_LARGE));
    }
    if request.device_key_packages.is_empty()
        || request.device_key_packages.iter().any(|package| {
            package.device_id.is_nil()
                || package.key_epoch != 1
                || package.encrypted_key_package.is_empty()
                || package.encrypted_key_package.len() > 64 * 1024
        })
    {
        return Err(bad_request(
            "at least one valid epoch-1 device key package is required",
        ));
    }
    if !(49..=64 * 1024).contains(&request.encrypted_recovery_key_package.len()) {
        return Err(bad_request(
            "encrypted recovery key package has invalid size",
        ));
    }
    let unique_devices = request
        .device_key_packages
        .iter()
        .map(|package| package.device_id)
        .collect::<HashSet<_>>();
    if unique_devices.len() != request.device_key_packages.len() {
        return Err(bad_request("device key packages contain duplicates"));
    }

    let workspace_id = match request.workspace_id {
        Some(workspace_id) => workspace_id,
        None => ensure_personal_workspace_for_user(&state.pool, user_id).await?,
    };
    let limits = StorageLimits::effective(state).await?;
    let result = repositories::create_space(
        &state.pool,
        user_id,
        workspace_id,
        &request,
        &limits,
        state.config.max_spaces_per_account,
    )
    .await
    .map_err(internal_error)?;
    match result {
        repositories::CreateSpaceResult::Created(space) => Ok(CreateSpaceResponse { space }),
        repositories::CreateSpaceResult::WorkspaceAccessDenied => {
            Err(unauthorized("workspace access denied"))
        }
        repositories::CreateSpaceResult::InvalidDevicePackage => Err(bad_request(
            "device key package references an inactive or foreign device",
        )),
        repositories::CreateSpaceResult::IdConflict => Err(conflict("space_id is already in use")),
        repositories::CreateSpaceResult::SpaceLimitReached => Err(space_limit_reached(
            "this account owns its limit of spaces, those in the trash included",
        )),
    }
}

pub(crate) async fn put_recovery_key_package(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
    request: PutRecoveryKeyPackageRequest,
) -> Result<PutRecoveryKeyPackageResponse, ApiError> {
    let user_id = authorize_session(state, headers).await?;
    if space_id.is_nil()
        || request.key_epoch == 0
        || request.key_epoch > MAX_DATABASE_KEY_EPOCH
        || !(49..=64 * 1024).contains(&request.encrypted_key_package.len())
    {
        return Err(bad_request(
            "encrypted recovery key package has invalid size or epoch",
        ));
    }
    let stored = repositories::put_recovery_key_package(
        &state.pool,
        user_id,
        space_id,
        request.key_epoch,
        &request.encrypted_key_package,
    )
    .await
    .map_err(internal_error)?;
    if !stored {
        return Err(conflict("membership or key epoch is no longer active"));
    }
    Ok(PutRecoveryKeyPackageResponse { stored })
}

/// What a recovery package's encoding adds to its package bytes
/// (`small_list_estimates_bound_their_encoding`).
pub(crate) const RECOVERY_PACKAGE_ENCODING_BOUND: u64 = 128;
/// What a member's encoding adds to its username and key bundle.
pub(crate) const MEMBER_ENCODING_BOUND: u64 = 192;
/// What a space device's encoding adds to its two public keys.
pub(crate) const SPACE_DEVICE_ENCODING_BOUND: u64 = 160;

/// The caller's recovery packages, one per space and up to 64 KiB each,
/// under the response budget (`platform::response_budget`).
pub(crate) async fn list_recovery_key_packages(state: &AppState, headers: &HeaderMap) -> Response {
    respond(state, recovery_key_packages(state, headers).await)
}

async fn recovery_key_packages(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(ResponseHold, ListRecoveryKeyPackagesResponse), ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let slot = take_list_slot(state, &principal)?;
    let mut tx = begin_read_snapshot(&state.pool)
        .await
        .map_err(internal_error)?;
    let size = repositories::recovery_package_size(&mut tx, principal.user_id)
        .await
        .map_err(internal_error)?;
    let hold = slot.reserve(state, size.estimate(RECOVERY_PACKAGE_ENCODING_BOUND))?;
    let packages = repositories::recovery_packages(&mut tx, principal.user_id)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok((hold, ListRecoveryKeyPackagesResponse { packages }))
}

pub(crate) async fn put_device_key_package(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
    request: PutDeviceKeyPackageRequest,
) -> Result<PutDeviceKeyPackageResponse, ApiError> {
    let user_id = authorize_session(state, headers).await?;
    if request.package.encrypted_key_package.len() > DEVICE_KEY_PACKAGE_MAX_BYTES {
        return Err(bad_request(DEVICE_KEY_PACKAGE_TOO_LARGE));
    }
    if space_id.is_nil()
        || request.package.device_id.is_nil()
        || request.package.key_epoch == 0
        || request.package.key_epoch > MAX_DATABASE_KEY_EPOCH
        || request.package.encrypted_key_package.is_empty()
        || request.package.encrypted_key_package.len() > 64 * 1024
    {
        return Err(bad_request("device key package has invalid size or epoch"));
    }
    let stored =
        repositories::put_device_key_package(&state.pool, user_id, space_id, &request.package)
            .await
            .map_err(internal_error)?;
    if !stored {
        return Err(conflict(
            "device, membership, or key epoch is no longer active",
        ));
    }
    Ok(PutDeviceKeyPackageResponse { stored })
}

/// A space's members, with a key bundle of up to 64 KiB each, under the
/// response budget. Read access is checked before the size is read, so a
/// non-member gets the single 401 and never learns the list's size.
pub(crate) async fn list_members(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
) -> Response {
    respond(state, members(state, headers, space_id).await)
}

async fn members(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
) -> Result<(ResponseHold, ListSpaceMembersResponse), ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let slot = take_list_slot(state, &principal)?;
    let mut tx = begin_read_snapshot(&state.pool)
        .await
        .map_err(internal_error)?;
    // Every refusal keeps this endpoint's single answer.
    if read_access(&mut tx, principal.user_id, space_id)
        .await
        .map_err(internal_error)?
        .is_err()
    {
        return Err(unauthorized("security-space read access denied"));
    }
    let size = repositories::member_list_size(&mut tx, space_id)
        .await
        .map_err(internal_error)?;
    let hold = slot.reserve(state, size.estimate(MEMBER_ENCODING_BOUND))?;
    let members = repositories::members(&mut tx, principal.user_id, space_id)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok((hold, ListSpaceMembersResponse { members }))
}

/// The devices a member must know in a space, under the response budget;
/// read access is checked first, as for the members.
pub(crate) async fn list_devices(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
) -> Response {
    respond(state, devices(state, headers, space_id).await)
}

async fn devices(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
) -> Result<(ResponseHold, ListSpaceDevicesResponse), ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let slot = take_list_slot(state, &principal)?;
    let mut tx = begin_read_snapshot(&state.pool)
        .await
        .map_err(internal_error)?;
    let history_start_seq = read_access(&mut tx, principal.user_id, space_id)
        .await
        .map_err(internal_error)?
        .map_err(crate::features::common::read_refusal_error)?;
    let size = repositories::space_device_list_size(&mut tx, space_id, history_start_seq)
        .await
        .map_err(internal_error)?;
    let hold = slot.reserve(state, size.estimate(SPACE_DEVICE_ENCODING_BOUND))?;
    let devices = repositories::space_devices(&mut tx, space_id, history_start_seq)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok((hold, ListSpaceDevicesResponse { devices }))
}

pub(crate) async fn revoke_member(
    state: &AppState,
    admitted: &AdmittedSession,
    slot: RotationPermit,
    space_id: Uuid,
    user_id: Uuid,
    request: RevokeSpaceMemberRequest,
) -> Result<RevokeSpaceMemberResponse, ApiError> {
    let key_epoch =
        rotate_space_key(state, admitted, slot, space_id, Some(user_id), request).await?;
    Ok(RevokeSpaceMemberResponse {
        revoked: true,
        key_epoch,
    })
}

pub(crate) async fn rotate_key(
    state: &AppState,
    admitted: &AdmittedSession,
    slot: RotationPermit,
    space_id: Uuid,
    request: RotateSpaceKeyRequest,
) -> Result<RotateSpaceKeyResponse, ApiError> {
    let key_epoch = rotate_space_key(state, admitted, slot, space_id, None, request).await?;
    Ok(RotateSpaceKeyResponse {
        rotated: true,
        key_epoch,
    })
}

/// `slot` is the rotation's hold on the process's rotation budget, kept here
/// until the transaction ends; each blocking job takes a clone, so a rotation
/// whose request ends (a timeout or a dropped connection) keeps its slot
/// until its CPU work ends too.
async fn rotate_space_key(
    state: &AppState,
    admitted: &AdmittedSession,
    slot: RotationPermit,
    space_id: Uuid,
    target_user_id: Option<Uuid>,
    request: RotateSpaceKeyRequest,
) -> Result<u32, ApiError> {
    let actor_id = authorize_admitted(state, admitted).await?;
    if space_id.is_nil()
        || request.rotation_id.is_nil()
        || target_user_id.is_some_and(|user_id| user_id.is_nil())
    {
        return Err(bad_request("rotation ids must be non-nil UUIDs"));
    }
    if request.expected_key_epoch == 0
        || request.new_key_epoch == 0
        || request.expected_key_epoch > MAX_DATABASE_KEY_EPOCH
        || request.new_key_epoch > MAX_DATABASE_KEY_EPOCH
        || request.new_key_epoch != request.expected_key_epoch.saturating_add(1)
    {
        return Err(bad_request(
            "key epochs must be consecutive, positive, and fit PostgreSQL INTEGER",
        ));
    }
    if request.base_space_seq > i64::MAX as u64 {
        return Err(bad_request(
            "base_space_seq exceeds the supported cursor range",
        ));
    }
    if request.new_encrypted_metadata.is_empty() || request.new_encrypted_metadata.len() > 64 * 1024
    {
        return Err(bad_request("new encrypted space metadata has invalid size"));
    }
    if request
        .remaining_device_packages
        .iter()
        .any(|package| package.encrypted_key_package.len() > DEVICE_KEY_PACKAGE_MAX_BYTES)
    {
        return Err(bad_request(DEVICE_KEY_PACKAGE_TOO_LARGE));
    }
    if request.remaining_device_packages.iter().any(|package| {
        package.device_id.is_nil()
            || package.key_epoch != request.new_key_epoch
            || package.encrypted_key_package.is_empty()
            || package.encrypted_key_package.len() > 64 * 1024
    }) {
        return Err(bad_request("encrypted member key package has invalid size"));
    }
    if request.remaining_recovery_packages.iter().any(|package| {
        package.user_id.is_nil()
            || package.key_epoch != request.new_key_epoch
            || !(49..=64 * 1024).contains(&package.encrypted_key_package.len())
    }) {
        return Err(bad_request(
            "encrypted recovery key package has invalid size",
        ));
    }
    let unique_users = request
        .remaining_device_packages
        .iter()
        .map(|package| package.device_id)
        .collect::<HashSet<_>>();
    if unique_users.len() != request.remaining_device_packages.len() {
        return Err(bad_request(
            "remaining device key packages contain duplicates",
        ));
    }
    let unique_recovery_users = request
        .remaining_recovery_packages
        .iter()
        .map(|package| package.user_id)
        .collect::<HashSet<_>>();
    if unique_recovery_users.len() != request.remaining_recovery_packages.len() {
        return Err(bad_request(
            "remaining recovery packages contain duplicates",
        ));
    }

    validate_rotation_snapshots(space_id, request.new_key_epoch, &request.snapshots)?;
    let snapshot_streams = request
        .snapshots
        .iter()
        .map(|snapshot| snapshot.stream_id)
        .collect::<HashSet<_>>();
    let quarantined_streams = request
        .quarantined_streams
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    if quarantined_streams.len() != request.quarantined_streams.len()
        || quarantined_streams.iter().any(Uuid::is_nil)
        || !snapshot_streams.is_disjoint(&quarantined_streams)
    {
        return Err(bad_request("quarantined snapshot streams are invalid"));
    }

    // Hashing and checking up to 25 MiB of snapshots is CPU work: it runs on
    // the blocking pool, not on the threads that serve other requests.
    let request = Arc::new(request);
    let request_hash = {
        let request = request.clone();
        let slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            rotation_request_hash(space_id, target_user_id, &request)
        })
        .await
        .map_err(internal_error)?
    };
    match repositories::check_rotation_retry(
        &state.pool,
        actor_id,
        space_id,
        target_user_id,
        request.new_key_epoch,
        request.rotation_id,
        &request_hash,
    )
    .await
    .map_err(database_error)?
    {
        repositories::RotationRetryResult::Committed => {
            return Ok(request.new_key_epoch);
        }
        repositories::RotationRetryResult::Conflict => {
            return Err(conflict("rotation id is bound to another request"));
        }
        repositories::RotationRetryResult::AccessDenied => {
            return Err(unauthorized("space owner access required"));
        }
        repositories::RotationRetryResult::NotFound => {}
    }

    // Signatures are checked before the transaction, so no lock is held
    // while they are; the transaction then locks the authors and requires
    // the very keys checked here.
    let mut authors = request
        .snapshots
        .iter()
        .map(|snapshot| snapshot.author_device_id)
        .collect::<Vec<_>>();
    authors.sort_unstable();
    authors.dedup();
    let signers = repositories::load_rotation_signers(&state.pool, actor_id, space_id, &authors)
        .await
        .map_err(database_error)?;
    let signers = {
        let request = request.clone();
        let slot = slot.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            verify_rotation_snapshots(&request.snapshots, &signers).map(|()| signers)
        })
        .await
        .map_err(internal_error)??
    };

    use repositories::RevokeMemberResult;
    let limits = StorageLimits::effective(state).await?;
    match repositories::revoke_member_and_rotate(
        &state.pool,
        repositories::MemberRotation {
            actor_id,
            space_id,
            target_user_id,
            expected_key_epoch: request.expected_key_epoch,
            new_key_epoch: request.new_key_epoch,
            base_space_seq: request.base_space_seq,
            rotation_id: request.rotation_id,
            new_encrypted_metadata: &request.new_encrypted_metadata,
            packages: &request.remaining_device_packages,
            recovery_packages: &request.remaining_recovery_packages,
            snapshots: &request.snapshots,
            quarantined_streams: &request.quarantined_streams,
            request_hash: &request_hash,
            signers: &signers,
            limits: &limits,
        },
    )
    .await
    .map_err(database_error)?
    {
        RevokeMemberResult::Revoked | RevokeMemberResult::AlreadyRevoked => {
            Ok(request.new_key_epoch)
        }
        RevokeMemberResult::AccessDenied => Err(unauthorized("space owner access required")),
        RevokeMemberResult::EpochConflict => Err(conflict("space key epoch changed")),
        RevokeMemberResult::RotationConflict => {
            Err(conflict("rotation id is bound to another request"))
        }
        RevokeMemberResult::TargetNotFound => Err(bad_request("active member not found")),
        RevokeMemberResult::CannotRevokeOwner => Err(bad_request("space owner cannot be revoked")),
        RevokeMemberResult::QuotaExceeded => Err(quota_exceeded(
            "the encrypted log would pass its soft storage limit; free space before inviting",
        )),
        RevokeMemberResult::RemovalTooLarge => Err(removal_too_large(
            "the removal's snapshots do not fit the storage limits; repeat it without snapshots, \
             naming every stream as quarantined",
        )),
        RevokeMemberResult::PackageCoverageMismatch => Err(bad_request(
            "new epoch must cover every remaining device, recovery identity, and active stream",
        )),
    }
}

/// Checks every snapshot against the signing key of its author. An author
/// missing from `signers` is not an active device of the caller in the space.
fn verify_rotation_snapshots(
    snapshots: &[kamori_crypto::operation_envelope::OperationEnvelopeV1],
    signers: &HashMap<Uuid, Vec<u8>>,
) -> Result<(), ApiError> {
    for snapshot in snapshots {
        let signing_public_key = signers
            .get(&snapshot.author_device_id)
            .ok_or_else(|| unauthorized("snapshot author device is not active"))?;
        snapshot
            .verify(signing_public_key)
            .map_err(|_| bad_request("rotation snapshot signature is invalid"))?;
    }
    Ok(())
}

fn validate_rotation_snapshots(
    space_id: Uuid,
    new_key_epoch: u32,
    snapshots: &[kamori_crypto::operation_envelope::OperationEnvelopeV1],
) -> Result<(), ApiError> {
    if snapshots.len() > ROTATION_SNAPSHOT_MAX_COUNT {
        return Err(rotation_too_large("rotation contains too many snapshots"));
    }

    let total_ciphertext_bytes = snapshots.iter().try_fold(0usize, |total, snapshot| {
        total.checked_add(snapshot.ciphertext.len())
    });
    if total_ciphertext_bytes.is_none_or(|total| total > ROTATION_SNAPSHOT_MAX_BYTES) {
        return Err(rotation_too_large(
            "rotation snapshots exceed the total size limit",
        ));
    }

    let mut snapshot_streams = HashSet::new();
    let mut snapshot_ids = HashSet::new();
    for snapshot in snapshots {
        if snapshot.space_id != space_id
            || snapshot.stream_id.is_nil()
            || snapshot.client_op_id.is_nil()
            || snapshot.author_device_id.is_nil()
            || snapshot.key_epoch != new_key_epoch
            || snapshot.envelope_kind != kamori_crypto::operation_envelope::EnvelopeKind::Snapshot
            || snapshot.nonce.len() != snapshot.cipher_suite.nonce_len()
            || snapshot.signature.len() != 64
            || snapshot.ciphertext.is_empty()
            || snapshot.ciphertext.len() > ROTATION_SNAPSHOT_MAX_BYTES
            || !snapshot_streams.insert(snapshot.stream_id)
            || !snapshot_ids.insert(snapshot.client_op_id)
        {
            return Err(bad_request("rotation snapshot envelope is invalid"));
        }
    }
    Ok(())
}

fn rotation_request_hash(
    space_id: Uuid,
    target_user_id: Option<Uuid>,
    request: &RotateSpaceKeyRequest,
) -> [u8; 32] {
    fn update_bytes(hasher: &mut Sha256, value: &[u8]) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"kamori.space-rotation-request.v2\0");
    hasher.update(space_id.as_bytes());
    match target_user_id {
        Some(target_user_id) => {
            hasher.update([1]);
            hasher.update(target_user_id.as_bytes());
        }
        None => hasher.update([0]),
    }
    hasher.update(request.rotation_id.as_bytes());
    hasher.update(request.expected_key_epoch.to_be_bytes());
    hasher.update(request.new_key_epoch.to_be_bytes());
    hasher.update(request.base_space_seq.to_be_bytes());
    update_bytes(&mut hasher, &request.new_encrypted_metadata);

    let mut device_packages = request.remaining_device_packages.iter().collect::<Vec<_>>();
    device_packages.sort_by_key(|package| package.device_id);
    for package in device_packages {
        hasher.update(package.device_id.as_bytes());
        hasher.update(package.key_epoch.to_be_bytes());
        update_bytes(&mut hasher, &package.encrypted_key_package);
    }

    let mut recovery_packages = request
        .remaining_recovery_packages
        .iter()
        .collect::<Vec<_>>();
    recovery_packages.sort_by_key(|package| package.user_id);
    for package in recovery_packages {
        hasher.update(package.user_id.as_bytes());
        hasher.update(package.key_epoch.to_be_bytes());
        update_bytes(&mut hasher, &package.encrypted_key_package);
    }

    let mut snapshots = request.snapshots.iter().collect::<Vec<_>>();
    snapshots.sort_by_key(|snapshot| (snapshot.stream_id, snapshot.client_op_id));
    for snapshot in snapshots {
        update_bytes(&mut hasher, &snapshot.canonical_signing_bytes());
        update_bytes(&mut hasher, &snapshot.signature);
    }
    let mut quarantined_streams = request.quarantined_streams.clone();
    quarantined_streams.sort_unstable();
    for stream_id in quarantined_streams {
        hasher.update(stream_id.as_bytes());
    }
    hasher.finalize().into()
}

/// Bytes the MessagePack encoding of one `SpaceSummary` takes besides its
/// metadata and key packages (`a_space_list_estimate_bounds_its_encoding`).
pub(crate) const SPACE_ENCODING_BOUND: u64 = 1024;
/// Bytes one `DeviceKeyPackage` takes besides its package.
pub(crate) const PACKAGE_ENCODING_BOUND: u64 = 256;
/// Bytes a list response takes besides its spaces.
pub(crate) const SPACE_LIST_ENCODING_BOUND: u64 = 64;

/// An upper bound of a space list's encoded size.
pub(crate) fn space_list_estimate(size: &repositories::SpaceListSize) -> u64 {
    // An empty list encodes in under `EMPTY_BODY_BYTES` and costs nothing.
    if size.spaces == 0 {
        return 0;
    }
    size.payload_bytes
        .saturating_add(size.spaces.saturating_mul(SPACE_ENCODING_BOUND))
        .saturating_add(size.packages.saturating_mul(PACKAGE_ENCODING_BOUND))
        .saturating_add(SPACE_LIST_ENCODING_BOUND)
}

/// A list of spaces under the response budget (`platform::response_budget`):
/// it carries the metadata of every listed space and the caller's key
/// packages of every epoch.
pub(crate) async fn list(
    state: &AppState,
    headers: &HeaderMap,
    list: repositories::SpaceList,
) -> Response {
    match list_spaces(state, headers, list).await {
        Ok((hold, spaces)) => framed_msgpack(state, hold, ListSpacesResponse { spaces }),
        Err(error) => with_retry_after(error),
    }
}

async fn list_spaces(
    state: &AppState,
    headers: &HeaderMap,
    list: repositories::SpaceList,
) -> Result<(ResponseHold, Vec<SpaceSummary>), ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let slot = take_read_slot(state, &principal)?;
    let limits = StorageLimits::effective(state).await?;
    let mut read = repositories::open_space_list(&state.pool, principal.user_id, list)
        .await
        .map_err(internal_error)?;
    let size = read.size().await.map_err(internal_error)?;
    let hold = slot.reserve(state, space_list_estimate(&size))?;
    let spaces = read.fetch(&limits).await.map_err(internal_error)?;
    Ok((hold, spaces))
}

pub(crate) async fn move_to_trash(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
) -> Result<SpaceLifecycleResponse, ApiError> {
    let user_id = authorize_session(state, headers).await?;
    let changed = repositories::move_to_trash(&state.pool, user_id, space_id)
        .await
        .map_err(internal_error)?;
    if !changed {
        return Err(unauthorized("space owner access required"));
    }
    Ok(SpaceLifecycleResponse { changed })
}

pub(crate) async fn restore_from_trash(
    state: &AppState,
    headers: &HeaderMap,
    space_id: Uuid,
) -> Result<SpaceLifecycleResponse, ApiError> {
    let user_id = authorize_session(state, headers).await?;
    let changed = repositories::restore_from_trash(&state.pool, user_id, space_id)
        .await
        .map_err(internal_error)?;
    if !changed {
        return Err(unauthorized("space owner access required"));
    }
    Ok(SpaceLifecycleResponse { changed })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The permits a space list takes cover its encoding.
    #[test]
    fn a_space_list_estimate_bounds_its_encoding() {
        use crate::features::{
            common::{encode_msgpack, storage::StorageUsage},
            spaces::dto::{DeviceKeyPackage, ListSpacesResponse, SpaceRole, SpaceSummary},
        };
        let package = |bytes: usize| DeviceKeyPackage {
            device_id: Uuid::max(),
            key_epoch: u32::MAX,
            encrypted_key_package: vec![0xff; bytes],
        };
        let space = |metadata: usize, packages: Vec<DeviceKeyPackage>| SpaceSummary {
            space_id: Uuid::max(),
            workspace_id: Uuid::max(),
            role: SpaceRole::Editor,
            key_epoch: u32::MAX,
            history_start_seq: u64::MAX,
            current_state_start_seq: u64::MAX,
            encrypted_metadata: vec![0xff; metadata],
            device_key_packages: packages,
            created_at_unix_ms: i64::MIN,
            storage: StorageUsage::new(u64::MAX, u64::MAX, u64::MAX, u64::MAX, true),
        };
        for (spaces, packages, metadata, package_bytes) in [
            (0, 0, 0, 0),
            (1, 0, 1, 0),
            (3, 2, 300, 70_000),
            (50, 5, 70_000, 300),
        ] {
            let list = ListSpacesResponse {
                spaces: (0..spaces)
                    .map(|_| {
                        space(
                            metadata,
                            (0..packages).map(|_| package(package_bytes)).collect(),
                        )
                    })
                    .collect(),
            };
            let size = repositories::SpaceListSize {
                spaces: spaces as u64,
                packages: (spaces * packages) as u64,
                payload_bytes: (spaces * (metadata + packages * package_bytes)) as u64,
            };
            let encoded = encode_msgpack(&list).unwrap().len() as u64;
            assert!(
                encoded <= crate::platform::response_budget::body_bound(space_list_estimate(&size)),
                "{size:?}: {encoded} > {}",
                space_list_estimate(&size)
            );
        }
    }
    use crate::features::spaces::dto::{DeviceKeyPackage, MemberRecoveryKeyPackage};
    use kamori_crypto::operation_envelope::{
        EnvelopeCipherSuite, EnvelopeKind, OperationEnvelopeV1,
    };

    fn snapshot(space_id: Uuid, stream_id: Uuid, client_op_id: Uuid) -> OperationEnvelopeV1 {
        OperationEnvelopeV1 {
            space_id,
            stream_id,
            client_op_id,
            author_device_id: Uuid::from_u128(99),
            key_epoch: 2,
            envelope_kind: EnvelopeKind::Snapshot,
            cipher_suite: EnvelopeCipherSuite::Xchacha20Poly1305,
            nonce: vec![1; 24],
            ciphertext: vec![2; 32],
            signature: vec![3; 64],
        }
    }

    #[test]
    fn rotation_hash_is_order_independent_but_content_bound() {
        let space_id = Uuid::from_u128(1);
        let target_user_id = Uuid::from_u128(2);
        let rotation_id = Uuid::from_u128(3);
        let device_a = DeviceKeyPackage {
            device_id: Uuid::from_u128(4),
            key_epoch: 2,
            encrypted_key_package: vec![4; 49],
        };
        let device_b = DeviceKeyPackage {
            device_id: Uuid::from_u128(5),
            key_epoch: 2,
            encrypted_key_package: vec![5; 49],
        };
        let recovery_a = MemberRecoveryKeyPackage {
            user_id: Uuid::from_u128(6),
            key_epoch: 2,
            encrypted_key_package: vec![6; 49],
        };
        let recovery_b = MemberRecoveryKeyPackage {
            user_id: Uuid::from_u128(7),
            key_epoch: 2,
            encrypted_key_package: vec![7; 49],
        };
        let first_snapshot = snapshot(space_id, Uuid::from_u128(8), Uuid::from_u128(9));
        let second_snapshot = snapshot(space_id, Uuid::from_u128(10), Uuid::from_u128(11));
        let request = RevokeSpaceMemberRequest {
            rotation_id,
            expected_key_epoch: 1,
            new_key_epoch: 2,
            base_space_seq: 12,
            new_encrypted_metadata: vec![12],
            remaining_device_packages: vec![device_a.clone(), device_b.clone()],
            remaining_recovery_packages: vec![recovery_a.clone(), recovery_b.clone()],
            snapshots: vec![first_snapshot.clone(), second_snapshot.clone()],
            quarantined_streams: vec![],
        };
        let reordered = RevokeSpaceMemberRequest {
            remaining_device_packages: vec![device_b, device_a],
            remaining_recovery_packages: vec![recovery_b, recovery_a],
            snapshots: vec![second_snapshot, first_snapshot],
            ..request.clone()
        };
        assert_eq!(
            rotation_request_hash(space_id, Some(target_user_id), &request),
            rotation_request_hash(space_id, Some(target_user_id), &reordered)
        );

        let changed = RevokeSpaceMemberRequest {
            new_encrypted_metadata: vec![13],
            ..request.clone()
        };
        assert_ne!(
            rotation_request_hash(space_id, Some(target_user_id), &request),
            rotation_request_hash(space_id, Some(target_user_id), &changed)
        );
    }

    #[test]
    fn rotation_rejects_aggregate_snapshot_overflow() {
        let space_id = Uuid::from_u128(1);
        let mut first = snapshot(space_id, Uuid::from_u128(2), Uuid::from_u128(3));
        first.ciphertext = vec![1; ROTATION_SNAPSHOT_MAX_BYTES];
        let second = snapshot(space_id, Uuid::from_u128(4), Uuid::from_u128(5));

        assert!(validate_rotation_snapshots(space_id, 2, &[first]).is_ok());
        assert!(
            validate_rotation_snapshots(
                space_id,
                2,
                &[
                    snapshot(space_id, Uuid::from_u128(2), Uuid::from_u128(3)),
                    second,
                ]
            )
            .is_ok()
        );

        let mut over_limit = snapshot(space_id, Uuid::from_u128(6), Uuid::from_u128(7));
        over_limit.ciphertext = vec![1; ROTATION_SNAPSHOT_MAX_BYTES];
        assert!(
            validate_rotation_snapshots(
                space_id,
                2,
                &[
                    over_limit,
                    snapshot(space_id, Uuid::from_u128(8), Uuid::from_u128(9))
                ]
            )
            .is_err()
        );
    }

    /// The refusal of a rotation past the bounds of one key change, as the clients
    /// read it: a removal then goes without snapshots, an invite is refused.
    fn refused_code(result: Result<(), ApiError>) -> (axum::http::StatusCode, String) {
        let (status, body) = result.expect_err("the rotation is refused");
        (status, body.0.code)
    }

    #[test]
    fn a_rotation_with_too_many_snapshots_is_refused_as_too_large() {
        let space_id = Uuid::from_u128(1);
        let snapshots = (0..=ROTATION_SNAPSHOT_MAX_COUNT as u128)
            .map(|index| {
                snapshot(
                    space_id,
                    Uuid::from_u128(1_000 + index),
                    Uuid::from_u128(100_000 + index),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(snapshots.len(), 10_001);

        assert_eq!(
            refused_code(validate_rotation_snapshots(space_id, 2, &snapshots)),
            (
                axum::http::StatusCode::BAD_REQUEST,
                "rotation_too_large".to_string()
            )
        );
        assert!(validate_rotation_snapshots(space_id, 2, &snapshots[..10_000]).is_ok());
    }

    #[test]
    fn a_rotation_over_the_snapshot_bytes_is_refused_as_too_large() {
        let space_id = Uuid::from_u128(1);
        let mut large = snapshot(space_id, Uuid::from_u128(6), Uuid::from_u128(7));
        large.ciphertext = vec![1; ROTATION_SNAPSHOT_MAX_BYTES];
        let small = snapshot(space_id, Uuid::from_u128(8), Uuid::from_u128(9));

        assert_eq!(
            refused_code(validate_rotation_snapshots(space_id, 2, &[large, small])),
            (
                axum::http::StatusCode::BAD_REQUEST,
                "rotation_too_large".to_string()
            )
        );
    }

    /// A malformed snapshot is no bounds refusal: it keeps the general code.
    #[test]
    fn an_invalid_snapshot_is_not_refused_as_too_large() {
        let space_id = Uuid::from_u128(1);
        let mut invalid = snapshot(space_id, Uuid::from_u128(2), Uuid::from_u128(3));
        invalid.client_op_id = Uuid::nil();
        assert_eq!(
            refused_code(validate_rotation_snapshots(space_id, 2, &[invalid])).1,
            "invalid_request"
        );
    }

    #[test]
    fn rotation_rejects_nil_snapshot_ids() {
        let space_id = Uuid::from_u128(1);
        let mut invalid = snapshot(space_id, Uuid::from_u128(2), Uuid::from_u128(3));
        invalid.client_op_id = Uuid::nil();
        assert!(validate_rotation_snapshots(space_id, 2, &[invalid]).is_err());
    }
}
