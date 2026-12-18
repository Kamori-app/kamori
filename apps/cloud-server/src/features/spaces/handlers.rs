//! Security-space HTTP handlers.

use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use uuid::Uuid;

use crate::{
    features::common::{AdmittedSession, ApiError, MsgPack, server_busy, with_retry_after},
    platform::{request_guard::take_rotation_slot, state::AppState},
};

use super::{
    dto::{
        CreateSpaceRequest, CreateSpaceResponse, PutDeviceKeyPackageRequest,
        PutDeviceKeyPackageResponse, PutRecoveryKeyPackageRequest, PutRecoveryKeyPackageResponse,
        RevokeSpaceMemberRequest, RevokeSpaceMemberResponse, RotateSpaceKeyRequest,
        RotateSpaceKeyResponse, SpaceLifecycleResponse,
    },
    repositories::SpaceList,
    services,
};

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    MsgPack(request): MsgPack<CreateSpaceRequest>,
) -> Result<MsgPack<CreateSpaceResponse>, ApiError> {
    Ok(MsgPack(services::create(&state, &headers, request).await?))
}

pub async fn put_recovery_key_package(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<PutRecoveryKeyPackageRequest>,
) -> Result<MsgPack<PutRecoveryKeyPackageResponse>, ApiError> {
    Ok(MsgPack(
        services::put_recovery_key_package(&state, &headers, space_id, request).await?,
    ))
}

pub async fn list_recovery_key_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    services::list_recovery_key_packages(&state, &headers).await
}

pub async fn put_device_key_package(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<PutDeviceKeyPackageRequest>,
) -> Result<MsgPack<PutDeviceKeyPackageResponse>, ApiError> {
    Ok(MsgPack(
        services::put_device_key_package(&state, &headers, space_id, request).await?,
    ))
}

pub async fn list_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Response {
    services::list_members(&state, &headers, space_id).await
}

pub async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Response {
    services::list_devices(&state, &headers, space_id).await
}

/// How long a key rotation may work once its body has been read. Past it the
/// work is dropped, its transaction rolls back, and the client repeats the
/// same request later.
const ROTATION_PROCESSING_LIMIT: Duration = Duration::from_secs(60);

/// Runs a rotation within `ROTATION_PROCESSING_LIMIT`; a timeout and a busy
/// database both answer 503 `server_busy` with `Retry-After`.
async fn bounded_rotation<T>(
    work: impl Future<Output = Result<T, ApiError>>,
) -> Result<MsgPack<T>, Response> {
    match tokio::time::timeout(ROTATION_PROCESSING_LIMIT, work).await {
        Ok(result) => result.map(MsgPack).map_err(with_retry_after),
        Err(_) => {
            tracing::warn!("key rotation exceeded its processing limit");
            Err(with_retry_after(server_busy(
                "key rotation took too long, retry later",
            )))
        }
    }
}

/// The rotation handlers take their slot once the body has been read (the
/// `MsgPack` extractor), before `bounded_rotation`: the wait for a slot does
/// not count against the processing limit.
pub async fn revoke_member(
    State(state): State<AppState>,
    admitted: AdmittedSession,
    Path((space_id, user_id)): Path<(Uuid, Uuid)>,
    MsgPack(request): MsgPack<RevokeSpaceMemberRequest>,
) -> Result<MsgPack<RevokeSpaceMemberResponse>, Response> {
    let slot = take_rotation_slot(&state, &admitted).await?;
    bounded_rotation(services::revoke_member(
        &state, &admitted, slot, space_id, user_id, request,
    ))
    .await
}

pub async fn rotate_key(
    State(state): State<AppState>,
    admitted: AdmittedSession,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<RotateSpaceKeyRequest>,
) -> Result<MsgPack<RotateSpaceKeyResponse>, Response> {
    let slot = take_rotation_slot(&state, &admitted).await?;
    bounded_rotation(services::rotate_key(
        &state, &admitted, slot, space_id, request,
    ))
    .await
}

/// The active spaces, sent in frames under the response budget.
pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    services::list(&state, &headers, SpaceList::Active).await
}

/// The spaces in the trash, sent in frames under the response budget.
pub async fn list_trash(State(state): State<AppState>, headers: HeaderMap) -> Response {
    services::list(&state, &headers, SpaceList::Trash).await
}

pub async fn move_to_trash(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Result<MsgPack<SpaceLifecycleResponse>, ApiError> {
    Ok(MsgPack(
        services::move_to_trash(&state, &headers, space_id).await?,
    ))
}

pub async fn restore_from_trash(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Result<MsgPack<SpaceLifecycleResponse>, ApiError> {
    Ok(MsgPack(
        services::restore_from_trash(&state, &headers, space_id).await?,
    ))
}
