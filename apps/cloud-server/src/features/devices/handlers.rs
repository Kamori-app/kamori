//! Device HTTP handlers.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use uuid::Uuid;

use crate::{
    features::common::{ApiError, MsgPack},
    platform::state::AppState,
};

use super::{
    dto::{
        RegisterDeviceRequest, RegisterDeviceResponse, RevokeDeviceRequest, RevokeDeviceResponse,
    },
    services,
};

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    MsgPack(request): MsgPack<RegisterDeviceRequest>,
) -> Result<MsgPack<RegisterDeviceResponse>, ApiError> {
    Ok(MsgPack(
        services::register(&state, &headers, request).await?,
    ))
}

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    services::list(&state, &headers).await
}

pub async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<Uuid>,
    MsgPack(request): MsgPack<RevokeDeviceRequest>,
) -> Result<MsgPack<RevokeDeviceResponse>, ApiError> {
    Ok(MsgPack(
        services::revoke(&state, &headers, device_id, request).await?,
    ))
}
