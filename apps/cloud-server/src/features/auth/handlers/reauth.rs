//! OPAQUE reauthentication handlers for destructive actions.

use axum::{extract::State, http::HeaderMap, response::Response};

use crate::{
    features::{
        auth::{
            dto::{
                ReauthFinishRequest, ReauthFinishResponse, ReauthStartRequest, ReauthStartResponse,
            },
            services,
        },
        common::{ApiError, MsgPack, with_retry_after},
    },
    platform::state::AppState,
};

pub async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    MsgPack(payload): MsgPack<ReauthStartRequest>,
) -> Result<MsgPack<ReauthStartResponse>, ApiError> {
    Ok(MsgPack(
        services::reauth_start(&state, &headers, payload).await?,
    ))
}

pub async fn finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    MsgPack(payload): MsgPack<ReauthFinishRequest>,
) -> Result<MsgPack<ReauthFinishResponse>, Response> {
    services::reauth_finish(&state, &headers, payload)
        .await
        .map(MsgPack)
        .map_err(with_retry_after)
}
