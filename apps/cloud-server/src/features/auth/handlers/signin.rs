//! HTTP handlers for password sign-in endpoints.

use axum::{extract::State, http::HeaderMap, response::Response};

use crate::{
    features::auth::dto::{
        SigninFinishRequest, SigninStartRequest, SigninStartResponse, SigninTotpRequest,
    },
    features::auth::services as auth_services,
    features::common::{ApiError, MsgPack, with_retry_after},
    platform::state::AppState,
};

pub async fn signin_start(
    State(state): State<AppState>,
    MsgPack(payload): MsgPack<SigninStartRequest>,
) -> Result<MsgPack<SigninStartResponse>, ApiError> {
    Ok(MsgPack(auth_services::signin_start(&state, payload).await?))
}

pub async fn signin_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    MsgPack(payload): MsgPack<SigninFinishRequest>,
) -> Result<Response, Response> {
    auth_services::signin_finish(&state, &headers, payload)
        .await
        .map_err(with_retry_after)
}

pub async fn signin_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    MsgPack(payload): MsgPack<SigninTotpRequest>,
) -> Result<Response, Response> {
    auth_services::signin_totp(&state, &headers, payload)
        .await
        .map_err(with_retry_after)
}
