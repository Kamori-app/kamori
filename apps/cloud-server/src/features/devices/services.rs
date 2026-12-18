//! Device service rules.

use axum::{http::HeaderMap, response::Response};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    features::{
        common::{
            ApiError, authorize_enrollment_principal, authorize_principal, bad_request, conflict,
            internal_error,
        },
        operations::repositories::begin_read_snapshot,
    },
    platform::{
        response_budget::{ResponseHold, respond, take_list_slot},
        state::AppState,
    },
};

use super::{
    dto::{
        ListDevicesResponse, RegisterDeviceRequest, RegisterDeviceResponse, RevokeDeviceRequest,
        RevokeDeviceResponse,
    },
    repositories,
};

pub(crate) async fn register(
    state: &AppState,
    headers: &HeaderMap,
    request: RegisterDeviceRequest,
) -> Result<RegisterDeviceResponse, ApiError> {
    let principal = authorize_enrollment_principal(state, headers).await?;
    let user_id = principal.user_id;
    if request.device_id.is_nil() {
        return Err(bad_request("device_id must be a non-nil UUID"));
    }
    if request.signing_public_key.len() != 32 || request.hpke_public_key.len() != 32 {
        return Err(bad_request("device public keys must be 32 bytes"));
    }
    let signing_key: [u8; 32] = request
        .signing_public_key
        .as_slice()
        .try_into()
        .map_err(|_| bad_request("device signing public key is invalid"))?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&signing_key)
        .map_err(|_| bad_request("device signing public key is invalid"))?;
    if verifying_key.is_weak() {
        return Err(bad_request("device signing public key is weak"));
    }
    let hpke_key: [u8; 32] = request
        .hpke_public_key
        .as_slice()
        .try_into()
        .map_err(|_| bad_request("device HPKE public key is invalid"))?;
    kamori_crypto::CryptoEngine::encrypt_group_key_for_peer(&[0; 32], &hpke_key)
        .map_err(|_| bad_request("device HPKE public key is invalid"))?;
    if request.encrypted_name.is_empty() || request.encrypted_name.len() > 4096 {
        return Err(bad_request("encrypted device name has invalid size"));
    }
    let mut enrollment_request = Vec::with_capacity(
        16 + request.signing_public_key.len()
            + request.hpke_public_key.len()
            + request.encrypted_name.len()
            + 32,
    );
    enrollment_request.extend_from_slice(b"kamori.device-enrollment.v1\0");
    enrollment_request.extend_from_slice(request.device_id.as_bytes());
    enrollment_request.extend_from_slice(&request.signing_public_key);
    enrollment_request.extend_from_slice(&request.hpke_public_key);
    enrollment_request.extend_from_slice(request.platform.as_db_value().as_bytes());
    enrollment_request.extend_from_slice(Sha256::digest(&request.encrypted_name).as_slice());
    let binding = crate::features::auth::services::device_enrollment::bind_request(
        state,
        &request.enrollment_token,
        user_id,
        principal.session_id,
        &enrollment_request,
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(internal_error)?;
    binding.lock(&mut tx).await?;
    let device = repositories::upsert_device(&mut tx, user_id, principal.session_id, &request)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| {
            conflict("device id is already bound to different keys, another account, or revoked")
        })?;
    tx.commit().await.map_err(internal_error)?;
    Ok(RegisterDeviceResponse { device })
}

/// What a device's encoding adds to its keys and encrypted name
/// (`small_list_estimates_bound_their_encoding`).
pub(crate) const DEVICE_ENCODING_BOUND: u64 = 256;

/// The caller's devices, with a name of up to 4 KiB each, under the response
/// budget (`platform::response_budget`).
pub(crate) async fn list(state: &AppState, headers: &HeaderMap) -> Response {
    respond(state, devices(state, headers).await)
}

async fn devices(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(ResponseHold, ListDevicesResponse), ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let slot = take_list_slot(state, &principal)?;
    let mut tx = begin_read_snapshot(&state.pool)
        .await
        .map_err(internal_error)?;
    let size = repositories::device_list_size(&mut tx, principal.user_id)
        .await
        .map_err(internal_error)?;
    let hold = slot.reserve(state, size.estimate(DEVICE_ENCODING_BOUND))?;
    let devices = repositories::list_devices(&mut tx, principal.user_id)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok((hold, ListDevicesResponse { devices }))
}

pub(crate) async fn revoke(
    state: &AppState,
    headers: &HeaderMap,
    device_id: Uuid,
    request: RevokeDeviceRequest,
) -> Result<RevokeDeviceResponse, ApiError> {
    let principal = crate::features::common::authorize_principal(state, headers).await?;
    let binding = crate::features::auth::services::consume_reauth_token(
        state,
        &request.reauth_token,
        principal.user_id,
        &principal.username,
        crate::features::auth::dto::ReauthAction::SecuritySettings,
    )
    .await?;
    let user_id = principal.user_id;
    let mut tx = state.pool.begin().await.map_err(internal_error)?;
    crate::features::auth::repositories::lock_account_security_mutation(&mut tx, user_id).await?;
    binding.lock(&mut tx).await?;
    let revoked = repositories::revoke_device(&mut tx, user_id, device_id)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok(RevokeDeviceResponse { revoked })
}
