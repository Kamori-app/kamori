//! Ownership transfer policy exposed to authenticated clients.

use axum::{http::HeaderMap, response::Response};
use uuid::Uuid;

use crate::{
    features::{
        common::{
            ApiError, authorize_principal, bad_request, conflict, internal_error, not_found,
            quota_exceeded, space_limit_reached, unauthorized, with_retry_after,
        },
        operations::repositories::begin_read_snapshot,
        ownership::{
            dto::{
                CreateOwnershipTransferRequest, CreateOwnershipTransferResponse,
                ListIncomingOwnershipTransfersResponse, ListOutgoingOwnershipTransfersResponse,
                OwnershipTransferOffer, OwnershipTransferResultResponse,
            },
            repositories::{self, AcceptOfferResult, CreateOfferResult, OfferList},
        },
    },
    platform::{
        response_budget::{ResponseHold, framed_msgpack, take_list_slot},
        state::AppState,
    },
};

fn storage_limit(value: u64) -> Result<i64, ApiError> {
    i64::try_from(value).map_err(|_| internal_error("account storage limit exceeds database range"))
}

pub(crate) async fn create(
    state: &AppState,
    actor_id: Uuid,
    payload: CreateOwnershipTransferRequest,
) -> Result<CreateOwnershipTransferResponse, ApiError> {
    if payload.resource_id.is_nil() || payload.target_user_id.is_nil() {
        return Err(bad_request(
            "resource_id and target_user_id must be non-nil UUIDs",
        ));
    }
    match repositories::create_offer(
        &state.pool,
        actor_id,
        payload.resource_kind,
        payload.resource_id,
        payload.target_user_id,
    )
    .await
    .map_err(internal_error)?
    {
        CreateOfferResult::Created(offer) => Ok(CreateOwnershipTransferResponse { offer }),
        CreateOfferResult::AccessDenied => Err(unauthorized("resource owner access required")),
        CreateOfferResult::InvalidTarget => Err(bad_request("target must be an active member")),
        CreateOfferResult::PersonalWorkspace => {
            Err(bad_request("personal workspaces cannot be transferred"))
        }
        CreateOfferResult::AlreadyPending => {
            Err(conflict("an ownership transfer is already pending"))
        }
    }
}

/// What an offer's encoding adds to its owner's username
/// (`small_list_estimates_bound_their_encoding`).
pub(crate) const OFFER_ENCODING_BOUND: u64 = 384;

/// The pending offers to or from the caller, under the response budget
/// (`platform::response_budget`).
async fn offers(
    state: &AppState,
    headers: &HeaderMap,
    list: OfferList,
) -> Result<(ResponseHold, Vec<OwnershipTransferOffer>), ApiError> {
    let principal = authorize_principal(state, headers).await?;
    let slot = take_list_slot(state, &principal)?;
    let mut tx = begin_read_snapshot(&state.pool)
        .await
        .map_err(internal_error)?;
    let size = repositories::offer_list_size(&mut tx, principal.user_id, list)
        .await
        .map_err(internal_error)?;
    let hold = slot.reserve(state, size.estimate(OFFER_ENCODING_BOUND))?;
    let offers = repositories::list_offers(&mut tx, principal.user_id, list)
        .await
        .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;
    Ok((hold, offers))
}

/// The pending offers to the caller.
pub(crate) async fn list_incoming(state: &AppState, headers: &HeaderMap) -> Response {
    match offers(state, headers, OfferList::Incoming).await {
        Ok((hold, offers)) => framed_msgpack(
            state,
            hold,
            ListIncomingOwnershipTransfersResponse { offers },
        ),
        Err(error) => with_retry_after(error),
    }
}

/// The pending offers from the caller.
pub(crate) async fn list_outgoing(state: &AppState, headers: &HeaderMap) -> Response {
    match offers(state, headers, OfferList::Outgoing).await {
        Ok((hold, offers)) => framed_msgpack(
            state,
            hold,
            ListOutgoingOwnershipTransfersResponse { offers },
        ),
        Err(error) => with_retry_after(error),
    }
}

pub(crate) async fn accept(
    state: &AppState,
    actor_id: Uuid,
    transfer_id: Uuid,
) -> Result<OwnershipTransferResultResponse, ApiError> {
    let effective_limits = crate::features::admin::services::effective_u64_values(
        state,
        &[
            ("account_storage_bytes", state.config.account_storage_bytes),
            (
                "account_operation_storage_bytes",
                state.config.account_operation_storage_bytes,
            ),
        ],
    )
    .await?;
    let limit = |name: &str| {
        effective_limits
            .get(name)
            .copied()
            .ok_or_else(|| internal_error("ownership-transfer quota is missing"))
            .and_then(storage_limit)
    };
    match repositories::accept_offer(
        &state.pool,
        actor_id,
        transfer_id,
        limit("account_storage_bytes")?,
        limit("account_operation_storage_bytes")?,
        state.config.max_spaces_per_account,
    )
    .await
    .map_err(internal_error)?
    {
        AcceptOfferResult::Accepted => Ok(OwnershipTransferResultResponse { changed: true }),
        AcceptOfferResult::NotFound => Err(not_found("ownership transfer not found")),
        AcceptOfferResult::NoLongerValid => Err(conflict("ownership transfer is no longer valid")),
        AcceptOfferResult::BlobStorageQuotaExceeded => Err(quota_exceeded(
            "accepting this space would exceed the target account storage quota",
        )),
        AcceptOfferResult::OperationStorageQuotaExceeded => Err(quota_exceeded(
            "accepting this space would exceed the target account operation-log quota",
        )),
        AcceptOfferResult::SpaceLimitReached => Err(space_limit_reached(
            "this account owns its limit of spaces, those in the trash included",
        )),
    }
}

pub(crate) async fn cancel(
    state: &AppState,
    actor_id: Uuid,
    transfer_id: Uuid,
) -> Result<OwnershipTransferResultResponse, ApiError> {
    let changed = repositories::cancel_offer(&state.pool, actor_id, transfer_id)
        .await
        .map_err(internal_error)?;
    if !changed {
        return Err(not_found("ownership transfer not found"));
    }
    Ok(OwnershipTransferResultResponse { changed })
}
