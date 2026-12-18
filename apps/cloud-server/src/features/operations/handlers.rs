//! Operation-log HTTP handlers.

use axum::{
    extract::{Query, State},
    http::HeaderMap,
    response::Response,
};

use crate::{
    features::common::{AdmittedSession, ApiError, MsgPack},
    platform::state::AppState,
};

use super::{
    dto::{AppendOperationRequest, AppendOperationResponse, ListOperationsQuery},
    services,
};

pub async fn append(
    State(state): State<AppState>,
    admitted: AdmittedSession,
    MsgPack(request): MsgPack<AppendOperationRequest>,
) -> Result<MsgPack<AppendOperationResponse>, ApiError> {
    Ok(MsgPack(
        services::append(&state, &admitted, request.envelope).await?,
    ))
}

/// A page of the log, sent in frames under the response budget.
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListOperationsQuery>,
) -> Response {
    services::list(&state, &headers, query.space_id, query.since, query.limit).await
}
