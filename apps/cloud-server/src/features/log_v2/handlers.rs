//! HTTP handlers of the v2 log: who is asking, whether the request is within
//! its bounds, and whether the space exists for that device.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kamori_crypto::v2::log::{bounds::PACKAGE_GRANT_EPOCH_MAX, entry::LogEntry};
use uuid::Uuid;

use crate::{
    features::common::{
        AdmittedSession, ApiError, ErrorResponse, MsgPack, authorize_admitted, authorize_principal,
        bad_request, database_error, not_found, unauthenticated, unauthorized, with_retry_after,
    },
    platform::state::AppState,
};

use super::{
    access::{self, Reader},
    dto::{
        AppendRequest, AppendResponse, EntriesPage, EntriesQuery, GrantRequest, HeadResponse,
        MissingPackagesResponse, OutcomeResponse, OwnPackagesResponse, PackageRequest,
    },
};

/// The most entries of one page.
const PAGE_ENTRIES_MAX: u16 = 500;

/// An error with the `Retry-After` it may have.
pub struct Refusal(ApiError);

impl From<ApiError> for Refusal {
    fn from(error: ApiError) -> Self {
        Self(error)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        with_retry_after(self.0)
    }
}

type Answer<T> = Result<MsgPack<T>, Refusal>;

pub async fn append(
    State(state): State<AppState>,
    admitted: AdmittedSession,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<AppendRequest>,
) -> Answer<AppendResponse> {
    let device_id = admitted_device(&state, &admitted).await?;
    if request.entries.is_empty() {
        return Err(bad_request("a request holds at least one entry").into());
    }
    // An entry that does not parse is for the core to refuse, by its code.
    let entries: Vec<Option<LogEntry>> = request
        .entries
        .iter()
        .map(|entry| LogEntry::parse(&entry.body).ok())
        .collect();
    if entries
        .iter()
        .flatten()
        .any(|entry| entry.chain.device_id != device_id)
    {
        return Err(unauthorized("an entry of another device").into());
    }
    let mut tx = begin(&state).await?;
    let first = entries.first().and_then(Option::as_ref);
    if !access::may_append(&mut tx, space_id, device_id, first)
        .await
        .map_err(storage_error)?
    {
        return Err(no_space().into());
    }
    Err(unfinished().into())
}

pub async fn entries(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
    Query(query): Query<EntriesQuery>,
) -> Answer<EntriesPage> {
    let device_id = principal_device(&state, &headers).await?;
    if !(1..=PAGE_ENTRIES_MAX).contains(&query.limit) {
        return Err(bad_request("limit is from 1 to 500").into());
    }
    let _cursor = (query.after, parse_log_hash(&query.log_hash)?);
    let mut tx = begin(&state).await?;
    if access::reader(&mut tx, space_id, device_id)
        .await
        .map_err(storage_error)?
        .is_none()
    {
        return Err(no_space().into());
    }
    Err(unfinished().into())
}

pub async fn head(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((space_id, _chain_device, _chain_segment)): Path<(Uuid, Uuid, u64)>,
) -> Answer<HeadResponse> {
    let device_id = principal_device(&state, &headers).await?;
    require_current(&state, space_id, device_id).await?;
    Err(unfinished().into())
}

pub async fn packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Answer<OwnPackagesResponse> {
    let device_id = principal_device(&state, &headers).await?;
    require_current(&state, space_id, device_id).await?;
    Err(unfinished().into())
}

pub async fn grant(
    State(state): State<AppState>,
    admitted: AdmittedSession,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<GrantRequest>,
) -> Answer<OutcomeResponse> {
    let device_id = admitted_device(&state, &admitted).await?;
    if request.packages.is_empty() {
        return Err(bad_request("a grant holds at least one package").into());
    }
    require_current(&state, space_id, device_id).await?;
    Err(unfinished().into())
}

pub async fn missing_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Answer<MissingPackagesResponse> {
    let device_id = principal_device(&state, &headers).await?;
    require_current(&state, space_id, device_id).await?;
    Err(unfinished().into())
}

pub async fn request_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<PackageRequest>,
) -> Answer<OutcomeResponse> {
    let device_id = principal_device(&state, &headers).await?;
    if !(1..=PACKAGE_GRANT_EPOCH_MAX).contains(&request.epochs.len()) {
        return Err(bad_request("a request names 1 to 64 epochs").into());
    }
    require_current(&state, space_id, device_id).await?;
    Err(unfinished().into())
}

/// The device of a session the request guard admitted, checked again after
/// the body.
async fn admitted_device(state: &AppState, admitted: &AdmittedSession) -> Result<Uuid, ApiError> {
    authorize_admitted(state, admitted).await?;
    bound_device(admitted.device_id)
}

async fn principal_device(state: &AppState, headers: &HeaderMap) -> Result<Uuid, ApiError> {
    bound_device(authorize_principal(state, headers).await?.device_id)
}

fn bound_device(device_id: Option<Uuid>) -> Result<Uuid, ApiError> {
    device_id.ok_or_else(|| unauthenticated("the session has no device"))
}

async fn begin(state: &AppState) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, ApiError> {
    state
        .pool
        .begin()
        .await
        .map_err(|error| storage_error(error.into()))
}

/// Refuses a device that is not in the current manifest of the space.
async fn require_current(
    state: &AppState,
    space_id: Uuid,
    device_id: Uuid,
) -> Result<(), ApiError> {
    let mut tx = begin(state).await?;
    match access::reader(&mut tx, space_id, device_id)
        .await
        .map_err(storage_error)?
    {
        Some(Reader::Current) => Ok(()),
        Some(Reader::Until(_)) | None => Err(no_space()),
    }
}

fn parse_log_hash(value: &str) -> Result<[u8; 32], ApiError> {
    let mut hash = [0; 32];
    hex::decode_to_slice(value, &mut hash)
        .map_err(|_| bad_request("log_hash is 64 hexadecimal digits"))?;
    Ok(hash)
}

/// One answer for a space that does not exist and for one that is not the
/// device's to see.
fn no_space() -> ApiError {
    not_found("no such space")
}

/// The whole cause goes to the server's log, none of it to the client.
fn storage_error(error: anyhow::Error) -> ApiError {
    tracing::error!(cause = format!("{error:#}"), "the v2 log storage failed");
    database_error(error)
}

/// An admitted request whose work is not written yet: never a success.
fn unfinished() -> ApiError {
    (
        StatusCode::NOT_IMPLEMENTED,
        MsgPack(ErrorResponse::new(
            "not_implemented",
            "this route of the v2 log is not ready",
        )),
    )
}
