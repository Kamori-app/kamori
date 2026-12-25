//! HTTP handlers of the v2 log: who is asking, whether the request is within
//! its bounds, and whether the space exists for that device.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kamori_crypto::v2::{
    key_package::PackageFor,
    log::entry::{ChainId, LogEntry},
};
use uuid::Uuid;

use crate::{
    features::common::{
        AdmittedSession, ApiError, MsgPack, authorize_admitted, authorize_principal, bad_request,
        cursor_unknown, database_error, not_found, package_request_too_soon, unauthenticated,
        unauthorized, with_retry_after,
    },
    platform::state::AppState,
};

use super::{
    access::{self, Reader, Writer},
    append::{self, Batch, Signed, Uploaded},
    dto::{
        AppendRequest, AppendResponse, ChainHead, EntriesPage, EntriesQuery, EntryAnswer,
        GrantRequest, HeadResponse, MissingPackagesResponse, OutcomeResponse, OwnPackagesResponse,
        PackageRequest, RecipientKind,
    },
    packages::{self, RequestRefusal},
    read::{self, ReadRefusal},
    store,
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
    // One at a time: a parsed entry may take many times its bytes. One that
    // does not parse is for the core to refuse, by its code.
    let mut first = None;
    for (index, entry) in request.entries.iter().enumerate() {
        let Ok(entry) = LogEntry::parse(&entry.body) else {
            continue;
        };
        if entry.chain.device_id != device_id {
            return Err(unauthorized("an entry of another device").into());
        }
        if index == 0 {
            first = Some(entry);
        }
    }
    let mut tx = store::begin_read(&state.pool)
        .await
        .map_err(storage_error)?;
    let writer = require_append(&mut tx, space_id, device_id, first.as_ref()).await?;
    let (batch, ciphertexts) = split(request);
    let answers = match writer {
        // Without the lock: a wait for it would tell that somebody writes.
        Writer::Removed => append::answers_to_removed(&mut *tx, space_id, &batch.entries)
            .await
            .map_err(storage_error)?,
        Writer::Core => {
            // The append takes a connection of its own: while this one is held,
            // as many requests as there are connections wait for each other.
            tx.rollback()
                .await
                .map_err(|error| storage_error(error.into()))?;
            let uploaded = tokio::task::spawn_blocking(|| Uploaded::of(ciphertexts))
                .await
                .map_err(|error| storage_error(error.into()))?;
            append::append(&state.pool, space_id, device_id, batch, uploaded)
                .await
                .map_err(storage_error)?
                .ok_or_else(no_space)?
        }
    };
    let answers = answers.into_iter().map(EntryAnswer::from).collect();
    Ok(MsgPack(AppendResponse { answers }))
}

/// The request as the space takes it, and the ciphertexts of its entries.
fn split(request: AppendRequest) -> (Batch, Vec<Vec<u8>>) {
    let mut ciphertexts = vec![];
    let entries = request.entries.into_iter().map(|entry| {
        ciphertexts.extend(entry.ciphertext);
        Signed {
            body: entry.body,
            signature: entry.signature,
        }
    });
    let evidence = request.evidence.into_iter().map(|proof| Signed {
        body: proof.body,
        signature: proof.signature,
    });
    let packages = request.packages.into_iter();
    let packages = packages.map(|p| (recipient(p.to_kind, p.to), p.package));
    let batch = Batch {
        entries: entries.collect(),
        evidence: evidence.collect(),
        packages: packages.collect(),
    };
    (batch, ciphertexts)
}

fn recipient(to_kind: RecipientKind, to: [u8; 32]) -> PackageFor {
    match to_kind {
        RecipientKind::Device => PackageFor::Device(to),
        RecipientKind::Recovery => PackageFor::Recovery(to),
    }
}

impl From<append::Answer> for EntryAnswer {
    fn from(answer: append::Answer) -> EntryAnswer {
        match answer {
            append::Answer::Accepted {
                entry_hash,
                space_seq,
            } => EntryAnswer::Accepted {
                entry_hash,
                space_seq,
            },
            append::Answer::Refused(code) => EntryAnswer::Refused(code.as_str().to_owned()),
        }
    }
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
    let log_hash = parse_log_hash(&query.log_hash)?;
    require_reader(&state, space_id, device_id).await?;
    read::page(
        &state.pool,
        space_id,
        device_id,
        query.after,
        log_hash,
        query.limit,
    )
    .await
    .map_err(storage_error)?
    .map(MsgPack)
    .map_err(|refusal| {
        let error = match refusal {
            ReadRefusal::NotFound => no_space(),
            ReadRefusal::CursorUnknown => cursor_unknown("the log has no such entry"),
        };
        error.into()
    })
}

pub async fn head(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((space_id, chain_device, chain_segment)): Path<(Uuid, Uuid, u64)>,
) -> Answer<HeadResponse> {
    let device_id = principal_device(&state, &headers).await?;
    require_current(&state, space_id, device_id).await?;
    let chain = ChainId {
        device_id: chain_device,
        chain_segment,
    };
    let head = read::head(&state.pool, space_id, device_id, chain)
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)?;
    let head = head.map(|head| ChainHead {
        position: head.position,
        entry_hash: head.entry_hash,
    });
    Ok(MsgPack(HeadResponse { head }))
}

pub async fn packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Answer<OwnPackagesResponse> {
    let device_id = principal_device(&state, &headers).await?;
    require_current(&state, space_id, device_id).await?;
    let packages = packages::own(&state.pool, space_id, device_id)
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)?;
    Ok(MsgPack(OwnPackagesResponse { packages }))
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
    let given = request.packages.into_iter();
    let given = given.map(|p| (p.epoch_manifest, recipient(p.to_kind, p.to), p.package));
    let outcome = packages::grant(&state.pool, space_id, device_id, given.collect())
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)?;
    let refused = outcome.err().map(|code| code.as_str().to_owned());
    Ok(MsgPack(OutcomeResponse { refused }))
}

pub async fn missing_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
) -> Answer<MissingPackagesResponse> {
    let device_id = principal_device(&state, &headers).await?;
    require_current(&state, space_id, device_id).await?;
    let missing = packages::missing(&state.pool, space_id, device_id)
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)?;
    Ok(MsgPack(MissingPackagesResponse { missing }))
}

pub async fn request_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(space_id): Path<Uuid>,
    MsgPack(request): MsgPack<PackageRequest>,
) -> Answer<OutcomeResponse> {
    let device_id = principal_device(&state, &headers).await?;
    if request.epochs.is_empty() {
        return Err(bad_request("a request names at least one epoch").into());
    }
    require_current(&state, space_id, device_id).await?;
    let epochs = request.epochs.into_iter().map(|epoch| epoch.into_array());
    let epochs: Vec<[u8; 32]> = epochs.collect();
    let outcome = packages::request(&state.pool, space_id, device_id, &epochs)
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)?;
    let refused = match outcome {
        Ok(()) => None,
        Err(RequestRefusal::Core(code)) => Some(code.as_str().to_owned()),
        Err(RequestRefusal::TooSoon) => {
            return Err(package_request_too_soon("asked for less than a minute ago").into());
        }
    };
    Ok(MsgPack(OutcomeResponse { refused }))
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

/// Who answers the request; refuses it if the space does not exist for the
/// device.
async fn require_append(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    device_id: Uuid,
    first: Option<&LogEntry>,
) -> Result<Writer, ApiError> {
    access::writer(tx, space_id, device_id, first)
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)
}

/// Refuses a device that never stood in a manifest of the space. The admission
/// is a transaction of its own, closed on return: work that needs a second
/// connection must not hold a first one.
async fn require_reader(
    state: &AppState,
    space_id: Uuid,
    device_id: Uuid,
) -> Result<Reader, ApiError> {
    let mut tx = store::begin_read(&state.pool)
        .await
        .map_err(storage_error)?;
    access::reader(&mut tx, space_id, device_id)
        .await
        .map_err(storage_error)?
        .ok_or_else(no_space)
}

/// Refuses a device that is not in the current manifest of the space.
async fn require_current(
    state: &AppState,
    space_id: Uuid,
    device_id: Uuid,
) -> Result<(), ApiError> {
    match require_reader(state, space_id, device_id).await? {
        Reader::Current => Ok(()),
        Reader::Until(_) => Err(no_space()),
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

/// The whole cause goes to the server's log under the request id of the
/// answer, none of it to the client.
fn storage_error(error: anyhow::Error) -> ApiError {
    let cause = format!("{error:#}");
    let refusal = database_error(error);
    let request_id = &refusal.1.0.request_id;
    if refusal.0 == StatusCode::SERVICE_UNAVAILABLE {
        tracing::warn!(%request_id, %cause, "the v2 log storage is busy");
    } else {
        tracing::error!(%request_id, %cause, "the v2 log storage failed");
    }
    refusal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::log_v2::test_support::{CapturedLog, TestDatabase};

    #[tokio::test]
    async fn a_storage_failure_is_logged_under_its_request_id() {
        let database = TestDatabase::create().await;
        for (sqlstate, status, level) in [
            ("55P03", StatusCode::SERVICE_UNAVAILABLE, "WARN"),
            ("23505", StatusCode::INTERNAL_SERVER_ERROR, "ERROR"),
        ] {
            let raise = format!(
                "DO $$ BEGIN RAISE EXCEPTION 'the row' USING ERRCODE = '{sqlstate}'; END $$"
            );
            let error = sqlx::query(sqlx::AssertSqlSafe(raise))
                .execute(&database.pool)
                .await
                .expect_err("a raised error");
            let error = anyhow::Error::from(error).context("the space");

            let log = CapturedLog::default();
            let refusal =
                tracing::subscriber::with_default(log.subscriber(), || storage_error(error));
            assert_eq!(refusal.0, status, "{sqlstate}");
            let cause = log.lines_with("the row");
            assert_eq!(cause.len(), 1, "{cause:?}");
            assert!(cause[0].contains("the space"), "{cause:?}");
            assert!(cause[0].contains(&refusal.1.0.request_id), "{cause:?}");
            assert!(cause[0].contains(level), "{cause:?}");
        }
        database.close().await;
    }
}
