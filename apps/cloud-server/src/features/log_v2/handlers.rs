//! HTTP handlers of the v2 log: who is asking, whether the request is within
//! its bounds, and whether the space exists for that device.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kamori_crypto::v2::{key_package::PackageFor, log::entry::LogEntry};
use uuid::Uuid;

use crate::{
    features::common::{
        AdmittedSession, ApiError, ErrorResponse, MsgPack, authorize_admitted, authorize_principal,
        bad_request, database_error, not_found, unauthenticated, unauthorized, with_retry_after,
    },
    platform::state::AppState,
};

use super::{
    access::{self, Reader, Writer},
    append::{self, Batch, Signed, Uploaded},
    dto::{
        AppendRequest, AppendResponse, EntriesPage, EntriesQuery, EntryAnswer, GrantRequest,
        HeadResponse, MissingPackagesResponse, OutcomeResponse, OwnPackagesResponse,
        PackageRequest, RecipientKind,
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
    let mut tx = begin(&state).await?;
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
    let packages = request.packages.into_iter().map(|package| {
        let to = match package.to_kind {
            RecipientKind::Device => PackageFor::Device(package.to),
            RecipientKind::Recovery => PackageFor::Recovery(package.to),
        };
        (to, package.package)
    });
    let batch = Batch {
        entries: entries.collect(),
        evidence: evidence.collect(),
        packages: packages.collect(),
    };
    (batch, ciphertexts)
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
    let _cursor = (query.after, parse_log_hash(&query.log_hash)?);
    let _reader = require_reader(&state, space_id, device_id).await?;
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
    if request.epochs.is_empty() {
        return Err(bad_request("a request names at least one epoch").into());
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
    let mut tx = begin(state).await?;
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

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::features::log_v2::test_support::TestDatabase;

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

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

            let log = Log::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let refusal = tracing::subscriber::with_default(subscriber, || storage_error(error));
            assert_eq!(refusal.0, status, "{sqlstate}");
            let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            let cause: Vec<&str> = log.lines().filter(|l| l.contains("the row")).collect();
            assert_eq!(cause.len(), 1, "{log}");
            assert!(cause[0].contains("the space"), "{log}");
            assert!(cause[0].contains(&refusal.1.0.request_id), "{log}");
            assert!(cause[0].contains(level), "{log}");
        }
        database.close().await;
    }
}
