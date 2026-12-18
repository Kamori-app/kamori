//! The process's budget for the bodies of the reads that can be large:
//! `GET /operations` (a page of up to 8 MiB, or one rotation snapshot of up
//! to 25 MiB), `GET /spaces` and `GET /spaces/trash` (metadata and the key
//! packages of every epoch), and the lists without a count limit:
//! `GET /spaces/recovery-key-packages` (up to 64 KiB per space),
//! `GET /spaces/{id}/members` (a key bundle of up to 64 KiB per member),
//! `GET /spaces/{id}/devices`, `GET /devices` (a name of up to 4 KiB per
//! device), `GET /auth/passkeys` and `GET /ownership-transfers/incoming` and
//! `/outgoing`. `GET /auth/sessions` lists at most 100 sessions with a user
//! agent of at most 512 bytes, so it stays outside. These lists take a place
//! of the account, not of the session: `KAMORI_MAX_READS_PER_SESSION` counts
//! only `GET /operations`, `/spaces` and `/spaces/trash`.
//!
//! A read takes a place of its session (`KAMORI_MAX_READS_PER_SESSION`)
//! before its query. Once the size of its rows is known, and before their
//! payloads are fetched, it takes exactly that many bytes of its account's
//! share and of the process's budget, in 64 KiB permits, or is refused with
//! 503 `server_busy`. Its body is encoded once and sent in 64 KiB frames from
//! a task through a channel of one frame; the task holds the permits and
//! gives them back when the last frame is taken, when the client goes away,
//! or at a deadline: no frame taken for the idle timeout, or the whole body
//! not taken within 90 s plus its size at 40 000 B/s, at most
//! `KAMORI_MAX_BODY_TIMEOUT_SECONDS` (`BodyTimeouts::response_deadline`). A
//! cut body ends with an error, never as a short page.
//!
//! An empty page or list takes nothing of the budget, and passes the
//! account's share even beside an over-share response. An account that
//! holds no other response bytes may take one response above its share, up
//! to the process's budget less the largest single page
//! (`lone_response_bytes`, about 70.9 MiB at the defaults); a larger one is
//! refused.

use std::io;

use axum::{
    body::{Body, Bytes},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, mpsc};

use crate::{
    features::common::{
        ApiError, Principal, encode_msgpack, internal_error, server_busy, with_retry_after,
    },
    platform::{
        inflight::{ShareHold, ShareRefusal},
        state::AppState,
    },
};

const PERMIT_BYTES: u64 = 64 * 1024;
const FRAME_BYTES: usize = 64 * 1024;

/// The encoding of an empty page or list is at most this, and is sent
/// without taking anything of the budget: an empty poll costs nothing.
const EMPTY_BODY_BYTES: u64 = 1024;

/// The largest body a hold of `estimate` bytes sends without topping up: an
/// estimate of zero, an empty page or list, covers `EMPTY_BODY_BYTES`.
pub(crate) fn body_bound(estimate: u64) -> u64 {
    if estimate == 0 {
        EMPTY_BODY_BYTES
    } else {
        estimate
    }
}

/// The most one response of an account that holds nothing else may take:
/// the process's budget less the largest single page (one rotation snapshot
/// row with its encoding), in whole permits, so that page always fits beside
/// it. Never below the account's share.
pub(crate) fn lone_response_bytes(
    budget_bytes: u64,
    largest_page_bytes: u64,
    account_bytes: u64,
) -> u64 {
    budget_bytes
        .div_ceil(PERMIT_BYTES)
        .saturating_sub(permits_for(largest_page_bytes))
        .saturating_mul(PERMIT_BYTES)
        .max(account_bytes)
}

fn permits_for(bytes: u64) -> u64 {
    bytes.div_ceil(PERMIT_BYTES)
}

fn share_refusal(refusal: ShareRefusal) -> ApiError {
    server_busy(match refusal {
        ShareRefusal::Session | ShareRefusal::Account => {
            "this session has too many reads in flight"
        }
        ShareRefusal::AccountBytes => "this account's share of the response budget is in use",
    })
}

/// A read's place in its session or its account, taken before its query.
pub struct ReadSlot {
    share: ShareHold,
}

/// Takes a place for a read of `principal`'s session.
pub(crate) fn take_read_slot(
    state: &AppState,
    principal: &Principal,
) -> Result<ReadSlot, ApiError> {
    state
        .read_shares
        .take(principal.session_id, principal.user_id, 0)
        .map(|share| ReadSlot { share })
        .map_err(share_refusal)
}

/// Takes a place for one of the small lists of `principal`'s account. The
/// session's count of reads does not limit it, since a client asks for
/// several such lists at once (the web settings page asks for six); the
/// account's bytes and the process's budget do.
pub(crate) fn take_list_slot(
    state: &AppState,
    principal: &Principal,
) -> Result<ReadSlot, ApiError> {
    state
        .read_shares
        .take_for_account(principal.user_id, 0)
        .map(|share| ReadSlot { share })
        .map_err(share_refusal)
}

impl ReadSlot {
    /// Takes `bytes` of the account's share and of the process's budget for
    /// the read's response, without waiting. Zero bytes, an empty page or
    /// list, take nothing. An account that holds no other response may take
    /// one above its share, up to the whole process budget.
    pub(crate) fn reserve(self, state: &AppState, bytes: u64) -> Result<ResponseHold, ApiError> {
        let mut share = self.share;
        share
            .add_bytes_alone_may_exceed(bytes)
            .map_err(share_refusal)?;
        let permits = acquire(state, permits_for(bytes))?;
        Ok(ResponseHold {
            share,
            permits,
            bytes,
        })
    }
}

fn acquire(state: &AppState, permits: u64) -> Result<OwnedSemaphorePermit, ApiError> {
    u32::try_from(permits)
        .ok()
        .and_then(|permits| {
            state
                .response_byte_semaphore
                .clone()
                .try_acquire_many_owned(permits)
                .ok()
        })
        .ok_or_else(|| server_busy("response memory budget is exhausted"))
}

/// A response's bytes in its account's share and in the process's budget.
pub struct ResponseHold {
    share: ShareHold,
    permits: OwnedSemaphorePermit,
    bytes: u64,
}

impl ResponseHold {
    /// Grows the hold to `bytes` when the encoded body came out larger than
    /// its estimate; the estimates are upper bounds, so this is a guard.
    fn cover(&mut self, state: &AppState, bytes: u64) -> Result<(), ApiError> {
        if bytes <= body_bound(self.bytes) {
            return Ok(());
        }
        tracing::warn!(
            estimate = self.bytes,
            encoded = bytes,
            "a response is larger than its estimate"
        );
        self.share
            .add_bytes_alone_may_exceed(bytes - self.bytes)
            .map_err(share_refusal)?;
        let missing = permits_for(bytes) - permits_for(self.bytes);
        if missing > 0 {
            self.permits.merge(acquire(state, missing)?);
        }
        self.bytes = bytes;
        Ok(())
    }
}

/// The size of a list as its size query reports it, in the same snapshot as
/// its rows: how many rows, and the bytes of their variable fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ListSize {
    pub(crate) rows: u64,
    pub(crate) payload_bytes: u64,
}

/// What a list's encoding adds once, beside its rows: its map and array
/// headers.
pub(crate) const LIST_ENCODING_BOUND: u64 = 64;

impl ListSize {
    /// Reads the `rows` and `payload_bytes` columns of a size query.
    pub(crate) fn from_row(row: &sqlx::postgres::PgRow) -> anyhow::Result<Self> {
        use sqlx::Row;
        Ok(Self {
            rows: u64::try_from(row.try_get::<i64, _>("rows")?)?,
            payload_bytes: u64::try_from(row.try_get::<i64, _>("payload_bytes")?)?,
        })
    }

    /// An upper bound of the list's encoding, when each row's fixed fields
    /// and headers take at most `row_bound`; an empty list takes nothing.
    pub(crate) fn estimate(self, row_bound: u64) -> u64 {
        if self.rows == 0 {
            return 0;
        }
        self.payload_bytes
            .saturating_add(self.rows.saturating_mul(row_bound))
            .saturating_add(LIST_ENCODING_BOUND)
    }
}

/// Answers a budgeted read: its body in frames under its hold, or its
/// refusal, with `Retry-After` when it is `server_busy`.
pub(crate) fn respond<T: Serialize>(
    state: &AppState,
    read: Result<(ResponseHold, T), ApiError>,
) -> Response {
    match read {
        Ok((hold, value)) => framed_msgpack(state, hold, value),
        Err(error) => with_retry_after(error),
    }
}

/// Encodes `value` once and sends it in frames under `hold`; see the module.
pub(crate) fn framed_msgpack<T: Serialize>(
    state: &AppState,
    mut hold: ResponseHold,
    value: T,
) -> Response {
    let body = match encode_msgpack(&value) {
        Ok(body) => body,
        Err(error) => return internal_error(error).into_response(),
    };
    drop(value);
    if let Err(refusal) = hold.cover(state, body.len() as u64) {
        return with_retry_after(refusal);
    }
    let length = body.len();
    let timeouts = state.config.body_timeouts;
    let idle = timeouts.idle;
    let deadline = tokio::time::Instant::now() + timeouts.response_deadline(length as u64);
    let (frames, received) = mpsc::channel::<Bytes>(1);
    tokio::spawn(async move {
        let _hold = hold;
        for chunk in body.chunks(FRAME_BYTES) {
            // A copy: a slice would keep the whole body alive in the last
            // frames after the permits are given back.
            let frame = Bytes::copy_from_slice(chunk);
            let until = deadline.min(tokio::time::Instant::now() + idle);
            match tokio::time::timeout_at(until, frames.send(frame)).await {
                Ok(Ok(())) => {}
                // The client went away.
                Ok(Err(_)) => return,
                Err(_) => {
                    tracing::warn!(bytes = length, "a response was cut at its deadline");
                    return;
                }
            }
        }
    });
    let stream = futures_util::stream::unfold(
        (received, 0_usize, false),
        move |(mut received, sent, ended)| async move {
            if ended {
                return None;
            }
            match received.recv().await {
                Some(frame) => {
                    let sent = sent + frame.len();
                    Some((Ok(frame), (received, sent, false)))
                }
                None if sent < length => Some((
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the response was cut at its deadline",
                    )),
                    (received, sent, true),
                )),
                None => None,
            }
        },
    );
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/msgpack"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(length)),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// Encodes `value` as the server does and checks that a list of `size`
    /// with `row_bound` covers it.
    fn assert_covered<T: Serialize>(what: &str, value: &T, size: ListSize, row_bound: u64) {
        let encoded = encode_msgpack(value).unwrap().len() as u64;
        let bound = body_bound(size.estimate(row_bound));
        assert!(encoded <= bound, "{what} {size:?}: {encoded} > {bound}");
    }

    /// Every list under the budget estimates at least its encoding, with its
    /// fixed fields at their widest: `u32::MAX`, `i64::MIN`, the longest enum
    /// variant, `Some`. An empty list fits `EMPTY_BODY_BYTES`.
    /// At the defaults the lone cap is 1 536 − 401 permits, 70.9 MiB; the
    /// largest page always fits beside it, and it is never below the share.
    #[test]
    fn the_lone_cap_leaves_room_for_the_largest_page() {
        let largest = crate::features::operations::services::largest_page_estimate(8 << 20);
        assert_eq!(permits_for(largest), 401);
        let cap = lone_response_bytes(96 << 20, largest, 40 << 20);
        assert_eq!(cap, 1_135 * PERMIT_BYTES);
        // The clients hold no more of one answer than this.
        assert_eq!(cap, kamori_crypto::read_bounds::READ_BODY_MAX_BYTES);
        assert!(permits_for(cap) + permits_for(largest) <= (96_u64 << 20) / PERMIT_BYTES);
        assert_eq!(
            lone_response_bytes(27 << 20, largest, 160 << 10),
            31 * PERMIT_BYTES
        );
        assert_eq!(lone_response_bytes(16 << 20, largest, 160 << 10), 160 << 10);
    }

    #[test]
    fn small_list_estimates_bound_their_encoding() {
        use crate::features::{
            auth::dto::{PasskeyListResponse, PasskeyMetadata},
            devices::dto::{DevicePlatform, DeviceSummary, ListDevicesResponse},
            ownership::dto::{
                ListIncomingOwnershipTransfersResponse, OwnershipResourceKind,
                OwnershipTransferOffer,
            },
            spaces::dto::{
                ListRecoveryKeyPackagesResponse, ListSpaceDevicesResponse,
                ListSpaceMembersResponse, RecoverySpaceKeyPackage, SpaceDeviceSummary,
                SpaceMemberSummary, SpaceRole,
            },
        };
        use crate::features::{
            auth::services::PASSKEY_ENCODING_BOUND,
            devices::services::DEVICE_ENCODING_BOUND,
            ownership::services::OFFER_ENCODING_BOUND,
            spaces::services::{
                MEMBER_ENCODING_BOUND, RECOVERY_PACKAGE_ENCODING_BOUND, SPACE_DEVICE_ENCODING_BOUND,
            },
        };
        for rows in [0_usize, 1, 2, 100] {
            for payload in [0_usize, 1, 32, 300, 70_000] {
                let size = |per_row: usize| ListSize {
                    rows: rows as u64,
                    payload_bytes: (rows * per_row) as u64,
                };
                let packages = ListRecoveryKeyPackagesResponse {
                    packages: (0..rows)
                        .map(|_| RecoverySpaceKeyPackage {
                            space_id: Uuid::new_v4(),
                            key_epoch: u32::MAX,
                            encrypted_key_package: vec![1; payload],
                        })
                        .collect(),
                };
                assert_covered(
                    "recovery",
                    &packages,
                    size(payload),
                    RECOVERY_PACKAGE_ENCODING_BOUND,
                );
                let username = "u".repeat(payload.min(64));
                let members = ListSpaceMembersResponse {
                    members: (0..rows)
                        .map(|_| SpaceMemberSummary {
                            user_id: Uuid::new_v4(),
                            username: username.clone(),
                            role: SpaceRole::Editor,
                            key_epoch: u32::MAX,
                            public_key_bundle: vec![1; payload],
                            suspended: true,
                        })
                        .collect(),
                };
                assert_covered(
                    "members",
                    &members,
                    size(username.len() + payload),
                    MEMBER_ENCODING_BOUND,
                );
                let space_devices = ListSpaceDevicesResponse {
                    devices: (0..rows)
                        .map(|_| SpaceDeviceSummary {
                            device_id: Uuid::new_v4(),
                            user_id: Uuid::new_v4(),
                            active: true,
                            signing_public_key: vec![1; payload],
                            hpke_public_key: vec![2; payload],
                        })
                        .collect(),
                };
                assert_covered(
                    "space devices",
                    &space_devices,
                    size(2 * payload),
                    SPACE_DEVICE_ENCODING_BOUND,
                );
                let devices = ListDevicesResponse {
                    devices: (0..rows)
                        .map(|_| DeviceSummary {
                            device_id: Uuid::new_v4(),
                            signing_public_key: vec![1; payload],
                            hpke_public_key: vec![2; payload],
                            encrypted_name: vec![3; payload],
                            platform: DevicePlatform::Desktop,
                            created_at_unix_ms: i64::MIN,
                            last_seen_at_unix_ms: Some(i64::MIN),
                        })
                        .collect(),
                };
                assert_covered(
                    "devices",
                    &devices,
                    size(3 * payload),
                    DEVICE_ENCODING_BOUND,
                );
                let passkeys = PasskeyListResponse {
                    passkeys: (0..rows)
                        .map(|_| PasskeyMetadata {
                            id: Uuid::new_v4(),
                            credential_id: vec![1; payload],
                            encrypted_name: vec![2; payload],
                        })
                        .collect(),
                };
                assert_covered(
                    "passkeys",
                    &passkeys,
                    size(2 * payload),
                    PASSKEY_ENCODING_BOUND,
                );
                let offers = ListIncomingOwnershipTransfersResponse {
                    offers: (0..rows)
                        .map(|_| OwnershipTransferOffer {
                            transfer_id: Uuid::new_v4(),
                            resource_kind: OwnershipResourceKind::SecuritySpace,
                            resource_id: Uuid::new_v4(),
                            current_owner_id: Uuid::new_v4(),
                            current_owner_username: username.clone(),
                            target_user_id: Uuid::new_v4(),
                            expires_at_unix_ms: i64::MIN,
                            created_at_unix_ms: i64::MIN,
                        })
                        .collect(),
                };
                assert_covered(
                    "offers",
                    &offers,
                    size(username.len()),
                    OFFER_ENCODING_BOUND,
                );
            }
        }
    }
}
