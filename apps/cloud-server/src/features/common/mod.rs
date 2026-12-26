//! Shared API transport helpers used across features.

mod authz;
mod errors;
mod msgpack;
mod refused;
pub mod storage;

pub(crate) use authz::authorize_principal_with_device_policy;
pub use authz::{
    AdmittedSession, Principal, authorize_admitted, authorize_enrollment_principal,
    authorize_principal, authorize_session,
};
pub use errors::{
    ApiError, ErrorResponse, bad_request, conflict, internal_error, not_found, quota_exceeded,
    unauthenticated, unauthorized,
};
pub(crate) use errors::{
    SpaceRefusal, database_error, operation_id_conflict, payload_too_large, read_refusal_error,
    refusal_error, removal_too_large, request_timeout, rotation_too_large, server_busy,
    space_limit_reached, with_retry_after,
};
#[cfg(feature = "log-v2")]
pub use errors::{cursor_unknown, package_request_too_soon};
pub use msgpack::MsgPack;
pub(crate) use msgpack::encode_msgpack;
