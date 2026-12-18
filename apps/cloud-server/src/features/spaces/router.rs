//! Security-space routes.

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{delete, get, post},
};

use crate::platform::state::AppState;

use super::handlers;

/// Largest body of a key rotation or member removal; the request guard
/// refuses a larger declared `Content-Length` before reading it.
pub(crate) const ROTATION_BODY_LIMIT: usize =
    kamori_crypto::rotation_bounds::ROTATION_BODY_MAX_BYTES;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/spaces", post(handlers::create).get(handlers::list))
        .route(
            "/spaces/recovery-key-packages",
            get(handlers::list_recovery_key_packages),
        )
        .route("/spaces/trash", get(handlers::list_trash))
        .route("/spaces/{space_id}", delete(handlers::move_to_trash))
        .route(
            "/spaces/{space_id}/restore",
            post(handlers::restore_from_trash),
        )
        .route("/spaces/{space_id}/members", get(handlers::list_members))
        .route("/spaces/{space_id}/devices", get(handlers::list_devices))
        .route(
            "/spaces/{space_id}/rotate-key",
            post(handlers::rotate_key).layer(DefaultBodyLimit::max(ROTATION_BODY_LIMIT)),
        )
        .route(
            "/spaces/{space_id}/device-key-packages",
            post(handlers::put_device_key_package),
        )
        .route(
            "/spaces/{space_id}/recovery-key-package",
            post(handlers::put_recovery_key_package),
        )
        .route(
            "/spaces/{space_id}/members/{user_id}/revoke",
            post(handlers::revoke_member).layer(DefaultBodyLimit::max(ROTATION_BODY_LIMIT)),
        )
}
