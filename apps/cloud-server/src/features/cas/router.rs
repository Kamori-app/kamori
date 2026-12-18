//! Space-scoped encrypted blob routes.

use axum::{Router, extract::DefaultBodyLimit, routing::post};

use crate::platform::state::AppState;

use super::handlers;

/// Largest body of a blob upload request; the request guard refuses a larger
/// declared `Content-Length` before reading it.
pub(crate) const UPLOAD_BODY_LIMIT: usize = 26 * 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/spaces/{space_id}/blobs", post(handlers::cas_upload))
        .route(
            "/spaces/{space_id}/blobs/{blob_id}",
            axum::routing::get(handlers::cas_download),
        )
        .layer(DefaultBodyLimit::max(UPLOAD_BODY_LIMIT))
}
