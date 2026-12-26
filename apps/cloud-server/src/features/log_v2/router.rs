//! Routes of the v2 log stand.

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};

use crate::platform::state::AppState;

use super::handlers;

/// Largest body of the two writes: the 8 MiB one request may hold, and its
/// encoding. The request guard refuses a larger declared `Content-Length`
/// before reading it.
pub(crate) const LOG_V2_BODY_LIMIT: usize = 8 * 1024 * 1024 + 64 * 1024;

pub(crate) fn router() -> Router<AppState> {
    let writes = Router::new()
        .route("/v2/spaces/{space_id}/entries", post(handlers::append))
        .route("/v2/spaces/{space_id}/packages", post(handlers::grant))
        .layer(DefaultBodyLimit::max(LOG_V2_BODY_LIMIT));
    Router::new()
        .route("/v2/spaces/{space_id}/entries", get(handlers::entries))
        .route(
            "/v2/spaces/{space_id}/heads/{device_id}/{chain_segment}",
            get(handlers::head),
        )
        .route("/v2/spaces/{space_id}/packages", get(handlers::packages))
        .route(
            "/v2/spaces/{space_id}/packages/missing",
            get(handlers::missing_packages),
        )
        .route(
            "/v2/spaces/{space_id}/packages/request",
            post(handlers::request_packages),
        )
        .merge(writes)
}

#[cfg(test)]
mod tests {
    use kamori_crypto::{
        rotation_bounds::ROTATION_PACKAGE_MAX_COUNT,
        v2::{
            key_package::KEY_PACKAGE_BYTES,
            sig::{BODY_MAX_LEN, SIGNATURE_HYBRID_LEN},
        },
    };

    use super::*;
    use crate::features::{
        common::encode_msgpack,
        log_v2::dto::{AppendRequest, EpochPackage, NewEntry, RecipientKind},
    };

    fn assert_fits(request: &AppendRequest) {
        let length = encode_msgpack(request).expect("encode").len();
        assert!(length <= LOG_V2_BODY_LIMIT, "{length} bytes");
    }

    #[test]
    fn the_largest_rotation_fits_the_route() {
        assert_eq!(
            (ROTATION_PACKAGE_MAX_COUNT, KEY_PACKAGE_BYTES),
            (2_048, 1_171)
        );
        assert_fits(&AppendRequest {
            entries: vec![NewEntry {
                body: vec![0xFF; BODY_MAX_LEN],
                signature: vec![0xFF; SIGNATURE_HYBRID_LEN],
                ciphertext: None,
            }],
            evidence: vec![],
            packages: vec![
                EpochPackage {
                    to_kind: RecipientKind::Recovery,
                    to: [0xFF; 32],
                    package: vec![0xFF; KEY_PACKAGE_BYTES],
                };
                ROTATION_PACKAGE_MAX_COUNT
            ],
        });
    }

    /// 256 entries, 4 MiB with their ciphertexts.
    #[test]
    fn an_engine_batch_fits_the_route() {
        let (body, signature) = (1_024, SIGNATURE_HYBRID_LEN);
        let entry = NewEntry {
            body: vec![0xFF; body],
            signature: vec![0xFF; signature],
            ciphertext: Some(vec![0xFF; 4 * 1024 * 1024 / 256 - body - signature]),
        };
        assert_fits(&AppendRequest {
            entries: vec![entry; 256],
            evidence: vec![],
            packages: vec![],
        });
    }
}
