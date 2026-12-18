//! Operation-log routes.

use axum::{Router, extract::DefaultBodyLimit, routing::post};

use crate::platform::{config::MAX_OPERATION_BYTES_CEILING, state::AppState};

use super::handlers;

/// Room for an append request's encoding around its ciphertext: the map,
/// four UUIDs as strings, the epoch, the kinds, the nonce and the signature
/// take under 1 KiB (`the_largest_append_fits_its_route_limit`).
const APPEND_ENVELOPE_OVERHEAD: u64 = 64 * 1024;

/// Largest body of an append request: the largest operation
/// `KAMORI_MAX_OPERATION_BYTES` may allow, plus its envelope. The request
/// guard refuses a larger declared `Content-Length` before reading it.
pub(crate) const APPEND_BODY_LIMIT: usize =
    (MAX_OPERATION_BYTES_CEILING + APPEND_ENVELOPE_OVERHEAD) as usize;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/operations", post(handlers::append).get(handlers::list))
        .layer(DefaultBodyLimit::max(APPEND_BODY_LIMIT))
}

#[cfg(test)]
mod tests {
    use kamori_crypto::operation_envelope::{
        EnvelopeCipherSuite, EnvelopeKind, OperationEnvelopeV1,
    };
    use serde::Serialize;
    use uuid::Uuid;

    use super::*;
    use crate::features::operations::dto::AppendOperationRequest;

    /// An append of the largest operation, encoded as clients and the server
    /// encode MessagePack, fits the route's limit with room to spare.
    #[test]
    fn the_largest_append_fits_its_route_limit() {
        let mut largest = 0;
        for (kind, suite) in [
            (
                EnvelopeKind::Control,
                EnvelopeCipherSuite::Xchacha20Poly1305,
            ),
            (EnvelopeKind::Operation, EnvelopeCipherSuite::Aes256Gcm),
        ] {
            let request = AppendOperationRequest {
                envelope: OperationEnvelopeV1 {
                    space_id: Uuid::max(),
                    stream_id: Uuid::max(),
                    client_op_id: Uuid::max(),
                    author_device_id: Uuid::max(),
                    key_epoch: i32::MAX as u32,
                    envelope_kind: kind,
                    cipher_suite: suite,
                    nonce: vec![0xff; suite.nonce_len()],
                    ciphertext: vec![0xff; MAX_OPERATION_BYTES_CEILING as usize],
                    signature: vec![0xff; 64],
                },
            };
            let mut body = Vec::new();
            request
                .serialize(
                    &mut rmp_serde::Serializer::new(&mut body)
                        .with_struct_map()
                        .with_human_readable(),
                )
                .unwrap();
            largest = largest.max(body.len() as u64);
        }
        let overhead = largest - MAX_OPERATION_BYTES_CEILING;
        assert!(overhead < 1024, "envelope encoding takes {overhead} bytes");
        assert!(largest <= APPEND_BODY_LIMIT as u64);
        // Far below the 26 MiB it used to be: an append cannot declare a
        // blob-sized body.
        const { assert!(APPEND_BODY_LIMIT <= 1024 * 1024 + 64 * 1024) };
    }
}
