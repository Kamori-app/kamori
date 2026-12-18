//! Refresh transport negotiation and token material helpers.

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use crate::features::common::{ApiError, bad_request, unauthenticated};

pub(crate) struct ClientMetadata {
    pub(crate) user_agent: Option<String>,
    pub(crate) ip_address: Option<String>,
}

pub(crate) const REFRESH_TRANSPORT_HEADER: &str = "x-kamori-refresh-transport";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshTransport {
    Body,
    Cookie,
}

pub(crate) fn refresh_transport_from_headers(
    headers: &HeaderMap,
) -> Result<RefreshTransport, ApiError> {
    let Some(value) = headers.get(REFRESH_TRANSPORT_HEADER) else {
        return Ok(RefreshTransport::Body);
    };
    let value = value
        .to_str()
        .map_err(|_| bad_request("invalid refresh transport header"))?;
    match value.trim().to_ascii_lowercase().as_str() {
        "body" => Ok(RefreshTransport::Body),
        "cookie" => Ok(RefreshTransport::Cookie),
        _ => Err(bad_request(
            "invalid refresh transport header (expected `body` or `cookie`)",
        )),
    }
}

fn decode_refresh_token_material(refresh_token: &str) -> Result<Vec<u8>, ApiError> {
    let raw = URL_SAFE_NO_PAD
        .decode(refresh_token.as_bytes())
        .map_err(|_| unauthenticated("invalid refresh token"))?;
    if raw.len() < 32 {
        return Err(unauthenticated("invalid refresh token"));
    }
    Ok(raw)
}

pub(crate) fn hash_refresh_token(refresh_token: &str) -> Result<Vec<u8>, ApiError> {
    let raw = decode_refresh_token_material(refresh_token)?;
    Ok(Sha256::digest(raw).to_vec())
}

/// The longest user agent a session keeps; `GET /auth/sessions` lists at
/// most 100 sessions, so its answer stays under about 100 KiB.
const MAX_USER_AGENT_BYTES: usize = 512;

pub(crate) fn client_metadata_from_headers(headers: &HeaderMap) -> ClientMetadata {
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            // `to_str` admits visible ASCII only, so every byte is a char
            // boundary; the loop keeps this true for any `&str`.
            let mut end = value.len().min(MAX_USER_AGENT_BYTES);
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            value[..end].to_owned()
        });

    let ip_address = headers
        .get(crate::platform::rate_limit::VERIFIED_CLIENT_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    ClientMetadata {
        user_agent,
        ip_address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stored user agent is at most 512 bytes, so `GET /auth/sessions`
    /// (at most 100 sessions) stays small whatever the clients send.
    #[test]
    fn a_stored_user_agent_is_at_most_512_bytes() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::USER_AGENT,
            "a".repeat(300_000).parse().unwrap(),
        );
        let metadata = client_metadata_from_headers(&headers);
        assert_eq!(metadata.user_agent.as_deref().map(str::len), Some(512));
        headers.insert(
            axum::http::header::USER_AGENT,
            "Kamori/1.0".parse().unwrap(),
        );
        let metadata = client_metadata_from_headers(&headers);
        assert_eq!(metadata.user_agent.as_deref(), Some("Kamori/1.0"));
    }
}
