//! MessagePack request/response extractors and responders.

use axum::{
    body::Bytes,
    extract::{FromRequest, Request, rejection::BytesRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};
use tower_http::timeout::TimeoutError;

use super::{ApiError, ErrorResponse, payload_too_large, request_timeout};

/// MessagePack request/response wrapper used by binary-heavy endpoints.
#[derive(Debug)]
pub struct MsgPack<T>(pub T);

impl<S, T> FromRequest<S> for MsgPack<T>
where
    S: Send + Sync,
    Bytes: FromRequest<S, Rejection = BytesRejection>,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if content_type != Some("application/msgpack") {
            return Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                MsgPack(ErrorResponse::new(
                    "unsupported_media_type",
                    "Content-Type must be application/msgpack",
                )),
            ));
        }
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(body_rejection)?;

        let mut deserializer = rmp_serde::Deserializer::new(bytes.as_ref()).with_human_readable();
        let value = T::deserialize(&mut deserializer).map_err(|_error| {
            (
                StatusCode::BAD_REQUEST,
                MsgPack(ErrorResponse::new(
                    "invalid_request",
                    "failed to decode msgpack body",
                )),
            )
        })?;
        if !deserializer.get_ref().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                MsgPack(ErrorResponse::new(
                    "invalid_request",
                    "msgpack request body contains trailing data",
                )),
            ));
        }
        Ok(Self(value))
    }
}

/// Maps a failed body read: a read deadline (`TimeoutError` of the request
/// guard's body wrappers, somewhere in the error's sources) is 408, a body
/// over the route's limit 413, anything else 400.
fn body_rejection(rejection: BytesRejection) -> ApiError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&rejection);
    while let Some(error) = source {
        if error.is::<TimeoutError>() {
            return request_timeout();
        }
        source = error.source();
    }
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return payload_too_large("request body exceeds this endpoint's limit");
    }
    (
        StatusCode::BAD_REQUEST,
        MsgPack(ErrorResponse::new(
            "invalid_request",
            "invalid msgpack request body",
        )),
    )
}

/// Encodes a response body as every response is encoded: a map per struct,
/// UUIDs as strings, bytes as MessagePack binaries.
pub(crate) fn encode_msgpack<T: Serialize>(value: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut body = Vec::new();
    value.serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )?;
    Ok(body)
}

impl<T> IntoResponse for MsgPack<T>
where
    T: Serialize,
{
    fn into_response(self) -> Response {
        match encode_msgpack(&self.0) {
            Ok(body) => (
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/msgpack"),
                )],
                body,
            )
                .into_response(),
            Err(error) => {
                let response =
                    ErrorResponse::new("internal_error", "failed to encode server response");
                tracing::error!(request_id = %response.request_id, %error, "msgpack response encoding failed");
                let fallback = rmp_serde::to_vec_named(&response).unwrap_or_default();
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/msgpack"),
                    )],
                    fallback,
                )
                    .into_response()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, extract::FromRequest, http::Request};
    use serde::{Deserialize, Serialize};
    use uuid::Uuid;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct BrowserContract {
        id: Uuid,
        #[serde(with = "serde_bytes")]
        public_key: Vec<u8>,
    }

    #[derive(Deserialize)]
    struct BrowserWireContract {
        id: String,
        #[serde(with = "serde_bytes")]
        public_key: Vec<u8>,
    }

    #[test]
    fn human_readable_msgpack_uses_uuid_strings_and_binary_bytes() {
        let expected = BrowserContract {
            id: Uuid::parse_str("f26f4239-754e-4653-81b8-5b6112514a16").expect("uuid"),
            public_key: vec![1, 2, 3, 4],
        };
        let mut encoded = Vec::new();
        expected
            .serialize(
                &mut rmp_serde::Serializer::new(&mut encoded)
                    .with_struct_map()
                    .with_human_readable(),
            )
            .expect("encode browser contract");

        let wire: BrowserWireContract =
            rmp_serde::from_slice(&encoded).expect("decode browser wire contract");
        assert_eq!(wire.id, "f26f4239-754e-4653-81b8-5b6112514a16");
        assert_eq!(wire.public_key, [1, 2, 3, 4]);

        let mut deserializer =
            rmp_serde::Deserializer::new(encoded.as_slice()).with_human_readable();
        let decoded = BrowserContract::deserialize(&mut deserializer).expect("decode contract");
        assert_eq!(decoded, expected);
    }

    #[tokio::test]
    async fn extractor_requires_msgpack_and_rejects_trailing_values() {
        let body = rmp_serde::to_vec_named(&BrowserContract {
            id: Uuid::new_v4(),
            public_key: vec![1, 2, 3],
        })
        .expect("encode request");
        let missing_content_type = Request::new(Body::from(body.clone()));
        let rejection = MsgPack::<BrowserContract>::from_request(missing_content_type, &())
            .await
            .expect_err("content type is mandatory");
        assert_eq!(rejection.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let mut trailing = body;
        trailing.push(0xc0);
        let trailing_request = Request::builder()
            .header(header::CONTENT_TYPE, "application/msgpack")
            .body(Body::from(trailing))
            .expect("request");
        let rejection = MsgPack::<BrowserContract>::from_request(trailing_request, &())
            .await
            .expect_err("trailing value is rejected");
        assert_eq!(rejection.0, StatusCode::BAD_REQUEST);
    }

    fn msgpack_request(body: Body) -> Request<Body> {
        Request::builder()
            .header(header::CONTENT_TYPE, "application/msgpack")
            .body(body)
            .expect("request")
    }

    #[tokio::test]
    async fn a_body_that_times_out_is_408_not_400() {
        use futures_util::StreamExt;
        let stalled = futures_util::stream::once(async {
            Ok::<_, std::convert::Infallible>(Bytes::from_static(&[0x92]))
        })
        .chain(futures_util::stream::pending());
        let body = tower_http::timeout::TimeoutBody::new(
            std::time::Duration::from_millis(50),
            Body::from_stream(stalled),
        );
        let rejection =
            MsgPack::<BrowserContract>::from_request(msgpack_request(Body::new(body)), &())
                .await
                .expect_err("a stalled body is refused");
        assert_eq!(rejection.0, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(rejection.1.0.code, "request_timeout");
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_413_not_400() {
        // Above axum's default 2 MiB body limit.
        let body = Body::from(vec![0_u8; 3 * 1024 * 1024]);
        let rejection = MsgPack::<BrowserContract>::from_request(msgpack_request(body), &())
            .await
            .expect_err("an oversized body is refused");
        assert_eq!(rejection.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(rejection.1.0.code, "payload_too_large");
    }
}
