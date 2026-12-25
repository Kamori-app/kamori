//! MessagePack request/response extractors and responders.

use axum::{
    body::Bytes,
    extract::{FromRequest, Request, rejection::BytesRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tower_http::timeout::TimeoutError;

use super::{ApiError, ErrorResponse, payload_too_large, refused::Textless, request_timeout};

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

        // Read in place: a reader would copy each string and binary once more.
        let mut deserializer =
            rmp_serde::Deserializer::from_read_ref(bytes.as_ref()).with_human_readable();
        let value = T::deserialize(Textless(&mut deserializer)).map_err(|_refused| {
            (
                StatusCode::BAD_REQUEST,
                MsgPack(ErrorResponse::new(
                    "invalid_request",
                    "failed to decode msgpack body",
                )),
            )
        })?;
        // At the end of the body there is not even a marker to read.
        if !matches!(
            bool::deserialize(&mut deserializer),
            Err(rmp_serde::decode::Error::InvalidMarkerRead(_))
        ) {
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

    /// Bytes a refusal may take beside the body: far less than any body here.
    const REFUSAL_MAX_BYTES: usize = 64 * 1024;
    const LONG: usize = 1024 * 1024;

    const STRING: u8 = 0xdb;
    const BINARY: u8 = 0xc6;

    /// `length` equal bytes after the marker of a string or a binary.
    fn repeated(marker: u8, length: usize, byte: u8) -> Vec<u8> {
        let mut encoded = vec![marker];
        encoded.extend(u32::try_from(length).unwrap().to_be_bytes());
        encoded.resize(encoded.len() + length, byte);
        encoded
    }

    /// A string of `length` characters that `{:?}` writes with six each.
    fn string(length: usize) -> Vec<u8> {
        repeated(STRING, length, 0x7f)
    }

    #[tokio::test]
    async fn a_refused_rotation_costs_no_more_than_its_body() {
        use crate::{
            app::router::build_router,
            features::spaces::router::ROTATION_BODY_LIMIT,
            platform::test_support::{allocation::peak_of, test_state},
        };
        use tower::ServiceExt;

        let state = test_state();
        let token = state
            .issue_access_token(Uuid::new_v4(), "alice", Uuid::new_v4())
            .expect("access token");
        let app = build_router(state).expect("router");
        let name = |name: &str| encode_msgpack(&name).unwrap();
        let in_kind = |marker| {
            let start = [
                &[0x81][..],
                &name("snapshots"),
                &[0x91, 0x81],
                &name("envelope_kind"),
            ]
            .concat();
            let kind = repeated(marker, ROTATION_BODY_LIMIT - start.len() - 5, 0xff);
            [start, kind].concat()
        };
        // The largest bodies the server takes, from any session, to any space.
        let mut costly = Vec::new();
        for (what, body) in [
            ("a string for the whole", string(ROTATION_BODY_LIMIT - 5)),
            ("a kind that is not UTF-8", in_kind(STRING)),
            ("a kind in bytes", in_kind(BINARY)),
        ] {
            assert_eq!(body.len(), ROTATION_BODY_LIMIT);
            let request = Request::builder()
                .method("POST")
                .uri(format!("/spaces/{}/rotate-key", Uuid::new_v4()))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/msgpack")
                .header(header::CONTENT_LENGTH, body.len())
                .body(Body::from(body))
                .expect("request");
            let (response, peak) = peak_of(app.clone().oneshot(request)).await;
            let response = response.expect("response");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("body");
            let error: ErrorResponse = rmp_serde::from_slice(&body).expect("an error body");
            assert_eq!(error.message, "failed to decode msgpack body", "{what}");
            if peak > REFUSAL_MAX_BYTES {
                costly.push((what, peak));
            }
        }
        assert!(costly.is_empty(), "bytes beside the body: {costly:?}");
    }

    #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
    #[serde(rename_all = "snake_case")]
    enum Choice {
        #[default]
        Plain,
        Pair(u8, u8),
        One(String),
        Fields {
            number: i64,
        },
    }

    #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
    struct Newtype(u64);

    #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        id: Uuid,
        newtype: Newtype,
        choice: Choice,
    }

    /// An extension type, which reaches only a struct of this name.
    #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
    #[serde(rename = "_ExtStruct")]
    struct Extension((i8, serde_bytes::ByteBuf));

    /// Every shape a request may have, and an extension.
    #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
    struct Shapes {
        text: String,
        letter: char,
        flag: bool,
        real: f64,
        small: i8,
        unit: (),
        tuple: (u16, String),
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
        #[serde(default, with = "serde_bytes")]
        maybe_bytes: Option<Vec<u8>>,
        #[serde(default)]
        maybe: Option<Inner>,
        choices: Vec<Choice>,
        nested: Vec<Vec<Inner>>,
        by_name: std::collections::BTreeMap<String, u32>,
        json: serde_json::Value,
        #[serde(default, deserialize_with = "quoting")]
        quoted: u32,
        extension: Extension,
    }

    /// Refuses in its own words, with the text it refuses.
    fn quoting<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        struct Quoting;
        impl serde::de::Visitor<'_> for Quoting {
            type Value = u32;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a number")
            }
            fn visit_u64<E>(self, value: u64) -> Result<u32, E> {
                Ok(value as u32)
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<u32, E> {
                Err(E::custom(format_args!("{value:?} is no number")))
            }
        }
        deserializer.deserialize_any(Quoting)
    }

    fn inner(choice: Choice) -> Inner {
        Inner {
            id: Uuid::from_u128(7),
            newtype: Newtype(1 << 40),
            choice,
        }
    }

    fn shapes() -> Shapes {
        Shapes {
            text: "text".repeat(20),
            letter: 'я',
            flag: true,
            real: 0.5,
            small: -100,
            unit: (),
            tuple: (300, "two".to_owned()),
            bytes: vec![1, 200, 3],
            maybe_bytes: Some(vec![]),
            maybe: Some(inner(Choice::Fields { number: -70_000 })),
            choices: vec![
                Choice::Plain,
                Choice::Pair(1, 2),
                Choice::One("one".to_owned()),
            ],
            nested: vec![vec![inner(Choice::Plain)], vec![]],
            by_name: [("a".to_owned(), 1), ("b".to_owned(), 70_000)].into(),
            json: serde_json::json!({"list": [1, null, "x", {"deep": [true]}]}),
            quoted: 5,
            extension: Extension((-3, vec![1, 2, 3, 4, 5].into())),
        }
    }

    async fn extract<T: DeserializeOwned>(body: Vec<u8>) -> Result<T, ApiError> {
        let request = msgpack_request(Body::from(body));
        Ok(MsgPack::<T>::from_request(request, &()).await?.0)
    }

    /// `{name: value}` for each pair, the values as they are given.
    fn map(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut body = vec![0x80 | u8::try_from(fields.len()).unwrap()];
        for (name, value) in fields {
            body.extend([*name, *value].concat());
        }
        body
    }

    #[tokio::test]
    async fn no_refused_string_is_copied_into_its_error() {
        use crate::platform::test_support::allocation::peak_of;
        let long = string(LONG);
        let name = |name: &str| encode_msgpack(&name).unwrap();
        let field = |field: &str, value: &[u8]| map(&[(&name(field), value)]);
        let mut invalid_utf8 = long.clone();
        *invalid_utf8.last_mut().unwrap() = 0xff;
        let [no_text, bytes] = [STRING, BINARY].map(|marker| repeated(marker, LONG, 0xff));
        let mut costly = Vec::new();
        for (what, body) in [
            ("a string for the whole", long.clone()),
            ("for a letter", field("letter", &long)),
            ("for a flag", field("flag", &long)),
            ("for a number", field("small", &long)),
            ("for a unit", field("unit", &long)),
            ("for a tuple", field("tuple", &long)),
            ("for a list", field("choices", &long)),
            ("for a map", field("by_name", &long)),
            ("for an option", field("maybe", &long)),
            ("in a tuple", field("tuple", &[&[0x92][..], &long].concat())),
            (
                "in a list of lists",
                field("nested", &[&[0x91][..], &long].concat()),
            ),
            (
                "for a variant",
                field("choices", &[&[0x91][..], &long].concat()),
            ),
            (
                "for a variant with content",
                field("choices", &[&[0x91, 0x81][..], &long, &[0xc0]].concat()),
            ),
            (
                "in a variant",
                field(
                    "choices",
                    &[&[0x91][..], &map(&[(&name("pair"), &long)])].concat(),
                ),
            ),
            ("for an id", field("maybe", &field("id", &long))),
            ("for a newtype", field("maybe", &field("newtype", &long))),
            (
                "a name that is refused",
                field("maybe", &map(&[(&long, &[0xc0])])),
            ),
            ("a name that is passed over", map(&[(&long, &[0xc0])])),
            ("a value that is passed over", field("other", &long)),
            ("refused in its own words", field("quoted", &long)),
            ("not UTF-8", field("choices", &invalid_utf8)),
            (
                "for a variant, not UTF-8",
                field("choices", &[&[0x91][..], &no_text].concat()),
            ),
            (
                "for a variant, in bytes",
                field("choices", &[&[0x91][..], &bytes].concat()),
            ),
            (
                "for a variant with content, in bytes",
                field("choices", &[&[0x91, 0x81][..], &bytes, &[0xc0]].concat()),
            ),
            (
                "a name that is refused, not UTF-8",
                field("maybe", &map(&[(&no_text, &[0xc0])])),
            ),
            (
                "a name that is refused, in bytes",
                field("maybe", &map(&[(&bytes, &[0xc0])])),
            ),
            (
                "a name that is passed over, in bytes",
                map(&[(&bytes, &[0xc0])]),
            ),
            ("a declared length", vec![0xdb, 0xff, 0xff, 0xff, 0xff]),
        ] {
            let (answer, peak) = peak_of(extract::<Shapes>(body)).await;
            let error = answer.err().unwrap_or_else(|| panic!("{what}: taken"));
            assert_eq!(error.0, StatusCode::BAD_REQUEST, "{what}");
            assert_eq!(error.1.0.message, "failed to decode msgpack body", "{what}");
            if peak > REFUSAL_MAX_BYTES {
                costly.push((what, peak));
            }
        }
        assert!(costly.is_empty(), "bytes beside the body: {costly:?}");

        // A long string where one belongs is still taken.
        let mut taken = shapes();
        taken.text = "\u{7f}".repeat(LONG);
        let read: Shapes = extract(encode_msgpack(&taken).unwrap()).await.unwrap();
        assert!(read == taken);
    }

    /// The body as this server read it with the plain decoder.
    fn read_plainly<T: DeserializeOwned>(body: &[u8]) -> Result<T, &'static str> {
        let mut deserializer = rmp_serde::Deserializer::new(body).with_human_readable();
        let value =
            T::deserialize(&mut deserializer).map_err(|_| "failed to decode msgpack body")?;
        if !deserializer.get_ref().is_empty() {
            return Err("msgpack request body contains trailing data");
        }
        Ok(value)
    }

    /// Reads the body both ways; whether it was taken.
    async fn compare(body: Vec<u8>) -> bool {
        let plain = read_plainly::<Shapes>(&body);
        let read = extract::<Shapes>(body.clone()).await;
        // As text: a float may be NaN.
        let read = read.map_err(|error| error.1.0.message);
        assert_eq!(format!("{read:?}"), format!("{plain:?}"), "{body:02x?}");
        plain.is_ok()
    }

    /// The body with the first `old` in it replaced.
    fn replace(body: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
        let at = body.windows(old.len()).position(|part| part == old);
        let at = at.expect("a part of the body");
        [&body[..at], new, &body[at + old.len()..]].concat()
    }

    #[tokio::test]
    async fn every_body_reads_as_with_the_plain_decoder() {
        let named = encode_msgpack(&shapes()).unwrap();
        let mut unnamed = Vec::new();
        shapes()
            .serialize(&mut rmp_serde::Serializer::new(&mut unnamed).with_human_readable())
            .unwrap();
        // The first field and a variant by their numbers, then by others.
        for name in ["text", "plain"] {
            let name = encode_msgpack(&name).unwrap();
            assert!(compare(replace(&named, &name, &[0])).await);
            for number in 1..=u8::MAX {
                compare(replace(&named, &name, &[0xcc, number])).await;
            }
        }
        let mut taken = 0;
        for body in [named, unnamed] {
            assert!(compare(body.clone()).await);
            for length in 0..body.len() {
                compare(body[..length].to_vec()).await;
            }
            // Whatever follows the value, a marker without its data too.
            for more in 0..=u8::MAX {
                assert!(!compare([&body[..], &[more]].concat()).await);
            }
            // Each byte in turn becomes each kind of marker.
            for at in 0..body.len() {
                for byte in [
                    0x00, 0x7f, 0x80, 0x81, 0x90, 0x91, 0xa0, 0xa1, 0xc0, 0xc1, 0xc2, 0xc4, 0xc7,
                    0xca, 0xcb, 0xcc, 0xcf, 0xd0, 0xd3, 0xd4, 0xd9, 0xdc, 0xde, 0xff,
                ] {
                    let mut changed = body.clone();
                    changed[at] = byte;
                    taken += usize::from(compare(changed).await);
                }
            }
        }
        assert!(taken > 100, "only {taken} changed bodies were taken");
    }

    /// The decoder stops at 1024 levels, wherever they are.
    #[test]
    fn a_deep_body_reads_as_with_the_plain_decoder() {
        async fn compare_around_the_limit() {
            let body = encode_msgpack(&shapes()).unwrap();
            let name = |name: &str| encode_msgpack(&name).unwrap();
            let read = [name("json"), encode_msgpack(&shapes().json).unwrap()].concat();
            let optional = [name("maybe_bytes"), vec![0xc4, 0]].concat();
            for (old, field) in [(read, "json"), (optional, "passed_over")] {
                for level in [&[0x91][..], &[0x81, 0xa1, b'a']] {
                    let mut taken = Vec::new();
                    for depth in 1000..1040 {
                        let deep = [name(field), level.repeat(depth), vec![0xc0]].concat();
                        if compare(replace(&body, &old, &deep)).await {
                            taken.push(depth);
                        }
                    }
                    assert!(taken.contains(&1000), "{field}: {taken:?}");
                    assert!(!taken.contains(&1039), "{field}: {taken:?}");
                }
            }
        }
        // A debug build needs more stack for this than a test thread has.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .expect("runtime")
                    .block_on(compare_around_the_limit());
            })
            .expect("thread")
            .join()
            .expect("the same reading");
    }
}
