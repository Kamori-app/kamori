//! The routes of the v2 log over HTTP: who is let in, with what bodies.

use std::{convert::Infallible, time::Duration};

use axum::{
    body::{Body, Bytes},
    http::StatusCode,
};
use futures_util::{StreamExt, stream};
use kamori_crypto::v2::{
    log::{
        entry::{
            AEAD_SUITE_XCHACHA20_POLY1305, ChainId, KIND_MANIFEST, KIND_OPERATION, LogEntry,
            OrdinarySection, Section,
        },
        manifest::{DeviceSlot, ManifestSection, Member, Role, Source, SourceKind},
    },
    tlv::Tlv,
};
use serde::Serialize;
use serde_bytes::ByteArray;
use uuid::Uuid;

use super::{
    dto::{
        AppendRequest, EpochPackage, GrantRequest, GrantedPackage, NewEntry, PackageRequest,
        RecipientKind, SignedBody,
    },
    router::LOG_V2_BODY_LIMIT,
    test_support::{Answer, Session, TestServer},
};
use crate::features::common::{ErrorResponse, encode_msgpack};

const LOG_START: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn entry(space_id: Uuid, device_id: Uuid, content_kind: u8, section: Section) -> Vec<u8> {
    let entry = LogEntry {
        content_kind,
        space_id,
        log_generation: 1,
        chain: ChainId {
            device_id,
            chain_segment: 1,
        },
        position: 1,
        prev_entry_hash: [1; 32],
        device_certificate_hash: [2; 32],
        op_id: Uuid::new_v4(),
        key_epoch: 1,
        manifest_hash: [3; 32],
        checkpoint_ref: None,
        seen_heads: vec![],
        section,
        ext: Tlv::default(),
    };
    entry.encode().expect("a well-formed entry")
}

fn operation(space_id: Uuid, author: Uuid) -> NewEntry {
    let section = Section::Ordinary(OrdinarySection {
        stream_id: Uuid::new_v4(),
        parents: vec![],
        aead_suite: AEAD_SUITE_XCHACHA20_POLY1305,
        nonce: [4; 24],
        ciphertext_len: 0,
        ciphertext_sha256: [5; 32],
    });
    NewEntry {
        body: entry(space_id, author, KIND_OPERATION, section),
        signature: vec![6; 66],
        ciphertext: Some(vec![]),
    }
}

/// The manifest `manifest_seq` by `author`, with one member of one device.
fn manifest(space_id: Uuid, author: Uuid, manifest_seq: u64, named: Uuid) -> NewEntry {
    let section = Section::Manifest(ManifestSection {
        manifest_seq,
        prev_manifest_hash: [7; 32],
        key_epoch: 1,
        epoch_key_commitment: [8; 32],
        module_id: "calendar".to_owned(),
        members: vec![Member {
            account_identity_hash: [9; 32],
            identity_generation: 1,
            sources: vec![Source {
                kind: SourceKind::Direct,
                role: Role::Owner,
                category_space_id: None,
            }],
            devices: vec![DeviceSlot {
                device_id: named,
                chain_segment: 1,
                device_certificate_hash: [2; 32],
            }],
        }],
        closed_chains: vec![],
    });
    NewEntry {
        body: entry(space_id, author, KIND_MANIFEST, section),
        signature: vec![6; 66],
        ciphertext: None,
    }
}

fn append_of(entries: Vec<NewEntry>) -> Vec<u8> {
    encoded(&AppendRequest {
        entries,
        evidence: vec![],
        packages: vec![],
    })
}

fn encoded(value: &impl Serialize) -> Vec<u8> {
    encode_msgpack(value).expect("encode")
}

fn grant_of(packages: usize) -> Vec<u8> {
    encoded(&GrantRequest {
        packages: vec![
            GrantedPackage {
                epoch_manifest: [1; 32],
                to_kind: RecipientKind::Device,
                to: [2; 32],
                package: vec![3; 1_171],
            };
            packages
        ],
    })
}

fn epochs(count: usize) -> Vec<u8> {
    encoded(&PackageRequest {
        epochs: vec![ByteArray::new([1; 32]); count],
    })
}

/// A right request of `device_id` to each of the seven routes.
fn routes(space_id: Uuid, device_id: Uuid) -> [(&'static str, String, Vec<u8>); 7] {
    let base = format!("/v2/spaces/{space_id}");
    [
        (
            "POST",
            format!("{base}/entries"),
            append_of(vec![operation(space_id, device_id)]),
        ),
        (
            "GET",
            format!("{base}/entries?after=0&log_hash={LOG_START}&limit=500"),
            vec![],
        ),
        ("GET", format!("{base}/heads/{device_id}/1"), vec![]),
        ("GET", format!("{base}/packages"), vec![]),
        ("POST", format!("{base}/packages"), grant_of(1)),
        ("GET", format!("{base}/packages/missing"), vec![]),
        ("POST", format!("{base}/packages/request"), epochs(1)),
    ]
}

/// The two routes a device taken out of the space still has.
fn is_open_to_a_removed_device(path: &str) -> bool {
    path.split('?').next().unwrap().ends_with("/entries")
}

impl TestServer {
    async fn call(&self, session: &Session, method: &str, path: &str, body: Vec<u8>) -> Answer {
        let length = Some(body.len());
        self.send(session, (method, path), length, Body::from(body))
            .await
    }

    async fn append(&self, session: &Session, space: Uuid, body: Vec<u8>) -> Answer {
        let path = format!("/v2/spaces/{space}/entries");
        self.call(session, "POST", &path, body).await
    }

    /// A space whose log is empty, read by `readers`: a device, and the
    /// number of the manifest that took it out.
    async fn space(&self, readers: &[(Uuid, Option<i64>)]) -> Uuid {
        let space_id = Uuid::new_v4();
        sqlx::query("INSERT INTO log_v2.spaces VALUES ($1, 1, $2, 0, $2)")
            .bind(space_id)
            .bind(vec![0_u8; 32])
            .execute(&self.database.pool)
            .await
            .expect("insert space");
        for (device_id, last_seq) in readers {
            sqlx::query("INSERT INTO log_v2.readers VALUES ($1, $2, $3)")
                .bind(space_id)
                .bind(device_id)
                .bind(last_seq)
                .execute(&self.database.pool)
                .await
                .expect("insert reader");
        }
        space_id
    }
}

/// The code of a refusal of the server itself.
fn code(answer: &Answer) -> String {
    let error: ErrorResponse = rmp_serde::from_slice(&answer.body).expect("an error body");
    error.code
}

/// Past the admission, whatever the route does then.
fn assert_let_in(answer: &Answer, what: &str) {
    assert!(
        matches!(answer.status, StatusCode::OK | StatusCode::NOT_IMPLEMENTED),
        "{what}: {answer:?}"
    );
}

fn assert_refused(answer: &Answer, status: StatusCode, refusal: &str, what: &str) {
    assert_eq!(answer.status, status, "{what}: {answer:?}");
    assert_eq!(code(answer), refusal, "{what}");
}

/// The answer without its request id, the only part that is new each time.
fn without_request_id(mut answer: Answer) -> Answer {
    let mut error: ErrorResponse = rmp_serde::from_slice(&answer.body).expect("an error body");
    let id = std::mem::take(&mut error.request_id);
    assert_eq!(id.len(), 36, "{answer:?}");
    let at = answer
        .body
        .windows(id.len())
        .position(|part| part == id.as_bytes())
        .expect("the id is in the body");
    answer.body[at..at + id.len()].fill(b'0');
    answer
}

#[tokio::test]
async fn an_outsider_gets_the_same_404_as_for_no_space() {
    let server = TestServer::start(|_| {}).await;
    let (member, outsider) = (server.session().await, server.session().await);
    let removed = server.session().await;
    let space = server
        .space(&[(member.device_id, None), (removed.device_id, Some(3))])
        .await;
    let nowhere = Uuid::new_v4();
    let nothing = server
        .call(
            &outsider,
            "GET",
            &format!("/v2/spaces/{nowhere}/packages"),
            vec![],
        )
        .await;
    assert_refused(&nothing, StatusCode::NOT_FOUND, "not_found", "no space");
    let nothing = without_request_id(nothing);

    for (space_id, device) in [(space, &outsider), (nowhere, &outsider), (space, &removed)] {
        for (method, path, body) in routes(space_id, device.device_id) {
            let what = format!("{method} {path}");
            let answer = server.call(device, method, &path, body).await;
            if device.device_id == removed.device_id && is_open_to_a_removed_device(&path) {
                assert_let_in(&answer, &what);
            } else {
                assert_eq!(answer.status, StatusCode::NOT_FOUND, "{what}: {answer:?}");
                assert_eq!(without_request_id(answer), nothing, "{what}");
            }
        }
    }
    for (method, path, body) in routes(space, member.device_id) {
        let answer = server.call(&member, method, &path, body).await;
        assert_let_in(&answer, &format!("member: {method} {path}"));
    }
    server.close().await;
}

#[tokio::test]
async fn a_session_without_a_device_is_401() {
    let mut server = TestServer::start(|_| {}).await;
    let enrolled = server.session().await;
    let not_enrolled = server.session_of(None).await;
    let space = server.space(&[(enrolled.device_id, None)]).await;
    for (method, path, body) in routes(space, enrolled.device_id) {
        let answer = server.call(&not_enrolled, method, &path, body).await;
        let what = format!("{method} {path}");
        assert_refused(&answer, StatusCode::UNAUTHORIZED, "unauthenticated", &what);
    }
    // Without the account checks a session has no device known to the server.
    server.state.account_state_checks_enabled = false;
    for (method, path, body) in routes(space, enrolled.device_id) {
        let answer = server.call(&enrolled, method, &path, body).await;
        let what = format!("unchecked: {method} {path}");
        assert_refused(&answer, StatusCode::UNAUTHORIZED, "unauthenticated", &what);
    }
    server.close().await;
}

#[tokio::test]
async fn an_entry_of_another_device_is_403() {
    let server = TestServer::start(|_| {}).await;
    let member = server.session().await;
    let own = member.device_id;
    let space = server.space(&[(own, None)]).await;
    let foreign = operation(space, Uuid::new_v4());
    let unreadable = NewEntry {
        body: vec![0xFF],
        ..foreign.clone()
    };

    for entries in [
        vec![foreign.clone()],
        vec![operation(space, own), foreign.clone()],
        // One that does not parse hides no other.
        vec![unreadable.clone(), foreign.clone()],
    ] {
        let answer = server.append(&member, space, append_of(entries)).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "forbidden", "an entry");
    }
    // What does not parse is for the core to refuse.
    let answer = server
        .append(&member, space, append_of(vec![unreadable]))
        .await;
    assert_let_in(&answer, "an unreadable entry");
    // The proof of a fork is of entries of others.
    let request = AppendRequest {
        entries: vec![operation(space, own)],
        evidence: vec![SignedBody {
            body: foreign.body,
            signature: foreign.signature,
        }],
        packages: vec![],
    };
    let answer = server.append(&member, space, encoded(&request)).await;
    assert_let_in(&answer, "the evidence");
    server.close().await;
}

#[tokio::test]
async fn only_the_device_it_names_begins_a_log() {
    let server = TestServer::start(|_| {}).await;
    let device = server.session().await;
    let own = device.device_id;
    let genesis = |space| manifest(space, own, 1, own);

    let space = Uuid::new_v4();
    let answer = server
        .append(&device, space, append_of(vec![genesis(space)]))
        .await;
    assert_let_in(&answer, "a genesis");
    for (what, entries) in [
        (
            "it names another",
            vec![manifest(space, own, 1, Uuid::new_v4())],
        ),
        ("no genesis", vec![manifest(space, own, 2, own)]),
        ("not the first", vec![operation(space, own), genesis(space)]),
    ] {
        // A space of its own: the genesis above may have been taken.
        let answer = server
            .append(&device, Uuid::new_v4(), append_of(entries))
            .await;
        assert_refused(&answer, StatusCode::NOT_FOUND, "not_found", what);
    }

    // The log of another device has begun.
    let taken = server.space(&[(Uuid::new_v4(), None)]).await;
    sqlx::query(
        "INSERT INTO log_v2.entries VALUES ($1, 1, $2, $2, $3, 1, 1, 129, $3, true, $2, $2)",
    )
    .bind(taken)
    .bind(vec![1_u8; 32])
    .bind(Uuid::new_v4())
    .execute(&server.database.pool)
    .await
    .expect("insert entry");
    let answer = server
        .append(&device, taken, append_of(vec![genesis(taken)]))
        .await;
    assert_refused(
        &answer,
        StatusCode::NOT_FOUND,
        "not_found",
        "a second genesis",
    );
    server.close().await;
}

#[tokio::test]
async fn a_request_out_of_its_bounds_is_400() {
    let server = TestServer::start(|_| {}).await;
    let member = server.session().await;
    let space = server.space(&[(member.device_id, None)]).await;
    let page = |after: &str, hash: &str, limit: &str| {
        let path = format!("entries?after={after}&log_hash={hash}&limit={limit}");
        ("GET", path, vec![])
    };
    let post = |path: &str, body| ("POST", path.to_owned(), body);
    let short = &LOG_START[2..];
    let not_hex = "g".repeat(64);
    for (method, path, body) in [
        post("entries", append_of(vec![])),
        post("entries", vec![0xC1]),
        post("packages", grant_of(0)),
        post("packages/request", epochs(0)),
        page("0", LOG_START, "0"),
        page("0", LOG_START, "501"),
        page("0", LOG_START, "65536"),
        page("-1", LOG_START, "1"),
        page("0", short, "1"),
        page("0", &not_hex, "1"),
    ] {
        let path = format!("/v2/spaces/{space}/{path}");
        let answer = server.call(&member, method, &path, body).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{method} {path}: {answer:?}"
        );
    }
    for (method, path, body) in [
        post("packages/request", epochs(64)),
        page("0", LOG_START, "1"),
        page("0", LOG_START, "500"),
    ] {
        let path = format!("/v2/spaces/{space}/{path}");
        let answer = server.call(&member, method, &path, body).await;
        assert_let_in(&answer, &format!("{method} {path}"));
    }
    server.close().await;
}

#[tokio::test]
async fn a_storage_failure_is_500_without_its_cause() {
    let server = TestServer::start(|_| {}).await;
    let member = server.session().await;
    let space = server.space(&[(member.device_id, None)]).await;
    sqlx::query("DROP TABLE log_v2.readers")
        .execute(&server.database.pool)
        .await
        .expect("drop the readers");
    for (method, path, body) in routes(space, member.device_id) {
        let answer = server.call(&member, method, &path, body).await;
        let what = format!("{method} {path}");
        assert_refused(
            &answer,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            &what,
        );
        let text = String::from_utf8_lossy(&answer.body);
        assert!(!text.contains("readers"), "{what}: {text}");
    }
    server.close().await;
}

#[tokio::test]
async fn a_list_past_its_bound_is_400() {
    let server = TestServer::start(|_| {}).await;
    let member = server.session().await;
    let space = server.space(&[(member.device_id, None)]).await;
    let own = operation(space, member.device_id);
    let proof = SignedBody {
        body: vec![1],
        signature: vec![2],
    };
    let package = EpochPackage {
        to_kind: RecipientKind::Device,
        to: [3; 32],
        package: vec![4],
    };
    let append = |entries, evidence, packages| {
        encoded(&AppendRequest {
            entries: vec![own.clone(); entries],
            evidence: vec![proof.clone(); evidence],
            packages: vec![package.clone(); packages],
        })
    };
    for (what, path, most, past) in [
        (
            "entries",
            "entries",
            append(1_024, 0, 0),
            append(1_025, 0, 0),
        ),
        (
            "evidence",
            "entries",
            append(1, 1_024, 0),
            append(1, 1_025, 0),
        ),
        (
            "packages",
            "entries",
            append(1, 0, 2_048),
            append(1, 0, 2_049),
        ),
        ("a grant", "packages", grant_of(2_048), grant_of(2_049)),
        ("epochs", "packages/request", epochs(64), epochs(65)),
    ] {
        let path = format!("/v2/spaces/{space}/{path}");
        let answer = server.call(&member, "POST", &path, most).await;
        assert_let_in(&answer, what);
        let answer = server.call(&member, "POST", &path, past).await;
        assert_refused(&answer, StatusCode::BAD_REQUEST, "invalid_request", what);
    }
    server.close().await;
}

/// The guard admits the session before the body; the handler asks again.
#[tokio::test]
async fn a_session_revoked_during_its_body_is_401() {
    let server = TestServer::start(|_| {}).await;
    for write in ["entries", "packages"] {
        let member = server.session().await;
        let device_id = member.device_id;
        let space = server.space(&[(device_id, None)]).await;
        let body = match write {
            "entries" => append_of(vec![operation(space, device_id)]),
            _ => grant_of(1),
        };
        let length = body.len();
        let pool = server.database.pool.clone();
        let (first, rest) = (vec![body[0]], body[1..].to_vec());
        let revoking =
            stream::once(async { Ok::<_, Infallible>(first) }).chain(stream::once(async move {
                let revoked = sqlx::query(
                    "UPDATE refresh_tokens SET revoked_at = now() WHERE device_id = $1",
                )
                .bind(device_id)
                .execute(&pool)
                .await
                .expect("revoke the session");
                assert_eq!(revoked.rows_affected(), 1);
                Ok(rest)
            }));
        let path = format!("/v2/spaces/{space}/{write}");
        let body = Body::from_stream(revoking);
        let answer = server
            .send(&member, ("POST", &path), Some(length), body)
            .await;
        assert_refused(&answer, StatusCode::UNAUTHORIZED, "unauthenticated", write);
        // Refused by the handler, so the guard had let it in.
        let error: ErrorResponse = rmp_serde::from_slice(&answer.body).unwrap();
        assert_eq!(error.message, "account is unavailable", "{write}");
    }
    server.close().await;
}

/// `body` in ten parts over four seconds.
fn slow(body: Vec<u8>) -> Body {
    let parts: Vec<Bytes> = body
        .chunks(body.len().div_ceil(10))
        .map(Bytes::copy_from_slice)
        .collect();
    Body::from_stream(stream::iter(parts).then(|part| async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        Ok::<_, Infallible>(part)
    }))
}

#[tokio::test]
async fn log_v2_writes_pass_the_request_guard() {
    let server = TestServer::start(|config| {
        config.body_timeouts.idle = Duration::from_secs(2);
        config.body_timeouts.small_total = Duration::from_secs(2);
    })
    .await;
    let member = server.session().await;
    let space = server.space(&[(member.device_id, None)]).await;
    let entries = format!("/v2/spaces/{space}/entries");
    let packages = format!("/v2/spaces/{space}/packages");
    let entry = NewEntry {
        ciphertext: Some(vec![7; 3 * 1024 * 1024]),
        ..operation(space, member.device_id)
    };
    // Over the 2 MiB axum gives a route without a limit of its own.
    let (append, grant) = (append_of(vec![entry]), grant_of(2_048));

    // A large body has more time than the whole of a small one.
    let (appended, granted) = tokio::join!(
        server.send(
            &member,
            ("POST", &entries),
            Some(append.len()),
            slow(append)
        ),
        server.send(&member, ("POST", &packages), Some(grant.len()), slow(grant)),
    );
    assert_let_in(&appended, "slow entries");
    assert_let_in(&granted, "slow packages");

    for path in [&entries, &packages] {
        let undeclared = server
            .send(&member, ("POST", path), None, Body::from(vec![0x80]))
            .await;
        assert_refused(
            &undeclared,
            StatusCode::LENGTH_REQUIRED,
            "length_required",
            path,
        );
        let too_long = server
            .send(
                &member,
                ("POST", path),
                Some(LOG_V2_BODY_LIMIT + 1),
                Body::empty(),
            )
            .await;
        assert_refused(
            &too_long,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            path,
        );
    }
    server.close().await;
}
