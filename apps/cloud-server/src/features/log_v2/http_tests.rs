//! The routes of the v2 log over HTTP: who is let in, with what bodies, and what
//! an append answers.

use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    http::{StatusCode, header},
};
use futures_util::{StreamExt, stream};
use kamori_crypto::v2::{
    error::ErrorCode,
    kdf,
    key_package::PackageFor,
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
        AppendRequest, AppendResponse, ChainHead, EntriesPage, EntryAnswer, EpochPackage,
        GrantRequest, GrantedPackage, HeadResponse, LoggedEntry, MissingPackage,
        MissingPackagesResponse, NewEntry, OutcomeResponse, OwnPackage, OwnPackagesResponse,
        PackageRequest, RecipientKind, SignedBody,
    },
    router::LOG_V2_BODY_LIMIT,
    store,
    test_support::{
        Answer, Device, Log, START, Session, Stored, TestServer, add, all_wait, rehash, request_of,
        sealed, seed, seed_in, somebody_waits, spoil, waits_for,
    },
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

/// One request of `entries`, with all that each has beside it.
fn request_with(entries: &[&Stored]) -> Vec<u8> {
    let (batch, _) = request_of(entries);
    let entries = entries.iter().map(|stored| NewEntry {
        body: stored.body.clone(),
        signature: stored.signature.clone(),
        ciphertext: stored.ciphertext.clone(),
    });
    let evidence = batch.evidence.into_iter().map(|proof| SignedBody {
        body: proof.body,
        signature: proof.signature,
    });
    let packages = batch.packages.into_iter().map(|(to, package)| {
        let (to_kind, to) = match to {
            PackageFor::Device(hash) => (RecipientKind::Device, hash),
            PackageFor::Recovery(hash) => (RecipientKind::Recovery, hash),
        };
        EpochPackage {
            to_kind,
            to,
            package,
        }
    });
    encoded(&AppendRequest {
        entries: entries.collect(),
        evidence: evidence.collect(),
        packages: packages.collect(),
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

    /// Sends one request of `entries`.
    async fn send_entries(&self, session: &Session, space: Uuid, entries: &[&Stored]) -> Answer {
        self.append(session, space, request_with(entries)).await
    }

    /// Adds the entry to `log` and to the space, as the only one of its request.
    async fn take(&self, session: &Session, log: &mut Log, stored: Stored) {
        let answer = self.send_entries(session, log.space_id, &[&stored]).await;
        log.take(stored.clone());
        assert_eq!(
            answers(&answer),
            [accepted(&stored, log.entries.len() as u64)]
        );
    }

    /// A space that `owner` begins over HTTP, with the devices `others`.
    async fn begin(&self, owner: &Session, others: &[&Device]) -> Log {
        let log = Log::begin(Uuid::new_v4(), &owner.device, others);
        for device in others.iter().chain([&&owner.device]) {
            device.publish(&self.database.pool).await;
        }
        let genesis = &log.entries[0];
        let answer = self.send_entries(owner, log.space_id, &[genesis]).await;
        assert_eq!(answers(&answer), [accepted(genesis, 1)]);
        log
    }

    /// A space that another device began, with `members` in its current
    /// manifest; `removed` were in the one before.
    async fn space(&self, members: &[&Session], removed: &[&Session]) -> Uuid {
        let owner = Device::random();
        let others: Vec<&Device> = members.iter().chain(removed).map(|s| &s.device).collect();
        let mut log = Log::begin(Uuid::new_v4(), &owner, &others);
        if !removed.is_empty() {
            let removed: Vec<&Device> = removed.iter().map(|s| &s.device).collect();
            log.take(log.rotation(&owner, &removed));
        }
        for device in others.into_iter().chain([&owner]) {
            device.publish(&self.database.pool).await;
        }
        seed(&self.database.pool, log.space_id, &log.entries).await;
        log.space_id
    }
}

/// The code of a refusal of the server itself.
fn code(answer: &Answer) -> String {
    let error: ErrorResponse = rmp_serde::from_slice(&answer.body).expect("an error body");
    error.code
}

/// Past the admission, whatever the route `what` says of the request then.
fn assert_let_in(answer: &Answer, what: &str) {
    assert_eq!(answer.status, StatusCode::OK, "{what}: {answer:?}");
}

/// What `POST /entries` says of each entry.
fn answers(answer: &Answer) -> Vec<EntryAnswer> {
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    let response: AppendResponse = rmp_serde::from_slice(&answer.body).expect("the answers");
    response.answers
}

fn accepted(stored: &Stored, space_seq: u64) -> EntryAnswer {
    EntryAnswer::Accepted {
        entry_hash: stored.hash(),
        space_seq,
    }
}

fn refused(code: ErrorCode) -> EntryAnswer {
    EntryAnswer::Refused(code.as_str().to_owned())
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
    let space = server.space(&[&member], &[&removed]).await;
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
        for (method, path, body) in routes(space_id, device.device.id) {
            let what = format!("{method} {path}");
            let answer = server.call(device, method, &path, body).await;
            if device.device.id == removed.device.id && is_open_to_a_removed_device(&path) {
                assert_let_in(&answer, &what);
            } else {
                assert_eq!(answer.status, StatusCode::NOT_FOUND, "{what}: {answer:?}");
                assert_eq!(without_request_id(answer), nothing, "{what}");
            }
        }
    }
    for (method, path, body) in routes(space, member.device.id) {
        let answer = server.call(&member, method, &path, body).await;
        assert_let_in(&answer, &format!("{method} {path}"));
    }
    server.close().await;
}

#[tokio::test]
async fn a_session_without_a_device_is_401() {
    let mut server = TestServer::start(|_| {}).await;
    let enrolled = server.session().await;
    let not_enrolled = server.session_of(Device::random(), false).await;
    let space = server.space(&[&enrolled], &[]).await;
    for (method, path, body) in routes(space, enrolled.device.id) {
        let answer = server.call(&not_enrolled, method, &path, body).await;
        let what = format!("{method} {path}");
        assert_refused(&answer, StatusCode::UNAUTHORIZED, "unauthenticated", &what);
    }
    // Without the account checks a session has no device known to the server.
    server.state.account_state_checks_enabled = false;
    for (method, path, body) in routes(space, enrolled.device.id) {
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
    let own = member.device.id;
    let space = server.space(&[&member], &[]).await;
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
    let unreadable = [refused(ErrorCode::EncodingTruncated)];
    assert_eq!(answers(&answer), unreadable);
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
    // The core was asked: nobody published the certificate that the entry names.
    let unknown = [refused(ErrorCode::LogReferenceUnknown)];
    assert_eq!(answers(&answer), unknown);
    server.close().await;
}

#[tokio::test]
async fn only_the_device_it_names_begins_a_log() {
    let server = TestServer::start(|_| {}).await;
    let device = server.session().await;
    let own = device.device.id;
    let genesis = |space| manifest(space, own, 1, own);

    let space = Uuid::new_v4();
    let answer = server
        .append(&device, space, append_of(vec![genesis(space)]))
        .await;
    // Let in to the core, which knows no such certificate: the log is still to begin.
    let unknown = [refused(ErrorCode::LogReferenceUnknown)];
    assert_eq!(answers(&answer), unknown);
    for (what, entries) in [
        (
            "it names another",
            vec![manifest(space, own, 1, Uuid::new_v4())],
        ),
        ("no genesis", vec![manifest(space, own, 2, own)]),
        ("not the first", vec![operation(space, own), genesis(space)]),
    ] {
        let answer = server.append(&device, space, append_of(entries)).await;
        assert_refused(&answer, StatusCode::NOT_FOUND, "not_found", what);
    }

    // The log of another device has begun.
    let taken = server.space(&[], &[]).await;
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

/// Both are let in while the space is not there, and both wait for its row: the
/// one that comes second finds a log of another device under the lock.
#[tokio::test]
async fn two_geneses_make_one_space() {
    let server = TestServer::start(|_| {}).await;
    let pool = &server.database.pool;
    let (one, two) = (server.session().await, server.session().await);
    for session in [&one, &two] {
        session.device.publish(pool).await;
    }
    for number in 0..10 {
        let space = Uuid::new_v4();
        let logs = [&one, &two].map(|s| Log::begin(space, &s.device, &[]));
        let geneses = logs.each_ref().map(|log| &log.entries[0]);
        let mut held = pool.begin().await.unwrap();
        store::lock(&mut held, space).await.unwrap();
        let releasing = async {
            all_wait(pool, 2).await;
            held.rollback().await.unwrap();
        };
        let entries = geneses.map(|genesis| [genesis]);
        let (first, second, ()) = tokio::join!(
            server.send_entries(&one, space, &entries[0]),
            server.send_entries(&two, space, &entries[1]),
            releasing,
        );
        let what = format!("space {number}");
        let won = usize::from(first.status != StatusCode::OK);
        let sessions = [&one, &two];
        let (winner, loser) = match won {
            0 => (first, second),
            _ => (second, first),
        };
        assert_eq!(answers(&winner), [accepted(geneses[won], 1)], "{what}");
        let nowhere = page_path(Uuid::new_v4(), START, 1);
        let nowhere = server.call(&one, "GET", &nowhere, vec![]).await;
        let nowhere = without_request_id(nowhere);
        assert_refused(&loser, StatusCode::NOT_FOUND, "not_found", &what);
        assert_eq!(without_request_id(loser), nowhere, "{what}");

        // Nothing of the second is left, and the first goes on.
        let path = page_path(space, START, 500);
        let page = server.call(sessions[1 - won], "GET", &path, vec![]).await;
        assert_eq!(without_request_id(page), nowhere, "{what}");
        let edit = logs[won].operation(&sessions[won].device);
        let answer = server.send_entries(sessions[won], space, &[&edit]).await;
        assert_eq!(answers(&answer), [accepted(&edit, 2)], "{what}");
    }
    server.close().await;
}

#[tokio::test]
async fn a_request_out_of_its_bounds_is_400() {
    let server = TestServer::start(|_| {}).await;
    let member = server.session().await;
    let space = server.space(&[&member], &[]).await;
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
    let space = server.space(&[&member], &[]).await;
    sqlx::query("DROP TABLE log_v2.readers")
        .execute(&server.database.pool)
        .await
        .expect("drop the readers");
    for (method, path, body) in routes(space, member.device.id) {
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
    let space = server.space(&[&member], &[]).await;
    let own = operation(space, member.device.id);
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
        assert_let_in(&answer, &format!("POST {path}"));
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
        let device_id = member.device.id;
        let space = server.space(&[&member], &[]).await;
        let body = match write {
            "entries" => append_of(vec![operation(space, device_id)]),
            _ => grant_of(1),
        };
        let length = body.len();
        let pool = server.database.pool.clone();
        let revoked = Arc::new(AtomicBool::new(false));
        let done = revoked.clone();
        let (first, rest) = (vec![body[0]], body[1..].to_vec());
        let revoking =
            stream::once(async { Ok::<_, Infallible>(first) }).chain(stream::once(async move {
                let rows = sqlx::query(
                    "UPDATE refresh_tokens SET revoked_at = now() WHERE device_id = $1",
                )
                .bind(device_id)
                .execute(&pool)
                .await
                .expect("revoke the session");
                assert_eq!(rows.rows_affected(), 1);
                done.store(true, Ordering::SeqCst);
                Ok(rest)
            }));
        let path = format!("/v2/spaces/{space}/{write}");
        let body = Body::from_stream(revoking);
        let answer = server
            .send(&member, ("POST", &path), Some(length), body)
            .await;
        assert_refused(&answer, StatusCode::UNAUTHORIZED, "unauthenticated", write);
        // The body was read to the end, so the guard had let the session in.
        assert!(revoked.load(Ordering::SeqCst), "{write}");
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
    let space = server.space(&[&member], &[]).await;
    let entries = format!("/v2/spaces/{space}/entries");
    let packages = format!("/v2/spaces/{space}/packages");
    let entry = NewEntry {
        ciphertext: Some(vec![7; 3 * 1024 * 1024]),
        ..operation(space, member.device.id)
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
    assert_let_in(&appended, &format!("POST {entries}"));
    assert_let_in(&granted, &format!("POST {packages}"));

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

/// The server's own fault, of which the client hears no code of the core: it
/// would take one for the answer to its request.
fn assert_fault(answer: &Answer, what: &str) {
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    assert_refused(answer, status, "internal_error", what);
    let text = String::from_utf8_lossy(&answer.body);
    for code in ErrorCode::ALL {
        assert!(!text.contains(code.as_str()), "{what}: {text}");
    }
}

#[tokio::test]
async fn a_spoiled_log_answers_500_without_a_code() {
    let server = TestServer::start(|_| {}).await;
    let pool = &server.database.pool;
    let (owner, removed) = (server.session().await, server.session().await);
    let (lost, third) = (Device::random(), Device::random());
    let others = [&removed.device, &lost, &third];
    let mut log = server.begin(&owner, &others).await;
    let space = log.space_id;
    let edit = log.operation(&removed.device);
    server.take(&removed, &mut log, edit.clone()).await;
    let rotation = log.rotation(&owner.device, &[&removed.device]);
    server.take(&owner, &mut log, rotation).await;
    let repeated = [accepted(&edit, 2)];

    // The certificate of another member: the core would refuse the removal of a
    // third device with `log_reference_unknown`.
    let certificate = "DELETE FROM log_v2.certificates WHERE hash = $1";
    let done = sqlx::query(certificate)
        .bind(&lost.certificate_hash[..])
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1);
    let removal = log.rotation(&owner.device, &[&third]);
    let answer = server.send_entries(&owner, space, &[&removal]).await;
    assert_fault(&answer, "a lost certificate");
    let answer = server.send_entries(&removed, space, &[&edit]).await;
    assert_eq!(answers(&answer), repeated, "a lost certificate");
    lost.publish(pool).await;
    server.take(&owner, &mut log, removal).await;

    // A torn body under right hashes: only the core sees it, and says why.
    let torn = "UPDATE log_v2.entries SET body = substr(body, 2) \
                WHERE space_id = $1 AND space_seq = 4";
    spoil(pool, space, torn).await;
    rehash(pool, space).await;
    let next = log.operation(&owner.device);
    let answer = server.send_entries(&owner, space, &[&next]).await;
    assert_fault(&answer, "a torn body");
    for (method, path, body) in routes(space, owner.device.id) {
        if path.contains("/packages") {
            let answer = server.call(&owner, method, &path, body).await;
            assert_fault(&answer, &format!("a torn body: {method} {path}"));
        }
    }
    // The log is not loaded for one taken out.
    let answer = server.send_entries(&removed, space, &[&edit]).await;
    assert_eq!(answers(&answer), repeated, "a torn body");
    server.close().await;
}

/// It would learn from the codes of the core how many times the key changed
/// since its removal, and when.
#[tokio::test]
async fn a_removed_device_gets_one_answer() {
    let server = TestServer::start(|_| {}).await;
    let (owner, removed) = (server.session().await, server.session().await);
    let own = &removed.device;
    let mut log = server.begin(&owner, &[own]).await;
    let taken = log.operation(own);
    server.take(&removed, &mut log, taken.clone()).await;
    let last = log.operation(own);
    let rotation = log.rotation(&owner.device, &[own]);
    server.take(&owner, &mut log, rotation).await;

    let mut forged = taken.clone();
    *forged.signature.last_mut().unwrap() ^= 1;
    let unreadable = Stored {
        body: vec![0xFF],
        ..last.clone()
    };
    let mut all = vec![];
    for changes in 0..3 {
        if changes > 0 {
            let rotation = log.rotation(&owner.device, &[]);
            server.take(&owner, &mut log, rotation).await;
        }
        let unknown = kdf::sha256(Uuid::new_v4().as_bytes());
        for (what, stored) in [
            ("under its last manifest", &last),
            (
                "under the current epoch and an unknown manifest",
                &log.operation_with(own, |entry| entry.manifest_hash = unknown),
            ),
            ("under the current manifest", &log.operation(own)),
            ("a manifest", &log.manifest(own, |_| {})),
            ("a manifest with packages", &log.rotation(own, &[])),
            ("an unreadable body", &unreadable),
            ("taken, with another signature", &forged),
        ] {
            let answer = server.send_entries(&removed, log.space_id, &[stored]).await;
            all.push((changes, what, answer));
        }
    }
    let (.., first) = &all[0];
    assert_eq!(answers(first), [refused(ErrorCode::ManifestStale)]);
    for (changes, what, answer) in &all {
        assert_eq!(answer, first, "{what}, after {changes} more changes");
    }
    server.close().await;
}

/// The answer to what it sent before its removal may have been lost.
#[tokio::test]
async fn a_removed_device_repeats_what_was_taken() {
    let server = TestServer::start(|_| {}).await;
    let owner = server.session().await;
    // An owner too, or it could not open an epoch.
    let leaving = owner.device.sibling(2);
    let leaving = server.session_of(leaving, true).await;
    let forked = server.session().await;
    let mut log = server
        .begin(&owner, &[&leaving.device, &forked.device])
        .await;
    let space = log.space_id;

    let kept = log.operation(&forked.device);
    server.take(&forked, &mut log, kept.clone()).await;
    let other = log.operation(&forked.device);
    let cut = log.operation(&forked.device);
    server.take(&forked, &mut log, cut.clone()).await;
    let closure = log.fork_closure(&owner.device, &forked.device, (&cut, &other), false);
    server.take(&owner, &mut log, closure).await;

    let edit = log.operation(&leaving.device);
    server.take(&leaving, &mut log, edit.clone()).await;
    // It opens an epoch without itself, with a package for each who stays.
    let last = log.rotation(&leaving.device, &[&leaving.device]);
    server.take(&leaving, &mut log, last.clone()).await;
    let rotation = log.rotation(&owner.device, &[]);
    server.take(&owner, &mut log, rotation).await;
    // It still writes to a space of its own.
    let beside = server.begin(&leaving, &[]).await;

    let stale = || refused(ErrorCode::ManifestStale);
    let new = log.operation(&leaving.device);
    for (what, entries, expected) in [
        ("an edit", vec![&edit], vec![accepted(&edit, 5)]),
        ("its own removal", vec![&last], vec![accepted(&last, 6)]),
        (
            "both",
            vec![&edit, &last],
            vec![accepted(&edit, 5), accepted(&last, 6)],
        ),
        (
            "a new one after",
            vec![&edit, &new],
            vec![accepted(&edit, 5), stale()],
        ),
        ("a new one before", vec![&new, &edit], vec![stale()]),
        (
            "one of another space",
            vec![&beside.entries[0]],
            vec![stale()],
        ),
    ] {
        let answer = server.send_entries(&leaving, space, &entries).await;
        assert_eq!(answers(&answer), expected, "{what}");
    }
    // What a closure cut off is not in the log for its author any more.
    let answer = server.send_entries(&forked, space, &[&kept, &cut]).await;
    assert_eq!(answers(&answer), [accepted(&kept, 2), stale()]);
    server.close().await;
}

#[tokio::test]
async fn a_returned_device_is_answered_by_the_core() {
    let server = TestServer::start(|_| {}).await;
    let (owner, returned) = (server.session().await, server.session().await);
    let own = &returned.device;
    let mut log = server.begin(&owner, &[own]).await;
    let space = log.space_id;
    let rotation = log.rotation(&owner.device, &[own]);
    server.take(&owner, &mut log, rotation).await;
    let unknown = |entry: &mut LogEntry| entry.manifest_hash = [9; 32];

    let lost = log.operation_with(own, unknown);
    let answer = server.send_entries(&returned, space, &[&lost]).await;
    assert_eq!(answers(&answer), [refused(ErrorCode::ManifestStale)]);
    let back = log.manifest(&owner.device, |next| add(next, own, Role::Editor));
    server.take(&owner, &mut log, back).await;
    let edit = log.operation(own);
    assert_eq!(edit.entry().chain.chain_segment, 3);
    server.take(&returned, &mut log, edit).await;
    let lost = log.operation_with(own, unknown);
    let answer = server.send_entries(&returned, space, &[&lost]).await;
    assert_eq!(answers(&answer), [refused(ErrorCode::LogReferenceUnknown)]);
    server.close().await;
}

fn page_path(space: Uuid, (after, log_hash): (u64, [u8; 32]), limit: u16) -> String {
    let log_hash = hex::encode(log_hash);
    format!("/v2/spaces/{space}/entries?after={after}&log_hash={log_hash}&limit={limit}")
}

#[tokio::test]
async fn a_log_is_read_over_http() {
    let server = TestServer::start(|_| {}).await;
    let (owner, removed) = (server.session().await, server.session().await);
    let mut log = server.begin(&owner, &[&removed.device]).await;
    let space = log.space_id;
    let edit = log.operation(&owner.device);
    server.take(&owner, &mut log, edit.clone()).await;
    let rotation = log.rotation(&owner.device, &[&removed.device]);
    server.take(&owner, &mut log, rotation).await;
    let after_removal = log.operation(&owner.device);
    server.take(&owner, &mut log, after_removal).await;

    let read = async |session: &Session, cursor, limit| -> EntriesPage {
        let path = page_path(space, cursor, limit);
        let answer = server.call(session, "GET", &path, vec![]).await;
        assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
        rmp_serde::from_slice(&answer.body).expect("a page")
    };
    let page = read(&owner, START, 1).await;
    assert_eq!((page.head_seq, page.entries.len()), (4, 1));
    assert_eq!((page.certificates.len(), page.identities.len()), (2, 2));
    let page = read(&owner, log.cursor(1), 1).await;
    let logged = LoggedEntry {
        space_seq: 2,
        body: edit.body,
        signature: edit.signature,
        ciphertext: edit.ciphertext,
    };
    assert_eq!((page.head_seq, page.entries), (4, vec![logged]));
    for (session, length) in [(&owner, 4), (&removed, 3)] {
        let page = read(session, START, 500).await;
        assert_eq!(
            (page.head_seq, page.entries.len()),
            (length, length as usize)
        );
    }
    for (session, cursor) in [
        (&owner, (1, [9; 32])),
        (&owner, (u64::MAX, [0; 32])),
        (&removed, log.cursor(4)),
    ] {
        let path = page_path(space, cursor, 500);
        let answer = server.call(session, "GET", &path, vec![]).await;
        assert_refused(&answer, StatusCode::CONFLICT, "cursor_unknown", &path);
    }

    for (segment, expected) in [
        (
            1,
            Some(ChainHead {
                position: 4,
                entry_hash: log.entries[3].hash(),
            }),
        ),
        (2, None),
    ] {
        let path = format!("/v2/spaces/{space}/heads/{}/{segment}", owner.device.id);
        let answer = server.call(&owner, "GET", &path, vec![]).await;
        assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
        let response: HeadResponse = rmp_serde::from_slice(&answer.body).expect("a head");
        assert_eq!(response.head, expected);
    }
    server.close().await;
}

/// The device could not check the closure, and the load does not miss it.
#[tokio::test]
async fn a_lost_proof_of_a_fork_is_500() {
    let server = TestServer::start(|_| {}).await;
    // The proof is the one or the other hash of the closure.
    for lost_is_first in [true, false] {
        assert_lost_proof_is_missed(&server, lost_is_first).await;
    }
    server.close().await;
}

async fn assert_lost_proof_is_missed(server: &TestServer, lost_is_first: bool) {
    let pool = &server.database.pool;
    let (owner, forked) = (server.session().await, server.session().await);
    let mut log = server.begin(&owner, &[&forked.device]).await;
    // Beside it, a space that is to lend what this one lost.
    let mut beside = server.begin(&owner, &[]).await;
    let edit = beside.operation(&owner.device);
    server.take(&owner, &mut beside, edit).await;
    let space = log.space_id;
    let other = log.operation(&forked.device);
    let mut taken = log.operation(&forked.device);
    while (other.hash() < taken.hash()) != lost_is_first {
        taken = log.operation(&forked.device);
    }
    server.take(&forked, &mut log, taken.clone()).await;
    let closure = log.fork_closure(&owner.device, &forked.device, (&taken, &other), false);
    server.take(&owner, &mut log, closure).await;
    let carrying = log.manifest(&owner.device, |_| {});
    server.take(&owner, &mut log, carrying).await;
    let pages = [
        ("of the closure", log.cursor(2), 1),
        ("of the closure carried over", log.cursor(3), 1),
        ("of all", START, 500),
    ];
    let read = async |cursor, limit| {
        let path = page_path(space, cursor, limit);
        server.call(&owner, "GET", &path, vec![]).await
    };
    for (what, cursor, limit) in pages {
        assert_eq!(read(cursor, limit).await.status, StatusCode::OK, "{what}");
    }

    spoil(
        pool,
        space,
        "DELETE FROM log_v2.evidence WHERE space_id = $1",
    )
    .await;
    for lent in [
        None,
        Some("INSERT INTO log_v2.evidence VALUES ($1, 2, $2, 'body', 'signature')"),
        Some("UPDATE log_v2.entries SET entry_hash = $2 WHERE space_id = $1 AND space_seq = 2"),
    ] {
        if let Some(statement) = lent {
            sqlx::query(statement)
                .bind(beside.space_id)
                .bind(&other.hash()[..])
                .execute(pool)
                .await
                .unwrap();
        }
        for (what, cursor, limit) in pages {
            assert_fault(&read(cursor, limit).await, &format!("{what}, {lent:?}"));
        }
        sqlx::query("DELETE FROM log_v2.evidence")
            .execute(pool)
            .await
            .unwrap();
    }
    // What came before is there still.
    assert_eq!(read(START, 2).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_page_without_a_certificate_is_500() {
    let server = TestServer::start(|_| {}).await;
    let pool = &server.database.pool;
    let owner = server.session().await;
    let second = owner.device.sibling(2);
    let mut log = server.begin(&owner, &[]).await;
    second.publish(pool).await;
    log.know(&second);
    let joining = log.manifest(&owner.device, |next| add(next, &second, Role::Owner));
    server.take(&owner, &mut log, joining).await;
    let read = async |limit| {
        let path = page_path(log.space_id, START, limit);
        server.call(&owner, "GET", &path, vec![]).await
    };
    assert_eq!(read(2).await.status, StatusCode::OK);
    for statement in [
        "UPDATE log_v2.certificates SET body = substr(body, 2) WHERE hash = $1",
        "DELETE FROM log_v2.certificates WHERE hash = $1",
    ] {
        let done = sqlx::query(statement)
            .bind(&second.certificate_hash[..])
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
        assert_fault(&read(2).await, statement);
        // The page before names it not.
        assert_eq!(read(1).await.status, StatusCode::OK, "{statement}");
    }
    second.publish(pool).await;
    assert_eq!(read(2).await.status, StatusCode::OK);
    // Stored, and lost to the page all the same.
    let name = "DELETE FROM log_v2.named WHERE space_id = $1 AND kind = 1 AND space_seq = 2";
    spoil(pool, log.space_id, name).await;
    assert_fault(&read(2).await, name);
    server.close().await;
}

#[tokio::test]
async fn a_busy_space_is_503() {
    let server = TestServer::start(|_| {}).await;
    let (member, removed) = (server.session().await, server.session().await);
    let mut log = server.begin(&member, &[&removed.device]).await;
    let taken = log.operation(&removed.device);
    server.take(&removed, &mut log, taken.clone()).await;
    let rotation = log.rotation(&member.device, &[&removed.device]);
    server.take(&member, &mut log, rotation).await;
    let edit = log.operation(&member.device);

    let mut held = server.database.pool.begin().await.unwrap();
    store::lock(&mut held, log.space_id).await.unwrap();
    // A wait would tell it that somebody writes to the space.
    let answer = server.send_entries(&removed, log.space_id, &[&taken]).await;
    assert_eq!(answers(&answer), [accepted(&taken, 2)]);
    let epoch = log.entries[0].hash();
    let (edits, gifts, epochs) = ([&edit], [(epoch, &member.device, 1)], [epoch]);
    let asking = async {
        tokio::join!(
            server.send_entries(&member, log.space_id, &edits),
            server.give(&member, log.space_id, &gifts),
            server.ask(&member, log.space_id, &epochs),
        )
    };
    // A wait without a term would never end here.
    let answers_of_held = tokio::time::timeout(Duration::from_secs(60), asking)
        .await
        .expect("an end of the wait");
    for answer in <[Answer; 3]>::from(answers_of_held) {
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert_refused(&answer, status, "server_busy", "a held space");
        assert_eq!(answer.headers[header::RETRY_AFTER], "5");
    }
    held.rollback().await.unwrap();
    server.take(&member, &mut log, edit).await;
    server.close().await;
}

/// A statement past its term ends with the code of a cancelled one.
#[tokio::test]
async fn a_read_past_its_term_is_503() {
    let server = TestServer::start(|_| {}).await;
    let pool = &server.database.pool;
    let member = server.session().await;
    let space = server.space(&[&member], &[]).await;
    let base = format!("/v2/spaces/{space}");
    let head = format!("{base}/heads/{}/1", member.device.id);
    for (path, lock) in [
        (page_path(space, START, 500), "LOCK TABLE log_v2.spaces"),
        (head, "LOCK TABLE log_v2.spaces"),
        (format!("{base}/packages"), "LOCK TABLE log_v2.packages"),
        (
            format!("{base}/packages/missing"),
            "LOCK TABLE log_v2.spaces",
        ),
        // The admission.
        (format!("{base}/packages"), "LOCK TABLE log_v2.readers"),
    ] {
        let mut held = pool.begin().await.unwrap();
        sqlx::raw_sql(lock).execute(&mut *held).await.unwrap();
        let cancelling = async {
            somebody_waits(pool).await;
            let cancelled: Vec<bool> = sqlx::query_scalar(
                "SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_all(pool)
            .await
            .unwrap();
            assert_eq!(cancelled, [true]);
        };
        let (answer, ()) = tokio::join!(server.call(&member, "GET", &path, vec![]), cancelling);
        let status = StatusCode::SERVICE_UNAVAILABLE;
        assert_refused(&answer, status, "server_busy", &path);
        assert_eq!(answer.headers[header::RETRY_AFTER], "5", "{path}");
        held.rollback().await.unwrap();
        let answer = server.call(&member, "GET", &path, vec![]).await;
        assert_let_in(&answer, &format!("GET {path}"));
    }
    server.close().await;
}

/// With two of them as many requests as there are connections would wait for
/// each other.
#[tokio::test]
async fn a_request_holds_one_connection() {
    let server = TestServer::start_with(1, |_| {}).await;
    let (owner, removed) = (server.session().await, server.session().await);
    let mut log = server.begin(&owner, &[&removed.device]).await;
    let edit = log.operation(&removed.device);
    server.take(&removed, &mut log, edit.clone()).await;
    let rotation = log.rotation(&owner.device, &[&removed.device]);
    server.take(&owner, &mut log, rotation).await;
    let answer = server.send_entries(&removed, log.space_id, &[&edit]).await;
    assert_eq!(answers(&answer), [accepted(&edit, 2)]);
    let epoch = log.entries[0].hash();
    let gift = (epoch, &owner.device, 1);
    let answer = server.give(&owner, log.space_id, &[gift]).await;
    assert_eq!(outcome(&answer), None);
    let answer = server.ask(&owner, log.space_id, &[epoch]).await;
    assert_eq!(outcome(&answer), None);
    for (method, path, body) in routes(log.space_id, owner.device.id) {
        let answer = server.call(&owner, method, &path, body).await;
        assert_let_in(&answer, &format!("{method} {path}"));
    }
    server.close().await;
}

/// A package to give: its epoch, the device and the mark.
type Gift<'a> = ([u8; 32], &'a Device, u8);

impl TestServer {
    async fn give(&self, session: &Session, space: Uuid, gifts: &[Gift<'_>]) -> Answer {
        let packages = gifts
            .iter()
            .map(|(epoch_manifest, to, mark)| GrantedPackage {
                epoch_manifest: *epoch_manifest,
                to_kind: RecipientKind::Device,
                to: to.certificate_hash,
                package: sealed(*mark),
            });
        let body = encoded(&GrantRequest {
            packages: packages.collect(),
        });
        let path = format!("/v2/spaces/{space}/packages");
        self.call(session, "POST", &path, body).await
    }

    async fn ask(&self, session: &Session, space: Uuid, epochs: &[[u8; 32]]) -> Answer {
        let epochs = epochs.iter().map(|epoch| ByteArray::new(*epoch));
        let body = encoded(&PackageRequest {
            epochs: epochs.collect(),
        });
        let path = format!("/v2/spaces/{space}/packages/request");
        self.call(session, "POST", &path, body).await
    }

    async fn own(&self, session: &Session, space: Uuid) -> Vec<OwnPackage> {
        let path = format!("/v2/spaces/{space}/packages");
        let answer = self.call(session, "GET", &path, vec![]).await;
        assert_let_in(&answer, &path);
        let response: OwnPackagesResponse = rmp_serde::from_slice(&answer.body).expect("packages");
        response.packages
    }

    async fn missing(&self, session: &Session, space: Uuid) -> Vec<MissingPackage> {
        let path = format!("/v2/spaces/{space}/packages/missing");
        let answer = self.call(session, "GET", &path, vec![]).await;
        assert_let_in(&answer, &path);
        let response: MissingPackagesResponse =
            rmp_serde::from_slice(&answer.body).expect("the list");
        response.missing
    }

    /// How many rows the space has in the table of `count`.
    async fn count(&self, space: Uuid, count: &'static str) -> i64 {
        let rows = sqlx::query_scalar(count).bind(space);
        rows.fetch_one(&self.database.pool).await.expect(count)
    }
}

const PACKAGES: &str = "SELECT count(*) FROM log_v2.packages WHERE space_id = $1";
const REQUESTS: &str = "SELECT count(*) FROM log_v2.package_requests WHERE space_id = $1";

/// What a grant or a request came to: the code of a refusal.
fn outcome(answer: &Answer) -> Option<String> {
    assert_let_in(answer, "the outcome");
    let response: OutcomeResponse = rmp_serde::from_slice(&answer.body).expect("an outcome");
    response.refused
}

#[tokio::test]
async fn packages_go_over_http() {
    let server = TestServer::start(|_| {}).await;
    let owner = server.session().await;
    let added = server.session_of(owner.device.sibling(2), true).await;
    let mut log = server.begin(&owner, &[]).await;
    let (space, epoch) = (log.space_id, log.entries[0].hash());
    added.device.publish(&server.database.pool).await;
    log.know(&added.device);
    let joining = log.manifest(&owner.device, |next| {
        add(next, &added.device, Role::Editor);
    });
    server.take(&owner, &mut log, joining).await;
    assert_eq!(server.own(&added, space).await, []);
    let line = |asked| MissingPackage {
        epoch_manifest: epoch,
        to_kind: RecipientKind::Device,
        to: added.device.certificate_hash,
        asked,
    };
    assert_eq!(server.missing(&owner, space).await, [line(false)]);

    let code = |code: ErrorCode| Some(code.as_str().to_owned());
    let stranger = Device::random();
    let answer = server.give(&owner, space, &[(epoch, &stranger, 1)]).await;
    let mismatch = code(ErrorCode::KeyPackageRecipientMismatch);
    assert_eq!(outcome(&answer), mismatch);
    let gifts = [(epoch, &added.device, 1)];
    let answer = server.give(&owner, space, &gifts).await;
    assert_eq!(outcome(&answer), None);
    let own = OwnPackage {
        epoch_manifest: epoch,
        first: sealed(1),
        last: None,
    };
    assert_eq!(server.own(&added, space).await, [own]);
    assert_eq!(server.missing(&owner, space).await, []);

    let answer = server.ask(&added, space, &[[9; 32]]).await;
    assert_eq!(outcome(&answer), code(ErrorCode::LogReferenceUnknown));
    let answer = server.ask(&added, space, &[epoch]).await;
    assert_eq!(outcome(&answer), None);
    assert_eq!(server.missing(&owner, space).await, [line(true)]);
    server.close().await;
}

/// `log_reference_unknown` would tell the device that there is no such epoch.
#[tokio::test]
async fn a_request_for_a_lost_epoch_is_500() {
    let server = TestServer::start(|_| {}).await;
    let owner = server.session().await;
    let mut log = server.begin(&owner, &[]).await;
    for _ in 0..2 {
        let rotation = log.rotation(&owner.device, &[]);
        server.take(&owner, &mut log, rotation).await;
    }
    let (space, epochs) = (log.space_id, log.space.epochs());
    let unknown = Some(ErrorCode::LogReferenceUnknown.as_str().to_owned());
    let answer = server.ask(&owner, space, &[[9; 32]]).await;
    assert_eq!(outcome(&answer), unknown);

    let lose = "DELETE FROM log_v2.entries WHERE space_id = $1 AND space_seq = 2";
    spoil(&server.database.pool, space, lose).await;
    for asked in [&epochs[1..2], &epochs[1..], &[[9; 32]]] {
        let answer = server.ask(&owner, space, asked).await;
        assert_fault(&answer, &format!("{asked:?}"));
    }
    assert_eq!(server.count(space, REQUESTS).await, 0);
    // The whole log is loaded for a refusal only.
    let answer = server.ask(&owner, space, &[epochs[0], epochs[2]]).await;
    assert_eq!(outcome(&answer), None);
    assert_eq!(server.count(space, REQUESTS).await, 2);
    server.close().await;
}

#[tokio::test]
async fn a_second_request_within_a_minute_is_too_soon() {
    let server = TestServer::start(|_| {}).await;
    let pool = &server.database.pool;
    let owner = server.session().await;
    let mut log = server.begin(&owner, &[]).await;
    let rotation = log.rotation(&owner.device, &[]);
    server.take(&owner, &mut log, rotation).await;
    let (space, own) = (log.space_id, &owner.device);
    let [first, second] = log.space.epochs().try_into().unwrap();
    let assert_too_soon = async |what: &str| {
        let answer = server.ask(&owner, space, &[first]).await;
        let status = StatusCode::TOO_MANY_REQUESTS;
        assert_refused(&answer, status, "package_request_too_soon", what);
        assert_eq!(answer.headers[header::RETRY_AFTER], "60", "{what}");
    };
    let age = async |seconds: f64| {
        let done = sqlx::query(
            "UPDATE log_v2.package_requests \
             SET requested_at = requested_at - make_interval(secs => $3) \
             WHERE space_id = $1 AND epoch_manifest = $2",
        )
        .bind(space)
        .bind(&first[..])
        .bind(seconds)
        .execute(pool)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1);
    };
    let asked = async |epochs: &[[u8; 32]]| {
        let answer = server.ask(&owner, space, epochs).await;
        assert_eq!(outcome(&answer), None);
    };

    asked(&[first]).await;
    assert_too_soon("right after").await;
    // A package does not begin the minute again.
    let answer = server.give(&owner, space, &[(first, own, 1)]).await;
    assert_eq!(outcome(&answer), None);
    assert_too_soon("after a package").await;
    assert_eq!(server.missing(&owner, space).await, []);
    age(30.0).await;
    assert_too_soon("half a minute later").await;
    age(31.0).await;
    asked(&[first]).await;
    assert_eq!(server.missing(&owner, space).await.len(), 1);
    assert_too_soon("after the second one").await;
    // One pair of the two may be asked for: the request is taken for it.
    let answer = server.give(&owner, space, &[(first, own, 1)]).await;
    assert_eq!(outcome(&answer), None);
    asked(&[first, second]).await;
    let lines = server.missing(&owner, space).await;
    let epochs: Vec<_> = lines.iter().map(|line| line.epoch_manifest).collect();
    assert_eq!(epochs, [second]);
    server.close().await;
}

#[tokio::test]
async fn the_same_epoch_twice_in_a_request_is_one() {
    let server = TestServer::start(|_| {}).await;
    let owner = server.session().await;
    let log = server.begin(&owner, &[]).await;
    let epoch = log.entries[0].hash();
    let answer = server.ask(&owner, log.space_id, &[epoch; 64]).await;
    assert_eq!(outcome(&answer), None);
    assert_eq!(server.count(log.space_id, REQUESTS).await, 1);
    // A row that is there already is written once too.
    let old = "UPDATE log_v2.package_requests \
               SET requested_at = now() - interval '1 hour' WHERE space_id = $1";
    spoil(&server.database.pool, log.space_id, old).await;
    let answer = server.ask(&owner, log.space_id, &[epoch; 64]).await;
    assert_eq!(outcome(&answer), None);
    assert_eq!(server.count(log.space_id, REQUESTS).await, 1);
    server.close().await;
}

/// A manifest takes the device out while its grant and its request, both let
/// in, wait for the space.
#[tokio::test]
async fn a_removal_ahead_of_the_lock_is_404() {
    let server = TestServer::start(|_| {}).await;
    let pool = &server.database.pool;
    let (owner, removed) = (server.session().await, server.session().await);
    let own = &removed.device;
    let mut log = server.begin(&owner, &[own]).await;
    let (space, epoch) = (log.space_id, log.entries[0].hash());
    let stored = server.count(space, PACKAGES).await;

    let mut held = pool.begin().await.unwrap();
    store::lock(&mut held, space).await.unwrap();
    log.take(log.rotation(&owner.device, &[own]));
    let removing = async {
        all_wait(pool, 2).await;
        seed_in(&mut held, space, &log.entries).await;
        held.commit().await.unwrap();
    };
    let (gifts, epochs) = ([(epoch, own, 1)], [epoch]);
    let (granted, asked, ()) = tokio::join!(
        server.give(&removed, space, &gifts),
        server.ask(&removed, space, &epochs),
        removing,
    );
    let nowhere = server.ask(&removed, Uuid::new_v4(), &[epoch]).await;
    assert_refused(&nowhere, StatusCode::NOT_FOUND, "not_found", "no space");
    let nowhere = without_request_id(nowhere);
    assert_eq!(without_request_id(granted), nowhere);
    assert_eq!(without_request_id(asked), nowhere);
    assert_eq!(server.count(space, PACKAGES).await, stored);
    assert_eq!(server.count(space, REQUESTS).await, 0);
    server.close().await;
}

/// The admission has the 30 s of a read, whatever the connection has.
#[tokio::test]
async fn an_admission_has_the_term_of_a_read() {
    let server = TestServer::start_with(3, |_| {}).await;
    let pool = &server.database.pool;
    let member = server.session().await;
    let space = server.space(&[&member], &[]).await;
    let mut connections = vec![];
    for _ in 0..3 {
        let mut connection = pool.acquire().await.unwrap();
        sqlx::raw_sql("SET statement_timeout = '500ms'")
            .execute(&mut *connection)
            .await
            .unwrap();
        connections.push(connection);
    }
    drop(connections);
    for (method, path, body) in routes(space, member.device.id) {
        if !(path.ends_with("/entries") || path.ends_with("/packages")) {
            continue;
        }
        let mut held = pool.begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE log_v2.readers")
            .execute(&mut *held)
            .await
            .unwrap();
        let releasing = async {
            waits_for(pool, "700 milliseconds").await;
            held.rollback().await.unwrap();
        };
        let (answer, ()) = tokio::join!(server.call(&member, method, &path, body), releasing);
        assert_let_in(&answer, &format!("{method} {path}"));
    }
    server.close().await;
}
