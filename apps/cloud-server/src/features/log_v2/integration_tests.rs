//! The log in PostgreSQL: how a space comes back from it, the lock, and what an
//! accepted request leaves there.

use std::collections::HashSet;

use kamori_crypto::v2::{
    error::ErrorCode,
    identity::DeviceCertificate,
    kdf,
    key_package::PackageFor,
    log::{
        bounds::CHECKPOINT_STATE_MAX_BYTES,
        entry::{self, ChainId, LogEntry, Section},
        manifest::Role,
        server::{AcceptedPackages, ServerSpace},
        transition::CertificateLookup,
    },
};
use sqlx::{PgPool, Postgres, Row, Transaction};
use tracing::instrument::WithSubscriber;
use uuid::Uuid;

use super::{
    append::{self, Answer, Uploaded},
    dto::{
        EntriesPage, Evidence, LoggedEntry, MissingPackage, OwnPackage, RecipientKind, SignedBody,
    },
    packages::{self, RequestRefusal},
    read::{self, ReadRefusal},
    store::{self, Loaded, NAMED_CERTIFICATE, NAMED_IDENTITY},
    test_support::{
        CapturedLog, Device, Log, START, Signed, Stored, TestDatabase, add, all_wait, rehash,
        request_of, sealed, seed, seed_in, somebody_waits, spoil, waits_for, without_devices,
    },
};

async fn load(pool: &PgPool, space_id: Uuid) -> anyhow::Result<Option<Loaded>> {
    store::load(&mut pool.begin().await?, space_id).await
}

/// The error of a space that has rows and does not come back: it names the
/// space, and a code of the core is only text in it.
async fn refused(pool: &PgPool, space_id: Uuid, what: &str) -> String {
    let Err(error) = load(pool, space_id).await else {
        panic!("{what}: the log came back");
    };
    let text = format!("{error:#}");
    assert!(text.contains(&space_id.to_string()), "{what}: {text}");
    assert!(
        !error.chain().any(|cause| cause.is::<ErrorCode>()),
        "{what}: {text}"
    );
    text
}

/// What the core alone says of a log of `entries`.
fn restored(space_id: Uuid, entries: &[Stored]) -> Result<ServerSpace, ErrorCode> {
    let bodies: Vec<&[u8]> = entries.iter().map(|stored| &stored.body[..]).collect();
    let state_limit = CHECKPOINT_STATE_MAX_BYTES;
    ServerSpace::restore(space_id, 1, [0; 32], None, state_limit, &bodies)
}

/// A stored log of a manifest and `operations` by two devices in turn.
async fn stored_log(pool: &PgPool, operations: usize) -> Log {
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[&editor]);
    for at in 0..operations {
        log.take(log.operation([&owner, &editor][at % 2]));
    }
    for device in [&owner, &editor] {
        device.publish(pool).await;
    }
    seed(pool, log.space_id, &log.entries).await;
    log
}

#[tokio::test]
async fn a_seeded_log_comes_back() {
    let database = TestDatabase::create().await;
    let owner = Device::new(1);
    let second = owner.sibling(2);
    let (editor, forked, removed) = (Device::new(3), Device::new(4), Device::new(5));
    let devices = [&owner, &second, &editor, &forked, &removed];
    let mut log = Log::begin(Uuid::new_v4(), &owner, &devices[1..]);
    for device in devices {
        log.take(log.operation(device));
    }
    log.take(log.rotation(&second, &[]));
    log.take(log.operation(&removed));
    log.take(log.rotation(&owner, &[&removed]));

    // Two entries of one place: the first is in the log, the second proves it.
    log.take(log.operation(&forked));
    let (taken, other) = (log.operation(&forked), log.operation(&forked));
    log.take(taken.clone());
    log.take(log.fork_closure(&owner, &forked, (&taken, &other), false));
    log.take(log.checkpoint(&owner));
    log.take(log.operation(&editor));
    log.take(log.manifest(&owner, |_| {}));
    log.take(log.checkpoint(&second));

    let pool = &database.pool;
    for device in devices {
        device.publish(pool).await;
    }
    seed(pool, log.space_id, &log.entries).await;

    let mut tx = pool.begin().await.unwrap();
    let mut loaded = store::load(&mut tx, log.space_id).await.unwrap().unwrap();
    let certificates = store::certificates(&mut tx, log.space_id, &[])
        .await
        .unwrap();
    drop(tx);
    assert_eq!(loaded.head_seq, log.entries.len() as u64);
    assert_eq!(loaded.seq_of.len(), log.entries.len());
    let mut log_hash = [0; 32];
    for (at, stored) in log.entries.iter().enumerate() {
        assert_eq!(loaded.seq_of[&stored.hash()], at as u64 + 1);
        log_hash = kdf::sha256(&[log_hash, stored.hash()].concat());
    }
    assert_eq!(loaded.head_log_hash, log_hash);

    let same = |live: &ServerSpace, loaded: &ServerSpace, after: &str| {
        assert_eq!(
            live.current_manifest(),
            loaded.current_manifest(),
            "{after}"
        );
        assert_eq!(live.epochs(), loaded.epochs(), "{after}");
        for device in devices {
            for chain_segment in 1..=log.entries.len() as u64 {
                let chain = ChainId {
                    device_id: device.id,
                    chain_segment,
                };
                assert_eq!(live.head(&chain), loaded.head(&chain), "{after}: {chain:?}");
            }
        }
    };
    same(&log.space, &loaded.space, "the load");
    assert_eq!(loaded.space.epochs().len(), 3);

    // One request after another; the answers and the spaces stay the same.
    let next = |log: &Log| {
        [
            ("an operation", log.operation(&editor)),
            ("one that was taken", log.entries[1].clone()),
            ("one that was cut", taken.clone()),
            ("one of a device taken out", log.operation(&removed)),
            ("a rotation", log.rotation(&owner, &[&editor])),
        ]
    };
    let mut answers = vec![];
    for (what, stored) in next(&log) {
        let live = stored.offer(&mut log.space, &log.certificates);
        assert_eq!(
            live,
            stored.offer(&mut loaded.space, &certificates),
            "{what}"
        );
        same(&log.space, &loaded.space, what);
        answers.push(live.answers[0].err());
    }
    assert_eq!(
        answers,
        [
            None,
            None,
            Some(ErrorCode::LogAfterCut),
            Some(ErrorCode::LogAuthorNotPermitted),
            // Signed before the operation, it closes the chain below it.
            Some(ErrorCode::CutStale),
        ]
    );
    let rotation = log.rotation(&owner, &[&editor]);
    let live = rotation.offer(&mut log.space, &log.certificates);
    assert_eq!(live.answers, [Ok(rotation.entry_ref())]);
    assert_eq!(live, rotation.offer(&mut loaded.space, &certificates));
    same(&log.space, &loaded.space, "the last rotation");
    database.close().await;
}

/// The `space_seq` of the manifest, then the entry: its hash, body, signature.
type EvidenceRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);

/// The rows beside the entries: what the routes ask the database itself.
#[tokio::test]
async fn a_seed_writes_what_accepting_would() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[&editor]);
    let (taken, other) = (log.operation(&editor), log.operation(&editor));
    log.take(taken.clone());
    log.take(log.fork_closure(&owner, &editor, (&taken, &other), false));
    log.take(log.manifest(&owner, |_| {}));
    seed(pool, log.space_id, &log.entries).await;

    let taken: Vec<bool> = sqlx::query_scalar(
        "SELECT op_taken FROM log_v2.entries WHERE space_id = $1 ORDER BY space_seq",
    )
    .bind(log.space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(taken, [true, false, true, true]);
    let evidence: Vec<EvidenceRow> = sqlx::query_as(
        "SELECT space_seq, entry_hash, body, signature FROM log_v2.evidence WHERE space_id = $1",
    )
    .bind(log.space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let hash = other.hash().to_vec();
    assert_eq!(evidence, [(3, hash, other.body, other.signature)]);
    let mut readers: Vec<(Uuid, Option<i64>)> =
        sqlx::query_as("SELECT device_id, last_seq FROM log_v2.readers WHERE space_id = $1")
            .bind(log.space_id)
            .fetch_all(pool)
            .await
            .unwrap();
    readers.sort();
    // Taken out by the third entry, not by the manifest after it.
    assert_eq!(readers, [(owner.id, None), (editor.id, Some(3))]);
    let named: Vec<(i16, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT kind, hash, space_seq FROM log_v2.named WHERE space_id = $1 ORDER BY 1, 2",
    )
    .bind(log.space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let mut expected: Vec<(i16, Vec<u8>, i64)> = [&owner, &editor]
        .iter()
        .flat_map(|device| {
            [
                (NAMED_IDENTITY, device.account.to_vec(), 1),
                (NAMED_CERTIFICATE, device.certificate_hash.to_vec(), 1),
            ]
        })
        .collect();
    expected.sort();
    assert_eq!(named, expected);
    database.close().await;
}

/// The last entry of a chain, from the middle of the log: nothing after it
/// names it, so the core does not miss it.
#[tokio::test]
async fn a_log_with_a_hole_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[&editor]);
    log.take(log.operation(&owner));
    log.take(log.operation(&editor));
    log.take(log.operation(&owner));
    log.take(log.operation(&owner));
    seed(pool, log.space_id, &log.entries).await;
    assert!(load(pool, log.space_id).await.unwrap().is_some());

    let mut without = log.entries.clone();
    without.remove(2);
    restored(log.space_id, &without).expect("the core sees no hole");
    let hole = "DELETE FROM log_v2.entries WHERE space_id = $1 AND space_seq = 3";
    spoil(pool, log.space_id, hole).await;
    refused(pool, log.space_id, "a hole").await;
    rehash(pool, log.space_id).await;
    refused(pool, log.space_id, "a hole under right hashes").await;
    // Now only the numbers show it.
    let head = "UPDATE log_v2.spaces SET head_seq = 4 WHERE space_id = $1";
    spoil(pool, log.space_id, head).await;
    refused(pool, log.space_id, "a hole under a right count").await;
    database.close().await;
}

#[tokio::test]
async fn a_log_without_its_tail_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let log = stored_log(pool, 3).await;
    let tail = "DELETE FROM log_v2.entries WHERE space_id = $1 AND space_seq = 4";
    spoil(pool, log.space_id, tail).await;
    restored(log.space_id, &log.entries[..3]).expect("the core sees no lost tail");
    refused(pool, log.space_id, "no tail").await;
    // Now only `head_seq` shows it.
    rehash(pool, log.space_id).await;
    let error = refused(pool, log.space_id, "no tail under right hashes").await;
    assert!(error.contains("head_seq"), "{error}");

    // Nor may the head stay behind the log.
    let log = stored_log(pool, 3).await;
    let head = "UPDATE log_v2.spaces SET head_seq = 3 WHERE space_id = $1";
    spoil(pool, log.space_id, head).await;
    refused(pool, log.space_id, "a head behind").await;
    database.close().await;
}

#[tokio::test]
async fn a_log_with_another_last_hash_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    for statement in [
        "UPDATE log_v2.spaces SET head_log_hash = sha256('other') WHERE space_id = $1",
        "UPDATE log_v2.entries SET log_hash = sha256('other') WHERE space_id = $1 AND space_seq = 2",
        "UPDATE log_v2.entries SET log_hash = sha256('other') WHERE space_id = $1 AND space_seq = 4",
    ] {
        let log = stored_log(pool, 3).await;
        spoil(pool, log.space_id, statement).await;
        let error = refused(pool, log.space_id, statement).await;
        assert!(error.contains("log_hash"), "{error}");
    }
    // Both alike: still not those of the bodies.
    let log = stored_log(pool, 3).await;
    for statement in [
        "UPDATE log_v2.entries SET log_hash = sha256('other') WHERE space_id = $1 AND space_seq = 4",
        "UPDATE log_v2.spaces SET head_log_hash = sha256('other') WHERE space_id = $1",
    ] {
        spoil(pool, log.space_id, statement).await;
    }
    refused(pool, log.space_id, "both last hashes").await;
    database.close().await;
}

#[tokio::test]
async fn a_spoiled_body_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let set = "UPDATE log_v2.entries SET body = $2 WHERE space_id = $1 AND space_seq = 4";
    let spoil_last = async |space_id: Uuid, body: &[u8]| {
        let query = sqlx::query(set).bind(space_id).bind(body);
        assert_eq!(query.execute(pool).await.unwrap().rows_affected(), 1);
    };

    // Another nonce: a body as good as the first one to the core.
    let mut log = stored_log(pool, 3).await;
    let mut entry = log.entries[3].entry();
    let Section::Ordinary(section) = &mut entry.section else {
        panic!("an operation");
    };
    section.nonce = [5; 24];
    log.entries[3].body = entry.encode().unwrap();
    restored(log.space_id, &log.entries).expect("the core sees no other body");
    spoil_last(log.space_id, &log.entries[3].body).await;
    let error = refused(pool, log.space_id, "another nonce").await;
    assert!(error.contains("log_hash"), "{error}");

    // The body is right, the hash the answers are looked up by is not.
    let log = stored_log(pool, 3).await;
    let hash = "UPDATE log_v2.entries SET entry_hash = sha256('other') \
                WHERE space_id = $1 AND space_seq = 2";
    spoil(pool, log.space_id, hash).await;
    let error = refused(pool, log.space_id, "another entry_hash").await;
    assert!(error.contains("entry_hash"), "{error}");

    // One the core refuses, under right hashes.
    let log = stored_log(pool, 3).await;
    spoil_last(log.space_id, &log.entries[3].body[1..]).await;
    refused(pool, log.space_id, "a torn body").await;
    rehash(pool, log.space_id).await;
    let error = refused(pool, log.space_id, "a torn body under right hashes").await;
    let Err(code) = restored(
        log.space_id,
        &[Stored {
            body: log.entries[3].body[1..].to_vec(),
            ..log.entries[3].clone()
        }],
    ) else {
        panic!("a torn body");
    };
    assert!(error.contains(code.as_str()), "{error}");
    database.close().await;
}

#[tokio::test]
async fn a_spoiled_certificate_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let log = stored_log(pool, 1).await;
    let (owner, stranger) = (Device::new(1), Device::new(7));
    stranger.publish(pool).await;
    let read = async |also: &[[u8; 32]]| {
        store::certificates(&mut pool.begin().await.unwrap(), log.space_id, also).await
    };

    let found = read(&[]).await.unwrap();
    for hash in log.certificates.0.keys() {
        assert_eq!(found.certificate(hash), log.certificates.certificate(hash));
    }
    assert_eq!(found.0.len(), 2, "only those the log names");
    let unknown = [9; 32];
    let also = [stranger.certificate_hash, owner.certificate_hash, unknown];
    let found = read(&also).await.unwrap();
    assert_eq!(found.0.len(), 3);
    assert!(found.certificate(&stranger.certificate_hash).is_some());
    assert!(found.certificate(&unknown).is_none());

    for body in [
        "(SELECT body FROM log_v2.certificates WHERE hash = $2)",
        "substr(body, 2)",
    ] {
        let statement = format!(
            "WITH given AS (SELECT $2::bytea) \
             UPDATE log_v2.certificates SET body = {body} WHERE hash = $1"
        );
        let done = sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(&owner.certificate_hash[..])
            .bind(&stranger.certificate_hash[..])
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
        let Err(error) = read(&[]).await else {
            panic!("{body}: the certificate came back");
        };
        let text = format!("{error:#}");
        assert!(text.contains(&log.space_id.to_string()), "{text}");
        assert!(
            text.contains(&hex::encode(owner.certificate_hash)),
            "{text}"
        );
        assert!(
            !error.chain().any(|cause| cause.is::<ErrorCode>()),
            "{text}"
        );
    }
    database.close().await;
}

/// The core would answer `log_reference_unknown`, as if the request were wrong.
#[tokio::test]
async fn a_lost_certificate_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, second, stranger) = (Device::new(1), Device::new(2), Device::new(7));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[]);
    log.know(&second);
    // A member without devices, whose identity nobody checks, has the hash of a
    // certificate that comes later.
    log.take(log.manifest(&owner, |next| {
        next.members
            .push(without_devices(second.certificate_hash, Role::Reader));
        next.members.sort_by_key(|m| m.account_identity_hash);
        log.open_epoch(next);
    }));
    let identity_only = log.entries.len();
    log.take(log.manifest(&owner, |next| {
        add(next, &second, Role::Editor);
        log.open_epoch(next);
    }));
    let read = async |also: &[[u8; 32]]| {
        store::certificates(&mut pool.begin().await.unwrap(), log.space_id, also).await
    };

    owner.publish(pool).await;
    seed(pool, log.space_id, &log.entries[..identity_only]).await;
    // An identity is not missed, nor what only the request names.
    let also = [second.certificate_hash, stranger.certificate_hash];
    assert_eq!(read(&also).await.unwrap().0.len(), 1);

    seed(pool, log.space_id, &log.entries).await;
    for also in [&[][..], &also[..]] {
        let Err(error) = read(also).await else {
            panic!("a lost certificate is not missed");
        };
        let text = format!("{error:#}");
        for part in [
            log.space_id.to_string(),
            hex::encode(second.certificate_hash),
        ] {
            assert!(text.contains(&part), "{text}");
        }
        assert!(
            !text.contains(&hex::encode(stranger.certificate_hash)),
            "{text}"
        );
    }
    second.publish(pool).await;
    assert_eq!(read(&also).await.unwrap().0.len(), 2);
    database.close().await;
}

#[tokio::test]
async fn an_unknown_space_is_none() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    stored_log(pool, 1).await;
    let space_id = Uuid::new_v4();
    assert!(load(pool, space_id).await.unwrap().is_none());
    // Its row alone is a space before its first entry.
    let mut tx = pool.begin().await.unwrap();
    store::lock(&mut tx, space_id).await.unwrap();
    let loaded = store::load(&mut tx, space_id).await.unwrap().unwrap();
    assert_eq!((loaded.head_seq, loaded.head_log_hash), (0, [0; 32]));
    assert!(loaded.seq_of.is_empty());
    assert!(loaded.space.current_manifest().is_none());
    tx.rollback().await.unwrap();
    assert!(load(pool, space_id).await.unwrap().is_none());
    database.close().await;
}

/// Takes the lock beside a writer that holds it, and gives the number of
/// entries seen after the wait.
async fn seen_after(pool: &PgPool, log: &Log, stored: usize) -> u64 {
    let space_id = log.space_id;
    let mut first = pool.begin().await.unwrap();
    store::lock(&mut first, space_id).await.unwrap();
    let second = tokio::spawn({
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await?;
            store::lock(&mut tx, space_id).await?;
            store::load(&mut tx, space_id).await
        }
    });
    somebody_waits(pool).await;
    assert!(!second.is_finished());
    seed_in(&mut first, space_id, &log.entries[..stored]).await;
    first.commit().await.unwrap();
    let loaded = second.await.unwrap().expect("the second lock");
    loaded.expect("the space").head_seq
}

#[tokio::test]
async fn two_locks_of_a_new_space_go_one_by_one() {
    let database = TestDatabase::create().await;
    let owner = Device::new(1);
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[]);
    log.take(log.operation(&owner));
    log.take(log.operation(&owner));
    assert_eq!(seen_after(&database.pool, &log, 2).await, 2);
    // The same for a space that is there: another statement waits.
    assert_eq!(seen_after(&database.pool, &log, 3).await, 3);
    database.close().await;
}

#[tokio::test]
async fn a_lock_has_its_terms() {
    let database = TestDatabase::create().await;
    let mut connection = database.pool.acquire().await.unwrap();
    let mut terms = vec![];
    for locked in [false, true, false] {
        let mut tx = sqlx::Connection::begin(&mut *connection).await.unwrap();
        if locked {
            store::lock(&mut tx, Uuid::new_v4()).await.unwrap();
        }
        let mut shown = vec![];
        for term in ["SHOW lock_timeout", "SHOW statement_timeout"] {
            let row = sqlx::query(term).fetch_one(&mut *tx).await.unwrap();
            shown.push(row.get::<String, _>(0));
        }
        terms.push(shown);
        tx.commit().await.unwrap();
    }
    assert_eq!(terms[1], ["5s", "30s"]);
    assert_ne!(terms[0], terms[1]);
    assert_eq!(terms[0], terms[2]);
    drop(connection);
    database.close().await;
}

/// A read takes no row lock, but one on a table holds it up all the same, and
/// its connection with it.
#[tokio::test]
async fn a_read_has_its_terms() {
    let database = TestDatabase::create_with(3).await;
    let pool = &database.pool;
    let show = async |tx: &mut Transaction<'_, Postgres>, term: &'static str| -> String {
        sqlx::query_scalar(term).fetch_one(&mut **tx).await.unwrap()
    };
    // Every connection has a shorter term of its own, which a read is to outlive.
    let mut connections = vec![];
    for _ in 0..3 {
        let mut connection = pool.acquire().await.unwrap();
        sqlx::raw_sql("SET statement_timeout = '200ms'")
            .execute(&mut *connection)
            .await
            .unwrap();
        connections.push(connection);
    }
    drop(connections);
    let mut tx = store::begin_read(pool).await.unwrap();
    for (term, expected) in [
        ("SHOW statement_timeout", "30s"),
        ("SHOW transaction_isolation", "repeatable read"),
        ("SHOW transaction_read_only", "on"),
    ] {
        assert_eq!(show(&mut tx, term).await, expected);
    }
    tx.rollback().await.unwrap();

    let removed = Device::new(2);
    let (log, stored) = before_a_removal(pool, &removed).await;
    for read in Read::ALL {
        let mut held = pool.begin().await.unwrap();
        // The term of a read goes with its transaction.
        assert_eq!(show(&mut held, "SHOW statement_timeout").await, "200ms");
        read.hold_up(&mut held).await;
        let reading = tokio::spawn(assert_read_before_the_removal(
            pool.clone(),
            (log.space_id, removed.id),
            log.entries[0].clone(),
            stored,
            read,
        ));
        waits_for(pool, "300 milliseconds").await;
        held.rollback().await.unwrap();
        reading.await.expect("the read");
    }
    database.close().await;
}

/// The code of a failed query decides between 503 and 500.
#[tokio::test]
async fn a_failed_query_keeps_its_cause() {
    let database = TestDatabase::create().await;
    let space_id = Uuid::new_v4();
    sqlx::raw_sql("DROP SCHEMA log_v2 CASCADE")
        .execute(&database.pool)
        .await
        .unwrap();
    let begin = async || database.pool.begin().await.unwrap();
    let chain = ChainId {
        device_id: space_id,
        chain_segment: 1,
    };
    for (what, error) in [
        (
            "load",
            store::load(&mut begin().await, space_id).await.err(),
        ),
        (
            "lock",
            store::lock(&mut begin().await, space_id).await.err(),
        ),
        (
            "certificates",
            store::certificates(&mut begin().await, space_id, &[])
                .await
                .err(),
        ),
        (
            "page",
            read::page(&database.pool, space_id, space_id, 0, [0; 32], 1)
                .await
                .err(),
        ),
        (
            "head",
            read::head(&database.pool, space_id, space_id, chain)
                .await
                .err(),
        ),
        (
            "grant",
            packages::grant(&database.pool, space_id, space_id, vec![])
                .await
                .err(),
        ),
        (
            "own",
            packages::own(&database.pool, space_id, space_id)
                .await
                .err(),
        ),
        (
            "missing",
            packages::missing(&database.pool, space_id, space_id)
                .await
                .err(),
        ),
        (
            "request",
            packages::request(&database.pool, space_id, space_id, &[[0; 32]])
                .await
                .err(),
        ),
    ] {
        let error = error.expect(what);
        assert!(
            format!("{error:#}").contains(&space_id.to_string()),
            "{what}"
        );
        let code = error.chain().find_map(|cause| {
            let cause = cause.downcast_ref::<sqlx::Error>()?;
            Some(cause.as_database_error()?.code()?.into_owned())
        });
        assert_eq!(code.as_deref(), Some("42P01"), "{what}: {error:#}");
    }
    database.close().await;
}

/// The answers to one request of `entries`, sent by the device that signed the
/// first.
pub(super) async fn sent(pool: &PgPool, entries: &[&Stored]) -> Vec<Answer> {
    let (batch, uploaded) = request_of(entries);
    let first = entries[0].entry();
    append::append(pool, first.space_id, first.chain.device_id, batch, uploaded)
        .await
        .expect("the append")
        .expect("the space")
}

pub(super) fn accepted(stored: &Stored, space_seq: u64) -> Answer {
    Answer::Accepted {
        entry_hash: stored.hash(),
        space_seq,
    }
}

/// A space of `owner` and `others` whose genesis was accepted.
pub(super) async fn begun(pool: &PgPool, owner: &Device, others: &[&Device]) -> Log {
    let log = Log::begin(Uuid::new_v4(), owner, others);
    for device in [owner].iter().chain(others) {
        device.publish(pool).await;
    }
    let genesis = &log.entries[0];
    assert_eq!(sent(pool, &[genesis]).await, [accepted(genesis, 1)]);
    log
}

/// The rows of the space in `table`, each with the transaction that wrote it if
/// `written` asks for it.
async fn rows(pool: &PgPool, space_id: Uuid, table: &str, written: bool) -> Vec<String> {
    let xmin = if written { "t.xmin || ' ' || " } else { "" };
    let query = format!(
        "SELECT {xmin}to_jsonb(t)::text FROM log_v2.{table} t WHERE space_id = $1 ORDER BY 1"
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(space_id)
        .fetch_all(pool)
        .await
        .expect(table)
}

/// Everything the space has in the database, and who wrote it.
async fn everything(pool: &PgPool, space_id: Uuid) -> Vec<Vec<String>> {
    let mut all = vec![];
    for table in [
        "spaces",
        "entries",
        "readers",
        "named",
        "evidence",
        "packages",
        "package_requests",
    ] {
        all.push(rows(pool, space_id, table, true).await);
    }
    all
}

/// An entry as `entries` has it: its `space_seq`, `log_hash`, `entry_hash`,
/// body, signature and ciphertext.
type EntryRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// A package: its epoch, kind, recipient, slot, issuer and bytes.
type PackageRow = (Vec<u8>, i16, Vec<u8>, i16, Uuid, Vec<u8>);

/// The packages of the space are those of `opening`, each in the first place.
async fn assert_packages_of(pool: &PgPool, opening: &[&Stored]) {
    let mut expected: Vec<PackageRow> = vec![];
    for stored in opening {
        let author = stored.entry().chain.device_id;
        for (to, package) in stored.request().0.packages {
            let (kind, to) = match to {
                PackageFor::Device(hash) => (1, hash),
                PackageFor::Recovery(hash) => (2, hash),
            };
            let epoch = stored.hash().to_vec();
            expected.push((epoch, kind, to.to_vec(), 1, author, package));
        }
    }
    expected.sort();
    let mut stored: Vec<PackageRow> = sqlx::query_as(
        "SELECT epoch_manifest, to_kind, to_hash, slot, issuer, package \
         FROM log_v2.packages WHERE space_id = $1",
    )
    .bind(opening[0].entry().space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    stored.sort();
    assert!(!expected.is_empty());
    assert_eq!(stored, expected);
}

#[tokio::test]
async fn a_space_begins_and_goes_on() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&editor]).await;
    for _ in 0..3 {
        log.take(log.operation(&owner));
    }
    let edits: Vec<&Stored> = log.entries[1..].iter().collect();
    let numbers = [
        accepted(edits[0], 2),
        accepted(edits[1], 3),
        accepted(edits[2], 4),
    ];
    assert_eq!(sent(pool, &edits).await, numbers);
    log.take(log.manifest(&owner, |_| {}));
    let manifest = &log.entries[4];
    assert_eq!(sent(pool, &[manifest]).await, [accepted(manifest, 5)]);

    let stored: Vec<EntryRow> = sqlx::query_as(
        "SELECT space_seq, log_hash, entry_hash, body, signature, ciphertext \
         FROM log_v2.entries WHERE space_id = $1 ORDER BY space_seq",
    )
    .bind(log.space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let mut log_hash = [0; 32];
    let expected = log.entries.iter().zip(1..).map(|(entry, space_seq)| {
        log_hash = kdf::sha256(&[log_hash, entry.hash()].concat());
        let Stored {
            body,
            signature,
            ciphertext,
            ..
        } = entry.clone();
        let entry_hash = entry.hash().to_vec();
        (
            space_seq,
            log_hash.to_vec(),
            entry_hash,
            body,
            signature,
            ciphertext,
        )
    });
    assert_eq!(stored, expected.collect::<Vec<EntryRow>>());
    let head: (i64, Vec<u8>) =
        sqlx::query_as("SELECT head_seq, head_log_hash FROM log_v2.spaces WHERE space_id = $1")
            .bind(log.space_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(head, (5, log_hash.to_vec()));
    // The last manifest opens no epoch.
    assert_packages_of(pool, &[&log.entries[0]]).await;
    assert!(load(pool, log.space_id).await.unwrap().is_some());
    database.close().await;
}

#[tokio::test]
async fn the_same_bytes_answer_the_same_and_store_nothing() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    log.take(log.operation(&owner));
    log.take(log.operation(&owner));
    log.take(log.rotation(&owner, &[]));
    let (genesis, edits) = (&log.entries[0], [&log.entries[1], &log.entries[2]]);
    let rotation = &log.entries[3];
    sent(pool, &edits).await;
    sent(pool, &[rotation]).await;
    let before = everything(pool, log.space_id).await;

    let again = [accepted(edits[0], 2), accepted(edits[1], 3)];
    assert_eq!(sent(pool, &edits).await, again);
    assert_eq!(sent(pool, &[genesis]).await, [accepted(genesis, 1)]);
    assert_eq!(sent(pool, &[rotation]).await, [accepted(rotation, 4)]);
    // Packages beside the same entry are not those that came with it.
    let (mut batch, uploaded) = rotation.request();
    for (_, package) in &mut batch.packages {
        package.fill(9);
    }
    let answers = append::append(pool, log.space_id, owner.id, batch, uploaded).await;
    assert_eq!(answers.unwrap().unwrap(), [accepted(rotation, 4)]);
    assert_eq!(everything(pool, log.space_id).await, before);
    database.close().await;
}

#[tokio::test]
async fn the_same_entry_twice_in_a_request_is_stored_once() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    log.take(log.operation(&owner));
    log.take(log.operation(&owner));
    let (twice, next) = (&log.entries[1], &log.entries[2]);
    assert_eq!(
        sent(pool, &[twice, twice, next]).await,
        [accepted(twice, 2), accepted(twice, 2), accepted(next, 3)]
    );
    assert_eq!(load(pool, log.space_id).await.unwrap().unwrap().head_seq, 3);
    database.close().await;
}

#[tokio::test]
async fn a_refused_batch_keeps_its_good_start() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    // Of a place the first operation takes.
    let late = log.operation(&owner);
    for _ in 0..4 {
        log.take(log.operation(&owner));
    }
    let [_, first, second, third, fourth] = &log.entries[..] else {
        panic!("a genesis and four operations");
    };
    assert_eq!(
        sent(pool, &[first, second, &late, third, fourth]).await,
        [
            accepted(first, 2),
            accepted(second, 3),
            Answer::Refused(ErrorCode::LogChainMismatch),
        ]
    );
    let loaded = load(pool, log.space_id).await.unwrap().unwrap();
    assert_eq!(loaded.head_seq, 3);
    assert_eq!(sent(pool, &[third]).await, [accepted(third, 4)]);
    database.close().await;
}

/// Of a checkpoint and the close behind it the core refuses each; one refusal
/// is the last answer all the same.
#[tokio::test]
async fn a_checkpoint_with_a_close_is_refused_once() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    log.take(log.operation(&owner));
    log.take(log.checkpoint(&owner));
    let (edit, checkpoint) = (&log.entries[1], &log.entries[2]);
    let close = log.generation_close(&owner);
    assert_eq!(
        sent(pool, &[edit, checkpoint, &close]).await,
        [
            accepted(edit, 2),
            Answer::Refused(ErrorCode::CheckpointMismatch),
        ]
    );
    assert_eq!(rows(pool, log.space_id, "entries", false).await.len(), 2);
    // The checkpoint alone is a good one.
    assert_eq!(sent(pool, &[checkpoint]).await, [accepted(checkpoint, 3)]);
    database.close().await;
}

#[tokio::test]
async fn a_refused_genesis_leaves_no_space() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    owner.publish(pool).await;
    let log = Log::begin(Uuid::new_v4(), &owner, &[]);
    let genesis = &log.entries[0];
    let mut forged = genesis.clone();
    *forged.signature.last_mut().unwrap() ^= 1;
    let refused = [Answer::Refused(ErrorCode::SignatureInvalid)];
    assert_eq!(sent(pool, &[&forged]).await, refused);
    // Its first epoch needs packages too.
    let (mut batch, uploaded) = genesis.request();
    batch.packages.clear();
    let answers = append::append(pool, log.space_id, owner.id, batch, uploaded).await;
    let refused = [Answer::Refused(ErrorCode::KeyPackageRecipientMismatch)];
    assert_eq!(answers.unwrap().unwrap(), refused);
    assert!(load(pool, log.space_id).await.unwrap().is_none());

    assert_eq!(sent(pool, &[genesis]).await, [accepted(genesis, 1)]);
    database.close().await;
}

#[tokio::test]
async fn the_op_ids_of_two_devices_may_be_the_same() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&editor]).await;
    log.take(log.operation(&owner));
    let op_id = log.entries[1].entry().op_id;
    log.take(log.operation_with(&editor, |entry| entry.op_id = op_id));
    assert_eq!(
        sent(pool, &[&log.entries[1]]).await,
        [accepted(&log.entries[1], 2)]
    );
    assert_eq!(
        sent(pool, &[&log.entries[2]]).await,
        [accepted(&log.entries[2], 3)]
    );
    // Of one device they may not.
    let again = log.operation_with(&editor, |entry| entry.op_id = op_id);
    let refused = [Answer::Refused(ErrorCode::LogOpIdConflict)];
    assert_eq!(sent(pool, &[&again]).await, refused);
    database.close().await;
}

#[tokio::test]
async fn a_missing_ciphertext_is_an_unknown_reference() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    log.take(log.operation(&owner));
    let edit = &log.entries[1];
    let before = everything(pool, log.space_id).await;
    for ciphertext in [None, Some(vec![1; 64])] {
        let without = Stored {
            ciphertext,
            ..edit.clone()
        };
        let refused = [Answer::Refused(ErrorCode::LogReferenceUnknown)];
        assert_eq!(sent(pool, &[&without]).await, refused);
    }
    assert_eq!(everything(pool, log.space_id).await, before);
    assert_eq!(sent(pool, &[edit]).await, [accepted(edit, 2)]);
    database.close().await;
}

#[tokio::test]
async fn a_ciphertext_of_another_length_is_refused() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    let refused = [Answer::Refused(ErrorCode::OuterFieldMismatch)];
    // The entry says another length than its ciphertext has.
    let longer = log.operation_with(&owner, |entry| {
        let Section::Ordinary(section) = &mut entry.section else {
            panic!("an operation");
        };
        section.ciphertext_len += 1;
    });
    assert_eq!(sent(pool, &[&longer]).await, refused);
    log.take(log.operation(&owner));
    let edit = &log.entries[1];
    let sha256 = kdf::sha256(edit.ciphertext.as_ref().unwrap());
    for (length, expected) in [(65, refused), (64, [accepted(edit, 2)])] {
        let uploaded = Uploaded::claimed(&[(sha256, length)]);
        let (batch, _) = edit.request();
        let answers = append::append(pool, log.space_id, owner.id, batch, uploaded).await;
        assert_eq!(answers.unwrap().unwrap(), expected, "{length}");
    }
    database.close().await;
}

#[tokio::test]
async fn packages_beside_two_entries_are_refused_whole() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    log.take(log.operation(&owner));
    log.take(log.rotation(&owner, &[]));
    let before = everything(pool, log.space_id).await;
    let refused = [Answer::Refused(ErrorCode::KeyPackageRecipientMismatch)];
    let both = [&log.entries[1], &log.entries[2]];
    assert_eq!(sent(pool, &both).await, refused);
    assert_eq!(everything(pool, log.space_id).await, before);
    database.close().await;
}

/// The table of the packages is away for one request: the epoch would open
/// with a key that nobody can get.
#[tokio::test]
async fn packages_come_with_their_manifest_or_not_at_all() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&editor]).await;
    log.take(log.rotation(&owner, &[]));
    let rotation = &log.entries[1];
    let before = everything(pool, log.space_id).await;

    let rename = async |statement: &'static str| {
        sqlx::raw_sql(statement)
            .execute(pool)
            .await
            .expect(statement);
    };
    rename("ALTER TABLE log_v2.packages RENAME TO away").await;
    let (batch, uploaded) = rotation.request();
    let answers = append::append(pool, log.space_id, owner.id, batch, uploaded).await;
    let error = answers.expect_err("no place for the packages");
    assert!(
        format!("{error:#}").contains(&log.space_id.to_string()),
        "{error:#}"
    );
    rename("ALTER TABLE log_v2.away RENAME TO packages").await;
    assert_eq!(everything(pool, log.space_id).await, before);

    assert_eq!(sent(pool, &[rotation]).await, [accepted(rotation, 2)]);
    assert_packages_of(pool, &[&log.entries[0], rotation]).await;
    database.close().await;
}

/// The kind of a package, its place, first byte and issuer.
type Place = (i16, i16, i16, Uuid);

#[tokio::test]
async fn the_first_package_stays_and_the_last_is_replaced() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, second) = (Device::new(1), Device::new(2));
    let log = begun(pool, &owner, &[]).await;
    let epoch_manifest = [5; 32];
    // An identity may have the hash of a certificate: another recipient.
    let hash = [6; 32];
    let beside = begun(pool, &owner, &[]).await;
    let request = "INSERT INTO log_v2.package_requests VALUES ($1, sha256('other'), $2, now(), true), \
                   ($1, $3, $2, now(), true), ($1, $3, sha256('other'), now(), true), \
                   ($4, $3, $2, now(), true)";
    sqlx::query(request)
        .bind(log.space_id)
        .bind(&hash[..])
        .bind(&epoch_manifest[..])
        .bind(beside.space_id)
        .execute(pool)
        .await
        .unwrap();
    let given = async |to: PackageFor, byte: u8, issuer: &Device| {
        let accepted = AcceptedPackages {
            epoch_manifest,
            issuer: issuer.id,
            packages: vec![(to, vec![byte; 3])],
        };
        let mut tx = pool.begin().await.unwrap();
        store::put_packages(&mut tx, log.space_id, &accepted)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let open: i64 =
            sqlx::query_scalar("SELECT count(*) FROM log_v2.package_requests WHERE open")
                .fetch_one(pool)
                .await
                .unwrap();
        open
    };
    assert_eq!(given(PackageFor::Recovery(hash), 1, &owner).await, 4);
    // Of the four requests one is of this space, this epoch and this device.
    assert_eq!(given(PackageFor::Device(hash), 2, &owner).await, 3);
    assert_eq!(given(PackageFor::Device(hash), 3, &owner).await, 3);
    assert_eq!(given(PackageFor::Device(hash), 4, &second).await, 3);

    let stored: Vec<Place> = sqlx::query_as(
        "SELECT to_kind, slot, get_byte(package, 0)::smallint, issuer FROM log_v2.packages \
         WHERE epoch_manifest = $1 ORDER BY 1, 2",
    )
    .bind(&epoch_manifest[..])
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        stored,
        [
            (1, 1, 2, owner.id),
            (1, 2, 4, second.id),
            (2, 1, 1, owner.id)
        ]
    );
    database.close().await;
}

/// `op_taken` of each entry of the space, in the order of the log.
async fn op_taken(pool: &PgPool, space_id: Uuid) -> Vec<bool> {
    sqlx::query_scalar("SELECT op_taken FROM log_v2.entries WHERE space_id = $1 ORDER BY space_seq")
        .bind(space_id)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Sends the entries of `log` past the first `from`, each alone.
async fn send_from(pool: &PgPool, log: &Log, from: usize) {
    for (stored, space_seq) in log.entries.iter().zip(1..).skip(from) {
        assert_eq!(sent(pool, &[stored]).await, [accepted(stored, space_seq)]);
    }
}

#[tokio::test]
async fn a_closure_frees_the_op_ids_past_it() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, forked) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&forked]).await;
    log.take(log.operation(&forked));
    let (taken, other) = (log.operation(&forked), log.operation(&forked));
    log.take(taken.clone());
    log.take(log.operation(&forked));
    log.take(log.fork_closure(&owner, &forked, (&taken, &other), true));
    // The author sends what was cut again, in its new chain.
    for cut in [2, 3] {
        let op_id = log.entries[cut].entry().op_id;
        log.take(log.operation_with(&forked, |entry| entry.op_id = op_id));
    }
    send_from(pool, &log, 1).await;
    let freed = [true, true, false, false, true, true, true];
    assert_eq!(op_taken(pool, log.space_id).await, freed);
    // Nothing of the chain below the closure is freed.
    let op_id = log.entries[1].entry().op_id;
    let kept = log.operation_with(&forked, |entry| entry.op_id = op_id);
    let refused = [Answer::Refused(ErrorCode::LogOpIdConflict)];
    assert_eq!(sent(pool, &[&kept]).await, refused);
    database.close().await;
}

/// The answers of the core do not show it: only the column does.
#[tokio::test]
async fn a_carried_closure_frees_nothing() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let (second, editor) = (owner.sibling(2), Device::new(3));
    let mut log = begun(pool, &owner, &[&second, &editor]).await;
    log.take(log.operation(&second));
    // The device closes its own chain, and the next manifest carries it over: in
    // the same request, in another one, beside a closure of its own.
    log.take(log.reopening(&second, &second));
    log.take(log.manifest(&second, |_| {}));
    log.take(log.manifest(&owner, |_| {}));
    log.take(log.rotation(&owner, &[&editor]));
    let closures = log.entries[2..].iter().map(|stored| {
        let Section::Manifest(manifest) = stored.entry().section else {
            panic!("a manifest");
        };
        manifest.closed_chains.len()
    });
    assert_eq!(closures.collect::<Vec<_>>(), [1, 1, 1, 2]);

    let [_, edit, closing, carrying, ..] = &log.entries[..] else {
        panic!("six entries");
    };
    let numbers = [
        accepted(edit, 2),
        accepted(closing, 3),
        accepted(carrying, 4),
    ];
    assert_eq!(sent(pool, &[edit, closing, carrying]).await, numbers);
    assert_eq!(op_taken(pool, log.space_id).await, [true; 4]);
    send_from(pool, &log, 4).await;
    assert_eq!(op_taken(pool, log.space_id).await, [true; 6]);
    database.close().await;
}

#[tokio::test]
async fn a_fork_closure_keeps_its_evidence() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, forked) = (Device::new(1), Device::new(2));
    // The same device under a certificate that nothing in the log names.
    let renewed = forked.renewed();
    renewed.publish(pool).await;
    let mut log = begun(pool, &owner, &[&forked]).await;
    log.know(&renewed);
    let (taken, other) = (log.operation(&forked), log.operation(&renewed));
    log.take(taken.clone());
    let mut closure = log.fork_closure(&owner, &forked, (&taken, &other), false);
    // Beside the proof: an entry of the log, one of no fork, the proof again.
    let proof = closure.evidence[0].clone();
    let needless = log.operation(&owner);
    closure.evidence.extend([
        (taken.body, taken.signature),
        (needless.body, needless.signature),
        proof.clone(),
    ]);
    log.take(closure);
    // One that only carries the closure over brings no proof of its own.
    let mut carrying = log.manifest(&owner, |_| {});
    carrying.evidence = vec![proof];
    log.take(carrying);
    send_from(pool, &log, 1).await;

    let evidence: Vec<EvidenceRow> = sqlx::query_as(
        "SELECT space_seq, entry_hash, body, signature FROM log_v2.evidence WHERE space_id = $1",
    )
    .bind(log.space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let hash = other.hash().to_vec();
    assert_eq!(evidence, [(3, hash, other.body, other.signature)]);
    // Without a name the page of the manifest would come without it.
    let named: Vec<i64> = sqlx::query_scalar(
        "SELECT space_seq FROM log_v2.named WHERE space_id = $1 AND kind = $2 AND hash = $3",
    )
    .bind(log.space_id)
    .bind(NAMED_CERTIFICATE)
    .bind(&renewed.certificate_hash[..])
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(named, [3]);
    database.close().await;
}

/// Seeds `log` in `seeding`, and finds there the rows that `accepting` has of it.
pub(super) async fn assert_seeded_the_same(accepting: &PgPool, seeding: &PgPool, log: &Log) {
    seed(seeding, log.space_id, &log.entries).await;
    for table in ["spaces", "entries", "readers", "named", "evidence"] {
        let accepted = rows(accepting, log.space_id, table, false).await;
        assert!(!accepted.is_empty(), "{table}");
        let seeded = rows(seeding, log.space_id, table, false).await;
        assert_eq!(accepted, seeded, "{table}");
    }
}

/// The tests of the other routes stand on seeded logs.
#[tokio::test]
async fn accepting_and_seeding_leave_the_same_rows() {
    let (accepting, seeding) = (TestDatabase::create().await, TestDatabase::create().await);
    let owner = Device::new(1);
    let second = owner.sibling(2);
    let (editor, forked, removed) = (Device::new(3), Device::new(4), Device::new(5));
    let renewed = forked.renewed();
    renewed.publish(&accepting.pool).await;
    let others = [&second, &editor, &forked, &removed];
    let mut log = begun(&accepting.pool, &owner, &others).await;
    log.know(&renewed);
    for device in others {
        log.take(log.operation(device));
    }
    log.take(log.rotation(&owner, &[&removed]));
    // It closes its own chain and goes on in another.
    log.take(log.reopening(&second, &second));
    log.take(log.operation(&second));
    let (taken, other) = (log.operation(&forked), log.operation(&renewed));
    log.take(taken.clone());
    log.take(log.operation(&forked));
    log.take(log.fork_closure(&second, &forked, (&taken, &other), true));
    let op_id = taken.entry().op_id;
    log.take(log.operation_with(&forked, |entry| entry.op_id = op_id));
    // The closures above are carried over from here on.
    log.take(log.manifest(&owner, |next| add(next, &removed, Role::Editor)));
    log.take(log.operation(&removed));
    log.take(log.rotation(&owner, &[&editor, &second]));
    log.take(log.checkpoint(&owner));
    log.take(log.manifest(&owner, |next| next.closed_chains.clear()));
    log.take(log.operation(&owner));

    send_from(&accepting.pool, &log, 1).await;
    assert_seeded_the_same(&accepting.pool, &seeding.pool, &log).await;
    accepting.close().await;
    seeding.close().await;
}

/// The same with many entries in a request, beside a space with the same
/// devices, segments and places.
#[tokio::test]
async fn long_requests_leave_the_same_rows_and_another_space_alone() {
    let (accepting, seeding) = (TestDatabase::create().await, TestDatabase::create().await);
    let pool = &accepting.pool;
    let owner = Device::new(1);
    let (second, joining) = (owner.sibling(2), owner.sibling(6));
    let (editor, forked) = (Device::new(3), Device::new(4));
    joining.publish(pool).await;
    let others = [&second, &editor, &forked];
    let mut beside = Log::begin(Uuid::new_v4(), &owner, &others);
    for device in [others; 3].concat() {
        beside.take(beside.operation(device));
    }
    seed(pool, beside.space_id, &beside.entries).await;
    let before = everything(pool, beside.space_id).await;

    let mut log = begun(pool, &owner, &others).await;
    log.know(&joining);
    // Three places in the first segment; the next one is closed at its first.
    for _ in 0..3 {
        log.take(log.operation(&second));
    }
    log.take(log.reopening(&second, &second));
    log.take(log.operation(&second));
    let (taken, other) = (log.operation(&forked), log.operation(&forked));
    log.take(taken.clone());
    log.take(log.operation(&forked));
    log.take(log.fork_closure(&owner, &forked, (&taken, &other), true));
    // Named by two manifests of one request, first by this one.
    log.take(log.manifest(&owner, |next| add(next, &joining, Role::Owner)));
    log.take(log.manifest(&owner, |_| {}));
    log.take(log.rotation(&owner, &[&second, &editor]));

    // All that one author has in a row; packages come beside one entry alone.
    let together = |a: &Stored, b: &Stored| {
        let (a, b) = (a.entry(), b.entry());
        a.chain.device_id == b.chain.device_id
            && a.opens_epoch().is_none()
            && b.opens_epoch().is_none()
    };
    let (mut lengths, mut numbers) = (vec![], 2..);
    for request in log.entries[1..].chunk_by(together) {
        let entries: Vec<&Stored> = request.iter().collect();
        let expected = entries.iter().zip(&mut numbers);
        let expected: Vec<Answer> = expected.map(|(entry, at)| accepted(entry, at)).collect();
        assert_eq!(sent(pool, &entries).await, expected);
        lengths.push(entries.len());
    }
    assert_eq!(lengths, [5, 2, 3, 1]);
    assert_seeded_the_same(pool, &seeding.pool, &log).await;
    assert_eq!(everything(pool, beside.space_id).await, before);
    accepting.close().await;
    seeding.close().await;
}

/// Between the admission of a request and the lock another one may begin the
/// space or take the device out.
#[tokio::test]
async fn append_asks_again_under_the_lock() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, removed, stranger) = (Device::new(1), Device::new(2), Device::new(3));
    stranger.publish(pool).await;
    let mut log = begun(pool, &owner, &[&removed]).await;
    log.take(log.operation(&removed));
    log.take(log.rotation(&owner, &[&removed]));
    send_from(pool, &log, 1).await;
    let before = everything(pool, log.space_id).await;
    let asked = async |space_id: Uuid, device: &Device, entries: &[&Stored]| {
        let (batch, uploaded) = request_of(entries);
        let answers = append::append(pool, space_id, device.id, batch, uploaded).await;
        answers.expect("the append")
    };

    // One that never stood in the space, and one that is not there.
    let edit = log.operation(&stranger);
    assert_eq!(asked(log.space_id, &stranger, &[&edit]).await, None);
    let nowhere = Uuid::new_v4();
    assert_eq!(asked(nowhere, &stranger, &[&edit]).await, None);
    assert!(rows(pool, nowhere, "spaces", false).await.is_empty());
    // A log begins once.
    let second = Log::begin(log.space_id, &stranger, &[]);
    let genesis = &second.entries[0];
    assert_eq!(asked(log.space_id, &stranger, &[genesis]).await, None);
    // The core would say that the manifest is unknown, and so that the epoch is
    // the current one.
    let lost = log.operation_with(&removed, |entry| entry.manifest_hash = [9; 32]);
    let taken = &log.entries[1];
    assert_eq!(
        asked(log.space_id, &removed, &[taken, &lost]).await,
        Some(vec![
            accepted(taken, 2),
            Answer::Refused(ErrorCode::ManifestStale),
        ])
    );
    assert_eq!(everything(pool, log.space_id).await, before);
    database.close().await;
}

/// The page `device` gets after `cursor`, a number and its `log_hash`.
async fn page_after(
    pool: &PgPool,
    space_id: Uuid,
    device: &Device,
    (after, log_hash): (u64, [u8; 32]),
    limit: u16,
) -> Result<EntriesPage, ReadRefusal> {
    read::page(pool, space_id, device.id, after, log_hash, limit)
        .await
        .expect("the page")
}

/// Every page from `cursor` to the `head_seq` of the first one, each asked for
/// by what the pages before it gave.
async fn pages_from(
    pool: &PgPool,
    space_id: Uuid,
    device: &Device,
    mut cursor: (u64, [u8; 32]),
    limit: u16,
) -> Vec<EntriesPage> {
    let mut pages: Vec<EntriesPage> = vec![];
    loop {
        let page = page_after(pool, space_id, device, cursor, limit)
            .await
            .expect("a page");
        for logged in &page.entries {
            assert_eq!(logged.space_seq, cursor.0 + 1);
            let entry_hash = entry::entry_hash(&logged.body);
            let log_hash = kdf::sha256(&[cursor.1, entry_hash].concat());
            cursor = (logged.space_seq, log_hash);
        }
        let empty = page.entries.is_empty();
        pages.push(page);
        if cursor.0 >= pages[0].head_seq {
            return pages;
        }
        assert!(!empty, "an empty page before the head");
    }
}

/// How many entries each page has.
fn lengths(pages: &[EntriesPage]) -> Vec<usize> {
    pages.iter().map(|page| page.entries.len()).collect()
}

fn sorted(bodies: &[SignedBody]) -> Vec<Signed> {
    let pairs = bodies.iter();
    let mut pairs: Vec<Signed> = pairs
        .map(|s| (s.body.clone(), s.signature.clone()))
        .collect();
    pairs.sort();
    pairs
}

/// The body and the signature `table` has under `hash`.
async fn stored_under(pool: &PgPool, table: &str, hash: &[u8; 32]) -> Option<Signed> {
    let query = format!("SELECT body, signature FROM log_v2.{table} WHERE hash = $1");
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(&hash[..])
        .fetch_optional(pool)
        .await
        .expect(table)
}

/// `pages`, read from the start, are `log`, and each has exactly what its own
/// entries name first: certificates, their identities, the proofs of forks.
async fn assert_whole(pool: &PgPool, pages: &[EntriesPage], log: &Log) {
    assert_eq!(pages[0].head_seq, log.entries.len() as u64);
    assert_eq!(lengths(pages).iter().sum::<usize>(), log.entries.len());
    let mut before: HashSet<[u8; 32]> = HashSet::new();
    let mut stored = log.entries.iter().zip(1..);
    for page in pages {
        let what = format!(
            "the page of {:?}",
            page.entries.first().map(|e| e.space_seq)
        );
        let (mut certificates, mut identities) = (vec![], HashSet::new());
        let mut evidence = vec![];
        for logged in &page.entries {
            let (stored, space_seq) = stored.next().unwrap();
            let expected = LoggedEntry {
                space_seq,
                body: stored.body.clone(),
                signature: stored.signature.clone(),
                ciphertext: stored.ciphertext.clone(),
            };
            assert_eq!(*logged, expected, "{what}");
            let entry = stored.entry();
            let mut named = vec![entry.device_certificate_hash];
            if let Section::Manifest(manifest) = &entry.section {
                for member in &manifest.members {
                    let slots = member.devices.iter();
                    named.extend(slots.map(|slot| slot.device_certificate_hash));
                    if before.insert(member.account_identity_hash) {
                        identities.insert(member.account_identity_hash);
                    }
                }
            }
            for proof in &stored.evidence {
                named.push(LogEntry::parse(&proof.0).unwrap().device_certificate_hash);
                evidence.push(Evidence {
                    manifest_hash: stored.hash(),
                    body: proof.0.clone(),
                    signature: proof.1.clone(),
                });
            }
            for hash in named {
                if before.insert(hash) {
                    let stored = stored_under(pool, "certificates", &hash).await;
                    let stored = stored.expect("a stored certificate");
                    let certificate = DeviceCertificate::from_verified(&stored.0).unwrap();
                    identities.insert(certificate.account_identity_hash);
                    certificates.push(stored);
                }
            }
        }
        let mut stored_identities = vec![];
        for account in &identities {
            stored_identities.extend(stored_under(pool, "identities", account).await);
        }
        certificates.sort();
        stored_identities.sort();
        assert_eq!(
            sorted(&page.certificates),
            certificates,
            "{what}: certificates"
        );
        assert_eq!(
            sorted(&page.identities),
            stored_identities,
            "{what}: identities"
        );
        assert_eq!(page.evidence, evidence, "{what}");
    }
}

/// A log of `owner` and `forked` in which later entries name new devices: the
/// proof of a fork another certificate of `forked`, two manifests a device of a
/// new account and one of a known account.
struct Growing {
    log: Log,
    devices: Vec<Device>,
}

impl Growing {
    /// `own` is the seed of the device of the new account.
    async fn stored(pool: &PgPool, own: u8) -> Growing {
        let (owner, forked, own) = (Device::new(1), Device::new(2), Device::new(own));
        let (renewed, sibling) = (forked.renewed(), owner.sibling(6));
        let mut log = Log::begin(Uuid::new_v4(), &owner, &[&forked]);
        for device in [&renewed, &sibling, &own] {
            log.know(device);
        }
        log.take(log.operation(&owner));
        let (taken, other) = (log.operation(&forked), log.operation(&renewed));
        log.take(taken.clone());
        log.take(log.fork_closure(&owner, &forked, (&taken, &other), true));
        log.take(log.manifest(&owner, |next| {
            add(next, &own, Role::Editor);
            log.open_epoch(next);
        }));
        log.take(log.operation(&own));
        log.take(log.manifest(&owner, |next| add(next, &sibling, Role::Owner)));
        log.take(log.operation(&sibling));
        let devices = vec![owner, forked, renewed, own, sibling];
        for device in &devices {
            device.publish(pool).await;
        }
        seed(pool, log.space_id, &log.entries).await;
        Growing { log, devices }
    }

    fn owner(&self) -> &Device {
        &self.devices[0]
    }

    fn own(&self) -> &Device {
        &self.devices[3]
    }
}

#[tokio::test]
async fn pages_give_the_whole_log_once() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor) = (Device::new(1), Device::new(2));
    let mut log = stored_log(pool, 1_199).await;
    let pages = pages_from(pool, log.space_id, &owner, START, 500).await;
    assert_eq!(lengths(&pages), [500, 500, 200]);
    assert_whole(pool, &pages, &log).await;

    // One that comes between the pages is behind the head of the first.
    let first = page_after(pool, log.space_id, &owner, START, 500).await;
    assert_eq!(first.unwrap().head_seq, 1_200);
    log.take(log.operation(&editor));
    seed(pool, log.space_id, &log.entries).await;
    let rest = pages_from(pool, log.space_id, &owner, log.cursor(500), 500).await;
    assert_eq!(lengths(&rest), [500, 201]);
    assert_eq!(rest[0].head_seq, 1_201);
    assert_eq!(rest[1].entries.last().unwrap().space_seq, 1_201);
    let end = page_after(pool, log.space_id, &owner, log.cursor(1_201), 500).await;
    let nothing_new = EntriesPage {
        head_seq: 1_201,
        entries: vec![],
        certificates: vec![],
        identities: vec![],
        evidence: vec![],
    };
    assert_eq!(end, Ok(nothing_new));
    database.close().await;
}

#[tokio::test]
async fn a_page_holds_eight_mebibytes_or_one_entry() {
    const MIB: usize = 1024 * 1024;
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    owner.publish(pool).await;
    for (past, expected) in [(0, vec![3, 1, 1]), (1, vec![2, 1, 1, 1])] {
        let mut log = Log::begin(Uuid::new_v4(), &owner, &[]);
        let sample = log.operation(&owner);
        // Without its ciphertext an operation has always as many bytes.
        let around = sample.body.len() + sample.signature.len();
        let third = 2 * MIB - 3 * around + past;
        for length in [3 * MIB, 3 * MIB, third, 8 * MIB, 64] {
            log.take(log.operation_of(&owner, vec![7; length], |_| {}));
        }
        let bytes = |stored: &Stored| {
            let ciphertext = stored.ciphertext.as_ref().unwrap();
            stored.body.len() + stored.signature.len() + ciphertext.len()
        };
        let first_three: usize = log.entries[1..4].iter().map(bytes).sum();
        assert_eq!(first_three, 8 * MIB + past);
        seed(pool, log.space_id, &log.entries).await;
        let pages = pages_from(pool, log.space_id, &owner, log.cursor(1), 500).await;
        assert_eq!(lengths(&pages), expected, "{past} bytes past");
    }
    database.close().await;
}

#[tokio::test]
async fn a_cursor_of_another_history_is_unknown() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let log = stored_log(pool, 3).await;
    let right = log.cursor(2);
    let found = page_after(pool, log.space_id, &owner, right, 1).await;
    assert_eq!(found.unwrap().entries[0].space_seq, 3);
    for (what, cursor) in [
        ("another hash", (2, [9; 32])),
        ("the hash of another entry", (3, right.1)),
        ("a number past the log", (5, log.cursor(4).1)),
        ("the start with a hash", (0, right.1)),
        ("an entry with the hash of the start", (1, [0; 32])),
    ] {
        let answer = page_after(pool, log.space_id, &owner, cursor, 1).await;
        assert_eq!(answer, Err(ReadRefusal::CursorUnknown), "{what}");
    }
    database.close().await;
}

#[tokio::test]
async fn a_number_past_the_database_is_an_unknown_cursor() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let log = stored_log(pool, 1).await;
    // As a signed number each of these is another: -1, the least, the start.
    for after in [u64::MAX, 1 << 63, i64::MAX as u64] {
        for log_hash in [[0; 32], log.cursor(2).1] {
            let answer = page_after(pool, log.space_id, &owner, (after, log_hash), 1).await;
            assert_eq!(answer, Err(ReadRefusal::CursorUnknown), "{after}");
        }
    }
    database.close().await;
}

#[tokio::test]
async fn a_removed_device_reads_up_to_its_removal() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, removed) = (Device::new(1), Device::new(2));
    let mut log = stored_log(pool, 3).await;
    log.take(log.rotation(&owner, &[&removed]));
    let last = log.entries.len();
    log.take(log.operation(&owner));
    log.take(log.rotation(&owner, &[]));
    seed(pool, log.space_id, &log.entries).await;

    for limit in [1, 2, 500] {
        let pages = pages_from(pool, log.space_id, &removed, START, limit).await;
        assert!(pages.iter().all(|page| page.head_seq == last as u64));
        let bodies = pages.iter().flat_map(|page| &page.entries).map(|e| &e.body);
        assert!(
            bodies.eq(log.entries[..last].iter().map(|stored| &stored.body)),
            "by {limit}"
        );
    }
    let at_the_end = page_after(pool, log.space_id, &removed, log.cursor(last), 500).await;
    let at_the_end = at_the_end.unwrap();
    assert_eq!((at_the_end.head_seq, at_the_end.entries.len()), (5, 0));
    // Nor does it learn that there is more.
    let beyond = page_after(pool, log.space_id, &removed, log.cursor(last + 1), 500).await;
    assert_eq!(beyond, Err(ReadRefusal::CursorUnknown));

    log.take(log.manifest(&owner, |next| add(next, &removed, Role::Editor)));
    seed(pool, log.space_id, &log.entries).await;
    let pages = pages_from(pool, log.space_id, &removed, START, 500).await;
    assert_whole(pool, &pages, &log).await;
    database.close().await;
}

#[tokio::test]
async fn certificates_come_with_the_first_entry_that_names_them() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let growing = Growing::stored(pool, 3).await;
    let space_id = growing.log.space_id;
    for limit in [1, 2, 3, 500] {
        let pages = pages_from(pool, space_id, growing.owner(), START, limit).await;
        assert_whole(pool, &pages, &growing.log).await;
    }
    let pages = pages_from(pool, space_id, growing.owner(), START, 1).await;
    let given = pages
        .iter()
        .map(|page| (page.certificates.len(), page.identities.len()));
    let expected = [
        (2, 2),
        (0, 0),
        (0, 0),
        (1, 1),
        (1, 1),
        (0, 0),
        (1, 1),
        (0, 0),
    ];
    assert!(given.eq(expected));
    database.close().await;
}

#[tokio::test]
async fn an_identity_comes_with_every_new_certificate() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, late) = (Device::new(1), Device::new(2));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[]);
    log.know(&late);
    log.take(log.manifest(&owner, |next| {
        next.members
            .push(without_devices(late.account, Role::Reader));
        next.members.sort_by_key(|m| m.account_identity_hash);
        log.open_epoch(next);
    }));
    log.take(log.manifest(&owner, |next| {
        add(next, &late, Role::Reader);
        log.open_epoch(next);
    }));
    for device in [&owner, &late] {
        device.publish(pool).await;
    }
    seed(pool, log.space_id, &log.entries).await;
    let pages = pages_from(pool, log.space_id, &owner, START, 1).await;
    assert_whole(pool, &pages, &log).await;
    let [_, member, device] = &pages[..] else {
        panic!("three pages");
    };
    assert!(member.certificates.is_empty());
    assert_eq!(member.identities.len(), 1);
    assert_eq!(device.certificates.len(), 1);
    assert_eq!(device.identities, member.identities);
    // On one page it is there once.
    let pages = pages_from(pool, log.space_id, &owner, START, 500).await;
    assert_whole(pool, &pages, &log).await;
    database.close().await;
}

#[tokio::test]
async fn cut_entries_are_still_given() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, forked) = (Device::new(1), Device::new(2));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[&forked]);
    let (taken, other) = (log.operation(&forked), log.operation(&forked));
    log.take(taken.clone());
    log.take(log.operation(&forked));
    log.take(log.fork_closure(&owner, &forked, (&taken, &other), false));
    for device in [&owner, &forked] {
        device.publish(pool).await;
    }
    seed(pool, log.space_id, &log.entries).await;
    assert_eq!(
        op_taken(pool, log.space_id).await,
        [true, false, false, true]
    );
    for reader in [&owner, &forked] {
        let pages = pages_from(pool, log.space_id, reader, START, 500).await;
        assert_whole(pool, &pages, &log).await;
    }
    database.close().await;
}

#[tokio::test]
async fn evidence_comes_with_its_manifest() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let mut growing = Growing::stored(pool, 3).await;
    let space_id = growing.log.space_id;
    let pages = pages_from(pool, space_id, growing.owner(), START, 1).await;
    let given = pages.iter().map(|page| page.evidence.len());
    // The later manifests carry the closure over and bring no proof again.
    assert_eq!(given.collect::<Vec<_>>(), [0, 0, 0, 1, 0, 0, 0, 0]);
    let closure = &growing.log.entries[3];
    let (body, signature) = closure.evidence[0].clone();
    let expected = Evidence {
        manifest_hash: closure.hash(),
        body,
        signature,
    };
    assert_eq!(pages[3].evidence, [expected]);

    // Of two closures each brings its own.
    let Growing { log, devices } = &mut growing;
    let (owner, own) = (&devices[0], &devices[3]);
    let (taken, other) = (log.operation(own), log.operation(own));
    log.take(taken.clone());
    log.take(log.fork_closure(owner, own, (&taken, &other), false));
    seed(pool, space_id, &log.entries).await;
    for limit in [1, 500] {
        let pages = pages_from(pool, space_id, growing.owner(), START, limit).await;
        assert_whole(pool, &pages, &growing.log).await;
    }
    database.close().await;
}

/// One space stands before the other in every table: a query that asks for no
/// space finds the wrong rows for one of the two.
#[tokio::test]
async fn a_page_has_nothing_of_another_space() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (first, mut second) = (
        Growing::stored(pool, 3).await,
        Growing::stored(pool, 4).await,
    );
    // Taken out of one of them only.
    let out = second
        .log
        .rotation(&second.devices[0], &[&second.devices[1]]);
    second.log.take(out);
    seed(pool, second.log.space_id, &second.log.entries).await;
    for growing in [&first, &second] {
        for limit in [2, 500] {
            let space_id = growing.log.space_id;
            let pages = pages_from(pool, space_id, growing.owner(), START, limit).await;
            assert_whole(pool, &pages, &growing.log).await;
        }
    }
    let mut chains: Vec<ChainId> = vec![];
    for (growing, beside) in [(&first, &second), (&second, &first)] {
        let space_id = growing.log.space_id;
        let answer = page_after(pool, space_id, beside.own(), START, 500).await;
        assert_eq!(answer, Err(ReadRefusal::NotFound));
        chains.extend(growing.log.entries.iter().map(|e| e.entry().chain));
        for chain in &chains {
            let head = read::head(pool, space_id, growing.owner().id, *chain).await;
            assert_eq!(head.unwrap(), Some(growing.log.space.head(chain)));
            let head = read::head(pool, space_id, beside.own().id, *chain).await;
            assert_eq!(head.unwrap(), None);
        }
    }
    let forked = &first.devices[1];
    let stays = page_after(pool, first.log.space_id, forked, START, 1).await;
    assert_eq!(stays.unwrap().head_seq, 8);
    let chain = first.log.entries[0].entry().chain;
    for (growing, stands) in [(&first, true), (&second, false)] {
        let head = read::head(pool, growing.log.space_id, forked.id, chain).await;
        assert_eq!(head.unwrap().is_some(), stands);
    }
    database.close().await;
}

/// The page behind the first `read` entries of `log` is an error with the space.
async fn assert_spoiled(pool: &PgPool, log: &Log, read: usize, what: &str) {
    let (after, log_hash) = log.cursor(read);
    let reader = log.entries[0].entry().chain.device_id;
    let answer = read::page(pool, log.space_id, reader, after, log_hash, 500).await;
    let text = format!("{:#}", answer.expect_err(what));
    assert!(text.contains(&log.space_id.to_string()), "{what}: {text}");
}

/// A short page would look whole, and the device would wait for the rest of it
/// for ever.
#[tokio::test]
async fn a_page_of_a_spoiled_log_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let hole = "DELETE FROM log_v2.entries WHERE space_id = $1 AND space_seq = 3";
    let tail = "DELETE FROM log_v2.entries WHERE space_id = $1 AND space_seq = 4";
    let body = "UPDATE log_v2.entries SET body = $2 WHERE space_id = $1 AND space_seq = 3";
    let hash = "UPDATE log_v2.entries SET log_hash = sha256('other') \
                WHERE space_id = $1 AND space_seq = 3";
    let ciphertext = "UPDATE log_v2.entries SET ciphertext = substr(ciphertext, 2) \
                      WHERE space_id = $1 AND space_seq = 3";
    for (statement, read) in [
        (hole, 0),
        (hole, 2),
        (tail, 3),
        (body, 0),
        (hash, 2),
        (ciphertext, 2),
    ] {
        let log = stored_log(pool, 3).await;
        if statement == body {
            // As good a body as the first one, of another entry.
            sqlx::query(statement)
                .bind(log.space_id)
                .bind(log.operation(&owner).body)
                .execute(pool)
                .await
                .unwrap();
        } else {
            spoil(pool, log.space_id, statement).await;
        }
        assert_spoiled(pool, &log, read, statement).await;
        if statement == hole {
            // Now only the numbers show it.
            rehash(pool, log.space_id).await;
            assert_spoiled(pool, &log, read, "a hole under right hashes").await;
        }
    }
    let growing = Growing::stored(pool, 3).await;
    let proof = "UPDATE log_v2.evidence SET body = substr(body, 2) WHERE space_id = $1";
    spoil(pool, growing.log.space_id, proof).await;
    assert_spoiled(pool, &growing.log, 0, proof).await;
    database.close().await;
}

/// Nobody checks the identity of a member without devices: an error would
/// close the log to everybody for ever.
#[tokio::test]
async fn a_page_without_an_identity_is_given() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, unknown, other) = (Device::new(1), Device::new(2), Device::new(3));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[]);
    log.take(log.manifest(&owner, |next| {
        for device in [&unknown, &other] {
            next.members
                .push(without_devices(device.account, Role::Reader));
        }
        next.members.sort_by_key(|m| m.account_identity_hash);
        log.open_epoch(next);
    }));
    log.take(log.operation(&owner));
    owner.publish(pool).await;
    seed(pool, log.space_id, &log.entries).await;

    let read = async || {
        let captured = CapturedLog::default();
        let pages = pages_from(pool, log.space_id, &owner, START, 500)
            .with_subscriber(captured.subscriber())
            .await;
        assert_eq!(lengths(&pages), [3]);
        (pages, captured.lines_with("WARN"))
    };
    let (pages, warnings) = read().await;
    assert_whole(pool, &pages, &log).await;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let first = unknown.account.min(other.account);
    for part in [log.space_id.to_string(), hex::encode(first)] {
        assert!(warnings[0].contains(&part), "{warnings:?}");
    }
    assert!(warnings[0].contains("lost=2"), "{warnings:?}");

    unknown.publish(pool).await;
    let (pages, warnings) = read().await;
    assert_whole(pool, &pages, &log).await;
    assert!(warnings[0].contains("lost=1"), "{warnings:?}");
    assert!(warnings[0].contains(&hex::encode(other.account)));
    other.publish(pool).await;
    let (pages, warnings) = read().await;
    assert_whole(pool, &pages, &log).await;
    assert!(warnings.is_empty(), "{warnings:?}");
    database.close().await;
}

/// The device waits for the identity, and finds it by the same cursor.
#[tokio::test]
async fn a_certificate_without_its_identity_is_given() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let growing = Growing::stored(pool, 3).await;
    let (space_id, account) = (growing.log.space_id, growing.own().account);
    let read = async || {
        let captured = CapturedLog::default();
        let page = page_after(pool, space_id, growing.owner(), START, 500)
            .with_subscriber(captured.subscriber())
            .await;
        (page.unwrap(), captured.lines_with("WARN"))
    };
    let (mut expected, warnings) = read().await;
    assert!(warnings.is_empty(), "{warnings:?}");
    let identity = stored_under(pool, "identities", &account).await.unwrap();
    expected.identities.retain(|given| given.body != identity.0);
    // Another body under the hash is no identity to the device either.
    for statement in [
        "UPDATE log_v2.identities SET body = substr(body, 2) WHERE hash = $1",
        "DELETE FROM log_v2.identities WHERE hash = $1",
    ] {
        let done = sqlx::query(statement)
            .bind(&account[..])
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
        let (page, warnings) = read().await;
        assert_eq!(page, expected, "{statement}");
        assert_eq!(warnings.len(), 1, "{statement}: {warnings:?}");
        let first = format!("first={}", hex::encode(account));
        for part in ["lost=1", &first, &space_id.to_string()] {
            assert!(warnings[0].contains(part), "{statement}: {warnings:?}");
        }
    }
    database.close().await;
}

/// The certificate is stored, but the page that should bring it does not know.
#[tokio::test]
async fn a_certificate_without_its_name_is_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let growing = Growing::stored(pool, 3).await;
    // The same devices are named there.
    Growing::stored(pool, 3).await;
    let space_id = growing.log.space_id;
    let (renewed, own) = (&growing.devices[2], growing.own());
    for (what, device, named_by, read) in [
        ("the author of a proof", renewed, 4_i64, 3),
        ("a device of a manifest", own, 5, 4),
        // Named by the manifest before the page, as an honest one often is.
        ("the author of an entry", own, 5, 5),
    ] {
        let hash = &device.certificate_hash;
        let (after, log_hash) = growing.log.cursor(read);
        let page =
            async || read::page(pool, space_id, growing.owner().id, after, log_hash, 1).await;
        let change = async |statement: &'static str| {
            let query = sqlx::query(statement).bind(space_id).bind(&hash[..]);
            let done = query.execute(pool).await.unwrap();
            assert_eq!(done.rows_affected(), 1, "{statement}");
        };
        for statement in [
            "UPDATE log_v2.named SET space_seq = 8 WHERE space_id = $1 AND hash = $2",
            "UPDATE log_v2.named SET kind = 2 WHERE space_id = $1 AND hash = $2",
            "DELETE FROM log_v2.named WHERE space_id = $1 AND hash = $2",
        ] {
            page().await.unwrap().expect(what);
            change(statement).await;
            let text = format!("{:#}", page().await.expect_err(what));
            for part in [&space_id.to_string(), &hex::encode(hash)] {
                assert!(text.contains(part), "{what}, {statement}: {text}");
            }
            if !statement.starts_with("DELETE") {
                change("DELETE FROM log_v2.named WHERE space_id = $1 AND hash = $2").await;
            }
            sqlx::query("INSERT INTO log_v2.named VALUES ($1, 1, $2, $3)")
                .bind(space_id)
                .bind(&hash[..])
                .bind(named_by)
                .execute(pool)
                .await
                .unwrap();
        }
    }
    database.close().await;
}

/// Neither the end of a page nor the number after the cursor may go past it.
#[tokio::test]
async fn a_log_may_end_at_the_last_number_of_the_database() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let log = stored_log(pool, 3).await;
    for statement in [
        "UPDATE log_v2.entries SET space_seq = 9223372036854775807 \
         WHERE space_id = $1 AND space_seq = 4",
        "UPDATE log_v2.entries SET space_seq = 9223372036854775806 \
         WHERE space_id = $1 AND space_seq = 3",
        "UPDATE log_v2.spaces SET head_seq = 9223372036854775807 WHERE space_id = $1",
    ] {
        spoil(pool, log.space_id, statement).await;
    }
    let last = i64::MAX.cast_unsigned();
    for (after, count, given) in [(last - 1, 3, 1), (last, 4, 0)] {
        let cursor = (after, log.cursor(count).1);
        let page = page_after(pool, log.space_id, &owner, cursor, 500).await;
        let page = page.unwrap();
        assert_eq!((page.head_seq, page.entries.len()), (last, given));
    }
    database.close().await;
}

#[tokio::test]
async fn the_head_after_a_closure_is_the_closure() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, forked) = (Device::new(1), Device::new(2));
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[&forked]);
    log.take(log.operation(&forked));
    let kept = log.entries[1].entry_ref();
    let (taken, other) = (log.operation(&forked), log.operation(&forked));
    log.take(taken.clone());
    log.take(log.operation(&forked));
    seed(pool, log.space_id, &log.entries).await;
    let space_id = log.space_id;
    let head = async |chain| {
        let head = read::head(pool, space_id, owner.id, chain).await;
        head.unwrap().expect("the space")
    };
    assert_eq!(head(kept.chain).await.unwrap().position, 3);
    log.take(log.fork_closure(&owner, &forked, (&taken, &other), true));
    seed(pool, log.space_id, &log.entries).await;
    assert_eq!(head(kept.chain).await, Some(kept));
    let closure = log.entries[4].entry_ref();
    assert_eq!(head(closure.chain).await, Some(closure));
    database.close().await;
}

#[tokio::test]
async fn the_head_of_an_empty_chain_is_nil() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor, stranger) = (Device::new(1), Device::new(2), Device::new(3));
    let log = stored_log(pool, 1).await;
    for (device, chain_segment) in [
        (&editor, 1),
        (&owner, 2),
        (&owner, u64::MAX),
        (&stranger, 1),
    ] {
        let chain = ChainId {
            device_id: device.id,
            chain_segment,
        };
        let head = read::head(pool, log.space_id, owner.id, chain).await;
        assert_eq!(head.unwrap(), Some(None), "{chain:?}");
    }
    database.close().await;
}

/// A log whose first `stored` entries are in the database; the next one takes
/// `removed` out, and more come after it.
async fn before_a_removal(pool: &PgPool, removed: &Device) -> (Log, usize) {
    let owner = Device::new(1);
    let mut log = Log::begin(Uuid::new_v4(), &owner, &[removed]);
    log.take(log.operation(removed));
    for device in [&owner, removed] {
        device.publish(pool).await;
    }
    seed(pool, log.space_id, &log.entries).await;
    let stored = log.entries.len();
    log.take(log.rotation(&owner, &[removed]));
    log.take(log.operation(&owner));
    (log, stored)
}

/// Between the admission of a request and its work a manifest may take the
/// device out.
#[tokio::test]
async fn a_read_asks_in_its_own_snapshot() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, removed, stranger) = (Device::new(1), Device::new(2), Device::new(3));
    let (log, stored) = before_a_removal(pool, &removed).await;
    let space_id = log.space_id;
    let own_chain = log.entries[0].entry().chain;
    seed(pool, space_id, &log.entries).await;
    let pages = pages_from(pool, space_id, &removed, START, 500).await;
    assert_eq!(pages[0].head_seq, stored as u64 + 1);
    assert_eq!(lengths(&pages), [stored + 1]);
    let head = async |space_id, device: &Device| {
        let head = read::head(pool, space_id, device.id, own_chain).await;
        head.unwrap()
    };
    assert_eq!(head(space_id, &removed).await, None);
    assert_eq!(
        head(space_id, &owner).await,
        Some(log.space.head(&own_chain))
    );
    for space_id in [space_id, Uuid::new_v4()] {
        let answer = page_after(pool, space_id, &stranger, START, 500).await;
        assert_eq!(answer, Err(ReadRefusal::NotFound));
        assert_eq!(head(space_id, &stranger).await, None);
    }
    database.close().await;
}

/// What a device reads of a space.
#[derive(Clone, Copy)]
enum Read {
    Page,
    Head,
    Own,
    Missing,
}

impl Read {
    const ALL: [Read; 4] = [Read::Page, Read::Head, Read::Own, Read::Missing];

    /// Has the read wait right after the question who reads, until `held` ends.
    async fn hold_up(self, held: &mut Transaction<'_, Postgres>) {
        let lock = match self {
            Read::Own => "LOCK TABLE log_v2.entries IN ACCESS EXCLUSIVE MODE",
            _ => "LOCK TABLE log_v2.spaces IN ACCESS EXCLUSIVE MODE",
        };
        sqlx::raw_sql(lock).execute(&mut **held).await.unwrap();
    }
}

/// Reads as `removed` and finds the space as it was before the removal: its page,
/// the head of the owner's chain, no package of its own, all of them missing.
async fn assert_read_before_the_removal(
    pool: PgPool,
    (space_id, removed): (Uuid, Uuid),
    genesis: Stored,
    stored: usize,
    read: Read,
) {
    match read {
        Read::Page => {
            let page = read::page(&pool, space_id, removed, 0, [0; 32], 500).await;
            let page = page.unwrap().expect("a page");
            assert_eq!((page.head_seq, page.entries.len()), (stored as u64, stored));
        }
        Read::Head => {
            let genesis = genesis.entry_ref();
            let head = read::head(&pool, space_id, removed, genesis.chain).await;
            assert_eq!(head.unwrap(), Some(Some(genesis)));
        }
        Read::Own => {
            let own = packages::own(&pool, space_id, removed).await;
            assert_eq!(own.unwrap(), Some(vec![]));
        }
        Read::Missing => {
            let missing = packages::missing(&pool, space_id, removed).await;
            let (entry, epoch) = (genesis.entry(), genesis.hash());
            let recipients = entry.opens_epoch().expect("an epoch").recipients();
            let all = recipients.map(|to| lacks(epoch, to, false)).collect();
            assert_eq!(missing.unwrap(), Some(all));
        }
    }
}

/// The removal is committed after the read asked who reads, and before it asks
/// for the rest.
#[tokio::test]
async fn a_removal_in_the_middle_of_a_read_is_not_seen() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let removed = Device::new(2);
    for read in Read::ALL {
        let (log, stored) = before_a_removal(pool, &removed).await;
        let mut removing = pool.begin().await.unwrap();
        read.hold_up(&mut removing).await;
        let reading = tokio::spawn(assert_read_before_the_removal(
            pool.clone(),
            (log.space_id, removed.id),
            log.entries[0].clone(),
            stored,
            read,
        ));
        somebody_waits(pool).await;
        seed_in(&mut removing, log.space_id, &log.entries).await;
        removing.commit().await.unwrap();
        reading.await.expect("the read");
    }
    database.close().await;
}

/// The one connection goes to who asked first: a read that lets it go between
/// the question who reads and the rest gets it back after the removal.
#[tokio::test]
async fn a_read_is_one_transaction() {
    let database = TestDatabase::create_with(1).await;
    let pool = &database.pool;
    let removed = Device::new(2);
    for read in Read::ALL {
        let (log, stored) = before_a_removal(pool, &removed).await;
        let held = pool.acquire().await.unwrap();
        let reading = assert_read_before_the_removal(
            pool.clone(),
            (log.space_id, removed.id),
            log.entries[0].clone(),
            stored,
            read,
        );
        tokio::join!(
            reading,
            seed(pool, log.space_id, &log.entries),
            async move { drop(held) }
        );
    }
    database.close().await;
}

/// A package to give: its epoch, recipient and mark.
type Gift = ([u8; 32], PackageFor, u8);

/// What `POST /packages` of `issuer` comes to.
async fn give(
    pool: &PgPool,
    space_id: Uuid,
    issuer: &Device,
    gifts: &[Gift],
) -> Option<Result<(), ErrorCode>> {
    let sealed = |&(epoch, to, mark): &Gift| (epoch, to, sealed(mark));
    let packages = gifts.iter().map(sealed).collect();
    packages::grant(pool, space_id, issuer.id, packages)
        .await
        .expect("the grant")
}

async fn ask(
    pool: &PgPool,
    space_id: Uuid,
    device: &Device,
    epochs: &[[u8; 32]],
) -> Option<Result<(), RequestRefusal>> {
    packages::request(pool, space_id, device.id, epochs)
        .await
        .expect("the request")
}

async fn own(pool: &PgPool, space_id: Uuid, device: &Device) -> Option<Vec<OwnPackage>> {
    packages::own(pool, space_id, device.id)
        .await
        .expect("its packages")
}

async fn missing(pool: &PgPool, space_id: Uuid, device: &Device) -> Option<Vec<MissingPackage>> {
    packages::missing(pool, space_id, device.id)
        .await
        .expect("the list")
}

fn to(device: &Device) -> PackageFor {
    PackageFor::Device(device.certificate_hash)
}

/// The line of the list for a pair.
fn lacks(epoch_manifest: [u8; 32], to: PackageFor, asked: bool) -> MissingPackage {
    let (to_kind, to) = match to {
        PackageFor::Device(hash) => (RecipientKind::Device, hash),
        PackageFor::Recovery(hash) => (RecipientKind::Recovery, hash),
    };
    MissingPackage {
        epoch_manifest,
        to_kind,
        to,
        asked,
    }
}

/// The packages of a pair by their marks.
fn has(epoch_manifest: [u8; 32], first: u8, last: Option<u8>) -> OwnPackage {
    OwnPackage {
        epoch_manifest,
        first: sealed(first),
        last: last.map(sealed),
    }
}

/// Adds the entry to `log` and to its space.
async fn put(pool: &PgPool, log: &mut Log, stored: Stored) {
    log.take(stored);
    send_from(pool, log, log.entries.len() - 1).await;
}

/// Brings another device of an account of the space, which opens no epoch and so
/// has no packages.
async fn bring(pool: &PgPool, log: &mut Log, owner: &Device, device: &Device) {
    device.publish(pool).await;
    log.know(device);
    let joining = log.manifest(owner, |next| add(next, device, Role::Editor));
    put(pool, log, joining).await;
}

/// Gives `device` its next certificate.
async fn renew(pool: &PgPool, log: &mut Log, device: &Device) -> Device {
    let renewed = device.renewed();
    renewed.publish(pool).await;
    log.know(&renewed);
    let renewal = log.renewal(device, &renewed);
    put(pool, log, renewal).await;
    renewed
}

#[tokio::test]
async fn a_grant_keeps_the_first_and_the_last() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let (second, added) = (owner.sibling(2), owner.sibling(3));
    let mut log = begun(pool, &owner, &[&second]).await;
    bring(pool, &mut log, &owner, &added).await;
    let (space_id, epoch) = (log.space_id, log.entries[0].hash());
    assert_eq!(own(pool, space_id, &added).await, Some(vec![]));

    for (issuer, mark, last) in [
        (&owner, 1, None),
        (&added, 2, Some(2)),
        (&second, 3, Some(3)),
    ] {
        let gift = (epoch, to(&added), mark);
        assert_eq!(give(pool, space_id, issuer, &[gift]).await, Some(Ok(())));
        let packages = own(pool, space_id, &added).await;
        assert_eq!(packages, Some(vec![has(epoch, 1, last)]));
    }
    let places: Vec<(i16, i32, Uuid)> = sqlx::query_as(
        "SELECT slot, get_byte(package, 3), issuer FROM log_v2.packages \
         WHERE space_id = $1 AND to_hash = $2 ORDER BY slot",
    )
    .bind(space_id)
    .bind(&added.certificate_hash[..])
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(places, [(1, 1, owner.id), (2, 3, second.id)]);

    // The one that came with the epoch is a first one too.
    let gift = (epoch, to(&second), 4);
    assert_eq!(give(pool, space_id, &owner, &[gift]).await, Some(Ok(())));
    let packages = own(pool, space_id, &second).await;
    assert_eq!(packages, Some(vec![has(epoch, 7, Some(4))]));
    database.close().await;
}

/// The core refuses the whole request, and nothing of it is stored.
#[tokio::test]
async fn a_grant_to_a_removed_device_is_refused() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, editor, removed) = (Device::new(1), Device::new(2), Device::new(3));
    let mut log = begun(pool, &owner, &[&editor, &removed]).await;
    let removal = log.rotation(&owner, &[&removed]);
    put(pool, &mut log, removal).await;
    let (space_id, epoch) = (log.space_id, log.entries[0].hash());
    let before = everything(pool, space_id).await;
    let good = (epoch, to(&editor), 1);
    for (what, issuer, gift, code) in [
        (
            "to it",
            &owner,
            (epoch, to(&removed), 1),
            ErrorCode::KeyPackageRecipientMismatch,
        ),
        (
            "to another account",
            &editor,
            (epoch, to(&owner), 1),
            ErrorCode::LogAuthorNotPermitted,
        ),
        (
            "of no epoch",
            &owner,
            ([9; 32], to(&owner), 1),
            ErrorCode::LogReferenceUnknown,
        ),
    ] {
        let answer = give(pool, space_id, issuer, &[good, gift]).await;
        assert_eq!(answer, Some(Err(code)), "{what}");
        assert_eq!(everything(pool, space_id).await, before, "{what}");
    }
    // Nor does it give any more.
    assert_eq!(give(pool, space_id, &removed, &[good]).await, None);
    assert_eq!(everything(pool, space_id).await, before);
    database.close().await;
}

#[tokio::test]
async fn the_missing_list_is_epochs_by_recipients() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, member) = (Device::new(1), Device::new(3));
    let added = owner.sibling(2);
    let mut log = begun(pool, &owner, &[]).await;
    for _ in 0..2 {
        let rotation = log.rotation(&owner, &[]);
        put(pool, &mut log, rotation).await;
        let edit = log.operation(&owner);
        put(pool, &mut log, edit).await;
    }
    let (space_id, epochs) = (log.space_id, log.space.epochs());
    assert_eq!(epochs.len(), 3);
    assert_eq!(missing(pool, space_id, &owner).await, Some(vec![]));

    bring(pool, &mut log, &owner, &added).await;
    let lines = |to: PackageFor| {
        let line = |epoch: &[u8; 32]| lacks(*epoch, to, false);
        epochs.iter().map(line).collect::<Vec<_>>()
    };
    let of_added = lines(to(&added));
    for device in [&owner, &added] {
        let list = missing(pool, space_id, device).await;
        assert_eq!(list, Some(of_added.clone()));
    }
    // One epoch, then all at once.
    let gifts: Vec<Gift> = epochs.iter().map(|epoch| (*epoch, to(&added), 1)).collect();
    let answer = give(pool, space_id, &owner, &gifts[1..2]).await;
    assert_eq!(answer, Some(Ok(())));
    let left = vec![of_added[0].clone(), of_added[2].clone()];
    assert_eq!(missing(pool, space_id, &owner).await, Some(left));
    let answer = give(pool, space_id, &owner, &gifts).await;
    assert_eq!(answer, Some(Ok(())));
    assert_eq!(missing(pool, space_id, &owner).await, Some(vec![]));
    let mut expected: Vec<OwnPackage> = epochs
        .iter()
        .map(|epoch| has(*epoch, 1, (*epoch == epochs[1]).then_some(1)))
        .collect();
    expected.sort_by_key(|package| package.epoch_manifest);
    assert_eq!(own(pool, space_id, &added).await, Some(expected));

    // A new account has a recovery key too, and comes with an epoch of its own,
    // whose packages are there.
    member.publish(pool).await;
    log.know(&member);
    let joining = log.manifest(&owner, |next| {
        add(next, &member, Role::Editor);
        log.open_epoch(next);
    });
    put(pool, &mut log, joining).await;
    let recovery = PackageFor::Recovery(member.account);
    let both = lines(recovery).into_iter().zip(lines(to(&member)));
    let both = both.flat_map(|(recovery, device)| [recovery, device]);
    assert_eq!(missing(pool, space_id, &owner).await, Some(both.collect()));
    // Its account stays a member without the device, which is on no list now.
    let removal = log.rotation(&owner, &[&member]);
    put(pool, &mut log, removal).await;
    let list = missing(pool, space_id, &owner).await;
    assert_eq!(list, Some(lines(recovery)));
    database.close().await;
}

/// A request: its epoch, the certificate of the device and whether it is open.
type RequestRow = (Vec<u8>, Vec<u8>, bool);

#[tokio::test]
async fn a_request_puts_the_pair_back_until_a_package_comes() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, asking) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&asking]).await;
    for _ in 0..2 {
        let rotation = log.rotation(&owner, &[]);
        put(pool, &mut log, rotation).await;
    }
    let (space_id, epochs) = (log.space_id, log.space.epochs());
    assert_eq!(missing(pool, space_id, &owner).await, Some(vec![]));
    let asked = [epochs[0], epochs[2]];
    let answer = ask(pool, space_id, &asking, &asked).await;
    assert_eq!(answer, Some(Ok(())));

    let mut stored: Vec<RequestRow> = sqlx::query_as(
        "SELECT epoch_manifest, to_hash, open FROM log_v2.package_requests WHERE space_id = $1",
    )
    .bind(space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    stored.sort();
    let own_hash = asking.certificate_hash;
    let mut expected = asked.map(|epoch| (epoch.to_vec(), own_hash.to_vec(), true));
    expected.sort();
    assert_eq!(stored, expected);

    let mut lines = asked.map(|epoch| lacks(epoch, to(&asking), true)).to_vec();
    let list = missing(pool, space_id, &owner).await;
    assert_eq!(list, Some(lines.clone()));
    // A package of another epoch, or for another recipient, meets no request.
    let others = [
        (epochs[1], to(&asking), 1),
        (epochs[0], to(&owner), 1),
        (epochs[0], PackageFor::Recovery(asking.account), 1),
    ];
    let answer = give(pool, space_id, &owner, &others).await;
    assert_eq!(answer, Some(Ok(())));
    let list = missing(pool, space_id, &owner).await;
    assert_eq!(list, Some(lines.clone()));
    for epoch in asked {
        let gift = (epoch, to(&asking), 1);
        assert_eq!(give(pool, space_id, &owner, &[gift]).await, Some(Ok(())));
        lines.remove(0);
        let list = missing(pool, space_id, &owner).await;
        assert_eq!(list, Some(lines.clone()));
    }

    // A pair that has no package at all is on the list once.
    let added = owner.sibling(3);
    bring(pool, &mut log, &owner, &added).await;
    let answer = ask(pool, space_id, &added, &epochs[1..2]).await;
    assert_eq!(answer, Some(Ok(())));
    let lines = epochs
        .iter()
        .map(|epoch| lacks(*epoch, to(&added), *epoch == epochs[1]));
    let list = missing(pool, space_id, &owner).await;
    assert_eq!(list, Some(lines.collect()));
    // An open request leaves the list with its device.
    let removal = log.rotation(&owner, &[&added]);
    put(pool, &mut log, removal).await;
    assert_eq!(missing(pool, space_id, &owner).await, Some(vec![]));
    database.close().await;
}

#[tokio::test]
async fn a_request_for_an_epoch_nobody_opened() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, asking) = (Device::new(1), Device::new(2));
    let beside = begun(pool, &owner, &[&asking]).await;
    let mut log = begun(pool, &owner, &[&asking]).await;
    let edit = log.operation(&asking);
    put(pool, &mut log, edit).await;
    let same_epoch = log.manifest(&owner, |_| {});
    put(pool, &mut log, same_epoch).await;
    let epoch = log.entries[0].hash();
    let before = everything(pool, log.space_id).await;
    for (what, unknown) in [
        ("no entry", [9; 32]),
        ("an edit", log.entries[1].hash()),
        ("a manifest of the same epoch", log.entries[2].hash()),
        ("an epoch of another space", beside.entries[0].hash()),
    ] {
        let answer = ask(pool, log.space_id, &asking, &[epoch, unknown]).await;
        let refusal = RequestRefusal::Core(ErrorCode::LogReferenceUnknown);
        assert_eq!(answer, Some(Err(refusal)), "{what}");
        assert_eq!(everything(pool, log.space_id).await, before, "{what}");
    }
    database.close().await;
}

/// Puts a package in `slot` past the routes.
async fn lay(pool: &PgPool, space_id: Uuid, slot: i16, (epoch, to, mark): Gift) {
    let (kind, hash) = match to {
        PackageFor::Device(hash) => (1_i16, hash),
        PackageFor::Recovery(hash) => (2, hash),
    };
    sqlx::query("INSERT INTO log_v2.packages VALUES ($1, $2, $3, $4, $5, $6, $1)")
        .bind(space_id)
        .bind(&epoch[..])
        .bind(kind)
        .bind(&hash[..])
        .bind(slot)
        .bind(sealed(mark))
        .execute(pool)
        .await
        .expect("lay a package");
}

#[tokio::test]
async fn a_device_gets_only_its_own_packages() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let (second, other) = (owner.sibling(2), Device::new(3));
    let mut log = begun(pool, &owner, &[&other]).await;
    let (space_id, epoch) = (log.space_id, log.entries[0].hash());
    bring(pool, &mut log, &owner, &second).await;
    let gifts = [
        (epoch, to(&second), 1),
        (epoch, to(&other), 2),
        (epoch, PackageFor::Recovery(owner.account), 3),
    ];
    assert_eq!(give(pool, space_id, &owner, &gifts).await, Some(Ok(())));
    // An identity may have the hash of a certificate.
    let recovery = PackageFor::Recovery(second.certificate_hash);
    lay(pool, space_id, 2, (epoch, recovery, 4)).await;
    lay(pool, space_id, 1, ([9; 32], recovery, 4)).await;
    for (device, package) in [
        (&owner, has(epoch, 7, None)),
        (&second, has(epoch, 1, None)),
        (&other, has(epoch, 7, Some(2))),
    ] {
        assert_eq!(own(pool, space_id, device).await, Some(vec![package]));
    }

    // Its next certificate is another recipient, even with the same key.
    let renewed = renew(pool, &mut log, &second).await;
    assert_eq!(own(pool, space_id, &renewed).await, Some(vec![]));
    let line = |asked| Some(vec![lacks(epoch, to(&renewed), asked)]);
    assert_eq!(missing(pool, space_id, &owner).await, line(false));
    let answer = ask(pool, space_id, &renewed, &[epoch]).await;
    assert_eq!(answer, Some(Ok(())));
    assert_eq!(missing(pool, space_id, &owner).await, line(true));
    let gift = (epoch, to(&renewed), 5);
    assert_eq!(give(pool, space_id, &owner, &[gift]).await, Some(Ok(())));
    let packages = own(pool, space_id, &renewed).await;
    assert_eq!(packages, Some(vec![has(epoch, 5, None)]));
    database.close().await;
}

#[tokio::test]
async fn a_removed_device_gets_no_packages() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, removed) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&removed]).await;
    let (space_id, first) = (log.space_id, log.entries[0].hash());
    let packages = own(pool, space_id, &removed).await;
    assert_eq!(packages, Some(vec![has(first, 7, None)]));
    let removal = log.rotation(&owner, &[&removed]);
    put(pool, &mut log, removal).await;
    assert_eq!(own(pool, space_id, &removed).await, None);
    assert_eq!(missing(pool, space_id, &removed).await, None);
    let before = everything(pool, space_id).await;
    assert_eq!(ask(pool, space_id, &removed, &[first]).await, None);
    assert_eq!(everything(pool, space_id).await, before);

    // Back in the space, it has its own again, but none of the epoch between.
    let back = log.manifest(&owner, |next| add(next, &removed, Role::Editor));
    put(pool, &mut log, back).await;
    let packages = own(pool, space_id, &removed).await;
    assert_eq!(packages, Some(vec![has(first, 7, None)]));
    let line = lacks(log.space.epochs()[1], to(&removed), false);
    assert_eq!(missing(pool, space_id, &owner).await, Some(vec![line]));
    database.close().await;
}

/// The core checks no identity of a member, which may be the hash of a
/// certificate: two recipients all the same.
#[tokio::test]
async fn a_request_is_of_a_device_alone() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let owner = Device::new(1);
    let mut log = begun(pool, &owner, &[]).await;
    let joining = log.manifest(&owner, |next| {
        let member = without_devices(owner.certificate_hash, Role::Editor);
        next.members.push(member);
        next.members.sort_by_key(|m| m.account_identity_hash);
        log.open_epoch(next);
    });
    put(pool, &mut log, joining).await;
    let (space_id, epochs) = (log.space_id, log.space.epochs());
    let recovery = lacks(
        epochs[0],
        PackageFor::Recovery(owner.certificate_hash),
        false,
    );
    let list = missing(pool, space_id, &owner).await;
    assert_eq!(list, Some(vec![recovery.clone()]));
    let answer = ask(pool, space_id, &owner, &epochs[1..]).await;
    assert_eq!(answer, Some(Ok(())));
    let device = lacks(epochs[1], to(&owner), true);
    let list = missing(pool, space_id, &owner).await;
    assert_eq!(list, Some(vec![recovery, device]));
    database.close().await;
}

/// Between the admission of a request and its work a manifest may take the
/// device out.
#[tokio::test]
async fn packages_are_read_in_their_own_snapshot() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, removed, stranger) = (Device::new(1), Device::new(2), Device::new(3));
    let mut log = begun(pool, &owner, &[&removed]).await;
    let removal = log.rotation(&owner, &[&removed]);
    put(pool, &mut log, removal).await;
    for (space_id, device, stands) in [
        (log.space_id, &owner, true),
        (log.space_id, &removed, false),
        (log.space_id, &stranger, false),
        (Uuid::new_v4(), &owner, false),
    ] {
        assert_eq!(own(pool, space_id, device).await.is_some(), stands);
        assert_eq!(missing(pool, space_id, device).await.is_some(), stands);
    }
    database.close().await;
}

/// The hash of a manifest is of one space: only rows laid by hand show a query
/// that asks for no space.
#[tokio::test]
async fn packages_have_nothing_of_another_space() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, device) = (Device::new(1), Device::new(2));
    let first = begun(pool, &owner, &[&device]).await;
    // Its manifest with the greatest number has the next certificate of the same
    // device.
    let mut second = begun(pool, &owner, &[&device]).await;
    let renewed = renew(pool, &mut second, &device).await;
    let spaces = [(&first, &device, &second), (&second, &renewed, &first)];
    // Each has packages and a request of a pair of the other.
    for (log, stands, beside) in spaces {
        let epoch = log.entries[0].hash();
        lay(pool, beside.space_id, 1, (epoch, to(stands), 8)).await;
        lay(pool, beside.space_id, 2, (epoch, to(stands), 9)).await;
        sqlx::query("INSERT INTO log_v2.package_requests VALUES ($1, $2, $3, now(), true)")
            .bind(beside.space_id)
            .bind(&epoch[..])
            .bind(&stands.certificate_hash[..])
            .execute(pool)
            .await
            .unwrap();
    }

    let (epoch, second_epoch) = (first.entries[0].hash(), second.entries[0].hash());
    let packages = own(pool, first.space_id, &device).await;
    assert_eq!(packages, Some(vec![has(epoch, 7, None)]));
    assert_eq!(missing(pool, first.space_id, &owner).await, Some(vec![]));
    let packages = own(pool, second.space_id, &renewed).await;
    assert_eq!(packages, Some(vec![]));
    let line = lacks(second_epoch, to(&renewed), false);
    let list = missing(pool, second.space_id, &owner).await;
    assert_eq!(list, Some(vec![line]));

    for (log, stands, beside) in spaces {
        let before = everything(pool, beside.space_id).await;
        let epoch = log.entries[0].hash();
        let answer = ask(pool, log.space_id, stands, &[epoch]).await;
        assert_eq!(answer, Some(Ok(())));
        let list = missing(pool, log.space_id, &owner).await;
        assert_eq!(list, Some(vec![lacks(epoch, to(stands), true)]));
        let gift = (epoch, to(stands), 3);
        let answer = give(pool, log.space_id, &owner, &[gift]).await;
        assert_eq!(answer, Some(Ok(())));
        assert_eq!(missing(pool, log.space_id, &owner).await, Some(vec![]));
        assert_eq!(everything(pool, beside.space_id).await, before);
    }
    database.close().await;
}

/// Never an empty list, which would say that there is no package.
#[tokio::test]
async fn packages_under_a_spoiled_manifest_are_an_error() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, removed) = (Device::new(1), Device::new(2));
    for (asks, statement) in [
        (
            &owner,
            "UPDATE log_v2.entries SET body = set_byte(body, 40, get_byte(body, 40) # 1) \
             WHERE space_id = $1 AND space_seq = 2",
        ),
        // It reads on, and the current manifest does not name it.
        (
            &removed,
            "UPDATE log_v2.readers SET last_seq = NULL WHERE space_id = $1 AND last_seq = 2",
        ),
    ] {
        let mut log = begun(pool, &owner, &[&removed]).await;
        let removal = log.rotation(&owner, &[&removed]);
        put(pool, &mut log, removal).await;
        let (space_id, epoch) = (log.space_id, log.entries[0].hash());
        spoil(pool, space_id, statement).await;
        let own = packages::own(pool, space_id, asks.id).await.err();
        let request = packages::request(pool, space_id, asks.id, &[epoch]).await;
        for error in [own, request.err()] {
            let text = format!("{:#}", error.expect(statement));
            assert!(text.contains(&space_id.to_string()), "{statement}: {text}");
        }
        let requests = rows(pool, space_id, "package_requests", false).await;
        assert!(requests.is_empty(), "{statement}");
    }
    database.close().await;
}

/// Without its last manifest a log would give the device the certificate it had
/// before.
#[tokio::test]
async fn a_lost_last_manifest_does_not_bring_back_the_one_before() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, device) = (Device::new(1), Device::new(2));
    for goes_on in [false, true] {
        let mut log = begun(pool, &owner, &[&device]).await;
        let renewed = renew(pool, &mut log, &device).await;
        if goes_on {
            let edit = log.operation(&owner);
            put(pool, &mut log, edit).await;
        }
        let (space_id, epoch) = (log.space_id, log.entries[0].hash());
        assert_eq!(own(pool, space_id, &renewed).await, Some(vec![]));
        let lose = "DELETE FROM log_v2.entries WHERE space_id = $1 AND space_seq = 2";
        spoil(pool, space_id, lose).await;
        let own = packages::own(pool, space_id, device.id).await.err();
        let request = packages::request(pool, space_id, device.id, &[epoch]).await;
        for (what, error) in [("own", own), ("request", request.err())] {
            let text = format!("{:#}", error.expect(what));
            assert!(text.contains(&space_id.to_string()), "{what}: {text}");
        }
        let requests = rows(pool, space_id, "package_requests", false).await;
        assert!(requests.is_empty(), "goes on: {goes_on}");
    }
    database.close().await;
}

/// A request that wrote before it had the lock would hold the row of its old
/// epoch and wait for the space, the grant the other way round.
#[tokio::test]
async fn a_request_and_a_grant_do_not_deadlock() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (owner, asking) = (Device::new(1), Device::new(2));
    let mut log = begun(pool, &owner, &[&asking]).await;
    let rotation = log.rotation(&owner, &[]);
    put(pool, &mut log, rotation).await;
    let space_id = log.space_id;
    let epochs: [[u8; 32]; 2] = log.space.epochs().try_into().unwrap();
    let rotation = log.rotation(&owner, &[]);
    for appends in [false, true] {
        // One of the two was asked for an hour ago.
        sqlx::query("DELETE FROM log_v2.package_requests")
            .execute(pool)
            .await
            .unwrap();
        let answer = ask(pool, space_id, &asking, &epochs[..1]).await;
        assert_eq!(answer, Some(Ok(())));
        let old = "UPDATE log_v2.package_requests \
                   SET requested_at = now() - interval '1 hour' WHERE space_id = $1";
        spoil(pool, space_id, old).await;

        // Stops the writer with the space locked and the requests untouched.
        let mut held = pool.begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE log_v2.packages IN SHARE MODE")
            .execute(&mut *held)
            .await
            .unwrap();
        let writing = async {
            if appends {
                assert_eq!(sent(pool, &[&rotation]).await, [accepted(&rotation, 3)]);
            } else {
                let gifts = epochs.map(|epoch| (epoch, to(&asking), 1));
                assert_eq!(give(pool, space_id, &owner, &gifts).await, Some(Ok(())));
            }
        };
        let requesting = async {
            somebody_waits(pool).await;
            let answer = ask(pool, space_id, &asking, &epochs).await;
            assert_eq!(answer, Some(Ok(())));
        };
        let releasing = async {
            all_wait(pool, 2).await;
            held.rollback().await.unwrap();
        };
        tokio::join!(writing, requesting, releasing);
        // The request came last and stands.
        let list = missing(pool, space_id, &owner).await;
        let lines = epochs.map(|epoch| lacks(epoch, to(&asking), true));
        assert_eq!(list, Some(lines.to_vec()));
    }
    database.close().await;
}
