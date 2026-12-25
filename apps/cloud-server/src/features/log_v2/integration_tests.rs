//! The log in PostgreSQL: how a space comes back from it, the lock, and what an
//! accepted request leaves there.

use std::time::Duration;

use kamori_crypto::v2::{
    error::ErrorCode,
    kdf,
    key_package::PackageFor,
    log::{
        bounds::CHECKPOINT_STATE_MAX_BYTES,
        entry::{ChainId, Section},
        manifest::{Member, Role, Source, SourceKind},
        server::{AcceptedPackages, ServerSpace},
        transition::CertificateLookup,
    },
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{
    append::{self, Answer, Uploaded},
    store::{self, Loaded, NAMED_CERTIFICATE, NAMED_IDENTITY},
    test_support::{
        Device, Log, Stored, TestDatabase, add, rehash, request_of, seed, seed_in, spoil,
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
        next.members.push(Member {
            account_identity_hash: second.certificate_hash,
            identity_generation: 1,
            sources: vec![Source {
                kind: SourceKind::Direct,
                role: Role::Reader,
                category_space_id: None,
            }],
            devices: vec![],
        });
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

/// Until a statement of this database waits for a lock.
async fn somebody_waits(pool: &PgPool) {
    let waiting = async {
        loop {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if waits {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("a wait for the lock");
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
async fn sent(pool: &PgPool, entries: &[&Stored]) -> Vec<Answer> {
    let (batch, uploaded) = request_of(entries);
    let first = entries[0].entry();
    append::append(pool, first.space_id, first.chain.device_id, batch, uploaded)
        .await
        .expect("the append")
        .expect("the space")
}

fn accepted(stored: &Stored, space_seq: u64) -> Answer {
    Answer::Accepted {
        entry_hash: stored.hash(),
        space_seq,
    }
}

/// A space of `owner` and `others` whose genesis was accepted.
async fn begun(pool: &PgPool, owner: &Device, others: &[&Device]) -> Log {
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
        "spaces", "entries", "readers", "named", "evidence", "packages",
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
async fn assert_seeded_the_same(accepting: &PgPool, seeding: &PgPool, log: &Log) {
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
