//! The log in PostgreSQL: how a space comes back from it, and the lock.

use std::time::Duration;

use kamori_crypto::v2::{
    error::ErrorCode,
    kdf,
    log::{
        bounds::CHECKPOINT_STATE_MAX_BYTES,
        entry::{ChainId, Section},
        manifest::{Closed, ForkProof, Member, Role, Source, SourceKind},
        server::ServerSpace,
        transition::CertificateLookup,
    },
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{
    store::{self, Loaded},
    test_support::{
        Device, Log, NAMED_CERTIFICATE, NAMED_IDENTITY, Stored, TestDatabase, add, close, seed,
        seed_in, take_out,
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

/// Runs `statement`, whose `$1` is the space, on one row.
async fn spoil(pool: &PgPool, space_id: Uuid, statement: &'static str) {
    let done = sqlx::query(statement)
        .bind(space_id)
        .execute(pool)
        .await
        .expect(statement);
    assert_eq!(done.rows_affected(), 1, "{statement}");
}

/// Makes every `entry_hash` and `log_hash` right for the bodies that are there now.
async fn rehash(pool: &PgPool, space_id: Uuid) {
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT space_seq, body FROM log_v2.entries WHERE space_id = $1 ORDER BY space_seq",
    )
    .bind(space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let mut log_hash = [0; 32];
    for (space_seq, body) in rows {
        let entry_hash = kamori_crypto::v2::log::entry::entry_hash(&body);
        log_hash = kdf::sha256(&[log_hash, entry_hash].concat());
        sqlx::query(
            "UPDATE log_v2.entries SET log_hash = $3, entry_hash = $4 \
             WHERE space_id = $1 AND space_seq = $2",
        )
        .bind(space_id)
        .bind(space_seq)
        .bind(&log_hash[..])
        .bind(&entry_hash[..])
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE log_v2.spaces SET head_log_hash = $2 WHERE space_id = $1")
        .bind(space_id)
        .bind(&log_hash[..])
        .execute(pool)
        .await
        .unwrap();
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
    let anchor = log.take(log.operation(&forked));
    let (taken, other) = (log.operation(&forked), log.operation(&forked));
    let mut proof = [taken.hash(), other.hash()];
    proof.sort();
    let cut = log.take(taken.clone());
    let mut fork_closure = log.manifest(&owner, |next| {
        take_out(next, &forked);
        let fork = ForkProof {
            fork_position: cut.position,
            hash_a: proof[0],
            hash_b: proof[1],
        };
        close(
            next,
            Closed {
                chain: anchor.chain,
                position: anchor.position,
                entry_hash: anchor.entry_hash,
                fork: Some(fork),
            },
        );
    });
    fork_closure.evidence = vec![(other.body.clone(), other.signature.clone())];
    log.take(fork_closure);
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
    let genesis = log.head(&ChainId {
        device_id: editor.id,
        chain_segment: 1,
    });
    let (taken, other) = (log.operation(&editor), log.operation(&editor));
    let mut proof = [taken.hash(), other.hash()];
    proof.sort();
    log.take(taken);
    let mut fork_closure = log.manifest(&owner, |next| {
        take_out(next, &editor);
        let fork = ForkProof {
            fork_position: 1,
            hash_a: proof[0],
            hash_b: proof[1],
        };
        close(
            next,
            Closed {
                chain: genesis.chain,
                position: 0,
                entry_hash: genesis.entry_hash,
                fork: Some(fork),
            },
        );
    });
    fork_closure.evidence = vec![(other.body.clone(), other.signature.clone())];
    log.take(fork_closure);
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
