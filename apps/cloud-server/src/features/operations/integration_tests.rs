//! PostgreSQL-backed invariants for the signed operation log.

use ed25519_dalek::SigningKey;
use kamori_crypto::operation_envelope::{EnvelopeCipherSuite, EnvelopeKind, OperationEnvelopeV1};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

use std::{sync::Arc, time::Duration};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde::Serialize;
use tower::util::ServiceExt;

use super::dto::AppendOperationRequest;
use crate::features::ownership::{
    dto::OwnershipResourceKind,
    repositories::{AcceptOfferResult, CreateOfferResult, accept_offer, create_offer},
};
use crate::features::spaces::dto::{
    DeviceKeyPackage, MemberRecoveryKeyPackage, RotateSpaceKeyRequest,
};
use crate::{
    app::router::build_router,
    features::common::{ErrorResponse, SpaceRefusal},
    platform::{state::AppState, state_store::InMemoryStore, test_support::test_config},
};

use super::repositories::{
    AppendResult, append_operation, list_operations, load_append_signing_key,
};

use crate::platform::test_support::required_test_database_url;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

async fn test_pool() -> PgPool {
    let database_url = required_test_database_url();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .expect("connect postgres");
    MIGRATOR.run(&pool).await.expect("run migrations");
    pool
}

#[tokio::test]
async fn append_is_signed_authorized_and_idempotent() {
    let pool = test_pool().await;

    let user_id = Uuid::new_v4();
    let (_, envelope) = operation_fixture(&pool, user_id).await;
    let space_id = envelope.space_id;
    let signing_key = SigningKey::from_bytes(&[17; 32]);

    let authorization = load_append_signing_key(&pool, user_id, &envelope)
        .await
        .expect("load authorization")
        .expect("authorized");
    assert!(authorization.can_write);
    envelope
        .verify(&authorization.signing_public_key)
        .expect("valid device signature");

    let first_sequence =
        match append_operation(&pool, user_id, &envelope, 1_000_000_000, 1_000_000_000)
            .await
            .expect("append")
        {
            AppendResult::Accepted(sequence) => sequence,
            _ => panic!("first append must be accepted"),
        };
    match append_operation(&pool, user_id, &envelope, 1_000_000_000, 1_000_000_000)
        .await
        .expect("retry append")
    {
        AppendResult::Duplicate(sequence) => assert_eq!(sequence, first_sequence),
        _ => panic!("identical retry must be idempotent"),
    }
    let initial_space_bytes: i64 =
        sqlx::query_scalar("SELECT operation_bytes FROM security_spaces WHERE id = $1")
            .bind(space_id)
            .fetch_one(&pool)
            .await
            .expect("load initial space usage");
    let initial_account_bytes: i64 =
        sqlx::query_scalar("SELECT operation_bytes FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("load initial account usage");
    assert!(initial_space_bytes > 0);
    assert_eq!(initial_account_bytes, initial_space_bytes);

    let mut conflicting_retry = envelope.clone();
    conflicting_retry.ciphertext = vec![99_u8];
    conflicting_retry.sign(&signing_key);
    assert!(matches!(
        append_operation(
            &pool,
            user_id,
            &conflicting_retry,
            1_000_000_000,
            1_000_000_000,
        )
        .await
        .expect("conflicting retry"),
        AppendResult::ConflictingDuplicate
    ));

    let mut concurrent_envelope = envelope.clone();
    concurrent_envelope.client_op_id = Uuid::new_v4();
    concurrent_envelope.ciphertext = vec![42_u8];
    concurrent_envelope.sign(&signing_key);
    let (left, right) = tokio::join!(
        append_operation(
            &pool,
            user_id,
            &concurrent_envelope,
            1_000_000_000,
            1_000_000_000
        ),
        append_operation(
            &pool,
            user_id,
            &concurrent_envelope,
            1_000_000_000,
            1_000_000_000
        ),
    );
    let concurrent_results = [
        left.expect("left concurrent append"),
        right.expect("right concurrent append"),
    ];
    assert_eq!(
        concurrent_results
            .iter()
            .filter(|result| matches!(result, AppendResult::Accepted(_)))
            .count(),
        1
    );
    assert_eq!(
        concurrent_results
            .iter()
            .filter(|result| matches!(result, AppendResult::Duplicate(_)))
            .count(),
        1
    );
    let last_sequence = concurrent_results
        .iter()
        .find_map(|result| match result {
            AppendResult::Accepted(sequence) | AppendResult::Duplicate(sequence) => Some(*sequence),
            _ => None,
        })
        .expect("concurrent sequence");
    let allocated_sequence: i64 =
        sqlx::query_scalar("SELECT next_sequence FROM security_spaces WHERE id = $1")
            .bind(space_id)
            .fetch_one(&pool)
            .await
            .expect("load allocated sequence");
    assert_eq!(u64::try_from(allocated_sequence).unwrap(), last_sequence);

    let current_space_bytes: i64 =
        sqlx::query_scalar("SELECT operation_bytes FROM security_spaces WHERE id = $1")
            .bind(space_id)
            .fetch_one(&pool)
            .await
            .expect("load space usage");
    let current_account_bytes: i64 =
        sqlx::query_scalar("SELECT operation_bytes FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("load account usage");
    assert!(current_space_bytes > initial_space_bytes);
    assert_eq!(current_account_bytes, current_space_bytes);

    let mut over_quota = envelope.clone();
    over_quota.client_op_id = Uuid::new_v4();
    over_quota.ciphertext = vec![51_u8];
    over_quota.sign(&signing_key);
    assert!(matches!(
        append_operation(
            &pool,
            user_id,
            &over_quota,
            u64::try_from(current_space_bytes).unwrap(),
            u64::try_from(current_account_bytes).unwrap(),
        )
        .await
        .expect("quota rejection"),
        AppendResult::StorageQuotaExceeded
    ));
    let sequence_after_rejection: i64 =
        sqlx::query_scalar("SELECT next_sequence FROM security_spaces WHERE id = $1")
            .bind(space_id)
            .fetch_one(&pool)
            .await
            .expect("load sequence after quota rejection");
    assert_eq!(sequence_after_rejection, allocated_sequence);

    let listed = list_operations(&pool, user_id, space_id, 0, 100, 8 * 1024 * 1024)
        .await
        .expect("list operations")
        .expect("read access");
    assert_eq!(listed.effective_since, 0);
    assert_eq!(listed.operations.len(), 2);
    assert_eq!(listed.operations[0].envelope, envelope);
    let byte_bounded = list_operations(&pool, user_id, space_id, 0, 100, 1)
        .await
        .expect("list byte-bounded operations")
        .expect("read access");
    assert_eq!(byte_bounded.operations.len(), 1);

    sqlx::query(
        "UPDATE security_space_members SET history_start_seq = $3 WHERE space_id = $1 AND user_id = $2",
    )
    .bind(space_id)
    .bind(user_id)
    .bind(i64::try_from(last_sequence).unwrap())
    .execute(&pool)
    .await
    .expect("advance membership history boundary");
    let bounded = list_operations(&pool, user_id, space_id, 0, 100, 8 * 1024 * 1024)
        .await
        .expect("list bounded operations")
        .expect("bounded read access");
    assert_eq!(bounded.effective_since, last_sequence);
    assert!(bounded.operations.is_empty());

    let recipient_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO users (
            id, username, opaque_record, encrypted_master_key,
            public_key_bundle, recovery_verifier_hash
        ) VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(recipient_id)
    .bind(format!("oplog-recipient-{recipient_id}"))
    .bind(vec![1_u8])
    .bind(vec![2_u8; 49])
    .bind(vec![3_u8])
    .bind(vec![8_u8; 32])
    .execute(&pool)
    .await
    .expect("insert ownership recipient");
    sqlx::query(
        "INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1, $2, $3, 'editor', 1)",
    )
    .bind(Uuid::new_v4())
    .bind(space_id)
    .bind(recipient_id)
    .execute(&pool)
    .await
    .expect("insert recipient membership");
    let blob_id = Uuid::new_v4();
    let transferred_blob_bytes = 512_i64;
    sqlx::query(
        r#"
        INSERT INTO space_blobs (
            id, space_id, owner_user_id, created_by, ciphertext_sha256,
            size_padded, object_key, status
        ) VALUES ($1, $2, $3, $3, $4, $5, $6, 'ready')
        "#,
    )
    .bind(blob_id)
    .bind(space_id)
    .bind(user_id)
    .bind(vec![31_u8; 32])
    .bind(transferred_blob_bytes)
    .bind(format!("test/{space_id}/{blob_id}"))
    .execute(&pool)
    .await
    .expect("insert transferred blob");
    let transfer_id = match create_offer(
        &pool,
        user_id,
        OwnershipResourceKind::SecuritySpace,
        space_id,
        recipient_id,
    )
    .await
    .expect("create ownership offer")
    {
        CreateOfferResult::Created(offer) => offer.transfer_id,
        _ => panic!("ownership offer must be created"),
    };
    assert!(matches!(
        accept_offer(
            &pool,
            recipient_id,
            transfer_id,
            transferred_blob_bytes - 1,
            i64::MAX,
            u64::MAX,
        )
        .await
        .expect("reject blob over-quota ownership transfer"),
        AcceptOfferResult::BlobStorageQuotaExceeded
    ));
    assert!(matches!(
        accept_offer(
            &pool,
            recipient_id,
            transfer_id,
            i64::MAX,
            current_space_bytes - 1,
            u64::MAX,
        )
        .await
        .expect("reject over-quota ownership transfer"),
        AcceptOfferResult::OperationStorageQuotaExceeded
    ));
    assert!(matches!(
        accept_offer(
            &pool,
            recipient_id,
            transfer_id,
            i64::MAX,
            i64::MAX,
            u64::MAX
        )
        .await
        .expect("accept ownership transfer"),
        AcceptOfferResult::Accepted
    ));
    let transferred_owner: Uuid =
        sqlx::query_scalar("SELECT owner_user_id FROM security_spaces WHERE id = $1")
            .bind(space_id)
            .fetch_one(&pool)
            .await
            .expect("load transferred owner");
    assert_eq!(transferred_owner, recipient_id);
    let former_owner_bytes: i64 =
        sqlx::query_scalar("SELECT operation_bytes FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("load former owner operation usage");
    let recipient_bytes: i64 =
        sqlx::query_scalar("SELECT operation_bytes FROM users WHERE id = $1")
            .bind(recipient_id)
            .fetch_one(&pool)
            .await
            .expect("load recipient operation usage");
    assert_eq!(former_owner_bytes, 0);
    assert_eq!(recipient_bytes, current_space_bytes);
    let former_owner_blob_bytes: i64 =
        sqlx::query_scalar("SELECT blob_storage_bytes FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("load former owner blob usage");
    let recipient_blob_bytes: i64 =
        sqlx::query_scalar("SELECT blob_storage_bytes FROM users WHERE id = $1")
            .bind(recipient_id)
            .fetch_one(&pool)
            .await
            .expect("load recipient blob usage");
    let blob_owner: Uuid =
        sqlx::query_scalar("SELECT owner_user_id FROM space_blobs WHERE space_id = $1 AND id = $2")
            .bind(space_id)
            .bind(blob_id)
            .fetch_one(&pool)
            .await
            .expect("load transferred blob owner");
    assert_eq!(former_owner_blob_bytes, 0);
    assert_eq!(recipient_blob_bytes, transferred_blob_bytes);
    assert_eq!(blob_owner, recipient_id);

    pool.close().await;
}

async fn operation_fixture(pool: &PgPool, user_id: Uuid) -> (Uuid, OperationEnvelopeV1) {
    let workspace_id = Uuid::new_v4();
    let space_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let signing_key = SigningKey::from_bytes(&[17; 32]);

    sqlx::query(
        r#"
        INSERT INTO users (
            id, username, opaque_record, encrypted_master_key,
            public_key_bundle, recovery_verifier_hash
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(user_id)
    .bind(format!("oplog-{user_id}"))
    .bind(vec![1_u8])
    .bind(vec![2_u8; 49])
    .bind(vec![3_u8])
    .bind(vec![7_u8; 32])
    .execute(pool)
    .await
    .expect("insert user");
    sqlx::query(
        "INSERT INTO workspaces (id, owner_user_id, kind, encrypted_metadata) VALUES ($1, $2, 'personal', $3)",
    )
    .bind(workspace_id)
    .bind(user_id)
    .bind(vec![4_u8])
    .execute(pool)
    .await
    .expect("insert workspace");
    sqlx::query(
        "INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform) VALUES ($1, $2, $3, $4, $5, 'web')",
    )
    .bind(device_id)
    .bind(user_id)
    .bind(signing_key.verifying_key().as_bytes().as_slice())
    .bind(vec![5_u8; 32])
    .bind(vec![6_u8])
    .execute(pool)
    .await
    .expect("insert device");
    sqlx::query(
        "INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata) VALUES ($1, $2, $3, $3, $4)",
    )
    .bind(space_id)
    .bind(workspace_id)
    .bind(user_id)
    .bind(vec![7_u8])
    .execute(pool)
    .await
    .expect("insert space");
    sqlx::query(
        "INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1, $2, $3, 'owner', 1)",
    )
    .bind(Uuid::new_v4())
    .bind(space_id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("insert space membership");

    let mut envelope = OperationEnvelopeV1 {
        space_id,
        stream_id: Uuid::new_v4(),
        client_op_id: Uuid::new_v4(),
        author_device_id: device_id,
        key_epoch: 1,
        envelope_kind: EnvelopeKind::Operation,
        cipher_suite: EnvelopeCipherSuite::Xchacha20Poly1305,
        nonce: vec![9; 24],
        ciphertext: vec![10, 11],
        signature: Vec::new(),
    };
    envelope.sign(&signing_key);

    (workspace_id, envelope)
}

async fn usage(pool: &PgPool, owner: Uuid) -> (i64, i64) {
    sqlx::query_as("SELECT u.operation_bytes, COALESCE((SELECT sum(octet_length(o.nonce)+octet_length(o.ciphertext)+octet_length(o.signature)+192)::bigint FROM operation_log o JOIN security_spaces s ON s.id=o.space_id WHERE s.owner_user_id=u.id),0) FROM users u WHERE id=$1")
        .bind(owner).fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn deleting_operations_spaces_and_workspaces_releases_only_their_charge() {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, first) = operation_fixture(&pool, owner).await;
    let other_space = Uuid::new_v4();
    sqlx::query("INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata) VALUES ($1,$2,$3,$3,$4)")
        .bind(other_space).bind(workspace).bind(owner).bind(b"metadata".as_slice()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1,$2,$3,'owner',1)")
        .bind(Uuid::new_v4()).bind(other_space).bind(owner).execute(&pool).await.unwrap();
    for (space, size) in [(first.space_id, 512_i64), (other_space, 1024)] {
        let blob_id = Uuid::new_v4();
        sqlx::query("INSERT INTO space_blobs (id, space_id, owner_user_id, created_by, ciphertext_sha256, size_padded, object_key, status) VALUES ($1,$2,$3,$3,$4,$5,$6,'ready')")
            .bind(blob_id).bind(space).bind(owner).bind(vec![31_u8;32]).bind(size).bind(format!("test/{space}/{blob_id}"))
            .execute(&pool).await.unwrap();
    }
    let mut second = first.clone();
    second.space_id = other_space;
    second.client_op_id = Uuid::new_v4();
    second.sign(&SigningKey::from_bytes(&[17; 32]));
    assert!(matches!(
        append_operation(&pool, owner, &first, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::Accepted(1)
    ));
    assert!(matches!(
        append_operation(&pool, owner, &second, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::Accepted(1)
    ));
    let charge =
        i64::try_from(first.nonce.len() + first.ciphertext.len() + first.signature.len() + 192)
            .unwrap();
    assert_eq!(usage(&pool, owner).await, (2 * charge, 2 * charge));
    sqlx::query("DELETE FROM operation_log WHERE space_id=$1")
        .bind(first.space_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(usage(&pool, owner).await, (charge, charge));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT blob_storage_bytes FROM users WHERE id=$1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap(),
        1536
    );
    let mut replacement = first.clone();
    replacement.client_op_id = Uuid::new_v4();
    replacement.sign(&SigningKey::from_bytes(&[17; 32]));
    assert!(matches!(
        append_operation(&pool, owner, &replacement, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::Accepted(2)
    ));
    sqlx::query("DELETE FROM security_spaces WHERE id=$1")
        .bind(first.space_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        usage(&pool, owner).await,
        (charge, charge),
        "space purge must preserve only other space usage"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT blob_storage_bytes FROM users WHERE id=$1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap(),
        1024
    );
    sqlx::query("DELETE FROM workspaces WHERE id=$1")
        .bind(workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(usage(&pool, owner).await, (0, 0));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT blob_storage_bytes FROM users WHERE id=$1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn distinct_concurrent_appends_allocate_sequences_without_lock_upgrade_deadlock() {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (_, first) = operation_fixture(&pool, owner).await;
    let mut second = first.clone();
    second.client_op_id = Uuid::new_v4();
    second.sign(&SigningKey::from_bytes(&[17; 32]));
    let label = format!("append-concurrency-{}", Uuid::new_v4());
    let url = required_test_database_url();
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let workers = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.application_name(&label))
        .await
        .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM security_spaces WHERE id=$1 FOR SHARE")
        .bind(first.space_id)
        .execute(&mut *gate)
        .await
        .unwrap();
    let a_pool = workers.clone();
    let a = first.clone();
    let left =
        tokio::spawn(
            async move { append_operation(&a_pool, owner, &a, 1_000_000, 1_000_000).await },
        );
    let b_pool = workers.clone();
    let right = tokio::spawn(async move {
        append_operation(&b_pool, owner, &second, 1_000_000, 1_000_000).await
    });
    // Observe BOTH real requests blocked at the space boundary before opening
    // the gate. The old SHARE->UPDATE path now deterministically deadlocks;
    // the UPDATE-first path queues both and makes progress after release.
    let waiting=tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let count: i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock'")
                .bind(&label).fetch_one(&pool).await.unwrap();
            if count==2 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await;
    gate.commit().await.unwrap();
    waiting.expect("both appends must reach the locked space boundary");
    let (left, right) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(left, right)
    })
    .await
    .unwrap();
    let mut sequences = [
        left.unwrap()
            .expect("left distinct append must not deadlock"),
        right
            .unwrap()
            .expect("right distinct append must not deadlock"),
    ]
    .map(|result| match result {
        AppendResult::Accepted(sequence) => sequence,
        _ => panic!("distinct operation must be accepted"),
    });
    sequences.sort();
    assert_eq!(sequences, [1, 2]);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT next_sequence FROM security_spaces WHERE id=$1")
            .bind(first.space_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    let charge =
        i64::try_from(first.nonce.len() + first.ciphertext.len() + first.signature.len() + 192)
            .unwrap();
    assert_eq!(usage(&pool, owner).await, (2 * charge, 2 * charge));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT operation_bytes FROM security_spaces WHERE id=$1")
            .bind(first.space_id)
            .fetch_one(&pool)
            .await
            .unwrap(),
        2 * charge
    );
    workers.close().await;
    sqlx::query("DELETE FROM workspaces WHERE owner_user_id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn operation_usage_migration_repairs_live_and_empty_accounts_after_newer_migration() {
    let pool = test_pool().await;
    // Identifier contains only this literal prefix and locally generated hex.
    let schema = format!("usage_migration_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .unwrap();
    let url = required_test_database_url();
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let isolated = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    let before = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|m| m.version != 202610150002)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    // Reproduce the controller's real upgrade order: 003 already applied, 002
    // introduced later. Exercise SQLx's migration ledger, not just raw SQL.
    before.run(&isolated).await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version=202610150003)"
        )
        .fetch_one(&isolated)
        .await
        .unwrap()
    );
    let live = Uuid::new_v4();
    let empty = Uuid::new_v4();
    let (_, live_envelope) = operation_fixture(&isolated, live).await;
    let (empty_workspace, empty_envelope) = operation_fixture(&isolated, empty).await;
    for (owner, envelope) in [(live, &live_envelope), (empty, &empty_envelope)] {
        assert!(matches!(
            append_operation(&isolated, owner, envelope, 1_000_000, 1_000_000)
                .await
                .unwrap(),
            AppendResult::Accepted(1)
        ));
    }
    sqlx::query("DELETE FROM workspaces WHERE id=$1")
        .bind(empty_workspace)
        .execute(&isolated)
        .await
        .unwrap();
    let charge = i64::try_from(
        live_envelope.nonce.len()
            + live_envelope.ciphertext.len()
            + live_envelope.signature.len()
            + 192,
    )
    .unwrap();
    assert_eq!(
        usage(&isolated, empty).await,
        (charge, 0),
        "old trigger must reproduce existing drift"
    );
    sqlx::query("UPDATE users SET operation_bytes=operation_bytes+999 WHERE id=$1")
        .bind(live)
        .execute(&isolated)
        .await
        .unwrap();
    sqlx::query("UPDATE security_spaces SET operation_bytes=operation_bytes+123 WHERE id=$1")
        .bind(live_envelope.space_id)
        .execute(&isolated)
        .await
        .unwrap();
    MIGRATOR.run(&isolated).await.unwrap();
    assert_eq!(usage(&isolated, live).await, (charge, charge));
    assert_eq!(usage(&isolated, empty).await, (0, 0));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT operation_bytes FROM security_spaces WHERE id=$1")
            .bind(live_envelope.space_id)
            .fetch_one(&isolated)
            .await
            .unwrap(),
        charge
    );
    // Also exercise a fresh install in an empty schema through SQLx.
    isolated.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .unwrap();
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let fresh = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    MIGRATOR.run(&fresh).await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version=202610150002)"
        )
        .fetch_one(&fresh)
        .await
        .unwrap()
    );
    fresh.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .unwrap();
}

async fn remove_fixture(pool: &PgPool, workspace: Uuid, owner: Uuid) {
    sqlx::query("DELETE FROM workspaces WHERE id=$1")
        .bind(workspace)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
}

async fn sequence_and_usage(pool: &PgPool, space: Uuid) -> (i64, i64) {
    sqlx::query_as("SELECT next_sequence, operation_bytes FROM security_spaces WHERE id=$1")
        .bind(space)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn retry_after_losing_access_is_refused_with_the_reason() {
    let pool = test_pool().await;
    for changed in ["device", "member"] {
        let owner = Uuid::new_v4();
        let (workspace, envelope) = operation_fixture(&pool, owner).await;
        assert!(matches!(
            append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
                .await
                .unwrap(),
            AppendResult::Accepted(1)
        ));
        let expected = if changed == "device" {
            sqlx::query("UPDATE devices SET status='revoked', revoked_at=now() WHERE id=$1")
                .bind(envelope.author_device_id)
                .execute(&pool)
                .await
                .unwrap();
            SpaceRefusal::DeviceRevoked
        } else {
            sqlx::query("UPDATE security_space_members SET status='revoked', revoked_at=now() WHERE space_id=$1 AND user_id=$2").bind(envelope.space_id).bind(owner).execute(&pool).await.unwrap();
            SpaceRefusal::MembershipEnded
        };
        match append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
            .await
            .unwrap()
        {
            AppendResult::Refused(reason) => assert_eq!(reason, expected),
            _ => panic!("retry after {changed} change must be refused"),
        }
        remove_fixture(&pool, workspace, owner).await;
    }
}

#[tokio::test]
async fn exact_retry_survives_rotation_and_role_change() {
    let pool = test_pool().await;
    for changed in ["epoch", "reader"] {
        let owner = Uuid::new_v4();
        let (workspace, envelope) = operation_fixture(&pool, owner).await;
        assert!(matches!(
            append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
                .await
                .unwrap(),
            AppendResult::Accepted(1)
        ));
        let before = sequence_and_usage(&pool, envelope.space_id).await;
        if changed == "epoch" {
            sqlx::query("UPDATE security_spaces SET current_key_epoch=2 WHERE id=$1")
                .bind(envelope.space_id)
                .execute(&pool)
                .await
                .unwrap();
        } else {
            sqlx::query(
                "UPDATE security_space_members SET role='reader' WHERE space_id=$1 AND user_id=$2",
            )
            .bind(envelope.space_id)
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
        }
        assert!(
            matches!(
                append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
                    .await
                    .unwrap(),
                AppendResult::Duplicate(1)
            ),
            "exact retry must survive a {changed} change"
        );
        assert_eq!(sequence_and_usage(&pool, envelope.space_id).await, before);
        remove_fixture(&pool, workspace, owner).await;
    }
}

#[tokio::test]
async fn exact_retry_ignores_a_full_quota() {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, envelope) = operation_fixture(&pool, owner).await;
    assert!(matches!(
        append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::Accepted(1)
    ));
    let (_, used) = sequence_and_usage(&pool, envelope.space_id).await;
    let used = u64::try_from(used).unwrap();
    assert!(matches!(
        append_operation(&pool, owner, &envelope, used, used)
            .await
            .unwrap(),
        AppendResult::Duplicate(1)
    ));
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn same_id_with_other_bytes_conflicts_even_after_rotation() {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, envelope) = operation_fixture(&pool, owner).await;
    assert!(matches!(
        append_operation(&pool, owner, &envelope, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::Accepted(1)
    ));
    sqlx::query("UPDATE security_spaces SET current_key_epoch=2 WHERE id=$1")
        .bind(envelope.space_id)
        .execute(&pool)
        .await
        .unwrap();
    let mut other = envelope.clone();
    other.ciphertext = vec![99];
    other.sign(&SigningKey::from_bytes(&[17; 32]));
    assert!(matches!(
        append_operation(&pool, owner, &other, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::ConflictingDuplicate
    ));
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn refusals_are_checked_in_the_documented_order() {
    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, envelope) = operation_fixture(&pool, owner).await;
    let mut fresh = envelope.clone();
    fresh.client_op_id = Uuid::new_v4();
    fresh.sign(&SigningKey::from_bytes(&[17; 32]));
    // Reader and stale epoch at once: the role is named first. A full quota
    // is only reached when everything before it passes.
    sqlx::query("UPDATE security_spaces SET current_key_epoch=2 WHERE id=$1")
        .bind(envelope.space_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE security_space_members SET role='reader' WHERE space_id=$1 AND user_id=$2")
        .bind(envelope.space_id)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        append_operation(&pool, owner, &fresh, 0, 0).await.unwrap(),
        AppendResult::Refused(SpaceRefusal::ReadOnly)
    ));
    sqlx::query("UPDATE security_space_members SET role='editor' WHERE space_id=$1 AND user_id=$2")
        .bind(envelope.space_id)
        .bind(owner)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        append_operation(&pool, owner, &fresh, 0, 0).await.unwrap(),
        AppendResult::Refused(SpaceRefusal::StaleEpoch)
    ));
    sqlx::query("UPDATE security_spaces SET current_key_epoch=1 WHERE id=$1")
        .bind(envelope.space_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        append_operation(&pool, owner, &fresh, 0, 0).await.unwrap(),
        AppendResult::StorageQuotaExceeded
    ));
    remove_fixture(&pool, workspace, owner).await;
}

struct Http {
    app: axum::Router,
    state: AppState,
}

async fn http(pool: &PgPool) -> Http {
    let mut config = test_config();
    config.database_url = required_test_database_url();
    let store = Arc::new(InMemoryStore::new(Duration::from_secs(
        config.valkey_ttl_seconds,
    )));
    let mut state = AppState::new(pool.clone(), config, store).expect("app state");
    // Sessions here are minted directly; the revoked-session 401 has its own tests.
    state.account_state_checks_enabled = false;
    let app = build_router(state.clone()).expect("router");
    Http { app, state }
}

impl Http {
    async fn call(
        &self,
        user: Uuid,
        request: axum::http::request::Builder,
        body: Vec<u8>,
    ) -> (StatusCode, String, String) {
        let token = self
            .state
            .issue_access_token(user, &format!("oplog-{user}"), Uuid::new_v4())
            .unwrap();
        let request = request
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/msgpack")
            .header(header::ACCEPT, "application/msgpack")
            .header(header::CONTENT_LENGTH, body.len())
            .body(Body::from(body))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        match rmp_serde::from_slice::<ErrorResponse>(&bytes) {
            Ok(error) => (status, error.code, error.message),
            Err(_) => (status, String::new(), String::new()),
        }
    }

    async fn post(
        &self,
        user: Uuid,
        envelope: &OperationEnvelopeV1,
    ) -> (StatusCode, String, String) {
        let mut body = Vec::new();
        AppendOperationRequest {
            envelope: envelope.clone(),
        }
        .serialize(
            &mut rmp_serde::Serializer::new(&mut body)
                .with_struct_map()
                .with_human_readable(),
        )
        .unwrap();
        self.call(
            user,
            Request::builder().method("POST").uri("/operations"),
            body,
        )
        .await
    }

    async fn get(&self, user: Uuid, uri: String) -> (StatusCode, String, String) {
        self.call(user, Request::builder().method("GET").uri(uri), Vec::new())
            .await
    }
}

/// A second user with an own active device, outside every space.
async fn other_user(pool: &PgPool, key: [u8; 32]) -> (Uuid, Uuid, SigningKey) {
    let user = Uuid::new_v4();
    let device = Uuid::new_v4();
    let signing_key = SigningKey::from_bytes(&key);
    sqlx::query("INSERT INTO users (id, username, opaque_record, encrypted_master_key, public_key_bundle, recovery_verifier_hash) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(user).bind(format!("oplog-{user}")).bind(vec![1_u8]).bind(vec![2_u8; 49]).bind(vec![3_u8]).bind(vec![9_u8; 32])
        .execute(pool).await.unwrap();
    sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform) VALUES ($1, $2, $3, $4, $5, 'web')")
        .bind(device).bind(user).bind(signing_key.verifying_key().as_bytes().as_slice()).bind(vec![5_u8; 32]).bind(vec![6_u8])
        .execute(pool).await.unwrap();
    (user, device, signing_key)
}

async fn join(pool: &PgPool, space: Uuid, user: Uuid, role: &str, status: &str) {
    sqlx::query("INSERT INTO security_space_members (id, space_id, user_id, role, status, key_epoch) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(Uuid::new_v4()).bind(space).bind(user).bind(role).bind(status)
        .execute(pool).await.unwrap();
}

fn authored(base: &OperationEnvelopeV1, device: Uuid, key: &SigningKey) -> OperationEnvelopeV1 {
    let mut envelope = base.clone();
    envelope.client_op_id = Uuid::new_v4();
    envelope.author_device_id = device;
    envelope.sign(key);
    envelope
}

/// A snapshot replaces the history on every device, so only a key rotation, which
/// the owner makes for all items at once, may store one.
#[tokio::test]
async fn snapshots_are_accepted_only_from_key_rotation() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let space = base.space_id;
    let key = SigningKey::from_bytes(&[17; 32]);
    let log = || async {
        sqlx::query_as::<_, (i64, String)>(
            "SELECT space_seq, envelope_kind FROM operation_log WHERE space_id = $1 ORDER BY space_seq",
        )
        .bind(space)
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    assert_eq!(api.post(owner, &base).await.0, StatusCode::OK);

    let mut snapshot = authored(&base, base.author_device_id, &key);
    snapshot.envelope_kind = EnvelopeKind::Snapshot;
    snapshot.sign(&key);
    let (status, code, _) = api.post(owner, &snapshot).await;
    assert_eq!((status.as_u16(), code.as_str()), (400, "invalid_request"));
    assert_eq!(log().await, [(1, "operation".to_string())]);

    snapshot.key_epoch = 2;
    snapshot.sign(&key);
    let mut body = Vec::new();
    RotateSpaceKeyRequest {
        rotation_id: Uuid::new_v4(),
        expected_key_epoch: 1,
        new_key_epoch: 2,
        base_space_seq: 1,
        new_encrypted_metadata: vec![1],
        remaining_device_packages: vec![DeviceKeyPackage {
            device_id: base.author_device_id,
            key_epoch: 2,
            encrypted_key_package: vec![1],
        }],
        remaining_recovery_packages: vec![MemberRecoveryKeyPackage {
            user_id: owner,
            key_epoch: 2,
            encrypted_key_package: vec![2; 49],
        }],
        snapshots: vec![snapshot],
        quarantined_streams: Vec::new(),
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    let uri = format!("/spaces/{space}/rotate-key");
    let request = Request::builder().method("POST").uri(uri);
    let (status, _, message) = api.call(owner, request, body).await;
    assert_eq!(status, StatusCode::OK, "{message}");
    assert_eq!(
        log().await,
        [(1, "operation".to_string()), (2, "snapshot".to_string())]
    );
    remove_fixture(&pool, workspace, owner).await;
}

/// The members as `GET /spaces/{id}/members` answers `caller`.
async fn listed_members(
    api: &Http,
    caller: Uuid,
    space: Uuid,
) -> Vec<crate::features::spaces::dto::SpaceMemberSummary> {
    let token = api
        .state
        .issue_access_token(caller, &format!("oplog-{caller}"), Uuid::new_v4())
        .unwrap();
    let request = Request::builder()
        .method("GET")
        .uri(format!("/spaces/{space}/members"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::ACCEPT, "application/msgpack")
        .body(Body::empty())
        .unwrap();
    let response = api.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let mut deserializer = rmp_serde::Deserializer::new(bytes.as_ref()).with_human_readable();
    serde::Deserialize::deserialize(&mut deserializer)
        .map(|response: crate::features::spaces::dto::ListSpaceMembersResponse| response.members)
        .expect("members response")
}

async fn suspend(pool: &PgPool, user: Uuid) {
    sqlx::query("UPDATE users SET suspended_at = now() WHERE id = $1")
        .bind(user)
        .execute(pool)
        .await
        .unwrap();
}

/// An owner, a suspended editor and an active editor in one space.
async fn space_with_a_suspended_member(
    pool: &PgPool,
) -> (Uuid, OperationEnvelopeV1, Uuid, Uuid, Uuid) {
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(pool, owner).await;
    let (suspended, _, _) = other_user(pool, [61; 32]).await;
    let (active, _, _) = other_user(pool, [62; 32]).await;
    join(pool, base.space_id, suspended, "editor", "active").await;
    join(pool, base.space_id, active, "editor", "active").await;
    suspend(pool, suspended).await;
    (workspace, base, owner, suspended, active)
}

#[tokio::test]
async fn a_suspended_member_is_listed_with_a_mark() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let (workspace, base, owner, suspended, active) = space_with_a_suspended_member(&pool).await;

    let members = listed_members(&api, owner, base.space_id).await;
    let mark = |user: Uuid| {
        members
            .iter()
            .find(|member| member.user_id == user)
            .map(|member| member.suspended)
    };
    assert_eq!(members.len(), 3);
    assert_eq!(mark(suspended), Some(true));
    assert_eq!(mark(active), Some(false));
    assert_eq!(mark(owner), Some(false));
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn a_non_owner_does_not_see_the_suspension_mark() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let (workspace, base, owner, suspended, active) = space_with_a_suspended_member(&pool).await;

    for caller in [active, suspended] {
        let members = listed_members(&api, caller, base.space_id).await;
        assert_eq!(members.len(), 3);
        assert!(
            members.iter().any(|member| member.user_id == suspended),
            "the member stays listed so a rotation can cover it"
        );
        assert!(members.iter().all(|member| !member.suspended));
    }
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn suspension_keeps_the_membership() {
    let pool = test_pool().await;
    let (workspace, base, owner, suspended, _) = space_with_a_suspended_member(&pool).await;
    let status: String = sqlx::query_scalar(
        "SELECT status FROM security_space_members WHERE space_id = $1 AND user_id = $2",
    )
    .bind(base.space_id)
    .bind(suspended)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "active");
    remove_fixture(&pool, workspace, owner).await;
}

/// A rotation body for `target` removed or `None` for an invite rotation,
/// built the way a client builds it: from the member list the server answered.
async fn rotation_from_the_member_list(
    pool: &PgPool,
    api: &Http,
    owner: Uuid,
    space: Uuid,
    target: Option<Uuid>,
) -> Vec<u8> {
    let members = listed_members(api, owner, space).await;
    let remaining: Vec<Uuid> = members
        .iter()
        .map(|member| member.user_id)
        .filter(|user| Some(*user) != target)
        .collect();
    let devices: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM devices WHERE user_id = ANY($1) AND status = 'active'")
            .bind(&remaining)
            .fetch_all(pool)
            .await
            .unwrap();
    let base_space_seq: i64 =
        sqlx::query_scalar("SELECT next_sequence FROM security_spaces WHERE id = $1")
            .bind(space)
            .fetch_one(pool)
            .await
            .unwrap();
    let mut body = Vec::new();
    RotateSpaceKeyRequest {
        rotation_id: Uuid::new_v4(),
        expected_key_epoch: 1,
        new_key_epoch: 2,
        base_space_seq: u64::try_from(base_space_seq).unwrap(),
        new_encrypted_metadata: vec![1],
        remaining_device_packages: devices
            .into_iter()
            .map(|device_id| DeviceKeyPackage {
                device_id,
                key_epoch: 2,
                encrypted_key_package: vec![1],
            })
            .collect(),
        remaining_recovery_packages: remaining
            .into_iter()
            .map(|user_id| MemberRecoveryKeyPackage {
                user_id,
                key_epoch: 2,
                encrypted_key_package: vec![2; 49],
            })
            .collect(),
        snapshots: Vec::new(),
        quarantined_streams: Vec::new(),
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    body
}

#[tokio::test]
async fn an_invite_rotation_with_a_suspended_member_passes() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let (workspace, base, owner, suspended, _) = space_with_a_suspended_member(&pool).await;
    let space = base.space_id;

    let body = rotation_from_the_member_list(&pool, &api, owner, space, None).await;
    let request = Request::builder()
        .method("POST")
        .uri(format!("/spaces/{space}/rotate-key"));
    let (status, code, message) = api.call(owner, request, body).await;
    assert_eq!(status, StatusCode::OK, "{code} {message}");
    let epoch: i32 =
        sqlx::query_scalar("SELECT current_key_epoch FROM security_spaces WHERE id = $1")
            .bind(space)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(epoch, 2);
    let covered: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM security_space_recovery_keys WHERE space_id = $1 AND user_id = $2 AND key_epoch = 2)",
    )
    .bind(space)
    .bind(suspended)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(covered, "the suspended member receives the new epoch's key");
    remove_fixture(&pool, workspace, owner).await;
}

/// A rotation body of the owner's own device and recovery package, with every stream
/// of the log left out (no snapshots).
fn rotation_without_snapshots(
    owner: Uuid,
    device: Uuid,
    epoch: u32,
    base_space_seq: i64,
    quarantined: Vec<Uuid>,
) -> Vec<u8> {
    let mut body = Vec::new();
    RotateSpaceKeyRequest {
        rotation_id: Uuid::new_v4(),
        expected_key_epoch: epoch - 1,
        new_key_epoch: epoch,
        base_space_seq: u64::try_from(base_space_seq).unwrap(),
        new_encrypted_metadata: vec![u8::try_from(epoch).unwrap()],
        remaining_device_packages: vec![DeviceKeyPackage {
            device_id: device,
            key_epoch: epoch,
            encrypted_key_package: vec![u8::try_from(epoch).unwrap()],
        }],
        remaining_recovery_packages: vec![MemberRecoveryKeyPackage {
            user_id: owner,
            key_epoch: epoch,
            encrypted_key_package: vec![2; 49],
        }],
        snapshots: Vec::new(),
        quarantined_streams: quarantined,
    }
    .serialize(
        &mut rmp_serde::Serializer::new(&mut body)
            .with_struct_map()
            .with_human_readable(),
    )
    .unwrap();
    body
}

/// A rotation without snapshots leaves the older items only in the log below the new
/// checkpoint, readable with the keys of their epochs. The clients rely on both
/// staying: the server deletes neither the packages of earlier epochs nor that log.
#[tokio::test]
async fn older_epoch_packages_and_the_log_below_the_checkpoint_stay_readable() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let space = base.space_id;
    let device = base.author_device_id;
    let key = SigningKey::from_bytes(&[17; 32]);
    let next_sequence = || async {
        sqlx::query_scalar::<_, i64>("SELECT next_sequence FROM security_spaces WHERE id = $1")
            .bind(space)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let rotate = |epoch: u32, base_space_seq: i64| {
        let body =
            rotation_without_snapshots(owner, device, epoch, base_space_seq, vec![base.stream_id]);
        let api = &api;
        async move {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/spaces/{space}/rotate-key"));
            let (status, code, message) = api.call(owner, request, body).await;
            assert_eq!(status, StatusCode::OK, "{code} {message}");
        }
    };

    // Epoch 1, then two rotations without snapshots, with an edit of epoch 2 between.
    assert_eq!(api.post(owner, &base).await.0, StatusCode::OK);
    rotate(2, next_sequence().await).await;
    let mut edit = authored(&base, device, &key);
    edit.key_epoch = 2;
    edit.sign(&key);
    assert_eq!(api.post(owner, &edit).await.0, StatusCode::OK);
    let checkpoint = next_sequence().await;
    rotate(3, checkpoint).await;

    let (current, start): (i32, i64) = sqlx::query_as(
        "SELECT current_key_epoch, current_state_start_seq FROM security_spaces WHERE id = $1",
    )
    .bind(space)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((current, start), (3, checkpoint));

    // The packages of every earlier epoch are still there.
    let device_epochs: Vec<i32> = sqlx::query_scalar(
        "SELECT key_epoch FROM security_space_device_keys WHERE space_id = $1 AND device_id = $2 ORDER BY key_epoch",
    )
    .bind(space)
    .bind(device)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(device_epochs.contains(&2), "{device_epochs:?}");
    assert!(device_epochs.contains(&3), "{device_epochs:?}");
    let recovery_epochs: Vec<i32> = sqlx::query_scalar(
        "SELECT key_epoch FROM security_space_recovery_keys WHERE space_id = $1 AND user_id = $2 ORDER BY key_epoch",
    )
    .bind(space)
    .bind(owner)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        recovery_epochs.contains(&2) && recovery_epochs.contains(&3),
        "{recovery_epochs:?}"
    );

    // A member reads the log below the checkpoint, from its start.
    let token = api
        .state
        .issue_access_token(owner, &format!("oplog-{owner}"), Uuid::new_v4())
        .unwrap();
    let request = Request::builder()
        .method("GET")
        .uri(format!("/operations?space_id={space}&since=0"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::ACCEPT, "application/msgpack")
        .body(Body::empty())
        .unwrap();
    let response = api.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    // The API's encoding: ids as text.
    let page = <super::dto::ListOperationsResponse as serde::Deserialize>::deserialize(
        &mut rmp_serde::Deserializer::from_read_ref(&bytes).with_human_readable(),
    )
    .unwrap();
    let read: Vec<(u64, u32)> = page
        .operations
        .iter()
        .map(|stored| (stored.space_seq, stored.envelope.key_epoch))
        .collect();
    // The checkpoint is the last operation the rotation covered: both items of the
    // older epochs are at or below it, and every one of them is served.
    assert_eq!(read, [(1, 1), (2, 2)]);
    assert!(
        read.iter()
            .all(|(seq, _)| i64::try_from(*seq).unwrap() <= checkpoint)
    );
    assert_eq!(page.operations[0].envelope, base);
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn the_owner_can_remove_a_suspended_member() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let (workspace, base, owner, suspended, _) = space_with_a_suspended_member(&pool).await;
    let space = base.space_id;

    let body = rotation_from_the_member_list(&pool, &api, owner, space, Some(suspended)).await;
    let request = Request::builder()
        .method("POST")
        .uri(format!("/spaces/{space}/members/{suspended}/revoke"));
    let (status, code, message) = api.call(owner, request, body).await;
    assert_eq!(status, StatusCode::OK, "{code} {message}");
    let status: String = sqlx::query_scalar(
        "SELECT status FROM security_space_members WHERE space_id = $1 AND user_id = $2",
    )
    .bind(space)
    .bind(suspended)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "revoked");
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn refusals_have_their_own_codes() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let space = base.space_id;
    let owner_key = SigningKey::from_bytes(&[17; 32]);

    let (reader, reader_device, reader_key) = other_user(&pool, [21; 32]).await;
    join(&pool, space, reader, "reader", "active").await;
    let reader_op = authored(&base, reader_device, &reader_key);
    let (status, code, _) = api.post(reader, &reader_op).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "space_read_only"));

    let (former, former_device, former_key) = other_user(&pool, [22; 32]).await;
    join(&pool, space, former, "editor", "revoked").await;
    let former_op = authored(&base, former_device, &former_key);
    let (status, code, _) = api.post(former, &former_op).await;
    assert_eq!(
        (status.as_u16(), code.as_str()),
        (403, "space_membership_ended")
    );
    let (status, code, _) = api
        .get(former, format!("/operations?space_id={space}"))
        .await;
    assert_eq!(
        (status.as_u16(), code.as_str()),
        (403, "space_membership_ended")
    );
    let (status, code, _) = api.get(former, format!("/spaces/{space}/devices")).await;
    assert_eq!(
        (status.as_u16(), code.as_str()),
        (403, "space_membership_ended")
    );
    // The member list keeps its single answer for every refusal.
    let (status, _, _) = api.get(reader, format!("/spaces/{space}/members")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, code, _) = api.get(former, format!("/spaces/{space}/members")).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "forbidden"));

    // The owner's second device was revoked; the session that sends the
    // request belongs to the user, not to that device.
    let revoked_device = Uuid::new_v4();
    let revoked_key = SigningKey::from_bytes(&[23; 32]);
    sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform, status, revoked_at) VALUES ($1, $2, $3, $4, $5, 'web', 'revoked', now())")
        .bind(revoked_device).bind(owner).bind(revoked_key.verifying_key().as_bytes().as_slice()).bind(vec![5_u8; 32]).bind(vec![6_u8])
        .execute(&pool).await.unwrap();
    let revoked_op = authored(&base, revoked_device, &revoked_key);
    let (status, code, _) = api.post(owner, &revoked_op).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "device_revoked"));

    let (outsider, outsider_device, outsider_key) = other_user(&pool, [24; 32]).await;
    let outsider_op = authored(&base, outsider_device, &outsider_key);
    let (status, code, _) = api.post(outsider, &outsider_op).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "forbidden"));

    sqlx::query("UPDATE security_spaces SET current_key_epoch=2 WHERE id=$1")
        .bind(space)
        .execute(&pool)
        .await
        .unwrap();
    let stale_op = authored(&base, base.author_device_id, &owner_key);
    let (status, code, _) = api.post(owner, &stale_op).await;
    assert_eq!((status.as_u16(), code.as_str()), (409, "stale_key_epoch"));
    // A reader on an old epoch is told about the role first.
    let stale_reader_op = authored(&base, reader_device, &reader_key);
    let (status, code, _) = api.post(reader, &stale_reader_op).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "space_read_only"));

    sqlx::query("UPDATE security_spaces SET status='deleted', deleted_at=now() WHERE id=$1")
        .bind(space)
        .execute(&pool)
        .await
        .unwrap();
    // An ended membership is named before the trash, also on the reads.
    let (status, code, _) = api.post(former, &former_op).await;
    assert_eq!(
        (status.as_u16(), code.as_str()),
        (403, "space_membership_ended")
    );
    let (status, code, _) = api
        .get(former, format!("/operations?space_id={space}"))
        .await;
    assert_eq!(
        (status.as_u16(), code.as_str()),
        (403, "space_membership_ended")
    );
    let (status, code, _) = api.get(former, format!("/spaces/{space}/devices")).await;
    assert_eq!(
        (status.as_u16(), code.as_str()),
        (403, "space_membership_ended")
    );
    let (status, code, _) = api.post(owner, &stale_op).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "space_trashed"));
    let (status, code, _) = api
        .get(owner, format!("/operations?space_id={space}"))
        .await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "space_trashed"));
    let (status, code, _) = api.get(owner, format!("/spaces/{space}/devices")).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "space_trashed"));
    let (status, code, _) = api.get(owner, format!("/spaces/{space}/members")).await;
    assert_eq!((status.as_u16(), code.as_str()), (403, "forbidden"));

    for user in [reader, former, outsider] {
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
    }
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn outsider_cannot_probe_spaces() {
    let pool = test_pool().await;
    let api = http(&pool).await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let (outsider, device, key) = other_user(&pool, [25; 32]).await;
    let missing = Uuid::new_v4();

    let existing_op = authored(&base, device, &key);
    let mut missing_op = existing_op.clone();
    missing_op.space_id = missing;
    missing_op.sign(&key);
    // A broken signature must not change the answer either.
    let mut existing_unsigned = existing_op.clone();
    existing_unsigned.signature = vec![0; 64];
    let mut missing_unsigned = missing_op.clone();
    missing_unsigned.signature = vec![0; 64];

    let answers = [
        api.post(outsider, &existing_op).await,
        api.post(outsider, &missing_op).await,
        api.post(outsider, &existing_unsigned).await,
        api.post(outsider, &missing_unsigned).await,
    ];
    assert_eq!(answers[0].0, StatusCode::FORBIDDEN);
    assert_eq!(answers[0].1, "forbidden");
    assert!(answers.iter().all(|answer| *answer == answers[0]));

    let existing = api
        .get(outsider, format!("/operations?space_id={}", base.space_id))
        .await;
    let absent = api
        .get(outsider, format!("/operations?space_id={missing}"))
        .await;
    assert_eq!(existing.0, StatusCode::FORBIDDEN);
    assert_eq!(existing.1, "forbidden");
    assert_eq!(existing, absent);

    let existing = api
        .get(outsider, format!("/spaces/{}/devices", base.space_id))
        .await;
    let absent = api
        .get(outsider, format!("/spaces/{missing}/devices"))
        .await;
    assert_eq!(existing.0, StatusCode::FORBIDDEN);
    assert_eq!(existing.1, "forbidden");
    assert_eq!(existing, absent);

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(outsider)
        .execute(&pool)
        .await
        .unwrap();
    remove_fixture(&pool, workspace, owner).await;
}

#[tokio::test]
async fn a_read_snapshot_is_repeatable_and_read_only() {
    use super::repositories::begin_read_snapshot;

    let pool = test_pool().await;
    let mut snapshot = begin_read_snapshot(&pool).await.unwrap();
    let isolation: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&mut *snapshot)
        .await
        .unwrap();
    let read_only: String = sqlx::query_scalar("SHOW transaction_read_only")
        .fetch_one(&mut *snapshot)
        .await
        .unwrap();
    snapshot.rollback().await.unwrap();
    assert_eq!(
        (isolation.as_str(), read_only.as_str()),
        ("repeatable read", "on")
    );
}

/// A member is told about the devices of the current members and about every
/// device that wrote an operation the member can read, revoked or not.
#[tokio::test]
async fn space_devices_are_recent_authors_and_active_member_devices() {
    use crate::features::spaces::repositories::list_space_devices;

    let pool = test_pool().await;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(&pool, owner).await;
    let space = base.space_id;
    let owner_device = base.author_device_id;
    let listed = |caller: Uuid| {
        let pool = pool.clone();
        async move {
            list_space_devices(&pool, caller, space)
                .await
                .unwrap()
                .expect("a member may list the devices")
                .into_iter()
                .map(|device| (device.device_id, device.active))
                .collect::<Vec<_>>()
        }
    };
    let sorted = |mut devices: Vec<(Uuid, bool)>| {
        devices.sort();
        devices
    };

    // An owner's revoked device without operations is never listed.
    let unused_revoked = Uuid::new_v4();
    sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform, status, revoked_at) VALUES ($1, $2, $3, $4, $5, 'web', 'revoked', now())")
        .bind(unused_revoked).bind(owner).bind(vec![8_u8; 32]).bind(vec![5_u8; 32]).bind(vec![6_u8])
        .execute(&pool).await.unwrap();
    let (early, early_device, early_key) = other_user(&pool, [51; 32]).await;
    let (left, left_device, left_key) = other_user(&pool, [52; 32]).await;
    let (late, late_device, late_key) = other_user(&pool, [53; 32]).await;
    let (reader, reader_device, _) = other_user(&pool, [54; 32]).await;
    let (gone, _, _) = other_user(&pool, [55; 32]).await;
    for (user, role, status) in [
        (early, "editor", "active"),
        (left, "editor", "active"),
        (late, "editor", "active"),
        (reader, "reader", "active"),
        (gone, "editor", "revoked"),
    ] {
        join(&pool, space, user, role, status).await;
    }

    // An empty log lists the active devices of the active members.
    assert_eq!(
        listed(owner).await,
        sorted(vec![
            (owner_device, true),
            (early_device, true),
            (left_device, true),
            (late_device, true),
            (reader_device, true),
        ])
    );

    for (user, device, key) in [
        (early, early_device, &early_key),
        (left, left_device, &left_key),
        (late, late_device, &late_key),
    ] {
        assert!(matches!(
            append_operation(
                &pool,
                user,
                &authored(&base, device, key),
                1_000_000,
                1_000_000
            )
            .await
            .unwrap(),
            AppendResult::Accepted(_)
        ));
    }
    // Sequence 1 by `early`, whose device is then revoked; 2 by `left`, who
    // then leaves with an active device; 3 by `late`, whose device is revoked.
    sqlx::query("UPDATE devices SET status='revoked', revoked_at=now() WHERE id = ANY($1)")
        .bind(vec![early_device, late_device])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE security_space_members SET status='revoked', revoked_at=now() WHERE space_id=$1 AND user_id=$2")
        .bind(space).bind(left)
        .execute(&pool).await.unwrap();
    sqlx::query(
        "UPDATE security_space_members SET history_start_seq=2 WHERE space_id=$1 AND user_id=$2",
    )
    .bind(space)
    .bind(reader)
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        listed(owner).await,
        sorted(vec![
            (owner_device, true),
            (early_device, false),
            (left_device, true),
            (late_device, false),
            (reader_device, true),
        ])
    );
    // A member whose history starts after sequence 2 does not need the
    // devices that wrote only before it.
    assert_eq!(
        listed(reader).await,
        sorted(vec![
            (owner_device, true),
            (late_device, false),
            (reader_device, true),
        ])
    );

    // The log goes with the workspace before its authors' devices can.
    remove_fixture(&pool, workspace, owner).await;
    for user in [early, left, late, reader, gone] {
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn operation_usage_migration_serializes_with_live_append_without_deadlock() {
    let pool = test_pool().await;
    // Schema and application names contain only literal prefixes and local UUIDs.
    let schema = format!("usage_append_migration_{}", Uuid::new_v4().simple());
    let migration_label = format!("usage-migrate-{}", Uuid::new_v4());
    let append_label = format!("usage-append-{}", Uuid::new_v4());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .unwrap();
    let url = required_test_database_url();
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let options = options.options([("search_path", schema.as_str())]);
    let isolated = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.clone())
        .await
        .unwrap();
    let before = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|m| m.version != 202610150002)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    };
    before.run(&isolated).await.unwrap();
    let owner = Uuid::new_v4();
    let (_, envelope) = operation_fixture(&isolated, owner).await;
    let space = envelope.space_id;
    let charge = i64::try_from(
        envelope.nonce.len() + envelope.ciphertext.len() + envelope.signature.len() + 192,
    )
    .unwrap();
    let migration_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone().application_name(&migration_label))
        .await
        .unwrap();
    let append_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.application_name(&append_label))
        .await
        .unwrap();
    // Hold the next table in the migration's lock order, so its security_spaces
    // table lock is granted before we start a real repository append. This gate
    // exposes both the old CREATE TRIGGER window and the later repair lock.
    let mut gate = isolated.begin().await.unwrap();
    sqlx::query("LOCK TABLE operation_log IN SHARE MODE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let migrating = migration_pool.clone();
    let migration = tokio::spawn(async move { MIGRATOR.run(&migrating).await });
    let migration_waiting = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid WHERE a.application_name=$1 AND a.wait_event_type='Lock' AND l.locktype='relation' AND l.relation=to_regclass($2)::oid AND NOT l.granted)")
                .bind(&migration_label).bind(format!("{schema}.operation_log")).fetch_one(&pool).await.unwrap();
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await;
    let appending = append_pool.clone();
    let append = tokio::spawn(async move {
        append_operation(&appending, owner, &envelope, 1_000_000, 1_000_000).await
    });
    let append_waiting = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid WHERE a.application_name=$1 AND a.wait_event_type='Lock' AND l.locktype='relation' AND l.relation=to_regclass($2)::oid AND NOT l.granted)")
                .bind(&append_label).bind(format!("{schema}.security_spaces")).fetch_one(&pool).await.unwrap();
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await;
    gate.commit().await.unwrap();
    migration_waiting.expect("migration must hold its space lock and wait at operation_log");
    append_waiting.expect("live append must reach the migration's space table lock");
    let (migration_result, append_result) =
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(migration, append)
        })
        .await
        .unwrap();
    // Collect evidence and clean up even when the old migration is aborted by
    // deadlock detection. Assertions concern real migration/append outcomes.
    let migration_result = migration_result.unwrap();
    let append_result = append_result.unwrap();
    let totals = usage(&isolated, owner).await;
    let space_totals: (i64, i64) =
        sqlx::query_as("SELECT operation_bytes, next_sequence FROM security_spaces WHERE id=$1")
            .bind(space)
            .fetch_one(&isolated)
            .await
            .unwrap();
    migration_pool.close().await;
    append_pool.close().await;
    isolated.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .unwrap();
    migration_result.expect("accounting migration must not deadlock with a live append");
    assert!(matches!(
        append_result.expect("live append must not deadlock with accounting migration"),
        AppendResult::Accepted(1)
    ));
    assert_eq!(totals, (charge, charge));
    assert_eq!(space_totals, (charge, 1));
}

mod final_lock_regressions {
    use super::*;
    include!("lock_regressions.rs");
}

#[path = "account_deletion_tests.rs"]
mod account_deletion;
