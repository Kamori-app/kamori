//! Which devices outlive a deleted account: only those whose operations stay
//! in other people's spaces, because their public keys verify them.

use std::collections::{HashMap, HashSet};

use super::*;
use crate::features::{
    auth::repositories::AuthenticationBinding, spaces::repositories::list_space_devices,
    users::repositories::delete_user,
};

/// A device with a signing key of its own, and a session bound to it.
struct Device {
    id: Uuid,
    signing_key: SigningKey,
}

async fn device(pool: &PgPool, user: Uuid) -> Device {
    let device = Device {
        id: Uuid::new_v4(),
        signing_key: SigningKey::from_bytes(&rand::random()),
    };
    sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform) VALUES ($1, $2, $3, $4, $5, 'web')")
        .bind(device.id)
        .bind(user)
        .bind(device.signing_key.verifying_key().as_bytes().as_slice())
        .bind(vec![5_u8; 32])
        .bind(vec![6_u8])
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, device_id) VALUES ($1, $2, $3, now() + interval '1 day', $4)")
        .bind(Uuid::new_v4())
        .bind(user)
        .bind(rand::random::<[u8; 32]>().as_slice())
        .bind(device.id)
        .execute(pool)
        .await
        .unwrap();
    device
}

async fn join(pool: &PgPool, space: Uuid, user: Uuid) {
    sqlx::query("INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1, $2, $3, 'editor', 1)")
        .bind(Uuid::new_v4())
        .bind(space)
        .bind(user)
        .execute(pool)
        .await
        .unwrap();
}

/// Appends one operation of `author` to the space of `template`.
async fn append(pool: &PgPool, user: Uuid, author: &Device, template: &OperationEnvelopeV1) {
    let mut envelope = template.clone();
    envelope.stream_id = Uuid::new_v4();
    envelope.client_op_id = Uuid::new_v4();
    envelope.author_device_id = author.id;
    envelope.sign(&author.signing_key);
    assert!(matches!(
        append_operation(pool, user, &envelope, 1_000_000, 1_000_000)
            .await
            .unwrap(),
        AppendResult::Accepted(_)
    ));
}

async fn delete_account(pool: &PgPool, user: Uuid) {
    let mut tx = pool.begin().await.unwrap();
    let deleted = delete_user(
        &mut tx,
        AuthenticationBinding {
            user_id: user,
            generation: 0,
            session_id: None,
        },
    )
    .await
    .unwrap();
    assert!(deleted);
    tx.commit().await.unwrap();
}

async fn devices_of(pool: &PgPool, user: Uuid) -> HashSet<Uuid> {
    sqlx::query_scalar("SELECT id FROM devices WHERE user_id = $1")
        .bind(user)
        .fetch_all(pool)
        .await
        .unwrap()
        .into_iter()
        .collect()
}

/// Reads the whole space as `reader` does on a new device, and verifies every
/// operation with the keys the server lists. Returns the authors.
async fn verified_authors(pool: &PgPool, reader: Uuid, space: Uuid) -> HashSet<Uuid> {
    let keys: HashMap<Uuid, Vec<u8>> = list_space_devices(pool, reader, space)
        .await
        .unwrap()
        .expect("the member may list devices")
        .into_iter()
        .map(|device| (device.device_id, device.signing_public_key))
        .collect();
    let page = list_operations(pool, reader, space, 0, 100, 1 << 20)
        .await
        .unwrap()
        .expect("the member may read");
    page.operations
        .iter()
        .map(|operation| {
            let author = operation.envelope.author_device_id;
            let key = keys.get(&author).expect("the author's key is listed");
            operation.envelope.verify(key).expect("a valid signature");
            author
        })
        .collect()
}

#[tokio::test]
async fn a_deleted_account_leaves_only_the_devices_that_signed_what_stays() {
    let pool = test_pool().await;
    let (owner, leaver) = (Uuid::new_v4(), Uuid::new_v4());
    let (owner_workspace, shared) = operation_fixture(&pool, owner).await;
    let (_, own) = operation_fixture(&pool, leaver).await;
    // A second space of the owner's, which the account has already left.
    let left = OperationEnvelopeV1 {
        space_id: Uuid::new_v4(),
        ..shared.clone()
    };
    sqlx::query("INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata) VALUES ($1, $2, $3, $3, $4)")
        .bind(left.space_id)
        .bind(owner_workspace)
        .bind(owner)
        .bind(vec![7_u8])
        .execute(&pool)
        .await
        .unwrap();
    join(&pool, left.space_id, owner).await;
    join(&pool, left.space_id, leaver).await;
    join(&pool, shared.space_id, leaver).await;

    let owners = device(&pool, owner).await;
    append(&pool, owner, &owners, &shared).await;
    let wrote_to_shared = device(&pool, leaver).await;
    append(&pool, leaver, &wrote_to_shared, &shared).await;
    append(&pool, leaver, &wrote_to_shared, &own).await;
    let removed_since = device(&pool, leaver).await;
    append(&pool, leaver, &removed_since, &shared).await;
    sqlx::query("UPDATE devices SET status = 'revoked', revoked_at = now() WHERE id = $1")
        .bind(removed_since.id)
        .execute(&pool)
        .await
        .unwrap();
    let wrote_before_leaving = device(&pool, leaver).await;
    append(&pool, leaver, &wrote_before_leaving, &left).await;
    sqlx::query("UPDATE security_space_members SET status = 'revoked', revoked_at = now() WHERE space_id = $1 AND user_id = $2")
        .bind(left.space_id)
        .bind(leaver)
        .execute(&pool)
        .await
        .unwrap();
    let wrote_only_at_home = device(&pool, leaver).await;
    append(&pool, leaver, &wrote_only_at_home, &own).await;
    let only_read = device(&pool, leaver).await;
    sqlx::query("INSERT INTO security_space_device_keys (space_id, user_id, device_id, key_epoch, encrypted_key_package) VALUES ($1, $2, $3, 1, $4)")
        .bind(shared.space_id)
        .bind(leaver)
        .bind(only_read.id)
        .bind(vec![1_u8])
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(devices_of(&pool, leaver).await.len(), 6);
    let owners_devices = devices_of(&pool, owner).await;

    delete_account(&pool, leaver).await;

    assert_eq!(
        devices_of(&pool, leaver).await,
        HashSet::from([
            wrote_to_shared.id,
            removed_since.id,
            wrote_before_leaving.id
        ])
    );
    let bare: bool = sqlx::query_scalar(
        "SELECT bool_and(status = 'revoked' AND encrypted_name = ''::bytea) FROM devices WHERE user_id = $1",
    )
    .bind(leaver)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(bare, "what stays is revoked and has no name");
    assert_eq!(devices_of(&pool, owner).await, owners_devices);
    assert_eq!(
        verified_authors(&pool, owner, shared.space_id).await,
        HashSet::from([owners.id, wrote_to_shared.id, removed_since.id])
    );
    assert_eq!(
        verified_authors(&pool, owner, left.space_id).await,
        HashSet::from([wrote_before_leaving.id])
    );
}

#[tokio::test]
async fn an_account_that_shared_nothing_leaves_no_device() {
    let pool = test_pool().await;
    let user = Uuid::new_v4();
    let (_, own) = operation_fixture(&pool, user).await;
    let author = device(&pool, user).await;
    append(&pool, user, &author, &own).await;
    device(&pool, user).await;

    delete_account(&pool, user).await;

    assert_eq!(devices_of(&pool, user).await, HashSet::new());
    let operations: i64 =
        sqlx::query_scalar("SELECT count(*) FROM operation_log WHERE author_device_id = $1")
            .bind(author.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(operations, 0);
}

/// A pool of one connection that `waits` can find by its name.
async fn named_pool(label: &str) -> PgPool {
    let options: sqlx::postgres::PgConnectOptions = required_test_database_url().parse().unwrap();
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.application_name(label))
        .await
        .unwrap()
}

/// Returns once the connection named `label` waits for a lock.
async fn waits(pool: &PgPool, label: &str) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name = $1 AND cardinality(pg_blocking_pids(pid)) > 0)")
                .bind(label)
                .fetch_one(pool)
                .await
                .unwrap();
            if blocked {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} must reach a lock"));
}

/// An operation still being written when the deletion starts is seen by it:
/// its author stays, and the deletion does not fail.
#[tokio::test]
async fn an_operation_in_flight_during_the_deletion_keeps_its_author() {
    let pool = test_pool().await;
    let (owner, leaver) = (Uuid::new_v4(), Uuid::new_v4());
    let (_, shared) = operation_fixture(&pool, owner).await;
    operation_fixture(&pool, leaver).await;
    join(&pool, shared.space_id, leaver).await;
    let author = device(&pool, leaver).await;
    let author_id = author.id;
    // The append takes the space and then waits here for its author's row.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM devices WHERE id = $1 FOR NO KEY UPDATE")
        .bind(author_id)
        .execute(&mut *gate)
        .await
        .unwrap();

    let writing = format!("deletion-append-{leaver}");
    let deleting = format!("deletion-delete-{leaver}");
    let (append_pool, delete_pool) = (named_pool(&writing).await, named_pool(&deleting).await);
    let template = shared.clone();
    let write = tokio::spawn(async move { append(&append_pool, leaver, &author, &template).await });
    waits(&pool, &writing).await;
    let deletion = tokio::spawn(async move { delete_account(&delete_pool, leaver).await });
    waits(&pool, &deleting).await;
    gate.commit().await.unwrap();

    tokio::time::timeout(Duration::from_secs(30), async {
        write.await.unwrap();
        deletion.await.unwrap();
    })
    .await
    .expect("the write and the deletion both finish");
    assert_eq!(devices_of(&pool, leaver).await, HashSet::from([author_id]));
    assert_eq!(
        verified_authors(&pool, owner, shared.space_id).await,
        HashSet::from([author_id])
    );
}
