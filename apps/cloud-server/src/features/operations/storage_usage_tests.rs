// The operation-log quota as clients see it: usage with two limits, the
// owner account's state for members, and invite rotations over the soft
// limit. Included by `operations/lock_regressions.rs` for its fixtures.
use crate::features::{
    common::storage::{AccountStorageState, StorageUsage},
    spaces::dto::{CreateSpaceRequest, CreateSpaceResponse, ListSpacesResponse},
};
use super::rotation_bench::{
    error_code, rotation_request_body, rotation_request_body_quarantined, send_rotation, snapshot_of,
    space_state,
};

use crate::features::operations::dto::{AppendOperationResponse, ListOperationsResponse};

/// What one fixture operation is charged: nonce, ciphertext, signature, 192.
const CHARGE: u64 = 24 + 2 + 64 + 192;
/// What the fixture's snapshot of `snapshot_of` is charged.
const SNAPSHOT_CHARGE: u64 = 24 + 32 + 64 + 192;

/// A router whose space and account log limits are the given hard limits.
async fn limited_http(pool: &PgPool, space_hard: u64, account_hard: u64) -> Http {
    let mut config = test_config();
    config.database_url = required_test_database_url();
    config.space_operation_storage_bytes = space_hard;
    config.account_operation_storage_bytes = account_hard;
    let store = Arc::new(InMemoryStore::new(Duration::from_secs(
        config.valkey_ttl_seconds,
    )));
    let mut state = AppState::new(pool.clone(), config, store).expect("app state");
    state.account_state_checks_enabled = false;
    let app = build_router(state.clone()).expect("router");
    Http { app, state }
}

/// Status and raw body of one request through the router.
async fn raw(
    api: &Http,
    user: Uuid,
    method: &str,
    uri: String,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let token = api
        .state
        .issue_access_token(user, &format!("oplog-{user}"), Uuid::new_v4())
        .unwrap();
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/msgpack")
        .header(header::ACCEPT, "application/msgpack")
        .header(header::CONTENT_LENGTH, body.len())
        .body(Body::from(body))
        .unwrap();
    let response = api.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, bytes.to_vec())
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut body = Vec::new();
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut body)
                .with_struct_map()
                .with_human_readable(),
        )
        .unwrap();
    body
}

/// A response as the wire carries it: ids as text, as clients read them.
fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> T {
    T::deserialize(&mut rmp_serde::Deserializer::new(body).with_human_readable())
        .unwrap_or_else(|error| panic!("{error}: code {:?}", error_code(body)))
}

async fn append_over_http(
    api: &Http,
    user: Uuid,
    envelope: &OperationEnvelopeV1,
) -> (StatusCode, Vec<u8>) {
    raw(
        api,
        user,
        "POST",
        "/operations".into(),
        encode(&AppendOperationRequest {
            envelope: envelope.clone(),
        }),
    )
    .await
}

async fn list_over_http(api: &Http, user: Uuid, space: Uuid) -> ListOperationsResponse {
    let (status, body) = raw(
        api,
        user,
        "GET",
        format!("/operations?space_id={space}"),
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    decode(&body)
}

/// Sets the counters the limits are judged by, as if the log held that much.
async fn set_usage(pool: &PgPool, space: Uuid, owner: Uuid, space_bytes: u64, account_bytes: u64) {
    sqlx::query("UPDATE security_spaces SET operation_bytes = $2 WHERE id = $1")
        .bind(space)
        .bind(i64::try_from(space_bytes).unwrap())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET operation_bytes = $2 WHERE id = $1")
        .bind(owner)
        .bind(i64::try_from(account_bytes).unwrap())
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn append_reports_usage_and_both_limits() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 10_000, 20_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;

    let (status, body) = append_over_http(&api, owner, &base).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let response: AppendOperationResponse = decode(&body);
    assert_eq!(
        response.storage,
        StorageUsage {
            space_used_bytes: CHARGE,
            space_soft_limit_bytes: 9_000,
            space_hard_limit_bytes: 10_000,
            account_state: AccountStorageState::Ok,
            account_used_bytes: Some(CHARGE),
            account_soft_limit_bytes: Some(18_000),
            account_hard_limit_bytes: Some(20_000),
        }
    );
    // An exact retry reports the same numbers and charges nothing.
    let (status, body) = append_over_http(&api, owner, &base).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let retry: AppendOperationResponse = decode(&body);
    assert!(retry.duplicate);
    assert_eq!(retry.storage, response.storage);
}

#[tokio::test]
async fn list_reports_usage() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 10_000, 20_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    set_usage(&pool, base.space_id, owner, 9_000, 3_000).await;

    let page = list_over_http(&api, owner, base.space_id).await;
    assert_eq!(page.operations.len(), 1);
    assert_eq!(page.storage.space_used_bytes, 9_000);
    assert_eq!(page.storage.space_soft_limit_bytes, 9_000);
    assert_eq!(page.storage.space_hard_limit_bytes, 10_000);
    assert_eq!(page.storage.account_state, AccountStorageState::Ok);
    assert_eq!(page.storage.account_used_bytes, Some(3_000));
}

#[tokio::test]
async fn space_list_reports_usage() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 10_000, 20_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    set_usage(&pool, base.space_id, owner, 400, 1_300).await;

    let (status, body) = raw(&api, owner, "GET", "/spaces".into(), Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let spaces: ListSpacesResponse = decode(&body);
    assert_eq!(spaces.spaces.len(), 1);
    let storage = spaces.spaces[0].storage;
    assert_eq!(storage.space_used_bytes, 400);
    assert_eq!(storage.space_hard_limit_bytes, 10_000);
    assert_eq!(storage.account_used_bytes, Some(1_300));
    assert_eq!(storage.account_soft_limit_bytes, Some(18_000));

    // A new space starts empty beside the account's other logs.
    let (device, new_space) = (base.author_device_id, Uuid::new_v4());
    let (status, body) = raw(
        &api,
        owner,
        "POST",
        "/spaces".into(),
        encode(&CreateSpaceRequest {
            workspace_id: None,
            space_id: new_space,
            encrypted_metadata: vec![1],
            device_key_packages: vec![DeviceKeyPackage {
                device_id: device,
                key_epoch: 1,
                encrypted_key_package: vec![1],
            }],
            encrypted_recovery_key_package: vec![2; 49],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let created: CreateSpaceResponse = decode(&body);
    assert_eq!(created.space.storage.space_used_bytes, 0);
    assert_eq!(created.space.storage.space_hard_limit_bytes, 10_000);
    assert_eq!(created.space.storage.account_used_bytes, Some(1_300));
}

#[tokio::test]
async fn a_member_sees_the_account_state_but_not_the_owner_numbers() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 10_000, 10_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let (member, _, _) = other_user(&pool, [21; 32]).await;
    join(&pool, base.space_id, member, "reader", "active").await;

    for (account_bytes, state) in [
        (8_999, AccountStorageState::Ok),
        (9_000, AccountStorageState::Soft),
        (10_000, AccountStorageState::Hard),
    ] {
        set_usage(&pool, base.space_id, owner, 1_000, account_bytes).await;
        let seen = list_over_http(&api, member, base.space_id).await.storage;
        assert_eq!(seen.account_state, state);
        assert_eq!(seen.space_used_bytes, 1_000);
        assert_eq!(seen.space_hard_limit_bytes, 10_000);
        assert_eq!(
            (
                seen.account_used_bytes,
                seen.account_soft_limit_bytes,
                seen.account_hard_limit_bytes
            ),
            (None, None, None),
            "a member never sees the owner's numbers"
        );
        // The wire carries no number either, not even as a null-looking value.
        let (_, body) = raw(
            &api,
            member,
            "GET",
            format!("/operations?space_id={}", base.space_id),
            Vec::new(),
        )
        .await;
        let wire: wire::Wire = decode(&body);
        assert!(wire.storage.account_used_bytes.is_none());

        let owner_sees = list_over_http(&api, owner, base.space_id).await.storage;
        assert_eq!(owner_sees.account_state, state);
        assert_eq!(owner_sees.account_used_bytes, Some(account_bytes));
        assert_eq!(owner_sees.account_hard_limit_bytes, Some(10_000));
    }
}

mod wire {
    use serde::Deserialize;
    #[derive(Deserialize)]
    pub struct Storage {
        pub account_used_bytes: Option<u64>,
    }
    #[derive(Deserialize)]
    pub struct Wire {
        pub storage: Storage,
    }
}

/// A rotation whose snapshots make the log pass a soft limit, or not.
async fn invite_rotation_at(
    space_hard: u64,
    account_hard: u64,
    space_bytes: u64,
    account_bytes: u64,
) -> (StatusCode, String, (i32, i64, i64, i64, i64), (i32, i64, i64, i64, i64)) {
    let pool = test_pool().await;
    let api = limited_http(&pool, space_hard, account_hard).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    set_usage(&pool, base.space_id, owner, space_bytes, account_bytes).await;
    let snapshot = snapshot_of(&base, base.stream_id, vec![3; 32]);
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 1, vec![snapshot]);
    let before = space_state(&pool, base.space_id).await;
    let (status, _, response) = send_rotation(&api, owner, base.space_id, body).await;
    let after = space_state(&pool, base.space_id).await;
    let account: i64 = sqlx::query_scalar("SELECT operation_bytes FROM users WHERE id = $1")
        .bind(owner)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        account,
        i64::try_from(account_bytes).unwrap() + i64::from(status == StatusCode::OK) * 312
    );
    (status, error_code(&response), before, after)
}

#[tokio::test]
async fn an_invite_rotation_over_the_soft_limit_is_refused() {
    // 88 % of the hard limit, and the snapshot takes the log to 91 %.
    let (status, code, before, after) = invite_rotation_at(10_000, 100_000, 8_800, 8_800).await;
    assert_eq!((status, code.as_str()), (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"));
    assert_eq!(before.0, 1);
    assert_eq!(after, before, "nothing is written");
}

#[tokio::test]
async fn an_invite_rotation_under_the_soft_limit_passes() {
    // 85 % and the snapshot takes the log to 88 %.
    let (status, code, before, after) = invite_rotation_at(10_000, 100_000, 8_500, 8_500).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_eq!((before.0, after.0), (1, 2));
    assert_eq!(after.1, 1);
    assert_eq!(after.4, i64::try_from(8_500 + SNAPSHOT_CHARGE).unwrap());
}

#[tokio::test]
async fn an_account_over_the_soft_limit_refuses_an_invite_rotation() {
    // The space is far from its limit; the owner's account is not.
    let (status, code, before, after) = invite_rotation_at(1_000_000, 10_000, 500, 8_800).await;
    assert_eq!((status, code.as_str()), (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"));
    assert_eq!(after, before, "nothing is written");
}

#[tokio::test]
async fn a_removal_rotation_over_the_hard_limit_passes() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 10_000, 10_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let (member, _, _) = other_user(&pool, [22; 32]).await;
    join(&pool, base.space_id, member, "editor", "active").await;
    // 101 % of both hard limits.
    set_usage(&pool, base.space_id, owner, 10_100, 10_100).await;
    let snapshot = snapshot_of(&base, base.stream_id, vec![3; 32]);
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 1, vec![snapshot]);
    let (status, response) = raw(
        &api,
        owner,
        "POST",
        format!("/spaces/{}/members/{member}/revoke", base.space_id),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&response));
    assert_eq!(space_state(&pool, base.space_id).await.0, 2);
}

#[tokio::test]
async fn the_hard_limit_refuses_any_append() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 10_000, 100_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    set_usage(&pool, base.space_id, owner, 10_000 - CHARGE + 1, 10_000).await;
    let (status, body) = append_over_http(&api, owner, &base).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded")
    );
    // One byte less fits.
    set_usage(&pool, base.space_id, owner, 10_000 - CHARGE, 10_000).await;
    let (status, body) = append_over_http(&api, owner, &base).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
}

// --- Removal growth over the hard limit (S3-SEC-4) --------------------------

/// A removal whose snapshots do not fit; the client repeats it without.
const REMOVAL_TOO_LARGE: (StatusCode, &str) = (StatusCode::TOO_MANY_REQUESTS, "removal_too_large");

/// What a removal snapshot of `ciphertext` bytes is charged.
fn snapshot_charge(ciphertext: usize) -> u64 {
    24 + ciphertext as u64 + 64 + 192
}

/// Removes a member with one snapshot of `ciphertext` bytes from a space and
/// account at the given usage; returns the answer and the space's state
/// before and after.
async fn removal_at(
    space_hard: u64,
    account_hard: u64,
    space_bytes: u64,
    account_bytes: u64,
    ciphertext: usize,
) -> (StatusCode, String, (i32, i64, i64, i64, i64), (i32, i64, i64, i64, i64)) {
    let pool = test_pool().await;
    let api = limited_http(&pool, space_hard, account_hard).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let (member, _, _) = other_user(&pool, [22; 32]).await;
    join(&pool, base.space_id, member, "editor", "active").await;
    set_usage(&pool, base.space_id, owner, space_bytes, account_bytes).await;
    let snapshot = snapshot_of(&base, base.stream_id, vec![3; ciphertext]);
    let body = rotation_request_body(&base, owner, Uuid::new_v4(), 1, vec![snapshot]);
    let before = space_state(&pool, base.space_id).await;
    let (status, response) = raw(
        &api,
        owner,
        "POST",
        format!("/spaces/{}/members/{member}/revoke", base.space_id),
        body,
    )
    .await;
    let after = space_state(&pool, base.space_id).await;
    (status, error_code(&response), before, after)
}

/// The largest snapshot a removal over the hard limit may carry from a space
/// that holds `space_bytes`: twice the log and 64 KiB.
fn removal_bound(space_bytes: u64) -> u64 {
    space_bytes * 2 + 64 * 1024
}

/// Protective: an honest removal re-encrypts the current state, which is not
/// larger than the log it came from.
#[tokio::test]
async fn a_removal_over_the_hard_limit_passes_with_a_snapshot_of_twice_the_log() {
    // Over the 200 000 hard limits, under their 400 000 ceilings: only the
    // bound by the log decides.
    let ciphertext = usize::try_from(removal_bound(100_000) - snapshot_charge(0)).unwrap();
    assert_eq!(snapshot_charge(ciphertext), removal_bound(100_000));
    let (status, code, before, after) =
        removal_at(200_000, 200_000, 100_000, 100_000, ciphertext).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_eq!((before.0, after.0), (1, 2));
}

#[tokio::test]
async fn a_removal_over_the_hard_limit_with_a_larger_snapshot_is_refused() {
    let ciphertext = usize::try_from(removal_bound(100_000) - snapshot_charge(0) + 1).unwrap();
    let (status, code, before, after) =
        removal_at(200_000, 200_000, 100_000, 100_000, ciphertext).await;
    assert_eq!(
        (status, code.as_str()),
        REMOVAL_TOO_LARGE
    );
    assert_eq!(after, before, "nothing is written");
}

#[tokio::test]
async fn a_25_mib_removal_from_a_one_byte_space_over_the_hard_limit_is_refused() {
    let (status, code, before, after) =
        removal_at(10_000, 10_000, 1, 1, 25 * 1024 * 1024).await;
    assert_eq!(
        (status, code.as_str()),
        REMOVAL_TOO_LARGE
    );
    assert_eq!(after, before, "nothing is written");
}

#[tokio::test]
async fn a_removal_over_the_accounts_hard_limit_is_bounded_by_the_space_log() {
    // The space is far from its limit; the owner's account is over its own
    // but stays under twice it.
    let (status, code, before, after) =
        removal_at(100_000_000, 200_000, 1, 200_100, 70_000).await;
    assert_eq!(
        (status, code.as_str()),
        REMOVAL_TOO_LARGE
    );
    assert_eq!(after, before, "nothing is written");
}

/// Protective: under the hard limit a removal is not bounded at all.
#[tokio::test]
async fn a_removal_under_the_hard_limit_is_not_bounded() {
    let (status, code, before, after) =
        removal_at(100_000_000, 100_000_000, 1, 1, 1024 * 1024).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_eq!((before.0, after.0), (1, 2));
}

// --- Absolute ceiling for removals: 2x the hard limits ---------------------

/// The ciphertext whose snapshot is charged exactly `charge` bytes.
fn ciphertext_for(charge: u64) -> usize {
    usize::try_from(charge - snapshot_charge(0)).unwrap()
}

/// Protective: an honest removal just over the hard limit, up to exactly
/// twice it, passes.
#[tokio::test]
async fn a_removal_up_to_twice_the_hard_limit_passes() {
    // 10 100 used of a 10 000 hard limit; the snapshot takes it to 20 000.
    let (status, code, before, after) =
        removal_at(10_000, 100_000_000, 10_100, 10_100, ciphertext_for(9_900)).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_eq!((before.0, after.0), (1, 2));
}

#[tokio::test]
async fn a_removal_past_twice_the_spaces_hard_limit_is_refused() {
    // Within 2x the log + 64 KiB, but it would take the space past 20 000.
    let (status, code, before, after) =
        removal_at(10_000, 100_000_000, 10_100, 10_100, ciphertext_for(9_901)).await;
    assert_eq!(
        (status, code.as_str()),
        REMOVAL_TOO_LARGE
    );
    assert_eq!(after, before, "nothing is written");
}

#[tokio::test]
async fn a_removal_past_twice_the_accounts_hard_limit_is_refused() {
    // The space is far from its limit and the snapshot within 2x its log
    // + 64 KiB, but the owner's account would pass 2 x 10 000.
    let (status, code, before, after) =
        removal_at(100_000_000, 10_000, 5_000, 15_000, ciphertext_for(5_001)).await;
    assert_eq!(
        (status, code.as_str()),
        REMOVAL_TOO_LARGE
    );
    assert_eq!(after, before, "nothing is written");
}

// --- Eviction never fails for storage (owner decision, 8 December 2026) ---

/// A space whose log holds one stream, an owner and an active editor with a
/// device, under the given hard limits and usage. Returns the API, the base
/// envelope, the owner and the member.
async fn space_with_member(
    space_hard: u64,
    account_hard: u64,
    space_bytes: u64,
    account_bytes: u64,
) -> (Http, OperationEnvelopeV1, Uuid, Uuid) {
    let pool = test_pool().await;
    let api = limited_http(&pool, space_hard, account_hard).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    append_operation(&pool, owner, &base, 1_000_000, 1_000_000)
        .await
        .unwrap();
    let (member, _, _) = other_user(&pool, [23; 32]).await;
    join(&pool, base.space_id, member, "editor", "active").await;
    set_usage(&pool, base.space_id, owner, space_bytes, account_bytes).await;
    (api, base, owner, member)
}

async fn remove(api: &Http, base: &OperationEnvelopeV1, owner: Uuid, member: Uuid, body: Vec<u8>) -> (StatusCode, String) {
    let (status, response) = raw(
        api,
        owner,
        "POST",
        format!("/spaces/{}/members/{member}/revoke", base.space_id),
        body,
    )
    .await;
    (status, error_code(&response))
}

/// The removal of `member` with no snapshots, every stream of the log named
/// as quarantined.
fn removal_without_snapshots(base: &OperationEnvelopeV1, owner: Uuid) -> Vec<u8> {
    rotation_request_body_quarantined(base, owner, Uuid::new_v4(), 1, Vec::new(), vec![base.stream_id])
}

async fn assert_evicted(api: &Http, base: &OperationEnvelopeV1, member: Uuid) {
    let pool = &api.state.pool;
    let (status, body) = raw(
        api,
        member,
        "GET",
        format!("/operations?space_id={}", base.space_id),
        Vec::new(),
    )
    .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (StatusCode::FORBIDDEN, "space_membership_ended"),
        "the removed member can no longer read"
    );
    let state: String = sqlx::query_scalar(
        "SELECT status FROM security_space_members WHERE space_id = $1 AND user_id = $2",
    )
    .bind(base.space_id)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(state, "revoked");
    let new_epoch_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_space_device_keys k JOIN devices d ON d.id = k.device_id WHERE k.space_id = $1 AND d.user_id = $2 AND k.key_epoch = 2",
    )
    .bind(base.space_id)
    .bind(member)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(new_epoch_keys, 0, "the removed member gets no key of the new epoch");
    assert_eq!(space_state(pool, base.space_id).await.0, 2);
}

#[tokio::test]
async fn a_removal_too_large_for_the_ceiling_succeeds_without_snapshots() {
    // 10 100 of a 10 000 hard limit: a 9 901-byte snapshot would pass 20 000.
    let (api, base, owner, member) = space_with_member(10_000, 100_000_000, 10_100, 10_100).await;
    let (status, body) = raw(
        &api,
        member,
        "GET",
        format!("/operations?space_id={}", base.space_id),
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the member reads before: {}", error_code(&body));

    let snapshot = snapshot_of(&base, base.stream_id, vec![3; ciphertext_for(9_901)]);
    let with_snapshots = rotation_request_body(&base, owner, Uuid::new_v4(), 1, vec![snapshot]);
    let (status, code) = remove(&api, &base, owner, member, with_snapshots).await;
    assert_eq!((status, code.as_str()), REMOVAL_TOO_LARGE);
    assert_eq!(space_state(&api.state.pool, base.space_id).await.0, 1, "nothing is written");

    let (status, code) = remove(&api, &base, owner, member, removal_without_snapshots(&base, owner)).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_evicted(&api, &base, member).await;
}

/// An operator lowered the limits: the log is already past twice them, and
/// an eviction that adds nothing still passes.
#[tokio::test]
async fn a_removal_without_snapshots_passes_above_the_ceiling() {
    let (api, base, owner, member) = space_with_member(10_000, 10_000, 25_000, 25_000).await;
    let (status, code) = remove(&api, &base, owner, member, removal_without_snapshots(&base, owner)).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_evicted(&api, &base, member).await;
}

// --- Spaces per account -----------------------------------------------------

/// A router whose accounts may own at most `limit` spaces, on its own pool.
async fn spaces_http(limit: u64) -> Http {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&required_test_database_url())
        .await
        .unwrap();
    let mut config = test_config();
    config.database_url = required_test_database_url();
    config.max_spaces_per_account = limit;
    let store = Arc::new(InMemoryStore::new(Duration::from_secs(
        config.valkey_ttl_seconds,
    )));
    let mut state = AppState::new(pool, config, store).expect("app state");
    state.account_state_checks_enabled = false;
    let app = build_router(state.clone()).expect("router");
    Http { app, state }
}

async fn create_space_over_http(api: &Http, owner: Uuid, device: Uuid) -> (StatusCode, String) {
    let (status, body) = raw(
        api,
        owner,
        "POST",
        "/spaces".into(),
        encode(&CreateSpaceRequest {
            workspace_id: None,
            space_id: Uuid::new_v4(),
            encrypted_metadata: vec![1],
            device_key_packages: vec![DeviceKeyPackage {
                device_id: device,
                key_epoch: 1,
                encrypted_key_package: vec![1],
            }],
            encrypted_recovery_key_package: vec![2; 49],
        }),
    )
    .await;
    (status, error_code(&body))
}

async fn owned_spaces(pool: &PgPool, owner: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM security_spaces WHERE owner_user_id = $1")
        .bind(owner)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Spaces of `owner` in `workspace`, inserted directly.
async fn add_spaces(pool: &PgPool, workspace: Uuid, owner: Uuid, count: i32) {
    sqlx::query(
        "INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata) SELECT gen_random_uuid(), $1, $2, $2, '\\x01' FROM generate_series(1, $3)",
    )
    .bind(workspace)
    .bind(owner)
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
}

const SPACE_LIMIT: (StatusCode, &str) = (StatusCode::TOO_MANY_REQUESTS, "space_limit_reached");

#[tokio::test]
async fn the_501st_space_of_an_account_is_refused() {
    let api = spaces_http(500).await;
    let pool = &api.state.pool;
    let owner = Uuid::new_v4();
    let (workspace, base) = operation_fixture(pool, owner).await;
    add_spaces(pool, workspace, owner, 498).await;
    let device = base.author_device_id;

    let (status, code) = create_space_over_http(&api, owner, device).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""), "the 500th");
    let (status, code) = create_space_over_http(&api, owner, device).await;
    assert_eq!((status, code.as_str()), SPACE_LIMIT, "the 501st");
    assert_eq!(owned_spaces(pool, owner).await, 500);
}

#[tokio::test]
async fn concurrent_creates_at_the_limit_stay_within_it() {
    let api = spaces_http(3).await;
    let pool = api.state.pool.clone();
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let device = base.author_device_id;

    let creates = (0..6).map(|_| create_space_over_http(&api, owner, device));
    let answers = futures_util::future::join_all(creates).await;
    let created = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK)
        .count();
    assert_eq!(created, 2, "{answers:?}");
    assert!(
        answers
            .iter()
            .all(|(status, code)| *status == StatusCode::OK || (*status, code.as_str()) == SPACE_LIMIT),
        "{answers:?}"
    );
    assert_eq!(owned_spaces(&pool, owner).await, 3);
}

#[tokio::test]
async fn a_space_in_the_trash_counts_until_it_is_purged() {
    let api = spaces_http(2).await;
    let pool = api.state.pool.clone();
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let device = base.author_device_id;
    assert_eq!(create_space_over_http(&api, owner, device).await.0, StatusCode::OK);

    let (status, body) = raw(&api, owner, "DELETE", format!("/spaces/{}", base.space_id), Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let (status, code) = create_space_over_http(&api, owner, device).await;
    assert_eq!((status, code.as_str()), SPACE_LIMIT, "the trash still counts");

    // The purge, 30 days after the move to the trash, frees the place.
    sqlx::query("UPDATE security_spaces SET deleted_at = now() - interval '31 days' WHERE id = $1")
        .bind(base.space_id)
        .execute(&pool)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while owned_spaces(&pool, owner).await > 1 {
            crate::platform::maintenance::prepare_deletions(&api.state)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the purge must run");
    let (status, code) = create_space_over_http(&api, owner, device).await;
    assert_eq!((status, code.as_str()), (StatusCode::OK, ""));
    assert_eq!(owned_spaces(&pool, owner).await, 2);
}

/// Protective: restoring is not creating, so it is not refused at the limit.
#[tokio::test]
async fn restoring_from_the_trash_is_not_counted_again() {
    let api = spaces_http(2).await;
    let pool = api.state.pool.clone();
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let device = base.author_device_id;
    assert_eq!(create_space_over_http(&api, owner, device).await.0, StatusCode::OK);
    let (status, _) = raw(&api, owner, "DELETE", format!("/spaces/{}", base.space_id), Vec::new()).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = raw(
        &api,
        owner,
        "POST",
        format!("/spaces/{}/restore", base.space_id),
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    assert_eq!(owned_spaces(&pool, owner).await, 2);
}

/// Ownership transfer is the other way to own a space: a recipient at the
/// limit (the trash included) is refused, and the offer stays pending, so it
/// can still be accepted once there is room.
#[tokio::test]
async fn an_ownership_transfer_to_an_account_at_the_space_limit_is_refused() {
    use crate::features::ownership::{
        dto::OwnershipResourceKind,
        repositories::{CreateOfferResult, create_offer},
    };

    let api = spaces_http(2).await;
    let pool = api.state.pool.clone();
    let sender = Uuid::new_v4();
    let (_, offered) = operation_fixture(&pool, sender).await;
    let recipient = Uuid::new_v4();
    let (_, own) = operation_fixture(&pool, recipient).await;
    assert_eq!(
        create_space_over_http(&api, recipient, own.author_device_id).await.0,
        StatusCode::OK
    );
    // One of the recipient's two spaces is in the trash: it still counts.
    let (status, body) = raw(&api, recipient, "DELETE", format!("/spaces/{}", own.space_id), Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    sqlx::query(
        "INSERT INTO security_space_members (id, space_id, user_id, role, key_epoch) VALUES ($1, $2, $3, 'editor', 1)",
    )
    .bind(Uuid::new_v4())
    .bind(offered.space_id)
    .bind(recipient)
    .execute(&pool)
    .await
    .unwrap();
    let transfer_id = match create_offer(
        &pool,
        sender,
        OwnershipResourceKind::SecuritySpace,
        offered.space_id,
        recipient,
    )
    .await
    .unwrap()
    {
        CreateOfferResult::Created(offer) => offer.transfer_id,
        _ => panic!("the offer must be created"),
    };
    let accept = format!("/ownership-transfers/{transfer_id}/accept");

    let (status, body) = raw(&api, recipient, "POST", accept.clone(), Vec::new()).await;
    assert_eq!((status, error_code(&body).as_str()), SPACE_LIMIT);
    assert_eq!(owned_spaces(&pool, recipient).await, 2);
    let pending: bool = sqlx::query_scalar(
        "SELECT accepted_at IS NULL AND cancelled_at IS NULL FROM ownership_transfer_offers WHERE id = $1",
    )
    .bind(transfer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pending, "the refused offer stays pending");

    // With room for one more, the same offer is accepted.
    let roomier = spaces_http(3).await;
    let (status, body) = raw(&roomier, recipient, "POST", accept, Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    assert_eq!(owned_spaces(&pool, recipient).await, 3);
}

// --- Key packages: current epoch only, at most 8 KiB (S3-SEC-15) -----------

/// Stores a package of `bytes` for each device at each epoch of `epochs` and
/// moves the space to the last one, as that many rotations would (written
/// directly: what is under test is the list, not the rotation).
async fn packages_through_epochs(
    pool: &PgPool,
    space: Uuid,
    devices: &[(Uuid, Uuid)],
    epochs: std::ops::RangeInclusive<i32>,
    bytes: usize,
) {
    let last = *epochs.end();
    for epoch in epochs {
        for (user, device) in devices {
            sqlx::query(
                "INSERT INTO security_space_device_keys (space_id, user_id, device_id, key_epoch, encrypted_key_package) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            )
            .bind(space)
            .bind(user)
            .bind(device)
            .bind(epoch)
            .bind(vec![7_u8; bytes])
            .execute(pool)
            .await
            .unwrap();
        }
    }
    sqlx::query("UPDATE security_spaces SET current_key_epoch = $2 WHERE id = $1")
        .bind(space)
        .bind(last)
        .execute(pool)
        .await
        .unwrap();
}

async fn spaces_of(api: &Http, user: Uuid, path: &str) -> (ListSpacesResponse, usize) {
    let (status, body) = raw(api, user, "GET", path.to_owned(), Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    (decode(&body), body.len())
}

/// A member with two devices in a space rotated 12 times.
async fn member_after_rotations(
    epochs: i32,
) -> (Http, OperationEnvelopeV1, Uuid, Uuid, [Uuid; 2]) {
    let pool = test_pool().await;
    let api = limited_http(&pool, 100_000_000, 100_000_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let (member, first, _) = other_user(&pool, [24; 32]).await;
    let second = Uuid::new_v4();
    sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform) VALUES ($1, $2, $3, $4, $5, 'web')")
        .bind(second).bind(member).bind(vec![9_u8; 32]).bind(vec![5_u8; 32]).bind(vec![6_u8])
        .execute(&pool).await.unwrap();
    join(&pool, base.space_id, member, "editor", "active").await;
    let devices = [
        (owner, base.author_device_id),
        (member, first),
        (member, second),
    ];
    packages_through_epochs(&pool, base.space_id, &devices, 1..=epochs, 135).await;
    (api, base, owner, member, [first, second])
}

#[tokio::test]
async fn a_members_space_list_carries_one_package_per_device_after_rotations() {
    let (api, base, _, member, devices) = member_after_rotations(12).await;
    let (list, _) = spaces_of(&api, member, "/spaces").await;
    let space = list
        .spaces
        .iter()
        .find(|space| space.space_id == base.space_id)
        .expect("the member lists the space");
    assert_eq!(space.key_epoch, 12);
    let mut listed: Vec<(Uuid, u32)> = space
        .device_key_packages
        .iter()
        .map(|package| (package.device_id, package.key_epoch))
        .collect();
    listed.sort_unstable();
    let mut expected = vec![(devices[0], 12), (devices[1], 12)];
    expected.sort_unstable();
    assert_eq!(listed, expected, "one package per device, at the current epoch");
}

#[tokio::test]
async fn the_trash_list_carries_only_current_epoch_packages() {
    let (api, base, owner, _, _) = member_after_rotations(12).await;
    let (status, body) = raw(&api, owner, "DELETE", format!("/spaces/{}", base.space_id), Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let (list, _) = spaces_of(&api, owner, "/spaces/trash").await;
    let space = list
        .spaces
        .iter()
        .find(|space| space.space_id == base.space_id)
        .expect("the owner lists the trashed space");
    let epochs: Vec<u32> = space.device_key_packages.iter().map(|p| p.key_epoch).collect();
    assert_eq!(epochs, vec![12], "the owner's one device, at the current epoch");
}

#[tokio::test]
async fn the_space_list_does_not_grow_with_rotations() {
    let (api, base, _, member, devices) = member_after_rotations(2).await;
    let (_, two) = spaces_of(&api, member, "/spaces").await;
    let member_devices = [(member, devices[0]), (member, devices[1])];
    packages_through_epochs(&api.state.pool, base.space_id, &member_devices, 3..=40, 135).await;
    let (_, forty) = spaces_of(&api, member, "/spaces").await;
    assert_eq!(forty, two, "the response size is the same after 38 more rotations");
    // The size read before the budget is reserved counts the same packages.
    let mut read = crate::features::spaces::repositories::open_space_list(
        &api.state.pool,
        member,
        crate::features::spaces::repositories::SpaceList::Active,
    )
    .await
    .unwrap();
    let size = read.size().await.unwrap();
    let limits = crate::features::common::storage::StorageLimits {
        space_hard: 100_000_000,
        account_hard: 100_000_000,
    };
    let spaces = read.fetch(&limits).await.unwrap();
    let packages: usize = spaces.iter().map(|space| space.device_key_packages.len()).sum();
    let payload: usize = spaces
        .iter()
        .map(|space| {
            space.encrypted_metadata.len()
                + space
                    .device_key_packages
                    .iter()
                    .map(|package| package.encrypted_key_package.len())
                    .sum::<usize>()
        })
        .sum();
    assert_eq!(
        (size.packages, size.payload_bytes),
        (packages as u64, payload as u64),
        "the size query counts exactly what the list returns"
    );
}

const PACKAGE_LIMIT: usize = 8 * 1024;

/// The code and message of a refusal.
fn refusal(body: &[u8]) -> (String, String) {
    rmp_serde::from_slice::<crate::features::common::ErrorResponse>(body)
        .map(|error| (error.code, error.message))
        .unwrap_or_default()
}

fn assert_package_refused(status: StatusCode, body: &[u8], entry: &str) {
    let (code, message) = refusal(body);
    assert_eq!((status, code.as_str()), (StatusCode::BAD_REQUEST, "invalid_request"), "{entry}: {message}");
    assert!(message.contains("8 KiB"), "{entry}: refused for its size, not for {message:?}");
}

fn create_body(device: Uuid, package_bytes: usize) -> Vec<u8> {
    encode(&CreateSpaceRequest {
        workspace_id: None,
        space_id: Uuid::new_v4(),
        encrypted_metadata: vec![1],
        device_key_packages: vec![crate::features::spaces::dto::DeviceKeyPackage {
            device_id: device,
            key_epoch: 1,
            encrypted_key_package: vec![1; package_bytes],
        }],
        encrypted_recovery_key_package: vec![2; 49],
    })
}

#[tokio::test]
async fn a_device_key_package_over_8_kib_is_refused_at_every_entry() {
    let pool = test_pool().await;
    let api = limited_http(&pool, 100_000_000, 100_000_000).await;
    let owner = Uuid::new_v4();
    let (_, base) = operation_fixture(&pool, owner).await;
    let device = base.author_device_id;

    // Space creation: 8 KiB passes, one byte more is refused.
    let (status, body) = raw(&api, owner, "POST", "/spaces".into(), create_body(device, PACKAGE_LIMIT)).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let (status, body) = raw(&api, owner, "POST", "/spaces".into(), create_body(device, PACKAGE_LIMIT + 1)).await;
    assert_package_refused(status, &body, "space creation");

    // A device's own package for the current epoch.
    let put = |bytes: usize| {
        encode(&crate::features::spaces::dto::PutDeviceKeyPackageRequest {
            package: crate::features::spaces::dto::DeviceKeyPackage {
                device_id: device,
                key_epoch: 1,
                encrypted_key_package: vec![1; bytes],
            },
        })
    };
    let path = format!("/spaces/{}/device-key-packages", base.space_id);
    let (status, body) = raw(&api, owner, "POST", path.clone(), put(PACKAGE_LIMIT)).await;
    assert_eq!(status, StatusCode::OK, "{}", error_code(&body));
    let (status, body) = raw(&api, owner, "POST", path, put(PACKAGE_LIMIT + 1)).await;
    assert_package_refused(status, &body, "device key package");

    // A rotation's packages for the remaining devices.
    let encoded = rotation_request_body(&base, owner, Uuid::new_v4(), 0, Vec::new());
    let mut rotation: crate::features::spaces::dto::RotateSpaceKeyRequest =
        serde::Deserialize::deserialize(
            &mut rmp_serde::Deserializer::new(encoded.as_slice()).with_human_readable(),
        )
        .unwrap();
    rotation.remaining_device_packages[0].encrypted_key_package = vec![1; PACKAGE_LIMIT + 1];
    let (status, _, body) = send_rotation(&api, owner, base.space_id, encode(&rotation)).await;
    assert_package_refused(status, &body, "rotation");

    // An invite's package, which the redeeming member receives.
    let invite = encode(&crate::features::invites::dto::CreateInviteCodeRequest {
        space_id: base.space_id,
        rotation_id: Uuid::new_v4(),
        role: crate::features::spaces::dto::SpaceRole::Editor,
        invite_code_hash: vec![3; 32],
        encrypted_key_package: vec![1; PACKAGE_LIMIT + 1],
        encrypted_note: None,
        ttl_minutes: 60,
    });
    let (status, body) = raw(&api, owner, "POST", "/invite-codes".into(), invite).await;
    assert_package_refused(status, &body, "invite");
}
