//! PostgreSQL tests of the batched cleanup. Each test owns a migrated schema,
//! so it sees only its own rows; the cleanup lock is database-wide, so every
//! test but the lock test retries until it gets the lock.

use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row as _, postgres::PgPoolOptions};
use uuid::Uuid;

use super::{
    CLEANUP_LOCK, CleanupReport, DELETED_ACCOUNT_DEVICES, ENDED_SESSION_ADDRESSES,
    OPERATOR_LOG_ADDRESSES, cleanup_expired_rows,
};
use crate::features::admin::repositories::{
    authorize_token, consume_reauth_token, issue_token, revoke_session_token,
};
use crate::features::auth::repositories::{RefreshRotation, rotate_refresh_token};
use crate::platform::{state::AppState, test_support::required_test_database_url};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

struct Fixture {
    admin: PgPool,
    pool: PgPool,
    schema: String,
    state: AppState,
    user: Uuid,
}

/// The migrations before `version`.
fn migrations_before(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|migration| migration.version < version)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    }
}

impl Fixture {
    async fn new() -> Self {
        Self::migrated_by(&MIGRATOR).await
    }

    async fn migrated_by(migrator: &sqlx::migrate::Migrator) -> Self {
        let url = required_test_database_url();
        let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await
            .unwrap();
        let schema = format!("cleanup_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .unwrap();
        migrator.run(&pool).await.unwrap();
        let mut state = crate::platform::test_support::test_state();
        state.pool = pool.clone();
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, opaque_record, encrypted_master_key, public_key_bundle, recovery_verifier_hash) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(user).bind(format!("cleanup-{user}")).bind(vec![1_u8]).bind(vec![2_u8; 49]).bind(vec![3_u8]).bind(vec![9_u8; 32])
            .execute(&pool).await.unwrap();
        Self {
            admin,
            pool,
            schema,
            state,
            user,
        }
    }

    async fn finish(self) {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {} CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await
        .unwrap();
    }

    async fn cleanup(&self) -> CleanupReport {
        cleanup_when_free(&self.state).await
    }

    /// A refresh token whose expiry is `expires` relative to now (SQL interval).
    async fn token(&self, expires: &str) -> (Uuid, String) {
        let raw: [u8; 32] = rand::random();
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, now() + $4::interval)")
            .bind(id).bind(self.user).bind(Sha256::digest(raw).to_vec()).bind(expires)
            .execute(&self.pool).await.unwrap();
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        (id, URL_SAFE_NO_PAD.encode(raw))
    }

    /// Gives a refresh token an address, as a sign-in or a renewal does.
    async fn stamp(&self, id: Uuid) {
        sqlx::query("UPDATE refresh_tokens SET user_agent = 'Kamori-Test/1.0', ip_address = '203.0.113.7' WHERE id = $1")
            .bind(id).execute(&self.pool).await.unwrap();
    }

    /// An active operator with the id of the fixture's user.
    async fn operator(&self) -> Uuid {
        sqlx::query("INSERT INTO admin_users (id, username, totp_secret_ciphertext, status) VALUES ($1, 'admin', $2, 'active')")
            .bind(self.user).bind(vec![1_u8; 42])
            .execute(&self.pool).await.unwrap();
        self.user
    }

    async fn has_address(&self, id: Uuid) -> bool {
        let (user_agent, ip_address): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT user_agent, ip_address FROM refresh_tokens WHERE id = $1")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        assert_eq!(user_agent.is_some(), ip_address.is_some());
        user_agent.is_some()
    }

    /// Marks `predecessor` as rotated into `successor`.
    async fn link(&self, predecessor: Uuid, successor: Uuid) {
        sqlx::query("UPDATE refresh_tokens SET revoked_at = now(), replaced_by_token_id = $2, rotation_request_id = $3, rotated_at = now() WHERE id = $1")
            .bind(predecessor).bind(successor).bind(Uuid::new_v4())
            .execute(&self.pool).await.unwrap();
    }

    async fn present(&self, table: &str, id_column: &str, id: Uuid) -> bool {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM {table} WHERE {id_column} = $1)"
        )))
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn token_present(&self, id: Uuid) -> bool {
        self.present("refresh_tokens", "id", id).await
    }

    async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn reuse(&self, token: &str) -> Result<(), String> {
        let raw = {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            URL_SAFE_NO_PAD.decode(token).unwrap()
        };
        let hash = Sha256::digest(raw).to_vec();
        rotate_refresh_token(
            &self.pool,
            RefreshRotation {
                current_token_hash: &hash,
                current_token: token,
                rotation_request_id: Uuid::new_v4(),
                rotation_key: &[0x63; 32],
                user_agent: Some("test"),
                ip_address: Some("203.0.113.1"),
                expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(30),
            },
        )
        .await
        .map(|_| ())
        .map_err(|_| "refused".to_owned())
    }

    async fn unrevoked_tokens(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

async fn cleanup_when_free(state: &AppState) -> CleanupReport {
    cleanup_when_free_timed(state).await.0
}

/// Retries while another test holds the lock; returns the report and how long
/// the one attempt that ran took (not the time queued behind other tests).
async fn cleanup_when_free_timed(state: &AppState) -> (CleanupReport, Duration) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let started = std::time::Instant::now();
            let report = cleanup_expired_rows(state).await.unwrap();
            if !report.skipped {
                return (report, started.elapsed());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the cleanup lock must become free")
}

#[tokio::test]
async fn refresh_cleanup_keeps_the_reuse_window() {
    let f = Fixture::new().await;
    let (inside, inside_token) = f.token("-29 days").await;
    let (outside, _) = f.token("-31 days").await;
    let (live, _) = f.token("10 days").await;
    f.link(inside, live).await;
    f.link(outside, live).await;
    f.cleanup().await;
    assert!(
        f.token_present(inside).await,
        "29 days: still in the window"
    );
    assert!(!f.token_present(outside).await, "31 days: deleted");
    // The reused token still revokes every session.
    assert_eq!(f.unrevoked_tokens().await, 1);
    assert!(f.reuse(&inside_token).await.is_err());
    assert_eq!(f.unrevoked_tokens().await, 0, "all sessions revoked");
    f.finish().await;
}

#[tokio::test]
async fn an_expired_session_loses_its_address_and_stays_in_the_reuse_window() {
    let f = Fixture::new().await;
    let (live, _) = f.token("1 hour").await;
    let (expired, _) = f.token("-1 second").await;
    let (rotated, rotated_token) = f.token("-29 days").await;
    f.link(rotated, live).await;
    for id in [live, expired, rotated] {
        f.stamp(id).await;
    }

    let report = f.cleanup().await;

    assert_eq!(report.ended_session_addresses, 2);
    assert!(
        f.has_address(live).await,
        "a live session is listed with it"
    );
    assert!(!f.has_address(expired).await);
    assert!(!f.has_address(rotated).await);
    assert_eq!(f.cleanup().await.ended_session_addresses, 0);
    // The row itself stays: the reused token still revokes every session.
    assert!(f.reuse(&rotated_token).await.is_err());
    assert_eq!(f.unrevoked_tokens().await, 0);
    f.finish().await;
}

#[tokio::test]
async fn the_first_cleanup_erases_the_addresses_of_sessions_that_already_ended() {
    let f = Fixture::migrated_by(&migrations_before(202612240001)).await;
    let (live, _) = f.token("10 days").await;
    let (rotated, rotated_token) = f.token("5 days").await;
    f.link(rotated, live).await;
    let (expired, _) = f.token("-1 day").await;
    let (logged_out, _) = f.token("5 days").await;
    sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1")
        .bind(logged_out)
        .execute(&f.pool)
        .await
        .unwrap();
    for id in [live, rotated, expired, logged_out] {
        f.stamp(id).await;
    }

    MIGRATOR.run(&f.pool).await.unwrap();
    assert_eq!(f.cleanup().await.ended_session_addresses, 3);

    assert!(f.has_address(live).await);
    for ended in [rotated, expired, logged_out] {
        assert!(!f.has_address(ended).await);
        assert!(f.token_present(ended).await);
    }
    assert!(f.reuse(&rotated_token).await.is_err());
    assert!(!f.has_address(live).await, "the reuse ended it");
    f.finish().await;
}

#[tokio::test]
async fn a_replacement_is_kept_while_its_predecessor_is_in_the_window() {
    let f = Fixture::new().await;
    let (live, _) = f.token("10 days").await;
    let (descendant, _) = f.token("-31 days").await;
    let (predecessor, predecessor_token) = f.token("-29 days").await;
    f.link(predecessor, descendant).await;
    let report = f.cleanup().await;
    assert_eq!(report.refresh_tokens, 0);
    assert!(f.token_present(descendant).await);
    assert!(f.token_present(predecessor).await);
    assert!(f.token_present(live).await);
    assert!(f.reuse(&predecessor_token).await.is_err());
    assert_eq!(
        f.unrevoked_tokens().await,
        0,
        "the reuse revokes all sessions"
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_kind = 'refresh_token_reuse'",
    )
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_during_a_refresh_rotation_breaks_nothing() {
    // Smoke test of the race: the rotation of a live token whose predecessor is
    // being cleaned. The deterministic contention test is below.
    let f = Fixture::new().await;
    let (live, live_token) = f.token("10 days").await;
    let (old, _) = f.token("-40 days").await;
    f.link(old, live).await;
    let (cleaned, rotated) = tokio::join!(f.cleanup(), f.reuse(&live_token));
    assert!(rotated.is_ok(), "the rotation goes through");
    assert!(cleaned.stopped.is_empty());
    f.cleanup().await;
    assert!(!f.token_present(old).await);
    let successor: Option<Uuid> =
        sqlx::query_scalar("SELECT replaced_by_token_id FROM refresh_tokens WHERE id = $1")
            .bind(live)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert!(
        f.token_present(successor.expect("the chain continues"))
            .await
    );
    f.finish().await;
}

#[tokio::test]
async fn cleanup_loses_to_an_old_token_presentation_instead_of_deadlocking() {
    let f = Fixture::new().await;
    let (live, _) = f.token("10 days").await;
    // An in-window old token: its presentation is a reuse and revokes all sessions.
    let (inside, inside_token) = f.token("-29 days").await;
    f.link(inside, live).await;
    // An out-of-window pair x1 -> x2, as cleanup sees it.
    let (x2, _) = f.token("-41 days").await;
    let (x1, _) = f.token("-40 days").await;
    f.link(x1, x2).await;
    // A writer (reuse detection, logout-all, reset) holds x1.
    let mut writer = f.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM refresh_tokens WHERE id = $1 FOR UPDATE")
        .bind(x1)
        .fetch_one(&mut *writer)
        .await
        .unwrap();
    // Cleanup skips x1, deletes x2, and its cascade needs x1: it must give up
    // quickly, without an error, and not leave the writer waiting for it.
    let (report, attempt) =
        tokio::time::timeout(Duration::from_secs(70), cleanup_when_free_timed(&f.state))
            .await
            .expect("cleanup waited on a row lock");
    assert!(
        attempt < Duration::from_secs(1),
        "the attempt that ran gave up in {attempt:?}"
    );
    assert_eq!(report.stopped, ["refresh_tokens"]);
    assert_eq!(f.state.cleanup_metrics.stopped_total(), 1);
    assert_eq!(report.refresh_tokens, 0);
    assert!(
        f.token_present(x2).await,
        "the rolled-back batch deleted nothing"
    );
    // The real refresh path presents the old token and waits for the writer;
    // the writer commits, and the presentation's account-wide update then runs
    // over x2, which cleanup has not deleted or left locked.
    let presenter = f.reuse(&inside_token);
    let writer_side = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        writer.commit().await.unwrap();
    };
    let (presented, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(presenter, writer_side)
    })
    .await
    .expect("deadlock between the presentation, the writer and cleanup");
    assert!(presented.is_err());
    assert_eq!(f.unrevoked_tokens().await, 0, "all sessions revoked");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE event_kind = 'refresh_token_reuse'",
    )
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
    // Once the writer is done, the next pass cleans the pair.
    let next = f.cleanup().await;
    assert!(next.stopped.is_empty());
    assert!(!f.token_present(x1).await && !f.token_present(x2).await);
    assert!(f.token_present(inside).await);
    f.finish().await;
}

#[tokio::test]
async fn replaced_by_token_id_is_indexed() {
    let f = Fixture::new().await;
    let definitions: Vec<String> = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND tablename = 'refresh_tokens'",
    )
    .bind(&f.schema)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert!(
        definitions
            .iter()
            .any(|d| d.contains("(replaced_by_token_id)")
                && d.contains("WHERE (replaced_by_token_id IS NOT NULL)")),
        "{definitions:?}"
    );
    f.finish().await;
}

/// Without these indexes the cleanup reads all sessions, devices, and entries of
/// the operators' log every minute, and each deleted device reads all sessions.
#[tokio::test]
async fn the_cleanup_of_addresses_and_devices_reads_its_indexes() {
    let f = Fixture::new().await;
    // What `ON DELETE SET NULL` runs on refresh_tokens for a deleted device.
    let unlink_sessions = "UPDATE refresh_tokens SET device_id = NULL WHERE device_id = $1";
    for (statement, indexes) in [
        (
            ENDED_SESSION_ADDRESSES,
            &["idx_refresh_tokens_address_ended"][..],
        ),
        (
            DELETED_ACCOUNT_DEVICES,
            &["idx_users_deleted", "idx_devices_user_revoked"],
        ),
        (unlink_sessions, &["idx_refresh_tokens_device"]),
        (OPERATOR_LOG_ADDRESSES, &["idx_admin_audit_address_created"]),
    ] {
        let mut tx = f.pool.begin().await.unwrap();
        // The tables are empty here: a sequential scan would be the cheapest.
        sqlx::raw_sql("SET LOCAL enable_seqscan = off")
            .execute(&mut *tx)
            .await
            .unwrap();
        let plan = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "EXPLAIN (GENERIC_PLAN) {statement}"
        )))
        .fetch_all(&mut *tx)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String, _>(0))
        .collect::<Vec<_>>()
        .join("\n");
        for index in indexes {
            assert!(plan.contains(index), "{index} is not used:\n{plan}");
        }
        tx.rollback().await.unwrap();
    }
    f.finish().await;
}

#[tokio::test]
async fn each_growing_table_is_cleaned_after_its_window() {
    let f = Fixture::new().await;
    // refresh tokens
    let (token_in, _) = f.token("-30 days +1 hour").await;
    let (token_out, _) = f.token("-30 days -1 hour").await;
    // admin sessions: expiry and revocation both count
    f.operator().await;
    let mut sessions = Vec::new();
    for (expires, revoked) in [
        ("-30 days +1 hour", None),
        ("-30 days -1 hour", None),
        ("10 days", Some("-30 days +1 hour")),
        ("10 days", Some("-30 days -1 hour")),
    ] {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO admin_sessions (id, admin_user_id, token_hash, session_kind, expires_at, revoked_at) VALUES ($1, $2, $3, 'session', now() + $4::interval, now() + $5::interval)")
            .bind(id).bind(f.user).bind(Sha256::digest(id.as_bytes()).to_vec()).bind(expires).bind(revoked)
            .execute(&f.pool).await.unwrap();
        sessions.push(id);
    }
    // invites
    let space = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    sqlx::query("INSERT INTO workspaces (id, owner_user_id, kind, encrypted_metadata) VALUES ($1, $2, 'personal', $3)")
        .bind(workspace).bind(f.user).bind(vec![1_u8]).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO security_spaces (id, workspace_id, owner_user_id, created_by, encrypted_metadata) VALUES ($1, $2, $3, $3, $4)")
        .bind(space).bind(workspace).bind(f.user).bind(vec![1_u8]).execute(&f.pool).await.unwrap();
    let mut invites = Vec::new();
    for expires in ["-30 days +1 hour", "-30 days -1 hour"] {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO security_space_invites (id, space_id, created_by, role, code_hash, encrypted_key_package, expires_at, key_epoch) VALUES ($1, $2, $3, 'reader', $4, $5, now() + $6::interval, 1)")
            .bind(id).bind(space).bind(f.user).bind(Sha256::digest(id.as_bytes()).to_vec()).bind(vec![1_u8]).bind(expires)
            .execute(&f.pool).await.unwrap();
        invites.push(id);
    }
    // signup completions
    let mut signups = Vec::new();
    for age in ["7 days -1 hour", "7 days +1 hour"] {
        let id = Uuid::new_v4();
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, username, opaque_record, encrypted_master_key, public_key_bundle, recovery_verifier_hash) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(user).bind(format!("signup-{user}")).bind(vec![1_u8]).bind(vec![2_u8; 49]).bind(vec![3_u8]).bind(vec![9_u8; 32])
            .execute(&f.pool).await.unwrap();
        sqlx::query("INSERT INTO signup_completions (request_id, username, request_hash, user_id, created_at) VALUES ($1, $2, $3, $4, now() - $5::interval)")
            .bind(id).bind(format!("signup-{user}")).bind(vec![0_u8; 32]).bind(user).bind(age)
            .execute(&f.pool).await.unwrap();
        signups.push(id);
    }
    // egress reservations: window by completion; an incomplete one is not ours
    let blob = Uuid::new_v4();
    sqlx::query("INSERT INTO space_blobs (id, space_id, owner_user_id, created_by, ciphertext_sha256, size_padded, object_key, status) VALUES ($1, $2, $3, $3, $4, 1024, $5, 'ready')")
        .bind(blob).bind(space).bind(f.user).bind(vec![0_u8; 32]).bind(format!("k/{blob}")).execute(&f.pool).await.unwrap();
    let mut reservations = Vec::new();
    for completed in [Some("-35 days +1 hour"), Some("-35 days -1 hour"), None] {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO blob_egress_reservations (id, owner_user_id, requested_by, space_id, blob_id, bytes_reserved, reserved_at, completed_at) VALUES ($1, $2, $2, $3, $4, 10, now() - interval '36 days', now() + $5::interval)")
            .bind(id).bind(f.user).bind(space).bind(blob).bind(completed)
            .execute(&f.pool).await.unwrap();
        reservations.push(id);
    }
    // egress buckets
    let mut buckets = Vec::new();
    for (kind, start) in [
        ("quarter_hour", "-2 days +1 hour"),
        ("quarter_hour", "-2 days -1 hour"),
        ("month", "-13 months +1 hour"),
        ("month", "-13 months -1 hour"),
    ] {
        sqlx::query("INSERT INTO blob_egress_usage_buckets (scope_kind, scope_id, window_kind, window_start) VALUES ('owner', $1, $2, now() + $3::interval)")
            .bind(f.user).bind(kind).bind(start).execute(&f.pool).await.unwrap();
        buckets.push((kind, start));
    }
    // security events
    let mut events = Vec::new();
    for age in ["90 days -1 hour", "90 days +1 hour"] {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO security_events (id, user_id, event_kind, created_at) VALUES ($1, $2, 'x', now() - $3::interval)")
            .bind(id).bind(f.user).bind(age).execute(&f.pool).await.unwrap();
        events.push(id);
    }

    let report = f.cleanup().await;

    assert!(f.token_present(token_in).await && !f.token_present(token_out).await);
    assert_eq!(report.refresh_tokens, 1);
    let kept: Vec<bool> = {
        let mut kept = Vec::new();
        for id in &sessions {
            kept.push(f.present("admin_sessions", "id", *id).await);
        }
        kept
    };
    assert_eq!(kept, [true, false, true, false]);
    assert_eq!(report.admin_sessions, 2);
    for (ids, table, column, count) in [
        (&invites, "security_space_invites", "id", report.invites),
        (
            &signups,
            "signup_completions",
            "request_id",
            report.signup_completions,
        ),
        (&events, "security_events", "id", report.security_events),
    ] {
        assert!(
            f.present(table, column, ids[0]).await,
            "{table}: inside the window"
        );
        assert!(
            !f.present(table, column, ids[1]).await,
            "{table}: outside the window"
        );
        assert_eq!(count, 1, "{table}");
    }
    assert!(
        f.present("blob_egress_reservations", "id", reservations[0])
            .await
    );
    assert!(
        !f.present("blob_egress_reservations", "id", reservations[1])
            .await
    );
    assert!(
        f.present("blob_egress_reservations", "id", reservations[2])
            .await,
        "incomplete is stale-download cleanup's"
    );
    assert_eq!(report.egress_reservations, 1);
    let remaining: Vec<(String, bool)> = sqlx::query_as(
        "SELECT window_kind, window_start > now() - CASE window_kind WHEN 'month' THEN interval '13 months' ELSE interval '2 days' END FROM blob_egress_usage_buckets ORDER BY window_kind",
    )
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        remaining,
        [
            ("month".to_owned(), true),
            ("quarter_hour".to_owned(), true)
        ]
    );
    assert_eq!(buckets.len(), 4);
    assert_eq!(report.egress_quarter_hour_buckets, 1);
    assert_eq!(report.egress_month_buckets, 1);
    f.finish().await;
}

/// The keys of a deleted account go once nothing they sign is left: here the
/// space that held its operations is purged after the account is gone.
#[tokio::test]
async fn devices_of_a_deleted_account_go_with_the_last_of_their_operations() {
    let f = Fixture::new().await;
    let deleted = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, username, deleted_at) VALUES ($1, $2, now())")
        .bind(deleted)
        .bind(format!("deleted-{deleted}"))
        .execute(&f.pool)
        .await
        .unwrap();
    let mut devices = Vec::new();
    for (user, status) in [
        (deleted, "revoked"),
        (deleted, "revoked"),
        (f.user, "active"),
        (f.user, "revoked"),
    ] {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO devices (id, user_id, signing_public_key, hpke_public_key, encrypted_name, platform, status) VALUES ($1, $2, $3, $3, ''::bytea, 'web', $4)")
            .bind(id).bind(user).bind(vec![1_u8; 32]).bind(status)
            .execute(&f.pool).await.unwrap();
        devices.push(id);
    }
    let [author, silent, active, removed] = devices[..] else {
        unreachable!()
    };
    let (space, workspace) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO workspaces (id, owner_user_id, kind, encrypted_metadata) VALUES ($1, $2, 'personal', $3)")
        .bind(workspace).bind(f.user).bind(vec![1_u8]).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO security_spaces (id, workspace_id, owner_user_id, encrypted_metadata) VALUES ($1, $2, $3, $4)")
        .bind(space).bind(workspace).bind(f.user).bind(vec![1_u8]).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO operation_log (space_id, space_seq, stream_id, client_op_id, author_device_id, key_epoch, envelope_kind, cipher_suite, nonce, ciphertext, signature) VALUES ($1, 1, $1, $1, $2, 1, 'operation', 'xchacha20_poly1305', $3, $3, $4)")
        .bind(space).bind(author).bind(vec![1_u8]).bind(vec![0_u8; 64]).execute(&f.pool).await.unwrap();

    let report = f.cleanup().await;
    assert_eq!(report.deleted_account_devices, 1);
    assert!(f.present("devices", "id", author).await, "signs what stays");
    assert!(!f.present("devices", "id", silent).await);

    // The space goes to the trash and is purged there.
    sqlx::query("UPDATE security_spaces SET status = 'deleted', deleted_at = now() - interval '29 days' WHERE id = $1")
        .bind(space).execute(&f.pool).await.unwrap();
    super::prepare_deletions(&f.state).await.unwrap();
    assert_eq!(f.cleanup().await.deleted_account_devices, 0);
    assert!(f.present("devices", "id", author).await, "can be restored");
    sqlx::query("UPDATE security_spaces SET deleted_at = now() - interval '31 days' WHERE id = $1")
        .bind(space)
        .execute(&f.pool)
        .await
        .unwrap();
    super::prepare_deletions(&f.state).await.unwrap();
    assert_eq!(f.cleanup().await.deleted_account_devices, 1);
    assert!(!f.present("devices", "id", author).await);

    // An account that still exists keeps its devices.
    assert!(f.present("devices", "id", active).await);
    assert!(f.present("devices", "id", removed).await);
    f.finish().await;
}

#[tokio::test]
async fn an_expired_chain_is_cleaned_in_one_pass() {
    let f = Fixture::new().await;
    let mut previous = f.token("-60 days").await.0;
    for _ in 1..50 {
        let next = f.token("-59 days").await.0;
        f.link(previous, next).await;
        previous = next;
    }
    assert_eq!(f.count("refresh_tokens").await, 50);
    let report = f.cleanup().await;
    assert_eq!(report.refresh_tokens, 50);
    assert_eq!(f.count("refresh_tokens").await, 0);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_deletes_in_batches() {
    let f = Fixture::new().await;
    sqlx::query("INSERT INTO security_events (id, user_id, event_kind, created_at) SELECT gen_random_uuid(), $1, 'x', now() - interval '91 days' FROM generate_series(1, 2500)")
        .bind(f.user).execute(&f.pool).await.unwrap();
    let report = f.cleanup().await;
    assert_eq!(report.security_events, 2500);
    assert_eq!(
        report.batches,
        10 + 3,
        "one empty batch per other table, 1000+1000+500 here"
    );
    assert_eq!(
        report.largest_batch, 1000,
        "no statement removes more than 1000 rows"
    );
    assert_eq!(f.count("security_events").await, 0);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_stops_after_ten_batches_per_table() {
    let f = Fixture::new().await;
    sqlx::query("INSERT INTO security_events (id, user_id, event_kind, created_at) SELECT gen_random_uuid(), $1, 'x', now() - interval '91 days' FROM generate_series(1, 10500)")
        .bind(f.user).execute(&f.pool).await.unwrap();
    let report = f.cleanup().await;
    assert_eq!(report.security_events, 10_000);
    assert_eq!(report.largest_batch, 1000);
    assert_eq!(f.count("security_events").await, 500);
    assert_eq!(f.cleanup().await.security_events, 500);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_stops_between_batches_on_shutdown() {
    let f = Fixture::new().await;
    sqlx::query("INSERT INTO security_events (id, user_id, event_kind, created_at) SELECT gen_random_uuid(), $1, 'x', now() - interval '91 days' FROM generate_series(1, 2500)")
        .bind(f.user).execute(&f.pool).await.unwrap();
    f.state.lifecycle.begin_shutdown();
    let report = f.cleanup().await;
    assert_eq!(report.batches, 0);
    assert_eq!(f.count("security_events").await, 2500);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_runs_on_one_node_at_a_time() {
    let f = Fixture::new().await;
    sqlx::query("INSERT INTO security_events (id, user_id, event_kind, created_at) VALUES (gen_random_uuid(), $1, 'x', now() - interval '91 days')")
        .bind(f.user).execute(&f.pool).await.unwrap();
    // Another node's session holds the lock; other tests may briefly hold it too.
    let mut other_node = f.admin.acquire().await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                .bind(CLEANUP_LOCK)
                .fetch_one(&mut *other_node)
                .await
                .unwrap();
            if got {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the cleanup lock must become free");
    let skipped = cleanup_expired_rows(&f.state).await.unwrap();
    assert!(skipped.skipped);
    assert_eq!(skipped.batches, 0);
    assert_eq!(f.state.cleanup_metrics.skipped_total(), 1);
    assert_eq!(f.count("security_events").await, 1, "nothing was deleted");
    sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(CLEANUP_LOCK)
        .fetch_one(&mut *other_node)
        .await
        .unwrap();
    drop(other_node);
    let report = f.cleanup().await;
    assert_eq!(report.security_events, 1);
    assert!(!report.skipped);
    f.finish().await;
}

/// A coordinator connection whose unlock failed may still hold its session
/// lock, so it is closed, not returned to the pool (S3-SEC-11).
#[tokio::test]
async fn a_coordinator_whose_unlock_failed_is_closed_not_pooled() {
    let url = required_test_database_url();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let observer = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let lock: i64 = rand::random::<i64>() | 1;
    let mut coordinator = pool.acquire().await.unwrap();
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(lock)
        .fetch_one(&mut *coordinator)
        .await
        .unwrap();
    assert!(locked);
    super::settle_coordinator(
        &mut coordinator,
        Err(sqlx::Error::Protocol("simulated unlock failure".into())),
        "test",
    );
    drop(coordinator);

    let freed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                .bind(lock)
                .fetch_one(&observer)
                .await
                .unwrap();
            if got {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        freed.is_ok(),
        "the lock must be freed by closing its connection, not kept in the pool"
    );
    sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(lock)
        .fetch_one(&observer)
        .await
        .unwrap();
    pool.close().await;
    observer.close().await;
}

/// Between `migrate` and the restart the previous server still runs, and it
/// ends sessions without erasing their address.
#[tokio::test]
async fn an_ended_session_that_kept_its_address_loses_it_at_the_next_cleanup() {
    let f = Fixture::new().await;
    let (live, _) = f.token("90 days").await;
    let (rotated, _) = f.token("89 days").await;
    f.link(rotated, live).await;
    for id in [live, rotated] {
        f.stamp(id).await;
    }

    f.cleanup().await;

    assert!(
        f.has_address(live).await,
        "a live session is listed with it"
    );
    assert!(
        !f.has_address(rotated).await,
        "the ended session keeps none"
    );
    f.finish().await;
}

/// Every reference to `devices` decides what an account deletion may delete:
/// a new one needs a look at `delete_user` and `DELETED_ACCOUNT_DEVICES`.
#[tokio::test]
async fn every_reference_to_a_device_is_known_to_the_account_deletion() {
    let f = Fixture::new().await;
    let references: Vec<(String, String)> = sqlx::query_as(
        "SELECT conrelid::regclass::text, confdeltype::text FROM pg_constraint WHERE contype = 'f' AND confrelid = 'devices'::regclass ORDER BY 1",
    )
    .fetch_all(&f.pool)
    .await
    .unwrap();
    // r: RESTRICT, n: SET NULL, c: CASCADE.
    let expected = [
        ("operation_log", "r"),
        ("refresh_tokens", "n"),
        ("security_space_device_keys", "c"),
    ]
    .map(|(table, action)| (table.to_owned(), action.to_owned()));
    assert_eq!(references, expected);
    f.finish().await;
}

/// The address of an operator's sign-in is in the log. The session keeps none,
/// but its columns stay for one release: between `migrate` and the restart the
/// previous server still fills them.
#[tokio::test]
async fn operator_sessions_lose_their_address_and_the_previous_server_still_signs_in() {
    let previous_sign_in = "INSERT INTO admin_sessions (id, admin_user_id, token_hash, session_kind, expires_at, user_agent, ip_address) VALUES ($1, $2, $3, 'session', now() + interval '15 minutes', 'Kamori-Test/1.0', '203.0.113.7')";
    let f = Fixture::migrated_by(&migrations_before(202612240006)).await;
    let operator = f.operator().await;
    let before = Uuid::new_v4();
    sqlx::query(previous_sign_in)
        .bind(before)
        .bind(operator)
        .bind(vec![1_u8; 32])
        .execute(&f.pool)
        .await
        .unwrap();

    MIGRATOR.run(&f.pool).await.unwrap();
    issue_token(
        &f.pool,
        operator,
        "session",
        time::Duration::minutes(15),
        Some("Kamori-Test/1.0"),
        Some("203.0.113.7"),
    )
    .await
    .unwrap();

    let sessions: Vec<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT user_agent, ip_address FROM admin_sessions")
            .fetch_all(&f.pool)
            .await
            .unwrap();
    assert_eq!(sessions, [(None, None), (None, None)]);
    sqlx::query(previous_sign_in)
        .bind(Uuid::new_v4())
        .bind(operator)
        .bind(vec![2_u8; 32])
        .execute(&f.pool)
        .await
        .expect("the previous server signs an operator in");
    f.finish().await;
}

/// The next release drops both columns while this one still runs on the other
/// node, so nothing here may name them.
#[tokio::test]
async fn operator_sessions_and_the_cleanup_work_without_the_address_columns() {
    let f = Fixture::new().await;
    let operator = f.operator().await;
    sqlx::query("ALTER TABLE admin_sessions DROP COLUMN user_agent, DROP COLUMN ip_address")
        .execute(&f.pool)
        .await
        .unwrap();
    let mut tokens = Vec::new();
    for kind in ["session", "reauth"] {
        let ttl = time::Duration::minutes(5);
        let issued = issue_token(&f.pool, operator, kind, ttl, None, None).await;
        tokens.push(issued.unwrap().token);
    }

    let session = authorize_token(&f.pool, &tokens[0], "session").await;
    assert_eq!(session.unwrap().expect("a live session").id, operator);
    assert!(
        consume_reauth_token(&f.pool, &tokens[1], operator)
            .await
            .unwrap()
    );
    assert!(revoke_session_token(&f.pool, &tokens[0]).await.unwrap());
    f.cleanup().await;
    f.finish().await;
}

/// The log keeps its entries for good; only the address goes, also from events
/// that have an IP address but no user agent.
#[tokio::test]
async fn an_operator_log_entry_loses_only_its_address_after_90_days() {
    let f = Fixture::new().await;
    let operator = f.operator().await;
    let user_agent = Some("Kamori-Test/1.0");
    for (event, age, user_agent) in [
        ("inside", "90 days -1 hour", user_agent),
        ("outside", "90 days +1 hour", user_agent),
        ("ip_only", "90 days +1 hour", None),
    ] {
        sqlx::query("INSERT INTO admin_audit_log (id, actor_admin_user_id, event_kind, target_kind, target_id, reason, details, ip_address, user_agent, created_at) VALUES (gen_random_uuid(), $1, $2, 'user', 'target', 'a reason', '{\"kept\": true}', '203.0.113.7', $4, now() - $3::interval)")
            .bind(operator).bind(event).bind(age).bind(user_agent)
            .execute(&f.pool).await.unwrap();
    }
    let without_address = "SELECT jsonb_agg(to_jsonb(entry) - 'ip_address' - 'user_agent' ORDER BY entry.event_kind) FROM admin_audit_log entry";
    let before: serde_json::Value = sqlx::query_scalar(without_address)
        .fetch_one(&f.pool)
        .await
        .unwrap();

    let report = f.cleanup().await;

    assert_eq!(report.operator_log_addresses, 2);
    let addresses: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT event_kind, ip_address, user_agent FROM admin_audit_log ORDER BY event_kind",
    )
    .fetch_all(&f.pool)
    .await
    .unwrap();
    let address = |event: &str, ip: Option<&str>, user_agent: Option<&str>| {
        (
            event.to_owned(),
            ip.map(str::to_owned),
            user_agent.map(str::to_owned),
        )
    };
    assert_eq!(
        addresses,
        [
            address("inside", Some("203.0.113.7"), user_agent),
            address("ip_only", None, None),
            address("outside", None, None),
        ]
    );
    let after: serde_json::Value = sqlx::query_scalar(without_address)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(after, before, "everything else stays as it was written");
    assert_eq!(f.cleanup().await.operator_log_addresses, 0);
    f.finish().await;
}

#[tokio::test]
async fn operator_log_addresses_are_erased_in_batches() {
    let f = Fixture::new().await;
    sqlx::query("INSERT INTO admin_audit_log (id, event_kind, ip_address, created_at) SELECT gen_random_uuid(), 'x', '203.0.113.7', now() - interval '91 days' FROM generate_series(1, 2500)")
        .execute(&f.pool).await.unwrap();
    let report = f.cleanup().await;
    assert_eq!(report.operator_log_addresses, 2500);
    assert_eq!(report.batches, 10 + 3);
    assert_eq!(report.largest_batch, 1000);
    assert_eq!(f.count("admin_audit_log").await, 2500);
    f.finish().await;
}
