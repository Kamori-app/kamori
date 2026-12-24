//! Durable cleanup for expired trash and external ciphertext objects.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use object_store::{ObjectStoreExt, path::Path};
use sqlx::{Postgres, Row, pool::PoolConnection};
use uuid::Uuid;

use crate::platform::state::AppState;

const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// After this many consecutive skipped passes of one job a warning is logged,
/// and again after every further such run of passes.
const SKIPPED_PASSES_WARNING: u64 = 10;

/// The cleanup jobs that run under a session advisory lock.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CleanupJob {
    /// Stale download reservations and recovery attempts (lock 44200620).
    StaleDownloads,
    /// Expired rows of the growing tables (lock 44200621).
    ExpiredRows,
}

/// Process-local cleanup counters for Prometheus, without labels: a cleanup
/// that is always skipped (its lock held elsewhere) or that keeps stopping on
/// a lock conflict would otherwise go unnoticed while tables grow.
#[derive(Default)]
pub struct CleanupMetrics {
    skipped_total: AtomicU64,
    stopped_total: AtomicU64,
    consecutive_skipped: [AtomicU64; 2],
}

impl CleanupMetrics {
    /// Records one pass of `job`; returns how many passes of it in a row were
    /// skipped, 0 after a pass that ran.
    pub(crate) fn record_pass(&self, job: CleanupJob, skipped: bool) -> u64 {
        let consecutive = &self.consecutive_skipped[job as usize];
        if !skipped {
            consecutive.store(0, Ordering::Relaxed);
            return 0;
        }
        self.skipped_total.fetch_add(1, Ordering::Relaxed);
        let count = consecutive.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_multiple_of(SKIPPED_PASSES_WARNING) {
            tracing::warn!(
                ?job,
                consecutive_skipped = count,
                "cleanup skipped: another connection holds its lock"
            );
        }
        count
    }

    /// Records a pass that stopped on a lock conflict in at least one table.
    pub(crate) fn record_stopped(&self) {
        self.stopped_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn skipped_total(&self) -> u64 {
        self.skipped_total.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn stopped_total(&self) -> u64 {
        self.stopped_total.load(Ordering::Relaxed)
    }

    /// The counters in Prometheus text format.
    pub fn render(&self) -> String {
        format!(
            concat!(
                "# TYPE kamori_cleanup_skipped_total counter\n",
                "kamori_cleanup_skipped_total {}\n",
                "# TYPE kamori_cleanup_stopped_total counter\n",
                "kamori_cleanup_stopped_total {}\n",
            ),
            self.skipped_total(),
            self.stopped_total.load(Ordering::Relaxed),
        )
    }
}

/// Settles the coordinator connection after its advisory lock was released.
/// If the unlock failed, the connection may still hold the session lock, so
/// it is closed when dropped instead of going back to the pool, where it
/// would make every later pass skip (S3-SEC-11).
pub(crate) fn settle_coordinator(
    coordinator: &mut PoolConnection<Postgres>,
    unlock: Result<bool, sqlx::Error>,
    job: &str,
) {
    match unlock {
        Ok(true) => {}
        Ok(false) => tracing::warn!(job, "cleanup lock was not held when released"),
        Err(error) => {
            tracing::warn!(%error, job, "cleanup lock release failed; closing its connection");
            coordinator.close_on_drop();
        }
    }
}

/// Runs idempotent maintenance. Multiple app nodes coordinate through PostgreSQL.
pub async fn run(state: AppState) {
    let mut interval = tokio::time::interval(MAINTENANCE_INTERVAL);
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            () = state.lifecycle.shutdown_requested() => return,
        }
        if let Err(error) = record_heartbeat(&state, "running", false, None).await {
            tracing::warn!(%error, "maintenance heartbeat start failed");
        }
        if let Err(error) = prepare_deletions(&state).await {
            tracing::error!(%error, "maintenance preparation failed");
            let _ = record_heartbeat(&state, "failed", false, Some(&error.to_string())).await;
            continue;
        }
        if let Err(error) = cleanup_stale_downloads(&state).await {
            tracing::error!(%error, "stale blob reservation cleanup failed");
            let _ = record_heartbeat(&state, "failed", false, Some(&error.to_string())).await;
            continue;
        }
        match cleanup_expired_rows(&state).await {
            Ok(report) if report.skipped => {}
            Ok(report) => tracing::info!(?report, "expired row cleanup finished"),
            Err(error) => {
                tracing::error!(%error, "expired row cleanup failed");
                let _ = record_heartbeat(&state, "failed", false, Some(&error.to_string())).await;
                continue;
            }
        }
        let mut failed = None;
        for _ in 0..100 {
            if state.lifecycle.is_shutting_down() {
                break;
            }
            match delete_one_object(&state).await {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    tracing::error!(%error, "ciphertext deletion attempt failed");
                    failed = Some(error.to_string());
                    break;
                }
            }
        }
        if state.lifecycle.is_shutting_down() {
            // An interrupted cycle is not a success; the next node resumes it.
            return;
        }
        let heartbeat = match failed.as_deref() {
            Some(error) => record_heartbeat(&state, "failed", false, Some(error)).await,
            None => record_heartbeat(&state, "ok", true, None).await,
        };
        if let Err(error) = heartbeat {
            tracing::warn!(%error, "maintenance heartbeat completion failed");
        }
    }
}

async fn cleanup_stale_downloads(state: &AppState) -> anyhow::Result<()> {
    let mut coordinator = state.pool.acquire().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(44200620)")
        .fetch_one(&mut *coordinator)
        .await?;
    state
        .cleanup_metrics
        .record_pass(CleanupJob::StaleDownloads, !locked);
    if !locked {
        return Ok(());
    }
    let cleanup = async {
        crate::features::cas::repositories::expire_stale_download_reservations(&state.pool).await?;
        sqlx::query(
            r#"
            WITH expired AS (
                SELECT token_hash
                FROM account_recovery_attempts
                WHERE (completed_at IS NULL AND expires_at < now() - interval '1 day')
                   OR completed_at < now() - interval '30 days'
                ORDER BY COALESCE(completed_at, expires_at)
                LIMIT 1000
            )
            DELETE FROM account_recovery_attempts attempt
            USING expired
            WHERE attempt.token_hash = expired.token_hash
            "#,
        )
        .execute(&state.pool)
        .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let unlock = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock(44200620)")
        .fetch_one(&mut *coordinator)
        .await;
    settle_coordinator(&mut coordinator, unlock, "stale reservation cleanup");
    cleanup
}

const CLEANUP_LOCK: i64 = 44_200_621;
const CLEANUP_BATCH: i64 = 1000;
const CLEANUP_MAX_BATCHES: u32 = 10;

/// What one cleanup pass deleted or erased, by table.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    /// Another node holds the cleanup lock; nothing was done.
    pub skipped: bool,
    pub refresh_tokens: u64,
    /// Ended sessions whose IP address and user agent were erased.
    pub ended_session_addresses: u64,
    pub admin_sessions: u64,
    pub invites: u64,
    pub signup_completions: u64,
    pub egress_reservations: u64,
    pub egress_quarter_hour_buckets: u64,
    pub egress_month_buckets: u64,
    pub security_events: u64,
    /// Entries of the operators' log whose IP address and user agent were erased.
    pub operator_log_addresses: u64,
    /// Devices of deleted accounts that no remaining operation names.
    pub deleted_account_devices: u64,
    /// Tables whose pass stopped early on a lock conflict (the cleanup lost
    /// to a concurrent writer and leaves the rest to the next pass).
    pub stopped: Vec<&'static str>,
    /// Statements run in this pass.
    pub batches: u32,
    /// Most rows one statement deleted or erased (never above 1000).
    pub largest_batch: u64,
}

/// The cleanup windows. A refresh token goes 30 days after its expiry, and only
/// when no row that is itself still in that window points at it through
/// `replaced_by_token_id`: a reused predecessor must still find its replacement
/// to revoke all sessions (C43).
const REFRESH_TOKENS: &str = r#"
    DELETE FROM refresh_tokens
    WHERE id IN (
        SELECT t.id FROM refresh_tokens t
        WHERE t.expires_at < now() - interval '30 days'
          AND NOT EXISTS (
              SELECT 1 FROM refresh_tokens r
              WHERE r.replaced_by_token_id = t.id
                AND r.expires_at >= now() - interval '30 days')
        ORDER BY t.expires_at
        LIMIT $1
        FOR UPDATE OF t SKIP LOCKED)"#;
/// The session list shows the IP address and user agent of live sessions only;
/// renewing or revoking a session erases them itself. This erases them from
/// expired sessions, and from sessions ended by a server that left them.
const ENDED_SESSION_ADDRESSES: &str = r#"
    UPDATE refresh_tokens
    SET user_agent = NULL, ip_address = NULL
    WHERE id IN (
        SELECT id FROM refresh_tokens
        WHERE LEAST(revoked_at, expires_at) <= now()
          AND (user_agent IS NOT NULL OR ip_address IS NOT NULL)
        ORDER BY LEAST(revoked_at, expires_at)
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
const ADMIN_SESSIONS: &str = r#"
    DELETE FROM admin_sessions
    WHERE id IN (
        SELECT id FROM admin_sessions
        WHERE expires_at < now() - interval '30 days'
           OR revoked_at < now() - interval '30 days'
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
const INVITES: &str = r#"
    DELETE FROM security_space_invites
    WHERE id IN (
        SELECT id FROM security_space_invites
        WHERE expires_at < now() - interval '30 days'
        ORDER BY expires_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
const SIGNUP_COMPLETIONS: &str = r#"
    DELETE FROM signup_completions
    WHERE request_id IN (
        SELECT request_id FROM signup_completions
        WHERE created_at < now() - interval '7 days'
        ORDER BY created_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
const EGRESS_RESERVATIONS: &str = r#"
    DELETE FROM blob_egress_reservations
    WHERE id IN (
        SELECT id FROM blob_egress_reservations
        WHERE completed_at IS NOT NULL
          AND completed_at < now() - interval '35 days'
        ORDER BY completed_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
const EGRESS_QUARTER_HOUR_BUCKETS: &str = r#"
    DELETE FROM blob_egress_usage_buckets
    WHERE (scope_kind, scope_id, window_kind, window_start) IN (
        SELECT scope_kind, scope_id, window_kind, window_start
        FROM blob_egress_usage_buckets
        WHERE window_kind = 'quarter_hour'
          AND window_start < now() - interval '2 days'
        ORDER BY window_start
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
const EGRESS_MONTH_BUCKETS: &str = r#"
    DELETE FROM blob_egress_usage_buckets
    WHERE (scope_kind, scope_id, window_kind, window_start) IN (
        SELECT scope_kind, scope_id, window_kind, window_start
        FROM blob_egress_usage_buckets
        WHERE window_kind = 'month'
          AND window_start < now() - interval '13 months'
        ORDER BY window_start
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
// By owner decision of 7 December 2026 (C44).
const SECURITY_EVENTS: &str = r#"
    DELETE FROM security_events
    WHERE id IN (
        SELECT id FROM security_events
        WHERE created_at < now() - interval '90 days'
        ORDER BY created_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
/// The operators' log keeps its entries: only the IP address and the user agent
/// go, after the same 90 days as security events (C44). No other code changes
/// or deletes an entry.
const OPERATOR_LOG_ADDRESSES: &str = r#"
    UPDATE admin_audit_log
    SET ip_address = NULL, user_agent = NULL
    WHERE id IN (
        SELECT id FROM admin_audit_log
        WHERE created_at < now() - interval '90 days'
          AND (ip_address IS NOT NULL OR user_agent IS NOT NULL)
        ORDER BY created_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED)"#;
/// Deleting an account keeps the devices whose operations stay in other
/// people's spaces, because their keys verify them (`delete_user`). When such
/// a space is purged, the devices nothing names any more go as well. A deleted
/// account's devices are all revoked, so no operation of theirs can arrive.
const DELETED_ACCOUNT_DEVICES: &str = r#"
    DELETE FROM devices
    WHERE id IN (
        SELECT d.id FROM devices d
        JOIN users u ON u.id = d.user_id
        WHERE u.deleted_at IS NOT NULL
          AND d.status = 'revoked'
          AND NOT EXISTS (
              SELECT 1 FROM operation_log o WHERE o.author_device_id = d.id)
        LIMIT $1
        FOR UPDATE OF d SKIP LOCKED)"#;

/// Runs one cleanup statement in batches of 1000 rows, at most 10 batches.
///
/// Each batch is its own transaction with a short lock timeout, well below
/// `deadlock_timeout`: the foreign-key cascade of `replaced_by_token_id` can
/// wait on a row a concurrent writer holds, and that writer (reuse detection,
/// logout-all, reset) must never be the one PostgreSQL aborts. On a lock
/// conflict the cleanup gives up on this table for this pass.
async fn clean_table(
    state: &AppState,
    table: &'static str,
    statement: &'static str,
    report: &mut CleanupReport,
) -> anyhow::Result<u64> {
    let mut total = 0;
    for _ in 0..CLEANUP_MAX_BATCHES {
        if state.lifecycle.is_shutting_down() {
            break;
        }
        let mut tx = state.pool.begin().await?;
        sqlx::query("SET LOCAL lock_timeout = '100ms'")
            .execute(&mut *tx)
            .await?;
        let cleaned = match sqlx::query(statement)
            .bind(CLEANUP_BATCH)
            .execute(&mut *tx)
            .await
        {
            Ok(done) => done.rows_affected(),
            Err(error) if is_lock_conflict(&error) => {
                // The transaction rolls back when dropped.
                report.stopped.push(table);
                break;
            }
            Err(error) => return Err(error.into()),
        };
        tx.commit().await?;
        report.batches += 1;
        report.largest_batch = report.largest_batch.max(cleaned);
        total += cleaned;
        if cleaned < CLEANUP_BATCH as u64 {
            break;
        }
    }
    Ok(total)
}

/// `lock_not_available` or `deadlock_detected`.
fn is_lock_conflict(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .is_some_and(|code| code == "55P03" || code == "40P01")
}

/// Deletes rows past their cleanup windows from the growing tables. Runs on one
/// node at a time; a node that does not get the lock returns `skipped`.
pub async fn cleanup_expired_rows(state: &AppState) -> anyhow::Result<CleanupReport> {
    let mut coordinator = state.pool.acquire().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(CLEANUP_LOCK)
        .fetch_one(&mut *coordinator)
        .await?;
    state
        .cleanup_metrics
        .record_pass(CleanupJob::ExpiredRows, !locked);
    if !locked {
        return Ok(CleanupReport {
            skipped: true,
            ..CleanupReport::default()
        });
    }
    let mut report = CleanupReport::default();
    let result = async {
        report.refresh_tokens =
            clean_table(state, "refresh_tokens", REFRESH_TOKENS, &mut report).await?;
        report.ended_session_addresses = clean_table(
            state,
            "ended_session_addresses",
            ENDED_SESSION_ADDRESSES,
            &mut report,
        )
        .await?;
        report.admin_sessions =
            clean_table(state, "admin_sessions", ADMIN_SESSIONS, &mut report).await?;
        report.invites = clean_table(state, "invites", INVITES, &mut report).await?;
        report.signup_completions =
            clean_table(state, "signup_completions", SIGNUP_COMPLETIONS, &mut report).await?;
        report.egress_reservations = clean_table(
            state,
            "egress_reservations",
            EGRESS_RESERVATIONS,
            &mut report,
        )
        .await?;
        report.egress_quarter_hour_buckets = clean_table(
            state,
            "egress_quarter_hour_buckets",
            EGRESS_QUARTER_HOUR_BUCKETS,
            &mut report,
        )
        .await?;
        report.egress_month_buckets = clean_table(
            state,
            "egress_month_buckets",
            EGRESS_MONTH_BUCKETS,
            &mut report,
        )
        .await?;
        report.security_events =
            clean_table(state, "security_events", SECURITY_EVENTS, &mut report).await?;
        report.operator_log_addresses = clean_table(
            state,
            "operator_log_addresses",
            OPERATOR_LOG_ADDRESSES,
            &mut report,
        )
        .await?;
        report.deleted_account_devices = clean_table(
            state,
            "deleted_account_devices",
            DELETED_ACCOUNT_DEVICES,
            &mut report,
        )
        .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let unlock = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(CLEANUP_LOCK)
        .fetch_one(&mut *coordinator)
        .await;
    settle_coordinator(&mut coordinator, unlock, "expired row cleanup");
    if !report.stopped.is_empty() {
        state.cleanup_metrics.record_stopped();
    }
    result?;
    Ok(report)
}

async fn record_heartbeat(
    state: &AppState,
    status: &str,
    succeeded: bool,
    error: Option<&str>,
) -> anyhow::Result<()> {
    let mut message = error.unwrap_or_default().to_string();
    message.truncate(1_000);
    sqlx::query(
        r#"
        INSERT INTO operator_job_heartbeats (
            job_name, status, details, last_started_at, last_succeeded_at
        ) VALUES (
            'object_cleanup', $1,
            CASE WHEN $2 = '' THEN '{}'::jsonb ELSE jsonb_build_object('error', $2::text) END,
            now(), CASE WHEN $3 THEN now() ELSE NULL END
        )
        ON CONFLICT (job_name) DO UPDATE SET
            status = EXCLUDED.status,
            details = EXCLUDED.details,
            last_started_at = CASE WHEN EXCLUDED.status = 'running'
                                   THEN now() ELSE operator_job_heartbeats.last_started_at END,
            last_succeeded_at = CASE WHEN $3 THEN now()
                                     ELSE operator_job_heartbeats.last_succeeded_at END,
            updated_at = now()
        "#,
    )
    .bind(status)
    .bind(message)
    .bind(succeeded)
    .execute(&state.pool)
    .await?;
    Ok(())
}

pub(crate) async fn prepare_deletions(state: &AppState) -> anyhow::Result<()> {
    let mut tx = state.pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(44200619)")
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        tx.rollback().await?;
        return Ok(());
    }
    // Lock the complete space set for both cleanup statements before any
    // accounting trigger runs. The transaction-stable cutoffs match the
    // deletes below; space locks exclude upload admission and owner transfers.
    let spaces: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT s.id FROM security_spaces s WHERE (s.status = 'deleted' AND s.deleted_at <= now() - interval '30 days') OR EXISTS (SELECT 1 FROM space_blobs b WHERE b.space_id = s.id AND b.status = 'pending' AND b.created_at <= now() - interval '24 hours' AND COALESCE(b.upload_lease_until, b.created_at) <= now()) ORDER BY s.id FOR UPDATE OF s",
    ).fetch_all(&mut *tx).await?;
    let owners: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT owner_user_id FROM security_spaces WHERE id = ANY($1) UNION SELECT owner_user_id FROM space_blobs WHERE space_id = ANY($1) ORDER BY owner_user_id",
    ).bind(&spaces).fetch_all(&mut *tx).await?;
    // Match upload/transfer admission: space, quota advisory, account counter.
    // Include denormalized blob owners and sort both lock sets for mixed owners.
    for owner in &owners {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 731))")
            .bind(owner.to_string())
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("SELECT id FROM users WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind(&owners)
        .fetch_all(&mut *tx)
        .await?;
    sqlx::query(
        r#"
        INSERT INTO object_deletion_queue (id, object_key)
        SELECT gen_random_uuid(), blob.object_key
        FROM space_blobs blob
        JOIN security_spaces space ON space.id = blob.space_id
        WHERE space.status = 'deleted'
          AND space.deleted_at <= now() - interval '30 days'
        ON CONFLICT (object_key) DO NOTHING
        "#,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM security_spaces WHERE status = 'deleted' AND deleted_at <= now() - interval '30 days'")
        .execute(&mut *tx)
        .await?;

    // Delete metadata and enqueue its exact, never-reused object key as one
    // statement. A concurrent retry refreshes the row lease under a row lock,
    // causing PostgreSQL to re-evaluate the DELETE predicate after waiting.
    sqlx::query(
        r#"
        WITH expired AS (
            DELETE FROM space_blobs
            WHERE status = 'pending'
              AND created_at <= now() - interval '24 hours'
              AND COALESCE(upload_lease_until, created_at) <= now()
            RETURNING object_key
        )
        INSERT INTO object_deletion_queue (id, object_key)
        SELECT gen_random_uuid(), object_key FROM expired
        ON CONFLICT (object_key) DO NOTHING
        "#,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn delete_one_object(state: &AppState) -> anyhow::Result<bool> {
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        r#"
        SELECT id, object_key
        FROM object_deletion_queue
        WHERE last_attempt_at IS NULL OR last_attempt_at <= now() - interval '5 minutes'
        ORDER BY requested_at ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 1
        "#,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Ok(false);
    };
    let id: Uuid = row.try_get("id")?;
    let object_key: String = row.try_get("object_key")?;
    sqlx::query(
        "UPDATE object_deletion_queue SET attempts = attempts + 1, last_attempt_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let path = Path::parse(&object_key)?;
    match state.object_store.delete(&path).await {
        Ok(()) | Err(object_store::Error::NotFound { .. }) => {
            sqlx::query("DELETE FROM object_deletion_queue WHERE id = $1")
                .bind(id)
                .execute(&state.pool)
                .await?;
            Ok(true)
        }
        Err(error) => {
            let mut message = error.to_string();
            message.truncate(2_000);
            sqlx::query("UPDATE object_deletion_queue SET last_error = $2 WHERE id = $1")
                .bind(id)
                .bind(message)
                .execute(&state.pool)
                .await?;
            Err(error.into())
        }
    }
}

#[cfg(test)]
mod cleanup_tests;

#[cfg(test)]
mod metrics_tests {
    use super::{CleanupJob, CleanupMetrics};

    #[test]
    fn cleanup_counters_have_no_labels() {
        let metrics = CleanupMetrics::default();
        metrics.record_pass(CleanupJob::ExpiredRows, true);
        metrics.record_pass(CleanupJob::StaleDownloads, true);
        metrics.record_stopped();
        let rendered = metrics.render();
        assert!(rendered.contains(
            "# TYPE kamori_cleanup_skipped_total counter\nkamori_cleanup_skipped_total 2\n"
        ));
        assert!(rendered.contains(
            "# TYPE kamori_cleanup_stopped_total counter\nkamori_cleanup_stopped_total 1\n"
        ));
        assert!(!rendered.contains('{'));
    }

    #[test]
    fn consecutive_skips_are_counted_per_job_until_a_pass_runs() {
        let metrics = CleanupMetrics::default();
        for expected in 1..=10 {
            assert_eq!(metrics.record_pass(CleanupJob::ExpiredRows, true), expected);
        }
        assert_eq!(metrics.record_pass(CleanupJob::StaleDownloads, true), 1);
        assert_eq!(metrics.record_pass(CleanupJob::ExpiredRows, false), 0);
        assert_eq!(metrics.record_pass(CleanupJob::ExpiredRows, true), 1);
        assert_eq!(metrics.skipped_total(), 12);
    }
}
