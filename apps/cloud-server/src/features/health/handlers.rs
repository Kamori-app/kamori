//! Health feature handlers.

use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::features::health::dto::HealthResponse;
use crate::platform::state::AppState;

/// Process liveness check; it intentionally does not touch dependencies.
pub async fn live() -> impl IntoResponse {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

/// Dependency readiness check used by the load balancer.
pub async fn ready(State(state): State<AppState>) -> Response {
    // A draining node leaves rotation at once. The flag is read before the
    // cache, so a cached "ready" cannot keep the node in rotation.
    if state.lifecycle.is_shutting_down() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "draining".to_string(),
            }),
        )
            .into_response();
    }
    // Readiness depends on PostgreSQL only. Valkey is reported by the
    // `kamori_valkey_up` metric: without it, sign-in is refused but encrypted
    // sync and token refresh keep working, so the node must stay in rotation.
    let ready = state
        .readiness
        .check(async {
            matches!(
                tokio::time::timeout(
                    Duration::from_secs(2),
                    sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.pool),
                )
                .await,
                Ok(Ok(_))
            )
        })
        .await;
    (
        if ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(HealthResponse {
            status: if ready { "ok" } else { "unavailable" }.to_string(),
        }),
    )
        .into_response()
}

/// Authenticated Prometheus exposition with no per-user or content labels.
pub async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if Sha256::digest(supplied.as_bytes())
        != Sha256::digest(state.config.metrics_bearer_token.as_bytes())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let budget_row = sqlx::query(
        r#"
        SELECT
            (SELECT count(*)::bigint FROM users WHERE deleted_at IS NULL) AS active_accounts,
            (SELECT COALESCE(sum(size_padded), 0)::bigint FROM space_blobs WHERE status = 'ready') AS stored_blob_bytes,
            (SELECT count(*)::bigint FROM space_blobs WHERE status = 'pending') AS pending_blobs,
            COALESCE((SELECT bytes_pending + bytes_delivered
             FROM blob_egress_usage_buckets
             WHERE scope_kind = 'global'
               AND scope_id = '00000000-0000-0000-0000-000000000000'
               AND window_kind = 'month'
               AND window_start = date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'), 0)::bigint
                AS monthly_blob_egress,
            (SELECT COALESCE(extract(epoch FROM last_succeeded_at), 0)::bigint
             FROM operator_job_heartbeats WHERE job_name = 'object_cleanup') AS cleanup_success_epoch,
            (SELECT COALESCE(extract(epoch FROM last_succeeded_at), 0)::bigint
             FROM operator_job_heartbeats WHERE job_name = 'postgres_backup') AS postgres_backup_success_epoch,
            (SELECT COALESCE(extract(epoch FROM last_succeeded_at), 0)::bigint
             FROM operator_job_heartbeats WHERE job_name = 'blob_replication') AS blob_replication_success_epoch
        "#,
    )
    .fetch_one(&state.pool)
    .await;
    let row = match budget_row {
        Ok(row) => row,
        Err(error) => {
            tracing::error!(%error, "operational metrics query failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let runtime_limits = match crate::features::admin::services::effective_u64_values(
        &state,
        &[
            ("beta_account_limit", state.config.beta_account_limit),
            (
                "global_nonessential_egress_stop_bytes",
                state.config.global_nonessential_egress_stop_bytes,
            ),
            (
                "global_emergency_egress_breaker_bytes",
                state.config.global_emergency_egress_breaker_bytes,
            ),
        ],
    )
    .await
    {
        Ok(value) => value,
        Err(error) => {
            tracing::error!(?error, "effective metrics limits query failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let (Some(&beta_account_limit), Some(&nonessential_stop), Some(&emergency_breaker)) = (
        runtime_limits.get("beta_account_limit"),
        runtime_limits.get("global_nonessential_egress_stop_bytes"),
        runtime_limits.get("global_emergency_egress_breaker_bytes"),
    ) else {
        tracing::error!("effective metrics limits are incomplete");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // `pg_current_wal_lsn()` fails on a standby, so it is only evaluated on a primary.
    let archiver_row = sqlx::query(
        r#"
        SELECT
            COALESCE(extract(epoch FROM last_archived_time), 0)::bigint AS last_success_epoch,
            COALESCE(extract(epoch FROM last_failed_time), 0)::bigint AS last_failure_epoch,
            last_archived_wal,
            CASE WHEN pg_is_in_recovery() THEN NULL
                 ELSE pg_walfile_name(pg_current_wal_lsn()) END AS current_wal
        FROM pg_stat_archiver
        "#,
    )
    .fetch_one(&state.pool)
    .await;
    let archiver_row = match archiver_row {
        Ok(row) => row,
        Err(error) => {
            tracing::error!(%error, "WAL archiver metrics query failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let wal_pending = match archiver_row.try_get::<Option<String>, _>("current_wal") {
        Ok(Some(current)) => pending_wal_segments(
            &current,
            archiver_row
                .try_get::<Option<String>, _>("last_archived_wal")
                .unwrap_or_default()
                .as_deref(),
        ),
        _ => 0,
    };
    let valkey_up = matches!(
        tokio::time::timeout(Duration::from_secs(1), state.state_store.ping()).await,
        Ok(Ok(()))
    );
    let mut output = state.http_metrics.render();
    output.push_str(&state.cleanup_metrics.render());
    output.push_str(&state.operator_sign_in_metrics.render());
    output.push_str(&format!(
        concat!(
            "# TYPE kamori_valkey_up gauge\n",
            "kamori_valkey_up {}\n",
            "# TYPE kamori_active_accounts gauge\n",
            "kamori_active_accounts {}\n",
            "# TYPE kamori_beta_account_limit gauge\n",
            "kamori_beta_account_limit {}\n",
            "# TYPE kamori_stored_blob_bytes gauge\n",
            "kamori_stored_blob_bytes {}\n",
            "# TYPE kamori_pending_blobs gauge\n",
            "kamori_pending_blobs {}\n",
            "# TYPE kamori_blob_egress_month_bytes gauge\n",
            "kamori_blob_egress_month_bytes {}\n",
            "# TYPE kamori_blob_egress_nonessential_stop_bytes gauge\n",
            "kamori_blob_egress_nonessential_stop_bytes {}\n",
            "# TYPE kamori_blob_egress_emergency_breaker_bytes gauge\n",
            "kamori_blob_egress_emergency_breaker_bytes {}\n",
            "# TYPE kamori_object_cleanup_last_success_timestamp_seconds gauge\n",
            "kamori_object_cleanup_last_success_timestamp_seconds {}\n",
            "# TYPE kamori_postgres_backup_last_success_timestamp_seconds gauge\n",
            "kamori_postgres_backup_last_success_timestamp_seconds {}\n",
            "# TYPE kamori_blob_replication_last_success_timestamp_seconds gauge\n",
            "kamori_blob_replication_last_success_timestamp_seconds {}\n",
            "# TYPE kamori_postgres_wal_archive_last_success_timestamp_seconds gauge\n",
            "kamori_postgres_wal_archive_last_success_timestamp_seconds {}\n",
            "# TYPE kamori_postgres_wal_archive_last_failure_timestamp_seconds gauge\n",
            "kamori_postgres_wal_archive_last_failure_timestamp_seconds {}\n",
            "# TYPE kamori_postgres_wal_archive_pending_segments gauge\n",
            "kamori_postgres_wal_archive_pending_segments {}\n",
        ),
        u8::from(valkey_up),
        row.try_get::<i64, _>("active_accounts").unwrap_or_default(),
        beta_account_limit,
        row.try_get::<i64, _>("stored_blob_bytes")
            .unwrap_or_default(),
        row.try_get::<i64, _>("pending_blobs").unwrap_or_default(),
        row.try_get::<i64, _>("monthly_blob_egress")
            .unwrap_or_default(),
        nonessential_stop,
        emergency_breaker,
        row.try_get::<i64, _>("cleanup_success_epoch")
            .unwrap_or_default(),
        row.try_get::<i64, _>("postgres_backup_success_epoch")
            .unwrap_or_default(),
        row.try_get::<i64, _>("blob_replication_success_epoch")
            .unwrap_or_default(),
        archiver_row
            .try_get::<i64, _>("last_success_epoch")
            .unwrap_or_default(),
        archiver_row
            .try_get::<i64, _>("last_failure_epoch")
            .unwrap_or_default(),
        wal_pending,
    ));
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        output,
    )
        .into_response()
}

/// Number of a WAL segment file name (`log * 256 + seg`); the timeline is ignored.
/// Anything that is not a 24-digit hexadecimal segment name, such as
/// `.history`, `.backup` and `.partial` files, has no number.
fn wal_segment_number(name: &str) -> Option<u64> {
    if name.len() != 24 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let log = u64::from_str_radix(&name[8..16], 16).ok()?;
    let segment = u64::from_str_radix(&name[16..24], 16).ok()?;
    log.checked_mul(256)?.checked_add(segment)
}

/// Segments between the last archived one and the current one, exclusive.
/// Zero without archiving or when the last archived file is not a segment.
fn pending_wal_segments(current: &str, last_archived: Option<&str>) -> u64 {
    let (Some(current), Some(last)) = (
        wal_segment_number(current),
        last_archived.and_then(wal_segment_number),
    ) else {
        return 0;
    };
    current.saturating_sub(last).saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_wal_segments_counts_across_a_log_boundary() {
        assert_eq!(
            pending_wal_segments("000000010000000100000002", Some("0000000100000000000000FF")),
            2
        );
        assert_eq!(
            pending_wal_segments("000000010000000000000005", Some("000000010000000000000004")),
            0
        );
        assert_eq!(
            pending_wal_segments("000000010000000000000005", Some("000000010000000000000009")),
            0
        );
    }

    #[test]
    fn pending_wal_segments_ignores_history_and_backup_names() {
        let current = "000000010000000000000010";
        assert_eq!(pending_wal_segments(current, None), 0);
        assert_eq!(pending_wal_segments(current, Some("00000002.history")), 0);
        assert_eq!(
            pending_wal_segments(current, Some("000000010000000000000008.00000028.backup")),
            0
        );
        assert_eq!(wal_segment_number("000000010000000000000008.partial"), None);
    }
}
