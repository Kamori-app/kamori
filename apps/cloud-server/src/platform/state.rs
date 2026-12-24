//! Shared server state and Valkey-backed ephemeral stores.

use crate::platform::config::Config;
use crate::platform::inflight::PrincipalLedger;
use crate::platform::jwt::{JwtManager, TokenKind};
use crate::platform::metrics::{HttpMetrics, OperatorSignInMetrics};
use crate::platform::object_storage::build_object_store;
use crate::platform::security::opaque::OpaqueServer;
use crate::platform::security::passkey::PasskeyService;
use crate::platform::state_store::StateStore;
use anyhow::{Result, anyhow};
use object_store::ObjectStore;
use sqlx::PgPool;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use time::Duration;
use tokio::sync::Semaphore;
use uuid::Uuid;

const PROCESS_BLOB_DOWNLOAD_SAFETY_CAP: usize = 4096;

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    /// Postgres connection pool.
    pub pool: PgPool,
    /// Runtime configuration.
    pub config: Config,
    /// JWT manager for access and scoped proof tokens.
    pub jwt: JwtManager,
    /// Valkey-backed store for OPAQUE and passkey states.
    pub state_store: Arc<dyn StateStore>,
    /// Primary S3-compatible ciphertext store.
    pub object_store: Arc<dyn ObjectStore>,
    /// Low-cardinality process metrics with no user or content labels.
    pub http_metrics: Arc<HttpMetrics>,
    /// Skipped and stopped cleanup passes, without labels.
    pub cleanup_metrics: Arc<crate::platform::maintenance::CleanupMetrics>,
    /// Refused operator sign-ins by step.
    pub operator_sign_in_metrics: Arc<OperatorSignInMetrics>,
    /// Process-local memory/backpressure guard for streamed blob delivery.
    pub blob_download_semaphore: Arc<Semaphore>,
    /// Process-local concurrency cap for large authenticated request bodies.
    pub large_request_semaphore: Arc<Semaphore>,
    /// Aggregate request-body budget measured in 64 KiB permits.
    pub request_byte_semaphore: Arc<Semaphore>,
    /// Large requests and their declared bytes in flight per session and
    /// per account.
    pub large_request_shares: Arc<PrincipalLedger>,
    /// Aggregate budget of large-read responses measured in 64 KiB permits.
    pub response_byte_semaphore: Arc<Semaphore>,
    /// Large reads and their response bytes in flight per session and per
    /// account.
    pub read_shares: Arc<PrincipalLedger>,
    /// Process-local cap on key rotations being read or processed.
    pub rotation_semaphore: Arc<Semaphore>,
    /// Sessions with a key rotation in flight: one at a time per session.
    pub active_rotation_sessions: Arc<Mutex<HashSet<Uuid>>>,
    /// OPAQUE server instance.
    pub opaque: Arc<OpaqueServer>,
    /// Passkey service instance.
    pub passkeys: Arc<PasskeyService>,
    /// Security-key verifier bound to the exact operator-console origin.
    pub admin_passkeys: Arc<PasskeyService>,
    /// Whether every access token is checked against authoritative account state.
    pub account_state_checks_enabled: bool,
    /// Short-lived single-flight cache of the readiness probe.
    pub readiness: Arc<crate::platform::readiness::ReadinessCache>,
    /// Shutdown flag: readiness, maintenance and the HTTP server follow it.
    pub lifecycle: Arc<crate::platform::lifecycle::Lifecycle>,
}

/// Decoded and validated JWT claims used by feature-level auth helpers.
#[derive(Clone, Debug)]
pub struct ValidatedToken {
    /// Actor user id from `sub`.
    pub user_id: Uuid,
    /// Token kind discriminator.
    pub kind: TokenKind,
    /// Optional username snapshot from claims.
    pub username: Option<String>,
    /// Refresh-session id bound to a session access token.
    pub session_id: Option<Uuid>,
}

impl AppState {
    /// Builds a new AppState.
    pub fn new(pool: PgPool, config: Config, state_store: Arc<dyn StateStore>) -> Result<Self> {
        let jwt = JwtManager::new(&config)?;
        let opaque = Arc::new(OpaqueServer::load(
            state_store.clone(),
            config.opaque_server_setup_path.as_deref(),
            config.allow_ephemeral_opaque_setup,
        )?);
        let passkeys = Arc::new(PasskeyService::new(&config, state_store.clone())?);
        let admin_passkeys = Arc::new(PasskeyService::new_admin(&config, state_store.clone())?);
        let object_store = build_object_store(&config)?;
        let http_metrics = Arc::new(HttpMetrics::default());
        // PostgreSQL enforces the runtime-configurable cross-node limit. This
        // semaphore is a fixed process memory/backpressure ceiling so an
        // operator reduction takes effect without rebuilding application state.
        let blob_download_semaphore = Arc::new(Semaphore::new(PROCESS_BLOB_DOWNLOAD_SAFETY_CAP));
        let large_request_semaphore = Arc::new(Semaphore::new(usize::try_from(
            config.max_concurrent_large_requests,
        )?));
        let request_byte_semaphore = Arc::new(Semaphore::new(usize::try_from(
            config.max_inflight_request_bytes.div_ceil(64 * 1024),
        )?));
        let rotation_semaphore = Arc::new(Semaphore::new(usize::try_from(
            config.max_concurrent_rotations,
        )?));
        let shares = config.large_request_shares;
        let large_request_shares =
            PrincipalLedger::new(shares.per_session, shares.per_account, shares.account_bytes);
        let response_byte_semaphore = Arc::new(Semaphore::new(usize::try_from(
            config.max_inflight_response_bytes.div_ceil(64 * 1024),
        )?));
        let read_shares = PrincipalLedger::with_lone_bytes(
            config.read_shares.per_session,
            u32::MAX,
            config.read_shares.account_bytes,
            crate::platform::response_budget::lone_response_bytes(
                config.max_inflight_response_bytes,
                crate::features::operations::services::largest_page_estimate(
                    config.max_operation_page_bytes,
                ),
                config.read_shares.account_bytes,
            ),
        );

        Ok(Self {
            pool,
            config,
            jwt,
            state_store,
            object_store,
            http_metrics,
            cleanup_metrics: Arc::default(),
            operator_sign_in_metrics: Arc::default(),
            blob_download_semaphore,
            large_request_semaphore,
            request_byte_semaphore,
            large_request_shares,
            response_byte_semaphore,
            read_shares,
            rotation_semaphore,
            active_rotation_sessions: Arc::default(),
            opaque,
            passkeys,
            admin_passkeys,
            account_state_checks_enabled: true,
            readiness: Arc::default(),
            lifecycle: Arc::default(),
        })
    }

    /// Issues a short-lived account-recovery JWT.
    pub fn issue_account_recovery_token(&self, user_id: Uuid, username: &str) -> Result<String> {
        self.jwt.issue_token(
            TokenKind::AccountRecovery,
            user_id,
            Some(username),
            None,
            self.config.jwt_account_recovery_ttl_seconds,
        )
    }

    /// Issues an access JWT.
    pub fn issue_access_token(
        &self,
        user_id: Uuid,
        username: &str,
        session_id: Uuid,
    ) -> Result<String> {
        self.jwt.issue_token(
            TokenKind::Session,
            user_id,
            Some(username),
            Some(session_id),
            self.config.access_token_ttl_seconds,
        )
    }

    /// Issues a five-minute token proving a fresh OPAQUE reauthentication.
    pub fn issue_reauth_token(
        &self,
        user_id: Uuid,
        username: &str,
        session_id: Uuid,
    ) -> Result<String> {
        self.jwt.issue_token(
            TokenKind::Reauth,
            user_id,
            Some(username),
            Some(session_id),
            5 * 60,
        )
    }

    /// Returns refresh token TTL from config.
    pub fn refresh_token_ttl(&self) -> Duration {
        Duration::seconds(self.config.refresh_token_ttl_seconds)
    }

    /// Validates a JWT and returns the user id and token kind.
    pub fn validate_token(&self, token: &str) -> Result<ValidatedToken> {
        let claims = self.jwt.validate_token(token)?;
        let user_id = Uuid::parse_str(&claims.sub).map_err(|e| anyhow!("invalid sub: {e}"))?;
        Ok(ValidatedToken {
            user_id,
            kind: claims.kind,
            username: claims.username,
            session_id: claims.session_id,
        })
    }
}

/// Records the OPAQUE setup fingerprint on first start and refuses a different one later.
pub(crate) async fn verify_opaque_setup_fingerprint(
    pool: &PgPool,
    fingerprint: &[u8; 32],
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO server_security_config (singleton, opaque_setup_version, opaque_setup_fingerprint)
        VALUES (TRUE, 1, $1)
        ON CONFLICT (singleton) DO NOTHING
        "#,
    )
    .bind(fingerprint.as_slice())
    .execute(pool)
    .await?;

    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT opaque_setup_fingerprint FROM server_security_config WHERE singleton = TRUE",
    )
    .fetch_one(pool)
    .await?;
    if stored.as_slice() != fingerprint {
        anyhow::bail!(
            "OPAQUE server setup fingerprint does not match the setup registered by this deployment"
        );
    }
    Ok(())
}
