//! Repository functions for the `refresh_tokens` table and related session reset flows.
//!
//! The IP address and user agent of a row are shown in the session list, which
//! holds live sessions only. A statement that sets `revoked_at` therefore also
//! erases them, here and wherever else sessions are revoked; the cleanup
//! (`maintenance.rs`) erases them from expired sessions.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::features::auth::dto::SessionSummary;
use crate::features::common::{ApiError, internal_error, unauthenticated};

#[derive(Debug)]
pub(crate) struct IssuedRefreshToken {
    pub(crate) token_id: Uuid,
    pub(crate) token: String,
}

#[derive(Debug)]
pub(crate) struct RotatedRefreshToken {
    pub(crate) user_id: Uuid,
    pub(crate) username: String,
    pub(crate) new_token_id: Uuid,
    pub(crate) new_token: String,
}

pub(crate) struct RefreshRotation<'a> {
    pub(crate) current_token_hash: &'a [u8],
    pub(crate) current_token: &'a str,
    pub(crate) rotation_request_id: Uuid,
    pub(crate) rotation_key: &'a [u8; 32],
    pub(crate) user_agent: Option<&'a str>,
    pub(crate) ip_address: Option<&'a str>,
    pub(crate) expires_at: OffsetDateTime,
}

pub(crate) struct DeviceAuthorizationRefresh<'a> {
    pub(crate) user_id: Uuid,
    pub(crate) binding: super::AuthenticationBinding,
    pub(crate) device_secret: &'a str,
    pub(crate) flow_id: Uuid,
    pub(crate) rotation_key: &'a [u8; 32],
    pub(crate) user_agent: Option<&'a str>,
    pub(crate) ip_address: Option<&'a str>,
    pub(crate) expires_at: OffsetDateTime,
}

#[derive(Debug)]
struct StoredRefreshToken {
    id: Uuid,
    user_id: Uuid,
    expires_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
    replaced_by_token_id: Option<Uuid>,
    rotation_request_id: Option<Uuid>,
    device_id: Option<Uuid>,
}

fn generate_refresh_token_and_hash() -> (String, Vec<u8>) {
    let mut raw = [0u8; 32];
    let mut rng = rand::rng();
    rng.fill(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let token_hash = Sha256::digest(raw).to_vec();
    (token, token_hash)
}

fn derive_refresh_token(
    current_token: &str,
    rotation_request_id: Uuid,
    rotation_key: &[u8; 32],
) -> (String, Vec<u8>) {
    let mut mac = Hmac::<Sha256>::new_from_slice(rotation_key).expect("valid HMAC key");
    mac.update(b"kamori.refresh-rotation.v1\0");
    mac.update(current_token.as_bytes());
    mac.update(rotation_request_id.as_bytes());
    let raw = mac.finalize().into_bytes();
    let token = URL_SAFE_NO_PAD.encode(raw);
    let token_hash = Sha256::digest(raw).to_vec();
    (token, token_hash)
}

fn derive_device_authorization_refresh_token(
    device_secret: &str,
    flow_id: Uuid,
    rotation_key: &[u8; 32],
) -> (String, Vec<u8>) {
    let mut mac = Hmac::<Sha256>::new_from_slice(rotation_key).expect("valid HMAC key");
    mac.update(b"kamori.device-authorization-refresh.v1\0");
    mac.update(flow_id.as_bytes());
    mac.update(device_secret.as_bytes());
    let raw = mac.finalize().into_bytes();
    let token = URL_SAFE_NO_PAD.encode(raw);
    let token_hash = Sha256::digest(raw).to_vec();
    (token, token_hash)
}

pub(crate) async fn create_refresh_token(
    pool: &PgPool,
    binding: super::AuthenticationBinding,
    credential_id: Option<&[u8]>,
    user_agent: Option<&str>,
    ip_address: Option<&str>,
    expires_at: OffsetDateTime,
) -> Result<IssuedRefreshToken, ApiError> {
    let mut tx = pool.begin().await.map_err(internal_error)?;
    binding.lock(&mut tx).await?;
    let user_id = binding.user_id;
    if let Some(credential_id) = credential_id {
        let present: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM user_passkeys WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
        )
        .bind(user_id)
        .bind(credential_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal_error)?;
        if present.is_none() {
            return Err(unauthenticated("passkey was revoked"));
        }
    }
    let (token, token_hash) = generate_refresh_token_and_hash();
    let token_id = Uuid::new_v4();

    sqlx::query(
        r#"
        INSERT INTO refresh_tokens (
            id, user_id, token_hash, expires_at, user_agent, ip_address
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(token_id)
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .bind(user_agent)
    .bind(ip_address)
    .execute(&mut *tx)
    .await
    .map_err(internal_error)?;
    tx.commit().await.map_err(internal_error)?;

    Ok(IssuedRefreshToken { token_id, token })
}

/// Creates one stable refresh session for a device-authorization flow.
/// Retries after a lost HTTP response resolve the existing active row instead
/// of allocating orphaned sessions or storing plaintext tokens in Valkey.
pub(crate) async fn create_device_authorization_refresh_token(
    pool: &PgPool,
    request: DeviceAuthorizationRefresh<'_>,
) -> Result<IssuedRefreshToken, ApiError> {
    let DeviceAuthorizationRefresh {
        user_id,
        binding,
        device_secret,
        flow_id,
        rotation_key,
        user_agent,
        ip_address,
        expires_at,
    } = request;
    let (token, token_hash) =
        derive_device_authorization_refresh_token(device_secret, flow_id, rotation_key);
    let mut tx = pool.begin().await.map_err(internal_error)?;
    // The account lock serializes first exchange and exact retries with reset.
    // An existing active session is authoritative for retries; only a first
    // issuance must still match the approving credential generation.
    let active: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL AND suspended_at IS NULL FOR NO KEY UPDATE")
        .bind(user_id).fetch_optional(&mut *tx).await.map_err(internal_error)?;
    if active.is_none() {
        return Err(unauthenticated("account is unavailable"));
    }
    let existing = sqlx::query("SELECT id, revoked_at IS NULL AND expires_at > now() AS active FROM refresh_tokens WHERE token_hash = $1 AND user_id = $2 FOR UPDATE")
        .bind(&token_hash).bind(user_id).fetch_optional(&mut *tx).await.map_err(internal_error)?;
    let token_id = if let Some(row) = existing {
        if !row.try_get::<bool, _>("active").map_err(internal_error)? {
            return Err(unauthenticated("device authorization was already consumed"));
        }
        row.try_get("id").map_err(internal_error)?
    } else {
        // An already created active replacement is retryable even when the
        // browser session later rotates. Only first issuance needs approval.
        binding.lock(&mut tx).await?;
        let token_id = Uuid::new_v4();
        sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, user_agent, ip_address) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(token_id).bind(user_id).bind(&token_hash).bind(expires_at).bind(user_agent).bind(ip_address)
            .execute(&mut *tx).await.map_err(internal_error)?;
        token_id
    };
    tx.commit().await.map_err(internal_error)?;
    Ok(IssuedRefreshToken { token_id, token })
}

async fn find_refresh_token_for_update(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    token_hash: &[u8],
) -> Result<Option<StoredRefreshToken>, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT id, user_id, expires_at, revoked_at, replaced_by_token_id,
               rotation_request_id, device_id
        FROM refresh_tokens
        WHERE token_hash = $1
        FOR UPDATE
        "#,
    )
    .bind(token_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal_error)?;

    let Some(row) = row else {
        return Ok(None);
    };

    Ok(Some(StoredRefreshToken {
        id: row.try_get("id").map_err(internal_error)?,
        user_id: row.try_get("user_id").map_err(internal_error)?,
        expires_at: row.try_get("expires_at").map_err(internal_error)?,
        revoked_at: row.try_get("revoked_at").map_err(internal_error)?,
        replaced_by_token_id: row
            .try_get("replaced_by_token_id")
            .map_err(internal_error)?,
        rotation_request_id: row.try_get("rotation_request_id").map_err(internal_error)?,
        device_id: row.try_get("device_id").map_err(internal_error)?,
    }))
}

pub(crate) async fn rotate_refresh_token(
    pool: &PgPool,
    request: RefreshRotation<'_>,
) -> Result<RotatedRefreshToken, ApiError> {
    let RefreshRotation {
        current_token_hash,
        current_token,
        rotation_request_id,
        rotation_key,
        user_agent,
        ip_address,
        expires_at,
    } = request;
    let now = OffsetDateTime::now_utc();
    let mut tx = pool.begin().await.map_err(internal_error)?;

    // Account first, then session: reset and every refresh insertion use the
    // same order, so a concurrent rotation cannot escape account-wide revocation.
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM refresh_tokens WHERE token_hash = $1")
            .bind(current_token_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| unauthenticated("invalid refresh token"))?;
    let active: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL AND suspended_at IS NULL FOR NO KEY UPDATE")
        .bind(user_id).fetch_optional(&mut *tx).await.map_err(internal_error)?;
    if active.is_none() {
        return Err(unauthenticated("invalid refresh token"));
    }

    let current = find_refresh_token_for_update(&mut tx, current_token_hash)
        .await?
        .ok_or_else(|| unauthenticated("invalid refresh token"))?;

    if current.revoked_at.is_some() {
        if current.rotation_request_id == Some(rotation_request_id)
            && let Some(replacement_id) = current.replaced_by_token_id
        {
            let username = sqlx::query_scalar::<_, String>(
                r#"
                SELECT u.username
                FROM refresh_tokens rt
                JOIN users u ON u.id = rt.user_id
                WHERE rt.id = $1
                  AND rt.revoked_at IS NULL
                  AND rt.expires_at > $2
                  AND u.deleted_at IS NULL
                  AND u.suspended_at IS NULL
                "#,
            )
            .bind(replacement_id)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal_error)?;
            if let Some(username) = username {
                let (new_token, _) =
                    derive_refresh_token(current_token, rotation_request_id, rotation_key);
                tx.commit().await.map_err(internal_error)?;
                return Ok(RotatedRefreshToken {
                    user_id: current.user_id,
                    username,
                    new_token_id: replacement_id,
                    new_token,
                });
            }
        }
        if current.replaced_by_token_id.is_some() {
            let client = LogoutClient {
                user_agent,
                ip_address,
            };
            // A reused token presented again finds nothing left to revoke and
            // writes no second event, so repeating it cannot grow the table
            // (S3-SEC-7).
            if !revoke_account_sessions(&mut tx, current.user_id, current.id, now, client).await? {
                return Err(unauthenticated("invalid refresh token"));
            }
            tx.commit().await.map_err(internal_error)?;
        }
        return Err(unauthenticated("invalid refresh token"));
    }
    if current.expires_at <= now {
        return Err(unauthenticated("invalid refresh token"));
    }

    let active_username: Option<String> = sqlx::query_scalar(
        "SELECT username FROM users WHERE id = $1 AND deleted_at IS NULL AND suspended_at IS NULL",
    )
    .bind(current.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal_error)?;
    let username = active_username.ok_or_else(|| unauthenticated("invalid refresh token"))?;

    let (new_token, new_hash) =
        derive_refresh_token(current_token, rotation_request_id, rotation_key);
    let new_token_id = Uuid::new_v4();

    sqlx::query(
        r#"
        INSERT INTO refresh_tokens (
            id, user_id, token_hash, expires_at, user_agent, ip_address, device_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(new_token_id)
    .bind(current.user_id)
    .bind(new_hash)
    .bind(expires_at)
    .bind(user_agent)
    .bind(ip_address)
    .bind(current.device_id)
    .execute(&mut *tx)
    .await
    .map_err(internal_error)?;

    sqlx::query(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = $2,
            replaced_by_token_id = $3,
            last_used_at = $2,
            rotation_request_id = $4,
            rotated_at = $2,
            user_agent = NULL,
            ip_address = NULL
        WHERE id = $1
        "#,
    )
    .bind(current.id)
    .bind(now)
    .bind(new_token_id)
    .bind(rotation_request_id)
    .execute(&mut *tx)
    .await
    .map_err(internal_error)?;

    tx.commit().await.map_err(internal_error)?;

    Ok(RotatedRefreshToken {
        user_id: current.user_id,
        username,
        new_token_id,
        new_token,
    })
}

/// How many `replaced_by_token_id` links a logout or an admission follows
/// from the session it names.
pub(crate) const SESSION_CHAIN_HOPS: i32 = 16;

/// The session a logout names: by its refresh token, or by the session an
/// access token is bound to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LogoutTarget<'a> {
    RefreshToken(&'a [u8]),
    Session { user_id: Uuid, session_id: Uuid },
}

/// Who asked for a logout, for its security event.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LogoutClient<'a> {
    pub(crate) user_agent: Option<&'a str>,
    pub(crate) ip_address: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogoutResult {
    /// No such session.
    Unknown,
    /// The session was live and is now revoked.
    Revoked,
    /// The session was revoked without a replacement: it was logged out
    /// before. Nothing changes.
    AlreadyLoggedOut,
    /// The session had been rotated: whoever holds its replacement is not the
    /// one logging out, so the replacement and its own replacements are
    /// revoked (S3-SEC-3); past the walk's bound, every session of the
    /// account is.
    RotationChainRevoked,
    /// The session is live and the caller asked not to revoke a live one.
    Live,
}

impl LogoutResult {
    /// What `revoked` answers: the session is known and is now revoked.
    pub(crate) fn revoked(self) -> bool {
        matches!(
            self,
            Self::Revoked | Self::AlreadyLoggedOut | Self::RotationChainRevoked
        )
    }
}

/// Revokes every live session of the account and, if that revoked any,
/// writes one `refresh_token_reuse` event naming `refresh_token_id`. Returns
/// whether anything was revoked. Used on reuse detection and when a logout's
/// walk of a rotated chain does not reach its end.
async fn revoke_account_sessions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    refresh_token_id: Uuid,
    now: OffsetDateTime,
    client: LogoutClient<'_>,
) -> Result<bool, ApiError> {
    let revoked = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $2, user_agent = NULL, ip_address = NULL WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(internal_error)?;
    if revoked.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        r#"
        INSERT INTO security_events (id, user_id, event_kind, details)
        VALUES ($1, $2, 'refresh_token_reuse', jsonb_build_object(
            'refresh_token_id', $3::text,
            'user_agent', $4::text,
            'ip_address', $5::text
        ))
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(refresh_token_id)
    .bind(client.user_agent)
    .bind(client.ip_address)
    .execute(&mut **tx)
    .await
    .map_err(internal_error)?;
    tracing::warn!(%user_id, %refresh_token_id, "refresh token reuse detected; all sessions revoked");
    Ok(true)
}

/// Logs out one session. A live session is revoked when `revoke_live`; a
/// session that was rotated has its descendants revoked instead, up to
/// [`SESSION_CHAIN_HOPS`] links, and a `refresh_logout_after_rotation` event
/// is written when that revoked anything. The account's other sessions keep
/// working. A chain that goes on past those links fails closed: every
/// session of the account is revoked, as on reuse detection. A repeated
/// logout changes nothing more.
pub(crate) async fn logout_refresh_session(
    pool: &PgPool,
    target: LogoutTarget<'_>,
    revoke_live: bool,
    client: LogoutClient<'_>,
) -> Result<LogoutResult, ApiError> {
    let mut tx = pool.begin().await.map_err(internal_error)?;
    let named: Option<(Uuid, Uuid)> = match target {
        LogoutTarget::RefreshToken(token_hash) => {
            sqlx::query_as("SELECT id, user_id FROM refresh_tokens WHERE token_hash = $1")
                .bind(token_hash)
                .fetch_optional(&mut *tx)
                .await
        }
        LogoutTarget::Session {
            user_id,
            session_id,
        } => {
            sqlx::query_as("SELECT id, user_id FROM refresh_tokens WHERE id = $1 AND user_id = $2")
                .bind(session_id)
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
        }
    }
    .map_err(internal_error)?;
    let Some((session_id, user_id)) = named else {
        return Ok(LogoutResult::Unknown);
    };
    // Account first, then session, as rotation and reset take them: while
    // the account is held no rotation can add a successor the walk misses,
    // and a rotation in progress is seen once it commits.
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(internal_error)?;
    let result = end_session(&mut tx, user_id, session_id, revoke_live, client).await?;
    tx.commit().await.map_err(internal_error)?;
    Ok(result)
}

/// Ends one session in a transaction that holds its account row.
async fn end_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    session_id: Uuid,
    revoke_live: bool,
    client: LogoutClient<'_>,
) -> Result<LogoutResult, ApiError> {
    let now = OffsetDateTime::now_utc();
    if revoke_live {
        let revoked = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $3, user_agent = NULL, ip_address = NULL WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(internal_error)?;
        if revoked.rows_affected() > 0 {
            return Ok(LogoutResult::Revoked);
        }
    }
    // Not revoked here: unknown, live (and not to be revoked), logged out
    // before, or rotated, which includes a rotation that won the race.
    let row: Option<(Option<OffsetDateTime>, Option<Uuid>)> = sqlx::query_as(
        "SELECT revoked_at, replaced_by_token_id FROM refresh_tokens WHERE id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal_error)?;
    let (revoked_at, replaced_by) = match row {
        None => return Ok(LogoutResult::Unknown),
        Some((None, _)) => return Ok(LogoutResult::Live),
        Some((Some(_), None)) => return Ok(LogoutResult::AlreadyLoggedOut),
        Some(row) => row,
    };
    debug_assert!(revoked_at.is_some() && replaced_by.is_some());
    // The walk is bounded so a cycle cannot loop it. A chain longer than the
    // bound is not followed further: its last link reached still has a
    // replacement, and the whole account is signed out instead, so a thief
    // who keeps rotating cannot outrun the owner's logout.
    let past_the_bound: bool = sqlx::query_scalar(
        r#"
        WITH RECURSIVE chain (id, hops) AS (
            SELECT replaced_by_token_id, 1
            FROM refresh_tokens
            WHERE id = $1 AND user_id = $2 AND replaced_by_token_id IS NOT NULL
          UNION ALL
            SELECT rt.replaced_by_token_id, chain.hops + 1
            FROM chain
            JOIN refresh_tokens rt ON rt.id = chain.id
            WHERE rt.replaced_by_token_id IS NOT NULL AND chain.hops < $3
        )
        SELECT EXISTS (
            SELECT 1
            FROM chain
            JOIN refresh_tokens rt ON rt.id = chain.id
            WHERE chain.hops = $3 AND rt.replaced_by_token_id IS NOT NULL
        )
        "#,
    )
    .bind(session_id)
    .bind(user_id)
    .bind(SESSION_CHAIN_HOPS)
    .fetch_one(&mut **tx)
    .await
    .map_err(internal_error)?;
    if past_the_bound {
        revoke_account_sessions(tx, user_id, session_id, now, client).await?;
        return Ok(LogoutResult::RotationChainRevoked);
    }
    let descendants = sqlx::query(
        r#"
        WITH RECURSIVE chain (id, hops) AS (
            SELECT replaced_by_token_id, 1
            FROM refresh_tokens
            WHERE id = $1 AND user_id = $2 AND replaced_by_token_id IS NOT NULL
          UNION ALL
            SELECT rt.replaced_by_token_id, chain.hops + 1
            FROM chain
            JOIN refresh_tokens rt ON rt.id = chain.id
            WHERE rt.replaced_by_token_id IS NOT NULL AND chain.hops < $4
        )
        UPDATE refresh_tokens
        SET revoked_at = $3, user_agent = NULL, ip_address = NULL
        WHERE id IN (SELECT id FROM chain) AND user_id = $2 AND revoked_at IS NULL
        "#,
    )
    .bind(session_id)
    .bind(user_id)
    .bind(now)
    .bind(SESSION_CHAIN_HOPS)
    .execute(&mut **tx)
    .await
    .map_err(internal_error)?
    .rows_affected();
    if descendants > 0 {
        sqlx::query(
            r#"
            INSERT INTO security_events (id, user_id, event_kind, details)
            VALUES ($1, $2, 'refresh_logout_after_rotation', jsonb_build_object(
                'refresh_token_id', $3::text,
                'revoked_sessions', $4::bigint,
                'user_agent', $5::text,
                'ip_address', $6::text
            ))
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(session_id)
        .bind(i64::try_from(descendants).unwrap_or(i64::MAX))
        .bind(client.user_agent)
        .bind(client.ip_address)
        .execute(&mut **tx)
        .await
        .map_err(internal_error)?;
        tracing::warn!(%user_id, refresh_token_id = %session_id, descendants, "logout of a rotated session; its descendants revoked");
    }
    Ok(LogoutResult::RotationChainRevoked)
}

/// Revokes one session of the account from the session list, by the same
/// rule as a logout. The caller holds the account row.
pub(crate) async fn revoke_refresh_token_by_id_for_user(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    refresh_token_id: Uuid,
    client: LogoutClient<'_>,
) -> Result<bool, ApiError> {
    Ok(end_session(tx, user_id, refresh_token_id, true, client)
        .await?
        .revoked())
}

pub(crate) async fn list_refresh_sessions(
    pool: &PgPool,
    user_id: Uuid,
    current_session_id: Uuid,
) -> Result<Vec<SessionSummary>, ApiError> {
    let rows = sqlx::query(
        r#"
        SELECT id, device_id, id = $2 AS is_current, user_agent, ip_address,
               (extract(epoch FROM created_at) * 1000)::bigint AS created_at_ms,
               (extract(epoch FROM last_used_at) * 1000)::bigint AS last_used_at_ms,
               (extract(epoch FROM expires_at) * 1000)::bigint AS expires_at_ms
        FROM refresh_tokens
        WHERE user_id = $1
          AND revoked_at IS NULL
          AND expires_at > now()
        ORDER BY created_at DESC
        LIMIT 100
        "#,
    )
    .bind(user_id)
    .bind(current_session_id)
    .fetch_all(pool)
    .await
    .map_err(internal_error)?;
    rows.iter()
        .map(|row| {
            Ok(SessionSummary {
                refresh_token_id: row.try_get("id").map_err(internal_error)?,
                device_id: row.try_get("device_id").map_err(internal_error)?,
                is_current: row.try_get("is_current").map_err(internal_error)?,
                user_agent: row.try_get("user_agent").map_err(internal_error)?,
                ip_address: row.try_get("ip_address").map_err(internal_error)?,
                created_at_unix_ms: row.try_get("created_at_ms").map_err(internal_error)?,
                last_used_at_unix_ms: row.try_get("last_used_at_ms").map_err(internal_error)?,
                expires_at_unix_ms: row.try_get("expires_at_ms").map_err(internal_error)?,
            })
        })
        .collect()
}

pub(crate) async fn update_user_password_file_and_revoke_refresh_sessions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    opaque_record: &[u8],
    encrypted_master_key: &[u8],
) -> Result<(), ApiError> {
    let now = OffsetDateTime::now_utc();

    let updated =
        sqlx::query("UPDATE users SET auth_generation = auth_generation + 1, opaque_record = $2, encrypted_master_key = $3 WHERE id = $1 AND deleted_at IS NULL AND suspended_at IS NULL")
            .bind(user_id)
            .bind(opaque_record)
            .bind(encrypted_master_key)
            .execute(&mut **tx)
            .await
            .map_err(internal_error)?;
    if updated.rows_affected() == 0 {
        return Err(unauthenticated("user not found"));
    }

    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $2), user_agent = NULL, ip_address = NULL WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(internal_error)?;

    Ok(())
}
