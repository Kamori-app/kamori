//! Authorization helpers shared by feature handlers and services.

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, request::Parts},
};
use uuid::Uuid;

use crate::{
    platform::jwt::TokenKind, platform::security::auth::bearer_from_headers,
    platform::state::AppState,
};

use super::{ApiError, internal_error, unauthenticated};

/// Authenticated principal extracted from access JWT.
#[derive(Clone, Debug)]
pub struct Principal {
    /// User id from `sub`.
    pub user_id: Uuid,
    /// Username claim.
    pub username: String,
    /// Refresh session to which the access token is cryptographically bound.
    pub session_id: Uuid,
    /// Device of that session (`refresh_tokens.device_id`); `None` when
    /// account checks are disabled or the session has no device yet.
    pub device_id: Option<Uuid>,
}

pub(crate) async fn authorize_principal_with_device_policy(
    state: &AppState,
    headers: &HeaderMap,
    require_bound_device: bool,
) -> Result<Principal, ApiError> {
    let token = bearer_from_headers(headers).ok_or_else(|| unauthenticated("missing token"))?;
    let claims = state
        .validate_token(&token)
        .map_err(|_| unauthenticated("invalid or expired token"))?;
    if claims.kind != TokenKind::Session {
        return Err(unauthenticated("invalid token"));
    }
    let username = claims
        .username
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| unauthenticated("invalid token"))?;
    let session_id = claims
        .session_id
        .filter(|value| !value.is_nil())
        .ok_or_else(|| unauthenticated("invalid session binding"))?;
    let mut device_id = None;
    if state.account_state_checks_enabled {
        let active: Option<Option<Uuid>> = sqlx::query_scalar(
            r#"
            SELECT rt.device_id
            FROM users u
            JOIN refresh_tokens rt
              ON rt.id = $3 AND rt.user_id = u.id
             AND rt.revoked_at IS NULL AND rt.expires_at > now()
            LEFT JOIN devices d
              ON d.id = rt.device_id AND d.user_id = u.id
            WHERE u.id = $1 AND u.username = $2
              AND u.deleted_at IS NULL AND u.suspended_at IS NULL
              AND (
                ($4 AND rt.device_id IS NOT NULL AND d.status = 'active')
                OR
                (NOT $4 AND (rt.device_id IS NULL OR d.status = 'active'))
              )
            "#,
        )
        .bind(claims.user_id)
        .bind(&username)
        .bind(session_id)
        .bind(require_bound_device)
        .fetch_optional(&state.pool)
        .await
        .map_err(internal_error)?;
        let Some(bound_device) = active else {
            return Err(unauthenticated("account is unavailable"));
        };
        device_id = bound_device;
    }
    Ok(Principal {
        user_id: claims.user_id,
        username,
        session_id,
        device_id,
    })
}

/// Validates a device-bound session token for normal authenticated endpoints.
pub async fn authorize_principal(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Principal, ApiError> {
    authorize_principal_with_device_policy(state, headers, true).await
}

/// Validates a live session during the one-time device enrollment transition.
pub async fn authorize_enrollment_principal(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Principal, ApiError> {
    authorize_principal_with_device_policy(state, headers, false).await
}

/// A session the request guard admitted on a large route before its body
/// was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedSession {
    /// User id of the access token.
    pub user_id: Uuid,
    /// Refresh session the access token is bound to.
    pub session_id: Uuid,
    /// Device of that session; `None` when account checks are disabled.
    pub device_id: Option<Uuid>,
}

impl From<&Principal> for AdmittedSession {
    fn from(principal: &Principal) -> Self {
        Self {
            user_id: principal.user_id,
            session_id: principal.session_id,
            device_id: principal.device_id,
        }
    }
}

/// The handlers of large routes take the admission from the request guard;
/// a request that did not pass it is refused before its body is read.
impl<S: Send + Sync> FromRequestParts<S> for AdmittedSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AdmittedSession>()
            .copied()
            .ok_or_else(|| unauthenticated("request was not admitted"))
    }
}

/// Re-checks an admitted session after its body was read. The admitted
/// session row, or, if it was rotated since, the tip of its
/// `replaced_by_token_id` chain (at most `SESSION_CHAIN_HOPS` links), must be
/// live: not revoked, not expired, of the same user and device. The device
/// must still be active, and the account neither deleted nor suspended. A
/// refresh during the upload therefore does not refuse it; reuse detection
/// and logout revoke the tip, so they do (S3-SEC-5). The access token is not
/// checked again, so a token that expires during a long upload does not
/// refuse it (C53).
pub async fn authorize_admitted(
    state: &AppState,
    admitted: &AdmittedSession,
) -> Result<Uuid, ApiError> {
    if !state.account_state_checks_enabled {
        return Ok(admitted.user_id);
    }
    let device_id = admitted
        .device_id
        .ok_or_else(|| unauthenticated("account is unavailable"))?;
    let active: bool = sqlx::query_scalar(
        r#"
        WITH RECURSIVE chain (id, hops) AS (
            SELECT id, 0 FROM refresh_tokens WHERE id = $2 AND user_id = $1
          UNION ALL
            SELECT rt.replaced_by_token_id, chain.hops + 1
            FROM chain
            JOIN refresh_tokens rt ON rt.id = chain.id
            WHERE rt.replaced_by_token_id IS NOT NULL AND chain.hops < $4
        )
        SELECT EXISTS(
            SELECT 1
            FROM chain
            JOIN refresh_tokens rt
              ON rt.id = chain.id AND rt.user_id = $1 AND rt.device_id = $3
             AND rt.replaced_by_token_id IS NULL
             AND rt.revoked_at IS NULL AND rt.expires_at > now()
            JOIN users u ON u.id = rt.user_id
            JOIN devices d
              ON d.id = rt.device_id AND d.user_id = u.id AND d.status = 'active'
            WHERE u.deleted_at IS NULL AND u.suspended_at IS NULL
        )
        "#,
    )
    .bind(admitted.user_id)
    .bind(admitted.session_id)
    .bind(device_id)
    .bind(crate::features::auth::repositories::SESSION_CHAIN_HOPS)
    .fetch_one(&state.pool)
    .await
    .map_err(internal_error)?;
    if !active {
        return Err(unauthenticated("account is unavailable"));
    }
    Ok(admitted.user_id)
}

/// Validates a session token from Authorization headers.
pub async fn authorize_session(state: &AppState, headers: &HeaderMap) -> Result<Uuid, ApiError> {
    Ok(authorize_principal(state, headers).await?.user_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{jwt::TokenKind, test_support::test_state};
    use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
    use jsonwebtoken::{EncodingKey, Header};
    use time::OffsetDateTime;

    fn auth_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let value = format!("Bearer {token}");
        headers.insert(AUTHORIZATION, value.parse().expect("authorization header"));
        headers
    }

    #[tokio::test]
    async fn principal_rejects_missing_token() {
        let state = test_state();
        let headers = HeaderMap::new();

        let err = authorize_principal(&state, &headers)
            .await
            .expect_err("must fail");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1.0.message, "missing token");
        state.pool.close().await;
    }

    #[tokio::test]
    async fn principal_rejects_expired_token_as_unauthorized() {
        let state = test_state();
        let user_id = Uuid::new_v4();
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = crate::platform::jwt::JwtClaims {
            sub: user_id.to_string(),
            kind: TokenKind::Session,
            iss: "kamori".to_string(),
            aud: "kamori-clients".to_string(),
            exp: usize::try_from(now - 120).expect("expired timestamp"),
            iat: usize::try_from(now - 240).expect("issued timestamp"),
            jti: Uuid::new_v4(),
            username: Some("alice".to_string()),
            session_id: Some(Uuid::new_v4()),
        };
        let token = jsonwebtoken::encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"test-secret").expect("test key"),
        )
        .expect("expired token");

        let err = authorize_principal(&state, &auth_headers(&token))
            .await
            .expect_err("must fail");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1.0.message, "invalid or expired token");
        state.pool.close().await;
    }

    #[tokio::test]
    async fn principal_rejects_non_session_kind() {
        let state = test_state();
        let user_id = Uuid::new_v4();
        let token = state
            .issue_account_recovery_token(user_id, "alice")
            .expect("account-recovery token");
        let headers = auth_headers(&token);

        let err = authorize_principal(&state, &headers)
            .await
            .expect_err("must fail");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1.0.message, "invalid token");
        state.pool.close().await;
    }

    #[tokio::test]
    async fn principal_rejects_missing_username_claim() {
        let state = test_state();
        let user_id = Uuid::new_v4();
        let token = state
            .jwt
            .issue_token(TokenKind::Session, user_id, None, Some(Uuid::new_v4()), 300)
            .expect("session token");
        let headers = auth_headers(&token);

        let err = authorize_principal(&state, &headers)
            .await
            .expect_err("must fail");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1.0.message, "invalid token");
        state.pool.close().await;
    }

    #[tokio::test]
    async fn principal_rejects_blank_username_claim() {
        let state = test_state();
        let user_id = Uuid::new_v4();
        let token = state
            .jwt
            .issue_token(
                TokenKind::Session,
                user_id,
                Some("   "),
                Some(Uuid::new_v4()),
                300,
            )
            .expect("session token");
        let headers = auth_headers(&token);

        let err = authorize_principal(&state, &headers)
            .await
            .expect_err("must fail");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1.0.message, "invalid token");
        state.pool.close().await;
    }

    #[tokio::test]
    async fn principal_accepts_valid_session_token() {
        let state = test_state();
        let user_id = Uuid::new_v4();
        let token = state
            .issue_access_token(user_id, "alice", Uuid::new_v4())
            .expect("access token");
        let headers = auth_headers(&token);

        let principal = authorize_principal(&state, &headers)
            .await
            .expect("principal");
        assert_eq!(principal.user_id, user_id);
        assert_eq!(principal.username, "alice");
        state.pool.close().await;
    }

    #[tokio::test]
    async fn authorize_session_returns_user_id() {
        let state = test_state();
        let user_id = Uuid::new_v4();
        let token = state
            .issue_access_token(user_id, "alice", Uuid::new_v4())
            .expect("access token");
        let headers = auth_headers(&token);

        let authorized_user_id = authorize_session(&state, &headers).await.expect("user id");
        assert_eq!(authorized_user_id, user_id);
        state.pool.close().await;
    }
}
