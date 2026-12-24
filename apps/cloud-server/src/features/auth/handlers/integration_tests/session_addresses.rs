//! The IP address and user agent of a session are kept only while the session
//! is live: renewal and every way to end a session erase them in the same
//! statement. Expiry is the cleanup's (`maintenance/cleanup_tests.rs`).

use super::*;
use crate::features::auth::{
    dto::ListSessionsResponse,
    repositories::{RefreshRotation, rotate_refresh_token},
    transport::hash_refresh_token,
};

const PASSWORD: &str = "P@ssword123!";
const OLD_ADDRESS: (&str, &str) = ("Kamori-Test/1.0", "203.0.113.7");
const NEW_ADDRESS: (&str, &str) = ("Kamori-Test/2.0", "198.51.100.9");

#[derive(Debug, sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    ended: bool,
    replaced_by_token_id: Option<Uuid>,
    user_agent: Option<String>,
    ip_address: Option<String>,
}

impl SessionRow {
    fn address(&self) -> (Option<&str>, Option<&str>) {
        (self.user_agent.as_deref(), self.ip_address.as_deref())
    }
}

fn present<'a>((user_agent, ip_address): (&'a str, &'a str)) -> (Option<&'a str>, Option<&'a str>) {
    (Some(user_agent), Some(ip_address))
}

async fn account(app: &TestApp, username: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(username)
        .fetch_one(&app.state.pool)
        .await
        .unwrap()
}

async fn rows(app: &TestApp, user: Uuid) -> Vec<SessionRow> {
    sqlx::query_as(
        "SELECT id, revoked_at IS NOT NULL AS ended, replaced_by_token_id, user_agent, ip_address FROM refresh_tokens WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(user)
    .fetch_all(&app.state.pool)
    .await
    .unwrap()
}

async fn row_of(app: &TestApp, refresh_token: &str) -> SessionRow {
    sqlx::query_as(
        "SELECT id, revoked_at IS NOT NULL AS ended, replaced_by_token_id, user_agent, ip_address FROM refresh_tokens WHERE token_hash = $1",
    )
    .bind(hash_refresh_token(refresh_token).unwrap())
    .fetch_one(&app.state.pool)
    .await
    .unwrap()
}

/// An account with `sessions` live sessions, each with [`OLD_ADDRESS`].
async fn signed_in(app: &TestApp, name: &str, sessions: usize) -> (Uuid, Vec<SigninArtifacts>) {
    let username = format!("it-address-{name}-{}", Uuid::new_v4());
    register_user(app, &username, PASSWORD).await;
    let mut signins = Vec::new();
    for _ in 0..sessions {
        signins.push(signin_user(app, &username, PASSWORD, SigninTransport::Body).await);
    }
    let user = account(app, &username).await;
    sqlx::query("UPDATE refresh_tokens SET user_agent = $2, ip_address = $3 WHERE user_id = $1")
        .bind(user)
        .bind(OLD_ADDRESS.0)
        .bind(OLD_ADDRESS.1)
        .execute(&app.state.pool)
        .await
        .unwrap();
    (user, signins)
}

fn refresh_token(signin: &SigninArtifacts) -> &str {
    signin.refresh_token.as_deref().expect("refresh token")
}

/// Renews a session from [`NEW_ADDRESS`]; the id and token of the new one, or
/// `None` when the server refused.
async fn renew(app: &TestApp, token: &str, rotation_request_id: Uuid) -> Option<(Uuid, String)> {
    rotate_refresh_token(
        &app.state.pool,
        RefreshRotation {
            current_token_hash: &hash_refresh_token(token).unwrap(),
            current_token: token,
            rotation_request_id,
            rotation_key: &[0x63; 32],
            user_agent: Some(NEW_ADDRESS.0),
            ip_address: Some(NEW_ADDRESS.1),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::days(30),
        },
    )
    .await
    .ok()
    .map(|renewed| (renewed.new_token_id, renewed.new_token))
}

async fn logout(app: &TestApp, token: &str) {
    let response = post_msgpack(
        &app.app,
        "/auth/logout",
        &LogoutRequest {
            refresh_token: Some(token.to_owned()),
        },
        &HeaderMap::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// Every session of the account has ended and none keeps an address.
async fn assert_all_ended_without_an_address(app: &TestApp, user: Uuid, expected: usize) {
    let rows = rows(app, user).await;
    assert_eq!(rows.len(), expected);
    for row in &rows {
        assert!(row.ended, "{row:?}");
        assert_eq!(row.address(), (None, None), "{row:?}");
    }
}

async fn listed(app: &TestApp, headers: &HeaderMap) -> ListSessionsResponse {
    let mut builder = Request::builder()
        .method("GET")
        .uri("/auth/sessions")
        .header(header::ACCEPT, MSGPACK_CONTENT_TYPE);
    for (name, value) in headers {
        builder = builder.header(name, value.clone());
    }
    let request = builder.body(Body::empty()).unwrap();
    let (status, _, body) = split_response(app.app.clone().oneshot(request).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    decode_msgpack(&body)
}

#[tokio::test]
async fn a_renewal_moves_the_address_to_the_new_session() {
    let app = setup_test_app().await;
    let (user, signins) = signed_in(&app, "renewal", 2).await;
    let token = refresh_token(&signins[0]);
    let rotation = Uuid::new_v4();

    let (new_id, new_token) = renew(&app, token, rotation).await.unwrap();

    let replaced = row_of(&app, token).await;
    assert!(replaced.ended);
    assert_eq!(replaced.replaced_by_token_id, Some(new_id));
    assert_eq!(replaced.address(), (None, None));
    let current = row_of(&app, &new_token).await;
    assert!(!current.ended);
    assert_eq!(current.address(), present(NEW_ADDRESS));
    let other = row_of(&app, refresh_token(&signins[1])).await;
    assert_eq!(other.address(), present(OLD_ADDRESS), "another session");

    // A lost answer is still repeated exactly, and changes nothing.
    let repeated = renew(&app, token, rotation).await;
    assert_eq!(repeated, Some((new_id, new_token)));
    assert_eq!(rows(&app, user).await.len(), 3);
    assert_eq!(row_of(&app, token).await.address(), (None, None));
    app.shutdown().await;
}

#[tokio::test]
async fn the_session_list_shows_the_address_of_the_last_renewal() {
    let app = setup_test_app().await;
    let (_, signins) = signed_in(&app, "list", 2).await;
    let headers = enroll_signin(&app, &signins[0]).await;
    let (renewed, _) = renew(&app, refresh_token(&signins[1]), Uuid::new_v4())
        .await
        .unwrap();

    let sessions = listed(&app, &headers).await.sessions;

    assert_eq!(sessions.len(), 2, "one line per live session");
    for (session, address) in [
        (
            row_of(&app, refresh_token(&signins[0])).await.id,
            OLD_ADDRESS,
        ),
        (renewed, NEW_ADDRESS),
    ] {
        let shown = sessions
            .iter()
            .find(|shown| shown.refresh_token_id == session)
            .expect("the live session is listed");
        assert_eq!(
            (shown.user_agent.as_deref(), shown.ip_address.as_deref()),
            present(address)
        );
    }
    app.shutdown().await;
}

#[tokio::test]
async fn a_reused_token_is_still_detected_and_no_address_is_left() {
    let app = setup_test_app().await;
    let (user, signins) = signed_in(&app, "reuse", 2).await;
    let token = refresh_token(&signins[0]);
    renew(&app, token, Uuid::new_v4()).await.unwrap();

    assert!(renew(&app, token, Uuid::new_v4()).await.is_none());

    assert_all_ended_without_an_address(&app, user, 3).await;
    // The security event names who presented the token, as before.
    let event: (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT details->>'user_agent', details->>'ip_address' FROM security_events WHERE user_id = $1 AND event_kind = 'refresh_token_reuse'",
    )
    .bind(user)
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert_eq!(
        (event.0.as_deref(), event.1.as_deref()),
        present(NEW_ADDRESS)
    );
    app.shutdown().await;
}

#[tokio::test]
async fn a_logout_erases_the_address_of_its_session_only() {
    let app = setup_test_app().await;
    let (_, signins) = signed_in(&app, "logout", 2).await;

    logout(&app, refresh_token(&signins[0])).await;

    let ended = row_of(&app, refresh_token(&signins[0])).await;
    assert!(ended.ended);
    assert_eq!(ended.address(), (None, None));
    let other = row_of(&app, refresh_token(&signins[1])).await;
    assert!(!other.ended);
    assert_eq!(other.address(), present(OLD_ADDRESS));
    app.shutdown().await;
}

#[tokio::test]
async fn a_logout_of_a_renewed_session_erases_the_address_of_its_successor() {
    let app = setup_test_app().await;
    let (user, signins) = signed_in(&app, "logout-renewed", 1).await;
    let token = refresh_token(&signins[0]);
    renew(&app, token, Uuid::new_v4()).await.unwrap();

    logout(&app, token).await;

    assert_all_ended_without_an_address(&app, user, 2).await;
    app.shutdown().await;
}

#[tokio::test]
async fn a_password_change_and_a_recovery_erase_the_addresses() {
    let app = setup_test_app().await;
    for recovery in [false, true] {
        let (user, _) = signed_in(&app, "reset", 2).await;
        let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
        reset_deferred_account(&app, &username, recovery).await;
        assert_all_ended_without_an_address(&app, user, 2).await;
    }
    app.shutdown().await;
}

#[tokio::test]
async fn revoking_a_device_erases_the_addresses_of_its_sessions_only() {
    let app = setup_test_app().await;
    let (user, signins) = signed_in(&app, "device", 2).await;
    enroll_signin(&app, &signins[0]).await;
    let device: Uuid = sqlx::query_scalar("SELECT id FROM devices WHERE user_id = $1")
        .bind(user)
        .fetch_one(&app.state.pool)
        .await
        .unwrap();

    let mut tx = app.state.pool.begin().await.unwrap();
    assert!(
        crate::features::devices::repositories::revoke_device(&mut tx, user, device)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();

    let ended = row_of(&app, refresh_token(&signins[0])).await;
    assert!(ended.ended);
    assert_eq!(ended.address(), (None, None));
    let other = row_of(&app, refresh_token(&signins[1])).await;
    assert!(!other.ended);
    assert_eq!(other.address(), present(OLD_ADDRESS));
    app.shutdown().await;
}

#[tokio::test]
async fn suspending_an_account_erases_its_addresses() {
    let app = setup_test_app().await;
    let (user, _) = signed_in(&app, "suspend", 2).await;
    let operator = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO admin_users (id, username, totp_secret_ciphertext) VALUES ($1, $2, $3)",
    )
    .bind(operator)
    .bind(format!("address-{operator}"))
    .bind(vec![1_u8; 42])
    .execute(&app.state.pool)
    .await
    .unwrap();

    assert!(
        crate::features::admin::repositories::suspend_account(
            &app.state.pool,
            operator,
            user,
            true,
            "test",
            None,
        )
        .await
        .unwrap()
    );

    assert_all_ended_without_an_address(&app, user, 2).await;
    app.shutdown().await;
}

/// Clients that renew one token at the same moment: whoever wins, only a live
/// session has an address.
#[tokio::test]
async fn simultaneous_renewals_leave_an_address_only_on_live_sessions() {
    let app = setup_test_app().await;
    for same_request in [true, false] {
        for round in 0..3 {
            let (user, signins) = signed_in(&app, "race", 2).await;
            let token = refresh_token(&signins[0]);
            let request = Uuid::new_v4();
            let attempts = (0..6).map(|index| {
                let id = if same_request || index == 0 {
                    request
                } else {
                    Uuid::new_v4()
                };
                renew(&app, token, id)
            });
            let (renewed, _, _) = tokio::join!(
                futures_util::future::join_all(attempts),
                async {
                    if round % 3 == 0 {
                        logout(&app, token).await
                    }
                },
                async {
                    if round % 3 == 1 {
                        logout(&app, refresh_token(&signins[1])).await
                    }
                },
            );
            let rows = rows(&app, user).await;
            for row in &rows {
                assert_eq!(
                    row.ended,
                    row.address() == (None, None),
                    "{same_request} {round} {row:?}"
                );
            }
            if same_request && round % 3 != 0 {
                let ids: std::collections::HashSet<_> = renewed.iter().flatten().collect();
                assert_eq!(ids.len(), 1, "one successor");
                assert_eq!(
                    rows.iter().filter(|row| !row.ended).count(),
                    if round % 3 == 1 { 1 } else { 2 }
                );
            }
            if !same_request {
                assert!(
                    rows.iter().all(|row| row.ended),
                    "a different request is a reuse"
                );
            }
        }
    }
    app.shutdown().await;
}
