//! Logout of a rotated session (S3-SEC-3), the reuse event (S3-SEC-7) and the
//! cookie logout's error handling (S3-SEC-8).

use super::*;

async fn refreshed(app: &TestApp, refresh_token: &str) -> RefreshResponse {
    let response = post_msgpack(
        &app.app,
        "/auth/refresh",
        &RefreshRequest {
            refresh_token: Some(refresh_token.to_owned()),
            rotation_request_id: Uuid::new_v4(),
        },
        &HeaderMap::new(),
    )
    .await;
    let (status, _, body) = split_response(response).await;
    assert_eq!(status, StatusCode::OK, "the refresh must pass");
    decode_msgpack(&body)
}

async fn logout(
    app: &TestApp,
    refresh_token: Option<&str>,
    headers: &HeaderMap,
) -> (StatusCode, Vec<u8>) {
    let response = post_msgpack(
        &app.app,
        "/auth/logout",
        &LogoutRequest {
            refresh_token: refresh_token.map(ToOwned::to_owned),
        },
        headers,
    )
    .await;
    let (status, _, body) = split_response(response).await;
    (status, body)
}

async fn logged_out(app: &TestApp, refresh_token: Option<&str>, headers: &HeaderMap) -> bool {
    let (status, body) = logout(app, refresh_token, headers).await;
    assert_eq!(status, StatusCode::OK, "the logout must pass");
    decode_msgpack::<LogoutResponse>(&body).revoked
}

async fn events(app: &TestApp, username: &str, kind: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM security_events e JOIN users u ON u.id = e.user_id WHERE u.username = $1 AND e.event_kind = $2",
    )
    .bind(username)
    .bind(kind)
    .fetch_one(&app.state.pool)
    .await
    .unwrap()
}

/// Every session row of the account with its revocation time, oldest first.
async fn session_rows(app: &TestApp, username: &str) -> Vec<(Uuid, Option<time::OffsetDateTime>)> {
    sqlx::query_as(
        "SELECT rt.id, rt.revoked_at FROM refresh_tokens rt JOIN users u ON u.id = rt.user_id WHERE u.username = $1 ORDER BY rt.created_at, rt.id",
    )
    .bind(username)
    .fetch_all(&app.state.pool)
    .await
    .unwrap()
}

/// A victim with two sessions; a thief has rotated the first one. Returns the
/// victim's first sign-in, the thief's refresh token and the second session's
/// refresh token.
async fn stolen_and_rotated(app: &TestApp, username: &str) -> (SigninArtifacts, String, String) {
    register_user(app, username, "P@ssword123!").await;
    let victim = signin_user(app, username, "P@ssword123!", SigninTransport::Body).await;
    let other = signin_user(app, username, "P@ssword123!", SigninTransport::Body).await;
    let stolen = victim.refresh_token.clone().expect("refresh token");
    let thief = refreshed(app, &stolen)
        .await
        .refresh_token
        .expect("the thief's refresh token");
    (victim, thief, other.refresh_token.expect("refresh token"))
}

async fn assert_only_the_thief_is_signed_out(
    app: &TestApp,
    username: &str,
    thief: &str,
    other: &str,
) {
    assert_eq!(
        refresh_status(app, thief).await,
        StatusCode::UNAUTHORIZED,
        "the thief's successor must be revoked"
    );
    assert_eq!(
        events(app, username, "refresh_logout_after_rotation").await,
        1
    );
    assert_eq!(events(app, username, "refresh_token_reuse").await, 0);
    assert_eq!(
        refresh_status(app, other).await,
        StatusCode::OK,
        "the account is not signed out everywhere"
    );
}

#[tokio::test]
async fn a_logout_with_a_rotated_refresh_token_revokes_the_thiefs_successor() {
    let app = setup_test_app().await;
    let username = format!("it-logout-rotated-{}", Uuid::new_v4());
    let (victim, thief, other) = stolen_and_rotated(&app, &username).await;

    let stolen = victim.refresh_token.as_deref();
    assert!(logged_out(&app, stolen, &HeaderMap::new()).await);

    assert_only_the_thief_is_signed_out(&app, &username, &thief, &other).await;
    app.shutdown().await;
}

#[tokio::test]
async fn a_logout_with_the_access_token_of_a_rotated_session_revokes_the_thiefs_successor() {
    let app = setup_test_app().await;
    let username = format!("it-logout-rotated-access-{}", Uuid::new_v4());
    let (victim, thief, other) = stolen_and_rotated(&app, &username).await;

    assert!(logged_out(&app, None, &bearer(&victim.access_token)).await);

    assert_only_the_thief_is_signed_out(&app, &username, &thief, &other).await;
    app.shutdown().await;
}

#[tokio::test]
async fn a_retried_logout_after_rotation_is_idempotent() {
    let app = setup_test_app().await;
    let username = format!("it-logout-rotated-retry-{}", Uuid::new_v4());
    let (victim, thief, other) = stolen_and_rotated(&app, &username).await;
    let stolen = victim.refresh_token.as_deref();

    assert!(logged_out(&app, stolen, &HeaderMap::new()).await);
    let after_first = session_rows(&app, &username).await;
    assert!(logged_out(&app, stolen, &HeaderMap::new()).await);
    assert!(logged_out(&app, None, &bearer(&victim.access_token)).await);

    assert_eq!(session_rows(&app, &username).await, after_first);
    assert_only_the_thief_is_signed_out(&app, &username, &thief, &other).await;
    app.shutdown().await;
}

/// Revoking a listed session whose holder rotated it since the list was read
/// follows the same rule.
#[tokio::test]
async fn revoking_a_rotated_session_by_id_revokes_its_successor() {
    let app = setup_test_app().await;
    let username = format!("it-revoke-rotated-{}", Uuid::new_v4());
    let (victim, thief, other) = stolen_and_rotated(&app, &username).await;
    let token_hash = crate::features::auth::transport::hash_refresh_token(
        victim.refresh_token.as_deref().expect("refresh token"),
    )
    .unwrap();
    let (user, named): (Uuid, Uuid) =
        sqlx::query_as("SELECT user_id, id FROM refresh_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();

    let mut tx = app.state.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    let revoked = crate::features::auth::repositories::revoke_refresh_token_by_id_for_user(
        &mut tx,
        user,
        named,
        crate::features::auth::repositories::LogoutClient::default(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert!(revoked);
    assert_only_the_thief_is_signed_out(&app, &username, &thief, &other).await;
    app.shutdown().await;
}

/// Protective: this was already the behaviour before the descendant rule.
#[tokio::test]
async fn a_logout_of_a_session_revoked_without_replacement_changes_nothing() {
    let app = setup_test_app().await;
    let username = format!("it-logout-twice-{}", Uuid::new_v4());
    register_user(&app, &username, "P@ssword123!").await;
    let first = signin_user(&app, &username, "P@ssword123!", SigninTransport::Body).await;
    let second = signin_user(&app, &username, "P@ssword123!", SigninTransport::Body).await;
    let token = first.refresh_token.as_deref();
    assert!(logged_out(&app, token, &HeaderMap::new()).await);
    let before = session_rows(&app, &username).await;

    // Already logged out: the token is known, nothing more is revoked.
    assert!(logged_out(&app, token, &HeaderMap::new()).await);
    let (status, _) = logout(&app, None, &bearer(&first.access_token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    assert_eq!(session_rows(&app, &username).await, before);
    assert_eq!(
        events(&app, &username, "refresh_logout_after_rotation").await,
        0
    );
    assert_eq!(events(&app, &username, "refresh_token_reuse").await, 0);
    assert_eq!(
        refresh_status(&app, &second.refresh_token.expect("refresh token")).await,
        StatusCode::OK
    );
    app.shutdown().await;
}

/// A logout that waits behind a rotation of its own token sees the rotation
/// once it commits, and revokes the new successor.
#[tokio::test]
async fn a_logout_that_loses_the_race_to_a_rotation_revokes_the_new_successor() {
    let label = format!("logout-race-{}", Uuid::new_v4().simple());
    let options: sqlx::postgres::PgConnectOptions = required_test_database_url()
        .parse::<sqlx::postgres::PgConnectOptions>()
        .unwrap()
        .application_name(&label);
    let server_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .unwrap();
    let mut app = setup_test_app().await;
    app.state.pool = server_pool;
    app.app = build_router(app.state.clone()).expect("router");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&required_test_database_url())
        .await
        .unwrap();

    let username = format!("it-logout-race-{}", Uuid::new_v4());
    register_user(&app, &username, "P@ssword123!").await;
    let victim = signin_user(&app, &username, "P@ssword123!", SigninTransport::Body).await;
    let token = victim.refresh_token.clone().expect("refresh token");
    let token_hash = crate::features::auth::transport::hash_refresh_token(&token).unwrap();
    let (user, named): (Uuid, Uuid) =
        sqlx::query_as("SELECT user_id, id FROM refresh_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .fetch_one(&pool)
            .await
            .unwrap();

    // A rotation in progress: account first, then the session, as
    // `rotate_refresh_token` takes them.
    let mut rotation = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut *rotation)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM refresh_tokens WHERE id = $1 FOR UPDATE")
        .bind(named)
        .execute(&mut *rotation)
        .await
        .unwrap();

    let racing = {
        let app = app.app.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let response = post_msgpack(
                &app,
                "/auth/logout",
                &LogoutRequest {
                    refresh_token: Some(token),
                },
                &HeaderMap::new(),
            )
            .await;
            split_response(response).await
        })
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'",
            )
            .bind(&label)
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the logout must wait for the rotation");

    let successor = Uuid::new_v4();
    sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, device_id) SELECT $1, user_id, $2, now() + interval '30 days', device_id FROM refresh_tokens WHERE id = $3")
        .bind(successor)
        .bind(Uuid::new_v4().as_bytes().repeat(2))
        .bind(named)
        .execute(&mut *rotation)
        .await
        .unwrap();
    sqlx::query("UPDATE refresh_tokens SET revoked_at = now(), replaced_by_token_id = $2, rotation_request_id = $3, rotated_at = now() WHERE id = $1")
        .bind(named)
        .bind(successor)
        .bind(Uuid::new_v4())
        .execute(&mut *rotation)
        .await
        .unwrap();
    rotation.commit().await.unwrap();

    let (status, _, body) = racing.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(decode_msgpack::<LogoutResponse>(&body).revoked);
    let successor_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE id = $1")
            .bind(successor)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        successor_revoked,
        "the rotation's successor must be revoked"
    );
    assert_eq!(
        events(&app, &username, "refresh_logout_after_rotation").await,
        1
    );
    pool.close().await;
    app.shutdown().await;
}

#[tokio::test]
async fn a_reused_token_presented_twice_writes_one_event() {
    let app = setup_test_app().await;
    let username = format!("it-reuse-twice-{}", Uuid::new_v4());
    register_user(&app, &username, "P@ssword123!").await;
    let signin = signin_user(&app, &username, "P@ssword123!", SigninTransport::Body).await;
    let reused = signin.refresh_token.expect("refresh token");
    refreshed(&app, &reused).await;

    assert_eq!(
        refresh_status(&app, &reused).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(active_session_count(&app, &username).await, 0);
    assert_eq!(
        refresh_status(&app, &reused).await,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(events(&app, &username, "refresh_token_reuse").await, 1);
    app.shutdown().await;
}

#[tokio::test]
async fn a_cookie_logout_answers_a_database_error_with_5xx() {
    let dead_pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(1))
        .connect_lazy("postgres://kamori:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let config = test_config();
    let store = Arc::new(InMemoryStore::new(Duration::from_secs(
        config.valkey_ttl_seconds,
    )));
    let state = AppState::new(dead_pool, config, store).expect("app state");
    assert!(state.account_state_checks_enabled);
    let app = build_router(state.clone()).expect("router");
    let token = state
        .issue_access_token(Uuid::new_v4(), "alice", Uuid::new_v4())
        .unwrap();
    let mut headers = bearer(&token);
    headers.insert(REFRESH_TRANSPORT_HEADER, HeaderValue::from_static("cookie"));
    headers.insert(header::ORIGIN, HeaderValue::from_static(ALLOWED_ORIGIN));

    let response = post_msgpack(
        &app,
        "/auth/logout",
        &LogoutRequest {
            refresh_token: None,
        },
        &headers,
    )
    .await;
    assert!(
        response.status().is_server_error(),
        "a failed session check must not look like a logout: {}",
        response.status()
    );
}

/// A victim whose first session was rotated `links` times (each link rotated
/// and revoked, only the last live), plus a second session of the account.
/// Returns the first session's refresh token, the chain from it to the tip,
/// and the second session's refresh token.
async fn rotated_chain(app: &TestApp, username: &str, links: usize) -> (String, Vec<Uuid>, String) {
    register_user(app, username, "P@ssword123!").await;
    let victim = signin_user(app, username, "P@ssword123!", SigninTransport::Body).await;
    let other = signin_user(app, username, "P@ssword123!", SigninTransport::Body).await;
    let token = victim.refresh_token.clone().expect("refresh token");
    let token_hash = crate::features::auth::transport::hash_refresh_token(&token).unwrap();
    let (user, named): (Uuid, Uuid) =
        sqlx::query_as("SELECT user_id, id FROM refresh_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    let mut chain = vec![named];
    for _ in 0..links {
        let successor = Uuid::new_v4();
        sqlx::query("INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, now() + interval '30 days')")
            .bind(successor)
            .bind(user)
            .bind(Uuid::new_v4().as_bytes().repeat(2))
            .execute(&app.state.pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = now(), replaced_by_token_id = $2 WHERE id = $1",
        )
        .bind(chain.last().copied().unwrap())
        .bind(successor)
        .execute(&app.state.pool)
        .await
        .unwrap();
        chain.push(successor);
    }
    (token, chain, other.refresh_token.expect("refresh token"))
}

/// A chain of 16 links is walked to its end: only the tip is revoked, and
/// the account's other sessions keep working.
#[tokio::test]
async fn a_logout_of_a_sixteen_link_chain_revokes_only_its_descendants() {
    let app = setup_test_app().await;
    let username = format!("it-logout-hops16-{}", Uuid::new_v4());
    let (token, chain, other) = rotated_chain(&app, &username, 16).await;

    assert!(logged_out(&app, Some(&token), &HeaderMap::new()).await);

    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM refresh_tokens WHERE id = ANY($1) AND revoked_at IS NULL",
    )
    .bind(&chain)
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert_eq!(live, 0, "the tip at link 16 is revoked");
    assert_eq!(
        events(&app, &username, "refresh_logout_after_rotation").await,
        1
    );
    assert_eq!(events(&app, &username, "refresh_token_reuse").await, 0);
    assert_eq!(
        refresh_status(&app, &other).await,
        StatusCode::OK,
        "the account is not signed out everywhere"
    );
    app.shutdown().await;
}

/// The walk stops after 16 links. A chain that goes on past them fails
/// closed: the whole account is signed out, as on reuse detection, with one
/// `refresh_token_reuse` event, so a thief cannot outrun the walk.
#[tokio::test]
async fn a_logout_of_a_chain_past_sixteen_links_signs_the_account_out() {
    let app = setup_test_app().await;
    let username = format!("it-logout-hops17-{}", Uuid::new_v4());
    let (token, _chain, other) = rotated_chain(&app, &username, 17).await;

    assert!(logged_out(&app, Some(&token), &HeaderMap::new()).await);
    // A retried logout finds nothing left to revoke and writes nothing.
    assert!(logged_out(&app, Some(&token), &HeaderMap::new()).await);

    let live = session_rows(&app, &username)
        .await
        .into_iter()
        .filter(|(_, revoked_at)| revoked_at.is_none())
        .count();
    assert_eq!(live, 0, "every session of the account is revoked");
    assert_eq!(refresh_status(&app, &other).await, StatusCode::UNAUTHORIZED);
    assert_eq!(events(&app, &username, "refresh_token_reuse").await, 1);
    assert_eq!(
        events(&app, &username, "refresh_logout_after_rotation").await,
        0
    );
    app.shutdown().await;
}
