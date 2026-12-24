//! PostgreSQL-backed operator passkey lifecycle and sign-in log invariants.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

use super::{
    dto::{
        AdminAuthFinishRequest, AdminAuthFinishResponse, AdminAuthStartRequest,
        AdminAuthStartResponse, AdminMutationResponse, AdminSecurityKeyRegistrationFinishRequest,
        AdminSecurityKeyRegistrationResponse, AdminSecurityKeyRegistrationStartRequest,
    },
    repositories::{
        RemoveSecurityKeyResult, RenamePasskeyResult, create_bootstrap, issue_token, list_audit,
        remove_security_key, rename_passkey,
    },
};

use crate::{
    app::router::build_router,
    features::auth::services::support::generate_totp_manual_entry_key,
    platform::{
        secret_box::encrypt_admin_totp,
        security::auth::generate_totp_for_test,
        state::AppState,
        test_support::{
            required_test_database_url, software_authenticator::SoftwareAuthenticator, test_config,
            test_valkey_store,
        },
    },
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub(super) async fn test_pool() -> PgPool {
    let database_url = required_test_database_url();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await
        .expect("connect postgres");
    MIGRATOR.run(&pool).await.expect("run migrations");
    pool
}

async fn active_operator(pool: &PgPool) -> Uuid {
    let admin_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO admin_users (id, username, totp_secret_ciphertext, status)
        VALUES ($1, $2, $3, 'active')
        "#,
    )
    .bind(admin_id)
    .bind(format!("operator-test-{admin_id}"))
    .bind(vec![1_u8; 42])
    .execute(pool)
    .await
    .expect("insert admin");
    admin_id
}

/// The log is the only record of where an operator signed in from: the session
/// lasts 15 minutes and its row is deleted 30 days later.
#[tokio::test]
async fn operator_sign_ins_are_logged_with_their_address() {
    let pool = test_pool().await;
    let admin_id = active_operator(&pool).await;
    let sign_ins = [
        ("session", "operator_login", "203.0.113.7", "Browser/1.0"),
        (
            "reauth",
            "operator_reauthenticated",
            "2001:db8::8",
            "Browser/2.0",
        ),
    ];
    for (kind, _, ip_address, user_agent) in sign_ins {
        issue_token(
            &pool,
            admin_id,
            kind,
            Duration::minutes(5),
            Some(user_agent),
            Some(ip_address),
        )
        .await
        .expect("issue token");
    }

    let logged: Vec<Value> = list_audit(&pool, 10_000)
        .await
        .expect("list audit")
        .iter()
        .map(|entry| serde_json::to_value(entry).expect("serialize entry"))
        .filter(|entry| entry["target_id"] == admin_id.to_string())
        .collect();

    assert_eq!(logged.len(), 2);
    for (_, event_kind, ip_address, user_agent) in sign_ins {
        let entry = logged
            .iter()
            .find(|entry| entry["event_kind"] == event_kind)
            .expect("the sign-in is logged");
        assert_eq!(entry["ip_address"], ip_address);
        assert_eq!(entry["user_agent"], user_agent);
    }
}

/// Posts `payload` as Caddy does: from its address, with the caller's headers.
pub(super) async fn send(
    app: &Router,
    path: &str,
    headers: &[(&str, &str)],
    payload: &impl Serialize,
) -> Response {
    let mut body = Vec::new();
    payload
        .serialize(
            &mut rmp_serde::Serializer::new(&mut body)
                .with_struct_map()
                .with_human_readable(),
        )
        .unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .extension(ConnectInfo(SocketAddr::from(([172, 30, 0, 2], 40_000))))
        .header(header::CONTENT_TYPE, "application/msgpack")
        .header(header::ACCEPT, "application/msgpack");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::from(body)).unwrap();
    app.clone().oneshot(request).await.unwrap()
}

pub(super) async fn post<T: DeserializeOwned>(
    app: &Router,
    path: &str,
    headers: &[(&str, &str)],
    payload: &impl Serialize,
) -> T {
    let response = send(app, path, headers, payload).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    T::deserialize(&mut rmp_serde::Deserializer::new(&bytes[..]).with_human_readable()).unwrap()
}

pub(super) fn challenge(options: &[u8]) -> Vec<u8> {
    let options: Value = serde_json::from_slice(options).unwrap();
    URL_SAFE_NO_PAD
        .decode(options["challenge"].as_str().unwrap())
        .unwrap()
}

/// A whole enrollment, sign-in and reauthentication through the router, with a passkey and
/// a code. The log gets the address the proxies saw, never one the caller sent.
#[tokio::test]
async fn an_operator_sign_in_logs_the_address_the_proxies_saw() {
    let pool = test_pool().await;
    let mut config = test_config();
    config.database_url = required_test_database_url();
    config.trusted_proxy_cidrs = ["172.30.0.2/32", "10.42.0.5/32"]
        .map(|cidr| cidr.parse().unwrap())
        .to_vec();
    let state = AppState::new(pool.clone(), config, Arc::new(test_valkey_store())).unwrap();
    let app = build_router(state.clone()).unwrap();
    let username = format!("operator-{}", Uuid::new_v4().simple());
    let secret = generate_totp_manual_entry_key();
    // The server takes each code for one sign-in, and the next one already.
    let code = |later: i64| {
        let at = OffsetDateTime::now_utc() + Duration::seconds(30 * later);
        generate_totp_for_test(&secret, at)
    };
    let sealed = encrypt_admin_totp(&state.config.admin_totp_kek, &username, &secret).unwrap();
    let bootstrap = create_bootstrap(&pool, &username, &sealed).await.unwrap();
    let passkey = SoftwareAuthenticator::new(
        bootstrap.admin_user_id,
        &state.config.webauthn_rp_id,
        &state.config.admin_webauthn_rp_origin,
    );
    // The load balancer appends the caller's address, Caddy the load balancer's.
    let long_user_agent = "a".repeat(5_000);
    let headers = [
        ("x-forwarded-for", "198.51.100.1, 203.0.113.7, 10.42.0.5"),
        ("x-real-ip", "198.51.100.2"),
        ("x-kamori-verified-client-ip", "198.51.100.3"),
        ("user-agent", long_user_agent.as_str()),
    ];

    let started: AdminSecurityKeyRegistrationResponse = post(
        &app,
        "/admin-api/bootstrap/start",
        &headers,
        &AdminSecurityKeyRegistrationStartRequest {
            username: username.clone(),
            bootstrap_token: bootstrap.token.clone(),
            totp_code: code(0),
        },
    )
    .await;
    let enrolled: AdminMutationResponse = post(
        &app,
        "/admin-api/bootstrap/finish",
        &headers,
        &AdminSecurityKeyRegistrationFinishRequest {
            username: username.clone(),
            bootstrap_token: bootstrap.token,
            totp_code: code(0),
            flow_id: started.flow_id,
            credential: passkey
                .registration(&challenge(&started.public_key_credential_creation_options)),
        },
    )
    .await;
    assert!(enrolled.changed);
    let finish =
        |started: AdminAuthStartResponse, counter: u32, totp_code| AdminAuthFinishRequest {
            username: username.clone(),
            flow_id: started.flow_id,
            credential: passkey.assertion(
                &challenge(&started.public_key_credential_request_options),
                counter,
            ),
            totp_code,
        };
    let start = AdminAuthStartRequest {
        username: username.clone(),
    };
    let started = post(&app, "/admin-api/auth/start", &headers, &start).await;
    let request = finish(started, 1, code(0));
    let session: AdminAuthFinishResponse =
        post(&app, "/admin-api/auth/finish", &headers, &request).await;
    let bearer = format!("Bearer {}", session.token);
    let mut signed_in = headers.to_vec();
    signed_in.push(("authorization", &bearer));
    let started = post(&app, "/admin-api/auth/reauth/start", &signed_in, &json!({})).await;
    let request = finish(started, 2, code(1));
    let _: AdminAuthFinishResponse =
        post(&app, "/admin-api/auth/reauth/finish", &signed_in, &request).await;

    let logged: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT event_kind, ip_address, user_agent FROM admin_audit_log WHERE target_id = $1 AND actor_admin_user_id IS NOT NULL ORDER BY event_kind",
    )
    .bind(bootstrap.admin_user_id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        logged,
        [
            "operator_activated",
            "operator_login",
            "operator_reauthenticated"
        ]
        .map(|event| (
            event.to_owned(),
            Some("203.0.113.7".to_owned()),
            Some("a".repeat(512)),
        ))
    );
}

#[tokio::test]
async fn passkey_names_are_unique_rename_is_audited_and_last_key_is_retained() {
    let pool = test_pool().await;
    let admin_id = active_operator(&pool).await;
    let primary_id = Uuid::new_v4();
    let backup_id = Uuid::new_v4();
    for (key_id, name, credential_id) in [
        (
            primary_id,
            "Primary passkey",
            Uuid::new_v4().as_bytes().to_vec(),
        ),
        (
            backup_id,
            "Backup passkey",
            Uuid::new_v4().as_bytes().to_vec(),
        ),
    ] {
        sqlx::query(
            r#"
            INSERT INTO admin_security_keys (
                id, admin_user_id, name, credential_id, security_key_data
            ) VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(key_id)
        .bind(admin_id)
        .bind(name)
        .bind(credential_id)
        .bind(vec![4_u8])
        .execute(&pool)
        .await
        .expect("insert passkey");
    }

    let renamed = rename_passkey(
        &pool,
        admin_id,
        primary_id,
        "Bitwarden",
        "Make the provider recognizable",
        Some("127.0.0.1"),
    )
    .await
    .expect("rename passkey");
    assert!(matches!(renamed, RenamePasskeyResult::Renamed));
    let details: Value = sqlx::query_scalar(
        "SELECT details FROM admin_audit_log WHERE event_kind = 'operator_passkey_renamed' AND target_id = $1",
    )
    .bind(primary_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("load rename audit");
    assert_eq!(details["previous_name"], "Primary passkey");
    assert_eq!(details["new_name"], "Bitwarden");

    let conflict = rename_passkey(
        &pool,
        admin_id,
        primary_id,
        "BACKUP PASSKEY",
        "Exercise case-insensitive uniqueness",
        None,
    )
    .await
    .expect("detect duplicate name");
    assert!(matches!(conflict, RenamePasskeyResult::NameConflict));
    let duplicate_insert = sqlx::query(
        r#"
        INSERT INTO admin_security_keys (
            id, admin_user_id, name, credential_id, security_key_data
        ) VALUES ($1, $2, 'backup PASSKEY', $3, $4)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(admin_id)
    .bind(Uuid::new_v4().as_bytes().to_vec())
    .bind(vec![6_u8])
    .execute(&pool)
    .await;
    assert!(duplicate_insert.is_err());

    let removed = remove_security_key(
        &pool,
        admin_id,
        backup_id,
        "Retire the recovery passkey",
        None,
    )
    .await
    .expect("remove backup passkey");
    assert!(matches!(removed, RemoveSecurityKeyResult::Removed));
    let refused = remove_security_key(
        &pool,
        admin_id,
        primary_id,
        "Attempt to remove the final passkey",
        None,
    )
    .await
    .expect("retain final passkey");
    assert!(matches!(refused, RemoveSecurityKeyResult::WouldRemoveLast));
}
