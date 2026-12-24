//! What an operator sign-in tells someone without the passkey, someone who has only the
//! passkey, and the operator.

use std::sync::Arc;

use axum::{
    Router,
    body::to_bytes,
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{
    dto::{
        AdminAuthFinishRequest, AdminAuthFinishResponse, AdminAuthStartRequest,
        AdminAuthStartResponse, AdminMutationResponse, AdminSecurityKeyRegistrationFinishRequest,
        AdminSecurityKeyRegistrationResponse, AdminSecurityKeyRegistrationStartRequest,
    },
    integration_tests::{challenge, post, send, test_pool},
    repositories::create_bootstrap,
};
use crate::{
    app::router::build_router,
    features::{auth::services::support::generate_totp_manual_entry_key, common::ErrorResponse},
    platform::{
        secret_box::encrypt_admin_totp,
        security::auth::{TotpConfig, generate_totp_for_test, verify_totp},
        state::AppState,
        test_support::{
            required_test_database_url, software_authenticator::SoftwareAuthenticator, test_config,
            test_valkey_store,
        },
    },
};

const LOGIN: &str = "/admin-api/auth";
const REAUTH: &str = "/admin-api/auth/reauth";

struct Console {
    pool: PgPool,
    state: AppState,
    app: Router,
}

struct Operator {
    id: Uuid,
    username: String,
    secret: String,
    passkey: SoftwareAuthenticator,
}

/// A refusal as the caller sees it, without the random request id.
#[derive(Debug, PartialEq)]
struct Refusal {
    status: StatusCode,
    headers: HeaderMap,
    body_bytes: usize,
    code: String,
    message: String,
}

fn unused_name() -> String {
    format!("operator-{}", Uuid::new_v4().simple())
}

fn options(started: &AdminAuthStartResponse) -> Value {
    serde_json::from_slice(&started.public_key_credential_request_options).unwrap()
}

impl Operator {
    /// The code of the current 30 seconds, or of `later` steps after them. The
    /// server takes the next step's code already.
    fn code(&self, later: i64) -> String {
        let at = OffsetDateTime::now_utc() + Duration::seconds(30 * later);
        generate_totp_for_test(&self.secret, at)
    }

    /// A code that is wrong now and stays wrong for the length of a test.
    fn wrong_code(&self) -> String {
        let now = OffsetDateTime::now_utc();
        (0..)
            .map(|candidate| format!("{candidate:06}"))
            .find(|candidate| {
                [-90, 0, 90].iter().all(|seconds| {
                    let at = now + Duration::seconds(*seconds);
                    !verify_totp(&self.secret, candidate, at, TotpConfig::default()).unwrap()
                })
            })
            .unwrap()
    }
}

impl Console {
    async fn new() -> Self {
        let pool = test_pool().await;
        let mut config = test_config();
        config.database_url = required_test_database_url();
        let state = AppState::new(pool.clone(), config, Arc::new(test_valkey_store())).unwrap();
        let app = build_router(state.clone()).unwrap();
        Self { pool, state, app }
    }

    fn passkey(&self, operator: Uuid) -> SoftwareAuthenticator {
        SoftwareAuthenticator::new(
            operator,
            &self.state.config.webauthn_rp_id,
            &self.state.config.admin_webauthn_rp_origin,
        )
    }

    /// An operator with an unused enrollment token.
    async fn invite(&self) -> (Operator, String) {
        let username = unused_name();
        let secret = generate_totp_manual_entry_key();
        let kek = &self.state.config.admin_totp_kek;
        let sealed = encrypt_admin_totp(kek, &username, &secret).unwrap();
        let bootstrap = create_bootstrap(&self.pool, &username, &sealed)
            .await
            .unwrap();
        let operator = Operator {
            id: bootstrap.admin_user_id,
            username,
            secret,
            passkey: self.passkey(bootstrap.admin_user_id),
        };
        (operator, bootstrap.token)
    }

    async fn enroll(&self) -> Operator {
        let (operator, bootstrap_token) = self.invite().await;
        let started: AdminSecurityKeyRegistrationResponse = post(
            &self.app,
            "/admin-api/bootstrap/start",
            &[],
            &AdminSecurityKeyRegistrationStartRequest {
                username: operator.username.clone(),
                bootstrap_token: bootstrap_token.clone(),
                totp_code: operator.code(0),
            },
        )
        .await;
        let challenge = challenge(&started.public_key_credential_creation_options);
        let enrolled: AdminMutationResponse = post(
            &self.app,
            "/admin-api/bootstrap/finish",
            &[],
            &AdminSecurityKeyRegistrationFinishRequest {
                username: operator.username.clone(),
                bootstrap_token,
                totp_code: operator.code(0),
                flow_id: started.flow_id,
                credential: operator.passkey.registration(&challenge),
            },
        )
        .await;
        assert!(enrolled.changed);
        operator
    }

    async fn start(&self, username: &str) -> AdminAuthStartResponse {
        let username = username.to_owned();
        let request = AdminAuthStartRequest { username };
        post(&self.app, "/admin-api/auth/start", &[], &request).await
    }

    /// Finishes a sign-in, or a reauthentication under a session's `headers`.
    async fn finish(
        &self,
        ceremony: &str,
        headers: &[(&str, &str)],
        request: &AdminAuthFinishRequest,
    ) -> Result<AdminAuthFinishResponse, Refusal> {
        let response = send(&self.app, &format!("{ceremony}/finish"), headers, request).await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        if status.is_success() {
            return Ok(rmp_serde::from_slice(&body).unwrap());
        }
        let error: ErrorResponse = rmp_serde::from_slice(&body).unwrap();
        Err(Refusal {
            status,
            headers,
            body_bytes: body.len(),
            code: error.code,
            message: error.message,
        })
    }

    /// Signs in with the operator's passkey and `code`.
    async fn sign_in(
        &self,
        operator: &Operator,
        counter: u32,
        code: String,
    ) -> Result<AdminAuthFinishResponse, Refusal> {
        let started = self.start(&operator.username).await;
        let request = answer(
            &started,
            &operator.username,
            &operator.passkey,
            counter,
            code,
        );
        self.finish(LOGIN, &[], &request).await
    }

    /// The stored signature counter, and whether the passkey was used and the
    /// operator signed in.
    async fn passkey_use(&self, operator: &Operator) -> (u64, bool, bool) {
        let (key, used, signed_in): (Vec<u8>, bool, bool) = sqlx::query_as(
            "SELECT key.security_key_data, key.last_used_at IS NOT NULL, admin.last_login_at IS NOT NULL FROM admin_security_keys key JOIN admin_users admin ON admin.id = key.admin_user_id WHERE admin.id = $1",
        )
        .bind(operator.id)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        let key: Value = serde_json::from_slice(&key).unwrap();
        (key["cred"]["counter"].as_u64().unwrap(), used, signed_in)
    }
}

fn answer(
    started: &AdminAuthStartResponse,
    username: &str,
    passkey: &SoftwareAuthenticator,
    counter: u32,
    totp_code: String,
) -> AdminAuthFinishRequest {
    AdminAuthFinishRequest {
        username: username.to_owned(),
        flow_id: started.flow_id,
        credential: passkey.assertion(
            &challenge(&started.public_key_credential_request_options),
            counter,
        ),
        totp_code,
    }
}

/// Someone without the passkey sees the ids of an operator's passkeys, so they
/// can name one. The answer must not say what else was right: the code, the
/// operator's name, the attempt.
#[tokio::test]
async fn without_the_passkey_every_refusal_is_the_same() {
    let console = Console::new().await;
    let operator = console.enroll().await;
    let other = console.enroll().await;
    let mut refusals = Vec::new();

    for (case, username, code) in [
        ("right code", operator.username.clone(), operator.code(0)),
        (
            "wrong code",
            operator.username.clone(),
            operator.wrong_code(),
        ),
        ("no code", operator.username.clone(), String::new()),
        ("no such operator", unused_name(), operator.code(0)),
    ] {
        let started = console.start(&username).await;
        let offered = &options(&started)["allowCredentials"][0]["id"];
        let mut forger = console.passkey(operator.id);
        forger.credential_id = serde_json::from_value::<Base64Url>(offered.clone())
            .unwrap()
            .0;
        let request = answer(&started, &username, &forger, 1, code);
        refusals.push((case, console.finish(LOGIN, &[], &request).await));
        refusals.push((
            "a spent attempt",
            console.finish(LOGIN, &[], &request).await,
        ));
    }

    let started = console.start(&operator.username).await;
    let mut request = answer(
        &started,
        &operator.username,
        &operator.passkey,
        1,
        operator.code(0),
    );
    request.flow_id = Uuid::new_v4();
    refusals.push((
        "no such attempt",
        console.finish(LOGIN, &[], &request).await,
    ));
    request.flow_id = started.flow_id;
    request.username = "not a name".to_owned();
    refusals.push(("not a name", console.finish(LOGIN, &[], &request).await));
    let started = console.start(&operator.username).await;
    request.flow_id = started.flow_id;
    request.credential = b"{}".to_vec();
    refusals.push(("not a passkey", console.finish(LOGIN, &[], &request).await));

    // An operator's own passkey opens no other operator's account.
    let started = console.start(&operator.username).await;
    let request = answer(
        &started,
        &other.username,
        &operator.passkey,
        1,
        other.code(0),
    );
    refusals.push((
        "another's passkey",
        console.finish(LOGIN, &[], &request).await,
    ));

    // Nor does a session: reauthentication needs the passkey as well.
    let session = console
        .sign_in(&operator, 2, operator.code(0))
        .await
        .unwrap();
    let bearer = format!("Bearer {}", session.token);
    let headers = [("authorization", bearer.as_str())];
    for code in [operator.code(1), operator.wrong_code()] {
        let started = post(
            &console.app,
            &format!("{REAUTH}/start"),
            &headers,
            &json!({}),
        )
        .await;
        let mut forger = console.passkey(operator.id);
        forger.credential_id = operator.passkey.credential_id.clone();
        let request = answer(&started, &operator.username, &forger, 3, code);
        refusals.push((
            "reauthentication",
            console.finish(REAUTH, &headers, &request).await,
        ));
    }

    let first = refusals[0].1.as_ref().unwrap_err();
    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    for (case, refusal) in &refusals {
        assert_eq!(refusal.as_ref().unwrap_err(), first, "{case}");
    }
}

#[derive(serde::Deserialize)]
#[serde(try_from = "String")]
struct Base64Url(Vec<u8>);

impl TryFrom<String> for Base64Url {
    type Error = base64::DecodeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .map(Self)
    }
}

/// A sign-in starts for any name. The options for a name nobody has look like an
/// operator's and stay the same, so asking twice does not give them away.
#[tokio::test]
async fn the_start_does_not_tell_whether_the_operator_exists() {
    let console = Console::new().await;
    let operator = console.enroll().await;
    let (pending, _) = console.invite().await;
    let form = |mut options: Value| {
        let challenge = options["challenge"].take();
        assert_eq!(challenge.as_str().unwrap().len(), 43);
        for key in options["allowCredentials"].as_array_mut().unwrap() {
            assert!(key["id"].take().as_str().unwrap().len() >= 22);
        }
        let keys = options["allowCredentials"].as_array_mut().unwrap();
        keys.dedup();
        options
    };
    let real = form(options(&console.start(&operator.username).await));

    for name in [unused_name(), unused_name(), pending.username] {
        let first = options(&console.start(&name).await);
        let second = options(&console.start(&name).await);
        assert_eq!(first["allowCredentials"], second["allowCredentials"]);
        assert_ne!(first["challenge"], second["challenge"]);
        assert_eq!(form(first), real, "{name}");
    }
}

/// Whoever has the passkey learns that only the code was wrong. The attempt is
/// spent and the passkey counts as used, but nobody signed in.
#[tokio::test]
async fn a_wrong_code_after_the_passkey_is_named_and_spends_the_attempt() {
    let console = Console::new().await;
    let operator = console.enroll().await;
    let started = console.start(&operator.username).await;
    let finish = |counter, code| {
        answer(
            &started,
            &operator.username,
            &operator.passkey,
            counter,
            code,
        )
    };

    let request = finish(5, operator.wrong_code());
    let wrong_code = console.finish(LOGIN, &[], &request).await.unwrap_err();
    assert_eq!(wrong_code.status, StatusCode::UNAUTHORIZED);
    assert!(wrong_code.message.contains("code"), "{wrong_code:?}");
    assert_eq!(console.passkey_use(&operator).await, (5, true, false));

    let request = finish(6, operator.code(0));
    let spent = console.finish(LOGIN, &[], &request).await.unwrap_err();
    assert_ne!(spent.message, wrong_code.message);

    // A copy of the passkey that has not counted the last use is refused.
    let copy = console.sign_in(&operator, 5, operator.code(0)).await;
    assert_eq!(copy.unwrap_err(), spent);
    console
        .sign_in(&operator, 6, operator.code(0))
        .await
        .unwrap();
    assert_eq!(console.passkey_use(&operator).await, (6, true, true));
}
