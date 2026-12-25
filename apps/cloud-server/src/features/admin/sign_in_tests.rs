//! What an operator sign-in tells someone without the passkey, someone who has only the
//! passkey, and the operator.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use futures_util::future::join_all;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

use super::{
    dto::{
        AdminAuthFinishRequest, AdminAuthFinishResponse, AdminAuthStartRequest,
        AdminAuthStartResponse, AdminMutationResponse, AdminSecurityKeyAddFinishRequest,
        AdminSecurityKeyRegistrationFinishRequest, AdminSecurityKeyRegistrationResponse,
        AdminSecurityKeyRegistrationStartRequest,
    },
    integration_tests::{challenge, post, send, test_pool},
    repositories::{add_security_key, create_bootstrap, issue_token},
};
use crate::{
    app::router::build_router,
    features::{auth::services::support::generate_totp_manual_entry_key, common::ErrorResponse},
    platform::{
        secret_box::encrypt_admin_totp,
        security::{
            auth::{TotpConfig, generate_totp_for_test, verify_totp},
            passkey::CREDENTIAL_MAX_BYTES,
        },
        state::AppState,
        test_support::{
            required_test_database_url,
            software_authenticator::{SoftwareAuthenticator, padded},
            test_config, test_valkey_store,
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

    /// Gives the operator another passkey.
    async fn add_passkey(&self, operator: &Operator) -> SoftwareAuthenticator {
        let passkey = self.passkey(operator.id);
        let flow_id = Uuid::new_v4();
        let service = &self.state.admin_passkeys;
        let started = service
            .start_operator_passkey_registration(flow_id, operator.id, &operator.username, &[])
            .await
            .unwrap();
        let credential = serde_json::from_slice(&passkey.registration(&started.challenge)).unwrap();
        let key = service
            .finish_operator_passkey_registration(flow_id, operator.id, credential)
            .await
            .unwrap();
        let name = flow_id.to_string();
        let added = add_security_key(&self.pool, operator.id, &name, &key, "For a test", None);
        assert!(added.await.unwrap());
        passkey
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

    /// The refusals `/metrics` reports by step: name, passkey, code.
    async fn failures(&self) -> [u64; 3] {
        let token = &self.state.config.metrics_bearer_token;
        let request = Request::get("/metrics")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        ["name", "passkey", "code"].map(|step| {
            let series = format!("kamori_operator_sign_in_failures_total{{step=\"{step}\"}} ");
            let value = body.lines().find_map(|line| line.strip_prefix(&series));
            value.expect(step).parse().unwrap()
        })
    }

    /// The refused codes the operators' log has for this passkey: the address and
    /// user agent.
    async fn logged_refusals(&self, operator: &Operator) -> Vec<(Option<String>, Option<String>)> {
        sqlx::query_as(
            r#"
            SELECT log.ip_address, log.user_agent
            FROM admin_audit_log log
            JOIN admin_security_keys key ON key.id::text = log.target_id
            WHERE log.event_kind = 'operator_code_refused' AND log.target_kind = 'admin_passkey'
              AND log.actor_admin_user_id = $1 AND key.credential_id = $2
            "#,
        )
        .bind(operator.id)
        .bind(&operator.passkey.credential_id)
        .fetch_all(&self.pool)
        .await
        .unwrap()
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
    // As stored for a provider that answers with a packed attestation.
    sqlx::query(
        r#"
        UPDATE admin_security_keys SET security_key_data = convert_to(jsonb_set(
            convert_from(security_key_data, 'UTF8')::jsonb,
            '{cred,transports}', '["usb", "nfc"]'
        )::text, 'UTF8')
        WHERE admin_user_id = $1
        "#,
    )
    .bind(operator.id)
    .execute(&console.pool)
    .await
    .unwrap();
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

/// The codes are 6 digits, so whoever has a stolen passkey could guess one from
/// many addresses. Five wrong codes block that passkey, not the operator's other
/// one. Nobody can block a passkey they do not have.
#[tokio::test]
async fn wrong_codes_block_the_passkey_they_came_with() {
    let console = Console::new().await;
    let mut operator = console.enroll().await;
    let backup = console.add_passkey(&operator).await;
    let mut forger = console.passkey(operator.id);
    forger.credential_id = operator.passkey.credential_id.clone();
    for _ in 0..6 {
        let started = console.start(&operator.username).await;
        let request = answer(
            &started,
            &operator.username,
            &forger,
            1,
            operator.wrong_code(),
        );
        console.finish(LOGIN, &[], &request).await.unwrap_err();
    }

    // A right code starts the count over.
    let used = operator.code(0);
    for counter in 1..=4 {
        let refusal = console
            .sign_in(&operator, counter, operator.wrong_code())
            .await;
        assert_eq!(refusal.unwrap_err().status, StatusCode::UNAUTHORIZED);
    }
    console.sign_in(&operator, 5, used.clone()).await.unwrap();

    // A code that was already used counts as a wrong one.
    for (counter, code) in (6..).zip([
        operator.wrong_code(),
        operator.wrong_code(),
        operator.wrong_code(),
        operator.wrong_code(),
        used,
    ]) {
        let refusal = console.sign_in(&operator, counter, code).await;
        assert_eq!(refusal.unwrap_err().status, StatusCode::UNAUTHORIZED);
    }
    let blocked = console
        .sign_in(&operator, 11, operator.code(1))
        .await
        .unwrap_err();
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.message.contains("15 minutes"), "{blocked:?}");
    operator.passkey = backup;
    console
        .sign_in(&operator, 1, operator.code(1))
        .await
        .unwrap();
}

/// A code seen over the operator's shoulder is worth nothing once it was used,
/// neither for a sign-in nor for a reauthentication.
#[tokio::test]
async fn a_code_works_once() {
    let console = Console::new().await;
    let operator = console.enroll().await;
    let code = operator.code(0);
    // Two attempts at the same moment: one of them wins.
    let started = [
        console.start(&operator.username).await,
        console.start(&operator.username).await,
    ];
    let requests = [(&started[0], 1), (&started[1], 2)].map(|(started, counter)| {
        answer(
            started,
            &operator.username,
            &operator.passkey,
            counter,
            code.clone(),
        )
    });
    let (first, second) = tokio::join!(
        console.finish(LOGIN, &[], &requests[0]),
        console.finish(LOGIN, &[], &requests[1]),
    );
    let (session, refusal) = match (first, second) {
        (Ok(session), Err(refusal)) | (Err(refusal), Ok(session)) => (session, refusal),
        other => panic!("one of two sign-ins must win: {other:?}"),
    };
    assert_eq!(refusal.status, StatusCode::UNAUTHORIZED);
    assert!(refusal.message.contains("already used"), "{refusal:?}");
    // It says nothing about the code another operator has in the same seconds.
    let other = console.enroll().await;
    console.sign_in(&other, 1, other.code(0)).await.unwrap();

    let bearer = format!("Bearer {}", session.token);
    let headers = [("authorization", bearer.as_str())];
    for (counter, code, accepted) in [(3, code, false), (4, operator.code(1), true)] {
        let path = format!("{REAUTH}/start");
        let started = post(&console.app, &path, &headers, &json!({})).await;
        let request = answer(
            &started,
            &operator.username,
            &operator.passkey,
            counter,
            code,
        );
        let finished = console.finish(REAUTH, &headers, &request).await;
        assert_eq!(finished.is_ok(), accepted, "{finished:?}");
    }
}

/// Suspending an operator in the database is how the runbook stops a stolen
/// passkey that is their only one. Their name is then like one nobody has.
#[tokio::test]
async fn a_suspended_operator_is_out_at_once() {
    let console = Console::new().await;
    let operator = console.enroll().await;
    let session = console
        .sign_in(&operator, 1, operator.code(0))
        .await
        .unwrap();
    let offered = options(&console.start(&operator.username).await)["allowCredentials"].take();
    sqlx::query("UPDATE admin_users SET status = 'suspended' WHERE username = $1")
        .bind(&operator.username)
        .execute(&console.pool)
        .await
        .unwrap();

    let bearer = format!("Bearer {}", session.token);
    let headers = [("authorization", bearer.as_str())];
    let reauth = send(
        &console.app,
        &format!("{REAUTH}/start"),
        &headers,
        &json!({}),
    )
    .await;
    assert_eq!(reauth.status(), StatusCode::UNAUTHORIZED);
    let decoys = options(&console.start(&operator.username).await)["allowCredentials"].take();
    assert_ne!(decoys, offered);
    let refusal = console.sign_in(&operator, 2, operator.code(1)).await;
    assert_eq!(refusal.unwrap_err().status, StatusCode::UNAUTHORIZED);
}

/// The enrollment token is checked before the code, so only its holder can try
/// codes, and five wrong ones block the token.
#[tokio::test]
async fn wrong_codes_block_the_enrollment_token_they_came_with() {
    let console = Console::new().await;
    let (operator, token) = console.invite().await;
    let start = async |bootstrap_token: &str, totp_code: String| {
        let request = AdminSecurityKeyRegistrationStartRequest {
            username: operator.username.clone(),
            bootstrap_token: bootstrap_token.to_owned(),
            totp_code,
        };
        let path = "/admin-api/bootstrap/start";
        send(&console.app, path, &[], &request).await.status()
    };
    for _ in 0..6 {
        let status = start("kamori_bootstrap_guess", operator.wrong_code()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // At once they get no more attempts than one after another.
    let wrong = join_all((0..8).map(|_| start(&token, operator.wrong_code()))).await;
    let tried = wrong
        .iter()
        .filter(|status| **status == StatusCode::UNAUTHORIZED);
    assert_eq!(tried.count(), 5, "{wrong:?}");
    let status = start(&token, operator.code(0)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

/// `/metrics` tells a stolen passkey, whose code is refused, from everybody else
/// who tries.
#[tokio::test]
async fn refusals_are_counted_by_step() {
    let console = Console::new().await;
    let operator = console.enroll().await;
    let other = console.enroll().await;
    assert_eq!(console.failures().await, [0, 0, 0]);

    let started = console.start(&unused_name()).await;
    assert_eq!(console.failures().await, [1, 0, 0]);
    let request = answer(
        &started,
        &operator.username,
        &operator.passkey,
        1,
        operator.code(0),
    );
    console.finish(LOGIN, &[], &request).await.unwrap_err();
    assert_eq!(console.failures().await, [1, 1, 0]);
    let started = console.start(&operator.username).await;
    let request = answer(
        &started,
        &other.username,
        &operator.passkey,
        1,
        other.code(0),
    );
    console.finish(LOGIN, &[], &request).await.unwrap_err();
    assert_eq!(console.failures().await, [2, 1, 0]);

    let used = operator.code(0);
    let session = console.sign_in(&operator, 2, used.clone()).await.unwrap();
    assert_eq!(console.failures().await, [2, 1, 0]);
    let bearer = format!("Bearer {}", session.token);
    let headers = [("authorization", bearer.as_str())];
    // A used code, wrong ones, and a right one after the passkey is blocked.
    for (counter, code) in (3..).zip([
        used,
        operator.wrong_code(),
        operator.wrong_code(),
        operator.wrong_code(),
        operator.wrong_code(),
        operator.code(1),
    ]) {
        let started = post(
            &console.app,
            &format!("{REAUTH}/start"),
            &headers,
            &json!({}),
        )
        .await;
        let request = answer(
            &started,
            &operator.username,
            &operator.passkey,
            counter,
            code,
        );
        console
            .finish(REAUTH, &headers, &request)
            .await
            .unwrap_err();
    }
    assert_eq!(console.failures().await, [2, 1, 6]);
}

/// The one failure the operators' log has is a refused code after a right
/// passkey. A stranger adds nothing to it, and whoever has the passkey adds ten
/// entries a day at most, so they cannot push the rest out of the console.
#[tokio::test]
async fn only_a_refused_code_after_the_passkey_is_logged() {
    let mut console = Console::new().await;
    console.state.config.trusted_proxy_cidrs = vec!["172.30.0.2/32".parse().unwrap()];
    console.app = build_router(console.state.clone()).unwrap();
    let operator = console.enroll().await;
    console.add_passkey(&operator).await;
    let from = [
        ("x-forwarded-for", "203.0.113.7"),
        ("user-agent", "Browser/1.0"),
    ];
    let entry = (
        Some("203.0.113.7".to_owned()),
        Some("Browser/1.0".to_owned()),
    );

    let mut forger = console.passkey(operator.id);
    forger.credential_id = operator.passkey.credential_id.clone();
    for code in [operator.code(0), operator.wrong_code()] {
        let started = console.start(&operator.username).await;
        let request = answer(&started, &operator.username, &forger, 1, code);
        console.finish(LOGIN, &from, &request).await.unwrap_err();
    }
    assert_eq!(console.logged_refusals(&operator).await, []);

    for counter in 1..=12 {
        let started = console.start(&operator.username).await;
        let code = operator.wrong_code();
        let request = answer(
            &started,
            &operator.username,
            &operator.passkey,
            counter,
            code,
        );
        console.finish(LOGIN, &from, &request).await.unwrap_err();
    }
    assert_eq!(console.logged_refusals(&operator).await, vec![entry; 10]);
    // Another operator's stolen passkey is still logged.
    let other = console.enroll().await;
    console
        .sign_in(&other, 1, other.wrong_code())
        .await
        .unwrap_err();
    assert_eq!(console.logged_refusals(&other).await.len(), 1);
}

/// The status of an answer, and the code and text of a refusal.
async fn outcome(response: axum::response::Response) -> (StatusCode, Option<(String, String)>) {
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let refusal = (!status.is_success()).then(|| {
        let error: ErrorResponse = rmp_serde::from_slice(&body).unwrap();
        (error.code, error.message)
    });
    (status, refusal)
}

/// Every operator's route answers a passkey response that is too long as one it
/// cannot read, and takes one as long as the limit.
#[tokio::test]
async fn a_passkey_response_over_the_limit_is_refused_as_an_unreadable_one() {
    const LENGTHS: [Option<usize>; 3] = [
        None,
        Some(CREDENTIAL_MAX_BYTES + 1),
        Some(CREDENTIAL_MAX_BYTES),
    ];
    let sized = |credential: Vec<u8>, length: Option<usize>| {
        length.map_or(b"{}".to_vec(), |length| padded(credential, length))
    };
    let unreadable = Some(("invalid_request".into(), "invalid credential".into()));
    let expected = [
        (StatusCode::BAD_REQUEST, unreadable.clone()),
        (StatusCode::BAD_REQUEST, unreadable),
        (StatusCode::OK, None),
    ];
    let console = Console::new().await;

    let (operator, bootstrap_token) = console.invite().await;
    let started: AdminSecurityKeyRegistrationResponse = post(
        &console.app,
        "/admin-api/bootstrap/start",
        &[],
        &AdminSecurityKeyRegistrationStartRequest {
            username: operator.username.clone(),
            bootstrap_token: bootstrap_token.clone(),
            totp_code: operator.code(0),
        },
    )
    .await;
    let registration = operator
        .passkey
        .registration(&challenge(&started.public_key_credential_creation_options));
    let mut answers = Vec::new();
    for length in LENGTHS {
        let request = AdminSecurityKeyRegistrationFinishRequest {
            username: operator.username.clone(),
            bootstrap_token: bootstrap_token.clone(),
            totp_code: operator.code(0),
            flow_id: started.flow_id,
            credential: sized(registration.clone(), length),
        };
        let path = "/admin-api/bootstrap/finish";
        answers.push(outcome(send(&console.app, path, &[], &request).await).await);
    }
    assert_eq!(answers, expected, "enrollment");

    let started = console.start(&operator.username).await;
    let mut answers = Vec::new();
    for length in LENGTHS {
        let mut request = answer(
            &started,
            &operator.username,
            &operator.passkey,
            1,
            operator.code(0),
        );
        request.credential = sized(request.credential, length);
        answers.push(console.finish(LOGIN, &[], &request).await);
    }
    let [Err(unreadable), Err(too_long), Ok(session)] = &answers[..] else {
        panic!("sign-in: {answers:?}");
    };
    assert_eq!(too_long, unreadable);

    // Adding a passkey spends a reauthentication, whose code works once: the
    // proofs are issued directly.
    let bearer = format!("Bearer {}", session.token);
    let headers = [("authorization", bearer.as_str())];
    let mut answers = Vec::new();
    for length in LENGTHS {
        let reauth = issue_token(
            &console.pool,
            operator.id,
            "reauth",
            Duration::minutes(5),
            None,
            None,
        );
        let reauth_token = reauth.await.unwrap().token;
        let path = "/admin-api/security-keys/add";
        let started: AdminSecurityKeyRegistrationResponse =
            post(&console.app, &format!("{path}/start"), &headers, &json!({})).await;
        let challenge = challenge(&started.public_key_credential_creation_options);
        let request = AdminSecurityKeyAddFinishRequest {
            flow_id: started.flow_id,
            credential: sized(
                console.passkey(operator.id).registration(&challenge),
                length,
            ),
            name: "Another passkey".to_owned(),
            reauth_token,
            reason: "For a test of the limit".to_owned(),
            confirmation: "ADD PASSKEY".to_owned(),
        };
        let path = format!("{path}/finish");
        answers.push(outcome(send(&console.app, &path, &headers, &request).await).await);
    }
    assert_eq!(answers, expected, "adding a passkey");
}
