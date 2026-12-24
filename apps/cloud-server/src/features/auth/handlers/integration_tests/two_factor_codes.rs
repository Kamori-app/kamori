//! The second factor of a password sign-in and of a reauthentication: how many wrong
//! codes an account takes, what still works after them, and that a code works once.

use futures_util::future::join_all;

use super::*;
use crate::{
    features::auth::{
        dto::{
            PasskeyLoginFinishRequest, PasskeyLoginStartRequest, PasskeyLoginStartResponse,
            ReauthAction, ReauthFinishResponse, SigninTotpRequest, TotpDisableRequest,
        },
        repositories::{enable_totp_for_user_with_recovery_codes, upsert_owned_user_passkey},
        services::{self, support},
    },
    platform::{
        secret_box::encrypt_user_totp,
        security::auth::{TotpConfig, generate_totp_for_test, verify_totp},
        test_support::{software_authenticator::SoftwareAuthenticator, test_valkey_store},
    },
};

const PASSWORD: &str = "P@ssword123!";
const NEW_PASSWORD: &str = "New-P@ssword123!";
const WRONG: (StatusCode, &str) = (StatusCode::FORBIDDEN, "two_factor_code_wrong");
const USED: (StatusCode, &str) = (StatusCode::CONFLICT, "two_factor_code_used");
const BLOCKED: (StatusCode, &str) = (StatusCode::LOCKED, "two_factor_code_blocked");

/// Someone with TOTP, backup codes and an open session.
struct Person {
    id: Uuid,
    username: String,
    secret: String,
    backup_codes: Vec<String>,
    session: HeaderMap,
    refresh_token: String,
}

struct Answer {
    status: StatusCode,
    retry_after: Option<u64>,
    body: Vec<u8>,
}

impl Answer {
    async fn of(response: Response) -> Self {
        let (status, headers, body) = split_response(response).await;
        let retry_after = headers
            .get(header::RETRY_AFTER)
            .map(|value| value.to_str().unwrap().parse().unwrap());
        Self {
            status,
            retry_after,
            body,
        }
    }

    fn error(&self) -> ErrorResponse {
        decode_msgpack(&self.body)
    }

    #[track_caller]
    fn refused(&self, (status, code): (StatusCode, &str)) {
        assert_eq!((self.status, self.error().code.as_str()), (status, code));
    }

    #[track_caller]
    fn ok(&self) {
        assert_eq!(self.status, StatusCode::OK, "{:?}", self.error());
    }
}

async fn send<T: Serialize>(app: &TestApp, path: &str, request: &T, headers: &HeaderMap) -> Answer {
    Answer::of(post_msgpack(&app.app, path, request, headers).await).await
}

impl Person {
    async fn new(app: &TestApp) -> Self {
        Self::with_secret(app, support::generate_totp_manual_entry_key()).await
    }

    async fn with_secret(app: &TestApp, secret: String) -> Self {
        let username = format!("it-two-factor-{}", Uuid::new_v4());
        register_user(app, &username, PASSWORD).await;
        let signin = signin_user(app, &username, PASSWORD, SigninTransport::Body).await;
        let session = enroll_signin(app, &signin).await;
        let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
            .bind(&username)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
        let kek = &app.state.config.auth_totp_kek;
        let sealed = encrypt_user_totp(kek, &id.to_string(), &secret).unwrap();
        let backup = support::generate_account_recovery_code_batch();
        let rows: Vec<_> = backup
            .iter()
            .map(|(_, hash)| (Uuid::new_v4(), hash.clone()))
            .collect();
        let mut tx = app.state.pool.begin().await.unwrap();
        assert!(
            enable_totp_for_user_with_recovery_codes(&mut tx, id, &sealed, &rows)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
        Self {
            id,
            username,
            secret,
            backup_codes: backup.into_iter().map(|(code, _)| code).collect(),
            session,
            refresh_token: signin.refresh_token.unwrap(),
        }
    }

    /// The code of the current 30 seconds, or of `later` steps after them. The server
    /// takes the next step's code already.
    fn code(&self, later: i64) -> String {
        let at = time::OffsetDateTime::now_utc() + time::Duration::seconds(30 * later);
        generate_totp_for_test(&self.secret, at)
    }

    /// A code that is wrong now and stays wrong for the length of a test.
    fn wrong_code(&self) -> String {
        let now = time::OffsetDateTime::now_utc();
        (0..)
            .map(|candidate| format!("{candidate:06}"))
            .find(|candidate| {
                [-90, 0, 90].iter().all(|seconds| {
                    let at = now + time::Duration::seconds(*seconds);
                    !verify_totp(&self.secret, candidate, at, TotpConfig::default()).unwrap()
                })
            })
            .unwrap()
    }

    /// A sign-in that sends the code along with the password.
    async fn sign_in_with(&self, app: &TestApp, password: &str, code: &str) -> Answer {
        let mut request = pending_signin(app, &self.username, password).await;
        request.totp_code = Some(code.to_string());
        send(app, "/auth/signin/finish", &request, &HeaderMap::new()).await
    }

    /// The same, `count` times at once. Only the last step is: the client's half of the
    /// password proof is too slow in a test for the time limit of Valkey.
    async fn sign_in_at_once(&self, app: &TestApp, count: usize, code: &str) -> Vec<StatusCode> {
        let mut requests = Vec::new();
        for _ in 0..count {
            let mut request = pending_signin(app, &self.username, PASSWORD).await;
            request.totp_code = Some(code.to_string());
            requests.push(request);
        }
        let none = HeaderMap::new();
        let sent = requests
            .iter()
            .map(|request| send(app, "/auth/signin/finish", request, &none));
        let answers = join_all(sent).await;
        answers.into_iter().map(|answer| answer.status).collect()
    }

    async fn sign_in(&self, app: &TestApp, code: &str) -> Answer {
        self.sign_in_with(app, PASSWORD, code).await
    }

    /// The first step of a sign-in in two steps: the password alone.
    async fn password_step(&self, app: &TestApp) -> String {
        let request = pending_signin(app, &self.username, PASSWORD).await;
        let answer = send(app, "/auth/signin/finish", &request, &HeaderMap::new()).await;
        answer.ok();
        let response: SigninFinishResponse = decode_msgpack(&answer.body);
        response.totp_continuation_token.unwrap()
    }

    async fn code_step(&self, app: &TestApp, continuation: &str, code: &str) -> Answer {
        let request = SigninTotpRequest {
            continuation_token: continuation.to_string(),
            totp_code: code.to_string(),
        };
        send(app, "/auth/signin/totp", &request, &HeaderMap::new()).await
    }

    async fn reauth(&self, app: &TestApp, code: &str) -> Answer {
        let action = ReauthAction::SecuritySettings;
        let mut request = pending_reauth(app, &self.session, PASSWORD, action).await;
        request.totp_code = Some(code.to_string());
        send(app, "/auth/reauth/finish", &request, &self.session).await
    }

    async fn disable_totp(&self, app: &TestApp, reauthenticated: &Answer, code: &str) -> Answer {
        reauthenticated.ok();
        let proof: ReauthFinishResponse = decode_msgpack(&reauthenticated.body);
        let request = TotpDisableRequest {
            reauth_token: proof.reauth_token,
            code: Some(code.to_string()),
        };
        send(app, "/auth/totp/disable", &request, &self.session).await
    }

    async fn block(&self, app: &TestApp) {
        for _ in 0..10 {
            self.sign_in(app, &self.wrong_code()).await.refused(WRONG);
        }
    }
}

#[tokio::test]
async fn ten_wrong_codes_block_the_codes_of_the_account_for_an_hour() {
    let app = setup_test_app().await;
    let (person, other) = (Person::new(&app).await, Person::new(&app).await);
    let wrong = person.wrong_code();
    let proof = person.reauth(&app, &person.backup_codes[0]).await;
    // One count for both ways to sign in, another for whatever an open session asks.
    for _ in 0..5 {
        person.sign_in(&app, &wrong).await.refused(WRONG);
        let continuation = person.password_step(&app).await;
        let answer = person.code_step(&app, &continuation, &wrong).await;
        answer.refused(WRONG);
    }
    for _ in 0..10 {
        person.reauth(&app, &wrong).await.refused(WRONG);
    }

    let right = person.code(0);
    let continuation = person.password_step(&app).await;
    for answer in [
        person.sign_in(&app, &right).await,
        person.code_step(&app, &continuation, &right).await,
        person.reauth(&app, &right).await,
        person.disable_totp(&app, &proof, &right).await,
    ] {
        answer.refused(BLOCKED);
        let wait = answer.retry_after.expect("Retry-After");
        assert!((3_500..=3_600).contains(&wait), "{wait}");
        let message = answer.error().message;
        assert!(message.contains("60 min"), "{message}");
        assert!(message.contains("backup code"), "{message}");
    }
    other.sign_in(&app, &other.code(0)).await.ok();
    app.shutdown().await;
}

/// Someone who knows only the password cannot keep the owner from changing it.
#[tokio::test]
async fn an_open_session_takes_codes_while_those_of_the_sign_in_are_blocked() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    person.block(&app).await;
    person.reauth(&app, &person.code(0)).await.ok();
    // Nor does the owner's code give the other one new attempts.
    person.sign_in(&app, &person.code(1)).await.refused(BLOCKED);
    app.shutdown().await;
}

#[tokio::test]
async fn an_accepted_code_starts_the_count_over() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    let wrong = person.wrong_code();
    for right in [person.code(0), person.code(1)] {
        for _ in 0..9 {
            person.sign_in(&app, &wrong).await.refused(WRONG);
        }
        person.sign_in(&app, &right).await.ok();
    }
    app.shutdown().await;
}

#[tokio::test]
async fn a_code_counts_only_after_the_right_password() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    for _ in 0..11 {
        let mut request = pending_signin(&app, &person.username, PASSWORD).await;
        request.opaque_finish_request[0] ^= 1;
        request.totp_code = Some(person.wrong_code());
        let answer = send(&app, "/auth/signin/finish", &request, &HeaderMap::new()).await;
        answer.refused((StatusCode::UNAUTHORIZED, "unauthenticated"));
    }
    person.sign_in(&app, &person.code(0)).await.ok();
    app.shutdown().await;
}

#[tokio::test]
async fn a_backup_code_passes_while_the_codes_are_blocked() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    person.block(&app).await;
    let [first, second, third, ..] = person.backup_codes.as_slice() else {
        panic!("backup codes");
    };
    person.sign_in(&app, first).await.ok();
    person.sign_in(&app, first).await.refused(WRONG);
    let continuation = person.password_step(&app).await;
    person.code_step(&app, &continuation, second).await.ok();
    // A backup code opens the settings, and still nobody gets to guess codes there.
    for _ in 0..10 {
        let wrong = person.wrong_code();
        person.reauth(&app, &wrong).await.refused(WRONG);
    }
    let reauthenticated = person.reauth(&app, third).await;
    let answer = person
        .disable_totp(&app, &reauthenticated, &person.code(0))
        .await;
    answer.refused(BLOCKED);
    person.sign_in(&app, &person.code(0)).await.refused(BLOCKED);
    app.shutdown().await;
}

#[tokio::test]
async fn wrong_backup_codes_take_no_attempts_from_the_codes() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    for _ in 0..11 {
        let answer = person.sign_in(&app, "ABCD-EFGH-IJKL-MNOP").await;
        answer.refused(WRONG);
    }
    person.sign_in(&app, &person.code(0)).await.ok();
    app.shutdown().await;
}

/// 80 random bits need no longer limit than the one per minute, which counts the
/// account and not the address.
#[tokio::test]
async fn backup_codes_are_guessed_no_faster_than_the_limit_per_minute() {
    let mut app = setup_test_app().await;
    let person = Person::new(&app).await;
    app.state.config.auth_rate_limit_per_minute = 7;
    let mut statuses = Vec::new();
    for _ in 0..2 {
        let continuation = person.password_step(&app).await;
        for _ in 0..4 {
            let request = SigninTotpRequest {
                continuation_token: continuation.clone(),
                totp_code: "ABCD-EFGH-IJKL-MNOP".into(),
            };
            // Past the router, which also counts the address.
            let answer = services::signin_totp(&app.state, &HeaderMap::new(), request).await;
            statuses.push(answer.unwrap_err().0);
        }
    }
    let mut expected = vec![StatusCode::FORBIDDEN; 7];
    expected.push(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(statuses, expected);
    app.shutdown().await;
}

#[tokio::test]
async fn a_passkey_and_open_sessions_work_while_the_codes_are_blocked() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    let config = &app.state.config;
    let authenticator = SoftwareAuthenticator::new(
        person.id,
        &config.webauthn_rp_id,
        &config.webauthn_rp_origin,
    );
    add_passkey(&app, &person, &authenticator).await;
    person.block(&app).await;

    let none = HeaderMap::new();
    let start = PasskeyLoginStartRequest {};
    let answer = send(&app, "/auth/passkey/login/start", &start, &none).await;
    let started: PasskeyLoginStartResponse = decode_msgpack(&answer.body);
    let finish = PasskeyLoginFinishRequest {
        flow_id: started.flow_id,
        credential: authenticator.assertion(&started.challenge, 1),
    };
    let answer = send(&app, "/auth/passkey/login/finish", &finish, &none).await;
    answer.ok();

    let access_token = person.session[header::AUTHORIZATION].to_str().unwrap();
    let access_token = access_token.trim_start_matches("Bearer ");
    assert_eq!(
        list_sessions_status(&app, access_token).await,
        StatusCode::OK
    );
    assert_eq!(
        refresh_status(&app, &person.refresh_token).await,
        StatusCode::OK
    );
    app.shutdown().await;
}

async fn add_passkey(app: &TestApp, person: &Person, authenticator: &SoftwareAuthenticator) {
    let (flow, name) = (Uuid::new_v4(), &person.username);
    let passkeys = &app.state.passkeys;
    let started = passkeys
        .start_registration(flow, person.id, name, name)
        .await
        .unwrap();
    let credential = serde_json::from_slice(&authenticator.registration(&started.challenge));
    let passkey = passkeys
        .finish_registration(flow, person.id, credential.unwrap())
        .await
        .unwrap();
    let encoded = crate::platform::security::passkey::encode_passkey(&passkey).unwrap();
    let mut tx = app.state.pool.begin().await.unwrap();
    upsert_owned_user_passkey(&mut tx, person.id, passkey.cred_id(), &encoded, &[17; 49])
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// The thief no longer knows the password, so the owner does not wait for the block.
#[tokio::test]
async fn a_new_password_starts_the_count_over() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    person.block(&app).await;
    person.sign_in(&app, &person.code(0)).await.refused(BLOCKED);
    reset_deferred_account(&app, &person.username, false).await;
    let answer = person
        .sign_in_with(&app, NEW_PASSWORD, &person.code(0))
        .await;
    answer.ok();
    app.shutdown().await;
}

#[tokio::test]
async fn wrong_codes_sent_at_once_share_the_ten_attempts() {
    let mut app = setup_test_app().await;
    app.state.state_store = Arc::new(test_valkey_store());
    app.app = build_router(app.state.clone()).unwrap();
    let person = Person::new(&app).await;
    let statuses = person.sign_in_at_once(&app, 30, &person.wrong_code()).await;
    let with = |status| statuses.iter().filter(|sent| **sent == status).count();
    assert_eq!((with(WRONG.0), with(BLOCKED.0)), (10, 20), "{statuses:?}");
    app.shutdown().await;
}

#[tokio::test]
async fn a_code_signs_in_or_reauthenticates_once() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    // The same secret, so the same codes: a used one is used for its account only.
    let other = Person::with_secret(&app, person.secret.clone()).await;
    let (code, next) = (person.code(0), person.code(1));
    person.sign_in(&app, &code).await.ok();
    let continuation = person.password_step(&app).await;
    for answer in [
        person.sign_in(&app, &code).await,
        person.code_step(&app, &continuation, &code).await,
        person.reauth(&app, &code).await,
    ] {
        answer.refused(USED);
    }
    person.reauth(&app, &next).await.ok();
    let answer = person.code_step(&app, &continuation, &next).await;
    answer.refused(USED);
    other.sign_in(&app, &code).await.ok();
    app.shutdown().await;
}

/// The settings page of the web app sends one code to both.
#[tokio::test]
async fn one_code_reauthenticates_and_turns_totp_off() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    let code = person.code(0);
    let reauthenticated = person.reauth(&app, &code).await;
    let answer = person.disable_totp(&app, &reauthenticated, &code).await;
    answer.ok();
    signin_user(&app, &person.username, PASSWORD, SigninTransport::Body).await;
    app.shutdown().await;
}

#[tokio::test]
async fn one_code_sent_at_once_signs_in_once() {
    let mut app = setup_test_app().await;
    app.state.state_store = Arc::new(test_valkey_store());
    app.app = build_router(app.state.clone()).unwrap();
    let person = Person::new(&app).await;
    let statuses = person.sign_in_at_once(&app, 8, &person.code(0)).await;
    let with = |status| statuses.iter().filter(|sent| **sent == status).count();
    assert_eq!((with(StatusCode::OK), with(USED.0)), (1, 7), "{statuses:?}");
    app.shutdown().await;
}

/// The server took the code, and its answer never arrived.
#[tokio::test]
async fn a_sign_in_repeated_after_a_lost_answer_needs_the_next_code() {
    let app = setup_test_app().await;
    let person = Person::new(&app).await;
    let (code, next) = (person.code(0), person.code(1));
    let continuation = person.password_step(&app).await;
    person.code_step(&app, &continuation, &code).await.ok();
    let repeated = person.code_step(&app, &continuation, &code).await;
    repeated.refused((StatusCode::UNAUTHORIZED, "unauthenticated"));
    let continuation = person.password_step(&app).await;
    let answer = person.code_step(&app, &continuation, &code).await;
    answer.refused(USED);
    person.code_step(&app, &continuation, &next).await.ok();
    app.shutdown().await;
}
