//! How long a passkey response the account's routes read.

use super::*;
use crate::{
    features::auth::dto::{
        PasskeyAddFinishRequest, PasskeyAddStartRequest, PasskeyAddStartResponse,
        PasskeyLoginFinishRequest, PasskeyLoginStartRequest, PasskeyLoginStartResponse,
        ReauthAction,
    },
    platform::{
        security::passkey::CREDENTIAL_MAX_BYTES,
        test_support::{
            allocation::peak_of,
            software_authenticator::{SoftwareAuthenticator, padded},
        },
    },
};

const PASSWORD: &str = "P@ssword123!";

/// The status, and the code and text of a refusal.
async fn send<T: Serialize>(
    app: &TestApp,
    path: &str,
    request: &T,
    headers: &HeaderMap,
) -> (StatusCode, Option<(String, String)>) {
    let response = post_msgpack(&app.app, path, request, headers).await;
    let (status, _, body) = split_response(response).await;
    let refusal = (!status.is_success()).then(|| {
        let error: ErrorResponse = decode_msgpack(&body);
        (error.code, error.message)
    });
    (status, refusal)
}

fn unreadable() -> (StatusCode, Option<(String, String)>) {
    let refusal = ("invalid_request".into(), "invalid credential".into());
    (StatusCode::BAD_REQUEST, Some(refusal))
}

#[tokio::test]
async fn a_passkey_response_over_the_limit_is_refused_as_an_unreadable_one() {
    let app = setup_test_app().await;
    let username = format!("it-passkey-length-{}", Uuid::new_v4());
    register_user(&app, &username, PASSWORD).await;
    let signin = signin_user(&app, &username, PASSWORD, SigninTransport::Body).await;
    let session = enroll_signin(&app, &signin).await;
    let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(&username)
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    let config = &app.state.config;
    let (rp_id, origin) = (&config.webauthn_rp_id, &config.webauthn_rp_origin);
    let passkey = SoftwareAuthenticator::new(user_id, rp_id, origin);

    let accepted = (StatusCode::OK, None);
    for (length, expected) in [
        (None, unreadable()),
        (Some(CREDENTIAL_MAX_BYTES + 1), unreadable()),
        (Some(CREDENTIAL_MAX_BYTES), accepted.clone()),
    ] {
        let action = ReauthAction::SecuritySettings;
        let reauth_token = reauth_proof(&app, &session, PASSWORD, action).await;
        let start = PasskeyAddStartRequest { reauth_token };
        let response = post_msgpack(&app.app, "/auth/passkey/add/start", &start, &session).await;
        let (_, _, body) = split_response(response).await;
        let started: PasskeyAddStartResponse = decode_msgpack(&body);
        let finish = PasskeyAddFinishRequest {
            flow_id: started.flow_id,
            credential: length.map_or(b"{}".to_vec(), |length| {
                padded(passkey.registration(&started.challenge), length)
            }),
            encrypted_name: vec![17; 49],
        };
        let answer = send(&app, "/auth/passkey/add/finish", &finish, &session).await;
        assert_eq!(answer, expected, "adding, {length:?}");
    }

    let none = HeaderMap::new();
    for (length, expected) in [
        (None, unreadable()),
        (Some(CREDENTIAL_MAX_BYTES + 1), unreadable()),
        (Some(CREDENTIAL_MAX_BYTES), accepted),
    ] {
        let start = PasskeyLoginStartRequest {};
        let response = post_msgpack(&app.app, "/auth/passkey/login/start", &start, &none).await;
        let (_, _, body) = split_response(response).await;
        let started: PasskeyLoginStartResponse = decode_msgpack(&body);
        let finish = PasskeyLoginFinishRequest {
            flow_id: started.flow_id,
            credential: length.map_or(b"{}".to_vec(), |length| {
                padded(passkey.assertion(&started.challenge, 1), length)
            }),
        };
        let answer = send(&app, "/auth/passkey/login/finish", &finish, &none).await;
        assert_eq!(answer, expected, "signing in, {length:?}");
    }
    app.shutdown().await;
}

/// Anyone may send this, and serde_json's error quotes a string six times as long.
#[tokio::test]
async fn a_long_passkey_response_is_not_copied_into_an_error() {
    const LONG: usize = 1024 * 1024;
    let app = setup_test_app().await;
    let mut credential = vec![0x7f; LONG];
    credential[0] = b'"';
    credential[LONG - 1] = b'"';
    let finish = PasskeyLoginFinishRequest {
        flow_id: Uuid::new_v4(),
        credential,
    };
    let none = HeaderMap::new();
    let sent = send(&app, "/auth/passkey/login/finish", &finish, &none);
    let (answer, peak) = peak_of(sent).await;
    assert_eq!(answer, unreadable());
    // The body, which grows as the test encodes it, and the credential read from it.
    assert!(peak < 5 * LONG, "{peak} bytes");
    app.shutdown().await;
}
