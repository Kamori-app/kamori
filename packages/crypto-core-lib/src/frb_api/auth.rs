use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
use rand_core::OsRng;
use zeroize::Zeroize;

use super::MobileOpaqueSuite;
use super::{
    state::{
        MOBILE_PENDING_TOTP_LOGIN, MOBILE_REFRESH_ROTATION_REQUEST_ID, MOBILE_REFRESH_TOKEN,
        MobilePendingTotpLogin, import_mobile_refresh_credential, set_mobile_refresh_token,
    },
    transport::{
        MSGPACK_CONTENT_TYPE, decode_msgpack, encode_msgpack, endpoint, mobile_http_client,
    },
    types::{
        MobileLoginResult, MobileLogoutRequest, MobileLogoutResponse, MobileSigninFinishRequest,
        MobileSigninFinishResponse, MobileSigninStartRequest, MobileSigninStartResponse,
        MobileSigninTotpRequest,
    },
};
use crate::account_keys;
use crate::local_bridge_runner::cloud::{
    CloudError, check_response, decode_msgpack as decode_msgpack_typed,
};

async fn execute_mobile_opaque_login_round(
    cloud_base_url: &str,
    username: &str,
    password: &str,
    totp_code: Option<String>,
) -> Result<MobileLoginResult, String> {
    let http = mobile_http_client()?;
    let code = totp_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty());
    // Cloned in its own statement: locked inside the `if let`, the guard would live
    // through the request and deadlock with `finish_mobile_login`. It holds the
    // export key, so it is copied only when there is a code to use it with.
    let pending = match code {
        Some(_) => MOBILE_PENDING_TOTP_LOGIN.lock().await.clone(),
        None => None,
    };
    if let (Some(code), Some(pending)) = (code, pending) {
        if pending.username != username {
            return Err("pending TOTP continuation belongs to another account".to_string());
        }
        let response = http
            .post(endpoint(cloud_base_url, "/auth/signin/totp"))
            .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
            .body(encode_msgpack(&MobileSigninTotpRequest {
                continuation_token: pending.continuation_token,
                totp_code: code.to_string(),
            })?)
            .send()
            .await
            .map_err(|error| error.to_string())?
            .error_for_status()
            .map_err(|error| error.to_string())?;
        let response: MobileSigninFinishResponse = decode_msgpack(response).await?;
        return finish_mobile_login(username, response, pending.export_key).await;
    }

    let mut rng = OsRng;
    let start = ClientLogin::<MobileOpaqueSuite>::start(&mut rng, password.as_bytes())
        .map_err(|error| format!("opaque client start failed: {error:?}"))?;

    let signin_start_request = MobileSigninStartRequest {
        username: username.to_string(),
        opaque_start_request: start.message.serialize().to_vec(),
    };
    let signin_start_body = encode_msgpack(&signin_start_request)?;
    let signin_start_response = http
        .post(endpoint(cloud_base_url, "/auth/signin/start"))
        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
        .body(signin_start_body)
        .send()
        .await
        .map_err(|error| error.to_string())?
        .error_for_status()
        .map_err(|error| error.to_string())?;
    let signin_start_response: MobileSigninStartResponse =
        decode_msgpack(signin_start_response).await?;

    let credential_response = CredentialResponse::<MobileOpaqueSuite>::deserialize(
        &signin_start_response.opaque_server_message,
    )
    .map_err(|error| format!("opaque server response decode failed: {error:?}"))?;

    let finish = start
        .state
        .finish(
            &mut rng,
            password.as_bytes(),
            credential_response,
            ClientLoginFinishParameters::default(),
        )
        .map_err(|error| format!("opaque client finish failed: {error:?}"))?;

    let signin_finish_request = MobileSigninFinishRequest {
        username: username.to_string(),
        opaque_flow_id: signin_start_response.opaque_flow_id,
        opaque_finish_request: finish.message.serialize().to_vec(),
        totp_code,
    };
    let signin_finish_body = encode_msgpack(&signin_finish_request)?;
    let response = http
        .post(endpoint(cloud_base_url, "/auth/signin/finish"))
        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
        .body(signin_finish_body)
        .send()
        .await
        .map_err(|error| error.to_string())?
        .error_for_status()
        .map_err(|error| error.to_string())?;
    let response: MobileSigninFinishResponse = decode_msgpack(response).await?;

    if let Some(continuation_token) = response.totp_continuation_token.clone() {
        *MOBILE_PENDING_TOTP_LOGIN.lock().await = Some(MobilePendingTotpLogin {
            username: username.to_string(),
            continuation_token,
            export_key: finish.export_key.as_slice().to_vec(),
        });
    }

    finish_mobile_login(username, response, finish.export_key.as_slice().to_vec()).await
}

async fn finish_mobile_login(
    username: &str,
    response: MobileSigninFinishResponse,
    export_key: Vec<u8>,
) -> Result<MobileLoginResult, String> {
    let account_master_key = if response.access_token.is_some() {
        Some(
            account_keys::unwrap(&export_key, &response.encrypted_master_key)
                .map_err(|error| format!("failed to unlock account master key: {error}"))?,
        )
    } else {
        None
    };

    if response.access_token.is_some() {
        let mut live = super::state::MOBILE_RUNNER.lock().await;
        super::state::retire_runner(&mut live).await;
        super::state::MOBILE_BRIDGE_RUNTIME.lock().await.last_config = None;
        set_mobile_refresh_token(response.refresh_token.clone()).await;
        drop(live);
        *MOBILE_PENDING_TOTP_LOGIN.lock().await = None;
    }

    Ok(MobileLoginResult {
        username: response.access_token.as_ref().map(|_| username.to_string()),
        access_token: response.access_token,
        totp_continuation_token: response.totp_continuation_token,
        device_enrollment_token: response.device_enrollment_token,
        totp_verified: response.totp_verified,
        account_master_key,
    })
}

pub(super) async fn mobile_password_login_impl(
    cloud_base_url: String,
    username: String,
    password: String,
    totp_code: Option<String>,
) -> Result<MobileLoginResult, String> {
    let cloud_base_url = crate::local_bridge_runner::normalize_cloud_base_url(&cloud_base_url)
        .map_err(|error| error.to_string())?;
    let username = username.trim().to_string();
    if username.is_empty() {
        return Err("username is required".to_string());
    }
    if password.is_empty() {
        return Err("password is required".to_string());
    }

    execute_mobile_opaque_login_round(&cloud_base_url, &username, &password, totp_code).await
}

pub(super) async fn mobile_import_refresh_token_impl(
    refresh_token: String,
    rotation_request_id: String,
) -> Result<(), String> {
    let refresh_token = refresh_token.trim().to_string();
    if refresh_token.is_empty() {
        return Err("refresh token is required".to_string());
    }
    let rotation_request_id = uuid::Uuid::parse_str(rotation_request_id.trim())
        .map_err(|error| format!("invalid refresh rotation request id: {error}"))?;
    let _lease = super::state::MOBILE_RUNTIME_LEASE.lock().await;
    let mut live = super::state::MOBILE_RUNNER.lock().await;
    // The app imports before most operations. The OS copy may be one rotation
    // behind and its attempt id may be stale, so a runner of that line decides.
    if let Some(runner) = live.as_ref()
        && runner
            .continues_from(&refresh_token)
            .await
            .map_err(|error| error.to_string())?
    {
        if !runner.is_stopped() {
            return super::state::copy_runner_credentials(runner).await;
        }
        // Signing out stopped the runner and then failed. The session goes on with a new
        // one, which takes the pair and the attempt from the cache.
        live.take();
        return super::bridge::ensure_runner(&mut live).await.map(drop);
    }
    super::state::retire_runner(&mut live).await;
    import_mobile_refresh_credential(refresh_token, rotation_request_id).await;
    if super::state::MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .is_some()
    {
        super::bridge::ensure_runner(&mut live).await?;
    }
    Ok(())
}

/// Sending replaces the token in the runner only. The copy is brought up to date here,
/// where the caller holds the session, so that the id exported next belongs to it.
pub(super) async fn mobile_export_refresh_token_impl() -> Result<Option<String>, String> {
    super::bridge::persist_runner_refresh_token().await?;
    Ok(MOBILE_REFRESH_TOKEN.lock().await.clone())
}

pub(super) async fn mobile_export_refresh_rotation_request_id_impl() -> Option<String> {
    MOBILE_REFRESH_ROTATION_REQUEST_ID
        .lock()
        .await
        .map(|value| value.to_string())
}

pub(super) async fn mobile_clear_refresh_token_impl() {
    let _lease = super::state::MOBILE_RUNTIME_LEASE.lock().await;
    if let Some(mut key) = super::state::MOBILE_ACCOUNT_MASTER_KEY.lock().await.take() {
        key.fill(0);
    }
    let mut collection_keys = super::state::MOBILE_COLLECTION_KEYS.lock().await;
    for (_, (_, mut key)) in collection_keys.drain() {
        key.zeroize();
    }
    drop(collection_keys);
    super::state::MOBILE_SYNC_STARTS.lock().await.clear();
    if let Some(mut device) = super::state::MOBILE_DEVICE_SECRETS.lock().await.take() {
        device.device_id.zeroize();
        device.signing_private_key.zeroize();
        device.hpke_private_key.zeroize();
        device.hpke_public_key.zeroize();
    }
    if let Some(mut pending) = MOBILE_PENDING_TOTP_LOGIN.lock().await.take() {
        pending.username.zeroize();
        pending.continuation_token.zeroize();
        pending.export_key.zeroize();
    }
    if let Err(error) = super::state::clear_mobile_runtime().await {
        tracing::warn!(%error, "failed to clear persisted mobile runtime credentials");
    }
}

pub(super) async fn mobile_revoke_refresh_session_impl(
    cloud_base_url: String,
    refresh_token: String,
) -> Result<bool, String> {
    let cloud_base_url = crate::local_bridge_runner::normalize_cloud_base_url(&cloud_base_url)
        .map_err(|error| error.to_string())?;
    let mut refresh_token = refresh_token.trim().to_owned();
    if refresh_token.is_empty() {
        return Err("refresh token is required".to_string());
    }
    // The server ends only the session of exactly this token, and sending may just have
    // replaced it. The runner stays, because signing out erases what it has stored.
    if let Some(runner) = super::state::MOBILE_RUNNER.lock().await.as_ref()
        && runner
            .continues_from(&refresh_token)
            .await
            .map_err(|error| error.to_string())?
    {
        runner.stop_sending().await;
        if let Some(current) = runner.current_refresh_token().await {
            refresh_token = current;
        }
        // For the caller, who remembers the token if the server cannot be reached. Its
        // attempt may have been sent already, so the id comes from the cache.
        set_mobile_refresh_token(Some(refresh_token.clone())).await;
        super::bridge::recover_credentials().await?;
    }
    let response = mobile_http_client()?
        .post(endpoint(&cloud_base_url, "/auth/logout"))
        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
        .body(encode_msgpack(&MobileLogoutRequest {
            refresh_token: Some(refresh_token),
        })?)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    // Kamori's 401: the session is over already, so the sign-out is complete. Anything
    // else that is no answer (no connection, a 5xx, a proxy's page) leaves the session
    // possibly live on the server: the caller keeps it queued and says so.
    let response = match check_response(response).await {
        Ok(response) => response,
        Err(CloudError::SessionEnded) => return Ok(false),
        Err(error) => return Err(format!("{status}: {error}")),
    };
    Ok(decode_msgpack_typed::<MobileLogoutResponse>(response)
        .await
        .map_err(|error| error.to_string())?
        .revoked)
}

#[cfg(test)]
mod logout_tests {
    use super::mobile_revoke_refresh_session_impl;
    use crate::local_bridge_runner::cloud::test_server::{Reply, Server};

    async fn lease() -> crate::frb_generated::RustOpaque<super::super::MobileSessionLease> {
        let lease = super::super::mobile_new_session_lease();
        super::super::mobile_acquire_session_lease(lease.clone()).await;
        lease
    }

    async fn sign_out(reply: Reply) -> Result<bool, String> {
        let server = Server::start(move |_| reply.clone());
        mobile_revoke_refresh_session_impl(server.endpoint.clone(), "T9".into()).await
    }

    /// Kamori's 401 says the session is over already: there is nothing left to end.
    #[tokio::test]
    async fn logout_401_counts_as_logged_out() {
        let _lease = lease().await;
        assert_eq!(
            sign_out(Reply::kamori_error(401, "unauthenticated")).await,
            Ok(false)
        );
        let revoked = Reply::msgpack(200, &serde_json::json!({"revoked": true}));
        assert_eq!(sign_out(revoked).await, Ok(true));
    }

    /// Without the server's answer the session may still be live there: the app signs
    /// out on the phone and says that the server did not confirm it.
    #[tokio::test]
    async fn a_failed_logout_is_not_reported_as_confirmed() {
        let _lease = lease().await;
        let failures = [
            Reply::kamori_error(503, "server_busy").header("Retry-After", "5"),
            Reply::kamori_error(500, "internal"),
            Reply::new(502, "text/html", b"<html>bad gateway</html>".to_vec()),
            // A proxy's 401 is not the server's.
            Reply::new(401, "text/html", b"<html>sign in to the wifi</html>".to_vec()),
            Reply::new(200, "text/html", b"<html>portal</html>".to_vec()),
        ];
        for reply in failures {
            let status = reply.status;
            assert!(sign_out(reply).await.is_err(), "{status}");
        }
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        assert!(
            mobile_revoke_refresh_session_impl(closed, "T9".into())
                .await
                .is_err()
        );
    }
}
