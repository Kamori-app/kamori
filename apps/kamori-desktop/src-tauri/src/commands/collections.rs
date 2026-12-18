//! Server-backed security-space commands surfaced as collections in the desktop UI.

use kamori_crypto::{CryptoEngine, secret_vault};
use kamori_engine::catalog::{DeviceKeyPackage, wrap_recovery_space_key};
use kamori_engine::{LocalBridgeRunner, SpaceRecord};
use serde::Serialize;
use tauri::State;
use tracing::warn;
use uuid::Uuid;

use crate::{
    models::{CollectionSummary, UiError},
    state::{CollectionRecord, DesktopState},
};

use super::auth::no_device_identity;
use super::bridge::sync_runtime_tokens;
use super::common::{
    encode_msgpack, load_account_master_key_secure, load_device_secrets, no_account_master_key,
    to_ui_error,
};

#[derive(Serialize)]
struct SpaceMetadata<'a> {
    version: u8,
    kind: &'static str,
    name: &'a str,
}

#[derive(Serialize)]
struct CreateSpaceRequest {
    space_id: Uuid,
    #[serde(with = "serde_bytes")]
    encrypted_metadata: Vec<u8>,
    device_key_packages: Vec<DeviceKeyPackage>,
    #[serde(with = "serde_bytes")]
    encrypted_recovery_key_package: Vec<u8>,
}

/// Creates an encrypted security space and installs its key in the local bridge.
#[tauri::command]
pub async fn create_collection(
    state: State<'_, DesktopState>,
    name: String,
) -> Result<CollectionSummary, UiError> {
    create_space(state.inner(), name).await
}

pub(super) async fn create_space(
    state: &DesktopState,
    name: String,
) -> Result<CollectionSummary, UiError> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("collection name is required".to_string().into());
    }
    if name.chars().count() > 120 {
        return Err("collection name must not exceed 120 characters"
            .to_string()
            .into());
    }

    let session_ended = || {
        UiError::new(
            "session_ended",
            "sign in again before creating a collection",
        )
    };
    // Signed in means a runner: it sends, and replaces a refused token itself.
    let runner = state.require_runner().await.map_err(|_| session_ended())?;
    let base = state.cloud_base_url().await;
    let username = state.username().await.ok_or_else(session_ended)?;
    // Read, never created: an identity made here was never registered, and the edits
    // that the one before signed would stay unsent.
    let device = load_device_secrets(&base, &username)?.ok_or_else(no_device_identity)?;
    let space_id = Uuid::new_v4();
    let space_key = CryptoEngine::random_symmetric_key().0;
    let metadata = rmp_serde::to_vec_named(&SpaceMetadata {
        version: 1,
        kind: "pim",
        name: &name,
    })
    .map_err(to_ui_error)?;
    let encrypted_metadata = secret_vault::encrypt(&space_key, &metadata).map_err(to_ui_error)?;
    let encrypted_key =
        CryptoEngine::encrypt_group_key_for_peer(&space_key, &device.hpke_public_key)
            .map_err(to_ui_error)?;
    let encrypted_key_package = rmp_serde::to_vec_named(&encrypted_key).map_err(to_ui_error)?;
    let master_key =
        load_account_master_key_secure(&base, &username)?.ok_or_else(no_account_master_key)?;
    let encrypted_recovery_key_package =
        wrap_recovery_space_key(&master_key, &space_key).map_err(to_ui_error)?;
    let body = encode_msgpack(&CreateSpaceRequest {
        space_id,
        encrypted_metadata,
        device_key_packages: vec![DeviceKeyPackage {
            device_id: device.device_id,
            key_epoch: 1,
            encrypted_key_package,
        }],
        encrypted_recovery_key_package,
    })?;
    // A space created while the spaces are updated would be missing from an answer the
    // server gave before, and that answer would replace it.
    let _update = state.space_updates.lock().await;
    post_through(state, &runner, body).await?;
    #[cfg(test)]
    state.pause_before_space_commit().await;

    let id = space_id.to_string();
    let record = CollectionRecord {
        id: id.clone(),
        name: name.clone(),
        cmk: space_key,
        key_epoch: 1,
        sync_start_seq: 0,
        synced_items: 0,
        // Who creates a space owns it.
        read_only: false,
        unsnapshotted: false,
        unsnapshotted_too_large: false,
    };
    // Only while the runner is the live one: a sign-out meanwhile has erased the session,
    // and its next sign-in finds the space in the server's list.
    let bridge = state.bridge.lock().await;
    if !bridge
        .as_ref()
        .is_some_and(|live| live.same_instance(&runner))
    {
        return Err(session_ended());
    }
    state.upsert_collection(record.clone()).await;
    drop(bridge);
    let space = SpaceRecord {
        space_id,
        name: name.clone(),
        key_epoch: 1,
        cmk: space_key,
        sync_start_seq: 0,
        read_only: false,
    };
    if let Err(error) = runner.remember_space(space).await {
        // The space exists at the server: its key is used now, and the next update of
        // the spaces remembers it.
        warn!(%space_id, error = %format!("{error:#}"), "a new space could not be remembered yet");
        runner
            .register_collection_key_epoch(id.clone(), 1, space_key)
            .await;
    }

    Ok(CollectionSummary {
        id,
        name,
        synced_items: 0,
        unsnapshotted: false,
        unsnapshotted_too_large: false,
    })
}

/// The runner sends, and rotates the tokens itself; the keychain gets what it ends with.
async fn post_through(
    state: &DesktopState,
    runner: &LocalBridgeRunner,
    body: Vec<u8>,
) -> Result<(), UiError> {
    let posted = runner.cloud_post_msgpack("/spaces", body).await;
    // The runner may have rotated the tokens whatever came of the request.
    let stored = sync_runtime_tokens(state, runner).await;
    posted?;
    stored?;
    Ok(())
}

/// Lists all security spaces whose key is available on this device.
#[tauri::command]
pub async fn list_collections(
    state: State<'_, DesktopState>,
) -> Result<Vec<CollectionSummary>, String> {
    Ok(state.list_collections().await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_recovery_package_unwraps_on_second_device_with_account_identity_only() {
        let master_key = [31; 32];
        let space_key = [57; 32];
        let package = wrap_recovery_space_key(&master_key, &space_key).unwrap();
        let encrypted: kamori_crypto::EncryptedGroupKey =
            rmp_serde::from_slice(&package).expect("HPKE recovery package schema");
        assert_eq!(encrypted.version, 1);
        assert_eq!(encrypted.encapsulated_key.len(), 32);
        assert!(!encrypted.ciphertext.is_empty());
        let recovery = CryptoEngine::derive_account_recovery_keypair(&master_key);
        assert_eq!(
            CryptoEngine::decrypt_group_key_from_peer(&encrypted, &recovery.private_key).unwrap(),
            space_key
        );
        let other = CryptoEngine::derive_account_recovery_keypair(&[32; 32]);
        assert!(CryptoEngine::decrypt_group_key_from_peer(&encrypted, &other.private_key).is_err());
    }

    // --- Creating a space with a token that has expired. ---

    use super::super::common::{
        cache_key, device_secrets_stored, forget_device_secrets, load_or_create_device_secrets,
        load_refresh_token_secure, store_account_master_key_secure,
        store_refresh_credential_secure, store_session_username_secure,
    };
    use kamori_engine::RefreshCredentialStore;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// Answers `answer(path, authorization)` and records "path authorization".
    fn serve(
        answer: impl Fn(&str, &str) -> (&'static str, Vec<u8>) + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (recorded, answer) = (seen.clone(), Arc::new(answer));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (recorded, answer) = (recorded.clone(), answer.clone());
                std::thread::spawn(move || {
                    let mut bytes = Vec::new();
                    let mut buffer = [0; 4096];
                    let (headers, length) = loop {
                        let count = stream.read(&mut buffer).unwrap();
                        assert_ne!(count, 0);
                        bytes.extend_from_slice(&buffer[..count]);
                        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                            let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
                            let length = headers
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|value| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            break (headers, end + 4 + length);
                        }
                    };
                    while bytes.len() < length {
                        let count = stream.read(&mut buffer).unwrap();
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    let path = headers
                        .lines()
                        .next()
                        .unwrap()
                        .split(' ')
                        .nth(1)
                        .unwrap()
                        .to_string();
                    let authorization = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .starts_with("authorization:")
                                .then(|| line.split_once(':').unwrap().1.trim().to_string())
                        })
                        .unwrap_or_default();
                    recorded
                        .lock()
                        .unwrap()
                        .push(format!("{path} {authorization}"));
                    let (status, body) = answer(&path, &authorization);
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/msgpack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    stream.write_all(&body).unwrap();
                });
            }
        });
        (base, seen)
    }

    /// The body every Kamori error carries.
    fn kamori_error(code: &str) -> Vec<u8> {
        rmp_serde::to_vec_named(&serde_json::json!({
            "code": code, "message": "synthetic", "request_id": "r1",
        }))
        .unwrap()
    }

    /// A signed-in window: tokens `A0` and `T0` in memory, the keychain and the cache,
    /// and the runner of the session.
    async fn signed_in(base: &str) -> DesktopState {
        let state = DesktopState::for_tests(base);
        signed_in_with(&state, base).await;
        state
    }

    async fn signed_in_with(state: &DesktopState, base: &str) {
        std::fs::create_dir_all(state.cache_path().parent().unwrap()).unwrap();
        store_account_master_key_secure(base, "alice", &[21; 32]).unwrap();
        // The device identity that the sign-in registered.
        load_or_create_device_secrets(base, "alice").unwrap();
        let key = cache_key(state, true).unwrap().unwrap();
        let credentials = RefreshCredentialStore::start_session(
            state.cache_path(),
            key,
            base,
            "alice",
            "A0",
            "T0",
        )
        .unwrap();
        store_refresh_credential_secure(base, "T0", credentials.begin("T0").unwrap()).unwrap();
        store_session_username_secure(base, "alice").unwrap();
        state.set_username(Some("alice".into())).await;
        state
            .set_session_tokens(Some(("A0".into(), "T0".into())))
            .await;
        let config = kamori_engine::LocalBridgeConfig::new(state.cache_path(), base, "A0")
            .with_refresh_token("T0")
            .with_sqlite_key(key);
        *state.bridge.lock().await = Some(LocalBridgeRunner::new(config).unwrap());
    }

    #[tokio::test]
    async fn created_space_is_remembered() {
        let (base, _) = serve(|path, _| match path {
            "/spaces" => (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({})).unwrap(),
            ),
            _ => ("404 Not Found", Vec::new()),
        });
        let state = signed_in(&base).await;

        let space = create_space(&state, "Family".into()).await.unwrap();

        let runner = state.bridge.lock().await.clone().unwrap();
        let remembered = runner.remembered_spaces().await.unwrap();
        assert_eq!(remembered.len(), 1, "{remembered:?}");
        assert_eq!(remembered[0].space_id.to_string(), space.id);
        assert_eq!(remembered[0].name, "Family");
        assert_eq!(remembered[0].key_epoch, 1);
        // Who creates a space owns it.
        assert!(!remembered[0].read_only);
    }

    /// The keychain lost the identity during the session. A new one would not be
    /// registered, and the edits that the old one signed would never be sent.
    #[tokio::test]
    async fn creating_a_space_without_a_device_identity_creates_none() {
        let (base, seen) = serve(|_, _| {
            (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({})).unwrap(),
            )
        });
        let state = signed_in(&base).await;
        forget_device_secrets(&base, "alice");

        let error = create_space(&state, "Family".into()).await.unwrap_err();

        assert_eq!(error.code, "keychain_unavailable", "{error}");
        assert!(
            !device_secrets_stored(&base, "alice"),
            "a new device identity was created"
        );
        assert!(
            seen.lock().unwrap().is_empty(),
            "{:?}",
            seen.lock().unwrap()
        );
        assert!(state.list_collections().await.is_empty());
    }

    #[tokio::test]
    async fn creating_a_space_refreshes_an_expired_token() {
        let created = std::sync::atomic::AtomicBool::new(false);
        let (base, seen) = serve(move |path, authorization| match path {
            "/spaces" if authorization == "Bearer A0" => {
                ("401 Unauthorized", kamori_error("unauthenticated"))
            }
            "/spaces" => {
                created.store(true, std::sync::atomic::Ordering::SeqCst);
                (
                    "200 OK",
                    rmp_serde::to_vec_named(&serde_json::json!({})).unwrap(),
                )
            }
            "/auth/refresh" => (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({
                    "access_token": "A1", "username": "alice", "refresh_token": "T1",
                }))
                .unwrap(),
            ),
            _ => ("404 Not Found", Vec::new()),
        });
        let state = signed_in(&base).await;

        let space = create_space(&state, "Family".into()).await.unwrap();

        assert_eq!(space.name, "Family");
        assert_eq!(
            *seen.lock().unwrap(),
            ["/spaces Bearer A0", "/auth/refresh ", "/spaces Bearer A1"]
        );
        assert_eq!(state.require_access_token().await.unwrap(), "A1");
        assert_eq!(state.refresh_token().await.as_deref(), Some("T1"));
        assert_eq!(
            load_refresh_token_secure(&base).unwrap().as_deref(),
            Some("T1")
        );
        assert_eq!(state.list_collections().await.len(), 1);
    }

    #[tokio::test]
    async fn creating_a_space_reports_an_ended_session_and_a_failing_server() {
        let (base, seen) = serve(|path, _| match path {
            "/spaces" => ("401 Unauthorized", kamori_error("unauthenticated")),
            _ => ("401 Unauthorized", kamori_error("unauthenticated")),
        });
        let state = signed_in(&base).await;
        let error = create_space(&state, "Family".into()).await.unwrap_err();
        assert_eq!(error.code, "session_ended", "{error}");
        assert_eq!(seen.lock().unwrap().len(), 2, "{:?}", seen.lock().unwrap());
        assert!(state.list_collections().await.is_empty());

        let (base, _) = serve(|_, _| ("503 Service Unavailable", Vec::new()));
        let state = signed_in(&base).await;
        let error = create_space(&state, "Family".into()).await.unwrap_err();
        assert_eq!(error.code, "unavailable", "{error}");
    }

    #[tokio::test]
    async fn a_running_runner_rotates_the_token_and_the_keychain_follows() {
        let (base, seen) = serve(|path, authorization| match path {
            "/spaces" if authorization == "Bearer A0" => {
                ("401 Unauthorized", kamori_error("unauthenticated"))
            }
            "/spaces" => (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({})).unwrap(),
            ),
            "/auth/refresh" => (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({
                    "access_token": "A1", "username": "alice", "refresh_token": "T1",
                }))
                .unwrap(),
            ),
            _ => ("404 Not Found", Vec::new()),
        });
        let state = signed_in(&base).await;

        create_space(&state, "Family".into()).await.unwrap();

        // One rotation only: a second one with the same token would look like theft.
        let refreshes = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.starts_with("/auth/refresh"))
            .count();
        assert_eq!(refreshes, 1, "{:?}", seen.lock().unwrap());
        assert_eq!(state.require_access_token().await.unwrap(), "A1");
        assert_eq!(
            load_refresh_token_secure(&base).unwrap().as_deref(),
            Some("T1")
        );
    }

    #[tokio::test]
    async fn a_failed_keychain_write_after_the_rotation_keeps_the_new_tokens_in_memory() {
        let base_for_server = Arc::new(std::sync::OnceLock::<String>::new());
        let on_server = base_for_server.clone();
        let (base, _) = serve(move |path, authorization| match path {
            "/spaces" if authorization == "Bearer A0" => {
                ("401 Unauthorized", kamori_error("unauthenticated"))
            }
            "/auth/refresh" => {
                // The keychain fails at the next write, which is the one after the rotation.
                let entry =
                    super::super::common::refresh_token_entry(on_server.get().unwrap()).unwrap();
                let cred: &keyring_core::mock::Cred = entry.as_any().downcast_ref().unwrap();
                cred.set_error(keyring_core::Error::NoStorageAccess(Box::new(
                    std::io::Error::other("synthetic locked keychain"),
                )));
                (
                    "200 OK",
                    rmp_serde::to_vec_named(&serde_json::json!({
                        "access_token": "A1", "username": "alice", "refresh_token": "T1",
                    }))
                    .unwrap(),
                )
            }
            _ => (
                "200 OK",
                rmp_serde::to_vec_named(&serde_json::json!({})).unwrap(),
            ),
        });
        base_for_server.set(base.clone()).unwrap();
        let state = signed_in(&base).await;

        let error = create_space(&state, "Family".into()).await.unwrap_err();

        assert_eq!(error.code, "keychain_unavailable", "{error}");
        // The server and the cache have moved on: a sign-out must revoke this one.
        assert_eq!(state.refresh_token().await.as_deref(), Some("T1"));
        assert_eq!(state.require_access_token().await.unwrap(), "A1");
    }
}
