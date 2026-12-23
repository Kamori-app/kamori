//! Shared command helpers and request payload models.
use crate::{models::UiError, state::DesktopState};
use kamori_engine::{CacheKey, CacheOpenError, LocalBridgeConfig, send_checked};
use keyring_core::{Entry, Error as KeyringError};
use opaque_ke::{
    Ristretto255, argon2::Argon2, ciphersuite::CipherSuite, key_exchange::tripledh::TripleDh,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use sha2_opaque::Sha512;
use std::{path::Path, sync::LazyLock};
use tauri::{AppHandle, Manager};
use tracing::warn;
use uuid::Uuid;

/// Main window label used by runtime and tray interactions.
pub(super) const MAIN_WINDOW_LABEL: &str = "main";
/// Stable tray icon id for create/remove operations.
pub(super) const MAIN_TRAY_ID: &str = "main-tray";
/// MessagePack media type used by cloud API calls.
pub(super) const MSGPACK_CONTENT_TYPE: &str = "application/msgpack";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct DesktopDeviceSecrets {
    pub(super) device_id: Uuid,
    pub(super) signing_private_key: [u8; 32],
    pub(super) hpke_private_key: [u8; 32],
    pub(super) hpke_public_key: [u8; 32],
}

impl DesktopDeviceSecrets {
    pub(super) fn signing_public_key(&self) -> [u8; 32] {
        *ed25519_dalek::SigningKey::from_bytes(&self.signing_private_key)
            .verifying_key()
            .as_bytes()
    }

    pub(super) fn bridge_identity(&self) -> kamori_engine::LocalDeviceIdentity {
        kamori_engine::LocalDeviceIdentity {
            device_id: self.device_id,
            signing_private_key: self.signing_private_key,
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct OpaqueSigninStartRequest {
    pub(super) username: String,
    #[serde(with = "serde_bytes")]
    pub(super) opaque_start_request: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub(super) struct OpaqueSigninFinishRequest {
    pub(super) username: String,
    pub(super) opaque_flow_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub(super) opaque_finish_request: Vec<u8>,
    pub(super) totp_code: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct SigninTotpRequest {
    pub(super) continuation_token: String,
    pub(super) totp_code: String,
}

#[derive(Debug, Serialize)]
pub(super) struct BrowserLoginStartRequest {
    #[serde(with = "serde_bytes")]
    pub(super) hpke_public_key: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub(super) struct BrowserLoginPollRequest {
    pub(super) flow_id: Uuid,
    pub(super) device_secret: String,
}

#[derive(Debug, Serialize)]
struct LogoutRequest {
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LogoutResponse {
    revoked: bool,
}

/// OPAQUE ciphersuite used by desktop client to match cloud-server.
pub(super) struct DesktopOpaqueSuite;

impl CipherSuite for DesktopOpaqueSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

/// Converts any displayable error into a user-facing string.
pub(super) fn to_ui_error(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// Encodes a payload into MessagePack bytes.
pub(super) fn encode_msgpack<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    value
        .serialize(
            &mut rmp_serde::Serializer::new(&mut bytes)
                .with_struct_map()
                .with_human_readable(),
        )
        .map_err(to_ui_error)?;
    Ok(bytes)
}

/// Decodes a MessagePack response into the expected model. A body that cannot be read
/// or decoded is no answer of the server, so it is a temporary failure.
pub(super) async fn decode_msgpack<T: DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, UiError> {
    let bytes = response
        .bytes()
        .await
        .map_err(|error| UiError::transport(&error))?;
    decode_msgpack_bytes(&bytes)
}

pub(super) fn decode_msgpack_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, UiError> {
    let mut deserializer = rmp_serde::Deserializer::new(bytes).with_human_readable();
    T::deserialize(&mut deserializer).map_err(UiError::not_an_answer)
}

/// Sends one request. A failure arrives with the code of `CloudError`.
pub(super) async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, UiError> {
    send_checked(request).await.map_err(UiError::from)
}

/// Sends a request that asks for a sign-in. Its 401 is a refusal of the person, not the
/// end of a session.
pub(super) async fn send_sign_in(
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Response, UiError> {
    send(request).await.map_err(|mut error| {
        if error.code == "session_ended" {
            error.code = "unauthenticated".to_string();
        }
        error
    })
}

/// Revokes a body-transport refresh session without depending on a live access token.
pub(super) async fn revoke_refresh_session(
    http: &reqwest::Client,
    cloud_base_url: &str,
    refresh_token: &str,
) -> Result<bool, UiError> {
    let body = encode_msgpack(&LogoutRequest {
        refresh_token: Some(refresh_token.to_string()),
    })?;
    send_logout(logout_request(http, cloud_base_url).body(body)).await
}

/// Revokes a session that has no refresh token: its access token names it.
pub(super) async fn revoke_access_session(
    http: &reqwest::Client,
    cloud_base_url: &str,
    access_token: &str,
) -> Result<bool, UiError> {
    let body = encode_msgpack(&LogoutRequest {
        refresh_token: None,
    })?;
    let request = logout_request(http, cloud_base_url)
        .bearer_auth(access_token)
        .body(body);
    send_logout(request).await
}

fn logout_request(http: &reqwest::Client, cloud_base_url: &str) -> reqwest::RequestBuilder {
    http.post(endpoint(cloud_base_url, "/auth/logout"))
        .header(reqwest::header::CONTENT_TYPE, MSGPACK_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, MSGPACK_CONTENT_TYPE)
}

/// Tells whether the server knew the session it has ended.
async fn send_logout(request: reqwest::RequestBuilder) -> Result<bool, UiError> {
    // Signing out waits for this before it erases the local credentials.
    let response = send(request).await?;
    Ok(decode_msgpack::<LogoutResponse>(response).await?.revoked)
}

/// Joins base url and endpoint path into a stable absolute URL.
pub(super) fn endpoint(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn hex_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("secure value has invalid hex length".to_string());
    }
    input
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(to_ui_error)?;
            u8::from_str_radix(text, 16).map_err(to_ui_error)
        })
        .collect()
}

fn scoped_keychain_account(prefix: &str, cloud_base_url: &str, username: &str) -> String {
    let scope = format!(
        "{}:{}",
        cloud_base_url.trim().to_ascii_lowercase(),
        username.trim().to_ascii_lowercase()
    );
    format!("{prefix}:{}", hex_encode(&Sha256::digest(scope.as_bytes())))
}

// Match the previous keyring wrapper: initialize once, and expose NoDefaultStore
// on constructor failure. Never substitute a mock or unencrypted store.
static CREDENTIAL_STORE: LazyLock<keyring_core::Result<()>> = LazyLock::new(|| {
    // Only the tests of this crate, which must not touch the keychain of the developer.
    #[cfg(test)]
    let store = keyring_core::mock::Store::new()?;
    #[cfg(all(not(test), target_os = "macos"))]
    let store = apple_native_keyring_store::keychain::Store::new()?;
    #[cfg(all(not(test), target_os = "windows"))]
    let store = windows_native_keyring_store::Store::new()?;
    #[cfg(all(not(test), target_os = "linux"))]
    let store = dbus_secret_service_keyring_store::Store::new()?;
    keyring_core::set_default_store(store);
    Ok(())
});

fn secure_entry(service: &str, account: &str) -> keyring_core::Result<Entry> {
    entry_after_store_init(&CREDENTIAL_STORE, || Entry::new(service, account))
}

fn entry_after_store_init<T>(
    status: &keyring_core::Result<()>,
    create: impl FnOnce() -> keyring_core::Result<T>,
) -> keyring_core::Result<T> {
    if status.is_err() {
        return Err(KeyringError::NoDefaultStore);
    }
    create()
}

fn device_secrets_entry(cloud_base_url: &str, username: &str) -> Result<Entry, UiError> {
    secure_entry(
        "org.oddbench.kamori.device",
        &scoped_keychain_account("device", cloud_base_url, username),
    )
    .map_err(|error| keychain_unavailable("failed to open the system keychain", error))
}

/// The device identity of `username`, `None` only when the keychain answered that it has
/// none. Nothing is created: an identity this device made without the server could not be
/// approved, and the edits the old one signed would be left behind.
pub(super) fn load_device_secrets(
    cloud_base_url: &str,
    username: &str,
) -> Result<Option<DesktopDeviceSecrets>, UiError> {
    match device_secrets_entry(cloud_base_url, username)?.get_password() {
        Ok(encoded) => {
            let unusable =
                |error: String| keychain_unavailable("the device identity cannot be used", error);
            let bytes = hex_decode(encoded.trim()).map_err(unusable)?;
            rmp_serde::from_slice(&bytes)
                .map(Some)
                .map_err(|error| unusable(error.to_string()))
        }
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(keychain_unavailable(
            "failed to load device identity",
            error,
        )),
    }
}

/// As [`load_device_secrets`]; a sign-in creates the identity the keychain does not have.
pub(super) fn load_or_create_device_secrets(
    cloud_base_url: &str,
    username: &str,
) -> Result<DesktopDeviceSecrets, UiError> {
    if let Some(secrets) = load_device_secrets(cloud_base_url, username)? {
        return Ok(secrets);
    }
    let hpke = kamori_crypto::CryptoEngine::generate_x25519_keypair();
    let mut signing_private_key = [0_u8; 32];
    OsRng.fill_bytes(&mut signing_private_key);
    let secrets = DesktopDeviceSecrets {
        device_id: Uuid::new_v4(),
        signing_private_key,
        hpke_private_key: hpke.private_key,
        hpke_public_key: hpke.public_key,
    };
    let encoded = rmp_serde::to_vec_named(&secrets).map_err(to_ui_error)?;
    device_secrets_entry(cloud_base_url, username)?
        .set_password(&hex_encode(&encoded))
        .map_err(|error| keychain_unavailable("failed to open the system keychain", error))?;
    Ok(secrets)
}

/// Removes the device identity of `username` from the keychain, as a keychain that lost
/// it would.
#[cfg(test)]
pub(super) fn forget_device_secrets(cloud_base_url: &str, username: &str) {
    match device_secrets_entry(cloud_base_url, username)
        .unwrap()
        .delete_credential()
    {
        Ok(()) | Err(KeyringError::NoEntry) => {}
        Err(error) => panic!("{error}"),
    }
}

/// Whether the keychain holds a device identity of `username`.
#[cfg(test)]
pub(super) fn device_secrets_stored(cloud_base_url: &str, username: &str) -> bool {
    load_device_secrets(cloud_base_url, username)
        .unwrap()
        .is_some()
}

fn account_master_key_entry(cloud_base_url: &str, username: &str) -> Result<Entry, UiError> {
    secure_entry(
        "org.oddbench.kamori.account-master",
        &scoped_keychain_account("account-master", cloud_base_url, username),
    )
    .map_err(|error| keychain_unavailable("failed to open the system keychain", error))
}

/// The next call for the account key of `username` fails as a locked keychain does.
#[cfg(test)]
pub(super) fn fail_next_account_master_key_call(cloud_base_url: &str, username: &str) {
    let entry = account_master_key_entry(cloud_base_url, username).unwrap();
    let cred: &keyring_core::mock::Cred = entry.as_any().downcast_ref().unwrap();
    cred.set_error(KeyringError::NoStorageAccess(Box::new(
        std::io::Error::other("synthetic locked keychain"),
    )));
}

/// The next call for the refresh token of `cloud_base_url` fails as a locked keychain
/// does.
#[cfg(test)]
pub(super) fn fail_next_refresh_token_call(cloud_base_url: &str) {
    let entry = refresh_token_entry(cloud_base_url).unwrap();
    let cred: &keyring_core::mock::Cred = entry.as_any().downcast_ref().unwrap();
    cred.set_error(KeyringError::NoStorageAccess(Box::new(
        std::io::Error::other("synthetic locked keychain"),
    )));
}

/// Removes the account key of `username` from the keychain, as a keychain that lost it
/// would.
#[cfg(test)]
pub(super) fn forget_account_master_key(cloud_base_url: &str, username: &str) {
    match account_master_key_entry(cloud_base_url, username)
        .unwrap()
        .delete_credential()
    {
        Ok(()) | Err(KeyringError::NoEntry) => {}
        Err(error) => panic!("{error}"),
    }
}

pub(super) fn store_account_master_key_secure(
    cloud_base_url: &str,
    username: &str,
    master_key: &[u8; 32],
) -> Result<(), UiError> {
    account_master_key_entry(cloud_base_url, username)?
        .set_password(&hex_encode(master_key))
        .map_err(|error| keychain_unavailable("failed to store account master key", error))
}

/// The account key of `username`, `None` only when the keychain answered that it has
/// none: then only a sign-in with the password brings it back. Every other failure is
/// `keychain_unavailable`.
pub(super) fn load_account_master_key_secure(
    cloud_base_url: &str,
    username: &str,
) -> Result<Option<[u8; 32]>, UiError> {
    let value = match account_master_key_entry(cloud_base_url, username)?.get_password() {
        Ok(value) => value,
        Err(KeyringError::NoEntry) => return Ok(None),
        Err(error) => {
            return Err(keychain_unavailable(
                "failed to load the account master key",
                error,
            ));
        }
    };
    hex_decode(value.trim())
        .map_err(|error| keychain_unavailable("the account master key cannot be used", error))?
        .try_into()
        .map(Some)
        .map_err(|_| {
            keychain_unavailable("the account master key cannot be used", "invalid length")
        })
}

/// The keychain has lost the account key of the session. Restarting does not bring it
/// back, so the session is over: the user signs in again with the password.
pub(super) fn no_account_master_key() -> UiError {
    UiError::new(
        "session_ended",
        "the keychain has no account key of this account: sign in again",
    )
}

fn dav_credentials_entry(cloud_base_url: &str, username: &str) -> Result<Entry, UiError> {
    secure_entry(
        "org.oddbench.kamori.dav",
        &scoped_keychain_account("dav", cloud_base_url, username),
    )
    .map_err(|error| keychain_unavailable("failed to open the system keychain", error))
}

/// The DAV credentials of `username`, `None` only when the keychain answered that it has
/// none. Nothing is created.
pub(super) fn load_dav_credentials(
    cloud_base_url: &str,
    username: &str,
) -> Result<Option<(String, String)>, UiError> {
    match dav_credentials_entry(cloud_base_url, username)?.get_password() {
        Ok(value) => value
            .split_once(':')
            .map(|(username, password)| (username.to_string(), password.to_string()))
            .filter(|(_, password)| password.len() >= 32)
            .map(Some)
            .ok_or_else(|| keychain_unavailable("the DAV credential cannot be used", "invalid")),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(keychain_unavailable("failed to load DAV credential", error)),
    }
}

/// As [`load_dav_credentials`]; a sign-in creates those the keychain does not have.
pub(super) fn load_or_create_dav_credentials(
    cloud_base_url: &str,
    username: &str,
) -> Result<(String, String), UiError> {
    if let Some(credentials) = load_dav_credentials(cloud_base_url, username)? {
        return Ok(credentials);
    }
    let credentials = new_dav_credentials();
    dav_credentials_entry(cloud_base_url, username)?
        .set_password(&format!("{}:{}", credentials.0, credentials.1))
        .map_err(|error| keychain_unavailable("failed to open the system keychain", error))?;
    Ok(credentials)
}

pub(super) fn rotate_dav_credentials(
    cloud_base_url: &str,
    username: &str,
) -> Result<(String, String), UiError> {
    let credentials = new_dav_credentials();
    dav_credentials_entry(cloud_base_url, username)?
        .set_password(&format!("{}:{}", credentials.0, credentials.1))
        .map_err(|error| keychain_unavailable("failed to open the system keychain", error))?;
    Ok(credentials)
}

fn new_dav_credentials() -> (String, String) {
    let mut secret = [0_u8; 24];
    OsRng.fill_bytes(&mut secret);
    ("kamori".to_string(), hex_encode(&secret))
}

/// The keychain holds the key as 64 hex characters. Any other shape is an error,
/// never a reason to create a new key: a new key would orphan the existing cache.
fn decode_sqlite_key(value: &str) -> Result<CacheKey, String> {
    let mut bytes = hex_decode(value.trim())
        .map_err(|_| "system keychain returned a malformed sqlite key".to_string())?;
    let key = CacheKey::try_from(bytes.as_slice())
        .map_err(|_| "system keychain returned a sqlite key of the wrong length".to_string());
    zeroize::Zeroize::zeroize(&mut bytes);
    key
}

/// The keychain service of the cache key.
const CACHE_KEY_SERVICE: &str = "org.oddbench.kamori.local-sqlite";

pub(super) fn cache_key_entry(account: &str) -> Result<Entry, UiError> {
    secure_entry(CACHE_KEY_SERVICE, account).map_err(|error| {
        UiError::new(
            "keychain_unavailable",
            format!("failed to initialize system keychain entry: {error}"),
        )
    })
}

fn keychain_unavailable(what: &str, error: impl std::fmt::Display) -> UiError {
    UiError::new("keychain_unavailable", format!("{what}: {error}"))
}

/// The key in the keychain, `None` only when the keychain answered that it has none.
/// Every other answer, a value that is no key among them, is `keychain_unavailable`:
/// the key may still be there, so nothing may be reset or created.
pub(super) fn stored_cache_key(state: &DesktopState) -> Result<Option<CacheKey>, UiError> {
    state.require_single_instance()?;
    let entry = cache_key_entry(state.cache_key_account())?;
    match entry.get_password() {
        Ok(value) => decode_sqlite_key(&zeroize::Zeroizing::new(value))
            .map(Some)
            .map_err(|error| keychain_unavailable("the cache key cannot be used", error)),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(keychain_unavailable(
            "failed to read the cache key from the system keychain",
            error,
        )),
    }
}

/// Whether the cache has any file: the main file, `-wal` or `-shm`. A file that cannot
/// be looked at is an error, never "no file".
pub(super) fn cache_files_exist(path: &Path) -> Result<bool, UiError> {
    for ending in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(ending);
        let file = std::path::PathBuf::from(file);
        let exists = file.try_exists().map_err(|error| {
            UiError::new(
                "cache_unavailable",
                format!("look for {}: {error}", file.display()),
            )
        })?;
        if exists {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The key of the cache. Without a key in the keychain, an existing cache can never be
/// opened again: that is `cache_unreadable`, and no key is created next to it. A new key
/// is created only when `create` and the cache has no file at all.
pub(super) fn cache_key(state: &DesktopState, create: bool) -> Result<Option<CacheKey>, UiError> {
    if let Some(key) = stored_cache_key(state)? {
        return Ok(Some(key));
    }
    if cache_files_exist(state.cache_path())? {
        return Err(UiError::new(
            "cache_unreadable",
            "the local cache exists, but the keychain has no key for it",
        ));
    }
    if !create {
        return Ok(None);
    }
    let mut key = [0_u8; 32];
    OsRng.fill_bytes(&mut key);
    let encoded = zeroize::Zeroizing::new(hex_encode(&key));
    cache_key_entry(state.cache_key_account())?
        .set_password(&encoded)
        .map_err(|error| {
            keychain_unavailable(
                "failed to store the cache key in the system keychain",
                error,
            )
        })?;
    Ok(Some(CacheKey::new(key)))
}

/// Opens the cache once with its key, before anything is asked of the server: a cache
/// that cannot be used must not cost a session. Without `create`, a cache that has no
/// file is left so (nothing to check), and so is the key.
pub(super) fn check_cache(state: &DesktopState, base: &str, create: bool) -> Result<(), UiError> {
    let Some(key) = cache_key(state, create)? else {
        return Ok(());
    };
    if !create && !cache_files_exist(state.cache_path())? {
        return Ok(());
    }
    if let Some(folder) = state.cache_path().parent() {
        std::fs::create_dir_all(folder).map_err(|error| {
            UiError::new(
                "cache_unavailable",
                format!("create {}: {error}", folder.display()),
            )
        })?;
    }
    // A runner that is never started opens the cache and writes no credentials.
    let config =
        LocalBridgeConfig::new(state.cache_path(), base, "cache-check").with_sqlite_key(key);
    kamori_engine::LocalBridgeRunner::new(config)
        .map(drop)
        .map_err(cache_error)
}

/// `cache_unreadable` when the key does not open the cache, or the cache is damaged.
pub(super) fn cache_error(error: anyhow::Error) -> UiError {
    let unreadable = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<CacheOpenError>(),
            Some(CacheOpenError::Unreadable)
        )
    });
    if unreadable {
        UiError::new("cache_unreadable", format!("{error:#}"))
    } else {
        UiError::from(format!("{error:#}"))
    }
}

/// Keeps the key of a cache that was set aside under the suffix of its files, and only
/// then removes it as the current key. Returns `false` when it could not be kept: then
/// it stays the current key and still opens the files that were set aside.
pub(super) fn keep_cache_key_aside(account: &str, suffix: &str, key: &CacheKey) -> bool {
    let encoded = zeroize::Zeroizing::new(hex_encode(key.key()));
    let kept = cache_key_entry(&format!("{account}{suffix}"))
        .map_err(|error| error.message)
        .and_then(|entry| {
            entry
                .set_password(&encoded)
                .map_err(|error| error.to_string())
        });
    if let Err(error) = kept {
        warn!(%error, suffix, "the cache key stays the current key of the set-aside cache");
        return false;
    }
    match cache_key_entry(account).map(|entry| entry.delete_credential()) {
        Ok(Ok(()) | Err(KeyringError::NoEntry)) => {}
        // Harmless: the next cache is created with the same key.
        Ok(Err(error)) => warn!(%error, "the old cache key stays the current key as well"),
        Err(error) => warn!(%error, "the old cache key stays the current key as well"),
    }
    true
}

fn refresh_token_account(cloud_base_url: &str) -> String {
    let normalized = cloud_base_url.trim().to_ascii_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    format!("refresh-token:{}", hex_encode(&digest))
}

pub(super) fn refresh_token_entry(cloud_base_url: &str) -> Result<Entry, UiError> {
    const KEYCHAIN_SERVICE: &str = "org.oddbench.kamori.refresh-token";
    let account = refresh_token_account(cloud_base_url);
    secure_entry(KEYCHAIN_SERVICE, &account).map_err(|error| {
        keychain_unavailable("failed to initialize refresh token keychain entry", error)
    })
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredRefreshCredential {
    version: u8,
    refresh_token: String,
    rotation_request_id: Uuid,
}

fn encode_refresh_credential(token: &str, rotation_request_id: Uuid) -> Result<String, UiError> {
    serde_json::to_string(&StoredRefreshCredential {
        version: 1,
        refresh_token: token.to_string(),
        rotation_request_id,
    })
    .map_err(|error| UiError::from(format!("failed to encode refresh credential: {error}")))
}

fn decode_refresh_credential(value: &str) -> Result<Option<StoredRefreshCredential>, UiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with('{') {
        return Ok(Some(StoredRefreshCredential {
            version: 1,
            refresh_token: trimmed.to_string(),
            rotation_request_id: Uuid::new_v4(),
        }));
    }
    let credential: StoredRefreshCredential = serde_json::from_str(trimmed)
        .map_err(|error| keychain_unavailable("failed to decode refresh credential", error))?;
    if credential.version != 1 || credential.refresh_token.trim().is_empty() {
        return Err(keychain_unavailable(
            "the refresh credential cannot be used",
            "invalid",
        ));
    }
    Ok(Some(credential))
}

fn session_username_entry(cloud_base_url: &str) -> Result<Entry, UiError> {
    const KEYCHAIN_SERVICE: &str = "org.oddbench.kamori.session-username";
    let account = refresh_token_account(cloud_base_url);
    secure_entry(KEYCHAIN_SERVICE, &account).map_err(|error| {
        keychain_unavailable(
            "failed to initialize session username keychain entry",
            error,
        )
    })
}

/// Stores refresh token in OS secure keychain storage.
pub(super) fn store_refresh_token_secure(cloud_base_url: &str, token: &str) -> Result<(), UiError> {
    let token = token.trim();
    if token.is_empty() {
        return Err("refresh token must not be empty".to_string().into());
    }
    store_refresh_credential_secure(cloud_base_url, token, Uuid::new_v4())
}

pub(super) fn store_refresh_credential_secure(
    cloud_base_url: &str,
    token: &str,
    rotation_request_id: Uuid,
) -> Result<(), UiError> {
    let entry = refresh_token_entry(cloud_base_url)?;
    entry
        .set_password(&encode_refresh_credential(token, rotation_request_id)?)
        .map_err(|error| {
            keychain_unavailable("failed to store refresh credential in keychain", error)
        })
}

/// Loads refresh token from OS secure keychain storage.
pub(super) fn load_refresh_token_secure(cloud_base_url: &str) -> Result<Option<String>, UiError> {
    let entry = refresh_token_entry(cloud_base_url)?;
    match entry.get_password() {
        Ok(value) => Ok(decode_refresh_credential(&value)?.map(|value| value.refresh_token)),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(keychain_unavailable(
            "failed to read refresh credential from keychain",
            error,
        )),
    }
}

/// Loads the token and its crash-stable random rotation identity atomically.
/// Legacy plain-token entries are upgraded before the caller sends a request.
pub(super) fn load_refresh_credential_secure(
    cloud_base_url: &str,
) -> Result<Option<(String, Uuid)>, UiError> {
    let entry = refresh_token_entry(cloud_base_url)?;
    match entry.get_password() {
        Ok(value) => {
            let was_legacy = !value.trim_start().starts_with('{');
            let Some(credential) = decode_refresh_credential(&value)? else {
                return Ok(None);
            };
            if was_legacy {
                entry
                    .set_password(&encode_refresh_credential(
                        &credential.refresh_token,
                        credential.rotation_request_id,
                    )?)
                    .map_err(|error| {
                        keychain_unavailable(
                            "failed to upgrade refresh credential in keychain",
                            error,
                        )
                    })?;
            }
            Ok(Some((
                credential.refresh_token,
                credential.rotation_request_id,
            )))
        }
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(keychain_unavailable(
            "failed to read refresh credential from keychain",
            error,
        )),
    }
}

/// Removes refresh token from OS secure keychain storage. Idempotent.
pub(super) fn clear_refresh_token_secure(cloud_base_url: &str) -> Result<(), UiError> {
    let entry = refresh_token_entry(cloud_base_url)?;
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(keychain_unavailable(
            "failed to remove refresh token from keychain",
            error,
        )),
    }
}

pub(super) fn store_session_username_secure(
    cloud_base_url: &str,
    username: &str,
) -> Result<(), UiError> {
    let username = username.trim();
    if username.is_empty() {
        return Err("session username must not be empty".to_string().into());
    }
    session_username_entry(cloud_base_url)?
        .set_password(username)
        .map_err(|error| {
            keychain_unavailable("failed to store session username in keychain", error)
        })
}

pub(super) fn load_session_username_secure(
    cloud_base_url: &str,
) -> Result<Option<String>, UiError> {
    match session_username_entry(cloud_base_url)?.get_password() {
        Ok(value) => {
            let username = value.trim().to_string();
            Ok((!username.is_empty()).then_some(username))
        }
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(keychain_unavailable(
            "failed to read session username from keychain",
            error,
        )),
    }
}

pub(super) fn clear_session_username_secure(cloud_base_url: &str) -> Result<(), UiError> {
    match session_username_entry(cloud_base_url)?.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(keychain_unavailable(
            "failed to remove session username from keychain",
            error,
        )),
    }
}

/// Applies local bridge sqlite key to config in a single place.
pub(super) fn with_sqlite_key(
    config: LocalBridgeConfig,
    sqlite_key: CacheKey,
) -> LocalBridgeConfig {
    config.with_sqlite_key(sqlite_key)
}

/// Restores and focuses main window from tray context.
pub(super) fn reveal_main_window(app: &AppHandle) -> Result<(), String> {
    let window = app
        .get_webview_window(MAIN_WINDOW_LABEL)
        .ok_or_else(|| "main window is not available".to_string())?;
    window.show().map_err(to_ui_error)?;
    window.unminimize().map_err(to_ui_error)?;
    window.set_focus().map_err(to_ui_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_store_does_not_construct_or_fall_back_to_an_entry() {
        let error = entry_after_store_init::<()>(
            &Err(KeyringError::NoStorageAccess(Box::new(
                std::io::Error::other("synthetic locked store"),
            ))),
            || panic!("entry construction must not run without a native store"),
        )
        .unwrap_err();
        assert!(matches!(error, KeyringError::NoDefaultStore));
    }

    #[test]
    fn initialized_store_preserves_entry_errors() {
        assert!(matches!(
            entry_after_store_init::<()>(&Ok(()), || Err(KeyringError::Invalid(
                "service".into(), "synthetic rejected service".into()
            ))),
            Err(KeyringError::Invalid(field, reason))
                if field == "service" && reason == "synthetic rejected service"
        ));
    }

    #[test]
    fn credential_account_namespace_remains_compatible() {
        assert_eq!(
            scoped_keychain_account("device", " HTTPS://API.KAMORI.ODDBENCH.ORG ", " Alice "),
            "device:5ee692dbe1fe5b2e4903d80fc9332ec0b7a52b8c1ce9ed363d8bd42ecdb24c2e"
        );
        assert_ne!(
            scoped_keychain_account("dav", "https://api.kamori.oddbench.org", "alice"),
            scoped_keychain_account("dav", "https://api.kamori.oddbench.org", "bob")
        );
        assert_ne!(
            scoped_keychain_account("dav", "https://api.kamori.oddbench.org", "alice"),
            scoped_keychain_account("dav", "https://other.kamori.oddbench.org", "alice")
        );
    }

    #[test]
    fn sqlite_key_decodes_only_exactly_32_bytes() {
        assert_eq!(
            decode_sqlite_key(&"ab".repeat(32)).unwrap(),
            CacheKey::new([0xab; 32])
        );
        assert_eq!(
            decode_sqlite_key(&format!(" {}\n", "01".repeat(32))).unwrap(),
            CacheKey::new([1; 32])
        );
        for bad in [
            "".to_string(),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            "synthetic-passphrase".to_string(),
        ] {
            assert!(decode_sqlite_key(&bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn endpoint_join_is_stable() {
        assert_eq!(
            endpoint("http://localhost:3000/", "/operations"),
            "http://localhost:3000/operations"
        );
    }

    #[test]
    fn ui_error_conversion_is_non_empty() {
        let msg = to_ui_error(anyhow::anyhow!("oops"));
        assert!(msg.contains("oops"));
    }

    #[test]
    fn refresh_token_account_is_stable_for_base_url() {
        let one = refresh_token_account("HTTP://LOCALHOST:3000/");
        let two = refresh_token_account("http://localhost:3000/");
        assert_eq!(one, two);
        assert!(one.starts_with("refresh-token:"));
    }

    #[test]
    fn refresh_credential_roundtrips_token_and_random_attempt_id() {
        let request_id = Uuid::new_v4();
        let encoded = encode_refresh_credential("refresh-token", request_id).expect("encode");
        let decoded = decode_refresh_credential(&encoded)
            .expect("decode")
            .expect("credential");
        assert_eq!(decoded.refresh_token, "refresh-token");
        assert_eq!(decoded.rotation_request_id, request_id);
    }

    #[test]
    fn legacy_refresh_token_receives_a_random_attempt_id() {
        let decoded = decode_refresh_credential("legacy-refresh-token")
            .expect("decode")
            .expect("credential");
        assert_eq!(decoded.refresh_token, "legacy-refresh-token");
        assert_eq!(decoded.rotation_request_id.get_version_num(), 4);
    }
}
