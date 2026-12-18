use kamori_engine::{CloudError, RetryAfter};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// OPAQUE signin start response from cloud-server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaqueSigninStartResponse {
    pub opaque_flow_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub opaque_server_message: Vec<u8>,
    pub next_step: String,
}

/// OPAQUE signin finish response from cloud-server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaqueSigninFinishResponse {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub refresh_token_id: Option<Uuid>,
    pub totp_verified: bool,
    #[serde(with = "serde_bytes")]
    pub encrypted_master_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub public_key_bundle: Vec<u8>,
    pub totp_continuation_token: Option<String>,
    pub device_enrollment_token: Option<String>,
}

/// External-browser device authorization response from cloud-server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserLoginStartResponse {
    pub flow_id: Uuid,
    pub device_secret: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in_seconds: u64,
    pub poll_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserLoginPollResponse {
    /// `pending` or `approved` from the server; `retry` from the desktop when the poll got
    /// no answer of the server (no connection, a timeout, a 5xx or a 429): the attempt
    /// stays, and the window polls again after `retry_after_seconds` or its interval.
    pub status: String,
    /// What the server asked to wait, for `retry`. The server never sends it.
    #[serde(default)]
    pub retry_after_seconds: Option<u64>,
    pub username: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub refresh_token_id: Option<Uuid>,
    pub device_enrollment_token: Option<String>,
    #[serde(with = "serde_bytes")]
    pub encrypted_master_key_package: Vec<u8>,
}

impl BrowserLoginPollResponse {
    /// The poll got no answer of the server: the window asks again later.
    pub fn retry(retry_after_seconds: Option<u64>) -> Self {
        Self {
            status: "retry".to_owned(),
            username: None,
            access_token: None,
            refresh_token: None,
            refresh_token_id: None,
            device_enrollment_token: None,
            encrypted_master_key_package: Vec::new(),
            retry_after_seconds,
        }
    }
}

/// Local server runtime status for dashboard UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalServerStatus {
    pub running: bool,
    pub bind_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DavCollectionEndpoint {
    pub collection_id: String,
    pub name: String,
    pub calendar_url: String,
    pub address_book_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DavConnectionInfo {
    pub bind_addr: String,
    pub username: String,
    pub password: String,
    pub collections: Vec<DavCollectionEndpoint>,
}

/// Collection summary surfaced to frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionSummary {
    pub id: String,
    pub name: String,
    pub synced_items: u64,
    /// A member was removed without copies of the items: the window says so for as
    /// long as the space's metadata carries the marker.
    pub unsnapshotted: bool,
    /// The marker's reason: too large for one key change, not out of room.
    pub unsnapshotted_too_large: bool,
}

/// Combined snapshot for dashboard cards.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    /// The session has its runner: from the sign-in or restore to the sign-out.
    pub signed_in: bool,
    pub server: LocalServerStatus,
    pub collections_total: usize,
    pub synced_items_total: u64,
    /// Why the last sync cycle did not complete, as the code of its error: `offline`,
    /// `unavailable`, a stop reason of a space, and so on. `None` after a complete one.
    /// After the server ended the session it stays `session_ended`.
    pub sync_problem: Option<String>,
}

/// What the window shows of one space: the counts of the edits and why the space stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpaceState {
    pub space_id: String,
    /// Empty when the key of the space is gone and only its unsent edits are left.
    pub name: String,
    pub available: bool,
    /// The account reads this space and cannot change it.
    pub read_only: bool,
    /// When everything the server had was last received, in Unix milliseconds. The core
    /// keeps it in the cache, so it outlives a restart.
    pub synced_at_ms: Option<i64>,
    /// The code of why the last sync of the space stopped.
    pub stopped: Option<String>,
    pub pending: u32,
    pub blocked: u32,
    pub waiting_for_keys: u32,
}

/// An edit that is not being sent, as the window lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldEditView {
    pub space_id: String,
    /// Empty when the space is no longer known.
    pub space_name: String,
    pub operation_id: String,
    pub title: String,
    pub deletes_item: bool,
    /// `blocked` or `waiting_for_keys`.
    pub state: String,
    /// Why the server refused the edit, as its own code.
    pub reason_code: String,
    pub dependents: u32,
    /// Which edits: the SHA-256 of their ids, hex. A discard passes it back.
    pub chain_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutResult {
    pub server_session_revoked: bool,
    /// The server did not confirm the end of the session (no connection, a timeout, a
    /// 5xx or a 403): it may live there until it expires. Kamori's 401 is a confirmation,
    /// since the session is over already. The window says so in its own words.
    pub server_not_confirmed: bool,
    /// What could not be done on this computer, in English.
    pub warning: Option<String>,
}

/// An error as the window receives it: `code` is stable and chooses the text the window
/// shows; `message` explains it in English and is shown only for an unknown code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UiError {
    pub code: String,
    pub message: String,
    /// The `Retry-After` of the refused answer, in seconds. Not for the window: a
    /// command that waits and asks again passes it on in its own answer.
    #[serde(skip)]
    pub retry_after_seconds: Option<u64>,
}

impl UiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retry_after_seconds: None,
        }
    }
}

impl UiError {
    /// A failure to get an answer: nothing is "unknown" about it. A refused connection
    /// is `offline`, anything else (a timeout included) `unavailable`.
    pub fn transport(error: &reqwest::Error) -> Self {
        let code = if !error.is_timeout() && error.is_connect() {
            "offline"
        } else {
            "unavailable"
        };
        // The text names no URL.
        let mut text = error.to_string();
        if let Some(url) = error.url() {
            text = text.replace(url.as_str(), "the server");
        }
        Self::new(code, text)
    }

    /// The answer of the server is not what Kamori sends (a portal's page, for one).
    pub fn not_an_answer(error: impl std::fmt::Display) -> Self {
        Self::new(
            "unavailable",
            format!("the answer of the server cannot be read: {error}"),
        )
    }
}

/// A failure of the server's answer carries `CloudError` in the chain, and its code is
/// the code of the window. Failures of the transport that carry none are classified as
/// transport; the rest has no code yet.
impl From<anyhow::Error> for UiError {
    fn from(error: anyhow::Error) -> Self {
        if let Some(cloud) = error.downcast_ref::<CloudError>() {
            let mut failure = Self::new(cloud.code(), format!("{error:#}"));
            failure.retry_after_seconds = error
                .downcast_ref::<RetryAfter>()
                .map(|RetryAfter(seconds)| u64::from(*seconds));
            return failure;
        }
        if let Some(transport) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
        {
            return Self::transport(transport);
        }
        Self::new("unknown", format!("{error:#}"))
    }
}

impl From<CloudError> for UiError {
    fn from(error: CloudError) -> Self {
        Self::new(error.code(), error.to_string())
    }
}

/// Errors that have no code yet.
impl From<String> for UiError {
    fn from(message: String) -> Self {
        Self::new("unknown", message)
    }
}

impl From<&str> for UiError {
    fn from(message: &str) -> Self {
        Self::from(message.to_string())
    }
}

impl From<UiError> for String {
    fn from(error: UiError) -> Self {
        format!("{}: {}", error.code, error.message)
    }
}

impl std::fmt::Display for UiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// Where a reset put the old cache: every file name now ends with `suffix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetAsideView {
    pub suffix: String,
    /// The files were set aside, but their key could not be stored under the suffix.
    /// It stays the current key, so it still opens them.
    pub key_not_kept: bool,
}
