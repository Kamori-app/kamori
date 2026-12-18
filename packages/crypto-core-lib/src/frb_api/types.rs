use serde::{Deserialize, Serialize};
use uuid::Uuid;

use kamori_engine::catalog::DeviceKeyPackage;

use crate::operation_envelope::OperationEnvelopeV1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSigninStartRequest {
    pub(super) username: String,
    #[serde(with = "serde_bytes")]
    pub(super) opaque_start_request: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSigninStartResponse {
    pub(super) opaque_flow_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub(super) opaque_server_message: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSigninFinishRequest {
    pub(super) username: String,
    pub(super) opaque_flow_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub(super) opaque_finish_request: Vec<u8>,
    pub(super) totp_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSigninFinishResponse {
    pub(super) access_token: Option<String>,
    pub(super) refresh_token: Option<String>,
    pub(super) totp_verified: bool,
    pub(super) totp_continuation_token: Option<String>,
    pub(super) device_enrollment_token: Option<String>,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_master_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(super) public_key_bundle: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSigninTotpRequest {
    pub(super) continuation_token: String,
    pub(super) totp_code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileCreateInviteCodeRequest {
    pub(super) space_id: Uuid,
    pub(super) rotation_id: Uuid,
    pub(super) role: String,
    #[serde(with = "serde_bytes")]
    pub(super) invite_code_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_key_package: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_note: Option<Vec<u8>>,
    pub(super) ttl_minutes: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileCreateInviteCodeResponse {
    pub(super) id: Uuid,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileRedeemInviteCodeRequest {
    #[serde(with = "serde_bytes")]
    pub(super) invite_code_hash: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileRedeemInviteCodeResponse {
    pub(super) space_id: Uuid,
    pub(super) role: String,
    pub(super) key_epoch: u32,
    pub(super) history_start_seq: u64,
    pub(super) current_state_start_seq: u64,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_key_package: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_note: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileLoginResult {
    pub username: Option<String>,
    pub access_token: Option<String>,
    pub totp_continuation_token: Option<String>,
    pub device_enrollment_token: Option<String>,
    pub totp_verified: bool,
    pub account_master_key: Option<[u8; 32]>,
}

/// Result of a full sync pass. A space that stopped is no failure of the pass: its
/// reason is in [`MobileSpaceStatus`]. `retry_later` asks for another pass soon.
#[derive(Clone, Debug)]
pub struct MobileSyncResult {
    pub applied: u64,
    pub retry_later: bool,
}

/// What is known about one space without asking the server.
#[derive(Clone, Debug)]
pub struct MobileSpaceStatus {
    pub space_id: String,
    /// False if its key is gone and only unsent edits are left.
    pub available: bool,
    pub synced_at_ms: Option<i64>,
    /// Snake-case stop reason, for example `offline` or `missing_key`.
    pub stopped: Option<String>,
    pub pending: u32,
    pub blocked: u32,
    pub waiting_for_keys: u32,
}

/// An edit that is not being sent. Only the root of a chain is listed.
#[derive(Clone, Debug)]
pub struct MobileHeldEdit {
    pub space_id: String,
    pub operation_id: String,
    /// Empty if it is not known any more.
    pub title: String,
    pub deletes_item: bool,
    /// `blocked` or `waiting_for_keys`.
    pub state: String,
    pub reason_code: String,
    pub dependents: u32,
    /// Which edits go with it: passed back to `mobile_discard_blocked_edit`.
    pub chain_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileDeviceSecrets {
    pub device_id: String,
    pub signing_private_key: [u8; 32],
    pub hpke_private_key: [u8; 32],
    pub hpke_public_key: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileCollection {
    pub collection_id: String,
    pub name: String,
    pub role: String,
    pub key_epoch: u32,
    pub history_start_seq: u64,
    pub current_state_start_seq: u64,
    pub collection_key: [u8; 32],
    /// A member was removed without copies of the items: devices that connect later
    /// do not see the older ones yet. Read from the space's metadata.
    pub unsnapshotted: bool,
    /// Why: the space was too large for one key change, not out of room.
    pub unsnapshotted_too_large: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobilePimTemporal {
    pub kind: String,
    pub date: Option<String>,
    pub utc: Option<String>,
    pub local: Option<String>,
    pub timezone: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileLabeledValue {
    pub label: String,
    pub value: String,
    pub raw_head: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobilePostalAddress {
    pub label: String,
    pub raw_head: Option<String>,
    pub po_box: String,
    pub extended: String,
    pub street: String,
    pub locality: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobilePimDraft {
    pub space_id: String,
    pub resource_id: Option<String>,
    pub projection_id: Option<String>,
    pub head_operation_id: Option<String>,
    pub resource_kind: String,
    pub title: String,
    pub completed: bool,
    pub completed_at: Option<String>,
    pub notes: Option<String>,
    pub starts_at: Option<MobilePimTemporal>,
    pub ends_at: Option<MobilePimTemporal>,
    pub due_at: Option<MobilePimTemporal>,
    pub priority: i64,
    pub location: Option<String>,
    pub recurrence_rule: Option<String>,
    pub reminder_minutes: Option<i64>,
    pub categories: Vec<String>,
    pub name_prefix: String,
    pub given_name: String,
    pub middle_name: String,
    pub family_name: String,
    pub name_suffix: String,
    pub emails: Vec<MobileLabeledValue>,
    pub phones: Vec<MobileLabeledValue>,
    pub addresses: Vec<MobilePostalAddress>,
    pub organization: Option<String>,
    pub job_title: Option<String>,
    pub birthday: Option<String>,
    pub url: Option<String>,
    pub favorite: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileRecurrenceOverride {
    pub recurrence_id: MobilePimTemporal,
    pub starts_at: Option<MobilePimTemporal>,
    pub ends_at: Option<MobilePimTemporal>,
    pub title: Option<String>,
    pub notes: Option<String>,
    pub location: Option<String>,
    pub cancelled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobilePimItem {
    pub space_id: String,
    pub resource_id: String,
    pub projection_id: String,
    pub head_operation_id: String,
    pub resource_kind: String,
    pub title: String,
    pub completed: bool,
    pub completed_at: Option<String>,
    pub notes: Option<String>,
    pub starts_at: Option<MobilePimTemporal>,
    pub ends_at: Option<MobilePimTemporal>,
    pub due_at: Option<MobilePimTemporal>,
    pub priority: i64,
    pub location: Option<String>,
    pub recurrence_rule: Option<String>,
    pub recurrence_exdates: Vec<MobilePimTemporal>,
    pub recurrence_rdates: Vec<MobilePimTemporal>,
    pub recurrence_overrides: Vec<MobileRecurrenceOverride>,
    pub recurrence_unsupported: Vec<String>,
    pub reminder_minutes: Option<i64>,
    pub categories: Vec<String>,
    pub name_prefix: String,
    pub given_name: String,
    pub middle_name: String,
    pub family_name: String,
    pub name_suffix: String,
    pub emails: Vec<MobileLabeledValue>,
    pub phones: Vec<MobileLabeledValue>,
    pub addresses: Vec<MobilePostalAddress>,
    pub organization: Option<String>,
    pub job_title: Option<String>,
    pub birthday: Option<String>,
    pub url: Option<String>,
    pub favorite: bool,
    pub conflict: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileProvisionResult {
    pub access_token: String,
    pub device: MobileDeviceSecrets,
    pub collections: Vec<MobileCollection>,
}

/// The space `POST /spaces` answers with, decoded as strictly as before. The listing
/// reads `kamori_engine::catalog::SpaceSummary`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSpaceSummary {
    pub(super) space_id: Uuid,
    pub(super) workspace_id: Uuid,
    pub(super) role: String,
    pub(super) key_epoch: u32,
    pub(super) history_start_seq: u64,
    pub(super) current_state_start_seq: u64,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_metadata: Vec<u8>,
    pub(super) device_key_packages: Vec<DeviceKeyPackage>,
    pub(super) created_at_unix_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSpaceMemberSummary {
    pub(super) user_id: Uuid,
    pub(super) username: String,
    pub(super) role: String,
    pub(super) key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub(super) public_key_bundle: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileListSpaceMembersResponse {
    pub(super) members: Vec<MobileSpaceMemberSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSpaceDeviceSummary {
    pub(super) device_id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) active: bool,
    #[serde(with = "serde_bytes")]
    pub(super) signing_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub(super) hpke_public_key: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileListSpaceDevicesResponse {
    pub(super) devices: Vec<MobileSpaceDeviceSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileMemberRecoveryKeyPackage {
    pub(super) user_id: Uuid,
    pub(super) key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileRotateSpaceKeyRequest {
    pub(super) rotation_id: Uuid,
    pub(super) expected_key_epoch: u32,
    pub(super) new_key_epoch: u32,
    pub(super) base_space_seq: u64,
    #[serde(with = "serde_bytes")]
    pub(super) new_encrypted_metadata: Vec<u8>,
    pub(super) remaining_device_packages: Vec<DeviceKeyPackage>,
    pub(super) remaining_recovery_packages: Vec<MobileMemberRecoveryKeyPackage>,
    pub(super) snapshots: Vec<OperationEnvelopeV1>,
    pub(super) quarantined_streams: Vec<Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileCreateSpaceRequest {
    pub(super) space_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_metadata: Vec<u8>,
    pub(super) device_key_packages: Vec<DeviceKeyPackage>,
    #[serde(with = "serde_bytes")]
    pub(super) encrypted_recovery_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileCreateSpaceResponse {
    pub(super) space: MobileSpaceSummary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileSpaceLifecycleResponse {
    pub(super) changed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileIssuedInviteCode {
    pub code: String,
    pub ttl_minutes: u32,
    pub key_epoch: u32,
    pub current_state_start_seq: u64,
    pub collection_key: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MobileRedeemedInvite {
    pub collection_id: String,
    pub role: String,
    pub key_epoch: u32,
    pub history_start_seq: u64,
    pub current_state_start_seq: u64,
    pub collection_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct MobileSyncConfig {
    pub username: String,
    pub cloud_base_url: String,
    pub sqlite_path: String,
    pub access_token: String,
    pub sqlite_key: [u8; 32],
}

#[derive(Default)]
pub struct MobileSyncRuntime {
    pub last_config: Option<MobileSyncConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileRefreshRequest {
    pub(super) refresh_token: String,
    pub(super) rotation_request_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileRefreshResponse {
    pub(super) access_token: String,
    pub(super) refresh_token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileLogoutRequest {
    pub(super) refresh_token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MobileLogoutResponse {
    pub(super) revoked: bool,
}
