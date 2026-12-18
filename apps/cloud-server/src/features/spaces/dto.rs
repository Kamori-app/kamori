//! Security-space API models.

use kamori_crypto::operation_envelope::OperationEnvelopeV1;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::features::common::storage::StorageUsage;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SpaceRole {
    Owner,
    Editor,
    Reader,
}

impl SpaceRole {
    pub(crate) fn from_db(value: &str) -> anyhow::Result<Self> {
        match value {
            "owner" => Ok(Self::Owner),
            "editor" => Ok(Self::Editor),
            "reader" => Ok(Self::Reader),
            _ => anyhow::bail!("unknown security-space role"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateSpaceRequest {
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    pub space_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub encrypted_metadata: Vec<u8>,
    pub device_key_packages: Vec<DeviceKeyPackage>,
    #[serde(with = "serde_bytes")]
    pub encrypted_recovery_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SpaceSummary {
    pub space_id: Uuid,
    pub workspace_id: Uuid,
    pub role: SpaceRole,
    pub key_epoch: u32,
    /// Transport cursor immediately before the first operation this membership may read.
    pub history_start_seq: u64,
    /// Cursor immediately before the first operation in the current key epoch.
    pub current_state_start_seq: u64,
    #[serde(with = "serde_bytes")]
    pub encrypted_metadata: Vec<u8>,
    pub device_key_packages: Vec<DeviceKeyPackage>,
    pub created_at_unix_ms: i64,
    /// The space's log usage and its owner account's state.
    pub storage: StorageUsage,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateSpaceResponse {
    pub space: SpaceSummary,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ListSpacesResponse {
    pub spaces: Vec<SpaceSummary>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SpaceMemberSummary {
    pub user_id: Uuid,
    pub username: String,
    pub role: SpaceRole,
    pub key_epoch: u32,
    /// Account-recovery HPKE public bundle published by the member.
    #[serde(with = "serde_bytes")]
    pub public_key_bundle: Vec<u8>,
    /// The administrator suspended this member's account. Only the space owner
    /// sees `true`; everyone else reads `false` (C42).
    #[serde(default)]
    pub suspended: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ListSpaceMembersResponse {
    pub members: Vec<SpaceMemberSummary>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SpaceDeviceSummary {
    pub device_id: Uuid,
    pub user_id: Uuid,
    pub active: bool,
    #[serde(with = "serde_bytes")]
    pub signing_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub hpke_public_key: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ListSpaceDevicesResponse {
    pub devices: Vec<SpaceDeviceSummary>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeviceKeyPackage {
    pub device_id: Uuid,
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutDeviceKeyPackageRequest {
    pub package: DeviceKeyPackage,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutDeviceKeyPackageResponse {
    pub stored: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutRecoveryKeyPackageRequest {
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PutRecoveryKeyPackageResponse {
    pub stored: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RecoverySpaceKeyPackage {
    pub space_id: Uuid,
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ListRecoveryKeyPackagesResponse {
    pub packages: Vec<RecoverySpaceKeyPackage>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RotateSpaceKeyRequest {
    pub rotation_id: Uuid,
    pub expected_key_epoch: u32,
    pub new_key_epoch: u32,
    /// Last operation sequence included in every encrypted snapshot.
    pub base_space_seq: u64,
    #[serde(with = "serde_bytes")]
    pub new_encrypted_metadata: Vec<u8>,
    pub remaining_device_packages: Vec<DeviceKeyPackage>,
    pub remaining_recovery_packages: Vec<MemberRecoveryKeyPackage>,
    pub snapshots: Vec<OperationEnvelopeV1>,
    /// Authenticated streams that were deliberately quarantined and therefore
    /// cannot produce a current-state snapshot.
    pub quarantined_streams: Vec<Uuid>,
}

pub type RevokeSpaceMemberRequest = RotateSpaceKeyRequest;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MemberRecoveryKeyPackage {
    pub user_id: Uuid,
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RevokeSpaceMemberResponse {
    pub revoked: bool,
    pub key_epoch: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RotateSpaceKeyResponse {
    pub rotated: bool,
    pub key_epoch: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SpaceLifecycleResponse {
    pub changed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
        let mut deserializer = rmp_serde::Deserializer::new(bytes).with_human_readable();
        T::deserialize(&mut deserializer).expect("decode msgpack")
    }

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
        let mut body = Vec::new();
        value
            .serialize(
                &mut rmp_serde::Serializer::new(&mut body)
                    .with_struct_map()
                    .with_human_readable(),
            )
            .expect("encode msgpack");
        body
    }

    #[test]
    fn suspended_member_summary_round_trips_in_msgpack() {
        let member = SpaceMemberSummary {
            user_id: Uuid::new_v4(),
            username: "carol".to_owned(),
            role: SpaceRole::Editor,
            key_epoch: 3,
            public_key_bundle: vec![7; 40],
            suspended: true,
        };
        let decoded: SpaceMemberSummary = decode(&encode(&member));
        assert!(decoded.suspended);
        assert_eq!(decoded.public_key_bundle, vec![7; 40]);
        assert_eq!(decoded.user_id, member.user_id);
    }

    #[test]
    fn a_member_summary_without_the_mark_reads_as_not_suspended() {
        #[derive(Serialize)]
        struct Old {
            user_id: Uuid,
            username: String,
            role: SpaceRole,
            key_epoch: u32,
            #[serde(with = "serde_bytes")]
            public_key_bundle: Vec<u8>,
        }
        let old = Old {
            user_id: Uuid::new_v4(),
            username: "dave".to_owned(),
            role: SpaceRole::Reader,
            key_epoch: 1,
            public_key_bundle: vec![1],
        };
        let decoded: SpaceMemberSummary = decode(&encode(&old));
        assert!(!decoded.suspended);
    }
}
