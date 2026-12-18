//! The space catalog cycle of the desktop and the phone: register the device if it
//! signs in with an enrollment token, list the spaces and the account's recovery
//! packages, find each space's key, store the key packages the server lacks, and read
//! each space's metadata.
//!
//! The two clients reach the server through different HTTP stacks, so the catalog
//! asks for it through [`CatalogTransport`], a trait only for this module. What the
//! clients do with the result stays with them: the merge with what they had before,
//! a space whose key is missing here, the edits they hold, and the errors they show.
//! The browser's catalog is TypeScript, so this module is not built for wasm32.

use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
};

use kamori_crypto::{CryptoEngine, EncryptedGroupKey, secret_vault, space_metadata};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tracing::warn;
use uuid::Uuid;

use crate::CloudError;

/// The package that seals a space's key for one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyPackage {
    pub device_id: Uuid,
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

/// A space as `GET /spaces` lists it. The fields the server adds besides these are
/// not read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSummary {
    pub space_id: Uuid,
    /// `owner`, `editor` or `reader`. Anything else, or nothing, can only read.
    #[serde(default)]
    pub role: String,
    pub key_epoch: u32,
    pub history_start_seq: u64,
    pub current_state_start_seq: u64,
    #[serde(with = "serde_bytes")]
    pub encrypted_metadata: Vec<u8>,
    pub device_key_packages: Vec<DeviceKeyPackage>,
}

/// The answer of `GET /spaces`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListSpacesResponse {
    pub spaces: Vec<SpaceSummary>,
}

/// The package that seals a space's key for the account's recovery key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySpaceKeyPackage {
    pub space_id: Uuid,
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

/// The answer of `GET /spaces/recovery-key-packages`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ListRecoveryKeyPackagesResponse {
    pub packages: Vec<RecoverySpaceKeyPackage>,
}

/// The body of `POST /devices`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub enrollment_token: String,
    pub device_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub signing_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub hpke_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub encrypted_name: Vec<u8>,
    pub platform: String,
}

/// A device as the server describes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub device_id: Uuid,
    #[serde(with = "serde_bytes")]
    pub signing_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub hpke_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub encrypted_name: Vec<u8>,
    pub platform: String,
    pub created_at_unix_ms: i64,
    pub last_seen_at_unix_ms: Option<i64>,
}

/// The answer of `POST /devices`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterDeviceResponse {
    pub device: DeviceSummary,
}

/// The body of `POST /spaces/{id}/device-key-packages`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PutDeviceKeyPackageRequest {
    pub package: DeviceKeyPackage,
}

/// The body of `POST /spaces/{id}/recovery-key-package`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PutRecoveryKeyPackageRequest {
    pub key_epoch: u32,
    #[serde(with = "serde_bytes")]
    pub encrypted_key_package: Vec<u8>,
}

/// The answer of both key package uploads.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredResponse {
    pub stored: bool,
}

/// How the catalog reaches the server. Each client sends with its own stack, keeps
/// its own token, and decodes and fails as it always has; the catalog hands each
/// error on unchanged.
pub trait CatalogTransport: Send {
    /// An authenticated `GET` of `path`, decoded as `T`.
    fn get<T: DeserializeOwned + Send>(
        &mut self,
        path: &str,
    ) -> impl Future<Output = anyhow::Result<T>> + Send;

    /// An authenticated `POST` of the MessagePack `body` to `path`. `R` is the answer
    /// the server sends: a client that checks answers decodes it as `R`, and one that
    /// does not can ignore it.
    fn post<R: DeserializeOwned + Send>(
        &mut self,
        path: &str,
        body: Vec<u8>,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// What the catalog needs of the device and the account.
pub struct Provision<'a> {
    pub master_key: &'a [u8; 32],
    pub device_id: Uuid,
    pub hpke_public_key: &'a [u8; 32],
    pub hpke_private_key: &'a [u8; 32],
    pub signing_public_key: [u8; 32],
    /// With a token, the device is registered first. Without one it has its identity.
    pub enrollment_token: Option<String>,
    /// `desktop`, `android` or `ios`.
    pub platform: &'a str,
    /// The device's name, sealed with the master key for the registration.
    pub device_name: &'a [u8],
}

/// A listed space.
#[derive(Clone, Debug)]
pub struct CatalogSpace {
    /// The space as listed, with `device_key_packages` empty: they are read already.
    pub summary: SpaceSummary,
    /// The space's key, and whether this device's own package gave it. `None` when
    /// no package here opens it; the client decides what it keeps of such a space.
    pub key: Option<([u8; 32], bool)>,
    /// The name in the metadata as written, if the key opens it. A blank name is
    /// kept: each client picks its own fallback.
    pub name: Option<String>,
    /// The marker of a removal without snapshots, if the key opens the metadata.
    pub unsnapshotted: Option<space_metadata::Unsnapshotted>,
}

/// The spaces in the server's order, and the ids of all of them.
#[derive(Clone, Debug)]
pub struct Catalog {
    pub spaces: Vec<CatalogSpace>,
    pub listed: BTreeSet<Uuid>,
}

/// Runs the catalog cycle, in this order:
/// 1. with an enrollment token, `POST /devices`;
/// 2. `GET /spaces`, then `GET /spaces/recovery-key-packages`;
/// 3. for each space whose key a package here opens: store this device's package if
///    the key came from the recovery package, then store the recovery package, then
///    read the metadata. A refusal to store a package is let pass
///    ([`tolerate_refusal`]); any other failure ends the cycle.
///
/// A space without a usable package is in the result with `key: None`, without an
/// upload and without an error: one space must not stop the update of the others.
/// Every error is the transport's or the cryptography's, unchanged.
pub async fn provision_device_and_spaces(
    transport: &mut impl CatalogTransport,
    provision: Provision<'_>,
) -> anyhow::Result<Catalog> {
    let Provision {
        master_key,
        device_id,
        hpke_public_key,
        hpke_private_key,
        signing_public_key,
        enrollment_token,
        platform,
        device_name,
    } = provision;
    if let Some(enrollment_token) = enrollment_token {
        let body = encode(&RegisterDeviceRequest {
            enrollment_token,
            device_id,
            signing_public_key: signing_public_key.to_vec(),
            hpke_public_key: hpke_public_key.to_vec(),
            encrypted_name: secret_vault::encrypt(master_key, device_name)?,
            platform: platform.to_string(),
        })?;
        transport
            .post::<RegisterDeviceResponse>("/devices", body)
            .await?;
    }

    let listed: ListSpacesResponse = transport.get("/spaces").await?;
    let recovery: ListRecoveryKeyPackagesResponse =
        transport.get("/spaces/recovery-key-packages").await?;
    let recovery_packages = recovery
        .packages
        .into_iter()
        .map(|package| {
            (
                (package.space_id, package.key_epoch),
                package.encrypted_key_package,
            )
        })
        .collect::<HashMap<_, _>>();

    let ids = listed.spaces.iter().map(|space| space.space_id).collect();
    let mut spaces = Vec::with_capacity(listed.spaces.len());
    for mut summary in listed.spaces {
        let key = usable_space_key(
            &summary,
            device_id,
            hpke_private_key,
            &recovery_packages,
            master_key,
        );
        summary.device_key_packages = Vec::new();
        let Some((space_key, from_device_package)) = key else {
            spaces.push(CatalogSpace {
                summary,
                key: None,
                name: None,
                unsnapshotted: None,
            });
            continue;
        };
        let space_id = summary.space_id;
        if !from_device_package {
            let encrypted = CryptoEngine::encrypt_group_key_for_peer(&space_key, hpke_public_key)?;
            let body = encode(&PutDeviceKeyPackageRequest {
                package: DeviceKeyPackage {
                    device_id,
                    key_epoch: summary.key_epoch,
                    encrypted_key_package: rmp_serde::to_vec_named(&encrypted)?,
                },
            })?;
            let uploaded = transport
                .post::<StoredResponse>(&format!("/spaces/{space_id}/device-key-packages"), body)
                .await;
            tolerate_refusal(uploaded, space_id, "device")?;
        }
        let body = encode(&PutRecoveryKeyPackageRequest {
            key_epoch: summary.key_epoch,
            encrypted_key_package: wrap_recovery_space_key(master_key, &space_key)?,
        })?;
        let uploaded = transport
            .post::<StoredResponse>(&format!("/spaces/{space_id}/recovery-key-package"), body)
            .await;
        tolerate_refusal(uploaded, space_id, "recovery")?;
        let metadata = secret_vault::decrypt(&space_key, &summary.encrypted_metadata).ok();
        let name = metadata.as_deref().and_then(metadata_name);
        let unsnapshotted = metadata.as_deref().and_then(space_metadata::unsnapshotted);
        spaces.push(CatalogSpace {
            summary,
            key: Some((space_key, from_device_package)),
            name,
            unsnapshotted,
        });
    }
    Ok(Catalog {
        spaces,
        listed: ids,
    })
}

/// Only an owner or an editor writes; a role this version does not know only reads.
pub fn reads_only(role: &str) -> bool {
    !matches!(role, "owner" | "editor")
}

/// The current key of a space and whether this device's own package gave it: first
/// the device's package of the current epoch, else the account's recovery package of
/// it. A missing, undecodable or undecryptable package is `None`, never an error.
pub fn usable_space_key(
    space: &SpaceSummary,
    device_id: Uuid,
    hpke_private_key: &[u8; 32],
    recovery_packages: &HashMap<(Uuid, u32), Vec<u8>>,
    master_key: &[u8; 32],
) -> Option<([u8; 32], bool)> {
    let from_device = space
        .device_key_packages
        .iter()
        .find(|package| package.device_id == device_id && package.key_epoch == space.key_epoch)
        .and_then(|package| {
            let encrypted: EncryptedGroupKey =
                rmp_serde::from_slice(&package.encrypted_key_package).ok()?;
            CryptoEngine::decrypt_group_key_from_peer(&encrypted, hpke_private_key).ok()
        });
    if let Some(key) = from_device {
        return Some((key, true));
    }
    let package = recovery_packages.get(&(space.space_id, space.key_epoch))?;
    unwrap_recovery_space_key(master_key, package)
        .ok()
        .map(|key| (key, false))
}

/// Seals a space key for the account's recovery key, as the recovery package stores it.
pub fn wrap_recovery_space_key(
    master_key: &[u8; 32],
    space_key: &[u8; 32],
) -> anyhow::Result<Vec<u8>> {
    let identity = CryptoEngine::derive_account_recovery_keypair(master_key);
    let encrypted = CryptoEngine::encrypt_group_key_for_peer(space_key, &identity.public_key)?;
    Ok(rmp_serde::to_vec_named(&encrypted)?)
}

/// Opens a recovery package with the account's master key.
pub fn unwrap_recovery_space_key(
    master_key: &[u8; 32],
    package: &[u8],
) -> anyhow::Result<[u8; 32]> {
    let encrypted: EncryptedGroupKey = rmp_serde::from_slice(package)?;
    let identity = CryptoEngine::derive_account_recovery_keypair(master_key);
    CryptoEngine::decrypt_group_key_from_peer(&encrypted, &identity.private_key)
}

/// The name in a space's metadata as written, if `key` opens it. The phone reads the
/// name of a space whose key it kept from before with this.
pub fn space_name(key: &[u8; 32], encrypted_metadata: &[u8]) -> Option<String> {
    metadata_name(&secret_vault::decrypt(key, encrypted_metadata).ok()?)
}

/// A refusal to store one key package leaves the key usable and is retried at the
/// next update; any other failure is temporary and ends the update.
pub fn tolerate_refusal(
    result: anyhow::Result<()>,
    space_id: Uuid,
    what: &str,
) -> anyhow::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.downcast_ref::<CloudError>(),
                Some(CloudError::Refused { .. })
            ) =>
        {
            warn!(%space_id, what, "the server refused to store a key package; trying again at the next update");
            Ok(())
        }
        other => other,
    }
}

/// The name of decrypted metadata. The desktop's form (`name`, `unsnapshotted`) and
/// the phone's (`version`, `kind`, `name`) both read; the marker is read apart, by
/// [`space_metadata::unsnapshotted`].
fn metadata_name(plaintext: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct SpaceMetadata {
        #[serde(rename = "version", default = "metadata_version")]
        _version: u8,
        #[serde(rename = "kind", default = "metadata_kind")]
        _kind: String,
        name: Option<String>,
    }
    fn metadata_version() -> u8 {
        1
    }
    fn metadata_kind() -> String {
        "pim".to_string()
    }
    rmp_serde::from_slice::<SpaceMetadata>(plaintext).ok()?.name
}

/// A request body as both clients encode it: a map, ids as strings.
fn encode<T: Serialize>(value: &T) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    value.serialize(
        &mut rmp_serde::Serializer::new(&mut bytes)
            .with_struct_map()
            .with_human_readable(),
    )?;
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests;
