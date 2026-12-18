use ed25519_dalek::SigningKey;
use kamori_engine::catalog::{self, CatalogTransport, DeviceKeyPackage, Provision};
use rand_core::{OsRng, RngCore};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{CryptoEngine, local_bridge_runner::LocalDeviceIdentity, secret_vault};

use super::{
    state::{
        MOBILE_ACCOUNT_MASTER_KEY, MOBILE_COLLECTION_KEYS, MOBILE_DEVICE_SECRETS,
        MOBILE_REFRESH_TOKEN, MOBILE_RUNNER, MOBILE_SYNC_STARTS,
    },
    transport::{
        delete_msgpack_with_auth_refresh, encode_msgpack, get_msgpack_with_auth_refresh,
        post_msgpack_with_auth_refresh, ui_error,
    },
    types::{
        MobileCollection, MobileCreateSpaceRequest, MobileCreateSpaceResponse,
        MobileDeviceSecrets, MobileProvisionResult, MobileSpaceLifecycleResponse,
    },
};

/// The metadata of a space this phone creates.
#[derive(Serialize)]
struct SpaceMetadata {
    #[serde(rename = "version")]
    _version: u8,
    #[serde(rename = "kind")]
    _kind: String,
    name: Option<String>,
}

pub(super) fn generate_device_secrets() -> MobileDeviceSecrets {
    let hpke = CryptoEngine::generate_x25519_keypair();
    let mut signing_private_key = [0_u8; 32];
    OsRng.fill_bytes(&mut signing_private_key);
    MobileDeviceSecrets {
        device_id: Uuid::new_v4().to_string(),
        signing_private_key,
        hpke_private_key: hpke.private_key,
        hpke_public_key: hpke.public_key,
    }
}

/// The phone's way to the server for the space catalog. Each request reads the
/// current refresh token, sends with the access token, and keeps the token that a
/// refresh on the way gave.
struct MobileCatalogTransport {
    base: String,
    current_access_token: String,
}

impl MobileCatalogTransport {
    fn carry(&mut self, rotated: Option<(String, String)>) {
        if let Some((new_access_token, _)) = rotated {
            self.current_access_token = new_access_token;
        }
    }
}

impl CatalogTransport for MobileCatalogTransport {
    async fn get<T: DeserializeOwned + Send>(&mut self, path: &str) -> anyhow::Result<T> {
        let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
        let (answer, rotated): (T, Option<(String, String)>) = get_msgpack_with_auth_refresh(
            &self.base,
            path,
            &self.current_access_token,
            refresh_token.as_deref(),
        )
        .await?;
        self.carry(rotated);
        Ok(answer)
    }

    /// The answer is decoded as `R`, as before, and dropped.
    async fn post<R: DeserializeOwned + Send>(
        &mut self,
        path: &str,
        body: Vec<u8>,
    ) -> anyhow::Result<()> {
        let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
        let (_answer, rotated): (R, Option<(String, String)>) = post_msgpack_with_auth_refresh(
            &self.base,
            path,
            body,
            &self.current_access_token,
            refresh_token.as_deref(),
        )
        .await?;
        self.carry(rotated);
        Ok(())
    }
}

/// The role the app gets for a space. A role that can only read by the catalog's rule
/// ([`catalog::reads_only`]): `reader`, an unknown role, or none, reaches the app as
/// `reader`, so it never writes to a space it may only read.
pub(super) fn collection_role(role: String) -> String {
    if catalog::reads_only(&role) {
        "reader".to_string()
    } else {
        role
    }
}

pub(super) async fn mobile_provision_device_and_spaces_impl(
    cloud_base_url: String,
    access_token: String,
    account_master_key: [u8; 32],
    platform: String,
    device_enrollment_token: Option<String>,
    existing_device: Option<MobileDeviceSecrets>,
) -> Result<MobileProvisionResult, String> {
    let cloud_base_url = crate::local_bridge_runner::normalize_cloud_base_url(&cloud_base_url)
        .map_err(|error| error.to_string())?;
    let platform = platform.trim().to_ascii_lowercase();
    if !matches!(platform.as_str(), "android" | "ios") {
        return Err("mobile platform must be android or ios".to_string());
    }
    let device = existing_device.unwrap_or_else(generate_device_secrets);
    let device_id = Uuid::parse_str(&device.device_id)
        .map_err(|error| format!("invalid mobile device id: {error}"))?;
    let signing_public_key = SigningKey::from_bytes(&device.signing_private_key)
        .verifying_key()
        .to_bytes();
    let device_name: &[u8] = if platform == "ios" {
        b"iPhone or iPad"
    } else {
        b"Android device"
    };
    // Restore/configure has already anchored the runtime to the account vault.
    // A caller's persisted access token can lag the durable native generation.
    let configured = super::state::MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .clone();
    let current_access_token = if let Some(config) = configured {
        if config.cloud_base_url != cloud_base_url {
            return Err("configured mobile endpoint does not match provisioning endpoint".into());
        }
        super::bridge::mobile_runner()
            .await?
            .current_access_token()
            .await
    } else {
        access_token
    };
    let mut transport = MobileCatalogTransport {
        base: cloud_base_url,
        current_access_token,
    };
    let listing = catalog::provision_device_and_spaces(
        &mut transport,
        Provision {
            master_key: &account_master_key,
            device_id,
            hpke_public_key: &device.hpke_public_key,
            hpke_private_key: &device.hpke_private_key,
            signing_public_key,
            enrollment_token: device_enrollment_token,
            platform: &platform,
            device_name,
        },
    )
    .await
    .map_err(ui_error)?;

    let listed_spaces = listing.listed;
    let previous_keys = MOBILE_COLLECTION_KEYS.lock().await.clone();
    let previous_starts = MOBILE_SYNC_STARTS.lock().await.clone();
    let mut collections = Vec::new();
    let mut runtime_keys = std::collections::HashMap::new();
    let mut sync_starts = std::collections::HashMap::new();
    for space in listing.spaces {
        let catalog::CatalogSpace {
            summary: space,
            key,
            name,
            unsnapshotted: marker,
        } = space;
        let id = space.space_id.to_string();
        let Some((key, _from_device_package)) = key else {
            let Some((key_epoch, key)) = previous_keys.get(&id).copied() else {
                tracing::warn!(space_id = %id, key_epoch = space.key_epoch, "skipped a space without a usable key package");
                continue;
            };
            tracing::warn!(space_id = %id, key_epoch = space.key_epoch, "kept the previous key of a space without a usable key package");
            let sync_start = previous_starts.get(&id).copied().unwrap_or(0);
            // Both start fields carry the old start: the app registers the larger one, and
            // the new epoch's start would skip history the old key can still read. The new
            // metadata is sealed with the new key, so an empty name means "keep yours".
            let name = catalog::space_name(&key, &space.encrypted_metadata).unwrap_or_default();
            collections.push(MobileCollection {
                collection_id: id.clone(),
                name,
                role: collection_role(space.role),
                key_epoch,
                history_start_seq: sync_start,
                current_state_start_seq: sync_start,
                collection_key: key,
                // The metadata is sealed with a key this device does not have.
                unsnapshotted: false,
                unsnapshotted_too_large: false,
            });
            runtime_keys.insert(id.clone(), (key_epoch, key));
            sync_starts.insert(id, sync_start);
            continue;
        };
        let name = name
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| format!("Space {}", &id[..8]));
        let unsnapshotted = marker.is_some();
        let unsnapshotted_too_large = marker.is_some_and(|marker| {
            marker.reason == crate::space_metadata::UnsnapshottedReason::TooLarge
        });
        runtime_keys.insert(id.clone(), (space.key_epoch, key));
        sync_starts.insert(
            id.clone(),
            space.history_start_seq.max(space.current_state_start_seq),
        );
        collections.push(MobileCollection {
            collection_id: id,
            name,
            role: collection_role(space.role),
            key_epoch: space.key_epoch,
            history_start_seq: space.history_start_seq,
            current_state_start_seq: space.current_state_start_seq,
            collection_key: key,
            unsnapshotted,
            unsnapshotted_too_large,
        });
    }
    // A runner built now would miss what is not in the statics yet.
    let live = MOBILE_RUNNER.lock().await;
    let previous_keys =
        std::mem::replace(&mut *MOBILE_COLLECTION_KEYS.lock().await, runtime_keys.clone());
    *MOBILE_SYNC_STARTS.lock().await = sync_starts.clone();
    *MOBILE_DEVICE_SECRETS.lock().await = Some(device.clone());
    *MOBILE_ACCOUNT_MASTER_KEY.lock().await = Some(account_master_key);
    if let Some(runner) = live.as_ref() {
        runner
            .set_device_identity(LocalDeviceIdentity {
                device_id,
                signing_private_key: device.signing_private_key,
            })
            .await;
        for space_id in previous_keys.keys().filter(|id| !runtime_keys.contains_key(*id)) {
            let _ = runner.unregister_collection_key(space_id).await;
        }
        for (space_id, (key_epoch, key)) in runtime_keys {
            let sync_start_seq = sync_starts.get(&space_id).copied().unwrap_or(0);
            runner
                .register_collection_key_epoch_from(space_id, key_epoch, key, sync_start_seq)
                .await
                .map_err(|error| error.to_string())?;
        }
        // After the keys of the lost spaces are gone: what they have not sent is held.
        // Not worth failing the update for: it holds again at the next one. Nothing of
        // the edits or of the error is logged.
        if runner
            .hold_edits_of_missing_spaces(&listed_spaces)
            .await
            .is_err()
        {
            tracing::warn!("could not hold the edits of the spaces that left the list");
        }
    }
    drop(live);

    Ok(MobileProvisionResult {
        access_token: transport.current_access_token,
        device,
        collections,
    })
}

pub(super) async fn mobile_create_collection_impl(
    name: String,
) -> Result<MobileCollection, String> {
    let name = name.trim().to_string();
    if name.is_empty() || name.chars().count() > 120 {
        return Err("collection name must contain 1 to 120 characters".to_string());
    }
    let config = super::state::MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .clone()
        .ok_or_else(|| "mobile sync has not been configured yet".to_string())?;
    let device = MOBILE_DEVICE_SECRETS
        .lock()
        .await
        .clone()
        .ok_or_else(|| "mobile device has not been provisioned".to_string())?;
    let device_id = Uuid::parse_str(&device.device_id)
        .map_err(|error| format!("invalid mobile device id: {error}"))?;
    let space_id = Uuid::new_v4();
    let key = CryptoEngine::random_symmetric_key().0;
    let metadata = rmp_serde::to_vec_named(&SpaceMetadata {
        _version: 1,
        _kind: "pim".to_string(),
        name: Some(name.clone()),
    })
    .map_err(|error| error.to_string())?;
    let encrypted_metadata =
        secret_vault::encrypt(&key, &metadata).map_err(|error| error.to_string())?;
    let encrypted_key = CryptoEngine::encrypt_group_key_for_peer(&key, &device.hpke_public_key)
        .map_err(|error| error.to_string())?;
    let account_master_key = MOBILE_ACCOUNT_MASTER_KEY
        .lock()
        .await
        .ok_or_else(|| "account master key is not loaded".to_string())?;
    let request = MobileCreateSpaceRequest {
        space_id,
        encrypted_metadata,
        device_key_packages: vec![DeviceKeyPackage {
            device_id,
            key_epoch: 1,
            encrypted_key_package: rmp_serde::to_vec_named(&encrypted_key)
                .map_err(|error| error.to_string())?,
        }],
        encrypted_recovery_key_package: catalog::wrap_recovery_space_key(&account_master_key, &key)
            .map_err(|error| error.to_string())?,
    };
    let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
    let (_created, _rotated): (MobileCreateSpaceResponse, Option<(String, String)>) =
        post_msgpack_with_auth_refresh(
            &config.cloud_base_url,
            "/spaces",
            encode_msgpack(&request)?,
            &config.access_token,
            refresh_token.as_deref(),
        )
        .await.map_err(ui_error)?;
    super::bridge::install_collection_key(space_id.to_string(), 1, 0, key).await?;
    Ok(MobileCollection {
        collection_id: space_id.to_string(),
        name,
        role: "owner".to_string(),
        key_epoch: 1,
        history_start_seq: 0,
        current_state_start_seq: 0,
        collection_key: key,
        unsnapshotted: false,
        unsnapshotted_too_large: false,
    })
}

pub(super) async fn mobile_move_collection_to_trash_impl(
    collection_id: String,
) -> Result<(), String> {
    let collection_id = Uuid::parse_str(&collection_id)
        .map_err(|error| format!("invalid collection id: {error}"))?;
    let config = super::state::MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .clone()
        .ok_or_else(|| "mobile sync has not been configured yet".to_string())?;
    let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
    let (response, _rotated): (MobileSpaceLifecycleResponse, Option<(String, String)>) =
        delete_msgpack_with_auth_refresh(
            &config.cloud_base_url,
            &format!("/spaces/{collection_id}"),
            &config.access_token,
            refresh_token.as_deref(),
        )
        .await.map_err(ui_error)?;
    if !response.changed {
        return Err("security space was not moved to trash".to_string());
    }
    super::bridge::forget_collection_key(&collection_id.to_string()).await;
    Ok(())
}
