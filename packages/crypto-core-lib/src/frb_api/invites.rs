use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    CipherAlgorithm, CryptoEngine, EncryptedPayload, secret_vault,
    space_metadata::{self, MarkerChange, Unsnapshotted, UnsnapshottedReason},
};

use super::{
    state::{
        MOBILE_ACCOUNT_MASTER_KEY, MOBILE_BRIDGE_RUNTIME, MOBILE_COLLECTION_KEYS,
        MOBILE_DEVICE_SECRETS, MOBILE_REFRESH_TOKEN,
    },
    transport::{
        RotationClock, RotationFailure, RotationTiming, encode_msgpack,
        get_msgpack_with_auth_refresh, msgpack_len, post_msgpack_with_auth_refresh, post_rotation,
        refreshed_access_token, ui_error,
    },
    types::{
        MobileCreateInviteCodeRequest, MobileCreateInviteCodeResponse, MobileIssuedInviteCode,
        MobileListSpaceDevicesResponse, MobileListSpaceMembersResponse,
        MobileMemberRecoveryKeyPackage, MobileRedeemInviteCodeRequest,
        MobileRedeemInviteCodeResponse, MobileRedeemedInvite, MobileRotateSpaceKeyRequest,
    },
};
use kamori_engine::catalog::{
    self, DeviceKeyPackage, ListSpacesResponse, PutDeviceKeyPackageRequest,
    PutRecoveryKeyPackageRequest, SpaceSummary, StoredResponse,
};

fn normalize_invite_code(invite_code: &str) -> String {
    invite_code
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

const INVITE_HASH_DOMAIN: &[u8] = b"kamori:invite:lookup:v1";
const INVITE_KEY_DOMAIN: &[u8] = b"kamori:invite:key:v1";

fn domain_separated_hash(domain: &[u8], normalized_invite_code: &str) -> [u8; 32] {
    let code_bytes = normalized_invite_code.as_bytes();
    let mut input = Vec::with_capacity(domain.len() + 1 + code_bytes.len());
    input.extend_from_slice(domain);
    input.push(0);
    input.extend_from_slice(code_bytes);

    let digest = Sha256::digest(&input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn generate_invite_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = OsRng;
    let mut raw = String::with_capacity(16);
    for _ in 0..16 {
        raw.push(ALPHABET[(rng.next_u32() as usize) % ALPHABET.len()] as char);
    }
    format!(
        "{}-{}-{}-{}",
        &raw[0..4],
        &raw[4..8],
        &raw[8..12],
        &raw[12..16]
    )
}

fn hash_invite_code(invite_code: &str) -> Result<[u8; 32], String> {
    let normalized = normalize_invite_code(invite_code);
    if normalized.len() != 16 {
        return Err("invite code format is invalid".to_string());
    }

    Ok(domain_separated_hash(INVITE_HASH_DOMAIN, &normalized))
}

fn derive_invite_key(invite_code: &str) -> Result<[u8; 32], String> {
    let normalized = normalize_invite_code(invite_code);
    if normalized.len() != 16 {
        return Err("invite code format is invalid".to_string());
    }

    Ok(domain_separated_hash(INVITE_KEY_DOMAIN, &normalized))
}

pub(super) fn wrap_collection_key_with_invite_code(
    collection_key: [u8; 32],
    invite_code: &str,
) -> Result<Vec<u8>, String> {
    let derived_key = derive_invite_key(invite_code)?;
    let nonce = CryptoEngine::random_nonce_24();
    let encrypted = CryptoEngine::encrypt_payload(
        CipherAlgorithm::XChaCha20Poly1305,
        &derived_key,
        &nonce,
        collection_key.as_slice(),
        None,
    )
    .map_err(|error| format!("failed to encrypt collection key for invite: {error}"))?;
    let mut payload = Vec::with_capacity(24 + encrypted.ciphertext.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&encrypted.ciphertext);
    Ok(payload)
}

fn unwrap_collection_key_with_invite_code(
    encrypted_group_key: &[u8],
    invite_code: &str,
) -> Result<[u8; 32], String> {
    if encrypted_group_key.len() < 24 {
        return Err("encrypted invite payload is malformed".to_string());
    }

    let derived_key = derive_invite_key(invite_code)?;
    let nonce = encrypted_group_key[..24].to_vec();
    let ciphertext = encrypted_group_key[24..].to_vec();
    let encrypted_payload = EncryptedPayload {
        algorithm: CipherAlgorithm::XChaCha20Poly1305,
        nonce,
        ciphertext,
    };

    let decrypted = CryptoEngine::decrypt_payload(&encrypted_payload, &derived_key, None)
        .map_err(|error| format!("failed to decrypt invite payload: {error}"))?;

    decrypted
        .try_into()
        .map_err(|_| "decrypted invite payload has invalid key size".to_string())
}

pub(super) async fn mobile_create_invite_code_impl(
    collection_id: String,
    collection_key: [u8; 32],
    ttl_minutes: u32,
) -> Result<MobileIssuedInviteCode, String> {
    create_invite_code(collection_id, collection_key, ttl_minutes, RotationTiming::REAL).await
}

pub(super) async fn create_invite_code(
    collection_id: String,
    collection_key: [u8; 32],
    ttl_minutes: u32,
    timing: RotationTiming,
) -> Result<MobileIssuedInviteCode, String> {
    let _runtime_lease = super::state::MOBILE_RUNTIME_LEASE.lock().await;
    if !(15..=7 * 24 * 60).contains(&ttl_minutes) {
        return Err("ttl_minutes must be between 15 and 10080".to_string());
    }
    let rotated = rotate_for_membership_change(
        &collection_id,
        collection_key,
        MembershipChange::Invite,
        timing,
    )
    .await?;

    let invite_code = generate_invite_code();
    let invite_code_hash = hash_invite_code(&invite_code)?;
    let created: MobileCreateInviteCodeResponse = post_current_session(
        "/invite-codes",
        &MobileCreateInviteCodeRequest {
            space_id: rotated.space_id,
            rotation_id: rotated.rotation_id,
            role: "editor".to_string(),
            invite_code_hash: invite_code_hash.to_vec(),
            encrypted_key_package: wrap_collection_key_with_invite_code(
                rotated.space_key,
                &invite_code,
            )?,
            encrypted_note: None,
            ttl_minutes,
        },
    )
    .await?;
    let _ = created.id;
    Ok(MobileIssuedInviteCode {
        code: invite_code,
        ttl_minutes,
        key_epoch: rotated.key_epoch,
        current_state_start_seq: rotated.base_space_seq,
        collection_key: rotated.space_key,
    })
}

/// Removes a member from a space this device owns and rotates its key. No client
/// offers it yet: the web app removes members on its own (`AppWorkspace.svelte`).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn remove_space_member(
    collection_id: String,
    collection_key: [u8; 32],
    user_id: Uuid,
    timing: RotationTiming,
) -> Result<RotatedSpace, String> {
    let _runtime_lease = super::state::MOBILE_RUNTIME_LEASE.lock().await;
    rotate_for_membership_change(
        &collection_id,
        collection_key,
        MembershipChange::Remove(user_id),
        timing,
    )
    .await
}

/// What a key rotation is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MembershipChange {
    /// A new member will redeem the new key.
    Invite,
    /// This member loses the space.
    Remove(Uuid),
}

/// A rotation the server took, with the key this device now uses.
#[derive(Clone, Debug)]
pub(super) struct RotatedSpace {
    pub(super) space_id: Uuid,
    pub(super) rotation_id: Uuid,
    pub(super) key_epoch: u32,
    pub(super) base_space_seq: u64,
    pub(super) space_key: [u8; 32],
}

/// The refusals of a rotation that the apps say in words. The code comes first, as in
/// every error the apps tell apart.
pub(super) const INVITE_QUOTA_EXCEEDED: &str = "invite_quota_exceeded: nobody can be invited: \
     this space is almost out of room, and every invite writes a copy of all items";
pub(super) const REMOVAL_QUOTA_EXCEEDED: &str = "removal_quota_exceeded: the member was not \
     removed: the server could not check this space's storage. Nothing changed; try again later";
/// The space is past the bounds of one key change (10 000 items, deleted ones
/// included, or 25 MiB of copies). Neither "try later" nor "delete items": neither helps.
pub(super) const INVITE_TOO_LARGE: &str = "invite_too_large: nobody can be invited: this \
     space is too large for a new member to be added in this version. Its items and members \
     are unchanged";
pub(super) const ROTATION_CONFLICT: &str =
    "rotation_conflict: the space changed during the key change. Try again later";
/// The space carries the marker of a removal without snapshots, and the server refused
/// this device's list of streams again after a rebuild: the device skipped the log from
/// before that removal and cannot name every stream (C57). Waiting does not help; a
/// device with the whole log can make the change.
pub(super) const ROTATION_HISTORY_MISSING: &str = "rotation_history_missing: members cannot \
     be changed from this device: it does not have the space's older items, from before a \
     member was removed without a copy of them. Nothing changed";
pub(super) const ROTATION_UNCONFIRMED: &str =
    "rotation_unconfirmed: the server did not confirm the key change. Sync and try again";
/// The body never went out: too little was left of the rotation's time once it was
/// built again. The server has nothing of it, so nothing is asked of the server.
pub(super) const ROTATION_NOT_STARTED: &str = "rotation_not_started: the key change was \
     not sent: too little time was left for it. Nothing changed; try again";

/// Refuses an invite before anything is built when the server last said the space or
/// its owner's account is at the soft limit, or, with `snapshots`, when the log would
/// pass it with them, as the server would.
async fn ensure_invite_room(
    runner: &crate::local_bridge_runner::LocalBridgeRunner,
    space_id: Uuid,
    snapshots: &[crate::operation_envelope::OperationEnvelopeV1],
) -> Result<(), String> {
    let Some(storage) = runner
        .space_storage(space_id)
        .await
        .map_err(|error| error.to_string())?
    else {
        return Ok(());
    };
    let full = storage.account_state != "ok"
        || storage.space_used >= storage.space_soft
        || storage
            .space_used
            .saturating_add(crate::local_bridge_runner::snapshot_charge(snapshots)) > storage.space_soft;
    if full {
        return Err(INVITE_QUOTA_EXCEEDED.to_string());
    }
    Ok(())
}

/// One rotation body, as it goes out.
struct Prepared {
    request: MobileRotateSpaceKeyRequest,
    /// Decrypted metadata as it was before the rotation.
    metadata: Vec<u8>,
    space_key: [u8; 32],
}

/// The server's refusal of a rotation that does not fit one key change: past its
/// bounds (`rotation_too_large`) or over the route's body size (`payload_too_large`).
fn refused_as_too_large(status: u16, code: &str) -> bool {
    matches!((status, code), (400, "rotation_too_large") | (413, "payload_too_large"))
}

impl Prepared {
    /// Whether the body is past the bounds of one key change, as the server counts it.
    /// The body is measured as it would be written, not encoded into a second copy.
    fn past(&self, bounds: crate::rotation_bounds::RotationBounds) -> Result<bool, String> {
        let body_len = msgpack_len(&self.request)?;
        let lens = self.request.snapshots.iter().map(|snapshot| snapshot.ciphertext.len());
        Ok(bounds.exceeded(lens, body_len))
    }

    /// The same removal without any snapshot, under a new rotation id: every stream of
    /// the log is reported as left out, and the metadata says so and why.
    fn without_snapshots(&self, reason: UnsnapshottedReason) -> Result<Self, String> {
        let request = &self.request;
        let mut quarantined_streams = request
            .snapshots
            .iter()
            .map(|snapshot| snapshot.stream_id)
            .chain(request.quarantined_streams.iter().copied())
            .collect::<Vec<_>>();
        quarantined_streams.sort_unstable();
        quarantined_streams.dedup();
        let marker = MarkerChange::Set(Unsnapshotted {
            base_space_seq: request.base_space_seq,
            key_epoch: request.new_key_epoch,
            reason,
        });
        let new_encrypted_metadata = secret_vault::encrypt(
            &self.space_key,
            &space_metadata::with_marker(&self.metadata, marker),
        )
        .map_err(|error| format!("failed to encrypt space metadata: {error}"))?;
        Ok(Self {
            request: MobileRotateSpaceKeyRequest {
                rotation_id: Uuid::new_v4(),
                new_encrypted_metadata,
                snapshots: Vec::new(),
                quarantined_streams,
                ..request.clone()
            },
            metadata: self.metadata.clone(),
            space_key: self.space_key,
        })
    }
}

/// This phone's key of the space's current epoch, from its own device package, if
/// the server lists one that opens.
async fn this_device_key(space: &SpaceSummary) -> Option<[u8; 32]> {
    let device = MOBILE_DEVICE_SECRETS.lock().await.clone()?;
    let device_id = Uuid::parse_str(&device.device_id).ok()?;
    let package = space
        .device_key_packages
        .iter()
        .find(|package| package.device_id == device_id && package.key_epoch == space.key_epoch)?;
    let encrypted: crate::EncryptedGroupKey =
        rmp_serde::from_slice(&package.encrypted_key_package).ok()?;
    CryptoEngine::decrypt_group_key_from_peer(&encrypted, &device.hpke_private_key).ok()
}

/// Syncs the space and builds a rotation from what this device then knows.
///
/// `known` is the epoch and key the rotation starts from. When another device of the
/// owner changed the key meanwhile, this phone takes the new epoch's key from its own
/// device package, syncs once more and builds on it; without such a package the space
/// changed in a way it cannot follow yet, which is a conflict.
async fn prepare_rotation(
    runner: &crate::local_bridge_runner::LocalBridgeRunner,
    space_id: Uuid,
    known: &mut (u32, [u8; 32]),
    change: MembershipChange,
) -> Result<Prepared, String> {
    let report = runner.sync_space(space_id).await;
    super::bridge::persist_runner_refresh_token().await?;
    if let Some(stop) = report.stopped {
        return Err(stop.message);
    }
    // The server takes only the current key, so an edit left behind would be stuck.
    // Held edits are stuck already and do not keep anybody from being invited.
    let unsent = runner
        .space_statuses()
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .any(|status| status.space_id == space_id && status.pending > 0);
    if unsent {
        return Err("some edits of this space have not been sent yet; sync and retry".to_string());
    }
    let spaces: ListSpacesResponse = get_current_session("/spaces").await?;
    let space = spaces
        .spaces
        .into_iter()
        .find(|space| space.space_id == space_id)
        .ok_or_else(|| "security space is no longer accessible".to_string())?;
    if space.role != "owner" {
        return Err("only the space owner can change its members".to_string());
    }
    if space.key_epoch != known.0 {
        if space.key_epoch < known.0 {
            return Err(ROTATION_CONFLICT.to_string());
        }
        let key = this_device_key(&space)
            .await
            .ok_or_else(|| ROTATION_CONFLICT.to_string())?;
        super::bridge::install_collection_key(
            space_id.to_string(),
            space.key_epoch,
            space.history_start_seq.max(space.current_state_start_seq),
            key,
        )
        .await?;
        *known = (space.key_epoch, key);
        let report = runner.sync_space(space_id).await;
        super::bridge::persist_runner_refresh_token().await?;
        if let Some(stop) = report.stopped {
            return Err(stop.message);
        }
    }
    let (expected_key_epoch, collection_key) = *known;
    if change == MembershipChange::Invite {
        // Nothing is built for an invite the server would refuse anyway.
        ensure_invite_room(runner, space_id, &[]).await?;
    }

    let members: MobileListSpaceMembersResponse =
        get_current_session(&format!("/spaces/{space_id}/members")).await?;
    let devices: MobileListSpaceDevicesResponse =
        get_current_session(&format!("/spaces/{space_id}/devices")).await?;
    let leaving = match change {
        MembershipChange::Invite => None,
        MembershipChange::Remove(user_id) => {
            let member = members.members.iter().find(|member| member.user_id == user_id);
            if member.is_none_or(|member| member.role == "owner") {
                return Err("the member is no longer active in this space".to_string());
            }
            Some(user_id)
        }
    };
    let new_key_epoch = expected_key_epoch
        .checked_add(1)
        .ok_or_else(|| "security-space key epoch overflow".to_string())?;
    let new_space_key = CryptoEngine::random_symmetric_key().0;
    let remaining_device_packages = devices
        .devices
        .into_iter()
        .filter(|device| device.active && Some(device.user_id) != leaving)
        .map(|device| {
            let public_key: [u8; 32] = device
                .hpke_public_key
                .try_into()
                .map_err(|_| "member device HPKE public key is invalid".to_string())?;
            let encrypted =
                CryptoEngine::encrypt_group_key_for_peer(&new_space_key, &public_key)
                    .map_err(|error| error.to_string())?;
            Ok(DeviceKeyPackage {
                device_id: device.device_id,
                key_epoch: new_key_epoch,
                encrypted_key_package: rmp_serde::to_vec_named(&encrypted)
                    .map_err(|error| error.to_string())?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    #[derive(serde::Deserialize)]
    struct AccountPublicKeyBundleV2 {
        version: u8,
        #[serde(with = "serde_bytes")]
        account_recovery_public_key: Vec<u8>,
    }
    let remaining_recovery_packages = members
        .members
        .into_iter()
        .filter(|member| Some(member.user_id) != leaving)
        .map(|member| {
            let bundle: AccountPublicKeyBundleV2 =
                rmp_serde::from_slice(&member.public_key_bundle)
                    .map_err(|_| format!("member {} has an invalid recovery key", member.username))?;
            if bundle.version != 2 {
                return Err(format!(
                    "member {} has an unsupported recovery key",
                    member.username
                ));
            }
            let public_key: [u8; 32] = bundle
                .account_recovery_public_key
                .try_into()
                .map_err(|_| format!("member {} has an invalid recovery key", member.username))?;
            let encrypted =
                CryptoEngine::encrypt_group_key_for_peer(&new_space_key, &public_key)
                    .map_err(|error| error.to_string())?;
            Ok(MobileMemberRecoveryKeyPackage {
                user_id: member.user_id,
                key_epoch: new_key_epoch,
                encrypted_key_package: rmp_serde::to_vec_named(&encrypted)
                    .map_err(|error| error.to_string())?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    // The base, the snapshots and the items left out come from one read of the cache.
    let inputs = runner
        .rotation_inputs(space_id, new_key_epoch, new_space_key)
        .await
        .map_err(|error| error.to_string())?;
    if change == MembershipChange::Invite {
        ensure_invite_room(runner, space_id, &inputs.snapshots).await?;
    }
    let metadata = secret_vault::decrypt(&collection_key, &space.encrypted_metadata)
        .map_err(|error| format!("failed to decrypt space metadata: {error}"))?;
    let marker = if inputs.quarantined_streams.is_empty() {
        MarkerChange::Clear
    } else {
        MarkerChange::Keep
    };
    let new_encrypted_metadata =
        secret_vault::encrypt(&new_space_key, &space_metadata::with_marker(&metadata, marker))
            .map_err(|error| format!("failed to encrypt space metadata: {error}"))?;
    Ok(Prepared {
        request: MobileRotateSpaceKeyRequest {
            rotation_id: Uuid::new_v4(),
            expected_key_epoch,
            new_key_epoch,
            base_space_seq: inputs.base,
            new_encrypted_metadata,
            remaining_device_packages,
            remaining_recovery_packages,
            snapshots: inputs.snapshots,
            quarantined_streams: inputs.quarantined_streams,
        },
        metadata,
        space_key: new_space_key,
    })
}
/// Rotates a space's key for a new or a leaving member.
///
/// The body is sent by [`post_rotation`] with a fresh access token. A conflict (another
/// device wrote or changed the key, or the space's members, devices or streams moved
/// while it was built) is answered by one sync and one new build under a new rotation
/// id, on the epoch the server then has. A removal the
/// server has no room for, or one past the bounds of one key change, goes without
/// snapshots, also under a new rotation id; an invite past those bounds is refused.
/// When no answer said whether the change was made, the space's epoch is read once:
/// the new key counts only when it opens the metadata the server now holds. A body
/// that was never sent is `rotation_not_started`, without that read. A stream list
/// refused again in a space left without snapshots is `rotation_history_missing`.
///
/// The budget of `timing` starts once the first body is built (a rebuild counts
/// against it), and no send starts that what is left of it could cut short.
async fn rotate_for_membership_change(
    collection_id: &str,
    collection_key: [u8; 32],
    change: MembershipChange,
    timing: RotationTiming,
) -> Result<RotatedSpace, String> {
    let space_id = Uuid::parse_str(collection_id)
        .map_err(|error| format!("invalid collection id: {error}"))?;
    let (expected_key_epoch, registered_key) = MOBILE_COLLECTION_KEYS
        .lock()
        .await
        .get(collection_id)
        .copied()
        .ok_or_else(|| "security-space key is not registered".to_string())?;
    if registered_key != collection_key {
        return Err("the supplied security-space key is stale".to_string());
    }
    let mut clock: Option<RotationClock> = None;
    let runner = super::bridge::mobile_runner().await?;
    let path = match change {
        MembershipChange::Invite => format!("/spaces/{space_id}/rotate-key"),
        MembershipChange::Remove(user_id) => {
            format!("/spaces/{space_id}/members/{user_id}/revoke")
        }
    };
    let mut access_token: Option<String> = None;
    let mut rebuilt = false;
    let mut known = (expected_key_epoch, collection_key);
    loop {
        let mut prepared = prepare_rotation(&runner, space_id, &mut known, change).await?;
        let clock = &*clock.get_or_insert_with(|| RotationClock::start(timing));
        let mut repeated_without_snapshots = false;
        // Past the bounds of one key change nothing would get through: a removal goes
        // without snapshots at once, an invite is not made.
        if prepared.past(timing.bounds)? {
            match change {
                MembershipChange::Invite => return Err(INVITE_TOO_LARGE.to_string()),
                MembershipChange::Remove(_) => {
                    prepared = prepared.without_snapshots(UnsnapshottedReason::TooLarge)?;
                    repeated_without_snapshots = true;
                }
            }
        }
        let outcome = loop {
            let token = match access_token.as_mut() {
                Some(token) => token,
                // Once, right before the first body goes out: a token about to expire
                // would cost a whole upload.
                None => access_token.insert(refreshed_access_token(&cloud_base_url().await?).await?),
            };
            let outcome = submit(&prepared, &path, token, clock).await;
            match &outcome {
                Err(RotationFailure::Refused { status: 429, code })
                    if code == "removal_too_large"
                        && matches!(change, MembershipChange::Remove(_))
                        && !repeated_without_snapshots =>
                {
                    prepared = prepared.without_snapshots(UnsnapshottedReason::NoRoom)?;
                    repeated_without_snapshots = true;
                }
                Err(RotationFailure::Refused { status, code })
                    if refused_as_too_large(*status, code)
                        && matches!(change, MembershipChange::Remove(_))
                        && !repeated_without_snapshots =>
                {
                    prepared = prepared.without_snapshots(UnsnapshottedReason::TooLarge)?;
                    repeated_without_snapshots = true;
                }
                _ => break outcome,
            }
        };
        match outcome {
            Ok(()) => return finish_rotation(collection_id, space_id, &prepared).await,
            // Never a conflict: a new build would be just as large.
            Err(RotationFailure::Refused { status, code })
                if change == MembershipChange::Invite && refused_as_too_large(status, &code) =>
            {
                return Err(INVITE_TOO_LARGE.to_string());
            }
            Err(RotationFailure::Refused { status, code })
                if status == 409 || (status == 400 && code == "invalid_request") =>
            {
                if rebuilt {
                    // A stream list refused again in a space left without snapshots:
                    // this device skipped the log before that removal (C57).
                    let history_missing = status == 400
                        && space_metadata::unsnapshotted(&prepared.metadata).is_some();
                    return Err(if history_missing {
                        ROTATION_HISTORY_MISSING
                    } else {
                        ROTATION_CONFLICT
                    }
                    .to_string());
                }
                rebuilt = true;
            }
            Err(RotationFailure::Refused { status: 429, code }) if code == "quota_exceeded" => {
                return Err(match change {
                    MembershipChange::Invite => INVITE_QUOTA_EXCEEDED,
                    MembershipChange::Remove(_) => REMOVAL_QUOTA_EXCEEDED,
                }
                .to_string());
            }
            Err(RotationFailure::Refused { status, code }) => {
                // `code` is Kamori's (`^[a-z0-9_]{1,64}$`); the server's text is never kept.
                return Err(format!(
                    "rotation_refused: {code}: the server refused the key change ({status})"
                ));
            }
            Err(RotationFailure::Failed(error)) => return Err(error),
            // Never sent: the server cannot hold it, so it is not asked.
            Err(RotationFailure::NotStarted) => return Err(ROTATION_NOT_STARTED.to_string()),
            Err(RotationFailure::Unconfirmed) => {
                if rotation_is_on_the_server(space_id, &prepared).await {
                    return finish_rotation(collection_id, space_id, &prepared).await;
                }
                return Err(ROTATION_UNCONFIRMED.to_string());
            }
        }
    }
}

async fn cloud_base_url() -> Result<String, String> {
    MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .as_ref()
        .map(|config| config.cloud_base_url.clone())
        .ok_or_else(|| "mobile sync has not been configured yet".to_string())
}

/// Sends one body and checks that the answer names the new epoch.
async fn submit(
    prepared: &Prepared,
    path: &str,
    access_token: &mut String,
    clock: &RotationClock,
) -> Result<(), RotationFailure> {
    #[derive(serde::Deserialize)]
    struct Answer {
        key_epoch: u32,
    }
    let body = encode_msgpack(&prepared.request).map_err(RotationFailure::Failed)?;
    let base = cloud_base_url().await.map_err(RotationFailure::Failed)?;
    let answer: Answer = post_rotation(&base, access_token, path, body, clock).await?;
    if answer.key_epoch != prepared.request.new_key_epoch {
        return Err(RotationFailure::Failed(
            "server returned an invalid key-rotation result".to_string(),
        ));
    }
    Ok(())
}

/// Whether the server holds this rotation although no answer said so: the space is at
/// its epoch, and its metadata opens with its key. Another device's rotation to the
/// same epoch has another key.
async fn rotation_is_on_the_server(space_id: Uuid, prepared: &Prepared) -> bool {
    let Ok(spaces) = get_current_session::<ListSpacesResponse>("/spaces").await else {
        return false;
    };
    spaces.spaces.into_iter().any(|space| {
        space.space_id == space_id
            && space.key_epoch == prepared.request.new_key_epoch
            && secret_vault::decrypt(&prepared.space_key, &space.encrypted_metadata).is_ok()
    })
}

/// The new key reads the log from the rotation's base on.
async fn finish_rotation(
    collection_id: &str,
    space_id: Uuid,
    prepared: &Prepared,
) -> Result<RotatedSpace, String> {
    let request = &prepared.request;
    super::bridge::install_collection_key(
        collection_id.to_string(),
        request.new_key_epoch,
        request.base_space_seq,
        prepared.space_key,
    )
    .await?;
    Ok(RotatedSpace {
        space_id,
        rotation_id: request.rotation_id,
        key_epoch: request.new_key_epoch,
        base_space_seq: request.base_space_seq,
        space_key: prepared.space_key,
    })
}

pub(super) async fn mobile_redeem_invite_code_impl(
    invite_code: String,
) -> Result<MobileRedeemedInvite, String> {
    let config = {
        let runtime = MOBILE_BRIDGE_RUNTIME.lock().await;
        runtime
            .last_config
            .clone()
            .ok_or_else(|| "mobile sync runtime has not been configured yet".to_string())?
    };

    let invite_code_hash = hash_invite_code(&invite_code)?;

    let request = MobileRedeemInviteCodeRequest {
        invite_code_hash: invite_code_hash.to_vec(),
    };
    let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
    let body = encode_msgpack(&request)?;
    let (redeemed, _rotated): (MobileRedeemInviteCodeResponse, Option<(String, String)>) =
        post_msgpack_with_auth_refresh(
            &config.cloud_base_url,
            "/invite-codes/redeem",
            body,
            &config.access_token,
            refresh_token.as_deref(),
        )
        .await.map_err(ui_error)?;

    let collection_key = unwrap_collection_key_with_invite_code(
        &redeemed.encrypted_key_package,
        &invite_code,
    )?;
    let collection_id = redeemed.space_id.to_string();

    let device = MOBILE_DEVICE_SECRETS
        .lock()
        .await
        .clone()
        .ok_or_else(|| "mobile device has not been provisioned".to_string())?;
    let account_master_key = MOBILE_ACCOUNT_MASTER_KEY
        .lock()
        .await
        .as_ref()
        .copied()
        .ok_or_else(|| "account master key is not loaded".to_string())?;
    let device_id = Uuid::parse_str(&device.device_id)
        .map_err(|error| format!("invalid mobile device id: {error}"))?;
    let encrypted_device_key = CryptoEngine::encrypt_group_key_for_peer(
        &collection_key,
        &device.hpke_public_key,
    )
    .map_err(|error| error.to_string())?;
    let device_request = PutDeviceKeyPackageRequest {
        package: DeviceKeyPackage {
            device_id,
            key_epoch: redeemed.key_epoch,
            encrypted_key_package: rmp_serde::to_vec_named(&encrypted_device_key)
                .map_err(|error| error.to_string())?,
        },
    };
    post_current_session::<_, StoredResponse>(
        &format!("/spaces/{}/device-key-packages", redeemed.space_id),
        &device_request,
    )
    .await?;
    let recovery_request = PutRecoveryKeyPackageRequest {
        key_epoch: redeemed.key_epoch,
        encrypted_key_package: catalog::wrap_recovery_space_key(
            &account_master_key,
            &collection_key,
        )
        .map_err(|error| error.to_string())?,
    };
    post_current_session::<_, StoredResponse>(
        &format!("/spaces/{}/recovery-key-package", redeemed.space_id),
        &recovery_request,
    )
    .await?;

    super::bridge::install_collection_key(
        collection_id.clone(),
        redeemed.key_epoch,
        redeemed
            .history_start_seq
            .max(redeemed.current_state_start_seq),
        collection_key,
    )
    .await?;

    Ok(MobileRedeemedInvite {
        collection_id,
        role: redeemed.role,
        key_epoch: redeemed.key_epoch,
        history_start_seq: redeemed.history_start_seq,
        current_state_start_seq: redeemed.current_state_start_seq,
        collection_key,
    })
}

async fn post_current_session<T, R>(path: &str, payload: &T) -> Result<R, String>
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
{
    let config = MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .clone()
        .ok_or_else(|| "mobile sync has not been configured yet".to_string())?;
    let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
    let (response, _rotated) = post_msgpack_with_auth_refresh(
        &config.cloud_base_url,
        path,
        encode_msgpack(payload)?,
        &config.access_token,
        refresh_token.as_deref(),
    )
    .await.map_err(ui_error)?;
    Ok(response)
}

async fn get_current_session<R>(path: &str) -> Result<R, String>
where
    R: serde::de::DeserializeOwned,
{
    let config = MOBILE_BRIDGE_RUNTIME
        .lock()
        .await
        .last_config
        .clone()
        .ok_or_else(|| "mobile sync has not been configured yet".to_string())?;
    let refresh_token = MOBILE_REFRESH_TOKEN.lock().await.clone();
    let (response, _rotated) = get_msgpack_with_auth_refresh(
        &config.cloud_base_url,
        path,
        &config.access_token,
        refresh_token.as_deref(),
    )
    .await.map_err(ui_error)?;
    Ok(response)
}

#[cfg(test)]
// This module installs a `#[global_allocator]` (a thread-local counter) for the whole
// crypto-core-lib lib test binary, so a second allocator-sensitive test must account
// for it.
mod past_tests {
    use super::*;
    use crate::{
        operation_envelope::{EnvelopeCipherSuite, EnvelopeKind, OperationEnvelopeV1},
        rotation_bounds::RotationBounds,
    };
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
    };

    /// The system allocator, counting what each thread asks of it.
    struct Counting;

    thread_local! {
        static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    }

    fn count(bytes: usize) {
        let _ = ALLOCATED.try_with(|allocated| allocated.set(allocated.get() + bytes));
    }

    // SAFETY: every call goes to `System` unchanged; only a thread-local count is kept.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count(layout.size());
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            count(layout.size());
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            count(new_size);
            unsafe { System.realloc(ptr, layout, new_size) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    /// Bytes this thread allocated while `run` ran.
    fn allocated_by<T>(run: impl FnOnce() -> T) -> (T, usize) {
        let before = ALLOCATED.with(Cell::get);
        let value = run();
        (value, ALLOCATED.with(Cell::get) - before)
    }

    fn snapshot(len: usize) -> OperationEnvelopeV1 {
        OperationEnvelopeV1 {
            space_id: Uuid::from_u128(1),
            stream_id: Uuid::new_v4(),
            client_op_id: Uuid::new_v4(),
            author_device_id: Uuid::from_u128(2),
            key_epoch: 2,
            envelope_kind: EnvelopeKind::Snapshot,
            cipher_suite: EnvelopeCipherSuite::Xchacha20Poly1305,
            nonce: vec![1; 24],
            ciphertext: vec![7; len],
            signature: vec![3; 64],
        }
    }

    fn prepared(snapshots: Vec<OperationEnvelopeV1>) -> Prepared {
        Prepared {
            request: MobileRotateSpaceKeyRequest {
                rotation_id: Uuid::new_v4(),
                expected_key_epoch: 1,
                new_key_epoch: 2,
                base_space_seq: 4,
                new_encrypted_metadata: vec![5; 80],
                remaining_device_packages: Vec::new(),
                remaining_recovery_packages: Vec::new(),
                snapshots,
                quarantined_streams: vec![Uuid::from_u128(3)],
            },
            metadata: Vec::new(),
            space_key: [0; 32],
        }
    }

    /// `past` counts the body's bytes as they would be written, without a second copy
    /// of a body that may be ~30 MiB: it allocates next to nothing, and still sees the
    /// body's exact length.
    #[test]
    fn past_measures_without_reencoding() {
        let prepared = prepared(vec![snapshot(4 << 20), snapshot(1 << 20)]);
        let body_len = encode_msgpack(&prepared.request).unwrap().len();
        let fits = RotationBounds {
            body_bytes: body_len,
            ..RotationBounds::SERVER
        };
        let (past, allocated) = allocated_by(|| prepared.past(fits));
        assert!(!past.unwrap());
        assert!(allocated < 64 * 1024, "past allocated {allocated} bytes for a {body_len}-byte body");
        let one_byte_short = RotationBounds {
            body_bytes: body_len - 1,
            ..RotationBounds::SERVER
        };
        assert!(prepared.past(one_byte_short).unwrap());
    }
}
