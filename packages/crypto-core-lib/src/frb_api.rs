use opaque_ke::Ristretto255;
use opaque_ke::argon2::Argon2;
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::key_exchange::tripledh::TripleDh;
use sha2_opaque::Sha512;

mod auth {
    include!("frb_api/auth.rs");
}
mod bridge {
    include!("frb_api/bridge.rs");
}
mod devices {
    include!("frb_api/devices.rs");
}
mod invites {
    include!("frb_api/invites.rs");
}
mod state {
    include!("frb_api/state.rs");
}
mod surface {
    include!("frb_api/surface.rs");
}
mod transport {
    include!("frb_api/transport.rs");
}
pub mod types {
    include!("frb_api/types.rs");
}

pub use types::{
    MobileDeviceSecrets, MobileHeldEdit, MobileIssuedInviteCode, MobileLoginResult, MobilePimDraft,
    MobilePimItem, MobileProvisionResult, MobileRedeemedInvite, MobileSpaceStatus,
    MobileSyncResult,
};

pub struct MobileOpaqueSuite;

impl CipherSuite for MobileOpaqueSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

#[flutter_rust_bridge::frb]
pub async fn mobile_password_login(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    cloud_base_url: String,
    username: String,
    password: String,
    totp_code: Option<String>,
) -> Result<MobileLoginResult, String> {
    with_mobile_session(
        session,
        auth::mobile_password_login_impl(cloud_base_url, username, password, totp_code),
    )
    .await?
}

/// Generates a mobile device identity before any server-side enrollment so
/// Flutter can persist the private keys transactionally in platform storage.
#[flutter_rust_bridge::frb]
pub fn mobile_generate_device_secrets() -> MobileDeviceSecrets {
    devices::generate_device_secrets()
}

#[flutter_rust_bridge::frb]
pub async fn mobile_provision_device_and_spaces(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    cloud_base_url: String,
    access_token: String,
    account_master_key: [u8; 32],
    platform: String,
    device_enrollment_token: Option<String>,
    existing_device: Option<MobileDeviceSecrets>,
) -> Result<MobileProvisionResult, String> {
    with_mobile_session(
        session,
        devices::mobile_provision_device_and_spaces_impl(
            cloud_base_url,
            access_token,
            account_master_key,
            platform,
            device_enrollment_token,
            existing_device,
        ),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_create_collection(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    name: String,
) -> Result<types::MobileCollection, String> {
    with_mobile_session(session, devices::mobile_create_collection_impl(name)).await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_move_collection_to_trash(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    collection_id: String,
) -> Result<(), String> {
    with_mobile_session(
        session,
        devices::mobile_move_collection_to_trash_impl(collection_id),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_import_refresh_token(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    refresh_token: String,
    rotation_request_id: String,
) -> Result<(), String> {
    with_mobile_session(
        session,
        auth::mobile_import_refresh_token_impl(refresh_token, rotation_request_id),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_export_refresh_token(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<Option<String>, String> {
    with_mobile_session(session, auth::mobile_export_refresh_token_impl()).await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_export_refresh_rotation_request_id(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<Option<String>, String> {
    with_mobile_session(
        session,
        auth::mobile_export_refresh_rotation_request_id_impl(),
    )
    .await
}

#[flutter_rust_bridge::frb]
pub async fn mobile_clear_refresh_token(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<(), String> {
    with_mobile_session(session, auth::mobile_clear_refresh_token_impl()).await
}

#[flutter_rust_bridge::frb]
pub async fn mobile_revoke_refresh_session(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    cloud_base_url: String,
    refresh_token: String,
) -> Result<bool, String> {
    with_mobile_session(
        session,
        auth::mobile_revoke_refresh_session_impl(cloud_base_url, refresh_token),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_create_invite_code(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    collection_id: String,
    collection_key: [u8; 32],
    ttl_minutes: u32,
) -> Result<MobileIssuedInviteCode, String> {
    with_mobile_session(
        session,
        invites::mobile_create_invite_code_impl(collection_id, collection_key, ttl_minutes),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_redeem_invite_code(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    invite_code: String,
) -> Result<MobileRedeemedInvite, String> {
    with_mobile_session(
        session,
        invites::mobile_redeem_invite_code_impl(invite_code),
    )
    .await?
}

#[flutter_rust_bridge::frb]
#[allow(clippy::too_many_arguments)]
pub async fn mobile_configure_sync(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    cloud_base_url: String,
    sqlite_path: String,
    access_token: String,
    sqlite_key: [u8; 32],
    device: Option<MobileDeviceSecrets>,
    username: String,
    fresh_session: bool,
) -> Result<(), String> {
    with_mobile_session(
        session,
        bridge::mobile_configure_sync_impl(
            cloud_base_url,
            sqlite_path,
            access_token,
            sqlite_key,
            device,
            username,
            fresh_session,
        ),
    )
    .await?
}

/// Sets aside a local cache that the stored key cannot open, or that has no key
/// (`None`, only after the key store answered "no entry"). Nothing is deleted: the
/// files are renamed with the returned suffix, which the caller also gives to the
/// old key. The file may hold edits that were never sent, so call this only after
/// the user confirmed it.
#[flutter_rust_bridge::frb]
pub async fn mobile_reset_unreadable_cache(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    sqlite_path: String,
    sqlite_key: Option<[u8; 32]>,
) -> Result<String, String> {
    with_mobile_session(
        session,
        bridge::mobile_reset_unreadable_cache_impl(sqlite_path, sqlite_key),
    )
    .await?
}

/// Whether the local cache has any file: the main file, `-wal` or `-shm`. A key may
/// be created only when it has none. A file that cannot be looked at is an error,
/// never "no file".
#[flutter_rust_bridge::frb]
pub async fn mobile_cache_file_exists(sqlite_path: String) -> Result<bool, String> {
    bridge::mobile_cache_file_exists_impl(sqlite_path).await
}

#[flutter_rust_bridge::frb]
pub async fn mobile_sync_now(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<MobileSyncResult, String> {
    with_mobile_session(session, bridge::mobile_sync_now_impl()).await?
}

/// Reads the state of every space from the local cache. No network.
#[flutter_rust_bridge::frb]
pub async fn mobile_space_statuses(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<Vec<MobileSpaceStatus>, String> {
    with_mobile_session(session, bridge::mobile_space_statuses_impl()).await?
}

/// Reads the edits that are not being sent from the local cache. No network.
#[flutter_rust_bridge::frb]
pub async fn mobile_held_edits(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<Vec<MobileHeldEdit>, String> {
    with_mobile_session(session, bridge::mobile_held_edits_impl()).await?
}

/// Puts the blocked edits of a space back in the queue. Sending is a separate call.
#[flutter_rust_bridge::frb]
pub async fn mobile_release_blocked_edits(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    space_id: String,
) -> Result<(), String> {
    with_mobile_session(session, bridge::mobile_release_blocked_edits_impl(space_id)).await?
}

/// Gives up a blocked edit and the edits made from it. Returns how many were lost.
///
/// `shown_chain` is the `chain_digest` of the held edit the user confirmed: the edits
/// made from it. If the chain is another one now, even of the same size, nothing is
/// deleted and the error starts with `edit_changed:`: the app reads the edits again
/// and asks with what it then shows.
#[flutter_rust_bridge::frb]
pub async fn mobile_discard_blocked_edit(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    space_id: String,
    operation_id: String,
    shown_chain: String,
) -> Result<u32, String> {
    with_mobile_session(
        session,
        bridge::mobile_discard_blocked_edit_impl(space_id, operation_id, shown_chain),
    )
    .await?
}

/// Sends the saved edits without the session lease, so that nobody waits for it.
#[flutter_rust_bridge::frb]
pub async fn mobile_send_pending() -> Result<(), String> {
    bridge::mobile_send_pending_impl().await
}

#[flutter_rust_bridge::frb]
pub async fn mobile_list_pim_items(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) -> Result<Vec<MobilePimItem>, String> {
    with_mobile_session(session, bridge::mobile_list_pim_items_impl()).await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_upsert_pim_item(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    draft: MobilePimDraft,
) -> Result<MobilePimItem, String> {
    with_mobile_session(session, bridge::mobile_upsert_pim_item_impl(draft)).await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_delete_pim_item(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    space_id: String,
    resource_id: String,
    projection_id: String,
    head_operation_id: String,
    resource_kind: String,
) -> Result<(), String> {
    with_mobile_session(
        session,
        bridge::mobile_delete_pim_item_impl(
            space_id,
            resource_id,
            projection_id,
            head_operation_id,
            resource_kind,
        ),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_register_collection_key(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    collection_id: String,
    key_epoch: u32,
    sync_start_seq: u64,
    cmk: [u8; 32],
) -> Result<(), String> {
    with_mobile_session(
        session,
        bridge::mobile_register_collection_key_impl(collection_id, key_epoch, sync_start_seq, cmk),
    )
    .await?
}

#[flutter_rust_bridge::frb]
pub async fn mobile_unregister_collection_key(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    collection_id: String,
) -> Result<(), String> {
    with_mobile_session(
        session,
        bridge::mobile_unregister_collection_key_impl(collection_id),
    )
    .await?
}

/// Coordinates the process-global mobile runtime and platform-store operations
/// across foreground and Workmanager engines. Independent of runtime/DB locks.
#[flutter_rust_bridge::frb(opaque)]
pub struct MobileSessionLease {
    guard: tokio::sync::OnceCell<tokio::sync::OwnedMutexGuard<()>>,
}

/// What one stage 4 vector file gave: `skipped` counts the fixed-randomness
/// cases, which a release binding does not run.
#[derive(Clone, Debug)]
pub struct CryptoVectorReport {
    pub file: String,
    pub passed: u32,
    pub skipped: u32,
    /// The ids of the cases whose result differs from the expected one.
    pub failed: Vec<String>,
}

/// Runs every case of one stage 4 vector file (`packages/kamori-crypto/vectors/v2`).
/// Bytes that are no vector file give the code `vector_file_malformed`. Pure and
/// stateless: it reads only its argument.
#[flutter_rust_bridge::frb(sync)]
pub fn run_crypto_vectors(file: Vec<u8>) -> Result<CryptoVectorReport, String> {
    let report = kamori_crypto::v2::vectors::run(&file).map_err(|code| code.as_str().to_owned())?;
    Ok(CryptoVectorReport {
        file: report.file,
        passed: report.passed,
        skipped: report.skipped,
        failed: report.failed,
    })
}

/// The digest of the generated Dart bindings this library was built with. The
/// app refuses the library when it differs from its own copy, because the
/// content hash of flutter_rust_bridge does not cover signatures.
#[flutter_rust_bridge::frb(sync)]
pub fn frb_surface_digest() -> String {
    surface::FRB_SURFACE_DIGEST.to_owned()
}

/// Attach Dart's NativeFinalizer before beginning an async acquisition. Returning
/// a newly acquired opaque handle asynchronously could orphan it if its target
/// engine exits before receiving the result.
#[flutter_rust_bridge::frb(sync)]
pub fn mobile_new_session_lease() -> crate::frb_generated::RustOpaque<MobileSessionLease> {
    crate::frb_generated::RustOpaque::new(MobileSessionLease {
        guard: tokio::sync::OnceCell::new(),
    })
}

#[flutter_rust_bridge::frb]
pub async fn mobile_acquire_session_lease(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
) {
    ensure_mobile_session(&session).await;
}

async fn ensure_mobile_session(session: &MobileSessionLease) {
    session
        .guard
        .get_or_init(|| async { MOBILE_SESSION_COORDINATOR.clone().lock_owned().await })
        .await;
}

static MOBILE_SESSION_COORDINATOR: once_cell::sync::Lazy<std::sync::Arc<tokio::sync::Mutex<()>>> =
    once_cell::sync::Lazy::new(|| std::sync::Arc::new(tokio::sync::Mutex::new(())));

/// Keep native ownership until the operation resolves. Dart's finalizer may
/// drop its own Arc while a headless engine is shutting down; that must not
/// unlock the process-global runtime underneath this native future.
async fn with_mobile_session<T>(
    session: crate::frb_generated::RustOpaque<MobileSessionLease>,
    operation: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    if session.guard.get().is_none() {
        return Err("Mobile session lease has not been acquired".to_string());
    }
    let result = operation.await;
    drop(session);
    Ok(result)
}

#[cfg(test)]
mod vector_runner_tests {
    use super::*;

    fn vector_file(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../kamori-crypto/vectors/v2")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    #[test]
    fn a_deterministic_file_passes_whole() {
        let report = run_crypto_vectors(vector_file("kdf.json")).expect("a vector file");
        assert_eq!(report.file, "kdf");
        assert!(report.passed > 0);
        assert_eq!(report.skipped, 0);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    #[test]
    fn fixed_randomness_cases_are_skipped_in_a_release_binding() {
        let report = run_crypto_vectors(vector_file("sig-hybrid.json")).expect("a vector file");
        assert!(report.passed > 0);
        assert!(report.skipped > 0);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    #[test]
    fn the_mobile_binding_runs_the_account_vector_files() {
        // `frb` turns on `kamori-crypto/vectors-account`; the web engine module does not.
        let report = run_crypto_vectors(vector_file("kit-invite.json")).expect("a vector file");
        assert_eq!(report.file, "kit-invite");
        assert!(report.passed > 0);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    #[test]
    fn bytes_that_are_no_vector_file_are_refused_by_code() {
        assert_eq!(
            run_crypto_vectors(Vec::new()).unwrap_err(),
            "vector_file_malformed"
        );
        assert_eq!(
            run_crypto_vectors(b"{}".to_vec()).unwrap_err(),
            "vector_file_malformed"
        );
    }
}

#[cfg(test)]
mod session_lease_tests {
    use super::*;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    async fn acquire() -> crate::frb_generated::RustOpaque<MobileSessionLease> {
        let session = mobile_new_session_lease();
        mobile_acquire_session_lease(session.clone()).await;
        session
    }

    #[tokio::test]
    async fn unacquired_handle_rejects_operation_without_polling_it() {
        let session = mobile_new_session_lease();
        let ran = std::sync::atomic::AtomicBool::new(false);
        let result = with_mobile_session(session.clone(), async {
            ran.store(true, std::sync::atomic::Ordering::SeqCst);
        })
        .await;
        assert!(result.unwrap_err().contains("has not been acquired"));
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(mobile_export_refresh_token(session).await.is_err());
    }

    #[tokio::test]
    async fn session_lease_excludes_concurrent_engines_and_releases_on_drop() {
        let owner = acquire().await;
        let mut next = std::pin::pin!(acquire());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(next.as_mut().poll(&mut cx), Poll::Pending));
        drop(owner);
        let next_owner = next.await;
        drop(next_owner);
        drop(acquire().await);
    }

    #[tokio::test]
    async fn in_flight_native_operation_retains_lease_after_dart_owner_disposal() {
        let dart_owner = acquire().await;
        let (finish, completion) = tokio::sync::oneshot::channel::<()>();
        let mut native_operation = std::pin::pin!(with_mobile_session(dart_owner.clone(), async {
            completion.await.unwrap()
        },));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            native_operation.as_mut().poll(&mut cx),
            Poll::Pending
        ));
        let mut next = std::pin::pin!(acquire());
        drop(dart_owner);
        assert!(matches!(next.as_mut().poll(&mut cx), Poll::Pending));
        finish.send(()).unwrap();
        native_operation.await.unwrap();
        drop(next.await);
    }

    #[tokio::test]
    async fn abandoned_waiting_engine_does_not_orphan_the_next_lease() {
        let current = acquire().await;
        let dart_owner = mobile_new_session_lease();
        let mut waiting_native_call =
            std::pin::pin!(mobile_acquire_session_lease(dart_owner.clone()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            waiting_native_call.as_mut().poll(&mut cx),
            Poll::Pending
        ));
        drop(dart_owner); // Engine finalization while its native acquisition waits.
        drop(current);
        waiting_native_call.await; // Returns unit, never an undeliverable new Arc.
        drop(acquire().await);
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod credential_tests {
    include!("frb_api/credential_tests.rs");
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod rotation_flow_tests {
    include!("frb_api/rotation_flow_tests.rs");
}
