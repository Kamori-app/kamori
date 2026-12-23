use crate::models::{CollectionSummary, DashboardSnapshot, LocalServerStatus, UiError};
use anyhow::Result;
use kamori_engine::{LocalBridgeRunner, LocalDeviceIdentity, SyncStopReason, cloud_http_client};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{File, TryLockError},
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex, PoisonError, RwLock as StdRwLock},
    time::Duration,
};
use tokio::sync::{Mutex, Notify, RwLock, watch};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

pub const FIXED_SQLITE_CACHE_PATH: &str = ".kamori/local-cache.sqlite3";
/// The keychain account of the cache key. A reset keeps the old key under this name
/// followed by the suffix of the files it set aside.
pub const CACHE_KEY_ACCOUNT: &str = "local-cache-key";
/// Next to the cache. Whoever holds the lock on it is the only window of Kamori.
const INSTANCE_LOCK_FILE: &str = "desktop.lock";
/// Where DAV apps find the bridge.
pub const DAV_BIND_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8181);

/// The cache inside the local app data folder. That folder is absolute; a relative
/// one would follow the working directory of the process.
pub fn cache_path_in(app_local_data_dir: &Path) -> Result<PathBuf, String> {
    if !app_local_data_dir.is_absolute() {
        return Err(format!(
            "the local app data folder {} is not absolute",
            app_local_data_dir.display()
        ));
    }
    Ok(app_local_data_dir.join(FIXED_SQLITE_CACHE_PATH))
}

/// The exclusive lock of this process on `.kamori/desktop.lock`, held until it ends.
enum InstanceLock {
    Held(#[allow(dead_code)] File),
    /// Another Kamori holds it.
    Elsewhere,
    Failed(String),
}

impl InstanceLock {
    fn acquire(cache_path: &Path) -> Self {
        let Some(folder) = cache_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
        else {
            return Self::Failed(format!("{} has no folder", cache_path.display()));
        };
        let opened = std::fs::create_dir_all(folder).and_then(|()| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(folder.join(INSTANCE_LOCK_FILE))
        });
        let file = match opened {
            Ok(file) => file,
            Err(error) => return Self::Failed(format!("open the instance lock: {error}")),
        };
        match file.try_lock() {
            Ok(()) => Self::Held(file),
            Err(TryLockError::WouldBlock) => Self::Elsewhere,
            Err(TryLockError::Error(error)) => {
                Self::Failed(format!("lock the instance lock: {error}"))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseBehavior {
    Quit,
    Hide,
    Minimize,
}

impl CloseBehavior {
    pub fn from_value(value: &str) -> Option<Self> {
        match value {
            "quit" => Some(Self::Quit),
            "hide" => Some(Self::Hide),
            "minimize" => Some(Self::Minimize),
            _ => None,
        }
    }
}

/// Signing in, restoring a session and signing out take turns, so that none of them
/// erases or brings back what another one has stored. The turn is taken before every
/// lock of [`DesktopState`], and whoever holds one of those never waits for it.
///
/// Requests may hang, and nobody waits for that: something newer makes a restore give
/// up, and a sign-out or a newer sign-in also a sign-in. Both can be dropped while they
/// wait for the server.
pub struct SessionChanges {
    turn: Mutex<()>,
    end_restore: Notify,
    /// Counts what ends the sign-ins that began before: a sign-out, or a sign-in that
    /// goes on to store its session. A value, unlike a notification, is not missed by
    /// a sign-in that looks only later.
    sign_ins: watch::Sender<u64>,
    /// How many sign-ins are storing their session: from the moment they end the others
    /// until they are done. Such a sign-in holds the turn while its requests take.
    storing: watch::Sender<u32>,
}

impl Default for SessionChanges {
    fn default() -> Self {
        Self {
            turn: Mutex::default(),
            end_restore: Notify::new(),
            sign_ins: watch::Sender::new(0),
            storing: watch::Sender::new(0),
        }
    }
}

/// One sign-in that is storing its session, counted in [`SessionChanges::storing`].
struct Storing<'a>(&'a watch::Sender<u32>);

impl<'a> Storing<'a> {
    fn begin(storing: &'a watch::Sender<u32>) -> Self {
        storing.send_modify(|count| *count += 1);
        Self(storing)
    }
}

impl Drop for Storing<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

/// One sign-in, from its first request until its session is stored. It ends when the
/// user signs out or another sign-in stores its session.
pub struct SignInAttempt {
    began: u64,
    sign_ins: watch::Receiver<u64>,
}

impl SignInAttempt {
    /// Nothing has ended it yet.
    pub fn is_current(&self) -> bool {
        *self.sign_ins.borrow() == self.began
    }

    async fn ended(&self) {
        let mut sign_ins = self.sign_ins.clone();
        let began = self.began;
        // A state that is gone ends it as well.
        let _ = sign_ins.wait_for(|now| *now != began).await;
    }

    /// `work`, unless the attempt ends first: then `work` is dropped at once.
    pub async fn unless_ended<T>(
        &self,
        work: impl Future<Output = Result<T, UiError>>,
    ) -> Result<T, UiError> {
        tokio::select! {
            biased;
            () = self.ended() => Err(sign_in_cancelled()),
            done = work => done,
        }
    }
}

/// The code of a sign-in that a sign-out or another sign-in ended.
pub const SIGN_IN_CANCELLED: &str = "sign_in_cancelled";

pub fn sign_in_cancelled() -> UiError {
    UiError::new(
        SIGN_IN_CANCELLED,
        "the sign-in was ended by a sign-out or by another sign-in",
    )
}

impl SessionChanges {
    /// A restore that a newer sign-in or restore ends fails with [`REPLACED`]. One that
    /// finds a sign-in storing its session finds no session for this window: it does not
    /// wait for the requests of that sign-in, which brings its own session.
    pub async fn restore(
        &self,
        restore: impl Future<Output = Result<bool, UiError>>,
    ) -> Result<bool, UiError> {
        self.end_restore.notify_waiters();
        // From here on, also while this one waits for its turn.
        let newer = self.end_restore.notified();
        let mut storing = self.storing.subscribe();
        let restore = async {
            let _turn = self.turn.lock().await;
            restore.await
        };
        tokio::select! {
            biased;
            () = newer => Err(REPLACED.to_string().into()),
            _ = storing.wait_for(|storing| *storing > 0) => Ok(false),
            restored = restore => restored,
        }
    }

    /// Begins a sign-in, before its first request. Ending older ones is left to the one
    /// that stores its session: a browser sign-in polls in the background and must not
    /// end a password sign-in each time.
    pub fn begin_sign_in(&self) -> SignInAttempt {
        let sign_ins = self.sign_ins.subscribe();
        let began = *sign_ins.borrow();
        SignInAttempt { began, sign_ins }
    }

    /// Only `provision` is given up. `adopt` replaces the stored session and is completed.
    /// Ends every other sign-in, unless this one has ended already.
    pub async fn sign_in(
        &self,
        attempt: &mut SignInAttempt,
        provision: impl Future<Output = Result<(), UiError>>,
        adopt: impl Future<Output = Result<(), UiError>>,
    ) -> Result<(), UiError> {
        self.end_restore.notify_waiters();
        let began = attempt.began;
        let ends_the_others = self.sign_ins.send_if_modified(|now| {
            let current = *now == began;
            if current {
                *now += 1;
            }
            current
        });
        if !ends_the_others {
            return Err(sign_in_cancelled());
        }
        attempt.began = began + 1;
        let _storing = Storing::begin(&self.storing);
        let provision = async {
            let turn = self.turn.lock().await;
            provision.await.map(|()| turn)
        };
        let _turn = attempt.unless_ended(provision).await?;
        adopt.await
    }

    /// A reset of the cache waits for the turn, so that no sign-in or restore opens the
    /// cache meanwhile. A restore gives up: the user asked for the reset after it failed.
    pub async fn reset_cache<T>(&self, reset: impl Future<Output = T>) -> T {
        self.end_restore.notify_waiters();
        let _turn = self.turn.lock().await;
        reset.await
    }

    /// Ends every sign-in that has begun, before it waits for its turn.
    pub async fn sign_out<T>(&self, sign_out: impl Future<Output = T>) -> T {
        self.end_restore.notify_waiters();
        self.sign_ins.send_modify(|now| *now += 1);
        let _turn = self.turn.lock().await;
        sign_out.await
    }

    /// The sign-out of a session that the server has ended, which a sync cycle hands
    /// over. It waits for the turn like any sign-out, but ends no sign-in: the user may
    /// be signing in again already.
    pub async fn sign_out_ended<T>(&self, sign_out: impl Future<Output = T>) -> T {
        let _turn = self.turn.lock().await;
        sign_out.await
    }
}

const REPLACED: &str = "a newer sign-in or sign-out took the place of this one";

#[derive(Clone)]
pub struct DesktopState {
    pub session_changes: Arc<SessionChanges>,
    /// The one client for every request outside the runner: it has timeouts.
    http: reqwest::Client,
    pub cloud_base_url: Arc<RwLock<String>>,
    cache_path: Arc<PathBuf>,
    cache_key_account: Arc<str>,
    instance: Arc<InstanceLock>,
    dav_bind_addr: SocketAddr,
    pub access_token: Arc<RwLock<Option<String>>>,
    pub refresh_token: Arc<RwLock<Option<String>>>,
    pub username: Arc<RwLock<Option<String>>>,
    pub bridge: Arc<Mutex<Option<LocalBridgeRunner>>>,
    pub sync_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// One update of the spaces at a time, from the request to the server until the
    /// runner remembers the result: an older answer never replaces a newer one.
    pub space_updates: Arc<Mutex<()>>,
    pub collections: Arc<RwLock<HashMap<String, CollectionRecord>>>,
    pub device_identity: Arc<RwLock<Option<LocalDeviceIdentity>>>,
    pub dav_credentials: Arc<RwLock<Option<(String, String)>>>,
    pub pending_totp_login: Arc<Mutex<Option<PendingTotpLogin>>>,
    pub pending_browser_login: Arc<Mutex<Option<PendingBrowserLogin>>>,
    /// What the sync cycles of the session have found. Never held across an await.
    pub sync_status: Arc<StdMutex<SyncStatus>>,
    close_behavior: Arc<StdRwLock<CloseBehavior>>,
    /// The pauses before each new try of a sign-out the server did not confirm.
    logout_retry_delays: Arc<StdRwLock<Vec<Duration>>>,
    /// The tasks that try those sign-outs again; aborted when Kamori quits.
    logout_retries: Arc<StdMutex<Vec<JoinHandle<()>>>>,
    /// A test stops the next update of the spaces here, after the server answered and
    /// before anything is stored: it is told, and the update goes on when it says so.
    #[cfg(test)]
    pub before_space_commit: Arc<StdMutex<Option<SpaceCommitPause>>>,
}

/// Where [`DesktopState::before_space_commit`] stops an update: it says it has arrived,
/// then waits.
#[cfg(test)]
pub type SpaceCommitPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// What the sync cycles have found, so that the window can say why sync stopped and the
/// log tells only of changes.
#[derive(Default)]
pub struct SyncStatus {
    /// The code of the failure of the last cycle, `None` after a complete one. After the
    /// server ended the session it stays `session_ended` until the next session begins.
    pub problem: Option<String>,
    /// Why each space stopped in the last cycle that reported on it.
    pub stops: HashMap<uuid::Uuid, SyncStopReason>,
}

#[derive(Clone)]
pub struct PendingTotpLogin {
    pub username: String,
    pub continuation_token: String,
    pub export_key: Vec<u8>,
}

pub struct PendingBrowserLogin {
    pub flow_id: uuid::Uuid,
    pub hpke_private_key: Zeroizing<[u8; 32]>,
}

#[derive(Clone)]
pub struct CollectionRecord {
    pub id: String,
    pub name: String,
    pub cmk: [u8; 32],
    pub key_epoch: u32,
    pub sync_start_seq: u64,
    pub synced_items: u64,
    /// The role of the account in the space does not let it write.
    pub read_only: bool,
    /// A member was removed without copies of the items (the `unsnapshotted` marker of
    /// the space's metadata): devices connected later do not see the older items yet.
    /// Read at each update of the spaces; a space read from the cache has `false`
    /// until then.
    pub unsnapshotted: bool,
    /// Why: the space was too large for one key change, not out of room. Nobody can be
    /// invited to it in this version.
    pub unsnapshotted_too_large: bool,
}

/// When a sign-out the server did not confirm is tried again while Kamori stays open:
/// after 1, 2 and 5 minutes, 8 minutes in all. The token is kept only in the memory of
/// that task; nothing of it is stored.
pub const LOGOUT_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
];

/// No runner: nobody is signed in in this window.
pub fn not_signed_in() -> UiError {
    UiError::new("session_ended", "sign in again")
}

impl DesktopState {
    /// Takes the instance lock next to `cache_path`. Without it the cache is never
    /// opened: see [`Self::require_single_instance`].
    pub fn new(
        default_cloud_base_url: impl Into<String>,
        cache_path: impl Into<PathBuf>,
        cache_key_account: impl Into<String>,
    ) -> Result<Self> {
        Ok(Self::with_http(
            default_cloud_base_url,
            cache_path,
            cache_key_account,
            cloud_http_client()?,
        ))
    }

    /// As [`Self::new`], with a client of the caller: the tests shorten its timeouts.
    pub fn with_http(
        default_cloud_base_url: impl Into<String>,
        cache_path: impl Into<PathBuf>,
        cache_key_account: impl Into<String>,
        http: reqwest::Client,
    ) -> Self {
        let cache_path = cache_path.into();
        let instance = InstanceLock::acquire(&cache_path);
        Self {
            session_changes: Arc::default(),
            http,
            cloud_base_url: Arc::new(RwLock::new(default_cloud_base_url.into())),
            cache_path: Arc::new(cache_path),
            cache_key_account: Arc::from(cache_key_account.into()),
            instance: Arc::new(instance),
            dav_bind_addr: DAV_BIND_ADDR,
            access_token: Arc::new(RwLock::new(None)),
            refresh_token: Arc::new(RwLock::new(None)),
            username: Arc::new(RwLock::new(None)),
            bridge: Arc::new(Mutex::new(None)),
            sync_task: Arc::new(Mutex::new(None)),
            space_updates: Arc::default(),
            collections: Arc::new(RwLock::new(HashMap::new())),
            device_identity: Arc::new(RwLock::new(None)),
            dav_credentials: Arc::new(RwLock::new(None)),
            pending_totp_login: Arc::new(Mutex::new(None)),
            pending_browser_login: Arc::new(Mutex::new(None)),
            sync_status: Arc::default(),
            close_behavior: Arc::new(StdRwLock::new(CloseBehavior::Quit)),
            logout_retry_delays: Arc::new(StdRwLock::new(LOGOUT_RETRY_DELAYS.to_vec())),
            logout_retries: Arc::default(),
            #[cfg(test)]
            before_space_commit: Arc::default(),
        }
    }

    /// The pauses before each new try of a sign-out the server did not confirm.
    pub fn logout_retry_delays(&self) -> Vec<Duration> {
        self.logout_retry_delays
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[cfg(test)]
    pub fn set_logout_retry_delays(&self, delays: &[Duration]) {
        *self
            .logout_retry_delays
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = delays.to_vec();
    }

    /// Keeps a task that tries a sign-out again, so that quitting can stop it.
    pub fn keep_logout_retry(&self, task: JoinHandle<()>) {
        let mut tasks = self
            .logout_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
    }

    /// Stops every new try of a sign-out: Kamori quits, and the tokens go with it.
    pub fn abort_logout_retries(&self) {
        for task in self
            .logout_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain(..)
        {
            task.abort();
        }
    }

    /// Every request to the server goes through this client.
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub async fn cloud_base_url(&self) -> String {
        self.cloud_base_url.read().await.clone()
    }

    /// Where the DAV listener of this window binds.
    pub fn dav_bind_addr(&self) -> SocketAddr {
        self.dav_bind_addr
    }

    /// A port the system chooses: tests run side by side, and next to a real Kamori.
    #[cfg(test)]
    pub fn with_any_dav_port(mut self) -> Self {
        self.dav_bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        self
    }

    /// A state of its own: its own folder, cache and keychain account.
    #[cfg(test)]
    pub fn for_tests(default_cloud_base_url: impl Into<String>) -> Self {
        let id = uuid::Uuid::new_v4();
        let folder = std::env::temp_dir().join(format!("kamori-desktop-{id}"));
        Self::new(
            default_cloud_base_url,
            folder.join(FIXED_SQLITE_CACHE_PATH),
            format!("{CACHE_KEY_ACCOUNT}-test-{id}"),
        )
        .unwrap()
        .with_any_dav_port()
    }

    /// As [`Self::for_tests`], with a client of the test.
    #[cfg(test)]
    pub fn for_tests_with_http(
        default_cloud_base_url: impl Into<String>,
        http: reqwest::Client,
    ) -> Self {
        let id = uuid::Uuid::new_v4();
        let folder = std::env::temp_dir().join(format!("kamori-desktop-{id}"));
        Self::with_http(
            default_cloud_base_url,
            folder.join(FIXED_SQLITE_CACHE_PATH),
            format!("{CACHE_KEY_ACCOUNT}-test-{id}"),
            http,
        )
        .with_any_dav_port()
    }

    pub fn cache_path(&self) -> &Path {
        &self.cache_path
    }

    pub fn cache_key_account(&self) -> &str {
        &self.cache_key_account
    }

    /// Only the window that holds the instance lock touches the cache or the session.
    pub fn require_single_instance(&self) -> Result<(), UiError> {
        match &*self.instance {
            InstanceLock::Held(_) => Ok(()),
            InstanceLock::Elsewhere => Err(UiError::new(
                "already_running",
                "Kamori is already open in another window",
            )),
            // The folder of the cache cannot be used, so neither can the cache.
            InstanceLock::Failed(reason) => Err(UiError::new("cache_unavailable", reason.clone())),
        }
    }

    /// The runner of the session. Signed in means that there is one.
    pub async fn require_runner(&self) -> Result<LocalBridgeRunner, UiError> {
        self.bridge.lock().await.clone().ok_or_else(not_signed_in)
    }

    /// What the listener of `runner`, if there is one, is doing.
    pub async fn listener_status(&self, runner: Option<&LocalBridgeRunner>) -> LocalServerStatus {
        let address = match runner {
            Some(runner) => runner.local_addr().await,
            None => None,
        };
        LocalServerStatus {
            running: address.is_some(),
            bind_addr: address.unwrap_or(self.dav_bind_addr).to_string(),
        }
    }

    #[cfg(test)]
    pub async fn require_access_token(&self) -> Result<String> {
        self.access_token
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not authenticated"))
    }

    pub async fn refresh_token(&self) -> Option<String> {
        self.refresh_token.read().await.clone()
    }

    /// Replaces the tokens of the session, `(access, refresh)`. A refresh token is never
    /// kept without its access token.
    pub async fn set_session_tokens(&self, tokens: Option<(String, String)>) {
        let mut access = self.access_token.write().await;
        let mut refresh = self.refresh_token.write().await;
        for stored in [&mut *access, &mut *refresh] {
            if let Some(current) = stored.as_mut() {
                current.zeroize();
            }
        }
        (*access, *refresh) = tokens.unzip();
    }

    pub async fn username(&self) -> Option<String> {
        self.username.read().await.clone()
    }

    pub async fn set_username(&self, username: Option<String>) {
        *self.username.write().await = username;
    }

    /// Forgets what the session keeps in memory besides its tokens and its runner: the
    /// account, the keys of its spaces, the device identity, the DAV credentials and the
    /// stop reasons of its spaces. The problem of the last cycle stays for the window.
    pub async fn forget_session_in_memory(&self) {
        self.set_username(None).await;
        let mut collections = self.collections.write().await;
        for (_, mut collection) in collections.drain() {
            collection.name.zeroize();
            collection.cmk.zeroize();
        }
        drop(collections);
        if let Some(mut identity) = self.device_identity.write().await.take() {
            identity.signing_private_key.zeroize();
        }
        if let Some((mut username, mut password)) = self.dav_credentials.write().await.take() {
            username.zeroize();
            password.zeroize();
        }
        self.sync_status().stops.clear();
    }

    /// Stops here if a test asked for it with [`Self::before_space_commit`].
    #[cfg(test)]
    pub async fn pause_before_space_commit(&self) {
        let pause = self
            .before_space_commit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some((arrived, go_on)) = pause {
            let _ = arrived.send(());
            let _ = go_on.await;
        }
    }

    pub fn sync_status(&self) -> std::sync::MutexGuard<'_, SyncStatus> {
        self.sync_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub async fn set_backend(&self, cloud_base_url: String) {
        *self.cloud_base_url.write().await = cloud_base_url;
    }

    /// Updates close behavior used by the synchronous window event callback.
    pub fn set_close_behavior(&self, close_behavior: CloseBehavior) {
        *self
            .close_behavior
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = close_behavior;
    }

    /// Returns the active window close behavior used by the main window event handler.
    pub fn close_behavior(&self) -> CloseBehavior {
        *self
            .close_behavior
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub async fn upsert_collection(&self, record: CollectionRecord) {
        self.collections
            .write()
            .await
            .insert(record.id.clone(), record);
    }

    pub async fn list_collections(&self) -> Vec<CollectionSummary> {
        self.collections
            .read()
            .await
            .values()
            .map(|record| CollectionSummary {
                id: record.id.clone(),
                name: record.name.clone(),
                synced_items: record.synced_items,
                unsnapshotted: record.unsnapshotted,
                unsnapshotted_too_large: record.unsnapshotted_too_large,
            })
            .collect()
    }

    pub async fn record_sync_results(&self, applied_by_space: &BTreeMap<uuid::Uuid, u64>) {
        let mut collections = self.collections.write().await;
        for (space_id, amount) in applied_by_space {
            if *amount == 0 {
                continue;
            }
            if let Some(collection) = collections.get_mut(&space_id.to_string()) {
                collection.synced_items = collection.synced_items.saturating_add(*amount);
            }
        }
    }

    pub async fn snapshot(&self) -> DashboardSnapshot {
        let runner = self.bridge.lock().await.clone();
        let server = self.listener_status(runner.as_ref()).await;
        let collections = self.collections.read().await;
        let synced_items_total = collections.values().map(|c| c.synced_items).sum();

        DashboardSnapshot {
            signed_in: runner.is_some(),
            server,
            collections_total: collections.len(),
            synced_items_total,
            sync_problem: self.sync_status().problem.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cache_path_is_inside_the_local_app_data_folder() {
        let folder = std::env::temp_dir().join(format!("kamori-app-data-{}", uuid::Uuid::new_v4()));
        let path = cache_path_in(&folder).unwrap();
        assert!(path.is_absolute(), "{}", path.display());
        assert!(path.starts_with(&folder), "{}", path.display());
        assert!(
            path.ends_with(".kamori/local-cache.sqlite3"),
            "{}",
            path.display()
        );
        assert!(cache_path_in(Path::new("relative/folder")).is_err());

        let state =
            DesktopState::new("https://api.kamori.oddbench.org", &path, CACHE_KEY_ACCOUNT).unwrap();
        state.set_backend("http://127.0.0.1:3000".to_string()).await;
        assert_eq!(state.cache_path(), path);
        assert_eq!(state.cache_key_account(), "local-cache-key");
        drop(state);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[tokio::test]
    async fn sync_counts_are_recorded_for_the_matching_collection() {
        let state = DesktopState::for_tests("https://api.kamori.oddbench.org");
        let first_id = uuid::Uuid::new_v4();
        let second_id = uuid::Uuid::new_v4();
        for (id, name) in [(first_id, "First"), (second_id, "Second")] {
            state
                .upsert_collection(CollectionRecord {
                    id: id.to_string(),
                    name: name.to_string(),
                    cmk: [0_u8; 32],
                    key_epoch: 1,
                    sync_start_seq: 0,
                    synced_items: 0,
                    read_only: false,
                    unsnapshotted: false,
                    unsnapshotted_too_large: false,
                })
                .await;
        }

        state
            .record_sync_results(&BTreeMap::from([(second_id, 4)]))
            .await;

        let collections = state.list_collections().await;
        assert_eq!(
            collections
                .iter()
                .find(|collection| collection.id == first_id.to_string())
                .expect("first collection")
                .synced_items,
            0
        );
        assert_eq!(
            collections
                .iter()
                .find(|collection| collection.id == second_id.to_string())
                .expect("second collection")
                .synced_items,
            4
        );
    }
}
