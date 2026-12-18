//! The sync cycle: every space is received and sent on its own, and a space that
//! cannot go on says why.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::Future,
    sync::Arc,
};

use anyhow::{Context, Result};
use rusqlite::Connection;
use tokio::sync::OwnedRwLockReadGuard;
use tracing::warn;
use uuid::Uuid;

use super::{
    CloudError, HeldEdit, LocalBridgeRunner, LocalBridgeState, MaybeSend, SpaceStatus,
    SpaceSyncReport, SyncStop, SyncStopReason, apply, cache, cloud, now_unix_ms, outbox, reads,
    sync_scope,
};
use crate::operation_envelope::OperationEnvelopeV1;

/// The wall clock, which tests can set.
#[derive(Default)]
pub(super) struct Clock {
    #[cfg(test)]
    pub(super) fixed: std::sync::Mutex<Option<i64>>,
}

impl Clock {
    pub(super) fn now_ms(&self) -> i64 {
        #[cfg(test)]
        if let Some(now_ms) = *self.fixed.lock().unwrap() {
            return now_ms;
        }
        now_unix_ms()
    }
}

/// Something that sends. `stop_sending` waits until all of them are gone, and with them
/// the state: the cache is closed then if the runner was the last to use it.
pub(crate) struct Pass {
    // In this order, which is the one they are dropped in.
    pub(crate) state: Arc<LocalBridgeState>,
    _running: OwnedRwLockReadGuard<()>,
}

impl LocalBridgeRunner {
    /// Receives and sends the changes of every registered space. One that stops does
    /// not stop the others, unless none of them could get an answer either, as from a
    /// server that is too busy.
    pub async fn sync_spaces(&self) -> BTreeMap<Uuid, SpaceSyncReport> {
        let state = &self.state;
        let _running = state.passes.read().await;
        let _cycle = state.sync_cycle_lock.lock().await;
        let mut reports = BTreeMap::new();
        let mut ended: Option<SyncStop> = None;
        for space_id in state.registered_spaces().await {
            let report = match &ended {
                Some(stop) => {
                    state.store_stop(space_id, stop).await;
                    SpaceSyncReport {
                        applied: 0,
                        stopped: Some(stop.clone()),
                        ..SpaceSyncReport::default()
                    }
                }
                None => state.sync_space(space_id).await,
            };
            ended = ended.or_else(|| {
                let stopped = report.stopped.clone();
                stopped.filter(ends_the_cycle)
            });
            reports.insert(space_id, report);
        }
        reports
    }

    /// The same for one space, for callers that need nothing from the others.
    pub async fn sync_space(&self, space_id: Uuid) -> SpaceSyncReport {
        let _running = self.state.passes.read().await;
        let _cycle = self.state.sync_cycle_lock.lock().await;
        self.state.sync_space(space_id).await
    }

    /// Sends the queued edits of every registered space and reports on those that had
    /// any. A space that was not received completely with its current key is received
    /// first. The token is replaced at most once.
    ///
    /// The pass belongs to the future and not to this handle, so the caller can give up
    /// its own before waiting for the end.
    pub fn send_pending(
        &self,
    ) -> impl Future<Output = BTreeMap<Uuid, SpaceSyncReport>> + MaybeSend + use<> {
        let pass = self.state.begin_pass();
        async move {
            match pass {
                Some(pass) => pass.state.send_spaces().await,
                None => BTreeMap::new(),
            }
        }
    }

    /// Ends sending for good and waits until nothing of it is left. Everyone who
    /// replaces this runner or its credentials calls this first: afterwards it neither
    /// sends its token nor stores a new one.
    ///
    /// Requests are given up at once. Only a token refresh that was already sent may
    /// still take a few seconds, and its result is stored.
    pub async fn stop_sending(&self) {
        self.state.cloud.stop().await;
        let _all_ended = self.state.passes.write().await;
    }

    /// The registered spaces and those that only have unsent edits left. Only edits that
    /// this device signed count: the cache is shared by every account of the phone.
    pub async fn space_statuses(&self) -> Result<Vec<SpaceStatus>> {
        let registered = self.state.registered_spaces().await;
        let author = self.own_device_id().await;
        self.state
            .read_cache(move |conn| cache::space_statuses(conn, &registered, author))
            .await
    }

    /// The edits that the server refused and that this device signed, oldest first.
    /// Edits made from them are counted in `dependents`.
    pub async fn held_edits(&self) -> Result<Vec<HeldEdit>> {
        let author = self.own_device_id().await;
        self.state
            .read_cache(move |conn| outbox::held_edits(conn, author))
            .await
    }

    /// Holds the unheld edits of this device in spaces that the server's list does not
    /// contain, so that they can be seen, deleted, or sent if the space comes back.
    /// Repeating it changes nothing.
    pub async fn hold_edits_of_missing_spaces(&self, listed: &BTreeSet<Uuid>) -> Result<()> {
        let Some(author) = self.own_device_id().await else {
            return Ok(());
        };
        let listed = listed.clone();
        // No `outbox_flush_lock`: a pass keeps it for the whole queue, and the caller
        // holds the session. One write transaction is enough. `hold` does nothing for an
        // edit that has left the queue, `confirm` removes the hold of an edit that the
        // server took meanwhile together with the holds of its chain, and a refusal that
        // comes later overwrites the hold.
        self.state
            .write_cache(move |tx| outbox::hold_unlisted(tx, &listed, author))
            .await
    }

    /// Puts every blocked edit of a space that this device signed back in the queue,
    /// whatever the reason was. The next pass sends them without waiting any longer.
    /// A space without a key sends nothing, so it is refused.
    pub async fn release_blocked_edits(&self, space_id: Uuid) -> Result<()> {
        let author = self.own_device_id().await.context("no device identity")?;
        anyhow::ensure!(
            self.state.registered_spaces().await.contains(&space_id),
            "the space has no key on this device"
        );
        let _sending = self.state.outbox_flush_lock.lock().await;
        self.state
            .write_cache(move |tx| outbox::release_blocked(tx, space_id, Some(author)))
            .await
    }

    /// Gives up a blocked edit of this device and the edits made from it. Returns how
    /// many were lost.
    ///
    /// With `shown_chain`, the digest of the edits made from it that the user confirmed
    /// ([`super::HeldEdit::chain_digest`]), another chain refuses with
    /// [`super::EditChanged`] and changes nothing.
    pub async fn discard_blocked_edit(
        &self,
        space_id: Uuid,
        operation_id: Uuid,
        shown_chain: Option<String>,
    ) -> Result<u32> {
        self.discard(space_id, operation_id, shown_chain, None)
            .await
    }

    /// The same under the id the caller chose for the discard, so that the caller can
    /// repeat one whose answer it did not get. A repeat changes nothing and answers the
    /// first count, even before the device's identity is back.
    pub async fn discard_blocked_edit_as(
        &self,
        space_id: Uuid,
        operation_id: Uuid,
        shown_chain: Option<String>,
        client_op_id: Uuid,
    ) -> Result<u32> {
        let earlier = self
            .state
            .read_cache(move |conn| {
                outbox::earlier_discard(conn, space_id, client_op_id, operation_id)
            })
            .await?;
        if let Some(discarded) = earlier {
            return Ok(discarded);
        }
        self.discard(space_id, operation_id, shown_chain, Some(client_op_id))
            .await
    }

    async fn discard(
        &self,
        space_id: Uuid,
        operation_id: Uuid,
        shown_chain: Option<String>,
        client_op_id: Option<Uuid>,
    ) -> Result<u32> {
        let author = self.own_device_id().await.context("no device identity")?;
        // The edit must not be on its way to the server at the same time.
        let _sending = self.state.outbox_flush_lock.lock().await;
        self.state
            .write_cache(move |tx| {
                // A repeat that arrived meanwhile.
                if let Some(client_op_id) = client_op_id
                    && let Some(discarded) =
                        outbox::earlier_discard(tx, space_id, client_op_id, operation_id)?
                {
                    return Ok(discarded);
                }
                let discarded = outbox::discard(
                    tx,
                    space_id,
                    operation_id,
                    Some(author),
                    shown_chain.as_deref(),
                )?;
                let discarded = u32::try_from(discarded.len())?;
                if let Some(client_op_id) = client_op_id {
                    outbox::remember_discard(tx, space_id, client_op_id, operation_id, discarded)?;
                }
                Ok(discarded)
            })
            .await
    }

    async fn own_device_id(&self) -> Option<Uuid> {
        self.state.own_device_id().await
    }
}

impl LocalBridgeState {
    async fn own_device_id(&self) -> Option<Uuid> {
        let identity = self.device_identity.read().await;
        identity.as_ref().map(|identity| identity.device_id)
    }

    /// Nothing begins once the runner is being stopped.
    pub(crate) fn begin_pass(self: &Arc<Self>) -> Option<Pass> {
        let running = self.passes.clone().try_read_owned().ok()?;
        (!self.cloud.is_stopped()).then(|| Pass {
            state: self.clone(),
            _running: running,
        })
    }

    pub(crate) async fn send_spaces(&self) -> BTreeMap<Uuid, SpaceSyncReport> {
        let pass = async {
            let mut reports = BTreeMap::new();
            let mut epochs = HashMap::new();
            let mut sent = 0;
            let mut ended: Option<SyncStop> = None;
            for space_id in self.registered_spaces().await {
                // Per space: a sync that has to know the end of one log waits for no more.
                let _cycle = self.sync_cycle_lock.lock().await;
                epochs.insert(space_id, self.current_epoch(space_id).await);
                let mut report = SpaceSyncReport::default();
                let result = match (self.has_sendable_edit(space_id).await, &ended) {
                    (Ok(false), _) => continue,
                    (Ok(true), None) => {
                        let applied = &mut report.applied;
                        self.send_space(space_id, applied, &mut sent).await
                    }
                    (Ok(true), Some(stop)) => Err(stop.clone()),
                    (Err(error), _) => Err(stop(error)),
                };
                report.stopped = result.err();
                ended = ended.or_else(|| {
                    let stopped = report.stopped.clone();
                    stopped.filter(ends_the_cycle)
                });
                reports.insert(space_id, report);
            }
            for (space_id, report) in &mut reports {
                report.send_again = self
                    .can_go_on(*space_id, report, epochs[space_id], sent)
                    .await;
            }
            reports
        };
        cloud::rotating_once(pass).await
    }

    /// Whether another pass would send at once what this one has left. Each reason needs
    /// something to have happened, so passes cannot follow each other for nothing: the
    /// runner was replaced, a key was registered, or an edit was sent.
    async fn can_go_on(
        &self,
        space_id: Uuid,
        report: &SpaceSyncReport,
        epoch_before: Option<u32>,
        sent: u64,
    ) -> bool {
        let reason = report.stopped.as_ref().map(|stop| stop.reason);
        let epoch = self.current_epoch(space_id).await;
        let has_new_key = epoch.is_some()
            && epoch != epoch_before
            && matches!(reason, None | Some(SyncStopReason::MissingKey));
        let needs_new_token = cloud::met_rotation_limit() && sent > 0;
        (self.cloud.is_stopped() || has_new_key || needs_new_token)
            && self.has_sendable_edit(space_id).await.unwrap_or(false)
    }

    /// The caller holds `sync_cycle_lock`.
    async fn send_space(
        &self,
        space_id: Uuid,
        applied: &mut u64,
        sent: &mut u64,
    ) -> Result<(), SyncStop> {
        let synced_epoch = self
            .read_cache(move |conn| cache::load_synced_epoch(conn, space_id))
            .await
            .map_err(stop)?;
        if synced_epoch.is_none() || synced_epoch != self.current_epoch(space_id).await {
            let received = self.receive(space_id, applied).await;
            if let Err(stop) = &received {
                // Only a complete pull takes a reason back, so what goes wrong while
                // sending is not stored.
                self.store_stop(space_id, stop).await;
            }
            received?;
        }
        let flushed = self.flush_outbox(space_id, false, sent).await;
        flushed.map_err(stop)
    }

    async fn has_sendable_edit(&self, space_id: Uuid) -> Result<bool> {
        // Without a device identity nothing is ours to send.
        let Some(author) = self.own_device_id().await else {
            return Ok(false);
        };
        let next = move |conn: &Connection| outbox::next_sendable(conn, space_id, author);
        Ok(self.read_cache(next).await?.is_some())
    }

    async fn current_epoch(&self, space_id: Uuid) -> Option<u32> {
        let keys = self.collection_keys.read().await;
        let newest = keys.get(&space_id)?.last_key_value()?;
        Some(*newest.0)
    }

    async fn registered_spaces(&self) -> BTreeSet<Uuid> {
        self.collection_keys.read().await.keys().copied().collect()
    }

    pub(super) async fn read_cache<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let cache = self.cache.clone();
        super::rt::spawn_blocking(move || cache.read(f)).await?
    }

    /// The caller holds `sync_cycle_lock`.
    async fn sync_space(&self, space_id: Uuid) -> SpaceSyncReport {
        let mut applied = 0;
        let result = self.receive_and_send(space_id, &mut applied).await;
        let stopped = result.err();
        if let Some(stop) = &stopped {
            self.store_stop(space_id, stop).await;
        }
        SpaceSyncReport {
            applied,
            stopped,
            ..SpaceSyncReport::default()
        }
    }

    async fn receive_and_send(&self, space_id: Uuid, applied: &mut u64) -> Result<(), SyncStop> {
        self.receive(space_id, applied).await?;
        let mut sent = 0;
        let flushed = self.flush_outbox(space_id, true, &mut sent).await;
        flushed.map_err(stop)?;
        if sent > 0 {
            // A key rotation needs the exact end of the log, and these edits moved it.
            self.receive(space_id, applied).await?;
        }
        Ok(())
    }

    /// Receives everything after the stored cursor, one page per transaction. No
    /// request is sent while a page is being written.
    ///
    /// The keys are read again for every page, because they can be replaced or removed
    /// meanwhile. The newest one that was there before the last page was requested is
    /// stored as the key the space was received with: that page was asked for after
    /// its rotation, so the snapshots of the rotation have arrived.
    pub(super) async fn receive(&self, space_id: Uuid, applied: &mut u64) -> Result<(), SyncStop> {
        let mut keys = self.space_keys(space_id).await?;
        let devices = self.cloud.fetch_space_devices(space_id).await;
        let directory = devices
            .map_err(stop)?
            .into_iter()
            .map(|device| (device.device_id, device.signing_public_key))
            .collect::<HashMap<_, _>>();
        let directory = std::sync::Arc::new(directory);
        let cursor = self.load_last_seq(&sync_scope(space_id)).await;
        let mut cursor = cursor.map_err(stop)?;
        let mut cuts = 0;
        loop {
            let Some(page) = self.fetch_page(space_id, cursor, &mut cuts).await? else {
                continue;
            };
            let last_page = page.operations.is_empty() || page.next_cursor <= cursor;
            let (directory, now_ms) = (directory.clone(), self.clock.now_ms());
            let outcome = self
                .write_cache(move |tx| {
                    if let Some(usage) = &page.storage {
                        cache::store_space_storage(tx, space_id, usage, now_ms)?;
                    }
                    let outcome = apply::apply_page(tx, space_id, &keys, &directory, &page)?;
                    if last_page && outcome.stopped.is_none() {
                        let newest = keys.last_key_value().context("space has no keys")?;
                        cache::store_synced(tx, space_id, *newest.0, now_ms)?;
                    }
                    Ok(outcome)
                })
                .await
                .map_err(stop)?;
            *applied = applied.saturating_add(outcome.applied);
            if let Some(error) = outcome.stopped {
                return Err(history_stop(&error));
            }
            if last_page {
                return Ok(());
            }
            cursor = outcome.cursor;
            keys = self.space_keys(space_id).await?;
        }
    }

    /// One page of the log, or none when a cut read is to be tried again with a smaller
    /// page. A cut halves the space's page for the rest of the run, at most
    /// [`reads::CUT_RETRIES_PER_PASS`] times in a pass; then the pass stops as after any
    /// temporary failure. A page that brought operations doubles it again, up to
    /// [`reads::PAGE_LIMIT`]; an empty one says nothing about the link. Each space keeps
    /// its own page, so that a slow space neither shrinks the others' nor is grown back
    /// by them. A cut page of one operation cannot be made smaller: it is
    /// [`SyncStopReason::ReadTooSlow`]. Nothing is written for a cut read.
    async fn fetch_page(
        &self,
        space_id: Uuid,
        cursor: u64,
        cuts: &mut u32,
    ) -> Result<Option<cloud::CloudOperationsPage>, SyncStop> {
        let limit = self.page_limit(space_id);
        match self.cloud.fetch_operations(space_id, cursor, limit).await {
            Ok(page) => {
                if !page.operations.is_empty() {
                    self.set_page_limit(space_id, limit.saturating_mul(2));
                }
                Ok(Some(page))
            }
            Err(error) if error.downcast_ref::<reads::ReadCut>().is_some() => {
                if limit <= 1 {
                    return Err(SyncStop {
                        reason: SyncStopReason::ReadTooSlow,
                        message: format!("one operation of the log did not come through: {error}"),
                        server_busy: false,
                    });
                }
                self.set_page_limit(space_id, limit / 2);
                *cuts += 1;
                if *cuts > reads::CUT_RETRIES_PER_PASS {
                    return Err(stop(error));
                }
                warn!(%space_id, limit, "a page of the log was cut; asking for a smaller one");
                Ok(None)
            }
            Err(error) => Err(stop(error)),
        }
    }

    fn page_limit(&self, space_id: Uuid) -> u32 {
        let limits = self
            .page_limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        limits
            .get(&space_id)
            .copied()
            .unwrap_or(reads::PAGE_LIMIT)
            .clamp(1, reads::PAGE_LIMIT)
    }

    /// Keeps `limit` for the space; the full page needs no entry.
    fn set_page_limit(&self, space_id: Uuid, limit: u32) {
        let limit = limit.clamp(1, reads::PAGE_LIMIT);
        let mut limits = self
            .page_limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if limit == reads::PAGE_LIMIT {
            limits.remove(&space_id);
        } else {
            limits.insert(space_id, limit);
        }
    }

    async fn space_keys(&self, space_id: Uuid) -> Result<BTreeMap<u32, [u8; 32]>, SyncStop> {
        let keys = self.collection_keys.read().await.get(&space_id).cloned();
        keys.ok_or_else(|| SyncStop {
            reason: SyncStopReason::MissingKey,
            message: "no key is registered for the space".into(),
            server_busy: false,
        })
    }

    /// Sends the queued edits of a space and counts in `sent` what the server accepted. A
    /// refused edit is held together with its descendants and the others go on. An
    /// error means that the queue is unchanged from there on.
    ///
    /// `retry_held` also sends the oldest edit of every reason that may have gone away,
    /// at most once per [`outbox::RETRY_PAUSE_MS`], and then what that released. The
    /// retries come after the pending edits: one that never gets an answer would keep
    /// them from being sent.
    pub(super) async fn flush_outbox(
        &self,
        space_id: Uuid,
        retry_held: bool,
        sent: &mut u64,
    ) -> Result<()> {
        let _sending = self.outbox_flush_lock.lock().await;
        // Only the edits of this device go out: the cache is shared by every account of
        // the phone, and nothing is ours without an identity.
        let Some(author) = self.own_device_id().await else {
            return Ok(());
        };
        self.send_pending_edits(space_id, author, sent).await?;
        if retry_held {
            for reason in outbox::RETRIED_REASONS {
                let now_ms = self.clock.now_ms();
                let due = move |conn: &Connection| {
                    outbox::due_retry(conn, space_id, reason, now_ms, author)
                };
                if let Some(edit) = self.pick_edit(space_id, due).await? {
                    *sent += u64::from(self.send_edit(edit, Some(reason)).await?);
                }
            }
            self.send_pending_edits(space_id, author, sent).await?;
        }
        Ok(())
    }

    /// The caller holds `outbox_flush_lock`.
    async fn send_pending_edits(&self, space_id: Uuid, author: Uuid, sent: &mut u64) -> Result<()> {
        let next = move |conn: &Connection| outbox::next_sendable(conn, space_id, author);
        while let Some(edit) = self.pick_edit(space_id, next).await? {
            *sent += u64::from(self.send_edit(edit, None).await?);
        }
        Ok(())
    }

    /// The edit that `pick` finds, if the space was received completely with its
    /// current key. Otherwise the edit may be based on a version that a rotation has
    /// replaced: the server would accept it, and the other devices would not.
    async fn pick_edit(
        &self,
        space_id: Uuid,
        pick: impl FnOnce(&Connection) -> Result<Option<OperationEnvelopeV1>> + Send + 'static,
    ) -> Result<Option<OperationEnvelopeV1>> {
        let (edit, synced_epoch) = self
            .read_cache(move |conn| Ok((pick(conn)?, cache::load_synced_epoch(conn, space_id)?)))
            .await?;
        // In this order: an edit made with a new key is queued after its registration.
        let current_epoch = self.current_epoch(space_id).await;
        Ok(edit.filter(|_| current_epoch.is_some() && current_epoch == synced_epoch))
    }

    /// Sends one edit and records the answer. Returns whether the server has it now.
    /// `retried` is the reason the edit was held for.
    async fn send_edit(
        &self,
        edit: OperationEnvelopeV1,
        retried: Option<&'static str>,
    ) -> Result<bool> {
        let (space_id, operation_id) = (edit.space_id, edit.client_op_id);
        let error = match self.cloud.append_operation(&edit).await {
            Ok(appended) => {
                let now_ms = self.clock.now_ms();
                self.write_cache(move |tx| {
                    if let Some(usage) = &appended.storage {
                        cache::store_space_storage(tx, space_id, usage, now_ms)?;
                    }
                    outbox::confirm(tx, space_id, operation_id, appended.space_seq)?;
                    match retried {
                        Some(reason) => outbox::release_reason(tx, space_id, reason),
                        None => Ok(()),
                    }
                })
                .await?;
                return Ok(true);
            }
            Err(error) => error,
        };
        let Some(CloudError::Refused { code, .. }) = error.downcast_ref() else {
            return Err(error);
        };
        warn!(%space_id, %operation_id, %code, "the server refused an edit");
        // The pause starts now: a cycle can take longer than the pause itself.
        let (code, now_ms) = (code.clone(), self.clock.now_ms());
        self.write_cache(move |tx| {
            if let Some(reason) = retried {
                outbox::pause_reason(tx, space_id, reason, now_ms)?;
            }
            outbox::hold_refused(tx, space_id, operation_id, &code, now_ms)
        })
        .await?;
        Ok(false)
    }

    /// The report says the same, so a failure here only shortens what a restart knows.
    /// That the runner itself was stopped says nothing about the space.
    pub(super) async fn store_stop(&self, space_id: Uuid, stop: &SyncStop) {
        if self.cloud.is_stopped() {
            return;
        }
        let reason = stop.reason;
        let stored = self
            .write_cache(move |tx| cache::store_stopped(tx, space_id, reason))
            .await;
        if let Err(error) = stored {
            warn!(%space_id, %error, "could not store why a space stopped");
        }
    }
}

/// The next space would meet the same obstacle.
fn ends_the_cycle(stop: &SyncStop) -> bool {
    use SyncStopReason::{AccessRefused, Offline, RateLimited, SessionEnded};
    // A refused token would be refused for the next space too, after another refresh.
    // A busy server would keep the next space waiting as long, in vain.
    matches!(
        stop.reason,
        Offline | RateLimited | SessionEnded | AccessRefused
    ) || stop.server_busy
}

/// Why a request or an access to the cache stopped a space.
fn stop(error: anyhow::Error) -> SyncStop {
    let reason = match error.downcast_ref() {
        Some(CloudError::Offline) => SyncStopReason::Offline,
        Some(CloudError::RateLimited) => SyncStopReason::RateLimited,
        Some(CloudError::SessionEnded) => SyncStopReason::SessionEnded,
        Some(CloudError::AccessRefused) => SyncStopReason::AccessRefused,
        Some(CloudError::Refused { status: 403, code }) if code == "space_trashed" => {
            SyncStopReason::SpaceTrashed
        }
        Some(CloudError::Refused { status: 403, .. }) => SyncStopReason::AccessLost,
        // Kamori does not refuse reads in any other way, so there is nothing to tell
        // the user but that it does not work now.
        Some(CloudError::Unavailable | CloudError::Refused { .. }) => SyncStopReason::Unavailable,
        None => SyncStopReason::Storage,
    };
    SyncStop {
        reason,
        message: error.to_string(),
        server_busy: cloud::server_busy(&error),
    }
}

/// Why the log itself stopped a space.
fn history_stop(error: &anyhow::Error) -> SyncStop {
    let reason = match error.downcast_ref::<apply::MissingKey>() {
        Some(_) => SyncStopReason::MissingKey,
        None => SyncStopReason::InvalidHistory,
    };
    SyncStop {
        reason,
        message: error.to_string(),
        server_busy: false,
    }
}
