import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/rust/frb_surface.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_api.dart';
import 'package:kamori_mobile/src/services/background_sync_service.dart';
import 'package:kamori_mobile/src/services/sync_runtime_storage.dart';
import 'package:kamori_mobile/src/services/system_projection_service.dart';
import 'package:kamori_mobile/src/services/token_storage_service.dart';
import 'package:kamori_mobile/src/state/bridge_state.dart';

/// Bridge implementation provider (`MockRustBridgeApi` or FRB-backed bridge).
final rustBridgeProvider = Provider<RustBridgeApi>(
  (ref) => RustBridgeFactory.create(),
);

/// Provider for secure refresh-token persistence on mobile.
final refreshTokenStorageProvider = Provider<RefreshTokenStorage>((ref) {
  return SecureRefreshTokenStorage();
});

final syncRuntimeStorageProvider = Provider<SyncRuntimeStorage>((ref) {
  return SecureSyncRuntimeStorage();
});

final localCacheKeyStorageProvider = Provider<LocalCacheKeyStorage>((ref) {
  return SecureLocalCacheKeyStorage();
});

final deviceVaultStorageProvider = Provider<DeviceVaultStorage>((ref) {
  return SecureDeviceVaultStorage();
});

final systemProjectionServiceProvider = Provider<SystemProjectionService>(
  (ref) => NativeSystemProjectionService(),
);

final mobilePlatformProvider = Provider<String>((ref) {
  return defaultTargetPlatform == TargetPlatform.iOS ? 'ios' : 'android';
});

/// Injectable callback for scheduling periodic background sync.
final schedulePeriodicSyncProvider = Provider<Future<void> Function()>((ref) {
  return () => BackgroundSyncService.schedulePeriodicSync();
});

/// Injectable callback for cancelling periodic background sync.
final cancelPeriodicSyncProvider = Provider<Future<void> Function()>((ref) {
  return () => BackgroundSyncService.cancelPeriodicSync();
});

/// Injectable clock provider to make time-dependent code deterministic in tests.
final nowProvider = Provider<DateTime Function()>((ref) => DateTime.now);

/// The form of Kamori's error codes; anything else is never shown.
final _kamoriCode = RegExp(r'^[a-z0-9_]{1,64}$');

/// The phrase key of a key-rotation refusal the core names by its code, if any. A
/// rotation that was not confirmed is never said to have happened or not. A refusal
/// of the server's is `serverRefused:<code>`, its code only, and only in Kamori's
/// form; the server's text is never shown.
String? rotationRefusalKey(String error) {
  final refused = RegExp(r'rotation_refused: ([^:]*):').firstMatch(error);
  return switch (error) {
    final text when text.contains('invite_quota_exceeded:') =>
      'inviteQuotaExceeded',
    final text when text.contains('invite_too_large:') => 'inviteTooLarge',
    final text when text.contains('rotation_conflict:') => 'rotationConflict',
    final text when text.contains('rotation_history_missing:') =>
      'rotationHistoryMissing',
    final text when text.contains('rotation_not_started:') =>
      'rotationNotStarted',
    final text when text.contains('rotation_unconfirmed:') =>
      'rotationUnconfirmed',
    _ when refused != null => _kamoriCode.hasMatch(refused.group(1)!)
        ? 'serverRefused:${refused.group(1)}'
        : 'rotationRefused',
    _ => null,
  };
}

/// The status of an answer that refused a two-factor code, or null. The core gives a
/// refused sign-in as reqwest's text, with the status and the address but not the
/// server's code, so the server has a status of its own for each reason.
String? _codeRefusalStatus(String error, {String step = 'totp|finish'}) =>
    RegExp('\\((\\d{3}) [^)]*\\) for url \\([^)]*/auth/signin/(?:$step)\\)')
        .firstMatch(error)
        ?.group(1);

/// The phrase key for a two-factor code that a sign-in was refused for, or null when
/// the error is another one.
String? codeRefusalKey(String error) => switch (_codeRefusalStatus(error)) {
      '403' => 'signInCodeWrong',
      '409' => 'signInCodeUsed',
      '423' => 'signInCodesBlocked',
      _ => null,
    };

/// What became of a confirmed discard of a blocked edit.
enum DiscardOutcome {
  /// The edit and the edits made from it are gone.
  discarded,

  /// The chain is not the one the user confirmed. Nothing was deleted, and the edits
  /// were read again: the screen asks with the new number.
  changed,

  /// The discard failed, or its answer did not arrive; the error says why.
  failed,
}

enum PimSaveResult {
  saved,
  failed,

  /// The event got a new start, but its stored end cannot be read and the draft has
  /// none. Nothing was written.
  eventEndRequired,

  /// The space's log is at its soft limit: nothing was written. Deletions go on.
  spaceFull,

  /// The account of the space's owner is at its soft limit: nothing was written.
  ownerStorageFull,
}

/// Root state provider for bridge UI/state actions.
final bridgeControllerProvider =
    NotifierProvider<BridgeController, BridgeState>(BridgeController.new);

class BridgeController extends Notifier<BridgeState> {
  RustBridgeApi get _rustBridge => ref.read(rustBridgeProvider);
  RefreshTokenStorage get _refreshTokenStorage =>
      ref.read(refreshTokenStorageProvider);
  SyncRuntimeStorage get _syncRuntimeStorage =>
      ref.read(syncRuntimeStorageProvider);
  LocalCacheKeyStorage get _localCacheKeyStorage =>
      ref.read(localCacheKeyStorageProvider);
  DeviceVaultStorage get _deviceVaultStorage =>
      ref.read(deviceVaultStorageProvider);
  SystemProjectionService get _systemProjectionService =>
      ref.read(systemProjectionServiceProvider);
  Future<void> Function() get _schedulePeriodicSync =>
      ref.read(schedulePeriodicSyncProvider);
  Future<void> Function() get _cancelPeriodicSync =>
      ref.read(cancelPeriodicSyncProvider);
  DateTime Function() get _now => ref.read(nowProvider);

  @override
  BridgeState build() => BridgeState.initial();

  /// Runs [operation] under the session lease. A native library built for other
  /// bindings is never used: the phrase says so, the app stays as it is, and the
  /// call returns [whenRefused] (null when it is not given, so callers whose
  /// result cannot be null must give it). Nothing is thrown into the button or
  /// lifecycle handler that started the call.
  Future<T> _withSession<T>(
    Future<T> Function() operation, {
    T Function()? whenRefused,
  }) async {
    final SessionLease lease;
    try {
      lease = await _rustBridge.acquireSessionLease();
    } on StaleNativeLibrary catch (error) {
      debugPrint('$error');
      state = state.copyWith(
        isBusy: false,
        error: StaleNativeLibrary.messageKey,
      );
      return whenRefused != null ? whenRefused() : null as T;
    }
    try {
      return await operation();
    } finally {
      lease.release();
    }
  }

  bool _isSending = false;
  bool _sendAgain = false;

  /// Sends saved edits without making anyone wait, one pass at a time. However much is
  /// saved during a pass, one more pass sends it.
  void _sendInBackground() {
    _sendAgain = true;
    if (_isSending) return;
    _isSending = true;
    unawaited(_sendSavedEdits());
  }

  /// A failure is not shown: the edits stay queued, and the next save or sync sends
  /// them.
  Future<void> _sendSavedEdits() async {
    try {
      while (_sendAgain) {
        _sendAgain = false;
        var canGoOn = false;
        try {
          await _rustBridge.sendPending();
        } catch (error) {
          canGoOn = '$error'.contains(kSendAgain);
        }
        if (!ref.mounted) return;
        // Each pass can replace the token once, also a failed one. The storage must not
        // fall behind by two, so no other pass starts before this is done.
        final isSignedIn = await _withSession(() async {
          if (!ref.mounted || !state.isAuthenticated) return false;
          try {
            if (canGoOn) {
              // A sign-out that failed has left a stopped runtime, which an import replaces.
              await _hydrateRefreshTokenIntoRuntime();
            } else {
              await _persistRuntimeRefreshToken();
            }
          } finally {
            // The pass may have refused or accepted edits that the screen shows, also if
            // the token could not be stored.
            await _reloadSpaceStates();
          }
          return ref.mounted;
        }, whenRefused: () => false);
        if (canGoOn && isSignedIn) _sendAgain = true;
      }
    } catch (error) {
      // The next save stores the token before it asks for another pass.
      debugPrint('the token could not be stored after sending: $error');
    } finally {
      _isSending = false;
    }
  }

  Future<void> restorePersistedSession() =>
      _withSession(() => _restorePersistedSessionUnlocked());

  Future<void> _restorePersistedSessionUnlocked() async {
    try {
      try {
        await _retryPendingRevocations();
      } catch (error) {
        // A queued logout belongs to an earlier session. Keep it queued without
        // making the current account's offline cache depend on network access.
        // The phrase says what happens next; the raw error is only logged.
        debugPrint('the queued session revocation failed again: $error');
        state = state.copyWith(error: 'earlierSessionNotEnded');
      }
      final snapshot = await _syncRuntimeStorage.read();
      if (snapshot == null) {
        return;
      }
      final vault = snapshot.username == null
          ? await _deviceVaultStorage.read()
          : await _deviceVaultStorage.read(
              cloudBaseUrl: snapshot.cloudBaseUrl,
              username: snapshot.username,
            );
      if (vault == null ||
          vault.cloudBaseUrl != snapshot.cloudBaseUrl ||
          (snapshot.username != null && vault.username != snapshot.username)) {
        throw StateError(
            'The persisted session does not match a device vault.');
      }
      state = state.copyWith(
        isAuthenticated: true,
        accessToken: snapshot.accessToken,
        username: vault.username,
        cloudBaseUrl: snapshot.cloudBaseUrl,
        sqlitePath: snapshot.sqlitePath,
        collections: snapshot.collections,
        backgroundSyncEnabled: snapshot.backgroundSyncEnabled,
      );
      await _hydrateRefreshTokenIntoRuntime();
      await _configureSyncForActiveSession();
      // Before the network, which may take long or fail: the cache says it already.
      await _reloadSpaceStates();
      try {
        await _reconcileProvisioning();
      } catch (error) {
        // Keep the decrypted offline cache available when the server cannot be
        // reached. The next manual/background sync retries reconciliation.
        state = state.copyWith(
          error: [
            if (state.error != null) state.error,
            'Offline data is available; account reconciliation will retry: $error',
          ].join('\n'),
        );
      }
      await _reloadPimItems();
      await _reloadSpaceStates();
      await _loadProjectionSettings();
      await _projectSystemCopies(state.pimItems);
      if (state.backgroundSyncEnabled) {
        await _scheduleBackgroundSync();
      }
    } catch (error) {
      final cacheUnreadable = _isCacheUnreadable(error);
      state = state.copyWith(
        isAuthenticated: false,
        clearAccessToken: true,
        clearUsername: true,
        collections: const <CollectionEntry>[],
        pimItems: const <PimItem>[],
        spaceStatuses: const <SpaceStatus>[],
        heldEdits: const <HeldEdit>[],
        cacheUnreadable: cacheUnreadable ? true : null,
        error: 'Failed to restore secure session: $error',
        // The sign-in screen has its own message for an unreadable cache.
        clearError: cacheUnreadable,
      );
    }
  }

  /// Updates cloud backend base URL for next bridge start.
  Future<void> updateCloudBaseUrl(String value) =>
      _withSession(() => _updateCloudBaseUrlUnlocked(value));

  Future<void> _updateCloudBaseUrlUnlocked(String value) async {
    final normalized = _validatedCloudBaseUrl(value);
    if (normalized == null) {
      state = state.copyWith(
        error: kDebugMode
            ? 'Use HTTPS, or HTTP only for a localhost debug server.'
            : 'The server address must be an HTTPS origin.',
      );
      return;
    }
    if (state.isAuthenticated && normalized != state.cloudBaseUrl) {
      state = state.copyWith(
        error: 'Sign out before changing the server address.',
      );
      return;
    }
    state = state.copyWith(cloudBaseUrl: normalized, clearError: true);
  }

  /// Performs password login and configures offline sync on success.
  Future<void> loginWithPassword({
    required String username,
    required String password,
    String? totpCode,
  }) =>
      _withSession(() => _loginWithPasswordUnlocked(
          username: username, password: password, totpCode: totpCode));

  Future<void> _loginWithPasswordUnlocked({
    required String username,
    required String password,
    String? totpCode,
  }) async {
    // Without a local cache the sign-in cannot finish. It would only use up a
    // one-time code, open a session to revoke and replace the stored token.
    if (state.cacheUnreadable) {
      return;
    }
    if (username.trim().isEmpty || password.isEmpty) {
      state = state.copyWith(error: 'Username and password are required.');
      return;
    }
    if (state.isAuthenticated) {
      state = state.copyWith(error: 'Sign out before switching accounts.');
      return;
    }

    state = state.copyWith(isBusy: true, clearError: true);
    // Earlier sessions the server did not confirm the end of get another try first.
    // A failure keeps them queued and does not hold up the sign-in.
    try {
      await _retryPendingRevocations();
    } catch (error) {
      debugPrint('a queued session revocation failed again: $error');
    }
    final code = totpCode?.trim().isEmpty == true ? null : totpCode?.trim();
    LoginResult? login;
    try {
      // Before the password is spent: a file without its key cannot be used.
      await _cacheKeyOrThrow();
      login = await _passwordLogin(
        username: username.trim(),
        password: password,
        totpCode: code,
      );

      if (login.accessToken == null) {
        state = state.copyWith(
          isBusy: false,
          error: login.totpContinuationToken != null
              ? 'TOTP is required. Enter your code and try again.'
              : 'Password login failed.',
        );
        return;
      }

      await _persistRuntimeRefreshToken();
      await _completeAuthenticatedLogin(login);
      await _configureSyncForActiveSession();
      await _reloadSpaceStates();
      await _loadProjectionSettings();
      if (state.backgroundSyncEnabled) {
        await _scheduleBackgroundSync();
      }
      await _persistSyncRuntime();
      state = state.copyWith(isBusy: false);
    } catch (error) {
      final rollbackWarning =
          login?.accessToken == null ? null : await _rollbackIncompleteLogin();
      final cacheUnreadable = _isCacheUnreadable(error);
      // The sign-in screen has its own message for an unreadable cache. A session
      // that could not be revoked must still be reported.
      final message = [
        if (!cacheUnreadable)
          (code == null ? null : codeRefusalKey('$error')) ??
              'Login failed: $error',
        if (rollbackWarning != null) rollbackWarning,
      ].join('. ');
      state = state.copyWith(
        isBusy: false,
        isAuthenticated: false,
        clearAccessToken: true,
        clearUsername: true,
        collections: const <CollectionEntry>[],
        // Read before the failure, and the next person must not start with them.
        spaceStatuses: const <SpaceStatus>[],
        heldEdits: const <HeldEdit>[],
        cacheUnreadable: cacheUnreadable ? true : null,
        error: message,
        clearError: message.isEmpty,
      );
    }
  }

  /// The core sends a code to the password step that waits for it, which the server
  /// ends after five minutes or five codes and then answers with 401. The code was not
  /// looked at then: a sign-in without it begins a new step, and the code goes there.
  Future<LoginResult> _passwordLogin({
    required String username,
    required String password,
    String? totpCode,
  }) async {
    Future<LoginResult> send(String? code) => _rustBridge.passwordLogin(
          cloudBaseUrl: state.cloudBaseUrl,
          username: username,
          password: password,
          totpCode: code,
        );
    try {
      return await send(totpCode);
    } catch (error) {
      if (_codeRefusalStatus('$error', step: 'totp') != '401') rethrow;
      final started = await send(null);
      return started.accessToken == null ? await send(totpCode) : started;
    }
  }

  /// FRB delivers Rust errors as text, and `mobile_runner()` puts its own words
  /// before the marker.
  static bool _isCacheUnreadable(Object error) =>
      '$error'.contains('cache_unreadable:');

  /// The key of the local cache. A key is created only when there is no cache
  /// file; a file without a key is unreadable and only the reset can move on.
  Future<List<int>> _cacheKeyOrThrow() async {
    final key = await _localCacheKeyStorage.readOrCreate(
      cacheFileExists: await _rustBridge.cacheFileExists(
        sqlitePath: state.sqlitePath,
      ),
    );
    if (key == null) {
      throw StateError('cache_unreadable: the local cache key is missing');
    }
    return key;
  }

  /// Sets the local cache aside: the files stay on the device under the suffix of
  /// the reset, and so does the old key, if there was one. Only the confirmation on
  /// the sign-in screen may call this.
  Future<void> resetLocalCache() =>
      _withSession(() => _resetLocalCacheUnlocked());

  Future<void> _resetLocalCacheUnlocked() async {
    if (!state.cacheUnreadable) {
      return;
    }
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      final key = await _localCacheKeyStorage.read();
      final suffix = await _rustBridge.resetUnreadableCache(
        sqlitePath: state.sqlitePath,
        sqliteKey: key,
      );
      if (key != null) {
        await _localCacheKeyStorage.setAside(suffix);
      }
      state = state.copyWith(isBusy: false, cacheUnreadable: false);
    } catch (error) {
      state = state.copyWith(
        isBusy: false,
        error: 'Failed to reset local data: $error',
      );
    }
  }

  /// Clears the authenticated session and local token state.
  Future<void> logout() => _withSession(() => _logoutUnlocked());

  Future<void> _logoutUnlocked() async {
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      String? serverWarning;
      final refreshToken = await _refreshTokenStorage.read(
        cloudBaseUrl: state.cloudBaseUrl,
      );
      if (refreshToken != null) {
        try {
          await _rustBridge.revokeRefreshSession(
            cloudBaseUrl: state.cloudBaseUrl,
            refreshToken: refreshToken,
          );
          // This session ended: the earlier ones the server did not confirm get
          // another try. A failure leaves them queued; nothing more is said.
          try {
            await _retryPendingRevocations();
          } catch (error) {
            debugPrint('a queued session revocation failed again: $error');
          }
        } catch (error) {
          // Sending may have replaced the stored token. The attempt to revoke it has
          // ended sending, so this one is the last.
          final current = await _rustBridge
              .exportRefreshToken()
              .catchError((Object _) => null);
          await _refreshTokenStorage.queueRevocation(
            cloudBaseUrl: state.cloudBaseUrl,
            refreshToken: current ?? refreshToken,
          );
          // No answer or a failure of the server's own (Kamori's 401 is a
          // confirmed logout): the session may still be live on the server.
          serverWarning = 'logoutNotConfirmed';
        }
      }
      await _clearRefreshTokenState();
      await _syncRuntimeStorage.delete();
      await _cancelPeriodicSync();
      state = state.copyWith(
        isBusy: false,
        isAuthenticated: false,
        clearAccessToken: true,
        clearUsername: true,
        collections: const <CollectionEntry>[],
        pimItems: const <PimItem>[],
        spaceStatuses: const <SpaceStatus>[],
        heldEdits: const <HeldEdit>[],
        syncedItemsTotal: 0,
        clearLastSyncAt: true,
        calendarProjectionCollectionIds: const <String>{},
        pausedContactsCollectionIds: const <String>{},
        clearPausedCalendarSource: true,
        keptCalendars: const <KeptCalendar>[],
        calendarWaitingForLocalSource: false,
        calendarCreateFailed: false,
        error: serverWarning,
      );
    } catch (error) {
      state = state.copyWith(isBusy: false, error: 'Logout failed: $error');
    }
  }

  /// Asks the server again to end each queued session. One leaves the queue only
  /// when the server confirmed its end (Kamori's 401 included); the others stay, and
  /// the first failure is thrown once every one was tried.
  Future<void> _retryPendingRevocations() async {
    Object? failure;
    for (final pending in await _refreshTokenStorage.readQueuedRevocations()) {
      try {
        await _rustBridge.revokeRefreshSession(
          cloudBaseUrl: pending.cloudBaseUrl,
          refreshToken: pending.refreshToken,
        );
        await _refreshTokenStorage.deleteQueuedRevocation(
            refreshToken: pending.refreshToken);
      } catch (error) {
        failure ??= error;
      }
    }
    if (failure != null) throw failure;
  }

  /// Triggers immediate manual sync.
  Future<void> syncNow() => _withSession(() => _syncNowUnlocked());

  Future<void> _syncNowUnlocked() async {
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _reconcileProvisioning();
      final result = await _rustBridge.syncNow();
      final pimItems = await _rustBridge.listPimItems();
      await _persistRuntimeRefreshToken();
      await _reloadSpaceStates();
      // A stopped space is shown at the space and is no error. If none of them got an
      // answer, nothing was synced, and the time of the last sync stays.
      final gaveUp = result.retryLater &&
          state.spaceStatuses.isNotEmpty &&
          state.spaceStatuses.every((status) => status.stopped != null);
      state = state.copyWith(
        isBusy: false,
        syncedItemsTotal: state.syncedItemsTotal + result.applied,
        lastSyncAt: gaveUp ? null : _now(),
        pimItems: pimItems,
      );
      await _projectSystemCopies(pimItems);
    } catch (error) {
      state = state.copyWith(isBusy: false, error: 'Sync failed: $error');
      // Spaces may have stopped or been held before the failure.
      await _reloadSpaceStates();
    }
  }

  Future<void> loadPimItems() => _withSession(() => _loadPimItemsUnlocked());

  Future<void> _loadPimItemsUnlocked() async {
    try {
      await _reloadPimItems();
    } catch (error) {
      state = state.copyWith(error: 'Failed to load organizer items: $error');
    }
  }

  /// Reads the state of every space and the held edits from the local cache. It needs
  /// no network, and a failure leaves what the screen shows.
  Future<void> _reloadSpaceStates() async {
    if (!ref.mounted) return;
    try {
      final statuses = await _rustBridge.spaceStatuses();
      final held = await _rustBridge.heldEdits();
      if (!ref.mounted) return;
      state = state.copyWith(spaceStatuses: statuses, heldEdits: held);
    } catch (error) {
      debugPrint('the state of the spaces could not be read: $error');
    }
  }

  /// Puts the blocked edits of a space back in the queue and sends them.
  Future<void> releaseBlockedEdits(String spaceId) =>
      _withSession(() => _releaseBlockedEditsUnlocked(spaceId));

  Future<void> _releaseBlockedEditsUnlocked(String spaceId) async {
    state = state.copyWith(clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _rustBridge.releaseBlockedEdits(spaceId: spaceId);
      _sendInBackground();
    } catch (error) {
      if (!ref.mounted) return;
      state = state.copyWith(error: 'Failed to retry the edits: $error');
    }
    await _reloadSpaceStates();
  }

  /// Deletes a blocked edit from this phone, with the edits made from it.
  Future<DiscardOutcome> discardBlockedEdit(HeldEdit edit) =>
      _withSession(() => _discardBlockedEditUnlocked(edit),
          whenRefused: () => DiscardOutcome.failed);

  Future<DiscardOutcome> _discardBlockedEditUnlocked(HeldEdit edit) async {
    state = state.copyWith(clearError: true);
    var outcome = DiscardOutcome.discarded;
    try {
      await _rustBridge.discardBlockedEdit(
        spaceId: edit.spaceId,
        operationId: edit.operationId,
        shownChain: edit.chainDigest,
      );
    } catch (error) {
      if (!ref.mounted) return DiscardOutcome.failed;
      if ('$error'.contains(kEditChanged)) {
        // Nothing was deleted. The list read below has the new number, and the
        // screen asks with it; the error is not shown.
        outcome = DiscardOutcome.changed;
      } else {
        outcome = DiscardOutcome.failed;
        state = state.copyWith(error: 'Failed to delete the edit: $error');
      }
    }
    // The items change with the deleted edits, also after an error.
    try {
      await _reloadPimItems();
      await _projectSystemCopies(state.pimItems);
    } catch (error) {
      if (!ref.mounted) return outcome;
      state = state.copyWith(error: 'Failed to load organizer items: $error');
    }
    await _reloadSpaceStates();
    return outcome;
  }

  void clearError() {
    state = state.copyWith(clearError: true);
  }

  Future<PimSaveResult> savePimItem(PimDraft draft) =>
      _withSession(() => _savePimItemUnlocked(draft),
          whenRefused: () => PimSaveResult.failed);

  Future<PimSaveResult> _savePimItemUnlocked(PimDraft draft) async {
    if (!_canWriteSpace(draft.spaceId)) {
      state = state.copyWith(
        error: 'This space is read-only. Ask an owner for editor access.',
      );
      return PimSaveResult.failed;
    }
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      final item = await _rustBridge.upsertPimItem(draft: draft);
      // The edit waits now, and the pass that sends it can take long. Read first: the
      // pass runs on its own and may end the controller meanwhile.
      await _reloadSpaceStates();
      _sendInBackground();
      final items = [...state.pimItems]
        ..removeWhere(
          (existing) =>
              existing.spaceId == item.spaceId &&
              existing.projectionId == item.projectionId,
        )
        ..add(item);
      items.sort((left, right) => left.title.compareTo(right.title));
      state = state.copyWith(isBusy: false, pimItems: items);
      await _projectSystemCopies(items);
      return PimSaveResult.saved;
    } catch (error) {
      // The editor has its own message for these, and keeps what was typed.
      final refusal = switch ('$error') {
        final text when text.contains('event_end_required:') =>
          PimSaveResult.eventEndRequired,
        final text when text.contains('owner_storage_full:') =>
          PimSaveResult.ownerStorageFull,
        final text when text.contains('space_full:') => PimSaveResult.spaceFull,
        _ => null,
      };
      if (refusal != null) {
        state = state.copyWith(isBusy: false);
        return refusal;
      }
      state =
          state.copyWith(isBusy: false, error: 'Failed to save item: $error');
      return PimSaveResult.failed;
    }
  }

  Future<void> deletePimItem(PimItem item) =>
      _withSession(() => _deletePimItemUnlocked(item));

  Future<void> _deletePimItemUnlocked(PimItem item) async {
    if (!_canWriteSpace(item.spaceId)) {
      state = state.copyWith(
        error: 'This space is read-only. Ask an owner for editor access.',
      );
      return;
    }
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _rustBridge.deletePimItem(item: item);
      await _reloadSpaceStates();
      _sendInBackground();
      state = state.copyWith(
        isBusy: false,
        pimItems: state.pimItems
            .where(
              (existing) =>
                  existing.spaceId != item.spaceId ||
                  existing.projectionId != item.projectionId,
            )
            .toList(growable: false),
      );
      await _projectSystemCopies(state.pimItems);
    } catch (error) {
      state =
          state.copyWith(isBusy: false, error: 'Failed to delete item: $error');
    }
  }

  Future<void> _reloadPimItems() async {
    if (state.collections.isEmpty) {
      state = state.copyWith(pimItems: const <PimItem>[]);
      return;
    }
    state = state.copyWith(pimItems: await _rustBridge.listPimItems());
  }

  /// Creates a server-backed encrypted security space.
  Future<void> createCollection(String name) =>
      _withSession(() => _createCollectionUnlocked(name));

  Future<void> _createCollectionUnlocked(String name) async {
    final collectionName = name.trim();
    if (collectionName.isEmpty) {
      state = state.copyWith(error: 'Collection name is required.');
      return;
    }

    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _ensureProvisioningSecrets();
      final collection = await _rustBridge.createCollection(
        name: collectionName,
      );
      await _persistRuntimeRefreshToken();
      state = state.copyWith(
        isBusy: false,
        collections: <CollectionEntry>[...state.collections, collection],
      );
      await _persistSyncRuntime();
      await _reloadSpaceStates();
    } catch (error) {
      state = state.copyWith(
        isBusy: false,
        error: '$error'.contains('space_limit_reached')
            ? 'spaceLimitReached'
            : 'Failed to create encrypted space: $error',
      );
    }
  }

  /// Moves an owned collection to the server-side 30-day trash.
  Future<void> deleteCollection(String collectionId) =>
      _withSession(() => _deleteCollectionUnlocked(collectionId));

  Future<void> _deleteCollectionUnlocked(String collectionId) async {
    final updated = state.collections
        .where((collection) => collection.id != collectionId)
        .toList(growable: false);

    if (updated.length == state.collections.length) {
      state = state.copyWith(error: 'Collection not found.');
      return;
    }

    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _rustBridge.moveCollectionToTrash(collectionId: collectionId);
      await _persistRuntimeRefreshToken();
      String? projectionWarning;
      if (state.calendarProjectionCollectionIds.contains(collectionId)) {
        try {
          await _systemProjectionService.disableCalendar(
            collectionId,
            removeProjectedData: true,
          );
        } catch (error) {
          projectionWarning = 'Calendar projection cleanup failed: $error';
        }
      }
      // Contact copies are paused and are never deleted on their own: Android
      // may have merged one with the owner's own card. They stay listed in
      // the notice until the owner keeps or removes them.
      state = state.copyWith(
        isBusy: false,
        collections: updated,
        pimItems: state.pimItems
            .where((item) => item.spaceId != collectionId)
            .toList(growable: false),
        calendarProjectionCollectionIds: {
          ...state.calendarProjectionCollectionIds,
        }..remove(collectionId),
        error: projectionWarning,
        clearError: projectionWarning == null,
      );
      await _persistSyncRuntime();
      await _reloadSpaceStates();
    } catch (error) {
      state = state.copyWith(
        isBusy: false,
        error: 'Failed to move encrypted space to trash: $error',
      );
    }
  }

  /// Issues a short-lived invite code for the selected collection.
  Future<IssuedInviteCode?> createInviteCode({
    required String collectionId,
    required int ttlMinutes,
  }) =>
      _withSession(() => _createInviteCodeUnlocked(
          collectionId: collectionId, ttlMinutes: ttlMinutes));

  Future<IssuedInviteCode?> _createInviteCodeUnlocked({
    required String collectionId,
    required int ttlMinutes,
  }) async {
    CollectionEntry? collection;
    for (final item in state.collections) {
      if (item.id == collectionId) {
        collection = item;
        break;
      }
    }

    if (collection == null) {
      state = state.copyWith(error: 'Collection not found.');
      return null;
    }

    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      // The core may hold a newer key than this list: another device rotated it, and
      // a rebuild took it. Provisioning brings the list to the core's key first.
      await _ensureProvisioningSecrets();
      collection = state.collections
          .where((item) => item.id == collectionId)
          .firstOrNull;
      if (collection == null) {
        state = state.copyWith(isBusy: false, error: 'Collection not found.');
        return null;
      }
      final issued = await _rustBridge.createInviteCode(
        collectionId: collection.id,
        collectionKey: collection.cmk,
        ttlMinutes: ttlMinutes,
      );
      if (issued.collectionKey.length != 32 ||
          issued.keyEpoch <= collection.keyEpoch) {
        throw StateError(
            'Invite creation returned invalid rotated key material.');
      }
      final updated = state.collections
          .map(
            (item) => item.id == collection!.id
                ? CollectionEntry(
                    id: item.id,
                    name: item.name,
                    cmk: issued.collectionKey,
                    keyEpoch: issued.keyEpoch,
                    historyStartSeq: item.historyStartSeq,
                    currentStateStartSeq: issued.currentStateStartSeq,
                    role: item.role,
                    unsnapshotted: item.unsnapshotted,
                    unsnapshottedTooLarge: item.unsnapshottedTooLarge,
                  )
                : item,
          )
          .toList(growable: false);
      await _persistRuntimeRefreshToken();
      state = state.copyWith(isBusy: false, collections: updated);
      await _persistSyncRuntime();
      return issued;
    } catch (error) {
      state = state.copyWith(
        isBusy: false,
        error: rotationRefusalKey('$error') ??
            'Failed to create invite code: $error',
      );
      return null;
    }
  }

  /// Redeems an invite code and stores the collection key locally.
  Future<RedeemedInvite?> redeemInviteCode(String inviteCode) =>
      _withSession(() => _redeemInviteCodeUnlocked(inviteCode));

  Future<RedeemedInvite?> _redeemInviteCodeUnlocked(String inviteCode) async {
    final trimmed = inviteCode.trim();
    if (trimmed.isEmpty) {
      state = state.copyWith(error: 'Invite code is required.');
      return null;
    }

    state = state.copyWith(isBusy: true, clearError: true);
    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _ensureProvisioningSecrets();
      final redeemed = await _rustBridge.redeemInviteCode(inviteCode: trimmed);
      await _persistRuntimeRefreshToken();

      final current = [...state.collections];
      final existingIndex = current
          .indexWhere((collection) => collection.id == redeemed.collectionId);
      if (existingIndex >= 0) {
        current[existingIndex] = CollectionEntry(
          id: current[existingIndex].id,
          name: current[existingIndex].name,
          cmk: redeemed.collectionKey,
          keyEpoch: redeemed.keyEpoch,
          historyStartSeq: redeemed.historyStartSeq,
          currentStateStartSeq: redeemed.currentStateStartSeq,
          role: redeemed.role,
          unsnapshotted: current[existingIndex].unsnapshotted,
          unsnapshottedTooLarge: current[existingIndex].unsnapshottedTooLarge,
        );
      } else {
        current.add(
          CollectionEntry(
            id: redeemed.collectionId,
            name: 'Shared ${redeemed.collectionId.substring(0, 8)}',
            cmk: redeemed.collectionKey,
            keyEpoch: redeemed.keyEpoch,
            historyStartSeq: redeemed.historyStartSeq,
            currentStateStartSeq: redeemed.currentStateStartSeq,
            role: redeemed.role,
          ),
        );
      }

      state = state.copyWith(isBusy: false, collections: current);
      await _persistSyncRuntime();
      await _reloadSpaceStates();
      return redeemed;
    } catch (error) {
      state = state.copyWith(
        isBusy: false,
        error: 'Failed to redeem invite code: $error',
      );
      return null;
    }
  }

  Future<void> _scheduleBackgroundSync() async {
    try {
      await _schedulePeriodicSync();
    } catch (error) {
      // Scheduling is independent of authentication and offline cache access.
      state = state.copyWith(
        backgroundSyncEnabled: false,
        error: [
          if (state.error != null) state.error,
          'Failed to schedule background sync: $error',
        ].join('\n'),
      );
      try {
        await _persistSyncRuntime();
      } catch (storageError) {
        state = state.copyWith(
          error:
              '${state.error}. Failed to save background preference: $storageError',
        );
      }
    }
  }

  /// Enables/disables periodic background sync scheduling.
  Future<void> setBackgroundSyncEnabled(bool enabled) =>
      _withSession(() => _setBackgroundSyncEnabledUnlocked(enabled));

  Future<void> _setBackgroundSyncEnabledUnlocked(bool enabled) async {
    state = state.copyWith(backgroundSyncEnabled: enabled, clearError: true);
    if (!state.isAuthenticated) {
      return;
    }

    try {
      await _persistSyncRuntime();
      if (enabled) {
        await _scheduleBackgroundSync();
      } else {
        await _cancelPeriodicSync();
      }
    } catch (error) {
      state = state.copyWith(error: 'Failed to update background sync: $error');
    }
  }

  Future<void> setCalendarProjectionEnabled(
    String collectionId,
    bool enabled, {
    bool removeProjectedData = false,
  }) =>
      _withSession(() => _setCalendarProjectionEnabledUnlocked(
          collectionId, enabled,
          removeProjectedData: removeProjectedData));

  Future<void> _setCalendarProjectionEnabledUnlocked(
    String collectionId,
    bool enabled, {
    bool removeProjectedData = false,
  }) async {
    if (!state.collections.any((collection) => collection.id == collectionId)) {
      state = state.copyWith(error: 'Collection not found.');
      return;
    }
    state = state.copyWith(isBusy: true, clearError: true);
    try {
      if (enabled) {
        await _systemProjectionService.enableCalendar(
          collectionId,
          state.pimItems,
        );
      } else {
        await _systemProjectionService.disableCalendar(
          collectionId,
          removeProjectedData: removeProjectedData,
        );
      }
      final enabledCollections = {
        ...state.calendarProjectionCollectionIds,
      };
      if (enabled) {
        enabledCollections.add(collectionId);
      } else {
        enabledCollections.remove(collectionId);
      }
      state = state.copyWith(
        isBusy: false,
        calendarProjectionCollectionIds: enabledCollections,
      );
    } catch (error) {
      final settings = await _systemProjectionService.readSettings();
      state = _withProjectionSettings(settings).copyWith(
        isBusy: false,
        error: _projectionError(
            error, 'Failed to update Calendar integration: $error'),
      );
    }
  }

  /// Ends the contacts pause; every copy stays in the phone's Contacts.
  Future<void> keepContactCopies() => _withSession(() async {
        state = state.copyWith(isBusy: true, clearError: true);
        try {
          await _systemProjectionService.keepPausedContactCopies();
          await _reloadProjectionSettings();
          state = state.copyWith(isBusy: false);
        } catch (error) {
          state = state.copyWith(
            isBusy: false,
            error: _projectionError(
                error, 'Failed to keep Contacts copies: $error'),
          );
        }
      });

  /// Asks the system to delete the contact copies that are safe to delete.
  /// Returns null after a failure, which is shown as the error.
  Future<ContactCopyRemoval?> removeContactCopies() => _withSession(() async {
        state = state.copyWith(isBusy: true, clearError: true);
        try {
          final report = await _systemProjectionService
              .removePausedContactCopies(state.pimItems);
          await _reloadProjectionSettings();
          state = state.copyWith(isBusy: false);
          return report;
        } catch (error) {
          await _reloadProjectionSettings();
          state = state.copyWith(
            isBusy: false,
            error: _projectionError(
                error, 'Failed to remove Contacts copies: $error'),
          );
          return null;
        }
      });

  /// Ends the calendar pause; the calendar stays where the system put it and
  /// is remembered so the owner can delete it later.
  Future<void> keepPausedCalendar() => _withSession(() async {
        state = state.copyWith(isBusy: true, clearError: true);
        try {
          await _systemProjectionService.keepPausedCalendar();
          await _reloadProjectionSettings();
          state = state.copyWith(isBusy: false);
        } catch (error) {
          state = state.copyWith(
            isBusy: false,
            error: _projectionError(
                error, 'Failed to keep the Kamori calendar: $error'),
          );
        }
      });

  /// Deletes Kamori's copies from the paused calendar, and the calendar once
  /// it is empty. Returns null after a failure, which is shown as the error.
  Future<CalendarRemoval?> removePausedCalendar() => _withSession(() async {
        state = state.copyWith(isBusy: true, clearError: true);
        try {
          final report = await _systemProjectionService
              .removePausedCalendar(state.pimItems);
          await _reloadProjectionSettings();
          state = state.copyWith(isBusy: false);
          return report;
        } catch (error) {
          await _reloadProjectionSettings();
          state = state.copyWith(
            isBusy: false,
            error: _projectionError(
                error, 'Failed to delete the Kamori calendar: $error'),
          );
          return null;
        }
      });

  /// Deletes a calendar the owner kept earlier, the same way as a paused one.
  Future<CalendarRemoval?> removeKeptCalendar(String calendarId) =>
      _withSession(() async {
        state = state.copyWith(isBusy: true, clearError: true);
        try {
          final report = await _systemProjectionService.removeKeptCalendar(
              calendarId, state.pimItems);
          await _reloadProjectionSettings();
          state = state.copyWith(isBusy: false);
          return report;
        } catch (error) {
          await _reloadProjectionSettings();
          state = state.copyWith(
            isBusy: false,
            error: _projectionError(
                error, 'Failed to delete the Kamori calendar: $error'),
          );
          return null;
        }
      });

  /// Persists rotated credentials across app lifecycle transitions.
  Future<void> handleLifecycleState(AppLifecycleState lifecycleState) =>
      _withSession(() => _handleLifecycleStateUnlocked(lifecycleState));

  Future<void> _handleLifecycleStateUnlocked(
      AppLifecycleState lifecycleState) async {
    if (!state.isAuthenticated) {
      return;
    }

    if (lifecycleState != AppLifecycleState.resumed) {
      try {
        await _persistRuntimeRefreshToken();
      } catch (_) {
        // best-effort credential persistence
      }
      return;
    }

    try {
      await _hydrateRefreshTokenIntoRuntime();
      await _reconcileProvisioning();
    } catch (_) {
      // best-effort lifecycle resume
    }
    // The list of spaces may have changed, with edits held for the ones that left.
    await _reloadSpaceStates();
  }

  /// Configures sync and re-registers all in-memory collection keys.
  Future<void> _configureSyncForActiveSession() async {
    final token = state.accessToken;
    if (token == null || token.isEmpty) {
      state = state.copyWith(error: 'Access token is missing.');
      return;
    }

    final username = state.username;
    if (username == null || username.isEmpty) {
      throw StateError('The authenticated account identity is unavailable.');
    }
    final vault = await _deviceVaultStorage.read(
      cloudBaseUrl: state.cloudBaseUrl,
      username: username,
    );
    if (vault == null || vault.cloudBaseUrl != state.cloudBaseUrl) {
      throw StateError('This mobile device has not been provisioned.');
    }
    await _hydrateRefreshTokenIntoRuntime();
    await _rustBridge.configureSync(
      cloudBaseUrl: state.cloudBaseUrl,
      sqlitePath: state.sqlitePath,
      accessToken: token,
      sqliteKey: await _cacheKeyOrThrow(),
      device: vault.device,
      username: username,
    );

    for (final collection in state.collections) {
      await _rustBridge.registerCollectionKey(
        collectionId: collection.id,
        keyEpoch: collection.keyEpoch,
        syncStartSeq:
            collection.historyStartSeq > collection.currentStateStartSeq
                ? collection.historyStartSeq
                : collection.currentStateStartSeq,
        cmk: collection.cmk,
      );
    }

    await _persistRuntimeRefreshToken();
  }

  Future<void> _completeAuthenticatedLogin(LoginResult login) async {
    final accessToken = login.accessToken;
    final username = login.username;
    final accountMasterKey = login.accountMasterKey;
    final deviceEnrollmentToken = login.deviceEnrollmentToken;
    if (accessToken == null ||
        username == null ||
        username.isEmpty ||
        accountMasterKey == null ||
        accountMasterKey.length != 32 ||
        deviceEnrollmentToken == null ||
        deviceEnrollmentToken.isEmpty) {
      throw StateError('Login did not unlock the encrypted account key.');
    }
    final existingVault = await _deviceVaultStorage.read(
      cloudBaseUrl: state.cloudBaseUrl,
      username: username,
    );
    final existingDevice = existingVault != null &&
            existingVault.cloudBaseUrl == state.cloudBaseUrl &&
            existingVault.username == username
        ? existingVault.device
        : null;
    final device = existingDevice ?? await _rustBridge.generateDeviceSecrets();
    // Persist the private identity before the first server mutation. If any
    // later request fails, the next login reuses this exact device instead of
    // orphaning a registered public key whose private half was lost.
    await _deviceVaultStorage.write(
      MobileDeviceVault(
        cloudBaseUrl: state.cloudBaseUrl,
        username: username,
        accountMasterKey: List<int>.from(accountMasterKey),
        device: device,
      ),
    );
    await _rustBridge.configureSync(
      cloudBaseUrl: state.cloudBaseUrl,
      sqlitePath: state.sqlitePath,
      accessToken: accessToken,
      sqliteKey: await _cacheKeyOrThrow(),
      device: device,
      username: username,
      freshSession: true,
    );
    final workingMasterKey = List<int>.from(accountMasterKey);
    late final ProvisionResult provisioned;
    try {
      provisioned = await _rustBridge.provisionDeviceAndSpaces(
        cloudBaseUrl: state.cloudBaseUrl,
        accessToken: accessToken,
        accountMasterKey: workingMasterKey,
        platform: ref.read(mobilePlatformProvider),
        deviceEnrollmentToken: deviceEnrollmentToken,
        existingDevice: device,
      );
    } finally {
      workingMasterKey.fillRange(0, workingMasterKey.length, 0);
    }
    if (provisioned.device.deviceId != device.deviceId) {
      throw StateError('Provisioning returned a different device identity.');
    }
    _systemProjectionService.configureAccount(
      cloudBaseUrl: state.cloudBaseUrl,
      username: username,
    );
    state = state.copyWith(
      isAuthenticated: true,
      accessToken: provisioned.accessToken,
      username: username,
      collections: _withKnownNames(provisioned.collections),
    );
    await _persistRuntimeRefreshToken();
  }

  /// Rust returns an empty name for a space whose new metadata it cannot open yet.
  /// The name the app already has stays; a space it has never seen gets the same
  /// placeholder Rust uses.
  List<CollectionEntry> _withKnownNames(List<CollectionEntry> provisioned) {
    return provisioned.map((collection) {
      if (collection.name.isNotEmpty) return collection;
      var name =
          'Space ${collection.id.substring(0, math.min(8, collection.id.length))}';
      for (final known in state.collections) {
        if (known.id == collection.id && known.name.isNotEmpty) {
          name = known.name;
        }
      }
      return CollectionEntry(
        id: collection.id,
        name: name,
        cmk: collection.cmk,
        keyEpoch: collection.keyEpoch,
        historyStartSeq: collection.historyStartSeq,
        currentStateStartSeq: collection.currentStateStartSeq,
        role: collection.role,
        unsnapshotted: collection.unsnapshotted,
        unsnapshottedTooLarge: collection.unsnapshottedTooLarge,
      );
    }).toList(growable: false);
  }

  /// Rehydrates the account key into the Rust process before operations that
  /// create recovery-wrapped space keys. Normal offline sync does not require
  /// this network round trip.
  Future<void> _ensureProvisioningSecrets() async {
    await _reconcileProvisioning();
  }

  /// Reconciles server membership and current key epochs before network work.
  ///
  /// Provisioning is idempotent for an existing device. It refreshes device
  /// packages, removes spaces that are no longer accessible, and updates the
  /// in-memory key registry before the next sync cycle.
  Future<void> _reconcileProvisioning() async {
    final accessToken = state.accessToken;
    final username = state.username;
    final vault = username == null
        ? null
        : await _deviceVaultStorage.read(
            cloudBaseUrl: state.cloudBaseUrl,
            username: username,
          );
    if (accessToken == null || accessToken.isEmpty || vault == null) {
      throw StateError('The secure mobile account vault is unavailable.');
    }
    final provisioned = await _rustBridge.provisionDeviceAndSpaces(
      cloudBaseUrl: state.cloudBaseUrl,
      accessToken: accessToken,
      accountMasterKey: vault.accountMasterKey,
      platform: ref.read(mobilePlatformProvider),
      deviceEnrollmentToken: null,
      existingDevice: vault.device,
    );
    final available = _withKnownNames(provisioned.collections);
    final collectionsById = <String, CollectionEntry>{
      for (final collection in state.collections) collection.id: collection,
      for (final collection in available) collection.id: collection,
    };
    state = state.copyWith(
      accessToken: provisioned.accessToken,
      collections: available.isEmpty
          ? const <CollectionEntry>[]
          : collectionsById.values
              .where(
                (collection) => available.any(
                  (candidate) => candidate.id == collection.id,
                ),
              )
              .toList(growable: false),
    );
    await _configureSyncForActiveSession();
    await _persistRuntimeRefreshToken();
    await _persistSyncRuntime();
  }

  bool _canWriteSpace(String spaceId) {
    for (final collection in state.collections) {
      if (collection.id == spaceId) {
        return collection.role != 'reader';
      }
    }
    return false;
  }

  Future<void> _loadProjectionSettings() async {
    final username = state.username;
    final vault = username == null
        ? null
        : await _deviceVaultStorage.read(
            cloudBaseUrl: state.cloudBaseUrl,
            username: username,
          );
    if (vault == null) {
      return;
    }
    _systemProjectionService.configureAccount(
      cloudBaseUrl: vault.cloudBaseUrl,
      username: vault.username,
    );
    final settings = await _systemProjectionService.readSettings();
    state = _withProjectionSettings(settings);
  }

  BridgeState _withProjectionSettings(SystemProjectionSettings settings) =>
      state.copyWith(
        calendarProjectionCollectionIds: settings.calendarCollectionIds,
        pausedContactsCollectionIds: settings.pausedContactsCollectionIds,
        pausedCalendarSource: settings.pausedCalendarSource,
        clearPausedCalendarSource: settings.pausedCalendarSource == null,
        keptCalendars: settings.keptCalendars,
        calendarWaitingForLocalSource: settings.calendarWaitingForLocalSource,
        calendarCreateFailed: settings.calendarCreateFailed,
      );

  // The settings of the configured account; a failed read keeps what is shown.
  Future<void> _reloadProjectionSettings() async {
    try {
      state = _withProjectionSettings(
          await _systemProjectionService.readSettings());
    } catch (_) {}
  }

  /// A refusal becomes a key the app translates; anything else keeps its text.
  String _projectionError(Object error, String fallback) =>
      error is SystemProjectionRefusal
          ? 'projection.${error.code.name}'
          : fallback;

  Future<void> _projectSystemCopies(List<PimItem> items) async {
    // Contact copies are paused, so only calendar spaces are projected.
    if (state.calendarProjectionCollectionIds.isEmpty) {
      return;
    }
    try {
      await _systemProjectionService.projectEnabled(items);
    } catch (error) {
      state = state.copyWith(
        error: _projectionError(error,
            'Encrypted sync succeeded, but system projection failed: $error'),
      );
    }
    // A run may have paused calendar projection; the notice must show it.
    await _reloadProjectionSettings();
  }

  /// Imports refresh token from secure storage into Rust runtime state.
  ///
  /// The runtime may know its successor already. That is stored at once, because what
  /// follows can replace the token again and fail.
  Future<void> _hydrateRefreshTokenIntoRuntime() async {
    final credential = await _refreshTokenStorage.readCredential(
      cloudBaseUrl: state.cloudBaseUrl,
    );
    if (!ref.mounted) return;
    if (credential == null) {
      await _rustBridge.clearRefreshToken();
      return;
    }
    await _rustBridge.importRefreshToken(
      refreshToken: credential.refreshToken,
      rotationRequestId: credential.rotationRequestId,
    );
    if (!ref.mounted) return;
    final current = await _rustBridge.exportRefreshToken();
    if (!ref.mounted) return;
    if (current != null && current != credential.refreshToken) {
      await _persistRuntimeRefreshToken();
    }
  }

  /// Persists refresh token from Rust runtime into platform secure storage.
  Future<void> _persistRuntimeRefreshToken() async {
    final refreshToken = await _rustBridge.exportRefreshToken();
    if (!ref.mounted) return;
    if (refreshToken == null || refreshToken.isEmpty) {
      await _refreshTokenStorage.delete(cloudBaseUrl: state.cloudBaseUrl);
      return;
    }
    final rotationRequestId =
        await _rustBridge.exportRefreshRotationRequestId();
    if (!ref.mounted) return;
    if (rotationRequestId == null || rotationRequestId.isEmpty) {
      throw StateError(
          'Rust runtime did not expose a refresh rotation identity');
    }
    await _refreshTokenStorage.write(
      cloudBaseUrl: state.cloudBaseUrl,
      refreshToken: refreshToken,
      rotationRequestId: rotationRequestId,
    );
  }

  /// Revokes or durably queues the refresh session created by a login that
  /// failed before local provisioning completed.
  Future<String?> _rollbackIncompleteLogin() async {
    final refreshToken = await _rustBridge.exportRefreshToken();
    String? warning;
    if (refreshToken != null && refreshToken.trim().isNotEmpty) {
      try {
        await _rustBridge.revokeRefreshSession(
          cloudBaseUrl: state.cloudBaseUrl,
          refreshToken: refreshToken,
        );
      } catch (_) {
        try {
          await _refreshTokenStorage.queueRevocation(
            cloudBaseUrl: state.cloudBaseUrl,
            refreshToken: refreshToken,
          );
          warning = 'Server-session revocation was queued for the next launch.';
        } catch (_) {
          warning =
              'The incomplete server session could not be revoked or queued; revoke it from another signed-in device.';
        }
      }
    }
    try {
      await _rustBridge.clearRefreshToken();
      await _refreshTokenStorage.delete(cloudBaseUrl: state.cloudBaseUrl);
    } catch (_) {
      warning ??= 'Local refresh-token cleanup did not complete.';
    }
    return warning;
  }

  /// Clears refresh token from both Rust runtime and secure storage.
  Future<void> _clearRefreshTokenState() async {
    await _rustBridge.clearRefreshToken();
    await _refreshTokenStorage.delete(cloudBaseUrl: state.cloudBaseUrl);
  }

  Future<void> _persistSyncRuntime() async {
    final accessToken = state.accessToken;
    final username = state.username;
    if (!state.isAuthenticated ||
        accessToken == null ||
        accessToken.isEmpty ||
        username == null ||
        username.isEmpty) {
      return;
    }
    await _syncRuntimeStorage.write(
      MobileSyncRuntimeSnapshot(
        cloudBaseUrl: state.cloudBaseUrl,
        username: username,
        sqlitePath: state.sqlitePath,
        accessToken: accessToken,
        collections: state.collections,
        backgroundSyncEnabled: state.backgroundSyncEnabled,
      ),
    );
  }

  String? _validatedCloudBaseUrl(String value) {
    final raw = value.trim();
    final uri = Uri.tryParse(raw);
    if (uri == null ||
        !uri.hasScheme ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment ||
        (uri.path.isNotEmpty && uri.path != '/')) {
      return null;
    }
    final isHttps = uri.scheme == 'https';
    final isLoopback =
        uri.host == 'localhost' || uri.host == '127.0.0.1' || uri.host == '::1';
    if (!isHttps && !(kDebugMode && uri.scheme == 'http' && isLoopback)) {
      return null;
    }
    return uri.replace(path: '').toString().replaceAll(RegExp(r'/$'), '');
  }
}
