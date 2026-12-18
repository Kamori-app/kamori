import 'package:flutter/foundation.dart';

import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_frb.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_mock.dart';

/// How the native runtime marks sending that has to be repeated at once: the runtime was
/// stopped or got a new key meanwhile, or the pass needed a second new token.
const String kSendAgain = 'send_again:';

/// How the native runtime starts the error of a discard whose chain is not the one the
/// user confirmed: edits were made from the blocked one, or left the queue, after the
/// dialog showed their number. Nothing was deleted.
const String kEditChanged = 'edit_changed:';

/// Platform bridge contract used by Flutter state layer.
///
/// Implementations can be backed by either generated FRB bindings or a local
/// mock used during early product development.
abstract class SessionLease {
  /// Drops this caller's ownership. Native in-flight calls retain their own
  /// ownership until completion, including when a Flutter engine shuts down.
  void release();
}

abstract class RustBridgeApi {
  Future<SessionLease> acquireSessionLease();

  /// Performs password-based sign-in.
  ///
  /// Returns either an access token or a one-time continuation when TOTP is required.
  Future<LoginResult> passwordLogin({
    required String cloudBaseUrl,
    required String username,
    required String password,
    String? totpCode,
  });

  /// Generates a device identity locally before durable server enrollment.
  Future<DeviceSecrets> generateDeviceSecrets();

  Future<ProvisionResult> provisionDeviceAndSpaces({
    required String cloudBaseUrl,
    required String accessToken,
    required List<int> accountMasterKey,
    required String platform,
    String? deviceEnrollmentToken,
    DeviceSecrets? existingDevice,
  });

  /// Imports refresh token into Rust runtime memory for authenticated refresh flow.
  Future<void> importRefreshToken({
    required String refreshToken,
    required String rotationRequestId,
  });

  /// Exports current refresh token from Rust runtime memory.
  Future<String?> exportRefreshToken();

  /// Exports the durable random identity paired with the current refresh token.
  Future<String?> exportRefreshRotationRequestId();

  /// Clears refresh token from Rust runtime memory.
  Future<void> clearRefreshToken();

  /// Revokes one server refresh session without requiring a live access token.
  Future<bool> revokeRefreshSession({
    required String cloudBaseUrl,
    required String refreshToken,
  });

  /// Configures authenticated offline synchronization without a local server.
  Future<void> configureSync({
    required String cloudBaseUrl,
    required String sqlitePath,
    required String accessToken,
    required List<int> sqliteKey,
    DeviceSecrets? device,
    required String username,
    bool freshSession = false,
  });

  /// Deletes a local cache that [sqliteKey] cannot open; any other cache is refused.
  ///
  /// The cache may hold edits that were never sent: call this only after the user
  /// confirmed it.
  Future<String> resetUnreadableCache({
    required String sqlitePath,
    required List<int>? sqliteKey,
  });

  /// Whether the local cache file exists. A key may be created only when it does not.
  Future<bool> cacheFileExists({required String sqlitePath});

  /// Triggers one explicit sync cycle. A space that stops is not an error: its reason is
  /// in [spaceStatuses]. An ended session is still thrown.
  Future<SyncResult> syncNow();

  /// Reads the state of every space from the local cache, without a network.
  Future<List<SpaceStatus>> spaceStatuses();

  /// Reads the edits that are not being sent from the local cache.
  Future<List<HeldEdit>> heldEdits();

  /// Puts the blocked edits of a space back in the queue. Sending is a separate call.
  Future<void> releaseBlockedEdits({required String spaceId});

  /// Gives up a blocked edit and the edits made from it. Returns how many were lost.
  ///
  /// [shownChain] is the [HeldEdit.chainDigest] of the edits made from it that the
  /// user confirmed. If the chain is another one now, even as long, nothing is deleted
  /// and the error starts with [kEditChanged].
  Future<int> discardBlockedEdit({
    required String spaceId,
    required String operationId,
    required String shownChain,
  });

  /// Sends the saved edits. Runs without the session lease, so that nobody waits for it.
  ///
  /// It may replace the refresh token once. The token has to be exported and stored
  /// before the next call. An error that contains [kSendAgain] asks for that call; after
  /// any other one the edits wait for the next save or sync.
  Future<void> sendPending();

  Future<List<PimItem>> listPimItems();

  Future<PimItem> upsertPimItem({required PimDraft draft});

  Future<void> deletePimItem({required PimItem item});

  Future<CollectionEntry> createCollection({required String name});

  /// Moves an owned security space into the server-side 30-day trash.
  Future<void> moveCollectionToTrash({required String collectionId});

  /// Registers collection master key in local runtime state.
  Future<void> registerCollectionKey({
    required String collectionId,
    required int keyEpoch,
    required int syncStartSeq,
    required List<int> cmk,
  });

  /// Removes collection master key from local runtime state.
  Future<void> unregisterCollectionKey({required String collectionId});

  /// Creates a short-lived invite code for a collection.
  Future<IssuedInviteCode> createInviteCode({
    required String collectionId,
    required List<int> collectionKey,
    required int ttlMinutes,
  });

  /// Redeems an invite code and returns collection id + collection key.
  Future<RedeemedInvite> redeemInviteCode({required String inviteCode});
}

class RustBridgeFactory {
  /// Creates bridge implementation for current run mode.
  ///
  /// In debug mode, `KAMORI_USE_MOCK_RUST` defaults to `true`, so mock bridge
  /// is used unless explicitly disabled.
  static RustBridgeApi create() {
    const useMock = bool.fromEnvironment(
      'KAMORI_USE_MOCK_RUST',
      defaultValue: true,
    );
    if (kDebugMode && useMock) {
      return MockRustBridgeApi();
    }
    return FrbRustBridgeApi();
  }
}
