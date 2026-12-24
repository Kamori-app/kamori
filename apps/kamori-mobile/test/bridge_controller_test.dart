import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:kamori_mobile/src/services/background_sync_service.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:kamori_mobile/src/i18n/app_localizations.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_api.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_mock.dart';
import 'package:kamori_mobile/src/services/sync_runtime_storage.dart';
import 'package:kamori_mobile/src/services/system_projection_service.dart';
import 'package:kamori_mobile/src/services/token_storage_service.dart';
import 'package:kamori_mobile/src/state/bridge_controller.dart';
import 'package:kamori_mobile/src/state/bridge_state.dart';
import 'package:kamori_mobile/src/ui/dashboard_screen.dart';
import 'package:kamori_mobile/src/ui/held_edits_screen.dart';
import 'package:kamori_mobile/src/ui/pim_screen.dart';

class _FakeRustBridgeApi implements RustBridgeApi {
  @override
  Future<SessionLease> acquireSessionLease() =>
      MockRustBridgeApi().acquireSessionLease();

  LoginResult passwordLoginResult = const LoginResult(
    username: 'alice',
    accessToken: 'session-1',
    totpContinuationToken: null,
    deviceEnrollmentToken: 'device-enrollment',
    totpVerified: true,
    accountMasterKey: <int>[
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
    ],
  );
  IssuedInviteCode issuedInviteCode = const IssuedInviteCode(
    code: 'ABCD-EFGH-JKLM-NPQR',
    ttlMinutes: 60,
    keyEpoch: 2,
    currentStateStartSeq: 4,
    collectionKey: <int>[
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
      2,
    ],
  );
  RedeemedInvite redeemedInvite = const RedeemedInvite(
    collectionId: 'collection-shared-1',
    role: 'editor',
    keyEpoch: 1,
    collectionKey: <int>[
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
    ],
  );

  @override
  Future<DeviceSecrets> generateDeviceSecrets() async => DeviceSecrets(
        deviceId: '00000000-0000-4000-8000-000000000001',
        signingPrivateKey: List<int>.filled(32, 2),
        hpkePrivateKey: List<int>.filled(32, 3),
        hpkePublicKey: List<int>.filled(32, 4),
      );

  int syncResult = 1;
  int registerCollectionKeyCalls = 0;
  final List<({String id, int epoch, int start})> registered = [];
  int unregisterCollectionKeyCalls = 0;
  int moveCollectionToTrashCalls = 0;
  int configureCalls = 0;
  final List<bool> freshConfigurations = [];
  Future<void> Function(String username, bool fresh)? beforeConfigure;
  int provisionCalls = 0;
  List<PimItem> materializedItems = [];
  Future<void> Function()? onSync;
  Future<void> Function()? beforeList;
  int syncCalls = 0;
  int revokeCalls = 0;
  bool failRevocation = false;

  /// Sessions the server does not confirm the end of, whatever [failRevocation] says.
  final Set<String> failRevocationFor = <String>{};
  final List<String> revokedTokens = <String>[];
  Future<void> Function()? beforeRevoke;
  int createCollectionCalls = 0;
  bool failProvisioning = false;
  Future<void> Function()? beforeProvision;
  String lastAccessToken = '';
  String? _refreshToken = 'mock-refresh-token';
  String? _refreshRotationRequestId = '00000000-0000-4000-8000-000000000099';
  List<CollectionEntry> provisionedCollections = const <CollectionEntry>[];

  int passwordLoginCalls = 0;

  /// The codes sent with the sign-ins, and the refusals of the next ones.
  final List<String?> passwordLoginCodes = [];
  final List<String> passwordLoginRefusals = [];
  bool refuseOnlyCodes = true;

  @override
  Future<LoginResult> passwordLogin({
    required String cloudBaseUrl,
    required String username,
    required String password,
    String? totpCode,
  }) async {
    passwordLoginCalls += 1;
    passwordLoginCodes.add(totpCode);
    if (passwordLoginRefusals.isNotEmpty &&
        (totpCode != null || !refuseOnlyCodes)) {
      throw passwordLoginRefusals.removeAt(0);
    }
    return passwordLoginResult;
  }

  @override
  Future<ProvisionResult> provisionDeviceAndSpaces({
    required String cloudBaseUrl,
    required String accessToken,
    required List<int> accountMasterKey,
    required String platform,
    String? deviceEnrollmentToken,
    DeviceSecrets? existingDevice,
  }) async {
    provisionCalls += 1;
    await beforeProvision?.call();
    if (failProvisioning) {
      throw StateError('simulated provisioning failure');
    }
    return ProvisionResult(
      accessToken: accessToken,
      device: existingDevice ??
          DeviceSecrets(
            deviceId: '00000000-0000-4000-8000-000000000001',
            signingPrivateKey: List<int>.filled(32, 2),
            hpkePrivateKey: List<int>.filled(32, 3),
            hpkePublicKey: List<int>.filled(32, 4),
          ),
      collections: provisionedCollections,
    );
  }

  @override
  Future<void> importRefreshToken({
    required String refreshToken,
    required String rotationRequestId,
  }) async {
    _refreshToken = refreshToken;
    _refreshRotationRequestId = rotationRequestId;
  }

  @override
  Future<String?> exportRefreshToken() async {
    return _refreshToken;
  }

  @override
  Future<String?> exportRefreshRotationRequestId() async {
    return _refreshRotationRequestId;
  }

  @override
  Future<void> clearRefreshToken() async {
    _refreshToken = null;
    _refreshRotationRequestId = null;
  }

  @override
  Future<bool> revokeRefreshSession({
    required String cloudBaseUrl,
    required String refreshToken,
  }) async {
    revokeCalls += 1;
    await beforeRevoke?.call();
    if (failRevocation || failRevocationFor.contains(refreshToken)) {
      throw StateError('offline');
    }
    revokedTokens.add(refreshToken);
    return true;
  }

  @override
  Future<void> configureSync({
    required String cloudBaseUrl,
    required String sqlitePath,
    required String accessToken,
    required List<int> sqliteKey,
    DeviceSecrets? device,
    required String username,
    bool freshSession = false,
  }) async {
    if (sqliteKey.length != 32) {
      throw ArgumentError('invalid SQLite key');
    }
    await beforeConfigure?.call(username, freshSession);
    freshConfigurations.add(freshSession);
    configureCalls += 1;
    lastAccessToken = accessToken;
  }

  final List<({String path, List<int>? key})> cacheResets = [];
  Object? resetFailure;
  bool cacheFile = false;
  Object? cacheFileFailure;

  @override
  Future<bool> cacheFileExists({required String sqlitePath}) async {
    final failure = cacheFileFailure;
    if (failure != null) throw failure;
    return cacheFile;
  }

  @override
  Future<String> resetUnreadableCache({
    required String sqlitePath,
    required List<int>? sqliteKey,
  }) async {
    cacheResets.add((path: sqlitePath, key: sqliteKey));
    final failure = resetFailure;
    if (failure != null) throw failure;
    cacheFile = false;
    return '.unreadable-1';
  }

  bool syncRetryLater = false;

  @override
  Future<SyncResult> syncNow() async {
    syncCalls += 1;
    await onSync?.call();
    return SyncResult(applied: syncResult, retryLater: syncRetryLater);
  }

  List<SpaceStatus> statuses = [];
  List<HeldEdit> held = [];
  int statusReads = 0;
  Object? statusFailure;
  final List<String> released = [];
  final List<({String space, String operation, String shown})> discarded = [];
  Object? discardFailure;
  void Function()? onDiscard;

  @override
  Future<List<SpaceStatus>> spaceStatuses() async {
    statusReads += 1;
    if (statusFailure case final failure?) throw failure;
    return statuses;
  }

  @override
  Future<List<HeldEdit>> heldEdits() async => held;

  @override
  Future<void> releaseBlockedEdits({required String spaceId}) async {
    released.add(spaceId);
  }

  @override
  Future<int> discardBlockedEdit({
    required String spaceId,
    required String operationId,
    required String shownChain,
  }) async {
    discarded.add((space: spaceId, operation: operationId, shown: shownChain));
    onDiscard?.call();
    if (discardFailure case final failure?) throw failure;
    return 1;
  }

  int sendCalls = 0;

  @override
  Future<void> sendPending() async {
    sendCalls += 1;
  }

  @override
  Future<List<PimItem>> listPimItems() async {
    await beforeList?.call();
    return materializedItems;
  }

  Object? upsertError;
  PimDraft? upsertedDraft;

  @override
  Future<PimItem> upsertPimItem({required PimDraft draft}) async {
    upsertedDraft = draft;
    if (upsertError case final error?) throw error;
    final logicalId =
        draft.resourceId ?? '00000000-0000-4000-8000-000000000020';
    return PimItem(
      spaceId: draft.spaceId,
      resourceId: logicalId,
      projectionId: draft.projectionId ?? '$logicalId.ics',
      headOperationId: '00000000-0000-4000-8000-000000000021',
      kind: draft.kind,
      title: draft.title,
      completed: draft.completed,
      completedAt: draft.completedAt,
      notes: draft.notes,
      startsAt: draft.startsAt,
      endsAt: draft.endsAt,
      dueAt: draft.dueAt,
      priority: draft.priority,
      location: draft.location,
      recurrenceRule: draft.recurrenceRule,
      reminderMinutes: draft.reminderMinutes,
      categories: draft.categories,
      emails: draft.emails,
      phones: draft.phones,
      organization: draft.organization,
      jobTitle: draft.jobTitle,
      favorite: draft.favorite,
    );
  }

  @override
  Future<void> deletePimItem({required PimItem item}) async {}

  @override
  Future<CollectionEntry> createCollection({required String name}) async {
    createCollectionCalls += 1;
    if (createCollectionError case final error?) throw error;
    final collection = CollectionEntry(
      id: '00000000-0000-4000-8000-${createCollectionCalls.toString().padLeft(12, '0')}',
      name: name,
      cmk: List<int>.filled(32, 5),
    );
    provisionedCollections = <CollectionEntry>[
      ...provisionedCollections,
      collection,
    ];
    return collection;
  }

  @override
  Future<void> moveCollectionToTrash({required String collectionId}) async {
    moveCollectionToTrashCalls += 1;
  }

  @override
  Future<void> registerCollectionKey({
    required String collectionId,
    required int keyEpoch,
    required int syncStartSeq,
    required List<int> cmk,
  }) async {
    registerCollectionKeyCalls += 1;
    registered.add((id: collectionId, epoch: keyEpoch, start: syncStartSeq));
  }

  @override
  Future<void> unregisterCollectionKey({required String collectionId}) async {
    unregisterCollectionKeyCalls += 1;
  }

  @override
  Future<IssuedInviteCode> createInviteCode({
    required String collectionId,
    required List<int> collectionKey,
    required int ttlMinutes,
  }) async {
    inviteKeys.add((collectionKey, provisionCalls));
    if (inviteError case final error?) throw error;
    return issuedInviteCode;
  }

  /// The key each invite was asked with, and how many provisionings preceded it.
  final List<(List<int>, int)> inviteKeys = [];

  /// Thrown by the next invites and space creations, as the core's error text.
  Object? inviteError;
  Object? createCollectionError;

  @override
  Future<RedeemedInvite> redeemInviteCode({required String inviteCode}) async {
    return redeemedInvite;
  }
}

/// The token of a native runner, which sending replaces without the lease. The copy
/// that the app exports and imports follows only when the app asks for it.
class _SendingBridge extends _FakeRustBridgeApi {
  int _generation = 0;

  /// Every token that was exchanged for a new one, in order.
  final List<String> replaced = [];

  /// Runs while a pass waits for the server. The number of the pass starts at one.
  Future<void> Function(int call)? onSend;
  int running = 0;
  int mostRunning = 0;

  /// Set by a revocation until the next import, as in the native runtime. Nothing is
  /// sent meanwhile, and that is not reported as an error.
  bool isStopped = false;

  /// Run once, just before the next lease or the next token is handed out.
  void Function()? afterLease;
  void Function()? afterExport;

  /// How many leases have not been released.
  int leases = 0;

  @override
  Future<SessionLease> acquireSessionLease() async {
    final lease = await super.acquireSessionLease();
    leases += 1;
    final hook = afterLease;
    afterLease = null;
    hook?.call();
    return _CountedLease(() {
      leases -= 1;
      lease.release();
    });
  }

  String get current => 'T$_generation';

  void rotate() {
    replaced.add(current);
    _generation += 1;
  }

  @override
  Future<void> sendPending() async {
    if (isStopped) return;
    await super.sendPending();
    running += 1;
    mostRunning = running > mostRunning ? running : mostRunning;
    try {
      await onSend?.call(sendCalls);
    } finally {
      running -= 1;
    }
  }

  @override
  Future<void> importRefreshToken({
    required String refreshToken,
    required String rotationRequestId,
  }) async {
    if (refreshToken != current && refreshToken != 'T${_generation - 1}') {
      throw StateError('Fresh sign-in required');
    }
    isStopped = false;
    await exportRefreshToken();
  }

  @override
  Future<bool> revokeRefreshSession({
    required String cloudBaseUrl,
    required String refreshToken,
  }) {
    isStopped = true;
    return super.revokeRefreshSession(
      cloudBaseUrl: cloudBaseUrl,
      refreshToken: refreshToken,
    );
  }

  @override
  Future<String?> exportRefreshToken() async {
    final hook = afterExport;
    afterExport = null;
    hook?.call();
    if (_refreshToken == null) return null;
    _refreshRotationRequestId = 'attempt-$current';
    return _refreshToken = current;
  }
}

class _FakeDeviceVaultStorage implements DeviceVaultStorage {
  final Map<String, MobileDeviceVault> _vaults = <String, MobileDeviceVault>{};
  MobileDeviceVault? legacyVault;

  MobileDeviceVault? get vault =>
      _vaults.isEmpty ? legacyVault : _vaults.values.first;

  set vault(MobileDeviceVault? value) {
    _vaults.clear();
    legacyVault = null;
    if (value != null) {
      _vaults['${value.cloudBaseUrl}\u0000${value.username}'] = value;
    }
  }

  @override
  Future<MobileDeviceVault?> read({
    String? cloudBaseUrl,
    String? username,
  }) async {
    if (cloudBaseUrl == null || username == null) return legacyVault;
    return _vaults['$cloudBaseUrl\u0000$username'];
  }

  @override
  Future<void> write(MobileDeviceVault value) async {
    _vaults['${value.cloudBaseUrl}\u0000${value.username}'] = value;
  }
}

class _FakeSyncRuntimeStorage implements SyncRuntimeStorage {
  MobileSyncRuntimeSnapshot? snapshot;
  Future<void> Function()? afterRead;

  @override
  Future<void> delete() async => snapshot = null;

  @override
  Future<MobileSyncRuntimeSnapshot?> read() async {
    final value = snapshot;
    await afterRead?.call();
    return value;
  }

  @override
  Future<void> write(MobileSyncRuntimeSnapshot value) async {
    snapshot = value;
  }
}

class _FailingRuntimeStorage extends _FakeSyncRuntimeStorage {
  @override
  Future<void> write(MobileSyncRuntimeSnapshot value) async =>
      throw StateError('storage is full');
}

class _FakeLocalCacheKeyStorage implements LocalCacheKeyStorage {
  List<int>? stored;
  final List<String> asideSuffixes = [];
  Object? readFailure;

  @override
  Future<List<int>?> read() async {
    final failure = readFailure;
    if (failure != null) throw failure;
    return stored;
  }

  @override
  Future<List<int>?> readOrCreate({required bool cacheFileExists}) async {
    final failure = readFailure;
    if (failure != null) throw failure;
    if (stored == null && cacheFileExists) return null;
    return stored ??= List<int>.filled(32, 7);
  }

  @override
  Future<void> setAside(String suffix) async {
    asideSuffixes.add(suffix);
    stored = null;
  }
}

class _FakeRefreshTokenStorage implements RefreshTokenStorage {
  final Map<String, RefreshCredential> _tokens = <String, RefreshCredential>{};
  List<PendingRefreshRevocation> _pending = const [];
  Future<void> Function()? afterCredentialRead;
  bool failWrites = false;
  bool failQueue = false;

  @override
  Future<void> write({
    required String cloudBaseUrl,
    required String refreshToken,
    required String rotationRequestId,
  }) async {
    if (failWrites) throw StateError('secure storage is unavailable');
    _tokens[cloudBaseUrl] = RefreshCredential(
      refreshToken: refreshToken,
      rotationRequestId: rotationRequestId,
    );
  }

  @override
  Future<String?> read({required String cloudBaseUrl}) async {
    return _tokens[cloudBaseUrl]?.refreshToken;
  }

  @override
  Future<RefreshCredential?> readCredential(
      {required String cloudBaseUrl}) async {
    final value = _tokens[cloudBaseUrl];
    await afterCredentialRead?.call();
    return value;
  }

  @override
  Future<void> delete({required String cloudBaseUrl}) async {
    _tokens.remove(cloudBaseUrl);
  }

  @override
  Future<void> queueRevocation({
    required String cloudBaseUrl,
    required String refreshToken,
  }) async {
    if (failQueue) throw StateError('secure storage is unavailable');
    _pending = withQueuedRevocation(
        _pending, PendingRefreshRevocation(cloudBaseUrl, refreshToken));
  }

  @override
  Future<List<PendingRefreshRevocation>> readQueuedRevocations() async =>
      _pending;

  @override
  Future<void> deleteQueuedRevocation({required String refreshToken}) async {
    _pending = [
      for (final entry in _pending)
        if (entry.refreshToken != refreshToken) entry
    ];
  }

  /// The sessions queued, oldest first.
  List<String> get queued => [for (final entry in _pending) entry.refreshToken];
}

class _FakeSystemProjectionService implements SystemProjectionService {
  final Set<String> calendarCollectionIds = <String>{};
  final Set<String> pausedContactsCollectionIds = <String>{};
  String? pausedCalendarSource;
  final List<KeptCalendar> keptCalendars = [];
  bool calendarWaiting = false;
  bool calendarCreateFailed = false;
  final List<String> removedKeptCalendars = [];
  int projectCalls = 0;
  int keepContactCalls = 0;
  int removeContactCalls = 0;
  int keepCalendarCalls = 0;
  int removeCalendarCalls = 0;
  bool? lastCalendarRemoveChoice;
  List<PimItem>? lastRemovalItems;
  Object? enableCalendarError;
  void Function()? onProject;
  ContactCopyRemoval contactRemoval =
      const ContactCopyRemoval(removed: 0, keptNames: [], notFound: 0);

  @override
  void configureAccount({
    required String cloudBaseUrl,
    required String username,
  }) {}

  @override
  Future<SystemProjectionSettings> readSettings() async {
    return SystemProjectionSettings(
      calendarCollectionIds: Set.unmodifiable(calendarCollectionIds),
      pausedContactsCollectionIds:
          Set.unmodifiable(pausedContactsCollectionIds),
      pausedCalendarSource: pausedCalendarSource,
      keptCalendars: List.unmodifiable(keptCalendars),
      calendarWaitingForLocalSource: calendarWaiting,
      calendarCreateFailed: calendarCreateFailed,
    );
  }

  @override
  Future<void> enableCalendar(String collectionId, List<PimItem> items) async {
    if (enableCalendarError case final error?) throw error;
    calendarCollectionIds.add(collectionId);
    projectCalls += 1;
  }

  @override
  Future<void> enableContacts(String collectionId, List<PimItem> items) async =>
      throw const SystemProjectionRefusal(
          SystemProjectionRefusalCode.contactsUnavailable);

  @override
  Future<void> disableCalendar(
    String collectionId, {
    required bool removeProjectedData,
  }) async {
    calendarCollectionIds.remove(collectionId);
    lastCalendarRemoveChoice = removeProjectedData;
  }

  @override
  Future<void> keepPausedContactCopies() async {
    keepContactCalls += 1;
    pausedContactsCollectionIds.clear();
  }

  @override
  Future<ContactCopyRemoval> removePausedContactCopies(
      List<PimItem> items) async {
    removeContactCalls += 1;
    lastRemovalItems = items;
    if (contactRemoval.keptNames.isEmpty) pausedContactsCollectionIds.clear();
    return contactRemoval;
  }

  @override
  Future<void> keepPausedCalendar() async {
    keepCalendarCalls += 1;
    if (pausedCalendarSource case final source?) {
      keptCalendars.add(KeptCalendar(calendarId: 'moved', source: source));
    }
    pausedCalendarSource = null;
    calendarCollectionIds.clear();
  }

  @override
  Future<CalendarRemoval> removePausedCalendar(List<PimItem> items) async {
    removeCalendarCalls += 1;
    pausedCalendarSource = null;
    calendarCollectionIds.clear();
    return const CalendarRemoval(
        calendarFound: true,
        calendarDeleted: true,
        eventsRemoved: 2,
        ownerEventsLeft: false);
  }

  @override
  Future<CalendarRemoval> removeKeptCalendar(
      String calendarId, List<PimItem> items) async {
    removedKeptCalendars.add(calendarId);
    // An owner event is left, so the calendar stays remembered.
    return const CalendarRemoval(
        calendarFound: true,
        calendarDeleted: false,
        eventsRemoved: 3,
        ownerEventsLeft: true);
  }

  @override
  Future<void> projectEnabled(List<PimItem> items) async {
    projectCalls += 1;
    onProject?.call();
  }
}

class _FailingCalendarProjection extends NativeSystemProjectionService {
  @override
  Future<void> projectEnabled(List<PimItem> items) async =>
      throw PlatformException(code: 'provider-unavailable');
}

// The mock's lease queue is static. Its futures belong to the zone of the test that
// created them, so a widget test with its fake clock would wait for them forever.
class _WidgetTestBridge extends _FakeRustBridgeApi {
  @override
  Future<SessionLease> acquireSessionLease() async => _NoLease();
}

class _CountedLease implements SessionLease {
  _CountedLease(this._release);
  final void Function() _release;

  @override
  void release() => _release();
}

class _NoLease implements SessionLease {
  @override
  void release() {}
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  backgroundTests();
  ProviderContainer createContainer({
    required _FakeRustBridgeApi bridge,
    _FakeRefreshTokenStorage? refreshTokenStorage,
    Future<void> Function()? schedulePeriodicSync,
    Future<void> Function()? cancelPeriodicSync,
    DateTime Function()? now,
    _FakeSystemProjectionService? systemProjectionService,
    _FakeSyncRuntimeStorage? syncRuntimeStorage,
    _FakeDeviceVaultStorage? deviceVaultStorage,
    _FakeLocalCacheKeyStorage? cacheKeyStorage,
    String platform = 'android',
  }) {
    final cacheKeys = cacheKeyStorage ?? _FakeLocalCacheKeyStorage();
    return ProviderContainer(
      overrides: [
        rustBridgeProvider.overrideWith((ref) => bridge),
        refreshTokenStorageProvider.overrideWith(
          (ref) => refreshTokenStorage ?? _FakeRefreshTokenStorage(),
        ),
        syncRuntimeStorageProvider.overrideWith(
          (ref) => syncRuntimeStorage ?? _FakeSyncRuntimeStorage(),
        ),
        localCacheKeyStorageProvider.overrideWith(
          (ref) => cacheKeys,
        ),
        deviceVaultStorageProvider.overrideWith(
          (ref) => deviceVaultStorage ?? _FakeDeviceVaultStorage(),
        ),
        systemProjectionServiceProvider.overrideWith(
          (ref) => systemProjectionService ?? _FakeSystemProjectionService(),
        ),
        mobilePlatformProvider.overrideWith((ref) => platform),
        schedulePeriodicSyncProvider.overrideWith(
          (ref) => schedulePeriodicSync ?? (() async {}),
        ),
        cancelPeriodicSyncProvider.overrideWith(
          (ref) => cancelPeriodicSync ?? (() async {}),
        ),
        nowProvider.overrideWith((ref) => now ?? DateTime.now),
      ],
    );
  }

  for (final boundary in ['snapshot', 'credential', 'projection']) {
    for (final action in ['logout', 'switch', 'disable', 'disableCollection']) {
      test('serializes $action after paused background $boundary boundary',
          () async {
        final foreground = _FakeRustBridgeApi()
          ..provisionedCollections = [
            CollectionEntry(
                id: 'space', name: 'Space', cmk: List.filled(32, 1)),
          ];
        final runtime = _FakeSyncRuntimeStorage();
        final vaults = _FakeDeviceVaultStorage();
        final tokens = _FakeRefreshTokenStorage();
        final projection = _FakeSystemProjectionService();
        final container = createContainer(
            bridge: foreground,
            syncRuntimeStorage: runtime,
            deviceVaultStorage: vaults,
            refreshTokenStorage: tokens,
            systemProjectionService: projection);
        addTearDown(container.dispose);
        final controller = container.read(bridgeControllerProvider.notifier);
        await controller.loginWithPassword(
            username: 'alice', password: 'secret');
        await controller.setCalendarProjectionEnabled('space', true);
        final background = _FakeRustBridgeApi();
        background.onSync = () => background.importRefreshToken(
            refreshToken: 'background-after',
            rotationRequestId: 'background-request');
        final reached = Completer<void>();
        final resume = Completer<void>();
        Future<void> pause() async {
          reached.complete();
          await resume.future;
        }

        var reads = 0;
        if (boundary == 'snapshot') {
          runtime.afterRead = () async {
            if (++reads == 2) await pause();
          };
        }
        if (boundary == 'credential') {
          tokens.afterCredentialRead = () async {
            if (++reads == 2) await pause();
          };
        }
        if (boundary == 'projection') background.beforeList = pause;
        final job = runBackgroundSync(
            bridge: background,
            runtimeStorage: runtime,
            vaultStorage: vaults,
            tokenStorage: tokens,
            cacheKeyStorage: _FakeLocalCacheKeyStorage(),
            projection: projection);
        await reached.future;
        var mutationCompleted = false;
        final mutation = () async {
          if (action == 'logout' || action == 'switch') {
            await controller.logout();
          }
          if (action == 'switch') {
            foreground.passwordLoginResult = LoginResult(
                username: 'bob',
                accessToken: 'bob-access',
                deviceEnrollmentToken: 'enroll',
                totpVerified: true,
                accountMasterKey: List.filled(32, 1));
            await foreground.importRefreshToken(
                refreshToken: 'bob-refresh', rotationRequestId: 'bob-request');
            await controller.loginWithPassword(
                username: 'bob', password: 'secret');
          }
          if (action == 'disable') {
            await controller.setBackgroundSyncEnabled(false);
          }
          if (action == 'disableCollection') {
            await controller.setCalendarProjectionEnabled('space', false);
          }
          mutationCompleted = true;
        }();
        await Future<void>.delayed(Duration.zero);
        try {
          expect(mutationCompleted, isFalse,
              reason:
                  'foreground mutation must wait for the native session lease');
        } finally {
          resume.complete();
          expect(await job, isTrue);
          await mutation;
        }
        final projectionsAfterMutation = projection.projectCalls;
        await Future<void>.delayed(Duration.zero);
        expect(projection.projectCalls, projectionsAfterMutation);
        if (action == 'logout') {
          expect(runtime.snapshot, isNull);
          expect(
              await tokens.read(
                  cloudBaseUrl: 'https://api.kamori.oddbench.org'),
              isNull);
        }
        if (action == 'switch') {
          expect(runtime.snapshot?.username, 'bob');
          expect(
              await tokens.read(
                  cloudBaseUrl: 'https://api.kamori.oddbench.org'),
              'bob-refresh');
        }
        if (action == 'disable') {
          expect(runtime.snapshot?.backgroundSyncEnabled, isFalse);
        }
        if (action == 'disableCollection') {
          expect(projection.calendarCollectionIds, isEmpty);
        }
      });
    }
  }

  test('same controller queues logout behind an in-flight sync lease',
      () async {
    final bridge = _FakeRustBridgeApi();
    final runtime = _FakeSyncRuntimeStorage();
    final container =
        createContainer(bridge: bridge, syncRuntimeStorage: runtime);
    addTearDown(container.dispose);
    final controller = container.read(bridgeControllerProvider.notifier);
    await controller.loginWithPassword(username: 'alice', password: 'secret');
    final reached = Completer<void>();
    final resume = Completer<void>();
    bridge.onSync = () async {
      reached.complete();
      await resume.future;
    };
    final sync = controller.syncNow();
    await reached.future;
    var loggedOut = false;
    final logout = controller.logout().then((_) => loggedOut = true);
    await Future<void>.delayed(Duration.zero);
    try {
      expect(loggedOut, isFalse);
    } finally {
      resume.complete();
      await sync;
      await logout;
    }
    expect(runtime.snapshot, isNull);
    expect(container.read(bridgeControllerProvider).isAuthenticated, isFalse);
  });

  group('a refused two-factor code', () {
    // The text of the core: reqwest's error for the status, with the address.
    String refusal(String status, {String step = 'totp'}) =>
        'HTTP status client error ($status) for url '
        '(https://api.kamori.oddbench.org/auth/signin/$step)';

    late _FakeRustBridgeApi bridge;
    late ProviderContainer container;

    setUp(() {
      bridge = _FakeRustBridgeApi();
      container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
    });

    Future<String?> signIn({String code = '123456'}) async {
      await container.read(bridgeControllerProvider.notifier).loginWithPassword(
          username: 'alice', password: 'secret', totpCode: code);
      return container.read(bridgeControllerProvider).error;
    }

    test('names its reason in both steps of the sign-in', () async {
      for (final step in ['totp', 'finish']) {
        for (final (status, key) in [
          ('403 Forbidden', 'signInCodeWrong'),
          ('409 Conflict', 'signInCodeUsed'),
          ('423 Locked', 'signInCodesBlocked'),
        ]) {
          bridge.passwordLoginRefusals.add(refusal(status, step: step));
          expect(await signIn(), key, reason: '$status of $step');
        }
      }
      expect(bridge.passwordLoginCalls, 6);
    });

    test('that came after its password step ended goes to a new one', () async {
      bridge.passwordLoginResult = const LoginResult(
        username: null,
        accessToken: null,
        totpContinuationToken: 'continuation',
        totpVerified: false,
      );
      bridge.passwordLoginRefusals
          .addAll([refusal('401 Unauthorized'), refusal('409 Conflict')]);

      expect(await signIn(), 'signInCodeUsed');
      expect(bridge.passwordLoginCodes, ['123456', null, '123456']);
    });

    test('is told from a refused password and from other addresses', () async {
      final password = refusal('401 Unauthorized', step: 'finish');
      bridge.passwordLoginRefusals.add(password);
      expect(await signIn(), 'Login failed: $password');
      expect(bridge.passwordLoginCalls, 1);

      final other = refusal('409 Conflict').replaceAll('signin', 'signup');
      bridge.passwordLoginRefusals.add(other);
      expect(await signIn(), 'Login failed: $other');

      // Nobody typed a code: a proxy, say, refused the password.
      bridge.refuseOnlyCodes = false;
      final proxy = refusal('403 Forbidden', step: 'finish');
      bridge.passwordLoginRefusals.add(proxy);
      expect(await signIn(code: ''), 'Login failed: $proxy');
    });
  });

  group('saved edits', () {
    late _SendingBridge bridge;
    late _FakeRefreshTokenStorage tokens;
    late ProviderContainer container;
    late BridgeController controller;
    late String spaceId;
    late String cloudBaseUrl;

    setUp(() async {
      bridge = _SendingBridge();
      tokens = _FakeRefreshTokenStorage();
      container = createContainer(bridge: bridge, refreshTokenStorage: tokens);
      controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final state = container.read(bridgeControllerProvider);
      spaceId = state.collections.first.id;
      cloudBaseUrl = state.cloudBaseUrl;
    });
    tearDown(() => container.dispose());

    Future<PimSaveResult> save(String title) => controller
        .savePimItem(PimDraft(
          spaceId: spaceId,
          kind: PimItemKind.task,
          title: title,
        ))
        .timeout(const Duration(seconds: 5));

    Future<String?> stored() async {
      final credential = await tokens.readCredential(
        cloudBaseUrl: cloudBaseUrl,
      );
      if (credential == null) return null;
      expect(
          credential.rotationRequestId, 'attempt-${credential.refreshToken}');
      return credential.refreshToken;
    }

    /// Lets everything run that does not wait for a test.
    Future<void> settle() => pumpEventQueue(times: 50);

    test('save returns before sending ends', () async {
      final answer = Completer<void>();
      bridge.onSend = (_) => answer.future;
      expect(await save('First'), PimSaveResult.saved);
      await settle();
      expect(bridge.running, 1);
      expect(container.read(bridgeControllerProvider).isBusy, isFalse);

      // Neither the next save nor a deletion waits for the first pass.
      expect(await save('Second'), PimSaveResult.saved);
      final item = container.read(bridgeControllerProvider).pimItems.first;
      await controller.deletePimItem(item).timeout(const Duration(seconds: 5));
      expect(bridge.running, 1);
      answer.complete();
      await settle();
      expect(bridge.running, 0);
    });

    test('rotated token is stored after every pass', () async {
      final storedBefore = <String?>[];
      bridge.onSend = (call) async {
        storedBefore.add(await stored());
        bridge.rotate();
        // Asks for the second pass.
        if (call == 1) unawaited(save('Second'));
        await Future<void>.delayed(Duration.zero);
      };
      await save('First');
      await settle();
      expect(bridge.sendCalls, 2);
      expect(storedBefore, ['T0', 'T1']);
      expect(await stored(), 'T2');
      expect(bridge.replaced, ['T0', 'T1']);
    });

    test('a token that could not be stored stops further passes', () async {
      bridge.onSend = (call) async {
        bridge.rotate();
        if (call == 1) {
          await save('Second');
          tokens.failWrites = true;
        }
      };
      await save('First');
      await settle();
      expect(bridge.sendCalls, 1);

      // The next save first brings the storage up to date.
      tokens.failWrites = false;
      expect(await save('Third'), PimSaveResult.saved);
      await settle();
      expect(bridge.sendCalls, 2);
      expect(await stored(), 'T2');
    });

    test('a token that a failed sync got is stored by the next operation',
        () async {
      bridge.onSync = () async {
        bridge.rotate();
        throw StateError('offline');
      };
      await controller.syncNow();
      var before = '';
      bridge.onSend = (_) async => before = (await stored())!;
      await save('Edit');
      await settle();
      expect(before, 'T1');
    });

    test('edits made while sending are sent afterwards', () async {
      final answer = Completer<void>();
      bridge.onSend = (call) async {
        if (call == 1) await answer.future;
      };
      await save('First');
      await settle();
      for (final title in ['Second', 'Third', 'Fourth']) {
        await save(title);
      }
      await settle();
      expect(bridge.sendCalls, 1);
      answer.complete();
      await settle();
      expect(bridge.sendCalls, 2);
      expect(bridge.mostRunning, 1);

      // A later save starts again.
      await save('Fifth');
      await settle();
      expect(bridge.sendCalls, 3);
    });

    test('failed sending is no error of the save', () async {
      bridge.onSend = (_) async => throw StateError('offline');
      expect(await save('Edit'), PimSaveResult.saved);
      await settle();
      expect(bridge.sendCalls, 1);
      expect(container.read(bridgeControllerProvider).error, isNull);
    });

    test('sending goes on after the runtime was configured anew', () async {
      final answer = Completer<void>();
      bridge.onSend = (call) async {
        if (call > 1) return;
        await answer.future;
        throw StateError('$kSendAgain saved edits are still waiting');
      };
      await save('Edit');
      await settle();
      answer.complete();
      await settle();
      expect(bridge.sendCalls, 2);
    });

    test('a save over the soft limit is refused with its own result', () async {
      // FRB delivers the Rust error as text, possibly with words before it.
      bridge.upsertError = StateError('rust: space_full: the space is full');
      expect(await save('Edit'), PimSaveResult.spaceFull);
      bridge.upsertError =
          StateError('rust: owner_storage_full: the account is full');
      expect(await save('Edit'), PimSaveResult.ownerStorageFull);
      await settle();
      expect(bridge.sendCalls, 0);
      // The editor says it; no raw error over the screen.
      expect(container.read(bridgeControllerProvider).error, isNull);
      expect(container.read(bridgeControllerProvider).isBusy, isFalse);
    });

    test('a failed save sends nothing', () async {
      bridge.upsertError = StateError('refused');
      expect(await save('Edit'), PimSaveResult.failed);
      await settle();
      expect(bridge.sendCalls, 0);
    });

    test('sign-out during sending keeps the token storage empty', () async {
      final answer = Completer<void>();
      bridge.onSend = (_) async {
        await answer.future;
        bridge.rotate();
        throw StateError('$kSendAgain saved edits are still waiting');
      };
      await save('Edit');
      await settle();
      expect(bridge.running, 1);
      await controller.logout().timeout(const Duration(seconds: 5));
      expect(await stored(), isNull);
      answer.complete();
      await settle();
      expect(await stored(), isNull);
      expect(bridge.sendCalls, 1);
      expect(container.read(bridgeControllerProvider).isAuthenticated, isFalse);
    });

    test('edits are sent after a sign-out that failed', () async {
      final answer = Completer<void>();
      bridge.onSend = (call) async {
        if (call > 1) return;
        await answer.future;
        throw StateError('$kSendAgain saved edits are still waiting');
      };
      await save('Edit');
      await settle();
      bridge.failRevocation = true;
      bridge.beforeRevoke = () async {
        bridge.rotate();
        answer.complete();
      };
      tokens.failQueue = true;
      await controller.logout();
      await settle();
      expect(container.read(bridgeControllerProvider).isAuthenticated, isTrue);
      expect(bridge.sendCalls, 2);
      expect(await stored(), 'T1');
    });

    // The app can go away at every step of the loop, and the token is in the native cache.
    for (final step in ['sending', 'lease', 'export']) {
      test('nothing is used after the controller is disposed while in $step',
          () async {
        final printed = <String?>[];
        final original = debugPrint;
        debugPrint = (message, {wrapWidth}) => printed.add(message);
        addTearDown(() => debugPrint = original);
        bridge.onSend = (_) async {
          if (step == 'sending') container.dispose();
          if (step == 'lease') bridge.afterLease = container.dispose;
          if (step == 'export') bridge.afterExport = container.dispose;
        };
        await save('Edit');
        await settle();
        expect(bridge.sendCalls, 1);
        expect(bridge.leases, 0);
        expect(printed, isEmpty);
      });
    }

    test('statuses and held edits are read again after a pass', () async {
      bridge.onSend = (_) async {
        bridge.held = [
          HeldEdit(
            spaceId: spaceId,
            operationId: '00000000-0000-4000-8000-0000000000a1',
            title: 'Refused',
            deletesItem: false,
            state: HeldEditState.blocked,
            reasonCode: 'space_read_only',
            dependents: 0,
            chainDigest: 'chain',
          ),
        ];
      };
      expect(bridge.held, isEmpty);
      await save('Edit');
      await settle();

      expect(
        container.read(bridgeControllerProvider).heldEdits.single.title,
        'Refused',
      );
    });

    test(
        'nothing is used after the controller is disposed while the token '
        'is exported for a repeated pass', () async {
      final printed = <String?>[];
      final original = debugPrint;
      debugPrint = (message, {wrapWidth}) => printed.add(message);
      addTearDown(() => debugPrint = original);
      bridge.onSend = (call) async {
        if (call > 1) return;
        bridge.rotate();
        // The import exports once. The export after it is the one that matters.
        bridge.afterExport = () => bridge.afterExport = container.dispose;
        throw StateError('$kSendAgain saved edits are still waiting');
      };
      await save('Edit');
      await settle();

      expect(bridge.sendCalls, 1);
      expect(bridge.leases, 0);
      expect(printed, isEmpty);
    });

    test('a save that waits to be sent shows as not sent at once', () async {
      bridge.statuses = [
        SpaceStatus(
          spaceId: spaceId,
          available: true,
          stopped: null,
          pending: 1,
          blocked: 0,
          waitingForKeys: 0,
        ),
      ];
      final answer = Completer<void>();
      bridge.onSend = (_) => answer.future;
      await save('Edit');
      await settle();

      // The pass is still waiting for the server.
      expect(bridge.running, 1);
      expect(
        container.read(bridgeControllerProvider).spaceStatuses.single.pending,
        1,
      );
      answer.complete();
      await settle();
    });

    test('states are read after a pass also if the token cannot be stored',
        () async {
      bridge.onSend = (_) async {
        bridge.rotate();
        tokens.failWrites = true;
        bridge.held = [
          HeldEdit(
            spaceId: spaceId,
            operationId: '00000000-0000-4000-8000-0000000000a1',
            title: 'Refused',
            deletesItem: false,
            state: HeldEditState.blocked,
            reasonCode: 'space_read_only',
            dependents: 0,
            chainDigest: 'chain',
          ),
        ];
      };
      final printed = <String?>[];
      final original = debugPrint;
      debugPrint = (message, {wrapWidth}) => printed.add(message);
      addTearDown(() => debugPrint = original);
      await save('Edit');
      await settle();

      expect(printed.join(), contains('could not be stored'));
      expect(
        container.read(bridgeControllerProvider).heldEdits.single.title,
        'Refused',
      );
    });

    test('offline sign-out remembers the token that sending got', () async {
      final answer = Completer<void>();
      bridge.onSend = (_) => answer.future;
      await save('Edit');
      await settle();
      bridge.failRevocation = true;
      // The native side waits for the rotation before it asks the server.
      bridge.beforeRevoke = () async => bridge.rotate();
      await controller.logout();
      expect(tokens.queued, ['T1']);
      expect(await stored(), isNull);
      answer.complete();
      await settle();
    });
  });

  group('BridgeController', () {
    test('settings updates trim values', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.updateCloudBaseUrl('  http://localhost:4000  ');

      final state = container.read(bridgeControllerProvider);
      expect(state.cloudBaseUrl, 'http://localhost:4000');
    });

    test('settings reject insecure remote origins', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.updateCloudBaseUrl('http://example.com');

      final state = container.read(bridgeControllerProvider);
      expect(state.cloudBaseUrl, 'https://api.kamori.oddbench.org');
      expect(state.error, contains('HTTPS'));
    });

    test('authenticated sessions cannot silently switch server origin',
        () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.updateCloudBaseUrl('https://other.example');

      final state = container.read(bridgeControllerProvider);
      expect(state.cloudBaseUrl, 'https://api.kamori.oddbench.org');
      expect(state.error, contains('Sign out'));
    });

    test('password login authenticates and configures sync', () async {
      final bridge = _FakeRustBridgeApi();
      var scheduleCalls = 0;
      final container = createContainer(
        bridge: bridge,
        schedulePeriodicSync: () async {
          scheduleCalls += 1;
        },
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');

      final state = container.read(bridgeControllerProvider);
      expect(state.isAuthenticated, isTrue);
      expect(bridge.freshConfigurations, [true, false]);
      expect(bridge.lastAccessToken, 'session-1');
      expect(scheduleCalls, 1);
    });

    test('persists a new device identity before server provisioning', () async {
      final bridge = _FakeRustBridgeApi();
      final vault = _FakeDeviceVaultStorage();
      bridge.beforeProvision = () async {
        expect(vault.vault, isNotNull);
        expect(
          vault.vault!.device.deviceId,
          '00000000-0000-4000-8000-000000000001',
        );
      };
      final container = createContainer(
        bridge: bridge,
        deviceVaultStorage: vault,
      );
      addTearDown(container.dispose);

      await container
          .read(bridgeControllerProvider.notifier)
          .loginWithPassword(username: 'alice', password: 'secret');

      expect(container.read(bridgeControllerProvider).isAuthenticated, isTrue);
      expect(bridge.provisionCalls, 1);
    });

    group('the queue of sign-outs the server did not confirm', () {
      late _FakeRustBridgeApi bridge;
      late _FakeRefreshTokenStorage tokens;
      late ProviderContainer container;
      BridgeController controller() =>
          container.read(bridgeControllerProvider.notifier);

      setUp(() async {
        bridge = _FakeRustBridgeApi();
        tokens = _FakeRefreshTokenStorage();
        await tokens.queueRevocation(
            cloudBaseUrl: 'https://old.example', refreshToken: 'old-session');
        container =
            createContainer(bridge: bridge, refreshTokenStorage: tokens);
        addTearDown(container.dispose);
      });

      test('is sent again before a sign-in', () async {
        await controller()
            .loginWithPassword(username: 'alice', password: 'secret');

        expect(bridge.revokedTokens, ['old-session']);
        expect(tokens.queued, isEmpty);
        expect(
            container.read(bridgeControllerProvider).isAuthenticated, isTrue);
      });

      test('does not keep a sign-in from going on', () async {
        bridge.failRevocationFor.add('old-session');
        await controller()
            .loginWithPassword(username: 'alice', password: 'secret');

        expect(
            container.read(bridgeControllerProvider).isAuthenticated, isTrue);
        expect(tokens.queued, ['old-session']);
      });

      test('a failed sign-out is added, never put in place of it', () async {
        bridge.failRevocationFor.add('old-session');
        await controller()
            .loginWithPassword(username: 'alice', password: 'secret');
        final current =
            await tokens.read(cloudBaseUrl: 'https://api.kamori.oddbench.org');
        bridge.failRevocation = true;

        await controller().logout();

        expect(tokens.queued, ['old-session', current]);
      });

      test('a sign-out the server confirms sends the queue again', () async {
        bridge.failRevocationFor.add('old-session');
        await controller()
            .loginWithPassword(username: 'alice', password: 'secret');
        bridge.failRevocationFor.clear();

        await controller().logout();

        expect(bridge.revokedTokens, hasLength(2));
        expect(bridge.revokedTokens, contains('old-session'));
        expect(tokens.queued, isEmpty);
      });

      test('an entry goes only when its own end is confirmed', () async {
        await tokens.queueRevocation(
            cloudBaseUrl: 'https://old.example', refreshToken: 'other-session');
        bridge.failRevocationFor.add('old-session');

        await controller().restorePersistedSession();

        expect(bridge.revokedTokens, ['other-session']);
        expect(tokens.queued, ['old-session']);
      });

      test('a failed first sign-in that ends its session keeps the queue',
          () async {
        bridge
          ..failProvisioning = true
          ..failRevocationFor.add('old-session');

        await controller()
            .loginWithPassword(username: 'alice', password: 'secret');

        expect(
            container.read(bridgeControllerProvider).isAuthenticated, isFalse);
        expect(tokens.queued, ['old-session']);
      });
    });

    test('the queue holds each session once, and the newest eight', () {
      var queue = const <PendingRefreshRevocation>[];
      for (var n = 1; n <= 10; n += 1) {
        queue = withQueuedRevocation(
            queue, PendingRefreshRevocation('https://a.example', 's$n'));
      }
      queue = withQueuedRevocation(
          queue, const PendingRefreshRevocation('https://a.example', 's10'));
      expect([for (final entry in queue) entry.refreshToken],
          ['s3', 's4', 's5', 's6', 's7', 's8', 's9', 's10']);
      expect(maxQueuedRevocations, 8);
    });

    test('failed provisioning revokes the session but keeps device keys',
        () async {
      final bridge = _FakeRustBridgeApi()..failProvisioning = true;
      final vault = _FakeDeviceVaultStorage();
      final tokens = _FakeRefreshTokenStorage();
      final container = createContainer(
        bridge: bridge,
        deviceVaultStorage: vault,
        refreshTokenStorage: tokens,
      );
      addTearDown(container.dispose);

      await container
          .read(bridgeControllerProvider.notifier)
          .loginWithPassword(username: 'alice', password: 'secret');

      final state = container.read(bridgeControllerProvider);
      expect(state.isAuthenticated, isFalse);
      expect(state.accessToken, isNull);
      expect(vault.vault, isNotNull);
      expect(bridge.revokeCalls, 1);
      expect(
        await tokens.read(cloudBaseUrl: 'https://api.kamori.oddbench.org'),
        isNull,
      );
    });

    test('failed provisioning for another account preserves existing keys',
        () async {
      final bridge = _FakeRustBridgeApi()
        ..failProvisioning = true
        ..passwordLoginResult = LoginResult(
          username: 'bob',
          accessToken: 'session-bob',
          totpContinuationToken: null,
          deviceEnrollmentToken: 'device-enrollment-bob',
          totpVerified: true,
          accountMasterKey: List<int>.filled(32, 21),
        );
      final vault = _FakeDeviceVaultStorage();
      final aliceDevice = DeviceSecrets(
        deviceId: '00000000-0000-4000-8000-0000000000aa',
        signingPrivateKey: List<int>.filled(32, 12),
        hpkePrivateKey: List<int>.filled(32, 13),
        hpkePublicKey: List<int>.filled(32, 14),
      );
      await vault.write(MobileDeviceVault(
        cloudBaseUrl: 'https://api.kamori.oddbench.org',
        username: 'alice',
        accountMasterKey: List<int>.filled(32, 11),
        device: aliceDevice,
      ));
      final container = createContainer(
        bridge: bridge,
        deviceVaultStorage: vault,
      );
      addTearDown(container.dispose);

      await container
          .read(bridgeControllerProvider.notifier)
          .loginWithPassword(username: 'bob', password: 'secret');

      expect(
        (await vault.read(
          cloudBaseUrl: 'https://api.kamori.oddbench.org',
          username: 'alice',
        ))
            ?.device
            .deviceId,
        aliceDevice.deviceId,
      );
      expect(
        await vault.read(
          cloudBaseUrl: 'https://api.kamori.oddbench.org',
          username: 'bob',
        ),
        isNotNull,
      );
    });

    group('unreadable cache', () {
      // `mobile_runner()` puts its own text before the marker.
      const unreadable = 'Fresh sign-in required: cache_unreadable: '
          'the local cache is damaged or does not match the stored key';
      late _FakeRustBridgeApi bridge;
      late _FakeRefreshTokenStorage tokens;
      late _FakeSyncRuntimeStorage runtime;
      late _FakeLocalCacheKeyStorage cacheKeys;
      late ProviderContainer container;
      late Object? configureFailure;

      BridgeState state() => container.read(bridgeControllerProvider);
      BridgeController controller() =>
          container.read(bridgeControllerProvider.notifier);
      Future<void> signIn() =>
          controller().loginWithPassword(username: 'alice', password: 'secret');

      setUp(() async {
        configureFailure = unreadable;
        bridge = _FakeRustBridgeApi()
          ..beforeConfigure = (_, __) async {
            final failure = configureFailure;
            if (failure != null) throw failure;
          };
        tokens = _FakeRefreshTokenStorage();
        await tokens.write(
          cloudBaseUrl: 'https://api.kamori.oddbench.org',
          refreshToken: 'persisted-refresh',
          rotationRequestId: 'persisted-request',
        );
        runtime = _FakeSyncRuntimeStorage()
          ..snapshot = const MobileSyncRuntimeSnapshot(
            cloudBaseUrl: 'https://api.kamori.oddbench.org',
            username: 'alice',
            sqlitePath: '.kamori/restored-cache.sqlite3',
            accessToken: 'persisted-access',
            collections: <CollectionEntry>[],
            backgroundSyncEnabled: true,
          );
        cacheKeys = _FakeLocalCacheKeyStorage();
        container = createContainer(
          bridge: bridge,
          refreshTokenStorage: tokens,
          syncRuntimeStorage: runtime,
          cacheKeyStorage: cacheKeys,
          deviceVaultStorage: _FakeDeviceVaultStorage()
            ..vault = MobileDeviceVault(
              cloudBaseUrl: 'https://api.kamori.oddbench.org',
              username: 'alice',
              accountMasterKey: List<int>.filled(32, 1),
              device: await bridge.generateDeviceSecrets(),
            ),
        );
        addTearDown(container.dispose);
      });

      test('is reported by sign-in, which still revokes its session', () async {
        await signIn();

        expect(state().cacheUnreadable, isTrue);
        expect(state().isAuthenticated, isFalse);
        expect(state().isBusy, isFalse);
        expect(state().error, isNull);
        expect(bridge.cacheResets, isEmpty);
        expect(bridge.revokeCalls, 1);
        expect(
          await tokens.read(cloudBaseUrl: 'https://api.kamori.oddbench.org'),
          isNull,
        );
      });

      test('does not hide that the new session is still open', () async {
        bridge.failRevocation = true;
        await signIn();

        expect(state().cacheUnreadable, isTrue);
        expect(state().error, contains('revocation was queued'));
        expect(state().error, isNot(contains('cache_unreadable')));
      });

      test('is reported by a restore, which keeps the stored session',
          () async {
        await controller().restorePersistedSession();

        expect(state().cacheUnreadable, isTrue);
        expect(state().isAuthenticated, isFalse);
        expect(state().error, isNull);
        expect(bridge.cacheResets, isEmpty);
        expect(bridge.revokeCalls, 0);
        expect(
          await tokens.read(cloudBaseUrl: 'https://api.kamori.oddbench.org'),
          'persisted-refresh',
        );
        expect(runtime.snapshot, isNotNull);
      });

      test('is not confused with other failures', () async {
        configureFailure = StateError('database is locked');
        await controller().restorePersistedSession();
        expect(state().cacheUnreadable, isFalse);
        expect(state().error, contains('database is locked'));

        await signIn();
        expect(state().cacheUnreadable, isFalse);
        expect(state().error, contains('database is locked'));

        await controller().resetLocalCache();
        expect(bridge.cacheResets, isEmpty);
      });

      test('is reset with the stored key and leaves the user signed out',
          () async {
        await controller().restorePersistedSession();
        await controller().resetLocalCache();

        expect(
            bridge.cacheResets.single.path, '.kamori/restored-cache.sqlite3');
        expect(bridge.cacheResets.single.key, List<int>.filled(32, 7));
        // The old key is kept under the suffix of the reset, not reused.
        expect(cacheKeys.asideSuffixes, ['.unreadable-1']);
        expect(cacheKeys.stored, isNull);
        expect(state().cacheUnreadable, isFalse);
        expect(state().isAuthenticated, isFalse);
        expect(state().isBusy, isFalse);
        expect(state().error, isNull);
      });

      test('stays reported after a failed reset', () async {
        await signIn();
        bridge.resetFailure = 'the local cache is in use';
        await controller().resetLocalCache();

        expect(state().cacheUnreadable, isTrue);
        expect(state().isBusy, isFalse);
        expect(state().error, contains('the local cache is in use'));
      });

      test('missing key with a cache file creates no key', () async {
        configureFailure = null;
        bridge.cacheFile = true;
        await controller().restorePersistedSession();

        expect(state().cacheUnreadable, isTrue);
        expect(state().isAuthenticated, isFalse);
        expect(state().error, isNull);
        expect(cacheKeys.stored, isNull);
        expect(bridge.configureCalls, 0);

        // Sign-in does not spend the password either.
        await signIn();
        expect(cacheKeys.stored, isNull);
        expect(bridge.passwordLoginCalls, 0);
      });

      test('missing key stops sign-in before the password is spent', () async {
        configureFailure = null;
        bridge.cacheFile = true;
        // No restore: the check in sign-in itself must catch it.
        await signIn();

        expect(state().cacheUnreadable, isTrue);
        expect(state().isAuthenticated, isFalse);
        expect(bridge.passwordLoginCalls, 0);
        expect(cacheKeys.stored, isNull);
      });

      for (final kind in ['key store', 'file check']) {
        test('$kind read error offers no reset and creates no key', () async {
          configureFailure = null;
          bridge.cacheFile = true;
          if (kind == 'key store') {
            cacheKeys.readFailure = PlatformException(code: 'keystore');
          } else {
            bridge.cacheFileFailure = 'look for the cache: stat error';
          }
          await controller().restorePersistedSession();

          expect(state().cacheUnreadable, isFalse);
          expect(state().isAuthenticated, isFalse);
          expect(state().error, isNotNull);
          expect(cacheKeys.stored, isNull);
          expect(bridge.configureCalls, 0);
          expect(bridge.cacheResets, isEmpty);

          await controller().resetLocalCache();
          expect(bridge.cacheResets, isEmpty);
          await signIn();
          expect(bridge.passwordLoginCalls, 0);
          expect(cacheKeys.stored, isNull);
          expect(bridge.cacheFile, isTrue);
        });
      }

      test('missing key resets the cache after confirmation', () async {
        configureFailure = null;
        bridge.cacheFile = true;
        await controller().restorePersistedSession();
        expect(state().cacheUnreadable, isTrue);

        await controller().resetLocalCache();
        expect(bridge.cacheResets.single.key, isNull);
        expect(cacheKeys.asideSuffixes, isEmpty);
        expect(state().cacheUnreadable, isFalse);
        expect(state().error, isNull);

        // The file is gone, so the next sign-in creates a key and a new cache.
        await signIn();
        expect(state().isAuthenticated, isTrue);
        expect(cacheKeys.stored, List<int>.filled(32, 7));
      });

      test('stops sign-in, also with empty fields, until it is reset',
          () async {
        await controller().restorePersistedSession();
        final before = state();
        // Even a sign-in that would succeed must not start.
        configureFailure = null;
        await signIn();
        await controller().loginWithPassword(username: '', password: '');

        expect(state(), same(before));
        expect(bridge.passwordLoginCalls, 0);
        expect(bridge.revokeCalls, 0);
        expect(
          await tokens.read(cloudBaseUrl: 'https://api.kamori.oddbench.org'),
          'persisted-refresh',
        );
        expect(runtime.snapshot?.accessToken, 'persisted-access');

        await controller().resetLocalCache();
        await signIn();
        expect(bridge.passwordLoginCalls, 1);
        expect(state().isAuthenticated, isTrue);
        expect(state().cacheUnreadable, isFalse);
      });

      test('stops a sign-in that was waiting for the restore', () async {
        final restore = controller().restorePersistedSession();
        final login = signIn();
        await Future.wait([restore, login]);

        expect(state().cacheUnreadable, isTrue);
        expect(bridge.passwordLoginCalls, 0);
        expect(
          await tokens.read(cloudBaseUrl: 'https://api.kamori.oddbench.org'),
          'persisted-refresh',
        );
      });

      test('still stops sign-in after a failed reset', () async {
        await controller().restorePersistedSession();
        bridge.resetFailure = 'the local cache is in use';
        await controller().resetLocalCache();
        await signIn();

        expect(bridge.passwordLoginCalls, 0);
        expect(state().error, contains('the local cache is in use'));
      });
    });

    test('restored background preference remains disabled', () async {
      final bridge = _FakeRustBridgeApi();
      final runtime = _FakeSyncRuntimeStorage()
        ..snapshot = const MobileSyncRuntimeSnapshot(
          cloudBaseUrl: 'https://api.kamori.oddbench.org',
          username: 'alice',
          sqlitePath: '.kamori/mobile-cache.sqlite3',
          accessToken: 'persisted-access',
          collections: <CollectionEntry>[],
          backgroundSyncEnabled: false,
        );
      final vault = _FakeDeviceVaultStorage()
        ..vault = MobileDeviceVault(
          cloudBaseUrl: 'https://api.kamori.oddbench.org',
          username: 'alice',
          accountMasterKey: List<int>.filled(32, 1),
          device: DeviceSecrets(
            deviceId: '00000000-0000-4000-8000-000000000001',
            signingPrivateKey: List<int>.filled(32, 2),
            hpkePrivateKey: List<int>.filled(32, 3),
            hpkePublicKey: List<int>.filled(32, 4),
          ),
        );
      var scheduleCalls = 0;
      final container = createContainer(
        bridge: bridge,
        syncRuntimeStorage: runtime,
        deviceVaultStorage: vault,
        schedulePeriodicSync: () async => scheduleCalls += 1,
      );
      addTearDown(container.dispose);

      await container
          .read(bridgeControllerProvider.notifier)
          .restorePersistedSession();

      final state = container.read(bridgeControllerProvider);
      expect(state.isAuthenticated, isTrue);
      expect(state.backgroundSyncEnabled, isFalse);
      expect(scheduleCalls, 0);
      expect(bridge.provisionCalls, 1);
    });

    for (final backgroundEnabled in [false, true]) {
      test(
          'queued other-session revocation failure preserves current offline PIM (background: $backgroundEnabled)',
          () async {
        final bridge = _FakeRustBridgeApi()
          ..failRevocation = true
          ..failProvisioning = true
          ..provisionedCollections = [
            CollectionEntry(
                id: 'offline-space', name: 'Offline', cmk: List.filled(32, 7))
          ];
        final tokens = _FakeRefreshTokenStorage();
        await tokens.queueRevocation(
            cloudBaseUrl: 'https://old.example', refreshToken: 'old-session');
        bridge.materializedItems = [
          await bridge.upsertPimItem(
              draft: const PimDraft(
            spaceId: 'offline-space',
            kind: PimItemKind.task,
            title: 'Offline task',
          ))
        ];
        final runtime = _FakeSyncRuntimeStorage()
          ..snapshot = MobileSyncRuntimeSnapshot(
            cloudBaseUrl: 'https://api.kamori.oddbench.org',
            username: 'alice',
            sqlitePath: '.kamori/mobile-cache.sqlite3',
            accessToken: 'persisted-access',
            collections: bridge.provisionedCollections,
            backgroundSyncEnabled: backgroundEnabled,
          );
        final vault = _FakeDeviceVaultStorage()
          ..vault = MobileDeviceVault(
            cloudBaseUrl: 'https://api.kamori.oddbench.org',
            username: 'alice',
            accountMasterKey: List<int>.filled(32, 1),
            device: DeviceSecrets(
              deviceId: '00000000-0000-4000-8000-000000000001',
              signingPrivateKey: List<int>.filled(32, 2),
              hpkePrivateKey: List<int>.filled(32, 3),
              hpkePublicKey: List<int>.filled(32, 4),
            ),
          );
        var scheduleCalls = 0;
        final container = createContainer(
          bridge: bridge,
          refreshTokenStorage: tokens,
          syncRuntimeStorage: runtime,
          deviceVaultStorage: vault,
          schedulePeriodicSync: () async {
            scheduleCalls += 1;
            throw StateError('scheduler unavailable');
          },
        );
        addTearDown(container.dispose);

        await container
            .read(bridgeControllerProvider.notifier)
            .restorePersistedSession();

        final state = container.read(bridgeControllerProvider);
        expect(state.isAuthenticated, isTrue);
        expect(state.backgroundSyncEnabled, isFalse);
        expect(scheduleCalls, backgroundEnabled ? 1 : 0);
        expect(state.pimItems.single.title, 'Offline task');
        expect(tokens.queued, ['old-session']);
        // The notice is a phrase key on its own line, never the raw error.
        expect(state.error!.split('\n').first, 'earlierSessionNotEnded');
        expect(state.error, isNot(contains('offline')));
        expect(state.error, contains('account reconciliation'));
        if (backgroundEnabled) {
          expect(state.error, contains('scheduler unavailable'));
        }
      });
    }

    // A sign-out the server did not confirm was queued; at the next start the server
    // does not answer again. The phone says so in words, never with the raw error.
    test('a queued revocation that fails again at start is said in words',
        () async {
      final bridge = _FakeRustBridgeApi()..failRevocation = true;
      final tokens = _FakeRefreshTokenStorage();
      await tokens.queueRevocation(
          cloudBaseUrl: 'https://old.example', refreshToken: 'old-session');
      final container =
          createContainer(bridge: bridge, refreshTokenStorage: tokens);
      addTearDown(container.dispose);

      await container
          .read(bridgeControllerProvider.notifier)
          .restorePersistedSession();

      final error = container.read(bridgeControllerProvider).error;
      expect(error, 'earlierSessionNotEnded');
      expect(tokens.queued, ['old-session']);
      const en = AppLocalizations(Locale('en'));
      const ru = AppLocalizations(Locale('ru'));
      expect(
        en.text('earlierSessionNotEnded'),
        startsWith('The server did not confirm the end of an earlier session '
            'on this phone. Kamori asks the server again when the app starts, '
            'before a sign-in and after a sign-out.'),
      );
      expect(
        ru.text('earlierSessionNotEnded'),
        startsWith('Сервер не подтвердил завершение прежнего сеанса на этом '
            'телефоне. Kamori снова попросит сервер завершить его при запуске '
            'приложения, перед входом и после выхода.'),
      );
      // The queue is sent again at start, before a sign-in and after a confirmed
      // sign-out: not only at the next start.
      for (final strings in [en, ru]) {
        expect(strings.text('earlierSessionNotEnded'),
            isNot(matches(RegExp('next time|следующем запуске'))));
      }
      // The same way to close it now as the notice of a sign-out.
      for (final strings in [en, ru]) {
        final tail = strings.text('logoutNotConfirmed').split('. ').last;
        expect(strings.text('earlierSessionNotEnded'), endsWith(tail));
      }
    });

    test('a joined error shows each phrase in words', () {
      for (final (language, phrase) in [
        ('en', 'The server did not confirm the end of an earlier session'),
        ('ru', 'Сервер не подтвердил завершение прежнего сеанса'),
      ]) {
        final strings = AppLocalizations(Locale(language));
        final shown = strings.message(
            'earlierSessionNotEnded\nOffline data is available; retry: x');
        expect(shown, startsWith(phrase));
        expect(shown, endsWith('\nOffline data is available; retry: x'));
        expect(shown, isNot(contains('earlierSessionNotEnded')));
      }
    });

    // Raw error text and phrase keys share one string. Only the keys the app puts
    // there as errors are put into words; a raw line that equals another key stays.
    test('only error keys are put into words', () {
      const en = AppLocalizations(Locale('en'));
      expect(en.text('ok'), isNot('ok'));
      expect(en.message('ok'), 'ok');
      expect(en.message('Failed: x\nok\nretry'), 'Failed: x\nok\nretry');
      expect(
        en.message('logoutNotConfirmed'),
        en.text('logoutNotConfirmed'),
      );
      expect(
        en.message('rotationConflict\nFailed: y\ndelete'),
        '${en.text('rotationConflict')}\nFailed: y\ndelete',
      );
    });

    // A refusal named by the server's code: the code, in its form, and never text.
    test('a refusal code is put into words with the general phrase', () {
      for (final (language, phrase) in [
        ('en', 'Kamori could not finish this (forbidden).'),
        ('ru', 'Kamori не удалось выполнить это действие (forbidden).'),
      ]) {
        final strings = AppLocalizations(Locale(language));
        expect(strings.message('serverRefused:forbidden'), phrase);
      }
      const en = AppLocalizations(Locale('en'));
      // A line that is no code of Kamori's form stays out of the phrase.
      expect(en.message('serverRefused:Visit evil.example'),
          isNot(contains('Kamori could not')));
      expect(en.message('serverRefused:${'a' * 65}'),
          isNot(contains('Kamori could not')));
    });

    test('every error key has words in both languages', () {
      const keys = AppLocalizations.errorKeys;
      // What the controller sets as an error key.
      for (final key in [
        'earlierSessionNotEnded',
        'staleNativeLibrary',
        'logoutNotConfirmed',
        'signInCodeWrong',
        'signInCodeUsed',
        'signInCodesBlocked',
        'spaceLimitReached',
        'inviteQuotaExceeded',
        'inviteTooLarge',
        'rotationRefused',
        'rotationConflict',
        'rotationHistoryMissing',
        'rotationNotStarted',
        'rotationUnconfirmed',
        for (final code in SystemProjectionRefusalCode.values)
          'projection.${code.name}',
      ]) {
        expect(keys, contains(key));
      }
      for (final language in ['en', 'ru']) {
        final strings = AppLocalizations(Locale(language));
        for (final key in keys) {
          expect(strings.message(key), isNot(key), reason: '$language $key');
        }
      }
    });

    test('password login surfaces totp required message', () async {
      final bridge = _FakeRustBridgeApi()
        ..passwordLoginResult = const LoginResult(
          accessToken: null,
          totpContinuationToken: 'continuation',
          deviceEnrollmentToken: null,
          totpVerified: false,
        );
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');

      final state = container.read(bridgeControllerProvider);
      expect(state.isAuthenticated, isFalse);
      expect(state.error, contains('TOTP is required'));
    });

    test('syncNow updates synced total and timestamp', () async {
      final bridge = _FakeRustBridgeApi()..syncResult = 3;
      final now = DateTime.utc(2026, 3, 3, 12, 0, 0);
      final container = createContainer(bridge: bridge, now: () => now);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.syncNow();

      final state = container.read(bridgeControllerProvider);
      expect(state.syncedItemsTotal, 3);
      expect(state.lastSyncAt, now);
    });

    group('space states', () {
      const space = '00000000-0000-4000-8000-000000000001';
      const other = '00000000-0000-4000-8000-000000000002';
      const operation = '00000000-0000-4000-8000-0000000000a1';
      final now = DateTime.utc(2026, 3, 3, 12);
      late _FakeRustBridgeApi bridge;
      late ProviderContainer container;
      late BridgeController controller;

      BridgeState state() => container.read(bridgeControllerProvider);
      SpaceStatus status(
        String id, {
        SyncStopReason? stopped,
        DateTime? syncedAt,
        int pending = 0,
        int blocked = 0,
      }) =>
          SpaceStatus(
            spaceId: id,
            available: true,
            syncedAt: syncedAt,
            stopped: stopped,
            pending: pending,
            blocked: blocked,
            waitingForKeys: 0,
          );
      HeldEdit edit({int dependents = 0, String chain = 'chain-0'}) => HeldEdit(
            spaceId: space,
            operationId: operation,
            title: 'Buy milk',
            deletesItem: false,
            state: HeldEditState.blocked,
            reasonCode: 'space_read_only',
            dependents: dependents,
            chainDigest: chain,
          );

      setUp(() async {
        bridge = _FakeRustBridgeApi();
        container = createContainer(bridge: bridge, now: () => now);
        addTearDown(container.dispose);
        controller = container.read(bridgeControllerProvider.notifier);
        await controller.loginWithPassword(
            username: 'alice', password: 'secret');
        await controller.createCollection('Personal');
      });

      test('one stopped space is not a failed sync', () async {
        bridge.statuses = [
          status(space, syncedAt: now),
          status(other, stopped: SyncStopReason.missingKey),
        ];
        await controller.syncNow();

        expect(state().error, isNull);
        expect(state().lastSyncAt, now);
        expect(state().spaceStatuses.map((value) => value.stopped),
            [null, SyncStopReason.missingKey]);
      });

      test('a pass that every space had to give up is not a sync', () async {
        bridge
          ..syncRetryLater = true
          ..statuses = [
            status(space, stopped: SyncStopReason.offline),
            status(other, stopped: SyncStopReason.offline),
          ];
        await controller.syncNow();

        expect(state().error, isNull);
        expect(state().lastSyncAt, isNull);
        expect(state().spaceStatuses, hasLength(2));
      });

      test('discarding reloads items and statuses', () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit(dependents: 2)];
        await controller.syncNow();
        expect(state().heldEdits, hasLength(1));
        final item = PimItem(
          spaceId: space,
          resourceId: 'r',
          projectionId: 'r.ics',
          headOperationId: 'h',
          kind: PimItemKind.task,
          title: 'Earlier title',
          completed: false,
        );
        bridge.onDiscard = () {
          bridge
            ..held = []
            ..materializedItems = [item]
            ..statuses = [status(space, syncedAt: now)];
        };

        await controller.discardBlockedEdit(edit());

        expect(bridge.discarded.single,
            (space: space, operation: operation, shown: 'chain-0'));
        expect(state().heldEdits, isEmpty);
        expect(state().pimItems, [item]);
        expect(state().spaceStatuses.single.blocked, 0);
      });

      test('discard passes the shown chain', () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit(dependents: 2, chain: 'chain-2')];
        await controller.syncNow();
        bridge.onDiscard = () => bridge.held = [];

        final outcome = await controller
            .discardBlockedEdit(edit(dependents: 2, chain: 'chain-2'));

        expect(outcome, DiscardOutcome.discarded);
        expect(bridge.discarded.single,
            (space: space, operation: operation, shown: 'chain-2'));
        expect(state().error, isNull);
      });

      // An edit was made from the blocked one after the dialog showed its count. The
      // core deleted nothing; the list is read again, so the screen can ask with the
      // new number, and no raw error is shown.
      test('a changed chain reads the edits again and shows no error',
          () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit()];
        await controller.syncNow();
        bridge
          ..discardFailure = 'edit_changed: the edit changed and was not '
              'discarded: 1 edits are made from it now'
          ..onDiscard = () => bridge
            ..held = [edit(dependents: 1, chain: 'chain-1')]
            ..statuses = [status(space, blocked: 2)];

        final outcome = await controller.discardBlockedEdit(edit());

        expect(outcome, DiscardOutcome.changed);
        expect(bridge.discarded.single.shown, 'chain-0');
        expect(state().error, isNull);
        expect(state().heldEdits.single.dependents, 1);
        expect(state().spaceStatuses.single.blocked, 2);
      });

      test('a failed deletion shows the error and reads the list again',
          () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit()]
          ..discardFailure = StateError('storage busy');
        expect(
            await controller.discardBlockedEdit(edit()), DiscardOutcome.failed);

        expect(state().error, contains('storage busy'));
        expect(state().heldEdits, hasLength(1));
        expect(state().isBusy, isFalse);
      });

      test('retry releases and sends', () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit()];
        await controller.syncNow();
        bridge.onSync = null;
        final sentBefore = bridge.sendCalls;
        bridge
          ..held = []
          ..statuses = [status(space, pending: 1)];

        await controller.releaseBlockedEdits(space);
        await pumpEventQueue(times: 50);

        expect(bridge.released, [space]);
        expect(bridge.sendCalls, sentBefore + 1);
        expect(state().heldEdits, isEmpty);
        expect(state().spaceStatuses.single.pending, 1);
      });

      test('statuses are loaded after restore without a network', () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit()]
          ..failProvisioning = true;
        var readsBeforeProvisioning = -1;
        bridge.beforeProvision = () async {
          readsBeforeProvisioning = bridge.statusReads;
        };
        final restored = createContainer(
          bridge: bridge,
          refreshTokenStorage: _FakeRefreshTokenStorage()
            ..write(
              cloudBaseUrl: 'https://api.kamori.oddbench.org',
              refreshToken: 'persisted-refresh',
              rotationRequestId: 'persisted-request',
            ),
          syncRuntimeStorage: _FakeSyncRuntimeStorage()
            ..snapshot = MobileSyncRuntimeSnapshot(
              cloudBaseUrl: 'https://api.kamori.oddbench.org',
              username: 'alice',
              sqlitePath: '.kamori/restored-cache.sqlite3',
              accessToken: 'persisted-access',
              collections: [
                CollectionEntry(
                    id: space, name: 'Personal', cmk: List.filled(32, 1)),
              ],
              backgroundSyncEnabled: false,
            ),
          deviceVaultStorage: _FakeDeviceVaultStorage()
            ..vault = MobileDeviceVault(
              cloudBaseUrl: 'https://api.kamori.oddbench.org',
              username: 'alice',
              accountMasterKey: List<int>.filled(32, 1),
              device: await bridge.generateDeviceSecrets(),
            ),
        );
        addTearDown(restored.dispose);

        await restored
            .read(bridgeControllerProvider.notifier)
            .restorePersistedSession();

        final result = restored.read(bridgeControllerProvider);
        // Once before the network was asked, and once after it failed.
        expect(readsBeforeProvisioning, greaterThan(0));
        expect(bridge.statusReads, greaterThan(readsBeforeProvisioning));
        expect(result.isAuthenticated, isTrue);
        expect(result.error, contains('Offline data is available'));
        expect(result.spaceStatuses.single.blocked, 1);
        expect(result.heldEdits.single.operationId, operation);
      });

      test('a failed sync reads the states again', () async {
        bridge
          ..onSync = (() async => throw StateError('server broke'))
          ..statuses = [status(space, stopped: SyncStopReason.unavailable)];
        await controller.syncNow();

        expect(state().error, contains('server broke'));
        expect(
            state().spaceStatuses.single.stopped, SyncStopReason.unavailable);
      });

      test('resume, trash, a new space and a redeemed invite read them again',
          () async {
        Future<void> expectsRead(String what, Future<void> Function() act,
            {bool trash = false}) async {
          final marker = status(other, blocked: what.length);
          bridge.statuses = [marker];
          await act();
          expect(state().spaceStatuses, [marker], reason: what);
        }

        await expectsRead(
          'resume',
          () => controller.handleLifecycleState(AppLifecycleState.resumed),
        );
        await expectsRead('new space', () => controller.createCollection('B'));
        await expectsRead(
          'invite',
          () async => await controller.redeemInviteCode('ABCD-EFGH-JKLM-NPQR'),
        );
        await expectsRead(
          'trash',
          () => controller.deleteCollection(state().collections.first.id),
        );
      });

      test('a status that cannot be read does not sign the user out', () async {
        bridge.statusFailure = StateError('cache busy');
        await controller.syncNow();

        expect(state().isAuthenticated, isTrue);
        expect(state().error, isNull);
      });

      test('statuses and edits are forgotten after a failed sign-in', () async {
        final failing = _FakeRustBridgeApi()
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit()];
        final broken = createContainer(
          bridge: failing,
          syncRuntimeStorage: _FailingRuntimeStorage(),
        );
        addTearDown(broken.dispose);
        await broken
            .read(bridgeControllerProvider.notifier)
            .loginWithPassword(username: 'alice', password: 'secret');

        final result = broken.read(bridgeControllerProvider);
        expect(result.isAuthenticated, isFalse);
        expect(failing.statusReads, greaterThan(0));
        expect(result.spaceStatuses, isEmpty);
        expect(result.heldEdits, isEmpty);
      });

      test('statuses and edits are forgotten after sign-out', () async {
        bridge
          ..statuses = [status(space, blocked: 1)]
          ..held = [edit()];
        await controller.syncNow();
        await controller.logout();

        expect(state().spaceStatuses, isEmpty);
        expect(state().heldEdits, isEmpty);
      });
    });

    group('a space whose new key is missing', () {
      const id = '1a2b3c4d-0000-4000-8000-000000000001';

      Future<
          ({
            ProviderContainer container,
            _FakeRustBridgeApi bridge,
            _FakeSyncRuntimeStorage runtime,
          })> signedIn(List<CollectionEntry> first) async {
        final bridge = _FakeRustBridgeApi()..provisionedCollections = first;
        final runtime = _FakeSyncRuntimeStorage();
        final container = createContainer(
          bridge: bridge,
          syncRuntimeStorage: runtime,
        );
        addTearDown(container.dispose);
        await container
            .read(bridgeControllerProvider.notifier)
            .loginWithPassword(username: 'alice', password: 'secret');
        return (container: container, bridge: bridge, runtime: runtime);
      }

      test('keeps the stored name when Rust returns none and persists it',
          () async {
        final app = await signedIn([
          CollectionEntry(
              id: id, name: 'Family', cmk: List.filled(32, 1), keyEpoch: 1),
        ]);
        app.bridge.provisionedCollections = [
          CollectionEntry(
            id: id,
            name: '',
            cmk: List.filled(32, 1),
            historyStartSeq: 2,
            currentStateStartSeq: 2,
          ),
        ];
        await app.container.read(bridgeControllerProvider.notifier).syncNow();

        expect(
          app.container.read(bridgeControllerProvider).collections.single.name,
          'Family',
        );
        expect(app.runtime.snapshot?.collections.single.name, 'Family');
      });

      test('shows the placeholder for an unknown space without a name',
          () async {
        final app = await signedIn([
          CollectionEntry(id: id, name: '', cmk: List.filled(32, 1)),
        ]);

        expect(
          app.container.read(bridgeControllerProvider).collections.single.name,
          'Space 1a2b3c4d',
        );
        expect(app.runtime.snapshot?.collections.single.name, 'Space 1a2b3c4d');
      });

      test('registers and saves the start of the record', () async {
        final app = await signedIn([
          CollectionEntry(
            id: id,
            name: 'Family',
            cmk: List.filled(32, 1),
            historyStartSeq: 50,
            currentStateStartSeq: 50,
          ),
        ]);
        app.bridge.provisionedCollections = [
          CollectionEntry(
            id: id,
            name: '',
            cmk: List.filled(32, 1),
            historyStartSeq: 2,
            currentStateStartSeq: 2,
          ),
        ];
        app.bridge.registered.clear();
        await app.container.read(bridgeControllerProvider.notifier).syncNow();

        expect(app.bridge.registered.last, (id: id, epoch: 1, start: 2));
        final saved = app.runtime.snapshot!.collections.single;
        expect((saved.historyStartSeq, saved.currentStateStartSeq), (2, 2));
      });
    });

    test('createCollection uses server-backed bridge result', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');

      final state = container.read(bridgeControllerProvider);
      expect(state.collections, hasLength(1));
      expect(state.collections.first.cmk, hasLength(32));
      expect(bridge.registerCollectionKeyCalls, 0);
    });

    test('deleteCollection moves server space to trash before local removal',
        () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final collectionId =
          container.read(bridgeControllerProvider).collections.first.id;

      await controller.deleteCollection(collectionId);

      final state = container.read(bridgeControllerProvider);
      expect(state.collections, isEmpty);
      expect(bridge.moveCollectionToTrashCalls, 1);
      expect(bridge.unregisterCollectionKeyCalls, 0);
    });

    test('organizer items can be created and deleted through signed bridge API',
        () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final spaceId =
          container.read(bridgeControllerProvider).collections.first.id;
      await controller.savePimItem(PimDraft(
        spaceId: spaceId,
        kind: PimItemKind.task,
        title: 'Ship MVP',
      ));

      var state = container.read(bridgeControllerProvider);
      expect(state.pimItems, hasLength(1));
      expect(state.pimItems.single.title, 'Ship MVP');

      await controller.deletePimItem(state.pimItems.single);
      state = container.read(bridgeControllerProvider);
      expect(state.pimItems, isEmpty);
    });

    for (final (code, phrase) in [
      (
        'space_full',
        'This space is almost out of room: items cannot be created or '
            'changed, only deleted. Deleting does not free any room. The '
            'owner of the server can make room by raising the limit; new '
            'items can be created in a new space.',
      ),
      (
        'owner_storage_full',
        'The owner of this space is running out of room: items cannot be '
            'created or changed, only deleted. Let the owner know.',
      ),
    ]) {
      testWidgets('a refused save keeps the editor and its text ($code)',
          (tester) async {
        tester.view.physicalSize = const Size(900, 1600);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        final bridge = _WidgetTestBridge();
        final container = createContainer(bridge: bridge);
        addTearDown(container.dispose);
        final controller = container.read(bridgeControllerProvider.notifier);
        await controller.loginWithPassword(
            username: 'alice', password: 'secret');
        await controller.createCollection('Personal');
        await tester.pumpWidget(UncontrolledProviderScope(
          container: container,
          child: const MaterialApp(
              localizationsDelegates: [AppLocalizations.delegate],
              home: PimScreen(initialKind: PimItemKind.task)),
        ));
        await tester.pumpAndSettle();
        await tester.tap(find.text('New item'));
        await tester.pumpAndSettle();
        final title = find.widgetWithText(TextField, 'Title');
        final notes = find.widgetWithText(TextField, 'Notes');
        await tester.enterText(title, 'Typed over the limit');
        await tester.enterText(notes, 'Every word of it');

        bridge.upsertError = StateError('rust: $code: refused before writing');
        final save = find.text('Save');
        await tester.ensureVisible(save);
        await tester.tap(save);
        await tester.pumpAndSettle();

        // The editor is still open, with what was typed, and says why.
        expect(save, findsOneWidget);
        expect(find.text(phrase), findsOneWidget);
        expect(find.textContaining(code), findsNothing);
        expect(tester.widget<TextField>(title).controller!.text,
            'Typed over the limit');
        expect(tester.widget<TextField>(notes).controller!.text,
            'Every word of it');
        expect(container.read(bridgeControllerProvider).pimItems, isEmpty);
      });
    }

    testWidgets('a refused completion of a task says why', (tester) async {
      tester.view.physicalSize = const Size(900, 1600);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final bridge = _WidgetTestBridge();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      bridge.materializedItems = [
        PimItem(
          spaceId:
              container.read(bridgeControllerProvider).collections.first.id,
          resourceId: 'task',
          projectionId: 'task.ics',
          headOperationId: 'head',
          kind: PimItemKind.task,
          title: 'Water the plants',
          completed: false,
        ),
      ];
      await controller.loadPimItems();
      await tester.pumpWidget(UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
            localizationsDelegates: [AppLocalizations.delegate],
            home: PimScreen(initialKind: PimItemKind.task)),
      ));
      await tester.pumpAndSettle();
      bridge.upsertError = StateError('rust: space_full: refused');
      await tester.tap(find.byType(Checkbox));
      await tester.pumpAndSettle();
      expect(find.textContaining('This space is almost out of room'),
          findsOneWidget);
      expect(find.textContaining('space_full'), findsNothing);
    });

    testWidgets('the editor asks for an end that the core could not read',
        (tester) async {
      tester.view.physicalSize = const Size(900, 1600);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final bridge = _WidgetTestBridge();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      bridge.materializedItems = [
        PimItem(
          spaceId:
              container.read(bridgeControllerProvider).collections.first.id,
          resourceId: 'event',
          projectionId: 'event.ics',
          headOperationId: 'head',
          kind: PimItemKind.calendarEvent,
          title: 'Planning',
          completed: false,
          startsAt: const PimTemporal(kind: 'utc', utc: '20200901T080000Z'),
        ),
      ];
      await tester.pumpWidget(UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
            localizationsDelegates: [AppLocalizations.delegate],
            home: PimScreen()),
      ));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Planning'));
      await tester.pumpAndSettle();

      final save = find.text('Save');
      Future<void> tapSave() async {
        await tester.ensureVisible(save);
        await tester.tap(save);
        await tester.pumpAndSettle();
      }

      // FRB delivers the Rust error as text, possibly with words before it.
      bridge.upsertError =
          StateError('rust: event_end_required: choose an end');
      await tapSave();
      expect(find.text('Choose a start and an end later than the start.'),
          findsOneWidget);
      expect(find.textContaining('event_end_required'), findsNothing);
      expect(save, findsOneWidget);
      expect(bridge.upsertedDraft?.endsAt, isNull);

      // The draft is still open, so choosing the end is enough.
      bridge.upsertError = null;
      final pickEnd = find.descendant(
          of: find.widgetWithText(ListTile, 'Ends'),
          matching: find.byIcon(Icons.edit_calendar_outlined));
      await tester.ensureVisible(pickEnd);
      await tester.tap(pickEnd);
      await tester.pumpAndSettle();
      await tester.tap(find.text('OK'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('OK'));
      await tester.pumpAndSettle();
      await tapSave();
      expect(save, findsNothing);
      expect(bridge.upsertedDraft?.endsAt, isNotNull);
    });

    test('system projection is explicit and preserves the removal choice',
        () async {
      final bridge = _FakeRustBridgeApi();
      final projection = _FakeSystemProjectionService();
      final container = createContainer(
        bridge: bridge,
        systemProjectionService: projection,
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final collectionId =
          container.read(bridgeControllerProvider).collections.single.id;
      expect(
        container
            .read(bridgeControllerProvider)
            .calendarProjectionCollectionIds,
        isEmpty,
      );

      await controller.setCalendarProjectionEnabled(collectionId, true);
      expect(
        container
            .read(bridgeControllerProvider)
            .calendarProjectionCollectionIds,
        {collectionId},
      );

      await controller.setCalendarProjectionEnabled(
        collectionId,
        false,
        removeProjectedData: true,
      );
      expect(
        container
            .read(bridgeControllerProvider)
            .calendarProjectionCollectionIds,
        isEmpty,
      );
      expect(projection.lastCalendarRemoveChoice, isTrue);
    });

    test('system projection remains isolated to the selected collection',
        () async {
      final bridge = _FakeRustBridgeApi();
      final projection = _FakeSystemProjectionService();
      final container = createContainer(
        bridge: bridge,
        systemProjectionService: projection,
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      await controller.createCollection('Work');
      final collections = container.read(bridgeControllerProvider).collections;

      await controller.setCalendarProjectionEnabled(collections.first.id, true);

      expect(
        container
            .read(bridgeControllerProvider)
            .calendarProjectionCollectionIds,
        {collections.first.id},
      );
      expect(projection.calendarCollectionIds, {collections.first.id});
      expect(
        projection.calendarCollectionIds.contains(collections.last.id),
        isFalse,
      );
    });

    test('a refused calendar enable shows its reason and stays off', () async {
      final projection = _FakeSystemProjectionService()
        ..enableCalendarError = const SystemProjectionRefusal(
            SystemProjectionRefusalCode.noLocalCalendarSource);
      final container = createContainer(
        bridge: _FakeRustBridgeApi(),
        systemProjectionService: projection,
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final id = container.read(bridgeControllerProvider).collections.single.id;

      await controller.setCalendarProjectionEnabled(id, true);

      final state = container.read(bridgeControllerProvider);
      expect(state.calendarProjectionCollectionIds, isEmpty);
      // A key the app translates, never an English sentence.
      expect(state.error, 'projection.noLocalCalendarSource');
    });

    test('paused contact copies are shown and resolved only by the owner',
        () async {
      final bridge = _FakeRustBridgeApi();
      final projection = _FakeSystemProjectionService()
        ..pausedContactsCollectionIds.add('people')
        ..contactRemoval = const ContactCopyRemoval(
            removed: 2, keptNames: ['Bob'], notFound: 1);
      final container = createContainer(
        bridge: bridge,
        systemProjectionService: projection,
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('People');
      final id = container.read(bridgeControllerProvider).collections.single.id;

      expect(
          container.read(bridgeControllerProvider).pausedContactsCollectionIds,
          {'people'});
      // Trashing a space never deletes contact copies on its own.
      await controller.deleteCollection(id);
      expect(projection.removeContactCalls, 0);
      expect(
          container.read(bridgeControllerProvider).pausedContactsCollectionIds,
          {'people'});

      final report = await controller.removeContactCopies();
      expect(report?.keptNames, ['Bob']);
      expect(projection.lastRemovalItems, isNotNull);
      expect(
          container.read(bridgeControllerProvider).pausedContactsCollectionIds,
          {'people'});

      await controller.keepContactCopies();
      expect(projection.keepContactCalls, 1);
      expect(
          container.read(bridgeControllerProvider).pausedContactsCollectionIds,
          isEmpty);
    });

    test('a calendar pause found by sync is shown and resolved', () async {
      final bridge = _FakeRustBridgeApi();
      final projection = _FakeSystemProjectionService();
      final container = createContainer(
        bridge: bridge,
        systemProjectionService: projection,
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final id = container.read(bridgeControllerProvider).collections.single.id;
      await controller.setCalendarProjectionEnabled(id, true);
      projection.onProject = () => projection.pausedCalendarSource = 'iCloud';

      await controller.syncNow();

      expect(container.read(bridgeControllerProvider).pausedCalendarSource,
          'iCloud');
      final report = await controller.removePausedCalendar();
      expect(report?.calendarDeleted, isTrue);
      var state = container.read(bridgeControllerProvider);
      expect(state.pausedCalendarSource, isNull);
      expect(state.calendarProjectionCollectionIds, isEmpty);

      projection.pausedCalendarSource = 'iCloud';
      projection.calendarCollectionIds.add(id);
      await controller.syncNow();
      await controller.keepPausedCalendar();
      expect(projection.keepCalendarCalls, 1);
      state = container.read(bridgeControllerProvider);
      expect(state.pausedCalendarSource, isNull);
      // Kept, not forgotten: settings offer to delete it later.
      expect(state.keptCalendars.map((kept) => kept.source), ['iCloud']);

      final kept = await controller.removeKeptCalendar('moved');
      expect(kept?.eventsRemoved, 3);
      expect(projection.removedKeptCalendars, ['moved']);
      state = container.read(bridgeControllerProvider);
      // The owner's event kept it in iCloud: the delete line stays.
      expect(state.keptCalendars, hasLength(1));
    });

    group('system integration screen', () {
      Future<(ProviderContainer, _FakeSystemProjectionService)> openDashboard(
        WidgetTester tester, {
        String platform = 'android',
        Locale locale = const Locale('en'),
        void Function(_FakeSystemProjectionService)? setUp,
      }) async {
        tester.view.physicalSize = const Size(900, 3200);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        final projection = _FakeSystemProjectionService();
        setUp?.call(projection);
        final container = createContainer(
          bridge: _WidgetTestBridge(),
          systemProjectionService: projection,
          platform: platform,
        );
        addTearDown(container.dispose);
        final controller = container.read(bridgeControllerProvider.notifier);
        await controller.loginWithPassword(
            username: 'alice', password: 'secret');
        await controller.createCollection('Personal');
        await tester.pumpWidget(UncontrolledProviderScope(
          container: container,
          child: MaterialApp(
            locale: locale,
            supportedLocales: AppLocalizations.supportedLocales,
            localizationsDelegates: const [
              AppLocalizations.delegate,
              GlobalMaterialLocalizations.delegate,
              GlobalWidgetsLocalizations.delegate,
              GlobalCupertinoLocalizations.delegate,
            ],
            home: const DashboardScreen(),
          ),
        ));
        await tester.pumpAndSettle();
        return (container, projection);
      }

      SwitchListTile switchTile(WidgetTester tester, String title) => tester
          .widget<SwitchListTile>(find.widgetWithText(SwitchListTile, title));

      testWidgets('contacts cannot be turned on and say why', (tester) async {
        await openDashboard(tester);
        expect(switchTile(tester, 'Show people in Contacts').onChanged, isNull);
        expect(find.textContaining('syncs to Google or iCloud'), findsWidgets);
      });

      for (final (platform, phrase) in [
        ('android', 'Google backup'),
        ('ios', 'Advanced Data Protection'),
      ]) {
        testWidgets('$platform enable dialog names its backups and other apps',
            (tester) async {
          final (container, projection) =
              await openDashboard(tester, platform: platform);
          await tester.tap(
              find.widgetWithText(SwitchListTile, 'Show events in Calendar'));
          await tester.pumpAndSettle();
          final dialog = find.byType(AlertDialog);
          expect(
              find.descendant(
                  of: dialog, matching: find.textContaining(phrase)),
              findsOneWidget);
          expect(
              find.descendant(
                  of: dialog, matching: find.textContaining('Other apps')),
              findsOneWidget);
          await tester.tap(find.text('Continue'));
          await tester.pumpAndSettle();
          expect(projection.calendarCollectionIds, hasLength(1));
          expect(
              container
                  .read(bridgeControllerProvider)
                  .calendarProjectionCollectionIds,
              hasLength(1));
        });
      }

      testWidgets('a refusal is explained in Russian', (tester) async {
        await openDashboard(tester,
            locale: const Locale('ru'),
            setUp: (projection) => projection.enableCalendarError =
                const SystemProjectionRefusal(
                    SystemProjectionRefusalCode.noLocalCalendarSource));
        await tester.tap(find.widgetWithText(
            SwitchListTile, 'Показывать события в Календаре'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Продолжить'));
        await tester.pumpAndSettle();
        expect(
            find.textContaining(
                'нет календаря, который хранится только на устройстве'),
            findsOneWidget);
        expect(find.textContaining('projection.'), findsNothing);
      });

      for (final screen in ['organizer', 'held edits']) {
        testWidgets('a refusal from a sync is translated on the $screen screen',
            (tester) async {
          final (container, _) = await openDashboard(tester,
              setUp: (projection) => projection.enableCalendarError =
                  const SystemProjectionRefusal(
                      SystemProjectionRefusalCode.noLocalCalendarSource));
          final controller = container.read(bridgeControllerProvider.notifier);
          await controller.setCalendarProjectionEnabled(
              container.read(bridgeControllerProvider).collections.single.id,
              true);
          expect(container.read(bridgeControllerProvider).error,
              'projection.noLocalCalendarSource');
          await tester.pumpWidget(UncontrolledProviderScope(
            container: container,
            child: MaterialApp(
              localizationsDelegates: const [AppLocalizations.delegate],
              home: screen == 'organizer'
                  ? const PimScreen()
                  : HeldEditsScreen(
                      spaceId: container
                          .read(bridgeControllerProvider)
                          .collections
                          .single
                          .id),
            ),
          ));
          await tester.pumpAndSettle();
          expect(
              find.textContaining('no calendar that stays on the device only'),
              findsOneWidget);
          expect(find.textContaining('projection.'), findsNothing);
        });
      }

      testWidgets('paused contact copies stay until the owner decides',
          (tester) async {
        final (_, projection) = await openDashboard(tester,
            setUp: (projection) => projection
              ..pausedContactsCollectionIds.add('people')
              ..contactRemoval = const ContactCopyRemoval(
                  removed: 1, keptNames: ['Bob Merged'], notFound: 0));
        expect(
            find.text('Contact copies are no longer updated'), findsOneWidget);
        await tester.tap(find.text('Remove copies'));
        await tester.pumpAndSettle();
        // The owner is told what deletion can and cannot reach.
        expect(find.textContaining('30 days'), findsOneWidget);
        expect(find.textContaining('not guaranteed'), findsOneWidget);
        expect(projection.removeContactCalls, 0);
        await tester.tap(find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Remove copies')));
        await tester.pumpAndSettle();
        expect(projection.removeContactCalls, 1);
        expect(find.textContaining('Bob Merged'), findsOneWidget);
        await tester.tap(find.text('OK'));
        await tester.pumpAndSettle();
        // One card still waits for the owner, so the notice stays.
        expect(
            find.text('Contact copies are no longer updated'), findsOneWidget);
        await tester.tap(find.text('Keep copies'));
        await tester.pumpAndSettle();
        expect(projection.keepContactCalls, 1);
        expect(find.text('Contact copies are no longer updated'), findsNothing);
      });

      testWidgets('ios removal of contact copies only lists them',
          (tester) async {
        await openDashboard(tester,
            platform: 'ios',
            setUp: (projection) =>
                projection.pausedContactsCollectionIds.add('people'));
        await tester.tap(find.text('Remove copies'));
        await tester.pumpAndSettle();
        expect(find.textContaining('deletes nothing itself'), findsOneWidget);
      });

      testWidgets('a calendar found in iCloud is deleted only on request',
          (tester) async {
        final (_, projection) = await openDashboard(tester,
            setUp: (projection) => projection.pausedCalendarSource = 'iCloud');
        expect(find.textContaining('“iCloud”'), findsWidgets);
        expect(switchTile(tester, 'Show events in Calendar').onChanged, isNull);
        await tester.tap(find.text('Delete calendar'));
        await tester.pumpAndSettle();
        expect(projection.removeCalendarCalls, 0);
        expect(find.textContaining('not guaranteed'), findsOneWidget);
        await tester.tap(find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Delete calendar')));
        await tester.pumpAndSettle();
        expect(projection.removeCalendarCalls, 1);
        expect(find.text('The calendar was deleted.'), findsOneWidget);
        await tester.tap(find.text('OK'));
        await tester.pumpAndSettle();
        expect(find.text('Kamori calendar is no longer updated'), findsNothing);
      });

      for (final (locale, line, stays, delete, confirm, report) in [
        (
          const Locale('en'),
          'Kamori calendar in iCloud',
          'stay in iCloud until you delete',
          'Delete',
          'Delete calendar',
          'without Kamori\'s mark',
        ),
        (
          const Locale('ru'),
          'Календарь Kamori в iCloud',
          'остаются в iCloud, пока вы его не удалите',
          'Удалить',
          'Удалить календарь',
          'без метки Kamori',
        ),
      ]) {
        testWidgets(
            '${locale.languageCode}: a kept calendar can be deleted later',
            (tester) async {
          final (_, projection) = await openDashboard(tester,
              locale: locale,
              setUp: (projection) => projection.keptCalendars.add(
                  const KeptCalendar(calendarId: 'moved', source: 'iCloud')));
          expect(find.text(line), findsOneWidget);
          expect(find.textContaining(stays), findsOneWidget);
          await tester.tap(find.widgetWithText(TextButton, delete));
          await tester.pumpAndSettle();
          expect(projection.removedKeptCalendars, isEmpty);
          await tester.tap(find.descendant(
              of: find.byType(AlertDialog), matching: find.text(confirm)));
          await tester.pumpAndSettle();
          expect(projection.removedKeptCalendars, ['moved']);
          expect(find.textContaining(report), findsOneWidget);
          await tester
              .tap(find.text(locale.languageCode == 'ru' ? 'ОК' : 'OK'));
          await tester.pumpAndSettle();
          // It still holds the owner's event, so the line stays.
          expect(find.text(line), findsOneWidget);
        });
      }

      for (final (locale, phrase, refusal) in [
        (
          const Locale('en'),
          'could not create its calendar',
          'could not create its calendar'
        ),
        (
          const Locale('ru'),
          'не удалось создать календарь',
          'не удалось создать календарь'
        ),
      ]) {
        testWidgets(
            '${locale.languageCode}: a failed calendar creation has its own note',
            (tester) async {
          final (container, _) = await openDashboard(tester,
              locale: locale,
              setUp: (projection) => projection.calendarCreateFailed = true);
          await tester.pumpAndSettle();
          expect(find.textContaining(phrase), findsOneWidget);
          expect(
              AppLocalizations(locale).text('projection.calendarCreateFailed'),
              contains(refusal));
          expect(container.read(bridgeControllerProvider).error, isNull);
        });
      }

      for (final (locale, phrase) in [
        (const Locale('en'), 'Calendar copies are waiting'),
        (const Locale('ru'), 'Копии в Календаре ждут'),
      ]) {
        testWidgets(
            '${locale.languageCode}: a missing local source is one calm note',
            (tester) async {
          final (container, projection) = await openDashboard(tester,
              locale: locale,
              setUp: (projection) => projection.calendarWaiting = true);
          final controller = container.read(bridgeControllerProvider.notifier);
          await controller.setCalendarProjectionEnabled(
              container.read(bridgeControllerProvider).collections.single.id,
              true);
          await controller.syncNow();
          await controller.syncNow();
          await tester.pumpAndSettle();
          expect(find.textContaining(phrase), findsOneWidget);
          expect(container.read(bridgeControllerProvider).error, isNull);
          projection.calendarWaiting = false;
          await controller.syncNow();
          await tester.pumpAndSettle();
          expect(find.textContaining(phrase), findsNothing);
        });
      }
    });

    test('reader spaces reject organizer writes before calling the bridge',
        () async {
      final bridge = _FakeRustBridgeApi()
        ..redeemedInvite = RedeemedInvite(
          collectionId: 'collection-shared-1',
          role: 'reader',
          keyEpoch: 1,
          collectionKey: List<int>.filled(32, 1),
        );
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.redeemInviteCode('ABCD-EFGH-JKLM-NPQR');
      final state = container.read(bridgeControllerProvider);
      await controller.savePimItem(PimDraft(
        spaceId: state.collections.single.id,
        kind: PimItemKind.task,
        title: 'Should not save',
      ));

      final updated = container.read(bridgeControllerProvider);
      expect(updated.pimItems, isEmpty);
      expect(updated.error, contains('read-only'));
    });

    test('lifecycle resume reconfigures sync without starting a server',
        () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.handleLifecycleState(AppLifecycleState.paused);
      await controller.handleLifecycleState(AppLifecycleState.resumed);

      expect(bridge.freshConfigurations, [true, false, false]);
    });

    test('background sync toggle uses provided callbacks', () async {
      final bridge = _FakeRustBridgeApi();
      var scheduleCalls = 0;
      var cancelCalls = 0;
      final container = createContainer(
        bridge: bridge,
        schedulePeriodicSync: () async {
          scheduleCalls += 1;
        },
        cancelPeriodicSync: () async {
          cancelCalls += 1;
        },
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.setBackgroundSyncEnabled(false);
      await controller.setBackgroundSyncEnabled(true);

      expect(scheduleCalls, 2);
      expect(cancelCalls, 1);
      final state = container.read(bridgeControllerProvider);
      expect(state.backgroundSyncEnabled, isTrue);
    });

    test(
        'failed background admission does not roll back an authenticated login',
        () async {
      final runtime = _FakeSyncRuntimeStorage();
      final container = createContainer(
        bridge: _FakeRustBridgeApi(),
        syncRuntimeStorage: runtime,
        schedulePeriodicSync: () async {
          throw StateError('not admitted');
        },
      );
      addTearDown(container.dispose);
      await container
          .read(bridgeControllerProvider.notifier)
          .loginWithPassword(username: 'alice', password: 'secret');
      expect(container.read(bridgeControllerProvider).isAuthenticated, isTrue);
      expect(container.read(bridgeControllerProvider).backgroundSyncEnabled,
          isFalse);
      expect(runtime.snapshot?.backgroundSyncEnabled, isFalse);
    });

    test('failed background admission disables persisted preference', () async {
      final runtime = _FakeSyncRuntimeStorage();
      var fail = false;
      final container = createContainer(
        bridge: _FakeRustBridgeApi(),
        syncRuntimeStorage: runtime,
        schedulePeriodicSync: () async {
          if (fail) throw StateError('not admitted');
        },
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.setBackgroundSyncEnabled(false);
      fail = true;
      await controller.setBackgroundSyncEnabled(true);
      expect(container.read(bridgeControllerProvider).backgroundSyncEnabled,
          isFalse);
      expect(container.read(bridgeControllerProvider).error,
          contains('not admitted'));
      expect(runtime.snapshot?.backgroundSyncEnabled, isFalse);
    });

    test('logout clears session and cancels periodic sync', () async {
      final bridge = _FakeRustBridgeApi();
      var cancelCalls = 0;
      final container = createContainer(
        bridge: bridge,
        cancelPeriodicSync: () async {
          cancelCalls += 1;
        },
      );
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      await controller.logout();

      final state = container.read(bridgeControllerProvider);
      expect(cancelCalls, 1);
      expect(state.isAuthenticated, isFalse);
      expect(state.accessToken, isNull);
      expect(state.collections, isEmpty);
    });

    // A logout the server did not confirm (no connection, a 5xx) still signs out
    // here, keeps the revocation to send again, and says so in both languages.
    test('a failed logout says the server did not confirm it', () async {
      final bridge = _FakeRustBridgeApi()..failRevocation = true;
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.logout();

      final state = container.read(bridgeControllerProvider);
      expect(state.isAuthenticated, isFalse);
      expect(state.error, 'logoutNotConfirmed');
      expect(
        const AppLocalizations(Locale('en')).text('logoutNotConfirmed'),
        startsWith(
            'Signed out on this device, but the server did not confirm it.'),
      );
      expect(
        const AppLocalizations(Locale('ru')).text('logoutNotConfirmed'),
        startsWith(
            'Выход выполнен на этом устройстве, но сервер его не подтвердил.'),
      );
      // The queued revocation is sent again at start and before a sign-in, and the
      // notice says so.
      expect(
        const AppLocalizations(Locale('en')).text('logoutNotConfirmed'),
        contains(
            'Kamori asks the server again to end the session when the app starts and before the next sign-in. If nobody uses'),
      );
      expect(
        const AppLocalizations(Locale('ru')).text('logoutNotConfirmed'),
        contains(
            'Kamori снова попросит сервер завершить сеанс при запуске приложения и перед следующим входом. Если сеансом'),
      );
      // The expiry of a session slides with every use: it ends by itself only
      // after 90 days without use, and the list of sessions on the web is named.
      expect(
        const AppLocalizations(Locale('en')).text('logoutNotConfirmed'),
        endsWith(
            'If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.'),
      );
      expect(
        const AppLocalizations(Locale('ru')).text('logoutNotConfirmed'),
        endsWith(
            'Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori.'),
      );
      // Both texts name the server's default period, 90 days without use.
      final namedPeriod = {
        'en': 'closes after 90 days;',
        'ru': 'закроется через 90 дней;'
      };
      for (final language in ['en', 'ru']) {
        final strings = AppLocalizations(Locale(language));
        for (final key in ['logoutNotConfirmed', 'earlierSessionNotEnded']) {
          expect(strings.text(key), contains(namedPeriod[language]));
        }
      }
    });

    test('a confirmed logout says nothing', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.logout();

      expect(container.read(bridgeControllerProvider).error, isNull);
    });

    test('every stop reason has its own words in both languages', () {
      expect(
        SyncStopReason.fromWireName('read_too_slow'),
        SyncStopReason.readTooSlow,
      );
      for (final reason in SyncStopReason.values) {
        for (final language in ['en', 'ru']) {
          final key = 'stopReason.${reason.wireName}';
          expect(AppLocalizations(Locale(language)).text(key), isNot(key));
        }
      }
    });

    test('createInviteCode returns code', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final collectionId =
          container.read(bridgeControllerProvider).collections.first.id;

      final issued = await controller.createInviteCode(
        collectionId: collectionId,
        ttlMinutes: 30,
      );

      expect(issued, isNotNull);
      expect(issued!.code, 'ABCD-EFGH-JKLM-NPQR');
      expect(issued.ttlMinutes, 60);
      final rotated =
          container.read(bridgeControllerProvider).collections.single;
      expect(rotated.keyEpoch, 2);
      expect(rotated.historyStartSeq, 0);
      expect(rotated.currentStateStartSeq, 4);
      expect(rotated.cmk, everyElement(2));
    });

    test('an invite provisions first and uses the key the core holds',
        () async {
      // Another device of the owner rotated the key; the core took the new epoch's
      // key during a rebuild that then failed. Dart still has the old one.
      final bridge = _FakeRustBridgeApi()
        ..provisionedCollections = [
          CollectionEntry(
              id: 'space-1', name: 'Family', cmk: List.filled(32, 1)),
        ]
        ..issuedInviteCode = IssuedInviteCode(
          code: 'ABCD-EFGH-JKLM-NPQR',
          ttlMinutes: 60,
          keyEpoch: 3,
          currentStateStartSeq: 9,
          collectionKey: List.filled(32, 3),
        );
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      bridge.provisionedCollections = [
        CollectionEntry(
            id: 'space-1',
            name: 'Family',
            cmk: List.filled(32, 2),
            keyEpoch: 2),
      ];
      final before = bridge.provisionCalls;

      final issued = await controller.createInviteCode(
          collectionId: 'space-1', ttlMinutes: 30);

      expect(container.read(bridgeControllerProvider).error, isNull);
      expect(issued, isNotNull);
      final (key, provisioned) = bridge.inviteKeys.single;
      expect(provisioned, greaterThan(before));
      expect(key, List.filled(32, 2));
      final collection =
          container.read(bridgeControllerProvider).collections.single;
      expect(collection.keyEpoch, 3);
      expect(collection.cmk, List.filled(32, 3));
    });

    test('invite quota phrase', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      await controller.createCollection('Personal');
      final collection =
          container.read(bridgeControllerProvider).collections.single;

      for (final (core, key) in [
        (
          'invite_quota_exceeded: nobody can be invited: this space is almost '
              'out of room, and every invite writes a copy of all items',
          'inviteQuotaExceeded'
        ),
        (
          'rotation_conflict: the space changed during the key change. Try '
              'again later',
          'rotationConflict'
        ),
        (
          'rotation_unconfirmed: the server did not confirm the key change. '
              'Sync and try again',
          'rotationUnconfirmed'
        ),
        (
          'rotation_not_started: the key change was not sent: too little time '
              'was left for it. Nothing changed; try again',
          'rotationNotStarted'
        ),
        (
          "rotation_history_missing: members cannot be changed from this "
              "device: it does not have the space's older items, from before a "
              'member was removed without a copy of them. Nothing changed',
          'rotationHistoryMissing'
        ),
        (
          'invite_too_large: nobody can be invited: this space is too large '
              'for a new member to be added in this version. Its items and '
              'members are unchanged',
          'inviteTooLarge'
        ),
        (
          'rotation_refused: forbidden: the server refused the key change (403)',
          'serverRefused:forbidden'
        ),
        // Whatever follows the code is never shown.
        (
          'rotation_refused: Visit evil.example: the server refused the key '
              'change (403)',
          'rotationRefused'
        ),
      ]) {
        bridge.inviteError = StateError(core);
        final issued = await controller.createInviteCode(
          collectionId: collection.id,
          ttlMinutes: 30,
        );
        expect(issued, isNull);
        final state = container.read(bridgeControllerProvider);
        expect(state.error, key);
        // Nothing moved: the key and its epoch stay as they were.
        expect(state.collections.single.keyEpoch, collection.keyEpoch);
      }
      expect(
        const AppLocalizations(Locale('ru')).text('inviteQuotaExceeded'),
        'Пригласить нельзя: в пространстве почти не осталось места. Каждое '
        'приглашение записывает копию всех элементов.',
      );
      for (final language in ['en', 'ru']) {
        final text = AppLocalizations(Locale(language)).text('inviteTooLarge');
        // Neither "try again later" nor "delete items": neither helps.
        expect(text, isNot(matches(RegExp('later|позже|delet|удал'))));
      }
      expect(
        const AppLocalizations(Locale('ru')).text('inviteTooLarge'),
        'Пригласить нельзя: пространство слишком велико, чтобы добавить нового '
        'участника в этой версии. Его элементы и участники не изменились.',
      );
      // The same words as the web app (`engineText.ts`).
      for (final (language, notStarted, historyMissing) in [
        (
          'en',
          'The key change was not sent: too little time was left for it. '
              'Nothing changed; try again.',
          "Members cannot be changed from this device: it does not have the "
              "space's older items, from before a member was removed without a "
              'copy of them. Do it from a device that has them; this one gets '
              'them in a later version of Kamori. Nothing changed.',
        ),
        (
          'ru',
          'Смена ключей не отправлена: на неё не хватило времени. Ничего не '
              'изменилось; повторите.',
          'С этого устройства нельзя изменить участников: у него нет старых '
              'элементов пространства, записанных до удаления участника без '
              'копии. Сделайте это с устройства, где они есть; это устройство '
              'получит их в одной из следующих версий Kamori. Ничего не изменилось.',
        ),
      ]) {
        final strings = AppLocalizations(Locale(language));
        expect(strings.text('rotationNotStarted'), notStarted);
        expect(strings.text('rotationHistoryMissing'), historyMissing);
      }
      // Any other refusal keeps its text.
      bridge.inviteError = StateError('conflict: something else');
      await controller.createInviteCode(
          collectionId: collection.id, ttlMinutes: 30);
      expect(container.read(bridgeControllerProvider).error,
          startsWith('Failed to create invite code'));
    });

    test('space_limit_reached on a new space has a phrase', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      bridge.createCollectionError = StateError(
          'cloud request failed (429 space_limit_reached): too many spaces');
      await controller.createCollection('Personal');
      final state = container.read(bridgeControllerProvider);
      expect(state.error, 'spaceLimitReached');
      expect(state.collections, isEmpty);
    });

    test('a space removed without snapshots shows a notice that stays',
        () async {
      final bridge = _FakeRustBridgeApi()
        ..provisionedCollections = [
          CollectionEntry(
            id: 'space-1',
            name: 'Family',
            cmk: List.filled(32, 1),
            keyEpoch: 3,
            unsnapshotted: true,
          ),
        ];
      final runtime = _FakeSyncRuntimeStorage();
      final container =
          createContainer(bridge: bridge, syncRuntimeStorage: runtime);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      expect(
          container
              .read(bridgeControllerProvider)
              .collections
              .single
              .unsnapshotted,
          isTrue);
      // It is kept with the space, and read back after a restart.
      final saved = runtime.snapshot!;
      final restored = MobileSyncRuntimeSnapshot.fromJson(
        Map<String, Object?>.from(
            jsonDecode(jsonEncode(saved.toJson())) as Map),
      );
      expect(restored.collections.single.unsnapshotted, isTrue);
      expect(
        const AppLocalizations(Locale('ru')).text('unsnapshottedNotice'),
        contains('ничего не удалено'),
      );
    });

    test('the notice of a space too large for one key change names why',
        () async {
      final bridge = _FakeRustBridgeApi()
        ..provisionedCollections = [
          CollectionEntry(
            id: 'space-1',
            name: 'Family',
            cmk: List.filled(32, 1),
            keyEpoch: 3,
            unsnapshotted: true,
            unsnapshottedTooLarge: true,
          ),
        ];
      final runtime = _FakeSyncRuntimeStorage();
      final container =
          createContainer(bridge: bridge, syncRuntimeStorage: runtime);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);
      await controller.loginWithPassword(username: 'alice', password: 'secret');
      expect(
          container
              .read(bridgeControllerProvider)
              .collections
              .single
              .unsnapshottedTooLarge,
          isTrue);
      final restored = MobileSyncRuntimeSnapshot.fromJson(
        Map<String, Object?>.from(
            jsonDecode(jsonEncode(runtime.snapshot!.toJson())) as Map),
      );
      expect(restored.collections.single.unsnapshottedTooLarge, isTrue);
      expect(
        const AppLocalizations(Locale('ru'))
            .text('unsnapshottedTooLargeNotice'),
        allOf(contains('слишком велико для одной смены ключей'),
            contains('ничего не удалено')),
      );
      expect(
        const AppLocalizations(Locale('en'))
            .text('unsnapshottedTooLargeNotice'),
        contains('too large for one key change'),
      );
    });

    test('redeemInviteCode adds shared collection', () async {
      final bridge = _FakeRustBridgeApi();
      final container = createContainer(bridge: bridge);
      addTearDown(container.dispose);
      final controller = container.read(bridgeControllerProvider.notifier);

      await controller.loginWithPassword(username: 'alice', password: 'secret');
      final redeemed = await controller.redeemInviteCode('ABCD-EFGH-JKLM-NPQR');

      expect(redeemed, isNotNull);
      final state = container.read(bridgeControllerProvider);
      expect(state.collections, hasLength(1));
      expect(state.collections.first.id, 'collection-shared-1');
      expect(state.collections.first.cmk, hasLength(32));
    });
  });
}

void backgroundTests() {
  const base = 'https://api.kamori.oddbench.org';
  MobileSyncRuntimeSnapshot snapshot(
          {String username = 'alice', bool enabled = true}) =>
      MobileSyncRuntimeSnapshot(
        cloudBaseUrl: base,
        username: username,
        sqlitePath: '.kamori/mobile-cache.sqlite3',
        accessToken: 'access',
        collections: const [],
        backgroundSyncEnabled: enabled,
      );
  MobileDeviceVault vault() => MobileDeviceVault(
        cloudBaseUrl: base,
        username: 'alice',
        accountMasterKey: List.filled(32, 1),
        device: DeviceSecrets(
            deviceId: 'device',
            signingPrivateKey: List.filled(32, 2),
            hpkePrivateKey: List.filled(32, 3),
            hpkePublicKey: List.filled(32, 4)),
      );

  test('background sync with a missing key does nothing', () async {
    final bridge = _FakeRustBridgeApi()..cacheFile = true;
    final runtime = _FakeSyncRuntimeStorage()
      ..snapshot = const MobileSyncRuntimeSnapshot(
        cloudBaseUrl: base,
        username: 'alice',
        sqlitePath: '.kamori/mobile-cache.sqlite3',
        accessToken: 'access',
        collections: <CollectionEntry>[],
        backgroundSyncEnabled: true,
      );
    final vaults = _FakeDeviceVaultStorage()..vault = vault();
    final tokens = _FakeRefreshTokenStorage();
    await tokens.write(
        cloudBaseUrl: base,
        refreshToken: 'before',
        rotationRequestId: 'before-request');
    final keys = _FakeLocalCacheKeyStorage();

    final done = await runBackgroundSync(
      bridge: bridge,
      runtimeStorage: runtime,
      vaultStorage: vaults,
      cacheKeyStorage: keys,
      tokenStorage: tokens,
      projection: _FakeSystemProjectionService(),
    );

    expect(done, isFalse);
    expect(keys.stored, isNull);
    expect(bridge.configureCalls, 0);
    expect(bridge.syncCalls, 0);
    expect(await tokens.read(cloudBaseUrl: base), 'before');
  });

  group('background runner', () {
    late _FakeRustBridgeApi bridge;
    late _FakeSyncRuntimeStorage runtime;
    late _FakeDeviceVaultStorage vaults;
    late _FakeRefreshTokenStorage tokens;
    late SystemProjectionService projection;
    late Map<String, Map<String, dynamic>> osContacts;
    late List<String> osCalls;
    late bool providerFails;
    final scope = sha256.convert(utf8.encode('$base\nalice')).toString();
    const channel = MethodChannel('flutter_contacts');
    Future<bool> run() => runBackgroundSync(
          bridge: bridge,
          runtimeStorage: runtime,
          vaultStorage: vaults,
          cacheKeyStorage: _FakeLocalCacheKeyStorage(),
          tokenStorage: tokens,
          projection: projection,
        );
    Future<PimItem> contact(String title,
            {String space = 'enabled', String? id}) =>
        bridge.upsertPimItem(
          draft: PimDraft(
              spaceId: space,
              kind: PimItemKind.contact,
              title: title,
              projectionId: id),
        );
    setUp(() async {
      bridge = _FakeRustBridgeApi();
      runtime = _FakeSyncRuntimeStorage()..snapshot = snapshot();
      vaults = _FakeDeviceVaultStorage()..vault = vault();
      tokens = _FakeRefreshTokenStorage();
      await tokens.write(
          cloudBaseUrl: base,
          refreshToken: 'before',
          rotationRequestId: 'before-request');
      bridge.onSync = () async {
        await bridge.importRefreshToken(
            refreshToken: 'after', rotationRequestId: 'after-request');
      };
      FlutterSecureStorage.setMockInitialValues({
        'kamori.projection.contacts.collections.v2.$scope': '["enabled"]',
      });
      projection = NativeSystemProjectionService();
      osContacts = {};
      osCalls = [];
      providerFails = false;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        osCalls.add(call.method);
        if (providerFails) {
          throw PlatformException(code: 'provider-unavailable');
        }
        final args = Map<String, dynamic>.from(call.arguments as Map);
        switch (call.method) {
          case 'crud.create':
            final id = 'native-${osContacts.length}';
            osContacts[id] = Map<String, dynamic>.from(args['contact'] as Map)
              ..['id'] = id;
            return id;
          case 'crud.get':
            if (!osContacts.containsKey(args['id'])) {
              throw PlatformException(
                code: 'flutter_contacts_error',
                message: 'Updated Record Does Not Exist',
              );
            }
            return osContacts[args['id']];
          case 'crud.getAll':
            final ids = ((args['filter'] as Map)['id'] as List).cast<String>();
            return ids
                .where(osContacts.containsKey)
                .map((id) => osContacts[id])
                .toList();
          case 'crud.update':
            final value = Map<String, dynamic>.from(args['contact'] as Map);
            osContacts[value['id'] as String] = value;
            return null;
          case 'crud.delete':
            osContacts.remove(args['id']);
            return null;
          default:
            throw StateError(
                'Unexpected OS call (permission prompts forbidden): ${call.method}');
        }
      });
    });
    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    // Contacts projection is paused until Kamori has its own system account:
    // the default account syncs to Google or iCloud. A background run must
    // neither create, update, delete nor even look up a contact copy.
    test('background sync leaves paused contact copies untouched', () async {
      osContacts['native-kept'] = {
        'id': 'native-kept',
        'name': {'first': 'Alice'}
      };
      await const FlutterSecureStorage().write(
          key: 'kamori.projection.contacts.items.$scope',
          value: '{"enabled/kept.vcf":"native-kept"}');
      final item = await contact('Alice');
      bridge.materializedItems = [
        item,
        await contact('Private', space: 'disabled')
      ];
      expect(await run(), isTrue);
      bridge.materializedItems = [
        await contact('Alicia', id: item.projectionId)
      ];
      expect(await run(), isTrue);
      bridge.materializedItems = [];
      expect(await run(), isTrue);
      expect(osCalls, isEmpty);
      expect(osContacts.keys, ['native-kept']);
      expect(
          await const FlutterSecureStorage()
              .read(key: 'kamori.projection.contacts.items.$scope'),
          '{"enabled/kept.vcf":"native-kept"}');
      expect((await projection.readSettings()).pausedContactsCollectionIds,
          {'enabled'});
    });

    test('a copy the owner deleted in Contacts is not created again', () async {
      final item = await contact('Alice');
      bridge.materializedItems = [item];
      expect(await run(), isTrue);
      await projection.projectEnabled([item]);
      await projection.projectEnabled([]);
      expect(osContacts, isEmpty);
      expect(osCalls, isEmpty);
    });

    test('paused contacts never reach a failing provider', () async {
      final item = await contact('Alice');
      bridge.materializedItems = [item];
      providerFails = true;
      expect(await run(), isTrue);
      await projection.projectEnabled([item]);
      expect(osCalls, isEmpty);
      expect((await projection.readSettings()).pausedContactsCollectionIds,
          contains('enabled'));
    });

    // The app has sent an edit and waits for the session to store the new token. Nothing
    // else would store it if the system ended the process after this.
    test('token that sending got is stored before the sync can replace it',
        () async {
      final sending = _SendingBridge().._refreshToken = 'T0';
      bridge = sending;
      await tokens.write(
          cloudBaseUrl: base,
          refreshToken: 'T0',
          rotationRequestId: 'attempt-T0');
      sending.rotate();
      sending.onSync = () async {
        sending.rotate();
        throw StateError('offline');
      };
      expect(await run(), isFalse);
      final stored = await tokens.readCredential(cloudBaseUrl: base);
      expect(stored?.refreshToken, 'T1');
      expect(stored?.rotationRequestId, 'attempt-T1');
    });

    test('background sync retries after a temporary stop', () async {
      bridge.syncRetryLater = true;
      expect(await run(), isFalse);
      // The rotated token is stored all the same.
      final stored = await tokens.readCredential(cloudBaseUrl: base);
      expect(stored?.refreshToken, 'after');
    });

    test('background sync does not retry because of a blocked edit', () async {
      bridge
        ..syncRetryLater = false
        ..statuses = [
          SpaceStatus(
            spaceId: 'enabled',
            available: true,
            stopped: null,
            pending: 0,
            blocked: 1,
            waitingForKeys: 0,
          ),
        ];
      expect(await run(), isTrue);
    });

    test('reads current opt-ins after sync and skips disabled collection',
        () async {
      bridge.materializedItems = [await contact('Private')];
      bridge.onSync = () async {
        await const FlutterSecureStorage().write(
            key: 'kamori.projection.contacts.collections.v2.$scope',
            value: '[]');
      };
      expect(await run(), isTrue);
      expect(osContacts, isEmpty);
      expect(osCalls, isEmpty);
    });

    test('persists rotated credential before independent provider failure',
        () async {
      bridge.materializedItems = [await contact('Alice')];
      // Contacts are no longer projected, so a calendar provider stands in
      // for the failing system store.
      projection = _FailingCalendarProjection();
      final previousDebugPrint = debugPrint;
      final messages = <String>[];
      debugPrint = (String? message, {int? wrapWidth}) {
        messages.add(message ?? '');
      };
      addTearDown(() => debugPrint = previousDebugPrint);
      expect(await run(), isTrue);
      expect(osCalls, isEmpty);
      final stored = await tokens.readCredential(cloudBaseUrl: base);
      expect(stored?.refreshToken, 'after');
      expect(stored?.rotationRequestId, 'after-request');
      expect(
          messages.join('\n'),
          contains(
              'background projection will retry: PlatformException(provider-unavailable'));
    });

    test('cold background imports the scoped credential before configure',
        () async {
      bridge.beforeConfigure = (username, fresh) async {
        expect(username, 'alice');
        expect(fresh, isFalse);
        expect(await bridge.exportRefreshToken(), 'before');
        expect(await bridge.exportRefreshRotationRequestId(), 'before-request');
      };
      expect(await run(), isTrue);
      final stored = await tokens.readCredential(cloudBaseUrl: base);
      expect(stored?.refreshToken, 'after');
      expect(stored?.rotationRequestId, 'after-request');
    });

    test('missing background credential preserves other native session',
        () async {
      await tokens.delete(cloudBaseUrl: base);
      expect(await run(), isFalse);
      expect(bridge.configureCalls, 0);
      expect(bridge.syncCalls, 0);
      expect(osCalls, isEmpty);
    });

    test('rejects mismatching snapshot and vault before sync or projection',
        () async {
      runtime.snapshot = snapshot(username: 'bob');
      expect(await run(), isFalse);
      expect(bridge.configureCalls, 0);
      expect(bridge.syncCalls, 0);
      expect(osCalls, isEmpty);
    });

    test('unreadable cache fails the job and is not reset', () async {
      bridge.beforeConfigure = (_, __) async =>
          throw 'cache_unreadable: the local cache cannot be opened';
      expect(await run(), isFalse);
      expect(bridge.cacheResets, isEmpty);
      expect(bridge.syncCalls, 0);
    });

    test('disabled background preference skips a previously scheduled job',
        () async {
      runtime.snapshot = snapshot(enabled: false);
      expect(await run(), isTrue);
      expect(bridge.syncCalls, 0);
      expect(osCalls, isEmpty);
    });

    test('account changed during sync skips old projection and token overwrite',
        () async {
      bridge.materializedItems = [await contact('Alice')];
      bridge.onSync = () async {
        await bridge.importRefreshToken(
            refreshToken: 'after', rotationRequestId: 'after-request');
        runtime.snapshot = snapshot(username: 'bob');
        await tokens.write(
            cloudBaseUrl: base,
            refreshToken: 'bob-token',
            rotationRequestId: 'bob-request');
      };
      expect(await run(), isTrue);
      expect(osCalls, isEmpty);
      expect(await tokens.read(cloudBaseUrl: base), 'bob-token');
    });
  });

  test('iOS admits and registers the Dart periodic refresh identifier', () {
    final plist = File('ios/Runner/Info.plist').readAsStringSync();
    final native = File('ios/Runner/AppDelegate.swift').readAsStringSync();
    final permitted = RegExp(
            r'<key>BGTaskSchedulerPermittedIdentifiers</key>\s*<array>([\s\S]*?)</array>')
        .firstMatch(plist)
        ?.group(1);
    final modes =
        RegExp(r'<key>UIBackgroundModes</key>\s*<array>([\s\S]*?)</array>')
            .firstMatch(plist)
            ?.group(1);
    expect(permitted, contains('<string>$kKamoriBackgroundSyncTask</string>'));
    expect(modes, contains('<string>fetch</string>'));
    expect(native, contains('withIdentifier: "$kKamoriBackgroundSyncTask"'));
    expect(native, contains('WorkmanagerPlugin.setPluginRegistrantCallback'));
  });
}
