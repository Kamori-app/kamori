import 'package:kamori_mobile/src/services/secure_storage_options.dart';
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:uuid/uuid.dart';

/// Secure persistence contract for refresh tokens on mobile.
abstract class RefreshTokenStorage {
  Future<void> write({
    required String cloudBaseUrl,
    required String refreshToken,
    required String rotationRequestId,
  });

  Future<String?> read({required String cloudBaseUrl});

  Future<RefreshCredential?> readCredential({required String cloudBaseUrl});

  Future<void> delete({required String cloudBaseUrl});

  /// Adds a session whose end the server did not confirm to the queue: never in
  /// place of another one (see [withQueuedRevocation]).
  Future<void> queueRevocation({
    required String cloudBaseUrl,
    required String refreshToken,
  });

  /// The queued sessions, oldest first.
  Future<List<PendingRefreshRevocation>> readQueuedRevocations();

  /// Takes one session off the queue, once the server confirmed its end.
  Future<void> deleteQueuedRevocation({required String refreshToken});
}

class PendingRefreshRevocation {
  const PendingRefreshRevocation(this.cloudBaseUrl, this.refreshToken);

  final String cloudBaseUrl;
  final String refreshToken;
}

/// The most sessions the queue holds: a sign-out a day the server does not confirm
/// for a week. Past it the oldest goes, a session that has likely ended by itself.
const int maxQueuedRevocations = 8;

/// [queue] with [entry] added at its end: a session already queued moves there, and
/// only the newest [maxQueuedRevocations] stay.
List<PendingRefreshRevocation> withQueuedRevocation(
  List<PendingRefreshRevocation> queue,
  PendingRefreshRevocation entry,
) {
  final next = [
    for (final queued in queue)
      if (queued.refreshToken != entry.refreshToken) queued,
    entry,
  ];
  return next.length > maxQueuedRevocations
      ? next.sublist(next.length - maxQueuedRevocations)
      : next;
}

class RefreshCredential {
  const RefreshCredential({
    required this.refreshToken,
    required this.rotationRequestId,
  });

  final String refreshToken;
  final String rotationRequestId;
}

/// Android Keystore / iOS Keychain-backed refresh token storage.
class SecureRefreshTokenStorage implements RefreshTokenStorage {
  SecureRefreshTokenStorage({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  static const String _refreshTokenKeyPrefix = 'kamori.refresh_token.';
  static const String _revocationKey = 'kamori.pending_revocations.v2';
  /// The single sign-out that builds before the queue kept: read once, added to
  /// the queue, then removed, so its session still gets ended.
  static const String _oldRevocationKey = 'kamori.pending_revocation.v1';
  static const IOSOptions _iosOptions = IOSOptions(
    accessibility: KeychainAccessibility.first_unlock_this_device,
  );

  final FlutterSecureStorage _storage;

  @override
  Future<void> write({
    required String cloudBaseUrl,
    required String refreshToken,
    required String rotationRequestId,
  }) async {
    final normalizedToken = refreshToken.trim();
    if (normalizedToken.isEmpty) {
      throw ArgumentError('Refresh token is required');
    }
    final normalizedRequestId = rotationRequestId.trim();
    if (normalizedRequestId.isEmpty) {
      throw ArgumentError('Refresh rotation request id is required');
    }
    await _storage.write(
      key: _storageKey(cloudBaseUrl),
      value: jsonEncode(<String, Object>{
        'version': 1,
        'refreshToken': normalizedToken,
        'rotationRequestId': normalizedRequestId,
      }),
      aOptions: kSecureAndroidOptions,
      iOptions: _iosOptions,
    );
  }

  @override
  Future<String?> read({required String cloudBaseUrl}) async {
    return (await readCredential(cloudBaseUrl: cloudBaseUrl))?.refreshToken;
  }

  @override
  Future<RefreshCredential?> readCredential(
      {required String cloudBaseUrl}) async {
    final encoded = await _storage.read(
      key: _storageKey(cloudBaseUrl),
      aOptions: kSecureAndroidOptions,
      iOptions: _iosOptions,
    );
    final normalized = encoded?.trim();
    if (normalized == null || normalized.isEmpty) {
      return null;
    }
    if (!normalized.startsWith('{')) {
      final migrated = RefreshCredential(
        refreshToken: normalized,
        rotationRequestId: const Uuid().v4(),
      );
      await write(
        cloudBaseUrl: cloudBaseUrl,
        refreshToken: migrated.refreshToken,
        rotationRequestId: migrated.rotationRequestId,
      );
      return migrated;
    }
    final value = jsonDecode(normalized) as Map<String, dynamic>;
    if (value['version'] != 1 ||
        value['refreshToken'] is! String ||
        value['rotationRequestId'] is! String) {
      throw const FormatException('Stored refresh credential is invalid');
    }
    final credential = RefreshCredential(
      refreshToken: (value['refreshToken'] as String).trim(),
      rotationRequestId: (value['rotationRequestId'] as String).trim(),
    );
    if (credential.refreshToken.isEmpty ||
        credential.rotationRequestId.isEmpty) {
      throw const FormatException('Stored refresh credential is incomplete');
    }
    return credential;
  }

  @override
  Future<void> delete({required String cloudBaseUrl}) async {
    await _storage.delete(
      key: _storageKey(cloudBaseUrl),
      aOptions: kSecureAndroidOptions,
      iOptions: _iosOptions,
    );
  }

  @override
  Future<void> queueRevocation({
    required String cloudBaseUrl,
    required String refreshToken,
  }) async {
    await _writeQueue(withQueuedRevocation(
      await readQueuedRevocations(),
      PendingRefreshRevocation(cloudBaseUrl, refreshToken),
    ));
  }

  @override
  Future<List<PendingRefreshRevocation>> readQueuedRevocations() async =>
      _withOldEntry(await _readQueue());

  /// Moves the entry under the old key to the head of [queue]: it is older than
  /// every queued one. The queue is written before the old key is removed, so the
  /// token is never in neither place.
  Future<List<PendingRefreshRevocation>> _withOldEntry(
      List<PendingRefreshRevocation> queue) async {
    final encoded = await _storage.read(
      key: _oldRevocationKey,
      aOptions: kSecureAndroidOptions,
      iOptions: _iosOptions,
    );
    if (encoded == null) return queue;
    var next = queue;
    final value = _decodeOrNull(encoded);
    if (value is Map &&
        value['cloudBaseUrl'] is String &&
        value['refreshToken'] is String &&
        (value['refreshToken'] as String).isNotEmpty) {
      final entry = PendingRefreshRevocation(
        value['cloudBaseUrl'] as String,
        value['refreshToken'] as String,
      );
      if (!queue.any((one) => one.refreshToken == entry.refreshToken)) {
        next = [entry, ...queue];
        if (next.length > maxQueuedRevocations) {
          next = next.sublist(next.length - maxQueuedRevocations);
        }
        await _writeQueue(next);
      }
    }
    await _storage.delete(
      key: _oldRevocationKey,
      aOptions: kSecureAndroidOptions,
      iOptions: _iosOptions,
    );
    return next;
  }

  static Object? _decodeOrNull(String encoded) {
    try {
      return jsonDecode(encoded);
    } on FormatException {
      return null;
    }
  }

  Future<List<PendingRefreshRevocation>> _readQueue() async {
    final encoded = await _storage.read(
      key: _revocationKey,
      aOptions: kSecureAndroidOptions,
      iOptions: _iosOptions,
    );
    if (encoded == null) return const [];
    final value = jsonDecode(encoded);
    if (value is! List) return const [];
    return [
      for (final entry in value)
        if (entry is Map &&
            entry['cloudBaseUrl'] is String &&
            entry['refreshToken'] is String &&
            (entry['refreshToken'] as String).isNotEmpty)
          PendingRefreshRevocation(
            entry['cloudBaseUrl'] as String,
            entry['refreshToken'] as String,
          ),
    ];
  }

  @override
  Future<void> deleteQueuedRevocation({required String refreshToken}) async {
    await _writeQueue([
      for (final entry in await readQueuedRevocations())
        if (entry.refreshToken != refreshToken) entry,
    ]);
  }

  Future<void> _writeQueue(List<PendingRefreshRevocation> queue) =>
      queue.isEmpty
          ? _storage.delete(
              key: _revocationKey,
              aOptions: kSecureAndroidOptions,
              iOptions: _iosOptions,
            )
          : _storage.write(
              key: _revocationKey,
              value: jsonEncode([
                for (final entry in queue)
                  <String, String>{
                    'cloudBaseUrl': entry.cloudBaseUrl,
                    'refreshToken': entry.refreshToken,
                  },
              ]),
              aOptions: kSecureAndroidOptions,
              iOptions: _iosOptions,
            );

  String _storageKey(
    String cloudBaseUrl, [
    String prefix = _refreshTokenKeyPrefix,
  ]) {
    final normalized = cloudBaseUrl.trim().toLowerCase();
    final digest = sha256.convert(utf8.encode(normalized)).toString();
    return '$prefix$digest';
  }
}
