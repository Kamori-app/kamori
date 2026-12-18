import 'dart:io';

import 'package:kamori_mobile/src/rust/rust_bridge_frb.dart';
import 'package:kamori_mobile/src/services/mobile_cache_path.dart';
import 'package:kamori_mobile/src/state/bridge_state.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

// Run with --dart-define=KAMORI_USE_MOCK_RUST=false on a real device or
// emulator: the relative cache path must work in the app's own data folder.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  Future<void> configure(
    FrbRustBridgeApi bridge, {
    required String path,
    required int keyByte,
  }) =>
      bridge.configureSync(
        cloudBaseUrl: 'http://127.0.0.1:9',
        sqlitePath: path,
        accessToken: 'synthetic-token',
        sqliteKey: List<int>.filled(32, keyByte),
        username: 'cache-path-test',
      );

  testWidgets('configureSync opens the default cache twice', (tester) async {
    final bridge = FrbRustBridgeApi();
    final lease = await bridge.acquireSessionLease();
    try {
      for (var i = 0; i < 2; i++) {
        await configure(bridge, path: kDefaultMobileSqlitePath, keyByte: 7);
      }
    } finally {
      lease.release();
    }
  });

  testWidgets('a reset replaces a cache that another key wrote',
      (tester) async {
    // Not the default file: the test above expects that one to keep its key.
    const path = '.kamori/cache-reset-test.sqlite3';
    final file = File(await resolveMobileCachePath(path));
    Future<void> deleteFiles() async {
      for (final part in file.parent.listSync()) {
        if (part.path.startsWith(file.path)) await part.delete();
      }
    }

    await deleteFiles();
    final bridge = FrbRustBridgeApi();
    final lease = await bridge.acquireSessionLease();
    try {
      await configure(bridge, path: path, keyByte: 1);
      // Sign-out closes the connection and leaves the file.
      await bridge.clearRefreshToken();
      final written = await file.readAsBytes();

      final unreadable = throwsA(
        predicate((error) => '$error'.contains('cache_unreadable:')),
      );
      await expectLater(configure(bridge, path: path, keyByte: 2), unreadable);
      expect(await file.readAsBytes(), written);

      final suffix = await bridge.resetUnreadableCache(
        sqlitePath: path,
        sqliteKey: List<int>.filled(32, 2),
      );
      expect(await file.exists(), isFalse);
      // Set aside, not deleted.
      expect(await File('${file.path}$suffix').readAsBytes(), written);

      await configure(bridge, path: path, keyByte: 2);
      await bridge.clearRefreshToken();
      // The new file really belongs to the second key.
      await expectLater(configure(bridge, path: path, keyByte: 1), unreadable);
    } finally {
      await bridge.clearRefreshToken();
      await deleteFiles();
      lease.release();
    }
  });
}
