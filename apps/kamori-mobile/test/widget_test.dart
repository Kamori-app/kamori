import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'package:kamori_mobile/src/i18n/app_localizations.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_api.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_mock.dart';
import 'package:kamori_mobile/src/state/bridge_controller.dart';
import 'package:kamori_mobile/src/ui/app_root.dart';

class _NoLease implements SessionLease {
  @override
  void release() {}
}

class _UnreadableCacheBridge extends MockRustBridgeApi {
  int resetCalls = 0;
  int loginCalls = 0;

  @override
  Future<LoginResult> passwordLogin({
    required String cloudBaseUrl,
    required String username,
    required String password,
    String? totpCode,
  }) {
    loginCalls += 1;
    return super.passwordLogin(
      cloudBaseUrl: cloudBaseUrl,
      username: username,
      password: password,
      totpCode: totpCode,
    );
  }

  // The mock's queue is static: the app of an earlier test may still hold it.
  @override
  Future<SessionLease> acquireSessionLease() async => _NoLease();

  @override
  Future<void> configureSync({
    required String cloudBaseUrl,
    required String sqlitePath,
    required String accessToken,
    required List<int> sqliteKey,
    DeviceSecrets? device,
    required String username,
    bool freshSession = false,
  }) async =>
      throw 'cache_unreadable: the local cache cannot be opened';

  @override
  Future<String> resetUnreadableCache({
    required String sqlitePath,
    required List<int>? sqliteKey,
  }) async {
    resetCalls += 1;
    return '.unreadable-1';
  }
}

class _BlockedCodesBridge extends MockRustBridgeApi {
  @override
  Future<LoginResult> passwordLogin({
    required String cloudBaseUrl,
    required String username,
    required String password,
    String? totpCode,
  }) async =>
      throw 'HTTP status client error (423 Locked) for url '
          '($cloudBaseUrl/auth/signin/totp)';

  @override
  Future<SessionLease> acquireSessionLease() async => _NoLease();
}

void main() {
  testWidgets('renders login screen on startup', (WidgetTester tester) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: KamoriMobileApp(),
      ),
    );
    await tester.pump();

    expect(find.text('Kamori'), findsOneWidget);
    expect(find.text('Sign in'), findsOneWidget);
    expect(find.textContaining('native platform credential'), findsOneWidget);
    expect(
      find.textContaining(
        'Registration is available in the Kamori web app',
      ),
      findsOneWidget,
    );
  });

  testWidgets('a blocked code is explained, and a backup code can be typed',
      (WidgetTester tester) async {
    FlutterSecureStorage.setMockInitialValues({});
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          rustBridgeProvider.overrideWith((ref) => _BlockedCodesBridge()),
        ],
        child: const KamoriMobileApp(),
      ),
    );
    await tester.pumpAndSettle();
    final code =
        find.widgetWithText(TextField, 'TOTP or backup code (optional)');
    expect(
      tester.widget<TextField>(code).keyboardType,
      isNot(TextInputType.number),
    );

    await tester.enterText(find.byType(TextField).at(0), 'alice');
    await tester.enterText(find.byType(TextField).at(1), 'secret');
    await tester.enterText(code, '123456');
    await tester.tap(find.text('Sign in'));
    await tester.pumpAndSettle();
    expect(
      find.text('Too many wrong codes. Wait up to an hour, or enter a backup '
          'code. If it was not you, someone knows your password: change it in '
          'the web app.'),
      findsOneWidget,
    );
  });

  testWidgets('an unreadable cache is reset only after confirmation',
      (WidgetTester tester) async {
    FlutterSecureStorage.setMockInitialValues({});
    final bridge = _UnreadableCacheBridge();
    await tester.pumpWidget(
      ProviderScope(
        overrides: [rustBridgeProvider.overrideWith((ref) => bridge)],
        child: const KamoriMobileApp(),
      ),
    );
    await tester.pumpAndSettle();
    final resetButton = find.widgetWithText(OutlinedButton, 'Reset local data');
    expect(resetButton, findsNothing);
    final signIn = find.widgetWithText(FilledButton, 'Sign in');
    bool signInEnabled() => tester.widget<FilledButton>(signIn).enabled;
    expect(signInEnabled(), isTrue);

    await tester.enterText(find.byType(TextField).at(0), 'alice');
    await tester.enterText(find.byType(TextField).at(1), 'secret');
    await tester.enterText(find.byType(TextField).at(2), '123456');
    await tester.tap(find.text('Sign in'));
    await tester.pumpAndSettle();
    expect(
      find.text('Local data on this device cannot be opened'),
      findsOneWidget,
    );
    expect(find.textContaining('cache_unreadable'), findsNothing);
    expect(bridge.loginCalls, 1);
    expect(signInEnabled(), isFalse);
    await tester.tap(signIn);
    await tester.pumpAndSettle();
    expect(bridge.loginCalls, 1);
    expect(resetButton, findsOneWidget);

    await tester.tap(resetButton);
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Data will be downloaded again after you sign in. Edits that were not '
        'sent from this device will not appear in the app; the old files stay '
        'on the device.',
      ),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(bridge.resetCalls, 0);

    await tester.tap(resetButton);
    await tester.pumpAndSettle();
    await tester.tapAt(const Offset(5, 5));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(bridge.resetCalls, 0);
    expect(resetButton, findsOneWidget);

    await tester.tap(resetButton);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Reset'));
    await tester.pumpAndSettle();
    expect(bridge.resetCalls, 1);
    expect(resetButton, findsNothing);
    expect(signInEnabled(), isTrue);
    await tester.tap(signIn);
    await tester.pumpAndSettle();
    expect(bridge.loginCalls, 2);
  });

  test('space_full has a phrase', () {
    expect(
      const AppLocalizations(Locale('ru')).text('spaceFull'),
      'В этом пространстве почти не осталось места: создавать и менять '
      'элементы нельзя, удалять можно. Удаление место не освобождает. Место '
      'освободит владелец сервера, подняв предел; новые элементы можно '
      'создавать в новом пространстве.',
    );
    expect(
      const AppLocalizations(Locale('en')).text('spaceFull'),
      'This space is almost out of room: items cannot be created or changed, '
      'only deleted. Deleting does not free any room. The owner of the server '
      'can make room by raising the limit; new items can be created in a new '
      'space.',
    );
  });

  test('owner_storage_full has a phrase', () {
    expect(
      const AppLocalizations(Locale('ru')).text('ownerStorageFull'),
      'У владельца пространства кончается место: создавать и менять элементы '
      'нельзя, удалять можно. Сообщите владельцу.',
    );
    expect(
      const AppLocalizations(Locale('en')).text('ownerStorageFull'),
      'The owner of this space is running out of room: items cannot be '
      'created or changed, only deleted. Let the owner know.',
    );
  });

  test('locale resolution supports Russian and falls back to English', () {
    expect(
        AppLocalizations.resolve(const Locale('ru', 'RU')).languageCode, 'ru');
    expect(
        AppLocalizations.resolve(const Locale('en', 'GB')).languageCode, 'en');
    expect(
        AppLocalizations.resolve(const Locale('ka', 'GE')).languageCode, 'en');
    expect(AppLocalizations.resolve(null).languageCode, 'en');
  });
}
