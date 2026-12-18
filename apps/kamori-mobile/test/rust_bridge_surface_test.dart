import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:kamori_mobile/src/i18n/app_localizations.dart';
import 'package:kamori_mobile/src/models/bridge_models.dart';
import 'package:kamori_mobile/src/rust/frb_surface.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_api.dart';
import 'package:kamori_mobile/src/rust/rust_bridge_mock.dart';
import 'package:kamori_mobile/src/state/bridge_controller.dart';

/// The bridge of an app whose native library was refused at load.
class _StaleLibraryBridge extends MockRustBridgeApi {
  int leaseCalls = 0;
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

  @override
  Future<SessionLease> acquireSessionLease() async {
    leaseCalls += 1;
    throw const StaleNativeLibrary(expected: 'bindings', actual: 'library');
  }
}

/// The digest of `lib/src/rust/gen/**/*.dart` as the Rust test
/// `frb_surface_digest_matches_the_generated_bindings` computes it.
String _generatedBindingsDigest() {
  final root = Directory('lib/src/rust/gen');
  final files = root
      .listSync(recursive: true)
      .whereType<File>()
      .where((file) => file.path.endsWith('.dart'))
      .map((file) => (
            path: file.path
                .substring(root.path.length + 1)
                .replaceAll(Platform.pathSeparator, '/'),
            file: file,
          ))
      .toList()
    ..sort((left, right) => left.path.compareTo(right.path));
  final bytes = BytesBuilder(copy: false);
  for (final entry in files) {
    bytes
      ..add(utf8.encode(entry.path))
      ..addByte(0)
      ..add(entry.file.readAsBytesSync())
      ..addByte(0);
  }
  return sha256.convert(bytes.takeBytes()).toString();
}

void main() {
  const digest =
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

  group('initCheckedNativeLibrary', () {
    test('starts a library built for these bindings', () async {
      var inits = 0;
      var asked = 0;
      await initCheckedNativeLibrary(
        init: () async => inits += 1,
        nativeDigest: () {
          asked += 1;
          return digest;
        },
        expected: digest,
      );
      expect(inits, 1);
      expect(asked, 1);
    });

    test('refuses a library built for other bindings', () async {
      final started = initCheckedNativeLibrary(
        init: () async {},
        nativeDigest: () => 'f' * 64,
        expected: digest,
      );
      await expectLater(
        started,
        throwsA(isA<StaleNativeLibrary>()
            .having((error) => error.expected, 'expected', digest)
            .having((error) => error.actual, 'actual', 'f' * 64)),
      );
    });

    test('the content hash refusal of RustLib.init is the same refusal',
        () async {
      final started = initCheckedNativeLibrary(
        init: () async => throw StateError(
            'Content hash on Dart side (1) is different from Rust side (2), '
            'indicating out-of-sync code.'),
        nativeDigest: () => fail('a refused library is not asked'),
        expected: digest,
      );
      await expectLater(started, throwsA(isA<StaleNativeLibrary>()));
    });

    test('any other failure to start stays as it is', () async {
      final started = initCheckedNativeLibrary(
        init: () async => throw StateError('Failed to load dynamic library'),
        nativeDigest: () => fail('a library that did not start is not asked'),
        expected: digest,
      );
      await expectLater(
        started,
        throwsA(isA<StateError>().having((error) => error.message, 'message',
            'Failed to load dynamic library')),
      );
    });
  });

  test('kFrbSurfaceDigest is the digest of the generated bindings', () {
    expect(kFrbSurfaceDigest, _generatedBindingsDigest(),
        reason: 'regenerate the bindings and run '
            '`cargo test -p crypto-core-lib --features frb -- frb_surface`; '
            'it names the value for both constants');
  });

  test('tests and debug runs use the mock, which never starts the library', () {
    expect(RustBridgeFactory.create(), isA<MockRustBridgeApi>());
  });

  test(
      'a refused library is said in words at start and the app stays signed out',
      () async {
    final bridge = _StaleLibraryBridge();
    final container = ProviderContainer(
      overrides: [rustBridgeProvider.overrideWith((ref) => bridge)],
    );
    addTearDown(container.dispose);

    await container
        .read(bridgeControllerProvider.notifier)
        .restorePersistedSession();

    final state = container.read(bridgeControllerProvider);
    expect(bridge.leaseCalls, 1);
    expect(state.error, StaleNativeLibrary.messageKey);
    expect(state.isAuthenticated, isFalse);
    expect(AppLocalizations.errorKeys, contains(StaleNativeLibrary.messageKey));
    const en = AppLocalizations(Locale('en'));
    const ru = AppLocalizations(Locale('ru'));
    expect(
        en.message(state.error!), startsWith('This copy of Kamori is damaged'));
    expect(ru.message(state.error!), startsWith('Эта копия Kamori повреждена'));
  });

  test('an action after a refusal keeps the phrase and throws nothing',
      () async {
    final bridge = _StaleLibraryBridge();
    final container = ProviderContainer(
      overrides: [rustBridgeProvider.overrideWith((ref) => bridge)],
    );
    addTearDown(container.dispose);
    final controller = container.read(bridgeControllerProvider.notifier);
    await controller.restorePersistedSession();

    // Buttons call these without awaiting: none of them may throw.
    await controller.loginWithPassword(username: 'alice', password: 'secret');
    expect(
      await controller.savePimItem(const PimDraft(
        spaceId: 'space',
        kind: PimItemKind.task,
        title: 'Task',
      )),
      PimSaveResult.failed,
    );
    expect(await controller.redeemInviteCode('ABCD-EFGH-JKLM-NPQR'), isNull);

    final state = container.read(bridgeControllerProvider);
    expect(bridge.leaseCalls, 4);
    expect(bridge.loginCalls, 0);
    expect(state.error, StaleNativeLibrary.messageKey);
    expect(state.isAuthenticated, isFalse);
    expect(state.isBusy, isFalse);
  });
}
