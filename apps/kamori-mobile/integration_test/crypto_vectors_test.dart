import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kamori_mobile/src/rust/frb_surface.dart';
import 'package:kamori_mobile/src/rust/gen/frb_api.dart' as frb_api;
import 'package:kamori_mobile/src/rust/gen/frb_generated.dart';

import 'crypto_vectors.g.dart';

// The stage 4 crypto vectors through the real packaged Rust library. Generate
// the fixtures with `node scripts/gen-vector-fixtures.mjs` and run with
// --dart-define=KAMORI_USE_MOCK_RUST=false on an emulator or simulator.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  const useMock = bool.fromEnvironment(
    'KAMORI_USE_MOCK_RUST',
    defaultValue: true,
  );

  setUpAll(() async {
    expect(useMock, isFalse,
        reason: 'the vectors run only against the real Rust library: '
            'pass --dart-define=KAMORI_USE_MOCK_RUST=false');
    await initCheckedNativeLibrary(
      init: RustLib.init,
      nativeDigest: frb_api.frbSurfaceDigest,
    );
  });

  test('every stage 4 vector file passes through FRB', () {
    expect(kCryptoVectorFiles.length, greaterThanOrEqualTo(14));
    for (final entry in kCryptoVectorFiles.entries) {
      final report =
          frb_api.runCryptoVectors(file: base64Decode(entry.value));
      expect(report.file, entry.key);
      expect(report.failed, isEmpty, reason: entry.key);
      expect(report.passed, greaterThan(0), reason: entry.key);
    }
  });

  test('bytes that are no vector file are refused by code', () {
    expect(
      () => frb_api.runCryptoVectors(file: utf8.encode('{}')),
      throwsA(predicate((Object error) =>
          error.toString().contains('vector_file_malformed'))),
    );
  });
}
