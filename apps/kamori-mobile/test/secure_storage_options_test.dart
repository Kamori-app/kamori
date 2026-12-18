import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// On Android the plugin's default `resetOnError` wipes the shared secure storage,
/// the cache key included, when one read fails. Every store must pass the shared
/// options, and nothing may build its own.
void main() {
  test('every secure storage call passes the shared Android options', () {
    final sources = Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((file) =>
            file.path.endsWith('.dart') && !file.path.contains('/rust/gen/'))
        .toList();
    final constructed = <String>[];
    for (final file in sources) {
      final text = file.readAsStringSync();
      for (final match
          in RegExp(r'AndroidOptions\(([^)]*)\)').allMatches(text)) {
        constructed.add('${file.path}: ${match.group(0)}');
      }
    }
    expect(constructed, [
      'lib/src/services/secure_storage_options.dart: '
          'AndroidOptions(resetOnError: false)',
    ]);

    final calls = RegExp(
        r'_storage\s*\.\s*(read|write|delete|deleteAll|readAll|containsKey)\(');
    for (final file in sources) {
      final text = file.readAsStringSync();
      if (!text.contains('FlutterSecureStorage')) continue;
      final count = calls.allMatches(text).length;
      final passed =
          RegExp(r'aOptions:\s*kSecureAndroidOptions').allMatches(text).length;
      expect(passed, count,
          reason: '${file.path} calls the plugin $count times');
      expect(RegExp(r'aOptions:').allMatches(text).length, count,
          reason: '${file.path} passes other options');
    }
  });
}
