import 'dart:io';

import 'package:kamori_mobile/src/services/mobile_cache_path.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('resolves the cache under the current support directory', () async {
    Future<Directory> at(String path) async => Directory(path);
    expect(
      await resolveMobileCachePath('.kamori/mobile-cache.sqlite3',
          supportDirectory: () => at('/container-a')),
      '/container-a/.kamori/mobile-cache.sqlite3',
    );
    expect(
      await resolveMobileCachePath('.kamori/mobile-cache.sqlite3',
          supportDirectory: () => at('/container-b')),
      '/container-b/.kamori/mobile-cache.sqlite3',
    );
  });
}
