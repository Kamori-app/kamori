import 'dart:io';

import 'package:path_provider/path_provider.dart';

/// Resolves the stored relative cache path under the app's own data folder.
///
/// Only the relative path is persisted: the iOS container path can change
/// after an app update, so the absolute path is computed on every call.
Future<String> resolveMobileCachePath(
  String relativePath, {
  Future<Directory> Function() supportDirectory =
      getApplicationSupportDirectory,
}) async {
  final root = await supportDirectory();
  return '${root.path}/$relativePath';
}
