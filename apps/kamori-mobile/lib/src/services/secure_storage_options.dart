import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// The Android options of every secure store in the app.
///
/// With the plugin's default `resetOnError`, one failed read deletes what could not
/// be read, and on some failures the whole shared storage, the cache key included.
/// A read error must reach the caller as an exception instead.
const kSecureAndroidOptions = AndroidOptions(resetOnError: false);
