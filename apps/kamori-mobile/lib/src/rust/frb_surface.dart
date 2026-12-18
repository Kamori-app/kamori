/// The version of the FRB surface these bindings were generated for: a SHA-256
/// over the generated files in `gen/`, as computed by the Rust test
/// `frb_surface_digest_matches_the_generated_bindings`
/// (`packages/crypto-core-lib/src/frb_api/surface.rs`).
///
/// The content hash of flutter_rust_bridge covers only the names of the
/// exported functions, so a native library built for other signatures still
/// passes `RustLib.init()`. The library reports its own copy of this value
/// (`frbSurfaceDigest()`), and the app refuses it when the two differ.
///
/// After a change of the FRB surface, regenerate the bindings and run
/// `cargo test -p crypto-core-lib --features frb -- frb_surface`: the test
/// names the new value, which goes here and into `FRB_SURFACE_DIGEST`.
const kFrbSurfaceDigest =
    '721a8d78288824813a3135a2ca9e0041812b2ac77c94e2d94de060f15ffe21fd';

/// The native library was built for other FRB bindings than this app: a
/// release of the app and its library from different versions of the core.
/// It is never replaced by the mock runtime; the app shows
/// [StaleNativeLibrary.messageKey] and stops using the library.
class StaleNativeLibrary implements Exception {
  const StaleNativeLibrary({required this.expected, required this.actual});

  /// The phrase key in `AppLocalizations`.
  static const messageKey = 'staleNativeLibrary';

  /// The digest these Dart bindings were generated for.
  final String expected;

  /// What the native library reported, or how it refused to load.
  final String actual;

  @override
  String toString() => 'StaleNativeLibrary: the native library was built for '
      'other FRB bindings (expected $expected, library $actual)';
}

/// Starts the native library and refuses it unless it was built for these
/// bindings. [init] is `RustLib.init`; [nativeDigest] asks the started library
/// for its `frbSurfaceDigest()`.
///
/// The content hash check of `RustLib.init()` itself fails for a library whose
/// exported function names differ; that failure is the same refusal.
Future<void> initCheckedNativeLibrary({
  required Future<void> Function() init,
  required String Function() nativeDigest,
  String expected = kFrbSurfaceDigest,
}) async {
  try {
    await init();
  } on StateError catch (error) {
    // The prefix of the refusal in `_sanityCheckContentHash` of
    // flutter_rust_bridge 2.13.0 (`lib/src/main_components/entrypoint.dart`,
    // lines 136-138). If an upgrade changes it, the error passes through
    // unmapped, which still refuses the library.
    if (!error.message.startsWith('Content hash on Dart side')) rethrow;
    throw StaleNativeLibrary(expected: expected, actual: error.message);
  }
  final actual = nativeDigest();
  if (actual != expected) {
    throw StaleNativeLibrary(expected: expected, actual: actual);
  }
}
