// The version of the FRB surface: a SHA-256 over the generated Dart bindings.
//
// The content hash of flutter_rust_bridge covers only the names of the exported
// functions, so a library whose signatures or structs changed still passes its
// check. The mobile app compares this value with its own copy
// (`kFrbSurfaceDigest`) after `RustLib.init()` and refuses a library built for
// other bindings.
//
// Digest: SHA-256 (lowercase hex) over the files
// `apps/kamori-mobile/lib/src/rust/gen/**/*.dart`, sorted by their path relative
// to `gen/` (with `/` separators), each fed as `path\0bytes\0`. The generated
// files carry the signatures and the fields, never this value, so the digest
// does not depend on itself. After a change of the FRB surface, regenerate the
// bindings and run `cargo test -p crypto-core-lib --features frb -- frb_surface`:
// the test names the new value for both constants.

pub(crate) const FRB_SURFACE_DIGEST: &str =
    "721a8d78288824813a3135a2ca9e0041812b2ac77c94e2d94de060f15ffe21fd";

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    use super::FRB_SURFACE_DIGEST;

    const MOBILE_RUST_DIR: &str = "../../apps/kamori-mobile/lib/src/rust";

    fn mobile_rust_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(MOBILE_RUST_DIR)
    }

    fn collect_dart_files(root: &Path, dir: &Path, files: &mut Vec<(String, PathBuf)>) {
        for entry in std::fs::read_dir(dir).expect("read a directory of the generated bindings") {
            let path = entry.expect("read a directory entry").path();
            if path.is_dir() {
                collect_dart_files(root, &path, files);
            } else if path.extension().is_some_and(|extension| extension == "dart") {
                let relative = path
                    .strip_prefix(root)
                    .expect("a generated file lies under gen/")
                    .components()
                    .map(|part| part.as_os_str().to_str().expect("a UTF-8 path"))
                    .collect::<Vec<_>>()
                    .join("/");
                files.push((relative, path));
            }
        }
    }

    fn generated_bindings_digest(gen_dir: &Path) -> String {
        let mut files = Vec::new();
        collect_dart_files(gen_dir, gen_dir, &mut files);
        assert!(!files.is_empty(), "no generated bindings under {gen_dir:?}");
        files.sort_by(|left, right| left.0.cmp(&right.0));
        let mut hasher = Sha256::new();
        for (relative, path) in files {
            hasher.update(relative.as_bytes());
            hasher.update([0]);
            hasher.update(std::fs::read(&path).expect("read a generated binding"));
            hasher.update([0]);
        }
        hex::encode(hasher.finalize())
    }

    /// The value of `kFrbSurfaceDigest` in `frb_surface.dart`: the quoted text
    /// after `kFrbSurfaceDigest =`, which must be 64 lowercase hex digits.
    fn dart_constant(source: &str) -> Option<&str> {
        let rest = source.split("kFrbSurfaceDigest =").nth(1)?.trim_start();
        let rest = rest.strip_prefix('\'')?;
        let value = &rest[..rest.find('\'')?];
        (value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then_some(value)
    }

    #[test]
    fn frb_surface_digest_matches_the_generated_bindings() {
        let mobile_rust = mobile_rust_dir();
        let actual = generated_bindings_digest(&mobile_rust.join("gen"));
        let dart_source = std::fs::read_to_string(mobile_rust.join("frb_surface.dart"))
            .expect("read apps/kamori-mobile/lib/src/rust/frb_surface.dart");
        let dart = dart_constant(&dart_source)
            .expect("frb_surface.dart defines kFrbSurfaceDigest as 64 lowercase hex digits");
        assert!(
            FRB_SURFACE_DIGEST == actual && dart == actual,
            "the FRB surface changed: its digest is {actual}. Set FRB_SURFACE_DIGEST in \
             packages/crypto-core-lib/src/frb_api/surface.rs (now {FRB_SURFACE_DIGEST}) and \
             kFrbSurfaceDigest in apps/kamori-mobile/lib/src/rust/frb_surface.dart (now {dart}) \
             to {actual}"
        );
    }

    #[test]
    fn frb_surface_digest_reads_only_a_well_formed_dart_constant() {
        let digest = "0123456789abcdef".repeat(4);
        assert_eq!(
            dart_constant(&format!("const kFrbSurfaceDigest =\n    '{digest}';\n")),
            Some(digest.as_str())
        );
        assert_eq!(dart_constant("const kFrbSurfaceDigest = 'abc';"), None);
        assert_eq!(
            dart_constant(&format!(
                "const kFrbSurfaceDigest = '{}';",
                digest.to_uppercase()
            )),
            None
        );
        assert_eq!(dart_constant("const other = 'x';"), None);
    }
}
