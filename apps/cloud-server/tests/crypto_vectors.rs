//! The server's build of `kamori-crypto` passes the stage 4 structure vectors:
//! the account identity, the routing binding and the device certificate, the
//! three structures the server verifies itself (document 1, «Кто запускает»).

use std::{fs, path::PathBuf};

#[test]
fn the_server_build_passes_the_structure_vectors() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/kamori-crypto/vectors/v2");
    for name in [
        "account-identity.json",
        "routing-binding.json",
        "device-certificate.json",
    ] {
        let bytes = fs::read(dir.join(name)).expect("vector file");
        let report = kamori_crypto::v2::vectors::run(&bytes).expect("a vector file");
        assert_eq!(report.file, name.trim_end_matches(".json"));
        assert!(report.failed.is_empty(), "{name}: {:?}", report.failed);
        assert!(report.passed > 0, "{name}");
        assert_eq!(report.skipped, 0, "{name}");
    }
}
