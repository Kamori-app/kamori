//! The server checks of the v2 log in the core (document 2a «Что проверяет
//! сервер») pass the log vectors and scenarios in the server's build: every
//! `/server` case runs, none is skipped.

use std::{fs, path::PathBuf};

#[test]
fn the_server_build_passes_the_log_scenarios() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/kamori-crypto/vectors/v2");
    for name in [
        "certificate-succession.json",
        "log-entry.json",
        "log-scenarios.json",
        "keys-scenarios.json",
        "pins.json",
    ] {
        let bytes = fs::read(dir.join(name)).expect("vector file");
        let report = kamori_crypto::v2::vectors::run(&bytes).expect("a vector file");
        assert_eq!(report.file, name.trim_end_matches(".json"));
        assert!(report.failed.is_empty(), "{name}: {:?}", report.failed);
        assert!(report.passed > 0, "{name}");
        assert_eq!(report.skipped, 0, "{name}");
    }
}
