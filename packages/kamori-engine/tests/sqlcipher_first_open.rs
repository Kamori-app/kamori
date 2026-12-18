//! SQLCipher can only race while the process opens its first database, so every
//! attempt needs a fresh process. This is a regression guard: the race depends on
//! scheduling, and a pass alone does not prove that initialisation is ordered.
#![cfg(not(target_arch = "wasm32"))]

use kamori_engine::RefreshCredentialStore;
use std::{process::Command, sync::Barrier, thread};

const CHILD_ENV: &str = "KAMORI_FIRST_OPEN_CHILD";
const PROCESSES: usize = 25;
const THREADS: usize = 16;

#[test]
fn parallel_first_opens_succeed() {
    if std::env::var_os(CHILD_ENV).is_some() {
        open_in_parallel();
        return;
    }

    let executable = std::env::current_exe().unwrap();
    for attempt in 0..PROCESSES {
        let output = Command::new(&executable)
            .args(["--exact", "parallel_first_opens_succeed", "--nocapture"])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "attempt {attempt} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn open_in_parallel() {
    let directory =
        std::env::temp_dir().join(format!("kamori-first-open-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let barrier = Barrier::new(THREADS);

    let errors: Vec<String> = thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|index| {
                let path = directory.join(format!("cache-{index}.sqlite3"));
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    RefreshCredentialStore::open(path, [7; 32], "http://127.0.0.1:9", "T0", "alice")
                        .map(drop)
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap().err())
            .map(|error| format!("{error:#}"))
            .collect()
    });

    let _ = std::fs::remove_dir_all(&directory);
    assert!(errors.is_empty(), "first opens failed: {errors:#?}");
}
