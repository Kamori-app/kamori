//! Data written by earlier releases must stay readable after dependency updates.

use kamori_crypto::{CryptoEngine, EncryptedGroupKey};

/// Sealed with hpke 0.14.1 for the keypair derived from master key `[7; 32]`.
#[test]
fn opens_key_package_sealed_by_hpke_0_14() {
    let recipient = CryptoEngine::derive_account_recovery_keypair(&[7; 32]);
    let package = EncryptedGroupKey {
        version: 1,
        encapsulated_key: hex::decode(
            "3869f204a1ab16db8d05f43165f6cd5c47f6768eca0fb22f202b231f0afed77a",
        )
        .unwrap(),
        ciphertext: hex::decode(
            "55d5e7a5b203e4222ebecd75358aad207fbdbf015d7e9262420ed18f53359f55\
             c0de27e9cb93df310ac375d975a35a8e",
        )
        .unwrap(),
    };
    assert_eq!(
        CryptoEngine::decrypt_group_key_from_peer(&package, &recipient.private_key).unwrap(),
        [9; 32]
    );
}

/// The fixture was created by an earlier release that passed a text passphrase.
/// Old caches are not migrated, but the app must report them and never touch them.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn old_cache_is_reported_and_left_unchanged() {
    use kamori_engine::{CacheOpenError, RefreshCredentialStore};

    let path = std::env::temp_dir().join(format!(
        "kamori-sqlcipher-compat-{}.sqlite3",
        uuid::Uuid::new_v4()
    ));
    std::fs::write(
        &path,
        include_bytes!("fixtures/sqlcipher/cache-4.10.sqlite3"),
    )
    .unwrap();
    let before = std::fs::read(&path).unwrap();
    let error = RefreshCredentialStore::open(&path, [7; 32], "http://127.0.0.1:9", "T0", "alice")
        .err()
        .unwrap();
    assert!(matches!(
        error.downcast_ref(),
        Some(CacheOpenError::Unreadable)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.clone().into_os_string();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}
