use super::*;
use crate::types::CacheKey;
use crate::{DavResourceKind, LocalResource, UpsertOutcome};

#[test]
fn legacy_refresh_scope_requires_exact_anchor_and_never_overwrites_endpoint() {
    for committed in [false, true] {
        let path = temp_db_path(if committed {
            "legacy-committed-scope"
        } else {
            "legacy-pending-scope"
        });
        let cache = LocalCache::new(path.clone(), Some(CacheKey::new([7; 32]))).unwrap();
        let attempt = cache.begin_refresh_rotation("T0").unwrap();
        if committed {
            cache.store_rotated_credentials("T0", "A1", "T1").unwrap();
        }
        assert!(
            cache
                .bind_refresh_scope("https://other.example", "unrelated-account", Some("alice"))
                .is_err()
        );
        cache
            .bind_refresh_scope("https://trusted.example", "T0", Some("alice"))
            .unwrap();
        cache
            .bind_refresh_scope("https://trusted.example", "T0", None)
            .unwrap();
        assert!(
            cache
                .bind_refresh_scope("https://trusted.example", "T0", Some("bob"))
                .is_err()
        );
        assert!(
            cache
                .bind_refresh_scope("https://other.example", "T0", Some("alice"))
                .is_err()
        );
        cache
            .bind_refresh_scope("https://trusted.example", "T0", Some("alice"))
            .unwrap();

        if committed {
            assert_eq!(
                cache.recover_rotated_credentials(Some("T0")).unwrap(),
                Some(("A1".into(), "T1".into()))
            );
        } else {
            assert_eq!(cache.begin_refresh_rotation("T0").unwrap(), attempt);
        }
        drop(cache);
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn fresh_session_replaces_credentials_atomically_and_preserves_pim_and_cursors() {
    let path = temp_db_path("fresh-session");
    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([7; 32]))).unwrap();
    let resource = LocalResource {
        collection_id: "personal".into(),
        resource_id: "alice.vcf".into(),
        kind: DavResourceKind::Contact,
        payload: "BEGIN:VCARD".into(),
        etag: "etag1".into(),
        updated_at_ms: 1000,
    };
    cache.upsert_lww(&resource).unwrap();
    cache.advance_last_seq("space:personal", 23).unwrap();
    cache
        .start_refresh_session("https://old.example", "alice", "A0", "T0")
        .unwrap();
    let old_attempt = cache.begin_refresh_rotation("T0").unwrap();
    cache
        .start_refresh_session("https://new.example", "bob", "B0", "U0")
        .unwrap();
    assert!(
        cache
            .recover_rotated_credentials(Some("T0"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        cache.recover_rotated_credentials(Some("U0")).unwrap(),
        Some(("B0".into(), "U0".into()))
    );
    assert_ne!(cache.begin_refresh_rotation("U0").unwrap(), old_attempt);
    assert_eq!(
        cache
            .get_resource(DavResourceKind::Contact, "personal", "alice.vcf")
            .unwrap()
            .unwrap()
            .payload,
        resource.payload
    );
    assert_eq!(cache.load_last_seq("space:personal").unwrap(), 23);
    assert!(
        cache
            .bind_refresh_scope("https://old.example", "T0", Some("alice"))
            .is_err()
    );
    cache
        .bind_refresh_scope("https://new.example", "U0", Some("bob"))
        .unwrap();
    drop(cache);
    let _ = std::fs::remove_file(path);
}

#[test]
fn unattributed_frb_runtime_keeps_existing_fresh_login_and_endpoint_switch_behavior() {
    let path = temp_db_path("frb-unattributed-scope");
    let cache = LocalCache::new(path.clone(), Some(CacheKey::new([7; 32]))).unwrap();
    cache.store_rotated_credentials("T0", "A1", "T1").unwrap();
    cache
        .bind_refresh_scope("https://first.example", "T0", None)
        .unwrap();
    assert_eq!(
        cache
            .recover_rotated_credentials(Some("T0"))
            .unwrap()
            .unwrap()
            .1,
        "T1"
    );
    cache
        .bind_refresh_scope("https://second.example", "new-independent-signin", None)
        .unwrap();
    assert!(
        cache
            .recover_rotated_credentials(Some("new-independent-signin"))
            .unwrap()
            .is_none()
    );
    // A desktop establishes attribution explicitly; subsequent runner opens
    // enforce the same endpoint, account and generation without weakening it.
    cache
        .bind_refresh_scope("https://first.example", "T0", Some("alice"))
        .unwrap();
    assert!(
        cache
            .bind_refresh_scope("https://second.example", "T0", None)
            .is_err()
    );
    drop(cache);
    let _ = std::fs::remove_file(path);
}

#[test]
fn lww_prefers_newer_payload() {
    let db_path = temp_db_path("lww_prefers_newer_payload");
    let cache = LocalCache::new(db_path.clone(), None).expect("cache");

    let base = LocalResource {
        kind: DavResourceKind::Contact,
        collection_id: "personal".to_string(),
        resource_id: "alice.vcf".to_string(),
        payload: "VERSION:4.0".to_string(),
        etag: "etag1".to_string(),
        updated_at_ms: 1000,
    };
    let newer = LocalResource {
        payload: "VERSION:4.0\nFN:Alice".to_string(),
        etag: "etag2".to_string(),
        updated_at_ms: 2000,
        ..base.clone()
    };
    let stale = LocalResource {
        payload: "STALE".to_string(),
        etag: "etag3".to_string(),
        updated_at_ms: 1500,
        ..base.clone()
    };

    let first = cache.upsert_lww(&base).expect("insert");
    let second = cache.upsert_lww(&newer).expect("update");
    let third = cache.upsert_lww(&stale).expect("stale");

    assert_eq!(first, UpsertOutcome::Inserted);
    assert_eq!(second, UpsertOutcome::Updated);
    assert_eq!(third, UpsertOutcome::IgnoredStale);

    let saved = cache
        .get_resource(DavResourceKind::Contact, "personal", "alice.vcf")
        .expect("query")
        .expect("resource exists");
    assert_eq!(saved.payload, newer.payload);

    let _ = std::fs::remove_file(db_path);
}

#[test]
fn rotated_credentials_recover_only_from_the_current_or_previous_token() {
    let db_path = temp_db_path("rotated_credentials");
    let cache =
        LocalCache::new(db_path.clone(), Some(CacheKey::new([9; 32]))).expect("encrypted cache");
    cache
        .store_rotated_credentials("refresh-old", "access-new", "refresh-new")
        .expect("store rotation");
    for supplied in ["refresh-old", "refresh-new"] {
        assert_eq!(
            cache
                .recover_rotated_credentials(Some(supplied))
                .expect("recover credentials"),
            Some(("access-new".to_string(), "refresh-new".to_string()))
        );
    }
    assert_eq!(
        cache
            .recover_rotated_credentials(Some("unrelated-account-token"))
            .expect("reject unrelated token"),
        None
    );
    cache
        .clear_runtime_credentials()
        .expect("clear credentials");
    assert_eq!(
        cache
            .recover_rotated_credentials(Some("refresh-new"))
            .expect("credentials stay cleared"),
        None
    );
    let _ = std::fs::remove_file(db_path);
}

#[test]
fn refresh_rotation_attempt_is_random_stable_and_token_scoped() {
    let db_path = temp_db_path("refresh_rotation_attempt");
    let cache =
        LocalCache::new(db_path.clone(), Some(CacheKey::new([9; 32]))).expect("encrypted cache");
    let first = cache
        .begin_refresh_rotation("refresh-old")
        .expect("begin rotation");
    assert_eq!(
        cache
            .begin_refresh_rotation("refresh-old")
            .expect("resume rotation"),
        first
    );
    let second = cache
        .begin_refresh_rotation("refresh-other")
        .expect("begin other rotation");
    assert_ne!(second, first);
    cache
        .store_rotated_credentials("refresh-other", "access-new", "refresh-new")
        .expect("commit rotation");
    let third = cache
        .begin_refresh_rotation("refresh-new")
        .expect("begin next generation");
    assert_ne!(third, second);
    let _ = std::fs::remove_file(db_path);
}
