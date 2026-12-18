//! What the web engine answers, read from the runner: items with the fields the core
//! reads, the trash and its restore, item counts, the discard of a stuck edit and the
//! codes of errors. The browser module only turns these into JavaScript values.
use std::collections::BTreeMap;

use super::*;
use crate::pim::projection_fields;

const SPACE: Uuid = Uuid::from_u128(0x51);
const SPACE_KEY: [u8; 32] = [9; 32];
const DEVICE: Uuid = Uuid::from_u128(0x52);

/// An encrypted runner without a refresh token, as the web opens it.
fn web_config(path: &std::path::Path) -> LocalBridgeConfig {
    LocalBridgeConfig::new(path.to_path_buf(), "http://127.0.0.1:9", "web-access")
        .with_sqlite_key(CacheKey::with_salt([3; 32], [4; 16]))
}

async fn web_runner(name: &str) -> (LocalBridgeRunner, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("kamori-{name}-{}.sqlite3", Uuid::new_v4()));
    let config = web_config(&path).with_device_identity(LocalDeviceIdentity {
        device_id: DEVICE,
        signing_private_key: [7; 32],
    });
    let runner = LocalBridgeRunner::new(config).unwrap();
    runner
        .register_collection_key_epoch_from(SPACE.to_string(), 1, SPACE_KEY, 0)
        .await
        .unwrap();
    (runner, path)
}

/// The same cache after the worker started again: no key and no identity yet.
fn restarted(path: &std::path::Path) -> LocalBridgeRunner {
    LocalBridgeRunner::new(web_config(path)).unwrap()
}

fn text(value: &str) -> PimValue {
    PimValue::Text(value.to_string())
}

fn utc(value: &str) -> PimValue {
    PimValue::Record(BTreeMap::from([
        ("kind".to_string(), "utc".to_string()),
        ("utc".to_string(), value.to_string()),
    ]))
}

fn title(value: &str) -> BTreeMap<String, PimValue> {
    BTreeMap::from([("title".to_string(), text(value))])
}

fn queued(runner: &LocalBridgeRunner) -> Vec<Uuid> {
    let queue = runner.state.cache.list_queued_operations().unwrap();
    queue
        .into_iter()
        .map(|envelope| envelope.client_op_id)
        .collect()
}

async fn save(
    runner: &LocalBridgeRunner,
    item: Uuid,
    kind: PimResourceKind,
    fields: BTreeMap<String, PimValue>,
    head: Option<&SavedEdit>,
) -> SavedEdit {
    runner
        .upsert_pim_branch_as(
            SPACE,
            item,
            head.map(|head| head.projection_id.clone()),
            head.map(|head| head.operation_id),
            kind,
            fields,
            Uuid::new_v4(),
        )
        .await
        .unwrap()
}

async fn delete(runner: &LocalBridgeRunner, head: &SavedEdit, kind: PimResourceKind) -> Uuid {
    let deletion = Uuid::new_v4();
    runner
        .delete_pim_branch_as(
            SPACE,
            head.item_id,
            Some(head.projection_id.clone()),
            Some(head.operation_id),
            kind,
            deletion,
        )
        .await
        .unwrap();
    deletion
}

fn titles(items: &[PimItem]) -> Vec<String> {
    let mut titles: Vec<String> = items
        .iter()
        .map(
            |item| match item.fields.as_ref().and_then(|fields| fields.get("title")) {
                Some(PimValue::Text(title)) => title.clone(),
                _ => String::new(),
            },
        )
        .collect();
    titles.sort();
    titles
}

fn remove(runner: LocalBridgeRunner, path: std::path::PathBuf) {
    drop(runner);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn web_item_fields_match_the_core_projection() {
    let (runner, path) = web_runner("web-item-fields").await;
    let task = save(
        &runner,
        Uuid::from_u128(0x61),
        PimResourceKind::Task,
        BTreeMap::from([
            ("title".to_string(), text("Water the plants")),
            ("notes".to_string(), text("The ferns, too")),
            ("priority".to_string(), PimValue::Integer(3)),
            (
                "categories".to_string(),
                PimValue::TextList(vec!["home".into(), "garden".into()]),
            ),
        ]),
        None,
    )
    .await;
    let event = save(
        &runner,
        Uuid::from_u128(0x62),
        PimResourceKind::CalendarEvent,
        BTreeMap::from([
            ("title".to_string(), text("Dentist")),
            ("starts_at".to_string(), utc("20270104T090000Z")),
            ("ends_at".to_string(), utc("20270104T093000Z")),
            ("recurrence_rule".to_string(), text("FREQ=WEEKLY;COUNT=3")),
        ]),
        None,
    )
    .await;
    let contact = save(
        &runner,
        Uuid::from_u128(0x63),
        PimResourceKind::Contact,
        BTreeMap::from([
            ("title".to_string(), text("Ada Lovelace")),
            ("organization".to_string(), text("Analytical Engines")),
        ]),
        None,
    )
    .await;

    let items = runner.list_pim_items(SPACE).await.unwrap();

    assert_eq!(items.len(), 3);
    for (saved, kind) in [
        (&task, PimResourceKind::Task),
        (&event, PimResourceKind::CalendarEvent),
        (&contact, PimResourceKind::Contact),
    ] {
        let item = items
            .iter()
            .find(|item| item.item_id == saved.item_id)
            .unwrap();
        assert_eq!(item.kind, kind);
        assert_eq!(item.space_id, SPACE);
        assert_eq!(item.projection_id, saved.projection_id);
        assert_eq!(item.head_operation_id, saved.operation_id);
        assert!(!item.conflict);
        let payload = item.payload.as_deref().unwrap();
        assert_eq!(
            item.fields.as_ref(),
            Some(&projection_fields(payload, kind).unwrap()),
            "the fields are the core's reading of the text"
        );
    }
    let task = items
        .iter()
        .find(|item| item.item_id == task.item_id)
        .unwrap();
    let fields = task.fields.as_ref().unwrap();
    assert_eq!(fields.get("title"), Some(&text("Water the plants")));
    assert_eq!(fields.get("priority"), Some(&PimValue::Integer(3)));
    // A deleted item is not listed.
    delete(&runner, &contact, PimResourceKind::Contact).await;
    let items = runner.list_pim_items(SPACE).await.unwrap();
    assert_eq!(titles(&items), ["Dentist", "Water the plants"]);
    remove(runner, path);
}

#[test]
fn web_errors_carry_core_codes() {
    let code = |error: anyhow::Error| {
        let error = error.context("an outer layer");
        error_code(&error).map(|code| (code.code, code.edit_changed))
    };
    let plain = |value: &str| Some((value.to_string(), None));
    assert_eq!(code(BranchChanged.into()), plain("branch_changed"));
    assert_eq!(code(MissingSpaceKey(SPACE).into()), plain("missing_key"));
    assert_eq!(code(NotApproved.into()), plain("not_approved"));
    assert_eq!(
        code(CacheOpenError::Unreadable.into()),
        plain("cache_unreadable")
    );
    assert_eq!(code(NothingToRestore.into()), plain("not_restorable"));
    assert_eq!(code(CloudError::Offline.into()), plain("offline"));
    assert_eq!(
        code(CloudError::AccessRefused.into()),
        plain("access_refused")
    );
    assert_eq!(
        code(
            CloudError::Refused {
                status: 403,
                code: "space_read_only".into(),
            }
            .into()
        ),
        plain("space_read_only")
    );
    let changed = EditChanged { found: 2 };
    assert_eq!(
        code(changed.into()),
        Some(("edit_changed".to_string(), Some(changed)))
    );
    assert_eq!(code(anyhow!("something else")), None);
}

#[tokio::test]
async fn deleted_heads_are_listed_with_their_restorable_version() {
    let (runner, path) = web_runner("deleted-heads").await;
    let kind = PimResourceKind::Task;
    let created = save(&runner, Uuid::from_u128(0x71), kind, title("Milk"), None).await;
    let edited = save(
        &runner,
        created.item_id,
        kind,
        title("Oat milk"),
        Some(&created),
    )
    .await;
    let deletion = delete(&runner, &edited, kind).await;
    let contact = save(
        &runner,
        Uuid::from_u128(0x72),
        PimResourceKind::Contact,
        title("Ada"),
        None,
    )
    .await;
    let contact_deletion = delete(&runner, &contact, PimResourceKind::Contact).await;
    save(&runner, Uuid::from_u128(0x73), kind, title("Bread"), None).await;
    // Deleted without a version before it: nothing to bring back.
    let never_seen = Uuid::from_u128(0x74);
    let bare_deletion = Uuid::new_v4();
    runner
        .delete_pim_branch_as(SPACE, never_seen, None, None, kind, bare_deletion)
        .await
        .unwrap();

    let deleted = runner.list_deleted_pim_items(SPACE).await.unwrap();

    assert_eq!(deleted.len(), 3, "{deleted:#?}");
    let milk = deleted
        .iter()
        .find(|item| item.tombstone_operation_id == deletion)
        .unwrap();
    assert_eq!(
        (milk.space_id, milk.item_id, milk.projection_id.as_str()),
        (SPACE, created.item_id, created.projection_id.as_str())
    );
    assert_eq!(milk.kind, kind);
    assert!(milk.restorable);
    let restorable = runner
        .state
        .cache
        .load_operation_state(&SPACE.to_string(), edited.operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        milk.fields.as_ref(),
        Some(&projection_fields(restorable.payload.as_deref().unwrap(), kind).unwrap())
    );
    assert_eq!(
        milk.fields.as_ref().unwrap().get("title"),
        Some(&text("Oat milk"))
    );
    assert!(
        milk.deleted_at_ms.is_some(),
        "an unsent deletion has its time"
    );

    let ada = deleted
        .iter()
        .find(|item| item.tombstone_operation_id == contact_deletion)
        .unwrap();
    assert_eq!(ada.kind, PimResourceKind::Contact);
    assert_eq!(
        ada.fields.as_ref().unwrap().get("title"),
        Some(&text("Ada"))
    );

    let bare = deleted
        .iter()
        .find(|item| item.tombstone_operation_id == bare_deletion)
        .unwrap();
    assert!(!bare.restorable);
    assert_eq!(bare.fields, None);
    // The newest deletion comes first.
    assert_eq!(deleted[0].tombstone_operation_id, bare_deletion);
    assert_eq!(deleted[2].tombstone_operation_id, deletion);
    remove(runner, path);
}

#[tokio::test]
async fn restore_is_a_child_of_the_tombstone() {
    let (runner, path) = web_runner("restore-child").await;
    let kind = PimResourceKind::Task;
    let created = save(&runner, Uuid::from_u128(0x81), kind, title("Milk"), None).await;
    let edited = save(
        &runner,
        created.item_id,
        kind,
        title("Oat milk"),
        Some(&created),
    )
    .await;
    let deletion = delete(&runner, &edited, kind).await;
    let restore = Uuid::from_u128(0x82);

    let restored = runner
        .restore_pim_item_as(SPACE, deletion, restore)
        .await
        .unwrap();

    assert_eq!(
        restored,
        SavedEdit {
            operation_id: restore,
            item_id: created.item_id,
            projection_id: created.projection_id.clone(),
        }
    );
    let collection = SPACE.to_string();
    let cache = &runner.state.cache;
    let state = cache
        .load_operation_state(&collection, restore)
        .unwrap()
        .unwrap();
    assert_eq!(state.parent_operation_id, Some(deletion));
    assert!(!state.deleted);
    let restorable = cache
        .load_operation_state(&collection, edited.operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        state.payload, restorable.payload,
        "the text comes back whole"
    );
    // The operation sent says so too.
    let envelope = cache
        .list_queued_operations()
        .unwrap()
        .into_iter()
        .find(|envelope| envelope.client_op_id == restore)
        .unwrap();
    let PimOperationV1::Upsert(upsert) =
        PimOperationV1::decode(&envelope.open(&SPACE_KEY).unwrap()).unwrap()
    else {
        panic!("a restore is an upsert");
    };
    assert_eq!(upsert.dependencies, [deletion]);
    assert_eq!(upsert.resource_id, created.item_id);
    assert_eq!(
        upsert.raw_projection,
        restorable.payload.unwrap().into_bytes()
    );
    assert_eq!(
        titles(&runner.list_pim_items(SPACE).await.unwrap()),
        ["Oat milk"]
    );
    assert!(
        runner
            .list_deleted_pim_items(SPACE)
            .await
            .unwrap()
            .is_empty()
    );

    // The tombstone is not the head any more: a new restore of it is refused.
    let stale = runner
        .restore_pim_item_as(SPACE, deletion, Uuid::new_v4())
        .await
        .unwrap_err();
    assert!(stale.downcast_ref::<BranchChanged>().is_some(), "{stale:#}");
    // A deletion with nothing before it has nothing to restore.
    let bare = Uuid::new_v4();
    runner
        .delete_pim_branch_as(SPACE, Uuid::from_u128(0x83), None, None, kind, bare)
        .await
        .unwrap();
    let nothing = runner
        .restore_pim_item_as(SPACE, bare, Uuid::new_v4())
        .await
        .unwrap_err();
    assert!(
        nothing.downcast_ref::<NothingToRestore>().is_some(),
        "{nothing:#}"
    );
    // Only a deletion can be restored.
    assert!(
        runner
            .restore_pim_item_as(SPACE, edited.operation_id, Uuid::new_v4())
            .await
            .is_err()
    );
    remove(runner, path);
}

#[tokio::test]
async fn a_repeated_restore_changes_nothing() {
    let (runner, path) = web_runner("repeated-restore").await;
    let kind = PimResourceKind::Task;
    let created = save(&runner, Uuid::from_u128(0x91), kind, title("Eggs"), None).await;
    let deletion = delete(&runner, &created, kind).await;
    let restore = Uuid::from_u128(0x92);
    let first = runner
        .restore_pim_item_as(SPACE, deletion, restore)
        .await
        .unwrap();
    // The item is changed after the restore.
    let later = save(
        &runner,
        created.item_id,
        kind,
        title("Brown eggs"),
        Some(&first),
    )
    .await;

    let again = runner
        .restore_pim_item_as(SPACE, deletion, restore)
        .await
        .unwrap();

    assert_eq!(again, first);
    let expected = [created.operation_id, deletion, restore, later.operation_id];
    assert_eq!(queued(&runner), expected);
    assert_eq!(
        titles(&runner.list_pim_items(SPACE).await.unwrap()),
        ["Brown eggs"]
    );
    // After a restart, before the key and the identity are back.
    drop(runner);
    let runner = restarted(&path);
    let after_restart = runner
        .restore_pim_item_as(SPACE, deletion, restore)
        .await
        .unwrap();
    assert_eq!(after_restart, first);
    assert_eq!(queued(&runner), expected);
    // The id of another edit is not a restore of this tombstone: not one made from
    // the restore, and not the item's first version, which has no parent either.
    for other in [later.operation_id, created.operation_id] {
        assert!(
            runner
                .restore_pim_item_as(SPACE, deletion, other)
                .await
                .is_err()
        );
    }
    assert_eq!(queued(&runner), expected);
    remove(runner, path);
}

/// An edit made from `root` and `root` itself, with `root` refused by the server.
async fn blocked_chain(runner: &LocalBridgeRunner) -> (Uuid, Uuid) {
    let kind = PimResourceKind::Task;
    let root = save(runner, Uuid::from_u128(0xa1), kind, title("Milk"), None).await;
    let child = save(runner, root.item_id, kind, title("Oat milk"), Some(&root)).await;
    let root_id = root.operation_id;
    runner
        .state
        .write_cache(move |tx| {
            outbox::hold(
                tx,
                SPACE,
                root_id,
                HoldState::Blocked,
                "space_read_only",
                100,
            )
        })
        .await
        .unwrap();
    (root.operation_id, child.operation_id)
}

#[tokio::test]
async fn edit_changed_reports_what_is_found() {
    let (runner, path) = web_runner("edit-changed").await;
    let (root, _) = blocked_chain(&runner).await;
    let before = runner.held_edits().await.unwrap();
    assert_eq!(before[0].dependents, 1);

    // The user was shown no edit made from it.
    let nothing = super::outbox::chain_digest_of(&[]);
    let error = runner
        .discard_blocked_edit_as(SPACE, root, Some(nothing), Uuid::new_v4())
        .await
        .unwrap_err();

    let changed = EditChanged { found: 1 };
    assert_eq!(error.downcast_ref::<EditChanged>(), Some(&changed));
    let code = error_code(&error).unwrap();
    assert_eq!(
        (code.code.as_str(), code.edit_changed),
        ("edit_changed", Some(changed))
    );
    assert_eq!(runner.held_edits().await.unwrap(), before);
    assert_eq!(queued(&runner).len(), 2);
    remove(runner, path);
}

#[tokio::test]
async fn a_repeated_discard_answers_the_first_count() {
    let (runner, path) = web_runner("repeated-discard").await;
    let (root, _) = blocked_chain(&runner).await;
    let discard = Uuid::from_u128(0xa2);
    let shown = runner.held_edits().await.unwrap()[0].chain_digest.clone();

    let first = runner
        .discard_blocked_edit_as(SPACE, root, Some(shown.clone()), discard)
        .await
        .unwrap();
    let again = runner
        .discard_blocked_edit_as(SPACE, root, Some(shown.clone()), discard)
        .await
        .unwrap();

    assert_eq!((first, again), (2, 2));
    assert!(queued(&runner).is_empty());
    assert!(runner.held_edits().await.unwrap().is_empty());
    // A new discard of the same edit finds nothing blocked.
    assert!(
        runner
            .discard_blocked_edit_as(SPACE, root, Some(shown.clone()), Uuid::new_v4())
            .await
            .is_err()
    );
    // After a restart, before the identity is back.
    drop(runner);
    let runner = restarted(&path);
    assert_eq!(
        runner
            .discard_blocked_edit_as(SPACE, root, Some(shown.clone()), discard)
            .await
            .unwrap(),
        2
    );
    // The id names the discard of another edit.
    assert!(
        runner
            .discard_blocked_edit_as(SPACE, Uuid::new_v4(), Some(shown.clone()), discard)
            .await
            .is_err()
    );
    remove(runner, path);
}

#[tokio::test]
async fn web_item_counts_count_items_and_the_trash() {
    let (runner, path) = web_runner("item-counts").await;
    let kind = PimResourceKind::Task;
    let milk = save(&runner, Uuid::from_u128(0xb1), kind, title("Milk"), None).await;
    save(&runner, milk.item_id, kind, title("Oat milk"), Some(&milk)).await;
    save(&runner, Uuid::from_u128(0xb2), kind, title("Bread"), None).await;
    let eggs = save(&runner, Uuid::from_u128(0xb3), kind, title("Eggs"), None).await;
    delete(&runner, &eggs, kind).await;

    let counts = runner.item_counts().await.unwrap();

    assert_eq!(
        counts,
        [ItemCount {
            space_id: SPACE,
            items: 2,
            deleted: 1,
        }]
    );
    remove(runner, path);
}

#[tokio::test]
async fn forgetting_a_key_that_is_not_registered_says_so() {
    let (runner, path) = web_runner("unregistered-key").await;
    runner
        .unregister_collection_key(SPACE.to_string())
        .await
        .unwrap();

    let again = runner
        .unregister_collection_key(SPACE.to_string())
        .await
        .unwrap_err();

    assert!(
        matches!(again.downcast_ref::<KeyNotRegistered>(), Some(KeyNotRegistered(space)) if *space == SPACE),
        "{again:#}"
    );
    assert_eq!(
        again.to_string(),
        format!("missing key for security space {SPACE}")
    );
    // A malformed id is another error.
    let malformed = runner
        .unregister_collection_key("not-a-space")
        .await
        .unwrap_err();
    assert!(malformed.downcast_ref::<KeyNotRegistered>().is_none());
    remove(runner, path);
}

#[tokio::test]
async fn a_saved_edit_is_known_by_its_operation_id() {
    let (runner, path) = web_runner("saved-edit").await;
    let op = Uuid::new_v4();
    assert!(!runner.has_saved_edit(SPACE, op).await.unwrap());

    runner
        .upsert_pim_branch_as(
            SPACE,
            Uuid::new_v4(),
            None,
            None,
            PimResourceKind::Task,
            title("First"),
            op,
        )
        .await
        .unwrap();

    assert!(runner.has_saved_edit(SPACE, op).await.unwrap());
    assert!(!runner.has_saved_edit(SPACE, Uuid::new_v4()).await.unwrap());
    remove(runner, path);
}

#[tokio::test]
async fn remembered_spaces_are_read_without_registering_a_key() {
    let (runner, path) = web_runner("remembered-read").await;
    runner.start_web_session("alice").await.unwrap();
    let other = SpaceRecord {
        space_id: Uuid::from_u128(0x77),
        name: "Office".into(),
        key_epoch: 3,
        cmk: [5; 32],
        sync_start_seq: 0,
        read_only: false,
    };
    runner.remember_spaces(vec![other.clone()]).await.unwrap();
    drop(runner);

    // A follower's read through the owner, after a restart: no key is registered yet.
    let runner = restarted(&path);
    runner.start_web_session("alice").await.unwrap();
    assert_eq!(
        runner.remembered_spaces().await.unwrap(),
        vec![other.clone()]
    );
    assert!(
        runner.state.collection_keys.read().await.is_empty(),
        "reading registers nothing"
    );
    remove(runner, path);
}
