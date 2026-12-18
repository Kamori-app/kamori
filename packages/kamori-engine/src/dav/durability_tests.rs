//! The DAV writes of the process-crash coverage.
use super::{DavIfMatch, DavPutRequest};
use crate::durability_tests::*;
use crate::*;

/// The edit is stored and held, which a DAV client must not see as a failure.
#[tokio::test]
async fn dav_write_on_a_held_item_is_stored() {
    let (runner, path) = offline_runner().await;
    let refused = upsert_title(&runner, "Original").await.unwrap();
    hold_edit(&runner, refused);
    let put = runner
        .state
        .put_resource(DavPutRequest {
            kind: DavResourceKind::Calendar,
            collection_id: SPACE.to_string(),
            resource_id: format!("{RESOURCE}.ics"),
            payload: visible_payloads(&runner).await[0].replace("Original", "Replaced"),
            updated_at_ms: 1,
            if_match: Some(DavIfMatch::Any),
            require_absence: false,
        })
        .await
        .unwrap();
    assert_eq!(put.outcome, UpsertOutcome::Updated);
    assert!(visible_payloads(&runner).await[0].contains("SUMMARY:Replaced"));
    assert_eq!(
        runner.state.cache.list_queued_operations().unwrap().len(),
        2
    );
    remove_cache(runner, path);
}

/// The snapshot left the main branch deleted and a conflict copy alive. An event with
/// the old name would mix two kinds in one item, which no key rotation accepts.
#[tokio::test]
async fn dav_client_cannot_change_the_kind_of_a_partly_deleted_item() {
    let (runner, path) = offline_runner().await;
    let branches = [
        (item_name(), H, None),
        (conflict_name(R), R, Some("Live task")),
    ];
    receive(&runner, vec![snapshot(5, 2, 4, &branches)]);
    let before = all_rows(&runner);
    let put = |payload: String| {
        runner.state.put_resource(DavPutRequest {
            kind: DavResourceKind::Calendar,
            collection_id: SPACE.to_string(),
            resource_id: item_name(),
            payload,
            updated_at_ms: 1,
            if_match: None,
            require_absence: true,
        })
    };
    let event = todo_payload("Event").replace("VTODO", "VEVENT").replace(
        "SUMMARY",
        "DTSTART:20260824T120000Z\r\nDTEND:20260824T130000Z\r\nSUMMARY",
    );
    let error = put(event).await.expect_err("event in a task item");
    assert_eq!(error.to_string(), "DAV resource kind cannot change");
    assert!(all_rows(&runner) == before);

    put(todo_payload("Task again")).await.unwrap();
    let recreated = queued_ids(&runner)[0];
    confirm(&runner, recreated, 6);
    assert_eq!(rotation_branches(&runner).await[0].1, PimResourceKind::Task);
    remove_cache(runner, path);
}

/// The snapshot removed the history that told what kind of item this was.
#[tokio::test]
async fn dav_client_can_create_a_deleted_item_again_after_a_snapshot() {
    let (runner, path) = offline_runner().await;
    receive(
        &runner,
        vec![
            remote_edit(1, 1, H, None, Some("Old")),
            remote_edit(2, 1, E, Some(H), None),
            snapshot(5, 2, 4, &[(item_name(), E, None)]),
        ],
    );
    runner
        .state
        .put_resource(DavPutRequest {
            kind: DavResourceKind::Calendar,
            collection_id: SPACE.to_string(),
            resource_id: item_name(),
            payload: todo_payload("Again"),
            updated_at_ms: 1,
            if_match: None,
            require_absence: true,
        })
        .await
        .unwrap();
    assert_eq!(
        visible_titles(&runner).await,
        titles([(item_name(), "Again")])
    );
    remove_cache(runner, path);
}
