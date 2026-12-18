//! The DAV handlers and their background sending, against the fake cloud of the sync
//! tests.
use super::background::BackgroundSending;
use super::{DavIfMatch, DavPutRequest};
use crate::cloud::test_server::Reply;
use crate::durability_tests::config;
use crate::sync_tests::*;
use crate::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

#[tokio::test]
async fn dav_writes_are_sent_in_order() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let put = |title: &str| DavPutRequest {
        kind: DavResourceKind::Calendar,
        collection_id: FIRST.to_string(),
        resource_id: "item.ics".into(),
        payload: format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VTODO\r\nUID:item\r\nDTSTAMP:20260823T120000Z\r\nSUMMARY:{title}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
        ),
        updated_at_ms: 1,
        if_match: None,
        require_absence: false,
    };
    let state = &device.runner.state;
    state.put_resource(put("First")).await.unwrap();
    let change = DavPutRequest {
        if_match: Some(DavIfMatch::Any),
        ..put("Second")
    };
    state.put_resource(change).await.unwrap();
    let delete = |id: &str| {
        let kind = DavResourceKind::Calendar;
        state.delete_resource(kind, FIRST.to_string(), id.into(), DavIfMatch::Any)
    };
    delete("item.ics").await.unwrap();
    assert!(cloud.state().requests.is_empty());
    assert_eq!(device.queued().len(), 3);

    device.sync_fully(NOW).await;
    assert_eq!(cloud.log(FIRST).len(), 3);
    let recreated = DavPutRequest {
        resource_id: "other.ics".into(),
        ..put("Other")
    };
    state.put_resource(recreated).await.unwrap();
    delete("other.ics").await.unwrap();
    let queued = device.queued();
    device.send_fully().await;
    assert_eq!(cloud.log(FIRST)[3..], queued);
    device.remove();
}

/// Waits for the background task behind the DAV handlers.
async fn until_sent(device: &Device) {
    soon(async {
        while !device.queued().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

struct DavClient {
    http: reqwest::Client,
    collection: String,
}

impl DavClient {
    async fn start(cloud: &Cloud) -> (Device, Self) {
        let path = std::env::temp_dir().join(format!("kamori-sync-{}.sqlite3", Uuid::new_v4()));
        let mut config =
            config(path.clone(), &cloud.server.endpoint, "T0").with_dav_credentials("u", "p");
        config.bind_addr = "127.0.0.1:0".parse().unwrap();
        let runner = LocalBridgeRunner::new(config).unwrap();
        runner.start().await.unwrap();
        let address = runner.local_addr().await.unwrap();
        let client = Self {
            http: reqwest::Client::new(),
            collection: format!("http://{address}/caldav/{FIRST}"),
        };
        (Device { runner, path }, client)
    }

    async fn put(&self, name: &str, title: &str) -> reqwest::Response {
        let payload = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VTODO\r\nUID:{name}\r\nDTSTAMP:20260823T120000Z\r\nSUMMARY:{title}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
        );
        let url = format!("{}/{name}.ics", self.collection);
        let request = self.http.put(url).basic_auth("u", Some("p")).body(payload);
        let request = request.header("content-type", "text/calendar");
        soon(request.send()).await.unwrap()
    }

    async fn delete(&self, name: &str) -> reqwest::Response {
        let url = format!("{}/{name}.ics", self.collection);
        let request = self.http.delete(url).basic_auth("u", Some("p"));
        soon(request.header("if-match", "*").send()).await.unwrap()
    }
}

/// All four ways to save finish while the server gives no answer at all.
#[tokio::test]
async fn saving_does_not_wait_for_the_server() {
    let cloud = Cloud::start();
    let (device, dav) = DavClient::start(&cloud).await;
    device.register(FIRST, 1).await;
    device.edit(FIRST, ITEM, "Deleted on the phone").await;
    assert_eq!(dav.put("deleted", "Deleted by DAV").await.status(), 201);
    device.sync_fully(NOW).await;
    until_sent(&device).await;
    assert_eq!(device.titles(FIRST).await.len(), 2);

    let gate = cloud.hold("/");
    at_once(device.edit(FIRST, OTHER_ITEM, "Saved on the phone")).await;
    let sending = device.send_in_parallel();
    gate.arrival().await;
    at_once(device.delete(FIRST, ITEM)).await;
    let put = at_once(dav.put("saved", "Saved by DAV")).await;
    assert_eq!(put.status(), 201);
    assert!(put.headers().contains_key("etag"));
    let body = put.text().await.unwrap();
    assert_eq!(body, "stored locally, cloud push pending");
    assert_eq!(at_once(dav.delete("deleted")).await.status(), 204);
    assert_eq!(
        device.titles(FIRST).await,
        ["Saved by DAV", "Saved on the phone"]
    );
    let queued = device.queued();
    assert_eq!(queued.len(), 4);
    assert_eq!(device.counts(FIRST).await, (4, 0, 0));

    cloud.take_uploads();
    gate.open();
    until_sent(&device).await;
    soon(sending).await.unwrap();
    assert_eq!(cloud.take_uploads(), queued);
    device.runner.stop().await.unwrap();
    device.remove();
}

#[tokio::test]
async fn saves_during_sending_ask_for_one_further_pass() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    device.sync_fully(NOW).await;
    device.edit(FIRST, ITEM, "First").await;
    let gate = cloud.hold("/operations");
    device.runner.state.send_in_background();
    gate.arrival().await;
    let owners = Arc::strong_count(&device.runner.state);
    for title in ["Second", "Third", "Fourth"] {
        device.edit(FIRST, ITEM, title).await;
        device.runner.state.send_in_background();
    }
    assert_eq!(Arc::strong_count(&device.runner.state), owners);
    let queued = device.queued();
    gate.open();
    until_sent(&device).await;
    assert_eq!(cloud.take_uploads(), queued);

    // The next save starts a new task.
    let next = device.edit(FIRST, ITEM, "Next").await;
    device.runner.state.send_in_background();
    until_sent(&device).await;
    assert_eq!(cloud.take_uploads(), [next]);
}

/// The task behind the DAV handlers repeats a pass by the same rule: once for a new key,
/// and not at all for a server that refuses every new token.
#[tokio::test]
async fn background_sending_repeats_only_what_can_go_on() {
    let cloud = Cloud::start();
    let device = cloud.device();
    device.register(FIRST, 1).await;
    let edit = device.edit(FIRST, ITEM, "Local").await;
    let (runner, runtime) = (device.runner.clone(), tokio::runtime::Handle::current());
    cloud.state().during_next_read = Some(Box::new(move || {
        blocking(&runtime, async {
            let id = FIRST.to_string();
            let key = space_key(2);
            runner.register_collection_key_epoch(id, 2, key).await;
        });
    }));
    device.runner.state.send_in_background();
    until_sent(&device).await;
    assert_eq!(cloud.take_uploads(), [edit]);
    until_idle(&device).await;

    device.register(SECOND, 1).await;
    device.sync_fully(NOW).await;
    let first = device.edit(FIRST, ITEM, "First").await;
    let second = device.edit(SECOND, ITEM, "Second").await;
    cloud.take_uploads();
    cloud.allow_refresh();
    // The new token fails with the first edit and is refused with the second.
    let uses = AtomicUsize::new(0);
    cloud.state().every_write = Some(Arc::new(move || {
        match uses.fetch_add(1, Ordering::SeqCst) % 3 {
            1 => Reply::kamori_error(500, "broken"),
            _ => Reply::kamori_error(401, "unauthenticated"),
        }
    }));
    device.runner.state.send_in_background();
    until_idle(&device).await;
    assert_eq!(cloud.take_uploads(), [first, first, second]);
    assert_eq!(cloud.server.count("/auth/refresh"), 1);
    assert_eq!(device.queued(), [first, second]);
    device.remove();
}

async fn until_idle(device: &Device) {
    soon(async {
        while *device.runner.state.dav.background.lock().unwrap() != BackgroundSending::Idle {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn runner_without_an_access_token_serves_dav_offline() {
    let path = std::env::temp_dir().join(format!("kamori-sync-{}.sqlite3", Uuid::new_v4()));
    let mut config =
        tokenless(path.clone(), "http://127.0.0.1:1", Some("T0")).with_dav_credentials("u", "p");
    config.bind_addr = "127.0.0.1:0".parse().unwrap();
    let runner = LocalBridgeRunner::new(config).unwrap();
    runner.start().await.unwrap();
    let address = runner.local_addr().await.unwrap();
    let device = Device { runner, path };
    device.register(FIRST, 1).await;
    let dav = DavClient {
        http: reqwest::Client::new(),
        collection: format!("http://{address}/caldav/{FIRST}"),
    };
    assert_eq!(dav.put("offline", "Saved offline").await.status(), 201);
    assert_eq!(device.titles(FIRST).await, ["Saved offline"]);
    assert_eq!(device.queued().len(), 1);
    device.remove();
}

#[tokio::test]
async fn rotated_dav_password_is_the_only_one_the_listener_accepts() {
    let cloud = Cloud::start();
    let (device, dav) = DavClient::start(&cloud).await;
    let status = |password: &'static str| {
        let request = dav
            .http
            .get(&dav.collection)
            .basic_auth("u", Some(password));
        async move { soon(request.send()).await.unwrap().status() }
    };
    assert_ne!(status("p").await, 401);
    device.runner.set_dav_credentials("u".into(), "q".into());
    assert_eq!(status("p").await, 401);
    assert_ne!(status("q").await, 401);
    device.remove();
}
