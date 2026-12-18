use crate::*;

#[tokio::test]
async fn conditional_http_conflict_edits_and_deletes_replay_in_the_original_stream() {
    let space = Uuid::new_v4();
    let stream = Uuid::new_v4();
    let db = std::env::temp_dir().join(format!("kamori-conflict-{}.sqlite3", Uuid::new_v4()));
    let config = LocalBridgeConfig::new(db.clone(), "http://127.0.0.1:9", "offline")
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_dav_credentials("dav", "synthetic")
        .with_device_identity(LocalDeviceIdentity {
            device_id: Uuid::new_v4(),
            signing_private_key: [7; 32],
        });
    let runner = LocalBridgeRunner::new(config.clone()).unwrap();
    runner
        .register_collection_key_epoch(space.to_string(), 1, [11; 32])
        .await;
    let root = runner
        .upsert_pim_item(
            space,
            stream,
            PimResourceKind::Task,
            BTreeMap::from([("title".into(), PimValue::Text("Root".into()))]),
        )
        .await
        .unwrap();
    let mut history = runner.state.cache.list_queued_operations().unwrap();
    for title in ["Branch A", "Branch B"] {
        let operation = PimOperationV1::Upsert(PimUpsertV1 {
            schema_version: 1,
            resource_kind: PimResourceKind::Task,
            resource_id: stream,
            dependencies: vec![root],
            fields: BTreeMap::from([("title".into(), PimValue::Text(title.into()))]),
            raw_projection: Vec::new(),
        });
        let envelope = OperationEnvelopeV1::seal_xchacha(
            OperationSealContext {
                space_id: space,
                stream_id: stream,
                client_op_id: Uuid::new_v4(),
                author_device_id: config.device_identity.as_ref().unwrap().device_id,
                key_epoch: 1,
                envelope_kind: EnvelopeKind::Operation,
            },
            &operation.encode().unwrap(),
            &[11; 32],
            &SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap();
        runner
            .state
            .cache
            .write(|tx| apply::apply_operation(tx, space, 1, &envelope, operation))
            .unwrap();
        history.push(envelope);
    }
    runner.start().await.unwrap();
    let resources = runner
        .list_cached_resources(space, DavResourceKind::Calendar)
        .await
        .unwrap();
    assert_eq!(resources.len(), 2);
    let conflict = resources
        .iter()
        .find(|r| r.resource_id != format!("{stream}.ics"))
        .unwrap();
    let original_head = runner
        .state
        .cache
        .read(|conn| cache::load_resource_head(conn, &space.to_string(), &conflict.resource_id))
        .unwrap()
        .unwrap();
    let path = format!(
        "http://{}/caldav/{}/{}",
        runner.local_addr().await.unwrap(),
        space,
        conflict.resource_id
    );
    let client = reqwest::Client::new();
    let get = client
        .get(&path)
        .basic_auth("dav", Some("synthetic"))
        .send()
        .await
        .unwrap();
    let etag = get.headers()["etag"].to_str().unwrap().to_owned();
    let edited = conflict.payload.replace("Branch", "Edited");
    let put = client
        .put(&path)
        .basic_auth("dav", Some("synthetic"))
        .header("if-match", &etag)
        .body(edited.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), reqwest::StatusCode::NO_CONTENT);
    let next_etag = put.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(
        client
            .get(&path)
            .basic_auth("dav", Some("synthetic"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        edited
    );
    let queued = runner.state.cache.list_queued_operations().unwrap();
    let child = queued.last().unwrap();
    assert_eq!(child.stream_id, stream);
    let PimOperationV1::Upsert(upsert) =
        PimOperationV1::decode(&child.open(&[11; 32]).unwrap()).unwrap()
    else {
        panic!("upsert")
    };
    assert_eq!(upsert.dependencies, vec![original_head]);
    history.push(child.clone());
    let delete = client
        .delete(&path)
        .basic_auth("dav", Some("synthetic"))
        .header("if-match", next_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        client
            .get(&path)
            .basic_auth("dav", Some("synthetic"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::NOT_FOUND
    );
    let tombstone = runner
        .state
        .cache
        .list_queued_operations()
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(tombstone.stream_id, stream);
    let PimOperationV1::Delete(value) =
        PimOperationV1::decode(&tombstone.open(&[11; 32]).unwrap()).unwrap()
    else {
        panic!("delete")
    };
    assert_eq!(value.resource_kind, PimResourceKind::Task);
    assert_eq!(value.dependencies, vec![child.client_op_id]);
    history.push(tombstone);
    runner.stop().await.unwrap();
    let mut replica_config = config;
    let replica_db =
        std::env::temp_dir().join(format!("kamori-replica-{}.sqlite3", Uuid::new_v4()));
    replica_config.sqlite_path = replica_db.clone();
    let replica = LocalBridgeRunner::new(replica_config).unwrap();
    for (index, envelope) in history.iter().enumerate() {
        for _ in 0..2 {
            replica
                .state
                .cache
                .write(|tx| {
                    let operation = PimOperationV1::decode(&envelope.open(&[11; 32])?)?;
                    apply::apply_operation(tx, space, index as u64 + 1, envelope, operation)
                })
                .unwrap();
        }
    }
    let remaining = runner
        .list_cached_resources(space, DavResourceKind::Calendar)
        .await
        .unwrap();
    let replayed = replica
        .list_cached_resources(space, DavResourceKind::Calendar)
        .await
        .unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].payload, remaining[0].payload);
    assert_eq!(replayed[0].resource_id, remaining[0].resource_id);
    assert!(
        replica
            .quarantined_stream_ids(space, u64::MAX)
            .await
            .unwrap()
            .is_empty()
    );
    for path in [db, replica_db] {
        let _ = std::fs::remove_file(path);
    }
}
