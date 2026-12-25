//! The server cases of the scenario vectors through PostgreSQL: each request
//! takes the lock, raises the space from its rows and leaves rows for the next.
//!
//! The cases know the length and the hash of a ciphertext, not its bytes, and
//! have devices that no manifest names, so they go past the routes and past the
//! admission.

use std::collections::{BTreeMap, HashMap};

use kamori_crypto::v2::{
    identity::DeviceCertificate,
    key_package::PackageFor,
    log::{entry::LogEntry, manifest::ManifestSection},
};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    append::{self, Answer, Batch, Signed, Uploaded},
    packages::{self, Given},
    store::{self, FIRST, LAST, TO_DEVICE},
    test_support::{TestDatabase, sealed},
};

type Object = Map<String, Value>;

fn object(value: &Value) -> &Object {
    value.as_object().expect("an object")
}

fn list(value: &Value) -> &[Value] {
    value.as_array().expect("a list")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a text")
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).expect("hex")
}

fn hash(value: &Value) -> [u8; 32] {
    bytes(value).try_into().expect("a hash")
}

fn uuid(value: &Value) -> Uuid {
    text(value).parse().expect("a UUID")
}

fn signed(value: &Value) -> Signed {
    Signed {
        body: bytes(&value["body"]),
        signature: bytes(&value["signature"]),
    }
}

fn recipient(package: &Object) -> PackageFor {
    match package.get("device") {
        Some(device) => PackageFor::Device(hash(device)),
        None => PackageFor::Recovery(hash(&package["recovery"])),
    }
}

fn filled(package: &Object) -> Vec<u8> {
    let fill = package["fill"].as_u64().expect("a filler");
    sealed(fill.try_into().expect("a byte"))
}

/// The packages a step with an entry adds to its request: the ones it names, or
/// one for each recipient of the epoch that the entry opens.
fn packages_of(step: &Object, body: &[u8]) -> Vec<(PackageFor, Vec<u8>)> {
    if let Some(named) = step.get("packages") {
        let named = list(named).iter().map(object);
        return named.map(|p| (recipient(p), filled(p))).collect();
    }
    let entry = LogEntry::parse(body).ok();
    let opened = entry.as_ref().and_then(LogEntry::opens_epoch);
    let all = opened.into_iter().flat_map(ManifestSection::recipients);
    all.map(|to| (to, sealed(0))).collect()
}

fn given(package: &Value) -> Given {
    let package = object(package);
    let bytes = match package.get("bytes") {
        // Of a wrong form in some cases.
        Some(as_is) => bytes(as_is),
        None => filled(package),
    };
    (hash(&package["epoch"]), recipient(package), bytes)
}

/// Why the stand does not run a case: it has spaces of the cloud alone, in their
/// first generation and under the limits of the service.
fn left_out(id: &str, input: &Object) -> Option<&'static str> {
    let given = |name: &str| input.get(name).is_some_and(|value| !value.is_null());
    if text(&input["profile"]) != "cloud" {
        return Some("an own store");
    }
    if given("base") {
        return Some("a generation with a base");
    }
    if given("state_limit") {
        return Some("a limit of the state");
    }
    let mut steps = list(&input["steps"]).iter();
    if steps.any(|step| step.get("next_genesis").is_some()) {
        return Some("the next generation");
    }
    // The core refuses both entries of the pair, the server ends at the first.
    (id == "generation_close_without_genesis_refused_cloud/server").then_some("two refusals")
}

/// Stores the certificates of a case. It has their bodies alone, and accepting an
/// entry reads neither the signature nor the identity.
async fn publish(pool: &PgPool, certificates: &[Value]) {
    for body in certificates.iter().map(bytes) {
        let certificate = DeviceCertificate::from_verified(&body).expect("a certificate");
        sqlx::query("INSERT INTO log_v2.certificates VALUES ($1, $2, '') ON CONFLICT DO NOTHING")
            .bind(&certificate.hash()[..])
            .bind(body)
            .execute(pool)
            .await
            .expect("store the certificate");
    }
}

/// What the steps of `input` are answered, as `after_step` of the vectors.
async fn answers_to(pool: &PgPool, input: &Object) -> Vec<String> {
    let space_id = uuid(&input["space_id"]);
    let ciphertexts: Vec<([u8; 32], u64)> = list(&input["ciphertexts"])
        .iter()
        .map(|c| (hash(&c["sha256"]), c["len"].as_u64().expect("a length")))
        .collect();
    let steps = list(&input["steps"]);
    let mut after = vec!["not_sent".to_owned(); steps.len()];
    let mut evidence = vec![];
    let mut at = 0;
    while at < steps.len() {
        let step = object(&steps[at]);
        let first = at;
        at += 1;
        if let Some(proof) = step.get("evidence") {
            evidence.push(signed(proof));
            continue;
        }
        if let Some(granted) = step.get("grant") {
            let given: Vec<Given> = list(granted).iter().map(given).collect();
            let mut tx = pool.begin().await.unwrap();
            store::lock(&mut tx, space_id).await.unwrap();
            let answer = packages::granted(tx, space_id, uuid(&step["issuer"]), &given).await;
            after[first] = match answer.expect("the grant") {
                Ok(()) => "accepted".to_owned(),
                Err(code) => code.as_str().to_owned(),
            };
            continue;
        }
        if step.contains_key("event") {
            continue;
        }
        // Steps with one `batch`, one after another, are one request.
        let batch = step.get("batch");
        while batch.is_some() && steps.get(at).is_some_and(|next| next.get("batch") == batch) {
            at += 1;
        }
        let mut request = Batch {
            entries: vec![],
            evidence: std::mem::take(&mut evidence),
            packages: vec![],
        };
        for step in steps[first..at].iter().map(object) {
            let entry = signed(&step["entry"]);
            request.packages.extend(packages_of(step, &entry.body));
            request.entries.push(entry);
        }
        let mut tx = pool.begin().await.unwrap();
        store::lock(&mut tx, space_id).await.unwrap();
        let answers = append::answers(tx, space_id, request, Uploaded::claimed(&ciphertexts)).await;
        for (answer, after) in answers.expect("the append").iter().zip(&mut after[first..]) {
            *after = match answer {
                Answer::Accepted { .. } => "accepted".to_owned(),
                Answer::Refused(code) => code.as_str().to_owned(),
            };
        }
    }
    after
}

/// A package: its epoch, kind, recipient, slot, issuer and bytes.
type PackageRow = (Vec<u8>, i16, Vec<u8>, i16, Uuid, Vec<u8>);

/// The packages of the space as the vectors list them: for each epoch and
/// recipient the first one and the last, with who gave them.
async fn held(pool: &PgPool, space_id: Uuid) -> Vec<Value> {
    let rows: Vec<PackageRow> = sqlx::query_as(
        "SELECT epoch_manifest, to_kind, to_hash, slot, issuer, package \
         FROM log_v2.packages WHERE space_id = $1",
    )
    .bind(space_id)
    .fetch_all(pool)
    .await
    .unwrap();
    let mut slots: HashMap<_, BTreeMap<i16, (Uuid, Vec<u8>)>> = HashMap::new();
    for (epoch, kind, to, slot, issuer, package) in rows {
        let pair = slots.entry((epoch, kind, to)).or_default();
        pair.insert(slot, (issuer, package));
    }
    let pairs = slots.into_iter().map(|((epoch, kind, to), given)| {
        // `null` for bytes that are not the ones sent.
        let fill = |package: &Vec<u8>| Some(package[3]).filter(|fill| sealed(*fill) == *package);
        let fills: Vec<_> = given.values().map(|(_, package)| fill(package)).collect();
        let name = if kind == TO_DEVICE {
            "device"
        } else {
            "recovery"
        };
        let mut pair = json!({
            "epoch": hex::encode(epoch),
            "issuer": given[&FIRST].0.to_string(),
            name: hex::encode(to),
            "fills": fills,
        });
        if let Some((issuer, _)) = given.get(&LAST) {
            pair["last_issuer"] = issuer.to_string().into();
        }
        pair
    });
    pairs.collect()
}

/// The rows have no order of their own.
fn sorted(mut packages: Vec<Value>) -> Vec<Value> {
    packages.sort_by_cached_key(Value::to_string);
    packages
}

#[tokio::test]
async fn the_server_vectors_pass_through_postgres() {
    let database = TestDatabase::create().await;
    let pool = &database.pool;
    let (mut passed, mut skipped) = (0, BTreeMap::<&str, usize>::new());
    let mut failed = vec![];
    for name in ["log-scenarios.json", "keys-scenarios.json"] {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packages/kamori-crypto/vectors/v2/"
        );
        let file = std::fs::read(format!("{path}{name}")).expect("a vector file");
        let file: Value = serde_json::from_slice(&file).expect("a JSON file");
        for case in list(&file["cases"]) {
            let id = text(&case["id"]);
            if !id.ends_with("/server") {
                continue;
            }
            let input = object(&case["input"]);
            if let Some(why) = left_out(id, input) {
                *skipped.entry(why).or_default() += 1;
                continue;
            }
            // What the schema has for every space of the stand.
            assert_eq!(input["log_generation"], 1, "{id}");
            assert_eq!(hash(&input["anchor"]), store::ZEROS, "{id}");
            // A certificate that another case left would be known in this one.
            sqlx::raw_sql("TRUNCATE log_v2.spaces, log_v2.certificates, log_v2.identities CASCADE")
                .execute(pool)
                .await
                .unwrap();
            publish(pool, list(&input["certificates"])).await;

            let after = json!(answers_to(pool, input).await);
            // The rows of the last request are read by nobody else.
            let mut tx = pool.begin().await.unwrap();
            store::load(&mut tx, uuid(&input["space_id"]))
                .await
                .expect(id);
            tx.rollback().await.unwrap();
            let expect = object(&case["expect"]["ok"]);
            let mut differs = vec![];
            if after != expect["after_step"] {
                differs.push(format!("{after} for {}", expect["after_step"]));
            }
            // Only a case with packages of its own says what is held.
            if let Some(expected) = expect.get("packages") {
                let held = sorted(held(pool, uuid(&input["space_id"])).await);
                let expected = sorted(list(expected).to_vec());
                if held != expected {
                    differs.push(format!("{held:?} for {expected:?}"));
                }
            }
            match differs.is_empty() {
                true => passed += 1,
                false => failed.push(format!("{id}: {}", differs.join("; "))),
            }
        }
    }
    assert!(failed.is_empty(), "{passed} passed, not {failed:#?}");
    // A new case passes or is left out for a reason of the list.
    let expected = [
        ("a generation with a base", 9),
        ("a limit of the state", 1),
        ("an own store", 70),
        ("the next generation", 17),
        ("two refusals", 1),
    ];
    assert!(
        skipped.iter().map(|(why, n)| (*why, *n)).eq(expected),
        "{skipped:?}"
    );
    assert_eq!(passed, 94);
    database.close().await;
}
