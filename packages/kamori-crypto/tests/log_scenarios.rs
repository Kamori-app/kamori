//! The scenarios of log-scenarios.json beyond their own order (document 2a
//! «Порядок и причинная история»): the client gives the same result in any
//! order of arrival, the server refuses what the client stops, and the client
//! accepts what the server accepts.
#![cfg(feature = "vectors")]

use std::{fs, path::PathBuf};

use kamori_crypto::v2::log::entry;
use kamori_crypto::v2::vectors::{run_client_steps, run_server_steps};
use serde_json::{Map, Value, json};

/// A case: its id, input and expected `ok`.
type Scenario = (String, Map<String, Value>, Map<String, Value>);

fn scenarios() -> Vec<Scenario> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2/log-scenarios.json");
    let file: Value =
        serde_json::from_slice(&fs::read(path).expect("log-scenarios.json")).expect("a JSON file");
    file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|case| {
            (
                case["id"].as_str().expect("id").to_owned(),
                case["input"].as_object().expect("input").clone(),
                case["expect"]["ok"].as_object().expect("ok").clone(),
            )
        })
        .collect()
}

/// A xorshift with the case's number as seed: no `rand` needed.
fn shuffled(n: usize, seed: u64) -> Vec<usize> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        order.swap(i, (state % (i as u64 + 1)) as usize);
    }
    order
}

/// The orders a case runs in: given, reversed and eight shuffled, events kept
/// at the end.
fn orders(input: &Map<String, Value>, seed: u64) -> Vec<Vec<usize>> {
    let steps = input["steps"].as_array().expect("steps");
    let (entries, events): (Vec<usize>, Vec<usize>) =
        (0..steps.len()).partition(|&k| steps[k].get("event").is_none());
    let with_events = |mut order: Vec<usize>| {
        order.extend(&events);
        order
    };
    let mut all = vec![with_events(entries.clone())];
    all.push(with_events(entries.iter().rev().copied().collect()));
    for round in 0..8 {
        let picks = shuffled(entries.len(), seed * 16 + round);
        all.push(with_events(picks.iter().map(|&i| entries[i]).collect()));
    }
    all
}

#[test]
fn client_permutations() {
    for (n, (id, input, expect)) in scenarios().into_iter().enumerate() {
        let Some(name) = id.strip_suffix("/client") else {
            continue;
        };
        let sensitive = input["order_sensitive"].as_bool().expect("order_sensitive");
        let want = &expect["final"];
        for (k, order) in orders(&input, n as u64).into_iter().enumerate() {
            let got = run_client_steps(&input, &order).expect("a scenario");
            let got = &got["final"];
            let what = format!("{name}, order {k}: {order:?}");
            assert_eq!(got["health"], want["health"], "{what}");
            assert_eq!(got["pins"], want["pins"], "{what}");
            assert_eq!(got["states"], want["states"], "{what}");
            if !sensitive {
                assert_eq!(got["outcomes"], want["outcomes"], "{what}");
            }
        }
    }
}

/// What each step of the client did, entry by entry: the entries it refused
/// (the step's own entry or an earlier one), and the entries that still waited
/// when the space became withheld.
fn client_blames(input: &Map<String, Value>) -> Vec<Vec<String>> {
    let n = input["steps"].as_array().expect("steps").len();
    let mut blames = Vec::with_capacity(n);
    let mut before = Map::new();
    let mut health = json!("ok");
    for k in 0..n {
        let order: Vec<usize> = (0..=k).collect();
        let mut prefix = input.clone();
        prefix["steps"] = Value::Array(input["steps"].as_array().unwrap()[..=k].to_vec());
        let got = run_client_steps(&prefix, &order).expect("a scenario");
        let outcomes = got["final"]["outcomes"]
            .as_object()
            .expect("outcomes")
            .clone();
        let now = got["final"]["health"].clone();
        let mut blamed = Vec::new();
        for (hash, outcome) in &outcomes {
            let o = outcome.as_str().unwrap_or("");
            let was = before.get(hash).and_then(Value::as_str).unwrap_or("");
            if o.starts_with("rejected") && !was.starts_with("rejected") {
                blamed.push(hash.clone());
            }
            if now == json!("withheld") && health != now && o == "waiting" {
                blamed.push(hash.clone());
            }
        }
        before = outcomes;
        health = now;
        blames.push(blamed);
    }
    blames
}

/// The entry hash of each entry step.
fn step_hashes(input: &Map<String, Value>) -> Vec<Option<String>> {
    input["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|step| {
            let body = step.get("entry")?["body"].as_str().expect("body");
            let body = hex::decode(body).expect("hex");
            Some(hex::encode(entry::entry_hash(&body)))
        })
        .collect()
}

#[test]
fn server_rejects_what_client_stops() {
    for (id, input, _) in scenarios() {
        let Some(name) = id.strip_suffix("/server") else {
            continue;
        };
        if input["profile"] != "cloud" {
            continue;
        }
        let answers = run_server_steps(&input).expect("a scenario");
        let hashes = step_hashes(&input);
        for (k, blamed) in client_blames(&input).into_iter().enumerate() {
            // Every entry the client refused, or found withheld, the server
            // did not take.
            for hash in blamed {
                let step = hashes
                    .iter()
                    .position(|h| h.as_deref() == Some(hash.as_str()))
                    .unwrap_or_else(|| panic!("{name}, step {k}: {hash} is no entry step"));
                assert_ne!(answers[step], json!("accepted"), "{name}, step {k}: {hash}");
            }
        }
    }
}

#[test]
fn client_accepts_what_server_accepts() {
    for (id, input, _) in scenarios() {
        let Some(name) = id.strip_suffix("/server") else {
            continue;
        };
        if input["profile"] != "cloud" {
            continue;
        }
        let answers = run_server_steps(&input).expect("a scenario");
        let steps = input["steps"].as_array().expect("steps");
        // What the server took, with the events and evidence kept in place.
        let kept: Vec<Value> = steps
            .iter()
            .zip(answers.as_array().expect("answers"))
            .filter(|(s, a)| *a == "accepted" || s.get("entry").is_none())
            .map(|(s, _)| s.clone())
            .collect();
        let mut accepted = input.clone();
        accepted["steps"] = Value::Array(kept.clone());
        let order: Vec<usize> = (0..kept.len()).collect();
        let got = run_client_steps(&accepted, &order).expect("a scenario");
        assert_eq!(got["final"]["health"], json!("ok"), "{name}");
        for (hash, outcome) in got["final"]["outcomes"].as_object().expect("outcomes") {
            assert_eq!(outcome, &json!("applied"), "{name}: {hash}");
        }
    }
}
