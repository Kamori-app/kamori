//! The scenarios of log-scenarios.json beyond their own order (document 2a
//! «Порядок и причинная история»): the client gives the same result in any
//! order of arrival, the server refuses what the client stops, and the client
//! accepts what the server accepts.
#![cfg(feature = "vectors")]

use std::{fs, path::PathBuf};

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

/// The steps after which the client refused an entry or the space got worse.
fn client_stops(input: &Map<String, Value>) -> Vec<bool> {
    let n = input["steps"].as_array().expect("steps").len();
    let mut stops = Vec::with_capacity(n);
    let mut health = json!("ok");
    for k in 0..n {
        let order: Vec<usize> = (0..=k).collect();
        let mut prefix = input.clone();
        prefix["steps"] = Value::Array(input["steps"].as_array().unwrap()[..=k].to_vec());
        let got = run_client_steps(&prefix, &order).expect("a scenario");
        let refused = got["after_step"][k]
            .as_str()
            .is_some_and(|o| o.starts_with("rejected"));
        let now = got["final"]["health"].clone();
        let worse = now != health && now != json!("ok");
        health = now;
        stops.push(refused || worse);
    }
    stops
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
        let steps = input["steps"].as_array().expect("steps");
        for (k, stops) in client_stops(&input).into_iter().enumerate() {
            // An event is nothing the server could refuse: the entry that
            // made it stop is.
            if stops && steps[k].get("entry").is_some() {
                assert_ne!(answers[k], json!("accepted"), "{name}, step {k}");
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
        let kept: Vec<Value> = steps
            .iter()
            .zip(answers.as_array().expect("answers"))
            .filter(|(_, a)| *a == "accepted")
            .map(|(s, _)| s.clone())
            .collect();
        let mut accepted = input.clone();
        accepted["steps"] = Value::Array(kept.clone());
        let order: Vec<usize> = (0..kept.len()).collect();
        let got = run_client_steps(&accepted, &order).expect("a scenario");
        assert_eq!(got["final"]["health"], json!("ok"), "{name}");
        for (hash, outcome) in got["final"]["outcomes"].as_object().expect("outcomes") {
            assert!(
                !outcome.as_str().unwrap_or("").starts_with("rejected"),
                "{name}: {hash} {outcome}"
            );
        }
    }
}
