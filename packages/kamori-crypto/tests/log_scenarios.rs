//! The scenarios of log-scenarios.json and keys-scenarios.json beyond their
//! own order (document 2a «Порядок и причинная история»): the client gives
//! the same result in any order of arrival, the server refuses what the client
//! stops, and the client accepts what the server accepts.
#![cfg(feature = "vectors")]

use std::{fs, path::PathBuf};

use kamori_crypto::v2::log::entry;
use kamori_crypto::v2::log::pins::Pins;
use kamori_crypto::v2::vectors::{run_client_calls, run_client_steps, run_server_steps};
use serde_json::{Map, Value, json};

/// A case: its id, input and expected `ok`.
type Scenario = (String, Map<String, Value>, Map<String, Value>);

fn scenarios() -> Vec<Scenario> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/v2");
    let files = ["log-scenarios.json", "keys-scenarios.json"].map(|name| -> Value {
        serde_json::from_slice(&fs::read(dir.join(name)).expect(name)).expect("a JSON file")
    });
    files
        .iter()
        .flat_map(|file| file["cases"].as_array().expect("cases"))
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

/// The manifests of a cloud case, by hash, up to the level of the last one
/// its pins hold that do not lead to that one.
fn beside_the_pins(input: &Map<String, Value>) -> Vec<String> {
    let pins = input.get("pins").and_then(Value::as_str);
    let pins = pins.filter(|_| input["profile"] == "cloud");
    let Some(pins) = pins.map(|h| Pins::parse(&hex::decode(h).expect("hex")).expect("pins")) else {
        return vec![];
    };
    // Level, own hash and the one before.
    let mut manifests: Vec<(u64, [u8; 32], [u8; 32])> = Vec::new();
    for step in input["steps"].as_array().expect("steps") {
        let Some(body) = step.get("entry").and_then(|e| e["body"].as_str()) else {
            continue;
        };
        let body = hex::decode(body).expect("hex");
        // One case sends bytes that are no entry.
        if let Ok(entry) = entry::LogEntry::parse(&body)
            && let entry::Section::Manifest(m) = &entry.section
        {
            let hash = entry::entry_hash(&body);
            manifests.push((m.manifest_seq, hash, m.prev_manifest_hash));
        }
    }
    let last = pins.manifests.iter().max_by_key(|(seq, _)| *seq);
    let (level, last) = *last.expect("the genesis");
    let mut line = vec![pins.trusted_genesis, last];
    while let Some(m) = manifests.iter().find(|m| m.1 == line[line.len() - 1]) {
        line.push(m.2);
    }
    manifests.retain(|(seq, hash, _)| *seq <= level && !line.contains(hash));
    manifests.iter().map(|m| hex::encode(m.1)).collect()
}

/// No manifest of `beside` is applied in `state` or gives an epoch, whatever
/// came first.
fn nothing_beside_acts(state: &Value, beside: &[String], what: &str) {
    for epoch in state["epochs"].as_array().expect("epochs") {
        let manifest = epoch["manifest"].as_str().expect("manifest");
        assert!(!beside.iter().any(|h| h == manifest), "{what}: {epoch}");
    }
    for hash in beside {
        assert_ne!(state["outcomes"][hash], "applied", "{what}: {hash}");
    }
}

#[test]
fn client_permutations() {
    for (n, (id, input, expect)) in scenarios().into_iter().enumerate() {
        let Some(name) = id.strip_suffix("/client") else {
            continue;
        };
        let sensitive = input["order_sensitive"].as_bool().expect("order_sensitive");
        // The own store judges its alarm only at the end of a whole read,
        // from the pins and the whole set (2b «Пересчёт против закреплений»):
        // it does not depend on arrival.
        let own = input["profile"] == "own_store";
        let want = &expect["final"];
        let beside = beside_the_pins(&input);
        for (k, order) in orders(&input, n as u64).into_iter().enumerate() {
            let got = run_client_steps(&input, &order).expect("a scenario");
            let got = &got["final"];
            let what = format!("{name}, order {k}: {order:?}");
            nothing_beside_acts(got, &beside, &what);
            // In the cloud a recount error depends on arrival by definition:
            // only a manifest that comes after a candidate was taken undoes it.
            if (own && !sensitive) || want["health"] != "integrity_error:manifest_fork" {
                assert_eq!(got["health"], want["health"], "{what}");
            }
            // With something wrong the pins stay, whatever came first.
            let health = got["health"].as_str().expect("health");
            if health == "withheld" || health.starts_with("integrity_error") {
                assert_eq!(got["pins"], input["pins"], "{what}");
            }
            // A stop keeps what it had from that place on: the outcomes, the
            // pins of what was applied before an unknown entry and the
            // checkpoints applied before a fork depend on the order then.
            if !sensitive {
                assert_eq!(got["states"], want["states"], "{what}");
                assert_eq!(got["pins"], want["pins"], "{what}");
                assert_eq!(got["outcomes"], want["outcomes"], "{what}");
                assert_eq!(got["alarm"], want["alarm"], "{what}");
                assert_eq!(got["rebase"], want["rebase"], "{what}");
                assert_eq!(got["next_genesis"], want["next_genesis"], "{what}");
                assert_eq!(got["write"], want["write"], "{what}");
                assert_eq!(got["epochs"], want["epochs"], "{what}");
                assert_eq!(got["rotation_due"], want["rotation_due"], "{what}");
            }
        }
    }
}

/// `order` cut into calls at random; in every second round up to three entry
/// steps are missing and the events come at random places.
fn calls(input: &Map<String, Value>, order: &[usize], seed: u64) -> Vec<Vec<usize>> {
    let steps = input["steps"].as_array().expect("steps");
    let picks = shuffled(64, seed);
    let mut picks = picks.iter().cycle().copied();
    let mut below = |n: usize| picks.next().expect("a pick") % n;
    let mut order = order.to_vec();
    if seed % 2 == 1 {
        let is_event = |k: &usize| steps[*k].get("event").is_some();
        let events: Vec<usize> = order.iter().copied().filter(is_event).collect();
        order.retain(|k| !is_event(k));
        for _ in 0..below(4).min(order.len()) {
            order.remove(below(order.len()));
        }
        for event in events {
            order.insert(below(order.len() + 1), event);
        }
    }
    let mut calls = Vec::new();
    let mut rest = &order[..];
    let longest = [3, 8, order.len().max(1)][below(3)];
    while !rest.is_empty() {
        let (call, after) = rest.split_at((1 + below(longest)).min(rest.len()));
        calls.push(call.to_vec());
        rest = after;
    }
    calls
}

#[test]
fn a_batch_equals_the_entries_one_by_one() {
    for (n, (id, input, _)) in scenarios().into_iter().enumerate() {
        let Some(name) = id.strip_suffix("/client") else {
            continue;
        };
        let beside = beside_the_pins(&input);
        let steps = input["steps"].as_array().expect("steps");
        for (k, order) in orders(&input, n as u64).into_iter().enumerate() {
            let calls = calls(&input, &order, (n * 16 + k) as u64);
            let one = run_client_calls(&input, &calls, false).expect("a scenario");
            let got = run_client_calls(&input, &calls, true).expect("a scenario");
            let mut pins = input.get("pins").unwrap_or(&Value::Null);
            for (at, (got, one)) in got.iter().zip(&one).enumerate() {
                let what = format!("{name}, order {k}, call {at} of {calls:?}");
                // Between two heads of the server the pins do not move.
                if calls[at].iter().all(|&k| steps[k].get("event").is_none()) {
                    assert_eq!(got["pins"], *pins, "{what}");
                }
                pins = &got["pins"];
                nothing_beside_acts(got, &beside, &what);
                for (field, want) in one.as_object().expect("a state") {
                    assert_eq!(got[field], *want, "{what}: {field}");
                }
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

/// Whether step `k` is a manifest with a fork closure. Such a closure may cut
/// entries the server took before: honestly, without `cut_stale` (2a «Состав
/// участников»).
fn closes_a_fork(input: &Map<String, Value>, k: usize) -> bool {
    let Some(body) = input["steps"][k].get("entry").map(|e| &e["body"]) else {
        return false;
    };
    let body = hex::decode(body.as_str().expect("body")).expect("hex");
    let entry = entry::LogEntry::parse(&body).expect("an entry");
    matches!(&entry.section, entry::Section::Manifest(m)
        if m.closed_chains.iter().any(|c| c.fork.is_some()))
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
        let answers = &run_server_steps(&input).expect("a scenario")["after_step"];
        let hashes = step_hashes(&input);
        for (k, blamed) in client_blames(&input).into_iter().enumerate() {
            // Every entry the client refused, or found withheld, the server
            // did not take; or the step that made the client refuse it the
            // server did not take, unless it is a fork closure, which cuts
            // what the server took before.
            for hash in blamed {
                let step = hashes
                    .iter()
                    .position(|h| h.as_deref() == Some(hash.as_str()))
                    .unwrap_or_else(|| panic!("{name}, step {k}: {hash} is no entry step"));
                if step == k || answers[step] != json!("accepted") {
                    assert_ne!(answers[step], json!("accepted"), "{name}, step {k}: {hash}");
                } else if !(answers[k] == json!("accepted") && closes_a_fork(&input, k)) {
                    assert_ne!(answers[k], json!("accepted"), "{name}, step {k}: {hash}");
                }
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
        // The client trusts its genesis from outside the log, and the server
        // takes whichever comes first: the same start, or nothing to compare.
        // Heads of an earlier session are what the client saw, not the
        // server.
        let pins = input["pins"]
            .as_str()
            .map(|h| Pins::parse(&hex::decode(h).expect("hex")).expect("pins"));
        let Some(pins) = pins.filter(|p| p.chain_heads.is_empty()) else {
            continue;
        };
        let answers = &run_server_steps(&input).expect("a scenario")["after_step"];
        let steps = input["steps"].as_array().expect("steps");
        // What the server took, with the events and evidence kept in place.
        let kept: Vec<Value> = steps
            .iter()
            .zip(answers.as_array().expect("answers"))
            .filter(|(s, a)| *a == "accepted" || s.get("entry").is_none())
            .map(|(s, _)| s.clone())
            .collect();
        let trusted = hex::encode(pins.trusted_genesis);
        if !step_hashes(&Map::from_iter([(
            "steps".to_owned(),
            Value::Array(kept.clone()),
        )]))
        .contains(&Some(trusted))
        {
            continue;
        }
        let mut accepted = input.clone();
        accepted["steps"] = Value::Array(kept.clone());
        let order: Vec<usize> = (0..kept.len()).collect();
        let got = run_client_steps(&accepted, &order).expect("a scenario");
        assert_eq!(got["final"]["health"], json!("ok"), "{name}");
        assert_eq!(got["final"]["write"], json!("open"), "{name}");
        // Only a fork closure the server took cuts entries it took.
        let fork_closed = (0..kept.len()).any(|k| closes_a_fork(&accepted, k));
        for (hash, outcome) in got["final"]["outcomes"].as_object().expect("outcomes") {
            let cut = outcome == "rejected:log_after_cut" || outcome == "returned_to_queue";
            // The server does not read the graph of a stream: an entry the
            // graph cannot place is the client's to hold.
            let unplaced = outcome == "blocked_causal_history" || outcome == "waiting";
            assert!(
                outcome == "applied" || unplaced || (fork_closed && cut),
                "{name}: {hash} {outcome}"
            );
        }
    }
}
