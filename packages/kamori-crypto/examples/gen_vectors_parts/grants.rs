//! The scenarios of `keys-scenarios.json` with a step `grant` (document 2b
//! «Выдача пакетов вне смены ключей»). What the own device sends has one code
//! here for both sides, so the server and the device that is about to send
//! agree in the order of the codes too.

use super::*;

/// The bytes of a package: of the right form with a filler, or these.
#[derive(Clone, Copy)]
enum Form {
    Fill(u8),
    Bytes(&'static str),
}
use Form::{Bytes, Fill};

/// The manifest that opened the epoch, the recipient, the package.
type Granted = ([u8; 32], PackageFor, Form);

/// Too short to name a suite, and a suite nobody knows.
const CUT: Form = Bytes("02");
const OTHER_SUITE: Form = Bytes("020002");

const UNKNOWN: &str = "log_reference_unknown";
const NOT_PERMITTED: &str = "log_author_not_permitted";
const NOT_A_RECIPIENT: &str = "key_package_recipient_mismatch";
const TOO_LONG: &str = "encoding_length_exceeded";

fn device(signer: &Signer) -> PackageFor {
    PackageFor::Device(signer.certificate_hash)
}

fn hash(s: &Signed) -> [u8; 32] {
    s.entry_ref.entry_hash
}

impl Scenario {
    /// The device `issuer` gives `packages`: the answer of the server, and of
    /// the view when that device is its own.
    fn grant(&mut self, issuer: &Signer, packages: &[Granted], answer: &str) {
        let is_own = self.own.is_some_and(|(own, _)| own == issuer.device_id());
        let own = if answer == ACCEPTED {
            "allowed"
        } else {
            answer
        };
        self.grant_beside(issuer, packages, is_own.then_some(own), answer);
    }

    /// The same, when only the device knows why not.
    fn grant_beside(
        &mut self,
        issuer: &Signer,
        packages: &[Granted],
        client: Option<&str>,
        server: &str,
    ) {
        let list = packages.iter().map(|(epoch, to, form)| {
            let mut one = match form {
                Fill(fill) => package_value(to, "fill", json!(fill)),
                Bytes(bytes) => package_value(to, "bytes", json!(bytes)),
            };
            one["epoch"] = hex_of(epoch);
            one
        });
        self.steps.push(json!({
            "grant": list.collect::<Vec<_>>(),
            "issuer": issuer.device_id().to_string(),
        }));
        self.client_after.push(json!(client));
        self.server_after.push(json!(server));
        self.names_packages = true;
        if server != ACCEPTED {
            return;
        }
        for (epoch, to, form) in packages {
            let Fill(fill) = form else {
                panic!("the server takes no such package");
            };
            let given = (issuer.device_id(), *epoch, vec![(*to, *fill)]);
            self.taken.push(given);
        }
    }
}

pub fn grant_scenario_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    cases.extend(a_new_device_is_given_every_epoch());
    cases.extend(a_grant_is_refused_by_the_first_rule_it_breaks());
    cases.extend(a_grant_to_a_device_taken_out_meanwhile());
    cases.extend(a_waiting_removal_holds_every_grant_back());
    cases.extend(a_stopped_device_gives_no_packages());
    cases.extend(a_closed_generation_takes_no_grant());
    cases.extend(own_store_waiting_removal_holds_its_device_back());
    cases
}

/// `m` adds the device `new` by the manifest after `prev`.
fn adds(w: &mut World, prev: &Signed, new: &Signer) -> Signed {
    let draft = after(w, prev, |next| {
        let segment = next.manifest_seq;
        next.members[1].devices.push(slot(new, segment));
    });
    w.log.append(&w.m, 1, draft)
}

fn second_of_m() -> Signer {
    Signer::new(0x48, [0xB2; 32], id(0x21), &["pim"])
}

/// The manifest after `prev` that takes the reader `r` out.
fn without_r(w: &World, prev: &Signed) -> Draft {
    let start = chain_start(chain(&w.r, 1));
    after(w, prev, |next| {
        next.members.remove(2);
        next.closed_chains = vec![plain_closure(chain(&w.r, 1), &start)];
    })
}

fn a_new_device_is_given_every_epoch() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = after(&w, &genesis, rotate);
    let second = w.log.append(&w.o, 1, second);
    let new = second_of_m();
    let third = adds(&mut w, &second, &new);
    let recovery = PackageFor::Recovery([0xB2; 32]);
    let (one, two) = (hash(&genesis), hash(&second));
    let mut s = Scenario::new(
        "a_new_device_is_given_every_epoch",
        "an editor adds its second device without a rotation, and once its first device has read to the server's head it gives the new one the keys of both epochs. Of an epoch and a recipient the server keeps the first package and the last one after it, each with its issuer: what an owner's device gives later, to the recovery key too, hides nothing",
        &w,
    );
    s.world_certificates
        .push(hex_of(&new.certificate.encode_body()));
    s.own(&w.m);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry_with(&second, &everyone(&second, 1), APPLIED, ACCEPTED);
    s.entry(&third, APPLIED, ACCEPTED);
    let first = [(one, device(&new), Fill(2))];
    s.grant_beside(&w.m, &first, Some(UNKNOWN), ACCEPTED);
    s.reached_server_head();
    let both = |fill| [one, two].map(|epoch| (epoch, device(&new), Fill(fill)));
    s.grant(&w.m, &both(3), ACCEPTED);
    let mut later = both(4).to_vec();
    later.push((one, recovery, Fill(5)));
    s.grant(&w.p, &later, ACCEPTED);
    s.grant(&w.m, &[(two, device(&new), Fill(6))], ACCEPTED);
    s.grant(&new, &[(two, recovery, Fill(7))], ACCEPTED);
    s.grant(&w.m, &[], ACCEPTED);
    s.cases("ok")
}

/// Each request breaks several rules: the code is the one of the first.
fn a_grant_is_refused_by_the_first_rule_it_breaks() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = without_r(&w, &genesis);
    let second = w.log.append(&w.o, 1, second);
    let epoch = hash(&genesis);
    let (own, recovery) = (device(&w.m), PackageFor::Recovery([0xB2; 32]));
    let (others, removed) = (device(&w.o), device(&w.r));
    let made_up = |n: u8| (1..=n).map(|k| ([k; 32], removed, CUT)).collect::<Vec<_>>();
    let mut s = Scenario::new(
        "a_grant_is_refused_by_the_first_rule_it_breaks",
        "in this order: the bounds of the request, an issuer that the current manifest does not name, then package by package an epoch no manifest opened, a recipient it does not name or names twice and one the issuer may not give to, and after all of them the form of each package. The device that would send the request says the same, and nothing of a refused one is kept",
        &w,
    );
    s.own(&w.m);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.reached_server_head();
    s.grant(&w.r, &made_up(65), TOO_LONG);
    s.grant(&w.r, &made_up(64), NOT_PERMITTED);
    s.grant(&w.m, &made_up(65), TOO_LONG);
    s.grant(&w.m, &made_up(64), UNKNOWN);
    // A manifest that opened no epoch.
    s.grant(&w.m, &[(hash(&second), own, Fill(1))], UNKNOWN);
    s.grant(&w.m, &[(epoch, removed, CUT)], NOT_A_RECIPIENT);
    let as_account = PackageFor::Recovery(w.m.certificate_hash);
    s.grant(&w.m, &[(epoch, as_account, CUT)], NOT_A_RECIPIENT);
    let twice = [(epoch, own, CUT), (epoch, own, Fill(1))];
    s.grant(&w.m, &twice, NOT_A_RECIPIENT);
    s.grant(&w.m, &[(epoch, others, CUT)], NOT_PERMITTED);
    // The first package that breaks a rule, whatever the next ones break.
    let (stranger, unknown) = ((epoch, removed, CUT), ([1; 32], own, CUT));
    let good = (epoch, own, Fill(1));
    s.grant(&w.m, &[good, (epoch, others, CUT), unknown], NOT_PERMITTED);
    s.grant(&w.m, &[good, stranger, unknown], NOT_A_RECIPIENT);
    s.grant(&w.m, &[good, unknown, stranger], UNKNOWN);
    // The form comes after every name.
    s.grant(&w.m, &[(epoch, own, CUT), stranger], NOT_A_RECIPIENT);
    let (short, suite) = ((epoch, own, CUT), (epoch, recovery, OTHER_SUITE));
    s.grant(&w.m, &[short, suite], "key_package_malformed");
    s.grant(&w.m, &[suite, short], "unsupported_suite");
    s.grant(&w.m, &[good], ACCEPTED);
    s.cases("ok")
}

fn a_grant_to_a_device_taken_out_meanwhile() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let new = second_of_m();
    let second = adds(&mut w, &genesis, &new);
    let third = without_r(&w, &second);
    let third = w.log.append(&w.p, 1, third);
    let epoch = hash(&genesis);
    let (added, removed) = (device(&new), device(&w.r));
    let mut s = Scenario::new(
        "a_grant_to_a_device_taken_out_meanwhile",
        "an owner's device seals a key to two devices, and another owner takes one of them out before the request comes: it is refused whole, and taken without that device, which gives nobody a package any more either",
        &w,
    );
    s.world_certificates
        .push(hex_of(&new.certificate.encode_body()));
    s.own(&w.o);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&second, APPLIED, ACCEPTED);
    s.reached_server_head();
    s.grant(&w.o, &[(epoch, removed, Fill(1))], ACCEPTED);
    s.entry(&third, APPLIED, ACCEPTED);
    let both = [(epoch, added, Fill(2)), (epoch, removed, Fill(2))];
    s.grant(&w.o, &both, NOT_A_RECIPIENT);
    s.grant(&w.o, &both[..1], ACCEPTED);
    s.grant(&w.r, &both[1..], NOT_PERMITTED);
    s.rotation_due = true;
    s.cases("ok")
}

fn a_waiting_removal_holds_every_grant_back() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let second = after(&w, &genesis, |_| {});
    let second = w.log.append(&w.p, 1, second);
    let third = without_r(&w, &second);
    let third = w.log.append(&w.p, 1, third);
    let epoch = hash(&genesis);
    let to = |who: &Signer| [(epoch, device(who), Fill(1))];
    let mut s = Scenario::new(
        "a_waiting_removal_holds_every_grant_back",
        "the device knows of a manifest that takes a member out, and the one under it is not here yet: it gives nobody a key, and once that comes, to all but the removed device. The server has not taken the removal then, and takes the package",
        &w,
    );
    s.own(&w.o);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.reached_server_head();
    s.entry(&third, WAITING, UNKNOWN);
    for who in [&w.r, &w.m] {
        s.grant_beside(&w.o, &to(who), Some("manifest_stale"), ACCEPTED);
    }
    s.entry(&second, APPLIED, ACCEPTED);
    s.entry(&third, APPLIED, ACCEPTED);
    s.grant(&w.o, &to(&w.r), NOT_A_RECIPIENT);
    s.grant(&w.o, &to(&w.m), ACCEPTED);
    s.rotation_due = true;
    s.cases("ok")
}

fn a_stopped_device_gives_no_packages() -> Vec<Value> {
    let mut w = World::new();
    let genesis = w.genesis();
    let fork = [0x8030, 0x8031].map(|op| w.log.sign(&w.m, 1, op_draft(hash(&genesis), op)));
    let to = [(hash(&genesis), device(&w.p), Fill(1))];
    let mut s = Scenario::new(
        "a_stopped_device_gives_no_packages",
        "a fork stops the space for the device that sees it: it gives no keys, not even as an owner's. The server refused the second entry and has nothing against the package",
        &w,
    );
    s.order_sensitive = true;
    s.own(&w.o);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&fork[0], APPLIED, ACCEPTED);
    s.entry(&fork[1], WAITING, "log_chain_mismatch");
    s.reached_server_head();
    s.grant_beside(&w.o, &to, Some(NOT_PERMITTED), ACCEPTED);
    s.cases("integrity_error:log_fork")
}

fn a_closed_generation_takes_no_grant() -> Vec<Value> {
    let (w, genesis, m1, point, close, _) = closed_generation();
    let next = next_genesis_of(&w, &close, &w.o, 2, 0x9E5);
    let to = [(hash(&genesis), device(&w.m), Fill(1))];
    let made_up: Vec<Granted> = (1..=65).map(|k| ([k; 32], to[0].1, CUT)).collect();
    let mut s = Scenario::new(
        "a_closed_generation_takes_no_grant",
        "the keys of a generation are given before its close: after it the server and the device refuse any request that keeps to its bounds, whoever sends it and whatever it names",
        &w,
    );
    s.own(&w.o);
    s.entry(&genesis, APPLIED, ACCEPTED);
    s.entry(&m1, APPLIED, ACCEPTED);
    s.reached_server_head();
    s.grant(&w.o, &to, ACCEPTED);
    s.entry_in(&point, APPLIED, ACCEPTED, 1);
    s.entry_in(&close, APPLIED, ACCEPTED, 1);
    s.next_genesis(&next, ACCEPTED, 1);
    s.states.insert("1".into(), state_hash(&point));
    s.next_genesis = Some(hash(&next));
    let closed = "generation_closed";
    s.grant(&w.o, &to, closed);
    s.grant(&w.o, &made_up[1..], closed);
    s.grant(&w.o, &made_up, TOO_LONG);
    // No device of this space.
    s.grant(&second_of_m(), &made_up[1..], closed);
    s.cases("ok")
}

fn own_store_waiting_removal_holds_its_device_back() -> Vec<Value> {
    let (mut w, b, c) = own_world();
    let genesis = w.genesis();
    let second = after(&w, &genesis, |_| {});
    let second = w.log.append(&b, 1, second);
    let start = chain_start(chain(&c, 1));
    let third = after(&w, &second, |next| {
        next.members[0].devices.remove(2);
        next.closed_chains = vec![plain_closure(chain(&c, 1), &start)];
    });
    let third = w.log.append(&b, 1, third);
    let epoch = hash(&genesis);
    let to = |who: &Signer| [(epoch, device(who), Fill(1))];
    let mut s = own_scenario(
        "own_store_waiting_removal_holds_its_device_back",
        "a manifest takes a device out, and the file of the one under it has not come: that may take weeks, so only the device it takes out is refused a key meanwhile, and the others get theirs",
        &w,
        &[&b, &c],
    );
    s.own(&w.o);
    s.entry(&genesis, APPLIED, NOT_SENT);
    s.reached_server_head();
    s.grant_beside(&w.o, &to(&c), Some("allowed"), NOT_SENT);
    s.entry(&third, WAITING, NOT_SENT);
    s.reached_server_head();
    s.grant_beside(&w.o, &to(&c), Some("manifest_stale"), NOT_SENT);
    s.grant_beside(&w.o, &to(&b), Some("allowed"), NOT_SENT);
    s.entry(&second, APPLIED, NOT_SENT);
    s.settle(&third, APPLIED);
    s.reached_server_head();
    s.grant_beside(&w.o, &to(&c), Some(NOT_A_RECIPIENT), NOT_SENT);
    s.grant_beside(&w.o, &to(&b), Some("allowed"), NOT_SENT);
    s.cases("ok")
}
