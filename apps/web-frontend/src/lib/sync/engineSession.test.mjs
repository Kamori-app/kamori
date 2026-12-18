import { describe, expect, test } from "bun:test";

import { EDIT_SETTLE_MS, currentEngine, nextEngineLifetime, setCurrentEngine, signOutEngine, trackEdit } from "./engineSession.ts";

describe("the engine client of this page", () => {
  test("each unlock lifetime gets a new number", () => {
    const first = nextEngineLifetime();
    expect(Number.isSafeInteger(first)).toBe(true);
    expect(nextEngineLifetime()).toBe(first + 1);
  });

  test("signing out signs the engine out once and forgets it", async () => {
    const signedOut = [];
    const client = { signOut: async () => signedOut.push("signOut") };
    setCurrentEngine(client);
    await signOutEngine();
    await signOutEngine();
    expect(signedOut).toEqual(["signOut"]);
    expect(currentEngine()).toBe(null);
  });

  test("a page without an engine signs out all the same", async () => {
    setCurrentEngine(null);
    await signOutEngine();
    expect(currentEngine()).toBe(null);
  });

  test("a_page_without_an_engine_tells_the_accounts_tabs_to_sign_out", async () => {
    setCurrentEngine(null);
    const posted = [];
    const open = (name) => ({
      postMessage: (message) => posted.push([name, message]),
      addEventListener() {},
      close() {},
    });
    await signOutEngine("c".repeat(64), open);
    expect(posted).toEqual([[
      `kamori-web-engine:${"c".repeat(64)}`,
      { kind: "signOut", scope: "c".repeat(64), lifetime: 0, protocolVersion: 1, from: "sign-out" },
    ]]);
  });

  test("a_page_with_an_engine_signs_out_through_it_and_tells_the_accounts_tabs", async () => {
    const steps = [];
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    await signOutEngine("c".repeat(64), () => ({ postMessage: (message) => steps.push(message.kind), addEventListener() {}, close() {} }));
    expect(steps).toEqual(["signOut", "signOut"]);
  });

  test("a_page_whose_engine_client_has_ended_still_tells_the_accounts_tabs", async () => {
    const posted = [];
    // An ended client signs out without a word to the other tabs.
    setCurrentEngine({ signOut: async () => {} });
    await signOutEngine("c".repeat(64), (name) => ({ postMessage: (message) => posted.push([name, message.kind]), addEventListener() {}, close() {} }));
    expect(posted).toEqual([[`kamori-web-engine:${"c".repeat(64)}`, "signOut"]]);
  });

  test("the_sign_out_is_kept_on_the_device_once_the_edits_under_way_settled", async () => {
    const steps = [];
    const storage = {
      getItem: () => null,
      setItem: (key, value) => steps.push(["record", key, value.split(" ")[0]]),
      removeItem() {},
    };
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    let write;
    trackEdit(new Promise((resolve) => { write = resolve; }).then(() => steps.push("written")));
    const signingOut = signOutEngine("d".repeat(64), () => ({ postMessage() {}, addEventListener() {}, close() {} }), { storage });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(steps).toEqual([]);
    write();
    await signingOut;
    expect(steps).toEqual(["written", ["record", "kamori-web-engine:signed-out", "d".repeat(64)], "signOut"]);
  });

  test("before_the_engine_goes_the_sign_out_asks_it_once_the_edits_settled", async () => {
    const steps = [];
    const client = { signOut: async () => steps.push("signOut") };
    setCurrentEngine(client);
    let write;
    trackEdit(new Promise((resolve) => { write = resolve; }).then(() => steps.push("written")));
    const signingOut = signOutEngine(undefined, undefined, {
      beforeEnd: async (asked) => steps.push(asked === client ? "asked" : "asked another"),
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    write();
    await signingOut;
    expect(steps).toEqual(["written", "asked", "signOut"]);
  });

  test("a_question_that_fails_does_not_hold_up_the_sign_out", async () => {
    const steps = [];
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    await signOutEngine(undefined, undefined, { beforeEnd: async () => { throw new Error("no answer"); } });
    expect(steps).toEqual(["signOut"]);
  });

  test("a_sign_out_without_an_account_keeps_nothing", async () => {
    const kept = [];
    setCurrentEngine(null);
    await signOutEngine(undefined, undefined, { storage: { getItem: () => null, setItem: (key) => kept.push(key) } });
    expect(kept).toEqual([]);
  });

  test("a_sign_out_waits_for_the_edits_under_way_before_the_engine_goes", async () => {
    const steps = [];
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    let write;
    trackEdit(new Promise((resolve) => { write = resolve; }).then(() => steps.push("written")));
    const signingOut = signOutEngine();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(steps).toEqual([]);
    // Until the sign-out goes on, the page still has its engine.
    expect(currentEngine()).not.toBe(null);
    write();
    await signingOut;
    expect(steps).toEqual(["written", "signOut"]);
    expect(currentEngine()).toBe(null);
  });

  test("a_failed_edit_does_not_hold_up_the_sign_out", async () => {
    const steps = [];
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    trackEdit(Promise.reject(new Error("refused"))).catch(() => {});
    await signOutEngine();
    expect(steps).toEqual(["signOut"]);
  });

  test("a_sign_out_waits_for_an_edit_at_most_the_settle_time", async () => {
    expect(EDIT_SETTLE_MS).toBe(5_000);
    const steps = [];
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    trackEdit(new Promise(() => {}));
    const started = Date.now();
    await signOutEngine(undefined, undefined, { settleMs: 50 });
    expect(Date.now() - started).toBeGreaterThanOrEqual(45);
    expect(steps).toEqual(["signOut"]);
  });

  test("a_settled_edit_is_not_waited_for_again", async () => {
    await trackEdit(Promise.resolve("written"));
    const steps = [];
    setCurrentEngine({ signOut: async () => steps.push("signOut") });
    const started = Date.now();
    await signOutEngine(undefined, undefined, { settleMs: 1_000 });
    expect(Date.now() - started).toBeLessThan(500);
    expect(steps).toEqual(["signOut"]);
  });
});
