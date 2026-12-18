import { describe, expect, test } from "bun:test";

import {
  LOGOUT_PENDING_KEY,
  SIGNED_OUT_KEY,
  announceSignIn,
  recordSignOut,
} from "../engine/client.ts";
import { logOutInOrder } from "./logoutOrder.ts";

const ALICE = "a".repeat(64);
const noChannel = () => ({ postMessage() {}, addEventListener() {}, close() {} });

const memoryStorage = () => {
  const items = new Map();
  return {
    items,
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: (key) => items.delete(key),
  };
};

/** A log out whose server request waits until `answer` is called. */
function hangingLogout(storage) {
  const done = [];
  let answer;
  let stillSignedOut;
  const steps = {
    scope: ALICE,
    storage,
    forgetLocalUnlock: async () => void done.push("forget local unlock"),
    endLocally: () => void done.push("end locally"),
    logout: (signedOut) => {
      done.push("server request");
      stillSignedOut = signedOut;
      return new Promise((resolve) => (answer = resolve));
    },
  };
  return { steps, done, answer: (confirmed) => answer(confirmed), stillSignedOut: () => stillSignedOut() };
}

describe("the order of a log out", () => {
  test("the_device_keeps_both_promises_before_the_server_request", async () => {
    const storage = memoryStorage();
    recordSignOut(ALICE, storage);
    const logout = hangingLogout(storage);
    const outcome = logOutInOrder(logout.steps);
    await Promise.resolve(); await Promise.resolve();
    // The request hangs: the local unlock is gone, the page signed out, the logout pending.
    expect(logout.done).toEqual(["forget local unlock", "end locally", "server request"]);
    expect(storage.items.get(LOGOUT_PENDING_KEY)).toBe(ALICE);
    logout.answer(true);
    expect(await outcome).toBe(true);
    expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
  });

  test("an_unconfirmed_logout_stays_pending", async () => {
    const storage = memoryStorage();
    recordSignOut(ALICE, storage);
    const logout = hangingLogout(storage);
    const outcome = logOutInOrder(logout.steps);
    await Promise.resolve(); await Promise.resolve();
    logout.answer(false);
    expect(await outcome).toBe(false);
    expect(storage.items.get(LOGOUT_PENDING_KEY)).toBe(ALICE);
  });

  test("a_sign_in_during_the_request_is_not_undone_by_its_late_answer", async () => {
    for (const confirmed of [false, true]) {
      const storage = memoryStorage();
      recordSignOut(ALICE, storage);
      const logout = hangingLogout(storage);
      const outcome = logOutInOrder(logout.steps);
      await Promise.resolve(); await Promise.resolve();
      expect(logout.stillSignedOut()).toBe(true);
      // The same account signs in again in another tab while the request hangs.
      announceSignIn(ALICE, noChannel, storage);
      expect(logout.stillSignedOut()).toBe(false);
      logout.answer(confirmed);
      await outcome;
      // Nothing is recorded or forgotten late: the new session keeps its device state.
      expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
      expect(storage.items.has(SIGNED_OUT_KEY)).toBe(false);
      expect(logout.done).toEqual(["forget local unlock", "end locally", "server request"]);
    }
  });

  test("a_sign_in_during_the_engine_close_is_neither_recorded_over_nor_logged_out", async () => {
    // The sign-out was recorded, and the same account signed in again in another tab
    // while this page's engine closed (up to 3 s), before the log out goes on.
    const storage = memoryStorage();
    recordSignOut(ALICE, storage);
    announceSignIn(ALICE, noChannel, storage);
    const logout = hangingLogout(storage);
    expect(await logOutInOrder(logout.steps)).toBe(false);
    // This page lets go of its session; the device keeps the new session's state, and
    // nothing is sent with the new session's cookie.
    expect(logout.done).toEqual(["end locally"]);
    expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
    const { finishPendingLogout } = await import("./pendingLogout.ts");
    const calls = [];
    expect(await finishPendingLogout({
      refresh: async () => (calls.push("refresh"), { access_token: "t", username: "alice" }),
      logout: async () => void calls.push("logout"),
      scopeOf: async () => ALICE,
      storage,
    })).toBe(true);
    expect(calls).toEqual([]);
  });
});
