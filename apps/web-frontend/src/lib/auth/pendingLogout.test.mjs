import { describe, expect, test } from "bun:test";

import {
  LOGOUT_PENDING_KEY,
  SIGNED_OUT_KEY,
  announceSignIn,
  recordLogoutPending,
  recordSignOut,
} from "../engine/client.ts";
import { automaticRestoreAllowed, finishPendingLogout } from "./pendingLogout.ts";

const ALICE = "a".repeat(64);
const BOB = "b".repeat(64);
const kamori401 = { status: 401, code: "unauthenticated", message: "Session expired.", request_id: "req-1" };

const memoryStorage = () => {
  const items = new Map();
  return {
    items,
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: (key) => items.delete(key),
  };
};

/** A server whose refresh answers `refreshed` (or throws it) and whose logout throws `logoutFails`. */
function server({ refreshed = { access_token: "fresh", username: "alice" }, logoutFails } = {}) {
  const calls = [];
  return {
    calls,
    refresh: async () => {
      calls.push("refresh");
      if (refreshed instanceof Error || refreshed?.status) throw refreshed;
      return refreshed;
    },
    logout: async (token) => {
      calls.push(`logout ${token}`);
      if (logoutFails) throw logoutFails;
    },
    scopeOf: async (username) => (username === "alice" ? ALICE : BOB),
  };
}

describe("a logout the server has not confirmed", () => {
  test("a_sign_out_on_this_device_stops_the_automatic_restore_until_the_next_sign_in", () => {
    const storage = memoryStorage();
    expect(automaticRestoreAllowed(storage)).toBe(true);
    recordSignOut(ALICE, storage);
    expect(automaticRestoreAllowed(storage)).toBe(false);
    announceSignIn(ALICE, () => ({ postMessage() {}, addEventListener() {}, close() {} }), storage);
    expect(automaticRestoreAllowed(storage)).toBe(true);
  });

  test("nothing_pending_asks_nothing_of_the_server", async () => {
    const storage = memoryStorage();
    const cloud = server();
    expect(await finishPendingLogout({ ...cloud, storage })).toBe(true);
    expect(cloud.calls).toEqual([]);
  });

  test("the_logout_is_sent_again_with_a_fresh_token_of_the_same_account", async () => {
    const storage = memoryStorage();
    recordLogoutPending(ALICE, storage);
    const cloud = server();
    expect(await finishPendingLogout({ ...cloud, storage })).toBe(true);
    expect(cloud.calls).toEqual(["refresh", "logout fresh"]);
    expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
  });

  test("a_sign_in_during_the_refresh_is_never_logged_out", async () => {
    // The sign-in lands after the refresh answered and before the logout: the cookie
    // is the new session's now, and the logout would end it.
    const storage = memoryStorage();
    recordSignOut(ALICE, storage);
    recordLogoutPending(ALICE, storage);
    const cloud = server();
    const refresh = cloud.refresh;
    cloud.refresh = async () => {
      const answer = await refresh();
      announceSignIn(ALICE, () => ({ postMessage() {}, addEventListener() {}, close() {} }), storage);
      return answer;
    };
    expect(await finishPendingLogout({ ...cloud, storage })).toBe(true);
    expect(cloud.calls).toEqual(["refresh"]);
    expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
  });

  test("a_logout_that_fails_again_stays_pending", async () => {
    for (const cloud of [
      server({ refreshed: new TypeError("Failed to fetch") }),
      server({ refreshed: { status: 503 } }),
      server({ logoutFails: { status: 503 } }),
    ]) {
      const storage = memoryStorage();
      recordLogoutPending(ALICE, storage);
      expect(await finishPendingLogout({ ...cloud, storage })).toBe(false);
      expect(storage.items.get(LOGOUT_PENDING_KEY)).toBe(ALICE);
    }
  });

  test("a_session_the_server_already_ended_is_no_longer_pending", async () => {
    const storage = memoryStorage();
    recordLogoutPending(ALICE, storage);
    const cloud = server({ refreshed: kamori401 });
    expect(await finishPendingLogout({ ...cloud, storage })).toBe(true);
    expect(cloud.calls).toEqual(["refresh"]);
    expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
  });

  test("a_cookie_of_another_account_is_never_logged_out_nor_kept", async () => {
    const storage = memoryStorage();
    recordLogoutPending(ALICE, storage);
    const cloud = server({ refreshed: { access_token: "bobs", username: "bob" } });
    expect(await finishPendingLogout({ ...cloud, storage })).toBe(true);
    expect(cloud.calls).toEqual(["refresh"]);
    expect(storage.items.has(LOGOUT_PENDING_KEY)).toBe(false);
  });

  test("the_sign_out_stays_kept_after_the_server_confirmed_the_logout", async () => {
    const storage = memoryStorage();
    recordSignOut(ALICE, storage);
    recordLogoutPending(ALICE, storage);
    await finishPendingLogout({ ...server(), storage });
    expect(storage.items.get(SIGNED_OUT_KEY)?.split(" ")[0]).toBe(ALICE);
    expect(automaticRestoreAllowed(storage)).toBe(false);
  });
});
