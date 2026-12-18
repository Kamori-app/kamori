import { afterEach, test } from "bun:test";
import assert from "node:assert/strict";
import { encode } from "@msgpack/msgpack";

import { postMsgpack } from "../api/msgpack.ts";
import {
  bestEffortLogoutWithRefresh,
  refreshFailure,
  runWithAccessRefreshRetry,
} from "./session-flow.js";

const originalFetch = globalThis.fetch;
const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalNavigator) Object.defineProperty(globalThis, "navigator", originalNavigator);
  else Reflect.deleteProperty(globalThis, "navigator");
});

/** A Kamori refusal, with the three fields of its error body. */
const kamori401 = { status: 401, code: "unauthenticated", message: "Session expired.", request_id: "req-1" };

/** The error the real refresh request gives for `response`. */
async function refreshAnswering(response) {
  globalThis.fetch = async () => response;
  return postMsgpack("https://cloud.example", "/auth/refresh", {}).then(
    () => assert.fail("the refresh succeeded"),
    (error) => error,
  );
}

/** Runs an operation whose token has expired, with a refresh that fails with `error`. */
async function expiredWithRefreshFailing(error) {
  let ended = 0;
  const outcome = await runWithAccessRefreshRetry({
    getAccessToken: () => "expired-token",
    operation: async () => {
      throw kamori401;
    },
    refresh: async () => {
      throw error;
    },
    onRefreshUnauthorized: () => {
      ended += 1;
    },
  }).then(
    () => assert.fail("the operation succeeded"),
    (failure) => failure,
  );
  return { ended, outcome };
}

test("a_proxy_401_on_refresh_keeps_the_session", async () => {
  const error = await refreshAnswering(
    new Response("<html>Proxy authentication required</html>", {
      status: 401,
      headers: { "content-type": "text/html" },
    }),
  );
  const { ended, outcome } = await expiredWithRefreshFailing(error);
  assert.equal(ended, 0);
  assert.equal(outcome, error);
  assert.equal(refreshFailure(error), "unavailable");
});

test("a_503_on_refresh_keeps_the_session", async () => {
  const error = await refreshAnswering(
    new Response(encode({ code: "unavailable", message: "Try later.", request_id: "req-2" }), {
      status: 503,
      headers: { "content-type": "application/msgpack" },
    }),
  );
  const { ended, outcome } = await expiredWithRefreshFailing(error);
  assert.equal(ended, 0);
  assert.equal(outcome, error);
  assert.equal(refreshFailure(error), "unavailable");
});

test("a_kamori_401_on_refresh_ends_it", async () => {
  const error = await refreshAnswering(
    new Response(encode({ code: "unauthenticated", message: "Session expired.", request_id: "req-3" }), {
      status: 401,
      headers: { "content-type": "application/msgpack" },
    }),
  );
  const { ended, outcome } = await expiredWithRefreshFailing(error);
  assert.equal(ended, 1);
  assert.equal(outcome.message, "Session expired. Sign in again.");
  assert.equal(refreshFailure(error), "session_ended");
});

test("a_failed_refresh_is_offline_only_when_the_browser_is", async () => {
  const lost = new TypeError("Failed to fetch");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  assert.equal(refreshFailure(lost), "unavailable");
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: false } });
  assert.equal(refreshFailure(lost), "offline");
  // A refusal is an answer of the server, whatever the browser says.
  assert.equal(refreshFailure(kamori401), "session_ended");
});

test("a_kamori_401_to_the_retried_request_keeps_the_session", async () => {
  let ended = 0;
  let calls = 0;
  await assert.rejects(
    runWithAccessRefreshRetry({
      getAccessToken: () => "expired-token",
      operation: async () => {
        calls += 1;
        throw kamori401;
      },
      refresh: async () => ({ access_token: "new-token" }),
      onRefreshUnauthorized: () => {
        ended += 1;
      },
    }),
    (error) => error === kamori401,
  );
  assert.equal(calls, 2);
  assert.equal(ended, 0);
});

test("runWithAccessRefreshRetry executes operation without refresh on success", async () => {
  let refreshCalls = 0;
  const result = await runWithAccessRefreshRetry({
    getAccessToken: () => "access-1",
    operation: async (token) => {
      assert.equal(token, "access-1");
      return "ok";
    },
    refresh: async () => {
      refreshCalls += 1;
      return { access_token: "rotated" };
    },
  });

  assert.equal(result, "ok");
  assert.equal(refreshCalls, 0);
});

test("runWithAccessRefreshRetry refreshes and retries once on 401", async () => {
  let operationCalls = 0;
  let rotatedToken = null;

  const result = await runWithAccessRefreshRetry({
    getAccessToken: () => "expired-token",
    operation: async (token) => {
      operationCalls += 1;
      if (operationCalls === 1) {
        assert.equal(token, "expired-token");
        throw { status: 401 };
      }
      assert.equal(token, "new-token");
      return "retried";
    },
    refresh: async () => ({ access_token: "new-token" }),
    onAccessTokenRotated: (token) => {
      rotatedToken = token;
    },
  });

  assert.equal(result, "retried");
  assert.equal(operationCalls, 2);
  assert.equal(rotatedToken, "new-token");
});

test("runWithAccessRefreshRetry clears auth path on refresh 401", async () => {
  let unauthorizedCalls = 0;

  await assert.rejects(
    () =>
      runWithAccessRefreshRetry({
        getAccessToken: () => "expired-token",
        operation: async () => {
          throw { status: 401 };
        },
        refresh: async () => {
          throw kamori401;
        },
        onRefreshUnauthorized: () => {
          unauthorizedCalls += 1;
        },
      }),
    (error) => {
      assert.equal(error instanceof Error, true);
      assert.equal(error.message, "Session expired. Sign in again.");
      return true;
    },
  );

  assert.equal(unauthorizedCalls, 1);
});

test("bestEffortLogoutWithRefresh does nothing without access token", async () => {
  let logoutCalls = 0;
  let refreshCalls = 0;

  await bestEffortLogoutWithRefresh({
    accessToken: null,
    logout: async () => {
      logoutCalls += 1;
    },
    refresh: async () => {
      refreshCalls += 1;
      return { access_token: "unused" };
    },
  });

  assert.equal(logoutCalls, 0);
  assert.equal(refreshCalls, 0);
});

test("bestEffortLogoutWithRefresh retries logout after refresh on 401", async () => {
  const logoutTokens = [];
  let rotatedToken = null;

  await bestEffortLogoutWithRefresh({
    accessToken: "expired-token",
    logout: async (token) => {
      logoutTokens.push(token);
      if (logoutTokens.length === 1) {
        throw { status: 401 };
      }
    },
    refresh: async () => ({ access_token: "rotated-token" }),
    onAccessTokenRotated: (token) => {
      rotatedToken = token;
    },
  });

  assert.deepEqual(logoutTokens, ["expired-token", "rotated-token"]);
  assert.equal(rotatedToken, "rotated-token");
});

test("bestEffortLogoutWithRefresh does not refresh on non-401 logout error", async () => {
  let refreshCalls = 0;

  await bestEffortLogoutWithRefresh({
    accessToken: "access-token",
    logout: async () => {
      throw { status: 500 };
    },
    refresh: async () => {
      refreshCalls += 1;
      return { access_token: "rotated-token" };
    },
  });

  assert.equal(refreshCalls, 0);
});

test("bestEffortLogoutWithRefresh_says_whether_the_server_ended_the_session", async () => {
  const logout = (outcomes) => {
    let call = 0;
    return async () => {
      const outcome = outcomes[call++];
      if (outcome) throw outcome;
    };
  };
  const refresh = (outcome) => async () => {
    if (outcome instanceof Error || outcome?.status) throw outcome;
    return outcome;
  };
  // The server took the logout.
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([]), refresh: refresh({}) }), true);
  // Offline, or the server failed: not confirmed.
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([new TypeError("Failed to fetch")]), refresh: refresh({}) }), false);
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([{ status: 503 }]), refresh: refresh({}) }), false);
  // The token expired and the refresh says the session is over: nothing is left to end.
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([{ status: 401 }]), refresh: refresh(kamori401) }), true);
  // The token expired, the refresh works, and the second logout is taken.
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([{ status: 401 }]), refresh: refresh({ access_token: "b" }) }), true);
  // The token expired and the refresh fails on the way: not confirmed.
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([{ status: 401 }]), refresh: refresh(new TypeError("Failed to fetch")) }), false);
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: "a", logout: logout([{ status: 401 }, { status: 503 }]), refresh: refresh({ access_token: "b" }) }), false);
  // Without a token in memory the page cannot end it now.
  assert.equal(await bestEffortLogoutWithRefresh({ accessToken: null, logout: logout([]), refresh: refresh({}) }), false);
});

// A 401 means logged out once the refresh, which reads the session's cookie, says
// it: its Kamori 401 is the end of the session. A 401 to the logout alone (the
// server's handler does not send one for a cookie logout) is not taken for it: the
// refresh is asked, and the logout is sent again with the token it gives.
test("logout_401_counts_as_logged_out", async () => {
  const sent = [];
  const over = await bestEffortLogoutWithRefresh({
    accessToken: "a",
    logout: async (token) => {
      sent.push(token);
      throw kamori401;
    },
    refresh: async () => {
      throw kamori401;
    },
  });
  assert.equal(over, true);
  assert.deepEqual(sent, ["a"]);

  sent.length = 0;
  const retried = await bestEffortLogoutWithRefresh({
    accessToken: "a",
    logout: async (token) => {
      sent.push(token);
      if (token === "a") throw kamori401;
    },
    refresh: async () => ({ access_token: "b" }),
  });
  assert.equal(retried, true);
  assert.deepEqual(sent, ["a", "b"]);
});

// The server refuses a stale CSRF token or a foreign origin with 403 `forbidden`
// (`validate_cookie_csrf`, `validate_cookie_request_origin`) and revokes nothing.
test("a_csrf_or_origin_refusal_is_not_a_confirmed_logout", async () => {
  for (const message of ["csrf token mismatch", "csrf token is required", "origin mismatch"]) {
    let refreshes = 0;
    const confirmed = await bestEffortLogoutWithRefresh({
      accessToken: "a",
      logout: async () => {
        throw { status: 403, code: "forbidden", message, request_id: "r" };
      },
      refresh: async () => {
        refreshes += 1;
        return { access_token: "b" };
      },
    });
    assert.equal(confirmed, false);
    assert.equal(refreshes, 0);
  }
});

// No answer, a 5xx or a proxy's page leaves the session possibly live on the server.
test("a_failed_logout_is_not_reported_as_confirmed", async () => {
  const failures = [
    new TypeError("Failed to fetch"),
    { name: "RequestTimeoutError" },
    { status: 503, code: "server_busy", message: "busy", request_id: "r" },
    { status: 500, code: "internal_error", message: "m", request_id: "r" },
    { status: 502 },
  ];
  for (const failure of failures) {
    let refreshes = 0;
    const confirmed = await bestEffortLogoutWithRefresh({
      accessToken: "a",
      logout: async () => {
        throw failure;
      },
      refresh: async () => {
        refreshes += 1;
        return { access_token: "b" };
      },
    });
    assert.equal(confirmed, false);
    assert.equal(refreshes, 0);
  }
});

test("runWithAccessRefreshRetry_never_uses_a_refreshed_token_of_another_account", async () => {
  const used = [];
  const rotated = [];
  let changed = 0;
  const run = (username) => runWithAccessRefreshRetry({
    getAccessToken: () => "expired-token",
    operation: async (token) => {
      used.push(token);
      if (token === "expired-token") throw { status: 401 };
      return "done";
    },
    refresh: async () => ({ access_token: `token-of-${username}`, username }),
    onAccessTokenRotated: (token) => rotated.push(token),
    isAccount: async (name) => name === "alice",
    onAccountChanged: () => { changed += 1; },
  });

  await assert.rejects(run("bob"), (error) => error.code === "account_changed");
  assert.deepEqual(used, ["expired-token"]);
  assert.deepEqual(rotated, []);
  assert.equal(changed, 1);

  // A refresh that names no account is no proof of this one either.
  used.length = 0;
  await assert.rejects(run(""), (error) => error.code === "account_changed");
  assert.deepEqual(used, ["expired-token"]);
  assert.deepEqual(rotated, []);

  // The same account goes on as before.
  used.length = 0;
  assert.equal(await run("alice"), "done");
  assert.deepEqual(used, ["expired-token", "token-of-alice"]);
  assert.deepEqual(rotated, ["token-of-alice"]);
  assert.equal(changed, 2);
});
