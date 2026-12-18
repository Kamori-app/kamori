import { afterEach, expect, test } from "bun:test";
import { encode } from "@msgpack/msgpack";

import { postMsgpack } from "../api/msgpack.ts";
import { accessTokenAnswers, alsoTellTheEngine, engineTokenRequests, PAGE_ANSWER_TIMEOUT_MS } from "./tokens.ts";

const originalFetch = globalThis.fetch;
const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalNavigator) Object.defineProperty(globalThis, "navigator", originalNavigator);
  else Reflect.deleteProperty(globalThis, "navigator");
});

/** The engine of alice's account; a scope here is `scope:` and the username. */
const alice = { scope: "scope:alice", scopeOf: async (username) => `scope:${username}` };

/** A page whose token is `token`; `refresh` is its cookie refresh; `account` the engine's account. */
function page(token, refresh, account = alice) {
  const events = { refreshes: 0, rotated: [], ended: 0 };
  const session = {
    getAccessToken: () => token,
    refresh: async () => {
      events.refreshes += 1;
      return refresh();
    },
    onAccessTokenRotated: (rotated) => {
      token = rotated;
      events.rotated.push(rotated);
    },
    onSessionEnded: () => {
      events.ended += 1;
    },
  };
  return { answers: accessTokenAnswers(session, account), events };
}

/** What the real refresh request throws when the server answers `response`. */
const refreshAnswering = (response) => async () => {
  globalThis.fetch = async () => response;
  return postMsgpack("https://cloud.example", "/auth/refresh", {});
};

const msgpack = (body, status) =>
  new Response(encode(body), { status, headers: { "content-type": "application/msgpack" } });

test("the_first_request_gets_the_page_token_without_a_refresh", async () => {
  const { answers, events } = page("current", async () => ({ access_token: "new", username: "alice" }));
  expect(await answers(null)).toEqual({ token: "current" });
  expect(events.refreshes).toBe(0);
});

test("a_rejected_token_is_refreshed_and_kept_by_the_page", async () => {
  const { answers, events } = page("current", async () => ({ access_token: "new", username: "alice" }));
  expect(await answers("current")).toEqual({ token: "new" });
  expect(events.rotated).toEqual(["new"]);
  // The page has moved on: a token rejected before that is answered with the new one.
  expect(await answers("current")).toEqual({ token: "new" });
  expect(events.refreshes).toBe(1);
});

test("a_rotation_tells_the_engine_the_new_token", async () => {
  const kept = [];
  const told = [];
  let engine = { accessTokenRotated: (token) => told.push(token) };
  const answers = accessTokenAnswers(
    {
      getAccessToken: () => "current",
      refresh: async () => ({ access_token: "new", username: "alice" }),
      onAccessTokenRotated: alsoTellTheEngine((token) => kept.push(token), () => engine),
    },
    alice,
  );
  expect(await answers("current")).toEqual({ token: "new" });
  // The page keeps it first, then the engine hears it without asking.
  expect(kept).toEqual(["new"]);
  expect(told).toEqual(["new"]);

  // A page without an engine only keeps it.
  engine = null;
  alsoTellTheEngine((token) => kept.push(token), () => engine)("newer");
  expect(kept).toEqual(["new", "newer"]);
  expect(told).toEqual(["new"]);
});

test("a_page_without_a_token_refreshes", async () => {
  const { answers, events } = page(null, async () => ({ access_token: "new", username: "alice" }));
  expect(await answers(null)).toEqual({ token: "new" });
  expect(events.refreshes).toBe(1);
});

test("overlapping_requests_share_one_refresh", async () => {
  let finish;
  const { answers, events } = page("current", () => new Promise((resolve) => (finish = resolve)));
  const both = Promise.all([answers("current"), answers("current")]);
  await Promise.resolve();
  finish({ access_token: "new", username: "alice" });
  expect(await both).toEqual([{ token: "new" }, { token: "new" }]);
  expect(events.refreshes).toBe(1);
});

test("only_a_kamori_401_on_refresh_ends_the_session", async () => {
  const kamori = page(
    "current",
    refreshAnswering(msgpack({ code: "unauthenticated", message: "Expired.", request_id: "r" }, 401)),
  );
  expect(await kamori.answers("current")).toEqual({ code: "session_ended" });
  expect(kamori.events.ended).toBe(1);

  const proxy = page(
    "current",
    refreshAnswering(new Response("<html>Unauthorized</html>", { status: 401, headers: { "content-type": "text/html" } })),
  );
  expect(await proxy.answers("current")).toEqual({ code: "unavailable" });
  const busy = page(
    "current",
    refreshAnswering(msgpack({ code: "unavailable", message: "Later.", request_id: "r" }, 503)),
  );
  expect(await busy.answers("current")).toEqual({ code: "unavailable" });
  const empty = page("current", async () => ({}));
  expect(await empty.answers("current")).toEqual({ code: "unavailable" });
  expect([proxy, busy, empty].map(({ events }) => events.ended)).toEqual([0, 0, 0]);
});

test("a_lost_refresh_is_offline_only_when_the_browser_is", async () => {
  const lost = async () => {
    throw new TypeError("Failed to fetch");
  };
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: false } });
  expect(await page("current", lost).answers("current")).toEqual({ code: "offline" });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { onLine: true } });
  expect(await page("current", lost).answers("current")).toEqual({ code: "unavailable" });
});

/** Timers that run only when the test says so. */
function manualTimers() {
  const pending = new Map();
  let next = 1;
  return {
    setTimeout: (callback, ms) => {
      const handle = next++;
      pending.set(handle, { callback, ms });
      return handle;
    },
    clearTimeout: (handle) => pending.delete(handle),
    pending,
    fire() {
      for (const [handle, { callback }] of pending) {
        pending.delete(handle);
        callback();
      }
    },
  };
}

test("the_engine_gets_the_page_answer_to_its_request", async () => {
  const posted = [];
  const timers = manualTimers();
  const requests = engineTokenRequests((message) => posted.push(message), timers);
  const first = requests.ask(null);
  const second = requests.ask("stale");
  expect(posted).toEqual([
    { type: "needAccessToken", requestId: 1, rejected: null },
    { type: "needAccessToken", requestId: 2, rejected: "stale" },
  ]);
  requests.receive({ type: "accessToken", requestId: 2, code: "session_ended" });
  requests.receive({ type: "accessToken", requestId: 1, token: "fresh" });
  expect(await first).toEqual({ token: "fresh" });
  expect(await second).toEqual({ code: "session_ended" });
  expect(timers.pending.size).toBe(0);
});

test("a_page_that_does_not_answer_in_20_seconds_is_unavailable", async () => {
  expect(PAGE_ANSWER_TIMEOUT_MS).toBe(20_000);
  const timers = manualTimers();
  const requests = engineTokenRequests(() => {}, timers);
  const asked = requests.ask("stale");
  expect([...timers.pending.values()].map((timer) => timer.ms)).toEqual([20_000]);
  timers.fire();
  expect(await asked).toEqual({ code: "unavailable" });

  // A late answer to the first request, or one to no request, does not answer the next.
  let answered = null;
  const next = requests.ask("stale").then((answer) => (answered = answer));
  requests.receive({ type: "accessToken", requestId: 1, token: "late" });
  requests.receive({ type: "accessToken", requestId: 9, token: "unknown" });
  await new Promise((resolve) => setTimeout(resolve, 5));
  expect(answered).toBeNull();
  expect(timers.pending.size).toBe(1);
  requests.receive({ type: "accessToken", requestId: 2, token: "own" });
  await next;
  expect(answered).toEqual({ token: "own" });
  expect(timers.pending.size).toBe(0);
});

test("an_answer_the_engine_does_not_know_is_unavailable", async () => {
  const requests = engineTokenRequests(() => {}, manualTimers());
  const unknownCode = requests.ask(null);
  requests.receive({ type: "accessToken", requestId: 1, code: "teapot" });
  expect(await unknownCode).toEqual({ code: "unavailable" });
  const emptyToken = requests.ask(null);
  requests.receive({ type: "accessToken", requestId: 2, token: "" });
  expect(await emptyToken).toEqual({ code: "unavailable" });
});

test("a_refresh_to_another_account_is_refused", async () => {
  // The session's cookie now belongs to bob, who signed in in another tab.
  const { answers, events } = page("current", async () => ({ access_token: "bobs", username: "bob" }));
  expect(await answers("current")).toEqual({ code: "account_changed" });
  // The page does not keep bob's token for alice's engine either.
  expect(events.rotated).toEqual([]);

  const answer = (username) => page("current", async () => ({ access_token: "new", username })).answers("current");
  expect(await answer("alice")).toEqual({ token: "new" });
  expect(await answer(undefined)).toEqual({ code: "account_changed" });
});

test("the_engine_knows_account_changed", async () => {
  const requests = engineTokenRequests(() => {}, manualTimers());
  const answer = requests.ask(null);
  requests.receive({ type: "accessToken", requestId: 1, code: "account_changed" });
  expect(await answer).toEqual({ code: "account_changed" });
});
