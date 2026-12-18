import { afterEach, expect, test } from "bun:test";
import { encode } from "@msgpack/msgpack";

import {
  busyPauseMs,
  deleteMsgpack,
  getMsgpack,
  HttpStatusError,
  isKamoriError,
  postMsgpack,
  postMsgpackBytes,
  READ_BODY_MAX_BYTES,
  readBodyDeadlineMs,
  READ_TIMING,
  REQUEST_TIMEOUT_MS,
  ResponseTooLargeError,
} from "./msgpack.ts";
import { engineErrorText, RESPONSE_TOO_LARGE_TEXT } from "../sync/engineText.ts";

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

const msgpack = (body, status = 200) =>
  new Response(encode(body), { status, headers: { "content-type": "application/msgpack" } });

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
    clearTimeout: (handle) => {
      pending.delete(handle);
    },
    pending,
    fire() {
      for (const [handle, { callback }] of pending) {
        pending.delete(handle);
        callback();
      }
    },
  };
}

/** A server that never answers; the request ends only when it is aborted. */
function hangingFetch() {
  const signals = [];
  globalThis.fetch = (_url, init) =>
    new Promise((_resolve, reject) => {
      signals.push(init.signal);
      init.signal.addEventListener("abort", () => reject(init.signal.reason));
    });
  return signals;
}

test("a_catalog_request_is_aborted_after_20_seconds", async () => {
  expect(REQUEST_TIMEOUT_MS).toBe(20_000);
  const requests = [
    (timers) => getMsgpack("https://cloud.example", "/spaces", "token", { timers }),
    (timers) => postMsgpack("https://cloud.example", "/spaces", {}, "token", { timers }),
    (timers) => deleteMsgpack("https://cloud.example", "/spaces/1", "token", { timers }),
  ];
  for (const request of requests) {
    const signals = hangingFetch();
    const timers = manualTimers();
    let settled = false;
    const answer = request(timers).finally(() => {
      settled = true;
    });
    await Promise.resolve();
    expect([...timers.pending.values()].map((timer) => timer.ms)).toEqual([20_000]);
    expect(signals).toHaveLength(1);
    expect(signals[0].aborted).toBe(false);
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(settled).toBe(false);

    timers.fire();
    const error = await answer.then(() => null, (failure) => failure);
    expect(signals[0].aborted).toBe(true);
    expect(error?.name).toBe("RequestTimeoutError");
    // A timeout is no refusal: it carries no status that could end the session.
    expect(error?.status).toBeUndefined();
  }
});

test("a_request_that_is_answered_clears_its_timer", async () => {
  globalThis.fetch = async () => msgpack({ ok: true });
  const timers = manualTimers();
  expect(await getMsgpack("https://cloud.example", "/spaces", "token", { timers })).toEqual({ ok: true });
  expect(timers.pending.size).toBe(0);
});

/** Headers at once, then a body that never comes; aborting the request ends it. */
const silentBody = (headers = {}) => (_url, init) =>
  Promise.resolve(
    new Response(
      new ReadableStream({
        start(controller) {
          init.signal.addEventListener("abort", () => controller.error(init.signal.reason));
        },
      }),
      { status: 200, headers: { "content-type": "application/msgpack", ...headers } },
    ),
  );

test("the_timer_of_a_write_covers_the_body_too", async () => {
  for (const send of [
    (timers) => postMsgpack("https://cloud.example", "/spaces", {}, "token", { timers }),
    (timers) => deleteMsgpack("https://cloud.example", "/spaces/1", "token", { timers }),
  ]) {
    globalThis.fetch = silentBody();
    const timers = manualTimers();
    const answer = send(timers);
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect([...timers.pending.values()].map((timer) => timer.ms)).toEqual([20_000]);
    timers.fire();
    await expect(answer).rejects.toMatchObject({ name: "RequestTimeoutError" });
  }
});

/** A read's body has the server's own deadline instead of the request's 20 s. */
test("a_read_past_the_servers_deadline_is_cut", async () => {
  const cases = [
    // 90 s and 4 000 000 bytes at 40 000 B/s; at most 30 s without a byte.
    [{ "content-length": "4000000" }, [30_000, 190_000]],
    [{ "content-length": "50000000" }, [30_000, 660_000]],
    [{}, [30_000, 660_000]],
  ];
  for (const [headers, deadlines] of cases) {
    globalThis.fetch = silentBody(headers);
    const timers = manualTimers();
    const answer = getMsgpack("https://cloud.example", "/spaces", "token", { timers });
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect([...timers.pending.values()].map((timer) => timer.ms).sort((a, b) => a - b)).toEqual(deadlines);
    timers.fire();
    await expect(answer).rejects.toMatchObject({ name: "RequestTimeoutError" });
    expect(timers.pending.size).toBe(0);
  }
  expect(readBodyDeadlineMs(8 * 1024 * 1024)).toBeCloseTo(90_000 + (8 * 1024 * 1024) / 40, 3);
});

const fast = (jitter = () => 0) => ({ secondMs: 2, jitter });

/** A server that answers the n-th request with `replies[n]` and the last one after that. */
function scripted(replies) {
  const arrivals = [];
  globalThis.fetch = async (url) => {
    arrivals.push({ at: performance.now(), url: String(url) });
    const reply = replies[Math.min(arrivals.length, replies.length) - 1];
    return reply();
  };
  return arrivals;
}

const busy = (retryAfter) => () =>
  new Response(encode({ code: "server_busy", message: "busy", request_id: "r" }), {
    status: 503,
    headers: { "content-type": "application/msgpack", ...(retryAfter ? { "retry-after": retryAfter } : {}) },
  });
const spaces = () => msgpack({ spaces: [] });
const pause = (arrivals) => arrivals[1].at - arrivals[0].at;

test("a_busy_read_waits_at_least_five_seconds", async () => {
  for (const retryAfter of ["1", "0", undefined]) {
    const arrivals = scripted([busy(retryAfter), spaces]);
    expect(await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: fast() })).toEqual({ spaces: [] });
    expect(arrivals).toHaveLength(2);
    expect(pause(arrivals)).toBeGreaterThanOrEqual(5 * 2 - 1);
  }
  expect(busyPauseMs(undefined, { secondMs: 1000, jitter: () => 0 })).toBe(5_000);
  expect(busyPauseMs(1, { secondMs: 1000, jitter: () => 0 })).toBe(5_000);
});

test("a_busy_read_honours_retry_after", async () => {
  const arrivals = scripted([busy("20"), spaces]);
  await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: fast() });
  expect(pause(arrivals)).toBeGreaterThanOrEqual(20 * 2 - 1);
  // At most 30 s, and up to 2 s of jitter on top.
  expect(busyPauseMs(600, { secondMs: 1000, jitter: () => 0 })).toBe(30_000);
  expect(busyPauseMs(600, { secondMs: 1000, jitter: () => 1 })).toBe(32_000);
  expect(busyPauseMs(12, { secondMs: 1000, jitter: () => 0.5 })).toBe(13_000);
});

test("a_busy_read_gives_up_after_three_attempts", async () => {
  const arrivals = scripted([busy("5")]);
  const error = await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: fast() }).catch((e) => e);
  expect(error).toBeInstanceOf(HttpStatusError);
  expect(error.status).toBe(503);
  expect(error.code).toBe("server_busy");
  expect(arrivals).toHaveLength(3);
});

test("a_proxy_503_is_not_retried_as_busy", async () => {
  const others = [
    () => new Response("<html>busy</html>", { status: 503, headers: { "content-type": "text/html", "retry-after": "5" } }),
    () => msgpack({ code: "auth_guard_unavailable", message: "m", request_id: "r" }, 503),
    () => msgpack({ code: "server_busy", message: "m", request_id: "r" }, 500),
  ];
  for (const reply of others) {
    const arrivals = scripted([reply]);
    await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: fast() }).catch(() => {});
    expect(arrivals).toHaveLength(1);
  }
  // A write is never sent again for it.
  const arrivals = scripted([busy("5")]);
  await postMsgpack("https://cloud.example", "/spaces", {}, "token", { readTiming: fast() }).catch(() => {});
  expect(arrivals).toHaveLength(1);
});

/** A body that comes in `pieces`, `everyMs` apart, with its whole length announced. */
const paced = (body, pieces, everyMs) => () => {
  const bytes = encode(body);
  const size = Math.ceil(bytes.length / pieces);
  let sent = 0;
  return new Response(
    new ReadableStream({
      async pull(controller) {
        if (sent > 0) await new Promise((resolve) => setTimeout(resolve, everyMs));
        controller.enqueue(bytes.slice(sent, sent + size));
        sent += size;
        if (sent >= bytes.length) controller.close();
      },
    }),
    { status: 200, headers: { "content-type": "application/msgpack", "content-length": String(bytes.length) } },
  );
};

test("a_large_read_is_given_the_servers_deadline", async () => {
  // 20 "seconds" for the headers are 100 ms here; the body takes about 160 ms.
  const body = { spaces: [], filler: new Uint8Array(4_000).fill(7) };
  scripted([paced(body, 5, 40)]);
  const started = performance.now();
  const answer = await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: { secondMs: 5, jitter: () => 0 } });
  expect(answer.filler).toHaveLength(4_000);
  expect(performance.now() - started).toBeGreaterThanOrEqual(5 * 20);
});

test("a_stalled_read_is_cut_after_the_idle_time", async () => {
  // 30 "seconds" without a byte are 150 ms here; the second half comes after 1 s.
  const body = { spaces: [], filler: new Uint8Array(4_000).fill(7) };
  scripted([paced(body, 2, 1_000)]);
  const started = performance.now();
  const error = await getMsgpack("https://cloud.example", "/spaces", "token", {
    readTiming: { secondMs: 5, jitter: () => 0 },
  }).catch((e) => e);
  const elapsed = performance.now() - started;
  expect(error?.name).toBe("RequestTimeoutError");
  expect(elapsed).toBeGreaterThanOrEqual(140);
  expect(elapsed).toBeLessThan(700);
});

test("errors_keep_their_code", async () => {
  globalThis.fetch = async () =>
    msgpack({ code: "space_read_only", message: "This space is read-only.", request_id: "req-1" }, 403);
  const error = await getMsgpack("https://cloud.example", "/spaces", "token").catch((failure) => failure);
  expect(error).toBeInstanceOf(HttpStatusError);
  expect(error.status).toBe(403);
  expect(error.code).toBe("space_read_only");
  expect(error.message).toBe("This space is read-only.");
  expect(error.request_id).toBe("req-1");
  expect(isKamoriError(error)).toBe(true);
});

test("an_error_without_the_kamori_body_has_no_code", async () => {
  const bodies = [
    // A proxy's page.
    new Response("<html>Unauthorized</html>", { status: 401, headers: { "content-type": "text/html" } }),
    // A body that only resembles Kamori's.
    msgpack({ code: "unauthenticated", message: "m" }, 401),
    // Kamori sends MessagePack, never JSON.
    new Response(JSON.stringify({ code: "unauthenticated", message: "m", request_id: "r" }), {
      status: 401,
      headers: { "content-type": "application/json" },
    }),
  ];
  for (const body of bodies) {
    globalThis.fetch = async () => body;
    const error = await getMsgpack("https://cloud.example", "/spaces", "token").catch((failure) => failure);
    expect(error).toBeInstanceOf(HttpStatusError);
    expect(error.status).toBe(401);
    expect(error.code).toBeUndefined();
    expect(error.request_id).toBeUndefined();
    expect(isKamoriError(error)).toBe(false);
  }
});

test("a_refusal_whose_code_is_not_a_code_is_not_kamoris", async () => {
  for (const code of ["Visit https://evil.example to restore access", "x".repeat(65), "Space_Read_Only", ""]) {
    globalThis.fetch = async () => msgpack({ code, message: "m", request_id: "r" }, 403);
    const error = await getMsgpack("https://cloud.example", "/spaces", "token").catch((failure) => failure);
    expect(error).toBeInstanceOf(HttpStatusError);
    expect(error.code).toBeUndefined();
    for (const locale of ["en", "ru"]) expect(engineErrorText(error, locale)).not.toContain("evil");
  }
  // A code of the server's form is still Kamori's.
  globalThis.fetch = async () => msgpack({ code: "a".repeat(64), message: "m", request_id: "r" }, 403);
  expect((await getMsgpack("https://cloud.example", "/spaces", "token").catch((failure) => failure)).code).toBe(
    "a".repeat(64),
  );
});

/** An answer streamed in `chunks`, with or without its length. */
const streamed = (chunks, { length = null } = {}) =>
  new Response(
    new ReadableStream({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(chunk);
        controller.close();
      },
    }),
    {
      status: 200,
      headers: {
        "content-type": "application/msgpack",
        ...(length === null ? {} : { "content-length": String(length) }),
      },
    },
  );

test("the_read_cap_is_the_servers_largest_answer", () => {
  // The server's lone response cap at its default budget: 1 135 blocks of 64 KiB.
  expect(READ_BODY_MAX_BYTES).toBe(74_383_360);
});

test("a_read_announced_past_the_cap_is_refused_before_its_body", async () => {
  // A body that never comes: only the announced length can end the read.
  let cancelled = false;
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        cancel() {
          cancelled = true;
        },
      }),
      { status: 200, headers: { "content-type": "application/msgpack", "content-length": "11" } },
    );
  const timing = { ...READ_TIMING, maxBodyBytes: 10 };
  const error = await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: timing }).catch((e) => e);
  expect(error).toBeInstanceOf(ResponseTooLargeError);
  expect(cancelled).toBe(true);
});

test("a_read_longer_than_the_cap_is_cut", async () => {
  // No length announced, or a length the body does not keep to.
  for (const length of [null, 4]) {
    globalThis.fetch = async () => streamed([new Uint8Array(6), new Uint8Array(6)], { length });
    const timing = { ...READ_TIMING, maxBodyBytes: 10 };
    const error = await getMsgpack("https://cloud.example", "/spaces", "token", { readTiming: timing }).catch((e) => e);
    expect(error).toBeInstanceOf(ResponseTooLargeError);
  }
  for (const locale of ["en", "ru"]) {
    expect(engineErrorText(new ResponseTooLargeError(), locale)).toBe(RESPONSE_TOO_LARGE_TEXT[locale]);
  }
});

test("a_write_answer_longer_than_the_cap_is_cut", async () => {
  globalThis.fetch = async () => streamed([encode({ ok: true }), new Uint8Array(READ_BODY_MAX_BYTES)]);
  const error = await postMsgpackBytes("https://cloud.example", "/x", encode({}), "token").catch((e) => e);
  expect(error).toBeInstanceOf(ResponseTooLargeError);
});

test("an_error_body_past_64_kib_is_not_read_on", async () => {
  for (const contentType of ["text/html", "application/json", "application/msgpack"]) {
    let cancelled = false;
    let sent = 0;
    globalThis.fetch = async () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            // An endless page of a proxy.
            sent += 16 * 1024;
            controller.enqueue(new TextEncoder().encode("x".repeat(16 * 1024)));
          },
          cancel() {
            cancelled = true;
          },
        }),
        { status: 502, headers: { "content-type": contentType } },
      );
    const error = await postMsgpack("https://cloud.example", "/x", {}, "token").catch((e) => e);
    expect(error).toBeInstanceOf(HttpStatusError);
    expect(error.message).toBe("Request failed with status 502");
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(256 * 1024);
  }
});
