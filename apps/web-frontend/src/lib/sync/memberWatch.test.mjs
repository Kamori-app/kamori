import { describe, expect, test } from "bun:test";

import { watchMembers } from "./memberWatch.ts";

/** Timers the test moves by hand. */
class ManualTimers {
  now = 0;
  next = 1;
  timers = new Map();
  setInterval = (run, ms) => {
    const id = this.next++;
    this.timers.set(id, { run, ms, at: this.now + ms });
    return id;
  };
  clearInterval = (id) => {
    this.timers.delete(id);
  };
  get active() {
    return this.timers.size;
  }
  /** Moves the clock and runs every interval that came due. */
  advance(ms) {
    const until = this.now + ms;
    for (;;) {
      const due = [...this.timers.entries()].filter(([, timer]) => timer.at <= until).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      const [, timer] = due;
      this.now = timer.at;
      timer.at += timer.ms;
      timer.run();
    }
    this.now = until;
  }
}

/** A fetch whose answers the test gives one by one. */
function manualFetch() {
  const calls = [];
  const fetch = (spaceId) =>
    new Promise((resolve, reject) => {
      calls.push({ spaceId, resolve, reject });
    });
  return { calls, fetch };
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
const member = (username) => ({ user_id: username, username, role: "editor", suspended: false });

describe("watchMembers", () => {
  test("fetches when the panel opens and on each cycle while it stays open", async () => {
    const timers = new ManualTimers();
    const { calls, fetch } = manualFetch();
    const applied = [];
    const stop = watchMembers({
      spaceId: "space-1",
      intervalMs: 30_000,
      fetch,
      apply: (spaceId, members) => applied.push([spaceId, members.map((entry) => entry.username)]),
      timers,
    });
    expect(calls.map((call) => call.spaceId)).toEqual(["space-1"]);
    calls[0].resolve({ members: [] });
    await settle();
    expect(applied).toEqual([["space-1", []]]);

    timers.advance(29_999);
    expect(calls.length).toBe(1);
    timers.advance(1);
    expect(calls.length).toBe(2);
    calls[1].resolve({ members: [member("joined")] });
    await settle();
    expect(applied.at(-1)).toEqual(["space-1", ["joined"]]);
    stop();
  });

  test("keeps one read in flight: a cycle during a slow read asks nothing more", async () => {
    const timers = new ManualTimers();
    const { calls, fetch } = manualFetch();
    const stop = watchMembers({ spaceId: "space-1", intervalMs: 30_000, fetch, apply: () => {}, timers });
    timers.advance(90_000);
    expect(calls.length).toBe(1);
    calls[0].resolve({ members: [] });
    await settle();
    timers.advance(30_000);
    expect(calls.length).toBe(2);
    stop();
  });

  test("a failed read keeps the list it had and the next cycle asks again", async () => {
    const timers = new ManualTimers();
    const { calls, fetch } = manualFetch();
    const applied = [];
    const stop = watchMembers({ spaceId: "space-1", intervalMs: 30_000, fetch, apply: (...args) => applied.push(args), timers });
    calls[0].reject(new Error("busy"));
    await settle();
    expect(applied).toEqual([]);
    timers.advance(30_000);
    expect(calls.length).toBe(2);
    stop();
  });

  test("stops when the panel closes: no timer, and a late answer is not applied", async () => {
    const timers = new ManualTimers();
    const { calls, fetch } = manualFetch();
    const applied = [];
    const stop = watchMembers({ spaceId: "space-1", intervalMs: 30_000, fetch, apply: (...args) => applied.push(args), timers });
    stop();
    expect(timers.active).toBe(0);
    calls[0].resolve({ members: [member("late")] });
    await settle();
    expect(applied).toEqual([]);
    timers.advance(60_000);
    expect(calls.length).toBe(1);
  });

  test("stops when the workspace ends, before asking and before applying", async () => {
    const timers = new ManualTimers();
    const { calls, fetch } = manualFetch();
    const applied = [];
    let current = true;
    watchMembers({
      spaceId: "space-1",
      intervalMs: 30_000,
      fetch,
      apply: (...args) => applied.push(args),
      isCurrent: () => current,
      timers,
    });
    current = false;
    calls[0].resolve({ members: [member("late")] });
    await settle();
    expect(applied).toEqual([]);
    timers.advance(30_000);
    expect(calls.length).toBe(1);
    expect(timers.active).toBe(0);
  });
});

describe("watchMembers and the catalog", () => {
  test("a read started before the catalog showed a newer list is not applied", async () => {
    const timers = new ManualTimers();
    const { calls, fetch } = manualFetch();
    const applied = [];
    let catalogLists = 0;
    const stop = watchMembers({
      spaceId: "space-1",
      intervalMs: 30_000,
      fetch,
      apply: (spaceId, members) => applied.push(members.map((entry) => entry.username)),
      listsShown: () => catalogLists,
      timers,
    });
    // A removal's catalog shows the list without the member while the read is out.
    catalogLists += 1;
    calls[0].resolve({ members: [member("removed")] });
    await settle();
    expect(applied).toEqual([]);
    timers.advance(30_000);
    calls[1].resolve({ members: [] });
    await settle();
    expect(applied).toEqual([[]]);
    stop();
  });
});
