import { describe, expect, test } from "bun:test";

import {
  LOGOUT_PENDING_KEY,
  SIGNED_OUT_KEY,
  announceSignIn,
  announceSignOut,
  closedClient,
  engineClient,
  logoutPendingScope,
  recordLogoutPending,
  recordSignOut,
  signedOutScope,
} from "./client.ts";
import { ENGINE_ACCOUNTS_CHANNEL, ENGINE_PROTOCOL_VERSION, engineChannelName } from "./protocol.ts";

// The tabs of one browser, in one process: a BroadcastChannel bus, a lock
// manager that grants each lock in the order it was asked, and fake engine
// workers that share one engine database, as the tabs share OPFS.

// 1 ms, not 0: Bun runs a zero timer at once when nothing else is due, and `until`
// would spend its turns before the client's own timers fire.
const later = () => new Promise((resolve) => setTimeout(resolve, 1));

async function until(predicate, what = "the condition") {
  for (let turn = 0; turn < 500; turn++) {
    if (predicate()) return;
    await later();
  }
  throw new Error(`${what} never came`);
}

class Bus {
  channels = new Set();
  open(name) {
    const bus = this;
    const listeners = [];
    const channel = {
      name,
      closed: false,
      /** A muted channel keeps what comes to it, as the channel of a tab whose page hangs. */
      muted: false,
      held: [],
      /** Messages for which this returns true are lost on their way here, once each. */
      loses: null,
      postMessage(message) {
        if (channel.closed) throw new Error("the channel is closed");
        const copy = structuredClone(message);
        for (const other of bus.channels) {
          if (other === channel || other.name !== name) continue;
          setTimeout(() => {
            if (other.closed) return;
            if (other.loses?.(copy)) {
              other.loses = null;
              return;
            }
            if (other.muted) other.held.push(copy);
            else other.deliver(copy);
          }, 0);
        }
      },
      addEventListener(type, listener) {
        if (type === "message") listeners.push(listener);
      },
      deliver(data) {
        for (const listener of listeners) listener({ data });
      },
      unmute() {
        channel.muted = false;
        for (const data of channel.held.splice(0)) channel.deliver(data);
      },
      close() {
        channel.closed = true;
        bus.channels.delete(channel);
      },
    };
    this.channels.add(channel);
    return channel;
  }
}

class Locks {
  queues = new Map();
  request(name, holder) {
    const queue = this.queues.get(name) ?? [];
    this.queues.set(name, queue);
    queue.push(holder);
    if (queue.length === 1) setTimeout(() => holder.granted(), 0);
  }
  /** The holder ended: the next one in the queue gets the lock. */
  drop(name, holder) {
    const queue = this.queues.get(name) ?? [];
    const index = queue.indexOf(holder);
    if (index < 0) return;
    queue.splice(index, 1);
    if (index === 0 && queue.length) setTimeout(() => queue[0].granted(), 0);
  }
  holder(name) {
    return this.queues.get(name)?.[0] ?? null;
  }
}

/** The engine's cache, shared by every worker of the browser. */
class Database {
  saves = new Map();
  writes = 0;
  /** Edits the server refused, and edits that wait for keys, in every space. */
  blocked = 0;
  waitingForKeys = 0;
}

const error = (code, message = code) => ({ code, message });

class FakeWorker {
  listeners = { message: [], error: [] };
  calls = [];
  ended = false;
  /** Writes are made, but their answers are lost, as when the tab closes at that moment. */
  loseAnswers = false;
  lock = null;
  /** Saves are neither made nor answered, as by an engine that hangs. */
  hangSaves = false;
  /** The calls whose answers were lost, which a trap answers. */
  lost = [];
  /** The page's answers to {@link askForToken}. */
  tokens = [];
  /** The access tokens the page told this worker after a refresh. */
  rotated = [];
  #engine = { open: false, keys: new Set() };

  constructor(world, tab) {
    this.world = world;
    this.tab = tab;
  }

  addEventListener(type, listener) {
    this.listeners[type].push(listener);
  }

  post(message) {
    setTimeout(() => {
      if (this.ended) return;
      for (const listener of this.listeners.message) listener({ data: message });
    }, 0);
  }

  granted() {
    if (!this.ended) this.post({ type: "leading" });
  }

  postMessage(message) {
    if (this.ended) return;
    if (message.type === "lead") {
      this.lock = message.lock;
      this.world.locks.request(message.lock, this);
      return;
    }
    if (message.type === "accessToken") {
      this.tokens.push(message);
      return;
    }
    if (message.type === "accessTokenRotated") {
      this.rotated.push(message.token);
      return;
    }
    if (message.type !== "call") return;
    this.calls.push(message.method);
    if (this.hangSaves && message.method === "upsertItem") return;
    let reply;
    try {
      reply = { ok: true, value: this.#run(message.method, message.args) };
    } catch (failure) {
      reply = { ok: false, error: failure };
    }
    if (this.loseAnswers && message.method === "upsertItem") {
      this.lost.push(message.id);
      return;
    }
    this.post({ type: "reply", id: message.id, ...reply });
  }

  #run(method, args) {
    const db = this.world.db;
    if (method === "open") {
      if (this.#engine.open) throw error("internal", "the engine is already open");
      this.#engine.open = true;
      return null;
    }
    if (method === "version") return "test";
    if (!this.#engine.open) throw error("internal", "the engine is not open");
    switch (method) {
      case "registerSpaceKey":
        this.#engine.keys.add(args[0]);
        return null;
      case "upsertItem": {
        const [spaceId, edit, clientOpId] = args;
        const first = db.saves.get(clientOpId);
        if (first) return first.answer;
        if (!this.#engine.keys.has(spaceId)) throw error("missing_key");
        db.writes += 1;
        const answer = { operationId: `op-${db.writes}`, itemId: `item-${db.writes}`, projectionId: `item-${db.writes}` };
        db.saves.set(clientOpId, { spaceId, title: edit.fields.title.value, answer });
        return answer;
      }
      case "listItems":
        return [...db.saves.values()]
          .filter((saved) => !args[0] || saved.spaceId === args[0])
          .map((saved) => ({ spaceId: saved.spaceId, itemId: saved.answer.itemId, title: saved.title }));
      case "spaceStatuses":
        return [...this.#engine.keys].map((spaceId) => ({
          spaceId,
          pending: db.writes,
          blocked: db.blocked,
          waitingForKeys: db.waitingForKeys,
        }));
      case "syncSpaces":
        return {};
      case "close":
      case "signOut":
        this.#engine.open = false;
        return null;
      default:
        throw error("protocol_mismatch", `no ${method}`);
    }
  }

  /** The engine needs an access token, as before a request to the server. */
  askForToken() {
    this.post({ type: "needAccessToken", requestId: this.tokens.length + 1, rejected: null });
  }

  /** The engine panics in a call under way: the worker answers the calls under way and says so. */
  trap() {
    for (const id of this.lost.splice(0)) this.post({ type: "reply", id, ok: false, error: error("engine_restarted") });
    this.post({ type: "trapped" });
  }

  terminate() {
    this.ended = true;
    if (this.lock) this.world.locks.drop(this.lock, this);
  }
}

class Page {
  hidden = false;
  listeners = new Map();
  on(type, listener) {
    const all = this.listeners.get(type) ?? new Set();
    this.listeners.set(type, all);
    all.add(listener);
    return () => all.delete(listener);
  }
  fire(type, persisted = false) {
    for (const listener of this.listeners.get(type) ?? []) listener(persisted);
  }
}

/** Timers a thousand times faster: the client's 10 s waits take 10 ms. */
const fastTimers = {
  setTimeout: (callback, ms) => setTimeout(callback, ms / 1000),
  clearTimeout: (handle) => clearTimeout(handle),
  now: () => Date.now(),
};

/** {@link fastTimers} with a clock that a test moves on. */
function movableTimers() {
  let skew = 0;
  return { ...fastTimers, now: () => Date.now() + skew, advance: (ms) => (skew += ms) };
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** `promise`, or a failure if it does not settle within `ms`. */
const within = (promise, ms = 1_000) =>
  Promise.race([promise, pause(ms).then(() => Promise.reject(new Error(`no answer within ${ms} ms`)))]);

const SCOPE = "a".repeat(64);
const OTHER_SCOPE = "b".repeat(64);
const SPACE = "11111111-1111-4111-8111-111111111111";
const task = (title) => ({ kind: "task", fields: { title: { type: "text", value: title } } });

/** The origin's localStorage, which every tab shares. */
class Storage {
  items = new Map();
  getItem(key) {
    return this.items.get(key) ?? null;
  }
  setItem(key, value) {
    this.items.set(key, String(value));
  }
  removeItem(key) {
    this.items.delete(key);
  }
}

class World {
  bus = new Bus();
  locks = new Locks();
  db = new Database();
  storage = new Storage();

  /** Another tab signs in to `scope`. */
  signIn(scope) {
    announceSignIn(scope, (name) => this.bus.open(name), this.storage);
  }

  /** A tab signed in to `scope`; its bootstrap opens the engine and registers the space's key. */
  tab({ scope = SCOPE, protocolVersion, lifetime = 1, timers, keysRegistered, bootstrap, accessTokens } = {}) {
    const world = this;
    const tab = { workers: [], page: new Page(), bootstraps: 0, events: [], channels: [], unsent: [] };
    tab.client = engineClient({
      scope,
      lifetime,
      protocolVersion,
      timers,
      createWorker: () => {
        const worker = new FakeWorker(world, tab);
        tab.workers.push(worker);
        return worker;
      },
      openChannel: (name) => {
        const channel = world.bus.open(name);
        tab.channels.push(channel);
        return channel;
      },
      page: { on: (type, listener) => tab.page.on(type, listener), hidden: () => tab.page.hidden },
      storage: world.storage,
      accessTokens: accessTokens ?? (async () => ({ token: "access" })),
      onUnsent: (count) => tab.unsent.push(count),
      bootstrap: async (engine) => {
        tab.bootstraps += 1;
        await engine.call("open", [{ scope }]);
        await bootstrap?.(tab.bootstraps);
        await keysRegistered;
        await engine.call("registerSpaceKey", [SPACE, 1, new Uint8Array(32), "0"]);
      },
    });
    for (const name of ["changed", "status", "leader", "stopped", "unresponsive", "catalogChanged", "accessTokenRotated"]) {
      tab.client.on(name, (data) => tab.events.push([name, data]));
    }
    Object.defineProperty(tab, "worker", { get: () => tab.workers.at(-1) });
    return tab;
  }
}

describe("the engine client", () => {
  test("a_request_is_answered_by_the_leader", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();

    const saved = await second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);

    expect(saved).toEqual({ operationId: "op-1", itemId: "item-1", projectionId: "item-1" });
    expect(first.worker.calls).toContain("upsertItem");
    // The second tab's worker only waits for the lock: it was never called.
    expect(second.workers.flatMap((worker) => worker.calls)).toEqual([]);
    expect(second.client.isLeader).toBe(false);
    await until(() => second.events.some(([name]) => name === "changed"), "the changed event");
    expect(second.events).toContainEqual(["changed", { spaceIds: [SPACE] }]);
    expect(await second.client.call("listItems", [SPACE])).toEqual([{ spaceId: SPACE, itemId: "item-1", title: "Milk" }]);
  });

  test("only_the_owner_tab_counts_the_unsent_and_stuck_edits", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    await until(() => first.unsent.length > 0, "the first count");
    expect(first.unsent).toEqual([0]);
    const second = world.tab();

    // A save through the follower: the owner reads the statuses and counts it.
    world.db.blocked = 1;
    world.db.waitingForKeys = 2;
    await second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => first.unsent.length > 1, "the count after the save");
    expect(first.unsent).toEqual([0, 4]);
    await until(() => second.events.some(([name]) => name === "status"), "the status event in the follower");
    // The follower hears of the statuses, but never counts them: one tab writes the mark.
    expect(second.unsent).toEqual([]);
  });

  test("the_catalog_calls_of_a_tab_that_does_not_own_the_engine_are_refused_and_never_forwarded", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();
    for (const [method, args] of [["unregisterSpaceKey", [SPACE]], ["holdEditsOfMissingSpaces", [[SPACE]]]]) {
      await expect(second.client.call(method, args)).rejects.toMatchObject({ code: "engine_restarted" });
    }
    await pause(5);
    // The owner never ran them: its registered keys would not learn of them.
    expect(first.worker.calls).not.toContain("unregisterSpaceKey");
    expect(first.worker.calls).not.toContain("holdEditsOfMissingSpaces");
    expect(second.client.isLeader).toBe(false);
    // The owner itself runs them in its engine (this fake worker does not answer them).
    await first.client.call("holdEditsOfMissingSpaces", [[SPACE]]).catch(() => {});
    expect(first.worker.calls).toContain("holdEditsOfMissingSpaces");
  });

  test("a_pending_request_is_retried_after_the_leader_changes", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();
    // The first owner writes the save, and closes before its answer leaves.
    first.worker.loseAnswers = true;
    const saving = second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => world.db.writes === 1, "the first write");
    first.page.fire("pagehide");

    // The second tab takes the lock, registers its keys, then sends the save again.
    expect(await saving).toEqual({ operationId: "op-1", itemId: "item-1", projectionId: "item-1" });
    expect(second.client.isLeader).toBe(true);
    const engineCalls = second.worker.calls.filter((method) => method !== "spaceStatuses");
    expect(engineCalls).toEqual(["open", "registerSpaceKey", "upsertItem"]);
    expect(world.db.writes).toBe(1);
    expect(second.events).toContainEqual(["leader", { isLocal: true }]);
  });

  test("a_request_of_another_account_is_refused", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    // A tab of another account, on this account's channel.
    const stranger = world.bus.open(engineChannelName(SCOPE));
    const answers = [];
    stranger.addEventListener("message", ({ data }) => answers.push(data));
    stranger.postMessage({
      kind: "request", scope: OTHER_SCOPE, lifetime: 1, protocolVersion: ENGINE_PROTOCOL_VERSION, from: "stranger",
      requestId: "r-1", method: "upsertItem", args: [SPACE, task("Theirs"), "save-1"],
    });

    await until(() => answers.some((answer) => answer.kind === "reply"), "the refusal");
    const reply = answers.find((answer) => answer.kind === "reply");
    expect(reply).toMatchObject({ to: "stranger", requestId: "r-1", ok: false, error: { code: "account_changed" } });
    expect(reply.scope).toBe(SCOPE);
    expect(first.worker.calls).not.toContain("upsertItem");
    expect(world.db.writes).toBe(0);
  });

  test("an_older_protocol_is_told_to_reload", async () => {
    const world = new World();
    const older = world.tab();
    await until(() => older.client.isLeader, "the older tab's lead");

    const newer = world.tab({ protocolVersion: ENGINE_PROTOCOL_VERSION + 1 });

    await until(() => newer.client.isLeader, "the newer tab's lead");
    expect(older.events).toContainEqual(["stopped", { reason: "protocol_mismatch" }]);
    expect(older.client.isLeader).toBe(false);
    expect(older.workers.every((worker) => worker.ended)).toBe(true);
    await expect(older.client.call("listItems", [SPACE])).rejects.toMatchObject({ code: "protocol_mismatch" });
    expect(await newer.client.call("upsertItem", [SPACE, task("Milk"), "save-1"])).toMatchObject({ itemId: "item-1" });
  });

  test("a_call_with_keys_takes_the_engine_first", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();

    await second.client.call("registerSpaceKey", [SPACE, 2, new Uint8Array(32), "5"]);

    expect(second.client.isLeader).toBe(true);
    expect(first.client.isLeader).toBe(false);
    // The key went to the second tab's own worker, never over the channel.
    expect(second.worker.calls.filter((method) => method === "registerSpaceKey")).toHaveLength(2);
    expect(first.workers.flatMap((worker) => worker.calls).filter((method) => method === "registerSpaceKey")).toHaveLength(1);
  });

  test("a_trap_answers_engine_restarted_and_starts_a_new_engine", async () => {
    const world = new World();
    const only = world.tab();
    await until(() => only.client.isLeader, "the lead");
    const trapped = only.worker;
    // The engine writes the save and panics before it answers.
    trapped.loseAnswers = true;
    const saving = only.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => world.db.writes === 1, "the write");
    trapped.trap();

    // The trapped call is not sent again by itself: it may be what panics.
    await expect(saving).rejects.toMatchObject({ code: "engine_restarted" });
    await until(() => trapped.ended && only.workers.length === 2 && only.client.isLeader, "the new engine");
    expect(only.bootstraps).toBe(2);
    // The caller sends it again with the same clientOpId: the first save answers.
    expect(await only.client.call("upsertItem", [SPACE, task("Milk"), "save-1"])).toEqual({
      operationId: "op-1", itemId: "item-1", projectionId: "item-1",
    });
    expect(world.db.writes).toBe(1);
  });

  test("a_catalog_change_is_told_to_the_other_tabs_of_the_account_without_keys", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();
    await second.client.call("version", []);
    const posted = [];
    for (const channel of second.channels) {
      const post = channel.postMessage.bind(channel);
      channel.postMessage = (message) => {
        posted.push(message);
        post(message);
      };
    }

    second.client.catalogChanged();

    await until(() => first.events.some(([name]) => name === "catalogChanged"), "the owner hearing of it");
    expect(first.events).toContainEqual(["catalogChanged", {}]);
    // Only the tab that changed it knows it already; the message carries nothing but the account.
    expect(second.events.some(([name]) => name === "catalogChanged")).toBe(false);
    const told = posted.find((message) => message.kind === "catalogChanged");
    expect(Object.keys(told).sort()).toEqual(["from", "kind", "lifetime", "protocolVersion", "scope"]);
    // The owner did not change.
    expect(first.client.isLeader).toBe(true);
    expect(second.client.isLeader).toBe(false);
  });

  test("sign_out_in_a_follower_stops_the_leader", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();
    await second.client.call("version", []);

    await second.client.signOut();

    await until(() => first.events.some(([name]) => name === "stopped"), "the leader's stop");
    expect(first.events).toContainEqual(["stopped", { reason: "signed_out" }]);
    expect(second.events).toContainEqual(["stopped", { reason: "signed_out" }]);
    expect(first.worker.calls).toContain("signOut");
    await until(() => first.worker.ended, "the end of the leader's worker");
    expect(world.locks.holder(engineChannelName(SCOPE))).toBeNull();
    expect(second.workers.every((worker) => worker.ended)).toBe(true);
  });

  test("a_sign_out_from_a_tab_without_a_client_stops_the_owner_and_frees_the_lock", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");

    // Another account's sign-out does not touch this one.
    announceSignOut(OTHER_SCOPE, (name) => world.bus.open(name));
    await first.client.call("version", []);
    expect(first.events.some(([name]) => name === "stopped")).toBe(false);

    // A tab whose own client is gone (or never started) deletes the account's data.
    announceSignOut(SCOPE, (name) => world.bus.open(name));

    await until(() => first.events.some(([name]) => name === "stopped"), "the owner's stop");
    expect(first.events).toContainEqual(["stopped", { reason: "signed_out" }]);
    expect(first.worker.calls).toContain("signOut");
    await until(() => first.worker.ended, "the end of the owner's worker");
    expect(world.locks.holder(engineChannelName(SCOPE))).toBeNull();
  });

  test("signing_in_to_another_account_stops_this_one", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");

    const other = world.tab({ scope: OTHER_SCOPE });

    await until(() => first.events.some(([name]) => name === "stopped"), "the old account's stop");
    expect(first.events).toContainEqual(["stopped", { reason: "account_changed" }]);
    expect(first.worker.calls).toContain("close");
    await until(() => world.locks.holder(engineChannelName(SCOPE)) === null, "the old account's lock");
    await until(() => other.client.isLeader, "the new account's lead");
    await expect(first.client.call("listItems", [])).rejects.toMatchObject({ code: "account_changed" });
  });

  test("a_tab_whose_calls_are_not_taken_says_so_and_asks_for_the_engine", async () => {
    const world = new World();
    const first = world.tab({ timers: fastTimers });
    await until(() => first.client.isLeader, "the first tab's lead");
    // The owner's page hangs in the background; the second tab is in front.
    for (const channel of first.channels) channel.muted = true;
    first.page.hidden = true;
    const second = world.tab({ timers: fastTimers });

    const saving = second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => second.events.some(([name]) => name === "unresponsive"), "the unresponsive event");
    expect(second.events).toContainEqual(["unresponsive", { waiting: true }]);

    // The owner's page comes back: it sees the request for the engine and lets go.
    for (const channel of first.channels) channel.unmute();
    expect(await saving).toMatchObject({ itemId: "item-1" });
    expect(world.db.writes).toBe(1);
    await until(() => second.client.isLeader, "the second tab's lead");
    expect(second.events).toContainEqual(["unresponsive", { waiting: false }]);
  });

  test("a_pending_call_goes_to_the_next_owner_tab", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();
    const third = world.tab();
    await third.client.call("version", []);
    // The first owner takes the save and closes before it runs it.
    first.worker.hangSaves = true;
    const saving = third.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => first.worker.calls.includes("upsertItem"), "the first owner's call");
    first.page.fire("pagehide");

    expect(await saving).toEqual({ operationId: "op-1", itemId: "item-1", projectionId: "item-1" });
    expect(second.client.isLeader).toBe(true);
    expect(second.worker.calls).toContain("upsertItem");
    expect(world.db.writes).toBe(1);
  });

  test("a_new_owner_serves_calls_only_after_its_bootstrap", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    let register;
    const second = world.tab({ keysRegistered: new Promise((resolve) => (register = resolve)) });
    const third = world.tab();
    await third.client.call("version", []);
    first.page.fire("pagehide");
    await until(() => second.worker.calls.includes("open"), "the second tab's bootstrap");

    // The save reaches the new owner while it has opened the engine but not registered its keys.
    const saving = third.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    for (let turn = 0; turn < 20; turn++) await later();
    expect(second.worker.calls).toEqual(["open"]);
    register();

    expect(await saving).toMatchObject({ itemId: "item-1" });
    expect(second.worker.calls.filter((method) => method !== "spaceStatuses")).toEqual(["open", "registerSpaceKey", "upsertItem"]);
  });

  test("an_older_tab_still_stops_a_newer_one_on_sign_in_and_sign_out", async () => {
    const newer = ENGINE_PROTOCOL_VERSION + 1;
    const older = (body) => ({ ...body, lifetime: 1, protocolVersion: ENGINE_PROTOCOL_VERSION, from: "older-tab" });

    // An older tab signs in to another account: the newer owner of this one stops.
    const world = new World();
    const owner = world.tab({ protocolVersion: newer });
    await until(() => owner.client.isLeader, "the owner's lead");
    world.bus.open(ENGINE_ACCOUNTS_CHANNEL).postMessage(older({ kind: "signIn", scope: OTHER_SCOPE }));
    await until(() => owner.events.some(([name]) => name === "stopped"), "the stop on sign-in");
    expect(owner.events).toContainEqual(["stopped", { reason: "account_changed" }]);
    await until(() => world.locks.holder(engineChannelName(SCOPE)) === null, "the free lock");

    // An older tab of this account signs out: the newer owner signs its engine out.
    const other = new World();
    const second = other.tab({ protocolVersion: newer });
    await until(() => second.client.isLeader, "the owner's lead");
    other.bus.open(engineChannelName(SCOPE)).postMessage(older({ kind: "signOut", scope: SCOPE }));
    await until(() => second.events.some(([name]) => name === "stopped"), "the stop on sign-out");
    expect(second.events).toContainEqual(["stopped", { reason: "signed_out" }]);
    expect(second.worker.calls).toContain("signOut");
  });

  test("a_successful_retry_of_a_failed_bootstrap_serves_again", async () => {
    const world = new World();
    const timers = movableTimers();
    let release;
    const only = world.tab({
      timers,
      bootstrap: async (attempt) => {
        if (attempt === 1) throw error("unavailable", "the engine could not start");
        if (attempt === 2) await new Promise((resolve) => (release = resolve));
      },
    });
    await until(() => only.client.isLeader, "the lead of the failed engine");
    await expect(only.client.call("listItems", [SPACE])).rejects.toMatchObject({ code: "unavailable" });

    // Later, a call tries the bootstrap again; meanwhile the cycle starts and a key call comes.
    timers.advance(5_000);
    const listing = only.client.call("listItems", [SPACE]);
    await until(() => only.bootstraps === 2 && release, "the second bootstrap");
    only.client.startAutoSync(10_000);
    const keying = only.client.call("registerSpaceKey", [SPACE, 2, new Uint8Array(32), "5"]);
    await pause(30);
    release();

    expect(await listing).toEqual([]);
    expect(await keying).toBeNull();
    await until(() => only.worker.calls.includes("syncSpaces"), "the automatic cycle");
    expect(only.client.isLeader).toBe(true);
    expect(only.events.filter(([name]) => name === "leader")).toEqual([["leader", { isLocal: true }]]);
  });

  test("a_lone_tab_does_not_wait_for_another_tab_while_it_bootstraps", async () => {
    const world = new World();
    let register;
    const only = world.tab({ timers: fastTimers, keysRegistered: new Promise((resolve) => (register = resolve)) });

    // Called before the tab has the lock, and served after a bootstrap longer than 10 s.
    const listing = only.client.call("listItems", [SPACE]);
    await until(() => only.worker.calls.includes("open"), "the bootstrap");
    await pause(40);
    register();

    expect(await listing).toEqual([]);
    expect(only.events.filter(([name]) => name === "unresponsive")).toEqual([]);
  });

  test("a_follower_notices_an_owner_that_hangs_after_it_took_the_call", async () => {
    const world = new World();
    const first = world.tab({ timers: fastTimers });
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab({ timers: fastTimers });
    await second.client.call("version", []);
    first.worker.hangSaves = true;
    const saving = second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => first.worker.calls.includes("upsertItem"), "the owner's call");

    // The owner's page hangs in the background after it took the call.
    for (const channel of first.channels) channel.muted = true;
    first.page.hidden = true;
    await until(() => second.events.some(([name]) => name === "unresponsive"), "the unresponsive event");
    expect(second.events).toContainEqual(["unresponsive", { waiting: true }]);

    // It comes back, sees the request for the engine and lets go.
    for (const channel of first.channels) channel.unmute();
    expect(await within(saving)).toMatchObject({ itemId: "item-1" });
    expect(world.db.writes).toBe(1);
    expect(second.client.isLeader).toBe(true);
  });

  test("a_lost_reply_is_asked_for_again", async () => {
    const world = new World();
    const first = world.tab({ timers: fastTimers });
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab({ timers: fastTimers });
    await second.client.call("version", []);
    // The reply comes while the follower is in the back-forward cache.
    for (const channel of second.channels) channel.loses = (message) => message.kind === "reply" && message.value?.itemId;

    const saved = await within(second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]));

    expect(saved).toEqual({ operationId: "op-1", itemId: "item-1", projectionId: "item-1" });
    // The owner ran the call again, and the engine answered as the first time.
    expect(first.worker.calls.filter((method) => method === "upsertItem")).toHaveLength(2);
    expect(world.db.writes).toBe(1);
    expect(second.client.isLeader).toBe(false);
  });

  test("an_owner_takes_calls_only_once_its_bootstrap_is_done", async () => {
    const world = new World();
    const first = world.tab({ timers: fastTimers });
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab({ timers: fastTimers, keysRegistered: new Promise(() => {}) });
    const third = world.tab({ timers: fastTimers });
    await third.client.call("version", []);
    first.page.fire("pagehide");
    await until(() => second.worker.calls.includes("open"), "the second tab's bootstrap");

    // The new owner's bootstrap hangs: it does not take the call, so the tab says so.
    void third.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]).catch(() => {});
    await until(() => third.events.some(([name]) => name === "unresponsive"), "the unresponsive event");
    expect(third.events).toContainEqual(["unresponsive", { waiting: true }]);
    expect(world.db.writes).toBe(0);
  });

  test("a_restored_tab_of_another_account_stops_instead_of_rejoining", async () => {
    const world = new World();
    world.signIn(SCOPE);
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");

    // The tab goes into the back-forward cache, and misses another account's sign-in.
    first.page.fire("pagehide");
    for (const channel of first.channels) channel.muted = true;
    world.signIn(OTHER_SCOPE);
    await pause(5);
    for (const channel of first.channels) {
      channel.held.length = 0;
      channel.unmute();
    }
    first.page.fire("pageshow", true);

    await until(() => first.events.some(([name]) => name === "stopped"), "the stop");
    expect(first.events).toContainEqual(["stopped", { reason: "account_changed" }]);
    expect(first.workers).toHaveLength(1);
    expect(first.worker.ended).toBe(true);
    expect(world.locks.holder(engineChannelName(SCOPE))).toBeNull();
    await expect(first.client.call("listItems", [])).rejects.toMatchObject({ code: "account_changed" });
  });

  test("a_restored_tab_whose_account_signed_out_stops_without_the_network", async () => {
    const world = new World();
    world.signIn(SCOPE);
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");

    // The tab goes into the back-forward cache and misses the account's sign-out,
    // which the device keeps.
    first.page.fire("pagehide");
    for (const channel of first.channels) channel.muted = true;
    recordSignOut(SCOPE, world.storage);
    announceSignOut(SCOPE, (name) => world.bus.open(name));
    await pause(5);
    for (const channel of first.channels) {
      channel.held.length = 0;
      channel.unmute();
    }
    first.page.fire("pageshow", true);

    await until(() => first.events.some(([name]) => name === "stopped"), "the stop");
    expect(first.events).toContainEqual(["stopped", { reason: "signed_out" }]);
    expect(first.workers).toHaveLength(1);
    expect(world.locks.holder(engineChannelName(SCOPE))).toBeNull();
  });

  test("a_tab_that_missed_the_sign_out_stops_when_the_device_records_it", async () => {
    const world = new World();
    world.signIn(SCOPE);
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    // The channel loses the message; the record reaches the tab as a storage event.
    for (const channel of first.channels) channel.muted = true;
    recordSignOut(SCOPE, world.storage);
    first.page.fire("storage");

    await until(() => first.events.some(([name]) => name === "stopped"), "the stop");
    expect(first.events).toContainEqual(["stopped", { reason: "signed_out" }]);
    first.worker.askForToken();
    await pause(5);
    expect(first.worker.tokens.every((answer) => answer.token === undefined)).toBe(true);
  });

  test("a_sign_out_of_another_account_does_not_stop_this_tab", async () => {
    const world = new World();
    world.signIn(SCOPE);
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    recordSignOut(OTHER_SCOPE, world.storage);
    first.page.fire("storage");
    first.page.fire("pagehide");
    first.page.fire("pageshow", true);
    await until(() => first.workers.length === 2 && first.client.isLeader, "the lead after the return");
    expect(first.events.filter(([name]) => name === "stopped")).toEqual([]);
  });

  test("a_sign_in_clears_the_sign_out_and_the_pending_logout", async () => {
    const world = new World();
    recordSignOut(SCOPE, world.storage);
    recordLogoutPending(SCOPE, world.storage);
    expect(signedOutScope(world.storage)).toBe(SCOPE);
    expect(logoutPendingScope(world.storage)).toBe(SCOPE);
    // The records hold the scope and an id, nothing else.
    expect(world.storage.getItem(SIGNED_OUT_KEY)).toMatch(new RegExp(`^${SCOPE} [0-9a-f-]{36}$`));
    expect(world.storage.getItem(LOGOUT_PENDING_KEY)).toBe(SCOPE);

    world.signIn(OTHER_SCOPE);
    expect(signedOutScope(world.storage)).toBe(null);
    expect(logoutPendingScope(world.storage)).toBe(null);
  });

  test("an_engine_gets_no_token_once_another_account_signed_in", async () => {
    const world = new World();
    world.signIn(SCOPE);
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    first.worker.askForToken();
    await until(() => first.worker.tokens.length === 1, "the first token");
    expect(first.worker.tokens[0]).toMatchObject({ token: "access" });

    // Another account signs in; this tab has not heard of it yet.
    for (const channel of first.channels) channel.muted = true;
    world.signIn(OTHER_SCOPE);
    first.worker.askForToken();

    await until(() => first.worker.tokens.length === 2, "the second answer");
    expect(first.worker.tokens[1]).toMatchObject({ code: "unavailable" });
    expect(first.worker.tokens[1].token).toBeUndefined();
    await until(() => first.events.some(([name]) => name === "stopped"), "the stop");
    expect(first.events).toContainEqual(["stopped", { reason: "account_changed" }]);
  });

  test("a_sign_in_that_never_finished_does_not_stop_a_later_tab", async () => {
    const world = new World();
    // A sign-in to another account was announced, and then failed (a wrong password).
    world.signIn(OTHER_SCOPE);
    const tab = world.tab();
    await until(() => tab.client.isLeader, "the lead");

    tab.worker.askForToken();
    await until(() => tab.worker.tokens.length === 1, "the token");
    expect(tab.worker.tokens[0]).toMatchObject({ token: "access" });
    // Back from the back-forward cache, it takes the engine again.
    tab.page.fire("pagehide");
    tab.page.fire("pageshow", true);
    await until(() => tab.workers.length === 2 && tab.client.isLeader, "the lead after the return");
    expect(tab.events.filter(([name]) => name === "stopped")).toEqual([]);

    // A sign-in announced after this tab started still stops it, even to the same other account.
    world.signIn(OTHER_SCOPE);
    for (const channel of tab.channels) channel.muted = true;
    tab.worker.askForToken();
    await until(() => tab.worker.tokens.length === 1, "the refusal");
    expect(tab.worker.tokens[0]).toMatchObject({ code: "unavailable" });
  });

  test("a_retried_bootstrap_that_hangs_does_not_take_calls", async () => {
    const world = new World();
    const timers = movableTimers();
    const first = world.tab({
      timers,
      bootstrap: async (attempt) => {
        if (attempt === 1) throw error("unavailable", "the engine could not start");
        await new Promise(() => {});
      },
    });
    await until(() => first.client.isLeader, "the lead of the failed engine");
    const second = world.tab({ timers: fastTimers });

    // After the retry delay, the follower's call makes the owner try again, and that hangs.
    timers.advance(5_000);
    void second.client.call("listItems", [SPACE]).catch(() => {});
    await until(() => first.bootstraps === 2, "the retry");
    await until(() => second.events.some(([name]) => name === "unresponsive"), "the unresponsive event");
    expect(second.events).toContainEqual(["unresponsive", { waiting: true }]);
  });

  test("a_rotated_token_goes_to_the_owner_tabs_worker", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");

    first.client.accessTokenRotated("rotated");

    expect(first.worker.rotated).toEqual(["rotated"]);
    // The owner's own token: nothing goes to the other tabs, and its page has it already.
    expect(first.events.filter(([name]) => name === "accessTokenRotated")).toEqual([]);
  });

  test("a_followers_rotated_token_reaches_the_leaders_worker", async () => {
    const world = new World();
    const first = world.tab();
    await until(() => first.client.isLeader, "the first tab's lead");
    const second = world.tab();
    await pause(5);

    second.client.accessTokenRotated("rotated");
    // An empty token is never sent.
    second.client.accessTokenRotated(" ");

    await until(() => first.worker.rotated.length > 0, "the token in the leader's worker");
    await pause(5);
    expect(first.worker.rotated).toEqual(["rotated"]);
    // The leader's page keeps it too, so that its answers to the engine know it.
    expect(first.events).toContainEqual(["accessTokenRotated", { token: "rotated" }]);
    // The follower's worker only waits for the lock: its bootstrap reads the page's token.
    expect(second.workers.flatMap((worker) => worker.rotated)).toEqual([]);
    expect(second.events.filter(([name]) => name === "accessTokenRotated")).toEqual([]);
  });

  test("a_token_of_another_account_stops_the_client", async () => {
    const world = new World();
    // The page's refresh found another account's session (see accessTokenAnswers).
    let answer = { token: "access" };
    const tab = world.tab({ accessTokens: async () => answer });
    await until(() => tab.client.isLeader, "the lead");
    answer = { code: "account_changed" };

    tab.worker.askForToken();

    await until(() => tab.events.some(([name]) => name === "stopped"), "the stop");
    expect(tab.events).toContainEqual(["stopped", { reason: "account_changed" }]);
    await until(() => tab.worker.ended, "the end of the worker");
    expect(world.locks.holder(engineChannelName(SCOPE))).toBeNull();
    await expect(tab.client.call("listItems", [])).rejects.toMatchObject({ code: "account_changed" });
  });

  test("a_call_held_while_a_failed_bootstrap_is_retried_is_taken_and_answered_once", async () => {
    const world = new World();
    const timers = movableTimers();
    let release;
    const first = world.tab({
      timers,
      bootstrap: async (attempt) => {
        if (attempt === 1) throw error("unavailable", "the engine could not start");
        await new Promise((resolve) => (release = resolve));
      },
    });
    await until(() => first.client.isLeader, "the lead of the failed engine");
    const second = world.tab();
    const heard = [];
    world.bus.open(engineChannelName(SCOPE)).addEventListener("message", ({ data }) => heard.push(data));

    // After the retry delay the follower's save makes the owner try again; the owner holds it.
    timers.advance(5_000);
    const saving = second.client.call("upsertItem", [SPACE, task("Milk"), "save-1"]);
    await until(() => first.bootstraps === 2 && release, "the retry");
    await pause(5);
    const request = heard.find((message) => message.kind === "request" && message.method === "upsertItem");
    const answers = (kind) => heard.filter((message) => message.kind === kind && message.requestId === request.requestId);
    expect(answers("ack")).toEqual([]);
    release();

    expect(await within(saving)).toEqual({ operationId: "op-1", itemId: "item-1", projectionId: "item-1" });
    await pause(5);
    expect(answers("ack")).toHaveLength(1);
    expect(answers("reply")).toHaveLength(1);
    expect(first.worker.calls.filter((method) => method === "upsertItem")).toHaveLength(1);
    expect(world.db.writes).toBe(1);
  });
});

describe("the end of a client", () => {
  test("a_call_to_a_closed_client_fails_as_closed", async () => {
    const world = new World();
    const tab = world.tab();
    await until(() => tab.client.isLeader, "the tab's lead");
    await tab.client.close();
    const failure = await tab.client.call("listItems", [SPACE]).catch((error) => error);
    expect(closedClient(failure)).toBe(true);
  });

  test("a_signed_out_client_and_other_failures_are_not_closed", async () => {
    const world = new World();
    const tab = world.tab();
    await until(() => tab.client.isLeader, "the tab's lead");
    await tab.client.signOut();
    const failure = await tab.client.call("listItems", [SPACE]).catch((error) => error);
    expect(failure.code).toBe("session_ended");
    expect(closedClient(failure)).toBe(false);
    expect(closedClient({ code: "internal", message: "the engine client is closed" })).toBe(false);
    expect(closedClient(undefined)).toBe(false);
  });
});
