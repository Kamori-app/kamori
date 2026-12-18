import { expect, test, type Page, type Route } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { decode, encode } from "@msgpack/msgpack";

// Real Chromium, Web Locks, BroadcastChannel, HttpOnly cookies, IndexedDB, OPFS,
// the production auth client, AppWorkspace, the engine client and the web app's
// own engine worker with the real engine WASM. Only the app shell and the HTTP
// peer are synthetic; the peer answers errors in Kamori's format.
const space = "00000000-0000-0000-0000-000000000041";
let server: ReturnType<typeof createServer>;
let origin: string;
/** The same peer under another origin: another Kamori endpoint for the same account names. */
let otherOrigin: string;
let bundle: string;
let engineWorker: string;
/** What the server serves, by path; a test may patch the worker for its own run. */
let files: Record<string, { type: string; body: string | Buffer }>;

// The refresh peer of the cookie tests: under `/alice` and `/bob`, each path names a session.
let refreshes: { session: string; cookie: string; csrf: string; id: string }[];
let bootstraps: { session: string; cookie: string }[];
let rotations: Map<string, string>;
let failure: "none" | "lost" | "partial";
let holdRefresh: (() => Promise<void>) | undefined;
/** While set, the catalog's requests wait for it before their access token is read. */
let holdCatalog: Promise<void> | undefined;
/** The catalog requests the peer has taken, held or not. */
let catalogRequests: number;

// The API peer of the engine and the catalog at the origin's root, per endpoint (its
// host: `origin` or `otherOrigin`) and account. The account of a request is the one
// its access token was issued to. Kamori's API must be an origin without a path.
type Stored = { space_seq: number; received_at_unix_ms: number; envelope: Record<string, any> };
type Cloud = { operations: Stored[]; devices: { device_id: string; signing_public_key: Uint8Array }[] };
let clouds: Map<string, Cloud>;
let tokens: Map<string, string>;
/** Whose session the API endpoints' refresh cookie holds; null once it ended. */
let apiSession: string | null;
/** The API's logouts, by the account of their access token. */
let logouts: string[];
/** The engine's log requests are refused with 503 while this is false. */
let online: boolean;

/** A request of the engine to the log, as the peer saw it. */
type LogRequest = {
  method: string; endpoint: string; path: string; account: string; token: string;
  clientOpId?: string; outcome: number | "held" | "lost" | "pending";
  /** The browser closed the connection before the peer answered. */
  aborted: boolean;
};
type Match = (request: LogRequest) => boolean;
type Rule =
  | { match: Match; kind: "hold"; held: (() => void)[] }
  | { match: Match; kind: "refuse"; status: number; code: string }
  | { match: Match; kind: "lose" };
let rules: Rule[];
let logRequests: LogRequest[];
/** Requests the peer could not answer. */
let failures: string[];

const appendsOf = (account?: string): Match => request =>
  request.method === "POST" && request.path === "/operations" && (!account || request.account === account);

// Kamori's error body, so that the client reads these refusals as it reads the server's.
const fail = (response: ServerResponse, status: number, code: string, message: string) => {
  response.writeHead(status, { "content-type": "application/msgpack" });
  response.end(encode({ code, message, request_id: randomUUID() }));
};
const reply = (response: ServerResponse, body: unknown) => {
  response.writeHead(200, { "content-type": "application/msgpack" });
  response.end(encode(body));
};
const body = async (request: IncomingMessage): Promise<any> => {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.from(chunk));
  return chunks.length ? decode(Buffer.concat(chunks)) : {};
};
const cloudOf = (endpoint: string, account: string): Cloud => {
  const key = `${endpoint}:${account}`;
  if (!clouds.has(key)) clouds.set(key, { operations: [], devices: [] });
  return clouds.get(key)!;
};
const hostOf = (endpoint: string) => new URL(endpoint).host;

test.beforeAll(async () => {
  const build = (script: string, ...args: string[]) => {
    const compiled = spawnSync("bun", [new URL(`../fixtures/${script}`, import.meta.url).pathname, ...args], {
      encoding: "utf8", maxBuffer: 16 * 1024 * 1024,
    });
    if (compiled.status !== 0) throw new Error(compiled.stderr || compiled.stdout);
    return compiled.stdout;
  };
  bundle = build("browserDurability.bundle.mjs");
  // The web app's engine worker as it is; its glue fetches the engine module beside it.
  engineWorker = build("webEngine.bundle.mjs", "app-worker");
  const wasm = new URL("../../../apps/web-frontend/src/lib/wasm/", import.meta.url);
  files = {
    "/fixture.js": { type: "text/javascript", body: bundle },
    "/worker.ts": { type: "text/javascript", body: engineWorker },
    // Reads and writes the engine's files in OPFS for the tests (`opfsHelper.ts`).
    "/opfs-helper.js": { type: "text/javascript", body: build("webEngine.bundle.mjs", "helper") },
    "/crypto_core_lib_bg.wasm": { type: "application/wasm", body: readFileSync(new URL("crypto-core-lib/crypto_core_lib_bg.wasm", wasm)) },
    "/kamori_engine_bg.wasm": { type: "application/wasm", body: readFileSync(new URL("kamori-engine/kamori_engine_bg.wasm", wasm)) },
    "/": { type: "text/html", body: '<!doctype html><html><body><script type="module" src="/fixture.js"></script></body></html>' },
    // A page of the same origin to leave the app for, so that it goes to the back-forward cache.
    "/away": { type: "text/html", body: "<!doctype html><html><body>Away from Kamori</body></html>" },
  };
  server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url!, origin);
      const file = files[url.pathname];
      if (file && request.method === "GET") {
        response.writeHead(200, { "content-type": file.type }); response.end(file.body); return;
      }
      // `otherOrigin` is another origin to the page: it answers as Kamori does, with CORS.
      if (request.headers.origin) {
        response.setHeader("access-control-allow-origin", request.headers.origin);
        response.setHeader("access-control-allow-credentials", "true");
        response.setHeader("vary", "origin");
      }
      if (request.method === "OPTIONS") {
        response.setHeader("access-control-allow-methods", "GET,POST,PUT,DELETE,OPTIONS");
        response.setHeader("access-control-allow-headers", request.headers["access-control-request-headers"] ?? "");
        response.writeHead(204); response.end(); return;
      }
      const first = url.pathname.split("/")[1];
      const cookieSession = first === "alice" || first === "bob" ? first : null;
      const endpoint = cookieSession ?? request.headers.host!;
      const path = cookieSession ? url.pathname.slice(first.length + 1) : url.pathname;
      const cookie = /(?:^|; )refresh=([^;]*)/.exec(request.headers.cookie ?? "")?.[1] ?? "A";
      if (path === "/auth/csrf") {
        bootstraps.push({ session: endpoint, cookie }); reply(response, { csrf_token: cookie }); return;
      }
      if (path === "/auth/refresh") {
        const payload = await body(request);
        const csrf = request.headers["x-kamori-csrf-token"] as string;
        refreshes.push({ session: endpoint, cookie, csrf, id: payload.rotation_request_id });
        if (csrf !== cookie) { fail(response, 401, "unauthenticated", "csrf token mismatch"); return; }
        if (holdRefresh) await holdRefresh();
        const username = cookieSession ?? apiSession;
        if (!username) { fail(response, 401, "unauthenticated", "The session has ended"); return; }
        const key = `${endpoint}:${cookie}:${payload.rotation_request_id}`;
        const next = rotations.get(key) ?? `${cookie}1`;
        rotations.set(key, next);
        tokens.set(`access-${next}`, username);
        const outcome = failure; failure = "none";
        const encoded = encode({ access_token: `access-${next}`, csrf_token: next, username });
        response.writeHead(200, { "content-type": "application/msgpack", "content-length": encoded.length,
          "connection": "close", ...(outcome === "lost" ? {} : { "set-cookie": `refresh=${next}; HttpOnly; SameSite=Strict; Path=/${cookieSession ?? ""}` }) });
        response.end(outcome !== "none" ? encoded.slice(0, 2) : encoded); return;
      }
      if (path === "/spaces") {
        catalogRequests += 1;
        if (holdCatalog) await holdCatalog;
      }
      const token = (request.headers.authorization ?? "").replace(/^Bearer /, "");
      const account = tokens.get(token);
      if (!account) { fail(response, 401, "unauthenticated", "The access token is not valid"); return; }
      if (path === "/auth/logout") {
        // The session ends; access tokens already issued run out on their own.
        logouts.push(account);
        if (apiSession === account) apiSession = null;
        reply(response, {}); return;
      }
      const cloud = cloudOf(endpoint, account);
      if (path === "/operations" || /^\/spaces\/[^/]+\/devices$/.test(path)) {
        const entry: LogRequest = { method: request.method!, endpoint, path, account, token, outcome: "pending", aborted: false };
        const envelope = request.method === "POST" ? (await body(request)).envelope : undefined;
        entry.clientOpId = envelope?.client_op_id;
        await serveLogRequest(response, url, entry, cloud, envelope);
        return;
      }
      if (path === "/spaces") {
        reply(response, { spaces: [{ space_id: space, key_epoch: 1, role: "editor", history_start_seq: 0,
          current_state_start_seq: 0, encrypted_metadata: new Uint8Array(), device_key_packages: [] }] }); return;
      }
      if (path === "/spaces/trash") { reply(response, { spaces: [] }); return; }
      if (path === "/spaces/recovery-key-packages") { reply(response, { packages: [] }); return; }
      if (path.endsWith("/device-key-packages") || path.endsWith("/recovery-key-package")) { reply(response, {}); return; }
      failures.push(`${request.method} ${url.pathname}`);
      fail(response, 404, "not_found", `Unexpected fixture request: ${request.method} ${url.pathname}`);
    } catch (error) {
      failures.push(String(error));
      if (!response.headersSent) fail(response, 500, "internal_error", String(error));
      else response.destroy();
    }
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  otherOrigin = `http://localhost:${(server.address() as AddressInfo).port}`;
});

/**
 * Answers one engine log request. Offline, it is refused as it arrives; a request let
 * in may be held, then refused by a rule, or taken (and its answer lost).
 */
async function serveLogRequest(response: ServerResponse, url: URL, entry: LogRequest, cloud: Cloud, envelope?: Record<string, any>) {
  logRequests.push(entry);
  response.on("close", () => { if (!response.writableEnded) entry.aborted = true; });
  if (!online) {
    entry.outcome = 503;
    fail(response, 503, "service_unavailable", "Synthetic offline network");
    return;
  }
  const hold = rules.find(rule => rule.kind === "hold" && rule.match(entry));
  if (hold?.kind === "hold") {
    entry.outcome = "held";
    await new Promise<void>(resolve => hold.held.push(resolve));
  }
  const refuse = rules.find(rule => rule.kind === "refuse" && rule.match(entry));
  if (refuse?.kind === "refuse") {
    entry.outcome = entry.aborted ? "lost" : refuse.status;
    if (!entry.aborted) fail(response, refuse.status, refuse.code, "refused by the synthetic server");
    return;
  }
  let answer: unknown;
  if (entry.method === "GET" && entry.path.endsWith("/devices")) {
    answer = { devices: cloud.devices };
  } else if (entry.method === "GET") {
    const since = Number(url.searchParams.get("since") ?? 0);
    const operations = cloud.operations.filter(stored => stored.envelope.space_id === url.searchParams.get("space_id") && stored.space_seq > since);
    answer = { operations, next_cursor: operations.at(-1)?.space_seq ?? since };
  } else {
    // The peer takes an append it has read in full, as Kamori does, even if the browser has gone.
    const known = cloud.operations.find(stored => stored.envelope.client_op_id === entry.clientOpId);
    const stored = known ?? { space_seq: cloud.operations.length + 1, received_at_unix_ms: Date.now(), envelope: envelope! };
    if (!known) cloud.operations.push(stored);
    answer = { accepted: true, duplicate: Boolean(known), space_seq: stored.space_seq };
  }
  const lose = rules.find(rule => rule.kind === "lose" && rule.match(entry));
  if (lose) {
    rules = rules.filter(rule => rule !== lose);
    entry.outcome = "lost";
    response.destroy();
    return;
  }
  entry.outcome = entry.aborted ? "lost" : 200;
  if (!entry.aborted) reply(response, answer);
}

/** Holds the log requests `match` takes until `release`. */
function hold(match: Match) {
  const rule = { match, kind: "hold" as const, held: [] as (() => void)[] };
  rules.push(rule);
  return {
    get count() { return rule.held.length; },
    release() { rules = rules.filter(other => other !== rule); for (const send of rule.held.splice(0)) send(); },
  };
}
/** Refuses the log requests `match` takes with `status` and a Kamori error body. */
function refuse(match: Match, status: number, code: string) {
  const rule = { match, kind: "refuse" as const, status, code };
  rules.push(rule);
  return { allow() { rules = rules.filter(other => other !== rule); } };
}

test.afterAll(async () => {
  if (!server) return;
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
});
test.afterEach(async ({}, info) => {
  const path = info.outputPath("durability-boundaries.json");
  writeFileSync(path, JSON.stringify({ refreshes, logouts, bootstraps, distinctRotations: rotations?.size, logRequests,
    operations: Object.fromEntries([...(clouds ?? new Map()).entries()].map(([key, cloud]) => [key, cloud.operations.map(op => ({ seq: op.space_seq, clientOpId: op.envelope.client_op_id }))])),
    failures }, null, 2));
  await info.attach("durability-boundaries", { path, contentType: "application/json" });
  expect(failures).toEqual([]);
});
test.beforeEach(() => {
  refreshes = []; logouts = []; bootstraps = []; rotations = new Map(); failure = "none"; holdRefresh = undefined;
  holdCatalog = undefined; catalogRequests = 0;
  clouds = new Map(); tokens = new Map([["synthetic-alice", "alice"], ["synthetic-bob", "bob"]]);
  apiSession = null; online = false; rules = []; logRequests = []; failures = [];
});
async function open(page: Page) {
  await page.goto(origin);
  await page.waitForFunction(() => Boolean((window as any).durability));
}
async function refresh(page: Page, session = "alice") {
  return page.evaluate(base => (window as any).durability.cloudApi.refresh(base), `${origin}/${session}`);
}
async function pendingAttempts(page: Page) {
  return page.evaluate(async () => {
    const database = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("kamori-auth-runtime");
      request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise<any[]>((resolve, reject) => {
        const request = database.transaction("refresh-attempts").objectStore("refresh-attempts").getAll();
        request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
      });
    } finally { database.close(); }
  });
}

test("two real tabs serialize shared-cookie refresh and preserve an unrelated session", async ({ page, context }) => {
  await context.addCookies(["alice", "bob"].map(session => ({ name: "refresh", value: "A", domain: "127.0.0.1", path: `/${session}`, httpOnly: true, sameSite: "Strict" as const })));
  await open(page);
  const second = await context.newPage(); await open(second);
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  holdRefresh = () => gate;
  const first = refresh(page);
  await expect.poll(() => refreshes.length).toBe(1);
  const next = refresh(second);
  await expect.poll(() => second.evaluate(async () => (await navigator.locks.query()).pending?.length)).toBe(1);
  expect(bootstraps).toEqual([{ session: "alice", cookie: "A" }]);
  expect(refreshes).toHaveLength(1);
  release(); holdRefresh = undefined;
  expect((await first).access_token).toBe("access-A1");
  expect((await next).access_token).toBe("access-A11");
  expect(refreshes.map(({ session, cookie, csrf }) => ({ session, cookie, csrf }))).toEqual([
    { session: "alice", cookie: "A", csrf: "A" }, { session: "alice", cookie: "A1", csrf: "A1" },
  ]);
  expect(refreshes[0].id).toMatch(/^[0-9a-f-]{36}$/);
  expect(refreshes[1].id).not.toBe(refreshes[0].id);
  expect(await pendingAttempts(page)).toEqual([]);
  expect((await context.cookies(`${origin}/bob`)).find(cookie => cookie.name === "refresh")?.value).toBe("A");
  expect((await refresh(second, "bob")).access_token).toBe("access-A1");
  expect(refreshes).toHaveLength(3);
  expect(refreshes[2].session).toBe("bob");
});

for (const outcome of ["lost", "partial"] as const) {
  test(`${outcome} refresh response survives page close and retries the correct cookie generation`, async ({ page, context }) => {
    await context.addCookies(["alice", "bob"].map(session => ({ name: "refresh", value: "A", domain: "127.0.0.1", path: `/${session}`, httpOnly: true, sameSite: "Strict" as const })));
    await open(page); failure = outcome;
    await expect(refresh(page)).rejects.toThrow();
    expect(refreshes).toHaveLength(1);
    const originalId = refreshes[0].id;
    expect((await pendingAttempts(page)).map(record => record.requestId)).toEqual([originalId]);
    expect((await context.cookies(`${origin}/alice`)).find(cookie => cookie.name === "refresh")?.value).toBe(outcome === "lost" ? "A" : "A1");
    await page.close();
    const reopened = await context.newPage(); await open(reopened);
    expect((await refresh(reopened)).access_token).toBe(outcome === "lost" ? "access-A1" : "access-A11");
    expect(refreshes).toHaveLength(2);
    expect(refreshes[1].cookie).toBe(outcome === "lost" ? "A" : "A1");
    expect(refreshes[1].csrf).toBe(refreshes[1].cookie);
    expect(refreshes[1].id === originalId).toBe(outcome === "lost");
    expect(rotations.size).toBe(outcome === "lost" ? 1 : 2);
    expect((await pendingAttempts(reopened)).map(record => record.requestId)).toEqual(outcome === "lost" ? [] : [originalId]);
    expect((await context.cookies(`${origin}/bob`)).find(cookie => cookie.name === "refresh")?.value).toBe("A");
    expect(refreshes.every(request => request.session === "alice")).toBe(true);
  });
}

// --- The workspace on the engine -----------------------------------------------------

/**
 * Signs the page out and `account` in, as the layout and the sign-in page do. The
 * sign-in sets the API session's cookie to the account, and its device is listed.
 */
async function switchTo(page: Page, account = "alice", endpoint = origin, keyByte = 7): Promise<{ scope: string; deviceId: string }> {
  const started = await page.evaluate(args => (window as any).durability.start(args), { endpoint, account, space, keyByte });
  return signedIn(account, endpoint, started);
}
/** What the sign-in page does on the server's side: the session and the device. */
function signedIn<T extends { deviceId: string; signingPublicKey: number[] }>(account: string, endpoint: string, started: T): T {
  apiSession = account;
  const cloud = cloudOf(hostOf(endpoint), account);
  if (!cloud.devices.some(item => item.device_id === started.deviceId)) {
    cloud.devices.push({ device_id: started.deviceId, signing_public_key: new Uint8Array(started.signingPublicKey) });
  }
  return started;
}
/**
 * Starts the switch to `account` and comes back once the page's sign-out has begun,
 * so that the test acts while the sign-out waits; `done` waits for the sign-in.
 */
async function switchLater(page: Page, account: string, endpoint = origin, keyByte = 7) {
  await page.evaluate(args => {
    const durability = (window as any).durability;
    durability.switching = durability.start(args);
  }, { endpoint, account, space, keyByte });
  await expect.poll(() => page.evaluate(() => (window as any).durability.signingOut)).toBe(true);
  return {
    async done() {
      const started = await page.evaluate(() => (window as any).durability.switching);
      signedIn(account, endpoint, started);
      await expect(page.getByRole("button", { name: "New task", exact: true })).toBeVisible();
    },
  };
}
/** The notice of an edit that the end of the session may have cut off. It names nothing of the edit. */
const EDIT_NOT_SAVED = "An edit may not have been saved because the session ended. Check it after you sign in again.";
/** How a save that waits for the engine ends when the account signs out meanwhile. */
const waitingSaveEnds = {
  "it is written before the sign-out goes on": "written",
  "it cannot be written before the sign-out goes on": "reported",
} as const;
/** The notices in `after` that `before` did not have. */
const added = <T extends { id: string }>(before: T[], after: T[]) => after.filter(notice => !before.some(other => other.id === notice.id));
/** Waits until the engine has the space's key and the first sync pass has ended. */
async function ready(page: Page) {
  await expect(page.getByRole("button", { name: "New task", exact: true })).toBeVisible();
  await expect.poll(async () => (await status(page))?.available ?? false).toBe(true);
  await expect.poll(() => page.evaluate(() => {
    const sync = (window as any).durability.sync;
    return sync.phase === "error" || sync.phase === "offline" || (sync.phase === "idle" && sync.lastSuccessAt !== null);
  })).toBe(true);
}
/** Signs `account` in and waits for its engine; `ready: false` waits only for the workspace. */
async function start(page: Page, account = "alice", endpoint = origin, keyByte = 7, options: { ready?: boolean } = {}) {
  const started = await switchTo(page, account, endpoint, keyByte);
  await expect(page.getByRole("button", { name: "New task", exact: true })).toBeVisible();
  if (options.ready !== false) await ready(page);
  return started;
}
async function save(page: Page, title: string) {
  await page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill(title);
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor).not.toBeVisible();
  await expect(page.getByText(title, { exact: true })).toBeVisible();
}
/** Opens the editor and submits `title`, without waiting for the save. */
async function submit(page: Page, title: string) {
  await page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill(title);
  await editor.getByRole("button", { name: "Save task" }).click();
  return editor;
}
async function status(page: Page): Promise<{ available: boolean; pending: number } | undefined> {
  return page.evaluate(async space => ((await (window as any).durability.engine("spaceStatuses")) as any[])
    .find(entry => entry.spaceId === space), space);
}
/** What the engine holds for the space: its items and its unsent edits. */
async function snapshot(page: Page) {
  const items = await page.evaluate(async () => ((await (window as any).durability.engine("listItems")) as any[])
    .map(item => ({ itemId: item.itemId, headOperationId: item.headOperationId, title: item.fields?.title?.value ?? null }))
    .sort((left, right) => String(left.title).localeCompare(String(right.title))));
  return { items, pending: (await status(page))?.pending ?? 0 };
}
const titles = (state: { items: { title: string | null }[] }) => state.items.map(item => item.title);
/** The ids of the edits `account` ever sent, in order, repeats included. */
const sentIds = (account: string) => logRequests.filter(appendsOf(account)).map(request => request.clientOpId!);
/** The ids of the edits the peer has taken for `account`. */
const storedIds = (account: string, endpoint = origin) => cloudOf(hostOf(endpoint), account).operations.map(op => op.envelope.client_op_id as string);
const session = (page: Page) => page.evaluate(() => (window as any).durability.session());
const notifications = (page: Page) => page.evaluate(() => ((window as any).durability.notifications as any[])
  .map(({ id, message, source, kind, persistent }) => ({ id, message, source, kind, persistent })));
/** Holds the account's engine lock in `blocker`, so that no tab of the account can own the engine. */
async function holdEngineLock(blocker: Page, scope: string) {
  await blocker.evaluate(name => {
    (window as any).blockHeld = false;
    void navigator.locks.request(name, async () => {
      (window as any).blockHeld = true;
      await new Promise<void>(resolve => { (window as any).releaseBlock = resolve; });
    });
  }, `kamori-web-engine:${scope}`);
  await expect.poll(() => blocker.evaluate(() => (window as any).blockHeld)).toBe(true);
  return { release: () => blocker.evaluate(() => (window as any).releaseBlock()) };
}
async function scopeOf(page: Page, account: string, endpoint = origin): Promise<string> {
  return page.evaluate(args => (window as any).durability.scope(args.endpoint, args.account), { endpoint, account });
}
/** The accounts whose engine directory exists in this origin's private file system. */
async function engineDirectories(page: Page): Promise<string[]> {
  return page.evaluate(async () => {
    const root = await navigator.storage.getDirectory();
    try {
      const engine = await root.getDirectoryHandle("kamori-web");
      const names: string[] = [];
      for await (const [name, handle] of (engine as any).entries()) if (handle.kind === "directory") names.push(name);
      return names.sort();
    } catch { return []; }
  });
}
/** Goes online and syncs, until the engine has nothing left to send. */
async function syncAll(page: Page) {
  online = true;
  await page.evaluate(() => (window as any).durability.requestManualSync());
  await expect.poll(async () => (await status(page))?.pending).toBe(0);
}
const signedOut = { username: "", accessToken: null, token: null };

test("acknowledged edits from concurrent tabs stay queued in the engine after both pages close", async ({ page, context }) => {
  await open(page); await start(page);
  const second = await context.newPage(); await open(second); await start(second);
  await Promise.all([save(page, "First tab edit"), save(second, "Second tab edit")]);
  const saved = await snapshot(page);
  expect(titles(saved)).toEqual(["First tab edit", "Second tab edit"]);
  expect(saved.pending).toBe(2);
  expect(await snapshot(second)).toEqual(saved);
  expect(storedIds("alice")).toEqual([]);
  await page.close(); await second.close();
  const reopened = await context.newPage(); await open(reopened); await start(reopened);
  for (const title of ["First tab edit", "Second tab edit"]) await expect(reopened.getByText(title, { exact: true })).toBeVisible();
  expect(await snapshot(reopened)).toEqual(saved);
  // Both edits go out once each, as they were saved before the pages closed: an
  // item's head is the id of the edit that made it.
  await syncAll(reopened);
  expect(storedIds("alice").sort()).toEqual(saved.items.map(item => item.headOperationId).sort());
  expect((await snapshot(reopened)).items).toEqual(saved.items);
});

test("single-tab durable edits stay account and endpoint scoped across sign-in and page reopen", async ({ page, context }) => {
  await open(page);
  const aliceScope = (await start(page)).scope;
  await save(page, "Alice durable edit");
  const alice = await snapshot(page);
  expect(titles(alice)).toEqual(["Alice durable edit"]);
  expect(alice.pending).toBe(1);
  const bobScope = (await start(page, "bob")).scope;
  expect(await snapshot(page)).toEqual({ items: [], pending: 0 });
  await expect(page.getByText("Alice durable edit", { exact: true })).not.toBeVisible();
  await save(page, "Bob durable edit");
  const otherScope = (await start(page, "alice", otherOrigin)).scope;
  expect(await snapshot(page)).toEqual({ items: [], pending: 0 });
  for (const title of ["Alice durable edit", "Bob durable edit"]) await expect(page.getByText(title, { exact: true })).not.toBeVisible();
  await start(page);
  expect(await snapshot(page)).toEqual(alice);
  await expect(page.getByText("Bob durable edit", { exact: true })).not.toBeVisible();
  // One engine directory for each account and endpoint.
  expect(new Set([aliceScope, bobScope, otherScope]).size).toBe(3);
  expect(await engineDirectories(page)).toEqual([aliceScope, bobScope, otherScope].sort());
  await page.close();
  const reopened = await context.newPage(); await open(reopened); await start(reopened);
  expect(await snapshot(reopened)).toEqual(alice);
});

test("a sign-in to another account in one tab signs the other tab out and keeps both accounts' edits apart", async ({ page, context }) => {
  await open(page); await start(page); await save(page, "Alice private task");
  const alice = await snapshot(page);
  const second = await context.newPage(); await open(second);
  await start(second, "bob", origin, 8);
  // The other tab of Alice stops before Bob's session is used.
  await expect.poll(() => session(page)).toEqual(signedOut);
  expect(await page.evaluate(() => (window as any).durability.mounted())).toBe(false);
  expect((await notifications(page)).map(notice => notice.message)).toContain("Another account signed in in another tab.");
  await expect(page.getByText("Alice private task", { exact: true })).not.toBeVisible();
  expect(await snapshot(second)).toEqual({ items: [], pending: 0 });
  await expect(second.getByText("Alice private task", { exact: true })).not.toBeVisible();
  await save(second, "Bob private task");
  const bob = await snapshot(second);
  expect(titles(bob)).toEqual(["Bob private task"]);
  await start(page);
  await expect.poll(() => session(second)).toEqual(signedOut);
  expect(await snapshot(page)).toEqual(alice);
  await expect(page.getByText("Bob private task", { exact: true })).not.toBeVisible();
  await save(page, "Alice second task");
  await start(second, "bob", origin, 8);
  expect(await snapshot(second)).toEqual(bob);
  // Bob's tab sends Bob's edit alone.
  await syncAll(second);
  expect(storedIds("bob")).toHaveLength(1);
  expect(logRequests.filter(request => request.token === "synthetic-bob" && request.clientOpId).every(request => storedIds("bob").includes(request.clientOpId!))).toBe(true);
  expect(storedIds("alice")).toEqual([]);
  await start(page);
  expect(titles(await snapshot(page))).toEqual(["Alice private task", "Alice second task"]);
});

for (const [when, outcome] of Object.entries(waitingSaveEnds)) {
  test(`a save waiting for the engine cannot cross an account switch: ${when}`, async ({ page, context }) => {
    await open(page); const { scope } = await start(page); await save(page, "Alice committed before switch");
    const committed = await snapshot(page);
    expect(committed.pending).toBe(1);
    // Reopen, so that the account's engine lock goes free; another page then holds it,
    // and the save waits for an engine that no tab owns.
    await open(page);
    const blocker = await context.newPage(); await open(blocker);
    const lock = await holdEngineLock(blocker, scope);
    await start(page, "alice", origin, 7, { ready: false });
    const editor = await submit(page, "Alice pending at account switch");
    await expect(editor.getByRole("button", { name: "Saving…", exact: true })).toBeVisible();
    const beforeSwitch = await notifications(page);
    // The shell's sign-out and sign-in, as the layout and the sign-in page do them.
    // The sign-out waits for the save; the engine comes free during the wait, or not.
    const switching = await switchLater(page, "bob", origin, 8);
    if (outcome === "written") await lock.release();
    await switching.done();
    if (outcome === "reported") await lock.release();
    await ready(page);
    expect(await snapshot(page)).toEqual({ items: [], pending: 0 });
    await expect(page.getByText("Alice pending at account switch", { exact: true })).not.toBeVisible();
    const underBob = added(beforeSwitch, await notifications(page));
    // Bob sees nothing of Alice's edit: at most the notice that names nothing.
    expect(underBob.filter(notice => notice.message.includes("Alice"))).toEqual([]);
    if (outcome === "written") {
      expect(underBob.filter(notice => notice.message === EDIT_NOT_SAVED)).toEqual([]);
    } else {
      expect(underBob.filter(notice => notice.message === EDIT_NOT_SAVED)).toEqual([
        expect.objectContaining({ kind: "error", persistent: true }),
      ]);
    }
    await start(page);
    if (outcome === "written") {
      expect(titles(await snapshot(page))).toEqual(["Alice committed before switch", "Alice pending at account switch"]);
    } else {
      expect(await snapshot(page)).toEqual(committed);
    }
    // Only Alice's own edits reach the server, under Alice.
    await syncAll(page);
    expect(storedIds("alice")).toHaveLength(outcome === "written" ? 2 : 1);
    expect(storedIds("bob")).toEqual([]);
  });
}

for (const [when, outcome] of Object.entries(waitingSaveEnds)) {
  test(`signing out and in again to the same account keeps or reports a save that waited for the engine: ${when}`, async ({ page, context }) => {
    await open(page); const { scope } = await start(page); await save(page, "Alice committed before sign-out");
    const before = await snapshot(page);
    await open(page);
    const blocker = await context.newPage(); await open(blocker);
    const lock = await holdEngineLock(blocker, scope);
    await start(page, "alice", origin, 7, { ready: false });
    const editor = await submit(page, "Old session task");
    await expect(editor.getByRole("button", { name: "Saving…", exact: true })).toBeVisible();
    const beforeSignOut = await notifications(page);
    // The sign-out and the sign-in of the same account.
    const switching = await switchLater(page, "alice", origin, 7);
    if (outcome === "written") await lock.release();
    await switching.done();
    if (outcome === "reported") await lock.release();
    await ready(page);
    await expect(page.getByRole("button", { name: "Saving…", exact: true })).toHaveCount(0);
    const notices = added(beforeSignOut, await notifications(page)).filter(notice => notice.message === EDIT_NOT_SAVED);
    // Either the edit is there after the sign-in, or the page said it was not saved.
    if (outcome === "written") {
      await expect(page.getByText("Old session task", { exact: true })).toBeVisible();
      expect(titles(await snapshot(page))).toEqual(["Alice committed before sign-out", "Old session task"]);
      expect(notices).toEqual([]);
    } else {
      expect(await snapshot(page)).toEqual(before);
      expect(notices).toEqual([expect.objectContaining({ kind: "error", persistent: true })]);
    }
    await syncAll(page);
    expect(storedIds("alice")).toHaveLength(outcome === "written" ? 2 : 1);
  });
}

test("a save waiting for the engine in a tab whose session the server ends is reported", async ({ page, context }) => {
  await open(page); const { scope } = await start(page);
  await open(page);
  const blocker = await context.newPage(); await open(blocker);
  const lock = await holdEngineLock(blocker, scope);
  // The workspace's first catalog request waits at the server.
  let answerCatalog!: () => void;
  holdCatalog = new Promise<void>(resolve => { answerCatalog = resolve; });
  const catalogsBefore = catalogRequests;
  await start(page, "alice", origin, 7, { ready: false });
  await expect.poll(() => catalogRequests).toBeGreaterThan(catalogsBefore);
  const editor = await submit(page, "Saved while the server ends the session");
  await expect(editor.getByRole("button", { name: "Saving…", exact: true })).toBeVisible();
  const before = await notifications(page);
  // The server ends the session: the catalog's token is refused, and the refresh
  // answers Kamori's 401.
  tokens.delete("synthetic-alice");
  apiSession = null;
  const refreshed = refreshes.length;
  holdCatalog = undefined;
  answerCatalog();
  // The page has no session: the layout shows the sign-in.
  await expect.poll(async () => { const { accessToken, token } = await session(page); return { accessToken, token }; })
    .toEqual({ accessToken: null, token: null });
  expect(refreshes.length).toBeGreaterThan(refreshed);
  await expect.poll(() => page.evaluate(() => (window as any).durability.mounted())).toBe(false);
  await expect.poll(async () => added(before, await notifications(page)).filter(notice => notice.message === EDIT_NOT_SAVED))
    .toEqual([expect.objectContaining({ kind: "error", persistent: true })]);
  // The next sign-in finds what the engine has: the save never reached it.
  await lock.release();
  tokens.set("synthetic-alice", "alice");
  await open(page); await start(page);
  expect(await snapshot(page)).toEqual({ items: [], pending: 0 });
});

test("a save waiting for the engine in a tab that another tab signs out is reported", async ({ page, context }) => {
  await open(page); const { scope } = await start(page);
  await open(page);
  const blocker = await context.newPage(); await open(blocker);
  const lock = await holdEngineLock(blocker, scope);
  await start(page, "alice", origin, 7, { ready: false });
  const editor = await submit(page, "Saved while another tab signs out");
  await expect(editor.getByRole("button", { name: "Saving…", exact: true })).toBeVisible();
  const before = await notifications(page);
  const other = await context.newPage(); await open(other); await start(other, "alice", origin, 7, { ready: false });
  await other.evaluate(() => (window as any).durability.signOut());
  await expect.poll(() => session(page)).toEqual(signedOut);
  await expect.poll(async () => added(before, await notifications(page)).map(notice => notice.message)).toContain(EDIT_NOT_SAVED);
  expect(added(before, await notifications(page)).find(notice => notice.message === EDIT_NOT_SAVED))
    .toEqual(expect.objectContaining({ kind: "error", persistent: true }));
  await lock.release();
  await open(page); await start(page);
  expect(await snapshot(page)).toEqual({ items: [], pending: 0 });
});

/** Runs an operation of the OPFS helper worker in `page`. */
async function opfs(page: Page, op: string, ...args: unknown[]) {
  return page.evaluate(([op, args]) => new Promise((resolve, reject) => {
    const helper = new Worker("/opfs-helper.js", { type: "module" });
    helper.onmessage = (event) => {
      helper.terminate();
      if (event.data.ok) resolve(event.data.value); else reject(new Error(event.data.error));
    };
    helper.postMessage({ id: 1, op, args });
  }), [op, args] as const);
}
/** The notice of a set-aside cache, in `page`. */
const setAsideNotice = (page: Page) => page.locator("[data-set-aside-notice]");
const SET_ASIDE_SAYS = "Edits made in this browser that had not been sent yet may not have been sent";

test("a set-aside cache is told in every tab of the account until it is dismissed", async ({ page, context }) => {
  await open(page);
  const { scope } = await start(page);
  // An edit that is never sent: the network is down.
  await save(page, "Kept in the set-aside copy");
  // No tab runs the engine while its first page is damaged.
  await page.evaluate(() => (window as any).durability.signOut());
  await opfs(page, "damageSlotHeader", `kamori-web/${scope}/0`, "cache.sqlite3");
  const blocker = await context.newPage();
  await open(blocker);
  const lock = await holdEngineLock(blocker, scope);
  const second = await context.newPage();
  await open(second);
  await start(page, "alice", origin, 7, { ready: false });
  await start(second, "alice", origin, 7, { ready: false });
  await expect(setAsideNotice(page)).toHaveCount(0);
  await expect(setAsideNotice(second)).toHaveCount(0);

  // One tab becomes the owner, finds the cache unreadable and sets it aside.
  await lock.release();
  for (const tab of [page, second]) {
    await expect(setAsideNotice(tab)).toBeVisible();
    await expect(setAsideNotice(tab)).toContainText(SET_ASIDE_SAYS);
  }
  expect(await opfs(page, "read", `kamori-web/${scope}/generation`)).toBe("00000000000000000001");
  // The notice is no toast: it is still there later, and after a reload.
  await page.waitForTimeout(8_000);
  await expect(setAsideNotice(page)).toBeVisible();
  await second.reload();
  await open(second);
  await start(second, "alice", origin, 7, { ready: false });
  await expect(setAsideNotice(second)).toContainText(SET_ASIDE_SAYS);

  // Dismissed in one tab, it is gone in every tab, and stays gone.
  await setAsideNotice(second).getByRole("button", { name: "Hide this notice" }).click();
  await expect(setAsideNotice(second)).toHaveCount(0);
  await expect(setAsideNotice(page)).toHaveCount(0);
  await page.reload();
  await open(page);
  await start(page, "alice", origin, 7, { ready: false });
  await expect(page.getByRole("button", { name: "New task", exact: true })).toBeVisible();
  await expect(setAsideNotice(page)).toHaveCount(0);
});

test("a tab that missed the sign-out signs out from the device's record of it, without the network", async ({ page, context }) => {
  const second = await context.newPage();
  // The second tab hears no sign-out on the channel, as a frozen tab, or one whose
  // engine client has ended, may not.
  await second.addInitScript(() => {
    const add = BroadcastChannel.prototype.addEventListener;
    BroadcastChannel.prototype.addEventListener = function (this: BroadcastChannel, type: string, listener: any, options?: any) {
      if (type !== "message") return add.call(this, type, listener, options);
      return add.call(this, type, (event: Event) => {
        if ((event as MessageEvent).data?.kind !== "signOut") listener.call(this, event);
      }, options);
    } as typeof add;
  });
  await open(page); await start(page);
  await open(second); await start(second, "alice", origin, 7, { ready: false });
  await save(second, "Saved before the sign-out elsewhere");
  const before = await notifications(second);
  // No network for the second tab: it must not need one to sign out.
  await second.route("**/*", route => route.abort());
  const refreshesBefore = refreshes.length;
  await page.evaluate(() => (window as any).durability.signOut());

  await expect.poll(() => session(second)).toEqual(signedOut);
  expect(await second.evaluate(() => (window as any).durability.vault.activeWebVaultScope())).toBe("");
  expect(await second.evaluate(() => (window as any).durability.mounted())).toBe(false);
  expect(added(before, await notifications(second)).map(notice => notice.message)).toContain("You signed out in another tab.");
  expect(refreshes.slice(refreshesBefore)).toEqual([]);
  await second.unroute("**/*");
  // The edit is still Alice's when she signs in again.
  await open(second); await start(second);
  expect(titles(await snapshot(second))).toEqual(["Saved before the sign-out elsewhere"]);
});

test("a sign-out with an ended engine client still signs out the account's other tabs", async ({ page, context }) => {
  await open(page); await start(page);
  const second = await context.newPage(); await open(second); await start(second, "alice", origin, 7, { ready: false });
  // This page's client has ended (as after a protocol mismatch), and is still the page's.
  await page.evaluate(() => (window as any).durability.endEngineClient());
  await page.evaluate(() => (window as any).durability.signOut());
  await expect.poll(() => session(second)).toEqual(signedOut);
  expect(await second.evaluate(() => (window as any).durability.vault.activeWebVaultScope())).toBe("");
});

const LOGOUT_PENDING_SAYS = "Logged out on this device, but the server did not confirm it. Kamori ends the session on the server when it answers. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.";
const NEXT_SIGN_IN_SAYS = "This browser no longer unlocks your data by itself: the next sign-in here needs your password or your Data Recovery Kit.";
const UNSENT_SAYS = "Edits not sent yet stay on this device and are sent after your next sign-in in this browser.";

test("a logout the server does not confirm signs out on this device and is sent again later", async ({ page }) => {
  await open(page); await start(page);
  apiSession = "alice";
  // This browser keeps the key that unlocks Alice's data without her password.
  await page.evaluate(base => (window as any).durability.vault.rememberMasterKeyForLocalUnlock(base, "alice", new Uint8Array(32).fill(7)), origin);
  await page.route("**/auth/logout", route => route.abort());
  const before = await notifications(page);
  expect(await page.evaluate(() => (window as any).durability.signOut())).toEqual({ confirmed: false });

  // Signed out here all the same, and told that the server has not ended the session yet.
  expect(await session(page)).toEqual(signedOut);
  expect(await page.evaluate(() => (window as any).durability.vault.activeWebVaultScope())).toBe("");
  const said = added(before, await notifications(page));
  // Nothing waits to be sent: the message says nothing of unsent edits.
  expect(said.find(notice => notice.message === `${LOGOUT_PENDING_SAYS} ${NEXT_SIGN_IN_SAYS}`))
    .toEqual(expect.objectContaining({ kind: "warning", persistent: true }));
  expect(logouts).toEqual([]);
  const scope = await page.evaluate(base => (window as any).durability.scope(base, "alice"), origin);
  expect(await page.evaluate(() => (window as any).durability.device.signedOut())).toBe(scope);
  expect(await page.evaluate(() => (window as any).durability.device.logoutPending())).toBe(scope);
  // Nothing restores the session on its own, and the key of the local unlock is gone.
  expect(await page.evaluate(() => (window as any).durability.device.restoreAllowed())).toBe(false);
  expect(await page.evaluate(base => (window as any).durability.vault.unlockWebVaultFromLocalUnlock(base, "alice"), origin)).toBeNull();

  // The server answers again: the logout is sent with a fresh token of Alice's session.
  await page.unroute("**/auth/logout");
  expect(await page.evaluate(base => (window as any).durability.device.finishLogout(base), origin)).toBe(true);
  expect(logouts).toEqual(["alice"]);
  expect(apiSession).toBeNull();
  expect(await page.evaluate(() => (window as any).durability.device.logoutPending())).toBeNull();
  expect(await page.evaluate(() => (window as any).durability.device.restoreAllowed())).toBe(false);
  // The next sign-in starts afresh, with Alice's cache as it was.
  await open(page); await start(page);
  expect(await page.evaluate(() => (window as any).durability.device.restoreAllowed())).toBe(true);
});

test("a logout whose request hangs keeps its promises at once and never undoes a later sign-in", async ({ page, context }) => {
  await open(page); await start(page);
  apiSession = "alice";
  await page.evaluate(base => (window as any).durability.vault.rememberMasterKeyForLocalUnlock(base, "alice", new Uint8Array(32).fill(7)), origin);
  const scope = await page.evaluate(base => (window as any).durability.scope(base, "alice"), origin);
  let held: Route | undefined;
  await page.route("**/auth/logout", route => { held = route; });
  const before = await notifications(page);
  const signingOut = page.evaluate(() => (window as any).durability.signOut());
  await expect.poll(() => held !== undefined).toBe(true);

  // The server request hangs: the device already keeps the pending logout, and the
  // key of the local unlock is already gone, so a tab closed now leaves neither behind.
  expect(await page.evaluate(() => (window as any).durability.device.logoutPending())).toBe(scope);
  expect(await page.evaluate(base => (window as any).durability.vault.unlockWebVaultFromLocalUnlock(base, "alice"), origin)).toBeNull();

  // Alice signs in again in another tab, and keeps the local unlock, before the request gives up.
  const second = await context.newPage(); await open(second); await start(second, "alice", origin, 7, { ready: false });
  await second.evaluate(base => (window as any).durability.vault.rememberMasterKeyForLocalUnlock(base, "alice", new Uint8Array(32).fill(7)), origin);
  await held!.abort();
  expect(await signingOut).toEqual({ confirmed: false });

  // The late answer undoes nothing of the new session, and says nothing stale: the
  // local unlock of the new session works, the logout is not pending.
  expect(added(before, await notifications(page)).filter(notice => notice.message.startsWith("Logged out"))).toEqual([]);
  expect(await second.evaluate(() => (window as any).durability.device.logoutPending())).toBeNull();
  expect(await second.evaluate(() => (window as any).durability.device.signedOut())).toBeNull();
  expect(await second.evaluate(base => (window as any).durability.vault.unlockWebVaultFromLocalUnlock(base, "alice"), origin)).not.toBeNull();
  // And the background retry does not end it.
  expect(await second.evaluate(base => (window as any).durability.device.finishLogout(base), origin)).toBe(true);
  expect(logouts).toEqual([]);
  expect(apiSession).toBe("alice");
  expect(await session(second)).not.toEqual(signedOut);
});

test("a confirmed logout forgets the local unlock and keeps the engine's cache", async ({ page }) => {
  await open(page); const { scope } = await start(page);
  await save(page, "Kept for the next sign-in");
  await page.evaluate(base => (window as any).durability.vault.rememberMasterKeyForLocalUnlock(base, "alice", new Uint8Array(32).fill(7)), origin);
  const before = await notifications(page);
  expect(await page.evaluate(() => (window as any).durability.signOut())).toEqual({ confirmed: true });
  // The edit was never sent (no network): the message says it stays on this device.
  // It stays until the user hides it: the next sign-in needs the password.
  expect(added(before, await notifications(page)))
    .toContainEqual(expect.objectContaining({ message: `Logged out. ${NEXT_SIGN_IN_SAYS} ${UNSENT_SAYS}`, persistent: true }));
  expect(await page.evaluate(() => (window as any).durability.device.logoutPending())).toBeNull();
  expect(await page.evaluate(base => (window as any).durability.vault.unlockWebVaultFromLocalUnlock(base, "alice"), origin)).toBeNull();
  expect(await opfs(page, "exists", `kamori-web/${scope}`)).toBe(true);
  await open(page); await start(page, "alice", origin, 7, { ready: false });
  await expect(page.getByText("Kept for the next sign-in", { exact: true })).toBeVisible();
});

const FAULT_TITLE = "Kamori cannot use this device's storage right now";
const PRIVATE_WINDOW_SAYS = "as in a private window";

test("a storage fault that passes is told as a fault and the data comes back without a reload", async ({ page }) => {
  await open(page); await start(page); await save(page, "Kept through the fault");
  await page.evaluate(() => (window as any).durability.signOut());
  // From now on, for twelve seconds, the browser refuses every access to the cache's files.
  const liftAt = Date.now() + 12_000;
  files["/worker.ts"] = { type: "text/javascript", body: `const access = FileSystemFileHandle.prototype.createSyncAccessHandle;
FileSystemFileHandle.prototype.createSyncAccessHandle = function () {
  if (Date.now() < ${liftAt}) return Promise.reject(new DOMException("refused by the test", "UnknownError"));
  return access.call(this);
};
${engineWorker}` };
  try {
    await open(page); await switchTo(page, "alice", origin, 7);
    const notice = page.getByRole("alert").filter({ hasText: FAULT_TITLE });
    await expect(notice).toBeVisible();
    await expect(notice).toContainText("Kamori tries again by itself");
    await expect(page.getByText(PRIVATE_WINDOW_SAYS)).toHaveCount(0);
    await expect(page.getByText("Kept through the fault", { exact: true })).toHaveCount(0);
    // The fault passes: the page comes back to its data by itself.
    await expect(page.getByText("Kept through the fault", { exact: true })).toBeVisible({ timeout: 30_000 });
    await expect(notice).toHaveCount(0);
  } finally {
    files["/worker.ts"] = { type: "text/javascript", body: engineWorker };
  }
});

test("a lost acknowledgement is sent again under the same id and stored once", async ({ page }) => {
  await open(page); await start(page);
  online = true;
  rules.push({ match: appendsOf("alice"), kind: "lose" });
  await save(page, "Ack survives retry");
  const saved = await snapshot(page);
  expect(titles(saved)).toEqual(["Ack survives retry"]);
  await expect.poll(() => logRequests.filter(appendsOf("alice"))[0]?.outcome).toBe("lost");
  const [id] = sentIds("alice");
  expect(storedIds("alice")).toEqual([id]);
  // The engine sends the edit again (at once or at the next sync), under the same id.
  await syncAll(page);
  const sent = logRequests.filter(appendsOf("alice"));
  expect(sent.length).toBeGreaterThanOrEqual(2);
  expect(sent.map(request => request.clientOpId)).toEqual(sent.map(() => id));
  expect(sent.map(request => request.outcome)).toEqual(["lost", ...sent.slice(1).map(() => 200)]);
  expect(storedIds("alice")).toEqual([id]);
  const synced = await snapshot(page);
  expect(synced).toEqual({ items: saved.items, pending: 0 });
  // A further sync sends nothing.
  const reads = logRequests.length;
  await page.evaluate(() => (window as any).durability.requestManualSync());
  await expect.poll(() => logRequests.slice(reads).some(request => request.method === "GET" && request.path === "/operations")).toBe(true);
  await expect.poll(() => page.evaluate(() => (window as any).durability.sync.phase)).toBe("idle");
  expect(logRequests.filter(appendsOf("alice"))).toHaveLength(sent.length);
  expect(await snapshot(page)).toEqual(synced);
});

test("@smoke an admitted Alice acknowledgement cannot overwrite Bob after a distinct-key account switch", async ({ page }, info) => {
  await open(page); await start(page, "bob", origin, 8);
  await save(page, "Bob durable sentinel");
  const bobBefore = await snapshot(page);
  await start(page); await save(page, "Alice private task");
  const aliceBefore = await snapshot(page);
  expect(bobBefore.pending).toBe(1);
  expect(aliceBefore.pending).toBe(1);
  // Alice's edit goes out, and the server holds its answer.
  const held = hold(appendsOf("alice"));
  await syncAllWithoutWaiting(page);
  await expect.poll(() => held.count).toBe(1);
  const [aliceId] = sentIds("alice");
  expect(logRequests.filter(appendsOf("alice")).map(request => request.token)).toEqual(["synthetic-alice"]);
  online = false;
  await start(page, "bob", origin, 8);
  await expect(page.getByText("Bob durable sentinel", { exact: true })).toBeVisible();
  const bobWhileHeld = await snapshot(page);
  expect(bobWhileHeld).toEqual(bobBefore);
  // Alice's engine ended with her sign-out: its request was dropped before the answer.
  await expect.poll(() => logRequests.filter(appendsOf("alice"))[0].aborted).toBe(true);
  held.release();
  await expect.poll(() => storedIds("alice")).toEqual([aliceId]);
  const bobAfter = await snapshot(page);
  expect(bobAfter).toEqual(bobBefore);
  await start(page);
  const aliceAfter = await snapshot(page);
  expect(aliceAfter).toEqual(aliceBefore);
  await open(page); await start(page, "bob", origin, 8);
  expect(await snapshot(page)).toEqual(bobBefore);
  // The server took Alice's edit, but her engine kept it as unsent. Her next sync
  // confirms it, from the log or by sending it again under the same id, and it is
  // stored once.
  await open(page); await start(page);
  await syncAll(page);
  expect(sentIds("alice").length).toBeGreaterThanOrEqual(1);
  expect(new Set(sentIds("alice"))).toEqual(new Set([aliceId]));
  expect(storedIds("alice")).toEqual([aliceId]);
  expect((await snapshot(page)).items).toEqual(aliceBefore.items);
  online = false;
  await open(page); await start(page, "bob", origin, 8);
  expect(await snapshot(page)).toEqual(bobBefore);
  expect(logRequests.filter(request => request.token === "synthetic-bob" && request.clientOpId === aliceId)).toEqual([]);
  const evidence = info.outputPath("held-ack-snapshots.json");
  writeFileSync(evidence, JSON.stringify({ aliceId, aliceBefore, bobBefore, bobWhileHeld, bobAfter, aliceAfter, logRequests }, null, 2));
  await info.attach("held-ack-snapshots", { path: evidence, contentType: "application/json" });
});
/** Asks for a manual sync and goes on at once. */
async function syncAllWithoutWaiting(page: Page) {
  online = true;
  await page.evaluate(() => (window as any).durability.requestManualSync());
}

for (const helper of ["storeSpaceKey", "loadSpaceKey"] as const) {
  test(`vault helper ${helper} rejects a switch while its real database open is held`, async ({ page }) => {
    await open(page); await start(page, "bob", origin, 8);
    await start(page);
    await page.evaluate(async ({ helper, space }) => {
      const w = window as any;
      const vault = w.durability.vault;
      const realOpen = indexedDB.open.bind(indexedDB);
      w.databaseHeld = false;
      indexedDB.open = (...args: Parameters<IDBFactory["open"]>) => {
        indexedDB.open = realOpen;
        const request = realOpen(...args);
        Object.defineProperty(request, "onsuccess", { set(callback) {
          request.addEventListener("success", event => {
            w.databaseHeld = true;
            w.releaseDatabase = () => callback.call(request, event);
          });
        } });
        return request;
      };
      const calls: Record<string, () => Promise<unknown>> = {
        storeSpaceKey: () => vault.storeSpaceKey(space, 1, new Uint8Array(32).fill(33)),
        loadSpaceKey: () => vault.loadSpaceKey(space, 1),
      };
      w.helperResult = calls[helper]().then(() => "resolved", (error: Error) => error.message);
    }, { helper, space });
    await expect.poll(() => page.evaluate(() => (window as any).databaseHeld)).toBe(true);
    await start(page, "bob", origin, 8);
    await page.evaluate(() => (window as any).releaseDatabase());
    expect(await page.evaluate(() => (window as any).helperResult)).toContain("vault changed");
    expect(await page.evaluate(async space => Array.from(await (window as any).durability.vault.loadSpaceKey(space, 1)), space)).toEqual(Array(32).fill(9));
    // Unlock directly so the shell does not store the key again and conceal a key write.
    await page.evaluate(async () => (window as any).durability.signOut());
    await page.evaluate(async endpoint => {
      await (window as any).durability.vault.unlockOrCreateWebVault(endpoint, "alice", new Uint8Array(32).fill(7));
    }, origin);
    expect(await page.evaluate(async space => Array.from(await (window as any).durability.vault.loadSpaceKey(space, 1)), space)).toEqual(Array(32).fill(9));
  });
}

for (const when of ["after a switch in this tab", "while another account holds the session"] as const) {
  test(`a stale unauthorized append cannot refresh or clear the replacement account ${when}`, async ({ page }) => {
    await open(page); await start(page, "bob", origin, 8); await save(page, "Bob auth sentinel");
    const bob = await snapshot(page);
    await start(page); await save(page, "Alice auth sentinel");
    const alice = await snapshot(page);
    if (when === "after a switch in this tab") {
      // Alice's append is held, then refused as unauthenticated after Bob has signed in here.
      const held = hold(appendsOf("alice"));
      refuse(appendsOf("alice"), 401, "unauthenticated");
      await syncAllWithoutWaiting(page);
      await expect.poll(() => held.count).toBe(1);
      online = false;
      await start(page, "bob", origin, 8);
      await expect(page.getByText("Bob auth sentinel", { exact: true })).toBeVisible();
      // Alice's engine ended with the sign-out: the held request was aborted with it.
      await expect.poll(() => logRequests.filter(appendsOf("alice"))[0].aborted).toBe(true);
      held.release();
      // The peer has decided: the 401 was never written, so nothing could refresh on it.
      await expect.poll(() => logRequests.filter(appendsOf("alice"))[0].outcome).toBe("lost");
      expect(logRequests.filter(appendsOf("alice"))).toHaveLength(1);
      // No refresh, and no logout after Bob signed in: the only CSRF bootstraps are
      // those of the two sign-outs (Bob's, then Alice's).
      expect(refreshes).toEqual([]);
      expect(logouts).toEqual(["bob", "alice"]);
      expect(bootstraps).toHaveLength(logouts.length);
      expect(await session(page)).toEqual({ username: "bob", token: "synthetic-bob", accessToken: "synthetic-bob" });
      expect(await snapshot(page)).toEqual(bob);
      // Alice's edit never went out under Bob's token.
      expect(logRequests.filter(request => request.token === "synthetic-bob" && request.clientOpId && sentIds("alice").includes(request.clientOpId))).toEqual([]);
    } else {
      // Bob's session took the cookie without this tab hearing of it. Alice's append
      // is refused as unauthenticated: the page refreshes, finds Bob, and gives the
      // engine nothing.
      apiSession = "bob";
      refuse(appendsOf("alice"), 401, "unauthenticated");
      await syncAllWithoutWaiting(page);
      await expect.poll(() => session(page)).toEqual(signedOut);
      expect((await notifications(page)).map(notice => notice.message)).toContain("Another account signed in in another tab.");
      expect(refreshes).toHaveLength(1);
      const bobToken = [...tokens.entries()].find(([token, account]) => account === "bob" && token.startsWith("access-"))?.[0];
      expect(bobToken).toBeTruthy();
      // Bob's session goes on; no request ever carried its new token.
      expect(apiSession).toBe("bob");
      expect(logRequests.filter(request => request.token === bobToken)).toEqual([]);
      expect(logRequests.filter(appendsOf("alice")).every(request => request.token === "synthetic-alice")).toBe(true);
      await expect(page.getByText("Alice auth sentinel", { exact: true })).not.toBeVisible();
      online = false;
      await open(page); await start(page, "bob", origin, 8);
      expect(await snapshot(page)).toEqual(bob);
    }
    rules = [];
    await open(page); await start(page);
    expect(await snapshot(page)).toEqual(alice);
  });
}

test("master-key callbacks reject a replaced lifetime and erase their temporary key", async ({ page }) => {
  await open(page); await start(page);
  await page.evaluate(() => {
    const w = window as any;
    w.keyResult = w.durability.vault.withActiveMasterKey(async (key: Uint8Array) => {
      w.temporaryKey = key;
      await new Promise<void>(resolve => { w.releaseKey = resolve; });
      return "obsolete result";
    }).then(() => "resolved", (error: Error) => error.message);
  });
  await start(page, "bob", origin, 8);
  await page.evaluate(() => (window as any).releaseKey());
  expect(await page.evaluate(() => (window as any).keyResult)).toContain("vault changed");
  expect(await page.evaluate(() => Array.from((window as any).temporaryKey))).toEqual(Array(32).fill(0));
  expect(await page.evaluate(() => (window as any).durability.vault.withActiveMasterKey((key: Uint8Array) => key[0]))).toBe(8);
});

test("a held local save cannot publish an obsolete editor notification under Bob", async ({ page, context }, info) => {
  await open(page); await start(page, "bob", origin, 8);
  await save(page, "Bob notification sentinel");
  const bobBefore = await snapshot(page);
  // 1. The save has written; its background send is held by the server.
  await start(page);
  online = true;
  const held = hold(appendsOf("alice"));
  await save(page, "Alice held send");
  await expect.poll(() => held.count).toBe(1);
  online = false;
  const sendSwitch = await notifications(page);
  await start(page, "bob", origin, 8);
  await expect(page.getByText("Bob notification sentinel", { exact: true })).toBeVisible();
  const sendBefore = await notifications(page);
  await expect.poll(() => logRequests.filter(appendsOf("alice"))[0].aborted).toBe(true);
  held.release();
  // The peer has answered the held send, to a worker that is gone.
  await expect.poll(() => logRequests.filter(appendsOf("alice"))[0].outcome).toBe("lost");
  const sendAfter = await notifications(page);
  // 2. The save itself waits for an engine no tab owns.
  await open(page);
  const scope = await scopeOf(page, "alice");
  const blocker = await context.newPage(); await open(blocker);
  const lock = await holdEngineLock(blocker, scope);
  await start(page, "alice", origin, 7, { ready: false });
  const editor = await submit(page, "Alice held local save");
  await expect(editor.getByRole("button", { name: "Saving…", exact: true })).toBeVisible();
  const saveSwitch = await notifications(page);
  await start(page, "bob", origin, 8);
  await expect(page.getByText("Bob notification sentinel", { exact: true })).toBeVisible();
  const saveBefore = await notifications(page);
  const sessionBefore = await session(page);
  expect(sessionBefore).toEqual({ username: "bob", token: "synthetic-bob", accessToken: "synthetic-bob" });
  await lock.release();
  // Alice's engine is free and no tab takes it: her ended client is gone with its worker.
  await expect.poll(() => page.evaluate(async name => {
    const locks = await navigator.locks.query();
    return [...(locks.held ?? []), ...(locks.pending ?? [])].filter(lock => lock.name === name).length;
  }, `kamori-web-engine:${scope}`)).toBe(0);
  const saveAfter = await notifications(page);
  const bobAfter = await snapshot(page);
  const sessionAfter = await session(page);
  const path = info.outputPath("held-save-notifications.json");
  writeFileSync(path, JSON.stringify({ sendSwitch, sendBefore, sendAfter, saveSwitch, saveBefore, saveAfter, bobBefore, bobAfter, sessionBefore, sessionAfter, logRequests }, null, 2));
  await info.attach("held-save-notifications", { path, contentType: "application/json" });
  expect(bobAfter).toEqual(bobBefore);
  expect(sessionAfter).toEqual(sessionBefore);
  expect(refreshes).toEqual([]);
  // Nothing Alice's workspace was still doing is shown to Bob: neither the held send's
  // notice nor the held save's error, whether it comes during the switch or after it.
  // The save that could not be written before the sign-out went on is reported by the
  // one notice that names nothing of it. The log out's own message ("Logged out. …")
  // belongs to the switch and names nothing of the workspace.
  const workspaceNotices = (list: { message: string }[]) => list.filter(notice => !notice.message.startsWith("Logged out."));
  expect(workspaceNotices(added(sendSwitch, sendBefore))).toEqual([]);
  expect(added(sendBefore, sendAfter)).toEqual([]);
  expect(workspaceNotices(added(saveSwitch, saveBefore))).toEqual([
    expect.objectContaining({ message: EDIT_NOT_SAVED, kind: "error", persistent: true }),
  ]);
  expect(added(saveBefore, saveAfter)).toEqual([]);
  // Alice's saved edit is kept; the save that never reached the engine is not.
  await open(page); await start(page);
  expect(titles(await snapshot(page))).toEqual(["Alice held send"]);
});

test("a current local save failure still notifies and rejects without closing the editor", async ({ page }) => {
  await open(page); await start(page);
  const before = await snapshot(page);
  // The engine loses the space's key while the page still shows the space as writable.
  await page.evaluate(space => (window as any).durability.engine("unregisterSpaceKey", [space]), space);
  const editor = await submit(page, "Current editor failure");
  // The engine's code in words (Task 9), not the general phrase with the code.
  const message = "This device does not have the key of the space yet. Sync and try again.";
  await expect(editor.getByText(message, { exact: true })).toBeVisible();
  await expect(editor.getByRole("button", { name: "Save task", exact: true })).toBeEnabled();
  expect((await notifications(page)).map(({ message, source, kind, persistent }) => ({ message, source, kind, persistent })))
    .toEqual([{ message, source: "Editor", kind: "error", persistent: true }]);
  expect(await page.evaluate(() => (window as any).durability.engine("listItems"))).toEqual([]);
  expect(sentIds("alice")).toEqual([]);
  // Once the next sync gives the engine the key again, the same submit saves the edit once.
  await page.evaluate(() => (window as any).durability.requestManualSync());
  await expect.poll(async () => (await status(page))?.available).toBe(true);
  await editor.getByRole("button", { name: "Save task", exact: true }).click();
  await expect(editor).not.toBeVisible();
  await expect(page.getByText("Current editor failure", { exact: true })).toBeVisible();
  expect(titles(await snapshot(page))).toEqual(["Current editor failure"]);
  expect((await snapshot(page)).pending).toBe(before.pending + 1);
});

// A page that goes into the back-forward cache keeps no key there: AppWorkspace ends
// its engine client and locks its vault on `pagehide`, so a page brought back shows
// the sign-in, whatever became of the session meanwhile and with or without a
// network (the layout restores the session from there when it may). Chromium does
// not keep a page in the cache once another tab posts on a BroadcastChannel it
// listens on (`BroadcastChannelOnMessage`), so these changes are ones no tab announces.
const changes = {
  // The session ended on the server, as a password change in another tab or a
  // sign-out elsewhere ends it; its tokens no longer work.
  "ended without this tab being told": "ended",
  // The session's cookie is Bob's, and nothing told this tab.
  "now belongs to another account this tab was not told of": "account",
  "is still the same account": "same",
  // No server can be reached: the page must not need one to lock.
  "cannot be checked without a network": "offline",
} as const;
for (const [change, kind] of Object.entries(changes)) {
  test(`a tab back from the back-forward cache comes back locked when the session ${change}`, async ({ playwright }) => {
    // Playwright turns the back-forward cache off, and its headless shell has none: this
    // test runs the full Chromium build with the cache on.
    const browser = await playwright.chromium.launch({ channel: "chromium", ignoreDefaultArgs: ["--disable-back-forward-cache"] });
    try {
      const context = await browser.newContext();
      const page = await context.newPage();
      await open(page); await start(page); await save(page, "Alice before the cache");
      const alice = await snapshot(page);
      await page.evaluate(() => {
        (window as any).restoredFromCache = false;
        addEventListener("pageshow", event => { if (event.persisted) (window as any).restoredFromCache = true; });
      });
      // Chromium says why a page was not restored from the cache.
      const cdp = await context.newCDPSession(page);
      await cdp.send("Page.enable");
      const notRestored: unknown[] = [];
      cdp.on("Page.backForwardCacheNotUsed", event => notRestored.push(event.notRestoredExplanations));
      await page.goto(`${origin}/away`);
      if (kind === "ended") {
        apiSession = null;
        tokens.delete("synthetic-alice");
      } else if (kind === "account") {
        apiSession = "bob";
      } else if (kind === "same") {
        apiSession = "alice";
      }
      const sentBefore = logRequests.length;
      const refreshesBefore = refreshes.length;
      online = kind !== "offline";
      if (kind === "offline") await context.setOffline(true);
      // A page restored from the cache has no load event to wait for.
      await page.goBack({ waitUntil: "commit" });
      await expect.poll(() => page.evaluate(() => (window as any).restoredFromCache), { message: JSON.stringify(notRestored) }).toBe(true);
      await expect.poll(() => session(page)).toEqual(signedOut);
      expect(await page.evaluate(() => (window as any).durability.vault.activeWebVaultScope())).toBe("");
      expect(await page.evaluate(() => (window as any).durability.mounted())).toBe(false);
      await expect(page.getByText("Alice before the cache", { exact: true })).not.toBeVisible();
      // Locked without asking the server, and nothing was sent with any token.
      await page.waitForTimeout(500);
      expect(refreshes.slice(refreshesBefore)).toEqual([]);
      expect(logRequests.slice(sentBefore)).toEqual([]);
      expect(storedIds("bob")).toEqual([]);
      if (kind === "offline") await context.setOffline(false);
      if (kind === "ended") tokens.set("synthetic-alice", "alice");
      // Alice's edit is still hers when she signs in again.
      online = false;
      await open(page); await start(page);
      expect(titles(await snapshot(page))).toEqual(titles(alice));
    } finally {
      await browser.close();
    }
  });
}
