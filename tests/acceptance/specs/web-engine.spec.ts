import { expect, test as base, type BrowserContext, type Page } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, hkdfSync, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decode, encode } from "@msgpack/msgpack";
import { cspDirectives, cspHeader } from "../../../apps/web-frontend/csp.config.js";

// The web engine stand: the real engine WASM module in the web app's real
// engine worker, served from `localhost` (a secure context, so OPFS works).
// The worker script carries the production worker CSP for the stand's own
// address (`csp.config.js`), as the frontend server sends it; the stand page
// itself has no CSP (the acceptance smoke runs the app under the real one).
//
// Every test has a profile of its own on disk. WebKit gives an ephemeral
// context no private file system (as Safari does in a private window), so the
// storage tests run where a user's data lives: in a persistent profile.
const test = base.extend({
  context: async ({ playwright, browserName }, use) => {
    const profile = mkdtempSync(join(tmpdir(), "kamori-web-engine-profile-"));
    const context = await playwright[browserName].launchPersistentContext(profile);
    try {
      await use(context);
    } finally {
      await context.close();
      rmSync(profile, { recursive: true, force: true });
    }
  },
  page: async ({ context }, use) => {
    await use(context.pages()[0] ?? (await context.newPage()));
  },
});

const repository = new URL("../../../", import.meta.url);
const wasm = "apps/web-frontend/src/lib/wasm";
const coreVersion = /^version\s*=\s*"([^"]+)"/m.exec(
  readFileSync(new URL("packages/crypto-core-lib/Cargo.toml", repository), "utf8"),
)![1];

let server: ReturnType<typeof createServer>;
let origin: string;
let served: string[];
// `csp` replaces the policy of the file; `null` serves it without one. Without
// `csp`, the engine worker carries the production worker CSP for the stand.
type StandFile = { type: string; body: string | Buffer; csp?: string | null };
// A test may replace a file for itself; `beforeEach` clears the replacements.
let replaced: Record<string, StandFile>;
let engineWorker: string;

// The part of the Kamori server the engine uses, for one test at a time. It takes
// only the bearer `accepted`; `answer` may take a request over before it.
type StoredOperation = { space_seq: number; received_at_unix_ms: number; envelope: Record<string, unknown> };
let cloud: {
  devices: { device_id: string; signing_public_key: Uint8Array }[];
  operations: StoredOperation[];
  accepted: string;
  // What every answer of `GET /operations` says about the space's log.
  storage?: Record<string, unknown>;
  answer?: (request: IncomingMessage, response: ServerResponse, url: URL) => boolean;
};
// Every request the stand got, with what it carried.
type Seen = { method: string; path: string; bearer: string | null; cookie: string | null };
let requests: Seen[];

function bundle(kind: "page" | "pim" | "tabs" | "worker" | "helper") {
  const compiled = spawnSync("bun", [new URL("../fixtures/webEngine.bundle.mjs", import.meta.url).pathname, kind], {
    encoding: "utf8", maxBuffer: 16 * 1024 * 1024,
  });
  if (compiled.status !== 0) throw new Error(compiled.stderr || compiled.stdout);
  return compiled.stdout;
}

// Stand errors use Kamori's error body, so the engine reads them as it reads the server's.
function fail(response: ServerResponse, status: number, code: string, message: string) {
  response.writeHead(status, { "content-type": "application/msgpack" });
  response.end(encode({ code, message, request_id: randomUUID() }));
}

function answer(response: ServerResponse, body: unknown) {
  response.writeHead(200, { "content-type": "application/msgpack" });
  response.end(encode(body));
}

async function body(request: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

const cloudPath = (path: string) => path === "/operations" || /^\/spaces\/[^/]+\/devices$/.test(path);

async function serveCloud(request: IncomingMessage, response: ServerResponse, url: URL): Promise<boolean> {
  if (!cloudPath(url.pathname)) return false;
  if (cloud.answer?.(request, response, url)) return true;
  if (request.headers.authorization !== `Bearer ${cloud.accepted}`) {
    fail(response, 401, "unauthenticated", "The access token is not valid");
    return true;
  }
  if (request.method === "GET" && /^\/spaces\/[^/]+\/devices$/.test(url.pathname)) {
    answer(response, { devices: cloud.devices });
    return true;
  }
  if (url.pathname !== "/operations") return false;
  if (request.method === "GET") {
    const space = url.searchParams.get("space_id");
    const since = Number(url.searchParams.get("since") ?? 0);
    const operations = cloud.operations.filter(stored => stored.envelope.space_id === space && stored.space_seq > since);
    answer(response, {
      operations, next_cursor: operations.at(-1)?.space_seq ?? since,
      ...(cloud.storage ? { storage: cloud.storage } : {}),
    });
    return true;
  }
  if (request.method === "POST") {
    const { envelope } = decode(await body(request)) as { envelope: Record<string, unknown> };
    const known = cloud.operations.find(stored => stored.envelope.client_op_id === envelope.client_op_id);
    const stored = known ?? { space_seq: cloud.operations.length + 1, received_at_unix_ms: Date.now(), envelope };
    if (!known) cloud.operations.push(stored);
    answer(response, { accepted: true, duplicate: Boolean(known), space_seq: stored.space_seq });
    return true;
  }
  return false;
}

test.beforeAll(async () => {
  engineWorker = bundle("worker");
  const files: Record<string, StandFile> = {
    "/": { type: "text/html", body: readFileSync(new URL("../fixtures/webEngine.html", import.meta.url)) },
    "/stand.js": { type: "text/javascript", body: bundle("page") },
    "/pim": {
      type: "text/html",
      body: '<!doctype html><html><head><meta charset="utf-8"><title>Kamori PIM stand</title></head><body><script type="module" src="/pim.js"></script></body></html>',
    },
    "/pim.js": { type: "text/javascript", body: bundle("pim") },
    "/tabs": { type: "text/html", body: readFileSync(new URL("../fixtures/webEngineTabs.html", import.meta.url)) },
    "/tabs.js": { type: "text/javascript", body: bundle("tabs") },
    "/engine-worker.js": { type: "text/javascript", body: engineWorker },
    "/opfs-helper.js": { type: "text/javascript", body: bundle("helper") },
    "/kamori_engine_bg.wasm": {
      type: "application/wasm", body: readFileSync(new URL(`${wasm}/kamori-engine/kamori_engine_bg.wasm`, repository)),
    },
    "/crypto_core_lib_bg.wasm": {
      type: "application/wasm", body: readFileSync(new URL(`${wasm}/crypto-core-lib/crypto_core_lib_bg.wasm`, repository)),
    },
  };
  server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url!, origin);
      served.push(url.pathname);
      const bearer = request.headers.authorization?.replace(/^Bearer /, "") ?? null;
      requests.push({ method: request.method!, path: url.pathname, bearer, cookie: request.headers.cookie ?? null });
      if (await serveCloud(request, response, url)) return;
      const file = replaced[url.pathname] ?? files[url.pathname];
      if (!file || request.method !== "GET") { fail(response, 404, "not_found", `The stand has no ${request.method} ${url.pathname}`); return; }
      const csp = file.csp === undefined && url.pathname === "/engine-worker.js" ? workerCsp(origin) : file.csp;
      response.writeHead(200, {
        "content-type": file.type, "cache-control": "no-store",
        ...(csp ? { "content-security-policy": csp } : {}),
      });
      response.end(file.body);
    } catch (error) {
      fail(response, 500, "internal_error", String(error));
    }
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  origin = `http://localhost:${(server.address() as AddressInfo).port}`;
});

test.beforeEach(() => {
  served = [];
  requests = [];
  replaced = {};
  cloud = { devices: [], operations: [], accepted: "stand-access" };
});

test.afterAll(async () => {
  if (!server) return;
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
});

/** The production policy of an engine worker whose API is `api`. */
const workerCsp = (api: string) => cspHeader(cspDirectives(api).worker);

// --- Talking to the stand page --------------------------------------------------

type EngineError = { code: string; message: string; details?: Record<string, unknown> };
type Outcome = { ok: true; value: unknown } | { ok: false; error: EngineError };
type Then = "terminate" | "reload";

// Base64, not a list of numbers: Playwright copies a list item by item, and the 16 MB
// vector file filled the heap of its worker process.
const bytes = (data: Uint8Array) => ({ $bytes: Buffer.from(data).toString("base64") });
/** The 16 bytes of a UUID, as the core hashes it. */
const uuidBytes = (id: string) => Buffer.from(id.replaceAll("-", ""), "hex");

function outcome(page: Page, method: string, args: unknown[] = [], then?: Then): Promise<Outcome> {
  return page.evaluate(
    ([method, args, then]) => (globalThis as any).stand.call(method, args, then),
    [method, args, then] as const,
  );
}

async function call<T = unknown>(page: Page, method: string, ...args: unknown[]): Promise<T> {
  const result = await outcome(page, method, args);
  if (!result.ok) throw new Error(`${method} failed: ${JSON.stringify(result.error)}`);
  return result.value as T;
}

async function refusal(page: Page, method: string, ...args: unknown[]): Promise<EngineError> {
  const result = await outcome(page, method, args);
  if (result.ok) throw new Error(`${method} answered ${JSON.stringify(result.value)}, not an error`);
  return result.error;
}

function files<T = unknown>(page: Page, op: string, ...args: unknown[]): Promise<T> {
  return page.evaluate(([op, args]) => (globalThis as any).stand.files(op, ...args), [op, args] as const) as Promise<T>;
}

/** Reloads the page; the engine worker of the old page ends with it. */
async function reload(page: Page) {
  await page.reload();
  await page.waitForFunction(() => (globalThis as any).stand);
}

// --- Accounts, spaces and items ---------------------------------------------------

type Device = { deviceId: string; signingPrivateKey: Uint8Array; signingPublicKey: Uint8Array };

function device(): Device {
  const { privateKey } = generateKeyPairSync("ed25519");
  const jwk = privateKey.export({ format: "jwk" });
  return {
    deviceId: randomUUID(),
    signingPrivateKey: Buffer.from(jwk.d!, "base64url"),
    signingPublicKey: Buffer.from(jwk.x!, "base64url"),
  };
}

type Account = { scope: string; masterKey: Uint8Array; device: Device };

function account(): Account {
  return { scope: randomBytes(32).toString("hex"), masterKey: randomBytes(32), device: device() };
}

function openOptions(account: Account, masterKey = account.masterKey) {
  return {
    scope: account.scope,
    masterKey: bytes(masterKey),
    cloudBaseUrl: origin,
    deviceIdentity: { deviceId: account.device.deviceId, signingPrivateKey: bytes(account.device.signingPrivateKey) },
    account: "alice@example.test",
  };
}

const open = (page: Page, account: Account, masterKey?: Uint8Array) => call(page, "open", openOptions(account, masterKey));
const setAside = (page: Page, account: Account, masterKey = account.masterKey) =>
  call<{ generation: string }>(page, "setAsideUnreadable", { scope: account.scope, masterKey: bytes(masterKey) });

type Space = { spaceId: string; key: Uint8Array };
const space = (): Space => ({ spaceId: randomUUID(), key: randomBytes(32) });
const register = (page: Page, space: Space) => call(page, "registerSpaceKey", space.spaceId, 1, bytes(space.key), "0");

const task = (title: string) => ({ kind: "task", fields: { title: { type: "text", value: title } } });
type Saved = { operationId: string; itemId: string; projectionId: string; repeated?: boolean };
const save = (page: Page, space: Space, title: string, clientOpId = randomUUID()) =>
  call<Saved>(page, "upsertItem", space.spaceId, task(title), clientOpId);

type Item = { spaceId: string; itemId: string; payload: string | null };
async function titles(page: Page, space?: Space): Promise<string[]> {
  const items = await call<Item[]>(page, "listItems", ...(space ? [space.spaceId] : []));
  return items
    .map(item => /^SUMMARY:(.*)$/m.exec(item.payload ?? "")?.[1]?.trim() ?? "")
    .sort();
}

type Status = { spaceId: string; stopped: string | null; pending: number; blocked: number };
const statuses = (page: Page) => call<Status[]>(page, "spaceStatuses");

const generation = (account: Account, generation: number) => `kamori-web/${account.scope}/${generation}`;
const snapshot = (page: Page, path: string) => files<Record<string, string>>(page, "snapshot", path);

/** An account with one saved item in generation 0, and the engine closed. */
async function accountWithAnItem(page: Page, title = "Water the plants") {
  const owner = account();
  const home = space();
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);
  await save(page, home, title);
  await call(page, "close");
  return { owner, home };
}

// --- The engine module ------------------------------------------------------------

test("the engine worker loads the engine module", async ({ page }) => {
  await page.goto(origin);
  expect(await page.evaluate(() => isSecureContext)).toBe(true);
  expect(await call(page, "version")).toBe(coreVersion);
  expect(served).toContain("/kamori_engine_bg.wasm");
  expect(served).not.toContain("/crypto_core_lib_bg.wasm");
});

// --- The worker's Content-Security-Policy -----------------------------------------

type Violation = { directive: string; blocked: string };
type Fetched = { type: "stand:fetched"; outcome: string; violations: Violation[] };

/** The stand's hook: the worker fetches `url`, and says how it went and what its policy refused. */
async function workerFetch(page: Page, url: string): Promise<Fetched> {
  await post(page, { type: "stand:fetch", url });
  let fetched: Fetched | undefined;
  await expect.poll(async () => {
    fetched = (await notices(page)).find((notice): notice is Fetched => notice.type === "stand:fetched");
    return Boolean(fetched);
  }).toBe(true);
  return fetched!;
}

/** A server on another origin that answers every page, CORS open: only a policy stops a worker. */
async function foreignServer() {
  const reached: string[] = [];
  const foreign = createServer((request, response) => {
    reached.push(request.url!);
    response.writeHead(200, { "access-control-allow-origin": "*", "content-type": "text/plain" });
    response.end("answered");
  });
  await new Promise<void>(resolve => foreign.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${(foreign.address() as AddressInfo).port}/probe`;
  return {
    url, reached,
    close: () => new Promise<void>(resolve => { foreign.closeAllConnections(); foreign.close(() => resolve()); }),
  };
}

test("the engine module passes the stage 4 crypto vectors", async ({ page }) => {
  // The vector files whose code the engine module ships, read from disk and run in
  // the release module: fixed-randomness cases are skipped there, the rest must pass.
  // The account code's files are left out of this module (feature `vectors-account`)
  // and refused by their own code. A new file fails here until it is put in one list.
  const inModule = [
    "account-identity.json", "certificate-succession.json", "device-certificate.json",
    "epoch-packages.json", "hpke-psk.json", "kdf.json", "key-package.json", "keys-scenarios.json", "log-entry.json",
    "log-scenarios.json", "pins.json", "routing-binding.json", "sig-hybrid.json",
    "sig-keys.json", "tlv.json", "transcript.json",
  ];
  const notInModule = ["invite-secret.json", "kit-invite.json", "master-key-wrap.json", "password-policy.json"];
  const directory = new URL("packages/kamori-crypto/vectors/v2/", repository);
  const names = readdirSync(directory).filter(name => name.endsWith(".json")).sort();
  expect(names).toEqual([...inModule, ...notInModule].sort());
  await page.goto(origin);
  type Report = { file: string; passed: number; skipped: number; failed: string[] };
  for (const name of inModule) {
    const report = await call<Report>(page, "runCryptoVectors", bytes(readFileSync(new URL(name, directory))));
    expect(report.file, name).toBe(name.replace(/\.json$/, ""));
    expect(report.failed, name).toEqual([]);
    expect(report.passed, name).toBeGreaterThan(0);
  }
  for (const name of notInModule) {
    const refused = await refusal(page, "runCryptoVectors", bytes(readFileSync(new URL(name, directory))));
    expect(refused.code, name).toBe("vector_file_not_in_module");
  }
  const refused = await refusal(page, "runCryptoVectors", bytes(new TextEncoder().encode("{}")));
  expect(refused.code).toBe("vector_file_malformed");
});

test("the engine runs under the production worker CSP", async ({ page, request }) => {
  const header = (await request.get(`${origin}/engine-worker.js`)).headers()["content-security-policy"];
  expect(header).toBe(`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ${origin}`);
  expect(header).toBe(workerCsp(origin));

  const owner = account();
  const home = space();
  cloud.devices = [{ device_id: owner.device.deviceId, signing_public_key: owner.device.signingPublicKey }];
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);
  await save(page, home, "Saved under the policy");
  expect((await sync(page, home)).stopped).toBeNull();
  expect(cloud.operations).toHaveLength(1);
  expect(await titles(page, home)).toEqual(["Saved under the policy"]);
  expect(served).toContain("/kamori_engine_bg.wasm");
  // The engine did all of it without a single refusal of the policy.
  const probe = await workerFetch(page, `${origin}/stand-probe`);
  expect(probe.outcome).toBe("status 404");
  expect(probe.violations).toEqual([]);
});

test("the worker CSP refuses a foreign fetch", async ({ page }) => {
  const foreign = await foreignServer();
  try {
    await page.goto(origin);
    expect(await call(page, "version")).toBe(coreVersion);
    const refused = await workerFetch(page, foreign.url);
    expect(refused.outcome).toMatch(/^refused/);
    expect(refused.violations).toEqual([
      { directive: "connect-src", blocked: expect.stringContaining(new URL(foreign.url).host) },
    ]);
    expect(foreign.reached).toEqual([]);

    // The same worker without the policy reaches the server: the policy refused it.
    replaced["/engine-worker.js"] = { type: "text/javascript", body: engineWorker, csp: null };
    await page.evaluate(() => (globalThis as any).stand.restart());
    expect((await workerFetch(page, foreign.url)).outcome).toBe("status 200");
    expect(foreign.reached).toEqual(["/probe"]);
  } finally {
    await foreign.close();
  }
});

test("an engine module that fails to load is a worker error", async ({ page }) => {
  replaced["/kamori_engine_bg.wasm"] = { type: "application/wasm", body: "not wasm" };
  await page.goto(origin);
  await expect(outcome(page, "version")).rejects.toThrow(/The engine worker failed/);
});

test("an unknown method is answered with protocol_mismatch", async ({ page }) => {
  await page.goto(origin);
  for (const method of ["noSuchMethod", "toString", "__proto__"]) {
    expect((await refusal(page, method)).code).toBe("protocol_mismatch");
  }
  expect(await call(page, "version")).toBe(coreVersion);
});

test("stand errors carry the Kamori error body", async ({ request }) => {
  const response = await request.get(`${origin}/missing`);
  expect(response.status()).toBe(404);
  expect(response.headers()["content-type"]).toBe("application/msgpack");
  const body = decode(await response.body()) as Record<string, unknown>;
  expect(body).toEqual({ code: "not_found", message: "The stand has no GET /missing", request_id: expect.any(String) });
});

// --- The encrypted cache in OPFS ---------------------------------------------------

test("engine_cache_survives_a_reload", async ({ page }) => {
  const owner = account();
  const home = space();
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);
  const saved = await save(page, home, "Water the plants");
  expect(await titles(page, home)).toEqual(["Water the plants"]);

  // No close: the page goes away with its worker, as a closed tab does.
  await reload(page);
  await open(page, owner);
  await register(page, home);
  expect(await titles(page, home)).toEqual(["Water the plants"]);
  expect(await titles(page)).toEqual(["Water the plants"]);
  const [item] = await call<Item[]>(page, "listItems", home.spaceId);
  expect(item).toMatchObject({ spaceId: home.spaceId, itemId: saved.itemId });
  expect(await files(page, "read", `kamori-web/${owner.scope}/generation`)).toBeNull();
});

test("wrong_key_is_cache_unreadable", async ({ page }) => {
  const { owner, home } = await accountWithAnItem(page);
  const before = await snapshot(page, generation(owner, 0));

  const error = await refusal(page, "open", openOptions(owner, randomBytes(32)));
  expect(error.code).toBe("cache_unreadable");
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);

  // The cache stays as it was: the right key still opens it, here with the
  // identity named as the web app stores it.
  const options = openOptions(owner);
  await call(page, "open", {
    ...options,
    deviceIdentity: {
      device_id: owner.device.deviceId,
      signing_private_key: options.deviceIdentity.signingPrivateKey,
    },
  });
  await register(page, home);
  expect(await titles(page, home)).toEqual(["Water the plants"]);
});

test("the_file_holds_no_plaintext", async ({ page }) => {
  const canary = `kamori-plaintext-canary-${randomUUID()}`;
  const { owner } = await accountWithAnItem(page, canary);
  for (const text of [canary, "SQLite format 3", "BEGIN:VCALENDAR"]) {
    const { found, files: read } = await files<{ found: boolean; files: number }>(
      page, "contains", generation(owner, 0), text,
    );
    expect(read).toBeGreaterThan(0);
    expect(found, `the cache files hold "${text}"`).toBe(false);
  }
});

test("salt_is_not_zero", async ({ page }) => {
  const { owner } = await accountWithAnItem(page);
  const salt = await files<number[]>(page, "slotData", generation(owner, 0), "cache.sqlite3", 0, 16);
  expect(salt.some(byte => byte !== 0)).toBe(true);
  const expected = Buffer.from(hkdfSync("sha256", owner.masterKey, Buffer.alloc(0), "kamori-web-cache-salt-v1", 16));
  expect(Buffer.from(salt).toString("hex")).toBe(expected.toString("hex"));
});

test("unreadable_cache_with_a_hot_journal_is_set_aside", async ({ page }) => {
  const { owner, home } = await accountWithAnItem(page);
  // A cache the key opens is not set aside.
  expect(await setAside(page, owner)).toEqual({ generation: "0" });

  await files(page, "addHotJournal", generation(owner, 0), "cache.sqlite3");
  const slots = await files<{ name: string }[]>(page, "slots", generation(owner, 0));
  expect(slots.map(slot => slot.name.replace(/^\//, ""))).toContain("cache.sqlite3-journal");
  const before = await snapshot(page, generation(owner, 0));

  const otherKey = randomBytes(32);
  expect((await refusal(page, "open", openOptions(owner, otherKey))).code).toBe("cache_unreadable");
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);

  expect(await setAside(page, owner, otherKey)).toEqual({ generation: "1" });
  expect(await files(page, "read", `kamori-web/${owner.scope}/generation`)).toBe("00000000000000000001");
  // The old generation is byte for byte as it was, its journal included.
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);

  await open(page, owner, otherKey);
  await register(page, home);
  expect(await titles(page, home)).toEqual([]);
  await save(page, home, "Start again");
  expect(await titles(page, home)).toEqual(["Start again"]);
  await call(page, "close");
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);
});

test("a_damaged_slot_header_is_set_aside", async ({ page }) => {
  const { owner, home } = await accountWithAnItem(page);
  await files(page, "damageSlotHeader", generation(owner, 0), "cache.sqlite3");
  const before = await snapshot(page, generation(owner, 0));

  // The pool cannot be read, whatever the key: the cache is unreadable, not the browser.
  expect((await refusal(page, "open", openOptions(owner))).code).toBe("cache_unreadable");
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);

  expect(await setAside(page, owner)).toEqual({ generation: "1" });
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);
  await open(page, owner);
  await register(page, home);
  expect(await titles(page, home)).toEqual([]);
  await save(page, home, "Start again");
  await call(page, "close");
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);
});

// A worker whose browser refuses the pool's files with `error` (a `DOMException` name):
// `createFile` for a slot file it creates, `access` for every file it opens.
function faultyStorage(where: "createFile" | "access", error: string) {
  const patch = where === "createFile"
    ? `const create = FileSystemDirectoryHandle.prototype.getFileHandle;
FileSystemDirectoryHandle.prototype.getFileHandle = function (name, options) {
  if (options?.create && !name.startsWith(".") && name !== "generation") return Promise.reject(new DOMException("refused by the stand", ${JSON.stringify(error)}));
  return create.call(this, name, options);
};`
    : `FileSystemFileHandle.prototype.createSyncAccessHandle = function () {
  return Promise.reject(new DOMException("refused by the stand", ${JSON.stringify(error)}));
};`;
  replaced["/engine-worker.js"] = { type: "text/javascript", body: `${patch}\n${engineWorker}` };
}

test("a_pool_that_cannot_grow_is_storage_unavailable_and_nothing_is_set_aside", async ({ page }) => {
  faultyStorage("createFile", "QuotaExceededError");
  await page.goto(origin);
  const owner = account();
  expect((await refusal(page, "open", openOptions(owner))).code).toBe("storage_unavailable");
  expect((await refusal(page, "setAsideUnreadable", { scope: owner.scope, masterKey: bytes(owner.masterKey) })).code)
    .toBe("storage_unavailable");
  expect(await files(page, "read", `kamori-web/${owner.scope}/generation`)).toBeNull();
  expect(await files(page, "exists", generation(owner, 1))).toBe(false);
});

test("a_storage_fault_on_a_readable_cache_sets_nothing_aside", async ({ page }) => {
  const { owner, home } = await accountWithAnItem(page);
  const before = await snapshot(page, generation(owner, 0));

  faultyStorage("access", "UnknownError");
  await page.evaluate(() => (globalThis as any).stand.restart());
  expect((await refusal(page, "open", openOptions(owner))).code).toBe("storage_unavailable");
  expect((await refusal(page, "setAsideUnreadable", { scope: owner.scope, masterKey: bytes(owner.masterKey) })).code)
    .toBe("storage_unavailable");
  expect(await files(page, "read", `kamori-web/${owner.scope}/generation`)).toBeNull();
  expect(await files(page, "exists", generation(owner, 1))).toBe(false);
  expect(await snapshot(page, generation(owner, 0))).toEqual(before);

  // The fault passes: the same cache opens with its item.
  replaced = {};
  await page.evaluate(() => (globalThis as any).stand.restart());
  await open(page, owner);
  await register(page, home);
  expect(await titles(page, home)).toEqual(["Water the plants"]);
});

test("set_aside_twice_keeps_both", async ({ page }) => {
  const { owner, home } = await accountWithAnItem(page);
  const first = await snapshot(page, generation(owner, 0));

  const second = randomBytes(32);
  expect((await refusal(page, "open", openOptions(owner, second))).code).toBe("cache_unreadable");
  expect(await setAside(page, owner, second)).toEqual({ generation: "1" });
  await open(page, owner, second);
  await register(page, home);
  await save(page, home, "Second generation");
  await call(page, "close");
  const secondFiles = await snapshot(page, generation(owner, 1));

  const third = randomBytes(32);
  expect((await refusal(page, "open", openOptions(owner, third))).code).toBe("cache_unreadable");
  expect(await setAside(page, owner, third)).toEqual({ generation: "2" });
  await open(page, owner, third);
  await register(page, home);
  expect(await titles(page, home)).toEqual([]);
  await call(page, "close");

  expect(await snapshot(page, generation(owner, 0))).toEqual(first);
  expect(await snapshot(page, generation(owner, 1))).toEqual(secondFiles);
  expect(Object.keys(first).length).toBeGreaterThan(0);
  expect(Object.keys(secondFiles).length).toBeGreaterThan(0);
});

test("a_reload_between_the_steps_of_set_aside_loses_nothing", async ({ page }) => {
  const { owner, home } = await accountWithAnItem(page);
  const first = await snapshot(page, generation(owner, 0));
  const generationFile = `kamori-web/${owner.scope}/generation`;
  const second = randomBytes(32);

  // Ended after the old pool was let go, before the generation was written: on
  // disk nothing has changed, and the next set-aside does it all.
  expect((await refusal(page, "open", openOptions(owner, second))).code).toBe("cache_unreadable");
  await reload(page);
  expect(await snapshot(page, generation(owner, 0))).toEqual(first);
  expect(await files(page, "exists", generation(owner, 1))).toBe(false);

  // Ended after the generation was written, before its directory was made.
  await files(page, "write", generationFile, "00000000000000000001");
  await reload(page);
  await open(page, owner, second);
  await register(page, home);
  expect(await titles(page, home)).toEqual([]);
  await save(page, home, "Second generation");
  await call(page, "close");
  expect(await snapshot(page, generation(owner, 0))).toEqual(first);

  // A write of the generation that was cut off: the newest generation is used.
  await files(page, "write", generationFile, "");
  await reload(page);
  await open(page, owner, second);
  await register(page, home);
  expect(await titles(page, home)).toEqual(["Second generation"]);
  await call(page, "close");
  const secondFiles = await snapshot(page, generation(owner, 1));

  // A real reload at once, wherever the set-aside has got to.
  const third = randomBytes(32);
  expect((await refusal(page, "open", openOptions(owner, third))).code).toBe("cache_unreadable");
  const loaded = page.waitForEvent("load");
  await page.evaluate(options => {
    void (globalThis as any).stand.call("setAsideUnreadable", [options]);
    location.reload();
  }, { scope: owner.scope, masterKey: bytes(third) }).catch(() => {});
  await loaded;
  await page.waitForFunction(() => (globalThis as any).stand);
  const reopened = await outcome(page, "open", [openOptions(owner, third)]);
  if (!reopened.ok) {
    expect(reopened.error.code).toBe("cache_unreadable");
    expect(await setAside(page, owner, third)).toEqual({ generation: "2" });
    await open(page, owner, third);
  }
  await register(page, home);
  expect(await titles(page, home)).toEqual([]);
  await call(page, "close");
  expect(await snapshot(page, generation(owner, 0))).toEqual(first);
  expect(await snapshot(page, generation(owner, 1))).toEqual(secondFiles);
});

test("a_repeated_save_of_a_new_item_is_one_item", async ({ page }) => {
  const owner = account();
  const home = space();
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);
  const clientOpId = randomUUID();
  // No `itemId`: the engine names the item from the operation id.
  const first = await call<Saved>(page, "upsertItem", home.spaceId, task("Only once"), clientOpId);
  const again = await call<Saved>(page, "upsertItem", home.spaceId, task("Only once"), clientOpId);
  // The repeat answers the first save, and says it is a repeat.
  expect(first.repeated).toBe(false);
  expect(again).toEqual({ ...first, repeated: true });
  expect(first.operationId).toBe(clientOpId);
  expect(await titles(page, home)).toEqual(["Only once"]);
  expect((await statuses(page)).map(status => status.pending)).toEqual([1]);
});

test("interrupted_save_loses_nothing", async ({ page }) => {
  const owner = account();
  const home = space();
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);

  // The worker ends in the same task in which its answer arrives.
  const answered = await outcome(page, "upsertItem", [home.spaceId, task("Saved before the end"), randomUUID()], "terminate");
  expect(answered.ok).toBe(true);
  await page.evaluate(() => (globalThis as any).stand.restart());
  await open(page, owner);
  await register(page, home);
  expect(await titles(page, home)).toEqual(["Saved before the end"]);
  expect((await statuses(page)).map(status => status.pending)).toEqual([1]);

  // The page goes away in the same task in which the answer arrives.
  const loaded = page.waitForEvent("load");
  await outcome(page, "upsertItem", [home.spaceId, task("Saved before the reload"), randomUUID()], "reload").catch(() => null);
  await loaded;
  await page.waitForFunction(() => (globalThis as any).stand);
  await open(page, owner);
  await register(page, home);
  expect(await titles(page, home)).toEqual(["Saved before the end", "Saved before the reload"]);
  expect((await statuses(page)).map(status => status.pending)).toEqual([2]);
});

test("no_opfs_is_storage_unavailable", async ({ page }) => {
  // A browser without a private file system.
  replaced["/engine-worker.js"] = {
    type: "text/javascript", body: `delete StorageManager.prototype.getDirectory;\n${engineWorker}`,
  };
  await page.goto(origin);
  const owner = account();
  expect((await refusal(page, "open", openOptions(owner))).code).toBe("storage_unavailable");
  expect((await refusal(page, "setAsideUnreadable", { scope: owner.scope, masterKey: bytes(owner.masterKey) })).code)
    .toBe("storage_unavailable");
});

test("a private WebKit window is storage_unavailable", async ({ browser, browserName }) => {
  test.skip(browserName !== "webkit", "Chromium and Firefox keep OPFS in a private context");
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.goto(origin);
    expect((await refusal(page, "open", openOptions(account()))).code).toBe("storage_unavailable");
  } finally {
    await context.close();
  }
});

test("a_quarantined_operation_does_not_stop_the_engine", async ({ page }) => {
  const owner = account();
  const other = device();
  const home = space();
  cloud.devices = [owner.device, other].map(listed => ({
    device_id: listed.deviceId, signing_public_key: listed.signingPublicKey,
  }));
  await page.goto(origin);
  // Signed by a device of the space, sealed under a key that is not the space's:
  // the engine can verify it but not read it, so it is quarantined.
  const sealed = await page.evaluate(fields => (globalThis as any).stand.seal(fields), {
    spaceId: home.spaceId, streamId: randomUUID(), clientOpId: randomUUID(), authorDeviceId: other.deviceId,
    keyEpoch: 1, plaintext: bytes(Buffer.from("not for this key")), spaceKey: bytes(randomBytes(32)),
    signingPrivateKey: bytes(other.signingPrivateKey),
  }) as Record<string, unknown>;
  const envelope = Object.fromEntries(Object.entries(sealed).map(([key, value]) =>
    [key, value && typeof value === "object" && "$bytes" in value ? new Uint8Array(Buffer.from((value as { $bytes: string }).$bytes, "base64")) : value]));
  cloud.operations.push({ space_seq: 1, received_at_unix_ms: Date.now(), envelope });

  await open(page, owner);
  await register(page, home);
  const received = await call<{ applied: string; stopped: unknown; sendAgain: boolean }>(page, "syncSpace", home.spaceId);
  expect(received.stopped).toBeNull();
  expect(received.applied).toBe("0");
  expect((await statuses(page))[0]).toMatchObject({ stopped: null, blocked: 0 });

  // The engine goes on: an edit is saved, sent and received back.
  await save(page, home, "After the quarantine");
  const sent = await call<{ applied: string; stopped: unknown }>(page, "syncSpace", home.spaceId);
  expect(sent.stopped).toBeNull();
  expect(cloud.operations).toHaveLength(2);
  expect((await statuses(page))[0]).toMatchObject({ stopped: null, pending: 0 });
  expect(await titles(page, home)).toEqual(["After the quarantine"]);
});

// --- Requests, tokens and the session ------------------------------------------------

type Report = { applied: string; stopped: { reason: string; message: string } | null; sendAgain: boolean };
const sync = (page: Page, space: Space) => call<Report>(page, "syncSpace", space.spaceId);

type Session = { token: string | null; refreshed: number; asked: (string | null)[] };
const session = (page: Page) => page.evaluate(() => (globalThis as any).stand.session()) as Promise<Session>;
const pageTokens = (page: Page, token: string | null, refreshes: unknown[] = []) =>
  page.evaluate(([token, refreshes]) => (globalThis as any).stand.tokens(token, refreshes), [token, refreshes] as const);

/** The engine's requests to the cloud, in order. */
const engineRequests = () => requests.filter(seen => cloudPath(seen.path));

/** An open engine of a new account with one registered space. */
async function engineWithASpace(page: Page) {
  const owner = account();
  const home = space();
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);
  return { owner, home };
}

/** A port on which nothing listens. */
async function closedPort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>(resolve => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise<void>(resolve => probe.close(() => resolve()));
  return port;
}

test("the_engine_opens_only_for_the_api_origin_of_its_build", async ({ page }) => {
  const owner = account();
  await page.goto(origin);
  // The stand's build is for a loopback API: another origin is refused before the
  // engine is opened, with nothing written for it.
  const refused = await refusal(page, "open", { ...openOptions(owner), cloudBaseUrl: "https://api.example.invalid" });
  expect(refused.code).toBe("api_origin_refused");
  expect(refused.message).toContain("https://api.example.invalid");
  expect(await files(page, "exists", `kamori-web/${owner.scope}`)).toBe(false);
  // The stand's own API opens.
  await call(page, "open", openOptions(owner));
});

test("a_hanging_engine_request_times_out_after_20_seconds", async ({ page }) => {
  test.setTimeout(60_000);
  const { home } = await engineWithASpace(page);
  // The server takes the request and never answers it.
  cloud.answer = () => true;
  const started = Date.now();
  const report = await sync(page, home);
  const waited = Date.now() - started;
  expect(report.stopped?.reason).toBe("unavailable");
  expect(waited).toBeGreaterThanOrEqual(19_500);
  expect(waited).toBeLessThan(30_000);
  expect(engineRequests()).toHaveLength(1);
});

test("html_404_is_unavailable", async ({ page }) => {
  const { home } = await engineWithASpace(page);
  cloud.answer = (_request, response) => {
    response.writeHead(404, { "content-type": "text/html" });
    response.end("<html><body>Not Found</body></html>");
    return true;
  };
  expect((await sync(page, home)).stopped?.reason).toBe("unavailable");
});

test("offline_is_reported_only_when_the_browser_is_offline", async ({ page, context, browserName }) => {
  const owner = account();
  const home = space();
  // Nothing answers, but the browser has a network: the server is unavailable. The
  // worker's policy is the one of a build for that API, so the request is sent.
  const closed = `http://localhost:${await closedPort()}`;
  replaced["/engine-worker.js"] = { type: "text/javascript", body: engineWorker, csp: workerCsp(closed) };
  await page.goto(origin);
  await call(page, "open", { ...openOptions(owner), cloudBaseUrl: closed });
  await register(page, home);
  expect((await sync(page, home)).stopped?.reason).toBe("unavailable");
  expect((await workerFetch(page, `${origin}/stand-probe`)).violations).toEqual([]);
  await call(page, "close");

  if (browserName === "firefox") {
    // Playwright's Firefox takes the page offline but leaves `navigator.onLine` of its
    // workers true (Chromium and WebKit change both), so the worker gets the page's flag.
    replaced["/engine-worker.js"] = {
      type: "text/javascript",
      body: `Object.defineProperty(WorkerNavigator.prototype, "onLine", { get: () => false });\n${engineWorker}`,
    };
    await page.evaluate(() => (globalThis as any).stand.restart());
  }
  await open(page, owner);
  await register(page, home);
  await context.setOffline(true);
  try {
    expect((await sync(page, home)).stopped?.reason).toBe("offline");
  } finally {
    await context.setOffline(false);
  }
  expect((await sync(page, home)).stopped).toBeNull();
});

test("401_asks_the_page_for_a_token_once", async ({ page }) => {
  const owner = account();
  const [first, second] = [space(), space()];
  await page.goto(origin);
  // The page's token has expired; its refresh gives the one the server takes.
  cloud.accepted = "fresh";
  await pageTokens(page, "stale", [{ access_token: "fresh", username: "alice@example.test" }]);
  await open(page, owner);
  await register(page, first);
  await register(page, second);

  const reports = await Promise.all([sync(page, first), sync(page, second)]);
  expect(reports.map(report => report.stopped)).toEqual([null, null]);
  // The first request takes the page's token; the 401 to it asks once more.
  expect(await session(page)).toEqual({ token: "fresh", refreshed: 1, asked: [null, "stale"] });
  const [refused, ...rest] = engineRequests();
  expect(refused.bearer).toBe("stale");
  expect(rest.length).toBeGreaterThan(1);
  expect(rest.map(seen => seen.bearer)).toEqual(rest.map(() => "fresh"));
});

test("only_the_page_ends_the_engine_session", async ({ page }) => {
  const owner = account();
  const home = space();
  await page.goto(origin);
  cloud.accepted = "fresh";
  // The refresh is lost: the session stays, and the next refresh gives a token.
  await pageTokens(page, "stale");
  await open(page, owner);
  await register(page, home);
  expect((await sync(page, home)).stopped?.reason).toBe("unavailable");
  await pageTokens(page, "stale", [{ access_token: "fresh", username: "alice@example.test" }]);
  expect((await sync(page, home)).stopped).toBeNull();

  // Kamori refuses the refresh with its own 401: the session has ended.
  cloud.accepted = "newer";
  const ended = { status: 401, code: "unauthenticated", message: "Session expired.", request_id: "stand" };
  await pageTokens(page, "fresh", [{ error: ended }]);
  expect((await sync(page, home)).stopped?.reason).toBe("session_ended");
});

test("a_refused_new_token_is_access_refused_not_session_ended", async ({ page }) => {
  const owner = account();
  const first = space();
  await page.goto(origin);
  // The page's refresh works, but the server refuses the token it gives as well.
  cloud.accepted = "newer";
  await pageTokens(page, "stale", [{ access_token: "fresh", username: "alice@example.test" }]);
  await open(page, owner);
  await register(page, first);
  expect((await sync(page, first)).stopped?.reason).toBe("access_refused");
  expect(await session(page)).toEqual({ token: "fresh", refreshed: 1, asked: [null, "stale"] });
  expect((await statuses(page)).find(status => status.spaceId === first.spaceId)?.stopped).toBe("access_refused");

  // The session goes on: the next token is taken, and the stop is gone.
  await pageTokens(page, "fresh", [{ access_token: "newer", username: "alice@example.test" }]);
  expect((await sync(page, first)).stopped).toBeNull();
  expect((await statuses(page)).find(status => status.spaceId === first.spaceId)?.stopped).toBeNull();
});

test("a_refreshed_token_of_another_account_does_not_reach_the_engine", async ({ page }) => {
  const owner = account();
  const home = space();
  await page.goto(origin);
  // Another account has signed in in another tab: the page's refresh finds its session.
  cloud.accepted = "theirs";
  await pageTokens(page, "stale", [{ access_token: "theirs", username: "bob@example.test" }]);
  await open(page, owner);
  await register(page, home);

  expect((await sync(page, home)).stopped?.reason).toBe("unavailable");
  // Neither the engine nor the page took bob's token.
  expect(await session(page)).toEqual({ token: "stale", refreshed: 1, asked: [null, "stale"] });
  expect(engineRequests().map(seen => seen.bearer)).not.toContain("theirs");
});

test("engine_requests_carry_no_cookies", async ({ page, context }) => {
  await context.addCookies([{ name: "kamori_refresh", value: "page-session", url: origin }]);
  const owner = account();
  const home = space();
  await page.goto(origin);
  // The page's own request to the same origin carries the cookie.
  await page.evaluate(url => fetch(url).then(() => undefined), `${origin}/spaces/${home.spaceId}/devices`);
  expect(requests.map(seen => seen.cookie)).toContain("kamori_refresh=page-session");

  requests = [];
  // The engine checks its own edit when the log gives it back.
  cloud.devices = [{ device_id: owner.device.deviceId, signing_public_key: owner.device.signingPublicKey }];
  await open(page, owner);
  await register(page, home);
  await save(page, home, "Sent without cookies");
  expect((await sync(page, home)).stopped).toBeNull();
  expect(cloud.operations).toHaveLength(1);
  const sent = engineRequests();
  expect(sent.map(seen => seen.method)).toEqual(expect.arrayContaining(["GET", "POST"]));
  expect(sent.filter(seen => seen.cookie !== null)).toEqual([]);
});

// --- The rest of the engine API --------------------------------------------------------

const text = (value: string) => ({ type: "text", value });
const utc = (value: string) => ({ type: "record", value: { kind: "utc", utc: value } });

type Branch = {
  spaceId: string; itemId: string; projectionId: string; headOperationId: string; kind: string;
  fields: Record<string, unknown> | null; payload: string | null; conflict: boolean;
};
type Deleted = {
  spaceId: string; itemId: string; projectionId: string; kind: string; tombstoneOperationId: string;
  restorable: boolean; fields: Record<string, unknown> | null; deletedAtMs: string | null;
};

/** The engine's own device and `others` are the devices of every space. */
function devicesOfTheSpace(owner: Account, ...others: Device[]) {
  cloud.devices = [owner.device, ...others].map(listed => ({
    device_id: listed.deviceId, signing_public_key: listed.signingPublicKey,
  }));
}

/** Refuses every edit sent, as the server does for a space the account may only read. */
function refuseEdits(code = "space_read_only") {
  cloud.answer = (request, response, url) => {
    if (request.method !== "POST" || url.pathname !== "/operations") return false;
    fail(response, 403, code, "The space is read-only");
    return true;
  };
}

/** An operation of `author`, sealed under the space's key, in the stand's log. */
async function remoteOperation(page: Page, home: Space, author: Device, operation: Record<string, unknown>) {
  const clientOpId = randomUUID();
  const sealed = await page.evaluate(fields => (globalThis as any).stand.seal(fields), {
    spaceId: home.spaceId, streamId: operation.resource_id as string, clientOpId, authorDeviceId: author.deviceId,
    keyEpoch: 1, plaintext: bytes(encode(operation)), spaceKey: bytes(home.key),
    signingPrivateKey: bytes(author.signingPrivateKey),
  }) as Record<string, unknown>;
  const envelope = Object.fromEntries(Object.entries(sealed).map(([key, value]) =>
    [key, value && typeof value === "object" && "$bytes" in value ? new Uint8Array(Buffer.from((value as { $bytes: string }).$bytes, "base64")) : value]));
  cloud.operations.push({ space_seq: cloud.operations.length + 1, received_at_unix_ms: Date.now(), envelope });
  return clientOpId;
}

test("save_then_list_round_trips_fields", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  const saved = {
    task: await call<Saved>(page, "upsertItem", home.spaceId, {
      kind: "task",
      fields: {
        title: text("Water the plants"),
        notes: text("The ferns, too"),
        due_at: utc("20270105T170000Z"),
        priority: { type: "integer", value: 3 },
        categories: { type: "text_list", value: ["home", "garden"] },
      },
    }, randomUUID()),
    event: await call<Saved>(page, "upsertItem", home.spaceId, {
      kind: "calendar_event",
      fields: {
        title: text("Dentist"),
        starts_at: {
          type: "record",
          value: { kind: "zoned_datetime", local: "20270104T090000", timezone: "Europe/Berlin", utc: "20270104T080000Z" },
        },
        ends_at: {
          type: "record",
          value: { kind: "zoned_datetime", local: "20270104T093000", timezone: "Europe/Berlin", utc: "20270104T083000Z" },
        },
        location: text("Main street 1"),
        recurrence_rule: text("FREQ=WEEKLY;COUNT=3"),
      },
    }, randomUUID()),
    contact: await call<Saved>(page, "upsertItem", home.spaceId, {
      kind: "contact",
      fields: { title: text("Ada Lovelace"), organization: text("Analytical Engines") },
    }, randomUUID()),
  };

  const items = await call<Branch[]>(page, "listItems", home.spaceId);

  expect(items).toHaveLength(3);
  const item = (saved: Saved) => items.find(listed => listed.itemId === saved.itemId)!;
  expect(item(saved.task)).toEqual({
    spaceId: home.spaceId,
    itemId: saved.task.itemId,
    projectionId: saved.task.projectionId,
    headOperationId: saved.task.operationId,
    kind: "task",
    fields: expect.objectContaining({
      title: text("Water the plants"),
      notes: text("The ferns, too"),
      due_at: utc("20270105T170000Z"),
      priority: { type: "integer", value: 3 },
      categories: { type: "text_list", value: ["home", "garden"] },
      completed: { type: "boolean", value: false },
    }),
    payload: expect.stringContaining("BEGIN:VTODO"),
    conflict: false,
  });
  expect(item(saved.event).kind).toBe("calendar_event");
  expect(item(saved.event).fields).toMatchObject({
    title: text("Dentist"),
    starts_at: { type: "record", value: { kind: "zoned_datetime", local: "20270104T090000", timezone: "Europe/Berlin" } },
    location: text("Main street 1"),
    recurrence_rule: text("FREQ=WEEKLY;COUNT=3"),
  });
  expect(item(saved.contact).kind).toBe("contact");
  expect(item(saved.contact).fields).toMatchObject({
    title: text("Ada Lovelace"), organization: text("Analytical Engines"),
  });
  expect(await call(page, "itemCounts")).toEqual([{ spaceId: home.spaceId, items: 3, deleted: 0 }]);

  // Signing out deletes nothing: the next sign-in finds the items as they were.
  expect(await call(page, "signOut")).toBeNull();
  expect((await refusal(page, "listItems", home.spaceId)).code).toBe("internal");
  await open(page, owner);
  await register(page, home);
  expect(await call(page, "listItems", home.spaceId)).toEqual(items);
});

test("the_trash_lists_and_restores_through_the_worker", async ({ page }) => {
  const { home } = await engineWithASpace(page);
  const created = await save(page, home, "Milk");
  const deletion = randomUUID();
  const deleted = await call<Saved>(page, "deleteItem", home.spaceId, {
    itemId: created.itemId, kind: "task", projectionId: created.projectionId,
    expectedHeadOperationId: created.operationId,
  }, deletion);
  expect(deleted).toEqual({ operationId: deletion, itemId: created.itemId, projectionId: created.projectionId });
  expect(await titles(page, home)).toEqual([]);

  const trash = await call<Deleted[]>(page, "listDeletedItems");
  expect(trash).toEqual([{
    spaceId: home.spaceId,
    itemId: created.itemId,
    projectionId: created.projectionId,
    kind: "task",
    tombstoneOperationId: deletion,
    restorable: true,
    fields: expect.objectContaining({ title: text("Milk") }),
    deletedAtMs: expect.stringMatching(/^\d+$/),
  }]);
  expect(await call(page, "itemCounts")).toEqual([{ spaceId: home.spaceId, items: 0, deleted: 1 }]);

  const restore = randomUUID();
  const restored = await call<Saved>(page, "restoreItem", home.spaceId, deletion, restore);
  expect(restored).toEqual({ operationId: restore, itemId: created.itemId, projectionId: created.projectionId });
  // A repeat answers alike and writes nothing.
  expect(await call(page, "restoreItem", home.spaceId, deletion, restore)).toEqual(restored);
  expect(await titles(page, home)).toEqual(["Milk"]);
  expect(await call(page, "listDeletedItems", home.spaceId)).toEqual([]);
  expect((await statuses(page))[0].pending).toBe(3);
});

test("statuses_and_held_edits_have_the_documented_shape", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  devicesOfTheSpace(owner);
  await call(page, "rememberSpaces", [{
    spaceId: home.spaceId, name: "Home", keyEpoch: 1, key: bytes(home.key), syncStartSeq: "0", readOnly: false,
  }]);
  const root = await save(page, home, "Milk");
  const child = await call<Saved>(page, "upsertItem", home.spaceId, {
    itemId: root.itemId, kind: "task", projectionId: root.projectionId,
    expectedHeadOperationId: root.operationId, fields: { title: text("Oat milk") },
  }, randomUUID());
  refuseEdits();

  const reports = await call<Record<string, Report>>(page, "syncSpaces");

  expect(reports).toEqual({ [home.spaceId]: { applied: "0", stopped: null, sendAgain: false } });
  expect(await statuses(page)).toEqual([{
    spaceId: home.spaceId, available: true, syncedAtMs: expect.stringMatching(/^\d+$/), stopped: null,
    pending: 0, blocked: 2, waitingForKeys: 0,
  }]);
  // The chain a discard confirms: the SHA-256 of the dependent edits' ids.
  const chainDigest = createHash("sha256").update(uuidBytes(child.operationId)).digest("hex");
  const held = [{
    spaceId: home.spaceId, operationId: root.operationId, title: "Milk", deletesItem: false,
    state: "blocked", reasonCode: "space_read_only", dependents: 1, chainDigest,
  }];
  expect(await call(page, "heldEdits")).toEqual(held);
  expect(await call(page, "spaceCursor", home.spaceId)).toBe("0");

  // Released, sent again, and refused again.
  expect(await call(page, "releaseBlockedEdits", home.spaceId)).toBeNull();
  expect((await statuses(page))[0]).toMatchObject({ pending: 2, blocked: 0 });
  expect(await call(page, "sendPending")).toEqual({ [home.spaceId]: { applied: "0", stopped: null, sendAgain: false } });
  expect(await call(page, "heldEdits")).toEqual(held);

  // The user was shown no edit made from it, but there is one.
  const none = createHash("sha256").digest("hex");
  const shownNone = await refusal(page, "discardBlockedEdit", home.spaceId, root.operationId, none, randomUUID());
  expect(shownNone).toMatchObject({ code: "edit_changed", details: { found: 1 } });
  const discard = randomUUID();
  expect(await call(page, "discardBlockedEdit", home.spaceId, root.operationId, chainDigest, discard)).toBe(2);
  // A repeat answers the first count.
  expect(await call(page, "discardBlockedEdit", home.spaceId, root.operationId, chainDigest, discard)).toBe(2);
  expect(await call(page, "heldEdits")).toEqual([]);
  expect(await titles(page, home)).toEqual([]);
  expect(child.operationId).not.toBe(root.operationId);

  // A space the server does not list any more: its unsent edits are held, not lost.
  cloud.answer = undefined;
  await save(page, home, "Bread");
  expect(await call(page, "holdEditsOfMissingSpaces", [])).toBeNull();
  expect(await call(page, "heldEdits")).toEqual([expect.objectContaining({
    spaceId: home.spaceId, title: "Bread", state: "blocked", reasonCode: "forbidden",
  })]);
  expect(await call(page, "unregisterSpaceKey", home.spaceId)).toBeNull();
  expect((await statuses(page))[0]).toMatchObject({ spaceId: home.spaceId, available: false, blocked: 1 });
  // A key that is not registered, as after a reload, has nothing to forget.
  expect(await call(page, "unregisterSpaceKey", home.spaceId)).toBeNull();
  expect(await call(page, "unregisterSpaceKey", randomUUID())).toBeNull();
  // A malformed id is still refused.
  expect((await refusal(page, "unregisterSpaceKey", "not-a-space")).code).toBe("internal");
});

test("rotation_inputs_are_what_the_server_takes", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  devicesOfTheSpace(owner);
  const saved = await save(page, home, "Milk");
  expect((await sync(page, home)).stopped).toBeNull();
  expect(await call<string>(page, "spaceCursor", home.spaceId)).toBe("1");

  // One call: the base, and the snapshots and quarantined items through it.
  const inputs = await call<Record<string, unknown>>(page, "rotationInputs", home.spaceId, 2, bytes(randomBytes(32)));

  expect(inputs).toEqual({
    base: "1",
    snapshots: [{
      space_id: home.spaceId,
      stream_id: saved.itemId,
      client_op_id: expect.stringMatching(/^[0-9a-f-]{36}$/),
      author_device_id: owner.device.deviceId,
      key_epoch: 2,
      envelope_kind: "snapshot",
      cipher_suite: "xchacha20_poly1305",
      nonce: expect.any(Object),
      ciphertext: expect.any(Object),
      signature: expect.any(Object),
    }],
    quarantinedStreams: [],
    snapshotCharge: expect.stringMatching(/^\d+$/),
  });
  // What the server will charge: nonce, ciphertext and signature, and 192 per row.
  // Bytes arrive as an array-like object, whatever the browser hands over.
  const [sealed] = inputs.snapshots as Record<string, object>[];
  const size = (value: object) => Object.keys(value).length;
  const charged = size(sealed.nonce) + size(sealed.ciphertext) + size(sealed.signature) + 192;
  expect(inputs.snapshotCharge).toBe(String(charged));
  for (const removed of ["buildRotationSnapshots", "quarantinedStreamIds"]) {
    expect((await refusal(page, removed, home.spaceId)).code).toBe("protocol_mismatch");
  }
});

// A removal without snapshots (C41, C57), then an invite on the same device: the
// device still knows every item, so the invite stores the snapshots again and
// leaves nothing quarantined, which clears the marker.
test("an_invite_after_a_removal_without_snapshots_stores_them_again", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  devicesOfTheSpace(owner);
  const saved = await save(page, home, "Milk");
  expect((await sync(page, home)).stopped).toBeNull();
  // As the page does once the server took the removal: the new key from its base on.
  expect(await call(page, "registerSpaceKey", home.spaceId, 2, bytes(randomBytes(32)), "1")).toBeNull();

  const inputs = await call<Record<string, unknown>>(page, "rotationInputs", home.spaceId, 3, bytes(randomBytes(32)));

  expect(inputs).toMatchObject({ base: "1", quarantinedStreams: [] });
  expect((inputs.snapshots as { stream_id: string; key_epoch: number }[]).map(s => [s.stream_id, s.key_epoch]))
    .toEqual([[saved.itemId, 3]]);
});

test("space_storage_is_what_the_last_answer_said", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  devicesOfTheSpace(owner);
  // Nothing is known before the server said anything about the space.
  expect(await call(page, "spaceStorage", home.spaceId)).toBeNull();
  cloud.storage = { space_used_bytes: 900, space_soft_limit_bytes: 1000, account_state: "soft" };

  expect((await sync(page, home)).stopped).toBeNull();

  expect(await call(page, "spaceStorage", home.spaceId)).toEqual({
    spaceUsed: "900", spaceSoft: "1000", accountState: "soft", updatedAtMs: expect.stringMatching(/^\d+$/),
  });
  expect((await refusal(page, "spaceStorage", "not-a-space")).code).toBe("internal");
});

test("a_branch_can_be_deleted_alone", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  const other = device();
  devicesOfTheSpace(owner, other);
  const first = await save(page, home, "Milk");
  expect((await sync(page, home)).stopped).toBeNull();
  // This device and another one each change the first version.
  await call<Saved>(page, "upsertItem", home.spaceId, {
    itemId: first.itemId, kind: "task", projectionId: first.projectionId,
    expectedHeadOperationId: first.operationId, fields: { title: text("Oat milk") },
  }, randomUUID());
  await remoteOperation(page, home, other, {
    operation: "upsert", schema_version: 2, resource_kind: "task", resource_id: first.itemId,
    dependencies: [first.operationId],
    fields: { title: text("Almond milk"), dtstamp: text("20270101T000000Z") },
    raw_projection: new Uint8Array(),
  });
  expect((await sync(page, home)).stopped).toBeNull();
  const branches = await call<Branch[]>(page, "listItems", home.spaceId);
  expect(branches).toHaveLength(2);
  expect(branches.every(branch => branch.conflict && branch.itemId === first.itemId)).toBe(true);
  const title = (branch: Branch) => (branch.fields?.title as { value: string }).value;
  const [gone, kept] = branches;

  await call(page, "deleteItem", home.spaceId, {
    itemId: gone.itemId, kind: "task", projectionId: gone.projectionId, expectedHeadOperationId: gone.headOperationId,
  }, randomUUID());

  const left = await call<Branch[]>(page, "listItems", home.spaceId);
  expect(left.map(branch => [branch.projectionId, title(branch)])).toEqual([[kept.projectionId, title(kept)]]);
  // The deleted branch is in the trash, not beside the other one.
  expect(left[0].conflict).toBe(false);
  const trash = await call<Deleted[]>(page, "listDeletedItems", home.spaceId);
  expect(trash.map(item => [item.projectionId, item.restorable, (item.fields?.title as { value: string }).value]))
    .toEqual([[gone.projectionId, true, title(gone)]]);
  expect(await call(page, "itemCounts")).toEqual([{ spaceId: home.spaceId, items: 1, deleted: 1 }]);
});

test("a_number_javascript_cannot_hold_leaves_the_item_listed", async ({ page }) => {
  const { owner, home } = await engineWithASpace(page);
  const other = device();
  devicesOfTheSpace(owner, other);
  await save(page, home, "Milk");
  // Another client wrote a priority beyond 2^53, which no JavaScript number holds.
  const item = randomUUID();
  const projection = [
    "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Other//EN", "BEGIN:VTODO", `UID:${item}`,
    "DTSTAMP:20270101T000000Z", "SUMMARY:Bread", "PRIORITY:9007199254740993", "END:VTODO", "END:VCALENDAR", "",
  ].join("\r\n");
  await remoteOperation(page, home, other, {
    operation: "upsert", schema_version: 2, resource_kind: "task", resource_id: item, dependencies: [],
    fields: {}, raw_projection: new TextEncoder().encode(projection),
  });
  expect((await sync(page, home)).stopped).toBeNull();

  const items = await call<Branch[]>(page, "listItems", home.spaceId);

  expect(items.map(listed => (listed.fields?.title as { value: string }).value).sort()).toEqual(["Bread", "Milk"]);
  const bread = items.find(listed => listed.itemId === item)!;
  expect(bread.fields).not.toHaveProperty("priority");
  expect(bread.payload).toContain("PRIORITY:9007199254740993");
});

// --- PIM fields from the core ------------------------------------------------------

const corpusRoot = new URL("../../fixtures/pim/", import.meta.url);
type CorpusSample = { instant?: string; day?: string; occurs: boolean; title?: string; start?: string; end?: string;
  start_day?: string; end_day?: string; location?: string; notes?: string };
type CorpusFixture = { file: string; kind: string; uid: string; fields: Record<string, unknown>; display: CorpusSample[] };
const corpus: CorpusFixture[] = JSON.parse(readFileSync(new URL("corpus.json", corpusRoot), "utf8"));
const crlf = (...lines: string[]) => [...lines, ""].join("\r\n");

/** The stand page with the PIM editors, an open engine and one registered space. */
async function pimStand(page: Page) {
  const owner = account();
  const home = space();
  await page.goto(`${origin}/pim`);
  await page.waitForFunction(() => (globalThis as any).standPim);
  await open(page, owner);
  await register(page, home);
  const other = device();
  devicesOfTheSpace(owner, other);
  return { home, other };
}

/** Items another client wrote as text, synced into the engine; their ids in order. */
async function importedItems(page: Page, home: Space, author: Device, items: { kind: string; source: string }[]) {
  const ids: string[] = [];
  for (const item of items) {
    const id = randomUUID();
    ids.push(id);
    await remoteOperation(page, home, author, {
      operation: "upsert", schema_version: 2, resource_kind: item.kind, resource_id: id, dependencies: [],
      fields: {}, raw_projection: new TextEncoder().encode(item.source),
    });
  }
  expect((await sync(page, home)).stopped).toBeNull();
  const listed = await call<Branch[]>(page, "listItems", home.spaceId);
  return ids.map(id => listed.find(branch => branch.itemId === id)!);
}

type Occurrence = { recurrenceId: number; startsAt: string; endsAt: string; allDay: boolean; title?: string; notes?: string; location?: string };
const occurrences = (page: Page, fields: Record<string, unknown>, sample: { instant?: string; day?: string }) =>
  page.evaluate(([fields, sample]) => (globalThis as any).standPim.occurrences(fields, sample), [fields, sample] as const) as Promise<Occurrence[]>;
const localMidnight = (page: Page, day: string) =>
  page.evaluate(day => (globalThis as any).standPim.localMidnight(day), day) as Promise<string>;

test("the_pim_corpus_reads_through_the_engine", async ({ page }) => {
  const { home, other } = await pimStand(page);
  const sources = corpus.map(fixture => readFileSync(new URL(fixture.file, corpusRoot), "utf8"));

  const items = await importedItems(page, home, other, corpus.map((fixture, index) => ({ kind: fixture.kind, source: sources[index] })));

  for (const [index, fixture] of corpus.entries()) {
    const item = items[index];
    expect(item.kind, fixture.file).toBe(fixture.kind);
    // The text stays as the other client wrote it, byte for byte.
    expect(item.payload, fixture.file).toBe(sources[index]);
    expect(item.payload, fixture.file).toContain(`\r\nUID:${fixture.uid}\r\n`);
    // A calendar's fields are exactly the corpus's, which the UI gates mount; the
    // contact's are a part of them (the core adds `email` and `favorite`).
    if (fixture.kind === "calendar_event") expect(item.fields, fixture.file).toEqual(fixture.fields);
    else expect(item.fields, fixture.file).toMatchObject(fixture.fields);
    for (const sample of fixture.display) {
      const listed = await occurrences(page, item.fields!, sample);
      const where = `${fixture.file} ${sample.instant ?? sample.day}`;
      expect(listed.length, where).toBe(sample.occurs ? 1 : 0);
      if (!sample.occurs) continue;
      const [occurrence] = listed;
      const fields = item.fields as Record<string, { value: string }>;
      if (sample.title) expect(occurrence.title ?? fields.title.value, where).toBe(sample.title);
      if (sample.start) expect(occurrence.startsAt, where).toBe(new Date(sample.start).toISOString());
      if (sample.end) expect(occurrence.endsAt, where).toBe(new Date(sample.end).toISOString());
      if (sample.start_day) expect(occurrence.startsAt, where).toBe(await localMidnight(page, sample.start_day));
      if (sample.end_day) expect(occurrence.endsAt, where).toBe(await localMidnight(page, sample.end_day));
      if (sample.location) expect(occurrence.location ?? fields.location.value, where).toBe(sample.location);
      if (sample.notes) expect(occurrence.notes ?? fields.notes.value, where).toBe(sample.notes);
    }
  }
});

// What the web's own parser read in `pim.test.mjs`, before the core read the text.
test("the_engine_reads_what_the_web_parser_read", async ({ page }) => {
  const { home, other } = await pimStand(page);
  const [folded, rich, alarm, master] = await importedItems(page, home, other, [
    { kind: "contact", source: crlf("BEGIN:VCARD", "VERSION:4.0", "UID:alice", "FN:Alice Ex", " ample",
      "item1.EMAIL;TYPE=work:alice@example.com", "END:VCARD") },
    { kind: "contact", source: crlf("BEGIN:VCARD", "VERSION:4.0", "UID:alice", "FN:Alice Example", "N:Example;Alice;;;",
      'EMAIL;X-KAMORI-LABEL="personal;secure":alice@example.com', "TEL;TYPE=cell:+995555123456",
      "ADR;TYPE=home:;;1 Rustaveli Ave;Tbilisi;;0108;Georgia", "ORG:Kamori", "TITLE:Engineer", "BDAY:1990-08-28",
      "X-KAMORI-FAVORITE:TRUE", "END:VCARD") },
    { kind: "calendar_event", source: crlf("BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VEVENT", "UID:event-1",
      "SUMMARY:Release review", "DTSTART;TZID=Asia/Tbilisi:20260828T183000", "DTEND;TZID=Asia/Tbilisi:20260828T193000",
      "RRULE:FREQ=WEEKLY;BYDAY=FR", "BEGIN:VALARM", "X-KAMORI-MANAGED:TRUE", "TRIGGER:-PT15M", "ACTION:DISPLAY",
      "END:VALARM", "END:VEVENT", "END:VCALENDAR") },
    { kind: "calendar_event", source: crlf("BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VEVENT", "UID:event-1",
      "SUMMARY:Master", "END:VEVENT", "BEGIN:VEVENT", "UID:event-1", "RECURRENCE-ID:20260823T120000Z",
      "SUMMARY:Exception", "END:VEVENT", "END:VCALENDAR") },
  ]);

  expect(folded.fields).toMatchObject({ title: text("Alice Example"), email: text("alice@example.com") });
  expect(rich.fields).toMatchObject({
    name: { type: "record", value: { family: "Example", given: "Alice" } },
    emails: { type: "records", value: [{ label: "personal;secure", value: "alice@example.com" }] },
    phones: { type: "records", value: [{ label: "cell", value: "+995555123456" }] },
    organization: text("Kamori"),
    favorite: { type: "boolean", value: true },
  });
  expect(alarm.fields).toMatchObject({
    reminder_minutes: { type: "integer", value: 15 },
    recurrence_rule: text("FREQ=WEEKLY;BYDAY=FR"),
    starts_at: { type: "record", value: { kind: "zoned_datetime", local: "20260828T183000", timezone: "Asia/Tbilisi" } },
  });
  expect((await occurrences(page, alarm.fields!, { instant: "2026-08-28T14:30:00Z" }))[0].startsAt)
    .toBe("2026-08-28T14:30:00.000Z");
  expect(master.fields).toMatchObject({ title: text("Master") });
});

test("unreadable_series_exception_is_marked", async ({ page }) => {
  const { home, other } = await pimStand(page);
  // A moved occurrence whose original date no client can read.
  const [series] = await importedItems(page, home, other, [{ kind: "calendar_event", source: crlf(
    "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Other//EN", "BEGIN:VEVENT", "UID:weekly@example.invalid",
    "DTSTAMP:20260101T000000Z", "SUMMARY:Weekly review", "DTSTART:20260105T120000Z", "DTEND:20260105T130000Z",
    "RRULE:FREQ=WEEKLY", "END:VEVENT", "BEGIN:VEVENT", "UID:weekly@example.invalid", "RECURRENCE-ID:garbage",
    "DTSTART:20260106T150000Z", "SUMMARY:Moved review", "END:VEVENT", "END:VCALENDAR") }]);

  expect(series.fields).toMatchObject({
    title: text("Weekly review"),
    recurrence_unsupported: { type: "text_list", value: ["RECURRENCE-ID"] },
  });
  expect(series.fields).not.toHaveProperty("recurrence_overrides");
  // No occurrence is shown that the lost exception may have moved.
  expect(await occurrences(page, series.fields!, { instant: "2026-01-12T12:00:00Z" })).toEqual([]);

  // The calendar marks the series as the phone does, and the series can still be opened.
  await page.evaluate(spaceId => (globalThis as any).standPim.openEditor("calendar_event", spaceId), home.spaceId);
  const mark = page.getByRole("status").filter({ hasText: "Weekly review" });
  await expect(mark).toContainText("This imported recurrence cannot be displayed here. Its original calendar data is preserved for DAV clients.");
  await mark.getByRole("button", { name: "Edit series", exact: true }).click();
  await expect(page.getByLabel("Title", { exact: true })).toHaveValue("Weekly review");
});

/**
 * Edits the title of the one item of `kind` in the mounted editor, and returns the
 * fields the save gave the engine and the item's text before and after.
 */
async function editTitle(page: Page, home: Space, kind: string, open: string, label: string, title: string, saveButton: string,
  change?: () => Promise<void>) {
  const before = (await call<Branch[]>(page, "listItems", home.spaceId)).find(branch => branch.kind === kind)!;
  await page.evaluate(([kind, spaceId]) => (globalThis as any).standPim.openEditor(kind, spaceId), [kind, home.spaceId] as const);
  // The calendar's agenda lists this week's occurrences, each with its series' editor.
  if (kind === "calendar_event") await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: open, exact: true }).first().click();
  await page.getByLabel(label, { exact: true }).fill(title);
  await change?.();
  await page.getByRole("button", { name: saveButton, exact: true }).click();
  await page.waitForFunction(() => (globalThis as any).standPim.saves().length > 0);
  const [save] = await page.evaluate(() => (globalThis as any).standPim.saves()) as { fields: Record<string, unknown>; outcome: { ok: boolean } }[];
  expect(save.outcome.ok).toBe(true);
  const after = (await call<Branch[]>(page, "listItems", home.spaceId)).find(branch => branch.itemId === before.itemId)!;
  return { fields: save.fields, before: before.payload!, after: after.payload! };
}

/** The text without the given lines; each must be there once. */
function without(payload: string, ...lines: (string | RegExp)[]) {
  return lines.reduce<string>((rest, line) => {
    const pattern = typeof line === "string" ? new RegExp(`^${line.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\r\n`, "m") : line;
    expect(rest).toMatch(pattern);
    return rest.replace(pattern, "");
  }, payload);
}
const stampLine = /^DTSTAMP:\d{8}T\d{6}Z\r\n/m;

// The owner's rule: a user never loses data. An edit in the web names only what the
// user changed, so every line of the text that the form does not show, or shows in
// its own way, stays as the other client wrote it.
test("a_web_edit_of_an_event_keeps_what_the_form_does_not_show", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "calendar_event", source: crlf(
    "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Other client//EN", "X-WR-CALNAME:Team",
    "BEGIN:VEVENT", "UID:standup@example.invalid", "DTSTAMP:20260101T000000Z", "SUMMARY:Standup",
    "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTEND;TZID=Europe/Berlin:20260105T091500", "RRULE:FREQ=DAILY",
    "EXDATE;TZID=Europe/Berlin:20260106T090000",
    "CATEGORIES:Work\\, team,Daily", "CATEGORIES:Second line",
    'ATTENDEE;CN="Bob, the builder";ROLE=REQ-PARTICIPANT:mailto:bob@example.invalid',
    "ORGANIZER;CN=Ann:mailto:ann@example.invalid", "DESCRIPTION:Bring notes ", "LOCATION:Room 1",
    "X-OTHER-CLIENT;X-PARAM=1:A long value that the other client folded because it is longer than seventy-f",
    " ive octets",
    "BEGIN:VALARM", "ACTION:AUDIO", "TRIGGER:-PT5M", "END:VALARM", "END:VEVENT",
    "BEGIN:VEVENT", "UID:standup@example.invalid", "RECURRENCE-ID;TZID=Europe/Berlin:20260107T090000",
    "DTSTART;TZID=Europe/Berlin:20260107T100000", "DTEND;TZID=Europe/Berlin:20260107T101500",
    "SUMMARY:Moved standup", "END:VEVENT", "END:VCALENDAR") }]);

  const edit = await editTitle(page, home, "calendar_event", "Edit series", "Title", "Daily standup", "Save event");

  expect(Object.keys(edit.fields).sort()).toEqual(["dtstamp", "title"]);
  expect(without(edit.after, "SUMMARY:Daily standup", stampLine))
    .toBe(without(edit.before, "SUMMARY:Standup", "DTSTAMP:20260101T000000Z"));
});

/** A daily event of another client that ends when it starts, with lines the form shows in its own way. */
const zeroLengthEvent = (start: string, end: string) => crlf(
  "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Other client//EN",
  "BEGIN:VEVENT", "UID:moment@example.invalid", "DTSTAMP:20260101T000000Z", "SUMMARY:Moment",
  start, end, "RRULE:FREQ=DAILY",
  "CATEGORIES:Work\\, team,Daily", "CATEGORIES:Second line", "DESCRIPTION:  Bring notes  ",
  "LOCATION: Room 1 ", "X-OTHER-CLIENT:keep me",
  "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:Reminder", "TRIGGER:-PT15M", "END:VALARM",
  "BEGIN:VALARM", "ACTION:AUDIO", "TRIGGER:-PT5M", "END:VALARM",
  "END:VEVENT", "END:VCALENDAR");

// An event that ends when it starts is common from other clients: the editor opens
// it, and a field counts as the user's change only when the user edits it.
for (const [name, start, end] of [
  ["timed", "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTEND;TZID=Europe/Berlin:20260105T090000"],
  ["all_day", "DTSTART;VALUE=DATE:20260105", "DTEND;VALUE=DATE:20260105"],
] as const) {
  test(`a_web_edit_of_a_zero_length_${name}_event_keeps_what_the_form_does_not_show`, async ({ page }) => {
    const { home, other } = await pimStand(page);
    await importedItems(page, home, other, [{ kind: "calendar_event", source: zeroLengthEvent(start, end) }]);

    const edit = await editTitle(page, home, "calendar_event", "Edit series", "Title", "Short moment", "Save event");

    expect(Object.keys(edit.fields).sort()).toEqual(["dtstamp", "title"]);
    expect(without(edit.after, "SUMMARY:Short moment", stampLine))
      .toBe(without(edit.before, "SUMMARY:Moment", "DTSTAMP:20260101T000000Z"));
  });
}

test("a_web_edit_of_the_end_of_a_zero_length_event_keeps_the_other_lines", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "calendar_event", source: zeroLengthEvent(
    "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTEND;TZID=Europe/Berlin:20260105T090000") }]);

  const edit = await editTitle(page, home, "calendar_event", "Edit series", "Title", "Short moment", "Save event",
    () => page.getByLabel("Ends", { exact: true }).fill("2026-01-05T09:30"));

  expect(Object.keys(edit.fields).sort()).toEqual(["dtstamp", "ends_at", "title"]);
  const [, endLine] = edit.after.match(/^(DTEND[^\r]*)\r\n/m)!;
  expect(without(edit.after, "SUMMARY:Short moment", stampLine, endLine))
    .toBe(without(edit.before, "SUMMARY:Moment", "DTSTAMP:20260101T000000Z", "DTEND;TZID=Europe/Berlin:20260105T090000"));
});

// What the form shows is what is saved: a moved start saves the end the form shows.
test("a_moved_start_of_a_zero_length_all_day_event_saves_the_days_the_form_shows", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "calendar_event", source: zeroLengthEvent(
    "DTSTART;VALUE=DATE:20260105", "DTEND;VALUE=DATE:20260105") }]);

  let shown: string[] = [];
  const edit = await editTitle(page, home, "calendar_event", "Edit series", "Title", "Moment", "Save event", async () => {
    await page.getByLabel("Start date", { exact: true }).fill("2026-01-03");
    shown = [await page.getByLabel("Start date", { exact: true }).inputValue(),
      await page.getByLabel("End date (inclusive)", { exact: true }).inputValue()];
  });

  // The form showed 3 to 5 January (inclusive): DTEND is the day after the last day.
  expect(shown).toEqual(["2026-01-03", "2026-01-05"]);
  expect(Object.keys(edit.fields).sort()).toEqual(["dtstamp", "ends_at", "starts_at"]);
  expect(edit.after).toContain("\r\nDTSTART;VALUE=DATE:20260103\r\n");
  expect(edit.after).toContain("\r\nDTEND;VALUE=DATE:20260106\r\n");
  expect(without(edit.after, stampLine, "DTSTART;VALUE=DATE:20260103", "DTEND;VALUE=DATE:20260106"))
    .toBe(without(edit.before, "DTSTAMP:20260101T000000Z", "DTSTART;VALUE=DATE:20260105", "DTEND;VALUE=DATE:20260105"));
});

test("a_moved_start_of_a_zero_length_timed_event_saves_the_times_the_form_shows", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "calendar_event", source: zeroLengthEvent(
    "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTEND;TZID=Europe/Berlin:20260105T090000") }]);

  let shown: string[] = [];
  const edit = await editTitle(page, home, "calendar_event", "Edit series", "Title", "Moment", "Save event", async () => {
    await page.getByLabel("Starts", { exact: true }).fill("2026-01-05T08:00");
    shown = [await page.getByLabel("Starts", { exact: true }).inputValue(),
      await page.getByLabel("Ends", { exact: true }).inputValue()];
  });

  expect(shown).toEqual(["2026-01-05T08:00", "2026-01-05T09:00"]);
  // The end the form shows is the stored one, so the edit does not name it.
  expect(Object.keys(edit.fields).sort()).toEqual(["dtstamp", "starts_at"]);
  expect(without(edit.after, stampLine, "DTSTART;TZID=Europe/Berlin:20260105T080000"))
    .toBe(without(edit.before, "DTSTAMP:20260101T000000Z", "DTSTART;TZID=Europe/Berlin:20260105T090000"));
});

// An end the user did not touch keeps its meaning: a flight lands in New York
// whatever time it leaves Berlin, and its DTEND keeps its own time zone.
test("a_moved_start_keeps_an_end_stored_in_another_time_zone", async ({ page }) => {
  const { home, other } = await pimStand(page);
  // Leaves Berlin at 09:00 (08:00Z), lands in New York at 14:00 (19:00Z).
  await importedItems(page, home, other, [{ kind: "calendar_event", source: zeroLengthEvent(
    "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTEND;TZID=America/New_York:20260105T140000") }]);
  const before = (await call<Branch[]>(page, "listItems", home.spaceId))[0];
  await page.evaluate(spaceId => (globalThis as any).standPim.openEditor("calendar_event", spaceId), home.spaceId);
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: "Edit series", exact: true }).first().click();

  // 21:00 in Berlin (20:00Z) is after the landing: refused, nothing saved.
  await page.getByLabel("Starts", { exact: true }).fill("2026-01-05T21:00");
  await page.getByRole("button", { name: "Save event", exact: true }).click();
  await expect(page.getByText("End time must be later than start time.")).toBeVisible();
  expect(await page.evaluate(() => (globalThis as any).standPim.saves().length)).toBe(0);

  // 15:00 in Berlin (14:00Z) is before the landing, though the end shows 14:00 (New York).
  await page.getByLabel("Starts", { exact: true }).fill("2026-01-05T15:00");
  await page.getByRole("button", { name: "Save event", exact: true }).click();
  await page.waitForFunction(() => (globalThis as any).standPim.saves().length > 0);
  const [save] = await page.evaluate(() => (globalThis as any).standPim.saves()) as
    { fields: Record<string, unknown>; outcome: { ok: boolean } }[];
  expect(save.outcome.ok).toBe(true);
  expect(Object.keys(save.fields).sort()).toEqual(["dtstamp", "starts_at"]);
  const after = (await call<Branch[]>(page, "listItems", home.spaceId))[0];
  expect(after.payload).toContain("\r\nDTEND;TZID=America/New_York:20260105T140000\r\n");
  expect(without(after.payload!, stampLine, "DTSTART;TZID=Europe/Berlin:20260105T150000"))
    .toBe(without(before.payload!, "DTSTAMP:20260101T000000Z", "DTSTART;TZID=Europe/Berlin:20260105T090000"));
});

// An end whose instant the browser cannot read (Outlook writes Windows zone names):
// the order is checked on the wall-clock times the form shows, never skipped.
test("a_moved_start_is_checked_against_an_end_in_a_zone_the_browser_does_not_know", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "calendar_event", source: zeroLengthEvent(
    "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTEND;TZID=Eastern Standard Time:20260105T140000") }]);
  const before = (await call<Branch[]>(page, "listItems", home.spaceId))[0];
  // The core keeps the zone's name and its local time; no instant.
  expect(before.fields!.ends_at).toEqual({ type: "record",
    value: { kind: "zoned_datetime", local: "20260105T140000", timezone: "Eastern Standard Time" } });
  await page.evaluate(spaceId => (globalThis as any).standPim.openEditor("calendar_event", spaceId), home.spaceId);
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: "Edit series", exact: true }).first().click();
  await expect(page.getByLabel("Ends", { exact: true })).toHaveValue("2026-01-05T14:00");

  // Past the end the form shows: refused, nothing saved.
  await page.getByLabel("Starts", { exact: true }).fill("2026-01-05T15:00");
  await page.getByRole("button", { name: "Save event", exact: true }).click();
  await expect(page.getByText("End time must be later than start time.")).toBeVisible();
  expect(await page.evaluate(() => (globalThis as any).standPim.saves().length)).toBe(0);

  // Before it: saved, and the end stays as the other client wrote it.
  await page.getByLabel("Starts", { exact: true }).fill("2026-01-05T13:00");
  await page.getByRole("button", { name: "Save event", exact: true }).click();
  await page.waitForFunction(() => (globalThis as any).standPim.saves().length > 0);
  const [save] = await page.evaluate(() => (globalThis as any).standPim.saves()) as
    { fields: Record<string, unknown>; outcome: { ok: boolean } }[];
  expect(save.outcome.ok).toBe(true);
  expect(Object.keys(save.fields).sort()).toEqual(["dtstamp", "starts_at"]);
  const after = (await call<Branch[]>(page, "listItems", home.spaceId))[0];
  expect(after.payload).toContain("\r\nDTEND;TZID=Eastern Standard Time:20260105T140000\r\n");
  expect(without(after.payload!, stampLine, "DTSTART;TZID=Europe/Berlin:20260105T130000"))
    .toBe(without(before.payload!, "DTSTAMP:20260101T000000Z", "DTSTART;TZID=Europe/Berlin:20260105T090000"));
});

test("a_web_edit_of_a_task_keeps_what_the_form_does_not_show", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "task", source: crlf(
    "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Other client//EN", "BEGIN:VTODO", "UID:taxes@example.invalid",
    "DTSTAMP:20260101T000000Z", "SUMMARY:File taxes", "STATUS:NEEDS-ACTION",
    // No JavaScript number holds this priority, so the core leaves it out of the fields.
    "PRIORITY:9007199254740993", "DUE;TZID=America/New_York:20270415T170000",
    "CATEGORIES:Home\\, office,Money", "CATEGORIES:Paperwork", "PERCENT-COMPLETE:40",
    "RELATED-TO;RELTYPE=PARENT:parent@example.invalid", "X-OTHER-CLIENT:keep me", "DESCRIPTION:Forms  ",
    "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:Reminder", "TRIGGER;RELATED=END:-PT1H", "END:VALARM",
    "END:VTODO", "END:VCALENDAR") }]);

  const edit = await editTitle(page, home, "task", "Edit", "Title", "File the taxes", "Save task");

  expect(Object.keys(edit.fields).sort()).toEqual(["dtstamp", "title"]);
  expect(without(edit.after, "SUMMARY:File the taxes", stampLine))
    .toBe(without(edit.before, "SUMMARY:File taxes", "DTSTAMP:20260101T000000Z"));
});

// A resubmit after a lost answer saves the fields changed since on top of the stored
// edit: only what the user changed, so the lines the form shows in its own way stay.
test("a_web_resubmit_after_a_lost_answer_keeps_what_the_user_did_not_change", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "task", source: crlf(
    "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Other client//EN", "BEGIN:VTODO", "UID:taxes@example.invalid",
    "DTSTAMP:20260101T000000Z", "SUMMARY:File taxes", "DESCRIPTION:  Forms  ",
    "CATEGORIES:Home\\, office,Money", "CATEGORIES;LANGUAGE=en:Paperwork", "X-OTHER-CLIENT:keep me",
    "BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:Due soon", "TRIGGER:-PT15M", "X-KAMORI-MANAGED:TRUE",
    "X-PHONE-SOUND:chime", "END:VALARM",
    "BEGIN:VALARM", "ACTION:AUDIO", "TRIGGER;RELATED=END:-PT1H", "END:VALARM",
    "END:VTODO", "END:VCALENDAR") }]);
  const [before] = await call<Branch[]>(page, "listItems", home.spaceId);
  // The core lists the categories of every line and the alarm it manages.
  expect(before.fields).toMatchObject({
    categories: { type: "text_list", value: ["Home, office", "Money", "Paperwork"] },
    reminder_minutes: { type: "integer", value: 15 },
  });

  await page.evaluate(spaceId => (globalThis as any).standPim.openEditor("task", spaceId), home.spaceId);
  await page.getByRole("button", { name: "Edit", exact: true }).first().click();
  await page.getByLabel("Title", { exact: true }).fill("File the taxes");
  await page.evaluate(() => (globalThis as any).standPim.loseNextAnswer());
  await page.getByRole("button", { name: "Save task", exact: true }).click();
  await expect(page.getByText("The answer was lost.")).toBeVisible();
  // The user changes the notes too, and submits again.
  await page.getByLabel("Notes", { exact: true }).fill("Forms and receipts");
  await page.getByRole("button", { name: "Save task", exact: true }).click();
  await page.waitForFunction(() => (globalThis as any).standPim.saves().length === 3);

  const saves = await page.evaluate(() => (globalThis as any).standPim.saves()) as
    { fields: Record<string, unknown>; outcome: { ok: boolean; value?: { repeated?: boolean } } }[];
  expect(saves.map(save => save.outcome.ok)).toEqual([true, true, true]);
  expect(saves[1].outcome.value?.repeated).toBe(true);
  // On top of the stored edit: the title and the notes, nothing the user left as it was.
  expect(Object.keys(saves[2].fields).sort()).toEqual(["dtstamp", "notes", "title"]);
  const [after] = await call<Branch[]>(page, "listItems", home.spaceId);
  expect(without(after.payload!, "SUMMARY:File the taxes", "DESCRIPTION:Forms and receipts", stampLine))
    .toBe(without(before.payload!, "SUMMARY:File taxes", "DESCRIPTION:  Forms  ", "DTSTAMP:20260101T000000Z"));
});

test("a_web_edit_of_a_contact_keeps_what_the_form_does_not_show", async ({ page }) => {
  const { home, other } = await pimStand(page);
  await importedItems(page, home, other, [{ kind: "contact", source: crlf(
    "BEGIN:VCARD", "VERSION:4.0", "UID:urn:uuid:3c4c1f52-4d1c-4b39-9f61-0d8a6e1d2a11", "FN:Ada Lovelace",
    "N:Lovelace;Ada;King;Countess;", "KIND:individual", "ORG:Analytical Engines;Research",
    "item1.EMAIL;TYPE=INTERNET,pref:ada@example.invalid", "item1.X-ABLabel:Work",
    "TEL;TYPE=cell;PREF=1:+44 20 7946 0000",
    `ADR;TYPE=home;LABEL="12 St James's Sq":;;12 St James's Square;London;;SW1Y 4LB;UK`,
    "BDAY:--1210", "IMPP;X-SERVICE-TYPE=Skype:skype:ada.lovelace",
    "PHOTO;MEDIATYPE=image/png:https://example.invalid/ada.png",
    "CATEGORIES:Math\\, early,Friends", "CATEGORIES:Second line", "NOTE:Wrote the first program ",
    "X-SOCIALPROFILE;TYPE=twitter:https://example.invalid/ada", "REV:20260101T000000Z", "END:VCARD") }]);

  const edit = await editTitle(page, home, "contact", "Details", "Display name", "Ada King Lovelace", "Save contact");

  expect(Object.keys(edit.fields)).toEqual(["title"]);
  expect(without(edit.after, "FN:Ada King Lovelace")).toBe(without(edit.before, "FN:Ada Lovelace"));
});

// --- The worker of the owner tab ------------------------------------------------------

const post = (page: Page, message: unknown) =>
  page.evaluate(message => (globalThis as any).stand.post(message), message);
const notices = (page: Page) => page.evaluate(() => (globalThis as any).stand.notices() as { type: string }[]);
/** The stand's hook: the engine's next encryption panics, and the panic is a WebAssembly trap. */
const breakRandomness = (page: Page) => post(page, { type: "stand:breakRandomness" });

test("a_trapped_worker_answers_engine_restarted_and_says_so", async ({ page }) => {
  const owner = account();
  const home = space();
  await page.goto(origin);
  await open(page, owner);
  await register(page, home);
  await save(page, home, "Milk");

  await breakRandomness(page);
  // The panic happens while the engine's future runs, outside the call's own promise.
  const trapped = await refusal(page, "upsertItem", home.spaceId, task("Bread"), randomUUID());
  expect(trapped.code).toBe("engine_restarted");
  expect(await notices(page)).toEqual([{ type: "trapped" }]);
  // The trapped instance serves nothing more: the page ends the worker instead.
  expect((await refusal(page, "listItems", home.spaceId)).code).toBe("engine_restarted");
});

test("the_worker_holds_the_account_lock_while_it_lives", async ({ page, context }) => {
  const lock = `kamori-web-engine:${randomBytes(32).toString("hex")}`;
  const second = await context.newPage();
  await page.goto(origin);
  await second.goto(origin);

  await post(page, { type: "lead", lock });
  await expect.poll(() => notices(page)).toEqual([{ type: "leading" }]);
  await post(second, { type: "lead", lock });
  await second.waitForTimeout(500);
  expect(await notices(second)).toEqual([]);
  // A worker that waits for the lock, or holds it without a call, loads no engine module.
  expect(served).not.toContain("/kamori_engine_bg.wasm");

  // The worker ends, as with a closed tab: the lock goes to the waiting one.
  await page.evaluate(() => (globalThis as any).stand.restart());
  await expect.poll(() => notices(second)).toEqual([{ type: "leading" }]);
});

// --- The tabs of an account ----------------------------------------------------------
//
// Each tab is a page of the same browser profile with the web app's engine
// client (`webEngineTabs.ts`). Its bootstrap opens the engine with the account
// and registers the keys it is given, as the app does from its own catalog.

type TabOptions = { protocolVersion?: number; bootstrapDelayMs?: number };
type TabEvent = [string, Record<string, unknown>];

const tabAccount = (owner: Account) => ({
  scope: owner.scope, masterKey: bytes(owner.masterKey), deviceId: owner.device.deviceId,
  signingPrivateKey: bytes(owner.device.signingPrivateKey), cloudBaseUrl: origin,
});
const tabSpaces = (spaces: Space[]) => spaces.map(listed => ({ spaceId: listed.spaceId, key: bytes(listed.key) }));

function tabs<T = unknown>(page: Page, name: string, ...args: unknown[]): Promise<T> {
  return page.evaluate(([name, args]) => (globalThis as any).tabs[name](...args), [name, args] as const) as Promise<T>;
}

/** Opens a tab of `owner` (in `page`, or a new page) whose bootstrap registers `spaces`. */
async function openTab(context: BrowserContext, owner: Account, spaces: Space[], options: TabOptions = {}, page?: Page) {
  const tab = page ?? await context.newPage();
  await tab.goto(`${origin}/tabs`);
  await tab.waitForFunction(() => (globalThis as any).tabs);
  await tabs(tab, "start", tabAccount(owner), tabSpaces(spaces), options);
  return tab;
}

async function tabCall<T = unknown>(page: Page, method: string, ...args: unknown[]): Promise<T> {
  const result = await tabs<Outcome>(page, "call", method, args);
  if (!result.ok) throw new Error(`${method} failed: ${JSON.stringify(result.error)}`);
  return result.value as T;
}

async function tabRefusal(page: Page, method: string, ...args: unknown[]): Promise<EngineError> {
  const result = await tabs<Outcome>(page, "call", method, args);
  if (result.ok) throw new Error(`${method} answered ${JSON.stringify(result.value)}, not an error`);
  return result.error;
}

const isLeader = (page: Page) => tabs<boolean>(page, "isLeader");
const leads = (page: Page) => expect.poll(() => isLeader(page), { timeout: 20_000 }).toBe(true);
const tabEvents = (page: Page) => tabs<TabEvent[]>(page, "events");
const named = (events: TabEvent[], name: string) => events.filter(([event]) => event === name).map(([, data]) => data);
const tabSave = (page: Page, home: Space, title: string, clientOpId = randomUUID()) =>
  tabCall<Saved>(page, "upsertItem", home.spaceId, task(title), clientOpId);

async function tabTitles(page: Page, home: Space): Promise<string[]> {
  const items = await tabCall<Item[]>(page, "listItems", home.spaceId);
  return items.map(item => /^SUMMARY:(.*)$/m.exec(item.payload ?? "")?.[1]?.trim() ?? "").sort();
}

const lockOf = (owner: Account) => `kamori-web-engine:${owner.scope}`;
const heldLocks = (page: Page) => tabs<string[]>(page, "heldLocks");

test("the_second_tab_saves_through_the_leader", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);

  const saved = await tabSave(second, home, "Milk");

  expect(await isLeader(second)).toBe(false);
  expect(await tabs(second, "sent")).toContainEqual({ kind: "request", method: "upsertItem" });
  // The second tab's worker waits for the lock: it ran nothing.
  expect(await tabs(second, "workerCalls")).toEqual([]);
  expect(await tabs(first, "workerCalls")).toContain("upsertItem");
  expect(await tabTitles(first, home)).toEqual(["Milk"]);
  await expect.poll(async () => named(await tabEvents(second), "changed")).toContainEqual({ spaceIds: [home.spaceId] });
  const [item] = await tabCall<Item[]>(second, "listItems", home.spaceId);
  expect(item.itemId).toBe(saved.itemId);
});

test("a_rotated_token_reaches_the_engine_before_its_next_request", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");
  expect((await tabCall<Report>(first, "syncSpace", home.spaceId)).stopped).toBeNull();
  // A 401 would ask the page, whose stand answer ("stand-access") the server refuses
  // from now on: the sync would stop with access_refused.

  // The owner tab refreshes the session: the server takes only the new token.
  cloud.accepted = "rotated-here";
  requests = [];
  await tabs(first, "rotate", "rotated-here");
  expect((await tabCall<Report>(first, "syncSpace", home.spaceId)).stopped).toBeNull();
  expect(engineRequests().length).toBeGreaterThan(0);
  expect(engineRequests().map(seen => seen.bearer)).toEqual(engineRequests().map(() => "rotated-here"));

  // A tab that does not own the engine refreshes it: the token reaches the owner's engine.
  cloud.accepted = "rotated-there";
  requests = [];
  await tabs(second, "rotate", "rotated-there");
  expect((await tabCall<Report>(second, "syncSpace", home.spaceId)).stopped).toBeNull();
  expect(engineRequests().length).toBeGreaterThan(0);
  expect(engineRequests().map(seen => seen.bearer)).toEqual(engineRequests().map(() => "rotated-there"));
  // The owner's page keeps it, so that its answers to the engine know it.
  expect(named(await tabEvents(first), "accessTokenRotated")).toEqual([{ token: "rotated-there" }]);
  // The follower's worker waits for the lock and never opened an engine.
  expect(await tabs(second, "workerCalls")).toEqual([]);
});

test("closing_the_leader_hands_the_engine_over", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  await tabSave(first, home, "Milk");
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  await first.close();

  await leads(second);
  await tabSave(second, home, "Bread");
  expect(await tabTitles(second, home)).toEqual(["Bread", "Milk"]);
  expect(named(await tabEvents(second), "leader")).toContainEqual({ isLocal: true });
});

test("closing_the_leader_during_a_save_loses_and_duplicates_nothing", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  // The first tab writes the save, and its answer never reaches the second.
  await tabs(first, "loseAnswers", true);
  const clientOpId = randomUUID();
  await tabs(second, "callLater", "save", "upsertItem", [home.spaceId, task("Milk"), clientOpId]);
  await expect.poll(async () => (await tabs<unknown[]>(first, "lost")).length).toBe(1);
  const [lostAnswer] = await tabs<{ ok: boolean; value: Saved }[]>(first, "lost");
  expect(lostAnswer.ok).toBe(true);
  await first.close();

  // The second tab takes the engine and sends the save again, with its clientOpId.
  await expect.poll(() => tabs(second, "outcome", "save"), { timeout: 20_000 }).not.toBeNull();
  expect(await tabs(second, "outcome", "save")).toEqual({ ok: true, value: { ...lostAnswer.value, repeated: true } });
  expect(await isLeader(second)).toBe(true);
  expect(await tabTitles(second, home)).toEqual(["Milk"]);
});

test("the_new_leader_serves_saves_only_after_its_keys_are_registered", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  // The next owner takes a while to register its keys; the third tab knows none.
  const second = await openTab(context, owner, [home], { bootstrapDelayMs: 1_500 });
  const third = await openTab(context, owner, []);
  await tabCall(third, "version");

  await first.close();
  await expect.poll(async () => tabs<string[]>(second, "timeline")).toContain("bootstrap");
  const saved = await tabSave(third, home, "Milk");

  // Saved, not `missing_key`: the save waited for the keys.
  expect(saved.itemId).toBeTruthy();
  expect(await tabs(second, "timeline")).toEqual(["bootstrap", "registered"]);
  expect(await isLeader(second)).toBe(true);
  expect(await tabTitles(third, home)).toEqual(["Milk"]);
});

// Chromium 159 ignores CDP `Page.setWebLifecycleState` in both headless modes:
// the page's timers keep running and no `freeze` or `resume` is fired. So the
// stand fires the page's own lifecycle events, which are what the client takes.
const lifecycle = (page: Page, type: "freeze" | "resume") =>
  page.evaluate(type => document.dispatchEvent(new Event(type)), type);

test("a_frozen_leader_hands_the_engine_over", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  await lifecycle(first, "freeze");
  await leads(second);
  expect(await isLeader(first)).toBe(false);
  await tabSave(second, home, "Milk");

  // Back from the freeze, the tab waits for the engine again and calls the owner.
  await lifecycle(first, "resume");
  expect(await tabTitles(first, home)).toEqual(["Milk"]);
  expect(await isLeader(first)).toBe(false);
  expect(named(await tabEvents(first), "leader")).toEqual([{ isLocal: true }, { isLocal: false }, { isLocal: false }]);
});

test("a_newer_tab_takes_the_engine_from_an_older_one", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const older = await openTab(context, owner, [home], {}, page);
  await leads(older);
  await tabSave(older, home, "Milk");

  const newer = await openTab(context, owner, [home], { protocolVersion: 2 });

  await leads(newer);
  expect(named(await tabEvents(older), "stopped")).toEqual([{ reason: "protocol_mismatch" }]);
  expect((await tabRefusal(older, "listItems", home.spaceId)).code).toBe("protocol_mismatch");
  expect(await tabTitles(newer, home)).toEqual(["Milk"]);
});

test("a_trapped_engine_restarts_and_loses_nothing", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  await tabSave(first, home, "Milk");
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  // The owner's engine panics in the owner tab's own save. Its worker answers
  // the save before the tab ends it, so the answer is always engine_restarted.
  // A save of the second tab would have no such order: the owner's answer on
  // the channel and the lock its ended worker frees reach that tab in either
  // order, and a tab that takes the lock first runs its unanswered save in its
  // own engine, as for any owner that goes away.
  const trappedWorker = (await tabs<number>(first, "workerCount")) - 1;
  await tabs(first, "breakRandomness");
  const clientOpId = randomUUID();
  const trapped = await tabRefusal(first, "upsertItem", home.spaceId, task("Bread"), clientOpId);
  expect(trapped.code).toBe("engine_restarted");

  // A new engine (in either tab) serves the second tab's repeat, with the same clientOpId.
  await expect.poll(async () => (await isLeader(first)) || (await isLeader(second)), { timeout: 20_000 }).toBe(true);
  const saved = await tabSave(second, home, "Bread", clientOpId);
  expect(await tabSave(second, home, "Bread", clientOpId)).toEqual({ ...saved, repeated: true });
  expect(await tabTitles(second, home)).toEqual(["Bread", "Milk"]);
  // A trapped engine is ended, never closed: its memory may be torn.
  const logs = await tabs<string[][]>(first, "workerLogs");
  expect(logs[trappedWorker]).toContain("upsertItem");
  expect(logs[trappedWorker]).not.toContain("close");
  expect(logs[trappedWorker]).not.toContain("signOut");
});

test("a_request_of_another_account_is_refused_and_writes_nothing", async ({ page, context }) => {
  const owner = account();
  const stranger = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await context.newPage();
  await second.goto(`${origin}/tabs`);
  await second.waitForFunction(() => (globalThis as any).tabs);

  // A tab of another account sends a save on this account's channel.
  await tabs(second, "stranger", owner.scope, {
    kind: "request", scope: stranger.scope, lifetime: 1, protocolVersion: 1, from: "stranger", requestId: "r-1",
    method: "upsertItem", args: [home.spaceId, task("Theirs"), randomUUID()],
  });

  await expect.poll(async () => (await tabs<{ kind: string }[]>(second, "strangerHeard")).filter(heard => heard.kind === "reply"))
    .toEqual([expect.objectContaining({ to: "stranger", ok: false, error: expect.objectContaining({ code: "account_changed" }) })]);
  expect(await tabs(first, "workerCalls")).not.toContain("upsertItem");
  expect(await tabTitles(first, home)).toEqual([]);
  const stand = await context.newPage();
  await stand.goto(origin);
  expect(await files(stand, "exists", `kamori-web/${stranger.scope}`)).toBe(false);
});

test("signing_in_as_another_account_takes_the_engine_over", async ({ page, context }) => {
  const owner = account();
  const next = account();
  const home = space();
  const theirs = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  await tabSave(first, home, "Milk");
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  await tabs(second, "signIn", tabAccount(next), tabSpaces([theirs]));

  await expect.poll(async () => named(await tabEvents(first), "stopped")).toEqual([{ reason: "account_changed" }]);
  await expect.poll(() => heldLocks(first)).not.toContain(lockOf(owner));
  expect((await tabRefusal(first, "listItems", home.spaceId)).code).toBe("account_changed");
  await leads(second);
  expect(await heldLocks(second)).toContain(lockOf(next));
  await tabSave(second, theirs, "Bread");
  expect(await tabTitles(second, theirs)).toEqual(["Bread"]);
  // The first account's cache stays.
  const stand = await context.newPage();
  await stand.goto(origin);
  expect(await files(stand, "exists", generation(owner, 0))).toBe(true);
});

test("a_restored_tab_of_another_account_stops_instead_of_rejoining", async ({ page, context }) => {
  const owner = account();
  const next = account();
  const home = space();
  const theirs = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  // The tab goes into the back-forward cache: its engine ends and it hears nothing.
  await tabs(first, "deaf", true);
  await tabs(first, "pageTransition", "pagehide", true);
  await expect.poll(() => heldLocks(first)).not.toContain(lockOf(owner));
  const workers = await tabs<number>(first, "workerCount");

  // Meanwhile another tab signs in to another account.
  const second = await openTab(context, owner, [home]);
  await tabs(second, "signIn", tabAccount(next), tabSpaces([theirs]));
  await leads(second);

  await tabs(first, "deaf", false);
  await tabs(first, "pageTransition", "pageshow", true);

  await expect.poll(async () => named(await tabEvents(first), "stopped")).toEqual([{ reason: "account_changed" }]);
  expect(await tabs<number>(first, "workerCount")).toBe(workers);
  expect(await heldLocks(first)).not.toContain(lockOf(owner));
  expect((await tabRefusal(first, "listItems", home.spaceId)).code).toBe("account_changed");
  await tabSave(second, theirs, "Bread");
});

test("sign_out_in_a_follower_stops_the_leader", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  await tabSave(first, home, "Milk");
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  await tabs(second, "signOut");

  await expect.poll(async () => named(await tabEvents(first), "stopped")).toEqual([{ reason: "signed_out" }]);
  expect(await tabs(first, "workerCalls")).toContain("signOut");
  await expect.poll(() => heldLocks(first)).not.toContain(lockOf(owner));
  expect((await tabRefusal(first, "listItems", home.spaceId)).code).toBe("session_ended");
  // No file is deleted: the next sign-in finds the item.
  const third = await openTab(context, owner, [home]);
  await leads(third);
  expect(await tabTitles(third, home)).toEqual(["Milk"]);
});

for (const from of ["this tab", "another tab"] as const) {
  test(`a_sign_out_from_${from === "this tab" ? "this_tab" : "another_tab"}_lets_the_owner_finish_the_writes_it_accepted`, async ({ page, context }) => {
    const owner = account();
    const home = space();
    const first = await openTab(context, owner, [home], {}, page);
    await leads(first);
    await tabSave(first, home, "Milk");
    // The save reaches the worker; the sign-out comes while the engine writes it.
    await first.evaluate(async ([spaceId, edit, from, scope]) => {
      const tabs = (globalThis as any).tabs;
      tabs.callLater("save", "upsertItem", [spaceId, edit, crypto.randomUUID()]);
      while (!tabs.workerCalls().includes("upsertItem") || tabs.workerCalls().filter((method: string) => method === "upsertItem").length < 2) {
        await new Promise(resolve => setTimeout(resolve, 0));
      }
      if (from === "this tab") void tabs.signOut();
      else tabs.stranger(scope, { kind: "signOut", scope, lifetime: 0, protocolVersion: 1, from: "sign-out" });
    }, [home.spaceId, task("Bread"), from, owner.scope] as const);

    await expect.poll(async () => named(await tabEvents(first), "stopped")).toEqual([{ reason: "signed_out" }]);
    await expect.poll(() => tabs(first, "outcome", "save")).not.toBeNull();
    // The write the engine had taken is finished and answered before it stops.
    expect(await tabs(first, "outcome", "save")).toEqual({ ok: true, value: expect.objectContaining({ itemId: expect.any(String) }) });
    const calls = await tabs<string[]>(first, "workerCalls");
    expect(calls.lastIndexOf("upsertItem")).toBeLessThan(calls.indexOf("signOut"));
    await expect.poll(() => heldLocks(first)).not.toContain(lockOf(owner));
    // The next sign-in finds it.
    const next = await openTab(context, owner, [home]);
    await leads(next);
    expect(await tabTitles(next, home)).toEqual(["Bread", "Milk"]);
  });
}

test("only_the_leader_runs_the_automatic_cycle", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");

  await tabs(first, "startAutoSync", 200);
  await tabs(second, "startAutoSync", 200);
  await expect.poll(async () => (await tabs<string[]>(first, "workerCalls")).filter(method => method === "syncSpaces").length)
    .toBeGreaterThan(2);
  const sentBySecond = await tabs<{ method?: string }[]>(second, "sent");
  expect(sentBySecond.filter(message => message.method === "syncSpaces")).toEqual([]);
  expect(await tabs(second, "workerCalls")).toEqual([]);

  // The next owner runs it.
  await first.close();
  await leads(second);
  await expect.poll(async () => (await tabs<string[]>(second, "workerCalls")).filter(method => method === "syncSpaces").length)
    .toBeGreaterThan(1);
});

test("a_hanging_request_of_the_owner_does_not_make_it_unresponsive", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");
  let release!: () => void;
  const held = new Promise<void>(resolve => (release = resolve));
  cloud.answer = (request, response, url) => {
    if (request.method !== "GET" || url.pathname !== "/operations") return false;
    void held.then(() => fail(response, 503, "unavailable", "The stand let the request go"));
    return true;
  };

  await tabs(second, "callLater", "sync", "syncSpace", [home.spaceId]);
  // Another tab's save does not wait for the owner's network.
  const started = Date.now();
  await tabSave(second, home, "Milk");
  expect(Date.now() - started).toBeLessThan(2_000);
  // The owner took the sync at once; that it takes long is not a silent owner.
  await second.waitForTimeout(11_000);
  expect(named(await tabEvents(second), "unresponsive")).toEqual([]);
  expect(await tabs(second, "outcome", "sync")).toBeNull();
  release();
  await expect.poll(() => tabs(second, "outcome", "sync")).not.toBeNull();
});

test("a_save_does_not_wait_for_a_rotation_while_a_sync_hangs", async ({ page, context }) => {
  const owner = account();
  const home = space();
  const first = await openTab(context, owner, [home], {}, page);
  await leads(first);
  const second = await openTab(context, owner, [home]);
  await tabCall(second, "version");
  let release!: () => void;
  const held = new Promise<void>(resolve => (release = resolve));
  cloud.answer = (request, response, url) => {
    if (request.method !== "GET" || url.pathname !== "/operations") return false;
    void held.then(() => fail(response, 503, "unavailable", "The stand let the request go"));
    return true;
  };
  await tabs(first, "callLater", "sync", "syncSpace", [home.spaceId]);
  await expect.poll(() => requests.some(seen => seen.method === "GET" && seen.path === "/operations")).toBe(true);

  // The owner reads what a key rotation sends while its sync waits for the server.
  await tabs(first, "rotateLater", "rotation", home.spaceId);
  const started = Date.now();
  await tabSave(second, home, "Milk");
  await tabSave(first, home, "Bread");
  expect(Date.now() - started).toBeLessThan(2_000);
  await expect.poll(() => tabs(first, "outcome", "rotation"), { timeout: 2_000 }).toMatchObject({ ok: true });
  expect(await tabs(first, "outcome", "sync")).toBeNull();
  release();
  await expect.poll(() => tabs(first, "outcome", "sync")).not.toBeNull();
});
