// The stand page starts the web app's engine worker as a module Worker and
// lets the spec call it, end it, and look at the files it keeps in OPFS.
import initCrypto, { seal_operation_envelope } from "../../../apps/web-frontend/src/lib/wasm/crypto-core-lib/crypto_core_lib.js";
import type { EngineReply } from "../../../apps/web-frontend/src/lib/engine/protocol";
import { accessTokenAnswers, answerEngineTokenRequests } from "../../../apps/web-frontend/src/lib/engine/tokens";

type Outcome = { ok: true; value: unknown } | { ok: false; error: unknown };
type Bytes = { $bytes: string };
const fromBase64 = (text: string) => Uint8Array.from(atob(text), char => char.charCodeAt(0));

// Playwright carries plain values only, so the spec marks bytes as `{ $bytes: base64 }`.
function revive(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(revive);
  if (value && typeof value === "object") {
    if ("$bytes" in value) return fromBase64((value as Bytes).$bytes);
    return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, revive(inner)]));
  }
  return value;
}

let worker: Worker;
let failed: Promise<never>;
let nextId = 1;
/** What the worker posted besides replies and token requests, such as `leading` or `trapped`. */
let notices: unknown[] = [];

// The page's session as the web app's token answers see it. Its refresh gives the
// spec's answers in turn; a refresh without one fails as a lost request does.
const session = {
  token: "stand-access" as string | null,
  refreshes: [] as ({ access_token: string; username: string } | { error: Record<string, unknown> })[],
  refreshed: 0,
  /** The `rejected` of every request for a token, in order. */
  asked: [] as (string | null)[],
};
const answers = accessTokenAnswers({
  getAccessToken: () => session.token,
  refresh: async () => {
    session.refreshed += 1;
    const next = session.refreshes.shift();
    if (!next) throw new TypeError("Failed to fetch");
    if ("error" in next) throw next.error;
    return next;
  },
  onAccessTokenRotated: token => { session.token = token; },
}, {
  // The engine's account, as the app gives it: a refresh must stay with its user.
  scope: "stand:alice@example.test",
  scopeOf: async username => `stand:${username}`,
});

/** Sets the page's token and the answers of its refreshes, and forgets what was asked. */
function tokens(token: string | null, refreshes: typeof session.refreshes = []) {
  Object.assign(session, { token, refreshes, refreshed: 0, asked: [] });
}

function start() {
  worker = new Worker("/engine-worker.js", { type: "module" });
  notices = [];
  worker.addEventListener("message", (event: MessageEvent<{ type?: string }>) => {
    if (event.data?.type !== "reply" && event.data?.type !== "needAccessToken") notices.push(event.data);
  });
  answerEngineTokenRequests(worker, rejected => {
    session.asked.push(rejected);
    return answers(rejected);
  });
  failed = new Promise<never>((_, reject) => {
    worker.addEventListener("error", event => reject(new Error(`The engine worker failed: ${event.message || "no message"}`)));
    worker.addEventListener("messageerror", () => reject(new Error("The engine worker sent an unreadable message")));
  });
  // A waiting call rejects with the failure; without one nobody has to see it.
  failed.catch(() => {});
}
start();

/** Calls the engine; `then` runs in the same task as the answer, before anything else can. */
function call(method: string, args: unknown[] = [], then?: "terminate" | "reload"): Promise<Outcome> {
  const id = nextId++;
  const current = worker;
  const reply = new Promise<Outcome>(resolve => {
    const listener = (event: MessageEvent<EngineReply>) => {
      if (event.data?.type !== "reply" || event.data.id !== id) return;
      current.removeEventListener("message", listener);
      if (then === "terminate") current.terminate();
      if (then === "reload") location.reload();
      resolve(event.data.ok ? { ok: true, value: event.data.value } : { ok: false, error: event.data.error });
    };
    current.addEventListener("message", listener);
  });
  current.postMessage({ type: "call", id, method, args: revive(args) });
  return Promise.race([failed, reply]);
}

/** Posts a message other than a call to the engine worker, such as `lead` or the stand's hook. */
function post(message: unknown) {
  worker.postMessage(message);
}

/** Ends the engine worker at once, as a closed tab does, and starts a new one. */
function restart() {
  worker.terminate();
  start();
}

let helper: Worker | null = null;
let helperId = 1;

/** Runs an operation of the OPFS helper worker (`opfsHelper.ts`). */
function files(op: string, ...args: unknown[]): Promise<unknown> {
  helper ??= new Worker("/opfs-helper.js", { type: "module" });
  const current = helper;
  const id = helperId++;
  return new Promise((resolve, reject) => {
    const listener = (event: MessageEvent<{ id: number; ok: boolean; value?: unknown; error?: string }>) => {
      if (event.data.id !== id) return;
      current.removeEventListener("message", listener);
      if (event.data.ok) resolve(event.data.value);
      else reject(new Error(event.data.error));
    };
    current.addEventListener("message", listener);
    current.postMessage({ id, op, args });
  });
}

let cryptoReady: Promise<unknown> | null = null;

/** Seals an operation as another device would, with the web app's crypto module. */
async function seal(fields: {
  spaceId: string; streamId: string; clientOpId: string; authorDeviceId: string; keyEpoch: number;
  plaintext: Bytes; spaceKey: Bytes; signingPrivateKey: Bytes;
}): Promise<unknown> {
  cryptoReady ??= initCrypto({ module_or_path: "/crypto_core_lib_bg.wasm" });
  await cryptoReady;
  const envelope = seal_operation_envelope(
    fields.spaceId, fields.streamId, fields.clientOpId, fields.authorDeviceId, fields.keyEpoch, "operation",
    revive(fields.plaintext) as Uint8Array, revive(fields.spaceKey) as Uint8Array,
    revive(fields.signingPrivateKey) as Uint8Array,
  ) as Record<string, unknown>;
  // Back to plain values for the spec, which sends it as MessagePack.
  return Object.fromEntries(Object.entries(envelope).map(([key, value]) =>
    [key, value instanceof Uint8Array ? { $bytes: btoa(String.fromCharCode(...value)) } : value]));
}

Object.assign(globalThis, {
  stand: {
    call, restart, files, seal, tokens, post,
    notices: () => notices,
    session: () => ({ token: session.token, refreshed: session.refreshed, asked: session.asked }),
  },
});
