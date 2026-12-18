// The engine worker: a dedicated module Worker that loads the sync engine's
// WASM module (`kamori_engine`) and answers the page's calls. The engine's
// cache lives in OPFS, which only a dedicated worker can open synchronously.
import initEngine, { engine_version, run_crypto_vectors, WebEngine } from "#lib/wasm/kamori-engine/kamori_engine.js";
import type { EngineError, EngineMethod, EngineMethods, PageMessage, WorkerMessage } from "./protocol";
import { configuredCloudBaseUrl, engineMayReach } from "./apiOrigin";
import { engineTokenRequests } from "./tokens";
import { isTrap } from "./trap";

// The web app type-checks with the DOM library, so name only what a dedicated
// worker scope offers here.
interface EngineScope {
  addEventListener(type: "message", listener: (event: MessageEvent<Partial<PageMessage>>) => void): void;
  addEventListener(type: "error", listener: (event: ErrorEvent) => void): void;
  addEventListener(type: "unhandledrejection", listener: (event: PromiseRejectionEvent) => void): void;
  postMessage(message: WorkerMessage): void;
  navigator: { locks: LockManager };
}

const scope = self as unknown as EngineScope;
// The engine's requests never carry cookies, so the page gives it access tokens.
const accessTokens = engineTokenRequests((request) => scope.postMessage(request));
// The module is loaded by the first call, so that a worker waiting for the
// account's lock fetches nothing. A module that fails to load is reported as
// the worker's error, so the page sees the failure instead of waiting for an
// answer that never comes.
let loaded: Promise<boolean> | null = null;
const load = () =>
  (loaded ??= initEngine().then(
    () => true,
    (error: unknown) => {
      reportError(error);
      return false;
    },
  ));

let engine: WebEngine | null = null;
/**
 * The page's last refreshed token since the page asked to open the engine: one that
 * comes while the engine opens is given to it once it is open. The options of `open`
 * carry the page's token from before.
 */
let rotatedToken: string | null = null;

/** Gives the engine the token of a refreshed session; an engine that is closing has no use for it. */
function takeRotatedToken(token: string) {
  if (!engine || trapped) return;
  void engine.setAccessToken(token).catch(() => {});
}

function opened(): WebEngine {
  if (!engine) throw { code: "internal", message: "the engine is not open" } satisfies EngineError;
  return engine;
}

type Handlers = {
  [M in EngineMethod]: (
    ...args: EngineMethods[M]["args"]
  ) => Promise<EngineMethods[M]["result"]> | EngineMethods[M]["result"];
};

const handlers: Handlers = {
  version: () => engine_version(),
  runCryptoVectors: (file) => run_crypto_vectors(file),
  open: async (options) => {
    if (engine) throw { code: "internal", message: "the engine is already open" } satisfies EngineError;
    if (!engineMayReach(options.cloudBaseUrl)) {
      throw {
        code: "api_origin_refused",
        message: `the engine opens only for this build's API (${new URL(configuredCloudBaseUrl).origin}), not ${options.cloudBaseUrl}`,
      } satisfies EngineError;
    }
    engine = await WebEngine.open(options, (rejected: string | null) => accessTokens.ask(rejected));
    if (rotatedToken) takeRotatedToken(rotatedToken);
    return null;
  },
  setAsideUnreadable: (options) => WebEngine.setAsideUnreadable(options),
  registerSpaceKey: async (spaceId, epoch, key, syncStartSeq) => {
    await opened().registerSpaceKey(spaceId, epoch, key, syncStartSeq);
    return null;
  },
  unregisterSpaceKey: async (spaceId) => {
    await opened().unregisterSpaceKey(spaceId);
    return null;
  },
  rememberSpaces: async (records) => {
    await opened().rememberSpaces(records);
    return null;
  },
  registerRememberedSpaces: () => opened().registerRememberedSpaces(),
  rememberedSpaces: () => opened().rememberedSpaces(),
  holdEditsOfMissingSpaces: async (listedIds) => {
    await opened().holdEditsOfMissingSpaces(listedIds);
    return null;
  },
  upsertItem: (spaceId, edit, clientOpId) => opened().upsertItem(spaceId, edit, clientOpId),
  deleteItem: (spaceId, deletion, clientOpId) => opened().deleteItem(spaceId, deletion, clientOpId),
  listItems: (spaceId) => opened().listItems(spaceId),
  listDeletedItems: (spaceId) => opened().listDeletedItems(spaceId),
  restoreItem: (spaceId, tombstoneOperationId, clientOpId) =>
    opened().restoreItem(spaceId, tombstoneOperationId, clientOpId),
  itemCounts: () => opened().itemCounts(),
  spaceStatuses: () => opened().spaceStatuses(),
  syncSpace: (spaceId) => opened().syncSpace(spaceId),
  syncSpaces: () => opened().syncSpaces(),
  sendPending: () => opened().sendPending(),
  heldEdits: () => opened().heldEdits(),
  releaseBlockedEdits: async (spaceId) => {
    await opened().releaseBlockedEdits(spaceId);
    return null;
  },
  discardBlockedEdit: (spaceId, operationId, expectedChain, clientOpId) =>
    opened().discardBlockedEdit(spaceId, operationId, expectedChain, clientOpId),
  spaceCursor: (spaceId) => opened().spaceCursor(spaceId),
  spaceStorage: (spaceId) => opened().spaceStorage(spaceId),
  rotationInputs: (spaceId, newEpoch, newKey) => opened().rotationInputs(spaceId, newEpoch, newKey),
  close: () => shut((closing) => closing.close()),
  signOut: () => shut((closing) => closing.signOut()),
};

/** Closes the engine and frees it, so that the next `open` starts afresh. */
async function shut(end: (engine: WebEngine) => Promise<void>): Promise<null> {
  const closing = engine;
  engine = null;
  if (closing) {
    try {
      await end(closing);
    } finally {
      closing.free();
    }
  }
  return null;
}

/** The engine throws `{code, message, details?}`; anything else is a fault of its own. */
function engineError(error: unknown): EngineError {
  if (typeof error === "object" && error !== null && typeof (error as EngineError).code === "string") {
    const { code, message, details } = error as EngineError;
    return details === undefined ? { code, message: String(message) } : { code, message: String(message), details };
  }
  return { code: "internal", message: error instanceof Error ? `${error.name}: ${error.message}` : String(error) };
}

// The calls under way, which a trap answers.
const underWay = new Set<number>();
let trapped = false;

const restarted = (id: number): WorkerMessage => ({
  type: "reply",
  id,
  ok: false,
  error: { code: "engine_restarted", message: "the engine stopped on an internal fault; call again" },
});

/**
 * The instance has trapped: its memory may be torn and a lock in it may stay
 * held, so it is never called again, not even to close. The calls under way
 * are answered here, because their promises may never settle; the page ends
 * the worker, and SQLite rolls back what the trap left unfinished.
 */
function trap() {
  if (trapped) return;
  trapped = true;
  for (const id of underWay) scope.postMessage(restarted(id));
  underWay.clear();
  scope.postMessage({ type: "trapped" });
}

// A panic in the engine's future is thrown from the task that polls it, not
// from the call's own promise.
scope.addEventListener("error", (event) => {
  if (!isTrap(event.error)) return;
  event.preventDefault();
  trap();
});
scope.addEventListener("unhandledrejection", (event) => {
  if (!isTrap(event.reason)) return;
  event.preventDefault();
  trap();
});

let leading = false;
/** Takes the account's lock and holds it until the worker ends. */
function lead(lock: unknown) {
  if (leading || typeof lock !== "string" || !lock) return;
  leading = true;
  void scope.navigator.locks.request(lock, () => {
    scope.postMessage({ type: "leading" });
    return new Promise<never>(() => {});
  });
}

scope.addEventListener("message", (event) => {
  const call = event.data;
  if (call?.type === "accessToken") {
    accessTokens.receive(call);
    return;
  }
  if (call?.type === "lead") {
    lead(call.lock);
    return;
  }
  if (call?.type === "accessTokenRotated") {
    if (typeof call.token !== "string" || !call.token.trim()) return;
    rotatedToken = call.token;
    takeRotatedToken(call.token);
    return;
  }
  if (call?.type !== "call" || typeof call.id !== "number") return;
  const { id, method } = call;
  // The page reads its token for `open` when it asks: what came before is in it.
  if (method === "open") rotatedToken = null;
  const args = (call.args ?? []) as unknown[];
  if (trapped) {
    scope.postMessage(restarted(id));
    return;
  }
  void load().then(async (ok) => {
    if (!ok) return;
    // Only the engine's own methods, never what an object inherits.
    if (typeof method !== "string" || !Object.hasOwn(handlers, method)) {
      const error: EngineError = { code: "protocol_mismatch", message: `the engine has no method ${String(method)}` };
      scope.postMessage({ type: "reply", id, ok: false, error });
      return;
    }
    if (trapped) {
      scope.postMessage(restarted(id));
      return;
    }
    underWay.add(id);
    try {
      const handler = handlers[method] as (...args: unknown[]) => unknown;
      const value = await handler(...args);
      if (underWay.delete(id)) scope.postMessage({ type: "reply", id, ok: true, value });
    } catch (error) {
      if (isTrap(error)) trap();
      else if (underWay.delete(id)) scope.postMessage({ type: "reply", id, ok: false, error: engineError(error) });
    }
  });
});
