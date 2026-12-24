// A stand page for the tabs of an account: each page is a tab with the web
// app's engine client. Its bootstrap opens the engine with the spec's account
// and registers the spec's keys, as the app does from its vault and catalog.
// The page logs what it posts and what its workers are asked, and can lose the
// answers it would send to other tabs, as a tab that closes at that moment does.
import { announceSignIn, engineClient, type EngineClient, type TabChannel } from "../../../apps/web-frontend/src/lib/engine/client";
import { engineChannelName, type TabMessage } from "../../../apps/web-frontend/src/lib/engine/protocol";

type Bytes = { $bytes: string };
const revive = (value: Bytes) => Uint8Array.from(atob(value.$bytes), char => char.charCodeAt(0));

type Account = {
  scope: string;
  masterKey: Bytes;
  deviceId: string;
  signingPrivateKey: Bytes;
  cloudBaseUrl: string;
};
type Space = { spaceId: string; key: Bytes };
type Options = { protocolVersion?: number; bootstrapDelayMs?: number };

let client: EngineClient | null = null;
const events: [string, unknown][] = [];
/** Every message this tab posted to other tabs. */
const sent: TabMessage[] = [];
/** The engine methods this tab's workers were asked to run, in order. */
const workerCalls: string[] = [];
/** The same, for each worker of this tab in the order they started. */
const workerLogs: string[][] = [];
/** The answers to other tabs this tab did not send while `loseAnswers` was on. */
const lost: TabMessage[] = [];
let loseAnswers = false;
/** While on, this tab hears nothing on its channels, as a page in the back-forward cache. */
let deaf = false;
const timeline: string[] = [];
let workers: Worker[] = [];
const outcomes = new Map<string, unknown>();

function openChannel(name: string): TabChannel {
  const channel = new BroadcastChannel(name);
  const listen = channel.addEventListener.bind(channel);
  channel.addEventListener = ((type: string, listener: (event: MessageEvent) => void) =>
    listen(type, (event: Event) => {
      if (!deaf) listener(event as MessageEvent);
    })) as typeof channel.addEventListener;
  const post = channel.postMessage.bind(channel);
  channel.postMessage = (message: TabMessage) => {
    if (loseAnswers && message.kind === "reply") {
      lost.push(message);
      return;
    }
    sent.push(message);
    post(message);
  };
  return channel as unknown as TabChannel;
}

function createWorker() {
  const worker = new Worker("/engine-worker.js", { type: "module" });
  const post = worker.postMessage.bind(worker);
  const log: string[] = [];
  workerLogs.push(log);
  worker.postMessage = (message: { type?: string; method?: string }) => {
    if (message?.type === "call") {
      workerCalls.push(message.method!);
      log.push(message.method!);
    }
    post(message);
  };
  workers.push(worker);
  return worker;
}

/** Starts this tab's engine client for `account`, whose bootstrap registers `spaces`. */
function start(account: Account, spaces: Space[], options: Options = {}) {
  client = engineClient({
    scope: account.scope,
    lifetime: 1,
    protocolVersion: options.protocolVersion,
    createWorker,
    openChannel,
    accessTokens: async () => ({ token: "stand-access" }),
    bootstrap: async (engine) => {
      timeline.push("bootstrap");
      await engine.call("open", [{
        scope: account.scope,
        masterKey: revive(account.masterKey),
        cloudBaseUrl: account.cloudBaseUrl,
        deviceIdentity: { deviceId: account.deviceId, signingPrivateKey: revive(account.signingPrivateKey) },
        account: "alice@example.test",
      }]);
      if (options.bootstrapDelayMs) await new Promise((resolve) => setTimeout(resolve, options.bootstrapDelayMs));
      for (const space of spaces) {
        await engine.call("registerSpaceKey", [space.spaceId, 1, revive(space.key), "0"]);
      }
      timeline.push("registered");
    },
  });
  for (const name of ["changed", "status", "leader", "stopped", "unresponsive", "accessTokenRotated"] as const) {
    client.on(name, (data) => events.push([name, data]));
  }
}

type Outcome = { ok: true; value: unknown } | { ok: false; error: unknown };

async function call(method: string, args: unknown[] = []): Promise<Outcome> {
  try {
    timeline.push(`call ${method}`);
    const value = await client!.call(method as never, args as never);
    timeline.push(`answer ${method}`);
    return { ok: true, value };
  } catch (error) {
    return { ok: false, error };
  }
}

/** Starts a call whose outcome the spec reads later with `outcome(name)`. */
function callLater(name: string, method: string, args: unknown[] = []) {
  void call(method, args).then((result) => outcomes.set(name, result));
}

/** Starts the reads of a key rotation of `spaceId`, as Task 8 makes them; `outcome(name)` reads the result. */
function rotateLater(name: string, spaceId: string) {
  void client!
    .call("rotationInputs", [spaceId, 2, crypto.getRandomValues(new Uint8Array(32))])
    .then((value) => ({ ok: true, value }), (error) => ({ ok: false, error }))
    .then((result) => outcomes.set(name, result));
}

/** Posts `message` on the account's channel as some other tab, and keeps what comes back. */
function stranger(scope: string, message: Record<string, unknown>) {
  const channel = new BroadcastChannel(engineChannelName(scope));
  const heard: unknown[] = [];
  channel.addEventListener("message", (event) => heard.push(event.data));
  channel.postMessage(message);
  return { heard: () => heard };
}

let strangerChannel: ReturnType<typeof stranger> | null = null;

Object.assign(globalThis, {
  tabs: {
    start,
    call,
    callLater,
    rotateLater,
    outcome: (name: string) => outcomes.get(name) ?? null,
    isLeader: () => client?.isLeader ?? false,
    events: () => events,
    sent: () => sent.map((message) => ({ kind: message.kind, method: (message as { method?: string }).method })),
    workerCalls: () => workerCalls,
    timeline: () => timeline,
    loseAnswers: (on: boolean) => {
      loseAnswers = on;
    },
    lost: () => lost,
    deaf: (on: boolean) => {
      deaf = on;
    },
    /** Fires `pagehide` or `pageshow` as the back-forward cache does. */
    pageTransition: (type: "pagehide" | "pageshow", persisted: boolean) =>
      window.dispatchEvent(new PageTransitionEvent(type, { persisted })),
    workerCount: () => workers.length,
    workerLogs: () => workerLogs,
    startAutoSync: (intervalMs: number) => client!.startAutoSync(intervalMs),
    /** This tab's page refreshed the session and got `token`, as the app's `onAccessTokenRotated`. */
    rotate: (token: string) => client!.accessTokenRotated(token),
    signOut: () => client!.signOut(),
    /** Signs in to another account in this tab: the old one stops everywhere, then this tab starts the new one. */
    signIn: async (account: Account, spaces: Space[]) => {
      announceSignIn(account.scope);
      await client?.close();
      start(account, spaces);
    },
    breakRandomness: () => workers.at(-1)!.postMessage({ type: "stand:breakRandomness" }),
    stranger: (scope: string, message: Record<string, unknown>) => {
      strangerChannel = stranger(scope, message);
    },
    strangerHeard: () => strangerChannel?.heard() ?? [],
    heldLocks: async () => ((await navigator.locks.query()).held ?? []).map((lock) => lock.name),
  },
});
