// The engine as every tab of an account sees it. One tab owns the engine (its
// worker holds the account's lock, see `leader.ts`); the others send it their
// calls on the account's BroadcastChannel and hear its events there.
//
// - No key goes over the channel. A call with key material runs only in the
//   owner tab: another tab asks for the engine first (`handover`).
// - A call without an answer is sent again to the next owner. Every call that
//   goes over the channel is safe to repeat: see `FORWARDED_METHODS`.
// - Every message carries the account (`scope`), the sender's unlock lifetime
//   and the protocol version. A call for another account is `account_changed`;
//   a newer protocol takes the engine from an older one.
import {
  ENGINE_ACCOUNTS_CHANNEL,
  ENGINE_PROTOCOL_VERSION,
  FORWARDED_METHODS,
  OWNER_ONLY_METHODS,
  engineChannelName,
  type AccessTokenAnswer,
  type EngineError,
  type EngineEvents,
  type EngineMethod,
  type EngineMethods,
  type HandoverReason,
  type StopReason,
  type TabMessage,
} from "./protocol";
import { browserTimers, EngineOwner, Interrupted, type EngineWorker, type LocalEngine, type Timers } from "./leader";

/** A tab whose call the owner has not taken for this long says the owner is not responding and asks for the engine. */
export const UNRESPONSIVE_AFTER_MS = 10_000;
/**
 * How long after the owner took a call this tab asks for it again: a reply lost
 * meanwhile (as in the back-forward cache) comes again, and an owner that hangs
 * no longer takes it, so the tab says so within {@link UNRESPONSIVE_AFTER_MS}.
 */
export const RESEND_AFTER_MS = 10_000;
/** How long a call that needs the engine in this tab waits for the owner to let go. */
export const HANDOVER_TIMEOUT_MS = 10_000;

/** What a page shows while another tab owns the engine and does not take its calls. */
export const UNRESPONSIVE_TEXT = {
  en: "Another Kamori tab is not responding.",
  ru: "Другая вкладка Kamori не отвечает.",
} as const;

/** What a page shows when a newer Kamori in another tab has taken the engine (`protocol_mismatch`). */
export const RELOAD_TEXT = {
  en: "Kamori was updated in another tab. Reload this page.",
  ru: "Kamori обновился в другой вкладке. Обновите страницу.",
} as const;

/**
 * A failure of the vault after a newer Kamori in another tab took it: the page has
 * asked to be reloaded ({@link RELOAD_TEXT}), and none of its data is at fault.
 */
export class VaultSupersededError extends Error {
  constructor(options?: { cause?: unknown }) {
    super(RELOAD_TEXT.en, options);
    this.name = "VaultSupersededError";
  }
}

/** The part of a BroadcastChannel the client uses. */
export interface TabChannel {
  postMessage(message: TabMessage): void;
  addEventListener(type: "message", listener: (event: MessageEvent<TabMessage>) => void): void;
  close(): void;
}

type PageEvent = "freeze" | "resume" | "pagehide" | "pageshow" | "storage";

/**
 * The page's lifecycle: `persisted` is a `pagehide`/`pageshow` of the back-forward
 * cache. `storage` is another tab's change of the origin's `localStorage`.
 */
export interface PageLifecycle {
  on(type: PageEvent, listener: (persisted: boolean) => void): () => void;
  hidden(): boolean;
}

export interface EngineClientOptions {
  /** The account's hash (`accountScope`): it names the lock and the channel. */
  scope: string;
  /** This tab's unlock lifetime; a new lifetime gets a new client. */
  lifetime: number;
  /**
   * Runs when this tab becomes the owner, before it serves any call: opens the
   * engine with this tab's vault and registers the keys of its catalog.
   */
  bootstrap(engine: LocalEngine): Promise<void>;
  /**
   * The page's answers to the engine's requests for an access token
   * (`accessTokenAnswers` with this client's account). They must check the
   * account: a token refreshed for another account's session is answered
   * `account_changed`, never handed over, and this client then stops.
   */
  accessTokens(rejected: string | null): Promise<AccessTokenAnswer>;
  /**
   * The engine's unsent and stuck edits, while this tab owns it, at each change of
   * the statuses: the page marks the account's scope with them (`recordUnsent`).
   */
  onUnsent?(count: number): void;
  createWorker?(): EngineWorker;
  openChannel?(name: string): TabChannel;
  page?: PageLifecycle;
  timers?: Timers;
  /** Where {@link announceSignIn} keeps the account signed in last; the origin's `localStorage` by default. */
  storage?: SignInStorage;
  /** Tests only: the protocol this tab speaks. */
  protocolVersion?: number;
}

/** The part of `localStorage` that keeps the account signed in and signed out last. */
export interface SignInStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem?(key: string): void;
}

/**
 * The `localStorage` key of the sign-in announced last on this origin: its scope
 * (a hash, never an address), a space, and an id of that announcement.
 */
export const SIGNED_IN_KEY = "kamori-web-engine:signed-in";

/**
 * The `localStorage` key of the account signed out last on this origin: its scope
 * and an id of that sign-out, nothing of its data. A page that finds its own
 * account there stops its engine and locks its vault without asking the server,
 * and no page restores a session automatically while it is set. The next sign-in
 * clears it.
 */
export const SIGNED_OUT_KEY = "kamori-web-engine:signed-out";

/**
 * The `localStorage` key of the account whose server logout has not been confirmed:
 * its scope only. The page logs out again when the server answers; a sign-in clears it.
 */
export const LOGOUT_PENDING_KEY = "kamori-web-engine:logout-pending";

export interface EngineClient {
  /** Whether this tab owns the engine and has bootstrapped it. */
  readonly isLeader: boolean;
  /**
   * Calls the engine, in this tab or in the owner tab. `open`, `close` and
   * `signOut` are the client's own: see `bootstrap`, {@link close} and {@link signOut}.
   */
  call<M extends EngineMethod>(method: M, args: EngineMethods[M]["args"]): Promise<EngineMethods[M]["result"]>;
  on<E extends keyof EngineEvents>(event: E, handler: (data: EngineEvents[E]) => void): () => void;
  /** Runs `cycle` every `intervalMs` while this tab owns the engine; by default `syncSpaces`. */
  startAutoSync(intervalMs: number, cycle?: (client: EngineClient) => Promise<unknown>): void;
  stopAutoSync(): void;
  /** Signs the account out in every tab: the owner's engine stops sending and closes; no file is deleted. */
  signOut(): Promise<void>;
  /** This tab leaves; another tab of the account takes the engine. */
  close(): Promise<void>;
  /**
   * Tells the account's other tabs that the spaces changed (created, joined,
   * trashed or restored), so that they fetch their catalogs again. It carries no
   * key and does not touch the engine.
   */
  catalogChanged(): void;
  /**
   * Tells the engine the access token of a refreshed session, which ended the one it
   * holds: in this tab's worker if this tab owns the engine, else in the owner tab's,
   * whose page keeps it too (`accessTokenRotated`). No answer comes.
   */
  accessTokenRotated(token: string): void;
}

export function engineClient(options: EngineClientOptions): EngineClient {
  return new TabEngineClient(options);
}

const defaultChannel = (name: string): TabChannel => new BroadcastChannel(name) as unknown as TabChannel;

const browserStorage = (): SignInStorage | null => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    // Storage is blocked for this page.
    return null;
  }
};

/**
 * Tells every tab that this one signs in to `scope`: the engines of other
 * accounts stop before the session cookie changes, so that none of them gets
 * the new account's token. The sign-in sends it before its first request. It
 * also keeps `scope` for the tabs that miss the message, such as one in the
 * back-forward cache: they read it when they come back.
 */
export function announceSignIn(
  scope: string,
  openChannel: (name: string) => TabChannel = defaultChannel,
  storage: SignInStorage | null = browserStorage(),
): void {
  try {
    storage?.setItem(SIGNED_IN_KEY, `${scope} ${crypto.randomUUID()}`);
    // A sign-in ends what the last sign-out left: the cookie is the new session's now.
    storage?.removeItem?.(SIGNED_OUT_KEY);
    storage?.removeItem?.(LOGOUT_PENDING_KEY);
  } catch {
    // Storage is full or blocked: the tabs that hear the message still stop.
  }
  const channel = openChannel(ENGINE_ACCOUNTS_CHANNEL);
  channel.postMessage({ kind: "signIn", scope, lifetime: 0, protocolVersion: ENGINE_PROTOCOL_VERSION, from: "sign-in" });
  channel.close();
}

/** Keeps on the device that `scope` signed out, for the tabs that miss the message. */
export function recordSignOut(scope: string, storage: SignInStorage | null = browserStorage()): void {
  try {
    storage?.setItem(SIGNED_OUT_KEY, `${scope} ${crypto.randomUUID()}`);
  } catch {
    // Storage is full or blocked: the tabs that hear the message still stop.
  }
}

/** The account signed out last on this origin, if no sign-in came after it. */
export function signedOutScope(storage: SignInStorage | null = browserStorage()): string | null {
  try {
    return storage?.getItem(SIGNED_OUT_KEY)?.split(" ")[0] || null;
  } catch {
    return null;
  }
}

/** Keeps that the server has not confirmed the logout of `scope` yet. */
export function recordLogoutPending(scope: string, storage: SignInStorage | null = browserStorage()): void {
  try {
    storage?.setItem(LOGOUT_PENDING_KEY, scope);
  } catch {
    // Storage is blocked: the server session runs out on its own.
  }
}

/** The account whose server logout waits, if any. */
export function logoutPendingScope(storage: SignInStorage | null = browserStorage()): string | null {
  try {
    return storage?.getItem(LOGOUT_PENDING_KEY) || null;
  } catch {
    return null;
  }
}

/** The server confirmed the logout, or the session is over anyway. */
export function clearLogoutPending(storage: SignInStorage | null = browserStorage()): void {
  try {
    storage?.removeItem?.(LOGOUT_PENDING_KEY);
  } catch {
    // Storage is blocked: nothing was kept either.
  }
}

/**
 * Tells every tab of `scope` that the account signs out, from a tab that has no
 * engine client of its own: the owner's engine stops and its worker ends, which
 * frees the account's lock. A client signs out with {@link EngineClient.signOut}.
 */
export function announceSignOut(scope: string, openChannel: (name: string) => TabChannel = defaultChannel): void {
  const channel = openChannel(engineChannelName(scope));
  channel.postMessage({ kind: "signOut", scope, lifetime: 0, protocolVersion: ENGINE_PROTOCOL_VERSION, from: "sign-out" });
  channel.close();
}

const browserPage = (): PageLifecycle => ({
  on(type, listener) {
    const target: EventTarget = type === "pagehide" || type === "pageshow" || type === "storage" ? window : document;
    const handler = (event: Event) => listener((event as PageTransitionEvent).persisted === true);
    target.addEventListener(type, handler);
    return () => target.removeEventListener(type, handler);
  },
  hidden: () => document.visibilityState === "hidden",
});

const browserWorker = (): EngineWorker => new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });

const FORWARDED: ReadonlySet<string> = new Set(FORWARDED_METHODS);
const OWNER_ONLY: ReadonlySet<string> = new Set(OWNER_ONLY_METHODS);
const OWN_METHODS: ReadonlySet<EngineMethod> = new Set(["open", "close", "signOut"]);

const STOP_ERRORS: Record<StopReason, EngineError> = {
  signed_out: { code: "session_ended", message: "the account signed out" },
  account_changed: { code: "account_changed", message: "another account signed in" },
  protocol_mismatch: { code: "protocol_mismatch", message: "a newer Kamori runs in another tab: reload this page" },
};
const CLOSED: EngineError = { code: "internal", message: "the engine client is closed" };
/** Whether a call failed because the page closed its engine client meanwhile. */
export const closedClient = (error: unknown): boolean => error === CLOSED;
const RESTARTED: EngineError = { code: "engine_restarted", message: "this tab let go of the engine; call again" };
const usableToken = (token: unknown): token is string => typeof token === "string" && token.trim() !== "";

type Pending = {
  requestId: string;
  method: EngineMethod;
  args: readonly unknown[];
  resolve(value: unknown): void;
  reject(error: unknown): void;
  /** The owner tab that took the call, if one did. */
  ackedBy: string | null;
  timer: unknown;
};

type Served = { to: string; requestId: string; acked: boolean };

type Waiter = { resolve(): void; reject(error: unknown): void; timer: unknown };

type Handlers = { [E in keyof EngineEvents]: Set<(data: EngineEvents[E]) => void> };

class TabEngineClient implements EngineClient {
  readonly #id = crypto.randomUUID();
  readonly #scope: string;
  readonly #lifetime: number;
  readonly #version: number;
  readonly #timers: Timers;
  readonly #page: PageLifecycle;
  readonly #channel: TabChannel;
  readonly #accounts: TabChannel;
  readonly #owner: EngineOwner;
  readonly #storage: SignInStorage | null;
  /** The sign-in announced last when this client started: only a later one can stop it. */
  readonly #signInAtStart: string | null;
  /** The sign-out kept last when this client started: only a later one can stop it. */
  readonly #signOutAtStart: string | null;
  readonly #handlers: Handlers = {
    changed: new Set(),
    status: new Set(),
    leader: new Set(),
    stopped: new Set(),
    unresponsive: new Set(),
    catalogChanged: new Set(),
    accessTokenRotated: new Set(),
  };
  readonly #unsubscribe: (() => void)[] = [];
  /** Calls sent to the owner tab, by request id. */
  readonly #pending = new Map<string, Pending>();
  /**
   * Calls of other tabs this tab serves now, so that a repeat is not run twice at
   * once. They are acked once the engine is bootstrapped.
   */
  readonly #serving = new Map<string, Served>();
  #nextRequest = 1;
  #ended: StopReason | "closed" | null = null;
  #leaderId: string | null = null;
  #unresponsive = false;
  #frozen = false;
  #waiters: Waiter[] = [];
  #auto: { intervalMs: number; cycle(client: EngineClient): Promise<unknown>; timer: unknown } | null = null;

  constructor(options: EngineClientOptions) {
    this.#scope = options.scope;
    this.#lifetime = options.lifetime;
    this.#version = options.protocolVersion ?? ENGINE_PROTOCOL_VERSION;
    this.#timers = options.timers ?? browserTimers;
    this.#page = options.page ?? browserPage();
    this.#storage = options.storage ?? browserStorage();
    this.#signInAtStart = this.#lastSignIn();
    this.#signOutAtStart = this.#stored(SIGNED_OUT_KEY);
    const open = options.openChannel ?? defaultChannel;
    this.#channel = open(engineChannelName(options.scope));
    this.#accounts = open(ENGINE_ACCOUNTS_CHANNEL);
    this.#owner = new EngineOwner({
      scope: options.scope,
      lock: engineChannelName(options.scope),
      createWorker: options.createWorker ?? browserWorker,
      bootstrap: options.bootstrap,
      // An engine of an account that has stopped, or whose tab missed another
      // account's sign-in, gets no token: the session's cookie may already
      // belong to the next account.
      // A refresh that finds another account's session (`account_changed`) stops it too.
      accessTokens: async (rejected) => {
        if (this.#ended || this.#accountChanged() || this.#signedOut()) return { code: "unavailable" };
        const answer = await options.accessTokens(rejected);
        if ("code" in answer && answer.code === "account_changed") void this.#stop("account_changed");
        return answer;
      },
      onOwning: () => this.#takeOwnCalls(),
      onLeading: (leading) => this.#onLeading(leading),
      onEvent: (event, data) => {
        this.#emit(event, data);
        this.#post({ kind: "event", event, data } as never);
      },
      onUnsent: options.onUnsent,
      timers: this.#timers,
    });
    this.#channel.addEventListener("message", (event) => this.#receive(event.data));
    this.#accounts.addEventListener("message", (event) => this.#receiveAccount(event.data));
    this.#unsubscribe.push(
      this.#page.on("freeze", () => {
        this.#frozen = true;
        this.#owner.end();
      }),
      this.#page.on("resume", () => {
        this.#frozen = false;
        this.#rejoin();
      }),
      this.#page.on("pagehide", () => this.#owner.end()),
      this.#page.on("pageshow", (persisted) => {
        if (persisted) this.#rejoin();
      }),
      // Another tab signed out or in: a tab that missed its message learns it here.
      this.#page.on("storage", () => {
        if (!this.#ended && !this.#accountChanged()) this.#signedOut();
      }),
    );
    this.#post({ kind: "signIn" }, this.#accounts);
    this.#post({ kind: "hello" });
    this.#owner.start();
  }

  get isLeader(): boolean {
    return this.#owner.serving && !this.#ended;
  }

  on<E extends keyof EngineEvents>(event: E, handler: (data: EngineEvents[E]) => void): () => void {
    const handlers = this.#handlers[event] as Set<(data: EngineEvents[E]) => void>;
    handlers.add(handler);
    return () => handlers.delete(handler);
  }

  #emit<E extends keyof EngineEvents>(event: E, data: EngineEvents[E]): void {
    for (const handler of this.#handlers[event] as Set<(data: EngineEvents[E]) => void>) {
      try {
        handler(data);
      } catch (error) {
        reportError(error);
      }
    }
  }

  #post(body: Record<string, unknown>, channel: TabChannel = this.#channel): void {
    const message = {
      ...body,
      scope: this.#scope,
      lifetime: this.#lifetime,
      protocolVersion: this.#version,
      from: this.#id,
    } as TabMessage;
    try {
      channel.postMessage(message);
    } catch {
      // The channel is closed: this client has ended.
    }
  }

  // --- Calls ------------------------------------------------------------------------

  call<M extends EngineMethod>(method: M, args: EngineMethods[M]["args"]): Promise<EngineMethods[M]["result"]> {
    if (this.#ended) return Promise.reject(this.#endError());
    if (OWN_METHODS.has(method)) {
      return Promise.reject({ code: "internal", message: `${method} is the engine client's own` } satisfies EngineError);
    }
    if (OWNER_ONLY.has(method)) {
      // Never waits to lead, and never goes to another tab.
      if (!this.#owner.owns) return Promise.reject(RESTARTED);
      return this.#owned(this.#owner.serve(method, args));
    }
    if (!FORWARDED.has(method)) {
      // A call with key material runs only in this tab's own engine.
      return this.#lead("keys").then(() => this.#owned(this.#owner.serve(method, args)));
    }
    return new Promise((resolve, reject) => {
      this.#dispatch({
        requestId: `${this.#id}:${this.#nextRequest++}`,
        method,
        args,
        resolve: resolve as (value: unknown) => void,
        reject,
        ackedBy: null,
        timer: null,
      });
    });
  }

  /** A call that needs this tab's own engine: if the tab lets go meanwhile, it is `engine_restarted`. */
  async #owned<T>(call: Promise<T>): Promise<T> {
    try {
      return await call;
    } catch (error) {
      if (error instanceof Interrupted) throw this.#ended ? this.#endError() : RESTARTED;
      throw error;
    }
  }

  /** Runs a call in this tab if it owns the engine, else sends it to the owner tab. */
  #dispatch(pending: Pending): void {
    if (this.#ended) {
      pending.reject(this.#endError());
      return;
    }
    if (this.#owner.owns) {
      this.#owner.serve(pending.method, pending.args as never).then(pending.resolve, (error) => {
        // Every forwarded call is safe to repeat: the next owner runs it.
        if (error instanceof Interrupted) this.#dispatch(pending);
        else pending.reject(error);
      });
      return;
    }
    this.#pending.set(pending.requestId, pending);
    this.#send(pending);
  }

  #send(pending: Pending): void {
    pending.ackedBy = null;
    this.#timers.clearTimeout(pending.timer);
    pending.timer = this.#timers.setTimeout(() => this.#notTaken(pending), UNRESPONSIVE_AFTER_MS);
    this.#post({ kind: "request", requestId: pending.requestId, method: pending.method, args: pending.args });
  }

  /** No owner took the call in time: the page says so, and asks for the engine. */
  #notTaken(pending: Pending): void {
    if (!this.#pending.has(pending.requestId) || pending.ackedBy) return;
    if (!this.#unresponsive) {
      this.#unresponsive = true;
      this.#emit("unresponsive", { waiting: true });
    }
    this.#post({ kind: "handover", reason: "unresponsive", visible: !this.#page.hidden() });
  }

  #responding(): void {
    if (!this.#unresponsive) return;
    this.#unresponsive = false;
    this.#emit("unresponsive", { waiting: false });
  }

  /** Waits until this tab owns the engine, asking the owner to let go; `handover_failed` after 10 s. */
  #lead(reason: HandoverReason): Promise<void> {
    // An engine that bootstraps here serves the call once it is ready.
    if (this.#owner.owns) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const waiter: Waiter = {
        resolve,
        reject,
        timer: this.#timers.setTimeout(() => {
          this.#waiters = this.#waiters.filter((other) => other !== waiter);
          reject({ code: "handover_failed", message: "the tab that owns the engine did not let go of it" });
        }, HANDOVER_TIMEOUT_MS),
      };
      this.#waiters.push(waiter);
      this.#post({ kind: "handover", reason, visible: !this.#page.hidden() });
    });
  }

  // --- Ownership ----------------------------------------------------------------------

  /**
   * The calls this tab sent to other tabs run here now, and the calls that wait
   * for the engine go on; they wait for the bootstrap.
   */
  #takeOwnCalls(): void {
    if (this.#ended) return;
    this.#responding();
    const pending = [...this.#pending.values()];
    this.#pending.clear();
    for (const call of pending) {
      this.#timers.clearTimeout(call.timer);
      this.#dispatch(call);
    }
    for (const waiter of this.#waiters.splice(0)) {
      this.#timers.clearTimeout(waiter.timer);
      waiter.resolve();
    }
  }

  #onLeading(leading: boolean): void {
    if (this.#ended) return;
    if (!leading) {
      if (this.#leaderId === this.#id) this.#emit("leader", { isLocal: false });
      this.#leaderId = null;
      this.#timers.clearTimeout(this.#auto?.timer);
      return;
    }
    // A bootstrap retried after a failure says so again: only the first time is news.
    if (this.#leaderId !== this.#id) this.#emit("leader", { isLocal: true });
    this.#leaderId = this.#id;
    // The calls held during the bootstrap are taken before the tabs hear of the
    // new owner, so that they do not send them again.
    if (this.#owner.ready) {
      for (const served of this.#serving.values()) {
        if (!served.acked) this.#ack(served);
      }
    }
    this.#post({ kind: "leader" });
    this.#takeOwnCalls();
    this.#scheduleAutoSync(0);
  }

  /**
   * After a freeze or the back-forward cache: a new worker waits for the lock,
   * unless another account signed in meanwhile.
   */
  #rejoin(): void {
    if (this.#ended || this.#accountChanged() || this.#signedOut()) return;
    this.#owner.start();
    this.#post({ kind: "hello" });
  }

  #lastSignIn(): string | null {
    return this.#stored(SIGNED_IN_KEY);
  }

  #stored(key: string): string | null {
    try {
      return this.#storage?.getItem(key) ?? null;
    } catch {
      // Storage is blocked: only the messages stop this client.
      return null;
    }
  }

  /**
   * Whether this account signed out on this device after this client started, as
   * kept in `localStorage`; if so, it stops. No server is asked.
   */
  #signedOut(): boolean {
    const signedOut = this.#stored(SIGNED_OUT_KEY);
    if (signedOut === null || signedOut === this.#signOutAtStart) return false;
    if (signedOut.split(" ")[0] !== this.#scope) return false;
    void this.#stop("signed_out");
    return true;
  }

  /**
   * Whether a sign-in to another account was announced after this client
   * started; if so, it stops. One announced before is not counted: it may have
   * failed, and this client started with the account the page has.
   */
  #accountChanged(): boolean {
    const signedIn = this.#lastSignIn();
    if (signedIn === null || signedIn === this.#signInAtStart) return false;
    if (signedIn.split(" ")[0] === this.#scope) return false;
    void this.#stop("account_changed");
    return true;
  }

  /** The owner tab lets go of the engine, then waits for it again behind the other tabs. */
  async #handOver(): Promise<void> {
    await this.#owner.letGo("close");
    if (!this.#ended && !this.#frozen) this.#owner.start();
  }

  // --- Messages of other tabs ---------------------------------------------------------

  /**
   * False for a message this tab must not act on; a newer protocol stops this client.
   * A sign-in to another account and a sign-out of this one stop it whatever their
   * protocol: they keep the account boundary between tabs of different versions.
   */
  #readable(message: TabMessage | undefined): message is TabMessage {
    if (this.#ended || !message || typeof message !== "object" || message.from === this.#id) return false;
    if (message.kind === "signIn" && typeof message.scope === "string" && message.scope !== this.#scope) {
      void this.#stop("account_changed");
      return false;
    }
    if (message.kind === "signOut" && message.scope === this.#scope) {
      void this.#stop("signed_out");
      return false;
    }
    if (typeof message.protocolVersion !== "number") return false;
    if (message.protocolVersion > this.#version) {
      void this.#stop("protocol_mismatch");
      return false;
    }
    if (message.protocolVersion < this.#version) {
      // An older tab: it stops once it sees this tab's protocol.
      this.#post({ kind: "hello" });
      return false;
    }
    return true;
  }

  /** The origin-wide channel carries only sign-ins, which {@link #readable} acts on. */
  #receiveAccount(message: TabMessage | undefined): void {
    this.#readable(message);
  }

  #receive(message: TabMessage | undefined): void {
    if (!this.#readable(message)) return;
    switch (message.kind) {
      case "request":
        this.#serve(message);
        return;
      case "ack":
      case "reply":
        if (message.to === this.#id && message.scope === this.#scope) this.#answered(message);
        return;
      case "leader":
        if (message.scope === this.#scope) this.#leaderAnnounced(message.from);
        return;
      case "hello":
        if (this.#owner.serving) this.#post({ kind: "leader" });
        return;
      case "handover":
        if (message.scope !== this.#scope || !this.#owner.owns) return;
        if (message.reason === "keys" || (message.visible && this.#page.hidden())) void this.#handOver();
        return;
      case "event":
        if (message.scope === this.#scope && !this.#owner.serving) this.#emit(message.event, message.data as never);
        return;
      case "catalogChanged":
        if (message.scope === this.#scope) this.#emit("catalogChanged", {});
        return;
      case "accessTokenRotated":
        if (message.scope !== this.#scope || !this.#owner.owns || !usableToken(message.token)) return;
        this.#owner.accessTokenRotated(message.token);
        this.#emit("accessTokenRotated", { token: message.token });
        return;
    }
  }

  /** The owner tab's side of a call from another tab. */
  #serve(request: Extract<TabMessage, { kind: "request" }>): void {
    if (!this.#owner.owns) return;
    const answer = (body: { ok: true; value: unknown } | { ok: false; error: EngineError }) =>
      this.#post({ kind: "reply", to: request.from, requestId: request.requestId, ...body });
    if (request.scope !== this.#scope) {
      answer({ ok: false, error: STOP_ERRORS.account_changed });
      return;
    }
    if (!FORWARDED.has(request.method)) {
      answer({ ok: false, error: { code: "protocol_mismatch", message: `${request.method} is not served to other tabs` } });
      return;
    }
    const key = `${request.from}\n${request.requestId}`;
    // Acked only while the engine is ready: not while a bootstrap, or its retry
    // after a failure, runs (it may hang), so that the calling tab can tell.
    const held = this.#serving.get(key);
    if (held) {
      if (this.#owner.ready) this.#ack(held);
      return;
    }
    const served: Served = { to: request.from, requestId: request.requestId, acked: false };
    this.#serving.set(key, served);
    if (this.#owner.ready) this.#ack(served);
    this.#owner
      .serve(request.method as EngineMethod, request.args as never)
      .then(
        (value) => answer({ ok: true, value }),
        // A call this tab let go of is sent again to the next owner by its tab.
        (error) => {
          if (!(error instanceof Interrupted)) answer({ ok: false, error: error as EngineError });
        },
      )
      .finally(() => this.#serving.delete(key));
  }

  /** Tells the calling tab that this one has its call and its engine is ready. */
  #ack(served: Served): void {
    served.acked = true;
    this.#post({ kind: "ack", to: served.to, requestId: served.requestId });
  }

  #answered(message: Extract<TabMessage, { kind: "ack" | "reply" }>): void {
    const pending = this.#pending.get(message.requestId);
    if (!pending) return;
    this.#timers.clearTimeout(pending.timer);
    this.#responding();
    if (message.kind === "ack") {
      pending.ackedBy = message.from;
      pending.timer = this.#timers.setTimeout(() => {
        if (this.#pending.get(pending.requestId) === pending) this.#send(pending);
      }, RESEND_AFTER_MS);
      return;
    }
    this.#pending.delete(message.requestId);
    if (message.ok) pending.resolve(message.value);
    else pending.reject(message.error);
  }

  #leaderAnnounced(leaderId: string): void {
    if (this.#owner.owns) return;
    if (this.#leaderId !== leaderId) {
      this.#leaderId = leaderId;
      this.#emit("leader", { isLocal: false });
    }
    this.#responding();
    // A call the new owner has not taken goes to it again, with the same request id.
    for (const pending of this.#pending.values()) {
      if (pending.ackedBy !== leaderId) this.#send(pending);
    }
    if (this.#waiters.length) this.#post({ kind: "handover", reason: "keys", visible: !this.#page.hidden() });
  }

  // --- The end ------------------------------------------------------------------------

  #endError(): EngineError {
    return this.#ended && this.#ended !== "closed" ? STOP_ERRORS[this.#ended] : CLOSED;
  }

  async #stop(reason: StopReason | "closed"): Promise<void> {
    if (this.#ended) return;
    this.#ended = reason;
    this.stopAutoSync();
    const error = this.#endError();
    for (const pending of this.#pending.values()) {
      this.#timers.clearTimeout(pending.timer);
      pending.reject(error);
    }
    this.#pending.clear();
    for (const waiter of this.#waiters.splice(0)) {
      this.#timers.clearTimeout(waiter.timer);
      waiter.reject(error);
    }
    for (const unsubscribe of this.#unsubscribe.splice(0)) unsubscribe();
    if (reason !== "closed") this.#emit("stopped", { reason });
    await this.#owner.letGo(reason === "signed_out" ? "signOut" : "close");
    this.#channel.close();
    this.#accounts.close();
  }

  catalogChanged(): void {
    if (!this.#ended) this.#post({ kind: "catalogChanged" });
  }

  accessTokenRotated(token: string): void {
    if (this.#ended || !usableToken(token)) return;
    // A tab whose worker waits for the lock gives its engine the page's token when it opens it.
    if (this.#owner.owns) this.#owner.accessTokenRotated(token);
    else this.#post({ kind: "accessTokenRotated", token });
  }

  async signOut(): Promise<void> {
    if (this.#ended) return;
    this.#post({ kind: "signOut" });
    await this.#stop("signed_out");
  }

  close(): Promise<void> {
    return this.#stop("closed");
  }

  // --- The automatic cycle --------------------------------------------------------------

  startAutoSync(intervalMs: number, cycle = (client: EngineClient) => client.call("syncSpaces", [])): void {
    this.stopAutoSync();
    this.#auto = { intervalMs, cycle, timer: null };
    this.#scheduleAutoSync(0);
  }

  stopAutoSync(): void {
    this.#timers.clearTimeout(this.#auto?.timer);
    this.#auto = null;
  }

  /** Only the owner tab runs the cycle; a tab that becomes the owner starts it. */
  #scheduleAutoSync(delay: number): void {
    const auto = this.#auto;
    if (!auto || this.#ended || !this.#owner.serving) return;
    this.#timers.clearTimeout(auto.timer);
    auto.timer = this.#timers.setTimeout(async () => {
      if (this.#auto !== auto || !this.#owner.serving) return;
      try {
        await auto.cycle(this);
      } catch {
        // The cycle reports its own failures (`status`); the next one tries again.
      }
      if (this.#auto === auto) this.#scheduleAutoSync(auto.intervalMs);
    }, delay);
  }
}
