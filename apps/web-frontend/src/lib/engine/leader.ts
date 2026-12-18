// The engine as one tab owns it. The tab's engine worker waits for the
// account's lock and holds it while it lives. Once it has the lock, the tab
// opens the engine and registers the keys of its own catalog (`bootstrap`),
// and only then serves calls: its own and those of the other tabs.
import type {
  AccessTokenAnswer,
  EngineError,
  EngineEvents,
  EngineMethod,
  EngineMethods,
  PageMessage,
  SpaceStatus,
  SpaceSyncReport,
  WorkerMessage,
} from "./protocol";
import { answerEngineTokenRequests } from "./tokens";

/** The part of a Worker the owner uses. */
export interface EngineWorker {
  postMessage(message: PageMessage): void;
  addEventListener(type: "message", listener: (event: MessageEvent<WorkerMessage>) => void): void;
  addEventListener(type: "error", listener: (event: Event) => void): void;
  terminate(): void;
}

/** The engine in this tab's own worker. */
export interface LocalEngine {
  call<M extends EngineMethod>(method: M, args: EngineMethods[M]["args"]): Promise<EngineMethods[M]["result"]>;
}

/**
 * A call this tab could not finish because it let go of the engine (it was
 * closed, frozen or handed over). Its caller sends it to the next owner.
 */
export class Interrupted extends Error {
  constructor() {
    super("this tab let go of the engine");
  }
}

export interface Timers {
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  now(): number;
}

export const browserTimers: Timers = {
  setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
  now: () => Date.now(),
};

/** After a failed bootstrap, calls get its error; the next call after this long tries again. */
export const BOOTSTRAP_RETRY_MS = 5_000;
/** How long a closing engine may take before its worker is ended anyway. */
export const CLOSE_TIMEOUT_MS = 3_000;
/** Traps within this window count towards a longer wait before the next engine. */
const TRAP_WINDOW_MS = 60_000;
const RESTART_DELAYS_MS = [0, 1_000, 5_000, 30_000];

/** Calls that change items, and the space they change (their first argument). */
const WRITES = new Set<EngineMethod>(["upsertItem", "deleteItem", "restoreItem", "discardBlockedEdit", "releaseBlockedEdits"]);
/** Calls that may change spaces' statuses without changing items. */
const STATUS_CHANGES = new Set<EngineMethod>([
  "registerSpaceKey",
  "unregisterSpaceKey",
  "rememberSpaces",
  "registerRememberedSpaces",
  "holdEditsOfMissingSpaces",
]);

export interface OwnerOptions {
  scope: string;
  /** The account's lock, which the worker takes. */
  lock: string;
  createWorker(): EngineWorker;
  bootstrap(engine: LocalEngine): Promise<void>;
  accessTokens(rejected: string | null): Promise<AccessTokenAnswer>;
  /** This tab's worker took the lock: its engine bootstraps, and calls made here wait for it. */
  onOwning(): void;
  /**
   * This tab has bootstrapped the engine and serves (true), or has let go of it
   * (false). True comes again after each later bootstrap, such as a retry.
   */
  onLeading(leading: boolean): void;
  onEvent<E extends "changed" | "status">(event: E, data: EngineEvents[E]): void;
  /**
   * The engine's unsent and stuck edits (pending, blocked and waiting for keys), at
   * each change of the statuses this tab reads as the owner. Only the owner calls it.
   */
  onUnsent?(count: number): void;
  timers: Timers;
}

type State = "off" | "waiting" | "bootstrapping" | "serving" | "failed" | "closing";

type Reply = { resolve(value: unknown): void; reject(error: unknown): void };

const asEngineError = (error: unknown): EngineError =>
  typeof error === "object" && error !== null && typeof (error as EngineError).code === "string"
    ? (error as EngineError)
    : { code: "internal", message: error instanceof Error ? error.message : String(error) };

export class EngineOwner {
  readonly #options: OwnerOptions;
  #state: State = "off";
  #worker: EngineWorker | null = null;
  /** Each worker gets a new one: the answers of an ended worker are not taken. */
  #generation = 0;
  #replies = new Map<number, Reply>();
  #nextId = 1;
  /** Settles when the bootstrap of this generation has ended, either way. */
  #bootstrapped: Promise<void> = Promise.resolve();
  #failure: { error: EngineError; at: number } | null = null;
  #announced = false;
  #traps: number[] = [];
  #restart: unknown = null;
  #statuses: string | null = null;
  #statusRefresh: { again: boolean } | null = null;
  #closing: Promise<void> = Promise.resolve();

  constructor(options: OwnerOptions) {
    this.#options = options;
  }

  /** Whether this tab's worker holds the lock, whatever its engine's state. */
  get owns(): boolean {
    return this.#state === "bootstrapping" || this.#state === "serving" || this.#state === "failed";
  }

  /** Whether this tab has bootstrapped the engine and serves calls. */
  get serving(): boolean {
    return this.#state === "serving" || this.#state === "failed";
  }

  /**
   * Whether the engine's bootstrap succeeded and none runs again now: calls go
   * straight to it. Not after a failed bootstrap, which a call may retry.
   */
  get ready(): boolean {
    return this.#state === "serving";
  }

  /** Starts a worker that waits for the account's lock, unless one is there. */
  start(): void {
    if (this.#worker || this.#state === "closing") return;
    this.#options.timers.clearTimeout(this.#restart);
    this.#restart = null;
    const generation = ++this.#generation;
    const worker = this.#options.createWorker();
    this.#worker = worker;
    this.#state = "waiting";
    worker.addEventListener("message", (event) => {
      if (generation === this.#generation) this.#receive(event.data);
    });
    // An error the worker could not handle (not a trap: the worker answers
    // those itself), such as an engine module that failed to load.
    worker.addEventListener("error", () => {
      if (generation === this.#generation) this.#trapped();
    });
    answerEngineTokenRequests(worker, (rejected) => this.#options.accessTokens(rejected));
    worker.postMessage({ type: "lead", lock: this.#options.lock });
  }

  /**
   * Gives this tab's worker the token of a refreshed session; no answer comes. A worker
   * whose engine is opening gives it to the engine once it is open.
   */
  accessTokenRotated(token: string): void {
    this.#worker?.postMessage({ type: "accessTokenRotated", token });
  }

  #receive(message: WorkerMessage | undefined): void {
    if (message?.type === "reply") {
      const reply = this.#replies.get(message.id);
      if (!reply) return;
      this.#replies.delete(message.id);
      if (message.ok) reply.resolve(message.value);
      else reply.reject(message.error);
    } else if (message?.type === "leading" && this.#state === "waiting") {
      this.#bootstrap();
      this.#options.onOwning();
    } else if (message?.type === "trapped") {
      this.#trapped();
    }
  }

  #bootstrap(): void {
    const generation = this.#generation;
    this.#state = "bootstrapping";
    this.#failure = null;
    // The tab may let go of the engine while it bootstraps.
    const current = () => generation === this.#generation && this.#state === "bootstrapping";
    this.#bootstrapped = (async () => {
      try {
        await this.#options.bootstrap(this.#local(generation));
        if (!current()) return;
        this.#state = "serving";
      } catch (error) {
        if (!current()) return;
        // The tab keeps the lock, so that the tabs do not pass a failing engine
        // around; calls get the error until one tries again.
        this.#state = "failed";
        this.#failure = { error: asEngineError(error), at: this.#options.timers.now() };
        await this.#send("close", [], generation).catch(() => {});
        if (generation !== this.#generation || this.#state !== "failed") return;
      }
      // Also after a retry: the calls and the cycle that came meanwhile go on.
      this.#announced = true;
      this.#options.onLeading(true);
      if (this.#state === "serving") this.#refreshStatuses();
    })();
  }

  /** The engine as the bootstrap uses it: only for this account. */
  #local(generation: number): LocalEngine {
    return {
      call: (method, args) => {
        if (method === "open" || method === "setAsideUnreadable") {
          const scope = (args[0] as { scope?: unknown } | undefined)?.scope;
          if (scope !== this.#options.scope) {
            const refused: EngineError = { code: "account_changed", message: "this engine serves another account" };
            return Promise.reject(refused);
          }
        }
        return this.#send(method, args, generation) as never;
      },
    };
  }

  #send(method: EngineMethod, args: readonly unknown[], generation = this.#generation): Promise<unknown> {
    const worker = this.#worker;
    if (!worker || generation !== this.#generation) return Promise.reject(new Interrupted());
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
      this.#replies.set(id, { resolve, reject });
      worker.postMessage({ type: "call", id, method, args: args as never });
    });
  }

  /**
   * Serves a call once the engine is bootstrapped. Calls run side by side: none
   * waits for another, so no save waits for a sync's network.
   * Throws {@link Interrupted} if this tab does not own the engine, or lets go of it meanwhile.
   */
  async serve<M extends EngineMethod>(method: M, args: EngineMethods[M]["args"]): Promise<EngineMethods[M]["result"]> {
    for (;;) {
      if (!this.owns) throw new Interrupted();
      const generation = this.#generation;
      await this.#bootstrapped;
      if (generation !== this.#generation || !this.owns) throw new Interrupted();
      if (this.#state === "failed") {
        if (this.#options.timers.now() - this.#failure!.at < BOOTSTRAP_RETRY_MS) throw this.#failure!.error;
        this.#bootstrap();
        continue;
      }
      if (this.#state === "bootstrapping") continue;
      break;
    }
    const value = await this.#send(method, args);
    this.#after(method, args, value);
    return value as EngineMethods[M]["result"];
  }

  #after(method: EngineMethod, args: readonly unknown[], value: unknown): void {
    if (WRITES.has(method)) {
      this.#options.onEvent("changed", { spaceIds: [args[0] as string] });
      this.#refreshStatuses();
    } else if (method === "syncSpace") {
      if ((value as SpaceSyncReport).applied !== "0") this.#options.onEvent("changed", { spaceIds: [args[0] as string] });
      this.#refreshStatuses();
    } else if (method === "syncSpaces" || method === "sendPending") {
      const reports = Object.entries(value as Record<string, SpaceSyncReport>);
      // `applied` is a decimal string: "0" is the only count of none.
      const spaceIds = reports.filter(([, report]) => report.applied !== "0").map(([spaceId]) => spaceId);
      if (spaceIds.length) this.#options.onEvent("changed", { spaceIds });
      this.#refreshStatuses();
    } else if (STATUS_CHANGES.has(method)) {
      this.#refreshStatuses();
    }
  }

  /** Reads the statuses again and tells the tabs if they changed; one read at a time. */
  #refreshStatuses(): void {
    if (this.#statusRefresh) {
      this.#statusRefresh.again = true;
      return;
    }
    const refresh = { again: false };
    this.#statusRefresh = refresh;
    void (async () => {
      do {
        refresh.again = false;
        try {
          const statuses = (await this.#send("spaceStatuses", [])) as SpaceStatus[];
          const seen = JSON.stringify(statuses);
          if (seen !== this.#statuses) {
            this.#statuses = seen;
            this.#options.onEvent("status", { statuses });
            this.#countUnsent(statuses);
          }
        } catch {
          // The engine went away or is closed; its next owner reads them.
        }
      } while (refresh.again && this.serving);
      this.#statusRefresh = null;
    })();
  }

  #countUnsent(statuses: SpaceStatus[]): void {
    const count = statuses.reduce((sum, status) => sum + status.pending + status.blocked + status.waitingForKeys, 0);
    try {
      this.#options.onUnsent?.(count);
    } catch (error) {
      reportError(error);
    }
  }

  /** The engine trapped, or its worker failed: a new worker, after a wait that grows with repeats. */
  #trapped(): void {
    const now = this.#options.timers.now();
    this.#traps = [...this.#traps.filter((at) => now - at < TRAP_WINDOW_MS), now];
    // A tab that is letting go of the engine does not take it again.
    const closing = this.#state === "closing";
    // The worker has answered its calls under way; anything left gets the same answer.
    this.end({ code: "engine_restarted", message: "the engine stopped on an internal fault; call again" });
    if (closing) return;
    const delay = RESTART_DELAYS_MS[Math.min(this.#traps.length - 1, RESTART_DELAYS_MS.length - 1)];
    this.#restart = this.#options.timers.setTimeout(() => {
      this.#restart = null;
      this.start();
    }, delay);
  }

  /**
   * Ends the worker at once, as a closed tab does: the lock goes free and SQLite
   * rolls back what was unfinished. Calls under way get `error`, or
   * {@link Interrupted} so that their callers send them to the next owner.
   */
  end(error?: EngineError): void {
    const wasLeading = this.#announced;
    this.#generation += 1;
    this.#worker?.terminate();
    this.#worker = null;
    this.#state = "off";
    this.#announced = false;
    this.#failure = null;
    this.#statuses = null;
    this.#options.timers.clearTimeout(this.#restart);
    this.#restart = null;
    const replies = [...this.#replies.values()];
    this.#replies.clear();
    for (const reply of replies) reply.reject(error ?? new Interrupted());
    if (wasLeading) this.#options.onLeading(false);
  }

  /**
   * Lets go of the engine: closes it (`close`) or signs it out (`signOut`),
   * waiting for the calls under way for up to {@link CLOSE_TIMEOUT_MS}, then
   * ends the worker. Calls that arrive meanwhile are {@link Interrupted}.
   */
  letGo(how: "close" | "signOut"): Promise<void> {
    if (this.#state === "closing") return this.#closing;
    if (!this.owns) {
      this.end();
      return Promise.resolve();
    }
    this.#closing = this.#close(how);
    return this.#closing;
  }

  async #close(how: "close" | "signOut"): Promise<void> {
    const generation = this.#generation;
    this.#state = "closing";
    let timer: unknown = null;
    const timeout = new Promise<void>((resolve) => {
      timer = this.#options.timers.setTimeout(resolve, CLOSE_TIMEOUT_MS);
    });
    await Promise.race([this.#send(how, [], generation).catch(() => {}), timeout]);
    this.#options.timers.clearTimeout(timer);
    if (generation !== this.#generation) return;
    this.#state = "off";
    this.end();
  }
}
