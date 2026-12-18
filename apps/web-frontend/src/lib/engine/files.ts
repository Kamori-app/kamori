// The engine's files of an account: its cache in the origin's private file
// system (OPFS), in `kamori-web/<scope>/<generation>`, beside the file naming
// the current generation. Only an explicit "delete local data" removes them.
import { clearUnsent } from "../sync/unsentElsewhere";
import { engineChannelName } from "./protocol";

/** The engine's directory in OPFS (`ROOT` in the core's `web_api.rs`). */
export const ENGINE_ROOT = "kamori-web";
/** How long a removal waits for the tab that owns the engine to let go of its files. */
export const RELEASE_TIMEOUT_MS = 10_000;
/** A worker that has just ended may hold a file a moment longer. */
const REMOVE_ATTEMPTS = 30;
const REMOVE_RETRY_MS = 100;

const notFound = (error: unknown) => (error as DOMException | null)?.name === "NotFoundError";

/**
 * Removes `kamori-web/<scope>` with every generation in it; nothing to remove is no
 * error. Once the files are gone, so is the scope's mark of unsent edits (`clearUnsent`):
 * no edit is left for the page to name. A removal that fails keeps it.
 */
async function removeDirectory(storage: StorageManager, scope: string): Promise<void> {
  await removeScopeDirectory(storage, scope);
  clearUnsent(scope);
}

async function removeScopeDirectory(storage: StorageManager, scope: string): Promise<void> {
  let root: FileSystemDirectoryHandle;
  try {
    root = await (await storage.getDirectory()).getDirectoryHandle(ENGINE_ROOT);
  } catch (error) {
    if (notFound(error)) return;
    throw error;
  }
  for (let attempt = 1; ; attempt++) {
    try {
      await root.removeEntry(scope, { recursive: true });
      return;
    } catch (error) {
      if (notFound(error)) return;
      if (attempt >= REMOVE_ATTEMPTS) throw error;
      await new Promise((resolve) => setTimeout(resolve, REMOVE_RETRY_MS));
    }
  }
}

/** The error of a removal whose account's engine another tab still runs. */
export const ENGINE_IN_USE_MESSAGE = "another Kamori tab still uses this account's engine";

/**
 * Removes the account's engine files, for an explicit deletion. The caller stops
 * the account's engine first (`signOutEngine`): a worker that holds the files open
 * makes the removal fail. The removal runs only under the account's lock, which
 * the owner's worker holds while it lives, so it starts once that worker has
 * ended, and no tab opens the engine meanwhile. If the lock does not come within
 * {@link RELEASE_TIMEOUT_MS}, nothing is removed and the removal fails.
 */
export async function removeEngineFiles(scope: string): Promise<void> {
  const storage = globalThis.navigator?.storage;
  // Without OPFS the engine never ran here.
  if (!storage?.getDirectory) return;
  const locks = globalThis.navigator.locks;
  // Without Web Locks no engine runs either: its worker needs the lock.
  if (!locks) return removeDirectory(storage, scope);
  let entered = false;
  try {
    await locks.request(engineChannelName(scope), { signal: AbortSignal.timeout(RELEASE_TIMEOUT_MS) }, async () => {
      entered = true;
      await removeDirectory(storage, scope);
    });
  } catch (error) {
    const name = (error as DOMException | null)?.name;
    if (!entered && (name === "TimeoutError" || name === "AbortError")) throw new Error(ENGINE_IN_USE_MESSAGE);
    throw error;
  }
}

/**
 * Removes the account's engine files if no tab holds the account's lock now, and
 * if `stillPending` says so once the lock is held. Answers whether they are gone;
 * false leaves them for a later start. It never waits for the lock.
 */
export async function removeIdleEngineFiles(scope: string, stillPending: () => Promise<boolean>): Promise<boolean> {
  const storage = globalThis.navigator?.storage;
  if (!storage?.getDirectory) return true;
  const locks = globalThis.navigator.locks;
  if (!locks) return false;
  return locks.request(engineChannelName(scope), { ifAvailable: true }, async (lock) => {
    if (!lock || !(await stillPending())) return false;
    await removeDirectory(storage, scope);
    return true;
  });
}

// --- Files a removal left behind ----------------------------------------------------

/**
 * The `localStorage` key of the accounts whose engine files a removal could not
 * delete: a list of scopes (hashes), nothing else. The next start removes them.
 */
export const PENDING_REMOVALS_KEY = "kamori-web-engine:pending-removals";

/** The part of `localStorage` the pending removals use. */
export interface RemovalStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const SCOPE_PATTERN = /^[0-9a-f]{64}$/;

const browserStorage = (): RemovalStorage | null => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    // Storage is blocked for this page.
    return null;
  }
};

function pendingScopes(storage: RemovalStorage): string[] {
  let value: unknown;
  try {
    value = JSON.parse(storage.getItem(PENDING_REMOVALS_KEY) ?? "[]");
  } catch {
    return [];
  }
  return Array.isArray(value)
    ? [...new Set(value.filter((scope): scope is string => typeof scope === "string" && SCOPE_PATTERN.test(scope)))]
    : [];
}

function keepPendingScopes(storage: RemovalStorage, scopes: string[]): void {
  if (scopes.length === 0) storage.removeItem(PENDING_REMOVALS_KEY);
  else storage.setItem(PENDING_REMOVALS_KEY, JSON.stringify(scopes));
}

/** Records that `scope`'s engine files are still there, for a later start to remove. */
export function rememberPendingRemoval(scope: string, storage: RemovalStorage | null = browserStorage()): void {
  if (!storage) return;
  try {
    const scopes = pendingScopes(storage);
    if (!scopes.includes(scope)) keepPendingScopes(storage, [...scopes, scope]);
  } catch {
    // Storage is full or blocked: the files stay until the account's data is deleted again.
  }
}

/**
 * Forgets that `scope`'s files are pending: the account is signed in again, and
 * its engine uses them. Called where a sign-in or a registration names the scope.
 */
export function forgetPendingRemoval(scope: string, storage: RemovalStorage | null = browserStorage()): void {
  if (!storage) return;
  try {
    const scopes = pendingScopes(storage);
    if (scopes.includes(scope)) keepPendingScopes(storage, scopes.filter((pending) => pending !== scope));
  } catch {
    // Storage is blocked: nothing was recorded either.
  }
}

export interface RetryOptions {
  /** Removes a scope's files unless its lock is taken or it is no longer pending; answers whether they are gone. */
  remove?: (scope: string, stillPending: () => Promise<boolean>) => Promise<boolean>;
  storage?: RemovalStorage | null;
  /** Whether `scope` is the account of this page's session or unlocked vault: its files are left alone. */
  inUse?: (scope: string) => Promise<boolean>;
}

/**
 * Removes the engine files that a deletion left behind, one account after another,
 * and forgets each one it removed. A scope in use here, one signed in again, or one
 * whose lock another tab holds stays for a later start. Nothing waits for it.
 */
export async function retryPendingRemovals({
  remove = removeIdleEngineFiles,
  storage = browserStorage(),
  inUse = async () => false,
}: RetryOptions = {}): Promise<void> {
  if (!storage) return;
  let scopes: string[];
  try {
    scopes = pendingScopes(storage);
    // Drop what is not a list of scopes.
    keepPendingScopes(storage, scopes);
  } catch {
    return;
  }
  // Checked again under the lock: a sign-in may have come meanwhile.
  const stillPending = (scope: string) => async () =>
    !(await inUse(scope)) && pendingScopes(storage).includes(scope);
  for (const scope of scopes) {
    let removed: boolean;
    try {
      if (await inUse(scope)) continue;
      removed = await remove(scope, stillPending(scope));
    } catch {
      continue;
    }
    if (!removed) continue;
    try {
      keepPendingScopes(storage, pendingScopes(storage).filter((pending) => pending !== scope));
    } catch {
      return;
    }
  }
}
