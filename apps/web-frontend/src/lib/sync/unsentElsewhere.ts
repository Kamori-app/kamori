// Edits this browser keeps for an API address the page no longer uses (W27). The
// account's scope hashes the API address with the username, so after the address
// changes (a build for another API, or the settings) the engine opens another
// scope, and the old scope's unsent edits stay where they are. The owner tab marks
// a scope, with the address, while its engine has unsent or stuck edits; at sign-in
// and unlock the page names the address of each mark that is this username's scope
// on that address. An address is kept only while edits wait for it: no list of the
// servers this browser used. Nothing here moves, sends, hides or deletes the edits.
import { accountScope } from "../accountScope";
import { normalizeCloudBaseUrl } from "../endpoint";

/** One key per account: its scope (a hash) follows the prefix. */
export const UNSENT_KEY_PREFIX = "kamori-web-engine:unsent:";

export const unsentKey = (scope: string): string => `${UNSENT_KEY_PREFIX}${scope}`;

/** The part of `localStorage` the marks live in. */
export interface UnsentStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** The part of `localStorage` the lookup uses: it lists the keys. */
export interface UnsentListing {
  readonly length: number;
  key(index: number): string | null;
  getItem(key: string): string | null;
}

const SCOPE_PATTERN = /^[0-9a-f]{64}$/;

const browserStorage = (): Storage | null => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    // Storage is blocked for this page.
    return null;
  }
};

/**
 * Marks `scope` while its engine has `count` unsent or stuck edits, and clears the
 * mark at none. The mark holds the API address they wait for, nothing of the edits.
 * Only the tab that owns the account's engine calls it, at each change of the statuses.
 */
export function recordUnsent(
  scope: string,
  origin: string,
  count: number,
  storage: UnsentStorage | null = browserStorage(),
): void {
  if (!storage || !SCOPE_PATTERN.test(scope)) return;
  try {
    if (count > 0) {
      const mark = JSON.stringify({ origin });
      if (storage.getItem(unsentKey(scope)) !== mark) storage.setItem(unsentKey(scope), mark);
    } else {
      storage.removeItem(unsentKey(scope));
    }
  } catch {
    // Storage is full or blocked: the address is not named later.
  }
}

/** Clears the mark of `scope`: its engine files are deleted, with every edit in them. */
export function clearUnsent(scope: string, storage: UnsentStorage | null = browserStorage()): void {
  try {
    storage?.removeItem(unsentKey(scope));
  } catch {
    // Storage is blocked: nothing was marked either.
  }
}

const normalized = (address: string): string | null => {
  try {
    return normalizeCloudBaseUrl(address);
  } catch {
    return null;
  }
};

export interface UnsentElsewhereOptions {
  storage?: UnsentListing | null;
  /** The account's scope on an address; {@link accountScope} by default. */
  scopeOf?: (cloudBaseUrl: string, username: string) => Promise<string>;
}

/** The marks in `storage`: each scope with the address it names, if it can be read. */
function marks(storage: UnsentListing): { scope: string; origin: string }[] {
  const found: { scope: string; origin: string }[] = [];
  for (let index = 0; index < storage.length; index++) {
    const key = storage.key(index);
    if (!key?.startsWith(UNSENT_KEY_PREFIX)) continue;
    const scope = key.slice(UNSENT_KEY_PREFIX.length);
    if (!SCOPE_PATTERN.test(scope)) continue;
    let value: unknown;
    try {
      value = JSON.parse(storage.getItem(key) ?? "null");
    } catch {
      continue;
    }
    const origin = normalized(String((value as { origin?: unknown } | null)?.origin ?? ""));
    if (origin) found.push({ scope, origin });
  }
  return found;
}

/** The most addresses named at once: one notice each. */
export const MAX_NAMED_ADDRESSES = 3;

/**
 * The API addresses, other than the current one, under which `username` has edits
 * left unsent in this browser: the addresses of the marks whose scope is that
 * username's scope on the address the mark names. At most
 * {@link MAX_NAMED_ADDRESSES} of them.
 */
export async function unsentElsewhere(
  username: string,
  currentBaseUrl: string,
  { storage = browserStorage(), scopeOf = accountScope }: UnsentElsewhereOptions = {},
): Promise<string[]> {
  if (!storage || !username.trim()) return [];
  const current = normalized(currentBaseUrl);
  let found: { scope: string; origin: string }[];
  try {
    found = marks(storage);
  } catch {
    // Storage is blocked: nothing can be named.
    return [];
  }
  const named: string[] = [];
  for (const { scope, origin } of found) {
    if (named.length === MAX_NAMED_ADDRESSES) break;
    if (origin === current || named.includes(origin)) continue;
    if ((await scopeOf(origin, username)) === scope) named.push(origin);
  }
  return named;
}
