// That an account's cache was set aside on this device, until the user dismisses
// it. The owner tab writes it when it sets the cache aside; every tab of the
// account reads it when its workspace starts and hears of it through `storage`
// events, so the notice is in every tab and outlives a reload.

/** The part of `localStorage` the record lives in. */
export interface SetAsideStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** One key per account: its scope (a hash, never an address) follows the prefix. */
export const SET_ASIDE_KEY_PREFIX = "kamori-web-engine:set-aside:";

export const setAsideKey = (scope: string): string => `${SET_ASIDE_KEY_PREFIX}${scope}`;

/** The generation the engine moved to, and when. Nothing of the data. */
export interface SetAsideRecord {
  generation: string;
  at: number;
}

const browserStorage = (): SetAsideStorage | null => {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    // Storage is blocked for this page.
    return null;
  }
};

/** Records that the account's cache was set aside and the engine moved to `generation`. */
export function recordSetAside(
  scope: string,
  generation: string,
  storage: SetAsideStorage | null = browserStorage(),
  now: number = Date.now(),
): SetAsideRecord {
  const record: SetAsideRecord = { generation, at: now };
  try {
    storage?.setItem(setAsideKey(scope), JSON.stringify(record));
  } catch {
    // Storage is full or blocked: this tab still shows it until it reloads.
  }
  return record;
}

/** The account's set-aside that the user has not dismissed yet, if there is one. */
export function setAsideRecord(scope: string, storage: SetAsideStorage | null = browserStorage()): SetAsideRecord | null {
  let stored: string | null = null;
  try {
    stored = storage?.getItem(setAsideKey(scope)) ?? null;
  } catch {
    return null;
  }
  if (!stored) return null;
  try {
    const parsed = JSON.parse(stored) as Partial<SetAsideRecord>;
    return {
      generation: typeof parsed.generation === "string" ? parsed.generation : "",
      at: typeof parsed.at === "number" ? parsed.at : 0,
    };
  } catch {
    // An unreadable record still says that a cache was set aside.
    return { generation: "", at: 0 };
  }
}

/** The user has read it: no tab of the account shows it again. */
export function dismissSetAside(scope: string, storage: SetAsideStorage | null = browserStorage()): void {
  try {
    storage?.removeItem(setAsideKey(scope));
  } catch {
    // Storage is blocked: nothing was kept either.
  }
}
