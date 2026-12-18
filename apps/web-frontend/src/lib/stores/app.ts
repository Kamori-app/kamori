import { browser } from "$app/env";
import { writable } from "svelte/store";
// One source for the build's API, which the engine worker also checks against.
import { configuredCloudBaseUrl, storedCloudBaseUrl } from "#lib/engine/apiOrigin.ts";

/** In-memory encrypted-space descriptor hydrated from the vault/cloud. */
export interface SpaceEntry {
  id: string;
  name: string;
  keyAvailable: boolean;
  keyEpoch: number;
  role: "owner" | "editor" | "reader";
  syncedItems: number;
  /**
   * A member was removed without copies of the items (the `unsnapshotted` marker of
   * the space's metadata): devices connected later do not see the older items yet.
   * Names why: the server had no room, or the space was too large for one key change.
   */
  unsnapshotted?: "no_room" | "too_large" | null;
}

/**
 * Root web app state.
 *
 * Security note:
 * Access and TOTP-continuation tokens are memory-only and must never be persisted.
 * Refresh token is cookie-bound (`HttpOnly`) and not stored in app state.
 */
export interface AppState {
  cloudBaseUrl: string;
  currentUsername: string;
  accessToken: string | null;
  totpContinuationToken: string | null;
  collections: SpaceEntry[];
  syncedItemsTotal: number;
  lastSyncedSeq: number;
}

const STORAGE_KEY = "kamori.web-frontend.app-state.v1";


const defaultState: AppState = {
  cloudBaseUrl: configuredCloudBaseUrl,
  currentUsername: "",
  accessToken: null,
  totpContinuationToken: null,
  collections: [],
  syncedItemsTotal: 0,
  lastSyncedSeq: 0,
};

/**
 * Loads the sole persisted connection preference from browser storage.
 */
const loadPersistedState = (): AppState => {
  if (!browser) {
    return defaultState;
  }

  const raw = window.localStorage.getItem(STORAGE_KEY);
  if (!raw) {
    return defaultState;
  }

  try {
    const parsed = JSON.parse(raw) as Partial<AppState>;
    return {
      ...defaultState,
      cloudBaseUrl: storedCloudBaseUrl(parsed.cloudBaseUrl),
    };
  } catch {
    return defaultState;
  }
};

export const appState = writable<AppState>(loadPersistedState());

if (browser) {
  // Account identity, decrypted collection metadata, cursors, counters, and
  // auth state stay memory-only. The encrypted vault remains in IndexedDB.
  appState.subscribe((state) => {
    window.localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ cloudBaseUrl: state.cloudBaseUrl }),
    );
  });
}
