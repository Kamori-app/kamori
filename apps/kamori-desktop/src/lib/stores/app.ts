import { writable } from 'svelte/store';
import type { CloseBehavior, DashboardSnapshot, HeldEditView, SpaceState, UiError } from '../tauri';

export interface SessionState {
  /** Signed in: the session has its runner. */
  hasSession: boolean;
  serverRunning: boolean;
  bindAddr: string;
  collectionsTotal: number;
  syncedItemsTotal: number;
  /** The code of what stopped the last sync cycle; null while sync works. */
  syncProblem: string | null;
}

export const session = writable<SessionState>({
  hasSession: false,
  serverRunning: false,
  bindAddr: '127.0.0.1:8181',
  collectionsTotal: 0,
  syncedItemsTotal: 0,
  syncProblem: null,
});

/** The state of the window from what the desktop reports. */
export const sessionFromSnapshot = (snap: DashboardSnapshot): SessionState => ({
  hasSession: snap.signed_in,
  serverRunning: snap.server.running,
  bindAddr: snap.server.bind_addr,
  collectionsTotal: snap.collections_total,
  syncedItemsTotal: snap.synced_items_total,
  syncProblem: snap.sync_problem ?? null,
});

/** What the states screen last read. It starts empty each time the window starts. */
export const spaceStates = writable<SpaceState[]>([]);
export const heldEdits = writable<HeldEditView[]>([]);

export const loginNotice = writable<string>('');

/** What keeps Kamori from opening its local data: shown on the sign-in page until it is resolved. */
export const blockingError = writable<UiError | null>(null);

/** Codes about the local data or this window rather than about one request. */
export const blockingCodes: readonly string[] = [
  'cache_unreadable',
  'keychain_unavailable',
  'cache_unavailable',
  'already_running',
];

export interface BackendSettingsState {
  cloudBaseUrl: string;
}

const defaultBackendSettings: BackendSettingsState = {
  cloudBaseUrl: 'https://api.kamori.oddbench.org',
};

const backendStorageKey = 'kamori.desktop.backend-settings.v2';

const loadBackendSettings = (): BackendSettingsState => {
  if (typeof window === 'undefined') {
    return defaultBackendSettings;
  }

  const raw = window.localStorage.getItem(backendStorageKey);
  if (!raw) {
    return defaultBackendSettings;
  }

  try {
    const parsed = JSON.parse(raw) as Partial<BackendSettingsState>;
    return {
      cloudBaseUrl: parsed.cloudBaseUrl ?? defaultBackendSettings.cloudBaseUrl,
    };
  } catch {
    return defaultBackendSettings;
  }
};

export const backendSettings = writable<BackendSettingsState>(loadBackendSettings());

export const saveBackendSettings = (next: BackendSettingsState) => {
  backendSettings.set(next);
  if (typeof window !== 'undefined') {
    window.localStorage.setItem(backendStorageKey, JSON.stringify(next));
  }
};

export interface WindowPreferencesState {
  closeBehavior: CloseBehavior;
  showTrayIcon: boolean;
}

const defaultWindowPreferences: WindowPreferencesState = {
  closeBehavior: 'quit',
  showTrayIcon: false,
};

const windowPrefsStorageKey = 'kamori.desktop.window-preferences.v1';

const loadWindowPreferences = (): WindowPreferencesState => {
  if (typeof window === 'undefined') {
    return defaultWindowPreferences;
  }

  const raw = window.localStorage.getItem(windowPrefsStorageKey);
  if (!raw) {
    return defaultWindowPreferences;
  }

  try {
    const parsed = JSON.parse(raw) as Partial<WindowPreferencesState>;
    const closeBehavior =
      parsed.closeBehavior === 'hide' || parsed.closeBehavior === 'minimize'
        ? parsed.closeBehavior
        : 'quit';

    return {
      closeBehavior,
      showTrayIcon: parsed.showTrayIcon ?? defaultWindowPreferences.showTrayIcon,
    };
  } catch {
    return defaultWindowPreferences;
  }
};

export const windowPreferences = writable<WindowPreferencesState>(loadWindowPreferences());

export const saveWindowPreferences = (next: WindowPreferencesState) => {
  windowPreferences.set(next);
  if (typeof window !== 'undefined') {
    window.localStorage.setItem(windowPrefsStorageKey, JSON.stringify(next));
  }
};
