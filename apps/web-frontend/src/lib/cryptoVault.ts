import { browser } from "$app/env";
import { decode, encode } from "@msgpack/msgpack";
import { get } from "svelte/store";

import { accountScope } from "#lib/accountScope.ts";
import { announceSignOut, RELOAD_TEXT, VaultSupersededError } from "#lib/engine/client.ts";
import { rememberPendingRemoval, removeEngineFiles } from "#lib/engine/files.ts";
import { locale } from "#lib/i18n.ts";
import {
  decryptVaultBytes,
  encryptVaultBytes,
  generateWebDeviceIdentity,
  type WebDeviceIdentity,
} from "#lib/opaqueClient.ts";
import { dismissNotification, notify } from "#lib/stores/notifications.ts";
import { signOutEngine } from "#lib/sync/engineSession.ts";
import { dismissSetAside } from "#lib/sync/setAside.ts";

const DATABASE_NAME = "kamori-web-vault";
const DATABASE_VERSION = 8;
const DEVICE_STORE = "devices";
const SPACE_KEY_STORE = "space-keys";
const LOCAL_UNLOCK_STORE = "local-unlock";
/**
 * The stores of the TypeScript sync engine, which version 8 deletes: the engine's
 * cache in OPFS holds the account's data now. There is no migration (no real data
 * before the release).
 */
const REMOVED_STORES = ["outbox", "pim-state", "quarantine", "meta"];

/** What a tab shows while a tab of an older Kamori keeps the vault open at its version. */
export const OLD_TAB_TEXT = {
  en: "Kamori is open in another tab with an older version. Reload that tab to continue.",
  ru: "Kamori открыт в другой вкладке в старой версии. Перезагрузите ту вкладку, чтобы продолжить.",
} as const;

interface StoredDevice {
  deviceId: string;
  encryptedIdentity: Uint8Array;
}

interface StoredLocalUnlock {
  key: CryptoKey;
  nonce: ArrayBuffer;
  ciphertext: ArrayBuffer;
}

let activeAccountScope = "";
let activeMasterKey: Uint8Array | null = null;
let activeDevice: { deviceId: string; identity: WebDeviceIdentity } | null = null;

const DATA_RECOVERY_VERIFIER_DOMAIN = new TextEncoder().encode(
  "kamori.client.data-recovery-verifier.v1\0",
);

const legacyAccountScope = (cloudBaseUrl: string, username: string): string =>
  JSON.stringify([
    cloudBaseUrl.trim().toLowerCase(),
    username.trim().toLowerCase(),
  ]);

export { accountScope };

/** Derives the non-decryption credential used to authorize data-kit recovery. */
export const deriveDataRecoveryVerifier = async (
  masterKey: Uint8Array,
): Promise<Uint8Array> => {
  if (masterKey.length !== 32) {
    throw new Error("Account master key is invalid.");
  }
  const input = new Uint8Array(
    DATA_RECOVERY_VERIFIER_DOMAIN.length + masterKey.length,
  );
  input.set(DATA_RECOVERY_VERIFIER_DOMAIN);
  input.set(masterKey, DATA_RECOVERY_VERIFIER_DOMAIN.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input));
};

/** The notice of an upgrade that a tab of an older version blocks, while it does. */
let blockedNotice: string | null = null;
/** Whether this page has said that a newer Kamori took the vault and it must reload. */
let reloadAsked = false;

const dismissBlockedNotice = () => {
  if (blockedNotice) {
    dismissNotification(blockedNotice);
    blockedNotice = null;
  }
};

/**
 * A newer Kamori in another tab has upgraded the vault: this page's code no longer
 * fits it, so it asks once, and for good, to be reloaded.
 */
const askToReload = () => {
  if (reloadAsked) return;
  reloadAsked = true;
  notify(RELOAD_TEXT[get(locale)], { kind: "error", source: "Kamori", persistent: true });
};

/** A vault failure as the caller sees it: once a newer Kamori took the vault, it is that. */
const vaultFailure = (error: unknown): unknown => (reloadAsked ? new VaultSupersededError({ cause: error }) : error);

/**
 * One request to the vault's database, whose failure is {@link vaultFailure}. Only the
 * database's own failures: a lock or account change (`requireCurrent`) stays what it is.
 */
const vaultRequest = <T>(request: Promise<T>): Promise<T> =>
  request.catch((error: unknown) => {
    throw vaultFailure(error);
  });

const openDatabase = (): Promise<IDBDatabase> => {
  if (!browser || !window.indexedDB) {
    return Promise.reject(new Error("Encrypted browser storage is unavailable."));
  }
  return new Promise((resolve, reject) => {
    const request = window.indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    request.onupgradeneeded = (event) => {
      const database = request.result;
      if (!database.objectStoreNames.contains(DEVICE_STORE)) {
        database.createObjectStore(DEVICE_STORE);
      }
      if (!database.objectStoreNames.contains(SPACE_KEY_STORE)) {
        database.createObjectStore(SPACE_KEY_STORE);
      }
      if (!database.objectStoreNames.contains(LOCAL_UNLOCK_STORE)) {
        database.createObjectStore(LOCAL_UNLOCK_STORE);
      }
      for (const name of REMOVED_STORES) {
        if (database.objectStoreNames.contains(name)) database.deleteObjectStore(name);
      }
      // Earlier builds persisted local unlock material automatically after a
      // password login. Revoke that implicit grant; v7+ only stores it after
      // explicit user consent.
      if ((event as IDBVersionChangeEvent).oldVersion < 7) {
        request.transaction?.objectStore(LOCAL_UNLOCK_STORE).clear();
      }
    };
    // A tab of an older version holds the vault open and does not let go: the
    // upgrade waits for it, and the page says to reload that tab.
    request.onblocked = () => {
      blockedNotice ??= notify(OLD_TAB_TEXT[get(locale)], {
        kind: "warning",
        source: "Kamori",
        persistent: true,
      });
    };
    request.onsuccess = () => {
      dismissBlockedNotice();
      const database = request.result;
      // A newer version upgrades the vault: this connection does not block it,
      // and this page is now the old tab, which asks to be reloaded.
      database.onversionchange = () => {
        database.close();
        askToReload();
      };
      resolve(database);
    };
    request.onerror = () => {
      dismissBlockedNotice();
      // The vault is at a newer version than this page's code.
      if (request.error?.name === "VersionError") askToReload();
      reject(vaultFailure(request.error ?? new Error("Failed to open encrypted storage.")));
    };
  });
};

const readValue = async <T>(storeName: string, key: string, requireCurrent = () => {}): Promise<T | undefined> => {
  const database = await openDatabase();
  try {
    requireCurrent();
    const value = await vaultRequest(new Promise<T | undefined>((resolve, reject) => {
      const request = database.transaction(storeName, "readonly").objectStore(storeName).get(key);
      request.onsuccess = () => resolve(request.result as T | undefined);
      request.onerror = () => reject(request.error ?? new Error("Encrypted storage read failed."));
    }));
    requireCurrent();
    return value;
  } finally {
    database.close();
  }
};

const writeValue = async (storeName: string, key: string, value: unknown, requireCurrent = () => {}): Promise<void> => {
  const database = await openDatabase();
  try {
    requireCurrent();
    await vaultRequest(new Promise<void>((resolve, reject) => {
      const transaction = database.transaction(storeName, "readwrite");
      transaction.objectStore(storeName).put(value, key);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error ?? new Error("Encrypted storage write failed."));
      transaction.onabort = () => reject(transaction.error ?? new Error("Encrypted storage write aborted."));
    }));
    requireCurrent();
  } finally {
    database.close();
  }
};

const deleteValue = async (storeName: string, key: string, requireCurrent = () => {}): Promise<void> => {
  const database = await openDatabase();
  try {
    requireCurrent();
    await vaultRequest(new Promise<void>((resolve, reject) => {
      const transaction = database.transaction(storeName, "readwrite");
      transaction.objectStore(storeName).delete(key);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error ?? new Error("Encrypted storage delete failed."));
      transaction.onabort = () => reject(transaction.error ?? new Error("Encrypted storage delete aborted."));
    }));
    requireCurrent();
  } finally {
    database.close();
  }
};

/**
 * Re-keys pre-v7 IndexedDB records whose keys exposed the normalized username.
 * Values remain encrypted; the migration only replaces lookup keys.
 */
const migrateLegacyAccountScope = async (
  legacyScope: string,
  nextScope: string,
): Promise<void> => {
  if (legacyScope === nextScope) return;
  const database = await openDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const stores = [DEVICE_STORE, SPACE_KEY_STORE, LOCAL_UNLOCK_STORE];
      const transaction = database.transaction(stores, "readwrite");

      for (const storeName of [DEVICE_STORE, LOCAL_UNLOCK_STORE]) {
        const store = transaction.objectStore(storeName);
        const request = store.get(legacyScope);
        request.onsuccess = () => {
          if (request.result !== undefined) {
            store.put(request.result, nextScope);
            store.delete(legacyScope);
          }
        };
      }

      const store = transaction.objectStore(SPACE_KEY_STORE);
      const cursorRequest = store.openCursor();
      cursorRequest.onsuccess = () => {
        const cursor = cursorRequest.result;
        if (!cursor) return;
        if (
          typeof cursor.key === "string" &&
          cursor.key.startsWith(`${legacyScope}:`)
        ) {
          const suffix = cursor.key.slice(legacyScope.length);
          store.put(cursor.value, `${nextScope}${suffix}`);
          cursor.delete();
        }
        cursor.continue();
      };

      transaction.oncomplete = () => resolve();
      transaction.onerror = () =>
        reject(transaction.error ?? new Error("Browser storage privacy migration failed."));
      transaction.onabort = () =>
        reject(transaction.error ?? new Error("Browser storage privacy migration aborted."));
    });
  } finally {
    database.close();
  }
};

const requireMasterKey = (): Uint8Array => {
  if (!activeMasterKey || !activeAccountScope) {
    throw new Error("Unlock the encrypted vault first.");
  }
  return activeMasterKey;
};

/** Captures this unlock lifetime, including same-account lock/reopen changes. */
export const captureWebVaultLifetime = (): (() => boolean) => {
  const masterKey = requireMasterKey();
  const scope = activeAccountScope;
  return () => activeMasterKey === masterKey && activeAccountScope === scope;
};

/** The account scope of the unlocked vault, or an empty string while it is locked. */
export const activeWebVaultScope = (): string => (activeMasterKey ? activeAccountScope : "");

/** Keep lookup scope and key paired across encryption and database awaits. */
const captureVaultAccess = () => {
  const masterKey = requireMasterKey();
  const scope = activeAccountScope;
  const isCurrent = captureWebVaultLifetime();
  const requireCurrent = () => {
    if (!isCurrent()) throw new Error("The encrypted vault changed. Unlock it and try again.");
  };
  return { masterKey, scope, requireCurrent };
};

const normalizeIdentity = (value: unknown): WebDeviceIdentity => {
  const identity = value as WebDeviceIdentity;
  for (const field of [
    identity.signing_private_key,
    identity.signing_public_key,
    identity.hpke_private_key,
    identity.hpke_public_key,
  ]) {
    if (!(field instanceof Uint8Array) || field.length !== 32) {
      throw new Error("Stored device identity is invalid.");
    }
  }
  return identity;
};

const activateWebVault = async (
  cloudBaseUrl: string,
  username: string,
  masterKey: Uint8Array,
): Promise<void> => {
  if (masterKey.length !== 32) {
    throw new Error("Account master key is invalid.");
  }
  const scope = await accountScope(cloudBaseUrl, username);
  await migrateLegacyAccountScope(
    legacyAccountScope(cloudBaseUrl, username),
    scope,
  );
  activeMasterKey?.fill(0);
  activeAccountScope = scope;
  activeMasterKey = new Uint8Array(masterKey);
  activeDevice = null;
};

/** Unlocks account data without trusting device credentials revoked by recovery. */
export const unlockWebVaultForRecovery = async (
  cloudBaseUrl: string,
  username: string,
  masterKey: Uint8Array,
): Promise<void> => activateWebVault(cloudBaseUrl, username, masterKey);

export const unlockOrCreateWebVault = async (
  cloudBaseUrl: string,
  username: string,
  masterKey: Uint8Array,
): Promise<{ deviceId: string; identity: WebDeviceIdentity }> => {
  await activateWebVault(cloudBaseUrl, username, masterKey);
  const activeKey = requireMasterKey();

  const stored = await readValue<StoredDevice>(DEVICE_STORE, activeAccountScope);
  if (stored) {
    const plaintext = await decryptVaultBytes(activeKey, stored.encryptedIdentity);
    activeDevice = {
      deviceId: stored.deviceId,
      identity: normalizeIdentity(decode(plaintext)),
    };
    return activeDevice;
  }

  const identity = await generateWebDeviceIdentity();
  const deviceId = crypto.randomUUID();
  const encryptedIdentity = await encryptVaultBytes(activeKey, encode(identity));
  await writeValue(
    DEVICE_STORE,
    activeAccountScope,
    { deviceId, encryptedIdentity } satisfies StoredDevice,
  );
  activeDevice = { deviceId, identity };
  return activeDevice;
};

export const getActiveWebDevice = (): { deviceId: string; identity: WebDeviceIdentity } => {
  if (!activeDevice) {
    throw new Error("Unlock the encrypted device identity first.");
  }
  return activeDevice;
};

/**
 * Gives a short-lived copy of the unlocked account master key to one operation
 * and clears that copy even if the operation fails.
 */
export const withActiveMasterKey = async <T>(
  operation: (masterKey: Uint8Array) => Promise<T> | T,
): Promise<T> => {
  const { requireCurrent } = captureVaultAccess();
  const masterKey = new Uint8Array(requireMasterKey());
  try {
    const result = await operation(masterKey);
    requireCurrent();
    return result;
  } finally {
    masterKey.fill(0);
  }
};

/**
 * Remembers the master key for local browser unlock under a non-extractable
 * WebCrypto key. This is an at-rest browser-storage control, not hardware
 * binding: same-origin script running in this profile can request decryption.
 */
export const rememberMasterKeyForLocalUnlock = async (
  cloudBaseUrl: string,
  username: string,
  masterKey: Uint8Array,
): Promise<void> => {
  if (masterKey.length !== 32) {
    throw new Error("Account master key is invalid.");
  }
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    key,
    new Uint8Array(masterKey),
  );
  await writeValue(LOCAL_UNLOCK_STORE, await accountScope(cloudBaseUrl, username), {
    key,
    nonce: nonce.buffer as ArrayBuffer,
    ciphertext,
  } satisfies StoredLocalUnlock);
};

export const unlockWebVaultFromLocalUnlock = async (
  cloudBaseUrl: string,
  username: string,
): Promise<{ deviceId: string; identity: WebDeviceIdentity } | null> => {
  const stored = await readValue<StoredLocalUnlock>(
    LOCAL_UNLOCK_STORE,
    await accountScope(cloudBaseUrl, username),
  );
  if (!stored) {
    return null;
  }
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: stored.nonce },
      stored.key,
      stored.ciphertext,
    );
  } catch {
    throw new Error("This browser's local unlock record is damaged.");
  }
  const masterKey = new Uint8Array(plaintext);
  try {
    return await unlockOrCreateWebVault(cloudBaseUrl, username, masterKey);
  } finally {
    masterKey.fill(0);
  }
};

export const forgetMasterKeyForLocalUnlock = async (
  cloudBaseUrl: string,
  username: string,
): Promise<void> => {
  await deleteValue(
    LOCAL_UNLOCK_STORE,
    await accountScope(cloudBaseUrl, username),
  );
};

/** Drops credentials revoked by account recovery while retaining recovered data keys. */
export const resetWebCredentialsAfterRecovery = async (
  cloudBaseUrl: string,
  username: string,
): Promise<void> => {
  const scope = await accountScope(cloudBaseUrl, username);
  await Promise.all([
    deleteValue(DEVICE_STORE, scope),
    deleteValue(LOCAL_UNLOCK_STORE, scope),
  ]);
  if (activeAccountScope === scope) {
    activeDevice = null;
  }
};

export const storeSpaceKey = async (
  spaceId: string,
  keyEpoch: number,
  key: Uint8Array,
): Promise<void> => {
  const { masterKey, scope, requireCurrent } = captureVaultAccess();
  if (key.length !== 32) {
    throw new Error("Space key must be 32 bytes.");
  }
  if (!Number.isSafeInteger(keyEpoch) || keyEpoch <= 0) {
    throw new Error("Space key epoch must be positive.");
  }
  const encrypted = await encryptVaultBytes(masterKey, key);
  requireCurrent();
  await writeValue(
    SPACE_KEY_STORE,
    `${scope}:${spaceId}:${keyEpoch}`,
    encrypted,
    requireCurrent,
  );
};

export const loadSpaceKey = async (
  spaceId: string,
  keyEpoch: number,
): Promise<Uint8Array | null> => {
  const { masterKey, scope, requireCurrent } = captureVaultAccess();
  const encrypted = await readValue<Uint8Array>(
    SPACE_KEY_STORE,
    `${scope}:${spaceId}:${keyEpoch}`,
    requireCurrent,
  );
  const key = encrypted ? await decryptVaultBytes(masterKey, encrypted) : null;
  requireCurrent();
  return key;
};

export const lockWebVault = (): void => {
  activeMasterKey?.fill(0);
  activeMasterKey = null;
  activeAccountScope = "";
  activeDevice = null;
};

/**
 * Permanently removes this account's local data: its vault records and the
 * engine's files (`kamori-web/<scope>`, every generation). The user asks for it
 * explicitly. The account's engine stops first, in every tab, because a worker
 * that holds the files open makes their removal fail.
 */
export const deleteWebVaultAccount = async (
  cloudBaseUrl: string,
  username: string,
): Promise<void> => {
  const scope = await accountScope(cloudBaseUrl, username);
  try {
    // The page's engine is the unlocked vault's account; without it, the
    // account's tabs are told all the same, so that its owner lets go of the files.
    if (activeMasterKey && activeAccountScope === scope) await signOutEngine(scope);
    else announceSignOut(scope);
    const database = await openDatabase();
    try {
      await new Promise<void>((resolve, reject) => {
        const transaction = database.transaction(
          [DEVICE_STORE, SPACE_KEY_STORE, LOCAL_UNLOCK_STORE],
          "readwrite",
        );
        transaction.objectStore(DEVICE_STORE).delete(scope);
        transaction.objectStore(LOCAL_UNLOCK_STORE).delete(scope);

        const spaceKeys = transaction.objectStore(SPACE_KEY_STORE);
        const cursor = spaceKeys.openKeyCursor();
        cursor.onsuccess = () => {
          const current = cursor.result;
          if (!current) return;
          if (
            typeof current.key === "string" &&
            current.key.startsWith(`${scope}:`)
          ) {
            spaceKeys.delete(current.key);
          }
          current.continue();
        };
        transaction.oncomplete = () => resolve();
        transaction.onerror = () =>
          reject(transaction.error ?? new Error("Encrypted storage deletion failed."));
        transaction.onabort = () =>
          reject(transaction.error ?? new Error("Encrypted storage deletion aborted."));
      });
    } finally {
      database.close();
    }
    // The notice of a set-aside cache goes with the files it speaks of.
    dismissSetAside(scope);
    try {
      await removeEngineFiles(scope);
    } catch (error) {
      // The next start of the app removes them.
      rememberPendingRemoval(scope);
      throw error;
    }
  } finally {
    lockWebVault();
  }
};
