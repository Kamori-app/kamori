import { afterEach, describe, expect, test } from "bun:test";
import { get } from "svelte/store";

import { accountScope } from "../accountScope.ts";
import { storedCloudBaseUrl } from "../engine/apiOrigin.ts";
import { removeEngineFiles } from "../engine/files.ts";
import { clearNotifications, notificationStore } from "../stores/notifications.ts";
import { recordUnsent, unsentElsewhere, unsentKey } from "./unsentElsewhere.ts";
import { dismissUnsentElsewhereNotices, showUnsentElsewhereNotices } from "./unsentElsewhereNotice.ts";

/** The origin's `localStorage`, with its listing of keys. */
class Storage {
  values = new Map();
  get length() {
    return this.values.size;
  }
  key(index) {
    return [...this.values.keys()][index] ?? null;
  }
  getItem(key) {
    return this.values.has(key) ? this.values.get(key) : null;
  }
  setItem(key, value) {
    this.values.set(key, String(value));
  }
  removeItem(key) {
    this.values.delete(key);
  }
}

const OLD_API = "https://old-api.kamori.example";
const BUILD_API = "https://api.kamori.oddbench.org";
const USERNAME = "Alice";
const blocked = {
  get length() { throw new Error("blocked"); },
  key() { throw new Error("blocked"); },
  getItem() { throw new Error("blocked"); },
  setItem() { throw new Error("blocked"); },
  removeItem() { throw new Error("blocked"); },
};

describe("edits left unsent under another API address", () => {
  test("a_scope_with_unsent_edits_is_marked_and_cleared", () => {
    const storage = new Storage();
    const scope = "a".repeat(64);
    recordUnsent(scope, BUILD_API, 2, storage);
    // The mark holds the API address its edits wait for, nothing of the edits or the account.
    expect([...storage.values.entries()]).toEqual([[unsentKey(scope), JSON.stringify({ origin: BUILD_API })]]);
    // The count changes, the mark stays as it was.
    recordUnsent(scope, BUILD_API, 5, storage);
    expect([...storage.values.entries()]).toEqual([[unsentKey(scope), JSON.stringify({ origin: BUILD_API })]]);
    // Everything sent: the mark goes.
    recordUnsent(scope, BUILD_API, 0, storage);
    expect(storage.values.size).toBe(0);
    // What is not a scope is never written; blocked storage neither throws nor keeps anything.
    recordUnsent("not a scope", BUILD_API, 1, storage);
    expect(storage.values.size).toBe(0);
    expect(() => recordUnsent(scope, BUILD_API, 1, blocked)).not.toThrow();
    expect(() => recordUnsent(scope, BUILD_API, 1, null)).not.toThrow();
  });

  test("a_previous_api_with_unsent_edits_is_named", async () => {
    const storage = new Storage();
    recordUnsent(await accountScope(OLD_API, USERNAME), OLD_API, 1, storage);
    recordUnsent(await accountScope("https://other.kamori.example", "bob"), "https://other.kamori.example", 1, storage);
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage })).toEqual([OLD_API]);
    // The username is compared as the scope takes it: without case and spaces around it.
    expect(await unsentElsewhere(" alice ", BUILD_API, { storage })).toEqual([OLD_API]);
    // Without a mark, nothing is named.
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage: new Storage() })).toEqual([]);
    // A mark whose address is not the one its scope was made from names nothing.
    const forged = new Storage();
    forged.setItem(unsentKey(await accountScope(OLD_API, USERNAME)), JSON.stringify({ origin: "https://elsewhere.example" }));
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage: forged })).toEqual([]);
  });

  test("at_most_three_addresses_are_named", async () => {
    const storage = new Storage();
    const addresses = [1, 2, 3, 4, 5].map((n) => `https://api${n}.kamori.example`);
    for (const address of addresses) recordUnsent(await accountScope(address, USERNAME), address, 1, storage);
    const named = await unsentElsewhere(USERNAME, BUILD_API, { storage });
    expect(named.length).toBe(3);
    for (const address of named) expect(addresses).toContain(address);
  });

  test("the_current_api_is_not_named", async () => {
    const storage = new Storage();
    recordUnsent(await accountScope(BUILD_API, USERNAME), BUILD_API, 3, storage);
    recordUnsent(await accountScope(OLD_API, USERNAME), OLD_API, 1, storage);
    // The current address's engine sends its own edits, also after a switch back to it.
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage })).toEqual([OLD_API]);
    expect(await unsentElsewhere(USERNAME, `${OLD_API}/`, { storage })).toEqual([BUILD_API]);
  });

  test("another_account_is_not_named", async () => {
    const storage = new Storage();
    recordUnsent(await accountScope(OLD_API, "bob"), OLD_API, 1, storage);
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage })).toEqual([]);
    expect(await unsentElsewhere("bob", BUILD_API, { storage })).toEqual([OLD_API]);
  });

  test("a_marked_previous_address_is_found_without_an_address_list", async () => {
    const storage = new Storage();
    recordUnsent(await accountScope(OLD_API, USERNAME), OLD_API, 1, storage);
    // Other keys of the origin, and marks that cannot be read, are passed over.
    storage.setItem("kamori.web-frontend.app-state.v1", JSON.stringify({ cloudBaseUrl: OLD_API }));
    storage.setItem(unsentKey("b".repeat(64)), "{broken");
    storage.setItem(unsentKey("c".repeat(64)), JSON.stringify({ origin: "not a url" }));
    storage.setItem(unsentKey("not a scope"), JSON.stringify({ origin: OLD_API }));
    // A build for another API takes its own address and writes nothing of the one it replaced.
    const before = [...storage.values.entries()];
    expect(storedCloudBaseUrl(`${OLD_API}/`, BUILD_API)).toBe(BUILD_API);
    expect([...storage.values.entries()]).toEqual(before);
    // The mark alone names the address.
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage })).toEqual([OLD_API]);
    // Blocked storage names nothing and does not throw.
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage: blocked })).toEqual([]);
    expect(await unsentElsewhere(USERNAME, BUILD_API, { storage: null })).toEqual([]);
  });
});

describe("the notice of edits under another address", () => {
  test("the_notice_goes_when_the_workspace_ends", async () => {
    clearNotifications();
    showUnsentElsewhereNotices(["first notice"]);
    showUnsentElsewhereNotices(["second notice", "third notice"]);
    // A new start of the workspace replaces the notices of the one before.
    expect(get(notificationStore).map(({ message, kind, persistent }) => ({ message, kind, persistent }))).toEqual([
      { message: "second notice", kind: "warning", persistent: true },
      { message: "third notice", kind: "warning", persistent: true },
    ]);
    // The workspace ends (a sign-out, another account): they are about its account only.
    dismissUnsentElsewhereNotices();
    expect(get(notificationStore)).toEqual([]);

    const { readFileSync } = await import("node:fs");
    const text = readFileSync(new URL("../components/app/AppWorkspace.svelte", import.meta.url), "utf8");
    expect(text).toMatch(/onDestroy\(\(\) => \{[^}]*dismissUnsentElsewhereNotices\(\);/);
  });
});

describe("deleting the account's engine files", () => {
  const navigatorStorage = Object.getOwnPropertyDescriptor(globalThis.navigator, "storage");
  const localStorage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");

  afterEach(() => {
    if (navigatorStorage) Object.defineProperty(globalThis.navigator, "storage", navigatorStorage);
    else delete globalThis.navigator.storage;
    if (localStorage) Object.defineProperty(globalThis, "localStorage", localStorage);
    else delete globalThis.localStorage;
  });

  /** The origin's private file system with `kamori-web/` holding `scopes`, or without `kamori-web/`. */
  const opfs = (scopes, { failing = false } = {}) => {
    const notFound = () => Object.assign(new Error("not found"), { name: "NotFoundError" });
    const root = {
      async removeEntry(name) {
        if (failing) throw Object.assign(new Error("in use"), { name: "NoModificationAllowedError" });
        if (!scopes?.delete(name)) throw notFound();
      },
    };
    return {
      async getDirectory() {
        return {
          async getDirectoryHandle() {
            if (!scopes) throw notFound();
            return root;
          },
        };
      },
    };
  };

  const install = (storage, files) => {
    Object.defineProperty(globalThis.navigator, "storage", { value: files, configurable: true });
    Object.defineProperty(globalThis, "localStorage", { value: storage, configurable: true });
  };

  // A failing removal retries for about three seconds before it gives up.
  test("deleting_the_account_removes_its_unsent_mark", async () => {
    const storage = new Storage();
    const scope = "c".repeat(64);
    const other = "d".repeat(64);
    recordUnsent(scope, OLD_API, 1, storage);
    recordUnsent(other, OLD_API, 1, storage);

    // A removal that fails leaves the files, and so the mark.
    install(storage, opfs(new Set([scope]), { failing: true }));
    await expect(removeEngineFiles(scope)).rejects.toThrow();
    expect(storage.getItem(unsentKey(scope))).not.toBeNull();

    // The account's files are removed: its mark goes, another account's stays.
    install(storage, opfs(new Set([scope, other])));
    await removeEngineFiles(scope);
    expect(storage.getItem(unsentKey(scope))).toBeNull();
    expect(storage.getItem(unsentKey(other))).not.toBeNull();

    // Nothing left to remove (no `kamori-web/` at all): no edits either, the mark goes.
    install(storage, opfs(null));
    await removeEngineFiles(other);
    expect(storage.getItem(unsentKey(other))).toBeNull();
  }, 10_000);

  test("deleting_local_data_leaves_no_address_history", async () => {
    const storage = new Storage();
    const scope = await accountScope(OLD_API, USERNAME);
    recordUnsent(scope, OLD_API, 1, storage);
    install(storage, opfs(new Set([scope])));
    // A build for another API takes its own address; the old one is kept by the mark only.
    expect(storedCloudBaseUrl(OLD_API, BUILD_API)).toBe(BUILD_API);
    expect([...storage.values.values()].filter((value) => value.includes(OLD_API))).toEqual([JSON.stringify({ origin: OLD_API })]);
    // The explicit deletion of the account's local data: nothing in storage names the old address.
    await removeEngineFiles(scope);
    expect([...storage.values.values()].filter((value) => value.includes(OLD_API))).toEqual([]);
    expect(storage.getItem("kamori-web:previous-api")).toBeNull();
  });
});
