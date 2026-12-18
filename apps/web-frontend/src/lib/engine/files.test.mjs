import { describe, expect, test } from "bun:test";

import { forgetPendingRemoval, PENDING_REMOVALS_KEY, rememberPendingRemoval, retryPendingRemovals } from "./files.ts";

class Storage {
  values = new Map();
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

const SCOPE = "a".repeat(64);
const OTHER_SCOPE = "b".repeat(64);
const pending = (storage) => JSON.parse(storage.getItem(PENDING_REMOVALS_KEY) ?? "[]");

describe("engine files left by a failed removal", () => {
  test("a_failed_removal_keeps_only_the_scope_once", () => {
    const storage = new Storage();
    rememberPendingRemoval(SCOPE, storage);
    rememberPendingRemoval(SCOPE, storage);
    rememberPendingRemoval(OTHER_SCOPE, storage);
    expect(pending(storage)).toEqual([SCOPE, OTHER_SCOPE]);
  });

  test("signing_in_to_a_pending_scope_forgets_it", () => {
    const storage = new Storage();
    rememberPendingRemoval(SCOPE, storage);
    rememberPendingRemoval(OTHER_SCOPE, storage);
    forgetPendingRemoval(SCOPE, storage);
    expect(pending(storage)).toEqual([OTHER_SCOPE]);
    forgetPendingRemoval(OTHER_SCOPE, storage);
    expect(storage.getItem(PENDING_REMOVALS_KEY)).toBeNull();
  });

  test("the_next_start_removes_what_it_can_and_keeps_the_rest", async () => {
    const storage = new Storage();
    rememberPendingRemoval(SCOPE, storage);
    rememberPendingRemoval(OTHER_SCOPE, storage);
    const tried = [];
    await retryPendingRemovals({
      remove: async (scope) => {
        tried.push(scope);
        if (scope === OTHER_SCOPE) throw new Error("still held");
        return true;
      },
      storage,
    });
    expect(tried).toEqual([SCOPE, OTHER_SCOPE]);
    expect(pending(storage)).toEqual([OTHER_SCOPE]);

    await retryPendingRemovals({ remove: async () => true, storage });
    expect(storage.getItem(PENDING_REMOVALS_KEY)).toBeNull();
  });

  test("a_scope_whose_lock_another_tab_holds_stays_pending", async () => {
    const storage = new Storage();
    rememberPendingRemoval(SCOPE, storage);
    // `remove` answers false when the account's lock is not free at once.
    await retryPendingRemovals({ remove: async () => false, storage });
    expect(pending(storage)).toEqual([SCOPE]);
  });

  test("the_retry_never_touches_the_scope_signed_in_now", async () => {
    const storage = new Storage();
    rememberPendingRemoval(SCOPE, storage);
    rememberPendingRemoval(OTHER_SCOPE, storage);
    const tried = [];
    await retryPendingRemovals({
      remove: async (scope, stillPending) => {
        tried.push(scope);
        return stillPending();
      },
      storage,
      inUse: async (scope) => scope === SCOPE,
    });
    expect(tried).toEqual([OTHER_SCOPE]);
    expect(pending(storage)).toEqual([SCOPE]);
  });

  test("a_scope_signed_in_while_the_retry_waits_is_left_alone", async () => {
    const storage = new Storage();
    rememberPendingRemoval(SCOPE, storage);
    let removed = false;
    await retryPendingRemovals({
      remove: async (_scope, stillPending) => {
        // Another tab signs in to the scope before the lock is taken.
        forgetPendingRemoval(SCOPE, storage);
        if (!(await stillPending())) return false;
        removed = true;
        return true;
      },
      storage,
    });
    expect(removed).toBe(false);
    expect(storage.getItem(PENDING_REMOVALS_KEY)).toBeNull();
  });

  test("a_record_that_is_not_a_list_of_scopes_is_dropped", async () => {
    const storage = new Storage();
    storage.setItem(PENDING_REMOVALS_KEY, JSON.stringify(["not a scope", 7, SCOPE]));
    const tried = [];
    await retryPendingRemovals({
      remove: async (scope) => {
        tried.push(scope);
        return true;
      },
      storage,
    });
    expect(tried).toEqual([SCOPE]);
    expect(storage.getItem(PENDING_REMOVALS_KEY)).toBeNull();

    storage.setItem(PENDING_REMOVALS_KEY, "{broken");
    await retryPendingRemovals({
      remove: async () => {
        throw new Error("never called");
      },
      storage,
    });
    expect(storage.getItem(PENDING_REMOVALS_KEY)).toBeNull();
  });

  test("blocked_storage_neither_records_nor_fails", async () => {
    const blocked = {
      getItem() { throw new Error("blocked"); },
      setItem() { throw new Error("blocked"); },
      removeItem() { throw new Error("blocked"); },
    };
    expect(() => rememberPendingRemoval(SCOPE, blocked)).not.toThrow();
    expect(() => forgetPendingRemoval(SCOPE, blocked)).not.toThrow();
    await retryPendingRemovals({ remove: async () => true, storage: blocked });
    rememberPendingRemoval(SCOPE, null);
    forgetPendingRemoval(SCOPE, null);
    await retryPendingRemovals({ remove: async () => true, storage: null });
  });
});
