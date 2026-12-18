import { describe, expect, test } from "bun:test";

import { dismissSetAside, recordSetAside, setAsideKey, setAsideRecord } from "./setAside.ts";
import { SET_ASIDE_TEXT } from "./engineText.ts";

const memoryStorage = () => {
  const values = new Map();
  return {
    values,
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key),
  };
};

describe("the notice of a set-aside cache", () => {
  test("a_set_aside_is_kept_per_account_until_it_is_dismissed", () => {
    const storage = memoryStorage();
    expect(setAsideRecord("a".repeat(64), storage)).toBe(null);
    recordSetAside("a".repeat(64), "1", storage, 1_000);
    expect(setAsideRecord("a".repeat(64), storage)).toEqual({ generation: "1", at: 1_000 });
    // Another account of the browser has nothing set aside.
    expect(setAsideRecord("b".repeat(64), storage)).toBe(null);
    dismissSetAside("a".repeat(64), storage);
    expect(setAsideRecord("a".repeat(64), storage)).toBe(null);
  });

  test("the_record_holds_the_generation_and_time_only", () => {
    const storage = memoryStorage();
    recordSetAside("c".repeat(64), "2", storage, 5);
    expect([...storage.values.entries()]).toEqual([[setAsideKey("c".repeat(64)), '{"generation":"2","at":5}']]);
  });

  test("an_unreadable_record_still_says_a_cache_was_set_aside", () => {
    const storage = memoryStorage();
    storage.setItem(setAsideKey("d".repeat(64)), "{not json");
    expect(setAsideRecord("d".repeat(64), storage)).toEqual({ generation: "", at: 0 });
  });

  test("blocked_storage_neither_throws_nor_keeps_anything", () => {
    const blocked = {
      getItem() { throw new Error("blocked"); },
      setItem() { throw new Error("blocked"); },
      removeItem() { throw new Error("blocked"); },
    };
    expect(recordSetAside("e".repeat(64), "1", blocked, 7)).toEqual({ generation: "1", at: 7 });
    expect(setAsideRecord("e".repeat(64), blocked)).toBe(null);
    expect(() => dismissSetAside("e".repeat(64), blocked)).not.toThrow();
  });

  test("the_notice_says_unsent_edits_may_stay_in_the_set_aside_copy_in_both_languages", () => {
    expect(SET_ASIDE_TEXT.en.body).toContain("may not have been sent");
    expect(SET_ASIDE_TEXT.en.body).toContain("set-aside copy on this device");
    expect(SET_ASIDE_TEXT.ru.body).toContain("могли не отправиться");
    expect(SET_ASIDE_TEXT.ru.body).toContain("в отложенной копии на этом устройстве");
    expect(SET_ASIDE_TEXT.en.dismiss).toBe("Hide this notice");
    expect(SET_ASIDE_TEXT.ru.dismiss).toBe("Скрыть уведомление");
  });
});
