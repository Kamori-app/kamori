import { expect, test } from "bun:test";

import { isTrap } from "./trap.ts";

test("a_wasm_trap_or_stack_overflow_is_a_trap", () => {
  // `unreachable` after a panic.
  expect(isTrap(new WebAssembly.RuntimeError("unreachable"))).toBe(true);
  // A stack overflow in wasm: RangeError in Chromium and WebKit, InternalError in Firefox.
  expect(isTrap(new RangeError("Maximum call stack size exceeded"))).toBe(true);
  expect(isTrap(new RangeError("Maximum call stack size exceeded."))).toBe(true);
  const internal = new Error("too much recursion");
  internal.name = "InternalError";
  expect(isTrap(internal)).toBe(true);
});

test("an_engine_error_is_not_a_trap", () => {
  expect(isTrap({ code: "internal", message: "the engine is not open" })).toBe(false);
  expect(isTrap(new TypeError("not a function"))).toBe(false);
  expect(isTrap(new Error("failed"))).toBe(false);
  expect(isTrap(undefined)).toBe(false);
  expect(isTrap({ name: "InternalError" })).toBe(false);
});

test("an_ordinary_range_error_is_not_a_trap", () => {
  // From the glue, the same each time: restarting the engine would not help.
  expect(isTrap(new RangeError("Invalid typed array length: -1"))).toBe(false);
  expect(isTrap(new RangeError("offset is out of bounds"))).toBe(false);
});
