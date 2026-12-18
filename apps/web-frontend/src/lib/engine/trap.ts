// What a worker counts as a trap of the engine's WebAssembly instance.

/** The messages of a stack overflow: Chromium and WebKit, then Firefox. */
const STACK_OVERFLOW = /Maximum call stack size exceeded|too much recursion/;

/**
 * A Rust panic aborts, and the abort is a WebAssembly trap (`RuntimeError`). A
 * stack overflow in wasm is a `RangeError` in Chromium and WebKit and an
 * `InternalError` in Firefox. After any of them the instance may be torn, so
 * the worker counts them all as traps: a new engine is always safe. Any other
 * `RangeError` (a bad length or offset in the glue) is the same on every try,
 * so it is the call's error: a restart would only interrupt the other calls.
 */
export const isTrap = (error: unknown): boolean =>
  error instanceof WebAssembly.RuntimeError ||
  (error instanceof RangeError && STACK_OVERFLOW.test(error.message)) ||
  (error instanceof Error && error.name === "InternalError");
