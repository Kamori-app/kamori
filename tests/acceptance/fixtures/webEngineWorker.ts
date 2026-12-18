// The stand's engine worker: the web app's own worker, plus one hook a test
// uses to make the engine panic. It takes randomness away, so the engine's next
// encryption panics in Rust (`OsRng`), which the `panic = "abort"` build turns
// into a WebAssembly trap. The engine module itself has no hook: production
// cannot reach this path, because `crypto.getRandomValues` does not fail there.
import "../../../apps/web-frontend/src/lib/engine/worker.ts";

self.addEventListener("message", (event: MessageEvent<{ type?: string }>) => {
  if (event.data?.type !== "stand:breakRandomness") return;
  const refuse = () => {
    throw new DOMException("The stand took randomness away", "OperationError");
  };
  Object.defineProperty(Crypto.prototype, "getRandomValues", { value: refuse, configurable: true, writable: true });
  Object.defineProperty(self.crypto, "getRandomValues", { value: refuse, configurable: true, writable: true });
});

// The stand's policy probe: the worker records what its Content-Security-Policy
// refuses, and on `stand:fetch` fetches a URL and says how it went, with the
// refusals so far. It answers only when asked, so other notices stay as they are.
type Violation = { directive: string; blocked: string };
const violations: Violation[] = [];
self.addEventListener("securitypolicyviolation", (event) => {
  const violation = event as SecurityPolicyViolationEvent;
  violations.push({ directive: violation.effectiveDirective, blocked: violation.blockedURI });
});
self.addEventListener("message", (event: MessageEvent<{ type?: string; url?: string }>) => {
  if (event.data?.type !== "stand:fetch") return;
  const url = event.data.url!;
  void (async () => {
    const outcome = await fetch(url).then(
      (response) => `status ${response.status}`,
      (error: unknown) => `refused: ${String(error)}`,
    );
    // A refusal's report may come after the failed fetch: wait for it a little.
    const host = new URL(url).host;
    const deadline = Date.now() + 2_000;
    while (!violations.some((violation) => violation.blocked.includes(host)) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    (self as unknown as { postMessage(message: unknown): void }).postMessage({
      type: "stand:fetched", outcome, violations: [...violations],
    });
  })();
});
