// The web app's Content-Security-Policies. This module has no side effects and
// imports nothing: the build (`vite.config.ts`), the frontend server's tests and
// the engine stand read the same policies from it.
//
// `page` is the policy of the app's pages, which SvelteKit sets (with nonces and
// hashes of its own). `worker` is the narrow policy of the engine worker: it runs
// its scripts and the engine's WASM module, and talks to its own origin and the
// API, nothing else. `serviceWorker` is the policy of the service worker, which
// only caches and serves the app's own files: its own origin, nothing else.

/** @typedef {Record<string, string[]>} CspDirectives */

/**
 * The policies for the API at `apiOrigin`, as SvelteKit's `csp.directives` take
 * them: keywords without quotes.
 * @param {string} apiOrigin
 * @returns {{ page: CspDirectives, worker: CspDirectives, serviceWorker: CspDirectives }}
 */
export function cspDirectives(apiOrigin) {
  const api = new URL(apiOrigin).origin;
  return {
    page: {
      'default-src': ['self'],
      'connect-src': ['self', api, 'https://api.github.com'],
      'script-src': ['self', 'wasm-unsafe-eval'],
      'style-src': ['self', 'unsafe-inline'],
      'img-src': ['self', 'data:'],
      'font-src': ['self'],
      'frame-ancestors': ['none'],
      'base-uri': ['self'],
      'form-action': ['self'],
    },
    worker: {
      'default-src': ['none'],
      'script-src': ['self', 'wasm-unsafe-eval'],
      'connect-src': ['self', api],
    },
    serviceWorker: {
      'default-src': ['none'],
      'script-src': ['self'],
      'connect-src': ['self'],
    },
  };
}

// The keywords SvelteKit quotes in `csp.directives`.
const KEYWORDS = new Set([
  'self', 'none', 'unsafe-inline', 'unsafe-eval', 'wasm-unsafe-eval', 'unsafe-hashes',
  'strict-dynamic', 'report-sample', 'unsafe-allow-redirects',
]);

/**
 * The header value of `directives`.
 * @param {CspDirectives} directives
 * @returns {string}
 */
export function cspHeader(directives) {
  return Object.entries(directives)
    .map(([name, sources]) => [name, ...sources.map(source => (KEYWORDS.has(source) ? `'${source}'` : source))].join(' '))
    .join('; ');
}
