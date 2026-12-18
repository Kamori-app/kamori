// The sync engine (its worker and WASM module) is large and only the app needs
// it, so the service worker does not precache it: sign-in pages stay light.
// It is cached on first load instead. Stage 5 revisits this for offline start.
export function isEngineAsset(path: string): boolean {
  if (!path.startsWith("/_app/immutable/")) return false;
  return path.startsWith("/_app/immutable/workers/") || path.includes("kamori_engine");
}

/**
 * The one cache key a navigation is stored under: `/app` for the app shell and every
 * address under it, `/` for the start page. The query and the rest of the path are
 * left out, so a site that keeps sending a window to new addresses (`/app?n=…`)
 * replaces one copy instead of filling the origin's storage. `null`: not stored.
 */
export function navigationCacheKey(url: URL): "/app" | "/" | null {
  if (url.pathname === "/app" || url.pathname.startsWith("/app/")) return "/app";
  if (url.pathname === "/") return "/";
  return null;
}
