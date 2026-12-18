/// <reference lib="webworker" />

import { version } from "$app/env";
import { immutable, assets } from "$app/manifest";
import type { PathnameWithSearchOrHash } from "$app/types";
import { resolve } from "$app/paths";
import { self as worker } from "$app/service-worker";
import { isEngineAsset, navigationCacheKey } from "#lib/engine/precache.ts";

const cacheName = `kamori-shell-${version}`;
// Generated immutable asset paths are strings, outside the generated route union.
const shellAssets: string[] = [...immutable, ...assets].map(({ path }) =>
  resolve(path as PathnameWithSearchOrHash),
);
// The engine is cached on first load, not at install (see isEngineAsset).
const precachedAssets = shellAssets.filter((path) => !isEngineAsset(path));

worker.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(cacheName)
      .then((cache) => cache.addAll(precachedAssets))
      .then(() => worker.skipWaiting()),
  );
});

worker.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key.startsWith("kamori-shell-") && key !== cacheName)
            .map((key) => caches.delete(key)),
        ),
      )
      .then(() => worker.clients.claim()),
  );
});

worker.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== worker.location.origin) return;

  if (shellAssets.includes(url.pathname) || isEngineAsset(url.pathname)) {
    event.respondWith(
      caches.open(cacheName).then(async (cache) => {
        const cached = await cache.match(request);
        if (cached) return cached;
        const response = await fetch(request);
        if (response.ok) await cache.put(request, response.clone());
        return response;
      }),
    );
    return;
  }

  if (request.mode === "navigate") {
    // One copy per page, whatever the address: the app shell serves every address
    // under /app while offline, as it did for deep links before.
    const key = navigationCacheKey(url);
    event.respondWith(
      fetch(request)
        .then(async (response) => {
          if (response.ok && key) {
            const cache = await caches.open(cacheName);
            await cache.put(key, response.clone());
          }
          return response;
        })
        .catch(async () => {
          const cache = await caches.open(cacheName);
          return (
            (key ? await cache.match(key) : undefined) ??
            (await cache.match("/app")) ??
            Response.error()
          );
        }),
    );
  }
});
