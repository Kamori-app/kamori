import adapter from '@sveltejs/adapter-node';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { sveltekit } from '@sveltejs/kit/vite';
import { mkdirSync, writeFileSync } from 'node:fs';
import { defineConfig, loadEnv, type Plugin } from 'vite';
import { cspDirectives, cspHeader } from './csp.config.js';

/**
 * Writes `build/worker-csp.json`, the policies the frontend server sends with
 * the scripts under `/_app/immutable/`, the engine worker's among them (`worker`),
 * and with the service worker (`serviceWorker`). It runs
 * after SvelteKit's adapter, which empties `build/` first, so it is listed after
 * `sveltekit()` and runs at the end of the build (`buildApp`, order `post`).
 */
function workerCsp(directives: ReturnType<typeof cspDirectives>): Plugin {
  return {
    name: 'kamori-worker-csp',
    apply: 'build',
    buildApp: {
      order: 'post',
      handler() {
        mkdirSync('build', { recursive: true });
        writeFileSync('build/worker-csp.json', `${JSON.stringify({
          worker: cspHeader(directives.worker),
          serviceWorker: cspHeader(directives.serviceWorker),
        }, null, 2)}\n`);
      },
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = { ...loadEnv(mode, import.meta.dirname, ''), ...process.env };
  const apiOrigin = new URL(env.VITE_KAMORI_API_BASE_URL ?? 'https://api.kamori.oddbench.org').origin;
  const csp = cspDirectives(apiOrigin);
  return {
    plugins: [sveltekit({
      preprocess: vitePreprocess(),
      adapter: adapter({ precompress: true }),
      version: { pollInterval: 0 },
      // The cached /app shell also serves uncached deep links while offline.
      // Its assets and worker URL must not resolve relative to that new URL.
      paths: { relative: false },
      csp: {
        mode: 'auto',
        directives: csp.page,
      },
    }), workerCsp(csp)],
    ssr: { noExternal: ['rrule'] },
    server: { port: 4173, strictPort: true },
  };
});
