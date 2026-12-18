// adapter-node 6's documented custom-server entrypoint. Keep the deployment's
// runtime ORIGIN contract without disabling SvelteKit's request-origin checks.
import http from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

let origin;
if (process.env.ORIGIN !== undefined) {
  try {
    if (!/^https?:\/\/[^/?#\\\s]+\/?$/i.test(process.env.ORIGIN)) throw new Error();
    origin = new URL(process.env.ORIGIN);
    if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password ||
      origin.pathname !== '/' || /[?#]/.test(process.env.ORIGIN)) throw new Error();
  } catch {
    throw new Error('Invalid ORIGIN: expected an http(s) origin without credentials, path, query or fragment');
  }
  // Captured by the adapter when handler.js is evaluated, before listen().
  process.env.PROTOCOL_HEADER = 'x-kamori-origin-protocol';
  process.env.HOST_HEADER = 'x-kamori-origin-host';
  process.env.PORT_HEADER = '';
}
const { handler } = await import(pathToFileURL(resolve('build/handler.js')).href);

// The web build writes the policies of its scripts (`apps/web-frontend/csp.config.js`):
// every script under `/_app/immutable/` gets the engine worker's narrow policy (a
// page ignores a script's policy, a worker started from it runs under it), and
// the service worker its own. This file imports nothing from the app; a build
// without the file (the admin console) gets no policy from here.
const workerCspFile = resolve('build/worker-csp.json');
let workerCsp;
if (existsSync(workerCspFile)) {
  workerCsp = JSON.parse(readFileSync(workerCspFile, 'utf8'));
  if (typeof workerCsp?.worker !== 'string' || !workerCsp.worker ||
    typeof workerCsp?.serviceWorker !== 'string' || !workerCsp.serviceWorker) {
    throw new Error('Invalid build/worker-csp.json: expected the strings "worker" and "serviceWorker"');
  }
}
// The path as the static file handler (sirv) resolves it: before the query, and
// decoded, so an escaped path (`/_app/immutable/%77orkers/…`) gets the same policy.
function requestPath(url = '/') {
  let pathname = url.split('?')[0];
  if (pathname.includes('%')) {
    try { pathname = decodeURI(pathname); } catch { /* the handler serves nothing for it either */ }
  }
  return pathname;
}
function scriptPolicy(url) {
  if (!workerCsp) return undefined;
  const pathname = requestPath(url);
  if (pathname.startsWith('/_app/immutable/')) return workerCsp.worker;
  if (pathname === '/service-worker.js') return workerCsp.serviceWorker;
  return undefined;
}

function timeout(name, fallback) {
  const value = process.env[name];
  if (!value) return fallback;
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new Error(`Invalid ${name}: expected a non-negative integer in seconds`);
  }
  return Number(value);
}
const shutdownTimeout = timeout('SHUTDOWN_TIMEOUT', 30);
let draining = false;
let shutdownTimer;
const server = http.createServer((request, response) => {
  if (origin) {
    // Always overwrite client-supplied values, including on the first request.
    // The actual Origin header, body, cookies and forwarded client IP stay intact.
    request.headers['x-kamori-origin-protocol'] = origin.protocol.slice(0, -1);
    request.headers['x-kamori-origin-host'] = origin.host;
  }
  request.on('close', () => {
    if (draining) server.closeIdleConnections();
  });
  const policy = scriptPolicy(request.url);
  if (policy) response.setHeader('content-security-policy', policy);
  handler(request, response, () => {
    response.statusCode = 404;
    response.end();
  });
});
for (const [variable, property] of [['KEEP_ALIVE_TIMEOUT', 'keepAliveTimeout'], ['HEADERS_TIMEOUT', 'headersTimeout']]) {
  const seconds = timeout(variable);
  if (seconds !== undefined) server[property] = seconds * 1000;
}
function shutdown(reason) {
  if (draining) return;
  draining = true;
  server.closeIdleConnections();
  shutdownTimer = setTimeout(() => server.closeAllConnections(), shutdownTimeout * 1000);
  server.close(error => {
    clearTimeout(shutdownTimer);
    if (!error) process.emit('sveltekit:shutdown', reason);
  });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
const host = process.env.HOST ?? '0.0.0.0';
server.listen(Number(process.env.PORT ?? 3000), host, () => {
  const { address, port } = server.address();
  console.log(`Listening on http://${address.includes(':') ? `[${address}]` : address}:${port}`);
});
