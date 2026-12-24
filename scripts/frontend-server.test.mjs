// Run after building both frontends: node --test scripts/frontend-server.test.mjs
// These are real Node HTTP + built SvelteKit checks, not a handler mock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, mkdir, readdir, writeFile, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { once } from 'node:events';
import http, { request } from 'node:http';
import { resolve } from 'node:path';
import { cspDirectives, cspHeader } from '../apps/web-frontend/csp.config.js';

const root = resolve(import.meta.dirname, '..');
async function start(app, origin, extra = {}) {
  const child = spawn(process.execPath, [process.env.KAMORI_SERVER_ENTRY ?? resolve(root, 'scripts/frontend-server.mjs')], {
    cwd: resolve(root, 'apps', app),
    env: { ...process.env, HOST: '127.0.0.1', PORT: '0', ORIGIN: origin,
      SHUTDOWN_TIMEOUT: '1', ...extra }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', chunk => { output += chunk; });
  child.stderr.on('data', chunk => { output += chunk; });
  const exited = once(child, 'exit');
  const deadline = Date.now() + 15_000;
  while (!output.includes('Listening on ') && child.exitCode === null && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  const match = output.match(/Listening on http:\/\/127\.0\.0\.1:(\d+)/);
  return { child, output: () => output, port: match?.[1], exited, async stop(signal = 'SIGTERM') {
    if (child.exitCode === null) child.kill(signal);
    const timer = setTimeout(() => child.kill('SIGKILL'), 4000);
    const result = await exited; clearTimeout(timer);
    assert.deepEqual(result, [0, null], output);
  } };
}
function send(port, path, headers = {}, method = 'GET', body = '') {
  return new Promise((resolve, reject) => {
    const req = request({ hostname: '127.0.0.1', port, path, method, headers }, response => {
      const chunks = []; response.on('data', c => chunks.push(c));
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers,
        body: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject); req.end(body);
  });
}
for (const app of ['web-frontend', 'admin-frontend']) {
  for (const origin of ['https://canonical.kamori.test', 'http://localhost:19473']) {
    test(`${app} preserves runtime ${origin} despite hostile proxy headers`, async () => {
      const server = await start(app, origin);
      try {
        assert.ok(server.port, server.output());
        const path = app === 'web-frontend' ? '/app/sign-in?lang=ru&space=one' : '/';
        const headers = { host: 'attacker.invalid', 'x-forwarded-host': 'attacker.invalid',
          'x-forwarded-proto': 'https', 'x-forwarded-port': '444',
          'x-kamori-origin-host': 'attacker.invalid', 'x-kamori-origin-protocol': 'https' };
        const page = await send(server.port, path, headers);
        assert.equal(page.status, 200); assert.match(page.headers['content-security-policy'], /form-action 'self'/);
        if (app === 'web-frontend') {
          assert.match(page.body, /\/app\/sign-in\?lang=en&amp;space=one/);
          assert.match(page.body, /Sign in|Войти/);
        }
        const good = await send(server.port, path, { ...headers, origin,
          'content-type': 'application/x-www-form-urlencoded' }, 'POST', 'x=1');
        assert.equal(good.status, 405, good.body);
        const evil = await send(server.port, path, { ...headers, origin: 'https://attacker.invalid',
          'content-type': 'application/x-www-form-urlencoded' }, 'POST', 'x=1');
        assert.equal(evil.status, 403, evil.body);
      } finally { await server.stop(); }
    });
  }
  test(`${app} rejects malformed runtime origins before listening`, async () => {
    for (const origin of ['null', 'https://user:pass@example.com', 'https://example.com/path',
      'https://example.com?query', 'https://example.com#hash', 'ftp://example.com',
      'https:example.com', ' https://example.com']) {
      const server = await start(app, origin);
      if (server.port) { await server.stop(); assert.fail(`Accepted ${origin}`); }
      const [code] = await server.exited;
      assert.notEqual(code, 0); assert.match(server.output(), /Invalid ORIGIN/);
    }
  });
}

// The API the web build was made for, as `apps/web-frontend/vite.config.ts` reads it.
const buildApi = process.env.VITE_KAMORI_API_BASE_URL ?? 'https://api.kamori.oddbench.org';
const builtFiles = async (app, directory) =>
  (await readdir(resolve(root, 'apps', app, 'build/client', directory))).filter(name => name.endsWith('.js') || name.endsWith('.wasm'));

test('engine worker scripts carry the worker CSP', async () => {
  const workers = await builtFiles('web-frontend', '_app/immutable/workers');
  assert.ok(workers.some(name => name.endsWith('.js')), 'the build has an engine worker script');
  const [entry] = await builtFiles('web-frontend', '_app/immutable/entry');
  const server = await start('web-frontend', 'http://localhost:19473');
  try {
    assert.ok(server.port, server.output());
    const expected = cspHeader(cspDirectives(buildApi).worker);
    assert.equal(expected, `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ${new URL(buildApi).origin}`);
    for (const name of workers) {
      for (const encoding of ['identity', 'br', 'gzip']) {
        const response = await send(server.port, `/_app/immutable/workers/${name}`, { 'accept-encoding': encoding });
        assert.equal(response.status, 200, name);
        assert.equal(response.headers['content-security-policy'], expected, `${name} (${encoding})`);
        assert.doesNotMatch(response.headers['content-security-policy'], /api\.github\.com/);
      }
      // An escaped path serves the same script, with the same policy.
      const escaped = await send(server.port, `/_app/immutable/%77orkers/${name}?v=1`);
      assert.equal(escaped.status, 200, `escaped ${name}`);
      assert.equal(escaped.headers['content-security-policy'], expected, `escaped ${name}`);
    }
    // Every other script under /_app/immutable/ carries it too: a page ignores a
    // script's policy, and a worker started from any of them runs under it.
    for (const path of [`/_app/immutable/entry/${entry}`, `/_app/%69mmutable/entry/${entry}`]) {
      const other = await send(server.port, path);
      assert.equal(other.status, 200, path);
      assert.equal(other.headers['content-security-policy'], expected, path);
    }
    // The pages keep their own policy, with SvelteKit's nonce.
    const page = await send(server.port, '/app/sign-in');
    assert.match(page.headers['content-security-policy'], /script-src 'self' 'wasm-unsafe-eval' 'nonce-/);
    assert.doesNotMatch(page.headers['content-security-policy'], /api\.github\.com/);
  } finally { await server.stop(); }
});

test('the service worker carries its own CSP', async () => {
  const server = await start('web-frontend', 'http://localhost:19473');
  try {
    assert.ok(server.port, server.output());
    const expected = cspHeader(cspDirectives(buildApi).serviceWorker);
    assert.equal(expected, "default-src 'none'; script-src 'self'; connect-src 'self'");
    for (const path of ['/service-worker.js', '/service-%77orker.js']) {
      const response = await send(server.port, path);
      assert.equal(response.status, 200, path);
      assert.equal(response.headers['content-security-policy'], expected, path);
    }
  } finally { await server.stop(); }
});

// The service worker under its own policy, in every engine the web app supports:
// it registers, passes navigations through to the server, and serves the app
// from its cache once the server is gone.
const { chromium, firefox, webkit } = await import(resolve(root, 'tests/acceptance/node_modules/@playwright/test/index.mjs'));
const freePort = async () => {
  const probe = http.createServer();
  await new Promise(done => probe.listen(0, '127.0.0.1', done));
  const { port } = probe.address();
  await new Promise(done => probe.close(done));
  return port;
};
for (const [name, engine] of [['chromium', chromium], ['firefox', firefox], ['webkit', webkit]]) {
  test(`the service worker works under its own CSP in ${name}`, { timeout: 60_000 }, async () => {
    const port = await freePort();
    const origin = `http://localhost:${port}`;
    const server = await start('web-frontend', origin, { PORT: String(port) });
    const browser = await engine.launch();
    try {
      assert.equal(server.port, String(port), server.output());
      const context = await browser.newContext();
      // A service worker that cannot do its work fails the test, it does not hang it.
      context.setDefaultTimeout(15_000);
      const page = await context.newPage();
      await page.goto(`${origin}/app`);
      assert.equal(await page.evaluate(() => Promise.race([
        (async () => {
          await navigator.serviceWorker.ready;
          if (!navigator.serviceWorker.controller) {
            await new Promise(done => navigator.serviceWorker.addEventListener('controllerchange', done, { once: true }));
          }
          return Boolean(navigator.serviceWorker.controller);
        })(),
        new Promise(done => setTimeout(() => done(false), 15_000)),
      ])), true, 'the service worker controls the page');
      // A navigation goes through the service worker to the server, which caches
      // the shell (the first load came before it). Only the server's answer for
      // the second address names it.
      assert.equal((await page.goto(`${origin}/app`)).status(), 200);
      const passed = await page.goto(`${origin}/app/sign-in?lang=ru&space=through-the-worker`);
      assert.equal(passed.status(), 200);
      assert.match(await passed.text(), /space=through-the-worker/);
      await page.getByRole('region', { name: /Sign in|Вход|Войти/ }).waitFor();
      if (name === 'chromium') {
        // Chromium lets the test into the service worker: its policy is in force.
        const [serviceWorker] = context.serviceWorkers();
        assert.ok(serviceWorker, 'the service worker is listed');
        assert.equal(await serviceWorker.evaluate(() => fetch('https://api.github.com/').then(() => 'answered', () => 'refused')), 'refused');
      }
      // The server is gone: the service worker serves the app shell from its
      // cache, for an address it never cached, with the scripts it runs.
      await server.stop();
      const offline = await page.goto(`${origin}/app/tasks?offline=1`);
      assert.equal(offline.status(), 200);
      await page.getByRole('region', { name: /Sign in|Вход|Войти/ }).waitFor();
      await context.close();
    } finally {
      await browser.close();
      if (server.child.exitCode === null) await server.stop();
    }
  });
}

test('admin-frontend starts without worker-csp.json', async () => {
  assert.equal(existsSync(resolve(root, 'apps/admin-frontend/build/worker-csp.json')), false);
  const server = await start('admin-frontend', 'http://localhost:19474');
  try {
    assert.ok(server.port, server.output());
    assert.equal((await send(server.port, '/')).status, 200);
    // Admin has neither: its 404 answers carry no policy of the server's (the web
    // app's start with `default-src 'none'`; admin's own page policy does not).
    for (const path of ['/_app/immutable/workers/worker.js', '/service-worker.js']) {
      const response = await send(server.port, path);
      assert.equal(response.status, 404, path);
      assert.doesNotMatch(response.headers['content-security-policy'] ?? '', /wasm-unsafe-eval|default-src 'none'/, path);
    }
  } finally { await server.stop(); }
});

// A temporary real Kit endpoint consumes bodies and exposes client address so
// lifecycle/body-limit contracts can be tested without adding production routes.
test('custom launcher retains adapter body limits, proxy address and request draining', async () => {
  const fixture = await mkdtemp(resolve(tmpdir(), 'kamori-server-contract-'));
  try {
    await mkdir(resolve(fixture, 'node_modules'));
    const dependencies = resolve(root, 'apps/web-frontend/node_modules');
    for (const name of await readdir(dependencies)) {
      if (name !== '$app' && name !== '.bin') await symlink(resolve(dependencies, name), resolve(fixture, 'node_modules', name));
    }
    await mkdir(resolve(fixture, 'src/routes'), { recursive: true });
    await writeFile(resolve(fixture, 'package.json'), '{"type":"module"}');
    await writeFile(resolve(fixture, 'vite.config.js'), `
      import { sveltekit } from '@sveltejs/kit/vite';
      import adapter from '@sveltejs/adapter-node';
      export default { plugins: [sveltekit({ adapter: adapter() })] };
    `);
    await writeFile(resolve(fixture, 'src/app.html'), '<html><head>%sveltekit.head%</head><body><div>%sveltekit.body%</div></body></html>');
    await writeFile(resolve(fixture, 'src/routes/+server.js'), `
      process.on('sveltekit:shutdown', reason => console.log('shutdown:' + reason));
      export async function POST({ request }) { console.log("body-started"); return new Response(await request.text()); }
      export async function GET({ url, getClientAddress }) {
        console.log('request-started');
        await new Promise(resolve => setTimeout(resolve, Number(url.searchParams.get('delay') || 0)));
        return new Response(getClientAddress());
      }
    `);
    const build = spawnSync(process.execPath, [resolve(dependencies, 'vite/bin/vite.js'), 'build'], {
      cwd: fixture, encoding: 'utf8', env: process.env,
    });
    assert.equal(build.status, 0, build.stdout + build.stderr);
    for (const [limit, accepted, rejected] of [[undefined, 512 * 1024, 512 * 1024 + 1], ['1M', 600 * 1024, 1024 * 1024 + 1]]) {
      const server = await start(fixture, 'http://localhost:19473', { BODY_SIZE_LIMIT: limit });
      try {
        assert.ok(server.port, server.output());
        const headers = { 'content-type': 'application/octet-stream' };
        assert.equal((await send(server.port, '/', headers, 'POST', 'x'.repeat(accepted))).body.length, accepted);
        assert.equal((await send(server.port, '/', headers, 'POST', 'x'.repeat(rejected))).status, 413);
      } finally { await server.stop(); }
    }
    // No ORIGIN falls back to the existing explicit proxy contract.
    const proxy = await start(fixture, undefined, { PROTOCOL_HEADER: 'x-forwarded-proto', HOST_HEADER: 'x-forwarded-host',
      PORT_HEADER: 'x-forwarded-port', ADDRESS_HEADER: 'x-forwarded-for', XFF_DEPTH: '2', KEEP_ALIVE_TIMEOUT: '2', HEADERS_TIMEOUT: '3' });
    try {
      assert.ok(proxy.port, proxy.output());
      const headers = { 'x-forwarded-proto': 'http', 'x-forwarded-host': 'localhost', 'x-forwarded-port': '19473',
        'x-forwarded-for': '198.51.100.12, 192.0.2.2', origin: 'http://localhost:19473',
        'content-type': 'application/x-www-form-urlencoded' };
      assert.equal((await send(proxy.port, '/', headers, 'POST', 'x=1')).status, 200);
      const active = send(proxy.port, '/?delay=200', headers);
      const deadline = Date.now() + 5000;
      while (!proxy.output().includes('request-started') && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 10));
      assert.match(proxy.output(), /request-started/);
      const stopping = proxy.stop('SIGINT');
      const response = await active;
      assert.equal(response.status, 200); assert.equal(response.body, '198.51.100.12');
      await stopping; assert.match(proxy.output(), /shutdown:SIGINT/);
    } finally { if (proxy.child.exitCode === null) await proxy.stop(); }
    const stalled = await start(fixture, 'http://localhost:19473', { SHUTDOWN_TIMEOUT: '0' });
    try {
      assert.ok(stalled.port, stalled.output());
      const interrupted = new Promise(resolve => {
        const req = request({ hostname: '127.0.0.1', port: stalled.port, path: '/', method: 'POST',
          headers: { 'content-type': 'application/octet-stream', 'content-length': '100' } });
        req.on('error', error => resolve(error.code));
        req.write('incomplete');
      });
      const deadline = Date.now() + 5000;
      while (!stalled.output().includes('body-started') && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 10));
      assert.match(stalled.output(), /body-started/);
      const stopping = stalled.stop();
      assert.equal(await interrupted, 'ECONNRESET');
      await stopping; assert.match(stalled.output(), /shutdown:SIGTERM/);
    } finally { if (stalled.child.exitCode === null) await stalled.stop(); }
    // A policy file the server cannot read stops it before it listens.
    await writeFile(resolve(fixture, 'build/worker-csp.json'), '{"worker":"default-src \'none\'"}');
    const unreadable = await start(fixture, 'http://localhost:19473');
    if (unreadable.port) { await unreadable.stop(); assert.fail('Started with a worker-csp.json without "serviceWorker"'); }
    const [code] = await unreadable.exited;
    assert.notEqual(code, 0); assert.match(unreadable.output(), /Invalid build\/worker-csp\.json/);
  } finally { await rm(fixture, { recursive: true, force: true }); }
});
