import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, readdirSync, chmodSync, realpathSync, symlinkSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check, inventory, recipe, artifactDirectory, outputs, artifacts, engineClang, buildPlatform } from './web-crypto-wasm.mjs';

const engine = artifacts.engine;

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'kamori-wasm-guard-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const put = (path, data) => { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), data); };
  put('Cargo.toml', '[workspace]\nmembers = ["packages/crypto-core-lib", "packages/kamori-pim", "apps/cloud-server"]\n');
  put('Cargo.lock', '[[package]]\nname = "wasm-bindgen"\nversion = "0.2.127"\n');
  put('rust-toolchain.toml', '[toolchain]\nchannel = "1.99.0"\n');
  put('packages/crypto-core-lib/Cargo.toml', '[package]\nname = "crypto-core-lib"\n');
  put('packages/kamori-pim/Cargo.toml', '[package]\nname = "kamori-pim"\n');
  put('packages/kamori-pim/src/lib.rs', 'pub fn parse() {}');
  put('apps/cloud-server/Cargo.toml', '[package]\nname = "cloud-server"\n');
  put('packages/crypto-core-lib/src/lib.rs', 'pub fn encrypt() {}');
  put('packages/crypto-core-lib/src/nested/recovery.rs', 'pub fn recover() {}');
  put('scripts/web-crypto-wasm.mjs', 'fixture generator source');
  put('scripts/wasm-builder/Containerfile', 'FROM fixture-base\n');
  for (const name of outputs) put(`${artifactDirectory}/${name}`, `generated ${name}`);
  const manifest = `${artifactDirectory}/manifest.json`;
  put(manifest, JSON.stringify({ schema: 1, recipe: recipe(root), inputs: inventory(root, 'inputs'), outputs: inventory(root, 'outputs') }));
  for (const name of engine.outputs) put(`${engine.directory}/${name}`, `generated ${name}`);
  put(`${engine.directory}/manifest.json`, JSON.stringify({ schema: 1, recipe: recipe(root, engine),
    inputs: inventory(root, 'inputs'), outputs: inventory(root, 'outputs', engine) }));
  return { root, put, manifest, remove: path => rmSync(join(root, path)), read: path => readFileSync(join(root, path), 'utf8') };
}

test('valid generated inventory passes without compiler or network', t => { check(fixture(t).root); });

test('a file a crate embeds from its data/ directory is a build input', t => {
  const f = fixture(t);
  f.put('packages/kamori-pim/data/list.bin', 'first list');
  // Recorded once the file is there, the manifests pass; a changed file makes both stale.
  f.put(f.manifest, JSON.stringify({ schema: 1, recipe: recipe(f.root), inputs: inventory(f.root, 'inputs'), outputs: inventory(f.root, 'outputs') }));
  f.put(`${engine.directory}/manifest.json`, JSON.stringify({ schema: 1, recipe: recipe(f.root, engine),
    inputs: inventory(f.root, 'inputs'), outputs: inventory(f.root, 'outputs', engine) }));
  assert.ok(Object.keys(inventory(f.root, 'inputs')).includes('packages/kamori-pim/data/list.bin'));
  check(f.root);
  f.put('packages/kamori-pim/data/list.bin', 'second list');
  assert.throws(() => check(f.root), /WASM is stale or unverifiable: .*bun run wasm:build/);
});
for (const [name, mutate] of [
  ['source changed', f => f.put('packages/crypto-core-lib/src/lib.rs', 'changed')],
  ['source of a second package changed', f => f.put('packages/kamori-pim/src/lib.rs', 'changed')],
  ['build script of a second package added', f => f.put('packages/kamori-pim/build.rs', 'fn main() {}')],
  ['a package outside the workspace', f => f.put('packages/stray/Cargo.toml', '[package]\nname = "stray"\n')],
  ['nested source added', f => f.put('packages/crypto-core-lib/src/new/module.rs', 'added')],
  ['source deleted', f => f.remove('packages/crypto-core-lib/src/nested/recovery.rs')],
  ['workspace manifest changed', f => f.put('apps/cloud-server/Cargo.toml', 'changed')],
  ['workspace member added', f => { f.put('Cargo.toml', '[workspace]\nmembers = ["packages/crypto-core-lib", "apps/cloud-server", "apps/new"]'); f.put('apps/new/Cargo.toml', 'new'); }],
  ['lock changed', f => f.put('Cargo.lock', f.read('Cargo.lock') + '# changed')],
  ['toolchain changed', f => f.put('rust-toolchain.toml', '[toolchain]\nchannel = "1.100.0"')],
  ['generator changed', f => f.put('scripts/web-crypto-wasm.mjs', 'changed generator')],
  ['optional build script added', f => f.put('packages/crypto-core-lib/build.rs', 'fn main() {}')],
  ['cargo config added', f => f.put('.cargo/config.toml', '[build]\n')],
  ['output tampered', f => f.put(`${artifactDirectory}/crypto_core_lib_bg.wasm`, 'tampered')],
  ['output missing', f => f.remove(`${artifactDirectory}/crypto_core_lib.js`)],
  ['output added', f => f.put(`${artifactDirectory}/crypto_core_lib_unexpected.js`, 'extra')],
  ['manifest missing', f => f.remove(f.manifest)],
  ['manifest corrupt', f => f.put(f.manifest, '{not json')],
  ['manifest recipe tampered', f => { const m = JSON.parse(f.read(f.manifest)); m.recipe.profile = 'debug'; f.put(f.manifest, JSON.stringify(m)); }],
]) test(`rejects ${name} with regeneration guidance`, t => {
  const f = fixture(t); mutate(f);
  assert.throws(() => check(f.root), /bun run wasm:build/);
});

test('both artifacts are checked', t => {
  const engineManifest = `${engine.directory}/manifest.json`;
  for (const [name, mutate] of [
    ['engine output tampered', f => f.put(`${engine.directory}/kamori_engine_bg.wasm`, 'tampered')],
    ['engine output missing', f => f.remove(`${engine.directory}/kamori_engine.js`)],
    ['engine output added', f => f.put(`${engine.directory}/kamori_engine_unexpected.js`, 'extra')],
    ['engine manifest missing', f => f.remove(engineManifest)],
    ['engine recipe tampered', f => {
      const m = JSON.parse(f.read(engineManifest)); m.recipe.profile = 'release'; f.put(engineManifest, JSON.stringify(m));
    }],
    ['engine inputs stale', f => {
      const m = JSON.parse(f.read(engineManifest)); m.inputs['Cargo.lock'] = '0'.repeat(64); f.put(engineManifest, JSON.stringify(m));
    }],
  ]) {
    const f = fixture(t); mutate(f);
    assert.throws(() => check(f.root), /Web engine WASM is stale or unverifiable: .*bun run wasm:build/, name);
  }
  // The engine is a second module beside the crypto one, with its own profile, features and file names.
  const { root } = fixture(t);
  assert.equal(recipe(root).clang, undefined);
  const built = recipe(root, engine);
  assert.equal(built.profile, 'wasm-engine');
  assert.deepEqual(built.cargoArgs, ['build', '-p', 'crypto-core-lib', '--locked', '--profile', 'wasm-engine',
    '--target', 'wasm32-unknown-unknown', '--features', 'web-runner', '--no-default-features', '--target-dir', '<target-directory>']);
  assert.deepEqual(built.bindgenArgs, ['--target', 'web', '--remove-name-section', '--out-name', 'kamori_engine']);
  // Neither module ships the name section: it only names functions in stack traces, and the
  // reproducible build can restore it from the same commit.
  assert.deepEqual(recipe(root).bindgenArgs, ['--target', 'web', '--remove-name-section']);
  assert.equal(engine.directory, 'apps/web-frontend/src/lib/wasm/kamori-engine');
  assert.deepEqual(engine.outputs.toSorted(), ['kamori_engine.d.ts', 'kamori_engine.js', 'kamori_engine_bg.wasm', 'kamori_engine_bg.wasm.d.ts']);
});

test('a different clang version fails the check', t => {
  const f = fixture(t);
  const path = `${engine.directory}/manifest.json`;
  const m = JSON.parse(f.read(path));
  assert.equal(m.recipe.clang, engineClang);
  m.recipe.clang = '18.1.3';
  f.put(path, JSON.stringify(m));
  assert.throws(() => check(f.root), /Web engine WASM is stale or unverifiable: Build recipe changed.*bun run wasm:build/);
});

const manifestFor = (f, artifact, platform) => JSON.stringify({ schema: 1, recipe: recipe(f.root, artifact, platform),
  inputs: inventory(f.root, 'inputs'), outputs: inventory(f.root, 'outputs', artifact) });

test('the recipe names the builder image and platform', t => {
  const f = fixture(t);
  const containerfile = createHash('sha256').update(readFileSync(join(f.root, 'scripts/wasm-builder/Containerfile'))).digest('hex');
  for (const artifact of Object.values(artifacts)) {
    assert.deepEqual(recipe(f.root, artifact).builder, { containerfile, platform: 'linux/amd64' });
    assert.deepEqual(recipe(f.root, artifact, 'native').builder, { containerfile, platform: 'native' });
  }
  // The check accepts the image's bytes and native ones, and no other platform.
  for (const platform of ['linux/amd64', 'native']) {
    for (const artifact of Object.values(artifacts)) f.put(`${artifact.directory}/manifest.json`, manifestFor(f, artifact, platform));
    check(f.root);
  }
  f.put(`${engine.directory}/manifest.json`, manifestFor(f, engine, 'linux/arm64'));
  assert.throws(() => check(f.root), /Web engine WASM is stale or unverifiable: Unknown builder platform linux\/arm64.*bun run wasm:build/);
});

test('a changed Containerfile fails the check', t => {
  const f = fixture(t);
  f.put('scripts/wasm-builder/Containerfile', 'FROM another-base\n');
  assert.throws(() => check(f.root), /Web crypto WASM is stale or unverifiable: Builder Containerfile changed.*bun run wasm:build/);
});

test('the native build records linux/amd64 only inside the image on x64 Linux', () => {
  assert.equal(buildPlatform({ KAMORI_WASM_BUILDER: 'linux/amd64' }, 'linux', 'x64'), 'linux/amd64');
  assert.equal(buildPlatform({ KAMORI_WASM_BUILDER: 'linux/amd64' }, 'linux', 'arm64'), 'native');
  assert.equal(buildPlatform({ KAMORI_WASM_BUILDER: 'linux/amd64' }, 'darwin', 'x64'), 'native');
  assert.equal(buildPlatform({}, 'linux', 'x64'), 'native');
});

for (const home of ['/Users/someone/.cargo/registry/src/x.rs', '/home/someone/.rustup/toolchains/x/lib.rs']) {
  test(`rejects an output that holds a machine path (${home.split('/')[1]}) even when the manifest matches`, t => {
    for (const artifact of Object.values(artifacts)) {
      const f = fixture(t);
      f.put(`${artifact.directory}/${artifact.name}_bg.wasm`, `panic location ${home}:1:1`);
      f.put(`${artifact.directory}/manifest.json`, manifestFor(f, artifact));
      assert.throws(() => check(f.root), new RegExp(`${artifact.label} is stale or unverifiable: Output holds a machine path: ${artifact.directory}/${artifact.name}_bg\\.wasm`));
    }
  });
}

// Every absolute path of a source file in a module must sit under a mapped prefix.
for (const leaked of [
  '/root/.cargo/registry/src/index/x-1.0/src/lib.rs',
  '/private/var/folders/ab/cd/T/build/sqlite3.c',
  '/Volumes/Build/kamori/packages/crypto-core-lib/src/web_api.rs',
  '/opt/build/kamori/packages/crypto-core-lib/src/cache.rs',
  '/tmp/kamori/target/wasm32-unknown-unknown/release/build/x/out/sqlite3.h',
  'C:\\Users\\someone\\kamori\\src\\lib.rs',
]) {
  test(`rejects an output that holds a machine path outside the mapped prefixes (${leaked.slice(0, 12)})`, t => {
    for (const artifact of Object.values(artifacts)) {
      const f = fixture(t);
      f.put(`${artifact.directory}/${artifact.name}_bg.wasm`, `panic location \u0000${leaked}:1:1`);
      f.put(`${artifact.directory}/manifest.json`, manifestFor(f, artifact));
      assert.throws(() => check(f.root), /Output holds a machine path/);
    }
  });
}

test('accepts source paths under /kamori, /cargo and /rustc, relative paths and API paths', t => {
  for (const artifact of Object.values(artifacts)) {
    const f = fixture(t);
    f.put(`${artifact.directory}/${artifact.name}_bg.wasm`, [
      '/kamori/packages/crypto-core-lib/src/web_api.rs',
      '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.0/src/de.rs',
      '/rustc/0123456789abcdef/library/core/src/panicking.rs',
      'packages/crypto-core-lib/src/cache.rs',
      'sqlite3.c',
      '/auth/refresh',
      '/spaces/',
    ].join('\u0000'));
    f.put(`${artifact.directory}/manifest.json`, manifestFor(f, artifact));
    check(f.root);
  }
});

test('the committed web WASM outputs hold no home path', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const modules = join(root, 'apps/web-frontend/src/lib/wasm');
  const files = readdirSync(modules, { recursive: true }).filter(path => /\.(wasm|js)$/.test(path));
  assert.ok(files.length >= 4, files.join(', '));
  for (const path of files) {
    const bytes = readFileSync(join(modules, path));
    for (const home of ['/Users/', '/home/']) assert.equal(bytes.includes(home), false, `${path} holds ${home}`);
  }
});

// Subprocess command fixtures model Cargo's output selection, bindgen's input
// consumption and clang's wasm32 support, while executing the real generator CLI.
const command = String.raw`#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const name = path.basename(process.argv[1]);
const args = process.argv.slice(2);
const record = entry => fs.appendFileSync('invocations.jsonl', JSON.stringify({ name, ...entry }) + '\n');
if (name === 'rustc' && args[0] === '--print' && args[1] === 'sysroot') {
  console.log(path.resolve('toolchains/1.99.0-host'));
} else if (args[0] === '--version') {
  const banners = { 'wasm-bindgen': 'wasm-bindgen 0.2.127', clang: process.env.FAKE_CLANG_BANNER ?? 'Fake clang version ${engineClang} (fixture)', 'llvm-ar': 'LLVM version ${engineClang}' };
  console.log(banners[name] ?? name + ' 1.99.0');
} else if (name === 'clang') {
  // Apple clang has no WebAssembly backend: model it by refusing the wasm32 probe.
  if (process.env.FAKE_CLANG_NO_WASM || !args.includes('--target=wasm32-unknown-unknown')) {
    console.error("error: unable to create target: 'No available targets are compatible with triple \"wasm32-unknown-unknown\"'");
    process.exit(1);
  }
  fs.writeFileSync(args[args.indexOf('-o') + 1], 'probe object');
} else if (name === 'cargo') {
  const configured = fs.readFileSync('.cargo/config.toml', 'utf8').match(/target-dir = "([^"]+)"/)[1];
  const target = path.resolve(args.includes('--target-dir') ? args[args.indexOf('--target-dir') + 1] : process.env.CARGO_TARGET_DIR || configured);
  const profile = args.includes('--profile') ? args[args.indexOf('--profile') + 1] : 'release';
  const output = path.join(target, 'wasm32-unknown-unknown', profile, 'crypto_core_lib.wasm');
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, profile + ':' + fs.readFileSync('packages/crypto-core-lib/src/lib.rs'));
  record({ args, output, cc: process.env.CC_wasm32_unknown_unknown ?? null, ar: process.env.AR_wasm32_unknown_unknown ?? null,
    rustflags: process.env.CARGO_ENCODED_RUSTFLAGS ?? null, cflags: process.env.CFLAGS_wasm32_unknown_unknown ?? null });
} else if (name === 'podman' || name === 'docker') {
  record({ args });
  // Model the container: run the native build in the mounted repository.
  if (args[0] === 'run') {
    const result = require('node:child_process').spawnSync(process.execPath, ['scripts/web-crypto-wasm.mjs', 'build:native'], { stdio: 'inherit' });
    process.exit(result.status ?? 1);
  }
} else if (name === 'wasm-bindgen') {
  const input = args.at(-1);
  const out = args[args.indexOf('--out-dir') + 1];
  const stem = args.includes('--out-name') ? args[args.indexOf('--out-name') + 1] : path.basename(input, '.wasm');
  for (const file of [stem + '.js', stem + '.d.ts', stem + '_bg.wasm', stem + '_bg.wasm.d.ts']) {
    fs.writeFileSync(path.join(out, file), file.endsWith('.wasm') ? fs.readFileSync(input) : 'generated companion');
  }
  record({ args, input });
} else process.exit(1);
`;

function generator(t, environment = {}) {
  const f = fixture(t);
  f.put('scripts/web-crypto-wasm.mjs', readFileSync(new URL('./web-crypto-wasm.mjs', import.meta.url)));
  f.put('.cargo/config.toml', '[build]\ntarget-dir = "configured-cache"\n');
  f.put('packages/crypto-core-lib/src/lib.rs', 'fresh source bytes');
  const install = (directory, names, source = command) => {
    for (const name of names) {
      f.put(`${directory}/${name}`, source);
      chmodSync(join(f.root, directory, name), 0o755);
    }
  };
  install('commands', ['rustc', 'cargo', 'wasm-bindgen', 'clang', 'llvm-ar']);
  const env = { ...process.env, PATH: `${join(f.root, 'commands')}:${process.env.PATH}` };
  for (const name of ['CARGO_HOME', 'CARGO_TARGET_DIR', 'CC_wasm32_unknown_unknown', 'AR_wasm32_unknown_unknown', 'FAKE_CLANG_BANNER', 'FAKE_CLANG_NO_WASM',
    'KAMORI_WASM_BUILDER', 'KAMORI_WASM_BUILDER_IMAGE', 'KAMORI_CONTAINER_ENGINE']) delete env[name];
  Object.assign(env, typeof environment === 'function' ? environment(f.root) : environment);
  const run = (mode = 'build:native') => spawnSync(process.execPath, ['scripts/web-crypto-wasm.mjs', mode], { cwd: f.root, env, encoding: 'utf8' });
  const invocations = () => {
    try { return f.read('invocations.jsonl').trim().split('\n').map(line => JSON.parse(line)); } catch { return []; }
  };
  return { ...f, install, run, invocations };
}

for (const explicitTarget of [undefined, 'explicit-cache']) {
  test(`generator binds fresh Cargo output with configured target-dir (${explicitTarget ?? 'default'})`, t => {
    const f = generator(t, root => ({ CARGO_HOME: join(realpathSync(root), 'cargo-home'), ...(explicitTarget ? { CARGO_TARGET_DIR: explicitTarget } : {}) }));
    const canonical = join(f.root, explicitTarget ?? 'target');
    for (const profile of ['wasm-crypto', 'wasm-engine']) {
      f.put(`target/wasm32-unknown-unknown/${profile}/crypto_core_lib.wasm`, 'stale default artifact');
      f.put(`configured-cache/wasm32-unknown-unknown/${profile}/crypto_core_lib.wasm`, 'stale configured artifact');
    }
    const result = f.run();
    assert.equal(result.status, 0, result.stdout + result.stderr);
    check(f.root);
    assert.equal(f.read(`${artifactDirectory}/crypto_core_lib_bg.wasm`), 'wasm-crypto:fresh source bytes');
    assert.equal(f.read(`${engine.directory}/kamori_engine_bg.wasm`), 'wasm-engine:fresh source bytes');
    // The crypto module is built and bound first; each bindgen run consumes the build just before it.
    const calls = f.invocations();
    assert.deepEqual(calls.map(call => call.name), ['cargo', 'wasm-bindgen', 'cargo', 'wasm-bindgen']);
    const [cryptoCargo, cryptoBindgen, engineCargo, engineBindgen] = calls;
    assert.equal(cryptoBindgen.input, cryptoCargo.output);
    assert.equal(engineBindgen.input, engineCargo.output);
    assert.equal(realpathSync(cryptoCargo.output), realpathSync(join(canonical, `wasm32-unknown-unknown/${artifacts.crypto.profile}/crypto_core_lib.wasm`)));
    assert.equal(realpathSync(engineCargo.output), realpathSync(join(canonical, 'wasm32-unknown-unknown/wasm-engine/crypto_core_lib.wasm')));
    assert.deepEqual(engineCargo.args.slice(0, -2), recipe(f.root, engine).cargoArgs.slice(0, -2));
    assert.deepEqual(cryptoBindgen.args.slice(0, 3), ['--target', 'web', '--remove-name-section']);
    assert.deepEqual(engineBindgen.args.slice(0, 5), ['--target', 'web', '--remove-name-section', '--out-name', 'kamori_engine']);
    // The engine's C sources are compiled by the clang found on PATH, with the llvm-ar beside it.
    assert.equal(engineCargo.cc, join(f.root, 'commands/clang'));
    assert.equal(engineCargo.ar, join(f.root, 'commands/llvm-ar'));
    assert.equal(JSON.parse(f.read(`${engine.directory}/manifest.json`)).recipe.clang, engineClang);
    // Both builds map the machine's paths to fixed prefixes; the manifests name only the placeholders.
    const root = realpathSync(f.root);
    const prefixes = [[root, '/kamori'], [join(root, 'cargo-home'), '/cargo'], [join(root, 'toolchains/1.99.0-host'), '/rustc']];
    for (const call of [cryptoCargo, engineCargo]) {
      assert.deepEqual(call.rustflags.split('\x1f'), prefixes.flatMap(([from, to]) => ['--remap-path-prefix', `${from}=${to}`]));
      assert.deepEqual(call.cflags.split(' '), prefixes.map(([from, to]) => `-ffile-prefix-map=${from}=${to}`));
    }
    for (const artifact of Object.values(artifacts)) {
      const written = f.read(`${artifact.directory}/manifest.json`);
      assert.equal(written.includes(root), false);
      assert.deepEqual(JSON.parse(written).recipe.rustflags, ['--remap-path-prefix', '<repository-root>=/kamori',
        '--remap-path-prefix', '<cargo-home>=/cargo', '--remap-path-prefix', '<rust-sysroot>=/rustc']);
      assert.deepEqual(JSON.parse(written).recipe.cflags, ['-ffile-prefix-map=<repository-root>=/kamori',
        '-ffile-prefix-map=<cargo-home>=/cargo', '-ffile-prefix-map=<rust-sysroot>=/rustc']);
    }
    for (const profile of ['wasm-crypto', 'wasm-engine']) {
      assert.equal(f.read(`configured-cache/wasm32-unknown-unknown/${profile}/crypto_core_lib.wasm`), 'stale configured artifact');
      if (explicitTarget) assert.equal(f.read(`target/wasm32-unknown-unknown/${profile}/crypto_core_lib.wasm`), 'stale default artifact');
    }
  });
}

test('the generator takes clang and llvm-ar from the wasm32 variables', t => {
  const f = generator(t, root => ({
    CC_wasm32_unknown_unknown: join(root, 'llvm/bin/clang'), AR_wasm32_unknown_unknown: join(root, 'llvm/bin/llvm-ar'),
  }));
  // The clang on PATH has no wasm32 target, as on macOS; the variables win.
  f.install('commands', ['clang', 'llvm-ar'], '#!/bin/sh\nexit 1\n');
  f.install('llvm/bin', ['clang', 'llvm-ar']);
  const result = f.run();
  assert.equal(result.status, 0, result.stdout + result.stderr);
  check(f.root);
  const engineCargo = f.invocations().filter(call => call.name === 'cargo')[1];
  assert.equal(engineCargo.cc, join(f.root, 'llvm/bin/clang'));
  assert.equal(engineCargo.ar, join(f.root, 'llvm/bin/llvm-ar'));
});

for (const [name, environment, pattern] of [
  ['a clang without the wasm32 target', { FAKE_CLANG_NO_WASM: '1' }, /needs LLVM clang with the wasm32 target/],
  ['a different clang version', { FAKE_CLANG_BANNER: 'Ubuntu clang version 18.1.3 (1ubuntu1)' },
    new RegExp(`clang must be ${engineClang.replaceAll('.', '\\.')}; found Ubuntu clang version 18\\.1\\.3`)],
]) test(`the generator refuses ${name} before building anything`, t => {
  const f = generator(t, environment);
  const before = { crypto: f.read(`${artifactDirectory}/manifest.json`), engine: f.read(`${engine.directory}/manifest.json`) };
  const result = f.run();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, pattern);
  assert.deepEqual(f.invocations().filter(call => call.name === 'cargo'), []);
  assert.equal(f.read(`${artifactDirectory}/manifest.json`), before.crypto);
  assert.equal(f.read(`${engine.directory}/manifest.json`), before.engine);
});

test('a native build passes the local check', t => {
  const f = generator(t);
  const result = f.run('build:native');
  assert.equal(result.status, 0, result.stdout + result.stderr);
  check(f.root);
  for (const artifact of Object.values(artifacts)) {
    assert.equal(JSON.parse(f.read(`${artifact.directory}/manifest.json`)).recipe.builder.platform, 'native');
  }
});

// The image tests see only the fake commands and node, never a real podman or docker.
function imageGenerator(t, environment = {}) {
  return generator(t, root => {
    mkdirSync(join(root, 'node-bin'));
    symlinkSync(process.execPath, join(root, 'node-bin/node'));
    return { PATH: `${join(root, 'commands')}:${join(root, 'node-bin')}`, ...environment };
  });
}

test('the image build runs the native build in the pinned linux/amd64 image', t => {
  // No podman on PATH: the image build takes docker.
  const f = imageGenerator(t);
  f.install('commands', ['docker']);
  const result = f.run('build');
  const engineCalls = f.invocations().filter(call => call.name === 'docker');
  const containerfile = createHash('sha256').update(f.read('scripts/wasm-builder/Containerfile')).digest('hex');
  const image = `kamori-wasm-builder:${containerfile.slice(0, 12)}`;
  const root = realpathSync(f.root);
  assert.deepEqual(engineCalls.map(call => call.args), [
    ['build', '--platform', 'linux/amd64', '--tag', image, '--file', join(root, 'scripts/wasm-builder/Containerfile'), join(root, 'scripts/wasm-builder')],
    ['run', '--rm', '--platform', 'linux/amd64', '--security-opt', 'label=disable', '--volume', `${root}:/kamori`, '--volume', 'kamori-wasm-target:/kamori/target',
      '--volume', 'kamori-wasm-cargo:/cargo', '--workdir', '/kamori', '--env', 'CARGO_HOME=/cargo', '--env', 'CARGO_TARGET_DIR=/kamori/target',
      image, 'bun', 'scripts/web-crypto-wasm.mjs', 'build:native'],
  ]);
  // The fake container is this host, so its build records native bytes, which the image build refuses.
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /The image build recorded native, not linux\/amd64/);
});

test('the image build takes the engine and a prebuilt image from the environment', t => {
  const f = imageGenerator(t, { KAMORI_CONTAINER_ENGINE: 'docker', KAMORI_WASM_BUILDER_IMAGE: 'kamori-wasm-builder:ci' });
  f.install('commands', ['docker', 'podman']);
  f.run('build');
  const calls = f.invocations().filter(call => call.name === 'docker' || call.name === 'podman');
  assert.deepEqual(calls.map(call => [call.name, call.args[0]]), [['docker', 'run']]);
  assert.ok(calls[0].args.includes('kamori-wasm-builder:ci'));
});

// Every download in the builder image is checked against a SHA-256 pinned in the
// Containerfile; nothing is fetched by name or version alone (rustup, a cargo
// install from the registry, wget, git, ADD of a URL).
function unpinnedFetches(containerfile) {
  const instructions = containerfile.replace(/\\\n/g, ' ').split('\n').map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  const problems = [];
  for (const instruction of instructions) {
    if (/^ADD\s+\S*:\/\//i.test(instruction)) problems.push(`ADD of a URL: ${instruction}`);
    if (!/^RUN\s/i.test(instruction)) continue;
    const commands = instruction.slice(4).split(/;|&&|\|\|/).map(command => command.trim());
    commands.forEach((command, index) => {
      // The command word, after any VAR=value assignments.
      const words = command.split(/\s+/).filter((word, at, all) => !all.slice(0, at + 1).every(prefix => /^[A-Za-z_][A-Za-z0-9_]*=/.test(prefix)));
      const [program, subcommand] = words;
      if (program === 'wget' || program === 'git') problems.push(`unchecked fetch: ${command}`);
      if (program === 'rustup' && /^(target|component|toolchain|update|install)$/.test(subcommand ?? '')) problems.push(`rustup download without a checksum: ${command}`);
      if (program === 'cargo' && subcommand === 'install' && !(words.includes('--path') && words.includes('--locked'))) problems.push(`cargo install from the registry: ${command}`);
      if (program === 'curl') {
        const option = words.findIndex(word => word === '--output' || /^-[A-Za-z]*o$/.test(word));
        const file = option >= 0 ? words[option + 1] : undefined;
        const checked = file && commands.slice(index + 1).some(later =>
          new RegExp(String.raw`^echo '[0-9a-f]{64}  ${file.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}' \| sha256sum -c -$`).test(later));
        if (!checked) problems.push(`download without a pinned SHA-256: ${command}`);
      }
    });
  }
  return problems;
}

test('every remote fetch in the builder Containerfile is checked against a pinned SHA-256', () => {
  const containerfile = readFileSync(new URL('./wasm-builder/Containerfile', import.meta.url), 'utf8');
  assert.deepEqual(unpinnedFetches(containerfile), []);
  // The lint itself catches each unpinned form.
  for (const bad of [
    'RUN curl -fsSLo a.tar.xz https://example.org/a.tar.xz; tar -xJf a.tar.xz',
    "RUN curl -fsSLo a.tar.xz https://example.org/a.tar.xz; echo 'abc  a.tar.xz' | sha256sum -c -",
    "RUN echo '" + '0'.repeat(64) + "  a.tar.xz' | sha256sum -c -; curl -fsSLo a.tar.xz https://example.org/a.tar.xz",
    'RUN rustup target add wasm32-unknown-unknown',
    'RUN cargo install wasm-bindgen-cli --version 0.2.130 --locked',
    'RUN set -eux; \\\n    wget https://example.org/a',
    'ADD https://example.org/a.tar.xz /tmp/',
  ]) assert.equal(unpinnedFetches(bad).length, 1, bad);
  assert.deepEqual(unpinnedFetches("RUN curl -fsSLo a.tar.xz https://example.org/a.tar.xz; \\\n    echo '" + '0'.repeat(64) + "  a.tar.xz' | sha256sum -c -"), []);
});
