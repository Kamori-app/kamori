import { createHash } from 'node:crypto';
import { accessSync, constants, existsSync, readdirSync, readFileSync, statSync, writeFileSync, mkdirSync, mkdtempSync, copyFileSync, renameSync, rmSync } from 'node:fs';
import { delimiter, dirname, join, resolve } from 'node:path';
import { homedir, tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

// The engine compiles SQLCipher's C sources, so its bytes depend on clang.
// The manifest records this version; build refuses any other clang.
export const engineClang = '23.1.6';
// Neither module ships the WASM name section: it only names functions in stack traces and the
// debugger, and it was most of the bytes the post-quantum crates add (stage 4 gate В2). The
// build is reproducible, so a local build of the same commit without this flag gives the same
// functions with their names when a stack trace needs them.
const bindgenBase = ['--target', 'web', '--remove-name-section'];
const outputsOf = name => [`${name}.d.ts`, `${name}.js`, `${name}_bg.wasm`, `${name}_bg.wasm.d.ts`];
export const artifacts = {
  // The crypto module of the sign-in and portal pages.
  crypto: { label: 'Web crypto WASM', directory: 'apps/web-frontend/src/lib/wasm/crypto-core-lib', name: 'crypto_core_lib', outputs: outputsOf('crypto_core_lib'),
    profile: 'wasm-crypto', buildArgs: ['build', '-p', 'crypto-core-lib', '--locked', '--profile', 'wasm-crypto', '--target', 'wasm32-unknown-unknown', '--features', 'wasm', '--no-default-features'],
    bindgenArgs: bindgenBase },
  // The sync engine, loaded only by the engine worker of the app.
  engine: { label: 'Web engine WASM', directory: 'apps/web-frontend/src/lib/wasm/kamori-engine', name: 'kamori_engine', outputs: outputsOf('kamori_engine'),
    profile: 'wasm-engine', buildArgs: ['build', '-p', 'crypto-core-lib', '--locked', '--profile', 'wasm-engine', '--target', 'wasm32-unknown-unknown', '--features', 'web-runner', '--no-default-features'],
    bindgenArgs: [...bindgenBase, '--out-name', 'kamori_engine'], clang: engineClang },
};
export const artifactDirectory = artifacts.crypto.directory;
export const outputs = artifacts.crypto.outputs;
// The canonical bytes come from this image on linux/amd64 (the CI runner). A
// build on any other machine is recorded as native: the check accepts it for
// intermediate commits, and the CI wasm job replaces it with the image's bytes.
const containerfile = 'scripts/wasm-builder/Containerfile';
const imagePlatform = 'linux/amd64';
const builderPlatforms = [imagePlatform, 'native'];
const guidance = 'Run bun run wasm:build from the repository root (or bun run wasm:build:native for an intermediate commit), ' +
  'then commit all generated files and manifest.';
const llvmGuidance = 'The engine build needs LLVM clang with the wasm32 target; Apple clang has none. Install LLVM ' +
  `${engineClang} (macOS: brew install llvm) and set CC_wasm32_unknown_unknown and AR_wasm32_unknown_unknown to its clang ` +
  'and llvm-ar, for example /opt/homebrew/opt/llvm/bin/clang and /opt/homebrew/opt/llvm/bin/llvm-ar.';
const read = (root, path) => readFileSync(join(root, path), 'utf8');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
// Compilers write source paths into the modules (panic locations, C file
// names). Both builds map the machine's directories to fixed prefixes, so the
// published modules hold no home directory and do not depend on the machine.
// The recipe names the placeholders only; build resolves them.
const pathPrefixes = [['<repository-root>', '/kamori'], ['<cargo-home>', '/cargo'], ['<rust-sysroot>', '/rustc']];
const rustflags = prefixes => prefixes.flatMap(([from, to]) => ['--remap-path-prefix', `${from}=${to}`]);
const cflags = prefixes => prefixes.map(([from, to]) => `-ffile-prefix-map=${from}=${to}`);
const machinePaths = ['/Users/', '/home/'];
// Compilers write the paths of source files (Rust panic locations, C file names).
// Every absolute one must sit under a mapped prefix: any other (/root, /private/var,
// /Volumes, /opt, /tmp, a Windows drive) names the machine that built the module.
// A relative path (a workspace file, `sqlite3.c`) or an API path (`/auth/refresh`,
// which names no source file) is no machine path.
const mappedPrefixes = pathPrefixes.map(([, to]) => `${to}/`);
const pathCharacters = String.raw`A-Za-z0-9_.@+~%=,\-`;
const absoluteSourcePath = new RegExp(String.raw`(?<![${pathCharacters}/\\:])(?:[A-Za-z]:\\|/)[${pathCharacters}/\\:]*?\.(?:rs|c|h|cc|cpp|cxx|hpp|inc|s|S)(?![A-Za-z0-9_])`, 'g');

/** The machine paths in a module's bytes: home directories, and source paths outside the mapped prefixes. */
export function machinePathsIn(bytes) {
  const text = Buffer.from(bytes).toString('latin1');
  return [
    ...machinePaths.filter(prefix => text.includes(prefix)),
    ...[...text.matchAll(absoluteSourcePath)].map(([path]) => path).filter(path => !mappedPrefixes.some(prefix => path.startsWith(prefix))),
  ];
}

function walk(root, path) {
  return readdirSync(join(root, path), { withFileTypes: true }).flatMap(entry => {
    const child = `${path}/${entry.name}`;
    return entry.isDirectory() ? walk(root, child) : [child];
  });
}

/** The platform a build records: linux/amd64 only inside the builder image on x64 Linux. */
export function buildPlatform(env = process.env, platform = process.platform, arch = process.arch) {
  return env.KAMORI_WASM_BUILDER === imagePlatform && platform === 'linux' && arch === 'x64' ? imagePlatform : 'native';
}

export function recipe(root, artifact = artifacts.crypto, platform = imagePlatform) {
  const toolchain = read(root, 'rust-toolchain.toml').match(/^channel\s*=\s*"([^"]+)"/m)?.[1];
  const bindgen = read(root, 'Cargo.lock').split('[[package]]').find(section => /^name = "wasm-bindgen"$/m.test(section))?.match(/^version = "([^"]+)"/m)?.[1];
  if (!toolchain || !bindgen) throw new Error('Cannot resolve Rust toolchain or wasm-bindgen version');
  return { rust: toolchain, wasmBindgen: bindgen, ...(artifact.clang ? { clang: artifact.clang } : {}), profile: artifact.profile, target: 'wasm32-unknown-unknown',
    cargoArgs: [...artifact.buildArgs, '--target-dir', '<target-directory>'],
    targetDirectory: { environment: 'CARGO_TARGET_DIR', fallback: 'target', relativeTo: 'repository-root' },
    rustflags: rustflags(pathPrefixes), cflags: cflags(pathPrefixes),
    bindgenArgs: artifact.bindgenArgs,
    builder: { containerfile: sha256(readFileSync(join(root, containerfile))), platform } };
}

export function inventory(root, kind, artifact = artifacts.crypto) {
  let paths;
  if (kind === 'inputs') {
    const members = read(root, 'Cargo.toml').match(/^members\s*=\s*\[([^\]]*)\]/m)?.[1];
    if (!members) throw new Error('Cannot resolve Cargo workspace members');
    const manifests = [...members.matchAll(/"([^"]+)"/g)].map(([, member]) => {
      // The current workspace uses explicit members. Fail closed on a future
      // glob rather than silently leaving a new manifest out of provenance.
      if (/[*?\[\]]/.test(member)) throw new Error(`Unsupported workspace member pattern: ${member}`);
      return `${member}/Cargo.toml`;
    });
    const packages = [...members.matchAll(/"([^"]+)"/g)].map(([, member]) => member).filter(member => member.startsWith('packages/'));
    // A package under packages/ that the workspace does not list would leave its sources out of provenance.
    for (const entry of readdirSync(join(root, 'packages'), { withFileTypes: true })) {
      const member = `packages/${entry.name}`;
      if (entry.isDirectory() && existsSync(join(root, member, 'Cargo.toml')) && !packages.includes(member)) {
        throw new Error(`Package outside the workspace members: ${member}`);
      }
    }
    paths = ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'scripts/web-crypto-wasm.mjs', ...manifests,
      ...packages.flatMap(member => walk(root, `${member}/src`).filter(path => path.endsWith('.rs'))),
      // Files a crate embeds with include_bytes! (password list of kamori-crypto).
      ...packages.flatMap(member => (existsSync(join(root, member, 'data')) ? walk(root, `${member}/data`) : []))];
    for (const optional of [...packages.map(member => `${member}/build.rs`), '.cargo/config', '.cargo/config.toml']) {
      if (existsSync(join(root, optional))) paths.push(optional);
    }
  } else {
    const directory = artifact.directory;
    paths = readdirSync(join(root, directory)).filter(name => name.startsWith(artifact.name)).map(name => `${directory}/${name}`);
    for (const name of artifact.outputs) if (!paths.includes(`${directory}/${name}`)) throw new Error(`Missing generated output: ${name}`);
  }
  return Object.fromEntries([...new Set(paths)].sort().map(path => [path, sha256(readFileSync(join(root, path)))]));
}

function checkArtifact(root, artifact) {
  try {
    const manifest = JSON.parse(read(root, `${artifact.directory}/manifest.json`));
    if (manifest.schema !== 1) throw new Error('Unsupported manifest schema');
    const platform = manifest.recipe?.builder?.platform;
    if (!builderPlatforms.includes(platform)) throw new Error(`Unknown builder platform ${platform}`);
    const expected = recipe(root, artifact, platform);
    if (manifest.recipe.builder.containerfile !== expected.builder.containerfile) throw new Error(`Builder ${containerfile.split('/').pop()} changed`);
    if (JSON.stringify(manifest.recipe) !== JSON.stringify(expected)) throw new Error('Build recipe changed');
    for (const kind of ['inputs', 'outputs']) {
      const actual = inventory(root, kind, artifact);
      const recorded = manifest[kind];
      if (!recorded || typeof recorded !== 'object' || Array.isArray(recorded)) throw new Error(`Invalid ${kind} inventory`);
      const changed = [...new Set([...Object.keys(actual), ...Object.keys(recorded)])].filter(path => actual[path] !== recorded[path]);
      if (changed.length) throw new Error(`Changed, added or missing ${kind}: ${changed.join(', ')}`);
    }
    for (const path of Object.keys(inventory(root, 'outputs', artifact))) {
      const bytes = readFileSync(join(root, path));
      const found = machinePathsIn(bytes);
      if (found.length) throw new Error(`Output holds a machine path: ${path} (${found.slice(0, 3).join(', ')})`);
    }
  } catch (error) {
    throw new Error(`${artifact.label} is stale or unverifiable: ${error.message}. ${guidance}`);
  }
}

export function check(root) {
  for (const artifact of Object.values(artifacts)) checkArtifact(root, artifact);
}

function executable(path) {
  try {
    accessSync(path, constants.X_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

function findCommand(command) {
  if (command.includes('/')) return executable(command) ? resolve(command) : undefined;
  return (process.env.PATH ?? '').split(delimiter).filter(Boolean).map(directory => join(directory, command)).find(executable);
}

// Finds the clang that compiles the engine's C sources (the wasm32 variables
// first, then PATH) and the llvm-ar that goes with it, and checks both.
function engineToolchain(staging) {
  const clang = findCommand(process.env.CC_wasm32_unknown_unknown || 'clang');
  if (!clang) throw new Error(`No clang found. ${llvmGuidance}`);
  const probe = join(staging, 'wasm32-probe.c');
  writeFileSync(probe, 'int kamori_wasm32_probe(void) { return 0; }\n');
  try {
    execFileSync(clang, ['--target=wasm32-unknown-unknown', '-c', probe, '-o', join(staging, 'wasm32-probe.o')], { stdio: 'pipe' });
  } catch {
    throw new Error(`${clang} cannot compile for wasm32-unknown-unknown. ${llvmGuidance}`);
  }
  const banner = execFileSync(clang, ['--version'], { encoding: 'utf8' }).split('\n')[0].trim();
  if (banner.match(/clang version (\d+\.\d+\.\d+)/)?.[1] !== engineClang) throw new Error(`clang must be ${engineClang}; found ${banner}`);
  const ar = process.env.AR_wasm32_unknown_unknown ? findCommand(process.env.AR_wasm32_unknown_unknown)
    : [join(dirname(clang), 'llvm-ar')].find(executable) ?? findCommand('llvm-ar');
  if (!ar) throw new Error(`No llvm-ar found. ${llvmGuidance}`);
  console.log(banner);
  return { CC_wasm32_unknown_unknown: clang, AR_wasm32_unknown_unknown: ar };
}

// The machine's directories behind the recipe's path placeholders, as rustc
// and clang flags for the child build.
function pathMapping(root) {
  const directories = {
    '<repository-root>': root,
    '<cargo-home>': resolve(process.env.CARGO_HOME || join(homedir(), '.cargo')),
    '<rust-sysroot>': execFileSync('rustc', ['--print', 'sysroot'], { cwd: root, encoding: 'utf8' }).trim(),
  };
  const prefixes = pathPrefixes.map(([placeholder, to]) => [directories[placeholder], to]);
  // cc splits CFLAGS on whitespace, so a directory with a space cannot be mapped.
  for (const [from] of prefixes) if (!from || /\s/.test(from)) throw new Error(`Cannot map the build path ${JSON.stringify(from)}`);
  return { CARGO_ENCODED_RUSTFLAGS: rustflags(prefixes).join('\x1f'), CFLAGS_wasm32_unknown_unknown: cflags(prefixes).join(' ') };
}

export function build(root) {
  const platform = buildPlatform();
  const expected = recipe(root, artifacts.crypto, platform);
  const target = resolve(root, process.env.CARGO_TARGET_DIR || 'target');
  for (const [command, version] of [['rustc', expected.rust], ['cargo', expected.rust], ['wasm-bindgen', expected.wasmBindgen]]) {
    const actual = execFileSync(command, ['--version'], { cwd: root, encoding: 'utf8' }).trim();
    if (actual.split(/\s+/)[1] !== version) throw new Error(`${command} must be ${version}; found ${actual}`);
    console.log(actual);
  }
  const staging = mkdtempSync(join(tmpdir(), 'kamori-wasm-build-'));
  try {
    const engineCompiler = engineToolchain(staging);
    const mapping = pathMapping(root);
    // Capture inputs before generation as well: concurrent source edits must not
    // bless an artifact built from a different source snapshot.
    const inputs = inventory(root, 'inputs');
    // Cargo writes both builds as crypto_core_lib.wasm (in the profile's own
    // directory), so each is bound right after it is built.
    for (const artifact of Object.values(artifacts)) {
      const env = { ...process.env, ...mapping, ...(artifact.clang ? engineCompiler : {}) };
      // Override Cargo configuration so generation consumes this build's output.
      execFileSync('cargo', [...artifact.buildArgs, '--target-dir', target], { cwd: root, stdio: 'inherit', env });
      const generated = join(staging, artifact.name);
      mkdirSync(generated);
      execFileSync('wasm-bindgen', [...artifact.bindgenArgs, '--out-dir', generated, join(target, expected.target, artifact.profile, 'crypto_core_lib.wasm')], { cwd: root, stdio: 'inherit' });
    }
    if (JSON.stringify(inventory(root, 'inputs')) !== JSON.stringify(inputs)) throw new Error('Inputs changed during generation; rerun build');
    for (const artifact of Object.values(artifacts)) {
      for (const name of artifact.outputs) {
        if (!existsSync(join(staging, artifact.name, name))) throw new Error(`Generation omitted ${name}; existing artifacts retained`);
      }
    }
    for (const artifact of Object.values(artifacts)) {
      const destination = join(root, artifact.directory);
      mkdirSync(destination, { recursive: true });
      for (const name of artifact.outputs) copyFileSync(join(staging, artifact.name, name), join(destination, name));
      const manifest = { schema: 1, recipe: recipe(root, artifact, platform), inputs, outputs: inventory(root, 'outputs', artifact) };
      const temporary = join(destination, 'manifest.json.tmp');
      writeFileSync(temporary, `${JSON.stringify(manifest, null, 2)}\n`);
      renameSync(temporary, join(destination, 'manifest.json'));
    }
    check(root);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

// podman, else docker; KAMORI_CONTAINER_ENGINE picks one (CI loads the image into docker).
function containerEngine() {
  const engine = process.env.KAMORI_CONTAINER_ENGINE ? findCommand(process.env.KAMORI_CONTAINER_ENGINE) : findCommand('podman') ?? findCommand('docker');
  if (!engine) throw new Error('The image build needs podman or docker. Without either, run bun run wasm:build:native for an intermediate commit.');
  return engine;
}

// Builds the image from the Containerfile (or takes KAMORI_WASM_BUILDER_IMAGE,
// built from it by CI) and runs the native build inside it on linux/amd64. The
// repository is mounted at /kamori; Cargo's target directory and home are
// volumes of their own, so the host's target/ is never shared.
export function buildInImage(root) {
  const engine = containerEngine();
  let image = process.env.KAMORI_WASM_BUILDER_IMAGE;
  if (!image) {
    image = `kamori-wasm-builder:${sha256(readFileSync(join(root, containerfile))).slice(0, 12)}`;
    execFileSync(engine, ['build', '--platform', imagePlatform, '--tag', image, '--file', join(root, containerfile), join(root, dirname(containerfile))],
      { cwd: root, stdio: 'inherit' });
  }
  // `label=disable`: on an SELinux host (Fedora, RHEL) the container cannot read an
  // unlabeled bind mount; this leaves the repository's labels untouched, unlike `:z`.
  execFileSync(engine, ['run', '--rm', '--platform', imagePlatform, '--security-opt', 'label=disable',
    '--volume', `${root}:/kamori`, '--volume', 'kamori-wasm-target:/kamori/target',
    '--volume', 'kamori-wasm-cargo:/cargo', '--workdir', '/kamori', '--env', 'CARGO_HOME=/cargo', '--env', 'CARGO_TARGET_DIR=/kamori/target',
    image, 'bun', 'scripts/web-crypto-wasm.mjs', 'build:native'], { cwd: root, stdio: 'inherit' });
  check(root);
  for (const artifact of Object.values(artifacts)) {
    const recorded = JSON.parse(read(root, `${artifact.directory}/manifest.json`)).recipe.builder.platform;
    if (recorded !== imagePlatform) throw new Error(`The image build recorded ${recorded}, not ${imagePlatform}: the image did not run on ${imagePlatform}`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
    if (process.argv[2] === 'build') buildInImage(root);
    else if (process.argv[2] === 'build:native') build(root);
    else if (process.argv[2] === 'check') check(root);
    else throw new Error('Usage: node scripts/web-crypto-wasm.mjs <check|build|build:native>');
    console.log(`Web crypto and engine WASM ${process.argv[2]} passed`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
