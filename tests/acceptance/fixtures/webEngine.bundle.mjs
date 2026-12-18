import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, extname, resolve } from "node:path";
// Bun does not rewrite `new Worker(new URL(…))`, so the stand pages and the
// workers are separate entries: `page` is the stand page, `pim` the stand page
// with the web app's PIM editors (`webEnginePim.ts`), `tabs` the page of a
// tab with the engine client (`webEngineTabs.ts`), `worker` is the web
// app's own engine worker with the stand's panic hook (`webEngineWorker.ts`),
// `helper` reads and writes OPFS for the tests, and `app-worker` is the web
// app's engine worker as it is, for the mounted UI gates. The engine glue keeps
// fetching its `.wasm` beside the worker bundle, as wasm-bindgen generated it.
const fixtures = dirname(new URL(import.meta.url).pathname);
const entries = {
  page: resolve(fixtures, "webEngine.ts"),
  pim: resolve(fixtures, "webEnginePim.ts"),
  tabs: resolve(fixtures, "webEngineTabs.ts"),
  worker: resolve(fixtures, "webEngineWorker.ts"),
  helper: resolve(fixtures, "opfsHelper.ts"),
  "app-worker": resolve(fixtures, "../../../apps/web-frontend/src/lib/engine/worker.ts"),
};
const entry = entries[process.argv[2]];
if (!entry) throw new Error("Usage: bun webEngine.bundle.mjs <page|pim|tabs|worker|helper|app-worker>");

// The editors are Svelte components: compile them with the web client's own
// compiler, and give them the shell's `browser` flag as the editor fixtures do.
const requireWeb = createRequire(new URL("../../../apps/web-frontend/package.json", import.meta.url));
const lib = resolve(fixtures, "../../../apps/web-frontend/src/lib");
const svelte = {
  name: "stand-svelte",
  setup(build) {
    const { compile } = requireWeb("svelte/compiler");
    build.onResolve({ filter: /^svelte$/ }, () => ({
      path: resolve(dirname(requireWeb.resolve("svelte/package.json")), "src/index-client.js"),
    }));
    build.onResolve({ filter: /^(?:\$lib|#lib)\// }, ({ path }) => ({
      path: resolve(lib, path.slice(5)) + (extname(path) ? "" : ".ts"),
    }));
    build.onResolve({ filter: /^\$app\/(?:environment|env)$/ }, () => ({ path: "environment", namespace: "environment" }));
    build.onLoad({ filter: /.*/, namespace: "environment" }, () => ({ contents: "export const browser = false;", loader: "js" }));
    build.onLoad({ filter: /\.svelte$/ }, async ({ path }) => ({
      contents: compile(await readFile(path, "utf8"), { filename: path, generate: "client" }).js.code,
      loader: "js",
      resolveDir: dirname(path),
    }));
  },
};
const bundle = await Bun.build({
  entrypoints: [entry], target: "browser", format: "esm",
  ...(process.argv[2] === "pim" ? { conditions: ["browser"], plugins: [svelte] } : {}),
});
if (!bundle.success) throw new AggregateError(bundle.logs, "Web engine stand build failed");
process.stdout.write(await bundle.outputs[0].text());
