import { spawnSync } from "node:child_process";
import { createServer, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import { readFileSync } from "node:fs";

/** A request the mounted UI sent to its API, the host's own origin. */
export interface HostRequest {
  method: string;
  path: string;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

const build = (script: string, kind: string) => {
  const compiled = spawnSync("bun", [new URL(`../fixtures/${script}`, import.meta.url).pathname, kind], {
    encoding: "utf8", maxBuffer: 16 * 1024 * 1024,
  });
  if (compiled.status !== 0) throw new Error(compiled.stderr || compiled.stdout);
  return compiled.stdout;
};

// An ephemeral HTTP shell serves a freshly compiled production component tree.
// The web app's sync engine runs in a worker whose requests `page.route` does not
// see: for `invite`, the host serves that worker and the engine module, and the
// API requests that reach the host go to `api`, which answers with MessagePack.
export async function uiHost(kind: "desktop" | "admin" | "invite" | "twoFactor") {
  const fixture = build("uiGates.bundle.mjs", kind);
  const engineWorker = kind === "invite" ? build("webEngine.bundle.mjs", "app-worker") : undefined;
  const wasm = new URL("../../../apps/web-frontend/src/lib/wasm/", import.meta.url);
  const host = {
    origin: "",
    /** Answers the API requests that reach the host; unset, they get the page. */
    api: undefined as ((request: HostRequest) => Promise<Uint8Array>) | undefined,
    /** The API requests the host could not answer. */
    failures: [] as string[],
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    },
  };
  const server = createServer(async (request, response) => {
    if (request.url === "/fixture.js") {
      response.writeHead(200, { "content-type": "text/javascript" }); response.end(fixture);
    } else if (request.url === "/crypto_core_lib_bg.wasm") {
      response.writeHead(200, { "content-type": "application/wasm" });
      response.end(readFileSync(new URL("crypto-core-lib/crypto_core_lib_bg.wasm", wasm)));
    } else if (engineWorker && request.url === "/worker.ts") {
      response.writeHead(200, { "content-type": "text/javascript" }); response.end(engineWorker);
    } else if (engineWorker && request.url === "/kamori_engine_bg.wasm") {
      response.writeHead(200, { "content-type": "application/wasm" });
      response.end(readFileSync(new URL("kamori-engine/kamori_engine_bg.wasm", wasm)));
    } else if (host.api && request.url !== "/") {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.from(chunk));
      const url = new URL(request.url ?? "/", host.origin);
      try {
        const body = await host.api({ method: request.method ?? "GET", path: url.pathname, headers: request.headers, body: Buffer.concat(chunks) });
        response.writeHead(200, { "content-type": "application/msgpack" });
        response.end(body);
      } catch (error) {
        host.failures.push(`${request.method} ${url.pathname}: ${error}`);
        response.writeHead(500); response.end();
      }
    } else {
      response.writeHead(200, { "content-type": "text/html" });
      response.end('<!doctype html><html><body><script type="module" src="/fixture.js"></script></body></html>');
    }
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  host.origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return host;
}
