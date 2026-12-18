// A forward HTTP proxy for one browser context (`newContext({ proxy: { server } })`),
// in front of the acceptance stack's API. The web engine runs in a dedicated
// worker, whose requests `page.route` does not see, so the specs put this proxy
// between the browser and the API instead. The app keeps the API address of its
// build, so the page's and the engine worker's Content-Security-Policies are the
// production ones. The proxy logs every request for the API, and can hold chosen
// requests, refuse them, lose their answers, leave operations out of the log's
// pages, or report another usage of a space's log. Everything else the context
// loads (the web app itself) passes through untouched, outside the log and the rules.
import { decode, encode } from "@msgpack/msgpack";
import { createServer, request as forward, type IncomingHttpHeaders, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";

/** A request as the proxy saw it. */
export interface ProxiedRequest {
  method: string;
  /** The path with its query. */
  path: string;
  /** It carried an `Authorization: Bearer` header. */
  bearer: boolean;
  /** It carried cookies. */
  cookie: boolean;
  /** For `POST /operations`: the envelope's space and stream. */
  envelope?: { spaceId: string; streamId: string; clientOpId: string; keyEpoch: number };
  /** For a key rotation (`rotate-key`, or a member's `revoke`): the items it carries. */
  rotation?: { newKeyEpoch: number; baseSpaceSeq: number; snapshotStreams: string[]; quarantinedStreams: string[] };
  /** For `GET /operations`: the operations left out of the answer. */
  dropped?: string[];
  /** What the browser got: the status, or `held`, `lost`. */
  outcome: number | "held" | "lost" | "pending";
}

/** Which requests a rule takes. */
export type Match = (request: ProxiedRequest) => boolean;

type Rule =
  | { match: Match; kind: "hold"; held: (() => void)[] }
  | { match: Match; kind: "refuse"; status: number; code: string }
  | { match: Match; kind: "lose"; times: number };

export interface Hold {
  /** How many requests wait now. */
  readonly count: number;
  /** Sends the held requests on and stops holding. */
  release(): void;
}

/** Requests of the sync engine's log: reading it or appending to it. */
export const logReads = (spaceId?: string): Match => (request) =>
  request.method === "GET" &&
  request.path.startsWith("/operations?") &&
  (!spaceId || request.path.includes(`space_id=${spaceId}`));

export const appends = (spaceId?: string): Match => (request) =>
  request.method === "POST" && request.path === "/operations" && (!spaceId || request.envelope?.spaceId === spaceId);

/** Key rotations of the space: for an invite (`rotate-key`) or a member's removal (`revoke`). */
export const rotations = (spaceId: string): Match => (request) =>
  request.method === "POST" &&
  (request.path === `/spaces/${spaceId}/rotate-key` || new RegExp(`^/spaces/${spaceId}/members/[^/]+/revoke$`).test(request.path));

/** An operation of a log page, as `dropOperations` sees it. */
export interface LoggedOperation {
  spaceSeq: number;
  streamId: string;
  clientOpId: string;
}

/** A UUID as the API encodes it: text, or its 16 bytes. */
const uuidText = (value: unknown): string => {
  if (typeof value === "string") return value;
  const hex = Buffer.from(value as Uint8Array).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};

/** Headers that belong to the hop between the browser and the proxy, not to the request. */
const HOP_BY_HOP = ["proxy-connection", "proxy-authorization", "proxy-authenticate"];
const withoutHopHeaders = (headers: IncomingHttpHeaders): IncomingHttpHeaders =>
  Object.fromEntries(Object.entries(headers).filter(([name]) => !HOP_BY_HOP.includes(name)));

export class ApiProxy {
  /** The proxy's address, for the context's `proxy: { server }`. */
  readonly server: string;
  readonly log: ProxiedRequest[] = [];
  readonly #server: Server;
  /** The API, whose requests the proxy logs and rules. */
  readonly #target: URL;
  readonly #tunnels = new Set<Socket>();
  #rules: Rule[] = [];
  #drops: ((operation: LoggedOperation) => boolean)[] = [];
  #storage = new Map<string, Record<string, unknown>>();

  private constructor(server: Server, target: URL) {
    this.#server = server;
    this.#target = target;
    this.server = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  static async start(target = process.env.KAMORI_ACCEPTANCE_API_URL ?? "http://127.0.0.1:18080"): Promise<ApiProxy> {
    let proxy: ApiProxy | undefined;
    const server = createServer((request, response) => {
      void proxy!.#route(request, response).catch((error) => {
        if (!response.headersSent) response.writeHead(502);
        response.end(String(error));
      });
    });
    // `route.fetch()` runs in Node and reaches the page's origin through the
    // context's proxy with CONNECT, even for http. A blind tunnel serves it: what
    // goes through a tunnel is neither logged nor ruled, so a spec that sends API
    // requests with `context.request` would bypass the rules (none does today).
    server.on("connect", (request: IncomingMessage, client: Socket, head: Buffer) => {
      const tunnels = proxy!.#tunnels;
      const target = new URL(`http://${request.url}`);
      const upstream = connect(Number(target.port || 80), target.hostname, () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      });
      for (const socket of [client, upstream]) {
        tunnels.add(socket);
        socket.on("close", () => tunnels.delete(socket));
        socket.on("error", () => {
          client.destroy();
          upstream.destroy();
        });
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    proxy = new ApiProxy(server, new URL(target));
    return proxy;
  }

  /** Holds the requests `match` takes until `release`. */
  hold(match: Match): Hold {
    const rule = { match, kind: "hold" as const, held: [] as (() => void)[] };
    this.#rules.push(rule);
    return {
      get count() {
        return rule.held.length;
      },
      release: () => {
        this.#rules = this.#rules.filter((other) => other !== rule);
        for (const send of rule.held.splice(0)) send();
      },
    };
  }

  /** Answers the requests `match` takes with `status` and a Kamori error body, until `allow`. */
  refuse(match: Match, status: number, code = "service_unavailable"): { allow(): void } {
    const rule = { match, kind: "refuse" as const, status, code };
    this.#rules.push(rule);
    return { allow: () => (this.#rules = this.#rules.filter((other) => other !== rule)) };
  }

  /**
   * Leaves the operations `drop` takes out of the log's pages, as if the server had
   * never sent them: the page's cursor still moves past them. While any such rule
   * stands, every page is decoded and encoded again.
   */
  dropOperations(drop: (operation: LoggedOperation) => boolean): { allow(): void } {
    this.#drops.push(drop);
    return { allow: () => (this.#drops = this.#drops.filter((other) => other !== drop)) };
  }

  /**
   * Puts `storage` in place of the usage that the API's answers to reading and
   * appending to the space's log report (`StorageUsage`), as if the log were that full.
   */
  reportStorage(spaceId: string, storage: Record<string, unknown>): { allow(): void } {
    this.#storage.set(spaceId, storage);
    return { allow: () => void this.#storage.delete(spaceId) };
  }

  /** Sends the next `times` requests `match` takes to the API, and drops the answer. */
  loseAnswers(match: Match, times = 1): void {
    this.#rules.push({ match, kind: "lose", times });
  }

  /** The requests `match` takes, as logged so far. */
  seen(match: Match): ProxiedRequest[] {
    return this.log.filter(match);
  }

  async close(): Promise<void> {
    for (const rule of this.#rules) if (rule.kind === "hold") for (const send of rule.held.splice(0)) send();
    for (const socket of this.#tunnels) socket.destroy();
    this.#server.closeAllConnections();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  /** A request for the API goes to `#handle`; any other passes through untouched. */
  async #route(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const raw = request.url ?? "/";
    // A browser sends a proxy the whole address; a request sent to the proxy
    // itself (origin-form) is taken as one for the API.
    const url = /^https?:\/\//i.test(raw) ? new URL(raw) : new URL(raw, this.#target);
    if (url.origin !== this.#target.origin) {
      this.#passThrough(request, response, url);
      return;
    }
    await this.#handle(request, response, `${url.pathname}${url.search}`);
  }

  #passThrough(request: IncomingMessage, response: ServerResponse, url: URL): void {
    const upstream = forward(
      {
        host: url.hostname,
        port: url.port || 80,
        method: request.method,
        path: `${url.pathname}${url.search}`,
        headers: withoutHopHeaders(request.headers),
      },
      (answer) => {
        response.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(response);
      },
    );
    upstream.on("error", () => {
      if (!response.headersSent) response.writeHead(502);
      response.end();
    });
    request.pipe(upstream);
  }

  async #handle(request: IncomingMessage, response: ServerResponse, path: string): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    const body = Buffer.concat(chunks);
    const entry: ProxiedRequest = {
      method: request.method ?? "GET",
      path,
      bearer: /^Bearer /i.test(request.headers.authorization ?? ""),
      cookie: Boolean(request.headers.cookie),
      outcome: "pending",
    };
    if (entry.method === "POST" && entry.path === "/operations" && body.length) {
      try {
        const { envelope } = decode(body) as {
          envelope: { space_id: string; stream_id: string; client_op_id: string; key_epoch: number };
        };
        entry.envelope = {
          spaceId: envelope.space_id,
          streamId: envelope.stream_id,
          clientOpId: envelope.client_op_id,
          keyEpoch: Number(envelope.key_epoch),
        };
      } catch {
        // Not an append the proxy can read: it is passed on as it is.
      }
    }
    if (entry.method === "POST" && /^\/spaces\/[^/]+\/(rotate-key|members\/[^/]+\/revoke)$/.test(entry.path) && body.length) {
      try {
        const rotation = decode(body) as {
          new_key_epoch: number;
          base_space_seq: number;
          snapshots: { stream_id: unknown }[];
          quarantined_streams: unknown[];
        };
        entry.rotation = {
          newKeyEpoch: Number(rotation.new_key_epoch),
          baseSpaceSeq: Number(rotation.base_space_seq),
          snapshotStreams: rotation.snapshots.map((snapshot) => uuidText(snapshot.stream_id)),
          quarantinedStreams: rotation.quarantined_streams.map(uuidText),
        };
      } catch {
        // Not a rotation the proxy can read: it is passed on as it is.
      }
    }
    this.log.push(entry);
    // A preflight always passes, so the browser can read the answers it allows.
    const rule = entry.method === "OPTIONS" ? undefined : this.#rules.find((candidate) => candidate.match(entry));
    if (rule?.kind === "refuse") {
      entry.outcome = rule.status;
      const origin = request.headers.origin;
      response.writeHead(rule.status, {
        "content-type": "application/msgpack",
        ...(origin ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true", vary: "Origin" } : {}),
      });
      response.end(encode({ code: rule.code, message: "refused by the acceptance proxy", request_id: "acceptance-proxy" }));
      return;
    }
    if (rule?.kind === "hold") {
      entry.outcome = "held";
      await new Promise<void>((resolve) => rule.held.push(resolve));
    }
    let lose = false;
    if (rule?.kind === "lose") {
      rule.times -= 1;
      if (rule.times <= 0) this.#rules = this.#rules.filter((other) => other !== rule);
      lose = true;
    }
    await this.#forward(request, body, response, entry, lose);
  }

  #forward(request: IncomingMessage, body: Buffer, response: ServerResponse, entry: ProxiedRequest, lose: boolean): Promise<void> {
    return new Promise((resolve) => {
      const upstream = forward(
        {
          host: this.#target.hostname,
          port: this.#target.port,
          method: request.method,
          path: entry.path,
          headers: { ...withoutHopHeaders(request.headers), host: this.#target.host },
        },
        (answer) => {
          const chunks: Buffer[] = [];
          answer.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
          answer.on("end", () => {
            if (lose) {
              // The API has done the work; the browser sees the connection fail.
              entry.outcome = "lost";
              response.destroy();
            } else {
              entry.outcome = answer.statusCode ?? 502;
              let answered: Buffer = Buffer.concat(chunks);
              const headers = { ...answer.headers };
              if (this.#drops.length && entry.method === "GET" && entry.path.startsWith("/operations?") && answer.statusCode === 200) {
                answered = this.#withoutDropped(answered, entry);
                delete headers["transfer-encoding"];
                headers["content-length"] = String(answered.length);
              }
              const storage = this.#storageFor(entry);
              if (storage && answer.statusCode === 200) {
                answered = Buffer.from(encode({ ...(decode(answered) as Record<string, unknown>), storage }));
                delete headers["transfer-encoding"];
                headers["content-length"] = String(answered.length);
              }
              response.writeHead(answer.statusCode ?? 502, headers);
              response.end(answered);
            }
            resolve();
          });
        },
      );
      upstream.on("error", () => {
        entry.outcome = 502;
        if (!response.headersSent) response.writeHead(502);
        response.end();
        resolve();
      });
      upstream.end(body);
    });
  }

  /** The usage a `reportStorage` rule puts in the answer to this request, if any. */
  #storageFor(entry: ProxiedRequest): Record<string, unknown> | undefined {
    if (entry.method === "GET" && entry.path.startsWith("/operations?")) {
      const spaceId = new URLSearchParams(entry.path.slice("/operations?".length)).get("space_id");
      return spaceId ? this.#storage.get(spaceId) : undefined;
    }
    if (entry.method === "POST" && entry.path === "/operations" && entry.envelope) {
      return this.#storage.get(entry.envelope.spaceId);
    }
    return undefined;
  }

  /** The page without the operations a `dropOperations` rule takes, in the API's encoding. */
  #withoutDropped(answered: Buffer, entry: ProxiedRequest): Buffer {
    const page = decode(answered) as {
      operations: { space_seq: number; envelope: { stream_id: unknown; client_op_id: unknown } }[];
    };
    entry.dropped = [];
    page.operations = page.operations.filter((stored) => {
      const operation = {
        spaceSeq: Number(stored.space_seq),
        streamId: uuidText(stored.envelope.stream_id),
        clientOpId: uuidText(stored.envelope.client_op_id),
      };
      if (!this.#drops.some((drop) => drop(operation))) return true;
      entry.dropped!.push(operation.clientOpId);
      return false;
    });
    return Buffer.from(encode(page));
  }
}
