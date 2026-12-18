import { decode, encode } from "@msgpack/msgpack";

const MSGPACK_CONTENT_TYPE = "application/msgpack";

/** Every request to the server is given up after this long, its body included. */
export const REQUEST_TIMEOUT_MS = 20_000;

/** The timers that end a request; tests replace them. */
export interface RequestTimers {
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

const browserTimers: RequestTimers = {
  setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/**
 * The time rules of a `GET`, as the engine's (`packages/kamori-engine/src/reads.rs`):
 * a `server_busy` is waited out, and the body gets the server's own deadline instead
 * of the request's 20 s, so that the page never gives up before the server does. Every
 * length is counted in `secondMs`, which tests shorten; `jitter` gives a number from
 * 0 to 1 for the random part of a pause.
 */
export interface ReadTiming {
  secondMs: number;
  jitter: () => number;
  /** The largest body read: {@link READ_BODY_MAX_BYTES} unless a test makes it smaller. */
  maxBodyBytes?: number;
}

export const READ_TIMING: ReadTiming = { secondMs: 1000, jitter: Math.random };

/** No headers in this long is a server that does not answer. */
const HEADERS_SECONDS = REQUEST_TIMEOUT_MS / 1000;
/** The longest pause in a body, as the server's idle write time. */
const IDLE_SECONDS = 30;
/** A body is given 90 s and its time at 40 000 B/s, at most 660 s. */
const BODY_BASE_SECONDS = 90;
const BODY_BYTES_PER_SECOND = 40_000;
const BODY_MAX_SECONDS = 660;
/** A `server_busy` is waited out for `Retry-After`, at least 5 s and at most 30 s... */
const BUSY_MIN_PAUSE_SECONDS = 5;
const BUSY_MAX_PAUSE_SECONDS = 30;
/** ...and up to 2 s more, so that tabs refused together do not come back together. */
const BUSY_MAX_JITTER_SECONDS = 2;
/** A read is sent at most this often while the server is busy. */
const BUSY_ATTEMPTS = 3;

/** How long the body of a read of `contentLength` bytes may take: the server's own deadline. */
export const readBodyDeadlineMs = (contentLength: number | null, timing: ReadTiming = READ_TIMING): number => {
  if (contentLength === null || !Number.isFinite(contentLength) || contentLength < 0) {
    return timing.secondMs * BODY_MAX_SECONDS;
  }
  return timing.secondMs * Math.min(BODY_BASE_SECONDS + contentLength / BODY_BYTES_PER_SECOND, BODY_MAX_SECONDS);
};

/** The pause before a read the server was too busy for is sent again. */
export const busyPauseMs = (retryAfter: number | undefined, timing: ReadTiming = READ_TIMING): number => {
  const asked = Math.min(Math.max(retryAfter ?? BUSY_MIN_PAUSE_SECONDS, BUSY_MIN_PAUSE_SECONDS), BUSY_MAX_PAUSE_SECONDS);
  const jitter = Math.min(Math.max(timing.jitter(), 0), 1) * BUSY_MAX_JITTER_SECONDS;
  return timing.secondMs * (asked + jitter);
};

export interface MsgpackRequestOptions {
  headers?: Record<string, string>;
  credentials?: RequestCredentials;
  timers?: RequestTimers;
  /**
   * How long a write may take, its body included: {@link REQUEST_TIMEOUT_MS} by
   * default. A `GET` follows {@link ReadTiming} instead.
   */
  timeoutMs?: number;
  /** The rules of a `GET`: {@link READ_TIMING} by default. */
  readTiming?: ReadTiming;
}

/**
 * A refusal with its status. `code` and `request_id` are set only when the body
 * is Kamori's own error, so a proxy's answer is told apart from the server's.
 */
export class HttpStatusError extends Error {
  readonly code?: string;
  readonly request_id?: string;
  /** The seconds of the answer's `Retry-After`, when it gave a number. */
  retryAfter?: number;

  constructor(
    message: string,
    public readonly status: number,
    kamori?: { code: string; request_id: string },
  ) {
    super(message);
    this.name = "HttpStatusError";
    if (kamori) {
      this.code = kamori.code;
      this.request_id = kamori.request_id;
    }
  }
}

/** The server did not answer in the request's time, {@link REQUEST_TIMEOUT_MS} by default. It has no status. */
export class RequestTimeoutError extends Error {
  constructor(timeoutMs = REQUEST_TIMEOUT_MS) {
    super(`The server did not answer within ${Math.round(timeoutMs / 1000)} seconds.`);
    this.name = "RequestTimeoutError";
  }
}

/**
 * The largest answer the page reads: the server's lone response cap at its default
 * budget (96 MiB less the largest page, 1 135 blocks of 64 KiB): the core's
 * `read_bounds::READ_BODY_MAX_BYTES` (`packages/kamori-crypto`), which
 * `rotationBounds.test.mjs` holds equal. The server never sends more.
 */
export const READ_BODY_MAX_BYTES = 1_135 * 64 * 1024;

/** An answer larger than {@link READ_BODY_MAX_BYTES}: not read on, never buffered whole. */
export class ResponseTooLargeError extends Error {
  constructor() {
    super("The server's answer is larger than Kamori reads.");
    this.name = "ResponseTooLargeError";
  }
}

/** The seconds of a `Retry-After` header, unless it is no number (a date is not read). */
const retryAfterOf = (response: Response): number | undefined => {
  const value = response.headers.get("retry-after")?.trim();
  if (!value || !/^\d+$/.test(value)) return undefined;
  return Number(value);
};

/** The form of Kamori's error codes: anything else is no code of the server's, and is never shown. */
const KAMORI_CODE = /^[a-z0-9_]{1,64}$/;

/** The longest error body read: Kamori's are a few hundred bytes. */
const ERROR_BODY_MAX_BYTES = 64 * 1024;

/**
 * Whether `error` carries Kamori's error body: `code`, `message` and `request_id`,
 * with a code of the server's form.
 */
export const isKamoriError = (error: unknown): boolean => {
  if (!error || typeof error !== "object") return false;
  const { code, message, request_id } = error as Record<string, unknown>;
  return typeof code === "string" && KAMORI_CODE.test(code) && typeof message === "string" && typeof request_id === "string";
};

/**
 * Reads a body of at most `cap` bytes: an announced length past it is refused before
 * the body, and the read stops at the byte past it. `onChunk` is told of every chunk.
 */
const readBody = async (
  response: Response,
  cap: number,
  onChunk?: () => void,
  reader: ReadableStreamDefaultReader<Uint8Array> | undefined = response.body?.getReader(),
): Promise<Uint8Array> => {
  const announced = Number(response.headers.get("content-length") ?? Number.NaN);
  if (Number.isFinite(announced) && announced > cap) {
    void reader?.cancel().catch(() => {});
    throw new ResponseTooLargeError();
  }
  if (!reader) {
    // An answer without a stream (a test's, for one) is read as a whole.
    const whole = new Uint8Array(await response.arrayBuffer());
    if (whole.length > cap) throw new ResponseTooLargeError();
    return whole;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > cap) {
      void reader.cancel().catch(() => {});
      throw new ResponseTooLargeError();
    }
    chunks.push(value);
    onChunk?.();
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    body.set(chunk, at);
    at += chunk.length;
  }
  return body;
};

/**
 * Turns a failed response into an error with the best message there is. Kamori
 * answers errors in MessagePack with all three fields; only that body is one.
 */
const statusError = async (response: Response): Promise<HttpStatusError> => {
  const fallback = `Request failed with status ${response.status}`;
  const contentType = response.headers.get("content-type") ?? "";
  try {
    // Every kind of body is read once, and never past 64 KiB: a proxy's page may not end.
    const bytes = await readBody(response, ERROR_BODY_MAX_BYTES);
    if (contentType.includes(MSGPACK_CONTENT_TYPE)) {
      const payload = decode(bytes);
      if (isKamoriError(payload)) {
        const { code, message, request_id } = payload as Record<string, string>;
        return new HttpStatusError(message, response.status, { code, request_id });
      }
      const message = (payload as { message?: unknown } | null)?.message;
      return new HttpStatusError(typeof message === "string" ? message : fallback, response.status);
    }
    const text = new TextDecoder().decode(bytes);
    if (contentType.includes("application/json")) {
      const payload = JSON.parse(text) as { message?: unknown } | null;
      const message = payload?.message;
      return new HttpStatusError(typeof message === "string" ? message : fallback, response.status);
    }
    return new HttpStatusError(text || fallback, response.status);
  } catch {
    // An unreadable body still has its status; a timeout is told by the caller.
    return new HttpStatusError(fallback, response.status);
  }
};

/** Kamori's own 503 `server_busy`: its response budget is full for now. */
const isServerBusy = (error: unknown): error is HttpStatusError =>
  error instanceof HttpStatusError && error.status === 503 && error.code === "server_busy";

const pauseFor = (timers: RequestTimers, ms: number): Promise<void> =>
  new Promise((resolve) => {
    timers.setTimeout(resolve, ms);
  });

/**
 * Sends a `GET` and decodes its answer under the rules of {@link ReadTiming}: its
 * headers within 20 s, then its body within the server's deadline and never 30 s
 * without a byte; a `server_busy` is waited out, three sends in all.
 */
const read = async <TResponse>(
  baseUrl: string,
  path: string,
  accessToken: string | null | undefined,
  options: MsgpackRequestOptions | undefined,
): Promise<TResponse> => {
  const timers = options?.timers ?? browserTimers;
  const timing = options?.readTiming ?? READ_TIMING;
  for (let attempt = 1; ; attempt++) {
    try {
      return await readOnce<TResponse>(baseUrl, path, accessToken, options, timers, timing);
    } catch (error) {
      if (attempt >= BUSY_ATTEMPTS || !isServerBusy(error)) throw error;
      await pauseFor(timers, busyPauseMs(error.retryAfter, timing));
    }
  }
};

const readOnce = async <TResponse>(
  baseUrl: string,
  path: string,
  accessToken: string | null | undefined,
  options: MsgpackRequestOptions | undefined,
  timers: RequestTimers,
  timing: ReadTiming,
): Promise<TResponse> => {
  const headers: Record<string, string> = {
    Accept: MSGPACK_CONTENT_TYPE,
    ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
    ...(options?.headers ?? {}),
  };
  const controller = new AbortController();
  // The deadline that ended the read, if one did.
  const ended: { by: RequestTimeoutError | null } = { by: null };
  const live = new Set<unknown>();
  const deadline = (ms: number, onEnd?: () => void) => {
    const handle = timers.setTimeout(() => {
      live.delete(handle);
      ended.by ??= new RequestTimeoutError(ms);
      controller.abort(ended.by);
      onEnd?.();
    }, ms);
    live.add(handle);
    return handle;
  };
  const clear = (handle: unknown) => {
    live.delete(handle);
    timers.clearTimeout(handle);
  };
  const headersTimer = deadline(timing.secondMs * HEADERS_SECONDS);
  try {
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
      method: "GET",
      headers,
      ...(options?.credentials ? { credentials: options.credentials } : {}),
      signal: controller.signal,
    });
    clear(headersTimer);
    const length = response.headers.get("content-length");
    const reader = response.ok ? response.body?.getReader() : undefined;
    const stop = () => void reader?.cancel(ended.by).catch(() => {});
    deadline(readBodyDeadlineMs(length === null ? null : Number(length), timing), stop);
    const idleMs = timing.secondMs * IDLE_SECONDS;
    let idle = deadline(idleMs, stop);
    if (!response.ok) {
      const error = await statusError(response);
      error.retryAfter = retryAfterOf(response);
      if (ended.by) throw ended.by;
      throw error;
    }
    const body = await readBody(
      response,
      timing.maxBodyBytes ?? READ_BODY_MAX_BYTES,
      () => {
        clear(idle);
        idle = deadline(idleMs, stop);
      },
      reader,
    );
    if (ended.by) throw ended.by;
    return decode(body) as TResponse;
  } catch (error) {
    // Whatever the abort broke, the cause is the deadline.
    if (ended.by) throw ended.by;
    throw error;
  } finally {
    for (const handle of [...live]) clear(handle);
  }
};

/** Sends one write and decodes its MessagePack answer, within its time ({@link REQUEST_TIMEOUT_MS}). */
const request = async <TResponse>(
  method: "POST" | "DELETE",
  baseUrl: string,
  path: string,
  accessToken: string | null | undefined,
  options: MsgpackRequestOptions | undefined,
  body?: Uint8Array,
): Promise<TResponse> => {
  const headers: Record<string, string> = {
    ...(body ? { "Content-Type": MSGPACK_CONTENT_TYPE } : {}),
    Accept: MSGPACK_CONTENT_TYPE,
    ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
    ...(options?.headers ?? {}),
  };
  const timers = options?.timers ?? browserTimers;
  const timeoutMs = options?.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const controller = new AbortController();
  const timeout = new RequestTimeoutError(timeoutMs);
  const timer = timers.setTimeout(() => controller.abort(timeout), timeoutMs);
  try {
    const response = await fetch(`${baseUrl.replace(/\/$/, "")}${path}`, {
      method,
      headers,
      ...(options?.credentials ? { credentials: options.credentials } : {}),
      ...(body ? { body: body as BodyInit } : {}),
      signal: controller.signal,
    });
    if (!response.ok) {
      const error = await statusError(response);
      error.retryAfter = retryAfterOf(response);
      // The body of the refusal did not come in time.
      if (controller.signal.aborted) throw timeout;
      throw error;
    }
    return decode(await readBody(response, READ_BODY_MAX_BYTES)) as TResponse;
  } catch (error) {
    // Whatever the abort broke, the cause is the timeout.
    if (controller.signal.aborted) throw timeout;
    throw error;
  } finally {
    timers.clearTimeout(timer);
  }
};

/** Sends a MessagePack `POST` and decodes its MessagePack response. */
export const postMsgpack = <TRequest, TResponse>(
  baseUrl: string,
  path: string,
  payload: TRequest,
  accessToken?: string | null,
  options?: MsgpackRequestOptions,
): Promise<TResponse> => request("POST", baseUrl, path, accessToken, options, encode(payload));

/**
 * Sends bytes that are MessagePack already as a `POST`, and decodes the answer. A
 * request that is sent again with them carries exactly the same body.
 */
export const postMsgpackBytes = <TResponse>(
  baseUrl: string,
  path: string,
  body: Uint8Array,
  accessToken?: string | null,
  options?: MsgpackRequestOptions,
): Promise<TResponse> => request("POST", baseUrl, path, accessToken, options, body);

/**
 * Sends a `GET` and decodes its MessagePack response, under the rules of every read
 * ({@link ReadTiming}).
 */
export const getMsgpack = <TResponse>(
  baseUrl: string,
  path: string,
  accessToken?: string | null,
  options?: MsgpackRequestOptions,
): Promise<TResponse> => read(baseUrl, path, accessToken, options);

/** Sends an authenticated `DELETE` and decodes its MessagePack response. */
export const deleteMsgpack = <TResponse>(
  baseUrl: string,
  path: string,
  accessToken?: string | null,
  options?: MsgpackRequestOptions,
): Promise<TResponse> => request("DELETE", baseUrl, path, accessToken, options);
