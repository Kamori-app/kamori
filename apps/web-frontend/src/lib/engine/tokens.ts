// Access tokens for the engine. The engine worker never sends cookies, so it
// cannot refresh the session itself: it asks the page, which keeps the session
// in its cookies, and the page answers with a token or with why it has none.
import { refreshFailure } from "#lib/auth/session-flow.js";
import type { AccessTokenAnswer, AccessTokenRefusal, AccessTokenReply, NeedAccessToken } from "./protocol";

/** How long the engine waits for the page's answer; then the page is `unavailable`. */
export const PAGE_ANSWER_TIMEOUT_MS = 20_000;

/** The page's session, as the engine's token answers need it. */
export interface PageSession {
  /** The access token the page holds now, if any. */
  getAccessToken(): string | null | undefined;
  /** The page's refresh through its cookies, `cloudApi.refresh`. */
  refresh(): Promise<{ access_token?: string | null; username?: string | null }>;
  /** Keeps the new token, so the page's own requests use it too. */
  onAccessTokenRotated?(token: string): void;
  /** The refresh got Kamori's 401: the session is over. */
  onSessionEnded?(): void;
}

/** The account an engine serves, which a refreshed session must still be. */
export interface EngineAccount {
  /** The engine's scope (`accountScope`). */
  scope: string;
  /** The scope of a username on this page's server: `accountScope(cloudBaseUrl, username)`. */
  scopeOf(username: string): Promise<string>;
}

/**
 * Answers the engine's requests for a token. The page's current token is given
 * unless it is the one the server has just refused; only then is the session
 * refreshed, once for every request that overlaps. A refresh that finds another
 * account's session than `account` (signed in in another tab) answers
 * `account_changed`, and its token goes neither to the engine nor to the page.
 */
export function accessTokenAnswers(
  session: PageSession,
  account: EngineAccount,
): (rejected: string | null) => Promise<AccessTokenAnswer> {
  let refreshing: Promise<AccessTokenAnswer> | null = null;
  const refresh = async (): Promise<AccessTokenAnswer> => {
    try {
      const rotated = await session.refresh();
      const token = typeof rotated?.access_token === "string" ? rotated.access_token.trim() : "";
      if (!token) return { code: "unavailable" };
      const username = typeof rotated?.username === "string" ? rotated.username : "";
      if (!username || (await account.scopeOf(username)) !== account.scope) return { code: "account_changed" };
      session.onAccessTokenRotated?.(token);
      return { token };
    } catch (error) {
      const code = refreshFailure(error) as AccessTokenRefusal;
      if (code === "session_ended") session.onSessionEnded?.();
      return { code };
    }
  };
  return (rejected) => {
    const current = session.getAccessToken();
    if (current && current !== rejected) return Promise.resolve({ token: current });
    refreshing ??= refresh().finally(() => {
      refreshing = null;
    });
    return refreshing;
  };
}

/** The part of the engine client a refreshed token goes to (`EngineClient.accessTokenRotated`). */
export interface RotatedTokenListener {
  accessTokenRotated(token: string): void;
}

/**
 * The page's `onAccessTokenRotated`: `keep` keeps the token for the page's own
 * requests, then the engine of `engine()`, if the page has one, is told it. A
 * refresh replaces the session and ends the token the engine holds; told at once,
 * the engine needs no 401 to learn the new one.
 */
export function alsoTellTheEngine(
  keep: (token: string) => void,
  engine: () => RotatedTokenListener | null,
): (token: string) => void {
  return (token) => {
    keep(token);
    engine()?.accessTokenRotated(token);
  };
}

/** The part of a Worker the page answers through. */
interface TokenChannel {
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
  postMessage(message: AccessTokenReply): void;
}

/** Answers every {@link NeedAccessToken} the engine worker posts. */
export function answerEngineTokenRequests(
  worker: TokenChannel,
  answers: (rejected: string | null) => Promise<AccessTokenAnswer>,
): void {
  worker.addEventListener("message", (event: MessageEvent<Partial<NeedAccessToken>>) => {
    const request = event.data;
    if (request?.type !== "needAccessToken" || typeof request.requestId !== "number") return;
    const { requestId } = request;
    const rejected = typeof request.rejected === "string" ? request.rejected : null;
    void answers(rejected).then(
      (answer) => worker.postMessage({ type: "accessToken", requestId, ...answer }),
      () => worker.postMessage({ type: "accessToken", requestId, code: "unavailable" }),
    );
  });
}

/** The timers of {@link engineTokenRequests}; tests replace them. */
export interface AnswerTimers {
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

const workerTimers: AnswerTimers = {
  setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
};

const REFUSALS: readonly string[] = ["session_ended", "unavailable", "offline", "account_changed"] satisfies AccessTokenRefusal[];

/** Only a token, or a refusal the engine knows; anything else is `unavailable`. */
function answerOf(reply: Partial<AccessTokenReply> & Record<string, unknown>): AccessTokenAnswer {
  if (typeof reply.token === "string" && reply.token.trim()) return { token: reply.token };
  if (typeof reply.code === "string" && REFUSALS.includes(reply.code)) return { code: reply.code as AccessTokenRefusal };
  return { code: "unavailable" };
}

/**
 * The engine worker's side: `ask` posts {@link NeedAccessToken} and waits for the
 * page's {@link AccessTokenReply}, which `receive` takes. A page that does not
 * answer in {@link PAGE_ANSWER_TIMEOUT_MS} is `unavailable`; its late answer is dropped.
 */
export function engineTokenRequests(post: (message: NeedAccessToken) => void, timers: AnswerTimers = workerTimers) {
  const waiting = new Map<number, (answer: AccessTokenAnswer) => void>();
  let nextId = 1;
  return {
    ask(rejected: string | null): Promise<AccessTokenAnswer> {
      const requestId = nextId++;
      return new Promise((resolve) => {
        const timer = timers.setTimeout(() => {
          waiting.delete(requestId);
          resolve({ code: "unavailable" });
        }, PAGE_ANSWER_TIMEOUT_MS);
        waiting.set(requestId, (answer) => {
          timers.clearTimeout(timer);
          waiting.delete(requestId);
          resolve(answer);
        });
        post({ type: "needAccessToken", requestId, rejected });
      });
    },
    receive(reply: Partial<AccessTokenReply> & Record<string, unknown>): void {
      if (typeof reply.requestId !== "number") return;
      waiting.get(reply.requestId)?.(answerOf(reply));
    },
  };
}
