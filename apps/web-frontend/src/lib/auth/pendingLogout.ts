// A log out the server did not confirm (offline, a timeout, 5xx). The page has
// signed out on this device all the same and kept the sign-out (`SIGNED_OUT_KEY`),
// which stops any automatic restore of the session; the account's scope is kept as
// pending (`LOGOUT_PENDING_KEY`), and the page logs out again when the server answers.

import {
  clearLogoutPending,
  logoutPendingScope,
  signedOutScope,
  type SignInStorage,
} from "../engine/client";
import { refreshFailure } from "./session-flow.js";

export interface PendingLogoutServer {
  /** Refreshes through the cookie: the account it names and a token of its session. */
  refresh(): Promise<{ access_token: string; username?: string }>;
  logout(accessToken: string): Promise<unknown>;
  /** The scope (`accountScope`) of `username` on this server. */
  scopeOf(username: string): Promise<string>;
  storage?: SignInStorage | null;
}

/**
 * Whether the page may restore a session from the cookie on its own: not after a
 * sign-out on this device, until the next sign-in. The cookie of a logout the
 * server did not confirm can still work; it unlocks nothing until someone signs in.
 */
export const automaticRestoreAllowed = (storage?: SignInStorage | null): boolean =>
  signedOutScope(storage) === null;

let running: Promise<boolean> | null = null;

/**
 * Logs out again the account whose logout is pending, and answers whether nothing
 * is pending any more. The token of the refresh is used for that logout only, and
 * only if the cookie still holds that account's session: a session of another
 * account is neither ended nor kept.
 */
export function finishPendingLogout(server: PendingLogoutServer): Promise<boolean> {
  running ??= endPendingSession(server).finally(() => {
    running = null;
  });
  return running;
}

async function endPendingSession(server: PendingLogoutServer): Promise<boolean> {
  const pending = logoutPendingScope(server.storage);
  if (!pending) return true;
  let rotated: { access_token: string; username?: string };
  try {
    rotated = await server.refresh();
  } catch (error) {
    // Kamori's 401: the session has ended already.
    if (refreshFailure(error) !== "session_ended") return false;
    clearLogoutPending(server.storage);
    return true;
  }
  const username = rotated.username?.trim() ?? "";
  if (!username || (await server.scopeOf(username)) !== pending) {
    // The cookie no longer holds that account's session: nothing of it is left here.
    clearLogoutPending(server.storage);
    return true;
  }
  // A sign-in during the refresh cleared the pending logout: the cookie is the new
  // session's, and the logout would end it.
  if (logoutPendingScope(server.storage) !== pending) return true;
  try {
    await server.logout(rotated.access_token);
  } catch {
    return false;
  }
  clearLogoutPending(server.storage);
  return true;
}
