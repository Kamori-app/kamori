// The order of a log out after the engine stopped and the sign-out was recorded. The
// device keeps both of its promises before the server is asked, since that request
// can hang for up to 40 s (two requests of 20 s): a tab closed meanwhile still leaves
// the logout pending and no local unlock behind. The late answer only clears what it
// recorded itself, so it never undoes a sign-in that came in the meantime.

import {
  clearLogoutPending,
  logoutPendingScope,
  recordLogoutPending,
  signedOutScope,
  type SignInStorage,
} from "../engine/client";

export interface LogoutSteps {
  /** The account's scope; "" when it is not known (nothing is recorded then). */
  scope: string;
  storage?: SignInStorage | null;
  /** Forgets the key of the local unlock. */
  forgetLocalUnlock(): Promise<void>;
  /** Ends the session in this page: token, vault and state. */
  endLocally(): void;
  /**
   * Ends the session on the server; answers whether the server confirmed it.
   * `stillSignedOut` turns false once a sign-in came after this log out: the cookie
   * is the new session's then, and nothing may be sent with it.
   */
  logout(stillSignedOut: () => boolean): Promise<boolean>;
}

/** Runs the log out in its order and answers whether the server confirmed it. */
export async function logOutInOrder(steps: LogoutSteps): Promise<boolean> {
  const { scope, storage } = steps;
  const stillSignedOut = () => !scope || signedOutScope(storage) === scope;
  if (!stillSignedOut()) {
    // A sign-in came while the engine closed: the device's state and the cookie are
    // the new session's. This page lets go of its own session and touches neither.
    steps.endLocally();
    return false;
  }
  if (scope) recordLogoutPending(scope, storage);
  await steps.forgetLocalUnlock().catch(() => {});
  steps.endLocally();
  const confirmed = await steps.logout(stillSignedOut).catch(() => false);
  if (confirmed && scope && logoutPendingScope(storage) === scope) clearLogoutPending(storage);
  return confirmed;
}
