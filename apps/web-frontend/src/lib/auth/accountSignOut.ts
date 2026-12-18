// The web app's log out, in its order. The layout and the acceptance fixture
// call this one function.

import { get } from "svelte/store";

import { cloudApi } from "../api/cloud";
import type { SpaceStatus } from "../engine/protocol";
import { signedOutScope, type EngineClient } from "../engine/client";
import { accountScope, activeWebVaultScope, forgetMasterKeyForLocalUnlock, lockWebVault } from "../cryptoVault";
import { locale } from "../i18n";
import { appState } from "../stores/app";
import { resetSyncState } from "../stores/sync";
import { signOutEngine } from "../sync/engineSession";
import { logoutText, type UnsentAtLogout } from "../sync/engineText";
import { bestEffortLogoutWithRefresh } from "./session-flow.js";
import { showLogoutNotice } from "./logoutNotice";
import { logOutInOrder } from "./logoutOrder";
import { finishPendingLogout } from "./pendingLogout";
import { tokenStore } from "./tokenStore";

/**
 * Logs the account out. The engine stops in every tab of the account first, and the
 * sign-out is kept on the device, so that a tab that misses the message, or a page
 * back from the back-forward cache, signs out without asking the server. Then the
 * server ends the session; if it cannot be reached, the page signs out on this
 * device all the same, says so, and keeps the logout pending until the server
 * answers ({@link logOutPendingSession}). Answers whether the server confirmed it.
 */
export async function signOutOfAccount(): Promise<{ confirmed: boolean }> {
  const { cloudBaseUrl, currentUsername } = get(appState);
  const username = currentUsername.trim();
  let scope = activeWebVaultScope();
  if (!scope && username) scope = await accountScope(cloudBaseUrl, username).catch(() => "");
  // Told to the account's tabs whatever the state of this page's engine client.
  let unsent: UnsentAtLogout = "unknown";
  await signOutEngine(scope || undefined, undefined, {
    beforeEnd: async (client) => {
      unsent = await unsentEditsOf(client);
    },
  });
  // The token of the session to end, taken before this page lets go of it.
  const accessToken = tokenStore.getAccessToken();
  const confirmed = await logOutInOrder({
    scope,
    // An explicit log out forgets the key that unlocks this browser's data without a
    // password (the owner's choice): the next sign-in here needs the password or the
    // Data Recovery Kit, and the message says so. The engine's cache in OPFS stays on
    // purpose. It is encrypted, and it reopens after the next sign-in of the account,
    // so that edits not sent yet are not lost.
    forgetLocalUnlock: async () => {
      if (username) await forgetMasterKeyForLocalUnlock(cloudBaseUrl, username);
    },
    endLocally: () => {
      tokenStore.clear();
      lockWebVault();
      resetSyncState();
      appState.update((state) => ({
        ...state,
        currentUsername: "",
        accessToken: null,
        totpContinuationToken: null,
        collections: [],
      }));
    },
    logout: (stillSignedOut) =>
      bestEffortLogoutWithRefresh({
        accessToken,
        logout: (token: string) => cloudApi.logout(cloudBaseUrl, token),
        // A refresh after a later sign-in would name the new session: not sent.
        refresh: () =>
          stillSignedOut() ? cloudApi.refresh(cloudBaseUrl) : Promise.reject(new Error("a sign-in came after the log out")),
        // The refreshed token ends the session and is never kept.
        onAccessTokenRotated: () => {},
      }),
  });
  // A sign-in came meanwhile (in this tab or another): the notice would be stale.
  if (scope && signedOutScope() !== scope) return { confirmed };
  const language = get(locale);
  // Kept until the user hides it or signs in: it says what the next sign-in here needs.
  showLogoutNotice(logoutText(confirmed, unsent, language), confirmed ? "success" : "warning");
  return { confirmed };
}

/** How long the log out waits for the engine to say what stays unsent. */
const UNSENT_QUESTION_MS = 2_000;

/** Whether the account's engine holds edits not sent yet; "unknown" if it cannot say in time. */
async function unsentEditsOf(client: Partial<EngineClient> | null): Promise<UnsentAtLogout> {
  if (!client?.call) return "unknown";
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const statuses = await Promise.race([
      client.call("spaceStatuses", []) as Promise<SpaceStatus[]>,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("no answer")), UNSENT_QUESTION_MS);
      }),
    ]);
    return statuses.some((status) => status.pending + status.blocked + status.waitingForKeys > 0) ? "some" : "none";
  } catch {
    return "unknown";
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Logs out on the server the session whose logout it did not confirm, if one is
 * pending; quietly, in the background. Answers whether nothing is pending any more.
 */
export function logOutPendingSession(cloudBaseUrl: string = get(appState).cloudBaseUrl): Promise<boolean> {
  return finishPendingLogout({
    refresh: () => cloudApi.refresh(cloudBaseUrl),
    logout: (accessToken) => cloudApi.logout(cloudBaseUrl, accessToken),
    scopeOf: (username) => accountScope(cloudBaseUrl, username),
  }).catch(() => false);
}
