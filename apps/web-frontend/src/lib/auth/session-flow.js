/**
 * True when error object carries HTTP 401 status.
 */
export const isUnauthorizedError = (error) =>
  Boolean(
    error &&
      typeof error === "object" &&
      "status" in error &&
      Number(error.status) === 401,
  );

/**
 * True when Kamori itself refused with 401: the error carries the three fields
 * of its body. A proxy's 401 has no such body and ends nothing.
 */
export const isSessionEndedError = (error) =>
  isUnauthorizedError(error) &&
  typeof error.code === "string" &&
  typeof error.message === "string" &&
  typeof error.request_id === "string";

/**
 * Why a token refresh failed, in the engine's words: only a Kamori 401 ends the
 * session; a browser that says it has no network is offline; anything else
 * (a proxy, a timeout, 5xx, 429) is a temporary failure.
 */
export const refreshFailure = (error) => {
  if (isSessionEndedError(error)) return "session_ended";
  if (globalThis.navigator?.onLine === false) return "offline";
  return "unavailable";
};

/**
 * Runs an authenticated operation with one refresh retry on 401. The session
 * ends only when the refresh gets Kamori's 401. With `isAccount`, the refreshed
 * session must be this page's account (as the engine's `accessTokenAnswers`
 * checks): a refresh that names another account, or none, calls
 * `onAccountChanged` and fails with `account_changed`; its token is never used
 * nor kept.
 */
export const runWithAccessRefreshRetry = async ({
  getAccessToken,
  operation,
  refresh,
  onAccessTokenRotated,
  onRefreshUnauthorized,
  isAccount,
  onAccountChanged,
  missingAccessTokenMessage = "Sign in first.",
  refreshUnauthorizedMessage = "Session expired. Sign in again.",
}) => {
  const accessToken = getAccessToken?.();
  if (!accessToken) {
    throw new Error(missingAccessTokenMessage);
  }

  try {
    return await operation(accessToken);
  } catch (error) {
    if (!isUnauthorizedError(error)) {
      throw error;
    }
  }

  let rotated;
  try {
    rotated = await refresh();
  } catch (refreshError) {
    // Only the refresh itself can end the session, and only Kamori's own 401.
    if (isSessionEndedError(refreshError)) {
      onRefreshUnauthorized?.();
      throw new Error(refreshUnauthorizedMessage);
    }
    throw refreshError;
  }
  const rotatedAccessToken =
    typeof rotated?.access_token === "string"
      ? rotated.access_token.trim()
      : "";
  if (!rotatedAccessToken) {
    throw new Error("refresh did not return access token");
  }
  if (isAccount) {
    const username = typeof rotated?.username === "string" ? rotated.username.trim() : "";
    if (!username || !(await isAccount(username))) {
      onAccountChanged?.();
      throw Object.assign(new Error("Another account signed in in another tab."), { code: "account_changed" });
    }
  }

  onAccessTokenRotated?.(rotatedAccessToken);
  return await operation(rotatedAccessToken);
};

/**
 * Performs best-effort logout and retries once via refresh when logout returns 401.
 * Answers whether the server session is over: the server took the logout, or its
 * refresh answered Kamori's 401. Any other outcome (offline, a timeout, 5xx, a
 * proxy's page, no token in memory) is not a confirmed logout: the session may
 * still be live on the server.
 *
 * A 401 to the logout itself is not taken as the end of the session. The page's
 * logout revokes the session of its refresh cookie, whatever its access token:
 * the server's handler does not answer it with 401 (a refused access token only
 * changes which session it revokes), so a 401 here is not the server saying the
 * session is over, and only the refresh, which reads that cookie, can say it. In
 * the other direction this never reports a live session as ended. A missing or
 * stale CSRF token or a foreign origin is a 403 `forbidden`
 * (`validate_cookie_csrf`, `validate_cookie_request_origin`), which revokes
 * nothing: it is not confirmed, and the pending logout is sent again later.
 */
export const bestEffortLogoutWithRefresh = async ({
  accessToken,
  logout,
  refresh,
  onAccessTokenRotated,
}) => {
  if (!accessToken) {
    return false;
  }

  try {
    await logout(accessToken);
    return true;
  } catch (error) {
    if (!isUnauthorizedError(error)) {
      return false;
    }
  }

  let rotated;
  try {
    rotated = await refresh();
  } catch (refreshError) {
    // The session is already over: nothing is left to end.
    return isSessionEndedError(refreshError);
  }
  const rotatedAccessToken =
    typeof rotated?.access_token === "string"
      ? rotated.access_token.trim()
      : "";
  if (!rotatedAccessToken) {
    return false;
  }

  onAccessTokenRotated?.(rotatedAccessToken);
  try {
    await logout(rotatedAccessToken);
    return true;
  } catch {
    return false;
  }
};
