import { invoke } from "@tauri-apps/api/core";

/**
 * Every failed command arrives as this error. A command that returns `UiError` in Rust
 * rejects with `{code, message}`, and `retry_after_seconds` when the server asks to
 * wait; one that still returns a string gets the code `unknown`. Pages choose their
 * text by `code` and never render `message` as HTML.
 */
export class UiError extends Error {
  readonly code: string;
  /** How long the server asks to wait, when it says so. */
  readonly retryAfterSeconds?: number;

  constructor(code: string, message: string, retryAfterSeconds?: number) {
    super(message);
    this.name = "UiError";
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export const toUiError = (error: unknown): UiError => {
  if (error instanceof UiError) return error;
  if (typeof error === "string") return new UiError("unknown", error);
  if (error instanceof Error) return new UiError("unknown", error.message);
  if (typeof error === "object" && error !== null) {
    const { code, message, retry_after_seconds: wait } =
      error as { code?: unknown; message?: unknown; retry_after_seconds?: unknown };
    if (typeof code === "string" && code) {
      return new UiError(
        code,
        typeof message === "string" ? message : "",
        typeof wait === "number" ? wait : undefined,
      );
    }
  }
  return new UiError("unknown", String(error));
};

/** A page's words for a code; a function when they depend on the error. */
export type ErrorText = string | ((failure: UiError) => string);

/**
 * The text of an error for a page: the page's own words for a code it knows, the
 * message of an error that has no code yet, and otherwise a general phrase with the code.
 */
export const describeError = (
  error: unknown,
  known: Partial<Record<string, ErrorText>>,
  general: (code: string) => string,
): string => {
  const failure = toUiError(error);
  const words = known[failure.code];
  const text = typeof words === "function" ? words(failure) : words;
  if (text) return text;
  if (failure.code === "unknown" && failure.message) return failure.message;
  return failure.message ? `${general(failure.code)} ${failure.message}` : general(failure.code);
};

const call = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    throw toUiError(error);
  }
};

export type CloseBehavior = "quit" | "hide" | "minimize";

export interface LocalServerStatus {
  running: boolean;
  bind_addr: string;
}

export interface DavCollectionEndpoint {
  collection_id: string;
  name: string;
  calendar_url: string;
  address_book_url: string;
}

export interface DavConnectionInfo {
  bind_addr: string;
  username: string;
  password: string;
  collections: DavCollectionEndpoint[];
}

export interface LogoutResult {
  server_session_revoked: boolean;
  /**
   * The server did not confirm the end of the session (no connection, a 5xx, a 403):
   * it may live there until it expires. Kamori's 401 counts as confirmed.
   */
  server_not_confirmed: boolean;
  /** What could not be done on this computer, in English. */
  warning?: string | null;
}

export interface DashboardSnapshot {
  /** The session has its runner: sync runs, whether or not the DAV listener does. */
  signed_in: boolean;
  server: LocalServerStatus;
  collections_total: number;
  synced_items_total: number;
  /** The code of what stopped the last sync cycle, or of why the session ended. */
  sync_problem?: string | null;
}

export interface CollectionSummary {
  id: string;
  name: string;
  synced_items: number;
  /** A member was removed without copies of the items: devices connected later do not see the older items yet. */
  unsnapshotted: boolean;
  /** Why: the space was too large for one key change, not out of room. */
  unsnapshotted_too_large: boolean;
}

/** One space as the desktop reports it, read from the cache without a request. */
export interface SpaceState {
  space_id: string;
  /** Empty when the key of the space is gone and only its unsent edits are left. */
  name: string;
  available: boolean;
  read_only: boolean;
  /** When everything the server had was last received (Unix ms); null if it never was. */
  synced_at_ms?: number | null;
  /** The code of why the last sync of the space stopped. */
  stopped?: string | null;
  pending: number;
  blocked: number;
  waiting_for_keys: number;
}

/** An edit that is not being sent. */
export interface HeldEditView {
  space_id: string;
  space_name: string;
  operation_id: string;
  title: string;
  deletes_item: boolean;
  /** `blocked`, or `waiting_for_keys` for an edit that has no buttons. */
  state: string;
  /** The server's code for the refusal. */
  reason_code: string;
  /** How many other edits are deleted together with this one. */
  dependents: number;
  /** Which: the SHA-256 of their ids, hex. A deletion passes it back. */
  chain_digest: string;
}

export interface OpaqueSigninFinishResponse {
  access_token?: string | null;
  refresh_token?: string | null;
  refresh_token_id?: string | null;
  totp_verified: boolean;
  encrypted_master_key: number[];
  public_key_bundle: number[];
  totp_continuation_token?: string | null;
  device_enrollment_token?: string | null;
  encrypted_master_key_package: number[];
}

export interface BrowserLoginStartResponse {
  flow_id: string;
  device_secret: string;
  user_code: string;
  verification_uri: string;
  expires_in_seconds: number;
  poll_interval_seconds: number;
}

export interface BrowserLoginPollResponse {
  /** `retry`: the server did not answer the poll; the attempt goes on. */
  status: "pending" | "approved" | "retry";
  /** For `retry`: what the server asked to wait, in seconds. */
  retry_after_seconds?: number | null;
  username?: string | null;
  access_token?: string | null;
  refresh_token?: string | null;
  refresh_token_id?: string | null;
  device_enrollment_token?: string | null;
}

export interface SetAsideView {
  suffix: string;
  /** The data was set aside, but its key stays the current key under the old name. */
  key_not_kept: boolean;
}

export const api = {
  configureBackend: (cloudBaseUrl: string) =>
    call<void>("configure_backend", {
      cloudBaseUrl,
    }),

  applyWindowPreferences: (
    closeBehavior: CloseBehavior,
    showTrayIcon: boolean,
  ) =>
    call<void>("apply_window_preferences", {
      closeBehavior,
      showTrayIcon,
    }),

  passwordLogin: (username: string, password: string, totpCode?: string) =>
    call<OpaqueSigninFinishResponse>("password_login", {
      username,
      password,
      totpCode,
    }),

  openLicense: () => call<void>("open_license"),

  restoreSession: () => call<boolean>("restore_session"),

  browserLoginStart: () =>
    call<BrowserLoginStartResponse>("browser_login_start"),

  browserLoginPoll: (flowId: string, deviceSecret: string) =>
    call<BrowserLoginPollResponse>("browser_login_poll", {
      flowId,
      deviceSecret,
    }),

  startLocalServer: () => call<LocalServerStatus>("start_local_server"),
  stopLocalServer: () => call<LocalServerStatus>("stop_local_server"),
  localServerStatus: () => call<LocalServerStatus>("local_server_status"),
  davConnectionInfo: () => call<DavConnectionInfo>("dav_connection_info"),
  rotateDavCredentials: () =>
    call<DavConnectionInfo>("rotate_dav_credentials"),
  syncNow: () => call<number>("sync_now"),

  spaceStates: () => call<SpaceState[]>("space_states"),
  heldEdits: () => call<HeldEditView[]>("held_edits"),
  /** Lifts the block of the space and sends its edits at once. */
  retrySpace: (spaceId: string) => call<void>("retry_space", { spaceId }),
  /**
   * Deletes one blocked edit and the edits made from it; returns how many were lost.
   * `expectedChain` is the `chain_digest` the user confirmed: if the edits made from
   * it changed meanwhile, even to as many, nothing is deleted and the code is
   * `edit_changed`.
   */
  discardEdit: (spaceId: string, operationId: string, expectedChain: string) =>
    call<number>("discard_edit", { spaceId, operationId, expectedChain }),

  createCollection: (name: string) =>
    call<CollectionSummary>("create_collection", { name }),
  listCollections: () => call<CollectionSummary[]>("list_collections"),

  dashboardSnapshot: () => call<DashboardSnapshot>("dashboard_snapshot"),
  logout: () => call<LogoutResult>("logout"),
  resetLocalCache: () => call<SetAsideView>("reset_local_cache"),
};
