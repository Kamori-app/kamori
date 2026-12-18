// The messages between a page and its engine worker. Every 64-bit number
// (log positions, times in milliseconds) travels as a decimal string.

/** The codes an engine error carries. An unknown code is shown with a general phrase. */
export type EngineErrorCode =
  // `CloudError::code()`, except a refusal, which carries the server's own code.
  | "offline"
  | "rate_limited"
  | "unavailable"
  | "session_ended"
  // The server refused the token the page has just given. Not `session_ended`: only
  // the page's own refresh says whether the session is over.
  | "access_refused"
  // `SyncStopReason::code()`.
  | "access_lost"
  | "space_trashed"
  | "missing_key"
  | "invalid_history"
  | "storage"
  // One entry of the log did not come through in the server's time, even alone.
  | "read_too_slow"
  // The engine's own.
  | "cache_unreadable"
  | "storage_unavailable"
  | "account_changed"
  | "protocol_mismatch"
  | "not_approved"
  | "branch_changed"
  | "edit_changed"
  // The deleted item's contents are not on this device: nothing can be restored.
  | "not_restorable"
  | "engine_restarted"
  // A call that needs this tab to own the engine, and the owner tab did not let go in 10 s.
  | "handover_failed"
  // The page asked the engine to open for another API than its build's (`apiOrigin.ts`).
  | "api_origin_refused"
  // A new or changed item was refused before anything was written: the space's log
  // is at its soft limit, counting the edits that wait to be sent. Deletions go on.
  | "space_full"
  // The same, because the owner's account is at its soft limit.
  | "owner_storage_full"
  | "internal";

export interface EngineError {
  code: EngineErrorCode | (string & {});
  message: string;
  /** `edit_changed`: {@link EditChangedDetails}. */
  details?: Record<string, unknown>;
}

/** How many edits are made from a blocked edit now, which are not the ones the user was shown. */
export interface EditChangedDetails {
  found: number;
}

/** The engine also takes the stored identity's `device_id` and `signing_private_key`. */
export interface DeviceIdentity {
  deviceId: string;
  /** 32 bytes. */
  signingPrivateKey: Uint8Array;
}

export interface OpenOptions {
  /** The account's hash from `accountScope` (hex): it names the cache directory. */
  scope: string;
  /** The account master key, 32 bytes. The cache key and salt are derived from it. */
  masterKey: Uint8Array;
  cloudBaseUrl: string;
  deviceIdentity: DeviceIdentity;
  /** The signed-in account the spaces are remembered for. */
  account: string;
  /** The page's access token, if it has one; without it the first request asks the page. */
  accessToken?: string;
}

export interface SetAsideOptions {
  scope: string;
  masterKey: Uint8Array;
}

export type ItemKind = "calendar_event" | "task" | "contact";

export type PimValue =
  | { type: "text"; value: string }
  | { type: "integer"; value: number }
  | { type: "boolean"; value: boolean }
  | { type: "text_list"; value: string[] }
  | { type: "record"; value: Record<string, string> }
  | { type: "records"; value: Record<string, string>[] }
  | { type: "bytes"; value: Uint8Array }
  | { type: "null" };

export interface ItemEdit {
  /** Omitted for a new item. */
  itemId?: string;
  kind: ItemKind;
  /** The branch to change; omitted for a new item or its main branch. */
  projectionId?: string;
  /** The head the user edited; a different head is `branch_changed`. */
  expectedHeadOperationId?: string;
  fields: Record<string, PimValue>;
}

/** What a save wrote, or wrote before under the same `clientOpId`. */
export interface SavedEdit {
  operationId: string;
  itemId: string;
  projectionId: string;
}

/**
 * A saved edit. `repeated`: the operation id was saved before, and the answer is
 * that earlier edit, whatever fields the repeat carried.
 */
export interface SavedUpsert extends SavedEdit {
  repeated: boolean;
}

/** Deletes one branch of an item: its main one without a `projectionId`. */
export interface ItemDeletion {
  itemId: string;
  kind: ItemKind;
  projectionId?: string;
  /** The head the user saw; a different head is `branch_changed`. */
  expectedHeadOperationId?: string;
}

/** A branch of an item, with the fields the core reads from its text. */
export interface ItemBranch {
  spaceId: string;
  itemId: string;
  projectionId: string;
  headOperationId: string;
  kind: ItemKind;
  /** Null if the core cannot read the text; the item is listed all the same. */
  fields: Record<string, PimValue> | null;
  /** The iCalendar or vCard text. */
  payload: string | null;
  /** The item has more than one branch. */
  conflict: boolean;
}

/** A deleted branch, as the trash shows it. */
export interface DeletedItem {
  spaceId: string;
  itemId: string;
  projectionId: string;
  /** The kind of the version a restore brings back (an unknown calendar entry is an event). */
  kind: ItemKind;
  /** The deletion; `restoreItem` takes it. */
  tombstoneOperationId: string;
  /** False if this device has no version before the deletion: it is `not_restorable`. */
  restorable: boolean;
  /** The fields of the version a restore brings back, if the core can read it. */
  fields: Record<string, PimValue> | null;
  /** Milliseconds, while the deletion waits to be sent; the server's log keeps no time. */
  deletedAtMs: string | null;
}

/** A space's items with a branch that is not deleted, and the deleted branches in its trash. */
export interface ItemCount {
  spaceId: string;
  items: number;
  deleted: number;
}

/** A space the account remembers, from the page's catalog. */
export interface RememberedSpace {
  spaceId: string;
  name: string;
  keyEpoch: number;
  /** 32 bytes. */
  key: Uint8Array;
  syncStartSeq: string;
  readOnly: boolean;
}

/** An edit the server refused (`blocked`) or that waits for new keys (`waiting_for_keys`). */
export interface HeldEdit {
  spaceId: string;
  operationId: string;
  /** Empty if it is not known any more. */
  title: string;
  deletesItem: boolean;
  state: "blocked" | "waiting_for_keys";
  /** The server's code, such as `space_read_only`. */
  reasonCode: string;
  /** How many edits made from it are discarded with it. */
  dependents: number;
  /** Which: the SHA-256 of their ids, hex. A discard passes it back. */
  chainDigest: string;
}

/** A signed snapshot as the server takes it in a key rotation (`RotateSpaceKeyRequest.snapshots`). */
export interface OperationEnvelope {
  space_id: string;
  stream_id: string;
  client_op_id: string;
  author_device_id: string;
  key_epoch: number;
  envelope_kind: "operation" | "snapshot" | "control";
  cipher_suite: "xchacha20_poly1305" | "aes256_gcm";
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  signature: Uint8Array;
}

/** See {@link EngineMethods.runCryptoVectors}: `skipped` counts the fixed-randomness cases, which a release module does not run. */
export interface CryptoVectorReport {
  file: string;
  passed: number;
  skipped: number;
  /** The ids of the cases whose result differs from the expected one. */
  failed: string[];
}

/** See {@link EngineMethods.rotationInputs}. */
export interface RotationInputs {
  base: string;
  snapshots: OperationEnvelope[];
  quarantinedStreams: string[];
  /** What the server adds to the log for the snapshots, in bytes, as a decimal string. */
  snapshotCharge: string;
}

export interface SpaceStatus {
  spaceId: string;
  available: boolean;
  syncedAtMs: string | null;
  stopped: string | null;
  pending: number;
  blocked: number;
  waitingForKeys: number;
}

/**
 * What the server last said about a space's log (`spaceStorage`). `accountState` is
 * the owner's account: `ok`, `soft` or `hard`.
 */
export interface SpaceStorage {
  spaceUsed: string;
  spaceSoft: string;
  accountState: string;
  updatedAtMs: string;
}

/** A space the cache remembers, as the page may see it: no key. */
export interface CachedSpace {
  spaceId: string;
  name: string;
  keyEpoch: number;
  readOnly: boolean;
}

export interface SpaceSyncReport {
  applied: string;
  stopped: { reason: string; message: string } | null;
  sendAgain: boolean;
}

export interface EngineMethods {
  version: { args: []; result: string };
  /**
   * Runs every case of one stage 4 crypto vector file (`packages/kamori-crypto/vectors/v2`)
   * in the engine module. Pure: no engine needs to be open. Bytes that are no vector
   * file give `vector_file_malformed`; the account code's files (password policy,
   * invite secret, kit words, master key wrap), which this module does not ship,
   * give `vector_file_not_in_module`.
   */
  runCryptoVectors: { args: [file: Uint8Array]; result: CryptoVectorReport };
  /** The only way to open the engine of an account. */
  open: { args: [options: OpenOptions]; result: null };
  /** Moves an unreadable cache's account to a new, empty generation; `open` follows. */
  setAsideUnreadable: { args: [options: SetAsideOptions]; result: { generation: string } };
  registerSpaceKey: {
    args: [spaceId: string, epoch: number, key: Uint8Array, syncStartSeq: string];
    result: null;
  };
  /**
   * Forgets the key of a space the account cannot reach any more; its unsent edits stay.
   * A key that is not registered (as after a reload) has nothing to forget: `null` too.
   */
  unregisterSpaceKey: { args: [spaceId: string]; result: null };
  /** Replaces the spaces the account remembers and registers their keys. */
  rememberSpaces: { args: [records: RememberedSpace[]]; result: null };
  /**
   * Registers, inside the engine, the keys of the spaces the cache remembers, for a
   * start without the server's list. Answers what the cache holds of them, without keys.
   */
  registerRememberedSpaces: { args: []; result: CachedSpace[] };
  /** The same spaces, with nothing registered: what a tab without a catalog shows. */
  rememberedSpaces: { args: []; result: CachedSpace[] };
  /** Holds this device's unsent edits of the spaces the server's list does not name. */
  holdEditsOfMissingSpaces: { args: [listedIds: string[]]; result: null };
  /**
   * A repeat with the same `clientOpId` changes nothing and answers what the first
   * time wrote, with `repeated: true`.
   */
  upsertItem: { args: [spaceId: string, edit: ItemEdit, clientOpId: string]; result: SavedUpsert };
  /** A repeat with the same `clientOpId` changes nothing and answers as the first time. */
  deleteItem: { args: [spaceId: string, deletion: ItemDeletion, clientOpId: string]; result: SavedEdit };
  listItems: { args: [spaceId?: string]; result: ItemBranch[] };
  /** Newest first within a space. */
  listDeletedItems: { args: [spaceId?: string]; result: DeletedItem[] };
  /**
   * A new version made from the deletion, with the text of the version before it.
   * A repeat with the same `clientOpId` changes nothing and answers as the first time.
   */
  restoreItem: { args: [spaceId: string, tombstoneOperationId: string, clientOpId: string]; result: SavedEdit };
  itemCounts: { args: []; result: ItemCount[] };
  spaceStatuses: { args: []; result: SpaceStatus[] };
  syncSpace: { args: [spaceId: string]; result: SpaceSyncReport };
  /** Every space whose key is registered; reports by space id. */
  syncSpaces: { args: []; result: Record<string, SpaceSyncReport> };
  /** Sends what is queued; reports by space id for the spaces that had any. */
  sendPending: { args: []; result: Record<string, SpaceSyncReport> };
  heldEdits: { args: []; result: HeldEdit[] };
  releaseBlockedEdits: { args: [spaceId: string]; result: null };
  /**
   * Answers how many edits were lost. Other dependants than those of `expectedChain`
   * (the held edit's `chainDigest`), even as many, are `edit_changed`; a repeat with
   * the same `clientOpId` answers the first count.
   */
  discardBlockedEdit: {
    args: [spaceId: string, operationId: string, expectedChain: string, clientOpId: string];
    result: number;
  };
  /** How far the space's log has been received. */
  spaceCursor: { args: [spaceId: string]; result: string };
  /**
   * What the server last said about the space's log, or `null` before any answer said
   * it. New and changed items are refused at its soft limit (`space_full`).
   */
  spaceStorage: { args: [spaceId: string]; result: SpaceStorage | null };
  /**
   * What a key rotation sends, from one read of the cache: how far the log has been
   * received (`base`), a signed snapshot under the new key for each item known in
   * full through it, and the items known only in part, which the rotation names
   * instead. It carries the new key, so it runs only in the owner tab.
   */
  rotationInputs: {
    args: [spaceId: string, newEpoch: number, newKey: Uint8Array];
    result: RotationInputs;
  };
  close: { args: []; result: null };
  /** Stops sending, closes the cache and lets go of it; nothing is deleted. */
  signOut: { args: []; result: null };
}

export type EngineMethod = keyof EngineMethods;

export interface EngineCall<M extends EngineMethod = EngineMethod> {
  type: "call";
  id: number;
  method: M;
  args: EngineMethods[M]["args"];
}

export type EngineReply =
  | { type: "reply"; id: number; ok: true; value: unknown }
  | { type: "reply"; id: number; ok: false; error: EngineError };

/**
 * Why the page has no access token for the engine. `account_changed`: the
 * session now belongs to another account; the client stops, and the engine
 * takes it as `unavailable`.
 */
export type AccessTokenRefusal = "session_ended" | "unavailable" | "offline" | "account_changed";

/**
 * The page's answer to {@link NeedAccessToken}. `session_ended` only when the
 * refresh got Kamori's own 401; a page that does not answer in 20 s is `unavailable`.
 */
export type AccessTokenAnswer = { token: string } | { code: AccessTokenRefusal };

/**
 * The engine asks the page, which keeps the session, for an access token.
 * `rejected` is the token the server has just refused, or null for the first request.
 */
export interface NeedAccessToken {
  type: "needAccessToken";
  requestId: number;
  rejected: string | null;
}

export type AccessTokenReply = { type: "accessToken"; requestId: number } & AccessTokenAnswer;

/**
 * The page asks its worker to take the account's lock (`kamori-web-engine:<scope>`).
 * The worker holds it while it lives, so the lock goes free when the worker ends.
 */
export interface Lead {
  type: "lead";
  lock: string;
}

/** The worker holds the account's lock: this tab owns the engine. */
export interface Leading {
  type: "leading";
}

/**
 * The engine trapped (a Rust panic): every call under way has been answered with
 * `engine_restarted` and the instance serves nothing more. The page ends the worker.
 */
export interface Trapped {
  type: "trapped";
}

/**
 * The page refreshed the session, which ended the token the engine holds: the engine
 * takes `token` for its next request instead of learning of it from a 401. No answer.
 */
export interface AccessTokenRotated {
  type: "accessTokenRotated";
  token: string;
}

/** What the engine worker posts to the page. */
export type WorkerMessage = EngineReply | NeedAccessToken | Leading | Trapped;

/** What the page posts to the engine worker. */
export type PageMessage = EngineCall | AccessTokenReply | Lead | AccessTokenRotated;

// --- Between the tabs of an account -------------------------------------------------
//
// One tab per account owns the engine: its worker holds the lock
// `kamori-web-engine:<scope>`. The other tabs send it calls on the
// BroadcastChannel of the same name. No message between tabs carries key
// material: every tab registers the keys of its own catalog when it becomes
// the owner. An access token does go over it (`accessTokenRotated`): every tab
// of the account holds one of the same session.

/**
 * The version of the messages between tabs: a newer tab takes the engine, an older
 * one is told to reload. Frozen across versions, because they keep the account
 * boundary between tabs of different versions: the envelope's `kind` and `scope`,
 * `signIn` (on {@link ENGINE_ACCOUNTS_CHANNEL}) and `signOut`, which every version acts on.
 */
export const ENGINE_PROTOCOL_VERSION = 1;

/** The lock and the channel of an account's engine. */
export const engineChannelName = (scope: string): string => `kamori-web-engine:${scope}`;

/** The origin-wide channel on which a tab says which account it signs in to. */
export const ENGINE_ACCOUNTS_CHANNEL = "kamori-web-engine";

/**
 * The calls another tab may send to the owner tab. None carries key material
 * (`open`, `setAsideUnreadable`, `registerSpaceKey`, `rememberSpaces` and
 * `rotationInputs` do; `registerRememberedSpaces` registers keys from the cache,
 * which only the owner's bootstrap may do), and none ends the engine. Each one is safe to
 * send again to a new owner: it reads, syncs, is idempotent, or carries a
 * `clientOpId` whose repeat answers what the first time wrote (`upsertItem` adds
 * `repeated: true`).
 *
 * The catalog's `unregisterSpaceKey` and `holdEditsOfMissingSpaces` are not among
 * them: they belong to the catalog of the tab that owns the engine and keeps its
 * registered keys. Another tab is refused them ({@link OWNER_ONLY_METHODS}).
 */
export const FORWARDED_METHODS = [
  "version",
  "runCryptoVectors",
  "rememberedSpaces",
  "upsertItem",
  "deleteItem",
  "listItems",
  "listDeletedItems",
  "restoreItem",
  "itemCounts",
  "spaceStatuses",
  "syncSpace",
  "syncSpaces",
  "sendPending",
  "heldEdits",
  "releaseBlockedEdits",
  "discardBlockedEdit",
  "spaceCursor",
  "spaceStorage",
] as const satisfies readonly EngineMethod[];

export type ForwardedMethod = (typeof FORWARDED_METHODS)[number];

/**
 * Calls only the owner tab makes, on its own engine: a tab that does not own it (or
 * lets go of it meanwhile) gets `engine_restarted`, and the call never reaches the
 * next owner, whose registered keys would not learn of it.
 */
export const OWNER_ONLY_METHODS = ["unregisterSpaceKey", "holdEditsOfMissingSpaces"] as const;

/** Why a tab's engine client has stopped for good; the page makes a new one. */
export type StopReason = "signed_out" | "account_changed" | "protocol_mismatch";

/**
 * Why a tab asks the owner to let go: `keys` for a call with key material,
 * which runs only in the owner tab; `unresponsive` when the owner has not
 * taken a call in 10 s (it lets go only if it is hidden and the asking tab is not).
 */
export type HandoverReason = "keys" | "unresponsive";

/** What the engine client tells its page. */
export interface EngineEvents {
  /** Items of these spaces changed: the page reads them again with `listItems(spaceId)`. */
  changed: { spaceIds: string[] };
  /** The spaces' statuses changed. */
  status: { statuses: SpaceStatus[] };
  /** This tab started or stopped owning the engine. */
  leader: { isLocal: boolean };
  /** The client serves nothing more: the account signed out or changed, or a newer page took over. */
  stopped: { reason: StopReason };
  /** Another tab owns the engine and has not taken this tab's calls for 10 s. */
  unresponsive: { waiting: boolean };
  /** Another tab of the account changed its spaces: this tab fetches its catalog again. */
  catalogChanged: Record<string, never>;
  /**
   * Another tab of the account refreshed the session, and this tab, which owns the
   * engine, gave the engine its token: the page keeps it too, so that its answers to
   * the engine's requests for a token know it.
   */
  accessTokenRotated: { token: string };
}

/** Every message between tabs carries the sender's account, its unlock lifetime and protocol. */
interface TabEnvelope {
  scope: string;
  lifetime: number;
  protocolVersion: number;
  /** The sending engine client. */
  from: string;
}

export type TabMessage = TabEnvelope &
  (
    | { kind: "request"; requestId: string; method: string; args: unknown[] }
    | { kind: "ack"; to: string; requestId: string }
    | { kind: "reply"; to: string; requestId: string; ok: true; value: unknown }
    | { kind: "reply"; to: string; requestId: string; ok: false; error: EngineError }
    /** The owner tab has registered its keys and serves calls. */
    | { kind: "leader" }
    /** A new tab asks who owns the engine; it also shows its protocol to older tabs. */
    | { kind: "hello" }
    | { kind: "handover"; reason: HandoverReason; visible: boolean }
    | { kind: "event"; event: "changed"; data: EngineEvents["changed"] }
    | { kind: "event"; event: "status"; data: EngineEvents["status"] }
    | { kind: "signOut" }
    /** The sender created, joined, trashed or restored a space; no key goes with it. */
    | { kind: "catalogChanged" }
    /**
     * The sender refreshed the session: the owner tab gives its engine the token. A
     * tab of an older Kamori ignores it, and its engine learns of the token from a 401.
     */
    | { kind: "accessTokenRotated"; token: string }
    /** On {@link ENGINE_ACCOUNTS_CHANNEL}: the sender signs in to `scope`; every other account stops. */
    | { kind: "signIn" }
  );
