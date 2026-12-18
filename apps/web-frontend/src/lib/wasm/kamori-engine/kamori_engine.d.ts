/* tslint:disable */
/* eslint-disable */

/**
 * The sync engine of one account in this worker.
 */
export class WebEngine {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Stops sending, waits for the calls under way, closes the cache and lets go of
     * the pool, so that another worker can open it. Closing twice does nothing.
     */
    close(): Promise<void>;
    /**
     * Deletes one branch of an item under `client_op_id`: the main one without a
     * `projectionId`. A repeat changes nothing and answers what the first one wrote.
     */
    deleteItem(space_id: string, deletion: any, client_op_id: string): Promise<any>;
    /**
     * Gives up a blocked edit and the edits made from it, and answers how many were
     * lost. `expected_chain` is the `chainDigest` of the held edit the user was shown:
     * another chain, even of the same size, is `edit_changed`. A repeat with the same
     * `client_op_id` answers the first count.
     */
    discardBlockedEdit(space_id: string, operation_id: string, expected_chain: string, client_op_id: string): Promise<number>;
    /**
     * The edits the server refused, or that wait for keys, oldest first.
     */
    heldEdits(): Promise<any>;
    /**
     * Holds this device's unsent edits of the spaces the server's list does not
     * name, so that they can be seen, discarded or sent if the space comes back.
     */
    holdEditsOfMissingSpaces(listed_ids: any): Promise<void>;
    /**
     * For every space the engine knows: its items, and the deleted branches in its trash.
     */
    itemCounts(): Promise<any>;
    /**
     * The deleted branches of one space, or of every space the engine knows, newest
     * first within a space.
     */
    listDeletedItems(space_id?: string | null): Promise<any>;
    /**
     * The items of one space, or of every space the engine knows, without deleted ones.
     * Their fields are read by the core; `fields` is null for a text it cannot read.
     */
    listItems(space_id?: string | null): Promise<any>;
    /**
     * The only way to open an engine: takes the account's pool in its current
     * generation, opens the encrypted cache and starts the runner. A cache the key
     * does not open is `cache_unreadable` and stays as it is.
     *
     * `access_tokens(rejected)` gets an access token from the page. `rejected` is the
     * token the server has just refused, or `null` for the first request. Its promise
     * answers `{token}`, or `{code}` with `session_ended`, `offline` or another code.
     * Any other code, `account_changed` among them, is taken as `unavailable`.
     */
    static open(options: any, access_tokens: Function): Promise<WebEngine>;
    /**
     * Registers the keys of the spaces the cache remembers, for a start without the
     * server's list: what the device has stays readable and writable. The keys stay
     * in the engine; the page gets each space's id, name, epoch and access.
     */
    registerRememberedSpaces(): Promise<any>;
    registerSpaceKey(space_id: string, epoch: number, key: Uint8Array | number[], sync_start_seq: string): Promise<void>;
    /**
     * Puts the blocked edits of a space back in the queue; the next pass sends them.
     */
    releaseBlockedEdits(space_id: string): Promise<void>;
    /**
     * Replaces the spaces the account remembers and registers their keys.
     */
    rememberSpaces(records: any): Promise<void>;
    /**
     * The spaces the cache remembers, as [`Self::register_remembered_spaces`] answers
     * them, without registering anything: a tab without the server's list shows them.
     */
    rememberedSpaces(): Promise<any>;
    /**
     * Brings a deleted branch back under `client_op_id`. A repeat changes nothing and
     * answers what the first one wrote.
     */
    restoreItem(space_id: string, tombstone_operation_id: string, client_op_id: string): Promise<any>;
    /**
     * What a key rotation of the space sends, from one read of the cache: `base`
     * (how far its log has been received), a signed snapshot under the new key for
     * each item known in full through `base`, and the items known only in part
     * (`quarantinedStreams`), which the rotation names instead.
     */
    rotationInputs(space_id: string, new_epoch: number, new_key: Uint8Array | number[]): Promise<any>;
    /**
     * Sends what is queued. Answers a report by space id for the spaces that had any.
     */
    sendPending(): Promise<any>;
    /**
     * Takes the access token the page got by refreshing the session: the refresh
     * ended the token the engine holds, and the next request carries the new one
     * instead of learning it from a 401. An empty token changes nothing.
     */
    setAccessToken(token: string): Promise<void>;
    /**
     * Moves the account to a new generation when its cache cannot be read, so that
     * the next `open` starts an empty one. The old generation is left as it is. A
     * cache that the key opens is not set aside, and one that does not exist yet
     * needs nothing. Only a refusal that two reads confirm sets a cache aside: a
     * fault of the browser's storage is `storage_unavailable` and changes nothing.
     * Answers the generation that `open` uses now.
     */
    static setAsideUnreadable(options: any): Promise<any>;
    /**
     * Ends the account's session in this engine: it stops sending, closes the cache
     * and lets go of the pool. Nothing is deleted: the cache and its unsent edits wait
     * for the next sign-in.
     */
    signOut(): Promise<void>;
    /**
     * How far the space's log has been received.
     */
    spaceCursor(space_id: string): Promise<string>;
    spaceStatuses(): Promise<any>;
    /**
     * What the server last said about the space's log, or `null` before any answer
     * said it. New and changed items are refused at its soft limit.
     */
    spaceStorage(space_id: string): Promise<any>;
    /**
     * Receives and sends one space. A space that stops says why in its report.
     */
    syncSpace(space_id: string): Promise<any>;
    /**
     * Receives and sends every space whose key is registered. Answers a report by
     * space id.
     */
    syncSpaces(): Promise<any>;
    /**
     * Forgets the key of a space, for one the account cannot reach any more. Its
     * unsent edits stay. A key that is not registered, as after a reload, has nothing
     * to forget: that is no error.
     */
    unregisterSpaceKey(space_id: string): Promise<void>;
    /**
     * Saves an edit under `client_op_id`. A repeat with the same id changes nothing
     * and answers what the first save wrote, with `repeated` set.
     */
    upsertItem(space_id: string, edit: any, client_op_id: string): Promise<any>;
}

export function decrypt_group_key_from_peer(encrypted: any, recipient_private_key: Uint8Array | number[]): Uint8Array;

export function decrypt_payload(encrypted: any, key: Uint8Array | number[], aad: Uint8Array | number[]): Uint8Array;

export function decrypt_vault_bytes(master_key: Uint8Array | number[], encrypted: Uint8Array | number[]): Uint8Array;

export function derive_account_recovery_keypair(master_key: Uint8Array | number[]): any;

export function encrypt_account_master_key_for_device(master_key: Uint8Array | number[], peer_public_key: Uint8Array | number[], flow_id: string): Uint8Array;

export function encrypt_group_key_for_peer(cmk: Uint8Array | number[], peer_public_key: Uint8Array | number[]): any;

export function encrypt_payload(algorithm: any, key: Uint8Array | number[], nonce: Uint8Array | number[], plaintext: Uint8Array | number[], aad: Uint8Array | number[]): any;

export function encrypt_vault_bytes(master_key: Uint8Array | number[], plaintext: Uint8Array | number[]): Uint8Array;

/**
 * The version of the core that this engine module was built from.
 */
export function engine_version(): string;

export function generate_qr_svg(payload: string): string;

export function generate_web_device_identity(): any;

export function generate_x25519_keypair(): any;

/**
 * Encodes the 256-bit account master key as a checksummed 24-word BIP-39 kit.
 */
export function master_key_to_recovery_phrase(master_key: Uint8Array | number[]): string;

export function opaque_signin_finish(flow_id: string, password: Uint8Array | number[], opaque_server_message: Uint8Array | number[]): any;

export function opaque_signin_start(password: Uint8Array | number[]): any;

export function opaque_signup_finish(flow_id: string, password: Uint8Array | number[], opaque_server_message: Uint8Array | number[]): any;

export function opaque_signup_start(password: Uint8Array | number[]): any;

/**
 * Validates a 24-word BIP-39 kit and restores its exact account master key.
 */
export function recovery_phrase_to_master_key(phrase: string): Uint8Array;

/**
 * Runs every case of one stage 4 vector file. Pure and stateless: no engine needs
 * to be open. Bytes that are no vector file throw `{code: "vector_file_malformed"}`;
 * the account code's files, which this module leaves out, throw
 * `{code: "vector_file_not_in_module"}`.
 */
export function run_crypto_vectors(file: Uint8Array | number[]): any;

/**
 * Seals an operation envelope. The web app's engine seals its own; the web
 * engine stand uses this to seal an operation as another device would.
 */
export function seal_operation_envelope(space_id: string, stream_id: string, client_op_id: string, author_device_id: string, key_epoch: number, envelope_kind: string, plaintext: Uint8Array | number[], space_key: Uint8Array | number[], signing_private_key: Uint8Array | number[]): any;

export function unwrap_account_master_key(export_key: Uint8Array | number[], encrypted: Uint8Array | number[]): Uint8Array;

export function wrap_account_master_key(export_key: Uint8Array | number[], master_key: Uint8Array | number[]): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_webengine_free: (a: number, b: number) => void;
    readonly decrypt_group_key_from_peer: (a: any, b: number, c: number) => [number, number, number, number];
    readonly decrypt_payload: (a: any, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly decrypt_vault_bytes: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly derive_account_recovery_keypair: (a: number, b: number) => [number, number, number];
    readonly encrypt_account_master_key_for_device: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly encrypt_group_key_for_peer: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly encrypt_payload: (a: any, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number];
    readonly encrypt_vault_bytes: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly engine_version: () => [number, number];
    readonly generate_qr_svg: (a: number, b: number) => [number, number, number, number];
    readonly generate_web_device_identity: () => [number, number, number];
    readonly generate_x25519_keypair: () => [number, number, number];
    readonly master_key_to_recovery_phrase: (a: number, b: number) => [number, number, number, number];
    readonly opaque_signin_finish: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly opaque_signin_start: (a: number, b: number) => [number, number, number];
    readonly opaque_signup_finish: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number];
    readonly opaque_signup_start: (a: number, b: number) => [number, number, number];
    readonly recovery_phrase_to_master_key: (a: number, b: number) => [number, number, number, number];
    readonly run_crypto_vectors: (a: number, b: number) => [number, number, number];
    readonly seal_operation_envelope: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number, p: number, q: number) => [number, number, number];
    readonly unwrap_account_master_key: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly webengine_close: (a: number) => any;
    readonly webengine_deleteItem: (a: number, b: number, c: number, d: any, e: number, f: number) => any;
    readonly webengine_discardBlockedEdit: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => any;
    readonly webengine_heldEdits: (a: number) => any;
    readonly webengine_holdEditsOfMissingSpaces: (a: number, b: any) => any;
    readonly webengine_itemCounts: (a: number) => any;
    readonly webengine_listDeletedItems: (a: number, b: number, c: number) => any;
    readonly webengine_listItems: (a: number, b: number, c: number) => any;
    readonly webengine_open: (a: any, b: any) => any;
    readonly webengine_registerRememberedSpaces: (a: number) => any;
    readonly webengine_registerSpaceKey: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => any;
    readonly webengine_releaseBlockedEdits: (a: number, b: number, c: number) => any;
    readonly webengine_rememberSpaces: (a: number, b: any) => any;
    readonly webengine_rememberedSpaces: (a: number) => any;
    readonly webengine_restoreItem: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => any;
    readonly webengine_rotationInputs: (a: number, b: number, c: number, d: number, e: number, f: number) => any;
    readonly webengine_sendPending: (a: number) => any;
    readonly webengine_setAccessToken: (a: number, b: number, c: number) => any;
    readonly webengine_setAsideUnreadable: (a: any) => any;
    readonly webengine_signOut: (a: number) => any;
    readonly webengine_spaceCursor: (a: number, b: number, c: number) => any;
    readonly webengine_spaceStatuses: (a: number) => any;
    readonly webengine_spaceStorage: (a: number, b: number, c: number) => any;
    readonly webengine_syncSpace: (a: number, b: number, c: number) => any;
    readonly webengine_syncSpaces: (a: number) => any;
    readonly webengine_unregisterSpaceKey: (a: number, b: number, c: number) => any;
    readonly webengine_upsertItem: (a: number, b: number, c: number, d: any, e: number, f: number) => any;
    readonly wrap_account_master_key: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly rust_sqlite_wasm_host_epoch_timestamp_in_ms: (a: number) => number;
    readonly rust_sqlite_wasm_host_sleep: (a: bigint, b: number) => void;
    readonly rust_sqlite_wasm_host_random: (a: number, b: number) => number;
    readonly rust_sqlite_wasm_abort: () => void;
    readonly rust_sqlite_wasm_assert_fail: (a: number, b: number, c: number, d: number) => void;
    readonly rust_sqlite_wasm_calloc: (a: number, b: number) => number;
    readonly rust_sqlite_wasm_malloc: (a: number) => number;
    readonly rust_sqlite_wasm_free: (a: number) => void;
    readonly rust_sqlite_wasm_getentropy: (a: number, b: number) => number;
    readonly rust_sqlite_wasm_host_fill_entropy: (a: number, b: number) => number;
    readonly rust_sqlite_wasm_host_localtime: (a: bigint, b: number) => number;
    readonly rust_sqlite_wasm_localtime: (a: number) => number;
    readonly rust_sqlite_wasm_realloc: (a: number, b: number) => number;
    readonly sqlite3_os_end: () => number;
    readonly sqlite3_os_init: () => number;
    readonly wasm_bindgen_846ad86bc64749bf___convert__closures_____invoke___js_sys_8ffa38cbd7582563___Function_fn_wasm_bindgen_846ad86bc64749bf___JsValue_____wasm_bindgen_846ad86bc64749bf___sys__Undefined___js_sys_8ffa38cbd7582563___Function_fn_wasm_bindgen_846ad86bc64749bf___JsValue_____wasm_bindgen_846ad86bc64749bf___sys__Undefined_______true_: (a: number, b: number, c: any, d: any) => void;
    readonly wasm_bindgen_846ad86bc64749bf___convert__closures_____invoke___wasm_bindgen_846ad86bc64749bf___JsValue__core_d941ad8722425d2e___result__Result_____wasm_bindgen_846ad86bc64749bf___JsError___true_: (a: number, b: number, c: any) => [number, number];
    readonly wasm_bindgen_846ad86bc64749bf___convert__closures_____invoke_______true_: (a: number, b: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_destroy_closure: (a: number, b: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
