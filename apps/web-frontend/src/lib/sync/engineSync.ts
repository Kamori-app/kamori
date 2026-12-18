// How the page drives the engine: what it registers from its catalog, how it
// opens the engine when its tab becomes the owner, and how the engine's items,
// trash and errors reach the view. The catalog (spaces, roles, key packages and
// names) stays in TypeScript; the engine gets the keys, as desktop's does.
import type { LocalEngine } from "../engine/leader";
import { isEngineError } from "./engineText";
import type {
  CachedSpace,
  DeletedItem,
  EngineError,
  EngineMethod,
  EngineMethods,
  ItemBranch,
  ItemEdit,
  ItemKind,
  OpenOptions,
  RememberedSpace,
  SavedUpsert,
  SpaceSyncReport,
} from "../engine/protocol";
import { editedFields, type MaterializedPimItem, type PimResourceKind, type PimValue } from "../pim";

/** The part of the engine client the page's sync uses. */
export interface EngineCaller {
  /** Whether this tab owns the engine and has bootstrapped it. */
  readonly isLeader: boolean;
  call<M extends EngineMethod>(method: M, args: EngineMethods[M]["args"]): Promise<EngineMethods[M]["result"]>;
}

/** The spaces of this tab's catalog the engine is to know, and every space the server listed. */
export interface EngineCatalog {
  /** The spaces this device has a key for, with their current key. */
  spaces: RememberedSpace[];
  /** Every space the server's list names, with a key here or not. */
  listedIds: string[];
  /**
   * Listed spaces the catalog could not describe this time and has no earlier entry
   * for: the engine keeps whatever key it holds for them, and the spaces its cache
   * remembers are left as they are until a catalog describes every space.
   */
  kept?: string[];
}

export { isEngineError };

/** The three lists a catalog is made of. */
export interface CatalogLists<S, R, T> {
  spaces(): Promise<S>;
  recoveryPackages(): Promise<R>;
  trash(): Promise<T>;
}

/**
 * Fetches the lists of a catalog one after the other. The server keeps at most four
 * budgeted reads (`/operations`, `/spaces`, `/spaces/trash`) of a session, which every
 * tab of the browser and the engine share: the catalog takes one at a time, and the
 * page's only other list (a rotation's check) one more. Each list waits out a busy
 * server by itself (`getMsgpack`).
 */
export async function fetchCatalogLists<S, R, T>(
  lists: CatalogLists<S, R, T>,
): Promise<{ spaces: S; recoveryPackages: R; trash: T }> {
  const spaces = await lists.spaces();
  const recoveryPackages = await lists.recoveryPackages();
  const trash = await lists.trash();
  return { spaces, recoveryPackages, trash };
}

/** The steps of a sync pass that begins with the catalog. */
export interface CatalogPass<C, E extends { readonly isLeader: boolean }> {
  fetchCatalog(): Promise<C | null>;
  /** Whether a failed catalog ends the pass: the workspace or the session is over. */
  endsThePass(error: unknown): boolean;
  /** The engine client as it is after the catalog came, if there is one. */
  engine(): E | null;
  /** Gives the catalog to the engine; answers whether the engine syncs with it. */
  applyCatalog(engine: E, catalog: C): Promise<boolean>;
  syncSpaces(): Promise<Record<string, SpaceSyncReport>>;
  /** Also sync in a tab that does not own the engine (the owner runs it). */
  evenAsFollower?: boolean;
}

/**
 * Fetches the catalog and syncs. A catalog that cannot be fetched (the server busy
 * with the account's other reads, a lost connection) stops no space: the owner tab's
 * engine still syncs the spaces it knows, and the failure is said after the pass.
 */
export async function syncWithCatalog<C, E extends { readonly isLeader: boolean }>(
  pass: CatalogPass<C, E>,
): Promise<{ reports: Record<string, SpaceSyncReport>; catalogFailed: boolean; error?: unknown }> {
  let catalog: C | null = null;
  let failure: { error: unknown } | null = null;
  try {
    catalog = await pass.fetchCatalog();
  } catch (error) {
    if (pass.endsThePass(error)) throw error;
    failure = { error };
  }
  const engine = pass.engine();
  // A catalog fetched while this tab changed its spaces is not given to the engine:
  // it may lack a space just registered. The pass that change queued fetches a newer one.
  const applied = engine && catalog ? await pass.applyCatalog(engine, catalog) : false;
  let reports: Record<string, SpaceSyncReport> = {};
  if (engine && (applied || pass.evenAsFollower || (failure && engine.isLeader))) {
    reports = await pass.syncSpaces();
  }
  return failure ? { reports, catalogFailed: true, error: failure.error } : { reports, catalogFailed: false };
}

/** How many times a call is made in all while the engine restarts under it. */
export const RESTART_ATTEMPTS = 3;

/**
 * Makes `run` again while the engine answers `engine_restarted`: the engine was
 * restarted under the call, which is safe to repeat with the same arguments (a
 * write repeats its `clientOpId`). A call that traps every time stops after
 * {@link RESTART_ATTEMPTS}, with that error.
 */
export async function callAgain<T>(run: () => Promise<T>, attempts = RESTART_ATTEMPTS): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await run();
    } catch (error) {
      if (attempt >= attempts || !isEngineError(error) || error.code !== "engine_restarted") throw error;
    }
  }
}

/** The key epoch of each space the engine of this tab has registered. */
export class RegisteredKeys {
  readonly #epochs = new Map<string, number>();

  epochOf(spaceId: string): number | undefined {
    return this.#epochs.get(spaceId);
  }

  registered(spaceId: string, epoch: number): void {
    this.#epochs.set(spaceId, epoch);
  }

  forgotten(spaceId: string): void {
    this.#epochs.delete(spaceId);
  }

  spaceIds(): string[] {
    return [...this.#epochs.keys()];
  }

  /** A new engine knows no key. */
  clear(): void {
    this.#epochs.clear();
  }
}

/**
 * Gives the owner's engine the catalog of this tab: the new or rotated keys, the
 * spaces that are gone, the remembered spaces and the edits of spaces the server
 * no longer lists. Another tab touches no key: a call with key material would take
 * the engine from its owner, so a key waits until this tab owns it. False if this
 * tab did not (or no longer) own the engine.
 *
 * `stillCurrent` says whether the catalog still holds every change of spaces this
 * tab made: one it made since (a space created or joined, its key registered at
 * once) makes it outdated, and false too, before any key is forgotten or edit held.
 */
export async function applyCatalog(
  client: EngineCaller,
  keys: RegisteredKeys,
  catalog: EngineCatalog,
  stillCurrent: () => boolean = () => true,
): Promise<boolean> {
  const listed = new Set([...catalog.spaces.map((space) => space.spaceId), ...(catalog.kept ?? [])]);
  // Asked again before every call: the tab may have let go of the engine, or changed
  // its spaces, meanwhile.
  const mayGoOn = () => client.isLeader && stillCurrent();
  for (const space of catalog.spaces) {
    if (keys.epochOf(space.spaceId) === space.keyEpoch) continue;
    if (!mayGoOn()) return false;
    await callAgain(() =>
      client.call("registerSpaceKey", [space.spaceId, space.keyEpoch, space.key, space.syncStartSeq]),
    );
    keys.registered(space.spaceId, space.keyEpoch);
  }
  // Refused once this tab no longer owns the engine (never sent to the next owner):
  // the catalog ends there, as when the tab let go before the call.
  const asOwner = async (run: () => Promise<unknown>): Promise<boolean> => {
    try {
      await callAgain(run);
      return true;
    } catch (error) {
      if (!client.isLeader && isEngineError(error) && error.code === "engine_restarted") return false;
      throw error;
    }
  };
  for (const spaceId of keys.spaceIds()) {
    if (listed.has(spaceId)) continue;
    if (!mayGoOn()) return false;
    if (!(await asOwner(() => client.call("unregisterSpaceKey", [spaceId])))) return false;
    keys.forgotten(spaceId);
  }
  if (!mayGoOn()) return false;
  // `rememberSpaces` replaces the cache's list: a kept space would drop out of it.
  if (!catalog.kept?.length) await callAgain(() => client.call("rememberSpaces", [catalog.spaces]));
  return asOwner(() => client.call("holdEditsOfMissingSpaces", [catalog.listedIds]));
}

export interface BootstrapOptions {
  open: OpenOptions;
  /** This tab's catalog, if it has fetched one in this unlock lifetime. */
  catalog: EngineCatalog | null;
  keys: RegisteredKeys;
  /** The cache could not be read and was set aside; the engine starts an empty one in `generation`. */
  onSetAside(generation: string): void;
  /**
   * Without a catalog: the spaces the cache remembers, whose keys the engine has
   * registered from the cache itself. Only their ids and names reach the page.
   */
  onRemembered?(spaces: CachedSpace[]): void;
}

/**
 * Opens the engine in the tab that has just become its owner and registers the
 * keys of this tab's catalog. A cache the key does not open is set aside (its
 * files stay as they are) and a new one is opened: the server's log fills it.
 * Without a catalog (not fetched yet, or the server did not answer), the engine
 * registers the keys of the spaces its cache remembers, so that what the device
 * has stays readable and writable offline. A catalog fetched later wins.
 */
export async function bootstrapEngine(engine: LocalEngine, options: BootstrapOptions): Promise<void> {
  options.keys.clear();
  try {
    await engine.call("open", [options.open]);
  } catch (error) {
    if (!isEngineError(error) || error.code !== "cache_unreadable") throw error;
    const { generation } = await engine.call("setAsideUnreadable", [
      { scope: options.open.scope, masterKey: options.open.masterKey },
    ]);
    options.onSetAside(generation);
    await engine.call("open", [options.open]);
  }
  if (!options.catalog) {
    const remembered = await engine.call("registerRememberedSpaces", []);
    for (const space of remembered) options.keys.registered(space.spaceId, space.keyEpoch);
    options.onRemembered?.(remembered);
    return;
  }
  for (const space of options.catalog.spaces) {
    await engine.call("registerSpaceKey", [space.spaceId, space.keyEpoch, space.key, space.syncStartSeq]);
    options.keys.registered(space.spaceId, space.keyEpoch);
  }
  await engine.call("rememberSpaces", [options.catalog.spaces]);
}

const text = (fields: ItemBranch["fields"], name: string): string => {
  const value = fields?.[name];
  return value?.type === "text" ? value.value : "";
};

/**
 * One `clientOpId` for each submit attempt of an editor or action, until it
 * succeeds: a submit again after any failure repeats the first call, which the
 * engine answers with what it wrote, if it wrote it.
 */
export class SubmitAttempts {
  readonly #attempts = new Map<string, { id: string; sent?: string }>();

  #attempt(attempt: string): { id: string; sent?: string } {
    let entry = this.#attempts.get(attempt);
    if (!entry) {
      entry = { id: crypto.randomUUID() };
      this.#attempts.set(attempt, entry);
    }
    return entry;
  }

  idFor(attempt: string): string {
    return this.#attempt(attempt).id;
  }

  /** Records what the attempt sends the first time, and answers it. */
  sent(attempt: string, payload: string): string {
    const entry = this.#attempt(attempt);
    entry.sent ??= payload;
    return entry.sent;
  }

  /** The attempt's call was refused before any write: its id carries nothing yet. */
  unsent(attempt: string): void {
    const entry = this.#attempts.get(attempt);
    if (entry) delete entry.sent;
  }

  /** The attempt succeeded: it and the edits saved on top of it are done. */
  settled(attempt: string): void {
    for (const key of [...this.#attempts.keys()]) {
      if (key === attempt || key.startsWith(`${attempt}>`)) this.#attempts.delete(key);
    }
  }
}

/**
 * The engine's refusals of a save that come before its write: the core checks
 * them before its transaction, or inside it, which then writes nothing. Any other
 * failure (a restarted engine, a lost answer, a timeout) may come after the write.
 */
const REFUSED_BEFORE_WRITE = new Set([
  "missing_key",
  "branch_changed",
  "read_only",
  "not_approved",
  "edit_changed",
  "not_restorable",
  "cache_unreadable",
]);

/**
 * Saves `edit` under the attempt's operation id. A resubmit repeats that id, so the
 * engine answers the edit an earlier submit wrote, if one did: when that edit carried
 * other fields, the current ones are saved on top of it under an id of their own,
 * which a later resubmit repeats in turn. One item, holding the latest fields.
 *
 * `form` is every field of the form, each one the user did not touch as stored (a
 * cleared one as null). `edit.fields` holds only what changed from the version the
 * editor opened. The edit on top of a stored version carries the form's values of
 * the fields this submit changes and of those the earlier one changed: a change
 * taken back is taken back there too, and a field neither submit named is not
 * written again (the core would render it anew, and lose what it does not read).
 */

export async function saveAttempt(
  attempts: SubmitAttempts,
  attempt: string,
  edit: ItemEdit,
  upsert: (edit: ItemEdit, clientOpId: string) => Promise<SavedUpsert>,
  form: ItemEdit["fields"] = edit.fields,
): Promise<SavedUpsert> {
  // The time stamp of each submit is not a change of the user's.
  const { dtstamp: _stamp, ...compared } = edit.fields;
  const fields = JSON.stringify(compared);
  let key = attempt;
  let next = edit;
  for (;;) {
    const first = attempts.sent(key, fields);
    let saved: SavedUpsert;
    try {
      saved = await upsert(next, attempts.idFor(key));
    } catch (error) {
      // Refused before any write: the next submit under this id is its first write.
      if (isEngineError(error) && REFUSED_BEFORE_WRITE.has(error.code)) attempts.unsent(key);
      throw error;
    }
    if (!saved.repeated || first === fields) return saved;
    const named = new Set([...Object.keys(compared), ...Object.keys(JSON.parse(first) as object), "dtstamp"]);
    key = `${key}>${saved.operationId}`;
    next = {
      itemId: saved.itemId,
      kind: edit.kind,
      projectionId: saved.projectionId,
      expectedHeadOperationId: saved.operationId,
      fields: Object.fromEntries(Object.entries({ ...form, ...(edit.fields.dtstamp ? { dtstamp: edit.fields.dtstamp } : {}) })
        .filter(([name]) => named.has(name))),
    };
  }
}

/**
 * Saves an editor's fields under `attempt`, as `saveAttempt` does: the edit names
 * the fields that differ from the stored version, and a resubmit's edit on top of an
 * earlier one carries the editor's fields.
 */
export function saveEdit(
  attempts: SubmitAttempts,
  attempt: string,
  kind: PimResourceKind,
  item: Pick<MaterializedPimItem, "resourceId" | "projectionId" | "headOperationId" | "fields"> | undefined,
  requested: Record<string, PimValue>,
  upsert: (edit: ItemEdit, clientOpId: string) => Promise<SavedUpsert>,
  now = new Date(),
): Promise<SavedUpsert> {
  const fields = editedFields(kind, item?.fields, requested, now);
  return saveAttempt(
    attempts,
    attempt,
    {
      itemId: item?.resourceId,
      kind,
      projectionId: item?.projectionId,
      expectedHeadOperationId: item?.headOperationId,
      fields,
    },
    upsert,
    { ...requested, ...(fields.dtstamp ? { dtstamp: fields.dtstamp } : {}) },
  );
}

/**
 * A save is its local write: once `write` answered, it succeeded. Reading the view
 * again is separate, and its failure goes to `onShowFailed` (the `changed` event
 * reads it again anyway).
 */
export async function saveThenShow<T>(
  write: () => Promise<T>,
  show: () => Promise<void>,
  onShowFailed: (error: unknown) => void,
): Promise<T> {
  const written = await write();
  try {
    await show();
  } catch (error) {
    onShowFailed(error);
  }
  return written;
}

/** Stops that mean the server's list of spaces changed for this account. */
const CATALOG_STOPS = new Set(["space_trashed", "access_lost", "missing_key"]);

/** Whether a pass stopped in a space that this tab's catalog no longer describes. */
export function catalogIsStale(reports: Record<string, SpaceSyncReport>): boolean {
  return Object.values(reports).some((report) => report.stopped !== null && CATALOG_STOPS.has(report.stopped.reason));
}

/** A branch of an item as the editors show it. */
export function viewItem(branch: ItemBranch): MaterializedPimItem {
  const fields = branch.fields ?? {};
  const completed = fields.completed;
  return {
    spaceId: branch.spaceId,
    resourceId: branch.itemId,
    projectionId: branch.projectionId,
    kind: branch.kind,
    title: text(fields, "title"),
    completed: completed?.type === "boolean" ? completed.value : false,
    fields,
    headOperationId: branch.headOperationId,
    conflict: branch.conflict,
  };
}

/** A deleted branch as the trash shows it. */
export interface TrashEntry {
  spaceId: string;
  itemId: string;
  projectionId: string;
  kind: ItemKind;
  title: string;
  /** What `restoreItem` takes. */
  tombstoneOperationId: string;
  /** False if this device has no version before the deletion. */
  restorable: boolean;
}

export function trashEntry(deleted: DeletedItem): TrashEntry {
  return {
    spaceId: deleted.spaceId,
    itemId: deleted.itemId,
    projectionId: deleted.projectionId,
    kind: deleted.kind,
    title: text(deleted.fields, "title"),
    tombstoneOperationId: deleted.tombstoneOperationId,
    restorable: deleted.restorable,
  };
}

/** The entries of `spaceIds` replaced by `fresh`; the other spaces' entries stay. */
export function replaceSpaces<T extends { spaceId: string }>(current: T[], spaceIds: string[], fresh: T[]): T[] {
  const changed = new Set(spaceIds);
  return [...current.filter((entry) => !changed.has(entry.spaceId)), ...fresh];
}

/**
 * Says that the end of the session may have cut an edit off. It names nothing of
 * the edit. "May": a tab whose engine client stopped cannot tell whether the owner
 * tab wrote what it had already taken.
 */
export const EDIT_NOT_SAVED_TEXT = {
  en: "An edit may not have been saved because the session ended. Check it after you sign in again.",
  ru: "Изменение могло не сохраниться, потому что сеанс завершился. Проверьте его после повторного входа.",
} as const;

/**
 * Says that a newer Kamori in another tab may have cut an edit off
 * (`protocol_mismatch`): the session did not end, the page must be reloaded.
 */
export const EDIT_NOT_SAVED_UPDATE_TEXT = {
  en: "An edit may not have been saved because Kamori was updated in another tab. Reload this page and check it.",
  ru: "Изменение могло не сохраниться, потому что Kamori обновился в другой вкладке. Обновите страницу и проверьте его.",
} as const;

/** The notice for an edit that the end of the workspace cut off, by the end's cause. */
export function editNotSavedText(error: unknown, locale: "en" | "ru"): string {
  return isEngineError(error) && error.code === "protocol_mismatch"
    ? EDIT_NOT_SAVED_UPDATE_TEXT[locale]
    : EDIT_NOT_SAVED_TEXT[locale];
}

/**
 * Whether an edit failed because the engine client stopped for good: a sign-out,
 * another account's sign-in, or a newer Kamori in another tab. A client the page
 * closed (`closedClient`) is the other end of a workspace.
 */
export function editCutOffByEnd(error: unknown): boolean {
  return (
    isEngineError(error) &&
    (error.code === "session_ended" || error.code === "account_changed" || error.code === "protocol_mismatch")
  );
}

export { engineErrorText } from "./engineText";
