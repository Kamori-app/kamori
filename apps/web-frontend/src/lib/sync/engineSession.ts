// The engine client of this page, so that signing out reaches it from the
// layout. The workspace makes one client per unlock lifetime and sets it here.
import { announceSignOut, recordSignOut, type EngineClient, type SignInStorage, type TabChannel } from "../engine/client";

/** What the layout and the session's token refreshes need of the page's engine client. */
type PageEngine = Pick<EngineClient, "signOut" | "accessTokenRotated">;

let current: PageEngine | null = null;
let lifetime = 0;

/** How long a sign-out from this page waits for the edits it has under way. */
export const EDIT_SETTLE_MS = 5_000;
/** The edits this page has under way: each settles, either way. */
const edits = new Set<Promise<void>>();

/**
 * Keeps `edit` until it settles, so that a sign-out from this page lets it be
 * written first, under the account that made it. Returns `edit`.
 */
export function trackEdit<T>(edit: Promise<T>): Promise<T> {
  const settled = edit.then(
    () => {},
    () => {},
  );
  edits.add(settled);
  void settled.then(() => edits.delete(settled));
  return edit;
}

/** The number of the next unlock lifetime of this page; the engine client carries it. */
export function nextEngineLifetime(): number {
  lifetime += 1;
  return lifetime;
}

export function setCurrentEngine(client: PageEngine | null): void {
  current = client;
}

export function currentEngine(): PageEngine | null {
  return current;
}

/**
 * Signs the account out of the engine in every tab: its owner stops sending and
 * closes the cache. No file is deleted. Called before the server's logout.
 *
 * First it waits for this page's edits under way, for up to {@link EDIT_SETTLE_MS}:
 * one written meanwhile is an edit of this account, kept in its cache and sent at
 * its next sign-in. The session has not changed yet. An edit still unwritten then
 * fails with the sign-out, and the page says so.
 *
 * With the account's `scope`, the sign-out is also kept on the device (after the
 * edits settled, so that no tab stops the owner before it wrote them), for the tabs
 * that miss the message, and it is told to the account's tabs whether or not this
 * page has a client, or one that has ended: the owner's engine stops and lets go of
 * its lock and files.
 *
 * `beforeEnd` runs once the edits settled, while this page still has its client
 * (or `null`): the log out asks it what stays unsent.
 */
export async function signOutEngine(
  scope?: string,
  openChannel?: (name: string) => TabChannel,
  options: {
    settleMs?: number;
    storage?: SignInStorage | null;
    beforeEnd?: (client: PageEngine | null) => Promise<void>;
  } = {},
): Promise<void> {
  if (edits.size) {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, options.settleMs ?? EDIT_SETTLE_MS);
    });
    await Promise.race([Promise.all([...edits]), timeout]);
    clearTimeout(timer);
    // What is still under way belongs to the session that ends here.
    edits.clear();
  }
  await options.beforeEnd?.(current).catch(() => {});
  const client = current;
  current = null;
  if (scope) recordSignOut(scope, options.storage);
  if (client) await client.signOut();
  if (scope) announceSignOut(scope, openChannel);
}
