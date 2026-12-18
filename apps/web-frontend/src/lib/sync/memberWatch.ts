// The member list of the space whose members panel the owner has open. The catalog
// brings it too, but only as often as the catalog is fetched (every few minutes):
// someone who has just redeemed an invite must show up on the open panel by itself,
// so that the owner can see them, and remove them, without pressing Sync.

import type { SpaceMemberSummary } from "#lib/api/cloud.ts";

/** The interval timers a watch uses; tests replace them. */
export interface WatchTimers {
  setInterval(run: () => void, ms: number): unknown;
  clearInterval(id: unknown): void;
}

const browserTimers: WatchTimers = {
  setInterval: (run, ms) => globalThis.setInterval(run, ms),
  clearInterval: (id) => globalThis.clearInterval(id as ReturnType<typeof setInterval>),
};

export interface MemberWatch {
  spaceId: string;
  /** How often the list is read again while the panel stays open. */
  intervalMs: number;
  /** One read of `GET /spaces/{id}/members`, with the page's retry and deadline rules. */
  fetch(spaceId: string): Promise<{ members: SpaceMemberSummary[] }>;
  /** Shows the list that was read. */
  apply(spaceId: string, members: SpaceMemberSummary[]): void;
  /** Whether the workspace that opened the panel is still the current one. */
  isCurrent?: () => boolean;
  /**
   * Counts the member lists shown by other means (the catalog, as after a removal):
   * a read started before another list was shown is older than it, and not applied.
   */
  listsShown?: () => number;
  timers?: WatchTimers;
}

/**
 * Reads the member list now and on every interval until the returned function is
 * called (the panel closes) or the workspace ends. One read at a time: an interval
 * that comes while a read is out asks nothing. A failed read, or one older than a
 * list shown meanwhile (`listsShown`), keeps the list shown.
 */
export function watchMembers(watch: MemberWatch): () => void {
  const timers = watch.timers ?? browserTimers;
  const isCurrent = watch.isCurrent ?? (() => true);
  const listsShown = watch.listsShown ?? (() => 0);
  let stopped = false;
  let reading = false;
  const live = () => !stopped && isCurrent();
  const stop = () => {
    if (stopped) return;
    stopped = true;
    timers.clearInterval(timer);
  };
  const read = () => {
    if (!live()) {
      stop();
      return;
    }
    if (reading) return;
    reading = true;
    const shownBefore = listsShown();
    void watch
      .fetch(watch.spaceId)
      .then(
        (answer) => {
          if (live() && listsShown() === shownBefore) watch.apply(watch.spaceId, answer.members);
        },
        () => {},
      )
      .finally(() => {
        reading = false;
      });
  };
  const timer = timers.setInterval(read, watch.intervalMs);
  read();
  return stop;
}
