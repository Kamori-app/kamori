import { writable } from "svelte/store";

export type NotificationKind = "success" | "info" | "warning" | "error";

export interface AppNotification {
  id: string;
  kind: NotificationKind;
  message: string;
  source?: string;
  actionLabel?: string;
  onAction?: () => void;
  persistent: boolean;
}

const notifications = writable<AppNotification[]>([]);

/** How many transient notices are shown at most; persistent ones are never pushed out. */
const MAX_TRANSIENT = 5;

const dismissAfter = (id: string, milliseconds: number) => {
  if (typeof window === "undefined") return;
  window.setTimeout(() => dismissNotification(id), milliseconds);
};

export const notificationStore = {
  subscribe: notifications.subscribe,
};

export function notify(
  message: string,
  options: Partial<Omit<AppNotification, "id" | "message">> = {},
): string {
  const id = crypto.randomUUID();
  const entry: AppNotification = {
    id,
    kind: options.kind ?? "info",
    message,
    source: options.source,
    actionLabel: options.actionLabel,
    onAction: options.onAction,
    persistent: options.persistent ?? options.kind === "error",
  };
  notifications.update((items) => {
    // A persistent notice stays until it is dismissed: no later notice pushes it
    // out. The same one again replaces the older copy. Transient notices keep a
    // short list of their own, as they go away by themselves anyway.
    const kept = entry.persistent
      ? items.filter((item) => !(item.persistent && item.kind === entry.kind && item.message === entry.message))
      : items;
    const transient = kept.filter((item) => !item.persistent);
    const evicted = new Set(entry.persistent ? [] : transient.slice(0, Math.max(0, transient.length - (MAX_TRANSIENT - 1))));
    return [...kept.filter((item) => !evicted.has(item)), entry];
  });
  if (!entry.persistent) {
    dismissAfter(id, entry.kind === "success" ? 4_000 : 7_000);
  }
  return id;
}

export function dismissNotification(id: string): void {
  notifications.update((items) => items.filter((item) => item.id !== id));
}

export function clearNotifications(source?: string): void {
  notifications.update((items) =>
    source ? items.filter((item) => item.source !== source) : [],
  );
}
