// The notices of edits left unsent under another API address (`unsentElsewhere`).
// They speak of the account of the workspace that showed them, so they go when that
// workspace ends (a sign-out, another account), and a new start replaces them.

import { dismissNotification, notify } from "../stores/notifications";

let shown: string[] = [];

/** Shows one persistent notice per message, in place of those shown before. */
export function showUnsentElsewhereNotices(messages: string[]): void {
  dismissUnsentElsewhereNotices();
  shown = messages.map((message) => notify(message, { kind: "warning", source: "Kamori", persistent: true }));
}

/** Ends the notices: called when the workspace that showed them ends. */
export function dismissUnsentElsewhereNotices(): void {
  for (const id of shown) dismissNotification(id);
  shown = [];
}
