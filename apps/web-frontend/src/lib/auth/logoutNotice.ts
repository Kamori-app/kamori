// The log out's notice says what the next sign-in here needs, so it stays until the
// user hides it or signs in: after a sign-in it no longer applies, and a notice left
// over the workspace would cover its controls.

import { dismissNotification, notify, type NotificationKind } from "../stores/notifications";

let shown: string | null = null;

/** Shows the log out's notice in place of the one of an earlier log out. */
export function showLogoutNotice(message: string, kind: NotificationKind): void {
  dismissLogoutNotice();
  shown = notify(message, { kind, source: "Kamori", persistent: true });
}

/** Ends the log out's notice: called when a session starts. */
export function dismissLogoutNotice(): void {
  if (shown) dismissNotification(shown);
  shown = null;
}
