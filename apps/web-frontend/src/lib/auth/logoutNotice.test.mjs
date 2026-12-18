import { describe, expect, test } from "bun:test";
import { get } from "svelte/store";

import { clearNotifications, notificationStore } from "../stores/notifications.ts";
import { dismissLogoutNotice, showLogoutNotice } from "./logoutNotice.ts";

describe("the log-out notice", () => {
  test("it_stays_until_the_next_sign_in_and_is_shown_once", () => {
    clearNotifications();
    showLogoutNotice("Logged out. First.", "success");
    showLogoutNotice("Logged out on this device. Second.", "warning");
    // A log out replaces the notice of the one before.
    expect(get(notificationStore).map(({ message, kind, persistent }) => ({ message, kind, persistent })))
      .toEqual([{ message: "Logged out on this device. Second.", kind: "warning", persistent: true }]);
    // The next sign-in ends what it says: it no longer covers the workspace.
    dismissLogoutNotice();
    expect(get(notificationStore)).toEqual([]);
  });

  test("the_sign_in_dismisses_the_log_out_notice_before_it_keeps_the_token", async () => {
    const { readFileSync } = await import("node:fs");
    const text = readFileSync(new URL("../components/app/SignInModal.svelte", import.meta.url), "utf8");
    expect(text).toMatch(/const announceAccount = async \(username: string\) => \{[^}]*dismissLogoutNotice\(\);/);
  });
});
