// The web app's sync through the core engine, against the acceptance stack's
// API behind a proxy (`support/apiProxy.ts`): the engine runs in a worker, whose
// requests `page.route` does not see. Each device's browser context sends its
// requests through its own forward proxy, and the app keeps the API of its build,
// so the page and the engine worker run under their production policies: a
// worker policy that did not name the API would fail every test here.
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

import { ApiProxy, appends, logReads, rotations, type ProxiedRequest } from "../support/apiProxy";
import { suspendAccount } from "../support/standDatabase";
import {
  createCollection,
  createTask,
  openAppSection,
  signIn,
  signup,
  signupAndSignIn,
  syncNow,
  uniqueAccount,
  type AcceptanceAccount,
} from "./helpers";

const webUrl = process.env.KAMORI_ACCEPTANCE_WEB_URL ?? "http://127.0.0.1:14173";
/** The API the web app was built for, and the one its proxies log and rule. */
const apiOrigin = new URL(process.env.KAMORI_ACCEPTANCE_API_URL ?? "http://127.0.0.1:18080").origin;
const inviteCodePattern = /^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}$/;

// Playwright's WebKit on macOS sends loopback requests of a context with a proxy
// partly past that proxy, to the wrong server (microsoft/playwright#44444, fixed
// in WebKit r2406). Linux routes every request through each context's proxy.
// Never set `bypass` in `device`: with it Playwright skips WebKit's loopback.
test.fixme(
  ({ browserName }) => browserName === "webkit" && process.platform === "darwin",
  "WebKit on macOS leaks per-context proxy sockets (microsoft/playwright#44444) until a Playwright release pins WebKit >= r2406",
);

let proxies: ApiProxy[] = [];
let contexts: BrowserContext[] = [];
let profiles: string[] = [];

test.afterEach(async () => {
  await Promise.all(contexts.map((context) => context.close()));
  await Promise.all(proxies.map((proxy) => proxy.close()));
  for (const profile of profiles) rmSync(profile, { recursive: true, force: true });
  contexts = [];
  proxies = [];
  profiles = [];
});

/** A browser (one device) whose app talks to the API through its own proxy. */
async function device(browser: Browser): Promise<{ context: BrowserContext; page: Page; proxy: ApiProxy }> {
  const proxy = await ApiProxy.start();
  proxies.push(proxy);
  const options = { baseURL: webUrl, proxy: { server: proxy.server } };
  let context: BrowserContext;
  if (browser.browserType().name() === "webkit") {
    // WebKit gives an ephemeral context no private file system (as Safari does in a
    // private window), so the app could keep no data: each device is a browser with a
    // profile of its own on disk, as in the engine stand (web-engine.spec.ts).
    const profile = mkdtempSync(join(tmpdir(), "kamori-web-sync-profile-"));
    profiles.push(profile);
    context = await browser.browserType().launchPersistentContext(profile, options);
  } else {
    context = await browser.newContext(options);
  }
  contexts.push(context);
  return { context, page: context.pages()[0] ?? (await context.newPage()), proxy };
}

const syncButton = (page: Page) => page.getByRole("button", { name: "Sync now", exact: true });

/** How many edits wait in the outbox, as the sync button shows it. */
async function pendingCount(page: Page): Promise<number> {
  const badge = syncButton(page).locator("span.rounded-full");
  if ((await badge.count()) === 0) return 0;
  return Number(await badge.innerText());
}

async function editTask(page: Page, from: string, to: string): Promise<void> {
  const card = page.locator("article").filter({ has: page.getByRole("heading", { name: from, exact: true }) });
  await card.getByRole("button", { name: "Edit", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "Edit task" });
  await editor.getByRole("textbox", { name: "Title" }).fill(to);
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor).toBeHidden();
  await expect(page.getByRole("heading", { name: to, exact: true })).toBeVisible();
}

async function deleteTask(page: Page, title: string): Promise<void> {
  page.once("dialog", (dialog) => void dialog.accept());
  const card = page.locator("article").filter({ has: page.getByRole("heading", { name: title, exact: true }) });
  await card.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByRole("heading", { name: title, exact: true })).toHaveCount(0);
}

/** The owner invites `role` into the selected space and the member redeems the code. */
async function invite(owner: Page, member: Page, spaceName: string, role: "editor" | "reader"): Promise<void> {
  await openAppSection(owner, "Spaces");
  await owner
    .locator("[data-space-id]")
    .filter({ has: owner.getByText(spaceName, { exact: true }) })
    .getByRole("link", { name: "Members and access" })
    .click();
  await owner.getByLabel("Invite role").selectOption(role);
  await owner.getByRole("button", { name: "Generate Invite Code" }).click();
  await expect(owner.getByText("Invite code generated.")).toBeVisible();
  const code = (await owner.getByText(inviteCodePattern, { exact: true }).textContent())?.trim() ?? "";
  await openAppSection(member, "Spaces");
  await member.getByRole("link", { name: "Redeem invite code" }).click();
  await member.getByPlaceholder("ABCD-EFGH-JKLM-NPQR").fill(code);
  await member.getByRole("button", { name: "Redeem Code" }).click();
  await expect(member.getByText(/Invite redeemed for space/)).toBeVisible();
  await syncNow(member);
}

/** The owner rotates the key of `spaceName` by issuing an invite nobody redeems. */
async function rotate(owner: Page, spaceName: string): Promise<void> {
  await openAppSection(owner, "Spaces");
  await owner
    .locator("[data-space-id]")
    .filter({ has: owner.getByText(spaceName, { exact: true }) })
    .getByRole("link", { name: "Members and access" })
    .click();
  await owner.getByRole("button", { name: "Generate Invite Code" }).click();
  await expect(owner.getByText("Invite code generated.")).toBeVisible();
}

/**
 * The engine's worker in this tab made the requests: it read the log, and with
 * `sent`, appended to it. The worker's own resource timing names the API (the old
 * page code made these requests from the page), and this device's proxy logged them.
 */
async function expectEngineRequests(page: Page, proxy: ApiProxy, sent = false): Promise<void> {
  const worker = page.workers().find((candidate) => candidate.url().includes("/_app/immutable/workers/"));
  expect(worker, "the engine worker runs").toBeTruthy();
  const fetched = await worker!.evaluate(() => performance.getEntriesByType("resource").map((entry) => entry.name));
  expect(fetched.some((name) => name.startsWith(`${apiOrigin}/operations?`))).toBe(true);
  expect(proxy.seen(logReads())).not.toEqual([]);
  if (sent) {
    expect(fetched).toContain(`${apiOrigin}/operations`);
    expect(proxy.seen(appends())).not.toEqual([]);
  }
}

const okAppends = (proxy: ApiProxy, spaceId?: string): ProxiedRequest[] =>
  proxy.seen(appends(spaceId)).filter((request) => request.outcome === 200);

test("trash_lists_and_restores_an_item", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("trash"));
  const spaceId = await createCollection(page, "Trash space");
  await openAppSection(page, "Tasks");
  await createTask(page, "Trashed task");
  await deleteTask(page, "Trashed task");
  await openAppSection(page, "Trash");
  const entry = page.locator("article").filter({ has: page.getByRole("heading", { name: "Trashed task", exact: true }) });
  await expect(entry).toBeVisible();
  await entry.getByRole("button", { name: "Restore", exact: true }).click();
  await expect(entry).toHaveCount(0);
  await openAppSection(page, "Tasks");
  await expect(page.getByRole("heading", { name: "Trashed task", exact: true })).toBeVisible();
  // The engine sent the creation, the deletion and the restoration itself.
  await expect.poll(() => okAppends(proxy, spaceId).length).toBe(3);
  await expect.poll(() => pendingCount(page)).toBe(0);
  await expectEngineRequests(page, proxy, true);
});

test("a_refused_save_keeps_the_form_and_its_text", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("spacefull"));
  const spaceId = await createCollection(page, "Full space");
  await openAppSection(page, "Tasks");
  await createTask(page, "Saved before the limit");
  // The server reports the space's log at its soft limit; the engine learns it on the next read.
  proxy.reportStorage(spaceId, {
    space_used_bytes: 900_000,
    space_soft_limit_bytes: 900_000,
    space_hard_limit_bytes: 1_000_000,
    account_state: "ok",
  });
  await syncNow(page);
  const appended = proxy.seen(appends(spaceId)).length;

  await page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill("Typed over the limit");
  await editor.getByRole("textbox", { name: "Notes" }).fill("Every word of it");
  await editor.getByRole("button", { name: "Save task" }).click();
  // The refusal is shown in the form, which keeps everything that was typed.
  await expect(editor.getByRole("alert")).toContainText("This space is almost out of room");
  await expect(editor).toBeVisible();
  await expect(editor.getByRole("textbox", { name: "Title" })).toHaveValue("Typed over the limit");
  await expect(editor.getByRole("textbox", { name: "Notes" })).toHaveValue("Every word of it");
  await expect(page.getByRole("heading", { name: "Typed over the limit", exact: true })).toHaveCount(0);
  expect(await pendingCount(page)).toBe(0);
  expect(proxy.seen(appends(spaceId)).length).toBe(appended);

  // Deleting is still possible.
  await editor.getByRole("button", { name: "Cancel" }).click();
  await deleteTask(page, "Saved before the limit");
  await expect.poll(() => proxy.seen(appends(spaceId)).length).toBe(appended + 1);
});

test("a_reader_cannot_save", async ({ browser }) => {
  const owner = await device(browser);
  const reader = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("owner"));
  await createCollection(owner.page, "Read only space");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Owner task");
  await signupAndSignIn(reader.page, uniqueAccount("reader"));
  await invite(owner.page, reader.page, "Read only space", "reader");
  await openAppSection(reader.page, "Tasks");
  // The engine received the owner's task, and the reader has no way to change it.
  await expect(reader.page.getByRole("heading", { name: "Owner task", exact: true })).toBeVisible();
  await expect(reader.page.getByRole("button", { name: "New task", exact: true })).toBeDisabled();
  const card = reader.page.locator("article").filter({ has: reader.page.getByRole("heading", { name: "Owner task", exact: true }) });
  await expect(card.getByRole("button", { name: "Edit", exact: true })).toBeDisabled();
  await expect(card.getByRole("button", { name: "Delete", exact: true })).toBeDisabled();
  await expect(card.getByRole("checkbox", { name: "Complete task" })).toBeDisabled();
  expect(reader.proxy.seen(logReads()).some((request) => request.outcome === 200 && request.bearer)).toBe(true);
  expect(reader.proxy.seen(appends())).toEqual([]);
  await expectEngineRequests(reader.page, reader.proxy);
});

test("one_broken_space_does_not_stop_the_others", async ({ browser }) => {
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("broken"));
  const broken = await createCollection(first.page, "Broken space");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Task in the broken space");
  const healthy = await createCollection(first.page, "Healthy space");
  await openAppSection(first.page, "Tasks");
  await first.page.getByRole("combobox", { name: "Space" }).selectOption(healthy);
  await createTask(first.page, "Task in the healthy space");

  // A second browser of the account reads both logs for the first time; one fails.
  const second = await device(browser);
  const refusal = second.proxy.refuse(logReads(broken), 503);
  await signIn(second.page, account);
  await expect.poll(() => second.proxy.seen(logReads(healthy)).some((request) => request.outcome === 200)).toBe(true);
  await openAppSection(second.page, "Tasks");
  await second.page.getByRole("combobox", { name: "Space" }).selectOption(healthy);
  await expect(second.page.getByRole("heading", { name: "Task in the healthy space", exact: true })).toBeVisible();
  expect(second.proxy.seen(logReads(broken)).every((request) => request.outcome === 503)).toBe(true);

  refusal.allow();
  await syncNow(second.page);
  await second.page.getByRole("combobox", { name: "Space" }).selectOption(broken);
  await expect(second.page.getByRole("heading", { name: "Task in the broken space", exact: true })).toBeVisible();
});

test("a_space_the_catalog_cannot_describe_does_not_stop_the_others", async ({ browser }) => {
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("catalog"));
  const broken = await createCollection(first.page, "Space without members");
  const healthy = await createCollection(first.page, "Healthy space");

  // A second browser of the account, whose request for the members of one space fails.
  const second = await device(browser);
  const members = (request: ProxiedRequest) => request.method === "GET" && request.path === `/spaces/${broken}/members`;
  const refusal = second.proxy.refuse(members, 503);
  await signIn(second.page, account);
  await expect.poll(() => second.proxy.seen(members).some((request) => request.outcome === 503)).toBe(true);

  // The other space still receives an edit made on the first browser.
  await openAppSection(first.page, "Tasks");
  await first.page.getByRole("combobox", { name: "Space" }).selectOption(healthy);
  await createTask(first.page, "Sent while the other space fails");
  await syncNow(first.page);
  await second.page.getByRole("button", { name: "Sync now", exact: true }).click();
  await openAppSection(second.page, "Tasks");
  await second.page.getByRole("combobox", { name: "Space" }).selectOption(healthy);
  await expect(second.page.getByRole("heading", { name: "Sent while the other space fails", exact: true })).toBeVisible();
  await expect.poll(() => second.proxy.seen(logReads(healthy)).some((request) => request.outcome === 200)).toBe(true);

  // The space that fails says so in its own state.
  await openAppSection(second.page, "Spaces");
  const state = second.page.locator(`[data-space-state="${broken}"]`);
  await expect(state).toContainText("Stopped: The server's details of the space could not be loaded");
  await expect(second.page.locator(`[data-space-state="${healthy}"]`)).not.toContainText("Stopped");

  // Once the request is answered, the stop is gone.
  refusal.allow();
  await syncNow(second.page);
  await expect(state).not.toContainText("Stopped");
});

test("a_catalog_that_cannot_be_fetched_still_lets_the_spaces_sync", async ({ browser }) => {
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("nocatalog"));
  const spaceId = await createCollection(first.page, "Space synced without a catalog");
  const second = await device(browser);
  await signIn(second.page, account);
  await openAppSection(second.page, "Tasks");
  await second.page.getByRole("combobox", { name: "Space" }).selectOption(spaceId);

  // The second browser's engine has the space's key once it has read its log.
  await expect.poll(() => second.proxy.seen(logReads(spaceId)).length).toBeGreaterThan(0);
  // Its list of spaces fails from now on.
  const list = (request: ProxiedRequest) => request.method === "GET" && request.path === "/spaces";
  const refusal = second.proxy.refuse(list, 503);
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Received without a catalog");
  await syncNow(first.page);
  await second.page.getByRole("button", { name: "Sync now", exact: true }).click();
  // The same pass reads the log once the list failed: well before the owner's next
  // automatic cycle (30 s), which would read it without fetching the list.
  const readsAfterTheFailedList = () => {
    const seen = second.proxy.seen(() => true);
    const failed = seen.findIndex((request) => list(request) && request.outcome === 503);
    return failed < 0 ? 0 : seen.slice(failed + 1).filter(logReads(spaceId)).length;
  };
  await expect.poll(readsAfterTheFailedList, { timeout: 5_000 }).toBeGreaterThan(0);
  await expect(second.page.getByRole("heading", { name: "Received without a catalog", exact: true })).toBeVisible();
  refusal.allow();
});

test("a_logout_the_server_does_not_confirm_blocks_the_restore_until_the_next_sign_in", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("logoutpending"));
  const logout = (request: ProxiedRequest) => request.method === "POST" && request.path === "/auth/logout";
  const refusal = proxy.refuse(logout, 503);
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("region", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText(/^Logged out on this device, but the server did not confirm it\./)).toBeVisible();
  await expect(page.getByText(/the next sign-in here needs your password or your Data Recovery Kit/)).toBeVisible();
  expect(await page.evaluate(() => localStorage.getItem("kamori-web-engine:logout-pending"))).not.toBeNull();

  // The cookie still works, but no page restores the session from it.
  await page.reload();
  await expect(page.getByRole("region", { name: "Sign in" })).toBeVisible();
  await page.waitForTimeout(2_000);
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);
  await expect(page.getByText("Session restored.")).toHaveCount(0);

  // The server answers again: the logout goes out in the background.
  refusal.allow();
  await page.evaluate(() => dispatchEvent(new Event("online")));
  await expect.poll(() => proxy.seen((request) => logout(request) && request.outcome === 200).length).toBe(1);
  await expect.poll(() => page.evaluate(() => localStorage.getItem("kamori-web-engine:logout-pending"))).toBeNull();

  // The next sign-in clears the sign-out: a reload restores the session again.
  await signIn(page, account, { allowLocalUnlock: true });
  expect(await page.evaluate(() => localStorage.getItem("kamori-web-engine:signed-out"))).toBeNull();
  await page.reload();
  await expect(page.getByRole("button", { name: "Log out" })).toBeVisible();
});

test("a_page_back_from_the_back_forward_cache_comes_back_locked_and_unlocks_by_itself", async ({ playwright, browserName }) => {
  test.skip(browserName !== "chromium", "launches its own Chromium with the back-forward cache on; the chromium project covers it");
  // Playwright turns the back-forward cache off, and its headless shell has none.
  const cached = await playwright.chromium.launch({ channel: "chromium", ignoreDefaultArgs: ["--disable-back-forward-cache"] });
  try {
    const { context, page, proxy } = await device(cached);
    const account = await signup(page, uniqueAccount("bfcache"));
    await signIn(page, account, { allowLocalUnlock: true });
    await createCollection(page, "Space across the cache");
    await openAppSection(page, "Tasks");
    await createTask(page, "Kept across the cache");
    const back = async () => {
      await page.evaluate(() => {
        (window as any).restoredFromCache = false;
        addEventListener("pageshow", (event) => { if (event.persisted) (window as any).restoredFromCache = true; });
      });
      await page.goto("/");
      await page.goBack({ waitUntil: "commit" });
      await expect.poll(() => page.evaluate(() => (window as any).restoredFromCache)).toBe(true);
    };

    // With the session and this browser's local unlock, it unlocks again by itself.
    const refreshes = () => proxy.seen((request) => request.path === "/auth/refresh").length;
    const before = refreshes();
    await back();
    await expect.poll(refreshes).toBeGreaterThan(before);
    await expect(page.getByRole("button", { name: "Log out" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Kept across the cache", exact: true })).toBeVisible();

    // Without a network nothing can unlock it: it shows the sign-in, not the data.
    await context.setOffline(true);
    await back();
    await expect(page.getByRole("region", { name: "Sign in" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Kept across the cache", exact: true })).toHaveCount(0);
    await context.setOffline(false);
  } finally {
    await cached.close();
  }
});

/** Saves a new task and answers how long the editor took to close with the task shown. */
async function timedCreate(page: Page, title: string): Promise<number> {
  await page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill(title);
  const started = Date.now();
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(page.getByRole("heading", { name: title, exact: true })).toBeVisible({ timeout: 5_000 });
  await expect(editor).toBeHidden();
  return Date.now() - started;
}

test("save_does_not_wait_for_a_hanging_request", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("hanging"));
  const spaceId = await createCollection(page, "Hanging space");
  await openAppSection(page, "Tasks");
  await createTask(page, "Before the hang");

  // A second tab of the same browser: its calls go to the first tab's engine.
  const other = await context.newPage();
  await signIn(other, account);
  await openAppSection(other, "Tasks");

  const hold = proxy.hold(logReads(spaceId));
  await syncButton(page).click();
  await expect.poll(() => hold.count).toBeGreaterThan(0);

  expect(await timedCreate(page, "Saved in the owner tab")).toBeLessThan(1_000);
  expect(await timedCreate(other, "Saved in the other tab")).toBeLessThan(1_000);
  expect(hold.count).toBeGreaterThan(0);

  hold.release();
  await expect(page.getByText(/Sync completed:/)).toBeVisible();
  await syncNow(other);
  await expect.poll(() => okAppends(proxy, spaceId).length).toBe(3);
  await expect.poll(() => pendingCount(page)).toBe(0);
});

test("reload_during_first_sync_loses_nothing", async ({ browser }) => {
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("reload"));
  const spaceId = await createCollection(first.page, "Reload space");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Task from the first browser");

  const second = await device(browser);
  const hold = second.proxy.hold(logReads(spaceId));
  await signIn(second.page, account);
  await expect.poll(() => hold.count).toBeGreaterThan(0);
  // An edit made while the first sync hangs is kept in the engine's cache.
  await openAppSection(second.page, "Tasks");
  await second.page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = second.page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill("Task saved during the first sync");
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(second.page.getByRole("heading", { name: "Task saved during the first sync", exact: true })).toBeVisible();

  await second.page.reload();
  hold.release();
  await signIn(second.page, account);
  await openAppSection(second.page, "Tasks");
  await expect(second.page.getByRole("heading", { name: "Task from the first browser", exact: true })).toBeVisible();
  await expect(second.page.getByRole("heading", { name: "Task saved during the first sync", exact: true })).toBeVisible();
  await expect.poll(() => pendingCount(second.page)).toBe(0);

  await syncNow(first.page);
  await expect(first.page.getByRole("heading", { name: "Task saved during the first sync", exact: true })).toBeVisible();
});

test("a_503_during_the_first_sync_keeps_the_session", async ({ browser }) => {
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("unavailable"));
  const spaceId = await createCollection(first.page, "Unavailable space");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Task behind a 503");

  const second = await device(browser);
  const refusal = second.proxy.refuse(logReads(spaceId), 503);
  await signIn(second.page, account);
  await expect.poll(() => second.proxy.seen(logReads(spaceId)).some((request) => request.outcome === 503)).toBe(true);
  await expect(syncButton(second.page)).toContainText("Sync failed");
  // The session stays: the page is still signed in, and nothing asked to sign in again.
  await expect(second.page.getByRole("button", { name: "Log out" })).toBeVisible();
  await expect(second.page.getByRole("region", { name: "Sign in" })).toHaveCount(0);
  expect(second.proxy.seen((request) => request.path.startsWith("/auth/logout"))).toEqual([]);

  refusal.allow();
  await syncNow(second.page);
  await openAppSection(second.page, "Tasks");
  await expect(second.page.getByRole("heading", { name: "Task behind a 503", exact: true })).toBeVisible();
  await expectEngineRequests(second.page, second.proxy);
});

test("a_snapshot_item_has_the_same_name_as_on_another_device", async ({ browser }) => {
  const owner = await device(browser);
  const member = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("snapshot"));
  await createCollection(owner.page, "Snapshot space");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Draft title");
  await editTask(owner.page, "Draft title", "Snapshot task");

  // The invite rotates the key: the member reads the space from the rotation's snapshots.
  await signupAndSignIn(member.page, uniqueAccount("joiner"));
  await invite(owner.page, member.page, "Snapshot space", "editor");
  expect(member.proxy.seen(logReads()).some((request) => /since=0(&|$)/.test(request.path))).toBe(false);
  await openAppSection(owner.page, "Tasks");
  await openAppSection(member.page, "Tasks");
  const ownerCard = owner.page.locator("article[data-item-id]").filter({ hasText: "Snapshot task" });
  const memberCard = member.page.locator("article[data-item-id]").filter({ hasText: "Snapshot task" });
  await expect(memberCard).toHaveCount(1);
  expect(await memberCard.getAttribute("data-item-id")).toBe(await ownerCard.getAttribute("data-item-id"));
  expect(await memberCard.getAttribute("data-projection-id")).toBe(await ownerCard.getAttribute("data-projection-id"));

  // An edit of the snapshot item is the same item on the owner's device.
  await editTask(member.page, "Snapshot task", "Edited by the member");
  await syncNow(owner.page);
  await expect(owner.page.getByRole("heading", { name: "Edited by the member", exact: true })).toBeVisible();
  await expect(owner.page.locator("article[data-item-id]")).toHaveCount(1);
});

/** Selects `spaceId` in the task list. */
const showSpace = (page: Page, spaceId: string) =>
  page.getByRole("combobox", { name: "Space" }).selectOption(spaceId);

test("an_unsent_edit_in_a_trashed_space_does_not_block_sync", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("trashed"));
  const trashed = await createCollection(page, "Space to trash");
  const kept = await createCollection(page, "Space to keep");
  await openAppSection(page, "Tasks");
  await showSpace(page, trashed);
  // The server does not take this edit now; it waits in the outbox.
  const refusal = proxy.refuse(appends(trashed), 503);
  await createTask(page, "Unsent in the trashed space", { offline: true });
  await expect.poll(() => pendingCount(page)).toBe(1);

  await openAppSection(page, "Spaces");
  await page.locator("[data-space-id]").filter({ has: page.getByText("Space to trash", { exact: true }) }).getByRole("button", { name: "Delete" }).click();
  await page.getByRole("button", { name: "Move to Trash" }).click();
  await expect(page.getByText("Space moved to trash for 30 days.")).toBeVisible();
  refusal.allow();

  await syncNow(page);
  await openAppSection(page, "Tasks");
  await showSpace(page, kept);
  await createTask(page, "Sent in the kept space");
  await syncNow(page);
  await expect(syncButton(page)).not.toContainText("Sync failed");
  expect(okAppends(proxy, kept).length).toBe(1);
  // The edit of the trashed space is held, not sent into a space the server no longer lists.
  expect(okAppends(proxy, trashed)).toEqual([]);
});

test("an_unsent_edit_in_a_space_the_user_left_does_not_block_sync", async ({ browser }) => {
  const owner = await device(browser);
  const member = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("owner"));
  const shared = await createCollection(owner.page, "Space to leave");
  const memberAccount = await signupAndSignIn(member.page, uniqueAccount("leaver"));
  const own = await createCollection(member.page, "Member's own space");
  await invite(owner.page, member.page, "Space to leave", "editor");

  await openAppSection(member.page, "Tasks");
  await showSpace(member.page, shared);
  const refusal = member.proxy.refuse(appends(shared), 503);
  await createTask(member.page, "Unsent in the left space", { offline: true });
  await expect.poll(() => pendingCount(member.page)).toBe(1);

  // The owner removes the member, which rotates the key without them.
  await syncNow(owner.page);
  await openAppSection(owner.page, "Spaces");
  await owner.page.locator("[data-space-id]").filter({ has: owner.page.getByText("Space to leave", { exact: true }) }).getByRole("link", { name: "Members and access" }).click();
  owner.page.once("dialog", (dialog) => void dialog.accept());
  await owner.page.getByText(memberAccount.username, { exact: false }).locator("..").getByRole("button", { name: "Remove access" }).click();
  await expect(owner.page.getByText(`${memberAccount.username} was removed and the space key was rotated.`)).toBeVisible();
  refusal.allow();

  await syncNow(member.page);
  await openAppSection(member.page, "Tasks");
  await showSpace(member.page, own);
  await createTask(member.page, "Sent in the member's own space");
  await syncNow(member.page);
  await expect(syncButton(member.page)).not.toContainText("Sync failed");
  expect(okAppends(member.proxy, own).length).toBe(1);
  expect(okAppends(member.proxy, shared)).toEqual([]);
});

test("an_edit_on_a_stuck_one_waits_and_an_independent_one_is_sent", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("stuck"));
  const spaceId = await createCollection(page, "Stuck space");
  await openAppSection(page, "Tasks");
  await createTask(page, "Stuck task");
  const stream = okAppends(proxy, spaceId)[0].envelope!.streamId;
  await createTask(page, "Independent task");

  // The server refuses the next edit of the first task: it is stuck.
  const ofStuck = (request: ProxiedRequest) => appends(spaceId)(request) && request.envelope?.streamId === stream;
  proxy.refuse(ofStuck, 422, "invalid_operation");
  await editTask(page, "Stuck task", "Stuck task, first edit");
  await expect.poll(() => proxy.seen(ofStuck).filter((request) => request.outcome === 422).length).toBe(1);

  // An edit made on top of the stuck one waits; an edit of another task is sent.
  await editTask(page, "Stuck task, first edit", "Stuck task, second edit");
  await editTask(page, "Independent task", "Independent task, edited");
  await syncNow(page);
  await expect.poll(() => okAppends(proxy, spaceId).filter((request) => request.envelope?.streamId !== stream).length).toBe(2);
  // The task's creation, then the refused edit; the edit on top of it was never sent.
  expect(proxy.seen(ofStuck).map((request) => request.outcome)).toEqual([200, 422]);
});

test("a_lost_answer_then_a_rotation_leaves_nothing_queued", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("lost"));
  const spaceId = await createCollection(page, "Lost answer space");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task before the loss");

  // The server stores the edit, and its answer never reaches the browser.
  proxy.loseAnswers(appends(spaceId));
  await editTask(page, "Task before the loss", "Edit whose answer was lost");
  await expect.poll(() => proxy.seen(appends(spaceId)).some((request) => request.outcome === "lost")).toBe(true);
  const lost = proxy.seen(appends(spaceId)).find((request) => request.outcome === "lost")!.envelope!.clientOpId;

  await rotate(page, "Lost answer space");
  await openAppSection(page, "Tasks");
  await expect(page.getByRole("heading", { name: "Edit whose answer was lost", exact: true })).toBeVisible();
  await syncNow(page);
  expect(await pendingCount(page)).toBe(0);
  // The edit stayed the one the server has: sent again at most as it was, with the
  // old key, which the server takes as a duplicate. The rotation queued nothing new.
  const sent = proxy.seen(appends(spaceId)).filter((request) => request.envelope?.clientOpId === lost);
  expect(sent.every((request) => request.envelope?.keyEpoch === 1)).toBe(true);
  expect(sent.slice(1).every((request) => request.outcome === 200)).toBe(true);
  const afterRotation = proxy.log.length;
  await syncNow(page);
  expect(proxy.log.slice(afterRotation).filter(appends(spaceId))).toEqual([]);
  expect(await pendingCount(page)).toBe(0);
  await expectEngineRequests(page, proxy, true);
});

test("an_unsent_edit_and_a_foreign_rotation_show_both_versions", async ({ browser }) => {
  const owner = await device(browser);
  const member = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("rotator"));
  const spaceId = await createCollection(owner.page, "Rotated space");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Shared task");
  await signupAndSignIn(member.page, uniqueAccount("editor"));
  await invite(owner.page, member.page, "Rotated space", "editor");
  await openAppSection(member.page, "Tasks");
  await expect(member.page.getByRole("heading", { name: "Shared task", exact: true })).toBeVisible();

  // The member's edit does not reach the server; the owner edits the same task and rotates.
  const refusal = member.proxy.refuse(appends(spaceId), 503);
  await editTask(member.page, "Shared task", "Member's version");
  await expect.poll(() => pendingCount(member.page)).toBe(1);
  await openAppSection(owner.page, "Tasks");
  await editTask(owner.page, "Shared task", "Owner's version");
  await rotate(owner.page, "Rotated space");
  refusal.allow();

  await syncNow(member.page);
  await syncNow(member.page);
  await openAppSection(member.page, "Tasks");
  await expect(member.page.getByRole("heading", { name: "Owner's version", exact: true })).toBeVisible();
  await expect(member.page.getByRole("heading", { name: "Member's version", exact: true })).toBeVisible();

  // Without the member's branch the owner's version stays, and the owner's next edits arrive.
  await deleteTask(member.page, "Member's version");
  await expect(member.page.getByRole("heading", { name: "Owner's version", exact: true })).toBeVisible();
  await openAppSection(owner.page, "Tasks");
  await editTask(owner.page, "Owner's version", "Owner's next edit");
  await syncNow(member.page);
  await expect(member.page.getByRole("heading", { name: "Owner's next edit", exact: true })).toBeVisible();
  await expectEngineRequests(member.page, member.proxy, true);
});

/**
 * In the pages of the context: fail the engine worker's `listItems` replies for a
 * while, or lose the next `upsertItem` reply after the worker has done the write.
 */
async function controlEngineReplies(context: BrowserContext): Promise<void> {
  await context.addInitScript(() => {
    const control = { failReadsUntil: 0, failedReads: 0, loseUpsertReplies: 0 };
    (window as unknown as { kamoriTest: typeof control }).kamoriTest = control;
    const lost = new Set<number>();
    const refusal = (id: number, message: string) => ({ type: "reply", id, ok: false, error: { code: "internal", message } });
    const add = Worker.prototype.addEventListener;
    Worker.prototype.addEventListener = function (this: Worker, type: string, listener: unknown, options?: unknown) {
      if (type !== "message" || typeof listener !== "function") return add.call(this, type, listener as EventListener, options as boolean);
      const wrapped = (event: MessageEvent) => {
        const data = event.data as { type?: string; id?: number };
        if (data?.type === "reply" && typeof data.id === "number" && lost.delete(data.id)) {
          listener.call(this, new MessageEvent("message", { data: refusal(data.id, "the acceptance test lost this answer") }));
          return;
        }
        listener.call(this, event);
      };
      return add.call(this, type, wrapped as EventListener, options as boolean);
    } as typeof Worker.prototype.addEventListener;
    const post = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (this: Worker, message: { type?: string; id?: number; method?: string }, ...rest: unknown[]) {
      if (message?.type === "call" && typeof message.id === "number") {
        const id = message.id;
        if (message.method === "listItems" && Date.now() < control.failReadsUntil) {
          control.failedReads += 1;
          setTimeout(() => this.dispatchEvent(new MessageEvent("message", { data: refusal(id, "the acceptance test failed this read") })), 0);
          return;
        }
        if (message.method === "upsertItem" && control.loseUpsertReplies > 0) {
          control.loseUpsertReplies -= 1;
          lost.add(id);
        }
      }
      return (post as (...args: unknown[]) => void).call(this, message, ...rest);
    } as typeof Worker.prototype.postMessage;
  });
}

type Control = { kamoriTest: { failReadsUntil: number; failedReads: number; loseUpsertReplies: number } };

// --- Fix round 1: the catalog the owner acts on, a start without it, and saves ---

test("trashing_a_space_does_not_fail_the_next_automatic_cycle", async ({ browser }) => {
  test.setTimeout(120_000);
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("autotrash"));
  const trashed = await createCollection(page, "Space trashed in one tab");
  const kept = await createCollection(page, "Space kept in one tab");
  await openAppSection(page, "Tasks");
  await showSpace(page, kept);
  await createTask(page, "Task in the kept space");

  await openAppSection(page, "Spaces");
  await page.locator("[data-space-id]").filter({ has: page.getByText("Space trashed in one tab", { exact: true }) }).getByRole("button", { name: "Delete" }).click();
  await page.getByRole("button", { name: "Move to Trash" }).click();
  await expect(page.getByText("Space moved to trash for 30 days.")).toBeVisible();
  const trashedAt = proxy.log.length;
  const startedAt = Date.now();
  // The trash starts a pass of its own, which reads the kept space too: sooner or
  // later than the notice shows, as the browser goes. Count only after it ends.
  await expect(syncButton(page)).toHaveAttribute("title", /^Synced/);
  const trashPassEnd = proxy.log.length;

  // No `syncNow`: the automatic cycle (every 30 s) runs at least once.
  await expect
    .poll(() => proxy.log.slice(trashPassEnd).filter(logReads(kept)).length, { timeout: 45_000, intervals: [1_000] })
    .toBeGreaterThan(0);
  await page.waitForTimeout(Math.max(0, 31_000 - (Date.now() - startedAt)));
  await expect(syncButton(page)).not.toContainText("Sync failed");
  // The engine forgot the trashed space's key with the catalog fetched again: it reads it no more.
  expect(proxy.log.slice(trashedAt).filter(logReads(trashed))).toEqual([]);
});

test("a_space_joined_in_another_tab_is_registered_by_the_owner", async ({ browser }) => {
  const owner = await device(browser);
  const member = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("sharer"));
  const shared = await createCollection(owner.page, "Space joined in a follower");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Task of the joined space");

  // The member's first tab owns the engine; the second tab joins the space.
  const account = await signupAndSignIn(member.page, uniqueAccount("joiner"));
  await openAppSection(member.page, "Tasks");
  const follower = await member.context.newPage();
  await signIn(follower, account);
  await invite(owner.page, follower, "Space joined in a follower", "editor");

  await openAppSection(follower, "Tasks");
  await showSpace(follower, shared);
  await expect(follower.getByRole("heading", { name: "Task of the joined space", exact: true })).toBeVisible();

  // Every tab has a worker; only the owner's has the lock and an engine. The owner
  // tab's worker read the joined space. The follower's worker, still waiting for the
  // lock, read nothing: the follower neither registered the key nor took the engine
  // over, so the owner never changed.
  const engineWorkers = (page: Page) => page.workers().filter((worker) => worker.url().includes("/_app/immutable/workers/"));
  const reads = async (page: Page) => {
    const workers = engineWorkers(page);
    expect(workers, "one engine worker per tab").toHaveLength(1);
    const names = await workers[0].evaluate(() => performance.getEntriesByType("resource").map((entry) => entry.name));
    return names.filter((name) => name.startsWith(`${apiOrigin}/operations`));
  };
  expect((await reads(member.page)).some((name) => name.startsWith(`${apiOrigin}/operations?space_id=${shared}`))).toBe(true);
  expect(await reads(follower)).toEqual([]);
});

test("cached_spaces_stay_usable_when_the_catalog_cannot_be_fetched", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("nocatalog"));
  const spaceId = await createCollection(page, "Space from the cache");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task from the cache");

  // The server's list of spaces does not answer after the reload.
  const refusal = proxy.refuse((request) => request.method === "GET" && request.path === "/spaces", 503);
  await page.reload();
  await signIn(page, account);
  await openAppSection(page, "Tasks");
  await expect(page.getByRole("heading", { name: "Task from the cache", exact: true })).toBeVisible();
  expect(proxy.seen((request) => request.path === "/spaces").some((request) => request.outcome === 503)).toBe(true);

  // A save is taken locally, and the engine sends it.
  await createTask(page, "Saved without the catalog");
  await expect.poll(() => okAppends(proxy, spaceId).length).toBe(2);
  refusal.allow();
  await syncNow(page);
  await expect(page.getByRole("heading", { name: "Saved without the catalog", exact: true })).toBeVisible();
});

test("a_save_whose_view_read_fails_succeeds_and_a_resubmit_repeats_it", async ({ browser }) => {
  test.setTimeout(120_000);
  const { context, page, proxy } = await device(browser);
  await controlEngineReplies(context);
  await signupAndSignIn(page, uniqueAccount("reread"));
  const spaceId = await createCollection(page, "Space of the failed read");
  await openAppSection(page, "Tasks");

  // The write succeeds and every read of the view fails for 2 s: the save has succeeded.
  await page.getByRole("button", { name: "New task", exact: true }).click();
  let editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill("Saved while the view failed");
  await page.evaluate(() => ((window as unknown as Control).kamoriTest.failReadsUntil = Date.now() + 2_000));
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor).toBeHidden();
  expect(await page.evaluate(() => (window as unknown as Control).kamoriTest.failedReads)).toBeGreaterThan(0);
  await page.waitForTimeout(2_000);
  // The next save reads the view again and shows both.
  await createTask(page, "Saved after the failed read");
  await expect(page.getByRole("heading", { name: "Saved while the view failed", exact: true })).toHaveCount(1);

  // The answer of a write is lost; the editor says so, and the submit again repeats it.
  await page.evaluate(() => ((window as unknown as Control).kamoriTest.loseUpsertReplies = 1));
  await page.getByRole("button", { name: "New task", exact: true }).click();
  editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill("Saved once");
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor.getByRole("alert")).toContainText("internal");
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor).toBeHidden();
  await syncNow(page);
  await expect(page.getByRole("heading", { name: "Saved once", exact: true })).toHaveCount(1);
  // Three tasks, each sent once.
  await expect.poll(() => new Set(okAppends(proxy, spaceId).map((request) => request.envelope?.clientOpId)).size).toBe(3);
  expect(okAppends(proxy, spaceId).length).toBe(3);
});

// --- Fix round 2: a follower without the catalog, saves that wait for nothing, a
// resubmit with other fields ---

test("a_follower_without_the_catalog_shows_the_cache_and_loads_the_catalog_when_it_returns", async ({ browser }) => {
  test.setTimeout(120_000);
  const { context, page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("followernocat"));
  await createCollection(page, "Space of the follower");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task of the follower");

  // The second tab opens while the server's list of spaces does not answer.
  const refusal = proxy.refuse((request) => request.method === "GET" && request.path === "/spaces", 503);
  const follower = await context.newPage();
  await signIn(follower, account);
  await openAppSection(follower, "Tasks");
  await expect(follower.getByRole("heading", { name: "Task of the follower", exact: true })).toBeVisible();

  // From the cache the space has no role: the owner's Delete waits for the catalog.
  await openAppSection(follower, "Spaces");
  const space = follower.locator("[data-space-id]").filter({ has: follower.getByText("Space of the follower", { exact: true }) });
  await expect(space).toBeVisible();
  await expect(space.getByRole("button", { name: "Delete" })).toHaveCount(0);

  // The list answers again: the follower loads it by itself, without a Sync.
  refusal.allow();
  await expect(space.getByRole("button", { name: "Delete" })).toBeVisible({ timeout: 45_000 });
});

test("a_space_created_in_the_owner_while_a_sync_hangs_takes_a_save_at_once", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("newhang"));
  const hanging = await createCollection(page, "Space whose sync hangs");
  const hold = proxy.hold(logReads(hanging));
  await syncButton(page).click();
  await expect.poll(() => hold.count).toBeGreaterThan(0);

  const created = await createCollection(page, "Space created during the hang");
  await openAppSection(page, "Tasks");
  await showSpace(page, created);
  expect(await timedCreate(page, "Saved into the new space")).toBeLessThan(1_000);
  expect(hold.count).toBeGreaterThan(0);

  hold.release();
  await syncNow(page);
  await expect.poll(() => okAppends(proxy, created).length).toBe(1);
});

test("a_follower_save_after_a_space_change_does_not_wait_for_a_hanging_sync", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("followerhang"));
  const existing = await createCollection(page, "Space the follower saves into");
  await openAppSection(page, "Tasks");

  const follower = await context.newPage();
  await signIn(follower, account);
  const hold = proxy.hold(logReads(existing));
  await syncButton(follower).click();
  await expect.poll(() => hold.count).toBeGreaterThan(0);

  // A change of spaces in the follower queues a catalog fetch behind its hanging sync.
  await createCollection(follower, "Space created in the follower");
  await openAppSection(follower, "Tasks");
  await showSpace(follower, existing);
  expect(await timedCreate(follower, "Saved by the follower")).toBeLessThan(1_000);
  expect(hold.count).toBeGreaterThan(0);

  hold.release();
  await syncNow(follower);
  await expect.poll(() => okAppends(proxy, existing).length).toBe(1);
});

test("a_resubmit_with_other_fields_keeps_the_latest_fields_in_one_item", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  await controlEngineReplies(context);
  await signupAndSignIn(page, uniqueAccount("refields"));
  const spaceId = await createCollection(page, "Space of the changed resubmit");
  await openAppSection(page, "Tasks");

  // The first write lands but its answer is lost; the user changes the title and submits again.
  await page.evaluate(() => ((window as unknown as Control).kamoriTest.loseUpsertReplies = 1));
  await page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill("Title before the lost answer");
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor.getByRole("alert")).toContainText("internal");
  await editor.getByRole("textbox", { name: "Title" }).fill("Title after the lost answer");
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor).toBeHidden();

  await syncNow(page);
  await expect(page.getByRole("heading", { name: "Title after the lost answer", exact: true })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Title before the lost answer", exact: true })).toHaveCount(0);
  await expect(page.locator("article")).toHaveCount(1);
  // Two versions of one item: the first write and the edit on top of it.
  await expect.poll(() => okAppends(proxy, spaceId).length).toBe(2);
});

// --- Fix round 3: an automatic cycle during a join ---

test("a_space_joined_while_an_automatic_cycle_runs_takes_a_save_at_once", async ({ browser }) => {
  test.setTimeout(150_000);
  const sharer = await device(browser);
  await signupAndSignIn(sharer.page, uniqueAccount("joinsharer"));
  const shared = await createCollection(sharer.page, "Space joined during a cycle");
  await openAppSection(sharer.page, "Spaces");
  await sharer.page
    .locator("[data-space-id]")
    .filter({ has: sharer.page.getByText("Space joined during a cycle", { exact: true }) })
    .getByRole("link", { name: "Members and access" })
    .click();
  await sharer.page.getByLabel("Invite role").selectOption("editor");
  await sharer.page.getByRole("button", { name: "Generate Invite Code" }).click();
  await expect(sharer.page.getByText("Invite code generated.")).toBeVisible();
  const code = (await sharer.page.getByText(inviteCodePattern, { exact: true }).textContent())?.trim() ?? "";

  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("joincycle"));
  const own = await createCollection(page, "Space the member had");
  await syncNow(page);

  // The automatic cycle runs 30 s after the last one ends: the next read of the
  // member's own log after this sync is one, and the following one comes 30 s later.
  const settledAt = proxy.log.length;
  await expect
    .poll(() => proxy.log.slice(settledAt).filter(logReads(own)).length, { timeout: 45_000, intervals: [500] })
    .toBeGreaterThan(0);
  const cycledAt = Date.now();
  // From now on the member's own sync hangs.
  const syncHold = proxy.hold(logReads(own));
  await page.waitForTimeout(Math.max(0, 22_000 - (Date.now() - cycledAt)));

  // The join waits on its device key package (for less than the 20 s request timeout)
  // while the next cycle starts.
  const joinHold = proxy.hold((request) => request.method === "POST" && request.path === `/spaces/${shared}/device-key-packages`);
  await openAppSection(page, "Spaces");
  await page.getByRole("link", { name: "Redeem invite code" }).click();
  await page.getByPlaceholder("ABCD-EFGH-JKLM-NPQR").fill(code);
  await page.getByRole("button", { name: "Redeem Code" }).click();
  await expect.poll(() => joinHold.count).toBeGreaterThan(0);
  const joinedAt = proxy.log.length;
  // On the catalog it holds, the cycle goes straight to the sync, which hangs; on a
  // catalog fetched again, the fetch starts (and waits on the same device key package).
  await expect
    .poll(() => syncHold.count > 0 || proxy.log.slice(joinedAt).some((request) => request.method === "GET" && request.path === "/spaces"), {
      timeout: 15_000,
      intervals: [250],
    })
    .toBe(true);
  joinHold.release();
  await expect(page.getByText(/Invite redeemed for space/)).toBeVisible({ timeout: 15_000 });
  await expect.poll(() => syncHold.count).toBeGreaterThan(0);
  await openAppSection(page, "Tasks");
  await showSpace(page, shared);
  // The owner registered the joined key at once, and the cycle did not take it back.
  expect(await timedCreate(page, "Saved into the joined space")).toBeLessThan(1_000);
  expect(syncHold.count).toBeGreaterThan(0);

  syncHold.release();
  await syncNow(page);
  await expect.poll(() => okAppends(proxy, shared).length).toBe(1);
});

// --- Task 7b: the engine's files on deletion, and the vault's upgrade ---

/** The account's hash, as `cryptoVault.accountScope` makes it: the engine's directory is `kamori-web/<scope>`. */
function accountScope(cloudBaseUrl: string, username: string): string {
  const base = new URL(cloudBaseUrl).toString().replace(/\/$/, "");
  return createHash("sha256")
    .update(Buffer.concat([
      Buffer.from("kamori.web-vault.account-scope.v1\0"),
      Buffer.from(JSON.stringify([base, username.trim().toLowerCase()])),
    ]))
    .digest("hex");
}

/** The files under `kamori-web/<scope>` in the origin's private file system, or null without that directory. */
function engineFiles(page: Page, scope: string): Promise<string[] | null> {
  return page.evaluate(async (scope) => {
    type Directory = FileSystemDirectoryHandle & { entries(): AsyncIterable<[string, FileSystemHandle]> };
    const list = async (directory: Directory, prefix: string): Promise<string[]> => {
      const names: string[] = [];
      for await (const [name, handle] of directory.entries()) {
        if (handle.kind === "directory") names.push(...(await list(handle as Directory, `${prefix}${name}/`)));
        else names.push(`${prefix}${name}`);
      }
      return names;
    };
    try {
      const root = await navigator.storage.getDirectory();
      const engine = await (await root.getDirectoryHandle("kamori-web")).getDirectoryHandle(scope);
      return await list(engine as Directory, "");
    } catch (error) {
      if ((error as DOMException).name === "NotFoundError") return null;
      throw error;
    }
  }, scope);
}

/** Puts an empty file at `path` in the origin's private file system. */
function seedFile(page: Page, path: string): Promise<void> {
  return page.evaluate(async (path) => {
    const parts = path.split("/");
    const name = parts.pop()!;
    let directory = await navigator.storage.getDirectory();
    for (const part of parts) directory = await directory.getDirectoryHandle(part, { create: true });
    await directory.getFileHandle(name, { create: true });
  }, path);
}

/** Deletes the signed-in account through Settings → Account. */
async function deleteAccount(page: Page, account: AcceptanceAccount): Promise<void> {
  await page.getByRole("link", { name: "Settings", exact: true }).filter({ visible: true }).click();
  await page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Account", exact: true }).click();
  const danger = page.locator("div").filter({ has: page.getByRole("button", { name: "Permanently delete account" }) }).last();
  await danger.getByPlaceholder("Current password").fill(account.password);
  await danger.getByPlaceholder(`Type DELETE ${account.username}`).fill(`DELETE ${account.username}`);
  await danger.getByRole("button", { name: "Permanently delete account" }).click();
}

/** The scopes whose engine files a failed removal left for the next start. */
const pendingRemovals = (page: Page) =>
  page.evaluate(() => localStorage.getItem("kamori-web-engine:pending-removals"));

test("deleting_local_data_removes_the_engine_files", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("deletelocal"));
  await createCollection(page, "Space to delete");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task to delete");
  const scope = accountScope(apiOrigin, account.username);
  // The first tab owns the engine and keeps its cache open in OPFS.
  await expect.poll(async () => (await engineFiles(page, scope))?.length ?? 0).toBeGreaterThan(0);

  // The account is deleted in a second tab, which does not own the engine.
  const other = await context.newPage();
  await signIn(other, account);
  await deleteAccount(other, account);
  await expect(other.getByText("Account and local encrypted browser data deleted.")).toBeVisible({ timeout: 30_000 });

  // Every generation of the account's engine is gone, from either tab's view.
  expect(await engineFiles(other, scope)).toBeNull();
  expect(await engineFiles(page, scope)).toBeNull();
});

test("the_owner_tab_deletes_every_generation_of_its_account_and_nothing_else", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("deleteowner"));
  await createCollection(page, "Space of the owner");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task of the owner");
  const scope = accountScope(apiOrigin, account.username);
  const otherScope = accountScope(apiOrigin, `${account.username}_other`);
  await expect.poll(async () => (await engineFiles(page, scope))?.length ?? 0).toBeGreaterThan(0);
  // A generation set aside earlier, and another account's engine.
  await seedFile(page, `kamori-web/${scope}/1/x`);
  await seedFile(page, `kamori-web/${otherScope}/x`);

  // This tab owns the engine and deletes the account itself.
  await deleteAccount(page, account);
  await expect(page.getByText("Account and local encrypted browser data deleted.")).toBeVisible({ timeout: 30_000 });

  expect(await engineFiles(page, scope)).toBeNull();
  expect(await engineFiles(page, otherScope)).toEqual(["x"]);
  expect(await pendingRemovals(page)).toBeNull();
});

test("a_failed_local_removal_signs_out_and_a_later_start_removes_the_files", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("deleteheld"));
  await createCollection(page, "Space of held files");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task of held files");
  const scope = accountScope(apiOrigin, account.username);
  await expect.poll(async () => (await engineFiles(page, scope))?.length ?? 0).toBeGreaterThan(0);

  // Another page of this browser holds a file in the account's directory open, and
  // waits for the account's engine lock, which it then never lets go.
  const holder = await context.newPage();
  await holder.goto("/site.webmanifest");
  await holder.evaluate((scope) => new Promise<void>((resolve, reject) => {
    const code = `
      onmessage = async ({ data: scope }) => {
        try {
          const root = await navigator.storage.getDirectory();
          const directory = await (await root.getDirectoryHandle("kamori-web")).getDirectoryHandle(scope);
          const file = await directory.getFileHandle("held", { create: true });
          self.handle = await file.createSyncAccessHandle();
          navigator.locks.request("kamori-web-engine:" + scope, () => new Promise(() => {}));
          postMessage("held");
        } catch (error) {
          postMessage(String(error));
        }
      };`;
    const worker = new Worker(URL.createObjectURL(new Blob([code], { type: "text/javascript" })));
    (globalThis as { holder?: Worker }).holder = worker;
    worker.onmessage = ({ data }) => (data === "held" ? resolve() : reject(new Error(data)));
    worker.postMessage(scope);
  }), scope);

  await deleteAccount(page, account);
  // The server deleted the account: the page says so, says what stayed, and signs out.
  await expect(page.getByText(/^Account deleted\. Local browser data could not be removed: .+ Kamori will try again the next time it starts\.$/))
    .toBeVisible({ timeout: 45_000 });
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);
  expect(await engineFiles(page, scope)).not.toBeNull();
  expect(JSON.parse((await pendingRemovals(page)) ?? "[]")).toEqual([scope]);

  // The other page goes; the next start of the app removes what was left.
  await holder.close();
  await page.goto("/app");
  await expect.poll(() => engineFiles(page, scope), { timeout: 30_000 }).toBeNull();
  await expect.poll(() => pendingRemovals(page)).toBeNull();
});

/** Sets the pending removals as an earlier failed deletion would have left them. */
const setPendingRemovals = (page: Page, scopes: string[]) =>
  page.evaluate((scopes) => localStorage.setItem("kamori-web-engine:pending-removals", JSON.stringify(scopes)), scopes);

test("signing_in_again_keeps_the_files_of_a_scope_left_pending", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("pendingagain"));
  await createCollection(page, "Space signed in again");
  const scope = accountScope(apiOrigin, account.username);
  await expect.poll(async () => (await engineFiles(page, scope))?.length ?? 0).toBeGreaterThan(0);

  // An earlier deletion of this username left its files pending; the username is
  // signed in again (as after registering it anew).
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);
  await setPendingRemovals(page, [scope]);
  await seedFile(page, `kamori-web/${scope}/marker`);
  await signIn(page, account);
  await expect.poll(() => pendingRemovals(page)).toBeNull();

  // The next start removes nothing of that account.
  await page.reload();
  await signIn(page, account);
  await expect(syncButton(page)).toHaveAttribute("title", /^Synced/);
  expect(await engineFiles(page, scope)).toContain("marker");
  await openAppSection(page, "Spaces");
  await expect(page.getByText("Space signed in again").first()).toBeVisible();
});

test("a_pending_scope_whose_lock_another_tab_holds_is_skipped_at_once_and_stays_pending", async ({ browser }) => {
  const { context, page } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("pendingheld"));
  const left = "d".repeat(64);
  await seedFile(page, `kamori-web/${left}/x`);
  await setPendingRemovals(page, [left]);

  // Another tab holds that account's engine lock, as a running engine does.
  const holder = await context.newPage();
  await holder.goto("/site.webmanifest");
  await holder.evaluate((left) => new Promise<void>((resolve) => {
    void navigator.locks.request(`kamori-web-engine:${left}`, () => {
      resolve();
      return new Promise(() => {});
    });
  }), left);

  // The app starts, and its engine syncs, without waiting for that lock.
  await page.reload();
  const started = Date.now();
  await signIn(page, account);
  await expect(syncButton(page)).toHaveAttribute("title", /^Synced/);
  expect(Date.now() - started).toBeLessThan(8_000);
  // Well past any wait for the lock, that account's files and record are as they were.
  await page.waitForTimeout(11_000);
  expect(await engineFiles(page, left)).toEqual(["x"]);
  expect(JSON.parse((await pendingRemovals(page)) ?? "[]")).toEqual([left]);

  // Once that tab has gone, the next start removes them.
  await holder.close();
  await page.reload();
  await expect.poll(() => engineFiles(page, left), { timeout: 30_000 }).toBeNull();
  await expect.poll(() => pendingRemovals(page)).toBeNull();
});

/** Opens the vault in `page` as a tab of another version would, at `version`, with `stores`. */
function openVaultAt(page: Page, version: number, stores: string[], seed: Record<string, string> = {}): Promise<void> {
  return page.evaluate(([version, stores, seed]) => new Promise<void>((resolve, reject) => {
    const request = indexedDB.open("kamori-web-vault", version);
    request.onupgradeneeded = () => {
      for (const name of stores) {
        if (!request.result.objectStoreNames.contains(name)) request.result.createObjectStore(name);
      }
    };
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      const database = request.result;
      const names = Object.keys(seed);
      if (names.length === 0) {
        (globalThis as { oldVault?: IDBDatabase }).oldVault = database;
        resolve();
        return;
      }
      const transaction = database.transaction(names, "readwrite");
      for (const name of names) transaction.objectStore(name).put({ seeded: name }, seed[name]);
      transaction.oncomplete = () => {
        (globalThis as { oldVault?: IDBDatabase }).oldVault = database;
        resolve();
      };
      transaction.onerror = () => reject(transaction.error);
    };
  }), [version, stores, seed] as const);
}

test("a_blocked_upgrade_waits_and_asks_to_reload_the_old_tab", async ({ browser }) => {
  // The account comes from another browser, so that nothing opens this one's vault first.
  const elsewhere = await device(browser);
  const account = await signup(elsewhere.page, uniqueAccount("oldtab"));
  const { context, page } = await device(browser);

  // A tab of the previous version: it holds the vault open at version 7, with the
  // stores of the TypeScript engine and a record in each, and does not let go when asked.
  const old = await context.newPage();
  await old.goto("/site.webmanifest");
  const v7 = ["devices", "space-keys", "outbox", "local-unlock", "pim-state", "quarantine", "meta"];
  await openVaultAt(old, 7, v7, Object.fromEntries(v7.map((name) => [name, `seeded:${name}`])));

  // The sign-in in this version upgrades the vault; the old tab blocks it, so the
  // sign-in waits, and the page says to reload that tab.
  await page.goto("/app/sign-in");
  const surface = page.getByRole("region", { name: "Sign in" });
  await surface.getByPlaceholder("Username").fill(account.username);
  await surface.getByPlaceholder("Password", { exact: true }).fill(account.password);
  await surface.getByRole("button", { name: "Sign in", exact: true }).click();
  const notice = page.getByText("Kamori is open in another tab with an older version. Reload that tab to continue.");
  await expect(notice).toBeVisible();
  await page.waitForTimeout(1_000);
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);

  // The old tab reloads: the upgrade goes on, the sign-in ends, and the notice goes.
  await old.reload();
  await expect(page.getByRole("button", { name: "Log out" })).toBeVisible();
  await expect(notice).toBeHidden();
  const vault = await page.evaluate(() => new Promise<{ version: number; stores: Record<string, unknown> }>((resolve, reject) => {
    const request = indexedDB.open("kamori-web-vault");
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      const database = request.result;
      const names = Array.from(database.objectStoreNames).sort();
      const stores: Record<string, unknown> = {};
      const transaction = database.transaction(names, "readonly");
      for (const name of names) {
        const read = transaction.objectStore(name).get(`seeded:${name}`);
        read.onsuccess = () => { stores[name] = read.result; };
      }
      transaction.oncomplete = () => {
        database.close();
        resolve({ version: database.version, stores });
      };
    };
  }));
  // The engine's stores are gone; a record in each kept store is as it was.
  expect(vault).toEqual({
    version: 8,
    stores: {
      "devices": { seeded: "devices" },
      "local-unlock": { seeded: "local-unlock" },
      "space-keys": { seeded: "space-keys" },
    },
  });
});

test("this_version_asks_to_reload_when_a_newer_one_upgrades_the_vault", async ({ browser }) => {
  const { context, page } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("newertab"));
  const spaceId = await createCollection(page, "Space before the upgrade");
  // The sync the new space started has ended, and its toast is gone: no pass of
  // this tab is reading the vault while the newer tab upgrades it.
  await expect(spaceState(page, spaceId)).toContainText("Synced");
  await expect(syncButton(page)).toHaveAttribute("title", /^Synced/);
  await expect(page.getByText('Space "Space before the upgrade" created.')).toBeHidden();

  // A tab of a newer version upgrades the vault.
  const newer = await context.newPage();
  await newer.goto("/site.webmanifest");
  await openVaultAt(newer, 9, ["devices", "space-keys", "local-unlock"]);
  await newer.evaluate(() => (globalThis as { oldVault?: IDBDatabase }).oldVault?.close());

  // The next time this tab needs its vault (the catalog reads the space keys), it
  // says that it must reload.
  const reload = page.getByText("Kamori was updated in another tab. Reload this page.");
  await syncButton(page).click();
  await expect(reload).toBeVisible();
  // The notice comes early in the pass, a "Sync failed: …" one would come at its end:
  // once the pass has ended with the reload as its failure, the notice is still the
  // only one, and no space says that its key could not be read.
  await expect(syncButton(page)).toHaveAttribute("title", /^Kamori was updated in another tab/);
  await expect(reload).toHaveCount(1);
  await expect(spaceState(page, spaceId)).not.toContainText("could not be read");
});

// --- Task 8: key rotation and a member's removal from the core's snapshots ---

/** Opens the members page of `spaceName`. */
async function openMembers(page: Page, spaceName: string): Promise<void> {
  await openAppSection(page, "Spaces");
  await page
    .locator("[data-space-id]")
    .filter({ has: page.getByText(spaceName, { exact: true }) })
    .getByRole("link", { name: /^(Members and access|Участники и доступ)$/ })
    .click();
}

/**
 * How long a member who has just joined may take to show up on the owner's open
 * members page: one 30 s cycle of its reads, and 15 s for the read and the page.
 */
const MEMBER_CYCLE_MS = 45_000;

/** The owner removes `username` from the space whose members page is open, and confirms. */
async function removeMember(owner: Page, username: string): Promise<void> {
  owner.once("dialog", (dialog) => void dialog.accept());
  await owner.getByText(username, { exact: false }).locator("..").getByRole("button", { name: "Remove access" }).click();
}

test("a_suspended_member_is_marked_and_can_be_removed", async ({ browser }) => {
  test.setTimeout(120_000);
  const owner = await device(browser);
  const member = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("suspendowner"));
  const spaceId = await createCollection(owner.page, "Space with a suspended member");
  const memberAccount = await signupAndSignIn(member.page, uniqueAccount("suspendmember"));
  await invite(owner.page, member.page, "Space with a suspended member", "editor");
  // The member shows up on the owner's open panel by itself, without a press on Sync:
  // the panel reads its list when it opens and on every cycle (`MEMBER_CYCLE_MS`).
  await openMembers(owner.page, "Space with a suspended member");
  const row = owner.page.getByText(memberAccount.username, { exact: false }).locator("..");
  await expect(row.getByRole("button", { name: "Remove access" })).toBeVisible({ timeout: MEMBER_CYCLE_MS });
  await expect(row.getByText("suspended", { exact: true })).toHaveCount(0);

  // The operator suspends the member; the owner's next catalog marks them.
  suspendAccount(memberAccount.username);
  await syncNow(owner.page);
  await openMembers(owner.page, "Space with a suspended member");
  await expect(row.getByText("suspended", { exact: true })).toBeVisible({ timeout: 30_000 });

  // The owner removes them all the same, and the key is rotated without them.
  await removeMember(owner.page, memberAccount.username);
  await expect(owner.page.getByText(`${memberAccount.username} was removed and the space key was rotated.`)).toBeVisible({ timeout: 30_000 });
  await expect(owner.page.getByRole("button", { name: "Remove access" })).toHaveCount(0);
  const revokes = owner.proxy.seen((request) => rotations(spaceId)(request) && /\/revoke$/.test(request.path));
  expect(revokes.map((request) => request.outcome)).toEqual([200]);
});

/** Switches the app's language with the switch in its header. */
async function chooseLanguage(page: Page, language: "EN" | "RU"): Promise<void> {
  await page.getByRole("group", { name: "Language / Язык" }).filter({ visible: true }).getByRole("link", { name: language, exact: true }).click();
}

const heading = (page: Page, title: string) => page.getByRole("heading", { name: title, exact: true });

/**
 * The invite button in either language: since Task 9 its label follows a language
 * switch at once, and the Task 8 tests switch back and forth.
 */
const generateButton = (page: Page) => page.getByRole("button", { name: /^(Generate Invite Code|Создать код приглашения)$/ });

/** The streams of the first `count` accepted appends into the space, once they are sent. */
async function streamsOf(proxy: ApiProxy, spaceId: string, count: number): Promise<string[]> {
  await expect.poll(() => okAppends(proxy, spaceId).length).toBeGreaterThanOrEqual(count);
  return okAppends(proxy, spaceId).slice(0, count).map((request) => request.envelope!.streamId);
}

/** Appends of one item's stream. */
const appendsOf = (spaceId: string, streamId: string) => (request: ProxiedRequest) =>
  appends(spaceId)(request) && request.envelope?.streamId === streamId;

const UNSENT_EN = "Some edits in this space have not been sent yet. Sync and try again.";
const UNSENT_RU = "Некоторые правки в этом пространстве ещё не отправлены. Синхронизируйте и повторите попытку.";

test("rotation_does_not_erase_confirmed_versions", async ({ browser }) => {
  test.setTimeout(150_000);
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("versions"));
  const spaceId = await createCollection(first.page, "Space of two versions");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Original title");
  await createTask(first.page, "Confirmed task");
  const [, confirmed] = await streamsOf(first.proxy, spaceId, 2);

  // Two browsers of the account edit the same version of a task; the server takes both.
  const second = await device(browser);
  await signIn(second.page, account);
  await openAppSection(second.page, "Tasks");
  await expect(heading(second.page, "Original title")).toBeVisible();
  const queued = second.proxy.refuse(appends(spaceId), 503);
  await editTask(second.page, "Original title", "Version from the second browser");
  await editTask(first.page, "Original title", "Version from the first browser");
  queued.allow();
  await syncNow(second.page);
  await expect.poll(() => okAppends(second.proxy, spaceId).length).toBe(1);
  await syncNow(first.page);
  await expect(heading(first.page, "Version from the first browser")).toBeVisible();
  await expect(heading(first.page, "Version from the second browser")).toBeVisible();

  // An edit the server refuses is never confirmed: it stays on this device only.
  first.proxy.refuse(appendsOf(spaceId, confirmed), 422, "invalid_operation");
  await editTask(first.page, "Confirmed task", "Edit the server refused");
  await expect.poll(() => first.proxy.seen(appendsOf(spaceId, confirmed)).map((request) => request.outcome)).toEqual([200, 422]);

  // A member joins through the rotation: they read the space from its snapshots only.
  const member = await device(browser);
  await signupAndSignIn(member.page, uniqueAccount("versionjoiner"));
  await invite(first.page, member.page, "Space of two versions", "editor");
  expect(first.proxy.seen(rotations(spaceId)).map((request) => request.outcome)).toEqual([200]);
  expect(member.proxy.seen(logReads()).some((request) => /since=0(&|$)/.test(request.path))).toBe(false);
  await openAppSection(member.page, "Tasks");
  await expect(heading(member.page, "Version from the first browser")).toBeVisible();
  await expect(heading(member.page, "Version from the second browser")).toBeVisible();
  await expect(heading(member.page, "Confirmed task")).toBeVisible();
  await expect(heading(member.page, "Edit the server refused")).toHaveCount(0);

  // The owner's devices keep both versions, and the first keeps its refused edit.
  await openAppSection(first.page, "Tasks");
  await expect(heading(first.page, "Version from the first browser")).toBeVisible();
  await expect(heading(first.page, "Version from the second browser")).toBeVisible();
  await expect(heading(first.page, "Edit the server refused")).toBeVisible();
  await syncNow(second.page);
  await expect(heading(second.page, "Version from the first browser")).toBeVisible();
  await expect(heading(second.page, "Version from the second browser")).toBeVisible();
  await expectEngineRequests(member.page, member.proxy);
});

test("rotation_with_a_quarantined_stream_is_accepted", async ({ browser }) => {
  test.setTimeout(120_000);
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("quarantine"));
  const spaceId = await createCollection(first.page, "Space with a partial item");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Fully known task");
  await createTask(first.page, "Partly known task");
  await editTask(first.page, "Partly known task", "Partly known task, edited");
  const [fully, partly] = await streamsOf(first.proxy, spaceId, 2);
  const creation = okAppends(first.proxy, spaceId)[1].envelope!.clientOpId;

  // A second browser of the account never receives the partial item's creation, so
  // its edit cannot be applied there and is quarantined. Every page it reads is
  // decoded and encoded again by the proxy.
  const second = await device(browser);
  second.proxy.dropOperations((operation) => operation.clientOpId === creation);
  await signIn(second.page, account);
  await openAppSection(second.page, "Tasks");
  await expect(heading(second.page, "Fully known task")).toBeVisible();
  await expect(heading(second.page, "Partly known task, edited")).toHaveCount(0);
  expect(second.proxy.seen(logReads(spaceId)).flatMap((request) => request.dropped ?? [])).toContain(creation);

  // That browser rotates the key: the item it knows in part is named, not snapshotted.
  await rotate(second.page, "Space with a partial item");
  const [rotation] = second.proxy.seen(rotations(spaceId));
  expect(rotation.outcome).toBe(200);
  expect(rotation.rotation?.quarantinedStreams).toEqual([partly]);
  expect(rotation.rotation?.snapshotStreams).toEqual([fully]);

  // The browser that knows the item in full still shows it.
  await syncNow(first.page);
  await openAppSection(first.page, "Tasks");
  await expect(heading(first.page, "Partly known task, edited")).toBeVisible();
  await expect(heading(first.page, "Fully known task")).toBeVisible();
});

test("owner_with_a_stuck_edit_can_remove_a_member", async ({ browser }) => {
  const owner = await device(browser);
  const member = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("stuckowner"));
  const spaceId = await createCollection(owner.page, "Space with a stuck edit");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Task that gets stuck");
  const [stuck] = await streamsOf(owner.proxy, spaceId, 1);
  const memberAccount = await signupAndSignIn(member.page, uniqueAccount("removed"));
  await invite(owner.page, member.page, "Space with a stuck edit", "editor");

  // The server refuses the owner's edit; an edit made on top of it waits with it.
  owner.proxy.refuse(appendsOf(spaceId, stuck), 422, "invalid_operation");
  await openAppSection(owner.page, "Tasks");
  await editTask(owner.page, "Task that gets stuck", "Stuck edit");
  await expect.poll(() => owner.proxy.seen(appendsOf(spaceId, stuck)).map((request) => request.outcome)).toEqual([200, 422]);
  await editTask(owner.page, "Stuck edit", "Edit on the stuck edit");
  await syncNow(owner.page);
  // Held edits are not unsent edits: nothing waits for its turn.
  expect(await pendingCount(owner.page)).toBe(0);

  await openMembers(owner.page, "Space with a stuck edit");
  await removeMember(owner.page, memberAccount.username);
  await expect(owner.page.getByText(`${memberAccount.username} was removed and the space key was rotated.`)).toBeVisible();
  const revoke = owner.proxy.seen(rotations(spaceId)).at(-1)!;
  expect(revoke.path).toMatch(/\/revoke$/);
  expect(revoke.outcome).toBe(200);
  expect(revoke.rotation?.snapshotStreams).toEqual([stuck]);

  // The stuck edits are still there, and none of them was sent again.
  await openAppSection(owner.page, "Tasks");
  await expect(heading(owner.page, "Edit on the stuck edit")).toBeVisible();
  await syncNow(owner.page);
  expect(owner.proxy.seen(appendsOf(spaceId, stuck)).map((request) => request.outcome)).toEqual([200, 422]);
});

test("invite_with_a_held_edit_works", async ({ browser }) => {
  test.setTimeout(150_000);
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("heldinvite"));
  const spaceId = await createCollection(first.page, "Space with held edits");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Task waiting for keys");
  await createTask(first.page, "Task with a refused edit");
  const [waiting, refused] = await streamsOf(first.proxy, spaceId, 2);

  // The server refuses one edit for its role: blocked.
  first.proxy.refuse(appendsOf(spaceId, refused), 403, "forbidden");
  await editTask(first.page, "Task with a refused edit", "Edit refused as forbidden");
  await expect.poll(() => first.proxy.seen(appendsOf(spaceId, refused)).map((request) => request.outcome)).toEqual([200, 403]);

  // Another edit is not sent before a second browser of the account rotates the key:
  // the server then refuses its old key, and the edit waits for keys.
  const queued = first.proxy.refuse(appendsOf(spaceId, waiting), 503);
  await editTask(first.page, "Task waiting for keys", "Edit made with the old key");
  await expect.poll(() => pendingCount(first.page)).toBe(1);
  const second = await device(browser);
  await signIn(second.page, account);
  await rotate(second.page, "Space with held edits");
  queued.allow();
  await syncNow(first.page);
  await expect
    .poll(() => first.proxy.seen(appendsOf(spaceId, waiting)).filter((request) => request.outcome !== 503).map((request) => request.outcome))
    .toEqual([200, 409]);
  expect(await pendingCount(first.page)).toBe(0);

  // With one edit blocked and one waiting for keys, the first browser invites a member.
  const member = await device(browser);
  await signupAndSignIn(member.page, uniqueAccount("heldjoiner"));
  await invite(first.page, member.page, "Space with held edits", "editor");
  expect(first.proxy.seen(rotations(spaceId)).map((request) => request.outcome)).toEqual([200]);
  await openAppSection(member.page, "Tasks");
  await expect(heading(member.page, "Task waiting for keys")).toBeVisible();
  await expect(heading(member.page, "Task with a refused edit")).toBeVisible();
  await expect(heading(member.page, "Edit made with the old key")).toHaveCount(0);
  await expect(heading(member.page, "Edit refused as forbidden")).toHaveCount(0);

  // The held edits stay on the first browser.
  await openAppSection(first.page, "Tasks");
  await expect(heading(first.page, "Edit made with the old key")).toBeVisible();
  await expect(heading(first.page, "Edit refused as forbidden")).toBeVisible();
});

test("rotation_refuses_while_own_edits_are_unsent", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("unsent"));
  const spaceId = await createCollection(page, "Space with an unsent edit");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task before the unsent edit");

  // The server does not take the edit now: it waits to be sent.
  const refusal = proxy.refuse(appends(spaceId), 503);
  await editTask(page, "Task before the unsent edit", "Unsent edit");
  await expect.poll(() => pendingCount(page)).toBe(1);

  await openMembers(page, "Space with an unsent edit");
  await generateButton(page).click();
  await expect(page.getByText(`Invite generation failed: ${UNSENT_EN}`)).toBeVisible();

  // The notice follows the language at once; the button is found in either language.
  await chooseLanguage(page, "RU");
  await generateButton(page).click();
  await expect(page.getByText(`Не удалось создать приглашение: ${UNSENT_RU}`)).toBeVisible();
  expect(proxy.seen(rotations(spaceId))).toEqual([]);

  // Once the edit is sent, the same invite goes through.
  refusal.allow();
  await chooseLanguage(page, "EN");
  await syncNow(page);
  await expect.poll(() => pendingCount(page)).toBe(0);
  await openMembers(page, "Space with an unsent edit");
  await generateButton(page).click();
  await expect(page.getByText("Invite code generated.")).toBeVisible();
  expect(proxy.seen(rotations(spaceId)).map((request) => request.outcome)).toEqual([200]);
});

/**
 * In the pages of `page`, not in their workers: holds the page's own requests for a
 * space's devices while `holdDevices` is on. The rotation asks for them after its
 * sync; the engine asks for them from its worker during every sync.
 */
async function controlDeviceRequests(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const control = { held: 0, holding: false, open: () => {}, gate: Promise.resolve() };
    (window as unknown as { kamoriDevices: typeof control }).kamoriDevices = control;
    const original = window.fetch.bind(window);
    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input), location.href);
      if (control.holding && /^\/spaces\/[^/]+\/devices$/.test(url.pathname)) {
        control.held += 1;
        await control.gate;
      }
      return original(input, init);
    };
  });
}

type Devices = { kamoriDevices: { held: number; holding: boolean; open: () => void; gate: Promise<void> } };

test("an_edit_saved_while_a_rotation_prepares_stops_it", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  await controlDeviceRequests(page);
  const account = await signupAndSignIn(page, uniqueAccount("raced"));
  const spaceId = await createCollection(page, "Space edited during a rotation");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task edited during the rotation");
  const other = await context.newPage();
  await signIn(other, account);
  await openAppSection(other, "Tasks");

  // The rotation's request for the space's devices waits; it comes after the sync.
  await page.evaluate(() => {
    const control = (window as unknown as Devices).kamoriDevices;
    control.gate = new Promise<void>((resolve) => (control.open = resolve));
    control.holding = true;
  });
  await openMembers(page, "Space edited during a rotation");
  await generateButton(page).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as Devices).kamoriDevices.held)).toBe(1);

  // Meanwhile the other tab saves an edit, which the server does not take yet.
  const refusal = proxy.refuse(appends(spaceId), 503);
  await editTask(other, "Task edited during the rotation", "Saved during the rotation");
  await expect.poll(() => proxy.seen(appends(spaceId)).some((request) => request.outcome === 503)).toBe(true);
  await page.evaluate(() => {
    const control = (window as unknown as Devices).kamoriDevices;
    control.holding = false;
    control.open();
  });

  // The rotation sees the edit before it reads the cache: it would be stuck under the old key.
  await expect(page.getByText(`Invite generation failed: ${UNSENT_EN}`)).toBeVisible();
  expect(proxy.seen(rotations(spaceId))).toEqual([]);

  refusal.allow();
  await syncNow(page);
  await expect.poll(() => pendingCount(page)).toBe(0);
  await generateButton(page).click();
  await expect(page.getByText("Invite code generated.")).toBeVisible();
  expect(proxy.seen(rotations(spaceId)).map((request) => request.outcome)).toEqual([200]);
});

// --- Task 8, fix round 1: a refused sync, and an edit that lands after the server rotates ---

const SYNC_REQUIRED_EN = "A complete sync is required before key rotation.";
const SYNC_REQUIRED_RU = "Перед сменой ключа нужна полная синхронизация.";
const WAITING_EN = "An edit made during the key change is waiting for the new keys. It stays on this device and has not been sent.";
const WAITING_RU = "Правка, сделанная во время смены ключей, ждёт новых ключей. Она сохранена на этом устройстве и пока не отправлена.";

test("rotation_refuses_without_a_complete_sync", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("nosync"));
  const spaceId = await createCollection(page, "Space whose log does not answer");
  await openAppSection(page, "Tasks");
  await createTask(page, "Task before the refused sync");

  // The space's log does not answer: nothing is unsent, but the space was not synced.
  const refusal = proxy.refuse(logReads(spaceId), 503);
  await openMembers(page, "Space whose log does not answer");
  await generateButton(page).click();
  await expect(page.getByText(`Invite generation failed: ${SYNC_REQUIRED_EN}`)).toBeVisible();
  await chooseLanguage(page, "RU");
  await generateButton(page).click();
  await expect(page.getByText(`Не удалось создать приглашение: ${SYNC_REQUIRED_RU}`)).toBeVisible();
  expect(proxy.seen(rotations(spaceId))).toEqual([]);

  refusal.allow();
  await chooseLanguage(page, "EN");
  await generateButton(page).click();
  await expect(page.getByText("Invite code generated.")).toBeVisible();
  expect(proxy.seen(rotations(spaceId)).map((request) => request.outcome)).toEqual([200]);
});

for (const language of ["EN", "RU"] as const) {
  test(`an_edit_saved_while_the_server_rotates_is_reported_as_waiting_for_keys (${language})`, async ({ browser }) => {
    const { context, page, proxy } = await device(browser);
    const account = await signupAndSignIn(page, uniqueAccount("lateedit"));
    const spaceId = await createCollection(page, "Space edited while it rotates");
    await openAppSection(page, "Tasks");
    await createTask(page, "Task edited while the key changes");
    const [stream] = await streamsOf(proxy, spaceId, 1);
    const other = await context.newPage();
    await signIn(other, account);
    await openAppSection(other, "Tasks");

    // The rotation has passed its checks and waits for the server.
    const rotation = proxy.hold(rotations(spaceId));
    await openMembers(page, "Space edited while it rotates");
    if (language === "RU") await chooseLanguage(page, "RU");
    await generateButton(page).click();
    await expect.poll(() => rotation.count).toBe(1);

    // The other tab saves an edit; it reaches the server only after the server rotated.
    const append = proxy.hold(appendsOf(spaceId, stream));
    await editTask(other, "Task edited while the key changes", "Edit made while the key changes");
    await expect.poll(() => append.count).toBe(1);
    rotation.release();
    await expect.poll(() => proxy.seen(rotations(spaceId)).map((request) => request.outcome)).toEqual([200]);
    append.release();

    // The server refuses its old key, so the edit waits for keys; the owner tab says so once.
    await expect(page.getByText(language === "RU" ? "Код приглашения создан." : "Invite code generated.")).toBeVisible();
    // The refresh that gives the rotation a fresh token replaces the session, and with
    // it the token the engine holds; the page tells the engine the new one at once, so
    // its next request carries it and no 401 comes.
    const outcomes = () => proxy.seen(appendsOf(spaceId, stream)).map((request) => request.outcome);
    await expect.poll(outcomes).toEqual([200, 409]);
    const notice = page.getByText(language === "RU" ? WAITING_RU : WAITING_EN, { exact: true });
    await expect(notice).toHaveCount(1);
    expect(await pendingCount(page)).toBe(0);
    // It stays, unlike a passing notice (gone after at most 7 s).
    await page.waitForTimeout(8_000);
    await expect(notice).toHaveCount(1);
  });
}

// --- Task 9: the state of every space, the edits that are stuck, and the storage ---

/** The state of one space on the Spaces page, as the page shows it. */
const spaceState = (page: Page, spaceId: string) => page.locator(`[data-space-state="${spaceId}"]`);
/** One edit that is not being sent, by the title it gives its item. */
const heldEdit = (page: Page, title: string) =>
  page.locator("[data-held-edit]").filter({ has: page.getByText(title, { exact: true }) });
const deleteDialog = (page: Page) => page.getByRole("dialog", { name: /^(Delete this edit\?|Удалить правку\?)$/ });

test("space_states_show_each_reason", async ({ browser }) => {
  test.setTimeout(180_000);
  const owner = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("states"));
  const synced = await createCollection(owner.page, "Synced space");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Task in the synced space");
  const unsent = await createCollection(owner.page, "Space with an unsent edit");
  await openAppSection(owner.page, "Tasks");
  await owner.page.getByRole("combobox", { name: "Space" }).selectOption(unsent);
  await createTask(owner.page, "Task edited offline");
  const silent = await createCollection(owner.page, "Space whose server does not answer");
  const busy = await createCollection(owner.page, "Space whose server asks to wait");

  // A reader's space says so.
  const reader = await device(browser);
  await signupAndSignIn(reader.page, uniqueAccount("statereader"));
  await invite(owner.page, reader.page, "Synced space", "reader");
  await openAppSection(reader.page, "Spaces");
  await expect(spaceState(reader.page, synced)).toContainText("Read only");
  await expect(spaceState(reader.page, synced)).toContainText("Synced");

  // One edit is not taken, one log does not answer.
  owner.proxy.refuse(appends(unsent), 503);
  await openAppSection(owner.page, "Tasks");
  await owner.page.getByRole("combobox", { name: "Space" }).selectOption(unsent);
  await editTask(owner.page, "Task edited offline", "Unsent edit");
  owner.proxy.refuse(logReads(silent), 503);
  await syncNow(owner.page);

  await openAppSection(owner.page, "Spaces");
  await expect(spaceState(owner.page, synced)).toContainText("Synced");
  await expect(spaceState(owner.page, synced)).not.toContainText("Read only");
  await expect(spaceState(owner.page, unsent)).toContainText("Not sent: 1");
  await expect(spaceState(owner.page, silent)).toContainText("Stopped: The server is not responding");

  // The same states follow a switch of the language at once, without a reload.
  await chooseLanguage(owner.page, "RU");
  await expect(spaceState(owner.page, synced)).toContainText("Синхронизировано");
  // The workspace's own labels follow too.
  await expect(owner.page.getByRole("button", { name: "Создать пространство", exact: true })).toBeVisible();
  await expect(spaceState(owner.page, unsent)).toContainText("Не отправлено: 1");
  await expect(spaceState(owner.page, silent)).toContainText("Остановлено: Сервер не отвечает");
  // No code is shown raw.
  await expect(spaceState(owner.page, silent)).not.toContainText("unavailable");
  await chooseLanguage(reader.page, "RU");
  await expect(spaceState(reader.page, synced)).toContainText("Только чтение");
  await expect(spaceState(reader.page, synced)).toContainText("Синхронизировано");

  // A server that asks to wait stops the pass: the spaces after it wait too.
  await chooseLanguage(owner.page, "EN");
  owner.proxy.refuse(logReads(busy), 429, "rate_limited");
  await syncNow(owner.page);
  await openAppSection(owner.page, "Spaces");
  await expect(spaceState(owner.page, busy)).toContainText("Stopped: The server asks to wait");
  await chooseLanguage(owner.page, "RU");
  await expect(spaceState(owner.page, busy)).toContainText("Остановлено: Сервер просит подождать");
  await expect(spaceState(owner.page, busy)).not.toContainText("rate_limited");
});

test("waiting_for_keys_has_no_delete", async ({ browser }) => {
  test.setTimeout(150_000);
  const first = await device(browser);
  const account = await signupAndSignIn(first.page, uniqueAccount("nodelete"));
  const spaceId = await createCollection(first.page, "Space with an edit waiting for keys");
  await openAppSection(first.page, "Tasks");
  await createTask(first.page, "Task waiting for keys");
  await createTask(first.page, "Task with a refused edit");
  const [waiting, refused] = await streamsOf(first.proxy, spaceId, 2);

  first.proxy.refuse(appendsOf(spaceId, refused), 403, "forbidden");
  await editTask(first.page, "Task with a refused edit", "Edit refused as forbidden");
  await expect.poll(() => first.proxy.seen(appendsOf(spaceId, refused)).map((request) => request.outcome)).toEqual([200, 403]);

  // An edit not sent before another browser of the account rotates the key waits for keys.
  const queued = first.proxy.refuse(appendsOf(spaceId, waiting), 503);
  await editTask(first.page, "Task waiting for keys", "Edit made with the old key");
  await expect.poll(() => pendingCount(first.page)).toBe(1);
  const second = await device(browser);
  await signIn(second.page, account);
  await rotate(second.page, "Space with an edit waiting for keys");
  queued.allow();
  await syncNow(first.page);
  await expect
    .poll(() => first.proxy.seen(appendsOf(spaceId, waiting)).filter((request) => request.outcome !== 503).map((request) => request.outcome))
    .toEqual([200, 409]);

  // The space says how many wait for keys: such an edit is not silent.
  await openAppSection(first.page, "Spaces");
  await expect(spaceState(first.page, spaceId)).toContainText("Waiting for new keys: 1");
  await expect(spaceState(first.page, spaceId)).toContainText("Blocked: 1");

  // The edit that waits for keys has no way to be deleted, nor sent again by hand.
  const waitingEdit = heldEdit(first.page, "Edit made with the old key");
  await expect(waitingEdit).toContainText("The keys of the space changed before this edit was sent. It stays on this device.");
  await expect(waitingEdit.getByRole("button")).toHaveCount(0);
  // The refused one has both, with the server's reason in words.
  const refusedEdit = heldEdit(first.page, "Edit refused as forbidden");
  await expect(refusedEdit).toContainText("You are not allowed to change this space");
  await expect(refusedEdit.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(refusedEdit.getByRole("button", { name: "Delete edit", exact: true })).toBeVisible();

  await chooseLanguage(first.page, "RU");
  await expect(spaceState(first.page, spaceId)).toContainText("Ждут новых ключей: 1");
  await expect(waitingEdit).toContainText("Ключи пространства сменились, пока правка не была отправлена. Она остаётся на этом устройстве.");
  await expect(waitingEdit.getByRole("button")).toHaveCount(0);
  await expect(refusedEdit.getByRole("button", { name: "Удалить правку", exact: true })).toBeVisible();
});

/** A task whose edit the server refuses (422), with an edit made on top of it. */
async function stuckChain(
  page: Page,
  proxy: ApiProxy,
  prefix: string,
): Promise<{ account: AcceptanceAccount; spaceId: string; stream: string }> {
  const account = await signupAndSignIn(page, uniqueAccount(prefix));
  const spaceId = await createCollection(page, "Space with a stuck chain");
  await openAppSection(page, "Tasks");
  await createTask(page, "Confirmed task");
  const [stream] = await streamsOf(proxy, spaceId, 1);
  proxy.refuse(appendsOf(spaceId, stream), 422, "invalid_operation");
  await editTask(page, "Confirmed task", "Stuck edit");
  await expect.poll(() => proxy.seen(appendsOf(spaceId, stream)).map((request) => request.outcome)).toEqual([200, 422]);
  await editTask(page, "Stuck edit", "Edit on the stuck edit");
  return { account, spaceId, stream };
}

test("delete_asks_with_the_dependants_count", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const { spaceId, stream } = await stuckChain(page, proxy, "dependants");

  await openAppSection(page, "Spaces");
  const stuck = heldEdit(page, "Stuck edit");
  await expect(stuck).toBeVisible();
  // Only the first refused edit is listed; the one on top of it goes with it.
  await expect(page.locator("[data-held-edit]")).toHaveCount(1);
  await expect(spaceState(page, spaceId)).toContainText("Blocked: 2");

  // "Retry" sends it again at once; the server refuses it again, and it stays.
  await stuck.getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => proxy.seen(appendsOf(spaceId, stream)).map((request) => request.outcome)).toEqual([200, 422, 422]);
  await expect(stuck).toBeVisible();
  await expect(spaceState(page, spaceId)).toContainText("Blocked: 2");

  // Cancelling keeps the edit.
  await stuck.getByRole("button", { name: "Delete edit", exact: true }).click();
  const dialog = deleteDialog(page);
  await expect(dialog).toContainText("One more edit made from it will be deleted too.");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(stuck).toBeVisible();

  // Confirming deletes it and the edit made from it: the confirmed version is back.
  await stuck.getByRole("button", { name: "Delete edit", exact: true }).click();
  await expect(dialog).toContainText("One more edit made from it will be deleted too.");
  await dialog.getByRole("button", { name: "Delete edit", exact: true }).click();
  await expect(page.locator("[data-held-edit]")).toHaveCount(0);
  await expect(spaceState(page, spaceId)).toContainText("Synced");
  await openAppSection(page, "Tasks");
  await expect(heading(page, "Confirmed task")).toBeVisible();
  await expect(heading(page, "Edit on the stuck edit")).toHaveCount(0);
  // Nothing was sent again after the deletion.
  await syncNow(page);
  expect(proxy.seen(appendsOf(spaceId, stream)).map((request) => request.outcome)).toEqual([200, 422, 422]);
});

test("changed_chain_asks_again", async ({ browser }) => {
  const { context, page, proxy } = await device(browser);
  const { account, spaceId, stream } = await stuckChain(page, proxy, "changedchain");

  await openAppSection(page, "Spaces");
  const stuck = heldEdit(page, "Stuck edit");
  await stuck.getByRole("button", { name: "Delete edit", exact: true }).click();
  const dialog = deleteDialog(page);
  await expect(dialog).toContainText("One more edit made from it will be deleted too.");

  // Meanwhile another tab of the account makes one more edit on top of the chain.
  const other = await context.newPage();
  await signIn(other, account);
  await openAppSection(other, "Tasks");
  await editTask(other, "Edit on the stuck edit", "Second edit on the stuck edit");
  await expect(spaceState(page, spaceId)).toContainText("Blocked: 3");
  // The open confirmation still names what the user saw.
  await expect(dialog).toContainText("One more edit made from it will be deleted too.");

  // The engine deletes nothing and the confirmation asks again with the new count.
  await dialog.getByRole("button", { name: "Delete edit", exact: true }).click();
  await expect(dialog).toContainText("The edit changed while you were deciding. Check what will be deleted and confirm again.");
  await expect(dialog).toContainText("2 more edits made from it will be deleted too.");
  await openAppSection(other, "Tasks");
  await expect(heading(other, "Second edit on the stuck edit")).toBeVisible();

  await dialog.getByRole("button", { name: "Delete edit", exact: true }).click();
  await expect(page.locator("[data-held-edit]")).toHaveCount(0);
  await expect(heading(other, "Confirmed task")).toBeVisible();
  await expect(heading(other, "Second edit on the stuck edit")).toHaveCount(0);
  expect(proxy.seen(appendsOf(spaceId, stream)).map((request) => request.outcome)).toEqual([200, 422]);
});

const PERSIST_DENIED_EN = "This browser may delete Kamori data on this device when it runs short of space. Edits not yet sent to the server could be lost.";
const PERSIST_DENIED_RU = "Браузер может удалить данные Kamori на этом устройстве, когда ему не хватит места. Правки, ещё не отправленные на сервер, могут потеряться.";

/** The browser answers `persist()` (and `persisted()`) with `granted`. */
const answerPersist = (context: BrowserContext, granted: boolean) =>
  context.addInitScript((value) => {
    const answer = async () => value;
    Object.defineProperty(StorageManager.prototype, "persist", { configurable: true, value: answer });
    Object.defineProperty(StorageManager.prototype, "persisted", { configurable: true, value: answer });
  }, granted);

test("persist_denied_shows_the_warning", async ({ browser }) => {
  const denied = await device(browser);
  await answerPersist(denied.context, false);
  await signupAndSignIn(denied.page, uniqueAccount("persistdenied"));
  // Before anything is saved, the user is warned, in the page's language.
  const warning = denied.page.getByText(PERSIST_DENIED_EN, { exact: true });
  await expect(warning).toBeVisible();
  await chooseLanguage(denied.page, "RU");
  await expect(denied.page.getByText(PERSIST_DENIED_RU, { exact: true })).toBeVisible();
  await chooseLanguage(denied.page, "EN");
  await expect(warning).toBeVisible();
  // A save does not make the data safe: the warning stays, until the user hides it.
  await createCollection(denied.page, "Space after the warning");
  await openAppSection(denied.page, "Tasks");
  await expect(warning).toBeVisible();
  await createTask(denied.page, "First saved task");
  await expect(warning).toBeVisible();
  await denied.page.getByRole("button", { name: "Hide this warning", exact: true }).click();
  await expect(warning).toHaveCount(0);

  // A browser that keeps the data says nothing.
  const granted = await device(browser);
  await answerPersist(granted.context, true);
  await signupAndSignIn(granted.page, uniqueAccount("persistgranted"));
  await expect(granted.page.getByRole("heading", { name: /Create your first space|Loading your spaces/ })).toBeVisible();
  await expect(granted.page.getByText(PERSIST_DENIED_EN, { exact: true })).toHaveCount(0);
});

test("a_refusal_after_a_save_still_shows_the_warning", async ({ browser }) => {
  // The browser answers `persist()` only later (Firefox asks the user first).
  const late = await device(browser);
  await late.context.addInitScript(() => {
    const waiting: ((granted: boolean) => void)[] = [];
    (window as unknown as { answerPersist: (granted: boolean) => void }).answerPersist = (granted) => {
      for (const answer of waiting.splice(0)) answer(granted);
    };
    Object.defineProperty(StorageManager.prototype, "persisted", { configurable: true, value: async () => false });
    Object.defineProperty(StorageManager.prototype, "persist", {
      configurable: true,
      value: () => new Promise<boolean>((resolve) => waiting.push(resolve)),
    });
  });
  await signupAndSignIn(late.page, uniqueAccount("persistlate"));
  await createCollection(late.page, "Space saved before the answer");
  await openAppSection(late.page, "Tasks");
  await createTask(late.page, "Saved before the browser answered");
  const warning = late.page.getByText(PERSIST_DENIED_EN, { exact: true });
  await expect(warning).toHaveCount(0);
  // The refusal comes after the save: the user is told all the same.
  await late.page.evaluate(() => (window as unknown as { answerPersist: (granted: boolean) => void }).answerPersist(false));
  await expect(warning).toBeVisible();
});

const STORAGE_UNAVAILABLE_EN = "This browser window cannot keep Kamori data, as in a private window. Kamori does not work without it here: open Kamori in a normal window.";
const STORAGE_UNAVAILABLE_RU = "Это окно браузера не может хранить данные Kamori — как приватное окно. Без этого Kamori здесь не работает: откройте Kamori в обычном окне.";

test("storage_unavailable_shows_the_message_and_no_data_screen", async ({ browser }) => {
  // A browser without a private file system: the engine's worker gets no OPFS. (A real
  // private WebKit window fails differently inside the engine, with the same code; the
  // engine stand covers it.) Served by the page's own origin, so `route` sees it.
  const proxy = await ApiProxy.start();
  proxies.push(proxy);
  const context = await browser.newContext({ baseURL: webUrl, proxy: { server: proxy.server }, serviceWorkers: "block" });
  contexts.push(context);
  let stubbed = 0;
  await context.route(/\/_app\/immutable\/workers\/worker-[^/]+\.js$/, async (route) => {
    const response = await route.fetch();
    const headers = { ...response.headers() };
    delete headers["content-encoding"];
    delete headers["content-length"];
    stubbed += 1;
    await route.fulfill({
      status: response.status(),
      headers,
      body: `delete StorageManager.prototype.getDirectory;\n${await response.text()}`,
    });
  });
  const page = await context.newPage();
  await signupAndSignIn(page, uniqueAccount("nostorage"));
  // The app starts the engine's worker after the sign-in shows, so its script may still
  // be on its way through the route above: wait for it rather than read the count once.
  await expect.poll(() => stubbed).toBeGreaterThan(0);

  const message = page.getByText(STORAGE_UNAVAILABLE_EN, { exact: true });
  await expect(message).toBeVisible();
  await chooseLanguage(page, "RU");
  await expect(page.getByText(STORAGE_UNAVAILABLE_RU, { exact: true })).toBeVisible();
  await chooseLanguage(page, "EN");

  // No data screen: nothing to create, edit or list, so nothing is kept in memory.
  for (const section of ["Today", "Tasks", "Spaces", "Trash"] as const) {
    await openAppSection(page, section);
    await expect(message).toBeVisible();
    await expect(page.getByRole("button", { name: "New task", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create Space", exact: true })).toHaveCount(0);
    await expect(page.locator("[data-space-id]")).toHaveCount(0);
    await expect(page.getByRole("heading", { name: /Create your first space|Loading your spaces/ })).toHaveCount(0);
  }
  // The engine never wrote anything to the server for this account.
  expect(proxy.seen(appends())).toEqual([]);
});

test("a_busy_storage_keeps_the_editor_and_the_next_save_succeeds", async ({ browser }) => {
  // The engine has served this page; then one save meets storage that another worker
  // still holds (`storage_unavailable`), and the next one is served again.
  const { context, page } = await device(browser);
  await context.route(/\/_app\/immutable\/workers\/worker-[^/]+\.js$/, async (route) => {
    const response = await route.fetch();
    const headers = { ...response.headers() };
    delete headers["content-encoding"];
    delete headers["content-length"];
    const refuseOnce = `(() => {
      const add = self.addEventListener.bind(self);
      self.refuseSaves = 0;
      self.addEventListener = (type, listener, ...rest) => add(type, type !== "message" ? listener : (event) => {
        const call = event.data;
        if (call && call.type === "call" && call.method === "upsertItem" && self.refuseSaves > 0) {
          self.refuseSaves -= 1;
          self.postMessage({ type: "reply", id: call.id, ok: false,
            error: { code: "storage_unavailable", message: "another worker still holds the files" } });
          return;
        }
        listener(event);
      }, ...rest);
    })();\n`;
    await route.fulfill({ status: response.status(), headers, body: refuseOnce + (await response.text()) });
  });
  await signupAndSignIn(page, uniqueAccount("busystorage"));
  await createCollection(page, "Space with busy storage");
  await openAppSection(page, "Tasks");
  await createTask(page, "Saved before the storage was busy");

  const worker = page.workers().find((candidate) => candidate.url().includes("/_app/immutable/workers/"));
  expect(worker, "the engine worker runs").toBeTruthy();
  await worker!.evaluate(() => ((self as unknown as { refuseSaves: number }).refuseSaves = 1));
  await page.getByRole("button", { name: "New task", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "New task" });
  await editor.getByRole("textbox", { name: "Title" }).fill("Typed while the storage was busy");
  await editor.getByRole("button", { name: "Save task" }).click();

  // An ordinary error: the editor stays open with what the user typed, and says why.
  await expect(editor.getByText("Kamori's data is busy in another tab. Try again in a moment.", { exact: true })).toBeVisible();
  await expect(editor.getByRole("textbox", { name: "Title" })).toHaveValue("Typed while the storage was busy");
  await expect(page.getByText(STORAGE_UNAVAILABLE_EN, { exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Saved before the storage was busy", exact: true })).toBeVisible();

  // The next save is served.
  await editor.getByRole("button", { name: "Save task" }).click();
  await expect(editor).toBeHidden();
  await expect(page.getByRole("heading", { name: "Typed while the storage was busy", exact: true })).toBeVisible();
});

test("a_wrong_invite_code_is_said_in_words", async ({ browser }) => {
  // The server's refusal is English and names no language; the page says it by its code.
  const { page } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("wrongcode"));
  await openAppSection(page, "Spaces");
  await page.getByRole("link", { name: "Redeem invite code" }).click();
  await page.getByPlaceholder("ABCD-EFGH-JKLM-NPQR").fill("ABCD-EFGH-JKLM-NPQR");
  await page.getByRole("button", { name: "Redeem Code" }).click();
  await expect(page.getByText("Invite redemption failed: The invite code is invalid or has expired.", { exact: true })).toBeVisible();
  await expect(page.getByText(/invite code is invalid or expired/)).toHaveCount(0);
  await chooseLanguage(page, "RU");
  await page.getByRole("button", { name: /^(Redeem Code|Принять код)$/ }).click();
  await expect(page.getByText("Не удалось принять приглашение: Код приглашения неверен или истёк.", { exact: true })).toBeVisible();
});

test("the_owner_redeeming_their_own_invite_is_told_they_own_the_space", async ({ browser }) => {
  // The server refuses with `conflict` only for the owner (`AlreadyOwner`); "sync and try again" would be wrong.
  const { page } = await device(browser);
  await signupAndSignIn(page, uniqueAccount("ownredeem"));
  await createCollection(page, "Space the owner invites to");
  await openMembers(page, "Space the owner invites to");
  await generateButton(page).click();
  await expect(page.getByText("Invite code generated.")).toBeVisible();
  const code = (await page.getByText(inviteCodePattern, { exact: true }).textContent())?.trim() ?? "";
  await openAppSection(page, "Spaces");
  await page.getByRole("link", { name: "Redeem invite code" }).click();
  await page.getByPlaceholder("ABCD-EFGH-JKLM-NPQR").fill(code);
  await page.getByRole("button", { name: "Redeem Code" }).click();
  await expect(
    page.getByText("Invite redemption failed: You are the owner of this space. Its invite codes are for other people.", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText(/Sync and try again/)).toHaveCount(0);
  await chooseLanguage(page, "RU");
  await page.getByRole("button", { name: /^(Redeem Code|Принять код)$/ }).click();
  await expect(
    page.getByText("Не удалось принять приглашение: Вы владелец этого пространства. Его коды приглашения — для других людей.", { exact: true }),
  ).toBeVisible();
});

// --- Task 13: key rotation on clients ---

test("a_rotation_whose_answer_is_lost_is_retried_and_succeeds", async ({ browser }) => {
  test.setTimeout(60_000);
  const owner = await device(browser);
  await signupAndSignIn(owner.page, uniqueAccount("lostanswer"));
  const spaceId = await createCollection(owner.page, "Space whose rotation answer is lost");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Task carried by the rotation");
  await streamsOf(owner.proxy, spaceId, 1);

  // The API takes the rotation, and the browser sees the connection fail.
  owner.proxy.loseAnswers(rotations(spaceId), 1);
  await openMembers(owner.page, "Space whose rotation answer is lost");
  await owner.page.getByRole("button", { name: "Generate Invite Code" }).click();
  // The same body goes out again at least 5 s later, and the server answers it.
  await expect(owner.page.getByText("Invite code generated.")).toBeVisible({ timeout: 30_000 });
  await expect(owner.page.getByText(inviteCodePattern, { exact: true })).toBeVisible();
  const sent = owner.proxy.seen(rotations(spaceId));
  expect(sent.map((request) => request.outcome)).toEqual(["lost", 200]);
  // One rotation: the same epoch, base and items both times.
  expect(sent[1].rotation).toEqual(sent[0].rotation);
  expect(sent[0].rotation?.newKeyEpoch).toBe(2);
});

test("a_removal_without_room_for_snapshots_removes_the_member_and_deletes_nothing", async ({ browser }) => {
  test.setTimeout(150_000);
  const owner = await device(browser);
  const member = await device(browser);
  const ownerAccount = await signupAndSignIn(owner.page, uniqueAccount("roomlessowner"));
  const spaceId = await createCollection(owner.page, "Space without room");
  await openAppSection(owner.page, "Tasks");
  await createTask(owner.page, "Task kept by the owner");
  const [stream] = await streamsOf(owner.proxy, spaceId, 1);
  const memberAccount = await signupAndSignIn(member.page, uniqueAccount("roomlessmember"));
  await invite(owner.page, member.page, "Space without room", "editor");

  // The server has no room for the removal's snapshots; without them it takes it.
  const revokes = (request: ProxiedRequest) => rotations(spaceId)(request) && /\/revoke$/.test(request.path);
  owner.proxy.refuse((request) => revokes(request) && (request.rotation?.snapshotStreams.length ?? 0) > 0, 429, "removal_too_large");
  await openMembers(owner.page, "Space without room");
  // The member shows up on the open panel by itself, within one cycle (`MEMBER_CYCLE_MS`).
  await expect(
    owner.page.getByText(memberAccount.username, { exact: false }).locator("..").getByRole("button", { name: "Remove access" }),
  ).toBeVisible({ timeout: MEMBER_CYCLE_MS });
  await removeMember(owner.page, memberAccount.username);
  await expect(owner.page.getByText(`${memberAccount.username} was removed and the space key was rotated.`)).toBeVisible({ timeout: 30_000 });
  const sent = owner.proxy.seen(revokes);
  expect(sent.map((request) => request.outcome)).toEqual([429, 200]);
  expect(sent[0].rotation?.snapshotStreams).toEqual([stream]);
  expect(sent[1].rotation?.snapshotStreams).toEqual([]);
  expect(sent[1].rotation?.quarantinedStreams).toEqual([stream]);
  expect(sent[1].rotation?.newKeyEpoch).toBe(sent[0].rotation?.newKeyEpoch);
  // The member is gone from the list of members.
  await expect(owner.page.getByRole("button", { name: "Remove access" })).toHaveCount(0);

  // The device that was online through it reads and edits its items, and says why.
  const notice = (page: Page) => page.locator(`[data-space-id="${spaceId}"]`).getByTestId("space-unsnapshotted");
  await syncNow(owner.page);
  await openAppSection(owner.page, "Spaces");
  await expect(notice(owner.page)).toContainText("nothing was deleted");
  await openAppSection(owner.page, "Tasks");
  await editTask(owner.page, "Task kept by the owner", "Task edited after the removal");
  await syncNow(owner.page);
  expect(await pendingCount(owner.page)).toBe(0);

  // A device that starts after it shows the notice, and the first device keeps everything.
  const later = await device(browser);
  await signIn(later.page, ownerAccount);
  await syncNow(later.page);
  await openAppSection(later.page, "Spaces");
  await expect(notice(later.page)).toContainText("nothing was deleted");
  await syncNow(owner.page);
  await openAppSection(owner.page, "Tasks");
  await expect(heading(owner.page, "Task edited after the removal")).toBeVisible();
});

// --- Task 17: edits left under a previous API address (W27) ---

test("edits_left_under_a_previous_api_are_reported", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("previousapi"));
  const spaceId = await createCollection(page, "Space of two addresses");
  await openAppSection(page, "Tasks");
  const markKey = (address: string) => `kamori-web-engine:unsent:${accountScope(address, account.username)}`;
  const mark = (address: string) => page.evaluate((key) => localStorage.getItem(key), markKey(address));
  const named = (address: string) => page.getByText(`This browser still has edits of this account that were not sent to the server ${address}.`);

  // The server does not take the edit now: it waits in the outbox, and the tab that
  // owns the engine marks the account's scope with the API address, nothing more.
  const refusal = proxy.refuse(appends(spaceId), 503);
  await createTask(page, "Unsent under this address", { offline: true });
  await expect.poll(() => pendingCount(page)).toBe(1);
  await expect.poll(() => mark(apiOrigin)).toBe(JSON.stringify({ origin: apiOrigin }));

  // Before this build, the browser used another API address, which this build
  // cannot reach (and its policies do not name), and an edit of this account waited
  // for it there: the owner tab of the time left its mark as above, which alone
  // keeps that address. Nothing here asks the old address for anything.
  const oldApi = "https://api.old-kamori.example";
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);
  // Off the app, so that no page of it writes its state over this one.
  await page.goto("/site.webmanifest");
  await page.evaluate(({ cloudBaseUrl, key, value }) => {
    localStorage.setItem("kamori.web-frontend.app-state.v1", JSON.stringify({ cloudBaseUrl }));
    localStorage.setItem(key, value);
  }, { cloudBaseUrl: oldApi, key: markKey(oldApi), value: JSON.stringify({ origin: oldApi }) });

  // The page takes the build's address and at the sign-in names the old one, from
  // the mark. The current address is not named, though its own edit is unsent too:
  // its engine sends that one.
  await page.goto("/app/sign-in");
  await signIn(page, account);
  expect(await page.evaluate(() => localStorage.getItem("kamori.web-frontend.app-state.v1"))).toBe(JSON.stringify({ cloudBaseUrl: apiOrigin }));
  await expect(named(oldApi)).toBeVisible();
  await expect(named(apiOrigin)).toHaveCount(0);

  // The edit under the current address goes out, and its mark goes. The old
  // address's edits stay where they are, and so do their mark and its notice.
  refusal.allow();
  await syncButton(page).click();
  await expect(page.getByText(/Sync completed:/)).toBeVisible();
  await expect.poll(() => pendingCount(page)).toBe(0);
  await expect.poll(() => mark(apiOrigin)).toBeNull();
  expect(await mark(oldApi)).toBe(JSON.stringify({ origin: oldApi }));
  await expect(named(oldApi)).toBeVisible();

  // The notice speaks of this account only: a log out takes it away, for whoever
  // signs in next in this tab.
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);
  await expect(named(oldApi)).toHaveCount(0);

  // The next sign-in of the account, after a reload, names it again.
  await page.reload();
  await signIn(page, account);
  await expect(named(oldApi)).toBeVisible();
});

test("a_persistent_notice_never_covers_the_header", async ({ browser }) => {
  const { page, proxy } = await device(browser);
  const account = await signupAndSignIn(page, uniqueAccount("headernotice"));
  const spaceId = await createCollection(page, "Space under a notice");
  await openAppSection(page, "Tasks");
  const markKey = (address: string) => `kamori-web-engine:unsent:${accountScope(address, account.username)}`;
  // A persistent notice (W27): an edit of this account waits for an old API address.
  const refusal = proxy.refuse(appends(spaceId), 503);
  await createTask(page, "Unsent under this address", { offline: true });
  await expect.poll(() => pendingCount(page)).toBe(1);
  const oldApi = "https://api.old-kamori.example";
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Log out" })).toHaveCount(0);
  await page.goto("/site.webmanifest");
  await page.evaluate(({ cloudBaseUrl, key, value }) => {
    localStorage.setItem("kamori.web-frontend.app-state.v1", JSON.stringify({ cloudBaseUrl }));
    localStorage.setItem(key, value);
  }, { cloudBaseUrl: oldApi, key: markKey(oldApi), value: JSON.stringify({ origin: oldApi }) });
  await page.goto("/app/sign-in");
  await signIn(page, account);
  const notice = page.getByText(`This browser still has edits of this account that were not sent to the server ${oldApi}.`);
  await expect(notice).toBeVisible();

  // At a wide and at a narrow width, the notice starts below the header and the
  // header's controls take a click.
  const language = page.getByRole("group", { name: "Language / Язык" }).getByRole("link", { name: "EN", exact: true });
  for (const viewport of [{ width: 1280, height: 800 }, { width: 390, height: 800 }]) {
    await page.setViewportSize(viewport);
    await expect(notice).toBeVisible();
    for (const control of [syncButton(page), language]) {
      await control.click({ trial: true });
      await control.click();
      await expect(notice).toBeVisible();
    }
    const header = await page.locator("header").first().boundingBox();
    const box = await notice.boundingBox();
    expect(header).not.toBeNull();
    expect(box!.y).toBeGreaterThanOrEqual(header!.y + header!.height);
  }
  refusal.allow();
});
