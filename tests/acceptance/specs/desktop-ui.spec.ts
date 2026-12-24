import { expect, test, type Page } from "@playwright/test";
import { readFileSync, readdirSync, mkdtempSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { uiHost } from "./uiHost";
let host: Awaited<ReturnType<typeof uiHost>>;
test.beforeAll(async () => { host = await uiHost("desktop"); });
test.afterAll(async () => { await host?.close(); });

type Call = { command: string; payload?: any };
// Real Tauri IPC rejects with the serialized error of the command: `{code, message}`.
type IpcFailure = { code: string; message: string };
const failure = (value: string | IpcFailure): IpcFailure =>
  typeof value === "string" ? { code: "unknown", message: value } : value;
async function desktop(page: Page, restored = false, running = false, startFailure?: IpcFailure, syncProblem: string | null = null) {
  const calls: Call[] = [];
  const failures = new Map<string, string | IpcFailure>();
  const pending = new Map<string, { resolve: (value?: any) => void; reject: (error: IpcFailure) => void }>();
  const holds = new Set<string>();
  if (startFailure) failures.set("restore_session", startFailure);
  let collections = [{ id: "space-1", name: "Cached personal", synced_items: 4, unsnapshotted: false, unsnapshotted_too_large: false }];
  let spaceStates: any[] = [];
  let heldEdits: any[] = [];
  // The answers of the next browser polls, in order; then `pending`.
  let pollAnswers: any[] = [];
  let logoutAnswer: any = { server_session_revoked: false, server_not_confirmed: false };
  // The page of the browser sign-in, as the desktop has checked it.
  let startUri = "https://kamori.oddbench.org/app?device_code=KMR-123";
  await page.exposeFunction("uiIpc", async (call: Call) => {
    calls.push(call);
    if (failures.has(call.command)) throw failure(failures.get(call.command)!);
    if (holds.has(call.command)) return new Promise((resolve, reject) => pending.set(call.command, { resolve, reject }));
    switch (call.command) {
      case "configure_backend": case "apply_window_preferences": case "open_license": return;
      case "restore_session": return restored;
      case "reset_local_cache": return { suffix: ".unreadable-1764930000000", key_not_kept: false };
      case "password_login": restored = true; return { totp_verified: true };
      case "browser_login_start": return { flow_id: "flow-1", device_secret: "synthetic-secret", user_code: "KMR-123", verification_uri: startUri, expires_in_seconds: 600, poll_interval_seconds: 1 };
      case "browser_login_poll": {
        const answer = pollAnswers.shift() ?? { status: "pending" };
        if (answer.status === "approved") restored = true;
        return answer;
      }
      case "logout": restored = false; running = false; return logoutAnswer;
      case "dashboard_snapshot": return { signed_in: restored, server: { running, bind_addr: "127.0.0.1:8181" }, collections_total: collections.length, synced_items_total: 4, sync_problem: syncProblem };
      case "start_local_server": running = true; return { running, bind_addr: "127.0.0.1:8181" };
      case "stop_local_server": running = false; return { running, bind_addr: "127.0.0.1:8181" };
      case "sync_now": return 3;
      case "space_states": return spaceStates;
      case "held_edits": return heldEdits;
      case "retry_space": return;
      case "discard_edit": {
        const edit = heldEdits.find(one => one.operation_id === call.payload.operationId);
        // As the core: a chain that differs from what the user confirmed stays whole.
        if (edit && edit.chain_digest !== call.payload.expectedChain) {
          throw failure({ code: "edit_changed", message: "the edit changed and was not discarded" });
        }
        heldEdits = heldEdits.filter(one => one !== edit);
        return 1 + (edit?.dependents ?? 0);
      }
      case "list_collections": return collections;
      case "create_collection": {
        const collection = { id: "space-2", name: call.payload.name, synced_items: 0, unsnapshotted: false, unsnapshotted_too_large: false };
        collections = [...collections, collection]; return collection;
      }
      default: throw new Error(`Unexpected IPC ${call.command}`);
    }
  });
  await page.goto(host.origin);
  const started = startFailure ? "restore_session" : "dashboard_snapshot";
  await expect.poll(() => calls.filter(c => c.command === started).length).toBeGreaterThan(0);
  // The server ends the session, and the background signs it out.
  const endSession = () => { restored = false; running = false; syncProblem = "session_ended"; };
  const setStates = (next: any[]) => { spaceStates = next; };
  const setHeld = (next: any[]) => { heldEdits = next; };
  const setCollections = (next: typeof collections) => { collections = next; };
  const setPolls = (next: any[]) => { pollAnswers = next; };
  const setLogout = (next: any) => { logoutAnswer = next; };
  const setStartUri = (next: string) => { startUri = next; };
  return { calls, failures, holds, pending, endSession, setStates, setHeld, setCollections, setPolls, setLogout, setStartUri };
}

test("desktop is sign-in-only, blocks blank credentials, and recovers after a rejected sign-in", async ({ page }) => {
  const ipc = await desktop(page);
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /register|sign up|create account/i })).toHaveCount(0);
  await expect(page.getByRole("link", { name: /register|sign up|create account/i })).toHaveCount(0);
  await page.locator("form input").nth(0).fill("   ");
  await page.locator("form input").nth(1).fill("synthetic-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Enter your username to continue.")).toBeVisible();
  expect(ipc.calls.filter(c => c.command === "password_login")).toEqual([]);
  await page.locator("form input").nth(0).fill("  alice  ");
  await page.locator("form input").nth(2).fill(" 123456 ");
  ipc.holds.add("password_login");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("button", { name: "Signing in…" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Continue in browser" })).toBeDisabled();
  expect(ipc.calls.at(-1)).toEqual({ command: "password_login", payload: { username: "alice", password: "synthetic-password", totpCode: "123456" } });
  ipc.pending.get("password_login")!.reject({ code: "unknown", message: "Invalid second factor" });
  await expect(page.getByText("Sign-in failed: Invalid second factor")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
  ipc.holds.clear();
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
  await expect(page.getByText("Signed in with password.")).toBeVisible();
  expect(ipc.calls.filter(c => c.command === "password_login")).toHaveLength(2);
});

test("restored desktop preserves cached controls through offline sync failure and recovery", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Start DAV bridge", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Stop DAV bridge", exact: true })).toBeEnabled();
  ipc.failures.set("sync_now", "Synthetic offline network");
  await page.getByRole("button", { name: "Sync now", exact: true }).click();
  await expect(page.getByText("Synthetic offline network", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sync now", exact: true })).toBeEnabled();
  await page.getByRole("button", { name: "Spaces", exact: true }).click();
  await expect(page.getByText("Cached personal", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Dashboard", exact: true }).click();
  ipc.failures.clear();
  await page.getByRole("button", { name: "Sync now", exact: true }).click();
  await expect(page.getByText("Sync complete: applied 3 encrypted operations.")).toBeVisible();
  await page.getByRole("button", { name: "Stop DAV bridge", exact: true }).click();
  await expect(page.getByRole("button", { name: "Start DAV bridge", exact: true })).toBeEnabled();
  // Only the DAV listener stops: the session syncs as long as it lasts.
  await expect(page.getByRole("button", { name: "Sync now", exact: true })).toBeEnabled();
  await expect(page.getByText("Local DAV bridge stopped. Encrypted sync goes on in the background.")).toBeVisible();
  await page.getByRole("button", { name: "Sync now", exact: true }).click();
  await expect(page.getByText("Sync complete: applied 3 encrypted operations.")).toBeVisible();
  expect(ipc.calls.filter(c => ["sync_now", "stop_local_server"].includes(c.command))).toEqual([
    { command: "sync_now", payload: {} }, { command: "sync_now", payload: {} }, { command: "stop_local_server", payload: {} },
    { command: "sync_now", payload: {} },
  ]);
  expect(ipc.calls.slice(0, 3)).toEqual([
    { command: "configure_backend", payload: { cloudBaseUrl: "https://api.kamori.oddbench.org" } },
    { command: "restore_session", payload: {} },
    { command: "apply_window_preferences", payload: { closeBehavior: "quit", showTrayIcon: false } },
  ]);
});

for (const [language, words] of [
  ["en", "nothing was deleted"],
  ["ru", "ничего не удалено"],
] as const) {
  test(`a space whose member was removed without snapshots says so in ${language}`, async ({ page }) => {
    if (language === "ru") await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page, true);
    ipc.setCollections([
      { id: "space-1", name: "Cached personal", synced_items: 4, unsnapshotted: true, unsnapshotted_too_large: false },
      { id: "space-3", name: "Whole", synced_items: 1, unsnapshotted: false, unsnapshotted_too_large: false },
    ]);
    await page.getByRole("button", { name: language === "ru" ? "Пространства" : "Spaces", exact: true }).click();
    const notices = page.getByTestId("space-unsnapshotted");
    await expect(notices).toHaveCount(1);
    await expect(notices).toContainText(words);
  });
}

for (const [language, words] of [
  ["en", "too large for one key change"],
  ["ru", "слишком велико для одной смены ключей"],
] as const) {
  test(`a space too large for one key change says why in ${language}`, async ({ page }) => {
    if (language === "ru") await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page, true);
    ipc.setCollections([
      { id: "space-1", name: "Cached personal", synced_items: 4, unsnapshotted: true, unsnapshotted_too_large: true },
    ]);
    await page.getByRole("button", { name: language === "ru" ? "Пространства" : "Spaces", exact: true }).click();
    const notice = page.getByTestId("space-unsnapshotted");
    await expect(notice).toContainText(words);
    await expect(notice).toContainText(language === "ru" ? "ничего не удалено" : "nothing was deleted");
  });
}

for (const [language, words] of [
  ["en", "This account already owns as many spaces as the server allows, counting those in the trash."],
  ["ru", "У этого аккаунта уже столько пространств, сколько разрешает сервер, включая пространства в корзине."],
] as const) {
  test(`space_limit_reached on a new space has a phrase in ${language}`, async ({ page }) => {
    if (language === "ru") await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page, true);
    ipc.failures.set("create_collection", { code: "space_limit_reached", message: "the server refused the request: space_limit_reached" });
    await page.getByRole("button", { name: language === "ru" ? "Пространства" : "Spaces", exact: true }).click();
    await page.getByPlaceholder(language === "ru" ? "Личное" : "Personal", { exact: true }).fill("Work");
    await page.getByRole("button", { name: language === "ru" ? "Создать пространство" : "Create space", exact: true }).click();
    await expect(page.getByText(words, { exact: true })).toBeVisible();
  });
}

for (const [language, words] of [
  ["en", "Sign-in failed: The server's answer to the browser sign-in cannot be read. Nothing was opened. Check the Kamori service address."],
  ["ru", "Не удалось войти: Ответ сервера на вход через браузер не читается. Ничего не открыто. Проверьте адрес сервиса Kamori."],
] as const) {
  test(`a browser sign-in the server answers oddly says so in ${language}`, async ({ page }) => {
    if (language === "ru") await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page);
    ipc.failures.set("browser_login_start", { code: "browser_login_unreadable", message: "the server's answer to the browser sign-in cannot be read" });
    await page.getByRole("button", { name: language === "ru" ? "Продолжить в браузере" : "Continue in browser", exact: true }).click();
    await expect(page.getByText(words, { exact: true })).toBeVisible();
  });
}

test("desktop space creation rejects whitespace and sends a trimmed name before refreshing the visible list", async ({ page }) => {
  const ipc = await desktop(page, true);
  await page.getByRole("button", { name: "Spaces", exact: true }).click();
  await expect(page.getByText("Cached personal", { exact: true })).toBeVisible();
  await page.getByPlaceholder("Personal", { exact: true }).fill("   ");
  await page.getByRole("button", { name: "Create space", exact: true }).click();
  expect(ipc.calls.filter(c => c.command === "create_collection")).toEqual([]);
  await page.getByPlaceholder("Personal", { exact: true }).fill("  Work calendar  ");
  await page.getByRole("button", { name: "Create space", exact: true }).click();
  await expect(page.getByText("Work calendar", { exact: true })).toBeVisible();
  await expect(page.getByPlaceholder("Personal", { exact: true })).toHaveValue("");
  expect(ipc.calls.filter(c => c.command === "create_collection")).toEqual([
    { command: "create_collection", payload: { name: "Work calendar" } },
  ]);
});


test("desktop license uses fixed native IPC and reports launch failure", async ({ page }) => {
  const ipc = await desktop(page, true);
  const link = page.getByRole("link", { name: "License", exact: true });
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("href", "https://github.com/oddbench-org/kamori/blob/main/LICENSE.md");
  ipc.failures.set("open_license", "Synthetic browser unavailable");
  await link.click();
  await expect(page.getByRole("alert")).toHaveText("Synthetic browser unavailable");
  ipc.failures.clear();
  await link.click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(ipc.calls.filter(c => c.command === "open_license")).toEqual([
    { command: "open_license", payload: {} }, { command: "open_license", payload: {} },
  ]);
});

test("an unreadable cache at start is explained and set aside only after a confirmation that defaults to cancel", async ({ page }) => {
  const ipc = await desktop(page, false, false, { code: "cache_unreadable", message: "cache_unreadable: synthetic" });
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.getByText("The local data on this computer cannot be opened.", { exact: false })).toBeVisible();
  const reset = page.getByRole("button", { name: "Set local data aside…", exact: true });
  await reset.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Nothing is deleted: the old data is kept in the app folder");
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(dialog).toHaveCount(0);
  expect(ipc.calls.filter(c => c.command === "reset_local_cache")).toEqual([]);
  await reset.click();
  await page.getByRole("dialog").getByRole("button", { name: "Set aside and start over", exact: true }).click();
  await expect(page.getByText("The old local data was set aside in the app folder. Sign in to start over.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Set local data aside…", exact: true })).toHaveCount(0);
  expect(ipc.calls.filter(c => c.command === "reset_local_cache")).toEqual([{ command: "reset_local_cache", payload: {} }]);
});

test("a reset whose key could not be kept says the data was set aside anyway", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  const ipc = await desktop(page, false, false, { code: "cache_unreadable", message: "synthetic" });
  ipc.holds.add("reset_local_cache");
  await page.getByRole("button", { name: "Отложить локальные данные…", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Отложить и начать заново", exact: true }).click();
  await expect.poll(() => ipc.pending.has("reset_local_cache")).toBe(true);
  ipc.pending.get("reset_local_cache")!.resolve({ suffix: ".unreadable-1764930000000", key_not_kept: true });
  await expect(page.getByText("Старые локальные данные отложены в папке приложения, но их ключ не удалось сохранить под новым именем.", { exact: false })).toBeVisible();
  await expect(page.getByText("Ничего не изменено", { exact: false })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Отложить локальные данные…", exact: true })).toHaveCount(0);
});

test("the reset confirmation is in Russian as well and defaults to Отмена", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  const ipc = await desktop(page, false, false, { code: "cache_unreadable", message: "synthetic" });
  await expect(page.getByText("Локальные данные на этом компьютере не открываются.", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Отложить локальные данные…", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Ничего не удаляется: старые данные остаются в папке приложения");
  await expect(dialog.getByRole("button", { name: "Отмена", exact: true })).toBeFocused();
  await dialog.getByRole("button", { name: "Отмена", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(ipc.calls.filter(c => c.command === "reset_local_cache")).toEqual([]);
});

// The reset is offered also when the keychain has lost the key: nothing promises a key
// that may not exist.
for (const [language, ru] of [["English", false], ["Russian", true]] as const) {
  const words = ru
    ? { action: "Отложить локальные данные…", kept: "Ничего не удаляется: старые данные остаются в папке приложения под новым именем, а их ключ — тоже, если он ещё есть в связке ключей.", promise: "вместе со своим ключом" }
    : { action: "Set local data aside…", kept: "Nothing is deleted: the old data is kept in the app folder under a new name, and so is its key if the keychain still has one.", promise: "together with its key" };
  test(`the reset confirmation keeps the key only if there is one in ${language}`, async ({ page }) => {
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    await desktop(page, false, false, { code: "cache_unreadable", message: "the local cache exists, but the keychain has no key for it" });
    await page.getByRole("button", { name: words.action, exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText(words.kept);
    await expect(dialog).not.toContainText(words.promise);
  });
}

test("a locked keychain is explained without offering a reset", async ({ page }) => {
  await desktop(page, false, false, { code: "keychain_unavailable", message: "synthetic locked keychain" });
  await expect(page.getByText("Kamori cannot read its key from the system keychain.", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Set local data aside…", exact: true })).toHaveCount(0);
});

test("a failed start is shown instead of a silent sign-in page", async ({ page }) => {
  await desktop(page, false, false, { code: "synthetic_new_code", message: "synthetic detail" });
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.getByText("Kamori could not finish this (synthetic_new_code).", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Set local data aside…", exact: true })).toHaveCount(0);
});

test("a second window says that Kamori is already open", async ({ page }) => {
  const ipc = await desktop(page, false, false, { code: "already_running", message: "synthetic" });
  ipc.failures.set("configure_backend", { code: "already_running", message: "synthetic" });
  await page.reload();
  await expect(page.getByText("Kamori is already open.", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Set local data aside…", exact: true })).toHaveCount(0);
});

test("a second window says so in Russian as well", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await desktop(page, false, false, { code: "already_running", message: "synthetic" });
  await expect(page.getByText("Kamori уже открыт.", { exact: false })).toBeVisible();
});

test("an unreadable cache found at sign-in offers the reset, and a second factor is asked for by name", async ({ page }) => {
  const ipc = await desktop(page);
  await page.locator("form input").nth(0).fill("alice");
  await page.locator("form input").nth(1).fill("synthetic-password");
  ipc.failures.set("password_login", { code: "totp_required", message: "TOTP is required. Enter TOTP code and press Login again." });
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Enter the code from your authenticator app and sign in again.")).toBeVisible();
  ipc.failures.set("password_login", { code: "cache_unreadable", message: "synthetic" });
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("button", { name: "Set local data aside…", exact: true })).toBeVisible();
});

test("a refused two-factor code says why, in English and in Russian", async ({ page }) => {
  const ipc = await desktop(page);
  const refused = async (locale: string, texts: Record<string, string>) => {
    await page.evaluate(locale => localStorage.setItem("kamori.desktop.locale", locale), locale);
    await page.reload();
    await page.locator("form input").nth(0).fill("alice");
    await page.locator("form input").nth(1).fill("synthetic-password");
    await page.locator("form input").nth(2).fill("123456");
    for (const [code, text] of Object.entries(texts)) {
      const wait = code === "two_factor_code_blocked" ? { retry_after_seconds: 1741 } : {};
      ipc.failures.set("password_login", { code, message: "synthetic", ...wait });
      await page.locator("form button[type=submit]").click();
      await expect(page.getByText(text)).toBeVisible();
    }
  };
  await refused("en", {
    two_factor_code_wrong: "Sign-in failed: The two-factor code is wrong. Enter the current code.",
    two_factor_code_used: "Sign-in failed: This code was already used. Wait up to 30 seconds for the next one.",
    two_factor_code_blocked: "Sign-in failed: Too many wrong codes. Try again in 30 min or enter a backup code. If it was not you, someone knows your password: change it in the web app.",
  });
  await refused("ru", {
    two_factor_code_wrong: "Не удалось войти: Неверный код двухфакторной аутентификации. Введите текущий код.",
    two_factor_code_used: "Не удалось войти: Этот код уже использован. Подождите следующего, до 30 секунд.",
    two_factor_code_blocked: "Не удалось войти: Слишком много неверных кодов. Попробуйте через 30 мин. или введите резервный код. Если коды вводили не вы, кто-то знает ваш пароль: смените его в веб-приложении.",
  });
});

test("a sign-in ended by a sign-out says why, in English and in Russian", async ({ page }) => {
  const ipc = await desktop(page);
  await page.locator("form input").nth(0).fill("alice");
  await page.locator("form input").nth(1).fill("synthetic-password");
  ipc.failures.set("password_login", { code: "sign_in_cancelled", message: "synthetic" });
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("The sign-in was stopped: you signed out or started another sign-in.", { exact: false })).toBeVisible();
  await page.evaluate(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await page.reload();
  await page.locator("form input").nth(0).fill("alice");
  await page.locator("form input").nth(1).fill("synthetic-password");
  await page.getByRole("button", { name: "Войти", exact: true }).click();
  await expect(page.getByText("Вход прерван: вы вышли из аккаунта или начали другой вход.", { exact: false })).toBeVisible();
});

for (const [language, ru] of [["English", false], ["Russian", true]] as const) {
  const words = ru
    ? { signIn: "Войти", signingIn: "Входим…", browser: "Продолжить в браузере", stop: "Остановить вход", stopped: "Вход прерван: вы вышли из аккаунта или начали другой вход.", approve: "Подтвердите код KMR-123 в браузере" }
    : { signIn: "Sign in", signingIn: "Signing in…", browser: "Continue in browser", stop: "Stop signing in", stopped: "The sign-in was stopped: you signed out or started another sign-in.", approve: "Approve code KMR-123 in the browser." };
  const fill = async (page: Page) => {
    await page.locator("form input").nth(0).fill("alice");
    await page.locator("form input").nth(1).fill("synthetic-password");
  };
  const stopsAndIsIdle = async (page: Page, ipc: Awaited<ReturnType<typeof desktop>>) => {
    await page.getByRole("button", { name: words.stop, exact: true }).click();
    await expect(page.getByText(words.stopped, { exact: false })).toBeVisible();
    await expect(page.getByRole("button", { name: words.stop, exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: words.signIn, exact: true })).toBeEnabled();
    await expect(page.getByRole("button", { name: words.browser, exact: true })).toBeEnabled();
    expect(ipc.calls.filter(c => c.command === "logout")).toEqual([{ command: "logout", payload: {} }]);
  };

  test(`a password sign-in and its second factor can be stopped in ${language}`, async ({ page }) => {
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page);
    await expect(page.getByRole("button", { name: words.stop, exact: true })).toHaveCount(0);
    await fill(page);
    ipc.holds.add("password_login");
    await page.getByRole("button", { name: words.signIn, exact: true }).click();
    await expect(page.getByRole("button", { name: words.signingIn, exact: true })).toBeDisabled();
    await stopsAndIsIdle(page, ipc);
    // The sign-in that was stopped answers late, and nothing of it is shown.
    ipc.pending.get("password_login")!.resolve({ totp_verified: true });
    await page.waitForTimeout(300);
    await expect(page.getByRole("button", { name: words.signIn, exact: true })).toBeVisible();
    await expect(page.getByText(words.stopped, { exact: false })).toBeVisible();

    // The server asks for the second factor: the sign-in waits for it, and can be stopped.
    ipc.holds.clear();
    ipc.calls.length = 0;
    ipc.failures.set("password_login", { code: "totp_required", message: "synthetic" });
    await page.getByRole("button", { name: words.signIn, exact: true }).click();
    await expect(page.getByRole("button", { name: words.stop, exact: true })).toBeVisible();
    await stopsAndIsIdle(page, ipc);
  });

  test(`the sign-in buttons wait while a stop runs in ${language}`, async ({ page }) => {
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page);
    await fill(page);
    ipc.holds.add("password_login");
    await page.getByRole("button", { name: words.signIn, exact: true }).click();
    ipc.holds.add("logout");
    await page.getByRole("button", { name: words.stop, exact: true }).click();
    await expect.poll(() => ipc.pending.has("logout")).toBe(true);
    await expect(page.getByRole("button", { name: words.signIn, exact: true })).toBeDisabled();
    await expect(page.getByRole("button", { name: words.browser, exact: true })).toBeDisabled();
    ipc.pending.get("logout")!.resolve({ server_session_revoked: false });
    await expect(page.getByText(words.stopped, { exact: false })).toBeVisible();
    await expect(page.getByRole("button", { name: words.signIn, exact: true })).toBeEnabled();
    await expect(page.getByRole("button", { name: words.browser, exact: true })).toBeEnabled();
  });

  test(`a browser sign-in that waits for approval can be stopped in ${language}`, async ({ page }) => {
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page);
    await page.getByRole("button", { name: words.browser, exact: true }).click();
    await expect(page.getByText(words.approve, { exact: false })).toBeVisible();
    await expect.poll(() => ipc.calls.filter(c => c.command === "browser_login_poll").length).toBeGreaterThan(0);
    await stopsAndIsIdle(page, ipc);
    const polls = ipc.calls.filter(c => c.command === "browser_login_poll").length;
    await page.waitForTimeout(1_500);
    expect(ipc.calls.filter(c => c.command === "browser_login_poll").length).toBe(polls);
  });
}

for (const [language, words] of [
  ["en", { browser: "Continue in browser", host: "The page opens at approve.example.net:8443: sign in there only if this is your Kamori address.", waiting: "No connection to the server, still waiting for the approval." }],
  ["ru", { browser: "Продолжить в браузере", host: "Страница открывается на approve.example.net:8443: входите там, только если это ваш адрес Kamori.", waiting: "Нет связи с сервером, продолжаем ждать подтверждения." }],
] as const) {
  test(`a browser sign-in names the host of its page next to the code in ${language}`, async ({ page }) => {
    await page.clock.install();
    if (language === "ru") await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page);
    ipc.setStartUri("https://approve.example.net:8443/app?device_code=KMR-123");
    ipc.setPolls([{ status: "retry", retry_after_seconds: 5 }]);
    await page.getByRole("button", { name: words.browser, exact: true }).click();
    await expect(page.getByText(words.host, { exact: false })).toBeVisible();
    // While the desktop waits without a connection, the host stays next to the code.
    await page.clock.runFor(1_000);
    await expect(page.getByText(words.waiting, { exact: false })).toBeVisible();
    await expect(page.getByText(words.host, { exact: false })).toBeVisible();
  });
}

test("browser sign-in keeps waiting through 429, 503 and a dropped connection", async ({ page }) => {
  await page.clock.install();
  const ipc = await desktop(page);
  // The desktop answers `retry` for a poll the server did not answer, with its `Retry-After`.
  ipc.setPolls([
    { status: "retry", retry_after_seconds: 60 }, // 429 of the whole server: 30 s at most
    { status: "retry", retry_after_seconds: 5 }, // 503 server_busy
    { status: "retry", retry_after_seconds: null }, // a dropped connection: the poll interval
    { status: "approved" },
  ]);
  const polls = () => ipc.calls.filter(c => c.command === "browser_login_poll").length;
  const waiting = "No connection to the server, still waiting for the approval.";
  await page.getByRole("button", { name: "Continue in browser", exact: true }).click();
  await expect(page.getByText("Approve code KMR-123 in the browser.", { exact: false })).toBeVisible();
  await page.clock.runFor(1_000);
  await expect.poll(polls).toBe(1);
  // Not a failure: the attempt goes on, and the code to approve stays on the page.
  await expect(page.getByText(waiting, { exact: false })).toBeVisible();
  await expect(page.getByText("Approve code KMR-123 in the browser.", { exact: false })).toBeVisible();
  await expect(page.getByText("Sign-in failed", { exact: false })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Stop signing in", exact: true })).toBeVisible();
  await page.clock.runFor(29_000);
  expect(polls()).toBe(1);
  await page.clock.runFor(1_000);
  await expect.poll(polls).toBe(2);
  await page.clock.runFor(4_000);
  expect(polls()).toBe(2);
  await page.clock.runFor(1_000);
  await expect.poll(polls).toBe(3);
  await page.clock.runFor(1_000);
  await expect.poll(polls).toBe(4);
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
  await expect(page.getByText("Signed in through your browser.", { exact: true })).toBeVisible();
  expect(ipc.calls.filter(c => c.command === "browser_login_start")).toHaveLength(1);
});

test("browser sign-in says it keeps waiting in Russian as well", async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  const ipc = await desktop(page);
  ipc.setPolls([{ status: "retry", retry_after_seconds: 5 }]);
  const polls = () => ipc.calls.filter(c => c.command === "browser_login_poll").length;
  await page.getByRole("button", { name: "Продолжить в браузере", exact: true }).click();
  await expect(page.getByText("Подтвердите код KMR-123 в браузере", { exact: false })).toBeVisible();
  await page.clock.runFor(1_000);
  await expect.poll(polls).toBe(1);
  await expect(page.getByText("Нет связи с сервером, продолжаем ждать подтверждения.", { exact: false })).toBeVisible();
  await expect(page.getByText("Подтвердите код KMR-123 в браузере", { exact: false })).toBeVisible();
  // The next poll that the server answers shows the code alone again.
  await page.clock.runFor(5_000);
  await expect.poll(polls).toBe(2);
  await expect(page.getByText("Нет связи с сервером", { exact: false })).toHaveCount(0);
  await expect(page.getByText("Подтвердите код KMR-123 в браузере", { exact: false })).toBeVisible();
});

for (const [language, ru] of [["English", false], ["Russian", true]] as const) {
  test(`a logout the server did not confirm says so in ${language}`, async ({ page }) => {
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page, true);
    ipc.setLogout({ server_session_revoked: false, server_not_confirmed: true, warning: null });
    await page.getByRole("button", { name: ru ? "Выйти" : "Log out", exact: true }).click();
    await expect(page.getByRole("heading", { name: ru ? "Вход" : "Sign in", exact: true })).toBeVisible();
    await expect(page.getByText(ru
      ? "Выход выполнен на этом устройстве, но сервер его не подтвердил. Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori."
      : "Logged out on this device, but the server did not confirm it. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.", { exact: true })).toBeVisible();
  });
}

test("a confirmed logout says so, and a local warning is still shown", async ({ page }) => {
  const ipc = await desktop(page, true);
  await page.getByRole("button", { name: "Log out", exact: true }).click();
  await expect(page.getByText("Logged out and revoked this server session.", { exact: true })).toBeVisible();
  await page.locator("form input").nth(0).fill("alice");
  await page.locator("form input").nth(1).fill("synthetic-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
  ipc.setLogout({ server_session_revoked: false, server_not_confirmed: true, warning: "Synthetic keychain warning" });
  await page.getByRole("button", { name: "Log out", exact: true }).click();
  await expect(page.getByText("Logged out on this device, but the server did not confirm it. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app. Synthetic keychain warning", { exact: true })).toBeVisible();
});

test("a restore without a network shows the dashboard and says that there is no network", async ({ page }) => {
  await desktop(page, true, true, undefined, "offline");
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
  await expect(page.getByText("No network. Kamori works with the data on this computer and syncs when the connection is back.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Stop DAV bridge", exact: true })).toBeEnabled();
  await page.evaluate(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await page.reload();
  await expect(page.getByText("Нет сети. Kamori работает с данными на этом компьютере и синхронизирует их, когда связь вернётся.", { exact: true })).toBeVisible();
});

test("a sync problem without its own text names its code", async ({ page }) => {
  await desktop(page, true, false, undefined, "synthetic_stop");
  await expect(page.getByText("Sync stopped (code synthetic_stop).", { exact: true })).toBeVisible();
});

test("a session the server ended returns to the sign-in page and says why", async ({ page }) => {
  const ipc = await desktop(page, true);
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
  ipc.endSession();
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText("Your session has ended. Sign in again.", { exact: false })).toBeVisible();
});

test("a restore whose session has ended explains it on the sign-in page, in Russian as well", async ({ page }) => {
  await desktop(page, false, false, { code: "session_ended", message: "synthetic" });
  await expect(page.getByText("Your session has ended. Sign in again.", { exact: false })).toBeVisible();
  await page.evaluate(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await page.reload();
  await expect(page.getByText("Сеанс завершён. Войдите снова.", { exact: false })).toBeVisible();
});

// What the desktop reports of a space and of an edit that is not being sent.
const SYNCED_AT = 1_796_466_000_000;
const space = (over: Record<string, unknown> = {}) => ({
  space_id: "space-1", name: "Family", available: true, read_only: false, synced_at_ms: SYNCED_AT,
  stopped: null, pending: 0, blocked: 0, waiting_for_keys: 0, ...over,
});
// The chain digest stands for the dependent edits; here it follows their number.
const heldEdit = (over: Record<string, unknown> = {}) => ({
  space_id: "space-1", space_name: "Family", operation_id: "op-1", title: "Milk", deletes_item: false,
  state: "blocked", reason_code: "space_read_only", dependents: 0,
  chain_digest: `chain-${(over.dependents as number | undefined) ?? 0}`, ...over,
});
const openStates = async (page: Page, ru = false) => {
  await page.getByRole("button", { name: ru ? "Состояние пространств" : "Space states", exact: true }).click();
  await expect(page.getByRole("heading", { name: ru ? "Состояние пространств" : "Space states", exact: true })).toBeVisible();
};

const everyState = [
  space({ space_id: "s-synced", name: "Synced space" }),
  space({ space_id: "s-never", name: "Never space", synced_at_ms: null }),
  space({ space_id: "s-queued", name: "Queued space", pending: 3 }),
  space({ space_id: "s-blocked", name: "Blocked space", blocked: 2 }),
  space({ space_id: "s-keys", name: "Keys space", waiting_for_keys: 1 }),
  space({ space_id: "s-stopped", name: "Stopped space", stopped: "offline", pending: 1 }),
  space({ space_id: "s-reader", name: "Reader space", read_only: true }),
  space({ space_id: "s-odd", name: "Odd space", stopped: "synthetic_stop" }),
  space({ space_id: "s-gone", name: "", available: false, pending: 0, blocked: 2 }),
];
const rowOf = (page: Page, name: string) => page.getByRole("listitem").filter({ hasText: name }).first();

test("the screen shows every state of a space in English", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates(everyState);
  await openStates(page);
  await expect(rowOf(page, "Synced space")).toContainText(/Synced · .*2026/);
  await expect(rowOf(page, "Never space")).toContainText("Not synced yet");
  await expect(rowOf(page, "Queued space")).toContainText("Not sent: 3");
  await expect(rowOf(page, "Queued space")).not.toContainText("Synced");
  await expect(rowOf(page, "Blocked space")).toContainText("Blocked: 2");
  await expect(rowOf(page, "Keys space")).toContainText("Waiting for new keys: 1");
  await expect(rowOf(page, "Stopped space")).toContainText("Stopped: No connection");
  await expect(rowOf(page, "Stopped space")).toContainText("Not sent: 1");
  await expect(rowOf(page, "Reader space")).toContainText("Read only");
  await expect(rowOf(page, "Synced space")).not.toContainText("Read only");
  await expect(rowOf(page, "Odd space")).toContainText("Stopped: Kamori could not finish this (synthetic_stop).");
  await expect(page.getByRole("listitem").filter({ hasText: "Space unavailable" })).toContainText("2 edits");
});

test("the screen shows every state of a space in Russian", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  const ipc = await desktop(page, true, true);
  ipc.setStates([...everyState.slice(0, 8), space({ space_id: "s-gone", name: "", available: false, blocked: 1 }), space({ space_id: "s-gone-2", name: "", available: false, blocked: 3 })]);
  await openStates(page, true);
  await expect(rowOf(page, "Synced space")).toContainText(/Синхронизировано · .*2026/);
  await expect(rowOf(page, "Never space")).toContainText("Ещё не синхронизировано");
  await expect(rowOf(page, "Queued space")).toContainText("Не отправлено: 3");
  await expect(rowOf(page, "Blocked space")).toContainText("Заблокировано: 2");
  await expect(rowOf(page, "Keys space")).toContainText("Ждут новых ключей: 1");
  await expect(rowOf(page, "Stopped space")).toContainText("Остановлено: Нет соединения");
  await expect(rowOf(page, "Reader space")).toContainText("Только чтение");
  await expect(rowOf(page, "Odd space")).toContainText("Остановлено: Kamori не удалось выполнить это действие (synthetic_stop).");
  const gone = page.getByRole("listitem").filter({ hasText: "Пространство недоступно" });
  await expect(gone.nth(0)).toContainText("1 правка");
  await expect(gone.nth(1)).toContainText("3 правки");
});

test("every stop reason has its own words in both languages", async ({ page }) => {
  const reasons: Record<string, [string, string]> = {
    offline: ["No connection", "Нет соединения"], rate_limited: ["The server asks to wait", "Сервер просит подождать"],
    unavailable: ["The server is not responding", "Сервер не отвечает"], session_ended: ["The session ended, sign in again", "Сеанс закончился, войдите снова"],
    access_lost: ["Access to the space was removed", "Доступ к пространству закрыт"], space_trashed: ["The space is in the trash", "Пространство в корзине"],
    missing_key: ["The key of the space is missing", "Нет ключа пространства"], invalid_history: ["The history of the space cannot be verified", "Историю пространства не удаётся проверить"],
    storage: ["Local data could not be read or written", "Не удалось прочитать или записать локальные данные"],
    read_too_slow: ["The connection is too slow for an entry of this space", "Соединение слишком медленное для записи этого пространства"],
  };
  const ipc = await desktop(page, true, true);
  ipc.setStates(Object.keys(reasons).map(code => space({ space_id: code, name: `Space ${code}`, stopped: code })));
  await openStates(page);
  for (const [code, [en]] of Object.entries(reasons)) await expect(rowOf(page, `Space ${code}`)).toContainText(`Stopped: ${en}`);
  await page.evaluate(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Состояние пространств", exact: true })).toBeVisible();
  for (const [code, [, ru]] of Object.entries(reasons)) await expect(rowOf(page, `Space ${code}`)).toContainText(`Остановлено: ${ru}`);
});

test("held edits name what they change and why the server refused them", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space({ blocked: 3 })]);
  ipc.setHeld([
    heldEdit({ operation_id: "op-1", title: "Milk" }),
    heldEdit({ operation_id: "op-2", title: "Bread", deletes_item: true, reason_code: "quota_exceeded" }),
    heldEdit({ operation_id: "op-3", title: "", reason_code: "synthetic_refusal" }),
  ]);
  await openStates(page);
  await expect(page.getByRole("heading", { name: "Edits not sent", exact: true })).toBeVisible();
  await expect(rowOf(page, "Milk")).toContainText("Change");
  await expect(rowOf(page, "Milk")).toContainText("You can only read this space");
  await expect(rowOf(page, "Bread")).toContainText("Deletion");
  await expect(rowOf(page, "Bread")).toContainText("The limit of the space was reached");
  await expect(rowOf(page, "Untitled")).toContainText("The server refused the edit (code: synthetic_refusal)");
  await page.evaluate(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Состояние пространств", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Неотправленные правки", exact: true })).toBeVisible();
  await expect(rowOf(page, "Milk")).toContainText("Изменение");
  await expect(rowOf(page, "Milk")).toContainText("Вам разрешено только читать это пространство");
  await expect(rowOf(page, "Bread")).toContainText("Удаление");
  await expect(rowOf(page, "Без названия")).toContainText("Сервер отклонил правку (код: synthetic_refusal)");
});

test("no held edits says so", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space()]);
  await openStates(page);
  await expect(page.getByText("No edits are held", { exact: true })).toBeVisible();
});

test("retry lifts the block of the space and reads the states again", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space({ blocked: 1 })]);
  ipc.setHeld([heldEdit()]);
  await openStates(page);
  const before = ipc.calls.filter(c => c.command === "space_states").length;
  ipc.setStates([space()]);
  ipc.setHeld([]);
  await rowOf(page, "Milk").getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByText("No edits are held", { exact: true })).toBeVisible();
  expect(ipc.calls.filter(c => c.command === "retry_space")).toEqual([{ command: "retry_space", payload: { spaceId: "space-1" } }]);
  expect(ipc.calls.filter(c => c.command === "space_states").length).toBeGreaterThan(before);
});

test("deleting an edit asks first, names the dependent edits and defaults to Cancel", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space({ blocked: 1 })]);
  ipc.setHeld([heldEdit({ dependents: 2 })]);
  await openStates(page);
  const remove = rowOf(page, "Milk").getByRole("button", { name: "Delete edit", exact: true });
  await remove.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("The edit “Milk” will be deleted from this computer only. It was never saved on the server.");
  await expect(dialog).toContainText("2 more edits made from it will be deleted too.");
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(dialog).toHaveCount(0);
  await remove.click();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(ipc.calls.filter(c => c.command === "discard_edit")).toEqual([]);
  await expect(rowOf(page, "Milk")).toBeVisible();
  ipc.setStates([space()]);
  await remove.click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete edit", exact: true }).click();
  await expect(page.getByText("No edits are held", { exact: true })).toBeVisible();
  expect(ipc.calls.filter(c => c.command === "discard_edit")).toEqual([{ command: "discard_edit", payload: { spaceId: "space-1", operationId: "op-1", expectedChain: "chain-2" } }]);
});

for (const [language, ru] of [["English", false], ["Russian", true]] as const) {
  test(`an edit that changed while the deletion was asked about is asked about again in ${language}`, async ({ page }) => {
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page, true, true);
    ipc.setStates([space({ blocked: 1 })]);
    ipc.setHeld([heldEdit({ dependents: 1 })]);
    await openStates(page, ru);
    const deleteEdit = ru ? "Удалить правку" : "Delete edit";
    await rowOf(page, "Milk").getByRole("button", { name: deleteEdit, exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText(ru ? "Вместе с ней будет удалена ещё 1 правка" : "One more edit made from it will be deleted too.");
    // A DAV app saves the item again while the dialog is open.
    ipc.setHeld([heldEdit({ dependents: 2 })]);
    await dialog.getByRole("button", { name: deleteEdit, exact: true }).click();
    await expect(dialog).toContainText(ru
      ? "Правка изменилась, пока вы решали. Проверьте, что будет удалено, и подтвердите снова."
      : "The edit changed while you were deciding. Check what will be deleted and confirm again.");
    await expect(dialog).toContainText(ru ? "Вместе с ней будут удалены ещё 2 правки" : "2 more edits made from it will be deleted too.");
    await expect(dialog.getByRole("button", { name: ru ? "Отмена" : "Cancel", exact: true })).toBeFocused();
    await dialog.getByRole("button", { name: deleteEdit, exact: true }).click();
    await expect(page.getByText(ru ? "Задержанных правок нет" : "No edits are held", { exact: true })).toBeVisible();
    expect(ipc.calls.filter(c => c.command === "discard_edit")).toEqual(["chain-1", "chain-2"].map(expectedChain => (
      { command: "discard_edit", payload: { spaceId: "space-1", operationId: "op-1", expectedChain } })));
  });
}

test("the deletion confirmation is in Russian and names one dependent edit", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  const ipc = await desktop(page, true, true);
  ipc.setStates([space({ blocked: 1 })]);
  ipc.setHeld([heldEdit({ dependents: 1 }), heldEdit({ operation_id: "op-5", title: "Хлеб", dependents: 5 })]);
  await openStates(page, true);
  await rowOf(page, "Milk").getByRole("button", { name: "Удалить правку", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Правка «Milk» будет удалена только с этого компьютера. Она не была сохранена на сервере.");
  await expect(dialog).toContainText("Вместе с ней будет удалена ещё 1 правка, сделанная на её основе.");
  await expect(dialog.getByRole("button", { name: "Отмена", exact: true })).toBeFocused();
  await dialog.getByRole("button", { name: "Отмена", exact: true }).click();
  await rowOf(page, "Хлеб").getByRole("button", { name: "Удалить правку", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Вместе с ней будут удалены ещё 5 правок, сделанных на её основе.");
  expect(ipc.calls.filter(c => c.command === "discard_edit")).toEqual([]);
});

test("an edit that waits for new keys has no buttons, only the explanation", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space({ waiting_for_keys: 1 })]);
  ipc.setHeld([heldEdit({ state: "waiting_for_keys", reason_code: "stale_key_epoch" })]);
  await openStates(page);
  const row = rowOf(page, "Milk");
  await expect(row).toContainText("The keys of the space changed before this edit was sent. It stays on this computer.");
  await expect(row.getByRole("button")).toHaveCount(0);
  await page.evaluate(() => localStorage.setItem("kamori.desktop.locale", "ru"));
  await page.reload();
  await expect(page.getByRole("heading", { name: "Состояние пространств", exact: true })).toBeVisible();
  await expect(rowOf(page, "Milk")).toContainText("Ключи пространства сменились, пока правка не была отправлена. Она остаётся на этом компьютере.");
  await expect(rowOf(page, "Milk").getByRole("button")).toHaveCount(0);
});

test("a refused deletion is explained and the edit stays", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space({ blocked: 1 })]);
  ipc.setHeld([heldEdit()]);
  await openStates(page);
  ipc.failures.set("discard_edit", { code: "edit_not_discarded", message: "the edit is not blocked and was not discarded" });
  await rowOf(page, "Milk").getByRole("button", { name: "Delete edit", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete edit", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("The edit could not be deleted: it is not blocked any more.");
  await expect(rowOf(page, "Milk")).toBeVisible();
  ipc.failures.set("retry_space", { code: "synthetic_new_code", message: "synthetic detail" });
  await rowOf(page, "Milk").getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Kamori could not finish this (synthetic_new_code).");
});

test("a new state appears without any action of the user", async ({ page }) => {
  await page.clock.install();
  const ipc = await desktop(page, true, true);
  ipc.setStates([space()]);
  await openStates(page);
  await expect(rowOf(page, "Family")).toContainText("Synced");
  ipc.setStates([space({ pending: 2, stopped: "unavailable" })]);
  ipc.setHeld([heldEdit()]);
  await expect(rowOf(page, "Family")).not.toContainText("Not sent: 2");
  await page.clock.runFor(5_000);
  await expect(rowOf(page, "Family").first()).toContainText("Not sent: 2");
  await expect(rowOf(page, "Family").first()).toContainText("Stopped: The server is not responding");
  await expect(rowOf(page, "Milk")).toBeVisible();
  // It stops asking when the page is left.
  await page.getByRole("button", { name: "Dashboard", exact: true }).click();
  const asked = ipc.calls.filter(c => c.command === "space_states").length;
  await page.clock.runFor(20_000);
  expect(ipc.calls.filter(c => c.command === "space_states").length).toBe(asked);
});

test("the dashboard links to the screen and shows why background sync stopped", async ({ page }) => {
  const ipc = await desktop(page, true, true, undefined, "unavailable");
  ipc.setStates([space({ stopped: "unavailable" })]);
  await expect(page.getByRole("status")).toContainText("The Kamori service is not answering right now.");
  await openStates(page);
  await expect(rowOf(page, "Family")).toContainText("Stopped: The server is not responding");
  await page.getByRole("button", { name: "Dashboard", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Desktop control center" })).toBeVisible();
});

test("an ended session found by the screen returns to the sign-in page", async ({ page }) => {
  const ipc = await desktop(page, true, true);
  ipc.setStates([space()]);
  await openStates(page);
  ipc.failures.set("space_states", { code: "session_ended", message: "sign in again" });
  ipc.endSession();
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible({ timeout: 15_000 });
});

// Screenshots for the task report: `KAMORI_SCREENSHOT_DIR=… bun run --filter kamori-desktop test`.
for (const [language, ru] of [["en", false], ["ru", true]] as const) {
  test(`screenshot of the states screen in ${language}`, async ({ page }) => {
    test.skip(!process.env.KAMORI_SCREENSHOT_DIR, "only when asked for");
    await page.setViewportSize({ width: 1100, height: 1500 });
    if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
    const ipc = await desktop(page, true, true);
    ipc.setStates([
      space({ space_id: "a", name: ru ? "Семья" : "Family" }),
      space({ space_id: "b", name: ru ? "Работа" : "Work", pending: 2, stopped: "offline" }),
      space({ space_id: "c", name: ru ? "Проект" : "Project", read_only: true, blocked: 2 }),
      space({ space_id: "d", name: ru ? "Соседи" : "Neighbours", waiting_for_keys: 1 }),
      space({ space_id: "e", name: ru ? "Клуб" : "Club", synced_at_ms: null }),
      space({ space_id: "f", name: "", available: false, blocked: 3 }),
    ]);
    ipc.setHeld([
      heldEdit({ space_id: "c", space_name: ru ? "Проект" : "Project", title: ru ? "Купить молоко" : "Buy milk", dependents: 1 }),
      heldEdit({ operation_id: "op-2", space_id: "c", space_name: ru ? "Проект" : "Project", title: ru ? "Встреча" : "Meeting", deletes_item: true, reason_code: "quota_exceeded" }),
      heldEdit({ operation_id: "op-3", space_id: "d", space_name: ru ? "Соседи" : "Neighbours", title: ru ? "Собрание" : "Gathering", state: "waiting_for_keys", reason_code: "stale_key_epoch" }),
    ]);
    // The gate serves no stylesheet; the report's shots use the one that `vite build` made.
    if (process.env.KAMORI_SCREENSHOT_CSS) await page.addStyleTag({ content: readFileSync(process.env.KAMORI_SCREENSHOT_CSS, "utf8") });
    await page.waitForTimeout(800); // the page fades in
    await page.screenshot({ path: `${process.env.KAMORI_SCREENSHOT_DIR}/dashboard-${language}.png`, fullPage: true });
    await openStates(page, ru);
    await expect(page.getByText(ru ? "Собрание" : "Gathering")).toBeVisible();
    await page.waitForTimeout(800); // the page fades in
    await page.screenshot({ path: `${process.env.KAMORI_SCREENSHOT_DIR}/states-${language}.png`, fullPage: true });
    await rowOf(page, ru ? "Купить молоко" : "Buy milk").getByRole("button", { name: ru ? "Удалить правку" : "Delete edit", exact: true }).click();
    await page.screenshot({ path: `${process.env.KAMORI_SCREENSHOT_DIR}/states-${language}-confirm.png` });
  });
}

// The gate serves no stylesheet, so layout checks load the one that `vite build` makes.
function builtCss() {
  const out = mkdtempSync(join(tmpdir(), "kamori-desktop-layout-"));
  try {
    const root = new URL("../../../apps/kamori-desktop/", import.meta.url).pathname;
    const built = spawnSync("bunx", ["vite", "build", "--outDir", out, "--emptyOutDir"], { cwd: root, encoding: "utf8" });
    if (built.status !== 0) throw new Error(built.stderr || built.stdout);
    return readdirSync(join(out, "assets")).filter(f => f.endsWith(".css")).map(f => readFileSync(join(out, "assets", f), "utf8")).join("\n");
  } finally { rmSync(out, { recursive: true, force: true }); }
}
for (const [language, ru, gear, signOut] of [["en", false, "Open desktop settings", "Log out"], ["ru", true, "Открыть настройки приложения", "Выйти"]] as const) {
  for (const width of [1100, 800]) {
    test(`the settings button stays clear of the header in ${language} at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 800 });
      if (ru) await page.addInitScript(() => localStorage.setItem("kamori.desktop.locale", "ru"));
      await desktop(page, true, true);
      await page.addStyleTag({ content: builtCss() });
      const a = (await page.getByRole("button", { name: gear, exact: true }).boundingBox())!;
      const b = (await page.getByRole("button", { name: signOut, exact: true }).boundingBox())!;
      expect(a.width).toBeGreaterThan(0);
      const apart = a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y;
      expect(apart, `gear ${JSON.stringify(a)} vs sign-out ${JSON.stringify(b)}`).toBe(true);
    });
  }
}
