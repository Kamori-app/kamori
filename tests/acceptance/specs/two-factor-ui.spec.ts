import { expect, test, type Page } from "@playwright/test";
import { decode, encode } from "@msgpack/msgpack";
import { uiHost } from "./uiHost";

let host: Awaited<ReturnType<typeof uiHost>>;
test.beforeAll(async () => { host = await uiHost("twoFactor"); });
test.afterAll(async () => { await host?.close(); });

const session = "00000000-0000-0000-0000-000000000061";
const refusals = {
  wrong: { status: 403, code: "two_factor_code_wrong" },
  used: { status: 409, code: "two_factor_code_used" },
  blocked: { status: 423, code: "two_factor_code_blocked", retryAfter: 1_741 },
  over: { status: 401, code: "unauthenticated" },
};
type Refusal = { status: number; code: string; retryAfter?: number };
type Call = { path: string; body: any };

/**
 * The server's side of both dialogs. `refuse` answers the next code with a refusal;
 * the requests that carry a proof or a code are kept in `calls`.
 */
async function server(page: Page) {
  const calls: Call[] = [];
  const refusedCodes: Refusal[] = [];
  let continuations = 0;
  await page.route(/\/(?:auth|users|devices|spaces|workspaces|ownership-transfers)(?:\/|$)/, async route => {
    const path = new URL(route.request().url()).pathname;
    const raw = route.request().postDataBuffer();
    const body: any = raw?.length ? decode(raw) : undefined;
    const answer = (response: unknown) => route.fulfill({ status: 200, contentType: "application/msgpack", body: Buffer.from(encode(response)) });
    const answerCode = (response: unknown) => {
      const refusal = refusedCodes.shift();
      if (!refusal) return answer(response);
      return route.fulfill({
        status: refusal.status, contentType: "application/msgpack",
        headers: refusal.retryAfter ? { "retry-after": String(refusal.retryAfter) } : {},
        body: Buffer.from(encode({ code: refusal.code, message: "the server's English text", request_id: "r" })),
      });
    };
    if (/\/(?:signin|reauth)\/finish$|\/signin\/totp$|\/disable$|\/revoke$/.test(path)) calls.push({ path, body });
    switch (path) {
      case "/auth/signin/start": return answer({ opaque_flow_id: "f", opaque_server_message: new Uint8Array([2]), next_step: "finish" });
      case "/auth/signin/finish": return answer({ totp_verified: false, encrypted_master_key: new Uint8Array(), public_key_bundle: new Uint8Array(), totp_continuation_token: `continuation-${++continuations}` });
      // No enrollment token: the sign-in ends right after the code, with an error of its own.
      case "/auth/signin/totp": return answerCode({ access_token: "a", totp_verified: true, encrypted_master_key: new Uint8Array(), public_key_bundle: new Uint8Array() });
      case "/auth/reauth/start": return answer({ opaque_flow_id: "f", opaque_server_message: new Uint8Array([2]), totp_required: true });
      case "/auth/reauth/finish": return answerCode({ reauth_token: "proof" });
      case "/auth/totp/status": return answer({ available: true, enabled: true, recovery_codes_remaining: 8 });
      case "/auth/totp/disable": return answerCode({ enabled: false });
      case "/auth/sessions": return answer({ sessions: [{ refresh_token_id: session, user_agent: "Synthetic browser", ip_address: null, is_current: false, created_at_unix_ms: 1, last_used_at_unix_ms: 1 }] });
      default: return answer({ passkeys: [], devices: [], spaces: [], workspaces: [], transfers: [], offers: [], can_delete: true, revoked: true });
    }
  });
  return { calls, refuse: (...next: Refusal[]) => refusedCodes.push(...next) };
}

async function open(page: Page, dialog: "signIn" | "settings", locale = "en", section?: string) {
  await page.goto(`${host.origin}/?lang=${locale}`);
  await page.waitForFunction(() => Boolean((window as any).twoFactorUi));
  await page.evaluate(([dialog, section]) => (window as any).twoFactorUi[dialog!](section), [dialog, section]);
}

const code = (page: Page) => page.getByPlaceholder(/TOTP/);
const notice = (page: Page) => page.getByRole("alert");

async function passwordStep(page: Page) {
  await page.getByPlaceholder("Password").fill("synthetic password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(code(page)).toBeVisible();
}

test("the sign-in dialog tells a wrong, a used and a blocked code apart", async ({ page }) => {
  const { refuse } = await server(page);
  await open(page, "signIn");
  await passwordStep(page);
  for (const [refusal, text] of [
    [refusals.wrong, "The two-factor code is wrong. Enter the current code."],
    [refusals.used, "This code was already used. Wait up to 30 seconds for the next one."],
    [refusals.blocked, "Too many wrong codes. Try again in 30 min or enter a backup code. If it was not you, someone knows your password: change it."],
  ] as const) {
    refuse(refusal);
    await code(page).fill("123456");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(notice(page)).toHaveText(`Sign-in failed: ${text}`);
  }
});

test("a code sent after its password step ended goes to a new one", async ({ page }) => {
  const { calls, refuse } = await server(page);
  await open(page, "signIn");
  await passwordStep(page);
  refuse(refusals.over, refusals.blocked);
  await code(page).fill("123456");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(notice(page)).toContainText("Too many wrong codes.");
  expect(calls.map(call => [call.path, call.body.continuation_token])).toEqual([
    ["/auth/signin/finish", undefined],
    ["/auth/signin/totp", "continuation-1"],
    ["/auth/signin/finish", undefined],
    ["/auth/signin/totp", "continuation-2"],
  ]);
});

test("a code that was taken is not sent again with the password", async ({ page }) => {
  const { calls } = await server(page);
  await open(page, "signIn");
  await passwordStep(page);
  await code(page).fill("123456");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(notice(page)).toContainText("Device enrollment capability is missing.");
  await expect(code(page)).toHaveCount(0);
  await passwordStep(page);
  await expect(code(page)).toHaveValue("");
  const passwords = calls.filter(call => call.path === "/auth/signin/finish");
  expect(passwords.map(call => call.body.totp_code ?? null)).toEqual([null, null]);
});

test("turning TOTP off sends one code to both of its steps, and never a backup code", async ({ page }) => {
  const { calls, refuse } = await server(page);
  await open(page, "settings", "ru", "security");
  await page.getByRole("button", { name: "TOTP Включено" }).click();
  await page.getByPlaceholder("Текущий пароль для защищённых изменений").fill("synthetic password");
  const disable = page.getByRole("button", { name: "Отключить TOTP" });
  await code(page).fill("ABCD-EFGH-IJKL-MNOP");
  await disable.click();
  await expect(notice(page)).toContainText("резервный код здесь не подходит");
  expect(calls).toEqual([]);

  refuse(refusals.blocked);
  await code(page).fill("123456");
  await disable.click();
  await expect(notice(page)).toHaveText("Не удалось отключить TOTP: Слишком много неверных кодов. Попробуйте через 30 мин. или введите резервный код. Если коды вводили не вы, кто-то знает ваш пароль: смените его.");

  await disable.click();
  await expect(notice(page)).toHaveText("TOTP отключён.");
  expect(calls.slice(-2)).toEqual([
    { path: "/auth/reauth/finish", body: expect.objectContaining({ totp_code: "123456" }) },
    { path: "/auth/totp/disable", body: { reauth_token: "proof", code: "123456" } },
  ]);
});

test("sessions are revoked where they are listed, each with a code of its own", async ({ page }) => {
  const { calls } = await server(page);
  await open(page, "settings", "en", "devices");
  await page.getByPlaceholder("Current password for protected changes").fill("synthetic password");
  await code(page).fill("123456");
  const revoke = page.getByRole("button", { name: "Revoke", exact: true });
  await revoke.click();
  await expect(notice(page)).toHaveText("Session revoked.");
  // The code is spent; the password stays for the next session.
  await expect(code(page)).toHaveValue("");
  await revoke.click();
  await expect(notice(page)).toHaveText("Failed to revoke session: Enter your current two-factor or backup code.");
  expect(calls.map(call => call.path)).toEqual(["/auth/reauth/finish", "/auth/revoke"]);
});
