import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";

// Every way the web app starts a session must end what the last sign-out left on the
// device (`SIGNED_OUT_KEY`, `LOGOUT_PENDING_KEY`): `announceSignIn` clears both, and
// the engine client's tests show it. Here, every place that keeps a new session's
// token is checked to announce the account first. The layout's automatic restore is
// the one other place, and it never runs while a sign-out is recorded.

const source = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

/** The body of the function that holds `index`, from its `const name = async (` on. */
function functionAround(text, index) {
  const start = text.lastIndexOf("= async (", index);
  return { name: text.slice(text.lastIndexOf("const ", start), start).trim(), body: text.slice(start, index) };
}

describe("every path that starts a session clears the device's sign-out", () => {
  test("the_password_and_passkey_sign_ins_announce_the_account_before_keeping_the_token", () => {
    const text = source("../components/app/SignInModal.svelte");
    expect(text).toMatch(/const announceAccount = async \(username: string\) => \{[^}]*announceSignIn\(scope\);/);
    const starts = [...text.matchAll(/tokenStore\.setAccessToken\(/g)].map((match) => functionAround(text, match.index));
    expect(starts.map((start) => start.name)).toEqual(["const completePasswordSignin", "const signinWithPasskey"]);
    for (const start of starts) expect(start.body).toContain("await announceAccount(");
  });

  test("sign_up_and_recovery_start_no_session_and_send_the_user_to_the_sign_in", () => {
    for (const path of ["../components/app/SignUpModal.svelte", "../components/app/AccountRecovery.svelte"]) {
      const text = source(path);
      expect(text).not.toContain("setAccessToken(");
      expect(text).not.toMatch(/accessToken: (?!null)/);
    }
  });

  test("the_layout_restores_a_session_only_while_no_sign_out_is_recorded", () => {
    const text = source("../../routes/app/+layout.svelte");
    const restore = text.slice(text.indexOf("const restoreSession = async"), text.indexOf("const onPageShow"));
    expect(restore).toContain("if ($appState.accessToken || !automaticRestoreAllowed()) return;");
    expect(restore.indexOf("automaticRestoreAllowed()")).toBeLessThan(restore.indexOf("cloudApi.refresh("));
  });
});
