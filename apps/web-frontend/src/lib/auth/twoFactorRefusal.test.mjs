import { expect, test } from "bun:test";

import { HttpStatusError } from "../api/msgpack.ts";
import { explainTwoFactorRefusal } from "./twoFactorRefusal.ts";

const refusal = (status, code, retryAfter) => {
  const error = new HttpStatusError("the server's English text", status, { code, request_id: "r" });
  error.retryAfter = retryAfter;
  return error;
};
const text = (error, locale) => explainTwoFactorRefusal(error, locale).message;

test("a refused two-factor code is explained in the language of the page", () => {
  const wrong = refusal(403, "two_factor_code_wrong");
  expect(text(wrong, "en")).toBe("The two-factor code is wrong. Enter the current code.");
  expect(text(wrong, "ru")).toBe("Неверный код двухфакторной аутентификации. Введите текущий код.");
  const used = refusal(409, "two_factor_code_used");
  expect(text(used, "en")).toBe("This code was already used. Wait up to 30 seconds for the next one.");
  expect(text(used, "ru")).toBe("Этот код уже использован. Подождите следующего, до 30 секунд.");
});

test("a block says how many minutes are left, and names the way past it", () => {
  const blocked = (seconds) => refusal(423, "two_factor_code_blocked", seconds);
  expect(text(blocked(3_541), "en")).toBe("Too many wrong codes. Try again in 60 min or enter a backup code. If it was not you, someone knows your password: change it.");
  expect(text(blocked(61), "ru")).toBe("Слишком много неверных кодов. Попробуйте через 2 мин. или введите резервный код. Если коды вводили не вы, кто-то знает ваш пароль: смените его.");
  expect(text(blocked(1), "ru")).toContain("через 1 мин.");
  // A proxy may drop the header.
  expect(text(blocked(undefined), "en")).toContain("in 60 min");
});

test("any other error stays as it is", () => {
  for (const error of [refusal(401, "unauthenticated"), refusal(429, "rate_limited", 60), new TypeError("offline"), "text", null]) {
    expect(explainTwoFactorRefusal(error, "ru")).toBe(error);
  }
});
