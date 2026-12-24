import type { AppLocale } from "../i18n.ts";

/** How long a block lasts at most, for an answer that does not say it. */
const BLOCK_SECONDS = 60 * 60;

/**
 * An error to show in place of the server's refusal of a two-factor code, in the words
 * of the page; any other error is returned as it is. The server's text is English, and
 * its codes are in `services/second_factor.rs`.
 */
export const explainTwoFactorRefusal = (error: unknown, locale: AppLocale): unknown => {
  if (!error || typeof error !== "object") return error;
  const { code, retryAfter } = error as { code?: unknown; retryAfter?: number };
  const text = (en: string, ru: string) => new Error(locale === "ru" ? ru : en, { cause: error });
  switch (code) {
    case "two_factor_code_wrong":
      return text(
        "The two-factor code is wrong. Enter the current code.",
        "Неверный код двухфакторной аутентификации. Введите текущий код.",
      );
    case "two_factor_code_used":
      return text(
        "This code was already used. Wait up to 30 seconds for the next one.",
        "Этот код уже использован. Подождите следующего, до 30 секунд.",
      );
    // Codes count only after the right password, so a block that is not the owner's own
    // doing means that somebody else has it.
    case "two_factor_code_blocked": {
      const minutes = Math.max(1, Math.ceil((retryAfter ?? BLOCK_SECONDS) / 60));
      return text(
        `Too many wrong codes. Try again in ${minutes} min or enter a backup code. If it was not you, someone knows your password: change it.`,
        `Слишком много неверных кодов. Попробуйте через ${minutes} мин. или введите резервный код. Если коды вводили не вы, кто-то знает ваш пароль: смените его.`,
      );
    }
    default:
      return error;
  }
};
