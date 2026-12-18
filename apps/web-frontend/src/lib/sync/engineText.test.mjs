import { describe, expect, test } from "bun:test";

import { HttpStatusError, RequestTimeoutError } from "../api/msgpack.ts";
import { VaultSupersededError } from "../engine/client.ts";
import {
  catalogStopOf,
  ENGINE_ERROR_TEXT,
  STOP_REASON_TEXT,
  bothLanguages,
  engineErrorText,
  heldReasonText,
  inviteRedeemErrorText,
  logoutText,
  STORAGE_FAULT_TEXT,
  stopReasonText,
  storageFaultKind,
} from "./engineText.ts";

// Every code of the engine protocol (`protocol.ts`, `EngineErrorCode`) and every
// reason a space stops (`SyncStopReason::code()`).
const ENGINE_CODES = [
  "offline", "rate_limited", "unavailable", "session_ended", "access_refused",
  "access_lost", "space_trashed", "missing_key", "invalid_history", "storage",
  "cache_unreadable", "storage_unavailable", "account_changed", "protocol_mismatch",
  "not_approved", "branch_changed", "edit_changed", "not_restorable", "engine_restarted",
  "handover_failed", "api_origin_refused", "internal", "space_full", "owner_storage_full",
  "read_too_slow",
];
const STOP_REASONS = [
  "offline", "rate_limited", "unavailable", "session_ended", "access_refused",
  "access_lost", "space_trashed", "missing_key", "invalid_history", "storage",
  "read_too_slow",
];

describe("the phrases of the engine's codes", () => {
  test("every_engine_code_has_its_own_phrase_in_both_languages", () => {
    expect(Object.keys(ENGINE_ERROR_TEXT).sort()).toEqual([...ENGINE_CODES].sort());
    const seen = { en: new Set(), ru: new Set() };
    for (const code of ENGINE_CODES) {
      for (const locale of ["en", "ru"]) {
        const text = engineErrorText({ code, message: "the engine's own words" }, locale);
        // No code is shown raw (a plain word such as "internal" may be part of a phrase).
        if (code.includes("_")) expect(text).not.toContain(code);
        expect(text).not.toContain("the engine's own words");
        expect(text).not.toContain("could not finish this (");
        expect(text).not.toContain("не удалось выполнить это действие (");
        seen[locale].add(text);
      }
      // Russian is not the English text.
      expect(engineErrorText({ code, message: "" }, "ru")).not.toBe(engineErrorText({ code, message: "" }, "en"));
    }
    expect(seen.en.size).toBe(ENGINE_CODES.length);
    expect(seen.ru.size).toBe(ENGINE_CODES.length);
  });

  test("the_carried_codes_say_what_happened", () => {
    expect(engineErrorText({ code: "not_restorable", message: "x" }, "en"))
      .toBe("This item cannot be restored: its contents are not on this device.");
    expect(engineErrorText({ code: "not_restorable", message: "x" }, "ru"))
      .toBe("Этот элемент нельзя восстановить: его содержимого нет на этом устройстве.");
    expect(engineErrorText({ code: "handover_failed", message: "x" }, "en"))
      .toBe("Another Kamori tab did not let go of the data in time. Try again, or close the other tab.");
    expect(engineErrorText({ code: "missing_key", message: "x" }, "en"))
      .toBe("This device does not have the key of the space yet. Sync and try again.");
    expect(engineErrorText({ code: "missing_key", message: "x" }, "ru"))
      .toBe("У этого устройства ещё нет ключа пространства. Синхронизируйте и повторите попытку.");
    // As an error of a call (the engine served before), the storage is busy, not missing.
    expect(engineErrorText({ code: "storage_unavailable", message: "x" }, "en"))
      .toBe("Kamori's data is busy in another tab. Try again in a moment.");
    expect(engineErrorText({ code: "storage_unavailable", message: "x" }, "ru"))
      .toBe("Данные Kamori заняты другой вкладкой. Повторите попытку через минуту.");
  });

  test("space_full_has_a_phrase", () => {
    expect(engineErrorText({ code: "space_full", message: "x" }, "ru")).toBe(
      "В этом пространстве почти не осталось места: создавать и менять элементы нельзя, удалять можно. " +
        "Удаление место не освобождает. Место освободит владелец сервера, подняв предел; " +
        "новые элементы можно создавать в новом пространстве.",
    );
    expect(engineErrorText({ code: "space_full", message: "x" }, "en")).toBe(
      "This space is almost out of room: items cannot be created or changed, only deleted. " +
        "Deleting does not free any room. The owner of the server can make room by raising the limit; " +
        "new items can be created in a new space.",
    );
  });

  test("owner_storage_full_has_a_phrase", () => {
    expect(engineErrorText({ code: "owner_storage_full", message: "x" }, "ru")).toBe(
      "У владельца пространства кончается место: создавать и менять элементы нельзя, удалять можно. Сообщите владельцу.",
    );
    expect(engineErrorText({ code: "owner_storage_full", message: "x" }, "en")).toBe(
      "The owner of this space is running out of room: items cannot be created or changed, only deleted. Let the owner know.",
    );
  });

  test("every_stop_reason_has_its_own_phrase", () => {
    expect(Object.keys(STOP_REASON_TEXT).sort()).toEqual([...STOP_REASONS].sort());
    for (const reason of STOP_REASONS) {
      if (reason.includes("_")) expect(stopReasonText(reason, "en")).not.toContain(reason);
      expect(stopReasonText(reason, "ru")).not.toBe(stopReasonText(reason, "en"));
    }
    expect(stopReasonText("unavailable", "en")).toBe("The server is not responding");
    expect(stopReasonText("unavailable", "ru")).toBe("Сервер не отвечает");
    expect(stopReasonText("rate_limited", "ru")).toBe("Сервер просит подождать");
    expect(stopReasonText("access_refused", "en")).toBe("The server refused access");
    expect(stopReasonText("brand_new", "en")).toBe("Kamori could not finish this (brand_new).");
  });

  test("a_held_edit_says_the_servers_reason_in_words", () => {
    expect(heldReasonText("forbidden", "en")).toBe("You are not allowed to change this space");
    expect(heldReasonText("space_read_only", "ru")).toBe("Вам разрешено только читать это пространство");
    expect(heldReasonText("invalid_operation", "en")).toBe("The server did not accept the edit");
    expect(heldReasonText("teapot", "en")).toBe("The server refused the edit (code: teapot)");
    expect(heldReasonText("teapot", "ru")).toBe("Сервер отклонил правку (код: teapot)");
  });

  test("a_401_after_a_good_refresh_is_said_in_words", () => {
    // The server's own message is English; the page says it in the user's language.
    const refused = new HttpStatusError("invalid access token", 401, { code: "unauthorized", request_id: "r" });
    expect(engineErrorText(refused, "en")).toBe("The server refused access. Try again; if this repeats, sign in again.");
    expect(engineErrorText(refused, "ru")).toBe("Сервер отказал в доступе. Повторите попытку; если это повторится, войдите снова.");
    expect(engineErrorText(new HttpStatusError("Service Unavailable", 503), "ru")).toBe("Сервер не отвечает. Повторите попытку позже.");
    // A one-shot action is not retried by itself: no phrase promises that.
    for (const phrase of Object.values(ENGINE_ERROR_TEXT)) expect(phrase.en).not.toContain("will try again");
  });

  test("a_timeout_of_the_page_is_said_in_words", () => {
    expect(engineErrorText(new RequestTimeoutError(), "en")).toBe("The server did not answer in time. Try again later.");
    expect(engineErrorText(new RequestTimeoutError(), "ru")).toBe("Сервер не ответил вовремя. Повторите попытку позже.");
  });

  test("a_kamori_refusal_is_said_by_its_code_not_the_servers_english", () => {
    const refusal = (status, code, message = "the server's own English") =>
      new HttpStatusError(message, status, { code, request_id: "r" });
    expect(engineErrorText(refusal(400, "invalid_request"), "en")).toBe("The server did not accept the request.");
    expect(engineErrorText(refusal(400, "invalid_request"), "ru")).toBe("Сервер не принял запрос.");
    expect(engineErrorText(refusal(409, "conflict"), "ru")).toBe("Сервер обнаружил конфликт с другим изменением. Синхронизируйте и повторите попытку.");
    expect(engineErrorText(refusal(403, "forbidden"), "en")).toBe("You are not allowed to do this.");
    expect(engineErrorText(refusal(403, "space_read_only"), "en")).toBe("You can only read this space.");
    expect(engineErrorText(refusal(409, "stale_key_epoch"), "ru")).toBe("Ключи пространства сменились. Синхронизируйте и повторите попытку.");
    expect(engineErrorText(refusal(503, "server_busy"), "en")).toBe("The server is busy. Try again later.");
    // A code the page does not know: the general phrase with the code, never the server's text.
    expect(engineErrorText(refusal(418, "teapot"), "en")).toBe("Kamori could not finish this (teapot).");
    expect(engineErrorText(refusal(418, "teapot"), "ru")).toBe("Kamori не удалось выполнить это действие (teapot).");
    // Kamori's 401 for a token just refreshed stays the refusal of access.
    expect(engineErrorText(refusal(401, "unauthenticated"), "en")).toBe("The server refused access. Try again; if this repeats, sign in again.");
    for (const code of ["invalid_request", "conflict", "not_found", "quota_exceeded", "internal_error", "payload_too_large"]) {
      expect(engineErrorText(refusal(400, code), "en")).not.toContain("the server's own English");
      expect(engineErrorText(refusal(400, code), "en")).not.toContain(`(${code})`);
    }
  });

  test("a_refusal_without_kamoris_body_is_said_by_its_status", () => {
    expect(engineErrorText(new HttpStatusError("Not Found", 404), "ru")).toBe("Kamori не удалось выполнить это действие (HTTP 404).");
  });

  test("a_plain_error_keeps_its_message", () => {
    expect(engineErrorText(new Error("Reader access does not allow changes."), "en")).toBe("Reader access does not allow changes.");
    expect(engineErrorText("plain", "en")).toBe("plain");
  });

  test("both_languages_are_kept_for_a_later_switch", () => {
    expect(bothLanguages((locale) => stopReasonText("offline", locale))).toEqual({ en: "No connection", ru: "Нет соединения" });
  });
});

describe("inviteRedeemErrorText", () => {
  const refusal = (status, code) =>
    new HttpStatusError("server text", status, { code, request_id: "r" });

  test("a_wrong_or_expired_code_is_said_as_such", () => {
    expect(inviteRedeemErrorText(refusal(400, "invalid_request"), "en")).toBe("The invite code is invalid or has expired.");
    expect(inviteRedeemErrorText(refusal(400, "invalid_request"), "ru")).toBe("Код приглашения неверен или истёк.");
  });

  test("the_owner_redeeming_their_own_invite_is_told_they_own_the_space", () => {
    const en = inviteRedeemErrorText(refusal(409, "conflict"), "en");
    const ru = inviteRedeemErrorText(refusal(409, "conflict"), "ru");
    expect(en).toBe("You are the owner of this space. Its invite codes are for other people.");
    expect(ru).toBe("Вы владелец этого пространства. Его коды приглашения — для других людей.");
    expect(en).not.toContain("Sync");
    expect(ru).not.toContain("Синхронизируйте");
  });

  test("other_actions_keep_the_generic_conflict_text", () => {
    expect(engineErrorText(refusal(409, "conflict"), "en")).toContain("Sync and try again");
  });

  test("only_a_refusal_of_the_server_is_read_by_its_code", () => {
    // A thing that only looks like a refusal is said as any other error.
    const lookalike = Object.assign(new Error("local failure"), { code: "conflict" });
    expect(inviteRedeemErrorText(lookalike, "en")).toBe("local failure");
    expect(inviteRedeemErrorText({ code: "invalid_request" }, "en")).not.toBe("The invite code is invalid or has expired.");
  });

  test("any_other_refusal_says_what_the_generic_text_says", () => {
    const tooMany = refusal(429, "rate_limited");
    expect(inviteRedeemErrorText(tooMany, "ru")).toBe(engineErrorText(tooMany, "ru"));
    expect(inviteRedeemErrorText(new RequestTimeoutError(), "en")).toBe(engineErrorText(new RequestTimeoutError(), "en"));
  });
});

describe("what a log out says", () => {
  test("every_log_out_says_the_next_sign_in_needs_the_password_or_the_recovery_kit", () => {
    for (const confirmed of [true, false]) {
      expect(logoutText(confirmed, "none", "en")).toContain("the next sign-in here needs your password or your Data Recovery Kit");
      expect(logoutText(confirmed, "none", "ru")).toContain("для следующего входа здесь понадобится пароль или Data Recovery Kit");
    }
    expect(logoutText(true, "none", "en")).toBe(
      "Logged out. This browser no longer unlocks your data by itself: the next sign-in here needs your password or your Data Recovery Kit.",
    );
  });

  test("a_log_out_the_server_did_not_confirm_says_so", () => {
    // Offline or a failure of the server's own: never said to be confirmed.
    expect(logoutText(false, "none", "en")).toStartWith("Logged out on this device, but the server did not confirm it.");
    expect(logoutText(false, "none", "ru")).toStartWith("Выход выполнен на этом устройстве, но сервер его не подтвердил.");
    // The expiry of a session slides with every use: it ends by itself only after
    // 90 days without use (the server's default), and the text names that period.
    expect(logoutText(false, "none", "en")).toContain("If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.");
    expect(logoutText(false, "none", "ru")).toContain("Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori.");
    // The page sends the logout again (pendingLogout.ts), and says so first.
    expect(logoutText(false, "none", "en")).toStartWith("Logged out on this device, but the server did not confirm it. Kamori ends the session on the server when it answers. If nobody uses");
    expect(logoutText(false, "none", "ru")).toStartWith("Выход выполнен на этом устройстве, но сервер его не подтвердил. Kamori завершит сеанс на сервере, когда тот ответит. Если сеансом");
    expect(logoutText(false, "none", "en")).not.toContain("closes by itself");
    expect(logoutText(false, "none", "ru")).not.toContain("закроется сам");
    expect(logoutText(false, "none", "en")).not.toContain("Logged out.");
  });

  test("unsent_edits_are_said_to_stay_on_this_device", () => {
    expect(logoutText(true, "some", "en")).toEndWith("Edits not sent yet stay on this device and are sent after your next sign-in in this browser.");
    expect(logoutText(true, "some", "ru")).toEndWith("Ещё не отправленные правки остаются на этом устройстве и будут отправлены после следующего входа в этом браузере.");
    expect(logoutText(true, "none", "en")).not.toContain("Edits not sent");
    // When the engine could not say, the page says that some may stay.
    expect(logoutText(true, "unknown", "en")).toContain("if there are any, stay on this device");
    expect(logoutText(true, "unknown", "ru")).toContain("если они есть, остаются на этом устройстве");
  });
});

describe("what the page says when the engine cannot use the storage", () => {
  test("only_a_window_without_a_private_file_system_is_told_to_open_a_normal_window", () => {
    for (const message of [
      "open the cache: the browser has no storage manager",
      "the browser has no private file system",
      "open the private file system: SecurityError: The operation is insecure.",
      // `OpfsSAHError::NotSupported`: a browser without sync access handles never gets them.
      "open the cache storage: OPFS sync access handles require a supported dedicated worker in a secure context",
    ]) expect(storageFaultKind({ code: "storage_unavailable", message })).toBe("window");
    for (const message of [
      "grow the cache storage: QuotaExceededError: the disk is full",
      "open the cache storage: UnknownError: refused",
      "look for the cache: NotReadableError: I/O",
      "",
    ]) expect(storageFaultKind({ code: "storage_unavailable", message })).toBe("fault");
  });

  test("a_fault_is_told_as_one_that_kamori_tries_again_in_both_languages", () => {
    expect(STORAGE_FAULT_TEXT.en.title).toBe("Kamori cannot use this device's storage right now");
    expect(STORAGE_FAULT_TEXT.en.body).toContain("Kamori tries again by itself");
    expect(STORAGE_FAULT_TEXT.en.body).not.toContain("private window");
    expect(STORAGE_FAULT_TEXT.ru.title).toBe("Kamori сейчас не может использовать хранилище этого устройства");
    expect(STORAGE_FAULT_TEXT.ru.body).toContain("Kamori повторяет попытку сама");
  });
});

describe("catalog stops", () => {
  test("a_vault_a_newer_kamori_took_ends_the_catalog_instead_of_an_unreadable_key", () => {
    // The page has asked to reload: no space's key is unreadable, so none stops.
    const superseded = new VaultSupersededError({ cause: new DOMException("newer", "VersionError") });
    expect(() => catalogStopOf("key", superseded)).toThrow(superseded);
    expect(() => catalogStopOf("details", superseded)).toThrow(superseded);
    // The sync's failure says it in the page's language.
    expect(engineErrorText(superseded, "en")).toBe("Kamori was updated in another tab. Reload this page.");
    expect(engineErrorText(superseded, "ru")).toBe("Kamori обновился в другой вкладке. Обновите страницу.");
  });

  test("a_key_that_fails_locally_is_unreadable_and_a_request_that_fails_is_details", () => {
    expect(catalogStopOf("key", new DOMException("closed", "InvalidStateError"))).toBe("space_key_unreadable");
    expect(catalogStopOf("key", new Error("Invalid recovery key package"))).toBe("space_key_unreadable");
    expect(catalogStopOf("key", new HttpStatusError("server busy", 503))).toBe("space_details_unavailable");
    expect(catalogStopOf("key", new RequestTimeoutError())).toBe("space_details_unavailable");
    expect(catalogStopOf("key", new TypeError("Failed to fetch"))).toBe("space_details_unavailable");
    expect(catalogStopOf("details", new Error("any"))).toBe("space_details_unavailable");
  });
});
