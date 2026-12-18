// What the page says for the engine's codes, in English and Russian: the error
// codes of the engine protocol, the reasons a space stopped syncing, and the
// server's reasons for refusing an edit. The meaning follows the desktop app's
// dictionary. An unknown code gets the general phrase with the code.
import { HttpStatusError, RequestTimeoutError, ResponseTooLargeError } from "../api/msgpack";
import { RotationError, type RotationErrorCode } from "../api/rotation";
import { RELOAD_TEXT, VaultSupersededError } from "../engine/client";
import type { EngineError, EngineErrorCode } from "../engine/protocol";

export type TextLocale = "en" | "ru";

/** A phrase in both languages. */
export interface Phrase {
  en: string;
  ru: string;
}

/** Why a space stopped syncing (`SyncStopReason::code()`). */
export type StopReasonCode =
  | "offline"
  | "rate_limited"
  | "unavailable"
  | "session_ended"
  | "access_refused"
  | "access_lost"
  | "space_trashed"
  | "missing_key"
  | "invalid_history"
  | "storage"
  | "read_too_slow";

/** The reason a space stopped, as its state says it. */
export const STOP_REASON_TEXT: Record<StopReasonCode, Phrase> = {
  offline: { en: "No connection", ru: "Нет соединения" },
  rate_limited: { en: "The server asks to wait", ru: "Сервер просит подождать" },
  unavailable: { en: "The server is not responding", ru: "Сервер не отвечает" },
  session_ended: { en: "The session ended, sign in again", ru: "Сеанс закончился, войдите снова" },
  access_refused: { en: "The server refused access", ru: "Сервер отказал в доступе" },
  access_lost: { en: "Access to the space was removed", ru: "Доступ к пространству закрыт" },
  space_trashed: { en: "The space is in the trash", ru: "Пространство в корзине" },
  missing_key: { en: "The key of the space is missing", ru: "Нет ключа пространства" },
  invalid_history: { en: "The history of the space cannot be verified", ru: "Историю пространства не удаётся проверить" },
  storage: { en: "Local data could not be read or written", ru: "Не удалось прочитать или записать локальные данные" },
  read_too_slow: {
    en: "The connection is too slow for an entry of this space; Kamori tries again later",
    ru: "Соединение слишком медленное для записи этого пространства; Kamori повторит попытку позже",
  },
};

/** Why the page's catalog could not describe one space; the engine's stops are above. */
export type CatalogStopCode = "space_key_unreadable" | "space_details_unavailable";

/** The reason the catalog could not describe a space, as its state says it. */
export const CATALOG_STOP_TEXT: Record<CatalogStopCode, Phrase> = {
  space_key_unreadable: { en: "The key of the space could not be read", ru: "Не удалось прочитать ключ пространства" },
  space_details_unavailable: {
    en: "The server's details of the space could not be loaded",
    ru: "Не удалось загрузить с сервера сведения о пространстве",
  },
};

/**
 * Why the catalog could not describe a space at `step`: its key could not be read,
 * or the server's details of it could not be loaded. A vault that a newer Kamori
 * took is no fault of the space: it ends the whole catalog, and the page asks to
 * be reloaded.
 */
export function catalogStopOf(step: "key" | "details", error: unknown): CatalogStopCode {
  if (error instanceof VaultSupersededError) throw error;
  return step === "key" && !(error instanceof HttpStatusError || error instanceof RequestTimeoutError || error instanceof TypeError)
    ? "space_key_unreadable"
    : "space_details_unavailable";
}

/** Why the catalog could not describe a space, in words. */
export function catalogStopText(code: CatalogStopCode, locale: TextLocale): string {
  return CATALOG_STOP_TEXT[code][locale];
}

/**
 * What a page shows in place of its data screen when its engine could never use this
 * window's storage (`storage_unavailable` before any call was served), as in a private
 * window. Once the engine has served, the same code means the storage is busy.
 */
export const STORAGE_UNAVAILABLE_TEXT: Phrase = {
  en: "This browser window cannot keep Kamori data, as in a private window. Kamori does not work without it here: open Kamori in a normal window.",
  ru: "Это окно браузера не может хранить данные Kamori — как приватное окно. Без этого Kamori здесь не работает: откройте Kamori в обычном окне.",
};

/**
 * What a page shows in place of its data screen when the engine could open this
 * window's private file system but not use the cache in it: the disk is full, or
 * the browser's storage failed. That may pass: the page tries again by itself.
 */
export const STORAGE_FAULT_TEXT: Record<TextLocale, { title: string; body: string }> = {
  en: {
    title: "Kamori cannot use this device's storage right now",
    body: "Kamori could not read or write its data on this device: the disk may be full, or the browser's storage failed. Kamori tries again by itself, and your data stays where it is.",
  },
  ru: {
    title: "Kamori сейчас не может использовать хранилище этого устройства",
    body: "Kamori не удалось прочитать или записать свои данные на этом устройстве: возможно, диск заполнен или хранилище браузера дало сбой. Kamori повторяет попытку сама, а ваши данные остаются на месте.",
  },
};

/**
 * Why the engine could not use this window's storage (`storage_unavailable`): the
 * window has no private file system for it, as in a private window ("window"), or
 * the device's storage failed under a cache it could reach ("fault").
 */
export function storageFaultKind(error: { message?: string }): "window" | "fault" {
  // `OpfsSAHError::NotSupported` names a browser without sync access handles.
  return /no storage manager|no private file system|open the private file system|sync access handles require a supported/.test(error.message ?? "")
    ? "window"
    : "fault";
}

/**
 * The notice of a cache that was set aside, in every tab of the account until the
 * user hides it. The engine cannot read a set-aside cache, so it cannot tell whether
 * edits waited in it: "may".
 */
export const SET_ASIDE_TEXT: Record<TextLocale, { title: string; body: string; dismiss: string }> = {
  en: {
    title: "The local copy of your data was set aside",
    body: "Kamori could not read the copy of your data in this browser, so it set the copy aside and is loading your data from the server again. Edits made in this browser that had not been sent yet may not have been sent: they could not be read and stay in the set-aside copy on this device.",
    dismiss: "Hide this notice",
  },
  ru: {
    title: "Локальная копия данных отложена",
    body: "Kamori не удалось прочитать копию ваших данных в этом браузере, поэтому она отложена, а данные заново загружаются с сервера. Правки из этого браузера, которые ещё не были отправлены, могли не отправиться: их не удалось прочитать, и они остаются в отложенной копии на этом устройстве.",
    dismiss: "Скрыть уведомление",
  },
};

/**
 * Edits of this account left unsent in this browser under an earlier API address
 * (`unsentElsewhere`), named at sign-in and unlock. They stay where they are.
 */
export function unsentElsewhereText(address: string, locale: TextLocale): string {
  return locale === "ru"
    ? `В этом браузере остались неотправленные правки этого аккаунта для сервера ${address}. Они не удалены; отправить их может только Kamori, работающий с этим сервером.`
    : `This browser still has edits of this account that were not sent to the server ${address}. They are not deleted; only Kamori working with that server can send them.`;
}

/** What the engine said at log out about the edits not sent yet. */
export type UnsentAtLogout = "none" | "some" | "unknown";

/**
 * What a log out says, in parts: whether the server confirmed it (without that, the
 * page has signed out on this device and logs out on the server when it answers),
 * that this browser no longer unlocks the data by itself, and what stays unsent.
 * Without the confirmation the session may still be live on the server (no
 * connection, or a failure of the server's own): a privacy fact the user is told.
 * Its expiry slides with every use, so it ends by itself only after 90 days without
 * use (the server's default, `KAMORI_REFRESH_TOKEN_TTL_SECONDS`); the user is also
 * told where to end it now (Settings → Devices & sessions).
 */
export const LOGOUT_TEXT: Record<"confirmed" | "pending" | "nextSignIn" | "unsent" | "maybeUnsent", Phrase> = {
  confirmed: { en: "Logged out.", ru: "Вы вышли из аккаунта." },
  pending: {
    en: "Logged out on this device, but the server did not confirm it. Kamori ends the session on the server when it answers. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.",
    ru: "Выход выполнен на этом устройстве, но сервер его не подтвердил. Kamori завершит сеанс на сервере, когда тот ответит. Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori.",
  },
  nextSignIn: {
    en: "This browser no longer unlocks your data by itself: the next sign-in here needs your password or your Data Recovery Kit.",
    ru: "Этот браузер больше не открывает ваши данные сам: для следующего входа здесь понадобится пароль или Data Recovery Kit.",
  },
  unsent: {
    en: "Edits not sent yet stay on this device and are sent after your next sign-in in this browser.",
    ru: "Ещё не отправленные правки остаются на этом устройстве и будут отправлены после следующего входа в этом браузере.",
  },
  maybeUnsent: {
    en: "Edits not sent yet, if there are any, stay on this device and are sent after your next sign-in in this browser.",
    ru: "Неотправленные правки, если они есть, остаются на этом устройстве и будут отправлены после следующего входа в этом браузере.",
  },
};

/** The whole message of a log out. */
export function logoutText(confirmed: boolean, unsent: UnsentAtLogout, locale: TextLocale): string {
  const parts = [LOGOUT_TEXT[confirmed ? "confirmed" : "pending"], LOGOUT_TEXT.nextSignIn];
  if (unsent === "some") parts.push(LOGOUT_TEXT.unsent);
  else if (unsent === "unknown") parts.push(LOGOUT_TEXT.maybeUnsent);
  return parts.map((phrase) => phrase[locale]).join(" ");
}

/** Every code of the engine protocol, as an error of a call says it: one sentence each. */
export const ENGINE_ERROR_TEXT: Record<EngineErrorCode, Phrase> = {
  // No promise of a retry: these also answer one-shot actions (a space created, an invite).
  offline: { en: "There is no connection. Try again later.", ru: "Нет соединения. Повторите попытку позже." },
  rate_limited: { en: "The server asks to wait. Try again later.", ru: "Сервер просит подождать. Повторите попытку позже." },
  unavailable: { en: "The server is not responding. Try again later.", ru: "Сервер не отвечает. Повторите попытку позже." },
  session_ended: { en: "Your session has ended. Sign in again.", ru: "Сеанс завершён. Войдите снова." },
  access_refused: {
    en: "The server refused access. Try again; if this repeats, sign in again.",
    ru: "Сервер отказал в доступе. Повторите попытку; если это повторится, войдите снова.",
  },
  access_lost: { en: "Access to the space was removed.", ru: "Доступ к пространству закрыт." },
  space_trashed: { en: "The space is in the trash.", ru: "Пространство в корзине." },
  missing_key: {
    en: "This device does not have the key of the space yet. Sync and try again.",
    ru: "У этого устройства ещё нет ключа пространства. Синхронизируйте и повторите попытку.",
  },
  invalid_history: { en: "The history of the space cannot be verified.", ru: "Историю пространства не удаётся проверить." },
  storage: {
    en: "Kamori could not read or write the data on this device.",
    ru: "Kamori не удалось прочитать или записать данные на этом устройстве.",
  },
  read_too_slow: {
    en: "The connection is too slow to receive an entry of this space. Nothing was lost; try again on a faster connection.",
    ru: "Соединение слишком медленное, чтобы получить запись этого пространства. Ничего не потеряно; повторите попытку при более быстром соединении.",
  },
  cache_unreadable: {
    en: "The local copy of your data could not be read. Reload the page: Kamori sets it aside and loads the data from the server again.",
    ru: "Локальную копию данных не удалось прочитать. Обновите страницу: Kamori отложит её и заново загрузит данные с сервера.",
  },
  // As the error of a call: the engine has served before, so the storage is there, but
  // another worker still holds its files (a tab handing the engine over).
  storage_unavailable: {
    en: "Kamori's data is busy in another tab. Try again in a moment.",
    ru: "Данные Kamori заняты другой вкладкой. Повторите попытку через минуту.",
  },
  account_changed: {
    en: "Another account signed in in another tab.",
    ru: "В другой вкладке выполнен вход в другой аккаунт.",
  },
  protocol_mismatch: RELOAD_TEXT,
  not_approved: {
    en: "This device is not approved for encrypted changes yet.",
    ru: "Это устройство ещё не подтверждено для зашифрованных изменений.",
  },
  branch_changed: {
    en: "The item changed since you opened it. Open it again and repeat your change.",
    ru: "Элемент изменился, пока он был открыт. Откройте его снова и повторите изменение.",
  },
  edit_changed: {
    en: "The edit changed while you were deciding. Check what will be deleted and confirm again.",
    ru: "Правка изменилась, пока вы решали. Проверьте, что будет удалено, и подтвердите снова.",
  },
  not_restorable: {
    en: "This item cannot be restored: its contents are not on this device.",
    ru: "Этот элемент нельзя восстановить: его содержимого нет на этом устройстве.",
  },
  engine_restarted: {
    en: "Kamori restarted while doing this. Try again.",
    ru: "Kamori перезапустился во время этого действия. Повторите попытку.",
  },
  handover_failed: {
    en: "Another Kamori tab did not let go of the data in time. Try again, or close the other tab.",
    ru: "Другая вкладка Kamori не освободила данные вовремя. Повторите попытку или закройте другую вкладку.",
  },
  api_origin_refused: {
    en: "This page's server address is not the one this Kamori app is built for. Reload Kamori from its own address.",
    ru: "Адрес сервера на этой странице не тот, для которого собрано это приложение Kamori. Откройте Kamori заново с его собственного адреса.",
  },
  internal: {
    en: "Kamori could not finish this because of an internal error.",
    ru: "Kamori не удалось выполнить это действие из-за внутренней ошибки.",
  },
  space_full: {
    en:
      "This space is almost out of room: items cannot be created or changed, only deleted. " +
      "Deleting does not free any room. The owner of the server can make room by raising the limit; " +
      "new items can be created in a new space.",
    ru:
      "В этом пространстве почти не осталось места: создавать и менять элементы нельзя, удалять можно. " +
      "Удаление место не освобождает. Место освободит владелец сервера, подняв предел; " +
      "новые элементы можно создавать в новом пространстве.",
  },
  owner_storage_full: {
    en: "The owner of this space is running out of room: items cannot be created or changed, only deleted. Let the owner know.",
    ru: "У владельца пространства кончается место: создавать и менять элементы нельзя, удалять можно. Сообщите владельцу.",
  },
};

/** The server's reasons for refusing an edit, as a held edit says them. */
export const HELD_REASON_TEXT: Record<string, Phrase> = {
  space_read_only: { en: "You can only read this space", ru: "Вам разрешено только читать это пространство" },
  space_membership_ended: { en: "You are no longer a member of this space", ru: "Вы больше не участник этого пространства" },
  space_trashed: { en: "The space is in the trash", ru: "Пространство в корзине" },
  forbidden: { en: "You are not allowed to change this space", ru: "Вам нельзя менять это пространство" },
  quota_exceeded: { en: "The limit of the space was reached", ru: "Достигнут лимит пространства" },
  conflict: { en: "The server found the edit in conflict", ru: "Сервер счёл правку конфликтующей" },
  device_revoked: { en: "This device was removed from the account", ru: "Это устройство отключено от аккаунта" },
  operation_id_conflict: {
    en: "The server already holds another edit with the same id",
    ru: "Сервер уже хранит другую правку с таким же номером",
  },
  invalid_request: { en: "The server did not accept the request", ru: "Сервер не принял запрос" },
  invalid_operation: { en: "The server did not accept the edit", ru: "Сервер не принял правку" },
  payload_too_large: { en: "The edit is too large", ru: "Правка слишком большая" },
};

/**
 * Kamori's codes in a refusal of the page's own requests (`HttpStatusError.code`), such
 * as a space created or an invite redeemed: the server's message is English.
 */
export const SERVER_CODE_TEXT: Record<string, Phrase> = {
  invalid_request: { en: "The server did not accept the request.", ru: "Сервер не принял запрос." },
  unauthenticated: ENGINE_ERROR_TEXT.access_refused,
  forbidden: { en: "You are not allowed to do this.", ru: "Вам нельзя это делать." },
  conflict: {
    en: "The server found a conflict with another change. Sync and try again.",
    ru: "Сервер обнаружил конфликт с другим изменением. Синхронизируйте и повторите попытку.",
  },
  operation_id_conflict: {
    en: "The server already holds another change with the same id.",
    ru: "Сервер уже хранит другое изменение с таким же номером.",
  },
  quota_exceeded: { en: "A limit was reached.", ru: "Достигнут лимит." },
  // Creating a space or taking one over from its owner, never sent again by itself.
  space_limit_reached: {
    en: "This account already owns as many spaces as the server allows, counting those in the trash.",
    ru: "У этого аккаунта уже столько пространств, сколько разрешает сервер, включая пространства в корзине.",
  },
  not_found: {
    en: "The server could not find this. Sync and try again.",
    ru: "Сервер не нашёл это. Синхронизируйте и повторите попытку.",
  },
  space_read_only: { en: "You can only read this space.", ru: "Вам разрешено только читать это пространство." },
  space_membership_ended: { en: "You are no longer a member of this space.", ru: "Вы больше не участник этого пространства." },
  space_trashed: { en: "The space is in the trash.", ru: "Пространство в корзине." },
  device_revoked: { en: "This device was removed from the account.", ru: "Это устройство отключено от аккаунта." },
  stale_key_epoch: {
    en: "The keys of the space changed. Sync and try again.",
    ru: "Ключи пространства сменились. Синхронизируйте и повторите попытку.",
  },
  rate_limited: ENGINE_ERROR_TEXT.rate_limited,
  payload_too_large: { en: "The request is too large.", ru: "Запрос слишком большой." },
  server_busy: { en: "The server is busy. Try again later.", ru: "Сервер занят. Повторите попытку позже." },
  internal_error: {
    en: "The server could not finish this because of an internal error. Try again later.",
    ru: "Сервер не смог выполнить это из-за внутренней ошибки. Повторите попытку позже.",
  },
};

/** The refusals and outcomes of a key rotation for an invite or a removal (`RotationError`). */
export const ROTATION_ERROR_TEXT: Record<RotationErrorCode, Phrase> = {
  invite_quota_exceeded: {
    en: "Nobody can be invited: this space is almost out of room. Every invite writes a copy of all items.",
    ru: "Пригласить нельзя: в пространстве почти не осталось места. Каждое приглашение записывает копию всех элементов.",
  },
  // Past the bounds of one key change: neither waiting nor deleting items helps.
  invite_too_large: {
    en: "Nobody can be invited: this space is too large for a new member to be added in this version. Its items and members are unchanged.",
    ru: "Пригласить нельзя: пространство слишком велико, чтобы добавить нового участника в этой версии. Его элементы и участники не изменились.",
  },
  // A removal is refused for storage only when the server cannot count it; never the
  // invite's words, and nothing for the user to free.
  removal_quota_exceeded: {
    en: "The member was not removed: the server could not check this space's storage. Nothing changed; try again later.",
    ru: "Участник не удалён: сервер не смог проверить место пространства. Ничего не изменилось; повторите позже.",
  },
  rotation_conflict: {
    en: "The space changed during the key change. Try again later.",
    ru: "Пространство изменилось во время смены ключей. Повторите позже.",
  },
  // A device that skipped the log before a removal without snapshots cannot name every
  // stream (C57): waiting does not help, another device does.
  rotation_history_missing: {
    en: "Members cannot be changed from this device: it does not have the space's older items, from before a member was removed without a copy of them. Do it from a device that has them; this one gets them in a later version of Kamori. Nothing changed.",
    ru: "С этого устройства нельзя изменить участников: у него нет старых элементов пространства, записанных до удаления участника без копии. Сделайте это с устройства, где они есть; это устройство получит их в одной из следующих версий Kamori. Ничего не изменилось.",
  },
  // The body never went out: the server has nothing of it.
  rotation_not_started: {
    en: "The key change was not sent: too little time was left for it. Nothing changed; try again.",
    ru: "Смена ключей не отправлена: на неё не хватило времени. Ничего не изменилось; повторите.",
  },
  // Neither "it happened" nor "it did not": the server did not say.
  rotation_unconfirmed: {
    en: "The server did not confirm the key change. Sync and try again.",
    ru: "Смена ключей не подтверждена сервером. Синхронизируйте и повторите.",
  },
};

/**
 * A space whose member was removed without copies of its items (the `unsnapshotted`
 * marker of its metadata). Shown for as long as the marker is there.
 */
export const UNSNAPSHOTTED_NOTICE_TEXT: Phrase = {
  en: "A member was removed without a copy of the items: the server was out of room. Devices connected later do not see the older items yet; nothing was deleted.",
  ru: "Участник удалён без копии элементов: на сервере не хватило места. Устройства, подключённые позже, пока не увидят старые элементы; ничего не удалено.",
};

/**
 * The same notice for a space that was too large for one key change: only stage 4
 * lifts that, and nobody can be invited until then.
 */
export const UNSNAPSHOTTED_TOO_LARGE_NOTICE_TEXT: Phrase = {
  en: "A member was removed without a copy of the items: the space is too large for one key change. Devices connected later do not see the older items yet, and nobody can be invited in this version; nothing was deleted.",
  ru: "Участник удалён без копии элементов: пространство слишком велико для одной смены ключей. Устройства, подключённые позже, пока не увидят старые элементы, а пригласить в него в этой версии нельзя; ничего не удалено.",
};

/** The standing notice of a space left without snapshots, naming why. */
export const unsnapshottedNoticeText = (reason: "no_room" | "too_large", locale: TextLocale): string =>
  (reason === "too_large" ? UNSNAPSHOTTED_TOO_LARGE_NOTICE_TEXT : UNSNAPSHOTTED_NOTICE_TEXT)[locale];

/** A request of the page that the server did not answer in time (`RequestTimeoutError`). */
export const REQUEST_TIMEOUT_TEXT: Phrase = {
  en: "The server did not answer in time. Try again later.",
  ru: "Сервер не ответил вовремя. Повторите попытку позже.",
};

/** An answer larger than any the server sends (`ResponseTooLargeError`): a proxy's, not Kamori's. */
export const RESPONSE_TOO_LARGE_TEXT: Phrase = {
  en: "The server sent an answer too large to read. Check the network you are on.",
  ru: "Сервер прислал слишком большой ответ. Проверьте подключение к сети.",
};

const has = <K extends string>(table: Record<K, Phrase>, code: string): code is K =>
  Object.prototype.hasOwnProperty.call(table, code);

/** The general phrase for a code the page does not know. */
export const generalText = (code: string, locale: TextLocale): string =>
  locale === "ru"
    ? `Kamori не удалось выполнить это действие (${code}).`
    : `Kamori could not finish this (${code}).`;

/** Why a space stopped syncing, in words. */
export function stopReasonText(code: string, locale: TextLocale): string {
  return has(STOP_REASON_TEXT, code) ? STOP_REASON_TEXT[code][locale] : generalText(code, locale);
}

/** Why the server refused a held edit, in words. */
export function heldReasonText(code: string, locale: TextLocale): string {
  if (has(HELD_REASON_TEXT, code)) return HELD_REASON_TEXT[code][locale];
  return locale === "ru" ? `Сервер отклонил правку (код: ${code})` : `The server refused the edit (code: ${code})`;
}

/** The phrase of an engine error's code. */
export function engineCodeText(code: string, locale: TextLocale): string {
  return has(ENGINE_ERROR_TEXT, code) ? ENGINE_ERROR_TEXT[code][locale] : generalText(code, locale);
}

/** An engine error: a plain object with a code, not an `Error`. */
export const isEngineError = (error: unknown): error is EngineError =>
  typeof error === "object" &&
  error !== null &&
  !(error instanceof Error) &&
  typeof (error as EngineError).code === "string";

/**
 * The server refused a request of the page (an `HttpStatusError`, or any error with an
 * HTTP status), and the Kamori code its body carried, if any.
 */
const httpRefusalOf = (error: unknown): { status: number; code: string | null } | null => {
  if (!(error instanceof Error) || !("status" in error)) return null;
  const status = Number((error as { status: unknown }).status);
  if (!Number.isFinite(status)) return null;
  const code = (error as { code?: unknown }).code;
  return { status, code: typeof code === "string" && code ? code : null };
};

/**
 * An engine error, a refusal of the server, a timeout, or any other failure, as the
 * page says it. A known code gets its phrase; an unknown one the general phrase with
 * the code (for a refusal without Kamori's body, its HTTP status). No text of the
 * server reaches the user. Any other error says its own message: the page throws
 * those itself, with the text already in the user's language.
 */
export function engineErrorText(error: unknown, locale: TextLocale): string {
  if (isEngineError(error)) return engineCodeText(error.code, locale);
  if (error instanceof RotationError) return ROTATION_ERROR_TEXT[error.code][locale];
  if (error instanceof RequestTimeoutError) return REQUEST_TIMEOUT_TEXT[locale];
  if (error instanceof ResponseTooLargeError) return RESPONSE_TOO_LARGE_TEXT[locale];
  if (error instanceof VaultSupersededError) return RELOAD_TEXT[locale];
  const refusal = httpRefusalOf(error);
  if (refusal) {
    // Kamori's 401 for a token just refreshed refuses access; it does not end the session.
    if (refusal.status === 401) return ENGINE_ERROR_TEXT.access_refused[locale];
    if (refusal.code) {
      if (has(SERVER_CODE_TEXT, refusal.code)) return SERVER_CODE_TEXT[refusal.code][locale];
      return engineCodeText(refusal.code, locale);
    }
    if (refusal.status === 429) return ENGINE_ERROR_TEXT.rate_limited[locale];
    if (refusal.status >= 500) return ENGINE_ERROR_TEXT.unavailable[locale];
    return generalText(`HTTP ${refusal.status}`, locale);
  }
  return error instanceof Error ? error.message : String(error);
}

/**
 * The server's codes when it refuses to redeem an invite, where the generic text
 * would mislead. `invalid_request` is a wrong, used up or expired code. `conflict`
 * is only the owner of the space redeeming its own invite (`AlreadyOwner`), so
 * "sync and try again" would be wrong advice there.
 */
export const INVITE_REDEEM_TEXT: Record<string, Phrase> = {
  invalid_request: {
    en: "The invite code is invalid or has expired.",
    ru: "Код приглашения неверен или истёк.",
  },
  conflict: {
    en: "You are the owner of this space. Its invite codes are for other people.",
    ru: "Вы владелец этого пространства. Его коды приглашения — для других людей.",
  },
};

/**
 * Why redeeming an invite failed, as the page says it. Only a refusal of the server
 * (`HttpStatusError`) is read by its code; any other failure gets `engineErrorText`.
 */
export function inviteRedeemErrorText(error: unknown, locale: TextLocale): string {
  if (error instanceof HttpStatusError && error.code && has(INVITE_REDEEM_TEXT, error.code)) {
    return INVITE_REDEEM_TEXT[error.code][locale];
  }
  return engineErrorText(error, locale);
}

/** The same text in both languages, for a store that the page shows later. */
export function bothLanguages(text: (locale: TextLocale) => string): Phrase {
  return { en: text("en"), ru: text("ru") };
}
