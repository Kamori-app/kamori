import { describe, expect, test } from "bun:test";

import { encode } from "@msgpack/msgpack";

import { cloudApi } from "../api/cloud.ts";
import { HttpStatusError } from "../api/msgpack.ts";
import { keepUntouched } from "../pim.ts";
import {
  RegisteredKeys,
  SubmitAttempts,
  applyCatalog,
  bootstrapEngine,
  callAgain,
  catalogIsStale,
  EDIT_NOT_SAVED_TEXT,
  EDIT_NOT_SAVED_UPDATE_TEXT,
  editCutOffByEnd,
  editNotSavedText,
  engineErrorText,
  fetchCatalogLists,
  replaceSpaces,
  saveAttempt,
  saveEdit,
  saveThenShow,
  syncWithCatalog,
  trashEntry,
  viewItem,
} from "./engineSync.ts";

const SPACE_A = "00000000-0000-4000-8000-00000000000a";
const SPACE_B = "00000000-0000-4000-8000-00000000000b";
const SPACE_C = "00000000-0000-4000-8000-00000000000c";

const space = (spaceId, keyEpoch = 1, syncStartSeq = "0") => ({
  spaceId,
  name: `Space ${spaceId.slice(-1)}`,
  keyEpoch,
  key: new Uint8Array(32).fill(keyEpoch),
  syncStartSeq,
  readOnly: false,
});

/** An engine client whose calls are logged; `leader` says whether this tab owns the engine. */
function fakeClient({ leader = true, answers = {} } = {}) {
  const calls = [];
  const client = {
    leader,
    get isLeader() {
      return client.leader;
    },
    async call(method, args) {
      calls.push([method, args]);
      const answer = answers[method];
      if (typeof answer === "function") return answer(...args);
      return answer ?? null;
    },
  };
  return { client, calls, methods: () => calls.map(([method]) => method) };
}

describe("the catalog in the engine", () => {
  test("the owner registers new keys, forgets vanished spaces, remembers, holds, in that order", async () => {
    const keys = new RegisteredKeys();
    const { client, calls, methods } = fakeClient();
    await applyCatalog(client, keys, { spaces: [space(SPACE_A), space(SPACE_B)], listedIds: [SPACE_A, SPACE_B] });
    expect(methods()).toEqual(["registerSpaceKey", "registerSpaceKey", "rememberSpaces", "holdEditsOfMissingSpaces"]);
    expect(calls[0][1]).toEqual([SPACE_A, 1, space(SPACE_A).key, "0"]);

    calls.length = 0;
    // B left the account, A rotated its key, C is listed without a key on this device.
    await applyCatalog(client, keys, {
      spaces: [space(SPACE_A, 2, "17")],
      listedIds: [SPACE_A, SPACE_C],
    });
    expect(methods()).toEqual(["registerSpaceKey", "unregisterSpaceKey", "rememberSpaces", "holdEditsOfMissingSpaces"]);
    expect(calls[0][1]).toEqual([SPACE_A, 2, space(SPACE_A, 2).key, "17"]);
    expect(calls[1][1]).toEqual([SPACE_B]);
    expect(calls[2][1]).toEqual([[space(SPACE_A, 2, "17")]]);
    expect(calls[3][1]).toEqual([[SPACE_A, SPACE_C]]);
  });

  test("a_tab_that_lost_the_engine_during_the_catalog_stops_without_an_error", async () => {
    const keys = new RegisteredKeys();
    const { client } = fakeClient();
    await applyCatalog(client, keys, { spaces: [space(SPACE_A), space(SPACE_B)], listedIds: [SPACE_A, SPACE_B] });
    // The tab lets go of the engine: its catalog calls are refused, not forwarded.
    const refused = {
      get isLeader() { return false; },
      call: async () => { throw { code: "engine_restarted", message: "not the owner" }; },
    };
    let checks = 0;
    const losing = {
      get isLeader() { return checks++ < 1; },
      call: refused.call,
    };
    expect(await applyCatalog(losing, keys, { spaces: [space(SPACE_A)], listedIds: [SPACE_A] })).toBe(false);
    // The key it could not forget is still known as registered: the next owner's
    // catalog pass decides.
    expect(keys.epochOf(SPACE_B)).toBe(1);
  });

  test("a_space_the_catalog_could_not_describe_keeps_its_key_and_the_cache_list", async () => {
    const keys = new RegisteredKeys();
    const { client, calls, methods } = fakeClient();
    await applyCatalog(client, keys, { spaces: [space(SPACE_A), space(SPACE_B)], listedIds: [SPACE_A, SPACE_B] });
    calls.length = 0;
    // B's part of the catalog failed and this tab has no entry for it: its key stays
    // registered, and the cache's list of spaces is not replaced without it.
    const applied = await applyCatalog(client, keys, {
      spaces: [space(SPACE_A)],
      listedIds: [SPACE_A, SPACE_B],
      kept: [SPACE_B],
    });
    expect(applied).toBe(true);
    expect(methods()).toEqual(["holdEditsOfMissingSpaces"]);
    expect(calls[0][1]).toEqual([[SPACE_A, SPACE_B]]);
    expect(keys.epochOf(SPACE_B)).toBe(1);
  });

  test("a catalog this tab changed its spaces since touches no key and holds nothing", async () => {
    const keys = new RegisteredKeys();
    const { client, methods } = fakeClient();
    const old = { spaces: [space(SPACE_A)], listedIds: [SPACE_A] };
    await applyCatalog(client, keys, old);
    // The tab joins B and registers its key at once; the catalog it holds does not list B.
    keys.registered(SPACE_B, 1);
    const calls = methods().length;
    const applied = await applyCatalog(client, keys, old, () => false);
    expect(applied).toBe(false);
    expect(methods().slice(calls)).toEqual([]);
    expect(keys.epochOf(SPACE_B)).toBe(1);
  });

  test("an unchanged key is not registered again", async () => {
    const keys = new RegisteredKeys();
    const { client, methods, calls } = fakeClient();
    const catalog = { spaces: [space(SPACE_A)], listedIds: [SPACE_A] };
    await applyCatalog(client, keys, catalog);
    calls.length = 0;
    await applyCatalog(client, keys, catalog);
    expect(methods()).toEqual(["rememberSpaces", "holdEditsOfMissingSpaces"]);
  });

  test("a follower tab touches no key and asks for no handover", async () => {
    const keys = new RegisteredKeys();
    const { client, methods } = fakeClient({ leader: false });
    const applied = await applyCatalog(client, keys, { spaces: [space(SPACE_A)], listedIds: [SPACE_A] });
    expect(applied).toBe(false);
    expect(methods()).toEqual([]);
  });

  test("a tab that lets go of the engine midway stops before the next key", async () => {
    const keys = new RegisteredKeys();
    const { client, methods } = fakeClient();
    client.call = ((call) => async (method, args) => {
      const result = await call(method, args);
      client.leader = false;
      return result;
    })(client.call);
    const applied = await applyCatalog(client, keys, {
      spaces: [space(SPACE_A), space(SPACE_B)],
      listedIds: [SPACE_A, SPACE_B],
    });
    expect(applied).toBe(false);
    expect(methods()).toEqual(["registerSpaceKey"]);
  });
});

describe("the bootstrap", () => {
  const openOptions = { scope: "scope", masterKey: new Uint8Array(32), cloudBaseUrl: "http://127.0.0.1:1", deviceIdentity: { deviceId: "d", signingPrivateKey: new Uint8Array(32) }, account: "alice" };

  test("opens the engine, registers the catalog's keys, then remembers its spaces", async () => {
    const keys = new RegisteredKeys();
    const { client: engine, methods } = fakeClient();
    await bootstrapEngine(engine, { open: openOptions, catalog: { spaces: [space(SPACE_A)], listedIds: [SPACE_A] }, keys, onSetAside() {} });
    expect(methods()).toEqual(["open", "registerSpaceKey", "rememberSpaces"]);
    expect(keys.epochOf(SPACE_A)).toBe(1);
  });

  test("without a catalog it registers the spaces its cache remembers and tells the page", async () => {
    const keys = new RegisteredKeys();
    keys.registered(SPACE_B, 3);
    const cached = [
      { spaceId: SPACE_A, name: "Home", keyEpoch: 2, readOnly: false },
      { spaceId: SPACE_C, name: "Shared", keyEpoch: 1, readOnly: true },
    ];
    let told = null;
    const { client: engine, methods } = fakeClient({ answers: { registerRememberedSpaces: () => cached } });
    await bootstrapEngine(engine, { open: openOptions, catalog: null, keys, onSetAside() {}, onRemembered: (spaces) => (told = spaces) });
    expect(methods()).toEqual(["open", "registerRememberedSpaces"]);
    expect(told).toEqual(cached);
    // The engine knows these keys now, and no other: a later catalog forgets the ones it lacks.
    expect(keys.spaceIds().sort()).toEqual([SPACE_A, SPACE_C]);
    expect(keys.epochOf(SPACE_A)).toBe(2);
  });

  test("an unreadable cache is set aside and opened again, and the page is told", async () => {
    const keys = new RegisteredKeys();
    let opens = 0;
    const told = [];
    const { client: engine, methods, calls } = fakeClient({
      answers: {
        open: () => {
          opens += 1;
          if (opens === 1) throw { code: "cache_unreadable", message: "the key does not open the cache" };
          return null;
        },
        setAsideUnreadable: () => ({ generation: "1" }),
        registerRememberedSpaces: () => [],
      },
    });
    await bootstrapEngine(engine, { open: openOptions, catalog: null, keys, onSetAside: (generation) => (told.push(generation)) });
    expect(methods()).toEqual(["open", "setAsideUnreadable", "open", "registerRememberedSpaces"]);
    expect(calls[1][1]).toEqual([{ scope: "scope", masterKey: openOptions.masterKey }]);
    expect(told).toEqual(["1"]);
  });

  test("another failure to open is the bootstrap's failure", async () => {
    const { client: engine } = fakeClient({
      answers: { open: () => { throw { code: "storage_unavailable", message: "no OPFS" }; } },
    });
    await expect(
      bootstrapEngine(engine, { open: openOptions, catalog: null, keys: new RegisteredKeys(), onSetAside() {} }),
    ).rejects.toEqual({ code: "storage_unavailable", message: "no OPFS" });
  });
});

describe("an edit that is submitted again", () => {
  test("repeats the first attempt's operation until one succeeds", () => {
    const attempts = new SubmitAttempts();
    const first = attempts.idFor("editor-1");
    // The first attempt failed after the engine may have written it: the resubmit repeats it.
    expect(attempts.idFor("editor-1")).toBe(first);
    expect(attempts.idFor("editor-2")).not.toBe(first);
    attempts.settled("editor-1");
    expect(attempts.idFor("editor-1")).not.toBe(first);
  });

  test("a save that wrote is a success even if reading the view again fails", async () => {
    const shown = [];
    const saved = await saveThenShow(
      async () => "written",
      async () => {
        throw { code: "engine_restarted", message: "call again" };
      },
      (error) => shown.push(error.code),
    );
    expect(saved).toBe("written");
    expect(shown).toEqual(["engine_restarted"]);
  });

  test("a save that did not write fails, and the view is not read", async () => {
    let read = 0;
    await expect(saveThenShow(
      async () => {
        throw { code: "missing_key", message: "no key" };
      },
      async () => {
        read += 1;
      },
      () => {},
    )).rejects.toMatchObject({ code: "missing_key" });
    expect(read).toBe(0);
  });
});

describe("a resubmit with other fields", () => {
  const edit = (title, base = {}) => ({ kind: "task", ...base, fields: { title: { type: "text", value: title } } });
  /** An engine that keeps what each operation id wrote, as the core does. */
  const engine = () => {
    const written = new Map();
    const calls = [];
    let lose = 0;
    return {
      calls,
      written,
      loseNextAnswer() {
        lose += 1;
      },
      async upsert(spaceEdit, clientOpId) {
        calls.push({ edit: spaceEdit, clientOpId });
        const earlier = written.get(clientOpId);
        const saved = earlier ?? { operationId: clientOpId, itemId: spaceEdit.itemId ?? `item-${clientOpId}`, projectionId: "p" };
        if (!earlier) written.set(clientOpId, { ...saved, edit: spaceEdit });
        if (lose > 0) {
          lose -= 1;
          throw { code: "handover_failed", message: "answer lost" };
        }
        return { operationId: saved.operationId, itemId: saved.itemId, projectionId: saved.projectionId, repeated: Boolean(earlier) };
      },
    };
  };

  test("saves the current fields on top of the edit an earlier submit wrote", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    core.loseNextAnswer();
    await expect(saveAttempt(attempts, "editor-1", edit("First"), core.upsert)).rejects.toMatchObject({ code: "handover_failed" });

    const saved = await saveAttempt(attempts, "editor-1", edit("Second"), core.upsert);

    // The repeat answers the first write; the second fields go on top of it, once.
    expect(core.calls[1].clientOpId).toBe(core.calls[0].clientOpId);
    expect(core.calls).toHaveLength(3);
    const first = core.written.get(core.calls[0].clientOpId);
    expect(core.calls[2].clientOpId).not.toBe(core.calls[0].clientOpId);
    expect(core.calls[2].edit).toEqual(edit("Second", { itemId: first.itemId, projectionId: "p", expectedHeadOperationId: first.operationId }));
    expect(saved).toMatchObject({ itemId: first.itemId, repeated: false });
    expect(new Set([...core.written.values()].map((entry) => entry.itemId)).size).toBe(1);
  });

  test("a resubmit of the same fields repeats the first call only, whatever its time stamp", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    core.loseNextAnswer();
    const stamped = (stamp) => {
      const sameEdit = edit("Same");
      sameEdit.fields.dtstamp = { type: "text", value: stamp };
      return sameEdit;
    };
    // The time stamp of each submit is not a change of the user's.
    await expect(saveAttempt(attempts, "editor-1", stamped("20261206T100000Z"), core.upsert)).rejects.toBeDefined();
    const saved = await saveAttempt(attempts, "editor-1", stamped("20261206T100005Z"), core.upsert);
    expect(core.calls.map((call) => call.clientOpId)).toEqual([core.calls[0].clientOpId, core.calls[0].clientOpId]);
    expect(saved.repeated).toBe(true);
  });

  test("a first submit that wrote nothing is written with the current fields", async () => {
    const attempts = new SubmitAttempts();
    const failing = async () => {
      throw { code: "missing_key", message: "no key" };
    };
    await expect(saveAttempt(attempts, "editor-1", edit("First"), failing)).rejects.toBeDefined();
    const core = engine();
    await saveAttempt(attempts, "editor-1", edit("Second"), core.upsert);
    expect(core.calls).toHaveLength(1);
    expect(core.calls[0].edit).toEqual(edit("Second"));
  });

  // As an editor and AppWorkspace save: the form's fields, its untouched ones as stored.
  const field = (value) => ({ type: "text", value });
  const item = { resourceId: "item-1", projectionId: "p", headOperationId: "head-0" };
  const submitEditor = (attempts, core, stored, formFields, touched) =>
    saveEdit(attempts, "editor-1", "task", { ...item, fields: stored },
      keepUntouched(formFields, new Set(touched), stored), core.upsert);

  test("the edit on top of a stored version leaves out a line the core cannot read and the user did not touch", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    // The core left out PRIORITY:9007199254740993; the task editor shows it as none.
    const stored = { title: field("A") };
    const form = (title) => ({ title: field(title), priority: { type: "integer", value: 0 } });
    core.loseNextAnswer();
    await expect(submitEditor(attempts, core, stored, form("B"), ["title"])).rejects.toBeDefined();

    await submitEditor(attempts, core, stored, form("C"), ["title"]);

    // A cleared priority on top would remove the line the user never saw.
    expect(core.calls).toHaveLength(3);
    const { dtstamp: _stamp, ...onTop } = core.calls[2].edit.fields;
    expect(onTop).toEqual({ title: field("C") });
  });

  test("the edit on top of a stored version names only the fields the user changed", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    // Fields the core lists and the user never touches: rewritten, they would lose
    // the second CATEGORIES line's layout and the alarm the other client wrote.
    const stored = {
      title: field("A"),
      notes: field("  Bring notes  "),
      categories: { type: "text_list", value: ["Work, team", "Daily", "Second line"] },
      reminder_minutes: { type: "integer", value: 15 },
    };
    const form = (title, notes) => ({
      title: field(title),
      notes: field(notes),
      categories: { type: "text_list", value: ["Work", "team", "Daily", "Second line"] },
      reminder_minutes: { type: "integer", value: 15 },
    });
    core.loseNextAnswer();
    await expect(submitEditor(attempts, core, stored, form("B", "Bring notes"), ["title"])).rejects.toBeDefined();

    await submitEditor(attempts, core, stored, form("C", "Changed"), ["title", "notes"]);

    expect(core.calls).toHaveLength(3);
    const { dtstamp: _stamp, ...onTop } = core.calls[2].edit.fields;
    expect(onTop).toEqual({ title: field("C"), notes: field("Changed") });
  });

  test("an edit whose changes were taken back carries them back on top of the stored version", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    const field = (value) => ({ type: "text", value });
    const existing = { itemId: "item-1", projectionId: "p", expectedHeadOperationId: "head-0" };
    // Attempt 1 changes the title A -> B: only the changed field is sent, and the answer is lost.
    core.loseNextAnswer();
    await expect(saveAttempt(attempts, "editor-1", { kind: "task", ...existing, fields: { title: field("B") } }, core.upsert, {
      title: field("B"),
      notes: { type: "null" },
    })).rejects.toBeDefined();

    // Attempt 2 sets the title back to A and adds a note: its changes say nothing of the title.
    await saveAttempt(attempts, "editor-1", { kind: "task", ...existing, fields: { notes: field("X") } }, core.upsert, {
      title: field("A"),
      notes: field("X"),
    });

    // The stored version has title B: the edit on top of it carries every field of the form.
    expect(core.calls).toHaveLength(3);
    expect(core.calls[2].edit.fields).toEqual({ title: field("A"), notes: field("X") });
    expect(core.calls[2].edit.expectedHeadOperationId).toBe(core.calls[0].clientOpId);
  });

  test("a submit refused before its write does not count as what its id carries", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    const field = (value) => ({ type: "text", value });
    const form = (title) => ({ kind: "task", fields: { title: field(title) } });
    // 1: refused before any write (the owner has no key yet).
    await expect(saveAttempt(attempts, "editor-1", form("First"), async () => {
      throw { code: "missing_key", message: "no key" };
    })).rejects.toMatchObject({ code: "missing_key" });
    // 2: other fields, written under the same id, and the answer is lost.
    core.loseNextAnswer();
    await expect(saveAttempt(attempts, "editor-1", form("Second"), core.upsert)).rejects.toBeDefined();
    // 3: back to the first fields: the stored version is "Second", so they go on top.
    await saveAttempt(attempts, "editor-1", form("First"), core.upsert);

    const stored = [...core.written.values()].map((entry) => entry.edit.fields.title.value);
    expect(stored).toEqual(["Second", "First"]);
    expect(new Set([...core.written.values()].map((entry) => entry.itemId)).size).toBe(1);
  });

  test("a failure that may come after the write keeps what the id carries", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    core.loseNextAnswer();
    const field = (value) => ({ type: "text", value });
    await expect(saveAttempt(attempts, "editor-1", { kind: "task", fields: { title: field("Kept") } }, core.upsert)).rejects.toBeDefined();
    expect(attempts.sent("editor-1", "anything")).toBe(JSON.stringify({ title: field("Kept") }));
  });

  test("a follow-up whose answer is lost is repeated, and later fields go on top again", async () => {
    const attempts = new SubmitAttempts();
    const core = engine();
    core.loseNextAnswer();
    await expect(saveAttempt(attempts, "editor-1", edit("First"), core.upsert)).rejects.toBeDefined();
    // The repeat answers; the follow-up writes "Second" but its answer is lost.
    const upsert = async (spaceEdit, clientOpId) => {
      if (core.calls.length === 2) core.loseNextAnswer();
      return core.upsert(spaceEdit, clientOpId);
    };
    await expect(saveAttempt(attempts, "editor-1", edit("Second"), upsert)).rejects.toBeDefined();
    await saveAttempt(attempts, "editor-1", edit("Third"), core.upsert);
    const titles = [...core.written.values()].map((entry) => entry.edit.fields.title.value);
    expect(titles).toEqual(["First", "Second", "Third"]);
    expect(new Set([...core.written.values()].map((entry) => entry.itemId)).size).toBe(1);
    attempts.settled("editor-1");
    expect(attempts.idFor("editor-1")).not.toBe(core.calls[0].clientOpId);
  });
});

describe("a stale catalog", () => {
  const report = (reason) => ({ applied: "0", stopped: reason ? { reason, message: reason } : null, sendAgain: false });

  test("a space the server no longer gives this account makes the catalog stale", () => {
    for (const reason of ["space_trashed", "access_lost", "missing_key"]) {
      expect(catalogIsStale({ [SPACE_A]: report(null), [SPACE_B]: report(reason) })).toBe(true);
    }
  });

  test("a network failure does not", () => {
    expect(catalogIsStale({ [SPACE_A]: report("offline"), [SPACE_B]: report("unavailable"), [SPACE_C]: report(null) })).toBe(false);
    expect(catalogIsStale({})).toBe(false);
  });
});

describe("a call the engine restarted under", () => {
  test("is made again with the same arguments", async () => {
    const seen = [];
    let failures = 2;
    const result = await callAgain(async () => {
      seen.push("call");
      if (failures-- > 0) throw { code: "engine_restarted", message: "call again" };
      return "saved";
    });
    expect(result).toBe("saved");
    expect(seen.length).toBe(3);
  });

  test("gives up after a few times, so a call that traps every time cannot loop", async () => {
    let calls = 0;
    await expect(callAgain(async () => {
      calls += 1;
      throw { code: "engine_restarted", message: "call again" };
    })).rejects.toMatchObject({ code: "engine_restarted" });
    expect(calls).toBe(3);
  });

  test("any other error is not repeated", async () => {
    let calls = 0;
    await expect(callAgain(async () => {
      calls += 1;
      throw { code: "missing_key", message: "no key" };
    })).rejects.toMatchObject({ code: "missing_key" });
    expect(calls).toBe(1);
  });
});

describe("what the view shows", () => {
  test("a branch becomes an item of the editors", () => {
    expect(viewItem({
      spaceId: SPACE_A,
      itemId: "item",
      projectionId: "branch",
      headOperationId: "head",
      kind: "task",
      fields: { title: { type: "text", value: "Buy milk" }, completed: { type: "boolean", value: true } },
      payload: "BEGIN:VCALENDAR",
      conflict: true,
    })).toEqual({
      spaceId: SPACE_A,
      resourceId: "item",
      projectionId: "branch",
      kind: "task",
      title: "Buy milk",
      completed: true,
      fields: { title: { type: "text", value: "Buy milk" }, completed: { type: "boolean", value: true } },
      headOperationId: "head",
      conflict: true,
    });
  });

  test("a branch whose text the core cannot read is still listed", () => {
    const item = viewItem({
      spaceId: SPACE_A, itemId: "item", projectionId: "item", headOperationId: "head",
      kind: "contact", fields: null, payload: null, conflict: false,
    });
    expect(item.fields).toEqual({});
    expect(item.title).toBe("");
    expect(item.completed).toBe(false);
  });

  test("a deleted branch becomes a trash entry", () => {
    expect(trashEntry({
      spaceId: SPACE_A, itemId: "item", projectionId: "item", kind: "contact",
      tombstoneOperationId: "tomb", restorable: true,
      fields: { title: { type: "text", value: "Ada" } }, deletedAtMs: null,
    })).toEqual({
      spaceId: SPACE_A, itemId: "item", projectionId: "item", kind: "contact",
      title: "Ada", tombstoneOperationId: "tomb", restorable: true,
    });
  });

  test("the items of changed spaces are replaced and the others kept", () => {
    const current = [{ spaceId: SPACE_A, id: 1 }, { spaceId: SPACE_B, id: 2 }, { spaceId: SPACE_A, id: 3 }];
    expect(replaceSpaces(current, [SPACE_A], [{ spaceId: SPACE_A, id: 4 }])).toEqual([
      { spaceId: SPACE_B, id: 2 },
      { spaceId: SPACE_A, id: 4 },
    ]);
  });
});

describe("engine errors on the page", () => {
  test("a newer Kamori in another tab asks for a reload", () => {
    expect(engineErrorText({ code: "protocol_mismatch", message: "x" }, "en")).toBe("Kamori was updated in another tab. Reload this page.");
    expect(engineErrorText({ code: "protocol_mismatch", message: "x" }, "ru")).toBe("Kamori обновился в другой вкладке. Обновите страницу.");
  });

  test("an unknown code gets a general phrase that names it", () => {
    expect(engineErrorText({ code: "something_new", message: "moved" }, "en")).toBe("Kamori could not finish this (something_new).");
    expect(engineErrorText({ code: "something_new", message: "moved" }, "ru")).toBe("Kamori не удалось выполнить это действие (something_new).");
  });

  test("a plain error keeps its message", () => {
    expect(engineErrorText(new Error("Reader access does not allow changes."), "en")).toBe("Reader access does not allow changes.");
  });
});

describe("an edit the end of a session stops", () => {
  test("a_sign_out_another_accounts_sign_in_or_a_newer_tab_cuts_an_edit_off", () => {
    expect(editCutOffByEnd({ code: "session_ended", message: "the account signed out" })).toBe(true);
    expect(editCutOffByEnd({ code: "account_changed", message: "another account signed in" })).toBe(true);
    expect(editCutOffByEnd({ code: "protocol_mismatch", message: "a newer Kamori runs in another tab" })).toBe(true);
  });

  test("a_newer_kamori_says_it_was_an_update_not_the_session", () => {
    expect(editNotSavedText({ code: "protocol_mismatch", message: "newer" }, "en")).toBe(EDIT_NOT_SAVED_UPDATE_TEXT.en);
    expect(editNotSavedText({ code: "protocol_mismatch", message: "newer" }, "ru")).toBe(EDIT_NOT_SAVED_UPDATE_TEXT.ru);
    expect(EDIT_NOT_SAVED_UPDATE_TEXT.en).not.toContain("session");
    expect(editNotSavedText({ code: "session_ended", message: "ended" }, "en")).toBe(EDIT_NOT_SAVED_TEXT.en);
    expect(editNotSavedText({ code: "account_changed", message: "other" }, "ru")).toBe(EDIT_NOT_SAVED_TEXT.ru);
    expect(editNotSavedText(new Error("closed"), "en")).toBe(EDIT_NOT_SAVED_TEXT.en);
  });

  test("other_failures_do_not_cut_an_edit_off", () => {
    expect(editCutOffByEnd({ code: "missing_key", message: "no key" })).toBe(false);
    expect(editCutOffByEnd({ code: "engine_restarted", message: "call again" })).toBe(false);
    expect(editCutOffByEnd(new Error("The workspace changed."))).toBe(false);
    expect(editCutOffByEnd(undefined)).toBe(false);
  });

  test("the_notice_names_nothing_of_the_edit_in_both_languages", () => {
    expect(EDIT_NOT_SAVED_TEXT).toEqual({
      en: "An edit may not have been saved because the session ended. Check it after you sign in again.",
      ru: "Изменение могло не сохраниться, потому что сеанс завершился. Проверьте его после повторного входа.",
    });
  });
});

describe("the catalog of a pass", () => {
  const busyError = () => new HttpStatusError("busy", 503, { code: "server_busy", request_id: "r" });

  /** A pass whose catalog fails with `error`; records whether the engine synced. */
  async function passWithout(error, { leader = true, evenAsFollower = false, ends = false } = {}) {
    const synced = [];
    const outcome = await syncWithCatalog({
      fetchCatalog: async () => {
        throw error;
      },
      endsThePass: () => ends,
      engine: () => ({ isLeader: leader }),
      applyCatalog: async () => {
        throw new Error("there is no catalog to give");
      },
      syncSpaces: async () => {
        synced.push("syncSpaces");
        return { [SPACE_A]: { applied: "3" } };
      },
      evenAsFollower,
    }).catch((failure) => ({ thrown: failure }));
    return { synced, outcome };
  }

  // Ledger 223: an account's other reads can hold the server's budget, and the list of
  // spaces is refused while they do. The spaces the engine knows go on all the same.
  test("a_failed_spaces_refresh_keeps_syncing_remembered_spaces", async () => {
    const error = busyError();
    const { synced, outcome } = await passWithout(error);
    expect(synced).toEqual(["syncSpaces"]);
    expect(outcome.reports).toEqual({ [SPACE_A]: { applied: "3" } });
    expect(outcome.catalogFailed).toBe(true);
    expect(outcome.error).toBe(error);
    // A follower leaves it to the owner tab, unless it was asked to sync.
    expect((await passWithout(error, { leader: false })).synced).toEqual([]);
    expect((await passWithout(error, { leader: false, evenAsFollower: true })).synced).toEqual(["syncSpaces"]);
    // The end of the workspace or of the session is no such failure.
    const ended = await passWithout(error, { ends: true });
    expect(ended.synced).toEqual([]);
    expect(ended.outcome.thrown).toBe(error);
  });

  test("a_catalog_is_given_to_the_engine_before_it_syncs", async () => {
    const calls = [];
    const outcome = await syncWithCatalog({
      fetchCatalog: async () => ({ spaces: [space(SPACE_A)], listedIds: [SPACE_A] }),
      endsThePass: () => false,
      engine: () => ({ isLeader: true }),
      applyCatalog: async (_engine, catalog) => {
        calls.push(`apply ${catalog.listedIds.join()}`);
        return true;
      },
      syncSpaces: async () => {
        calls.push("syncSpaces");
        return {};
      },
    });
    expect(calls).toEqual([`apply ${SPACE_A}`, "syncSpaces"]);
    expect(outcome.catalogFailed).toBe(false);
    // A catalog that was not given (fetched across a change of spaces) syncs nothing.
    const skipped = await syncWithCatalog({
      fetchCatalog: async () => null,
      endsThePass: () => false,
      engine: () => ({ isLeader: true }),
      applyCatalog: async () => true,
      syncSpaces: async () => {
        throw new Error("not synced");
      },
    });
    expect(skipped.reports).toEqual({});
  });

  /** A server for the three lists; `/spaces` is busy `busyTimes` times first. */
  function listServer({ busyTimes = 0, delayMs = 0 } = {}) {
    const seen = { requests: [], inFlight: 0, most: 0 };
    let busy = busyTimes;
    globalThis.fetch = async (url) => {
      const path = new URL(String(url)).pathname;
      seen.requests.push(path);
      // `/spaces` and `/spaces/trash` take a place of the session's read budget.
      const budgeted = path === "/spaces" || path === "/spaces/trash";
      if (budgeted) seen.most = Math.max(seen.most, ++seen.inFlight);
      try {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        if (path === "/spaces" && busy > 0) {
          busy -= 1;
          return new Response(encode({ code: "server_busy", message: "busy", request_id: "r" }), {
            status: 503,
            headers: { "content-type": "application/msgpack", "retry-after": "5" },
          });
        }
        const body = path === "/spaces/recovery-key-packages" ? { packages: [] } : { spaces: [] };
        return new Response(encode(body), { status: 200, headers: { "content-type": "application/msgpack" } });
      } finally {
        if (budgeted) seen.inFlight -= 1;
      }
    };
    return seen;
  }

  const fast = { secondMs: 1, jitter: () => 0 };
  const lists = (options) => ({
    spaces: () => cloudApi.listSpaces("https://cloud.example", "token", options),
    recoveryPackages: () => cloudApi.listRecoveryKeyPackages("https://cloud.example", "token", options),
    trash: () => cloudApi.listTrashedSpaces("https://cloud.example", "token", options),
  });

  test("the_catalog_refresh_waits_out_a_busy_server", async () => {
    const originalFetch = globalThis.fetch;
    try {
      const seen = listServer({ busyTimes: 2 });
      const fetched = await fetchCatalogLists(lists({ readTiming: fast }));
      expect(fetched).toEqual({ spaces: { spaces: [] }, recoveryPackages: { packages: [] }, trash: { spaces: [] } });
      expect(seen.requests).toEqual(["/spaces", "/spaces", "/spaces", "/spaces/recovery-key-packages", "/spaces/trash"]);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  // The server keeps four budgeted reads of a session, shared by every tab and the
  // engine; a refresh of the catalog takes one at a time, and the page's other list
  // (a rotation's check) at most one more.
  test("the_page_never_runs_more_than_two_budgeted_reads", async () => {
    const originalFetch = globalThis.fetch;
    try {
      const seen = listServer({ delayMs: 15 });
      await Promise.all([
        fetchCatalogLists(lists({ readTiming: fast })),
        cloudApi.listSpaces("https://cloud.example", "token", { readTiming: fast }),
      ]);
      expect(seen.requests.filter((path) => path === "/spaces")).toHaveLength(2);
      expect(seen.most).toBeLessThanOrEqual(2);
      const alone = listServer({ delayMs: 15 });
      await fetchCatalogLists(lists({ readTiming: fast }));
      expect(alone.most).toBe(1);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
