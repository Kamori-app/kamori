import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";

import * as pim from "./pim.ts";
import {
  dateToIcalendarUtc,
  intervalOccursOnDay,
  localDateTimeToTemporal,
  localDateTimeToIcalendarUtc,
  changedFields,
  editedFields,
  keepUntouched,
  touchedFields,
  pimValuesEqual,
  recurringIntervalOccursOnDay,
  temporalToDate,
  temporalToInputValue,
} from "./pim.ts";

describe("PIM text", () => {
  test("pim.ts reads no iCalendar or vCard text: the core does", () => {
    for (const name of ["projectionFields", "projectionProperty", "unescapeProjectionText"]) {
      expect(pim[name]).toBeUndefined();
    }
  });
});

describe("PIM edits", () => {
  const text = (value) => ({ type: "text", value });
  const cleared = { type: "null" };

  test("a cleared field is the same as an absent one, and records ignore key order", () => {
    expect(pimValuesEqual(undefined, cleared)).toBe(true);
    expect(pimValuesEqual({ type: "null" }, cleared)).toBe(true);
    expect(pimValuesEqual(undefined, text(""))).toBe(false);
    expect(pimValuesEqual(
      { type: "records", value: [{ value: "a@example.invalid", label: "home" }] },
      { type: "records", value: [{ label: "home", value: "a@example.invalid" }] },
    )).toBe(true);
    expect(pimValuesEqual({ type: "text_list", value: ["a"] }, { type: "text_list", value: ["a", "b"] })).toBe(false);
  });

  test("an edit carries only the fields that differ from the stored version", () => {
    const stored = { title: text("Old"), notes: text("Kept"), priority: { type: "integer", value: 4 } };
    expect(changedFields(stored, {
      title: text("New"), notes: text("Kept"), priority: { type: "integer", value: 4 }, location: cleared,
    })).toEqual({ title: text("New") });
  });

  test("a saved edit of an event or task is stamped, a contact's is not, and a new item carries every field", () => {
    const now = new Date("2027-01-02T03:04:05Z");
    const stored = { title: text("Old"), notes: text("Kept") };
    const requested = { title: text("New"), notes: text("Kept") };
    expect(editedFields("task", stored, requested, now)).toEqual({ title: text("New"), dtstamp: text("20270102T030405Z") });
    expect(editedFields("calendar_event", stored, requested, now)).toEqual({ title: text("New"), dtstamp: text("20270102T030405Z") });
    expect(editedFields("contact", stored, requested, now)).toEqual({ title: text("New") });
    expect(editedFields("contact", undefined, requested, now)).toEqual(requested);
  });

  // Which inputs of a form make each field, as an editor names them.
  const fieldInputs = { title: ["title"], starts_at: ["allDay", "start"], ends_at: ["allDay", "end"], emails: ["emails"] };
  const opened = { title: "Old", allDay: false, start: "2026-01-05T09:00", end: "2026-01-05T09:00", emails: [{ label: "home", value: "a@example.invalid" }] };

  test("a field is the user's change only when the user edited one of its inputs", () => {
    expect([...touchedFields(fieldInputs, opened, { ...opened, title: "New" })]).toEqual(["title"]);
    expect([...touchedFields(fieldInputs, opened, { ...opened, allDay: true }).values()].sort()).toEqual(["ends_at", "starts_at"]);
    expect([...touchedFields(fieldInputs, opened, { ...opened, emails: [{ label: "home", value: "b@example.invalid" }] })]).toEqual(["emails"]);
    // Changed and taken back: not a change.
    expect([...touchedFields(fieldInputs, opened, structuredClone(opened))]).toEqual([]);
  });

  test("without the inputs the form opened with, no field is the user's change", () => {
    expect([...touchedFields(fieldInputs, undefined, { ...opened, title: "New" })]).toEqual([]);
    const stored = { title: text("Old"), notes: text("  Kept  ") };
    const form = keepUntouched({ title: text("New"), notes: text("Kept") }, new Set(), stored);
    expect(form).toEqual(stored);
    // The save then names nothing but its time stamp.
    expect(editedFields("task", stored, form, new Date("2027-01-02T03:04:05Z"))).toEqual({ dtstamp: text("20270102T030405Z") });
  });

  test("a field the user did not touch keeps its stored value, whatever the form made of it", () => {
    // The form showed the categories joined by commas and would split one that holds a comma.
    const stored = {
      title: text("Old"),
      categories: { type: "text_list", value: ["Research, unusual", "External"] },
      notes: text("Trailing space "),
    };
    const submitted = {
      title: text("New"),
      categories: { type: "text_list", value: ["Research", "unusual", "External"] },
      notes: text("Trailing space"),
      // The core left out a priority JavaScript cannot hold; the form showed none.
      priority: { type: "integer", value: 0 },
    };
    // An untouched field the core does not list is left out: a cleared one would
    // remove the line the core could not read when an edit carries the whole form.
    expect(keepUntouched(submitted, new Set(["title"]), stored)).toEqual({
      title: text("New"),
      categories: stored.categories,
      notes: stored.notes,
    });
    // A field the user changed is the user's.
    expect(keepUntouched({ ...submitted, notes: text("Changed") }, new Set(["title", "notes"]), stored).notes).toEqual(text("Changed"));
  });
});

describe("PIM dates", () => {
  test("encodes browser dates as compact UTC iCalendar values", () => {
    expect(dateToIcalendarUtc(new Date("2026-08-23T12:34:56Z"))).toBe(
      "20260823T123456Z",
    );
    expect(localDateTimeToIcalendarUtc("2026-08-23T12:34")).toMatch(
      /^\d{8}T\d{6}Z$/,
    );
    expect(() => localDateTimeToIcalendarUtc("2026-02-30T12:34")).toThrow(
      /does not exist/i,
    );
  });

  test("reads the core's zoned date-time, which carries no UTC instant", () => {
    // The core lists an imported DTSTART;TZID=Asia/Tbilisi:20260828T183000 so.
    const startsAt = {
      type: "record",
      value: { kind: "zoned_datetime", local: "20260828T183000", timezone: "Asia/Tbilisi" },
    };
    expect(temporalToDate(startsAt)?.toISOString()).toBe("2026-08-28T14:30:00.000Z");
    expect(temporalToInputValue(startsAt)).toBe("2026-08-28T18:30");
  });

  test("creates a typed temporal value from a browser-local input", () => {
    const temporal = localDateTimeToTemporal("2026-08-28T18:30");
    expect(temporal.kind).toBe("zoned_datetime");
    expect(temporal.local).toBe("20260828T183000");
    expect(temporal.utc).toMatch(/^\d{8}T\d{6}Z$/);
  });

  test("keeps an explicit IANA wall time and UTC instant consistent", () => {
    const temporal = localDateTimeToTemporal(
      "2026-08-28T18:30",
      "Asia/Tbilisi",
    );
    expect(temporal).toEqual({
      kind: "zoned_datetime",
      local: "20260828T183000",
      timezone: "Asia/Tbilisi",
      utc: "20260828T143000Z",
    });
  });

  test("treats event end as exclusive in calendar day views", () => {
    const start = new Date(2026, 7, 28);
    const exclusiveEnd = new Date(2026, 7, 29);
    expect(intervalOccursOnDay(start, exclusiveEnd, new Date(2026, 7, 28))).toBe(true);
    expect(intervalOccursOnDay(start, exclusiveEnd, new Date(2026, 7, 29))).toBe(false);
  });

  test("shows a zero-length event on its day, also one at midnight", () => {
    const midnight = new Date(2026, 7, 28);
    expect(intervalOccursOnDay(midnight, midnight, new Date(2026, 7, 28))).toBe(true);
    expect(intervalOccursOnDay(midnight, midnight, new Date(2026, 7, 27))).toBe(false);
    const nine = new Date(2026, 7, 28, 9);
    expect(intervalOccursOnDay(nine, nine, new Date(2026, 7, 28))).toBe(true);
    expect(intervalOccursOnDay(nine, nine, new Date(2026, 7, 29))).toBe(false);
  });

  test("expands recurring events and keeps events without DTEND visible", () => {
    const weeklyStart = {
      type: "record",
      value: { kind: "date", date: "2026-08-28" },
    };
    const weeklyEnd = {
      type: "record",
      value: { kind: "date", date: "2026-08-29" },
    };
    expect(recurringIntervalOccursOnDay(
      weeklyStart,
      weeklyEnd,
      "FREQ=WEEKLY",
      new Date(2026, 8, 4),
    )).toBe(true);
    expect(recurringIntervalOccursOnDay(
      weeklyStart,
      weeklyEnd,
      "FREQ=WEEKLY",
      new Date(2026, 8, 5),
    )).toBe(false);
    expect(recurringIntervalOccursOnDay(
      weeklyStart,
      undefined,
      "",
      new Date(2026, 7, 28),
    )).toBe(true);
  });
});


// These fixtures specify UTC calendar days. Isolate their viewer zone rather
// than changing process.env.TZ for the host suite or concurrent tests.
const recurringIntervalOccursOnUtcDay = (start, end, rule, day) => {
  const args = JSON.stringify([start, end, rule, [day.getFullYear(), day.getMonth(), day.getDate()]]);
  const probe = `
    import { recurringIntervalOccursOnDay } from ${JSON.stringify(new URL("./pim.ts", import.meta.url).pathname)};
    const [start, end, rule, day] = ${args};
    console.log(recurringIntervalOccursOnDay(start, end, rule, new Date(...day)));
  `;
  const result = Bun.spawnSync([process.execPath, "--eval", probe], { env: { ...process.env, TZ: "UTC" } });
  expect(result.exitCode).toBe(0);
  return JSON.parse(result.stdout.toString());
};

describe("timed recurrence across zones", () => {
  const zoned = (input, zone) => ({ type: "record", value: localDateTimeToTemporal(input, zone) });
  test("weekly Tbilisi 07:00 stays on Friday in a UTC browser", () => {
    const start = zoned("2026-08-28T07:00", "Asia/Tbilisi");
    const end = zoned("2026-08-28T07:30", "Asia/Tbilisi");
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 8, 3))).toBe(false);
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 8, 4))).toBe(true);
  });
  test("negative-offset midnight recurrence uses the actual next-day instant", () => {
    const start = zoned("2026-08-28T23:45", "America/Los_Angeles");
    const end = zoned("2026-08-29T00:15", "America/Los_Angeles");
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 8, 4))).toBe(false);
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 8, 5))).toBe(true);
  });
  test("weekly DST recurrence keeps local wall time when its UTC day changes", () => {
    const start = zoned("2026-10-23T19:30", "America/New_York");
    const end = zoned("2026-10-23T19:45", "America/New_York");
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 9, 30))).toBe(true);
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 10, 6))).toBe(false);
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY", new Date(2026, 10, 7))).toBe(true);
  });
});

describe("recurrence browser timezone isolation", () => {
  for (const browserZone of ["UTC", "Asia/Tbilisi", "America/Los_Angeles"]) {
    test(`compares zoned occurrences as actual instants under ${browserZone}`, () => {
      const probe = `
        import { localDateTimeToTemporal, recurringIntervalOccursOnDay } from ${JSON.stringify(new URL("./pim.ts", import.meta.url).pathname)};
        const fixtures = [
          ["2026-08-28T07:00", "2026-08-28T07:30", "Asia/Tbilisi", "2026-09-04T03:00:00Z"],
          ["2026-08-28T16:00", "2026-08-28T16:30", "America/Los_Angeles", "2026-09-04T23:00:00Z"],
          ["2026-10-23T19:30", "2026-10-23T19:45", "America/New_York", "2026-11-07T00:30:00Z"],
          ["2026-08-28T23:30", "2026-08-28T23:45", "Asia/Tbilisi", "2026-09-04T19:30:00Z"],
          // Browser DST changes after this instant but before the floating anchor.
          ["2026-10-25T11:30", "2026-10-25T11:45", "Asia/Tbilisi", "2026-11-01T07:30:00Z"],
        ];
        console.log(JSON.stringify(fixtures.map(([s, e, zone, instant]) => {
          const start = { type: "record", value: localDateTimeToTemporal(s, zone) };
          const end = { type: "record", value: localDateTimeToTemporal(e, zone) };
          const day = new Date(instant);
          return [-1, 0, 1].map(offset => recurringIntervalOccursOnDay(start, end, "FREQ=WEEKLY", new Date(day.getFullYear(), day.getMonth(), day.getDate() + offset)));
        })));
      `;
      const result = Bun.spawnSync([process.execPath, "--eval", probe], { env: { ...process.env, TZ: browserZone } });
      expect(result.exitCode).toBe(0);
      expect(JSON.parse(result.stdout.toString())).toEqual([
        [false, true, false], [false, true, false],
        [false, true, false], [false, true, false], [false, true, false],
      ]);
    });
  }
});

describe("zoned recurrence UTC UNTIL and COUNT", () => {
  const start = { type: "record", value: { kind: "zoned_datetime", local: "20260828T070000", timezone: "Asia/Tbilisi", utc: "20260828T030000Z" } };
  const end = { type: "record", value: { kind: "zoned_datetime", local: "20260828T073000", timezone: "Asia/Tbilisi", utc: "20260828T033000Z" } };
  test("UTC UNTIL includes an occurrence exactly at its instant", () => {
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY;UNTIL=20260904T030000Z", new Date(2026, 8, 4))).toBe(true);
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY;UNTIL=20260904T025959Z", new Date(2026, 8, 4))).toBe(false);
  });
  test("COUNT and weekday constraints still count the original anchor", () => {
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY;BYDAY=FR;COUNT=2", new Date(2026, 8, 4))).toBe(true);
    expect(recurringIntervalOccursOnUtcDay(start, end, "FREQ=WEEKLY;BYDAY=FR;COUNT=2", new Date(2026, 8, 11))).toBe(false);
  });
  test("positive offset after midnight occurs on the previous UTC day", () => {
    const s = { type: "record", value: localDateTimeToTemporal("2026-08-28T00:15", "Asia/Tbilisi") };
    const e = { type: "record", value: localDateTimeToTemporal("2026-08-28T00:45", "Asia/Tbilisi") };
    expect(recurringIntervalOccursOnUtcDay(s, e, "FREQ=WEEKLY", new Date(2026, 8, 3))).toBe(true);
    expect(recurringIntervalOccursOnUtcDay(s, e, "FREQ=WEEKLY", new Date(2026, 8, 4))).toBe(false);
  });
});

describe("expired zoned recurrence bounded work", () => {
  for (const [name, end, until, expected] of [
    ["expired short interval", "20260828T033000Z", "20260828T030000Z", []],
    ["last interval still overlaps despite old UNTIL", "26000828T033000Z", "20260828T030000Z", ["2026-08-28T03:00:00.000Z"]],
    ["retains every overlapping instance through inclusive UNTIL", "26000828T033000Z", "20260828T030001Z", ["2026-08-28T03:00:00.000Z", "2026-08-28T03:00:01.000Z"]],
  ]) {
    test(name, () => {
      const probe = `
        import { calendarOccurrencesOnDay } from ${JSON.stringify(new URL("./pim.ts", import.meta.url).pathname)};
        const start = { type: "record", value: { kind: "zoned_datetime", local: "20260828T070000", timezone: "Asia/Tbilisi", utc: "20260828T030000Z" } };
        const end = { type: "record", value: { kind: "utc", utc: ${JSON.stringify(end)} } };
        const fields = { starts_at: start, ends_at: end, recurrence_rule: { type: "text", value: "FREQ=SECONDLY;UNTIL=${until}" } };
        console.log(JSON.stringify(calendarOccurrencesOnDay(fields, new Date(2500, 7, 28)).map(value => value.startsAt.toISOString())));
      `;
      // Hundreds of years of SECONDLY expansion cannot finish before this generous
      // process deadline. Correctly bounded work needs only the expired rule's tail.
      const result = spawnSync(process.execPath, ["--eval", probe], {
        env: { ...process.env, TZ: "UTC" }, encoding: "utf8", timeout: 10000, killSignal: "SIGKILL",
      });
      expect(result.error).toBeUndefined();
      expect(result.status).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual(expected);
    }, 15000);
  }
});
