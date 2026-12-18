import { describe, expect, test } from "bun:test";
import { calendarOccurrencesOnDay, dateTimeFormat, occurrencesInRange } from "./pim.ts";

const viewerZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
const pad = (value) => value.toString().padStart(2, "0");
const compact = (date) => `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}T${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}00`;
const utc = (date) => ({ type: "record", value: { kind: "utc", utc: `${compact(date)}Z` } });
// The core lists a zoned time without its instant.
const zoned = (date, timezone) => ({ type: "record", value: { kind: "zoned_datetime", local: compact(date), timezone } });
const allDayValue = (date) => ({ type: "record", value: { kind: "date", date: `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}` } });
const event = (index, fields) => ({
  spaceId: "s", resourceId: `event-${index}`, kind: "calendar_event", title: `Event ${index}`, completed: false,
  headOperationId: `head-${index}`, conflict: false, fields: { title: { type: "text", value: `Event ${index}` }, ...fields },
});

/** A month of 500 events: single and recurring, timed (UTC and zoned) and all-day, with exceptions. */
const monthOfEvents = (zones = ["America/New_York", "Asia/Tbilisi", "Europe/Berlin"]) => {
  const items = [];
  for (let index = 0; index < 500; index += 1) {
    const day = 1 + (index % 30);
    const start = new Date(Date.UTC(2026, 10, day, 6 + (index % 12), (index % 4) * 15));
    const end = new Date(start.getTime() + 45 * 60_000);
    const zone = zones[index % zones.length];
    switch (index % 5) {
      case 0: items.push(event(index, { starts_at: utc(start), ends_at: utc(end) })); break;
      case 1: items.push(event(index, { starts_at: zoned(start, zone), ends_at: zoned(end, zone) })); break;
      case 2: items.push(event(index, { starts_at: allDayValue(start), ends_at: allDayValue(new Date(start.getTime() + 86_400_000)) })); break;
      case 3: {
        const series = new Date(Date.UTC(2026, 9, 1 + (index % 28), 9 + (index % 8)));
        const seriesEnd = new Date(series.getTime() + 3_600_000);
        const skipped = new Date(series.getTime() + 5 * 7 * 86_400_000);
        const moved = new Date(series.getTime() + 6 * 7 * 86_400_000);
        items.push(event(index, {
          starts_at: zoned(series, zone), ends_at: zoned(seriesEnd, zone),
          recurrence_rule: { type: "text", value: "FREQ=WEEKLY" },
          recurrence_exdates: { type: "records", value: [{ kind: "zoned_datetime", local: compact(skipped), timezone: zone }] },
          recurrence_overrides: { type: "records", value: [{
            recurrence_id_kind: "zoned_datetime", recurrence_id_local: compact(moved), recurrence_id_timezone: zone,
            starts_at_kind: "zoned_datetime", starts_at_local: compact(new Date(moved.getTime() + 86_400_000)), starts_at_timezone: zone,
            ends_at_kind: "zoned_datetime", ends_at_local: compact(new Date(moved.getTime() + 86_400_000 + 3_600_000)), ends_at_timezone: zone,
            title: `Moved ${index}`,
          }] },
        }));
        break;
      }
      default: {
        const series = new Date(Date.UTC(2026, 10, 1 + (index % 20), 7));
        items.push(event(index, {
          starts_at: utc(series), ends_at: utc(new Date(series.getTime() + 1_800_000)),
          recurrence_rule: { type: "text", value: "FREQ=DAILY;COUNT=10" },
        }));
      }
    }
  }
  return items;
};
// The month view's grid: six weeks from the Monday before the 1st of November 2026.
const gridStart = new Date(2026, 9, 26);
const gridEnd = new Date(2026, 11, 7);
const dayKey = (day) => `${day.getFullYear()}-${pad(day.getMonth() + 1)}-${pad(day.getDate())}`;

describe("calendar view", () => {
  test("a_month_with_500_events_is_computed_under_200_ms", () => {
    const items = monthOfEvents();
    // Warm up: the first pass also compiles the code and makes the zones' formatters.
    occurrencesInRange(items, gridStart, gridEnd, viewerZone);
    const runs = 5;
    const started = performance.now();
    for (let run = 0; run < runs; run += 1) occurrencesInRange(items, gridStart, gridEnd, viewerZone);
    const average = (performance.now() - started) / runs;
    // A CI runner is shared and several times slower than a developer machine, and its
    // speed varies between runs: there the limit is three times as high, so the test
    // fails only for a real slowdown (the per-day computation took seconds), not for noise.
    const limit = process.env.CI ? 600 : 200;
    expect(average).toBeLessThan(limit);
  });

  test("formatters_are_reused", () => {
    const short = dateTimeFormat("ru", "UTC", { timeStyle: "short" });
    expect(dateTimeFormat("ru", "UTC", { timeStyle: "short" })).toBe(short);
    expect(dateTimeFormat("en", "UTC", { timeStyle: "short" })).not.toBe(short);
    expect(dateTimeFormat("ru", "Asia/Tbilisi", { timeStyle: "short" })).not.toBe(short);
    expect(dateTimeFormat("ru", "UTC", { dateStyle: "medium", timeStyle: "short" })).not.toBe(short);
    expect(short.format(new Date(Date.UTC(2026, 10, 4, 19, 30)))).toBe("19:30");

    // Expanding events in zones makes one formatter per zone, once.
    const items = monthOfEvents(["Pacific/Auckland", "Asia/Kolkata"]);
    const Original = Intl.DateTimeFormat;
    let made = 0;
    Intl.DateTimeFormat = new Proxy(Original, {
      construct(target, args, newTarget) { made += 1; return Reflect.construct(target, args, newTarget); },
      apply(target, self, args) { made += 1; return Reflect.apply(target, self, args); },
    });
    let first;
    let second;
    try {
      occurrencesInRange(items, gridStart, gridEnd, viewerZone);
      first = made;
      occurrencesInRange(items, gridStart, gridEnd, viewerZone);
      second = made - first;
    } finally {
      Intl.DateTimeFormat = Original;
    }
    expect(first).toBeLessThanOrEqual(2);
    expect(second).toBe(0);
  });

  test("a_range_shows_what_each_of_its_days_shows", () => {
    // The range is expanded in one pass; each day lists what a one-day view lists, in its order.
    const items = monthOfEvents();
    const view = occurrencesInRange(items, gridStart, gridEnd, viewerZone);
    for (let day = gridStart; day < gridEnd; day = new Date(day.getFullYear(), day.getMonth(), day.getDate() + 1)) {
      const expected = items
        .flatMap((item) => calendarOccurrencesOnDay(item.fields, day).map((occurrence) => ({ item, occurrence })))
        .sort((left, right) => left.occurrence.startsAt.getTime() - right.occurrence.startsAt.getTime());
      const listed = view.get(dayKey(day)) ?? [];
      expect(listed.map((row) => [row.item.resourceId, row.occurrence])).toEqual(expected.map((row) => [row.item.resourceId, row.occurrence]));
    }
    expect([...view.keys()].every((key) => key >= dayKey(gridStart) && key < dayKey(gridEnd))).toBe(true);
  });
});
