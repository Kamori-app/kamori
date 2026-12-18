import { RRule } from "rrule";

export type PimResourceKind = "calendar_event" | "task" | "contact";

export type PimValue =
  | { type: "text"; value: string }
  | { type: "integer"; value: number }
  | { type: "boolean"; value: boolean }
  | { type: "text_list"; value: string[] }
  | { type: "record"; value: Record<string, string> }
  | { type: "records"; value: Record<string, string>[] }
  | { type: "bytes"; value: Uint8Array }
  | { type: "null" };

export type PimTemporal =
  | { kind: "date"; date: string }
  | { kind: "utc"; utc: string }
  | { kind: "zoned_datetime"; local: string; timezone: string; utc: string };

export interface MaterializedPimItem {
  spaceId: string;
  resourceId: string;
  kind: PimResourceKind;
  title: string;
  completed: boolean;
  fields: Record<string, PimValue>;
  headOperationId: string;
  conflict: boolean;
  projectionId?: string;
}

const padDatePart = (value: number, width = 2): string =>
  value.toString().padStart(width, "0");

/** Converts an instant to the canonical UTC value used in iCalendar fields. */
export const dateToIcalendarUtc = (value: Date): string => {
  if (!Number.isFinite(value.getTime())) {
    throw new Error("Date-time is invalid.");
  }
  return [
    padDatePart(value.getUTCFullYear(), 4),
    padDatePart(value.getUTCMonth() + 1),
    padDatePart(value.getUTCDate()),
    "T",
    padDatePart(value.getUTCHours()),
    padDatePart(value.getUTCMinutes()),
    padDatePart(value.getUTCSeconds()),
    "Z",
  ].join("");
};

/**
 * Parses an HTML datetime-local value as wall-clock time in the user's current
 * timezone and rejects DST-normalized/nonexistent values instead of silently
 * saving a different appointment time.
 */
export const localDateTimeToIcalendarUtc = (value: string): string => {
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(value);
  if (!match) {
    throw new Error("Date-time must use the browser's local date-time format.");
  }
  const [, year, month, day, hour, minute, second = "00"] = match;
  const parts = [year, month, day, hour, minute, second].map(Number);
  const instant = new Date(
    parts[0],
    parts[1] - 1,
    parts[2],
    parts[3],
    parts[4],
    parts[5],
    0,
  );
  const roundTrip = [
    instant.getFullYear(),
    instant.getMonth() + 1,
    instant.getDate(),
    instant.getHours(),
    instant.getMinutes(),
    instant.getSeconds(),
  ];
  if (parts.some((part, index) => part !== roundTrip[index])) {
    throw new Error("This local date-time does not exist in the current timezone.");
  }
  return dateToIcalendarUtc(instant);
};

/**
 * Whether a field of an edit is the value already stored. A cleared field is the
 * same as an absent one; records compare without regard to the order of their keys.
 */
export const pimValuesEqual = (left: PimValue | undefined, right: PimValue): boolean => {
  if (right.type === "null") return left === undefined || left.type === "null";
  if (!left || left.type !== right.type) return false;
  if (left.type === "bytes" && right.type === "bytes") {
    return left.value.length === right.value.length &&
      left.value.every((value, index) => value === right.value[index]);
  }
  if (left.type === "record" && right.type === "record") {
    return JSON.stringify(Object.entries(left.value).sort()) ===
      JSON.stringify(Object.entries(right.value).sort());
  }
  if (left.type === "records" && right.type === "records") {
    return JSON.stringify(left.value.map((entry) => Object.entries(entry).sort())) ===
      JSON.stringify(right.value.map((entry) => Object.entries(entry).sort()));
  }
  return JSON.stringify(left.value) === JSON.stringify(right.value);
};

/**
 * The fields of `requested` that differ from the stored version's. The core keeps
 * every line of the item's text that an edit does not name: what the form does not
 * show stays as it was.
 */
export const changedFields = (
  stored: Record<string, PimValue>,
  requested: Record<string, PimValue>,
): Record<string, PimValue> =>
  Object.fromEntries(
    Object.entries(requested).filter(([name, value]) => !pimValuesEqual(stored[name], value)),
  );

/**
 * The fields an editor's save gives the engine: those that changed from the stored
 * version (every one for a new item), and the time stamp of an event or task.
 */
export const editedFields = (
  kind: PimResourceKind,
  stored: Record<string, PimValue> | undefined,
  requested: Record<string, PimValue>,
  now = new Date(),
): Record<string, PimValue> => {
  const fields = stored ? changedFields(stored, requested) : { ...requested };
  if (kind !== "contact") fields.dtstamp = { type: "text", value: dateToIcalendarUtc(now) };
  return fields;
};

/**
 * The fields the user changed: those with an input that differs from what the form
 * opened with. `fieldInputs` names the inputs each field is made of. Without the
 * inputs the form opened with, no field is the user's change: a field counts as
 * changed only when the user edits it.
 */
export const touchedFields = (
  fieldInputs: Record<string, readonly string[]>,
  opened: Record<string, unknown> | undefined,
  current: Record<string, unknown>,
): Set<string> => {
  const touched = new Set<string>();
  if (!opened) return touched;
  for (const [name, inputs] of Object.entries(fieldInputs)) {
    if (inputs.some((input) => JSON.stringify(opened[input]) !== JSON.stringify(current[input]))) {
      touched.add(name);
    }
  }
  return touched;
};

/**
 * The form's fields, where each one the user did not touch is its stored value. A
 * form shows a field in its own way: it trims text, joins categories with commas and
 * splits them again, shows a priority it cannot read as none. Saved as the form made
 * it, such a field would change what the user did not change. An untouched field the
 * core does not list (it could not read the line, or there is none) is left out: a
 * cleared field would remove that line.
 */
export const keepUntouched = (
  submitted: Record<string, PimValue>,
  touched: ReadonlySet<string>,
  stored: Record<string, PimValue>,
): Record<string, PimValue> => {
  const kept: Record<string, PimValue> = {};
  for (const [name, value] of Object.entries(submitted)) {
    if (touched.has(name)) kept[name] = value;
    else if (stored[name] !== undefined) kept[name] = stored[name];
  }
  return kept;
};

export const localDateTimeToTemporal = (
  value: string,
  timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
): PimTemporal => {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(value);
  if (!match) throw new Error("Date-time must use the browser's local date-time format.");
  const local = `${match[1]}${match[2]}${match[3]}T${match[4]}${match[5]}${match[6] ?? "00"}`;
  const instant = zonedCompactLocalToDate(local, timezone);
  if (!instant) {
    throw new Error("This local date-time does not exist in the selected timezone.");
  }
  return {
    kind: "zoned_datetime",
    local,
    timezone,
    utc: dateToIcalendarUtc(instant),
  };
};

export const temporalToDate = (value: PimValue | undefined): Date | undefined => {
  if (value?.type === "text") {
    const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(value.value);
    return match
      ? new Date(Date.UTC(+match[1], +match[2] - 1, +match[3], +match[4], +match[5], +match[6]))
      : undefined;
  }
  if (value?.type !== "record") return undefined;
  if (value.value.kind === "date") return new Date(`${value.value.date}T00:00:00`);
  if (
    value.value.kind === "zoned_datetime" &&
    value.value.local &&
    value.value.timezone &&
    !value.value.utc
  ) {
    return zonedCompactLocalToDate(value.value.local, value.value.timezone);
  }
  const utc = value.value.utc;
  if (!utc) return undefined;
  const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(utc);
  return match
    ? new Date(Date.UTC(+match[1], +match[2] - 1, +match[3], +match[4], +match[5], +match[6]))
    : undefined;
};

const dateTimeFormats = new Map<string, Intl.DateTimeFormat>();

/**
 * The formatter for `(locale, timeZone, options)`, made once. Making a formatter costs
 * far more than formatting with it, and a calendar view formats thousands of times.
 * An unknown zone throws, as `new Intl.DateTimeFormat` does.
 */
export const dateTimeFormat = (
  locale: string, timeZone: string, options: Intl.DateTimeFormatOptions = {},
): Intl.DateTimeFormat => {
  const key = JSON.stringify([locale, timeZone, Object.entries(options).sort()]);
  let formatter = dateTimeFormats.get(key);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(locale, { ...options, timeZone });
    dateTimeFormats.set(key, formatter);
  }
  return formatter;
};

const zonedDateTimeFormatter = (timezone: string): Intl.DateTimeFormat => dateTimeFormat("en-US", timezone, {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

const zonedCompactLocalToDate = (
  local: string, timezone: string, sharedFormatter?: Intl.DateTimeFormat,
): Date | undefined => {
  const match = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})$/.exec(local);
  if (!match) return undefined;
  const wanted = match.slice(1).map(Number);
  const desiredTimestamp = Date.UTC(
    wanted[0],
    wanted[1] - 1,
    wanted[2],
    wanted[3],
    wanted[4],
    wanted[5],
  );
  let timestamp = desiredTimestamp;
  try {
    const formatter = sharedFormatter ?? zonedDateTimeFormatter(timezone);
    for (let iteration = 0; iteration < 2; iteration += 1) {
      const parts = Object.fromEntries(
        formatter
          .formatToParts(new Date(timestamp))
          .filter((part) => part.type !== "literal")
          .map((part) => [part.type, Number(part.value)]),
      );
      const rendered = Date.UTC(
        parts.year,
        parts.month - 1,
        parts.day,
        parts.hour,
        parts.minute,
        parts.second,
      );
      timestamp += desiredTimestamp - rendered;
    }
    const result = new Date(timestamp);
    const roundTrip = Object.fromEntries(
      formatter
        .formatToParts(result)
        .filter((part) => part.type !== "literal")
        .map((part) => [part.type, Number(part.value)]),
    );
    return roundTrip.year === wanted[0] &&
      roundTrip.month === wanted[1] &&
      roundTrip.day === wanted[2] &&
      roundTrip.hour === wanted[3] &&
      roundTrip.minute === wanted[4] &&
      roundTrip.second === wanted[5]
      ? result
      : undefined;
  } catch {
    return undefined;
  }
};

export const temporalToInputValue = (value: PimValue | undefined): string => {
  if (value?.type === "record" && value.value.kind === "zoned_datetime") {
    const local = value.value.local;
    return /^\d{8}T\d{6}$/.test(local)
      ? `${local.slice(0, 4)}-${local.slice(4, 6)}-${local.slice(6, 8)}T${local.slice(9, 11)}:${local.slice(11, 13)}`
      : "";
  }
  const date = temporalToDate(value);
  if (!date) return "";
  return [
    padDatePart(date.getFullYear(), 4),
    "-",
    padDatePart(date.getMonth() + 1),
    "-",
    padDatePart(date.getDate()),
    "T",
    padDatePart(date.getHours()),
    ":",
    padDatePart(date.getMinutes()),
  ].join("");
};

/** Applies iCalendar's exclusive DTEND semantics to a local calendar day. */
export const intervalOccursOnDay = (
  startsAt: Date | undefined,
  endsAt: Date | undefined,
  day: Date,
): boolean => {
  if (!startsAt) return false;
  const effectiveEnd = endsAt ?? startsAt;
  const dayStart = new Date(day.getFullYear(), day.getMonth(), day.getDate());
  const dayEnd = new Date(day.getFullYear(), day.getMonth(), day.getDate() + 1);
  // A zero-length event is a moment: it is on the day it starts, also at midnight.
  return startsAt < dayEnd && (effectiveEnd > dayStart || startsAt >= dayStart);
};

export interface PimCalendarOccurrence {
  /** Original scheduled identity; moved instances can share actual times. */
  recurrenceId: number;
  startsAt: Date;
  endsAt: Date;
  allDay: boolean;
  title?: string;
  notes?: string;
  location?: string;
}

const recurrenceRecords = (fields: Record<string, PimValue>, name: string): Record<string, string>[] => {
  const value = fields[name];
  return value?.type === "records" ? value.value : [];
};

const recurrenceTemporal = (record: Record<string, string>, prefix = ""): PimValue | undefined => {
  const value = Object.fromEntries(Object.entries(record)
    .filter(([key]) => key.startsWith(prefix))
    .map(([key, value]) => [key.slice(prefix.length), value]));
  return value.kind ? { type: "record", value } : undefined;
};

/**
 * The occurrences of an event that may fall on the days from `from` up to `to` (local
 * midnights): its expansion over that range, read once, in the order a day lists them.
 * Each one still has to be checked against a day with `intervalOccursOnDay`.
 */
const expandOccurrences = (
  fields: Record<string, PimValue>, from: Date, to: Date,
): PimCalendarOccurrence[] => {
  if (fields.recurrence_unsupported?.type === "text_list" && fields.recurrence_unsupported.value.length) return [];
  const startsValue = fields.starts_at;
  const endsValue = fields.ends_at;
  const startsAt = temporalToDate(startsValue);
  if (!startsAt) return [];
  const dateOnly = startsValue?.type === "record" && startsValue.value.kind === "date";
  // All-day arithmetic uses civil dates even across viewer DST transitions.
  const axis = (value: PimValue | undefined): Date | undefined => {
    const instant = temporalToDate(value);
    return instant && value?.type === "record" && value.value.kind === "date"
      ? new Date(Date.UTC(instant.getFullYear(), instant.getMonth(), instant.getDate())) : instant;
  };
  const displayDate = (value: Date, allDay: boolean) => allDay
    ? new Date(value.getUTCFullYear(), value.getUTCMonth(), value.getUTCDate()) : value;
  const ruleStart = axis(startsValue)!;
  const ruleEnd = axis(endsValue);
  const duration = Math.max(1, (ruleEnd?.getTime() ?? (ruleStart.getTime() + (dateOnly ? 86_400_000 : 1))) - ruleStart.getTime());
  const rangeStart = dateOnly ? new Date(Date.UTC(from.getFullYear(), from.getMonth(), from.getDate())) : from;
  const rangeEnd = dateOnly ? new Date(Date.UTC(to.getFullYear(), to.getMonth(), to.getDate())) : to;
  const exclusions = new Set(recurrenceRecords(fields, "recurrence_exdates").map(value => axis(recurrenceTemporal(value))?.getTime()));
  const overrides = recurrenceRecords(fields, "recurrence_overrides");
  const replaced = new Set(overrides.map(value => axis(recurrenceTemporal(value, "recurrence_id_"))?.getTime()));
  const candidates = new Map<number, Date>([[ruleStart.getTime(), ruleStart]]);
  const recurrenceRule = fields.recurrence_rule?.type === "text" ? fields.recurrence_rule.value : "";
  if (recurrenceRule) {
    try {
      const timezone = startsValue?.type === "record" && startsValue.value.kind === "zoned_datetime" ? startsValue.value.timezone : null;
      const options = RRule.parseString(recurrenceRule);
      options.dtstart = timezone && startsValue?.type === "record"
        ? temporalToDate({ type: "text", value: `${startsValue.value.local}Z` }) ?? ruleStart : ruleStart;
      options.tzid = "UTC";
      const untilInstant = timezone ? options.until : undefined;
      const margin = timezone ? 2 * 86_400_000 : 0;
      if (untilInstant) options.until = new Date(untilInstant.getTime() + margin);
      // Preserve bounded work for expired rules while allowing later RDATEs.
      if (!untilInstant || untilInstant.getTime() + duration > rangeStart.getTime()) {
        // A padded SECONDLY tail can contain thousands of candidates. Reuse ICU
        // setup for this zone while resolving every candidate's own DST offset.
        const formatter = timezone ? zonedDateTimeFormatter(timezone) : undefined;
        for (const floating of new RRule(options).between(
          new Date(rangeStart.getTime() - duration - margin), new Date(rangeEnd.getTime() + margin), true,
        )) {
          const occurrence = timezone ? zonedCompactLocalToDate(dateToIcalendarUtc(floating).slice(0, -1), timezone, formatter) : floating;
          if (occurrence && (!untilInstant || occurrence <= untilInstant)) candidates.set(occurrence.getTime(), occurrence);
        }
      }
    } catch {
      // Keep the original visible for an unsupported rule, as before.
    }
  }
  for (const record of recurrenceRecords(fields, "recurrence_rdates")) {
    const occurrence = axis(recurrenceTemporal(record));
    if (occurrence) candidates.set(occurrence.getTime(), occurrence);
  }
  const output: PimCalendarOccurrence[] = [];
  const add = (start: Date, end: Date, allDay: boolean, identity: number, override?: Record<string, string>) => {
    output.push({
      recurrenceId: identity, startsAt: displayDate(start, allDay), endsAt: displayDate(end, allDay), allDay,
      title: override?.title, notes: override?.notes, location: override?.location,
    });
  };
  for (const [identity, start] of candidates) {
    if (!exclusions.has(identity) && !replaced.has(identity)) add(start, new Date(start.getTime() + duration), dateOnly, identity);
  }
  // An override is located by the original RECURRENCE-ID, even when moved
  // outside the master rule's queried range or beyond its UNTIL/COUNT window.
  const seenOverrides = new Set<number>();
  for (const override of overrides) {
    const identity = axis(recurrenceTemporal(override, "recurrence_id_"))?.getTime();
    if (identity === undefined || seenOverrides.has(identity)) continue;
    seenOverrides.add(identity);
    if (override.cancelled === "true" || exclusions.has(identity)) continue;
    const temporal = recurrenceTemporal(override, "starts_at_");
    const start = axis(temporal);
    if (!start) continue;
    const end = axis(recurrenceTemporal(override, "ends_at_")) ?? new Date(start.getTime() + duration);
    add(start, end, temporal?.type === "record" && temporal.value.kind === "date", identity, override);
  }
  return output.sort((left, right) => left.startsAt.getTime() - right.startsAt.getTime());
};

const localDay = (value: Date): Date => new Date(value.getFullYear(), value.getMonth(), value.getDate());

/** The key of a local calendar day in a view: `YYYY-MM-DD`. */
export const calendarDayKey = (day: Date): string =>
  `${padDatePart(day.getFullYear(), 4)}-${padDatePart(day.getMonth() + 1)}-${padDatePart(day.getDate())}`;

/** Read-only recurrence-set projection. Editing continues to target the series. */
export const calendarOccurrencesOnDay = (
  fields: Record<string, PimValue>, day: Date,
): PimCalendarOccurrence[] => {
  const from = localDay(day);
  return expandOccurrences(fields, from, new Date(from.getFullYear(), from.getMonth(), from.getDate() + 1))
    .filter((occurrence) => intervalOccursOnDay(occurrence.startsAt, occurrence.endsAt, day));
};

export interface CalendarOccurrence {
  item: MaterializedPimItem;
  occurrence: PimCalendarOccurrence;
}

/**
 * The calendar view of the days from the day of `from` up to, not including, the day
 * of `to`: each day's occurrences by `calendarDayKey`, ordered by start (events in the
 * order of `items` at the same start). A day with none has no entry. Each event is
 * expanded once, over the whole range.
 *
 * `timeZone` is the viewer's zone. The days are laid out in it with `Date`'s local
 * fields, as `intervalOccursOnDay` does, so it is this runtime's zone; the calendar
 * passes it so that the view is a function of everything it depends on.
 */
export const occurrencesInRange = (
  items: readonly MaterializedPimItem[], from: Date, to: Date, timeZone: string,
): Map<string, CalendarOccurrence[]> => {
  const days: Date[] = [];
  for (let day = localDay(from); day < localDay(to); day = new Date(day.getFullYear(), day.getMonth(), day.getDate() + 1)) {
    days.push(day);
  }
  const view = new Map<string, CalendarOccurrence[]>();
  if (!days.length) return view;
  const dayStarts = days.map((day) => day.getTime());
  const rangeEnd = new Date(days[days.length - 1].getFullYear(), days[days.length - 1].getMonth(), days[days.length - 1].getDate() + 1);
  for (const item of items) {
    for (const occurrence of expandOccurrences(item.fields, days[0], rangeEnd)) {
      const start = occurrence.startsAt.getTime();
      const end = Math.max(start, occurrence.endsAt.getTime());
      // The last day that begins at or before the start; earlier days cannot hold it.
      let low = 0;
      let high = days.length - 1;
      while (low < high) {
        const middle = Math.ceil((low + high) / 2);
        if (dayStarts[middle] <= start) low = middle; else high = middle - 1;
      }
      for (let index = low; index < days.length && (dayStarts[index] <= start || dayStarts[index] < end); index += 1) {
        if (!intervalOccursOnDay(occurrence.startsAt, occurrence.endsAt, days[index])) continue;
        const key = calendarDayKey(days[index]);
        const rows = view.get(key);
        if (rows) rows.push({ item, occurrence }); else view.set(key, [{ item, occurrence }]);
      }
    }
  }
  for (const rows of view.values()) {
    rows.sort((left, right) => left.occurrence.startsAt.getTime() - right.occurrence.startsAt.getTime());
  }
  return view;
};

export const recurringIntervalOccursOnDay = (
  startsValue: PimValue | undefined, endsValue: PimValue | undefined,
  recurrenceRule: string, day: Date, recurrenceFields: Record<string, PimValue> = {},
): boolean => calendarOccurrencesOnDay({
  ...recurrenceFields,
  ...(startsValue ? { starts_at: startsValue } : {}),
  ...(endsValue ? { ends_at: endsValue } : {}),
  recurrence_rule: { type: "text", value: recurrenceRule },
}, day).length > 0;
