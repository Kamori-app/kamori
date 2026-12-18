import { test, expect } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

let server: ReturnType<typeof createServer>;
let baseURL: string;
// The fields the core lists for the corpus files (`the_pim_corpus_reads_through_the_engine`).
type Fields = Record<string, any>;
const corpus: { file: string; fields: Fields }[] =
  JSON.parse(readFileSync(new URL("../../fixtures/pim/corpus.json", import.meta.url), "utf8"));
const corpusFields = (file: string): Fields => structuredClone(corpus.find(fixture => fixture.file === file)!.fields);
const source = corpusFields("zoned-exceptions.ics");
test.use({ timezoneId: "UTC" });
test.beforeAll(async () => {
  const bundle = spawnSync("bun", [new URL("../fixtures/taskEditor.bundle.mjs", import.meta.url).pathname, "calendarCorpus.js"], { encoding: "utf8" });
  if (bundle.status !== 0) throw new Error(bundle.stderr);
  server = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    response.end(`<html><body><script type="module">${bundle.stdout}</script></body></html>`);
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  baseURL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
test.afterAll(async () => {
  if (!server) return;
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
});

test("mounted agenda displays the selected week's override and edits its original series", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(source => (window as any).openCalendar([source]), source);
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  // Today selects the same existing weekly window used by week view.
  const today = page.getByRole("button", { name: "Today", exact: true });
  if (await today.count()) await today.click();
  await expect(page.getByRole("heading", { name: "Detached override", exact: true })).toBeVisible();
  await expect(page.getByText("Leave this exception untouched", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Imported zoned master", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Edit series", exact: true }).click();
  await expect(page.getByLabel("Title", { exact: true })).toHaveValue("Imported zoned master");
  await page.getByLabel("Title", { exact: true }).fill("Series renamed");
  await page.getByRole("button", { name: "Save event", exact: true }).click();
  await page.waitForFunction(() => (window as any).saved);
  expect(await page.evaluate(() => (window as any).saved.item.resourceId)).toBe("series-0");
  expect(await page.evaluate(() => Object.keys((window as any).saved.fields).some(key => key.startsWith("recurrence_") && key !== "recurrence_rule"))).toBe(false);
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Detached override", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Imported zoned master", exact: true })).toHaveCount(2);
});

test("mounted month and week show moved override content and preserve delete identity", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(source => (window as any).openCalendar([source]), source);
  await expect(page.getByTitle("Edit series").filter({ hasText: "Detached override" })).toHaveCount(1);
  await page.getByRole("button", { name: "Today", exact: true }).click();
  await page.getByRole("button", { name: "Week", exact: true }).click();
  await expect(page.getByText("Detached override", { exact: true })).toBeVisible();
  await expect(page.getByText("Override room", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: "Delete series", exact: true }).click();
  expect(await page.evaluate(() => (window as any).deleted.resourceId)).toBe("series-0");
});

test("mounted agenda lists a multiday occurrence once and reports unsupported imports", async ({ page }) => {
  // The all-day series lasts three days (DTEND;VALUE=DATE:20261102).
  const allDay = corpusFields("all-day-exceptions.ics");
  allDay.ends_at = { type: "record", value: { kind: "date", date: "2026-11-02" } };
  const unsupported = corpusFields("unsupported-period-range.ics");
  await page.clock.install({ time: new Date("2026-10-31T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(sources => (window as any).openCalendar(sources), [allDay, unsupported]);
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: "Today", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Imported all-day master", exact: true })).toHaveCount(1);
  await expect(page.getByRole("status")).toContainText("cannot be displayed here");
  await expect(page.getByRole("heading", { name: "Imported advanced master", exact: true })).toHaveCount(0);
});

test("agenda retains distinct original instances moved to the same actual time", async ({ page }) => {
  // A second moved instance at the same actual time as the first one.
  const collision = corpusFields("zoned-exceptions.ics");
  collision.recurrence_overrides.value.push({
    recurrence_id_kind: "zoned_datetime", recurrence_id_local: "20261113T193000", recurrence_id_timezone: "America/New_York",
    starts_at_kind: "zoned_datetime", starts_at_local: "20261107T203000", starts_at_timezone: "America/New_York",
    ends_at_kind: "zoned_datetime", ends_at_local: "20261107T204500", ends_at_timezone: "America/New_York",
    title: "Another moved instance",
  });
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(source => (window as any).openCalendar([source]), collision);
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: "Today", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Detached override", exact: true })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Another moved instance", exact: true })).toHaveCount(1);
});

test("unreadable_series_exception_is_marked", async ({ page }) => {
  // The core marks a series whose exception it cannot read, and lists no exception.
  const marked: Fields = {
    title: { type: "text", value: "Weekly review" },
    starts_at: { type: "record", value: { kind: "utc", utc: "20261102T120000Z" } },
    ends_at: { type: "record", value: { kind: "utc", utc: "20261102T130000Z" } },
    recurrence_rule: { type: "text", value: "FREQ=WEEKLY" },
    recurrence_unsupported: { type: "text_list", value: ["RECURRENCE-ID"] },
  };
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(fields => (window as any).openCalendar([fields]), marked);
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  // No occurrence is shown that the lost exception may have moved; the mark says so,
  // as on the phone, and the series can still be edited and deleted.
  await expect(page.getByRole("heading", { name: "Weekly review", exact: true })).toHaveCount(0);
  const mark = page.getByRole("status").filter({ hasText: "Weekly review" });
  await expect(mark).toContainText("This imported recurrence cannot be displayed here. Its original calendar data is preserved for DAV clients.");
  await mark.getByRole("button", { name: "Delete series", exact: true }).click();
  expect(await page.evaluate(() => (window as any).deleted.resourceId)).toBe("series-0");
  await mark.getByRole("button", { name: "Edit series", exact: true }).click();
  await expect(page.getByLabel("Title", { exact: true })).toHaveValue("Weekly review");
  await page.getByLabel("Title", { exact: true }).fill("Weekly sync");
  await page.getByRole("button", { name: "Save event", exact: true }).click();
  await page.waitForFunction(() => (window as any).saved);
  expect(await page.evaluate(() => (window as any).saved.item.resourceId)).toBe("series-0");

  // In Russian, opened in it (a later switch: `the_view_updates_when_the_language_changes`).
  await page.goto(baseURL);
  await page.evaluate(fields => { (window as any).setLocale("ru"); (window as any).openCalendar([fields]); }, marked);
  await expect(mark).toContainText("Это импортированное повторение пока не отображается здесь. Исходные данные сохранены для DAV-клиентов.");
  await expect(mark.getByRole("button", { name: "Изменить серию", exact: true })).toBeVisible();
  await expect(mark.getByRole("button", { name: "Удалить серию", exact: true })).toBeVisible();
});

// A timed event the calendar shows at 19:30 UTC (the page's zone).
const timedEvent = (title: string, day: string): Fields => ({
  title: { type: "text", value: title },
  starts_at: { type: "record", value: { kind: "utc", utc: `${day.replaceAll("-", "")}T193000Z` } },
  ends_at: { type: "record", value: { kind: "utc", utc: `${day.replaceAll("-", "")}T200000Z` } },
});
const monthCell = (page: import("@playwright/test").Page, day: string) =>
  page.locator(".calendar-day").filter({ has: page.locator(`button[aria-label$=" ${day}"]`) });

test("the_view_updates_when_an_item_changes", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(sources => (window as any).openCalendar(sources), [timedEvent("Planning", "2026-11-04")]);
  await expect(monthCell(page, "2026-11-04")).toContainText("Planning");
  // A sync moves and renames the event while the month is open.
  await page.evaluate(sources => (window as any).setCalendarItems(sources), [timedEvent("Planning moved", "2026-11-06")]);
  await expect(monthCell(page, "2026-11-06")).toContainText("Planning moved");
  await expect(monthCell(page, "2026-11-04")).not.toContainText("Planning");
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await page.getByRole("button", { name: "Today", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Planning moved", exact: true })).toBeVisible();
  // A new event arrives while the agenda is open.
  await page.evaluate(sources => (window as any).setCalendarItems(sources),
    [timedEvent("Planning moved", "2026-11-06"), timedEvent("Review", "2026-11-05")]);
  await expect(page.getByRole("heading", { name: "Review", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Planning moved", exact: true })).toBeVisible();
});

test("the_view_updates_when_the_language_changes", async ({ page }) => {
  // W1: the calendar follows a language switch without a reload.
  const marked: Fields = {
    ...timedEvent("Weekly review", "2026-11-02"),
    recurrence_rule: { type: "text", value: "FREQ=WEEKLY" },
    recurrence_unsupported: { type: "text_list", value: ["RECURRENCE-ID"] },
  };
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(sources => { (window as any).setLocale("en"); (window as any).openCalendar(sources); },
    [timedEvent("Planning", "2026-11-04"), marked]);
  await expect(page.getByRole("heading", { name: "Calendar", exact: true })).toBeVisible();
  await expect(monthCell(page, "2026-11-04")).toContainText("7:30 PM Planning");
  const monthHeading = await page.locator("h2").first().textContent();
  await page.evaluate(() => (window as any).setLocale("ru"));
  await expect(page.getByRole("heading", { name: "Календарь", exact: true })).toBeVisible();
  await expect(page.locator("h2").first()).not.toHaveText(monthHeading!);
  await expect(monthCell(page, "2026-11-04")).toContainText("19:30 Planning");
  await expect(page.getByText("Пн", { exact: true })).toBeVisible();
  const mark = page.getByRole("status").filter({ hasText: "Weekly review" });
  await expect(mark).toContainText("Это импортированное повторение пока не отображается здесь.");
  await expect(mark.getByRole("button", { name: "Изменить серию", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Неделя", exact: true }).click();
  await page.getByRole("button", { name: "Сегодня", exact: true }).click();
  await expect(page.getByTitle("Изменить событие").filter({ hasText: "Planning" })).toContainText("19:30");
  await page.evaluate(() => (window as any).setLocale("en"));
  await expect(page.getByTitle("Edit event").filter({ hasText: "Planning" })).toContainText("7:30 PM");
  await expect(page.getByRole("button", { name: "Week", exact: true })).toBeVisible();
});

test("only_the_open_mode_is_computed", async ({ page }) => {
  // The fixture counts each item's expansion (its read of `recurrence_exdates`).
  const expansions = () => page.evaluate(() => (window as any).expansions as number);
  await page.clock.install({ time: new Date("2026-11-08T12:00:00Z") });
  await page.goto(baseURL);
  await page.evaluate(fields => (window as any).openCalendar([fields]), source);
  await expect(page.getByTitle("Edit series").filter({ hasText: "Detached override" })).toHaveCount(1);
  // The month is computed once, and the week (agenda) is not computed with it.
  expect(await expansions()).toBe(1);
  // Typing in the editor does not compute the view again.
  await page.getByRole("button", { name: "New event", exact: true }).click();
  await page.getByLabel("Title", { exact: true }).fill("Something");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(await expansions()).toBe(1);
  await page.getByRole("button", { name: "Week", exact: true }).click();
  await page.getByRole("button", { name: "Today", exact: true }).click();
  await expect(page.getByText("Detached override", { exact: true })).toBeVisible();
  expect(await expansions()).toBe(3);
  // The agenda shows the week's range: it is not computed again.
  await page.getByRole("button", { name: "Agenda", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Detached override", exact: true })).toBeVisible();
  expect(await expansions()).toBe(3);
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Detached override", exact: true })).toHaveCount(0);
  expect(await expansions()).toBe(4);
});
