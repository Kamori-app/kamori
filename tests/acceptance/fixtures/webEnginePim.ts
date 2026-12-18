// The stand page with the web app's PIM editors: everything `webEngine.ts` gives,
// plus an editor mounted on the items the engine lists, which saves through the
// engine as the workspace does (`saveEdit`, then `upsertItem`). It also
// expands a recurrence set from the engine's fields, in each browser's own `Intl`.
import "./webEngine";
import { mount, unmount } from "svelte";
import CalendarWorkspace from "../../../apps/web-frontend/src/lib/components/app/CalendarWorkspace.svelte";
import ContactsWorkspace from "../../../apps/web-frontend/src/lib/components/app/ContactsWorkspace.svelte";
import TaskWorkspace from "../../../apps/web-frontend/src/lib/components/app/TaskWorkspace.svelte";
import type { ItemBranch, SavedUpsert } from "../../../apps/web-frontend/src/lib/engine/protocol";
import {
  calendarOccurrencesOnDay, type MaterializedPimItem, type PimResourceKind, type PimValue,
} from "../../../apps/web-frontend/src/lib/pim";
import { saveEdit, SubmitAttempts, viewItem } from "../../../apps/web-frontend/src/lib/sync/engineSync";

type Outcome = { ok: true; value: unknown } | { ok: false; error: unknown };
const stand = (globalThis as any).stand as { call(method: string, args?: unknown[]): Promise<Outcome> };

const editors = { calendar_event: CalendarWorkspace, task: TaskWorkspace, contact: ContactsWorkspace };
let mounted: Record<string, unknown> | null = null;
/** Each call of the mounted editor's saves: the fields it gave the engine and the engine's answer. */
let saves: { fields: Record<string, PimValue>; outcome: Outcome }[] = [];
/** The next call's answer is lost: the engine writes, the editor hears a failure. */
let loseNext = false;

/** Mounts the editor of `kind` on the items the engine lists in the space. */
async function openEditor(kind: PimResourceKind, spaceId: string) {
  const listed = await stand.call("listItems", [spaceId]);
  if (!listed.ok) throw new Error(`listItems failed: ${JSON.stringify(listed.error)}`);
  const items = (listed.value as ItemBranch[]).map(viewItem);
  if (mounted) unmount(mounted);
  saves = [];
  const attempts = new SubmitAttempts();
  const upsert = async (edit: unknown, clientOpId: string) => {
    const outcome = await stand.call("upsertItem", [spaceId, edit, clientOpId]);
    saves.push({ fields: (edit as { fields: Record<string, PimValue> }).fields, outcome });
    if (!outcome.ok) throw outcome.error;
    if (loseNext) {
      loseNext = false;
      throw new Error("The answer was lost.");
    }
    return outcome.value as SavedUpsert;
  };
  mounted = mount(editors[kind] as any, {
    target: document.body,
    props: {
      spaces: [{ id: spaceId, name: "Home" }], selectedSpaceId: spaceId, canWrite: true, items,
      onSave: async (item: MaterializedPimItem | undefined, requested: Record<string, PimValue>, attempt: string) => {
        await saveEdit(attempts, `save:${attempt}`, kind, item, requested, upsert);
      },
      onToggle: async () => {},
      onDelete: async () => {},
    },
  });
}

/** The occurrences of a series on the viewer's day of `instant`, or on the civil `day`. */
function occurrences(fields: Record<string, PimValue>, sample: { instant?: string; day?: string }) {
  const day = sample.instant ? new Date(sample.instant) : new Date(`${sample.day}T00:00:00`);
  return calendarOccurrencesOnDay(fields, day).map(occurrence => ({
    ...occurrence,
    startsAt: occurrence.startsAt.toISOString(),
    endsAt: occurrence.endsAt.toISOString(),
  }));
}

/** A civil day as this browser's local midnight, for comparing all-day occurrences. */
const localMidnight = (day: string) => new Date(`${day}T00:00:00`).toISOString();

Object.assign(globalThis, { standPim: {
  openEditor, saves: () => saves, loseNextAnswer: () => { loseNext = true; }, occurrences, localMidnight,
} });
