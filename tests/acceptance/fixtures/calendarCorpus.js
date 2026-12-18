import { createClassComponent } from "svelte/legacy";
import CalendarWorkspace from "../../../apps/web-frontend/src/lib/components/app/CalendarWorkspace.svelte";
import { setLocale } from "../../../apps/web-frontend/src/lib/i18n.ts";

// Mounts the calendar on events with the fields the core lists for them (the web
// reads no iCalendar text: `the_pim_corpus_reads_through_the_engine` checks that
// the engine lists exactly the corpus's fields).
//
// Each item's fields count how often the calendar reads `recurrence_exdates`: only
// the expansion of a series reads it, once per item and computed view.
window.expansions = 0;
const counted = (fields) => new Proxy(fields, {
  get(target, name, receiver) {
    if (name === "recurrence_exdates") window.expansions += 1;
    return Reflect.get(target, name, receiver);
  },
});
const calendarItems = (fieldSets) => fieldSets.map((fields, index) => ({ kind: "calendar_event", spaceId: "s", resourceId: `series-${index}`,
  projectionId: `series-${index}.ics`, headOperationId: `head-${index}`,
  title: fields.title.value, completed: false, conflict: false, fields: counted(fields) }));
let calendar;
window.openCalendar = (fieldSets) => {
  calendar = createClassComponent({
    component: CalendarWorkspace,
    target: document.body,
    props: {
      spaces: [{ id: "s", name: "Synthetic calendar" }], selectedSpaceId: "s", canWrite: true,
      items: calendarItems(fieldSets),
      onSave: async (item, fields) => { window.saved = { item, fields }; },
      onDelete: async item => { window.deleted = item; },
    },
  });
};
// The items change while the calendar stays open (a sync or a save elsewhere).
window.setCalendarItems = (fieldSets) => calendar.$set({ items: calendarItems(fieldSets) });
window.setLocale = setLocale;
