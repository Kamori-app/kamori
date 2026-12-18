<script lang="ts">
    /**
     * What the user must know about the browser's storage of Kamori's data.
     *
     * - The browser refused persistent storage (`navigator.storage.persist()`): it may
     *   delete the data when it runs short of space. The warning shows as soon as the
     *   browser answers, before anything is saved when it answers at once, and stays
     *   while the refusal holds: a save does not make the data safe. The user may hide
     *   it for this page.
     * - This window has no storage the engine can use (`storage_unavailable` before the
     *   engine ever served this page, as in a private window): the message takes the
     *   place of the data screen. Nothing is kept in memory instead.
     */
    import { onMount } from "svelte";
    import Card from "#lib/components/ui/Card.svelte";
    import { locale } from "#lib/i18n.ts";
    import { STORAGE_FAULT_TEXT, STORAGE_UNAVAILABLE_TEXT } from "#lib/sync/engineText.ts";

    /** The engine answered `storage_unavailable` before it ever served this page. */
    export let unavailable = false;
    /**
     * Why: the window has no private file system ("window", as in a private window),
     * or the device's storage failed under the cache ("fault"), which may pass.
     */
    export let kind: "window" | "fault" = "window";

    const copies = {
        en: {
            mayDelete: "This browser may delete Kamori data on this device when it runs short of space. Edits not yet sent to the server could be lost.",
            unavailableTitle: "Kamori cannot keep data in this window",
            unavailable: STORAGE_UNAVAILABLE_TEXT.en,
            hide: "Hide this warning",
        },
        ru: {
            mayDelete: "Браузер может удалить данные Kamori на этом устройстве, когда ему не хватит места. Правки, ещё не отправленные на сервер, могут потеряться.",
            unavailableTitle: "Kamori не может хранить данные в этом окне",
            unavailable: STORAGE_UNAVAILABLE_TEXT.ru,
            hide: "Скрыть предупреждение",
        },
    } as const;
    $: copy = copies[$locale];

    /** The browser did not grant persistent storage. */
    let refused = false;
    /** The user hid the warning on this page. */
    let hidden = false;

    /**
     * Asks for persistent storage unless the browser has granted it already. Nothing
     * waits for it (a browser may ask the user first); its answer shows the warning
     * whenever it comes, even after a save.
     */
    const askToPersist = async () => {
        const storage = typeof navigator === "undefined" ? undefined : navigator.storage;
        try {
            if (!storage?.persist) {
                refused = true;
                return;
            }
            if (storage.persisted && (await storage.persisted())) return;
            refused = !(await storage.persist());
        } catch {
            refused = true;
        }
    };

    onMount(() => {
        void askToPersist();
    });
</script>

{#if unavailable}
    <Card>
        <div role="alert">
            <h1 class="font-heading text-2xl font-semibold text-slate">
                {kind === "fault" ? STORAGE_FAULT_TEXT[$locale].title : copy.unavailableTitle}
            </h1>
            <p class="mt-3 max-w-2xl text-sm leading-6 text-slate/80">
                {kind === "fault" ? STORAGE_FAULT_TEXT[$locale].body : copy.unavailable}
            </p>
        </div>
    </Card>
{:else if refused && !hidden}
    <div class="mb-4 flex flex-wrap items-start justify-between gap-3 border-l-4 border-gold bg-sand/45 p-3 text-sm text-slate" data-storage-warning>
        <p role="status">{copy.mayDelete}</p>
        <button
            type="button"
            class="shrink-0 border border-slate/20 bg-white/70 px-3 py-1 text-xs font-semibold text-slate hover:bg-white"
            on:click={() => (hidden = true)}
        >{copy.hide}</button>
    </div>
{/if}
