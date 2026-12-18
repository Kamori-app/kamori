<script lang="ts">
    /**
     * The edits of this device that are not being sent: the ones the server refused
     * (blocked), with "Retry" and "Delete edit", and the ones that wait for new keys,
     * which can be neither deleted nor sent by hand. A deletion is the user's own,
     * confirmed act: the confirmation names how many edits made from it go with it,
     * and if that number changed meanwhile, nothing is deleted and it asks again.
     */
    import Button from "#lib/components/ui/Button.svelte";
    import Card from "#lib/components/ui/Card.svelte";
    import Modal from "#lib/components/ui/Modal.svelte";
    import type { HeldEdit } from "#lib/engine/protocol.ts";
    import { locale } from "#lib/i18n.ts";
    import type { SpaceEntry } from "#lib/stores/app.ts";
    import { isEngineError, SubmitAttempts } from "#lib/sync/engineSync.ts";
    import { engineErrorText, heldReasonText } from "#lib/sync/engineText.ts";

    /** The held edits, oldest first. */
    export let edits: HeldEdit[] = [];
    /** The catalog: the names of the spaces. */
    export let spaces: SpaceEntry[] = [];
    /** The spaces whose key the engine has: only those can send again. */
    export let available: string[] = [];
    /** Puts the space's blocked edits back in the queue and syncs the space. */
    export let retry: (spaceId: string) => Promise<void>;
    /** Deletes the edit and the edits made from it that were shown; `edit_changed` if there are others now. */
    export let discard: (edit: HeldEdit, clientOpId: string) => Promise<void>;
    /** The held edits as the engine has them now. */
    export let readAgain: () => Promise<HeldEdit[]>;

    const copies = {
        en: {
            title: "Edits not sent",
            empty: "No edits are held",
            change: "Change",
            deletion: "Deletion",
            untitled: "Untitled",
            unavailable: "Space unavailable",
            retry: "Retry",
            retrying: "Retrying…",
            deleteEdit: "Delete edit",
            cancel: "Cancel",
            deleteTitle: "Delete this edit?",
            deleteBody: ["The edit “", "” will be deleted from this device only. It was never saved on the server."],
            dependents: {
                one: "One more edit made from it will be deleted too.",
                other: "{n} more edits made from it will be deleted too.",
            } as Partial<Record<string, string>>,
            waitingForKeys: "The keys of the space changed before this edit was sent. It stays on this device.",
            changed: "The edit changed while you were deciding. Check what will be deleted and confirm again.",
        },
        ru: {
            title: "Неотправленные правки",
            empty: "Задержанных правок нет",
            change: "Изменение",
            deletion: "Удаление",
            untitled: "Без названия",
            unavailable: "Пространство недоступно",
            retry: "Повторить",
            retrying: "Повторяем…",
            deleteEdit: "Удалить правку",
            cancel: "Отмена",
            deleteTitle: "Удалить правку?",
            deleteBody: ["Правка «", "» будет удалена только с этого устройства. Она не была сохранена на сервере."],
            dependents: {
                one: "Вместе с ней будет удалена ещё {n} правка, сделанная на её основе.",
                few: "Вместе с ней будут удалены ещё {n} правки, сделанные на её основе.",
                many: "Вместе с ней будут удалены ещё {n} правок, сделанных на её основе.",
                other: "Вместе с ней будут удалены ещё {n} правок, сделанных на её основе.",
            } as Partial<Record<string, string>>,
            waitingForKeys: "Ключи пространства сменились, пока правка не была отправлена. Она остаётся на этом устройстве.",
            changed: "Правка изменилась, пока вы решали. Проверьте, что будет удалено, и подтвердите снова.",
        },
    } as const;
    $: copy = copies[$locale];

    /** The title as the user wrote it, without the marks that turn the text around. */
    const clean = (title: string) =>
        title.replace(/[‪-‮⁦-⁩]/g, "").replace(/\s+/g, " ").trim();
    const shown = (title: string, words: (typeof copies)[keyof typeof copies]) => {
        const text = [...clean(title)];
        if (text.length === 0) return words.untitled;
        return text.length > 100 ? `${text.slice(0, 100).join("").trimEnd()}…` : text.join("");
    };

    const dependentsText = (count: number, words: (typeof copies)[keyof typeof copies], language: string) => {
        const form = new Intl.PluralRules(language).select(count);
        return (words.dependents[form] ?? words.dependents.other ?? "").replace("{n}", String(count));
    };

    const spaceName = (spaceId: string, catalog: SpaceEntry[], words: (typeof copies)[keyof typeof copies]) =>
        catalog.find((space) => space.id === spaceId)?.name ?? words.unavailable;

    let working = false;
    let retrying: string | null = null;
    /** The last action's failure, said in the language shown now. */
    let failure: unknown = null;
    /** The edit the confirmation is about, as it was when the user was asked. */
    let toDelete: HeldEdit | null = null;
    /** The confirmation is asked again because the edit changed after it was shown. */
    let askedAgain = false;
    /** One operation id per edit and count shown, until its deletion succeeds. */
    const attempts = new SubmitAttempts();

    const run = async (action: () => Promise<void>) => {
        working = true;
        failure = null;
        try {
            await action();
        } catch (error) {
            failure = error;
        } finally {
            working = false;
            retrying = null;
        }
    };

    const retryEdit = (edit: HeldEdit) => {
        retrying = edit.spaceId;
        return run(() => retry(edit.spaceId));
    };

    const askToDelete = (edit: HeldEdit) => {
        askedAgain = false;
        // A copy: what the user is asked about does not change under the question.
        toDelete = { ...edit };
    };

    const closeConfirmation = () => {
        toDelete = null;
        askedAgain = false;
    };

    const confirmDelete = async () => {
        const edit = toDelete;
        if (!edit) return;
        const attempt = `discard:${edit.spaceId}:${edit.operationId}:${edit.chainDigest}`;
        closeConfirmation();
        await run(async () => {
            try {
                await discard(edit, attempts.idFor(attempt));
                attempts.settled(attempt);
            } catch (error) {
                // Edits were made from it meanwhile: nothing was deleted, and the user
                // decides again on what would be deleted now.
                if (!isEngineError(error) || error.code !== "edit_changed") throw error;
                const current = (await readAgain()).find(
                    (held) => held.spaceId === edit.spaceId && held.operationId === edit.operationId,
                );
                if (!current || current.state !== "blocked") throw error;
                toDelete = { ...current };
                askedAgain = true;
            }
        });
    };

    const focusOnOpen = (node: HTMLElement) => {
        node.focus();
    };
</script>

<Card>
    <section aria-labelledby="held-edits-title">
        <h2 id="held-edits-title" class="font-heading text-xl font-semibold text-slate">{copy.title}</h2>

        {#if failure}
            <p role="alert" class="mt-3 border-l-4 border-coral bg-coral/10 p-3 text-sm text-slate">
                {engineErrorText(failure, $locale)}
            </p>
        {/if}

        {#if edits.length === 0}
            <p class="mt-3 text-sm text-slate/70">{copy.empty}</p>
        {:else}
            <ul class="mt-3 space-y-3">
                {#each edits as edit (edit.operationId)}
                    <li class="border border-slate/15 bg-white/70 p-3" data-held-edit={edit.operationId}>
                        <p class="text-xs uppercase tracking-wide text-slate/60"><bdi>{spaceName(edit.spaceId, spaces, copy)}</bdi></p>
                        <p class="mt-1 font-semibold text-slate"><bdi>{shown(edit.title, copy)}</bdi></p>
                        <p class="text-sm text-slate/70">{edit.deletesItem ? copy.deletion : copy.change}</p>
                        {#if edit.state === "waiting_for_keys"}
                            <!-- Nothing can be done with it here: it waits for keys, and it is not lost. -->
                            <p class="mt-2 text-sm text-slate">{copy.waitingForKeys}</p>
                        {:else}
                            <p class="mt-2 text-sm text-slate">{heldReasonText(edit.reasonCode, $locale)}</p>
                            <div class="mt-3 flex flex-wrap gap-2">
                                {#if available.includes(edit.spaceId)}
                                    <Button variant="secondary" disabled={working} on:click={() => retryEdit(edit)}>
                                        {retrying === edit.spaceId ? copy.retrying : copy.retry}
                                    </Button>
                                {/if}
                                <Button variant="ghost" disabled={working} on:click={() => askToDelete(edit)}>{copy.deleteEdit}</Button>
                            </div>
                        {/if}
                    </li>
                {/each}
            </ul>
        {/if}
    </section>
</Card>

<Modal open={toDelete !== null} title={copy.deleteTitle} onClose={closeConfirmation}>
    {#if toDelete}
        <div class="space-y-3">
            {#if askedAgain}
                <p role="alert" class="border-l-4 border-coral bg-coral/10 p-3 text-sm text-slate">{copy.changed}</p>
            {/if}
            <p class="text-sm text-slate">{copy.deleteBody[0]}<bdi>{shown(toDelete.title, copy)}</bdi>{copy.deleteBody[1]}</p>
            {#if toDelete.dependents > 0}
                <p class="text-sm text-slate">{dependentsText(toDelete.dependents, copy, $locale)}</p>
            {/if}
            <div class="flex flex-wrap gap-2">
                <!-- The default action: Enter or Escape keeps the edit. -->
                <button
                    type="button"
                    use:focusOnOpen
                    class="border border-slate/20 bg-white/70 px-4 py-2 text-sm font-semibold text-slate transition hover:bg-white"
                    on:click={closeConfirmation}
                >
                    {copy.cancel}
                </button>
                <Button variant="danger" on:click={confirmDelete}>{copy.deleteEdit}</Button>
            </div>
        </div>
    {/if}
</Modal>
