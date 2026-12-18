<script lang="ts">
    /**
     * The state of every space this device knows: synced, edits not sent, stopped with
     * the reason, read only, and the edits that are held. The catalog gives names and
     * roles; a space only the engine knows (left or trashed, with edits held) is shown
     * as unavailable. A space without a catalog has no role, so it never reads as owned.
     */
    import Badge from "#lib/components/ui/Badge.svelte";
    import Card from "#lib/components/ui/Card.svelte";
    import type { SpaceStatus } from "#lib/engine/protocol.ts";
    import { locale } from "#lib/i18n.ts";
    import type { SpaceEntry } from "#lib/stores/app.ts";
    import { catalogStopText, stopReasonText, type CatalogStopCode } from "#lib/sync/engineText.ts";

    export let spaces: SpaceEntry[] = [];
    export let statuses: SpaceStatus[] = [];
    /** The spaces the last catalog could not describe, and why. */
    export let catalogStops: Record<string, CatalogStopCode> = {};

    const copies = {
        en: {
            title: "Space states",
            intro: "What Kamori has sent for each space, and what is still waiting on this device.",
            synced: "Synced",
            neverSynced: "Not synced yet",
            notSent: (n: number) => `Not sent: ${n}`,
            blocked: (n: number) => `Blocked: ${n}`,
            waitingForKeys: (n: number) => `Waiting for new keys: ${n}`,
            stopped: (reason: string) => `Stopped: ${reason}`,
            unavailable: "Space unavailable",
            readOnly: "Read only",
            noSpaces: "There are no spaces yet.",
        },
        ru: {
            title: "Состояние пространств",
            intro: "Что Kamori отправил по каждому пространству и что ещё ждёт на этом устройстве.",
            synced: "Синхронизировано",
            neverSynced: "Ещё не синхронизировано",
            notSent: (n: number) => `Не отправлено: ${n}`,
            blocked: (n: number) => `Заблокировано: ${n}`,
            waitingForKeys: (n: number) => `Ждут новых ключей: ${n}`,
            stopped: (reason: string) => `Остановлено: ${reason}`,
            unavailable: "Пространство недоступно",
            readOnly: "Только чтение",
            noSpaces: "Пространств пока нет.",
        },
    } as const;
    $: copy = copies[$locale];

    interface Row {
        spaceId: string;
        name: string | null;
        readOnly: boolean;
        status: SpaceStatus | undefined;
    }

    /** The catalog's spaces in its order, then the spaces only the engine knows. */
    const rowsOf = (catalog: SpaceEntry[], known: SpaceStatus[]): Row[] => {
        const byId = new Map(known.map((status) => [status.spaceId, status]));
        const rows: Row[] = catalog.map((space) => ({
            spaceId: space.id,
            name: space.name,
            readOnly: space.role === "reader",
            status: byId.get(space.id),
        }));
        const listed = new Set(catalog.map((space) => space.id));
        for (const status of known) {
            if (!listed.has(status.spaceId)) {
                rows.push({ spaceId: status.spaceId, name: null, readOnly: false, status });
            }
        }
        return rows;
    };

    /**
     * What the user sees of a space at a glance: a stop is shown whatever else is true,
     * and "synced" only if nothing waits and nothing stopped.
     */
    const linesOf = (
        status: SpaceStatus | undefined,
        catalogStop: CatalogStopCode | undefined,
        words: (typeof copies)[keyof typeof copies],
        language: "en" | "ru",
    ): string[] => {
        const lines: string[] = [];
        if (catalogStop) lines.push(words.stopped(catalogStopText(catalogStop, language)));
        if (!status) return [...lines, words.neverSynced];
        if (status.stopped) lines.push(words.stopped(stopReasonText(status.stopped, language)));
        if (status.pending > 0) lines.push(words.notSent(status.pending));
        if (status.blocked > 0) lines.push(words.blocked(status.blocked));
        if (status.waitingForKeys > 0) lines.push(words.waitingForKeys(status.waitingForKeys));
        if (lines.length === 0) {
            if (status.syncedAtMs === null) {
                lines.push(words.neverSynced);
            } else {
                const time = new Date(Number(status.syncedAtMs)).toLocaleString(language, {
                    dateStyle: "medium",
                    timeStyle: "short",
                });
                lines.push(`${words.synced} · ${time}`);
            }
        }
        return lines;
    };

    $: rows = rowsOf(spaces, statuses);
</script>

<Card>
    <section aria-labelledby="space-states-title">
        <h2 id="space-states-title" class="font-heading text-xl font-semibold text-slate">{copy.title}</h2>
        <p class="mt-1 text-sm text-slate/70">{copy.intro}</p>
        {#if rows.length === 0}
            <p class="mt-3 text-sm text-slate/70">{copy.noSpaces}</p>
        {:else}
            <ul class="mt-3 space-y-2">
                {#each rows as row (row.spaceId)}
                    <li class="border border-slate/15 bg-white/70 p-3" data-space-state={row.spaceId}>
                        <div class="flex flex-wrap items-center justify-between gap-2">
                            <p class="font-semibold text-slate"><bdi>{row.name ?? copy.unavailable}</bdi></p>
                            {#if row.readOnly}
                                <Badge>{copy.readOnly}</Badge>
                            {/if}
                        </div>
                        {#each linesOf(row.status, catalogStops[row.spaceId], copy, $locale) as line}
                            <p class="text-sm text-slate/80">{line}</p>
                        {/each}
                    </li>
                {/each}
            </ul>
        {/if}
    </section>
</Card>
