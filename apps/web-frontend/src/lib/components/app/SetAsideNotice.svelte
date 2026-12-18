<script lang="ts">
    /**
     * Says that this account's local copy was set aside: the engine could not read it
     * and started a new one from the server. It stays in every tab of the account, and
     * after a reload, until the user hides it (`setAside.ts` keeps it).
     */
    import { locale } from "#lib/i18n.ts";
    import { SET_ASIDE_TEXT } from "#lib/sync/engineText.ts";
    import type { SetAsideRecord } from "#lib/sync/setAside.ts";

    /** The account's set-aside the user has not hidden yet. */
    export let record: SetAsideRecord | null = null;
    export let onDismiss: () => void = () => {};

    $: copy = SET_ASIDE_TEXT[$locale];
</script>

{#if record}
    <div class="mb-4 flex flex-wrap items-start justify-between gap-3 border-l-4 border-gold bg-sand/45 p-3 text-sm text-slate" data-set-aside-notice>
        <div role="alert" class="max-w-3xl">
            <p class="font-semibold">{copy.title}</p>
            <p class="mt-1 leading-6">{copy.body}</p>
        </div>
        <button
            type="button"
            class="shrink-0 border border-slate/20 bg-white/70 px-3 py-1 text-xs font-semibold text-slate hover:bg-white"
            on:click={onDismiss}
        >{copy.dismiss}</button>
    </div>
{/if}
