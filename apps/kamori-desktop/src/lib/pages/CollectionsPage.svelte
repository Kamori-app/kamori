<script lang="ts">
  import { onMount } from 'svelte';
  import Card from '../components/ui/Card.svelte';
  import Button from '../components/ui/Button.svelte';
  import Input from '../components/ui/Input.svelte';
  import { api, describeError, type CollectionSummary } from '../tauri';
  import { session, sessionFromSnapshot } from '../stores/app';
  import { locale } from '../i18n';

  const copies = {
    en: { title: 'Spaces', intro: 'Create encrypted spaces for calendars, tasks, and contacts. DAV can project compatible data locally.', name: 'Space name', placeholder: 'Personal', create: 'Create space', synced: 'Synced items', unsnapshotted: 'A member was removed without a copy of the items: the server was out of room. Devices connected later do not see the older items yet; nothing was deleted.', unsnapshottedTooLarge: 'A member was removed without a copy of the items: the space is too large for one key change. Devices connected later do not see the older items yet, and nobody can be invited in this version; nothing was deleted.', errors: { space_limit_reached: 'This account already owns as many spaces as the server allows, counting those in the trash.' }, general: (code: string) => `Kamori could not finish this (${code}).` },
    ru: { title: 'Пространства', intro: 'Создавайте зашифрованные пространства для календарей, задач и контактов. Совместимые данные можно локально проецировать через DAV.', name: 'Название пространства', placeholder: 'Личное', create: 'Создать пространство', synced: 'Синхронизировано', unsnapshotted: 'Участник удалён без копии элементов: на сервере не хватило места. Устройства, подключённые позже, пока не увидят старые элементы; ничего не удалено.', unsnapshottedTooLarge: 'Участник удалён без копии элементов: пространство слишком велико для одной смены ключей. Устройства, подключённые позже, пока не увидят старые элементы, а пригласить в него в этой версии нельзя; ничего не удалено.', errors: { space_limit_reached: 'У этого аккаунта уже столько пространств, сколько разрешает сервер, включая пространства в корзине.' }, general: (code: string) => `Kamori не удалось выполнить это действие (${code}).` },
  } as const;
  $: copy = copies[$locale];

  let collectionName = '';
  let collections: CollectionSummary[] = [];
  let operationError = '';

  const refresh = async () => {
    collections = await api.listCollections();
    const snap = await api.dashboardSnapshot();
    session.set(sessionFromSnapshot(snap));
  };

  const createCollection = async () => {
    if (!collectionName.trim()) return;
    operationError = '';
    try {
      await api.createCollection(collectionName.trim());
      collectionName = '';
      await refresh();
    } catch (error) {
      operationError = describeError(error, copy.errors, copy.general);
    }
  };

  onMount(async () => {
    try {
      await refresh();
    } catch (error) {
      operationError = describeError(error, {}, copy.general);
    }
  });
</script>

<section class="animate-fade-slide">
  <div class="mb-6 flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="font-heading text-3xl font-bold text-slate">{copy.title}</h1>
      <p class="mt-1 text-sm text-slate/70">{copy.intro}</p>
    </div>
  </div>

  <Card>
    <div class="flex flex-wrap items-end gap-3">
      <div class="min-w-[220px] flex-1">
        <p class="mb-1 block text-xs font-semibold uppercase tracking-wide text-slate/70">{copy.name}</p>
        <Input bind:value={collectionName} placeholder={copy.placeholder} />
      </div>
      <Button on:click={createCollection}>{copy.create}</Button>
    </div>
    {#if operationError}
      <p class="mt-3 text-sm text-rose-700">{operationError}</p>
    {/if}
  </Card>

  <div class="mt-5 grid gap-4 md:grid-cols-2">
    {#each collections as collection}
      <Card>
        <p class="font-heading text-lg font-semibold text-slate">{collection.name}</p>
        <p class="mt-1 text-xs text-slate/70">id: {collection.id}</p>
        <p class="mt-1 text-sm text-slate/80">{copy.synced}: {collection.synced_items}</p>
        {#if collection.unsnapshotted}
          <p class="mt-2 text-sm text-amber-800" role="status" data-testid="space-unsnapshotted">{collection.unsnapshotted_too_large ? copy.unsnapshottedTooLarge : copy.unsnapshotted}</p>
        {/if}
      </Card>
    {/each}
  </div>
</section>
