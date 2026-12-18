<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Badge from '../components/ui/Badge.svelte';
  import HeldEdits from '../components/HeldEdits.svelte';
  import { api, type SpaceState } from '../tauri';
  import { heldEdits, loginNotice, session, sessionFromSnapshot, spaceStates } from '../stores/app';
  import { navigate } from '../router';
  import { locale } from '../i18n';

  const copies = {
    en: {
      title: 'Space states', intro: 'What Kamori has sent for each space, and what is still waiting on this computer.',
      synced: 'Synced', neverSynced: 'Not synced yet', notSent: (n: number) => `Not sent: ${n}`, blocked: (n: number) => `Blocked: ${n}`,
      waitingForKeys: (n: number) => `Waiting for new keys: ${n}`, stopped: (reason: string) => `Stopped: ${reason}`,
      unavailable: 'Space unavailable', readOnly: 'Read only', noSpaces: 'There are no spaces yet.',
      edits: { one: '{n} edit', other: '{n} edits' } as Partial<Record<string, string>>,
      general: (code: string) => `Kamori could not finish this (${code}).`,
      stopReasons: {
        offline: 'No connection',
        rate_limited: 'The server asks to wait',
        unavailable: 'The server is not responding',
        session_ended: 'The session ended, sign in again',
        access_lost: 'Access to the space was removed',
        space_trashed: 'The space is in the trash',
        missing_key: 'The key of the space is missing',
        invalid_history: 'The history of the space cannot be verified',
        storage: 'Local data could not be read or written',
        read_too_slow: 'The connection is too slow for an entry of this space',
      } as Partial<Record<string, string>>,
      ended: 'Your session has ended. Sign in again.',
    },
    ru: {
      title: 'Состояние пространств', intro: 'Что Kamori отправил по каждому пространству и что ещё ждёт на этом компьютере.',
      synced: 'Синхронизировано', neverSynced: 'Ещё не синхронизировано', notSent: (n: number) => `Не отправлено: ${n}`, blocked: (n: number) => `Заблокировано: ${n}`,
      waitingForKeys: (n: number) => `Ждут новых ключей: ${n}`, stopped: (reason: string) => `Остановлено: ${reason}`,
      unavailable: 'Пространство недоступно', readOnly: 'Только чтение', noSpaces: 'Пространств пока нет.',
      edits: { one: '{n} правка', few: '{n} правки', many: '{n} правок', other: '{n} правок' } as Partial<Record<string, string>>,
      general: (code: string) => `Kamori не удалось выполнить это действие (${code}).`,
      stopReasons: {
        offline: 'Нет соединения',
        rate_limited: 'Сервер просит подождать',
        unavailable: 'Сервер не отвечает',
        session_ended: 'Сеанс закончился, войдите снова',
        access_lost: 'Доступ к пространству закрыт',
        space_trashed: 'Пространство в корзине',
        missing_key: 'Нет ключа пространства',
        invalid_history: 'Историю пространства не удаётся проверить',
        storage: 'Не удалось прочитать или записать локальные данные',
        read_too_slow: 'Соединение слишком медленное для записи этого пространства',
      } as Partial<Record<string, string>>,
      ended: 'Сеанс завершён. Войдите снова.',
    },
  } as const;
  $: copy = copies[$locale];

  /** What the user sees of a space at a glance: a stop is shown whatever else is true, and
   * "synced" only if nothing waits and nothing stopped. */
  const linesOf = (space: SpaceState, words: (typeof copies)[keyof typeof copies], language: string): string[] => {
    const lines: string[] = [];
    if (space.stopped) {
      lines.push(words.stopped(words.stopReasons[space.stopped] ?? words.general(space.stopped)));
    }
    if (space.pending > 0) lines.push(words.notSent(space.pending));
    if (space.blocked > 0) lines.push(words.blocked(space.blocked));
    if (space.waiting_for_keys > 0) lines.push(words.waitingForKeys(space.waiting_for_keys));
    if (lines.length === 0) {
      // The time of the space itself: a pass that got no answer does not change it.
      if (space.synced_at_ms == null) {
        lines.push(words.neverSynced);
      } else {
        const time = new Date(space.synced_at_ms).toLocaleString(language, { dateStyle: 'medium', timeStyle: 'short' });
        lines.push(`${words.synced} · ${time}`);
      }
    }
    return lines;
  };

  const editsText = (space: SpaceState) => {
    const count = space.pending + space.blocked + space.waiting_for_keys;
    const form = new Intl.PluralRules($locale).select(count);
    return (copy.edits[form] ?? copy.edits.other ?? '').replace('{n}', String(count));
  };

  /** The window asks again every few seconds while it shows this page. */
  const POLL_MS = 5_000;
  let poll: ReturnType<typeof setInterval> | null = null;
  let reading = false;
  let readAgain = false;

  const read = async () => {
    // One read at a time: a slow answer is not overtaken by an older one. What was asked
    // for meanwhile (after an action of the user) is read when this one ends.
    if (reading) {
      readAgain = true;
      return;
    }
    reading = true;
    try {
      const [states, held] = await Promise.all([api.spaceStates(), api.heldEdits()]);
      spaceStates.set(states);
      heldEdits.set(held);
    } catch (error) {
      // The session may have ended: the dashboard's poll knows, and so does this one.
      await checkSession();
    } finally {
      reading = false;
      if (readAgain) {
        readAgain = false;
        void read();
      }
    }
  };

  const checkSession = async () => {
    try {
      const snap = await api.dashboardSnapshot();
      session.set(sessionFromSnapshot(snap));
      if (!snap.signed_in) {
        if (snap.sync_problem === 'session_ended') loginNotice.set(copy.ended);
        navigate('/login');
      }
    } catch {
      // The next poll asks again.
    }
  };

  const pollStates = () => {
    if (typeof document !== 'undefined' && document.hidden) return;
    void read();
  };

  onMount(() => {
    void read();
    poll = setInterval(pollStates, POLL_MS);
  });
  onDestroy(() => {
    if (poll) {
      clearInterval(poll);
      poll = null;
    }
  });
</script>

<section class="animate-fade-slide">
  <div class="mb-6">
    <h1 class="font-heading text-3xl font-bold text-slate">{copy.title}</h1>
    <p class="mt-1 text-sm text-slate/70">{copy.intro}</p>
  </div>

  {#if $spaceStates.length === 0}
    <p class="text-sm text-slate/70">{copy.noSpaces}</p>
  {:else}
    <ul class="space-y-3">
      {#each $spaceStates as space (space.space_id)}
        <li class="border border-slate/20 bg-paper/90 p-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <p class="font-semibold text-slate"><bdi>{space.available ? space.name : copy.unavailable}</bdi></p>
            {#if space.read_only}
              <Badge>{copy.readOnly}</Badge>
            {/if}
          </div>
          {#if space.available}
            {#each linesOf(space, copy, $locale) as line}
              <p class="text-sm text-slate/80">{line}</p>
            {/each}
          {:else}
            <p class="text-sm text-slate/80">{editsText(space)}</p>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}

  <!-- Any change of what is held (retry, delete) is read again at once. -->
  <HeldEdits edits={$heldEdits} on:changed={read} />
</section>
