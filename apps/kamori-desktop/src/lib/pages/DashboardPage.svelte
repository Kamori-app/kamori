<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Card from '../components/ui/Card.svelte';
  import Button from '../components/ui/Button.svelte';
  import Badge from '../components/ui/Badge.svelte';
  import { api, describeError, type DavConnectionInfo } from '../tauri';
  import { session, loginNotice, sessionFromSnapshot } from '../stores/app';
  import { navigate } from '../router';
  import { locale } from '../i18n';

  const copies = {
    en: {
      states: 'Space states',
      title: 'Desktop control center', intro: 'Encrypted sync is primary. The local DAV bridge is an optional compatibility layer.', running: 'Running', stopped: 'Stopped',
      server: 'Local DAV bridge', port: 'Address', spaces: 'Spaces', vaults: 'Encrypted spaces', items: 'Synced items', cache: 'Applied to local cache',
      start: 'Start DAV bridge', stop: 'Stop DAV bridge', syncing: 'Syncing…', sync: 'Sync now', hide: 'Hide DAV details', show: 'Set up a DAV app',
      started: 'Local DAV bridge started.', stoppedNotice: 'Local DAV bridge stopped. Encrypted sync goes on in the background.',
      syncDone: (count: number) => `Sync complete: applied ${count} encrypted operations.`,
      rotateConfirm: 'Rotate the DAV password? Connected DAV apps will need the new password at once.', rotated: 'DAV password rotated. Update every connected DAV app.',
      copied: (label: string) => `${label} copied.`, copyFailed: (label: string) => `Could not copy ${label.toLowerCase()}. Select it manually.`,
      setup: 'Optional DAV app setup', setupBody: 'Details remain visible for 60 seconds. The bridge accepts connections only from this computer.', rotate: 'Rotate password',
      username: 'Username', password: 'Dedicated DAV password', copy: 'Copy', noSpaces: 'Create a space before connecting a DAV app.', calendar: 'Calendar URL', addressBook: 'Address book URL',
      davFootnote: 'Use a direct collection URL in an app that supports custom CalDAV/CardDAV servers. Your Kamori account password is never exposed to DAV.',
      general: (code: string) => `Kamori could not finish this (${code}).`,
      syncStopped: (code: string) => `Sync stopped (code ${code}).`,
      problems: {
        offline: 'No network. Kamori works with the data on this computer and syncs when the connection is back.',
        unavailable: 'The Kamori service is not answering right now. Kamori works with the data on this computer and tries again.',
        rate_limited: 'The Kamori service asked to wait. Kamori works with the data on this computer and syncs a little later.',
        unauthenticated: 'The Kamori service did not accept this session. Kamori tries again; if this stays, sign out and sign in again.',
        session_ended: 'Your session has ended. Sign in again.',
        access_lost: 'You no longer have access to a space. Its edits that were not sent stay on this computer.',
        space_trashed: 'A space was moved to the trash. Its edits that were not sent stay on this computer.',
        missing_key: 'This computer does not have the key of a space yet. Kamori tries again.',
        invalid_history: 'The history of a space on the server could not be verified. Its sync stopped to keep your data safe.',
        storage: 'Kamori cannot write its local data. Check the disk.',
        read_too_slow: 'The connection is too slow to receive an entry of a space. Kamori works with the data on this computer and tries again later.',
        keychain_unavailable: 'Kamori cannot read its key from the system keychain. Unlock the keychain or allow access.',
      } as Partial<Record<string, string>>,
      ended: 'Your session has ended. Sign in again.',
      errors: {
        cache_unreadable: 'The local data on this computer cannot be opened. Sign out and sign in again to see what can be done.',
        keychain_unavailable: 'Kamori cannot read its key from the system keychain. Unlock the keychain or allow access, then try again.',
      } as Partial<Record<string, string>>,
    },
    ru: {
      states: 'Состояние пространств',
      title: 'Центр управления', intro: 'Основа продукта — зашифрованная синхронизация. Локальный DAV-мост остаётся необязательным слоем совместимости.', running: 'Работает', stopped: 'Остановлен',
      server: 'Локальный DAV-мост', port: 'Адрес', spaces: 'Пространства', vaults: 'Зашифрованные пространства', items: 'Синхронизировано', cache: 'Применено к локальному кешу',
      start: 'Запустить DAV-мост', stop: 'Остановить DAV-мост', syncing: 'Синхронизация…', sync: 'Синхронизировать', hide: 'Скрыть данные DAV', show: 'Настроить DAV-приложение',
      started: 'Локальный DAV-мост запущен.', stoppedNotice: 'Локальный DAV-мост остановлен. Зашифрованная синхронизация продолжается в фоне.',
      syncDone: (count: number) => `Синхронизация завершена: применено операций — ${count}.`,
      rotateConfirm: 'Сменить пароль DAV? Подключённым приложениям сразу понадобится новый пароль.', rotated: 'Пароль DAV изменён. Обновите его во всех подключённых приложениях.',
      copied: (label: string) => `${label}: скопировано.`, copyFailed: (label: string) => `Не удалось скопировать «${label}». Выделите значение вручную.`,
      setup: 'Настройка необязательного DAV-приложения', setupBody: 'Данные показываются 60 секунд. Мост принимает подключения только с этого компьютера.', rotate: 'Сменить пароль',
      username: 'Имя пользователя', password: 'Отдельный пароль DAV', copy: 'Копировать', noSpaces: 'Создайте пространство перед подключением DAV-приложения.', calendar: 'URL календаря', addressBook: 'URL адресной книги',
      davFootnote: 'Используйте прямой URL коллекции в приложении с поддержкой собственных CalDAV/CardDAV-серверов. Пароль аккаунта Kamori никогда не передаётся в DAV.',
      general: (code: string) => `Kamori не удалось выполнить это действие (${code}).`,
      syncStopped: (code: string) => `Синхронизация остановлена (код ${code}).`,
      problems: {
        offline: 'Нет сети. Kamori работает с данными на этом компьютере и синхронизирует их, когда связь вернётся.',
        unavailable: 'Сервис Kamori сейчас не отвечает. Kamori работает с данными на этом компьютере и попробует снова.',
        rate_limited: 'Сервис Kamori попросил подождать. Kamori работает с данными на этом компьютере и синхронизирует их чуть позже.',
        unauthenticated: 'Сервис Kamori не принял этот сеанс. Kamori попробует снова; если это не пройдёт, выйдите и войдите снова.',
        session_ended: 'Сеанс завершён. Войдите снова.',
        access_lost: 'У вас больше нет доступа к одному из пространств. Его неотправленные правки остаются на этом компьютере.',
        space_trashed: 'Пространство перемещено в корзину. Его неотправленные правки остаются на этом компьютере.',
        missing_key: 'На этом компьютере пока нет ключа одного из пространств. Kamori попробует снова.',
        invalid_history: 'Историю пространства на сервере не удалось проверить. Его синхронизация остановлена, чтобы сохранить данные.',
        storage: 'Kamori не может записать свои локальные данные. Проверьте диск.',
        read_too_slow: 'Соединение слишком медленное, чтобы получить запись пространства. Kamori работает с данными на этом компьютере и попробует позже.',
        keychain_unavailable: 'Kamori не может прочитать свой ключ из связки ключей. Разблокируйте связку ключей или разрешите доступ.',
      } as Partial<Record<string, string>>,
      ended: 'Сеанс завершён. Войдите снова.',
      errors: {
        cache_unreadable: 'Локальные данные на этом компьютере не открываются. Выйдите и войдите снова, чтобы увидеть, что можно сделать.',
        keychain_unavailable: 'Kamori не может прочитать свой ключ из связки ключей. Разблокируйте связку ключей или разрешите доступ и повторите.',
      } as Partial<Record<string, string>>,
    },
  } as const;
  $: copy = copies[$locale];

  let syncing = false;
  let operationError = '';
  let davInfo: DavConnectionInfo | null = null;
  let hideCredentialsTimer: ReturnType<typeof setTimeout> | null = null;

  const errorMessage = (error: unknown) =>
    describeError(error, copy.errors, copy.general);

  $: problemText = $session.syncProblem
    ? copy.problems[$session.syncProblem] ?? copy.syncStopped($session.syncProblem)
    : '';

  const refresh = async () => {
    // A reloaded window may show this page while it still restores the session.
    const hadSession = $session.hasSession;
    const snap = await api.dashboardSnapshot();
    session.set(sessionFromSnapshot(snap));
    if (hadSession && !snap.signed_in) {
      // The session ended in the background: the sign-in page says why. After a
      // sign-out of the user, the notice of the sign-out stays.
      if (snap.sync_problem === 'session_ended') loginNotice.set(copy.ended);
      navigate('/login');
    }
  };

  /** Background sync changes what the window shows; it asks again every few seconds. */
  const POLL_MS = 5_000;
  let poll: ReturnType<typeof setInterval> | null = null;
  const pollSnapshot = async () => {
    try {
      await refresh();
    } catch {
      // The next poll asks again.
    }
  };

  const startServer = async () => {
    operationError = '';
    try {
      await api.startLocalServer();
      loginNotice.set(copy.started);
      await refresh();
    } catch (error) {
      operationError = errorMessage(error);
    }
  };

  const stopServer = async () => {
    operationError = '';
    try {
      await api.stopLocalServer();
      loginNotice.set(copy.stoppedNotice);
      await refresh();
    } catch (error) {
      operationError = errorMessage(error);
    }
  };

  const syncNow = async () => {
    syncing = true;
    operationError = '';
    try {
      const applied = await api.syncNow();
      loginNotice.set(copy.syncDone(applied));
      await refresh();
    } catch (error) {
      operationError = errorMessage(error);
    } finally {
      syncing = false;
    }
  };

  const showDavSetup = async () => {
    operationError = '';
    try {
      davInfo = await api.davConnectionInfo();
      if (hideCredentialsTimer) clearTimeout(hideCredentialsTimer);
      hideCredentialsTimer = setTimeout(() => {
        davInfo = null;
        hideCredentialsTimer = null;
      }, 60_000);
    } catch (error) {
      operationError = errorMessage(error);
    }
  };

  const hideDavSetup = () => {
    davInfo = null;
    if (hideCredentialsTimer) {
      clearTimeout(hideCredentialsTimer);
      hideCredentialsTimer = null;
    }
  };

  const rotateCredentials = async () => {
    operationError = '';
    if (!window.confirm(copy.rotateConfirm)) {
      return;
    }
    try {
      davInfo = await api.rotateDavCredentials();
      loginNotice.set(copy.rotated);
    } catch (error) {
      operationError = errorMessage(error);
    }
  };

  const copyValue = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      loginNotice.set(copy.copied(label));
    } catch {
      operationError = copy.copyFailed(label);
    }
  };

  onMount(() => {
    void pollSnapshot();
    poll = setInterval(pollSnapshot, POLL_MS);
  });
  onDestroy(() => {
    hideDavSetup();
    if (poll) {
      clearInterval(poll);
      poll = null;
    }
  });
</script>

<section class="animate-fade-slide">
  <div class="mb-6 flex items-center justify-between">
    <div>
      <h1 class="font-heading text-3xl font-bold text-slate">{copy.title}</h1>
      <p class="mt-1 text-sm text-slate/70">{copy.intro}</p>
    </div>

    <Badge active={$session.serverRunning}>{$session.serverRunning ? copy.running : copy.stopped}</Badge>
  </div>

  <div class="grid gap-4 md:grid-cols-3">
    <Card>
      <p class="text-xs uppercase tracking-wide text-slate/60">{copy.server}</p>
      <p class="mt-2 text-2xl font-bold text-slate">{$session.serverRunning ? copy.running : copy.stopped}</p>
      <p class="text-sm text-slate/70">{copy.port}: {$session.bindAddr}</p>
    </Card>

    <Card>
      <p class="text-xs uppercase tracking-wide text-slate/60">{copy.spaces}</p>
      <p class="mt-2 text-2xl font-bold text-slate">{$session.collectionsTotal}</p>
      <p class="text-sm text-slate/70">{copy.vaults}</p>
    </Card>

    <Card>
      <p class="text-xs uppercase tracking-wide text-slate/60">{copy.items}</p>
      <p class="mt-2 text-2xl font-bold text-slate">{$session.syncedItemsTotal}</p>
      <p class="text-sm text-slate/70">{copy.cache}</p>
    </Card>
  </div>

  <div class="mt-6 flex flex-wrap gap-3">
    <Button disabled={$session.serverRunning} on:click={startServer}>{copy.start}</Button>
    <Button variant="ghost" disabled={!$session.serverRunning} on:click={stopServer}>{copy.stop}</Button>
    <Button variant="secondary" disabled={syncing} on:click={syncNow}>{syncing ? copy.syncing : copy.sync}</Button>
    <Button variant="ghost" on:click={() => navigate('/states')}>{copy.states}</Button>
    <Button variant="secondary" on:click={davInfo ? hideDavSetup : showDavSetup}>
      {davInfo ? copy.hide : copy.show}
    </Button>
  </div>

  {#if problemText}
    <p role="status" class="mt-4 rounded-xl border border-amber-700/30 bg-amber-50 p-3 text-sm text-slate">{problemText}</p>
  {/if}

  {#if operationError}
    <p class="mt-4 rounded-xl bg-red-50 p-3 text-sm text-red-800">{operationError}</p>
  {/if}

  {#if davInfo}
    <div class="mt-6">
    <Card>
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p class="text-lg font-semibold text-slate">{copy.setup}</p>
          <p class="mt-1 text-sm text-slate/70">
            {copy.setupBody}
          </p>
        </div>
        <Button variant="ghost" on:click={rotateCredentials}>
          {copy.rotate}
        </Button>
      </div>

      <div class="mt-4 grid gap-3 md:grid-cols-2">
        <div class="rounded-xl border border-slate/15 bg-white/70 p-3">
          <p class="text-xs uppercase tracking-wide text-slate/60">{copy.username}</p>
          <code class="mt-1 block break-all text-sm">{davInfo.username}</code>
          <button class="mt-2 text-xs font-semibold text-teal-700" on:click={() => copyValue(davInfo?.username ?? '', copy.username)}>{copy.copy}</button>
        </div>
        <div class="rounded-xl border border-slate/15 bg-white/70 p-3">
          <p class="text-xs uppercase tracking-wide text-slate/60">{copy.password}</p>
          <code class="mt-1 block break-all text-sm">{davInfo.password}</code>
          <button class="mt-2 text-xs font-semibold text-teal-700" on:click={() => copyValue(davInfo?.password ?? '', copy.password)}>{copy.copy}</button>
        </div>
      </div>

      {#if davInfo.collections.length === 0}
        <p class="mt-4 text-sm text-slate/70">{copy.noSpaces}</p>
      {:else}
        <div class="mt-4 space-y-4">
          {#each davInfo.collections as collection}
            <div class="rounded-xl border border-slate/15 bg-white/70 p-3">
              <p class="font-semibold text-slate">{collection.name}</p>
              <p class="mt-2 text-xs uppercase tracking-wide text-slate/60">{copy.calendar}</p>
              <code class="mt-1 block break-all text-xs">{collection.calendar_url}</code>
              <button class="mt-1 text-xs font-semibold text-teal-700" on:click={() => copyValue(collection.calendar_url, copy.calendar)}>{copy.copy}</button>
              <p class="mt-3 text-xs uppercase tracking-wide text-slate/60">{copy.addressBook}</p>
              <code class="mt-1 block break-all text-xs">{collection.address_book_url}</code>
              <button class="mt-1 text-xs font-semibold text-teal-700" on:click={() => copyValue(collection.address_book_url, copy.addressBook)}>{copy.copy}</button>
            </div>
          {/each}
        </div>
      {/if}

      <p class="mt-4 text-xs text-slate/60">
        {copy.davFootnote}
      </p>
    </Card>
    </div>
  {/if}

  {#if $loginNotice}
    <p class="mt-4 rounded-xl bg-sand/40 p-3 text-sm text-slate">{$loginNotice}</p>
  {/if}
</section>
