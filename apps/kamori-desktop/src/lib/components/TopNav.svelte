<script lang="ts">
  import { navigate, route, type Route } from '../router';
  import Button from './ui/Button.svelte';
  import { api, describeError } from '../tauri';
  import { loginNotice } from '../stores/app';
  import { locale } from '../i18n';
  import BrandMark from './BrandMark.svelte';
  import LocaleSwitch from './LocaleSwitch.svelte';

  const copies = {
    en: { dashboard: 'Dashboard', collections: 'Spaces', source: 'License', logout: 'Log out', loggedOut: 'Logged out and revoked this server session.', notConfirmed: 'Logged out on this device, but the server did not confirm it. If nobody uses the session, it closes after 90 days; to close it now, open Settings → Devices & sessions in the Kamori web app.', general: (code: string) => `Kamori could not finish this (${code}).` },
    ru: { dashboard: 'Обзор', collections: 'Пространства', source: 'Лицензия', logout: 'Выйти', loggedOut: 'Вы вышли, серверная сессия отозвана.', notConfirmed: 'Выход выполнен на этом устройстве, но сервер его не подтвердил. Если сеансом никто не пользуется, он закроется через 90 дней; чтобы закрыть его сейчас, откройте «Настройки → Устройства и сессии» в веб-приложении Kamori.', general: (code: string) => `Kamori не удалось выполнить это действие (${code}).` },
  } as const;
  $: copy = copies[$locale];

  const go = (next: Route) => navigate(next);

  let licenseError = '';
  const openLicense = async () => {
    licenseError = '';
    try {
      await api.openLicense();
    } catch (error) {
      licenseError = describeError(error, {}, copy.general);
    }
  };

  const logout = async () => {
    licenseError = '';
    try {
      const result = await api.logout();
      // Signed out on this computer in any case; the notice blocks nothing.
      const said = [result.server_not_confirmed ? copy.notConfirmed : '', result.warning ?? ''].filter(Boolean);
      loginNotice.set(said.length ? said.join(' ') : copy.loggedOut);
      navigate('/login');
    } catch (error) {
      licenseError = describeError(error, {}, copy.general);
    }
  };
</script>

<nav class="mb-6 flex flex-wrap items-center justify-between gap-3 border-y border-slate/20 bg-paper/90 px-1 py-3">
  <div class="flex items-center gap-2">
    <BrandMark size={30} />
    <button class={`px-3 py-2 text-sm ${$route === '/dashboard' ? 'bg-slate text-white' : 'bg-transparent text-slate'}`} on:click={() => go('/dashboard')}>{copy.dashboard}</button>
    <button class={`px-3 py-2 text-sm ${$route === '/collections' ? 'bg-slate text-white' : 'bg-transparent text-slate'}`} on:click={() => go('/collections')}>{copy.collections}</button>
  </div>

  <div class="flex items-center gap-3">
    <a
      class="text-xs text-slate/70 underline underline-offset-2"
      href="https://github.com/oddbench-org/kamori/blob/main/LICENSE.md"
      on:click|preventDefault={openLicense}
      target="_blank"
      rel="noreferrer"
      title="AGPL-3.0-only corresponding source; no warranty"
    >{copy.source}</a>
    <LocaleSwitch />
    <Button variant="ghost" on:click={logout}>{copy.logout}</Button>
  </div>
</nav>

{#if licenseError}
  <p role="alert" class="mb-3 text-sm text-red-700">{licenseError}</p>
{/if}
