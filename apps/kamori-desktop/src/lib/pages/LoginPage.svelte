<script lang="ts">
    import { navigate } from "../router";
    import { api, describeError, toUiError, UiError, type ErrorText } from "../tauri";
    import {
        backendSettings,
        blockingCodes,
        blockingError,
        loginNotice,
        session,
        sessionFromSnapshot,
    } from "../stores/app";
    import Card from "../components/ui/Card.svelte";
    import Button from "../components/ui/Button.svelte";
    import Input from "../components/ui/Input.svelte";
    import Modal from "../components/ui/Modal.svelte";
    import BrandMark from "../components/BrandMark.svelte";
    import LocaleSwitch from "../components/LocaleSwitch.svelte";
    import { locale } from "../i18n";

    /** The wait for a blocked code; without an answer, the longest one, an hour. */
    const minutesLeft = ({ retryAfterSeconds = 3600 }: UiError) =>
        Math.max(1, Math.ceil(retryAfterSeconds / 60));

    const copies = {
        en: {
            title: "Kamori desktop",
            intro: "Your encrypted control center and optional CalDAV/CardDAV bridge. Registration stays in the web app.",
            signIn: "Sign in", username: "Username", password: "Password", totp: "TOTP or backup code (optional)",
            loggingIn: "Signing in…", login: "Sign in", browserBusy: "Opening browser…", browser: "Continue in browser", stop: "Stop signing in",
            passkey: "The trusted Kamori web origin handles passkeys. A new device needs your password once before browser-only sign-in can restore its keys.",
            usernameRequired: "Enter your username to continue.", passwordRequired: "Enter your password to continue.",
            signedPassword: "Signed in with password.", approve: (code: string, host: string) => `Approve code ${code} in the browser. Keep this window open. The page opens at ${host}: sign in there only if this is your Kamori address.`,
            signedBrowser: "Signed in through your browser.", expired: "Browser authorization expired. Start again.", failed: "Sign-in failed",
            stillWaiting: (code: string, host: string) => `No connection to the server, still waiting for the approval. Approve code ${code} in the browser. Keep this window open. The page opens at ${host}: sign in there only if this is your Kamori address.`,
            general: (code: string) => `Kamori could not finish this (${code}).`,
            errors: {
                totp_required: "Enter the code from your authenticator app and sign in again.",
                two_factor_code_wrong: "The two-factor code is wrong. Enter the current code.",
                two_factor_code_used: "This code was already used. Wait up to 30 seconds for the next one.",
                two_factor_code_blocked: (failure) => `Too many wrong codes. Try again in ${minutesLeft(failure)} min or enter a backup code. If it was not you, someone knows your password: change it in the web app.`,
                browser_login_unreadable: "The server's answer to the browser sign-in cannot be read. Nothing was opened. Check the Kamori service address.",
                sign_in_cancelled: "The sign-in was stopped: you signed out or started another sign-in. Sign in again to continue.",
                cache_unreadable: "The local data on this computer cannot be opened. The system keychain has no key for it, or the file is damaged. You can set it aside and start over: your data on the server stays, but edits that were never sent stay only in the set-aside data.",
                keychain_unavailable: "Kamori cannot read its key from the system keychain. Unlock the keychain or allow Kamori to use it, then restart Kamori. Nothing was changed.",
                cache_unavailable: "Kamori cannot reach the folder of its local data. Check the disk, then restart Kamori. Nothing was changed.",
                already_running: "Kamori is already open. Use the window that is already running.",
                signed_in: "Sign out before setting the local data aside.",
                reset_refused: "The local data was not set aside: it can be opened, or it is in use. Restart Kamori and try again.",
                session_ended: "Your session has ended. Sign in again.",
                unauthenticated: "The Kamori service did not accept the sign-in. Sign in again.",
                offline: "No network. Check the connection and sign in again.",
                unavailable: "The Kamori service is not answering right now. Try again in a while.",
                rate_limited: "Too many attempts. Wait a while and try again.",
            } as Partial<Record<string, ErrorText>>,
            resetAction: "Set local data aside…", resetTitle: "Set local data aside?",
            resetBody: "Nothing is deleted: the old data is kept in the app folder under a new name, and so is its key if the keychain still has one. Kamori then starts with empty local data and downloads your spaces again when you sign in. Edits that were never sent stay only in the old data.",
            cancel: "Cancel", resetConfirm: "Set aside and start over", resetting: "Setting aside…",
            resetDone: "The old local data was set aside in the app folder. Sign in to start over.",
            resetDoneKeyNotKept: "The old local data was set aside in the app folder, but its key could not be stored under the new name. The key stays in the system keychain under its old name and still opens that data. Sign in to start over.",
        },
        ru: {
            title: "Kamori для компьютера",
            intro: "Центр управления зашифрованными данными и необязательный мост CalDAV/CardDAV. Регистрация доступна в веб-приложении.",
            signIn: "Вход", username: "Имя пользователя", password: "Пароль", totp: "TOTP или резервный код (необязательно)",
            loggingIn: "Входим…", login: "Войти", browserBusy: "Открываем браузер…", browser: "Продолжить в браузере", stop: "Остановить вход",
            passkey: "Passkey обрабатывается на доверенном веб-домене Kamori. На новом устройстве пароль нужен один раз, чтобы затем восстанавливать ключи через браузер.",
            usernameRequired: "Введите имя пользователя.", passwordRequired: "Введите пароль.",
            signedPassword: "Вход по паролю выполнен.", approve: (code: string, host: string) => `Подтвердите код ${code} в браузере и не закрывайте это окно. Страница открывается на ${host}: входите там, только если это ваш адрес Kamori.`,
            signedBrowser: "Вход через браузер выполнен.", expired: "Время подтверждения истекло. Начните заново.", failed: "Не удалось войти",
            stillWaiting: (code: string, host: string) => `Нет связи с сервером, продолжаем ждать подтверждения. Подтвердите код ${code} в браузере и не закрывайте это окно. Страница открывается на ${host}: входите там, только если это ваш адрес Kamori.`,
            general: (code: string) => `Kamori не удалось выполнить это действие (${code}).`,
            errors: {
                totp_required: "Введите код из приложения-аутентификатора и войдите снова.",
                two_factor_code_wrong: "Неверный код двухфакторной аутентификации. Введите текущий код.",
                two_factor_code_used: "Этот код уже использован. Подождите следующего, до 30 секунд.",
                two_factor_code_blocked: (failure) => `Слишком много неверных кодов. Попробуйте через ${minutesLeft(failure)} мин. или введите резервный код. Если коды вводили не вы, кто-то знает ваш пароль: смените его в веб-приложении.`,
                browser_login_unreadable: "Ответ сервера на вход через браузер не читается. Ничего не открыто. Проверьте адрес сервиса Kamori.",
                sign_in_cancelled: "Вход прерван: вы вышли из аккаунта или начали другой вход. Войдите снова, чтобы продолжить.",
                cache_unreadable: "Локальные данные на этом компьютере не открываются. Для них нет ключа в связке ключей, или файл повреждён. Их можно отложить и начать заново: данные на сервере сохранятся, а правки, которые не были отправлены, останутся только в отложенных данных.",
                keychain_unavailable: "Kamori не может прочитать свой ключ из связки ключей. Разблокируйте связку ключей или разрешите Kamori доступ к ней и перезапустите Kamori. Ничего не изменено.",
                cache_unavailable: "Kamori не может обратиться к папке своих локальных данных. Проверьте диск и перезапустите Kamori. Ничего не изменено.",
                already_running: "Kamori уже открыт. Перейдите в уже открытое окно.",
                signed_in: "Перед тем как отложить локальные данные, выйдите из аккаунта.",
                reset_refused: "Локальные данные не отложены: они открываются или заняты. Перезапустите Kamori и попробуйте снова.",
                session_ended: "Сеанс завершён. Войдите снова.",
                unauthenticated: "Сервис Kamori не принял вход. Войдите снова.",
                offline: "Нет сети. Проверьте подключение и войдите снова.",
                unavailable: "Сервис Kamori сейчас не отвечает. Попробуйте позже.",
                rate_limited: "Слишком много попыток. Подождите и попробуйте снова.",
            } as Partial<Record<string, ErrorText>>,
            resetAction: "Отложить локальные данные…", resetTitle: "Отложить локальные данные?",
            resetBody: "Ничего не удаляется: старые данные остаются в папке приложения под новым именем, а их ключ — тоже, если он ещё есть в связке ключей. Затем Kamori начнёт с пустыми локальными данными и снова загрузит пространства после входа. Правки, которые не были отправлены, останутся только в старых данных.",
            cancel: "Отмена", resetConfirm: "Отложить и начать заново", resetting: "Откладываем…",
            resetDone: "Старые локальные данные отложены в папке приложения. Войдите, чтобы начать заново.",
            resetDoneKeyNotKept: "Старые локальные данные отложены в папке приложения, но их ключ не удалось сохранить под новым именем. Ключ остаётся в связке ключей под прежним именем и по-прежнему открывает эти данные. Войдите, чтобы начать заново.",
        },
    } as const;
    $: copy = copies[$locale];

    let username = "";
    let password = "";
    let totpCode = "";
    let loading = false;
    let loadingMode: "password" | "passkey" | null = null;
    /** The server waits for the second factor of a password sign-in. */
    let awaitingTotp = false;
    let stopping = false;
    /**
     * Counts the sign-ins this page began. One that a stop or a newer sign-in has
     * replaced changes nothing on the page when its answer comes late.
     */
    let attempt = 0;
    let confirmReset = false;
    let resetting = false;
    let resetError = "";

    /** A problem with the local data stays on the page; any other one is a notice. */
    const showFailure = (error: unknown) => {
        const failure = toUiError(error);
        if (blockingCodes.includes(failure.code)) {
            blockingError.set(failure);
            loginNotice.set("");
            return;
        }
        loginNotice.set(
            `${copy.failed}: ${describeError(failure, copy.errors, copy.general)}`,
        );
    };

    const focusOnOpen = (node: HTMLElement) => {
        node.focus();
    };

    const openResetConfirmation = () => {
        resetError = "";
        confirmReset = true;
    };

    const cancelReset = () => {
        confirmReset = false;
    };

    const resetLocalCache = async () => {
        resetting = true;
        resetError = "";
        try {
            const aside = await api.resetLocalCache();
            confirmReset = false;
            blockingError.set(null);
            loginNotice.set(aside.key_not_kept ? copy.resetDoneKeyNotKept : copy.resetDone);
        } catch (error) {
            const failure = toUiError(error);
            if (failure.code !== "cache_unreadable" && blockingCodes.includes(failure.code)) {
                confirmReset = false;
                blockingError.set(failure);
            } else {
                resetError = describeError(failure, copy.errors, copy.general);
            }
        } finally {
            resetting = false;
        }
    };

    const configureBackend = async () =>
        api.configureBackend($backendSettings.cloudBaseUrl);

    const completeLogin = async (notice: string) => {
        const snap = await api.dashboardSnapshot();
        session.set(sessionFromSnapshot(snap));

        blockingError.set(null);
        loginNotice.set(notice);
        navigate("/dashboard");
    };

    /** Begins a sign-in; the returned check says whether it is still the current one. */
    const beginAttempt = (mode: "password" | "passkey") => {
        const mine = ++attempt;
        loading = true;
        loadingMode = mode;
        return () => mine === attempt;
    };

    const endAttempt = (current: () => boolean) => {
        if (!current()) return;
        loading = false;
        loadingMode = null;
    };

    const signInPassword = async () => {
        const user = username.trim();

        if (!user) {
            loginNotice.set(copy.usernameRequired);
            return;
        }
        if (!password) {
            loginNotice.set(copy.passwordRequired);
            return;
        }

        const current = beginAttempt("password");

        try {
            await configureBackend();
            await api.passwordLogin(
                user,
                password,
                totpCode.trim() || undefined,
            );
            if (!current()) return;
            awaitingTotp = false;
            await completeLogin(copy.signedPassword);
        } catch (error) {
            if (!current()) return;
            awaitingTotp = toUiError(error).code === "totp_required";
            showFailure(error);
        } finally {
            endAttempt(current);
        }
    };

    const signInBrowser = async () => {
        const current = beginAttempt("passkey");

        try {
            await configureBackend();

            const start = await api.browserLoginStart();
            if (!current()) return;
            // The host of the page the browser opened, as the desktop checked and
            // re-serialised it (an international name in its ASCII form, with a port
            // that is not the scheme's own): the user can see where it lives.
            const host = new URL(start.verification_uri).host;
            loginNotice.set(copy.approve(start.user_code, host));
            const deadline = Date.now() + start.expires_in_seconds * 1000;
            const interval = Math.max(start.poll_interval_seconds, 1);
            let wait = interval;
            while (Date.now() < deadline) {
                await new Promise((resolve) =>
                    window.setTimeout(resolve, wait * 1000),
                );
                if (!current()) return;
                if (Date.now() >= deadline) break;
                const result = await api.browserLoginPoll(
                    start.flow_id,
                    start.device_secret,
                );
                if (!current()) return;
                if (result.status === "approved") {
                    await completeLogin(copy.signedBrowser);
                    return;
                }
                if (result.status === "retry") {
                    // The server did not answer (no connection, 429, 5xx): the attempt
                    // goes on until its deadline, at the pace the server asked for.
                    loginNotice.set(copy.stillWaiting(start.user_code, host));
                    wait = Math.min(Math.max(result.retry_after_seconds ?? 0, interval), 30);
                } else {
                    loginNotice.set(copy.approve(start.user_code, host));
                    wait = interval;
                }
            }
            throw new Error(copy.expired);
        } catch (error) {
            if (current()) showFailure(error);
        } finally {
            endAttempt(current);
        }
    };

    /**
     * Stops the sign-in in progress: the sign-out ends it in the desktop, also one that
     * waits for the second factor or for the browser, and revokes what the server has
     * issued for it. The page is ready for a new sign-in.
     */
    const stopSignIn = async () => {
        attempt++;
        loading = false;
        loadingMode = null;
        awaitingTotp = false;
        stopping = true;
        try {
            await api.logout();
            loginNotice.set(describeError(new UiError("sign_in_cancelled", ""), copy.errors, copy.general));
        } catch (error) {
            showFailure(error);
        } finally {
            stopping = false;
        }
    };
</script>

<section class="mx-auto max-w-3xl px-4 py-12 animate-fade-slide">
    <div class="mb-8">
        <div class="mb-8 flex items-center justify-between border-b border-slate/20 pb-4">
            <div class="flex items-center gap-3"><BrandMark size={42} /><span class="text-xs font-semibold tracking-[0.18em]">KAMORI</span></div>
            <LocaleSwitch />
        </div>
        <h1 class="font-heading text-4xl font-bold text-slate">
            {copy.title}
        </h1>
        <p class="mx-auto mt-3 max-w-2xl text-sm text-slate/70">
            {copy.intro}
        </p>
    </div>

    {#if $blockingError}
        <div
            role="alert"
            class="mb-4 border border-rose-700/30 bg-rose-50 p-4 text-sm text-slate"
        >
            <p>
                {describeError($blockingError, copy.errors, copy.general)}
            </p>
            {#if $blockingError.code === "cache_unreadable"}
                <div class="mt-3">
                    <Button variant="secondary" on:click={openResetConfirmation}>
                        {copy.resetAction}
                    </Button>
                </div>
            {/if}
        </div>
    {/if}

    <Card>
        <h2 class="mb-4 font-heading text-xl font-semibold">{copy.signIn}</h2>

        <form class="space-y-3" on:submit|preventDefault={signInPassword}>
            <div class="space-y-1">
                <p
                    class="block text-xs font-semibold uppercase tracking-wide text-slate/70"
                >
                    {copy.username}
                </p>
                <Input bind:value={username} required />
            </div>

            <div class="space-y-1">
                <p
                    class="block text-xs font-semibold uppercase tracking-wide text-slate/70"
                >
                    {copy.password}
                </p>
                <Input
                    bind:value={password}
                    required
                    type="password"
                    placeholder="********"
                />
            </div>

            <div class="space-y-1">
                <p
                    class="block text-xs font-semibold uppercase tracking-wide text-slate/70"
                >
                    {copy.totp}
                </p>
                <Input bind:value={totpCode} placeholder="123456" />
            </div>

            <div class="pt-2">
                <div class="flex flex-wrap items-center gap-3">
                    <Button type="submit" disabled={loading || stopping}>
                        {loadingMode === "password" ? copy.loggingIn : copy.login}
                    </Button>
                    <Button
                        type="button"
                        variant="secondary"
                        disabled={loading || stopping}
                        on:click={signInBrowser}
                    >
                        {loadingMode === "passkey"
                            ? copy.browserBusy
                            : copy.browser}
                    </Button>
                    {#if loading || awaitingTotp || stopping}
                        <Button
                            type="button"
                            variant="ghost"
                            disabled={stopping}
                            on:click={stopSignIn}
                        >
                            {copy.stop}
                        </Button>
                    {/if}
                </div>
                <p class="mt-2 text-xs text-slate/70">
                    {copy.passkey}
                </p>
            </div>
        </form>

        {#if $loginNotice}
            <p class="mt-4 rounded-xl bg-sand/50 p-3 text-sm text-slate">
                {$loginNotice}
            </p>
        {/if}
    </Card>
</section>

<Modal open={confirmReset} title={copy.resetTitle} onClose={cancelReset}>
    <div class="space-y-4">
        <p class="text-sm text-slate">{copy.resetBody}</p>
        {#if resetError}
            <p class="text-sm text-rose-700">{resetError}</p>
        {/if}
        <div class="flex flex-wrap gap-2">
            <!-- The default action: Enter or Escape keeps the data where it is. -->
            <button
                type="button"
                use:focusOnOpen
                class="border border-slate/20 bg-white/70 px-4 py-2 text-sm font-semibold text-slate transition hover:bg-white"
                on:click={cancelReset}
            >
                {copy.cancel}
            </button>
            <Button variant="secondary" disabled={resetting} on:click={resetLocalCache}>
                {resetting ? copy.resetting : copy.resetConfirm}
            </Button>
        </div>
    </div>
</Modal>
