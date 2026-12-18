<script lang="ts">
    import { onDestroy, onMount } from "svelte";
    import { page as pageState } from "$app/state";
    import { toStore } from "svelte/store";
    const page = toStore(() => ({ url: pageState.url }));
    import { cloudApi, type RotateSpaceKeyRequest, type SpaceMemberSummary, type SpaceSummary } from "#lib/api/cloud.ts";
    import {
        ensureInviteRoom,
        runMembershipRotation,
        unsnapshottedOf,
        withMarker,
        type BuiltRotation,
        type UnsnapshottedReason,
    } from "#lib/api/rotation.ts";
    import { decode, encode } from "@msgpack/msgpack";
    import { normalizeByteArray } from "#lib/binary.ts";
    import { tokenStore } from "#lib/auth/tokenStore.ts";
    import { runWithAccessRefreshRetry } from "#lib/auth/session-flow.js";
    import {
        closedClient,
        engineClient,
        RELOAD_TEXT,
        SIGNED_OUT_KEY,
        UNRESPONSIVE_TEXT,
        VaultSupersededError,
        type EngineClient,
    } from "#lib/engine/client.ts";
    import { accessTokenAnswers, alsoTellTheEngine } from "#lib/engine/tokens.ts";
    import type {
        CachedSpace,
        EngineMethod,
        EngineMethods,
        HeldEdit,
        RememberedSpace,
        SpaceStatus,
        SpaceSyncReport,
        StopReason,
    } from "#lib/engine/protocol.ts";
    import {
        applyCatalog,
        bootstrapEngine,
        callAgain,
        engineErrorText,
        RegisteredKeys,
        SubmitAttempts,
        catalogIsStale,
        replaceSpaces,
        saveEdit,
        saveThenShow,
        trashEntry,
        viewItem,
        type EngineCatalog,
        type TrashEntry,
        editCutOffByEnd,
        editNotSavedText,
        fetchCatalogLists,
        isEngineError,
        syncWithCatalog,
    } from "#lib/sync/engineSync.ts";
    import {
        bothLanguages,
        catalogStopOf,
        catalogStopText,
        inviteRedeemErrorText,
        stopReasonText,
        storageFaultKind,
        unsnapshottedNoticeText,
        unsentElsewhereText,
        type CatalogStopCode,
    } from "#lib/sync/engineText.ts";
    import {
        currentEngine,
        nextEngineLifetime,
        setCurrentEngine,
        trackEdit,
    } from "#lib/sync/engineSession.ts";
    import {
        generateInviteCode,
        hashInviteCode,
        unwrapBytesWithInviteCode,
        unwrapCollectionKeyWithInviteCode,
        wrapBytesWithInviteCode,
        wrapCollectionKeyWithInviteCode,
    } from "#lib/inviteCodeCrypto.ts";
    import { appState, type SpaceEntry } from "#lib/stores/app.ts";
    import {
        accountScope,
        activeWebVaultScope,
        getActiveWebDevice,
        captureWebVaultLifetime,
        lockWebVault,
        loadSpaceKey,
        storeSpaceKey,
        withActiveMasterKey,
    } from "#lib/cryptoVault.ts";
    import {
        decryptVaultBytes,
        encryptAccountMasterKeyForDevice,
        encryptVaultBytes,
        unwrapSpaceKeyFromAccountRecovery,
        unwrapSpaceKeyForDevice,
        wrapSpaceKeyForDevice,
        wrapSpaceKeyForAccountRecovery,
    } from "#lib/opaqueClient.ts";
    import {
        dateToIcalendarUtc,
        type MaterializedPimItem,
        type PimResourceKind,
        type PimValue,
    } from "#lib/pim.ts";
    import Button from "#lib/components/ui/Button.svelte";
    import Card from "#lib/components/ui/Card.svelte";
    import Input from "#lib/components/ui/Input.svelte";
    import Modal from "#lib/components/ui/Modal.svelte";
    import TaskWorkspace from "#lib/components/app/TaskWorkspace.svelte";
    import CalendarWorkspace from "#lib/components/app/CalendarWorkspace.svelte";
    import ContactsWorkspace from "#lib/components/app/ContactsWorkspace.svelte";
    import TrashWorkspace from "#lib/components/app/TrashWorkspace.svelte";
    import SpaceStates from "#lib/components/app/SpaceStates.svelte";
    import HeldEdits from "#lib/components/app/HeldEdits.svelte";
    import StorageNotice from "#lib/components/app/StorageNotice.svelte";
    import SetAsideNotice from "#lib/components/app/SetAsideNotice.svelte";
    import {
        dismissSetAside,
        recordSetAside,
        setAsideKey,
        setAsideRecord,
        type SetAsideRecord,
    } from "#lib/sync/setAside.ts";
    import { recordUnsent, unsentElsewhere } from "#lib/sync/unsentElsewhere.ts";
    import { watchMembers } from "#lib/sync/memberWatch.ts";
    import {
        dismissUnsentElsewhereNotices,
        showUnsentElsewhereNotices,
    } from "#lib/sync/unsentElsewhereNotice.ts";
    import { locale } from "#lib/i18n.ts";
    import { clearNotifications, notify } from "#lib/stores/notifications.ts";
    import {
        markSyncFailure,
        markSyncSuccess,
        markSyncing,
        registerManualSync,
        resetSyncState,
        setHeldOperations,
        setPendingOperations,
        syncState,
    } from "#lib/stores/sync.ts";

    const ruCopy: Record<string, string> = {
        "Confirm this code in your desktop app": "Сверьте этот код с кодом в приложении для компьютера",
        "Approve Desktop": "Подтвердить компьютер",
        "Dashboard": "Обзор", "Current user": "Текущий пользователь", "Not signed in": "Вход не выполнен",
        "Spaces": "Пространства", "Operation states on device": "Состояний операций на устройстве", "Last synced seq": "Последняя операция",
        "Syncing...": "Синхронизация…", "Sync Now": "Синхронизировать", "Space name": "Название пространства",
        "Create Space": "Создать пространство", "No spaces yet.": "Пространств пока нет.", "Approval required on another device": "Нужно подтверждение на другом устройстве",
        "Delete": "Удалить", "Trash · retained for 30 days": "Корзина · хранение 30 дней", "Restore": "Восстановить",
        "Tasks": "Задачи", "New task": "Новая задача", "Saving...": "Сохранение…", "Add Task": "Добавить задачу",
        "Completed": "Выполнено", "Open": "Открыто", "Reopen": "Вернуть", "Complete": "Выполнить", "No tasks on this device yet.": "На этом устройстве задач пока нет.",
        "Calendar": "Календарь", "Event title": "Название события", "Add Event": "Добавить событие", "No events on this device yet.": "На этом устройстве событий пока нет.",
        "Contacts": "Контакты", "Full name": "Полное имя", "Email": "Email", "Phone": "Телефон", "Add Contact": "Добавить контакт", "No contacts on this device yet.": "На этом устройстве контактов пока нет.",
        "Invite Codes": "Коды приглашений", "Generate": "Создать", "No spaces": "Нет пространств", "Read and Edit": "Чтение и Редактирование", "Read only": "Только Чтение",
        "Optional encrypted note for recipient": "Необязательная зашифрованная заметка получателю", "Generating...": "Создание…", "Generate Invite Code": "Создать код приглашения",
        "Redeem": "Принять", "Redeeming...": "Принимаем…", "Redeem Code": "Принять код", "Invite Note": "Заметка приглашения",
        "Delete Space": "Удалить пространство", "Cancel": "Отмена", "Move to Trash": "Переместить в корзину",
    };
    // Assigned again when the language changes, so that the template's `t(…)` and
    // `localized(…)` follow a switch without a reload.
    let t: (english: string) => string;
    let localized: (english: string, russian: string) => string;
    $: t = (english: string) => $locale === "ru" ? (ruCopy[english] ?? english) : english;
    $: localized = (english: string, russian: string) =>
        $locale === "ru" ? russian : english;

    export let view:
        | "today"
        | "tasks"
        | "calendar"
        | "contacts"
        | "spaces"
        | "trash"
        | "sharing" = "today";

    /** The encrypted workspace: spaces, sharing and the routed views, synced through the core engine. */
    let collectionName = "";
    let selectedCollectionId = "";
    let selectedCollection: SpaceEntry | undefined;
    let canWriteSelectedCollection = false;
    let requestedSpaceId = "";
    let pimItems: MaterializedPimItem[] = [];
    let spaceMembers: Record<string, SpaceMemberSummary[]> = {};
    /** The decrypted metadata of each listed space, as the last catalog read it; a rotation reseals it. */
    let spaceMetadata: Record<string, Uint8Array | null> = {};
    let trashedCollections: SpaceEntry[] = [];

    // The core engine: one tab of the account owns it, the others call it there.
    let engine: EngineClient | null = null;
    /** The keys the engine of this tab has registered, when this tab owns it. */
    const engineKeys = new RegisteredKeys();
    /** This tab's catalog as the engine takes it, once fetched in this unlock lifetime. */
    let engineCatalog: EngineCatalog | null = null;
    let catalogFetchedAt = 0;
    /** The spaces the last catalog could not describe, and why; the next pass tries them again. */
    let catalogStops: Record<string, CatalogStopCode> = {};
    let deletedItems: TrashEntry[] = [];
    let visibleItems: MaterializedPimItem[] = [];
    let visibleDeletedItems: TrashEntry[] = [];
    /** Another tab owns the engine and has not taken this tab's calls for 10 s. */
    let engineUnresponsive = false;
    /** The engine's state of every space it knows, as of its last statuses. */
    let spaceStatuses: SpaceStatus[] = [];
    /** This device's edits that are not being sent: refused, or waiting for keys. */
    let heldEdits: HeldEdit[] = [];
    /**
     * This window has no storage the engine can use (as a private window): no data
     * screen, nothing in memory. Only before the engine has served this page a call.
     */
    let storageUnavailable = false;
    /** Why: no private file system for this window, or a fault of the device's storage. */
    let storageFault: "window" | "fault" = "window";
    /** While the storage is unavailable, the page asks the engine again on this timer. */
    let storageRetry: ReturnType<typeof setTimeout> | null = null;
    const STORAGE_RETRY_MS = 5_000;
    /** The engine has answered a call of this page: its storage exists. */
    let engineServed = false;
    /** This workspace's account (its scope), once its engine client starts: its set-aside and sign-out. */
    let setAsideScope = "";
    /** The account's cache was set aside and the user has not hidden the notice yet. */
    let setAside: SetAsideRecord | null = null;
    let syncTail: Promise<unknown> = Promise.resolve();
    let viewTail: Promise<unknown> = Promise.resolve();
    /** How often the owner tab syncs, and how old the catalog may get before it is fetched again. */
    const AUTO_SYNC_INTERVAL_MS = 30_000;
    const CATALOG_MAX_AGE_MS = 5 * 60_000;

    let inviteTtlMinutes = "60";
    let inviteRole: "editor" | "reader" = "editor";
    let inviteCodeIssued = "";
    let inviteCodeToRedeem = "";
    let inviteNotePlaintext = "";
    let inviteRedeemedNote = "";

    let loadingAction = "";
    let deviceAuthorizationCode = "";
    let workspaceDestroyed = false;
    /**
     * This page signed its engine client out (the layout's sign-out): the workspace
     * ends there, before the vault is locked, and what it was still doing shows nothing.
     */
    let signedOutHere = false;

    let deleteModalOpen = false;
    let pendingDeleteCollectionId = "";
    let collectionFormError = "";
    let suggestedPersonalSpace = false;
    let stopManualSyncRegistration = () => {};

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder();

    const inviteTtlOptions = [
        { value: 15, en: "15 minutes", ru: "15 минут" },
        { value: 30, en: "30 minutes", ru: "30 минут" },
        { value: 60, en: "1 hour", ru: "1 час" },
        { value: 180, en: "3 hours", ru: "3 часа" },
        { value: 720, en: "12 hours", ru: "12 часов" },
        { value: 1440, en: "24 hours", ru: "24 часа" },
        { value: 4320, en: "3 days", ru: "3 дня" },
        { value: 10080, en: "7 days", ru: "7 дней" },
    ];

    /**
     * Generates cryptographically strong random bytes in browser context.
     */
    const randomBytes = (length: number): Uint8Array => {
        const out = new Uint8Array(length);
        crypto.getRandomValues(out);
        return out;
    };

    const setLoading = (value: string) => {
        loadingAction = value;
    };

    const clearLoading = () => {
        loadingAction = "";
    };

    const captureWorkspaceLifetime = (): (() => boolean) => {
        const isVaultCurrent = captureWebVaultLifetime();
        const username = $appState.currentUsername;
        const endpoint = $appState.cloudBaseUrl;
        return () => !workspaceDestroyed && !signedOutHere && isVaultCurrent() &&
            $appState.currentUsername === username &&
            $appState.cloudBaseUrl === endpoint;
    };

    // A mounted workspace belongs to one unlock lifetime, including work that
    // is waiting on a response.
    let isWorkspaceCurrent = () => false;
    const requireWorkspaceCurrent = () => {
        if (!isWorkspaceCurrent()) {
            throw new Error("The workspace changed. Reopen the editor and try again.");
        }
    };
    async function inWorkspace<T>(operation: Promise<T>): Promise<T> {
        try {
            return await operation;
        } finally {
            // Also replace a late 401/error, so retry/catch paths cannot adopt
            // the next account or mistake stale work for recoverable input.
            requireWorkspaceCurrent();
        }
    }

    const setNotice = (
        notice: string,
        options: Parameters<typeof notify>[1] = {},
    ) => {
        // Without storage the page says that alone, in place of the data screen.
        if (!isWorkspaceCurrent() || storageUnavailable) return;
        notify(notice, { source: localized("Web app", "Веб-приложение"), ...options });
    };

    const clearDeviceAuthorizationQuery = () => {
        const url = new URL(window.location.href);
        url.searchParams.delete("device_code");
        window.history.replaceState({}, "", url);
        deviceAuthorizationCode = "";
    };

    const approveDeviceAuthorization = async () => {
        if (!deviceAuthorizationCode) return;
        setLoading("device-authorization");
        try {
            const challenge = await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.inspectDeviceAuthorization(
                    $appState.cloudBaseUrl,
                    deviceAuthorizationCode,
                    accessToken,
                ),
            ));
            const recipientKey = normalizeByteArray(
                challenge.hpke_public_key,
                32,
                "Desktop authorization public key",
            );
            const encryptedMasterKeyPackage = await inWorkspace(withActiveMasterKey(
                (masterKey) =>
                    encryptAccountMasterKeyForDevice(
                        masterKey,
                        recipientKey,
                        challenge.flow_id,
                    ),
            ));
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.approveDeviceAuthorization(
                    $appState.cloudBaseUrl,
                    deviceAuthorizationCode,
                    encryptedMasterKeyPackage,
                    accessToken,
                ),
            ));
            setNotice(localized(
                "Desktop sign-in approved. You may return to Kamori Desktop.",
                "Вход на компьютере подтверждён. Вернитесь в Kamori Desktop.",
            ));
            clearDeviceAuthorizationQuery();
        } catch (error) {
            const message = engineErrorText(error, $locale);
            setNotice(`${localized("Desktop authorization failed", "Не удалось подтвердить вход на компьютере")}: ${message}`);
        } finally {
            clearLoading();
        }
    };

    const withAccessToken = (): string => {
        const token = tokenStore.getAccessToken();
        if (!token) {
            throw new Error(localized("Sign in first.", "Сначала войдите."));
        }
        return token;
    };

    const keepAccessToken = (accessToken: string) => {
        requireWorkspaceCurrent();
        tokenStore.setAccessToken(accessToken);
        appState.update((state) => ({
            ...state,
            accessToken,
        }));
    };

    // A refresh replaces the session, and with it the token the engine holds: the
    // engine is told the new one, in this tab or the one that owns it.
    const persistRotatedAccessToken = alsoTellTheEngine(keepAccessToken, currentEngine);

    async function withAccessRetry<T>(
        operation: (accessToken: string) => Promise<T>,
    ): Promise<T> {
        requireWorkspaceCurrent();
        return runWithAccessRefreshRetry({
            missingAccessTokenMessage: localized("Sign in first.", "Сначала войдите."),
            refreshUnauthorizedMessage: localized("Session expired. Sign in again.", "Сеанс истёк. Войдите снова."),
            getAccessToken: withAccessToken,
            operation: (accessToken: string) => inWorkspace(operation(accessToken)),
            refresh: () => {
                requireWorkspaceCurrent();
                return inWorkspace(cloudApi.refresh($appState.cloudBaseUrl));
            },
            onAccessTokenRotated: persistRotatedAccessToken,
            // The cookie may hold another account's session (signed in in another
            // tab): its token is never used here, and this page stops as it does for
            // that sign-in.
            isAccount: async (username: string) =>
                (await accountScope($appState.cloudBaseUrl, username)) === activeWebVaultScope(),
            onAccountChanged: () => {
                if (!isWorkspaceCurrent()) return;
                const client = engine;
                if (client && currentEngine() === client) setCurrentEngine(null);
                if (client) void client.close();
                showSignedOut(localized(
                    "Another account signed in in another tab.",
                    "В другой вкладке выполнен вход в другой аккаунт.",
                ));
            },
            onRefreshUnauthorized: () => {
                requireWorkspaceCurrent();
                tokenStore.clear();
                appState.update((state) => ({
                    ...state,
                    accessToken: null,
                    totpContinuationToken: null,
                }));
            },
        });
    }

    /**
     * Creates local-only collection entry with generated 32-byte CMK.
     */
    const createCollection = async () => {
        const name = collectionName.trim();
        if (!name) {
            collectionFormError = localized(
                "Space name is required.",
                "Введите название пространства.",
            );
            return;
        }

        collectionFormError = "";
        setLoading("space-create");
        try {
            const spaceId = crypto.randomUUID();
            const spaceKey = randomBytes(32);
            const device = getActiveWebDevice();
            const encryptedKeyPackage = encode(
                await inWorkspace(wrapSpaceKeyForDevice(
                    spaceKey,
                    device.identity.hpke_public_key,
                )),
            );
            const encryptedMetadata = await inWorkspace(encryptVaultBytes(
                spaceKey,
                encode({ version: 1, kind: "pim", name }),
            ));
            const encryptedRecoveryKeyPackage = await inWorkspace(withActiveMasterKey(
                async (masterKey) =>
                    encode(await inWorkspace(wrapSpaceKeyForAccountRecovery(masterKey, spaceKey))),
            ));
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.createSpace(
                    $appState.cloudBaseUrl,
                    {
                        space_id: spaceId,
                        encrypted_metadata: encryptedMetadata,
                        device_key_packages: [
                            {
                                device_id: device.deviceId,
                                key_epoch: 1,
                                encrypted_key_package: encryptedKeyPackage,
                            },
                        ],
                        encrypted_recovery_key_package:
                            encryptedRecoveryKeyPackage,
                    },
                    accessToken,
                ),
            ));
            await inWorkspace(storeSpaceKey(spaceId, 1, spaceKey));
            spacesVersion += 1;
            markCatalogStale();
            await inWorkspace(registerNewSpace({
                spaceId,
                name,
                keyEpoch: 1,
                key: spaceKey,
                syncStartSeq: "0",
                readOnly: false,
            }));
            const entry: SpaceEntry = {
                id: spaceId,
                name,
                keyAvailable: true,
                keyEpoch: 1,
                role: "owner",
                syncedItems: 0,
            };

            appState.update((state) => ({
                ...state,
                collections: [...state.collections, entry],
            }));
            notify(
                localized(
                    `Space "${name}" created.`,
                    `Пространство «${name}» создано.`,
                ),
                { kind: "success", source: localized("Spaces", "Пространства") },
            );

            selectedCollectionId = entry.id;
            collectionName = "";
            spacesChangedHere();
        } catch (error) {
            const message = engineErrorText(error, $locale);
            collectionFormError = `${localized("Space creation failed", "Не удалось создать пространство")}: ${message}`;
            setNotice(collectionFormError, {
                kind: "error",
                source: localized("Spaces", "Пространства"),
            });
        } finally {
            clearLoading();
        }
    };

    /** The space a save goes to, if this account may write to it; the core does not check roles of its own saves. */
    const requireWritable = (spaceId: string): SpaceEntry => {
        const collection = $appState.collections.find((item) => item.id === spaceId);
        if (!collection) {
            throw new Error(localized("Choose a collection first.", "Сначала выберите пространство."));
        }
        if (collection.role === "reader") {
            throw new Error(localized(
                "Reader access does not allow changes.",
                "Доступ только для чтения не разрешает изменения.",
            ));
        }
        if (!collection.keyAvailable) {
            throw new Error(localized(
                "This device has no key for the selected space yet. Sync and try again.",
                "У этого устройства ещё нет ключа выбранного пространства. Синхронизируйте и повторите попытку.",
            ));
        }
        return collection;
    };

    /**
     * Sends the queued edits in the background, after a save has ended with its
     * local write, and says whether this space's edits reached the server.
     */
    const sendInBackground = (spaceId: string, announce: boolean) => {
        const queued = () => {
            if (announce) {
                setNotice(localized(
                    "Changes saved to the encrypted offline outbox.",
                    "Изменения сохранены в зашифрованной офлайн-очереди.",
                ));
            }
        };
        if (!navigator.onLine) {
            queued();
            return;
        }
        void (async () => {
            try {
                await engineCall("sendPending", []);
                const statuses = await engineCall("spaceStatuses", []);
                showStatuses(statuses);
                const status = statuses.find((entry) => entry.spaceId === spaceId);
                if (status && status.pending === 0) {
                    if (announce) {
                        setNotice(localized(
                            "Changes encrypted and synced.",
                            "Изменения зашифрованы и синхронизированы.",
                        ));
                    }
                } else {
                    queued();
                }
            } catch {
                if (isWorkspaceCurrent()) queued();
            }
        })();
    };

    /** The operation id of each submit attempt, until it succeeds. */
    const submitAttempts = new SubmitAttempts();

    /**
     * Writes through the engine, then reads the space's items again. The save is its
     * write: a failed re-read does not fail it (`changed` reads the items again).
     */
    const writeThenShow = <T,>(spaceId: string, write: () => Promise<T>): Promise<T> =>
        saveThenShow(write, () => inWorkspace(loadView([spaceId])), (error) => {
            console.warn("Kamori could not read the view again after a save", error);
        });

    const savePimItem = async (
        kind: PimResourceKind,
        item: MaterializedPimItem | undefined,
        requestedFields: Record<string, PimValue>,
        editorAttempt?: string,
    ) => {
        if (item) selectedCollectionId = item.spaceId;
        const spaceId = item?.spaceId ?? selectedCollectionId;
        // One per opening of the editor: a submit again after any failure repeats the
        // first call, which the engine answers with what it wrote, if it wrote it.
        const attempt = `save:${editorAttempt ?? crypto.randomUUID()}`;
        setLoading("pim-save");
        try {
            requireWritable(spaceId);
            // A resubmit repeats the first call; fields changed since go on top of it.
            await writeThenShow(spaceId, () => saveEdit(
                submitAttempts,
                attempt,
                kind,
                item,
                requestedFields,
                (edit, clientOpId) => engineCall("upsertItem", [spaceId, edit, clientOpId]),
            ));
        } catch (error) {
            const message = engineErrorText(error, $locale);
            setNotice(message, { kind: "error", source: localized("Editor", "Редактор") });
            // The editor stays open and shows the message.
            throw error instanceof Error ? error : new Error(message);
        } finally {
            clearLoading();
        }
        // The save is its local write: from here on it has succeeded, and an error of
        // an earlier attempt of it no longer holds.
        submitAttempts.settled(attempt);
        clearNotifications(localized("Editor", "Редактор"));
        sendInBackground(spaceId, true);
    };

    const setTaskCompleted = async (
        item: MaterializedPimItem,
        completed: boolean,
    ) => {
        selectedCollectionId = item.spaceId;
        // The same change of the same version is the same attempt until it succeeds.
        const attempt = `complete:${item.spaceId}:${item.projectionId}:${item.headOperationId}:${completed}`;
        const clientOpId = submitAttempts.idFor(attempt);
        setLoading(`task-${item.resourceId}`);
        try {
            requireWritable(item.spaceId);
            await writeThenShow(item.spaceId, () => engineCall("upsertItem", [
                item.spaceId,
                {
                    itemId: item.resourceId,
                    kind: "task",
                    projectionId: item.projectionId,
                    expectedHeadOperationId: item.headOperationId,
                    fields: {
                        completed: { type: "boolean", value: completed },
                        completed_at: completed
                            ? { type: "text", value: dateToIcalendarUtc(new Date()) }
                            : { type: "null" },
                        dtstamp: { type: "text", value: dateToIcalendarUtc(new Date()) },
                    },
                },
                clientOpId,
            ]));
            submitAttempts.settled(attempt);
            sendInBackground(item.spaceId, false);
            setNotice(completed
                ? localized("Task completed.", "Задача выполнена.")
                : localized("Task reopened.", "Задача снова открыта."));
        } catch (error) {
            setNotice(`${localized("Task update failed", "Не удалось обновить задачу")}: ${engineErrorText(error, $locale)}`);
        } finally {
            clearLoading();
        }
    };

    const deletePimItem = async (item: MaterializedPimItem) => {
        selectedCollectionId = item.spaceId;
        const attempt = `delete:${item.spaceId}:${item.projectionId}:${item.headOperationId}`;
        const clientOpId = submitAttempts.idFor(attempt);
        setLoading(`delete-${item.resourceId}`);
        try {
            requireWritable(item.spaceId);
            await writeThenShow(item.spaceId, () => engineCall("deleteItem", [
                item.spaceId,
                {
                    itemId: item.resourceId,
                    kind: item.kind,
                    projectionId: item.projectionId,
                    expectedHeadOperationId: item.headOperationId,
                },
                clientOpId,
            ]));
            submitAttempts.settled(attempt);
            sendInBackground(item.spaceId, false);
            setNotice(localized(
                "Item moved to Trash. You can restore it from the Trash section.",
                "Элемент перемещён в корзину. Его можно восстановить в разделе «Корзина».",
            ));
        } catch (error) {
            setNotice(`${localized("Delete failed", "Не удалось удалить")}: ${engineErrorText(error, $locale)}`);
        } finally {
            clearLoading();
        }
    };

    const restorePimItem = async (item: TrashEntry) => {
        selectedCollectionId = item.spaceId;
        const attempt = `restore:${item.spaceId}:${item.tombstoneOperationId}`;
        const clientOpId = submitAttempts.idFor(attempt);
        setLoading(`restore-${item.tombstoneOperationId}`);
        try {
            requireWritable(item.spaceId);
            await writeThenShow(item.spaceId, () =>
                engineCall("restoreItem", [item.spaceId, item.tombstoneOperationId, clientOpId]),
            );
            submitAttempts.settled(attempt);
            sendInBackground(item.spaceId, false);
            notify(
                localized(
                    "Item restored from Trash.",
                    "Элемент восстановлен из корзины.",
                ),
                {
                    kind: "success",
                    source: localized("Trash", "Корзина"),
                },
            );
        } catch (error) {
            setNotice(
                `${localized("Restore failed", "Не удалось восстановить")}: ${engineErrorText(error, $locale)}`,
                {
                    kind: "error",
                    source: localized("Trash", "Корзина"),
                },
            );
        } finally {
            clearLoading();
        }
    };

    const requestCollectionDelete = (collectionId: string) => {
        pendingDeleteCollectionId = collectionId;
        deleteModalOpen = true;
    };

    const deleteCollection = async () => {
        if (!pendingDeleteCollectionId) {
            return;
        }
        const collectionId = pendingDeleteCollectionId;
        setLoading("space-delete");
        try {
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.moveSpaceToTrash(
                    $appState.cloudBaseUrl,
                    collectionId,
                    accessToken,
                ),
            ));
            const removed = $appState.collections.find(
                (item) => item.id === collectionId,
            );
            appState.update((state) => ({
                ...state,
                collections: state.collections.filter(
                    (item) => item.id !== collectionId,
                ),
            }));
            notify(
                localized(
                    "Space moved to trash for 30 days.",
                    "Пространство перемещено в корзину на 30 дней.",
                ),
                { kind: "success", source: localized("Spaces", "Пространства") },
            );
            if (removed) {
                trashedCollections = [removed, ...trashedCollections];
            }
            // The owner fetches its catalog again: the engine forgets the key, and the
            // space's unsent edits stay held.
            spacesChangedHere();
            if (selectedCollectionId === collectionId) {
                selectedCollectionId = "";
            }
            pendingDeleteCollectionId = "";
            deleteModalOpen = false;
        } catch (error) {
            const message = engineErrorText(error, $locale);
            setNotice(`${localized("Space deletion failed", "Не удалось удалить пространство")}: ${message}`);
        } finally {
            clearLoading();
        }
    };

    const restoreCollection = async (collectionId: string) => {
        setLoading(`space-restore-${collectionId}`);
        try {
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.restoreSpace(
                    $appState.cloudBaseUrl,
                    collectionId,
                    accessToken,
                ),
            ));
            trashedCollections = trashedCollections.filter(
                (item) => item.id !== collectionId,
            );
            setNotice(localized(
                "Space restored. Syncing its encrypted history...",
                "Пространство восстановлено. Синхронизируем зашифрованную историю…",
            ));
            spacesVersion += 1;
            markCatalogStale();
            engine?.catalogChanged();
            await inWorkspace(syncNow());
        } catch (error) {
            const message = engineErrorText(error, $locale);
            setNotice(`${localized("Space restore failed", "Не удалось восстановить пространство")}: ${message}`);
        } finally {
            clearLoading();
        }
    };

    // --- Sync and view through the core engine ------------------------------------

    /** The calls that change items. */
    const EDITS: ReadonlySet<EngineMethod> = new Set<EngineMethod>([
        "upsertItem",
        "deleteItem",
        "restoreItem",
        "discardBlockedEdit",
        "releaseBlockedEdits",
    ]);

    /**
     * An edit that the end of the workspace cut off, whatever ended it: a sign-out
     * here or in another tab, another account, a newer Kamori, the server's end of
     * the session, a refresh refused, the check of a page back from the cache, or
     * the unmount (each closes or stops the client, and its calls fail with that).
     * The notice names nothing of the edit, and stays after the workspace has gone:
     * it is the signed-out page's, whoever signs in next.
     */
    const reportUnsavedEdit = (error: unknown) => {
        if (!editCutOffByEnd(error) && !closedClient(error)) return;
        notify(editNotSavedText(error, $locale), { kind: "error", source: "Kamori", persistent: true });
    };

    /**
     * Calls the engine; a call the engine restarted under is made again with the same
     * arguments. A sign-out from this page waits for an edit (`trackEdit`); one that
     * the session's end still stops is reported.
     */
    const engineCall = <M extends EngineMethod>(
        method: M,
        args: EngineMethods[M]["args"],
    ): Promise<EngineMethods[M]["result"]> => {
        const client = engine;
        if (!client) {
            return Promise.reject(new Error(localized("Sign in first.", "Сначала войдите.")));
        }
        const call = callAgain(() => client.call(method, args)).then(
            (value) => {
                if (isWorkspaceCurrent()) {
                    engineServed = true;
                    // Storage that was busy or failing at the start is back: the data
                    // screen comes back, with its data, without a reload.
                    if (storageUnavailable) {
                        storageUnavailable = false;
                        void readStates().catch(() => {});
                        void loadView().catch(() => {});
                        void fullSync();
                    }
                }
                return value;
            },
            (error: unknown) => {
                storageGone(error);
                throw error;
            },
        );
        if (!EDITS.has(method)) return inWorkspace(call);
        return inWorkspace(trackEdit(call.catch((error: unknown) => {
            reportUnsavedEdit(error);
            throw error;
        })));
    };

    /**
     * Whether the engine said this window has no storage it can use, before it ever
     * served this page: then the page shows that in place of its data screen, and
     * nothing else. Once it has served, the storage exists and is only busy (another
     * worker still holds its files): an ordinary error, which keeps the data screen
     * and an open editor with what the user typed.
     */
    const storageGone = (error: unknown): boolean => {
        if (engineServed || !isEngineError(error) || error.code !== "storage_unavailable") return false;
        if (isWorkspaceCurrent()) {
            storageUnavailable = true;
            storageFault = storageFaultKind(error);
            retryStorageSoon();
        }
        return true;
    };

    /**
     * Asks the engine again, until it can use the storage: a full disk or a passing
     * fault of the browser's storage needs no reload. (The engine retries its start
     * on a call made after its own pause.)
     */
    const retryStorageSoon = () => {
        if (storageRetry) return;
        storageRetry = setTimeout(() => {
            storageRetry = null;
            if (!isWorkspaceCurrent() || !storageUnavailable || !engine) return;
            void engineCall("spaceStatuses", []).catch(() => {});
        }, STORAGE_RETRY_MS);
    };

    /** Runs syncs one after another, so that two never fetch the catalog at once. */
    const serialized = <T>(run: () => Promise<T>): Promise<T> => {
        const next = syncTail.then(run, run);
        syncTail = next.catch(() => {});
        return next;
    };

    /** The spaces whose keys the engine has, as of its last statuses. */
    let availableSpaces = "";

    /** The held counts of the last statuses: the held edits are read again when they change. */
    let heldCounts = "";

    const showStatuses = (statuses: SpaceStatus[]) => {
        if (!isWorkspaceCurrent()) return;
        spaceStatuses = statuses;
        setPendingOperations(statuses.reduce((sum, status) => sum + status.pending, 0));
        setHeldOperations(statuses.reduce((sum, status) => sum + status.blocked + status.waitingForKeys, 0));
        const held = statuses
            .filter((status) => status.blocked + status.waitingForKeys > 0)
            .map((status) => `${status.spaceId}:${status.blocked}:${status.waitingForKeys}`)
            .join(",");
        if (held !== heldCounts) {
            heldCounts = held;
            void readHeldEdits().catch(() => {});
        }
        // The engine lists the items of the spaces it knows: when the owner tab has
        // registered or forgotten a key, every tab reads its items again.
        const available = statuses
            .filter((status) => status.available)
            .map((status) => status.spaceId)
            .sort()
            .join(",");
        if (available !== availableSpaces) {
            availableSpaces = available;
            void loadView().catch(() => {});
        }
    };

    /** Reads the held edits again; one read at a time, so an older answer never replaces a newer one. */
    let heldTail: Promise<unknown> = Promise.resolve();
    const readHeldEdits = (): Promise<HeldEdit[]> => {
        const run = async () => {
            const held = await engineCall("heldEdits", []);
            if (isWorkspaceCurrent()) heldEdits = held;
            return held;
        };
        const next = heldTail.then(run, run);
        heldTail = next.catch(() => {});
        return next;
    };

    /** Reads the statuses and the held edits again, after the user acted on a held edit. */
    const readStates = async () => {
        showStatuses(await engineCall("spaceStatuses", []));
        await readHeldEdits();
    };

    /**
     * "Retry": the space's blocked edits go back in the queue and the space syncs at
     * once. An edit the server refuses again is blocked again.
     */
    const retryHeldEdits = async (spaceId: string) => {
        try {
            await engineCall("releaseBlockedEdits", [spaceId]);
            await engineCall("syncSpace", [spaceId]);
        } finally {
            await readStates().catch(() => {});
        }
    };

    /**
     * "Delete edit", confirmed by the user for the edit and the edits made from it that
     * were shown (`chainDigest`). Others now, even as many, are `edit_changed`, and
     * nothing is deleted.
     */
    const discardHeldEdit = async (edit: HeldEdit, clientOpId: string) => {
        try {
            await engineCall("discardBlockedEdit", [edit.spaceId, edit.operationId, edit.chainDigest, clientOpId]);
        } finally {
            await readStates().catch(() => {});
        }
    };

    /**
     * Reads the items and the trash of `spaceIds` (every space without them) and the
     * counters from the engine. Reads run one after another, so an older answer never
     * replaces a newer one.
     */
    const loadView = (spaceIds?: string[]): Promise<void> => {
        const run = async () => {
            if (!engine) return;
            if (spaceIds) {
                for (const spaceId of spaceIds) {
                    const [items, deleted] = await Promise.all([
                        engineCall("listItems", [spaceId]),
                        engineCall("listDeletedItems", [spaceId]),
                    ]);
                    pimItems = replaceSpaces(pimItems, [spaceId], items.map(viewItem));
                    deletedItems = replaceSpaces(deletedItems, [spaceId], deleted.map(trashEntry));
                }
            } else {
                const [items, deleted] = await Promise.all([
                    engineCall("listItems", []),
                    engineCall("listDeletedItems", []),
                ]);
                pimItems = items.map(viewItem);
                deletedItems = deleted.map(trashEntry);
            }
            const counts = await engineCall("itemCounts", []);
            const bySpace = new Map(counts.map((count) => [count.spaceId, count.items]));
            appState.update((state) => ({
                ...state,
                collections: state.collections.map((collection) => ({
                    ...collection,
                    syncedItems: bySpace.get(collection.id) ?? 0,
                })),
                syncedItemsTotal: counts.reduce((sum, count) => sum + count.items, 0),
            }));
        };
        const next = viewTail.then(run, run);
        viewTail = next.catch(() => {});
        return next;
    };

    /**
     * A failure of one space's part of the catalog, unless the whole workspace ended:
     * a sign-out, another account, or the end of the session (the refresh's 401
     * dropped the token) stops the whole fetch.
     */
    const spaceFailure = (error: unknown): unknown => {
        requireWorkspaceCurrent();
        if (!tokenStore.getAccessToken()) throw error;
        return error;
    };

    /** This space's key at its current epoch: this device's own, or unwrapped from a package. */
    const spaceKeyOf = async (
        space: SpaceSummary,
        recoveryPackages: Map<string, Uint8Array>,
        device: ReturnType<typeof getActiveWebDevice>,
    ): Promise<Uint8Array | null> => {
        let key = await inWorkspace(loadSpaceKey(space.space_id, space.key_epoch));
        if (!key) {
            const recoveryPackage = recoveryPackages.get(
                `${space.space_id}:${space.key_epoch}`,
            );
            if (recoveryPackage) {
                key = await inWorkspace(withActiveMasterKey((masterKey) =>
                    unwrapSpaceKeyFromAccountRecovery(
                        masterKey,
                        decode(recoveryPackage),
                    ),
                ));
                if (key.length !== 32) {
                    throw new Error(
                        `Invalid recovery key package for space ${space.space_id}`,
                    );
                }
                await inWorkspace(storeSpaceKey(space.space_id, space.key_epoch, key));
            }
        }
        const packageForThisDevice = space.device_key_packages.find(
            (item) =>
                item.device_id === device.deviceId &&
                item.key_epoch === space.key_epoch,
        );
        if (!key && packageForThisDevice) {
            key = await inWorkspace(unwrapSpaceKeyForDevice(
                decode(packageForThisDevice.encrypted_key_package),
                device.identity.hpke_private_key,
            ));
            await inWorkspace(storeSpaceKey(space.space_id, space.key_epoch, key));
        }
        return key;
    };

    /** Gives the server the packages of `key` it lacks: this device's and the account's recovery one. */
    const shareSpaceKey = async (
        space: SpaceSummary,
        key: Uint8Array,
        recoveryPackages: Map<string, Uint8Array>,
        device: ReturnType<typeof getActiveWebDevice>,
    ): Promise<void> => {
        const packageForThisDevice = space.device_key_packages.some(
            (item) =>
                item.device_id === device.deviceId &&
                item.key_epoch === space.key_epoch,
        );
        if (!packageForThisDevice) {
            const encryptedDevicePackage = encode(
                await inWorkspace(wrapSpaceKeyForDevice(
                    key,
                    device.identity.hpke_public_key,
                )),
            );
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.putDeviceKeyPackage(
                    $appState.cloudBaseUrl,
                    space.space_id,
                    {
                        device_id: device.deviceId,
                        key_epoch: space.key_epoch,
                        encrypted_key_package: encryptedDevicePackage,
                    },
                    accessToken,
                ),
            ));
        }
        if (!recoveryPackages.has(`${space.space_id}:${space.key_epoch}`)) {
            const recoveryPackage = await inWorkspace(withActiveMasterKey(
                async (masterKey) =>
                    encode(await inWorkspace(wrapSpaceKeyForAccountRecovery(masterKey, key))),
            ));
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.putRecoveryKeyPackage(
                    $appState.cloudBaseUrl,
                    space.space_id,
                    space.key_epoch,
                    recoveryPackage,
                    accessToken,
                ),
            ));
        }
    };

    /**
     * Fetches the catalog: the spaces, their roles, key packages and names, the
     * trashed spaces and the members of owned spaces. Keys come from this device's
     * package or the account's recovery package, as before.
     *
     * One space whose part fails (its key package, its members, a package upload)
     * does not stop the others: it keeps its last known key and state, and says
     * why in its own state (`catalogStops`). Only the list of spaces itself, or the
     * end of the workspace, fails the whole fetch.
     */
    const refreshCatalog = async (): Promise<EngineCatalog | null> => {
        const version = spacesVersion;
        // One list at a time, each waiting out a busy server (`fetchCatalogLists`).
        const {
            spaces: response,
            recoveryPackages: recoveryResponse,
            trash: trashResponse,
        } = await fetchCatalogLists({
            spaces: () => inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.listSpaces($appState.cloudBaseUrl, accessToken),
            )),
            recoveryPackages: () => inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.listRecoveryKeyPackages(
                    $appState.cloudBaseUrl,
                    accessToken,
                ),
            )),
            trash: () => inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.listTrashedSpaces(
                    $appState.cloudBaseUrl,
                    accessToken,
                ),
            )),
        });
        const recoveryPackages = new Map(
            recoveryResponse.packages.map((item) => [
                `${item.space_id}:${item.key_epoch}`,
                item.encrypted_key_package,
            ]),
        );
        const device = getActiveWebDevice();
        const collections: SpaceEntry[] = [];
        const remembered: RememberedSpace[] = [];
        const kept: string[] = [];
        const stops: Record<string, CatalogStopCode> = {};
        const nextSpaceMembers: Record<string, SpaceMemberSummary[]> = {};
        const nextSpaceMetadata: Record<string, Uint8Array | null> = {};
        const known = new Map((engineCatalog?.spaces ?? []).map((entry) => [entry.spaceId, entry]));
        const shown = new Map($appState.collections.map((collection) => [collection.id, collection]));
        for (const space of response.spaces) {
            let key: Uint8Array | null = null;
            try {
                key = await spaceKeyOf(space, recoveryPackages, device);
            } catch (error) {
                stops[space.space_id] = catalogStopOf("key", spaceFailure(error));
            }
            if (key) {
                try {
                    await shareSpaceKey(space, key, recoveryPackages, device);
                } catch (error) {
                    stops[space.space_id] ??= catalogStopOf("details", spaceFailure(error));
                }
            }
            if (space.role === "owner") {
                try {
                    const memberDirectory = await inWorkspace(withAccessRetry((accessToken) =>
                        cloudApi.listSpaceMembers(
                            $appState.cloudBaseUrl,
                            space.space_id,
                            accessToken,
                        ),
                    ));
                    nextSpaceMembers[space.space_id] = memberDirectory.members;
                } catch (error) {
                    stops[space.space_id] ??= catalogStopOf("details", spaceFailure(error));
                    if (spaceMembers[space.space_id]) nextSpaceMembers[space.space_id] = spaceMembers[space.space_id];
                }
            }
            if (!key && stops[space.space_id]) {
                // Its last known state: the entry this tab had, or none, and the key the
                // engine holds stays registered (`kept`).
                const before = known.get(space.space_id);
                const collection = shown.get(space.space_id);
                collections.push({
                    id: space.space_id,
                    name: collection?.name ?? before?.name ?? `Space ${space.space_id.slice(0, 8)}`,
                    keyAvailable: Boolean(before) || (collection?.keyAvailable ?? false),
                    keyEpoch: before?.keyEpoch ?? collection?.keyEpoch ?? space.key_epoch,
                    role: space.role,
                    syncedItems: 0,
                    unsnapshotted: collection?.unsnapshotted,
                });
                if (space.space_id in spaceMetadata) nextSpaceMetadata[space.space_id] = spaceMetadata[space.space_id];
                if (before) remembered.push(before);
                else kept.push(space.space_id);
                continue;
            }
            const plain = await plainMetadata(key, space.encrypted_metadata);
            const name = await spaceName(space.space_id, key, space.encrypted_metadata);
            nextSpaceMetadata[space.space_id] = plain;
            collections.push({
                id: space.space_id,
                name,
                keyAvailable: Boolean(key),
                keyEpoch: space.key_epoch,
                role: space.role,
                syncedItems: 0,
                unsnapshotted: unsnapshottedOf(plain)?.reason ?? null,
            });
            if (key) {
                remembered.push({
                    spaceId: space.space_id,
                    name,
                    keyEpoch: space.key_epoch,
                    key,
                    // Where this account's view of the log starts: its membership,
                    // or the last complete snapshot of the current key.
                    syncStartSeq: String(Math.max(space.history_start_seq, space.current_state_start_seq)),
                    readOnly: space.role === "reader",
                });
            }
        }

        const trash: SpaceEntry[] = [];
        for (const space of trashResponse.spaces) {
            const key = await inWorkspace(loadSpaceKey(space.space_id, space.key_epoch));
            trash.push({
                id: space.space_id,
                name: await spaceName(space.space_id, key, space.encrypted_metadata),
                keyAvailable: Boolean(key),
                keyEpoch: space.key_epoch,
                role: space.role,
                syncedItems: 0,
            });
        }
        // This tab changed its spaces meanwhile: the list may lack the change.
        if (version !== spacesVersion) return null;
        catalogVersion = version;
        trashedCollections = trash;
        spaceMembers = nextSpaceMembers;
        catalogMemberLists += 1;
        spaceMetadata = nextSpaceMetadata;
        const previous = new Map($appState.collections.map((collection) => [collection.id, collection.syncedItems]));
        for (const collection of collections) {
            collection.syncedItems = previous.get(collection.id) ?? 0;
        }
        appState.update((state) => ({ ...state, collections }));
        catalogStops = stops;
        const catalog: EngineCatalog = {
            spaces: remembered,
            listedIds: response.spaces.map((space) => space.space_id),
            kept,
        };
        engineCatalog = catalog;
        catalogFetchedAt = Date.now();
        return catalog;
    };

    /** Decrypted space metadata, or `null` without a key or when it cannot be opened. */
    const plainMetadata = async (
        key: Uint8Array | null,
        encryptedMetadata: Uint8Array,
    ): Promise<Uint8Array | null> => {
        if (!key) return null;
        try {
            return await inWorkspace(decryptVaultBytes(key, encryptedMetadata));
        } catch {
            requireWorkspaceCurrent();
            return null;
        }
    };

    const spaceName = async (
        spaceId: string,
        key: Uint8Array | null,
        encryptedMetadata: Uint8Array,
    ): Promise<string> => {
        const fallback = `Space ${spaceId.slice(0, 8)}`;
        if (!key) return fallback;
        try {
            const metadata = decode(
                await inWorkspace(decryptVaultBytes(key, encryptedMetadata)),
            ) as { name?: string };
            return metadata.name?.trim() || fallback;
        } catch {
            requireWorkspaceCurrent();
            // Preserve an opaque fallback name for corrupt/old metadata.
            return fallback;
        }
    };

    /** The spaces a sync pass stopped in, with the reason in words, as the sync status says it. */
    const stoppedText = (reports: Record<string, SpaceSyncReport>, language: "en" | "ru"): string => {
        const names = new Map($appState.collections.map((collection) => [collection.id, collection.name]));
        const name = (spaceId: string) => names.get(spaceId) ?? spaceId.slice(0, 8);
        return [
            ...Object.entries(catalogStops)
                .map(([spaceId, code]) => `${name(spaceId)}: ${catalogStopText(code, language)}`),
            ...Object.entries(reports)
                .filter(([spaceId, report]) => report.stopped && !catalogStops[spaceId])
                .map(([spaceId, report]) => `${name(spaceId)}: ${stopReasonText(report.stopped?.reason ?? "", language)}`),
        ].join("; ");
    };

    const appliedCount = (reports: Record<string, SpaceSyncReport>): number =>
        Object.values(reports).reduce((sum, report) => sum + Number(report.applied), 0);

    /** After a pass: the statuses, and whether a space stopped. */
    const finishPass = async (reports: Record<string, SpaceSyncReport>): Promise<boolean> => {
        // A space trashed, left or rotated away: the next pass fetches the catalog first.
        if (catalogIsStale(reports)) markCatalogStale();
        const statuses = await engineCall("spaceStatuses", []);
        showStatuses(statuses);
        const pending = statuses.reduce((sum, status) => sum + status.pending, 0);
        // A space the catalog could not describe counts as one the engine stopped in.
        if (stoppedText(reports, "en")) {
            markSyncFailure({
                en: `Some spaces did not sync: ${stoppedText(reports, "en")}`,
                ru: `Некоторые пространства не синхронизировались: ${stoppedText(reports, "ru")}`,
            }, !navigator.onLine);
            setPendingOperations(pending);
            return false;
        }
        markSyncSuccess(pending);
        return true;
    };

    interface FullSyncOptions {
        announce?: boolean;
        showLoading?: boolean;
        /** Also sync in a tab that does not own the engine (the owner runs it). */
        evenAsFollower?: boolean;
    }

    /**
     * Fetches the catalog; the owner tab then gives the engine its keys in order
     * (new keys, vanished spaces, remembered spaces, held edits) and syncs every
     * space. One space that stops does not stop the others.
     */
    const fullSyncNow = async (options: FullSyncOptions = {}): Promise<boolean> => {
        if (!navigator.onLine) {
            markSyncFailure({ en: "You are offline.", ru: "Нет подключения к сети." }, true);
            withoutCatalog();
            return false;
        }
        catalogTriedAt = Date.now();
        if (options.showLoading) setLoading("sync-now");
        markSyncing();
        try {
            // A catalog that cannot be fetched at all (a busy server, a lost connection)
            // stops no space: the engine still syncs the spaces it has registered. The
            // end of the workspace or session is no such failure.
            const pass = await syncWithCatalog({
                fetchCatalog: refreshCatalog,
                endsThePass: () => !isWorkspaceCurrent() || !tokenStore.getAccessToken(),
                engine: () => engine,
                applyCatalog: (client, catalog) =>
                    inWorkspace(applyCatalog(client, engineKeys, catalog, catalogIsCurrent)),
                syncSpaces: () => engineCall("syncSpaces", []),
                evenAsFollower: options.evenAsFollower,
            });
            const reports = pass.reports;
            const synced = await finishPass(reports);
            if (pass.catalogFailed) throw pass.error;
            if (options.announce) {
                const stopped = stoppedText(reports, $locale);
                notify(
                    localized(
                        `Sync completed: ${appliedCount(reports)} operations received.${stopped ? ` Not synced: ${stopped}.` : ""}`,
                        `Синхронизация завершена: получено операций — ${appliedCount(reports)}.${stopped ? ` Не синхронизированы: ${stopped}.` : ""}`,
                    ),
                    { kind: synced ? "success" : "warning", source: localized("Sync", "Синхронизация") },
                );
            }
            return synced;
        } catch (error) {
            if (!isWorkspaceCurrent() || storageGone(error)) return false;
            const message = engineErrorText(error, $locale);
            markSyncFailure(bothLanguages((language) => engineErrorText(error, language)), !navigator.onLine);
            withoutCatalog();
            if (options.announce && error instanceof VaultSupersededError) {
                // The vault's own notice again, should the user have dismissed it: the
                // same persistent notice replaces the older copy, so it shows once.
                notify(RELOAD_TEXT[$locale], { kind: "error", source: "Kamori", persistent: true });
            } else if (options.announce) {
                notify(`${localized("Sync failed", "Ошибка синхронизации")}: ${message}`, {
                    kind: "error",
                    source: localized("Sync", "Синхронизация"),
                    persistent: true,
                });
            }
            return false;
        } finally {
            if (options.showLoading) clearLoading();
        }
    };

    const fullSync = (options: FullSyncOptions = {}): Promise<boolean> =>
        serialized(() => fullSyncNow(options));

    const syncNow = (): Promise<boolean> =>
        fullSync({ announce: true, showLoading: true, evenAsFollower: true });

    /**
     * The owner tab's automatic cycle: the catalog when it is old, else the keys it
     * has not registered yet, then every space.
     */
    const automaticCycle = (): Promise<boolean> => serialized(async () => {
        if (
            !engineCatalog ||
            !catalogIsCurrent() ||
            Object.keys(catalogStops).length > 0 ||
            Date.now() - catalogFetchedAt >= CATALOG_MAX_AGE_MS
        ) {
            return fullSyncNow();
        }
        const client = engine;
        if (!client || !navigator.onLine) return false;
        try {
            // A space this tab creates or joins meanwhile stops it before it forgets
            // that space's new key or holds its edits; the next cycle fetches again.
            if (!(await inWorkspace(applyCatalog(client, engineKeys, engineCatalog, catalogIsCurrent)))) return false;
            markSyncing();
            return await finishPass(await engineCall("syncSpaces", []));
        } catch (error) {
            if (isWorkspaceCurrent() && !storageGone(error)) {
                markSyncFailure(bothLanguages((language) => engineErrorText(error, language)), !navigator.onLine);
            }
            return false;
        }
    });

    /** The next pass fetches the catalog before it gives the engine any key or hold. */
    const markCatalogStale = () => {
        catalogFetchedAt = 0;
    };

    /** Until a catalog comes, the spaces the engine's cache remembers are the list. */
    const showCachedSpaces = (spaces: CachedSpace[]) => {
        if (engineCatalog) return;
        appState.update((state) => ({
            ...state,
            collections: spaces.map((space) => ({
                id: space.spaceId,
                name: space.name,
                keyAvailable: true,
                keyEpoch: space.keyEpoch,
                // The cache keeps no role: owner actions wait for the catalog.
                role: space.readOnly ? "reader" : "editor",
                syncedItems: 0,
            })),
        }));
        void loadView().catch(() => {});
    };

    /** When this tab last started to fetch the catalog. */
    let catalogTriedAt = 0;
    let catalogRetry: ReturnType<typeof setTimeout> | null = null;

    /**
     * The catalog could not be fetched and this tab has none: it shows the spaces the
     * engine's cache remembers (read through the owner, with no key), and a follower
     * tries the catalog again; the owner's automatic cycle does that in the owner.
     */
    const withoutCatalog = () => {
        const client = engine;
        if (engineCatalog || !client || !isWorkspaceCurrent()) return;
        void engineCall("rememberedSpaces", [])
            .then((spaces) => {
                if (isWorkspaceCurrent()) showCachedSpaces(spaces);
            })
            .catch(() => {});
        if (client.isLeader || catalogRetry) return;
        catalogRetry = setTimeout(() => {
            catalogRetry = null;
            if (!engineCatalog && isWorkspaceCurrent() && !engine?.isLeader) void fullSync();
        }, AUTO_SYNC_INTERVAL_MS);
    };

    /**
     * A follower with no catalog tries it again when the network or the owner's sync
     * says something changed, no more often than the owner's cycle.
     */
    const retryCatalogSoon = () => {
        if (engineCatalog || !engine || engine.isLeader || !isWorkspaceCurrent()) return;
        if (Date.now() - catalogTriedAt < AUTO_SYNC_INTERVAL_MS) return;
        void fullSync();
    };

    /** Counts this tab's changes of spaces: a catalog fetched across one is outdated. */
    let spacesVersion = 0;
    /** The `spacesVersion` the held catalog was fetched at. */
    let catalogVersion = 0;
    /** Whether the held catalog was fetched after this tab's last change of spaces. */
    const catalogIsCurrent = () => catalogVersion === spacesVersion;

    /**
     * This tab created, joined, trashed or restored a space: it fetches its catalog
     * again and tells the account's other tabs to do so. No key goes to another tab.
     */
    const spacesChangedHere = () => {
        spacesVersion += 1;
        markCatalogStale();
        engine?.catalogChanged();
        void fullSync();
    };

    /**
     * A space this tab has just created or joined: in the owner tab, the engine gets
     * its key at once, so that a save into it waits for no catalog or sync. A
     * follower gives no key: the owner registers it from the catalog it fetches
     * again, and a save before that is refused (`missing_key`) and can be repeated.
     */
    const registerNewSpace = async (space: RememberedSpace) => {
        const client = engine;
        if (!client?.isLeader) return;
        if (engineKeys.epochOf(space.spaceId) === space.keyEpoch) return;
        try {
            await callAgain(() => {
                // Asked again before every try: a tab that lost the engine meanwhile
                // would take it back with a key.
                if (!client.isLeader) throw new Error("This tab no longer owns the engine.");
                return client.call("registerSpaceKey", [space.spaceId, space.keyEpoch, space.key, space.syncStartSeq]);
            });
            engineKeys.registered(space.spaceId, space.keyEpoch);
        } catch (error) {
            // The space exists on the server: the catalog fetched next registers it.
            console.warn("Kamori could not give the engine the new space's key", error);
        }
    };

    /** The session ended (Kamori's 401 on a refresh): the page signs in again, locked. */
    const endSession = () => {
        tokenStore.clear();
        lockWebVault();
        appState.update((state) => ({
            ...state,
            accessToken: null,
            totpContinuationToken: null,
        }));
    };

    /** Another tab signed out, or into another account: this one is signed out too. */
    const showSignedOut = (notice: string) => {
        tokenStore.clear();
        lockWebVault();
        resetSyncState();
        appState.update((state) => ({
            ...state,
            currentUsername: "",
            accessToken: null,
            totpContinuationToken: null,
            collections: [],
        }));
        notify(notice, { kind: "warning", source: "Kamori" });
    };

    const onEngineStopped = (client: EngineClient, reason: StopReason) => {
        // A sign-out from this page's layout has already let go of the client. The
        // calls it was waiting for fail after this: the workspace has ended, so that
        // their errors are not shown to whoever signs in next.
        if (currentEngine() !== client) {
            if (client === engine) signedOutHere = true;
            return;
        }
        if (!isWorkspaceCurrent()) return;
        if (reason === "protocol_mismatch") {
            notify(RELOAD_TEXT[$locale], { kind: "error", source: "Kamori", persistent: true });
            return;
        }
        setCurrentEngine(null);
        showSignedOut(reason === "signed_out"
            ? localized("You signed out in another tab.", "Вы вышли из аккаунта в другой вкладке.")
            : localized("Another account signed in in another tab.", "В другой вкладке выполнен вход в другой аккаунт."));
    };

    /**
     * Starts this tab's engine client. Only for the account the page has confirmed:
     * the session's account (from the sign-in or the refresh) is the vault's.
     */
    const startEngine = async () => {
        const isCurrent = isWorkspaceCurrent;
        const cloudBaseUrl = $appState.cloudBaseUrl;
        const username = $appState.currentUsername;
        const scope = await accountScope(cloudBaseUrl, username);
        if (!isCurrent()) return;
        if (!username || scope !== activeWebVaultScope()) {
            setNotice(localized(
                "This browser's encrypted data belongs to another account. Sign in again.",
                "Зашифрованные данные этого браузера принадлежат другому аккаунту. Войдите снова.",
            ), { kind: "error" });
            return;
        }
        setAsideScope = scope;
        setAside = setAsideRecord(scope);
        // Edits of this account left unsent under an API address the page used
        // before: another scope, which this engine does not open. Named at each
        // sign-in and unlock, until this workspace ends, and left where they are.
        void unsentElsewhere(username, cloudBaseUrl)
            .then((addresses) => {
                if (!isCurrent()) return;
                showUnsentElsewhereNotices(addresses.map((address) => unsentElsewhereText(address, $locale)));
            })
            .catch(() => {});
        const client = engineClient({
            scope,
            lifetime: nextEngineLifetime(),
            // The owner tab marks the account's scope while edits wait in its engine.
            onUnsent: (count) => recordUnsent(scope, cloudBaseUrl, count),
            bootstrap: (local) => {
                const device = getActiveWebDevice();
                return withActiveMasterKey((masterKey) => bootstrapEngine(local, {
                    open: {
                        scope,
                        masterKey,
                        cloudBaseUrl,
                        deviceIdentity: {
                            deviceId: device.deviceId,
                            signingPrivateKey: device.identity.signing_private_key,
                        },
                        account: username,
                        accessToken: tokenStore.getAccessToken() ?? undefined,
                    },
                    // No catalog here: one this tab kept as a follower can be old, and a
                    // bootstrap never holds spaces as missing on it. The engine starts
                    // from the spaces its cache remembers; the pass that follows the
                    // `leader` event fetches the catalog and holds what it no longer lists.
                    catalog: null,
                    keys: engineKeys,
                    onRemembered: (spaces) => {
                        if (isCurrent()) showCachedSpaces(spaces);
                    },
                    // Kept until the user hides it, and told to the account's other
                    // tabs through `storage` events (`onStorage`).
                    onSetAside: (generation) => {
                        const record = recordSetAside(scope, generation);
                        if (isCurrent()) setAside = record;
                    },
                }));
            },
            accessTokens: accessTokenAnswers({
                getAccessToken: () => tokenStore.getAccessToken(),
                refresh: () => cloudApi.refresh(cloudBaseUrl),
                onAccessTokenRotated: (accessToken) => {
                    if (isCurrent()) persistRotatedAccessToken(accessToken);
                },
                onSessionEnded: () => {
                    if (isCurrent()) endSession();
                },
            }, { scope, scopeOf: (name) => accountScope(cloudBaseUrl, name) }),
        });
        engine = client;
        setCurrentEngine(client);
        client.on("changed", ({ spaceIds }) => {
            if (!isCurrent()) return;
            void loadView(spaceIds).catch(() => {});
            retryCatalogSoon();
        });
        client.on("status", ({ statuses }) => {
            showStatuses(statuses);
            if (isCurrent()) retryCatalogSoon();
        });
        client.on("unresponsive", ({ waiting }) => {
            engineUnresponsive = waiting;
        });
        client.on("stopped", ({ reason }) => onEngineStopped(client, reason));
        // Another tab refreshed the session and this tab's engine took its token: the
        // page's answers to the engine know it, and its own requests carry it.
        client.on("accessTokenRotated", ({ token }) => {
            if (isCurrent()) keepAccessToken(token);
        });
        // Another tab changed the account's spaces: fetch the catalog again here too.
        client.on("catalogChanged", () => {
            if (!isCurrent()) return;
            markCatalogStale();
            void fullSync();
        });
        // A new owner never acts on the catalog it had as a follower: its first pass
        // fetches it before any hold of missing spaces.
        client.on("leader", ({ isLocal }) => {
            if (!isCurrent() || !isLocal) return;
            markCatalogStale();
            void fullSync();
        });
        client.startAutoSync(AUTO_SYNC_INTERVAL_MS, () => automaticCycle());
        // Events come only when the statuses change: a tab reads them once at its start.
        void readStates().catch(() => {});
        void loadView().catch((error) => {
            if (isCurrent()) setNotice(engineErrorText(error, $locale), { kind: "error" });
        });
        // Every tab fetches its own catalog for names and roles; the owner also syncs.
        void fullSync();
    };

    /**
     * The page goes into the back-forward cache: it keeps no key there. Its engine
     * client ends and its vault locks, so that a page brought back, even without a
     * network, shows the sign-in; the layout restores the session from there if the
     * account has not signed out on this device.
     */
    const onPageHide = (event: PageTransitionEvent) => {
        if (!event.persisted) return;
        const client = engine;
        engine = null;
        if (client) {
            if (currentEngine() === client) setCurrentEngine(null);
            void client.close();
        }
        tokenStore.clear();
        lockWebVault();
        resetSyncState();
        appState.update((state) => ({
            ...state,
            currentUsername: "",
            accessToken: null,
            totpContinuationToken: null,
            collections: [],
        }));
    };

    /** Another tab of the account set its cache aside, or the user hid that notice there. */
    const onStorage = (event: StorageEvent) => {
        if (event.key === SIGNED_OUT_KEY) {
            onSignedOutOnDevice(event.newValue);
            return;
        }
        if (!setAsideScope || (event.key !== null && event.key !== setAsideKey(setAsideScope))) return;
        setAside = setAsideRecord(setAsideScope);
    };

    /**
     * Another tab kept a sign-out of this account. A running engine client stops on
     * it by itself (and `onEngineStopped` signs the page out); a page whose client
     * has ended, or that has none, signs out here. No server is asked.
     */
    const onSignedOutOnDevice = (signedOut: string | null) => {
        if (!setAsideScope || signedOut?.split(" ")[0] !== setAsideScope) return;
        setTimeout(() => {
            if (!isWorkspaceCurrent() || !tokenStore.getAccessToken()) return;
            const client = engine;
            if (client && currentEngine() === client) setCurrentEngine(null);
            if (client) void client.close();
            showSignedOut(localized("You signed out in another tab.", "Вы вышли из аккаунта в другой вкладке."));
        }, 0);
    };

    const hideSetAside = () => {
        if (setAsideScope) dismissSetAside(setAsideScope);
        setAside = null;
    };

    /** Back online: the owner sends what waited. */
    const onOnline = () => {
        if (engine?.isLeader) void engineCall("sendPending", []).catch(() => {});
        else retryCatalogSoon();
    };

    const accountRecoveryPublicKey = (
        member: SpaceMemberSummary,
    ): Uint8Array => {
        const bundle = decode(member.public_key_bundle) as {
            version?: number;
            account_recovery_public_key?: unknown;
        };
        const invalid = () => new Error(localized(
            `Member ${member.username} has an invalid recovery public key.`,
            `У участника ${member.username} неверный открытый ключ восстановления.`,
        ));
        if (bundle.version !== 2) {
            throw invalid();
        }
        try {
            return normalizeByteArray(
                bundle.account_recovery_public_key,
                32,
                `Member ${member.username} recovery public key`,
            );
        } catch {
            throw invalid();
        }
    };

    const syncRequiredForRotation = () =>
        new Error(localized(
            "A complete sync is required before key rotation.",
            "Перед сменой ключа нужна полная синхронизация.",
        ));

    /** How many of this device's edits of the space wait for keys. */
    const editsWaitingForKeys = async (spaceId: string): Promise<number> =>
        (await engineCall("spaceStatuses", [])).find((entry) => entry.spaceId === spaceId)
            ?.waitingForKeys ?? 0;

    /**
     * Refuses a rotation while this device has edits of the space that wait to be
     * sent: the server takes only the new key afterwards, so they would be stuck. Held
     * edits (blocked, or waiting for keys) are stuck already; the engine does not count
     * them as pending, and they stay as they are. Answers how many wait for keys.
     */
    const refuseWhileEditsAreUnsent = async (spaceId: string): Promise<number> => {
        const status = (await engineCall("spaceStatuses", [])).find(
            (entry) => entry.spaceId === spaceId,
        );
        if (status && status.pending > 0) {
            throw new Error(localized(
                "Some edits in this space have not been sent yet. Sync and try again.",
                "Некоторые правки в этом пространстве ещё не отправлены. Синхронизируйте и повторите попытку.",
            ));
        }
        return status?.waitingForKeys ?? 0;
    };

    /** A rotation body as it goes out, with what this tab needs once the server took it. */
    interface MembershipRotationBody extends BuiltRotation {
        payload: RotateSpaceKeyRequest;
        base: string;
        newKeyEpoch: number;
        newSpaceKey: Uint8Array;
        /** The space's decrypted metadata before the rotation, and its name. */
        metadata: Uint8Array | null;
        name: string;
        waitingBefore: number;
    }

    /**
     * A fresh access token, through the same checks as after a 401: the upload of a
     * rotation body must not meet a token about to expire.
     */
    const refreshAccessTokenNow = async (): Promise<void> => {
        let asked = false;
        await withAccessRetry(async () => {
            if (asked) return;
            asked = true;
            throw Object.assign(new Error("a fresh token before a key rotation"), { status: 401 });
        });
    };

    const rotateSpaceKeyForMembershipChange = async (
        collection: SpaceEntry,
        target?: SpaceMemberSummary,
    ): Promise<{ keyEpoch: number; rotationId: string; spaceKey: Uint8Array }> => {
        const removal = Boolean(target);
        const seal = async (body: Omit<MembershipRotationBody, "body">): Promise<MembershipRotationBody> => ({
            ...body,
            body: encode(body.payload),
        });
        const build = async (): Promise<MembershipRotationBody> => {
            const fetchedBefore = catalogFetchedAt;
            await inWorkspace(fullSync());
            if (catalogFetchedAt === fetchedBefore || catalogStops[collection.id]) {
                throw syncRequiredForRotation();
            }
            const refreshedCollection = $appState.collections.find(
                (item) => item.id === collection.id,
            );
            if (!refreshedCollection || refreshedCollection.role !== "owner") {
                throw new Error(localized(
                    "Only the current space owner can rotate membership keys.",
                    "Сменить ключи пространства может только его текущий владелец.",
                ));
            }
            const synced = await engineCall("syncSpace", [collection.id]);
            // Unsent edits first: a sync that could not send them stops too, and the user
            // needs to know that it is about the edits.
            await refuseWhileEditsAreUnsent(collection.id);
            if (synced.stopped) {
                throw syncRequiredForRotation();
            }
            // Nothing is built for an invite the server would refuse anyway.
            if (!removal) ensureInviteRoom(await engineCall("spaceStorage", [collection.id]));
            const [membersResponse, devicesResponse] = await inWorkspace(Promise.all([
                withAccessRetry((accessToken) =>
                    cloudApi.listSpaceMembers(
                        $appState.cloudBaseUrl,
                        collection.id,
                        accessToken,
                    ),
                ),
                withAccessRetry((accessToken) =>
                    cloudApi.listSpaceDevices(
                        $appState.cloudBaseUrl,
                        collection.id,
                        accessToken,
                    ),
                ),
            ]));
            if (
                target &&
                !membersResponse.members.some(
                    (member) =>
                        member.user_id === target.user_id && member.role !== "owner",
                )
            ) {
                throw new Error(localized(
                    "The member is no longer active in this space.",
                    "Этот участник больше не состоит в пространстве.",
                ));
            }
            const newKeyEpoch = refreshedCollection.keyEpoch + 1;
            const newSpaceKey = crypto.getRandomValues(new Uint8Array(32));
            const remainingMembers = membersResponse.members.filter(
                (member) => !target || member.user_id !== target.user_id,
            );
            const remainingDevices = devicesResponse.devices.filter(
                (device) =>
                    device.active && (!target || device.user_id !== target.user_id),
            );
            const remainingDevicePackages = await inWorkspace(Promise.all(
                remainingDevices.map(async (device) => ({
                    device_id: device.device_id,
                    key_epoch: newKeyEpoch,
                    encrypted_key_package: encode(
                        await inWorkspace(wrapSpaceKeyForDevice(
                            newSpaceKey,
                            device.hpke_public_key,
                        )),
                    ),
                })),
            ));
            const remainingRecoveryPackages = await inWorkspace(Promise.all(
                remainingMembers.map(async (member) => ({
                    user_id: member.user_id,
                    key_epoch: newKeyEpoch,
                    encrypted_key_package: encode(
                        await inWorkspace(wrapSpaceKeyForDevice(
                            newSpaceKey,
                            accountRecoveryPublicKey(member),
                        )),
                    ),
                })),
            ));
            // Again right before the cache is read: another tab may have saved an edit
            // while the members and devices were fetched and the key was wrapped.
            const waitingBefore = await refuseWhileEditsAreUnsent(collection.id);
            // One read of the engine's cache: how far the log was received, a signed
            // snapshot of each item known in full through it, and the items known in part.
            // It carries the new key, so it runs in the tab that owns the engine.
            const inputs = await engineCall("rotationInputs", [collection.id, newKeyEpoch, newSpaceKey]);
            // As the server counts it: the log with these snapshots must stay below the limit.
            if (!removal) {
                ensureInviteRoom(await engineCall("spaceStorage", [collection.id]), inputs.snapshotCharge);
            }
            const metadata = spaceMetadata[collection.id] ?? null;
            const name = refreshedCollection.name;
            // Every item went out as a snapshot: a space left without them is whole again.
            const marker = inputs.quarantinedStreams.length === 0 ? "clear" : "keep";
            return seal({
                snapshotLengths: inputs.snapshots.map((snapshot) => snapshot.ciphertext.length),
                // A device that skipped the log before a removal without snapshots cannot
                // name every stream: a refusal of its list then says so.
                marked: unsnapshottedOf(metadata) !== null,
                payload: {
                    rotation_id: crypto.randomUUID(),
                    expected_key_epoch: refreshedCollection.keyEpoch,
                    new_key_epoch: newKeyEpoch,
                    base_space_seq: Number(inputs.base),
                    new_encrypted_metadata: await inWorkspace(encryptVaultBytes(
                        newSpaceKey,
                        withMarker(metadata, marker, { name }),
                    )),
                    remaining_device_packages: remainingDevicePackages,
                    remaining_recovery_packages: remainingRecoveryPackages,
                    snapshots: inputs.snapshots,
                    quarantined_streams: inputs.quarantinedStreams,
                },
                base: inputs.base,
                newKeyEpoch,
                newSpaceKey,
                metadata,
                name,
                waitingBefore,
            });
        };
        // The server had no room for the removal's snapshots, or they are past the bounds
        // of one key change: the same removal without any, every stream left out, and
        // the metadata says so, and why, for every device.
        const withoutSnapshots = async (
            built: MembershipRotationBody,
            reason: UnsnapshottedReason,
        ): Promise<MembershipRotationBody> => {
            const quarantined = [
                ...new Set([
                    ...built.payload.snapshots.map((snapshot) => snapshot.stream_id),
                    ...built.payload.quarantined_streams,
                ]),
            ].sort();
            return seal({
                ...built,
                snapshotLengths: [],
                payload: {
                    ...built.payload,
                    rotation_id: crypto.randomUUID(),
                    snapshots: [],
                    quarantined_streams: quarantined,
                    new_encrypted_metadata: await inWorkspace(encryptVaultBytes(
                        built.newSpaceKey,
                        withMarker(
                            built.metadata,
                            {
                                set: {
                                    base_space_seq: built.payload.base_space_seq,
                                    key_epoch: built.newKeyEpoch,
                                    reason,
                                },
                            },
                            { name: built.name },
                        ),
                    )),
                },
            });
        };
        const accepted = await runMembershipRotation<MembershipRotationBody>({
            removal,
            build,
            withoutSnapshots,
            freshToken: refreshAccessTokenNow,
            send: (built, timeoutMs) =>
                inWorkspace(withAccessRetry<{ key_epoch: number }>((accessToken) =>
                    target
                        ? cloudApi.revokeSpaceMember(
                              $appState.cloudBaseUrl,
                              collection.id,
                              target.user_id,
                              built.body,
                              accessToken,
                              timeoutMs,
                          )
                        : cloudApi.rotateSpaceKey(
                              $appState.cloudBaseUrl,
                              collection.id,
                              built.body,
                              accessToken,
                              timeoutMs,
                          ),
                )),
            // Taken only if the space is at the new epoch and its metadata opens with
            // this key: another device's rotation to the same epoch has another one.
            confirm: async (built) => {
                const listed = await inWorkspace(withAccessRetry((accessToken) =>
                    cloudApi.listSpaces($appState.cloudBaseUrl, accessToken),
                ));
                const space = listed.spaces.find((entry) => entry.space_id === collection.id);
                if (!space || space.key_epoch !== built.newKeyEpoch) return false;
                return (await plainMetadata(built.newSpaceKey, space.encrypted_metadata)) !== null;
            },
        });
        const { newKeyEpoch, newSpaceKey, waitingBefore } = accepted;
        const rotationId = accepted.payload.rotation_id;
        await inWorkspace(storeSpaceKey(collection.id, newKeyEpoch, newSpaceKey));
        // The new key reads the log from the rotation's base on, as on the phone.
        await engineCall("registerSpaceKey", [collection.id, newKeyEpoch, newSpaceKey, accepted.base]);
        engineKeys.registered(collection.id, newKeyEpoch);
        const fetchedAfterRotation = catalogFetchedAt;
        await inWorkspace(fullSync());
        // An edit saved in another tab after the check above went out with the old key
        // once the server had the new one: the server refused it, and it waits for keys.
        // The user is told, without the edit's content.
        if ((await editsWaitingForKeys(collection.id)) > waitingBefore) {
            setNotice(localized(
                // No promise that it goes out by itself: that comes with stage 4.
                "An edit made during the key change is waiting for the new keys. It stays on this device and has not been sent.",
                "Правка, сделанная во время смены ключей, ждёт новых ключей. Она сохранена на этом устройстве и пока не отправлена.",
            ), { kind: "warning", source: "Kamori", persistent: true });
        }
        if (catalogFetchedAt === fetchedAfterRotation) {
            throw new Error(localized(
                "The key rotated successfully, but refreshing local state failed. Sync again to recover it.",
                "Ключ сменён, но обновить локальные данные не удалось. Синхронизируйте ещё раз.",
            ));
        }
        return { keyEpoch: newKeyEpoch, rotationId, spaceKey: newSpaceKey };
    };

    const revokeSpaceMember = async (
        collection: SpaceEntry,
        target: SpaceMemberSummary,
    ) => {
        if (
            !window.confirm(
                localized(
                    `Remove ${target.username} from ${collection.name}? Their future access will be revoked and the space key will rotate.`,
                    `Удалить ${target.username} из «${collection.name}»? Доступ к будущим изменениям будет отозван, а ключ пространства — сменён.`,
                ),
            )
        ) {
            return;
        }
        setLoading(`member-revoke-${collection.id}-${target.user_id}`);
        try {
            await inWorkspace(rotateSpaceKeyForMembershipChange(collection, target));
            setNotice(
                localized(
                    `${target.username} was removed and the space key was rotated.`,
                    `${target.username} удалён, ключ пространства сменён.`,
                ),
            );
        } catch (error) {
            const message = engineErrorText(error, $locale);
            setNotice(`${localized("Member removal failed", "Не удалось удалить участника")}: ${message}`);
        } finally {
            clearLoading();
        }
    };

    /**
     * Creates invite code client-side and uploads hash + encrypted payloads.
     */
    const issueInviteCode = async () => {
        const collectionId =
            selectedCollectionId || $appState.collections[0]?.id;
        if (!collectionId) {
            setNotice(localized(
                "Create at least one space first.",
                "Сначала создайте хотя бы одно пространство.",
            ));
            return;
        }

        const collection = $appState.collections.find(
            (item) => item.id === collectionId,
        );
        if (!collection) {
            setNotice(localized("Selected space not found.", "Выбранное пространство не найдено."));
            return;
        }
        if (collection.role !== "owner") {
            setNotice(localized(
                "Only the space owner can create membership invites.",
                "Только владелец пространства может создавать приглашения.",
            ));
            return;
        }

        setLoading("invite-generate");
        try {
            inviteRedeemedNote = "";
            const inviteCode = generateInviteCode();
            const rotated = await inWorkspace(rotateSpaceKeyForMembershipChange(collection));
            setLoading("invite-generate");
            const encryptedGroupKey = await inWorkspace(wrapCollectionKeyWithInviteCode(
                rotated.spaceKey,
                inviteCode,
            ));
            const encryptedNote = inviteNotePlaintext.trim()
                ? await inWorkspace(wrapBytesWithInviteCode(
                      textEncoder.encode(inviteNotePlaintext.trim()),
                      inviteCode,
                  ))
                : undefined;
            const inviteCodeHash = await inWorkspace(hashInviteCode(inviteCode));

            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.createInviteCode(
                    $appState.cloudBaseUrl,
                    {
                        space_id: collection.id,
                        rotation_id: rotated.rotationId,
                        role: inviteRole,
                        invite_code_hash: inviteCodeHash,
                        encrypted_key_package: encryptedGroupKey,
                        encrypted_note: encryptedNote,
                        ttl_minutes: Number(inviteTtlMinutes),
                    },
                    accessToken,
                ),
            ));

            inviteCodeIssued = inviteCode;
            inviteNotePlaintext = "";
            setNotice(localized("Invite code generated.", "Код приглашения создан."));
        } catch (error) {
            const message = engineErrorText(error, $locale);
            setNotice(`${localized("Invite generation failed", "Не удалось создать приглашение")}: ${message}`);
        } finally {
            clearLoading();
        }
    };

    /**
     * Resolves invite code against cloud and decrypts wrapped collection key locally.
     */
    const redeemInviteCode = async () => {
        const code = inviteCodeToRedeem.trim();
        if (!code) {
            setNotice(localized("Invite code is required.", "Введите код приглашения."));
            return;
        }

        setLoading("invite-redeem");
        try {
            inviteRedeemedNote = "";
            const inviteCodeHash = await inWorkspace(hashInviteCode(code));
            const redeemed = await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.redeemInviteCode(
                    $appState.cloudBaseUrl,
                    inviteCodeHash,
                    accessToken,
                ),
            ));
            const collectionKey = await inWorkspace(unwrapCollectionKeyWithInviteCode(
                redeemed.encrypted_key_package,
                code,
            ));
            await inWorkspace(storeSpaceKey(redeemed.space_id, redeemed.key_epoch, collectionKey));
            spacesVersion += 1;
            markCatalogStale();
            await inWorkspace(registerNewSpace({
                spaceId: redeemed.space_id,
                name: `Shared ${redeemed.space_id.slice(0, 8)}`,
                keyEpoch: redeemed.key_epoch,
                key: collectionKey,
                syncStartSeq: String(Math.max(redeemed.history_start_seq, redeemed.current_state_start_seq)),
                readOnly: redeemed.role === "reader",
            }));
            const device = getActiveWebDevice();
            const devicePackage = encode(
                await inWorkspace(wrapSpaceKeyForDevice(
                    collectionKey,
                    device.identity.hpke_public_key,
                )),
            );
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.putDeviceKeyPackage(
                    $appState.cloudBaseUrl,
                    redeemed.space_id,
                    {
                        device_id: device.deviceId,
                        key_epoch: redeemed.key_epoch,
                        encrypted_key_package: devicePackage,
                    },
                    accessToken,
                ),
            ));
            const recoveryPackage = await inWorkspace(withActiveMasterKey(
                async (masterKey) =>
                    encode(
                        await inWorkspace(wrapSpaceKeyForAccountRecovery(
                            masterKey,
                            collectionKey,
                        )),
                    ),
            ));
            await inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.putRecoveryKeyPackage(
                    $appState.cloudBaseUrl,
                    redeemed.space_id,
                    redeemed.key_epoch,
                    recoveryPackage,
                    accessToken,
                ),
            ));
            let decryptedInviteNote = "";
            if (redeemed.encrypted_note && redeemed.encrypted_note.length > 0) {
                const decryptedBytes = await inWorkspace(unwrapBytesWithInviteCode(
                    redeemed.encrypted_note,
                    code,
                ));
                decryptedInviteNote = textDecoder.decode(decryptedBytes);
            }

            appState.update((state) => {
                const existingIndex = state.collections.findIndex(
                    (item) => item.id === redeemed.space_id,
                );
                if (existingIndex >= 0) {
                    const updated = [...state.collections];
                    updated[existingIndex] = {
                        ...updated[existingIndex],
                        keyAvailable: true,
                        keyEpoch: redeemed.key_epoch,
                        role: redeemed.role,
                    };
                    return {
                        ...state,
                        collections: updated,
                    };
                }

                return {
                    ...state,
                    collections: [
                        ...state.collections,
                        {
                            id: redeemed.space_id,
                            name: `Shared ${redeemed.space_id.slice(0, 8)}`,
                            keyAvailable: true,
                            keyEpoch: redeemed.key_epoch,
                            role: redeemed.role,
                            syncedItems: 0,
                        },
                    ],
                };
            });
            notify(
                localized(
                    `Invite redeemed for space ${redeemed.space_id.slice(0, 8)}.`,
                    `Приглашение в пространство ${redeemed.space_id.slice(0, 8)} принято.`,
                ),
                { kind: "success", source: localized("Sharing", "Доступ") },
            );

            inviteCodeToRedeem = "";
            inviteRedeemedNote = decryptedInviteNote;
            // The other tabs, and the catalog of this one, learn of the space.
            spacesChangedHere();
        } catch (error) {
            const message = inviteRedeemErrorText(error, $locale);
            setNotice(`${localized("Invite redemption failed", "Не удалось принять приглашение")}: ${message}`);
        } finally {
            clearLoading();
        }
    };

    $: if (!selectedCollectionId && $appState.collections.length > 0) {
        selectedCollectionId = $appState.collections[0].id;
    }
    $: selectedCollection = $appState.collections.find(
        (collection) => collection.id === selectedCollectionId,
    );
    $: canWriteSelectedCollection = Boolean(
        selectedCollection &&
        selectedCollection.keyAvailable &&
        selectedCollection.role !== "reader",
    );
    // Only the spaces of the catalog: the engine also keeps the edits of spaces the
    // account left or trashed.
    $: visibleItems = pimItems.filter((item) =>
        $appState.collections.some((collection) => collection.id === item.spaceId),
    );
    $: visibleDeletedItems = deletedItems.filter((item) =>
        $appState.collections.some((collection) => collection.id === item.spaceId),
    );
    $: requestedSpaceId = $page.url.searchParams.get("space") ?? "";

    /** Set once the workspace's lifetime is known (`onMount`): reads wait for it. */
    let workspaceMounted = false;
    /** The space whose members panel the owner has open, and the end of its watch. */
    let watchedMembersOf = "";
    let stopMemberWatch: (() => void) | null = null;
    /** How many member lists the catalog has shown: a panel read older than the last is dropped. */
    let catalogMemberLists = 0;
    /**
     * While the owner has a space's members panel open, its member list is read when
     * the panel opens and on every automatic cycle, not only with the catalog (every
     * few minutes): someone who has just joined shows up, and can be removed, without
     * a press on Sync. Another space, another view or the workspace's end stops it.
     */
    const watchMembersOf = (spaceId: string) => {
        if (spaceId === watchedMembersOf) return;
        stopMemberWatch?.();
        stopMemberWatch = null;
        watchedMembersOf = spaceId;
        if (!spaceId) return;
        stopMemberWatch = watchMembers({
            spaceId,
            intervalMs: AUTO_SYNC_INTERVAL_MS,
            fetch: (id) => inWorkspace(withAccessRetry((accessToken) =>
                cloudApi.listSpaceMembers($appState.cloudBaseUrl, id, accessToken),
            )),
            apply: (id, members) => {
                spaceMembers = { ...spaceMembers, [id]: members };
            },
            isCurrent: () => isWorkspaceCurrent(),
            listsShown: () => catalogMemberLists,
        });
    };
    $: watchMembersOf(
        workspaceMounted && view === "sharing" && selectedCollection?.role === "owner" ? selectedCollectionId : "",
    );
    $: if (
        view === "spaces" &&
        $appState.collections.length === 0 &&
        !suggestedPersonalSpace
    ) {
        collectionName = localized("Personal", "Личное");
        suggestedPersonalSpace = true;
    }
    $: if (
        view === "sharing" &&
        requestedSpaceId &&
        $appState.collections.some((collection) => collection.id === requestedSpaceId)
    ) {
        selectedCollectionId = requestedSpaceId;
    }

    onMount(() => {
        const isCurrent = captureWorkspaceLifetime();
        isWorkspaceCurrent = isCurrent;
        deviceAuthorizationCode =
            new URLSearchParams(window.location.search)
                .get("device_code")
                ?.trim()
                .toUpperCase() ?? "";
        stopManualSyncRegistration = registerManualSync(() => {
            void syncNow();
        });
        window.addEventListener("online", onOnline);
        window.addEventListener("pagehide", onPageHide);
        window.addEventListener("storage", onStorage);
        void startEngine().catch((error) => {
            if (isCurrent() && !storageGone(error)) setNotice(engineErrorText(error, $locale), { kind: "error" });
        });
        workspaceMounted = true;
    });

    onDestroy(() => {
        workspaceDestroyed = true;
        workspaceMounted = false;
        watchMembersOf("");
        // They speak of this workspace's account: the next one in this tab must not see them.
        dismissUnsentElsewhereNotices();
        if (catalogRetry) clearTimeout(catalogRetry);
        if (storageRetry) clearTimeout(storageRetry);
        stopManualSyncRegistration();
        if (typeof window !== "undefined") {
            window.removeEventListener("online", onOnline);
            window.removeEventListener("pagehide", onPageHide);
            window.removeEventListener("storage", onStorage);
        }
        const client = engine;
        engine = null;
        if (client) {
            if (currentEngine() === client) setCurrentEngine(null);
            // After a sign-out this does nothing more.
            void client.close();
        }
    });
</script>

{#if engineUnresponsive}
    <p class="mb-4 border-l-4 border-gold bg-sand/45 p-3 text-sm text-slate" role="status">
        {UNRESPONSIVE_TEXT[$locale]}
    </p>
{/if}

<SetAsideNotice record={setAside} onDismiss={hideSetAside} />

<StorageNotice unavailable={storageUnavailable} kind={storageFault} />

{#if deviceAuthorizationCode}
    <Card>
        <h2 class="font-heading text-xl font-semibold text-slate">
            {$locale === "ru" ? "Подтвердить Kamori на компьютере" : "Authorize Kamori Desktop"}
        </h2>
        <p class="mt-2 text-sm text-slate/80">
            {$locale === "ru" ? "Убедитесь, что этот же код показан в приложении для компьютера:" : "Confirm that this code is also shown in your desktop app:"}
            <strong>{deviceAuthorizationCode}</strong>.
        </p>
        <div class="mt-3 flex gap-2">
            <Button
                on:click={approveDeviceAuthorization}
                disabled={loadingAction === "device-authorization"}
            >
                {loadingAction === "device-authorization"
                    ? ($locale === "ru" ? "Подтверждаем…" : "Approving...")
                    : t("Approve Desktop")}
            </Button>
            <Button variant="secondary" on:click={clearDeviceAuthorizationQuery}>
                {t("Cancel")}
            </Button>
        </div>
    </Card>
{/if}

{#if storageUnavailable}
    <!-- StorageNotice says why: no data screen, and nothing kept in memory instead. -->
{:else if $appState.collections.length === 0 && $syncState.lastSuccessAt === null}
    <Card>
        <p class="text-xs font-semibold uppercase tracking-[0.18em] text-moss">
            {$locale === "ru" ? "Зашифрованные данные" : "Encrypted data"}
        </p>
        <h1 class="mt-2 font-heading text-2xl font-semibold text-slate">
            {$syncState.phase === "offline"
                ? ($locale === "ru" ? "Нет подключения к сети" : "You are offline")
                : $syncState.phase === "error"
                    ? ($locale === "ru" ? "Не удалось загрузить пространства" : "Spaces could not be loaded")
                    : ($locale === "ru" ? "Загружаем пространства…" : "Loading your spaces…")}
        </h1>
        {#if $syncState.error}
            <p class="mt-3 text-sm text-coral" role="alert">{$syncState.error[$locale]}</p>
        {/if}
        {#if $syncState.phase === "offline" || $syncState.phase === "error"}
            <div class="mt-4">
                <Button on:click={syncNow}>{$locale === "ru" ? "Повторить" : "Retry"}</Button>
            </div>
        {/if}
    </Card>
{:else if $appState.collections.length === 0 && view !== "spaces" && view !== "sharing" && view !== "trash"}
    <Card>
        <p class="text-xs font-semibold uppercase tracking-[0.18em] text-moss">
            {$locale === "ru" ? "Первый шаг" : "First step"}
        </p>
        <h1 class="mt-2 font-heading text-2xl font-semibold text-slate">
            {$locale === "ru" ? "Создайте первое пространство" : "Create your first space"}
        </h1>
        <p class="mt-3 max-w-2xl text-sm leading-6 text-slate/75">
            {$locale === "ru"
                ? "Пространство хранит ваши задачи, события и контакты и определяет, кому разрешён доступ. Только после его создания можно добавлять данные."
                : "A space stores your tasks, events, and contacts and defines who may access them. Create one before adding data."}
        </p>
        <a
            class="mt-5 inline-flex bg-slate px-4 py-2.5 text-sm font-semibold text-white hover:bg-moss"
            href="/app/spaces"
        >{$locale === "ru" ? "Создать личное пространство →" : "Create personal space →"}</a>
    </Card>
{:else}
<div class="space-y-4">
    {#if view === "today"}
    <Card>
        <p class="text-xs font-semibold uppercase tracking-[0.18em] text-moss">
            {$locale === "ru" ? "Сегодня" : "Today"}
        </p>
        <h1 class="mt-2 font-heading text-2xl font-semibold text-slate">
            {$locale === "ru"
                ? `Здравствуйте, ${$appState.currentUsername}`
                : `Hello, ${$appState.currentUsername}`}
        </h1>
        <div class="mt-5 grid gap-3 sm:grid-cols-3">
            <a class="border border-slate/15 bg-white/70 p-4 hover:bg-sand/40" href="/app/tasks">
                <strong class="block text-2xl text-slate">{visibleItems.filter((item) => item.kind === "task" && !item.completed).length}</strong>
                <span class="text-sm text-slate/65">{$locale === "ru" ? "открытых задач" : "open tasks"}</span>
            </a>
            <a class="border border-slate/15 bg-white/70 p-4 hover:bg-sand/40" href="/app/calendar">
                <strong class="block text-2xl text-slate">{visibleItems.filter((item) => item.kind === "calendar_event").length}</strong>
                <span class="text-sm text-slate/65">{$locale === "ru" ? "событий" : "events"}</span>
            </a>
            <a class="border border-slate/15 bg-white/70 p-4 hover:bg-sand/40" href="/app/contacts">
                <strong class="block text-2xl text-slate">{visibleItems.filter((item) => item.kind === "contact").length}</strong>
                <span class="text-sm text-slate/65">{$locale === "ru" ? "контактов" : "contacts"}</span>
            </a>
        </div>
        <div class="mt-4">
            <Button on:click={syncNow} disabled={loadingAction === "sync-now"}>
                {loadingAction === "sync-now" ? t("Syncing...") : t("Sync Now")}
            </Button>
        </div>
    </Card>
    {/if}

    {#if view === "spaces"}
    <Card>
        <h2 class="font-heading text-xl font-semibold text-slate">
            {t("Spaces")}
        </h2>
        <p class="mt-2 max-w-2xl text-sm text-slate/70">
            {$locale === "ru"
                ? "Пространство — независимая граница шифрования и совместного доступа для задач, календаря и контактов."
                : "A space is an independent encryption and sharing boundary for tasks, calendar events, and contacts."}
        </p>
        <a
            class="mt-3 inline-flex text-sm font-semibold text-slate underline underline-offset-2"
            href="/app/sharing"
        >{$locale === "ru" ? "Принять код приглашения →" : "Redeem invite code →"}</a>
        <div class="mt-3 space-y-2">
            <Input bind:value={collectionName} placeholder={t("Space name")} />
            <Button on:click={createCollection}>{t("Create Space")}</Button>
            {#if collectionFormError}
                <p class="text-sm text-coral" role="alert">{collectionFormError}</p>
            {/if}
        </div>

        <div class="mt-4 space-y-2">
            {#if $appState.collections.length === 0}
                <p class="text-sm text-slate/70">{t("No spaces yet.")}</p>
            {:else}
                {#each $appState.collections as collection}
                    <div
                        class="rounded-xl border border-slate/15 bg-white/70 p-3"
                        data-space-id={collection.id}
                    >
                        <p class="font-semibold text-slate">
                            {collection.name}
                        </p>
                        <p class="text-xs text-slate/65 break-all">
                            {collection.id}
                        </p>
                        <p class="mt-1 text-xs text-slate/65">
                            {collection.keyAvailable
                                ? `Key epoch ${collection.keyEpoch}`
                                : t("Approval required on another device")}
                        </p>
                        {#if collection.unsnapshotted}
                            <p class="mt-1 text-xs text-coral" role="status" data-testid="space-unsnapshotted">
                                {unsnapshottedNoticeText(collection.unsnapshotted, $locale === "ru" ? "ru" : "en")}
                            </p>
                        {/if}
                        {#if collection.role === "owner"}
                        <div class="mt-2 flex flex-wrap gap-2">
                            <a
                                class="inline-flex border border-slate/20 px-3 py-2 text-xs font-semibold text-slate hover:bg-sand/50"
                                href={`/app/sharing?space=${encodeURIComponent(collection.id)}`}
                            >{$locale === "ru" ? "Участники и доступ" : "Members and access"}</a>
                            <Button
                                variant="danger"
                                on:click={() =>
                                    requestCollectionDelete(collection.id)}
                            >
                                {t("Delete")}
                            </Button>
                        </div>
                        {/if}
                    </div>
                {/each}
            {/if}
        </div>

        {#if trashedCollections.length > 0}
            <div class="mt-5 border-t border-slate/15 pt-4">
                <p class="text-xs font-semibold uppercase tracking-wide text-slate/70">
                    {t("Trash · retained for 30 days")}
                </p>
                <div class="mt-2 space-y-2">
                    {#each trashedCollections as collection}
                        <div class="rounded-xl border border-slate/15 bg-white/70 p-3">
                            <p class="font-semibold text-slate">{collection.name}</p>
                            <Button
                                variant="ghost"
                                on:click={() => restoreCollection(collection.id)}
                                disabled={loadingAction === `space-restore-${collection.id}`}
                            >{t("Restore")}</Button>
                        </div>
                    {/each}
                </div>
            </div>
        {/if}
    </Card>
    <SpaceStates spaces={$appState.collections} statuses={spaceStatuses} {catalogStops} />
    <HeldEdits
        edits={heldEdits}
        spaces={$appState.collections}
        available={spaceStatuses.filter((status) => status.available).map((status) => status.spaceId)}
        retry={retryHeldEdits}
        discard={discardHeldEdit}
        readAgain={readHeldEdits}
    />
    {/if}

    {#if view === "tasks"}
    <Card>
        <TaskWorkspace
            spaces={$appState.collections}
            bind:selectedSpaceId={selectedCollectionId}
            canWrite={canWriteSelectedCollection}
            items={visibleItems}
            busy={loadingAction}
            onSave={(item: MaterializedPimItem | undefined, fields: Record<string, PimValue>, attempt?: string) => savePimItem("task", item, fields, attempt)}
            onToggle={setTaskCompleted}
            onDelete={deletePimItem}
        />
    </Card>
    {/if}

    {#if view === "calendar"}
    <Card>
        <CalendarWorkspace
            spaces={$appState.collections}
            bind:selectedSpaceId={selectedCollectionId}
            canWrite={canWriteSelectedCollection}
            items={visibleItems}
            busy={loadingAction}
            onSave={(item: MaterializedPimItem | undefined, fields: Record<string, PimValue>, attempt?: string) => savePimItem("calendar_event", item, fields, attempt)}
            onDelete={deletePimItem}
        />
    </Card>
    {/if}

    {#if view === "contacts"}
    <Card>
        <ContactsWorkspace
            spaces={$appState.collections}
            bind:selectedSpaceId={selectedCollectionId}
            canWrite={canWriteSelectedCollection}
            items={visibleItems}
            busy={loadingAction}
            onSave={(item: MaterializedPimItem | undefined, fields: Record<string, PimValue>, attempt?: string) => savePimItem("contact", item, fields, attempt)}
            onDelete={deletePimItem}
        />
    </Card>
    {/if}

    {#if view === "trash"}
    <Card>
        <TrashWorkspace
            spaces={$appState.collections}
            items={visibleDeletedItems}
            busy={loadingAction}
            onRestore={restorePimItem}
        />
    </Card>
    {/if}

    {#if view === "sharing"}
    <Card>
        <h2 class="font-heading text-xl font-semibold text-slate">
            {t("Invite Codes")}
        </h2>
        <p class="mt-2 text-xs text-slate/70">
            {$locale === "ru" ? "Принять код могут только зарегистрированные пользователи Kamori." : "Only users already registered on Kamori can redeem invite codes."}
        </p>
        <p class="mt-1 text-xs text-slate/70">
            {$locale === "ru" ? "Ключ пространства шифруется и расшифровывается на клиенте; сервер хранит только непрозрачные байты." : "The space key is wrapped and unwrapped on the client; the server stores opaque bytes only."}
        </p>
        <div class="mt-3 rounded-xl border border-slate/15 bg-white/70 p-3">
            <p
                class="text-xs font-semibold uppercase tracking-wide text-slate/70"
            >
                {$locale === "ru" ? "Как работают коды" : "How invite codes work"}
            </p>
            <ol class="mt-2 space-y-1 text-xs text-slate/80">
                <li>1. {$locale === "ru" ? "Код создаётся локально и шифрует ключ пространства в браузере." : "The code is generated locally and encrypts the space key in your browser."}</li>
                <li>2. {$locale === "ru" ? "Сервер хранит хеш кода, зашифрованные данные, необязательную заметку и срок действия." : "The server stores the code hash, encrypted payload, optional note, and expiry."}</li>
                <li>3. {$locale === "ru" ? "Получатель вводит код и локально восстанавливает ключ пространства." : "The recipient enters the code and restores the space key locally."}</li>
                <li>4. {$locale === "ru" ? "Приглашение одноразовое и действует только до истечения срока." : "The invitation is single-use and expires."}</li>
            </ol>
        </div>

        <div class="mt-4 space-y-3">
            <p
                class="text-xs font-semibold uppercase tracking-wide text-slate/70"
            >
                {t("Generate")}
            </p>

            <select
                class="w-full rounded-xl border border-slate/20 bg-white px-3 py-2 text-sm text-slate outline-none"
                bind:value={selectedCollectionId}
            >
                {#if $appState.collections.length === 0}
                    <option value="">{t("No spaces")}</option>
                {:else}
                    {#each $appState.collections as collection}
                        <option value={collection.id}>{collection.name}</option>
                    {/each}
                {/if}
            </select>

            {#if !selectedCollection}
                <p class="border-l-4 border-gold bg-sand/45 p-3 text-sm text-slate">
                    {$locale === "ru" ? "Создайте пространство, чтобы приглашать участников. Принять чужой код можно ниже." : "Create a space before inviting members. You can still redeem someone else's code below."}
                </p>
            {:else if selectedCollection.role !== "owner"}
                <p class="border-l-4 border-gold bg-sand/45 p-3 text-sm text-slate">
                    {$locale === "ru" ? "Только владелец пространства может создавать приглашения." : "Only the space owner can create invitations."}
                </p>
            {/if}

            <select
                class="w-full rounded-xl border border-slate/20 bg-white px-3 py-2 text-sm text-slate outline-none"
                aria-label="Invite role"
                bind:value={inviteRole}
            >
                <option value="editor">{t("Read and Edit")}</option>
                <option value="reader">{t("Read only")}</option>
            </select>

            <select
                class="w-full rounded-xl border border-slate/20 bg-white px-3 py-2 text-sm text-slate outline-none"
                aria-label="Invite expiry"
                bind:value={inviteTtlMinutes}
            >
                {#each inviteTtlOptions as option}
                    <option value={String(option.value)}>{option[$locale]}</option>
                {/each}
            </select>

            <Input
                bind:value={inviteNotePlaintext}
                placeholder={t("Optional encrypted note for recipient")}
            />

            <Button
                on:click={issueInviteCode}
                disabled={loadingAction === "invite-generate" || selectedCollection?.role !== "owner"}
            >
                {loadingAction === "invite-generate"
                    ? t("Generating...")
                    : t("Generate Invite Code")}
            </Button>

            {#if inviteCodeIssued}
                <p
                    class="rounded-xl border border-slate/15 bg-surface px-3 py-2 text-sm font-semibold text-slate"
                >
                    {inviteCodeIssued}
                </p>
            {/if}

            {#if selectedCollectionId && (spaceMembers[selectedCollectionId] ?? []).some((member) => member.role !== "owner")}
                <div class="border-t border-slate/15 pt-3">
                    <p class="text-xs font-semibold uppercase tracking-wide text-slate/70">
                        {localized("Current access", "Текущий доступ")}
                    </p>
                    <div class="mt-2 space-y-2">
                        {#each (spaceMembers[selectedCollectionId] ?? []).filter((member) => member.role !== "owner") as member}
                            <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-sand/50 p-2">
                                <span class="text-xs text-slate">
                                    {member.username} · {t(member.role === "editor" ? "Read and Edit" : "Read only")}
                                    {#if member.suspended}
                                        · <span class="font-semibold text-coral">{localized("suspended", "заблокирован")}</span>
                                    {/if}
                                </span>
                                <Button
                                    variant="danger"
                                    on:click={() => {
                                        const collection = $appState.collections.find((item) => item.id === selectedCollectionId);
                                        if (collection) void revokeSpaceMember(collection, member);
                                    }}
                                    disabled={loadingAction === `member-revoke-${selectedCollectionId}-${member.user_id}`}
                                >
                                    {localized("Remove access", "Отозвать доступ")}
                                </Button>
                            </div>
                        {/each}
                    </div>
                </div>
            {/if}

            <p
                class="pt-3 text-xs font-semibold uppercase tracking-wide text-slate/70"
            >
                {t("Redeem")}
            </p>
            <Input
                bind:value={inviteCodeToRedeem}
                placeholder="ABCD-EFGH-JKLM-NPQR"
            />
            <Button
                variant="secondary"
                on:click={redeemInviteCode}
                disabled={loadingAction === "invite-redeem"}
            >
                {loadingAction === "invite-redeem"
                    ? t("Redeeming...")
                    : t("Redeem Code")}
            </Button>

            {#if inviteRedeemedNote}
                <div
                    class="rounded-xl border border-slate/15 bg-white/70 p-3 text-sm text-slate/85"
                >
                    <p
                        class="text-xs font-semibold uppercase tracking-wide text-slate/70"
                    >
                        {t("Invite Note")}
                    </p>
                    <p class="mt-1 whitespace-pre-wrap">{inviteRedeemedNote}</p>
                </div>
            {/if}
        </div>
    </Card>
    {/if}
</div>
{/if}

<Modal
    open={deleteModalOpen}
    title={t("Delete Space")}
    onClose={() => (deleteModalOpen = false)}
>
    <div class="space-y-3">
        <p class="text-sm text-slate">
            {$locale === "ru" ? "Переместить пространство в корзину? Зашифрованную историю можно восстановить в течение 30 дней." : "Move this space to trash? Its encrypted history can be restored for 30 days."}
        </p>
        <div class="flex gap-2">
            <Button variant="ghost" on:click={() => (deleteModalOpen = false)}
                >{t("Cancel")}</Button
            >
            <Button
                variant="danger"
                on:click={deleteCollection}
                disabled={loadingAction === "space-delete"}
            >{t("Move to Trash")}</Button>
        </div>
    </div>
</Modal>
