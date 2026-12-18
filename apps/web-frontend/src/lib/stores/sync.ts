import { writable } from "svelte/store";

export type SyncPhase = "idle" | "syncing" | "offline" | "error";

/** A failure in both languages: the page shows it in the one chosen now. */
export interface SyncError {
  en: string;
  ru: string;
}

export interface SyncState {
  phase: SyncPhase;
  lastSuccessAt: number | null;
  pendingOperations: number;
  /** Edits that are not being sent: refused by the server, or waiting for keys. */
  heldOperations: number;
  error: SyncError | null;
}

const initialState: SyncState = {
  phase: "idle",
  lastSuccessAt: null,
  pendingOperations: 0,
  heldOperations: 0,
  error: null,
};

export const syncState = writable<SyncState>(initialState);

let manualSyncHandler: (() => void) | null = null;

export function registerManualSync(handler: () => void): () => void {
  manualSyncHandler = handler;
  return () => {
    if (manualSyncHandler === handler) manualSyncHandler = null;
  };
}

export function requestManualSync(): void {
  manualSyncHandler?.();
}

export function markSyncing(): void {
  syncState.update((state) => ({ ...state, phase: "syncing", error: null }));
}

export function markSyncSuccess(pendingOperations = 0): void {
  syncState.update((state) => ({
    phase: "idle",
    lastSuccessAt: Date.now(),
    pendingOperations,
    heldOperations: state.heldOperations,
    error: null,
  }));
}

export function markSyncFailure(message: SyncError, offline: boolean): void {
  syncState.update((state) => ({
    ...state,
    phase: offline ? "offline" : "error",
    error: message,
  }));
}

export function setPendingOperations(pendingOperations: number): void {
  syncState.update((state) => ({ ...state, pendingOperations }));
}

export function setHeldOperations(heldOperations: number): void {
  syncState.update((state) => ({ ...state, heldOperations }));
}

export function resetSyncState(): void {
  syncState.set(initialState);
}
