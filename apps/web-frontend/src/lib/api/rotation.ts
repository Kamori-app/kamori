import { decode, encode } from "@msgpack/msgpack";

import { VaultSupersededError } from "../engine/client";
import { HttpStatusError, RequestTimeoutError } from "./msgpack";

/**
 * Key rotations of a space for a new or a leaving member, as the phone's core does
 * them (`frb_api/invites.rs`, `frb_api/transport.rs`): the body is sent with a time
 * sized by its length and, while no answer says whether the server made the change,
 * sent again as the same bytes.
 */

/**
 * The whole of one rotation once its first body is built: its sends, pauses, any
 * rebuild and the check that ends it.
 */
export const ROTATION_TOTAL_BUDGET_MS = 15 * 60 * 1000;

/** The time rules of a rotation. Every length is counted in `secondMs`; tests shorten it. */
export interface RotationTiming {
  secondMs: number;
  totalMs: number;
}

export const ROTATION_TIMING: RotationTiming = { secondMs: 1000, totalMs: ROTATION_TOTAL_BUDGET_MS };

const BASE_TIMEOUT_SECONDS = 90;
const BYTES_PER_SECOND = 125_000;
const MAX_TIMEOUT_SECONDS = 600;
const MIN_PAUSE_SECONDS = 5;
const MAX_SENDS = 3;
const MAX_TIMED_OUT_SENDS = 2;

/** How long one send of a rotation body may take: 90 s and a second per 125 000 bytes, at most 600 s. */
export const rotationTimeoutMs = (bodyBytes: number, timing: RotationTiming = ROTATION_TIMING): number =>
  timing.secondMs * Math.min(BASE_TIMEOUT_SECONDS + Math.floor(bodyBytes / BYTES_PER_SECOND), MAX_TIMEOUT_SECONDS);

/**
 * The bounds of one rotation, as the server enforces them: the core's
 * `rotation_bounds` (`packages/kamori-crypto`), name for name; `rotationBounds.test.mjs`
 * holds them equal.
 */
export const ROTATION_SNAPSHOT_MAX_COUNT = 10_000;
export const ROTATION_SNAPSHOT_MAX_BYTES = 25 * 1024 * 1024;
export const ROTATION_BODY_MAX_BYTES = 32 * 1024 * 1024;

/**
 * The stage 4 budget of one rotation (document 1, «Пересчёт запаса C41»), mirrored
 * from the core; nothing enforces them yet.
 */
export const ROTATION_SNAPSHOT_OVERHEAD_MAX = 256;
export const ROTATION_PACKAGE_MAX_COUNT = 2_048;
export const KEY_PACKAGE_WIRE_MAX = 1_280;
export const ROTATION_UNSNAPSHOTTED_STREAM_MAX_COUNT = 65_536;
export const ROTATION_MANIFEST_MAX_BYTES = 262_144;
export const ROTATION_COMMITMENT_MAX_BYTES = 16_384;
export const SPACE_RECIPIENT_WARNING_COUNT = 1_638;
/** The largest rotation request of version 2: the manifest, the commitment and the packages. */
export const ROTATION_REQUEST_MAX_BYTES = 4_194_304;

/**
 * What one rotation may carry: snapshots, their ciphertext together, and the body.
 * Past them the server answers 400 `rotation_too_large` (or 413 for the body).
 */
export interface RotationBounds {
  snapshots: number;
  snapshotBytes: number;
  bodyBytes: number;
}

export const ROTATION_BOUNDS: RotationBounds = {
  snapshots: ROTATION_SNAPSHOT_MAX_COUNT,
  snapshotBytes: ROTATION_SNAPSHOT_MAX_BYTES,
  bodyBytes: ROTATION_BODY_MAX_BYTES,
};

/** Whether a rotation with these snapshot ciphertext lengths and body size is past `bounds`. */
export function exceedsRotationBounds(
  snapshotLengths: readonly number[],
  bodyBytes: number,
  bounds: RotationBounds = ROTATION_BOUNDS,
): boolean {
  if (snapshotLengths.length > bounds.snapshots || bodyBytes > bounds.bodyBytes) return true;
  return snapshotLengths.reduce((total, length) => total + length, 0) > bounds.snapshotBytes;
}

/** The refusals and outcomes of a rotation that the page says in words (`engineText.ts`). */
export type RotationErrorCode =
  | "invite_quota_exceeded"
  | "invite_too_large"
  | "removal_quota_exceeded"
  | "rotation_conflict"
  | "rotation_history_missing"
  | "rotation_not_started"
  | "rotation_unconfirmed";

export class RotationError extends Error {
  constructor(readonly code: RotationErrorCode) {
    super(code);
    this.name = "RotationError";
  }
}

/** No answer said whether the server made the change. */
export class RotationUnconfirmed extends Error {
  constructor() {
    super("the key rotation was not confirmed");
    this.name = "RotationUnconfirmed";
  }
}

/** The body was never sent: what was left of the clock could not hold one send. */
export class RotationNotStarted extends Error {
  constructor() {
    super("the key rotation was not sent");
    this.name = "RotationNotStarted";
  }
}

/**
 * The rules of one rotation and the moment its budget ends. It starts when the first
 * body is built: a long build does not eat the time of the sends.
 */
export interface RotationClock {
  timing: RotationTiming;
  deadline: number;
  now(): number;
  sleep(ms: number): Promise<void>;
}

export function rotationClock(
  timing: RotationTiming = ROTATION_TIMING,
  now: () => number = Date.now,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
): RotationClock {
  return { timing, deadline: now() + timing.totalMs, now, sleep };
}

type SendOutcome = { done: true; value: unknown } | { done: false; timedOut: boolean; retryAfter?: number };

/** What one failed send means: a refusal is thrown on, anything else is worth another send. */
function failedSend(error: unknown): SendOutcome {
  if (error instanceof RequestTimeoutError) return { done: false, timedOut: true };
  if (error instanceof HttpStatusError) {
    if (error.status === 408) return { done: false, timedOut: true };
    // Kamori's refusals carry a code; a proxy's answer says nothing about the change.
    if (!error.code || error.status >= 500 || (error.status === 429 && error.code === "rate_limited")) {
      return { done: false, timedOut: false, retryAfter: error.retryAfter };
    }
    throw error;
  }
  // `fetch` failed: the connection was lost, maybe after the server took the body.
  if (error instanceof TypeError) return { done: false, timedOut: false };
  throw error;
}

/**
 * Sends one rotation body until the server answers it. `send` must send the same bytes
 * each time, within the milliseconds it is given. After a timeout or a 408 it is sent
 * once more; after a lost connection, a 5xx or a `rate_limited`, after `Retry-After`,
 * at least 5 s. At most three sends, each only when what is left of the clock holds
 * its whole time: a send cut short might still be taken, and is not started. When not
 * even the first one starts, `RotationNotStarted`. A 409, a 429 other than
 * `rate_limited` and any other Kamori refusal are thrown at once.
 */
export async function sendRotationBody<T>(
  send: (timeoutMs: number) => Promise<T>,
  bodyBytes: number,
  clock: RotationClock,
): Promise<T> {
  const timeoutMs = rotationTimeoutMs(bodyBytes, clock.timing);
  let sends = 0;
  let timedOut = 0;
  for (;;) {
    if (sends === MAX_SENDS || clock.deadline - clock.now() < timeoutMs) {
      throw sends === 0 ? new RotationNotStarted() : new RotationUnconfirmed();
    }
    sends += 1;
    let outcome: SendOutcome;
    try {
      outcome = { done: true, value: await send(timeoutMs) };
    } catch (error) {
      outcome = failedSend(error);
    }
    if (outcome.done) return outcome.value as T;
    let pause = 0;
    if (outcome.timedOut) {
      timedOut += 1;
      if (timedOut === MAX_TIMED_OUT_SENDS) throw new RotationUnconfirmed();
    } else {
      pause = clock.timing.secondMs * Math.max(outcome.retryAfter ?? 0, MIN_PAUSE_SECONDS);
    }
    // The next send would not be started: no need to wait for it.
    if (pause + timeoutMs > clock.deadline - clock.now()) throw new RotationUnconfirmed();
    if (pause > 0) await clock.sleep(pause);
  }
}

/** A rotation body as it goes out. */
export interface BuiltRotation {
  body: Uint8Array;
  /** The epoch it rotates to: the server's answer must name it. */
  newKeyEpoch: number;
  /** The ciphertext length of each snapshot it carries. */
  snapshotLengths: readonly number[];
  /**
   * Whether the space's metadata, as it was before this rotation, carries the marker of
   * a removal without snapshots (`unsnapshottedOf`).
   */
  marked?: boolean;
}

/** Why a removal goes without snapshots (the marker's `reason`). */
export type UnsnapshottedReason = "no_room" | "too_large";

export interface MembershipRotation<B extends BuiltRotation> {
  /**
   * A removal goes without snapshots when the server has no room for them or the body
   * is past the bounds of one rotation; an invite past those bounds is refused.
   */
  removal: boolean;
  /** Syncs the space and builds a body under a new rotation id. May refuse (`RotationError`). */
  build(): Promise<B>;
  /**
   * The same removal without snapshots, every stream left out, under a new rotation id;
   * the marker names `reason`.
   */
  withoutSnapshots(built: B, reason: UnsnapshottedReason): Promise<B>;
  /** Gets a fresh access token; called once, right before the first body goes out. */
  freshToken(): Promise<void>;
  /** Sends the body within the milliseconds given. */
  send(built: B, timeoutMs: number): Promise<unknown>;
  /**
   * After no answer said it: whether the server holds this very rotation. A check that
   * fails counts as "not known" (`rotation_unconfirmed`).
   */
  confirm(built: B): Promise<boolean>;
  /** Starts the rotation's clock; called once, when the first body is built. */
  startClock?: () => RotationClock;
  /** {@link ROTATION_BOUNDS} unless a test makes them smaller. */
  bounds?: RotationBounds;
}

const refusedWith = (error: unknown, status: number, code?: string): boolean =>
  error instanceof HttpStatusError && error.status === status && (code === undefined ? !!error.code : error.code === code);

/** The server's refusal of a body that does not fit one rotation. Never a conflict. */
const refusedAsTooLarge = (error: unknown): boolean =>
  refusedWith(error, 400, "rotation_too_large") || refusedWith(error, 413, "payload_too_large");

/** The server answered, but for another epoch than the one sent: not taken unchecked. */
class AnsweredForAnotherEpoch extends Error {
  constructor() {
    super("the server answered the key rotation for another epoch");
    this.name = "AnsweredForAnotherEpoch";
  }
}

/**
 * Builds and sends a rotation. A conflict (another device wrote, or the members,
 * devices or streams moved while it was built: 409, or 400 `invalid_request`, which is
 * how the server refuses a stream list that does not cover its log) gets one sync and
 * one new build; a second one is `rotation_conflict`. A removal refused with
 * `removal_too_large` is repeated without snapshots. A body past the bounds of one
 * rotation, found before it is sent or by the server's `rotation_too_large`, makes a
 * removal go without snapshots and an invite `invite_too_large`; it is never a
 * conflict. `quota_exceeded` is said in words and never sent again. When no answer
 * said whether the change was made, or the answer names another epoch, `confirm`
 * decides; otherwise `rotation_unconfirmed`. A body never sent is
 * `rotation_not_started`, without `confirm`. A stream list refused again in a marked
 * space is `rotation_history_missing`: the device skipped the log before the removal
 * without snapshots (C57). Answers the body the server took. The budget starts once
 * the first body is built; a rebuild counts against it.
 */
export async function runMembershipRotation<B extends BuiltRotation>(rotation: MembershipRotation<B>): Promise<B> {
  let clock: RotationClock | null = null;
  const bounds = rotation.bounds ?? ROTATION_BOUNDS;
  let rebuilt = false;
  let refreshed = false;
  for (;;) {
    let built = await rotation.build();
    clock ??= (rotation.startClock ?? rotationClock)();
    const started = clock;
    let repeatedWithoutSnapshots = false;
    // Past the bounds nothing would get through: a removal goes without snapshots at
    // once, an invite is not made.
    if (exceedsRotationBounds(built.snapshotLengths, built.body.length, bounds)) {
      if (!rotation.removal) throw new RotationError("invite_too_large");
      built = await rotation.withoutSnapshots(built, "too_large");
      repeatedWithoutSnapshots = true;
    }
    let failure: unknown = null;
    for (;;) {
      if (!refreshed) {
        await rotation.freshToken();
        refreshed = true;
      }
      try {
        const current = built;
        const answer = await sendRotationBody(
          (timeoutMs) => rotation.send(current, timeoutMs),
          current.body.length,
          started,
        );
        // As on the phone: the answer must name the epoch that was sent.
        if ((answer as { key_epoch?: unknown } | null)?.key_epoch !== current.newKeyEpoch) {
          throw new AnsweredForAnotherEpoch();
        }
        failure = null;
      } catch (error) {
        failure = error;
      }
      if (rotation.removal && !repeatedWithoutSnapshots && refusedWith(failure, 429, "removal_too_large")) {
        built = await rotation.withoutSnapshots(built, "no_room");
        repeatedWithoutSnapshots = true;
        continue;
      }
      if (rotation.removal && !repeatedWithoutSnapshots && refusedAsTooLarge(failure)) {
        built = await rotation.withoutSnapshots(built, "too_large");
        repeatedWithoutSnapshots = true;
        continue;
      }
      break;
    }
    if (failure === null) return built;
    if (!rotation.removal && refusedAsTooLarge(failure)) throw new RotationError("invite_too_large");
    // Never sent: the server cannot hold it, so it is not asked.
    if (failure instanceof RotationNotStarted) throw new RotationError("rotation_not_started");
    if (failure instanceof RotationUnconfirmed || failure instanceof AnsweredForAnotherEpoch) {
      // A check that cannot reach the server says nothing either: the rotation stays
      // unconfirmed, never claimed done or not done. A newer page still stops it.
      let taken = false;
      try {
        taken = await rotation.confirm(built);
      } catch (error) {
        if (error instanceof VaultSupersededError) throw error;
      }
      if (taken) return built;
      throw new RotationError("rotation_unconfirmed");
    }
    if (refusedWith(failure, 409) || refusedWith(failure, 400, "invalid_request")) {
      if (rebuilt) {
        const historyMissing = built.marked === true && refusedWith(failure, 400, "invalid_request");
        throw new RotationError(historyMissing ? "rotation_history_missing" : "rotation_conflict");
      }
      rebuilt = true;
      continue;
    }
    if (refusedWith(failure, 429, "quota_exceeded")) {
      throw new RotationError(rotation.removal ? "removal_quota_exceeded" : "invite_quota_exceeded");
    }
    throw failure;
  }
}

/**
 * What the server last said about a space's log (`spaceStorage` of the engine), with
 * numbers as decimal strings.
 */
export interface RotationStorage {
  spaceUsed: string;
  spaceSoft: string;
  accountState: string;
}

/**
 * Refuses an invite when the space or its owner's account is at the soft limit, or,
 * with the snapshots' charge, when the log would pass it with them, as the server does.
 */
export function ensureInviteRoom(storage: RotationStorage | null, snapshotCharge = "0"): void {
  if (!storage) return;
  const used = BigInt(storage.spaceUsed);
  const soft = BigInt(storage.spaceSoft);
  if (storage.accountState !== "ok" || used >= soft || used + BigInt(snapshotCharge) > soft) {
    throw new RotationError("invite_quota_exceeded");
  }
}

/**
 * Where a removal without snapshots left the space (the core's
 * `space_metadata::Unsnapshotted`): devices that connect later read the log only from
 * `base_space_seq` on; `reason` says why no snapshots were sent.
 */
export interface Unsnapshotted {
  base_space_seq: number;
  key_epoch: number;
  reason: UnsnapshottedReason;
}

/** What a rotation does to the marker in the space's metadata. */
export type MarkerChange = { set: Unsnapshotted } | "clear" | "keep";

const metadataMap = (plain: Uint8Array | null): Record<string, unknown> | null => {
  if (!plain) return null;
  try {
    const value = decode(plain);
    return value && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
};

/** The marker of decrypted space metadata; metadata without it is not degraded. */
export function unsnapshottedOf(plain: Uint8Array | null): Unsnapshotted | null {
  const marker = metadataMap(plain)?.unsnapshotted as Record<string, unknown> | undefined;
  if (!marker || typeof marker !== "object") return null;
  const base = Number(marker.base_space_seq);
  const epoch = Number(marker.key_epoch);
  // Without a reason, or with one this version does not know: no room, as the core reads it.
  const reason: UnsnapshottedReason = marker.reason === "too_large" ? "too_large" : "no_room";
  return Number.isSafeInteger(base) && Number.isSafeInteger(epoch)
    ? { base_space_seq: base, key_epoch: epoch, reason }
    : null;
}

/**
 * The decrypted metadata a rotation seals with the new key: only the marker changes.
 * Every other field stays; metadata that cannot be read is kept unless a marker has
 * to be set, and then holds the marker and `fallback` (the space's name).
 */
export function withMarker(
  plain: Uint8Array | null,
  change: MarkerChange,
  fallback: Record<string, unknown>,
): Uint8Array {
  const fields = metadataMap(plain);
  if (change === "keep" || (change === "clear" && (!fields || !("unsnapshotted" in fields)))) {
    return plain ?? encode(fallback);
  }
  const next: Record<string, unknown> = { ...(fields ?? fallback) };
  if (change === "clear") delete next.unsnapshotted;
  else {
    next.unsnapshotted = {
      base_space_seq: change.set.base_space_seq,
      key_epoch: change.set.key_epoch,
      reason: change.set.reason,
    };
  }
  return encode(next);
}
