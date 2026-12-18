import { afterEach, describe, expect, test } from "bun:test";
import { decode, encode } from "@msgpack/msgpack";

import { cloudApi } from "./cloud.ts";
import { HttpStatusError, postMsgpackBytes, RequestTimeoutError } from "./msgpack.ts";
import {
  ensureInviteRoom,
  exceedsRotationBounds,
  ROTATION_BOUNDS,
  ROTATION_TIMING,
  ROTATION_TOTAL_BUDGET_MS,
  RotationError,
  RotationNotStarted,
  RotationUnconfirmed,
  rotationTimeoutMs,
  runMembershipRotation,
  sendRotationBody,
  unsnapshottedOf,
  withMarker,
} from "./rotation.ts";
import { VaultSupersededError } from "../engine/client.ts";
import {
  engineErrorText,
  ROTATION_ERROR_TEXT,
  SERVER_CODE_TEXT,
  UNSNAPSHOTTED_NOTICE_TEXT,
  unsnapshottedNoticeText,
} from "../sync/engineText.ts";

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

/** A clock whose pauses only move its own time forward. One "second" is 1 ms. */
function fakeClock(totalMs = 900) {
  let now = 0;
  const pauses = [];
  return {
    timing: { secondMs: 1, totalMs },
    deadline: totalMs,
    now: () => now,
    sleep: async (ms) => {
      pauses.push(ms);
      now += ms;
    },
    pauses,
    advance: (ms) => {
      now += ms;
    },
  };
}

const refusal = (status, code, retryAfter) => {
  const error = new HttpStatusError("m", status, code ? { code, request_id: "r" } : undefined);
  if (retryAfter !== undefined) error.retryAfter = retryAfter;
  return error;
};

/** A `send` that answers with `outcomes` in turn: an Error is thrown, anything else returned. */
function scripted(outcomes) {
  const timeouts = [];
  const send = async (timeoutMs) => {
    timeouts.push(timeoutMs);
    const next = outcomes.length > 1 ? outcomes.shift() : outcomes[0];
    if (next instanceof Error) throw next;
    return next;
  };
  return { send, timeouts };
}

describe("one rotation body", () => {
  test("a_rotation_request_timeout_follows_its_size", async () => {
    expect(rotationTimeoutMs(0)).toBe(90_000);
    expect(rotationTimeoutMs(29_000_000)).toBe(322_000);
    expect(rotationTimeoutMs(100_000_000)).toBe(600_000);
    expect(ROTATION_TIMING.totalMs).toBe(15 * 60 * 1000);
    expect(ROTATION_TOTAL_BUDGET_MS).toBe(900_000);

    // The time reaches the request: its timer is set to it, not to 20 s.
    const timers = [];
    globalThis.fetch = (_url, init) =>
      new Promise((_resolve, reject) => init.signal.addEventListener("abort", () => reject(init.signal.reason)));
    const manual = {
      setTimeout: (callback, ms) => {
        timers.push(ms);
        queueMicrotask(callback);
        return timers.length;
      },
      clearTimeout: () => {},
    };
    const error = await postMsgpackBytes("https://cloud.example", "/spaces/s/rotate-key", new Uint8Array(3), "t", {
      timers: manual,
      timeoutMs: rotationTimeoutMs(29_000_000),
    }).catch((caught) => caught);
    expect(error).toBeInstanceOf(RequestTimeoutError);
    expect(error.message).toContain("322 seconds");
    expect(timers).toEqual([322_000]);
  });

  test("a_timed_out_rotation_is_resent_once_with_the_same_bytes", async () => {
    const bodies = [];
    globalThis.fetch = (_url, init) => {
      bodies.push(new Uint8Array(init.body));
      return new Promise((_resolve, reject) =>
        init.signal.addEventListener("abort", () => reject(init.signal.reason)),
      );
    };
    const body = encode({ rotation_id: "r-1", snapshots: [] });
    // Real timers: a small body gets 90 "seconds" of 1 ms each.
    const clock = { ...fakeClock(), now: Date.now, deadline: Date.now() + 5_000, sleep: async () => {} };
    const sent = sendRotationBody(
      (timeoutMs) => cloudApi.rotateSpaceKey("https://cloud.example", "s", body, "t", timeoutMs),
      body.length,
      clock,
    );
    await expect(sent).rejects.toBeInstanceOf(RotationUnconfirmed);
    expect(bodies.length).toBe(2);
    expect(bodies[1]).toEqual(bodies[0]);
    expect(decode(bodies[1]).rotation_id).toBe("r-1");
  });

  test("a_connection_lost_after_the_upload_sends_the_same_bytes_again", async () => {
    // As the browser says it: `fetch` rejects with a TypeError, through the real request.
    const bodies = [];
    globalThis.fetch = async (_url, init) => {
      bodies.push(new Uint8Array(init.body));
      if (bodies.length === 1) throw new TypeError("Failed to fetch");
      return new Response(encode({ rotated: true, key_epoch: 2 }), { status: 200 });
    };
    const body = encode({ rotation_id: "r-1", snapshots: [] });
    const clock = fakeClock();
    const answer = await sendRotationBody(
      (timeoutMs) => cloudApi.rotateSpaceKey("https://cloud.example", "s", body, "t", timeoutMs),
      body.length,
      clock,
    );
    expect(answer).toEqual({ rotated: true, key_epoch: 2 });
    expect(bodies.length).toBe(2);
    expect(bodies[1]).toEqual(bodies[0]);
    expect(clock.pauses).toEqual([5]);
  });

  test("a_rotation_is_sent_again_after_server_busy_at_least_five_seconds_later", async () => {
    const clock = fakeClock();
    const { send } = scripted([refusal(503, "server_busy", 1), { key_epoch: 2 }]);
    expect(await sendRotationBody(send, 10, clock)).toEqual({ key_epoch: 2 });
    expect(clock.pauses).toEqual([5]);
  });

  test("a_rotation_waits_for_retry_after_when_rate_limited", async () => {
    const clock = fakeClock();
    const { send } = scripted([refusal(429, "rate_limited", 60), { key_epoch: 2 }]);
    await sendRotationBody(send, 10, clock);
    expect(clock.pauses).toEqual([60]);
  });

  test("a_rotation_sends_its_body_at_most_three_times", async () => {
    const clock = fakeClock();
    const { send, timeouts } = scripted([refusal(503, "server_busy", 5)]);
    await expect(sendRotationBody(send, 10, clock)).rejects.toBeInstanceOf(RotationUnconfirmed);
    expect(timeouts.length).toBe(3);
  });

  test("a_lost_connection_or_a_proxy_answer_is_sent_again", async () => {
    for (const lost of [new TypeError("Failed to fetch"), refusal(502), refusal(404)]) {
      const { send, timeouts } = scripted([lost, { key_epoch: 2 }]);
      await sendRotationBody(send, 10, fakeClock());
      expect(timeouts.length).toBe(2);
    }
  });

  test("refusals_are_not_sent_again", async () => {
    for (const [status, code] of [[409, "conflict"], [429, "quota_exceeded"], [429, "removal_too_large"], [400, "invalid_request"]]) {
      const { send, timeouts } = scripted([refusal(status, code)]);
      const error = await sendRotationBody(send, 10, fakeClock()).catch((caught) => caught);
      expect(error.code).toBe(code);
      expect(timeouts.length).toBe(1);
    }
  });

  test("a_rotation_stops_at_the_total_budget", async () => {
    // 90 "seconds" for the body and 120 in all: after one timed-out send the 30 left
    // cannot hold another.
    const clock = fakeClock(120);
    const timeouts = [];
    const send = async (timeoutMs) => {
      timeouts.push(timeoutMs);
      clock.advance(timeoutMs);
      throw new RequestTimeoutError(timeoutMs);
    };
    await expect(sendRotationBody(send, 10, clock)).rejects.toBeInstanceOf(RotationUnconfirmed);
    expect(timeouts).toEqual([90]);
    // And a pause that would end past it is not waited out.
    const busy = fakeClock(100);
    const scriptedBusy = scripted([refusal(503, "server_busy", 60), { key_epoch: 2 }]);
    await expect(sendRotationBody(scriptedBusy.send, 10, busy)).rejects.toBeInstanceOf(RotationUnconfirmed);
    expect(scriptedBusy.timeouts).toEqual([90]);
    expect(busy.pauses).toEqual([]);
  });

  test("a_send_with_too_little_time_left_is_not_started", async () => {
    // 90 "seconds" for the body, only 30 left: nothing goes out, and that is known.
    const short = fakeClock(30);
    const never = scripted([{ key_epoch: 2 }]);
    await expect(sendRotationBody(never.send, 10, short)).rejects.toBeInstanceOf(RotationNotStarted);
    expect(never.timeouts).toEqual([]);
    // After a busy server's pause of 20, the 80 left cannot hold the 90 a send needs:
    // it is neither waited for nor started.
    const clock = fakeClock(100);
    const { send, timeouts } = scripted([refusal(503, "server_busy", 20), { key_epoch: 2 }]);
    await expect(sendRotationBody(send, 10, clock)).rejects.toBeInstanceOf(RotationUnconfirmed);
    expect(timeouts).toEqual([90]);
    expect(clock.pauses).toEqual([]);
  });
});

/** A rotation whose builds are numbered, sent through `outcomes`. */
function rotation({ removal = false, outcomes, confirmed = false, confirmError = null, bounds = undefined, marked = false }) {
  const log = [];
  let builds = 0;
  const { send } = scripted(outcomes);
  return {
    log,
    rotation: {
      removal,
      startClock: () => fakeClock(),
      bounds,
      build: async () => {
        builds += 1;
        log.push(`build ${builds}`);
        return {
          body: encode({ rotation_id: `r-${builds}`, snapshots: ["s"] }),
          id: `r-${builds}`,
          newKeyEpoch: 2,
          snapshotLengths: [1],
          marked,
        };
      },
      withoutSnapshots: async (built, reason) => {
        log.push(`without snapshots of ${built.id}${reason === "too_large" ? " (too large)" : ""}`);
        return {
          body: encode({ rotation_id: `${built.id}-bare`, snapshots: [] }),
          id: `${built.id}-bare`,
          newKeyEpoch: 2,
          snapshotLengths: [],
        };
      },
      freshToken: async () => {
        log.push("fresh token");
      },
      send: async (built, timeoutMs) => {
        log.push(`send ${built.id}`);
        return send(timeoutMs);
      },
      confirm: async (built) => {
        log.push(`confirm ${built.id}`);
        if (confirmError) throw confirmError;
        return confirmed;
      },
    },
  };
}

describe("a rotation for a member", () => {
  test("the_rotation_clock_starts_after_the_build", async () => {
    // 900 "seconds" in all; the build takes 1 000 of them.
    const time = fakeClock();
    const { log, rotation: r } = rotation({ outcomes: [{ key_epoch: 2 }] });
    const build = r.build;
    r.build = async () => {
      const built = await build();
      time.advance(1_000);
      return built;
    };
    r.startClock = () => {
      log.push("clock");
      return { ...time, deadline: time.now() + time.timing.totalMs };
    };
    expect((await runMembershipRotation(r)).id).toBe("r-1");
    expect(log).toEqual(["build 1", "clock", "fresh token", "send r-1"]);
  });

  test("a_rotation_starts_with_a_fresh_token", async () => {
    const { log, rotation: r } = rotation({ outcomes: [refusal(409, "conflict"), { key_epoch: 2 }] });
    await runMembershipRotation(r);
    expect(log).toEqual(["build 1", "fresh token", "send r-1", "build 2", "send r-2"]);
  });

  test("a_rotation_conflict_rebuilds_once", async () => {
    const first = rotation({ outcomes: [refusal(409, "conflict"), { key_epoch: 2 }] });
    expect((await runMembershipRotation(first.rotation)).id).toBe("r-2");

    const twice = rotation({ outcomes: [refusal(409, "conflict"), refusal(409, "conflict")] });
    const error = await runMembershipRotation(twice.rotation).catch((caught) => caught);
    expect(error).toBeInstanceOf(RotationError);
    expect(error.code).toBe("rotation_conflict");
    expect(twice.log.filter((line) => line.startsWith("build"))).toEqual(["build 1", "build 2"]);

    // The server refuses a stream list that does not cover its log as a 400.
    const streams = rotation({ outcomes: [refusal(400, "invalid_request"), refusal(400, "invalid_request")] });
    expect((await runMembershipRotation(streams.rotation).catch((caught) => caught)).code).toBe("rotation_conflict");
    expect(engineErrorText(error, "ru")).toBe("Пространство изменилось во время смены ключей. Повторите позже.");
  });

  // A device that skipped the log before a removal without snapshots cannot name every
  // stream (C57): the server refuses its list again after the rebuild. Waiting does not
  // help, so it is not said as a change of the space.
  test("a_device_without_the_older_history_of_a_marked_space_says_so", async () => {
    const marked = rotation({ marked: true, outcomes: [refusal(400, "invalid_request"), refusal(400, "invalid_request")] });
    const error = await runMembershipRotation(marked.rotation).catch((caught) => caught);
    expect(error).toBeInstanceOf(RotationError);
    expect(error.code).toBe("rotation_history_missing");
    expect(marked.log.filter((line) => line.startsWith("build"))).toEqual(["build 1", "build 2"]);
    expect(engineErrorText(error, "en")).toBe(
      "Members cannot be changed from this device: it does not have the space's older items, from before a member was removed without a copy of them. Do it from a device that has them; this one gets them in a later version of Kamori. Nothing changed.",
    );
    expect(engineErrorText(error, "ru")).toBe(
      "С этого устройства нельзя изменить участников: у него нет старых элементов пространства, записанных до удаления участника без копии. Сделайте это с устройства, где они есть; это устройство получит их в одной из следующих версий Kamori. Ничего не изменилось.",
    );
    for (const locale of ["en", "ru"]) expect(engineErrorText(error, locale)).not.toMatch(/later\.|позже/i);

    // A second 409 in such a space is still a conflict.
    const conflict = rotation({ marked: true, outcomes: [refusal(409, "conflict"), refusal(409, "conflict")] });
    expect((await runMembershipRotation(conflict.rotation).catch((caught) => caught)).code).toBe("rotation_conflict");
  });

  // A rebuild that leaves too little time for a send: the body never goes out, so the
  // server is not asked whether it holds it.
  test("a_rotation_whose_send_never_started_says_so", async () => {
    const time = fakeClock(100);
    const { log, rotation: r } = rotation({ outcomes: [refusal(409, "conflict"), { key_epoch: 2 }] });
    const build = r.build;
    let builds = 0;
    r.build = async () => {
      const built = await build();
      builds += 1;
      // The rebuild takes 150 of the 100 "seconds".
      if (builds === 2) time.advance(150);
      return built;
    };
    r.startClock = () => ({ ...time, deadline: time.now() + time.timing.totalMs });
    const error = await runMembershipRotation(r).catch((caught) => caught);
    expect(error).toBeInstanceOf(RotationError);
    expect(error.code).toBe("rotation_not_started");
    expect(log).toEqual(["build 1", "fresh token", "send r-1", "build 2"]);
    expect(engineErrorText(error, "en")).toBe(
      "The key change was not sent: too little time was left for it. Nothing changed; try again.",
    );
    expect(engineErrorText(error, "ru")).toBe(
      "Смена ключей не отправлена: на неё не хватило времени. Ничего не изменилось; повторите.",
    );
  });

  test("quota_exceeded_on_rotation_has_a_phrase", async () => {
    const invite = rotation({ outcomes: [refusal(429, "quota_exceeded")] });
    const error = await runMembershipRotation(invite.rotation).catch((caught) => caught);
    expect(error.code).toBe("invite_quota_exceeded");
    expect(engineErrorText(error, "ru")).toBe(
      "Пригласить нельзя: в пространстве почти не осталось места. Каждое приглашение записывает копию всех элементов.",
    );
    expect(engineErrorText(error, "en")).toBe(ROTATION_ERROR_TEXT.invite_quota_exceeded.en);
    expect(invite.log.filter((line) => line.startsWith("send"))).toEqual(["send r-1"]);

    // A removal has its own words, and is neither repeated nor sent without snapshots.
    const removal = rotation({ removal: true, outcomes: [refusal(429, "quota_exceeded")] });
    const refused = await runMembershipRotation(removal.rotation).catch((caught) => caught);
    expect(refused.code).toBe("removal_quota_exceeded");
    expect(engineErrorText(refused, "ru")).not.toBe(engineErrorText(error, "ru"));
    expect(removal.log).toEqual(["build 1", "fresh token", "send r-1"]);
  });

  test("a_removal_too_large_is_repeated_without_snapshots_under_a_new_rotation_id", async () => {
    const removal = rotation({ removal: true, outcomes: [refusal(429, "removal_too_large"), { key_epoch: 2 }] });
    const accepted = await runMembershipRotation(removal.rotation);
    expect(accepted.id).toBe("r-1-bare");
    expect(decode(accepted.body)).toEqual({ rotation_id: "r-1-bare", snapshots: [] });
    expect(removal.log).toEqual(["build 1", "fresh token", "send r-1", "without snapshots of r-1", "send r-1-bare"]);

    // An invite is never sent without snapshots.
    const invite = rotation({ outcomes: [refusal(429, "removal_too_large")] });
    expect((await runMembershipRotation(invite.rotation).catch((caught) => caught)).code).toBe("removal_too_large");
    expect(invite.log).not.toContain("without snapshots of r-1");
  });

  test("a_removal_past_the_bounds_goes_without_snapshots_at_once", async () => {
    const tight = { ...ROTATION_BOUNDS, snapshots: 0 };
    const removal = rotation({ removal: true, bounds: tight, outcomes: [{ key_epoch: 2 }] });
    expect((await runMembershipRotation(removal.rotation)).id).toBe("r-1-bare");
    expect(removal.log).toEqual(["build 1", "without snapshots of r-1 (too large)", "fresh token", "send r-1-bare"]);
  });

  test("an_invite_past_the_bounds_is_refused_before_upload", async () => {
    const tight = { ...ROTATION_BOUNDS, snapshots: 0 };
    const invite = rotation({ bounds: tight, outcomes: [{ key_epoch: 2 }] });
    const error = await runMembershipRotation(invite.rotation).catch((caught) => caught);
    expect(error).toBeInstanceOf(RotationError);
    expect(error.code).toBe("invite_too_large");
    expect(invite.log).toEqual(["build 1"]);
    for (const locale of ["en", "ru"]) {
      const text = engineErrorText(error, locale);
      expect(text).toBe(ROTATION_ERROR_TEXT.invite_too_large[locale]);
      // Neither "try again later" nor "delete items": neither helps.
      expect(text).not.toMatch(/later|позже|delet|удал/i);
    }
  });

  test("a_bounds_refusal_of_a_removal_goes_without_snapshots_without_a_rebuild", async () => {
    for (const refused of [refusal(400, "rotation_too_large"), refusal(413, "payload_too_large")]) {
      const removal = rotation({ removal: true, outcomes: [refused, { key_epoch: 2 }] });
      expect((await runMembershipRotation(removal.rotation)).id).toBe("r-1-bare");
      expect(removal.log).toEqual([
        "build 1",
        "fresh token",
        "send r-1",
        "without snapshots of r-1 (too large)",
        "send r-1-bare",
      ]);
    }
  });

  test("a_bounds_refusal_of_an_invite_has_its_own_phrase", async () => {
    const invite = rotation({ outcomes: [refusal(400, "rotation_too_large")] });
    const error = await runMembershipRotation(invite.rotation).catch((caught) => caught);
    expect(error.code).toBe("invite_too_large");
    expect(invite.log).toEqual(["build 1", "fresh token", "send r-1"]);
  });

  test("an_answer_for_another_epoch_is_not_taken_unchecked", async () => {
    const other = rotation({ outcomes: [{ key_epoch: 7 }] });
    const error = await runMembershipRotation(other.rotation).catch((caught) => caught);
    expect(error.code).toBe("rotation_unconfirmed");
    expect(other.log).toEqual(["build 1", "fresh token", "send r-1", "confirm r-1"]);

    const taken = rotation({ outcomes: [{ key_epoch: 7 }], confirmed: true });
    expect((await runMembershipRotation(taken.rotation)).id).toBe("r-1");
  });

  test("an_unconfirmed_rotation_checks_the_epoch_first", async () => {
    const taken = rotation({ outcomes: [new RequestTimeoutError(90)], confirmed: true });
    expect((await runMembershipRotation(taken.rotation)).id).toBe("r-1");
    expect(taken.log).toEqual(["build 1", "fresh token", "send r-1", "send r-1", "confirm r-1"]);

    const unknown = rotation({ outcomes: [new RequestTimeoutError(90)] });
    const error = await runMembershipRotation(unknown.rotation).catch((caught) => caught);
    expect(error.code).toBe("rotation_unconfirmed");
    expect(engineErrorText(error, "ru")).toBe("Смена ключей не подтверждена сервером. Синхронизируйте и повторите.");
  });
});

describe("a check that cannot reach the server", () => {
  test("a_throwing_confirm_ends_in_rotation_unconfirmed", async () => {
    // The rotation went unanswered because the network is down, and so is the check.
    for (const confirmError of [new TypeError("Failed to fetch"), new RequestTimeoutError(20), refusal(503, "server_busy")]) {
      const lost = rotation({ outcomes: [new RequestTimeoutError(90)], confirmError });
      const error = await runMembershipRotation(lost.rotation).catch((caught) => caught);
      expect(error).toBeInstanceOf(RotationError);
      expect(error.code).toBe("rotation_unconfirmed");
      expect(engineErrorText(error, "ru")).toBe("Смена ключей не подтверждена сервером. Синхронизируйте и повторите.");
      expect(lost.log.at(-1)).toBe("confirm r-1");
    }
  });

  test("a_newer_page_still_stops_the_check", async () => {
    const superseded = new VaultSupersededError({ cause: new Error("newer") });
    const lost = rotation({ outcomes: [new RequestTimeoutError(90)], confirmError: superseded });
    expect(await runMembershipRotation(lost.rotation).catch((caught) => caught)).toBe(superseded);
  });
});

describe("refusals before upload", () => {
  test("an_invite_over_the_soft_limit_is_refused_before_upload", () => {
    const storage = (spaceUsed, accountState = "ok") => ({ spaceUsed, spaceSoft: "1000", accountState });
    expect(() => ensureInviteRoom(null)).not.toThrow();
    expect(() => ensureInviteRoom(storage("999"))).not.toThrow();
    for (const full of [storage("1000"), storage("10", "soft"), storage("10", "hard")]) {
      expect(() => ensureInviteRoom(full)).toThrow(RotationError);
    }
    // With the snapshots' charge, as the server counts it.
    expect(() => ensureInviteRoom(storage("990"), "10")).not.toThrow();
    expect(() => ensureInviteRoom(storage("990"), "11")).toThrow(RotationError);
  });

  test("the_bounds_are_the_servers", () => {
    expect(ROTATION_BOUNDS).toEqual({ snapshots: 10_000, snapshotBytes: 25 * 1024 * 1024, bodyBytes: 32 * 1024 * 1024 });
    expect(exceedsRotationBounds(Array(10_000).fill(1), 1024)).toBe(false);
    expect(exceedsRotationBounds(Array(10_001).fill(1), 1024)).toBe(true);
    expect(exceedsRotationBounds([25 * 1024 * 1024], 1024)).toBe(false);
    expect(exceedsRotationBounds([25 * 1024 * 1024, 1], 1024)).toBe(true);
    expect(exceedsRotationBounds([], 32 * 1024 * 1024 + 1)).toBe(true);
  });

  test("space_limit_reached_has_a_phrase", () => {
    const error = refusal(429, "space_limit_reached");
    expect(engineErrorText(error, "en")).toBe(SERVER_CODE_TEXT.space_limit_reached.en);
    expect(engineErrorText(error, "ru")).toBe(SERVER_CODE_TEXT.space_limit_reached.ru);
    expect(engineErrorText(error, "ru")).not.toContain("space_limit_reached");
  });
});

describe("the marker of a removal without snapshots", () => {
  const named = encode({ version: 1, kind: "pim", name: "Home" });
  const marker = { base_space_seq: 42, key_epoch: 3, reason: "no_room" };

  test("metadata_without_the_marker_is_not_degraded", () => {
    expect(unsnapshottedOf(named)).toBeNull();
    expect(unsnapshottedOf(encode({ name: "Home" }))).toBeNull();
    expect(unsnapshottedOf(new TextEncoder().encode("metadata"))).toBeNull();
    expect(unsnapshottedOf(null)).toBeNull();
  });

  test("the_marker_round_trips_and_keeps_every_other_field", () => {
    const marked = withMarker(named, { set: marker }, { name: "Home" });
    expect(unsnapshottedOf(marked)).toEqual(marker);
    // The same map the core writes: the two numbers and the reason under `unsnapshotted`.
    expect(decode(marked)).toEqual({ version: 1, kind: "pim", name: "Home", unsnapshotted: marker });
    const cleared = withMarker(marked, "clear", { name: "Home" });
    expect(decode(cleared)).toEqual({ version: 1, kind: "pim", name: "Home" });
    expect(withMarker(marked, "keep", { name: "Home" })).toBe(marked);
    expect(withMarker(named, "clear", { name: "Home" })).toBe(named);
    // Metadata that cannot be read gets the marker and the name.
    expect(decode(withMarker(null, { set: marker }, { name: "Home" }))).toEqual({ name: "Home", unsnapshotted: marker });
  });

  test("the_marker_names_why_no_snapshots_were_sent", () => {
    const tooLarge = { ...marker, reason: "too_large" };
    const marked = withMarker(named, { set: tooLarge }, { name: "Home" });
    expect(decode(marked).unsnapshotted).toEqual(tooLarge);
    expect(unsnapshottedOf(marked)).toEqual(tooLarge);
    // Written without a reason, or with one this version does not know: no room.
    for (const reason of [undefined, "later_reason"]) {
      const written = encode({ name: "Home", unsnapshotted: { base_space_seq: 42, key_epoch: 3, reason } });
      expect(unsnapshottedOf(written)).toEqual(marker);
    }
  });

  test("the_notice_names_the_reason", () => {
    for (const locale of ["en", "ru"]) {
      expect(unsnapshottedNoticeText("no_room", locale)).toBe(UNSNAPSHOTTED_NOTICE_TEXT[locale]);
      expect(unsnapshottedNoticeText("too_large", locale)).not.toBe(UNSNAPSHOTTED_NOTICE_TEXT[locale]);
    }
    expect(unsnapshottedNoticeText("too_large", "en")).toContain("too large for one key change");
    expect(unsnapshottedNoticeText("too_large", "ru")).toContain("слишком велико для одной смены ключей");
    expect(unsnapshottedNoticeText("too_large", "ru")).toContain("ничего не удалено");
  });

  test("the_notice_says_nothing_was_deleted", () => {
    expect(UNSNAPSHOTTED_NOTICE_TEXT.ru).toContain("ничего не удалено");
    expect(UNSNAPSHOTTED_NOTICE_TEXT.en).toContain("nothing was deleted");
  });
});
