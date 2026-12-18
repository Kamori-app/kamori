import { afterEach, expect, test } from "bun:test";
import { encode } from "@msgpack/msgpack";

import { cloudApi } from "./cloud.ts";

const originalFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = originalFetch;
});

const bundle = new Uint8Array([1, 2, 3]);
const member = (username, extra = {}) => ({
  user_id: "00000000-0000-0000-0000-0000000000a1",
  username,
  role: "editor",
  key_epoch: 2,
  public_key_bundle: bundle,
  ...extra,
});

test("a_suspended_member_is_read_from_the_owners_member_list", async () => {
  let asked = "";
  globalThis.fetch = async (url) => {
    asked = String(url);
    return new Response(
      encode({ members: [member("suspended", { suspended: true }), member("active", { suspended: false }), member("older")] }),
      { status: 200, headers: { "content-type": "application/msgpack" } },
    );
  };
  const { members } = await cloudApi.listSpaceMembers("https://cloud.example", "space-1", "token");
  expect(asked).toBe("https://cloud.example/spaces/space-1/members");
  expect(members.map((listed) => [listed.username, listed.suspended])).toEqual([
    ["suspended", true],
    ["active", false],
    // An older server leaves the mark out: the member is not shown as suspended.
    ["older", undefined],
  ]);
  // The key bundle stays bytes, beside the mark.
  expect(members[0].public_key_bundle).toBeInstanceOf(Uint8Array);
  expect(Array.from(members[0].public_key_bundle)).toEqual([1, 2, 3]);
});
