import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";

import * as msgpack from "./msgpack.ts";
import * as rotation from "./rotation.ts";

/**
 * The page keeps its own copy of the protocol's bounds; the core's are the server's
 * (`packages/kamori-crypto`). Every `pub const` of these files must have a web
 * constant of the same name and value.
 */
const CORE_BOUNDS = [
  ["rotation_bounds.rs", rotation],
  ["read_bounds.rs", msgpack],
];

/** The `pub const NAME: type = <integer product>;` items of a core file, by name. */
function coreConstants(file) {
  const source = readFileSync(new URL(`../../../../../packages/kamori-crypto/src/${file}`, import.meta.url), "utf8");
  const constants = {};
  for (const [, name, expression] of source.matchAll(/^pub const ([A-Z0-9_]+): [a-z0-9]+ = ([^;]+);/gm)) {
    const factors = expression.split("*").map((factor) => factor.trim().replaceAll("_", ""));
    if (!factors.every((factor) => /^\d+$/.test(factor))) {
      throw new Error(`${file}: ${name} is not a product of integers: ${expression}`);
    }
    constants[name] = factors.reduce((product, factor) => product * Number(factor), 1);
  }
  return constants;
}

describe("the bounds of the protocol", () => {
  test("the_web_bounds_equal_the_core_bounds", () => {
    for (const [file, web] of CORE_BOUNDS) {
      const core = coreConstants(file);
      expect(Object.keys(core).length).toBeGreaterThan(0);
      for (const [name, value] of Object.entries(core)) {
        expect({ name, value: web[name] }).toEqual({ name, value });
      }
    }
    expect(rotation.ROTATION_BOUNDS).toEqual({
      snapshots: rotation.ROTATION_SNAPSHOT_MAX_COUNT,
      snapshotBytes: rotation.ROTATION_SNAPSHOT_MAX_BYTES,
      bodyBytes: rotation.ROTATION_BODY_MAX_BYTES,
    });
  });
});
