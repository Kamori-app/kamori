import { describe, expect, test } from "bun:test";

import { cspDirectives, cspHeader } from "../../csp.config.js";

const api = "https://api.kamori.test";

describe("Content-Security-Policy", () => {
  test("a page connects to its own origin and the API only", () => {
    const { page } = cspDirectives(`${api}/v1`);
    expect(page["connect-src"]).toEqual(["self", api]);
  });

  test("no policy names another service", () => {
    for (const directives of Object.values(cspDirectives(api))) {
      const hosts = cspHeader(directives).match(/https?:\/\/[^\s;]+/g) ?? [];
      expect(hosts.filter((host) => host !== api)).toEqual([]);
    }
  });
});
