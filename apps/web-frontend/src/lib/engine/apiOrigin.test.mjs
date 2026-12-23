import { describe, expect, test } from "bun:test";

import { engineMayReach, storedCloudBaseUrl } from "./apiOrigin.ts";

describe("the API the engine may reach", () => {
  test("a_production_build_reaches_its_own_api_origin_only", () => {
    const build = "https://api.kamori.oddbench.org";
    expect(engineMayReach("https://api.kamori.oddbench.org", build)).toBe(true);
    expect(engineMayReach("https://api.kamori.oddbench.org/", build)).toBe(true);
    for (const other of [
      "https://evil.example",
      "http://api.kamori.oddbench.org",
      "https://api.kamori.oddbench.org:8443",
      "https://api.kamori.oddbench.org.evil.example",
      "http://127.0.0.1:18080",
      "http://localhost:3000",
      "not a url",
      "",
      "javascript:alert(1)",
    ]) expect(engineMayReach(other, build)).toBe(false);
  });

  test("a_build_for_a_loopback_api_also_reaches_the_test_stands_on_loopback", () => {
    const build = "http://127.0.0.1:18080";
    for (const stand of ["http://127.0.0.1:18080", "http://127.0.0.1:40123", "http://localhost:51234"]) {
      expect(engineMayReach(stand, build)).toBe(true);
    }
    for (const other of ["https://api.kamori.oddbench.org", "http://192.168.1.2:18080", "http://127.0.0.1.evil.example", "file:///etc"]) {
      expect(engineMayReach(other, build)).toBe(false);
    }
  });

  test("a_stored_address_the_engine_may_not_reach_falls_back_to_the_build_s_api", () => {
    // The page keeps its API address in localStorage; a value the engine would refuse
    // must not leave the user with an engine that never opens, even after a reload.
    const build = "https://api.kamori.oddbench.org";
    expect(storedCloudBaseUrl("https://api.kamori.oddbench.org/", build)).toBe("https://api.kamori.oddbench.org");
    for (const stored of ["https://evil.example", "http://127.0.0.1:18080", "nonsense", 42, null, undefined, ""]) {
      expect(storedCloudBaseUrl(stored, build)).toBe("https://api.kamori.oddbench.org");
    }
    // A loopback build keeps a stand's own loopback address.
    expect(storedCloudBaseUrl("http://127.0.0.1:40123", "http://127.0.0.1:18080")).toBe("http://127.0.0.1:40123");
  });
});
