import { describe, expect, test } from "bun:test";
import { normalizeCloudBaseUrl } from "./endpoint.ts";

describe("cloud endpoint normalization", () => {
  test("accepts HTTPS and strips trailing slashes", () => {
    expect(normalizeCloudBaseUrl(" https://api.kamori.oddbench.org/// ")).toBe(
      "https://api.kamori.oddbench.org",
    );
  });

  test("allows cleartext HTTP only on loopback", () => {
    expect(normalizeCloudBaseUrl("http://127.0.0.1:3000/")).toBe(
      "http://127.0.0.1:3000",
    );
    expect(() => normalizeCloudBaseUrl("http://api.kamori.oddbench.org")).toThrow(
      "must use HTTPS",
    );
  });

  test("rejects credential and ambiguous URL suffixes", () => {
    expect(() => normalizeCloudBaseUrl("https://user@api.kamori.oddbench.org")).toThrow();
    expect(() => normalizeCloudBaseUrl("https://api.kamori.oddbench.org/api")).toThrow(
      "without a path",
    );
    expect(() => normalizeCloudBaseUrl("https://api.kamori.oddbench.org?tenant=x")).toThrow();
    expect(() => normalizeCloudBaseUrl("https://api.kamori.oddbench.org/#api")).toThrow();
  });
});
