import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The browser stand for the web sync engine: the real engine module in a real
// dedicated Worker, in every engine the web app supports.
export default defineConfig({
  testDir: "./specs", testMatch: /web-engine\.spec\.ts$/,
  fullyParallel: false, workers: 1, retries: 0, timeout: 60_000,
  expect: { timeout: 15_000 },
  // CI points this at a folder it uploads when the stand fails (traces, screenshots).
  outputDir: process.env.KAMORI_WEB_ENGINE_OUTPUT_DIR || join(tmpdir(), "kamori-web-engine"),
  reporter: [["line"]],
  use: { trace: "retain-on-failure", screenshot: "only-on-failure" },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
  ],
});
