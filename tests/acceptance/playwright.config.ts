import { defineConfig, devices } from "@playwright/test";

const webBaseUrl = process.env.KAMORI_ACCEPTANCE_WEB_URL ?? "http://127.0.0.1:14173";

export default defineConfig({
  testDir: "./specs",
  // The web engine has its own stand: `web-engine.config.ts`.
  testIgnore: /web-engine\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  outputDir: "artifacts/test-results",
  reporter: [
    ["line"],
    ["html", { outputFolder: "artifacts/report", open: "never" }],
  ],
  use: {
    baseURL: webBaseUrl,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  // Playwright names each result directory `artifacts/test-results/<test>-<project>`,
  // and the one HTML report lists both projects.
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    {
      // The web app's sync in Safari's engine, each device behind its own proxy.
      // On macOS web-sync.spec.ts marks it fixme (Playwright #44444).
      name: "webkit",
      testMatch: /web-sync\.spec\.ts$/,
      use: { ...devices["Desktop Safari"] },
    },
  ],
});
