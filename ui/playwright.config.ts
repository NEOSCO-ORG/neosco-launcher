import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./tests",
  workers: 1,
  outputDir: "../bin/test-results",
  use: {
    launchOptions: { executablePath: process.env.CHROMIUM_PATH },
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
