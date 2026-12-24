import { defineConfig } from "@playwright/test";

const baseURL = "http://127.0.0.1:4176";
export default defineConfig({
  testDir: "./tests",
  outputDir: "node_modules/.tmp/browser-results",
  use: { baseURL, channel: process.platform === "win32" ? "msedge" : "chromium" },
  webServer: { command: "npm exec -- vite preview --host 127.0.0.1 --port 4176 --strictPort", url: baseURL },
});
