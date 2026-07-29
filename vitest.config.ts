import { defineConfig } from "vitest/config";

export default defineConfig({
  root: "src/renderer",
  test: {
    environment: "jsdom",
    setupFiles: "./test/setup.ts",
    css: true
  }
});
