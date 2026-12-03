/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// The output directory is emptied on every build so hashed bundles from earlier
// builds are not embedded into the server binary. dist/.gitkeep is re-emitted
// because Go's //go:embed all:dist needs the directory to exist in a fresh clone.
function keepDist(): Plugin {
  return {
    name: "gatelo-keep-dist",
    apply: "build",
    generateBundle() {
      this.emitFile({ type: "asset", fileName: ".gitkeep", source: "" });
    },
  };
}

export default defineConfig({
  plugins: [react(), keepDist()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    proxy: { "/api": "http://localhost:8080" },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/setupTests.ts"],
  },
});
