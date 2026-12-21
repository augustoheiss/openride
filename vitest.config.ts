import path from "node:path";
import { defineConfig } from "vitest/config";

const root = import.meta.dirname;

export default defineConfig({
  resolve: {
    alias: {
      "@openride/protocol": path.resolve(root, "packages/protocol/src/index.ts"),
      "@openride/finance-engine": path.resolve(root, "packages/finance-engine/src/index.ts"),
      "@openride/mcp-driver-tools": path.resolve(root, "packages/mcp-driver-tools/src/index.ts"),
      "@openride/telemetry": path.resolve(root, "packages/telemetry/src/index.ts"),
      "@openride/directory": path.resolve(root, "packages/directory/src/index.ts"),
      "@openride/agents": path.resolve(root, "packages/agents/src/index.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
    testTimeout: 30000,
    hookTimeout: 30000,
  },
});
