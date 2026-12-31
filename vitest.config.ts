import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const p = (rel: string) => fileURLToPath(new URL(rel, import.meta.url));

// Unit/integration tests import package sources directly so they do not
// depend on a prior build. Consumer-install tests (scripts/consumer-test.mjs)
// exercise the built, packed artifacts instead.
export default defineConfig({
  resolve: {
    alias: [
      { find: /^ztf-sdk\/server$/, replacement: p("./packages/ztf-sdk/src/server.ts") },
      { find: /^ztf-sdk$/, replacement: p("./packages/ztf-sdk/src/index.ts") },
      { find: /^ztf-express-mw\/jwt$/, replacement: p("./packages/ztf-express-mw/src/jwt.ts") },
      { find: /^ztf-express-mw\/security$/, replacement: p("./packages/ztf-express-mw/src/security.ts") },
      { find: /^ztf-js$/, replacement: p("./packages/ztf-js/src/index.ts") },
      { find: /^ztf-express-mw$/, replacement: p("./packages/ztf-express-mw/src/index.ts") },
      { find: /^ztf-policy-service$/, replacement: p("./packages/ztf-policy-service/src/index.ts") }
    ]
  },
  test: {
    include: ["packages/*/test/**/*.test.ts", "examples/*/test/**/*.test.ts", "tests/**/*.test.ts"],
    testTimeout: 20000,
    hookTimeout: 30000
  }
});
