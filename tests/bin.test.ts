import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const BIN = join(__dirname, "../packages/ztf-policy-service/dist/bin.js");
const run = (env: Record<string, string>) =>
  spawnSync("node", [BIN], { env: { PATH: process.env.PATH!, ZTF_PDS_PORT: "0", ...env }, encoding: "utf8", timeout: 8000 });
const GOOD = "a".repeat(40);

// Requires `npm run build:libs` first (it exercises the real binary).
describe.skipIf(!existsSync(BIN))("ztf-pds startup refuses weak or placeholder secrets", () => {
  it("rejects short service keys", () => {
    const r = run({ ZTF_SERVICE_KEYS: "short-key", ZTF_ADMIN_KEYS: `ops:admin:${GOOD}` });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("too short");
  });
  it("rejects placeholder keys copied from .env.example", () => {
    const r = run({ ZTF_SERVICE_KEYS: "change-me-service-key-min-16-chars-padding", ZTF_ADMIN_KEYS: `ops:admin:${GOOD}` });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("placeholder");
  });
  it("rejects weak admin keys and malformed admin entries; requires both key sets", () => {
    expect(run({ ZTF_SERVICE_KEYS: GOOD, ZTF_ADMIN_KEYS: "ops:admin:tooshort" }).status).toBe(1);
    expect(run({ ZTF_SERVICE_KEYS: GOOD, ZTF_ADMIN_KEYS: `ops:root:${GOOD}` }).status).toBe(1);
    expect(run({ ZTF_SERVICE_KEYS: GOOD }).status).toBe(1);
    expect(run({ ZTF_ADMIN_KEYS: `ops:admin:${GOOD}` }).status).toBe(1);
  });
});
