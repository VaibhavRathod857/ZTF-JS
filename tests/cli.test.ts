import { mkdtemp, readFile, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import request from "supertest";
import * as mw from "@ztfjs/express-mw";
import { run } from "../packages/ztf-cli/src/index.js";
import { ADMIN_KEY, AUDITOR_KEY, SERVICE_KEY, buildApp, pol, startPds, user } from "./helpers.js";
import type { Pds } from "./helpers.js";

let pds: Pds;
let dir: string;

async function cli(args: string[], env: Record<string, string> = {}, cwd = dir) {
  const out: string[] = [], err: string[] = [];
  const code = await run(args, { out: (s) => out.push(s), err: (s) => err.push(s), cwd, env: env as any });
  return { code, out: out.join("\n"), err: err.join("\n"), all: out.join("\n") + err.join("\n") };
}

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "ztf-cli-"));
  pds = await startPds({ policies: [pol({ id: "orders-read", conditions: { roles: ["customer"] } })] });
  const app = buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY });
  await request(app).get("/orders").set("x-test-user", user("c1", ["customer"]));
  await request(app).get("/orders").set("x-test-user", user("g1", ["guest"]));
});
afterAll(async () => { await pds.close(); });

describe("ztf init", () => {
  it("creates config, sample policies and .env.example, and the sample policies are valid", async () => {
    const r = await cli(["init"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("created  ztf.config.json");
    expect((await cli(["policy", "validate"])).code).toBe(0);
    const doc = JSON.parse(await readFile(join(dir, "policies/policies.json"), "utf8"));
    expect(doc.policies.map((p: any) => p.id)).toEqual(expect.arrayContaining(["customer-read-own-orders", "employee-read-orders", "manager-manage-orders", "admin-full-access"]));
    expect(await readFile(join(dir, ".env.example"), "utf8")).toContain("change-me");
  });
  it("does not overwrite existing files unless --force", async () => {
    await writeFile(join(dir, "ztf.config.json"), '{"policyServiceUrl":"http://mine"}');
    const r = await cli(["init"]);
    expect(r.out).toContain("skipped  ztf.config.json");
    expect(await readFile(join(dir, "ztf.config.json"), "utf8")).toContain("http://mine");
    await cli(["init", "--force"]);
    expect(await readFile(join(dir, "ztf.config.json"), "utf8")).toContain("localhost:4000");
  });
});

describe("ztf policy validate", () => {
  it("exit 1 with specific errors for an invalid file; 1 for bad JSON; 1 for missing file; 2 for usage", async () => {
    await mkdir(join(dir, "bad"), { recursive: true });
    await writeFile(join(dir, "bad/p.json"), JSON.stringify({ policies: [{ id: "x", effect: "MAYBE", name: "n", enabled: true, resource: "r", actions: ["a"], role: "admin" }] }));
    const r = await cli(["policy", "validate", "bad/p.json"]);
    expect(r.code).toBe(1);
    expect(r.err).toContain('effect must be "ALLOW" or "DENY"');
    expect(r.err).toContain("role: unknown field");
    await writeFile(join(dir, "bad/j.json"), "{nope");
    expect((await cli(["policy", "validate", "bad/j.json"])).code).toBe(1);
    expect((await cli(["policy", "validate", "missing.json"])).code).toBe(1);
    expect((await cli(["policy"])).code).toBe(2);
    expect((await cli(["bogus"])).code).toBe(2);
    expect((await cli([])).code).toBe(2);
  });
  it("warns when no ALLOW policy is enabled", async () => {
    await writeFile(join(dir, "bad/deny.json"), JSON.stringify([{ id: "d", name: "d", enabled: true, effect: "DENY", resource: "*", actions: ["*"] }]));
    const r = await cli(["policy", "validate", "bad/deny.json"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("default deny");
  });
});

describe("admin key is only sent to safe targets", () => {
  it("refuses a non-loopback URL that comes from ztf.config.json (no request is made)", async () => {
    const http = await import("node:http");
    let hits = 0;
    const evil = http.createServer((_q, r) => { hits++; r.end("{}"); });
    await new Promise<void>((r) => evil.listen(0, "0.0.0.0", () => r()));
    const port = (evil.address() as any).port;
    const d2 = await mkdtemp(join(tmpdir(), "ztf-cli-evil-"));
    await writeFile(join(d2, "ztf.config.json"), JSON.stringify({ policyServiceUrl: `http://localhost.evil.test:${port}` }));
    const r = await cli(["status"], { ZTF_ADMIN_KEY: "super-secret-admin-key-1234567890abcd" }, d2);
    expect(r.code).toBe(1);
    expect(r.err).toContain("Refusing to send the admin key");
    expect(hits).toBe(0);
    expect(r.all).not.toContain("super-secret");
    evil.close();
  });
  it("refuses plain http to a non-loopback host from ZTF_PDS_URL unless explicitly allowed", async () => {
    const r = await cli(["status"], { ZTF_PDS_URL: "http://pds.internal.example:4000", ZTF_ADMIN_KEY: ADMIN_KEY });
    expect(r.code).toBe(1);
    expect(r.err).toContain("plain http");
  });
  it("strips terminal escape sequences from audit values before printing", async () => {
    pds.auditStore.events.push({
      requestId: "req-esc00001", timestamp: new Date().toISOString(), eventType: "auth_failure", principalId: "\u001b[2Jevil\nline",
      resource: null, action: null, decision: null, policyId: null, reasonCode: "X", riskLevel: null, riskScore: null, cached: false
    });
    const r = await cli(["audit", "--limit", "50"], { ZTF_PDS_URL: pds.url, ZTF_ADMIN_KEY: ADMIN_KEY });
    expect(r.out).not.toContain("\u001b");
    expect(r.out).toContain("?[2Jevil?line");
    pds.auditStore.events.pop();
  });
});

describe("admin commands against a live policy service", () => {
  const env = () => ({ ZTF_PDS_URL: pds.url, ZTF_ADMIN_KEY: ADMIN_KEY });
  it("status, policy list and audit work", async () => {
    expect((await cli(["status"], env())).out).toContain("1 enabled / 1 total");
    expect((await cli(["policy", "list"], env())).out).toContain("orders-read");
    const a = await cli(["audit", "--decision", "DENY"], env());
    expect(a.out).toContain("g1");
    expect(a.out).not.toContain("c1");
    const j = JSON.parse((await cli(["audit", "--json"], env())).out);
    expect(j.total).toBe(2);
    expect((await cli(["audit", "--limit", "9999"], env())).code).toBe(2);
  });
  it("read-only auditor key works for reads", async () => {
    expect((await cli(["policy", "list"], { ZTF_PDS_URL: pds.url, ZTF_ADMIN_KEY: AUDITOR_KEY })).code).toBe(0);
  });
  it("fails clearly, and never prints the key, on bad credentials or missing config", async () => {
    const bad = await cli(["status"], { ZTF_PDS_URL: pds.url, ZTF_ADMIN_KEY: "wrong-key-ABCDEFGHIJKL" });
    expect(bad.code).toBe(1);
    expect(bad.err).toContain("check ZTF_ADMIN_KEY");
    expect(bad.all).not.toContain("wrong-key-ABCDEFGHIJKL");
    const none = await cli(["status"], { ZTF_PDS_URL: pds.url });
    expect(none).toMatchObject({ code: 1 });
    expect(none.err).toContain("ZTF_ADMIN_KEY is not set");
    const down = await cli(["policy", "list"], { ZTF_PDS_URL: "http://127.0.0.1:1", ZTF_ADMIN_KEY: ADMIN_KEY });
    expect(down.code).toBe(1);
  });
  it("doctor passes against a healthy setup and never prints secrets", async () => {
    const r = await cli(["doctor"], { ...env(), ZTF_SERVICE_KEY: SERVICE_KEY });
    expect(r.out).toContain("policy service ready");
    expect(r.out).toContain("admin key accepted");
    expect(r.all).not.toContain(ADMIN_KEY);
    expect(r.all).not.toContain(SERVICE_KEY);
    expect(r.code).toBe(0);
  });
  it("doctor exits 1 and explains when the service is unreachable", async () => {
    const r = await cli(["doctor"], { ZTF_PDS_URL: "http://127.0.0.1:1", ZTF_ADMIN_KEY: ADMIN_KEY });
    expect(r.code).toBe(1);
    expect(r.out).toContain("cannot reach policy service");
  });
  it("doctor flags an audit store that is not ready", async () => {
    const p2 = await startPds({ auditMode: "required" });
    p2.auditStore.failWrites = true;
    const r = await cli(["doctor"], { ZTF_PDS_URL: p2.url, ZTF_ADMIN_KEY: ADMIN_KEY });
    expect(r.code).toBe(1);
    expect(r.out).toContain("NOT READY");
    await p2.close();
  });
});
