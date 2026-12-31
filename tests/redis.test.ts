import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import request from "supertest";
import * as mw from "@ztfjs/express-mw";
import { RedisDecisionCache } from "@ztfjs/policy-service";
import { SERVICE_KEY, buildApp, pol, startPds, user } from "./helpers.js";

const freePort = () => new Promise<number>((res) => { const s = createServer().listen(0, () => { const p = (s.address() as any).port; s.close(() => res(p)); }); });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let port: number;
let proc: ChildProcess | undefined;
const startRedis = async () => {
  proc = spawn("redis-server", ["--port", String(port), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
  await sleep(400);
};
const stopRedis = async () => { proc?.kill("SIGKILL"); proc = undefined; await sleep(300); };

beforeAll(async () => { port = await freePort(); await startRedis(); });
afterAll(async () => { await stopRedis(); });

describe("RedisDecisionCache with a real Redis", () => {
  it("caches, invalidates on policy change, and degrades safely during an outage", async () => {
    const cache = new RedisDecisionCache(`redis://127.0.0.1:${port}`, 30);
    await sleep(400);
    const pds = await startPds({ cache, policies: [pol({ id: "orders-read", conditions: { roles: ["customer"] } })] });
    const app = buildApp(mw, { policyServiceUrl: pds.url, serviceApiKey: SERVICE_KEY });
    const h = user("c1", ["customer"]);
    const cachedFlags = () => pds.auditStore.events.filter((e) => e.eventType === "decision").map((e) => e.cached);

    await request(app).get("/orders").set("x-test-user", h).expect(200);
    await request(app).get("/orders").set("x-test-user", h).expect(200);
    expect(cachedFlags()).toEqual([false, true]);
    expect(cache.status().status).toBe("up");

    // policy change: stale ALLOW must be unreachable
    await pds.store.setEnabled("orders-read", false);
    await request(app).get("/orders").set("x-test-user", h).expect(403);
    expect(cachedFlags().at(-1)).toBe(false);

    // Redis outage: still correct decisions, no errors, no bypass
    await pds.store.setEnabled("orders-read", true);
    await stopRedis();
    await request(app).get("/orders").set("x-test-user", h).expect(200);
    await request(app).get("/orders").set("x-test-user", user("g1", ["guest"])).expect(403);
    expect(cache.status().status).toBe("down");
    expect(cachedFlags().slice(-2)).toEqual([false, false]);

    // recovery
    await startRedis();
    await sleep(2500);
    await request(app).get("/orders").set("x-test-user", h).expect(200);
    await request(app).get("/orders").set("x-test-user", h).expect(200);
    expect(cachedFlags().at(-1)).toBe(true);

    await pds.close();
    await cache.close();
  }, 30000);

  it("ignores corrupted cache entries instead of trusting them", async () => {
    const { Redis } = await import("ioredis");
    const raw = new Redis(`redis://127.0.0.1:${port}`);
    const cache = new RedisDecisionCache(`redis://127.0.0.1:${port}`, 30);
    await sleep(300);
    await raw.set("k1", JSON.stringify({ decision: "ALLOW" })); // malformed: missing fields
    await raw.set("k2", "not json");
    expect(await cache.get("k1")).toBeUndefined();
    expect(await cache.get("k2")).toBeUndefined();
    await cache.close(); raw.disconnect();
  });
});
