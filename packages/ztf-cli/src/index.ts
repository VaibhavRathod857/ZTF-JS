import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { PdsAdminClient, ZtfError, parsePolicyDocument, probeReadiness, securityAdminRequest } from "@ztfjs/sdk/server";
import { DEFAULT_CONFIG, ENV_EXAMPLE, SAMPLE_POLICIES } from "./templates.js";

export interface CliIo {
  out: (s: string) => void;
  err: (s: string) => void;
  cwd: string;
  env: NodeJS.ProcessEnv;
}

export const EXIT = { OK: 0, FAIL: 1, USAGE: 2 } as const;

const HELP = `ztf - ZTF-JS command line

Usage: ztf <command> [options]

Commands:
  init [--force]            Create ztf.config.json, a sample policy file and .env.example
  status                    Show policy service status (needs ZTF_ADMIN_KEY)
  doctor                    Check configuration, policy file and service connectivity
  policy validate [file]    Validate a policy file (default: from ztf.config.json)
  policy list               List policies loaded in the running policy service
  audit [filters]           Show recent audit events
      --decision ALLOW|DENY  --principal <id>  --resource <name>  --risk low|medium|high
      --q <text>  --limit <n>  --json
  devices list [--user <id>] | approve <deviceId> | revoke <deviceId>
  sessions list [--user <id>] | revoke <sessionId> | revoke-user <userId>
  security status | events [--limit <n>] | reset-mfa <userId>
  help                      Show this help

Environment:
  ZTF_PDS_URL      policy service URL (or "policyServiceUrl" in ztf.config.json)
  ZTF_ADMIN_KEY    admin/auditor key for the policy service admin API

Exit codes: 0 success, 1 failure, 2 usage error.
`;

interface Parsed { positional: string[]; flags: Record<string, string | true> }

function parseArgs(argv: string[]): Parsed {
  const positional: string[] = [];
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--") && !["force", "json"].includes(key)) { flags[key] = next; i++; }
      else flags[key] = true;
    } else positional.push(a);
  }
  return { positional, flags };
}

interface Config { policyServiceUrl?: string; policyFile?: string }

async function loadConfig(io: CliIo): Promise<{ config: Config; path: string | null }> {
  const path = join(io.cwd, "ztf.config.json");
  if (!existsSync(path)) return { config: {}, path: null };
  try {
    return { config: JSON.parse(await readFile(path, "utf8")) as Config, path };
  } catch (e) {
    throw new ZtfError("ZTF_NOT_CONFIGURED", `ztf.config.json is not valid JSON: ${(e as Error).message}`, 400);
  }
}

const isLoopback = (h: string) => h === "localhost" || h === "::1" || h === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(h);

/**
 * Where may the admin key be sent?
 *  - ZTF_PDS_URL (set by the operator) is trusted, but must be https unless it is loopback
 *    (or ZTF_ALLOW_INSECURE_HTTP=1 is set).
 *  - A URL read from ./ztf.config.json is only honored for loopback targets, because a config file
 *    in a cloned/untrusted directory must not be able to redirect the admin key to another host.
 */
function pdsUrl(io: CliIo, cfg: Config): string | undefined {
  return io.env.ZTF_PDS_URL || cfg.policyServiceUrl;
}

function safeTarget(io: CliIo, cfg: Config): string {
  const fromEnv = io.env.ZTF_PDS_URL;
  const url = fromEnv || cfg.policyServiceUrl;
  if (!url) throw new ZtfError("ZTF_NOT_CONFIGURED", "No policy service URL. Set ZTF_PDS_URL or run `ztf init`.", 400);
  let u: URL;
  try { u = new URL(url); } catch { throw new ZtfError("ZTF_NOT_CONFIGURED", "The policy service URL is not a valid URL.", 400); }
  const loop = isLoopback(u.hostname);
  if (!fromEnv && !loop) {
    throw new ZtfError("ZTF_NOT_CONFIGURED", `Refusing to send the admin key to ${u.host} taken from ztf.config.json. Set ZTF_PDS_URL explicitly for non-local services.`, 400);
  }
  if (u.protocol !== "https:" && !loop && io.env.ZTF_ALLOW_INSECURE_HTTP !== "1") {
    throw new ZtfError("ZTF_NOT_CONFIGURED", `Refusing to send the admin key over plain http to ${u.host}. Use https (or set ZTF_ALLOW_INSECURE_HTTP=1 on a trusted network).`, 400);
  }
  return url;
}

function adminClient(io: CliIo, cfg: Config): PdsAdminClient {
  const url = safeTarget(io, cfg);
  const key = io.env.ZTF_ADMIN_KEY;
  if (!key) throw new ZtfError("ZTF_NOT_CONFIGURED", "ZTF_ADMIN_KEY is not set.", 400);
  return new PdsAdminClient({ policyServiceUrl: url, adminKey: key });
}

/** Strip control characters (e.g. terminal escape sequences) from values that came from the audit store. */
// eslint-disable-next-line no-control-regex
const clean = (v: string) => v.replace(/[\u0000-\u001f\u007f]/g, "?");

function table(rawRows: string[][]): string {
  const rows = rawRows.map((r) => r.map((c) => clean(c ?? "")));
  if (rows.length === 0) return "";
  const widths = rows[0]!.map((_, c) => Math.max(...rows.map((r) => (r[c] ?? "").length)));
  return rows.map((r) => r.map((cell, c) => (cell ?? "").padEnd(widths[c]!)).join("  ").trimEnd()).join("\n");
}

async function writeIfAbsent(path: string, content: string, force: boolean, io: CliIo): Promise<void> {
  const rel = path.startsWith(io.cwd) ? path.slice(io.cwd.length + 1) : path;
  if (existsSync(path) && !force) { io.out(`  skipped  ${rel} (already exists; use --force to overwrite)`); return; }
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, content, { flag: "w" });
  io.out(`  created  ${rel}`);
}

async function cmdInit(p: Parsed, io: CliIo): Promise<number> {
  const force = p.flags.force === true;
  io.out("Initializing ZTF-JS in " + io.cwd);
  await writeIfAbsent(join(io.cwd, "ztf.config.json"), JSON.stringify(DEFAULT_CONFIG, null, 2) + "\n", force, io);
  await writeIfAbsent(join(io.cwd, DEFAULT_CONFIG.policyFile), JSON.stringify({ policies: SAMPLE_POLICIES }, null, 2) + "\n", force, io);
  await writeIfAbsent(join(io.cwd, ".env.example"), ENV_EXAMPLE, force, io);
  io.out("\nNext steps:\n  1. cp .env.example .env and replace every placeholder key\n  2. start the policy service (ztf-pds) with ZTF_POLICY_FILE=" + DEFAULT_CONFIG.policyFile +
    "\n  3. mount ztf() and requireZtfAccess() in your Express app (see README)\n  4. run `ztf doctor`");
  return EXIT.OK;
}

async function cmdPolicyValidate(p: Parsed, io: CliIo): Promise<number> {
  const { config } = await loadConfig(io);
  const file = p.positional[2] ?? config.policyFile;
  if (!file) { io.err("No file given and no policyFile in ztf.config.json."); return EXIT.USAGE; }
  const path = resolve(io.cwd, file);
  let raw: string;
  try { raw = await readFile(path, "utf8"); } catch { io.err(`Cannot read ${file}`); return EXIT.FAIL; }
  let json: unknown;
  try { json = JSON.parse(raw); } catch (e) { io.err(`${file}: invalid JSON (${(e as Error).message})`); return EXIT.FAIL; }
  const r = parsePolicyDocument(json);
  if (!r.valid || !r.value) {
    io.err(`${file}: INVALID (${r.errors.length} error${r.errors.length === 1 ? "" : "s"})`);
    for (const e of r.errors) io.err(`  - ${e}`);
    return EXIT.FAIL;
  }
  const enabled = r.value.filter((x) => x.enabled).length;
  io.out(`${file}: OK - ${r.value.length} policies (${enabled} enabled, ${r.value.length - enabled} disabled)`);
  const hasAllow = r.value.some((x) => x.enabled && x.effect === "ALLOW");
  if (!hasAllow) io.out("warning: no enabled ALLOW policy; every request will be denied (default deny)");
  return EXIT.OK;
}

async function cmdPolicyList(io: CliIo): Promise<number> {
  const { config } = await loadConfig(io);
  const { policyVersion, policies } = await adminClient(io, config).listPolicies();
  io.out(`policy version: ${policyVersion}   (${policies.length} policies)\n`);
  io.out(table([
    ["ID", "EFFECT", "ENABLED", "RESOURCE", "ACTIONS", "PRIORITY"],
    ...policies.map((x) => [x.id, x.effect, x.enabled ? "yes" : "no", x.resource, x.actions.join(","), String(x.priority ?? 0)])
  ]));
  return EXIT.OK;
}

async function cmdStatus(io: CliIo): Promise<number> {
  const { config } = await loadConfig(io);
  const s = await adminClient(io, config).status();
  io.out(table([
    ["service", `${s.service} ${s.version}`],
    ["uptime", `${s.uptimeSeconds}s`],
    ["policies", `${s.enabledPolicyCount} enabled / ${s.policyCount} total (version ${s.policyVersion})`],
    ["cache", s.cache.enabled ? `redis ${s.cache.status}, ttl ${s.cache.ttlSeconds}s` : "disabled"],
    ["audit", `${s.audit.store} ${s.audit.status}, mode ${s.audit.mode}, buffered ${s.audit.buffered}`]
  ]));
  return s.audit.status === "up" ? EXIT.OK : EXIT.FAIL;
}

async function cmdAudit(p: Parsed, io: CliIo): Promise<number> {
  const { config } = await loadConfig(io);
  const f = p.flags;
  const str = (k: string) => (typeof f[k] === "string" ? (f[k] as string) : undefined);
  const limit = str("limit") ? Number(str("limit")) : 20;
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) { io.err("--limit must be 1-200"); return EXIT.USAGE; }
  const page = await adminClient(io, config).audit({
    decision: str("decision") as any, principalId: str("principal"), resource: str("resource"),
    riskLevel: str("risk") as any, q: str("q"), pageSize: limit
  });
  if (f.json === true) { io.out(JSON.stringify(page, null, 2)); return EXIT.OK; }
  if (page.items.length === 0) { io.out("No audit events match."); return EXIT.OK; }
  io.out(table([
    ["TIME", "TYPE", "PRINCIPAL", "RESOURCE:ACTION", "DECISION", "POLICY", "RISK", "CACHED"],
    ...page.items.map((e) => [
      e.timestamp.replace("T", " ").slice(0, 19), e.eventType, e.principalId ?? "-",
      e.resource ? `${e.resource}:${e.action}` : "-", e.decision ?? "-", e.policyId ?? "-", e.riskLevel ?? "-", e.cached ? "yes" : "no"
    ])
  ]));
  io.out(`\nshowing ${page.items.length} of ${page.total}`);
  return EXIT.OK;
}

async function cmdDoctor(io: CliIo): Promise<number> {
  let failures = 0;
  const ok = (m: string) => io.out(`  [ ok ] ${m}`);
  const warn = (m: string) => io.out(`  [warn] ${m}`);
  const bad = (m: string) => { failures++; io.out(`  [FAIL] ${m}`); };

  io.out("ZTF-JS doctor\n");
  const major = Number(process.versions.node.split(".")[0]);
  major >= 20 ? ok(`Node.js ${process.versions.node}`) : bad(`Node.js ${process.versions.node} (need >= 20)`);

  let cfg: Config = {};
  try {
    const l = await loadConfig(io);
    cfg = l.config;
    l.path ? ok("ztf.config.json found") : warn("no ztf.config.json (run `ztf init`)");
  } catch (e) { bad((e as Error).message); }

  if (cfg.policyFile) {
    const code = await cmdPolicyValidate({ positional: ["policy", "validate"], flags: {} }, { ...io, out: (s) => ok(s), err: (s) => bad(s.trim()) });
    void code;
  } else warn("no policyFile configured");

  const url = pdsUrl(io, cfg);
  io.env.ZTF_SERVICE_KEY ? ok("ZTF_SERVICE_KEY is set") : warn("ZTF_SERVICE_KEY is not set (needed by your app, not by the CLI)");
  io.env.ZTF_ADMIN_KEY ? ok("ZTF_ADMIN_KEY is set") : warn("ZTF_ADMIN_KEY is not set (needed for status/policy list/audit)");

  if (!url) {
    bad("no policy service URL (ZTF_PDS_URL or ztf.config.json)");
  } else {
    try {
      const r = await probeReadiness(url);
      if (r.httpStatus === 200) ok(`policy service ready at ${url}`);
      else bad(`policy service at ${url} reports NOT READY (HTTP ${r.httpStatus}): ${JSON.stringify(r.body?.checks ?? {})}`);
      if (r.body?.checks?.cache && r.body.checks.cache !== "up") warn(`decision cache is ${r.body.checks.cache} (decisions are still correct, just slower)`);
    } catch (e) { bad(`cannot reach policy service at ${url}: ${(e as Error).message}`); }
    if (io.env.ZTF_ADMIN_KEY) {
      try {
        const s = await adminClient(io, cfg).status();
        ok("admin key accepted");
        s.audit.store === "memory" ? warn("audit store is in-memory: events are lost on restart (set MONGODB_URI)") : ok(`audit store: ${s.audit.store} ${s.audit.status}`);
        s.policyCount === 0 ? warn("no policies loaded: every request will be denied") : ok(`${s.enabledPolicyCount}/${s.policyCount} policies enabled`);
      } catch (e) { bad(`admin API check failed: ${(e as Error).message}`); }
    }
  }
  io.out(failures ? `\n${failures} problem(s) found.` : "\nAll checks passed.");
  return failures ? EXIT.FAIL : EXIT.OK;
}

async function cmdSecurity(p: Parsed, io: CliIo): Promise<number> {
  const [cmd, sub, id] = p.positional;
  const { config } = await loadConfig(io);
  const url = safeTarget(io, config); // same admin-key protection as every other command
  const adminKey = io.env.ZTF_ADMIN_KEY;
  if (!adminKey) throw new ZtfError("ZTF_NOT_CONFIGURED", "ZTF_ADMIN_KEY is not set.", 400);
  const call = <T = any>(method: "GET" | "POST", path: string) => securityAdminRequest<T>({ policyServiceUrl: url, adminKey }, method, path);
  const user = typeof p.flags.user === "string" ? `?userId=${encodeURIComponent(p.flags.user)}` : "";
  const post = async (path: string) => { await call("POST", path); io.out("done"); return EXIT.OK; };
  const enc = encodeURIComponent(id ?? "");

  if (cmd === "devices" && sub === "list") {
    const { devices } = await call("GET", `/devices${user}`);
    io.out(table([["DEVICE", "USER", "NAME", "STATUS", "LAST SEEN"], ...devices.map((d: any) => [d.deviceId, d.userId, d.name, d.status, d.lastSeenAt ?? "-"])]));
    return EXIT.OK;
  }
  if (cmd === "sessions" && sub === "list") {
    const { sessions } = await call("GET", `/sessions${user}`);
    io.out(table([["SESSION", "USER", "LAST SEEN", "IP", "STATE"], ...sessions.map((s: any) => [s.sessionId, s.userId, s.lastSeenAt, s.ip ?? "-", s.revoked ? `ended: ${s.revokedReason}` : "active"])]));
    return EXIT.OK;
  }
  if (cmd === "security" && sub === "status") {
    const s = await call("GET", "/status");
    io.out(table([["store", `${s.store} ${s.storeUp ? "up" : "DOWN"}`], ["mfa", s.mfaConfigured ? "configured" : "not configured"],
      ["idle / absolute timeout", `${s.config.idleTimeoutSeconds}s / ${s.config.absoluteTimeoutSeconds}s`],
      ["max sessions", String(s.config.maxConcurrentSessions)], ["step-up from risk", s.config.stepUpAt]]));
    return s.storeUp ? EXIT.OK : EXIT.FAIL;
  }
  if (cmd === "security" && sub === "events") {
    const limit = typeof p.flags.limit === "string" ? Number(p.flags.limit) : 20;
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) { io.err("--limit must be 1-200"); return EXIT.USAGE; }
    const page = await adminClient(io, config).audit({ eventType: "security", pageSize: limit });
    io.out(table([["TIME", "EVENT", "PRINCIPAL", "IP", "DETAIL"], ...page.items.map((e) => [e.timestamp.slice(0, 19).replace("T", " "), e.reasonCode ?? "-", e.principalId ?? "-", e.sourceIp ?? "-", e.detail ?? ""])]));
    return EXIT.OK;
  }
  if (id && cmd === "devices" && (sub === "approve" || sub === "revoke")) return post(`/devices/${enc}/${sub}`);
  if (id && cmd === "sessions" && sub === "revoke") return post(`/sessions/${enc}/revoke`);
  if (id && cmd === "sessions" && sub === "revoke-user") return post(`/users/${enc}/revoke-sessions`);
  if (id && cmd === "security" && sub === "reset-mfa") return post(`/users/${enc}/reset-mfa`);
  io.err(`Usage error. Run \`ztf help\`.`);
  return EXIT.USAGE;
}

export async function run(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv);
  const [cmd, sub] = p.positional;
  try {
    switch (cmd) {
      case undefined: case "help": case "--help": io.out(HELP); return cmd === undefined ? EXIT.USAGE : EXIT.OK;
      case "init": return await cmdInit(p, io);
      case "status": return await cmdStatus(io);
      case "doctor": return await cmdDoctor(io);
      case "audit": return await cmdAudit(p, io);
      case "devices": case "sessions": case "security": return await cmdSecurity(p, io);
      case "policy":
        if (sub === "validate") return await cmdPolicyValidate(p, io);
        if (sub === "list") return await cmdPolicyList(io);
        io.err("Usage: ztf policy <validate [file]|list>"); return EXIT.USAGE;
      default: io.err(`Unknown command "${cmd}". Run \`ztf help\`.`); return EXIT.USAGE;
    }
  } catch (e) {
    if (e instanceof ZtfError) {
      io.err(`error: ${e.message}${e.status === 401 || e.status === 403 ? " (check ZTF_ADMIN_KEY and its role)" : ""}`);
    } else {
      io.err(`error: ${(e as Error).message}`);
    }
    return EXIT.FAIL;
  }
}
