import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { Policy } from "@ztfjs/sdk";
import { PolicyValidationError, ZtfError, parsePolicyDocument, validatePolicy } from "@ztfjs/sdk";
import { canonicalJson, sha256Hex } from "./canonical.js";
import type { Logger } from "./logger.js";
import { silentLogger } from "./logger.js";

export interface PolicyStore {
  list(): Policy[];
  get(id: string): Policy | undefined;
  /**
   * Content hash of all policies. It is part of every decision-cache key, so any
   * policy change makes previously cached decisions unreachable immediately.
   */
  version(): string;
  create(policy: unknown): Promise<Policy>;
  update(id: string, policy: unknown): Promise<Policy>;
  setEnabled(id: string, enabled: boolean): Promise<Policy>;
  remove(id: string): Promise<void>;
  describe(): string;
}

function computeVersion(policies: Iterable<Policy>): string {
  const sorted = [...policies].sort((a, b) => (a.id < b.id ? -1 : 1));
  return sha256Hex(canonicalJson(sorted)).slice(0, 16);
}

/**
 * In-memory policy state with serialized, rollback-safe mutations.
 * Subclasses decide where state is persisted.
 */
export class MemoryPolicyStore implements PolicyStore {
  protected policies = new Map<string, Policy>();
  private currentVersion: string;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(initial: Policy[] = []) {
    for (const p of initial) this.policies.set(p.id, p);
    this.currentVersion = computeVersion(this.policies.values());
  }

  describe(): string { return "memory"; }
  list(): Policy[] { return [...this.policies.values()].sort((a, b) => (a.id < b.id ? -1 : 1)); }
  get(id: string): Policy | undefined { return this.policies.get(id); }
  version(): string { return this.currentVersion; }

  /** Override to persist. Throwing aborts the mutation (state is rolled back). */
  protected async persist(_policies: Policy[]): Promise<void> {}

  private mutate<T>(fn: (draft: Map<string, Policy>) => T): Promise<T> {
    const run = async () => {
      const draft = new Map(this.policies);
      const result = fn(draft);
      await this.persist([...draft.values()].sort((a, b) => (a.id < b.id ? -1 : 1)));
      this.policies = draft;
      this.currentVersion = computeVersion(draft.values());
      return result;
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => undefined);
    return next;
  }

  private parse(input: unknown): Policy {
    const r = validatePolicy(input);
    if (!r.valid || !r.value) throw new PolicyValidationError("Policy failed validation", r.errors);
    return r.value;
  }

  async create(input: unknown): Promise<Policy> {
    const policy = this.parse(input);
    return this.mutate((draft) => {
      if (draft.has(policy.id)) throw new ZtfError("ZTF_POLICY_CONFLICT", `Policy "${policy.id}" already exists`, 409);
      draft.set(policy.id, policy);
      return policy;
    });
  }

  async update(id: string, input: unknown): Promise<Policy> {
    const policy = this.parse(input);
    if (policy.id !== id) {
      throw new PolicyValidationError("Policy id in the body must match the id in the URL", [
        "id: does not match URL"
      ]);
    }
    return this.mutate((draft) => {
      if (!draft.has(id)) throw new ZtfError("ZTF_POLICY_NOT_FOUND", `Policy "${id}" not found`, 404);
      draft.set(id, policy);
      return policy;
    });
  }

  async setEnabled(id: string, enabled: boolean): Promise<Policy> {
    if (typeof enabled !== "boolean") {
      throw new PolicyValidationError("enabled must be a boolean", ["enabled: must be a boolean"]);
    }
    return this.mutate((draft) => {
      const existing = draft.get(id);
      if (!existing) throw new ZtfError("ZTF_POLICY_NOT_FOUND", `Policy "${id}" not found`, 404);
      const updated = { ...existing, enabled };
      draft.set(id, updated);
      return updated;
    });
  }

  async remove(id: string): Promise<void> {
    return this.mutate((draft) => {
      if (!draft.delete(id)) throw new ZtfError("ZTF_POLICY_NOT_FOUND", `Policy "${id}" not found`, 404);
    });
  }
}

/** Policies persisted to a JSON file ({ "policies": [...] }), written atomically. */
export class FilePolicyStore extends MemoryPolicyStore {
  private constructor(private readonly path: string, initial: Policy[]) {
    super(initial);
  }

  /**
   * Loads and validates the file. An invalid file is a startup error: the service
   * refuses to run with a policy set it cannot trust. A missing file means an
   * empty policy set, which is default-deny for every request.
   */
  static async open(path: string, logger: Logger = silentLogger): Promise<FilePolicyStore> {
    let raw: string | undefined;
    try {
      raw = await readFile(path, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    if (raw === undefined) {
      logger.warn("policy file not found; starting with no policies (everything is denied)", { path });
      return new FilePolicyStore(path, []);
    }
    let json: unknown;
    try {
      json = JSON.parse(raw);
    } catch (err) {
      throw new PolicyValidationError(`${path}: invalid JSON (${(err as Error).message})`);
    }
    const parsed = parsePolicyDocument(json);
    if (!parsed.valid || !parsed.value) {
      throw new PolicyValidationError(`${path}: policy file is invalid`, parsed.errors);
    }
    return new FilePolicyStore(path, parsed.value);
  }

  override describe(): string { return `file:${this.path}`; }

  protected override async persist(policies: Policy[]): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify({ policies }, null, 2) + "\n", { mode: 0o600 });
    await rename(tmp, this.path);
  }
}
