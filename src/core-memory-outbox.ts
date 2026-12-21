import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto";
import { computeMemoryIdempotencyKey, type CoreSharedMemoryClient, type MemoryWriteInput } from "./core-memory-client.js";
import { CoreIpcError } from "./core-ipc-client.js";

const STORAGE_KEY = "agy.coreMemory.pendingWrites.v2";
const LEGACY_KEY = "agy.coreMemory.pendingWrites.v1";
const MAX_PENDING = 128;
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const RETRY_MS = 30_000;
type Entry = { id: string; clientId: string; scope: string; operation: "memory.write"; payload: Record<string, unknown>; created: number; nextAttempt: number; state: "ready" | "unknown" | "no_generation" };
interface Storage { get<T = unknown>(key: string): Promise<T | undefined>; set(key: string, value: unknown): Promise<unknown>; }

/** AES-GCM protects payloads at rest. The 32-byte key is supplied by the operator, never stored here. */
export class CoreMemoryOutbox {
  private entries: Entry[] = [];
  private legacy = new Set<string>();
  private storageFailed = false;
  private full = false;
  private blocked = 0;
  private queued = 0;
  private conflict = 0;
  private rejected = 0;
  private expired = 0;
  private chain: Promise<void>;
  private client?: CoreSharedMemoryClient;
  private timer?: ReturnType<typeof setInterval>;
  private readonly key?: Buffer;

  constructor(private readonly storage: Storage, encodedKey = process.env.OPENCODE_CORE_OUTBOX_KEY) {
    if (encodedKey && /^[A-Za-z0-9+/]{43}=$/u.test(encodedKey)) {
      const key = Buffer.from(encodedKey, "base64");
      if (key.length === 32 && key.toString("base64") === encodedKey) this.key = key;
    }
    this.chain = this.load();
  }

  private async load(): Promise<void> {
    try {
      const old = await this.storage.get<unknown>(LEGACY_KEY);
      if (old !== undefined) {
        if (!Array.isArray(old) || old.some((x) => !x || typeof x.key !== "string")) throw new Error("invalid legacy ledger");
        this.legacy = new Set(old.map((x) => x.key));
      }
      const value = await this.storage.get<any>(STORAGE_KEY);
      if (value === undefined) return;
      if (!this.key || !value || value.v !== 2 || typeof value.data !== "string" || typeof value.iv !== "string" || typeof value.tag !== "string") throw new Error("unavailable ledger");
      const decipher = createDecipheriv("aes-256-gcm", this.key, Buffer.from(value.iv, "base64"));
      decipher.setAuthTag(Buffer.from(value.tag, "base64"));
      const decoded = JSON.parse(Buffer.concat([decipher.update(Buffer.from(value.data, "base64")), decipher.final()]).toString("utf8"));
      if (!Array.isArray(decoded.entries) || decoded.entries.length > MAX_PENDING || decoded.entries.some((e: any) => !e || typeof e.id !== "string" || typeof e.clientId !== "string" || typeof e.scope !== "string" || e.operation !== "memory.write" || !e.payload || typeof e.payload !== "object" || typeof e.created !== "number" || !["ready", "unknown", "no_generation"].includes(e.state))) throw new Error("invalid ledger");
      this.entries = decoded.entries;
      this.conflict = decoded.conflict || 0; this.rejected = decoded.rejected || 0; this.expired = decoded.expired || 0;
    } catch { this.storageFailed = true; }
  }

  private async persist(): Promise<boolean> {
    if (!this.key) { this.storageFailed = true; return false; }
    try {
      const iv = randomBytes(12), cipher = createCipheriv("aes-256-gcm", this.key, iv);
      const data = Buffer.concat([cipher.update(JSON.stringify({ entries: this.entries, conflict: this.conflict, rejected: this.rejected, expired: this.expired }), "utf8"), cipher.final()]);
      await this.storage.set(STORAGE_KEY, { v: 2, iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: data.toString("base64") });
      return true;
    } catch { this.storageFailed = true; return false; }
  }

  activate(client: CoreSharedMemoryClient): void {
    this.client = client;
    this.schedule();
    if (!this.timer) { this.timer = setInterval(() => this.schedule(), RETRY_MS); this.timer.unref?.(); }
  }

  dispose(): void { if (this.timer) clearInterval(this.timer); this.timer = undefined; this.client = undefined; }

  private schedule(): void {
    this.chain = this.chain.then(() => this.flush()).catch(() => { this.storageFailed = true; });
  }

  submit(client: CoreSharedMemoryClient, input: MemoryWriteInput): void {
    if (this.queued >= MAX_PENDING) { this.full = true; this.blocked++; return; }
    this.queued++;
    this.client = client;
    this.chain = this.chain.then(async () => {
      this.queued--;
      if (!this.key || this.storageFailed) { this.blocked++; return; }
      if (this.entries.length >= MAX_PENDING) { this.full = true; this.blocked++; return; }
      const oldId = computeMemoryIdempotencyKey({ project: input.project, majorCategory: input.majorCategory ?? "general", title: input.title, content: input.content });
      if (this.legacy.has(`pending-${createHash("sha256").update(oldId).digest("hex")}`)) { this.blocked++; return; }
      let payload: Record<string, unknown>;
      try { payload = client.prepareDurablePayload(input); } catch { this.rejected++; await this.persist(); return; }
      if (this.entries.some((e) => e.clientId === client.clientId && JSON.stringify({ ...e.payload, generation: undefined }) === JSON.stringify(payload))) return;
      const entry: Entry = { id: randomUUID(), clientId: client.clientId, scope: client.outboxScope, operation: "memory.write", payload: {}, created: Date.now(), nextAttempt: 0, state: "no_generation" };
      this.entries.push(entry);
      if (!await this.persist()) return;
      // Failure to get generation is terminal for this draft: never attach a later generation automatically.
      try { await client.ensureDurableContract(); const generation = await client.generation(String(payload.canonical_key)); entry.payload = { ...payload, generation }; entry.state = "ready"; }
      catch { /* Keep only the unsent count, never retain a generation-less body. */ }
      if (await this.persist() && entry.state === "ready") await this.flush();
    }).catch(() => { this.storageFailed = true; });
  }

  private async flush(): Promise<void> {
    const client = this.client;
    if (!client || !this.key || this.storageFailed) return;
    const now = Date.now();
    const oldLength = this.entries.length;
    this.entries = this.entries.filter((e) => now - e.created < MAX_AGE_MS);
    this.expired += oldLength - this.entries.length;
    if (oldLength !== this.entries.length && !await this.persist()) return;
    if (!this.entries.some((e) => e.state !== "no_generation" && e.clientId === client.clientId && e.scope === client.outboxScope)) return;
    try { await client.ensureDurableContract(); } catch { return; }
    for (const entry of [...this.entries]) {
      if (entry.state === "no_generation" || entry.clientId !== client.clientId || entry.scope !== client.outboxScope || (entry.nextAttempt ?? 0) > Date.now()) continue;
      try {
        entry.nextAttempt = Date.now() + RETRY_MS;
        if (!await this.persist()) return;
        if (entry.state === "unknown") {
          const status = await client.durableStatus(entry.id, entry.operation);
          if (status.status === "forgotten") { this.entries = this.entries.filter((e) => e !== entry); if (!await this.persist()) return; continue; }
          if (status.status !== "unknown") {
            if (status.ok === true) { this.entries = this.entries.filter((e) => e !== entry); if (!await this.persist()) return; continue; }
            if (status.ok === false) { if (status.status === "conflict") this.conflict++; else this.rejected++; this.entries = this.entries.filter((e) => e !== entry); if (!await this.persist()) return; continue; }
            continue;
          }
        }
        // Persist uncertainty before the request to cover process crashes and lost responses.
        entry.state = "unknown";
        if (!await this.persist()) return;
        const res = await client.durableSend(entry.payload, entry.id);
        if (res.ok === true || res.status === "forgotten" || res.status === "stale_generation") {
          this.entries = this.entries.filter((e) => e !== entry);
        } else if (res.ok === false) {
          if (res.status === "conflict") this.conflict++; else this.rejected++;
          this.entries = this.entries.filter((e) => e !== entry);
        }
        if (!await this.persist()) return;
      } catch (err) {
        // Only explicit request/auth rejection is terminal. Internal or malformed
        // responses can follow a committed write and remain outcome-unknown.
        if (err instanceof CoreIpcError && ["INVALID_PARAMS", "FORBIDDEN", "UNAUTHORIZED", "PAYLOAD_TOO_LARGE"].includes(err.code)) {
          this.rejected++; this.entries = this.entries.filter((e) => e !== entry); await this.persist();
        }
        return;
      }
    }
  }

  status(): string {
    const count = (s: Entry["state"]) => this.entries.filter((e) => e.state === s).length;
    return `CORE memory writes: ${this.queued} preparing, ${count("ready")} queued, ${count("no_generation")} unsent without generation, ${count("unknown")} outcome unknown, ${this.conflict} conflicts, ${this.rejected} rejected, ${this.expired} expired, ${this.blocked} not recorded, ${this.legacy.size} legacy unresolved${!this.key ? "; encryption key missing, writes paused" : ""}${this.storageFailed ? "; ledger unavailable, writes paused" : ""}${this.full && (this.entries.length >= MAX_PENDING || this.queued >= MAX_PENDING) ? "; ledger full, writes paused" : ""}.`;
  }
}
