import { createHash } from "node:crypto";
import { CoreIpcError } from "./core-ipc-client.js";
import { computeMemoryIdempotencyKey, type CoreSharedMemoryClient, type MemoryWriteInput } from "./core-memory-client.js";

// Persist only opaque identifiers and states, never memory content or server errors.
const STORAGE_KEY = "agy.coreMemory.pendingWrites.v1";
const MAX_PENDING = 128;
type State = "in_flight" | "unsent" | "unknown" | "rejected";
type Entry = { key: string; state: State };
interface Storage {
  get<T = unknown>(key: string): Promise<T | undefined>;
  set(key: string, value: unknown): Promise<unknown>;
}

export class CoreMemoryOutbox {
  private entries: Entry[] = [];
  private storageFailed = false;
  private full = false;
  private queued = 0;
  private blocked = 0;
  private chain: Promise<void>;

  constructor(private readonly storage: Storage) {
    this.chain = this.load();
  }

  private async load(): Promise<void> {
    try {
      const value = await this.storage.get<unknown>(STORAGE_KEY);
      if (value === undefined) return;
      if (!Array.isArray(value) || value.length > MAX_PENDING || value.some((e) =>
        !e || typeof e !== "object" || !/^pending-[a-f0-9]{64}$/u.test(e.key) ||
        !["in_flight", "unsent", "unknown", "rejected"].includes(e.state))) throw new Error("invalid outbox");
      this.entries = value.map((e) => ({ key: e.key, state: e.state === "in_flight" ? "unknown" : e.state }));
    } catch {
      // An unreadable ledger cannot safely distinguish a new write from a retry.
      this.storageFailed = true;
    }
  }

  private async persist(): Promise<boolean> {
    try {
      await this.storage.set(STORAGE_KEY, this.entries.map((e) => ({ ...e })));
      return true;
    } catch {
      this.storageFailed = true;
      return false;
    }
  }

  /** Never retries unresolved entries. A future contract-aware reconciler can consume this ledger. */
  submit(client: CoreSharedMemoryClient, input: MemoryWriteInput): void {
    if (this.queued >= MAX_PENDING) { this.full = true; this.blocked++; return; }
    this.queued++;
    const idem = computeMemoryIdempotencyKey({ project: input.project, majorCategory: input.majorCategory ?? "general", title: input.title, content: input.content });
    const key = `pending-${createHash("sha256").update(idem).digest("hex")}`;
    this.chain = this.chain.then(async () => {
      this.queued--;
      if (this.storageFailed) { this.blocked++; return; }
      if (this.entries.some((e) => e.key === key)) return;
      if (this.entries.length >= MAX_PENDING) { this.full = true; this.blocked++; return; }
      const entry: Entry = { key, state: "in_flight" };
      this.entries.push(entry);
      // The ledger must be durable before sending: a crash may leave an uncertain result.
      if (!await this.persist()) { entry.state = "unsent"; return; }
      try {
        const outcome = await client.writeMemory(input);
        if (outcome.ok) {
          this.entries = this.entries.filter((e) => e !== entry);
          if (!await this.persist()) this.entries.push({ key, state: "unknown" });
        } else {
          entry.state = "rejected";
          await this.persist();
        }
      } catch (err) {
        entry.state = err instanceof CoreIpcError && err.code === "NOT_CONNECTED" ? "unsent" : "unknown";
        await this.persist();
      }
    }).catch(() => { this.storageFailed = true; });
  }

  status(): string {
    const count = (state: State) => this.entries.filter((e) => e.state === state).length;
    return `CORE memory writes: ${this.queued} queued, ${count("in_flight")} in flight, ${count("unsent")} unsent, ${count("unknown")} outcome unknown, ${count("rejected")} rejected, ${this.blocked} not recorded${this.storageFailed ? "; ledger unavailable, writes paused" : ""}${this.full ? "; ledger full, writes paused" : ""}. Unresolved writes are not retried automatically.`;
  }
}
