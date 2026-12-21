import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { CoreIpcClient, CoreIpcError } from "../src/core-ipc-client.js";
import { CoreSharedMemoryClient, rankMemoryForConversation, type CoreMemoryRecord } from "../src/core-memory-client.js";
import { CoreMemoryOutbox } from "../src/core-memory-outbox.js";

const key = Buffer.alloc(32, 42).toString("base64"); // synthetic test key
const record = (id: string, project: string, title: string, content: string): CoreMemoryRecord => ({ record_id: id, canonical_key: id, major_category: "note", project, title, content, tags: [], record_kind: "original", storage_format: "json", provenance: "USER_DIRECT", lifecycle: "active" });
const input = { project: "synthetic", title: "synthetic note", content: "synthetic value", provenance: "USER_DIRECT" as const };
const tick = () => new Promise((r) => setTimeout(r, 30));
async function settled(box: CoreMemoryOutbox) { await (box as any).chain; }
const root = path.resolve(import.meta.dir, "..", "..", "core-rc6-isolated");
const python = process.platform === "win32" ? "C:\\Python313\\python.exe" : "python3";

describe("conversation relevance", () => {
  test("ranks English and Japanese matches without unrelated or foreign records", () => {
    const records = [record("a", "p", "Release policy", "Keep Helium on hold"), record("b", "p", "猫の好み", "猫は魚が好きです"), record("c", "other", "Helium policy", "Helium release"), record("d", "p", "旅行", "京都へ行く")];
    expect(rankMemoryForConversation(records, "Could you tell me the Helium release policy please?", "p").map((r) => r.record_id)).toEqual(["a"]);
    expect(rankMemoryForConversation(records, "うちの猫の好みについて教えてください", "p").map((r) => r.record_id)).toEqual(["b"]);
    expect(rankMemoryForConversation(records, "こんにちは、お願いします", "p")).toEqual([]);
  });
});

describe("RC6 durable outbox", () => {
  test("fails closed without encryption key and does not expose memory", async () => {
    let saved: any; let calls = 0;
    const storage = { get: async () => undefined, set: async (_k: string, v: unknown) => { saved = v; } };
    const client = new CoreSharedMemoryClient({ call: async () => { calls++; return {} as any; } });
    const box = new CoreMemoryOutbox(storage, ""); box.submit(client, input); await settled(box);
    expect(calls).toBe(0); expect(saved).toBeUndefined(); expect(box.status()).toContain("key missing");
  });

  test("retains no-generation draft without assigning a later generation", async () => {
    let saved: any; let calls = 0;
    const storage = { get: async (k: string) => k.endsWith(".v2") ? saved : undefined, set: async (_k: string, v: unknown) => { saved = structuredClone(v); } };
    const client = new CoreSharedMemoryClient({ call: async () => { calls++; throw new Error("offline"); } });
    const box = new CoreMemoryOutbox(storage, key); box.submit(client, input); await settled(box);
    expect(box.status()).toContain("1 unsent without generation");
    expect(JSON.stringify(saved)).not.toContain(input.content);
    (box as any).client = client; await (box as any).flush(); expect(calls).toBe(0);
  });

  test("refuses to send when durable persistence fails", async () => {
    let writes = 0;
    const client = new CoreSharedMemoryClient({ handshakeInfo: { clientId: "windows_opencode", capabilities: ["memory.generation", "memory.write_status"] } as any, call: async (op, payload) => {
      if (op === "memory.generation") return { canonical_key: payload.canonical_key, generation: 0 } as any;
      writes++; return { ok: true, status: "created" } as any;
    } });
    const box = new CoreMemoryOutbox({ get: async () => undefined, set: async () => { throw new Error("private"); } }, key);
    box.submit(client, input); await settled(box);
    expect(writes).toBe(0); expect(box.status()).toContain("ledger unavailable"); expect(box.status()).not.toContain("private");
  });

  test("refuses in-memory CORE and RC5 capability sets", async () => {
    let calls = 0;
    const storage = { get: async () => undefined, set: async () => {} };
    const client = new CoreSharedMemoryClient({ outboxDurable: false, handshakeInfo: { clientId: "windows_opencode", capabilities: ["memory.generation", "memory.write_status"] } as any, call: async () => { calls++; return {} as any; } });
    const box = new CoreMemoryOutbox(storage, key); box.submit(client, input); await settled(box);
    expect(calls).toBe(0); expect(box.status()).toContain("1 unsent without generation");
    const rc5 = new CoreSharedMemoryClient({ handshakeInfo: { clientId: "windows_opencode", capabilities: ["memory.write"] } as any, call: async () => { calls++; return {} as any; } });
    const other = new CoreMemoryOutbox(storage, key); other.submit(rc5, input); await settled(other);
    expect(calls).toBe(0); expect(other.status()).toContain("1 unsent without generation");
  });

  test("keeps internal errors uncertain but records explicit invalid-parameter rejection", async () => {
    for (const [code, expected] of [["INTERNAL_ERROR", "1 outcome unknown"], ["INVALID_PARAMS", "1 rejected"]]) {
      const storage = { get: async () => undefined, set: async () => {} };
      const client = new CoreSharedMemoryClient({ handshakeInfo: { clientId: "windows_opencode", capabilities: ["memory.generation", "memory.write_status"] } as any, call: async (op, payload) => {
        if (op === "memory.generation") return { canonical_key: payload.canonical_key, generation: 0 } as any;
        throw new CoreIpcError(code, "private", false);
      } });
      const box = new CoreMemoryOutbox(storage, key); box.submit(client, input); await settled(box);
      expect(box.status()).toContain(expected);
    }
  });

  test("response loss, restart, forget, and replay do not resurrect", async () => {
    expect(existsSync(path.join(root, "core_service", "__main__.py"))).toBe(true);
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-rc6-"));
    const ipc = new CoreIpcClient({ pythonExecutable: python, coreRoot: root, dbPath: path.join(tmp, "synthetic.sqlite"), timeoutMs: 10000 });
    let saved: any; let writes = 0;
    const storage = { get: async (k: string) => k.endsWith(".v2") ? saved : undefined, set: async (_k: string, v: unknown) => { saved = structuredClone(v); } };
    try {
      await ipc.connect();
      const proxy = { get isConnected() { return ipc.isConnected; }, get handshakeInfo() { return ipc.handshakeInfo; }, get clientId() { return ipc.clientId; }, get outboxScope() { return ipc.outboxScope; }, connect: () => ipc.connect(), call: async (op: string, payload: any, options: any) => {
        const result = await ipc.call(op, payload, options);
        if (op === "memory.write") { writes++; throw new CoreIpcError("TIMEOUT", "synthetic lost response", true); }
        return result as any;
      } };
      const box = new CoreMemoryOutbox(storage, key); box.submit(new CoreSharedMemoryClient(proxy), input); await settled(box);
      expect(box.status()).toContain("1 outcome unknown"); expect(writes).toBe(1); expect(JSON.stringify(saved)).not.toContain(input.content);
      const normal = new CoreSharedMemoryClient(ipc); const found = await normal.searchMemory({ project: input.project }); expect(found).toHaveLength(1);
      // Forget through the isolated CORE service before replay.
      const forgotten = await ipc.call<any>("memory.forget", { record_id: found[0].record_id, reason: "synthetic_test" }); expect(forgotten.forgotten).toBe(true);
      await ipc.close(); await ipc.connect();
      const reloaded = new CoreMemoryOutbox(storage, key); (reloaded as any).client = new CoreSharedMemoryClient(ipc); await settled(reloaded);
      (reloaded as any).entries[0].nextAttempt = 0; await (reloaded as any).flush();
      expect(reloaded.status()).toContain("0 outcome unknown"); expect(await normal.searchMemory({ project: input.project })).toEqual([]); expect(writes).toBe(1);
      box.dispose(); reloaded.dispose();
    } finally { await ipc.close(); rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }); }
  });

  test("unknown successful request is reconciled after restart without duplicate write", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-rc6-recover-"));
    const ipc = new CoreIpcClient({ pythonExecutable: python, coreRoot: root, dbPath: path.join(tmp, "synthetic.sqlite") });
    let saved: any; let writes = 0;
    const storage = { get: async (k: string) => k.endsWith(".v2") ? saved : undefined, set: async (_k: string, v: unknown) => { saved = structuredClone(v); } };
    try {
      await ipc.connect();
      const proxy = { get isConnected() { return ipc.isConnected; }, get handshakeInfo() { return ipc.handshakeInfo; }, clientId: ipc.clientId, get outboxScope() { return ipc.outboxScope; }, connect: () => ipc.connect(), call: async (op: string, payload: any, options: any) => {
        const result = await ipc.call(op, payload, options);
        if (op === "memory.write") { writes++; throw new CoreIpcError("TIMEOUT", "synthetic", true); }
        return result as any;
      } };
      const first = new CoreMemoryOutbox(storage, key); first.submit(new CoreSharedMemoryClient(proxy), input); await settled(first);
      expect(first.status()).toContain("1 outcome unknown"); await ipc.close(); await ipc.connect();
      const resumed = new CoreMemoryOutbox(storage, key); (resumed as any).client = new CoreSharedMemoryClient(ipc); await settled(resumed);
      (resumed as any).entries[0].nextAttempt = 0; await (resumed as any).flush();
      expect(resumed.status()).toContain("0 outcome unknown"); expect(writes).toBe(1);
      expect(await new CoreSharedMemoryClient(ipc).searchMemory({ project: input.project })).toHaveLength(1);
    } finally { await ipc.close(); rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }); }
  });

  test("unsent pre-forget generation is discarded without creating a record", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-rc6-stale-"));
    const ipc = new CoreIpcClient({ pythonExecutable: python, coreRoot: root, dbPath: path.join(tmp, "synthetic.sqlite") });
    let saved: any; const storage = { get: async (k: string) => k.endsWith(".v2") ? saved : undefined, set: async (_k: string, v: unknown) => { saved = structuredClone(v); } };
    try {
      await ipc.connect();
      const normal = new CoreSharedMemoryClient(ipc);
      const initial = await normal.writeMemory(input); expect(initial.ok).toBe(true);
      const proxy = { get isConnected() { return ipc.isConnected; }, get handshakeInfo() { return ipc.handshakeInfo; }, clientId: ipc.clientId, get outboxScope() { return ipc.outboxScope; }, connect: () => ipc.connect(), call: async (op: string, payload: any, options: any) => {
        if (op === "memory.write") throw new CoreIpcError("DISCONNECTED", "synthetic before send", true);
        return await ipc.call(op, payload, options) as any;
      } };
      const first = new CoreMemoryOutbox(storage, key); first.submit(new CoreSharedMemoryClient(proxy), input); await settled(first);
      expect(first.status()).toContain("1 outcome unknown");
      expect((await normal.forgetMemory({ recordId: initial.record!.record_id })).forgotten).toBe(true);
      const retry = new CoreMemoryOutbox(storage, key); (retry as any).client = normal; await settled(retry);
      (retry as any).entries[0].nextAttempt = 0; await (retry as any).flush();
      expect(retry.status()).toContain("0 outcome unknown"); expect(await normal.searchMemory({ project: input.project })).toEqual([]);
    } finally { await ipc.close(); rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }); }
  });
});
