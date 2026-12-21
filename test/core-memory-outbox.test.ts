import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { CoreIpcClient, CoreIpcError } from "../src/core-ipc-client.js";
import { CoreSharedMemoryClient, rankMemoryForConversation, type CoreMemoryRecord } from "../src/core-memory-client.js";
import { CoreMemoryOutbox } from "../src/core-memory-outbox.js";

const record = (id: string, project: string, title: string, content: string): CoreMemoryRecord => ({ record_id: id, canonical_key: id, major_category: "note", project, title, content, tags: [], record_kind: "original", storage_format: "json", provenance: "USER_DIRECT", lifecycle: "active" });
const input = { project: "synthetic", title: "synthetic note", content: "synthetic value", provenance: "USER_DIRECT" as const };
const tick = () => new Promise((resolve) => setTimeout(resolve, 20));

describe("conversation relevance", () => {
  test("ranks English and Japanese conversation matches without unrelated or foreign records", () => {
    const records = [record("a", "p", "Release policy", "Keep Helium on hold"), record("b", "p", "猫の好み", "猫は魚が好きです"), record("c", "other", "Helium policy", "Helium release"), record("d", "p", "旅行", "京都へ行く")];
    expect(rankMemoryForConversation(records, "Could you tell me the Helium release policy please?", "p").map((r) => r.record_id)).toEqual(["a"]);
    expect(rankMemoryForConversation(records, "うちの猫の好みについて教えてください", "p").map((r) => r.record_id)).toEqual(["b"]);
    expect(rankMemoryForConversation(records, "こんにちは、お願いします", "p")).toEqual([]);
  });
});

describe("memory write ledger", () => {
  test("persists an unknown outcome and never retries it after restart or repeated submission", async () => {
    let saved: unknown;
    const storage = { get: async () => saved as any, set: async (_k: string, v: unknown) => { saved = structuredClone(v); } };
    let writes = 0;
    const client = new CoreSharedMemoryClient({ call: async () => { writes++; throw new CoreIpcError("TIMEOUT", "secret must not leak", true); } });
    const outbox = new CoreMemoryOutbox(storage);
    outbox.submit(client, input);
    await tick();
    expect(writes).toBe(1);
    expect(outbox.status()).toContain("1 outcome unknown");
    expect(JSON.stringify(saved)).not.toContain("synthetic value");
    expect(JSON.stringify(saved)).not.toContain("secret");
    const reloaded = new CoreMemoryOutbox(storage);
    reloaded.submit(client, input);
    await tick();
    expect(writes).toBe(1);
    expect(reloaded.status()).toContain("1 outcome unknown");
  });

  test("records known unsent and rejection without leaking errors", async () => {
    const store = { get: async () => undefined, set: async () => {} };
    const outbox = new CoreMemoryOutbox(store);
    const offline = new CoreSharedMemoryClient({ call: async () => { throw new CoreIpcError("NOT_CONNECTED", "private"); } });
    outbox.submit(offline, input);
    await tick();
    expect(outbox.status()).toContain("1 unsent");
    expect(outbox.status()).not.toContain("private");
  });

  test("does not send if the ledger cannot be saved", async () => {
    let calls = 0;
    const outbox = new CoreMemoryOutbox({ get: async () => undefined, set: async () => { throw new Error("private"); } });
    outbox.submit(new CoreSharedMemoryClient({ call: async () => { calls++; return {} as any; } }), input);
    await tick();
    expect(calls).toBe(0);
    expect(outbox.status()).toContain("ledger unavailable");
    expect(outbox.status()).toContain("1 unsent");
  });

  test("never replays an uncertain write after actual CORE forget and restart", async () => {
    const root = "C:\\Users\\naruk\\AppData\\Local\\Temp\\opencode\\CORE-service-0caab0ba";
    const python = "C:\\Python313\\python.exe";
    if (!existsSync(python) || !existsSync(path.join(root, "core_service", "__main__.py"))) return;
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-outbox-core-"));
    const ipc = new CoreIpcClient({ pythonExecutable: python, coreRoot: root, dbPath: path.join(tmp, "synthetic.sqlite"), timeoutMs: 10000 });
    let saved: unknown;
    const storage = { get: async () => saved as any, set: async (_k: string, v: unknown) => { saved = structuredClone(v); } };
    let calls = 0;
    try {
      await ipc.connect();
      const flaky = new CoreSharedMemoryClient({ call: async (operation, payload, options) => {
        calls++;
        await ipc.call(operation, payload, options);
        throw new CoreIpcError("TIMEOUT", "synthetic lost response", true);
      } });
      const outbox = new CoreMemoryOutbox(storage);
      outbox.submit(flaky, input);
      for (let i = 0; i < 100 && !outbox.status().includes("1 outcome unknown"); i++) await tick();
      expect(outbox.status()).toContain("1 outcome unknown");
      const normal = new CoreSharedMemoryClient(ipc);
      const found = await normal.searchMemory({ project: input.project });
      expect(found.length).toBe(1);
      expect((await normal.forgetMemory({ recordId: found[0].record_id })).forgotten).toBe(true);
      await ipc.close();
      await ipc.connect();
      const reloaded = new CoreMemoryOutbox(storage);
      reloaded.submit(flaky, input);
      await tick();
      expect(calls).toBe(1);
      expect(await normal.searchMemory({ project: input.project })).toEqual([]);
    } finally {
      await ipc.close();
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
});
