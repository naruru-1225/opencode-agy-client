import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { CoreIpcClient, CoreIpcError } from "../src/core-ipc-client.js";
import {
  CoreSharedMemoryClient,
  extractMemoryCandidatesFromTurn,
  formatMemoryContextBlock,
  isRecordExpired,
  MAX_MEMORY_CONTENT_CHARS,
  validateMemoryWriteContent,
  type CoreMemoryRecord,
} from "../src/core-memory-client.js";

const WIN_PYTHON313 = "C:\\Python313\\python.exe";
const CORE_ROOT = "C:\\Users\\naruk\\AppData\\Local\\Temp\\opencode\\CORE-service-0caab0ba";
const HAS_REAL_CORE = existsSync(path.join(CORE_ROOT, "core_service", "__main__.py")) && existsSync(WIN_PYTHON313);

describe("CoreSharedMemoryClient", () => {
  test("rejects secrets, empty text, oversized dumps, and large code blocks locally", () => {
    expect(validateMemoryWriteContent("   ")).toEqual({ ok: false, reason: "empty_content" });
    expect(validateMemoryWriteContent("a".repeat(MAX_MEMORY_CONTENT_CHARS + 1))).toEqual({
      ok: false,
      reason: "content_too_large",
    });
    expect(validateMemoryWriteContent("use api_key=supersecret123")).toEqual({
      ok: false,
      reason: "contains_secret",
    });
    expect(validateMemoryWriteContent("token sk-1234567890abcdefghijklmnop")).toEqual({
      ok: false,
      reason: "contains_secret",
    });
    expect(validateMemoryWriteContent("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc")).toEqual({
      ok: false,
      reason: "contains_secret",
    });
    const bigCode = ["```ts", ...Array.from({ length: 22 }, (_, i) => `const x${i} = ${i};`), "```"].join("\n");
    expect(validateMemoryWriteContent(bigCode)).toEqual({ ok: false, reason: "raw_code_dump" });
    expect(validateMemoryWriteContent("Prefer bun test --timeout 15000 on Windows.")).toEqual({ ok: true });
  });

  test("extracts only explicit concise notes and distinguishes USER_DIRECT vs AI_GENERATED", () => {
    const userNotes = extractMemoryCandidatesFromTurn({
      role: "user",
      project: "OpenCode",
      text: "Hello\n決定: Use RC-9b for Mac CORE HTTPS connection.\nremember: password=should_not_save\nbye",
    });
    expect(userNotes.length).toBe(1);
    expect(userNotes[0].provenance).toBe("USER_DIRECT");
    expect(userNotes[0].majorCategory).toBe("decision");

    const aiNotes = extractMemoryCandidatesFromTurn({
      role: "assistant",
      project: "OpenCode",
      text: "Note: Test suite passed with 502/507.",
    });
    expect(aiNotes.length).toBe(1);
    expect(aiNotes[0].provenance).toBe("AI_GENERATED");
    expect(aiNotes[0].claimedConfirmedFact).toBe(false);
  });

  test("enforces context budget, deduplicates keys, prioritizes USER_DIRECT, and skips expired/archived records", () => {
    const now = Date.parse("2026-12-21T02:00:00Z");
    const recs: CoreMemoryRecord[] = [
      {
        record_id: "1",
        canonical_key: "k-ai",
        major_category: "note",
        project: "OpenCode",
        tags: [],
        title: "AI note",
        content: "assistant observation",
        record_kind: "original",
        storage_format: "json",
        provenance: "AI_GENERATED",
        lifecycle: "active",
      },
      {
        record_id: "2",
        canonical_key: "k-user",
        major_category: "decision",
        project: "OpenCode",
        tags: ["decision"],
        title: "Owner rule",
        content: "Keep Helium on HOLD",
        record_kind: "original",
        storage_format: "json",
        provenance: "USER_DIRECT",
        confirmed_fact: true,
        lifecycle: "active",
      },
      {
        record_id: "3",
        canonical_key: "k-user",
        major_category: "decision",
        project: "OpenCode",
        tags: [],
        title: "Owner rule dup",
        content: "Duplicate key should be skipped",
        record_kind: "original",
        storage_format: "json",
        provenance: "USER_DIRECT",
        lifecycle: "active",
      },
      {
        record_id: "4",
        canonical_key: "k-exp",
        major_category: "note",
        project: "OpenCode",
        tags: [],
        title: "Expired",
        content: "old fact",
        record_kind: "original",
        storage_format: "json",
        provenance: "USER_DIRECT",
        lifecycle: "active",
        expires_at: "2026-12-20T00:00:00Z",
      },
      {
        record_id: "5",
        canonical_key: "k-arch",
        major_category: "note",
        project: "OpenCode",
        tags: [],
        title: "Archived",
        content: "archived fact",
        record_kind: "original",
        storage_format: "json",
        provenance: "USER_DIRECT",
        lifecycle: "archived",
      },
    ];
    expect(isRecordExpired(recs[3], now)).toBe(true);
    const ctx = formatMemoryContextBlock(recs, { nowMs: now, maxItems: 5, maxChars: 2000 });
    expect(ctx.degraded).toBe(false);
    expect(ctx.skippedExpired).toBe(1);
    expect(ctx.records.length).toBe(2);
    expect(ctx.records[0].record_id).toBe("2");
    expect(ctx.records[1].record_id).toBe("1");
    expect(ctx.text).toContain("[USER_DIRECT | OpenCode/decision] Owner rule: Keep Helium on HOLD");
    expect(ctx.text).toContain("[AI_GENERATED_OR_OTHER | OpenCode/note] AI note: assistant observation");
  });

  test("degrades gracefully on CORE outage and never throws from fetchContextForTask", async () => {
    const broken = new CoreSharedMemoryClient({
      call: async () => {
        throw new CoreIpcError("DISCONNECTED", "CORE unreachable");
      },
    });
    const ctx = await broken.fetchContextForTask({ project: "OpenCode", query: "helium" });
    expect(ctx.degraded).toBe(true);
    expect(ctx.text).toBe("");
    expect(ctx.records.length).toBe(0);
    expect(ctx.errorCode).toBe("DISCONNECTED");
  });

  test("enforces write/search/get/propose_update/dedup/delete lifecycle against real core_service", async () => {
    if (!HAS_REAL_CORE) return;
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-core-mem-"));
    const dbPath = path.join(tmp, "core.sqlite3");
    const ipc = new CoreIpcClient({
      pythonExecutable: WIN_PYTHON313,
      coreRoot: CORE_ROOT,
      clientId: "windows_opencode",
      mode: "restricted",
      dbPath,
      timeoutMs: 10_000,
    });
    try {
      await ipc.connect();
      const mem = new CoreSharedMemoryClient(ipc);

      // Secret rejected locally before IPC
      const secRes = await mem.writeMemory({
        project: "OpenCode",
        title: "bad",
        content: "api_key=abcdef123456",
        provenance: "USER_DIRECT",
      });
      expect(secRes.ok).toBe(false);
      expect(secRes.rejectedLocally).toBe(true);

      // Valid write
      const w1 = await mem.writeMemory({
        project: "OpenCode",
        majorCategory: "decision",
        tags: ["memory", "test"],
        title: "Context budget rule",
        content: "Limit injected CORE memory context to 5 items and 2000 chars.",
        provenance: "USER_DIRECT",
        claimedConfirmedFact: true,
      });
      expect(w1.ok).toBe(true);
      const rid = w1.record?.record_id ?? "";
      expect(rid.length).toBeGreaterThan(0);

      // Duplicate write deduplicated locally
      const wDup = await mem.writeMemory({
        project: "OpenCode",
        majorCategory: "decision",
        tags: ["memory", "test"],
        title: "Context budget rule",
        content: "Limit injected CORE memory context to 5 items and 2000 chars.",
        provenance: "USER_DIRECT",
      });
      expect(wDup.ok).toBe(true);
      expect(wDup.status).toBe("deduplicated_local");

      // Search & context block
      const ctx = await mem.fetchContextForTask({ project: "OpenCode", query: "budget" });
      expect(ctx.degraded).toBe(false);
      expect(ctx.records.length).toBe(1);
      expect(ctx.text).toContain("Context budget rule");

      // Get by ID
      const got = await mem.getMemory(rid);
      expect(got.record_id).toBe(rid);

      // Propose update as AI_GENERATED (never marked USER_DIRECT)
      const prop = await mem.proposeMemoryUpdate({
        project: "OpenCode",
        majorCategory: "note",
        title: "AI follow-up",
        content: "Suggested keeping budget configurable later.",
        provenance: "AI_GENERATED",
        parentId: rid,
      });
      expect(prop.ok).toBe(true);
      expect(prop.record?.provenance).toBe("AI_GENERATED");

      // Delete (tombstone)
      const del = await mem.deleteMemory(rid, "isolated_test_cleanup");
      expect(del.ok).toBe(true);
      let delCode = "";
      try {
        await mem.getMemory(rid);
      } catch (err) {
        delCode = err instanceof CoreIpcError ? err.code : String(err);
      }
      expect(delCode).toBe("NOT_FOUND");
    } finally {
      await ipc.close();
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
});
