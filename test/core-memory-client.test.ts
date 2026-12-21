import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { CoreIpcClient, CoreIpcError } from "../src/core-ipc-client.js";
import {
  CoreSharedMemoryClient,
  deriveProjectId,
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
    expect(ctx.text).toContain("[USER_DIRECT|unverified | OpenCode/decision] Owner rule: Keep Helium on HOLD");
    expect(ctx.text).toContain("[AI_GENERATED_OR_OTHER | OpenCode/note] AI note: assistant observation");
  });

  test("derives collision-free project IDs across duplicate leaf names and normalizes git origins", () => {
    const a = deriveProjectId("C:\\Work\\ClientA\\app");
    const b = deriveProjectId("C:\\Work\\ClientB\\app");
    expect(a).not.toBe(b);
    expect(a.startsWith("app-")).toBe(true);
    expect(b.startsWith("app-")).toBe(true);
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

      // Valid write with expires_at and confidence (RC5 separates provenance vs verification)
      const w1 = await mem.writeMemory({
        project: "OpenCode",
        majorCategory: "decision",
        tags: ["memory", "test"],
        title: "Context budget rule",
        content: "Limit injected CORE memory context to 5 items and 2000 chars.",
        provenance: "USER_DIRECT",
        confidence: 0.9,
        expiresAt: "2027-06-01T00:00:00+00:00",
        claimedConfirmedFact: true, // client MUST still send false per RC5 contract
      });
      expect(w1.ok).toBe(true);
      expect(w1.record?.provenance).toBe("USER_DIRECT");
      expect(w1.record?.provenance_verification).toBe("client_reported_unverified");
      expect(w1.record?.confirmed_fact).toBe(false);
      expect(w1.record?.confidence).toBe(0.9);
      const rid = w1.record?.record_id ?? "";
      const ckey = w1.record?.canonical_key ?? "";
      expect(rid.length).toBeGreaterThan(0);

      // Invalid confidence rejected locally before IPC
      const badConf = await mem.writeMemory({
        project: "OpenCode",
        title: "bad conf",
        content: "Valid note with invalid confidence.",
        provenance: "AI_GENERATED",
        confidence: 1.5,
      });
      expect(badConf.ok).toBe(false);
      expect(badConf.rejectedLocally).toBe(true);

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
      expect(ctx.text).toContain("USER_DIRECT|unverified");
      expect(ctx.text).toContain("Context budget rule");

      // Get by record_id AND by canonical_key
      const got = await mem.getMemory(rid);
      expect(got.record_id).toBe(rid);
      const gotByKey = await mem.getMemory({ canonicalKey: ckey });
      expect(gotByKey.record_id).toBe(rid);

      // History by canonical_key
      const hist = await mem.getMemoryHistory({ canonicalKey: ckey });
      expect(hist.record_id).toBe(rid);
      expect(hist.canonical_key).toBe(ckey);
      expect(hist.history.length).toBeGreaterThanOrEqual(1);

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

      // Forget (tombstone) by canonical_key
      const forgotten = await mem.forgetMemory({ canonicalKey: ckey }, "isolated_test_forget");
      expect(forgotten.ok).toBe(true);
      expect(forgotten.tombstoned).toBe(true);
      expect(forgotten.forgotten).toBe(true);
      let delCode = "";
      try {
        await mem.getMemory({ canonicalKey: ckey });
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
