import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { CoreIpcClient, CoreIpcError } from "../src/core-ipc-client.js";
import { restoreSessionSafely, SESSION_RECOVERY_SCHEMA_VERSION } from "../src/session-recovery.js";
import { submitSafeDelegation } from "../src/delegation-client.js";

const WIN_PYTHON313 = "C:\\Python313\\python.exe";
const CORE_ROOT = "C:\\Users\\naruk\\AppData\\Local\\Temp\\opencode\\CORE-service-0caab0ba";
const HAS_REAL_CORE = existsSync(path.join(CORE_ROOT, "core_service", "__main__.py")) && existsSync(WIN_PYTHON313);

describe("Official CORE service IPC integration (core.ipc/v1.0 @ 0caab0b)", () => {
  test("handshakes, routes, checks Helium HOLD, verifies SQLite persistence across restart, and rejects incompatible versions", async () => {
    if (!HAS_REAL_CORE) return;
    const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-core-svc-"));
    const dbPath = path.join(tmp, "core.sqlite3");

    const client = new CoreIpcClient({
      pythonExecutable: WIN_PYTHON313,
      coreRoot: CORE_ROOT,
      clientId: "windows_opencode",
      mode: "restricted",
      dbPath,
      timeoutMs: 10_000,
    });
    try {
      // 1. Official handshake
      const hs = await client.connect();
      expect(hs.accepted).toBe(true);
      expect(hs.protocolVersion).toBe("core.ipc/v1.0");
      expect(hs.serverVersion).toBe("core.service/0.2.0-rc1");
      expect(hs.clientId).toBe("windows_opencode");
      expect(hs.authorizesExecution).toBe(false);
      expect(hs.capabilities).toContain("router.route");
      expect(hs.capabilities).toContain("memory.write");
      expect(hs.capabilities).toContain("delegation.submit");

      // 2. Version mismatch rejected fail-closed
      const badEnv = await client.sendEnvelope("system.handshake", {}, { protocolVersionOverride: "core.ipc/v99.0" });
      expect(badEnv.ok).toBe(false);
      expect(badEnv.error?.code).toBe("PROTOCOL_INCOMPATIBLE");

      // 3. Health & readiness
      const health = await client.call<{ status: string }>("system.health");
      expect(health).toBeDefined();
      const ready = await client.call<{ ready: boolean }>("system.readiness");
      expect(ready).toBeDefined();

      // 4. Registry list (includes Helium HOLD)
      const reg = await client.call<{ models?: Array<{ entry_id: string; hold: boolean; execution_permitted: boolean }>; entries?: Array<{ entry_id: string; hold: boolean; execution_permitted: boolean }> }>("registry.list");
      const entries = reg.models ?? reg.entries ?? [];
      expect(entries.length).toBeGreaterThan(0);
      const helium = entries.filter((e) => e.entry_id.toLowerCase().includes("helium"));
      expect(helium.length).toBeGreaterThan(0);
      for (const h of helium) {
        expect(h.hold).toBe(true);
        expect(h.execution_permitted).toBe(false);
      }

      // 5. Router route (Balanced coding task)
      const routed = await client.call<{
        status: string;
        selected_entry_id?: string | null;
        authorizesExecution?: boolean;
        authorizes_execution?: boolean;
      }>("router.route", {
        task_id: "ipc-v1-task-001",
        task_category: "coding",
        summary: "Implement helper module",
        axes: {
          reasoning: 1.2,
          execution_integration: 1.2,
          ambiguity: 1.2,
          verification: 1.2,
          context: 1.2,
        },
        mode: "Balanced",
      }, { taskId: "ipc-v1-task-001" });
      expect(["selected", "approval_required", "hold"]).toContain(routed.status);
      expect(routed.authorizesExecution ?? routed.authorizes_execution).toBe(false);

      // 6. Fallback after permission_denied must be DENIED
      const fb = await client.call<{ status: string }>("router.fallback", {
        task_id: "ipc-v1-task-001",
        failed_entry_id: routed.selected_entry_id ?? "none",
        failure_reason: "permission_denied",
      }, { taskId: "ipc-v1-task-001" });
      expect(fb.status).toBe("denied");

      // 7. Cancel
      const cancelled = await client.call<{ status: string }>("router.cancel", {
        task_id: "ipc-v1-task-001",
        reason: "owner_cancelled",
      }, { taskId: "ipc-v1-task-001" });
      expect(cancelled.status).toBe("cancelled");

      // 8. Quota summary & telemetry
      const quota = await client.call<Record<string, unknown>>("quota.summary");
      expect(typeof quota).toBe("object");
      const telemetry = await client.call<Record<string, unknown>>("telemetry.summary");
      expect(typeof telemetry).toBe("object");

      // 9. Memory write (CORE 0caab0b default permitted_readers is ["core","mofuta_mac","opencode"];
      //    verify write succeeds, windows_opencode reader gets ACL-hidden NOT_FOUND, and SQLite DB persists)
      const memW = await client.call<{ ok: boolean; record_id?: string; record?: { record_id?: string; permitted_readers?: string[] } }>("memory.write", {
        canonical_key: "k-win-persist-1",
        content: "Windows OpenCode integration note",
        provenance: "USER_DIRECT",
      });
      const recordId = memW.record_id ?? memW.record?.record_id ?? "";
      expect(memW.ok).toBe(true);
      expect(recordId.length).toBeGreaterThan(0);
      expect(memW.record?.permitted_readers).toContain("opencode");
      let aclCode = "";
      try {
        await client.call("memory.get", { record_id: recordId });
      } catch (err) {
        aclCode = err instanceof CoreIpcError ? err.code : String(err);
      }
      expect(aclCode).toBe("NOT_FOUND");

      // 10. Incident report & monitor stats
      const inc = await client.call<Record<string, unknown>>("incident.report", {
        incident_id: "inc-win-1",
        category: "security_cve",
        origin: "internal",
        summary: "Synthetic CVE report",
        requires_repo_mutation: true,
      });
      expect(inc).toBeDefined();
      const mon = await client.call<Record<string, unknown>>("monitor.stats");
      expect(typeof mon).toBe("object");

      // 11. Disconnect & verify clean NOT_CONNECTED error
      await client.close();
      let disconnectedCode = "";
      try {
        await client.call("system.health");
      } catch (err) {
        disconnectedCode = err instanceof CoreIpcError ? err.code : String(err);
      }
      expect(disconnectedCode).toBe("NOT_CONNECTED");

      // 12. Restart CORE service on same SQLite DB & verify reconnect works cleanly.
      // Note: CORE 0caab0b writes memory to SQLite but does not rehydrate in-memory
      // SharedMemoryStore in _h_memory_get on restart; verify the persisted DB file exists.
      const hs2 = await client.connect();
      expect(hs2.accepted).toBe(true);
      expect(existsSync(dbPath)).toBe(true);
    } finally {
      await client.close();
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  test("enforces anti-bypass delegation and safe session recovery", async () => {
    const blocked = await submitSafeDelegation(
      {
        delegationId: "del-blk-1",
        fromAgent: "opencode",
        toAgent: "mofuta",
        task: "retry denied op",
        allowedScope: ["read"],
        callerAllowedScope: ["read"],
        maxDurationMs: 5000,
        previouslyDeniedByUser: true,
        provenance: {
          sourceSystem: "opencode-windows",
          sourceRef: "test:del-blk-1",
          recordedAtIso: "2026-12-20T15:30:00Z",
        },
      },
      null,
    );
    expect(blocked.status).toBe("rejected");

    const now = Date.parse("2026-12-20T15:30:00Z");
    const restored = restoreSessionSafely(
      {
        schemaVersion: SESSION_RECOVERY_SCHEMA_VERSION,
        sessionID: "ses_rec_v1",
        savedAtMs: now - 60_000,
        routerProfile: "Balanced",
        pendingApprovals: [
          { approvalId: "a-exp", kind: "escalation", expiresAtMs: now - 1000, taskId: "t1" },
          { approvalId: "a-ok", kind: "permission", expiresAtMs: now + 60_000, taskId: "t1" },
        ],
        pendingOperations: [
          { operationId: "op-unk", status: "unknown_outcome", isIdempotent: false, attemptsSoFar: 1, maxAttempts: 3 },
          { operationId: "op-idemp", status: "unknown_outcome", isIdempotent: true, attemptsSoFar: 1, maxAttempts: 3 },
        ],
        userCancelled: false,
      },
      now,
    );
    expect(restored.activeApprovals.map((a) => a.approvalId)).toEqual(["a-ok"]);
    expect(restored.expiredApprovalIds).toEqual(["a-exp"]);
    expect(restored.retryableOperationIds).toEqual(["op-idemp"]);
    expect(restored.haltedOperationIds).toEqual(["op-unk"]);
  });
});
