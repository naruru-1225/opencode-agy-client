import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import path from "node:path";
import { CoreIpcClient, CoreIpcError } from "../src/core-ipc-client.js";
import { createCoreIpcDelegationPort, submitSafeDelegation } from "../src/delegation-client.js";
import { restoreSessionSafely, SESSION_RECOVERY_SCHEMA_VERSION } from "../src/session-recovery.js";

const WIN_PYTHON313 = "C:\\Python313\\python.exe";
const CORE_ROOT = "C:\\Users\\naruk\\AppData\\Local\\Temp\\opencode\\CORE-router-ref-aa6069f0";
const HAS_REAL_CORE = existsSync(path.join(CORE_ROOT, "core_router", "service.py")) && existsSync(WIN_PYTHON313);

describe("CORE real subprocess IPC integration (aa6069f)", () => {
  test("handshakes, routes, checks Helium HOLD, handles fallback/cancel, memory, delegation, telemetry, and version mismatch", async () => {
    if (!HAS_REAL_CORE) return;
    const client = new CoreIpcClient({
      pythonExecutable: WIN_PYTHON313,
      coreRoot: CORE_ROOT,
      clientId: "windows_opencode",
      timeoutMs: 10_000,
    });
    try {
      // 1. Handshake
      const hs = await client.connect();
      expect(hs.protocolVersion).toBe("core.ipc.v1");
      expect(hs.routerSchemaVersion).toBe("core.router.contract/v1.0");
      expect(hs.clientId).toBe("windows_opencode");
      expect(hs.authorizesExecution).toBe(false);
      expect(hs.capabilities.router).toBe(true);
      expect(hs.capabilities.memory).toBe(true);
      expect(hs.capabilities.delegation).toBe(true);
      expect(hs.capabilities.incident).toBe(true);

      // 2. Version mismatch rejected fail-closed
      let mismatchCode = "";
      try {
        await client.callRaw("handshake", { clientId: "windows_opencode" }, undefined, "core.ipc.v999");
      } catch (err) {
        mismatchCode = err instanceof CoreIpcError ? err.code : String(err);
      }
      expect(mismatchCode).toBe("VERSION_MISMATCH");

      // 3. List models (includes Helium HOLD + Hydrogen manual-only)
      const list = await client.call<{ models: Array<{ entry_id: string; hold: boolean; execution_permitted: boolean }> }>(
        "router.list_models",
      );
      expect(list.models.length).toBeGreaterThan(0);
      const helium = list.models.filter((m) => m.entry_id.toLowerCase().includes("helium"));
      expect(helium.length).toBeGreaterThan(0);
      for (const h of helium) {
        expect(h.hold).toBe(true);
        expect(h.execution_permitted).toBe(false);
      }

      // 4. Route a normal Balanced coding task
      const routed = await client.call<{
        status: string;
        selected_entry_id: string | null;
        authorizes_execution: boolean;
      }>("router.route", {
        taskId: "ipc-task-001",
        clientId: "windows_opencode",
        taskCategory: "coding",
        summary: "Implement helper function",
        mode: "Balanced",
        axes: {
          reasoning: 1.6,
          execution_integration: 1.6,
          ambiguity: 1.2,
          verification: 1.2,
          context: 1.2,
        },
      });
      expect(["selected", "approval_required", "hold"]).toContain(routed.status);
      expect(routed.authorizes_execution).toBe(false);

      // 5. Fallback after permission_denied must be DENIED (never bypass)
      const fb = await client.call<{ status: string }>("router.request_fallback", {
        taskId: "ipc-task-001",
        failedEntryId: routed.selected_entry_id ?? "none",
        failureReason: "permission_denied",
      });
      expect(fb.status).toBe("denied");

      // 6. Cancel task
      const cancelled = await client.call<{ status: string }>("router.cancel", {
        taskId: "ipc-task-001",
        reason: "owner_cancelled",
      });
      expect(cancelled.status).toBe("cancelled");

      // 7. Quota summary & telemetry
      const quota = await client.call<Record<string, unknown>>("router.get_quota_summary");
      expect(typeof quota).toBe("object");
      const telemetry = await client.call<{ requests_total: number }>("router.get_telemetry");
      expect(telemetry.requests_total).toBeGreaterThanOrEqual(1);

      // 8. Memory note & context (provenance-tagged, AI != direct owner speech)
      const memRec = await client.call<{ accepted: boolean; refId: string }>("memory.record_note", {
        projectId: "proj-iso-1",
        text: "synthetic project note",
        isDirectOwnerSpeech: true,
        provenance: {
          sourceSystem: "opencode-windows",
          sourceRef: "test:ipc-1",
          recordedAtIso: "2026-12-20T09:30:00Z",
        },
      });
      expect(memRec.accepted).toBe(true);
      const memCtx = await client.call<{ notes: Array<{ isDirectOwnerSpeech: boolean }> }>("memory.get_context", {
        projectId: "proj-iso-1",
      });
      expect(memCtx.notes.length).toBe(1);
      expect(memCtx.notes[0].isDirectOwnerSpeech).toBe(false);

      // 9. Safe delegation anti-bypass (blocks user-denied & scope escalation)
      const dPort = createCoreIpcDelegationPort(client);
      const blockedDenied = await submitSafeDelegation(
        {
          delegationId: "del-1",
          fromAgent: "opencode",
          toAgent: "mofuta",
          task: "retry denied op",
          allowedScope: ["read"],
          callerAllowedScope: ["read"],
          maxDurationMs: 5000,
          previouslyDeniedByUser: true,
          provenance: {
            sourceSystem: "opencode-windows",
            sourceRef: "test:del-1",
            recordedAtIso: "2026-12-20T09:30:00Z",
          },
        },
        dPort,
      );
      expect(blockedDenied.status).toBe("rejected");

      const blockedScope = await submitSafeDelegation(
        {
          delegationId: "del-2",
          fromAgent: "opencode",
          toAgent: "mofuta",
          task: "escalate scope",
          allowedScope: ["read", "write"],
          callerAllowedScope: ["read"],
          maxDurationMs: 5000,
          previouslyDeniedByUser: false,
          provenance: {
            sourceSystem: "opencode-windows",
            sourceRef: "test:del-2",
            recordedAtIso: "2026-12-20T09:30:00Z",
          },
        },
        dPort,
      );
      expect(blockedScope.status).toBe("rejected");

      const okDel = await submitSafeDelegation(
        {
          delegationId: "del-3",
          fromAgent: "opencode",
          toAgent: "mofuta",
          task: "benign synthetic summary",
          allowedScope: ["read"],
          callerAllowedScope: ["read", "search"],
          maxDurationMs: 5000,
          previouslyDeniedByUser: false,
          provenance: {
            sourceSystem: "opencode-windows",
            sourceRef: "test:del-3",
            recordedAtIso: "2026-12-20T09:30:00Z",
          },
        },
        dPort,
      );
      expect(okDel.status).toBe("completed");

      // 10. Incident report & monitor heartbeat
      const inc = await client.call<{ accepted: boolean }>("incident.report", { code: "syn_test" });
      expect(inc.accepted).toBe(true);
      const hb = await client.call<{ alive: boolean }>("monitor.heartbeat", { ts: Date.now() });
      expect(hb.alive).toBe(true);
    } finally {
      await client.close();
    }

    // 11. Reconnect after close works cleanly
    const hs2 = await client.connect();
    expect(hs2.protocolVersion).toBe("core.ipc.v1");
    await client.close();
  });

  test("restores session safely without resurrecting expired approvals or retrying unknown-outcome ops", () => {
    const now = Date.parse("2026-12-20T09:30:00Z");
    const restored = restoreSessionSafely(
      {
        schemaVersion: SESSION_RECOVERY_SCHEMA_VERSION,
        sessionID: "ses_syn_rec_1",
        savedAtMs: now - 60_000,
        routerProfile: "Balanced",
        pendingApprovals: [
          { approvalId: "a-expired", kind: "escalation", expiresAtMs: now - 1000, taskId: "t1" },
          { approvalId: "a-valid", kind: "permission", expiresAtMs: now + 60_000, taskId: "t1" },
        ],
        pendingOperations: [
          { operationId: "op-unknown", status: "unknown_outcome", isIdempotent: false, attemptsSoFar: 1, maxAttempts: 3 },
          { operationId: "op-idemp", status: "unknown_outcome", isIdempotent: true, attemptsSoFar: 1, maxAttempts: 3 },
          { operationId: "op-noeffect", status: "failed_no_effect", isIdempotent: false, attemptsSoFar: 1, maxAttempts: 3 },
        ],
        userCancelled: false,
      },
      now,
    );
    expect(restored.activeApprovals.map((a) => a.approvalId)).toEqual(["a-valid"]);
    expect(restored.expiredApprovalIds).toEqual(["a-expired"]);
    expect(restored.retryableOperationIds).toEqual(["op-idemp", "op-noeffect"]);
    expect(restored.haltedOperationIds).toEqual(["op-unknown"]);
  });
});
