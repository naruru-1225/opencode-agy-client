import { describe, expect, test } from "bun:test";
import {
  aggregateSystemHealth,
  canSafelyRetryOperation,
  classifyFault,
} from "../src/runtime-health.js";

describe("Runtime health monitoring and recovery guards", () => {
  test("classifies faults accurately", () => {
    expect(classifyFault(new Error("ECONNREFUSED 127.0.0.1:28894"))).toBe("process_down");
    expect(classifyFault(new Error("manifest hash mismatch"))).toBe("integrity_failure");
    expect(classifyFault(new Error("401 Unauthorized"))).toBe("auth_failure");
    expect(classifyFault(new Error("429 quota exceeded"))).toBe("quota_exhausted");
    expect(classifyFault(new Error("RPC server_error"))).toBe("rpc_server_error");
  });

  test("aggregates subsystem health and recommends safe action", () => {
    const now = Date.now();
    const ok = aggregateSystemHealth([
      { id: "opencode_backend", state: "healthy", checkedAtMs: now },
      { id: "quota_bridge", state: "healthy", checkedAtMs: now },
    ]);
    expect(ok.overall).toBe("healthy");
    expect(ok.notifyRouter).toBe(false);
    expect(ok.recommendedAction).toBe("none");

    const degraded = aggregateSystemHealth([
      { id: "opencode_backend", state: "healthy", checkedAtMs: now },
      { id: "guardian_adapter", state: "degraded", checkedAtMs: now, fault: "rpc_server_error" },
    ]);
    expect(degraded.overall).toBe("degraded");
    expect(degraded.notifyRouter).toBe(true);
    expect(degraded.recommendedAction).toBe("degrade");

    const integrity = aggregateSystemHealth([
      { id: "guardian_adapter", state: "unhealthy", checkedAtMs: now, fault: "integrity_failure" },
    ]);
    expect(integrity.recommendedAction).toBe("hold");
  });

  test("prevents blindly retrying unknown-outcome non-idempotent or cancelled operations", () => {
    expect(
      canSafelyRetryOperation({
        status: "unknown_outcome",
        isIdempotent: false,
        userCancelled: false,
        attemptsSoFar: 1,
        maxAttempts: 3,
      }),
    ).toBe(false);
    expect(
      canSafelyRetryOperation({
        status: "unknown_outcome",
        isIdempotent: true,
        userCancelled: false,
        attemptsSoFar: 1,
        maxAttempts: 3,
      }),
    ).toBe(true);
    expect(
      canSafelyRetryOperation({
        status: "failed_no_effect",
        isIdempotent: false,
        userCancelled: true,
        attemptsSoFar: 1,
        maxAttempts: 3,
      }),
    ).toBe(false);
    expect(
      canSafelyRetryOperation({
        status: "failed_no_effect",
        isIdempotent: false,
        userCancelled: false,
        attemptsSoFar: 1,
        maxAttempts: 3,
      }),
    ).toBe(true);
  });
});
