import { describe, expect, test } from "bun:test";
import {
  QuotaTrendRecorder,
  classifyQuotaError,
  evaluateQuotaBucket,
} from "../src/quota-health.js";

const NOW = Date.parse("2026-12-20T07:00:00Z");

describe("Quota health and anomaly tracking", () => {
  test("never treats unknown, null, anomalous, or stale quota as unlimited", () => {
    expect(evaluateQuotaBucket(null, { nowMs: NOW }).eligible).toBe(false);
    expect(
      evaluateQuotaBucket(
        { providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: null, updatedAtMs: NOW },
        { nowMs: NOW },
      ).reason,
    ).toBe("quota_unknown");
    expect(
      evaluateQuotaBucket(
        { providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 140, updatedAtMs: NOW },
        { nowMs: NOW },
      ).reason,
    ).toBe("quota_anomaly");
    expect(
      evaluateQuotaBucket(
        { providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 80, updatedAtMs: NOW - 20 * 60_000 },
        { nowMs: NOW },
      ).reason,
    ).toBe("quota_stale");
  });

  test("distinguishes auth failure from quota exhaustion and low quota", () => {
    expect(classifyQuotaError(new Error("HTTP 401 Unauthorized"))).toBe("auth_error");
    expect(classifyQuotaError(new Error("429 quota exhausted"))).toBe("quota_exhausted");
    expect(classifyQuotaError(new Error("request timed out"))).toBe("transient_error");

    expect(
      evaluateQuotaBucket(
        { providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 50, updatedAtMs: NOW, lastErrorKind: "auth_error" },
        { nowMs: NOW },
      ).reason,
    ).toBe("auth_error");
    expect(
      evaluateQuotaBucket(
        { providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 2, updatedAtMs: NOW },
        { nowMs: NOW },
      ).reason,
    ).toBe("quota_low");
    expect(
      evaluateQuotaBucket(
        { providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 75, updatedAtMs: NOW },
        { nowMs: NOW },
      ),
    ).toMatchObject({ eligible: true, reason: "ok" });
  });

  test("records usage trend deltas per bucket", () => {
    const rec = new QuotaTrendRecorder(10);
    rec.record({ providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 80, updatedAtMs: NOW - 60_000 });
    rec.record({ providerID: "agy-client", bucketId: "b1", sharedModels: ["neon"], percentRemaining: 72.5, updatedAtMs: NOW });
    expect(rec.getDelta("b1")).toBe(-7.5);
    expect(rec.getHistory("b1").length).toBe(2);
  });
});
