import { describe, expect, test } from "bun:test";
import { createTelemetryEvent, validateProvenanceRef } from "../src/core-shared-port.js";

describe("CORE shared platform connector ports", () => {
  test("validates provenance refs and builds telemetry events", () => {
    const prov = {
      sourceSystem: "opencode-windows" as const,
      sourceRef: "commit:7cc5415",
      recordedAtIso: "2026-12-20T07:00:00Z",
      contentSha256: "a".repeat(64),
    };
    expect(validateProvenanceRef(prov)).toBe(true);
    const evt = createTelemetryEvent({
      eventId: "evt-1",
      timestampIso: "2026-12-20T07:00:00Z",
      host: "NARUKI_PC2",
      subsystem: "guardian",
      severity: "warn",
      code: "rpc_server_error",
      message: "Guardian RPC returned server_error",
      provenance: prov,
    });
    expect(evt.schemaVersion).toBe("core.telemetry.v1");

    expect(() =>
      createTelemetryEvent({
        eventId: "evt-2",
        timestampIso: "2026-12-20T07:00:00Z",
        host: "NARUKI_PC2",
        subsystem: "guardian",
        severity: "warn",
        code: "bad",
        message: "bad",
        provenance: { ...prov, contentSha256: "not-hex" },
      }),
    ).toThrow();
  });
});
