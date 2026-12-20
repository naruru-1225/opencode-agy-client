/**
 * Swappable interface ports for CORE shared platform services (memory reference,
 * provenance-tagged records, AI delegation, and common telemetry/fault reporting).
 *
 * Does NOT duplicate CORE's canonical shared memory store or write external data.
 */

export interface ProvenanceRef {
  readonly sourceSystem: "opencode-windows" | "antigravity" | "core-guardian" | "core-router";
  readonly sourceRef: string;
  readonly recordedAtIso: string;
  readonly contentSha256?: string;
}

export interface ProjectContextSnapshot {
  readonly projectId: string;
  readonly summary: string;
  readonly revision: string;
  readonly provenance: readonly ProvenanceRef[];
}

export interface CoreMemoryReferencePort {
  getProjectContext(projectId: string): Promise<ProjectContextSnapshot | null>;
  recordNote(entry: {
    readonly projectId: string;
    readonly text: string;
    readonly provenance: ProvenanceRef;
  }): Promise<{ readonly accepted: boolean; readonly refId?: string }>;
}

export interface AiDelegationRequest {
  readonly delegationId: string;
  readonly fromAgent: string;
  readonly toAgent: string;
  readonly task: string;
  readonly allowedScope: readonly string[];
  readonly maxDurationMs: number;
  readonly provenance: ProvenanceRef;
}

export interface AiDelegationResult {
  readonly delegationId: string;
  readonly status: "completed" | "rejected" | "timeout" | "failed";
  readonly summary: string;
  readonly artifacts: readonly string[];
}

export interface CoreDelegationPort {
  submit(request: AiDelegationRequest): Promise<AiDelegationResult>;
}

export interface CommonTelemetryEvent {
  readonly schemaVersion: "core.telemetry.v1";
  readonly eventId: string;
  readonly timestampIso: string;
  readonly host: string;
  readonly subsystem: string;
  readonly severity: "info" | "warn" | "error";
  readonly code: string;
  readonly message: string;
  readonly provenance: ProvenanceRef;
}

export interface CoreTelemetryPort {
  emit(event: CommonTelemetryEvent): Promise<void>;
}

export function validateProvenanceRef(ref: ProvenanceRef | null | undefined): boolean {
  if (!ref || typeof ref !== "object") return false;
  if (
    ref.sourceSystem !== "opencode-windows" &&
    ref.sourceSystem !== "antigravity" &&
    ref.sourceSystem !== "core-guardian" &&
    ref.sourceSystem !== "core-router"
  ) {
    return false;
  }
  if (!ref.sourceRef || !ref.sourceRef.trim()) return false;
  if (!Number.isFinite(Date.parse(ref.recordedAtIso))) return false;
  if (ref.contentSha256 !== undefined && !/^[0-9a-f]{64}$/u.test(ref.contentSha256)) return false;
  return true;
}

export function createTelemetryEvent(input: Omit<CommonTelemetryEvent, "schemaVersion">): CommonTelemetryEvent {
  if (!validateProvenanceRef(input.provenance)) {
    throw new Error("Telemetry event requires valid provenance");
  }
  return Object.freeze({
    schemaVersion: "core.telemetry.v1",
    ...input,
  });
}
