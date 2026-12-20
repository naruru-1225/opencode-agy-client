/**
 * Runtime health monitoring, fault classification, degradation guidance, and
 * non-destructive recovery guards for Windows OpenCode integrations.
 *
 * Security invariants:
 * - Never destroy existing sessions during recovery.
 * - Never blindly retry operations whose outcome is unknown.
 */

export type SubsystemId = "opencode_backend" | "antigravity_acp" | "guardian_adapter" | "quota_bridge";

export type HealthState = "healthy" | "degraded" | "unhealthy" | "unknown";

export type FaultCategory =
  | "process_down"
  | "auth_failure"
  | "quota_exhausted"
  | "rpc_server_error"
  | "timeout"
  | "integrity_failure"
  | "session_conflict"
  | "unknown_fault";

export interface SubsystemHealthSnapshot {
  readonly id: SubsystemId;
  readonly state: HealthState;
  readonly checkedAtMs: number;
  readonly fault?: FaultCategory;
  readonly detail?: string;
}

export interface SystemHealthReport {
  readonly overall: HealthState;
  readonly subsystems: readonly SubsystemHealthSnapshot[];
  readonly notifyRouter: boolean;
  readonly faultNotifications: readonly {
    readonly subsystem: SubsystemId;
    readonly fault: FaultCategory;
    readonly degraded: boolean;
  }[];
  readonly recommendedAction: "none" | "degrade" | "hold" | "manual_recovery";
}

export function classifyFault(error: unknown): FaultCategory {
  const msg = (error instanceof Error ? error.message : String(error)).toLowerCase();
  if (/econnrefused|exited|not running|stopped|enoent|spawn/u.test(msg)) return "process_down";
  if (/hash|tamper|mismatch|revoked|expired|signature|integrity/u.test(msg)) return "integrity_failure";
  if (/unauthorized|unauthenticated|401|403|auth/u.test(msg)) return "auth_failure";
  if (/quota|429|rate[_ ]?limit|exhausted/u.test(msg)) return "quota_exhausted";
  if (/timeout|timed out/u.test(msg)) return "timeout";
  if (/server_error|json-rpc|rpc/u.test(msg)) return "rpc_server_error";
  if (/session.*conflict|already running|busy/u.test(msg)) return "session_conflict";
  return "unknown_fault";
}

export function aggregateSystemHealth(
  snapshots: readonly SubsystemHealthSnapshot[],
): SystemHealthReport {
  let overall: HealthState = "healthy";
  const faultNotifications: Array<{
    readonly subsystem: SubsystemId;
    readonly fault: FaultCategory;
    readonly degraded: boolean;
  }> = [];

  for (const s of snapshots) {
    if (s.state === "unhealthy") {
      overall = "unhealthy";
      faultNotifications.push({
        subsystem: s.id,
        fault: s.fault ?? "unknown_fault",
        degraded: false,
      });
    } else if (s.state === "degraded") {
      if (overall === "healthy") overall = "degraded";
      faultNotifications.push({
        subsystem: s.id,
        fault: s.fault ?? "unknown_fault",
        degraded: true,
      });
    } else if (s.state === "unknown" && overall === "healthy") {
      overall = "unknown";
    }
  }

  const hasIntegrityFault = faultNotifications.some((f) => f.fault === "integrity_failure");
  const backendDown = snapshots.some((s) => s.id === "opencode_backend" && s.state === "unhealthy");
  const recommendedAction = hasIntegrityFault
    ? "hold"
    : backendDown
      ? "manual_recovery"
      : overall === "degraded" || overall === "unhealthy"
        ? "degrade"
        : "none";

  return Object.freeze({
    overall,
    subsystems: Object.freeze([...snapshots]),
    notifyRouter: faultNotifications.length > 0,
    faultNotifications: Object.freeze(faultNotifications),
    recommendedAction,
  });
}

export type OperationExecutionStatus = "succeeded" | "failed_no_effect" | "unknown_outcome";

/**
 * Guard against blindly retrying operations with unknown execution outcome.
 * Returns true only when the operation is provably idempotent or failed with no side effect.
 */
export function canSafelyRetryOperation(input: {
  readonly status: OperationExecutionStatus;
  readonly isIdempotent: boolean;
  readonly userCancelled: boolean;
  readonly attemptsSoFar: number;
  readonly maxAttempts: number;
}): boolean {
  if (input.userCancelled) return false;
  if (input.attemptsSoFar >= input.maxAttempts) return false;
  if (input.status === "succeeded") return false;
  if (input.status === "unknown_outcome") return input.isIdempotent;
  return input.status === "failed_no_effect";
}
