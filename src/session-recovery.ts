import type { RouterProfile } from "./router-adapter.js";
import { canSafelyRetryOperation, type OperationExecutionStatus } from "./runtime-health.js";

/**
 * Non-destructive session recovery snapshot schema (backward-compatible with
 * existing OpenCode v2 sessions — missing fields degrade gracefully).
 *
 * Security invariants:
 * - Expired approvals are NEVER resurrected after restart.
 * - Unknown-outcome non-idempotent operations are NEVER automatically retried.
 */

export const SESSION_RECOVERY_SCHEMA_VERSION = "opencode.session.recovery.v1" as const;

export interface PersistedPendingApproval {
  readonly approvalId: string;
  readonly kind: "permission" | "escalation" | "model_change";
  readonly expiresAtMs: number;
  readonly taskId: string;
}

export interface PersistedPendingOperation {
  readonly operationId: string;
  readonly status: OperationExecutionStatus;
  readonly isIdempotent: boolean;
  readonly attemptsSoFar: number;
  readonly maxAttempts: number;
}

export interface SessionRecoverySnapshot {
  readonly schemaVersion: typeof SESSION_RECOVERY_SCHEMA_VERSION;
  readonly sessionID: string;
  readonly savedAtMs: number;
  readonly routerProfile?: RouterProfile;
  readonly selectedModel?: {
    readonly providerID: string;
    readonly modelID: string;
    readonly effort?: string;
  };
  readonly pendingApprovals: readonly PersistedPendingApproval[];
  readonly pendingOperations: readonly PersistedPendingOperation[];
  readonly userCancelled: boolean;
}

export interface RestoredSessionState {
  readonly routerProfile?: RouterProfile;
  readonly selectedModel?: SessionRecoverySnapshot["selectedModel"];
  readonly activeApprovals: readonly PersistedPendingApproval[];
  readonly expiredApprovalIds: readonly string[];
  readonly retryableOperationIds: readonly string[];
  readonly haltedOperationIds: readonly string[];
}

export function restoreSessionSafely(
  snapshot: SessionRecoverySnapshot | null | undefined,
  nowMs = Date.now(),
): RestoredSessionState {
  if (!snapshot || snapshot.schemaVersion !== SESSION_RECOVERY_SCHEMA_VERSION) {
    return Object.freeze({
      activeApprovals: Object.freeze([]),
      expiredApprovalIds: Object.freeze([]),
      retryableOperationIds: Object.freeze([]),
      haltedOperationIds: Object.freeze([]),
    });
  }

  const activeApprovals: PersistedPendingApproval[] = [];
  const expiredApprovalIds: string[] = [];
  for (const a of snapshot.pendingApprovals) {
    if (snapshot.userCancelled || !Number.isFinite(a.expiresAtMs) || nowMs >= a.expiresAtMs) {
      expiredApprovalIds.push(a.approvalId);
    } else {
      activeApprovals.push(a);
    }
  }

  const retryableOperationIds: string[] = [];
  const haltedOperationIds: string[] = [];
  for (const op of snapshot.pendingOperations) {
    const canRetry = canSafelyRetryOperation({
      status: op.status,
      isIdempotent: op.isIdempotent,
      userCancelled: snapshot.userCancelled,
      attemptsSoFar: op.attemptsSoFar,
      maxAttempts: op.maxAttempts,
    });
    if (canRetry) retryableOperationIds.push(op.operationId);
    else haltedOperationIds.push(op.operationId);
  }

  return Object.freeze({
    routerProfile: snapshot.routerProfile,
    selectedModel: snapshot.selectedModel,
    activeApprovals: Object.freeze(activeApprovals),
    expiredApprovalIds: Object.freeze(expiredApprovalIds),
    retryableOperationIds: Object.freeze(retryableOperationIds),
    haltedOperationIds: Object.freeze(haltedOperationIds),
  });
}
