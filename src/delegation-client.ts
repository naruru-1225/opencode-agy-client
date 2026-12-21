import type { AiDelegationRequest, AiDelegationResult, CoreDelegationPort } from "./core-shared-port.js";
import type { CoreIpcClient } from "./core-ipc-client.js";

/**
 * CORE delegation broker client wrapper with strict anti-bypass checks.
 *
 * Security invariants:
 * - Never delegate an operation previously denied by the user.
 * - Never allow delegation to expand permission scope beyond the caller's grant.
 */

export interface SafeDelegationInput extends AiDelegationRequest {
  readonly previouslyDeniedByUser: boolean;
  readonly callerAllowedScope: readonly string[];
}

export function createCoreIpcDelegationPort(
  client: Pick<CoreIpcClient, "call">,
): CoreDelegationPort {
  return {
    async submit(request: AiDelegationRequest): Promise<AiDelegationResult> {
      return client.call<AiDelegationResult>("delegation.submit", {
        delegationId: request.delegationId,
        fromAgent: request.fromAgent,
        toAgent: request.toAgent,
        task: request.task,
        allowedScope: request.allowedScope,
        maxDurationMs: request.maxDurationMs,
        provenance: request.provenance,
      });
    },
  };
}

export async function submitSafeDelegation(
  input: SafeDelegationInput,
  port: CoreDelegationPort | null | undefined,
): Promise<AiDelegationResult> {
  if (input.previouslyDeniedByUser) {
    return Object.freeze({
      delegationId: input.delegationId,
      status: "rejected",
      summary: "delegation_blocked_user_denied_operation",
      artifacts: Object.freeze([]),
    });
  }
  const callerSet = new Set(input.callerAllowedScope);
  const escalated = input.allowedScope.some((scope) => !callerSet.has(scope));
  if (escalated) {
    return Object.freeze({
      delegationId: input.delegationId,
      status: "rejected",
      summary: "delegation_blocked_scope_escalation",
      artifacts: Object.freeze([]),
    });
  }
  if (!port) {
    return Object.freeze({
      delegationId: input.delegationId,
      status: "failed",
      summary: "delegation_broker_unavailable",
      artifacts: Object.freeze([]),
    });
  }
  return port.submit(input);
}
