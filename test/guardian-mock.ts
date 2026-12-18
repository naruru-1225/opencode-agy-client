/**
 * Test-only fixture for Guardian binding tests.
 *
 * This mock is intentionally under test/, is not imported by src/, does not
 * create a digest, open a transport, invoke ACP, or represent a real review.
 */
import {
  GUARDIAN_CONTRACT_SCHEMA_VERSION,
  type GuardianCoreAdapterPort,
  type GuardianProductOperationSnapshot,
  type GuardianReviewRequest,
} from "../src/guardian-binding.js";

export interface MockGuardianAdapter extends GuardianCoreAdapterPort {
  readonly calls: GuardianReviewRequest[];
}

export function createMockGuardianAdapter(options: {
  readonly response?: (request: GuardianReviewRequest) => unknown;
  readonly error?: unknown;
} = {}): MockGuardianAdapter {
  const calls: GuardianReviewRequest[] = [];
  return {
    calls,
    createRequest(snapshot: GuardianProductOperationSnapshot): unknown {
      return Object.freeze({
        schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
        requestId: "mock_request_1",
        threadId: snapshot.guardianThreadId,
        callId: snapshot.toolCall.call_id,
        toolCall: Object.freeze({ ...snapshot.toolCall }),
        targetRef: snapshot.targetRef,
        targetRevision: snapshot.targetRevision,
        policyVersion: snapshot.policyVersion,
        contextDigest: snapshot.contextDigest,
        // Fixed fixture only. This is not the CORE request digest algorithm.
        digest: "a".repeat(64),
      });
    },
    async review(request: GuardianReviewRequest): Promise<unknown> {
      calls.push(request);
      if (options.error !== undefined) throw options.error;
      if (options.response) return options.response(request);
      return {
        schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
        requestId: request.requestId,
        callId: request.callId,
        digest: request.digest,
        targetRef: request.targetRef,
        targetRevision: request.targetRevision,
        policyVersion: request.policyVersion,
        decision: "allow",
        state: "complete",
        reason: null,
        rationale: "synthetic mock finding",
        riskLevel: "low",
        userAuthorization: "high",
        serverVersion: "mock-only",
        authorizesExecution: false,
      };
    },
  };
}
