import { describe, expect, test } from "bun:test";
import {
  GUARDIAN_CONTRACT_SCHEMA_VERSION,
  GUARDIAN_PRODUCT_BINDING_STATUS,
  reviewGuardianOperation,
  type GuardianProductOperationSnapshot,
  type GuardianReviewRequest,
} from "../src/guardian-binding.js";
import { createMockGuardianAdapter } from "./guardian-mock.js";

function makeSnapshot(): GuardianProductOperationSnapshot {
  return {
    guardianThreadId: "thr_synthetic_1",
    toolCall: {
      type: "function_call",
      name: "exec_command",
      call_id: "call_synthetic_1",
      arguments: '{"cmd":"echo synthetic","cwd":"repo://fixture"}',
    },
    targetRef: "target_fixture_1",
    targetRevision: "rev_1",
    policyVersion: "policy_1",
    contextDigest: "b".repeat(64),
  };
}

function makeResult(
  request: GuardianReviewRequest,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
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
    rationale: "synthetic fixture only",
    riskLevel: "low",
    userAuthorization: "high",
    serverVersion: "mock-only",
    authorizesExecution: false,
    ...overrides,
  };
}

describe("Guardian product binding boundary", () => {
  test("keeps the integration HOLD and a successful mock advisory-only", async () => {
    expect(GUARDIAN_PRODUCT_BINDING_STATUS).toBe("HOLD");
    const mock = createMockGuardianAdapter();
    const outcome = await reviewGuardianOperation(makeSnapshot(), mock);

    expect(outcome.status).toBe("ADVISORY_ONLY");
    expect(outcome.authorizesExecution).toBe(false);
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0]?.toolCall).toEqual(makeSnapshot().toolCall);
  });

  test("keeps an unavailable Guardian binding at HOLD without granting permission", async () => {
    const outcome = await reviewGuardianOperation(makeSnapshot(), undefined);

    expect(outcome.status).toBe("HOLD");
    expect(outcome.reasonCode).toBe("binding_unavailable");
    expect(outcome.authorizesExecution).toBe(false);
  });

  test("keeps a Guardian deny at HOLD", async () => {
    const mock = createMockGuardianAdapter({
      response: (request) => makeResult(request, { decision: "deny" }),
    });
    const outcome = await reviewGuardianOperation(makeSnapshot(), mock);

    expect(outcome.status).toBe("HOLD");
    expect(outcome.reasonCode).toBe("guardian_denied");
    expect(outcome.authorizesExecution).toBe(false);
    if (outcome.status === "HOLD") expect(outcome.finding?.decision).toBe("deny");
  });

  test("keeps CORE unknown/error results at HOLD", async () => {
    const unknown = createMockGuardianAdapter({
      response: (request) =>
        makeResult(request, {
          decision: "unknown",
          state: "failed",
          reason: "timeout",
          rationale: null,
          riskLevel: null,
          userAuthorization: null,
        }),
    });
    const unknownOutcome = await reviewGuardianOperation(makeSnapshot(), unknown);
    expect(unknownOutcome.status).toBe("HOLD");
    expect(unknownOutcome.reasonCode).toBe("guardian_unknown");
    if (unknownOutcome.status === "HOLD") expect(unknownOutcome.guardianReason).toBe("timeout");

    const failedAdapter = createMockGuardianAdapter({ error: new Error("synthetic transport failure") });
    const failedOutcome = await reviewGuardianOperation(makeSnapshot(), failedAdapter);
    expect(failedOutcome.status).toBe("HOLD");
    expect(failedOutcome.reasonCode).toBe("adapter_error");
    expect(failedOutcome.authorizesExecution).toBe(false);
  });

  test("rejects mismatched result bindings and execution-authorizing responses", async () => {
    const mismatched = createMockGuardianAdapter({
      response: (request) => makeResult(request, { targetRevision: "rev_other" }),
    });
    const mismatchOutcome = await reviewGuardianOperation(makeSnapshot(), mismatched);
    expect(mismatchOutcome.status).toBe("HOLD");
    expect(mismatchOutcome.reasonCode).toBe("result_binding_mismatch");

    const authorizing = createMockGuardianAdapter({
      response: (request) => makeResult(request, { authorizesExecution: true }),
    });
    const authorizingOutcome = await reviewGuardianOperation(makeSnapshot(), authorizing);
    expect(authorizingOutcome.status).toBe("HOLD");
    expect(authorizingOutcome.reasonCode).toBe("result_binding_mismatch");
    expect(authorizingOutcome.authorizesExecution).toBe(false);
  });

  test("fails closed on malformed data, snapshots, and request-factory errors", async () => {
    const malformed = createMockGuardianAdapter({
      response: (request) => makeResult(request, { unexpected: true }),
    });
    const malformedOutcome = await reviewGuardianOperation(makeSnapshot(), malformed);
    expect(malformedOutcome.status).toBe("HOLD");
    expect(malformedOutcome.reasonCode).toBe("invalid_result");

    const invalidSnapshot = { ...makeSnapshot(), guardianThreadId: "session id with spaces" };
    const invalidSnapshotOutcome = await reviewGuardianOperation(invalidSnapshot, createMockGuardianAdapter());
    expect(invalidSnapshotOutcome.status).toBe("HOLD");
    expect(invalidSnapshotOutcome.reasonCode).toBe("invalid_product_snapshot");

    let reviewCalls = 0;
    const factoryFailure = {
      createRequest() {
        throw new Error("synthetic request factory failure");
      },
      async review() {
        reviewCalls += 1;
        return {};
      },
    };
    const factoryOutcome = await reviewGuardianOperation(makeSnapshot(), factoryFailure);
    expect(factoryOutcome.status).toBe("HOLD");
    expect(factoryOutcome.reasonCode).toBe("request_creation_failed");
    expect(reviewCalls).toBe(0);
  });

  test("does not call the adapter when its request is not bound to the exact snapshot", async () => {
    const mock = createMockGuardianAdapter();
    const forgedFactory = {
      createRequest(snapshot: GuardianProductOperationSnapshot) {
        const request = mock.createRequest(snapshot) as Record<string, unknown>;
        return { ...request, callId: "call_other" };
      },
      review(request: GuardianReviewRequest) {
        return mock.review(request);
      },
    };
    const outcome = await reviewGuardianOperation(makeSnapshot(), forgedFactory);

    expect(outcome.status).toBe("HOLD");
    expect(outcome.reasonCode).toBe("invalid_request");
    expect(mock.calls).toHaveLength(0);
  });

  test("preserves opaque custom-tool input byte-for-byte through the binding", async () => {
    const snapshot: GuardianProductOperationSnapshot = {
      ...makeSnapshot(),
      toolCall: {
        type: "custom_tool_call",
        name: "exec_command",
        call_id: "call_custom_1",
        input: "path=repo://fixture\r\noperation=inspect  ",
      },
    };
    const mock = createMockGuardianAdapter();
    const outcome = await reviewGuardianOperation(snapshot, mock);

    expect(outcome.status).toBe("ADVISORY_ONLY");
    expect(mock.calls[0]?.toolCall).toEqual(snapshot.toolCall);
  });
});
