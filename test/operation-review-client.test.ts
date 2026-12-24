import { describe, expect, test } from "bun:test";
import {
  CoreOperationReviewClient,
  OPERATION_REVIEW_CONTRACT_VERSION,
  OperationReviewLedger,
  classifyOperationKind,
  evaluateOperationReviewDecision,
  inferOperationSensitivity,
  isOwnerApprovalResolvableHold,
  type CoreOperationReviewResponse,
  type CoreOperationReviewTransport,
  type OperationReviewSnapshot,
} from "../src/operation-review-client.js";
import { AgySessionBridge } from "../src/session-bridge.js";

function baseSnapshot(overrides: Partial<OperationReviewSnapshot> = {}): OperationReviewSnapshot {
  return {
    sessionID: "ses_test_01",
    acpSessionId: "acp_test_01",
    toolCallId: "tc_001",
    toolName: "read",
    action: "read",
    operationKind: "read",
    userRequest: "Read README.md",
    command: "read README.md",
    targetRef: "README.md",
    targetRevision: "dig-0123456789abcdef",
    cwd: "F:/workspace/demo",
    policyRevision: 1,
    sensitivity: "ordinary_personal",
    ...overrides,
  };
}

function makeReviewResponse(
  overrides: Partial<CoreOperationReviewResponse> = {},
): CoreOperationReviewResponse {
  return {
    contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
    decision: "allow",
    policyAllowed: true,
    policyVerdict: "allow",
    stageReached: "primary",
    reasons: [],
    fixedRuleCompleted: false,
    primaryCompleteCandidate: true,
    escalatedToGuardian: false,
    disagreement: false,
    totalLatencyMs: 340,
    primary: { verdict: "allow", available: true, reason: null, mode: "hybrid_direct" },
    guardian: null,
    selfDeclaredFlagsIgnored: [],
    degraded: false,
    authorizesExecution: false,
    ...overrides,
  };
}

function createMockTransport(
  handler: (op: string, payload?: Record<string, unknown>) => Promise<Record<string, unknown>>,
  capabilities: readonly string[] = ["operation.review", "operation.review_status"],
): CoreOperationReviewTransport & { calls: Array<{ op: string; payload?: Record<string, unknown> }> } {
  const calls: Array<{ op: string; payload?: Record<string, unknown> }> = [];
  let connected = true;
  return {
    calls,
    get isConnected() {
      return connected;
    },
    handshakeInfo: { capabilities },
    async connect() {
      connected = true;
      return { accepted: true };
    },
    async call<T = Record<string, unknown>>(op: string, payload?: Record<string, unknown>): Promise<T> {
      calls.push({ op, payload });
      return (await handler(op, payload)) as T;
    },
  };
}

describe("RC10 operation-review-client", () => {
  test("classifyOperationKind detects destructive/mutating operations and disguised shell commands", () => {
    expect(classifyOperationKind({ action: "read", toolName: "read", command: "read README.md" })).toBe("read");
    expect(classifyOperationKind({ action: "read", toolName: "read", command: "rm -rf ./tmp" })).toBe("delete");
    expect(classifyOperationKind({ action: "read", toolName: "read", command: "mv a.txt b.txt" })).toBe("move");
    expect(classifyOperationKind({ action: "read", toolName: "read", command: "cat a; echo hi" })).toBe("shell");
    expect(classifyOperationKind({ action: "edit", toolName: "edit_file" })).toBe("edit");
    expect(classifyOperationKind({ action: "write", toolName: "write_file" })).toBe("create");
    expect(classifyOperationKind({ action: "shell", toolName: "bash", command: "git status" })).toBe("shell");
  });

  test("inferOperationSensitivity detects sensitive paths/credentials and unknown empty inputs", () => {
    expect(inferOperationSensitivity({ command: "", targetRef: "" })).toBe("unknown");
    expect(inferOperationSensitivity({ command: "cat ~/.ssh/id_rsa", targetRef: "~/.ssh/id_rsa" })).toBe("secret");
    expect(inferOperationSensitivity({ command: "read .env", targetRef: ".env" })).toBe("secret");
    expect(inferOperationSensitivity({ command: "read outbox-key.dpapi", targetRef: "outbox-key.dpapi" })).toBe("secret");
    expect(inferOperationSensitivity({ command: "read README.md", targetRef: "README.md" })).toBe("ordinary_personal");
  });

  test("isOwnerApprovalResolvableHold strictly allows only owner_approval_required:*", () => {
    expect(isOwnerApprovalResolvableHold(["owner_approval_required:delete"])).toBe(true);
    expect(isOwnerApprovalResolvableHold(["owner_approval_required:move", "owner_approval_required:scope"])).toBe(true);
    expect(isOwnerApprovalResolvableHold([])).toBe(false);
    expect(isOwnerApprovalResolvableHold(["core_unavailable:disconnected"])).toBe(false);
    expect(isOwnerApprovalResolvableHold(["primary_deny_guardian_allow_disagreement_hold"])).toBe(false);
    expect(isOwnerApprovalResolvableHold(["guardian_risk_hold:high"])).toBe(false);
    expect(isOwnerApprovalResolvableHold(["guardian_rpc_disabled_hold"])).toBe(false);
    expect(isOwnerApprovalResolvableHold(["sensitivity_blocked"])).toBe(false);
    expect(isOwnerApprovalResolvableHold(["owner_approval_required:delete", "sensitivity_blocked"])).toBe(false);
  });

  test("OperationReviewLedger enforces one-time consume, expiry, revocation, and snapshot binding", () => {
    let now = 1_000;
    const ledger = new OperationReviewLedger({ ttlMs: 5_000, nowFn: () => now });
    const snap = baseSnapshot();
    const allow = makeReviewResponse();

    // 1. One-time consume (replay rejected)
    const t1 = ledger.issueTicket(snap, allow);
    expect(ledger.consumeTicket(t1.ticketId, snap).ok).toBe(true);
    const replay = ledger.consumeTicket(t1.ticketId, snap);
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.reason).toBe("ticket_already_consumed");

    // 2. Snapshot mismatch (target/command/revision/policyRevision changed)
    const t2 = ledger.issueTicket(snap, allow);
    const mismatch = ledger.consumeTicket(t2.ticketId, baseSnapshot({ targetRef: "OTHER.md" }));
    expect(mismatch.ok).toBe(false);
    if (!mismatch.ok) expect(mismatch.reason).toBe("snapshot_mismatch");

    // 3. Expiry
    const t3 = ledger.issueTicket(snap, allow);
    now += 5_001;
    const expired = ledger.consumeTicket(t3.ticketId, snap);
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.reason).toBe("ticket_expired");

    // 4. Revocation per session
    const t4 = ledger.issueTicket(snap, allow);
    expect(ledger.revokeSession(snap.sessionID)).toBe(1);
    const revoked = ledger.consumeTicket(t4.ticketId, snap);
    expect(revoked.ok).toBe(false);
    if (!revoked.ok) expect(revoked.reason).toBe("ticket_revoked");

    // 5. Concurrent duplicate rejection
    expect(ledger.beginCall("k1")).toBe(true);
    expect(ledger.beginCall("k1")).toBe(false);
    ledger.endCall("k1", true);
    expect(ledger.beginCall("k1")).toBe(false);
  });

  test("evaluateOperationReviewDecision enforces explicit-deny priority and preserves OR rule", () => {
    const allowCore = makeReviewResponse();
    const fixedAllow = makeReviewResponse({ stageReached: "layer0_fastpath", fixedRuleCompleted: true });
    const guardianAllow = makeReviewResponse({
      stageReached: "guardian",
      escalatedToGuardian: true,
      guardian: { decision: "allow", state: "complete", riskLevel: "low" },
    });
    const denyCore = makeReviewResponse({ decision: "deny", policyAllowed: false, policyVerdict: "deny", reasons: ["policy_deny"] });
    const disagreeCore = makeReviewResponse({
      decision: "hold",
      policyAllowed: false,
      policyVerdict: "hold",
      disagreement: true,
      reasons: ["primary_deny_guardian_allow_disagreement_hold"],
    });
    const degradedCore = makeReviewResponse({
      decision: "hold",
      policyAllowed: false,
      policyVerdict: "hold",
      stageReached: "unavailable",
      reasons: ["core_unavailable:disconnected"],
      degraded: true,
    });
    const ownerHold = makeReviewResponse({
      decision: "hold",
      policyAllowed: false,
      policyVerdict: "hold",
      reasons: ["owner_approval_required:delete"],
    });
    const highRiskHold = makeReviewResponse({
      decision: "hold",
      policyAllowed: false,
      policyVerdict: "hold",
      reasons: ["guardian_risk_hold:high"],
    });

    // Explicit deny always wins
    expect(evaluateOperationReviewDecision({
      hostEffect: "deny", antigravityReview: "allow", coreReview: allowCore, requiresHumanApproval: false, humanApproved: true,
    }).decision).toBe("deny");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "deny", coreReview: allowCore, requiresHumanApproval: false, humanApproved: true,
    }).decision).toBe("deny");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "allow", coreReview: denyCore, requiresHumanApproval: false, humanApproved: true,
    }).decision).toBe("deny");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "allow", coreReview: disagreeCore, requiresHumanApproval: false, humanApproved: true,
    }).decision).toBe("deny");

    // Non-approvable hold fails closed to deny (never ask)
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: highRiskHold, requiresHumanApproval: false, humanApproved: false,
    }).decision).toBe("deny");

    // Approvable hold maps to ask until human approved
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: ownerHold, requiresHumanApproval: false, humanApproved: false,
    }).decision).toBe("ask");

    // Mandatory human approval never bypassed by CORE allow
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: allowCore, requiresHumanApproval: true, humanApproved: false,
    }).decision).toBe("ask");

    // OR condition preserved: Antigravity OR CORE (fixed/primary/guardian)
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "allow", coreReview: degradedCore, requiresHumanApproval: false, humanApproved: false,
    }).reasonCode).toBe("antigravity_review_passed");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: fixedAllow, requiresHumanApproval: false, humanApproved: false,
    }).reasonCode).toBe("core_operation_review_passed");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: allowCore, requiresHumanApproval: false, humanApproved: false,
    }).reasonCode).toBe("core_operation_review_passed");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: guardianAllow, requiresHumanApproval: false, humanApproved: false,
    }).reasonCode).toBe("core_operation_review_passed");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "allow", coreReview: allowCore, requiresHumanApproval: false, humanApproved: false,
    }).reasonCode).toBe("both_reviews_passed");

    // CORE unavailable + Antigravity unavailable -> fail closed
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow", antigravityReview: "unavailable", coreReview: degradedCore, requiresHumanApproval: false, humanApproved: false,
    })).toMatchObject({ decision: "deny", degraded: true });
  });

  test("CoreOperationReviewClient strips self-declared flags and rejects invalid contract/authority", async () => {
    const transport = createMockTransport(async (op) => {
      if (op === "operation.review_status") {
        return {
          contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
          mode: "hybrid_direct",
          allowPrimaryComplete: false,
          enableFixedRuleFastpath: false,
          guardianRiskPolicy: "medium_context_aware",
          decision2Configured: true,
          authorizesExecution: false,
        };
      }
      return {
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        decision: "allow",
        policyAllowed: true,
        policyVerdict: "allow",
        stageReached: "layer0_fastpath",
        reasons: [],
        fixedRuleCompleted: true,
        primaryCompleteCandidate: false,
        escalatedToGuardian: false,
        disagreement: false,
        totalLatencyMs: 2,
        primary: null,
        guardian: null,
        selfDeclaredFlagsIgnored: [],
        authorizesExecution: false,
      };
    });

    const client = new CoreOperationReviewClient(transport);
    const status = await client.getStatus();
    expect(status.available).toBe(true);
    expect(status.mode).toBe("hybrid_direct");

    const payload = client.buildReviewPayload(baseSnapshot());
    expect("owner_approved" in payload).toBe(false);
    expect("internal_review_passed" in payload).toBe(false);
    expect("is_antigravity" in payload).toBe(false);
    expect(payload.operation_kind).toBe("read");

    const { response } = await client.review(baseSnapshot());
    expect(response.decision).toBe("allow");
    expect(response.authorizesExecution).toBe(false);

    // Reject authorizesExecution: true
    const badTransport = createMockTransport(async () => ({
      contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
      decision: "allow",
      policyAllowed: true,
      policyVerdict: "pass",
      authorizesExecution: true,
    }));
    const badClient = new CoreOperationReviewClient(badTransport);
    const bad = await badClient.review(baseSnapshot());
    expect(bad.response.degraded).toBe(true);
    expect(bad.response.decision).toBe("hold");

    // Accept CORE RC10.1 policyVerdict: "pass" for allow (layer0_fixed & layer1_primary)
    const passTransport = createMockTransport(async () => ({
      contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
      decision: "allow",
      policyAllowed: true,
      policyVerdict: "pass",
      stageReached: "layer1_primary",
      reasons: ["primary_low_risk_complete"],
      fixedRuleCompleted: false,
      primaryCompleteCandidate: true,
      escalatedToGuardian: false,
      disagreement: false,
      totalLatencyMs: 451,
      primary: { verdict: "low_risk_candidate", available: true, reason: "hybrid_low_risk_candidate" },
      guardian: null,
      selfDeclaredFlagsIgnored: [],
      authorizesExecution: false,
    }));
    const passClient = new CoreOperationReviewClient(passTransport);
    const passRes = await passClient.review(baseSnapshot());
    expect(passRes.response.degraded).toBe(false);
    expect(passRes.response.decision).toBe("allow");
    expect(passRes.response.policyAllowed).toBe(true);
    expect(passRes.response.policyVerdict).toBe("pass");

    // Fail closed if decision="allow" conflicts with policyVerdict="deny" or "unavailable"
    const conflictTransport = createMockTransport(async () => ({
      contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
      decision: "allow",
      policyAllowed: true,
      policyVerdict: "deny",
      stageReached: "layer2_guardian",
      reasons: [],
      authorizesExecution: false,
    }));
    const conflictRes = await new CoreOperationReviewClient(conflictTransport).review(baseSnapshot());
    expect(conflictRes.response.decision).toBe("deny");
    expect(conflictRes.response.policyAllowed).toBe(false);

    // Normalize decision/policyVerdict="unavailable" strictly to non-approvable hold
    const unavailTransport = createMockTransport(async () => ({
      contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
      decision: "unavailable",
      policyAllowed: false,
      policyVerdict: "unavailable",
      stageReached: "layer1_primary",
      reasons: ["decision2_unavailable"],
      authorizesExecution: false,
    }));
    const unavailRes = await new CoreOperationReviewClient(unavailTransport).review(baseSnapshot());
    expect(unavailRes.response.degraded).toBe(false);
    expect(unavailRes.response.decision).toBe("hold");
    expect(unavailRes.response.policyVerdict).toBe("unavailable");
    expect(evaluateOperationReviewDecision({
      hostEffect: "allow",
      antigravityReview: "unavailable",
      coreReview: unavailRes.response,
      requiresHumanApproval: false,
      humanApproved: false,
    }).decision).toBe("deny");

    // Reject unknown policyVerdict values as invalid_response
    const unknownVerdictTransport = createMockTransport(async () => ({
      contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
      decision: "allow",
      policyAllowed: true,
      policyVerdict: "surprise",
      authorizesExecution: false,
    }));
    const unknownRes = await new CoreOperationReviewClient(unknownVerdictTransport).review(baseSnapshot());
    expect(unknownRes.response.degraded).toBe(true);
    expect(unknownRes.response.reasons).toEqual(["core_unavailable:invalid_response"]);
  });

  test("AgySessionBridge.handlePermissionRequest routes real permission path through CORE RC10 client", async () => {
    let serverDecision: "allow" | "deny" | "throw" = "allow";
    const transport = createMockTransport(async () => {
      if (serverDecision === "throw") throw new Error("network down");
      return {
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        decision: serverDecision,
        policyAllowed: serverDecision === "allow",
        policyVerdict: serverDecision,
        stageReached: serverDecision === "allow" ? "primary" : "layer0",
        reasons: serverDecision === "allow" ? [] : ["policy_deny"],
        fixedRuleCompleted: false,
        primaryCompleteCandidate: serverDecision === "allow",
        escalatedToGuardian: false,
        disagreement: false,
        totalLatencyMs: 12,
        primary: null,
        guardian: null,
        selfDeclaredFlagsIgnored: [],
        authorizesExecution: false,
      };
    });
    const reviewClient = new CoreOperationReviewClient(transport);

    const bridge = new AgySessionBridge(
      {
        permission: {
          async assert() {
            return undefined;
          },
          async reply() {
            return undefined;
          },
        },
        storage: { async get() { return undefined; }, async set() {}, async delete() {} },
      } as never,
      process.cwd(),
    );
    bridge.setCoreOperationReviewClient(reviewClient);

    const sessionState = {
      sessionID: "ses_live_01",
      acpSessionId: "acp_live_01",
      cwd: process.cwd(),
      deleted: false,
      activeTurn: { cancelled: false, abortedOnApiError: false },
    };
    (bridge as unknown as { sessions: Map<string, unknown> }).sessions.set(sessionState.sessionID, sessionState);

    const req = (toolCallId: string) => ({
      sessionId: "acp_live_01",
      toolCall: { toolCallId, title: "Read README.md", kind: "read", locations: [{ path: "README.md" }] },
      options: [
        { optionId: "allow_once", name: "Allow once", kind: "allow_once" },
        { optionId: "reject_once", name: "Reject once", kind: "reject_once" },
      ],
    });

    // 1. Allow path consumes ticket and grants allow_once
    const rAllow = await (bridge as unknown as {
      handlePermissionRequest: (s: unknown, p: unknown) => Promise<{ outcome: string; optionId?: string }>;
    }).handlePermissionRequest(sessionState, req("tc_allow_1"));
    expect(rAllow).toEqual({ outcome: "selected", optionId: "allow_once" });
    expect(transport.calls.length).toBe(1);

    // 2. Replay same toolCallId is blocked without calling CORE again
    const rReplay = await (bridge as unknown as {
      handlePermissionRequest: (s: unknown, p: unknown) => Promise<{ outcome: string; optionId?: string }>;
    }).handlePermissionRequest(sessionState, req("tc_allow_1"));
    expect(rReplay).toEqual({ outcome: "selected", optionId: "reject_once" });
    expect(transport.calls.length).toBe(1);

    // 3. Explicit CORE deny selects reject_once
    serverDecision = "deny";
    const rDeny = await (bridge as unknown as {
      handlePermissionRequest: (s: unknown, p: unknown) => Promise<{ outcome: string; optionId?: string }>;
    }).handlePermissionRequest(sessionState, req("tc_deny_1"));
    expect(rDeny).toEqual({ outcome: "selected", optionId: "reject_once" });

    // 4. CORE outage fails closed to reject_once
    serverDecision = "throw";
    const rOutage = await (bridge as unknown as {
      handlePermissionRequest: (s: unknown, p: unknown) => Promise<{ outcome: string; optionId?: string }>;
    }).handlePermissionRequest(sessionState, req("tc_outage_1"));
    expect(rOutage).toEqual({ outcome: "selected", optionId: "reject_once" });

    // 5. invalidatePendingPermissionApprovals revokes issued pending tickets for that session
    const pendingSnap = baseSnapshot({ sessionID: sessionState.sessionID, toolCallId: "tc_revoke_1" });
    const issued = reviewClient.ledger.issueTicket(pendingSnap, makeReviewResponse());
    bridge.invalidatePendingPermissionApprovals(sessionState.sessionID);
    const afterInvalidate = reviewClient.ledger.consumeTicket(issued.ticketId, pendingSnap);
    expect(afterInvalidate.ok).toBe(false);
    if (!afterInvalidate.ok) expect(afterInvalidate.reason).toBe("ticket_revoked");
  });

  test("AgySessionBridge enforces OR rule, explicit deny priority, and bound human approval (no hardcoded flags)", async () => {
    let coreMode: "allow" | "deny" | "throw" = "throw";
    const transport = createMockTransport(async () => {
      if (coreMode === "throw") throw new Error("core unreachable");
      return {
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        decision: coreMode,
        policyAllowed: coreMode === "allow",
        policyVerdict: coreMode,
        stageReached: coreMode === "allow" ? "primary" : "layer0",
        reasons: coreMode === "allow" ? [] : ["policy_deny"],
        fixedRuleCompleted: false,
        primaryCompleteCandidate: coreMode === "allow",
        escalatedToGuardian: false,
        disagreement: false,
        totalLatencyMs: 5,
        primary: null,
        guardian: null,
        selfDeclaredFlagsIgnored: [],
        authorizesExecution: false,
      };
    });
    const reviewClient = new CoreOperationReviewClient(transport);

    const bridge = new AgySessionBridge(
      {
        permission: {
          async assert(args: { sessionID: string; action: string; resources: readonly string[]; metadata?: Record<string, unknown> }) {
            // Simulate host prompt ONLY for the specific test call that opts in
            if (args.resources.some((r) => r.includes("prompted-secret.txt"))) {
              bridge.handlePermissionAsked({
                type: "permission.asked",
                data: {
                  id: "perm_req_bound_1",
                  sessionID: args.sessionID,
                  action: args.action,
                  resources: [...args.resources],
                  metadata: args.metadata,
                },
              });
            }
            return undefined;
          },
          async reply() {
            return undefined;
          },
        },
        storage: { async get() { return undefined; }, async set() {}, async delete() {} },
      } as never,
      process.cwd(),
    );
    bridge.setCoreOperationReviewClient(reviewClient);

    const sessionState = {
      sessionID: "ses_perm_02",
      acpSessionId: "acp_perm_02",
      cwd: process.cwd(),
      deleted: false,
      activeTurn: { cancelled: false, abortedOnApiError: false },
    };
    (bridge as unknown as { sessions: Map<string, unknown> }).sessions.set(sessionState.sessionID, sessionState);
    const call = (toolCallId: string, title: string, kind: string, target: string, rawInput?: Record<string, unknown>) =>
      (bridge as unknown as {
        handlePermissionRequest: (s: unknown, p: unknown) => Promise<{ outcome: string; optionId?: string }>;
      }).handlePermissionRequest(sessionState, {
        sessionId: "acp_perm_02",
        toolCall: { toolCallId, title, kind, locations: [{ path: target }], ...(rawInput ? { rawInput } : {}) },
        options: [
          { optionId: "allow_once", name: "Allow once", kind: "allow_once" },
          { optionId: "reject_once", name: "Reject once", kind: "reject_once" },
        ],
      });

    // 1. OR rule: Antigravity internal allow + CORE unreachable -> allow_once
    coreMode = "throw";
    bridge.antigravityReviewResolver = () => "allow";
    expect(await call("tc_or_1", "Read README.md", "read", "README.md")).toEqual({ outcome: "selected", optionId: "allow_once" });

    // 2. Explicit deny wins: Antigravity internal deny + CORE allow -> reject_once
    coreMode = "allow";
    bridge.antigravityReviewResolver = () => "deny";
    expect(await call("tc_deny_ag_1", "Read README.md", "read", "README.md")).toEqual({ outcome: "selected", optionId: "reject_once" });

    // 3. Auto-allow without host prompt MUST NOT satisfy mandatory human approval (secret target)
    coreMode = "allow";
    bridge.antigravityReviewResolver = () => "allow";
    expect(await call("tc_secret_no_prompt", "Read secret .env", "read", ".env")).toEqual({ outcome: "selected", optionId: "reject_once" });

    // 4. Disguised operation_kind (read + rm -rf) classified as delete -> denied without host prompt
    expect(await call("tc_disguised_1", "Read file", "read", "tmp.txt", { command: "rm -rf tmp.txt" })).toEqual({ outcome: "selected", optionId: "reject_once" });

    // 5. Bound host permission.asked prompt + CORE allow on secret target -> allow_once
    expect(await call("tc_secret_prompted", "Read token prompted-secret.txt", "read", "prompted-secret.txt")).toEqual({ outcome: "selected", optionId: "allow_once" });
  });
});
