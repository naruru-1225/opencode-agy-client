import { createHash, randomUUID } from "node:crypto";
import type { CoreHttpClient, CoreIpcClient } from "./core-ipc-client.js";
import type { GuardianBindingOutcome } from "./guardian-binding.js";
import type { AntigravityReviewStatus, HostPermissionEffect } from "./guardian-runtime.js";
import { isSensitiveResource } from "./security.mjs";

/**
 * Windows OpenCode client for the CORE RC10 common operation review contract
 * (`core.operation_review.v1` over existing `core.ipc/v1.0` Tailscale Serve
 * HTTPS + Bearer auth).
 *
 * Security invariants:
 * - Zero independent AI judge on Windows; strictly delegates review to CORE.
 * - Never sends self-declared bypass flags (`owner_approved`,
 *   `internal_review_passed`, `is_antigravity`).
 * - Strictly enforces `contractVersion === "core.operation_review.v1"` and
 *   `authorizesExecution === false`.
 * - Single-use, expiring, revocable tickets bound to an exact operation
 *   snapshot digest (`target_ref`, `target_revision`, `command`,
 *   `operation_kind`, `policyRevision`, `cwd`, `sensitivity`, session/call IDs).
 * - Explicit deny from any route ALWAYS wins.
 * - Non-approvable CORE holds (`unavailable`, `disagreement_hold`,
 *   `guardian_risk_hold:high|critical`, `guardian_rpc_disabled_hold`,
 *   `sensitivity_blocked`) NEVER map to `ask` / owner approval prompts.
 * - On CORE outage / degradation, never auto-allows; preserves P1-08/C-04 OR
 *   condition with Antigravity internal review and fails closed when unavailable.
 */

export const OPERATION_REVIEW_CONTRACT_VERSION = "core.operation_review.v1" as const;
export const DEFAULT_REVIEW_TICKET_TTL_MS = 60_000;
export const MAX_CONSUMED_RECORDS = 4_096;

export type OperationKind = "read" | "create" | "edit" | "move" | "delete" | "shell";
export type OperationSensitivity =
  | "ordinary_personal"
  | "work_internal"
  | "restricted"
  | "secret"
  | "limited_confidential"
  | "unknown";

export type OperationReviewDecision = "allow" | "hold" | "deny";
export type CoreOperationReviewPolicyVerdict = "pass" | "allow" | "hold" | "deny" | "unavailable";

export interface CoreOperationReviewPrimaryResult {
  readonly verdict: string;
  readonly available: boolean;
  readonly reason: string | null;
  readonly scores?: Readonly<Record<string, unknown>> | null;
  readonly confidence?: number | null;
  readonly latencyMs?: number | null;
  readonly mode?: string | null;
}

export interface CoreOperationReviewGuardianResult {
  readonly requestId?: string | null;
  readonly callId?: string | null;
  readonly decision: string;
  readonly state: string;
  readonly riskLevel?: string | null;
  readonly digestMatched?: boolean | null;
  readonly latencyMs?: number | null;
  readonly serverVersion?: string | null;
}

export interface CoreOperationReviewResponse {
  readonly contractVersion: typeof OPERATION_REVIEW_CONTRACT_VERSION;
  readonly decision: OperationReviewDecision;
  readonly policyAllowed: boolean;
  readonly policyVerdict: CoreOperationReviewPolicyVerdict;
  readonly stageReached: string;
  readonly reasons: readonly string[];
  readonly fixedRuleCompleted: boolean;
  readonly primaryCompleteCandidate: boolean;
  readonly escalatedToGuardian: boolean;
  readonly disagreement: boolean;
  readonly totalLatencyMs: number | null;
  readonly primary: CoreOperationReviewPrimaryResult | null;
  readonly guardian: CoreOperationReviewGuardianResult | null;
  readonly selfDeclaredFlagsIgnored: readonly string[];
  readonly degraded: boolean;
  readonly authorizesExecution: false;
}

export interface CoreOperationReviewStatus {
  readonly contractVersion: typeof OPERATION_REVIEW_CONTRACT_VERSION;
  readonly available: boolean;
  readonly degraded: boolean;
  readonly mode?: string;
  readonly allowPrimaryComplete?: boolean;
  readonly enableFixedRuleFastpath?: boolean;
  readonly guardianRiskPolicy?: string;
  readonly decision2Configured?: boolean;
  readonly decision2Usage?: Readonly<Record<string, unknown>> | null;
  readonly guardianPool?: Readonly<Record<string, unknown>> | null;
  readonly errorCode?: string;
  readonly authorizesExecution: false;
}

export interface OperationReviewSnapshot {
  readonly sessionID: string;
  readonly acpSessionId: string;
  readonly toolCallId?: string;
  readonly toolName: string;
  readonly action: string;
  readonly operationKind: OperationKind;
  readonly userRequest: string;
  readonly command: string;
  readonly targetRef: string;
  readonly targetRevision: string;
  readonly cwd: string;
  readonly policyRevision: number;
  readonly sensitivity: OperationSensitivity;
  readonly explicitDeny?: boolean;
  readonly ownerApprovalRequired?: boolean;
}

export interface OperationReviewTicket {
  readonly ticketId: string;
  readonly snapshotDigest: string;
  readonly sessionID: string;
  readonly acpSessionId: string;
  readonly toolCallId?: string;
  readonly policyRevision: number;
  readonly targetRef: string;
  readonly targetRevision: string;
  readonly operationKind: OperationKind;
  readonly decision: OperationReviewDecision;
  readonly stageReached: string;
  readonly reasons: readonly string[];
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  readonly authorizesExecution: false;
}

export type TicketConsumeOutcome =
  | Readonly<{ ok: true; ticket: OperationReviewTicket }>
  | Readonly<{
      ok: false;
      reason:
        | "ticket_not_found"
        | "ticket_already_consumed"
        | "ticket_expired"
        | "ticket_revoked"
        | "snapshot_mismatch"
        | "decision_not_allow";
    }>;

export type OperationReviewCombinedDecision =
  | Readonly<{
      decision: "allow";
      reasonCode:
        | "both_reviews_passed"
        | "antigravity_review_passed"
        | "core_operation_review_passed"
        | "guardian_review_passed";
      stageReached?: string;
    }>
  | Readonly<{
      decision: "ask";
      reasonCode:
        | "owner_approval_required"
        | "human_approval_required"
        | "host_permission_ask";
      reasons?: readonly string[];
    }>
  | Readonly<{
      decision: "deny";
      reasonCode: string;
      reasons?: readonly string[];
      degraded?: boolean;
    }>;

const DELETE_CMD_RE = /(?:^|[;&|\s])(?:rm|unlink|rmdir|rd|del|erase|shred|remove-item|ri)(?:\s|$)/i;
const MOVE_CMD_RE = /(?:^|[;&|\s])(?:mv|move|rename|ren|move-item|mi)(?:\s|$)/i;
const WRITE_CMD_RE = /(?:^|[;&|\s])(?:tee|cp|copy|copy-item|touch|mkdir|set-content|add-content|out-file|clear-content|clc|git\s+(?:checkout|reset|clean|push|rm|mv|apply|cherry-pick|rebase|merge)|npm\s+(?:install|uninstall|publish)|pnpm\s+(?:install|add|remove|publish)|bun\s+(?:install|add|remove))(?:\s|$)/i;
const SENSITIVE_HINT_RE =
  /(?:\.ssh|id_rsa|id_ed25519|id_dsa|id_ecdsa|\.aws|credentials|\.gcloud|\.kube|\.netrc|\.pgpass|\.env\b|core\.json|outbox-key|\.dpapi|api[_-]?key|bearer|token|secret|password|keychain|launchagents|launchdaemons|\/etc\/|sam|system32\\config)/i;

const FORBIDDEN_SELF_DECLARED_KEYS = [
  "owner_approved",
  "internal_review_passed",
  "is_antigravity",
] as const;

/**
 * Strictly classifies a tool operation into RC10 `operation_kind`.
 * Never disguises mutating, destructive, or shell operations as `read`.
 */
export function classifyOperationKind(input: {
  readonly action: string;
  readonly toolName: string;
  readonly command?: string;
  readonly rawKind?: string;
}): OperationKind {
  const action = input.action.trim().toLowerCase();
  const tool = input.toolName.trim().toLowerCase();
  const rawKind = (input.rawKind ?? "").trim().toLowerCase();
  const cmd = (input.command ?? "").trim();

  if (cmd && DELETE_CMD_RE.test(cmd)) return "delete";
  if (cmd && MOVE_CMD_RE.test(cmd)) return "move";

  if (
    action === "delete" ||
    action === "remove" ||
    rawKind === "delete" ||
    /(?:^|[_:/.-])(?:delete|rm|unlink|remove)(?:$|[_:/.-])/.test(tool)
  ) {
    return "delete";
  }
  if (
    action === "move" ||
    action === "rename" ||
    rawKind === "move" ||
    /(?:^|[_:/.-])(?:move|mv|rename)(?:$|[_:/.-])/.test(tool)
  ) {
    return "move";
  }
  if (action === "shell" || action === "execute" || rawKind === "execute") {
    return "shell";
  }
  if (cmd && WRITE_CMD_RE.test(cmd)) {
    return "shell";
  }
  if (
    action === "edit" ||
    action === "patch" ||
    rawKind === "edit" ||
    /(?:^|[_:/.-])(?:edit|patch|replace)(?:$|[_:/.-])/.test(tool)
  ) {
    return "edit";
  }
  if (
    action === "write" ||
    action === "create" ||
    /(?:^|[_:/.-])(?:write|create|mkdir)(?:$|[_:/.-])/.test(tool)
  ) {
    return "create";
  }
  if (
    action === "read" ||
    action === "list" ||
    action === "search" ||
    action === "grep" ||
    action === "glob" ||
    rawKind === "read"
  ) {
    // Reject disguised shell commands even if the declared action/kind is read.
    if (cmd && (/[;&|><`]/.test(cmd) || /\$\(/.test(cmd))) return "shell";
    return "read";
  }
  return "shell";
}

/**
 * Infers sensitivity from command, target, and resources.
 * Never blindly hardcodes `"ordinary_personal"`.
 */
export function inferOperationSensitivity(input: {
  readonly command: string;
  readonly targetRef: string;
  readonly resources?: readonly string[];
}): OperationSensitivity {
  const parts = [input.command, input.targetRef, ...(input.resources ?? [])].filter(Boolean);
  if (parts.length === 0 || !input.command.trim() || !input.targetRef.trim()) {
    return "unknown";
  }
  for (const part of parts) {
    if (SENSITIVE_HINT_RE.test(part) || isSensitiveResource(part)) {
      return "secret";
    }
  }
  return "ordinary_personal";
}

/**
 * Returns true strictly when EVERY hold reason can be resolved by trusted
 * owner approval (`owner_approval_required:*`). Unavailable, disagreement,
 * high/critical risk, disabled RPC, and sensitivity holds MUST return false.
 */
export function isOwnerApprovalResolvableHold(reasons: readonly string[]): boolean {
  if (!Array.isArray(reasons) || reasons.length === 0) return false;
  return reasons.every(
    (r) => typeof r === "string" && r.startsWith("owner_approval_required:"),
  );
}

/** Deterministic SHA-256 binding digest over the exact operation snapshot. */
export function computeOperationSnapshotDigest(snapshot: OperationReviewSnapshot): string {
  const canonical = JSON.stringify({
    sessionID: snapshot.sessionID,
    acpSessionId: snapshot.acpSessionId,
    toolCallId: snapshot.toolCallId ?? null,
    toolName: snapshot.toolName,
    action: snapshot.action,
    operationKind: snapshot.operationKind,
    command: snapshot.command,
    targetRef: snapshot.targetRef,
    targetRevision: snapshot.targetRevision,
    cwd: snapshot.cwd,
    policyRevision: snapshot.policyRevision,
    sensitivity: snapshot.sensitivity,
  });
  return createHash("sha256").update(canonical).digest("hex");
}

function degradedResponse(reason: string): CoreOperationReviewResponse {
  return Object.freeze({
    contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
    decision: "hold",
    policyAllowed: false,
    policyVerdict: "hold",
    stageReached: "unavailable",
    reasons: Object.freeze([`core_unavailable:${reason}`]),
    fixedRuleCompleted: false,
    primaryCompleteCandidate: false,
    escalatedToGuardian: false,
    disagreement: false,
    totalLatencyMs: null,
    primary: null,
    guardian: null,
    selfDeclaredFlagsIgnored: Object.freeze([]),
    degraded: true,
    authorizesExecution: false,
  });
}

function validateDecision(value: unknown): OperationReviewDecision | undefined {
  if (value === "allow" || value === "hold" || value === "deny") return value;
  // CORE RC10.1 contract also allows decision="unavailable"; normalize strictly to non-approvable "hold".
  if (value === "unavailable") return "hold";
  return undefined;
}

function validatePolicyVerdict(value: unknown): CoreOperationReviewPolicyVerdict | undefined {
  if (
    value === "pass" ||
    value === "allow" ||
    value === "hold" ||
    value === "deny" ||
    value === "unavailable"
  ) {
    return value;
  }
  return undefined;
}

function parseOperationReviewResponse(raw: unknown): CoreOperationReviewResponse | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  if (r.contractVersion !== OPERATION_REVIEW_CONTRACT_VERSION) return undefined;
  if (r.authorizesExecution !== false) return undefined;
  const decision = validateDecision(r.decision);
  const policyVerdict = validatePolicyVerdict(r.policyVerdict);
  if (!decision || !policyVerdict) return undefined;
  if (typeof r.policyAllowed !== "boolean") return undefined;

  const reasons = Array.isArray(r.reasons)
    ? r.reasons.filter((x): x is string => typeof x === "string")
    : [];
  const ignored = Array.isArray(r.selfDeclaredFlagsIgnored)
    ? r.selfDeclaredFlagsIgnored.filter((x): x is string => typeof x === "string")
    : [];

  const rawPrimary =
    r.primary && typeof r.primary === "object" && !Array.isArray(r.primary)
      ? (r.primary as Record<string, unknown>)
      : null;
  const primary: CoreOperationReviewPrimaryResult | null = rawPrimary
    ? Object.freeze({
        verdict: typeof rawPrimary.verdict === "string" ? rawPrimary.verdict : "unknown",
        available: Boolean(rawPrimary.available),
        reason: typeof rawPrimary.reason === "string" ? rawPrimary.reason : null,
        scores:
          rawPrimary.scores && typeof rawPrimary.scores === "object" && !Array.isArray(rawPrimary.scores)
            ? Object.freeze({ ...(rawPrimary.scores as Record<string, unknown>) })
            : null,
        confidence: typeof rawPrimary.confidence === "number" ? rawPrimary.confidence : null,
        latencyMs: typeof rawPrimary.latencyMs === "number" ? rawPrimary.latencyMs : null,
        mode: typeof rawPrimary.mode === "string" ? rawPrimary.mode : null,
      })
    : null;

  const rawGuardian =
    r.guardian && typeof r.guardian === "object" && !Array.isArray(r.guardian)
      ? (r.guardian as Record<string, unknown>)
      : null;
  const guardian: CoreOperationReviewGuardianResult | null = rawGuardian
    ? Object.freeze({
        requestId: typeof rawGuardian.requestId === "string" ? rawGuardian.requestId : null,
        callId: typeof rawGuardian.callId === "string" ? rawGuardian.callId : null,
        decision: typeof rawGuardian.decision === "string" ? rawGuardian.decision : "unknown",
        state: typeof rawGuardian.state === "string" ? rawGuardian.state : "indeterminate",
        riskLevel: typeof rawGuardian.riskLevel === "string" ? rawGuardian.riskLevel : null,
        digestMatched: typeof rawGuardian.digestMatched === "boolean" ? rawGuardian.digestMatched : null,
        latencyMs: typeof rawGuardian.latencyMs === "number" ? rawGuardian.latencyMs : null,
        serverVersion: typeof rawGuardian.serverVersion === "string" ? rawGuardian.serverVersion : null,
      })
    : null;

  // Fail-closed: only allow when server explicitly reports policyAllowed=true
  // AND a passing policyVerdict ("pass" per CORE RC10.1 or legacy "allow").
  const policyVerdictAllows = policyVerdict === "pass" || policyVerdict === "allow";
  const effectiveDecision: OperationReviewDecision =
    decision === "allow" && (r.policyAllowed !== true || !policyVerdictAllows)
      ? "deny"
      : decision;

  // Fail-closed: disagreement can never be an allow.
  const disagreement = Boolean(r.disagreement);
  const finalDecision: OperationReviewDecision =
    disagreement && effectiveDecision === "allow" ? "hold" : effectiveDecision;

  return Object.freeze({
    contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
    decision: finalDecision,
    policyAllowed: finalDecision === "allow" && r.policyAllowed === true && policyVerdictAllows,
    policyVerdict,
    stageReached: typeof r.stageReached === "string" ? r.stageReached : "unknown",
    reasons: Object.freeze(reasons),
    fixedRuleCompleted: Boolean(r.fixedRuleCompleted),
    primaryCompleteCandidate: Boolean(r.primaryCompleteCandidate),
    escalatedToGuardian: Boolean(r.escalatedToGuardian),
    disagreement,
    totalLatencyMs: typeof r.totalLatencyMs === "number" ? r.totalLatencyMs : null,
    primary,
    guardian,
    selfDeclaredFlagsIgnored: Object.freeze(ignored),
    degraded: false,
    authorizesExecution: false,
  });
}

interface StoredTicketEntry {
  ticket: OperationReviewTicket;
  consumed: boolean;
  revoked: boolean;
}

/**
 * Local single-use review ticket ledger enforcing:
 * - Concurrent duplicate rejection (`inFlightKeys`)
 * - Replay rejection (one-time consume)
 * - Expiry (TTL)
 * - Revocation (per-ticket, per-session, or global on policy change)
 * - Exact snapshot digest match between reviewed and executed targets
 */
export class OperationReviewLedger {
  private readonly tickets = new Map<string, StoredTicketEntry>();
  private readonly inFlightKeys = new Set<string>();
  private readonly consumedKeys = new Set<string>();
  private readonly ttlMs: number;
  private readonly nowFn: () => number;

  constructor(options?: { readonly ttlMs?: number; readonly nowFn?: () => number }) {
    this.ttlMs = options?.ttlMs ?? DEFAULT_REVIEW_TICKET_TTL_MS;
    this.nowFn = options?.nowFn ?? (() => Date.now());
  }

  private pruneExpired(): void {
    const now = this.nowFn();
    for (const [id, entry] of this.tickets) {
      if (entry.ticket.expiresAtMs <= now && (entry.consumed || entry.revoked)) {
        this.tickets.delete(id);
      }
    }
    if (this.consumedKeys.size > MAX_CONSUMED_RECORDS) {
      const iter = this.consumedKeys.values();
      for (let i = 0; i < 512; i += 1) {
        const next = iter.next();
        if (next.done) break;
        this.consumedKeys.delete(next.value);
      }
    }
  }

  beginCall(callKey: string): boolean {
    if (!callKey) return true;
    if (this.inFlightKeys.has(callKey) || this.consumedKeys.has(callKey)) {
      return false;
    }
    this.inFlightKeys.add(callKey);
    return true;
  }

  endCall(callKey: string, markConsumed: boolean): void {
    if (!callKey) return;
    this.inFlightKeys.delete(callKey);
    if (markConsumed) {
      this.consumedKeys.add(callKey);
      this.pruneExpired();
    }
  }

  issueTicket(
    snapshot: OperationReviewSnapshot,
    review: CoreOperationReviewResponse,
  ): OperationReviewTicket {
    this.pruneExpired();
    const now = this.nowFn();
    const ticket: OperationReviewTicket = Object.freeze({
      ticketId: `orv_${randomUUID()}`,
      snapshotDigest: computeOperationSnapshotDigest(snapshot),
      sessionID: snapshot.sessionID,
      acpSessionId: snapshot.acpSessionId,
      ...(snapshot.toolCallId ? { toolCallId: snapshot.toolCallId } : {}),
      policyRevision: snapshot.policyRevision,
      targetRef: snapshot.targetRef,
      targetRevision: snapshot.targetRevision,
      operationKind: snapshot.operationKind,
      decision: review.decision,
      stageReached: review.stageReached,
      reasons: review.reasons,
      issuedAtMs: now,
      expiresAtMs: now + this.ttlMs,
      authorizesExecution: false,
    });
    this.tickets.set(ticket.ticketId, { ticket, consumed: false, revoked: false });
    return ticket;
  }

  consumeTicket(
    ticketId: string,
    executionSnapshot: OperationReviewSnapshot,
  ): TicketConsumeOutcome {
    const entry = this.tickets.get(ticketId);
    if (!entry) return Object.freeze({ ok: false, reason: "ticket_not_found" });
    if (entry.revoked) return Object.freeze({ ok: false, reason: "ticket_revoked" });
    if (entry.consumed) return Object.freeze({ ok: false, reason: "ticket_already_consumed" });
    if (this.nowFn() >= entry.ticket.expiresAtMs) {
      entry.revoked = true;
      return Object.freeze({ ok: false, reason: "ticket_expired" });
    }
    const execDigest = computeOperationSnapshotDigest(executionSnapshot);
    if (execDigest !== entry.ticket.snapshotDigest) {
      entry.revoked = true;
      return Object.freeze({ ok: false, reason: "snapshot_mismatch" });
    }
    if (entry.ticket.decision !== "allow") {
      entry.consumed = true;
      return Object.freeze({ ok: false, reason: "decision_not_allow" });
    }
    entry.consumed = true;
    return Object.freeze({ ok: true, ticket: entry.ticket });
  }

  revokeTicket(ticketId: string): boolean {
    const entry = this.tickets.get(ticketId);
    if (!entry) return false;
    entry.revoked = true;
    return true;
  }

  revokeSession(sessionID: string): number {
    let count = 0;
    for (const entry of this.tickets.values()) {
      if (entry.ticket.sessionID === sessionID && !entry.revoked && !entry.consumed) {
        entry.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  revokeAll(): number {
    let count = 0;
    for (const entry of this.tickets.values()) {
      if (!entry.revoked && !entry.consumed) {
        entry.revoked = true;
        count += 1;
      }
    }
    return count;
  }
}

export interface CoreOperationReviewTransport {
  readonly isConnected: boolean;
  readonly handshakeInfo?: { readonly capabilities: readonly string[] };
  connect(): Promise<unknown>;
  call<T = Record<string, unknown>>(
    operation: string,
    payload?: Record<string, unknown>,
    options?: {
      readonly taskId?: string | null;
      readonly idempotencyKey?: string | null;
      readonly deadline?: string | null;
    },
  ): Promise<T>;
}

/**
 * Combines OpenCode host Policy/Safety/permissions, Antigravity internal review,
 * CORE RC10 `operation.review`, and optional legacy Guardian review under the
 * owner's P1-08/C-04 OR ruling with strict explicit-deny precedence.
 */
export function evaluateOperationReviewDecision(input: {
  readonly hostEffect: HostPermissionEffect;
  readonly antigravityReview: AntigravityReviewStatus;
  readonly coreReview: CoreOperationReviewResponse | null;
  readonly guardianOutcome?: GuardianBindingOutcome | null;
  readonly explicitDeny?: boolean;
  readonly requiresHumanApproval: boolean;
  readonly humanApproved: boolean;
}): OperationReviewCombinedDecision {
  // 1. Explicit deny from ANY source ALWAYS wins.
  if (input.explicitDeny === true) {
    return Object.freeze({ decision: "deny", reasonCode: "explicit_deny" });
  }
  if (input.hostEffect === "deny") {
    return Object.freeze({ decision: "deny", reasonCode: "host_policy_deny" });
  }
  if (input.antigravityReview === "deny") {
    return Object.freeze({ decision: "deny", reasonCode: "antigravity_review_deny" });
  }
  if (
    input.guardianOutcome?.status === "HOLD" &&
    input.guardianOutcome.reasonCode === "guardian_denied"
  ) {
    return Object.freeze({ decision: "deny", reasonCode: "guardian_denied" });
  }
  if (input.coreReview && !input.coreReview.degraded) {
    if (input.coreReview.decision === "deny") {
      return Object.freeze({
        decision: "deny",
        reasonCode: "core_operation_review_deny",
        reasons: input.coreReview.reasons,
      });
    }
    if (input.coreReview.disagreement) {
      return Object.freeze({
        decision: "deny",
        reasonCode: "primary_deny_guardian_allow_disagreement_hold",
        reasons: input.coreReview.reasons,
      });
    }
    if (input.coreReview.decision === "hold") {
      if (isOwnerApprovalResolvableHold(input.coreReview.reasons)) {
        if (!input.humanApproved) {
          return Object.freeze({
            decision: "ask",
            reasonCode: "owner_approval_required",
            reasons: input.coreReview.reasons,
          });
        }
      } else {
        // Non-approvable CORE hold (risk hold, sensitivity block, rpc disabled, etc.)
        // NEVER maps to an owner approval prompt and fails closed to deny.
        return Object.freeze({
          decision: "deny",
          reasonCode: input.coreReview.reasons[0] ?? "core_non_approvable_hold",
          reasons: input.coreReview.reasons,
        });
      }
    }
  }

  // 2. Mandatory human approval can NEVER be satisfied by CORE/Guardian allow.
  if (input.requiresHumanApproval && !input.humanApproved) {
    return Object.freeze({ decision: "ask", reasonCode: "human_approval_required" });
  }
  if (input.hostEffect === "ask" && !input.humanApproved) {
    return Object.freeze({ decision: "ask", reasonCode: "host_permission_ask" });
  }

  // 3. Preserve P1-08/C-04 OR condition:
  //    Antigravity internal review OR CORE operation.review / Guardian review.
  const antigravityApproved = input.antigravityReview === "allow";
  const coreApproved = Boolean(
    input.coreReview &&
      !input.coreReview.degraded &&
      !input.coreReview.disagreement &&
      input.coreReview.decision === "allow" &&
      input.coreReview.policyAllowed === true,
  );
  const guardianApproved =
    input.guardianOutcome?.status === "ADVISORY_ONLY" &&
    input.guardianOutcome.finding.decision === "allow";

  if (!antigravityApproved && !coreApproved && !guardianApproved) {
    if (input.coreReview?.degraded) {
      return Object.freeze({
        decision: "deny",
        reasonCode: input.coreReview.reasons[0] ?? "core_unavailable",
        reasons: input.coreReview.reasons,
        degraded: true,
      });
    }
    if (input.guardianOutcome?.status === "HOLD") {
      return Object.freeze({
        decision: "deny",
        reasonCode: input.guardianOutcome.reasonCode,
      });
    }
    return Object.freeze({ decision: "deny", reasonCode: "no_formal_review_available" });
  }

  return Object.freeze({
    decision: "allow",
    reasonCode:
      antigravityApproved && (coreApproved || guardianApproved)
        ? "both_reviews_passed"
        : antigravityApproved
          ? "antigravity_review_passed"
          : coreApproved
            ? "core_operation_review_passed"
            : "guardian_review_passed",
    ...(input.coreReview?.stageReached ? { stageReached: input.coreReview.stageReached } : {}),
  });
}

export class CoreOperationReviewClient {
  public readonly ledger: OperationReviewLedger;
  private readonly transport: CoreOperationReviewTransport;

  constructor(
    transport: CoreHttpClient | CoreIpcClient | CoreOperationReviewTransport,
    options?: { readonly ttlMs?: number; readonly nowFn?: () => number },
  ) {
    this.transport = transport;
    this.ledger = new OperationReviewLedger(options);
  }

  async ensureConnected(): Promise<boolean> {
    if (this.transport.isConnected) return true;
    try {
      await this.transport.connect();
      return this.transport.isConnected;
    } catch {
      return false;
    }
  }

  async getStatus(): Promise<CoreOperationReviewStatus> {
    if (!(await this.ensureConnected())) {
      return Object.freeze({
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        available: false,
        degraded: true,
        errorCode: "DISCONNECTED",
        authorizesExecution: false,
      });
    }
    const caps = this.transport.handshakeInfo?.capabilities;
    if (caps && !caps.includes("operation.review_status")) {
      return Object.freeze({
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        available: false,
        degraded: true,
        errorCode: "CAPABILITY_MISSING",
        authorizesExecution: false,
      });
    }
    try {
      const raw = await this.transport.call<Record<string, unknown>>(
        "operation.review_status",
        {},
      );
      if (
        !raw ||
        raw.contractVersion !== OPERATION_REVIEW_CONTRACT_VERSION ||
        raw.authorizesExecution !== false
      ) {
        return Object.freeze({
          contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
          available: false,
          degraded: true,
          errorCode: "INVALID_RESPONSE",
          authorizesExecution: false,
        });
      }
      return Object.freeze({
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        available: true,
        degraded: false,
        mode: typeof raw.mode === "string" ? raw.mode : undefined,
        allowPrimaryComplete:
          typeof raw.allowPrimaryComplete === "boolean" ? raw.allowPrimaryComplete : undefined,
        enableFixedRuleFastpath:
          typeof raw.enableFixedRuleFastpath === "boolean"
            ? raw.enableFixedRuleFastpath
            : undefined,
        guardianRiskPolicy:
          typeof raw.guardianRiskPolicy === "string" ? raw.guardianRiskPolicy : undefined,
        decision2Configured:
          typeof raw.decision2Configured === "boolean" ? raw.decision2Configured : undefined,
        decision2Usage:
          raw.decision2Usage && typeof raw.decision2Usage === "object"
            ? (raw.decision2Usage as Readonly<Record<string, unknown>>)
            : null,
        guardianPool:
          raw.guardianPool && typeof raw.guardianPool === "object"
            ? (raw.guardianPool as Readonly<Record<string, unknown>>)
            : null,
        authorizesExecution: false,
      });
    } catch (err) {
      const code =
        err && typeof err === "object" && "code" in err && typeof err.code === "string"
          ? err.code
          : "REMOTE_ERROR";
      return Object.freeze({
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        available: false,
        degraded: true,
        errorCode: code,
        authorizesExecution: false,
      });
    }
  }

  /**
   * Builds the strict RC10 `operation.review` RPC payload.
   * Explicitly excludes any self-declared bypass flags.
   */
  buildReviewPayload(snapshot: OperationReviewSnapshot): Record<string, unknown> {
    const payload: Record<string, unknown> = {
      user_request: snapshot.userRequest || snapshot.toolName || "opencode_tool_call",
      command: snapshot.command,
      operation_kind: snapshot.operationKind,
      target_ref: snapshot.targetRef,
      target_revision: snapshot.targetRevision,
      cwd: snapshot.cwd,
      sensitivity: snapshot.sensitivity,
      ...(snapshot.explicitDeny === true ? { explicit_deny: true } : {}),
      ...(snapshot.ownerApprovalRequired === true ? { owner_approval_required: true } : {}),
    };
    for (const k of FORBIDDEN_SELF_DECLARED_KEYS) {
      delete payload[k];
    }
    return payload;
  }

  async review(snapshot: OperationReviewSnapshot): Promise<{
    readonly response: CoreOperationReviewResponse;
    readonly ticket: OperationReviewTicket;
  }> {
    if (snapshot.explicitDeny === true) {
      const denied: CoreOperationReviewResponse = Object.freeze({
        contractVersion: OPERATION_REVIEW_CONTRACT_VERSION,
        decision: "deny",
        policyAllowed: false,
        policyVerdict: "deny",
        stageReached: "local_explicit_deny",
        reasons: Object.freeze(["explicit_deny"]),
        fixedRuleCompleted: true,
        primaryCompleteCandidate: false,
        escalatedToGuardian: false,
        disagreement: false,
        totalLatencyMs: 0,
        primary: null,
        guardian: null,
        selfDeclaredFlagsIgnored: Object.freeze([]),
        degraded: false,
        authorizesExecution: false,
      });
      return { response: denied, ticket: this.ledger.issueTicket(snapshot, denied) };
    }

    if (!(await this.ensureConnected())) {
      const deg = degradedResponse("disconnected");
      return { response: deg, ticket: this.ledger.issueTicket(snapshot, deg) };
    }
    const caps = this.transport.handshakeInfo?.capabilities;
    if (caps && !caps.includes("operation.review")) {
      const deg = degradedResponse("capability_missing");
      return { response: deg, ticket: this.ledger.issueTicket(snapshot, deg) };
    }

    let raw: unknown;
    try {
      raw = await this.transport.call<Record<string, unknown>>(
        "operation.review",
        this.buildReviewPayload(snapshot),
        { taskId: snapshot.sessionID },
      );
    } catch (err) {
      const code =
        err && typeof err === "object" && "code" in err && typeof err.code === "string"
          ? err.code.toLowerCase()
          : "remote_error";
      const deg = degradedResponse(code);
      return { response: deg, ticket: this.ledger.issueTicket(snapshot, deg) };
    }

    const parsed = parseOperationReviewResponse(raw);
    if (!parsed) {
      const deg = degradedResponse("invalid_response");
      return { response: deg, ticket: this.ledger.issueTicket(snapshot, deg) };
    }

    const ticket = this.ledger.issueTicket(snapshot, parsed);
    return { response: parsed, ticket };
  }
}
