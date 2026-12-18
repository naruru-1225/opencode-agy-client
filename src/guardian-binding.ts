import { types as utilTypes } from "node:util";

/**
 * Replaceable, non-runtime product boundary for the published CORE Guardian
 * contract (CORE 155b328; Mofuta preparation c6a6849).
 *
 * This module deliberately does not implement CORE request construction,
 * digest calculation, App Server transport, ACP hooks, or permission changes.
 * A future binding must inject CORE's shared request/adapter implementation.
 * No production module currently imports or registers this boundary.
 */
export const GUARDIAN_CONTRACT_SCHEMA_VERSION = "core.guardian.review.v1" as const;
/** Informational status only; this constant is not an activation or enforcement gate. */
export const GUARDIAN_PRODUCT_BINDING_STATUS = "HOLD" as const;

const MAX_INPUT_BYTES = 65_536;
const MAX_RATIONALE_BYTES = 4_096;
const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const TOOL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/u;
const SHA256_RE = /^[0-9a-f]{64}$/u;
const UNKNOWN_REASONS = new Set([
  "cancelled",
  "timeout",
  "communication_error",
  "server_error",
  "unsupported_capability",
  "malformed_response",
  "call_id_mismatch",
  "invalid_request",
]);
const RISK_LEVELS = new Set(["low", "medium", "high", "critical"]);
const USER_AUTHORIZATION_LEVELS = new Set(["unknown", "low", "medium", "high"]);

export type GuardianToolCall =
  | Readonly<{
      type: "function_call";
      name: string;
      call_id: string;
      arguments: string;
    }>
  | Readonly<{
      type: "custom_tool_call";
      name: string;
      call_id: string;
      input: string;
    }>;

/** Product facts captured before any possible operation; never infer Guardian's thread from an ACP session ID. */
export interface GuardianProductOperationSnapshot {
  readonly guardianThreadId: string;
  readonly toolCall: GuardianToolCall;
  readonly targetRef: string;
  readonly targetRevision: string;
  readonly policyVersion: string;
  readonly contextDigest: string;
}

/** The exact public CORE v1 request shape. The shared CORE adapter owns its construction and digest. */
export interface GuardianReviewRequest {
  readonly schemaVersion: typeof GUARDIAN_CONTRACT_SCHEMA_VERSION;
  readonly requestId: string;
  readonly threadId: string;
  readonly callId: string;
  readonly toolCall: GuardianToolCall;
  readonly targetRef: string;
  readonly targetRevision: string;
  readonly policyVersion: string;
  readonly contextDigest: string;
  readonly digest: string;
}

export type GuardianDecision = "allow" | "deny" | "unknown";
export type GuardianState = "complete" | "failed" | "indeterminate";
export type GuardianUnknownReason =
  | "cancelled"
  | "timeout"
  | "communication_error"
  | "server_error"
  | "unsupported_capability"
  | "malformed_response"
  | "call_id_mismatch"
  | "invalid_request";

/** The exact public CORE v1 result shape; a result is never an execution capability. */
export interface GuardianReviewResult {
  readonly schemaVersion: typeof GUARDIAN_CONTRACT_SCHEMA_VERSION;
  readonly requestId: string;
  readonly callId: string;
  readonly digest: string;
  readonly targetRef: string;
  readonly targetRevision: string;
  readonly policyVersion: string;
  readonly decision: GuardianDecision;
  readonly state: GuardianState;
  readonly reason: GuardianUnknownReason | null;
  readonly rationale: string | null;
  readonly riskLevel: "low" | "medium" | "high" | "critical" | null;
  readonly userAuthorization: "unknown" | "low" | "medium" | "high" | null;
  readonly serverVersion: string | null;
  readonly authorizesExecution: false;
}

/**
 * Thin injection point for a wrapper around CORE's public
 * GuardianReviewRequest + GuardianAdapter APIs. A production implementation
 * must delegate both methods to CORE; this interface cannot prove that a
 * request digest is authentic. No implementation is bundled here, and this is
 * not an App Server client.
 */
export interface GuardianCoreAdapterPort {
  createRequest(snapshot: GuardianProductOperationSnapshot): unknown;
  review(request: GuardianReviewRequest): Promise<unknown>;
}

export type GuardianHoldReason =
  | "binding_unavailable"
  | "invalid_product_snapshot"
  | "request_creation_failed"
  | "invalid_request"
  | "adapter_error"
  | "invalid_result"
  | "result_binding_mismatch"
  | "guardian_denied"
  | "guardian_unknown";

export type GuardianBindingOutcome =
  | Readonly<{
      status: "ADVISORY_ONLY";
      finding: GuardianReviewResult;
      authorizesExecution: false;
    }>
  | Readonly<{
      status: "HOLD";
      reasonCode: GuardianHoldReason;
      guardianReason?: GuardianUnknownReason;
      finding?: GuardianReviewResult;
      authorizesExecution: false;
    }>;

const SNAPSHOT_KEYS = [
  "guardianThreadId",
  "toolCall",
  "targetRef",
  "targetRevision",
  "policyVersion",
  "contextDigest",
] as const;
const REQUEST_KEYS = [
  "schemaVersion",
  "requestId",
  "threadId",
  "callId",
  "toolCall",
  "targetRef",
  "targetRevision",
  "policyVersion",
  "contextDigest",
  "digest",
] as const;
const RESULT_KEYS = [
  "schemaVersion",
  "requestId",
  "callId",
  "digest",
  "targetRef",
  "targetRevision",
  "policyVersion",
  "decision",
  "state",
  "reason",
  "rationale",
  "riskLevel",
  "userAuthorization",
  "serverVersion",
  "authorizesExecution",
] as const;

function readPlainDataRecord(
  value: unknown,
  expectedKeys?: readonly string[],
): Record<string, unknown> | undefined {
  try {
    if (
      value === null ||
      typeof value !== "object" ||
      Array.isArray(value) ||
      utilTypes.isProxy(value)
    ) {
      return undefined;
    }
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return undefined;
    const keys = Reflect.ownKeys(value);
    const stringKeys = keys.filter((key): key is string => typeof key === "string");
    if (stringKeys.length !== keys.length) return undefined;
    if (
      expectedKeys &&
      (stringKeys.length !== expectedKeys.length ||
        stringKeys.some((key) => !expectedKeys.includes(key)))
    ) {
      return undefined;
    }

    const record = Object.create(null) as Record<string, unknown>;
    for (const key of stringKeys) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (
        descriptor === undefined ||
        !Object.hasOwn(descriptor, "value") ||
        descriptor.enumerable !== true
      ) {
        return undefined;
      }
      record[key] = descriptor.value;
    }
    return record;
  } catch {
    return undefined;
  }
}

function matchesPattern(value: unknown, pattern: RegExp): value is string {
  if (typeof value !== "string") return false;
  const match = pattern.exec(value);
  return match?.[0] === value;
}

function isIdentifier(value: unknown): value is string {
  return matchesPattern(value, IDENTIFIER_RE);
}

function isBoundedUtf8Text(value: unknown, maxBytes: number, nonempty = true): value is string {
  if (typeof value !== "string" || (nonempty && value.length === 0)) return false;
  const bytes = Buffer.from(value, "utf8");
  return bytes.toString("utf8") === value && bytes.byteLength <= maxBytes;
}

function readToolCall(value: unknown): GuardianToolCall | undefined {
  const record = readPlainDataRecord(value);
  if (!record) return undefined;
  const commonValid =
    matchesPattern(record.name, TOOL_NAME_RE) &&
    isIdentifier(record.call_id);
  if (!commonValid) return undefined;

  if (record.type === "function_call") {
    const args = readPlainDataRecord(value, ["type", "name", "call_id", "arguments"]);
    if (
      !args ||
      !matchesPattern(args.name, TOOL_NAME_RE) ||
      !isIdentifier(args.call_id) ||
      !isBoundedUtf8Text(args.arguments, MAX_INPUT_BYTES)
    ) {
      return undefined;
    }
    return Object.freeze({
      type: "function_call",
      name: args.name,
      call_id: args.call_id,
      arguments: args.arguments,
    });
  }

  if (record.type === "custom_tool_call") {
    const custom = readPlainDataRecord(value, ["type", "name", "call_id", "input"]);
    if (
      !custom ||
      !matchesPattern(custom.name, TOOL_NAME_RE) ||
      !isIdentifier(custom.call_id) ||
      !isBoundedUtf8Text(custom.input, MAX_INPUT_BYTES)
    ) {
      return undefined;
    }
    return Object.freeze({
      type: "custom_tool_call",
      name: custom.name,
      call_id: custom.call_id,
      input: custom.input,
    });
  }
  return undefined;
}

function readSnapshot(value: unknown): GuardianProductOperationSnapshot | undefined {
  const record = readPlainDataRecord(value, SNAPSHOT_KEYS);
  if (
    !record ||
    !isIdentifier(record.guardianThreadId) ||
    !isIdentifier(record.targetRef) ||
    !isIdentifier(record.targetRevision) ||
    !isIdentifier(record.policyVersion) ||
    !matchesPattern(record.contextDigest, SHA256_RE)
  ) {
    return undefined;
  }
  const toolCall = readToolCall(record.toolCall);
  if (!toolCall) return undefined;
  return Object.freeze({
    guardianThreadId: record.guardianThreadId,
    toolCall,
    targetRef: record.targetRef,
    targetRevision: record.targetRevision,
    policyVersion: record.policyVersion,
    contextDigest: record.contextDigest,
  });
}

function sameToolCall(left: GuardianToolCall, right: GuardianToolCall): boolean {
  if (left.type !== right.type || left.name !== right.name || left.call_id !== right.call_id) return false;
  return left.type === "function_call" && right.type === "function_call"
    ? left.arguments === right.arguments
    : left.type === "custom_tool_call" &&
        right.type === "custom_tool_call" &&
        left.input === right.input;
}

function readBoundRequest(
  value: unknown,
  snapshot: GuardianProductOperationSnapshot,
): GuardianReviewRequest | undefined {
  // Structural binding only: CORE owns request validation and digest creation.
  const record = readPlainDataRecord(value, REQUEST_KEYS);
  if (
    !record ||
    record.schemaVersion !== GUARDIAN_CONTRACT_SCHEMA_VERSION ||
    !isIdentifier(record.requestId) ||
    !isIdentifier(record.threadId) ||
    !isIdentifier(record.callId) ||
    !isIdentifier(record.targetRef) ||
    !isIdentifier(record.targetRevision) ||
    !isIdentifier(record.policyVersion) ||
    !matchesPattern(record.contextDigest, SHA256_RE) ||
    !matchesPattern(record.digest, SHA256_RE)
  ) {
    return undefined;
  }

  const toolCall = readToolCall(record.toolCall);
  if (
    !toolCall ||
    record.threadId !== snapshot.guardianThreadId ||
    record.callId !== snapshot.toolCall.call_id ||
    !sameToolCall(toolCall, snapshot.toolCall) ||
    record.targetRef !== snapshot.targetRef ||
    record.targetRevision !== snapshot.targetRevision ||
    record.policyVersion !== snapshot.policyVersion ||
    record.contextDigest !== snapshot.contextDigest
  ) {
    return undefined;
  }

  return Object.freeze({
    schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
    requestId: record.requestId,
    threadId: record.threadId,
    callId: record.callId,
    toolCall,
    targetRef: record.targetRef,
    targetRevision: record.targetRevision,
    policyVersion: record.policyVersion,
    contextDigest: record.contextDigest,
    digest: record.digest,
  });
}

function readBoundResult(
  value: unknown,
  request: GuardianReviewRequest,
):
  | { readonly result: GuardianReviewResult }
  | { readonly reason: "invalid_result" | "result_binding_mismatch" } {
  const record = readPlainDataRecord(value, RESULT_KEYS);
  if (!record) return { reason: "invalid_result" };
  if (
    record.schemaVersion !== GUARDIAN_CONTRACT_SCHEMA_VERSION ||
    record.requestId !== request.requestId ||
    record.callId !== request.callId ||
    record.digest !== request.digest ||
    record.targetRef !== request.targetRef ||
    record.targetRevision !== request.targetRevision ||
    record.policyVersion !== request.policyVersion ||
    record.authorizesExecution !== false
  ) {
    return { reason: "result_binding_mismatch" };
  }

  const validCoreFields =
    (typeof record.decision === "string" &&
      ["allow", "deny", "unknown"].includes(record.decision)) &&
    (typeof record.state === "string" &&
      ["complete", "failed", "indeterminate"].includes(record.state)) &&
    (record.reason === null ||
      (typeof record.reason === "string" && UNKNOWN_REASONS.has(record.reason))) &&
    (record.rationale === null ||
      isBoundedUtf8Text(record.rationale, MAX_RATIONALE_BYTES, false)) &&
    (record.riskLevel === null ||
      (typeof record.riskLevel === "string" && RISK_LEVELS.has(record.riskLevel))) &&
    (record.userAuthorization === null ||
      (typeof record.userAuthorization === "string" &&
        USER_AUTHORIZATION_LEVELS.has(record.userAuthorization))) &&
    (record.serverVersion === null ||
      isBoundedUtf8Text(record.serverVersion, 128, false));
  const coherentOutcome =
    record.decision === "unknown"
      ? record.reason !== null && record.state !== "complete"
      : record.reason === null &&
        record.state === "complete" &&
        typeof record.rationale === "string" &&
        record.riskLevel !== null &&
        record.userAuthorization !== null;
  if (!validCoreFields || !coherentOutcome) return { reason: "invalid_result" };

  return {
    result: Object.freeze({
      schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
      requestId: record.requestId as string,
      callId: record.callId as string,
      digest: record.digest as string,
      targetRef: record.targetRef as string,
      targetRevision: record.targetRevision as string,
      policyVersion: record.policyVersion as string,
      decision: record.decision as GuardianDecision,
      state: record.state as GuardianState,
      reason: record.reason as GuardianUnknownReason | null,
      rationale: record.rationale as string | null,
      riskLevel: record.riskLevel as GuardianReviewResult["riskLevel"],
      userAuthorization: record.userAuthorization as GuardianReviewResult["userAuthorization"],
      serverVersion: record.serverVersion as string | null,
      authorizesExecution: false,
    }),
  };
}

function hold(
  reasonCode: GuardianHoldReason,
  additional: {
    readonly guardianReason?: GuardianUnknownReason;
    readonly finding?: GuardianReviewResult;
  } = {},
): GuardianBindingOutcome {
  return Object.freeze({
    status: "HOLD",
    reasonCode,
    ...additional,
    authorizesExecution: false,
  });
}

/**
 * Invoke only an explicitly injected adapter and return advisory data.
 * Even a valid allow is not permission. This function is not connected to ACP,
 * OpenCode permissions, or execution.
 */
export async function reviewGuardianOperation(
  operation: unknown,
  binding: GuardianCoreAdapterPort | null | undefined,
): Promise<GuardianBindingOutcome> {
  const snapshot = readSnapshot(operation);
  if (!snapshot) return hold("invalid_product_snapshot");

  try {
    if (
      !binding ||
      typeof binding.createRequest !== "function" ||
      typeof binding.review !== "function"
    ) {
      return hold("binding_unavailable");
    }
  } catch {
    return hold("binding_unavailable");
  }

  let requestValue: unknown;
  try {
    requestValue = binding.createRequest(snapshot);
  } catch {
    return hold("request_creation_failed");
  }
  const request = readBoundRequest(requestValue, snapshot);
  if (!request) return hold("invalid_request");

  let response: unknown;
  try {
    response = await binding.review(request);
  } catch {
    return hold("adapter_error");
  }

  const validated = readBoundResult(response, request);
  if ("reason" in validated) return hold(validated.reason);
  const finding = validated.result;
  if (finding.decision === "unknown") {
    return hold("guardian_unknown", {
      ...(finding.reason ? { guardianReason: finding.reason } : {}),
      finding,
    });
  }
  if (finding.decision === "deny") {
    return hold("guardian_denied", { finding });
  }
  return Object.freeze({
    status: "ADVISORY_ONLY",
    finding,
    authorizesExecution: false,
  });
}
