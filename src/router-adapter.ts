/**
 * Windows OpenCode adapter boundary for Router v1.4 R2.
 *
 * This module does NOT implement Router selection logic itself (owned by CORE).
 * It connects OpenCode's model catalog, Quota/HOLD/Safety states, approval
 * gates, and UI view model to an injected Router port.
 */

export type RouterProfile = "Economy" | "Balanced" | "Quality" | "Fast";

export type ModelSafetyStatus = "accepted" | "conditional" | "hold" | "blocked";

export interface RouterModelRegistryEntry {
  readonly providerID: string;
  readonly modelID: string;
  readonly effort?: string;
  readonly tier: string;
  readonly available: boolean;
  readonly safetyStatus: ModelSafetyStatus;
  readonly holdReason?: string;
  readonly quotaEligible: boolean;
  readonly quotaBucket?: string;
  readonly quotaPercentRemaining?: number | null;
}

export interface RouterRequest {
  readonly requestId: string;
  readonly profile: RouterProfile;
  readonly taskSummary: string;
  readonly currentModel?: {
    readonly providerID: string;
    readonly modelID: string;
    readonly effort?: string;
  };
  readonly registry: readonly RouterModelRegistryEntry[];
  readonly allowEscalation: boolean;
  readonly allowModelChange: boolean;
}

export interface RouterDecision {
  readonly requestId: string;
  readonly profile: RouterProfile;
  readonly selected: {
    readonly providerID: string;
    readonly modelID: string;
    readonly effort?: string;
  };
  readonly reason: string;
  readonly requiresEscalationApproval: boolean;
  readonly requiresModelChangeApproval: boolean;
  readonly fallbackFrom?: {
    readonly providerID: string;
    readonly modelID: string;
    readonly effort?: string;
    readonly reason: string;
  };
}

export interface RouterPort {
  decide(request: RouterRequest): Promise<RouterDecision>;
}

export type RouterAdapterOutcome =
  | Readonly<{
      status: "selected";
      decision: RouterDecision;
      entry: RouterModelRegistryEntry;
    }>
  | Readonly<{
      status: "awaiting_approval";
      approvalKind: "escalation" | "model_change" | "both";
      decision: RouterDecision;
      entry: RouterModelRegistryEntry;
    }>
  | Readonly<{
      status: "fallback_to_current";
      reason:
        | "router_unavailable"
        | "router_error"
        | "selected_model_unavailable"
        | "selected_model_hold"
        | "selected_model_quota_ineligible"
        | "selected_model_not_registered"
        | "decision_request_mismatch";
      currentModel: {
        readonly providerID: string;
        readonly modelID: string;
        readonly effort?: string;
      };
    }>
  | Readonly<{
      status: "unavailable";
      reason: string;
    }>;

export interface RouterUiOption {
  readonly id: `router:${RouterProfile}`;
  readonly profile: RouterProfile;
  readonly label: string;
}

export interface RouterUiSnapshot {
  readonly options: readonly RouterUiOption[];
  readonly activeProfile?: RouterProfile;
  readonly selectedModelLabel?: string;
  readonly selectionReason?: string;
  readonly awaitingApproval?: "escalation" | "model_change" | "both";
  readonly fallbackReason?: string;
  readonly quotaBlockedModels: readonly string[];
  readonly holdModels: readonly string[];
}

export const ROUTER_PROFILES: readonly RouterProfile[] = Object.freeze([
  "Economy",
  "Balanced",
  "Quality",
  "Fast",
]);

export function getRouterUiOptions(): readonly RouterUiOption[] {
  return Object.freeze(
    ROUTER_PROFILES.map((profile) =>
      Object.freeze({
        id: `router:${profile}` as const,
        profile,
        label: `Router (${profile})`,
      }),
    ),
  );
}

function findRegistryEntry(
  registry: readonly RouterModelRegistryEntry[],
  sel: { readonly providerID: string; readonly modelID: string; readonly effort?: string },
): RouterModelRegistryEntry | undefined {
  return registry.find(
    (e) =>
      e.providerID === sel.providerID &&
      e.modelID === sel.modelID &&
      (e.effort ?? undefined) === (sel.effort ?? undefined),
  );
}

function isSameModel(
  a: { readonly providerID: string; readonly modelID: string; readonly effort?: string } | undefined,
  b: { readonly providerID: string; readonly modelID: string; readonly effort?: string },
): boolean {
  if (!a) return false;
  return (
    a.providerID === b.providerID &&
    a.modelID === b.modelID &&
    (a.effort ?? undefined) === (b.effort ?? undefined)
  );
}

/**
 * Evaluate a Router v1.4 R2 decision safely against local registry, HOLD,
 * Safety, Quota, and approval constraints.
 * Never activates HOLD/blocked models or bypasses escalation/model-change approval.
 */
export async function resolveRouterSelection(
  request: RouterRequest,
  port: RouterPort | null | undefined,
): Promise<RouterAdapterOutcome> {
  const fallback = (
    reason: Extract<RouterAdapterOutcome, { status: "fallback_to_current" }>["reason"],
  ): RouterAdapterOutcome => {
    if (request.currentModel) {
      return Object.freeze({
        status: "fallback_to_current",
        reason,
        currentModel: request.currentModel,
      });
    }
    return Object.freeze({ status: "unavailable", reason });
  };

  if (!port || typeof port.decide !== "function") {
    return fallback("router_unavailable");
  }

  let decision: RouterDecision;
  try {
    decision = await port.decide(request);
  } catch {
    return fallback("router_error");
  }

  if (!decision || decision.requestId !== request.requestId || !decision.selected) {
    return fallback("decision_request_mismatch");
  }

  const entry = findRegistryEntry(request.registry, decision.selected);
  if (!entry) return fallback("selected_model_not_registered");
  if (!entry.available) return fallback("selected_model_unavailable");
  if (entry.safetyStatus === "hold" || entry.safetyStatus === "blocked") {
    return fallback("selected_model_hold");
  }
  if (!entry.quotaEligible) return fallback("selected_model_quota_ineligible");

  const changedModel = request.currentModel ? !isSameModel(request.currentModel, decision.selected) : false;
  const needEscalation = decision.requiresEscalationApproval && !request.allowEscalation;
  const needModelChange =
    (decision.requiresModelChangeApproval || (changedModel && decision.requiresModelChangeApproval)) &&
    !request.allowModelChange;

  if (needEscalation || needModelChange) {
    return Object.freeze({
      status: "awaiting_approval",
      approvalKind: needEscalation && needModelChange ? "both" : needEscalation ? "escalation" : "model_change",
      decision,
      entry,
    });
  }

  return Object.freeze({ status: "selected", decision, entry });
}

export function buildRouterUiSnapshot(input: {
  readonly registry: readonly RouterModelRegistryEntry[];
  readonly activeProfile?: RouterProfile;
  readonly outcome?: RouterAdapterOutcome;
}): RouterUiSnapshot {
  const formatModel = (m: { readonly providerID: string; readonly modelID: string; readonly effort?: string }) =>
    `${m.providerID}/${m.modelID}${m.effort ? `#${m.effort}` : ""}`;

  const quotaBlockedModels = input.registry
    .filter((e) => !e.quotaEligible)
    .map(formatModel);
  const holdModels = input.registry
    .filter((e) => e.safetyStatus === "hold" || e.safetyStatus === "blocked")
    .map(formatModel);

  const outcome = input.outcome;
  if (!outcome) {
    return Object.freeze({
      options: getRouterUiOptions(),
      activeProfile: input.activeProfile,
      quotaBlockedModels: Object.freeze(quotaBlockedModels),
      holdModels: Object.freeze(holdModels),
    });
  }
  if (outcome.status === "selected") {
    return Object.freeze({
      options: getRouterUiOptions(),
      activeProfile: input.activeProfile ?? outcome.decision.profile,
      selectedModelLabel: formatModel(outcome.decision.selected),
      selectionReason: outcome.decision.reason,
      fallbackReason: outcome.decision.fallbackFrom?.reason,
      quotaBlockedModels: Object.freeze(quotaBlockedModels),
      holdModels: Object.freeze(holdModels),
    });
  }
  if (outcome.status === "awaiting_approval") {
    return Object.freeze({
      options: getRouterUiOptions(),
      activeProfile: input.activeProfile ?? outcome.decision.profile,
      selectedModelLabel: formatModel(outcome.decision.selected),
      selectionReason: outcome.decision.reason,
      awaitingApproval: outcome.approvalKind,
      fallbackReason: outcome.decision.fallbackFrom?.reason,
      quotaBlockedModels: Object.freeze(quotaBlockedModels),
      holdModels: Object.freeze(holdModels),
    });
  }
  if (outcome.status === "fallback_to_current") {
    return Object.freeze({
      options: getRouterUiOptions(),
      activeProfile: input.activeProfile,
      selectedModelLabel: formatModel(outcome.currentModel),
      fallbackReason: outcome.reason,
      quotaBlockedModels: Object.freeze(quotaBlockedModels),
      holdModels: Object.freeze(holdModels),
    });
  }
  return Object.freeze({
    options: getRouterUiOptions(),
    activeProfile: input.activeProfile,
    fallbackReason: outcome.reason,
    quotaBlockedModels: Object.freeze(quotaBlockedModels),
    holdModels: Object.freeze(holdModels),
  });
}
