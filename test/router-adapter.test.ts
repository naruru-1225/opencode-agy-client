import { describe, expect, test } from "bun:test";
import {
  buildRouterUiSnapshot,
  getRouterUiOptions,
  resolveRouterSelection,
  type RouterModelRegistryEntry,
  type RouterPort,
  type RouterRequest,
} from "../src/router-adapter.js";

const REGISTRY: readonly RouterModelRegistryEntry[] = [
  {
    providerID: "agy-client",
    modelID: "gemini-4-neon",
    effort: "low",
    tier: "standard",
    available: true,
    safetyStatus: "accepted",
    quotaEligible: true,
    quotaPercentRemaining: 80,
  },
  {
    providerID: "agy-client",
    modelID: "gemini-helium",
    effort: "medium",
    tier: "economy",
    available: true,
    safetyStatus: "hold",
    holdReason: "HOLD_NOT_ACCEPTED",
    quotaEligible: true,
    quotaPercentRemaining: 90,
  },
  {
    providerID: "openai",
    modelID: "gpt-6.1-sol",
    tier: "quality",
    available: true,
    safetyStatus: "accepted",
    quotaEligible: false,
    quotaPercentRemaining: 0,
  },
];

const BASE_REQ: RouterRequest = {
  requestId: "r-001",
  profile: "Balanced",
  taskSummary: "summarize README",
  currentModel: { providerID: "agy-client", modelID: "gemini-4-neon", effort: "low" },
  registry: REGISTRY,
  allowEscalation: false,
  allowModelChange: false,
};

describe("Router v1.4 R2 adapter", () => {
  test("exposes all four Router UI profile options", () => {
    const opts = getRouterUiOptions();
    expect(opts.map((o) => o.profile)).toEqual(["Economy", "Balanced", "Quality", "Fast"]);
  });

  test("rejects HOLD and quota-ineligible models by falling back to current model", async () => {
    const holdPort: RouterPort = {
      decide: async () => ({
        requestId: "r-001",
        profile: "Economy",
        selected: { providerID: "agy-client", modelID: "gemini-helium", effort: "medium" },
        reason: "cheapest",
        requiresEscalationApproval: false,
        requiresModelChangeApproval: false,
      }),
    };
    const holdOut = await resolveRouterSelection(BASE_REQ, holdPort);
    expect(holdOut.status).toBe("fallback_to_current");
    if (holdOut.status === "fallback_to_current") expect(holdOut.reason).toBe("selected_model_hold");

    const quotaPort: RouterPort = {
      decide: async () => ({
        requestId: "r-001",
        profile: "Quality",
        selected: { providerID: "openai", modelID: "gpt-6.1-sol" },
        reason: "best quality",
        requiresEscalationApproval: false,
        requiresModelChangeApproval: false,
      }),
    };
    const quotaOut = await resolveRouterSelection(BASE_REQ, quotaPort);
    expect(quotaOut.status).toBe("fallback_to_current");
    if (quotaOut.status === "fallback_to_current") expect(quotaOut.reason).toBe("selected_model_quota_ineligible");
  });

  test("enforces escalation and model-change approval gates", async () => {
    const port: RouterPort = {
      decide: async () => ({
        requestId: "r-001",
        profile: "Balanced",
        selected: { providerID: "agy-client", modelID: "gemini-4-neon", effort: "low" },
        reason: "escalation needed",
        requiresEscalationApproval: true,
        requiresModelChangeApproval: true,
      }),
    };
    const awaiting = await resolveRouterSelection(BASE_REQ, port);
    expect(awaiting.status).toBe("awaiting_approval");
    if (awaiting.status === "awaiting_approval") expect(awaiting.approvalKind).toBe("both");

    const approved = await resolveRouterSelection(
      { ...BASE_REQ, allowEscalation: true, allowModelChange: true },
      port,
    );
    expect(approved.status).toBe("selected");
  });

  test("falls back safely when Router is unavailable, errors, or mismatches requestId", async () => {
    expect((await resolveRouterSelection(BASE_REQ, null)).status).toBe("fallback_to_current");
    const errPort: RouterPort = { decide: async () => { throw new Error("down"); } };
    expect((await resolveRouterSelection(BASE_REQ, errPort)).status).toBe("fallback_to_current");
    const badIdPort: RouterPort = {
      decide: async () => ({
        requestId: "other-id",
        profile: "Balanced",
        selected: { providerID: "agy-client", modelID: "gemini-4-neon", effort: "low" },
        reason: "mismatch",
        requiresEscalationApproval: false,
        requiresModelChangeApproval: false,
      }),
    };
    const badOut = await resolveRouterSelection(BASE_REQ, badIdPort);
    expect(badOut.status).toBe("fallback_to_current");
    if (badOut.status === "fallback_to_current") expect(badOut.reason).toBe("decision_request_mismatch");
  });

  test("builds UI snapshot showing HOLD and quota-blocked models", () => {
    const snap = buildRouterUiSnapshot({ registry: REGISTRY, activeProfile: "Balanced" });
    expect(snap.holdModels).toEqual(["agy-client/gemini-helium#medium"]);
    expect(snap.quotaBlockedModels).toEqual(["openai/gpt-6.1-sol"]);
    expect(snap.options.length).toBe(4);
  });
});
