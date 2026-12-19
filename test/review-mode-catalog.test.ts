import { describe, expect, test } from "bun:test";
import { buildModelCatalog, isReviewModeConfirmed, resolveAcpModelTarget } from "../src/acp-client.js";

describe("review mode confirmation", () => {
  test("does not mistake a successful empty set_mode response for effective mode", () => {
    for (const value of [undefined, null, {}, [], { currentModeId: "auto" }, { modes: {} }]) {
      expect(isReviewModeConfirmed(value)).toBe(false);
    }
    expect(isReviewModeConfirmed({ currentModeId: "default" })).toBe(true);
    expect(isReviewModeConfirmed({ modes: { currentModeId: "default" } })).toBe(true);
  });
});

describe("dynamic ACP catalog", () => {
  test("preserves advertised complete Helium model IDs", () => {
    const ids = ["low", "medium", "high", "xhigh"].map((x) => `gemini-helium-${x}`);
    const catalog = buildModelCatalog({ models: { availableModels: ids.map((modelId) => ({ modelId })) } });
    expect(catalog.map((model) => model.id)).toEqual(ids);
    for (const id of ids) expect(resolveAcpModelTarget(catalog, id).acpModelId).toBe(id);
  });

  test("maps an advertised base and effort to the exact advertised ID", () => {
    const catalog = buildModelCatalog({
      models: { availableModels: [{ modelId: "gemini-helium-low" }, { modelId: "gemini-helium-medium" }] },
      configOptions: [{ id: "model", options: [{ value: "gemini-helium", name: "Helium" }] }],
    });
    expect(resolveAcpModelTarget(catalog, "gemini-helium", "low").acpModelId).toBe("gemini-helium-low");
    expect(resolveAcpModelTarget(catalog, "gemini-helium", "medium").acpModelId).toBe("gemini-helium-medium");
    expect(() => resolveAcpModelTarget(catalog, "gemini-helium", "xhigh")).toThrow();
  });

  test("rejects malformed top-level lists without inventing IDs", () => {
    expect(() => buildModelCatalog({ models: { availableModels: {} } })).toThrow();
    expect(() => buildModelCatalog({ configOptions: {} })).toThrow();
    const catalog = buildModelCatalog({ models: { availableModels: [{ modelId: "example-model" }, {}] } });
    expect(catalog.map((model) => model.id)).toEqual(["example-model"]);
  });
});
