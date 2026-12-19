// Offline tests against an explicitly built, isolated 0.7.1 backport.
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";

const candidate = process.argv[2];
if (!candidate) throw new Error("Usage: bun scripts/test-catalog-backport.ts <candidate-package-directory>");
const { AgySessionBridge } = await import(pathToFileURL(path.resolve(candidate, "src/session-bridge.ts")).href);
const key = "opencode-agy-client:catalog:v1";
const neon = { id: "gemini-4-neon", name: "Neon", defaultAcpModelId: "gemini-4-neon", variants: [] };
const helium = {
  models: { availableModels: ["low", "medium", "high", "xhigh"].map((v) => ({ modelId: `gemini-helium-${v}` })) },
  configOptions: [{ id: "model", options: [{ value: "gemini-helium", name: "Helium" }] }],
};
const directory = path.join(path.parse(process.cwd()).root, "opencode-synthetic-probe");

async function scenario(name: string, stamp: unknown, result: unknown, connected = true) {
  const data = new Map<string, any>([[key, { version: 1, models: [neon], probed: {}, contextLimits: {}, ...(stamp === undefined ? {} : { refreshedAt: stamp }) }]]);
  let calls = 0, reloads = 0;
  const connection = { id: "synthetic-connection", label: "synthetic" };
  const ctx: any = {
    location: { directory, project: { id: "synthetic" } },
    storage: { get: async (k: string) => data.get(k), set: async (k: string, v: unknown) => { data.set(k, v); }, remove: async (k: string) => { data.delete(k); } },
    provider: { reload: async () => { reloads++; } },
    integration: { connection: {
      active: async () => connected ? connection : undefined,
      resolve: async () => ({ credential: { type: "external", methodID: "oauth-personal" } }),
      status: async () => {},
    } },
    session: { get: async () => ({}) },
  };
  const bridge = new AgySessionBridge(ctx, directory, {
    disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false,
    resolveBinaryDiagnostic: () => ({ path: "/synthetic/agy", error: null }),
    probeRunner: async () => { calls++; if (result instanceof Error) throw result; return result; },
  });
  try {
    await bridge.hydrateCatalog();
    await bridge.resolveAuth();
    const before = data.get(key);
    const outcome = await bridge.maybeStartEmptyCatalogProbe();
    return { name, calls, reloads, outcome, models: bridge.getModels(), before, after: data.get(key) };
  } finally { await bridge.disposeAll({ allowHandover: false }); }
}

const stale = await scenario("stale", undefined, helium);
assert.equal(stale.outcome.status, "ok");
assert.equal(stale.calls, 1);
assert.deepEqual(stale.models.find((x: any) => x.id === "gemini-helium")?.variants.map((v: any) => v.id), ["low", "medium", "high", "xhigh"]);
assert.equal(typeof stale.after.refreshedAt, "number");
const fresh = await scenario("fresh", Date.now(), helium);
assert.equal(fresh.calls, 0);
assert.equal(fresh.outcome.reason, "catalog-hydrated");
const future = await scenario("future", Date.now() + 60_000, helium);
assert.equal(future.calls, 1);
const absent = await scenario("absent", undefined, helium, false);
assert.equal(absent.calls, 0);
assert.equal(absent.outcome.reason, "no-active-connection");
for (const [name, response] of [["empty", {}], ["malformed", { models: { availableModels: [{}] } }], ["failure", new Error("synthetic failure")]] as const) {
  const value = await scenario(name, undefined, response);
  assert.equal(value.outcome.status, "error");
  assert.deepEqual(value.after, value.before);
  assert.equal(value.models.some((x: any) => x.id === "gemini-helium"), false);
}
let processCreations = 0;
const gateContext: any = {
  location: { directory, project: { id: "synthetic" } },
  storage: { get: async () => undefined, set: async () => {}, remove: async () => {} },
  session: { get: async () => ({}) },
};
const gate = new AgySessionBridge(gateContext, directory, {
  disableHandover: true, codeMode: { enabled: false }, skills: false, worktrees: false,
  createProc: () => { processCreations++; throw new Error("ACP must not be started"); },
});
try {
  for (const id of ["gemini-helium", "gemini-helium-low", "gemini-helium-medium", "gemini-helium-high", "gemini-helium-xhigh"]) {
    const model = gate.createLanguageModel(id);
    const result = await model.doStream({ prompt: [{ role: "user", content: [{ type: "text", text: "synthetic" }] }], headers: {
      "x-opencode-request-kind": "primary", "x-opencode-session-id": "synthetic", "x-opencode-fork-session-id": "synthetic-parent",
    } } as any);
    const reader = result.stream.getReader(), events: any[] = [];
    for (;;) { const value = await reader.read(); if (value.done) break; events.push(value.value); }
    assert.ok(events.some((x) => x.type === "error" && String(x.error).includes("Helium execution is not accepted")));
  }
  assert.equal(processCreations, 0);
} finally { await gate.disposeAll({ allowHandover: false }); }
console.log(JSON.stringify({ passed: ["stale", "fresh", "future", "no-connection", "empty", "malformed", "failure", "helium-execution-hold"], modelCalls: 0 }));
