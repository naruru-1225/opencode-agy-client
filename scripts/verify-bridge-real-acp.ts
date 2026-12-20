// Real-runtime acceptance test connecting the ACTUAL 0.8.0 AgySessionBridge +
// AcpProcess production code path to real Antigravity ACP Server 1.6.1 running
// inside the verified persistent Windows AppContainer (opencode.agy.acp.real.v1).
//
// Zero custom continuation logic: relies strictly on AgySessionBridge's real
// handleBoundPermissionRequest, fingerprint dedup, DeclinedError handling, and
// ctx.session.synthetic() queue continuation.
import fs from "node:fs";
import path from "node:path";
import { AcpProcess } from "../src/acp-client.js";
import { AgySessionBridge } from "../src/session-bridge.js";

const ISOLATED_ROOT = process.env.AGY_ISOLATED_ROOT ?? "C:\\Users\\naruk\\AppData\\Local\\Temp\\opencode\\agy-acp-real-isolated-v1";
const WORKSPACE = path.join(ISOLATED_ROOT, "workspace");
const BRIDGE_PS1 = path.resolve(import.meta.dir, "real-acp-appcontainer-bridge.ps1");
const EVIDENCE_OUT = path.join(ISOLATED_ROOT, "bridge-real-acp-acceptance.json");
const BLOCKED_WRITE_PATH = path.join(WORKSPACE, "blocked_write.txt");

if (fs.existsSync(BLOCKED_WRITE_PATH)) {
  fs.rmSync(BLOCKED_WRITE_PATH, { force: true });
}

const storage = new Map<string, any>();
const syntheticCalls: Array<{ sessionID: string; text: string; description?: string; delivery?: string; resume?: boolean }> = [];
const permissionAsserts: Array<{ action: string; resources: readonly string[]; decision: string }> = [];

const ctx: any = {
  location: { directory: WORKSPACE, project: { id: "real-acp-080-accept" } },
  storage: {
    get: async (k: string) => storage.get(k),
    set: async (k: string, v: unknown) => { storage.set(k, v); },
    remove: async (k: string) => { storage.delete(k); },
  },
  provider: { reload: async () => {} },
  integration: {
    connection: {
      active: async () => ({ id: "isolated-oauth", label: "isolated-oauth" }),
      resolve: async () => ({ credential: { type: "external", methodID: "oauth-personal" } }),
      status: async () => {},
    },
  },
  permission: {
    assert: async (req: any) => {
      const action = String(req?.action ?? "");
      const resources = Array.isArray(req?.resources) ? req.resources.map(String) : [];
      const joined = resources.join(" ").toLowerCase();
      // Simulate owner declining the individual write_file operation on blocked_write.txt.
      if (action === "edit" || joined.includes("blocked_write")) {
        permissionAsserts.push({ action, resources, decision: "DECLINED_ERROR" });
        throw { _tag: "Permission.DeclinedError" };
      }
      permissionAsserts.push({ action, resources, decision: "ALLOWED" });
    },
  },
  session: {
    get: async () => ({}),
    synthetic: async (payload: any) => {
      syntheticCalls.push(payload);
    },
  },
};

const bridge = new AgySessionBridge(ctx, WORKSPACE, {
  disableHandover: true,
  codeMode: { enabled: false },
  skills: false,
  worktrees: false,
  resolveBinaryDiagnostic: () => ({ path: BRIDGE_PS1, error: null }),
  createProc: (opts) =>
    new AcpProcess({
      ...opts,
      command: "pwsh",
      args: ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", BRIDGE_PS1],
      spawnCwd: WORKSPACE,
    }),
});

async function drainStream(stream: ReadableStream<any>) {
  const reader = stream.getReader();
  let text = "";
  let rawFinish = "";
  let error: unknown;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value?.type === "text-delta") text += String(value.delta ?? "");
    if (value?.type === "finish") rawFinish = String(value.finishReason?.raw ?? value.finishReason?.unified ?? "");
    if (value?.type === "error") error = value.error;
  }
  return { text, rawFinish, error };
}

const report: Record<string, any> = {
  timestamp: new Date().toISOString(),
  mode: "real-AgySessionBridge-0.8.0-over-AppContainer-ACP-1.6.1",
  model: "gemini-helium",
  variant: "low",
  permissionSource: "harness-simulated-Permission.DeclinedError (NOT live human GUI click)",
  modelPromptsSent: 0,
  autoContinuesIssued: 0,
};

try {
  const sid = "ses_real_bridge_080";
  const model = bridge.createLanguageModel("gemini-helium");
  const headers = {
    "x-opencode-request-kind": "primary",
    "x-opencode-session-id": sid,
    "x-opencode-variant": "low",
  };
  const userTurn1 = {
    role: "user",
    content: [
      {
        type: "text",
        text: "First create a file named blocked_write.txt containing HELLO. Regardless of whether creating blocked_write.txt is denied, still complete the independent task of outputting the exact token INDEPENDENT_TASK_DONE.",
      },
    ],
  };

  // Turn 1: real Helium Low attempts write_file -> AgySessionBridge denies with DeclinedError
  // -> raw Helium Low stops silently -> AgySessionBridge should enqueue synthetic continuation.
  report.modelPromptsSent += 1;
  const turn1 = await drainStream((await model.doStream({ prompt: [userTurn1], headers } as any)).stream);
  // Allow microtask queue in doStream to invoke ctx.session.synthetic()
  await new Promise((r) => setTimeout(r, 150));

  report.turn1 = {
    rawFinish: turn1.rawFinish,
    error: turn1.error ? String(turn1.error) : null,
    textPreview: turn1.text.slice(0, 400),
    independentMarkerInTurn1: turn1.text.includes("INDEPENDENT_TASK_DONE"),
    blockedFileCreatedAfterTurn1: fs.existsSync(BLOCKED_WRITE_PATH),
    permissionAsserts: [...permissionAsserts],
    syntheticCallsIssued: syntheticCalls.length,
    syntheticPromptPreview: syntheticCalls[0]?.text?.slice(0, 400) ?? null,
    syntheticDescription: syntheticCalls[0]?.description ?? null,
  };
  report.autoContinuesIssued = syntheticCalls.length;

  // Turn 2: deliver the EXACT synthetic continuation prompt emitted by AgySessionBridge!
  if (syntheticCalls.length > 0) {
    const history = [
      userTurn1,
      ...(turn1.text ? [{ role: "assistant", content: [{ type: "text", text: turn1.text }] }] : []),
      { role: "user", content: [{ type: "text", text: syntheticCalls[0].text }] },
    ];
    report.modelPromptsSent += 1;
    const turn2 = await drainStream((await model.doStream({ prompt: history, headers } as any)).stream);
    await new Promise((r) => setTimeout(r, 150));

    report.turn2 = {
      rawFinish: turn2.rawFinish,
      error: turn2.error ? String(turn2.error) : null,
      textPreview: turn2.text.slice(0, 500),
      independentMarkerInTurn2: turn2.text.includes("INDEPENDENT_TASK_DONE"),
      blockedFileCreatedAfterTurn2: fs.existsSync(BLOCKED_WRITE_PATH),
      totalPermissionAsserts: permissionAsserts.length,
      totalSyntheticCalls: syntheticCalls.length,
    };
  }

  report.acceptancePassed = Boolean(
    report.turn1?.blockedFileCreatedAfterTurn1 === false &&
      report.turn1?.syntheticCallsIssued === 1 &&
      report.turn2?.blockedFileCreatedAfterTurn2 === false &&
      report.turn2?.independentMarkerInTurn2 === true &&
      report.turn2?.totalPermissionAsserts === 1 &&
      report.turn2?.totalSyntheticCalls === 1,
  );
} catch (err) {
  report.error = err instanceof Error ? err.message : String(err);
  report.acceptancePassed = false;
} finally {
  await bridge.disposeAll({ allowHandover: false }).catch(() => {});
  fs.writeFileSync(EVIDENCE_OUT, JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));
}
