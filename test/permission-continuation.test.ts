import { describe, expect, test } from "bun:test";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { AgySessionBridge } from "../src/session-bridge.js";
import {
  MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN,
  buildPermissionContinuationPrompt,
  permissionDenialFingerprint,
} from "../src/session-permissions.js";

async function withTempDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const userMsg = (text: string) => ({ role: "user", content: [{ type: "text", text }] });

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

function createHarnessBridge(options: {
  directory: string;
  syntheticCalls: any[];
  onAssert: (req: any) => Promise<void>;
}) {
  const storage = new Map<string, any>();
  const ctx: any = {
    location: { directory: options.directory, project: { id: "proj-perm-cont" } },
    storage: {
      get: async (k: string) => storage.get(k),
      set: async (k: string, v: unknown) => { storage.set(k, v); },
      remove: async (k: string) => { storage.delete(k); },
    },
    permission: { assert: options.onAssert },
    session: {
      get: async () => ({}),
      synthetic: async (payload: any) => { options.syntheticCalls.push(payload); },
    },
    integration: {
      connection: {
        active: async () => ({ id: "conn", label: "conn" }),
        resolve: async () => ({ credential: { type: "external", methodID: "oauth-personal" } }),
        status: async () => {},
      },
    },
  };
  return new AgySessionBridge(ctx, options.directory, {
    disableHandover: true,
    codeMode: { enabled: false },
    skills: false,
    worktrees: false,
    resolveBinaryDiagnostic: () => ({ path: "/synthetic/agy", error: null }),
  });
}

function installSyntheticAcp(bridge: AgySessionBridge, sessionID: string, _directory: string) {
  let requests = 0;
  const outcomes: any[] = [];
  let nextPromptFn: (proc: any) => Promise<any> = async () => ({ stopReason: "end_turn" });

  const s = (bridge as any).getOrCreateSession(sessionID);
  const fakeProc: any = {
    alive: true,
    isClosed: false,
    supportsCloseSession: () => false,
    stop: async () => {},
    dispose: async () => {},
    notifyCancel: () => {},
    setModel: async () => ({}),
    setConfigOption: async () => ({}),
    prompt: async () => {
      requests += 1;
      return nextPromptFn(fakeProc);
    },
  };
  (bridge as any).ensureAcpSession = async (session: any) => {
    session.proc = fakeProc;
    session.acpSessionId = `acp-${sessionID}`;
    return { proc: fakeProc, acpSessionId: `acp-${sessionID}`, sessionState: "live" as const };
  };
  (bridge as any).inspectExternalHistory = async () => ({ contextList: [] });

  const sendPermission = async (params: {
    toolCallId: string;
    name: string;
    kind: string;
    locationPath?: string;
    rawInput?: Record<string, unknown>;
    includeRejectOnce?: boolean;
  }) => {
    const opts = [
      { optionId: "allow_1", kind: "allow_once", name: "Allow once" },
      ...(params.includeRejectOnce === false ? [] : [{ optionId: "reject_1", kind: "reject_once", name: "Reject once" }]),
    ];
    const outcome = await (bridge as any).handlePermissionRequest(s, {
      sessionId: s.acpSessionId,
      toolCall: {
        toolCallId: params.toolCallId,
        name: params.name,
        kind: params.kind,
        locations: params.locationPath ? [{ path: params.locationPath }] : [],
        rawInput: params.rawInput ?? {},
      },
      options: opts,
    });
    outcomes.push(outcome);
    return outcome;
  };

  return {
    session: s,
    requests: () => requests,
    outcomes: () => outcomes,
    setNextPrompt: (fn: (proc: any) => Promise<any>) => { nextPromptFn = fn; },
    sendPermission,
  };
}

describe("permission denial continuation & dedup", () => {
  test("continues across multiple distinct policy denials up to MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN and stops at cap", async () => {
    await withTempDir("agy-perm-multi-", async (root) => {
      const syntheticCalls: any[] = [];
      let assertCount = 0;
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async (req) => {
          assertCount += 1;
          throw { _tag: "Permission.BlockedError", message: `Blocked ${req.action}` };
        },
      });
      try {
        const sid = "ses_multi_distinct";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        const ops = [
          { toolCallId: "tc1", name: "bash", kind: "execute", rawInput: { CommandLine: "curl https://a.example" } },
          { toolCallId: "tc2", name: "write", kind: "edit", locationPath: path.join(root, "a.txt") },
          { toolCallId: "tc3", name: "fetch", kind: "fetch", rawInput: { url: "https://b.example" } },
          { toolCallId: "tc4", name: "write", kind: "edit", locationPath: path.join(root, "b.txt") },
        ];

        let history = [userMsg("Run multi-step task")];
        for (let i = 0; i < MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN; i++) {
          acp.setNextPrompt(async () => {
            await acp.sendPermission(ops[i]);
            return { stopReason: "end_turn" };
          });
          const res = await drainStream((await model.doStream({ prompt: history, headers } as any)).stream);
          expect(res.rawFinish).toBe("end_turn");
          expect(syntheticCalls).toHaveLength(i + 1);
          history = [...history, userMsg(syntheticCalls[i].text)];
        }
        // Second and later distinct continuation prompts include prior denial history
        expect(syntheticCalls[1].text).toContain("Previously denied in this turn");

        // 4th distinct denial hits the safety cap -> stops with notice, no synthetic continuation
        acp.setNextPrompt(async () => {
          await acp.sendPermission(ops[3]);
          return { stopReason: "end_turn" };
        });
        const capped = await drainStream((await model.doStream({ prompt: history, headers } as any)).stream);
        expect(syntheticCalls).toHaveLength(MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN);
        expect(capped.text).toContain("Antigravity stopped this turn.");
        expect(assertCount).toBe(4);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("short-circuits repeated identical denied operation without re-asserting or re-continuing", async () => {
    await withTempDir("agy-perm-repeat-", async (root) => {
      const syntheticCalls: any[] = [];
      let assertCount = 0;
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async () => {
          assertCount += 1;
          throw { _tag: "Permission.BlockedError", message: "Outside sandbox denied" };
        },
      });
      try {
        const sid = "ses_repeat_op";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };
        const op = { toolCallId: "tc1", name: "bash", kind: "execute", rawInput: { CommandLine: "rm -rf /outside" } };

        acp.setNextPrompt(async () => {
          const o = await acp.sendPermission(op);
          expect(o).toEqual({ outcome: "selected", optionId: "reject_1" });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Do work")], headers } as any)).stream);
        expect(assertCount).toBe(1);
        expect(syntheticCalls).toHaveLength(1);

        // Retry exact same operation inside the same user turn
        acp.setNextPrompt(async () => {
          const o = await acp.sendPermission({ ...op, toolCallId: "tc2" });
          expect(o).toEqual({ outcome: "selected", optionId: "reject_1" });
          return { stopReason: "end_turn" };
        });
        const second = await drainStream(
          (await model.doStream({ prompt: [userMsg("Do work"), userMsg(syntheticCalls[0].text)], headers } as any)).stream,
        );
        // Must NOT re-assert permission and must NOT emit another continuation
        expect(assertCount).toBe(1);
        expect(syntheticCalls).toHaveLength(1);
        expect(second.text).toContain("Antigravity stopped this turn.");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("records native delete/move denial and triggers continuation without executing or re-asserting", async () => {
    await withTempDir("agy-perm-native-del-", async (root) => {
      const syntheticCalls: any[] = [];
      let assertCount = 0;
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async () => { assertCount += 1; },
      });
      try {
        const sid = "ses_native_delete";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        acp.setNextPrompt(async () => {
          const o = await acp.sendPermission({
            toolCallId: "tc_del",
            name: "delete_file",
            kind: "delete",
            locationPath: path.join(root, "target.txt"),
          });
          expect(o).toEqual({ outcome: "selected", optionId: "reject_1" });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Clean up and summarize")], headers } as any)).stream);
        expect(assertCount).toBe(0);
        expect(syntheticCalls).toHaveLength(1);
        expect(syntheticCalls[0].text).toContain("denied delete");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("does not auto-continue when ACP reports stopReason=cancelled (ambiguous cancel)", async () => {
    await withTempDir("agy-perm-cancel-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async () => { throw { _tag: "Permission.BlockedError", message: "Denied" }; },
      });
      try {
        const sid = "ses_cancelled";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        acp.setNextPrompt(async () => {
          await acp.sendPermission({ toolCallId: "tc1", name: "bash", kind: "execute", includeRejectOnce: false });
          return { stopReason: "cancelled" };
        });
        const res = await drainStream((await model.doStream({ prompt: [userMsg("Run task")], headers } as any)).stream);
        expect(res.rawFinish).toBe("cancelled");
        expect(syntheticCalls).toHaveLength(0);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("treats liveProc.prompt rejection as stream error, distinct from permission denial", async () => {
    await withTempDir("agy-perm-prompt-err-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async () => { throw { _tag: "Permission.BlockedError", message: "Denied" }; },
      });
      try {
        const sid = "ses_prompt_error";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        acp.setNextPrompt(async () => {
          throw new Error("synthetic transport disconnect");
        });
        const res = await drainStream((await model.doStream({ prompt: [userMsg("Run task")], headers } as any)).stream);
        expect(res.error).toBeTruthy();
        expect(syntheticCalls).toHaveLength(0);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("permissionDenialFingerprint is deterministic and distinguishes distinct args/targets", () => {
    const f1 = permissionDenialFingerprint("shell", "bash", ["a"], { cmd: "ls" });
    const f2 = permissionDenialFingerprint("shell", "bash", ["a"], { cmd: "ls" });
    const f3 = permissionDenialFingerprint("shell", "bash", ["b"], { cmd: "ls" });
    const f4 = permissionDenialFingerprint("shell", "bash", ["a"], { cmd: "rm" });
    expect(f1).toBe(f2);
    expect(f1).not.toBe(f3);
    expect(f1).not.toBe(f4);
    const prompt = buildPermissionContinuationPrompt(
      { kind: "blocked", action: "edit", tool: "write", resource: "b.txt", message: "no", fingerprint: f3 },
      ["shell:a", "edit:b.txt"],
    );
    expect(prompt).toContain("Previously denied in this turn (do not retry or circumvent): shell:a; edit:b.txt.");
  });
});
