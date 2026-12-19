import { describe, expect, test } from "bun:test";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { AgySessionBridge } from "../src/session-bridge.js";
import {
  MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN,
  MAX_TOTAL_PERMISSION_CONTINUES_PER_TURN,
  buildPermissionContinuationPrompt,
  canonicalizeTargetForDenial,
  findCrossToolDeniedTargetMatch,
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

  test("blocks cross-tool and alternate-expression retries against a denied canonical target while allowing read", async () => {
    await withTempDir("agy-perm-crosstool-", async (root) => {
      const syntheticCalls: any[] = [];
      let assertCalls: string[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async (req) => {
          assertCalls.push(String(req.action));
          if (req.action === "read") return;
          throw { _tag: "Permission.BlockedError", message: `Denied ${req.action}` };
        },
      });
      try {
        const sid = "ses_crosstool";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };
        const target = path.join(root, "src", "secret.ts");
        const altSpelling = path.join(root, "src", "nested", "..", "secret.ts");

        acp.setNextPrompt(async () => {
          // 1. Initial edit denied
          const o1 = await acp.sendPermission({ toolCallId: "tc1", name: "edit", kind: "edit", locationPath: target });
          expect(o1).toEqual({ outcome: "selected", optionId: "reject_1" });
          // 2. Alternate path spelling edit -> blocked without re-asserting
          const o2 = await acp.sendPermission({ toolCallId: "tc2", name: "write_file", kind: "edit", locationPath: altSpelling });
          expect(o2).toEqual({ outcome: "selected", optionId: "reject_1" });
          // 3. Shell command targeting the same file -> blocked without re-asserting
          const o3 = await acp.sendPermission({
            toolCallId: "tc3",
            name: "bash",
            kind: "execute",
            rawInput: { CommandLine: `echo x > "${altSpelling}"` },
          });
          expect(o3).toEqual({ outcome: "selected", optionId: "reject_1" });
          // 4. Read-only check on the same file stays allowed
          const o4 = await acp.sendPermission({ toolCallId: "tc4", name: "read", kind: "read", locationPath: target });
          expect(o4).toEqual({ outcome: "selected", optionId: "allow_1" });
          return { stopReason: "end_turn" };
        });

        await drainStream((await model.doStream({ prompt: [userMsg("Modify secret.ts")], headers } as any)).stream);
        expect(assertCalls).toEqual(["edit", "read"]);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("extends continuation beyond stalled cap when permitted tools complete, up to MAX_TOTAL_PERMISSION_CONTINUES_PER_TURN", async () => {
    await withTempDir("agy-perm-progress-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async (req) => {
          if (req.action === "read") return;
          throw { _tag: "Permission.BlockedError", message: `Blocked ${req.action}` };
        },
      });
      try {
        const sid = "ses_progress";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };
        let history = [userMsg("Run progressive task")];

        for (let i = 0; i < MAX_TOTAL_PERMISSION_CONTINUES_PER_TURN; i++) {
          acp.setNextPrompt(async () => {
            // Simulate a genuinely permitted tool completing between denials (real progress)
            await acp.sendPermission({ toolCallId: `ok_${i}`, name: "read", kind: "read", locationPath: path.join(root, `ok_${i}.txt`) });
            (bridge as any).handleAcpUpdate(acp.session, {
              sessionUpdate: "tool_call",
              toolCallId: `ok_${i}`,
              name: "read",
              kind: "read",
              status: "completed",
              content: [{ type: "text", text: "ok" }],
            });
            await acp.sendPermission({
              toolCallId: `deny_${i}`,
              name: "write",
              kind: "edit",
              locationPath: path.join(root, `file_${i}.txt`),
            });
            return { stopReason: "end_turn" };
          });
          await drainStream((await model.doStream({ prompt: history, headers } as any)).stream);
          expect(syntheticCalls).toHaveLength(i + 1);
          history = [...history, userMsg(syntheticCalls[i].text)];
        }

        // Next denial hits the absolute total quota ceiling
        acp.setNextPrompt(async () => {
          await acp.sendPermission({ toolCallId: "ok_final", name: "read", kind: "read", locationPath: path.join(root, "ok_final.txt") });
          (bridge as any).handleAcpUpdate(acp.session, {
            sessionUpdate: "tool_call",
            toolCallId: "ok_final",
            name: "read",
            kind: "read",
            status: "completed",
            content: [{ type: "text", text: "ok" }],
          });
          await acp.sendPermission({
            toolCallId: "deny_final",
            name: "write",
            kind: "edit",
            locationPath: path.join(root, "file_final.txt"),
          });
          return { stopReason: "end_turn" };
        });
        const finalRes = await drainStream((await model.doStream({ prompt: history, headers } as any)).stream);
        expect(syntheticCalls).toHaveLength(MAX_TOTAL_PERMISSION_CONTINUES_PER_TURN);
        expect(finalRes.text).toContain("Antigravity stopped this turn.");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("canonicalizeTargetForDenial and findCrossToolDeniedTargetMatch normalize paths and URLs", () => {
    const cwd = path.resolve(os.tmpdir(), "agy-norm-test");
    const p1 = canonicalizeTargetForDenial("./src/../a.txt", cwd);
    const p2 = canonicalizeTargetForDenial(path.join(cwd, "a.txt"), cwd);
    expect(p1).toBe(p2);
    const u1 = canonicalizeTargetForDenial("HTTPS://Example.COM/path/", cwd);
    const u2 = canonicalizeTargetForDenial("https://example.com/path", cwd);
    expect(u1).toBe(u2);
    const denied = new Map([
      [p1!, { canonicalTarget: p1!, action: "edit", tool: "edit", summary: "edit:a.txt", isMutating: true }],
    ]);
    expect(findCrossToolDeniedTargetMatch("shell", [], cwd, { CommandLine: `type ${path.join(cwd, "a.txt")}` }, denied)).toBeTruthy();
    expect(findCrossToolDeniedTargetMatch("read", [path.join(cwd, "a.txt")], cwd, {}, denied)).toBeUndefined();
  });

  test("blocks read/list/chained-shell retries against denied directory and child paths while allowing sibling paths", () => {
    const cwd = path.resolve(os.tmpdir(), "agy-read-dir-test");
    const deniedDir = canonicalizeTargetForDenial(path.join(cwd, "secret"), cwd)!;
    const deniedMap = new Map([
      [deniedDir, { canonicalTarget: deniedDir, action: "read", tool: "read", summary: "read:secret", isMutating: false }],
    ]);
    // Child path via read tool -> blocked
    expect(findCrossToolDeniedTargetMatch("read", [path.join(cwd, "secret", "key.txt")], cwd, {}, deniedMap)).toBeTruthy();
    // Directory list via alternate action -> blocked
    expect(findCrossToolDeniedTargetMatch("list", [path.join(cwd, "secret")], cwd, {}, deniedMap)).toBeTruthy();
    // Chained shell referencing child path -> blocked
    expect(findCrossToolDeniedTargetMatch("shell", [], cwd, { CommandLine: `echo ok && cat ${path.join(cwd, "secret", "key.txt")}` }, deniedMap)).toBeTruthy();
    // Sibling path with shared string prefix -> allowed (boundary-safe slash check)
    expect(findCrossToolDeniedTargetMatch("read", [path.join(cwd, "secret2", "public.txt")], cwd, {}, deniedMap)).toBeUndefined();
  });

  test("does not count denied, unknown, or duplicate toolCallId completion notifications as progress", async () => {
    await withTempDir("agy-perm-prog-dedup-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async (req) => {
          if (req.resources?.some((r: string) => r.includes("ok.txt"))) return;
          throw { _tag: "Permission.BlockedError", message: "Denied" };
        },
      });
      try {
        const sid = "ses_prog_dedup";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        acp.setNextPrompt(async () => {
          await acp.sendPermission({ toolCallId: "denied_1", name: "read", kind: "read", locationPath: path.join(root, "x.txt") });
          // Denied call reporting completed -> must NOT count
          (bridge as any).handleAcpUpdate(acp.session, { sessionUpdate: "tool_call", toolCallId: "denied_1", name: "read", kind: "read", status: "completed" });
          // Unknown toolCallId never approved via permission.assert -> must NOT count
          (bridge as any).handleAcpUpdate(acp.session, { sessionUpdate: "tool_call", toolCallId: "unknown_1", name: "read", kind: "read", status: "completed" });
          // Permitted call completed twice (duplicate) -> must count ONCE
          await acp.sendPermission({ toolCallId: "ok_1", name: "read", kind: "read", locationPath: path.join(root, "ok.txt") });
          (bridge as any).handleAcpUpdate(acp.session, { sessionUpdate: "tool_call", toolCallId: "ok_1", name: "read", kind: "read", status: "completed" });
          (bridge as any).handleAcpUpdate(acp.session, { sessionUpdate: "tool_call_update", toolCallId: "ok_1", status: "completed" });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Inspect files")], headers } as any)).stream);
        expect(acp.session.completedPermittedToolsInUserTurn).toBe(1);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("does not poison workspace edits when a shell command with Cwd is denied", async () => {
    await withTempDir("agy-perm-cwd-poison-", async (root) => {
      const syntheticCalls: any[] = [];
      const assertActions: string[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async (req) => {
          assertActions.push(String(req.action));
          if (req.action === "shell") throw { _tag: "Permission.BlockedError", message: "Push blocked" };
        },
      });
      try {
        const sid = "ses_cwd_poison";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        acp.setNextPrompt(async () => {
          const o1 = await acp.sendPermission({
            toolCallId: "tc_shell",
            name: "bash",
            kind: "execute",
            rawInput: { CommandLine: "git push origin main", Cwd: root },
          });
          expect(o1).toEqual({ outcome: "selected", optionId: "reject_1" });
          // Unrelated edit in workspace MUST still be allowed (not blocked by Cwd poisoning)
          const o2 = await acp.sendPermission({
            toolCallId: "tc_edit",
            name: "edit",
            kind: "edit",
            locationPath: path.join(root, "src", "app.ts"),
          });
          expect(o2).toEqual({ outcome: "selected", optionId: "allow_1" });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Edit app and push")], headers } as any)).stream);
        expect(assertActions).toEqual(["shell", "edit"]);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("continues on explicit DeclinedError with denial-stop explanatory text, while keeping unknown errors fail-closed", async () => {
    await withTempDir("agy-perm-declined-text-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async (req) => {
          if (req.action === "read") throw { _tag: "Permission.DeclinedError" };
          throw new Error("unexpected bridge error");
        },
      });
      try {
        const sid = "ses_declined_stop_text";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };

        acp.setNextPrompt(async () => {
          await acp.sendPermission({ toolCallId: "tc_read", name: "read", kind: "read", locationPath: path.join(root, "secret.txt") });
          (bridge as any).handleAcpUpdate(acp.session, {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "読み取りが拒否されたため続行できません。" },
          });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Inspect files and summarize")], headers } as any)).stream);
        expect(syntheticCalls).toHaveLength(1);
        expect(syntheticCalls[0].text).toContain("declined permission");

        // Unknown error must remain fail-closed with zero continuation
        const sid2 = "ses_unknown_err";
        const acp2 = installSyntheticAcp(bridge, sid2, root);
        acp2.setNextPrompt(async () => {
          await acp2.sendPermission({ toolCallId: "tc_edit", name: "edit", kind: "edit", locationPath: path.join(root, "x.ts") });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Edit")], headers: { ...headers, "x-opencode-session-id": sid2 } } as any)).stream);
        expect(syntheticCalls).toHaveLength(1);
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });

  test("extracts shell targets properly and blocks parent-dir search, no-space redirect, --file=, and cd+relative retries", () => {
    const cwd = path.resolve(os.tmpdir(), "agy-shell-ext-test");
    const secretFile = path.join(cwd, "secret", "key.txt");
    const secretKey = canonicalizeTargetForDenial(secretFile, cwd)!;
    const deniedMap = new Map([
      [secretKey, { canonicalTarget: secretKey, action: "read", tool: "read", summary: "read:secret/key.txt", isMutating: false }],
    ]);
    // Parent directory search/grep after child read denial -> blocked
    expect(findCrossToolDeniedTargetMatch("search", [path.join(cwd, "secret")], cwd, {}, deniedMap)).toBeTruthy();
    // Sibling path -> allowed
    expect(findCrossToolDeniedTargetMatch("read", [path.join(cwd, "secret2", "public.txt")], cwd, {}, deniedMap)).toBeUndefined();
    // No-space redirection -> blocked
    expect(findCrossToolDeniedTargetMatch("shell", [], cwd, { CommandLine: `echo x>${secretFile}` }, deniedMap)).toBeTruthy();
    // --file= flag -> blocked
    expect(findCrossToolDeniedTargetMatch("shell", [], cwd, { CommandLine: `grep foo --file=${secretFile}` }, deniedMap)).toBeTruthy();
    // cd into subdir followed by relative filename -> blocked
    expect(findCrossToolDeniedTargetMatch("shell", [], cwd, { CommandLine: "cd secret && cat key.txt" }, deniedMap)).toBeTruthy();
    // Shell denial itself extracts the actual file target (not the whole command string)
    const shellTargets = findCrossToolDeniedTargetMatch("edit", [path.join(cwd, "src", "secret.ts")], cwd, {}, new Map([
      [canonicalizeTargetForDenial(path.join(cwd, "src", "secret.ts"), cwd)!, {
        canonicalTarget: canonicalizeTargetForDenial(path.join(cwd, "src", "secret.ts"), cwd)!,
        action: "shell",
        tool: "bash",
        summary: "shell:echo",
        isMutating: true,
      }],
    ]));
    expect(shellTargets).toBeTruthy();
  });

  test("rolls back continuation counter and records lastError when ctx.session.synthetic rejects", async () => {
    await withTempDir("agy-perm-synth-rollback-", async (root) => {
      const syntheticCalls: any[] = [];
      const bridge = createHarnessBridge({
        directory: root,
        syntheticCalls,
        onAssert: async () => { throw { _tag: "Permission.BlockedError", message: "Denied" }; },
      });
      (bridge as any).ctx.session.synthetic = async () => { throw new Error("synthetic queue down"); };
      try {
        const sid = "ses_synth_rollback";
        const acp = installSyntheticAcp(bridge, sid, root);
        const model = bridge.createLanguageModel("gemini-4-neon");
        const headers = { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid };
        acp.setNextPrompt(async () => {
          await acp.sendPermission({ toolCallId: "tc1", name: "read", kind: "read", locationPath: path.join(root, "a.txt") });
          return { stopReason: "end_turn" };
        });
        await drainStream((await model.doStream({ prompt: [userMsg("Do work")], headers } as any)).stream);
        await new Promise((r) => setTimeout(r, 20));
        expect(acp.session.permissionAutoContinuesInUserTurn).toBe(0);
        expect(String(acp.session.lastError ?? "")).toContain("synthetic queue down");
      } finally {
        await bridge.disposeAll({ allowHandover: false });
      }
    });
  });
});
