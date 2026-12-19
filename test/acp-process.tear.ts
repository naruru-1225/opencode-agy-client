import { assert, choice, host, test, type Choice } from "@anomaly/tear/mbt";
import { AcpProcess } from "../src/acp-client.js";

const ECHO_TEXT = "hi 🚀 café";

// Offline NDJSON child: one process.execPath -e invocation, no files, no network.
const FAKE_CHILD_SCRIPT = `
const held = [];
let currentModeId = "default";
let modeSetCount = 0;
let failModeSet = false;
let omitModeConfirmation = false;
const rawWrite = (chunk) => process.stdout.write(chunk);
const outputQueue = [];
let pumpingOutput = false;
function pumpOutput() {
  if (pumpingOutput) return;
  const item = outputQueue.shift();
  if (item === undefined) return;
  pumpingOutput = true;
  if (typeof item === "object" && item !== null && item.split === true) {
    rawWrite(item.first);
    setImmediate(() => {
      rawWrite(item.second);
      pumpingOutput = false;
      pumpOutput();
    });
    return;
  }
  rawWrite(item);
  pumpingOutput = false;
  pumpOutput();
}
const write = (chunk) => {
  outputQueue.push(chunk);
  pumpOutput();
};

function line(value) {
  return JSON.stringify(value) + "\\n";
}

function reply(message, splitUtf8) {
  const bytes = Buffer.from(line(message), "utf8");
  if (splitUtf8 !== true) {
    write(bytes);
    return;
  }
  const rocket = Buffer.from("\\u{1F680}", "utf8");
  const at = bytes.indexOf(rocket);
  const cut = at === -1 ? Math.max(1, Math.floor(bytes.length / 2)) : at + 2;
  outputQueue.push({ split: true, first: bytes.subarray(0, cut), second: bytes.subarray(cut) });
  pumpOutput();
}

const serverReplies = new Map();
let serverRequestSeq = 1000;

function waitForClientReply(id, message) {
  return new Promise((resolve) => {
    serverReplies.set(id, resolve);
    write(line(message));
  });
}

function handle(message) {
  if (!message || typeof message !== "object") return;
  const params = message.params && typeof message.params === "object" ? message.params : {};
  if (message.method === undefined && message.id !== undefined && serverReplies.has(message.id)) {
    const resolve = serverReplies.get(message.id);
    serverReplies.delete(message.id);
    resolve(message);
    return;
  }
  if (message.method === "test/echo") {
    reply({ jsonrpc: "2.0", id: message.id, result: { echo: params.text } }, params.splitUtf8);
    return;
  }
  if (message.method === "session/new") {
    const unsupported = params.cwd === "unsupported";
    const malformed = params.cwd === "malformed-mode-list";
    failModeSet = params.cwd === "mode-set-fails";
    omitModeConfirmation = params.cwd === "mode-unconfirmed";
    currentModeId = params.cwd === "already-default" ? "default" : "auto";
    reply({
      jsonrpc: "2.0",
      id: message.id,
      result: {
        sessionId: "mode-session",
        modes: params.cwd === "missing-modes" ? undefined : {
          currentModeId: params.cwd === "unknown-current" ? "unknown" : currentModeId,
          availableModes: malformed
            ? "default"
            : unsupported
            ? [{ id: "auto", name: "Auto" }]
            : [{ id: "default", name: "Default" }, { id: "auto", name: "Auto" }],
        },
      },
    });
    return;
  }
  if (message.method === "session/resume" || message.method === "session/fork") {
    currentModeId = "auto";
    reply({
      jsonrpc: "2.0",
      id: message.id,
      result: {
        sessionId: params.cwd === "fork-no-id" ? undefined : params.cwd === "resume-wrong-id" ? "wrong-session" : params.cwd === "fork-same-id" ? params.sessionId : message.method === "session/resume" ? params.sessionId : "forked-session",
        modes: {
          currentModeId,
          availableModes: [{ id: "default", name: "Default" }, { id: "auto", name: "Auto" }],
        },
      },
    });
    return;
  }
  if (message.method === "session/set_mode") {
    modeSetCount += 1;
    if (failModeSet) {
      reply({ jsonrpc: "2.0", id: message.id, error: { code: -32000, message: "synthetic mode rejection" } });
      return;
    }
    currentModeId = params.modeId;
    reply({ jsonrpc: "2.0", id: message.id, result: omitModeConfirmation ? {} : { currentModeId } });
    return;
  }
  if (message.method === "test/modeState") {
    reply({ jsonrpc: "2.0", id: message.id, result: { currentModeId, modeSetCount } });
    return;
  }
  if (message.method === "test/resetModeState") {
    currentModeId = "default";
    modeSetCount = 0;
    failModeSet = false;
    omitModeConfirmation = false;
    reply({ jsonrpc: "2.0", id: message.id, result: { reset: true } });
    return;
  }
  if (message.method === "test/hold") {
    held.push(message.id);
    return;
  }
  if (message.method === "test/hang") {
    return;
  }
  if (message.method === "test/flushReverse") {
    const ids = held.splice(0).reverse();
    for (const id of ids) reply({ jsonrpc: "2.0", id: id, result: { flushed: id } });
    if (params.duplicate === true && ids.length > 0) {
      reply({ jsonrpc: "2.0", id: ids[0], result: { flushed: ids[0], duplicate: true } });
    }
    reply({ jsonrpc: "2.0", id: message.id, result: { flushed: ids.length } });
    return;
  }
  if (message.method === "test/emitNoise") {
    if (params.kind === "null") write("null\\n");
    else if (params.kind === "number") write("42\\n");
    else if (params.kind === "array") write("[]\\n");
    else if (params.kind === "badPermOptions") {
      write(line({ jsonrpc: "2.0", id: 999, method: "session/request_permission", params: { options: "not-an-array" } }));
    }
    reply({ jsonrpc: "2.0", id: message.id, result: { emitted: params.kind } });
    return;
  }
  if (message.method === "test/serverRequest") {
    const serverId = "srv-" + (++serverRequestSeq);
    let method = "test/unknownMethod";
    let reqParams = { x: 1 };
    if (params.kind === "permission") {
      method = "session/request_permission";
      reqParams = {
        sessionId: "s1",
        toolCall: { toolCallId: "call_perm", title: "Run command" },
        options: [
          { optionId: "allow", name: "Allow", kind: "allow_once" },
          { optionId: "reject", name: "Reject", kind: "reject_once" }
        ]
      };
    } else if (params.kind === "persistentPermission") {
      method = "session/request_permission";
      reqParams = {
        sessionId: "s1",
        toolCall: { toolCallId: "call_persistent_perm", title: "Run command" },
        options: [
          { optionId: "allow-always", name: "Always allow", kind: "allow_always" },
          { optionId: "reject-always", name: "Always reject", kind: "reject_always" }
        ]
      };
    } else if (params.kind === "elicitation") {
      method = "elicitation/create";
      reqParams = {
        mode: "form",
        sessionId: "s1",
        message: "Pick an option",
        requestedSchema: {
          type: "object",
          properties: { choice: { type: "string", title: "Choice" } }
        }
      };
    }
    waitForClientReply(serverId, { jsonrpc: "2.0", id: serverId, method, params: reqParams }).then((received) => {
      reply({ jsonrpc: "2.0", id: message.id, result: { sentMethod: method, serverId, reply: received } });
    });
    return;
  }
  if (message.method === "test/emitUpdate") {
    write(line({ jsonrpc: "2.0", method: "session/update", params: { sessionId: params.sessionId || "s1", update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: params.text || "" } } } }));
    reply({ jsonrpc: "2.0", id: message.id, result: { sent: true } });
    return;
  }
  if (message.method === "test/crash") {
    process.exit(1);
  }
}

let buffered = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  buffered += chunk;
  let newline = buffered.indexOf("\\n");
  while (newline !== -1) {
    const text = buffered.slice(0, newline);
    buffered = buffered.slice(newline + 1);
    newline = buffered.indexOf("\\n");
    if (!text.trim()) continue;
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      continue;
    }
    handle(message);
  }
});
process.stdin.on("end", () => process.exit(0));
`;

type NoiseKind = "null" | "number" | "array" | "badPermOptions";

type Action =
  | { readonly op: "echo"; readonly splitUtf8: boolean }
  | { readonly op: "reviewMode" }
  | { readonly op: "reviewModeAlready" }
  | { readonly op: "reviewModeLifecycle" }
  | { readonly op: "reviewModeUnsupported" }
  | { readonly op: "reviewModeMalformed" }
  | { readonly op: "reviewModeSetFailure" }
  | { readonly op: "reviewModeUnconfirmed" }
  | { readonly op: "reviewModeInvalidLifecycle" }
  | { readonly op: "holdAndAbort" }
  | { readonly op: "holdAndTimeout" }
  | { readonly op: "hold" }
  | { readonly op: "flushReverse"; readonly duplicate: boolean }
  | { readonly op: "emitNoise"; readonly kind: NoiseKind }
  | { readonly op: "serverRequestReplies" }
  | { readonly op: "rebindMidFlight" }
  | { readonly op: "crashChild" }
  | { readonly op: "disposeNow" };

interface AcpApp {
  readonly proc: AcpProcess;
  disposed: boolean;
  crashed: boolean;
  exitCount: number;
  inFlightRequests: number;
  doubleSettledCount: number;
  readonly updateCalls: Array<{ readonly handler: string; readonly sessionID: string; readonly text: string }>;
  scenarioQueue: Promise<void>;
}

async function withScenarioLock<T>(app: AcpApp, fn: () => Promise<T>): Promise<T> {
  const previous = app.scenarioQueue;
  let release!: () => void;
  app.scenarioQueue = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous;
  try {
    return await fn();
  } finally {
    release();
  }
}

interface AcpSnapshot {
  readonly disposed: boolean;
  readonly crashed: boolean;
  readonly isClosed: boolean;
  readonly exitCount: number;
  readonly pendingSize: number;
  readonly inFlightRequests: number;
  readonly doubleSettledCount: number;
}

function yieldTick(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function track<T>(app: AcpApp, promise: Promise<T>): Promise<T> {
  app.inFlightRequests += 1;
  let settled = 0;
  return promise
    .then(
      (value) => {
        settled += 1;
        if (settled > 1) app.doubleSettledCount += 1;
        return value;
      },
      (error) => {
        settled += 1;
        if (settled > 1) app.doubleSettledCount += 1;
        throw error;
      },
    )
    .finally(() => {
      app.inFlightRequests -= 1;
    });
}

const acpHost = host<AcpApp, Action, void, AcpSnapshot>({
  open() {
    const app: AcpApp = {
      proc: undefined as unknown as AcpProcess,
      disposed: false,
      crashed: false,
      exitCount: 0,
      inFlightRequests: 0,
      doubleSettledCount: 0,
      updateCalls: [],
      scenarioQueue: Promise.resolve(),
    };
    app.proc = new AcpProcess({
      command: process.execPath,
      args: ["-e", FAKE_CHILD_SCRIPT],
      onUpdate: (sessionID, update) => {
        app.updateCalls.push({ handler: "initial", sessionID: String(sessionID ?? ""), text: String((update as any)?.content?.text ?? "") });
      },
      onExit: () => {
        app.exitCount += 1;
      },
    });
    return app;
  },
  async act(app, action) {
    if (action.op === "echo") {
      let result: any;
      try {
        result = await track(app, app.proc.request("test/echo", { text: ECHO_TEXT, splitUtf8: action.splitUtf8 }, 3000));
      } catch {
        return;
      }
      assert(
        result?.echo === ECHO_TEXT,
        "echo-roundtrip",
        `echo mismatch (splitUtf8=${action.splitUtf8}): ${JSON.stringify(result?.echo)}`,
      );
      return;
    }

    if (action.op === "reviewMode" || action.op === "reviewModeAlready") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      try {
        await app.proc.request("test/resetModeState", {}, 3000);
        const result = await app.proc.newSession(action.op === "reviewModeAlready" ? "already-default" : "workspace");
        const state = await app.proc.request("test/modeState", {}, 3000);
        assert(result?.modes?.currentModeId === "default", "native-review-mode-result", "session did not return the enforced Default mode");
        assert(state?.currentModeId === "default", "native-review-mode-applied", `fake ACP mode was not set to Default: ${JSON.stringify(state)}`);
        assert(state?.modeSetCount === (action.op === "reviewMode" ? 1 : 0), "native-review-mode-minimal-set", `unexpected set_mode call count: ${JSON.stringify(state)}`);
      } catch (error) {
        if (app.disposed || app.crashed || app.proc.isClosed) return;
        assert(false, "native-review-mode-supported", error instanceof Error ? error.message : String(error));
      }
      });
      return;
    }

    if (action.op === "reviewModeLifecycle") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      try {
        await app.proc.request("test/resetModeState", {}, 3000);
        await app.proc.newSession("workspace");
        await app.proc.resumeSession("existing-session", "workspace");
        await app.proc.forkSession("existing-session", "workspace");
        const state = await app.proc.request("test/modeState", {}, 3000);
        assert(state?.currentModeId === "default", "native-review-mode-lifecycle", `session lifecycle did not retain Default mode: ${JSON.stringify(state)}`);
        assert(state?.modeSetCount === 3, "native-review-mode-lifecycle-set", `new/resume/fork did not each enforce Default: ${JSON.stringify(state)}`);
      } catch (error) {
        if (app.disposed || app.crashed || app.proc.isClosed) return;
        assert(false, "native-review-mode-lifecycle-supported", error instanceof Error ? error.message : String(error));
      }
      });
      return;
    }

    if (action.op === "reviewModeUnsupported") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      try {
      await app.proc.request("test/resetModeState", {}, 3000);
      let rejected = false;
      try {
        await app.proc.newSession("unsupported");
      } catch {
        rejected = true;
      }
      const state = await app.proc.request("test/modeState", {}, 3000);
      assert(rejected, "native-review-mode-unsupported-rejected", "session continued without the required Default review mode");
      assert(state?.modeSetCount === 0, "native-review-mode-unsupported-no-fallback", `unsupported mode attempted an unadvertised fallback: ${JSON.stringify(state)}`);
      } catch (error) {
        if (app.disposed || app.crashed || app.proc.isClosed) return;
        throw error;
      }
      });
      return;
    }

    if (action.op === "reviewModeMalformed") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      try {
      await app.proc.request("test/resetModeState", {}, 3000);
      let rejected = false;
      try {
        await app.proc.newSession("malformed-mode-list");
      } catch {
        rejected = true;
      }
      const state = await app.proc.request("test/modeState", {}, 3000);
      assert(rejected, "native-review-mode-malformed-rejected", "session continued with a malformed available-modes list");
      assert(state?.modeSetCount === 0, "native-review-mode-malformed-no-fallback", `malformed mode data triggered a fallback set_mode: ${JSON.stringify(state)}`);
      } catch (error) {
        if (app.disposed || app.crashed || app.proc.isClosed) return;
        throw error;
      }
      });
      return;
    }

    if (action.op === "reviewModeInvalidLifecycle") {
      await withScenarioLock(app, async () => {
        if (app.disposed || app.proc.isClosed) return;
        try {
          await app.proc.request("test/resetModeState", {}, 3000);
          for (const invoke of [
            () => app.proc.newSession("missing-modes"),
            () => app.proc.newSession("unknown-current"),
            () => app.proc.resumeSession("original-session", "resume-wrong-id"),
            () => app.proc.forkSession("original-session", "fork-no-id"),
            () => app.proc.forkSession("original-session", "fork-same-id"),
            () => app.proc.setConfigOption("mode-session", "mode", "auto"),
          ]) {
            let rejected = false;
            try { await invoke(); } catch { rejected = true; }
            assert(rejected, "native-review-mode-invalid-lifecycle", "invalid mode or session identity was accepted");
          }
          await app.proc.newSession("already-default");
          try { await app.proc.setConfigOption("mode-session", "mode", "auto"); } catch {}
          let reason = "";
          try { await app.proc.prompt("mode-session", [], { timeoutMs: 1000 }); }
          catch (error) { reason = error instanceof Error ? error.message : String(error); }
          assert(reason.includes("review mode is not verified"), "native-review-mode-config-invalidates", `unexpected prompt outcome: ${reason}`);
        } catch (error) {
          if (app.disposed || app.crashed || app.proc.isClosed) return;
          throw error;
        }
      });
      return;
    }

    if (action.op === "reviewModeUnconfirmed") {
      await withScenarioLock(app, async () => {
        if (app.disposed || app.proc.isClosed) return;
        try {
          await app.proc.request("test/resetModeState", {}, 3000);
          let rejected = false;
          try { await app.proc.newSession("mode-unconfirmed"); } catch { rejected = true; }
          assert(rejected, "native-review-mode-unconfirmed", "empty set_mode result was accepted as effective mode");
          let promptRejected = false;
          try { await app.proc.prompt("mode-session", []); } catch { promptRejected = true; }
          assert(promptRejected, "native-review-mode-unconfirmed-prompt", "prompt was sent without confirmed review mode");
        } catch (error) {
          if (app.disposed || app.crashed || app.proc.isClosed) return;
          throw error;
        }
      });
      return;
    }

    if (action.op === "reviewModeSetFailure") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      try {
      await app.proc.request("test/resetModeState", {}, 3000);
      let rejected = false;
      try {
        await app.proc.newSession("mode-set-fails");
      } catch {
        rejected = true;
      }
      const state = await app.proc.request("test/modeState", {}, 3000);
      assert(rejected, "native-review-mode-set-failure-rejected", "session continued after session/set_mode returned an error");
      assert(state?.currentModeId === "auto", "native-review-mode-set-failure-no-mode-change", `failed set_mode changed the active mode: ${JSON.stringify(state)}`);
      assert(state?.modeSetCount === 1, "native-review-mode-set-failure-observed", `expected one rejected mode request: ${JSON.stringify(state)}`);
      } catch (error) {
        if (app.disposed || app.crashed || app.proc.isClosed) return;
        throw error;
      }
      });
      return;
    }

    if (action.op === "holdAndAbort") {
      const ac = new AbortController();
      const settled = track(app, app.proc.request("test/hang", {}, 3000, ac.signal)).then(
        () => "resolved" as const,
        () => "rejected" as const,
      );
      await yieldTick();
      ac.abort(new Error("model-test abort"));
      const outcome = await settled;
      assert(outcome === "rejected", "abort-rejects", "aborted test/hang request resolved");
      return;
    }

    if (action.op === "holdAndTimeout") {
      let outcome: "resolved" | "rejected" = "resolved";
      try {
        await track(app, app.proc.request("test/hang", {}, 25));
      } catch {
        outcome = "rejected";
      }
      assert(outcome === "rejected", "timeout-rejects", "test/hang request without a reply resolved");
      return;
    }

    if (action.op === "hold") {
      let result: any;
      try {
        result = await track(app, app.proc.request("test/hold", {}, 150));
      } catch {
        return;
      }
      assert(result?.flushed !== undefined, "hold-flush-result", `test/hold resolved without a flush payload: ${JSON.stringify(result)}`);
      return;
    }

    if (action.op === "flushReverse") {
      let result: any;
      try {
        result = await track(app, app.proc.request("test/flushReverse", { duplicate: action.duplicate }, 3000));
      } catch {
        return;
      }
      assert(
        typeof result?.flushed === "number",
        "flush-reverse-ack",
        `test/flushReverse resolved with unexpected payload: ${JSON.stringify(result)}`,
      );
      return;
    }

    if (action.op === "emitNoise") {
      let result: any;
      try {
        result = await track(app, app.proc.request("test/emitNoise", { kind: action.kind }, 3000));
      } catch {
        return;
      }
      assert(
        result?.emitted === action.kind,
        "emit-noise-ack",
        `test/emitNoise(${action.kind}) resolved with unexpected payload: ${JSON.stringify(result)}`,
      );
      return;
    }

    if (action.op === "serverRequestReplies") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      const rebind = (label: string, permission?: (params: any) => Promise<any>, elicitation?: (params: any) => Promise<any>) => {
        app.proc.rebindHandlers({
          onUpdate: (sessionID, update) => {
            app.updateCalls.push({ handler: label, sessionID: String(sessionID ?? ""), text: String((update as any)?.content?.text ?? "") });
          },
          onPermissionRequest: permission,
          onElicitationRequest: elicitation,
          onExit: () => {
            app.exitCount += 1;
          },
        } as any);
      };
      const sendServerRequest = async (kind: string): Promise<{ readonly sentMethod?: string; readonly serverId?: string; readonly reply?: any }> => {
        return await track(app, app.proc.request("test/serverRequest", { kind }, 3000));
      };
      const sameJson = (actual: unknown, expected: unknown) => JSON.stringify(actual) === JSON.stringify(expected);
      try {
        rebind("fallback", undefined, undefined);
        const permFallback = await sendServerRequest("permission");
        assert(
          sameJson(permFallback?.reply, {
            jsonrpc: "2.0",
            id: permFallback?.serverId,
            result: { outcome: { outcome: "selected", optionId: "reject" } },
          }),
          "permission-fallback-reply-exact",
          `unexpected permission fallback reply: ${JSON.stringify(permFallback?.reply)}`,
        );
        const elicFallback = await sendServerRequest("elicitation");
        assert(
          sameJson(elicFallback?.reply, { jsonrpc: "2.0", id: elicFallback?.serverId, result: { action: "cancel" } }),
          "elicitation-fallback-reply-exact",
          `unexpected elicitation fallback reply: ${JSON.stringify(elicFallback?.reply)}`,
        );
        const unsupportedFallback = await sendServerRequest("unsupported");
        assert(
          sameJson(unsupportedFallback?.reply, {
            jsonrpc: "2.0",
            id: unsupportedFallback?.serverId,
            error: { code: -32601, message: "Unsupported client method: test/unknownMethod" },
          }),
          "unsupported-method-reply-exact",
          `unexpected unsupported reply: ${JSON.stringify(unsupportedFallback?.reply)}`,
        );
        const persistentFallback = await sendServerRequest("persistentPermission");
        assert(
          sameJson(persistentFallback?.reply, {
            jsonrpc: "2.0",
            id: persistentFallback?.serverId,
            result: { outcome: { outcome: "cancelled" } },
          }),
          "persistent-only-permission-fallback-cancels",
          `persistent-only permission was not cancelled: ${JSON.stringify(persistentFallback?.reply)}`,
        );

        rebind(
          "server-requests",
          async () => ({ outcome: "selected", optionId: "allow" }),
          async () => ({ action: "accept", content: { choice: "A" } }),
        );
        const permCallback = await sendServerRequest("permission");
        assert(
          sameJson(permCallback?.reply, {
            jsonrpc: "2.0",
            id: permCallback?.serverId,
            result: { outcome: { outcome: "selected", optionId: "allow" } },
          }),
          "permission-callback-reply-exact",
          `unexpected permission callback reply: ${JSON.stringify(permCallback?.reply)}`,
        );
        const elicCallback = await sendServerRequest("elicitation");
        assert(
          sameJson(elicCallback?.reply, {
            jsonrpc: "2.0",
            id: elicCallback?.serverId,
            result: { action: "accept", content: { choice: "A" } },
          }),
          "elicitation-callback-reply-exact",
          `unexpected elicitation callback reply: ${JSON.stringify(elicCallback?.reply)}`,
        );
        const unsupportedCallback = await sendServerRequest("unsupported");
        assert(
          sameJson(unsupportedCallback?.reply, {
            jsonrpc: "2.0",
            id: unsupportedCallback?.serverId,
            error: { code: -32601, message: "Unsupported client method: test/unknownMethod" },
          }),
          "unsupported-method-reply-exact-with-callbacks",
          `unexpected unsupported callback reply: ${JSON.stringify(unsupportedCallback?.reply)}`,
        );
        rebind("persistent-option-callback", async () => ({ outcome: "selected", optionId: "allow-always" }));
        const persistentCallback = await sendServerRequest("persistentPermission");
        assert(
          sameJson(persistentCallback?.reply, {
            jsonrpc: "2.0",
            id: persistentCallback?.serverId,
            result: { outcome: { outcome: "cancelled" } },
          }),
          "persistent-option-callback-cancels",
          `persistent option callback was not cancelled: ${JSON.stringify(persistentCallback?.reply)}`,
        );
        rebind("unknown-option-callback", async () => ({ outcome: "selected", optionId: "not-listed" }));
        const unknownOptionCallback = await sendServerRequest("permission");
        assert(
          sameJson(unknownOptionCallback?.reply, {
            jsonrpc: "2.0",
            id: unknownOptionCallback?.serverId,
            result: { outcome: { outcome: "cancelled" } },
          }),
          "unknown-option-callback-cancels",
          `unknown option callback was not cancelled: ${JSON.stringify(unknownOptionCallback?.reply)}`,
        );
      } catch (err) {
        if (app.disposed || app.proc.isClosed) return;
        throw err;
      }
      });
      return;
    }

    if (action.op === "rebindMidFlight") {
      await withScenarioLock(app, async () => {
      if (app.disposed || app.proc.isClosed) return;
      try {
        const held = track(app, app.proc.request("test/hold", {}, 3000));
        void held.catch(() => undefined);
        await yieldTick();
        const beforeCount = app.updateCalls.length;
        app.proc.rebindHandlers({
          onUpdate: (sessionID, update) => {
            app.updateCalls.push({ handler: "rebound", sessionID: String(sessionID ?? ""), text: String((update as any)?.content?.text ?? "") });
          },
          onPermissionRequest: async () => ({ outcome: "selected", optionId: "allow" }),
          onElicitationRequest: async () => ({ action: "accept", content: { choice: "A" } }),
          onExit: () => {
            app.exitCount += 1;
          },
        } as any);
        const emitted = await track(app, app.proc.request("test/emitUpdate", { text: "rebound-note", sessionId: "s1" }, 3000));
        assert(emitted?.sent === true, "rebind-update-emitted", `test/emitUpdate resolved unexpectedly: ${JSON.stringify(emitted)}`);
        const addedUpdates = app.updateCalls.slice(beforeCount);
        assert(
          addedUpdates.some((entry) => entry.handler === "rebound" && entry.sessionID === "s1" && entry.text === "rebound-note"),
          "rebind-routes-updates-to-new-handler",
          `rebound onUpdate did not receive notification: ${JSON.stringify(addedUpdates)}`,
        );
        assert(
          !addedUpdates.some((entry) => entry.handler === "initial" && entry.text === "rebound-note"),
          "rebind-stops-old-update-handler",
          `old onUpdate still received notification: ${JSON.stringify(addedUpdates)}`,
        );
        const requestResult = await track(app, app.proc.request("test/serverRequest", { kind: "permission" }, 3000));
        assert(
          JSON.stringify(requestResult?.reply) ===
            JSON.stringify({
              jsonrpc: "2.0",
              id: requestResult?.serverId,
              result: { outcome: { outcome: "selected", optionId: "allow" } },
            }),
          "rebind-routes-server-request-to-new-handler",
          `unexpected server request reply after rebind: ${JSON.stringify(requestResult?.reply)}`,
        );
        const flushed = await track(app, app.proc.request("test/flushReverse", { duplicate: false }, 3000));
        assert(typeof flushed?.flushed === "number", "rebind-flush-ack", `flushReverse failed: ${JSON.stringify(flushed)}`);
        const heldResult = await held;
        assert(heldResult?.flushed !== undefined, "rebind-preserves-in-flight-request", `held request lost after rebind: ${JSON.stringify(heldResult)}`);
      } catch (err) {
        if (app.disposed || app.proc.isClosed) return;
        throw err;
      }
      });
      return;
    }

    if (action.op === "crashChild") {
      app.crashed = true;
      let outcome: "resolved" | "rejected" = "resolved";
      try {
        await track(app, app.proc.request("test/crash", {}, 3000));
      } catch {
        outcome = "rejected";
      }
      assert(outcome === "rejected", "crash-rejects-pending", "test/crash request unexpectedly resolved");
      return;
    }

    app.disposed = true;
    await app.proc.dispose(0);
  },
  observe(app): AcpSnapshot {
    return {
      disposed: app.disposed,
      crashed: app.crashed,
      isClosed: app.proc.isClosed,
      exitCount: app.exitCount,
      pendingSize: (app.proc as any).pending.size,
      inFlightRequests: app.inFlightRequests,
      doubleSettledCount: app.doubleSettledCount,
    };
  },
  async close(app) {
    await app.proc.dispose(0);
  },
});

export default test<Action>({
  id: "acp-process",
  maxSteps: 10,
  concurrency: 3,
  hosts: { acp: acpHost },
  choices(w): Choice<Action>[] {
    const snap = w.snapshots.acp;
    if (snap.disposed || snap.crashed) return [];
    return [
      choice({ op: "reviewMode" }, 2),
      choice({ op: "reviewModeAlready" }, 1),
      choice({ op: "reviewModeLifecycle" }, 2),
      choice({ op: "reviewModeUnsupported" }, 1),
      choice({ op: "reviewModeMalformed" }, 1),
      choice({ op: "reviewModeSetFailure" }, 1),
      choice({ op: "reviewModeUnconfirmed" }, 1),
      choice({ op: "reviewModeInvalidLifecycle" }, 1),
      choice({ op: "echo", splitUtf8: false }, 3),
      choice({ op: "echo", splitUtf8: true }, 4),
      choice({ op: "holdAndAbort" }, 2),
      choice({ op: "holdAndTimeout" }, 2),
      choice({ op: "hold" }, 3),
      choice({ op: "flushReverse", duplicate: false }, 3),
      choice({ op: "flushReverse", duplicate: true }, 2),
      choice({ op: "emitNoise", kind: "null" }, 2),
      choice({ op: "emitNoise", kind: "number" }, 2),
      choice({ op: "emitNoise", kind: "array" }, 2),
      choice({ op: "emitNoise", kind: "badPermOptions" }, 3),
      choice({ op: "serverRequestReplies" }, 3),
      choice({ op: "rebindMidFlight" }, 3),
      choice({ op: "crashChild" }, 1),
      choice({ op: "disposeNow" }, 1),
    ];
  },
  async act(w, action) {
    w.hosts.acp.send(action);
  },
  check(w) {
    const snap = w.snapshots.acp;
    assert(
      snap.inFlightRequests === 0 && snap.pendingSize === 0,
      "no-pending-at-rest",
      `${snap.inFlightRequests} in-flight request(s) and ${snap.pendingSize} pending RPC entr(ies) at quiet`,
    );
    assert(
      snap.doubleSettledCount === 0,
      "no-double-settlement",
      `${snap.doubleSettledCount} RPC request(s) settled more than once`,
    );
    assert(
      snap.exitCount <= 1,
      "exit-notified-at-most-once",
      `onExit fired ${snap.exitCount} times for one AcpProcess`,
    );
    assert(!snap.crashed || snap.isClosed, "closed-after-crash", "AcpProcess reports open after child crash");
    assert(
      !snap.crashed || snap.disposed || snap.exitCount === 1,
      "exit-notified-on-crash",
      `expected 1 onExit callback after child crash, got ${snap.exitCount}`,
    );
    assert(!snap.disposed || snap.isClosed, "closed-after-dispose", "AcpProcess reports open after dispose");
    assert(!snap.disposed || snap.pendingSize === 0, "no-pending-after-dispose", `${snap.pendingSize} pending RPC entr(ies) after dispose`);
  },
});
