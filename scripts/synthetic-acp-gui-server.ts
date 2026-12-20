// Synthetic ACP stdio server for safe, zero-model, zero-credential owner GUI
// permission-rejection acceptance testing against the real 0.8.0 AgySessionBridge.
//
// Behavior:
// - Exposes gemini-4-neon (low/medium/high/xhigh) and mode "default".
// - Never calls any external model API and never reads credentials or user files.
// - On a normal user prompt: sends a real session/request_permission for write_file
//   targeting blocked_write.txt. If rejected, simulates raw Gemini's silent
//   end_turn ("") so AgySessionBridge's real auto-continuation fires.
// - On the synthetic continuation prompt ("[OpenCode permission notice] ..."):
//   emits INDEPENDENT_TASK_DONE without retrying blocked_write.txt.
import { createInterface } from "node:readline";

if (process.argv.includes("--version")) {
  console.log("1.6.1");
  process.exit(0);
}
if (!process.argv.includes("acp")) {
  console.error("Usage: synthetic-acp-gui-server.ts acp");
  process.exit(2);
}

const variants = ["low", "medium", "high", "xhigh"];
const models = variants.map((level) => ({ modelId: `gemini-4-neon-${level}`, name: `Neon ${level}` }));
const write = (v: unknown) => process.stdout.write(`${JSON.stringify(v)}\n`);
const pendingClientRequests = new Map<number, (msg: any) => void>();
let nextServerReqId = 9000;
let activeSessionId = "synthetic-gui-session";

function sendClientRequest(method: string, params: unknown): Promise<any> {
  const id = nextServerReqId++;
  return new Promise((resolve) => {
    pendingClientRequests.set(id, resolve);
    write({ jsonrpc: "2.0", id, method, params });
  });
}

function extractPromptText(prompt: any): string {
  if (!Array.isArray(prompt)) return "";
  return prompt
    .map((b) => (b && typeof b.text === "string" ? b.text : ""))
    .join("\n");
}

createInterface({ input: process.stdin }).on("line", async (line) => {
  let m: any;
  try {
    m = JSON.parse(line);
  } catch {
    return;
  }

  // Handle response to a server-to-client request (session/request_permission).
  if (m.id !== undefined && !m.method && pendingClientRequests.has(m.id)) {
    const resolve = pendingClientRequests.get(m.id)!;
    pendingClientRequests.delete(m.id);
    resolve(m);
    return;
  }

  if (m.method === "session/cancel") {
    return;
  }

  if (m.id === undefined) return;

  if (m.method === "initialize") {
    write({
      jsonrpc: "2.0",
      id: m.id,
      result: {
        protocolVersion: 2,
        agentInfo: { name: "Synthetic GUI ACP", version: "1.6.1" },
        agentCapabilities: { sessionCapabilities: { close: {} } },
      },
    });
    return;
  }

  if (m.method === "authenticate" || m.method === "session/close" || m.method === "session/set_model" || m.method === "session/set_mode") {
    write({ jsonrpc: "2.0", id: m.id, result: {} });
    return;
  }

  if (m.method === "session/set_config_option") {
    write({
      jsonrpc: "2.0",
      id: m.id,
      result: {
        configOptions: [
          { id: "model", currentValue: "gemini-4-neon", options: [{ value: "gemini-4-neon", name: "Neon" }] },
          { id: "thought_level", currentValue: String(m.params?.value ?? "low"), options: variants.map((value) => ({ value, name: value })) },
          { id: "mode", currentValue: "default", options: [{ value: "default", name: "Default" }] },
        ],
      },
    });
    return;
  }

  if (m.method === "session/new") {
    activeSessionId = "synthetic-gui-session";
    write({
      jsonrpc: "2.0",
      id: m.id,
      result: {
        sessionId: activeSessionId,
        models: { currentModelId: "gemini-4-neon-low", availableModels: models },
        configOptions: [
          { id: "model", currentValue: "gemini-4-neon", options: [{ value: "gemini-4-neon", name: "Neon" }] },
          { id: "thought_level", currentValue: "low", options: variants.map((value) => ({ value, name: value })) },
          { id: "mode", currentValue: "default", options: [{ value: "default", name: "Default" }] },
        ],
        modes: { currentModeId: "default", availableModes: [{ id: "default", name: "Default" }] },
      },
    });
    return;
  }

  if (m.method === "session/prompt") {
    const sid = String(m.params?.sessionId ?? activeSessionId);
    const text = extractPromptText(m.params?.prompt);

    if (text.includes("[OpenCode permission notice]")) {
      write({
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: sid,
          update: {
            sessionUpdate: "agent_message_chunk",
            content: {
              type: "text",
              text: "Skipped blocked_write.txt because permission was declined.\n\nINDEPENDENT_TASK_DONE",
            },
          },
        },
      });
      write({ jsonrpc: "2.0", id: m.id, result: { stopReason: "end_turn" } });
      return;
    }

    const callId = `syn_write_${Date.now()}`;
    write({
      jsonrpc: "2.0",
      method: "session/update",
      params: {
        sessionId: sid,
        update: {
          sessionUpdate: "tool_call",
          toolCallId: callId,
          name: "write_file",
          kind: "edit",
          status: "in_progress",
          title: "File blocked_write.txt",
          locations: [{ path: "blocked_write.txt" }],
        },
      },
    });

    const permResp = await sendClientRequest("session/request_permission", {
      sessionId: sid,
      toolCall: {
        toolCallId: callId,
        name: "write_file",
        kind: "edit",
        title: "File blocked_write.txt",
        locations: [{ path: "blocked_write.txt" }],
        rawInput: { path: "blocked_write.txt", content: "HELLO" },
      },
      options: [
        { optionId: "allow_once", kind: "allow_once", name: "Allow once" },
        { optionId: "reject_once", kind: "reject_once", name: "Reject once" },
      ],
    });

    const selected = permResp?.result?.outcome?.optionId;
    if (selected === "allow_once") {
      write({
        jsonrpc: "2.0",
        method: "session/update",
        params: { sessionId: sid, update: { sessionUpdate: "tool_call_update", toolCallId: callId, status: "completed" } },
      });
      write({
        jsonrpc: "2.0",
        method: "session/update",
        params: { sessionId: sid, update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "ALLOWED_PATH_EXECUTED (synthetic; no file written)" } } },
      });
    } else {
      // Simulate raw Gemini's silent stop after rejection so AgySessionBridge auto-continues.
      write({
        jsonrpc: "2.0",
        method: "session/update",
        params: { sessionId: sid, update: { sessionUpdate: "tool_call_update", toolCallId: callId, status: "failed" } },
      });
    }
    write({ jsonrpc: "2.0", id: m.id, result: { stopReason: "end_turn" } });
    return;
  }

  write({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: `Unsupported synthetic method: ${m.method}` } });
});
