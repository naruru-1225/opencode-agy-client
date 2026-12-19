// Synthetic ACP server for isolated catalog tests. It never calls a model or
// executes tools; prompt requests fail closed.
import { createInterface } from "node:readline";

if (process.argv.includes("--version")) {
  console.log("1.6.1");
  process.exit(0);
}
if (!process.argv.includes("acp")) {
  console.error("unsupported synthetic invocation");
  process.exit(2);
}
const variants = ["low", "medium", "high", "xhigh"];
const models = [
  ...variants.map((level) => ({ modelId: `gemini-4-neon-${level}`, name: `Neon ${level}` })),
  ...variants.map((level) => ({ modelId: `gemini-helium-${level}`, name: `Helium ${level}` })),
];
const write = (v: unknown) => process.stdout.write(`${JSON.stringify(v)}\n`);
createInterface({ input: process.stdin }).on("line", (line) => {
  let m: any;
  try { m = JSON.parse(line); } catch { return; }
  if (m.id === undefined) return;
  const result = m.method === "initialize"
    ? { protocolVersion: 2, agentInfo: { name: "Synthetic ACP", version: "1.6.1" }, agentCapabilities: { sessionCapabilities: { close: {} } } }
    : m.method === "session/new"
      ? {
          sessionId: "synthetic-catalog-session",
          models: { currentModelId: "gemini-4-neon-high", availableModels: models },
          configOptions: [
            { id: "model", currentValue: "gemini-4-neon", options: [{ value: "gemini-4-neon", name: "Neon" }, { value: "gemini-helium", name: "Helium" }] },
            { id: "thought_level", currentValue: "high", options: variants.map((value) => ({ value, name: value })) },
          ],
          modes: { currentModeId: "default", availableModes: [{ id: "default", name: "Default" }] },
        }
      : m.method === "session/close" || m.method === "authenticate" ? {} : undefined;
  if (result === undefined) write({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "synthetic request not supported" } });
  else write({ jsonrpc: "2.0", id: m.id, result });
});
