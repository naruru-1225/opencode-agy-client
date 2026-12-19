// Build a catalog-only candidate from the specifically audited Windows 0.7.1
// vendor snapshot. This script never edits the source or an existing output.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const [sourceArg, outputArg] = process.argv.slice(2);
if (!sourceArg || !outputArg) throw new Error("Usage: node build-catalog-backport.mjs <vendor-package> <new-output-directory>");
const source = path.resolve(sourceArg), output = path.resolve(outputArg);
const inside = (parent, child) => child === parent || child.startsWith(parent + path.sep);
if (inside(source, output) || inside(output, source) || fs.existsSync(output)) throw new Error("Output must be a new directory outside the source.");
const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const inventory = [];
function collect(dir, relative = "") {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = path.join(relative, entry.name);
    if (entry.isDirectory()) collect(path.join(dir, entry.name), rel);
    else if (entry.isFile()) inventory.push([rel.replace(/\\/g, "/"), sha256(fs.readFileSync(path.join(dir, entry.name)))]);
    else throw new Error(`Unsupported source entry: ${rel}`);
  }
}
collect(source);
inventory.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
if (sha256(JSON.stringify(inventory)) !== "80e3b9e6a6f6e836d2d79a0b8031c15e3c29e7f5d266f8a2127c0e741b4be618") {
  throw new Error("Source package inventory does not match the audited vendor snapshot.");
}
const expected = {
  "src/session-bridge.ts": "396002dca5c8f49d1ff34a6b0d3746bc2e9cbea2b3072e9b42447715a047bf22",
  "src/index.ts": "0ef88129f25423b41e3f9924ee40dd80e9ee2ad1a1ce487f5e9c43e8c0872219",
  "src/acp-client.ts": "e6fb6b3c61f48cadcc108f4906b4bbb19956cf1f0ba5351521289c51469fb816",
  "package.json": "87653c1e0e63376cdd60b0353412574b992909bf47ce6761904cf0c3fb25188a",
};
for (const [name, digest] of Object.entries(expected)) {
  if (sha256(fs.readFileSync(path.join(source, name))) !== digest) throw new Error(`Unexpected source bytes: ${name}`);
}
function replaceOnce(text, before, after) {
  const at = text.indexOf(before);
  if (at < 0 || text.indexOf(before, at + before.length) >= 0) throw new Error(`Expected exactly one patch anchor: ${before.slice(0, 80)}`);
  return text.slice(0, at) + after + text.slice(at + before.length);
}

let bridge = fs.readFileSync(path.join(source, "src/session-bridge.ts"), "utf8");
bridge = replaceOnce(bridge,
  'const CATALOG_STORAGE_KEY = "opencode-agy-client:catalog:v1";',
  'const CATALOG_STORAGE_KEY = "opencode-agy-client:catalog:v1";\nconst CATALOG_TTL_MS = 24 * 60 * 60 * 1000;\nconst catalogStale = (time: number) => !Number.isFinite(time) || time <= 0 || time > Date.now() || Date.now() - time >= CATALOG_TTL_MS;\nconst isHeliumModelId = (id: unknown) => typeof id === "string" && /^(?:[a-z0-9._-]+\\/)?gemini[-_]?helium(?:$|[^a-z0-9])/i.test(id.trim());');
bridge = replaceOnce(bridge, "  private catalogHydratedFromSource = false;", "  private catalogHydratedFromSource = false;\n  private catalogRefreshedAt = 0;");
bridge = replaceOnce(bridge,
  "if (this.disposed || this.catalogHydratedFromSource || isTempDirectory(this.defaultCwd)) return false;",
  "if (this.disposed || (this.catalogHydratedFromSource && !catalogStale(this.catalogRefreshedAt)) || isTempDirectory(this.defaultCwd)) return false;");
bridge = replaceOnce(bridge,
  'if (this.catalogHydratedFromSource) return { status: "skipped", reason: "catalog-hydrated" };',
  'if (this.catalogHydratedFromSource && !catalogStale(this.catalogRefreshedAt)) return { status: "skipped", reason: "catalog-hydrated" };');
bridge = replaceOnce(bridge, "return this.probeCatalogAndHealth({ force: false });", "return this.probeCatalogAndHealth({ force: true });");
bridge = replaceOnce(bridge,
  "      if (probeResult && hasLiveModelSource(probeResult)) {\n        this.updateCatalogFromSessionData(probeResult);\n        await this.catalogWriteChain;\n      }",
  `      if (!probeResult || !hasLiveModelSource(probeResult)) {
        return { status: "error", reason: "ACP returned no model catalog; the existing catalog was retained." };
      }
      const available = (probeResult.models as any)?.availableModels;
      const options = probeResult.configOptions;
      if ((available !== undefined && (!Array.isArray(available) || available.some((m: any) =>
        !m || typeof m.modelId !== "string" || !m.modelId.trim() || (m.name !== undefined && typeof m.name !== "string")))) ||
        (options !== undefined && !Array.isArray(options)) ||
        (Array.isArray(options) && options.some((o: any) => o?.id === "model" &&
          (!Array.isArray(o.options) || o.options.some((v: any) => typeof v?.value !== "string" || !v.value.trim()))))) {
        return { status: "error", reason: "ACP returned a malformed model catalog; the existing catalog was retained." };
      }
      this.updateCatalogFromSessionData(probeResult);
      await this.catalogWriteChain;`);
bridge = replaceOnce(bridge,
  "      const parsed = parseStoredCatalog(raw);\n      for (const [modelId, limit]",
  '      const stamp = raw && typeof raw === "object" ? (raw as Record<string, unknown>).refreshedAt : undefined;\n      this.catalogRefreshedAt = typeof stamp === "number" ? stamp : 0;\n      const parsed = parseStoredCatalog(raw);\n      for (const [modelId, limit]');
bridge = replaceOnce(bridge,
  "      if (\n        probedUpdated ||\n        catalogChanged ||\n        JSON.stringify(merged) !== JSON.stringify(stored.models) ||\n        Object.keys(probed).length !== stored.probed.size ||\n        Object.keys(contextLimits).length !== stored.contextLimits.size\n      ) {\n        await this.ctx.storage.set(CATALOG_STORAGE_KEY, { version: 1, models: merged, probed, contextLimits });\n      }",
  "      const refreshedAt = sessionResult?.models ? Date.now() : this.catalogRefreshedAt;\n      if (sessionResult?.models || probedUpdated || catalogChanged || JSON.stringify(merged) !== JSON.stringify(stored.models) || Object.keys(probed).length !== stored.probed.size || Object.keys(contextLimits).length !== stored.contextLimits.size) {\n        await this.ctx.storage.set(CATALOG_STORAGE_KEY, { version: 1, models: merged, probed, contextLimits, refreshedAt });\n      }\n      if (sessionResult?.models) this.catalogRefreshedAt = refreshedAt;");
bridge = replaceOnce(bridge,
  "await this.ctx.storage.set(CATALOG_STORAGE_KEY, { version: 1, models: withLimit, probed, contextLimits });",
  "await this.ctx.storage.set(CATALOG_STORAGE_KEY, { version: 1, models: withLimit, probed, contextLimits, refreshedAt: this.catalogRefreshedAt });");
bridge = replaceOnce(bridge,
  '        if (!sessionID) return { stream: bridge.immediateStream("session_required", "Refused request: missing x-opencode-session-id header.") };',
  `        if (!sessionID) return { stream: bridge.immediateStream("session_required", "Refused request: missing x-opencode-session-id header.") };
        // Discovery and manual selection are not execution acceptance.
        // Keep this explicit hold until Helium's product route is accepted.
        if (isHeliumModelId(modelID)) {
          const prevCtx = bridge.sessions.get(sessionID)?.lastContextUsed;
          const pendingReply = bridge.consumePendingCommandReply(sessionID, options?.prompt);
          if (pendingReply !== undefined) return { stream: bridge.immediateStream("local_command", pendingReply, prevCtx) };
          return { stream: bridge.immediateErrorStream(new Error("Helium execution is not accepted in this catalog-only candidate."), "model_not_accepted", prevCtx) };
        }`);
bridge = replaceOnce(bridge,
  "        const target = resolveAcpModelTarget(bridge.catalog, modelID, variant);",
  `        const target = resolveAcpModelTarget(bridge.catalog, modelID, variant);
        if (isHeliumModelId(target.acpModelId) || isHeliumModelId(target.baseModelId)) {
          return { stream: bridge.immediateErrorStream(new Error("Helium execution is not accepted in this catalog-only candidate."), "model_not_accepted", prevCtx) };
        }`);

let index = fs.readFileSync(path.join(source, "src/index.ts"), "utf8");
index = replaceOnce(index, "        for (const cmd of ACP_WORKFLOW_COMMANDS) {",
  `        editor.add({
          name: "agy-models-refresh",
          description: "Refresh the Antigravity catalog without sending a prompt.",
          execute: async (input: any) => {
            const result = await bridge.probeCatalogAndHealth({ force: true });
            const text = result.status === "ok"
              ? "Antigravity catalog probe completed; Router and Safety policies remain unchanged."
              : \`Antigravity catalog probe \${result.status}: \${result.reason}. Existing catalog was retained.\`;
            await emitCommandOutput(input?.sessionID, "agy-models-refresh", text);
          },
        });
        for (const cmd of ACP_WORKFLOW_COMMANDS) {`);

fs.cpSync(source, output, { recursive: true, errorOnExist: true, force: false });
fs.writeFileSync(path.join(output, "src/session-bridge.ts"), bridge);
fs.writeFileSync(path.join(output, "src/index.ts"), index);
const pkg = JSON.parse(fs.readFileSync(path.join(output, "package.json"), "utf8"));
if (pkg.version !== "0.7.1") throw new Error("Unexpected package version.");
pkg.version = "0.7.1-catalog.4";
fs.writeFileSync(path.join(output, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
console.log(JSON.stringify({ source, output, version: pkg.version, modified: ["src/session-bridge.ts", "src/index.ts", "package.json"], sourceHashes: expected }, null, 2));
