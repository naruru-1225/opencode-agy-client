import { createHash } from "node:crypto";
import path from "node:path";
import { Plugin } from "@opencode/plugin";
import type { AcpDiscoveredModel } from "./acp-client.js";
import { SubagentBroker } from "./subagent-broker.js";
import { fetchAgyQuotaStructured, formatAgyQuotaBuckets, scrubSecrets } from "./binary.js";
import { isValidQuotaBridgeToken, parseEnvQuotaBridgePort, QUOTA_BRIDGE_PORT_ENV, QUOTA_BRIDGE_TOKEN_ENV, startAgyQuotaBridge, toQuotaV1Payload, type AgyQuotaBridgeHandle } from "./quota-bridge.js";
import { ACP_PROVIDER_ID, defaultContextLimitForModel, flagAcpToolErrors, PLUGIN_ID, sanitizeForAcpModel, sanitizeForNonAcpModel, summarizeTitleFromMessages } from "./prompt-guard.js";
import { AgySessionBridge, clearReloadHandoverForLocation, extractOpenCodeDate, extractOpenCodeInstructions, isTempDirectory, resolveAgentSystem, writeAcpTurnContext } from "./session-bridge.js";
import { createVerifiedActiveGuardianSession, evaluateCombinedOperationReview } from "./guardian-runtime.js";
import { CoreHttpClient, CoreIpcClient } from "./core-ipc-client.js";
import { CoreSharedMemoryClient } from "./core-memory-client.js";
import { CoreOperationReviewClient } from "./operation-review-client.js";
import {
  WindowsDevWorkerClient,
  WindowsDevWorkerRuntime,
  createOpenCodeDevWorkerExecutor,
} from "./dev-worker-v12.js";
import { createCoreIpcDelegationPort } from "./delegation-client.js";
import { QuotaTrendRecorder, classifyQuotaError, evaluateQuotaBucket } from "./quota-health.js";
import { buildRouterUiSnapshot, type RouterModelRegistryEntry } from "./router-adapter.js";
import { aggregateSystemHealth, classifyFault, type SubsystemHealthSnapshot, type SubsystemId } from "./runtime-health.js";
import { createTelemetryEvent } from "./core-shared-port.js";
import { extractOpenCodeSkillEntries } from "./skill-bridge.js";
import { AgyRpc, type AgyBlockState, type AgyResetSettingsInput, type AgySettingsSnapshot, type AgyUpdateSettingsInput } from "./rpc.js";
import {
  applyPatchToOverrides, applyResetToOverrides, areStoredOverridesEqual, buildAvailableMcpServers, createSettingsMutationQueue,
  diffEffectiveSettings, hasLegacyPluginOptions, importLegacyPluginOptions, mergeEffectiveSettings, mergeImportedOverrides,
  pruneEmptyOverrides, REFRESH_REQUIRED_SETTING_KEYS, resolveQuotaBridgePortState, resolveQuotaBridgeTokenState, sanitizeStoredOverrides,
  SETTINGS_MIGRATED_STORAGE_KEY, SETTINGS_STORAGE_KEY, toBridgeCodeModeOptions, toBridgeMcpForwardOptions, toPublicOverrides,
  type OverridesMutationResult, type StoredSettingsOverrides,
} from "./settings-store.js";

const ACP_WORKFLOW_COMMANDS = [
  ["agy-goal", "goal", "Run until the specified goal is completely finished (Antigravity native /goal)."],
  ["plan", "plan", "Plan carefully before executing a task (Antigravity ACP)."],
  ["grill-me", "grill-me", "Interview me to align on a plan (Antigravity ACP)."],
  ["browser", "browser", "Invoke Antigravity's browser agent for web tasks (Antigravity ACP)."],
  ["schedule", "schedule", "Run an instruction on a recurring schedule or one-time timer (Antigravity ACP)."],
  ["teamwork", "teamwork", "Invoke a team of Antigravity agents for large projects (Antigravity ACP)."],
  ["learn", "learn", "Reflect on recent successes or corrections to capture reusable skills or rules (Antigravity ACP)."],
  ["boost", "boost", "Run Antigravity's multi-agent workflow for complex tasks (Antigravity ACP)."],
  ["swarm", "swarm", "Run parallel Antigravity agents (Preview, uses high quota; Antigravity ACP)."],
] as const;

const AUTH_METHODS = [
  { id: "oauth-personal", type: "external", label: "Google login (personal, via agy)" },
  { id: "oauth-business", type: "external", label: "Google login (Enterprise / Workspace, via agy)" },
  { type: "key", label: "Gemini API key" },
  { id: "agent-platform", type: "external", label: "Vertex AI / Agent Platform (Application Default Credentials)" },
] as const;

interface CatalogRef { readonly cost?: unknown; readonly family?: string; readonly time?: { readonly released?: unknown }; }
const readCatalogEntry = (models: unknown, key: string): CatalogRef | undefined => {
  if (!models || typeof models !== "object") return undefined;
  const candidate = typeof (models as { get?: unknown }).get === "function" ? (models as { get(k: string): unknown }).get(key)
    : Object.hasOwn(models, key) ? (models as Record<string, unknown>)[key] : undefined;
  return candidate && typeof candidate === "object" ? (candidate as CatalogRef) : undefined;
};
const lookupCatalogModel = (models: unknown, id: string, allowVertexDefault?: boolean) =>
  readCatalogEntry(models, id) ?? (allowVertexDefault && !id.includes("@") ? readCatalogEntry(models, `${id}@default`) : undefined);
const inferFamily = (m: AcpDiscoveredModel, refFamily?: string) =>
  m.family?.trim() || refFamily?.trim() || (/flash/i.test(m.id) ? "gemini-flash" : /haiku/i.test(m.id) ? "claude-haiku" : m.id);

const validRel = (r?: CatalogRef) => {
  const rel = r?.time?.released;
  return typeof rel === "number" && Number.isFinite(rel) && rel > 0 ? rel : undefined;
};

function buildModelEntries(models: readonly AcpDiscoveredModel[], gen: string, opts?: { readonly pricingProviderId?: "google" | "google-vertex"; readonly pricingModels?: unknown; readonly referenceModels?: unknown }): any[] {
  const vertex = opts?.pricingProviderId === "google-vertex";
  return models.map((m) => {
    const context = typeof m.contextLimit === "number" && Number.isFinite(m.contextLimit) && m.contextLimit > 0 ? Math.trunc(m.contextLimit) : defaultContextLimitForModel(m.id);
    const pricingRef = lookupCatalogModel(opts?.pricingModels, m.id, vertex);
    const refRef = !vertex && opts?.referenceModels === opts?.pricingModels ? pricingRef : lookupCatalogModel(opts?.referenceModels, m.id);
    return {
      id: m.id, modelID: m.id, providerID: ACP_PROVIDER_ID, type: "chat", name: m.name, package: "aisdk:agy-client",
      family: inferFamily(m, pricingRef?.family?.trim() || refRef?.family),
      settings: { opencodeAgyClientBridgeGeneration: gen, cache: { warming: false } },
      capabilities: { tools: true, temperature: false, input: ["text", "image", "pdf"], output: ["text"] },
      variants: m.variants.map((v) => (v.thoughtLevel?.trim() ? { id: v.id, settings: { effort: v.thoughtLevel.trim() } } : { id: v.id })),
      time: { released: validRel(pricingRef) ?? validRel(refRef) ?? 0 },
      cost: Array.isArray(pricingRef?.cost) ? pricingRef.cost : [],
      status: m.deprecated ? "deprecated" : "active",
      enabled: true,
      limit: { context, output: 0 },
    };
  });
}

const extractProviderID = (model: unknown): string | undefined => {
  if (typeof model === "string") { const i = model.trim().indexOf("/"); return i > 0 ? model.trim().slice(0, i).trim() || undefined : undefined; }
  return model && typeof model === "object" && typeof (model as any).providerID === "string" ? (model as any).providerID.trim() || undefined : undefined;
};
const isLocalCommandReportMessage = (msg: any) => msg?.role === "user" && Boolean(msg?.metadata?.[ACP_PROVIDER_ID]?.localStatus);
const stripLocalReports = (input: any): boolean => {
  if (!Array.isArray(input?.messages) || !input.messages.some(isLocalCommandReportMessage)) return false;
  input.messages = input.messages.filter((m: any) => !isLocalCommandReportMessage(m));
  return true;
};
const extractCommandArgs = (input: any): string =>
  typeof input?.prompt?.text === "string" ? input.prompt.text : typeof input?.text === "string" ? input.text : typeof input?.arguments === "string" ? input.arguments : "";
const errStr = (err: unknown) => scrubSecrets(err instanceof Error ? err.message : String(err));

export default Plugin.define({
  id: PLUGIN_ID,
  async setup(ctx: Plugin.Context) {
    const bridgeGeneration = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
    const rawOpts: Record<string, any> = (ctx.options ?? {}) as Record<string, any>;
    const readStorage = async (key: string) => ctx.storage.get(key).catch(() => undefined);
    const envQuotaPort = () => parseEnvQuotaBridgePort(process.env[QUOTA_BRIDGE_PORT_ENV]);

    let storedOverrides: StoredSettingsOverrides = sanitizeStoredOverrides(await readStorage(SETTINGS_STORAGE_KEY));
    const legacyPresent = hasLegacyPluginOptions(rawOpts), migratedMarker = await readStorage(SETTINGS_MIGRATED_STORAGE_KEY);
    let legacyOptionsNotice: string | undefined;
    const legacyWarnings: string[] = [];
    if (!migratedMarker && legacyPresent) {
      const { imported, warnings } = importLegacyPluginOptions(rawOpts);
      const merged = mergeImportedOverrides(storedOverrides, imported);
      if (Object.keys(merged).length > 0) { storedOverrides = merged; await ctx.storage.set(SETTINGS_STORAGE_KEY, merged as any); }
      await ctx.storage.set(SETTINGS_MIGRATED_STORAGE_KEY, { migratedAt: Date.now(), version: 1 } as any);
      legacyOptionsNotice = "Plugin options from opencode.json(c) were imported into Antigravity Settings. You can remove the options block from opencode.json(c); it is no longer read.";
      legacyWarnings.push(...warnings);
    } else if (legacyPresent) {
      legacyOptionsNotice = "Plugin options in opencode.json(c) are no longer read. Manage settings in Antigravity Settings and remove the options block from opencode.json(c).";
    }
    let effectiveSettings = mergeEffectiveSettings(storedOverrides, envQuotaPort()), settingsUpdatedAt = Date.now();
    let stopped = false, bridgeRef: AgySessionBridge | undefined, openCodeMcpServers: ReadonlyArray<readonly [string, any]> = [];
    let websearchDisabled = false, todoToolEnabled = false;
    const transforms: Array<{ dispose(): Promise<void> }> = [
      await ctx.mcp.transform((ed) => {
        openCodeMcpServers = ed.list().map(([n, cfg]) => { try { return [n, structuredClone(cfg)] as const; } catch { return [n, cfg] as const; } });
        if (bridgeRef && !stopped) void bridgeRef.reconcileCodeModeMcpClients().catch(() => {});
      }),
      await ctx.websearch.transform((ed) => {
        websearchDisabled = ed.default.get() === false;
        if (bridgeRef && !stopped) void bridgeRef.refreshCodeModeWebsearchState().catch(() => {});
      }),
      await ctx.tool.transform((ed) => { todoToolEnabled = ed.list().some((t) => t.id === "todowrite" || t.name === "todowrite"); }),
    ];

    const resolveSessionProviderID = async (sessionID: string): Promise<string | undefined> => {
      const session = await Promise.resolve(ctx.session.get({ sessionID })).catch(() => undefined);
      const fromSession = extractProviderID(session?.model);
      if (fromSession) return fromSession;
      const agentID = typeof session?.agent === "string" ? session.agent.trim() : "";
      if (agentID) {
        const agent = await Promise.resolve(ctx.agent.get({ agentID })).catch(() => undefined);
        const fromAgent = extractProviderID(agent?.data?.model);
        if (fromAgent) return fromAgent;
      }
      return extractProviderID((await Promise.resolve(ctx.model.default({ location: { directory: ctx.location.directory } })).catch(() => undefined))?.data);
    };

    let subagentBroker: SubagentBroker | undefined, subagentWarning: string | undefined;
    try { subagentBroker = new SubagentBroker(ctx, ctx.location.directory, { resolveSessionProviderID }); await subagentBroker.hydrateReloadCancelledChildren().catch(() => {}); }
    catch (err) { subagentWarning = err instanceof Error ? err.message : String(err); }

    let rpcRegistration: { readonly events: { readonly emit: (...args: any[]) => Promise<void> }; readonly dispose: () => Promise<void> } | undefined;
    const emitQuotaUpdated = (entries: readonly { readonly name: string; readonly percentRemaining: number; readonly label: string; readonly resetTimeIso?: string }[], text: string, updatedAt = Date.now(), expectedAuthRevision?: number) =>
      expectedAuthRevision !== undefined && expectedAuthRevision !== bridge.getQuotaAuthRevision()
        ? Promise.resolve()
        : rpcRegistration?.events.emit("quota_updated", {
          count: entries.length, text, updatedAt,
          entries: entries.map((e) => ({ name: e.name, percentRemaining: e.percentRemaining, label: e.label, ...(e.resetTimeIso !== undefined ? { resetTimeIso: e.resetTimeIso } : {}) })),
        }).catch(() => {}) ?? Promise.resolve();

    const bridgeConfig = () => ({
      authMethod: effectiveSettings.authMethod || undefined,
      codeMode: toBridgeCodeModeOptions(effectiveSettings),
      mcpForward: toBridgeMcpForwardOptions(effectiveSettings),
      skills: effectiveSettings.skills,
      worktrees: effectiveSettings.worktrees,
    });
    const bridge = new AgySessionBridge(ctx, ctx.location.directory, {
      ...bridgeConfig(),
      getOpenCodeMcpServers: () => openCodeMcpServers,
      isWebsearchDisabled: () => websearchDisabled,
      isTodoToolEnabled: () => todoToolEnabled,
      subagentBroker, subagentWarning, resolveSessionProviderID,
      onBlockStateChanged: (state: AgyBlockState) => { void rpcRegistration?.events.emit("state_changed", state).catch(() => {}); },
    });
    bridgeRef = bridge;
    if (legacyOptionsNotice) bridge.addStartupWarning("config", legacyOptionsNotice);
    for (const w of legacyWarnings) bridge.addStartupWarning("quota bridge", w);
    // Live runtime health, quota trends, Router UI snapshot, and optional CORE IPC client.
    const quotaTrends = new QuotaTrendRecorder();
    const healthSnapshots = new Map<SubsystemId, SubsystemHealthSnapshot>([
      ["opencode_backend", { id: "opencode_backend", state: "healthy", checkedAtMs: Date.now() }],
      ["quota_bridge", { id: "quota_bridge", state: "unknown", checkedAtMs: Date.now() }],
      ["guardian_adapter", { id: "guardian_adapter", state: "unknown", checkedAtMs: Date.now() }],
    ]);
    let coreClient: CoreHttpClient | CoreIpcClient | undefined;
    let coreMemoryClient: CoreSharedMemoryClient | undefined;
    let coreOperationReviewClient: CoreOperationReviewClient | undefined;
    let coreDevWorkerClient: WindowsDevWorkerClient | undefined;
    let coreDevWorkerRuntime: WindowsDevWorkerRuntime | undefined;
    let coreDelegationPort: ReturnType<typeof createCoreIpcDelegationPort> | undefined;
    const recordHealth = (snap: SubsystemHealthSnapshot) => {
      healthSnapshots.set(snap.id, snap);
      return aggregateSystemHealth([...healthSnapshots.values()]);
    };
    const coreCfg = (rawOpts && typeof rawOpts === "object" && !Array.isArray(rawOpts))
      ? (rawOpts as Record<string, unknown>).core
      : undefined;
    if (coreCfg && typeof coreCfg === "object" && !Array.isArray(coreCfg) && (coreCfg as Record<string, unknown>).enabled === true) {
      const cRec = coreCfg as Record<string, unknown>;
      const endpointUrl = typeof cRec.endpointUrl === "string" && cRec.endpointUrl.trim() ? cRec.endpointUrl.trim() : undefined;
      const tokenFile = typeof cRec.tokenFile === "string" && cRec.tokenFile.trim() ? cRec.tokenFile.trim() : undefined;
      const pythonExecutable = typeof cRec.pythonExecutable === "string" ? cRec.pythonExecutable.trim() : "";
      const coreRoot = typeof cRec.coreRoot === "string" ? cRec.coreRoot.trim() : "";
      const dbPath = typeof cRec.dbPath === "string" && cRec.dbPath.trim() ? cRec.dbPath.trim() : undefined;
      const authToken = typeof cRec.authToken === "string" && cRec.authToken.trim() ? cRec.authToken.trim() : undefined;
      const clientId = typeof cRec.clientId === "string" && cRec.clientId.trim() ? cRec.clientId.trim() : undefined;
      const timeoutMs = typeof cRec.timeoutMs === "number" ? cRec.timeoutMs : undefined;
      try {
        // When endpointUrl is set, connect ONLY to the remote CORE HTTPS service;
        // never spawn a local CORE process or fall back to a competing DB.
        coreClient = endpointUrl
          ? new CoreHttpClient({ endpointUrl, tokenFile, clientId, timeoutMs })
          : new CoreIpcClient({ pythonExecutable, coreRoot, dbPath, authToken, clientId, timeoutMs });
        coreMemoryClient = new CoreSharedMemoryClient(coreClient);
        const opRevCfg = (cRec.operationReview && typeof cRec.operationReview === "object" && !Array.isArray(cRec.operationReview))
          ? cRec.operationReview as Record<string, unknown>
          : undefined;
        if (opRevCfg?.enabled === true) {
          const ttlMs = typeof opRevCfg.ticketTtlMs === "number" && opRevCfg.ticketTtlMs > 0 ? opRevCfg.ticketTtlMs : undefined;
          coreOperationReviewClient = new CoreOperationReviewClient(coreClient, ttlMs ? { ttlMs } : undefined);
        }
        const devWorkerCfg = (cRec.devWorker && typeof cRec.devWorker === "object" && !Array.isArray(cRec.devWorker))
          ? cRec.devWorker as Record<string, unknown>
          : undefined;
        if (devWorkerCfg?.enabled === true) {
          const workerId = typeof devWorkerCfg.workerId === "string" && devWorkerCfg.workerId.trim()
            ? devWorkerCfg.workerId.trim()
            : `win-opencode-${(process.env.COMPUTERNAME ?? "host").toLowerCase()}`;
          const capabilities = Array.isArray(devWorkerCfg.capabilities)
            ? devWorkerCfg.capabilities.filter((v): v is string => typeof v === "string" && Boolean(v.trim()))
            : undefined;
          const heartbeatTtlSeconds = typeof devWorkerCfg.heartbeatTtlSeconds === "number" && devWorkerCfg.heartbeatTtlSeconds > 0
            ? devWorkerCfg.heartbeatTtlSeconds
            : undefined;
          const stateFilePath = typeof devWorkerCfg.stateFilePath === "string" && devWorkerCfg.stateFilePath.trim()
            ? devWorkerCfg.stateFilePath.trim()
            : undefined;
          const githubRepoSlug = typeof devWorkerCfg.githubRepoSlug === "string" && devWorkerCfg.githubRepoSlug.trim()
            ? devWorkerCfg.githubRepoSlug.trim()
            : undefined;
          coreDevWorkerClient = new WindowsDevWorkerClient(coreClient, {
            workerId,
            capabilities,
            heartbeatTtlSeconds,
            stateFilePath,
            githubRepoSlug,
            includeLocalRepoPath: false, // Remote Mac CORE cannot read Windows paths
          });
        }
        const hs = await coreClient.connect();
        bridge.setCoreMemoryClient(coreMemoryClient);
        if (coreDevWorkerClient && hs.capabilities.includes("delegation.heartbeat")) {
          const pollIntervalMs = typeof devWorkerCfg?.pollIntervalMs === "number" && devWorkerCfg.pollIntervalMs >= 1_000
            ? devWorkerCfg.pollIntervalMs
            : undefined;
          const heartbeatIntervalMs = typeof devWorkerCfg?.heartbeatIntervalMs === "number" && devWorkerCfg.heartbeatIntervalMs >= 5_000
            ? devWorkerCfg.heartbeatIntervalMs
            : undefined;
          const leaseRenewIntervalMs = typeof devWorkerCfg?.leaseRenewIntervalMs === "number" && devWorkerCfg.leaseRenewIntervalMs >= 5_000
            ? devWorkerCfg.leaseRenewIntervalMs
            : undefined;
          const baseRepoDir = typeof devWorkerCfg?.baseRepoDir === "string" && devWorkerCfg.baseRepoDir.trim()
            ? devWorkerCfg.baseRepoDir.trim()
            : undefined;
          const worktreeParentDir = typeof devWorkerCfg?.worktreeParentDir === "string" && devWorkerCfg.worktreeParentDir.trim()
            ? devWorkerCfg.worktreeParentDir.trim()
            : undefined;
          const opencodeExecutable = typeof devWorkerCfg?.opencodeExecutable === "string" && devWorkerCfg.opencodeExecutable.trim()
            ? devWorkerCfg.opencodeExecutable.trim()
            : undefined;
          const authorizedModels = Array.isArray(devWorkerCfg?.authorizedModels)
            ? devWorkerCfg.authorizedModels.filter((v): v is string => typeof v === "string" && Boolean(v.trim()))
            : [];
          const pushRemote = typeof devWorkerCfg?.pushRemote === "string" && devWorkerCfg.pushRemote.trim()
            ? devWorkerCfg.pushRemote.trim()
            : undefined;
          const githubRepoSlug = typeof devWorkerCfg?.githubRepoSlug === "string" && devWorkerCfg.githubRepoSlug.trim()
            ? devWorkerCfg.githubRepoSlug.trim()
            : undefined;
          const opencodeExec = createOpenCodeDevWorkerExecutor({
            authorizedModels,
            opencodeExecutable,
            operationReviewClient: coreOperationReviewClient,
            pushRemote,
            githubRepoSlug,
            includeLocalRepoPath: false,
          });
          coreDevWorkerRuntime = new WindowsDevWorkerRuntime(coreDevWorkerClient, {
            pollIntervalMs,
            heartbeatIntervalMs,
            leaseRenewIntervalMs,
            baseRepoDir,
            worktreeParentDir,
            executor: opencodeExec.executor,
            isExecutorAvailable: () => Boolean(baseRepoDir && worktreeParentDir && opencodeExec.isAvailable()),
            onHealthChange: (state, detail) => {
              recordHealth({ id: "antigravity_acp", state, checkedAtMs: Date.now(), detail: `dev_worker:${detail}` });
            },
          });
          await coreDevWorkerRuntime.start();
        }
        if (coreOperationReviewClient) {
          bridge.setCoreOperationReviewClient(coreOperationReviewClient);
          const revStatus = await coreOperationReviewClient.getStatus();
          recordHealth({
            id: "guardian_adapter",
            state: revStatus.available ? "healthy" : "degraded",
            checkedAtMs: Date.now(),
            detail: revStatus.available
              ? `rc10:mode=${revStatus.mode ?? "unknown"}:primary=${String(revStatus.allowPrimaryComplete)}`
              : `rc10_degraded:${revStatus.errorCode ?? "unknown"}`,
          });
        }
        coreDelegationPort = createCoreIpcDelegationPort(coreClient);
        recordHealth({ id: "antigravity_acp", state: "healthy", checkedAtMs: Date.now(), detail: `core=${hs.serverVersion}` });
        const telemetryEvt = createTelemetryEvent({
          eventId: `core_hs_${Date.now()}`,
          timestampIso: new Date().toISOString(),
          host: process.env.COMPUTERNAME ?? "windows-host",
          subsystem: "core_ipc",
          severity: "info",
          code: "handshake_ok",
          message: `Connected to CORE ${hs.serverVersion} (${hs.protocolVersion})`,
          provenance: {
            sourceSystem: "opencode-windows",
            sourceRef: `core:${hs.serverVersion}`,
            recordedAtIso: new Date().toISOString(),
          },
        });
        if (hs.capabilities.includes("system.health")) {
          void coreClient.call("system.health", {}).catch(() => {});
        }
        void telemetryEvt;
        void buildRouterUiSnapshot({ registry: [] as readonly RouterModelRegistryEntry[] });
      } catch (err) {
        if (coreMemoryClient) bridge.setCoreMemoryClient(coreMemoryClient);
        if (coreOperationReviewClient) bridge.setCoreOperationReviewClient(coreOperationReviewClient);
        const fault = classifyFault(err);
        bridge.addStartupWarning("core", `CORE IPC connection failed (${fault}): ${errStr(err)}`);
        recordHealth({ id: "antigravity_acp", state: "degraded", checkedAtMs: Date.now(), fault, detail: errStr(err) });
        coreDelegationPort = undefined;
      }
    }
    void coreDelegationPort;
    void coreDevWorkerClient;
    // Opt-in formal CORE Guardian integration (disabled by default in production).
    const guardianCfg = (rawOpts && typeof rawOpts === "object" && !Array.isArray(rawOpts))
      ? (rawOpts as Record<string, unknown>).guardian
      : undefined;
    if (guardianCfg && typeof guardianCfg === "object" && !Array.isArray(guardianCfg) && (guardianCfg as Record<string, unknown>).enabled === true) {
      const gRec = guardianCfg as Record<string, unknown>;
      const pythonExecutable = typeof gRec.pythonExecutable === "string" ? gRec.pythonExecutable.trim() : "";
      const codexExecutable = typeof gRec.codexExecutable === "string" && gRec.codexExecutable.trim() ? gRec.codexExecutable.trim() : undefined;
      const storeDir = typeof gRec.storeDir === "string" && gRec.storeDir.trim() ? gRec.storeDir.trim() : undefined;
      const guardianSession = pythonExecutable
        ? await createVerifiedActiveGuardianSession({ pythonExecutable, codexExecutable, storeDir, requireSignedTag: true })
        : { ok: false as const, reasonCode: "capabilities_probe_failed" as const, detail: "guardian.pythonExecutable is required" };
      if ("reasonCode" in guardianSession) {
        bridge.addStartupWarning("guardian", `Guardian verification failed (fail-closed): ${guardianSession.reasonCode}`);
        recordHealth({ id: "guardian_adapter", state: "unhealthy", checkedAtMs: Date.now(), fault: "integrity_failure", detail: guardianSession.reasonCode });
        bridge.guardianReviewHook = async () => ({ decision: "deny", reasonCode: "binding_unavailable" });
      } else {
        recordHealth({ id: "guardian_adapter", state: "healthy", checkedAtMs: Date.now(), detail: `v${guardianSession.active.version}` });
        bridge.guardianReviewHook = async (req) => {
          const contextDigest = createHash("sha256")
            .update(`opencode-agy-client:${req.sessionID}:${req.policyRevision}:${req.requestDigest}`)
            .digest("hex");
          const outcome = await guardianSession.reviewOperation({
            guardianThreadId: req.sessionID,
            toolCall: {
              type: "function_call",
              name: req.toolName,
              call_id: req.toolCallId ?? `perm_${req.requestDigest.slice(0, 16)}`,
              arguments: JSON.stringify({ action: req.action, resources: req.resources }),
            },
            targetRef: `opencode:${req.action}:${req.resources[0] ?? req.toolName}`.slice(0, 128),
            targetRevision: `pol-${req.policyRevision}`,
            policyVersion: `pol-${req.policyRevision}`,
            contextDigest,
          });
          return evaluateCombinedOperationReview({
            hostEffect: "allow", // ctx.permission.assert() already succeeded
            antigravityReview: "unavailable",
            guardianOutcome: outcome,
            requiresHumanApproval: false,
            humanApproved: true,
          });
        };
      }
    }
    await bridge.hydrateCatalog().catch((err) => bridge.addStartupWarning("model catalog", errStr(err)));
    await bridge.refreshCodeModeWebsearchState().catch(() => {});

    let quotaBridgeHandle: AgyQuotaBridgeHandle | undefined, appliedQbToken: string | undefined, appliedQbPort: number | undefined;
    const externalEnvQuotaToken = () => {
      const raw = process.env[QUOTA_BRIDGE_TOKEN_ENV];
      return !isValidQuotaBridgeToken(raw) || (quotaBridgeHandle?.wroteEnvToken && raw === quotaBridgeHandle.token) ? undefined : raw;
    };
    const closeQuotaBridge = async () => {
      if (!quotaBridgeHandle) return;
      const prev = quotaBridgeHandle;
      quotaBridgeHandle = appliedQbToken = appliedQbPort = undefined;
      await prev.close().catch(() => {});
    };
    const reconcileQuotaBridge = async (opts?: { readonly recordStartupWarning?: boolean }) => {
      if (!effectiveSettings.quotaBridge.enabled) { await closeQuotaBridge(); bridge.setQuotaBridgeInfo({ enabled: false, active: false }); return; }
      const extTok = externalEnvQuotaToken(), extPort = envQuotaPort();
      const desiredTok = extTok ? undefined : resolveQuotaBridgeTokenState(storedOverrides, extTok).effectiveToken;
      const portVal = resolveQuotaBridgePortState(storedOverrides, extPort).effectivePort;
      const desiredPort = extPort === undefined && portVal > 0 ? portVal : undefined;
      if (quotaBridgeHandle?.active && appliedQbToken === desiredTok && appliedQbPort === desiredPort) return;
      await closeQuotaBridge();
      if (stopped) return;
      try {
        const handle = await startAgyQuotaBridge({
          getAgyVersion: () => bridge.getAgyVersion(),
          authMethod: effectiveSettings.authMethod || undefined,
          getAuthMethod: () => effectiveSettings.authMethod || undefined,
          resolveAuth: async () => {
            const a = await bridge.resolveAuth({ strict: true });
            return {
              authMethod: a.method,
              apiKey: a.apiKey,
              identity: a.identity,
              revision: a.revision,
              environmentFingerprint: a.environmentFingerprint,
            };
          },
          getQuotaPauseReason: (id) => bridge.checkGlobalBlockReason(id),
          onQuotaFetched: ({ entries, text, updatedAt }, auth) => {
            if (auth?.revision !== undefined && auth.revision !== bridge.getQuotaAuthRevision()) return;
            for (const entry of entries) {
              const bucket = {
                providerID: ACP_PROVIDER_ID,
                bucketId: entry.name,
                sharedModels: [entry.name],
                percentRemaining: entry.percentRemaining,
                updatedAtMs: updatedAt,
                resetTimeIso: entry.resetTimeIso,
              };
              quotaTrends.record(bucket);
              evaluateQuotaBucket(bucket, { nowMs: updatedAt });
            }
            recordHealth({ id: "quota_bridge", state: "healthy", checkedAtMs: updatedAt });
            return emitQuotaUpdated(entries, text, updatedAt, auth?.revision);
          },
          onQuotaError: (err, auth) => {
            if (auth?.revision !== undefined && auth.revision !== bridge.getQuotaAuthRevision()) return;
            const kind = classifyQuotaError(err);
            recordHealth({
              id: "quota_bridge",
              state: "degraded",
              checkedAtMs: Date.now(),
              fault: kind === "auth_error" ? "auth_failure" : kind === "quota_exhausted" ? "quota_exhausted" : "unknown_fault",
              detail: kind,
            });
            bridge.recordUsageFailure(err, { authMethod: auth?.authMethod, apiKey: auth?.apiKey, identity: auth?.identity });
          },
          port: desiredPort, token: desiredTok,
        });
        if (stopped) { await handle.close().catch(() => {}); return; }
        quotaBridgeHandle = handle; appliedQbToken = desiredTok; appliedQbPort = desiredPort;
        bridge.setQuotaBridgeInfo({ enabled: true, active: handle.active, port: handle.port, url: handle.url, requestedPort: handle.requestedPort, ...(handle.requestedPort !== handle.port ? { fallback: true } : {}) });
      } catch (err) {
        if (opts?.recordStartupWarning) bridge.addStartupWarning("quota bridge", errStr(err));
        bridge.setQuotaBridgeInfo({ enabled: true, active: false });
      }
    };
    await reconcileQuotaBridge({ recordStartupWarning: true });

    await ctx.integration.transform((ed: any) => {
      ed.update(ACP_PROVIDER_ID, (intg: any) => { intg.name = "Antigravity Client (ACP)"; });
      for (const method of AUTH_METHODS) ed.method.update({ integrationID: ACP_PROVIDER_ID, method });
    });
    let providerFallbackEnabled = (await bridge.migrateLegacyIntegrationConnection().catch(() => ({ fallbackEnabled: false }))).fallbackEnabled;
    await bridge.resolveAuth().catch(() => {});
    const reconcileProviderAuthActivation = async (opts?: { readonly refreshCredentials?: boolean; readonly integrationID?: string }) => {
      if (opts?.integrationID && opts.integrationID !== ACP_PROVIDER_ID) return;
      const nextFallback = await bridge.resolveProviderFallbackActivation().catch(() => false);
      const activationChanged = providerFallbackEnabled !== nextFallback;
      if (activationChanged) providerFallbackEnabled = nextFallback;
      const reloaded = opts?.refreshCredentials
        ? await bridge.handleCredentialChanged(opts.integrationID).catch(() => false)
        : false;
      if (!stopped && activationChanged && !reloaded) await ctx.provider.reload().catch(() => {});
    };

    await ctx.provider.transform((ed: any) => {
      const pp = bridge.getPricingProviderId(), pModels = pp ? ed.get(pp)?.models : undefined;
      const gModels = pp === "google" ? pModels : ed.get("google")?.models;
      if (ed.get(ACP_PROVIDER_ID)) ed.remove(ACP_PROVIDER_ID);
      const sourceConnection = bridge.getSourceConnection();
      ed.add({
        info: { id: ACP_PROVIDER_ID, name: "Antigravity Client (ACP)", activation: providerFallbackEnabled ? "enabled" : "auto", integrationID: ACP_PROVIDER_ID, package: "aisdk:agy-client" },
        models: buildModelEntries(bridge.getModels(), bridgeGeneration, { pricingProviderId: pp, pricingModels: pModels, referenceModels: gModels }),
        ...(sourceConnection ? { sourceConnection } : {}),
      });
      bridge.markCatalogApplied();
    });
    await bridge.syncConnectionHealth().catch(() => {});

    await ctx.aisdk.hook("sdk", (input: any) => { input.sdk = { languageModel: (id: string) => bridge.createLanguageModel(id) }; }, { providerID: ACP_PROVIDER_ID });
    await ctx.aisdk.hook("language", (input: any) => { input.language = bridge.createLanguageModel(String(input.model.modelID ?? input.model.id)); }, { providerID: ACP_PROVIDER_ID });

    await ctx.session.hook("context", async (input: any) => {
      stripLocalReports(input);
      if (input.model?.providerID !== ACP_PROVIDER_ID) { sanitizeForNonAcpModel(input.messages); return; }
      flagAcpToolErrors(input.messages);
      sanitizeForAcpModel(input.messages);
      const sid = String(input.sessionID ?? ""), agentID = String(input.agent ?? "build"), cwd = sid ? bridge.getSessionCwd(sid) : undefined;
      const instructions = extractOpenCodeInstructions(input.system, { cwd }), skills = extractOpenCodeSkillEntries(input.system, input.messages), date = extractOpenCodeDate(input.system);
      const agentSystem = await resolveAgentSystem(ctx.agent, agentID, cwd);
      bridge.setSessionAgent(sid, agentID);
      bridge.setSessionInstructions(sid, instructions);
      bridge.setSessionSkills(sid, skills);
      bridge.setSessionDate(sid, date);
      writeAcpTurnContext(input.options, { agent: agentID, agentSystem, instructions, skills, date });
      input.system = [];
      input.tools = {};
    });

    await ctx.session.hook("model.request", async (input: any) => {
      input.headers["x-opencode-session-id"] = input.sessionID;
      input.headers["x-opencode-request-kind"] = input.kind;
      input.headers["x-opencode-agent"] = input.agent;
      input.headers["x-opencode-variant"] = input.model?.variant ?? "";
      if (input.kind === "primary") {
        const forkID = (await Promise.resolve(ctx.session.get({ sessionID: input.sessionID })).catch(() => undefined))?.fork?.sessionID?.trim();
        if (forkID) input.headers["x-opencode-fork-session-id"] = forkID;
      }
    }, { providerID: ACP_PROVIDER_ID });

    for (const h of ["compaction", "generate"] as const) await ctx.session.hook(h, (input: any) => { stripLocalReports(input); });
    await ctx.session.hook("title", (input: any) => {
      const hasText = input.messages.some((m: any) => Array.isArray(m?.content) && m.content.some((p: any) => p?.type === "text" && typeof p.text === "string" && p.text.trim() !== ""));
      if (stripLocalReports(input) && !hasText && input.result === undefined) input.result = "";
    });
    await ctx.session.hook("title", (input: any) => {
      if (input.result !== undefined) return;
      const sid = typeof input.sessionID === "string" && input.sessionID ? input.sessionID : undefined;
      const known = bridge.getKnownAcpTitle(sid);
      if (known) { input.result = known; return; }
      const fallback = summarizeTitleFromMessages(input.messages);
      if (fallback) { bridge.markAutoTitle(sid, fallback); input.result = fallback; }
    }, { providerID: ACP_PROVIDER_ID });
    await ctx.session.hook("compaction", async (input: any) => {
      if (input.result) return;
      const res = await bridge.compactSession(input.sessionID).catch(() => ({ compacted: false, summary: "" }));
      input.result = res.compacted
        ? { summary: res.summary, metadata: { [ACP_PROVIDER_ID]: { localStatus: true, nativeCompacted: true } } }
        : { summary: "Antigravity manages conversation context natively inside its ACP session; OpenCode local compaction was skipped.", metadata: { [ACP_PROVIDER_ID]: { localStatus: true, compactionSkipped: true } } };
    }, { providerID: ACP_PROVIDER_ID });
    await ctx.session.hook("retry", (input: any) => { input.decision = { retry: false }; }, { providerID: ACP_PROVIDER_ID });
    await ctx.session.hook("experimental.idle", async (input: any) => {
      await bridge.retireIdleChildSession(typeof input?.sessionID === "string" ? input.sessionID : "", Array.isArray(input?.background) ? input.background.length : 0).catch(() => {});
    }).catch(() => {});
    try {
      await Promise.resolve(ctx.session.hook("fork", async (input: any) => {
        const sid = typeof input?.sessionID === "string" ? input.sessionID.trim() : "";
        if (!sid) return;
        const sess = await Promise.resolve(ctx.session.get({ sessionID: sid })).catch(() => undefined);
        const fork = sess?.fork;
        const parentID = typeof fork?.sessionID === "string" && fork.sessionID.trim() ? fork.sessionID.trim() : typeof fork?.parentID === "string" ? fork.parentID.trim() : "";
        if (!parentID) return;
        const cwd = typeof sess?.location?.directory === "string" ? sess.location.directory.trim() : "";
        await bridge.handleSessionForked(sid, { parentID, boundary: fork?.boundary && typeof fork.boundary === "object" ? fork.boundary : undefined, ...(cwd ? { cwd } : {}) }).catch(() => {});
      })).catch(() => {});
    } catch {}

    const fetchAndBroadcastQuota = async (options?: { readonly timeoutMs?: number }) => {
      const auth = await bridge.resolveAuth({ strict: true }).catch(() => undefined);
      if (!auth) return { ok: false as const, blocked: false as const, message: "Unable to resolve active authentication for quota request." };
      const block = await bridge.checkGlobalBlockState(auth?.identity).catch(() => ({ kind: "none" as const }));
      if (block.kind !== "none") return { ok: false as const, blocked: true as const, block, message: block.message ?? "Antigravity quota check is paused." };
      if (!await bridge.isQuotaAuthCurrent(auth)) return { ok: false as const, blocked: false as const, message: "Authentication changed before the quota request; no quota was fetched." };
      const authMethod = auth?.method ?? (effectiveSettings.authMethod || undefined);
      try {
        const snap = await fetchAgyQuotaStructured({ authMethod, apiKey: auth.apiKey, cacheEnabled: Boolean(auth.apiKey), agyVersion: bridge.getAgyVersion(), ...(options?.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}) });
        if (!await bridge.isQuotaAuthCurrent(auth)) return { ok: false as const, blocked: false as const, message: "Authentication changed during the quota request; the result was discarded." };
        const text = formatAgyQuotaBuckets(snap.buckets);
        const entries = toQuotaV1Payload(snap.buckets).entries.map((e) => ({ name: e.name, percentRemaining: e.percentRemaining, label: e.label, ...(e.resetTimeIso !== undefined ? { resetTimeIso: e.resetTimeIso } : {}) }));
        await emitQuotaUpdated(entries, text, Date.now(), auth.revision);
        return { ok: true as const, text, entries };
      } catch (err) {
        if (!await bridge.isQuotaAuthCurrent(auth)) return { ok: false as const, blocked: false as const, message: "Authentication changed during the quota request; the result was discarded." };
        const b = bridge.recordUsageFailure(err, { authMethod, apiKey: auth.apiKey, identity: auth.identity });
        return { ok: false as const, blocked: false as const, block: b, message: scrubSecrets(err instanceof Error ? err.message : String(err), auth?.apiKey ? [auth.apiKey] : undefined) };
      }
    };

    const emitCommandOutput = async (sessionID: any, commandName: string, text: string, resolvedProviderID?: string) => {
      if (typeof sessionID !== "string" || !sessionID) return;
      if ((resolvedProviderID ?? (await resolveSessionProviderID(sessionID))) === ACP_PROVIDER_ID) {
        bridge.setPendingCommandReply(sessionID, commandName, text);
        try { await ctx.session.synthetic({ sessionID, text: `/${commandName}`, description: `opencode-agy-client /${commandName}`, resume: true }); return; }
        catch { bridge.consumePendingCommandReply(sessionID); }
      }
      await Promise.resolve(ctx.session.wait({ sessionID })).catch(() => {});
      await Promise.resolve(ctx.session.prompt({ sessionID, text: `/${commandName}\n\n${text}`, metadata: { [ACP_PROVIDER_ID]: { localStatus: true, command: commandName } }, delivery: "steer", resume: false })).catch(() => {});
    };

    const commandTargets: Array<{ name: string; acpCommand: string; description: string }> = ACP_WORKFLOW_COMMANDS.map(([name, acpCommand, description]) => ({ name, acpCommand, description }));
    await ctx.command.transform((ed: any) => {
      const addCmd = (name: string, description: string, execute: (input: any) => Promise<void>) => ed.add({ name, description, execute });
      addCmd("agy-status", "Show Antigravity plugin, session, and integration status (pass 'verbose' for details).", async (input) => {
        await bridge.resolveAuth().catch(() => {});
        await emitCommandOutput(input?.sessionID, "agy-status", bridge.getStatusMarkdown(input?.sessionID, { verbose: /(?:^|\s)(?:--verbose|-v|verbose)(?:\s|$)/i.test(extractCommandArgs(input).trim()) }));
      });
      addCmd("agy-quota", "Show Antigravity model quota from agy usage.", async (input) => {
        const r = await fetchAndBroadcastQuota();
        await emitCommandOutput(input?.sessionID, "agy-quota", r.ok ? r.text : r.blocked ? r.message : `Failed to fetch Antigravity quota: ${r.message}`);
      });
      addCmd("agy-refresh", "Refresh the current session's Antigravity ACP session while preserving OpenCode chat history.", async (input) => {
        if (input?.sessionID) await bridge.resetSession(input.sessionID, { reason: "Refreshed by /agy-refresh" });
        await emitCommandOutput(input?.sessionID, "agy-refresh", "Antigravity ACP session refreshed. Your OpenCode chat history is preserved; the next message will start a fresh ACP session with recent chat context carried over (up to 64 KB).");
      });
      addCmd("agy-models-refresh", "Refresh the Antigravity model catalog without sending a prompt.", async (input) => {
        const result = await bridge.probeCatalogAndHealth({ force: true });
        const text = result.status === "ok"
          ? "Antigravity catalog probe completed. Only models advertised by ACP are eligible for discovery; Router and Safety policies remain unchanged."
          : `Antigravity catalog probe ${result.status}: ${result.reason}. Existing catalog was retained.`;
        await emitCommandOutput(input?.sessionID, "agy-models-refresh", text);
      });
      for (const { name, acpCommand, description } of commandTargets) {
        if (typeof ed.get === "function" && ed.get(name)) continue;
        addCmd(name, description, async (input) => {
          const sid = input?.sessionID;
          if (typeof sid !== "string" || !sid) return;
          const prov = await resolveSessionProviderID(sid);
          if (prov !== ACP_PROVIDER_ID) { await emitCommandOutput(sid, name, `/${name} requires an agy-client/* model. Switch this session's model to Antigravity to run /${acpCommand}.`, prov); return; }
          const args = extractCommandArgs(input).trim(), text = args ? `/${acpCommand} ${args}` : `/${acpCommand}`;
          const promptInput = input?.prompt && typeof input.prompt === "object" ? input.prompt : undefined;
          await ctx.session.prompt({ ...promptInput, sessionID: sid, text, ...(input?.delivery !== undefined ? { delivery: input.delivery } : {}) }).catch(() => {});
        });
      }
    });

    const settingsMutationQueue = createSettingsMutationQueue();
    const buildCurrentSettingsSnapshot = async (): Promise<AgySettingsSnapshot> => {
      const extTok = externalEnvQuotaToken(), extPort = envQuotaPort();
      const liveList = await Promise.resolve(ctx.mcp.list()).catch(() => undefined);
      return {
        effective: mergeEffectiveSettings(storedOverrides, extPort),
        overrides: toPublicOverrides(storedOverrides),
        quotaBridgeToken: resolveQuotaBridgeTokenState(storedOverrides, extTok).info,
        quotaBridgePort: resolveQuotaBridgePortState(storedOverrides, extPort).info,
        ...(legacyOptionsNotice ? { legacyOptionsNotice } : {}),
        availableMcpServers: buildAvailableMcpServers(openCodeMcpServers, liveList),
        updatedAt: settingsUpdatedAt,
      };
    };

    const settingsDisposingError = (rpcCtx: any) => rpcCtx.error("settings_error", "Plugin is disposing.", { message: "Plugin is disposing.", code: "storage_failed" });
    const runSettingsMutation = (rpcCtx: any, computeNext: (cur: StoredSettingsOverrides) => OverridesMutationResult) => {
      if (stopped) {
        const applied = computeNext(storedOverrides);
        if (applied.ok === false) return Promise.resolve(rpcCtx.error("settings_error", applied.message, { message: applied.message, code: applied.code }));
        return Promise.resolve(settingsDisposingError(rpcCtx));
      }
      return settingsMutationQueue.enqueue(async () => {
        const applied = computeNext(storedOverrides);
        if (applied.ok === false) return rpcCtx.error("settings_error", applied.message, { message: applied.message, code: applied.code });
        if (stopped) return settingsDisposingError(rpcCtx);
        try {
          const extTok = externalEnvQuotaToken(), extPort = envQuotaPort();
          const prevTok = resolveQuotaBridgeTokenState(storedOverrides, extTok).effectiveToken;
          const nextOv = pruneEmptyOverrides(applied.next), nextEff = mergeEffectiveSettings(nextOv, extPort);
          const nextTok = resolveQuotaBridgeTokenState(nextOv, extTok).effectiveToken;
          const changedKeys = diffEffectiveSettings(effectiveSettings, nextEff, prevTok, nextTok);
          const snapshotChanged = changedKeys.length > 0 || !areStoredOverridesEqual(storedOverrides, nextOv);
          if (Object.keys(nextOv).length === 0) await ctx.storage.remove(SETTINGS_STORAGE_KEY);
          else await ctx.storage.set(SETTINGS_STORAGE_KEY, nextOv as any);
          storedOverrides = nextOv; effectiveSettings = nextEff;
          if (snapshotChanged) settingsUpdatedAt = Date.now();
          const requiresRefresh = changedKeys.some((k) => REFRESH_REQUIRED_SETTING_KEYS.has(k));
          if (requiresRefresh) await bridge.updateRuntimeConfig(bridgeConfig());
          if (!stopped && changedKeys.includes("authMethod")) await reconcileProviderAuthActivation({ refreshCredentials: true });
          if (changedKeys.some((k) => k === "quotaBridge.enabled" || k === "quotaBridge.token" || k === "quotaBridge.port")) await reconcileQuotaBridge();
          const snapshot = await buildCurrentSettingsSnapshot();
          if (snapshotChanged) await rpcRegistration?.events.emit("settings_changed", { ...snapshot, requiresRefresh, changedKeys }).catch(() => {});
          return { ...snapshot, requiresRefresh, changedKeys };
        } catch (err) {
          const message = errStr(err);
          return rpcCtx.error("settings_error", message, { message, code: "storage_failed" });
        }
      });
    };

    try {
      rpcRegistration = await ctx.rpc.register(AgyRpc, {
        status: async (input: any) => {
          const sid = typeof input?.sessionID === "string" && input.sessionID ? input.sessionID : undefined, verbose = input?.verbose === true;
          const auth = await bridge.resolveAuth().catch(() => undefined);
          const block = await bridge.checkGlobalBlockState(auth?.identity).catch(() => ({ kind: "none" as const }));
          const agyVersion = bridge.getAgyVersion();
          return {
            summary: bridge.getStatusSummary(sid, { verbose }), markdown: bridge.getStatusMarkdown(sid, { verbose }),
            ...(agyVersion ? { agyVersion } : {}), modelCount: bridge.getModels().length,
            activeSessionCount: bridge.getActiveSessionCount(), apiKeyAuth: bridge.isApiKeyAuth(),
            tui: { enabled: true, commands: effectiveSettings.tui.commands, quotaIndicator: effectiveSettings.tui.quotaIndicator, sidebar: effectiveSettings.tui.sidebar },
            block,
          };
        },
        quota: async (_input: any, rpcCtx: any) => {
          const r = await fetchAndBroadcastQuota({ timeoutMs: 10_000 });
          if (!r.ok) return rpcCtx.error("quota_failed", r.message, { message: r.message, kind: r.block?.kind ?? "none", ...(r.block?.untilMs !== undefined ? { untilMs: r.block.untilMs } : {}) });
          return { text: r.text, entries: r.entries };
        },
        reset: async (input: any) => {
          const sessionID = typeof input?.sessionID === "string" ? input.sessionID.trim() : "";
          if (!sessionID) return { reset: false, sessionID };
          await bridge.resetSession(sessionID, { reason: "RPC reset" });
          await rpcRegistration?.events.emit("session_reset", { sessionID }).catch(() => {});
          return { reset: true, sessionID };
        },
        getSettings: buildCurrentSettingsSnapshot,
        updateSettings: (input: any, rpcCtx: any) => runSettingsMutation(rpcCtx, (cur) => applyPatchToOverrides(cur, input as AgyUpdateSettingsInput, externalEnvQuotaToken, envQuotaPort)),
        resetSettings: (input: any, rpcCtx: any) => runSettingsMutation(rpcCtx, (cur) => applyResetToOverrides(cur, input as AgyResetSettingsInput | undefined)),
      });
    } catch (err) { bridge.addStartupWarning("rpc", errStr(err)); }

    const lifecycleAbort = new AbortController();
    let resumeTimer: ReturnType<typeof setTimeout> | undefined, disposePromise: Promise<void> | undefined;
    const normLocDir = (d: unknown) => typeof d === "string" && d.trim() ? (process.platform === "win32" ? path.resolve(d.trim()).toLowerCase() : path.resolve(d.trim())) : undefined;
    const normWsId = (loc: any) => typeof (loc?.workspaceID ?? loc?.workspace) === "string" && (loc?.workspaceID ?? loc?.workspace).trim() ? (loc.workspaceID ?? loc.workspace).trim() : undefined;
    const curDir = normLocDir(ctx.location?.directory), curWs = normWsId(ctx.location);
    const disposePlugin = (opts?: { readonly allowHandover?: boolean }): Promise<void> => {
      const allowHandover = opts?.allowHandover === true && !isTempDirectory(ctx.location?.directory);
      if (disposePromise) return opts?.allowHandover === false && typeof ctx.location?.directory === "string" ? disposePromise.then(() => clearReloadHandoverForLocation(ctx.location.directory).catch(() => {})) : disposePromise;
      stopped = true;
      clearTimeout(resumeTimer);
      lifecycleAbort.abort();
      disposePromise = (async () => {
        await settingsMutationQueue.drain();
        for (const reg of transforms) await reg.dispose().catch(() => {});
        await rpcRegistration?.dispose().catch(() => {});
        await subagentBroker?.dispose().catch(() => {});
        await bridge.disposeAll({ allowHandover });
        if (!allowHandover && typeof ctx.location?.directory === "string") await clearReloadHandoverForLocation(ctx.location.directory).catch(() => {});
        await quotaBridgeHandle?.close().catch(() => {});
        await coreDevWorkerRuntime?.stop().catch(() => {});
        coreDevWorkerRuntime = undefined;
        coreDevWorkerClient = undefined;
        coreMemoryClient = undefined;
        bridge.setCoreMemoryClient(undefined);
        await coreClient?.close().catch(() => {});
      })();
      return disposePromise;
    };

    const reconnectDelays = [250, 1_000, 3_000, 5_000] as const;
    void (async () => {
      for (let attempt = 0; !stopped && !lifecycleAbort.signal.aborted;) {
        let received = false;
        try {
          const events = ctx.event.subscribe({
            types: [
              "agent.updated", "model.updated", "provider.updated", "config.updated", "websearch.updated",
              "credential.switched", "credential.updated", "session.execution.interrupted", "session.execution.failed",
              "session.deleted", "session.archived", "session.model.selected", "session.agent.selected", "session.renamed",
              "session.revert.staged", "session.revert.cleared", "session.revert.committed", "session.forked", "session.moved",
              "form.replied", "form.cancelled", "permission.asked", "mcp.status.changed", "location.shutdown",
            ],
            signal: lifecycleAbort.signal,
          });
          for await (const evt of events) {
            if (stopped || lifecycleAbort.signal.aborted) break;
            received = true;
            if (evt.type === "location.shutdown") {
              if (normLocDir(evt?.location?.directory) === curDir && curDir && normWsId(evt?.location) === curWs) { void disposePlugin({ allowHandover: false }); break; }
            } else if (evt.type === "websearch.updated") {
              await bridge.refreshCodeModeWebsearchState().catch(() => {});
            } else if (["agent.updated", "model.updated", "provider.updated", "config.updated"].includes(evt.type)) {
              bridge.invalidatePendingPermissionApprovals();
              await subagentBroker?.handleEvent(evt).catch(() => {});
              if (evt.type === "config.updated") await bridge.refreshCodeModeWebsearchState().catch(() => {});
            } else if (evt.type === "mcp.status.changed") {
              await bridge.reconcileCodeModeMcpClients().catch(() => {});
              bridge.invalidateCodeModeMcpTools((typeof evt?.data?.server === "string" && evt.data.server.trim()) || undefined);
            } else if (evt.type === "form.replied" || evt.type === "form.cancelled") {
              try { bridge.handleFormEvent(evt); } catch {}
            } else if (evt.type === "permission.asked") {
              try { bridge.handlePermissionAsked(evt); } catch {}
            } else if (evt.type === "credential.switched" || evt.type === "credential.updated") {
              bridge.invalidatePendingPermissionApprovals();
              await reconcileProviderAuthActivation({ refreshCredentials: true, integrationID: typeof evt?.data?.integrationID === "string" ? evt.data.integrationID : undefined });
            } else {
              const data = (evt as any)?.data, sid = data?.sessionID;
              if (typeof sid !== "string" || !sid) continue;
              try {
                await subagentBroker?.handleEvent(evt);
                const t = evt.type;
                if (t === "session.deleted") await bridge.deleteSession(sid);
                else if (t === "session.agent.selected") bridge.invalidatePendingPermissionApprovals(sid);
                else if (t === "session.model.selected") {
                  bridge.invalidatePendingPermissionApprovals(sid);
                  if (data?.model?.providerID !== ACP_PROVIDER_ID) await bridge.disposeSessionProcess(sid);
                }
                else if (t === "session.renamed") bridge.handleSessionRenamed(sid, data?.title);
                else if (t === "session.revert.staged" || t === "session.revert.cleared") {
                  bridge.invalidatePendingPermissionApprovals(sid);
                  bridge.markRevertStaged(sid, t === "session.revert.staged");
                }
                else if (t === "session.revert.committed") {
                  bridge.invalidatePendingPermissionApprovals(sid);
                  await bridge.handleRevertCommitted(sid);
                }
                else if (t === "session.forked") await bridge.handleSessionForked(sid, data);
                else if (t === "session.moved") {
                  bridge.invalidatePendingPermissionApprovals(sid);
                  await bridge.handleSessionMoved(sid, data?.location?.directory);
                }
                else if ((t === "session.execution.interrupted" || t === "session.execution.failed") && bridge.hasSession(sid)) {
                  await bridge.handleInterrupt(sid, t === "session.execution.interrupted" ? "Interrupted by user" : "Session execution failed");
                }
              } catch {}
            }
          }
          if (received) attempt = 0;
        } catch {}
        if (stopped || lifecycleAbort.signal.aborted) break;
        const ms = reconnectDelays[Math.min(attempt, reconnectDelays.length - 1)];
        attempt = Math.min(attempt + 1, reconnectDelays.length - 1);
        await new Promise<void>((resolve) => {
          if (lifecycleAbort.signal.aborted) return resolve();
          const finish = () => { clearTimeout(t); resolve(); };
          const t = setTimeout(() => { lifecycleAbort.signal.removeEventListener("abort", finish); resolve(); }, ms);
          t.unref?.();
          lifecycleAbort.signal.addEventListener("abort", finish, { once: true });
        });
      }
    })();

    resumeTimer = setTimeout(() => { if (!stopped) void Promise.allSettled([subagentBroker?.restoreInterruptedRuns(), bridge.resumeInterruptedTurns()]); }, 300);
    resumeTimer.unref?.();
    if (bridge.canStartEmptyCatalogProbe()) queueMicrotask(() => { if (!stopped) void bridge.maybeStartEmptyCatalogProbe().catch(() => {}); });
    return () => disposePlugin({ allowHandover: !isTempDirectory(ctx.location?.directory) });
  },
});
