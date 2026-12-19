import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import os from "node:os";
import { StringDecoder } from "node:string_decoder";
import type { AcpMcpServer } from "./code-mode-config.js";
import { createNdjsonLineParser } from "./mcp-http.js";
import {
  AgyNotFoundError,
  MIN_AGY_ACP_VERSION,
  buildAgySpawnEnv,
  hasEnvGeminiApiKey,
  isVersionAtLeast,
  parseSemver,
  resolveAgyBinary,
  resolveExplicitAcpAuthMethod,
  scrubSecrets,
  terminateProcessTree,
} from "./binary.js";

interface AcpModelVariant { readonly id: string; readonly acpModelId: string; readonly thoughtLevel?: string; }
export interface AcpDiscoveredModel {
  readonly id: string; readonly name: string; readonly family?: string;
  readonly variants: readonly AcpModelVariant[]; readonly defaultAcpModelId: string;
  readonly contextLimit?: number; readonly deprecated?: boolean;
}
export interface AcpPermissionOption { readonly optionId: string; readonly name?: string; readonly kind?: string; readonly _meta?: Record<string, unknown>; }
export interface AcpPermissionRequestParams {
  readonly sessionId?: string;
  readonly toolCall?: {
    readonly toolCallId?: string; readonly title?: string; readonly name?: string; readonly kind?: string;
    readonly rawInput?: unknown; readonly locations?: ReadonlyArray<{ readonly path?: string; readonly line?: number }>;
  };
  readonly options?: ReadonlyArray<AcpPermissionOption>;
}
export type AcpPermissionOutcome = { readonly outcome: "selected"; readonly optionId: string } | { readonly outcome: "cancelled" };
const CANCELLED_PERMISSION_OUTCOME: AcpPermissionOutcome = Object.freeze({ outcome: "cancelled" });

/** Read only unambiguous, well-formed ACP permission options from untrusted wire input. */
export function readAcpPermissionOptions(value: unknown): readonly AcpPermissionOption[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const raw = (value as { readonly options?: unknown }).options;
  if (!Array.isArray(raw)) return [];
  const valid = raw.flatMap((item): AcpPermissionOption[] => {
    if (!item || typeof item !== "object" || Array.isArray(item)) return [];
    const option = item as Record<string, unknown>;
    if (typeof option.optionId !== "string" || !option.optionId.trim()) return [];
    return [{
      optionId: option.optionId,
      ...(typeof option.name === "string" ? { name: option.name } : {}),
      ...(typeof option.kind === "string" ? { kind: option.kind } : {}),
      ...(option._meta && typeof option._meta === "object" && !Array.isArray(option._meta)
        ? { _meta: option._meta as Record<string, unknown> }
        : {}),
    }];
  });
  const counts = new Map<string, number>();
  for (const option of valid) counts.set(option.optionId, (counts.get(option.optionId) ?? 0) + 1);
  return valid.filter((option) => counts.get(option.optionId) === 1);
}

export function isAcpInteractionPermissionRequest(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const params = value as AcpPermissionRequestParams;
  const options = readAcpPermissionOptions(params);
  return options.length > 0 && (
    /^interaction_/i.test(String(params.toolCall?.toolCallId ?? "")) ||
    options.some((option) => /^interaction_/i.test(option.optionId))
  );
}

/**
 * Permission outcomes are opaque ACP option IDs. Never synthesize an ID, accept an
 * unlisted ID, or turn a one-shot callback into an ACP persistent allow/deny.
 */
export function validateAcpPermissionOutcome(value: unknown, outcome: unknown): AcpPermissionOutcome {
  if (!outcome || typeof outcome !== "object" || Array.isArray(outcome)) return CANCELLED_PERMISSION_OUTCOME;
  const candidate = outcome as Record<string, unknown>;
  if (candidate.outcome === "cancelled") return CANCELLED_PERMISSION_OUTCOME;
  if (candidate.outcome !== "selected" || typeof candidate.optionId !== "string") return CANCELLED_PERMISSION_OUTCOME;
  const option = readAcpPermissionOptions(value).find((item) => item.optionId === candidate.optionId);
  if (!option || option.kind === "allow_always" || option.kind === "reject_always") return CANCELLED_PERMISSION_OUTCOME;
  if (isAcpInteractionPermissionRequest(value)) return { outcome: "selected", optionId: option.optionId };
  return option.kind === "allow_once" || option.kind === "reject_once"
    ? { outcome: "selected", optionId: option.optionId }
    : CANCELLED_PERMISSION_OUTCOME;
}
export interface AcpElicitationRequestParams {
  readonly sessionId?: string; readonly toolCallId?: string; readonly mode?: string; readonly message?: string;
  readonly requestedSchema?: Record<string, unknown>; readonly url?: string;
}
export type AcpElicitationOutcome = { readonly action: "accept"; readonly content: Record<string, unknown> } | { readonly action: "decline" | "cancel" };
export type AcpContentBlock =
  | { readonly type: "text"; readonly text: string }
  | { readonly type: "image"; readonly data: string; readonly mimeType: string }
  | { readonly type: "resource"; readonly resource: { readonly uri: string; readonly mimeType?: string; readonly text?: string; readonly blob?: string } }
  | { readonly type: "resource_link"; readonly uri: string; readonly name?: string; readonly mimeType?: string };
export interface AcpSessionUpdate {
  readonly sessionUpdate: string;
  readonly content?: { readonly type?: string; readonly text?: string } | ReadonlyArray<unknown>;
  readonly toolCallId?: string; readonly name?: string; readonly title?: string; readonly kind?: string; readonly status?: string;
  readonly args?: unknown; readonly rawInput?: unknown; readonly rawOutput?: unknown; readonly locations?: unknown;
  readonly used?: number; readonly size?: number; readonly entries?: ReadonlyArray<unknown>;
  readonly [key: string]: unknown;
}
export interface AcpPromptResult { readonly stopReason?: string; readonly usage?: Record<string, unknown>; }

export interface AcpProcessOptions {
  readonly spawnCwd?: string; readonly binaryPath?: string; readonly authMethod?: string; readonly apiKey?: string;
  readonly command?: string; readonly args?: readonly string[]; readonly env?: NodeJS.ProcessEnv;
  readonly mcpServers?: readonly AcpMcpServer[];
  readonly onUpdate?: (sessionId: string, update: AcpSessionUpdate) => void;
  readonly onPermissionRequest?: (params: AcpPermissionRequestParams) => Promise<AcpPermissionOutcome>;
  readonly onElicitationRequest?: (params: AcpElicitationRequestParams) => Promise<AcpElicitationOutcome>;
  readonly onExit?: (code: number | null, signal: NodeJS.Signals | null, stderrTail: string) => void;
}

const makeModel = (id: string, name: string, levels: readonly string[], defaultLevel?: string): AcpDiscoveredModel => ({
  id, name, family: id, defaultAcpModelId: defaultLevel ? `${id}-${defaultLevel}` : id,
  variants: levels.map((level) => ({ id: level, acpModelId: `${id}-${level}`, thoughtLevel: level })),
});

export const FALLBACK_MODELS: readonly AcpDiscoveredModel[] = [
  makeModel("gemini-4-neon", "Gemini 4 Neon", ["low", "medium", "high", "xhigh"], "high"),
  makeModel("gemini-4-carbon", "Gemini 4 Carbon", ["low", "medium", "high"], "medium"),
  makeModel("gemini-4-hydrogen", "Gemini 4 Hydrogen", ["low", "medium", "high", "xhigh"], "medium"),
  makeModel("gemini-pro-orchestrator-neon", "Orchestrator (Neon)", []),
  makeModel("gemini-pro-orchestrator", "Orchestrator (Carbon)", []),
  makeModel("gemini-pro-orchestrator-argon", "Orchestrator (Argon)", []),
  makeModel("claude-opus-5-5", "Claude Opus 5.5", ["low", "medium", "high"], "medium"),
  makeModel("claude-sonnet-5-5", "Claude Sonnet 5.5", ["low", "medium", "high"], "medium"),
];

const cleanDisplayName = (raw: string | undefined, fallback: string) => (raw ?? fallback).replace(/\s*\(ACP\)\s*$/i, "").trim() || fallback;

/** Builds the normalized OpenCode model catalog from an ACP `session/new` response. */
export function buildModelCatalog(
  sessionResult: any,
  thoughtLevelsByModel?: ReadonlyMap<string, readonly string[]>,
  contextLimitsByModel?: ReadonlyMap<string, number>,
): readonly AcpDiscoveredModel[] {
  const rawAvailable = sessionResult?.models?.availableModels;
  const rawConfig = sessionResult?.configOptions;
  if (rawAvailable !== undefined && !Array.isArray(rawAvailable)) throw new Error("Malformed ACP model catalog.");
  if (rawConfig !== undefined && !Array.isArray(rawConfig)) throw new Error("Malformed ACP config options.");
  if (Array.isArray(rawAvailable) && rawAvailable.some((m: any) =>
    !m || typeof m.modelId !== "string" || !m.modelId.trim() || (m.name !== undefined && typeof m.name !== "string"))) {
    throw new Error("Malformed ACP available model entry.");
  }
  const available: Array<{ modelId: string; name?: string }> = rawAvailable ?? [];
  const configOpts: Array<any> = rawConfig ?? [];
  const modelOpt = configOpts.find((c) => c?.id === "model"), thoughtOpt = configOpts.find((c) => c?.id === "thought_level");
  if (modelOpt && (!Array.isArray(modelOpt.options) || modelOpt.options.some((o: any) => typeof o?.value !== "string" || !o.value.trim()))) {
    throw new Error("Malformed ACP model configuration.");
  }
  const thoughtOrder: string[] = Array.isArray(thoughtOpt?.options)
    ? thoughtOpt.options.flatMap((o: any) => typeof o?.value === "string" && o.value.trim() ? [o.value] : [])
    : ["low", "medium", "high", "xhigh", "max"];
  const knownLevels = new Set(thoughtOrder);
  const baseList: Array<{ value: string; name: string }> = Array.isArray(modelOpt?.options)
    ? modelOpt.options.flatMap((o: any) => typeof o?.value === "string" && o.value.trim()
      ? [{ value: o.value, name: typeof o.name === "string" ? o.name : o.value }] : [])
    : [];

  const limitFor = (id: string, defId: string): number | undefined => {
    for (const k of [id, defId]) {
      const raw = contextLimitsByModel?.get(k);
      if (typeof raw === "number" && Number.isFinite(raw) && Math.trunc(raw) > 0) return Math.trunc(raw);
    }
    return undefined;
  };
  const makeEntry = (id: string, name: string | undefined, variants: readonly AcpModelVariant[], defaultAcpModelId: string): AcpDiscoveredModel => {
    const contextLimit = limitFor(id, defaultAcpModelId);
    return { id, name: cleanDisplayName(name, id), family: id, variants, defaultAcpModelId, ...(contextLimit ? { contextLimit } : {}) };
  };

  if (baseList.length === 0 && available.length === 0) return FALLBACK_MODELS;
  if (baseList.length === 0) return available.map((m) => makeEntry(m.modelId, m.name, [], m.modelId));

  const availIds = new Set(available.map((m) => m.modelId)), baseIds = new Set(baseList.map((b) => b.value)), matched = new Set<string>();
  const catalog = baseList.map((base) => {
    const variants: AcpModelVariant[] = [], seen = new Set<string>();
    if (availIds.has(base.value)) matched.add(base.value);
    const probed = thoughtLevelsByModel?.get(base.value);
    for (const level of probed ?? thoughtOrder) {
      knownLevels.add(level);
      const candidate = `${base.value}-${level}`;
      if (availIds.has(candidate) && !baseIds.has(candidate)) {
        variants.push({ id: level, acpModelId: candidate, thoughtLevel: level });
        seen.add(level);
        matched.add(candidate);
      } else if (probed) {
        variants.push({ id: level, acpModelId: base.value, thoughtLevel: level });
        seen.add(level);
      }
    }
    const prefix = `${base.value}-`;
    for (const m of available) {
      if (!m.modelId.startsWith(prefix) || matched.has(m.modelId) || baseIds.has(m.modelId)) continue;
      const suffix = m.modelId.slice(prefix.length);
      if (!suffix || seen.has(suffix)) continue;
      variants.push({ id: suffix, acpModelId: m.modelId, thoughtLevel: knownLevels.has(suffix) ? suffix : undefined });
      seen.add(suffix);
      matched.add(m.modelId);
    }
    const defId = availIds.has(base.value) ? base.value : variants.find((v) => v.id === "medium")?.acpModelId ?? variants.find((v) => v.id === "high")?.acpModelId ?? variants[0]?.acpModelId ?? base.value;
    return makeEntry(base.value, base.name, variants, defId);
  });
  for (const m of available) if (!matched.has(m.modelId) && !baseIds.has(m.modelId)) catalog.push(makeEntry(m.modelId, m.name, [], m.modelId));
  return catalog;
}

/** Resolves a base model ID and optional effort variant into an ACP target model ID. */
export function resolveAcpModelTarget(models: readonly AcpDiscoveredModel[], baseModelId: string, variant?: string): { acpModelId: string; baseModelId: string; thoughtLevel?: string } {
  const trimmed = variant?.trim(), normalized = trimmed && trimmed.toLowerCase() !== "default" ? trimmed : undefined;
  const found = models.find((m) => m.id === baseModelId);
  if (!found) return { baseModelId, acpModelId: normalized ? `${baseModelId}-${normalized}` : baseModelId, thoughtLevel: normalized };
  const matched = normalized ? found.variants.find((v) => v.id === normalized) : undefined;
  if (matched) return { baseModelId: found.id, acpModelId: matched.acpModelId, thoughtLevel: matched.thoughtLevel };
  if (normalized) throw new Error(`Antigravity model "${baseModelId}" does not advertise effort "${normalized}".`);
  return { baseModelId: found.id, acpModelId: found.defaultAcpModelId, thoughtLevel: found.variants.find((v) => v.acpModelId === found.defaultAcpModelId)?.thoughtLevel };
}

interface PendingRpc { readonly resolve: (v: any) => void; readonly reject: (r?: any) => void; readonly timer?: ReturnType<typeof setTimeout>; readonly signal?: AbortSignal; readonly onAbort?: () => void; }

const DEFAULT_ACP_ARGS = ["acp", "--stdio"] as const;
const REQUIRED_REVIEW_MODE_ID = "default";
export function isReviewModeConfirmed(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const result = value as { currentModeId?: unknown; modes?: { currentModeId?: unknown } };
  return (result.modes?.currentModeId ?? result.currentModeId) === REQUIRED_REVIEW_MODE_ID;
}
const MAX_STDOUT_BUFFER_BYTES = 16 * 1024 * 1024, MAX_STDERR_LINES = 200, MAX_STDERR_BUFFER_CHARS = 64 * 1024;
const SECRET_ENV_KEY_RE = /(?:key|token|secret|pass|pwd|auth|credential|cookie|private|bearer|session)/i;

function collectMcpEnvSecrets(servers?: readonly AcpMcpServer[]): readonly string[] {
  const values = new Set<string>();
  for (const s of servers ?? []) {
    if (s.type === "http") {
      for (const h of s.headers ?? []) if (h.value) { values.add(h.value); if (h.value.startsWith("Bearer ") && h.value.length > 7) values.add(h.value.slice(7)); }
    } else {
      for (const e of s.env ?? []) if (e.value && e.value.length >= 6 && SECRET_ENV_KEY_RE.test(e.name)) values.add(e.value);
    }
  }
  return [...values];
}

const collectProcessSecrets = (opts: Pick<AcpProcessOptions, "mcpServers" | "apiKey">) => {
  const api = typeof opts.apiKey === "string" && opts.apiKey.trim() ? [opts.apiKey.trim()] : [];
  return [...collectMcpEnvSecrets(opts.mcpServers), ...api];
};

/** Manages a single unmodified `agy acp --stdio` child process over NDJSON JSON-RPC. */
export class AcpProcess {
  private proc: ChildProcessWithoutNullStreams;
  private nextId = 1;
  private pending = new Map<number, PendingRpc>();
  private stdoutParser: ReturnType<typeof createNdjsonLineParser>;
  private stderrDecoder = new StringDecoder("utf8");
  private stderrBuffer = "";
  private stderrLines: string[] = [];
  private closed = false;
  private exitNotified = false;
  private disposePromise?: Promise<void>;
  private disposeImmediate = false;
  private binary: string;
  private stderrSecrets: readonly string[];
  private _agentVersion?: string;
  private _agentCapabilities?: Record<string, any>;
  private readonly reviewModeSessions = new Set<string>();
  private readonly reviewModeEpoch = new Map<string, number>();

  constructor(private options: AcpProcessOptions) {
    const baseEnv = options.env ?? process.env;
    this.binary = options.command ?? options.binaryPath ?? resolveAgyBinary(baseEnv);
    this.stderrSecrets = collectProcessSecrets(options);
    this.stdoutParser = createNdjsonLineParser((line) => this.handleLine(line), {
      maxBytes: MAX_STDOUT_BUFFER_BYTES,
      onOverflow: () => {
        this.failAllPending(new Error(`Antigravity ACP output buffer exceeded ${MAX_STDOUT_BUFFER_BYTES} bytes; stopping agy process`));
        void this.dispose(0);
      },
    });
    this.proc = spawn(this.binary, options.args ? [...options.args] : [...DEFAULT_ACP_ARGS], {
      cwd: typeof options.spawnCwd === "string" && options.spawnCwd.trim() ? options.spawnCwd : os.tmpdir(),
      stdio: ["pipe", "pipe", "pipe"],
      env: buildAgySpawnEnv(baseEnv, process.platform, options.authMethod, options.apiKey),
      shell: false,
      windowsHide: true,
      detached: process.platform !== "win32",
    });

    this.proc.stdin.on("error", (err) => { this.closed = true; this.failAllPending(err); });
    this.proc.stdout.on("error", () => {});
    this.proc.stderr.on("error", () => {});
    this.proc.stdout.on("data", (chunk: Buffer) => this.stdoutParser.push(chunk));
    this.proc.stderr.on("data", (chunk: Buffer) => {
      this.stderrBuffer += this.stderrDecoder.write(chunk);
      if (this.stderrBuffer.length > MAX_STDERR_BUFFER_CHARS) this.stderrBuffer = this.stderrBuffer.slice(-MAX_STDERR_BUFFER_CHARS);
      const lines = this.stderrBuffer.split(/\r?\n/);
      this.stderrBuffer = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        this.stderrLines.push(scrubSecrets(line, this.stderrSecrets));
        if (this.stderrLines.length > MAX_STDERR_LINES) this.stderrLines.shift();
      }
    });
    this.proc.on("error", (err) => {
      this.closed = true;
      this.failAllPending((err as NodeJS.ErrnoException)?.code === "ENOENT" ? new AgyNotFoundError(this.binary) : err);
    });
    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      this.closed = true;
      if (this.stderrBuffer.length > 0) { this.stderrLines.push(scrubSecrets(this.stderrBuffer, this.stderrSecrets)); this.stderrBuffer = ""; }
      const tail = scrubSecrets(this.stderrLines.join("\n"), this.stderrSecrets);
      this.failAllPending(new Error(`agy acp exited unexpectedly (code=${code}, signal=${signal})${tail ? `\n${tail}` : ""}`));
      if (!this.exitNotified) { this.exitNotified = true; this.options.onExit?.(code, signal, tail); }
    };
    this.proc.on("exit", onExit);
    this.proc.on("close", onExit);
  }

  get isClosed(): boolean { return this.closed; }
  get agentVersion(): string | undefined { return this._agentVersion; }

  rebindHandlers(handlers: Pick<AcpProcessOptions, "onUpdate" | "onPermissionRequest" | "onElicitationRequest" | "onExit">): void {
    this.options = { ...this.options, ...handlers };
  }

  setMcpServers(servers: readonly AcpMcpServer[]): void {
    this.options = { ...this.options, mcpServers: servers };
    this.stderrSecrets = collectProcessSecrets(this.options);
  }

  private sessionCap = (key: "resume" | "fork" | "close") => {
    const sc = this._agentCapabilities?.sessionCapabilities;
    return sc && typeof sc === "object" ? Boolean(sc[key]) : true;
  };
  supportsResumeSession = () => this.sessionCap("resume");
  supportsForkSession = () => this.sessionCap("fork");
  supportsCloseSession = () => this.sessionCap("close");
  supportsImage = () => { const pc = this._agentCapabilities?.promptCapabilities; return pc && typeof pc === "object" ? Boolean(pc.image) : true; };
  supportsEmbeddedContext = () => Boolean(this._agentCapabilities?.promptCapabilities?.embeddedContext);

  private destroyStreams(): void {
    try { this.proc.stdin.end?.(); } catch {}
    for (const s of [this.proc.stdin, this.proc.stdout, this.proc.stderr] as const) { try { (s as { destroy?: () => void }).destroy?.(); } catch {} }
  }

  private settlePending(id: number): PendingRpc | undefined {
    const entry = this.pending.get(id);
    if (!entry) return undefined;
    clearTimeout(entry.timer);
    if (entry.signal && entry.onAbort) { try { entry.signal.removeEventListener("abort", entry.onAbort); } catch {} }
    this.pending.delete(id);
    return entry;
  }

  private failAllPending = (err: Error) => { for (const id of [...this.pending.keys()]) this.settlePending(id)?.reject(err); };

  private parseRpcError(errObj: any): Error {
    const msg = typeof errObj.message === "string" ? `${errObj.message}${errObj.code !== undefined ? ` (ACP code ${errObj.code})` : ""}` : JSON.stringify(errObj);
    const err = new Error(scrubSecrets(msg, this.stderrSecrets));
    (err as any).acpCode = errObj.code;
    if (errObj.data === undefined || typeof errObj.data === "string") {
      (err as any).acpData = typeof errObj.data === "string" ? scrubSecrets(errObj.data, this.stderrSecrets) : errObj.data;
    } else {
      const scrubbed = scrubSecrets(JSON.stringify(errObj.data), this.stderrSecrets);
      try { (err as any).acpData = JSON.parse(scrubbed); } catch { (err as any).acpData = scrubbed; }
    }
    return err;
  }

  private handleLine(line: string): void {
    let msg: any;
    try { msg = JSON.parse(line); } catch { return; }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;
    if (msg.id !== undefined && msg.id !== null && msg.method === undefined) {
      const entry = this.settlePending(Number(msg.id));
      if (entry) if (msg.error) entry.reject(this.parseRpcError(msg.error)); else entry.resolve(msg.result);
      return;
    }
    if (msg.id !== undefined && msg.id !== null && typeof msg.method === "string") {
      const replyAsync = <T>(p: Promise<T>, mapOk: (r: T) => unknown, fallback: unknown) =>
        void Promise.resolve().then(() => p).then(
          (r) => this.write({ jsonrpc: "2.0", id: msg.id, result: mapOk(r) }),
          () => this.write({ jsonrpc: "2.0", id: msg.id, result: fallback }),
        );
      if (msg.method === "session/request_permission") {
        if (this.options.onPermissionRequest) {
          replyAsync(
            this.options.onPermissionRequest(msg.params as AcpPermissionRequestParams),
            (outcome) => ({ outcome: validateAcpPermissionOutcome(msg.params, outcome) }),
            { outcome: CANCELLED_PERMISSION_OUTCOME },
          );
        } else {
          const rejectOnce = readAcpPermissionOptions(msg.params).find((option) => option.kind === "reject_once");
          const outcome = rejectOnce
            ? { outcome: "selected" as const, optionId: rejectOnce.optionId }
            : CANCELLED_PERMISSION_OUTCOME;
          this.write({ jsonrpc: "2.0", id: msg.id, result: { outcome: validateAcpPermissionOutcome(msg.params, outcome) } });
        }
      } else if (msg.method === "elicitation/create") {
        if (this.options.onElicitationRequest) replyAsync(this.options.onElicitationRequest(msg.params as AcpElicitationRequestParams), (r) => r, { action: "cancel" });
        else this.write({ jsonrpc: "2.0", id: msg.id, result: { action: "cancel" } });
      } else {
        this.write({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `Unsupported client method: ${msg.method}` } });
      }
      return;
    }
    // session/update is a notification, not a permission decision or dispatch gate.
    if (msg.method === "session/update" && msg.params?.update && typeof msg.params.update === "object") {
      const update = msg.params.update;
      if (update.sessionUpdate === "current_mode_update" && update.currentModeId !== REQUIRED_REVIEW_MODE_ID) {
        const sessionId = String(msg.params.sessionId ?? "");
        this.reviewModeSessions.delete(sessionId);
        this.reviewModeEpoch.set(sessionId, (this.reviewModeEpoch.get(sessionId) ?? 0) + 1);
      }
      this.options.onUpdate?.(String(msg.params.sessionId ?? ""), msg.params.update as AcpSessionUpdate);
    }
  }

  private write(payload: unknown): boolean {
    if (this.closed || this.proc.exitCode !== null || this.proc.signalCode !== null || !this.proc.stdin.writable) return false;
    try {
      this.proc.stdin.write(`${JSON.stringify(payload)}\n`, (err) => { if (err) { this.closed = true; this.failAllPending(err); } });
      return true;
    } catch { return false; }
  }

  request<T = any>(method: string, params: unknown, timeoutMs?: number, signal?: AbortSignal): Promise<T> {
    if (this.closed) return Promise.reject(new Error(`Cannot call ${method}: agy acp process is closed`));
    if (signal?.aborted) return Promise.reject((signal.reason as Error | undefined) ?? new Error(`ACP request ${method} aborted`));
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const onAbort = () => this.settlePending(id)?.reject((signal?.reason as Error | undefined) ?? new Error(`ACP request ${method} aborted`));
      const timer = timeoutMs && timeoutMs > 0
        ? setTimeout(() => { const err = new Error(`ACP request ${method} timed out after ${timeoutMs}ms`); (err as any).acpTimeout = true; this.settlePending(id)?.reject(err); }, timeoutMs)
        : undefined;
      this.pending.set(id, { resolve, reject, timer, signal, onAbort });
      try { signal?.addEventListener("abort", onAbort, { once: true }); } catch {}
      if (!this.write({ jsonrpc: "2.0", id, method, params })) {
        this.settlePending(id);
        reject(this.proc.pid === undefined ? new AgyNotFoundError(this.binary) : new Error(`Cannot write ${method}: agy acp pipe is closed`));
      }
    });
  }

  notify = (method: string, params: unknown): void => { this.write({ jsonrpc: "2.0", method, params }); };

  async initialize(): Promise<any> {
    const res = await this.request("initialize", {
      protocolVersion: 2,
      clientCapabilities: this.options.onElicitationRequest ? { elicitation: { form: {} } } : {},
      clientInfo: { name: "opencode-agy-client", version: "0.8.0" },
    }, 15_000);
    if (res?.agentCapabilities && typeof res.agentCapabilities === "object") this._agentCapabilities = res.agentCapabilities;
    const ver = typeof res?.agentInfo?.version === "string" ? res.agentInfo.version.trim() : undefined;
    if (ver) {
      this._agentVersion = ver;
      if (parseSemver(ver) && !isVersionAtLeast(ver, MIN_AGY_ACP_VERSION)) throw new Error(`Antigravity CLI version ${ver} is unsupported (requires >= 1.5.1). Update "agy" to continue.`);
    }
    return res;
  }

  private async requireReviewMode<T extends { readonly sessionId?: string; readonly modes?: any }>(result: T, sessionIdHint?: string): Promise<T> {
    if (sessionIdHint && typeof result?.sessionId === "string" && result.sessionId.trim() !== sessionIdHint.trim()) {
      this.reviewModeSessions.delete(sessionIdHint.trim());
      throw new Error("Antigravity ACP returned a different session ID while resuming.");
    }
    const sessionId = typeof result?.sessionId === "string" && result.sessionId.trim()
      ? result.sessionId.trim()
      : typeof sessionIdHint === "string" && sessionIdHint.trim()
        ? sessionIdHint.trim()
        : "";
    if (!sessionId) throw new Error("Antigravity ACP did not return a session ID; native review mode cannot be verified.");
    this.reviewModeSessions.delete(sessionId);
    const modeEpoch = this.reviewModeEpoch.get(sessionId) ?? 0;

    const modes = result?.modes;
    if (!modes || typeof modes !== "object" || Array.isArray(modes)) {
      throw new Error("Antigravity ACP returned malformed session mode state.");
    }
    if (!Array.isArray(modes.availableModes) || modes.availableModes.length === 0) {
      throw new Error("Antigravity ACP returned a malformed available-modes list.");
    }
    if (typeof modes.currentModeId !== "string" || !modes.currentModeId.trim()) {
      throw new Error("Antigravity ACP returned a malformed current mode ID.");
    }
    const availableModes = modes.availableModes;
    if (availableModes.some((mode: any) =>
      !mode || typeof mode !== "object" || Array.isArray(mode) || typeof mode.id !== "string" || !mode.id.trim() || typeof mode.name !== "string",
    )) {
      throw new Error("Antigravity ACP returned a malformed available mode.");
    }
    const advertisesDefault = availableModes.some((mode: any) => mode.id === REQUIRED_REVIEW_MODE_ID);
    const currentModeId = modes.currentModeId;
    if (!availableModes.some((mode: any) => mode.id === currentModeId)) {
      throw new Error("Antigravity ACP returned a current mode that was not advertised.");
    }
    if (!advertisesDefault) {
      throw new Error("Antigravity ACP does not advertise the required Default (Request Review) execution mode.");
    }
    if (currentModeId !== REQUIRED_REVIEW_MODE_ID) {
      const confirmation = await this.setReviewMode(sessionId);
      if (!isReviewModeConfirmed(confirmation)) {
        throw new Error("Antigravity ACP accepted the review mode request without confirming the effective mode.");
      }
    }
    if ((this.reviewModeEpoch.get(sessionId) ?? 0) !== modeEpoch) {
      throw new Error("Antigravity ACP mode changed while review mode was being established.");
    }

    this.reviewModeSessions.add(sessionId);
    return {
      ...result,
      modes: {
        ...(modes && typeof modes === "object" ? modes : {}),
        currentModeId: REQUIRED_REVIEW_MODE_ID,
        ...(availableModes ? { availableModes } : {}),
      },
    };
  }

  newSession = async (cwd: string) =>
    this.requireReviewMode(await this.request("session/new", { cwd, mcpServers: this.options.mcpServers ?? [] }, 30_000));
  resumeSession = async (sessionId: string, cwd: string) =>
    this.requireReviewMode(await this.request("session/resume", { sessionId, cwd, mcpServers: this.options.mcpServers ?? [] }, 20_000), sessionId);
  forkSession = async (sessionId: string, cwd: string) => {
    const result = await this.request("session/fork", { sessionId, cwd, mcpServers: this.options.mcpServers ?? [] }, 20_000);
    if (typeof result?.sessionId !== "string" || !result.sessionId.trim() || result.sessionId.trim() === sessionId.trim()) {
      this.reviewModeSessions.delete(sessionId);
      throw new Error("Antigravity ACP did not return a distinct fork session ID.");
    }
    return this.requireReviewMode(result);
  };
  setModel = (sessionId: string, modelId: string) => this.request("session/set_model", { sessionId, modelId }, 10_000);
  private setReviewMode = (sessionId: string) =>
    this.request("session/set_mode", { sessionId, modeId: REQUIRED_REVIEW_MODE_ID }, 10_000);
  setConfigOption = (sessionId: string, configId: string, value: string) => {
    if (configId === "mode") {
      this.reviewModeSessions.delete(sessionId);
      return Promise.reject(new Error("Changing the ACP mode through config options is not supported."));
    }
    return this.request("session/set_config_option", { sessionId, configId, value }, 10_000);
  };
  prompt = (sessionId: string, prompt: readonly AcpContentBlock[], options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number }): Promise<AcpPromptResult> =>
    this.reviewModeSessions.has(sessionId)
      ? this.request("session/prompt", { sessionId, prompt }, options?.timeoutMs ?? 0, options?.signal)
      : Promise.reject(new Error("Antigravity ACP review mode is not verified for this session."));
  notifyCancel = (sessionId: string): void => this.notify("session/cancel", { sessionId });
  closeSession = (sessionId: string) => {
    this.reviewModeSessions.delete(sessionId);
    return this.request("session/close", { sessionId }, 5_000).catch(() => undefined);
  };

  async authenticateIfConfigured(authMethod?: string): Promise<boolean> {
    const methodId = resolveExplicitAcpAuthMethod(this.options.env ?? process.env, authMethod ?? this.options.authMethod);
    if (!methodId) return false;
    await this.authenticate(methodId);
    return true;
  }

  async withAuthRetry<T>(fn: () => Promise<T>, alreadyAuthenticated: boolean): Promise<T> {
    try { return await fn(); }
    catch (err) {
      if (!alreadyAuthenticated && (err as any)?.acpCode === -32000) { await this.authenticate(); return await fn(); }
      throw err;
    }
  }

  async authenticate(explicitMethodId?: string): Promise<any | undefined> {
    const env = this.options.env ?? process.env;
    const methodId = explicitMethodId ?? resolveExplicitAcpAuthMethod(env, this.options.authMethod) ?? "oauth-personal";
    const hasKey = Boolean(typeof this.options.apiKey === "string" && this.options.apiKey.trim()) || hasEnvGeminiApiKey(env);
    if (methodId === "gemini-api-key" && !hasKey) throw new Error('ACP auth method "gemini-api-key" requires a Gemini API key (via /connect or GEMINI_API_KEY).');
    try { return await this.request("authenticate", { methodId }, 10_000); }
    catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/Method not found|Unsupported client method|-32601|already (?:authenticated|logged in|signed in)/i.test(msg)) return undefined;
      throw err;
    }
  }

  dispose(graceMs = 1500): Promise<void> {
    if (this.disposePromise) {
      if (graceMs <= 0 && !this.disposeImmediate) {
        this.disposeImmediate = true;
        return terminateProcessTree(this.proc, 0).catch(() => {}).then(() => this.disposePromise!);
      }
      return this.disposePromise;
    }
    const immediate = this.closed || this.proc.exitCode !== null || this.proc.signalCode !== null || graceMs <= 0;
    this.disposeImmediate = immediate;
    this.closed = true;
    this.failAllPending(new Error(graceMs <= 0 ? "AcpProcess halted immediately" : "AcpProcess disposed"));
    this.disposePromise = (async () => {
      if (!immediate) { try { this.proc.stdin.end(); } catch {} }
      await terminateProcessTree(this.proc, immediate ? 0 : graceMs);
      this.destroyStreams();
    })();
    return this.disposePromise;
  }
}
