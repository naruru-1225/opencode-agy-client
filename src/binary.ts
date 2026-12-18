import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scrubSecrets as scrubSecretsImpl } from "./security.mjs";

export class AgyNotFoundError extends Error {
  constructor(binary: string) {
    super(`Antigravity CLI ("${binary}") was not found. Install Antigravity CLI, sign in with "agy", and ensure "agy" is in PATH (or set AGY_BIN).`);
    this.name = "AgyNotFoundError";
  }
}

export class AgyQuotaCredentialConflictError extends Error {
  constructor() {
    super("Quota fetch refused because API-key authentication has competing Google credentials in the child environment.");
    this.name = "AgyQuotaCredentialConflictError";
  }
}

export interface AgyBinaryDiagnostic { readonly path: string | null; readonly error: string | null; }
export interface AgyQuotaBucket { readonly group: string; readonly window: string; readonly percentRemaining: number; readonly resetTimeIso?: string; }
interface AgyQuotaSnapshot { readonly buckets: readonly AgyQuotaBucket[]; }

const findEnvValue = (env: NodeJS.ProcessEnv, key: string, win = false): string | undefined =>
  win ? Object.entries(env).find(([k]) => k.toLowerCase() === key.toLowerCase())?.[1] : env[key];

/** Checks whether a file path points to an executable regular file. */
export function isExecutableFile(filePath: string, isWin = process.platform === "win32"): boolean {
  try {
    if (!fs.statSync(filePath).isFile()) return false;
    fs.accessSync(filePath, isWin ? fs.constants.F_OK : fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Searches PATH directories for the first existing executable matching one of `candidates`. */
export function findExecutableInPath(candidates: readonly string[], env: NodeJS.ProcessEnv = process.env, isWin = process.platform === "win32"): string | undefined {
  for (const dirEntry of (env.PATH ?? env.Path ?? "").split(path.delimiter)) {
    const dir = dirEntry.trim().replace(/^"(.*)"$/, "$1");
    if (!dir) continue;
    for (const name of candidates) {
      const candidate = path.join(dir, name);
      if (isExecutableFile(candidate, isWin)) return candidate;
    }
  }
  return undefined;
}

function searchWindowsPathForAgy(env: NodeJS.ProcessEnv) {
  const rawExt = findEnvValue(env, "PATHEXT", true);
  const parts = (typeof rawExt === "string" && rawExt.trim() ? rawExt : ".EXE;.CMD;.BAT;.COM").split(";").map((p) => p.trim().toLowerCase()).filter(Boolean).map((p) => (p.startsWith(".") ? p : `.${p}`));
  const exts = [...new Set([...parts, ".ps1"])];
  let exe: string | undefined, other: string | undefined, extensionless: string | undefined, shim: string | undefined;
  for (const dirEntry of (env.PATH ?? env.Path ?? "").split(path.delimiter)) {
    const dir = dirEntry.trim().replace(/^"(.*)"$/, "$1");
    if (!dir) continue;
    for (const ext of exts) {
      const candidate = path.join(dir, `agy${ext}`);
      if (!isExecutableFile(candidate, true)) continue;
      if (ext === ".exe") exe ??= candidate;
      else if (ext === ".cmd" || ext === ".bat" || ext === ".ps1") shim ??= candidate;
      else other ??= candidate;
    }
    const bare = path.join(dir, "agy");
    if (!extensionless && isExecutableFile(bare, true)) extensionless = bare;
  }
  return { exe, other, extensionless, shim };
}

/** Resolves the `agy` binary without throwing for AGY_BIN or Windows shim problems, for status display. */
export function resolveAgyBinaryDiagnostic(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): AgyBinaryDiagnostic {
  try {
    const isWin = platform === "win32";
    const rawOverride = typeof env.AGY_BIN === "string" ? env.AGY_BIN.trim() : "";
    if (rawOverride) {
      const override = rawOverride.length >= 2 && (rawOverride[0] === '"' || rawOverride[0] === "'") && rawOverride[0] === rawOverride[rawOverride.length - 1]
        ? rawOverride.slice(1, -1)
        : rawOverride;
      return override && isExecutableFile(override, isWin)
        ? { path: override, error: null }
        : { path: null, error: `AGY_BIN does not point to an executable file: ${override}. Set AGY_BIN to the agy executable path or unset it.` };
    }

    let shimPath: string | undefined;
    if (isWin) {
      const found = searchWindowsPathForAgy(env);
      const native = found.exe ?? found.other ?? found.extensionless;
      if (native) return { path: native, error: null };
      shimPath = found.shim;
    } else {
      const inPath = findExecutableInPath(["agy"], env, isWin);
      if (inPath) return { path: inPath, error: null };
    }

    const home = env.HOME || env.USERPROFILE || os.homedir();
    const fallbacks = isWin
      ? [
          ...(env.LOCALAPPDATA ? [path.join(env.LOCALAPPDATA, "agy", "bin", "agy.exe"), path.join(env.LOCALAPPDATA, "Programs", "Antigravity", "bin", "agy.exe")] : []),
          ...(home ? [path.join(home, ".local", "bin", "agy.exe")] : []),
        ]
      : [...(home ? [path.join(home, ".local", "bin", "agy"), path.join(home, "bin", "agy")] : []), "/opt/homebrew/bin/agy", "/usr/local/bin/agy", "/usr/bin/agy"];
    const fallback = fallbacks.find((c) => isExecutableFile(c, isWin));
    if (fallback) return { path: fallback, error: null };
    if (shimPath) return { path: null, error: `Found agy shim at ${shimPath}, but a native agy executable is required. Install the native executable (agy.exe) on PATH or set AGY_BIN to it.` };
    return { path: null, error: null };
  } catch (err) {
    return { path: null, error: err instanceof Error ? err.message : String(err) };
  }
}

/** Resolves the Antigravity CLI binary path from AGY_BIN, PATH, or standard install locations. */
export function resolveAgyBinary(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string {
  const diagnostic = resolveAgyBinaryDiagnostic(env, platform);
  if (diagnostic.error) throw new Error(diagnostic.error);
  return diagnostic.path ?? "agy";
}

/** Redacts common credential shapes and known secret values before surfacing child output. */
export const scrubSecrets = (text: string, secrets?: Iterable<string>): string => scrubSecretsImpl(text, secrets);

const KNOWN_AUTH_METHODS = new Set(["oauth-personal", "oauth-business", "gemini-api-key", "agent-platform"]);
export const isKnownAcpAuthMethod = (value: string): boolean => KNOWN_AUTH_METHODS.has(value);

/** Resolves the ACP auth method with its source, warning when a configured value is unknown. */
export function resolveAuthMethodDetailed(
  configuredMethod?: string,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): { readonly method?: string; readonly source: "connection" | "option" | "environment" | "cached-login"; readonly warning?: string } {
  let warning: string | undefined;
  const configured = typeof configuredMethod === "string" ? configuredMethod.trim() : "";
  if (configured) {
    if (KNOWN_AUTH_METHODS.has(configured)) return { method: configured, source: "option" };
    warning = `Unknown authMethod "${configured}" ignored; using cached agy login.`;
  }
  const envVal = (findEnvValue(env, "ANTIGRAVITY_ACP_AUTH_METHOD", platform === "win32") ?? "").trim();
  if (envVal) {
    if (KNOWN_AUTH_METHODS.has(envVal)) return { method: envVal, source: "environment", ...(warning ? { warning } : {}) };
    warning ??= `Unknown authMethod "${envVal}" ignored; using cached agy login.`;
  }
  return { source: "cached-login", ...(warning ? { warning } : {}) };
}

export const resolveExplicitAcpAuthMethod = (env: NodeJS.ProcessEnv = process.env, configuredMethod?: string, platform: NodeJS.Platform = process.platform) =>
  resolveAuthMethodDetailed(configuredMethod, env, platform).method;

export const hasEnvGeminiApiKey = (env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): boolean =>
  Boolean(findEnvValue(env, "GEMINI_API_KEY", platform === "win32")?.trim());

/** Builds child env for spawning `agy`, scrubbing colliding API-key vars unless `gemini-api-key` auth is selected. */
export function buildAgySpawnEnv(
  source: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  configuredMethod?: string,
  apiKey?: string,
): Record<string, string | undefined> {
  const isWin = platform === "win32", env: Record<string, string | undefined> = { ...source };
  const method = resolveExplicitAcpAuthMethod(source, configuredMethod, platform);
  const doomed = new Set(["OPENCODE_AGY_QUOTA_BRIDGE_TOKEN"]);
  if (method !== "gemini-api-key") {
    doomed.add("GEMINI_API_KEY");
    doomed.add("GOOGLE_API_KEY");
    if (method !== "agent-platform") doomed.add("GOOGLE_APPLICATION_CREDENTIALS");
  }
  const norm = (k: string) => (isWin ? k.toUpperCase() : k);
  for (const key of Object.keys(env)) if (doomed.has(norm(key))) delete env[key];
  if (method === "gemini-api-key" && typeof apiKey === "string" && apiKey.trim()) {
    for (const key of Object.keys(env)) if (norm(key) === "GEMINI_API_KEY") delete env[key];
    env.GEMINI_API_KEY = apiKey.trim();
  }
  return env;
}

/** Terminates a child process gracefully, escalating to tree kill or SIGKILL after `graceMs`. */
export function terminateProcessTree(proc: ChildProcess, graceMs = 1500): Promise<void> {
  const isWin = process.platform === "win32";
  if (proc.exitCode !== null || proc.signalCode !== null) {
    if (!isWin && proc.pid !== undefined) { try { process.kill(-proc.pid, "SIGKILL"); } catch {} }
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    let settled = false, graceTimer: ReturnType<typeof setTimeout> | undefined, killTimer: ReturnType<typeof setTimeout> | undefined;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(graceTimer);
      clearTimeout(killTimer);
      proc.removeListener("exit", finish);
      proc.removeListener("close", finish);
      resolve();
    };
    const forceKill = () => {
      if (settled) return;
      killTimer = setTimeout(finish, isWin ? 2_000 : 500);
      killTimer.unref?.();
      if (isWin && proc.pid !== undefined) {
        proc.removeListener("exit", finish);
        proc.removeListener("close", finish);
        const taskkill = path.join(process.env.SystemRoot || process.env.WINDIR || "C:\\Windows", "System32", "taskkill.exe");
        execFile(taskkill, ["/PID", String(proc.pid), "/T", "/F"], { windowsHide: true }, () => finish());
        return;
      }
      try { if (!isWin && proc.pid !== undefined) process.kill(-proc.pid, "SIGKILL"); else proc.kill("SIGKILL"); } catch { try { proc.kill(); } catch {} }
      if (isWin) finish();
    };
    if (!isWin) proc.once("exit", finish);
    proc.once("close", finish);
    if (graceMs <= 0) return forceKill();
    try { if (isWin) proc.stdin?.end(); else if (proc.pid !== undefined) process.kill(-proc.pid, "SIGTERM"); else proc.kill("SIGTERM"); } catch {}
    graceTimer = setTimeout(forceKill, graceMs);
    graceTimer.unref?.();
  });
}

export const MIN_AGY_ACP_VERSION = [1, 5, 1] as const;
const MIN_AGY_JSON_QUOTA_VERSION = [1, 5, 22] as const;

export function parseSemver(raw: string | undefined): readonly [number, number, number] | undefined {
  if (typeof raw !== "string") return undefined;
  const m = /^v?(\d+)\.(\d+)\.(\d+)/i.exec(raw.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : undefined;
}

export function isVersionAtLeast(raw: string | undefined, min: readonly [number, number, number]): boolean {
  const p = parseSemver(raw);
  return Boolean(p && (p[0] > min[0] || (p[0] === min[0] && (p[1] > min[1] || (p[1] === min[1] && p[2] >= min[2])))));
}

const stripRemainingSuffix = (value: string): string => value.replace(/\s+Remaining$/i, "");
export const shortenQuotaGroup = (group: string, fallback = ""): string =>
  /gemini/i.test(group) ? "Gemini" : /claude|gpt/i.test(group) ? "Claude/GPT" : group.trim() || fallback;
export const normalizeQuotaWindow = (window: string): string => {
  const s = stripRemainingSuffix(window.trim()).trim();
  return /five\s*hour|5\s*h(?:our)?/i.test(s) ? "5h" : /week/i.test(s) ? "Weekly" : s;
};

const parseResetTimeIso = (raw: string | undefined): string | undefined => {
  const ts = raw ? Date.parse(raw.trim()) : Number.NaN;
  return Number.isFinite(ts) && ts > 0 ? new Date(ts).toISOString() : undefined;
};

function formatQuotaReset(resetTime: string | undefined, pctStr: string, nowMs: number): string {
  const ts = resetTime ? Date.parse(resetTime.trim()) : Number.NaN;
  if (!Number.isFinite(ts) || ts <= 0) return pctStr.trim() === "100%" ? "Full" : "-";
  const utc = `${new Date(ts).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  if (ts <= nowMs) return `now (${utc})`;
  const minsTotal = Math.ceil((ts - nowMs) / 60_000), days = Math.floor(minsTotal / 1440), hours = Math.floor((minsTotal % 1440) / 60), mins = minsTotal % 60;
  return `${days > 0 ? `in ${days}d ${hours}h` : hours > 0 ? `in ${hours}h ${mins}m` : `in ${mins}m`} (${utc})`;
}

function parseAgyUsageTsv(rawOutput: string): AgyQuotaBucket[] {
  const trimmed = rawOutput.trim();
  if (!trimmed) return [];
  const buckets: AgyQuotaBucket[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const [group = "", win = "", pctText = "", resetTime, ...rest] = line.split("\t");
    if (resetTime === undefined && rest.length === 0 && line.split("\t").length < 3) continue;
    const parsed = Number.parseFloat(pctText);
    if (!Number.isFinite(parsed)) continue;
    const resetTimeIso = parseResetTimeIso(resetTime);
    buckets.push({
      group: group.trim(),
      window: stripRemainingSuffix(win.trim()),
      percentRemaining: Math.round(Math.max(0, Math.min(100, parsed))),
      ...(resetTimeIso ? { resetTimeIso } : {}),
    });
  }
  return buckets;
}

function parseAgyUsageJson(rawJson: string): AgyQuotaBucket[] | undefined {
  let parsed: any;
  try { parsed = JSON.parse(rawJson); } catch { return undefined; }
  const groups = parsed?.command?.data?.groups;
  if (Array.isArray(groups) && groups.length > 0) {
    const buckets: AgyQuotaBucket[] = [];
    for (const g of groups) {
      const groupName = typeof g?.name === "string" ? g.name.trim() : String(g?.name ?? "");
      for (const b of Array.isArray(g?.buckets) ? g.buckets : []) {
        if (typeof b?.remaining_fraction !== "number" || !Number.isFinite(b.remaining_fraction)) continue;
        const win = typeof b?.name === "string" && b.name.trim() ? stripRemainingSuffix(b.name.trim()) : String(b?.window ?? "").trim();
        const resetTimeIso = typeof b?.reset_time === "string" ? parseResetTimeIso(b.reset_time) : undefined;
        buckets.push({ group: groupName, window: win, percentRemaining: Math.round(Math.max(0, Math.min(1, b.remaining_fraction)) * 100), ...(resetTimeIso ? { resetTimeIso } : {}) });
      }
    }
    if (buckets.length > 0) return buckets;
  }
  return typeof parsed?.response === "string" && parsed.response.trim() ? parseAgyUsageTsv(parsed.response) : undefined;
}

/** Formats structured quota buckets into a Markdown table. */
export function formatAgyQuotaBuckets(buckets: readonly AgyQuotaBucket[], nowMs = Date.now()): string {
  if (buckets.length === 0) return "No Antigravity quota data available.";
  const cell = (v: string) => v.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
  const rows = buckets.map((b) => {
    const pct = `${b.percentRemaining}%`;
    return `| ${cell(b.group)} | ${cell(stripRemainingSuffix(b.window))} | ${cell(pct)} | ${cell(formatQuotaReset(b.resetTimeIso, pct, nowMs))} |`;
  });
  return scrubSecrets(["## Antigravity Quota", "", "| Model Group | Window | Remaining | Resets |", "| --- | --- | --- | --- |", ...rows].join("\n"));
}

function runAgyUsage(binary: string, args: readonly string[], cwd: string | undefined, env: Record<string, string | undefined>, timeoutMs: number, apiKey?: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const maxBuffer = 1024 * 1024, secrets = apiKey ? [apiKey] : undefined;
    const child = spawn(binary, [...args], { cwd: cwd?.trim() ? cwd : os.tmpdir(), env, stdio: ["ignore", "pipe", "pipe"], shell: false, windowsHide: true, detached: process.platform !== "win32" });
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    let outBytes = 0, errBytes = 0, settled = false, aborting = false;
    const stderrTail = () => scrubSecrets(Buffer.concat(stderr).toString("utf8").trim().slice(-600), secrets);
    const done = (err?: Error, text?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err); else resolve(text ?? "");
    };
    const abortWith = (err: Error) => { if (!settled && !aborting) { aborting = true; clearTimeout(timer); void terminateProcessTree(child, 0).finally(() => done(err)); } };
    const timer = setTimeout(() => abortWith(new Error(`agy ${args.join(" ")} timed out after ${timeoutMs}ms${stderrTail() ? `\n${stderrTail()}` : ""}`)), timeoutMs);
    timer.unref?.();

    child.stdout.on("data", (c: Buffer) => {
      if (settled || aborting) return;
      if ((outBytes += c.length) > maxBuffer) return abortWith(new Error(`agy ${args.join(" ")} stdout exceeded ${maxBuffer} bytes`));
      stdout.push(c);
    });
    child.stderr.on("data", (c: Buffer) => {
      if (settled || errBytes >= maxBuffer) return;
      const slice = c.length > maxBuffer - errBytes ? c.subarray(0, maxBuffer - errBytes) : c;
      errBytes += slice.length;
      stderr.push(slice);
    });
    child.stdout.on("error", () => {});
    child.stderr.on("error", () => {});
    child.once("error", (err) => {
      if (aborting) return;
      done((err as NodeJS.ErrnoException)?.code === "ENOENT" ? new AgyNotFoundError(binary) : new Error(scrubSecrets(err.message, secrets)));
    });
    child.once("close", (code, signal) => {
      if (aborting) return;
      if (code === 0) return done(undefined, Buffer.concat(stdout).toString("utf8"));
      const detail = signal ? `agy ${args.join(" ")} terminated by signal ${signal}` : `agy ${args.join(" ")} exited with code ${code ?? "unknown"}`;
      done(new Error(scrubSecrets(stderrTail() ? `${detail}\n${stderrTail()}` : detail, secrets)));
    });
  });
}

const DEFAULT_QUOTA_CACHE_TTL_MS = 60_000, DEFAULT_FAILURE_TTL_MS = 5_000, DEFAULT_LAST_SEEN_MAX_AGE_MS = 10 * 60_000;
const agyQuotaCache = new Map<string, { expiresAtMs: number; snapshot: AgyQuotaSnapshot }>();
const agyQuotaLastSeen = new Map<string, { fetchedAtMs: number; snapshot: AgyQuotaSnapshot }>();
const agyQuotaInFlight = new Map<string, Promise<AgyQuotaSnapshot>>();
const agyQuotaFailureCache = new Map<string, { readonly expiresAtMs: number; readonly message: string }>();
let agyQuotaCacheGeneration = 0;

export function clearAgyQuotaCache(): void {
  agyQuotaCacheGeneration += 1;
  agyQuotaCache.clear();
  agyQuotaLastSeen.clear();
  agyQuotaInFlight.clear();
  agyQuotaFailureCache.clear();
}

export function shouldFallbackToPlainAgyUsage(error: unknown): boolean {
  if (error instanceof AgyNotFoundError) return false;
  const message = error instanceof Error ? error.message : String(error ?? "");
  return /\bunknown (?:flag|option|argument)\b|\bunrecognized (?:flag|option|argument)\b|\bflag provided but not defined\b|\binvalid (?:flag|option)\b|--json\b[^\n]{0,40}\b(?:not (?:supported|recognized)|unsupported|unknown)\b/i.test(message);
}

const quotaKeyFp = (apiKey?: string, fp?: string) => {
  if (typeof apiKey === "string" && apiKey.trim()) return createHash("sha256").update(apiKey.trim()).digest("hex");
  return typeof fp === "string" ? fp.trim() : "";
};
const quotaLastSeenKey = (binary: string, authMethod: string | undefined, fingerprint: string) =>
  JSON.stringify([binary, authMethod ?? "", fingerprint]);
const quotaFetchKey = (binary: string, authMethod: string | undefined, outputFormat: "json" | "tsv", fingerprint: string) =>
  JSON.stringify([binary, authMethod ?? "", outputFormat, fingerprint]);

export function getLastSeenAgyQuota(options?: {
  readonly authMethod?: string; readonly apiKey?: string; readonly apiKeyFingerprint?: string; readonly env?: NodeJS.ProcessEnv; readonly maxAgeMs?: number; readonly nowMs?: number;
}) {
  const env = options?.env ?? process.env;
  if (findEnvValue(env, "GOOGLE_API_KEY", process.platform === "win32")?.trim()
    || findEnvValue(env, "GOOGLE_APPLICATION_CREDENTIALS", process.platform === "win32")?.trim()) return undefined;
  let binary: string;
  try { binary = resolveAgyBinary(env); } catch { return undefined; }
  const fingerprint = quotaKeyFp(options?.apiKey, options?.apiKeyFingerprint);
  if (!fingerprint) return undefined;
  const key = quotaLastSeenKey(binary, options?.authMethod, fingerprint);
  const entry = agyQuotaLastSeen.get(key);
  if (!entry) return undefined;
  const ageMs = Math.max(0, (options?.nowMs ?? Date.now()) - entry.fetchedAtMs);
  if (ageMs > (options?.maxAgeMs ?? DEFAULT_LAST_SEEN_MAX_AGE_MS)) { agyQuotaLastSeen.delete(key); return undefined; }
  return { snapshot: entry.snapshot, fetchedAtMs: entry.fetchedAtMs, ageMs };
}

/** Fetches `agy usage`; cache/coalescing is limited to an explicit API key actually selected for the child. */
export async function fetchAgyQuotaStructured(options?: {
  readonly authMethod?: string; readonly apiKey?: string; readonly cacheEnabled?: boolean; readonly cwd?: string; readonly env?: NodeJS.ProcessEnv; readonly timeoutMs?: number;
  readonly agyVersion?: string; readonly cacheTtlMs?: number; readonly failureCacheTtlMs?: number;
  readonly usageRunner?: (args: readonly string[]) => Promise<string>; readonly nowMs?: () => number;
}): Promise<AgyQuotaSnapshot> {
  const sourceEnv = options?.env ?? process.env;
  const binary = resolveAgyBinary(sourceEnv), authMethod = options?.authMethod;
  const effectiveAuthMethod = resolveExplicitAcpAuthMethod(sourceEnv, authMethod, process.platform);
  const env = buildAgySpawnEnv(sourceEnv, process.platform, authMethod, options?.apiKey);
  const hasOtherGoogleCredential = Boolean(
    findEnvValue(env, "GOOGLE_API_KEY", process.platform === "win32")?.trim()
    || findEnvValue(env, "GOOGLE_APPLICATION_CREDENTIALS", process.platform === "win32")?.trim(),
  );
  const normalizedApiKey = typeof options?.apiKey === "string" ? options.apiKey.trim() : "";
  const usesExplicitApiKey = Boolean(
    normalizedApiKey
    && effectiveAuthMethod === "gemini-api-key"
    && findEnvValue(env, "GEMINI_API_KEY", process.platform === "win32")?.trim() === normalizedApiKey,
  );
  if (effectiveAuthMethod === "gemini-api-key" && hasOtherGoogleCredential) {
    throw new AgyQuotaCredentialConflictError();
  }
  const cacheEnabled = options?.cacheEnabled !== false && usesExplicitApiKey;
  const cacheGeneration = agyQuotaCacheGeneration;
  const timeoutMs = options?.timeoutMs ?? 60_000, cacheTtlMs = cacheEnabled ? options?.cacheTtlMs ?? DEFAULT_QUOTA_CACHE_TTL_MS : 0, failureTtlMs = cacheEnabled ? options?.failureCacheTtlMs ?? DEFAULT_FAILURE_TTL_MS : 0, nowMs = options?.nowMs ?? Date.now;
  const tryJson = !options?.agyVersion || isVersionAtLeast(options.agyVersion, MIN_AGY_JSON_QUOTA_VERSION);
  const fp = quotaKeyFp(usesExplicitApiKey ? normalizedApiKey : undefined);
  const cacheMethod = usesExplicitApiKey ? effectiveAuthMethod : authMethod;
  const lastSeenKey = quotaLastSeenKey(binary, cacheMethod, fp);
  const cacheKey = quotaFetchKey(binary, cacheMethod, tryJson ? "json" : "tsv", fp);
  const runUsage = options?.usageRunner ?? ((args: readonly string[]) => runAgyUsage(binary, args, options?.cwd, env, timeoutMs, options?.apiKey));

  const cached = cacheEnabled && cacheTtlMs > 0 ? agyQuotaCache.get(cacheKey) : undefined;
  if (cached) { if (cached.expiresAtMs > nowMs()) return cached.snapshot; agyQuotaCache.delete(cacheKey); }
  const failed = cacheEnabled ? agyQuotaFailureCache.get(cacheKey) : undefined;
  if (failed) { if (failed.expiresAtMs > nowMs()) throw new Error(failed.message); agyQuotaFailureCache.delete(cacheKey); }
  const inFlight = cacheEnabled ? agyQuotaInFlight.get(cacheKey) : undefined;
  if (inFlight) return inFlight;

  const pending = (async (): Promise<AgyQuotaSnapshot> => {
    try {
      let buckets: AgyQuotaBucket[];
      if (tryJson) {
        try { const out = await runUsage(["usage", "--json"]); buckets = parseAgyUsageJson(out) ?? parseAgyUsageTsv(out); }
        catch (err) { if (!shouldFallbackToPlainAgyUsage(err)) throw err; buckets = parseAgyUsageTsv(await runUsage(["usage"])); }
      } else buckets = parseAgyUsageTsv(await runUsage(["usage"]));
      const snapshot: AgyQuotaSnapshot = { buckets }, now = nowMs();
      if (cacheEnabled && cacheGeneration === agyQuotaCacheGeneration) {
        agyQuotaLastSeen.set(lastSeenKey, { fetchedAtMs: now, snapshot });
        agyQuotaFailureCache.delete(cacheKey);
      }
      if (cacheEnabled && cacheGeneration === agyQuotaCacheGeneration && cacheTtlMs > 0) agyQuotaCache.set(cacheKey, { expiresAtMs: now + cacheTtlMs, snapshot });
      return snapshot;
    } catch (err) {
      if (cacheEnabled && cacheGeneration === agyQuotaCacheGeneration && !(err instanceof AgyNotFoundError) && failureTtlMs > 0) agyQuotaFailureCache.set(cacheKey, { expiresAtMs: nowMs() + failureTtlMs, message: err instanceof Error ? err.message : String(err) });
      throw err;
    }
  })();

  if (!cacheEnabled) return pending;
  agyQuotaInFlight.set(cacheKey, pending);
  try { return await pending; } finally { if (agyQuotaInFlight.get(cacheKey) === pending) agyQuotaInFlight.delete(cacheKey); }
}
