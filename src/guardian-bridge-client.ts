import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";
import {
  GUARDIAN_CONTRACT_SCHEMA_VERSION,
  type GuardianCoreAdapterPort,
  type GuardianProductOperationSnapshot,
  type GuardianReviewRequest,
} from "./guardian-binding.js";

/**
 * Isolated subprocess client for the published CORE Guardian v0.1.0 adapter
 * (`core_guardian.bridge`).
 *
 * This module is intentionally NOT imported by `src/index.ts` or
 * `src/session-bridge.ts` until formal activation is approved by the owner.
 * It never retries requests, never executes reviewed operations, and always
 * treats bridge output as advisory-only (`authorizesExecution: false`).
 */

export const GUARDIAN_CAPABILITIES_SCHEMA_VERSION =
  "core.guardian.adapter.capabilities.v1" as const;

const DIGEST_DOMAIN = Buffer.from("CORE.GUARDIAN.REVIEW.REQUEST.V1\0", "utf8");
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 128 * 1024;
const MAX_REQUEST_BYTES = 128 * 1024;

export interface GuardianCapabilities {
  readonly schemaVersion: typeof GUARDIAN_CAPABILITIES_SCHEMA_VERSION;
  readonly adapterVersion: string;
  readonly contractVersion: typeof GUARDIAN_CONTRACT_SCHEMA_VERSION;
  readonly pythonVersion: string;
  readonly pythonMin: string;
  readonly pythonMax: string;
  readonly platform: "darwin" | "win32" | "unsupported";
  readonly supportedPlatforms: readonly string[];
  readonly guardianFeature: string;
  readonly reviewMethod: string;
  readonly codexCliAvailable: boolean;
  readonly authorizesExecution: false;
}

export interface GuardianBridgeClientOptions {
  /** Absolute path to the verified CORE Guardian adapter root (contains `core_guardian/`). */
  readonly adapterRoot: string;
  /** Optional Python 3.11-3.15 executable path. */
  readonly pythonExecutable: string;
  /** Optional absolute path to bundled `codex.exe` (prepended to child PATH only). */
  readonly codexExecutable?: string;
  /** Optional bridge module name; defaults to `"core_guardian.bridge"`. */
  readonly moduleName?: string;
  /** Per-call timeout in milliseconds; defaults to 10,000 ms. */
  readonly timeoutMs?: number;
  /** Optional cancellation signal for an in-flight review call. */
  readonly abortSignal?: AbortSignal;
}

/**
 * Safely discover the latest installed Windows `OpenAI.Codex` Appx bundled
 * `codex.exe` without mutating global PATH or copying binaries.
 * Returns `undefined` on non-Windows platforms or if not found.
 */
export function discoverBundledCodexExecutable(): string | undefined {
  if (process.platform !== "win32") return undefined;
  try {
    const out = execFileSync(
      "pwsh",
      [
        "-NoProfile",
        "-Command",
        "Get-AppxPackage OpenAI.Codex -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1 -ExpandProperty InstallLocation",
      ],
      { encoding: "utf8", windowsHide: true, timeout: 5_000, stdio: ["ignore", "pipe", "ignore"] },
    ).trim();
    if (!out) return undefined;
    const candidate = path.join(out, "app", "resources", "codex.exe");
    return existsSync(candidate) ? path.resolve(candidate) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Compute the exact length-prefixed SHA-256 request digest defined by CORE
 * `core_guardian.contracts.GuardianReviewRequest`.
 */
export function computeGuardianRequestDigest(input: {
  readonly schemaVersion: typeof GUARDIAN_CONTRACT_SCHEMA_VERSION;
  readonly requestId: string;
  readonly threadId: string;
  readonly callId: string;
  readonly toolName: string;
  readonly toolCallType: "function_call" | "custom_tool_call";
  readonly toolInput: string;
  readonly targetRef: string;
  readonly targetRevision: string;
  readonly policyVersion: string;
  readonly contextDigest: string;
}): string {
  const hash = createHash("sha256");
  hash.update(DIGEST_DOMAIN);
  const parts = [
    input.schemaVersion,
    input.requestId,
    input.threadId,
    input.callId,
    input.toolName,
    input.toolCallType,
    input.toolInput,
    input.targetRef,
    input.targetRevision,
    input.policyVersion,
    input.contextDigest,
  ];
  for (const part of parts) {
    const encoded = Buffer.from(part, "utf8");
    const len = Buffer.allocUnsafe(4);
    len.writeUInt32BE(encoded.length, 0);
    hash.update(len);
    hash.update(encoded);
  }
  return hash.digest("hex");
}

function validateAdapterOptions(options: GuardianBridgeClientOptions): {
  adapterRoot: string;
  pythonExecutable: string;
  codexExecutable?: string;
  moduleName: string;
  timeoutMs: number;
} {
  if (!options || typeof options.adapterRoot !== "string" || !path.isAbsolute(options.adapterRoot)) {
    throw new Error("Guardian adapterRoot must be an absolute path");
  }
  const adapterRoot = path.resolve(options.adapterRoot);
  if (!existsSync(path.join(adapterRoot, "core_guardian"))) {
    throw new Error("Guardian adapterRoot does not contain core_guardian/");
  }
  if (typeof options.pythonExecutable !== "string" || !options.pythonExecutable.trim()) {
    throw new Error("Guardian pythonExecutable is required");
  }
  let codexExecutable: string | undefined;
  if (options.codexExecutable !== undefined) {
    if (typeof options.codexExecutable !== "string" || !path.isAbsolute(options.codexExecutable)) {
      throw new Error("Guardian codexExecutable must be an absolute path");
    }
    codexExecutable = path.resolve(options.codexExecutable);
    if (!existsSync(codexExecutable)) {
      throw new Error("Guardian codexExecutable does not exist");
    }
  }
  const moduleName = options.moduleName ?? "core_guardian.bridge";
  if (!/^[A-Za-z_][A-Za-z0-9_.]*$/u.test(moduleName)) {
    throw new Error("Guardian moduleName is invalid");
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) {
    throw new Error("Guardian timeoutMs must be an integer between 100 and 120000");
  }
  return { adapterRoot, pythonExecutable: options.pythonExecutable.trim(), codexExecutable, moduleName, timeoutMs };
}

function buildBridgeEnv(adapterRoot: string, codexExecutable?: string): NodeJS.ProcessEnv {
  const existingPythonPath = process.env.PYTHONPATH;
  const pythonPath = existingPythonPath
    ? `${adapterRoot}${path.delimiter}${existingPythonPath}`
    : adapterRoot;
  const existingPath = process.env.PATH ?? "";
  const childPath = codexExecutable
    ? `${path.dirname(codexExecutable)}${existingPath ? `${path.delimiter}${existingPath}` : ""}`
    : existingPath;
  return {
    ...process.env,
    PATH: childPath,
    PYTHONPATH: pythonPath,
    PYTHONDONTWRITEBYTECODE: "1",
    PYTHONUTF8: "1",
  };
}

function parseCapabilities(raw: string): GuardianCapabilities {
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Guardian capabilities payload is not an object");
  }
  const rec = parsed as Record<string, unknown>;
  if (rec.schemaVersion !== GUARDIAN_CAPABILITIES_SCHEMA_VERSION) {
    throw new Error("Guardian capabilities schemaVersion mismatch");
  }
  if (rec.contractVersion !== GUARDIAN_CONTRACT_SCHEMA_VERSION) {
    throw new Error("Guardian capabilities contractVersion mismatch");
  }
  if (rec.authorizesExecution !== false) {
    throw new Error("Guardian capabilities must declare authorizesExecution=false");
  }
  if (
    typeof rec.adapterVersion !== "string" ||
    typeof rec.pythonVersion !== "string" ||
    typeof rec.pythonMin !== "string" ||
    typeof rec.pythonMax !== "string" ||
    (rec.platform !== "darwin" && rec.platform !== "win32" && rec.platform !== "unsupported") ||
    !Array.isArray(rec.supportedPlatforms) ||
    typeof rec.guardianFeature !== "string" ||
    typeof rec.reviewMethod !== "string" ||
    typeof rec.codexCliAvailable !== "boolean"
  ) {
    throw new Error("Guardian capabilities fields are invalid");
  }
  return Object.freeze({
    schemaVersion: GUARDIAN_CAPABILITIES_SCHEMA_VERSION,
    adapterVersion: rec.adapterVersion,
    contractVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
    pythonVersion: rec.pythonVersion,
    pythonMin: rec.pythonMin,
    pythonMax: rec.pythonMax,
    platform: rec.platform,
    supportedPlatforms: Object.freeze([...rec.supportedPlatforms.map(String)]),
    guardianFeature: rec.guardianFeature,
    reviewMethod: rec.reviewMethod,
    codexCliAvailable: rec.codexCliAvailable,
    authorizesExecution: false,
  });
}

function runBridgeOnce(
  cfg: ReturnType<typeof validateAdapterOptions>,
  args: string[],
  stdinLine?: string,
  abortSignal?: AbortSignal,
): Promise<string> {
  return new Promise((resolve, reject) => {
    if (abortSignal?.aborted) {
      reject(new Error("Guardian bridge call aborted before launch"));
      return;
    }
    const child = spawn(cfg.pythonExecutable, args, {
      cwd: cfg.adapterRoot,
      env: buildBridgeEnv(cfg.adapterRoot, cfg.codexExecutable),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    let settled = false;
    let stdoutBytes = 0;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const finish = (err: Error | null, value?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (abortSignal) abortSignal.removeEventListener("abort", onAbort);
      try {
        if (!child.stdin.destroyed) child.stdin.end();
      } catch {
        // ignore close errors
      }
      if (err) {
        try {
          child.kill();
        } catch {
          // ignore kill errors
        }
        reject(err);
      } else {
        resolve(value ?? "");
      }
    };

    const onAbort = () => {
      try {
        if (!child.stdin.destroyed && stdinLine !== undefined) {
          child.stdin.write('{"type":"cancel"}\n');
        }
      } catch {
        // ignore
      }
      finish(new Error("Guardian bridge call cancelled"));
    };

    const timer = setTimeout(() => {
      finish(new Error("Guardian bridge call timed out"));
    }, cfg.timeoutMs);

    if (abortSignal) {
      abortSignal.addEventListener("abort", onAbort, { once: true });
    }

    child.on("error", (err) => finish(err instanceof Error ? err : new Error(String(err))));

    child.stdout.on("data", (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > MAX_RESPONSE_BYTES) {
        finish(new Error("Guardian bridge response exceeded size limit"));
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrChunks.length < 16) stderrChunks.push(chunk);
    });

    child.on("close", (code) => {
      if (settled) return;
      if (code !== 0) {
        const stderr = Buffer.concat(stderrChunks).toString("utf8").trim().slice(0, 240);
        finish(new Error(`Guardian bridge exited with code ${code}${stderr ? `: ${stderr}` : ""}`));
        return;
      }
      finish(null, Buffer.concat(stdoutChunks).toString("utf8").trim());
    });

    if (stdinLine !== undefined) {
      const encoded = Buffer.from(`${stdinLine}\n`, "utf8");
      if (encoded.length > MAX_REQUEST_BYTES) {
        finish(new Error("Guardian bridge request exceeded size limit"));
        return;
      }
      child.stdin.write(encoded, (err) => {
        if (err && !settled) finish(err);
      });
      // Keep stdin open while waiting so abortSignal can send a cancel frame;
      // close it as soon as the first newline-delimited response arrives.
      child.stdout.once("data", () => {
        try {
          if (!child.stdin.destroyed) child.stdin.end();
        } catch {
          // ignore
        }
      });
    } else {
      child.stdin.end();
    }
  });
}

/**
 * Probe the verified local CORE Guardian adapter capabilities without invoking
 * Codex or issuing any review request.
 */
export async function probeGuardianCapabilities(
  options: GuardianBridgeClientOptions,
): Promise<GuardianCapabilities> {
  const cfg = validateAdapterOptions(options);
  const out = await runBridgeOnce(cfg, ["-m", cfg.moduleName, "--capabilities"], undefined, options.abortSignal);
  return parseCapabilities(out);
}

/**
 * Create a `GuardianCoreAdapterPort` backed by the one-shot CORE Python bridge.
 * Intended for isolated development/acceptance tests until formal activation.
 */
export function createCoreGuardianSubprocessPort(
  options: GuardianBridgeClientOptions,
): GuardianCoreAdapterPort {
  const cfg = validateAdapterOptions(options);

  return {
    createRequest(snapshot: GuardianProductOperationSnapshot): GuardianReviewRequest {
      const requestId = randomUUID();
      const toolCallType = snapshot.toolCall.type;
      const toolInput =
        snapshot.toolCall.type === "function_call"
          ? snapshot.toolCall.arguments
          : snapshot.toolCall.input;
      const digest = computeGuardianRequestDigest({
        schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
        requestId,
        threadId: snapshot.guardianThreadId,
        callId: snapshot.toolCall.call_id,
        toolName: snapshot.toolCall.name,
        toolCallType,
        toolInput,
        targetRef: snapshot.targetRef,
        targetRevision: snapshot.targetRevision,
        policyVersion: snapshot.policyVersion,
        contextDigest: snapshot.contextDigest,
      });
      return Object.freeze({
        schemaVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
        requestId,
        threadId: snapshot.guardianThreadId,
        callId: snapshot.toolCall.call_id,
        toolCall: snapshot.toolCall,
        targetRef: snapshot.targetRef,
        targetRevision: snapshot.targetRevision,
        policyVersion: snapshot.policyVersion,
        contextDigest: snapshot.contextDigest,
        digest,
      });
    },

    async review(request: GuardianReviewRequest): Promise<unknown> {
      const payload = JSON.stringify(request);
      const out = await runBridgeOnce(cfg, ["-m", cfg.moduleName], payload, options.abortSignal);
      return JSON.parse(out) as unknown;
    },
  };
}
