import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";

/**
 * Formal Windows OpenCode client for the CORE service IPC contract
 * (`core.ipc/v1.0`, launched via `python -m core_service`).
 *
 * Replaces the provisional `scripts/core-ipc-bridge.py` shim used against
 * CORE `aa6069f`. Zero CORE business logic is duplicated here.
 *
 * Security invariants:
 * - Strict `core.ipc/v1.0` protocol version handshake.
 * - Bounded frame size (1 MiB, matching CORE DEFAULT_MAX_REQUEST_BYTES),
 *   per-request timeout, and AbortSignal cancellation.
 * - Fail-closed on disconnect, malformed JSON, or version mismatch.
 * - Router responses never grant execution authority (`authorizesExecution: false`).
 * - Cross-machine Tailscale/network connections MUST terminate at an
 *   authenticated proxy and supply per-request bearer/authToken credentials.
 */

export const CORE_IPC_PROTOCOL_VERSION = "core.ipc/v1.0" as const;
export const CORE_IPC_MAX_FRAME_BYTES = 1024 * 1024;
export const DEFAULT_CORE_IPC_TIMEOUT_MS = 10_000;

export type CoreServiceMode = "restricted" | "development" | "staging" | "production";

export interface CoreIpcRequest {
  readonly protocolVersion: string;
  readonly requestId: string;
  readonly taskId?: string | null;
  readonly clientId: string;
  readonly operation: string;
  readonly payload: Record<string, unknown>;
  readonly deadline?: string | null;
  readonly idempotencyKey?: string | null;
  readonly authToken?: string | null;
  readonly cancelled?: boolean;
}

export interface CoreIpcErrorPayload {
  readonly code: string;
  readonly message: string;
  readonly retryable: boolean;
  readonly details: Record<string, unknown>;
}

export interface CoreIpcResponse<T = Record<string, unknown>> {
  readonly protocolVersion: string;
  readonly serverVersion: string;
  readonly requestId: string;
  readonly taskId: string | null;
  readonly operation: string;
  readonly ok: boolean;
  readonly result: T | null;
  readonly error: CoreIpcErrorPayload | null;
  readonly compatibility: Record<string, unknown>;
  readonly respondedAt: string;
  readonly deduplicated: boolean;
}

export interface CoreHandshakeResult {
  readonly accepted: boolean;
  readonly clientId: string;
  readonly protocolVersion: string;
  readonly minCompatibleProtocolVersion: string;
  readonly serverVersion: string;
  readonly mode: string;
  readonly capabilities: readonly string[];
  readonly authorizesExecution: false;
}

export interface CoreIpcClientOptions {
  readonly pythonExecutable: string;
  readonly coreRoot: string;
  readonly clientId?: string;
  readonly mode?: CoreServiceMode;
  readonly dbPath?: string;
  readonly authToken?: string;
  readonly timeoutMs?: number;
}

export class CoreIpcError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly retryable = false,
  ) {
    super(message);
    this.name = "CoreIpcError";
  }
}

interface PendingRequest {
  readonly resolve: (value: CoreIpcResponse<unknown>) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

/**
 * Authenticated loopback HTTP helper matching CORE `clients/ts/coreIpcClient.ts`.
 */
export async function callCoreHttp<T = Record<string, unknown>>(
  endpointUrl: string,
  req: Omit<CoreIpcRequest, "protocolVersion">,
  options?: { readonly bearerToken?: string; readonly timeoutMs?: number },
): Promise<CoreIpcResponse<T>> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options?.timeoutMs ?? DEFAULT_CORE_IPC_TIMEOUT_MS);
  try {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (options?.bearerToken) {
      headers.Authorization = `Bearer ${options.bearerToken}`;
    }
    const resp = await fetch(endpointUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({ protocolVersion: CORE_IPC_PROTOCOL_VERSION, ...req }),
      signal: controller.signal,
    });
    return (await resp.json()) as CoreIpcResponse<T>;
  } finally {
    clearTimeout(timeout);
  }
}

export class CoreIpcClient {
  private proc?: ChildProcessWithoutNullStreams;
  private buffer = "";
  private readonly pending = new Map<string, PendingRequest>();
  private handshakeResult?: CoreHandshakeResult;
  private readonly pythonExecutable: string;
  private readonly coreRoot: string;
  private readonly clientId: string;
  private readonly mode: CoreServiceMode;
  private readonly dbPath: string;
  private readonly authToken?: string;
  private readonly timeoutMs: number;
  private closed = false;

  constructor(options: CoreIpcClientOptions) {
    if (!options.pythonExecutable || !options.pythonExecutable.trim()) {
      throw new CoreIpcError("INVALID_CONFIG", "pythonExecutable is required");
    }
    if (!options.coreRoot || !path.isAbsolute(options.coreRoot)) {
      throw new CoreIpcError("INVALID_CONFIG", "coreRoot must be an absolute path");
    }
    this.pythonExecutable = options.pythonExecutable.trim();
    this.coreRoot = path.resolve(options.coreRoot);
    this.clientId = options.clientId?.trim() || "windows_opencode";
    this.mode = options.mode ?? "restricted";
    this.dbPath = options.dbPath ?? ":memory:";
    this.authToken = options.authToken;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_CORE_IPC_TIMEOUT_MS;
  }

  get isConnected(): boolean {
    return Boolean(this.proc && !this.proc.killed && !this.closed && this.handshakeResult);
  }

  get handshakeInfo(): CoreHandshakeResult | undefined {
    return this.handshakeResult;
  }

  async connect(): Promise<CoreHandshakeResult> {
    if (this.isConnected && this.handshakeResult) return this.handshakeResult;
    if (!existsSync(path.join(this.coreRoot, "core_service"))) {
      throw new CoreIpcError("CORE_ROOT_INVALID", `core_service not found under ${this.coreRoot}`);
    }
    this.closed = false;
    this.buffer = "";
    const args = [
      "-m",
      "core_service",
      "--mode",
      this.mode,
      "--transport",
      "stdio",
      "--db-path",
      this.dbPath,
    ];
    const child = spawn(this.pythonExecutable, args, {
      cwd: this.coreRoot,
      env: {
        ...process.env,
        PYTHONPATH: this.coreRoot,
        PYTHONDONTWRITEBYTECODE: "1",
        PYTHONUTF8: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.proc = child;

    child.stdout.on("data", (chunk: Buffer) => {
      if (this.proc !== child) return;
      this.handleStdout(chunk);
    });
    child.on("close", (code) => {
      if (this.proc !== child) return;
      const err = new CoreIpcError("DISCONNECTED", `CORE service exited with code ${code ?? "null"}`);
      this.handshakeResult = undefined;
      this.proc = undefined;
      this.failAllPending(err);
    });
    child.on("error", (err) => {
      if (this.proc !== child) return;
      this.handshakeResult = undefined;
      this.proc = undefined;
      this.failAllPending(new CoreIpcError("SPAWN_ERROR", err.message));
    });

    const resp = await this.sendEnvelope<CoreHandshakeResult>("system.handshake", {});
    if (
      !resp.ok ||
      !resp.result ||
      resp.result.accepted !== true ||
      resp.result.protocolVersion !== CORE_IPC_PROTOCOL_VERSION ||
      resp.result.authorizesExecution !== false
    ) {
      await this.close();
      throw new CoreIpcError(
        resp.error?.code ?? "PROTOCOL_INCOMPATIBLE",
        resp.error?.message ?? "CORE handshake failed version/safety validation",
      );
    }
    this.handshakeResult = Object.freeze(resp.result);
    return this.handshakeResult;
  }

  async call<T = Record<string, unknown>>(
    operation: string,
    payload: Record<string, unknown> = {},
    options?: {
      readonly taskId?: string | null;
      readonly idempotencyKey?: string | null;
      readonly deadline?: string | null;
      readonly abortSignal?: AbortSignal;
    },
  ): Promise<T> {
    if (!this.isConnected) {
      throw new CoreIpcError("NOT_CONNECTED", "CORE IPC client is not connected");
    }
    const resp = await this.sendEnvelope<T>(operation, payload, options);
    if (!resp.ok) {
      throw new CoreIpcError(
        resp.error?.code ?? "REMOTE_ERROR",
        resp.error?.message ?? "CORE service returned error",
        Boolean(resp.error?.retryable),
      );
    }
    return (resp.result ?? {}) as T;
  }

  async sendEnvelope<T = Record<string, unknown>>(
    operation: string,
    payload: Record<string, unknown> = {},
    options?: {
      readonly taskId?: string | null;
      readonly idempotencyKey?: string | null;
      readonly deadline?: string | null;
      readonly cancelled?: boolean;
      readonly abortSignal?: AbortSignal;
      readonly protocolVersionOverride?: string;
    },
  ): Promise<CoreIpcResponse<T>> {
    const proc = this.proc;
    if (!proc || proc.killed) {
      throw new CoreIpcError("NOT_CONNECTED", "CORE service process is not running");
    }
    if (options?.abortSignal?.aborted) {
      throw new CoreIpcError("CANCELLED", "CORE IPC request cancelled before send");
    }
    const requestId = randomUUID();
    const envObj: CoreIpcRequest = {
      protocolVersion: options?.protocolVersionOverride ?? CORE_IPC_PROTOCOL_VERSION,
      requestId,
      taskId: options?.taskId ?? null,
      clientId: this.clientId,
      operation,
      payload,
      ...(options?.deadline !== undefined ? { deadline: options.deadline } : {}),
      ...(options?.idempotencyKey !== undefined ? { idempotencyKey: options.idempotencyKey } : {}),
      ...(this.authToken ? { authToken: this.authToken } : {}),
      ...(options?.cancelled ? { cancelled: true } : {}),
    };
    const encoded = Buffer.from(`${JSON.stringify(envObj)}\n`, "utf8");
    if (encoded.length > CORE_IPC_MAX_FRAME_BYTES) {
      throw new CoreIpcError("PAYLOAD_TOO_LARGE", "CORE IPC request exceeded 1 MiB limit");
    }

    return new Promise((resolve, reject) => {
      const cleanupAbort = () => options?.abortSignal?.removeEventListener("abort", onAbort);
      const timer = setTimeout(() => {
        this.pending.delete(requestId);
        cleanupAbort();
        reject(new CoreIpcError("TIMEOUT", `CORE IPC call timed out: ${operation}`, true));
      }, this.timeoutMs);

      const onAbort = () => {
        this.pending.delete(requestId);
        clearTimeout(timer);
        reject(new CoreIpcError("CANCELLED", `CORE IPC call cancelled: ${operation}`));
      };

      if (options?.abortSignal) {
        options.abortSignal.addEventListener("abort", onAbort, { once: true });
      }

      this.pending.set(requestId, {
        resolve: (value) => {
          clearTimeout(timer);
          cleanupAbort();
          resolve(value as CoreIpcResponse<T>);
        },
        reject: (err) => {
          clearTimeout(timer);
          cleanupAbort();
          reject(err);
        },
        timer,
      });

      proc.stdin.write(encoded, (err) => {
        if (err) {
          const p = this.pending.get(requestId);
          if (p) {
            this.pending.delete(requestId);
            p.reject(new CoreIpcError("WRITE_FAILED", err.message));
          }
        }
      });
    });
  }

  private handleStdout(chunk: Buffer): void {
    this.buffer += chunk.toString("utf8");
    while (true) {
      const idx = this.buffer.indexOf("\n");
      if (idx === -1) break;
      const line = this.buffer.slice(0, idx).trim();
      this.buffer = this.buffer.slice(idx + 1);
      if (!line) continue;
      let parsed: CoreIpcResponse<unknown>;
      try {
        parsed = JSON.parse(line) as CoreIpcResponse<unknown>;
      } catch {
        this.failAllPending(new CoreIpcError("MALFORMED_RESPONSE", "Invalid JSON from CORE service"));
        return;
      }
      const id = typeof parsed.requestId === "string" ? parsed.requestId : undefined;
      if (!id) continue;
      const entry = this.pending.get(id);
      if (!entry) continue;
      this.pending.delete(id);
      if (parsed.protocolVersion !== CORE_IPC_PROTOCOL_VERSION) {
        entry.reject(new CoreIpcError("PROTOCOL_INCOMPATIBLE", "Response protocolVersion mismatch"));
        continue;
      }
      entry.resolve(parsed);
    }
  }

  private failAllPending(err: Error): void {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.pending.clear();
  }

  async close(): Promise<void> {
    this.closed = true;
    this.handshakeResult = undefined;
    const proc = this.proc;
    this.proc = undefined;
    this.failAllPending(new CoreIpcError("CLOSED", "CORE IPC client closed"));
    if (proc && !proc.killed) {
      const exited = new Promise<void>((resolve) => {
        const t = setTimeout(resolve, 2_000);
        proc.once("close", () => {
          clearTimeout(t);
          resolve();
        });
      });
      try {
        proc.stdin.end();
      } catch {
        // ignore
      }
      try {
        proc.kill();
      } catch {
        // ignore
      }
      await exited;
    }
  }
}
