import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";

/**
 * Formal versioned stdio IPC client connecting Windows OpenCode to CORE
 * (`scripts/core-ipc-bridge.py` importing CORE's real `core_router`,
 * `core_memory`, `core_delegation`, and `core_incident` packages).
 *
 * Security invariants:
 * - Strict protocol version handshake (`core.ipc.v1`).
 * - Bounded frame size (`128 KiB`), per-request timeout, AbortSignal cancel.
 * - Fail-closed on disconnect, malformed response, or version mismatch.
 * - Never returns fake Router decisions when CORE is disconnected.
 */

export const CORE_IPC_PROTOCOL_VERSION = "core.ipc.v1" as const;
export const CORE_IPC_MAX_FRAME_BYTES = 128 * 1024;
export const DEFAULT_CORE_IPC_TIMEOUT_MS = 10_000;

export interface CoreIpcClientOptions {
  readonly pythonExecutable: string;
  readonly coreRoot: string;
  readonly bridgeScriptPath?: string;
  readonly clientId?: string;
  readonly timeoutMs?: number;
}

export interface CoreHandshakeResult {
  readonly protocolVersion: typeof CORE_IPC_PROTOCOL_VERSION;
  readonly routerSchemaVersion: string;
  readonly routerEngineVersion: string;
  readonly clientId: string;
  readonly serverId: string;
  readonly authorizesExecution: false;
  readonly capabilities: {
    readonly router: boolean;
    readonly memory: boolean;
    readonly delegation: boolean;
    readonly incident: boolean;
  };
}

export class CoreIpcError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "CoreIpcError";
  }
}

interface PendingRequest {
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

export class CoreIpcClient {
  private proc?: ChildProcessWithoutNullStreams;
  private buffer = "";
  private readonly pending = new Map<string, PendingRequest>();
  private handshakeResult?: CoreHandshakeResult;
  private readonly pythonExecutable: string;
  private readonly coreRoot: string;
  private readonly bridgeScriptPath: string;
  private readonly clientId: string;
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
    this.bridgeScriptPath = path.resolve(
      options.bridgeScriptPath ?? path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..", "scripts", "core-ipc-bridge.py"),
    );
    this.clientId = options.clientId?.trim() || "windows_opencode";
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
    if (!existsSync(this.bridgeScriptPath)) {
      throw new CoreIpcError("BRIDGE_MISSING", `CORE IPC bridge script not found: ${this.bridgeScriptPath}`);
    }
    if (!existsSync(path.join(this.coreRoot, "core_router"))) {
      throw new CoreIpcError("CORE_ROOT_INVALID", `core_router not found under ${this.coreRoot}`);
    }
    this.closed = false;
    this.buffer = "";
    const child = spawn(
      this.pythonExecutable,
      [this.bridgeScriptPath, "--core-root", this.coreRoot],
      {
        cwd: this.coreRoot,
        env: {
          ...process.env,
          PYTHONDONTWRITEBYTECODE: "1",
          PYTHONUTF8: "1",
        },
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      },
    );
    this.proc = child;

    child.stdout.on("data", (chunk: Buffer) => {
      if (this.proc !== child) return;
      this.handleStdout(chunk);
    });
    child.on("close", (code) => {
      if (this.proc !== child) return;
      const err = new CoreIpcError("DISCONNECTED", `CORE IPC process exited with code ${code ?? "null"}`);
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

    const hs = (await this.callRaw("handshake", { clientId: this.clientId })) as CoreHandshakeResult;
    if (
      !hs ||
      hs.protocolVersion !== CORE_IPC_PROTOCOL_VERSION ||
      hs.authorizesExecution !== false
    ) {
      await this.close();
      throw new CoreIpcError("VERSION_MISMATCH", "CORE handshake failed version/safety validation");
    }
    this.handshakeResult = Object.freeze(hs);
    return this.handshakeResult;
  }

  async call<T = unknown>(
    method: string,
    params: Record<string, unknown> = {},
    abortSignal?: AbortSignal,
  ): Promise<T> {
    if (!this.isConnected) {
      throw new CoreIpcError("NOT_CONNECTED", "CORE IPC client is not connected");
    }
    return (await this.callRaw(method, params, abortSignal)) as T;
  }

  async callRaw(
    method: string,
    params: Record<string, unknown> = {},
    abortSignal?: AbortSignal,
    protocolVersionOverride?: string,
  ): Promise<unknown> {
    const proc = this.proc;
    if (!proc || proc.killed) {
      throw new CoreIpcError("NOT_CONNECTED", "CORE IPC process is not running");
    }
    if (abortSignal?.aborted) {
      throw new CoreIpcError("CANCELLED", "CORE IPC request cancelled before send");
    }
    const id = randomUUID();
    const line = JSON.stringify({
      protocolVersion: protocolVersionOverride ?? CORE_IPC_PROTOCOL_VERSION,
      id,
      method,
      params,
    });
    const encoded = Buffer.from(`${line}\n`, "utf8");
    if (encoded.length > CORE_IPC_MAX_FRAME_BYTES) {
      throw new CoreIpcError("FRAME_TOO_LARGE", "CORE IPC request exceeded max frame size");
    }

    return new Promise((resolve, reject) => {
      const cleanupAbort = () => abortSignal?.removeEventListener("abort", onAbort);
      const timer = setTimeout(() => {
        this.pending.delete(id);
        cleanupAbort();
        reject(new CoreIpcError("TIMEOUT", `CORE IPC call timed out: ${method}`));
      }, this.timeoutMs);

      const onAbort = () => {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(new CoreIpcError("CANCELLED", `CORE IPC call cancelled: ${method}`));
      };

      if (abortSignal) abortSignal.addEventListener("abort", onAbort, { once: true });

      this.pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          cleanupAbort();
          resolve(value);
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
          const p = this.pending.get(id);
          if (p) {
            this.pending.delete(id);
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
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(line) as Record<string, unknown>;
      } catch {
        this.failAllPending(new CoreIpcError("MALFORMED_RESPONSE", "Invalid JSON from CORE IPC"));
        return;
      }
      const id = typeof parsed.id === "string" ? parsed.id : undefined;
      if (!id) continue;
      const entry = this.pending.get(id);
      if (!entry) continue;
      this.pending.delete(id);
      if (parsed.protocolVersion !== CORE_IPC_PROTOCOL_VERSION) {
        entry.reject(new CoreIpcError("VERSION_MISMATCH", "Response protocolVersion mismatch"));
        continue;
      }
      if (parsed.ok === true) {
        entry.resolve(parsed.result);
      } else {
        const errObj = (parsed.error && typeof parsed.error === "object")
          ? (parsed.error as Record<string, unknown>)
          : {};
        entry.reject(
          new CoreIpcError(
            String(errObj.code ?? "REMOTE_ERROR"),
            String(errObj.message ?? "CORE IPC returned error"),
          ),
        );
      }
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
    }
  }
}
