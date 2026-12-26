import { execFileSync, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { CoreHttpClient, CoreIpcClient } from "./core-ipc-client.js";
import { CoreIpcError } from "./core-ipc-client.js";

/**
 * Windows OpenCode formal development worker for CORE Delegation IPC v1.2
 * (`naruru-1225/CORE` commit `0e12690ec9d55ea9e7cacd8c2767665c911670f0`).
 *
 * Security & operational invariants:
 * - Reuses existing `CoreHttpClient` / `CoreIpcClient` (`core.ipc/v1.0` + Bearer auth).
 * - Enforces Windows host binding (`host === "windows"`); never spoofs `"mac"` or `"any"`.
 * - Enforces Mofuta/CORE feature creation Luna-only constraint regardless of the
 *   implementing/authoring model.
 * - Rejects HOLD models (Helium, Claude, Dots, Qwen) unless explicitly approved.
 * - Isolates every development task in a dedicated git worktree (protects dirty trees).
 * - Produces structured `TestEvidence` with exact `log_sha256`, `commit_sha`, `changed_files`,
 *   and cross-machine verifiable `content_ref` (never assumes Mac CORE can read Windows paths).
 * - Persists active lease state and offline outbox atomically for safe restart recovery,
 *   deduplication, and idempotent replay on reconnect.
 */

export const DEV_WORKER_CONTRACT_VERSION = "core.delegation.v1.2" as const;
export const DEFAULT_HEARTBEAT_TTL_SECONDS = 300;
export const DEFAULT_LEASE_EXTEND_SECONDS = 600;
export const DEFAULT_WINDOWS_CAPABILITIES = [
  "git",
  "unittest",
  "node",
  "bun",
  "powershell",
] as const;

export type WorkerHost = "windows" | "mac" | "any";
export type WorkerHarness = "opencode" | "openclaw" | "mofuta_local" | "any";

export interface DevWorkerTransport {
  readonly isConnected: boolean;
  readonly clientId: string;
  readonly handshakeInfo?: { readonly capabilities: readonly string[] };
  connect(): Promise<unknown>;
  call<T = Record<string, unknown>>(
    operation: string,
    payload?: Record<string, unknown>,
    options?: {
      readonly taskId?: string | null;
      readonly idempotencyKey?: string | null;
      readonly deadline?: string | null;
    },
  ): Promise<T>;
}

export interface DevWorkerConfig {
  readonly workerId: string;
  readonly host?: "windows";
  readonly harness?: "opencode";
  readonly recipient?: string;
  readonly capabilities?: readonly string[];
  readonly heartbeatTtlSeconds?: number;
  readonly stateFilePath?: string;
  /**
   * Include local Windows `repo_path` in `test_evidence`.
   * MUST remain `false` when talking to remote Mac CORE (Mac cannot read Windows paths);
   * may be set `true` only for same-host isolated CORE verification.
   */
  readonly includeLocalRepoPath?: boolean;
  /** Optional GitHub repository slug (e.g. `naruru-1225/opencode-agy-client`) for cross-machine `content_ref`. */
  readonly githubRepoSlug?: string;
  readonly nowFn?: () => number;
}

export interface HeartbeatResponse {
  readonly ok: boolean;
  readonly host: string;
  readonly harness: string;
  readonly online: boolean;
  readonly authenticated_client_id: string;
  readonly last_heartbeat: string | null;
  readonly ttl_seconds: number;
}

export interface DelegationLease {
  readonly lease_token: string;
  readonly task_id: string;
  readonly worker_id: string;
  readonly host: string;
  readonly harness: string;
  readonly reservation_id?: string | null;
  readonly worktree_branch?: string | null;
  readonly claimed_at: string;
  readonly expires_at: string;
}

export interface DelegationTaskRecord {
  readonly task_id: string;
  readonly status: string;
  readonly task_kind?: string | null;
  readonly origin?: string | null;
  readonly target_host?: string | null;
  readonly harness?: string | null;
  readonly required_capabilities?: readonly string[] | null;
  readonly selected_model?: string | null;
  readonly selected_effort?: string | null;
  readonly summary?: string | null;
  readonly reason?: string | null;
  readonly branch_or_worktree?: string | null;
  readonly feature_id?: string | null;
  readonly approval_target_hash?: string | null;
}

export interface ClaimNextResponse {
  readonly claimed: boolean;
  readonly reason: string;
  readonly record: DelegationTaskRecord | null;
  readonly lease: DelegationLease | null;
}

export interface StructuredTestEvidence {
  readonly command: string;
  readonly exit_code: number;
  readonly passed_count: number;
  readonly failed_count: number;
  readonly artifact_digest: string;
  readonly log_excerpt: string;
  readonly log_sha256: string;
  readonly changed_files: readonly string[];
  readonly commit_sha?: string;
  readonly repo_path?: string;
}

export interface EligibilityCheckResult {
  readonly ok: boolean;
  readonly reason: string;
  readonly requiresApproval?: boolean;
}

export interface PersistedActiveTask {
  readonly taskId: string;
  readonly record: DelegationTaskRecord;
  readonly lease: DelegationLease;
  readonly worktreeDir?: string;
  readonly branch?: string;
  readonly stage: "claimed" | "executing" | "completing";
  readonly updatedAtMs: number;
}

export interface QueuedWorkerUpdate {
  readonly idempotencyKey: string;
  readonly taskId: string;
  readonly operation:
    | "delegation.progress"
    | "delegation.complete"
    | "delegation.fail"
    | "delegation.wait_approval"
    | "delegation.cancel";
  readonly payload: Record<string, unknown>;
  readonly enqueuedAtMs: number;
  attempts: number;
  lastError?: string;
}

interface PersistedWorkerStateFile {
  readonly schemaVersion: "windows.dev_worker.state.v1";
  readonly workerId: string;
  readonly activeTasks: PersistedActiveTask[];
  readonly pendingOutbox: QueuedWorkerUpdate[];
  readonly sentKeys: string[];
}

const LUNA_MODEL_RE = /(?:^|[/:_-])(?:gpt-6-luna|luna)(?:$|[/:_-])/i;
const FORBIDDEN_OR_HOLD_MODEL_RE = /(?:qwen|helium|claude|sonnet|opus|dots|busuke)/i;
const MOFUTA_OR_CORE_RE = /(?:mofuta|モフ太|\bcore\b|core_service|core_router|core_delegation|core_ipc|feature_lifecycle)/i;
const ALLOWED_AUTONOMOUS_EFFORTS = new Set(["low", "medium", "high"]);

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Determines whether a task creates/modifies Mofuta or CORE features,
 * which MUST strictly use Luna models per owner ruling.
 */
export function isMofutaOrCoreCreationTask(record: DelegationTaskRecord): boolean {
  const kind = (record.task_kind ?? "").toLowerCase();
  const isCreation =
    kind === "owner_feature_create" ||
    kind === "autonomous_feature_create" ||
    kind.includes("feature_create");
  const text = `${record.summary ?? ""} ${record.reason ?? ""} ${record.feature_id ?? ""}`;
  return isCreation && MOFUTA_OR_CORE_RE.test(text);
}

/**
 * Validates host, harness, capabilities, and model/Effort constraints for a claimed task.
 * Never relaxes Luna-only or HOLD model boundaries.
 */
export function validateClaimedTaskEligibility(
  record: DelegationTaskRecord,
  lease: DelegationLease,
  config: {
    readonly host: "windows";
    readonly harness: string;
    readonly capabilities: readonly string[];
  },
): EligibilityCheckResult {
  const targetHost = (record.target_host ?? "any").toLowerCase();
  if (targetHost !== "windows" && targetHost !== "any") {
    return { ok: false, reason: `host_mismatch:${targetHost}` };
  }
  if (lease.host.toLowerCase() !== "windows") {
    return { ok: false, reason: `lease_host_mismatch:${lease.host}` };
  }
  const reqHarness = (record.harness ?? "any").toLowerCase();
  if (reqHarness !== "any" && reqHarness !== config.harness.toLowerCase()) {
    return { ok: false, reason: `harness_mismatch:${reqHarness}` };
  }

  const capSet = new Set(config.capabilities.map((c) => c.toLowerCase()));
  for (const reqCap of record.required_capabilities ?? []) {
    if (!capSet.has(reqCap.toLowerCase())) {
      return { ok: false, reason: `missing_capability:${reqCap}` };
    }
  }

  const model = (record.selected_model ?? "").trim();
  if (model) {
    if (FORBIDDEN_OR_HOLD_MODEL_RE.test(model)) {
      return { ok: false, reason: `forbidden_or_hold_model:${model}` };
    }
    if (isMofutaOrCoreCreationTask(record) && !LUNA_MODEL_RE.test(model)) {
      return { ok: false, reason: `luna_only_constraint_violation:${model}` };
    }
  } else if (isMofutaOrCoreCreationTask(record)) {
    return { ok: false, reason: "luna_only_model_required" };
  }

  const effort = (record.selected_effort ?? "").trim().toLowerCase();
  const isAutonomous =
    (record.origin ?? "").toLowerCase() === "autonomous" ||
    (record.task_kind ?? "").toLowerCase().startsWith("autonomous_");
  if (isAutonomous && effort && !ALLOWED_AUTONOMOUS_EFFORTS.has(effort)) {
    return {
      ok: false,
      reason: `autonomous_effort_requires_approval:${effort}`,
      requiresApproval: true,
    };
  }

  return { ok: true, reason: "eligible" };
}

/**
 * Validates structured `TestEvidence` locally before calling `delegation.complete`.
 */
export function validateTestEvidenceLocal(evidence: StructuredTestEvidence): {
  readonly ok: boolean;
  readonly reason: string;
} {
  if (!evidence.command.trim()) return { ok: false, reason: "missing_command" };
  if (evidence.exit_code !== 0) return { ok: false, reason: `nonzero_exit_code:${evidence.exit_code}` };
  if (evidence.passed_count < 1) return { ok: false, reason: "no_passed_tests" };
  if (evidence.failed_count !== 0) return { ok: false, reason: `failed_tests:${evidence.failed_count}` };
  if (!evidence.artifact_digest.trim()) return { ok: false, reason: "missing_artifact_digest" };
  if (!evidence.log_sha256.trim()) return { ok: false, reason: "missing_log_sha256" };
  const computed = sha256Hex(evidence.log_excerpt);
  if (computed !== evidence.log_sha256.toLowerCase()) {
    return { ok: false, reason: "log_sha256_mismatch" };
  }
  return { ok: true, reason: "valid" };
}

/**
 * Atomic file-backed durable state for active task leases and offline outbox.
 */
export class DevWorkerDurableState {
  private readonly filePath?: string;
  private readonly workerId: string;
  private readonly nowFn: () => number;
  private activeTasks = new Map<string, PersistedActiveTask>();
  private pendingOutbox: QueuedWorkerUpdate[] = [];
  private sentKeys = new Set<string>();

  constructor(options: {
    readonly workerId: string;
    readonly filePath?: string;
    readonly nowFn?: () => number;
  }) {
    this.workerId = options.workerId;
    this.filePath = options.filePath;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.load();
  }

  private load(): void {
    if (!this.filePath || !existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(readFileSync(this.filePath, "utf8")) as Partial<PersistedWorkerStateFile>;
      if (raw.schemaVersion !== "windows.dev_worker.state.v1") return;
      this.activeTasks.clear();
      for (const t of raw.activeTasks ?? []) {
        if (t?.taskId && t?.lease?.lease_token) this.activeTasks.set(t.taskId, t);
      }
      this.pendingOutbox = Array.isArray(raw.pendingOutbox) ? [...raw.pendingOutbox] : [];
      this.sentKeys = new Set(Array.isArray(raw.sentKeys) ? raw.sentKeys.slice(-2048) : []);
    } catch {
      // Fail safe: preserve corrupted file untouched and start clean in memory.
    }
  }

  private save(): void {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const payload: PersistedWorkerStateFile = {
      schemaVersion: "windows.dev_worker.state.v1",
      workerId: this.workerId,
      activeTasks: [...this.activeTasks.values()],
      pendingOutbox: this.pendingOutbox,
      sentKeys: [...this.sentKeys].slice(-2048),
    };
    const tmp = `${this.filePath}.${randomUUID().slice(0, 8)}.tmp`;
    writeFileSync(tmp, JSON.stringify(payload, null, 2), "utf8");
    renameSync(tmp, this.filePath);
  }

  recordActiveTask(task: PersistedActiveTask): void {
    this.activeTasks.set(task.taskId, task);
    this.save();
  }

  updateActiveLease(taskId: string, lease: DelegationLease): void {
    const existing = this.activeTasks.get(taskId);
    if (!existing) return;
    this.activeTasks.set(taskId, { ...existing, lease, updatedAtMs: this.nowFn() });
    this.save();
  }

  removeActiveTask(taskId: string): void {
    if (this.activeTasks.delete(taskId)) this.save();
  }

  /**
   * On restart, separates still-valid leases (to resume without duplicate claim)
   * from expired leases (discarded locally so CORE can reclaim them).
   */
  recoverOnRestart(): {
    readonly active: readonly PersistedActiveTask[];
    readonly expired: readonly PersistedActiveTask[];
  } {
    const now = this.nowFn();
    const active: PersistedActiveTask[] = [];
    const expired: PersistedActiveTask[] = [];
    for (const task of this.activeTasks.values()) {
      const expMs = Date.parse(task.lease.expires_at);
      if (Number.isFinite(expMs) && expMs > now) {
        active.push(task);
      } else {
        expired.push(task);
      }
    }
    for (const exp of expired) {
      this.activeTasks.delete(exp.taskId);
    }
    if (expired.length > 0) this.save();
    return { active, expired };
  }

  hasSent(idempotencyKey: string): boolean {
    return this.sentKeys.has(idempotencyKey);
  }

  markSent(idempotencyKey: string): void {
    this.sentKeys.add(idempotencyKey);
    this.save();
  }

  enqueueUpdate(item: Omit<QueuedWorkerUpdate, "enqueuedAtMs" | "attempts">): boolean {
    if (this.sentKeys.has(item.idempotencyKey)) return false;
    if (this.pendingOutbox.some((q) => q.idempotencyKey === item.idempotencyKey)) return false;
    this.pendingOutbox.push({
      ...item,
      enqueuedAtMs: this.nowFn(),
      attempts: 0,
    });
    this.save();
    return true;
  }

  getPendingOutbox(): readonly QueuedWorkerUpdate[] {
    return [...this.pendingOutbox];
  }

  removeOutboxItem(idempotencyKey: string, markAsSent: boolean): void {
    this.pendingOutbox = this.pendingOutbox.filter((q) => q.idempotencyKey !== idempotencyKey);
    if (markAsSent) this.sentKeys.add(idempotencyKey);
    this.save();
  }

  recordOutboxAttempt(idempotencyKey: string, errorMessage: string): void {
    const item = this.pendingOutbox.find((q) => q.idempotencyKey === idempotencyKey);
    if (!item) return;
    item.attempts += 1;
    item.lastError = errorMessage;
    this.save();
  }
}

/**
 * Manages task-scoped git worktrees and collects structured `TestEvidence`
 * without ever mutating the base repository working tree.
 */
export class TaskWorktreeRunner {
  static createTaskWorktree(options: {
    readonly baseRepoDir: string;
    readonly worktreeParentDir: string;
    readonly taskId: string;
    readonly branchName?: string;
  }): { readonly worktreeDir: string; readonly branch: string } {
    const safeId = options.taskId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 48);
    const branch = options.branchName?.trim() || `task/${safeId}-${randomUUID().slice(0, 6)}`;
    const worktreeDir = path.resolve(options.worktreeParentDir, `wt-${safeId}-${randomUUID().slice(0, 6)}`);
    mkdirSync(path.dirname(worktreeDir), { recursive: true });
    execFileSync(
      "git",
      ["-C", options.baseRepoDir, "worktree", "add", "-b", branch, worktreeDir, "HEAD"],
      { encoding: "utf8", windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
    );
    return { worktreeDir, branch };
  }

  static commitAndCollectEvidence(options: {
    readonly worktreeDir: string;
    readonly commitMessage: string;
    readonly testExecutable: string;
    readonly testArgs: readonly string[];
    readonly displayCommand: string;
    readonly parseCounts?: (output: string) => { readonly passed: number; readonly failed: number };
    readonly includeLocalRepoPath?: boolean;
    readonly githubRepoSlug?: string;
  }): {
    readonly commitSha: string;
    readonly contentRef: string;
    readonly evidence: StructuredTestEvidence;
  } {
    const run = spawnSync(options.testExecutable, [...options.testArgs], {
      cwd: options.worktreeDir,
      encoding: "utf8",
      windowsHide: true,
    });
    const exitCode = typeof run.status === "number" ? run.status : 1;
    const rawLog = `${run.stdout ?? ""}${run.stderr ?? ""}`.trim();
    const logExcerpt = rawLog.slice(0, 8192);
    const logSha256 = sha256Hex(logExcerpt);

    let passedCount = 0;
    let failedCount = exitCode === 0 ? 0 : 1;
    if (options.parseCounts) {
      const c = options.parseCounts(rawLog);
      passedCount = c.passed;
      failedCount = c.failed;
    } else {
      const passMatch = rawLog.match(/\b(\d+)\s+pass/i) ?? rawLog.match(/Ran\s+(\d+)\s+test/i);
      const failMatch = rawLog.match(/\b(\d+)\s+fail/i);
      if (passMatch) passedCount = Number(passMatch[1]);
      else if (exitCode === 0) passedCount = 1;
      if (failMatch) failedCount = Number(failMatch[1]);
    }

    execFileSync("git", ["-C", options.worktreeDir, "add", "-A"], { windowsHide: true });
    const statusOut = execFileSync("git", ["-C", options.worktreeDir, "status", "--porcelain"], {
      encoding: "utf8",
      windowsHide: true,
    }).trim();
    if (statusOut) {
      execFileSync(
        "git",
        [
          "-C",
          options.worktreeDir,
          "-c",
          "user.name=Windows OpenCode Worker",
          "-c",
          "user.email=windows-worker@local",
          "commit",
          "-m",
          options.commitMessage,
        ],
        { encoding: "utf8", windowsHide: true },
      );
    }

    const commitSha = execFileSync("git", ["-C", options.worktreeDir, "rev-parse", "HEAD"], {
      encoding: "utf8",
      windowsHide: true,
    }).trim();
    const changedOut = execFileSync(
      "git",
      ["-C", options.worktreeDir, "diff-tree", "--no-commit-id", "--name-only", "-r", commitSha],
      { encoding: "utf8", windowsHide: true },
    ).trim();
    const changedFiles = changedOut
      ? changedOut.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
      : [];

    const contentRef = options.githubRepoSlug
      ? `github:${options.githubRepoSlug}@${commitSha}`
      : `commit:${commitSha}`;

    const evidence: StructuredTestEvidence = {
      command: options.displayCommand,
      exit_code: exitCode,
      passed_count: passedCount,
      failed_count: failedCount,
      artifact_digest: commitSha,
      log_excerpt: logExcerpt,
      log_sha256: logSha256,
      changed_files: changedFiles,
      commit_sha: commitSha,
      ...(options.includeLocalRepoPath ? { repo_path: options.worktreeDir } : {}),
    };
    return { commitSha, contentRef, evidence };
  }

  static cleanupTaskWorktree(options: {
    readonly baseRepoDir: string;
    readonly worktreeDir: string;
    readonly force?: boolean;
  }): { readonly removed: boolean; readonly reason: string } {
    if (!existsSync(options.worktreeDir)) return { removed: true, reason: "already_absent" };
    const statusOut = execFileSync("git", ["-C", options.worktreeDir, "status", "--porcelain"], {
      encoding: "utf8",
      windowsHide: true,
    }).trim();
    if (statusOut && !options.force) {
      return { removed: false, reason: "uncommitted_changes_protected" };
    }
    const args = ["-C", options.baseRepoDir, "worktree", "remove"];
    if (options.force) args.push("--force");
    args.push(options.worktreeDir);
    execFileSync("git", args, { windowsHide: true });
    if (existsSync(options.worktreeDir)) {
      rmSync(options.worktreeDir, { recursive: true, force: true });
    }
    return { removed: true, reason: "removed" };
  }
}

function isRetryableTransportError(err: unknown): boolean {
  if (err instanceof CoreIpcError) {
    if (
      err.code === "FORBIDDEN" ||
      err.code === "INVALID_PARAMS" ||
      err.code === "NOT_FOUND" ||
      err.code === "UNAUTHORIZED"
    ) {
      return false;
    }
    return err.retryable || err.code === "DISCONNECTED" || err.code === "NOT_CONNECTED" || err.code === "TIMEOUT";
  }
  return true;
}

/**
 * Formal Windows OpenCode development worker speaking CORE Delegation IPC v1.2.
 */
export class WindowsDevWorkerClient {
  public readonly workerId: string;
  public readonly host: "windows" = "windows";
  public readonly harness: "opencode" = "opencode";
  public readonly recipient: string;
  public readonly capabilities: readonly string[];
  public readonly heartbeatTtlSeconds: number;
  public readonly includeLocalRepoPath: boolean;
  public readonly githubRepoSlug?: string;
  public readonly state: DevWorkerDurableState;
  private readonly transport: DevWorkerTransport;
  private readonly nowFn: () => number;
  private lastHeartbeatAtMs = 0;
  private heartbeatExpiresAtMs = 0;

  constructor(
    transport: CoreHttpClient | CoreIpcClient | DevWorkerTransport,
    config: DevWorkerConfig,
  ) {
    if (!config.workerId?.trim()) {
      throw new CoreIpcError("INVALID_CONFIG", "workerId is required");
    }
    if (config.host && config.host !== "windows") {
      throw new CoreIpcError("FORBIDDEN", `Windows worker cannot bind host=${config.host}`);
    }
    this.transport = transport;
    this.workerId = config.workerId.trim();
    this.recipient = config.recipient?.trim() || "opencode";
    this.capabilities = Object.freeze([...(config.capabilities ?? DEFAULT_WINDOWS_CAPABILITIES)]);
    this.heartbeatTtlSeconds = config.heartbeatTtlSeconds ?? DEFAULT_HEARTBEAT_TTL_SECONDS;
    this.includeLocalRepoPath = config.includeLocalRepoPath ?? false;
    this.githubRepoSlug = config.githubRepoSlug;
    this.nowFn = config.nowFn ?? (() => Date.now());
    this.state = new DevWorkerDurableState({
      workerId: this.workerId,
      filePath: config.stateFilePath,
      nowFn: this.nowFn,
    });
  }

  get isHeartbeatActive(): boolean {
    return this.heartbeatExpiresAtMs > this.nowFn();
  }

  async ensureConnected(): Promise<boolean> {
    if (this.transport.isConnected) return true;
    try {
      await this.transport.connect();
      return this.transport.isConnected;
    } catch {
      return false;
    }
  }

  async sendHeartbeat(options?: {
    readonly online?: boolean;
    readonly ttlSeconds?: number;
  }): Promise<HeartbeatResponse> {
    if (!(await this.ensureConnected())) {
      throw new CoreIpcError("DISCONNECTED", "CORE transport unavailable for heartbeat", true);
    }
    const ttl = options?.ttlSeconds ?? this.heartbeatTtlSeconds;
    const online = options?.online ?? true;
    const res = await this.transport.call<HeartbeatResponse>("delegation.heartbeat", {
      host: this.host,
      harness: this.harness,
      capabilities: [...this.capabilities],
      online,
      ttl_seconds: ttl,
    });
    if (res.ok && res.online) {
      this.lastHeartbeatAtMs = this.nowFn();
      this.heartbeatExpiresAtMs = this.lastHeartbeatAtMs + ttl * 1000;
    } else {
      this.heartbeatExpiresAtMs = 0;
    }
    return res;
  }

  async claimNext(): Promise<ClaimNextResponse & { readonly eligibility?: EligibilityCheckResult }> {
    if (!(await this.ensureConnected())) {
      throw new CoreIpcError("DISCONNECTED", "CORE transport unavailable for claim_next", true);
    }
    const res = await this.transport.call<ClaimNextResponse>("delegation.claim_next", {
      worker_id: this.workerId,
      host: this.host,
      harness: this.harness,
      recipient: this.recipient,
    });
    if (!res.claimed || !res.record || !res.lease) {
      return res;
    }
    const eligibility = validateClaimedTaskEligibility(res.record, res.lease, {
      host: this.host,
      harness: this.harness,
      capabilities: this.capabilities,
    });
    if (eligibility.ok) {
      this.state.recordActiveTask({
        taskId: res.record.task_id,
        record: res.record,
        lease: res.lease,
        stage: "claimed",
        updatedAtMs: this.nowFn(),
      });
    }
    return { ...res, eligibility };
  }

  async renewLease(
    taskId: string,
    leaseToken: string,
    extendSeconds = DEFAULT_LEASE_EXTEND_SECONDS,
  ): Promise<{ readonly ok: boolean; readonly reason: string; readonly lease: DelegationLease }> {
    const res = await this.transport.call<{
      readonly ok: boolean;
      readonly reason: string;
      readonly lease: DelegationLease;
    }>("delegation.renew_lease", {
      task_id: taskId,
      worker_id: this.workerId,
      lease_token: leaseToken,
      extend_seconds: extendSeconds,
    });
    if (res.ok && res.lease) {
      this.state.updateActiveLease(taskId, res.lease);
    }
    return res;
  }

  /**
   * Starts a periodic lease renewal timer for long-running tasks.
   * Returns a stop function that cleans up the interval.
   */
  startLeaseAutoRenew(options: {
    readonly taskId: string;
    readonly leaseToken: string;
    readonly intervalMs: number;
    readonly extendSeconds?: number;
    readonly onRenewError?: (err: unknown) => void;
  }): () => void {
    const timer = setInterval(() => {
      void this.renewLease(
        options.taskId,
        options.leaseToken,
        options.extendSeconds ?? DEFAULT_LEASE_EXTEND_SECONDS,
      ).catch((err) => options.onRenewError?.(err));
    }, options.intervalMs);
    timer.unref?.();
    return () => clearInterval(timer);
  }

  private async sendOrQueue(
    operation: QueuedWorkerUpdate["operation"],
    taskId: string,
    payload: Record<string, unknown>,
    idempotencyKey: string,
  ): Promise<{ readonly delivered: boolean; readonly queued: boolean; readonly result?: Record<string, unknown> }> {
    if (this.state.hasSent(idempotencyKey)) {
      return { delivered: true, queued: false };
    }
    try {
      if (!(await this.ensureConnected())) {
        throw new CoreIpcError("DISCONNECTED", "CORE offline", true);
      }
      const result = await this.transport.call<Record<string, unknown>>(operation, payload, {
        taskId,
        idempotencyKey,
      });
      this.state.markSent(idempotencyKey);
      return { delivered: true, queued: false, result };
    } catch (err) {
      if (isRetryableTransportError(err)) {
        this.state.enqueueUpdate({ idempotencyKey, taskId, operation, payload });
        return { delivered: false, queued: true };
      }
      throw err;
    }
  }

  async reportProgress(
    taskId: string,
    leaseToken: string,
    percent: number,
    idempotencyKey = `prog:${taskId}:${leaseToken}:${Math.round(percent)}`,
  ) {
    const clamped = Math.max(0, Math.min(100, Math.round(percent)));
    return this.sendOrQueue(
      "delegation.progress",
      taskId,
      { task_id: taskId, worker_id: this.workerId, lease_token: leaseToken, percent: clamped },
      idempotencyKey,
    );
  }

  async waitApproval(
    taskId: string,
    leaseToken: string,
    options: {
      readonly approvalTargetHash: string;
      readonly reason: string;
      readonly nextStep?: string;
      readonly idempotencyKey?: string;
    },
  ) {
    const key = options.idempotencyKey ?? `wait:${taskId}:${options.approvalTargetHash}`;
    const res = await this.sendOrQueue(
      "delegation.wait_approval",
      taskId,
      {
        task_id: taskId,
        worker_id: this.workerId,
        lease_token: leaseToken,
        approval_target_hash: options.approvalTargetHash,
        reason: options.reason,
        ...(options.nextStep ? { next_step: options.nextStep } : {}),
      },
      key,
    );
    if (res.delivered) this.state.removeActiveTask(taskId);
    return res;
  }

  async completeTask(
    taskId: string,
    leaseToken: string,
    options: {
      readonly artifactId: string;
      readonly artifactTitle: string;
      readonly contentRef: string;
      readonly testEvidence: StructuredTestEvidence;
      readonly actualQuotaRatio?: number;
      readonly idempotencyKey?: string;
    },
  ) {
    const valid = validateTestEvidenceLocal(options.testEvidence);
    if (!valid.ok) {
      throw new CoreIpcError("INVALID_PARAMS", `Invalid test_evidence: ${valid.reason}`);
    }
    // Strip Windows-local repo_path unless explicitly enabled for same-host isolated testing.
    const sanitizedEvidence: Record<string, unknown> = {
      command: options.testEvidence.command,
      exit_code: options.testEvidence.exit_code,
      passed_count: options.testEvidence.passed_count,
      failed_count: options.testEvidence.failed_count,
      artifact_digest: options.testEvidence.artifact_digest,
      log_excerpt: options.testEvidence.log_excerpt,
      log_sha256: options.testEvidence.log_sha256,
      changed_files: [...options.testEvidence.changed_files],
      ...(options.testEvidence.commit_sha ? { commit_sha: options.testEvidence.commit_sha } : {}),
      ...(this.includeLocalRepoPath && options.testEvidence.repo_path
        ? { repo_path: options.testEvidence.repo_path }
        : {}),
    };
    const key = options.idempotencyKey ?? `complete:${taskId}:${options.artifactId}:${options.testEvidence.artifact_digest}`;
    const res = await this.sendOrQueue(
      "delegation.complete",
      taskId,
      {
        task_id: taskId,
        worker_id: this.workerId,
        lease_token: leaseToken,
        artifact_id: options.artifactId,
        artifact_title: options.artifactTitle,
        content_ref: options.contentRef,
        ...(options.actualQuotaRatio !== undefined ? { actual_quota_ratio: options.actualQuotaRatio } : {}),
        test_evidence: sanitizedEvidence,
      },
      key,
    );
    if (res.delivered) this.state.removeActiveTask(taskId);
    return res;
  }

  async failTask(
    taskId: string,
    leaseToken: string,
    error: string,
    retryable = true,
    idempotencyKey = `fail:${taskId}:${leaseToken}:${retryable ? "retry" : "final"}`,
  ) {
    const res = await this.sendOrQueue(
      "delegation.fail",
      taskId,
      {
        task_id: taskId,
        worker_id: this.workerId,
        lease_token: leaseToken,
        error,
        retryable,
      },
      idempotencyKey,
    );
    if (res.delivered) this.state.removeActiveTask(taskId);
    return res;
  }

  async cancelTask(taskId: string, idempotencyKey = `cancel:${taskId}`) {
    const res = await this.sendOrQueue("delegation.cancel", taskId, { task_id: taskId }, idempotencyKey);
    if (res.delivered) this.state.removeActiveTask(taskId);
    return res;
  }

  /**
   * Replays queued offline updates in FIFO order after reconnection.
   * Prevents duplicate delivery via `idempotencyKey` and drops non-retryable rejections.
   */
  async flushOutbox(): Promise<{
    readonly delivered: number;
    readonly droppedPermanent: number;
    readonly remaining: number;
  }> {
    let delivered = 0;
    let droppedPermanent = 0;
    if (!(await this.ensureConnected())) {
      return { delivered: 0, droppedPermanent: 0, remaining: this.state.getPendingOutbox().length };
    }
    for (const item of this.state.getPendingOutbox()) {
      if (this.state.hasSent(item.idempotencyKey)) {
        this.state.removeOutboxItem(item.idempotencyKey, false);
        continue;
      }
      try {
        await this.transport.call(item.operation, item.payload, {
          taskId: item.taskId,
          idempotencyKey: item.idempotencyKey,
        });
        this.state.removeOutboxItem(item.idempotencyKey, true);
        if (
          item.operation === "delegation.complete" ||
          item.operation === "delegation.fail" ||
          item.operation === "delegation.wait_approval" ||
          item.operation === "delegation.cancel"
        ) {
          this.state.removeActiveTask(item.taskId);
        }
        delivered += 1;
      } catch (err) {
        if (!isRetryableTransportError(err)) {
          this.state.removeOutboxItem(item.idempotencyKey, false);
          droppedPermanent += 1;
        } else {
          this.state.recordOutboxAttempt(
            item.idempotencyKey,
            err instanceof Error ? err.message : String(err),
          );
          break; // Preserve FIFO ordering on transient disconnect.
        }
      }
    }
    return {
      delivered,
      droppedPermanent,
      remaining: this.state.getPendingOutbox().length,
    };
  }
}
