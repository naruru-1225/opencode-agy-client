import { describe, expect, test } from "bun:test";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { CoreHttpClient, CoreIpcError } from "../src/core-ipc-client.js";
import {
  DevWorkerDurableState,
  TaskWorktreeRunner,
  WindowsDevWorkerClient,
  WindowsDevWorkerRuntime,
  createOpenCodeDevWorkerExecutor,
  isMofutaOrCoreCreationTask,
  sha256Hex,
  validateClaimedTaskEligibility,
  validateTestEvidenceLocal,
  type DelegationLease,
  type DelegationTaskRecord,
  type DevWorkerTransport,
} from "../src/dev-worker-v12.js";

const CORE_V12_ROOT =
  process.env.CORE_V12_ROOT ??
  "C:\\Users\\naruk\\.gemini\\antigravity\\brain\\34cdb202-e2ae-40a6-855b-f55b2fba5709\\scratch\\core-v12-isolated";
const PYTHON_EXE = process.platform === "win32" ? "C:\\Python313\\python.exe" : "python3";

function makeLease(overrides: Partial<DelegationLease> = {}): DelegationLease {
  return {
    lease_token: "lease-test-001",
    task_id: "task-001",
    worker_id: "win-opencode-01",
    host: "windows",
    harness: "opencode",
    worktree_branch: "task/task-001",
    claimed_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 300_000).toISOString(),
    ...overrides,
  };
}

function makeRecord(overrides: Partial<DelegationTaskRecord> = {}): DelegationTaskRecord {
  return {
    task_id: "task-001",
    status: "in_progress",
    task_kind: "owner_feature_create",
    origin: "owner_request",
    target_host: "windows",
    harness: "opencode",
    required_capabilities: ["git", "unittest"],
    selected_model: "gpt-6-luna",
    selected_effort: "medium",
    summary: "Create Mofuta helper feature",
    ...overrides,
  };
}

describe("Windows Dev Worker v1.2 — contract, constraints, worktree, durable queue", () => {
  test("enforces host, harness, capability, Luna-only Mofuta/CORE, HOLD model, and autonomous Effort constraints", () => {
    const cfg = { host: "windows" as const, harness: "opencode", capabilities: ["git", "unittest", "node"] };

    // Valid Mofuta creation with Luna
    expect(validateClaimedTaskEligibility(makeRecord(), makeLease(), cfg).ok).toBe(true);
    expect(isMofutaOrCoreCreationTask(makeRecord())).toBe(true);

    // Mofuta/CORE feature creation MUST reject non-Luna (e.g. Gemini Neon)
    const nonLunaMofuta = validateClaimedTaskEligibility(
      makeRecord({ selected_model: "gemini-4-neon", summary: "Create CORE status command" }),
      makeLease(),
      cfg,
    );
    expect(nonLunaMofuta.ok).toBe(false);
    expect(nonLunaMofuta.reason).toContain("luna_only_constraint_violation");

    // Non-Mofuta/CORE general Windows task may use eligible non-HOLD model
    const generalWin = validateClaimedTaskEligibility(
      makeRecord({
        task_kind: "general_dev",
        summary: "Update Windows helper script",
        selected_model: "gemini-4-neon",
      }),
      makeLease(),
      cfg,
    );
    expect(generalWin.ok).toBe(true);

    // Forbidden / HOLD models always rejected
    for (const badModel of ["qwen-2.5-coder", "gemini-helium", "claude-sonnet-4", "dots-busuke"]) {
      const r = validateClaimedTaskEligibility(
        makeRecord({ task_kind: "general_dev", summary: "Ordinary task", selected_model: badModel }),
        makeLease(),
        cfg,
      );
      expect(r.ok).toBe(false);
      expect(r.reason).toContain("forbidden_or_hold_model");
    }

    // Mac-only task rejected on Windows
    expect(
      validateClaimedTaskEligibility(makeRecord({ target_host: "mac" }), makeLease(), cfg).ok,
    ).toBe(false);

    // Missing capability rejected
    expect(
      validateClaimedTaskEligibility(
        makeRecord({ required_capabilities: ["git", "xcode"] }),
        makeLease(),
        cfg,
      ).reason,
    ).toBe("missing_capability:xcode");

    // Autonomous xhigh/max Effort requires approval
    const autoXhigh = validateClaimedTaskEligibility(
      makeRecord({
        origin: "autonomous",
        task_kind: "autonomous_feature_create",
        selected_effort: "xhigh",
      }),
      makeLease(),
      cfg,
    );
    expect(autoXhigh.ok).toBe(false);
    expect(autoXhigh.requiresApproval).toBe(true);
  });

  test("validates structured TestEvidence locally and rejects forged sha256 or failing tests", () => {
    const log = "Ran 2 tests in 0.01s\nOK";
    const valid = {
      command: "python -m unittest discover",
      exit_code: 0,
      passed_count: 2,
      failed_count: 0,
      artifact_digest: "abc1234",
      log_excerpt: log,
      log_sha256: sha256Hex(log),
      changed_files: ["helper.py"],
    };
    expect(validateTestEvidenceLocal(valid).ok).toBe(true);
    expect(validateTestEvidenceLocal({ ...valid, log_sha256: "0".repeat(64) }).reason).toBe("log_sha256_mismatch");
    expect(validateTestEvidenceLocal({ ...valid, exit_code: 1 }).ok).toBe(false);
    expect(validateTestEvidenceLocal({ ...valid, failed_count: 1 }).ok).toBe(false);
    expect(validateTestEvidenceLocal({ ...valid, passed_count: 0 }).ok).toBe(false);
  });

  test("durable state persists active leases across restart, discards expired leases, and replays offline outbox once", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "win-worker-state-"));
    const stateFile = path.join(tmp, "worker-state.json");
    let now = 1_000_000;
    try {
      let online = false;
      const deliveredOps: Array<{ op: string; idempotencyKey?: string | null; payload?: Record<string, unknown> }> = [];
      const mockTransport: DevWorkerTransport = {
        clientId: "windows_opencode",
        get isConnected() {
          return online;
        },
        async connect() {
          if (!online) throw new CoreIpcError("DISCONNECTED", "offline", true);
          return { accepted: true };
        },
        async call<T = Record<string, unknown>>(
          op: string,
          payload?: Record<string, unknown>,
          opts?: { readonly idempotencyKey?: string | null },
        ): Promise<T> {
          if (!online) throw new CoreIpcError("DISCONNECTED", "offline", true);
          deliveredOps.push({ op, idempotencyKey: opts?.idempotencyKey, payload });
          return { ok: true, status: "completed" } as T;
        },
      };

      const w1 = new WindowsDevWorkerClient(mockTransport, {
        workerId: "win-opencode-01",
        stateFilePath: stateFile,
        githubRepoSlug: "naruru-1225/opencode-agy-client",
        nowFn: () => now,
      });

      // Persist one unexpired lease and one expired lease
      w1.state.recordActiveTask({
        taskId: "t-valid",
        record: makeRecord({ task_id: "t-valid" }),
        lease: makeLease({ task_id: "t-valid", expires_at: new Date(now + 120_000).toISOString() }),
        stage: "executing",
        updatedAtMs: now,
      });
      w1.state.recordActiveTask({
        taskId: "t-expired",
        record: makeRecord({ task_id: "t-expired" }),
        lease: makeLease({ task_id: "t-expired", expires_at: new Date(now - 5_000).toISOString() }),
        stage: "executing",
        updatedAtMs: now,
      });

      // Queue progress + completion while offline
      const log = "2 pass\n0 fail";
      const q1 = await w1.reportProgress("t-valid", "lease-test-001", 50);
      expect(q1.queued).toBe(true);
      const q2 = await w1.completeTask("t-valid", "lease-test-001", {
        artifactId: "art-1",
        artifactTitle: "Small helper",
        contentRef: "github:naruru-1225/opencode-agy-client@deadbeef",
        testEvidence: {
          command: "bun test",
          exit_code: 0,
          passed_count: 2,
          failed_count: 0,
          artifact_digest: "deadbeef",
          log_excerpt: log,
          log_sha256: sha256Hex(log),
          changed_files: ["src/helper.ts"],
          commit_sha: "deadbeef",
          repo_path: "F:\\windows-only-path\\should-be-stripped",
        },
      });
      expect(q2.queued).toBe(true);

      // Simulate worker restart
      const w2 = new WindowsDevWorkerClient(mockTransport, {
        workerId: "win-opencode-01",
        stateFilePath: stateFile,
        nowFn: () => now,
      });
      const recov = w2.state.recoverOnRestart();
      expect(recov.active.map((t) => t.taskId)).toEqual(["t-valid"]);
      expect(recov.expired.map((t) => t.taskId)).toEqual(["t-expired"]);
      expect(w2.state.getPendingOutbox().length).toBe(2);

      // Reconnect and flush once
      online = true;
      const f1 = await w2.flushOutbox();
      expect(f1).toEqual({ delivered: 2, droppedPermanent: 0, remaining: 0 });
      expect(deliveredOps.length).toBe(2);
      // Verify Windows local repo_path was stripped for remote Mac CORE safety!
      const completePayload = deliveredOps[1].payload?.test_evidence as Record<string, unknown>;
      expect(completePayload.repo_path).toBeUndefined();

      // Second flush is a no-op (deduped)
      const f2 = await w2.flushOutbox();
      expect(f2).toEqual({ delivered: 0, droppedPermanent: 0, remaining: 0 });
      expect(deliveredOps.length).toBe(2);
    } finally {
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  test("isolated git worktree runs small dev task, collects SHA-256 test evidence, and protects dirty worktrees", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "win-worker-wt-"));
    const baseRepo = path.join(tmp, "repo");
    const wtRoot = path.join(tmp, "worktrees");
    try {
      execFileSync("git", ["init", baseRepo], { windowsHide: true });
      writeFileSync(path.join(baseRepo, "README.md"), "# Demo\n", "utf8");
      execFileSync("git", ["-C", baseRepo, "add", "-A"], { windowsHide: true });
      execFileSync(
        "git",
        ["-C", baseRepo, "-c", "user.name=Test", "-c", "user.email=test@local", "commit", "-m", "init"],
        { windowsHide: true },
      );

      const { worktreeDir, branch } = TaskWorktreeRunner.createTaskWorktree({
        baseRepoDir: baseRepo,
        worktreeParentDir: wtRoot,
        taskId: "task-demo-1",
      });
      expect(branch).toContain("task/task-demo-1");

      // Create harmless helper + test inside isolated worktree
      writeFileSync(
        path.join(worktreeDir, "sum.mjs"),
        "export const sum = (a, b) => a + b;\n",
        "utf8",
      );
      writeFileSync(
        path.join(worktreeDir, "sum.test.mjs"),
        "import assert from 'node:assert/strict'; import { sum } from './sum.mjs'; assert.equal(sum(2, 3), 5); console.log('1 pass\\n0 fail');\n",
        "utf8",
      );

      const { commitSha, contentRef, evidence } = TaskWorktreeRunner.commitAndCollectEvidence({
        worktreeDir,
        commitMessage: "feat: add sum helper and test",
        testExecutable: process.execPath,
        testArgs: ["sum.test.mjs"],
        displayCommand: "bun sum.test.mjs",
        githubRepoSlug: "naruru-1225/opencode-agy-client",
      });
      expect(commitSha).toMatch(/^[0-9a-f]{40}$/);
      expect(contentRef).toBe(`github:naruru-1225/opencode-agy-client@${commitSha}`);
      expect(evidence.exit_code).toBe(0);
      expect(evidence.passed_count).toBe(1);
      expect(evidence.failed_count).toBe(0);
      expect(evidence.changed_files).toEqual(["sum.mjs", "sum.test.mjs"]);
      expect(validateTestEvidenceLocal(evidence).ok).toBe(true);

      // Dirty worktree is protected by default
      writeFileSync(path.join(worktreeDir, "untracked.tmp"), "dirty", "utf8");
      expect(TaskWorktreeRunner.cleanupTaskWorktree({ baseRepoDir: baseRepo, worktreeDir })).toEqual({
        removed: false,
        reason: "uncommitted_changes_protected",
      });
      expect(TaskWorktreeRunner.cleanupTaskWorktree({ baseRepoDir: baseRepo, worktreeDir, force: true }).removed).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  test("runtime NEVER claims tasks when executor is unavailable, and OpenCode executor holds (never substitutes) when Luna is unauthorized", async () => {
    const calls: string[] = [];
    const mockTransport: DevWorkerTransport = {
      clientId: "windows_opencode",
      isConnected: true,
      async connect() { return { accepted: true }; },
      async call<T = Record<string, unknown>>(op: string): Promise<T> {
        calls.push(op);
        if (op === "delegation.heartbeat") {
          return { ok: true, host: "windows", harness: "opencode", online: false, authenticated_client_id: "windows_opencode", last_heartbeat: null, ttl_seconds: 300 } as T;
        }
        throw new Error(`Unexpected call when executor unavailable: ${op}`);
      },
    };
    const client = new WindowsDevWorkerClient(mockTransport, { workerId: "win-noexec-01" });
    const unavailExec = createOpenCodeDevWorkerExecutor({ authorizedModels: [] });
    expect(unavailExec.isAvailable()).toBe(false);

    const runtime = new WindowsDevWorkerRuntime(client, {
      heartbeatIntervalMs: 60_000,
      pollIntervalMs: 60_000,
      executor: unavailExec.executor,
      isExecutorAvailable: unavailExec.isAvailable,
    });
    await runtime.start();
    const claimed = await runtime.pollOnce();
    expect(claimed).toBe(false);
    expect(calls).not.toContain("delegation.claim_next");
    await runtime.stop();

    // Luna-only HOLD: worker only authorizes gemini-4-neon, task is Mofuta creation requesting gpt-6-luna -> HOLD (never substitute!)
    let agentInvoked = false;
    const neonOnly = createOpenCodeDevWorkerExecutor({
      authorizedModels: ["gemini-4-neon"],
      runAgent: async () => {
        agentInvoked = true;
        return { exitCode: 0, output: "should not run" };
      },
    });
    const holdOutcome = await neonOnly.executor({
      record: makeRecord({ task_id: "t-mofuta-luna", task_kind: "owner_feature_create", summary: "Create Mofuta helper", selected_model: "gpt-6-luna" }),
      lease: makeLease({ task_id: "t-mofuta-luna" }),
      worktreeDir: process.cwd(),
      branch: "task/t-mofuta-luna",
      model: "gpt-6-luna",
      effort: "low",
      abortSignal: new AbortController().signal,
      reportProgress: async () => {},
    });
    expect(agentInvoked).toBe(false);
    expect(holdOutcome.status).toBe("waiting_approval");
    if (holdOutcome.status === "waiting_approval") {
      expect(holdOutcome.reason).toContain("luna_authorized_path_unavailable_hold");
    }
  });
});

const hasRealCoreV12 = existsSync(path.join(CORE_V12_ROOT, "core_service", "__main__.py")) && existsSync(PYTHON_EXE);

async function findFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 18765;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHttpReady(client: CoreHttpClient, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await client.connect();
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error("Isolated CORE HTTP server did not become ready in time");
}

describe("Windows Dev Worker v1.2 — REAL isolated CORE 0e12690 end-to-end acceptance", () => {
  (hasRealCoreV12 ? test : test.skip)(
    "verifies full v1.2 HTTP+Bearer IPC lifecycle against real CORE 0e12690 (heartbeat, anti-spoof, host filter, lease renew, worktree evidence, wait_approval non-blocking)",
    async () => {
      const tmp = mkdtempSync(path.join(os.tmpdir(), "win-core-v12-e2e-"));
      const dbPath = path.join(tmp, "core_v12.sqlite");
      const cfgPath = path.join(tmp, "core_v12.json");
      const adminTokFile = path.join(tmp, "core.tok");
      const winTokFile = path.join(tmp, "win.tok");
      const baseRepo = path.join(tmp, "repo");
      const wtRoot = path.join(tmp, "worktrees");
      const port = await findFreePort();

      writeFileSync(adminTokFile, "tok-core-iso-001", "utf8");
      writeFileSync(winTokFile, "tok-win-iso-001", "utf8");
      writeFileSync(
        cfgPath,
        JSON.stringify({
          env: "restricted",
          transport: "http",
          host: "127.0.0.1",
          port,
          db_path: dbPath,
          require_auth: true,
          client_tokens: {
            core: "tok-core-iso-001",
            windows_opencode: "tok-win-iso-001",
          },
          enable_google_drive: false,
          enable_google_ingestion: false,
          enable_channel_hub: false,
          enable_live_guardian_rpc: false,
        }),
        "utf8",
      );

      // Initialize isolated git repo for worktree test
      execFileSync("git", ["init", baseRepo], { windowsHide: true });
      writeFileSync(path.join(baseRepo, "README.md"), "# Isolated E2E\n", "utf8");
      execFileSync("git", ["-C", baseRepo, "add", "-A"], { windowsHide: true });
      execFileSync(
        "git",
        ["-C", baseRepo, "-c", "user.name=Test", "-c", "user.email=test@local", "commit", "-m", "init"],
        { windowsHide: true },
      );

      const server = spawn(PYTHON_EXE, ["-m", "core_service", "--config", cfgPath], {
        cwd: CORE_V12_ROOT,
        env: { ...process.env, PYTHONPATH: CORE_V12_ROOT, PYTHONDONTWRITEBYTECODE: "1", PYTHONUTF8: "1" },
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });

      const endpointUrl = `http://127.0.0.1:${port}/v1/rpc`;
      const adminHttp = new CoreHttpClient({ endpointUrl, tokenFile: adminTokFile, clientId: "core", timeoutMs: 10_000 });
      const winHttp = new CoreHttpClient({ endpointUrl, tokenFile: winTokFile, clientId: "windows_opencode", timeoutMs: 10_000 });

      try {
        await waitForHttpReady(adminHttp);
        await winHttp.connect();

        // Submit 3 tasks: Mac-only, Windows-only, OS-independent ("any")
        await adminHttp.call("delegation.submit", {
          task_id: "t-mac-only",
          recipient: "opencode",
          reason: "Mac native check",
          summary: "Mac only task",
          target_host: "mac",
          harness: "opencode",
          selected_model: "gpt-6-luna",
          selected_effort: "low",
        });
        await adminHttp.call("delegation.submit", {
          task_id: "t-win-dev",
          recipient: "opencode",
          reason: "Windows small dev",
          summary: "Windows helper feature",
          target_host: "windows",
          harness: "opencode",
          selected_model: "gpt-6-luna",
          selected_effort: "low",
        });
        await adminHttp.call("delegation.submit", {
          task_id: "t-any-indep",
          recipient: "opencode",
          reason: "Independent OS-agnostic task",
          summary: "OS-independent task",
          target_host: "any",
          harness: "opencode",
          selected_model: "gpt-6-luna",
          selected_effort: "low",
        });

        const worker = new WindowsDevWorkerClient(winHttp, {
          workerId: "win-opencode-e2e-01",
          capabilities: ["git", "unittest", "node", "bun", "powershell"],
          includeLocalRepoPath: true, // Same-host isolated CORE verifies real git commit!
          githubRepoSlug: "naruru-1225/opencode-agy-client",
        });

        // 1. Claim BEFORE heartbeat MUST fail with host_offline:windows:opencode
        const beforeHb = await worker.claimNext();
        expect(beforeHb.claimed).toBe(false);
        expect(beforeHb.reason).toBe("host_offline:windows:opencode");

        // 2. Spoofing host="mac" as clientId="windows_opencode" MUST be FORBIDDEN
        await expect(
          winHttp.call("delegation.heartbeat", {
            host: "mac",
            harness: "opencode",
            capabilities: ["git"],
            online: true,
          }),
        ).rejects.toThrow();

        // 3. Register valid Windows heartbeat
        const hb = await worker.sendHeartbeat({ online: true, ttlSeconds: 300 });
        expect(hb.ok).toBe(true);
        expect(hb.host).toBe("windows");
        expect(hb.authenticated_client_id).toBe("windows_opencode");

        // 4. Claim first eligible task (t-win-dev; t-mac-only is skipped!)
        const c1 = await worker.claimNext();
        expect(c1.claimed).toBe(true);
        expect(c1.record?.task_id).toBe("t-win-dev");
        expect(c1.eligibility?.ok).toBe(true);
        const lease1 = c1.lease!;

        // 5. Invalid lease token MUST be rejected (FORBIDDEN)
        await expect(worker.renewLease("t-win-dev", "lease-forged-token", 600)).rejects.toThrow();

        // 6. Valid lease renewal + progress update
        const renewed = await worker.renewLease("t-win-dev", lease1.lease_token, 600);
        expect(renewed.ok).toBe(true);
        const prog = await worker.reportProgress("t-win-dev", lease1.lease_token, 50);
        expect(prog.delivered).toBe(true);

        // 7. Transition t-win-dev to WAITING_APPROVAL -> must NOT block t-any-indep!
        const waitRes = await worker.waitApproval("t-win-dev", lease1.lease_token, {
          approvalTargetHash: sha256Hex("approval-target-1"),
          reason: "owner_approval_required:demo",
          nextStep: "resume after approval",
        });
        expect(waitRes.delivered).toBe(true);

        // 8. Claim independent OS-agnostic task t-any-indep while t-win-dev waits for approval
        const c2 = await worker.claimNext();
        expect(c2.claimed).toBe(true);
        expect(c2.record?.task_id).toBe("t-any-indep");
        const lease2 = c2.lease!;

        // 9. Execute harmless small dev task in isolated git worktree + real test + commit + complete
        const { worktreeDir } = TaskWorktreeRunner.createTaskWorktree({
          baseRepoDir: baseRepo,
          worktreeParentDir: wtRoot,
          taskId: "t-any-indep",
        });
        writeFileSync(path.join(worktreeDir, "greet.mjs"), "export const greet = (n) => `hi ${n}`;\n", "utf8");
        writeFileSync(
          path.join(worktreeDir, "greet.test.mjs"),
          "import assert from 'node:assert/strict'; import { greet } from './greet.mjs'; assert.equal(greet('core'), 'hi core'); console.log('1 pass\\n0 fail');\n",
          "utf8",
        );
        const { contentRef, evidence } = TaskWorktreeRunner.commitAndCollectEvidence({
          worktreeDir,
          commitMessage: "feat: add greet helper and test",
          testExecutable: process.execPath,
          testArgs: ["greet.test.mjs"],
          displayCommand: "bun greet.test.mjs",
          includeLocalRepoPath: true,
          githubRepoSlug: "naruru-1225/opencode-agy-client",
        });
        const comp = await worker.completeTask("t-any-indep", lease2.lease_token, {
          artifactId: "art-any-indep",
          artifactTitle: "Greet helper",
          contentRef,
          testEvidence: evidence,
          actualQuotaRatio: 0.01,
        });
        expect(comp.delivered).toBe(true);
        expect(comp.result?.status).toBe("completed");

        // 10. Next claim MUST NOT claim t-mac-only!
        const c3 = await worker.claimNext();
        expect(c3.claimed).toBe(false);

        TaskWorktreeRunner.cleanupTaskWorktree({ baseRepoDir: baseRepo, worktreeDir });
      } finally {
        await winHttp.close();
        await adminHttp.close();
        try { server.kill(); } catch { /* ignore */ }
        await new Promise((r) => setTimeout(r, 200));
        rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      }
    },
    30_000,
  );

  (hasRealCoreV12 ? test : test.skip)(
    "WindowsDevWorkerRuntime runs persistent loop, pushes cross-host remote_ref + diff_sha256 without Windows repo_path, verifies from independent Mac-side clone, and stops safely",
    async () => {
      const tmp = mkdtempSync(path.join(os.tmpdir(), "win-core-runtime-e2e-"));
      const dbPath = path.join(tmp, "core_runtime.sqlite");
      const cfgPath = path.join(tmp, "core_runtime.json");
      const adminTokFile = path.join(tmp, "core.tok");
      const winTokFile = path.join(tmp, "win.tok");
      const bareRemote = path.join(tmp, "remote.git");
      const baseRepo = path.join(tmp, "win-repo");
      const macVerifyRepo = path.join(tmp, "mac-verify-repo");
      const wtRoot = path.join(tmp, "worktrees");
      const stateFile = path.join(tmp, "runtime-state.json");
      const port = await findFreePort();

      writeFileSync(adminTokFile, "tok-core-rt-001", "utf8");
      writeFileSync(winTokFile, "tok-win-rt-001", "utf8");
      writeFileSync(
        cfgPath,
        JSON.stringify({
          env: "restricted",
          transport: "http",
          host: "127.0.0.1",
          port,
          db_path: dbPath,
          require_auth: true,
          client_tokens: { core: "tok-core-rt-001", windows_opencode: "tok-win-rt-001" },
          enable_google_drive: false,
          enable_google_ingestion: false,
          enable_channel_hub: false,
          enable_live_guardian_rpc: false,
        }),
        "utf8",
      );

      // Create simulated GitHub bare remote + Windows clone + independent Mac-side clone
      execFileSync("git", ["init", "--bare", bareRemote], { windowsHide: true });
      execFileSync("git", ["init", baseRepo], { windowsHide: true });
      execFileSync("git", ["-C", baseRepo, "remote", "add", "origin", bareRemote], { windowsHide: true });
      writeFileSync(path.join(baseRepo, "README.md"), "# Cross-Host Demo\n", "utf8");
      execFileSync("git", ["-C", baseRepo, "add", "-A"], { windowsHide: true });
      execFileSync(
        "git",
        ["-C", baseRepo, "-c", "user.name=Test", "-c", "user.email=test@local", "commit", "-m", "init"],
        { windowsHide: true },
      );
      execFileSync("git", ["-C", baseRepo, "push", "-u", "origin", "HEAD:refs/heads/main"], { windowsHide: true });
      execFileSync("git", ["clone", bareRemote, macVerifyRepo], { windowsHide: true });

      const server = spawn(
        PYTHON_EXE,
        [
          path.join(CORE_V12_ROOT, "scripts", "start_isolated_core_for_windows.py"),
          "--port",
          String(port),
          "--db-path",
          dbPath,
          "--token",
          "tok-win-rt-001",
          "--admin-token",
          "tok-core-rt-001",
          "--mirror-repo",
          bareRemote,
        ],
        {
          cwd: CORE_V12_ROOT,
          env: { ...process.env, PYTHONPATH: CORE_V12_ROOT, PYTHONDONTWRITEBYTECODE: "1", PYTHONUTF8: "1" },
          stdio: ["ignore", "pipe", "pipe"],
          windowsHide: true,
        },
      );

      const endpointUrl = `http://127.0.0.1:${port}/v1/rpc`;
      const adminHttp = new CoreHttpClient({ endpointUrl, tokenFile: adminTokFile, clientId: "core", timeoutMs: 10_000 });
      const winHttp = new CoreHttpClient({ endpointUrl, tokenFile: winTokFile, clientId: "windows_opencode", timeoutMs: 10_000 });

      try {
        await waitForHttpReady(adminHttp);
        await winHttp.connect();

        await adminHttp.call("delegation.submit", {
          task_id: "t-crosshost-1",
          recipient: "opencode",
          reason: "Cross-host verified task",
          summary: "Create cross-host math helper",
          target_host: "windows",
          harness: "opencode",
          selected_model: "gpt-6-luna",
          selected_effort: "low",
        });

        const client = new WindowsDevWorkerClient(winHttp, {
          workerId: "win-opencode-rt-01",
          capabilities: ["git", "unittest", "node", "bun", "powershell"],
          stateFilePath: stateFile,
          includeLocalRepoPath: false, // STRICT: NEVER send Windows local repo_path!
          githubRepoSlug: "naruru-1225/opencode-agy-client",
        });

        const opencodeExec = createOpenCodeDevWorkerExecutor({
          authorizedModels: ["gpt-6-luna"],
          runAgent: async (params) => {
            expect(params.model).toBe("gpt-6-luna");
            expect(params.effort).toBe("low");
            writeFileSync(path.join(params.worktreeDir, "mul.mjs"), "export const mul = (a, b) => a * b;\n", "utf8");
            writeFileSync(
              path.join(params.worktreeDir, "mul.test.mjs"),
              "import assert from 'node:assert/strict'; import { mul } from './mul.mjs'; assert.equal(mul(3, 4), 12); console.log('1 pass\\n0 fail');\n",
              "utf8",
            );
            return { exitCode: 0, output: "created mul.mjs and mul.test.mjs" };
          },
          testCommand: {
            executable: process.execPath,
            args: ["mul.test.mjs"],
            displayCommand: "bun mul.test.mjs",
          },
          pushRemote: "origin",
          githubRepoSlug: "naruru-1225/opencode-agy-client",
          includeLocalRepoPath: false,
        });

        let capturedEvidence: Record<string, unknown> | undefined;
        let capturedBranch = "";
        const runtime = new WindowsDevWorkerRuntime(client, {
          heartbeatIntervalMs: 60_000,
          pollIntervalMs: 60_000,
          leaseRenewIntervalMs: 60_000,
          baseRepoDir: baseRepo,
          worktreeParentDir: wtRoot,
          executor: async (ctx) => {
            capturedBranch = ctx.branch ?? "";
            const outcome = await opencodeExec.executor(ctx);
            if (outcome.status === "completed") {
              capturedEvidence = outcome.testEvidence as unknown as Record<string, unknown>;
            }
            return outcome;
          },
          isExecutorAvailable: opencodeExec.isAvailable,
        });

        await runtime.start();
        expect(runtime.isRunning).toBe(true);
        expect(runtime.currentHealth).toBe("healthy");

        const claimed = await runtime.pollOnce();
        expect(claimed).toBe(true);

        // Wait for in-flight task completion, then stop gracefully
        await runtime.waitForIdle();
        await runtime.stop();
        expect(runtime.isRunning).toBe(false);
        expect(runtime.activeTaskCount).toBe(0);

        // Verify CORE recorded task as completed with diff_sha256 & remote_ref and NO Windows repo_path
        const rec = await adminHttp.call<Record<string, unknown>>("delegation.get", { task_id: "t-crosshost-1" });
        expect(rec.status).toBe("completed");
        expect(capturedEvidence?.repo_path).toBeUndefined();
        expect(capturedEvidence?.diff_sha256).toMatch(/^[0-9a-f]{64}$/);
        expect(capturedEvidence?.remote_ref).toBe(`origin/${capturedBranch}`);

        // Simulate Mac CORE verifying commit & changed_files from its own independent clone via git fetch!
        execFileSync("git", ["-C", macVerifyRepo, "fetch", "origin", capturedBranch], { windowsHide: true });
        const commitSha = String(capturedEvidence?.commit_sha ?? "");
        execFileSync("git", ["-C", macVerifyRepo, "cat-file", "-e", `${commitSha}^{commit}`], { windowsHide: true });
        const filesInCommit = execFileSync(
          "git",
          ["-C", macVerifyRepo, "show", "--name-only", "--format=", commitSha],
          { encoding: "utf8", windowsHide: true },
        ).trim().split(/\r?\n/);
        expect(filesInCommit).toContain("mul.mjs");
        expect(filesInCommit).toContain("mul.test.mjs");
      } finally {
        await winHttp.close();
        await adminHttp.close();
        try { server.kill(); } catch { /* ignore */ }
        await new Promise((r) => setTimeout(r, 200));
        rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      }
    },
    30_000,
  );
});
