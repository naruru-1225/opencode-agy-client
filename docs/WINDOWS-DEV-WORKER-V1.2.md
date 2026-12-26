# Windows OpenCode — Formal Development Worker v1.2 Integration

- **Date**: 2026-12-27
- **Repository / Branch**: `naruru-1225/opencode-agy-client` (`windows/dev-worker-v1.2-20261227`)
- **CORE Reference Contract**: `naruru-1225/CORE` (`feat/core-router-foundation-20261220` @ `0e12690ec9d55ea9e7cacd8c2767665c911670f0`)
- **Production Status**: **NOT applied to production RC16** (`2d4b185` / PID `35388` / Port `28894` preserved untouched). Opt-in via `core.devWorker.enabled: true`.

## 1. Implementation Summary

- **`src/dev-worker-v12.ts`** (new):
  - `WindowsDevWorkerClient`: formal v1.2 IPC worker reusing existing `CoreHttpClient` / `CoreIpcClient` (`core.ipc/v1.0` + Bearer auth):
    - `sendHeartbeat()`: `delegation.heartbeat` with strict Windows host binding (`host: "windows"`, `harness: "opencode"`, `capabilities`, `ttl_seconds`). Rejects host spoofing locally and relies on CORE's `validate_client_host_binding`.
    - `claimNext()`: `delegation.claim_next` with `worker_id`, `host: "windows"`, `harness: "opencode"`, `recipient: "opencode"`.
    - `renewLease()` + `startLeaseAutoRenew()`: `delegation.renew_lease` for long-running tasks.
    - `reportProgress()` / `waitApproval()` / `completeTask()` / `failTask()` / `cancelTask()`.
  - `validateClaimedTaskEligibility()`:
    - Verifies `target_host` (`windows` or `any`, rejects `mac`), `harness`, `required_capabilities`.
    - Enforces **Luna-only** for Mofuta / CORE feature creation tasks (`isMofutaOrCoreCreationTask`) regardless of the model authoring this code.
    - Rejects HOLD / forbidden models (`qwen`, `helium`, `claude`, `sonnet`, `opus`, `dots`, `busuke`).
    - Flags autonomous `xhigh` / `max` Effort as `requiresApproval: true`.
  - `TaskWorktreeRunner`:
    - Creates per-task isolated git worktrees (`git worktree add -b task/...`).
    - Executes real test commands, computes `log_sha256 = sha256(log_excerpt)`, commits on the task branch (`commit_sha`), collects `changed_files`, and builds cross-machine verifiable `content_ref` (`github:<owner>/<repo>@<commit_sha>` or `commit:<sha>`).
    - **Cross-machine path safety**: strips Windows-local `repo_path` by default (`includeLocalRepoPath: false`) so remote Mac CORE never attempts to read Windows filesystem paths.
    - Protects dirty/uncommitted worktrees by default on cleanup.
  - `DevWorkerDurableState`:
    - Atomic JSON persistence (temp file + rename) for active leases and offline outbox (`pendingOutbox` + `sentKeys`).
    - `recoverOnRestart()`: resumes still-valid leases without duplicate claim and discards expired leases for CORE reclaim.
    - `flushOutbox()`: FIFO idempotent replay on reconnect with deduplication via `idempotencyKey`.
- **`src/index.ts`**:
  - Opt-in initialization under `core.enabled === true && core.devWorker.enabled === true` (disabled by default; zero impact on RC16).
  - On connect, if `delegation.heartbeat` is advertised, recovers local state, registers heartbeat, and flushes queued offline updates.
- **`test/dev-worker-v12.test.ts`** (new):
  - Covers all v1.2 constraints, durable state / offline outbox / restart recovery, isolated git worktree execution + evidence collection, and **real isolated CORE `0e12690` HTTP + Bearer E2E acceptance**.

## 2. Cross-Machine Artifact & Evidence Handoff (Mac Coordination Note)

- Because Mac CORE cannot read Windows local paths (`F:\...`), `WindowsDevWorkerClient` defaults to `includeLocalRepoPath: false` and sends:
  - `content_ref`: `github:<owner>/<repo>@<commit_sha>` (or `commit:<commit_sha>`)
  - `test_evidence`: `{ command, exit_code, passed_count, failed_count, artifact_digest, log_excerpt, log_sha256, changed_files, commit_sha }` (omitting `repo_path`).
- This is **100% compatible with the frozen v1.2 contract** (`repo_path` is optional in `TestEvidence`).
- **Optional future enhancement (non-breaking)**: if Mac CORE later wants to verify remote Windows commits directly via GitHub API / `git fetch`, `content_ref` (`github:<owner>/<repo>@<commit_sha>`) + `commit_sha` + `changed_files` already provide the exact coordinates without changing the v1.2 schema.

## 3. Verification Results

- **TypeScript**: `npm run typecheck` (`tsc --noEmit`) — **PASS** (exit 0).
- **Focused v1.2 + Real Isolated CORE `0e12690` E2E**: `bun test test/dev-worker-v12.test.ts` — **5 pass / 0 fail** (60 `expect()` calls, 3.90s):
  - Pre-heartbeat `claim_next` rejected (`host_offline:windows:opencode`)
  - Host spoofing (`windows_opencode` → `host: "mac"`) rejected (`FORBIDDEN`)
  - Valid Windows heartbeat registered (`authenticated_client_id: "windows_opencode"`)
  - Windows (`t-win-dev`) & OS-agnostic (`t-any-indep`) claimed; Mac-only (`t-mac-only`) never claimed
  - Forged lease token rejected (`FORBIDDEN`); valid `delegation.renew_lease` & `delegation.progress` passed
  - `delegation.wait_approval` released lease without blocking `t-any-indep`
  - Isolated git worktree small dev task (`greet.mjs` + `greet.test.mjs`) → real test execution → git commit → structured `TestEvidence` (`log_sha256`, `commit_sha`, `changed_files`, `github:...`) → `delegation.complete` returned `status: "completed"`
  - Offline outbox queueing, restart recovery (valid lease kept, expired lease discarded), and deduplicated FIFO replay verified
- **Mac CORE Connectivity Check (read-only)**:
  - `https://mac-mini.tail15d30f.ts.net:8443/v1/rpc` (`rc10-b40d744`): reachable, `delegation.heartbeat` / `delegation.claim_next` / `delegation.renew_lease` / `delegation.wait_approval` are `false` (expected until Mac upgrades from RC10.1 to v1.2).
- **Unverified / HOLD items (explicitly distinguished)**:
  - Cross-machine live E2E against Mac-hosted isolated CORE v1.2: **PENDING** (Mac isolated server is on Mac loopback `127.0.0.1:18765`, not exposed via Tailscale; Mac production is still `rc10-b40d744`).
  - Live external AI agent execution on Windows isolated profile: **HOLD** (production RC16 profile/credentials must not be reused or mutated, and Windows Gemini/Antigravity repair & Helium/Claude/Dots HOLDs are out of scope).
- **Full RC16 Regression Suite**: see final report (0 regressions).

## 4. Rollout & Rollback (When Approved After Mac v1.2 Deployment)

1. Do **not** deploy until Mac CORE v1.2 (`delegation.heartbeat`, `delegation.claim_next`, `delegation.renew_lease`, `delegation.wait_approval`) is deployed and owner approves.
2. Package into a new side-by-side vendor directory (`vendor\agy-client-0.8.0-rc17`), preserving RC16 / RC15 / RC14 and live SQLite DB.
3. Enable opt-in in `opencode.json` under `core.devWorker`:
   ```json
   "devWorker": {
     "enabled": true,
     "workerId": "win-opencode-01",
     "capabilities": ["git", "unittest", "node", "bun", "powershell"],
     "heartbeatTtlSeconds": 300,
     "githubRepoSlug": "naruru-1225/opencode-agy-client"
   }
   ```
4. **Disable dev worker only**: set `core.devWorker.enabled: false` and restart backend via `OpenCode-RC14-Protected-Backend`.
5. **Full rollback to RC16**: point `opencode.json` plugin path back to `vendor\agy-client-0.8.0-rc16\node_modules\opencode-agy-client` and restart backend (never overwrite live SQLite DB).
