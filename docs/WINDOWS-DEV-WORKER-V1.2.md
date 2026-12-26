# Windows OpenCode — Formal Development Worker v1.2 & RC17 Rollout Readiness

- **Date**: 2026-12-27
- **Repository / Branch**: `naruru-1225/opencode-agy-client` (`windows/dev-worker-v1.2-20261227`)
- **CORE Reference Contract**: `naruru-1225/CORE` (`feat/core-router-foundation-20261220` @ `f1fc9ff`)
- **Production Status**: **NOT applied to production RC16** (`2d4b185` / PID `35388` / Port `28894` preserved untouched). Opt-in via `core.devWorker.enabled: true`.

## 1. Persistent Worker Runtime (`src/dev-worker-v12.ts` & `src/index.ts`)

- **`WindowsDevWorkerRuntime`**:
  - Periodic `delegation.heartbeat` & connection health monitoring (`healthy` / `degraded`).
  - Startup reconciliation (`reconcileOnStart()`): recovers unexpired persisted leases via `renewLease()`, discards expired/finished leases cleanly without duplicate execution.
  - Continuous `delegation.claim_next` polling (`pollOnce()`) with bounded concurrency (`maxConcurrentTasks`).
  - Strict eligibility gate (`validateClaimedTaskEligibility()`): enforces `target_host` (`windows`/`any`, rejects `mac`), `harness`, `required_capabilities`, **Luna-only for Mofuta/CORE feature creation**, HOLD/forbidden model rejection (`qwen`, `helium`, `claude`, `dots`), and autonomous `xhigh`/`max` → `delegation.wait_approval`.
  - Automatic lease renewal (`startLeaseAutoRenew()`) with immediate `AbortController.abort()` on lease loss (`FORBIDDEN`/expired) so work stops safely without committing on a lost lease.
  - Per-task isolated git worktree (`TaskWorktreeRunner`), real test execution, commit, optional remote branch push (`pushRemote`), and dirty-tree protection on cleanup.
  - Periodic offline outbox flush (`flushOutbox()`) with `idempotencyKey` deduplication.
  - **`createOpenCodeDevWorkerExecutor()` wired in `src/index.ts`**:
    - Reuses existing OpenCode CLI / session execution (`opencodeExecutable`, `authorizedModels`, `operationReviewClient`, `pushRemote`, `githubRepoSlug`).
    - Enforces Luna-only for Mofuta/CORE feature creation; if authorized Luna is unavailable on Windows, transitions to `waiting_approval` (`luna_authorized_path_unavailable_hold`) and **never** substitutes another model/auth route.
  - **No-claim guard (`canExecuteTasks` / `isExecutorAvailable`)**:
    - When no authorized executor (`baseRepoDir`, `worktreeParentDir`, `opencodeExecutable`, non-empty `authorizedModels`) is ready, `WindowsDevWorkerRuntime` reports `online: false` and **never calls `delegation.claim_next`** — preventing unexecutable task grabs.
  - Safe graceful shutdown (`waitForIdle()` / `stop()`), wired into plugin `dispose()` in `src/index.ts` (sends `online: false` heartbeat on stop).

## 2. Cross-Host Artifact Verification (CORE `0443bb6` Aligned)

- Never sends Windows local `repo_path` to remote Mac CORE (`includeLocalRepoPath: false` by default).
- Sends full cross-host verifiable `TestEvidence`:
  - `command`, `exit_code`, `passed_count`, `failed_count`
  - `log_excerpt`, `log_sha256`
  - `diff_excerpt`, `diff_sha256`
  - `commit_sha`, `artifact_digest`, `changed_files`, `remote_ref` (e.g. `origin/task/<task_id>`)
  - `content_ref` (`github:<owner>/<repo>@<commit_sha>`)
- Verified in `test/dev-worker-v12.test.ts`: Windows worker pushes `task/t-crosshost-1` to a bare remote, completes via CORE `0443bb6` without `repo_path`, and an independent Mac-side clone (`mac-verify-repo`) verifies `git fetch` + `git cat-file -e <commit_sha>^{commit}` + `changed_files`.

## 3. Verification Results

- **TypeScript**: `npm run typecheck` (`tsc --noEmit`) — **PASS** (exit 0).
- **Focused v1.2 + Real Isolated CORE `f1fc9ff` (`start_isolated_core_for_windows.py --mirror-repo`) E2E**: `bun test test/dev-worker-v12.test.ts` — **7 pass / 0 fail** (79 `expect()` calls, `9.45s`), verifying separate admin/worker tokens, least-privilege enforcement, server-side Mac git mirror verification (`allowed_git_repos`), no-claim when executor unavailable, and Luna-only HOLD.
- **Full Regression Suite (Clean Host Run, Zero Relaxation)**: `bun test` — **539 pass / 0 fail** (88,253 `expect()` calls across 30 files, `67.59s`).
  - Root cause of earlier 1-test timeout (`code-mode-host.test.ts` 5002ms vs 5000ms): CPU/I/O contention from running PowerShell isolated scripts concurrently with `bun test`. Without concurrent load, `code-mode-host.test.ts` completes in `2823ms` (no test timeout or assertion was relaxed).

## 4. Real-Machine Integration Status & Explicit HOLDs

- **Same-host real CORE `0443bb6` HTTP + Bearer E2E**: **PASS** (full lifecycle + cross-host bare remote clone verification).
- **Cross-machine live Mac isolated CORE (`127.0.0.1:18765`)**: **PENDING OWNER TUNNEL / MAC RC11 ROLLOUT** — per Mac handoff §4 (`0443bb6`), Mac's isolated CORE binds strictly to Mac loopback `127.0.0.1:18765` and existing Tailscale Serve (`8443 -> 8765`) must not be modified without owner approval. Once the owner opens a temporary SSH tunnel (`ssh -L 18765:127.0.0.1:18765 <mac-tailscale-host>`) or deploys CORE RC11, Windows connects directly with zero code changes.
- **Live External AI Agent Development Execution**: **HOLD** — production RC16 profile/credentials are not reused, and Windows Gemini/Antigravity repair & Helium/Claude/Dots/M09 HOLDs remain out of scope. Normal test execution is explicitly distinguished from live AI agent execution.

## 5. RC17 Side-by-Side Rollout & RC16 Rollback (Owner Execution Only)

> **Do not apply until Mac CORE RC11 (v1.2) is deployed and owner approves.**

```powershell
# 1) Pre-flight dry-run (RC17 target, RC16 rollback; preserves RC16/RC15/RC14 & live SQLite DB)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" `
  -DryRun -EnableOperationReview `
  -TargetTag rc17 -RollbackTag rc16 `
  -ArtifactDir "F:\naruk\デスクトップ\app_dev\LLMDevelop\agy-client-rc17-artifact" `
  -ExpectedCommit "<RC17_COMMIT_SHA>" `
  -ExpectedSha256 "<RC17_TGZ_SHA256>"

# 2) Side-by-side RC17 cutover (after owner approval)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" `
  -EnableOperationReview `
  -TargetTag rc17 -RollbackTag rc16 `
  -ArtifactDir "F:\naruk\デスクトップ\app_dev\LLMDevelop\agy-client-rc17-artifact" `
  -ExpectedCommit "<RC17_COMMIT_SHA>" `
  -ExpectedSha256 "<RC17_TGZ_SHA256>"

# 3) Opt-in devWorker in opencode.json (only after Mac CORE RC11 is live):
#    "core": { ..., "devWorker": { "enabled": true, "workerId": "win-opencode-01", "githubRepoSlug": "naruru-1225/opencode-agy-client" } }

# 4) Rollback to RC16 (live SQLite DB NOT overwritten)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" `
  -RollbackToPrevious -TargetTag rc17 -RollbackTag rc16
```
