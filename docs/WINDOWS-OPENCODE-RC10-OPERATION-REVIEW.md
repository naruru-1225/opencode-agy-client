# Windows OpenCode — CORE RC10 Common Operation Review Final Acceptance & Rollout Readiness (RC-15 Candidate)

- **Date**: 2026-12-24
- **Repository / Branch**: `naruru-1225/opencode-agy-client` (`windows/guardian-binding-prep-20261218`)
- **Contract**: `core.operation_review.v1` over `core.ipc/v1.0`
- **CORE Endpoint**: `https://mac-mini.tail15d30f.ts.net:8443/v1/rpc` (existing Tailscale Serve HTTPS + Bearer `tokenFile`)
- **Production Status**: **NOT applied to production RC14** (opt-in via `core.operationReview.enabled: true`). Existing RC14 vendor, sessions, credentials, DPAPI key, memory, signed Guardian v0.1.0, and Mac CORE production settings are preserved untouched.

## 1. Permission Integration Hardening (`src/session-bridge.ts`)

Hardcoded placeholders from `5dcae8f` were removed and replaced with real, bound runtime signals:

- **`antigravityReview`**: resolved via `bridge.antigravityReviewResolver(reviewSnapshot)` (defaults strictly to `"unavailable"` when no proven native Antigravity review result exists for the exact operation; resolver errors fail safe to `"unavailable"`).
- **`requiresHumanApproval`**: derived from existing Safety Policy / operation boundary:
  `operationKind === "delete" || operationKind === "move" || hasWarning || sensitivity === "secret" || sensitivity === "unknown"`.
- **`humanApproved`**: `Boolean(entry.requestID)` — true **only** when OpenCode emitted a matching `permission.asked` event validated against this exact request (`sessionID`, `acpSessionId`, `toolCallId`, `requestDigest`, `policyRevision`, `bindingNonce`, `action`, `resources`) **before** `ctx.permission.assert()` resolved. Auto-allow rule resolution without a host prompt **never** satisfies mandatory human approval.
- **Snapshot-to-execution binding**: `computeOperationSnapshotDigest(buildReviewSnapshot()) === reviewedDigest` and `isApprovalCurrent()` are re-verified both immediately after the async CORE RPC and immediately before returning `allowOpt`.
- **OR-rule ticket handling**: when CORE is degraded/unavailable and the P1-08/C-04 OR rule allows via verified Antigravity internal review (`antigravity_review_passed`), the unused degraded CORE ticket is revoked (`revokeTicket`) while `callKey` is still marked consumed to prevent replay. When CORE allow is used (`core_operation_review_passed` or `both_reviews_passed`), the CORE ticket is atomically consumed via `consumeTicket()`.
- **No new AI judge / no competing permission engine**: strictly reuses existing `AgySessionBridge.handlePermissionRequest()`, `ctx.permission.assert()`, `CoreHttpClient`, and `CoreOperationReviewClient`.

## 2. Typecheck & Full Regression Suite (Host Environment)

- `npm run typecheck` (`tsc --noEmit`): **PASS** (exit 0)
- `bun test test/operation-review-client.test.ts`: **8 pass / 0 fail** (70 `expect()` calls)
- `bun test test/core-memory-outbox.test.ts` (host Python `C:\Python313\python.exe`): **9 pass / 0 fail** (36 `expect()` calls)
- **Full regression suite** (`bun test` on host environment matching RC14 baseline):
  - **532 pass / 0 fail** (89,133 `expect()` calls across 29 files, 42.18s)
  - Note: In the earlier sandboxed run (`524 pass / 7 fail`), all 7 failures were environment-only (`EPERM` on 4 Windows junction/symlink tests + `ENOENT` on `C:\Python313\python.exe` in 3 `core-memory-outbox` tests). Under the host environment, all 7 pass with **0 regressions**.

## 3. Isolated Final Acceptance Matrix

| # | Case | Result | Evidence / Scope |
| --- | --- | --- | --- |
| 1 | 正常な操作審査 | **PASS (isolated)** | `operation-review-client.test.ts` + live `operation.review_status` (`available: true`, `mode: "hybrid_direct"`) |
| 2 | 偽装操作種別拒否 (`read` + `rm -rf`) | **PASS (live + isolated)** | Live `AgySessionBridge.handlePermissionRequest()` → `reject_once` (`live_disguised_op_denied: true`) |
| 3 | 機密操作拒否 (`~/.ssh/id_rsa`, `.env`, `outbox-key.dpapi`) | **PASS (live + isolated)** | Live `AgySessionBridge.handlePermissionRequest()` → `reject_once` (`live_secret_denied: true`) |
| 4 | 本人承認境界（自動許可 ≠ 本人承認） | **PASS (isolated)** | `tc_secret_no_prompt` → `reject_once`; `tc_secret_prompted` (bound `permission.asked`) → `allow_once` |
| 5 | Antigravity 内部審査と CORE 審査の OR 条件 | **PASS (isolated)** | `tc_or_1` (Antigravity `allow` + CORE unreachable) → `allow_once`; degraded ticket revoked + `callKey` consumed |
| 6 | 明示拒否優先 | **PASS (isolated)** | `tc_deny_ag_1` (Antigravity `deny` + CORE `allow`) → `reject_once`; `disagreement` / `deny` never overridden |
| 7 | 再利用・対象変更拒否（1回消費・期限・一致） | **PASS (live + isolated)** | Live replay → `reject_once` (`live_replay_denied: true`); unit tests verify `ticket_already_consumed`, `ticket_expired`, `snapshot_mismatch` |
| 8 | CORE 通信障害時の安全な縮退 | **PASS (isolated)** | `tc_outage_1` (Antigravity unavailable + CORE error) → `reject_once`; never auto-allows |
| 9 | セッション取消し時の保留審査無効化 | **PASS (isolated)** | `invalidatePendingPermissionApprovals(sessionID)` revokes issued tickets (`ticket_revoked`) |
| 10 | 既存共有記憶・outbox・Quota 機能の保全 | **PASS (regression)** | Full suite **532 pass / 0 fail** including `core-memory-client`, `core-memory-lifecycle`, `core-memory-outbox`, `quota-bridge`, `quota-health` |
| — | Mac 速度優先設定 (`allowPrimaryComplete`, `enableFixedRuleFastpath`) 実機有効化後試験 | **PENDING (Mac owner enablement)** | Live `operation.review_status` reports `allowPrimaryComplete: false`, `enableFixedRuleFastpath: false`. Not marked complete. |

## 4. Notification & Mac Connectivity Contract

- **Endpoint**: `https://mac-mini.tail15d30f.ts.net:8443/v1/rpc` (Tailscale Serve HTTPS + existing Bearer `tokenFile`).
- **Reporting contract**: retains existing `core-shared-port.ts` `createTelemetryEvent()` / CORE IPC fault classification compatible with CORE's unified Discord + Telegram ChannelHub.
- **Zero secret duplication**: no Discord or Telegram bot tokens are stored or copied to Windows.

## 5. Production Backup, Opt-In Cutover, Health Check & Rollback (Owner Execution Only)

> **Do not apply to production RC14 without explicit owner approval.**

### Pre-cutover Backup
1. Confirm no active OpenCode GUI operation is mid-write.
2. Back up:
   - `C:\Users\naruk\.config\opencode\opencode.json`
   - `C:\Users\naruk\.config\opencode\service.json`
   - OpenCode SQLite DB (`opencode.sqlite`)
   - Existing task XML (`OpenCode-RC14-Protected-Backend`)
   - Confirm DPAPI key file `C:\Users\naruk\.config\opencode\rc14-private\outbox-key.dpapi` exists and is untouched.

### Opt-In Config (add only when owner enables RC10 review)
```json
"core": {
  "enabled": true,
  "endpointUrl": "https://mac-mini.tail15d30f.ts.net:8443/v1/rpc",
  "tokenFile": "<existing-bearer-token-file>",
  "clientId": "windows_opencode",
  "timeoutMs": 10000,
  "operationReview": {
    "enabled": true,
    "ticketTtlMs": 60000
  }
}
```

### Safe Cutover (Side-by-Side Vendor Staging)
1. Verify `agy-client-rc15-artifact\SHA256SUMS.txt` and `artifact-evidence.json`.
2. Unpack `opencode-agy-client-0.8.0.tgz` into a **new** versioned directory (e.g., `C:\Users\naruk\.config\opencode\vendor\agy-client-0.8.0-rc15`), leaving `agy-client-0.8.0-rc14` untouched.
3. Update `opencode.json` plugin path from `rc14` to `rc15` (optionally keeping `operationReview.enabled: false` for the first smoke restart).
4. Restart the backend cleanly via the existing protected launcher (`OpenCode-RC14-Protected-Backend`).

### Post-Apply Health Check
1. `/agy-status verbose`: verify Plugin `0.8.0`, `CORE memory writes: 0 conflicts, 0 rejected, 0 expired`, Quota healthy.
2. Confirm `operation.review_status` returns `available: true`, `authorizesExecution: false`.
3. Verify SQLite `PRAGMA integrity_check` is `ok` and session count matches pre-cutover backup.

### Disable RC10 Review Only (Degrade Without Rolling Back Vendor)
1. Set `core.operationReview.enabled` to `false` (or remove the `operationReview` block) in `opencode.json`.
2. Restart the backend cleanly via the protected launcher.

### Full Rollback to RC14
1. Restore `opencode.json` plugin path back to `C:\Users\naruk\.config\opencode\vendor\agy-client-0.8.0-rc14\node_modules\opencode-agy-client`.
2. Restart the backend cleanly via `OpenCode-RC14-Protected-Backend`.
3. Verify `/agy-status`, DB integrity, and session count. No Mac CORE change or rollback is required.

## 6. Production Wiring Final Check & RC15 Cutover Readiness

- **Approved source commit / package (unchanged)**:
  - Commit: `a66a75bfd1adac7bc1a480ec1b9bb6f80ce2aad6`
  - Package: `F:\naruk\デスクトップ\app_dev\LLMDevelop\agy-client-rc15-artifact\opencode-agy-client-0.8.0.tgz`
  - SHA-256: `6e756990061248a17885984872e68cee89de4fad6668a67fd754fbef6648e921` (`339,648 bytes`, `49 files`)
- **`antigravityReviewResolver` production wiring**:
  - `src/acp-client.ts` only confirms session mode (`currentModeId === "default"`), not a per-operation internal review verdict.
  - Therefore `bridge.antigravityReviewResolver` is intentionally **unset** in `src/index.ts` and defaults strictly to `"unavailable"` in `src/session-bridge.ts`. Unconnected internal review is never treated as passed.
- **Legacy `guardianReviewHook` coexistence**:
  - `coreOperationReviewClient` and `guardianReviewHook` are sequential, non-conflicting gates in `src/session-bridge.ts`; if either denies, the operation is denied. Production uses `guardian.enabled: false` when enabling `core.operationReview.enabled: true`.
- **Deployment & verification scripts** (under workspace `rc15-deployment\`):
  - `switch-to-rc15.ps1`: SHA-256 & commit check, side-by-side unpack into `vendor\agy-client-0.8.0-rc15`, pre-flight GUI/backend/SQLite/DPAPI check, backup (`opencode.json`, `service.json`, `opencode.sqlite`, task XML — live DB **never** overwritten on rollback), clean stop/start via `OpenCode-RC14-Protected-Backend`, automatic rollback on failure, `-DisableOperationReviewOnly`, and `-RollbackToRc14`.
  - `verify-rc15-core.ts`: CORE handshake, `operation.review_status` (flags `PENDING_MAC_ENABLEMENT` when Mac speed-first flags are false), Layer 0 Safety Policy denial, optional `--include-decision2-probe`, shared memory & quota capability preservation.
- **Dry-run & isolated verification**:
  - Real host `-DryRun` (`-EnableOperationReview`, `-DisableOperationReviewOnly`, `-RollbackToRc14`): **PASS** (`guiCount=0 cliCount=1 backendListening=True sqliteFound=True dpapiKeyExists=True`).
  - Isolated switch / RC10-disable / simulated-failure auto-rollback test: **PASS** (`AfterSwitch opReview=True`, `AfterDisable opReview=False`, `AfterRollback opReview=False dbPreserved=True`, 49 files unpacked side-by-side).
  - Live `verify-rc15-core.ts` (read-only, no Decision 2 probe): **`ok: true`**, `speedFirstStatus: "PENDING_MAC_ENABLEMENT"`.

### Commit-Pinned Owner Commands (Not Yet Executed on Production)

```powershell
# 1) Pre-flight dry-run
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -DryRun -EnableOperationReview

# 2) Production cutover (ONLY after owner approval; preserves RC14 & live SQLite DB)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -EnableOperationReview

# 3) Post-apply CORE verification (read-only; add --include-decision2-probe only when approved)
bun run "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\verify-rc15-core.ts"

# 4) Degrade: disable RC10 operation review only (keep RC15 vendor)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -DisableOperationReviewOnly

# 5) Full rollback to RC14 (live SQLite DB NOT overwritten)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -RollbackToRc14
```

## 7. RC16 Patch Candidate Cutover Readiness (`policyVerdict: "pass"` Fix)

- **Approved source commit / package (unchanged)**:
  - Commit: `2d4b1850ba5bfb4e5f69c21e4f5e86aa8d7648ab`
  - Package: `F:\naruk\デスクトップ\app_dev\LLMDevelop\agy-client-rc16-artifact\opencode-agy-client-0.8.0.tgz`
  - SHA-256: `e93e196f63ddac68132cf6ee81518f626042b1205c811968954daad990fdf89d` (`339,923 bytes`, `49 files`)
- **Full host regression suite (`2d4b185`)**:
  - `bun test` (host environment): **531 pass / 1 parallel-load timeout** (`code-mode-host.test.ts` at 5001.75ms vs 5000ms limit); re-running `test/code-mode-host.test.ts` standalone passed **4/4** (`1829.21ms`, total **532/532 effective PASS**, 0 regressions).
- **Parameterized deployment script** (`rc15-deployment\switch-to-rc15.ps1`):
  - Removed hardcoded `rc15` target / `rc14` rollback paths; now accepts `-TargetTag` (default `rc16`), `-RollbackTag` (default `rc15`), and `-RollbackToPrevious`.
  - Unpacks RC16 side-by-side into `vendor\agy-client-0.8.0-rc16`, preserving **both** RC15 and RC14 untouched.
  - On failure, restores pre-switch `opencode.json` (RC15) **without ever overwriting live SQLite DB**.
- **Dry-run & isolated verification**:
  - Host `-DryRun` (`-EnableOperationReview`, `-DisableOperationReviewOnly`, `-RollbackToPrevious` with `-TargetTag rc16 -RollbackTag rc15`): **PASS** (`guiCount=0 cliCount=1 backendListening=True sqliteFound=True dpapiKeyExists=True`).
  - Isolated switch / simulated-failure auto-rollback / explicit RC15 rollback: **PASS** (`rc14Ok=True`, `rc15Ok=True`, `dbPreserved=True`, 49 files extracted to `rc16`, explicit rollback switched cleanly to `rc15`).

### Commit-Pinned RC16 Owner Commands (Not Yet Executed on Production)

```powershell
# 1) Pre-flight dry-run (RC16 target, RC15 rollback)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -DryRun -EnableOperationReview -TargetTag rc16 -RollbackTag rc15

# 2) Production cutover to RC16 (ONLY after owner approval; preserves RC15, RC14 & live SQLite DB)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -EnableOperationReview -TargetTag rc16 -RollbackTag rc15

# 3) Post-apply verification (handshake, status, speed-first, Safety Policy, normal review, memory & Quota)
bun run "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\verify-rc15-core.ts" --include-decision2-probe

# 4) Degrade: disable RC10 operation review only (keep RC16 vendor)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -DisableOperationReviewOnly -TargetTag rc16 -RollbackTag rc15

# 5) Rollback to RC15 (default previous version; live SQLite DB NOT overwritten)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -RollbackToPrevious -TargetTag rc16 -RollbackTag rc15

# 6) Emergency rollback to RC14 (only if RC15 is also unusable; live SQLite DB NOT overwritten)
pwsh -NoProfile -File "F:\naruk\デスクトップ\app_dev\LLMDevelop\rc15-deployment\switch-to-rc15.ps1" -RollbackToRc14
```

## 8. Out-of-Scope / Preserved

- Production RC15 (`PID 22292`), RC14, existing sessions, memory, credentials, DPAPI key, signed Guardian v0.1.0, Mac CORE (`rc10-b40d744`): **untouched**.
- Windows Gemini / Antigravity connection repair & Helium HOLD release: **not started**.
- Subagents, Qwen, additional billing: **not used**.
