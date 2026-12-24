# Windows OpenCode — CORE RC10 Common Operation Review Integration

- **Date**: 2026-12-24
- **Repository / Branch**: `naruru-1225/opencode-agy-client` (`windows/guardian-binding-prep-20261218`)
- **Contract**: `core.operation_review.v1` over `core.ipc/v1.0`
- **CORE Endpoint**: `https://mac-mini.tail15d30f.ts.net:8443/v1/rpc` (existing Tailscale Serve HTTPS + Bearer tokenFile)
- **Production Status**: **NOT applied to production RC14** (opt-in via `core.operationReview.enabled: true`). Existing RC14 plugin, sessions, credentials, memory, and signed Guardian v0.1.0 are preserved untouched.

## Summary of Changes

1. **`src/operation-review-client.ts`** (new):
   - `CoreOperationReviewClient`: connects to `operation.review` and `operation.review_status` via the existing `CoreHttpClient` / `CoreIpcClient`. Zero independent AI judge on Windows.
   - `classifyOperationKind()`: strict classification into `read | create | edit | move | delete | shell`; rejects disguised shell commands (`rm`, `mv`, `;`, `|`, `>`, command substitution, write commands).
   - `inferOperationSensitivity()`: infers `secret` / `unknown` / `ordinary_personal` from command, target, and resources using `isSensitiveResource` plus credential/key/config patterns (never blindly hardcodes `ordinary_personal`).
   - Self-declared bypass flags (`owner_approved`, `internal_review_passed`, `is_antigravity`) are never sent.
   - Response validation enforces `contractVersion === "core.operation_review.v1"` and `authorizesExecution === false`; disagreement can never resolve to `allow`.
   - `isOwnerApprovalResolvableHold()`: strictly returns `true` only when every reason starts with `owner_approval_required:`. Non-approvable holds (`core_unavailable:*`, `disagreement_hold`, `guardian_risk_hold:high|critical`, `guardian_rpc_disabled_hold`, `sensitivity_blocked`) never map to approval prompts and fail closed to `deny`.
   - `OperationReviewLedger`: local single-use review ticket ledger enforcing:
     - Concurrent duplicate rejection (`beginCall` / `endCall`)
     - One-time consume (replay rejected)
     - TTL expiry (`DEFAULT_REVIEW_TICKET_TTL_MS = 60_000`)
     - Revocation (per-ticket, per-session, global on policy change)
     - Exact snapshot digest match (`sessionID`, `acpSessionId`, `toolCallId`, `toolName`, `action`, `operationKind`, `command`, `targetRef`, `targetRevision`, `cwd`, `policyRevision`, `sensitivity`)
   - `evaluateOperationReviewDecision()`: preserves explicit-deny precedence (host policy, Antigravity internal review, CORE `operation.review`, Guardian, explicit deny flag) and preserves the P1-08/C-04 OR rule (`antigravity_review_passed` OR `core_operation_review_passed` OR `guardian_review_passed`). Safe degradation on CORE outage never auto-allows.

2. **`src/session-bridge.ts`**:
   - Added `setCoreOperationReviewClient()` and optional `operationReviewHook`.
   - Wired `operation.review` directly into `AgySessionBridge.handlePermissionRequest()` right after `ctx.permission.assert()` succeeds and before returning `allowOpt`:
     - Builds exact `OperationReviewSnapshot` from the real tool call.
     - Prevents concurrent duplicate / replay calls via `ledger.beginCall()`.
     - Evaluates decision via `evaluateOperationReviewDecision()`.
     - Re-checks `isApprovalCurrent()` after the async RPC.
     - Consumes the single-use ticket (`ledger.consumeTicket()`) verifying exact snapshot digest match, expiry, and revocation.
     - Fails closed to `denyOpt` (or `cancelled`) on deny, non-approvable hold, replay, mismatch, or CORE outage.
   - Wired `invalidatePendingPermissionApprovals(sessionID)` to revoke pending tickets (`revokeSession` / `revokeAll`).

3. **`src/index.ts`**:
   - Opt-in wiring under `core.enabled === true` && `core.operationReview.enabled === true`.
   - Calls `coreOperationReviewClient.getStatus()` after handshake and reports `guardian_adapter` subsystem health.
   - On startup connection failure, still attaches the client so operations fail closed / safely degrade.

4. **`test/operation-review-client.test.ts`** (new):
   - Covers classification, sensitivity inference, hold classification, ledger invariants (1-time consume, expiry, revocation, snapshot mismatch, concurrency), OR-rule & explicit-deny precedence, contract/authority rejection, and real `AgySessionBridge.handlePermissionRequest()` routing.

## Verification Evidence

- **TypeScript**: `npm run typecheck` (`tsc --noEmit`) — PASS (exit 0).
- **Focused RC10 suite**: `bun test test/operation-review-client.test.ts` — 7/7 PASS (65 expect calls).
- **Isolated live Mac CORE RC10 probe** (Tailscale Serve HTTPS + existing Bearer `tokenFile`, no production changes):
  - `system.handshake`: `accepted: true`, `serverVersion: "core.service/0.2.0-rc6"`, `operation.review: true`, `operation.review_status: true`
  - `operation.review_status`: `available: true`, `mode: "hybrid_direct"`, `allowPrimaryComplete: false`, `enableFixedRuleFastpath: false`, `guardianRiskPolicy: "medium_context_aware"`, `decision2Configured: true`, `authorizesExecution: false`
  - Real `AgySessionBridge.handlePermissionRequest()` with `CoreHttpClient`:
    - Secret-path read (`~/.ssh/id_rsa`): `reject_once` (`secretPathDenied: true`)
    - Replay of same `toolCallId`: `reject_once` (`replayRejected: true`)
- **Full regression suite**: `bun test` — **524 pass / 7 fail** (531 tests across 29 files, 84,840 `expect()` calls). The 7 failures are all pre-existing environment limits: 4 known Windows junction/symlink `EPERM` tests (matching RC14 baseline `520 pass / 4 fail`) and 3 `core-memory-outbox` tests spawning `C:\Python313\python.exe` (`ENOENT` inside sandbox). **0 regressions.**

## Opt-In Configuration (Staging / Future Rollout)

Do **not** enable in production RC14 without explicit owner approval and signed artifact verification.

```json
{
  "core": {
    "enabled": true,
    "endpointUrl": "https://mac-mini.tail15d30f.ts.net:8443/v1/rpc",
    "tokenFile": "<absolute-path-to-existing-bearer-token-file>",
    "clientId": "windows_opencode",
    "timeoutMs": 10000,
    "operationReview": {
      "enabled": true,
      "ticketTtlMs": 60000
    }
  }
}
```

## Rollout Procedure (When Approved)

1. Verify Mac CORE RC10 `operation.review_status` is healthy and confirm whether speed-first flags (`allowPrimaryComplete`, `enableFixedRuleFastpath`) are enabled by the owner.
2. Back up `C:\Users\naruk\.config\opencode\opencode.json`, `service.json`, and SQLite DB before any vendor path switch.
3. Stage the new vendor directory alongside (never overwriting) `agy-client-0.8.0-rc14`.
4. Verify SHA-256 inventory of all changed files against the release commit.
5. Run an isolated disposable-profile smoke test against `https://mac-mini.tail15d30f.ts.net:8443/v1/rpc` before switching `opencode.json`.
6. Restart the backend cleanly and verify `/agy-status` and `operation.review_status`.

## Rollback Procedure

1. Revert `core.operationReview.enabled` to `false` (or remove the `operationReview` block) in `opencode.json`, **or** point the plugin path back to `C:\Users\naruk\.config\opencode\vendor\agy-client-0.8.0-rc14\node_modules\opencode-agy-client`.
2. Restart the Windows OpenCode backend via the existing protected launcher (`OpenCode-RC14-Protected-Backend`).
3. Confirm RC14 DB integrity, session count, and `/agy-status`.
4. No Mac CORE rollback is required because this integration makes zero changes to CORE.

## Preserved / Out-of-Scope Items

- Production RC14 vendor (`agy-client-0.8.0-rc14`): **untouched**
- Existing sessions, credentials, DPAPI key, shared memory, signed Guardian v0.1.0: **untouched**
- Windows Gemini / Antigravity connection repair & Helium HOLD release: **not started**
- Mac CORE production settings & speed-first enablement: **untouched**
- Paid/additional billing: **none**
