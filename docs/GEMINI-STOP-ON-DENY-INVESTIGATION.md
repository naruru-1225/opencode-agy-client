# Investigation: Gemini Stopping After Permission Denial in OpenCode/ACP

Status: **fixed on `windows/guardian-binding-prep-20261218` (synthetic tests PASS; live ACP acceptance pending).**

## Problem Summary
When running Gemini via OpenCode + `opencode-agy-client` + ACP, a permission denial (e.g., command outside sandbox) can terminate the entire task turn. By contrast, official Antigravity GUI continues independent tasks cleanly after an individual operation failure or denial.

## Root Cause Classification
Evidence in `src/acp-client.ts`, `src/session-bridge.ts`, and `src/session-permissions.ts` shows this is **primarily an OpenCode / `opencode-agy-client` / ACP bridge control issue** (not purely model behavior), with one model-output interaction condition:

1. **Permission denial propagation (`src/acp-client.ts:74-85, 387-400`; `src/session-bridge.ts:1574-1576, 1721-1734`)**
   - When `permission.assert()` rejects and a `reject_once` option exists, the bridge returns `{ outcome: "selected", optionId: denyOpt.optionId }` and records `s.activeTurn.lastPermissionDenial`.
   - When no `reject_once` option exists, approval expires/is stale, or `onPermissionRequest` is absent, it returns `{ outcome: "cancelled" }`.
   - Native `delete`/`move` callback rejection returns `denyOpt ?? { outcome: "cancelled" }` immediately **without** setting `lastPermissionDenial`.

2. **Error classification (`src/session-permissions.ts:196-207`)**
   - `classifyPermissionAssertError()` maps unknown tags/errors to `kind: "declined"`. Only `"blocked"` and `"corrected"` are eligible for auto-continuation.

3. **Turn completion & auto-continuation gate (`src/session-bridge.ts:2920-2931`)**
   - Synthetic continuation (`bridge.ctx.session.synthetic({ ..., delivery: "queue", resume: true })`) only fires when **all** of these hold:
     - `denial.kind === "blocked" || denial.kind === "corrected"` (`"declined"` stops the turn).
     - `!turn.hasTextAfterLastPermissionDenial` (if the model outputs any non-whitespace chunk after the denial, continuation is skipped).
     - `!turn.cancelled && !turn.abortedOnApiError` (if ACP reports `stopReason === "cancelled"`, continuation is skipped).
     - `mapped.unified === "stop" || rawFinish === "end_turn"`.
     - `(s.permissionAutoContinuesInUserTurn ?? 0) < 1` (**hard cap of 1 auto-continue per user turn**; a second denial in the same turn always stops with `buildPermissionStopNotice(denial)`).

4. **Exception handling (`src/session-bridge.ts:2933-2941`)**
   - If `liveProc.prompt()` rejects with an error, a cancelled turn finishes with `"cancelled"/"stop"`, and any other error terminates the stream via `finishControllerWithError` and clears `s.activeTurn`.

## Implemented Fix Summary
- Added deterministic `permissionDenialFingerprint(action, tool, resources, input)` and `MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN = 3` in `src/session-permissions.ts`.
- Extended `buildPermissionContinuationPrompt(denial, previouslyDenied)` to remind the model of all previously denied ops in the current user turn (do not retry or circumvent).
- In `src/session-bridge.ts`:
  - Track `deniedPermissionFingerprintsInUserTurn`, `continuedPermissionFingerprintsInUserTurn`, and `deniedPermissionSummariesInUserTurn` on `BridgeSession` (reset on new user turn / session reset; preserved across history rebuild on continuation turns).
  - Record `lastPermissionDenial` (`kind: "blocked"`) and fingerprint on native `delete`/`move` callback refusal.
  - Short-circuit repeated requests matching an already-denied fingerprint in the same user turn without re-asserting OpenCode/user permission.
  - Fixed a real bug at turn completion: check `!cancelled` (covering both `turn.cancelled` and ACP `stopReason === "cancelled"`) instead of only `!turn.cancelled`, because `mapAcpStopReason("cancelled").unified` returns `"stop"`.
  - Allow up to `MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN` (3) distinct policy/corrected denials to auto-continue per user turn while stopping immediately on repeated identical operations, `Permission.DeclinedError`, ambiguous `cancelled`, API/transport errors, global block, or cooldown.
- **Quota impact note:** each auto-continuation triggers an additional external model turn via `ctx.session.synthetic({ delivery: "queue", resume: true })` (capped at 3 distinct continuations per user turn).

## Verification
- `bun test test/permission-continuation.test.ts`: **6/6 pass** (29 assertions).
- `npm run typecheck`: **PASS** (0 errors).
- Targeted regression (`guardrails`, `prompt-guard`, `permission-continuation`, `review-mode-catalog`, `guardian-binding`): **216/218 pass** (all permission/continuation/guardrail tests pass; 2 unrelated pre-existing failures on Windows sandbox temp-dir MCP handover and symlink privilege).
