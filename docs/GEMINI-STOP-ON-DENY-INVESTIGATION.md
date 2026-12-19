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
- **Deterministic dedup & cross-tool target matching (`src/session-permissions.ts`):**
  - `permissionDenialFingerprint(action, tool, resources, input)` for exact op dedup.
  - `canonicalizeTargetForDenial`, `extractCanonicalDenialTargets`, and `findCrossToolDeniedTargetMatch` normalize paths (including `fs.realpathSync` when present on disk, `./../` traversal, `/` vs `\`, Windows case) and URLs.
  - Blocks cross-tool / alternate-expression mutating retries (e.g., `write_file` or `shell` targeting a path/child whose `edit` was denied) while keeping `read` allowed when only mutating was denied.
  - Blocks read/list/search and chained shell (`&&`, `||`, `;`, `|`) retries against a denied read path or its child paths, without blocking sibling paths sharing a string prefix (e.g., `secret2`).
  - Honest scope limit: does not claim to detect arbitrary obfuscated or dynamically constructed shell scripts.
- **Progress-aware continuation control (`src/session-bridge.ts`):**
  - `MAX_DISTINCT_PERMISSION_CONTINUES_PER_TURN = 3` (stalled / no-progress cap) and `MAX_TOTAL_PERMISSION_CONTINUES_PER_TURN = 6` (absolute per-turn quota ceiling).
  - Counts **unique, non-denied, non-error** completed tool calls via `deniedToolCallIdsInUserTurn` and `countedCompletedToolCallIdsInUserTurn` so denied or duplicate `toolCallId` notifications cannot falsely reset the stalled counter.
  - Tracks `deniedPermissionFingerprintsInUserTurn`, `continuedPermissionFingerprintsInUserTurn`, `deniedPermissionSummariesInUserTurn`, and `deniedPermissionTargetsInUserTurn` on `BridgeSession` (reset on new user turn / session reset; preserved across history rebuild on continuation turns).
  - Records `lastPermissionDenial` (`kind: "blocked"`) and canonical targets on native `delete`/`move` callback refusal.
  - Short-circuits exact repeated and cross-tool matching retries without re-asserting OpenCode/user permission.
  - Fixed turn-completion bug: checks `!cancelled` (covering both `turn.cancelled` and ACP `stopReason === "cancelled"`) because `mapAcpStopReason("cancelled").unified` returns `"stop"`.
  - Preserves existing tested contracts: `Permission.DeclinedError` (explicit user decline / unknown fail-closed error) stops silently (`guardrails.test.ts:9377`), and `hasTextAfterLastPermissionDenial` skips duplicate continuation when the assistant already answered (`guardrails.test.ts:9400`).
- **Quota impact note:** each auto-continuation triggers an additional external model turn via `ctx.session.synthetic({ delivery: "queue", resume: true })` (max 3 stalled, max 6 total per user turn).

## Verification
- `bun test test/permission-continuation.test.ts`: **11/11 pass** (51 assertions).
- `npm run typecheck`: **PASS** (0 errors).
- `git diff 4271cb7..HEAD --stat`: confirms handover/symlink code was not modified; prior 2 failures (`guardrails.test.ts:1523`, `guardrails.test.ts:1599`) are unrelated/environment-dependent (Windows sandbox junction privilege).
