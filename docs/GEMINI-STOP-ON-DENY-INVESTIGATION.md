# Investigation: Gemini Stopping After Permission Denial in OpenCode/ACP

Status: **source-code root cause identified — formal fix pending (no permission relaxation applied).**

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

## Direction for Future Formal Fix (Do Not Relax Permissions)
- Distinguish a single denied tool call (`reject_once`) from a session/turn cancellation (`cancelled`).
- Ensure denials that should allow independent work to continue are propagated as recoverable tool-level errors rather than session stops, while **never** retrying, circumventing, or weakening the denied operation.
- Review the `declined` classification and the hard cap of `permissionAutoContinuesInUserTurn < 1` so multiple independent denied calls do not abort unrelated permitted work.
- Add targeted tests verifying that a denied operation fails closed while unrelated permitted operations in the same plan still proceed.
