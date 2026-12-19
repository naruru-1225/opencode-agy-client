# `opencode-agy-client` `0.7.1-catalog.3` Rollout Preparation

Status: **isolated verification complete — NOT installed, NOT approved for production activation.**
This candidate only fixes stale ACP model catalog discovery/selection for `gemini-helium` (with all four variants) and explicitly keeps `gemini-helium` execution on **HOLD** (`model_not_accepted`).

## 1. Final Artifact and SHA-256

Directory: `C:\Users\naruk\AppData\Local\Temp\opencode\agy-071-final3-20261219-01\artifact\`

| Artifact | SHA-256 | Size / Contents | Flags |
| --- | --- | --- | --- |
| `opencode-agy-client-0.7.1-catalog.3.tgz` | `de6c8ee0ef181303331a178e1db35a56722c02612957258e5d2703afeb35dc32` | 24 files, 218,239 bytes | `offline: true`, `ignoreScripts: true`, `unsigned: true` |
| `agy-client-0.7.1-catalog.3-windows-bundle.tar.gz` | `c5e686e476ea1f0f12ae5f174fcf6300607bfba473a20013bdcb77abc3e62d5f` | 5,016 files, 13,121,108 bytes | `offline: true`, `ignoreScripts: true`, `unsigned: true` |

Base audited vendor snapshot inventory SHA-256 (verified by `scripts/build-catalog-backport.mjs`):
`80e3b9e6a6f6e836d2d79a0b8031c15e3c29e7f5d266f8a2127c0e741b4be618`

Source file SHA-256 pins verified before patching:
- `src/session-bridge.ts`: `396002dca5c8f49d1ff34a6b0d3746bc2e9cbea2b3072e9b42447715a047bf22`
- `src/index.ts`: `0ef88129f25423b41e3f9924ee40dd80e9ee2ad1a1ce487f5e9c43e8c0872219`
- `src/acp-client.ts`: `e6fb6b3c61f48cadcc108f4906b4bbb19956cf1f0ba5351521289c51469fb816`
- `package.json`: `87653c1e0e63376cdd60b0353412574b992909bf47ce6761904cf0c3fb25188a`

## 2. Change Diff Summary

### `0.7.1` (baseline) → `0.7.1-catalog.3` (3 files, +45 / -17 lines)
- `package.json`: version `0.7.1` → `0.7.1-catalog.3`.
- `src/index.ts` (+11 lines): registers `/agy-models-refresh` to call `bridge.probeCatalogAndHealth({ force: true })` without sending a model prompt.
- `src/session-bridge.ts` (49 changed lines):
  - Adds 24h TTL (`CATALOG_TTL_MS`) and treats missing, non-finite, `<= 0`, future, or `>= 24h` old timestamps as stale.
  - Allows stale catalog re-probe on startup and explicit forced refresh.
  - Rejects empty or malformed ACP catalog responses while retaining the existing stored catalog.
  - Persists `refreshedAt` on catalog writes.
  - **Helium execution HOLD** in `doStream`: matches `/^gemini-helium(?:-|$)/i` after `session_required`, allows pending local command replies (`consumePendingCommandReply`), and rejects all other execution requests with `model_not_accepted` **before** lazy fork or ACP process creation.

### `0.7.1-catalog.2` → `0.7.1-catalog.3` (2 files, +9 / -1 lines)
- `package.json`: version `0.7.1-catalog.2` → `0.7.1-catalog.3`.
- `src/session-bridge.ts`: +8 lines (the explicit Helium execution HOLD guard above).

## 3. Saved Verification Evidence

All tests ran offline/isolated with zero model prompts (`modelCalls: 0` / `modelPromptSent: false`).

1. **8-scenario backport unit test** (`bun scripts/test-catalog-backport.ts <catalog.3 candidate>`):
   - Result: PASS (`stale`, `fresh`, `future`, `no-connection`, `empty`, `malformed`, `failure`, `helium-execution-hold`).
   - Confirmed all 5 Helium IDs (`gemini-helium`, `-low`, `-medium`, `-high`, `-xhigh`) return `model_not_accepted` with `processCreations === 0`.
2. **Bundle unpack & integrity verification** (`agy-071-final3-verify-20261219-01/unpack-evidence.json`):
   - All 5,016 files matched `manifest.json` SHA-256 (`hashMismatches: 0`).
   - `bun` import of `node_modules/opencode-agy-client/src/index.ts` exited 0 (`loaded ["default"]`).
3. **Isolated OpenCode rollout & rollback** (`agy-071-final3-verify-20261219-01/rollout-evidence.json`):
   - `bootstrap` (baseline `0.7.1`): plugin active, Neon & Helium (4 variants) shown, session created.
   - `baseline` (stale cache lacking Helium): plugin active, Neon only (Helium absent), session retrieved (HTTP 200).
   - `bundle` (`0.7.1-catalog.3`): plugin active, Neon & Helium (`low`, `medium`, `high`, `xhigh`) shown, selected `gemini-helium` / `low` (HTTP 204).
   - `rollback` (baseline `0.7.1` restored): plugin active, session preserved (HTTP 200, `gemini-helium` / `low`).
4. **Reproducibility check** (`agy-071-final3-verify-20261219-01/extra-checks-evidence.json`):
   - Rebuilding from baseline via `scripts/build-catalog-backport.mjs` produced byte-identical SHA-256 hashes for all 24 package files.
5. **Rollback missing-model safety finding** (`agy-071-final3-verify-20261219-01/extra-checks-evidence.json`):
   - When baseline `0.7.1` lacks `gemini-helium` in its catalog, `doStream("gemini-helium-low")` **does invoke `createProcFn`** (`src/session-bridge.ts:3934`) before rejecting the model.
   - Therefore, rollback must include switching any session retaining `gemini-helium` away from Helium before sending a prompt.

## 4. Rollout Procedure (Requires Independent Review & Owner Approval)

1. Confirm independent review passed and owner explicitly approves switching the single plugin package reference.
2. Verify SHA-256 of `agy-client-0.7.1-catalog.3-windows-bundle.tar.gz` equals `c5e686e476ea1f0f12ae5f174fcf6300607bfba473a20013bdcb77abc3e62d5f`.
3. Extract into a **new** immutable directory outside the existing `agy-client-0.7.1` vendor directory (e.g., `...\vendor\agy-client-0.7.1-catalog.3\`). Do **not** overwrite or delete `agy-client-0.7.1`.
4. Verify extracted files against `manifest.json` (expect 5,016 files, 0 mismatches).
5. Back up `opencode.json` (only the plugin package reference will change).
6. Update **only** the `opencode-agy-client` `plugins[].package` entry to point to the new immutable directory; keep all plugin options, permissions, Safety settings, `mcpForward.enabled=false`, and MCP allowlists untouched.
7. Because OpenCode may reload watched config on save, treat saving `opencode.json` as activation. Do not stop/restart shared services unless the owner performs it.

## 5. Rollback Procedure

1. **Atomic, enforced rollback switch (replaces manual edit):**
   ```powershell
   node scripts/switch-catalog-package.mjs --config <opencode.json> --db <opencode.db> --target <path-to-agy-client-0.7.1> --require-stopped
   ```
   - `--require-stopped`: verifies `opencode-cli.exe` (or `opencode-cli`) is stopped before switching, eliminating live SQLite WAL/config TOCTOU races. (Exit `3`, `BACKEND_RUNNING` if still running.)
   - Optimistic concurrency check: re-hashes `opencode.json` immediately before atomic rename and aborts with exit `3` (`CONFIG_MODIFIED_CONCURRENTLY`) if another process modified it mid-switch.
   - Runs `inspectRollbackSafety(<opencode.db>)` **both before staging and immediately before atomic rename** whenever the target package lacks the pre-spawn Helium execution HOLD.
   - Exit `2` (`ROLLBACK_BLOCKED` / `ROLLBACK_ABORTED_TOCTOU`): refuses to modify `opencode.json`. Have the owner switch the listed sessions in `session_v2`/`session` away from `gemini-helium` to another approved model (preserving session history and content), then re-run.
   - Exit `0` (`SWITCHED`): backup written, only `plugins[].package` updated atomically, all other options untouched.
   - Exit `1`: fail-closed on missing DB/config/invalid JSON without modifying `opencode.json`.
   - Note: SQLite WAL files (`-wal`/`-shm`) must be kept alongside `opencode.db` if copying a DB for testing.
   - Scope limit: this technically enforces the rollback gate for the standard switch script with `--require-stopped`, not arbitrary manual edits to `opencode.json` or live writes bypassing the script.
   - `scripts/verify-catalog-backport-isolation.mjs` sends `Connection: close` and destroys child stdio pipes / unrefs managed children so the test runner exits cleanly without dangling handles.
2. Preserve both package directories, DB/cache, sessions, and logs/evidence for audit.

### Scope Decision: `0.7.1-catalog.3` vs Stop-on-Deny Fix
- Keep `0.7.1-catalog.3` as a **catalog-only minimal patch** (3 files, +45 / -17 lines, verified reproducible and unpacked).
- Do **not** mix the stop-on-deny continuation fix (`src/session-permissions.ts` + `src/session-bridge.ts`) into the `0.7.1` catalog patch; it lives on `windows/guardian-binding-prep-20261218` (`0.8.0` line) for clean separation and independent review.

## 6. Owner Operations & Approvals Required

- Independent review sign-off on `0.7.1-catalog.3` and its 3-file diff.
- Explicit owner approval to install into a new immutable vendor directory and change the single `plugins[].package` reference in `opencode.json`.
- Owner decision if/when to restart OpenCode desktop/backend (do not assume hot reload).
- Separate future approval for:
  - Signing / formal release key creation (artifact is currently `unsigned: true`).
  - Lifting the `gemini-helium` execution HOLD (requires proven tool/FS/shell/MCP/skill/external-data isolation boundary).
  - Switching to `0.8.0` or enabling Guardian RPC.

## 7. Post-Update Minimal Acceptance Test

1. Confirm `/api/plugin` reports `opencode-agy-client` active from the `agy-client-0.7.1-catalog.3` path.
2. Confirm `/api/model` lists `gemini-helium` with all 4 variants (`low`, `medium`, `high`, `xhigh`) without sending any model prompt.
3. Confirm existing plugin options (`codeMode`, `mcpForward.enabled=false`, `skills`, permissions) are unchanged.
4. Confirm existing sessions load cleanly (HTTP 200).
5. Confirm sending a test command `/agy-models-refresh` updates catalog freshness without sending a prompt.
6. Confirm Helium execution remains rejected with `model_not_accepted` (do not send a real Helium prompt unless HOLD is formally lifted).
