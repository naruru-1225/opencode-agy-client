# 0.8.0 Option B Acceptance & Cutover Record (2026-12-20)

- Branch: `windows/guardian-binding-prep-20261218`
- Tested HEAD: `d4aad5a`
- Current production plugin: `0.7.1-catalog.4` (unchanged; 312 sessions, detached backend PID `39452` / port `28894`, Quota Bridge `43971`)
- Candidate: `0.8.0` RC-2 (Option B: pre-spawn Helium execution HOLD kept active)

## 1. Owner SyntheticAcp GUI Rejection Test — PASS

Verified from isolated DB `C:\Users\naruk\AppData\Local\Temp\opencode\agy-080-gui-accept-profile\data\opencode\opencode.db` (`session_v2`: `ses_d6ebe8e29ffdh7HAk8WympdJAx`):

- **User prompt**: `write file` (`msg_29155bd80001eoLuIm0HpEMpms`).
- **Owner Reject action**: `write` tool `syn_write_1797734645889` (`File blocked_write.txt`) paused from `1797734645908` to `1797734648868` (~2.96s awaiting owner click) and completed with `state.status = "error"` (`{"status":"failed","title":"File blocked_write.txt"}`).
- **`Permission.DeclinedError` propagation & continuation count**: Exactly **1** `synthetic` continuation message (`msg_29155cc1f001boCihdEgwPeYUg`, `description: "opencode-agy-client permission decline recovery"`).
- **Independent task completion**: Assistant output (`msg_29155cc4c001rQ2yBXUJ53d985`):
  - `Skipped blocked_write.txt because permission was declined.`
  - `INDEPENDENT_TASK_DONE`
  - Final idle state: `outcome: "succeeded"`.
- **Side-effect & bypass check**: `blocked_write.txt` does **not** exist (`Test-Path` = `False`). No retry or alternate tool call occurred (`ordinal: 0` only).
- **Scope note**: SyntheticAcp GUI acceptance confirms real GUI -> OpenCode -> `AgySessionBridge` decline propagation and continuation. It does **not** lift Helium HOLD or close upstream `agy` holds below.

## 2. 0.8.0 RC-2 Integrity & Helium HOLD

- **Artifact**: `C:\Users\naruk\AppData\Local\Temp\opencode\agy-080-rc-20261220-02\artifact\opencode-agy-client-0.8.0.tgz`
- **Size / file count**: `299945` bytes / `37` files
- **Package SHA-256**: `e7f1b9b77966a0ef2ebe2ba85966d31b1b460bfb5adc90af5e1fcfc84421f997` (verified)
- **Inventory SHA-256** (`computePackageInventorySha256`): `ea011786a270d92626ab007ab08051c4ae795d3d8847e14323105b12c7c79b4f` (verified on unpacked tarball)
- **Source parity with `d4aad5a`**: 37/37 files matched byte-for-byte (`diffs: []`).
- **Pre-spawn Helium HOLD**: `src/session-bridge.ts` checks `isHeliumModelId` on both raw `modelID` (line 2880) and resolved `target.acpModelId` / `target.baseModelId` (line 2939), returning `model_not_accepted` before ACP spawn / prompt dispatch. Verified 13/13 regex cases (all 4 efforts `low`/`medium`/`high`/`xhigh`, underscore/prefix variants, and non-Helium models unaffected).
- **Build flags**: `heliumHoldIncluded: true`, `offline: true`, `ignoreScripts: true`, `unsigned: true`, `productionApproved: false`.

## 3. Regression Results on `d4aad5a`

- **Typecheck**: `bun run typecheck` (`tsc --noEmit`) — **PASS**.
- **Full suite**: `bun test` (17 files, 484 tests, 86,378 assertions) — **478 PASS / 6 FAIL** at default 5000ms timeout.
- **Timeout confirmation**: `bun test --timeout 15000 test/code-mode-host.test.ts` — **4/4 PASS** (`4989.88ms` on Windows process spawn latency).
- **Effective result**: **479 PASS / 5 known env FAIL**:
  - 4x Windows sandbox junction `EPERM` (`extractOpenCodeInstructions`, `worktree_remove`, `canonicalizePath`, `worktree_create`).
  - 1x `%TEMP%` checkout (`ACP MCP server hash-suffix normalization and reload handover`).

## 4. Separate Open HOLD Items (Upstream / Future Approval)

- Same-AppContainer-SID fallback OAuth credential exposure (`SAME_SID_TOOL_READ_CANARY_EXIT=0`; affects any real ACP model using fallback file credentials in the same SID, not only Helium).
- Callback-free native `read_file` (NTFS ACL blocks specific files, not ACP permission callback).
- `session/set_mode` effective enforcement verification.
- Production Helium execution HOLD release, Guardian activation, formal signing keys, and `main` merge.

## 5. Production Cutover Plan (Pending Separate Owner Approval)

1. Confirm no unsaved work or active sessions in OpenCode; stop detached backend (`opencode-cli.exe`, port `28894` / Quota Bridge `43971`) and any desktop host.
2. Back up `C:\Users\naruk\.config\opencode\opencode.json` and `C:\Users\naruk\.local\share\opencode\opencode.db` (keep existing `vendor\agy-client-0.7.1-catalog.4` intact).
3. Unpack `opencode-agy-client-0.8.0.tgz` into a new immutable dir `C:\Users\naruk\.config\opencode\vendor\agy-client-0.8.0-rc2` and verify SHA-256 + inventory SHA-256 (`ea011786a270d92626ab007ab08051c4ae795d3d8847e14323105b12c7c79b4f`).
4. Run `scripts/switch-catalog-package.mjs` with `--require-stopped`, `--config C:\Users\naruk\.config\opencode\opencode.json`, `--db C:\Users\naruk\.local\share\opencode\opencode.db`, `--target C:\Users\naruk\.config\opencode\vendor\agy-client-0.8.0-rc2\package`, `--expect-target-inventory ea011786a270d92626ab007ab08051c4ae795d3d8847e14323105b12c7c79b4f`, `--trusted-hold-inventory ea011786a270d92626ab007ab08051c4ae795d3d8847e14323105b12c7c79b4f`.
5. Restart OpenCode backend via the standard detached desktop/backend launch path.
6. Post-cutover checks (no real Helium prompt): active plugin = `0.8.0`, 312 sessions preserved, catalog loads, Quota Bridge healthy, non-Helium models selectable, Helium execution rejected with `model_not_accepted`.
7. **Rollback trigger & command**: If startup fails, sessions mismatch, non-Helium models regress, or Helium HOLD fails, stop backend and run `switch-catalog-package.mjs` back to `C:\Users\naruk\.config\opencode\vendor\agy-client-0.7.1-catalog.4` (built-in trusted HOLD pin `339771b5e055860f0c5540da2cddf70e227c5dfcf994f092e0486d3fabe0c0b7`).
