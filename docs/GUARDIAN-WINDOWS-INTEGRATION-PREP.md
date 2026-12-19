# Windows OpenCode / Guardian integration preparation

> **2026-12-19 ruling:** The historical Guardian-mandatory statements below do
> not describe the current Antigravity acceptance policy. Antigravity's own
> effective formal review **or** CORE Guardian may provide the review route;
> neither route can override an explicit deny, identity, human approval, expiry,
> cancellation, Safety, Policy, or final operation binding. Guardian distribution
> is not a universal prerequisite for an independently verified Antigravity
> operation. The historical entries below are retained as dated evidence.

- Prepared: 2026-12-18
- Status: preparation and evidence record only; not an install, release, or production approval.
- Scope: Windows-side install/update/rollback/recovery boundaries for the isolated `opencode-agy-client` fork and its possible future Guardian binding.

## Conclusion

**Do not install or update the fork in the existing OpenCode environment.** The latest first-party fork push is a synthetic ACP permission-callback test, not a Guardian implementation or a released integration. No trusted signed Windows artifact or Mac-owned distribution/update contract is available in the inspected evidence. Product binding and runtime acceptance therefore remain **HOLD**.

The December 18 Guardian ruling makes Guardian a required operational acceptance condition, but explicitly keeps it inactive before acceptance. Existing OpenCode permissions, static policy, Protected boundaries, human approval, local enforcement, and the final operation/target check remain in force. A Guardian result is advisory; it cannot grant permission or replace required human approval. Unknown, missing, stale, mismatched, timed-out, quota-exhausted, or unavailable review must not turn an operation into an allow.

This file is a Windows preparation note only. It does not replace OpenCode requirements, authorize changes to existing OpenCode state, or approve ACP, Guardian, model, network, credential, or paid-service use.

## Evidence baseline

| Evidence | Verified state | What it establishes / does not establish |
|---|---|---|
| This repository, `windows-progress-20261217` | `origin/windows-progress-20261217` points to `5c70c52edb1b89790231a2ae8b9afc659d34a682` (`docs: clarify isolated plugin clone`). The preceding findings commit is `96348486a0568e84c513befa59855ba3f4a24f21`. | Latest documentation push was confirmed read-only with `git ls-remote`; it clarifies the isolated source boundary. |
| First-party fork `naruru-1225/opencode-agy-client` | Branch `windows/guardian-binding-prep-20261218` points to `a55e3a1bbc647276ed66d2866407f5e3cd55e4c3`. Its parent snapshot is upstream `a486eeffc1f58bf8ea256ebc4ccd1fa6bd8dfd1b`. | Fork branch push was confirmed read-only with `git ls-remote`. Upstream push is intentionally disabled in the isolated clone. |
| Fork commit [`a55e3a1`](https://github.com/naruru-1225/opencode-agy-client/commit/a55e3a1bbc647276ed66d2866407f5e3cd55e4c3) | The only change is a synthetic test in `test/guardrails.test.ts`. It checks `delete`/`move` permission callbacks map to the host `edit` assertion, no reusable `save` rule is offered, and a denied assertion selects ACP rejection. | Callback-mapping test only. It does **not** implement Guardian, prove a pre-dispatch gate, cover callback-free native paths, or verify installed plugin `0.7.1`. |
| Windows→CORE handoff | Records the isolated plugin suite at 443/443 and TypeScript typecheck as passing, using a test-only temporary root. It also records the test as synthetic, with no Guardian adapter, real ACP runtime, Guardian request, or external model. | Prior recorded tests are not re-run by this document task and are not product runtime acceptance. |
| CORE distribution finding | Windows CI for `guardian/adapter-distribution` failed at release-manifest checking because checkout CRLF bytes differed from LF-hashed files. The Windows-specific eight-test suite passed, but the distribution CI issue remains for CORE to resolve. | The shared Windows distribution path is not yet a verified install/update channel. No CORE patch was made by Windows. |
| Fork package/release metadata | The inspected source says package version `0.8.0`, while package repository metadata and README install examples still name the upstream project. The upstream `RELEASING.md` describes stage-only npm publishing with OIDC/provenance and maintainer approval; its rollback rule is a next patch, with deprecation only by maintainer approval. | This is not a fork-specific Guardian release, signed Windows artifact, supported end-user rollback procedure, or approval to use an upstream package. |

Primary project records: [Windows→CORE handoff](https://github.com/naruru-1225/LLMdevelopment/blob/5c70c52edb1b89790231a2ae8b9afc659d34a682/docs/00-governance/GUARDIAN_WINDOWS_CORE_HANDOFF_2026-12-18.md), [Guardian mandatory fast-track ruling](https://github.com/naruru-1225/LLMdevelopment/blob/5c70c52edb1b89790231a2ae8b9afc659d34a682/docs/00-governance/GUARDIAN_MANDATORY_FASTTRACK_DESIGN_2026-12-18.md), [OpenCode requirements](https://github.com/naruru-1225/LLMdevelopment/blob/5c70c52edb1b89790231a2ae8b9afc659d34a682/docs/20-opencode/requirements.md), and [OpenCode technical design](https://github.com/naruru-1225/LLMdevelopment/blob/5c70c52edb1b89790231a2ae8b9afc659d34a682/docs/20-opencode/technical-design.md).

Fork source references: [`README.md`](https://github.com/naruru-1225/opencode-agy-client/blob/a55e3a1bbc647276ed66d2866407f5e3cd55e4c3/README.md), [`AGENTS.md`](https://github.com/naruru-1225/opencode-agy-client/blob/a55e3a1bbc647276ed66d2866407f5e3cd55e4c3/AGENTS.md), [`package.json`](https://github.com/naruru-1225/opencode-agy-client/blob/a55e3a1bbc647276ed66d2866407f5e3cd55e4c3/package.json), and [`RELEASING.md`](https://github.com/naruru-1225/opencode-agy-client/blob/a55e3a1bbc647276ed66d2866407f5e3cd55e4c3/RELEASING.md).

At the final read-only check on 2026-12-18, this repository's `origin/main` was `62075b9674379098ac0adef872e8aa3076817cf8`, while the Windows preparation branch remained `5c70c52edb1b89790231a2ae8b9afc659d34a682`. The fork's `origin/main` was `a486eeffc1f58bf8ea256ebc4cd1fa6bd8dfd1b`, while its Windows development branch remained `a55e3a1bbc647276ed66d2866407f5e3cd55e4c3`. These refs are distinct; the branch commits are not implied to be merged into either `main`.

Before this integration commit, the isolated plugin clone had four untracked files: `src/guardian-binding.ts`, `test/guardian-binding.test.ts`, `test/guardian-mock.ts`, and this note. The source and tests have now been reviewed. They remain outside the remote refs above until this branch is committed and pushed; the review does not establish product runtime acceptance.

### Local provisional binding and test result (not a remote release)

- **Binding:** `src/guardian-binding.ts` is a provisional product boundary, not an adapter implementation. Review confirmed no production module imports or registers it in this clone; the mock is isolated under `test/`. The boundary requires an injected wrapper for CORE's request constructor and adapter. No compatible CORE Node binding is present, and this boundary does not verify digest authenticity or connect to ACP/permissions.
- **Tests:** with `TEMP`, `TMP`, and `TMPDIR` set to `C:\Users\naruk\AppData\Local\Temp\agy-client-unit-test-tmp-20261218`, the full local plugin suite passed **450/450**; `npm run typecheck` passed. These are synthetic source checks only. The mock uses a fixed fixture digest and its success is advisory-only; neither result establishes a real ACP gate or Guardian/model runtime.
- The remote branch evidence remains unchanged until this integration commit is pushed: `a55e3a1` is the pushed synthetic permission-callback test only. Treat the local boundary/tests as separate from the released runtime; committing them does not change that status.

### Evidence labels

- **Verified here:** both repositories' remote refs, the isolated clone status, the committed `a55e3a1` diff, the local boundary/mock separation, 450/450 isolated plugin tests with a dedicated temporary root, and typecheck.
- **Previously reported:** the December 18 handoff's 443/443 test result and typecheck, plus the CORE Windows distribution findings recorded in the handoff.
- **Proposal, not implemented or verified:** the Windows work queue, isolated staging, and rollback/recovery procedures below.
- **HOLD:** any plugin installation/update in the existing profile, real ACP/Guardian/model use, and production activation.

## OpenCode impact to account for

The inspected pushed snapshot (`a55e3a1`) is not a passive Guardian shim. Loading that plugin source into an OpenCode host would register a provider and hooks, and may reconcile persistent plugin settings and local bridges. The following describes that committed source behavior, not the provisional local Guardian boundary or an activated configuration on this machine.

| Area | Source behavior / interaction | Windows integration boundary |
|---|---|---|
| Authentication | Offers `agy-client/*` using the unmodified `agy acp` process. Authentication can come from an OpenCode connection, a saved fallback method, `ANTIGRAVITY_ACP_AUTH_METHOD`, or cached `agy` login. The child environment is filtered by selected auth method. | Do not run `/connect`, `opencode auth login`, or seed/read/copy auth files for this preparation. No authentication source, credential, account, or ToS eligibility was checked. Connecting the plugin must not silently reuse a user's existing login in a staging test. |
| Quota | Reads `agy usage`; exposes a loopback quota bridge with a Bearer token and cooldown/ToS-block behavior. The generated token may be placed in the OpenCode server process environment for an in-process quota consumer. TUI/GUI quota refreshes and badges can coexist with `opencode-quota`; the default TUI badge may hide when that plugin is active, while the sidebar may remain. | It is an additional quota source/display, not an approved OpenCode Router quota input. Do not expose tokens, run quota commands, or enable polling as part of a Guardian-only test. Coexistence and user-facing behavior need an isolated check. |
| Router, models, Effort | Registers an `agy-client` provider/model catalog, resolves OpenCode's default model, and maps ACP reasoning-effort variants to provider `settings.effort`. The fork test does not edit these behaviors. | Provider availability is not routing authorization. Do not change the default model, Router candidate list, model ordering, Effort policy, quota policy, fallback, or paid route. Exact IDs, supported Effort values, and runtime availability remain unverified. Preserve OC-M04's deterministic eligibility and final Router Policy constraints. |
| MCP / Code Mode | Can provide separate read-only Code Mode and ACP MCP-forwarding bridges. A fresh plugin storage profile has bridge settings enabled by default, while server allowlists are empty unless configured. Code Mode proxies only permitted/read-only tool surfaces and applies workspace, sensitive-path, and permission checks. | Do not import or copy the user's MCP configuration or allowlists into staging. Keep allowlists empty. Forwarding/Code Mode behavior and plugin interactions must be tested separately; they are not part of the current callback test. |
| Skills | The Skills bridge is enabled by default in a fresh plugin profile. It advertises session skills; `autoinvoke: false` skills are hidden from automatic listing/instructions, and explicit loads require the host `skill` permission plus path checks. | Loading the plugin can change available agent instructions and capabilities. Do not load or enable real user skills in a synthetic Guardian test. Verify permission and skill behavior as a separate acceptance item. |
| Worktrees and subagents | The source has separate worktree and subagent bridges. Worktree removal requires the host `edit` permission; eligible non-`agy-client` subagents can be exposed to Antigravity behind the `opencode_agy_client.subagent` permission (unless the parent's explicit policy allows it), with depth and model-drift controls. | These bridges can affect existing session capabilities even though they are unrelated to Guardian callback mapping. In any future synthetic stage, disable worktrees through isolated plugin settings and use no eligible subagent configurations unless explicitly under test; verify permission and teardown behavior independently. |
| Existing OpenCode state | Plugin settings are stored in OpenCode `ctx.storage`; saved values override defaults. On first startup, legacy plugin `options` in `opencode.json(c)` can be imported once into storage. The server plugin also registers persistent MCP, websearch, and tool transforms; optional TUI/Desktop/Rune integrations add UI and update checks. | Do not start this fork against the existing profile. A first startup may persist plugin state even when no config file is edited. Do not overwrite config, database, plugin list, UI settings, or other plugins. Exact conflict behavior with the installed OpenCode version and other plugins is unverified. |
| Updates | The upstream source describes periodic update checks for npm installs; that is not a signed fork release/update contract. | Do not enable automatic checks/updates or use a floating branch, `latest`, or unverified source checkout in production. Pin version, commit, and artifact digest only after a trusted release exists. |

## Safe work that is currently possible

1. **Read-only source/evidence review:** inspect the isolated fork branch and project records without touching the user's OpenCode profile. The branch references above were checked read-only; no ACP, Guardian, model, or install command was run for this preparation.
2. **Synthetic source checks:** the isolated clone's full suite was rerun at 450/450 with a dedicated temporary root, and typecheck passed. These checks do not require running the plugin in OpenCode, invoking `agy`, connecting an account, or starting a live server; do not use those runtime actions as a substitute.
3. **CORE distribution follow-up:** the CRLF/LF manifest mismatch is a CORE-owned issue. Windows can verify a future signed distribution after CORE publishes the corrected package and its manifest; it must not patch CORE or create a competing adapter.

No change to the existing OpenCode environment is within the current safe scope.

### Candidate Windows-owned work (proposal; no code change made here)

These tasks can produce Windows evidence without duplicating CORE's shared adapter or using the existing OpenCode profile:

1. **ACP coverage inventory:** build a synthetic operation matrix for ordinary edit/create, delete/move/rename, shell, MCP, Code Mode, and child-process paths. Mark which paths reach the permission callback, which have a pre-dispatch gate, and which can run without a callback. The current fork test covers only the callback mapping for delete/move.
2. **No-ACP staging harness:** define a disposable-profile test with a stub `agy` executable/process boundary that fails closed if ACP or network access is attempted. Prove the host uses only temporary XDG/config/data/state paths and does not attach to or restart the shared OpenCode service. This harness is **not evidenced by the verified remote commit or handoff**; the reviewed Guardian boundary is not a staging harness. Do not simulate it by opening a real plugin session.
3. **Windows artifact acceptance:** after CORE resolves the LF/CRLF manifest defect, independently verify the exact Windows release candidate's manifest, digest, signer, and signature. Report failures to CORE; do not patch its distribution implementation from this Windows prep task.
4. **Plugin coexistence matrix:** use synthetic tests to record provider/Effort exposure, quota bridge behavior, MCP and Skills permission boundaries, and conflict behavior with other OpenCode plugins. No live account, real MCP endpoint, or production configuration is required for the proposed unit-level evidence.
5. **Rollback rehearsal design:** after a signed release contract exists, rehearse recovery only in a separate disposable profile and document which exact profile entries change. The procedure must not stop or restart the shared service or alter other OpenCode sessions.

These are candidate OC-side evidence tasks, not new policy decisions or authorization to begin integration. The verified remote commit contains no Guardian RPC adapter, authoritative local dispatch gate, complete native ACP capture, signed package/update mechanism, or tested settings migration/rollback; corresponding implementation and acceptance evidence are **missing from the verified remote baseline**. The reviewed local boundary does not close those gaps or change that baseline.

For an operator's **read-only source check** in PowerShell, substitute the path to the isolated clone; these commands do not install or load the plugin:

```powershell
$clone = '<isolated-clone-path>'
git -C $clone status --short --branch
git -C $clone rev-parse HEAD
git -C $clone ls-remote origin refs/heads/windows/guardian-binding-prep-20261218
```

If checking OpenCode path resolution is separately requested, use a fresh temporary XDG root and do not start `opencode serve`, open a session, run `agy`, or add a plugin:

```powershell
$probeRoot = Join-Path $env:TEMP ("opencode\guardian-preflight\" + [guid]::NewGuid().ToString("N"))
$names = @(
  'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME',
  'OPENCODE_CONFIG', 'OPENCODE_CONFIG_DIR', 'OPENCODE_CONFIG_CONTENT', 'OPENCODE_DB'
)
$before = @{}
foreach ($name in $names) {
  $before[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
try {
  [Environment]::SetEnvironmentVariable('XDG_CONFIG_HOME', (Join-Path $probeRoot 'xdg-config'), 'Process')
  [Environment]::SetEnvironmentVariable('XDG_DATA_HOME',   (Join-Path $probeRoot 'xdg-data'), 'Process')
  [Environment]::SetEnvironmentVariable('XDG_CACHE_HOME',  (Join-Path $probeRoot 'xdg-cache'), 'Process')
  [Environment]::SetEnvironmentVariable('XDG_STATE_HOME',  (Join-Path $probeRoot 'xdg-state'), 'Process')
  foreach ($name in ($names | Where-Object { $_ -like 'OPENCODE_*' })) {
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
  }
  & opencode debug paths
}
finally {
  foreach ($name in $names) {
    [Environment]::SetEnvironmentVariable($name, $before[$name], 'Process')
  }
}
```

The snippet restores the caller's process environment even if the command fails; it does not change persistent environment variables. Do not paste path output into shared logs. Do not use this as a staging or installation recipe. The actual install/update command remains intentionally undefined until a signed fork artifact and exact-version procedure are approved.

## Install and update gates

**No install command is approved for the current fork.** The upstream README's `opencode plugin add opencode-agy-client@0.8.0` and upstream GitHub examples are not instructions to install this fork or a Guardian-capable build.

Before any future staging or production install, all of these are prerequisites:

1. **Trusted release:** the Mac-owned distribution/update contract identifies the repository, immutable version/commit, artifact digest, signer identity, signature format, trust root, revocation procedure, and verification command. Verify the signature and digest locally before installation. The upstream npm provenance description alone is not evidence of an accepted signed Windows artifact for this fork.
2. **CORE distribution readiness:** the Windows manifest/line-ending failure is fixed by CORE, and the Windows CI matrix passes on the exact release candidate.
3. **ACP enforcement evidence:** independently establish that every relevant native ACP operation is captured and that a denied/failed callback cannot execute through a callback-free path. The `delete`/`move` unit test is insufficient.
4. **Isolated staging contract:** define a disposable OpenCode profile and an `agy` stub/harness that cannot use cached credentials, start real ACP, issue Guardian RPC, or request a model. This no-runtime harness is not yet demonstrated by the evidence.
5. **Separate approvals:** user approval for any profile mutation, real authentication, Guardian request/data transmission, model request, cost, and production activation. Each approval is distinct; a passing synthetic test grants none of them.

Once those gates are met, the operator's staged procedure should be:

1. Record OpenCode version and profile paths locally; inventory only plugin references, model defaults, Router settings, MCP server names, skill state, and permission policy. Do not export credentials, tokens, prompts, or raw logs.
2. Create a new disposable profile outside the normal OpenCode profile. Confirm the CLI resolves its config/data/cache/state/database paths to that profile. Do not copy the user's database, `agy` state, or authentication.
3. Verify the release signature and digest, then install only the pinned artifact in that disposable profile using a command documented for the exact OpenCode version. Keep network, ACP, Guardian, and model access disabled for the synthetic phase.
4. Check plugin load/unload, permission callback mapping, failure-to-deny behavior, settings persistence, model catalog/Effort display, quota polling, MCP allowlist isolation, Skills permissions, and coexistence with other plugins. Any unexpected outbound process, permission bypass, or persistent write is a stop condition.
5. Do not promote the artifact or change the normal profile until independent Windows acceptance and explicit production approval are recorded. If any gate is unavailable, leave the existing environment unchanged and keep status at HOLD.

## Rollback and recovery boundary

There is no verified end-user rollback command for this fork, and no settings migration/rollback contract. Do not infer that removing a package automatically restores `ctx.storage`, legacy options, UI settings, or model/Router state.

**Current safe recovery is HOLD with no process action:** do not launch the plugin in the existing profile, kill or restart any OpenCode process, or remove files. A process-independent way to unload this plugin from an already-running host has not been verified; if it is already active and presents a safety concern, stop new test actions and escalate to the operator rather than altering shared processes.

For an eventually approved deployment, the release owner must define and test this rollback before promotion. The non-destructive staging recovery proposal is:

1. Keep the prior known-good **signed** artifact, its digest, verification evidence, and a protected backup of only the exact staging-profile references changed. Never put auth material or the profile database into this repository.
2. On a staging fault, stop issuing test operations. Close only the dedicated staging UI/server through its normal UI or documented graceful shutdown; verify its PID and command line belong to that staging run first. Do not use process-name termination, force-kill, or shared-service restart. If ownership or graceful shutdown is unclear, leave processes untouched and ask the operator.
3. Preserve the failed staging profile for review; do not delete it, clear plugin storage, remove auth files, or run broad cleanup. To retry, use a new disposable profile and a previously verified signed artifact rather than mutating the failed profile.
4. Re-check provider/model default, Router policy, permission behavior, MCP/Skills state, plugin load status, and logs with secrets redacted in that new profile. If a safe, verified fallback is unavailable, stop and keep protected operations on HOLD.
5. Record whether the isolated rehearsal completed and which state remains uncertain. Do not promote this procedure to recovery for a shared/production OpenCode process without a separate tested contract and approval.

Upstream maintainer release rules say a published version is not reused or republished; a bad release is corrected in a new patch, and deprecation requires maintainer approval. That rule does not define an end-user downgrade and does not authorize this fork's deployment.

## Unresolved items and explicit HOLDs

- **Signed distribution:** trusted signer, signature type, provenance-to-signature acceptance, digest manifest, verification tool, key revocation, update channel, and Mac ownership handoff are not established.
- **CORE Windows package:** release-manifest CRLF/LF mismatch and Windows matrix acceptance remain unresolved.
- **ACP enforcement:** the synthetic callback test does not prove complete capture, pre-dispatch enforcement, native callback-free blocking, or the behavior of the installed plugin build.
- **Guardian:** the pushed `a55e3a1` change adds no Guardian adapter. The reviewed local code is only an injected product boundary with a test-only mock; no compatible CORE Node adapter is present and no runtime path is connected. Schema/version compatibility, effective reviewer/model, cost/quota, data transmission, retention/deletion, and failure handling remain unaccepted for runtime.
- **OpenCode integration:** exact impact on current profile/config, third-party plugin coexistence, model catalog/default resolution, supported Effort values, quota presentation, MCP and Skills behavior, and rollback of stored settings is unverified.
- **Recovery:** no tested restore command or downgrade/migration contract exists for the fork. Any production recovery that cannot preserve local safety and explicit user approval remains HOLD.

## Verification limits for this preparation

- Read-only checks: repository branch/status/log, pushed branch commit IDs, isolated fork metadata, and the cited project/source documents.
- No files in the existing OpenCode profile were read or modified. No secrets, authentication material, or live logs were inspected.
- The initial document preparation did not run code tests. Subsequent isolated review reran the full suite (450/450) with the dedicated temporary root above and passed typecheck; these results are synthetic and do not constitute runtime acceptance.
- No actual ACP session, Guardian request, model inference, install/update, profile mutation, or production operation was performed.
