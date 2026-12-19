# Windows ACP integration: boundaries and rollout preparation

Status: development preparation, not an authorization to install or activate.
This file does not replace product Safety, Policy, or shared Router design.

## Mode is not an operation gate

An isolated ACP 1.6.1 trial with a newly created synthetic session returned
`currentModeId: default` and advertised `default` for `session/new`,
`session/fork`, and `session/resume` separately. No model prompt or file
operation was sent. A separate `session/set_mode` for `default` returned `{}`;
that response does not establish a changed effective mode. Keep an
unconfirmable non-default transition stopped.

The development `AcpProcess` wrapper was also exercised directly against ACP
1.6.1 in another isolated synthetic directory: new, fork and resume returned
`default`, and the fork returned a distinct ID. No prompt was sent. This is
mode-state evidence only, not operation-safety acceptance or a test of the
installed 0.7.1 plugin.

ACP's mode state is not the final authorization of an operation.
Antigravity's official permissions documentation says workspace file access
may be allowed by default. Standard internal review or Guardian can satisfy
the formal review route, but neither replaces applicable explicit deny,
Safety, Policy, identity, human approval, expiry, cancellation, or a final
operation/target/argument/revision/policy check. `session/update` is a
notification, not a pre-dispatch gate. Callback-only deletion/move refusal is
not coverage of callback-free native operations.

The current development code rejects malformed or absent mode state, a current
mode not in the advertised list, mismatched resumed session IDs, and a fork
without its own session ID. It also refuses the mode config-option path and
invalidates its local mode tracking on session close. These are transport-side
guards, not proof of local enforcement by the actual executor.

## Helium trial boundary

The official Windows sandbox documentation describes terminal restrictions,
not a tool-free agent, and notes that paths outside the user profile can remain
readable. No isolated path has yet established denial of every filesystem,
shell, MCP, skill and external-data operation while permitting the approved
model request. Until that boundary is independently established, do not send
the synthetic Helium prompt. ACP catalog and configuration selection do not
prove generation on the selected model. No assumption is made about Helium and
Hydrogen sharing upstream quota.

## Router ownership

The latest available shared design `dbfa9bbe` identifies OC-M04 as an
OpenCode-specific routing recommendation candidate and CORE-M06/MF-M04
boundaries as unresolved; its current Router/Decider implementation and
repository are explicitly unverified. The inspected Windows plugin and CORE
tree do not expose an implementation under a Router/Decider name. This is not
proof that no older implementation exists elsewhere. Do not create a second
standalone selector or claim Tier v1.3/Q05 runtime enforcement from catalog
metadata. Locate the actual product caller and owner first; once identified,
apply the shared design's manual-only Hydrogen, gated Helium and existing
Terra/Luna-only Q05 fallbacks, with separate runtime availability and approval.

## Staged update and rollback plan — requires later approval

1. **Pin and review:** record the exact independently reviewed development
   commit, package SHA-256, Node/OpenCode compatibility and dependency
   inventory. The existing configured package is the local vendor
   `agy-client-0.7.1`; this branch's package metadata is `0.8.0`. Do not treat a
   version label as proof of deployed bytes. Keep the existing vendor intact.
2. **Build an isolated candidate:** package the pinned source into a new,
   explicitly named staging root using `npm pack --ignore-scripts --offline`.
   Verify the tarball contents and digest. Resolve required dependencies in
   the staging root only; stop if unavailable rather than installing into the
   user's current profile or fetching unapproved packages.
3. **Compatibility rehearsal:** in a separately owned isolated OpenCode
   profile and synthetic workspace, compare plugin settings migration,
   catalog/cache update, provider registration, session creation/resume/fork,
   and non-secret status messages. Preserve existing sessions and user data.
   This does not authorize real model use or prove operation-level Safety.
4. **Approval and switch:** provide the exact staged artifact, digest,
   configuration-entry diff, impact and rollback plan to the owner and
   independent reviewer. Only after separate approval change the one existing
   plugin package reference to the staged immutable package; preserve all
   other options. OpenCode V2 may reload watched configuration on save, so the
   switch is an activation and must not be treated as a harmless file edit.
   Do not restart or stop the shared backend as a routine config step.
5. **Minimal acceptance:** verify the loaded package identity, no unexpected
   permission/configuration changes, ACP catalog and explicit Helium
   variants, and local no-prompt status. Any model prompt or human approval
   test requires its own approved safety boundary and records. Failed or
   unknown Safety stays HOLD.
6. **Rollback:** if separately authorized, restore only the recorded prior
   plugin package reference to the untouched `0.7.1` vendor. Do not delete
   either package, cache, session, or evidence. First check whether plugin
   storage/cache schema changes are backward compatible; restoring a package
   reference alone does not undo persisted migrations. Rehearse rollback in
   isolation before applying it to a live profile. Do not merge or alter `main`.

References: ACP [session modes](https://agentclientprotocol.com/protocol/v1/session-modes);
Antigravity [ACP](https://antigravity.google/docs/ide/extensions/acp),
[permissions](https://antigravity.google/docs/permissions) and
[sandbox](https://antigravity.google/docs/sandbox);
[OpenCode V2 configuration](https://opencode.ai/docs/config).
