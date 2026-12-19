# Windows integration progress — 2026-12-19

Status: development checkpoint; not independently reviewed, installed, or accepted.
This is not the common Router design authority.

## Safety and runtime

Antigravity internal formal review or CORE Guardian may provide the review path.
Neither bypasses Safety, Policy, explicit denial, identity, human approval,
cancellation, expiry, or the final operation binding. The provisional Guardian
port is advisory and is not wired into the production caller.

The ACP process now refuses to treat an empty successful `session/set_mode`
response as proof of the effective mode. A session whose reported mode is
already `default`, or whose set response explicitly confirms `default`, is
tracked; observed non-default mode changes invalidate that tracking and a
prompt without tracking is refused. Notifications are not an execution gate.
This is deliberately conservative: compatibility with the actual ACP version
and authoritative pre-dispatch enforcement remain unverified. Callback-free
native operations, policy and target-revision final binding, and human approval
are not established by this change. Existing native delete/move callback
rejection is not evidence of a general native operation boundary.

## Catalog and model selection

The parser accepts advertised full IDs or base plus advertised effort and
rejects malformed top-level catalog lists. An explicit unsupported effort on
a known catalog model is rejected instead of selecting its default. Dynamic
discovery is not Router authorization. Existing fallback and persistent cache
remain; the Helium absence root cause, live cache freshness, actual model
selection and actual effort are not yet established.

## Router decision to implement, not runtime-enabled here

The 2026-12-19 owner decision assigns Terra Low T2−, Terra Medium T2, Helium Low
T2, Helium Medium T2+, Helium High T3 and Helium XHigh T3+. Hydrogen remains
manual-only; Helium Minimal is not adopted. Low/Medium can be automatically
selected only after availability and safety acceptance; High/XHigh also require
prior owner approval. Unsupported or unaccepted models cannot be auto-selected.

Q05=A: existing problem-routing, fault fallback and Shared Memory paths must
remove Hydrogen as an automatic candidate, retaining only already permitted
Terra/Luna candidates; otherwise hold, defer or notify under existing rules.
Do not add Helium to those fixed paths until its later acceptance. This plugin
checkpoint does not implement the Router or modify its shared design.

## Guardian Windows preparation

CORE `79f399f55365da51618d8021790d34afa09fe01d` requires separately approved
signer and trust enrollment, independently verified public-key fingerprint,
signed immutable release and manifest validation, isolated staging, explicit
activation, and an approved higher-version signed recovery release. Capability
and contract versions, product-caller operation/context binding and failure
handling remain acceptance work. No production key enrollment or activation
is authorized by this checkpoint.

## Evidence limits

Development checks against the files in this checkpoint, based on commit
`a15267b58ab798c086467cebec36b0fc4be8f9ee`:

- `bun test test/review-mode-catalog.test.ts test/guardian-binding.test.ts`:
  12 passed, 0 failed, 54 assertions.
- Local `tear test test/acp-process.tear.ts --runs 200`: 200 passed, 0 failed;
  the fake ACP child is offline and does not exercise the actual Antigravity
  runtime. The first attempt could not locate `bun`; the successful attempt
  prepended the existing Bun binary directory to that child shell's PATH.
- `npm run typecheck`: passed. These checks are not an independent review.

The installed plugin configured in the user's profile is 0.7.1; this branch
is 0.8.0 and has not been installed. The local `agy --version` reported 1.6.1,
which does not establish which binary/version/profile an already-running
OpenCode backend loaded. No new ACP/model call or production configuration
change was made. Full-suite test scripts include automatic file removal and
were not run unchanged under the no-cleanup restriction. Actual Helium quota
sharing with Hydrogen is unknown; a broad internal `gemini` cooldown bucket
is not proof of a shared upstream quota.
