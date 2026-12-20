import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  GUARDIAN_CONTRACT_SCHEMA_VERSION,
  reviewGuardianOperation,
  type GuardianBindingOutcome,
  type GuardianCoreAdapterPort,
  type GuardianHoldReason,
  type GuardianProductOperationSnapshot,
} from "./guardian-binding.js";
import {
  createCoreGuardianSubprocessPort,
  probeGuardianCapabilities,
  type GuardianCapabilities,
} from "./guardian-bridge-client.js";

/**
 * Runtime resolver and combined review gate for the formally activated
 * CORE Guardian adapter.
 *
 * Security invariants (owner ruling):
 * - Fail closed on missing, tampered, revoked, expired, or out-of-store state.
 * - Either Antigravity standard internal review OR CORE Guardian review may
 *   satisfy the formal review requirement.
 * - An explicit deny from ANY executed route (host policy/Safety, Antigravity
 *   standard review, or CORE Guardian) can NEVER be overridden by an allow from
 *   another route.
 * - Mandatory human approval can NEVER be satisfied by a Guardian allow.
 */

export const GUARDIAN_ACTIVE_SCHEMA_VERSION = "core.guardian.adapter.active.v1" as const;
export const GUARDIAN_TRUSTED_SIGNERS_SCHEMA_VERSION =
  "core.guardian.adapter.trusted-signers.v1" as const;
export const GUARDIAN_RELEASE_MANIFEST_SCHEMA_VERSION =
  "core.guardian.adapter.release.v1" as const;

const HEX64_RE = /^[0-9a-f]{64}$/u;
const HEX40_RE = /^[0-9a-f]{40}$/u;
const FP_RE = /^SHA256:[A-Za-z0-9+/=]{43,44}$/u;

export type GuardianStoreFailureReason =
  | "active_state_missing"
  | "active_state_invalid"
  | "trusted_signers_missing"
  | "trusted_signers_invalid"
  | "signer_not_found"
  | "signer_not_active"
  | "signer_not_yet_valid"
  | "signer_expired"
  | "package_path_outside_store"
  | "manifest_missing"
  | "manifest_hash_mismatch"
  | "manifest_invalid"
  | "source_metadata_mismatch"
  | "manifest_file_missing"
  | "manifest_file_hash_mismatch"
  | "unexpected_package_file"
  | "signed_tag_repo_missing"
  | "signed_tag_mismatch"
  | "signed_tag_verification_failed"
  | "capabilities_probe_failed";

export interface ActiveGuardianRecord {
  readonly schemaVersion: typeof GUARDIAN_ACTIVE_SCHEMA_VERSION;
  readonly action: string;
  readonly version: string;
  readonly commit: string;
  readonly tag: string;
  readonly tagObject: string;
  readonly manifestSha256: string;
  readonly signerFingerprint: string;
  readonly packagePath: string;
  readonly activatedAt: string;
  readonly approvalRef: string;
  readonly independentReviewRef: string;
}

export interface GuardianReleaseManifest {
  readonly schemaVersion: typeof GUARDIAN_RELEASE_MANIFEST_SCHEMA_VERSION;
  readonly version: string;
  readonly contractVersion: typeof GUARDIAN_CONTRACT_SCHEMA_VERSION;
  readonly files: Readonly<Record<string, string>>;
}

export type ResolveActiveGuardianResult =
  | Readonly<{
      ok: true;
      storeDir: string;
      adapterRoot: string;
      active: ActiveGuardianRecord;
      manifest: GuardianReleaseManifest;
    }>
  | Readonly<{
      ok: false;
      reasonCode: GuardianStoreFailureReason;
      detail: string;
    }>;

export function defaultGuardianStoreDir(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    return path.join(localAppData, "CORE", "guardian-adapter");
  }
  return path.join(os.homedir(), "Library", "Application Support", "CORE", "guardian-adapter");
}

function sha256Bytes(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function isInsideDir(parent: string, child: string): boolean {
  const normParent = path.resolve(parent);
  const normChild = path.resolve(child);
  const p = process.platform === "win32" ? normParent.toLowerCase() : normParent;
  const c = process.platform === "win32" ? normChild.toLowerCase() : normChild;
  return c === p || c.startsWith(p + path.sep);
}

function listFilesRecursive(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) out.push(path.relative(root, full).replace(/\\/g, "/"));
      else out.push(path.relative(root, full).replace(/\\/g, "/"));
    }
  };
  walk(root);
  return out.sort();
}

function nonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

function fail(
  reasonCode: GuardianStoreFailureReason,
  detail: string,
): Readonly<{ ok: false; reasonCode: GuardianStoreFailureReason; detail: string }> {
  return Object.freeze({ ok: false, reasonCode, detail });
}

export function resolveActiveGuardianAdapter(options: {
  readonly storeDir?: string;
  readonly nowMs?: number;
  /** Enforce cryptographic Git SSH signed-tag verification against trusted-signers.json. Defaults to true. */
  readonly requireSignedTag?: boolean;
} = {}): ResolveActiveGuardianResult {
  const storeDir = path.resolve(options.storeDir ?? defaultGuardianStoreDir());
  const nowMs = options.nowMs ?? Date.now();
  const requireSignedTag = options.requireSignedTag ?? true;

  // 1. Validate active.json
  const activePath = path.join(storeDir, "active.json");
  if (!existsSync(activePath)) return fail("active_state_missing", `Missing ${activePath}`);
  let activeRaw: unknown;
  try {
    activeRaw = JSON.parse(readFileSync(activePath, "utf8"));
  } catch {
    return fail("active_state_invalid", "active.json is not valid JSON");
  }
  if (!activeRaw || typeof activeRaw !== "object" || Array.isArray(activeRaw)) {
    return fail("active_state_invalid", "active.json is not an object");
  }
  const a = activeRaw as Record<string, unknown>;
  if (
    a.schemaVersion !== GUARDIAN_ACTIVE_SCHEMA_VERSION ||
    !nonEmptyString(a.action) ||
    !nonEmptyString(a.version) ||
    typeof a.commit !== "string" || !HEX40_RE.test(a.commit) ||
    !nonEmptyString(a.tag) ||
    typeof a.tagObject !== "string" || !HEX40_RE.test(a.tagObject) ||
    typeof a.manifestSha256 !== "string" || !HEX64_RE.test(a.manifestSha256) ||
    typeof a.signerFingerprint !== "string" || !FP_RE.test(a.signerFingerprint) ||
    !nonEmptyString(a.packagePath) ||
    !nonEmptyString(a.activatedAt) ||
    !nonEmptyString(a.approvalRef) ||
    !nonEmptyString(a.independentReviewRef)
  ) {
    return fail("active_state_invalid", "active.json failed closed schema validation");
  }

  const active: ActiveGuardianRecord = Object.freeze({
    schemaVersion: GUARDIAN_ACTIVE_SCHEMA_VERSION,
    action: a.action,
    version: a.version,
    commit: a.commit,
    tag: a.tag,
    tagObject: a.tagObject,
    manifestSha256: a.manifestSha256,
    signerFingerprint: a.signerFingerprint,
    packagePath: path.resolve(a.packagePath),
    activatedAt: a.activatedAt,
    approvalRef: a.approvalRef,
    independentReviewRef: a.independentReviewRef,
  });

  // 2. Ensure packagePath stays inside storeDir
  if (!isInsideDir(storeDir, active.packagePath) || !existsSync(active.packagePath)) {
    return fail("package_path_outside_store", `packagePath invalid or outside ${storeDir}`);
  }

  // 3. Validate trusted-signers.json
  const trustPath = path.join(storeDir, "trusted-signers.json");
  if (!existsSync(trustPath)) return fail("trusted_signers_missing", `Missing ${trustPath}`);
  let trustRaw: unknown;
  try {
    trustRaw = JSON.parse(readFileSync(trustPath, "utf8"));
  } catch {
    return fail("trusted_signers_invalid", "trusted-signers.json is not valid JSON");
  }
  if (!trustRaw || typeof trustRaw !== "object" || Array.isArray(trustRaw)) {
    return fail("trusted_signers_invalid", "trusted-signers.json is not an object");
  }
  const t = trustRaw as Record<string, unknown>;
  if (t.schemaVersion !== GUARDIAN_TRUSTED_SIGNERS_SCHEMA_VERSION || !Array.isArray(t.signers)) {
    return fail("trusted_signers_invalid", "trusted-signers.json failed schema validation");
  }
  const signer = t.signers.find(
    (s) => s && typeof s === "object" && (s as Record<string, unknown>).fingerprint === active.signerFingerprint,
  ) as Record<string, unknown> | undefined;
  if (!signer) return fail("signer_not_found", `Signer ${active.signerFingerprint} not in trust store`);
  if (signer.state !== "active") {
    return fail("signer_not_active", `Signer state is ${String(signer.state)}`);
  }
  const validAfterMs = typeof signer.validAfter === "string" ? Date.parse(signer.validAfter) : NaN;
  const validBeforeMs = typeof signer.validBefore === "string" ? Date.parse(signer.validBefore) : NaN;
  if (!Number.isFinite(validAfterMs) || !Number.isFinite(validBeforeMs)) {
    return fail("trusted_signers_invalid", "Signer validity window is invalid");
  }
  if (nowMs < validAfterMs) return fail("signer_not_yet_valid", "Signer is not yet valid");
  if (nowMs > validBeforeMs) return fail("signer_expired", "Signer validity window expired");

  // 3b. Cryptographically verify the signed Git tag in repository.git against the
  //     trusted signer's public key (never trust self-consistent JSON hashes alone).
  if (requireSignedTag) {
    const repoGit = path.join(storeDir, "repository.git");
    if (!existsSync(repoGit)) {
      return fail("signed_tag_repo_missing", `Missing signed-tag repository at ${repoGit}`);
    }
    const pubKey = typeof signer.publicKey === "string" ? signer.publicKey.trim() : "";
    const principal = typeof signer.principal === "string" ? signer.principal.trim() : "";
    if (!pubKey || !principal) {
      return fail("trusted_signers_invalid", "Trusted signer missing publicKey or principal");
    }
    let tmpDir: string | undefined;
    try {
      const actualTagObj = execFileSync(
        "git",
        [`--git-dir=${repoGit}`, "rev-parse", `refs/tags/${active.tag}`],
        { encoding: "utf8", windowsHide: true },
      ).trim();
      if (actualTagObj !== active.tagObject) {
        return fail("signed_tag_mismatch", `Tag object mismatch: expected ${active.tagObject}, got ${actualTagObj}`);
      }
      const actualCommit = execFileSync(
        "git",
        [`--git-dir=${repoGit}`, "rev-parse", `refs/tags/${active.tag}^{commit}`],
        { encoding: "utf8", windowsHide: true },
      ).trim();
      if (actualCommit !== active.commit) {
        return fail("signed_tag_mismatch", `Tag commit mismatch: expected ${active.commit}, got ${actualCommit}`);
      }
      tmpDir = mkdtempSync(path.join(os.tmpdir(), "agy-guardian-verify-"));
      const allowedPath = path.join(tmpDir, "allowed_signers");
      writeFileSync(allowedPath, `${principal} namespaces="git" ${pubKey}\n`, "utf8");
      execFileSync(
        "git",
        [
          `--git-dir=${repoGit}`,
          "-c",
          "gpg.format=ssh",
          "-c",
          `gpg.ssh.allowedSignersFile=${allowedPath}`,
          "verify-tag",
          `refs/tags/${active.tag}`,
        ],
        { encoding: "utf8", windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
      );
      const committedManifest = execFileSync(
        "git",
        [`--git-dir=${repoGit}`, "show", `${active.commit}:core_guardian/release-manifest.json`],
        { windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
      );
      const committedManifestSha = sha256Bytes(committedManifest);
      if (committedManifestSha !== active.manifestSha256) {
        return fail(
          "manifest_hash_mismatch",
          `Committed manifest SHA mismatch: expected ${active.manifestSha256}, got ${committedManifestSha}`,
        );
      }
    } catch (err) {
      return fail(
        "signed_tag_verification_failed",
        err instanceof Error ? err.message : String(err),
      );
    } finally {
      if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  // 4. Validate release-manifest.json hash and schema
  const manifestPath = path.join(active.packagePath, "release-manifest.json");
  if (!existsSync(manifestPath)) return fail("manifest_missing", "release-manifest.json missing");
  const manifestBytes = readFileSync(manifestPath);
  const actualManifestSha = sha256Bytes(manifestBytes);
  if (actualManifestSha !== active.manifestSha256) {
    return fail(
      "manifest_hash_mismatch",
      `Expected ${active.manifestSha256}, got ${actualManifestSha}`,
    );
  }
  let manifestRaw: unknown;
  try {
    manifestRaw = JSON.parse(manifestBytes.toString("utf8"));
  } catch {
    return fail("manifest_invalid", "release-manifest.json is not valid JSON");
  }
  if (!manifestRaw || typeof manifestRaw !== "object" || Array.isArray(manifestRaw)) {
    return fail("manifest_invalid", "release-manifest.json is not an object");
  }
  const m = manifestRaw as Record<string, unknown>;
  if (
    m.schemaVersion !== GUARDIAN_RELEASE_MANIFEST_SCHEMA_VERSION ||
    m.version !== active.version ||
    m.contractVersion !== GUARDIAN_CONTRACT_SCHEMA_VERSION ||
    !m.files || typeof m.files !== "object" || Array.isArray(m.files)
  ) {
    return fail("manifest_invalid", "release-manifest.json failed validation");
  }

  // 5. Validate source.json matches active.json
  const sourcePath = path.join(active.packagePath, "source.json");
  if (!existsSync(sourcePath)) return fail("source_metadata_mismatch", "source.json missing");
  try {
    const src = JSON.parse(readFileSync(sourcePath, "utf8")) as Record<string, unknown>;
    if (
      src.version !== active.version ||
      src.commit !== active.commit ||
      src.tag !== active.tag ||
      src.tagObject !== active.tagObject ||
      src.manifestSha256 !== active.manifestSha256 ||
      src.signerFingerprint !== active.signerFingerprint
    ) {
      return fail("source_metadata_mismatch", "source.json does not match active.json");
    }
  } catch {
    return fail("source_metadata_mismatch", "source.json is not valid JSON");
  }

  // 6. Verify all distributed files and reject any extra/missing files
  const files = m.files as Record<string, unknown>;
  const expectedFiles = new Set(["release-manifest.json", "source.json"]);
  const verifiedFiles: Record<string, string> = {};
  for (const [rel, expectedSha] of Object.entries(files)) {
    if (typeof expectedSha !== "string" || !HEX64_RE.test(expectedSha)) {
      return fail("manifest_invalid", `Invalid SHA-256 entry for ${rel}`);
    }
    const normalizedRel = rel.replace(/\\/g, "/");
    expectedFiles.add(normalizedRel);
    const full = path.resolve(active.packagePath, normalizedRel);
    if (!isInsideDir(active.packagePath, full) || !existsSync(full)) {
      return fail("manifest_file_missing", `Missing file ${normalizedRel}`);
    }
    const actualSha = sha256Bytes(readFileSync(full));
    if (actualSha !== expectedSha) {
      return fail("manifest_file_hash_mismatch", `Hash mismatch for ${normalizedRel}`);
    }
    verifiedFiles[normalizedRel] = expectedSha;
  }

  const actualFiles = listFilesRecursive(active.packagePath);
  for (const f of actualFiles) {
    if (!expectedFiles.has(f)) {
      return fail("unexpected_package_file", `Unexpected file in staged package: ${f}`);
    }
  }

  return Object.freeze({
    ok: true,
    storeDir,
    adapterRoot: active.packagePath,
    active,
    manifest: Object.freeze({
      schemaVersion: GUARDIAN_RELEASE_MANIFEST_SCHEMA_VERSION,
      version: active.version,
      contractVersion: GUARDIAN_CONTRACT_SCHEMA_VERSION,
      files: Object.freeze(verifiedFiles),
    }),
  });
}

export type HostPermissionEffect = "allow" | "ask" | "deny";
export type AntigravityReviewStatus = "allow" | "deny" | "unavailable";

export type CombinedReviewDecision =
  | Readonly<{
      decision: "allow";
      reasonCode: "both_reviews_passed" | "antigravity_review_passed" | "guardian_review_passed";
    }>
  | Readonly<{
      decision: "ask";
      reasonCode: "human_approval_required" | "host_permission_ask";
    }>
  | Readonly<{
      decision: "deny";
      reasonCode:
        | "host_policy_deny"
        | "antigravity_review_deny"
        | "no_formal_review_available"
        | GuardianHoldReason;
    }>;

/**
 * Combine host Policy/Safety/permissions, Antigravity standard internal review,
 * and CORE Guardian review outcome under the owner's explicit ruling.
 */
export function evaluateCombinedOperationReview(input: {
  readonly hostEffect: HostPermissionEffect;
  readonly antigravityReview: AntigravityReviewStatus;
  readonly guardianOutcome: GuardianBindingOutcome | null;
  readonly requiresHumanApproval: boolean;
  readonly humanApproved: boolean;
}): CombinedReviewDecision {
  if (input.hostEffect === "deny") {
    return Object.freeze({ decision: "deny", reasonCode: "host_policy_deny" });
  }
  if (input.antigravityReview === "deny") {
    return Object.freeze({ decision: "deny", reasonCode: "antigravity_review_deny" });
  }
  if (input.guardianOutcome?.status === "HOLD" && input.guardianOutcome.reasonCode === "guardian_denied") {
    return Object.freeze({ decision: "deny", reasonCode: "guardian_denied" });
  }
  if (input.requiresHumanApproval && !input.humanApproved) {
    return Object.freeze({ decision: "ask", reasonCode: "human_approval_required" });
  }
  if (input.hostEffect === "ask" && !input.humanApproved) {
    return Object.freeze({ decision: "ask", reasonCode: "host_permission_ask" });
  }

  const antigravityApproved = input.antigravityReview === "allow";
  const guardianApproved =
    input.guardianOutcome?.status === "ADVISORY_ONLY" &&
    input.guardianOutcome.finding.decision === "allow";

  if (!antigravityApproved && !guardianApproved) {
    if (input.guardianOutcome?.status === "HOLD") {
      return Object.freeze({ decision: "deny", reasonCode: input.guardianOutcome.reasonCode });
    }
    return Object.freeze({ decision: "deny", reasonCode: "no_formal_review_available" });
  }

  return Object.freeze({
    decision: "allow",
    reasonCode:
      antigravityApproved && guardianApproved
        ? "both_reviews_passed"
        : antigravityApproved
          ? "antigravity_review_passed"
          : "guardian_review_passed",
  });
}

export async function createVerifiedActiveGuardianSession(options: {
  readonly storeDir?: string;
  readonly pythonExecutable: string;
  readonly codexExecutable?: string;
  readonly nowMs?: number;
  readonly requireSignedTag?: boolean;
  readonly timeoutMs?: number;
  readonly abortSignal?: AbortSignal;
}): Promise<
  | Readonly<{
      ok: true;
      active: ActiveGuardianRecord;
      capabilities: GuardianCapabilities;
      port: GuardianCoreAdapterPort;
      reviewOperation: (snapshot: GuardianProductOperationSnapshot) => Promise<GuardianBindingOutcome>;
    }>
  | Readonly<{
      ok: false;
      reasonCode: GuardianStoreFailureReason;
      detail: string;
    }>
> {
  const resolved = resolveActiveGuardianAdapter({
    storeDir: options.storeDir,
    nowMs: options.nowMs,
    requireSignedTag: options.requireSignedTag,
  });
  if ("reasonCode" in resolved) return fail(resolved.reasonCode, resolved.detail);

  let capabilities: GuardianCapabilities;
  try {
    capabilities = await probeGuardianCapabilities({
      adapterRoot: resolved.adapterRoot,
      pythonExecutable: options.pythonExecutable,
      codexExecutable: options.codexExecutable,
      timeoutMs: options.timeoutMs,
      abortSignal: options.abortSignal,
    });
  } catch (err) {
    return fail(
      "capabilities_probe_failed",
      err instanceof Error ? err.message : String(err),
    );
  }

  const port = createCoreGuardianSubprocessPort({
    adapterRoot: resolved.adapterRoot,
    pythonExecutable: options.pythonExecutable,
    codexExecutable: options.codexExecutable,
    timeoutMs: options.timeoutMs,
    abortSignal: options.abortSignal,
  });

  return Object.freeze({
    ok: true,
    active: resolved.active,
    capabilities,
    port,
    reviewOperation: (snapshot: GuardianProductOperationSnapshot) =>
      reviewGuardianOperation(snapshot, port),
  });
}
