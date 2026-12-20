import { describe, expect, test } from "bun:test";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { GuardianBindingOutcome } from "../src/guardian-binding.js";
import {
  createVerifiedActiveGuardianSession,
  defaultGuardianStoreDir,
  evaluateCombinedOperationReview,
  resolveActiveGuardianAdapter,
} from "../src/guardian-runtime.js";

const WIN_PYTHON313 = "C:\\Python313\\python.exe";
const REAL_STORE = defaultGuardianStoreDir();
const HAS_REAL_ACTIVE = existsSync(path.join(REAL_STORE, "active.json")) && existsSync(WIN_PYTHON313);

const ADVISORY_ALLOW: GuardianBindingOutcome = {
  status: "ADVISORY_ONLY",
  authorizesExecution: false,
  finding: {
    schemaVersion: "core.guardian.review.v1",
    requestId: "req-1",
    callId: "call-1",
    digest: "a".repeat(64),
    targetRef: "workspace:file.txt",
    targetRevision: "rev-1",
    policyVersion: "pol-1",
    decision: "allow",
    state: "complete",
    reason: null,
    rationale: "ok",
    riskLevel: "low",
    userAuthorization: "unknown",
    serverVersion: "0.1.0",
    authorizesExecution: false,
  },
};

const GUARDIAN_DENY: GuardianBindingOutcome = {
  status: "HOLD",
  reasonCode: "guardian_denied",
  authorizesExecution: false,
};

const GUARDIAN_TIMEOUT: GuardianBindingOutcome = {
  status: "HOLD",
  reasonCode: "guardian_unknown",
  guardianReason: "timeout",
  authorizesExecution: false,
};

function cloneActiveStore(): string {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "agy-guardian-store-"));
  const stagedDst = path.join(tmp, "staged", "0.1.0");
  cpSync(path.join(REAL_STORE, "staged", "0.1.0"), stagedDst, { recursive: true });
  cpSync(path.join(REAL_STORE, "trusted-signers.json"), path.join(tmp, "trusted-signers.json"));
  const active = JSON.parse(readFileSync(path.join(REAL_STORE, "active.json"), "utf8")) as Record<string, unknown>;
  active.packagePath = stagedDst;
  writeFileSync(path.join(tmp, "active.json"), JSON.stringify(active), "utf8");
  return tmp;
}

describe("CORE Guardian active runtime resolver and combined gate", () => {
  test("verifies the formally activated Windows Guardian v0.1.0 store and capabilities", async () => {
    if (!HAS_REAL_ACTIVE) return;
    const session = await createVerifiedActiveGuardianSession({
      storeDir: REAL_STORE,
      pythonExecutable: WIN_PYTHON313,
    });
    expect(session.ok).toBe(true);
    if (!session.ok) return;
    expect(session.active.version).toBe("0.1.0");
    expect(session.active.commit).toBe("6b99f33b0c4371a8aac129faab661718fce2a608");
    expect(session.active.manifestSha256).toBe(
      "ee0ce73256e23a1c8828fafce18b92677c25f2487015fb039657a87600672d8b",
    );
    expect(session.capabilities.adapterVersion).toBe("0.1.0");
    expect(session.capabilities.contractVersion).toBe("core.guardian.review.v1");
    expect(session.capabilities.authorizesExecution).toBe(false);
  });

  test("fails closed on tampered file, extra file, revoked/expired signer, out-of-store path, and missing active.json", () => {
    if (!HAS_REAL_ACTIVE) return;

    // Missing active.json
    const empty = mkdtempSync(path.join(os.tmpdir(), "agy-guardian-empty-"));
    try {
      const res = resolveActiveGuardianAdapter({ storeDir: empty });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("active_state_missing");
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }

    // Missing repository.git with default requireSignedTag=true must fail closed
    const noRepo = cloneActiveStore();
    try {
      const res = resolveActiveGuardianAdapter({ storeDir: noRepo });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("signed_tag_repo_missing");
    } finally {
      rmSync(noRepo, { recursive: true, force: true });
    }

    // Tampered file
    const tampered = cloneActiveStore();
    try {
      writeFileSync(path.join(tampered, "staged", "0.1.0", "core_guardian", "_version.py"), "# tampered\n");
      const res = resolveActiveGuardianAdapter({ storeDir: tampered, requireSignedTag: false });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("manifest_file_hash_mismatch");
    } finally {
      rmSync(tampered, { recursive: true, force: true });
    }

    // Unexpected extra file
    const extra = cloneActiveStore();
    try {
      writeFileSync(path.join(extra, "staged", "0.1.0", "injected.py"), "pass\n");
      const res = resolveActiveGuardianAdapter({ storeDir: extra, requireSignedTag: false });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("unexpected_package_file");
    } finally {
      rmSync(extra, { recursive: true, force: true });
    }

    // Revoked signer
    const revoked = cloneActiveStore();
    try {
      const trustPath = path.join(revoked, "trusted-signers.json");
      const trust = JSON.parse(readFileSync(trustPath, "utf8")) as { signers: Array<Record<string, unknown>> };
      trust.signers[0].state = "revoked";
      writeFileSync(trustPath, JSON.stringify(trust));
      const res = resolveActiveGuardianAdapter({ storeDir: revoked, requireSignedTag: false });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("signer_not_active");
    } finally {
      rmSync(revoked, { recursive: true, force: true });
    }

    // Expired signer
    const expired = cloneActiveStore();
    try {
      const res = resolveActiveGuardianAdapter({
        storeDir: expired,
        nowMs: Date.parse("2028-01-01T00:00:00Z"),
        requireSignedTag: false,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("signer_expired");
    } finally {
      rmSync(expired, { recursive: true, force: true });
    }

    // Out-of-store packagePath
    const escaped = cloneActiveStore();
    try {
      const activePath = path.join(escaped, "active.json");
      const active = JSON.parse(readFileSync(activePath, "utf8")) as Record<string, unknown>;
      active.packagePath = os.tmpdir();
      writeFileSync(activePath, JSON.stringify(active));
      const res = resolveActiveGuardianAdapter({ storeDir: escaped });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.reasonCode).toBe("package_path_outside_store");
    } finally {
      rmSync(escaped, { recursive: true, force: true });
    }
  });

  test("enforces owner ruling in combined host + Antigravity + Guardian decision matrix", () => {
    // Explicit host deny cannot be overridden by Guardian allow or Antigravity allow
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "deny",
        antigravityReview: "allow",
        guardianOutcome: ADVISORY_ALLOW,
        requiresHumanApproval: false,
        humanApproved: true,
      }),
    ).toEqual({ decision: "deny", reasonCode: "host_policy_deny" });

    // Antigravity deny cannot be overridden by Guardian allow
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "deny",
        guardianOutcome: ADVISORY_ALLOW,
        requiresHumanApproval: false,
        humanApproved: true,
      }),
    ).toEqual({ decision: "deny", reasonCode: "antigravity_review_deny" });

    // Guardian deny cannot be overridden by Antigravity allow
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "allow",
        guardianOutcome: GUARDIAN_DENY,
        requiresHumanApproval: false,
        humanApproved: true,
      }),
    ).toEqual({ decision: "deny", reasonCode: "guardian_denied" });

    // Mandatory human approval cannot be replaced by Guardian allow
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "allow",
        guardianOutcome: ADVISORY_ALLOW,
        requiresHumanApproval: true,
        humanApproved: false,
      }),
    ).toEqual({ decision: "ask", reasonCode: "human_approval_required" });

    // Host ask still prompts human even if Guardian allows
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "ask",
        antigravityReview: "allow",
        guardianOutcome: ADVISORY_ALLOW,
        requiresHumanApproval: false,
        humanApproved: false,
      }),
    ).toEqual({ decision: "ask", reasonCode: "host_permission_ask" });

    // Neither formal review available -> deny
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "unavailable",
        guardianOutcome: null,
        requiresHumanApproval: false,
        humanApproved: false,
      }),
    ).toEqual({ decision: "deny", reasonCode: "no_formal_review_available" });

    // Guardian timeout/unknown with NO Antigravity review -> fail closed
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "unavailable",
        guardianOutcome: GUARDIAN_TIMEOUT,
        requiresHumanApproval: false,
        humanApproved: false,
      }),
    ).toEqual({ decision: "deny", reasonCode: "guardian_unknown" });

    // Guardian timeout/unknown does NOT block when Antigravity standard review is confirmed allow
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "allow",
        guardianOutcome: GUARDIAN_TIMEOUT,
        requiresHumanApproval: false,
        humanApproved: false,
      }),
    ).toEqual({ decision: "allow", reasonCode: "antigravity_review_passed" });

    // Either effective review route passes when host permits
    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "allow",
        guardianOutcome: null,
        requiresHumanApproval: false,
        humanApproved: false,
      }),
    ).toEqual({ decision: "allow", reasonCode: "antigravity_review_passed" });

    expect(
      evaluateCombinedOperationReview({
        hostEffect: "allow",
        antigravityReview: "unavailable",
        guardianOutcome: ADVISORY_ALLOW,
        requiresHumanApproval: false,
        humanApproved: false,
      }),
    ).toEqual({ decision: "allow", reasonCode: "guardian_review_passed" });
  });
});
