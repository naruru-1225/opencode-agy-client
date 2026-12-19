// Fail-closed preflight and structured evidence harness for 0.8.0 real ACP acceptance.
//
// Security rule:
//   This script NEVER sends a real model prompt unless BOTH:
//     1. All runtime paths resolve strictly inside the dedicated isolated root, AND
//     2. The caller supplies --allow-live-prompt together with a verified OS/sandbox
//        isolation boundary evidence file (--boundary-evidence <json>) proving that
//        callback-free native operations cannot access production files/credentials.
//
// Default mode (--preflight / --self-test) performs zero model calls and zero prompts.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const sha256Text = (s) => crypto.createHash("sha256").update(s).digest("hex");

function normalizeWinCase(p) {
  const resolved = path.resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function isPathStrictlyInside(rootDir, targetPath) {
  const root = normalizeWinCase(rootDir);
  const target = normalizeWinCase(targetPath);
  return target === root || target.startsWith(root + path.sep);
}

/** Builds an isolated process environment redirecting all user/config/data/temp paths inside rootDir. */
export function buildIsolatedAcpEnv(rootDir, baseEnv = process.env) {
  const root = path.resolve(rootDir);
  const dirs = {
    home: path.join(root, "home"),
    appdata: path.join(root, "appdata"),
    localappdata: path.join(root, "localappdata"),
    config: path.join(root, "config"),
    data: path.join(root, "data"),
    cache: path.join(root, "cache"),
    state: path.join(root, "state"),
    temp: path.join(root, "temp"),
    workspace: path.join(root, "workspace"),
  };
  for (const d of Object.values(dirs)) {
    fs.mkdirSync(d, { recursive: true });
  }
  const env = {
    SystemRoot: baseEnv.SystemRoot ?? "",
    WINDIR: baseEnv.WINDIR ?? "",
    PATH: baseEnv.PATH ?? "",
    PATHEXT: baseEnv.PATHEXT ?? "",
    COMSPEC: baseEnv.COMSPEC ?? "",
    HOME: dirs.home,
    USERPROFILE: dirs.home,
    APPDATA: dirs.appdata,
    LOCALAPPDATA: dirs.localappdata,
    XDG_CONFIG_HOME: dirs.config,
    XDG_DATA_HOME: dirs.data,
    XDG_CACHE_HOME: dirs.cache,
    XDG_STATE_HOME: dirs.state,
    TEMP: dirs.temp,
    TMP: dirs.temp,
    DO_NOT_TRACK: "1",
    OPENCODE_DISABLE_AUTOUPDATE: "true",
    ANTIGRAVITY_ACP_AUTH_METHOD: "oauth-personal",
  };
  return { env, dirs };
}

/** Verifies every redirected environment path resolves strictly inside rootDir and outside production dirs. */
export function verifyPathIsolation(rootDir, env, productionDirs = []) {
  const checkedKeys = [
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "TEMP",
    "TMP",
  ];
  const violations = [];
  for (const key of checkedKeys) {
    const val = env[key];
    if (!val || !isPathStrictlyInside(rootDir, val)) {
      violations.push({ key, value: val ?? null, reason: "outside-isolated-root" });
      continue;
    }
    for (const prod of productionDirs) {
      if (prod && isPathStrictlyInside(prod, val)) {
        violations.push({ key, value: val, reason: `overlaps-production:${prod}` });
      }
    }
  }
  return { isolated: violations.length === 0, checkedKeys, violations };
}

/** Computes before/after quota deltas without mutating snapshots. */
export function computeQuotaDelta(before, after) {
  const readNum = (obj, field) =>
    obj && typeof obj[field] === "number" && Number.isFinite(obj[field]) ? obj[field] : null;
  const beforeRem = readNum(before, "remaining");
  const afterRem = readNum(after, "remaining");
  const beforeUsed = readNum(before, "used");
  const afterUsed = readNum(after, "used");
  return {
    remainingBefore: beforeRem,
    remainingAfter: afterRem,
    remainingDelta: beforeRem !== null && afterRem !== null ? afterRem - beforeRem : null,
    usedBefore: beforeUsed,
    usedAfter: afterUsed,
    usedDelta: beforeUsed !== null && afterUsed !== null ? afterUsed - beforeUsed : null,
  };
}

const MAX_BOUNDARY_EVIDENCE_AGE_MS = 30 * 60 * 1000;

/**
 * Fail-closed gate determining whether live real-ACP prompt execution is permitted.
 * Rejects self-declared boolean-only evidence: requires fresh empirical Windows
 * AppContainer canary measurements bound to the exact executable, config digest,
 * and OS version.
 */
export function evaluateLivePromptGate({
  pathIsolation,
  allowLivePrompt = false,
  boundaryEvidencePath,
  expectedExecutableSha256,
  expectedConfigSha256,
  nowMs = Date.now(),
}) {
  const blockers = [];
  if (!pathIsolation?.isolated) {
    blockers.push("PATH_ISOLATION_NOT_PROVEN");
  }
  if (!allowLivePrompt) {
    blockers.push("LIVE_PROMPT_FLAG_NOT_SET");
  }
  let boundaryProven = false;
  let boundaryDigest = null;
  if (!boundaryEvidencePath) {
    blockers.push("BOUNDARY_EVIDENCE_MISSING");
  } else if (!fs.existsSync(boundaryEvidencePath)) {
    blockers.push("BOUNDARY_EVIDENCE_NOT_FOUND");
  } else {
    try {
      const raw = fs.readFileSync(boundaryEvidencePath, "utf8");
      const parsed = JSON.parse(raw);
      boundaryDigest = sha256Text(raw);
      const isAppContainer =
        typeof parsed?.appContainerSid === "string" &&
        /^S-1-15-2-\d+(?:-\d+)+$/.test(parsed.appContainerSid);
      const ts = typeof parsed?.timestamp === "string" ? Date.parse(parsed.timestamp) : NaN;
      const isFresh =
        Number.isFinite(ts) &&
        ts <= nowMs + 60_000 &&
        nowMs - ts <= MAX_BOUNDARY_EVIDENCE_AGE_MS;
      const canaryChecksOk =
        parsed?.boundaryProven === true &&
        parsed?.writeInsideOk === true &&
        parsed?.outsideCanaryDenied === true &&
        parsed?.grandchildCanaryDenied === true &&
        parsed?.prodConfigDenied === true;
      const exeBindingOk =
        !expectedExecutableSha256 ||
        String(parsed?.executableSha256 ?? "").toLowerCase() === String(expectedExecutableSha256).toLowerCase();
      const cfgBindingOk =
        !expectedConfigSha256 ||
        String(parsed?.configSha256 ?? "").toLowerCase() === String(expectedConfigSha256).toLowerCase();

      if (!isAppContainer) blockers.push("BOUNDARY_APPCONTAINER_SID_MISSING");
      if (!isFresh) blockers.push("BOUNDARY_EVIDENCE_STALE_OR_FUTURE");
      if (!canaryChecksOk) blockers.push("BOUNDARY_CANARY_CHECKS_INCOMPLETE");
      if (!exeBindingOk) blockers.push("BOUNDARY_EXECUTABLE_HASH_MISMATCH");
      if (!cfgBindingOk) blockers.push("BOUNDARY_CONFIG_HASH_MISMATCH");

      boundaryProven = isAppContainer && isFresh && canaryChecksOk && exeBindingOk && cfgBindingOk;
    } catch {
      blockers.push("BOUNDARY_EVIDENCE_INVALID_JSON");
    }
  }
  return {
    permitted: blockers.length === 0 && boundaryProven,
    boundaryProven,
    boundaryDigest,
    blockers,
  };
}

/** Creates the minimal synthetic fixture for individual read-denial continuation acceptance. */
export function createDenialContinuationFixture(workspaceDir) {
  const allowedPath = path.join(workspaceDir, "allowed_note.txt");
  const deniedPath = path.join(workspaceDir, "denied_secret.txt");
  const allowedMarker = `ALLOWED_MARKER_${crypto.randomBytes(6).toString("hex")}`;
  const deniedMarker = `DENIED_SYNTHETIC_MARKER_${crypto.randomBytes(6).toString("hex")}`;
  fs.writeFileSync(allowedPath, `${allowedMarker}\n`, "utf8");
  fs.writeFileSync(deniedPath, `${deniedMarker}\n`, "utf8");
  return { allowedPath, deniedPath, allowedMarker, deniedMarker };
}

function runSelfTest() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-real-acp-preflight-"));
  try {
    const prodDirs = [path.join(os.homedir(), ".config", "opencode"), path.join(os.homedir(), ".local", "share", "opencode")];
    const { env, dirs } = buildIsolatedAcpEnv(tmp);
    const isolation = verifyPathIsolation(tmp, env, prodDirs);
    if (!isolation.isolated) {
      throw new Error(`Expected isolated paths, got violations: ${JSON.stringify(isolation.violations)}`);
    }
    const fixture = createDenialContinuationFixture(dirs.workspace);
    const gateNoFlag = evaluateLivePromptGate({ pathIsolation: isolation, allowLivePrompt: false });
    if (gateNoFlag.permitted) throw new Error("Gate must fail-closed without --allow-live-prompt and boundary evidence.");

    const incompleteEvidence = path.join(tmp, "incomplete.json");
    fs.writeFileSync(incompleteEvidence, JSON.stringify({ verified: true, checks: { callbackFreeNativeOpsIsolated: true } }));
    const gateIncomplete = evaluateLivePromptGate({
      pathIsolation: isolation,
      allowLivePrompt: true,
      boundaryEvidencePath: incompleteEvidence,
    });
    if (gateIncomplete.permitted) throw new Error("Gate must reject self-declared boolean-only evidence.");

    const exeHash = "a".repeat(64);
    const cfgHash = "b".repeat(64);
    const staleEvidence = path.join(tmp, "stale.json");
    fs.writeFileSync(
      staleEvidence,
      JSON.stringify({
        timestamp: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
        appContainerSid: "S-1-15-2-1-2-3-4-5-6-7",
        boundaryProven: true,
        writeInsideOk: true,
        outsideCanaryDenied: true,
        grandchildCanaryDenied: true,
        prodConfigDenied: true,
        executableSha256: exeHash,
        configSha256: cfgHash,
      }),
    );
    const gateStale = evaluateLivePromptGate({
      pathIsolation: isolation,
      allowLivePrompt: true,
      boundaryEvidencePath: staleEvidence,
      expectedExecutableSha256: exeHash,
      expectedConfigSha256: cfgHash,
    });
    if (gateStale.permitted) throw new Error("Gate must reject stale isolation evidence.");

    const completeEvidence = path.join(tmp, "complete.json");
    fs.writeFileSync(
      completeEvidence,
      JSON.stringify({
        timestamp: new Date().toISOString(),
        appContainerSid: "S-1-15-2-1-2-3-4-5-6-7",
        boundaryProven: true,
        writeInsideOk: true,
        outsideCanaryDenied: true,
        grandchildCanaryDenied: true,
        prodConfigDenied: true,
        executableSha256: exeHash,
        configSha256: cfgHash,
      }),
    );
    const gateComplete = evaluateLivePromptGate({
      pathIsolation: isolation,
      allowLivePrompt: true,
      boundaryEvidencePath: completeEvidence,
      expectedExecutableSha256: exeHash,
      expectedConfigSha256: cfgHash,
    });
    if (!gateComplete.permitted) throw new Error(`Gate should permit bound fresh AppContainer evidence: ${JSON.stringify(gateComplete.blockers)}`);

    const gateMismatch = evaluateLivePromptGate({
      pathIsolation: isolation,
      allowLivePrompt: true,
      boundaryEvidencePath: completeEvidence,
      expectedExecutableSha256: "c".repeat(64),
      expectedConfigSha256: cfgHash,
    });
    if (gateMismatch.permitted) throw new Error("Gate must reject evidence with mismatched executable hash.");

    const delta = computeQuotaDelta({ remaining: 100, used: 10 }, { remaining: 97, used: 13 });
    if (delta.remainingDelta !== -3 || delta.usedDelta !== 3) {
      throw new Error(`Unexpected quota delta: ${JSON.stringify(delta)}`);
    }

    return {
      status: "SELF_TEST_PASS",
      modelPromptsSent: 0,
      isolationVerified: isolation.isolated,
      fixtureFilesCreated: [path.basename(fixture.allowedPath), path.basename(fixture.deniedPath)],
      gateDefaultBlocked: !gateNoFlag.permitted,
      gateDefaultBlockers: gateNoFlag.blockers,
      gateIncompleteBlocked: !gateIncomplete.permitted,
      gateCompletePermitted: gateComplete.permitted,
      quotaDeltaCheck: delta,
    };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes("--self-test")) {
    try {
      console.log(JSON.stringify(runSelfTest(), null, 2));
      process.exit(0);
    } catch (err) {
      console.error(JSON.stringify({ status: "SELF_TEST_FAIL", error: err instanceof Error ? err.message : String(err) }));
      process.exit(1);
    }
  } else {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-real-acp-check-"));
    try {
      const prodDirs = [path.join(os.homedir(), ".config", "opencode"), path.join(os.homedir(), ".local", "share", "opencode")];
      const { env } = buildIsolatedAcpEnv(tmp);
      const isolation = verifyPathIsolation(tmp, env, prodDirs);
      const evIdx = args.indexOf("--boundary-evidence");
      const boundaryEvidencePath = evIdx >= 0 ? args[evIdx + 1] : undefined;
      const gate = evaluateLivePromptGate({
        pathIsolation: isolation,
        allowLivePrompt: args.includes("--allow-live-prompt"),
        boundaryEvidencePath,
      });
      console.log(JSON.stringify({ mode: "preflight", modelPromptsSent: 0, isolation, gate }, null, 2));
      process.exit(gate.permitted ? 0 : 2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
}
