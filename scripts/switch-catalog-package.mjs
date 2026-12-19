// Atomic, fail-closed plugin package switcher for opencode-agy-client.
//
// Security properties:
// - Never trusts comments, version strings, or self-declared files inside targetDir
//   to decide whether the target package contains the pre-spawn Helium execution HOLD.
//   HOLD status is determined ONLY by matching the target package's full recursive
//   inventory SHA-256 against trusted pins (built-in verified pins or caller-supplied
//   --trusted-hold-inventory).
// - Enforces the read-only Helium rollback gate BOTH before staging and immediately
//   before atomic rename whenever the target package is not pinned as having HOLD.
// - Uses an exclusive lockfile to prevent concurrent switcher invocations.
// - Checks common OpenCode backend/desktop process names under --require-stopped.
//   NOTE: Process-name checks are best-effort and cannot prevent renamed binaries,
//   external editors, or processes started after the check. Full quiescence (all
//   OpenCode backend/desktop processes stopped and no concurrent config/DB writers)
//   remains a mandatory operational precondition.
//
// Exit codes:
//   0 = SWITCHED
//   1 = validation/IO/schema error (config left untouched)
//   2 = ROLLBACK_BLOCKED or ROLLBACK_ABORTED_TOCTOU (config left untouched)
//   3 = BACKEND_RUNNING, SWITCH_LOCKED, or CONFIG_MODIFIED_CONCURRENTLY
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { inspectRollbackSafety } from "./check-catalog-rollback.mjs";

const sha256Bytes = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const sha256Text = (s) => sha256Bytes(Buffer.from(s, "utf8"));
const HEX64_RE = /^[0-9a-f]{64}$/i;

// Trusted recursive package inventory SHA-256 pins verified to contain pre-spawn Helium HOLD.
export const TRUSTED_HOLD_INVENTORY_SHA256 = new Set([
  // opencode-agy-client 0.7.1-catalog.4 (verified raw + resolved Helium HOLD)
  "339771b5e055860f0c5540da2cddf70e227c5dfcf994f092e0486d3fabe0c0b7",
]);

function isInsideDir(parent, child) {
  const normParent = path.resolve(parent);
  const normChild = path.resolve(child);
  const p = process.platform === "win32" ? normParent.toLowerCase() : normParent;
  const c = process.platform === "win32" ? normChild.toLowerCase() : normChild;
  return c === p || c.startsWith(p + path.sep);
}

export function computePackageInventorySha256(pkgDir) {
  const root = path.resolve(pkgDir);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Target package directory not found: ${root}`);
  }
  const inventory = [];
  function collect(dir, relative = "") {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const rel = relative ? `${relative}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) collect(full, rel);
      else if (entry.isFile()) inventory.push([rel, sha256Bytes(fs.readFileSync(full))]);
      else throw new Error(`Unsupported entry in target package (fail-closed): ${rel}`);
    }
  }
  collect(root);
  inventory.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return {
    fileCount: inventory.length,
    inventorySha256: sha256Text(JSON.stringify(inventory)),
  };
}

function parseArgs(argv) {
  const out = { requireStopped: false, trustedHoldInventory: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (key === "--require-stopped") {
      out.requireStopped = true;
    } else if (key === "--trusted-hold-inventory" && argv[i + 1]) {
      out.trustedHoldInventory.push(argv[++i]);
    } else if (
      (key === "--config" ||
        key === "--db" ||
        key === "--target" ||
        key === "--backup" ||
        key === "--profile" ||
        key === "--expect-target-inventory") &&
      argv[i + 1]
    ) {
      out[key.slice(2).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase())] = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${key}`);
    }
  }
  if (!out.config || !out.db || !out.target) {
    throw new Error(
      "Required: --config <opencode.json> --db <opencode.db> --target <package-dir> [--profile <dir>] [--backup <file>] [--require-stopped] [--trusted-hold-inventory <sha256>] [--expect-target-inventory <sha256>]",
    );
  }
  return out;
}

function listRunningOpenCodeProcesses() {
  if (process.platform === "win32") {
    const res = spawnSync("tasklist", ["/FO", "CSV", "/NH"], { encoding: "utf8", windowsHide: true });
    if (res.status !== 0) {
      throw new Error("Fail-closed: unable to inspect running processes via tasklist.");
    }
    const found = [];
    for (const line of String(res.stdout ?? "").split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const m = /^"([^"]+)"/.exec(trimmed);
      const imageName = m ? m[1] : trimmed.split(",")[0] ?? "";
      if (/^opencode(?:[-_]cli|[-_]desktop)?\.exe$/i.test(imageName)) {
        found.push(imageName);
      }
    }
    return [...new Set(found)];
  }
  const names = ["opencode-cli", "opencode", "opencode-desktop"];
  const found = [];
  for (const name of names) {
    const res = spawnSync("pgrep", ["-x", name], { encoding: "utf8" });
    if (res.status === 0 && String(res.stdout ?? "").trim()) {
      found.push(name);
    }
  }
  return found;
}

function matchesExactAgyPluginEntry(pkgSpec) {
  if (typeof pkgSpec !== "string") return false;
  let normalized = pkgSpec.trim();
  if (!normalized) return false;
  if (/^file:\/\//i.test(normalized)) {
    try {
      normalized = fileURLToPath(normalized);
    } catch {
      return false;
    }
  }
  const slashNorm = normalized.replace(/\\/g, "/").replace(/\/+$/, "");
  if (slashNorm.toLowerCase() === "opencode-agy-client") return true;
  if (/^opencode-agy-client@[0-9A-Za-z._-]+$/i.test(slashNorm)) return true;
  const lastSegment = slashNorm.split("/").pop() ?? "";
  return lastSegment.toLowerCase() === "opencode-agy-client";
}

function writeFileAtomic(filePath, content) {
  const tmp = `${filePath}.restore-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, filePath);
}

export function switchCatalogPackage({
  config,
  db,
  target,
  backup,
  profile,
  requireStopped = false,
  trustedHoldInventory = [],
  expectTargetInventory,
}) {
  const configPath = path.resolve(config);
  const dbPath = path.resolve(db);
  const targetDir = path.resolve(target);
  if (!fs.existsSync(configPath)) throw new Error(`Config not found: ${configPath}`);
  if (!fs.existsSync(dbPath)) throw new Error(`DB not found: ${dbPath}`);
  if (profile) {
    const profileDir = path.resolve(profile);
    if (!fs.existsSync(profileDir) || !fs.statSync(profileDir).isDirectory()) {
      throw new Error(`Profile directory not found: ${profileDir}`);
    }
    if (!isInsideDir(profileDir, configPath) || !isInsideDir(profileDir, dbPath)) {
      throw new Error("PROFILE_MISMATCH: config and db paths must both reside inside the specified --profile directory.");
    }
  }

  for (const h of trustedHoldInventory) {
    if (typeof h !== "string" || !HEX64_RE.test(h.trim())) {
      throw new Error(`Invalid --trusted-hold-inventory SHA-256 hex: ${h}`);
    }
  }
  if (expectTargetInventory !== undefined && !HEX64_RE.test(String(expectTargetInventory).trim())) {
    throw new Error(`Invalid --expect-target-inventory SHA-256 hex: ${expectTargetInventory}`);
  }

  if (requireStopped) {
    const running = listRunningOpenCodeProcesses();
    if (running.length > 0) {
      return {
        switched: false,
        status: "BACKEND_RUNNING",
        exitCode: 3,
        runningProcesses: running,
        configPath,
        dbPath,
        note: "Stop all OpenCode backend/desktop processes before switching. Process-name checks are best-effort; full quiescence is required.",
      };
    }
  }

  const walPath = `${dbPath}-wal`;
  const hasNonEmptyWal = fs.existsSync(walPath) && fs.statSync(walPath).size > 0;

  const lockPath = `${configPath}.switch.lock`;
  let lockFd;
  try {
    lockFd = fs.openSync(lockPath, "wx");
    fs.writeFileSync(lockFd, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }) + "\n");
  } catch (err) {
    if (err && err.code === "EEXIST") {
      return {
        switched: false,
        status: "SWITCH_LOCKED",
        exitCode: 3,
        lockPath,
        configPath,
        dbPath,
        note: "Another switch-catalog-package invocation holds the lockfile (or a prior run aborted before cleanup).",
      };
    }
    throw err;
  }

  let backupPath;
  let backupCreated = false;
  let renamed = false;
  try {
    const rawBefore = fs.readFileSync(configPath, "utf8");
    const beforeSha256 = sha256Text(rawBefore);
    const parsed = JSON.parse(rawBefore);
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.plugins)) {
      throw new Error("Config missing plugins array.");
    }
    const matchingEntries = parsed.plugins.filter((p) => p && matchesExactAgyPluginEntry(p.package));
    if (matchingEntries.length === 0) {
      throw new Error("NO_PLUGIN_ENTRY: No exact opencode-agy-client entry found in plugins[].");
    }
    if (matchingEntries.length > 1) {
      throw new Error(`AMBIGUOUS_PLUGIN_ENTRY: Found ${matchingEntries.length} opencode-agy-client entries in plugins[]; refusing to guess.`);
    }
    const entry = matchingEntries[0];

    const pkgPath = path.join(targetDir, "package.json");
    if (!fs.existsSync(pkgPath)) {
      throw new Error(`Target package missing package.json: ${targetDir}`);
    }
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    const version = String(pkg.version ?? "unknown");
    const { fileCount, inventorySha256 } = computePackageInventorySha256(targetDir);

    if (expectTargetInventory && inventorySha256 !== String(expectTargetInventory).trim().toLowerCase()) {
      throw new Error(
        `TARGET_HASH_MISMATCH: expected inventory ${expectTargetInventory}, got ${inventorySha256}.`,
      );
    }

    const trustedSet = new Set([
      ...TRUSTED_HOLD_INVENTORY_SHA256,
      ...trustedHoldInventory.map((h) => h.trim().toLowerCase()),
    ]);
    // HOLD status comes strictly from verified inventory hash pins — never from comments or version text.
    const hasHold = trustedSet.has(inventorySha256);

    if (!hasHold) {
      const preCheck = inspectRollbackSafety(dbPath);
      if (!preCheck.safeToRollback) {
        return {
          switched: false,
          status: "ROLLBACK_BLOCKED",
          exitCode: 2,
          targetVersion: version,
          targetInventorySha256: inventorySha256,
          targetFileCount: fileCount,
          targetHasHeliumHold: false,
          configPath,
          dbPath,
          walNonEmpty: hasNonEmptyWal,
          check: preCheck,
        };
      }
    }

    backupPath = backup ? path.resolve(backup) : `${configPath}.backup-${Date.now()}-${process.pid}`;
    fs.writeFileSync(backupPath, rawBefore, { encoding: "utf8", flag: "wx" });
    backupCreated = true;

    const previousPackage = entry.package;
    entry.package = pathToFileURL(targetDir).href;
    const nextRaw = JSON.stringify(parsed, null, 2) + "\n";
    const tmpPath = `${configPath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
    fs.writeFileSync(tmpPath, nextRaw, "utf8");

    try {
      // Optimistic concurrency + TOCTOU re-check immediately before atomic rename.
      if (sha256Text(fs.readFileSync(configPath, "utf8")) !== beforeSha256) {
        fs.rmSync(tmpPath, { force: true });
        if (backupCreated && backupPath) {
          fs.rmSync(backupPath, { force: true });
          backupCreated = false;
        }
        return {
          switched: false,
          status: "CONFIG_MODIFIED_CONCURRENTLY",
          exitCode: 3,
          configPath,
          dbPath,
          backupCleaned: true,
        };
      }
      if (!hasHold) {
        const postCheck = inspectRollbackSafety(dbPath);
        if (!postCheck.safeToRollback) {
          fs.rmSync(tmpPath, { force: true });
          if (backupCreated && backupPath) {
            fs.rmSync(backupPath, { force: true });
            backupCreated = false;
          }
          return {
            switched: false,
            status: "ROLLBACK_ABORTED_TOCTOU",
            exitCode: 2,
            targetVersion: version,
            targetInventorySha256: inventorySha256,
            targetFileCount: fileCount,
            targetHasHeliumHold: false,
            configPath,
            dbPath,
            backupCleaned: true,
            check: postCheck,
          };
        }
      }
      fs.renameSync(tmpPath, configPath);
      renamed = true;
      return {
        switched: true,
        status: "SWITCHED",
        exitCode: 0,
        targetVersion: version,
        targetInventorySha256: inventorySha256,
        targetFileCount: fileCount,
        targetHasHeliumHold: hasHold,
        previousPackage,
        newPackage: entry.package,
        configPath,
        dbPath,
        backupPath,
        walNonEmpty: hasNonEmptyWal,
        concurrencyGuarantee:
          "best-effort-single-writer-requires-quiescence: lockfile serializes this script only; process-name checks do not prevent renamed binaries or external writers.",
      };
    } catch (error) {
      if (fs.existsSync(tmpPath)) fs.rmSync(tmpPath, { force: true });
      if (!renamed && backupCreated && backupPath) {
        fs.rmSync(backupPath, { force: true });
        backupCreated = false;
      }
      try {
        if (fs.existsSync(configPath) && fs.readFileSync(configPath, "utf8") !== rawBefore) {
          writeFileAtomic(configPath, rawBefore);
        }
      } catch {
        // Leave original backup on disk if atomic recovery fails.
      }
      throw error;
    }
  } finally {
    try {
      if (lockFd !== undefined) fs.closeSync(lockFd);
    } catch {}
    try {
      if (fs.existsSync(lockPath)) fs.rmSync(lockPath, { force: true });
    } catch {}
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

if (isMain) {
  try {
    const args = parseArgs(process.argv.slice(2));
    const result = switchCatalogPackage(args);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.exitCode);
  } catch (error) {
    console.error(
      JSON.stringify({
        switched: false,
        status: "ERROR",
        error: error instanceof Error ? error.message : String(error),
      }),
    );
    process.exit(1);
  }
}
