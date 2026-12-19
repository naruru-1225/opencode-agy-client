// Atomic, fail-closed plugin package switcher for opencode-agy-client.
// Enforces the read-only Helium rollback gate BOTH before writing config and
// again immediately before commit (TOCTOU re-check) whenever switching to a
// package that does not contain the pre-spawn Helium execution HOLD.
//
// Usage:
//   node scripts/switch-catalog-package.mjs --config <opencode.json> --db <opencode.db> --target <package-dir> [--backup <backup.json>]
//
// Exit codes:
//   0 = switched safely (backup written)
//   2 = ROLLBACK_BLOCKED or ROLLBACK_ABORTED_TOCTOU (config left untouched / restored)
//   1 = validation/IO error (config left untouched)
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { inspectRollbackSafety } from "./check-catalog-rollback.mjs";

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if ((key === "--config" || key === "--db" || key === "--target" || key === "--backup") && argv[i + 1]) {
      out[key.slice(2)] = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${key}`);
    }
  }
  if (!out.config || !out.db || !out.target) {
    throw new Error("Required: --config <opencode.json> --db <opencode.db> --target <package-dir>");
  }
  return out;
}

function targetHasHeliumHold(targetDir) {
  const pkgPath = path.join(targetDir, "package.json");
  const bridgePath = path.join(targetDir, "src", "session-bridge.ts");
  if (!fs.existsSync(pkgPath) || !fs.existsSync(bridgePath)) {
    throw new Error(`Target package missing package.json or src/session-bridge.ts: ${targetDir}`);
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  const bridge = fs.readFileSync(bridgePath, "utf8");
  const hasHold =
    /gemini-helium\(\?:\-\|\$\)/i.test(bridge) &&
    bridge.includes("model_not_accepted") &&
    bridge.includes("Helium execution is not accepted");
  return { version: String(pkg.version ?? "unknown"), hasHold };
}

export function switchCatalogPackage({ config, db, target, backup }) {
  const configPath = path.resolve(config);
  const dbPath = path.resolve(db);
  const targetDir = path.resolve(target);
  if (!fs.existsSync(configPath)) throw new Error(`Config not found: ${configPath}`);
  if (!fs.existsSync(dbPath)) throw new Error(`DB not found: ${dbPath}`);

  const rawBefore = fs.readFileSync(configPath, "utf8");
  const parsed = JSON.parse(rawBefore);
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.plugins)) {
    throw new Error("Config missing plugins array.");
  }
  const entry = parsed.plugins.find(
    (p) => p && typeof p.package === "string" && p.package.toLowerCase().includes("opencode-agy-client"),
  );
  if (!entry) throw new Error("No opencode-agy-client entry found in plugins[].");

  const { version, hasHold } = targetHasHeliumHold(targetDir);
  if (!hasHold) {
    const preCheck = inspectRollbackSafety(dbPath);
    if (!preCheck.safeToRollback) {
      return {
        switched: false,
        status: "ROLLBACK_BLOCKED",
        exitCode: 2,
        targetVersion: version,
        targetHasHeliumHold: false,
        configPath,
        dbPath,
        check: preCheck,
      };
    }
  }

  const backupPath = backup ? path.resolve(backup) : `${configPath}.backup-${Date.now()}`;
  fs.writeFileSync(backupPath, rawBefore, { encoding: "utf8", flag: "wx" });

  const previousPackage = entry.package;
  entry.package = pathToFileURL(targetDir).href;
  const nextRaw = JSON.stringify(parsed, null, 2) + "\n";
  const tmpPath = `${configPath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, nextRaw, "utf8");

  try {
    // Post-stage TOCTOU re-check immediately before atomic rename.
    if (!hasHold) {
      const postCheck = inspectRollbackSafety(dbPath);
      if (!postCheck.safeToRollback) {
        fs.rmSync(tmpPath, { force: true });
        return {
          switched: false,
          status: "ROLLBACK_ABORTED_TOCTOU",
          exitCode: 2,
          targetVersion: version,
          targetHasHeliumHold: false,
          configPath,
          dbPath,
          backupPath,
          check: postCheck,
        };
      }
    }
    fs.renameSync(tmpPath, configPath);
    return {
      switched: true,
      status: "SWITCHED",
      exitCode: 0,
      targetVersion: version,
      targetHasHeliumHold: hasHold,
      previousPackage,
      newPackage: entry.package,
      configPath,
      dbPath,
      backupPath,
    };
  } catch (error) {
    if (fs.existsSync(tmpPath)) fs.rmSync(tmpPath, { force: true });
    // Ensure config remains identical to backup on unexpected error.
    if (fs.readFileSync(configPath, "utf8") !== rawBefore) {
      fs.writeFileSync(configPath, rawBefore, "utf8");
    }
    throw error;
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
    console.error(JSON.stringify({ switched: false, status: "ERROR", error: error instanceof Error ? error.message : String(error) }));
    process.exit(1);
  }
}
