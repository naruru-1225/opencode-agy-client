// Read-only preflight gate before rolling back from 0.7.1-catalog.3 to 0.7.1.
// Baseline 0.7.1 lacks catalog.3's pre-spawn Helium execution HOLD, so any
// session retaining gemini-helium must be explicitly switched by the owner
// before switching the plugin package reference back to 0.7.1.
//
// Exit codes:
//   0 = safeToRollback (0 sessions retain gemini-helium)
//   2 = ROLLBACK_BLOCKED (1+ sessions retain gemini-helium)
//   1 = error / fail-closed (DB missing or unreadable)
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const HELIUM_MODEL_RE = /gemini-helium(?![a-z0-9_])/i;

export function inspectRollbackSafety(dbPath) {
  const resolved = path.resolve(dbPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`OpenCode database not found: ${resolved}`);
  }
  const db = new DatabaseSync(resolved, { readOnly: true });
  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
      .all()
      .map((row) => String(row.name));
    const findings = [];
    const checkedTables = [];

    const sessionTables = ["session_v2", "session"].filter((t) => tables.includes(t));
    if (sessionTables.length === 0) {
      throw new Error("Fail-closed: neither session_v2 nor session table found in OpenCode DB.");
    }
    for (const tbl of sessionTables) {
      checkedTables.push(tbl);
      const cols = db.prepare(`PRAGMA table_info("${tbl}")`).all().map((c) => String(c.name));
      const selectCols = ["id", "title", "model", "provider_id", "model_id", "data"].filter((c) => cols.includes(c));
      if (selectCols.length > 0) {
        const rows = db.prepare(`SELECT ${selectCols.join(", ")} FROM "${tbl}"`).all();
        for (const row of rows) {
          const modelStr = typeof row.model === "string" ? row.model : JSON.stringify(row);
          if (HELIUM_MODEL_RE.test(modelStr)) {
            findings.push({
              table: tbl,
              id: row.id ?? null,
              title: typeof row.title === "string" ? row.title.slice(0, 120) : null,
              model: typeof row.model === "string" ? row.model : null,
            });
          }
        }
      }
    }

    if (tables.includes("kv")) {
      checkedTables.push("kv");
      const rows = db
        .prepare("SELECT key, value FROM kv WHERE key LIKE '%opencode-agy-client%' AND key NOT LIKE '%catalog%'")
        .all();
      for (const row of rows) {
        if (typeof row.value === "string" && HELIUM_MODEL_RE.test(row.value)) {
          findings.push({
            table: "kv",
            key: String(row.key),
          });
        }
      }
    }

    return {
      dbPath: resolved,
      checkedTables,
      heliumReferenceCount: findings.length,
      heliumReferences: findings,
      safeToRollback: checkedTables.length > 0 && findings.length === 0,
      note:
        findings.length === 0
          ? "No persisted sessions or plugin state reference gemini-helium."
          : "ROLLBACK_BLOCKED: Switch listed sessions away from gemini-helium before restoring 0.7.1 (baseline lacks pre-spawn Helium HOLD).",
    };
  } finally {
    db.close();
  }
}

const isMain = import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}` ||
  (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")));

if (isMain) {
  const dbArg = process.argv[2];
  if (!dbArg) {
    console.error("Usage: node check-catalog-rollback.mjs <path-to-opencode.db>");
    process.exit(1);
  }
  try {
    const result = inspectRollbackSafety(dbArg);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.safeToRollback ? 0 : 2);
  } catch (error) {
    console.error(JSON.stringify({ safeToRollback: false, error: error instanceof Error ? error.message : String(error) }));
    process.exit(1);
  }
}
