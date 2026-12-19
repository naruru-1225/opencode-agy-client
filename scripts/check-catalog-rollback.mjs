// Read-only preflight gate before rolling back from 0.7.1-catalog.x to 0.7.1.
// Baseline 0.7.1 lacks the pre-spawn Helium execution HOLD, so any session or
// persisted plugin state referencing gemini-helium must be explicitly switched
// by the owner before restoring 0.7.1.
//
// Exit codes:
//   0 = safeToRollback (0 references to gemini-helium found)
//   2 = ROLLBACK_BLOCKED (1+ references to gemini-helium found)
//   1 = error / fail-closed (DB missing, unreadable, or unknown schema)
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const HELIUM_MODEL_RE = /gemini[-_\s]?helium/i;
const CATALOG_CACHE_KEY_RE = /(?:^|:)opencode-agy-client:catalog:v\d+$/i;

function decodeValueText(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (value instanceof Uint8Array) return Buffer.from(value).toString("utf8");
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function matchesHelium(value) {
  const raw = decodeValueText(value);
  if (!raw) return false;
  if (HELIUM_MODEL_RE.test(raw)) return true;
  if (raw.includes("%")) {
    try {
      const decoded = decodeURIComponent(raw);
      if (HELIUM_MODEL_RE.test(decoded)) return true;
    } catch {
      // Malformed percent-encoding; rely on raw check and do not throw.
    }
  }
  return false;
}

function isCatalogCacheKey(key) {
  return CATALOG_CACHE_KEY_RE.test(key);
}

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
      const colRows = db.prepare(`PRAGMA table_info("${tbl}")`).all();
      const cols = colRows.map((c) => String(c.name)).filter(Boolean);
      if (cols.length === 0) {
        throw new Error(`Fail-closed: table "${tbl}" has no readable columns.`);
      }
      const quotedCols = cols.map((c) => `"${c.replace(/"/g, '""')}"`).join(", ");
      const rows = db.prepare(`SELECT ${quotedCols} FROM "${tbl}"`).all();
      for (const row of rows) {
        const matchedColumns = [];
        for (const col of cols) {
          if (matchesHelium(row[col])) {
            matchedColumns.push(col);
          }
        }
        if (matchedColumns.length > 0) {
          findings.push({
            table: tbl,
            id: row.id ?? null,
            title: typeof row.title === "string" ? row.title.slice(0, 120) : null,
            model: typeof row.model === "string" ? row.model : null,
            matchedColumns,
          });
        }
      }
    }

    if (tables.includes("kv")) {
      checkedTables.push("kv");
      const kvCols = db.prepare('PRAGMA table_info("kv")').all().map((c) => String(c.name));
      if (!kvCols.includes("key") || !kvCols.includes("value")) {
        throw new Error('Fail-closed: table "kv" does not have expected "key" and "value" columns.');
      }
      const rows = db.prepare('SELECT "key", "value" FROM "kv"').all();
      for (const row of rows) {
        const key = decodeValueText(row.key);
        if (isCatalogCacheKey(key)) continue;
        if (matchesHelium(row.value) || matchesHelium(key)) {
          findings.push({
            table: "kv",
            key,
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
          ? "No persisted sessions or non-catalog KV state reference gemini-helium."
          : "ROLLBACK_BLOCKED: Switch listed sessions/state away from gemini-helium before restoring 0.7.1 (baseline lacks pre-spawn Helium HOLD).",
    };
  } finally {
    db.close();
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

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
