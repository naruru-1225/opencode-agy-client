import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { CoreIpcClient } from "./core-ipc-client.js";

/**
 * Windows OpenCode client for CORE's official shared memory IPC contract
 * (`core.ipc/v1.0` `memory.*` operations).
 *
 * Strictly communicates through an injected `CoreHttpClient` / `CoreIpcClient`
 * (NEVER connects directly to Google Drive).
 *
 * Security invariants:
 * - Refuses secrets, credentials, oversized dumps, full transcripts, and raw
 *   source code blocks before any IPC call.
 * - Strictly separates `USER_DIRECT` from `AI_GENERATED` / `IMPORTED` / `UNKNOWN`.
 * - Deduplicates writes via deterministic `canonical_key` / `idempotencyKey`.
 * - Enforces context injection budgets and skips expired/deleted/archived records.
 * - Degrades gracefully on any CORE outage without disrupting OpenCode.
 */

export type MemoryProvenanceClass = "USER_DIRECT" | "AI_GENERATED" | "IMPORTED" | "UNKNOWN";
export type MemorySensitivityClass = "ordinary_personal" | "work_internal" | "restricted";

export interface CoreMemoryRecord {
  readonly record_id: string;
  readonly canonical_key: string;
  readonly major_category: string;
  readonly project: string;
  readonly tags: readonly string[];
  readonly title: string;
  readonly content: string;
  readonly record_kind: string;
  readonly storage_format: string;
  readonly provenance: MemoryProvenanceClass | string;
  readonly provenance_verification?: "verified" | "client_reported_unverified" | string;
  readonly confidence?: number;
  readonly confirmed_fact?: boolean;
  readonly lifecycle?: string;
  readonly expires_at?: string | null;
  readonly version?: number;
  readonly updated_at?: string;
}

export interface MemoryWriteInput {
  readonly project: string;
  readonly majorCategory?: string;
  readonly tags?: readonly string[];
  readonly title: string;
  readonly content: string;
  readonly provenance: MemoryProvenanceClass;
  readonly sensitivity?: MemorySensitivityClass;
  readonly purpose?: string;
  readonly canonicalKey?: string;
  readonly parentId?: string;
  readonly expiresAt?: string;
  readonly confidence?: number;
  readonly claimedConfirmedFact?: boolean;
}

export interface MemoryLookupRef {
  readonly recordId?: string;
  readonly canonicalKey?: string;
}

export interface MemoryHistoryResult {
  readonly record_id: string;
  readonly canonical_key: string;
  readonly version: number;
  readonly lifecycle: string;
  readonly history: readonly Record<string, unknown>[];
}

export interface MemoryForgetResult {
  readonly ok: boolean;
  readonly record_id?: string;
  readonly tombstoned?: boolean;
  readonly forgotten?: boolean;
}

export interface MemoryContextResult {
  readonly text: string;
  readonly records: readonly CoreMemoryRecord[];
  readonly degraded: boolean;
  readonly skippedExpired: number;
  readonly truncated: boolean;
  readonly errorCode?: string;
}

export interface MemoryWriteOutcome {
  readonly ok: boolean;
  readonly record?: CoreMemoryRecord;
  readonly status?: string;
  readonly reason?: string;
  readonly rejectedLocally?: boolean;
}

export const MAX_MEMORY_CONTENT_CHARS = 4_096;
export const DEFAULT_CONTEXT_MAX_ITEMS = 5;
export const DEFAULT_CONTEXT_MAX_CHARS = 2_000;

const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/iu,
  /\bsk-[A-Za-z0-9_-]{16,}\b/u,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/u,
  /\bAIza[0-9A-Za-z_-]{20,}\b/u,
  /\bAuthorization:\s*Bearer\s+\S+/iu,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/iu,
  /\b(?:api[_-]?key|password|passwd|secret|access[_-]?token|refresh[_-]?token)\s*[:=]\s*["']?[^\s"']{6,}/iu,
];

export function validateMemoryWriteContent(content: string): {
  readonly ok: true;
} | {
  readonly ok: false;
  readonly reason: "empty_content" | "content_too_large" | "contains_secret" | "raw_code_dump";
} {
  if (typeof content !== "string" || !content.trim()) {
    return { ok: false, reason: "empty_content" };
  }
  const trimmed = content.trim();
  if (trimmed.length > MAX_MEMORY_CONTENT_CHARS) {
    return { ok: false, reason: "content_too_large" };
  }
  for (const rx of SECRET_PATTERNS) {
    if (rx.test(trimmed)) {
      return { ok: false, reason: "contains_secret" };
    }
  }
  // Reject large raw fenced code blocks (summaries belong in memory, not source files).
  const fenceMatches = trimmed.match(/```[\s\S]*?```/gu);
  if (fenceMatches) {
    const fencedLines = fenceMatches.reduce((acc, block) => acc + block.split(/\r?\n/u).length, 0);
    if (fencedLines > 20) {
      return { ok: false, reason: "raw_code_dump" };
    }
  }
  return { ok: true };
}

export function computeMemoryIdempotencyKey(input: {
  readonly project: string;
  readonly majorCategory: string;
  readonly title: string;
  readonly content: string;
}): string {
  const normalized = [
    input.project.trim().toLowerCase(),
    input.majorCategory.trim().toLowerCase(),
    input.title.trim().toLowerCase(),
    input.content.trim().replace(/\s+/gu, " "),
  ].join("\n");
  return `mem-idem-${createHash("sha256").update(normalized).digest("hex").slice(0, 24)}`;
}

export function computeCanonicalKey(input: {
  readonly project: string;
  readonly majorCategory: string;
  readonly title: string;
}): string {
  const slug = input.title
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "-")
    .replace(/^-+|-+$/gu, "")
    .slice(0, 48) || "note";
  const proj = input.project.trim().toLowerCase().replace(/[^a-z0-9_-]+/gu, "-").slice(0, 32) || "core";
  const cat = input.majorCategory.trim().toLowerCase().replace(/[^a-z0-9_-]+/gu, "-").slice(0, 24) || "general";
  return `${proj}:${cat}:${slug}`;
}

/**
 * Derive a collision-free, cross-platform project identifier.
 * - Prefers normalized git origin `owner/repo` so Mac and Windows share the same ID.
 * - Falls back to `<basename>-<sha256_8(normalized_abs_path)>` so distinct directories
 *   sharing the same leaf name never collide.
 */
export function deriveProjectId(cwd: string): string {
  const raw = (cwd || "").trim();
  if (!raw) return "core";
  const normalized = path.resolve(raw).replace(/\\/g, "/").replace(/\/+$/u, "");
  try {
    let cur = normalized;
    for (let i = 0; i < 6; i++) {
      const cfgPath = path.join(cur, ".git", "config");
      if (existsSync(cfgPath)) {
        const cfg = readFileSync(cfgPath, "utf8");
        const m = cfg.match(/\[remote "origin"\][\s\S]*?url\s*=\s*(\S+)/iu);
        if (m) {
          const url = m[1].trim().replace(/\.git$/iu, "");
          const slug = url.match(/[:/]([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)$/u);
          if (slug) return slug[1].toLowerCase();
        }
        break;
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  } catch {
    // fall through to path-hashed ID
  }
  const base = path.basename(normalized).toLowerCase().replace(/[^a-z0-9._-]+/gu, "-").replace(/^-+|-+$/gu, "") || "project";
  const shortHash = createHash("sha256").update(normalized.toLowerCase()).digest("hex").slice(0, 8);
  return `${base}-${shortHash}`;
}

export function isRecordExpired(record: CoreMemoryRecord, nowMs = Date.now()): boolean {
  if (!record.expires_at) return false;
  const expMs = Date.parse(record.expires_at);
  if (!Number.isFinite(expMs)) return true; // fail closed on unparseable expiry
  return nowMs >= expMs;
}

export function formatMemoryContextBlock(
  records: readonly CoreMemoryRecord[],
  options: {
    readonly maxItems?: number;
    readonly maxChars?: number;
    readonly nowMs?: number;
    readonly preserveOrder?: boolean;
  } = {},
): MemoryContextResult {
  const maxItems = options.maxItems ?? DEFAULT_CONTEXT_MAX_ITEMS;
  const maxChars = options.maxChars ?? DEFAULT_CONTEXT_MAX_CHARS;
  const nowMs = options.nowMs ?? Date.now();

  let skippedExpired = 0;
  const eligible = records.filter((rec) => {
    if (!rec || typeof rec.content !== "string" || !rec.content.trim()) return false;
    if (rec.lifecycle && rec.lifecycle !== "active") return false;
    if (isRecordExpired(rec, nowMs)) {
      skippedExpired += 1;
      return false;
    }
    return true;
  });

  // Prioritize verified USER_DIRECT > unverified USER_DIRECT > confirmed > AI_GENERATED.
  if (!options.preserveOrder) eligible.sort((a, b) => {
    const score = (r: CoreMemoryRecord) =>
      (r.provenance === "USER_DIRECT" && r.provenance_verification === "verified" ? 8 : 0) +
      (r.provenance === "USER_DIRECT" ? 4 : 0) +
      (r.confirmed_fact ? 2 : 0);
    return score(b) - score(a);
  });

  const selected: CoreMemoryRecord[] = [];
  const lines: string[] = [];
  let usedChars = 0;
  let truncated = false;
  const seenKeys = new Set<string>();

  for (const rec of eligible) {
    if (selected.length >= maxItems) {
      truncated = true;
      break;
    }
    if (seenKeys.has(rec.canonical_key)) continue;
    const provTag =
      rec.provenance === "USER_DIRECT"
        ? rec.provenance_verification === "verified"
          ? "USER_DIRECT|verified"
          : "USER_DIRECT|unverified"
        : "AI_GENERATED_OR_OTHER";
    const line = `- [${provTag} | ${rec.project}/${rec.major_category}] ${rec.title}: ${rec.content.trim().replace(/\s+/gu, " ")}`;
    if (usedChars + line.length > maxChars) {
      truncated = true;
      break;
    }
    seenKeys.add(rec.canonical_key);
    selected.push(rec);
    lines.push(line);
    usedChars += line.length + 1;
  }

  return Object.freeze({
    text: lines.length > 0 ? `[CORE Shared Memory Context]\n${lines.join("\n")}` : "",
    records: Object.freeze(selected),
    degraded: false,
    skippedExpired,
    truncated,
  });
}

const SEARCH_STOP_WORDS = new Set([
  "about", "after", "again", "also", "and", "are", "can", "could", "for", "from", "have", "how", "please", "remember", "tell", "that", "the", "their", "this", "what", "when", "which", "with", "would", "your",
  "これ", "それ", "あれ", "こと", "もの", "ため", "よう", "について", "ください", "お願い", "教え", "記憶", "今回", "現在", "確認", "ます", "です", "する", "ある", "いる", "から", "まで", "この", "その", "どう", "何",
]);

/** Conservative lexical matching: no match means no injected memory. */
export function rankMemoryForConversation(records: readonly CoreMemoryRecord[], query: string, project: string): CoreMemoryRecord[] {
  const normalize = (s: string) => s.normalize("NFKC").toLocaleLowerCase();
  const segmenter = new Intl.Segmenter("ja", { granularity: "word" });
  const tokens = new Set<string>();
  for (const part of segmenter.segment(normalize(query).slice(0, 8000))) {
    if (!part.isWordLike) continue;
    const token = part.segment;
    if (SEARCH_STOP_WORDS.has(token)) continue;
    if (/^[a-z0-9_-]+$/u.test(token) ? token.length < 4 : token.length < 2) continue;
    tokens.add(token);
    if (tokens.size >= 64) break;
  }
  if (!tokens.size) return [];
  return records.flatMap((rec) => {
    if (!rec || rec.project !== project || typeof rec.title !== "string" || typeof rec.content !== "string") return [];
    const title = normalize(rec.title), content = normalize(rec.content);
    let score = 0;
    for (const token of tokens) {
      // Require whole English words to avoid short substring coincidences.
      const matches = (text: string) => /^[a-z0-9_-]+$/u.test(token)
        ? text.split(/[^a-z0-9_-]+/u).includes(token)
        : text.includes(token);
      if (matches(title)) score += 4;
      else if (matches(content)) score += 2;
    }
    return score >= 2 ? [{ rec, score }] : [];
  }).sort((a, b) => b.score - a.score).map(({ rec }) => rec);
}

/**
 * Extract concise, safe candidate notes from a single turn message.
 * NEVER extracts full transcripts, code blocks, or secrets.
 * Assistant-originated notes are strictly marked `AI_GENERATED`.
 */
export function extractMemoryCandidatesFromTurn(input: {
  readonly role: "user" | "assistant";
  readonly text: string;
  readonly project: string;
}): readonly MemoryWriteInput[] {
  if (!input.text || !input.text.trim()) return [];
  const out: MemoryWriteInput[] = [];
  const lines = input.text.split(/\r?\n/u);
  for (const raw of lines) {
    const line = raw.trim();
    const match = line.match(/^(?:remember|note|decision|todo|記憶|決定|方針)\s*[:：]\s*(.+)$/iu);
    if (!match) continue;
    const body = match[1].trim();
    if (!validateMemoryWriteContent(body).ok) continue;
    const isDecision = /^(?:decision|決定|方針)/iu.test(line);
    const provenance: MemoryProvenanceClass = input.role === "user" ? "USER_DIRECT" : "AI_GENERATED";
    out.push({
      project: input.project,
      majorCategory: isDecision ? "decision" : "note",
      tags: isDecision ? ["decision"] : ["note"],
      title: body.slice(0, 48),
      content: body,
      provenance,
      claimedConfirmedFact: false,
    });
    if (out.length >= 3) break;
  }
  return Object.freeze(out);
}

export class CoreSharedMemoryClient {
  private readonly writtenKeys = new Set<string>();

  constructor(private readonly client: Pick<CoreIpcClient, "call"> & Partial<Pick<CoreIpcClient, "clientId" | "connect" | "isConnected" | "handshakeInfo" | "outboxScope" | "outboxDurable">>) {}

  get clientId(): string { return this.client.clientId ?? "windows_opencode"; }
  get outboxScope(): string { return this.client.outboxScope ?? this.clientId; }

  async ensureDurableContract(): Promise<void> {
    if (this.client.outboxDurable === false) throw new Error("DURABLE_CORE_DATABASE_REQUIRED");
    if (this.client.isConnected === false && this.client.connect) await this.client.connect();
    const capabilities = this.client.handshakeInfo?.capabilities;
    if (this.client.handshakeInfo?.clientId !== this.clientId || !capabilities?.includes("memory.generation") || !capabilities.includes("memory.write_status")) {
      throw new Error("CORE_RC6_REQUIRED");
    }
  }

  async generation(canonicalKey: string): Promise<number> {
    const res = await this.client.call<{ canonical_key: string; generation: number }>("memory.generation", { canonical_key: canonicalKey });
    if (res.canonical_key !== canonicalKey || !Number.isSafeInteger(res.generation) || res.generation < 0) throw new Error("INVALID_GENERATION");
    return res.generation;
  }

  async durableStatus(key: string, operation: string): Promise<{ status: string; ok?: boolean }> {
    return this.client.call("memory.write_status", { operation, idempotency_key: key });
  }

  async durableSend(payload: Record<string, unknown>, key: string): Promise<MemoryWriteOutcome> {
    const res = await this.client.call<MemoryWriteOutcome>("memory.write", payload, { idempotencyKey: key });
    if (typeof res.ok !== "boolean" || typeof res.status !== "string") throw new Error("INVALID_WRITE_RESPONSE");
    return res;
  }

  prepareDurablePayload(input: MemoryWriteInput): Record<string, unknown> {
    const validation = validateMemoryWriteContent(input.content);
    if (!validation.ok) throw new Error("INVALID_CONTENT");
    if (input.confidence !== undefined && (!Number.isFinite(input.confidence) || input.confidence < 0 || input.confidence > 1)) throw new Error("INVALID_CONFIDENCE");
    const major = input.majorCategory ?? "general";
    return {
      canonical_key: input.canonicalKey ?? computeCanonicalKey({ project: input.project, majorCategory: major, title: input.title }),
      major_category: major, project: input.project, tags: [...(input.tags ?? [])], title: input.title, content: input.content.trim(),
      provenance: input.provenance, source_environment: "opencode", target_services: ["core", "opencode"],
      purpose: input.purpose ?? "shared_context", sensitivity: input.sensitivity ?? "ordinary_personal",
      ...(input.parentId ? { parent_id: input.parentId } : {}), ...(input.expiresAt ? { expires_at: input.expiresAt } : {}),
      ...(input.confidence !== undefined ? { confidence: input.confidence } : {}),
      claimed_user_direct: input.provenance === "USER_DIRECT", claimed_confirmed_fact: false,
    };
  }

  async searchMemory(params: {
    readonly query?: string;
    readonly project?: string;
    readonly majorCategory?: string;
    readonly tag?: string;
  }): Promise<readonly CoreMemoryRecord[]> {
    const res = await this.client.call<{ records?: readonly CoreMemoryRecord[] }>("memory.search", {
      ...(params.query ? { query: params.query } : {}),
      ...(params.project ? { project: params.project } : {}),
      ...(params.majorCategory ? { major_category: params.majorCategory } : {}),
      ...(params.tag ? { tag: params.tag } : {}),
      enforce_reader: true,
    });
    return Array.isArray(res?.records) ? res.records : [];
  }

  async getMemory(ref: string | MemoryLookupRef): Promise<CoreMemoryRecord> {
    const payload = typeof ref === "string"
      ? { record_id: ref }
      : ref.recordId
        ? { record_id: ref.recordId }
        : { canonical_key: ref.canonicalKey };
    return this.client.call<CoreMemoryRecord>("memory.get", payload);
  }

  async getMemoryHistory(ref: MemoryLookupRef): Promise<MemoryHistoryResult> {
    const payload = ref.recordId ? { record_id: ref.recordId } : { canonical_key: ref.canonicalKey };
    return this.client.call<MemoryHistoryResult>("memory.history", payload);
  }

  async writeMemory(input: MemoryWriteInput, operation: "memory.write" | "memory.propose_update" = "memory.write"): Promise<MemoryWriteOutcome> {
    const check = validateMemoryWriteContent(input.content);
    if ("reason" in check) {
      return Object.freeze({ ok: false, rejectedLocally: true, reason: check.reason });
    }
    if (input.confidence !== undefined && (!Number.isFinite(input.confidence) || input.confidence < 0 || input.confidence > 1)) {
      return Object.freeze({ ok: false, rejectedLocally: true, reason: "invalid_confidence" });
    }
    const majorCategory = input.majorCategory ?? "general";
    const canonicalKey = input.canonicalKey ?? computeCanonicalKey({
      project: input.project,
      majorCategory,
      title: input.title,
    });
    const idemKey = computeMemoryIdempotencyKey({
      project: input.project,
      majorCategory,
      title: input.title,
      content: input.content,
    });
    if (operation === "memory.write" && this.writtenKeys.has(idemKey)) {
      return Object.freeze({ ok: true, status: "deduplicated_local", reason: "already_written_in_session" });
    }

    // RC5 invariant: non-core clients (windows_opencode) MUST NOT set claimed_confirmed_fact=true
    // and MUST NOT set claimed_user_direct=true for AI_GENERATED/IMPORTED/UNKNOWN.
    // Relayed USER_DIRECT is stored by CORE as provenance_verification="client_reported_unverified".
    const isUserDirect = input.provenance === "USER_DIRECT";
    const res = await this.client.call<{
      ok?: boolean;
      record?: CoreMemoryRecord;
      status?: string;
      reason?: string;
    }>(
      operation,
      {
        canonical_key: canonicalKey,
        major_category: majorCategory,
        project: input.project,
        tags: [...(input.tags ?? [])],
        title: input.title,
        content: input.content.trim(),
        provenance: input.provenance,
        source_environment: "opencode",
        target_services: ["core", "opencode"],
        purpose: input.purpose ?? "shared_context",
        sensitivity: input.sensitivity ?? "ordinary_personal",
        ...(input.parentId ? { parent_id: input.parentId } : {}),
        ...(input.expiresAt ? { expires_at: input.expiresAt } : {}),
        ...(input.confidence !== undefined ? { confidence: input.confidence } : {}),
        claimed_user_direct: isUserDirect,
        claimed_confirmed_fact: false,
        idempotency_key: idemKey,
      },
      { idempotencyKey: idemKey },
    );
    if (res?.ok === true && operation === "memory.write") {
      this.writtenKeys.add(idemKey);
    }
    return Object.freeze({
      ok: res?.ok === true,
      record: res?.record,
      status: res?.status,
      reason: res?.reason,
    });
  }

  async proposeMemoryUpdate(input: MemoryWriteInput): Promise<MemoryWriteOutcome> {
    return this.writeMemory(input, "memory.propose_update");
  }

  async forgetMemory(ref: MemoryLookupRef, reason = "explicit_user_forget"): Promise<MemoryForgetResult> {
    const payload = {
      ...(ref.recordId ? { record_id: ref.recordId } : { canonical_key: ref.canonicalKey }),
      reason: reason.trim() || "explicit_user_forget",
    };
    const res = await this.client.call<MemoryForgetResult>("memory.forget", payload);
    return Object.freeze({
      ok: Boolean(res?.ok),
      record_id: res?.record_id,
      tombstoned: res?.tombstoned,
      forgotten: res?.forgotten,
    });
  }

  async deleteMemory(recordId: string, reason: string): Promise<{ readonly ok: boolean }> {
    const res = await this.forgetMemory({ recordId }, reason);
    return Object.freeze({ ok: res.ok });
  }

  async fetchContextForTask(input: {
    readonly query?: string;
    readonly project?: string;
    readonly majorCategory?: string;
    readonly tag?: string;
    readonly maxItems?: number;
    readonly maxChars?: number;
    readonly nowMs?: number;
  }): Promise<MemoryContextResult> {
    try {
      if (!input.project || !input.query?.trim()) return formatMemoryContextBlock([]);
      const records = await this.searchMemory({
        project: input.project,
        majorCategory: input.majorCategory,
        tag: input.tag,
      });
      return formatMemoryContextBlock(rankMemoryForConversation(records, input.query, input.project), {
        maxItems: input.maxItems,
        maxChars: input.maxChars,
        nowMs: input.nowMs,
        preserveOrder: true,
      });
    } catch (err) {
      const code = err && typeof err === "object" && "code" in err
        ? String((err as { code?: unknown }).code ?? "CORE_ERROR")
        : "CORE_ERROR";
      return Object.freeze({
        text: "",
        records: Object.freeze([]),
        degraded: true,
        skippedExpired: 0,
        truncated: false,
        errorCode: code,
      });
    }
  }
}
