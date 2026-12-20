/**
 * Quota health, anomaly detection, staleness, and Router eligibility evaluator.
 * Complements `src/quota-bridge.ts` without duplicating its HTTP server.
 *
 * Security invariant: UNKNOWN quota is NEVER treated as unlimited.
 */

export type QuotaErrorKind = "auth_error" | "quota_exhausted" | "transient_error" | "unknown_error";

export interface QuotaBucketSnapshot {
  readonly providerID: string;
  readonly bucketId: string;
  readonly sharedModels: readonly string[];
  readonly percentRemaining: number | null;
  readonly updatedAtMs: number;
  readonly resetTimeIso?: string;
  readonly lastErrorKind?: QuotaErrorKind;
}

export interface QuotaEvaluationOptions {
  readonly nowMs?: number;
  readonly maxAgeMs?: number;
  readonly minRemainingPercent?: number;
}

export interface QuotaEligibility {
  readonly bucketId: string;
  readonly eligible: boolean;
  readonly reason:
    | "ok"
    | "quota_unknown"
    | "quota_stale"
    | "quota_anomaly"
    | "quota_exhausted"
    | "quota_low"
    | "auth_error"
    | "fetch_error";
  readonly percentRemaining: number | null;
  readonly ageMs: number;
}

export interface QuotaTrendSample {
  readonly bucketId: string;
  readonly timestampMs: number;
  readonly percentRemaining: number | null;
}

export const DEFAULT_QUOTA_MAX_AGE_MS = 10 * 60_000;
export const DEFAULT_MIN_REMAINING_PERCENT = 5;

export function classifyQuotaError(error: unknown): QuotaErrorKind {
  const msg = (error instanceof Error ? error.message : String(error)).toLowerCase();
  if (
    /\b(401|403|unauthorized|unauthenticated|invalid[_ ]?token|expired[_ ]?token|auth(?:entication)? failed|login required|credential)/u.test(
      msg,
    )
  ) {
    return "auth_error";
  }
  if (/\b(429|quota|rate[_ ]?limit|resource[_ ]?exhausted|usage limit|limit reached|exhausted)\b/u.test(msg)) {
    return "quota_exhausted";
  }
  if (/\b(timeout|timed out|econnreset|econnrefused|enotfound|5\d\d|temporar)/u.test(msg)) {
    return "transient_error";
  }
  return "unknown_error";
}

export function evaluateQuotaBucket(
  bucket: QuotaBucketSnapshot | null | undefined,
  options: QuotaEvaluationOptions = {},
): QuotaEligibility {
  const nowMs = options.nowMs ?? Date.now();
  const maxAgeMs = options.maxAgeMs ?? DEFAULT_QUOTA_MAX_AGE_MS;
  const minRemaining = options.minRemainingPercent ?? DEFAULT_MIN_REMAINING_PERCENT;

  if (!bucket) {
    return Object.freeze({
      bucketId: "unknown",
      eligible: false,
      reason: "quota_unknown",
      percentRemaining: null,
      ageMs: Infinity,
    });
  }

  const ageMs = nowMs - bucket.updatedAtMs;
  if (bucket.lastErrorKind === "auth_error") {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "auth_error",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }
  if (bucket.lastErrorKind === "quota_exhausted") {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "quota_exhausted",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }
  if (bucket.lastErrorKind === "transient_error" || bucket.lastErrorKind === "unknown_error") {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "fetch_error",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }

  if (bucket.percentRemaining === null || bucket.percentRemaining === undefined) {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "quota_unknown",
      percentRemaining: null,
      ageMs,
    });
  }
  if (!Number.isFinite(bucket.percentRemaining) || bucket.percentRemaining < 0 || bucket.percentRemaining > 100) {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "quota_anomaly",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }
  if (!Number.isFinite(ageMs) || ageMs < -60_000 || ageMs > maxAgeMs) {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "quota_stale",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }
  if (bucket.percentRemaining <= 0) {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "quota_exhausted",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }
  if (bucket.percentRemaining < minRemaining) {
    return Object.freeze({
      bucketId: bucket.bucketId,
      eligible: false,
      reason: "quota_low",
      percentRemaining: bucket.percentRemaining,
      ageMs,
    });
  }

  return Object.freeze({
    bucketId: bucket.bucketId,
    eligible: true,
    reason: "ok",
    percentRemaining: bucket.percentRemaining,
    ageMs,
  });
}

export class QuotaTrendRecorder {
  private readonly samples = new Map<string, QuotaTrendSample[]>();
  private readonly maxPerBucket: number;

  constructor(maxPerBucket = 120) {
    this.maxPerBucket = maxPerBucket;
  }

  record(bucket: QuotaBucketSnapshot): void {
    const list = this.samples.get(bucket.bucketId) ?? [];
    list.push({
      bucketId: bucket.bucketId,
      timestampMs: bucket.updatedAtMs,
      percentRemaining: bucket.percentRemaining,
    });
    if (list.length > this.maxPerBucket) list.splice(0, list.length - this.maxPerBucket);
    this.samples.set(bucket.bucketId, list);
  }

  getDelta(bucketId: string): number | null {
    const list = this.samples.get(bucketId);
    if (!list || list.length < 2) return null;
    const first = list[0].percentRemaining;
    const last = list[list.length - 1].percentRemaining;
    if (first === null || last === null || !Number.isFinite(first) || !Number.isFinite(last)) return null;
    return Number((last - first).toFixed(4));
  }

  getHistory(bucketId: string): readonly QuotaTrendSample[] {
    return Object.freeze([...(this.samples.get(bucketId) ?? [])]);
  }
}
