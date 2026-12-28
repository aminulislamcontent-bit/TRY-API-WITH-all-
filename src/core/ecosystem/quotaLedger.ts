/**
 * Normalized Persistent Quota & Resource Ledger.
 *
 * Enforces concurrency-safe atomic reservations so parallel requests cannot
 * overspend a provider's known remaining quota. Stores UTC timestamps plus
 * provider timezone hints, explicit reset semantics (never assuming weekly = 7
 * calendar days when a provider resets on a weekday/rolling window), and tracks
 * authoritative vs estimated confidence transparently.
 */
import fs from "fs";
import path from "path";
import crypto from "crypto";

export type QuotaWindowType =
  | "minute"
  | "hour"
  | "day"
  | "week"
  | "month"
  | "rolling"
  | "lifetime";

export type QuotaConfidence = "authoritative" | "estimated" | "unknown";

export type ResourceUnitType =
  | "tokens"
  | "requests"
  | "sms_segments"
  | "emails"
  | "characters"
  | "compute_seconds"
  | "storage_bytes"
  | "bandwidth_bytes"
  | "credits";

export interface NormalizedProviderAccount {
  id: string;
  provider_id: string;
  account_label: string;
  /** Masked reference only — never plaintext credentials. */
  credential_reference: string;
  account_type: "free_tier" | "paid" | "self_hosted" | "trial" | "local";
  status: "active" | "cooling" | "disabled" | "awaiting_verification" | "invalid_credentials";
  priority: number;
  weight: number;
  timezone: string;
  created_at: string;
  verified_at?: string;
}

export interface QuotaBucket {
  id: string;
  provider_account_id: string;
  resource_type: ResourceUnitType;
  /** null means UNKNOWN (never treated as unlimited). */
  limit: number | null;
  used: number;
  reserved: number;
  remaining: number | null;
  window_type: QuotaWindowType;
  /** Rolling duration in seconds (for window_type === "rolling"). */
  rolling_window_sec?: number;
  /** Anchor weekday UTC (0=Sun..6=Sat) for calendar weekly resets. */
  weekly_reset_weekday_utc?: number;
  reset_at: string | null;
  expires_at: string | null;
  last_synced_at: string;
  confidence: QuotaConfidence;
}

export interface UsageEvent {
  id: string;
  request_id: string;
  provider_id: string;
  account_id: string;
  resource_id: string;
  operation: string;
  model?: string;
  units_requested: number;
  units_consumed: number;
  estimated_cost: number;
  actual_cost: number | null;
  status: "reserved" | "committed" | "released" | "reconciled" | "failed";
  confidence: QuotaConfidence;
  timestamp: string;
}

interface ActiveReservation {
  reservation_id: string;
  bucket_id: string;
  request_id: string;
  amount: number;
  created_at: string;
  expires_at: number;
}

interface QuotaLedgerState {
  version: number;
  accounts: NormalizedProviderAccount[];
  buckets: QuotaBucket[];
  events: UsageEvent[];
}

const DEFAULT_STORE_PATH = path.join(process.cwd(), "tmp", "normalized_quota_ledger.json");
const MAX_EVENTS = 500;
const RESERVATION_TTL_MS = 5 * 60_000;

export function computeNextResetIso(
  windowType: QuotaWindowType,
  fromDate = new Date(),
  opts?: { rollingWindowSec?: number; weeklyResetWeekdayUtc?: number }
): string | null {
  if (windowType === "lifetime") return null;
  const ms = fromDate.getTime();
  if (windowType === "minute") return new Date(ms + 60_000).toISOString();
  if (windowType === "hour") return new Date(ms + 3_600_000).toISOString();
  if (windowType === "day") {
    const next = new Date(Date.UTC(fromDate.getUTCFullYear(), fromDate.getUTCMonth(), fromDate.getUTCDate() + 1, 0, 0, 0));
    return next.toISOString();
  }
  if (windowType === "week") {
    const targetDay = typeof opts?.weeklyResetWeekdayUtc === "number" ? opts.weeklyResetWeekdayUtc : 1; // Monday UTC
    const currentDay = fromDate.getUTCDay();
    let delta = (targetDay - currentDay + 7) % 7;
    if (delta === 0) delta = 7;
    const next = new Date(Date.UTC(fromDate.getUTCFullYear(), fromDate.getUTCMonth(), fromDate.getUTCDate() + delta, 0, 0, 0));
    return next.toISOString();
  }
  if (windowType === "month") {
    const next = new Date(Date.UTC(fromDate.getUTCFullYear(), fromDate.getUTCMonth() + 1, 1, 0, 0, 0));
    return next.toISOString();
  }
  // rolling
  const sec = Math.max(60, opts?.rollingWindowSec || 86_400);
  return new Date(ms + sec * 1000).toISOString();
}

export class NormalizedQuotaLedger {
  private state: QuotaLedgerState;
  private reservations = new Map<string, ActiveReservation>();
  private filePath: string;
  private persistEnabled: boolean;

  constructor(opts?: { filePath?: string; persist?: boolean }) {
    this.filePath = opts?.filePath || DEFAULT_STORE_PATH;
    this.persistEnabled = opts?.persist !== false;
    this.state = this.load();
  }

  private load(): QuotaLedgerState {
    if (this.persistEnabled) {
      try {
        if (fs.existsSync(this.filePath)) {
          const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
          if (parsed && Array.isArray(parsed.accounts) && Array.isArray(parsed.buckets)) {
            return {
              version: 1,
              accounts: parsed.accounts,
              buckets: parsed.buckets,
              events: Array.isArray(parsed.events) ? parsed.events.slice(0, MAX_EVENTS) : []
            };
          }
        }
      } catch {
        // Initialize cleanly
      }
    }
    return {
      version: 1,
      accounts: [],
      buckets: [],
      events: []
    };
  }

  private save(): void {
    if (!this.persistEnabled) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.filePath}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), "utf8");
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Non-fatal
    }
  }

  private recalcBucket(bucket: QuotaBucket): void {
    if (bucket.limit === null) {
      bucket.remaining = null;
    } else {
      bucket.remaining = Math.max(0, bucket.limit - bucket.used - bucket.reserved);
    }
  }

  public pruneExpired(now = new Date()): number {
    const nowMs = now.getTime();
    let changed = 0;

    // 1. Release stale in-flight reservations
    for (const [id, res] of this.reservations.entries()) {
      if (nowMs >= res.expires_at) {
        const bucket = this.state.buckets.find((b) => b.id === res.bucket_id);
        if (bucket) {
          bucket.reserved = Math.max(0, bucket.reserved - res.amount);
          this.recalcBucket(bucket);
        }
        this.reservations.delete(id);
        changed += 1;
      }
    }

    // 2. Roll over expired quota windows
    for (const bucket of this.state.buckets) {
      if (!bucket.reset_at) continue;
      const resetMs = Date.parse(bucket.reset_at);
      if (Number.isFinite(resetMs) && nowMs >= resetMs) {
        const previousUsed = bucket.used;
        const nextResetAt = computeNextResetIso(bucket.window_type, now, {
          rollingWindowSec: bucket.rolling_window_sec,
          weeklyResetWeekdayUtc: bucket.weekly_reset_weekday_utc
        });
        bucket.used = 0;
        bucket.reset_at = nextResetAt;
        bucket.last_synced_at = now.toISOString();
        this.recalcBucket(bucket);
        const acct = this.state.accounts.find((a) => a.id === bucket.provider_account_id);
        this.pushEvent({
          id: `ue-${crypto.randomBytes(4).toString("hex")}`,
          request_id: `rollover-${bucket.id}-${nowMs}`,
          provider_id: acct?.provider_id || "unknown",
          account_id: bucket.provider_account_id,
          resource_id: `${bucket.resource_type}:${bucket.window_type}`,
          operation: "window_rollover",
          units_requested: previousUsed,
          units_consumed: 0,
          estimated_cost: 0,
          actual_cost: null,
          status: "reconciled",
          confidence: bucket.confidence,
          timestamp: now.toISOString()
        });
        changed += 1;
      }
    }

    if (changed > 0) this.save();
    return changed;
  }

  public upsertAccount(
    input: Omit<NormalizedProviderAccount, "id" | "created_at"> & { id?: string; created_at?: string }
  ): NormalizedProviderAccount {
    const id = input.id || `pa-${crypto.randomBytes(4).toString("hex")}`;
    const idx = this.state.accounts.findIndex((a) => a.id === id);
    const next: NormalizedProviderAccount = {
      id,
      provider_id: input.provider_id.toLowerCase(),
      account_label: input.account_label,
      credential_reference: input.credential_reference,
      account_type: input.account_type,
      status: input.status,
      priority: input.priority,
      weight: input.weight,
      timezone: input.timezone || "UTC",
      created_at: idx >= 0 ? this.state.accounts[idx].created_at : input.created_at || new Date().toISOString(),
      verified_at: input.verified_at
    };
    if (idx >= 0) this.state.accounts[idx] = next;
    else this.state.accounts.push(next);
    this.save();
    return next;
  }

  public upsertBucket(
    input: Omit<QuotaBucket, "id" | "remaining" | "reserved" | "last_synced_at" | "reset_at"> & {
      id?: string;
      reset_at?: string | null;
    }
  ): QuotaBucket {
    const id = input.id || `qb-${crypto.randomBytes(4).toString("hex")}`;
    const idx = this.state.buckets.findIndex((b) => b.id === id);
    const now = new Date();
    const bucket: QuotaBucket = {
      id,
      provider_account_id: input.provider_account_id,
      resource_type: input.resource_type,
      limit: input.limit === null ? null : Math.max(0, input.limit),
      used: Math.max(0, input.used),
      reserved: idx >= 0 ? this.state.buckets[idx].reserved : 0,
      remaining: null,
      window_type: input.window_type,
      rolling_window_sec: input.rolling_window_sec,
      weekly_reset_weekday_utc: input.weekly_reset_weekday_utc,
      reset_at:
        input.reset_at !== undefined
          ? input.reset_at
          : computeNextResetIso(input.window_type, now, {
              rollingWindowSec: input.rolling_window_sec,
              weeklyResetWeekdayUtc: input.weekly_reset_weekday_utc
            }),
      expires_at: input.expires_at,
      last_synced_at: now.toISOString(),
      confidence: input.confidence
    };
    this.recalcBucket(bucket);
    if (idx >= 0) this.state.buckets[idx] = bucket;
    else this.state.buckets.push(bucket);
    this.save();
    return bucket;
  }

  /**
   * Concurrency-safe atomic reservation (single-threaded JS event loop makes
   * check-and-reserve indivisible). Refuses overspending whenever limit is known.
   */
  public reserveQuota(params: {
    bucketId: string;
    requestId: string;
    amount: number;
    providerId: string;
    accountId: string;
    resourceId: string;
    operation: string;
    model?: string;
    estimatedCost?: number;
  }):
    | { ok: true; reservationId: string; remainingAfter: number | null }
    | { ok: false; reason: "bucket_not_found" | "bucket_expired" | "insufficient_quota" } {
    this.pruneExpired();
    const bucket = this.state.buckets.find((b) => b.id === params.bucketId);
    if (!bucket) return { ok: false, reason: "bucket_not_found" };

    if (bucket.expires_at && Date.now() >= Date.parse(bucket.expires_at)) {
      return { ok: false, reason: "bucket_expired" };
    }

    const reqUnits = Math.max(0, params.amount);
    if (bucket.limit !== null) {
      const available = bucket.limit - bucket.used - bucket.reserved;
      if (reqUnits > available) {
        return { ok: false, reason: "insufficient_quota" };
      }
    }

    bucket.reserved += reqUnits;
    this.recalcBucket(bucket);
    const reservationId = `rsv-${crypto.randomBytes(5).toString("hex")}`;
    this.reservations.set(reservationId, {
      reservation_id: reservationId,
      bucket_id: bucket.id,
      request_id: params.requestId,
      amount: reqUnits,
      created_at: new Date().toISOString(),
      expires_at: Date.now() + RESERVATION_TTL_MS
    });

    this.pushEvent({
      id: `ue-${crypto.randomBytes(4).toString("hex")}`,
      request_id: params.requestId,
      provider_id: params.providerId,
      account_id: params.accountId,
      resource_id: params.resourceId,
      operation: params.operation,
      model: params.model,
      units_requested: reqUnits,
      units_consumed: 0,
      estimated_cost: params.estimatedCost || 0,
      actual_cost: null,
      status: "reserved",
      confidence: bucket.confidence,
      timestamp: new Date().toISOString()
    });

    this.save();
    return { ok: true, reservationId, remainingAfter: bucket.remaining };
  }

  public commitReservation(params: {
    reservationId: string;
    actualUnits: number;
    actualCost?: number;
    confidence?: QuotaConfidence;
  }): boolean {
    const res = this.reservations.get(params.reservationId);
    if (!res) return false;
    const bucket = this.state.buckets.find((b) => b.id === res.bucket_id);
    if (!bucket) {
      this.reservations.delete(params.reservationId);
      return false;
    }

    const consumed = Math.max(0, params.actualUnits);
    bucket.reserved = Math.max(0, bucket.reserved - res.amount);
    bucket.used += consumed;
    bucket.last_synced_at = new Date().toISOString();
    if (params.confidence) bucket.confidence = params.confidence;
    this.recalcBucket(bucket);
    this.reservations.delete(params.reservationId);

    const ev = this.state.events.find(
      (e) => e.request_id === res.request_id && e.status === "reserved"
    );
    if (ev) {
      ev.units_consumed = consumed;
      ev.actual_cost = typeof params.actualCost === "number" ? params.actualCost : null;
      ev.status = "committed";
      if (params.confidence) ev.confidence = params.confidence;
    }
    this.save();
    return true;
  }

  public releaseReservation(reservationId: string): boolean {
    const res = this.reservations.get(reservationId);
    if (!res) return false;
    const bucket = this.state.buckets.find((b) => b.id === res.bucket_id);
    if (bucket) {
      bucket.reserved = Math.max(0, bucket.reserved - res.amount);
      this.recalcBucket(bucket);
    }
    this.reservations.delete(reservationId);
    const ev = this.state.events.find(
      (e) => e.request_id === res.request_id && e.status === "reserved"
    );
    if (ev) ev.status = "released";
    this.save();
    return true;
  }

  /** Reconcile local bucket usage against an authoritative upstream response. */
  public reconcileBucket(params: {
    bucketId: string;
    authoritativeUsed: number;
    authoritativeLimit?: number | null;
    resetAt?: string | null;
  }): QuotaBucket | null {
    const bucket = this.state.buckets.find((b) => b.id === params.bucketId);
    if (!bucket) return null;
    bucket.used = Math.max(0, params.authoritativeUsed);
    if (params.authoritativeLimit !== undefined) {
      bucket.limit = params.authoritativeLimit;
    }
    if (params.resetAt !== undefined) {
      bucket.reset_at = params.resetAt;
    }
    bucket.confidence = "authoritative";
    bucket.last_synced_at = new Date().toISOString();
    this.recalcBucket(bucket);
    this.save();
    return { ...bucket };
  }

  /** Manually roll over a bucket to the next window cycle and log a rollover event. */
  public resetBucketNow(bucketId: string, now = new Date()): QuotaBucket | null {
    const bucket = this.state.buckets.find((b) => b.id === bucketId);
    if (!bucket) return null;
    const previousUsed = bucket.used;
    bucket.used = 0;
    bucket.reset_at = computeNextResetIso(bucket.window_type, now, {
      rollingWindowSec: bucket.rolling_window_sec,
      weeklyResetWeekdayUtc: bucket.weekly_reset_weekday_utc
    });
    bucket.last_synced_at = now.toISOString();
    this.recalcBucket(bucket);
    const acct = this.state.accounts.find((a) => a.id === bucket.provider_account_id);
    this.pushEvent({
      id: `ue-${crypto.randomBytes(4).toString("hex")}`,
      request_id: `manual-reset-${bucket.id}-${now.getTime()}`,
      provider_id: acct?.provider_id || "unknown",
      account_id: bucket.provider_account_id,
      resource_id: `${bucket.resource_type}:${bucket.window_type}`,
      operation: "manual_reset",
      units_requested: previousUsed,
      units_consumed: 0,
      estimated_cost: 0,
      actual_cost: null,
      status: "reconciled",
      confidence: bucket.confidence,
      timestamp: now.toISOString()
    });
    this.save();
    return { ...bucket };
  }

  public deleteBucket(bucketId: string): boolean {
    const idx = this.state.buckets.findIndex((b) => b.id === bucketId);
    if (idx < 0) return false;
    this.state.buckets.splice(idx, 1);
    for (const [resId, res] of this.reservations.entries()) {
      if (res.bucket_id === bucketId) this.reservations.delete(resId);
    }
    this.save();
    return true;
  }

  private pushEvent(ev: UsageEvent): void {
    this.state.events.unshift(ev);
    if (this.state.events.length > MAX_EVENTS) {
      this.state.events = this.state.events.slice(0, MAX_EVENTS);
    }
  }

  public getSnapshot() {
    this.pruneExpired();
    const acctMap = new Map(this.state.accounts.map((a) => [a.id, a]));
    return {
      serverTime: new Date().toISOString(),
      accounts: this.state.accounts.map((a) => ({ ...a })),
      buckets: this.state.buckets.map((b) => {
        const acct = acctMap.get(b.provider_account_id);
        return {
          ...b,
          account_label: acct?.account_label || b.provider_account_id,
          provider_id: acct?.provider_id || "custom"
        };
      }),
      activeReservations: this.reservations.size,
      events: this.state.events.slice(0, 100),
      summary: {
        totalAccounts: this.state.accounts.length,
        totalBuckets: this.state.buckets.length,
        unknownLimitBuckets: this.state.buckets.filter((b) => b.limit === null).length,
        exhaustedBuckets: this.state.buckets.filter((b) => b.remaining !== null && b.remaining === 0).length
      }
    };
  }
}

export const normalizedQuotaLedger = new NormalizedQuotaLedger();
