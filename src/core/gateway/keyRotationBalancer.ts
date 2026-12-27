import fs from "fs";
import path from "path";
import crypto from "crypto";
import { computeBackoffMs, endpointResilience } from "./endpointResilience";
import { redactSecretsInText } from "../security/redact";
import type { AccountHealthStatus, ConfirmedProviderQuota } from "../../types";

export type BackupBalanceStrategy =
  | "health_weighted"
  | "least_rpm_pressure"
  | "weighted_round_robin"
  | "priority_failover";

export interface BackupProviderTarget {
  id: string;
  provider: string;
  model: string;
  weight: number;
  priority: number;
  tier: "free" | "paid";
  enabled: boolean;
}

export interface KeyRotationPolicy {
  enabled: boolean;
  rotateKeysOn429: boolean;
  autoFailoverToBackupOnRateLimit: boolean;
  respectRpmLimits: boolean;
  allowPaidBackupFallback: boolean;
  strategy: BackupBalanceStrategy;
  maxBackupProviders: number;
  backupProviders: BackupProviderTarget[];
  updatedAt: string;
}

export interface KeyRuntimeMetrics {
  accountId: string;
  provider: string;
  label: string;
  isEnvKey: boolean;
  rpmUsed: number;
  rpmLimit: number;
  rpmSaturationPct: number;
  ewmaLatencyMs: number;
  consecutiveErrors: number;
  rateLimitHits: number;
  successCount: number;
  errorCount: number;
  cooldownUntil?: number;
  cooldownRemainingSec: number;
  lastError?: string;
  lastStatusCode?: number;
  lastUsedAt?: string;
}

export interface RotationEvent {
  id: string;
  timestamp: string;
  fromProvider: string;
  fromAccountLabel: string;
  toProvider: string;
  toAccountLabel: string;
  reason: "429_rate_limit" | "rpm_saturated" | "quota_exhausted" | "upstream_5xx" | "circuit_open" | "timeout";
  statusCode?: number;
  backoffMs?: number;
  isBackupFailover: boolean;
  success: boolean;
}

const POLICY_FILE = path.join(process.cwd(), "tmp", "backup_rotation_policy.json");
const RPM_WINDOW_MS = 60_000;
const MAX_ROTATION_EVENTS = 50;

const DEFAULT_BACKUP_PROVIDERS: BackupProviderTarget[] = [
  {
    id: "bk-openrouter",
    provider: "openrouter",
    model: "meta-llama/llama-3.3-70b-instruct:free",
    weight: 100,
    priority: 1,
    tier: "free",
    enabled: true
  },
  {
    id: "bk-google",
    provider: "google",
    model: "gemini-2.5-flash",
    weight: 100,
    priority: 2,
    tier: "free",
    enabled: true
  },
  {
    id: "bk-groq",
    provider: "groq",
    model: "llama-3.3-70b-versatile",
    weight: 90,
    priority: 3,
    tier: "free",
    enabled: true
  },
  {
    id: "bk-cerebras",
    provider: "cerebras",
    model: "llama-3.3-70b",
    weight: 85,
    priority: 4,
    tier: "free",
    enabled: true
  },
  {
    id: "bk-nvidia",
    provider: "nvidia",
    model: "meta/llama-3.3-70b-instruct",
    weight: 70,
    priority: 5,
    tier: "free",
    enabled: true
  },
  {
    id: "bk-mistral",
    provider: "mistral",
    model: "mistral-small-latest",
    weight: 60,
    priority: 6,
    tier: "free",
    enabled: true
  },
  {
    id: "bk-together",
    provider: "together",
    model: "meta-llama/Llama-3.3-70B-Instruct-Turbo-Free",
    weight: 50,
    priority: 7,
    tier: "free",
    enabled: true
  }
];

const DEFAULT_POLICY: KeyRotationPolicy = {
  enabled: true,
  rotateKeysOn429: true,
  autoFailoverToBackupOnRateLimit: true,
  respectRpmLimits: true,
  allowPaidBackupFallback: false,
  strategy: "health_weighted",
  maxBackupProviders: 4,
  backupProviders: DEFAULT_BACKUP_PROVIDERS,
  updatedAt: new Date().toISOString()
};

interface InternalKeyStats {
  accountId: string;
  provider: string;
  label: string;
  isEnvKey: boolean;
  rpmTimestamps: number[];
  rpmLimit: number;
  ewmaLatencyMs: number;
  consecutiveErrors: number;
  rateLimitHits: number;
  successCount: number;
  errorCount: number;
  cooldownUntil?: number;
  lastError?: string;
  lastStatusCode?: number;
  lastUsedAt?: string;
  providerQuota?: Partial<ConfirmedProviderQuota>;
}

const VALID_STRATEGIES: BackupBalanceStrategy[] = [
  "health_weighted",
  "least_rpm_pressure",
  "weighted_round_robin",
  "priority_failover"
];

class KeyRotationBalancer {
  private policy: KeyRotationPolicy | null = null;
  private keyStats = new Map<string, InternalKeyStats>();
  private events: RotationEvent[] = [];
  private wrrCursor = new Map<string, number>();

  private loadPolicy(): KeyRotationPolicy {
    if (this.policy) return this.policy;
    try {
      if (fs.existsSync(POLICY_FILE)) {
        const raw = JSON.parse(fs.readFileSync(POLICY_FILE, "utf8"));
        if (raw && typeof raw === "object") {
          this.policy = this.sanitizePolicy(raw);
          return this.policy;
        }
      }
    } catch {
      // Fallback to defaults if file is corrupted
    }
    this.policy = {
      ...DEFAULT_POLICY,
      backupProviders: DEFAULT_BACKUP_PROVIDERS.map((p) => ({ ...p })),
      updatedAt: new Date().toISOString()
    };
    return this.policy;
  }

  private savePolicy(next: KeyRotationPolicy): void {
    this.policy = next;
    try {
      const dir = path.dirname(POLICY_FILE);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmpPath = `${POLICY_FILE}.tmp.${process.pid}`;
      fs.writeFileSync(tmpPath, JSON.stringify(next, null, 2), "utf8");
      fs.renameSync(tmpPath, POLICY_FILE);
    } catch {
      // Non-fatal; in-memory policy remains active
    }
  }

  private sanitizePolicy(input: Partial<KeyRotationPolicy>): KeyRotationPolicy {
    const base = this.policy || DEFAULT_POLICY;
    const strategy: BackupBalanceStrategy = VALID_STRATEGIES.includes(input.strategy as BackupBalanceStrategy)
      ? (input.strategy as BackupBalanceStrategy)
      : base.strategy;

    const maxBackupProviders =
      typeof input.maxBackupProviders === "number" && Number.isFinite(input.maxBackupProviders)
        ? Math.min(10, Math.max(1, Math.round(input.maxBackupProviders)))
        : base.maxBackupProviders;

    let backupProviders = base.backupProviders;
    if (Array.isArray(input.backupProviders)) {
      const seen = new Set<string>();
      const cleaned: BackupProviderTarget[] = [];
      for (let i = 0; i < input.backupProviders.length; i++) {
        const raw = input.backupProviders[i] as Partial<BackupProviderTarget> | undefined;
        if (!raw || typeof raw.provider !== "string") continue;
        const provider = raw.provider.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
        if (!provider) continue;
        const model =
          typeof raw.model === "string" && raw.model.trim()
            ? raw.model.trim().slice(0, 140)
            : "";
        if (!model) continue;
        const dedupeKey = `${provider}:${model}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);
        cleaned.push({
          id:
            typeof raw.id === "string" && raw.id.trim()
              ? raw.id.trim().slice(0, 64)
              : `bk-${provider}-${i}`,
          provider,
          model,
          weight: Math.min(1000, Math.max(1, Number.isFinite(Number(raw.weight)) ? Math.round(Number(raw.weight)) : 50)),
          priority: Math.min(99, Math.max(1, Number.isFinite(Number(raw.priority)) ? Math.round(Number(raw.priority)) : i + 1)),
          tier: raw.tier === "paid" ? "paid" : "free",
          enabled: raw.enabled !== false
        });
      }
      backupProviders = cleaned;
    }

    return {
      enabled: typeof input.enabled === "boolean" ? input.enabled : base.enabled,
      rotateKeysOn429:
        typeof input.rotateKeysOn429 === "boolean" ? input.rotateKeysOn429 : base.rotateKeysOn429,
      autoFailoverToBackupOnRateLimit:
        typeof input.autoFailoverToBackupOnRateLimit === "boolean"
          ? input.autoFailoverToBackupOnRateLimit
          : base.autoFailoverToBackupOnRateLimit,
      respectRpmLimits:
        typeof input.respectRpmLimits === "boolean" ? input.respectRpmLimits : base.respectRpmLimits,
      allowPaidBackupFallback:
        typeof input.allowPaidBackupFallback === "boolean"
          ? input.allowPaidBackupFallback
          : base.allowPaidBackupFallback,
      strategy,
      maxBackupProviders,
      backupProviders,
      updatedAt: new Date().toISOString()
    };
  }

  public getPolicy(): KeyRotationPolicy {
    const p = this.loadPolicy();
    return {
      ...p,
      backupProviders: p.backupProviders.map((b) => ({ ...b }))
    };
  }

  public updatePolicy(patch: Partial<KeyRotationPolicy>): KeyRotationPolicy {
    this.loadPolicy();
    const next = this.sanitizePolicy(patch);
    this.savePolicy(next);
    return this.getPolicy();
  }

  private ensureStats(accountId: string, provider: string, label?: string, rpmLimit?: number): InternalKeyStats {
    let stats = this.keyStats.get(accountId);
    if (!stats) {
      stats = {
        accountId,
        provider: provider.toLowerCase(),
        label: label || accountId,
        isEnvKey: accountId.startsWith("env-"),
        rpmTimestamps: [],
        rpmLimit: rpmLimit && rpmLimit > 0 ? rpmLimit : 60,
        ewmaLatencyMs: 0,
        consecutiveErrors: 0,
        rateLimitHits: 0,
        successCount: 0,
        errorCount: 0
      };
      this.keyStats.set(accountId, stats);
    } else {
      if (label) stats.label = label;
      if (provider) stats.provider = provider.toLowerCase();
      if (rpmLimit && rpmLimit > 0) stats.rpmLimit = rpmLimit;
    }
    return stats;
  }

  private pruneWindow(stats: InternalKeyStats, now = Date.now()): void {
    const cutoff = now - RPM_WINDOW_MS;
    if (stats.rpmTimestamps.length > 0 && stats.rpmTimestamps[0] < cutoff) {
      stats.rpmTimestamps = stats.rpmTimestamps.filter((ts) => ts >= cutoff);
    }
  }

  public recordRpmHit(accountId: string | undefined, provider: string, label?: string, rpmLimit?: number): void {
    if (!accountId || accountId.startsWith("keyless-")) return;
    const now = Date.now();
    const stats = this.ensureStats(accountId, provider, label, rpmLimit);
    this.pruneWindow(stats, now);
    stats.rpmTimestamps.push(now);
    stats.lastUsedAt = new Date(now).toISOString();
  }

  public getRpmUsed(accountId: string): number {
    const stats = this.keyStats.get(accountId);
    if (!stats) return 0;
    this.pruneWindow(stats);
    return stats.rpmTimestamps.length;
  }

  public isRpmSaturated(accountId: string, rpmLimit: number): boolean {
    const stats = this.keyStats.get(accountId);
    if (!stats) return false;
    this.pruneWindow(stats);
    const effectiveLimit = rpmLimit > 0 ? rpmLimit : stats.rpmLimit;
    if (stats.rpmTimestamps.length >= effectiveLimit) return true;
    if (
      typeof stats.providerQuota?.rpmRemaining === "number" &&
      stats.providerQuota.rpmRemaining <= 0
    ) {
      // Auto-release header exhaustion flag after 60s if no newer header arrived
      const lastTs = stats.lastUsedAt ? Date.parse(stats.lastUsedAt) : 0;
      if (Date.now() - lastTs < RPM_WINDOW_MS) {
        return true;
      }
    }
    return false;
  }

  public getCooldownUntil(accountId: string): number | undefined {
    const stats = this.keyStats.get(accountId);
    if (!stats?.cooldownUntil) return undefined;
    if (stats.cooldownUntil <= Date.now()) {
      stats.cooldownUntil = undefined;
      return undefined;
    }
    return stats.cooldownUntil;
  }

  public isInCooldown(accountId: string): boolean {
    return Boolean(this.getCooldownUntil(accountId));
  }

  public recordKeyOutcome(params: {
    accountId?: string;
    provider: string;
    label?: string;
    rpmLimit?: number;
    success: boolean;
    latencyMs?: number;
    statusCode?: number;
    errorMsg?: string;
    retryAfterMs?: number;
    rateLimitQuota?: Partial<ConfirmedProviderQuota>;
  }): { backoffMs?: number } {
    if (!params.accountId || params.accountId.startsWith("keyless-")) return {};
    const now = Date.now();
    const stats = this.ensureStats(params.accountId, params.provider, params.label, params.rpmLimit);
    stats.lastUsedAt = new Date(now).toISOString();

    if (params.rateLimitQuota) {
      stats.providerQuota = {
        ...(stats.providerQuota || {}),
        ...params.rateLimitQuota
      };
    }

    if (typeof params.latencyMs === "number" && params.latencyMs > 0) {
      stats.ewmaLatencyMs =
        stats.ewmaLatencyMs === 0
          ? Math.round(params.latencyMs)
          : Math.round(stats.ewmaLatencyMs * 0.7 + params.latencyMs * 0.3);
    }

    if (params.success) {
      stats.successCount += 1;
      stats.consecutiveErrors = 0;
      stats.cooldownUntil = undefined;
      stats.lastError = undefined;
      stats.lastStatusCode = params.statusCode || 200;
      return {};
    }

    stats.errorCount += 1;
    stats.consecutiveErrors += 1;
    stats.lastStatusCode = params.statusCode;
    stats.lastError = redactSecretsInText(params.errorMsg || "Request failed").slice(0, 180);

    let backoffMs: number | undefined;
    if (
      params.statusCode === 429 ||
      params.statusCode === 402 ||
      params.statusCode === 503 ||
      stats.consecutiveErrors >= 2
    ) {
      if (params.statusCode === 429) {
        stats.rateLimitHits += 1;
      }
      const cfg = endpointResilience.getGlobalConfig();
      const baseMs =
        params.statusCode === 429
          ? cfg.rateLimitBaseBackoffMs
          : params.statusCode === 402
          ? Math.max(cfg.rateLimitBaseBackoffMs, 60_000)
          : cfg.baseBackoffMs;
      backoffMs = computeBackoffMs({
        attempt: stats.consecutiveErrors,
        baseMs,
        maxMs: cfg.maxBackoffMs,
        retryAfterMs: params.retryAfterMs,
        jitterMode: cfg.jitterMode
      });
      stats.cooldownUntil = now + backoffMs;
    }

    return { backoffMs };
  }

  public clearCooldown(accountId: string): void {
    const stats = this.keyStats.get(accountId);
    if (stats) {
      stats.cooldownUntil = undefined;
      stats.consecutiveErrors = 0;
      stats.rpmTimestamps = [];
      stats.providerQuota = undefined;
    }
  }

  public resetAllCooldowns(): number {
    let cleared = 0;
    for (const stats of this.keyStats.values()) {
      if (stats.cooldownUntil || stats.rpmTimestamps.length > 0 || stats.consecutiveErrors > 0) {
        cleared += 1;
      }
      stats.cooldownUntil = undefined;
      stats.consecutiveErrors = 0;
      stats.rpmTimestamps = [];
      stats.providerQuota = undefined;
    }
    return cleared;
  }

  /**
   * Order eligible provider accounts so non-RPM-saturated, low-latency, healthy keys
   * handle traffic first and load balances cleanly across equal-priority keys.
   */
  public orderKeyCandidates<
    T extends {
      id: string;
      provider: string;
      priority: number;
      weight: number;
      rpmLimit: number;
      requestsToday: number;
      consecutiveErrors: number;
      healthStatus?: AccountHealthStatus;
    }
  >(provider: string, candidates: T[]): T[] {
    if (candidates.length <= 1) return candidates;
    const policy = this.loadPolicy();
    const normalized = provider.toLowerCase();

    const healthScore = (h?: AccountHealthStatus) =>
      h === "healthy" ? 1.0 : h === "unverified" ? 0.85 : h === "degraded" ? 0.45 : 0.15;

    const scored = candidates.map((c) => {
      const stats = this.keyStats.get(c.id);
      const rpmUsed = stats ? (this.pruneWindow(stats), stats.rpmTimestamps.length) : 0;
      const rpmLimit = Math.max(1, c.rpmLimit || 60);
      const rpmPressure = rpmUsed / rpmLimit;
      const saturated = policy.respectRpmLimits && this.isRpmSaturated(c.id, rpmLimit);
      const latency = stats?.ewmaLatencyMs || 800;
      const h = healthScore(c.healthStatus);
      const effectiveWeight = Math.max(1, c.weight || 50) * h;
      const compositeScore =
        policy.strategy === "least_rpm_pressure"
          ? rpmPressure * 10 + c.consecutiveErrors * 2 + c.priority * 0.05
          : policy.strategy === "priority_failover"
          ? c.priority * 10 + c.consecutiveErrors * 3 + rpmPressure * 5
          : // health_weighted / weighted_round_robin favor healthy keys with low RPM & fast EWMA
            -(effectiveWeight / Math.max(0.25, 1 + rpmPressure * 4 + c.consecutiveErrors * 2 + latency / 5000));
      return { item: c, saturated, compositeScore, weight: Math.max(1, c.weight || 50) };
    });

    const available = scored.filter((s) => !s.saturated);
    const saturated = scored.filter((s) => s.saturated);

    const sortGroup = (group: typeof scored) => {
      group.sort((a, b) => a.compositeScore - b.compositeScore || a.item.priority - b.item.priority);
      if (policy.strategy === "weighted_round_robin" && group.length > 1) {
        const cursorKey = `keys:${normalized}`;
        const idx = (this.wrrCursor.get(cursorKey) || 0) % group.length;
        this.wrrCursor.set(cursorKey, idx + 1);
        return [...group.slice(idx), ...group.slice(0, idx)];
      }
      return group;
    };

    // Always place keys with RPM headroom ahead of saturated keys
    return [...sortGroup(available), ...sortGroup(saturated)].map((s) => s.item);
  }

  /**
   * Select load-balanced secondary backup provider endpoints when primary keys/provider hit
   * rate limits or exhaust retries. Respects policy strategy, weights, and RPM pressure.
   */
  public getBackupTargets(params: {
    excludedProviders: Set<string>;
    allowPaid?: boolean;
    hasCredentials?: (provider: string) => boolean;
  }): BackupProviderTarget[] {
    const policy = this.loadPolicy();
    if (!policy.enabled || !policy.autoFailoverToBackupOnRateLimit) {
      return [];
    }

    const allowPaid = Boolean(params.allowPaid || policy.allowPaidBackupFallback);

    let eligible = policy.backupProviders.filter((b) => {
      if (!b.enabled) return false;
      if (params.excludedProviders.has(b.provider.toLowerCase())) return false;
      if (b.tier === "paid" && !allowPaid) return false;
      if (params.hasCredentials && !params.hasCredentials(b.provider)) return false;
      return true;
    });

    if (eligible.length === 0) return [];

    // Compute live health / RPM pressure per backup provider across its tracked keys
    const providerMetrics = (provider: string) => {
      const pLower = provider.toLowerCase();
      let rpmUsed = 0;
      let rpmCap = 0;
      let totalErrors = 0;
      let rateLimits = 0;
      let latencySum = 0;
      let latencyCount = 0;
      let coolingDown = 0;
      let totalTracked = 0;
      const now = Date.now();

      for (const s of this.keyStats.values()) {
        if (s.provider !== pLower) continue;
        this.pruneWindow(s, now);
        totalTracked += 1;
        rpmUsed += s.rpmTimestamps.length;
        rpmCap += Math.max(1, s.rpmLimit);
        totalErrors += s.consecutiveErrors;
        rateLimits += s.rateLimitHits;
        if (s.ewmaLatencyMs > 0) {
          latencySum += s.ewmaLatencyMs;
          latencyCount += 1;
        }
        if (s.cooldownUntil && s.cooldownUntil > now) {
          coolingDown += 1;
        }
      }

      return {
        rpmPressure: rpmCap > 0 ? rpmUsed / rpmCap : 0,
        totalErrors,
        rateLimits,
        avgLatencyMs: latencyCount > 0 ? latencySum / latencyCount : 500,
        allCoolingDown: totalTracked > 0 && coolingDown >= totalTracked
      };
    };

    const withScore = eligible.map((target) => {
      const m = providerMetrics(target.provider);
      const score =
        policy.strategy === "priority_failover"
          ? target.priority * 10 + (m.allCoolingDown ? 500 : 0) + m.totalErrors * 2
          : policy.strategy === "least_rpm_pressure"
          ? (m.allCoolingDown ? 500 : 0) + m.rpmPressure * 100 + m.totalErrors * 5 + target.priority * 0.1
          : // health_weighted or weighted_round_robin
            (m.allCoolingDown ? 500 : 0) -
            target.weight / Math.max(0.25, 1 + m.rpmPressure * 3 + m.totalErrors * 2 + m.avgLatencyMs / 4000);
      return { target, score, allCoolingDown: m.allCoolingDown };
    });

    const healthy = withScore.filter((w) => !w.allCoolingDown);
    const cooling = withScore.filter((w) => w.allCoolingDown);

    healthy.sort((a, b) => a.score - b.score || a.target.priority - b.target.priority);
    cooling.sort((a, b) => a.score - b.score || a.target.priority - b.target.priority);

    let ordered = [...healthy, ...cooling].map((w) => w.target);

    if (policy.strategy === "weighted_round_robin" && healthy.length > 1) {
      const idx = (this.wrrCursor.get("backup:pool") || 0) % healthy.length;
      this.wrrCursor.set("backup:pool", idx + 1);
      const rotatedHealthy = [...healthy.slice(idx), ...healthy.slice(0, idx)].map((w) => w.target);
      ordered = [...rotatedHealthy, ...cooling.map((w) => w.target)];
    }

    return ordered.slice(0, policy.maxBackupProviders);
  }

  public recordRotationEvent(event: Omit<RotationEvent, "id" | "timestamp">): void {
    const entry: RotationEvent = {
      id: `rot-${crypto.randomBytes(4).toString("hex")}`,
      timestamp: new Date().toISOString(),
      ...event
    };
    this.events.unshift(entry);
    if (this.events.length > MAX_ROTATION_EVENTS) {
      this.events = this.events.slice(0, MAX_ROTATION_EVENTS);
    }
  }

  public getSnapshot(knownAccounts?: Array<{ id: string; provider: string; label: string; rpmLimit: number; cooldownUntil?: number }>) {
    const now = Date.now();
    const policy = this.getPolicy();
    const mergedKeys = new Map<string, KeyRuntimeMetrics>();

    if (knownAccounts) {
      for (const acc of knownAccounts) {
        const stats = this.keyStats.get(acc.id);
        if (stats) this.pruneWindow(stats, now);
        const rpmUsed = stats?.rpmTimestamps.length || 0;
        const rpmLimit = Math.max(1, acc.rpmLimit || stats?.rpmLimit || 60);
        const cooldownUntil =
          stats?.cooldownUntil && stats.cooldownUntil > now
            ? stats.cooldownUntil
            : acc.cooldownUntil && acc.cooldownUntil > now
            ? acc.cooldownUntil
            : undefined;
        mergedKeys.set(acc.id, {
          accountId: acc.id,
          provider: acc.provider,
          label: acc.label,
          isEnvKey: acc.id.startsWith("env-"),
          rpmUsed,
          rpmLimit,
          rpmSaturationPct: Math.min(100, Math.round((rpmUsed / rpmLimit) * 100)),
          ewmaLatencyMs: stats?.ewmaLatencyMs || 0,
          consecutiveErrors: stats?.consecutiveErrors || 0,
          rateLimitHits: stats?.rateLimitHits || 0,
          successCount: stats?.successCount || 0,
          errorCount: stats?.errorCount || 0,
          cooldownUntil,
          cooldownRemainingSec: cooldownUntil ? Math.max(0, Math.ceil((cooldownUntil - now) / 1000)) : 0,
          lastError: stats?.lastError,
          lastStatusCode: stats?.lastStatusCode,
          lastUsedAt: stats?.lastUsedAt
        });
      }
    }

    for (const [id, stats] of this.keyStats.entries()) {
      if (mergedKeys.has(id)) continue;
      this.pruneWindow(stats, now);
      const cooldownUntil = stats.cooldownUntil && stats.cooldownUntil > now ? stats.cooldownUntil : undefined;
      const rpmLimit = Math.max(1, stats.rpmLimit || 60);
      mergedKeys.set(id, {
        accountId: id,
        provider: stats.provider,
        label: stats.label,
        isEnvKey: stats.isEnvKey,
        rpmUsed: stats.rpmTimestamps.length,
        rpmLimit,
        rpmSaturationPct: Math.min(100, Math.round((stats.rpmTimestamps.length / rpmLimit) * 100)),
        ewmaLatencyMs: stats.ewmaLatencyMs,
        consecutiveErrors: stats.consecutiveErrors,
        rateLimitHits: stats.rateLimitHits,
        successCount: stats.successCount,
        errorCount: stats.errorCount,
        cooldownUntil,
        cooldownRemainingSec: cooldownUntil ? Math.max(0, Math.ceil((cooldownUntil - now) / 1000)) : 0,
        lastError: stats.lastError,
        lastStatusCode: stats.lastStatusCode,
        lastUsedAt: stats.lastUsedAt
      });
    }

    return {
      policy,
      keys: Array.from(mergedKeys.values()).sort(
        (a, b) => b.cooldownRemainingSec - a.cooldownRemainingSec || b.rpmSaturationPct - a.rpmSaturationPct
      ),
      activeCooldowns: Array.from(mergedKeys.values()).filter((k) => k.cooldownRemainingSec > 0).length,
      recentEvents: [...this.events]
    };
  }
}

export const keyRotationBalancer = new KeyRotationBalancer();
