import { outboundFetch } from "../security/outboundTransport";
import { providerAllowsPrivate } from "../security/securityPolicy";
import { redactSecretsInText } from "../security/redact";

export type EndpointCircuitState = "healthy" | "degraded" | "open" | "half_open";

export interface EndpointHealthRecord {
  key: string;
  label: string;
  baseUrl: string;
  provider: string;
  apiFormat: "openai-compatible" | "ollama-native" | "anthropic-compatible";
  state: EndpointCircuitState;
  consecutiveFailures: number;
  consecutiveSuccesses: number;
  totalRequests: number;
  totalFailures: number;
  rateLimitHits: number;
  circuitBreakerThreshold: number;
  baseBackoffMs: number;
  maxBackoffMs: number;
  ewmaLatencyMs: number;
  lastLatencyMs?: number;
  lastStatusCode?: number;
  lastError?: string;
  lastCheckedAt?: string;
  lastProbeOk?: boolean;
  cooldownUntil?: number;
  retryAfterMs?: number;
  nextProbeAt?: number;
  discoveredModels?: string[];
}

export interface EndpointProbeResult {
  key: string;
  baseUrl: string;
  ok: boolean;
  state: EndpointCircuitState;
  statusCode?: number;
  latencyMs: number;
  discoveredModels: string[];
  retryAfterMs?: number;
  error?: string;
  checkedAt: string;
}

export interface BackoffOptions {
  attempt: number;
  baseMs?: number;
  maxMs?: number;
  retryAfterMs?: number;
}

const DEFAULT_THRESHOLD = 3;
const DEFAULT_BASE_BACKOFF_MS = 2_000;
const DEFAULT_MAX_BACKOFF_MS = 300_000; // 5 min cap
const HALF_OPEN_SUCCESS_REQUIRED = 2;

/**
 * Parse HTTP `Retry-After` header into milliseconds (delta-seconds or HTTP-date),
 * clamped safely to [1000ms, 300000ms].
 */
export function parseRetryAfterMs(headerVal: string | null | undefined): number | undefined {
  if (!headerVal) return undefined;
  const trimmed = headerVal.trim();
  if (!trimmed) return undefined;

  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) return undefined;
    return Math.min(DEFAULT_MAX_BACKOFF_MS, Math.max(1_000, Math.round(seconds * 1000)));
  }

  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    const deltaMs = parsedDate - Date.now();
    if (deltaMs <= 0) return 1_000;
    return Math.min(DEFAULT_MAX_BACKOFF_MS, Math.max(1_000, deltaMs));
  }
  return undefined;
}

/**
 * Exponential backoff with equal jitter. Honors upstream Retry-After when larger
 * than a short floor so rate-limited GPU/cloud endpoints recover smoothly without thundering herd.
 */
export function computeBackoffMs(opts: BackoffOptions): number {
  const baseMs = Math.max(500, opts.baseMs ?? DEFAULT_BASE_BACKOFF_MS);
  const maxMs = Math.max(baseMs, opts.maxMs ?? DEFAULT_MAX_BACKOFF_MS);
  const attempt = Math.max(1, opts.attempt);

  if (typeof opts.retryAfterMs === "number" && Number.isFinite(opts.retryAfterMs) && opts.retryAfterMs > 0) {
    // Add modest jitter (0-15%) to spread retries across clients
    const jitter = Math.round(opts.retryAfterMs * Math.random() * 0.15);
    return Math.min(maxMs, Math.round(opts.retryAfterMs + jitter));
  }

  const expCap = Math.min(maxMs, baseMs * Math.pow(2, Math.min(attempt - 1, 8)));
  const half = expCap * 0.5;
  return Math.min(maxMs, Math.round(half + Math.random() * half));
}

export function normalizeEndpointKey(baseUrl: string): string {
  try {
    const u = new URL(baseUrl.trim());
    const cleanPath = u.pathname.replace(/\/+$/, "").replace(/\/(chat\/completions|messages|api\/chat|api\/tags|models)$/, "");
    return `${u.protocol}//${u.host}${cleanPath}`.toLowerCase();
  } catch {
    return baseUrl.trim().toLowerCase().replace(/\/+$/, "");
  }
}

export function resolveHealthProbeUrl(
  baseUrl: string,
  apiFormat: "openai-compatible" | "ollama-native" | "anthropic-compatible" = "openai-compatible"
): string {
  const clean = baseUrl.trim().replace(/\/+$/, "");
  if (apiFormat === "ollama-native") {
    const root = clean.replace(/\/(v1|api)(\/.*)?$/, "");
    return `${root}/api/tags`;
  }
  if (apiFormat === "anthropic-compatible") {
    if (clean.endsWith("/models")) return clean;
    return clean.endsWith("/v1") ? `${clean}/models` : `${clean}/v1/models`;
  }
  const base = clean.replace(/\/chat\/completions$/, "").replace(/\/completions$/, "");
  if (base.endsWith("/models")) return base;
  return base.endsWith("/v1") || base.endsWith("/openai") ? `${base}/models` : `${base}/v1/models`;
}

export function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 425 || status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
}

class EndpointResilienceManager {
  private endpoints = new Map<string, EndpointHealthRecord>();
  private apiKeys = new Map<string, string>();
  private monitorTimer: ReturnType<typeof setInterval> | null = null;
  private isSweeping = false;

  public ensureRecord(params: {
    baseUrl: string;
    label?: string;
    provider?: string;
    apiFormat?: "openai-compatible" | "ollama-native" | "anthropic-compatible";
    apiKey?: string;
    circuitBreakerThreshold?: number;
    baseBackoffMs?: number;
    maxBackoffMs?: number;
  }): EndpointHealthRecord {
    const key = normalizeEndpointKey(params.baseUrl);
    const existing = this.endpoints.get(key);
    if (existing) {
      if (params.label) existing.label = params.label;
      if (params.apiFormat) existing.apiFormat = params.apiFormat;
      if (params.provider) existing.provider = params.provider;
      if (typeof params.circuitBreakerThreshold === "number" && params.circuitBreakerThreshold >= 1) {
        existing.circuitBreakerThreshold = Math.min(10, Math.round(params.circuitBreakerThreshold));
      }
      if (typeof params.baseBackoffMs === "number" && params.baseBackoffMs >= 500) {
        existing.baseBackoffMs = Math.min(60_000, Math.round(params.baseBackoffMs));
      }
      if (typeof params.maxBackoffMs === "number" && params.maxBackoffMs >= 5_000) {
        existing.maxBackoffMs = Math.min(600_000, Math.round(params.maxBackoffMs));
      }
      if (params.apiKey !== undefined) {
        this.apiKeys.set(key, params.apiKey);
      }
      return existing;
    }

    const record: EndpointHealthRecord = {
      key,
      label: params.label || key,
      baseUrl: params.baseUrl.trim(),
      provider: (params.provider || "custom").toLowerCase(),
      apiFormat: params.apiFormat || "openai-compatible",
      state: "healthy",
      consecutiveFailures: 0,
      consecutiveSuccesses: 0,
      totalRequests: 0,
      totalFailures: 0,
      rateLimitHits: 0,
      circuitBreakerThreshold: Math.min(10, Math.max(1, params.circuitBreakerThreshold ?? DEFAULT_THRESHOLD)),
      baseBackoffMs: params.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS,
      maxBackoffMs: params.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS,
      ewmaLatencyMs: 0
    };
    this.endpoints.set(key, record);
    if (params.apiKey !== undefined) {
      this.apiKeys.set(key, params.apiKey);
    }
    return record;
  }

  /**
   * Check whether an endpoint may receive traffic right now.
   * Transitions expired `open` circuits into `half_open` so recovery probes can proceed.
   */
  public canAttempt(baseUrl: string): { allowed: boolean; state: EndpointCircuitState; retryAfterMs: number; reason?: string } {
    const key = normalizeEndpointKey(baseUrl);
    const rec = this.endpoints.get(key);
    if (!rec) {
      return { allowed: true, state: "healthy", retryAfterMs: 0 };
    }

    const now = Date.now();
    if (rec.state === "open" || (rec.cooldownUntil && rec.cooldownUntil > now)) {
      if (rec.cooldownUntil && now >= rec.cooldownUntil) {
        rec.state = "half_open";
        rec.consecutiveSuccesses = 0;
        return { allowed: true, state: "half_open", retryAfterMs: 0 };
      }
      const remaining = rec.cooldownUntil ? Math.max(0, rec.cooldownUntil - now) : rec.baseBackoffMs;
      return {
        allowed: false,
        state: rec.state,
        retryAfterMs: remaining,
        reason: `Endpoint circuit is ${rec.state} (${Math.ceil(remaining / 1000)}s cooldown remaining${rec.lastError ? `: ${rec.lastError}` : ""}).`
      };
    }

    return { allowed: true, state: rec.state, retryAfterMs: 0 };
  }

  public recordSuccess(baseUrl: string, latencyMs: number, statusCode = 200): EndpointHealthRecord {
    const rec = this.ensureRecord({ baseUrl });
    rec.totalRequests++;
    rec.consecutiveFailures = 0;
    rec.consecutiveSuccesses++;
    rec.lastLatencyMs = Math.round(latencyMs);
    rec.ewmaLatencyMs =
      rec.ewmaLatencyMs === 0
        ? Math.round(latencyMs)
        : Math.round(rec.ewmaLatencyMs * 0.7 + latencyMs * 0.3);
    rec.lastStatusCode = statusCode;
    rec.lastError = undefined;
    rec.cooldownUntil = undefined;
    rec.retryAfterMs = undefined;
    rec.lastCheckedAt = new Date().toISOString();

    if (rec.state === "half_open") {
      if (rec.consecutiveSuccesses >= HALF_OPEN_SUCCESS_REQUIRED) {
        rec.state = "healthy";
      }
    } else {
      rec.state = "healthy";
    }
    return rec;
  }

  public recordFailure(params: {
    baseUrl: string;
    statusCode?: number;
    error?: string;
    latencyMs?: number;
    retryAfterMs?: number;
    baseBackoffMs?: number;
  }): EndpointHealthRecord {
    const rec = this.ensureRecord({ baseUrl: params.baseUrl });
    rec.totalRequests++;
    rec.totalFailures++;
    rec.consecutiveFailures++;
    rec.consecutiveSuccesses = 0;
    rec.lastStatusCode = params.statusCode;
    rec.lastError = redactSecretsInText(params.error || `HTTP ${params.statusCode || 502}`).slice(0, 220);
    rec.lastCheckedAt = new Date().toISOString();
    if (typeof params.latencyMs === "number") {
      rec.lastLatencyMs = Math.round(params.latencyMs);
    }

    const isRateLimit = params.statusCode === 429;
    const isPaymentOrQuota = params.statusCode === 402;
    if (isRateLimit) rec.rateLimitHits++;

    const backoffBase = params.baseBackoffMs ?? (isRateLimit ? Math.max(rec.baseBackoffMs, 5_000) : rec.baseBackoffMs);
    const backoffMs = computeBackoffMs({
      attempt: rec.consecutiveFailures,
      baseMs: backoffBase,
      maxMs: rec.maxBackoffMs,
      retryAfterMs: params.retryAfterMs
    });
    rec.retryAfterMs = backoffMs;

    if (isRateLimit || isPaymentOrQuota || rec.consecutiveFailures >= rec.circuitBreakerThreshold) {
      rec.state = "open";
      rec.cooldownUntil = Date.now() + backoffMs;
      rec.nextProbeAt = rec.cooldownUntil;
    } else {
      rec.state = "degraded";
      if (rec.state === "degraded" && rec.consecutiveFailures >= 2) {
        rec.cooldownUntil = Date.now() + Math.min(backoffMs, 15_000);
      }
    }
    return rec;
  }

  public resetEndpoint(baseUrlOrKey: string): boolean {
    const key = normalizeEndpointKey(baseUrlOrKey);
    const rec = this.endpoints.get(key) || this.endpoints.get(baseUrlOrKey);
    if (!rec) return false;
    rec.state = "healthy";
    rec.consecutiveFailures = 0;
    rec.consecutiveSuccesses = 0;
    rec.cooldownUntil = undefined;
    rec.retryAfterMs = undefined;
    rec.lastError = undefined;
    return true;
  }

  /** Perform a real, SSRF-safe active health probe against an endpoint. */
  public async probeEndpoint(params: {
    baseUrl: string;
    apiKey?: string;
    apiFormat?: "openai-compatible" | "ollama-native" | "anthropic-compatible";
    provider?: string;
    label?: string;
    timeoutMs?: number;
  }): Promise<EndpointProbeResult> {
    const apiFormat = params.apiFormat || "openai-compatible";
    const provider = (params.provider || "custom").toLowerCase();
    const rec = this.ensureRecord({
      baseUrl: params.baseUrl,
      label: params.label,
      provider,
      apiFormat,
      apiKey: params.apiKey
    });

    const probeUrl = resolveHealthProbeUrl(params.baseUrl, apiFormat);
    const headers: Record<string, string> = {};
    const effectiveKey = params.apiKey ?? this.apiKeys.get(rec.key) ?? "";
    if (apiFormat === "anthropic-compatible") {
      if (effectiveKey) headers["x-api-key"] = effectiveKey;
      headers["anthropic-version"] = "2023-06-01";
    } else if (effectiveKey) {
      headers["Authorization"] = `Bearer ${effectiveKey}`;
    }

    const start = Date.now();
    const allowPrivate = providerAllowsPrivate(provider, { explicitBaseUrl: params.baseUrl });
    const timeoutMs = Math.min(15_000, Math.max(1_500, params.timeoutMs ?? 6_000));

    try {
      const r = await outboundFetch(probeUrl, {
        method: "GET",
        headers,
        allowPrivate,
        allowHttp: true,
        timeoutMs,
        maxBytes: 2 * 1024 * 1024
      });
      const latencyMs = Date.now() - start;
      const retryAfterMs = parseRetryAfterMs(r.headers.get("retry-after"));
      const rawText = await r.text();

      if (!r.ok) {
        this.recordFailure({
          baseUrl: params.baseUrl,
          statusCode: r.status,
          error: `Probe HTTP ${r.status}: ${rawText.slice(0, 140)}`,
          latencyMs,
          retryAfterMs
        });
        rec.lastProbeOk = false;
        return {
          key: rec.key,
          baseUrl: params.baseUrl,
          ok: false,
          state: rec.state,
          statusCode: r.status,
          latencyMs,
          discoveredModels: [],
          retryAfterMs: rec.retryAfterMs,
          error: rec.lastError,
          checkedAt: rec.lastCheckedAt || new Date().toISOString()
        };
      }

      let discoveredModels: string[] = [];
      try {
        const parsed = JSON.parse(rawText);
        const list = Array.isArray(parsed?.data)
          ? parsed.data
          : Array.isArray(parsed?.models)
          ? parsed.models
          : Array.isArray(parsed)
          ? parsed
          : [];
        discoveredModels = list
          .map((m: any) => String(m?.id || m?.name || m?.model || m || "").trim())
          .filter(Boolean)
          .slice(0, 60);
      } catch {}

      rec.discoveredModels = discoveredModels;
      rec.lastProbeOk = true;
      this.recordSuccess(params.baseUrl, latencyMs, r.status);
      // An active probe confirming HTTP 200 clears half_open immediately
      rec.state = "healthy";

      return {
        key: rec.key,
        baseUrl: params.baseUrl,
        ok: true,
        state: rec.state,
        statusCode: r.status,
        latencyMs,
        discoveredModels,
        checkedAt: rec.lastCheckedAt || new Date().toISOString()
      };
    } catch (err: any) {
      const latencyMs = Date.now() - start;
      const message = redactSecretsInText(err?.message || "Health probe network failure");
      this.recordFailure({
        baseUrl: params.baseUrl,
        statusCode: 502,
        error: message,
        latencyMs
      });
      rec.lastProbeOk = false;
      return {
        key: rec.key,
        baseUrl: params.baseUrl,
        ok: false,
        state: rec.state,
        statusCode: 502,
        latencyMs,
        discoveredModels: [],
        retryAfterMs: rec.retryAfterMs,
        error: rec.lastError,
        checkedAt: rec.lastCheckedAt || new Date().toISOString()
      };
    }
  }

  public async probeAllRegistered(): Promise<EndpointProbeResult[]> {
    const records = Array.from(this.endpoints.values());
    const results: EndpointProbeResult[] = [];
    for (const rec of records) {
      results.push(
        await this.probeEndpoint({
          baseUrl: rec.baseUrl,
          apiFormat: rec.apiFormat,
          provider: rec.provider,
          label: rec.label,
          timeoutMs: 5_000
        })
      );
    }
    return results;
  }

  public startBackgroundMonitor(intervalMs = 60_000): void {
    if (this.monitorTimer) return;
    const safeInterval = Math.max(15_000, intervalMs);
    this.monitorTimer = setInterval(async () => {
      if (this.isSweeping || this.endpoints.size === 0) return;
      this.isSweeping = true;
      try {
        const now = Date.now();
        for (const rec of this.endpoints.values()) {
          // Probe degraded/open endpoints due for recovery check, or stale endpoints (> interval)
          const lastMs = rec.lastCheckedAt ? Date.parse(rec.lastCheckedAt) : 0;
          const dueForRecovery = rec.state !== "healthy" && (!rec.nextProbeAt || now >= rec.nextProbeAt);
          const stale = now - lastMs >= safeInterval;
          if (dueForRecovery || stale) {
            await this.probeEndpoint({
              baseUrl: rec.baseUrl,
              apiFormat: rec.apiFormat,
              provider: rec.provider,
              label: rec.label,
              timeoutMs: 4_500
            });
          }
        }
      } finally {
        this.isSweeping = false;
      }
    }, Math.min(safeInterval, 30_000));
    if (typeof this.monitorTimer.unref === "function") {
      this.monitorTimer.unref();
    }
  }

  public stopBackgroundMonitor(): void {
    if (this.monitorTimer) {
      clearInterval(this.monitorTimer);
      this.monitorTimer = null;
    }
  }

  public listHealthRecords(): EndpointHealthRecord[] {
    const now = Date.now();
    return Array.from(this.endpoints.values()).map((r) => ({
      ...r,
      retryAfterMs: r.cooldownUntil && r.cooldownUntil > now ? r.cooldownUntil - now : 0
    }));
  }

  public getSummary() {
    const records = this.listHealthRecords();
    return {
      total: records.length,
      healthy: records.filter((r) => r.state === "healthy").length,
      degraded: records.filter((r) => r.state === "degraded").length,
      open: records.filter((r) => r.state === "open").length,
      halfOpen: records.filter((r) => r.state === "half_open").length,
      totalRateLimitHits: records.reduce((s, r) => s + r.rateLimitHits, 0),
      endpoints: records
    };
  }
}

export const endpointResilience = new EndpointResilienceManager();
