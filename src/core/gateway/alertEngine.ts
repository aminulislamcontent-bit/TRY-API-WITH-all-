import crypto from "crypto";
import {
  AlertCategory,
  AlertEventRecord,
  AlertRuleRecord,
  AlertRunSummary,
  AlertSeverity,
  GatewayMetricsSnapshot,
  GatewayStateSnapshot
} from "../../types";
import { isSafeUpstreamUrl } from "./gatewayEngine";
import { appendAuditLog } from "./gatewayStore";

export type SignalKind =
  | "rate_limited"
  | "daily_quota_exhausted"
  | "login_failed"
  | "login_rate_limited"
  | "storage_failure";

interface SignalEvent {
  kind: SignalKind;
  subject: string;
  at: number;
}

const MAX_SIGNAL_EVENTS = 10_000;
const SIGNAL_RETENTION_MS = 24 * 60 * 60 * 1000;
const RENOTIFY_COOLDOWN_MS = 30 * 60 * 1000;
const MAX_ALERT_EVENTS = 200;
const MIN_SAMPLE = 10;
const MINUTE = 60_000;

let signalEvents: SignalEvent[] = [];
let alertEvents: AlertEventRecord[] = [];

export const ALERT_CATEGORIES: AlertCategory[] = [
  "gateway_downtime",
  "provider_failure",
  "error_rate",
  "latency",
  "rate_limit_abuse",
  "quota_exhaustion",
  "agent_failure",
  "job_failure",
  "storage_failure",
  "security_incident"
];

export const DEFAULT_ALERT_RULES: Record<AlertCategory, AlertRuleRecord> = {
  gateway_downtime: { enabled: true, threshold: 1, windowMinutes: 5, severity: "critical" },
  provider_failure: { enabled: true, threshold: 1, windowMinutes: 5, severity: "warning" },
  error_rate: { enabled: true, threshold: 0.2, windowMinutes: 15, severity: "critical" },
  latency: { enabled: true, threshold: 15000, windowMinutes: 15, severity: "warning" },
  rate_limit_abuse: { enabled: true, threshold: 50, windowMinutes: 15, severity: "warning" },
  quota_exhaustion: { enabled: true, threshold: 1, windowMinutes: 60, severity: "warning" },
  agent_failure: { enabled: true, threshold: 1, windowMinutes: 60, severity: "warning" },
  job_failure: { enabled: true, threshold: 1, windowMinutes: 60, severity: "warning" },
  storage_failure: { enabled: true, threshold: 1, windowMinutes: 60, severity: "critical" },
  security_incident: { enabled: true, threshold: 20, windowMinutes: 15, severity: "critical" }
};

let alertRules: Record<AlertCategory, AlertRuleRecord> = { ...DEFAULT_ALERT_RULES };

export function recordSignal(kind: SignalKind, subject = "global", now = Date.now()): void {
  signalEvents.push({ kind, subject: String(subject || "global").slice(0, 80), at: now });
  if (signalEvents.length > MAX_SIGNAL_EVENTS) {
    signalEvents = signalEvents.slice(signalEvents.length - MAX_SIGNAL_EVENTS);
  }
  const cutoff = now - SIGNAL_RETENTION_MS;
  let firstKept = 0;
  while (firstKept < signalEvents.length && signalEvents[firstKept].at < cutoff) {
    firstKept += 1;
  }
  if (firstKept > 0) signalEvents = signalEvents.slice(firstKept);
}

export function countSignals(kind: SignalKind, sinceMs: number, now = Date.now()): number {
  const since = now - sinceMs;
  let n = 0;
  for (const e of signalEvents) {
    if (e.kind === kind && e.at >= since) n += 1;
  }
  return n;
}

export function topSubjectCount(
  kind: SignalKind,
  sinceMs: number,
  now = Date.now()
): { subject: string; count: number } {
  const since = now - sinceMs;
  const tally = new Map<string, number>();
  for (const e of signalEvents) {
    if (e.kind !== kind || e.at < since) continue;
    tally.set(e.subject, (tally.get(e.subject) || 0) + 1);
  }
  let best = { subject: "", count: 0 };
  for (const [subject, count] of tally) {
    if (count > best.count) best = { subject, count };
  }
  return best;
}

function p95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)];
}

export function getAlertState(): {
  rules: Record<AlertCategory, AlertRuleRecord>;
  events: AlertEventRecord[];
  webhookConfigured: boolean;
  firingCount: number;
} {
  return {
    rules: alertRules,
    events: alertEvents,
    webhookConfigured: Boolean(process.env.ALO_ALERT_WEBHOOK_URL?.trim()),
    firingCount: alertEvents.filter((e) => e.status === "firing").length
  };
}

export function updateAlertRules(
  patch: unknown
): { ok: true; rules: Record<AlertCategory, AlertRuleRecord> } | { ok: false; error: string } {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
    return { ok: false, error: "Alert rules patch must be an object." };
  }
  const next: Record<AlertCategory, AlertRuleRecord> = { ...alertRules };
  const validSeverities: AlertSeverity[] = ["info", "warning", "critical"];

  for (const [key, val] of Object.entries(patch as Record<string, unknown>)) {
    if (!ALERT_CATEGORIES.includes(key as AlertCategory)) {
      return { ok: false, error: `Unknown alert category: ${key}` };
    }
    if (!val || typeof val !== "object" || Array.isArray(val)) {
      return { ok: false, error: `Invalid rule patch for ${key}` };
    }
    const cat = key as AlertCategory;
    const raw = val as Partial<AlertRuleRecord>;
    const updated: AlertRuleRecord = { ...next[cat] };
    if (typeof raw.enabled === "boolean") updated.enabled = raw.enabled;
    if (typeof raw.threshold === "number") {
      if (!Number.isFinite(raw.threshold) || raw.threshold < 0 || raw.threshold > 1_000_000) {
        return { ok: false, error: `${cat}.threshold must be between 0 and 1,000,000.` };
      }
      if (cat === "error_rate" && raw.threshold > 1) {
        return { ok: false, error: "error_rate.threshold must be a ratio between 0 and 1." };
      }
      updated.threshold = raw.threshold;
    }
    if (typeof raw.windowMinutes === "number") {
      if (!Number.isInteger(raw.windowMinutes) || raw.windowMinutes < 1 || raw.windowMinutes > 10080) {
        return { ok: false, error: `${cat}.windowMinutes must be an integer between 1 and 10080.` };
      }
      updated.windowMinutes = raw.windowMinutes;
    }
    if (typeof raw.severity === "string" && validSeverities.includes(raw.severity as AlertSeverity)) {
      updated.severity = raw.severity as AlertSeverity;
    }
    next[cat] = updated;
  }

  alertRules = next;
  appendAuditLog({
    action: "alerts.rules_updated",
    actor: "admin",
    targetType: "security",
    targetId: "alert_rules",
    summary: `Updated alert rule configuration (${Object.keys(patch as object).join(", ")}).`,
    status: "ok"
  });
  return { ok: true, rules: alertRules };
}

interface AlertCondition {
  category: AlertCategory;
  fingerprint: string;
  severity: AlertSeverity;
  title: string;
  detail: string;
}

export function evaluateConditionsFromSnapshot(
  snap: GatewayStateSnapshot,
  now = Date.now()
): AlertCondition[] {
  const out: AlertCondition[] = [];
  const windowMs = (cat: AlertCategory) => alertRules[cat].windowMinutes * MINUTE;

  // Provider / account health failures
  if (alertRules.provider_failure.enabled) {
    const failing = snap.accounts.filter(
      (a) =>
        a.isActive &&
        (a.healthStatus === "unhealthy" ||
          a.healthStatus === "needs_reauth" ||
          (a.cooldownUntil && a.cooldownUntil > now))
    );
    if (failing.length >= alertRules.provider_failure.threshold && failing.length > 0) {
      for (const acct of failing) {
        const reason = acct.cooldownUntil && acct.cooldownUntil > now
          ? "in cooldown"
          : acct.healthStatus || "unhealthy";
        out.push({
          category: "provider_failure",
          fingerprint: `provider_failure:${acct.id}`,
          severity: alertRules.provider_failure.severity,
          title: `Account unhealthy: ${acct.label}`,
          detail: `${acct.provider} (${acct.label}) is ${reason}. ${acct.lastError || ""}`.trim().slice(0, 260)
        });
      }
    }
  }

  // Error rate over rolling window
  if (alertRules.error_rate.enabled) {
    const since = now - windowMs("error_rate");
    const inWindow = snap.ledger.filter((r) => new Date(r.timestamp).getTime() >= since);
    if (inWindow.length >= MIN_SAMPLE) {
      const errors = inWindow.filter((r) => r.status === "error").length;
      const ratio = errors / inWindow.length;
      if (ratio >= alertRules.error_rate.threshold) {
        out.push({
          category: "error_rate",
          fingerprint: "error_rate:global",
          severity: alertRules.error_rate.severity,
          title: "High gateway error rate",
          detail: `${errors}/${inWindow.length} requests failed in the last ${alertRules.error_rate.windowMinutes}m (threshold ${Math.round(alertRules.error_rate.threshold * 100)}%).`
        });
      }
    }
  }

  // p95 latency rule
  if (alertRules.latency.enabled) {
    const since = now - windowMs("latency");
    const inWindow = snap.ledger.filter(
      (r) => new Date(r.timestamp).getTime() >= since && r.latencyMs > 0
    );
    if (inWindow.length >= MIN_SAMPLE) {
      const val = p95(inWindow.map((r) => r.latencyMs));
      if (val >= alertRules.latency.threshold) {
        out.push({
          category: "latency",
          fingerprint: "latency:p95",
          severity: alertRules.latency.severity,
          title: "High gateway p95 latency",
          detail: `p95 latency ${Math.round(val)}ms over ${inWindow.length} requests in ${alertRules.latency.windowMinutes}m (threshold ${alertRules.latency.threshold}ms).`
        });
      }
    }
  }

  // Rate limit abuse signals
  if (alertRules.rate_limit_abuse.enabled) {
    const top = topSubjectCount("rate_limited", windowMs("rate_limit_abuse"), now);
    if (top.count >= alertRules.rate_limit_abuse.threshold && top.count > 0) {
      out.push({
        category: "rate_limit_abuse",
        fingerprint: `rate_limit_abuse:${top.subject}`,
        severity: alertRules.rate_limit_abuse.severity,
        title: "Rate-limit abuse detected",
        detail: `API key ${top.subject} hit rate limit ${top.count} times in ${alertRules.rate_limit_abuse.windowMinutes}m.`
      });
    }
  }

  // Quota exhaustion signals
  if (alertRules.quota_exhaustion.enabled) {
    const count = countSignals("daily_quota_exhausted", windowMs("quota_exhaustion"), now);
    if (count >= alertRules.quota_exhaustion.threshold && count > 0) {
      const top = topSubjectCount("daily_quota_exhausted", windowMs("quota_exhaustion"), now);
      out.push({
        category: "quota_exhaustion",
        fingerprint: `quota_exhaustion:${top.subject}`,
        severity: alertRules.quota_exhaustion.severity,
        title: "Daily token quota exhausted",
        detail: `${count} request(s) rejected for exhausted daily quota in ${alertRules.quota_exhaustion.windowMinutes}m (top key ${top.subject}).`
      });
    }
  }

  // Failed video/background jobs
  if (alertRules.job_failure.enabled) {
    const since = now - windowMs("job_failure");
    const failedJobs = snap.videoJobs.filter(
      (j) => j.status === "failed" && new Date(j.updatedAt || j.createdAt).getTime() >= since
    ).length;
    if (failedJobs >= alertRules.job_failure.threshold && failedJobs > 0) {
      out.push({
        category: "job_failure",
        fingerprint: "job_failure:video",
        severity: alertRules.job_failure.severity,
        title: "Background video job failures",
        detail: `${failedJobs} video job(s) failed in the last ${alertRules.job_failure.windowMinutes}m.`
      });
    }
  }

  // Storage failure signals
  if (alertRules.storage_failure.enabled) {
    const count = countSignals("storage_failure", windowMs("storage_failure"), now);
    if (count >= alertRules.storage_failure.threshold && count > 0) {
      out.push({
        category: "storage_failure",
        fingerprint: "storage_failure:store",
        severity: alertRules.storage_failure.severity,
        title: "Gateway persistence failure",
        detail: `${count} storage write failure(s) recorded in the last ${alertRules.storage_failure.windowMinutes}m.`
      });
    }
  }

  // Security incident signals (failed/throttled admin logins)
  if (alertRules.security_incident.enabled) {
    const failedLogins = countSignals("login_failed", windowMs("security_incident"), now);
    const limitedLogins = countSignals("login_rate_limited", windowMs("security_incident"), now);
    if (failedLogins >= alertRules.security_incident.threshold && failedLogins > 0) {
      const top = topSubjectCount("login_failed", windowMs("security_incident"), now);
      out.push({
        category: "security_incident",
        fingerprint: "security_incident:admin-login",
        severity: alertRules.security_incident.severity,
        title: "Repeated admin authentication failures",
        detail: `${failedLogins} failed admin attempts in ${alertRules.security_incident.windowMinutes}m (top source ${top.subject}).`
      });
    } else if (limitedLogins > 0 && failedLogins + limitedLogins >= alertRules.security_incident.threshold) {
      out.push({
        category: "security_incident",
        fingerprint: "security_incident:admin-throttle",
        severity: alertRules.security_incident.severity,
        title: "Admin authentication throttling active",
        detail: `${limitedLogins} throttled attempts in ${alertRules.security_incident.windowMinutes}m.`
      });
    }
  }

  return out;
}

async function deliverWebhook(
  kind: "opened" | "reminder" | "resolved",
  event: AlertEventRecord
): Promise<boolean> {
  const rawUrl = process.env.ALO_ALERT_WEBHOOK_URL?.trim();
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) return false;
    if (!isSafeUpstreamUrl(parsed.toString())) return false;
    const res = await fetch(parsed.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "alo-ai-alerts/1" },
      body: JSON.stringify({
        source: "alo-ai",
        kind,
        id: event.id,
        category: event.category,
        severity: event.severity,
        title: event.title,
        detail: event.detail,
        fingerprint: event.fingerprint,
        timestamp: new Date().toISOString()
      }),
      signal: AbortSignal.timeout(5000)
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function runAlertEvaluation(
  snap: GatewayStateSnapshot,
  now = Date.now()
): Promise<AlertRunSummary> {
  const nowIso = new Date(now).toISOString();
  const conditions = evaluateConditionsFromSnapshot(snap, now);
  const activeFps = new Set(conditions.map((c) => c.fingerprint));

  let opened = 0;
  let reminded = 0;
  let resolved = 0;
  let deliveries = 0;
  let failedDeliveries = 0;
  const webhookActive = Boolean(process.env.ALO_ALERT_WEBHOOK_URL?.trim());

  for (const cond of conditions) {
    const existing = alertEvents.find((e) => e.status === "firing" && e.fingerprint === cond.fingerprint);
    if (!existing) {
      const ev: AlertEventRecord = {
        id: `alrt-${crypto.randomBytes(5).toString("hex")}`,
        category: cond.category,
        fingerprint: cond.fingerprint,
        severity: cond.severity,
        title: cond.title,
        detail: cond.detail,
        status: "firing",
        openedAt: nowIso,
        lastSeenAt: nowIso,
        lastNotifiedAt: nowIso,
        occurrences: 1
      };
      alertEvents.unshift(ev);
      opened += 1;
      if (webhookActive) {
        deliveries += 1;
        if (!(await deliverWebhook("opened", ev))) failedDeliveries += 1;
      }
      appendAuditLog({
        action: "alert.opened",
        actor: "system",
        targetType: "security",
        targetId: ev.id,
        summary: `[${ev.severity.toUpperCase()}] ${ev.title} — ${ev.detail}`,
        status: "error"
      });
    } else {
      existing.lastSeenAt = nowIso;
      existing.occurrences += 1;
      existing.detail = cond.detail;
      existing.severity = cond.severity;
      const lastNotified = new Date(existing.lastNotifiedAt).getTime();
      if (now - lastNotified >= RENOTIFY_COOLDOWN_MS) {
        existing.lastNotifiedAt = nowIso;
        reminded += 1;
        if (webhookActive) {
          deliveries += 1;
          if (!(await deliverWebhook("reminder", existing))) failedDeliveries += 1;
        }
      }
    }
  }

  for (const ev of alertEvents) {
    if (ev.status === "firing" && !activeFps.has(ev.fingerprint)) {
      ev.status = "resolved";
      ev.resolvedAt = nowIso;
      resolved += 1;
      if (webhookActive) {
        deliveries += 1;
        if (!(await deliverWebhook("resolved", ev))) failedDeliveries += 1;
      }
      appendAuditLog({
        action: "alert.resolved",
        actor: "system",
        targetType: "security",
        targetId: ev.id,
        summary: `Resolved alert: ${ev.title}`,
        status: "ok"
      });
    }
  }

  // Keep all firing alerts + bounded resolved history
  const firing = alertEvents.filter((e) => e.status === "firing");
  const history = alertEvents.filter((e) => e.status === "resolved").slice(0, Math.max(0, MAX_ALERT_EVENTS - firing.length));
  alertEvents = [...firing, ...history];

  return {
    evaluatedAt: nowIso,
    conditions: conditions.length,
    opened,
    reminded,
    resolved,
    deliveries,
    failedDeliveries,
    firing: firing.length
  };
}

export function computeGatewayMetrics(snap: GatewayStateSnapshot): GatewayMetricsSnapshot {
  const rows = snap.ledger;
  const statusClasses = { "2xx": 0, "4xx": 0, "5xx": 0, other: 0 };
  let inputTokens = 0;
  let outputTokens = 0;
  let savedTokens = 0;
  const latencies: number[] = [];

  for (const r of rows) {
    if (r.status === "success" || r.status === "failover") {
      statusClasses["2xx"] += 1;
    } else if (r.status === "error") {
      const lastCode = r.attempts?.[r.attempts.length - 1]?.statusCode;
      if (lastCode && lastCode >= 400 && lastCode < 500) {
        statusClasses["4xx"] += 1;
      } else {
        statusClasses["5xx"] += 1;
      }
    } else {
      statusClasses.other += 1;
    }
    inputTokens += r.inputTokens || 0;
    outputTokens += r.outputTokens || 0;
    savedTokens += r.tokensSaved || 0;
    if (typeof r.latencyMs === "number" && r.latencyMs > 0) {
      latencies.push(r.latencyMs);
    }
  }

  latencies.sort((a, b) => a - b);
  const avgLatencyMs = latencies.length
    ? Math.round(latencies.reduce((s, v) => s + v, 0) / latencies.length)
    : 0;
  const p95LatencyMs = p95(latencies);
  const totalErrors = statusClasses["4xx"] + statusClasses["5xx"];
  const hourMs = 60 * MINUTE;

  return {
    window: {
      total: rows.length,
      newest: rows[0]?.timestamp ?? null,
      oldest: rows[rows.length - 1]?.timestamp ?? null
    },
    statusClasses,
    errorRate: rows.length ? Number((totalErrors / rows.length).toFixed(4)) : 0,
    avgLatencyMs,
    p95LatencyMs,
    tokens: {
      input: inputTokens,
      output: outputTokens,
      saved: savedTokens
    },
    signalsLastHour: {
      rate_limited: countSignals("rate_limited", hourMs),
      daily_quota_exhausted: countSignals("daily_quota_exhausted", hourMs),
      login_failed: countSignals("login_failed", hourMs),
      login_rate_limited: countSignals("login_rate_limited", hourMs),
      storage_failure: countSignals("storage_failure", hourMs)
    },
    firingAlerts: alertEvents.filter((e) => e.status === "firing").length
  };
}
