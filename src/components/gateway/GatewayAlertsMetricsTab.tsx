import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Play,
  RefreshCw,
  ShieldAlert,
  Sliders,
  Zap
} from "lucide-react";
import {
  AccountRotationStrategy,
  AlertCategory,
  AlertEventRecord,
  AlertRuleRecord,
  GatewayMetricsSnapshot,
  ProviderRegistryEntry,
  RotationSimulationResult
} from "../../types";

interface GatewayAlertsMetricsTabProps {
  providers: ProviderRegistryEntry[];
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onFlash: (type: "ok" | "err", text: string) => void;
}

const ROTATION_STRATEGIES: Array<{ value: AccountRotationStrategy; label: string }> = [
  { value: "priority_failover", label: "Priority Failover" },
  { value: "round_robin", label: "Round Robin" },
  { value: "least_used", label: "Least Used Tokens" },
  { value: "weighted", label: "Weighted Distribution" },
  { value: "least_recently_used", label: "Least Recently Used (LRU)" },
  { value: "lowest_utilization", label: "Lowest Quota Utilization" },
  { value: "health_based", label: "Health-Based Score" }
];

export default function GatewayAlertsMetricsTab({
  providers,
  gwFetch,
  onFlash
}: GatewayAlertsMetricsTabProps) {
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);
  const [metrics, setMetrics] = useState<GatewayMetricsSnapshot | null>(null);
  const [readiness, setReadiness] = useState<{ ready: boolean; usableAccounts: number; envFallbackConfigured: boolean } | null>(null);
  const [rules, setRules] = useState<Record<AlertCategory, AlertRuleRecord> | null>(null);
  const [events, setEvents] = useState<AlertEventRecord[]>([]);
  const [webhookConfigured, setWebhookConfigured] = useState(false);

  // Rotation simulator
  const [simProvider, setSimProvider] = useState(providers[0]?.id || "google");
  const [simStrategy, setSimStrategy] = useState<AccountRotationStrategy>("health_based");
  const [simResult, setSimResult] = useState<RotationSimulationResult | null>(null);
  const [simBusy, setSimBusy] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [mRes, aRes, rRes] = await Promise.all([
        gwFetch("/api/gateway/metrics"),
        gwFetch("/api/gateway/alerts"),
        fetch("/api/gateway/ready")
      ]);
      if (mRes.ok) {
        const md = await mRes.json();
        setMetrics(md.metrics || null);
      }
      if (aRes.ok) {
        const ad = await aRes.json();
        setRules(ad.rules || null);
        setEvents(Array.isArray(ad.events) ? ad.events : []);
        setWebhookConfigured(Boolean(ad.webhookConfigured));
      }
      const rd = await rRes.json().catch(() => null);
      if (rd) setReadiness(rd);
    } catch (err: any) {
      onFlash("err", err?.message || "Failed to load alerts & metrics.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleEvaluate = async () => {
    setEvaluating(true);
    try {
      const res = await gwFetch("/api/gateway/alerts/evaluate", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Evaluation failed");
      setEvents(Array.isArray(data.events) ? data.events : []);
      setRules(data.rules || rules);
      const s = data.summary;
      onFlash(
        "ok",
        `Evaluated ${s.conditions} active condition(s): ${s.opened} opened, ${s.resolved} resolved, ${s.firing} firing.`
      );
      loadAll();
    } catch (err: any) {
      onFlash("err", err?.message || "Alert evaluation error.");
    } finally {
      setEvaluating(false);
    }
  };

  const handleToggleRule = async (cat: AlertCategory, enabled: boolean) => {
    try {
      const res = await gwFetch("/api/gateway/alerts/rules", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ [cat]: { enabled } })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Rule update failed");
      setRules(data.rules);
      onFlash("ok", `Alert rule "${cat}" ${enabled ? "enabled" : "disabled"}.`);
    } catch (err: any) {
      onFlash("err", err?.message || "Failed to update alert rule.");
    }
  };

  const handleSimulate = async () => {
    setSimBusy(true);
    try {
      const res = await gwFetch("/api/gateway/rotation/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: simProvider, strategy: simStrategy })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Simulation failed");
      setSimResult(data.simulation);
    } catch (err: any) {
      onFlash("err", err?.message || "Rotation simulation failed.");
    } finally {
      setSimBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header + Actions */}
      <div className="p-4 bg-[#111116] border border-[#23232c] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-rose-400 uppercase tracking-widest font-mono flex items-center gap-2">
            <Activity className="w-4 h-4" /> Observability Metrics, Alert Engine &amp; Rotation Simulator
          </h2>
          <p className="text-[11px] text-gray-400 mt-1">
            Rolling latency &amp; status metrics, 10-category alert evaluation, and dry-run credential pool routing simulation.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={loadAll}
            disabled={loading}
            className="px-3 py-1.5 bg-[#181822] hover:bg-[#232331] border border-[#2c2c38] text-gray-200 text-xs font-mono flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={handleEvaluate}
            disabled={evaluating}
            className="px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white text-xs font-mono font-bold flex items-center gap-1.5 cursor-pointer"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            {evaluating ? "Evaluating..." : "Evaluate Alerts Now"}
          </button>
        </div>
      </div>

      {/* Metrics KPI Row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 font-mono">
        <div className="p-3 bg-[#111116] border border-[#1f1f28]">
          <span className="text-[10px] text-gray-500 uppercase block">Gateway Ready</span>
          <span className={`text-sm font-bold mt-1 flex items-center gap-1.5 ${readiness?.ready ? "text-emerald-400" : "text-amber-400"}`}>
            {readiness?.ready ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
            {readiness?.ready ? "READY" : "NO KEYS"}
          </span>
        </div>
        <div className="p-3 bg-[#111116] border border-[#1f1f28]">
          <span className="text-[10px] text-gray-500 uppercase block">Avg Latency</span>
          <span className="text-lg font-bold text-white tabular-nums mt-0.5 block">
            {metrics?.avgLatencyMs ?? 0}ms
          </span>
        </div>
        <div className="p-3 bg-[#111116] border border-[#1f1f28]">
          <span className="text-[10px] text-gray-500 uppercase block">p95 Latency</span>
          <span className="text-lg font-bold text-indigo-300 tabular-nums mt-0.5 block">
            {metrics?.p95LatencyMs ?? 0}ms
          </span>
        </div>
        <div className="p-3 bg-[#111116] border border-[#1f1f28]">
          <span className="text-[10px] text-gray-500 uppercase block">Error Rate</span>
          <span className={`text-lg font-bold tabular-nums mt-0.5 block ${(metrics?.errorRate ?? 0) > 0.1 ? "text-rose-400" : "text-emerald-400"}`}>
            {((metrics?.errorRate ?? 0) * 100).toFixed(1)}%
          </span>
        </div>
        <div className="p-3 bg-[#111116] border border-[#1f1f28]">
          <span className="text-[10px] text-gray-500 uppercase block">2xx / 4xx / 5xx</span>
          <span className="text-sm font-bold text-gray-200 tabular-nums mt-1 block">
            {metrics?.statusClasses["2xx"] ?? 0} / {metrics?.statusClasses["4xx"] ?? 0} / {metrics?.statusClasses["5xx"] ?? 0}
          </span>
        </div>
        <div className="p-3 bg-[#111116] border border-[#1f1f28]">
          <span className="text-[10px] text-gray-500 uppercase block">Firing Alerts</span>
          <span className={`text-lg font-bold tabular-nums mt-0.5 block ${(metrics?.firingAlerts ?? 0) > 0 ? "text-rose-400" : "text-emerald-400"}`}>
            {metrics?.firingAlerts ?? 0}
          </span>
        </div>
      </div>

      {/* Rotation Strategy Simulator */}
      <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
          <h3 className="text-xs font-bold text-indigo-300 uppercase font-mono flex items-center gap-2">
            <Zap className="w-3.5 h-3.5" /> Dry-Run Credential Pool Rotation Simulator
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={simProvider}
              onChange={(e) => setSimProvider(e.target.value)}
              className="bg-[#09090d] border border-[#24242f] px-2.5 py-1.5 text-xs font-mono text-white"
            >
              {providers.map((p) => (
                <option key={p.id} value={p.id}>{p.name} ({p.id})</option>
              ))}
            </select>
            <select
              value={simStrategy}
              onChange={(e) => setSimStrategy(e.target.value as AccountRotationStrategy)}
              className="bg-[#09090d] border border-[#24242f] px-2.5 py-1.5 text-xs font-mono text-white"
            >
              {ROTATION_STRATEGIES.map((s) => (
                <option key={s.value} value={s.value}>{s.label}</option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleSimulate}
              disabled={simBusy}
              className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-bold flex items-center gap-1.5 cursor-pointer"
            >
              <Play className="w-3 h-3" />
              {simBusy ? "Running..." : "Simulate"}
            </button>
          </div>
        </div>

        {simResult && (
          <div className="p-3 bg-[#09090d] border border-[#1d1d26] space-y-2 text-xs font-mono">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-gray-400">
                Winner ({simResult.strategy}):{" "}
                <strong className={simResult.selected ? "text-emerald-300" : "text-amber-300"}>
                  {simResult.selected ? `${simResult.selected.label} (${simResult.selected.keyPreview})` : "No eligible pool accounts configured"}
                </strong>
              </span>
              <span className="text-[10px] text-gray-500">{simResult.trace.length} account(s) evaluated</span>
            </div>
            {simResult.trace.length > 0 && (
              <div className="divide-y divide-[#191922] border-t border-[#191922] pt-1">
                {simResult.trace.map((t) => (
                  <div key={t.accountId} className="py-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className={t.eligible ? "text-gray-200" : "text-gray-500 line-through"}>
                      {t.label} (p{t.priority}, w{t.weight}, {t.utilizationPct}% used)
                    </span>
                    <span className={t.eligible ? "text-emerald-400" : "text-rose-400"}>
                      {t.eligible ? `eligible • score ${t.score}` : `skipped: ${t.skipReason}`}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Alert Rules & Events */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold text-gray-200 uppercase font-mono flex items-center gap-2">
              <Sliders className="w-3.5 h-3.5 text-amber-400" /> Alert Rules (10 Categories)
            </h3>
            <span className="text-[10px] font-mono text-gray-500">
              Webhook: {webhookConfigured ? "Configured (HTTPS)" : "Not set"}
            </span>
          </div>
          {rules ? (
            <div className="divide-y divide-[#1c1c26] bg-[#09090d] border border-[#1d1d26] text-xs font-mono">
              {(Object.entries(rules) as Array<[AlertCategory, AlertRuleRecord]>).map(([cat, r]) => (
                <div key={cat} className="p-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-gray-200 truncate">{cat}</div>
                    <div className="text-[10px] text-gray-500">
                      threshold: {r.threshold} • window: {r.windowMinutes}m • {r.severity}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleToggleRule(cat, !r.enabled)}
                    className={`px-2 py-0.5 text-[10px] border uppercase cursor-pointer ${
                      r.enabled
                        ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                        : "bg-zinc-900 border-zinc-700 text-zinc-400"
                    }`}
                  >
                    {r.enabled ? "On" : "Off"}
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-xs font-mono text-gray-500">Loading rules...</div>
          )}
        </div>

        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
          <h3 className="text-xs font-bold text-gray-200 uppercase font-mono flex items-center gap-2">
            <AlertTriangle className="w-3.5 h-3.5 text-rose-400" /> Alert History ({events.length})
          </h3>
          {events.length === 0 ? (
            <div className="p-6 text-center bg-[#09090d] border border-[#1d1d26] text-xs font-mono text-gray-500">
              No alert events recorded. Click "Evaluate Alerts Now" to run a check.
            </div>
          ) : (
            <div className="divide-y divide-[#1c1c26] bg-[#09090d] border border-[#1d1d26] max-h-96 overflow-y-auto text-xs font-mono">
              {events.map((ev) => (
                <div key={ev.id} className="p-2.5 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-white font-bold truncate">{ev.title}</span>
                    <span
                      className={`text-[9px] px-1.5 py-0.5 border uppercase shrink-0 ${
                        ev.status === "firing"
                          ? "bg-rose-500/15 border-rose-500/35 text-rose-300"
                          : "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                      }`}
                    >
                      {ev.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-gray-400">{ev.detail}</div>
                  <div className="text-[10px] text-gray-500">
                    {ev.category} • {ev.severity} • seen {ev.occurrences}x
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Rolling Signal Counters */}
      {metrics && (
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2 font-mono">
          <div className="text-[10px] text-gray-400 uppercase">Operational Signals (Last 60 Minutes)</div>
          <div className="flex flex-wrap gap-3 text-xs">
            {Object.entries(metrics.signalsLastHour).map(([k, v]) => (
              <div key={k} className="px-3 py-1.5 bg-[#09090d] border border-[#1d1d26]">
                <span className="text-gray-500">{k}: </span>
                <span className={v > 0 ? "text-amber-300 font-bold" : "text-gray-300"}>{v}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
