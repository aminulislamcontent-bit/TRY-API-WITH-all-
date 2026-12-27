import React, { useEffect, useState } from "react";
import { Activity, RefreshCw, RotateCcw, ShieldAlert, Trash2, Plus } from "lucide-react";

interface EndpointHealthItem {
  key: string;
  label: string;
  baseUrl: string;
  provider: string;
  apiFormat: string;
  state: "healthy" | "degraded" | "open" | "half_open";
  consecutiveFailures: number;
  totalRequests: number;
  totalFailures: number;
  rateLimitHits: number;
  ewmaLatencyMs: number;
  lastStatusCode?: number;
  lastError?: string;
  lastCheckedAt?: string;
  retryAfterMs?: number;
}

interface FallbackRuleItem {
  key: string;
  label: string;
  baseUrl: string;
  apiFormat: "openai-compatible" | "ollama-native" | "anthropic-compatible";
  maxRetries: number;
  rateLimitBackoffSec: number;
  circuitBreakerThreshold: number;
  healthCheckIntervalSec: number;
  autoFallbackToCloud: boolean;
  fallbackModels: string[];
  updatedAt: string;
}

interface Props {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
}

export default function EndpointHealthRulesPanel({ gwFetch, onBanner }: Props) {
  const [endpoints, setEndpoints] = useState<EndpointHealthItem[]>([]);
  const [rules, setRules] = useState<FallbackRuleItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [probing, setProbing] = useState(false);

  const [label, setLabel] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiFormat, setApiFormat] = useState<"openai-compatible" | "ollama-native" | "anthropic-compatible">("openai-compatible");
  const [maxRetries, setMaxRetries] = useState(2);
  const [backoffSec, setBackoffSec] = useState(5);
  const [threshold, setThreshold] = useState(3);
  const [intervalSec, setIntervalSec] = useState(60);
  const [fallbackModels, setFallbackModels] = useState("alo-free, alo-auto");
  const [autoFallback, setAutoFallback] = useState(true);

  const loadData = async () => {
    setLoading(true);
    try {
      const res = await gwFetch("/api/gateway/health/endpoints");
      if (res.ok) {
        const data = await res.json();
        setEndpoints(Array.isArray(data.endpoints) ? data.endpoints : []);
        setRules(Array.isArray(data.fallbackRules) ? data.fallbackRules : []);
      }
    } catch {
      // Keep current list on transient failure
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleProbeAll = async () => {
    setProbing(true);
    try {
      const res = await gwFetch("/api/gateway/health/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({})
      });
      const data = await res.json();
      setEndpoints(Array.isArray(data.endpoints) ? data.endpoints : []);
      setRules(Array.isArray(data.fallbackRules) ? data.fallbackRules : []);
      const okCount = Array.isArray(data.probes) ? data.probes.filter((p: any) => p.ok).length : 0;
      onBanner?.("ok", `Probed ${Array.isArray(data.probes) ? data.probes.length : 0} endpoint(s): ${okCount} healthy.`);
    } catch (err: any) {
      onBanner?.("err", err?.message || "Health probe failed.");
    } finally {
      setProbing(false);
    }
  };

  const handleProbeOne = async (ep: EndpointHealthItem) => {
    try {
      const res = await gwFetch("/api/gateway/health/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseUrl: ep.baseUrl, apiFormat: ep.apiFormat, label: ep.label })
      });
      const data = await res.json();
      setEndpoints(Array.isArray(data.endpoints) ? data.endpoints : []);
      onBanner?.(data.success ? "ok" : "err", data.success ? `${ep.label} healthy (${data.probe?.latencyMs}ms).` : `${ep.label}: ${data.probe?.error || "unreachable"}`);
    } catch (err: any) {
      onBanner?.("err", err?.message || "Probe error");
    }
  };

  const handleResetCircuit = async (target: string) => {
    const res = await gwFetch("/api/gateway/health/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: target })
    });
    const data = await res.json();
    setEndpoints(Array.isArray(data.endpoints) ? data.endpoints : []);
    onBanner?.(data.success ? "ok" : "err", data.success ? "Circuit breaker reset to healthy." : "Endpoint not found.");
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!baseUrl.trim()) {
      onBanner?.("err", "Enter a valid custom endpoint base URL.");
      return;
    }
    const res = await gwFetch("/api/gateway/health/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        label: label.trim() || baseUrl.trim(),
        baseUrl: baseUrl.trim(),
        apiFormat,
        maxRetries,
        rateLimitBackoffSec: backoffSec,
        circuitBreakerThreshold: threshold,
        healthCheckIntervalSec: intervalSec,
        autoFallbackToCloud: autoFallback,
        fallbackModels: fallbackModels.split(",").map((s) => s.trim()).filter(Boolean)
      })
    });
    const data = await res.json();
    if (data.success) {
      setEndpoints(Array.isArray(data.endpoints) ? data.endpoints : []);
      setRules(Array.isArray(data.fallbackRules) ? data.fallbackRules : []);
      setLabel("");
      setBaseUrl("");
      onBanner?.("ok", `Saved resilient fallback rule for ${data.rule?.label}.`);
    } else {
      onBanner?.("err", data.error || "Could not save fallback rule.");
    }
  };

  const handleDeleteRule = async (key: string) => {
    const res = await gwFetch("/api/gateway/health/rules", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key })
    });
    const data = await res.json();
    setRules(Array.isArray(data.fallbackRules) ? data.fallbackRules : []);
    onBanner?.("ok", "Removed fallback rule.");
  };

  return (
    <div className="p-5 bg-[#111116] border border-[#23232c] space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-emerald-300 uppercase tracking-widest font-mono flex items-center gap-2">
            <Activity className="w-4 h-4" /> Custom Endpoint Resilience, Active Health &amp; Backoff Rules
          </h2>
          <p className="text-[11px] text-gray-400 mt-1">
            Persistent circuit-breaker thresholds, Retry-After exponential backoff with jitter, and automatic cloud failover (no local GPU required).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadData}
            disabled={loading}
            className="px-2.5 py-1.5 bg-[#171720] border border-[#2b2b3a] text-[10px] font-mono text-gray-200 cursor-pointer flex items-center gap-1"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? "animate-spin" : ""}`} /> Refresh
          </button>
          <button
            type="button"
            onClick={handleProbeAll}
            disabled={probing}
            className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-[10px] font-mono font-bold uppercase cursor-pointer"
          >
            {probing ? "Probing..." : "Probe All Endpoints"}
          </button>
        </div>
      </div>

      {/* Add / Update Persistent Fallback Rule */}
      <form onSubmit={handleSaveRule} className="p-3.5 bg-[#0b0b0f] border border-[#1d1d26] space-y-3">
        <div className="text-[10px] font-mono font-bold text-gray-300 uppercase flex items-center gap-1.5">
          <Plus className="w-3.5 h-3.5 text-rose-400" /> Add / Update Custom Endpoint Fallback Rule
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Label (e.g. Remote vLLM EU)"
            className="bg-[#111116] border border-[#262634] px-2.5 py-1.5 text-white font-mono text-[11px]"
          />
          <input
            type="url"
            required
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="https://your-endpoint.example/v1"
            className="bg-[#111116] border border-[#262634] px-2.5 py-1.5 text-white font-mono text-[11px]"
          />
          <select
            value={apiFormat}
            onChange={(e) => setApiFormat(e.target.value as any)}
            className="bg-[#111116] border border-[#262634] px-2.5 py-1.5 text-white font-mono text-[11px]"
          >
            <option value="openai-compatible">openai-compatible</option>
            <option value="ollama-native">ollama-native</option>
            <option value="anthropic-compatible">anthropic-compatible</option>
          </select>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-[10px] font-mono text-gray-400">
          <label className="space-y-1">
            <span className="block uppercase">Max Retries</span>
            <input
              type="number"
              min={0}
              max={4}
              value={maxRetries}
              onChange={(e) => setMaxRetries(Number(e.target.value))}
              className="w-full bg-[#111116] border border-[#262634] px-2 py-1 text-white"
            />
          </label>
          <label className="space-y-1">
            <span className="block uppercase">429 Backoff (s)</span>
            <input
              type="number"
              min={1}
              max={60}
              value={backoffSec}
              onChange={(e) => setBackoffSec(Number(e.target.value))}
              className="w-full bg-[#111116] border border-[#262634] px-2 py-1 text-white"
            />
          </label>
          <label className="space-y-1">
            <span className="block uppercase">Circuit Threshold</span>
            <input
              type="number"
              min={1}
              max={10}
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="w-full bg-[#111116] border border-[#262634] px-2 py-1 text-white"
            />
          </label>
          <label className="space-y-1">
            <span className="block uppercase">Probe Interval (s)</span>
            <input
              type="number"
              min={15}
              max={600}
              value={intervalSec}
              onChange={(e) => setIntervalSec(Number(e.target.value))}
              className="w-full bg-[#111116] border border-[#262634] px-2 py-1 text-white"
            />
          </label>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-2.5">
          <input
            type="text"
            value={fallbackModels}
            onChange={(e) => setFallbackModels(e.target.value)}
            placeholder="Fallback models (comma-separated, e.g. alo-free, alo-auto)"
            className="flex-1 bg-[#111116] border border-[#262634] px-2.5 py-1.5 text-white font-mono text-[11px]"
          />
          <label className="flex items-center gap-1.5 text-[11px] text-gray-300 whitespace-nowrap cursor-pointer">
            <input
              type="checkbox"
              checked={autoFallback}
              onChange={(e) => setAutoFallback(e.target.checked)}
            />
            Cloud Fallback
          </label>
          <button
            type="submit"
            className="px-3 py-1.5 bg-rose-600 hover:bg-rose-500 text-white text-[10px] font-mono font-bold uppercase cursor-pointer"
          >
            Save Rule
          </button>
        </div>
      </form>

      {/* Live Endpoint States */}
      {endpoints.length === 0 ? (
        <div className="text-[11px] text-gray-500 font-mono p-3 border border-dashed border-[#23232c]">
          No custom endpoints tracked yet. Add a fallback rule above or probe an endpoint from Custom Provider Settings.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {endpoints.map((ep) => {
            const stateCls =
              ep.state === "healthy"
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                : ep.state === "open"
                ? "bg-red-500/10 border-red-500/30 text-red-300"
                : "bg-amber-500/10 border-amber-500/30 text-amber-300";
            return (
              <div key={ep.key} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-2 text-xs font-mono">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-white font-bold truncate">{ep.label}</div>
                    <div className="text-[10px] text-gray-500 truncate">{ep.baseUrl}</div>
                  </div>
                  <span className={`px-2 py-0.5 text-[10px] uppercase border shrink-0 ${stateCls}`}>
                    {ep.state}
                  </span>
                </div>
                <div className="flex flex-wrap gap-3 text-[10px] text-gray-400">
                  <span>EWMA: {ep.ewmaLatencyMs}ms</span>
                  <span>429s: {ep.rateLimitHits}</span>
                  <span>Fails: {ep.consecutiveFailures}</span>
                  {ep.retryAfterMs && ep.retryAfterMs > 0 ? (
                    <span className="text-amber-300">Cooldown: {Math.ceil(ep.retryAfterMs / 1000)}s</span>
                  ) : null}
                </div>
                {ep.lastError && (
                  <div className="text-[10px] text-rose-300 flex items-start gap-1">
                    <ShieldAlert className="w-3 h-3 shrink-0 mt-0.5" />
                    <span className="break-words">{ep.lastError}</span>
                  </div>
                )}
                <div className="flex items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => handleProbeOne(ep)}
                    className="px-2 py-1 bg-[#171720] border border-[#2b2b3a] text-[10px] text-gray-200 cursor-pointer"
                  >
                    Probe Now
                  </button>
                  {ep.state !== "healthy" && (
                    <button
                      type="button"
                      onClick={() => handleResetCircuit(ep.key)}
                      className="px-2 py-1 bg-amber-500/10 border border-amber-500/30 text-[10px] text-amber-300 cursor-pointer flex items-center gap-1"
                    >
                      <RotateCcw className="w-3 h-3" /> Reset Circuit
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Saved Persistent Rules */}
      {rules.length > 0 && (
        <div className="space-y-2 pt-2 border-t border-[#1d1d26]">
          <div className="text-[10px] font-mono uppercase font-bold text-gray-400">
            Persisted Fallback Routing Rules ({rules.length})
          </div>
          {rules.map((r) => (
            <div key={r.key} className="p-2.5 bg-[#0b0b0f] border border-[#1d1d26] flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
              <div className="min-w-0 flex-1">
                <span className="text-white font-bold">{r.label}</span>{" "}
                <span className="text-gray-500">({r.apiFormat})</span>
                <div className="text-gray-400 truncate">
                  retries={r.maxRetries} • 429={r.rateLimitBackoffSec}s • threshold={r.circuitBreakerThreshold} • probe={r.healthCheckIntervalSec}s • fallback=[{r.fallbackModels.join(", ") || "default"}]
                </div>
              </div>
              <button
                type="button"
                onClick={() => handleDeleteRule(r.key)}
                className="p-1.5 text-rose-400 hover:bg-rose-500/10 cursor-pointer border-0 bg-transparent"
                title="Delete Rule"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
