import React, { useEffect, useState } from "react";
import { Activity, RefreshCw, Save, Shield, Sliders } from "lucide-react";

interface GlobalResilienceConfig {
  activeHealthChecksEnabled: boolean;
  healthCheckIntervalSec: number;
  probeTimeoutMs: number;
  circuitBreakerThreshold: number;
  baseBackoffMs: number;
  maxBackoffMs: number;
  rateLimitBaseBackoffMs: number;
  jitterMode: "equal" | "full" | "none";
  halfOpenSuccessRequired: number;
  updatedAt: string;
}

interface Props {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
}

export default function AutomatedFailoverPanel({ gwFetch, onBanner }: Props) {
  const [config, setConfig] = useState<GlobalResilienceConfig | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [probing, setProbing] = useState(false);

  const loadConfig = async () => {
    setLoading(true);
    try {
      const res = await gwFetch("/api/gateway/health/config");
      if (res.ok) {
        const data = await res.json();
        setConfig(data.globalConfig || null);
      }
    } catch {
      // Keep current state on transient failure
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadConfig();
  }, []);

  const handleSave = async () => {
    if (!config) return;
    setSaving(true);
    try {
      const res = await gwFetch("/api/gateway/health/config", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(config)
      });
      const data = await res.json();
      if (!res.ok) {
        onBanner?.("err", data.error || "Failed to update health-check & backoff tuning.");
        return;
      }
      setConfig(data.globalConfig);
      onBanner?.("ok", "Automated failover health-check and rate-limit backoff intervals updated.");
    } catch {
      onBanner?.("err", "Network error saving failover tuning.");
    } finally {
      setSaving(false);
    }
  };

  const handleProbeNow = async () => {
    setProbing(true);
    try {
      const res = await gwFetch("/api/gateway/health/probe", { method: "POST" });
      const data = await res.json();
      if (res.ok) {
        onBanner?.("ok", `Active health probe completed (${data.healthy || 0}/${data.total || 0} healthy).`);
      } else {
        onBanner?.("err", data.error || "Health probe sweep failed.");
      }
    } catch {
      onBanner?.("err", "Failed to run active health probe.");
    } finally {
      setProbing(false);
    }
  };

  return (
    <div className="p-5 bg-[#111116] border border-[#23232c] space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-sky-300 uppercase tracking-widest font-mono flex items-center gap-2">
            <Sliders className="w-4 h-4" /> Automated Failover Tuning: Health Checks &amp; Backoff
          </h2>
          <p className="text-[11px] font-mono text-gray-400 mt-1">
            Fine-tune background health probe intervals, probe timeouts, circuit breaker thresholds, and exponential rate-limit backoff behavior across all keys and endpoints.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadConfig}
            disabled={loading}
            className="px-2.5 py-1.5 bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-[11px] font-mono text-gray-200 flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Reload
          </button>
          <button
            type="button"
            onClick={handleProbeNow}
            disabled={probing}
            className="px-2.5 py-1.5 bg-[#1b2230] hover:bg-[#243044] border border-[#2e3c54] text-[11px] font-mono text-sky-300 flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Activity className={`w-3.5 h-3.5 ${probing ? "animate-pulse" : ""}`} />{" "}
            {probing ? "Probing..." : "Run Probe Sweep"}
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={saving || !config}
            className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-mono font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" /> {saving ? "Saving..." : "Apply Tuning"}
          </button>
        </div>
      </div>

      {config && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
          <label className="p-3 bg-[#0b0b0f] border border-[#1d1d26] flex items-center justify-between gap-2 cursor-pointer">
            <div>
              <div className="text-gray-200 font-bold">Active Health Checks</div>
              <div className="text-[10px] text-gray-500">Background recovery probes</div>
            </div>
            <input
              type="checkbox"
              checked={config.activeHealthChecksEnabled}
              onChange={(e) =>
                setConfig({ ...config, activeHealthChecksEnabled: e.target.checked })
              }
              className="w-4 h-4 cursor-pointer"
            />
          </label>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block">
              Health Check Interval (sec)
            </label>
            <input
              type="number"
              min={15}
              max={600}
              value={config.healthCheckIntervalSec}
              onChange={(e) =>
                setConfig({
                  ...config,
                  healthCheckIntervalSec: Number(e.target.value) || 60
                })
              }
              className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-white"
            />
          </div>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block">
              Probe Timeout (ms)
            </label>
            <input
              type="number"
              min={1500}
              max={20000}
              step={500}
              value={config.probeTimeoutMs}
              onChange={(e) =>
                setConfig({
                  ...config,
                  probeTimeoutMs: Number(e.target.value) || 5000
                })
              }
              className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-white"
            />
          </div>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block">
              Circuit Breaker Threshold
            </label>
            <input
              type="number"
              min={1}
              max={10}
              value={config.circuitBreakerThreshold}
              onChange={(e) =>
                setConfig({
                  ...config,
                  circuitBreakerThreshold: Number(e.target.value) || 3
                })
              }
              className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-white"
            />
          </div>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block">
              Base Error Backoff (ms)
            </label>
            <input
              type="number"
              min={500}
              max={60000}
              step={500}
              value={config.baseBackoffMs}
              onChange={(e) =>
                setConfig({
                  ...config,
                  baseBackoffMs: Number(e.target.value) || 2000
                })
              }
              className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-white"
            />
          </div>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block">
              429 Rate-Limit Base (ms)
            </label>
            <input
              type="number"
              min={1000}
              max={120000}
              step={1000}
              value={config.rateLimitBaseBackoffMs}
              onChange={(e) =>
                setConfig({
                  ...config,
                  rateLimitBaseBackoffMs: Number(e.target.value) || 15000
                })
              }
              className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-white"
            />
          </div>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block">
              Max Backoff Cap (ms)
            </label>
            <input
              type="number"
              min={5000}
              max={600000}
              step={5000}
              value={config.maxBackoffMs}
              onChange={(e) =>
                setConfig({
                  ...config,
                  maxBackoffMs: Number(e.target.value) || 300000
                })
              }
              className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-white"
            />
          </div>

          <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
            <label className="text-[10px] text-gray-400 uppercase block flex items-center gap-1">
              <Shield className="w-3 h-3 text-emerald-400" /> Jitter Mode &amp; Half-Open
            </label>
            <div className="flex gap-1.5">
              <select
                value={config.jitterMode}
                onChange={(e) =>
                  setConfig({
                    ...config,
                    jitterMode: e.target.value as "equal" | "full" | "none"
                  })
                }
                className="flex-1 bg-[#12121a] border border-[#262634] px-2 py-1.5 text-white"
              >
                <option value="equal">Equal Jitter</option>
                <option value="full">Full Jitter</option>
                <option value="none">No Jitter</option>
              </select>
              <input
                type="number"
                min={1}
                max={5}
                value={config.halfOpenSuccessRequired}
                title="Consecutive successes to close half-open circuit"
                onChange={(e) =>
                  setConfig({
                    ...config,
                    halfOpenSuccessRequired: Number(e.target.value) || 2
                  })
                }
                className="w-12 bg-[#12121a] border border-[#262634] px-1.5 py-1.5 text-white text-center"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
