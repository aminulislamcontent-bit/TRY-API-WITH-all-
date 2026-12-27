import React, { useEffect, useState } from "react";
import { ArrowRight, Plus, RefreshCw, RotateCcw, Save, ShieldCheck, Trash2, Zap } from "lucide-react";

type BackupBalanceStrategy =
  | "health_weighted"
  | "least_rpm_pressure"
  | "weighted_round_robin"
  | "priority_failover";

interface BackupProviderTarget {
  id: string;
  provider: string;
  model: string;
  weight: number;
  priority: number;
  tier: "free" | "paid";
  enabled: boolean;
}

interface KeyRotationPolicy {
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

interface KeyRuntimeMetrics {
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
  cooldownRemainingSec: number;
  lastError?: string;
  lastStatusCode?: number;
}

interface RotationEvent {
  id: string;
  timestamp: string;
  fromProvider: string;
  fromAccountLabel: string;
  toProvider: string;
  toAccountLabel: string;
  reason: string;
  statusCode?: number;
  backoffMs?: number;
  isBackupFailover: boolean;
  success: boolean;
}

interface Props {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
}

export default function KeyRotationBalancerPanel({ gwFetch, onBanner }: Props) {
  const [policy, setPolicy] = useState<KeyRotationPolicy | null>(null);
  const [keys, setKeys] = useState<KeyRuntimeMetrics[]>([]);
  const [events, setEvents] = useState<RotationEvent[]>([]);
  const [activeCooldowns, setActiveCooldowns] = useState(0);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  const [newProvider, setNewProvider] = useState("groq");
  const [newModel, setNewModel] = useState("");
  const [newWeight, setNewWeight] = useState(75);
  const [newTier, setNewTier] = useState<"free" | "paid">("free");

  const loadSnapshot = async () => {
    setLoading(true);
    try {
      const res = await gwFetch("/api/gateway/rotation/policy");
      if (res.ok) {
        const data = await res.json();
        setPolicy(data.policy || null);
        setKeys(Array.isArray(data.keys) ? data.keys : []);
        setEvents(Array.isArray(data.recentEvents) ? data.recentEvents : []);
        setActiveCooldowns(Number(data.activeCooldowns || 0));
      }
    } catch {
      // Keep current state on transient error
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSnapshot();
  }, []);

  const handleSave = async (nextPolicy?: KeyRotationPolicy) => {
    const target = nextPolicy || policy;
    if (!target) return;
    setSaving(true);
    try {
      const res = await gwFetch("/api/gateway/rotation/policy", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(target)
      });
      const data = await res.json();
      if (!res.ok) {
        onBanner?.("err", data.error || "Failed to save rotation policy");
        return;
      }
      setPolicy(data.policy);
      setKeys(Array.isArray(data.keys) ? data.keys : []);
      setEvents(Array.isArray(data.recentEvents) ? data.recentEvents : []);
      setActiveCooldowns(Number(data.activeCooldowns || 0));
      onBanner?.("ok", "Key rotation & backup balancing policy saved.");
    } catch {
      onBanner?.("err", "Network error saving rotation policy.");
    } finally {
      setSaving(false);
    }
  };

  const handleResetCooldowns = async () => {
    try {
      const res = await gwFetch("/api/gateway/rotation/reset-cooldowns", { method: "POST" });
      const data = await res.json();
      if (res.ok) {
        setPolicy(data.policy || policy);
        setKeys(Array.isArray(data.keys) ? data.keys : []);
        setActiveCooldowns(Number(data.activeCooldowns || 0));
        onBanner?.("ok", `Cleared ${data.cleared || 0} cooldown / RPM windows.`);
      }
    } catch {
      onBanner?.("err", "Failed to clear cooldowns.");
    }
  };

  const handleAddBackup = () => {
    if (!policy || !newProvider.trim() || !newModel.trim()) return;
    const provider = newProvider.trim().toLowerCase();
    const model = newModel.trim();
    const nextItem: BackupProviderTarget = {
      id: `bk-${provider}-${Date.now()}`,
      provider,
      model,
      weight: Math.min(1000, Math.max(1, newWeight)),
      priority: policy.backupProviders.length + 1,
      tier: newTier,
      enabled: true
    };
    setPolicy({
      ...policy,
      backupProviders: [...policy.backupProviders, nextItem]
    });
    setNewModel("");
  };

  const updateBackup = (id: string, patch: Partial<BackupProviderTarget>) => {
    if (!policy) return;
    setPolicy({
      ...policy,
      backupProviders: policy.backupProviders.map((b) => (b.id === id ? { ...b, ...patch } : b))
    });
  };

  const removeBackup = (id: string) => {
    if (!policy) return;
    setPolicy({
      ...policy,
      backupProviders: policy.backupProviders.filter((b) => b.id !== id)
    });
  };

  return (
    <div className="p-5 bg-[#111116] border border-[#23232c] space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-amber-300 uppercase tracking-widest font-mono flex items-center gap-2">
            <Zap className="w-4 h-4" /> Automatic Key Rotation &amp; Secondary Backup Balancer
          </h2>
          <p className="text-[11px] font-mono text-gray-400 mt-1">
            Rotates across healthy API keys (including server ENV keys) on 429/RPM saturation and load-balances overflow onto secondary backup providers.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadSnapshot}
            disabled={loading}
            className="px-2.5 py-1.5 bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-[11px] font-mono text-gray-200 flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
          </button>
          <button
            type="button"
            onClick={handleResetCooldowns}
            className="px-2.5 py-1.5 bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-[11px] font-mono text-amber-300 flex items-center gap-1.5 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Reset Cooldowns ({activeCooldowns})
          </button>
          <button
            type="button"
            onClick={() => handleSave()}
            disabled={saving || !policy}
            className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-mono font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" /> {saving ? "Saving..." : "Save Policy"}
          </button>
        </div>
      </div>

      {policy && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-2">
              <label className="text-[10px] font-mono text-gray-400 uppercase block">
                Load-Balancing Strategy
              </label>
              <select
                value={policy.strategy}
                onChange={(e) =>
                  setPolicy({ ...policy, strategy: e.target.value as BackupBalanceStrategy })
                }
                className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-xs font-mono text-white"
              >
                <option value="health_weighted">Health Weighted (Recommended)</option>
                <option value="least_rpm_pressure">Least RPM Pressure</option>
                <option value="weighted_round_robin">Weighted Round-Robin</option>
                <option value="priority_failover">Priority Failover</option>
              </select>
            </div>

            <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-2">
              <label className="text-[10px] font-mono text-gray-400 uppercase block">
                Max Secondary Backups / Request
              </label>
              <input
                type="number"
                min={1}
                max={10}
                value={policy.maxBackupProviders}
                onChange={(e) =>
                  setPolicy({
                    ...policy,
                    maxBackupProviders: Math.min(10, Math.max(1, Number(e.target.value) || 1))
                  })
                }
                className="w-full bg-[#12121a] border border-[#262634] px-2.5 py-1.5 text-xs font-mono text-white"
              />
            </div>

            <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] grid grid-cols-2 gap-x-3 gap-y-2 text-[11px] font-mono text-gray-200">
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.enabled}
                  onChange={(e) => setPolicy({ ...policy, enabled: e.target.checked })}
                />
                Engine On
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.rotateKeysOn429}
                  onChange={(e) => setPolicy({ ...policy, rotateKeysOn429: e.target.checked })}
                />
                Rotate on 429
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.autoFailoverToBackupOnRateLimit}
                  onChange={(e) =>
                    setPolicy({ ...policy, autoFailoverToBackupOnRateLimit: e.target.checked })
                  }
                />
                Backup Overflow
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.respectRpmLimits}
                  onChange={(e) => setPolicy({ ...policy, respectRpmLimits: e.target.checked })}
                />
                Respect RPM
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer col-span-2">
                <input
                  type="checkbox"
                  checked={policy.allowPaidBackupFallback}
                  onChange={(e) =>
                    setPolicy({ ...policy, allowPaidBackupFallback: e.target.checked })
                  }
                />
                Allow Paid Backup Providers on Exhaustion
              </label>
            </div>
          </div>

          {/* Secondary Backup Provider Pool */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-[11px] font-mono uppercase tracking-wider text-gray-300 font-bold flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> Secondary Backup Provider Pool
              </h3>
              <span className="text-[10px] font-mono text-gray-500">
                {policy.backupProviders.filter((b) => b.enabled).length} enabled
              </span>
            </div>

            <div className="space-y-1.5">
              {policy.backupProviders.map((bk) => (
                <div
                  key={bk.id}
                  className="p-2.5 bg-[#0b0b0f] border border-[#1d1d26] flex flex-wrap items-center gap-2 text-xs font-mono"
                >
                  <input
                    type="checkbox"
                    checked={bk.enabled}
                    onChange={(e) => updateBackup(bk.id, { enabled: e.target.checked })}
                    className="cursor-pointer"
                  />
                  <span className="text-emerald-300 font-bold min-w-[90px]">{bk.provider}</span>
                  <input
                    type="text"
                    value={bk.model}
                    onChange={(e) => updateBackup(bk.id, { model: e.target.value })}
                    className="flex-1 min-w-[180px] bg-[#12121a] border border-[#262634] px-2 py-1 text-[11px] text-white"
                  />
                  <label className="text-[10px] text-gray-400 flex items-center gap-1">
                    Wt
                    <input
                      type="number"
                      min={1}
                      max={1000}
                      value={bk.weight}
                      onChange={(e) =>
                        updateBackup(bk.id, {
                          weight: Math.min(1000, Math.max(1, Number(e.target.value) || 50))
                        })
                      }
                      className="w-14 bg-[#12121a] border border-[#262634] px-1.5 py-1 text-[11px] text-white"
                    />
                  </label>
                  <label className="text-[10px] text-gray-400 flex items-center gap-1">
                    Pri
                    <input
                      type="number"
                      min={1}
                      max={99}
                      value={bk.priority}
                      onChange={(e) =>
                        updateBackup(bk.id, {
                          priority: Math.min(99, Math.max(1, Number(e.target.value) || 1))
                        })
                      }
                      className="w-12 bg-[#12121a] border border-[#262634] px-1.5 py-1 text-[11px] text-white"
                    />
                  </label>
                  <select
                    value={bk.tier}
                    onChange={(e) =>
                      updateBackup(bk.id, { tier: e.target.value === "paid" ? "paid" : "free" })
                    }
                    className="bg-[#12121a] border border-[#262634] px-2 py-1 text-[11px] text-gray-200"
                  >
                    <option value="free">free</option>
                    <option value="paid">paid</option>
                  </select>
                  <button
                    type="button"
                    onClick={() => removeBackup(bk.id)}
                    className="p-1 text-gray-500 hover:text-rose-400 cursor-pointer"
                    title="Remove backup target"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <input
                type="text"
                placeholder="provider (e.g. groq)"
                value={newProvider}
                onChange={(e) => setNewProvider(e.target.value)}
                className="w-36 bg-[#0b0b0f] border border-[#262634] px-2.5 py-1.5 text-xs font-mono text-white"
              />
              <input
                type="text"
                placeholder="backup model id"
                value={newModel}
                onChange={(e) => setNewModel(e.target.value)}
                className="flex-1 min-w-[200px] bg-[#0b0b0f] border border-[#262634] px-2.5 py-1.5 text-xs font-mono text-white"
              />
              <input
                type="number"
                min={1}
                max={1000}
                value={newWeight}
                onChange={(e) => setNewWeight(Number(e.target.value) || 50)}
                className="w-20 bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs font-mono text-white"
                placeholder="Weight"
              />
              <select
                value={newTier}
                onChange={(e) => setNewTier(e.target.value === "paid" ? "paid" : "free")}
                className="bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs font-mono text-gray-200"
              >
                <option value="free">free</option>
                <option value="paid">paid</option>
              </select>
              <button
                type="button"
                onClick={handleAddBackup}
                className="px-3 py-1.5 bg-[#1b2230] hover:bg-[#243044] border border-[#2e3c54] text-xs font-mono text-sky-300 flex items-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> Add Backup
              </button>
            </div>
          </div>

          {/* Live Per-Key RPM & Cooldown Telemetry */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-2">
              <h3 className="text-[11px] font-mono uppercase tracking-wider text-gray-300 font-bold">
                Live Key RPM Load &amp; Cooldowns
              </h3>
              <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1">
                {keys.length === 0 ? (
                  <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] text-[11px] font-mono text-gray-500">
                    No active key traffic recorded yet.
                  </div>
                ) : (
                  keys.map((k) => (
                    <div
                      key={k.accountId}
                      className="p-2 bg-[#0b0b0f] border border-[#1d1d26] flex items-center justify-between gap-2 text-[11px] font-mono"
                    >
                      <div className="min-w-0">
                        <div className="text-gray-200 truncate">
                          {k.label}{" "}
                          <span className="text-gray-500">({k.provider})</span>
                        </div>
                        <div className="text-[10px] text-gray-500">
                          RPM {k.rpmUsed}/{k.rpmLimit} ({k.rpmSaturationPct}%) · 429s: {k.rateLimitHits} · {k.ewmaLatencyMs}ms
                        </div>
                      </div>
                      <span
                        className={`text-[10px] px-1.5 py-0.5 border ${
                          k.cooldownRemainingSec > 0
                            ? "border-rose-500/40 text-rose-300 bg-rose-500/10"
                            : k.rpmSaturationPct >= 90
                            ? "border-amber-500/40 text-amber-300 bg-amber-500/10"
                            : "border-emerald-500/30 text-emerald-300 bg-emerald-500/10"
                        }`}
                      >
                        {k.cooldownRemainingSec > 0 ? `CD ${k.cooldownRemainingSec}s` : "READY"}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="space-y-2">
              <h3 className="text-[11px] font-mono uppercase tracking-wider text-gray-300 font-bold">
                Recent Rotation &amp; Backup Events
              </h3>
              <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1">
                {events.length === 0 ? (
                  <div className="p-3 bg-[#0b0b0f] border border-[#1d1d26] text-[11px] font-mono text-gray-500">
                    No key rotations or backup failovers triggered yet.
                  </div>
                ) : (
                  events.slice(0, 12).map((ev) => (
                    <div
                      key={ev.id}
                      className="p-2 bg-[#0b0b0f] border border-[#1d1d26] text-[10px] font-mono space-y-0.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-gray-200 flex items-center gap-1 truncate">
                          {ev.fromAccountLabel} <ArrowRight className="w-3 h-3 text-amber-400 shrink-0" />{" "}
                          {ev.toAccountLabel}
                        </span>
                        <span className={ev.success ? "text-emerald-400" : "text-rose-400"}>
                          {ev.isBackupFailover ? "BACKUP" : "ROTATE"}
                        </span>
                      </div>
                      <div className="text-gray-500">
                        {ev.reason}
                        {ev.statusCode ? ` (${ev.statusCode})` : ""}
                        {ev.backoffMs ? ` · backoff ${Math.round(ev.backoffMs / 1000)}s` : ""} ·{" "}
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
