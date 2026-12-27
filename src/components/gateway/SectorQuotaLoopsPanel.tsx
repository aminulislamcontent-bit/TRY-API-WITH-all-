import React, { useEffect, useState } from "react";
import {
  Bot,
  Globe,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Shield,
  Trash2,
  Zap
} from "lucide-react";

type ResourceSector = "coding" | "api" | "sms" | "email" | "media" | "search" | "hosting";
type RenewalCycle = "daily" | "weekly" | "monthly";
type QuotaUnit = "tokens" | "requests" | "sms" | "emails" | "credits";

interface SectorProviderNode {
  id: string;
  sector: ResourceSector;
  name: string;
  providerKey: string;
  renewalCycle: RenewalCycle;
  quotaLimit: number;
  quotaUnit: QuotaUnit;
  usedQuota: number;
  nextResetAt: string;
  loopOrder: number;
  enabled: boolean;
  sourceUrl?: string;
  notes?: string;
}

interface SectorSummary {
  sector: ResourceSector;
  activeNode: SectorProviderNode | null;
  nodeCount: number;
  enabledCount: number;
  exhaustedCount: number;
  totalQuota: number;
  usedTotal: number;
  utilizationPct: number;
  nodes: SectorProviderNode[];
}

interface VirtualOfficeAgent {
  id: string;
  role: string;
  status: string;
  summary: string;
}

interface ScoutItem {
  name: string;
  url: string;
  stars: number;
  description: string;
  updatedAt: string;
}

interface BrandingConfig {
  whiteLabelMasking: boolean;
  publicBrandDomain: string;
  publicBrandName: string;
}

interface Props {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
}

const SECTOR_LABELS: Record<ResourceSector, string> = {
  coding: "Coding",
  api: "LLM API",
  sms: "SMS / Msg",
  email: "Email",
  media: "Media",
  search: "Search / RAG",
  hosting: "Hosting"
};

export default function SectorQuotaLoopsPanel({ gwFetch, onBanner }: Props) {
  const [sectors, setSectors] = useState<SectorSummary[]>([]);
  const [agents, setAgents] = useState<VirtualOfficeAgent[]>([]);
  const [branding, setBranding] = useState<BrandingConfig>({
    whiteLabelMasking: true,
    publicBrandDomain: "api.alolabs.net",
    publicBrandName: "ALO Labs Gateway"
  });
  const [scoutItems, setScoutItems] = useState<ScoutItem[]>([]);
  const [scoutLastRun, setScoutLastRun] = useState<string | undefined>();
  const [activeSector, setActiveSector] = useState<ResourceSector>("coding");
  const [loading, setLoading] = useState(false);
  const [scouting, setScouting] = useState(false);

  const [newName, setNewName] = useState("");
  const [newCycle, setNewCycle] = useState<RenewalCycle>("monthly");
  const [newLimit, setNewLimit] = useState(100000);
  const [newUnit, setNewUnit] = useState<QuotaUnit>("tokens");
  const [newUrl, setNewUrl] = useState("");

  const applySnapshot = (data: any) => {
    if (Array.isArray(data.sectors)) setSectors(data.sectors);
    if (Array.isArray(data.virtualOfficeAgents)) setAgents(data.virtualOfficeAgents);
    if (data.branding) setBranding(data.branding);
    if (data.scout) {
      setScoutItems(Array.isArray(data.scout.items) ? data.scout.items : []);
      setScoutLastRun(data.scout.lastRunAt);
    }
  };

  const loadData = async () => {
    setLoading(true);
    try {
      const res = await gwFetch("/api/gateway/sectors");
      if (res.ok) applySnapshot(await res.json());
    } catch {
      // Keep current state
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleToggleWhiteLabel = async (next: boolean) => {
    try {
      const res = await gwFetch("/api/gateway/sectors/branding", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...branding, whiteLabelMasking: next })
      });
      if (res.ok) {
        applySnapshot(await res.json());
        onBanner?.(
          "ok",
          next
            ? `White-label masking ON: external clients see only ${branding.publicBrandDomain}.`
            : "White-label masking OFF: internal provider metadata exposed on /v1 responses."
        );
      }
    } catch {
      onBanner?.("err", "Failed to update white-label branding.");
    }
  };

  const handleAddNode = async () => {
    if (!newName.trim()) return;
    try {
      const res = await gwFetch("/api/gateway/sectors/nodes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sector: activeSector,
          name: newName.trim(),
          renewalCycle: newCycle,
          quotaLimit: newLimit,
          quotaUnit: newUnit,
          sourceUrl: newUrl.trim() || undefined
        })
      });
      const data = await res.json();
      if (!res.ok) {
        onBanner?.("err", data.error || "Failed to add provider node.");
        return;
      }
      applySnapshot(data);
      setNewName("");
      setNewUrl("");
      onBanner?.("ok", `Added "${data.node.name}" to the ${SECTOR_LABELS[activeSector]} quota loop.`);
    } catch {
      onBanner?.("err", "Network error adding sector node.");
    }
  };

  const handleResetNode = async (id: string) => {
    const res = await gwFetch(`/api/gateway/sectors/reset/${id}`, { method: "POST" });
    if (res.ok) {
      applySnapshot(await res.json());
      onBanner?.("ok", "Quota cycle reset and re-armed in loop.");
    }
  };

  const handleDeleteNode = async (id: string) => {
    const res = await gwFetch(`/api/gateway/sectors/nodes/${id}`, { method: "DELETE" });
    if (res.ok) {
      applySnapshot(await res.json());
      onBanner?.("ok", "Removed node from sector loop.");
    }
  };

  const handleRunScout = async () => {
    setScouting(true);
    try {
      const res = await gwFetch("/api/gateway/sectors/scout", { method: "POST" });
      const data = await res.json();
      applySnapshot(data);
      if (data.success) {
        onBanner?.("ok", `Free-Tier Scout discovered ${data.scoutResult?.items?.length || 0} active 90-day GitHub repos.`);
      } else {
        onBanner?.("err", data.scoutResult?.error || "Online GitHub scout failed.");
      }
    } catch {
      onBanner?.("err", "Failed to run online GitHub scout.");
    } finally {
      setScouting(false);
    }
  };

  const currentSummary = sectors.find((s) => s.sector === activeSector);

  return (
    <div className="p-5 bg-[#111116] border border-[#23232c] space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-emerald-300 uppercase tracking-widest font-mono flex items-center gap-2">
            <Zap className="w-4 h-4" /> Free-Tier Sector Quota Loops &amp; Virtual Office
          </h2>
          <p className="text-[11px] font-mono text-gray-400 mt-1">
            Tracks daily, weekly, and monthly free quotas per sector. When a provider exhausts its allowance, the loop rolls over automatically behind one unified <code className="text-emerald-300">{branding.publicBrandDomain}</code> key.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="px-2.5 py-1.5 bg-[#0b0b0f] border border-[#24242f] text-[11px] font-mono text-gray-200 flex items-center gap-2 cursor-pointer">
            <Shield className="w-3.5 h-3.5 text-emerald-400" />
            <span>Mask as {branding.publicBrandDomain}</span>
            <input
              type="checkbox"
              checked={branding.whiteLabelMasking}
              onChange={(e) => handleToggleWhiteLabel(e.target.checked)}
              className="cursor-pointer"
            />
          </label>
          <button
            type="button"
            onClick={handleRunScout}
            disabled={scouting}
            className="px-2.5 py-1.5 bg-[#1b2230] hover:bg-[#243044] border border-[#2e3c54] text-[11px] font-mono text-sky-300 flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            <Radar className={`w-3.5 h-3.5 ${scouting ? "animate-spin" : ""}`} />{" "}
            {scouting ? "Scanning GitHub..." : "Run 90-Day Scout"}
          </button>
          <button
            type="button"
            onClick={loadData}
            disabled={loading}
            className="px-2.5 py-1.5 bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-[11px] font-mono text-gray-200 flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* Virtual Office Coordinator Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
        {agents.map((ag) => (
          <div key={ag.id} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1 font-mono">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold text-gray-100 flex items-center gap-1.5">
                <Bot className="w-3.5 h-3.5 text-amber-300" /> {ag.role}
              </span>
              <span
                className={`text-[9px] uppercase px-1.5 py-0.5 border ${
                  ag.status === "alert"
                    ? "border-rose-500/40 text-rose-300"
                    : ag.status === "degraded"
                    ? "border-amber-500/40 text-amber-300"
                    : "border-emerald-500/30 text-emerald-300"
                }`}
              >
                {ag.status}
              </span>
            </div>
            <p className="text-[10px] text-gray-400 leading-relaxed">{ag.summary}</p>
          </div>
        ))}
      </div>

      {/* Sector Selector Tabs */}
      <div className="flex flex-wrap gap-1.5">
        {sectors.map((s) => {
          const active = s.sector === activeSector;
          return (
            <button
              key={s.sector}
              type="button"
              onClick={() => setActiveSector(s.sector)}
              className={`px-3 py-1.5 text-[11px] font-mono border cursor-pointer flex items-center gap-1.5 ${
                active
                  ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-200 font-bold"
                  : "bg-[#0b0b0f] border-[#22222e] text-gray-400 hover:text-gray-200"
              }`}
            >
              <span>{SECTOR_LABELS[s.sector]}</span>
              <span className="text-[10px] opacity-70">({s.enabledCount})</span>
            </button>
          );
        })}
      </div>

      {/* Active Sector Loop Nodes */}
      {currentSummary && (
        <div className="space-y-2.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-gray-400">
            <span>
              Active Loop Node:{" "}
              <strong className="text-emerald-300">
                {currentSummary.activeNode ? currentSummary.activeNode.name : "All Exhausted"}
              </strong>
            </span>
            <span>Sector Utilization: {currentSummary.utilizationPct}%</span>
          </div>

          <div className="space-y-1.5">
            {currentSummary.nodes.map((node) => {
              const pct = node.quotaLimit > 0 ? Math.min(100, Math.round((node.usedQuota / node.quotaLimit) * 100)) : 0;
              const isCurrent = currentSummary.activeNode?.id === node.id;
              const exhausted = node.usedQuota >= node.quotaLimit;
              return (
                <div
                  key={node.id}
                  className={`p-3 bg-[#0b0b0f] border text-xs font-mono space-y-2 ${
                    isCurrent ? "border-emerald-500/50" : "border-[#1d1d26]"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[10px] text-gray-500">#{node.loopOrder}</span>
                      <span className="text-gray-100 font-bold truncate">{node.name}</span>
                      <span className="text-[10px] px-1.5 py-0.5 bg-[#151520] border border-[#262634] text-sky-300 uppercase">
                        {node.renewalCycle}
                      </span>
                      {isCurrent && (
                        <span className="text-[9px] px-1.5 py-0.5 bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 uppercase">
                          Active
                        </span>
                      )}
                      {exhausted && (
                        <span className="text-[9px] px-1.5 py-0.5 bg-rose-500/15 border border-rose-500/40 text-rose-300 uppercase">
                          Exhausted
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      {node.sourceUrl && (
                        <a
                          href={node.sourceUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="text-gray-400 hover:text-sky-300"
                          title="Open provider site"
                        >
                          <Globe className="w-3.5 h-3.5" />
                        </a>
                      )}
                      <button
                        type="button"
                        onClick={() => handleResetNode(node.id)}
                        className="p-1 text-gray-400 hover:text-amber-300 cursor-pointer"
                        title="Reset cycle quota"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteNode(node.id)}
                        className="p-1 text-gray-500 hover:text-rose-400 cursor-pointer"
                        title="Remove node"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="w-full h-1.5 bg-[#191922] overflow-hidden">
                    <div
                      className={`h-full ${
                        exhausted ? "bg-rose-500" : pct >= 80 ? "bg-amber-400" : "bg-emerald-500"
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <div className="flex flex-wrap items-center justify-between text-[10px] text-gray-500">
                    <span>
                      {node.usedQuota.toLocaleString()} / {node.quotaLimit.toLocaleString()} {node.quotaUnit} ({pct}%)
                    </span>
                    <span>Next reset: {new Date(node.nextResetAt).toLocaleDateString()}</span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Add new sector loop node */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <input
              type="text"
              placeholder={`Add free ${SECTOR_LABELS[activeSector]} provider`}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="flex-1 min-w-[180px] bg-[#0b0b0f] border border-[#262634] px-2.5 py-1.5 text-xs font-mono text-white"
            />
            <select
              value={newCycle}
              onChange={(e) => setNewCycle(e.target.value as RenewalCycle)}
              className="bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs font-mono text-gray-200"
            >
              <option value="daily">daily</option>
              <option value="weekly">weekly</option>
              <option value="monthly">monthly</option>
            </select>
            <input
              type="number"
              min={1}
              value={newLimit}
              onChange={(e) => setNewLimit(Math.max(1, Number(e.target.value) || 1000))}
              className="w-28 bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs font-mono text-white"
            />
            <select
              value={newUnit}
              onChange={(e) => setNewUnit(e.target.value as QuotaUnit)}
              className="bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs font-mono text-gray-200"
            >
              <option value="tokens">tokens</option>
              <option value="requests">requests</option>
              <option value="sms">sms</option>
              <option value="emails">emails</option>
              <option value="credits">credits</option>
            </select>
            <input
              type="text"
              placeholder="URL (optional)"
              value={newUrl}
              onChange={(e) => setNewUrl(e.target.value)}
              className="w-44 bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs font-mono text-white"
            />
            <button
              type="button"
              onClick={handleAddNode}
              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold flex items-center gap-1 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" /> Add
            </button>
          </div>
        </div>
      )}

      {/* Online 90-Day Scout Discoveries */}
      {scoutItems.length > 0 && (
        <div className="space-y-2 pt-2 border-t border-[#1d1d26]">
          <div className="flex items-center justify-between text-[10px] font-mono text-gray-400">
            <span className="uppercase font-bold text-sky-300">
              Latest 90-Day GitHub Scout Results
            </span>
            {scoutLastRun && <span>Scanned {new Date(scoutLastRun).toLocaleString()}</span>}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5 max-h-48 overflow-y-auto pr-1">
            {scoutItems.map((it) => (
              <a
                key={it.url}
                href={it.url}
                target="_blank"
                rel="noreferrer"
                className="p-2 bg-[#0b0b0f] border border-[#1d1d26] hover:border-sky-500/40 text-[10px] font-mono flex flex-col gap-0.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sky-300 font-bold truncate">{it.name}</span>
                  <span className="text-amber-300 shrink-0">★ {it.stars.toLocaleString()}</span>
                </div>
                <span className="text-gray-400 truncate">{it.description}</span>
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
