import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";
import {
  CheckCircle2,
  Clock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
  AlertTriangle,
  X
} from "lucide-react";

type WindowFilter = "all" | "minute" | "day" | "week" | "month";
type ResourceFilter = "all" | "tokens" | "requests" | "other";
type SortMode = "reset" | "utilization" | "window";

export interface LedgerAccount {
  id: string;
  provider_id: string;
  account_label: string;
  credential_reference: string;
  account_type: string;
  status: string;
  priority: number;
  weight: number;
  timezone: string;
}

export interface LedgerBucket {
  id: string;
  provider_account_id: string;
  account_label?: string;
  provider_id?: string;
  resource_type: string;
  limit: number | null;
  used: number;
  reserved: number;
  remaining: number | null;
  window_type: "minute" | "hour" | "day" | "week" | "month" | "rolling" | "lifetime";
  rolling_window_sec?: number;
  weekly_reset_weekday_utc?: number;
  reset_at: string | null;
  expires_at: string | null;
  last_synced_at: string;
  confidence: "authoritative" | "estimated" | "unknown";
}

export interface LedgerEvent {
  id: string;
  request_id: string;
  provider_id: string;
  account_id: string;
  resource_id: string;
  operation: string;
  units_requested: number;
  units_consumed: number;
  status: string;
  confidence: string;
  timestamp: string;
}

export interface LedgerSnapshot {
  serverTime?: string;
  accounts: LedgerAccount[];
  buckets: LedgerBucket[];
  activeReservations: number;
  events: LedgerEvent[];
  summary: {
    totalAccounts: number;
    totalBuckets: number;
    unknownLimitBuckets: number;
    exhaustedBuckets: number;
  };
}

interface QuotaLedgerVisualizerProps {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
  initialData?: LedgerSnapshot | null;
}

const WINDOW_META: Record<
  "minute" | "day" | "week" | "month",
  { label: string; shortLabel: string; rank: number }
> = {
  minute: { label: "Per-Minute", shortLabel: "1m", rank: 1 },
  day: { label: "Daily", shortLabel: "24h", rank: 2 },
  week: { label: "Weekly", shortLabel: "7d", rank: 3 },
  month: { label: "Monthly", shortLabel: "30d", rank: 4 }
};

const WEEKDAYS_UTC = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

function formatCompact(value: number | null): string {
  if (value === null) return "Unknown";
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}K`;
  return value.toLocaleString();
}

function formatCountdown(resetAt: string | null, nowMs: number): { text: string; expired: boolean; remainingMs: number } {
  if (!resetAt) return { text: "No reset", expired: false, remainingMs: Number.POSITIVE_INFINITY };
  const target = Date.parse(resetAt);
  if (!Number.isFinite(target)) return { text: "Invalid", expired: false, remainingMs: Number.POSITIVE_INFINITY };
  const diff = target - nowMs;
  if (diff <= 0) return { text: "Resetting...", expired: true, remainingMs: 0 };

  const totalSec = Math.floor(diff / 1000);
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, "0");

  if (days > 0) return { text: `${days}d ${pad(hours)}:${pad(minutes)}:${pad(seconds)}`, expired: false, remainingMs: diff };
  if (hours > 0) return { text: `${pad(hours)}:${pad(minutes)}:${pad(seconds)}`, expired: false, remainingMs: diff };
  return { text: `${pad(minutes)}:${pad(seconds)}`, expired: false, remainingMs: diff };
}

function formatWindowName(b: LedgerBucket): string {
  if (b.window_type === "minute") return "Per-Minute";
  if (b.window_type === "hour") return "Hourly";
  if (b.window_type === "day") return "Daily · UTC";
  if (b.window_type === "week") {
    const dayIdx = typeof b.weekly_reset_weekday_utc === "number" ? b.weekly_reset_weekday_utc : 1;
    return `Weekly · ${WEEKDAYS_UTC[dayIdx] || "Mon"} UTC`;
  }
  if (b.window_type === "month") return "Monthly · UTC";
  if (b.window_type === "rolling") return `Rolling · ${Math.round((b.rolling_window_sec || 3600) / 60)}m`;
  return "Lifetime";
}

function getBucketStatus(b: LedgerBucket): {
  label: "Nominal" | "Warning" | "Critical" | "Exhausted" | "Unknown";
  textClass: string;
  barClass: string;
  usedPct: number;
  reservedPct: number;
} {
  if (b.limit === null || b.limit <= 0) {
    return {
      label: b.limit === 0 ? "Exhausted" : "Unknown",
      textClass: b.limit === 0 ? "text-rose-400" : "text-zinc-400",
      barClass: b.limit === 0 ? "bg-rose-500" : "bg-zinc-600",
      usedPct: 0,
      reservedPct: 0
    };
  }
  const usedPct = Math.min(100, (b.used / b.limit) * 100);
  const reservedPct = Math.min(100 - usedPct, (b.reserved / b.limit) * 100);
  const totalPct = usedPct + reservedPct;

  if (b.remaining === 0 || totalPct >= 100) {
    return { label: "Exhausted", textClass: "text-rose-400", barClass: "bg-rose-500", usedPct, reservedPct };
  }
  if (totalPct >= 90) {
    return { label: "Critical", textClass: "text-rose-300", barClass: "bg-rose-500", usedPct, reservedPct };
  }
  if (totalPct >= 75) {
    return { label: "Warning", textClass: "text-amber-300", barClass: "bg-amber-500", usedPct, reservedPct };
  }
  return { label: "Nominal", textClass: "text-emerald-400", barClass: "bg-emerald-500", usedPct, reservedPct };
}

function formatUtcTimestamp(iso: string | null): string {
  if (!iso) return "No scheduled reset";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function ChartTooltip({ active, payload }: any) {
  if (!active || !payload || payload.length === 0) return null;
  const row = payload[0]?.payload;
  if (!row) return null;
  return (
    <div className="bg-[#0b0b0f] border border-[#2a2a38] px-3 py-2 text-xs font-mono space-y-1 shadow-lg">
      <div className="text-zinc-100 font-semibold">{row.fullLabel}</div>
      <div className="text-[11px] text-zinc-400">
        {row.windowLabel} · {row.resourceLabel} · {row.confidence}
      </div>
      <div className="pt-1 space-y-0.5 tabular-nums text-[11px]">
        <div className="flex justify-between gap-4">
          <span className="text-emerald-400">Used</span>
          <span className="text-zinc-100">
            {row.used.toLocaleString()} ({row.usedPct.toFixed(1)}%)
          </span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-amber-300">Reserved</span>
          <span className="text-zinc-100">
            {row.reserved.toLocaleString()} ({row.reservedPct.toFixed(1)}%)
          </span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-zinc-400">Remaining</span>
          <span className="text-zinc-200">{row.remaining.toLocaleString()}</span>
        </div>
        <div className="flex justify-between gap-4 border-t border-[#23232c] pt-1 mt-1">
          <span className="text-zinc-400">Limit</span>
          <span className="text-zinc-100">{row.limit.toLocaleString()}</span>
        </div>
      </div>
    </div>
  );
}

export default function QuotaLedgerVisualizer({
  gwFetch,
  onBanner,
  initialData
}: QuotaLedgerVisualizerProps) {
  const [snapshot, setSnapshot] = useState<LedgerSnapshot | null>(initialData || null);
  const [loading, setLoading] = useState(!initialData);
  const [syncingGateway, setSyncingGateway] = useState(false);
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [clockOffsetMs, setClockOffsetMs] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [windowFilter, setWindowFilter] = useState<WindowFilter>("all");
  const [resourceFilter, setResourceFilter] = useState<ResourceFilter>("all");
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<SortMode>("reset");

  // Add bucket form state
  const [showAddForm, setShowAddForm] = useState(false);
  const [providerLabel, setProviderLabel] = useState("");
  const [providerId, setProviderId] = useState("openai");
  const [resourceType, setResourceType] = useState<"tokens" | "requests" | "sms_segments" | "emails" | "credits">("tokens");
  const [windowType, setWindowType] = useState<"minute" | "day" | "week" | "month">("day");
  const [limitInput, setLimitInput] = useState("");
  const [usedInput, setUsedInput] = useState("0");
  const [weekdayUtc, setWeekdayUtc] = useState(1);
  const [confidence, setConfidence] = useState<"authoritative" | "estimated" | "unknown">("estimated");
  const [submitting, setSubmitting] = useState(false);

  // Inline reconcile state
  const [reconcileId, setReconcileId] = useState<string | null>(null);
  const [reconcileUsed, setReconcileUsed] = useState("");
  const [reconcileLimit, setReconcileLimit] = useState("");

  const lastRolloverFetchRef = useRef<number>(0);

  const fetchLedger = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await gwFetch("/api/ecosystem-os/ledger");
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = await res.json();
        setSnapshot(data);
        setErrorMsg(null);
        if (data.serverTime) {
          const serverMs = Date.parse(data.serverTime);
          if (Number.isFinite(serverMs)) {
            setClockOffsetMs(serverMs - Date.now());
          }
        }
        setLastUpdatedAt(new Date().toLocaleTimeString([], { hour12: false }));
      } catch (err: any) {
        if (!silent) {
          setErrorMsg(err?.message || "Unable to load quota ledger.");
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [gwFetch]
  );

  // Sync external initialData when parent refreshes
  useEffect(() => {
    if (initialData) {
      setSnapshot(initialData);
      if (initialData.serverTime) {
        const serverMs = Date.parse(initialData.serverTime);
        if (Number.isFinite(serverMs)) setClockOffsetMs(serverMs - Date.now());
      }
      setLoading(false);
    }
  }, [initialData]);

  // Initial fetch
  useEffect(() => {
    fetchLedger(Boolean(initialData));
  }, [fetchLedger]);

  // Real-time 5-second server polling
  useEffect(() => {
    if (!liveEnabled) return;
    const id = window.setInterval(() => {
      fetchLedger(true);
    }, 5000);
    return () => window.clearInterval(id);
  }, [liveEnabled, fetchLedger]);

  // Real-time 1-second local countdown tick (drift-compensated against serverTime)
  useEffect(() => {
    const tick = window.setInterval(() => {
      setNowMs(Date.now() + clockOffsetMs);
    }, 1000);
    return () => window.clearInterval(tick);
  }, [clockOffsetMs]);

  // Trigger automated backend rollover as soon as any bucket countdown reaches 0
  useEffect(() => {
    if (!snapshot || !snapshot.buckets.length) return;
    const hasExpired = snapshot.buckets.some((b) => {
      if (!b.reset_at) return false;
      const t = Date.parse(b.reset_at);
      return Number.isFinite(t) && t <= nowMs;
    });
    if (hasExpired && Date.now() - lastRolloverFetchRef.current > 2500) {
      lastRolloverFetchRef.current = Date.now();
      fetchLedger(true);
    }
  }, [nowMs, snapshot, fetchLedger]);

  const handleSyncGateway = async () => {
    setSyncingGateway(true);
    try {
      const res = await gwFetch("/api/ecosystem-os/ledger/sync-gateway", { method: "POST" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setSnapshot(data);
      if (data.serverTime) {
        const sMs = Date.parse(data.serverTime);
        if (Number.isFinite(sMs)) setClockOffsetMs(sMs - Date.now());
      }
      setLastUpdatedAt(new Date().toLocaleTimeString([], { hour12: false }));
      onBanner?.(
        data.syncedAccounts > 0 ? "ok" : "err",
        data.syncedAccounts > 0
          ? `Synced ${data.syncedAccounts} connected accounts across ${data.syncedBuckets} quota buckets.`
          : "No connected gateway accounts found yet. Add a provider account first or create a bucket manually."
      );
    } catch {
      onBanner?.("err", "Failed to sync connected gateway accounts.");
    } finally {
      setSyncingGateway(false);
    }
  };

  const handleAddBucket = async (e: React.FormEvent) => {
    e.preventDefault();
    const label = providerLabel.trim() || `${providerId} primary`;
    const accountId = `custom-${providerId.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${label
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .slice(0, 24)}`;

    setSubmitting(true);
    try {
      const acctRes = await gwFetch("/api/ecosystem-os/ledger/accounts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: accountId,
          provider_id: providerId.trim().toLowerCase() || "custom",
          account_label: label,
          credential_reference: "vault:manual",
          account_type: "free_tier",
          status: "active",
          priority: 10,
          weight: 50,
          timezone: "UTC"
        })
      });
      if (!acctRes.ok) throw new Error("Failed to register account.");

      const trimmedLimit = limitInput.trim();
      const parsedLimit = trimmedLimit === "" ? null : Number(trimmedLimit);
      if (parsedLimit !== null && (!Number.isFinite(parsedLimit) || parsedLimit < 0)) {
        onBanner?.("err", "Limit must be a non-negative number or blank for unknown.");
        return;
      }

      const bRes = await gwFetch("/api/ecosystem-os/ledger/buckets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider_account_id: accountId,
          resource_type: resourceType,
          window_type: windowType,
          limit: parsedLimit,
          used: Math.max(0, Number(usedInput || 0)),
          weekly_reset_weekday_utc: windowType === "week" ? weekdayUtc : undefined,
          confidence: parsedLimit === null ? "unknown" : confidence
        })
      });
      if (!bRes.ok) throw new Error("Failed to create quota bucket.");
      const data = await bRes.json();
      setSnapshot(data);
      setShowAddForm(false);
      setProviderLabel("");
      setLimitInput("");
      setUsedInput("0");
      onBanner?.("ok", `Added ${WINDOW_META[windowType].label.toLowerCase()} ${resourceType} bucket for ${label}.`);
    } catch (err: any) {
      onBanner?.("err", err?.message || "Failed to create quota bucket.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleManualReset = async (bucketId: string) => {
    const res = await gwFetch(`/api/ecosystem-os/ledger/buckets/${bucketId}/reset`, { method: "POST" });
    if (res.ok) {
      const data = await res.json();
      setSnapshot(data);
      onBanner?.("ok", "Bucket rolled over to its next window cycle.");
    } else {
      onBanner?.("err", "Failed to reset quota bucket.");
    }
  };

  const handleDeleteBucket = async (bucketId: string) => {
    const res = await gwFetch(`/api/ecosystem-os/ledger/buckets/${bucketId}`, { method: "DELETE" });
    if (res.ok) {
      const data = await res.json();
      setSnapshot(data);
      onBanner?.("ok", "Quota bucket removed.");
    } else {
      onBanner?.("err", "Failed to delete quota bucket.");
    }
  };

  const handleReconcileSubmit = async (bucketId: string) => {
    const usedVal = Number(reconcileUsed);
    if (!Number.isFinite(usedVal) || usedVal < 0) {
      onBanner?.("err", "Enter a valid non-negative used value.");
      return;
    }
    const body: Record<string, any> = { authoritativeUsed: usedVal };
    if (reconcileLimit.trim() !== "") {
      const lim = Number(reconcileLimit);
      if (!Number.isFinite(lim) || lim < 0) {
        onBanner?.("err", "Enter a valid non-negative limit value.");
        return;
      }
      body.authoritativeLimit = lim;
    }
    const res = await gwFetch(`/api/ecosystem-os/ledger/buckets/${bucketId}/reconcile`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    if (res.ok) {
      const data = await res.json();
      setSnapshot(data);
      setReconcileId(null);
      onBanner?.("ok", "Bucket reconciled as authoritative.");
    } else {
      onBanner?.("err", "Failed to reconcile quota bucket.");
    }
  };

  const buckets = snapshot?.buckets || [];

  // Aggregate 4-window summary cards (per-minute, daily, weekly, monthly)
  const windowSummaries = useMemo(() => {
    const keys: Array<"minute" | "day" | "week" | "month"> = ["minute", "day", "week", "month"];
    return keys.map((win) => {
      const items = buckets.filter((b) => b.window_type === win);
      const tokenItems = items.filter((b) => b.resource_type === "tokens" && b.limit !== null);
      const reqItems = items.filter((b) => b.resource_type === "requests" && b.limit !== null);
      const known = items.filter((b) => b.limit !== null && b.limit > 0);

      const usedTotal = known.reduce((s, b) => s + b.used, 0);
      const reservedTotal = known.reduce((s, b) => s + b.reserved, 0);
      const limitTotal = known.reduce((s, b) => s + (b.limit || 0), 0);
      const unknownCount = items.filter((b) => b.limit === null).length;

      const avgPct =
        known.length > 0
          ? known.reduce((s, b) => s + Math.min(100, ((b.used + b.reserved) / (b.limit || 1)) * 100), 0) / known.length
          : 0;
      const usedPct =
        limitTotal > 0 ? Math.min(100, (usedTotal / limitTotal) * 100) : 0;
      const reservedPct =
        limitTotal > 0 ? Math.min(100 - usedPct, (reservedTotal / limitTotal) * 100) : 0;

      const soonest = items
        .map((b) => ({ resetAt: b.reset_at, ms: b.reset_at ? Date.parse(b.reset_at) : Number.POSITIVE_INFINITY }))
        .filter((x) => Number.isFinite(x.ms))
        .sort((a, b) => a.ms - b.ms)[0];

      return {
        window: win,
        label: WINDOW_META[win].label,
        count: items.length,
        tokenCap: tokenItems.length ? tokenItems.reduce((s, b) => s + (b.limit || 0), 0) : null,
        tokenUsed: tokenItems.reduce((s, b) => s + b.used, 0),
        reqCap: reqItems.length ? reqItems.reduce((s, b) => s + (b.limit || 0), 0) : null,
        reqUsed: reqItems.reduce((s, b) => s + b.used, 0),
        unknownCount,
        hasKnown: known.length > 0,
        usedPct,
        reservedPct,
        avgPct,
        soonestResetAt: soonest?.resetAt || null
      };
    });
  }, [buckets]);

  // Filtered and sorted buckets
  const filteredBuckets = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = buckets.filter((b) => {
      if (windowFilter !== "all" && b.window_type !== windowFilter) return false;
      if (resourceFilter === "tokens" && b.resource_type !== "tokens") return false;
      if (resourceFilter === "requests" && b.resource_type !== "requests") return false;
      if (resourceFilter === "other" && (b.resource_type === "tokens" || b.resource_type === "requests")) return false;
      if (q) {
        const hay = `${b.account_label || ""} ${b.provider_id || ""} ${b.provider_account_id} ${b.resource_type} ${b.window_type}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return list.sort((a, b) => {
      if (sortMode === "utilization") {
        const pctA = a.limit && a.limit > 0 ? (a.used + a.reserved) / a.limit : -1;
        const pctB = b.limit && b.limit > 0 ? (b.used + b.reserved) / b.limit : -1;
        return pctB - pctA;
      }
      if (sortMode === "window") {
        const rA = WINDOW_META[a.window_type as "minute" | "day" | "week" | "month"]?.rank ?? 9;
        const rB = WINDOW_META[b.window_type as "minute" | "day" | "week" | "month"]?.rank ?? 9;
        if (rA !== rB) return rA - rB;
      }
      const tA = a.reset_at ? Date.parse(a.reset_at) : Number.POSITIVE_INFINITY;
      const tB = b.reset_at ? Date.parse(b.reset_at) : Number.POSITIVE_INFINITY;
      return tA - tB;
    });
  }, [buckets, windowFilter, resourceFilter, search, sortMode]);

  // Recharts dataset (up to 12 known-limit buckets from current filter)
  const chartData = useMemo(() => {
    return filteredBuckets
      .filter((b) => b.limit !== null && b.limit > 0)
      .slice(0, 12)
      .map((b) => {
        const status = getBucketStatus(b);
        const remPct = Math.max(0, 100 - status.usedPct - status.reservedPct);
        const winShort = WINDOW_META[b.window_type as "minute" | "day" | "week" | "month"]?.shortLabel || b.window_type;
        const baseName = (b.account_label || b.provider_account_id).slice(0, 14);
        const unitShort = b.resource_type === "tokens" ? "tok" : b.resource_type === "requests" ? "req" : b.resource_type.slice(0, 4);
        return {
          name: `${baseName} · ${winShort} ${unitShort}`,
          fullLabel: b.account_label || b.provider_account_id,
          windowLabel: formatWindowName(b),
          resourceLabel: b.resource_type.replace(/_/g, " "),
          confidence: b.confidence,
          used: b.used,
          reserved: b.reserved,
          remaining: b.remaining ?? 0,
          limit: b.limit ?? 0,
          usedPct: Number(status.usedPct.toFixed(1)),
          reservedPct: Number(status.reservedPct.toFixed(1)),
          remainingPct: Number(remPct.toFixed(1))
        };
      });
  }, [filteredBuckets]);

  const recentEvents = snapshot?.events.slice(0, 12) || [];

  return (
    <div className="space-y-5 text-zinc-200">
      {/* Header Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#23232c]">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <h2 className="text-base font-semibold text-zinc-100 tracking-tight font-display">
              Quota Ledger
            </h2>
            <span className="text-xs text-zinc-400 font-mono tabular-nums">
              {snapshot?.summary.totalBuckets ?? 0} buckets · {snapshot?.activeReservations ?? 0} reserved
              {lastUpdatedAt ? ` · synced ${lastUpdatedAt}` : ""}
            </span>
          </div>
          <p className="text-xs text-zinc-400">
            Live per-minute, daily, weekly, and monthly limits with automated UTC reset rollovers. Unexposed provider limits remain marked Unknown.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setLiveEnabled((v) => !v)}
            className={`px-3 py-1.5 text-xs font-medium border flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              liveEnabled
                ? "bg-emerald-500/10 border-emerald-500/40 text-emerald-300"
                : "bg-[#111116] border-[#262634] text-zinc-300 hover:text-white"
            }`}
          >
            {liveEnabled ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {liveEnabled ? "Live (5s)" : "Paused"}
          </button>

          <button
            type="button"
            onClick={handleSyncGateway}
            disabled={syncingGateway}
            className="px-3 py-1.5 text-xs font-medium bg-[#111116] hover:bg-[#191922] border border-[#262634] text-zinc-200 flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncingGateway ? "animate-spin" : ""}`} />
            Sync Accounts
          </button>

          <button
            type="button"
            onClick={() => fetchLedger(false)}
            disabled={loading}
            className="px-3 py-1.5 text-xs font-medium bg-[#111116] hover:bg-[#191922] border border-[#262634] text-zinc-200 flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>

          <button
            type="button"
            onClick={() => setShowAddForm((v) => !v)}
            className="px-3 py-1.5 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {showAddForm ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
            {showAddForm ? "Close" : "Add Bucket"}
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="px-4 py-3 bg-rose-500/10 border border-rose-500/30 text-xs text-rose-200 flex items-center justify-between gap-3">
          <span className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            {errorMsg}
          </span>
          <button
            type="button"
            onClick={() => fetchLedger(false)}
            className="text-xs underline text-rose-100 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {/* Add Bucket Drawer */}
      {showAddForm && (
        <form
          onSubmit={handleAddBucket}
          className="p-4 bg-[#111116] border border-[#23232c] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs"
        >
          <div className="space-y-1">
            <label className="text-[11px] text-zinc-400 block">Provider ID</label>
            <input
              type="text"
              value={providerId}
              onChange={(e) => setProviderId(e.target.value)}
              placeholder="openrouter, groq, gemini"
              required
              className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] text-zinc-400 block">Account Label</label>
            <input
              type="text"
              value={providerLabel}
              onChange={(e) => setProviderLabel(e.target.value)}
              placeholder="Primary Free Key"
              className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] text-zinc-400 block">Window</label>
            <select
              value={windowType}
              onChange={(e) => setWindowType(e.target.value as any)}
              className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 focus:outline-none focus:border-emerald-500"
            >
              <option value="minute">Per-Minute</option>
              <option value="day">Daily (UTC midnight)</option>
              <option value="week">Weekly (configurable UTC day)</option>
              <option value="month">Monthly (1st of month UTC)</option>
            </select>
          </div>
          <div className="space-y-1">
            <label className="text-[11px] text-zinc-400 block">Resource Type</label>
            <select
              value={resourceType}
              onChange={(e) => setResourceType(e.target.value as any)}
              className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 focus:outline-none focus:border-emerald-500"
            >
              <option value="tokens">Tokens</option>
              <option value="requests">Requests</option>
              <option value="sms_segments">SMS Segments</option>
              <option value="emails">Emails</option>
              <option value="credits">Credits</option>
            </select>
          </div>
          <div className="space-y-1">
            <label className="text-[11px] text-zinc-400 block">Limit (leave blank for Unknown)</label>
            <input
              type="number"
              min="0"
              value={limitInput}
              onChange={(e) => setLimitInput(e.target.value)}
              placeholder="e.g. 100000"
              className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono tabular-nums focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[11px] text-zinc-400 block">Current Used</label>
            <input
              type="number"
              min="0"
              value={usedInput}
              onChange={(e) => setUsedInput(e.target.value)}
              className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono tabular-nums focus:outline-none focus:border-emerald-500"
            />
          </div>
          {windowType === "week" ? (
            <div className="space-y-1">
              <label className="text-[11px] text-zinc-400 block">Reset Weekday (UTC)</label>
              <select
                value={weekdayUtc}
                onChange={(e) => setWeekdayUtc(Number(e.target.value))}
                className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 focus:outline-none focus:border-emerald-500"
              >
                {WEEKDAYS_UTC.map((d, i) => (
                  <option key={d} value={i}>{d}</option>
                ))}
              </select>
            </div>
          ) : (
            <div className="space-y-1">
              <label className="text-[11px] text-zinc-400 block">Confidence</label>
              <select
                value={confidence}
                onChange={(e) => setConfidence(e.target.value as any)}
                className="w-full h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 focus:outline-none focus:border-emerald-500"
              >
                <option value="authoritative">Authoritative (provider-reported)</option>
                <option value="estimated">Estimated (local tracking)</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>
          )}
          <div className="flex items-end">
            <button
              type="submit"
              disabled={submitting}
              className="w-full h-9 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs cursor-pointer disabled:opacity-50"
            >
              {submitting ? "Saving..." : "Save Bucket"}
            </button>
          </div>
        </form>
      )}

      {/* 4-Column Window Overview Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {windowSummaries.map((w) => {
          const countdown = formatCountdown(w.soonestResetAt, nowMs);
          const isActive = windowFilter === w.window;
          const totalPct = w.usedPct + w.reservedPct;
          const barColor =
            totalPct >= 90 ? "bg-rose-500" : totalPct >= 75 ? "bg-amber-500" : "bg-emerald-500";

          return (
            <button
              key={w.window}
              type="button"
              onClick={() => setWindowFilter((prev) => (prev === w.window ? "all" : w.window))}
              className={`p-4 text-left bg-[#111116] border transition-colors space-y-3 cursor-pointer ${
                isActive ? "border-emerald-500/70" : "border-[#23232c] hover:border-[#343446]"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-zinc-100">{w.label}</span>
                <span className="text-[11px] font-mono tabular-nums text-zinc-400">
                  {w.count} {w.count === 1 ? "bucket" : "buckets"}
                </span>
              </div>

              <div className="space-y-1 font-mono tabular-nums">
                {w.tokenCap !== null ? (
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-xs text-zinc-400">Tokens</span>
                    <span className="text-sm font-semibold text-zinc-100">
                      {formatCompact(w.tokenUsed)} / {formatCompact(w.tokenCap)}
                    </span>
                  </div>
                ) : null}
                {w.reqCap !== null ? (
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-xs text-zinc-400">Requests</span>
                    <span className="text-sm font-semibold text-zinc-100">
                      {formatCompact(w.reqUsed)} / {formatCompact(w.reqCap)}
                    </span>
                  </div>
                ) : null}
                {w.tokenCap === null && w.reqCap === null && (
                  <div className="text-sm font-medium text-zinc-400">
                    {w.count === 0 ? "No buckets tracked" : `${w.unknownCount} unknown limit`}
                  </div>
                )}
              </div>

              <div className="h-1.5 w-full bg-[#1a1a24] overflow-hidden flex">
                {w.hasKnown && (
                  <>
                    <div
                      className={`h-full ${barColor} transition-all duration-300`}
                      style={{ width: `${w.usedPct}%` }}
                    />
                    <div
                      className="h-full bg-amber-400/70 transition-all duration-300"
                      style={{ width: `${w.reservedPct}%` }}
                    />
                  </>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                <span className="text-zinc-400 flex items-center gap-1">
                  <Clock className="w-3 h-3" />
                  Next reset
                </span>
                <span className={countdown.expired ? "text-amber-300" : "text-zinc-200"}>
                  {countdown.text}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Filters Row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-[#0b0b0f] border border-[#23232c] p-0.5">
            {(
              [
                ["all", "All"],
                ["minute", "Per-Minute"],
                ["day", "Daily"],
                ["week", "Weekly"],
                ["month", "Monthly"]
              ] as Array<[WindowFilter, string]>
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setWindowFilter(val)}
                className={`px-2.5 py-1 text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  windowFilter === val
                    ? "bg-[#1d1d29] text-zinc-100 font-medium"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex items-center bg-[#0b0b0f] border border-[#23232c] p-0.5">
            {(
              [
                ["all", "All Units"],
                ["tokens", "Tokens"],
                ["requests", "Requests"],
                ["other", "Other"]
              ] as Array<[ResourceFilter, string]>
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setResourceFilter(val)}
                className={`px-2.5 py-1 text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  resourceFilter === val
                    ? "bg-[#1d1d29] text-zinc-100 font-medium"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 w-full sm:w-auto">
          <div className="relative flex-1 sm:w-56">
            <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter account or provider"
              className="w-full h-8 pl-8 pr-2.5 bg-[#0b0b0f] border border-[#23232c] text-xs text-zinc-200 placeholder:text-zinc-500 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <select
            aria-label="Sort buckets"
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as SortMode)}
            className="h-8 px-2.5 bg-[#0b0b0f] border border-[#23232c] text-xs text-zinc-200 focus:outline-none focus:border-emerald-500"
          >
            <option value="reset">Soonest Reset</option>
            <option value="utilization">Highest Usage</option>
            <option value="window">Window Order</option>
          </select>
        </div>
      </div>

      {/* Utilization Chart (Recharts) */}
      {chartData.length > 0 && (
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-zinc-200">
              Bucket Utilization (%)
            </h3>
            <div className="flex items-center gap-4 text-[11px] text-zinc-400">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-emerald-500 inline-block" /> Used
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-amber-400 inline-block" /> Reserved
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-[#262634] inline-block" /> Remaining
              </span>
            </div>
          </div>
          <div className="w-full h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 8, right: 8, left: -12, bottom: 18 }}>
                <CartesianGrid strokeDasharray="2 3" stroke="#1e1e28" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: "#9ca3af", fontSize: 10 }}
                  axisLine={{ stroke: "#23232c" }}
                  tickLine={false}
                  interval={0}
                  angle={chartData.length > 5 ? -18 : 0}
                  textAnchor={chartData.length > 5 ? "end" : "middle"}
                  height={chartData.length > 5 ? 46 : 26}
                />
                <YAxis
                  domain={[0, 100]}
                  tickFormatter={(v) => `${v}%`}
                  tick={{ fill: "#9ca3af", fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<ChartTooltip />} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
                <Bar dataKey="usedPct" stackId="a" fill="#10b981" isAnimationActive={false} />
                <Bar dataKey="reservedPct" stackId="a" fill="#f59e0b" isAnimationActive={false} />
                <Bar dataKey="remainingPct" stackId="a" fill="#262634" isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Bucket Ledger Table */}
      <div className="bg-[#111116] border border-[#23232c] overflow-x-auto">
        {loading && !snapshot ? (
          <div className="p-6 space-y-2">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-10 bg-[#181822] animate-pulse" />
            ))}
          </div>
        ) : filteredBuckets.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <div className="text-sm font-medium text-zinc-200">
              {buckets.length === 0 ? "No quota buckets tracked yet" : "No buckets match your current filters"}
            </div>
            <p className="text-xs text-zinc-400 max-w-md mx-auto">
              {buckets.length === 0
                ? "Sync your connected gateway accounts to monitor per-minute requests alongside daily, weekly, and monthly token budgets with live UTC reset countdowns."
                : "Adjust the window filter, resource filter, or search text to view tracked quota buckets."}
            </p>
            {buckets.length === 0 && (
              <div className="flex items-center justify-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleSyncGateway}
                  disabled={syncingGateway}
                  className="px-4 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer"
                >
                  {syncingGateway ? "Syncing..." : "Sync Connected Accounts"}
                </button>
                <button
                  type="button"
                  onClick={() => setShowAddForm(true)}
                  className="px-4 py-2 text-xs font-medium bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-zinc-200 cursor-pointer"
                >
                  Add Bucket Manually
                </button>
              </div>
            )}
          </div>
        ) : (
          <table className="w-full text-left border-collapse min-w-[820px]">
            <thead>
              <tr className="border-b border-[#23232c] text-[11px] font-medium text-zinc-400">
                <th className="py-2.5 px-4">Account &amp; Provider</th>
                <th className="py-2.5 px-3">Window</th>
                <th className="py-2.5 px-3">Resource</th>
                <th className="py-2.5 px-3 w-52">Utilization</th>
                <th className="py-2.5 px-3 text-right">Used / Limit</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Reset Countdown</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1b24] text-xs">
              {filteredBuckets.map((b) => {
                const st = getBucketStatus(b);
                const cd = formatCountdown(b.reset_at, nowMs);
                const isReconciling = reconcileId === b.id;

                return (
                  <React.Fragment key={b.id}>
                    <tr className="hover:bg-[#15151d] transition-colors">
                      <td className="py-3 px-4">
                        <div className="font-medium text-zinc-100">{b.account_label || b.provider_account_id}</div>
                        <div className="text-[11px] text-zinc-500 font-mono">
                          {b.provider_id || "custom"} · {b.confidence}
                        </div>
                      </td>
                      <td className="py-3 px-3 text-zinc-300 whitespace-nowrap">{formatWindowName(b)}</td>
                      <td className="py-3 px-3 text-zinc-300 capitalize whitespace-nowrap">
                        {b.resource_type.replace(/_/g, " ")}
                      </td>
                      <td className="py-3 px-3">
                        <div className="space-y-1">
                          <div className="h-1.5 w-full bg-[#1e1e29] overflow-hidden flex">
                            {b.limit !== null && b.limit > 0 && (
                              <>
                                <div className={`h-full ${st.barClass}`} style={{ width: `${st.usedPct}%` }} />
                                <div className="h-full bg-amber-400/75" style={{ width: `${st.reservedPct}%` }} />
                              </>
                            )}
                          </div>
                          <div className="flex justify-between text-[11px] font-mono tabular-nums text-zinc-400">
                            <span>
                              {b.limit !== null && b.limit > 0
                                ? `${(st.usedPct + st.reservedPct).toFixed(1)}%`
                                : "Unknown"}
                            </span>
                            {b.reserved > 0 && <span className="text-amber-300">+{b.reserved.toLocaleString()} rsv</span>}
                          </div>
                        </div>
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <div className="text-zinc-100">
                          {b.used.toLocaleString()} / {b.limit === null ? "Unknown" : b.limit.toLocaleString()}
                        </div>
                        <div className="text-[11px] text-zinc-500">
                          Rem: {b.remaining === null ? "Unknown" : b.remaining.toLocaleString()}
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className={`text-xs font-medium flex items-center gap-1 ${st.textClass}`}>
                          {st.label === "Nominal" ? (
                            <CheckCircle2 className="w-3.5 h-3.5" />
                          ) : st.label === "Warning" || st.label === "Critical" || st.label === "Exhausted" ? (
                            <AlertTriangle className="w-3.5 h-3.5" />
                          ) : null}
                          {st.label}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums whitespace-nowrap">
                        <div className={cd.expired ? "text-amber-300" : "text-zinc-100"}>{cd.text}</div>
                        <div className="text-[10px] text-zinc-500">{formatUtcTimestamp(b.reset_at)}</div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              if (isReconciling) {
                                setReconcileId(null);
                              } else {
                                setReconcileId(b.id);
                                setReconcileUsed(String(b.used));
                                setReconcileLimit(b.limit === null ? "" : String(b.limit));
                              }
                            }}
                            className="px-2 py-1 text-[11px] bg-[#191924] hover:bg-[#232333] border border-[#2a2a38] text-zinc-200 cursor-pointer"
                          >
                            Sync
                          </button>
                          <button
                            type="button"
                            title="Roll over bucket now"
                            onClick={() => handleManualReset(b.id)}
                            className="p-1 bg-[#191924] hover:bg-[#232333] border border-[#2a2a38] text-zinc-300 cursor-pointer"
                          >
                            <RotateCcw className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Delete bucket"
                            onClick={() => handleDeleteBucket(b.id)}
                            className="p-1 bg-[#191924] hover:bg-rose-950/60 border border-[#2a2a38] text-zinc-400 hover:text-rose-300 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>

                    {isReconciling && (
                      <tr className="bg-[#0e0e14]">
                        <td colSpan={8} className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-3 text-xs">
                            <span className="text-zinc-300 font-medium">Reconcile upstream reading:</span>
                            <label className="flex items-center gap-1.5 text-zinc-400">
                              Used
                              <input
                                type="number"
                                min="0"
                                value={reconcileUsed}
                                onChange={(e) => setReconcileUsed(e.target.value)}
                                className="w-28 h-8 px-2 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono tabular-nums"
                              />
                            </label>
                            <label className="flex items-center gap-1.5 text-zinc-400">
                              Limit (blank keeps unknown)
                              <input
                                type="number"
                                min="0"
                                value={reconcileLimit}
                                onChange={(e) => setReconcileLimit(e.target.value)}
                                className="w-32 h-8 px-2 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono tabular-nums"
                              />
                            </label>
                            <button
                              type="button"
                              onClick={() => handleReconcileSubmit(b.id)}
                              className="h-8 px-3 bg-emerald-600 hover:bg-emerald-500 text-white font-medium cursor-pointer"
                            >
                              Apply Authoritative Sync
                            </button>
                            <button
                              type="button"
                              onClick={() => setReconcileId(null)}
                              className="h-8 px-3 border border-[#2a2a38] text-zinc-300 hover:text-white cursor-pointer"
                            >
                              Cancel
                            </button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Recent Ledger Activity Feed */}
      {recentEvents.length > 0 && (
        <div className="bg-[#111116] border border-[#23232c]">
          <div className="px-4 py-2.5 border-b border-[#23232c] flex items-center justify-between">
            <h3 className="text-xs font-semibold text-zinc-200">Recent Reservations &amp; Rollovers</h3>
            <span className="text-[11px] font-mono tabular-nums text-zinc-500">
              Latest {recentEvents.length} events
            </span>
          </div>
          <div className="divide-y divide-[#1b1b24] max-h-60 overflow-y-auto">
            {recentEvents.map((ev) => (
              <div
                key={ev.id}
                className="px-4 py-2 flex flex-wrap items-center justify-between gap-2 text-xs font-mono"
              >
                <div className="text-zinc-300">
                  <span className="text-zinc-100">{ev.operation.replace(/_/g, " ")}</span>
                  <span className="text-zinc-500"> · {ev.provider_id} · {ev.resource_id}</span>
                </div>
                <div className="flex items-center gap-4 tabular-nums text-[11px]">
                  <span className="text-zinc-400">
                    req {ev.units_requested.toLocaleString()} / used {ev.units_consumed.toLocaleString()}
                  </span>
                  <span
                    className={
                      ev.status === "reconciled"
                        ? "text-sky-300"
                        : ev.status === "committed"
                        ? "text-emerald-400"
                        : ev.status === "released"
                        ? "text-zinc-400"
                        : "text-amber-300"
                    }
                  >
                    {ev.status}
                  </span>
                  <span className="text-zinc-500">{ev.timestamp.replace("T", " ").slice(11, 19)} UTC</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
