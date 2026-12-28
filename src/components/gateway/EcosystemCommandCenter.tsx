import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Mail,
  MessageSquare,
  RefreshCw,
  Shield,
  Sliders,
  Users,
  Wallet,
  AlertTriangle,
  Plus,
  GitBranch
} from "lucide-react";
import QuotaLedgerVisualizer from "./QuotaLedgerVisualizer";
import SelfEvolutionPanel from "./SelfEvolutionPanel";

type TabId = "overview" | "ledger" | "evolution" | "comms" | "workforce" | "security" | "flags";

interface Props {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
}

export default function EcosystemCommandCenter({ gwFetch, onBanner }: Props) {
  const [tab, setTab] = useState<TabId>("overview");
  const [loading, setLoading] = useState(false);
  const [overview, setOverview] = useState<any>(null);
  const [ledger, setLedger] = useState<any>(null);
  const [comms, setComms] = useState<any>(null);
  const [workforce, setWorkforce] = useState<any>(null);
  const [security, setSecurity] = useState<any>(null);

  const [taskTitle, setTaskTitle] = useState("");
  const [taskDept, setTaskDept] = useState("discovery");
  const [taskRestricted, setTaskRestricted] = useState(false);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [ov, lg, cm, wf, sc] = await Promise.all([
        gwFetch("/api/ecosystem-os/overview"),
        gwFetch("/api/ecosystem-os/ledger"),
        gwFetch("/api/ecosystem-os/comms"),
        gwFetch("/api/ecosystem-os/workforce"),
        gwFetch("/api/ecosystem-os/security")
      ]);
      if (ov.ok) setOverview(await ov.json());
      if (lg.ok) setLedger(await lg.json());
      if (cm.ok) setComms(await cm.json());
      if (wf.ok) setWorkforce(await wf.json());
      if (sc.ok) setSecurity(await sc.json());
    } catch {
      onBanner?.("err", "Failed to load Ecosystem Command Center data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleToggleFlag = async (key: string, val: boolean) => {
    const res = await gwFetch("/api/ecosystem-os/flags", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ [key]: val })
    });
    if (res.ok) {
      const data = await res.json();
      setSecurity(data);
      setOverview((prev: any) => (prev ? { ...prev, flags: data.flags } : prev));
      onBanner?.("ok", `Feature flag "${key}" set to ${val ? "ON" : "OFF"}.`);
    }
  };

  const handleEnqueueTask = async () => {
    if (!taskTitle.trim()) return;
    const res = await gwFetch("/api/ecosystem-os/workforce/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: taskTitle.trim(),
        departmentId: taskDept,
        restricted: taskRestricted
      })
    });
    if (res.ok) {
      const data = await res.json();
      setWorkforce(data);
      setTaskTitle("");
      setTaskRestricted(false);
      onBanner?.("ok", `Assigned task to ${taskDept} department.`);
    }
  };

  const handleApproveTask = async (id: string, approve: boolean) => {
    const res = await gwFetch(`/api/ecosystem-os/workforce/tasks/${id}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve })
    });
    if (res.ok) {
      setWorkforce(await res.json());
      onBanner?.("ok", approve ? "Task approved and scheduled." : "Task rejected.");
    }
  };

  const tabs: Array<{ id: TabId; label: string; icon: any }> = [
    { id: "overview", label: "Overview", icon: Sliders },
    { id: "ledger", label: "Quota Ledger", icon: Wallet },
    { id: "evolution", label: "Self-Evolution", icon: GitBranch },
    { id: "comms", label: "SMS & Email", icon: MessageSquare },
    { id: "workforce", label: "2,000 AI Workforce", icon: Users },
    { id: "security", label: "Security Center", icon: Shield },
    { id: "flags", label: "Feature Flags", icon: Sliders }
  ];

  return (
    <div className="space-y-5 font-mono">
      <div className="p-5 bg-[#111116] border border-[#23232c] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold text-emerald-300 uppercase tracking-widest">
            ALO Autonomous Resource &amp; Intelligence OS
          </h2>
          <p className="text-[11px] text-gray-400 mt-1">
            Canonical API identity: <code className="text-sky-300">https://api.alolabs.net/v1</code> · Internal modules, providers, and credentials stay isolated inside this control plane.
          </p>
        </div>
        <button
          type="button"
          onClick={loadAll}
          disabled={loading}
          className="px-3 py-1.5 bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-xs text-gray-200 flex items-center gap-1.5 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {tabs.map((t) => {
          const Icon = t.icon;
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`px-3 py-1.5 text-xs border flex items-center gap-1.5 cursor-pointer ${
                active
                  ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-200 font-bold"
                  : "bg-[#0b0b0f] border-[#22222e] text-gray-400 hover:text-gray-200"
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {t.label}
            </button>
          );
        })}
      </div>

      {tab === "overview" && overview && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-1">
            <div className="text-[10px] text-gray-400 uppercase">Resource Catalog</div>
            <div className="text-xl font-bold text-white">{overview.security?.catalogStats?.total || 0}</div>
            <div className="text-[10px] text-gray-500">
              {overview.security?.catalogStats?.approved || 0} approved · {overview.security?.catalogStats?.needsReview || 0} awaiting review
            </div>
          </div>
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-1">
            <div className="text-[10px] text-gray-400 uppercase">AI Workforce</div>
            <div className="text-xl font-bold text-amber-300">{overview.workforce?.totalEmployees?.toLocaleString() || 0}</div>
            <div className="text-[10px] text-gray-500">
              {overview.workforce?.departmentCount || 0} depts · max {overview.workforce?.maxConcurrency || 8} concurrent
            </div>
          </div>
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-1">
            <div className="text-[10px] text-gray-400 uppercase">Security Posture</div>
            <div className="text-xl font-bold text-emerald-300">{overview.security?.score || 0}%</div>
            <div className="text-[10px] text-gray-500">Vault isolated · White-label ready</div>
          </div>
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-1">
            <div className="text-[10px] text-gray-400 uppercase">Comms Adapters</div>
            <div className="text-xl font-bold text-sky-300">
              {(overview.comms?.smsReady || 0) + (overview.comms?.emailReady || 0)}/
              {(overview.comms?.smsProviders || 0) + (overview.comms?.emailProviders || 0)}
            </div>
            <div className="text-[10px] text-gray-500">
              SMS {overview.comms?.smsReady}/{overview.comms?.smsProviders} · Email {overview.comms?.emailReady}/{overview.comms?.emailProviders}
            </div>
          </div>
        </div>
      )}

      {tab === "ledger" && (
        <QuotaLedgerVisualizer
          gwFetch={gwFetch}
          onBanner={onBanner}
          initialData={ledger}
        />
      )}

      {tab === "evolution" && (
        <SelfEvolutionPanel gwFetch={gwFetch} onBanner={onBanner} />
      )}

      {tab === "comms" && comms && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2.5">
            <h3 className="text-xs font-bold text-sky-300 uppercase flex items-center gap-1.5">
              <MessageSquare className="w-4 h-4" /> SMS Department ({comms.sms.optOutCount} opt-outs)
            </h3>
            {comms.sms.providers.map((p: any) => (
              <div key={p.id} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] text-xs space-y-1">
                <div className="flex justify-between">
                  <span className="text-white font-bold">{p.name}</span>
                  <span className={p.status === "ready" ? "text-emerald-400" : "text-amber-300"}>{p.status}</span>
                </div>
                <div className="text-[10px] text-gray-400">{p.notes}</div>
              </div>
            ))}
          </div>
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2.5">
            <h3 className="text-xs font-bold text-emerald-300 uppercase flex items-center gap-1.5">
              <Mail className="w-4 h-4" /> Email Department ({comms.email.suppressionCount} suppressed · {comms.email.bounceCount} bounces)
            </h3>
            {comms.email.providers.map((p: any) => (
              <div key={p.id} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] text-xs space-y-1">
                <div className="flex justify-between">
                  <span className="text-white font-bold">{p.name}</span>
                  <span className={p.status === "ready" ? "text-emerald-400" : "text-amber-300"}>{p.status}</span>
                </div>
                <div className="text-[10px] text-gray-400">DMARC/SPF: {p.spfDkimDmarc} · {p.notes}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "workforce" && workforce && (
        <div className="space-y-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-bold text-amber-300 uppercase">
                {workforce.totalEmployees.toLocaleString()} AI Employees · {workforce.departmentCount} Departments (Max Concurrency: {workforce.maxConcurrency})
              </h3>
              <span className="text-[10px] text-gray-400">
                Running: {workforce.scheduler.running} · Queued: {workforce.scheduler.queued} · Pending Approvals: {workforce.scheduler.pendingApprovalsCount}
              </span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {workforce.departments.map((d: any) => (
                <div key={d.id} className="p-2.5 bg-[#0b0b0f] border border-[#1d1d26] text-[10px]">
                  <div className="text-gray-200 font-bold truncate">{d.name}</div>
                  <div className="text-gray-500">{d.headcount} agents · {d.modelPreference}</div>
                </div>
              ))}
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <input
                type="text"
                placeholder="Assign task to virtual office..."
                value={taskTitle}
                onChange={(e) => setTaskTitle(e.target.value)}
                className="flex-1 min-w-[200px] bg-[#0b0b0f] border border-[#262634] px-2.5 py-1.5 text-xs text-white"
              />
              <select
                value={taskDept}
                onChange={(e) => setTaskDept(e.target.value)}
                className="bg-[#0b0b0f] border border-[#262634] px-2 py-1.5 text-xs text-gray-200"
              >
                {workforce.departments.map((d: any) => (
                  <option key={d.id} value={d.id}>{d.name}</option>
                ))}
              </select>
              <label className="text-[11px] text-gray-300 flex items-center gap-1.5 px-2">
                <input
                  type="checkbox"
                  checked={taskRestricted}
                  onChange={(e) => setTaskRestricted(e.target.checked)}
                />
                Require Approval
              </label>
              <button
                type="button"
                onClick={handleEnqueueTask}
                className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold flex items-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> Assign
              </button>
            </div>
          </div>

          {workforce.pendingApprovals.length > 0 && (
            <div className="p-4 bg-[#111116] border border-amber-500/30 space-y-2">
              <h4 className="text-xs font-bold text-amber-300 uppercase">Approval Center</h4>
              {workforce.pendingApprovals.map((t: any) => (
                <div key={t.id} className="p-2.5 bg-[#0b0b0f] border border-[#1d1d26] flex items-center justify-between gap-2 text-xs">
                  <span className="text-gray-200">{t.title} ({t.departmentId})</span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => handleApproveTask(t.id, true)}
                      className="px-2 py-1 bg-emerald-600 text-white text-[10px] cursor-pointer"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => handleApproveTask(t.id, false)}
                      className="px-2 py-1 bg-rose-600 text-white text-[10px] cursor-pointer"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2">
            <h4 className="text-xs font-bold text-sky-300 uppercase">Model Independence Roadmap (Phases A–F)</h4>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
              {workforce.independenceRoadmap.map((p: any) => (
                <div key={p.phase} className="p-2.5 bg-[#0b0b0f] border border-[#1d1d26] text-[10px] space-y-1">
                  <div className="flex justify-between font-bold">
                    <span className="text-gray-100">Phase {p.phase}: {p.title}</span>
                    <span className={p.status === "completed" ? "text-emerald-400" : p.status === "in_progress" ? "text-amber-300" : "text-gray-500"}>
                      {p.status}
                    </span>
                  </div>
                  <div className="text-gray-400">{p.description}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "security" && security && (
        <div className="p-5 bg-[#111116] border border-[#23232c] space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold text-emerald-300 uppercase">
              Security Command Center (Upwind-Inspired Reference)
            </h3>
            <span className="text-sm font-bold text-white">Posture Score: {security.score}%</span>
          </div>
          <div className="space-y-2">
            {security.checks.map((c: any) => (
              <div key={c.id} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] flex items-start justify-between gap-3 text-xs">
                <div className="space-y-0.5">
                  <div className="text-gray-100 font-bold flex items-center gap-1.5">
                    {c.status === "pass" ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    )}
                    {c.label} <span className="text-[10px] text-gray-500">[{c.domain}]</span>
                  </div>
                  <div className="text-[11px] text-gray-400">{c.detail}</div>
                </div>
                <span className={`text-[10px] uppercase font-bold ${c.status === "pass" ? "text-emerald-400" : c.status === "warn" ? "text-amber-300" : "text-rose-400"}`}>
                  {c.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "flags" && security?.flags && (
        <div className="p-5 bg-[#111116] border border-[#23232c] space-y-3">
          <h3 className="text-xs font-bold text-sky-300 uppercase">Ecosystem OS Feature Flags</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {Object.entries(security.flags).map(([key, val]) => (
              <label key={key} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] flex items-center justify-between text-xs cursor-pointer">
                <span className="text-gray-200">{key}</span>
                <input
                  type="checkbox"
                  checked={Boolean(val)}
                  onChange={(e) => handleToggleFlag(key, e.target.checked)}
                />
              </label>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
