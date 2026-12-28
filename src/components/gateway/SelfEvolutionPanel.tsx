import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  GitBranch,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  Sparkles,
  XCircle
} from "lucide-react";

interface Props {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onBanner?: (type: "ok" | "err", text: string) => void;
}

type SubTab = "proposals" | "admin-queue" | "skills" | "research";

export default function SelfEvolutionPanel({ gwFetch, onBanner }: Props) {
  const [subTab, setSubTab] = useState<SubTab>("proposals");
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  // Proposal form
  const [title, setTitle] = useState("");
  const [targetPath, setTargetPath] = useState("skills/free-router-helper.ts");
  const [rationale, setRationale] = useState("");
  const [code, setCode] = useState(
    `export function pickFreeTierWindow(used: number, limit: number | null): string {\n  if (limit === null) return "unknown";\n  if (used >= limit) return "rotate";\n  return used / limit >= 0.85 ? "warn" : "ok";\n}`
  );
  const [submitting, setSubmitting] = useState(false);

  // Super-admin action proposal form
  const [adminActionType, setAdminActionType] = useState("toggle_feature_flag");
  const [adminFlag, setAdminFlag] = useState("onlineFreeTierScout");
  const [adminFlagVal, setAdminFlagVal] = useState(true);
  const [adminConcurrency, setAdminConcurrency] = useState(8);
  const [adminBucketId, setAdminBucketId] = useState("");
  const [adminTaskTitle, setAdminTaskTitle] = useState("");

  // Pattern router helper
  const [routerPrompt, setRouterPrompt] = useState("");
  const [recommended, setRecommended] = useState<any>(null);

  const loadEvolution = async () => {
    setLoading(true);
    try {
      const res = await gwFetch("/api/ecosystem-os/evolution");
      if (res.ok) setData(await res.json());
    } catch {
      onBanner?.("err", "Failed to load Self-Evolution data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEvolution();
  }, []);

  const handleSubmitProposal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !targetPath.trim()) return;
    setSubmitting(true);
    try {
      const res = await gwFetch("/api/ecosystem-os/evolution/proposals", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: title.trim(),
          targetPath: targetPath.trim(),
          rationale: rationale.trim(),
          proposedCode: code
        })
      });
      const json = await res.json();
      if (res.ok) {
        setData(json);
        setTitle("");
        setRationale("");
        onBanner?.(
          json.proposal?.status?.startsWith("blocked") ? "err" : "ok",
          json.proposal?.status?.startsWith("blocked")
            ? `Proposal blocked: ${json.proposal.externalVerificationNote}`
            : "Proposal passed static safety checks and is ready for review."
        );
      } else {
        onBanner?.("err", json.error || "Failed to submit proposal.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleDecideProposal = async (id: string, approve: boolean) => {
    const res = await gwFetch(`/api/ecosystem-os/evolution/proposals/${id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve })
    });
    const json = await res.json();
    if (res.ok) {
      setData(json);
      onBanner?.("ok", approve ? "Evolution approved and promoted to Voyager skill library." : "Proposal rejected.");
    } else {
      onBanner?.("err", json.error || "Could not update proposal.");
    }
  };

  const handleRollback = async (id: string) => {
    const res = await gwFetch(`/api/ecosystem-os/evolution/proposals/${id}/rollback`, { method: "POST" });
    const json = await res.json();
    if (res.ok) {
      setData(json);
      onBanner?.("ok", "Rolled back skill cleanly to previous verified state.");
    } else {
      onBanner?.("err", json.error || "Rollback failed.");
    }
  };

  const handleProposeAdminAction = async () => {
    const params: Record<string, any> = {};
    if (adminActionType === "toggle_feature_flag") {
      params.flag = adminFlag;
      params.value = adminFlagVal;
    } else if (adminActionType === "set_workforce_concurrency") {
      params.maxConcurrency = adminConcurrency;
    } else if (adminActionType === "reset_quota_bucket") {
      params.bucketId = adminBucketId.trim();
    } else if (adminActionType === "enqueue_workforce_task") {
      params.title = adminTaskTitle.trim() || "Supervised ecosystem check";
      params.departmentId = "security";
    }

    const res = await gwFetch("/api/ecosystem-os/evolution/admin-actions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ actionType: adminActionType, params })
    });
    const json = await res.json();
    if (res.ok) {
      setData(json);
      onBanner?.(
        json.action?.status === "blocked_policy" ? "err" : "ok",
        json.action?.status === "blocked_policy"
          ? json.action.dryRunPreview
          : "Admin action queued with dry-run preview awaiting approval."
      );
    } else {
      onBanner?.("err", json.error || "Failed to queue admin action.");
    }
  };

  const handleDecideAdminAction = async (id: string, approve: boolean) => {
    const res = await gwFetch(`/api/ecosystem-os/evolution/admin-actions/${id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve })
    });
    const json = await res.json();
    if (res.ok) {
      setData(json);
      onBanner?.("ok", approve ? "Admin action approved, executed, and audit logged." : "Admin action rejected.");
    } else {
      onBanner?.("err", json.error || "Action execution failed.");
    }
  };

  const handleRecommend = async () => {
    if (!routerPrompt.trim()) return;
    const res = await gwFetch("/api/ecosystem-os/evolution/recommend", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task: routerPrompt.trim() })
    });
    if (res.ok) {
      const json = await res.json();
      setRecommended(json.pattern);
    }
  };

  const summary = data?.summary;

  return (
    <div className="space-y-5 text-zinc-200">
      {/* Header */}
      <div className="p-4 bg-[#111116] border border-[#23232c] flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h3 className="text-sm font-semibold text-zinc-100 flex items-center gap-2 font-display">
            <GitBranch className="w-4 h-4 text-emerald-400" />
            Governed Self-Evolution &amp; Super-Admin Control
          </h3>
          <p className="text-xs text-zinc-400 max-w-3xl">
            Based on <strong className="text-zinc-200">External Verification (arXiv:2310.01798)</strong> and{" "}
            <strong className="text-zinc-200">Voyager (arXiv:2305.16291)</strong>: every code proposal runs through
            redline path guards, static safety scans, diff review, and human approval with 1-click rollback.
            Core auth, secrets, and dependencies remain immutable.
          </p>
        </div>
        <button
          type="button"
          onClick={loadEvolution}
          disabled={loading}
          className="px-3 py-1.5 text-xs bg-[#191922] hover:bg-[#232330] border border-[#2a2a38] text-zinc-200 flex items-center gap-1.5 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {/* 4-metric strip */}
      {summary && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
          <div className="p-3.5 bg-[#111116] border border-[#23232c]">
            <div className="text-[11px] text-zinc-400">Pending Evolutions</div>
            <div className="text-lg font-semibold text-amber-300 mt-0.5">{summary.pendingProposals}</div>
            <div className="text-[11px] text-zinc-500">{summary.blockedProposals} blocked by guardrails</div>
          </div>
          <div className="p-3.5 bg-[#111116] border border-[#23232c]">
            <div className="text-[11px] text-zinc-400">Voyager Skills Promoted</div>
            <div className="text-lg font-semibold text-emerald-400 mt-0.5">{summary.promotedSkills}</div>
            <div className="text-[11px] text-zinc-500">Versioned &amp; rollback-ready</div>
          </div>
          <div className="p-3.5 bg-[#111116] border border-[#23232c]">
            <div className="text-[11px] text-zinc-400">Super-Admin Queue</div>
            <div className="text-lg font-semibold text-sky-300 mt-0.5">{summary.pendingAdminActions}</div>
            <div className="text-[11px] text-zinc-500">{summary.blockedAdminActions} denied by policy</div>
          </div>
          <div className="p-3.5 bg-[#111116] border border-[#23232c]">
            <div className="text-[11px] text-zinc-400">Agent Patterns Indexed</div>
            <div className="text-lg font-semibold text-zinc-100 mt-0.5">{summary.totalPatterns}</div>
            <div className="text-[11px] text-zinc-500">Free-first local routing</div>
          </div>
        </div>
      )}

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-1.5 border-b border-[#23232c] pb-2">
        {(
          [
            ["proposals", "Code Evolution", GitBranch],
            ["admin-queue", "Super-Admin Queue", Shield],
            ["skills", "Voyager Skills & Lessons", Sparkles],
            ["research", "Agent Research Patterns", BookOpen]
          ] as Array<[SubTab, string, any]>
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            onClick={() => setSubTab(id)}
            className={`px-3 py-1.5 text-xs border flex items-center gap-1.5 cursor-pointer ${
              subTab === id
                ? "bg-emerald-600/20 border-emerald-500/60 text-emerald-200 font-medium"
                : "bg-[#0b0b0f] border-[#22222e] text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Icon className="w-3.5 h-3.5" /> {label}
          </button>
        ))}
      </div>

      {/* CODE EVOLUTION TAB */}
      {subTab === "proposals" && (
        <div className="space-y-4">
          <form onSubmit={handleSubmitProposal} className="p-4 bg-[#111116] border border-[#23232c] space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="font-semibold text-zinc-100">Submit Isolated Skill Proposal</h4>
              <span className="text-[11px] text-zinc-400 flex items-center gap-1">
                <Lock className="w-3 h-3 text-amber-400" />
                Protected: src/core/security/, gatewayStore.ts, server.ts, package.json, .env*
              </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <input
                type="text"
                placeholder="Proposal title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                required
                className="h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
              />
              <input
                type="text"
                placeholder="skills/my-skill.ts"
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                required
                className="h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono"
              />
              <input
                type="text"
                placeholder="Rationale (optional)"
                value={rationale}
                onChange={(e) => setRationale(e.target.value)}
                className="h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
              />
            </div>
            <textarea
              value={code}
              onChange={(e) => setCode(e.target.value)}
              rows={5}
              className="w-full p-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono text-[11px]"
            />
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Plus className="w-3.5 h-3.5" />
              {submitting ? "Scanning..." : "Run Safety Gate & Propose"}
            </button>
          </form>

          <div className="space-y-2.5">
            {(data?.proposals || []).length === 0 ? (
              <div className="p-6 bg-[#111116] border border-[#23232c] text-xs text-zinc-400">
                No evolution proposals submitted yet. Try proposing a helper in <code>skills/</code> or test the redline guard with <code>src/core/security/auth.ts</code>.
              </div>
            ) : (
              (data?.proposals || []).map((p: any) => (
                <div key={p.id} className="p-4 bg-[#111116] border border-[#23232c] space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="text-zinc-100 font-semibold">
                        {p.title}{" "}
                        <span className="text-[11px] font-normal font-mono text-zinc-400">
                          · {p.targetPath} · {p.patternId} · sha256:{p.sha256}
                        </span>
                      </div>
                      <div className="text-[11px] text-zinc-400 mt-0.5">{p.externalVerificationNote}</div>
                    </div>
                    <span
                      className={`font-mono text-[11px] font-medium flex items-center gap-1 ${
                        p.status === "approved_applied"
                          ? "text-emerald-400"
                          : p.status.startsWith("blocked")
                          ? "text-rose-400"
                          : p.status === "pending_review"
                          ? "text-amber-300"
                          : "text-zinc-400"
                      }`}
                    >
                      {p.status === "approved_applied" ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : p.status.startsWith("blocked") ? (
                        <ShieldAlert className="w-3.5 h-3.5" />
                      ) : null}
                      {p.status.replace(/_/g, " ")} · risk {p.riskLevel}
                    </span>
                  </div>

                  {p.safetyFindings?.length > 0 && (
                    <div className="space-y-1">
                      {p.safetyFindings.map((f: any, idx: number) => (
                        <div
                          key={idx}
                          className={`text-[11px] flex items-center gap-1.5 ${
                            f.severity === "block" ? "text-rose-300" : "text-amber-300"
                          }`}
                        >
                          <AlertTriangle className="w-3 h-3 shrink-0" />
                          {f.rule}: {f.message}
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="bg-[#09090d] border border-[#1d1d26] p-2.5 font-mono text-[11px] max-h-40 overflow-y-auto">
                    <div className="text-zinc-500 pb-1 border-b border-[#1d1d26] mb-1">
                      Diff preview: +{p.additions} / -{p.deletions} lines
                    </div>
                    {(p.diff || []).map((d: any, i: number) => (
                      <div
                        key={i}
                        className={
                          d.type === "add"
                            ? "text-emerald-300"
                            : d.type === "remove"
                            ? "text-rose-300"
                            : "text-zinc-500"
                        }
                      >
                        {d.type === "add" ? "+ " : d.type === "remove" ? "- " : "  "}
                        {d.text}
                      </div>
                    ))}
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {p.status === "pending_review" && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleDecideProposal(p.id, true)}
                          className="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white text-xs cursor-pointer"
                        >
                          Approve &amp; Promote Skill
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDecideProposal(p.id, false)}
                          className="px-3 py-1 border border-[#2a2a38] text-zinc-300 hover:text-white text-xs cursor-pointer"
                        >
                          Reject
                        </button>
                      </>
                    )}
                    {p.status === "approved_applied" && (
                      <button
                        type="button"
                        onClick={() => handleRollback(p.id)}
                        className="px-3 py-1 bg-[#191924] hover:bg-rose-950/60 border border-[#2a2a38] text-zinc-200 hover:text-rose-200 text-xs flex items-center gap-1 cursor-pointer"
                      >
                        <RotateCcw className="w-3 h-3" /> Rollback
                      </button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* SUPER-ADMIN QUEUE TAB */}
      {subTab === "admin-queue" && (
        <div className="space-y-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3 text-xs">
            <h4 className="font-semibold text-zinc-100">Propose Governed Super-Admin Action</h4>
            <p className="text-[11px] text-zinc-400">
              Only allowlisted operations can be queued. Actions execute solely after explicit human approval and record an immutable audit trail entry. Destructive actions (disabling auth, reading secrets, running shell commands) are permanently denied.
            </p>
            <div className="flex flex-wrap gap-2 items-center">
              <select
                value={adminActionType}
                onChange={(e) => setAdminActionType(e.target.value)}
                className="h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
              >
                <option value="toggle_feature_flag">Toggle Feature Flag</option>
                <option value="set_workforce_concurrency">Set Workforce Concurrency</option>
                <option value="reset_quota_bucket">Reset Quota Bucket</option>
                <option value="enqueue_workforce_task">Enqueue Security Audit Task</option>
                <option value="pause_flag_for_audit">Pause Free-Tier Scout for Audit</option>
              </select>

              {adminActionType === "toggle_feature_flag" && (
                <>
                  <select
                    value={adminFlag}
                    onChange={(e) => setAdminFlag(e.target.value)}
                    className="h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
                  >
                    <option value="onlineFreeTierScout">onlineFreeTierScout</option>
                    <option value="smartRotationBalancer">smartRotationBalancer</option>
                    <option value="sectorQuotaLoops">sectorQuotaLoops</option>
                    <option value="commDepartments">commDepartments</option>
                    <option value="virtualWorkforce2000">virtualWorkforce2000</option>
                    <option value="whiteLabelMasking">whiteLabelMasking</option>
                    <option value="securityCommandCenter">securityCommandCenter</option>
                  </select>
                  <select
                    value={adminFlagVal ? "on" : "off"}
                    onChange={(e) => setAdminFlagVal(e.target.value === "on")}
                    className="h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
                  >
                    <option value="on">Turn ON</option>
                    <option value="off">Turn OFF</option>
                  </select>
                </>
              )}

              {adminActionType === "set_workforce_concurrency" && (
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={adminConcurrency}
                  onChange={(e) => setAdminConcurrency(Number(e.target.value))}
                  className="h-9 w-24 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono tabular-nums"
                />
              )}

              {adminActionType === "reset_quota_bucket" && (
                <input
                  type="text"
                  placeholder="Bucket ID (e.g. qb-...)"
                  value={adminBucketId}
                  onChange={(e) => setAdminBucketId(e.target.value)}
                  className="h-9 w-56 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100 font-mono"
                />
              )}

              {adminActionType === "enqueue_workforce_task" && (
                <input
                  type="text"
                  placeholder="Task title..."
                  value={adminTaskTitle}
                  onChange={(e) => setAdminTaskTitle(e.target.value)}
                  className="h-9 w-64 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
                />
              )}

              <button
                type="button"
                onClick={handleProposeAdminAction}
                className="h-9 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-medium cursor-pointer"
              >
                Queue Dry-Run Proposal
              </button>
            </div>
          </div>

          <div className="space-y-2">
            {(data?.adminActions || []).length === 0 ? (
              <div className="p-6 bg-[#111116] border border-[#23232c] text-xs text-zinc-400">
                No super-admin proposals queued yet.
              </div>
            ) : (
              (data?.adminActions || []).map((a: any) => (
                <div key={a.id} className="p-3.5 bg-[#111116] border border-[#23232c] flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="space-y-0.5">
                    <div className="text-zinc-100 font-medium">
                      {a.title}{" "}
                      <span className="text-[11px] font-mono text-zinc-500">
                        · {a.actionType} · risk {a.riskLevel}
                      </span>
                    </div>
                    <div className="text-[11px] text-zinc-400 font-mono">{a.dryRunPreview}</div>
                    {a.resultSummary && <div className="text-[11px] text-emerald-300">{a.resultSummary}</div>}
                  </div>
                  <div className="flex items-center gap-2">
                    {a.status === "awaiting_approval" ? (
                      <>
                        <button
                          type="button"
                          onClick={() => handleDecideAdminAction(a.id, true)}
                          className="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white text-xs cursor-pointer"
                        >
                          Approve &amp; Execute
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDecideAdminAction(a.id, false)}
                          className="px-3 py-1 border border-[#2a2a38] text-zinc-300 hover:text-white text-xs cursor-pointer"
                        >
                          Reject
                        </button>
                      </>
                    ) : (
                      <span
                        className={`text-[11px] font-mono flex items-center gap-1 ${
                          a.status === "executed"
                            ? "text-emerald-400"
                            : a.status === "blocked_policy"
                            ? "text-rose-400"
                            : "text-zinc-400"
                        }`}
                      >
                        {a.status === "executed" ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : a.status === "blocked_policy" ? (
                          <XCircle className="w-3.5 h-3.5" />
                        ) : null}
                        {a.status.replace(/_/g, " ")}
                      </span>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* VOYAGER SKILLS & LESSONS TAB */}
      {subTab === "skills" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2.5 text-xs">
            <h4 className="font-semibold text-zinc-100">Voyager Verified Skill Library</h4>
            {(data?.skills || []).length === 0 ? (
              <div className="text-zinc-400">No evolved skills promoted yet. Approve a code proposal to populate this library.</div>
            ) : (
              (data?.skills || []).map((s: any) => (
                <div key={s.slug} className="p-3 bg-[#0b0b0f] border border-[#1d1d26] space-y-1">
                  <div className="flex justify-between font-medium">
                    <span className="text-zinc-100">{s.title} v{s.version}</span>
                    <span className="text-zinc-500 font-mono">{s.sha256}</span>
                  </div>
                  <div className="text-[11px] text-zinc-400 font-mono">{s.targetPath} · {s.patternId}</div>
                </div>
              ))
            )}
          </div>
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2.5 text-xs">
            <h4 className="font-semibold text-zinc-100">Reflexion Lessons &amp; Context Anchor</h4>
            {(data?.lessons || []).map((l: any) => (
              <div key={l.id} className="p-2.5 bg-[#0b0b0f] border border-[#1d1d26] space-y-0.5">
                <div className="text-zinc-200">{l.lesson}</div>
                <div className="text-[10px] text-zinc-500 font-mono">
                  {l.pattern} · {l.source} · {l.verifiedByExternalCheck ? "externally verified" : "draft"}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* RESEARCH PATTERNS TAB */}
      {subTab === "research" && (
        <div className="space-y-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] flex flex-wrap gap-2 items-center text-xs">
            <input
              type="text"
              value={routerPrompt}
              onChange={(e) => setRouterPrompt(e.target.value)}
              placeholder="Describe a task to select the best free-first agent pattern..."
              className="flex-1 min-w-[240px] h-9 px-2.5 bg-[#0b0b0f] border border-[#262634] text-zinc-100"
            />
            <button
              type="button"
              onClick={handleRecommend}
              className="h-9 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-medium cursor-pointer"
            >
              Recommend Pattern
            </button>
            {recommended && (
              <div className="w-full pt-2 text-[11px] text-emerald-300 font-mono">
                Recommended: <strong>{recommended.name} ({recommended.year})</strong> — {recommended.roleInAlo}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            {(data?.patterns || []).map((p: any) => (
              <div key={p.id} className="p-3.5 bg-[#111116] border border-[#23232c] space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-zinc-100">{p.name}</span>
                  <span className="text-[11px] font-mono text-zinc-500">{p.year}</span>
                </div>
                <div className="text-[11px] text-zinc-300">{p.roleInAlo}</div>
                <div className="flex items-center justify-between text-[10px] text-zinc-500 pt-1">
                  <span>{p.costProfile.replace(/_/g, " ")}</span>
                  <a
                    href={p.url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-sky-300 hover:underline"
                  >
                    Source
                  </a>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
