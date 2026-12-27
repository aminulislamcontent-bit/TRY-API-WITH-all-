import React, { useEffect, useState } from "react";
import {
  Bot,
  BookOpen,
  Building2,
  CheckCircle2,
  FolderGit2,
  KeyRound,
  Layers,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Wrench,
  XCircle
} from "lucide-react";

interface GatewayPlatformTabProps {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onFlash: (type: "ok" | "err", text: string) => void;
}

type PlatformSubTab =
  | "hierarchy"
  | "agents"
  | "tools"
  | "approvals"
  | "oauth"
  | "intelligence"
  | "code-workspaces"
  | "docs";

interface PlatformOverviewData {
  counts: Record<string, number>;
  organizations: Array<{ id: string; name: string; slug: string; plan: string; createdAt: string }>;
  workspaces: Array<{ id: string; organizationId: string; name: string; environment: string }>;
  projects: Array<{ id: string; workspaceId: string; name: string; defaultAlias: string }>;
  quotaBalances: Array<{ targetKeyId: string; grantedTokens: number; consumedTokens: number; adjustmentTokens: number; netTokens: number }>;
  quotaAdjustments: Array<{ id: string; targetKeyId: string; deltaTokens: number; kind: string; reason: string; createdAt: string }>;
  jobs: Array<{ id: string; type: string; status: string; summary: string; createdAt: string }>;
  approvals: Array<{ id: string; action: string; requestedBy: string; detail: string; status: string; decidedBy?: string; createdAt: string }>;
  tools: Array<{ id: string; name: string; kind: string; description: string; endpoint: string; requiresApproval: boolean; lastTestStatus?: string; lastTestDetail?: string }>;
  agents: Array<{ id: string; name: string; role: string; modelAlias: string; requiresApprovalForTools: boolean; status: string }>;
  runs: Array<{ id: string; agentId: string; goal: string; status: string; output?: string; createdAt: string }>;
  integrations: Array<{ id: string; name: string; repo: string; surface: string; status: string; boundary: string; license: string }>;
  codeWorkspaces: Array<{ id: string; name: string; status: string; createdAt: string }>;
}

interface OAuthCatalogEntry {
  id: string;
  name: string;
  category: string;
  authMethods: string[];
  freeTierSummary: string;
  officialDocsUrl: string;
  registrationUrl: string;
  oauthConfigured: boolean;
  deviceFlowSupported: boolean;
  complianceNote: string;
}

export default function GatewayPlatformTab({ gwFetch, onFlash }: GatewayPlatformTabProps) {
  const [subTab, setSubTab] = useState<PlatformSubTab>("hierarchy");
  const [loading, setLoading] = useState(true);
  const [platform, setPlatform] = useState<PlatformOverviewData | null>(null);
  const [oauthCatalog, setOauthCatalog] = useState<OAuthCatalogEntry[]>([]);

  // Hierarchy / Quota forms
  const [orgName, setOrgName] = useState("");
  const [wsName, setWsName] = useState("");
  const [projName, setProjName] = useState("");
  const [quotaKeyId, setQuotaKeyId] = useState("default-key");
  const [quotaDelta, setQuotaDelta] = useState("10000");
  const [quotaReason, setQuotaReason] = useState("Manual grant");

  // Agents / Runs forms
  const [agentName, setAgentName] = useState("");
  const [agentAlias, setAgentAlias] = useState("alo-coding");
  const [runAgentId, setRunAgentId] = useState("");
  const [runGoal, setRunGoal] = useState("");
  const [jobSummary, setJobSummary] = useState("");

  // Tools form
  const [toolName, setToolName] = useState("");
  const [toolEndpoint, setToolEndpoint] = useState("");
  const [toolKind, setToolKind] = useState<"http" | "mcp" | "builtin">("http");

  // Code workspace form
  const [cwsName, setCwsName] = useState("");
  const [selectedCwsId, setSelectedCwsId] = useState("");
  const [cwsFiles, setCwsFiles] = useState<Array<{ name: string; size: number }>>([]);
  const [cwsFilePath, setCwsFilePath] = useState("README.md");
  const [cwsFileContent, setCwsFileContent] = useState("# Workspace Notes\n");

  // Decisions / Thinking forms
  const [aiPrompt, setAiPrompt] = useState("");
  const [classifyResult, setClassifyResult] = useState<Record<string, unknown> | null>(null);
  const [thinkingResult, setThinkingResult] = useState<{ source: string; analysis: string } | null>(null);
  const [aiBusy, setAiBusy] = useState(false);

  // Built-in docs
  const [docId, setDocId] = useState("gateway-api");
  const [docContent, setDocContent] = useState<{ title: string; summary: string; content: string } | null>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [pRes, oRes] = await Promise.all([
        gwFetch("/api/gateway/platform/overview"),
        gwFetch("/api/gateway/oauth/catalog")
      ]);
      const pData = await pRes.json();
      const oData = await oRes.json();
      if (pData?.platform) {
        setPlatform(pData.platform);
        if (!runAgentId && pData.platform.agents?.length) {
          setRunAgentId(pData.platform.agents[0].id);
        }
        if (!selectedCwsId && pData.platform.codeWorkspaces?.length) {
          setSelectedCwsId(pData.platform.codeWorkspaces[0].id);
        }
      }
      if (Array.isArray(oData?.catalog)) setOauthCatalog(oData.catalog);
    } catch {
      onFlash("err", "Failed to load platform control plane.");
    } finally {
      setLoading(false);
    }
  };

  const loadDoc = async (id: string) => {
    setDocId(id);
    try {
      const res = await gwFetch(`/api/gateway/docs/${id}`);
      const data = await res.json();
      if (data?.success) setDocContent({ title: data.title, summary: data.summary, content: data.content });
    } catch {
      onFlash("err", "Could not load document.");
    }
  };

  const loadCwsFiles = async (id: string) => {
    if (!id) return;
    setSelectedCwsId(id);
    try {
      const res = await gwFetch(`/api/gateway/code-agent/workspaces/${id}/files`);
      const data = await res.json();
      if (data?.success) setCwsFiles(data.files || []);
    } catch {
      setCwsFiles([]);
    }
  };

  useEffect(() => {
    loadAll();
    loadDoc("gateway-api");
  }, []);

  const postPlatform = async (url: string, body: Record<string, unknown>, okMsg: string) => {
    try {
      const res = await gwFetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      const data = await res.json();
      if (!res.ok || data?.success === false) {
        onFlash("err", data?.error || "Request failed.");
        return null;
      }
      if (data?.platform) setPlatform(data.platform);
      onFlash("ok", okMsg);
      return data;
    } catch {
      onFlash("err", "Network error.");
      return null;
    }
  };

  const pendingApprovals = platform?.approvals.filter((a) => a.status === "pending").length ?? 0;

  return (
    <div className="space-y-4">
      {/* Header Summary Strip */}
      <div className="p-4 bg-[#111116] border border-[#23232c] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold uppercase tracking-widest font-mono text-indigo-300 flex items-center gap-2">
            <Layers className="w-4 h-4" /> Platform Control Plane &amp; AgentOS
          </h2>
          <p className="text-[11px] text-gray-400 mt-1">
            Organizations, quota ledger, approval-gated agent runs, tool probes, OAuth catalog, isolated code workspaces, and built-in docs.
          </p>
        </div>
        <button
          type="button"
          onClick={loadAll}
          className="px-3 py-1.5 bg-[#0b0b0e] border border-[#2a2a38] hover:border-indigo-500/50 text-xs font-mono text-gray-200 flex items-center gap-1.5 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {/* Sub-navigation */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-1 p-1.5 bg-[#0f0f14] border border-[#1f1f28]">
        {[
          { id: "hierarchy", label: "Orgs & Quota", icon: Building2 },
          { id: "agents", label: "Agents & Runs", icon: Bot },
          { id: "tools", label: "Tools", icon: Wrench },
          { id: "approvals", label: `Approvals${pendingApprovals ? ` (${pendingApprovals})` : ""}`, icon: ShieldCheck },
          { id: "oauth", label: "Auth Catalog", icon: KeyRound },
          { id: "intelligence", label: "Router & Think", icon: Sparkles },
          { id: "code-workspaces", label: "Code Workspaces", icon: FolderGit2 },
          { id: "docs", label: "Docs", icon: BookOpen }
        ].map((item) => {
          const Icon = item.icon;
          const active = subTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setSubTab(item.id as PlatformSubTab)}
              className={`px-2 py-2 text-[11px] font-mono flex items-center justify-center gap-1.5 border cursor-pointer ${
                active
                  ? "bg-indigo-500/15 border-indigo-500/40 text-indigo-200"
                  : "bg-[#0b0b0e] border-transparent text-gray-400 hover:text-gray-200"
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </div>

      {/* 1. HIERARCHY & QUOTA */}
      {subTab === "hierarchy" && platform && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-4">
            <div className="text-[11px] font-mono uppercase text-gray-400">Organizations, Workspaces &amp; Projects</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <div className="flex gap-1">
                <input
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="New org..."
                  className="flex-1 min-w-0 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={async () => {
                    if (!orgName.trim()) return;
                    const ok = await postPlatform("/api/gateway/platform/organizations", { name: orgName }, "Organization created.");
                    if (ok) setOrgName("");
                  }}
                  className="px-2.5 py-1.5 bg-indigo-600 text-xs font-mono text-white cursor-pointer"
                >
                  +
                </button>
              </div>
              <div className="flex gap-1">
                <input
                  value={wsName}
                  onChange={(e) => setWsName(e.target.value)}
                  placeholder="New workspace..."
                  className="flex-1 min-w-0 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={async () => {
                    if (!wsName.trim()) return;
                    const ok = await postPlatform("/api/gateway/platform/workspaces", { name: wsName }, "Workspace created.");
                    if (ok) setWsName("");
                  }}
                  className="px-2.5 py-1.5 bg-indigo-600 text-xs font-mono text-white cursor-pointer"
                >
                  +
                </button>
              </div>
              <div className="flex gap-1">
                <input
                  value={projName}
                  onChange={(e) => setProjName(e.target.value)}
                  placeholder="New project..."
                  className="flex-1 min-w-0 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={async () => {
                    if (!projName.trim()) return;
                    const ok = await postPlatform("/api/gateway/platform/projects", { name: projName }, "Project created.");
                    if (ok) setProjName("");
                  }}
                  className="px-2.5 py-1.5 bg-indigo-600 text-xs font-mono text-white cursor-pointer"
                >
                  +
                </button>
              </div>
            </div>
            <div className="space-y-2 text-xs font-mono">
              {platform.organizations.map((o) => (
                <div key={o.id} className="p-2.5 bg-[#09090d] border border-[#1d1d26] flex items-center justify-between">
                  <span className="text-white">{o.name}</span>
                  <span className="text-[10px] text-gray-500">{o.slug} • {o.plan}</span>
                </div>
              ))}
              {platform.workspaces.map((w) => (
                <div key={w.id} className="p-2 bg-[#09090d] border border-[#1a1a22] flex items-center justify-between text-gray-300">
                  <span>Workspace: {w.name}</span>
                  <span className="text-[10px] text-emerald-400">{w.environment}</span>
                </div>
              ))}
              {platform.projects.map((p) => (
                <div key={p.id} className="p-2 bg-[#09090d] border border-[#1a1a22] flex items-center justify-between text-gray-400">
                  <span>Project: {p.name}</span>
                  <span className="text-[10px] text-indigo-300">{p.defaultAlias}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-4">
            <div className="text-[11px] font-mono uppercase text-gray-400">Quota Ledger Adjustment &amp; Jobs</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                value={quotaKeyId}
                onChange={(e) => setQuotaKeyId(e.target.value)}
                placeholder="Key / target ID"
                className="bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
              <input
                value={quotaDelta}
                onChange={(e) => setQuotaDelta(e.target.value)}
                placeholder="Delta tokens"
                className="bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
              <input
                value={quotaReason}
                onChange={(e) => setQuotaReason(e.target.value)}
                placeholder="Reason"
                className="bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() =>
                  postPlatform(
                    "/api/gateway/platform/quota/adjust",
                    { targetKeyId: quotaKeyId, deltaTokens: Number(quotaDelta), kind: "grant", reason: quotaReason },
                    "Quota grant recorded."
                  )
                }
                className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono cursor-pointer"
              >
                Grant Tokens
              </button>
              <button
                type="button"
                onClick={() =>
                  postPlatform(
                    "/api/gateway/platform/quota/adjust",
                    { targetKeyId: quotaKeyId, deltaTokens: Number(quotaDelta), kind: "adjustment", reason: quotaReason },
                    "Quota adjustment recorded."
                  )
                }
                className="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white text-xs font-mono cursor-pointer"
              >
                Record Adjustment
              </button>
            </div>
            <div className="space-y-1.5 text-xs font-mono max-h-40 overflow-y-auto">
              {platform.quotaBalances.length === 0 ? (
                <div className="text-gray-500">No quota adjustments recorded yet.</div>
              ) : (
                platform.quotaBalances.map((b) => (
                  <div key={b.targetKeyId} className="p-2 bg-[#09090d] border border-[#1d1d26] flex justify-between">
                    <span className="text-gray-200">{b.targetKeyId}</span>
                    <span className="text-emerald-300">Net: {b.netTokens.toLocaleString()} tokens</span>
                  </div>
                ))
              )}
            </div>
            <div className="pt-2 border-t border-[#1e1e28] flex gap-2">
              <input
                value={jobSummary}
                onChange={(e) => setJobSummary(e.target.value)}
                placeholder="Queue background maintenance job..."
                className="flex-1 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
              <button
                type="button"
                onClick={async () => {
                  if (!jobSummary.trim()) return;
                  const ok = await postPlatform("/api/gateway/platform/jobs", { type: "maintenance", summary: jobSummary }, "Job queued.");
                  if (ok) setJobSummary("");
                }}
                className="px-3 py-1.5 bg-indigo-600 text-white text-xs font-mono cursor-pointer"
              >
                Queue Job
              </button>
            </div>
            {platform.jobs.slice(0, 4).map((j) => (
              <div key={j.id} className="p-2 bg-[#09090d] border border-[#1d1d26] text-[11px] font-mono flex justify-between">
                <span className="text-gray-300 truncate">{j.summary}</span>
                <span className="text-indigo-300 ml-2">{j.status}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 2. AGENTS & RUNS */}
      {subTab === "agents" && platform && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
            <div className="text-[11px] font-mono uppercase text-gray-400">Managed Agents</div>
            <div className="flex gap-2">
              <input
                value={agentName}
                onChange={(e) => setAgentName(e.target.value)}
                placeholder="Agent name..."
                className="flex-1 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
              <input
                value={agentAlias}
                onChange={(e) => setAgentAlias(e.target.value)}
                placeholder="alo-coding"
                className="w-28 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white font-mono"
              />
              <button
                type="button"
                onClick={async () => {
                  if (!agentName.trim()) return;
                  const ok = await postPlatform(
                    "/api/gateway/platform/agents",
                    { name: agentName, modelAlias: agentAlias, requiresApprovalForTools: false },
                    "Agent registered."
                  );
                  if (ok) setAgentName("");
                }}
                className="px-3 py-1.5 bg-indigo-600 text-xs font-mono text-white cursor-pointer"
              >
                Add
              </button>
            </div>
            <div className="space-y-2">
              {platform.agents.map((a) => (
                <div key={a.id} className="p-3 bg-[#09090d] border border-[#1d1d26] text-xs font-mono">
                  <div className="flex justify-between">
                    <span className="text-white font-bold">{a.name}</span>
                    <span className="text-indigo-300">{a.modelAlias}</span>
                  </div>
                  <div className="text-[11px] text-gray-400 mt-1">{a.role}</div>
                  {a.requiresApprovalForTools && (
                    <div className="text-[10px] text-amber-300 mt-1">Approval gate enabled for tool calls</div>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
            <div className="text-[11px] font-mono uppercase text-gray-400">Execute Agent Run</div>
            <div className="flex flex-col sm:flex-row gap-2">
              <select
                value={runAgentId}
                onChange={(e) => setRunAgentId(e.target.value)}
                className="bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white font-mono"
              >
                {platform.agents.map((a) => (
                  <option key={a.id} value={a.id}>{a.name}</option>
                ))}
              </select>
              <input
                value={runGoal}
                onChange={(e) => setRunGoal(e.target.value)}
                placeholder="Describe run goal..."
                className="flex-1 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
              <button
                type="button"
                onClick={async () => {
                  if (!runGoal.trim()) return;
                  const ok = await postPlatform("/api/gateway/platform/runs", { agentId: runAgentId, goal: runGoal }, "Agent run submitted.");
                  if (ok) setRunGoal("");
                }}
                className="px-3 py-1.5 bg-emerald-600 text-xs font-mono text-white flex items-center gap-1 cursor-pointer"
              >
                <Play className="w-3 h-3" /> Run
              </button>
            </div>
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {platform.runs.length === 0 ? (
                <div className="text-xs text-gray-500 font-mono">No runs started yet.</div>
              ) : (
                platform.runs.map((r) => (
                  <div key={r.id} className="p-2.5 bg-[#09090d] border border-[#1d1d26] text-xs font-mono space-y-1">
                    <div className="flex justify-between items-center gap-2">
                      <span className="text-gray-200 truncate">{r.goal}</span>
                      <span className="text-[10px] text-amber-300 shrink-0">{r.status}</span>
                    </div>
                    {r.output && <div className="text-[11px] text-emerald-300">{r.output}</div>}
                    {(r.status === "running" || r.status === "awaiting_approval") && (
                      <button
                        type="button"
                        onClick={() => postPlatform(`/api/gateway/platform/runs/${r.id}/cancel`, {}, "Run cancelled.")}
                        className="text-[10px] text-rose-300 hover:underline cursor-pointer"
                      >
                        Cancel run
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* 3. TOOLS REGISTRY */}
      {subTab === "tools" && platform && (
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-4">
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              value={toolName}
              onChange={(e) => setToolName(e.target.value)}
              placeholder="Tool name (e.g. docs.search)"
              className="bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
            />
            <select
              value={toolKind}
              onChange={(e) => setToolKind(e.target.value as "http" | "mcp" | "builtin")}
              className="bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white font-mono"
            >
              <option value="http">HTTP</option>
              <option value="mcp">MCP</option>
              <option value="builtin">Built-in</option>
            </select>
            <input
              value={toolEndpoint}
              onChange={(e) => setToolEndpoint(e.target.value)}
              placeholder="https://example.com/health"
              className="flex-1 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white font-mono"
            />
            <button
              type="button"
              onClick={async () => {
                if (!toolName.trim()) return;
                const ok = await postPlatform(
                  "/api/gateway/platform/tools",
                  { name: toolName, kind: toolKind, endpoint: toolEndpoint },
                  "Tool registered."
                );
                if (ok) {
                  setToolName("");
                  setToolEndpoint("");
                }
              }}
              className="px-3 py-1.5 bg-indigo-600 text-xs font-mono text-white cursor-pointer"
            >
              Register Tool
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {platform.tools.map((t) => (
              <div key={t.id} className="p-3 bg-[#09090d] border border-[#1d1d26] text-xs font-mono flex flex-col justify-between gap-2">
                <div>
                  <div className="flex justify-between">
                    <span className="text-white font-bold">{t.name}</span>
                    <span className="text-[10px] text-indigo-300 uppercase">{t.kind}</span>
                  </div>
                  <div className="text-[11px] text-gray-400 mt-1">{t.description || t.endpoint || "No endpoint"}</div>
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-[#181820]">
                  <span className="text-[10px] text-gray-400">{t.lastTestDetail || "Not tested"}</span>
                  <button
                    type="button"
                    onClick={() => postPlatform(`/api/gateway/platform/tools/${t.id}/test`, {}, `Tested ${t.name}.`)}
                    className="px-2 py-1 bg-[#161622] hover:bg-[#1f1f30] text-[10px] text-indigo-200 border border-[#2a2a3a] cursor-pointer"
                  >
                    Test Probe
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 4. APPROVALS QUEUE */}
      {subTab === "approvals" && platform && (
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
          <div className="text-[11px] font-mono uppercase text-gray-400">Human-in-the-Loop Approvals</div>
          {platform.approvals.length === 0 ? (
            <div className="text-xs font-mono text-gray-500">
              No approval requests yet. Start a run with the Code Agent to see approval-gated execution in action.
            </div>
          ) : (
            platform.approvals.map((a) => (
              <div key={a.id} className="p-3 bg-[#09090d] border border-[#1d1d26] text-xs font-mono flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-white font-bold">{a.action} <span className="text-gray-400 font-normal">by {a.requestedBy}</span></div>
                  <div className="text-[11px] text-gray-400 mt-1">{a.detail}</div>
                </div>
                {a.status === "pending" ? (
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => postPlatform(`/api/gateway/platform/approvals/${a.id}/decide`, { decision: "approved" }, "Approval granted.")}
                      className="px-2.5 py-1 bg-emerald-600 text-white text-[11px] flex items-center gap-1 cursor-pointer"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => postPlatform(`/api/gateway/platform/approvals/${a.id}/decide`, { decision: "rejected" }, "Request rejected.")}
                      className="px-2.5 py-1 bg-rose-600 text-white text-[11px] flex items-center gap-1 cursor-pointer"
                    >
                      <XCircle className="w-3.5 h-3.5" /> Reject
                    </button>
                  </div>
                ) : (
                  <span className={`text-[11px] uppercase ${a.status === "approved" ? "text-emerald-300" : "text-rose-300"}`}>
                    {a.status}
                  </span>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* 5. OAUTH & AUTH CATALOG + INTEGRATIONS */}
      {subTab === "oauth" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {oauthCatalog.map((item) => (
              <div key={item.id} className="p-4 bg-[#111116] border border-[#23232c] text-xs space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-white font-bold">{item.name}</div>
                    <div className="text-[10px] font-mono text-gray-500">{item.category} • {item.authMethods.join(", ")}</div>
                  </div>
                  <span className={`text-[10px] font-mono ${item.oauthConfigured ? "text-emerald-300" : "text-gray-500"}`}>
                    {item.oauthConfigured ? "Configured" : "Not Configured"}
                  </span>
                </div>
                <p className="text-[11px] text-gray-300">{item.freeTierSummary}</p>
                <div className="text-[10px] text-gray-500">{item.complianceNote}</div>
              </div>
            ))}
          </div>
          {platform && (
            <div className="p-4 bg-[#111116] border border-[#23232c] space-y-2">
              <div className="text-[11px] font-mono uppercase text-gray-400">External Companion Integrations</div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                {platform.integrations.map((intg) => (
                  <div key={intg.id} className="p-3 bg-[#09090d] border border-[#1d1d26] text-xs space-y-1">
                    <div className="text-white font-bold">{intg.name}</div>
                    <div className="text-[10px] font-mono text-indigo-300">{intg.surface} • {intg.license}</div>
                    <div className="text-[11px] text-gray-400">{intg.boundary}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* 6. DECISIONS CLASSIFIER & THINKING ANALYZER */}
      {subTab === "intelligence" && (
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-4">
          <div className="text-[11px] font-mono uppercase text-gray-400">Routing Decisions Classifier &amp; Gateway Diagnostics</div>
          <textarea
            value={aiPrompt}
            onChange={(e) => setAiPrompt(e.target.value)}
            rows={4}
            placeholder="Paste a prompt to classify routing alias or ask for gateway diagnostic reasoning..."
            className="w-full bg-[#0b0b0e] border border-[#24242f] p-3 text-xs text-white font-mono"
          />
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={aiBusy || !aiPrompt.trim()}
              onClick={async () => {
                setAiBusy(true);
                try {
                  const res = await gwFetch("/api/gateway/decisions/classify", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ prompt: aiPrompt, hasTools: false })
                  });
                  const data = await res.json();
                  if (data?.success) setClassifyResult(data);
                  else onFlash("err", data?.error || "Classification failed.");
                } finally {
                  setAiBusy(false);
                }
              }}
              className="px-3 py-1.5 bg-indigo-600 disabled:opacity-40 text-white text-xs font-mono cursor-pointer"
            >
              Classify Route
            </button>
            <button
              type="button"
              disabled={aiBusy || !aiPrompt.trim()}
              onClick={async () => {
                setAiBusy(true);
                try {
                  const res = await gwFetch("/api/gateway/thinking/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ prompt: aiPrompt, includeGatewaySnapshot: true })
                  });
                  const data = await res.json();
                  if (data?.success) setThinkingResult({ source: data.source, analysis: data.analysis });
                  else onFlash("err", data?.error || "Analysis failed.");
                } finally {
                  setAiBusy(false);
                }
              }}
              className="px-3 py-1.5 bg-emerald-600 disabled:opacity-40 text-white text-xs font-mono cursor-pointer"
            >
              Analyze with Gateway Snapshot
            </button>
          </div>
          {classifyResult && (
            <div className="p-3 bg-[#09090d] border border-[#1d1d26] text-xs font-mono space-y-1">
              <div className="text-indigo-300">
                Recommended: <strong>{String(classifyResult.recommendedAlias)}</strong> • Category: {String(classifyResult.category)} • Complexity: {String(classifyResult.complexityScore)}/10 ({String(classifyResult.source)})
              </div>
              <div className="text-gray-300">{String(classifyResult.rationale)}</div>
            </div>
          )}
          {thinkingResult && (
            <div className="p-3 bg-[#09090d] border border-[#1d1d26] text-xs font-mono whitespace-pre-wrap text-gray-200">
              <div className="text-[10px] text-emerald-300 uppercase mb-1">Source: {thinkingResult.source}</div>
              {thinkingResult.analysis}
            </div>
          )}
        </div>
      )}

      {/* 7. CODE AGENT WORKSPACES */}
      {subTab === "code-workspaces" && platform && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
            <div className="text-[11px] font-mono uppercase text-gray-400">Isolated Workspaces</div>
            <div className="flex gap-2">
              <input
                value={cwsName}
                onChange={(e) => setCwsName(e.target.value)}
                placeholder="Workspace name..."
                className="flex-1 bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white"
              />
              <button
                type="button"
                onClick={async () => {
                  if (!cwsName.trim()) return;
                  const data = await postPlatform("/api/gateway/code-agent/workspaces", { name: cwsName }, "Code workspace created.");
                  if (data?.workspace?.id) {
                    setCwsName("");
                    loadCwsFiles(data.workspace.id);
                  }
                }}
                className="px-3 py-1.5 bg-indigo-600 text-white text-xs font-mono cursor-pointer"
              >
                Create
              </button>
            </div>
            <div className="space-y-1.5">
              {platform.codeWorkspaces.length === 0 ? (
                <div className="text-xs text-gray-500 font-mono">No code workspaces created yet.</div>
              ) : (
                platform.codeWorkspaces.map((w) => (
                  <button
                    key={w.id}
                    type="button"
                    onClick={() => loadCwsFiles(w.id)}
                    className={`w-full text-left p-2.5 border text-xs font-mono flex justify-between cursor-pointer ${
                      selectedCwsId === w.id ? "bg-indigo-500/15 border-indigo-500/40 text-white" : "bg-[#09090d] border-[#1d1d26] text-gray-300"
                    }`}
                  >
                    <span>{w.name}</span>
                    <span className="text-[10px] text-gray-500">{w.id}</span>
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
            <div className="text-[11px] font-mono uppercase text-gray-400">
              Files {selectedCwsId ? `(${selectedCwsId})` : ""}
            </div>
            <input
              value={cwsFilePath}
              onChange={(e) => setCwsFilePath(e.target.value)}
              placeholder="Relative file path"
              className="w-full bg-[#0b0b0e] border border-[#24242f] px-2.5 py-1.5 text-xs text-white font-mono"
            />
            <textarea
              value={cwsFileContent}
              onChange={(e) => setCwsFileContent(e.target.value)}
              rows={4}
              className="w-full bg-[#0b0b0e] border border-[#24242f] p-2.5 text-xs text-white font-mono"
            />
            <button
              type="button"
              disabled={!selectedCwsId}
              onClick={async () => {
                const ok = await postPlatform(
                  `/api/gateway/code-agent/workspaces/${selectedCwsId}/files`,
                  { path: cwsFilePath, content: cwsFileContent },
                  `Saved ${cwsFilePath}.`
                );
                if (ok) loadCwsFiles(selectedCwsId);
              }}
              className="px-3 py-1.5 bg-emerald-600 disabled:opacity-40 text-white text-xs font-mono cursor-pointer"
            >
              Write Contained File
            </button>
            {cwsFiles.length > 0 && (
              <div className="pt-2 border-t border-[#1e1e28] space-y-1 text-[11px] font-mono text-gray-300">
                {cwsFiles.map((f) => (
                  <div key={f.name} className="flex justify-between">
                    <span>{f.name}</span>
                    <span className="text-gray-500">{f.size} B</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 8. BUILT-IN DOCS */}
      {subTab === "docs" && (
        <div className="p-4 bg-[#111116] border border-[#23232c] space-y-4">
          <div className="flex flex-wrap gap-2">
            {[
              ["gateway-api", "Gateway API"],
              ["security-architecture", "Security Architecture"],
              ["platform-control-plane", "Platform Control Plane"]
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => loadDoc(id)}
                className={`px-3 py-1.5 text-xs font-mono border cursor-pointer ${
                  docId === id
                    ? "bg-indigo-500/15 border-indigo-500/40 text-indigo-200"
                    : "bg-[#0b0b0e] border-[#24242f] text-gray-400"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          {docContent && (
            <div className="p-4 bg-[#09090d] border border-[#1d1d26] space-y-2">
              <div className="text-sm font-bold text-white">{docContent.title}</div>
              <div className="text-xs text-gray-400">{docContent.summary}</div>
              <pre className="pt-2 text-xs font-mono text-gray-200 whitespace-pre-wrap leading-relaxed">
                {docContent.content}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
