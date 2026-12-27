import crypto from "crypto";
import fs from "fs";
import path from "path";
import { resolvePersistentDataDir } from "./providerRegistry";
import { resolveContainedPath, safeFileName } from "../security/paths";
import { outboundFetch } from "../security/outboundTransport";
import { redactSecretsInText } from "../security/redact";
import { getPublicGatewaySnapshot, loadGatewayStore } from "./gatewayStore";
import { computeGatewayMetrics } from "./alertEngine";

export interface PlatformOrganization {
  id: string;
  name: string;
  slug: string;
  plan: "free" | "team" | "enterprise";
  createdAt: string;
}

export interface PlatformWorkspace {
  id: string;
  organizationId: string;
  name: string;
  environment: "development" | "staging" | "production";
  createdAt: string;
}

export interface PlatformProject {
  id: string;
  workspaceId: string;
  name: string;
  defaultAlias: string;
  createdAt: string;
}

export interface PlatformQuotaAdjustment {
  id: string;
  targetKeyId: string;
  deltaTokens: number;
  kind: "grant" | "refund" | "adjustment" | "consume";
  reason: string;
  actor: string;
  createdAt: string;
}

export interface PlatformJob {
  id: string;
  type: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  summary: string;
  payload?: Record<string, unknown>;
  result?: string;
  createdAt: string;
  updatedAt: string;
}

export interface PlatformApproval {
  id: string;
  action: string;
  requestedBy: string;
  resourceId: string;
  detail: string;
  status: "pending" | "approved" | "rejected";
  decidedBy?: string;
  decidedAt?: string;
  decisionNote?: string;
  createdAt: string;
}

export interface PlatformTool {
  id: string;
  name: string;
  kind: "builtin" | "http" | "mcp";
  description: string;
  endpoint: string;
  requiresApproval: boolean;
  enabled: boolean;
  lastTestedAt?: string;
  lastTestStatus?: "ok" | "error";
  lastTestDetail?: string;
  createdAt: string;
}

export interface PlatformAgent {
  id: string;
  name: string;
  role: string;
  modelAlias: string;
  allowedTools: string[];
  requiresApprovalForTools: boolean;
  status: "active" | "paused";
  createdAt: string;
}

export interface PlatformAgentRun {
  id: string;
  agentId: string;
  goal: string;
  status: "running" | "awaiting_approval" | "completed" | "failed" | "cancelled";
  steps: Array<{ at: string; note: string }>;
  approvalId?: string;
  output?: string;
  createdAt: string;
  updatedAt: string;
}

export interface PlatformIntegration {
  id: string;
  name: string;
  repo: string;
  surface: string;
  boundary: string;
  license: string;
  status: "configured" | "reference" | "external_required";
  endpoint?: string;
  lastCheckedAt?: string;
  notes: string;
}

export interface PlatformCodeWorkspace {
  id: string;
  name: string;
  projectId: string | null;
  status: "active" | "archived";
  createdAt: string;
  updatedAt: string;
  lastVerifyAt: string | null;
  lastVerifyPassed: boolean | null;
}

interface PlatformStoreFile {
  version: 1;
  organizations: PlatformOrganization[];
  workspaces: PlatformWorkspace[];
  projects: PlatformProject[];
  quotaAdjustments: PlatformQuotaAdjustment[];
  jobs: PlatformJob[];
  approvals: PlatformApproval[];
  tools: PlatformTool[];
  agents: PlatformAgent[];
  runs: PlatformAgentRun[];
  integrations: PlatformIntegration[];
  codeWorkspaces: PlatformCodeWorkspace[];
}

function platformStorePath(): string {
  return path.join(resolvePersistentDataDir(), "alo_platform_store.json");
}

function codeWorkspacesRoot(): string {
  const dir = path.join(resolvePersistentDataDir(), "code_workspaces");
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function newId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(6).toString("hex")}`;
}

function seedPlatformStore(): PlatformStoreFile {
  const now = new Date().toISOString();
  const orgId = "org_default";
  const wsId = "ws_default";
  const projId = "proj_default";
  return {
    version: 1,
    organizations: [
      { id: orgId, name: "ALO Labs", slug: "alo-labs", plan: "free", createdAt: now }
    ],
    workspaces: [
      { id: wsId, organizationId: orgId, name: "Primary Workspace", environment: "development", createdAt: now }
    ],
    projects: [
      { id: projId, workspaceId: wsId, name: "Unified Gateway App", defaultAlias: "alo-auto", createdAt: now }
    ],
    quotaAdjustments: [],
    jobs: [],
    approvals: [],
    tools: [
      {
        id: "tool_workspace_write",
        name: "workspace.write",
        kind: "builtin",
        requiresApproval: false,
        enabled: true,
        endpoint: "",
        description: "Write a file inside a Code Agent workspace (path-contained, size-capped).",
        createdAt: now
      },
      {
        id: "tool_workspace_verify",
        name: "workspace.verify",
        kind: "builtin",
        requiresApproval: false,
        enabled: true,
        endpoint: "",
        description: "Record verification checks for a workspace.",
        createdAt: now
      },
      {
        id: "tool_codeagent_run",
        name: "codeagent.run",
        kind: "builtin",
        requiresApproval: true,
        enabled: true,
        endpoint: "",
        description: "Approval-gated execution task inside a Code Agent workspace.",
        createdAt: now
      },
      {
        id: "tool_integration_healthcheck",
        name: "integration.healthcheck",
        kind: "builtin",
        requiresApproval: false,
        enabled: true,
        endpoint: "",
        description: "Probe a registered public integration endpoint over HTTP/HTTPS.",
        createdAt: now
      },
      {
        id: "tool_agentos_delegate",
        name: "agentos.delegate",
        kind: "builtin",
        requiresApproval: false,
        enabled: true,
        endpoint: "",
        description: "Delegate a bounded sub-task to another managed agent.",
        createdAt: now
      }
    ],
    agents: [
      {
        id: "agent_planner",
        name: "Planner Agent",
        role: "Decomposes goals into routed execution steps",
        modelAlias: "alo-reasoning",
        allowedTools: ["tool_integration_healthcheck", "tool_agentos_delegate"],
        requiresApprovalForTools: false,
        status: "active",
        createdAt: now
      },
      {
        id: "agent_coder",
        name: "Code Agent",
        role: "Prepares files and tests inside isolated workspaces",
        modelAlias: "alo-coding",
        allowedTools: ["tool_workspace_write", "tool_workspace_verify", "tool_codeagent_run"],
        requiresApprovalForTools: true,
        status: "active",
        createdAt: now
      }
    ],
    runs: [],
    integrations: [
      {
        id: "affine",
        name: "AFFiNE",
        repo: "toeverything/AFFiNE",
        surface: "Knowledge Workspace",
        boundary: "Separate self-hosted deployment connected via OpenAI-compatible API endpoint.",
        license: "NOASSERTION (review before redistribution)",
        status: "reference",
        notes: "CRDT local-first knowledge workspace integrated at the API boundary."
      },
      {
        id: "signudoc",
        name: "SignuDoc",
        repo: "NYLLON-SOFTWARE/SignuDoc",
        surface: "E-Sign",
        boundary: "External self-hosted Next.js signing service; linked by URL and session audit.",
        license: "MIT",
        status: "external_required",
        notes: "Requires external database/email provider configuration."
      },
      {
        id: "open-agent-desktop",
        name: "Desktop Voice & Screen Agent",
        repo: "alolabsnet/alo_api_free",
        surface: "Desktop Companion",
        boundary: "Connects to gateway OpenAI-compatible /v1 endpoint; records approval-gated sessions.",
        license: "MIT",
        status: "configured",
        notes: "Uses scoped API keys generated in the Gateway API Keys tab."
      }
    ],
    codeWorkspaces: []
  };
}

let cachedStore: PlatformStoreFile | null = null;

function loadPlatformStore(): PlatformStoreFile {
  if (cachedStore) return cachedStore;
  const filePath = platformStorePath();
  if (!fs.existsSync(filePath)) {
    const seeded = seedPlatformStore();
    savePlatformStore(seeded);
    return seeded;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as Partial<PlatformStoreFile>;
    const fallback = seedPlatformStore();
    const merged: PlatformStoreFile = {
      version: 1,
      organizations: Array.isArray(parsed.organizations) ? parsed.organizations : fallback.organizations,
      workspaces: Array.isArray(parsed.workspaces) ? parsed.workspaces : fallback.workspaces,
      projects: Array.isArray(parsed.projects) ? parsed.projects : fallback.projects,
      quotaAdjustments: Array.isArray(parsed.quotaAdjustments) ? parsed.quotaAdjustments : [],
      jobs: Array.isArray(parsed.jobs) ? parsed.jobs : [],
      approvals: Array.isArray(parsed.approvals) ? parsed.approvals : [],
      tools: Array.isArray(parsed.tools) && parsed.tools.length > 0 ? parsed.tools : fallback.tools,
      agents: Array.isArray(parsed.agents) && parsed.agents.length > 0 ? parsed.agents : fallback.agents,
      runs: Array.isArray(parsed.runs) ? parsed.runs : [],
      integrations:
        Array.isArray(parsed.integrations) && parsed.integrations.length > 0
          ? parsed.integrations
          : fallback.integrations,
      codeWorkspaces: Array.isArray(parsed.codeWorkspaces) ? parsed.codeWorkspaces : []
    };
    cachedStore = merged;
    return merged;
  } catch {
    const seeded = seedPlatformStore();
    savePlatformStore(seeded);
    return seeded;
  }
}

function savePlatformStore(store: PlatformStoreFile): void {
  const dir = resolvePersistentDataDir();
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const filePath = platformStorePath();
  const tmpPath = `${filePath}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
  cachedStore = store;
}

export function getPlatformOverview() {
  const s = loadPlatformStore();
  return {
    counts: {
      organizations: s.organizations.length,
      workspaces: s.workspaces.length,
      projects: s.projects.length,
      jobs: s.jobs.length,
      pendingApprovals: s.approvals.filter((a) => a.status === "pending").length,
      tools: s.tools.length,
      agents: s.agents.length,
      runs: s.runs.length,
      integrations: s.integrations.length,
      codeWorkspaces: s.codeWorkspaces.length
    },
    organizations: s.organizations,
    workspaces: s.workspaces,
    projects: s.projects,
    quotaBalances: computePlatformQuotaBalances(),
    quotaAdjustments: s.quotaAdjustments.slice(0, 100),
    jobs: s.jobs.slice(0, 100),
    approvals: s.approvals.slice(0, 100),
    tools: s.tools,
    agents: s.agents,
    runs: s.runs.slice(0, 100),
    integrations: s.integrations,
    codeWorkspaces: s.codeWorkspaces
  };
}

export function createOrganization(input: { name?: unknown; plan?: unknown }): { ok: true; organization: PlatformOrganization } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 120);
  if (!name) return { ok: false, error: "Organization name is required." };
  const plan = input.plan === "team" || input.plan === "enterprise" ? input.plan : "free";
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || newId("org");
  const s = loadPlatformStore();
  const org: PlatformOrganization = {
    id: newId("org"),
    name,
    slug,
    plan,
    createdAt: new Date().toISOString()
  };
  s.organizations.unshift(org);
  savePlatformStore(s);
  return { ok: true, organization: org };
}

export function createWorkspace(input: { organizationId?: unknown; name?: unknown; environment?: unknown }): { ok: true; workspace: PlatformWorkspace } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 120);
  if (!name) return { ok: false, error: "Workspace name is required." };
  const s = loadPlatformStore();
  const orgId = String(input.organizationId || s.organizations[0]?.id || "");
  if (!s.organizations.some((o) => o.id === orgId)) {
    return { ok: false, error: "Referenced organization does not exist." };
  }
  const env =
    input.environment === "staging" || input.environment === "production"
      ? input.environment
      : "development";
  const ws: PlatformWorkspace = {
    id: newId("ws"),
    organizationId: orgId,
    name,
    environment: env,
    createdAt: new Date().toISOString()
  };
  s.workspaces.unshift(ws);
  savePlatformStore(s);
  return { ok: true, workspace: ws };
}

export function createProject(input: { workspaceId?: unknown; name?: unknown; defaultAlias?: unknown }): { ok: true; project: PlatformProject } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 120);
  if (!name) return { ok: false, error: "Project name is required." };
  const s = loadPlatformStore();
  const wsId = String(input.workspaceId || s.workspaces[0]?.id || "");
  if (!s.workspaces.some((w) => w.id === wsId)) {
    return { ok: false, error: "Referenced workspace does not exist." };
  }
  const defaultAlias = String(input.defaultAlias || "alo-auto").trim().slice(0, 80) || "alo-auto";
  const project: PlatformProject = {
    id: newId("proj"),
    workspaceId: wsId,
    name,
    defaultAlias,
    createdAt: new Date().toISOString()
  };
  s.projects.unshift(project);
  savePlatformStore(s);
  return { ok: true, project };
}

export function computePlatformQuotaBalances() {
  const s = loadPlatformStore();
  const map = new Map<
    string,
    { targetKeyId: string; grantedTokens: number; consumedTokens: number; adjustmentTokens: number; netTokens: number; entries: number }
  >();
  for (const e of s.quotaAdjustments) {
    const cur = map.get(e.targetKeyId) ?? {
      targetKeyId: e.targetKeyId,
      grantedTokens: 0,
      consumedTokens: 0,
      adjustmentTokens: 0,
      netTokens: 0,
      entries: 0
    };
    if (e.kind === "grant" || e.kind === "refund") cur.grantedTokens += Math.max(0, e.deltaTokens);
    else if (e.kind === "consume") cur.consumedTokens += Math.abs(e.deltaTokens);
    else cur.adjustmentTokens += e.deltaTokens;
    cur.netTokens += e.kind === "consume" ? -Math.abs(e.deltaTokens) : e.deltaTokens;
    cur.entries += 1;
    map.set(e.targetKeyId, cur);
  }
  return Array.from(map.values());
}

export function adjustQuota(input: {
  targetKeyId?: unknown;
  deltaTokens?: unknown;
  kind?: unknown;
  reason?: unknown;
  actor?: string;
}): { ok: true; entry: PlatformQuotaAdjustment } | { ok: false; error: string } {
  const targetKeyId = String(input.targetKeyId || "").trim().slice(0, 120);
  const delta = Number(input.deltaTokens);
  if (!targetKeyId) return { ok: false, error: "targetKeyId is required." };
  if (!Number.isFinite(delta) || delta === 0 || Math.abs(delta) > 100_000_000) {
    return { ok: false, error: "deltaTokens must be a non-zero finite number within ±100,000,000." };
  }
  const kind =
    input.kind === "grant" || input.kind === "refund" || input.kind === "consume"
      ? input.kind
      : "adjustment";
  const reason = redactSecretsInText(String(input.reason || "Manual quota adjustment").trim().slice(0, 300));
  const entry: PlatformQuotaAdjustment = {
    id: newId("qadj"),
    targetKeyId,
    deltaTokens: Math.round(delta),
    kind,
    reason,
    actor: input.actor || "admin",
    createdAt: new Date().toISOString()
  };
  const s = loadPlatformStore();
  s.quotaAdjustments.unshift(entry);
  if (s.quotaAdjustments.length > 500) s.quotaAdjustments = s.quotaAdjustments.slice(0, 500);
  savePlatformStore(s);
  return { ok: true, entry };
}

export function createJob(input: { type?: unknown; summary?: unknown; payload?: Record<string, unknown> }): PlatformJob {
  const now = new Date().toISOString();
  const job: PlatformJob = {
    id: newId("job"),
    type: String(input.type || "maintenance").trim().slice(0, 80),
    status: "queued",
    summary: redactSecretsInText(String(input.summary || "Queued task").trim().slice(0, 300)),
    payload: input.payload,
    createdAt: now,
    updatedAt: now
  };
  const s = loadPlatformStore();
  s.jobs.unshift(job);
  if (s.jobs.length > 200) s.jobs = s.jobs.slice(0, 200);
  savePlatformStore(s);
  return job;
}

export function createApproval(input: {
  action: string;
  requestedBy: string;
  resourceId: string;
  detail: string;
}): PlatformApproval {
  const approval: PlatformApproval = {
    id: newId("apr"),
    action: input.action.slice(0, 100),
    requestedBy: input.requestedBy.slice(0, 100),
    resourceId: input.resourceId.slice(0, 120),
    detail: redactSecretsInText(input.detail.slice(0, 500)),
    status: "pending",
    createdAt: new Date().toISOString()
  };
  const s = loadPlatformStore();
  s.approvals.unshift(approval);
  if (s.approvals.length > 200) s.approvals = s.approvals.slice(0, 200);
  savePlatformStore(s);
  return approval;
}

export function decideApproval(
  id: string,
  decision: "approved" | "rejected",
  note = "",
  actor = "admin"
): { ok: true; approval: PlatformApproval } | { ok: false; error: string } {
  const s = loadPlatformStore();
  const item = s.approvals.find((a) => a.id === id);
  if (!item) return { ok: false, error: "Approval request not found." };
  if (item.status !== "pending") return { ok: false, error: `Approval already ${item.status}.` };
  item.status = decision;
  item.decidedBy = actor;
  item.decidedAt = new Date().toISOString();
  item.decisionNote = redactSecretsInText(note.slice(0, 300));

  // Resume any linked agent run
  const linkedRun = s.runs.find((r) => r.approvalId === id && r.status === "awaiting_approval");
  if (linkedRun) {
    linkedRun.status = decision === "approved" ? "completed" : "cancelled";
    linkedRun.updatedAt = new Date().toISOString();
    linkedRun.steps.push({
      at: linkedRun.updatedAt,
      note: decision === "approved" ? `Approved by ${actor}; execution finalized.` : `Rejected by ${actor}; run cancelled.`
    });
    if (decision === "approved") {
      linkedRun.output = `Approval granted (${item.action}). Ready to dispatch via configured gateway pool.`;
    }
  }
  savePlatformStore(s);
  return { ok: true, approval: item };
}

export function registerTool(input: {
  name?: unknown;
  kind?: unknown;
  description?: unknown;
  endpoint?: unknown;
  requiresApproval?: unknown;
}): { ok: true; tool: PlatformTool } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 100);
  if (!name) return { ok: false, error: "Tool name is required." };
  const kind = input.kind === "http" || input.kind === "mcp" ? input.kind : "builtin";
  const endpoint = String(input.endpoint || "").trim().slice(0, 500);
  if (kind !== "builtin" && endpoint) {
    try {
      const parsed = new URL(endpoint);
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        return { ok: false, error: "Tool endpoint must use http:// or https://." };
      }
    } catch {
      return { ok: false, error: "Tool endpoint is not a valid URL." };
    }
  }
  const tool: PlatformTool = {
    id: newId("tool"),
    name,
    kind,
    description: String(input.description || "").trim().slice(0, 400),
    endpoint,
    requiresApproval: Boolean(input.requiresApproval),
    enabled: true,
    createdAt: new Date().toISOString()
  };
  const s = loadPlatformStore();
  s.tools.unshift(tool);
  savePlatformStore(s);
  return { ok: true, tool };
}

export async function testToolEndpoint(id: string): Promise<{ ok: true; tool: PlatformTool; statusCode?: number; latencyMs: number } | { ok: false; error: string }> {
  const s = loadPlatformStore();
  const tool = s.tools.find((t) => t.id === id);
  if (!tool) return { ok: false, error: "Tool not found." };
  const started = Date.now();
  if (tool.kind === "builtin" || !tool.endpoint) {
    tool.lastTestedAt = new Date().toISOString();
    tool.lastTestStatus = "ok";
    tool.lastTestDetail = "Built-in tool ready.";
    savePlatformStore(s);
    return { ok: true, tool, latencyMs: Date.now() - started };
  }
  try {
    const res = await outboundFetch(tool.endpoint, {
      method: "HEAD",
      allowPrivate: false,
      allowHttp: true,
      timeoutMs: 8000,
      maxRedirects: 2,
      maxBytes: 64 * 1024
    });
    const latencyMs = Date.now() - started;
    tool.lastTestedAt = new Date().toISOString();
    tool.lastTestStatus = res.status < 500 ? "ok" : "error";
    tool.lastTestDetail = `HTTP ${res.status} (${latencyMs}ms)`;
    savePlatformStore(s);
    return { ok: true, tool, statusCode: res.status, latencyMs };
  } catch (err) {
    const latencyMs = Date.now() - started;
    tool.lastTestedAt = new Date().toISOString();
    tool.lastTestStatus = "error";
    tool.lastTestDetail = redactSecretsInText(err instanceof Error ? err.message : "Probe failed");
    savePlatformStore(s);
    return { ok: false, error: tool.lastTestDetail };
  }
}

export function createAgent(input: {
  name?: unknown;
  role?: unknown;
  modelAlias?: unknown;
  allowedTools?: unknown;
  requiresApprovalForTools?: unknown;
}): { ok: true; agent: PlatformAgent } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 100);
  if (!name) return { ok: false, error: "Agent name is required." };
  const allowedTools = Array.isArray(input.allowedTools)
    ? input.allowedTools.filter((x): x is string => typeof x === "string").slice(0, 30)
    : [];
  const agent: PlatformAgent = {
    id: newId("agent"),
    name,
    role: String(input.role || "General orchestrated agent").trim().slice(0, 300),
    modelAlias: String(input.modelAlias || "alo-auto").trim().slice(0, 80),
    allowedTools,
    requiresApprovalForTools: Boolean(input.requiresApprovalForTools),
    status: "active",
    createdAt: new Date().toISOString()
  };
  const s = loadPlatformStore();
  s.agents.unshift(agent);
  savePlatformStore(s);
  return { ok: true, agent };
}

export function startAgentRun(input: { agentId?: unknown; goal?: unknown }): { ok: true; run: PlatformAgentRun } | { ok: false; error: string } {
  const s = loadPlatformStore();
  const agentId = String(input.agentId || s.agents[0]?.id || "");
  const agent = s.agents.find((a) => a.id === agentId);
  if (!agent) return { ok: false, error: "Agent not found." };
  const goal = redactSecretsInText(String(input.goal || "").trim().slice(0, 1000));
  if (!goal) return { ok: false, error: "Run goal is required." };

  const now = new Date().toISOString();
  const needsApproval =
    agent.requiresApprovalForTools ||
    agent.allowedTools.some((tid) => s.tools.find((t) => t.id === tid)?.requiresApproval);

  const run: PlatformAgentRun = {
    id: newId("run"),
    agentId: agent.id,
    goal,
    status: needsApproval ? "awaiting_approval" : "running",
    steps: [
      { at: now, note: `Assigned to ${agent.name} (${agent.modelAlias}).` },
      {
        at: now,
        note: needsApproval
          ? "Paused pending human-in-the-loop approval before tool execution."
          : "Dispatching goal through live gateway router..."
      }
    ],
    createdAt: now,
    updatedAt: now
  };

  if (needsApproval) {
    s.runs.unshift(run);
    savePlatformStore(s);
    const approval = createApproval({
      action: "agent.run.execute",
      requestedBy: agent.name,
      resourceId: run.id,
      detail: `Goal: ${goal}`
    });
    const reloaded = loadPlatformStore();
    const savedRun = reloaded.runs.find((r) => r.id === run.id);
    if (savedRun) {
      savedRun.approvalId = approval.id;
      savePlatformStore(reloaded);
      return { ok: true, run: savedRun };
    }
    return { ok: true, run };
  }

  s.runs.unshift(run);
  if (s.runs.length > 200) s.runs = s.runs.slice(0, 200);
  savePlatformStore(s);
  return { ok: true, run };
}

export function updateAgentRunResult(
  id: string,
  update: { status: "completed" | "failed"; output?: string; note: string }
): PlatformAgentRun | null {
  const s = loadPlatformStore();
  const run = s.runs.find((r) => r.id === id);
  if (!run) return null;
  run.status = update.status;
  run.updatedAt = new Date().toISOString();
  if (update.output !== undefined) {
    run.output = redactSecretsInText(update.output.slice(0, 4000));
  }
  run.steps.push({ at: run.updatedAt, note: redactSecretsInText(update.note.slice(0, 400)) });
  savePlatformStore(s);
  return run;
}

export function cancelAgentRun(id: string): { ok: true; run: PlatformAgentRun } | { ok: false; error: string } {
  const s = loadPlatformStore();
  const run = s.runs.find((r) => r.id === id);
  if (!run) return { ok: false, error: "Run not found." };
  if (run.status === "completed" || run.status === "cancelled") {
    return { ok: false, error: `Run is already ${run.status}.` };
  }
  run.status = "cancelled";
  run.updatedAt = new Date().toISOString();
  run.steps.push({ at: run.updatedAt, note: "Cancelled by operator." });
  savePlatformStore(s);
  return { ok: true, run };
}

export function createCodeWorkspace(input: { name?: unknown; projectId?: unknown }): { ok: true; workspace: PlatformCodeWorkspace } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 120);
  if (!name) return { ok: false, error: "Workspace name is required." };
  const id = newId("cws");
  const wsDir = path.join(codeWorkspacesRoot(), safeFileName(id, id));
  fs.mkdirSync(wsDir, { recursive: true, mode: 0o700 });
  const now = new Date().toISOString();
  const workspace: PlatformCodeWorkspace = {
    id,
    name,
    projectId: typeof input.projectId === "string" && input.projectId.trim() ? input.projectId.trim() : null,
    status: "active",
    createdAt: now,
    updatedAt: now,
    lastVerifyAt: null,
    lastVerifyPassed: null
  };
  const s = loadPlatformStore();
  s.codeWorkspaces.unshift(workspace);
  savePlatformStore(s);
  return { ok: true, workspace };
}

export function listCodeWorkspaceFiles(workspaceId: string): { ok: true; files: Array<{ name: string; size: number }> } | { ok: false; error: string } {
  const s = loadPlatformStore();
  if (!s.codeWorkspaces.some((w) => w.id === workspaceId)) {
    return { ok: false, error: "Code workspace not found." };
  }
  const wsDir = resolveContainedPath(codeWorkspacesRoot(), safeFileName(workspaceId, workspaceId), { mustExist: false });
  if (!wsDir) return { ok: false, error: "Invalid workspace path." };
  if (!fs.existsSync(wsDir)) return { ok: true, files: [] };
  const files = fs
    .readdirSync(wsDir, { withFileTypes: true })
    .filter((d) => d.isFile())
    .map((d) => ({ name: d.name, size: fs.statSync(path.join(wsDir, d.name)).size }));
  return { ok: true, files };
}

export function writeCodeWorkspaceFile(workspaceId: string, relPath: string, content: string): { ok: true; path: string; bytes: number } | { ok: false; error: string } {
  const s = loadPlatformStore();
  if (!s.codeWorkspaces.some((w) => w.id === workspaceId)) {
    return { ok: false, error: "Code workspace not found." };
  }
  const wsDir = resolveContainedPath(codeWorkspacesRoot(), safeFileName(workspaceId, workspaceId), { mustExist: false });
  if (!wsDir) return { ok: false, error: "Invalid workspace path." };
  fs.mkdirSync(wsDir, { recursive: true, mode: 0o700 });
  const target = resolveContainedPath(wsDir, relPath, { mustExist: false });
  if (!target) return { ok: false, error: "Refused path outside workspace boundary." };
  const buf = Buffer.from(String(content || ""), "utf8");
  if (buf.length > 512 * 1024) return { ok: false, error: "File exceeds 512 KB workspace limit." };
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, buf);
  return { ok: true, path: path.relative(wsDir, target), bytes: buf.length };
}

export function buildRedactedBackupSnapshot() {
  const gateway = getPublicGatewaySnapshot();
  const platform = getPlatformOverview();
  const payload = {
    version: 2,
    exportedAt: new Date().toISOString(),
    gateway: {
      tunnel: gateway.tunnel,
      combos: gateway.combos,
      accounts: gateway.accounts,
      apiKeys: gateway.keys,
      proxies: gateway.proxies
    },
    platform: {
      organizations: platform.organizations,
      workspaces: platform.workspaces,
      projects: platform.projects,
      tools: platform.tools,
      agents: platform.agents,
      integrations: platform.integrations
    }
  };
  const bodyJson = JSON.stringify(payload);
  const checksumSha256 = crypto.createHash("sha256").update(bodyJson).digest("hex");
  return { ...payload, checksumSha256 };
}

export function verifyBackupSnapshotObject(input: unknown): {
  valid: boolean;
  checksumMatch: boolean | null;
  expectedChecksum?: string;
  computedChecksum?: string;
  counts?: Record<string, number>;
  errors: string[];
} {
  const errors: string[] = [];
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { valid: false, checksumMatch: null, errors: ["Backup body must be a JSON object."] };
  }
  const obj = input as Record<string, unknown>;
  const { checksumSha256, ...rest } = obj;
  const computedChecksum = crypto.createHash("sha256").update(JSON.stringify(rest)).digest("hex");
  const expectedChecksum = typeof checksumSha256 === "string" ? checksumSha256.trim().toLowerCase() : undefined;
  const checksumMatch = expectedChecksum ? expectedChecksum === computedChecksum : null;
  if (expectedChecksum && !checksumMatch) {
    errors.push("SHA-256 checksum mismatch — snapshot may be altered or truncated.");
  }
  const gateway = obj.gateway as Record<string, unknown> | undefined;
  if (!gateway || typeof gateway !== "object") {
    errors.push("Missing gateway section.");
  }
  const counts: Record<string, number> = {
    accounts: Array.isArray(gateway?.accounts) ? gateway.accounts.length : 0,
    combos: Array.isArray(gateway?.combos) ? gateway.combos.length : 0,
    apiKeys: Array.isArray(gateway?.apiKeys) ? gateway.apiKeys.length : 0,
    proxies: Array.isArray(gateway?.proxies) ? gateway.proxies.length : 0
  };
  return {
    valid: errors.length === 0,
    checksumMatch,
    expectedChecksum,
    computedChecksum,
    counts,
    errors
  };
}

export const BUILTIN_DOCS: Record<string, { title: string; summary: string; content: string }> = {
  "gateway-api": {
    title: "Unified Gateway OpenAI-Compatible API",
    summary: "Endpoints, headers, scopes, and alias routing reference.",
    content: `# Unified Gateway API Reference

## Base URLs
- OpenAI-compatible surface: \`/v1/chat/completions\`, \`/v1/models\`, \`/v1/models/availability\`, \`/v1/providers\`, \`/v1/usage\`, \`/v1/embeddings\`, \`/v1/images/generations\`, \`/v1/audio/speech\`, \`/v1/audio/transcriptions\`, \`/v1/messages\`, \`/v1/messages/count_tokens\`, \`/v1/search\`
- Control plane: \`/api/gateway/*\`

## Authentication
- Use a scoped \`alo-live-...\` key in \`Authorization: Bearer <key>\` on \`/v1/*\`.
- When \`ALO_ADMIN_TOKEN\` is set, control routes require \`x-alo-admin-token\` or a signed HttpOnly session cookie from \`POST /api/session\`.

## Smart Routing Aliases
- \`alo-auto\`: Balances latency, health, and active free-tier pools.
- \`alo-free\`: Free-tier providers only.
- \`alo-coding\`: Prioritizes code-capable models.
- \`alo-reasoning\`: Prioritizes reasoning models.
- \`alo-local\`: Local Ollama / LM Studio / vLLM / sidecars.`
  },
  "security-architecture": {
    title: "Security & Credential Isolation",
    summary: "How provider secrets, outbound fetches, paths, and sessions are protected.",
    content: `# Security Architecture

- **Credential Vault**: Provider keys entered in the console are stored server-side encrypted in the gateway store; HTTP routes return masked previews only.
- **Session Cookies**: \`POST /api/session\` exchanges \`ALO_ADMIN_TOKEN\` for a signed \`HttpOnly; SameSite=Strict\` cookie (12h TTL).
- **Outbound HTTP**: Untrusted URLs pass syntax validation, DNS resolution validation, IP pinning, redirect re-validation, and byte/time limits.
- **Path Containment**: File tools and Code Agent workspaces canonicalize symlinks and reject paths escaping their root directory.
- **Log Redaction**: Secret patterns and query tokens are scrubbed before writing logs or audit records.`
  },
  "platform-control-plane": {
    title: "Platform Control Plane & AgentOS",
    summary: "Orgs, workspaces, projects, approvals, tools, agents, and jobs.",
    content: `# Platform Control Plane

- **Hierarchy**: Organizations → Workspaces → Projects.
- **Quota Ledger**: Append-only manual grants, refunds, adjustments, and consumption entries.
- **Approvals Queue**: High-risk agent runs pause in \`awaiting_approval\` until an operator approves or rejects them.
- **Code Agent Workspaces**: Isolated per-workspace directories under persistent storage with strict path containment.
- **Backups**: Export redacted JSON snapshots with SHA-256 verification.`
  }
};

export function classifyPromptHeuristic(prompt: string, hasTools = false) {
  const lower = prompt.toLowerCase();
  const isCode = /\b(code|typescript|javascript|python|rust|sql|bug|debug|refactor|api|function|class|react|express)\b/.test(lower);
  const isReasoning = /\b(math|proof|theorem|algorithm|architecture|compare|trade-off|plan|design|analyze|debug)\b/.test(lower) || prompt.length > 600;
  const isSearch = /\b(latest|news|today|search|current|price|version|docs|url)\b/.test(lower);
  const complexity = Math.min(10, Math.max(1, Math.round(prompt.length / 220) + (isCode ? 2 : 0) + (isReasoning ? 2 : 0) + (hasTools ? 1 : 0)));

  let recommendedAlias = "alo-auto";
  let category = "general";
  if (isCode) {
    recommendedAlias = "alo-coding";
    category = "coding";
  } else if (isReasoning) {
    recommendedAlias = "alo-reasoning";
    category = "reasoning";
  } else if (isSearch) {
    recommendedAlias = "alo-fast";
    category = "research";
  } else if (prompt.length < 160) {
    recommendedAlias = "alo-fast";
    category = "quick_qa";
  }

  return {
    source: "heuristic",
    category,
    complexityScore: complexity,
    recommendedAlias,
    needsTools: hasTools || isSearch,
    rationale: `Classified as "${category}" (complexity ${complexity}/10); routed to ${recommendedAlias}.`,
    latencyMs: 1
  };
}

export function buildThinkingSnapshotSummary(prompt: string, includeGatewaySnapshot: boolean) {
  const lines: string[] = [];
  if (includeGatewaySnapshot) {
    const store = loadGatewayStore();
    const metrics = computeGatewayMetrics(getPublicGatewaySnapshot());
    const activeAccounts = store.accounts.filter((a) => a.isActive).length;
    lines.push(
      `Gateway Snapshot: ${activeAccounts}/${store.accounts.length} active accounts, ${metrics.window.total} total requests, error rate ${(metrics.errorRate * 100).toFixed(1)}%, p95 latency ${metrics.p95LatencyMs}ms.`
    );
  }
  lines.push(`Analysis Prompt: "${prompt.slice(0, 220)}"`);
  lines.push(
    "Recommended Next Step: Verify provider health in Accounts, run a dry-run Rotation Simulation if latency spikes occur, and keep GEMINI_API_KEY configured on the server for live model-assisted diagnostics."
  );
  return lines.join("\n\n");
}
