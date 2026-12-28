/**
 * ALO Virtual Office — 2,000 AI Employees, 16 Departments & Bounded Scheduler.
 *
 * Employees are deterministically generated with distinct IDs, departments,
 * teams, roles, tool scopes, permissions, and knowledge scopes. Never runs
 * 2,000 agents continuously: tasks flow through a bounded concurrency queue
 * with human approval gates for restricted actions.
 */
import fs from "fs";
import path from "path";
import crypto from "crypto";

export interface WorkforceDepartmentSpec {
  id: string;
  name: string;
  headcount: number;
  teamNames: string[];
  roles: string[];
  defaultTools: string[];
  modelPreference: string;
  knowledgeScope: string;
}

export interface AiEmployeeProfile {
  id: string;
  departmentId: string;
  departmentName: string;
  team: string;
  role: string;
  responsibilities: string;
  skills: string[];
  assignedTools: string[];
  modelPreference: string;
  permissions: Array<"read_catalog" | "discover" | "verify" | "code" | "send_comms_approved" | "audit">;
  knowledgeScope: string;
  status: "idle" | "queued" | "working" | "awaiting_approval";
  completedTasks: number;
  failedTasks: number;
}

export interface WorkforceTask {
  id: string;
  title: string;
  departmentId: string;
  assignedEmployeeId: string;
  priority: "low" | "normal" | "high" | "critical";
  restricted: boolean;
  approvalStatus: "not_required" | "pending" | "approved" | "rejected";
  status: "queued" | "running" | "completed" | "failed" | "awaiting_approval" | "cancelled";
  summary?: string;
  lessonLearned?: string;
  createdAt: string;
  updatedAt: string;
}

export interface IndependencePhase {
  phase: "A" | "B" | "C" | "D" | "E" | "F";
  title: string;
  status: "completed" | "in_progress" | "planned";
  description: string;
  note: string;
}

export const WORKFORCE_DEPARTMENTS: WorkforceDepartmentSpec[] = [
  { id: "exec", name: "Executive AI Office", headcount: 25, teamNames: ["Strategy", "Governance"], roles: ["Chief Orchestrator", "Policy Director", "Operations Analyst"], defaultTools: ["catalog", "approvals", "audit"], modelPreference: "alo-reasoning", knowledgeScope: "global" },
  { id: "research", name: "AI Research Department", headcount: 120, teamNames: ["Models", "Benchmarks", "Papers"], roles: ["Model Researcher", "Eval Analyst", "Benchmark Engineer"], defaultTools: ["search", "catalog"], modelPreference: "alo-reasoning", knowledgeScope: "research" },
  { id: "discovery", name: "Provider Discovery Department", headcount: 140, teamNames: ["GitHub", "Free APIs", "Cloud"], roles: ["GitHub Discovery Agent", "Free API Discovery Agent", "AI Provider Scout"], defaultTools: ["github_scout", "catalog"], modelPreference: "alo-fast", knowledgeScope: "discovery" },
  { id: "verification", name: "Resource Verification Department", headcount: 115, teamNames: ["Licenses", "Compatibility", "Free-Tier"], roles: ["License Verifier", "API Compatibility Agent", "Free-Tier Verifier"], defaultTools: ["health_probe", "catalog"], modelPreference: "alo-fast", knowledgeScope: "verification" },
  { id: "coding", name: "Coding and Engineering Department", headcount: 320, teamNames: ["Frontend", "Backend", "SDKs", "Integrations"], roles: ["Senior Engineer", "Adapter Developer", "Refactor Specialist"], defaultTools: ["coding", "sandbox", "catalog"], modelPreference: "alo-coding", knowledgeScope: "engineering" },
  { id: "infra", name: "AI Infrastructure Department", headcount: 140, teamNames: ["Local Inference", "Containers", "Storage"], roles: ["Local Model Ops", "Inference Engineer", "SRE"], defaultTools: ["health_probe", "local_models"], modelPreference: "alo-local", knowledgeScope: "infrastructure" },
  { id: "gateway", name: "API Gateway Department", headcount: 120, teamNames: ["Routing", "Rotation", "Quotas"], roles: ["Router Engineer", "Rotation Analyst", "Protocol Translator"], defaultTools: ["gateway", "quota_ledger"], modelPreference: "alo-fast", knowledgeScope: "gateway" },
  { id: "sms", name: "SMS and Communication Department", headcount: 85, teamNames: ["Adapters", "Compliance", "Delivery"], roles: ["SMS Engineer", "Consent Auditor", "Carrier Analyst"], defaultTools: ["sms_dept", "quota_ledger"], modelPreference: "alo-fast", knowledgeScope: "sms" },
  { id: "email", name: "Email Operations Department", headcount: 95, teamNames: ["SMTP", "Deliverability", "Suppression"], roles: ["Email Engineer", "DNS/DMARC Specialist", "Bounce Analyst"], defaultTools: ["email_dept", "quota_ledger"], modelPreference: "alo-fast", knowledgeScope: "email" },
  { id: "marketing", name: "Marketing Department", headcount: 130, teamNames: ["Content", "SEO", "Radar"], roles: ["Content Strategist", "SEO Analyst", "Trend Monitor"], defaultTools: ["search", "catalog"], modelPreference: "alo-fast", knowledgeScope: "marketing" },
  { id: "media", name: "Voice and Media Department", headcount: 140, teamNames: ["Audio/TTS", "Video", "Image/Music"], roles: ["Voice Engineer", "Media Specialist", "Pipeline Designer"], defaultTools: ["media", "catalog"], modelPreference: "alo-media", knowledgeScope: "media" },
  { id: "security", name: "Security Operations Center", headcount: 160, teamNames: ["Vault", "Runtime", "Supply Chain"], roles: ["Security Auditor", "IAM Analyst", "SBOM Reviewer"], defaultTools: ["security_center", "audit"], modelPreference: "alo-reasoning", knowledgeScope: "security" },
  { id: "data", name: "Data and Knowledge Department", headcount: 130, teamNames: ["RAG", "Embeddings", "Indexing"], roles: ["Knowledge Curator", "RAG Engineer", "Dataset Steward"], defaultTools: ["memory", "catalog"], modelPreference: "alo-fast", knowledgeScope: "knowledge" },
  { id: "qa", name: "Testing and Quality Assurance", headcount: 120, teamNames: ["Unit", "Contract", "Chaos"], roles: ["QA Engineer", "Contract Tester", "Load Tester"], defaultTools: ["health_probe", "audit"], modelPreference: "alo-coding", knowledgeScope: "qa" },
  { id: "finance", name: "Finance and Quota Optimization", headcount: 80, teamNames: ["Ledger", "Forecasting", "Free-First"], roles: ["Quota Accountant", "Cost Optimizer", "Budget Analyst"], defaultTools: ["quota_ledger", "analytics"], modelPreference: "alo-fast", knowledgeScope: "finance" },
  { id: "monitoring", name: "Monitoring and Incident Response", headcount: 80, teamNames: ["Health", "Alerts", "On-Call"], roles: ["Incident Responder", "Alert Analyst", "Postmortem Writer"], defaultTools: ["health_probe", "alerts"], modelPreference: "alo-fast", knowledgeScope: "monitoring" }
];

export const TOTAL_AI_EMPLOYEES = WORKFORCE_DEPARTMENTS.reduce((sum, d) => sum + d.headcount, 0); // 2000

export const INDEPENDENCE_ROADMAP: IndependencePhase[] = [
  {
    phase: "A",
    title: "Provider-Independent API Contracts",
    status: "completed",
    description: "Single api.alolabs.net/v1 surface with OpenAI, Anthropic, and Gemini compatibility plus white-label masking.",
    note: "Active in gateway router."
  },
  {
    phase: "B",
    title: "Local Model Fallback",
    status: "completed",
    description: "Supports Ollama, vLLM, LM Studio, and custom endpoints with active health checks and circuit breakers.",
    note: "Opt-in via ENABLE_LOCAL_GPU_PROBE or custom endpoint registration."
  },
  {
    phase: "C",
    title: "Shared Knowledge & Reusable Skills",
    status: "in_progress",
    description: "CPU-first vector memory, RAG retrieval, and structured ecosystem skill catalog.",
    note: "Clearly separated from model fine-tuning."
  },
  {
    phase: "D",
    title: "Self-Hosted Inference Fleet",
    status: "planned",
    description: "Dedicated self-hosted GPU/CPU inference nodes for zero external token dependency.",
    note: "Requires hardware provisioning."
  },
  {
    phase: "E",
    title: "Evaluation & Selective Fine-Tuning",
    status: "planned",
    description: "Benchmarking and legally permitted fine-tuning on curated, consented internal datasets.",
    note: "External API usage alone is NOT counted as model training."
  },
  {
    phase: "F",
    title: "Reduced External Dependency",
    status: "planned",
    description: "Autonomous routing prioritizing owned/local models with external providers strictly as overflow.",
    note: "Target steady state."
  }
];

interface WorkforceStoreFile {
  maxConcurrency: number;
  tasks: WorkforceTask[];
  lessons: Array<{ id: string; topic: string; lesson: string; timestamp: string }>;
}

const WORKFORCE_FILE = path.join(process.cwd(), "tmp", "virtual_workforce.json");

function buildEmployeeRoster(): AiEmployeeProfile[] {
  const roster: AiEmployeeProfile[] = [];
  let seq = 1;
  for (const dept of WORKFORCE_DEPARTMENTS) {
    for (let i = 0; i < dept.headcount; i++) {
      const team = dept.teamNames[i % dept.teamNames.length];
      const role = dept.roles[i % dept.roles.length];
      roster.push({
        id: `emp-${dept.id}-${String(seq).padStart(4, "0")}`,
        departmentId: dept.id,
        departmentName: dept.name,
        team,
        role,
        responsibilities: `${role} within ${dept.name} (${team} team).`,
        skills: [dept.id, team.toLowerCase().replace(/[^a-z0-9]/g, "_")],
        assignedTools: [...dept.defaultTools],
        modelPreference: dept.modelPreference,
        permissions:
          dept.id === "security" || dept.id === "qa"
            ? ["read_catalog", "audit", "verify"]
            : dept.id === "discovery"
            ? ["read_catalog", "discover"]
            : dept.id === "coding"
            ? ["read_catalog", "code"]
            : dept.id === "sms" || dept.id === "email"
            ? ["read_catalog", "send_comms_approved"]
            : ["read_catalog", "verify"],
        knowledgeScope: dept.knowledgeScope,
        status: "idle",
        completedTasks: 0,
        failedTasks: 0
      });
      seq += 1;
    }
  }
  return roster;
}

export class VirtualWorkforceOrchestrator {
  private roster: AiEmployeeProfile[];
  private state: WorkforceStoreFile;
  private filePath: string;
  private persistEnabled: boolean;

  constructor(opts?: { filePath?: string; persist?: boolean }) {
    this.filePath = opts?.filePath || WORKFORCE_FILE;
    this.persistEnabled = opts?.persist !== false;
    this.roster = buildEmployeeRoster();
    this.state = this.load();
  }

  private load(): WorkforceStoreFile {
    if (this.persistEnabled) {
      try {
        if (fs.existsSync(this.filePath)) {
          const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
          return {
            maxConcurrency: Math.min(50, Math.max(1, Number(parsed.maxConcurrency || 8))),
            tasks: Array.isArray(parsed.tasks) ? parsed.tasks.slice(0, 250) : [],
            lessons: Array.isArray(parsed.lessons) ? parsed.lessons.slice(0, 100) : []
          };
        }
      } catch {
        // Default store
      }
    }
    return { maxConcurrency: 8, tasks: [], lessons: [] };
  }

  private save(): void {
    if (!this.persistEnabled) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.filePath}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), "utf8");
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Non-fatal
    }
  }

  public listEmployees(opts?: { departmentId?: string; offset?: number; limit?: number }) {
    const filtered = opts?.departmentId
      ? this.roster.filter((e) => e.departmentId === opts.departmentId)
      : this.roster;
    const offset = Math.max(0, opts?.offset || 0);
    const limit = Math.min(200, Math.max(1, opts?.limit || 40));
    return {
      total: filtered.length,
      offset,
      limit,
      employees: filtered.slice(offset, offset + limit)
    };
  }

  public setMaxConcurrency(limit: number): number {
    this.state.maxConcurrency = Math.min(50, Math.max(1, Math.round(limit)));
    this.save();
    return this.state.maxConcurrency;
  }

  public enqueueTask(input: {
    title: string;
    departmentId: string;
    priority?: WorkforceTask["priority"];
    restricted?: boolean;
  }): WorkforceTask {
    const dept =
      WORKFORCE_DEPARTMENTS.find((d) => d.id === input.departmentId) || WORKFORCE_DEPARTMENTS[0];
    const employee = this.roster.find((e) => e.departmentId === dept.id) || this.roster[0];
    const runningCount = this.state.tasks.filter((t) => t.status === "running").length;
    const restricted = Boolean(input.restricted);

    const status: WorkforceTask["status"] = restricted
      ? "awaiting_approval"
      : runningCount < this.state.maxConcurrency
      ? "running"
      : "queued";

    const now = new Date().toISOString();
    const task: WorkforceTask = {
      id: `task-${crypto.randomBytes(4).toString("hex")}`,
      title: String(input.title || "Untitled Assignment").trim().slice(0, 140),
      departmentId: dept.id,
      assignedEmployeeId: employee.id,
      priority: input.priority || "normal",
      restricted,
      approvalStatus: restricted ? "pending" : "not_required",
      status,
      createdAt: now,
      updatedAt: now
    };
    this.state.tasks.unshift(task);
    if (this.state.tasks.length > 250) this.state.tasks = this.state.tasks.slice(0, 250);
    this.save();
    return task;
  }

  public decideApproval(taskId: string, approve: boolean): WorkforceTask | null {
    const task = this.state.tasks.find((t) => t.id === taskId);
    if (!task || task.approvalStatus !== "pending") return null;
    task.approvalStatus = approve ? "approved" : "rejected";
    if (!approve) {
      task.status = "cancelled";
    } else {
      const runningCount = this.state.tasks.filter((t) => t.status === "running").length;
      task.status = runningCount < this.state.maxConcurrency ? "running" : "queued";
    }
    task.updatedAt = new Date().toISOString();
    this.save();
    return { ...task };
  }

  public completeTask(taskId: string, summary: string, lesson?: string): WorkforceTask | null {
    const task = this.state.tasks.find((t) => t.id === taskId);
    if (!task) return null;
    task.status = "completed";
    task.summary = summary.slice(0, 300);
    if (lesson?.trim()) {
      task.lessonLearned = lesson.trim().slice(0, 240);
      this.state.lessons.unshift({
        id: `lsn-${crypto.randomBytes(3).toString("hex")}`,
        topic: task.departmentId,
        lesson: task.lessonLearned,
        timestamp: new Date().toISOString()
      });
      if (this.state.lessons.length > 100) this.state.lessons = this.state.lessons.slice(0, 100);
    }
    task.updatedAt = new Date().toISOString();

    const emp = this.roster.find((e) => e.id === task.assignedEmployeeId);
    if (emp) emp.completedTasks += 1;

    // Promote next queued task when slot opens
    const runningCount = this.state.tasks.filter((t) => t.status === "running").length;
    if (runningCount < this.state.maxConcurrency) {
      const priRank = { critical: 0, high: 1, normal: 2, low: 3 };
      const next = this.state.tasks
        .filter((t) => t.status === "queued")
        .sort((a, b) => priRank[a.priority] - priRank[b.priority])[0];
      if (next) {
        next.status = "running";
        next.updatedAt = new Date().toISOString();
      }
    }

    this.save();
    return { ...task };
  }

  public getOverview() {
    const running = this.state.tasks.filter((t) => t.status === "running").length;
    const queued = this.state.tasks.filter((t) => t.status === "queued").length;
    const pendingApprovals = this.state.tasks.filter((t) => t.approvalStatus === "pending");
    return {
      totalEmployees: this.roster.length,
      departmentCount: WORKFORCE_DEPARTMENTS.length,
      maxConcurrency: this.state.maxConcurrency,
      scheduler: {
        running,
        queued,
        pendingApprovalsCount: pendingApprovals.length,
        completedCount: this.state.tasks.filter((t) => t.status === "completed").length
      },
      departments: WORKFORCE_DEPARTMENTS.map((d) => ({
        id: d.id,
        name: d.name,
        headcount: d.headcount,
        teamCount: d.teamNames.length,
        modelPreference: d.modelPreference,
        knowledgeScope: d.knowledgeScope
      })),
      pendingApprovals: pendingApprovals.slice(0, 30),
      recentTasks: this.state.tasks.slice(0, 40),
      lessons: this.state.lessons.slice(0, 20),
      independenceRoadmap: INDEPENDENCE_ROADMAP
    };
  }
}

export const virtualWorkforce = new VirtualWorkforceOrchestrator();
