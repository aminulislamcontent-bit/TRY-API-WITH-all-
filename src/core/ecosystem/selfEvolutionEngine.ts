/**
 * Governed Self-Evolution, Voyager Skill Library & Super-Admin Action Engine.
 *
 * Implements the foundational agent research curriculum cleanly and safely on
 * top of ALO's free-tier / local gateway:
 * - ReAct, LLMCompiler, ReWOO, Tree of Thoughts, CodeAct pattern routing
 * - External verification rule (Huang et al. 2023, arXiv:2310.01798):
 *   AI proposals NEVER rewrite live core security/auth files silently. Every
 *   evolution goes through: Proposal -> Redline & Static Safety Gate -> Diff
 *   Preview -> External Check -> Human Approval -> Versioned Skill Promotion
 *   with 1-click atomic rollback.
 * - Reflexion lessons bank + Lost-in-the-Middle context packing (head + tail).
 * - Governed Super-Admin Action Queue: strictly allowlisted ecosystem actions
 *   with dry-run preview, human approval gate, and immutable audit logging.
 */
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { appendAuditLog } from "../gateway/gatewayStore";
import { securityCommandCenter, FeatureFlags } from "./securityCommandCenter";
import { virtualWorkforce } from "./virtualWorkforce";
import { normalizedQuotaLedger } from "./quotaLedger";

export interface ResearchArchitecturePattern {
  id: string;
  name: string;
  year: string;
  url: string;
  bestFor: string;
  roleInAlo: string;
  costProfile: "free_local" | "low_token" | "multi_branch";
}

export const RESEARCH_PATTERNS: ResearchArchitecturePattern[] = [
  {
    id: "react",
    name: "ReAct",
    year: "2022",
    url: "https://arxiv.org/abs/2210.03629",
    bestFor: "Interactive tool use & diagnostics",
    roleInAlo: "Thought -> Action -> Observation loop across MCP and gateway tools.",
    costProfile: "free_local"
  },
  {
    id: "llmcompiler",
    name: "LLMCompiler",
    year: "2023",
    url: "https://arxiv.org/abs/2312.04511",
    bestFor: "Parallel multi-tool execution",
    roleInAlo: "DAG planner firing independent lookups concurrently to cut latency.",
    costProfile: "low_token"
  },
  {
    id: "rewoo",
    name: "ReWOO",
    year: "2023",
    url: "https://arxiv.org/abs/2305.18323",
    bestFor: "Free-tier token savings",
    roleInAlo: "Decoupled Plan / Worker / Solver stages eliminating repeated prompt context.",
    costProfile: "low_token"
  },
  {
    id: "tot",
    name: "Tree of Thoughts",
    year: "2023",
    url: "https://arxiv.org/abs/2305.10601",
    bestFor: "Architecture & hard debugging",
    roleInAlo: "Branch scoring and backtracking before proposing a skill or admin action.",
    costProfile: "multi_branch"
  },
  {
    id: "codeact",
    name: "CodeAct",
    year: "2024",
    url: "https://arxiv.org/abs/2402.01030",
    bestFor: "Typed executable workflows",
    roleInAlo: "Generates reviewable code proposals checked by static scan and tests.",
    costProfile: "free_local"
  },
  {
    id: "external_verify",
    name: "External Verification Rule",
    year: "2023",
    url: "https://arxiv.org/abs/2310.01798",
    bestFor: "Safe self-correction",
    roleInAlo: "Mandates compilers, tests, static scans, and human sign-off instead of blind LLM self-edits.",
    costProfile: "free_local"
  },
  {
    id: "self_refine",
    name: "Self-Refine",
    year: "2023",
    url: "https://arxiv.org/abs/2303.17651",
    bestFor: "Iterative quality uplift",
    roleInAlo: "Revises drafts strictly against explicit external check findings.",
    costProfile: "low_token"
  },
  {
    id: "reflexion",
    name: "Reflexion",
    year: "2023",
    url: "https://arxiv.org/abs/2303.11366",
    bestFor: "Cross-session learning",
    roleInAlo: "Stores verified failure/fix lessons without changing model weights.",
    costProfile: "free_local"
  },
  {
    id: "lost_in_middle",
    name: "Lost in the Middle",
    year: "2023",
    url: "https://arxiv.org/abs/2307.03172",
    bestFor: "Long-context accuracy",
    roleInAlo: "Pins core rules at the prompt head and latest verified lessons at the tail.",
    costProfile: "free_local"
  },
  {
    id: "memgpt",
    name: "MemGPT",
    year: "2023",
    url: "https://arxiv.org/abs/2310.08560",
    bestFor: "Persistent tiered memory",
    roleInAlo: "Separates working state, recall history, and archival skill records.",
    costProfile: "free_local"
  },
  {
    id: "voyager",
    name: "Voyager",
    year: "2023",
    url: "https://arxiv.org/abs/2305.16291",
    bestFor: "Skill evolution library",
    roleInAlo: "Promotes verified, approved proposals into versioned reusable skills.",
    costProfile: "free_local"
  },
  {
    id: "generative_agents",
    name: "Generative Agents",
    year: "2023",
    url: "https://arxiv.org/abs/2304.03442",
    bestFor: "Virtual office coordination",
    roleInAlo: "Memory stream + reflection powering the 2,000-employee scheduler.",
    costProfile: "free_local"
  },
  {
    id: "a2a_mcp",
    name: "A2A & MCP Interoperability",
    year: "2026",
    url: "https://a2a-protocol.org/latest/topics/a2a-and-mcp/",
    bestFor: "Managed multi-agent handoffs",
    roleInAlo: "Separates agent delegation (A2A) from scoped tool access (MCP) per 2026 guides.",
    costProfile: "free_local"
  }
];

export type EvolutionRiskLevel = "low" | "medium" | "high" | "critical";
export type ProposalStatus =
  | "pending_review"
  | "blocked_redline"
  | "blocked_safety"
  | "approved_applied"
  | "rejected"
  | "rolled_back";

export interface SafetyFinding {
  rule: string;
  severity: "warn" | "block";
  message: string;
}

export interface DiffLine {
  type: "context" | "add" | "remove";
  text: string;
}

export interface CodeEvolutionProposal {
  id: string;
  slug: string;
  title: string;
  targetPath: string;
  patternId: string;
  rationale: string;
  proposedCode: string;
  previousCode: string;
  diff: DiffLine[];
  additions: number;
  deletions: number;
  sha256: string;
  riskLevel: EvolutionRiskLevel;
  safetyFindings: SafetyFinding[];
  externalVerificationNote: string;
  status: ProposalStatus;
  createdAt: string;
  updatedAt: string;
  decidedBy?: string;
}

export interface EvolvedSkillVersion {
  slug: string;
  title: string;
  version: number;
  targetPath: string;
  code: string;
  sha256: string;
  patternId: string;
  proposalId: string;
  previousVersionCode?: string;
  promotedAt: string;
}

export type AllowedAdminActionType =
  | "toggle_feature_flag"
  | "set_workforce_concurrency"
  | "reset_quota_bucket"
  | "enqueue_workforce_task"
  | "pause_flag_for_audit";

export interface AdminControlProposal {
  id: string;
  actionType: AllowedAdminActionType | string;
  title: string;
  params: Record<string, any>;
  riskLevel: EvolutionRiskLevel;
  dryRunPreview: string;
  status: "awaiting_approval" | "blocked_policy" | "executed" | "rejected";
  resultSummary?: string;
  createdAt: string;
  updatedAt: string;
}

export interface ReflexionLesson {
  id: string;
  source: string;
  pattern: string;
  lesson: string;
  verifiedByExternalCheck: boolean;
  createdAt: string;
}

interface EvolutionStoreFile {
  version: number;
  proposals: CodeEvolutionProposal[];
  skills: EvolvedSkillVersion[];
  adminActions: AdminControlProposal[];
  lessons: ReflexionLesson[];
}

const STORE_PATH = path.join(process.cwd(), "tmp", "self_evolution_store.json");
const SKILLS_DIR = path.join(process.cwd(), "tmp", "evolved_skills");

const PROTECTED_PATH_PATTERNS: RegExp[] = [
  /(^|\/)\.\.(\/|$)/,
  /^\/?src\/core\/security(\/|$)/i,
  /credentialvault/i,
  /encryption\.ts$/i,
  /auth\.ts$/i,
  /gatewaystore\.ts$/i,
  /^\/?server\.ts$/i,
  /^\/?package(-lock)?\.json$/i,
  /firestore\.rules$/i,
  /(^|\/)\.env/i,
  /\.git(\/|$)/i
];

const ALLOWED_TARGET_PREFIXES = ["skills/", "src/core/skills/", "tmp/evolved_skills/", "tests/"];

const STATIC_SAFETY_RULES: Array<{ rule: string; regex: RegExp; severity: "warn" | "block"; message: string }> = [
  { rule: "no-eval", regex: /\beval\s*\(/, severity: "block", message: "Dynamic eval() execution is forbidden." },
  { rule: "no-new-function", regex: /\bnew\s+Function\b/, severity: "block", message: "Dynamic Function constructor is forbidden." },
  { rule: "no-child-process", regex: /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(/, severity: "block", message: "Direct shell/process spawning is blocked in evolved skills." },
  { rule: "no-secret-env", regex: /process\.env\.(ALO_MASTER_KEY|ALO_ADMIN_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY)/, severity: "block", message: "Reading master keys or upstream credentials directly is blocked." },
  { rule: "no-fs-delete", regex: /\b(unlinkSync|rmSync|rmdirSync)\s*\(/, severity: "block", message: "Destructive filesystem deletion is blocked." },
  { rule: "no-proto-pollution", regex: /__proto__|constructor\.prototype/, severity: "block", message: "Prototype mutation pattern detected." },
  { rule: "no-raw-html", regex: /dangerouslySetInnerHTML|innerHTML\s*=/, severity: "warn", message: "Avoid raw HTML injection; use safe framework rendering." },
  { rule: "env-access", regex: /\bprocess\.env\b/, severity: "warn", message: "Environment variable access requires manual review." }
];

const BLOCKED_ADMIN_ACTIONS = new Set([
  "disable_auth",
  "delete_all_keys",
  "export_secrets",
  "rotate_master_key",
  "run_shell",
  "modify_security_rules"
]);

const ALLOWED_FEATURE_FLAGS = new Set<keyof FeatureFlags>([
  "normalizedQuotaLedger",
  "smartRotationBalancer",
  "sectorQuotaLoops",
  "commDepartments",
  "virtualWorkforce2000",
  "whiteLabelMasking",
  "onlineFreeTierScout",
  "securityCommandCenter"
]);

export function sanitizeSlug(input: string): string {
  return String(input || "skill")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "evolved-skill";
}

export function isProtectedEvolutionPath(targetPath: string): { protected: boolean; reason?: string } {
  const normalized = String(targetPath || "").trim().replace(/\\/g, "/");
  if (!normalized) return { protected: true, reason: "Target path is empty." };
  for (const re of PROTECTED_PATH_PATTERNS) {
    if (re.test(normalized)) {
      return {
        protected: true,
        reason: `Protected redline path (${normalized}). Core security, auth, secrets, server, and dependency files cannot be rewritten by the AI.`
      };
    }
  }
  const cleanRel = normalized.replace(/^\/+/, "");
  const allowed = ALLOWED_TARGET_PREFIXES.some((prefix) => cleanRel.startsWith(prefix));
  if (!allowed) {
    return {
      protected: true,
      reason: `Target must live inside an isolated evolution scope (${ALLOWED_TARGET_PREFIXES.join(", ")}).`
    };
  }
  return { protected: false };
}

export function scanProposedCode(code: string): SafetyFinding[] {
  const findings: SafetyFinding[] = [];
  for (const r of STATIC_SAFETY_RULES) {
    if (r.regex.test(code)) {
      findings.push({ rule: r.rule, severity: r.severity, message: r.message });
    }
  }
  return findings;
}

export function computeSimpleDiff(previousCode: string, nextCode: string): {
  diff: DiffLine[];
  additions: number;
  deletions: number;
} {
  const prevLines = previousCode ? previousCode.split("\n") : [];
  const nextLines = nextCode ? nextCode.split("\n") : [];
  const maxLen = Math.max(prevLines.length, nextLines.length);
  const diff: DiffLine[] = [];
  let additions = 0;
  let deletions = 0;

  for (let i = 0; i < maxLen && diff.length < 180; i++) {
    const a = prevLines[i];
    const b = nextLines[i];
    if (a === b) {
      if (a !== undefined) diff.push({ type: "context", text: a });
    } else {
      if (a !== undefined) {
        diff.push({ type: "remove", text: a });
        deletions += 1;
      }
      if (b !== undefined) {
        diff.push({ type: "add", text: b });
        additions += 1;
      }
    }
  }
  return { diff, additions, deletions };
}

/**
 * Lost-in-the-Middle (arXiv:2307.03172) context packer:
 * Pins core safety invariants at the START, summarizes middle items, and pins
 * newest externally verified Reflexion lessons at the END.
 */
export function packContextLostInMiddle(params: {
  coreRules: string[];
  middleItems: string[];
  verifiedLessons: string[];
  maxMiddle?: number;
}): { packed: string; omittedMiddleCount: number } {
  const maxMid = Math.max(0, params.maxMiddle ?? 6);
  const keptMiddle = params.middleItems.slice(0, maxMid);
  const omittedMiddleCount = Math.max(0, params.middleItems.length - keptMiddle.length);
  const sections = [
    "### CORE INVARIANTS (HEAD ANCHOR)",
    ...params.coreRules.map((r) => `- ${r}`),
    "",
    "### WORKING CONTEXT",
    ...keptMiddle.map((m) => `- ${m}`),
    ...(omittedMiddleCount > 0 ? [`- (${omittedMiddleCount} lower-priority items compacted)`] : []),
    "",
    "### VERIFIED LESSONS (TAIL ANCHOR)",
    ...params.verifiedLessons.map((l) => `- ${l}`)
  ];
  return { packed: sections.join("\n"), omittedMiddleCount };
}

export class SelfEvolutionEngine {
  private state: EvolutionStoreFile;
  private filePath: string;
  private persistEnabled: boolean;

  constructor(opts?: { filePath?: string; persist?: boolean }) {
    this.filePath = opts?.filePath || STORE_PATH;
    this.persistEnabled = opts?.persist !== false;
    this.state = this.load();
  }

  private load(): EvolutionStoreFile {
    if (this.persistEnabled) {
      try {
        if (fs.existsSync(this.filePath)) {
          const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
          if (parsed && Array.isArray(parsed.proposals)) {
            return {
              version: 1,
              proposals: parsed.proposals.slice(0, 120),
              skills: Array.isArray(parsed.skills) ? parsed.skills.slice(0, 120) : [],
              adminActions: Array.isArray(parsed.adminActions) ? parsed.adminActions.slice(0, 120) : [],
              lessons: Array.isArray(parsed.lessons) ? parsed.lessons.slice(0, 120) : []
            };
          }
        }
      } catch {
        // Initialize cleanly
      }
    }
    return {
      version: 1,
      proposals: [],
      skills: [],
      adminActions: [],
      lessons: [
        {
          id: "lsn-seed-verify",
          source: "arXiv:2310.01798",
          pattern: "external_verify",
          lesson: "Always verify proposed code changes with static checks, tests, and human review before promotion.",
          verifiedByExternalCheck: true,
          createdAt: new Date().toISOString()
        },
        {
          id: "lsn-seed-middle",
          source: "arXiv:2307.03172",
          pattern: "lost_in_middle",
          lesson: "Place non-negotiable safety rules at the head of prompts and latest verified lessons at the tail.",
          verifiedByExternalCheck: true,
          createdAt: new Date().toISOString()
        }
      ]
    };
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

  private writeSkillArtifact(skill: EvolvedSkillVersion): void {
    if (!this.persistEnabled) return;
    try {
      if (!fs.existsSync(SKILLS_DIR)) fs.mkdirSync(SKILLS_DIR, { recursive: true });
      const safeName = sanitizeSlug(skill.slug);
      const outPath = path.join(SKILLS_DIR, `${safeName}.json`);
      fs.writeFileSync(outPath, JSON.stringify(skill, null, 2), "utf8");
    } catch {
      // Non-fatal
    }
  }

  public recommendPattern(taskDescription: string): ResearchArchitecturePattern {
    const q = String(taskDescription || "").toLowerCase();
    if (/parallel|concurrent|dag|batch/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "llmcompiler")!;
    if (/token|cheap|free|quota|save/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "rewoo")!;
    if (/architect|complex|branch|trade.?off/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "tot")!;
    if (/code|script|rewrite|skill|patch|evolve/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "codeact")!;
    if (/memory|long|context|history/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "memgpt")!;
    if (/multi.?agent|delegate|a2a|mcp/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "a2a_mcp")!;
    if (/lesson|mistake|retry|learn/.test(q)) return RESEARCH_PATTERNS.find((p) => p.id === "reflexion")!;
    return RESEARCH_PATTERNS.find((p) => p.id === "react")!;
  }

  public submitCodeProposal(input: {
    title: string;
    targetPath: string;
    proposedCode: string;
    rationale?: string;
    patternId?: string;
  }): CodeEvolutionProposal {
    const title = String(input.title || "Untitled Skill Proposal").trim().slice(0, 120);
    const targetPath = String(input.targetPath || "skills/custom-skill.ts").trim();
    const proposedCode = String(input.proposedCode || "").slice(0, 24_000);
    const slug = sanitizeSlug(path.basename(targetPath, path.extname(targetPath)) || title);
    const existingSkill = this.state.skills.find((s) => s.slug === slug);
    const previousCode = existingSkill?.code || "";

    const pathCheck = isProtectedEvolutionPath(targetPath);
    const safetyFindings = scanProposedCode(proposedCode);
    const hasBlock = safetyFindings.some((f) => f.severity === "block");
    const hasWarn = safetyFindings.some((f) => f.severity === "warn");

    let status: ProposalStatus = "pending_review";
    let riskLevel: EvolutionRiskLevel = "low";
    let externalVerificationNote = "Passed static redline and safety scan. Awaiting human approval before promotion.";

    if (pathCheck.protected) {
      status = "blocked_redline";
      riskLevel = "critical";
      externalVerificationNote = pathCheck.reason || "Blocked by immutable path redline.";
    } else if (hasBlock) {
      status = "blocked_safety";
      riskLevel = "high";
      externalVerificationNote = "Blocked by static safety scanner. Remove flagged constructs and resubmit.";
    } else if (hasWarn) {
      riskLevel = "medium";
      externalVerificationNote = "Passed hard blocks with review warnings. Verify manually before approval.";
    }

    const { diff, additions, deletions } = computeSimpleDiff(previousCode, proposedCode);
    const sha256 = crypto.createHash("sha256").update(proposedCode).digest("hex").slice(0, 16);
    const now = new Date().toISOString();

    const proposal: CodeEvolutionProposal = {
      id: `evo-${crypto.randomBytes(4).toString("hex")}`,
      slug,
      title,
      targetPath,
      patternId: input.patternId || this.recommendPattern(`${title} ${input.rationale || ""}`).id,
      rationale: String(input.rationale || "Proposed skill improvement under external verification.").slice(0, 400),
      proposedCode,
      previousCode,
      diff,
      additions,
      deletions,
      sha256,
      riskLevel,
      safetyFindings,
      externalVerificationNote,
      status,
      createdAt: now,
      updatedAt: now
    };

    this.state.proposals.unshift(proposal);
    if (this.state.proposals.length > 120) this.state.proposals = this.state.proposals.slice(0, 120);
    this.save();
    return proposal;
  }

  public decideCodeProposal(id: string, approve: boolean, actor = "admin"): {
    ok: boolean;
    error?: string;
    proposal?: CodeEvolutionProposal;
    skill?: EvolvedSkillVersion;
  } {
    const prop = this.state.proposals.find((p) => p.id === id);
    if (!prop) return { ok: false, error: "Proposal not found." };
    if (prop.status === "blocked_redline" || prop.status === "blocked_safety") {
      return { ok: false, error: prop.externalVerificationNote };
    }
    if (prop.status !== "pending_review") {
      return { ok: false, error: `Proposal is already ${prop.status}.` };
    }

    const now = new Date().toISOString();
    prop.updatedAt = now;
    prop.decidedBy = actor;

    if (!approve) {
      prop.status = "rejected";
      this.addLesson({
        source: prop.id,
        pattern: "reflexion",
        lesson: `Rejected evolution "${prop.title}" (${prop.targetPath}) during human review.`,
        verifiedByExternalCheck: true
      });
      this.save();
      return { ok: true, proposal: prop };
    }

    prop.status = "approved_applied";
    const existingIdx = this.state.skills.findIndex((s) => s.slug === prop.slug);
    const prev = existingIdx >= 0 ? this.state.skills[existingIdx] : undefined;
    const skill: EvolvedSkillVersion = {
      slug: prop.slug,
      title: prop.title,
      version: (prev?.version || 0) + 1,
      targetPath: prop.targetPath,
      code: prop.proposedCode,
      sha256: prop.sha256,
      patternId: prop.patternId,
      proposalId: prop.id,
      previousVersionCode: prev?.code,
      promotedAt: now
    };
    if (existingIdx >= 0) this.state.skills[existingIdx] = skill;
    else this.state.skills.unshift(skill);

    this.writeSkillArtifact(skill);
    this.addLesson({
      source: prop.id,
      pattern: "voyager",
      lesson: `Promoted verified skill "${skill.title}" v${skill.version} (${skill.sha256}).`,
      verifiedByExternalCheck: true
    });
    this.save();
    return { ok: true, proposal: prop, skill };
  }

  public rollbackProposal(id: string): { ok: boolean; error?: string; proposal?: CodeEvolutionProposal } {
    const prop = this.state.proposals.find((p) => p.id === id);
    if (!prop) return { ok: false, error: "Proposal not found." };
    if (prop.status !== "approved_applied") {
      return { ok: false, error: "Only approved & applied proposals can be rolled back." };
    }

    const now = new Date().toISOString();
    prop.status = "rolled_back";
    prop.updatedAt = now;

    const skillIdx = this.state.skills.findIndex((s) => s.slug === prop.slug);
    if (skillIdx >= 0) {
      const current = this.state.skills[skillIdx];
      if (current.previousVersionCode !== undefined && current.version > 1) {
        const reverted: EvolvedSkillVersion = {
          ...current,
          version: current.version + 1,
          code: current.previousVersionCode,
          sha256: crypto.createHash("sha256").update(current.previousVersionCode).digest("hex").slice(0, 16),
          promotedAt: now
        };
        this.state.skills[skillIdx] = reverted;
        this.writeSkillArtifact(reverted);
      } else {
        this.state.skills.splice(skillIdx, 1);
      }
    }

    this.addLesson({
      source: prop.id,
      pattern: "reflexion",
      lesson: `Rolled back "${prop.title}" (${prop.targetPath}) cleanly to prior verified state.`,
      verifiedByExternalCheck: true
    });
    this.save();
    return { ok: true, proposal: prop };
  }

  public proposeAdminAction(input: {
    actionType: string;
    title?: string;
    params?: Record<string, any>;
  }): AdminControlProposal {
    const actionType = String(input.actionType || "").trim();
    const params = input.params && typeof input.params === "object" ? input.params : {};
    const now = new Date().toISOString();

    if (BLOCKED_ADMIN_ACTIONS.has(actionType)) {
      const blocked: AdminControlProposal = {
        id: `adm-${crypto.randomBytes(4).toString("hex")}`,
        actionType,
        title: String(input.title || actionType).slice(0, 100),
        params: {},
        riskLevel: "critical",
        dryRunPreview: `Blocked by immutable governance policy: "${actionType}" cannot be delegated to AI control.`,
        status: "blocked_policy",
        createdAt: now,
        updatedAt: now
      };
      this.state.adminActions.unshift(blocked);
      this.save();
      return blocked;
    }

    let riskLevel: EvolutionRiskLevel = "medium";
    let dryRunPreview = "";
    let status: AdminControlProposal["status"] = "awaiting_approval";

    if (actionType === "toggle_feature_flag") {
      const flag = String(params.flag || "") as keyof FeatureFlags;
      if (!ALLOWED_FEATURE_FLAGS.has(flag)) {
        status = "blocked_policy";
        riskLevel = "high";
        dryRunPreview = `Blocked: unknown feature flag "${flag}".`;
      } else {
        const current = securityCommandCenter.getFlags()[flag];
        const nextVal = Boolean(params.value);
        riskLevel = flag === "whiteLabelMasking" || flag === "securityCommandCenter" ? "high" : "low";
        dryRunPreview = `Feature flag "${flag}": ${current ? "ON" : "OFF"} -> ${nextVal ? "ON" : "OFF"}`;
      }
    } else if (actionType === "set_workforce_concurrency") {
      const current = virtualWorkforce.getOverview().maxConcurrency;
      const target = Math.min(50, Math.max(1, Math.round(Number(params.maxConcurrency || 8))));
      riskLevel = target > 20 ? "high" : "low";
      dryRunPreview = `Virtual office maxConcurrency: ${current} -> ${target} simultaneous agents`;
    } else if (actionType === "reset_quota_bucket") {
      const bucketId = String(params.bucketId || "").trim();
      if (!bucketId) {
        status = "blocked_policy";
        dryRunPreview = "Blocked: bucketId is required.";
      } else {
        riskLevel = "medium";
        dryRunPreview = `Roll over quota bucket "${bucketId}" to next cycle (used -> 0, audit logged).`;
      }
    } else if (actionType === "enqueue_workforce_task") {
      riskLevel = "low";
      dryRunPreview = `Enqueue task "${String(params.title || "Audit").slice(0, 60)}" to department "${String(params.departmentId || "discovery")}".`;
    } else if (actionType === "pause_flag_for_audit") {
      const target = params.flag === "commDepartments" ? "commDepartments" : "onlineFreeTierScout";
      riskLevel = "low";
      dryRunPreview = `Pause "${target}" (set OFF) for manual inspection.`;
    } else {
      status = "blocked_policy";
      riskLevel = "high";
      dryRunPreview = `Blocked: action "${actionType}" is not in the super-admin allowlist.`;
    }

    const action: AdminControlProposal = {
      id: `adm-${crypto.randomBytes(4).toString("hex")}`,
      actionType,
      title: String(input.title || dryRunPreview.slice(0, 64)).slice(0, 120),
      params,
      riskLevel,
      dryRunPreview,
      status,
      createdAt: now,
      updatedAt: now
    };
    this.state.adminActions.unshift(action);
    if (this.state.adminActions.length > 120) this.state.adminActions = this.state.adminActions.slice(0, 120);
    this.save();
    return action;
  }

  public decideAdminAction(id: string, approve: boolean): {
    ok: boolean;
    error?: string;
    action?: AdminControlProposal;
  } {
    const action = this.state.adminActions.find((a) => a.id === id);
    if (!action) return { ok: false, error: "Admin action proposal not found." };
    if (action.status !== "awaiting_approval") {
      return { ok: false, error: `Action cannot be decided in status "${action.status}".` };
    }

    const now = new Date().toISOString();
    action.updatedAt = now;

    if (!approve) {
      action.status = "rejected";
      action.resultSummary = "Rejected by human super admin.";
      appendAuditLog({
        action: "evolution.admin_reject",
        actor: "admin",
        targetType: "gateway",
        targetId: action.id,
        summary: `Rejected AI super-admin proposal: ${action.title}`,
        status: "ok"
      });
      this.save();
      return { ok: true, action };
    }

    try {
      if (action.actionType === "toggle_feature_flag") {
        const flag = String(action.params.flag) as keyof FeatureFlags;
        securityCommandCenter.updateFlags({ [flag]: Boolean(action.params.value) });
        action.resultSummary = `Set ${flag} to ${Boolean(action.params.value) ? "ON" : "OFF"}.`;
      } else if (action.actionType === "set_workforce_concurrency") {
        const applied = virtualWorkforce.setMaxConcurrency(Number(action.params.maxConcurrency || 8));
        action.resultSummary = `Updated maxConcurrency to ${applied}.`;
      } else if (action.actionType === "reset_quota_bucket") {
        const updated = normalizedQuotaLedger.resetBucketNow(String(action.params.bucketId));
        if (!updated) throw new Error(`Bucket "${action.params.bucketId}" not found.`);
        action.resultSummary = `Rolled over bucket ${updated.id} (next reset: ${updated.reset_at || "none"}).`;
      } else if (action.actionType === "enqueue_workforce_task") {
        const task = virtualWorkforce.enqueueTask({
          title: String(action.params.title || "Supervised Task"),
          departmentId: String(action.params.departmentId || "discovery"),
          priority: "normal",
          restricted: false
        });
        action.resultSummary = `Enqueued task ${task.id} (${task.status}).`;
      } else if (action.actionType === "pause_flag_for_audit") {
        const flag: keyof FeatureFlags =
          action.params.flag === "commDepartments" ? "commDepartments" : "onlineFreeTierScout";
        securityCommandCenter.updateFlags({ [flag]: false });
        action.resultSummary = `Paused ${flag} for audit.`;
      } else {
        throw new Error(`Unsupported action type: ${action.actionType}`);
      }

      action.status = "executed";
      appendAuditLog({
        action: "evolution.admin_execute",
        actor: "admin",
        targetType: "gateway",
        targetId: action.id,
        summary: `Approved & executed AI super-admin action: ${action.title} -> ${action.resultSummary}`,
        status: "ok"
      });
      this.save();
      return { ok: true, action };
    } catch (err: any) {
      return { ok: false, error: err?.message || "Execution failed." };
    }
  }

  public addLesson(input: Omit<ReflexionLesson, "id" | "createdAt">): ReflexionLesson {
    const lesson: ReflexionLesson = {
      id: `lsn-${crypto.randomBytes(3).toString("hex")}`,
      source: String(input.source || "manual").slice(0, 48),
      pattern: String(input.pattern || "reflexion").slice(0, 32),
      lesson: String(input.lesson || "").slice(0, 260),
      verifiedByExternalCheck: Boolean(input.verifiedByExternalCheck),
      createdAt: new Date().toISOString()
    };
    this.state.lessons.unshift(lesson);
    if (this.state.lessons.length > 120) this.state.lessons = this.state.lessons.slice(0, 120);
    return lesson;
  }

  public getSnapshot() {
    const contextPack = packContextLostInMiddle({
      coreRules: [
        "Core security, auth, encryption keys, and dependencies are strictly immutable.",
        "Every code evolution requires static scan + external verification + human approval.",
        "Super-admin actions execute only from the explicit allowlist after dry-run review."
      ],
      middleItems: this.state.proposals.slice(0, 8).map((p) => `${p.title} [${p.status}]`),
      verifiedLessons: this.state.lessons.slice(0, 4).map((l) => l.lesson)
    });

    return {
      patterns: RESEARCH_PATTERNS,
      proposals: this.state.proposals.slice(0, 50),
      skills: this.state.skills.slice(0, 50),
      adminActions: this.state.adminActions.slice(0, 50),
      lessons: this.state.lessons.slice(0, 30),
      contextPreview: contextPack,
      summary: {
        totalPatterns: RESEARCH_PATTERNS.length,
        pendingProposals: this.state.proposals.filter((p) => p.status === "pending_review").length,
        blockedProposals: this.state.proposals.filter(
          (p) => p.status === "blocked_redline" || p.status === "blocked_safety"
        ).length,
        promotedSkills: this.state.skills.length,
        pendingAdminActions: this.state.adminActions.filter((a) => a.status === "awaiting_approval").length,
        blockedAdminActions: this.state.adminActions.filter((a) => a.status === "blocked_policy").length
      },
      protectedScopes: ["src/core/security/", "gatewayStore.ts", "server.ts", "package.json", ".env*"],
      allowedEvolutionScopes: ALLOWED_TARGET_PREFIXES
    };
  }
}

export const selfEvolutionEngine = new SelfEvolutionEngine();
