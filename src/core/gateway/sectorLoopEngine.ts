import fs from "fs";
import path from "path";
import crypto from "crypto";
import { outboundFetch } from "../security/outboundTransport";
import { redactSecretsInText } from "../security/redact";

export type ResourceSector =
  | "coding"
  | "api"
  | "sms"
  | "email"
  | "media"
  | "search"
  | "hosting";

export type RenewalCycle = "daily" | "weekly" | "monthly";
export type QuotaUnit = "tokens" | "requests" | "sms" | "emails" | "credits";

export interface SectorProviderNode {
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
  lastUsedAt?: string;
}

export interface SectorLoopEvent {
  id: string;
  timestamp: string;
  sector: ResourceSector;
  fromNode: string;
  toNode: string;
  reason: "quota_exhausted" | "cycle_reset" | "manual_switch";
}

export interface ScoutDiscoveryItem {
  name: string;
  url: string;
  stars: number;
  description: string;
  category: string;
  updatedAt: string;
}

export interface BrandingConfig {
  whiteLabelMasking: boolean;
  publicBrandDomain: string;
  publicBrandName: string;
}

export interface SelfTrainingStats {
  capturedSamples: number;
  distillationReadyBatches: number;
  lastCapturedAt?: string;
  targetSamplesPerCycle: number;
}

interface SectorStoreFile {
  branding: BrandingConfig;
  nodes: SectorProviderNode[];
  events: SectorLoopEvent[];
  scoutCache: {
    lastRunAt?: string;
    status: "idle" | "ok" | "error";
    error?: string;
    items: ScoutDiscoveryItem[];
  };
  training: SelfTrainingStats;
}

const STORE_FILE = path.join(process.cwd(), "tmp", "sector_quota_loops.json");
const MAX_EVENTS = 60;

function computeNextReset(cycle: RenewalCycle, fromMs = Date.now()): string {
  const days = cycle === "daily" ? 1 : cycle === "weekly" ? 7 : 30;
  return new Date(fromMs + days * 24 * 60 * 60 * 1000).toISOString();
}

function defaultNodes(): SectorProviderNode[] {
  return [
    // CODING sector loop
    {
      id: "sec-code-openrouter",
      sector: "coding",
      name: "OpenRouter Free Models Pool",
      providerKey: "openrouter",
      renewalCycle: "daily",
      quotaLimit: 200,
      quotaUnit: "requests",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://openrouter.ai/models",
      notes: "Free coding/chat models with daily request reset."
    },
    {
      id: "sec-code-groq",
      sector: "coding",
      name: "Groq Free Developer Tier",
      providerKey: "groq",
      renewalCycle: "daily",
      quotaLimit: 500000,
      quotaUnit: "tokens",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 2,
      enabled: true,
      sourceUrl: "https://console.groq.com",
      notes: "High-speed LPU inference loop backup."
    },
    {
      id: "sec-code-cerebras",
      sector: "coding",
      name: "Cerebras Free Tier",
      providerKey: "cerebras",
      renewalCycle: "daily",
      quotaLimit: 1000000,
      quotaUnit: "tokens",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 3,
      enabled: true,
      sourceUrl: "https://cloud.cerebras.ai",
      notes: "Fast daily token allocation for coding tasks."
    },
    // API (General LLM) sector loop
    {
      id: "sec-api-gemini",
      sector: "api",
      name: "Google Gemini AI Studio Free",
      providerKey: "google",
      renewalCycle: "daily",
      quotaLimit: 1500,
      quotaUnit: "requests",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://aistudio.google.com",
      notes: "Primary daily API quota loop."
    },
    {
      id: "sec-api-mistral",
      sector: "api",
      name: "Mistral Experiment Free Tier",
      providerKey: "mistral",
      renewalCycle: "monthly",
      quotaLimit: 1000000,
      quotaUnit: "tokens",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 2,
      enabled: true,
      sourceUrl: "https://console.mistral.ai",
      notes: "Monthly rollover token backup."
    },
    {
      id: "sec-api-gonka",
      sector: "api",
      name: "Gonka Broker Free Allowance",
      providerKey: "custom-gonka",
      renewalCycle: "monthly",
      quotaLimit: 1000000,
      quotaUnit: "tokens",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 3,
      enabled: true,
      sourceUrl: "https://gonkabroker.com",
      notes: "Decentralized GPU free token tier (free-for.dev)."
    },
    // SMS sector loop
    {
      id: "sec-sms-textbelt",
      sector: "sms",
      name: "Textbelt Free Daily SMS",
      providerKey: "textbelt",
      renewalCycle: "daily",
      quotaLimit: 1,
      quotaUnit: "sms",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://textbelt.com",
      notes: "1 free test SMS/day per IP; pair with WhatsApp/Telegram bots."
    },
    {
      id: "sec-sms-botsapp",
      sector: "sms",
      name: "Self-Hosted WhatsApp Bot Relay (BotsApp)",
      providerKey: "botsapp",
      renewalCycle: "monthly",
      quotaLimit: 10000,
      quotaUnit: "sms",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 2,
      enabled: true,
      sourceUrl: "https://github.com/Prince-Mendiratta/BotsApp",
      notes: "Zero-fee self-hosted messaging notification channel."
    },
    // EMAIL sector loop
    {
      id: "sec-email-resend",
      sector: "email",
      name: "Resend Free Tier",
      providerKey: "resend",
      renewalCycle: "monthly",
      quotaLimit: 3000,
      quotaUnit: "emails",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://resend.com",
      notes: "100 emails/day, 3,000/month transactional free tier."
    },
    {
      id: "sec-email-brevo",
      sector: "email",
      name: "Brevo Free SMTP",
      providerKey: "brevo",
      renewalCycle: "daily",
      quotaLimit: 300,
      quotaUnit: "emails",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 2,
      enabled: true,
      sourceUrl: "https://www.brevo.com",
      notes: "300 free emails/day overflow loop."
    },
    // MEDIA sector loop
    {
      id: "sec-media-pollinations",
      sector: "media",
      name: "Pollinations.ai Free Media API",
      providerKey: "pollinations",
      renewalCycle: "daily",
      quotaLimit: 500,
      quotaUnit: "requests",
      usedQuota: 0,
      nextResetAt: computeNextReset("daily"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://gen.pollinations.ai",
      notes: "Keyless image/media generation loop."
    },
    {
      id: "sec-media-lumenfall",
      sector: "media",
      name: "Lumenfall.ai FLUX.1 Schnell Free",
      providerKey: "lumenfall",
      renewalCycle: "monthly",
      quotaLimit: 1000,
      quotaUnit: "credits",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 2,
      enabled: true,
      sourceUrl: "https://lumenfall.ai",
      notes: "OpenAI-compatible media gateway backup."
    },
    // SEARCH sector loop
    {
      id: "sec-search-firecrawl",
      sector: "search",
      name: "Firecrawl Free Crawl Credits",
      providerKey: "firecrawl",
      renewalCycle: "monthly",
      quotaLimit: 500,
      quotaUnit: "credits",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://www.firecrawl.dev",
      notes: "Web scraping/RAG markdown extraction."
    },
    {
      id: "sec-search-tavily",
      sector: "search",
      name: "Tavily AI Search Free",
      providerKey: "tavily",
      renewalCycle: "monthly",
      quotaLimit: 1000,
      quotaUnit: "credits",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 2,
      enabled: true,
      sourceUrl: "https://tavily.com",
      notes: "1,000 monthly free AI search API credits."
    },
    // HOSTING sector loop
    {
      id: "sec-host-dokploy",
      sector: "hosting",
      name: "Dokploy Self-Hosted PaaS",
      providerKey: "dokploy",
      renewalCycle: "monthly",
      quotaLimit: 100,
      quotaUnit: "credits",
      usedQuota: 0,
      nextResetAt: computeNextReset("monthly"),
      loopOrder: 1,
      enabled: true,
      sourceUrl: "https://github.com/Dokploy/dokploy",
      notes: "Zero-fee self-hosted deployment cluster."
    }
  ];
}

const VALID_SECTORS: ResourceSector[] = [
  "coding",
  "api",
  "sms",
  "email",
  "media",
  "search",
  "hosting"
];
const VALID_CYCLES: RenewalCycle[] = ["daily", "weekly", "monthly"];
const VALID_UNITS: QuotaUnit[] = ["tokens", "requests", "sms", "emails", "credits"];

class SectorLoopEngine {
  private state: SectorStoreFile | null = null;

  private load(): SectorStoreFile {
    if (this.state) {
      this.rolloverExpiredCycles();
      return this.state;
    }
    try {
      if (fs.existsSync(STORE_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(STORE_FILE, "utf8"));
        if (parsed && Array.isArray(parsed.nodes)) {
          this.state = {
            branding: {
              whiteLabelMasking: parsed.branding?.whiteLabelMasking !== false,
              publicBrandDomain:
                typeof parsed.branding?.publicBrandDomain === "string" && parsed.branding.publicBrandDomain.trim()
                  ? parsed.branding.publicBrandDomain.trim()
                  : "api.alolabs.net",
              publicBrandName:
                typeof parsed.branding?.publicBrandName === "string" && parsed.branding.publicBrandName.trim()
                  ? parsed.branding.publicBrandName.trim()
                  : "ALO Labs Gateway"
            },
            nodes: parsed.nodes,
            events: Array.isArray(parsed.events) ? parsed.events.slice(0, MAX_EVENTS) : [],
            scoutCache: parsed.scoutCache || { status: "idle", items: [] },
            training: {
              capturedSamples: Number(parsed.training?.capturedSamples || 0),
              distillationReadyBatches: Number(parsed.training?.distillationReadyBatches || 0),
              lastCapturedAt: parsed.training?.lastCapturedAt,
              targetSamplesPerCycle: Math.max(100, Number(parsed.training?.targetSamplesPerCycle || 2000))
            }
          };
          this.rolloverExpiredCycles();
          return this.state;
        }
      }
    } catch {
      // Fallback to clean defaults
    }

    this.state = {
      branding: {
        whiteLabelMasking: true,
        publicBrandDomain: "api.alolabs.net",
        publicBrandName: "ALO Labs Gateway"
      },
      nodes: defaultNodes(),
      events: [],
      scoutCache: { status: "idle", items: [] },
      training: {
        capturedSamples: 0,
        distillationReadyBatches: 0,
        targetSamplesPerCycle: 2000
      }
    };
    this.save();
    return this.state;
  }

  private save(): void {
    if (!this.state) return;
    try {
      const dir = path.dirname(STORE_FILE);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${STORE_FILE}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), "utf8");
      fs.renameSync(tmp, STORE_FILE);
    } catch {
      // Non-fatal
    }
  }

  private rolloverExpiredCycles(): void {
    if (!this.state) return;
    const now = Date.now();
    let changed = false;
    for (const node of this.state.nodes) {
      const resetMs = Date.parse(node.nextResetAt);
      if (!Number.isFinite(resetMs) || now >= resetMs) {
        const hadUsage = node.usedQuota > 0;
        node.usedQuota = 0;
        node.nextResetAt = computeNextReset(node.renewalCycle, now);
        changed = true;
        if (hadUsage) {
          this.pushEvent({
            sector: node.sector,
            fromNode: node.name,
            toNode: node.name,
            reason: "cycle_reset"
          });
        }
      }
    }
    if (changed) this.save();
  }

  private pushEvent(ev: Omit<SectorLoopEvent, "id" | "timestamp">): void {
    if (!this.state) return;
    this.state.events.unshift({
      id: `sloop-${crypto.randomBytes(4).toString("hex")}`,
      timestamp: new Date().toISOString(),
      ...ev
    });
    if (this.state.events.length > MAX_EVENTS) {
      this.state.events = this.state.events.slice(0, MAX_EVENTS);
    }
  }

  public isWhiteLabelEnabled(): boolean {
    return this.load().branding.whiteLabelMasking;
  }

  public getBranding(): BrandingConfig {
    return { ...this.load().branding };
  }

  public updateBranding(patch: Partial<BrandingConfig>): BrandingConfig {
    const s = this.load();
    if (typeof patch.whiteLabelMasking === "boolean") {
      s.branding.whiteLabelMasking = patch.whiteLabelMasking;
    }
    if (typeof patch.publicBrandDomain === "string" && patch.publicBrandDomain.trim()) {
      s.branding.publicBrandDomain = patch.publicBrandDomain.trim().slice(0, 120);
    }
    if (typeof patch.publicBrandName === "string" && patch.publicBrandName.trim()) {
      s.branding.publicBrandName = patch.publicBrandName.trim().slice(0, 80);
    }
    this.save();
    return { ...s.branding };
  }

  public getActiveNodeForSector(sector: ResourceSector): SectorProviderNode | null {
    const s = this.load();
    const candidates = s.nodes
      .filter((n) => n.sector === sector && n.enabled)
      .sort((a, b) => a.loopOrder - b.loopOrder);
    return candidates.find((n) => n.usedQuota < n.quotaLimit) || null;
  }

  public upsertNode(input: Partial<SectorProviderNode>): { ok: true; node: SectorProviderNode } | { ok: false; error: string } {
    const s = this.load();
    const sector = VALID_SECTORS.includes(input.sector as ResourceSector)
      ? (input.sector as ResourceSector)
      : "api";
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (!name) return { ok: false, error: "Provider name is required." };
    const providerKey =
      typeof input.providerKey === "string" && input.providerKey.trim()
        ? input.providerKey.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "")
        : name.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 32);
    const renewalCycle: RenewalCycle = VALID_CYCLES.includes(input.renewalCycle as RenewalCycle)
      ? (input.renewalCycle as RenewalCycle)
      : "monthly";
    const quotaUnit: QuotaUnit = VALID_UNITS.includes(input.quotaUnit as QuotaUnit)
      ? (input.quotaUnit as QuotaUnit)
      : "requests";
    const quotaLimit = Math.max(1, Math.round(Number(input.quotaLimit || 1000)));
    const usedQuota = Math.max(0, Math.round(Number(input.usedQuota || 0)));
    const loopOrder = Math.max(1, Math.min(99, Math.round(Number(input.loopOrder || s.nodes.filter((n) => n.sector === sector).length + 1))));

    let safeUrl: string | undefined;
    if (typeof input.sourceUrl === "string" && input.sourceUrl.trim()) {
      try {
        const u = new URL(input.sourceUrl.trim());
        if (u.protocol === "https:" || u.protocol === "http:") safeUrl = u.toString();
      } catch {
        return { ok: false, error: "Invalid sourceUrl format." };
      }
    }

    const existingIdx = input.id ? s.nodes.findIndex((n) => n.id === input.id) : -1;
    const node: SectorProviderNode = {
      id: existingIdx >= 0 ? s.nodes[existingIdx].id : `sec-${sector}-${crypto.randomBytes(3).toString("hex")}`,
      sector,
      name: name.slice(0, 80),
      providerKey,
      renewalCycle,
      quotaLimit,
      quotaUnit,
      usedQuota,
      nextResetAt:
        existingIdx >= 0 && s.nodes[existingIdx].renewalCycle === renewalCycle
          ? s.nodes[existingIdx].nextResetAt
          : computeNextReset(renewalCycle),
      loopOrder,
      enabled: input.enabled !== false,
      sourceUrl: safeUrl,
      notes: typeof input.notes === "string" ? input.notes.trim().slice(0, 200) : undefined,
      lastUsedAt: existingIdx >= 0 ? s.nodes[existingIdx].lastUsedAt : undefined
    };

    if (existingIdx >= 0) {
      s.nodes[existingIdx] = node;
    } else {
      s.nodes.push(node);
    }
    this.save();
    return { ok: true, node };
  }

  public deleteNode(id: string): boolean {
    const s = this.load();
    const before = s.nodes.length;
    s.nodes = s.nodes.filter((n) => n.id !== id);
    if (s.nodes.length !== before) {
      this.save();
      return true;
    }
    return false;
  }

  public resetNode(id: string): SectorProviderNode | null {
    const s = this.load();
    const node = s.nodes.find((n) => n.id === id);
    if (!node) return null;
    node.usedQuota = 0;
    node.nextResetAt = computeNextReset(node.renewalCycle);
    this.pushEvent({
      sector: node.sector,
      fromNode: node.name,
      toNode: node.name,
      reason: "cycle_reset"
    });
    this.save();
    return node;
  }

  public recordUsage(sector: ResourceSector, amount: number, nodeId?: string): SectorProviderNode | null {
    const s = this.load();
    const delta = Math.max(1, Math.round(amount));
    const target =
      (nodeId ? s.nodes.find((n) => n.id === nodeId) : null) ||
      this.getActiveNodeForSector(sector);
    if (!target) return null;

    const wasAvailable = target.usedQuota < target.quotaLimit;
    target.usedQuota = Math.min(target.quotaLimit, target.usedQuota + delta);
    target.lastUsedAt = new Date().toISOString();

    if (wasAvailable && target.usedQuota >= target.quotaLimit) {
      const nextActive = s.nodes
        .filter((n) => n.sector === target.sector && n.enabled && n.id !== target.id && n.usedQuota < n.quotaLimit)
        .sort((a, b) => a.loopOrder - b.loopOrder)[0];
      this.pushEvent({
        sector: target.sector,
        fromNode: target.name,
        toNode: nextActive ? nextActive.name : "Sector Exhausted (Awaiting Reset)",
        reason: "quota_exhausted"
      });
    }

    this.save();
    return target;
  }

  public recordTrainingSample(count = 1): SelfTrainingStats {
    const s = this.load();
    s.training.capturedSamples += Math.max(1, Math.round(count));
    s.training.distillationReadyBatches = Math.floor(
      s.training.capturedSamples / s.training.targetSamplesPerCycle
    );
    s.training.lastCapturedAt = new Date().toISOString();
    this.save();
    return { ...s.training };
  }

  /**
   * Real online discovery scout: queries GitHub Search API for recently pushed
   * open-source AI gateway / free-tier / coding agent repositories (no API key required).
   */
  public async runOnlineFreeTierScout(): Promise<{
    ok: boolean;
    items: ScoutDiscoveryItem[];
    lastRunAt: string;
    error?: string;
  }> {
    const s = this.load();
    const nowIso = new Date().toISOString();
    const ninetyDaysAgo = new Date(Date.now() - 90 * 24 * 60 * 60 * 1000)
      .toISOString()
      .slice(0, 10);
    const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(
      `topic:ai-agent OR topic:llm-gateway pushed:>=${ninetyDaysAgo}`
    )}&sort=stars&order=desc&per_page=10`;

    try {
      const res = await outboundFetch(url, {
        headers: {
          Accept: "application/vnd.github+json",
          "User-Agent": "alolabs-gateway-scout"
        },
        signal: AbortSignal.timeout(10000)
      });
      if (!res.ok) {
        const msg = `GitHub Scout HTTP ${res.status}`;
        s.scoutCache = { ...s.scoutCache, lastRunAt: nowIso, status: "error", error: msg };
        this.save();
        return { ok: false, items: s.scoutCache.items, lastRunAt: nowIso, error: msg };
      }
      const data = await res.json();
      const rawItems = Array.isArray(data?.items) ? data.items : [];
      const items: ScoutDiscoveryItem[] = rawItems.slice(0, 10).map((repo: any) => ({
        name: String(repo.full_name || repo.name || "unknown"),
        url: String(repo.html_url || ""),
        stars: Number(repo.stargazers_count || 0),
        description: String(repo.description || "").slice(0, 160),
        category: "ai_agents",
        updatedAt: String(repo.pushed_at || nowIso)
      }));
      s.scoutCache = {
        lastRunAt: nowIso,
        status: "ok",
        items
      };
      this.save();
      return { ok: true, items, lastRunAt: nowIso };
    } catch (err: any) {
      const clean = redactSecretsInText(err?.message || "Scout request failed");
      s.scoutCache = { ...s.scoutCache, lastRunAt: nowIso, status: "error", error: clean };
      this.save();
      return { ok: false, items: s.scoutCache.items, lastRunAt: nowIso, error: clean };
    }
  }

  public getSnapshot() {
    const s = this.load();
    const sectorSummaries = VALID_SECTORS.map((sector) => {
      const nodes = s.nodes
        .filter((n) => n.sector === sector)
        .sort((a, b) => a.loopOrder - b.loopOrder);
      const activeNode = nodes.find((n) => n.enabled && n.usedQuota < n.quotaLimit) || null;
      const exhaustedCount = nodes.filter((n) => n.enabled && n.usedQuota >= n.quotaLimit).length;
      const totalQuota = nodes.filter((n) => n.enabled).reduce((acc, n) => acc + n.quotaLimit, 0);
      const usedTotal = nodes.filter((n) => n.enabled).reduce((acc, n) => acc + n.usedQuota, 0);
      return {
        sector,
        activeNode,
        nodeCount: nodes.length,
        enabledCount: nodes.filter((n) => n.enabled).length,
        exhaustedCount,
        totalQuota,
        usedTotal,
        utilizationPct: totalQuota > 0 ? Math.min(100, Math.round((usedTotal / totalQuota) * 100)) : 0,
        nodes
      };
    });

    const totalNodes = s.nodes.length;
    const exhaustedTotal = s.nodes.filter((n) => n.enabled && n.usedQuota >= n.quotaLimit).length;
    const virtualOfficeAgents = [
      {
        id: "agent-accountant",
        role: "Quota Accountant",
        status: exhaustedTotal > 0 ? "alert" : "active",
        summary: `Tracking ${totalNodes} cycle nodes across ${VALID_SECTORS.length} sectors (${exhaustedTotal} exhausted awaiting rollover).`
      },
      {
        id: "agent-loop-router",
        role: "Loop Router",
        status: "active",
        summary: `${s.events.filter((e) => e.reason === "quota_exhausted").length} automatic loop switches recorded.`
      },
      {
        id: "agent-scout",
        role: "Free-Tier Scout",
        status: s.scoutCache.status === "error" ? "degraded" : "active",
        summary: s.scoutCache.lastRunAt
          ? `${s.scoutCache.items.length} recent repos indexed (${new Date(s.scoutCache.lastRunAt).toLocaleString()}).`
          : "Ready to run live 90-day GitHub free-tier discovery."
      },
      {
        id: "agent-trainer",
        role: "Self-Reliance Trainer",
        status: "active",
        summary: `${s.training.capturedSamples}/${s.training.targetSamplesPerCycle} distilled samples collected toward internal agent independence.`
      }
    ];

    return {
      branding: { ...s.branding },
      sectors: sectorSummaries,
      virtualOfficeAgents,
      events: [...s.events],
      scout: { ...s.scoutCache },
      training: { ...s.training }
    };
  }
}

export const sectorLoopEngine = new SectorLoopEngine();
