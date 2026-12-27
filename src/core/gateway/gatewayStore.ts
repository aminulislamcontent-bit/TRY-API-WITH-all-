import fs from "fs";
import path from "path";
import crypto from "crypto";
import {
  AccountAuthType,
  AccountHealthStatus,
  AccountRotationStrategy,
  AdminAuditLogEntry,
  AloApiKey,
  AloKeyScope,
  CompressionMode,
  ConfirmedProviderQuota,
  GatewayBackupInfo,
  GatewaySecurityStatus,
  GatewayStateSnapshot,
  ProviderAccount,
  ProxyPoolNode,
  QuotaLedgerEntry,
  QuotaSummary,
  RotationDecisionTrace,
  RotationSimulationResult,
  SmartCombo,
  TunnelBridgeConfig,
  VideoJobRecord
} from "../../types";
import {
  findProviderSpec,
  getProviderRegistry,
  resolvePersistentDataDir
} from "./providerRegistry";
import { computeBackoffMs } from "./endpointResilience";
import { keyRotationBalancer } from "./keyRotationBalancer";

export const CANONICAL_ALO_BASE_URL = "https://api.alolabs.net/v1";

interface StoredKeyRecord extends AloApiKey {
  keyHash: string;
}

interface StoredAccountRecord extends ProviderAccount {
  encryptedSecret?: string;
}

interface GatewayStoreFile {
  version: number;
  keys: StoredKeyRecord[];
  accounts: StoredAccountRecord[];
  combos: SmartCombo[];
  proxies: ProxyPoolNode[];
  tunnel: TunnelBridgeConfig;
  ledger: QuotaLedgerEntry[];
  auditLogs: AdminAuditLogEntry[];
  videoJobs: VideoJobRecord[];
}

const LEGACY_TMP_DIR = path.join(process.cwd(), "tmp");
const DATA_DIR = resolvePersistentDataDir();
const BACKUPS_DIR = path.join(DATA_DIR, "backups");
const STORE_PATH = path.join(DATA_DIR, "alo_gateway_store.json");
const STORE_BAK_PATH = `${STORE_PATH}.bak`;
const MASTER_KEY_PATH = path.join(DATA_DIR, ".alo_gateway_master.key");

const roundRobinCursor = new Map<string, number>();
let cachedStore: GatewayStoreFile | null = null;
let migrationChecked = false;

function ensureDataDirs() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(BACKUPS_DIR)) {
    fs.mkdirSync(BACKUPS_DIR, { recursive: true, mode: 0o700 });
  }
  try {
    fs.chmodSync(DATA_DIR, 0o700);
    fs.chmodSync(BACKUPS_DIR, 0o700);
  } catch {}
}

function migrateLegacyTmpStoreIfNeeded() {
  if (migrationChecked) return;
  migrationChecked = true;
  ensureDataDirs();

  const legacyMasterKey = path.join(LEGACY_TMP_DIR, ".alo_gateway_master.key");
  if (!fs.existsSync(MASTER_KEY_PATH) && fs.existsSync(legacyMasterKey)) {
    try {
      fs.copyFileSync(legacyMasterKey, MASTER_KEY_PATH);
      fs.chmodSync(MASTER_KEY_PATH, 0o600);
    } catch (err) {
      console.warn("[gatewayStore] Legacy master key copy warning:", err);
    }
  }

  const legacyStore = path.join(LEGACY_TMP_DIR, "alo_gateway_store.json");
  if (!fs.existsSync(STORE_PATH) && fs.existsSync(legacyStore)) {
    try {
      const ts = new Date().toISOString().replace(/[:.]/g, "-");
      const preMigrationBackup = path.join(BACKUPS_DIR, `pre-migration-${ts}.json`);
      fs.copyFileSync(legacyStore, preMigrationBackup);
      fs.chmodSync(preMigrationBackup, 0o600);
      fs.copyFileSync(legacyStore, STORE_PATH);
      fs.chmodSync(STORE_PATH, 0o600);
      fs.copyFileSync(legacyStore, STORE_BAK_PATH);
      fs.chmodSync(STORE_BAK_PATH, 0o600);
    } catch (err) {
      console.warn("[gatewayStore] Legacy store migration warning:", err);
    }
  }
}

export function redactSecretsInText(input: string): string {
  if (!input) return "";
  return input
    .replace(/Bearer\s+[A-Za-z0-9._\-]{8,}/gi, "Bearer [REDACTED]")
    .replace(/([?&]key=)[^&\s"']+/gi, "$1[REDACTED]")
    .replace(/\b(alo-live-[A-Za-z0-9]{6,}|sk-ant-[A-Za-z0-9\-_]{8,}|sk-or-[A-Za-z0-9\-_]{6,}|sk-[A-Za-z0-9\-_]{10,}|gsk_[A-Za-z0-9]{8,}|AIza[A-Za-z0-9\-_]{10,}|nvapi-[A-Za-z0-9\-_]{8,}|hf_[A-Za-z0-9]{8,})\b/g, "[REDACTED_KEY]");
}

function getMasterKeyInfo(): { key: Buffer; source: "env" | "file"; fingerprint: string } {
  ensureDataDirs();
  migrateLegacyTmpStoreIfNeeded();

  const envSecret = process.env.ALO_GATEWAY_SECRET;
  if (envSecret && envSecret.trim().length >= 16) {
    const key = crypto.createHash("sha256").update(envSecret.trim()).digest();
    const fingerprint = crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
    return { key, source: "env", fingerprint };
  }
  if (fs.existsSync(MASTER_KEY_PATH)) {
    try {
      const hex = fs.readFileSync(MASTER_KEY_PATH, "utf-8").trim();
      if (hex.length === 64) {
        const key = Buffer.from(hex, "hex");
        const fingerprint = crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
        return { key, source: "file", fingerprint };
      }
    } catch {}
  }
  const fresh = crypto.randomBytes(32);
  try {
    const fd = fs.openSync(MASTER_KEY_PATH, "w", 0o600);
    try {
      fs.writeFileSync(fd, fresh.toString("hex"), "utf-8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    console.warn("[gatewayStore] Could not write master key file:", err);
  }
  const fingerprint = crypto.createHash("sha256").update(fresh).digest("hex").slice(0, 12);
  return { key: fresh, source: "file", fingerprint };
}

function decryptWithKey(key: Buffer, ivHex: string, tagHex: string, cipherHex: string): string {
  const iv = Buffer.from(ivHex, "hex");
  const tag = Buffer.from(tagHex, "hex");
  const ciphertext = Buffer.from(cipherHex, "hex");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

export function encryptSecret(plaintext: string): string {
  if (!plaintext) return "";
  const { key, fingerprint } = getMasterKeyInfo();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v2:${fingerprint}:${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptSecret(payload?: string): string {
  if (!payload || !payload.includes(":")) return "";
  const parts = payload.split(":");
  let ivHex = "";
  let tagHex = "";
  let cipherHex = "";

  if (parts.length === 5 && parts[0] === "v2") {
    [, , ivHex, tagHex, cipherHex] = parts;
  } else if (parts.length === 3) {
    [ivHex, tagHex, cipherHex] = parts;
  } else {
    return "";
  }

  const { key } = getMasterKeyInfo();
  try {
    return decryptWithKey(key, ivHex, tagHex, cipherHex);
  } catch {
    const prevSecret = process.env.ALO_GATEWAY_PREVIOUS_SECRET?.trim();
    if (prevSecret && prevSecret.length >= 16) {
      try {
        const prevKey = crypto.createHash("sha256").update(prevSecret).digest();
        return decryptWithKey(prevKey, ivHex, tagHex, cipherHex);
      } catch {}
    }
    return "";
  }
}

export function hashAloKey(rawKey: string): string {
  return crypto.createHash("sha256").update(rawKey.trim()).digest("hex");
}

function maskKey(raw: string): string {
  const clean = raw.trim();
  if (!clean) return "keyless";
  if (clean.length <= 8) return "••••" + clean.slice(-2);
  return `${clean.slice(0, 7)}...${clean.slice(-4)}`;
}

function getDefaultCombos(): SmartCombo[] {
  const now = new Date().toISOString();
  return [
    // 9 Stable ALO Aliases (Central Model Routing)
    {
      id: "alo-auto",
      name: "ALO Auto Intelligent Router",
      description: "Primary stable alias routing general workloads across authorized free & commercial providers with automatic health-aware failover.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "rtk",
      loopGuard: true,
      allowPaidFallback: true,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "google", model: "gemini-3.5-flash-lite", tier: "free" },
        { provider: "google", model: "gemini-4-hydrogen", tier: "free" },
        { provider: "groq", model: "llama-3.3-70b-versatile", tier: "free" },
        { provider: "openrouter", model: "openrouter/free", tier: "free" },
        { provider: "openai", model: "gpt-4o-mini", tier: "paid" }
      ]
    },
    {
      id: "alo-free",
      name: "ALO Free-Only Cascade",
      description: "Strict $0-cost alias that never triggers paid providers; cascades across authorized free tiers.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "stacked",
      loopGuard: true,
      allowPaidFallback: false,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "groq", model: "llama-3.3-70b-versatile", tier: "free" },
        { provider: "openrouter", model: "openrouter/free", tier: "free" },
        { provider: "google", model: "gemini-3.1-flash-lite", tier: "free" },
        { provider: "nvidia", model: "meta/llama-3.1-405b-instruct", tier: "free" }
      ]
    },
    {
      id: "alo-coding",
      name: "ALO Coding & IDE Agent Alias",
      description: "Optimized for Claude Code, Cursor, Codex, and OpenCode with RTK token compaction.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "rtk",
      loopGuard: true,
      allowPaidFallback: true,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "openrouter", model: "qwen/qwen-2.5-coder-32b-instruct:free", tier: "free" },
        { provider: "groq", model: "llama-3.3-70b-versatile", tier: "free" },
        { provider: "google", model: "gemini-4-hydrogen", tier: "free" },
        { provider: "anthropic", model: "claude-3-7-sonnet-20250219", tier: "paid" }
      ]
    },
    {
      id: "alo-reasoning",
      name: "ALO Deep Reasoning Alias",
      description: "Routes analytical, math, and architecture workloads to DeepSeek R1, Gemini Neon, or Claude Sonnet.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "off",
      loopGuard: true,
      allowPaidFallback: true,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "openrouter", model: "deepseek/deepseek-r1:free", tier: "free" },
        { provider: "nvidia", model: "deepseek-ai/deepseek-r1", tier: "free" },
        { provider: "google", model: "gemini-4-neon", tier: "paid" },
        { provider: "deepseek", model: "deepseek-reasoner", tier: "paid" }
      ]
    },
    {
      id: "alo-fast",
      name: "ALO Ultra-Fast Low Latency Alias",
      description: "Low-latency routing via Groq LPU, Gemini Flash Lite, and Caveman compression.",
      serviceKind: "chat",
      strategy: "round_robin",
      compression: "caveman_lite",
      loopGuard: true,
      allowPaidFallback: false,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "groq", model: "llama-3.1-8b-instant", tier: "free" },
        { provider: "google", model: "gemini-3.1-flash-lite", tier: "free" },
        { provider: "cerebras", model: "llama-3.3-70b", tier: "free" }
      ]
    },
    {
      id: "alo-image",
      name: "ALO Image Generation Alias",
      description: "Routes /v1/images/generations through Gemini Image Synthesis or OpenAI Images.",
      serviceKind: "image",
      strategy: "priority_failover",
      compression: "off",
      loopGuard: false,
      allowPaidFallback: true,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "google", model: "gemini-3.1-flash-image-preview", tier: "free" },
        { provider: "openai", model: "gpt-image-1", tier: "paid" }
      ]
    },
    {
      id: "alo-video",
      name: "ALO Video Generation Alias",
      description: "Routes /v1/videos/generations async jobs to authorized Gemini Veo or compatible video provider.",
      serviceKind: "video",
      strategy: "priority_failover",
      compression: "off",
      loopGuard: false,
      allowPaidFallback: true,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "google", model: "veo-2.0-generate-001", tier: "paid" }
      ]
    },
    {
      id: "alo-audio",
      name: "ALO Audio TTS / STT Alias",
      description: "Routes /v1/audio/speech and /v1/audio/transcriptions across Google Gemini TTS/STT, Groq Whisper, OpenAI, and ElevenLabs.",
      serviceKind: "tts",
      strategy: "priority_failover",
      compression: "off",
      loopGuard: false,
      allowPaidFallback: true,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "google", model: "gemini-3.8-flash-lite-tts", tier: "free" },
        { provider: "groq", model: "whisper-large-v3-turbo", tier: "free" },
        { provider: "openai", model: "tts-1", tier: "paid" },
        { provider: "elevenlabs", model: "eleven_multilingual_v2", tier: "free" }
      ]
    },
    {
      id: "alo-local",
      name: "ALO Local GPU / Self-Hosted Alias",
      description: "Routes strictly to self-hosted Ollama, vLLM, or LM Studio endpoints with zero external cloud calls.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "off",
      loopGuard: true,
      allowPaidFallback: false,
      isBuiltIn: true,
      isStableAlias: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "ollama", model: "qwen2.5-coder:14b", tier: "free" },
        { provider: "vllm", model: "Qwen/Qwen2.5-Coder-32B-Instruct", tier: "free" },
        { provider: "lmstudio", model: "local-model", tier: "free" }
      ]
    },

    // Backward-compatible legacy alo/* Smart Combos
    {
      id: "alo/coding-free-cascade",
      name: "Coding Free Cascade",
      description: "4-tier free coding pipeline across OpenRouter Free, Groq Llama 3.3, Qwen Coder & optional DeepSeek/Claude fallback.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "rtk",
      loopGuard: true,
      allowPaidFallback: true,
      isBuiltIn: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "groq", model: "llama-3.3-70b-versatile", tier: "free" },
        { provider: "openrouter", model: "qwen/qwen-2.5-coder-32b-instruct:free", tier: "free" },
        { provider: "openrouter", model: "openrouter/free", tier: "free" },
        { provider: "google", model: "gemini-4-hydrogen", tier: "free" },
        { provider: "deepseek", model: "deepseek-chat", tier: "paid" }
      ]
    },
    {
      id: "alo/reasoning-pro",
      name: "Deep Reasoning & Math",
      description: "Routes reasoning prompts through DeepSeek R1 Free, NVIDIA NIM, Gemini Neon & Claude Sonnet.",
      serviceKind: "chat",
      strategy: "priority_failover",
      compression: "off",
      loopGuard: true,
      allowPaidFallback: true,
      isBuiltIn: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "openrouter", model: "deepseek/deepseek-r1:free", tier: "free" },
        { provider: "nvidia", model: "deepseek-ai/deepseek-r1", tier: "free" },
        { provider: "google", model: "gemini-4-neon", tier: "paid" },
        { provider: "anthropic", model: "claude-3-7-sonnet-20250219", tier: "paid" }
      ]
    },
    {
      id: "alo/ultra-fast",
      name: "Ultra-Fast Caveman Router",
      description: "Low-latency Caveman-compressed routing for CLI agents, summaries, and high-frequency automations.",
      serviceKind: "chat",
      strategy: "round_robin",
      compression: "stacked",
      loopGuard: true,
      allowPaidFallback: false,
      isBuiltIn: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "groq", model: "llama-3.1-8b-instant", tier: "free" },
        { provider: "google", model: "gemini-3.1-flash-lite", tier: "free" },
        { provider: "openrouter", model: "meta-llama/llama-3.3-70b-instruct:free", tier: "free" }
      ]
    },
    {
      id: "alo/vision-omni",
      name: "Omni Vision & Multimodal",
      description: "Multimodal image + document understanding cascade via Gemini, OpenAI GPT-4o & Claude.",
      serviceKind: "vision",
      strategy: "priority_failover",
      compression: "rtk",
      loopGuard: false,
      allowPaidFallback: true,
      isBuiltIn: true,
      isActive: true,
      requestsCount: 0,
      createdAt: now,
      targets: [
        { provider: "google", model: "gemini-4-hydrogen", tier: "free" },
        { provider: "openai", model: "gpt-4o-mini", tier: "paid" },
        { provider: "anthropic", model: "claude-3-5-sonnet-20241022", tier: "paid" }
      ]
    }
  ];
}

function getDefaultState(): GatewayStoreFile {
  return {
    version: 2,
    keys: [],
    accounts: [],
    combos: getDefaultCombos(),
    proxies: [
      {
        id: "proxy-omniroute-local",
        name: "Local 9Router / OmniRoute Port 20128",
        url: "http://127.0.0.1:20128/v1",
        protocol: "gateway_sidecar",
        region: "localhost",
        healthy: false,
        isActive: true
      },
      {
        id: "proxy-cliproxy-local",
        name: "CLIProxyAPI OAuth Pool (Port 8317)",
        url: "http://127.0.0.1:8317/v1",
        protocol: "gateway_sidecar",
        region: "localhost",
        healthy: false,
        isActive: true
      }
    ],
    tunnel: {
      publicBaseUrl: process.env.APP_URL || CANONICAL_ALO_BASE_URL.replace(/\/v1$/, ""),
      tunnelProvider: "local",
      mitmBridgeEnabled: false,
      mitmInterceptDomains: [
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com"
      ],
      cloudSyncEnabled: false,
      defaultRotationStrategy: "round_robin",
      defaultCompression: "rtk",
      loopGuardEnabled: true
    },
    ledger: [],
    auditLogs: [],
    videoJobs: []
  };
}

function parseGatewayStoreFile(filePath: string): GatewayStoreFile | null {
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    const defaults = getDefaultState();
    const existingCombos: SmartCombo[] =
      Array.isArray(parsed.combos) && parsed.combos.length > 0 ? parsed.combos : [];

    // Backward-compatible upgrade: merge any missing built-in stable aliases / default combos
    const existingIds = new Set(existingCombos.map((c) => c.id));
    const mergedCombos = [...existingCombos];
    for (const defCombo of defaults.combos) {
      if (!existingIds.has(defCombo.id)) {
        mergedCombos.push(defCombo);
      }
    }

    return {
      version: 2,
      keys: Array.isArray(parsed.keys) ? parsed.keys : [],
      accounts: Array.isArray(parsed.accounts) ? parsed.accounts : [],
      combos: mergedCombos.length > 0 ? mergedCombos : defaults.combos,
      proxies: Array.isArray(parsed.proxies) ? parsed.proxies : defaults.proxies,
      tunnel: { ...defaults.tunnel, ...(parsed.tunnel || {}) },
      ledger: Array.isArray(parsed.ledger) ? parsed.ledger : [],
      auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
      videoJobs: Array.isArray(parsed.videoJobs) ? parsed.videoJobs : []
    };
  } catch {
    return null;
  }
}

export function loadGatewayStore(): GatewayStoreFile {
  if (cachedStore) return cachedStore;
  ensureDataDirs();
  migrateLegacyTmpStoreIfNeeded();

  const primary = parseGatewayStoreFile(STORE_PATH);
  if (primary) {
    cachedStore = primary;
    return primary;
  }
  const backup = parseGatewayStoreFile(STORE_BAK_PATH);
  if (backup) {
    console.warn("[gatewayStore] Primary store unreadable; recovered from .bak crash-recovery file.");
    cachedStore = backup;
    saveGatewayStore(backup);
    return backup;
  }
  const initial = getDefaultState();
  cachedStore = initial;
  saveGatewayStore(initial);
  return initial;
}

export function saveGatewayStore(data: GatewayStoreFile) {
  ensureDataDirs();
  cachedStore = data;
  const tmpFile = `${STORE_PATH}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  const payload = JSON.stringify(data, null, 2);
  const fd = fs.openSync(tmpFile, "w", 0o600);
  try {
    fs.writeFileSync(fd, payload, "utf-8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (fs.existsSync(STORE_PATH)) {
    try {
      fs.copyFileSync(STORE_PATH, STORE_BAK_PATH);
      fs.chmodSync(STORE_BAK_PATH, 0o600);
    } catch {}
  }
  fs.renameSync(tmpFile, STORE_PATH);
}

function computeAuditEntryHash(entry: Omit<AdminAuditLogEntry, "entryHash">): string {
  const material = [
    entry.prevHash || "GENESIS",
    entry.id,
    entry.timestamp,
    entry.action,
    entry.actor,
    entry.targetType,
    entry.targetId,
    entry.summary,
    entry.status
  ].join("|");
  return crypto.createHash("sha256").update(material).digest("hex");
}

export function verifyAuditLogChain(): { valid: boolean; checkedCount: number; brokenEntryId?: string } {
  const store = loadGatewayStore();
  // auditLogs is stored newest-first (unshift); verify contiguous hashed entries
  const hashedEntries = store.auditLogs.filter((e) => Boolean(e.entryHash));
  for (let i = 0; i < hashedEntries.length; i++) {
    const cur = hashedEntries[i];
    const expected = computeAuditEntryHash({
      id: cur.id,
      timestamp: cur.timestamp,
      action: cur.action,
      actor: cur.actor,
      targetType: cur.targetType,
      targetId: cur.targetId,
      summary: cur.summary,
      status: cur.status,
      prevHash: cur.prevHash
    });
    if (cur.entryHash !== expected) {
      return { valid: false, checkedCount: hashedEntries.length, brokenEntryId: cur.id };
    }
    if (i + 1 < hashedEntries.length) {
      const older = hashedEntries[i + 1];
      if (cur.prevHash && older.entryHash && cur.prevHash !== older.entryHash) {
        return { valid: false, checkedCount: hashedEntries.length, brokenEntryId: cur.id };
      }
    }
  }
  return { valid: true, checkedCount: hashedEntries.length };
}

export function appendAuditLog(entry: Omit<AdminAuditLogEntry, "id" | "timestamp" | "prevHash" | "entryHash">) {
  const store = loadGatewayStore();
  const prevHash = store.auditLogs[0]?.entryHash || "GENESIS";
  const baseEntry: Omit<AdminAuditLogEntry, "entryHash"> = {
    id: `aud-${crypto.randomBytes(5).toString("hex")}`,
    timestamp: new Date().toISOString(),
    ...entry,
    summary: redactSecretsInText(entry.summary),
    prevHash
  };
  const fullEntry: AdminAuditLogEntry = {
    ...baseEntry,
    entryHash: computeAuditEntryHash(baseEntry)
  };
  store.auditLogs.unshift(fullEntry);
  if (store.auditLogs.length > 500) {
    store.auditLogs = store.auditLogs.slice(0, 500);
  }
  saveGatewayStore(store);
  return fullEntry;
}

export function computeQuotaSummary(ledger: QuotaLedgerEntry[]): QuotaSummary {
  let successfulRequests = 0;
  let failoverRequests = 0;
  let failedRequests = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let providerReportedTokens = 0;
  let estimatedTokens = 0;
  let totalTokensSaved = 0;
  let totalEstimatedCostUsd = 0;
  let totalSavedCostUsd = 0;
  let latencySum = 0;

  for (const row of ledger) {
    if (row.status === "success") successfulRequests++;
    else if (row.status === "failover") failoverRequests++;
    else failedRequests++;

    const inTok = row.inputTokens || 0;
    const outTok = row.outputTokens || 0;
    totalInputTokens += inTok;
    totalOutputTokens += outTok;
    if (row.tokenSource === "provider_reported") {
      providerReportedTokens += inTok + outTok;
    } else {
      estimatedTokens += inTok + outTok;
    }
    totalTokensSaved += row.tokensSaved || 0;
    totalEstimatedCostUsd += row.estimatedCostUsd || 0;
    totalSavedCostUsd += row.savedCostUsd || 0;
    latencySum += row.latencyMs || 0;
  }

  return {
    totalRequests: ledger.length,
    successfulRequests,
    failoverRequests,
    failedRequests,
    totalInputTokens,
    totalOutputTokens,
    providerReportedTokens,
    estimatedTokens,
    totalTokensSaved,
    totalEstimatedCostUsd: Number(totalEstimatedCostUsd.toFixed(6)),
    totalSavedCostUsd: Number(totalSavedCostUsd.toFixed(6)),
    avgLatencyMs: ledger.length > 0 ? Math.round(latencySum / ledger.length) : 0
  };
}

export function listGatewayBackups(): GatewayBackupInfo[] {
  ensureDataDirs();
  try {
    const files = fs
      .readdirSync(BACKUPS_DIR)
      .filter((f) => f.endsWith(".json"))
      .sort()
      .reverse();
    return files.slice(0, 30).map((filename) => {
      const fullPath = path.join(BACKUPS_DIR, filename);
      const stat = fs.statSync(fullPath);
      let accountsCount = 0;
      let keysCount = 0;
      try {
        const parsed = JSON.parse(fs.readFileSync(fullPath, "utf-8"));
        accountsCount = Array.isArray(parsed.accounts) ? parsed.accounts.length : 0;
        keysCount = Array.isArray(parsed.keys) ? parsed.keys.length : 0;
      } catch {}
      return {
        filename,
        createdAt: stat.mtime.toISOString(),
        sizeBytes: stat.size,
        accountsCount,
        keysCount
      };
    });
  } catch {
    return [];
  }
}

export function getSecurityStatus(): GatewaySecurityStatus {
  const store = loadGatewayStore();
  const keyInfo = getMasterKeyInfo();
  const chain = verifyAuditLogChain();
  const isDurable = !DATA_DIR.split(path.sep).includes("tmp");
  return {
    dataDir: DATA_DIR,
    storePath: STORE_PATH,
    storageDurable: isDurable,
    masterKeySource: keyInfo.source,
    masterKeyFingerprint: keyInfo.fingerprint,
    adminTokenEnabled: Boolean(process.env.ALO_ADMIN_TOKEN?.trim()),
    auditChainValid: chain.valid,
    auditTotalEntries: store.auditLogs.length,
    backups: listGatewayBackups()
  };
}

export function getPublicGatewaySnapshot(): GatewayStateSnapshot {
  const store = loadGatewayStore();
  const now = Date.now();

  const keys: AloApiKey[] = store.keys.map(({ keyHash: _hash, ...rest }) => rest);
  const accounts: ProviderAccount[] = store.accounts.map(({ encryptedSecret: _sec, ...rest }) => {
    const expired = rest.expiresAt ? new Date(rest.expiresAt).getTime() <= now : false;
    return {
      ...rest,
      needsReauth: Boolean(rest.needsReauth || expired),
      healthStatus: expired ? "needs_reauth" : rest.healthStatus || "unverified",
      cooldownUntil: rest.cooldownUntil && rest.cooldownUntil > now ? rest.cooldownUntil : undefined
    };
  });

  const serviceKinds: GatewayStateSnapshot["serviceKinds"] = [
    { kind: "chat", endpoint: "/v1/chat/completions", label: "Unified Chat & Reasoning", status: "online" },
    { kind: "vision", endpoint: "/v1/messages", label: "Anthropic Claude Translator", status: "translator" },
    { kind: "video", endpoint: "/v1/videos/generations", label: "Async Video Generation Jobs", status: "online" },
    { kind: "image", endpoint: "/v1/images/generations", label: "Image Synthesis Gateway", status: "online" },
    { kind: "tts", endpoint: "/v1/audio/speech", label: "Neural Speech TTS", status: "online" },
    { kind: "stt", endpoint: "/v1/audio/transcriptions", label: "Speech-to-Text STT Bridge", status: "online" },
    { kind: "embeddings", endpoint: "/v1/embeddings", label: "Vector Embeddings API", status: "online" },
    { kind: "web_search", endpoint: "/v1/tools/web-search", label: "RAG Web Search Tool", status: "online" },
    { kind: "web_fetch", endpoint: "/v1/tools/web-fetch", label: "Clean Page Scraper Tool", status: "online" }
  ];

  return {
    canonicalBaseUrl: CANONICAL_ALO_BASE_URL,
    providers: getProviderRegistry(),
    keys,
    accounts,
    combos: store.combos,
    proxies: store.proxies,
    tunnel: store.tunnel,
    ledger: store.ledger.slice(0, 200),
    auditLogs: store.auditLogs.slice(0, 200),
    videoJobs: store.videoJobs.slice(0, 50),
    summary: computeQuotaSummary(store.ledger),
    securityStatus: getSecurityStatus(),
    serviceKinds
  };
}

export function createAloApiKey(input: {
  name: string;
  appLabel?: string;
  projectScope?: string;
  scopes?: AloKeyScope[];
  allowedModels?: string[];
  rpmLimit?: number;
  dailyTokenQuota?: number;
  budgetLimitUsd?: number;
}): { key: AloApiKey; plaintextKey: string } {
  const store = loadGatewayStore();
  const randomPart = crypto.randomBytes(20).toString("hex");
  const plaintextKey = `alo-live-${randomPart}`;
  const cleanAllowed = Array.isArray(input.allowedModels)
    ? input.allowedModels.map((m) => String(m).trim()).filter(Boolean)
    : undefined;

  const record: StoredKeyRecord = {
    id: `key-${crypto.randomBytes(6).toString("hex")}`,
    name: input.name.trim() || "ALO App Key",
    appLabel: input.appLabel?.trim() || "General App",
    projectScope: input.projectScope?.trim() || "default",
    keyPreview: `alo-live-...${plaintextKey.slice(-4)}`,
    keyHash: hashAloKey(plaintextKey),
    scopes: input.scopes?.length
      ? input.scopes
      : ["chat", "combos", "image", "video", "audio", "embeddings", "tools"],
    allowedModels: cleanAllowed && cleanAllowed.length > 0 ? cleanAllowed : undefined,
    rpmLimit: Math.max(1, Number(input.rpmLimit) || 120),
    dailyTokenQuota: Math.max(1000, Number(input.dailyTokenQuota) || 2000000),
    usedTokensToday: 0,
    budgetLimitUsd:
      input.budgetLimitUsd !== undefined && Number(input.budgetLimitUsd) > 0
        ? Number(input.budgetLimitUsd)
        : undefined,
    spentUsd: 0,
    requestsCount: 0,
    isActive: true,
    createdAt: new Date().toISOString()
  };
  store.keys.unshift(record);
  saveGatewayStore(store);

  appendAuditLog({
    action: "key.create",
    actor: "admin",
    targetType: "key",
    targetId: record.id,
    summary: `Issued ALO key "${record.name}" (${record.keyPreview}) for project "${record.projectScope}" with scopes [${record.scopes.join(", ")}]`,
    status: "ok"
  });

  const { keyHash: _h, ...publicKey } = record;
  return { key: publicKey, plaintextKey };
}

export function verifyAloApiKey(
  rawKey?: string,
  requiredScope?: AloKeyScope,
  requestedModel?: string
): { valid: boolean; statusCode?: number; key?: AloApiKey; error?: string } {
  if (!rawKey || !rawKey.trim()) {
    return {
      valid: false,
      statusCode: 401,
      error: "Missing ALO API Key. Send Authorization: Bearer alo-live-... or x-api-key header."
    };
  }
  const hashed = hashAloKey(rawKey);
  const store = loadGatewayStore();
  const found = store.keys.find((k) => k.keyHash === hashed);
  if (!found) {
    return { valid: false, statusCode: 401, error: "Invalid ALO API Key." };
  }
  if (found.revokedAt) {
    return { valid: false, statusCode: 401, error: `ALO API Key "${found.name}" was revoked at ${found.revokedAt}.` };
  }
  if (!found.isActive) {
    return { valid: false, statusCode: 403, error: `ALO API Key "${found.name}" is disabled.` };
  }
  if (found.usedTokensToday >= found.dailyTokenQuota) {
    return { valid: false, statusCode: 429, error: `Daily token quota reached for ALO key "${found.name}".` };
  }
  if (found.budgetLimitUsd !== undefined && found.budgetLimitUsd > 0 && (found.spentUsd || 0) >= found.budgetLimitUsd) {
    return { valid: false, statusCode: 403, error: `USD budget limit ($${found.budgetLimitUsd}) exceeded for ALO key "${found.name}".` };
  }
  if (requiredScope && !found.scopes.includes("admin") && !found.scopes.includes(requiredScope)) {
    return {
      valid: false,
      statusCode: 403,
      error: `ALO API Key "${found.name}" lacks required scope "${requiredScope}".`
    };
  }
  if (
    requestedModel &&
    found.allowedModels &&
    found.allowedModels.length > 0 &&
    !found.scopes.includes("admin") &&
    !found.allowedModels.includes(requestedModel)
  ) {
    return {
      valid: false,
      statusCode: 403,
      error: `ALO API Key "${found.name}" is restricted from accessing model "${requestedModel}".`
    };
  }
  const { keyHash: _h, ...pub } = found;
  return { valid: true, key: pub };
}

export function toggleAloApiKey(id: string): boolean {
  const store = loadGatewayStore();
  const idx = store.keys.findIndex((k) => k.id === id);
  if (idx < 0) return false;
  if (store.keys[idx].revokedAt) return false;
  store.keys[idx].isActive = !store.keys[idx].isActive;
  const stateLabel = store.keys[idx].isActive ? "enabled" : "disabled";
  const keyPreview = store.keys[idx].keyPreview;
  saveGatewayStore(store);

  appendAuditLog({
    action: `key.${stateLabel}`,
    actor: "admin",
    targetType: "key",
    targetId: id,
    summary: `ALO key ${keyPreview} ${stateLabel}.`,
    status: "ok"
  });
  return true;
}

export function revokeAloApiKey(id: string): boolean {
  const store = loadGatewayStore();
  const idx = store.keys.findIndex((k) => k.id === id);
  if (idx < 0) return false;
  store.keys[idx].isActive = false;
  store.keys[idx].revokedAt = new Date().toISOString();
  const preview = store.keys[idx].keyPreview;
  saveGatewayStore(store);

  appendAuditLog({
    action: "key.revoke",
    actor: "admin",
    targetType: "key",
    targetId: id,
    summary: `Revoked ALO key ${preview}. All further API requests using this key will fail with 401.`,
    status: "ok"
  });
  return true;
}

export function updateAloApiKey(
  id: string,
  patch: {
    name?: string;
    appLabel?: string;
    projectScope?: string;
    scopes?: AloKeyScope[];
    allowedModels?: string[];
    rpmLimit?: number;
    dailyTokenQuota?: number;
    budgetLimitUsd?: number | null;
  }
): AloApiKey | null {
  const store = loadGatewayStore();
  const idx = store.keys.findIndex((k) => k.id === id);
  if (idx < 0) return null;
  const k = store.keys[idx];
  if (typeof patch.name === "string" && patch.name.trim()) k.name = patch.name.trim();
  if (typeof patch.appLabel === "string" && patch.appLabel.trim()) k.appLabel = patch.appLabel.trim();
  if (typeof patch.projectScope === "string" && patch.projectScope.trim()) k.projectScope = patch.projectScope.trim();
  if (Array.isArray(patch.scopes) && patch.scopes.length > 0) k.scopes = patch.scopes;
  if (Array.isArray(patch.allowedModels)) {
    const clean = patch.allowedModels.map((m) => String(m).trim()).filter(Boolean);
    k.allowedModels = clean.length > 0 ? clean : undefined;
  }
  if (typeof patch.rpmLimit === "number" && patch.rpmLimit >= 1) k.rpmLimit = Math.round(patch.rpmLimit);
  if (typeof patch.dailyTokenQuota === "number" && patch.dailyTokenQuota >= 1000) {
    k.dailyTokenQuota = Math.round(patch.dailyTokenQuota);
  }
  if (patch.budgetLimitUsd === null || patch.budgetLimitUsd === 0) {
    k.budgetLimitUsd = undefined;
  } else if (typeof patch.budgetLimitUsd === "number" && patch.budgetLimitUsd > 0) {
    k.budgetLimitUsd = patch.budgetLimitUsd;
  }
  saveGatewayStore(store);

  appendAuditLog({
    action: "key.update",
    actor: "admin",
    targetType: "key",
    targetId: id,
    summary: `Updated ALO key "${k.name}" (${k.keyPreview}) limits: ${k.rpmLimit} RPM, ${k.dailyTokenQuota} tok/day${k.budgetLimitUsd ? `, $${k.budgetLimitUsd} cap` : ""}.`,
    status: "ok"
  });

  const { keyHash: _h, ...pub } = k;
  return pub;
}

export function rotateAloApiKey(id: string): { key: AloApiKey; plaintextKey: string } | null {
  const store = loadGatewayStore();
  const idx = store.keys.findIndex((k) => k.id === id);
  if (idx < 0 || store.keys[idx].revokedAt) return null;

  const plaintextKey = `alo-live-${crypto.randomBytes(20).toString("hex")}`;
  const oldPreview = store.keys[idx].keyPreview;
  store.keys[idx].keyHash = hashAloKey(plaintextKey);
  store.keys[idx].keyPreview = `alo-live-...${plaintextKey.slice(-4)}`;
  store.keys[idx].isActive = true;
  saveGatewayStore(store);

  appendAuditLog({
    action: "key.rotate",
    actor: "admin",
    targetType: "key",
    targetId: id,
    summary: `Rotated ALO key "${store.keys[idx].name}" (${oldPreview} -> ${store.keys[idx].keyPreview}). Old token invalidated.`,
    status: "ok"
  });

  const { keyHash: _h, ...pub } = store.keys[idx];
  return { key: pub, plaintextKey };
}

export function deleteAloApiKey(id: string): boolean {
  const store = loadGatewayStore();
  const target = store.keys.find((k) => k.id === id);
  if (!target) return false;
  store.keys = store.keys.filter((k) => k.id !== id);
  saveGatewayStore(store);

  appendAuditLog({
    action: "key.delete",
    actor: "admin",
    targetType: "key",
    targetId: id,
    summary: `Deleted ALO key "${target.name}" (${target.keyPreview}).`,
    status: "ok"
  });
  return true;
}

export function upsertProviderAccount(input: {
  id?: string;
  provider: string;
  label: string;
  authType?: AccountAuthType;
  secretKey?: string;
  baseUrl?: string;
  priority?: number;
  weight?: number;
  proxyPoolId?: string;
  rpmLimit?: number;
  dailyTokenQuota?: number;
  expiresAt?: string;
  disabledReason?: string;
  isActive?: boolean;
}): ProviderAccount {
  const store = loadGatewayStore();
  const now = new Date().toISOString();
  const existingIdx = input.id ? store.accounts.findIndex((a) => a.id === input.id) : -1;

  if (existingIdx >= 0) {
    const existing = store.accounts[existingIdx];
    const hasNewSecret = Boolean(input.secretKey && input.secretKey.trim());
    const nextSecret = hasNewSecret ? encryptSecret(input.secretKey!.trim()) : existing.encryptedSecret;
    const nextPreview = hasNewSecret ? maskKey(input.secretKey!.trim()) : existing.keyPreview;

    const updated: StoredAccountRecord = {
      ...existing,
      provider: input.provider ? input.provider.trim().toLowerCase() : existing.provider,
      label: input.label?.trim() || existing.label,
      authType: input.authType || existing.authType,
      baseUrl: input.baseUrl !== undefined ? input.baseUrl.trim() || undefined : existing.baseUrl,
      priority: input.priority ?? existing.priority,
      weight: input.weight ?? existing.weight,
      proxyPoolId: input.proxyPoolId !== undefined ? input.proxyPoolId : existing.proxyPoolId,
      rpmLimit: input.rpmLimit ?? existing.rpmLimit,
      dailyTokenQuota: input.dailyTokenQuota ?? existing.dailyTokenQuota,
      expiresAt: input.expiresAt !== undefined ? input.expiresAt || undefined : existing.expiresAt,
      disabledReason: input.disabledReason !== undefined ? input.disabledReason : existing.disabledReason,
      isActive: input.isActive !== undefined ? input.isActive : existing.isActive,
      needsReauth: hasNewSecret ? false : existing.needsReauth,
      healthStatus: hasNewSecret ? "unverified" : existing.healthStatus,
      encryptedSecret: nextSecret,
      keyPreview: nextPreview
    };
    store.accounts[existingIdx] = updated;
    saveGatewayStore(store);

    appendAuditLog({
      action: hasNewSecret ? "account.replace_credential" : "account.update",
      actor: "admin",
      targetType: "account",
      targetId: updated.id,
      summary: `Updated account "${updated.label}" (${updated.provider})${hasNewSecret ? " with rotated credential" : ""}.`,
      status: "ok"
    });

    const { encryptedSecret: _s, ...pub } = updated;
    return pub;
  }

  const secret = input.secretKey?.trim() || "";
  const created: StoredAccountRecord = {
    id: `acct-${crypto.randomBytes(5).toString("hex")}`,
    provider: input.provider.trim().toLowerCase(),
    label: input.label.trim() || `${input.provider} Account`,
    authType: input.authType || (secret ? "api_key" : "keyless"),
    keyPreview: maskKey(secret),
    encryptedSecret: secret ? encryptSecret(secret) : "",
    baseUrl: input.baseUrl?.trim() || undefined,
    priority: Math.max(1, Number(input.priority) || 1),
    weight: Math.max(1, Number(input.weight) || 100),
    proxyPoolId: input.proxyPoolId || undefined,
    rpmLimit: Math.max(1, Number(input.rpmLimit) || 60),
    dailyTokenQuota: Math.max(1000, Number(input.dailyTokenQuota) || 1500000),
    usedTokensToday: 0,
    requestsToday: 0,
    successCount: 0,
    errorCount: 0,
    consecutiveErrors: 0,
    healthStatus: "unverified",
    expiresAt: input.expiresAt?.trim() || undefined,
    needsReauth: false,
    disabledReason: input.disabledReason,
    isActive: input.isActive !== false,
    createdAt: now
  };

  store.accounts.push(created);
  saveGatewayStore(store);

  appendAuditLog({
    action: "account.create",
    actor: "admin",
    targetType: "account",
    targetId: created.id,
    summary: `Connected ${created.provider} account "${created.label}" (${created.keyPreview}).`,
    status: "ok"
  });

  const { encryptedSecret: _s, ...pub } = created;
  return pub;
}

export function getStoredAccountSecret(id: string): { account?: ProviderAccount; apiKey: string } {
  const store = loadGatewayStore();
  const found = store.accounts.find((a) => a.id === id);
  if (!found) return { apiKey: "" };
  const { encryptedSecret, ...pub } = found;
  return { account: pub, apiKey: decryptSecret(encryptedSecret) };
}

export function updateAccountVerification(
  id: string,
  patch: {
    healthStatus: AccountHealthStatus;
    lastVerifiedAt: string;
    discoveredModels?: string[];
    providerQuota?: ConfirmedProviderQuota;
    needsReauth?: boolean;
    lastError?: string;
  }
): ProviderAccount | null {
  const store = loadGatewayStore();
  const idx = store.accounts.findIndex((a) => a.id === id);
  if (idx < 0) return null;
  const acct = store.accounts[idx];
  acct.healthStatus = patch.healthStatus;
  acct.lastVerifiedAt = patch.lastVerifiedAt;
  acct.needsReauth = Boolean(patch.needsReauth);
  if (patch.discoveredModels) {
    acct.discoveredModels = patch.discoveredModels.slice(0, 100);
  }
  if (patch.providerQuota) {
    acct.providerQuota = patch.providerQuota;
  }
  acct.lastError = patch.lastError ? redactSecretsInText(patch.lastError).slice(0, 220) : undefined;
  if (patch.healthStatus === "healthy") {
    acct.cooldownUntil = undefined;
    acct.consecutiveErrors = 0;
  }
  saveGatewayStore(store);
  const { encryptedSecret: _s, ...pub } = acct;
  return pub;
}

export function deleteProviderAccount(id: string): boolean {
  const store = loadGatewayStore();
  const target = store.accounts.find((a) => a.id === id);
  if (!target) return false;
  store.accounts = store.accounts.filter((a) => a.id !== id);
  saveGatewayStore(store);

  appendAuditLog({
    action: "account.delete",
    actor: "admin",
    targetType: "account",
    targetId: id,
    summary: `Removed ${target.provider} account "${target.label}".`,
    status: "ok"
  });
  return true;
}

export function resetAccountCooldown(id: string): boolean {
  const store = loadGatewayStore();
  const idx = store.accounts.findIndex((a) => a.id === id);
  if (idx < 0) return false;
  store.accounts[idx].cooldownUntil = undefined;
  store.accounts[idx].consecutiveErrors = 0;
  store.accounts[idx].lastError = undefined;
  store.accounts[idx].isActive = true;
  store.accounts[idx].needsReauth = false;
  keyRotationBalancer.clearCooldown(id);
  saveGatewayStore(store);

  appendAuditLog({
    action: "account.reset_cooldown",
    actor: "admin",
    targetType: "account",
    targetId: id,
    summary: `Cleared cooldown & re-enabled account "${store.accounts[idx].label}".`,
    status: "ok"
  });
  return true;
}

export function simulateCredentialRotation(
  provider: string,
  strategy: AccountRotationStrategy
): RotationSimulationResult {
  const store = loadGatewayStore();
  const now = Date.now();
  const normalized = provider.trim().toLowerCase();
  const allForProvider = store.accounts.filter((a) => a.provider.toLowerCase() === normalized);

  const trace: RotationDecisionTrace[] = [];
  const eligible: StoredAccountRecord[] = [];

  for (const a of allForProvider) {
    const util = a.dailyTokenQuota > 0 ? Math.round((a.usedTokensToday / a.dailyTokenQuota) * 1000) / 10 : 0;
    let skipReason: string | undefined;
    if (!a.isActive) skipReason = "disabled";
    else if (a.needsReauth) skipReason = "needs_reauth";
    else if (a.expiresAt && new Date(a.expiresAt).getTime() <= now) skipReason = "expired";
    else if (a.cooldownUntil && a.cooldownUntil > now) skipReason = "in_cooldown";
    else if (a.usedTokensToday >= a.dailyTokenQuota) skipReason = "quota_exhausted";

    if (skipReason) {
      trace.push({
        accountId: a.id,
        label: a.label,
        provider: a.provider,
        priority: a.priority,
        weight: a.weight,
        utilizationPct: util,
        consecutiveErrors: a.consecutiveErrors,
        eligible: false,
        skipReason,
        score: -1
      });
    } else {
      eligible.push(a);
    }
  }

  const scoreFor = (a: StoredAccountRecord): number => {
    if (strategy === "weighted") return Number(((a.weight || 100) / (a.requestsToday + 1)).toFixed(2));
    if (strategy === "least_used") return Math.max(0, 1000 - Math.round(a.usedTokensToday / 1000));
    if (strategy === "lowest_utilization") {
      return a.dailyTokenQuota > 0 ? Math.round((1 - a.usedTokensToday / a.dailyTokenQuota) * 100) : 0;
    }
    if (strategy === "least_recently_used") {
      return a.lastUsedAt ? Math.max(0, 100 - Math.min(100, Math.round((now - new Date(a.lastUsedAt).getTime()) / 60000))) : 999;
    }
    if (strategy === "health_based") {
      const base = a.healthStatus === "healthy" ? 100 : a.healthStatus === "unverified" ? 70 : 30;
      return Math.max(0, base - a.consecutiveErrors * 15);
    }
    return Math.max(1, 100 - a.priority);
  };

  if (strategy === "least_used") {
    eligible.sort((a, b) => a.usedTokensToday - b.usedTokensToday || a.priority - b.priority);
  } else if (strategy === "priority_failover") {
    eligible.sort((a, b) => a.priority - b.priority || a.consecutiveErrors - b.consecutiveErrors);
  } else if (strategy === "weighted") {
    eligible.sort((a, b) => (b.weight || 100) / (b.requestsToday + 1) - (a.weight || 100) / (a.requestsToday + 1));
  } else if (strategy === "least_recently_used") {
    eligible.sort((a, b) => {
      const ta = a.lastUsedAt ? new Date(a.lastUsedAt).getTime() : 0;
      const tb = b.lastUsedAt ? new Date(b.lastUsedAt).getTime() : 0;
      return ta - tb || a.priority - b.priority;
    });
  } else if (strategy === "lowest_utilization") {
    eligible.sort((a, b) => {
      const ua = a.dailyTokenQuota > 0 ? a.usedTokensToday / a.dailyTokenQuota : 1;
      const ub = b.dailyTokenQuota > 0 ? b.usedTokensToday / b.dailyTokenQuota : 1;
      return ua - ub || a.priority - b.priority;
    });
  } else if (strategy === "health_based") {
    const rank = (h?: AccountHealthStatus) =>
      h === "healthy" ? 0 : h === "unverified" ? 1 : h === "degraded" ? 2 : 3;
    eligible.sort((a, b) => rank(a.healthStatus) - rank(b.healthStatus) || a.consecutiveErrors - b.consecutiveErrors);
  } else {
    eligible.sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
  }

  for (const a of eligible) {
    const util = a.dailyTokenQuota > 0 ? Math.round((a.usedTokensToday / a.dailyTokenQuota) * 1000) / 10 : 0;
    trace.push({
      accountId: a.id,
      label: a.label,
      provider: a.provider,
      priority: a.priority,
      weight: a.weight,
      utilizationPct: util,
      consecutiveErrors: a.consecutiveErrors,
      eligible: true,
      score: scoreFor(a)
    });
  }

  const winner = eligible[0] || null;
  return {
    provider: normalized,
    strategy,
    selected: winner
      ? {
          id: winner.id,
          label: winner.label,
          provider: winner.provider,
          keyPreview: winner.keyPreview
        }
      : null,
    trace
  };
}

export function getCandidateAccountsForProvider(
  provider: string,
  strategy: AccountRotationStrategy,
  pinnedAccountId?: string
): Array<{ account?: ProviderAccount; apiKey: string; baseUrl?: string }> {
  const store = loadGatewayStore();
  const now = Date.now();
  const normalizedProvider = provider.toLowerCase();

  // Check if provider is disabled in the Central Provider Registry
  const spec = findProviderSpec(normalizedProvider);
  if (spec && !spec.isEnabled) {
    return [];
  }

  let eligible = store.accounts.filter((a) => {
    if (a.provider.toLowerCase() !== normalizedProvider) return false;
    if (!a.isActive) return false;
    if (a.needsReauth) return false;
    if (a.expiresAt && new Date(a.expiresAt).getTime() <= now) return false;
    if (a.cooldownUntil && a.cooldownUntil > now) return false;
    if (keyRotationBalancer.isInCooldown(a.id)) return false;
    if (a.usedTokensToday >= a.dailyTokenQuota) return false;
    return true;
  });

  // Also check ENV key pool (so ENV keys rotate & honor cooldowns just like DB accounts)
  const envMap: Record<string, string | undefined> = {
    openai: process.env.OPENAI_API_KEY,
    anthropic: process.env.ANTHROPIC_API_KEY,
    openrouter: process.env.OPENROUTER_API_KEY,
    google: process.env.GEMINI_API_KEY,
    "gemini-openai": process.env.GEMINI_API_KEY,
    groq: process.env.GROQ_API_KEY,
    deepseek: process.env.DEEPSEEK_API_KEY,
    nvidia: process.env.NVIDIA_API_KEY,
    mistral: process.env.MISTRAL_API_KEY,
    together: process.env.TOGETHER_API_KEY,
    xai: process.env.XAI_API_KEY,
    huggingface: process.env.HF_TOKEN || process.env.HUGGINGFACE_API_KEY,
    cerebras: process.env.CEREBRAS_API_KEY
  };

  const envKey = envMap[normalizedProvider]?.trim();
  const envAccountId = `env-${normalizedProvider}`;
  const envAlreadyPresent =
    Boolean(envKey) &&
    eligible.some((rec) => decryptSecret(rec.encryptedSecret) === envKey);
  const envCoolingDown = Boolean(envKey) && keyRotationBalancer.isInCooldown(envAccountId);

  const envCandidate: { account: ProviderAccount; apiKey: string; baseUrl?: string } | null =
    envKey && !envAlreadyPresent && !envCoolingDown
      ? {
          account: {
            id: envAccountId,
            provider: normalizedProvider,
            label: `Server ENV (${normalizedProvider.toUpperCase()})`,
            authType: "api_key",
            keyPreview: maskKey(envKey),
            baseUrl: normalizedProvider === "google" ? undefined : spec?.defaultBaseUrl,
            priority: 99,
            weight: 50,
            rpmLimit: 60,
            dailyTokenQuota: 2000000,
            usedTokensToday: 0,
            requestsToday: 0,
            successCount: 0,
            errorCount: 0,
            consecutiveErrors: 0,
            healthStatus: "healthy",
            isActive: true,
            createdAt: new Date().toISOString()
          },
          apiKey: envKey,
          baseUrl: normalizedProvider === "google" ? undefined : spec?.defaultBaseUrl
        }
      : null;

  if (pinnedAccountId) {
    const pinned = eligible.filter((a) => a.id === pinnedAccountId);
    const others = eligible.filter((a) => a.id !== pinnedAccountId);
    eligible = [...pinned, ...others];
  } else {
    const rotationPolicy = keyRotationBalancer.getPolicy();
    if (strategy === "least_used") {
      eligible.sort((a, b) => a.usedTokensToday - b.usedTokensToday || a.priority - b.priority);
    } else if (strategy === "priority_failover") {
      eligible.sort((a, b) => a.priority - b.priority || a.consecutiveErrors - b.consecutiveErrors);
    } else if (strategy === "weighted") {
      eligible.sort((a, b) => {
        const scoreA = (a.weight || 100) / (a.requestsToday + 1);
        const scoreB = (b.weight || 100) / (b.requestsToday + 1);
        return scoreB - scoreA;
      });
    } else if (strategy === "least_recently_used") {
      eligible.sort((a, b) => {
        const ta = a.lastUsedAt ? new Date(a.lastUsedAt).getTime() : 0;
        const tb = b.lastUsedAt ? new Date(b.lastUsedAt).getTime() : 0;
        return ta - tb || a.priority - b.priority;
      });
    } else if (strategy === "lowest_utilization") {
      eligible.sort((a, b) => {
        const ua = a.dailyTokenQuota > 0 ? a.usedTokensToday / a.dailyTokenQuota : 1;
        const ub = b.dailyTokenQuota > 0 ? b.usedTokensToday / b.dailyTokenQuota : 1;
        return ua - ub || a.priority - b.priority;
      });
    } else if (strategy === "health_based") {
      const rank = (h?: AccountHealthStatus) =>
        h === "healthy" ? 0 : h === "unverified" ? 1 : h === "degraded" ? 2 : 3;
      eligible.sort(
        (a, b) =>
          rank(a.healthStatus) - rank(b.healthStatus) ||
          a.consecutiveErrors - b.consecutiveErrors ||
          a.priority - b.priority
      );
    } else {
      eligible.sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
      if (eligible.length > 1) {
        const idx = (roundRobinCursor.get(normalizedProvider) || 0) % eligible.length;
        roundRobinCursor.set(normalizedProvider, idx + 1);
        eligible = [...eligible.slice(idx), ...eligible.slice(0, idx)];
      }
    }

    // Apply automatic RPM-headroom & health-weighted ordering so saturated keys rotate out first
    if (rotationPolicy.enabled && rotationPolicy.rotateKeysOn429 && eligible.length > 1) {
      eligible = keyRotationBalancer.orderKeyCandidates(normalizedProvider, eligible);
    }
  }

  const results: Array<{ account?: ProviderAccount; apiKey: string; baseUrl?: string }> = eligible.map(
    (rec) => {
      const { encryptedSecret, ...pub } = rec;
      const secret = decryptSecret(encryptedSecret);
      return {
        account: pub,
        apiKey: secret,
        baseUrl: rec.baseUrl || spec?.defaultBaseUrl
      };
    }
  );

  // Add ENV key into candidate pool so fallback rotates smoothly when DB keys saturate or rate-limit
  if (envCandidate) {
    results.push(envCandidate);
  }

  // Final pass: if policy respects RPM limits and some candidates still have headroom, place saturated keys last
  const policy = keyRotationBalancer.getPolicy();
  if (policy.enabled && policy.respectRpmLimits && results.length > 1 && !pinnedAccountId) {
    const withHeadroom = results.filter(
      (r) =>
        !r.account ||
        (!keyRotationBalancer.isRpmSaturated(r.account.id, r.account.rpmLimit || 60) &&
          r.account.providerQuota?.rpmRemaining !== 0)
    );
    const saturated = results.filter((r) => !withHeadroom.includes(r));
    if (withHeadroom.length > 0 && saturated.length > 0) {
      return [...withHeadroom, ...saturated];
    }
  }

  return results;
}

export function recordAccountOutcome(params: {
  accountId?: string;
  provider?: string;
  label?: string;
  rpmLimit?: number;
  success: boolean;
  tokensUsed: number;
  latencyMs?: number;
  statusCode?: number;
  errorMsg?: string;
  retryAfterMs?: number;
  rateLimitQuota?: Partial<ConfirmedProviderQuota>;
}): { backoffMs?: number } {
  if (!params.accountId || params.accountId.startsWith("keyless-")) {
    return {};
  }

  // Track ALL keys (including server ENV keys) inside the live RPM/cooldown balancer
  const balancerRes = keyRotationBalancer.recordKeyOutcome({
    accountId: params.accountId,
    provider: params.provider || params.accountId.replace(/^env-/, "") || "unknown",
    label: params.label,
    rpmLimit: params.rpmLimit,
    success: params.success,
    latencyMs: params.latencyMs,
    statusCode: params.statusCode,
    errorMsg: params.errorMsg,
    retryAfterMs: params.retryAfterMs,
    rateLimitQuota: params.rateLimitQuota
  });

  if (params.accountId.startsWith("env-")) {
    return balancerRes;
  }

  const store = loadGatewayStore();
  const idx = store.accounts.findIndex((a) => a.id === params.accountId);
  if (idx < 0) return balancerRes;

  const acct = store.accounts[idx];
  acct.requestsToday += 1;
  acct.lastUsedAt = new Date().toISOString();

  if (params.rateLimitQuota) {
    acct.providerQuota = {
      ...(acct.providerQuota || { exposure: "rate_limit_headers" }),
      ...params.rateLimitQuota
    };
  }

  if (params.success) {
    acct.successCount += 1;
    acct.consecutiveErrors = 0;
    acct.cooldownUntil = undefined;
    acct.lastError = undefined;
    acct.healthStatus = "healthy";
    acct.usedTokensToday += Math.max(0, params.tokensUsed);
  } else {
    acct.errorCount += 1;
    acct.consecutiveErrors += 1;
    acct.lastError = redactSecretsInText(params.errorMsg || "Request failed").slice(0, 180);
    if (params.statusCode === 401 || params.statusCode === 403) {
      acct.healthStatus = "needs_reauth";
      acct.needsReauth = true;
    } else if (
      params.statusCode === 429 ||
      params.statusCode === 402 ||
      params.statusCode === 503 ||
      acct.consecutiveErrors >= 2
    ) {
      acct.healthStatus = "degraded";
      const baseMs = params.statusCode === 429 ? 15_000 : params.statusCode === 402 ? 60_000 : 10_000;
      const backoffMs =
        balancerRes.backoffMs ??
        computeBackoffMs({
          attempt: acct.consecutiveErrors,
          baseMs,
          maxMs: 300_000,
          retryAfterMs: params.retryAfterMs
        });
      acct.cooldownUntil = Date.now() + backoffMs;
    } else {
      acct.healthStatus = "degraded";
    }
  }
  saveGatewayStore(store);
  return balancerRes;
}

export function recordQuotaLedgerEntry(entry: QuotaLedgerEntry) {
  const store = loadGatewayStore();
  const cleanEntry: QuotaLedgerEntry = {
    ...entry,
    errorMessage: entry.errorMessage ? redactSecretsInText(entry.errorMessage) : undefined
  };
  store.ledger.unshift(cleanEntry);
  if (store.ledger.length > 500) {
    store.ledger = store.ledger.slice(0, 500);
  }

  const keyIdx = store.keys.findIndex((k) => k.id === entry.aloKeyId);
  if (keyIdx >= 0) {
    store.keys[keyIdx].requestsCount += 1;
    store.keys[keyIdx].usedTokensToday += (entry.inputTokens || 0) + (entry.outputTokens || 0);
    store.keys[keyIdx].spentUsd = Number(
      ((store.keys[keyIdx].spentUsd || 0) + (entry.estimatedCostUsd || 0)).toFixed(6)
    );
    store.keys[keyIdx].lastUsedAt = entry.timestamp;
    cleanEntry.projectScope = cleanEntry.projectScope || store.keys[keyIdx].projectScope;
  }

  if (entry.comboId) {
    const comboIdx = store.combos.findIndex((c) => c.id === entry.comboId);
    if (comboIdx >= 0) {
      store.combos[comboIdx].requestsCount += 1;
    }
  }

  saveGatewayStore(store);
}

export function upsertSmartCombo(
  combo: Omit<SmartCombo, "createdAt" | "requestsCount"> & { createdAt?: string; requestsCount?: number }
): SmartCombo {
  const store = loadGatewayStore();
  const cleanId = combo.id.trim();
  const idx = store.combos.findIndex((c) => c.id === cleanId);
  const next: SmartCombo = {
    ...combo,
    id: cleanId,
    isStableAlias: idx >= 0 ? store.combos[idx].isStableAlias : combo.isStableAlias,
    isBuiltIn: idx >= 0 ? store.combos[idx].isBuiltIn : combo.isBuiltIn,
    requestsCount: idx >= 0 ? store.combos[idx].requestsCount : combo.requestsCount || 0,
    createdAt: idx >= 0 ? store.combos[idx].createdAt : combo.createdAt || new Date().toISOString()
  };
  if (idx >= 0) {
    store.combos[idx] = next;
  } else {
    store.combos.unshift(next);
  }
  saveGatewayStore(store);

  appendAuditLog({
    action: "route.update",
    actor: "admin",
    targetType: "route",
    targetId: cleanId,
    summary: `Updated route "${cleanId}" -> targets: ${next.targets.map((t) => `${t.provider}:${t.model}`).join(" -> ")}`,
    status: "ok"
  });

  return next;
}

export function deleteSmartCombo(id: string): boolean {
  const store = loadGatewayStore();
  const target = store.combos.find((c) => c.id === id);
  if (!target) return false;
  store.combos = store.combos.filter((c) => c.id !== id);
  saveGatewayStore(store);

  appendAuditLog({
    action: "route.delete",
    actor: "admin",
    targetType: "route",
    targetId: id,
    summary: `Deleted custom route "${id}".`,
    status: "ok"
  });
  return true;
}

export function upsertVideoJob(job: VideoJobRecord): VideoJobRecord {
  const store = loadGatewayStore();
  const idx = store.videoJobs.findIndex((j) => j.id === job.id);
  if (idx >= 0) {
    store.videoJobs[idx] = job;
  } else {
    store.videoJobs.unshift(job);
    if (store.videoJobs.length > 100) store.videoJobs = store.videoJobs.slice(0, 100);
  }
  saveGatewayStore(store);
  return job;
}

export function getVideoJob(id: string): VideoJobRecord | undefined {
  const store = loadGatewayStore();
  return store.videoJobs.find((j) => j.id === id);
}

export function upsertProxyNode(proxy: ProxyPoolNode): ProxyPoolNode {
  const store = loadGatewayStore();
  const idx = store.proxies.findIndex((p) => p.id === proxy.id);
  if (idx >= 0) {
    store.proxies[idx] = proxy;
  } else {
    store.proxies.push(proxy);
  }
  saveGatewayStore(store);
  return proxy;
}

export function deleteProxyNode(id: string): boolean {
  const store = loadGatewayStore();
  const before = store.proxies.length;
  store.proxies = store.proxies.filter((p) => p.id !== id);
  if (store.proxies.length === before) return false;
  saveGatewayStore(store);
  return true;
}

export function updateTunnelConfig(patch: Partial<TunnelBridgeConfig>): TunnelBridgeConfig {
  const store = loadGatewayStore();
  store.tunnel = {
    ...store.tunnel,
    ...patch
  };
  saveGatewayStore(store);

  appendAuditLog({
    action: "security.tunnel_update",
    actor: "admin",
    targetType: "security",
    targetId: "tunnel",
    summary: `Updated gateway tunnel/defaults (provider=${store.tunnel.tunnelProvider}, compression=${store.tunnel.defaultCompression}).`,
    status: "ok"
  });
  return store.tunnel;
}

export function clearQuotaLedger() {
  const store = loadGatewayStore();
  store.ledger = [];
  saveGatewayStore(store);

  appendAuditLog({
    action: "gateway.clear_ledger",
    actor: "admin",
    targetType: "gateway",
    targetId: "ledger",
    summary: "Cleared gateway request quota ledger.",
    status: "ok"
  });
}

export function createGatewayBackup(reason = "manual"): GatewayBackupInfo {
  const store = loadGatewayStore();
  ensureDataDirs();
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const safeReason = reason.replace(/[^a-z0-9_-]/gi, "-").slice(0, 24);
  const filename = `alo-backup-${safeReason}-${ts}.json`;
  const fullPath = path.join(BACKUPS_DIR, filename);
  const payload = JSON.stringify(store, null, 2);

  const fd = fs.openSync(fullPath, "w", 0o600);
  try {
    fs.writeFileSync(fd, payload, "utf-8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }

  const stat = fs.statSync(fullPath);
  appendAuditLog({
    action: "security.backup_create",
    actor: "admin",
    targetType: "security",
    targetId: filename,
    summary: `Created encrypted store backup "${filename}" (${store.accounts.length} accounts, ${store.keys.length} keys).`,
    status: "ok"
  });

  return {
    filename,
    createdAt: stat.mtime.toISOString(),
    sizeBytes: stat.size,
    accountsCount: store.accounts.length,
    keysCount: store.keys.length
  };
}

export function restoreGatewayBackup(filename: string): { ok: boolean; error?: string; safetyBackup?: string } {
  ensureDataDirs();
  const safeName = path.basename(filename || "");
  if (!safeName.endsWith(".json")) {
    return { ok: false, error: "Invalid backup filename." };
  }
  const fullPath = path.join(BACKUPS_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return { ok: false, error: `Backup file "${safeName}" not found.` };
  }

  const parsed = parseGatewayStoreFile(fullPath);
  if (!parsed) {
    return { ok: false, error: "Backup file failed JSON/schema validation." };
  }

  // Always preserve current state before restoring
  const preRestore = createGatewayBackup("pre-restore");
  saveGatewayStore(parsed);

  appendAuditLog({
    action: "security.backup_restore",
    actor: "admin",
    targetType: "security",
    targetId: safeName,
    summary: `Restored gateway store from backup "${safeName}" (pre-restore snapshot: ${preRestore.filename}).`,
    status: "ok"
  });

  return { ok: true, safetyBackup: preRestore.filename };
}

export function rotateMasterEncryptionKey(): {
  ok: boolean;
  reEncryptedAccounts: number;
  newFingerprint: string;
  source: "env" | "file";
  backupFilename: string;
  note: string;
} {
  const store = loadGatewayStore();
  const backup = createGatewayBackup("pre-key-rotation");
  const keyInfo = getMasterKeyInfo();

  // Decrypt all secrets BEFORE updating master key
  const decryptedByAcct = new Map<string, string>();
  for (const acct of store.accounts) {
    if (acct.encryptedSecret) {
      const plain = decryptSecret(acct.encryptedSecret);
      if (plain) decryptedByAcct.set(acct.id, plain);
    }
  }

  if (keyInfo.source === "file") {
    const nextKey = crypto.randomBytes(32);
    const tmpKeyPath = `${MASTER_KEY_PATH}.${process.pid}.tmp`;
    const fd = fs.openSync(tmpKeyPath, "w", 0o600);
    try {
      fs.writeFileSync(fd, nextKey.toString("hex"), "utf-8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpKeyPath, MASTER_KEY_PATH);
  }

  let reEncryptedAccounts = 0;
  for (const acct of store.accounts) {
    const plain = decryptedByAcct.get(acct.id);
    if (plain) {
      acct.encryptedSecret = encryptSecret(plain);
      reEncryptedAccounts++;
    }
  }
  saveGatewayStore(store);

  const nextInfo = getMasterKeyInfo();
  const note =
    keyInfo.source === "env"
      ? `Re-encrypted ${reEncryptedAccounts} account(s) under active ALO_GATEWAY_SECRET (${nextInfo.fingerprint}).`
      : `Generated new AES-256-GCM master key (${nextInfo.fingerprint}) and re-encrypted ${reEncryptedAccounts} account(s).`;

  appendAuditLog({
    action: "security.rotate_master_key",
    actor: "admin",
    targetType: "security",
    targetId: nextInfo.fingerprint,
    summary: `${note} Pre-rotation backup: ${backup.filename}.`,
    status: "ok"
  });

  return {
    ok: true,
    reEncryptedAccounts,
    newFingerprint: nextInfo.fingerprint,
    source: nextInfo.source,
    backupFilename: backup.filename,
    note
  };
}

export function reloadGatewayStoreFromDisk(): GatewayStoreFile {
  cachedStore = null;
  return loadGatewayStore();
}

