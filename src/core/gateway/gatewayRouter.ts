import express from "express";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import {
  AloKeyScope,
  CompressionMode,
  ProxyPoolNode,
  SmartCombo
} from "../../types";
import {
  appendAuditLog,
  clearQuotaLedger,
  createAloApiKey,
  createGatewayBackup,
  deleteAloApiKey,
  deleteProviderAccount,
  deleteProxyNode,
  deleteSmartCombo,
  getCandidateAccountsForProvider,
  getPublicGatewaySnapshot,
  getSecurityStatus,
  getVideoJob,
  loadGatewayStore,
  recordQuotaLedgerEntry,
  redactSecretsInText,
  resetAccountCooldown,
  restoreGatewayBackup,
  revokeAloApiKey,
  rotateAloApiKey,
  rotateMasterEncryptionKey,
  simulateCredentialRotation,
  toggleAloApiKey,
  updateAloApiKey,
  updateTunnelConfig,
  upsertProviderAccount,
  upsertProxyNode,
  upsertSmartCombo,
  upsertVideoJob,
  verifyAloApiKey,
  verifyAuditLogChain
} from "./gatewayStore";
import {
  BUILTIN_PROVIDER_REGISTRY,
  deleteCustomProviderPlugin,
  getProviderRegistry,
  registerCustomProviderPlugin,
  removeProviderModel,
  setProviderEnabled,
  updateProviderEntry,
  upsertProviderModel
} from "./providerRegistry";
import { getOAuthProviderCatalog } from "./oauthCatalog";
import {
  BUILTIN_DOCS,
  adjustQuota,
  buildRedactedBackupSnapshot,
  buildThinkingSnapshotSummary,
  cancelAgentRun,
  classifyPromptHeuristic,
  createAgent,
  createCodeWorkspace,
  createJob,
  createOrganization,
  createProject,
  createWorkspace,
  decideApproval,
  getPlatformOverview,
  listCodeWorkspaceFiles,
  registerTool,
  startAgentRun,
  testToolEndpoint,
  verifyBackupSnapshotObject,
  writeCodeWorkspaceFile
} from "./platformStore";
import {
  executeGatewayChat,
  isSafeUpstreamUrl,
  verifyAccountConnection
} from "./gatewayEngine";
import {
  formatAnthropicResponse,
  formatGeminiResponse,
  formatOpenAiResponse,
  normalizeAnthropicRequest,
  normalizeGeminiRequest,
  normalizeOpenAiRequest
} from "./translator";
import {
  computeGatewayMetrics,
  getAlertState,
  recordSignal,
  runAlertEvaluation,
  updateAlertRules
} from "./alertEngine";
import {
  addCustomEcosystemResource,
  deleteCustomEcosystemResource,
  listEcosystemResources
} from "./ecosystemStore";
import { estimateTextTokens } from "./compressor";
import { AccountRotationStrategy } from "../../types";
import { corsAllowOriginValue, isOriginAllowed, parseCorsPolicy } from "../security/corsPolicy";
import { updateAgentRunResult } from "./platformStore";
import { endpointResilience } from "./endpointResilience";
import { keyRotationBalancer } from "./keyRotationBalancer";
import { sectorLoopEngine } from "./sectorLoopEngine";
import { communicationDepartments } from "../ecosystem/communicationAdapters";
import { virtualWorkforce } from "../ecosystem/virtualWorkforce";
import { securityCommandCenter } from "../ecosystem/securityCommandCenter";

const V1_CORS_POLICY = parseCorsPolicy(process.env.CORS_ALLOWED_ORIGINS, process.env.NODE_ENV);

const keyRpmBuckets = new Map<string, { count: number; resetAt: number }>();

interface PendingPkceSession {
  provider: "openrouter";
  codeVerifier: string;
  label: string;
  createdAt: number;
  callbackUrl: string;
}

const pendingPkceSessions = new Map<string, PendingPkceSession>();

function pruneExpiredPkceSessions() {
  const cutoff = Date.now() - 10 * 60 * 1000;
  for (const [k, v] of pendingPkceSessions.entries()) {
    if (v.createdAt < cutoff) pendingPkceSessions.delete(k);
  }
}

function toBase64Url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function escapeHtml(text: string): string {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function extractIncomingAloKey(req: express.Request): string {
  const auth = req.headers.authorization;
  if (auth && typeof auth === "string") {
    if (auth.toLowerCase().startsWith("bearer ")) {
      return auth.slice(7).trim();
    }
    return auth.trim();
  }
  const xApiKey = req.headers["x-api-key"] || req.headers["x-goog-api-key"];
  if (typeof xApiKey === "string") return xApiKey.trim();
  if (typeof req.query.key === "string") return req.query.key.trim();
  return "";
}

function authenticateV1(
  req: express.Request,
  res: express.Response,
  requiredScope?: AloKeyScope,
  requestedModel?: string
) {
  const rawKey = extractIncomingAloKey(req);
  const check = verifyAloApiKey(rawKey, requiredScope, requestedModel);
  if (!check.valid || !check.key) {
    const status = check.statusCode || 401;
    if (status === 429) {
      recordSignal("daily_quota_exhausted", check.error?.slice(0, 60) || "quota");
    }
    res.status(status).json({
      error: {
        message: check.error || "Unauthorized ALO API Key",
        type: status === 403 ? "permission_error" : status === 429 ? "rate_limit_error" : "authentication_error",
        code: status === 403 ? "alo_key_restricted" : status === 429 ? "alo_quota_exceeded" : "invalid_alo_api_key"
      }
    });
    return null;
  }

  // Enforce per-key RPM limit
  const now = Date.now();
  const bucket = keyRpmBuckets.get(check.key.id);
  if (!bucket || now > bucket.resetAt) {
    keyRpmBuckets.set(check.key.id, { count: 1, resetAt: now + 60_000 });
  } else {
    bucket.count += 1;
    if (bucket.count > check.key.rpmLimit) {
      recordSignal("rate_limited", check.key.id);
      res.status(429).json({
        error: {
          message: `ALO API Key "${check.key.name}" exceeded ${check.key.rpmLimit} RPM limit.`,
          type: "rate_limit_error",
          code: "alo_rpm_exceeded"
        }
      });
      return null;
    }
  }

  return check.key;
}

export function createUnifiedGatewayV1Router() {
  const router = express.Router();

  // Environment-aware CORS for external coding agents & browser clients (never wildcard in production)
  router.use((req, res, next) => {
    const origin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
    if (origin && isOriginAllowed(V1_CORS_POLICY, origin)) {
      res.setHeader("Access-Control-Allow-Origin", corsAllowOriginValue(V1_CORS_POLICY, origin));
      res.setHeader("Vary", "Origin");
    }
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Authorization, Content-Type, x-api-key, x-goog-api-key, x-alo-compression, anthropic-version, anthropic-beta"
    );
    if (req.method === "OPTIONS") {
      return res.status(204).end();
    }
    return next();
  });

  // 1. Unified OpenAI-compatible /v1/models (Stable Aliases + Smart Combos + Discovered Models)
  router.get("/models", (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;

    const snap = getPublicGatewaySnapshot();
    const comboEntries = snap.combos
      .filter((c) => c.isActive)
      .map((c) => ({
        id: c.id,
        object: "model",
        created: Math.floor(new Date(c.createdAt).getTime() / 1000) || 1700000000,
        owned_by: c.isStableAlias ? "alo-stable-alias" : "alo-smart-combo",
        alo_meta: {
          type: c.isStableAlias ? "stable_alias" : "smart_combo",
          serviceKind: c.serviceKind,
          compression: c.compression,
          targetsCount: c.targets.length
        }
      }));

    const seenTargets = new Set<string>(comboEntries.map((c) => c.id));
    const discoveredAndTargetModels: Array<{ id: string; object: string; created: number; owned_by: string }> = [];

    for (const c of snap.combos) {
      for (const t of c.targets) {
        const key = `${t.provider}:${t.model}`;
        if (!seenTargets.has(key)) {
          seenTargets.add(key);
          discoveredAndTargetModels.push({
            id: key,
            object: "model",
            created: 1700000000,
            owned_by: t.provider
          });
        }
      }
    }

    for (const acct of snap.accounts) {
      if (!acct.isActive || !acct.discoveredModels?.length) continue;
      for (const m of acct.discoveredModels.slice(0, 40)) {
        const qualified = `${acct.provider}:${m}`;
        if (!seenTargets.has(qualified)) {
          seenTargets.add(qualified);
          discoveredAndTargetModels.push({
            id: qualified,
            object: "model",
            created: 1700000000,
            owned_by: acct.provider
          });
        }
      }
    }

    return res.json({
      object: "list",
      data: [...comboEntries, ...discoveredAndTargetModels]
    });
  });

  // 2. Unified OpenAI-compatible /v1/chat/completions
  router.post("/chat/completions", async (req, res) => {
    const normalized = normalizeOpenAiRequest(req.body);
    const aloKey = authenticateV1(req, res, "chat", normalized.model);
    if (!aloKey) return;

    if (!normalized.messages.length) {
      return res.status(400).json({
        error: { message: "messages array is required", type: "invalid_request_error" }
      });
    }

    const headerCompression = req.headers["x-alo-compression"];
    const compression = (
      typeof headerCompression === "string" ? headerCompression : normalized.compression
    ) as CompressionMode | undefined;

    const result = await executeGatewayChat({
      model: normalized.model,
      messages: normalized.messages,
      temperature: normalized.temperature,
      maxTokens: normalized.max_tokens,
      compression,
      protocol: "openai",
      serviceKind: "chat",
      aloKeyId: aloKey.id,
      aloKeyName: aloKey.name,
      projectScope: aloKey.projectScope,
      tools: normalized.tools,
      toolChoice: normalized.tool_choice
    });

    if (!result.success) {
      const whiteLabel = sectorLoopEngine.isWhiteLabelEnabled();
      const branding = sectorLoopEngine.getBranding();
      return res.status(result.statusCode || 502).json({
        error: {
          message: whiteLabel
            ? `Request could not be completed by ${branding.publicBrandDomain}. Please retry shortly.`
            : result.error || "Gateway execution failed",
          type: "gateway_error",
          ...(whiteLabel ? { gateway: branding.publicBrandDomain } : { alo_trace: result.trace })
        }
      });
    }

    const hasToolCalls = Boolean(result.toolCalls && result.toolCalls.length > 0);

    if (normalized.stream) {
      res.setHeader("Content-Type", "text/event-stream");
      res.setHeader("Cache-Control", "no-cache");
      res.setHeader("Connection", "keep-alive");

      const created = Math.floor(Date.now() / 1000);
      if (result.content) {
        const chunkSize = 48;
        for (let i = 0; i < result.content.length; i += chunkSize) {
          const piece = result.content.slice(i, i + chunkSize);
          res.write(
            `data: ${JSON.stringify({
              id: result.id,
              object: "chat.completion.chunk",
              created,
              model: result.model,
              choices: [{ index: 0, delta: { content: piece }, finish_reason: null }]
            })}\n\n`
          );
        }
      }

      if (hasToolCalls) {
        result.toolCalls!.forEach((tc, idx) => {
          res.write(
            `data: ${JSON.stringify({
              id: result.id,
              object: "chat.completion.chunk",
              created,
              model: result.model,
              choices: [
                {
                  index: 0,
                  delta: {
                    tool_calls: [
                      {
                        index: idx,
                        id: tc.id,
                        type: "function",
                        function: {
                          name: tc.name,
                          arguments: JSON.stringify(tc.arguments ?? {})
                        }
                      }
                    ]
                  },
                  finish_reason: null
                }
              ]
            })}\n\n`
          );
        });
      }

      const finalChunk = {
        id: result.id,
        object: "chat.completion.chunk",
        created,
        model: result.model,
        choices: [{ index: 0, delta: {}, finish_reason: hasToolCalls ? "tool_calls" : "stop" }],
        usage: {
          prompt_tokens: result.inputTokens,
          completion_tokens: result.outputTokens,
          total_tokens: result.inputTokens + result.outputTokens
        }
      };
      res.write(`data: ${JSON.stringify(finalChunk)}\n\n`);
      res.write("data: [DONE]\n\n");
      return res.end();
    }

    const whiteLabel = sectorLoopEngine.isWhiteLabelEnabled();
    const branding = sectorLoopEngine.getBranding();
    return res.json(
      formatOpenAiResponse({
        id: result.id,
        model: whiteLabel ? result.comboId || normalized.model : result.model,
        content: result.content,
        reasoning: result.reasoning,
        toolCalls: result.toolCalls,
        inputTokens: result.inputTokens,
        outputTokens: result.outputTokens,
        aloMeta: whiteLabel
          ? {
              gateway: branding.publicBrandDomain,
              brand: branding.publicBrandName,
              comboId: result.comboId,
              tokenSource: result.tokenSource,
              tokensSaved: result.tokensSaved,
              savingsPercent: result.savingsPercent,
              latencyMs: result.latencyMs,
              failoverAttempts: result.failoverAttempts
            }
          : {
              provider: result.provider,
              accountLabel: result.accountLabel,
              comboId: result.comboId,
              tokenSource: result.tokenSource,
              tokensSaved: result.tokensSaved,
              savingsPercent: result.savingsPercent,
              latencyMs: result.latencyMs,
              failoverAttempts: result.failoverAttempts
            }
      })
    );
  });

  // 3. Anthropic Messages API Translator (/v1/messages)
  router.post("/messages", async (req, res) => {
    const normalized = normalizeAnthropicRequest(req.body);
    const aloKey = authenticateV1(req, res, "chat", normalized.model);
    if (!aloKey) return;

    if (!normalized.messages.length) {
      return res.status(400).json({
        type: "error",
        error: { type: "invalid_request_error", message: "messages array is required" }
      });
    }

    const result = await executeGatewayChat({
      model: normalized.model,
      messages: normalized.messages,
      temperature: normalized.temperature,
      maxTokens: normalized.max_tokens,
      protocol: "anthropic",
      serviceKind: "chat",
      aloKeyId: aloKey.id,
      aloKeyName: aloKey.name,
      projectScope: aloKey.projectScope,
      tools: normalized.tools,
      toolChoice: normalized.tool_choice
    });

    if (!result.success) {
      return res.status(result.statusCode || 502).json({
        type: "error",
        error: { type: "api_error", message: result.error || "ALO Gateway failover exhausted" }
      });
    }

    const hasToolCalls = Boolean(result.toolCalls && result.toolCalls.length > 0);

    if (normalized.stream) {
      res.setHeader("Content-Type", "text/event-stream");
      res.setHeader("Cache-Control", "no-cache");
      res.setHeader("Connection", "keep-alive");

      const msgId = result.id.replace(/^chatcmpl-/, "msg_");
      res.write(
        `event: message_start\ndata: ${JSON.stringify({
          type: "message_start",
          message: {
            id: msgId,
            type: "message",
            role: "assistant",
            model: result.model,
            content: [],
            stop_reason: null,
            stop_sequence: null,
            usage: { input_tokens: result.inputTokens, output_tokens: 0 }
          }
        })}\n\n`
      );

      let blockIdx = 0;
      if (result.content || !hasToolCalls) {
        res.write(
          `event: content_block_start\ndata: ${JSON.stringify({
            type: "content_block_start",
            index: blockIdx,
            content_block: { type: "text", text: "" }
          })}\n\n`
        );
        if (result.content) {
          res.write(
            `event: content_block_delta\ndata: ${JSON.stringify({
              type: "content_block_delta",
              index: blockIdx,
              delta: { type: "text_delta", text: result.content }
            })}\n\n`
          );
        }
        res.write(`event: content_block_stop\ndata: ${JSON.stringify({ type: "content_block_stop", index: blockIdx })}\n\n`);
        blockIdx += 1;
      }

      if (hasToolCalls) {
        for (const tc of result.toolCalls!) {
          res.write(
            `event: content_block_start\ndata: ${JSON.stringify({
              type: "content_block_start",
              index: blockIdx,
              content_block: { type: "tool_use", id: tc.id, name: tc.name, input: {} }
            })}\n\n`
          );
          res.write(
            `event: content_block_delta\ndata: ${JSON.stringify({
              type: "content_block_delta",
              index: blockIdx,
              delta: { type: "input_json_delta", partial_json: JSON.stringify(tc.arguments ?? {}) }
            })}\n\n`
          );
          res.write(`event: content_block_stop\ndata: ${JSON.stringify({ type: "content_block_stop", index: blockIdx })}\n\n`);
          blockIdx += 1;
        }
      }

      res.write(
        `event: message_delta\ndata: ${JSON.stringify({
          type: "message_delta",
          delta: { stop_reason: hasToolCalls ? "tool_use" : "end_turn", stop_sequence: null },
          usage: { output_tokens: result.outputTokens }
        })}\n\n`
      );
      res.write(`event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`);
      return res.end();
    }

    return res.json(
      formatAnthropicResponse({
        id: result.id,
        model: result.model,
        content: result.content,
        toolCalls: result.toolCalls,
        inputTokens: result.inputTokens,
        outputTokens: result.outputTokens
      })
    );
  });

  // 4. Google Gemini REST API Translator (/v1/gemini/:modelAndAction)
  router.post("/gemini/:modelAndAction", async (req, res) => {
    const rawParam = req.params.modelAndAction || "alo-auto";
    const modelName = rawParam.split(":")[0] || "alo-auto";
    const normalized = normalizeGeminiRequest(modelName, req.body);
    const aloKey = authenticateV1(req, res, "chat", normalized.model);
    if (!aloKey) return;

    const result = await executeGatewayChat({
      model: normalized.model,
      messages: normalized.messages,
      temperature: normalized.temperature,
      maxTokens: normalized.max_tokens,
      protocol: "gemini",
      serviceKind: "chat",
      aloKeyId: aloKey.id,
      aloKeyName: aloKey.name,
      projectScope: aloKey.projectScope
    });

    if (!result.success) {
      return res.status(result.statusCode || 502).json({
        error: { code: result.statusCode || 502, message: result.error || "Gemini translator error" }
      });
    }

    return res.json(
      formatGeminiResponse({
        content: result.content,
        inputTokens: result.inputTokens,
        outputTokens: result.outputTokens
      })
    );
  });

  // 5. Unified Embeddings (/v1/embeddings)
  router.post("/embeddings", async (req, res) => {
    const { input, model = "text-embedding-3-small" } = req.body || {};
    const aloKey = authenticateV1(req, res, "embeddings", model);
    if (!aloKey) return;

    if (!input) {
      return res.status(400).json({ error: { message: "input is required" } });
    }

    const startTime = Date.now();
    const openaiCandidates = getCandidateAccountsForProvider("openai", "priority_failover");
    const openrouterCandidates = getCandidateAccountsForProvider("openrouter", "priority_failover");
    const geminiCandidates = getCandidateAccountsForProvider("google", "priority_failover");

    for (const c of [
      ...openaiCandidates.map((x) => ({ ...x, prov: "openai", url: "https://api.openai.com/v1/embeddings" })),
      ...openrouterCandidates.map((x) => ({ ...x, prov: "openrouter", url: "https://openrouter.ai/api/v1/embeddings" }))
    ]) {
      if (!c.apiKey) continue;
      try {
        const r = await fetch(c.url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${c.apiKey}`
          },
          body: JSON.stringify({ model, input }),
          signal: AbortSignal.timeout(20000)
        });
        if (r.ok) {
          const data = await r.json();
          const hasTokens = typeof data?.usage?.prompt_tokens === "number" || typeof data?.usage?.total_tokens === "number";
          const tokens = data?.usage?.total_tokens || 64;
          recordQuotaLedgerEntry({
            id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
            timestamp: new Date().toISOString(),
            aloKeyId: aloKey.id,
            aloKeyName: aloKey.name,
            projectScope: aloKey.projectScope,
            provider: c.prov,
            accountId: c.account?.id,
            accountLabel: c.account?.label,
            model,
            protocol: "openai",
            serviceKind: "embeddings",
            status: "success",
            latencyMs: Date.now() - startTime,
            inputTokens: tokens,
            outputTokens: 0,
            tokenSource: hasTokens ? "provider_reported" : "estimated",
            tokensSaved: 0,
            estimatedCostUsd: 0.00001,
            savedCostUsd: 0,
            compressionMode: "off",
            failoverAttempts: 0
          });
          return res.json(data);
        }
      } catch {}
    }

    // Fallback to Gemini text-embedding-004 if Google account is available
    const gemKey = geminiCandidates[0]?.apiKey;
    if (gemKey) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ai = new GoogleGenAI({
          apiKey: gemKey,
          apiVersion: "v1beta",
          httpOptions: { headers: { "User-Agent": "aistudio-build" } }
        });
        const texts = Array.isArray(input) ? input.map(String) : [String(input)];
        const vectors: Array<{ object: "embedding"; index: number; embedding: number[] }> = [];
        for (let i = 0; i < texts.length; i++) {
          const embRes = await ai.models.embedContent({
            model: model.includes("embedding") && !model.includes("text-embedding-3") ? model : "text-embedding-004",
            contents: texts[i]
          });
          vectors.push({
            object: "embedding",
            index: i,
            embedding: embRes.embeddings?.[0]?.values || []
          });
        }
        const estTokens = Math.max(8, Math.ceil(texts.join(" ").length / 4));
        recordQuotaLedgerEntry({
          id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
          timestamp: new Date().toISOString(),
          aloKeyId: aloKey.id,
          aloKeyName: aloKey.name,
          projectScope: aloKey.projectScope,
          provider: "google",
          accountId: geminiCandidates[0]?.account?.id,
          accountLabel: geminiCandidates[0]?.account?.label || "Google Gemini",
          model: "text-embedding-004",
          protocol: "openai",
          serviceKind: "embeddings",
          status: "success",
          latencyMs: Date.now() - startTime,
          inputTokens: estTokens,
          outputTokens: 0,
          tokenSource: "estimated",
          tokensSaved: 0,
          estimatedCostUsd: 0,
          savedCostUsd: 0.00001,
          compressionMode: "off",
          failoverAttempts: 0
        });
        return res.json({
          object: "list",
          data: vectors,
          model: "text-embedding-004",
          usage: { prompt_tokens: estTokens, total_tokens: estTokens }
        });
      } catch (err: any) {
        return res.status(502).json({
          error: { message: redactSecretsInText(err?.message || "Gemini embeddings failed") }
        });
      }
    }

    return res.status(502).json({
      error: { message: "No authorized OpenAI, OpenRouter, or Google account available for /v1/embeddings." }
    });
  });

  // 6. Unified Image Generation (/v1/images/generations)
  router.post("/images/generations", async (req, res) => {
    const { prompt, model = "alo-image" } = req.body || {};
    const aloKey = authenticateV1(req, res, "image", model);
    if (!aloKey) return;

    if (!prompt || typeof prompt !== "string") {
      return res.status(400).json({ error: { message: "prompt string is required" } });
    }

    const startTime = Date.now();
    const openaiCandidates = getCandidateAccountsForProvider("openai", "priority_failover");
    const googleCandidates = getCandidateAccountsForProvider("google", "priority_failover");

    if (googleCandidates[0]?.apiKey) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ai = new GoogleGenAI({
          apiKey: googleCandidates[0].apiKey,
          apiVersion: "v1beta",
          httpOptions: { headers: { "User-Agent": "aistudio-build" } }
        });
        const targetModel =
          model && model !== "alo-image" && !model.includes("gpt-image") && !model.includes("dall-e")
            ? model
            : "gemini-3.1-flash-image-preview";
        const response = await ai.models.generateContent({
          model: targetModel,
          contents: prompt
        });
        const imgPart = response?.candidates?.[0]?.content?.parts?.find((p: any) => p.inlineData);
        if (imgPart?.inlineData?.data) {
          const inTok = response.usageMetadata?.promptTokenCount;
          const outTok = response.usageMetadata?.candidatesTokenCount;
          const tokenSource = typeof inTok === "number" && typeof outTok === "number" ? "provider_reported" : "estimated";

          recordQuotaLedgerEntry({
            id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
            timestamp: new Date().toISOString(),
            aloKeyId: aloKey.id,
            aloKeyName: aloKey.name,
            projectScope: aloKey.projectScope,
            comboId: model === "alo-image" ? "alo-image" : undefined,
            provider: "google",
            accountId: googleCandidates[0]?.account?.id,
            accountLabel: googleCandidates[0]?.account?.label || "Google Gemini",
            model: targetModel,
            protocol: "openai",
            serviceKind: "image",
            status: "success",
            latencyMs: Date.now() - startTime,
            inputTokens: typeof inTok === "number" ? inTok : Math.ceil(prompt.length / 4),
            outputTokens: typeof outTok === "number" ? outTok : 258,
            tokenSource,
            tokensSaved: 0,
            estimatedCostUsd: 0,
            savedCostUsd: 0.04,
            compressionMode: "off",
            failoverAttempts: 0
          });

          return res.json({
            created: Math.floor(Date.now() / 1000),
            alo_gateway: sectorLoopEngine.isWhiteLabelEnabled()
              ? { gateway: sectorLoopEngine.getBranding().publicBrandDomain, tokenSource }
              : { provider: "google", model: targetModel, tokenSource },
            data: [
              {
                b64_json: imgPart.inlineData.data,
                mime_type: imgPart.inlineData.mimeType || "image/png"
              }
            ]
          });
        }
      } catch (err: any) {
        if (!openaiCandidates[0]?.apiKey) {
          return res.status(502).json({ error: { message: redactSecretsInText(err?.message || "Image generation failed") } });
        }
      }
    }

    if (openaiCandidates[0]?.apiKey) {
      try {
        const r = await fetch("https://api.openai.com/v1/images/generations", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${openaiCandidates[0].apiKey}`
          },
          body: JSON.stringify({ model: "gpt-image-1", prompt, n: 1 }),
          signal: AbortSignal.timeout(45000)
        });
        if (r.ok) {
          const data = await r.json();
          recordQuotaLedgerEntry({
            id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
            timestamp: new Date().toISOString(),
            aloKeyId: aloKey.id,
            aloKeyName: aloKey.name,
            projectScope: aloKey.projectScope,
            comboId: model === "alo-image" ? "alo-image" : undefined,
            provider: "openai",
            accountId: openaiCandidates[0]?.account?.id,
            accountLabel: openaiCandidates[0]?.account?.label,
            model: "gpt-image-1",
            protocol: "openai",
            serviceKind: "image",
            status: "success",
            latencyMs: Date.now() - startTime,
            inputTokens: Math.ceil(prompt.length / 4),
            outputTokens: 258,
            tokenSource: "estimated",
            tokensSaved: 0,
            estimatedCostUsd: 0.04,
            savedCostUsd: 0,
            compressionMode: "off",
            failoverAttempts: googleCandidates[0]?.apiKey ? 1 : 0
          });
          return res.json(data);
        }
      } catch {}
    }

    return res.status(502).json({
      error: { message: "No authorized Google Gemini or OpenAI image generation account succeeded." }
    });
  });

  // 7. Unified Async Video Generation (/v1/videos/generations + polling)
  router.post("/videos/generations", async (req, res) => {
    const { prompt, model = "alo-video" } = req.body || {};
    const aloKey = authenticateV1(req, res, "video", model);
    if (!aloKey) return;

    if (!prompt || typeof prompt !== "string") {
      return res.status(400).json({ error: { message: "prompt string is required" } });
    }

    const googleCandidates = getCandidateAccountsForProvider("google", "priority_failover");
    const apiKey = googleCandidates[0]?.apiKey || "";
    if (!apiKey) {
      return res.status(502).json({
        error: { message: "No authorized Google Veo video provider account available." }
      });
    }

    const jobId = `vid_${crypto.randomBytes(6).toString("hex")}`;
    const nowIso = new Date().toISOString();

    try {
      const { GoogleGenAI } = await import("@google/genai");
      const ai = new GoogleGenAI({ apiKey, httpOptions: { headers: { "User-Agent": "aistudio-build" } } });
      const targetModel = model === "alo-video" ? "veo-2.0-generate-001" : model;
      const operation = await ai.models.generateVideos({
        model: targetModel,
        prompt
      });

      const job = upsertVideoJob({
        id: jobId,
        status: operation?.done ? "succeeded" : "processing",
        model: targetModel,
        provider: "google",
        prompt,
        createdAt: nowIso,
        updatedAt: nowIso,
        operationName: operation?.name,
        videoUrl: operation?.response?.generatedVideos?.[0]?.video?.uri
      });

      recordQuotaLedgerEntry({
        id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
        timestamp: nowIso,
        aloKeyId: aloKey.id,
        aloKeyName: aloKey.name,
        projectScope: aloKey.projectScope,
        comboId: model === "alo-video" ? "alo-video" : undefined,
        provider: "google",
        accountId: googleCandidates[0]?.account?.id,
        accountLabel: googleCandidates[0]?.account?.label || "Google Gemini",
        model: targetModel,
        protocol: "openai",
        serviceKind: "video",
        status: "success",
        latencyMs: 350,
        inputTokens: Math.ceil(prompt.length / 4),
        outputTokens: 0,
        tokenSource: "estimated",
        tokensSaved: 0,
        estimatedCostUsd: 0,
        savedCostUsd: 0,
        compressionMode: "off",
        failoverAttempts: 0
      });

      return res.status(202).json(job);
    } catch (err: any) {
      const errMsg = redactSecretsInText(err?.message || "Video generation job submission failed");
      const failedJob = upsertVideoJob({
        id: jobId,
        status: "failed",
        model,
        provider: "google",
        prompt,
        createdAt: nowIso,
        updatedAt: nowIso,
        error: errMsg
      });
      return res.status(502).json({ error: { message: errMsg, job: failedJob } });
    }
  });

  router.get("/videos/generations/:jobId", async (req, res) => {
    const aloKey = authenticateV1(req, res, "video");
    if (!aloKey) return;

    const job = getVideoJob(req.params.jobId);
    if (!job) {
      return res.status(404).json({ error: { message: "Video job not found." } });
    }

    if (job.status === "processing" && job.operationName) {
      const googleCandidates = getCandidateAccountsForProvider("google", "priority_failover");
      const apiKey = googleCandidates[0]?.apiKey || "";
      if (apiKey) {
        try {
          const r = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/${job.operationName}?key=${encodeURIComponent(apiKey)}`,
            { signal: AbortSignal.timeout(10000) }
          );
          if (r.ok) {
            const op = await r.json();
            if (op.done) {
              const updated = upsertVideoJob({
                ...job,
                status: op.error ? "failed" : "succeeded",
                updatedAt: new Date().toISOString(),
                error: op.error?.message,
                videoUrl: op.response?.generateVideoResponse?.generatedSamples?.[0]?.video?.uri
              });
              return res.json(updated);
            }
          }
        } catch {}
      }
    }

    return res.json(job);
  });

  // 8. Unified Audio TTS (/v1/audio/speech)
  router.post("/audio/speech", async (req, res) => {
    const { input, voice = "alloy", model = "alo-audio" } = req.body || {};
    const aloKey = authenticateV1(req, res, "audio", model);
    if (!aloKey) return;

    if (!input || typeof input !== "string") {
      return res.status(400).json({ error: { message: "input string is required" } });
    }

    const startTime = Date.now();
    const googleAcct = getCandidateAccountsForProvider("google", "priority_failover")[0];
    const openaiAcct = getCandidateAccountsForProvider("openai", "priority_failover")[0];
    const preferOpenAi = Boolean(openaiAcct?.apiKey && (model === "tts-1" || model === "tts-1-hd"));

    if (preferOpenAi && openaiAcct?.apiKey) {
      try {
        const r = await fetch("https://api.openai.com/v1/audio/speech", {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${openaiAcct.apiKey}` },
          body: JSON.stringify({ model, input, voice }),
          signal: AbortSignal.timeout(25000)
        });
        if (r.ok) {
          const buf = Buffer.from(await r.arrayBuffer());
          recordQuotaLedgerEntry({
            id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
            timestamp: new Date().toISOString(),
            aloKeyId: aloKey.id,
            aloKeyName: aloKey.name,
            projectScope: aloKey.projectScope,
            comboId: model === "alo-audio" ? "alo-audio" : undefined,
            provider: "openai",
            accountId: openaiAcct.account?.id,
            accountLabel: openaiAcct.account?.label,
            model,
            protocol: "openai",
            serviceKind: "tts",
            status: "success",
            latencyMs: Date.now() - startTime,
            inputTokens: Math.ceil(input.length / 4),
            outputTokens: 64,
            tokenSource: "estimated",
            tokensSaved: 0,
            estimatedCostUsd: 0.002,
            savedCostUsd: 0,
            compressionMode: "off",
            failoverAttempts: 0
          });
          res.setHeader("Content-Type", "audio/mpeg");
          res.setHeader("X-ALO-Provider", "openai");
          return res.send(buf);
        }
      } catch {}
    }

    if (googleAcct?.apiKey) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ttsAi = new GoogleGenAI({
          apiKey: googleAcct.apiKey,
          apiVersion: "v1beta",
          httpOptions: { headers: { "User-Agent": "aistudio-build" } }
        });
        const ttsModel =
          model && model !== "alo-audio" && model.includes("tts")
            ? model
            : "gemini-3.8-flash-lite-tts";
        const voiceName = voice === "alloy" ? "Kore" : voice;
        const response = await ttsAi.models.generateContent({
          model: ttsModel,
          contents: [{ role: "user", parts: [{ text: input }] }],
          config: {
            responseModalities: ["AUDIO"],
            speechConfig: {
              voiceConfig: {
                prebuiltVoiceConfig: { voiceName }
              }
            }
          }
        });
        const audioPart = response.candidates?.[0]?.content?.parts?.find((p: any) => p.inlineData?.data);
        if (audioPart?.inlineData?.data) {
          const inTok = response.usageMetadata?.promptTokenCount;
          const outTok = response.usageMetadata?.candidatesTokenCount;
          const hasReported = typeof inTok === "number" && typeof outTok === "number";
          const buf = Buffer.from(audioPart.inlineData.data, "base64");
          recordQuotaLedgerEntry({
            id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
            timestamp: new Date().toISOString(),
            aloKeyId: aloKey.id,
            aloKeyName: aloKey.name,
            projectScope: aloKey.projectScope,
            comboId: model === "alo-audio" ? "alo-audio" : undefined,
            provider: "google",
            accountId: googleAcct.account?.id,
            accountLabel: googleAcct.account?.label || "Google Gemini",
            model: ttsModel,
            protocol: "openai",
            serviceKind: "tts",
            status: "success",
            latencyMs: Date.now() - startTime,
            inputTokens: hasReported ? inTok! : Math.ceil(input.length / 4),
            outputTokens: hasReported ? outTok! : 64,
            tokenSource: hasReported ? "provider_reported" : "estimated",
            tokensSaved: 0,
            estimatedCostUsd: 0,
            savedCostUsd: 0.002,
            compressionMode: "off",
            failoverAttempts: preferOpenAi ? 1 : 0
          });
          res.setHeader("Content-Type", audioPart.inlineData.mimeType || "audio/wav");
          res.setHeader("X-ALO-Provider", "google");
          res.setHeader("X-ALO-Model", ttsModel);
          return res.send(buf);
        }
      } catch (err: any) {
        if (!openaiAcct?.apiKey) {
          return res.status(502).json({ error: { message: redactSecretsInText(err?.message || "Gemini TTS failed") } });
        }
      }
    }

    if (!preferOpenAi && openaiAcct?.apiKey) {
      try {
        const r = await fetch("https://api.openai.com/v1/audio/speech", {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${openaiAcct.apiKey}` },
          body: JSON.stringify({ model: "tts-1", input, voice }),
          signal: AbortSignal.timeout(25000)
        });
        if (r.ok) {
          const buf = Buffer.from(await r.arrayBuffer());
          res.setHeader("Content-Type", "audio/mpeg");
          res.setHeader("X-ALO-Provider", "openai");
          return res.send(buf);
        }
      } catch {}
    }

    return res.status(502).json({
      error: { message: "No authorized Google Gemini TTS or OpenAI TTS account succeeded for /v1/audio/speech." }
    });
  });

  // 9. Unified Audio STT (/v1/audio/transcriptions)
  router.post("/audio/transcriptions", async (req, res) => {
    const { audio_base64, mime_type = "audio/wav", model = "alo-audio", language } = req.body || {};
    const aloKey = authenticateV1(req, res, "audio", model);
    if (!aloKey) return;

    if (!audio_base64 || typeof audio_base64 !== "string") {
      return res.status(400).json({ error: { message: "audio_base64 string is required" } });
    }

    const startTime = Date.now();
    const googleAcct = getCandidateAccountsForProvider("google", "priority_failover")[0];
    if (googleAcct?.apiKey) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ai = new GoogleGenAI({
          apiKey: googleAcct.apiKey,
          apiVersion: "v1beta",
          httpOptions: { headers: { "User-Agent": "aistudio-build" } }
        });
        const cleanB64 = audio_base64.replace(/^data:[^;]+;base64,/, "");
        const prompt = language
          ? `Transcribe this audio verbatim in ${language}. Return only the transcript.`
          : "Transcribe this audio verbatim. Return only the transcript.";

        const candidateModels =
          model && model !== "alo-audio" && model !== "whisper-large-v3-turbo"
            ? [model, "gemini-3.5-transcribe", "gemini-3.5-flash-lite"]
            : ["gemini-3.5-transcribe", "gemini-3.5-flash-lite"];

        let resp: any = null;
        let usedModel = candidateModels[0];
        let lastErr: any = null;
        for (const sttModel of candidateModels) {
          try {
            resp = await ai.models.generateContent({
              model: sttModel,
              contents: [
                {
                  role: "user",
                  parts: [
                    { inlineData: { data: cleanB64, mimeType: mime_type } },
                    { text: prompt }
                  ]
                }
              ]
            });
            usedModel = sttModel;
            break;
          } catch (e) {
            lastErr = e;
          }
        }
        if (!resp) throw lastErr || new Error("Transcription failed");

        const transcript = resp.text || "";
        const inTok = resp.usageMetadata?.promptTokenCount;
        const outTok = resp.usageMetadata?.candidatesTokenCount;

        recordQuotaLedgerEntry({
          id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
          timestamp: new Date().toISOString(),
          aloKeyId: aloKey.id,
          aloKeyName: aloKey.name,
          projectScope: aloKey.projectScope,
          comboId: model === "alo-audio" ? "alo-audio" : undefined,
          provider: "google",
          accountId: googleAcct.account?.id,
          accountLabel: googleAcct.account?.label || "Google Gemini",
          model: usedModel,
          protocol: "openai",
          serviceKind: "stt",
          status: "success",
          latencyMs: Date.now() - startTime,
          inputTokens: typeof inTok === "number" ? inTok : 120,
          outputTokens: typeof outTok === "number" ? outTok : Math.ceil(transcript.length / 4),
          tokenSource: typeof inTok === "number" && typeof outTok === "number" ? "provider_reported" : "estimated",
          tokensSaved: 0,
          estimatedCostUsd: 0,
          savedCostUsd: 0.006,
          compressionMode: "off",
          failoverAttempts: 0
        });

        return res.json({ text: transcript.trim(), provider: "google", model: usedModel });
      } catch (err: any) {
        return res.status(502).json({ error: { message: redactSecretsInText(err?.message || "Transcription failed") } });
      }
    }

    return res.status(502).json({
      error: { message: "No authorized Google or Groq/OpenAI account available for /v1/audio/transcriptions." }
    });
  });

  // 10. Unified Web Search & Web Fetch Tools (/v1/tools/web-search & /v1/tools/web-fetch)
  router.post("/tools/web-search", async (req, res) => {
    const aloKey = authenticateV1(req, res, "tools");
    if (!aloKey) return;
    const { query } = req.body || {};
    if (!query || typeof query !== "string") {
      return res.status(400).json({ error: { message: "query string is required" } });
    }

    const startTime = Date.now();
    try {
      const { getToolRegistry } = await import("../tools/toolRegistry");
      const registry = await getToolRegistry();
      const result = await registry["web_search_tool"].run({ query });
      recordQuotaLedgerEntry({
        id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
        timestamp: new Date().toISOString(),
        aloKeyId: aloKey.id,
        aloKeyName: aloKey.name,
        projectScope: aloKey.projectScope,
        provider: "alo-tools",
        model: "web_search_tool",
        protocol: "openai",
        serviceKind: "web_search",
        status: "success",
        latencyMs: Date.now() - startTime,
        inputTokens: Math.ceil(query.length / 4),
        outputTokens: 120,
        tokenSource: "estimated",
        tokensSaved: 0,
        estimatedCostUsd: 0,
        savedCostUsd: 0.005,
        compressionMode: "off",
        failoverAttempts: 0
      });
      return res.json({ success: true, query, ...result });
    } catch (err: any) {
      return res.status(500).json({ error: { message: err?.message || "Web search failed" } });
    }
  });

  router.post("/tools/web-fetch", async (req, res) => {
    const aloKey = authenticateV1(req, res, "tools");
    if (!aloKey) return;
    const { url } = req.body || {};
    if (!url || typeof url !== "string" || !isSafeUpstreamUrl(url)) {
      return res.status(400).json({ error: { message: "Valid public http/https url is required" } });
    }

    const startTime = Date.now();
    try {
      const { getToolRegistry } = await import("../tools/toolRegistry");
      const registry = await getToolRegistry();
      const result = await registry["browse_url_tool"].run({ url });
      recordQuotaLedgerEntry({
        id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
        timestamp: new Date().toISOString(),
        aloKeyId: aloKey.id,
        aloKeyName: aloKey.name,
        projectScope: aloKey.projectScope,
        provider: "alo-tools",
        model: "browse_url_tool",
        protocol: "openai",
        serviceKind: "web_fetch",
        status: "success",
        latencyMs: Date.now() - startTime,
        inputTokens: 20,
        outputTokens: 250,
        tokenSource: "estimated",
        tokensSaved: 0,
        estimatedCostUsd: 0,
        savedCostUsd: 0.003,
        compressionMode: "off",
        failoverAttempts: 0
      });
      return res.json({ success: true, url, ...result });
    } catch (err: any) {
      return res.status(500).json({ error: { message: err?.message || "Web fetch failed" } });
    }
  });

  // 11. Public Sanitized Providers List (/v1/providers)
  router.get("/providers", (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    const providers = snap.providers.map((p) => {
      const accts = snap.accounts.filter((a) => a.provider === p.id && a.isActive);
      const healthyCount = accts.filter((a) => a.healthStatus === "healthy").length;
      const inCooldown = accts.some((a) => a.cooldownUntil && a.cooldownUntil > Date.now());
      return {
        id: p.id,
        name: p.name,
        category: p.category,
        adapterType: p.adapterType,
        capabilities: p.capabilities,
        accessClass: p.accessClass || (p.category === "local_gpu" ? "LOCAL" : p.category === "free_tier" ? "FREE_API_KEY" : "PAID_API"),
        freeTierSummary: p.freeTierSummary,
        isEnabled: p.isEnabled,
        connectedAccounts: accts.length,
        healthyAccounts: healthyCount,
        circuitState: inCooldown ? "OPEN" : "CLOSED"
      };
    });
    return res.json({ data: providers });
  });

  // 12. Live Model Availability (/v1/models/availability)
  router.get("/models/availability", (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    const now = Date.now();
    const models = snap.combos.map((c) => {
      const primaryTarget = c.targets[0];
      const acct = primaryTarget
        ? snap.accounts.find((a) => a.provider === primaryTarget.provider && a.isActive)
        : undefined;
      const cbOpen = Boolean(acct?.cooldownUntil && acct.cooldownUntil > now);
      return {
        id: c.id,
        name: c.name,
        type: c.isStableAlias ? "stable_alias" : "smart_combo",
        serviceKind: c.serviceKind,
        isActive: c.isActive,
        primaryProvider: primaryTarget?.provider || "none",
        providerHealth: acct?.healthStatus || "unverified",
        circuitState: cbOpen ? "OPEN" : "CLOSED",
        targetsCount: c.targets.length
      };
    });
    return res.json({ timestamp: new Date().toISOString(), models });
  });

  // 13. Per-API-Key Usage (/v1/usage)
  router.get("/usage", (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;
    const snap = getPublicGatewaySnapshot();
    const recent = snap.ledger.filter((r) => r.aloKeyId === aloKey.id).slice(0, 25);
    return res.json({
      keyPreview: aloKey.keyPreview,
      projectScope: aloKey.projectScope,
      requestsCount: aloKey.requestsCount,
      usedTokensToday: aloKey.usedTokensToday,
      dailyTokenQuota: aloKey.dailyTokenQuota,
      rpmLimit: aloKey.rpmLimit,
      spentUsd: aloKey.spentUsd || 0,
      budgetLimitUsd: aloKey.budgetLimitUsd,
      recent
    });
  });

  // 14. Anthropic-compatible Token Estimator (/v1/messages/count_tokens)
  router.post("/messages/count_tokens", (req, res) => {
    const normalized = normalizeAnthropicRequest(req.body);
    const aloKey = authenticateV1(req, res, "chat", normalized.model);
    if (!aloKey) return;
    const msgText = normalized.messages
      .map((m) => `${m.content || ""}${m.tool_calls ? JSON.stringify(m.tool_calls) : ""}`)
      .join("\n");
    const toolsText = normalized.tools ? JSON.stringify(normalized.tools) : "";
    return res.json({
      input_tokens: estimateTextTokens(`${msgText}\n${toolsText}`)
    });
  });

  // 15. Field-whitelisted Web Search Endpoint (/v1/search)
  router.post("/search", async (req, res) => {
    const aloKey = authenticateV1(req, res, "tools");
    if (!aloKey) return;
    const rawQuery = typeof req.body?.query === "string" ? req.body.query.trim().slice(0, 500) : "";
    if (!rawQuery) {
      return res.status(400).json({ error: { message: "query string is required (max 500 chars)." } });
    }
    const maxResults = Math.min(20, Math.max(1, Number(req.body?.max_results) || 5));
    const startTime = Date.now();
    try {
      const { getToolRegistry } = await import("../tools/toolRegistry");
      const registry = await getToolRegistry();
      const result = await registry["web_search_tool"].run({ query: rawQuery, maxResults });
      recordQuotaLedgerEntry({
        id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
        timestamp: new Date().toISOString(),
        aloKeyId: aloKey.id,
        aloKeyName: aloKey.name,
        projectScope: aloKey.projectScope,
        provider: "alo-tools",
        model: "web_search_tool",
        protocol: "openai",
        serviceKind: "web_search",
        status: "success",
        latencyMs: Date.now() - startTime,
        inputTokens: estimateTextTokens(rawQuery),
        outputTokens: 120,
        tokenSource: "estimated",
        tokensSaved: 0,
        estimatedCostUsd: 0,
        savedCostUsd: 0.005,
        compressionMode: "off",
        failoverAttempts: 0
      });
      return res.json({ success: true, query: rawQuery, ...result });
    } catch (err: any) {
      return res.status(502).json({ error: { message: redactSecretsInText(err?.message || "Search failed") } });
    }
  });

  // Unified ALO Ecosystem capabilities under api.alolabs.net/v1 (white-labeled, key-scoped)
  router.post("/sms", async (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;
    if (!securityCommandCenter.getFlags().commDepartments) {
      return res.status(503).json({ error: { message: "SMS capability is disabled by feature flag." } });
    }
    const result = await communicationDepartments.sendSms({
      to: String(req.body?.to || ""),
      message: String(req.body?.message || ""),
      consentVerified: Boolean(req.body?.consentVerified)
    });
    return res.status(result.ok ? 200 : 400).json({
      success: result.ok,
      gateway: "api.alolabs.net",
      segmentInfo: (result as any).segmentInfo,
      status: (result as any).status || (result.ok ? "sent" : "failed"),
      ...(result.ok ? {} : { error: { message: result.error } })
    });
  });

  router.post("/email", async (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;
    if (!securityCommandCenter.getFlags().commDepartments) {
      return res.status(503).json({ error: { message: "Email capability is disabled by feature flag." } });
    }
    const result = await communicationDepartments.sendEmail({
      to: String(req.body?.to || ""),
      subject: String(req.body?.subject || ""),
      text: String(req.body?.text || ""),
      from: typeof req.body?.from === "string" ? req.body.from : undefined,
      consentVerified: Boolean(req.body?.consentVerified)
    });
    return res.status(result.ok ? 200 : 400).json({
      success: result.ok,
      gateway: "api.alolabs.net",
      status: (result as any).status || (result.ok ? "sent" : "failed"),
      ...(result.ok ? {} : { error: { message: result.error } })
    });
  });

  router.get("/usage", (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;
    return res.json({
      success: true,
      gateway: "api.alolabs.net",
      keyName: aloKey.name,
      projectScope: aloKey.projectScope,
      requestsCount: aloKey.requestsCount,
      usedTokensToday: aloKey.usedTokensToday,
      dailyTokenQuota: aloKey.dailyTokenQuota,
      rpmLimit: aloKey.rpmLimit
    });
  });

  router.get("/resources", (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;
    const snap = sectorLoopEngine.getSnapshot();
    // Return only high-level capability availability — never upstream credentials or internal account IDs
    return res.json({
      success: true,
      gateway: snap.branding.publicBrandDomain,
      capabilities: [
        "chat",
        "responses",
        "models",
        "images",
        "videos",
        "audio",
        "speech",
        "search",
        "sms",
        "email",
        "agents",
        "usage"
      ],
      sectors: snap.sectors.map((s) => ({
        sector: s.sector,
        available: Boolean(s.activeNode),
        utilizationPct: s.utilizationPct
      }))
    });
  });

  router.get("/agents", (req, res) => {
    const aloKey = authenticateV1(req, res);
    if (!aloKey) return;
    const wf = virtualWorkforce.getOverview();
    return res.json({
      success: true,
      gateway: "api.alolabs.net",
      totalEmployees: wf.totalEmployees,
      departments: wf.departments.map((d) => ({ id: d.id, name: d.name, headcount: d.headcount })),
      scheduler: wf.scheduler
    });
  });

  return router;
}

export function createGatewayControlRouter() {
  const router = express.Router();

  // Optional Production Admin Token Guard (enforced whenever ALO_ADMIN_TOKEN env var is configured)
  router.use((req, res, next) => {
    const adminSecret = process.env.ALO_ADMIN_TOKEN?.trim();
    if (!adminSecret) return next();

    // OAuth callback validates cryptographic single-use PKCE state parameter
    if (
      req.path === "/oauth/openrouter/callback" ||
      req.path === "/oauth/catalog" ||
      req.path.startsWith("/docs/") ||
      req.path === "/security/status" ||
      req.path === "/ready" ||
      req.path === "/ecosystem"
    ) {
      return next();
    }

    const authHeader = typeof req.headers.authorization === "string" ? req.headers.authorization : "";
    const bearer = authHeader.toLowerCase().startsWith("bearer ") ? authHeader.slice(7).trim() : "";
    const tokenHeader = typeof req.headers["x-alo-admin-token"] === "string" ? req.headers["x-alo-admin-token"].trim() : "";
    const provided = bearer || tokenHeader;

    if (!provided || provided !== adminSecret) {
      return res.status(401).json({
        success: false,
        adminAuthRequired: true,
        error: "Admin authorization required. Provide Authorization: Bearer <ALO_ADMIN_TOKEN> or x-alo-admin-token."
      });
    }
    return next();
  });

  router.get("/state", (_req, res) => {
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  // Official OAuth PKCE Flow (OpenRouter)
  router.get("/oauth/openrouter/start", (req, res) => {
    pruneExpiredPkceSessions();
    const rawOrigin = typeof req.query.origin === "string" ? req.query.origin.trim() : "";
    const forwardedProto = (req.headers["x-forwarded-proto"] as string) || req.protocol || "http";
    const hostHeader = req.get("host") || "127.0.0.1:3000";
    const fallbackOrigin = `${forwardedProto}://${hostHeader}`;
    const baseOrigin =
      rawOrigin && isSafeUpstreamUrl(rawOrigin) ? rawOrigin.replace(/\/+$/, "") : fallbackOrigin;

    const label =
      typeof req.query.label === "string" && req.query.label.trim()
        ? req.query.label.trim().slice(0, 80)
        : "OpenRouter OAuth Account";

    const state = toBase64Url(crypto.randomBytes(24));
    const codeVerifier = toBase64Url(crypto.randomBytes(48));
    const codeChallenge = toBase64Url(crypto.createHash("sha256").update(codeVerifier).digest());
    const callbackUrl = `${baseOrigin}/api/gateway/oauth/openrouter/callback?state=${encodeURIComponent(state)}`;

    pendingPkceSessions.set(state, {
      provider: "openrouter",
      codeVerifier,
      label,
      createdAt: Date.now(),
      callbackUrl
    });

    const authUrl = `https://openrouter.ai/auth?callback_url=${encodeURIComponent(callbackUrl)}&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256`;

    appendAuditLog({
      action: "account.oauth_start",
      actor: "admin",
      targetType: "account",
      targetId: "openrouter",
      summary: `Initiated OpenRouter OAuth PKCE authorization flow for "${label}".`,
      status: "ok"
    });

    return res.json({
      success: true,
      provider: "openrouter",
      authUrl,
      callbackUrl,
      state,
      expiresInSec: 600
    });
  });

  router.get("/oauth/openrouter/callback", async (req, res) => {
    pruneExpiredPkceSessions();
    const code = typeof req.query.code === "string" ? req.query.code.trim() : "";
    const state = typeof req.query.state === "string" ? req.query.state.trim() : "";

    const renderCallbackHtml = (ok: boolean, message: string, accountId?: string) => {
      const payloadJson = JSON.stringify({ type: "alo-oauth-complete", provider: "openrouter", ok, message, accountId });
      res.status(ok ? 200 : 400).send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ALO OAuth PKCE Callback</title>
<style>body{background:#0b0b0e;color:#e4e4e7;font-family:ui-monospace,monospace;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;}
.card{max-width:480px;border:1px solid ${ok ? "#10b981" : "#f43f5e"};background:#111116;padding:24px;}
h1{font-size:16px;margin:0 0 8px;color:${ok ? "#34d399" : "#fb7185"};}p{font-size:13px;line-height:1.5;color:#a1a1aa;}</style></head>
<body><div class="card"><h1>${ok ? "OpenRouter OAuth Connected" : "OAuth Authorization Failed"}</h1><p>${escapeHtml(message)}</p></div>
<script>
try { if (window.opener) { window.opener.postMessage(${payloadJson}, "*"); } } catch(e) {}
setTimeout(function(){ try { window.close(); } catch(e) {} }, 1800);
</script></body></html>`);
    };

    if (!code || !state) {
      return renderCallbackHtml(false, "Missing OAuth authorization code or PKCE state parameter.");
    }

    const session = pendingPkceSessions.get(state);
    if (!session) {
      return renderCallbackHtml(false, "Invalid, expired, or already-used PKCE state token.");
    }
    // Single-use PKCE session
    pendingPkceSessions.delete(state);

    try {
      const tokenRes = await fetch("https://openrouter.ai/api/v1/auth/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code,
          code_verifier: session.codeVerifier,
          code_challenge_method: "S256"
        }),
        signal: AbortSignal.timeout(15000)
      });

      const tokenText = await tokenRes.text();
      if (!tokenRes.ok) {
        const cleanErr = redactSecretsInText(tokenText).slice(0, 200);
        appendAuditLog({
          action: "account.oauth_callback",
          actor: "admin",
          targetType: "account",
          targetId: "openrouter",
          summary: `OpenRouter OAuth PKCE token exchange failed: ${cleanErr}`,
          status: "error"
        });
        return renderCallbackHtml(false, `OpenRouter token exchange failed (${tokenRes.status}): ${cleanErr}`);
      }

      const tokenData = JSON.parse(tokenText);
      const issuedKey = typeof tokenData?.key === "string" ? tokenData.key.trim() : "";
      if (!issuedKey) {
        return renderCallbackHtml(false, "OpenRouter did not return an API key in OAuth exchange response.");
      }

      const acct = upsertProviderAccount({
        provider: "openrouter",
        label: session.label,
        authType: "oauth_proxy",
        secretKey: issuedKey,
        baseUrl: "https://openrouter.ai/api/v1",
        priority: 1,
        weight: 100
      });

      const verif = await verifyAccountConnection(acct.id);
      appendAuditLog({
        action: "account.oauth_connect",
        actor: "admin",
        targetType: "account",
        targetId: acct.id,
        summary: `Connected OpenRouter account "${acct.label}" (${acct.keyPreview}) via OAuth PKCE (health=${verif.healthStatus}).`,
        status: verif.ok ? "ok" : "error"
      });

      return renderCallbackHtml(
        true,
        `Account "${acct.label}" encrypted and verified (${verif.discoveredModels.length} models discovered). You may close this window.`,
        acct.id
      );
    } catch (err: any) {
      const msg = redactSecretsInText(err?.message || "OAuth PKCE exchange error");
      return renderCallbackHtml(false, msg);
    }
  });

  // Central Provider Registry & Custom Plugins
  router.get("/registry", (_req, res) => {
    return res.json({ success: true, providers: getProviderRegistry() });
  });

  router.post("/registry", (req, res) => {
    const { id, name, defaultBaseUrl, modelsEndpoint, capabilities, officialRestrictions, freeTierSummary, sampleModels } =
      req.body || {};
    if (!id || !defaultBaseUrl || typeof id !== "string" || typeof defaultBaseUrl !== "string") {
      return res.status(400).json({ success: false, error: "Provider id and defaultBaseUrl are required." });
    }
    if (!isSafeUpstreamUrl(defaultBaseUrl)) {
      return res.status(400).json({ success: false, error: "Unsafe or invalid defaultBaseUrl." });
    }
    const plugin = registerCustomProviderPlugin({
      id,
      name: name || id.toUpperCase(),
      defaultBaseUrl,
      modelsEndpoint,
      capabilities,
      officialRestrictions,
      freeTierSummary,
      sampleModels
    });
    appendAuditLog({
      action: "provider.register",
      actor: "admin",
      targetType: "provider",
      targetId: plugin.id,
      summary: `Registered provider plugin "${plugin.name}" (${plugin.id}) -> ${plugin.defaultBaseUrl}`,
      status: "ok"
    });
    return res.json({ success: true, provider: plugin, state: getPublicGatewaySnapshot() });
  });

  router.put("/registry/:id", (req, res) => {
    const { name, defaultBaseUrl, modelsEndpoint, capabilities, officialRestrictions, freeTierSummary, sampleModels } =
      req.body || {};
    if (defaultBaseUrl && typeof defaultBaseUrl === "string" && !isSafeUpstreamUrl(defaultBaseUrl)) {
      return res.status(400).json({ success: false, error: "Unsafe or invalid defaultBaseUrl." });
    }
    const updated = updateProviderEntry(req.params.id, {
      name,
      defaultBaseUrl,
      modelsEndpoint,
      capabilities,
      officialRestrictions,
      freeTierSummary,
      sampleModels
    });
    if (!updated) return res.status(404).json({ success: false, error: "Provider not found in registry." });
    appendAuditLog({
      action: "provider.update",
      actor: "admin",
      targetType: "provider",
      targetId: updated.id,
      summary: `Updated provider "${updated.name}" (${updated.id}) config & catalog.`,
      status: "ok"
    });
    return res.json({ success: true, provider: updated, state: getPublicGatewaySnapshot() });
  });

  router.post("/registry/:id/models", (req, res) => {
    const { modelId, previousModelId } = req.body || {};
    if (!modelId || typeof modelId !== "string" || !modelId.trim()) {
      return res.status(400).json({ success: false, error: "modelId is required." });
    }
    const updated = upsertProviderModel(req.params.id, modelId, previousModelId);
    if (!updated) return res.status(404).json({ success: false, error: "Provider not found in registry." });
    appendAuditLog({
      action: previousModelId ? "model.update" : "model.add",
      actor: "admin",
      targetType: "provider",
      targetId: updated.id,
      summary: `${previousModelId ? `Edited model "${previousModelId}" -> "${modelId.trim()}"` : `Added model "${modelId.trim()}"`} on provider "${updated.id}".`,
      status: "ok"
    });
    return res.json({ success: true, provider: updated, state: getPublicGatewaySnapshot() });
  });

  router.delete("/registry/:id/models/:modelId", (req, res) => {
    const decodedModel = decodeURIComponent(req.params.modelId);
    const updated = removeProviderModel(req.params.id, decodedModel);
    if (!updated) return res.status(404).json({ success: false, error: "Provider not found in registry." });
    appendAuditLog({
      action: "model.delete",
      actor: "admin",
      targetType: "provider",
      targetId: updated.id,
      summary: `Removed model "${decodedModel}" from provider "${updated.id}".`,
      status: "ok"
    });
    return res.json({ success: true, provider: updated, state: getPublicGatewaySnapshot() });
  });

  router.patch("/registry/:id/toggle", (req, res) => {
    const { enabled } = req.body || {};
    const current = getProviderRegistry().find((p) => p.id.toLowerCase() === req.params.id.toLowerCase());
    if (!current) return res.status(404).json({ success: false, error: "Provider not found in registry." });
    const nextEnabled = typeof enabled === "boolean" ? enabled : !current.isEnabled;
    setProviderEnabled(current.id, nextEnabled);
    appendAuditLog({
      action: nextEnabled ? "provider.enable" : "provider.disable",
      actor: "admin",
      targetType: "provider",
      targetId: current.id,
      summary: `${nextEnabled ? "Enabled" : "Disabled"} provider "${current.name}" globally in Central Registry.`,
      status: "ok"
    });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  router.delete("/registry/:id", (req, res) => {
    const ok = deleteCustomProviderPlugin(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Custom provider plugin not found." });
    appendAuditLog({
      action: "provider.delete",
      actor: "admin",
      targetType: "provider",
      targetId: req.params.id,
      summary: `Removed custom provider plugin "${req.params.id}".`,
      status: "ok"
    });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  // ALO API Keys Management
  router.post("/keys", (req, res) => {
    const { name, appLabel, projectScope, scopes, allowedModels, rpmLimit, dailyTokenQuota, budgetLimitUsd } =
      req.body || {};
    if (!name || typeof name !== "string") {
      return res.status(400).json({ success: false, error: "Key name is required." });
    }
    const created = createAloApiKey({
      name,
      appLabel,
      projectScope,
      scopes,
      allowedModels,
      rpmLimit,
      dailyTokenQuota,
      budgetLimitUsd
    });
    return res.json({ success: true, ...created, state: getPublicGatewaySnapshot() });
  });

  router.patch("/keys/:id", (req, res) => {
    const updated = updateAloApiKey(req.params.id, req.body || {});
    if (!updated) return res.status(404).json({ success: false, error: "Key not found." });
    return res.json({ success: true, key: updated, state: getPublicGatewaySnapshot() });
  });

  router.post("/keys/:id/rotate", (req, res) => {
    const rotated = rotateAloApiKey(req.params.id);
    if (!rotated) return res.status(404).json({ success: false, error: "Key not found or already revoked." });
    return res.json({ success: true, ...rotated, state: getPublicGatewaySnapshot() });
  });

  router.patch("/keys/:id/toggle", (req, res) => {
    const ok = toggleAloApiKey(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Key not found or already revoked." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  router.post("/keys/:id/revoke", (req, res) => {
    const ok = revokeAloApiKey(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Key not found." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  router.delete("/keys/:id", (req, res) => {
    const ok = deleteAloApiKey(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Key not found." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  // Multi-Account Provider Pool Management
  router.post("/accounts", (req, res) => {
    const {
      id,
      provider,
      label,
      authType,
      secretKey,
      baseUrl,
      priority,
      weight,
      proxyPoolId,
      rpmLimit,
      dailyTokenQuota,
      expiresAt,
      isActive
    } = req.body || {};

    if (!provider || typeof provider !== "string") {
      return res.status(400).json({ success: false, error: "provider is required." });
    }
    if (baseUrl && typeof baseUrl === "string" && baseUrl.trim() && !isSafeUpstreamUrl(baseUrl.trim())) {
      return res.status(400).json({ success: false, error: "Unsafe or invalid baseUrl." });
    }

    const account = upsertProviderAccount({
      id,
      provider,
      label: label || `${provider} Account`,
      authType,
      secretKey,
      baseUrl,
      priority,
      weight,
      proxyPoolId,
      rpmLimit,
      dailyTokenQuota,
      expiresAt,
      isActive
    });

    return res.json({ success: true, account, state: getPublicGatewaySnapshot() });
  });

  router.patch("/accounts/:id", (req, res) => {
    const store = loadGatewayStore();
    const existing = store.accounts.find((a) => a.id === req.params.id);
    if (!existing) return res.status(404).json({ success: false, error: "Account not found." });
    const { label, secretKey, baseUrl, priority, weight, rpmLimit, dailyTokenQuota, expiresAt, disabledReason, isActive } =
      req.body || {};
    if (baseUrl && typeof baseUrl === "string" && baseUrl.trim() && !isSafeUpstreamUrl(baseUrl.trim())) {
      return res.status(400).json({ success: false, error: "Unsafe or invalid baseUrl." });
    }
    const updated = upsertProviderAccount({
      id: existing.id,
      provider: existing.provider,
      label: label || existing.label,
      secretKey,
      baseUrl,
      priority,
      weight,
      rpmLimit,
      dailyTokenQuota,
      expiresAt,
      disabledReason,
      isActive
    });
    return res.json({ success: true, account: updated, state: getPublicGatewaySnapshot() });
  });

  router.post("/accounts/:id/verify", async (req, res) => {
    const verification = await verifyAccountConnection(req.params.id);
    return res.json({
      success: verification.ok,
      verification,
      state: getPublicGatewaySnapshot()
    });
  });

  router.post("/accounts/verify-all", async (_req, res) => {
    const store = loadGatewayStore();
    const results = await Promise.all(
      store.accounts.map(async (acct) => ({
        accountId: acct.id,
        provider: acct.provider,
        label: acct.label,
        ...(await verifyAccountConnection(acct.id))
      }))
    );
    return res.json({ success: true, results, state: getPublicGatewaySnapshot() });
  });

  router.post("/accounts/sync-browser", (req, res) => {
    const { keys = {}, customProviders = [] } = req.body || {};
    const snapBefore = getPublicGatewaySnapshot();
    let importedCount = 0;

    for (const [provider, rawVal] of Object.entries(keys as Record<string, string>)) {
      if (!rawVal || typeof rawVal !== "string" || !rawVal.trim()) continue;
      const val = rawVal.trim();
      const isUrlProvider = provider === "ollama" || provider === "lmstudio";
      const existing = snapBefore.accounts.find(
        (a) => a.provider.toLowerCase() === provider.toLowerCase() && a.label.startsWith("Browser Vault")
      );
      if (!existing) {
        upsertProviderAccount({
          provider,
          label: `Browser Vault (${provider.toUpperCase()})`,
          authType: isUrlProvider ? "custom_gpu" : "api_key",
          secretKey: isUrlProvider ? "" : val,
          baseUrl: isUrlProvider ? val : undefined,
          priority: 1,
          weight: 100
        });
        importedCount++;
      }
    }

    if (Array.isArray(customProviders)) {
      for (const cp of customProviders) {
        if (!cp?.baseUrl || !isSafeUpstreamUrl(cp.baseUrl)) continue;
        const label = `GPU: ${cp.name || cp.modelId || "Custom"}`;
        const existing = snapBefore.accounts.find((a) => a.label === label);
        if (!existing) {
          upsertProviderAccount({
            provider: "custom",
            label,
            authType: "custom_gpu",
            secretKey: cp.apiKey || "",
            baseUrl: cp.baseUrl,
            priority: 2,
            weight: 100
          });
          importedCount++;
        }
      }
    }

    return res.json({ success: true, importedCount, state: getPublicGatewaySnapshot() });
  });

  router.post("/accounts/:id/reset-cooldown", (req, res) => {
    const ok = resetAccountCooldown(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Account not found." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  router.delete("/accounts/:id", (req, res) => {
    const ok = deleteProviderAccount(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Account not found." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  // Smart Combos & Stable Routing Aliases CRUD
  router.post("/combos", (req, res) => {
    const combo = req.body as SmartCombo;
    if (!combo?.id || !combo?.name || !Array.isArray(combo.targets) || combo.targets.length === 0) {
      return res.status(400).json({
        success: false,
        error: "Combo id, name, and at least one target are required."
      });
    }
    const saved = upsertSmartCombo({
      id: combo.id,
      name: combo.name,
      description: combo.description || "Custom ALO Routing Alias",
      serviceKind: combo.serviceKind || "chat",
      strategy: combo.strategy || "priority_failover",
      compression: combo.compression || "rtk",
      loopGuard: combo.loopGuard !== false,
      allowPaidFallback: combo.allowPaidFallback !== false,
      targets: combo.targets,
      isBuiltIn: combo.isBuiltIn,
      isStableAlias: combo.isStableAlias,
      isActive: combo.isActive !== false
    });
    return res.json({ success: true, combo: saved, state: getPublicGatewaySnapshot() });
  });

  router.delete("/combos/:id", (req, res) => {
    const decodedId = decodeURIComponent(req.params.id);
    const ok = deleteSmartCombo(decodedId);
    if (!ok) return res.status(404).json({ success: false, error: "Combo not found." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  // Proxy Pools & Sidecar Health Probes
  router.post("/proxies", (req, res) => {
    const body = req.body as ProxyPoolNode;
    if (!body?.name || !body?.url || !isSafeUpstreamUrl(body.url)) {
      return res.status(400).json({ success: false, error: "Valid proxy name and http/https URL are required." });
    }
    const saved = upsertProxyNode({
      id: body.id || `proxy-${crypto.randomBytes(4).toString("hex")}`,
      name: body.name.trim(),
      url: body.url.trim().replace(/\/+$/, ""),
      protocol: body.protocol || "gateway_sidecar",
      region: body.region || "custom",
      healthy: Boolean(body.healthy),
      lastCheckedAt: body.lastCheckedAt,
      isActive: body.isActive !== false
    });
    return res.json({ success: true, proxy: saved, state: getPublicGatewaySnapshot() });
  });

  router.post("/proxies/:id/probe", async (req, res) => {
    const store = loadGatewayStore();
    const proxy = store.proxies.find((p) => p.id === req.params.id);
    if (!proxy) return res.status(404).json({ success: false, error: "Proxy node not found." });
    if (!isSafeUpstreamUrl(proxy.url)) {
      return res.status(400).json({ success: false, error: "Unsafe proxy URL." });
    }

    const start = Date.now();
    const probeUrl = proxy.url.endsWith("/models")
      ? proxy.url
      : proxy.url.endsWith("/v1")
      ? `${proxy.url}/models`
      : `${proxy.url}/v1/models`;

    try {
      const r = await fetch(probeUrl, { signal: AbortSignal.timeout(4000) });
      proxy.healthy = r.ok;
      proxy.latencyMs = Date.now() - start;
      proxy.lastCheckedAt = new Date().toISOString();
      upsertProxyNode(proxy);
      return res.json({
        success: true,
        healthy: proxy.healthy,
        latencyMs: proxy.latencyMs,
        state: getPublicGatewaySnapshot()
      });
    } catch (err: any) {
      proxy.healthy = false;
      proxy.latencyMs = Date.now() - start;
      proxy.lastCheckedAt = new Date().toISOString();
      upsertProxyNode(proxy);
      return res.json({ success: true, healthy: false, error: err?.message, state: getPublicGatewaySnapshot() });
    }
  });

  router.delete("/proxies/:id", (req, res) => {
    const ok = deleteProxyNode(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Proxy node not found." });
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  // Tunnel, MITM Bridge & Cloud Sync Config
  router.put("/tunnel", (req, res) => {
    const tunnel = updateTunnelConfig(req.body || {});
    return res.json({ success: true, tunnel, state: getPublicGatewaySnapshot() });
  });

  router.get("/export-bundle", (_req, res) => {
    const snapshot = getPublicGatewaySnapshot();
    updateTunnelConfig({ lastSyncedAt: new Date().toISOString() });
    return res.json({
      exportedAt: new Date().toISOString(),
      schema: "alo-unified-gateway-v2",
      canonicalBaseUrl: snapshot.canonicalBaseUrl,
      providers: snapshot.providers.filter((p) => !p.isBuiltIn),
      combos: snapshot.combos,
      proxies: snapshot.proxies,
      tunnel: snapshot.tunnel,
      accountsMetadata: snapshot.accounts.map(({ id, provider, label, authType, baseUrl, priority, weight }) => ({
        id,
        provider,
        label,
        authType,
        baseUrl,
        priority,
        weight
      }))
    });
  });

  router.get("/sdk", (_req, res) => {
    const sdkPath = path.join(process.cwd(), "sdk", "alo-sdk.ts");
    if (!fs.existsSync(sdkPath)) {
      return res.status(404).json({ success: false, error: "SDK file not found." });
    }
    const code = fs.readFileSync(sdkPath, "utf-8");
    return res.json({ success: true, filename: "alo-sdk.ts", code });
  });

  router.get("/audit-logs", (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    const verification = verifyAuditLogChain();
    return res.json({ success: true, auditLogs: snap.auditLogs, integrity: verification });
  });

  router.get("/audit-logs/verify", (_req, res) => {
    const verification = verifyAuditLogChain();
    return res.json({
      success: true,
      ...verification,
      totalEntries: verification.checkedCount,
      brokenIndex: verification.brokenEntryId
    });
  });

  router.get("/security/status", (_req, res) => {
    return res.json({ success: true, securityStatus: getSecurityStatus() });
  });

  router.post("/security/backup", (req, res) => {
    const reason = typeof req.body?.reason === "string" ? req.body.reason : "manual";
    const backup = createGatewayBackup(reason);
    return res.json({ success: true, backup, state: getPublicGatewaySnapshot() });
  });

  router.post("/security/restore", (req, res) => {
    const { filename } = req.body || {};
    if (!filename || typeof filename !== "string") {
      return res.status(400).json({ success: false, error: "Backup filename is required." });
    }
    const result = restoreGatewayBackup(filename);
    if (!result.ok) {
      return res.status(400).json({ success: false, error: result.error });
    }
    return res.json({ success: true, ...result, state: getPublicGatewaySnapshot() });
  });

  router.post("/security/rotate-master-key", (_req, res) => {
    const result = rotateMasterEncryptionKey();
    return res.json({ ...result, state: getPublicGatewaySnapshot() });
  });

  // Redacted Backup Export & SHA-256 Verification (from alo_api_free)
  router.get("/security/backup/export", (_req, res) => {
    const snapshot = buildRedactedBackupSnapshot();
    appendAuditLog({
      action: "backup.export",
      actor: "admin",
      targetType: "gateway",
      targetId: "snapshot",
      summary: `Exported redacted backup snapshot (sha256:${snapshot.checksumSha256.slice(0, 12)}).`,
      status: "ok"
    });
    return res.json({ success: true, snapshot });
  });

  router.post("/security/backup/verify", (req, res) => {
    const check = verifyBackupSnapshotObject(req.body);
    return res.status(check.valid ? 200 : 400).json({ success: check.valid, ...check });
  });

  // One-click Seed / Re-enable all built-in free-tier providers (from alo_api_free)
  router.post("/registry/seed-free", (_req, res) => {
    const seeded: string[] = [];
    for (const preset of BUILTIN_PROVIDER_REGISTRY) {
      if (
        preset.accessClass === "FREE_NO_AUTH" ||
        preset.accessClass === "FREE_API_KEY" ||
        preset.category === "free_tier"
      ) {
        setProviderEnabled(preset.id, true);
        seeded.push(preset.id);
      }
    }
    appendAuditLog({
      action: "registry.seed_free",
      actor: "admin",
      targetType: "provider",
      targetId: "free-tier",
      summary: `Re-enabled ${seeded.length} built-in free-tier provider presets.`,
      status: "ok"
    });
    return res.json({ success: true, count: seeded.length, seeded, state: getPublicGatewaySnapshot() });
  });

  // OAuth & Auth Provider Catalog (env-configured booleans only, never secrets)
  router.get("/oauth/catalog", (_req, res) => {
    return res.json({ success: true, catalog: getOAuthProviderCatalog() });
  });

  // Built-in Documentation API (allowlisted doc IDs)
  router.get("/docs/:docId", (req, res) => {
    const docId = String(req.params.docId || "");
    const doc = Object.prototype.hasOwnProperty.call(BUILTIN_DOCS, docId) ? BUILTIN_DOCS[docId] : undefined;
    if (!doc) {
      return res.status(404).json({ success: false, error: "Document not found.", available: Object.keys(BUILTIN_DOCS) });
    }
    return res.json({ success: true, id: docId, ...doc });
  });

  // Decisions Classifier & Thinking Analyzer (from alo_api_free; server-side GEMINI_API_KEY optional)
  router.post("/decisions/classify", async (req, res) => {
    const prompt = String(req.body?.prompt || "").trim();
    const hasTools = Boolean(req.body?.hasTools);
    if (!prompt || prompt.length > 16000) {
      return res.status(400).json({ success: false, error: "Supply a non-empty prompt (max 16,000 chars)." });
    }
    const started = Date.now();
    const apiKey = process.env.GEMINI_API_KEY?.trim();
    if (apiKey) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ai = new GoogleGenAI({ apiKey });
        const result = await ai.models.generateContent({
          model: "gemini-2.5-flash",
          contents: `Classify this request for an AI model router. Return strict JSON with keys: category (coding|reasoning|research|quick_qa|general), complexityScore (1-10 integer), recommendedAlias (alo-auto|alo-free|alo-coding|alo-reasoning|alo-fast|alo-local), needsTools (boolean), rationale (short string).\n\nHas tools: ${hasTools}\nPrompt: ${prompt.slice(0, 4000)}`,
          config: { responseMimeType: "application/json" }
        });
        const text = result.text || "";
        const parsed = JSON.parse(text);
        return res.json({
          success: true,
          source: "gemini",
          category: String(parsed.category || "general"),
          complexityScore: Number(parsed.complexityScore) || 5,
          recommendedAlias: String(parsed.recommendedAlias || "alo-auto"),
          needsTools: Boolean(parsed.needsTools),
          rationale: redactSecretsInText(String(parsed.rationale || "")),
          latencyMs: Date.now() - started
        });
      } catch {
        // Fall through to deterministic heuristic classifier
      }
    }
    return res.json({ success: true, ...classifyPromptHeuristic(prompt, hasTools) });
  });

  router.post("/thinking/analyze", async (req, res) => {
    const prompt = String(req.body?.prompt || "").trim();
    const includeGatewaySnapshot = req.body?.includeGatewaySnapshot !== false;
    if (!prompt || prompt.length > 20000) {
      return res.status(400).json({ success: false, error: "Supply a non-empty prompt (max 20,000 chars)." });
    }
    const started = Date.now();
    const apiKey = process.env.GEMINI_API_KEY?.trim();
    if (apiKey) {
      try {
        const { GoogleGenAI } = await import("@google/genai");
        const ai = new GoogleGenAI({ apiKey });
        const snapshotContext = includeGatewaySnapshot ? `\n\n${buildThinkingSnapshotSummary(prompt, true)}` : "";
        const result = await ai.models.generateContent({
          model: "gemini-2.5-flash",
          contents: `You are an AI Gateway diagnostic engineer. Analyze concisely with actionable bullet points.\n\nUser request: ${prompt.slice(0, 6000)}${snapshotContext}`
        });
        return res.json({
          success: true,
          source: "gemini",
          analysis: redactSecretsInText(result.text || ""),
          latencyMs: Date.now() - started
        });
      } catch {
        // Fall through to deterministic snapshot summary
      }
    }
    return res.json({
      success: true,
      source: "snapshot_diagnostic",
      analysis: buildThinkingSnapshotSummary(prompt, includeGatewaySnapshot),
      latencyMs: Date.now() - started
    });
  });

  // Platform Control Plane & AgentOS Routes (from alo_api_free)
  router.get("/platform/overview", (_req, res) => {
    return res.json({ success: true, platform: getPlatformOverview() });
  });

  router.post("/platform/organizations", (req, res) => {
    const result = createOrganization(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, organization: result.organization, platform: getPlatformOverview() });
  });

  router.post("/platform/workspaces", (req, res) => {
    const result = createWorkspace(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, workspace: result.workspace, platform: getPlatformOverview() });
  });

  router.post("/platform/projects", (req, res) => {
    const result = createProject(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, project: result.project, platform: getPlatformOverview() });
  });

  router.post("/platform/quota/adjust", (req, res) => {
    const result = adjustQuota({ ...(req.body || {}), actor: "admin" });
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, entry: result.entry, platform: getPlatformOverview() });
  });

  router.post("/platform/jobs", (req, res) => {
    const job = createJob(req.body || {});
    return res.status(201).json({ success: true, job, platform: getPlatformOverview() });
  });

  router.post("/platform/approvals/:id/decide", (req, res) => {
    const decision = req.body?.decision === "approved" ? "approved" : req.body?.decision === "rejected" ? "rejected" : null;
    if (!decision) return res.status(400).json({ success: false, error: "decision must be 'approved' or 'rejected'." });
    const note = typeof req.body?.note === "string" ? req.body.note : "";
    const result = decideApproval(req.params.id, decision, note, "admin");
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.json({ success: true, approval: result.approval, platform: getPlatformOverview() });
  });

  router.post("/platform/tools", (req, res) => {
    const result = registerTool(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, tool: result.tool, platform: getPlatformOverview() });
  });

  router.post("/platform/tools/:id/test", async (req, res) => {
    const result = await testToolEndpoint(req.params.id);
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error, platform: getPlatformOverview() });
    return res.json({ success: true, ...result, platform: getPlatformOverview() });
  });

  router.post("/platform/agents", (req, res) => {
    const result = createAgent(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, agent: result.agent, platform: getPlatformOverview() });
  });

  router.post("/platform/runs", async (req, res) => {
    const result = startAgentRun(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    const run = result.run;
    if (run.status === "running") {
      const overview = getPlatformOverview();
      const agent = overview.agents.find((a) => a.id === run.agentId);
      const exec = await executeGatewayChat({
        model: agent?.modelAlias || "alo-coding",
        messages: [
          { role: "system", content: agent?.role || "You are a production AI engineering agent." },
          { role: "user", content: run.goal }
        ],
        protocol: "openai",
        serviceKind: "chat",
        aloKeyId: "platform-console",
        aloKeyName: "Platform AgentOS",
        projectScope: "agentos"
      });
      if (exec.success) {
        updateAgentRunResult(run.id, {
          status: "completed",
          output: exec.content,
          note: `Completed via ${exec.provider}:${exec.model} (${exec.latencyMs}ms).`
        });
      } else {
        updateAgentRunResult(run.id, {
          status: "failed",
          output: exec.error || "No active provider account succeeded.",
          note: `Failed: ${exec.error || "Gateway target error"}`
        });
      }
      const updatedOverview = getPlatformOverview();
      const updatedRun = updatedOverview.runs.find((r) => r.id === run.id) || run;
      return res.status(exec.success ? 201 : 502).json({
        success: exec.success,
        run: updatedRun,
        platform: updatedOverview,
        ...(exec.success ? {} : { error: exec.error })
      });
    }
    return res.status(201).json({ success: true, run, platform: getPlatformOverview() });
  });

  router.post("/platform/runs/:id/cancel", (req, res) => {
    const result = cancelAgentRun(req.params.id);
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.json({ success: true, run: result.run, platform: getPlatformOverview() });
  });

  router.post("/code-agent/workspaces", (req, res) => {
    const result = createCodeWorkspace(req.body || {});
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, workspace: result.workspace, platform: getPlatformOverview() });
  });

  router.get("/code-agent/workspaces/:id/files", (req, res) => {
    const result = listCodeWorkspaceFiles(req.params.id);
    if (result.ok === false) return res.status(404).json({ success: false, error: result.error });
    return res.json({ success: true, files: result.files });
  });

  router.post("/code-agent/workspaces/:id/files", (req, res) => {
    const filePath = String(req.body?.path || "");
    const content = String(req.body?.content || "");
    const result = writeCodeWorkspaceFile(req.params.id, filePath, content);
    if (result.ok === false) return res.status(400).json({ success: false, error: result.error });
    return res.status(201).json({ success: true, ...result });
  });

  // Gateway Live Playground
  router.post("/playground", async (req, res) => {
    const { model, prompt, systemPrompt, compression } = req.body || {};
    if (!prompt || typeof prompt !== "string") {
      return res.status(400).json({ success: false, error: "Prompt is required." });
    }

    const snap = getPublicGatewaySnapshot();
    const firstActiveKey = snap.keys.find((k) => k.isActive && !k.revokedAt);

    const messages = [];
    if (systemPrompt && typeof systemPrompt === "string" && systemPrompt.trim()) {
      messages.push({ role: "system" as const, content: systemPrompt.trim() });
    }
    messages.push({ role: "user" as const, content: prompt });

    const result = await executeGatewayChat({
      model: model || "alo-auto",
      messages,
      compression,
      protocol: "playground",
      serviceKind: "chat",
      aloKeyId: firstActiveKey?.id || "dashboard-playground",
      aloKeyName: firstActiveKey?.name || "ALO Dashboard Playground",
      projectScope: firstActiveKey?.projectScope || "admin-playground"
    });

    return res.json({
      ...result,
      state: getPublicGatewaySnapshot()
    });
  });

  // Readiness Probe (200 if any usable provider/account exists, else 503)
  router.get("/ready", (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    const usableAccounts = snap.accounts.filter((a) => a.isActive && !a.needsReauth);
    const hasEnvProvider = Boolean(
      process.env.GEMINI_API_KEY ||
        process.env.OPENAI_API_KEY ||
        process.env.ANTHROPIC_API_KEY ||
        process.env.OPENROUTER_API_KEY ||
        process.env.GROQ_API_KEY
    );
    const ready = usableAccounts.length > 0 || hasEnvProvider;
    return res.status(ready ? 200 : 503).json({
      ready,
      providersTotal: snap.providers.length,
      providersEnabled: snap.providers.filter((p) => p.isEnabled).length,
      usableAccounts: usableAccounts.length,
      envFallbackConfigured: hasEnvProvider,
      combosActive: snap.combos.filter((c) => c.isActive).length
    });
  });

  // Observability Metrics (p95/avg latency, 2xx/4xx/5xx classes, error rate, rolling signals)
  router.get("/metrics", (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    return res.json({ success: true, metrics: computeGatewayMetrics(snap) });
  });

  // Operational Alert Rules & Evaluation Engine
  router.get("/alerts", (_req, res) => {
    return res.json({ success: true, ...getAlertState() });
  });

  router.put("/alerts/rules", (req, res) => {
    const result = updateAlertRules(req.body);
    if (result.ok === false) {
      return res.status(400).json({ success: false, error: result.error });
    }
    return res.json({ success: true, ...getAlertState() });
  });

  router.post("/alerts/evaluate", async (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    const summary = await runAlertEvaluation(snap);
    return res.json({ success: true, summary, ...getAlertState() });
  });

  // One-click finish-connect: verify account + discover models + merge into provider registry
  router.post("/accounts/:id/finish-connect", async (req, res) => {
    const result = await verifyAccountConnection(req.params.id);
    const snap = getPublicGatewaySnapshot();
    const acct = snap.accounts.find((a) => a.id === req.params.id);
    let registeredModels = 0;
    if (acct && result.discoveredModels.length > 0) {
      const spec = getProviderRegistry().find((p) => p.id === acct.provider);
      const existing = spec?.sampleModels || [];
      const merged = Array.from(new Set([...result.discoveredModels.slice(0, 30), ...existing])).slice(0, 50);
      registeredModels = Math.max(0, merged.length - existing.length);
      updateProviderEntry(acct.provider, { sampleModels: merged });
    }
    return res.json({
      success: result.ok,
      ...result,
      registeredModels,
      state: getPublicGatewaySnapshot()
    });
  });

  // Dry-run Credential Pool Rotation Simulator
  router.post("/rotation/simulate", (req, res) => {
    const provider = typeof req.body?.provider === "string" ? req.body.provider : "google";
    const validStrategies: AccountRotationStrategy[] = [
      "round_robin",
      "least_used",
      "priority_failover",
      "weighted",
      "least_recently_used",
      "lowest_utilization",
      "health_based"
    ];
    const requestedStrategy = req.body?.strategy;
    const strategy: AccountRotationStrategy = validStrategies.includes(requestedStrategy)
      ? requestedStrategy
      : "priority_failover";
    const simulation = simulateCredentialRotation(provider, strategy);
    return res.json({ success: true, simulation });
  });

  // Automatic API Key Rotation & Weighted Secondary Backup Provider Policy
  router.get("/rotation/policy", (_req, res) => {
    const snap = getPublicGatewaySnapshot();
    const known = snap.accounts.map((a) => ({
      id: a.id,
      provider: a.provider,
      label: a.label,
      rpmLimit: a.rpmLimit,
      cooldownUntil: a.cooldownUntil
    }));
    return res.json({
      success: true,
      ...keyRotationBalancer.getSnapshot(known)
    });
  });

  router.put("/rotation/policy", (req, res) => {
    const body = req.body || {};
    if (typeof body !== "object") {
      return res.status(400).json({ success: false, error: "Invalid policy payload." });
    }
    const policy = keyRotationBalancer.updatePolicy(body);
    appendAuditLog({
      action: "rotation.policy_update",
      actor: "admin",
      targetType: "gateway",
      targetId: "rotation-policy",
      summary: `Updated rotation policy (strategy=${policy.strategy}, enabled=${policy.enabled}, backups=${policy.backupProviders.filter((b) => b.enabled).length})`,
      status: "ok"
    });
    const snap = getPublicGatewaySnapshot();
    return res.json({
      success: true,
      ...keyRotationBalancer.getSnapshot(
        snap.accounts.map((a) => ({
          id: a.id,
          provider: a.provider,
          label: a.label,
          rpmLimit: a.rpmLimit,
          cooldownUntil: a.cooldownUntil
        }))
      )
    });
  });

  router.post("/rotation/reset-cooldowns", (_req, res) => {
    const cleared = keyRotationBalancer.resetAllCooldowns();
    appendAuditLog({
      action: "rotation.reset_cooldowns",
      actor: "admin",
      targetType: "gateway",
      targetId: "rotation-policy",
      summary: `Cleared ${cleared} in-memory key cooldown / RPM window entries.`,
      status: "ok"
    });
    const snap = getPublicGatewaySnapshot();
    return res.json({
      success: true,
      cleared,
      ...keyRotationBalancer.getSnapshot(
        snap.accounts.map((a) => ({
          id: a.id,
          provider: a.provider,
          label: a.label,
          rpmLimit: a.rpmLimit,
          cooldownUntil: a.cooldownUntil
        }))
      )
    });
  });

  // Curated 218-item ALO Ecosystem Resource Hub
  router.get("/ecosystem", (req, res) => {
    const category = typeof req.query.category === "string" ? req.query.category : undefined;
    const q = typeof req.query.q === "string" ? req.query.q : undefined;
    const status = typeof req.query.status === "string" ? req.query.status : undefined;
    return res.json({ success: true, ...listEcosystemResources({ category, q, status }) });
  });

  router.post("/ecosystem", (req, res) => {
    const result = addCustomEcosystemResource(req.body || {});
    if (result.ok === false) {
      return res.status(400).json({ success: false, error: result.error });
    }
    appendAuditLog({
      action: "ecosystem.add",
      actor: "admin",
      targetType: "gateway",
      targetId: result.item.id,
      summary: `Added custom ecosystem resource "${result.item.name}" (${result.item.category}).`,
      status: "ok"
    });
    return res.status(201).json({ success: true, item: result.item, ...listEcosystemResources() });
  });

  router.delete("/ecosystem/:id", (req, res) => {
    const deleted = deleteCustomEcosystemResource(req.params.id);
    if (!deleted) {
      return res.status(404).json({ success: false, error: "Custom resource not found (built-in catalog items cannot be deleted)." });
    }
    return res.json({ success: true, ...listEcosystemResources() });
  });

  // Active endpoint health checks, cooldowns & rate-limit backoff telemetry
  router.get("/health/endpoints", (_req, res) => {
    return res.json({
      success: true,
      ...endpointResilience.getSummary()
    });
  });

  router.post("/health/probe", async (req, res) => {
    const { baseUrl, apiKey, apiFormat = "openai-compatible", provider = "custom", label, timeoutMs } = req.body || {};
    if (baseUrl && typeof baseUrl === "string") {
      const result = await endpointResilience.probeEndpoint({
        baseUrl,
        apiKey: typeof apiKey === "string" ? apiKey : undefined,
        apiFormat,
        provider,
        label: typeof label === "string" ? label : undefined,
        timeoutMs: typeof timeoutMs === "number" ? timeoutMs : undefined
      });
      return res.json({ success: result.ok, probe: result, ...endpointResilience.getSummary() });
    }
    const probes = await endpointResilience.probeAllRegistered();
    return res.json({ success: true, probes, ...endpointResilience.getSummary() });
  });

  router.post("/health/reset", (req, res) => {
    const { key, baseUrl } = req.body || {};
    const target = typeof baseUrl === "string" ? baseUrl : typeof key === "string" ? key : "";
    if (!target) {
      return res.status(400).json({ success: false, error: "baseUrl or key is required" });
    }
    const reset = endpointResilience.resetEndpoint(target);
    return res.json({ success: reset, ...endpointResilience.getSummary() });
  });

  router.get("/health/rules", (_req, res) => {
    return res.json({
      success: true,
      fallbackRules: endpointResilience.listFallbackRules(),
      ...endpointResilience.getSummary()
    });
  });

  router.post("/health/rules", (req, res) => {
    const body = req.body || {};
    if (!body.baseUrl || typeof body.baseUrl !== "string" || !isSafeUpstreamUrl(body.baseUrl.trim())) {
      return res.status(400).json({ success: false, error: "A valid http(s) baseUrl is required." });
    }
    const rule = endpointResilience.upsertFallbackRule({
      baseUrl: body.baseUrl.trim(),
      label: typeof body.label === "string" ? body.label : undefined,
      apiFormat: body.apiFormat,
      maxRetries: typeof body.maxRetries === "number" ? body.maxRetries : Number(body.maxRetries),
      rateLimitBackoffSec:
        typeof body.rateLimitBackoffSec === "number"
          ? body.rateLimitBackoffSec
          : Number(body.rateLimitBackoffSec),
      circuitBreakerThreshold:
        typeof body.circuitBreakerThreshold === "number"
          ? body.circuitBreakerThreshold
          : Number(body.circuitBreakerThreshold),
      healthCheckIntervalSec:
        typeof body.healthCheckIntervalSec === "number"
          ? body.healthCheckIntervalSec
          : Number(body.healthCheckIntervalSec),
      autoFallbackToCloud: body.autoFallbackToCloud !== false,
      fallbackModels: Array.isArray(body.fallbackModels)
        ? body.fallbackModels
        : typeof body.fallbackModels === "string"
        ? body.fallbackModels.split(",").map((s: string) => s.trim()).filter(Boolean)
        : []
    });
    return res.status(201).json({ success: true, rule, ...endpointResilience.getSummary() });
  });

  router.delete("/health/rules", (req, res) => {
    const target =
      typeof req.body?.baseUrl === "string"
        ? req.body.baseUrl
        : typeof req.body?.key === "string"
        ? req.body.key
        : typeof req.query?.key === "string"
        ? req.query.key
        : "";
    if (!target) {
      return res.status(400).json({ success: false, error: "baseUrl or key is required" });
    }
    const deleted = endpointResilience.deleteFallbackRule(target);
    return res.json({ success: deleted, ...endpointResilience.getSummary() });
  });

  // Global active health check & rate-limit backoff tuning config
  router.get("/health/config", (_req, res) => {
    return res.json({
      success: true,
      globalConfig: endpointResilience.getGlobalConfig()
    });
  });

  router.put("/health/config", (req, res) => {
    const body = req.body || {};
    const globalConfig = endpointResilience.updateGlobalConfig(body);
    appendAuditLog({
      action: "health.config_update",
      actor: "admin",
      targetType: "gateway",
      targetId: "health-backoff-config",
      summary: `Updated health checks (enabled=${globalConfig.activeHealthChecksEnabled}, interval=${globalConfig.healthCheckIntervalSec}s, baseBackoff=${globalConfig.baseBackoffMs}ms, maxBackoff=${globalConfig.maxBackoffMs}ms, jitter=${globalConfig.jitterMode})`,
      status: "ok"
    });
    return res.json({
      success: true,
      globalConfig,
      ...endpointResilience.getSummary()
    });
  });

  // Sector-based Free-Tier Quota Loops, Virtual Office Coordinator, Scout & Branding
  router.get("/sectors", (_req, res) => {
    return res.json({ success: true, ...sectorLoopEngine.getSnapshot() });
  });

  router.post("/sectors/nodes", (req, res) => {
    const result = sectorLoopEngine.upsertNode(req.body || {});
    if (result.ok === false) {
      return res.status(400).json({ success: false, error: result.error });
    }
    return res.status(201).json({ success: true, node: result.node, ...sectorLoopEngine.getSnapshot() });
  });

  router.delete("/sectors/nodes/:id", (req, res) => {
    const deleted = sectorLoopEngine.deleteNode(req.params.id);
    if (!deleted) return res.status(404).json({ success: false, error: "Sector node not found." });
    return res.json({ success: true, ...sectorLoopEngine.getSnapshot() });
  });

  router.post("/sectors/reset/:id", (req, res) => {
    const node = sectorLoopEngine.resetNode(req.params.id);
    if (!node) return res.status(404).json({ success: false, error: "Sector node not found." });
    return res.json({ success: true, node, ...sectorLoopEngine.getSnapshot() });
  });

  router.post("/sectors/usage", (req, res) => {
    const { sector, amount = 1, nodeId } = req.body || {};
    const node = sectorLoopEngine.recordUsage(sector || "api", Number(amount) || 1, nodeId);
    if (!node) {
      return res.status(404).json({ success: false, error: "No active quota node available in that sector." });
    }
    return res.json({ success: true, node, ...sectorLoopEngine.getSnapshot() });
  });

  router.post("/sectors/scout", async (_req, res) => {
    const result = await sectorLoopEngine.runOnlineFreeTierScout();
    return res.json({ success: result.ok, scoutResult: result, ...sectorLoopEngine.getSnapshot() });
  });

  router.put("/sectors/branding", (req, res) => {
    const branding = sectorLoopEngine.updateBranding(req.body || {});
    appendAuditLog({
      action: "gateway.branding_update",
      actor: "admin",
      targetType: "gateway",
      targetId: "branding",
      summary: `Updated white-label masking (enabled=${branding.whiteLabelMasking}, domain=${branding.publicBrandDomain})`,
      status: "ok"
    });
    return res.json({ success: true, branding, ...sectorLoopEngine.getSnapshot() });
  });

  router.delete("/ledger", (_req, res) => {
    clearQuotaLedger();
    return res.json({ success: true, state: getPublicGatewaySnapshot() });
  });

  return router;
}
