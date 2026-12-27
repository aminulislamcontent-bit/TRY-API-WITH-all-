import crypto from "crypto";
import {
  AccountHealthStatus,
  AccountRotationStrategy,
  AttemptTrace,
  CompressionMode,
  ConfirmedProviderQuota,
  ProviderAccount,
  ServiceKind,
  SmartCombo
} from "../../types";
import {
  applyGatewayCompression,
  estimateTextTokens,
  NormalizedMessage
} from "./compressor";
import { findProviderSpec } from "./providerRegistry";
import {
  appendAuditLog,
  getCandidateAccountsForProvider,
  getStoredAccountSecret,
  loadGatewayStore,
  recordAccountOutcome,
  recordQuotaLedgerEntry,
  redactSecretsInText,
  updateAccountVerification
} from "./gatewayStore";
import { outboundFetch } from "../security/outboundTransport";
import { providerAllowsPrivate } from "../security/securityPolicy";
import { endpointResilience, parseRetryAfterMs } from "./endpointResilience";
import { keyRotationBalancer, type RotationEvent } from "./keyRotationBalancer";
import type { UnifiedToolCall, UnifiedToolDefinition } from "./translator";

export interface GatewayExecutionRequest {
  model: string;
  messages: NormalizedMessage[];
  temperature?: number;
  maxTokens?: number;
  compression?: CompressionMode;
  protocol: "openai" | "anthropic" | "gemini" | "playground";
  serviceKind?: ServiceKind;
  aloKeyId: string;
  aloKeyName: string;
  projectScope?: string;
  tools?: UnifiedToolDefinition[];
  toolChoice?: unknown;
}

export interface GatewayExecutionResponse {
  success: boolean;
  id: string;
  model: string;
  provider: string;
  accountId?: string;
  accountLabel?: string;
  comboId?: string;
  content: string;
  reasoning?: string;
  toolCalls?: UnifiedToolCall[];
  inputTokens: number;
  outputTokens: number;
  tokenSource: "provider_reported" | "estimated";
  tokensSaved: number;
  savingsPercent: number;
  latencyMs: number;
  estimatedCostUsd: number;
  savedCostUsd: number;
  failoverAttempts: number;
  rotationApplied?: boolean;
  backupEndpointUsed?: boolean;
  trace: AttemptTrace[];
  error?: string;
  statusCode?: number;
}

const DEFAULT_PROVIDER_URLS: Record<string, string> = {
  openai: "https://api.openai.com/v1/chat/completions",
  anthropic: "https://api.anthropic.com/v1/messages",
  openrouter: "https://openrouter.ai/api/v1/chat/completions",
  "gemini-openai": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
  groq: "https://api.groq.com/openai/v1/chat/completions",
  nvidia: "https://integrate.api.nvidia.com/v1/chat/completions",
  deepseek: "https://api.deepseek.com/chat/completions",
  mistral: "https://api.mistral.ai/v1/chat/completions",
  xai: "https://api.x.ai/v1/chat/completions",
  huggingface: "https://router.huggingface.co/v1/chat/completions",
  cerebras: "https://api.cerebras.ai/v1/chat/completions",
  together: "https://api.together.xyz/v1/chat/completions",
  opencode: "https://opencode.ai/zen/v1/chat/completions",
  ollama: "http://127.0.0.1:11434/v1/chat/completions",
  vllm: "http://127.0.0.1:8000/v1/chat/completions",
  lmstudio: "http://127.0.0.1:1234/v1/chat/completions",
  omniroute: "http://127.0.0.1:20128/v1/chat/completions",
  "9router": "http://127.0.0.1:20128/v1/chat/completions",
  "9routerx": "http://127.0.0.1:20128/v1/chat/completions",
  vansrouter: "http://127.0.0.1:20128/v1/chat/completions",
  freellmapi: "http://127.0.0.1:3456/v1/chat/completions",
  "free-llm": "http://127.0.0.1:8787/v1/chat/completions",
  "free-llm-gateway": "http://127.0.0.1:3001/v1/chat/completions",
  freelane: "http://127.0.0.1:4141/v1/chat/completions",
  cliproxyapi: "http://127.0.0.1:8317/v1/chat/completions",
  aiclient2api: "http://127.0.0.1:3002/v1/chat/completions",
  magpie: "http://127.0.0.1:8080/v1/chat/completions",
  litellm: "http://127.0.0.1:4000/v1/chat/completions",
  gomodel: "http://127.0.0.1:8088/v1/chat/completions",
  routellm: "http://127.0.0.1:6060/v1/chat/completions",
  clawrouter: "http://127.0.0.1:8402/v1/chat/completions",
  orcarouter: "http://127.0.0.1:3100/v1/chat/completions",
  bifrost: "http://127.0.0.1:8080/v1/chat/completions"
};

export function isSafeUpstreamUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === "169.254.169.254" ||
      host === "metadata.google.internal" ||
      host.endsWith(".internal")
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function resolveChatEndpoint(provider: string, baseUrl?: string): string {
  const spec = findProviderSpec(provider);
  const candidateBase = baseUrl?.trim() || spec?.defaultBaseUrl;
  if (candidateBase) {
    const clean = candidateBase.trim().replace(/\/+$/, "");
    if (provider === "anthropic" || spec?.adapterType === "anthropic_messages") {
      return clean.includes("/messages")
        ? clean
        : clean.endsWith("/v1")
        ? `${clean}/messages`
        : `${clean}/v1/messages`;
    }
    if (clean.includes("/chat/completions") || clean.includes("/completions")) {
      return clean;
    }
    if (clean.endsWith("/v1") || clean.endsWith("/openai") || provider === "deepseek") {
      return `${clean}/chat/completions`;
    }
    return `${clean}/v1/chat/completions`;
  }
  return DEFAULT_PROVIDER_URLS[provider] || "https://openrouter.ai/api/v1/chat/completions";
}

function resolveModelsEndpoint(provider: string, baseUrl?: string): string {
  const spec = findProviderSpec(provider);
  if (baseUrl?.trim()) {
    const clean = baseUrl.trim().replace(/\/+$/, "");
    if (provider === "ollama") {
      return clean.replace(/\/v1$/, "") + "/api/tags";
    }
    if (clean.endsWith("/models")) return clean;
    if (clean.endsWith("/chat/completions")) return clean.replace(/\/chat\/completions$/, "/models");
    if (clean.endsWith("/v1") || clean.endsWith("/openai") || clean.endsWith("/v1beta") || provider === "deepseek") {
      return `${clean}/models`;
    }
    return `${clean}/v1/models`;
  }
  if (spec?.modelsEndpoint) return spec.modelsEndpoint;
  if (spec?.defaultBaseUrl) {
    const clean = spec.defaultBaseUrl.replace(/\/+$/, "");
    return clean.endsWith("/v1") || clean.endsWith("/openai") || provider === "deepseek"
      ? `${clean}/models`
      : `${clean}/v1/models`;
  }
  return "https://openrouter.ai/api/v1/models";
}

function inferProviderFromModel(modelId: string): { provider: string; model: string } {
  if (modelId.includes(":")) {
    const [maybeProv, ...rest] = modelId.split(":");
    const provLower = maybeProv.toLowerCase();
    const spec = findProviderSpec(provLower);
    if ((spec || DEFAULT_PROVIDER_URLS[provLower] || provLower === "google" || provLower === "custom") && rest.join(":").trim()) {
      return { provider: provLower, model: rest.join(":") };
    }
  }
  const lower = modelId.toLowerCase();
  if (lower.includes("/")) return { provider: "openrouter", model: modelId };
  if (lower.startsWith("claude")) return { provider: "anthropic", model: modelId };
  if (lower.startsWith("gemini")) return { provider: "google", model: modelId };
  if (lower.startsWith("gpt") || lower.startsWith("o1") || lower.startsWith("o3")) return { provider: "openai", model: modelId };
  if (lower.startsWith("deepseek")) return { provider: "deepseek", model: modelId };
  if (lower.startsWith("grok")) return { provider: "xai", model: modelId };
  if (lower.includes("versatile") || lower.includes("instant")) return { provider: "groq", model: modelId };
  return { provider: "openrouter", model: modelId };
}

function extractRateLimitHeaders(headers: Headers): Partial<ConfirmedProviderQuota> | undefined {
  const num = (v: string | null) => {
    if (!v) return undefined;
    const n = Number(v);
    return Number.isFinite(n) ? n : undefined;
  };
  const rpmLimit =
    num(headers.get("x-ratelimit-limit-requests")) ??
    num(headers.get("anthropic-ratelimit-requests-limit"));
  const rpmRemaining =
    num(headers.get("x-ratelimit-remaining-requests")) ??
    num(headers.get("anthropic-ratelimit-requests-remaining"));
  const tpmLimit =
    num(headers.get("x-ratelimit-limit-tokens")) ??
    num(headers.get("anthropic-ratelimit-tokens-limit"));
  const tpmRemaining =
    num(headers.get("x-ratelimit-remaining-tokens")) ??
    num(headers.get("anthropic-ratelimit-tokens-remaining"));
  const resetAt =
    headers.get("x-ratelimit-reset-requests") ||
    headers.get("anthropic-ratelimit-requests-reset") ||
    undefined;

  if (
    rpmLimit === undefined &&
    rpmRemaining === undefined &&
    tpmLimit === undefined &&
    tpmRemaining === undefined &&
    !resetAt
  ) {
    return undefined;
  }

  return {
    exposure: "rate_limit_headers",
    rpmLimit,
    rpmRemaining,
    tpmLimit,
    tpmRemaining,
    resetAt
  };
}

function estimateUsdCost(
  provider: string,
  model: string,
  inputTokens: number,
  outputTokens: number,
  isFreeHint?: boolean
): { cost: number; saved: number } {
  const lower = model.toLowerCase();
  const isFree =
    isFreeHint ||
    lower.includes(":free") ||
    lower === "openrouter/free" ||
    provider === "groq" ||
    provider === "nvidia" ||
    provider === "ollama" ||
    provider === "vllm" ||
    provider === "lmstudio" ||
    provider === "cerebras" ||
    lower === "gemini-4-hydrogen" ||
    lower === "gemini-3.1-flash-lite";

  const commercialBaseline = (inputTokens / 1_000_000) * 2.5 + (outputTokens / 1_000_000) * 10.0;
  if (isFree) {
    return { cost: 0, saved: Number(commercialBaseline.toFixed(6)) };
  }

  let inRate = 1.0;
  let outRate = 3.0;
  if (lower.includes("mini") || lower.includes("haiku") || lower.includes("flash")) {
    inRate = 0.25;
    outRate = 1.0;
  } else if (lower.includes("deepseek")) {
    inRate = 0.14;
    outRate = 0.28;
  } else if (lower.includes("sonnet") || lower.includes("gpt-4o")) {
    inRate = 3.0;
    outRate = 12.0;
  }
  const cost = (inputTokens / 1_000_000) * inRate + (outputTokens / 1_000_000) * outRate;
  return { cost: Number(cost.toFixed(6)), saved: 0 };
}

function parseToolArgs(raw: unknown): Record<string, unknown> {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw as Record<string, unknown>;
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {}
  }
  return {};
}

function toAnthropicMessages(messages: NormalizedMessage[]) {
  const out: Array<{ role: "user" | "assistant"; content: any }> = [];
  for (const m of messages) {
    if (m.role === "system") continue;
    if (m.role === "tool") {
      out.push({
        role: "user",
        content: [
          {
            type: "tool_result",
            tool_use_id: m.tool_call_id || "unknown",
            content: m.content || ""
          }
        ]
      });
      continue;
    }
    if (m.role === "assistant" && m.tool_calls && m.tool_calls.length > 0) {
      const blocks: any[] = [];
      if (m.content) blocks.push({ type: "text", text: m.content });
      for (const tc of m.tool_calls) {
        blocks.push({
          type: "tool_use",
          id: tc.id,
          name: tc.function.name,
          input: parseToolArgs(tc.function.arguments)
        });
      }
      out.push({ role: "assistant", content: blocks });
      continue;
    }
    out.push({ role: m.role === "assistant" ? "assistant" : "user", content: m.content || " " });
  }
  return out;
}

function toOpenAiMessages(messages: NormalizedMessage[]) {
  return messages.map((m) => {
    if (m.role === "tool") {
      return {
        role: "tool",
        tool_call_id: m.tool_call_id || "unknown",
        content: m.content || ""
      };
    }
    if (m.role === "assistant" && m.tool_calls && m.tool_calls.length > 0) {
      return {
        role: "assistant",
        content: m.content || null,
        tool_calls: m.tool_calls
      };
    }
    return { role: m.role, content: m.content };
  });
}

function toOpenAiToolChoice(choice: unknown): unknown {
  if (!choice || typeof choice !== "object") return choice;
  const c = choice as Record<string, unknown>;
  if (c.type === "auto") return "auto";
  if (c.type === "any") return "required";
  if (c.type === "tool" && typeof c.name === "string") {
    return { type: "function", function: { name: c.name } };
  }
  return choice;
}

function toAnthropicToolChoice(choice: unknown): unknown {
  if (choice === "auto") return { type: "auto" };
  if (choice === "required") return { type: "any" };
  if (choice && typeof choice === "object" && (choice as any).type === "function" && (choice as any).function?.name) {
    return { type: "tool", name: (choice as any).function.name };
  }
  return choice;
}

async function dispatchUpstreamCall(params: {
  provider: string;
  model: string;
  apiKey: string;
  baseUrl?: string;
  messages: NormalizedMessage[];
  temperature?: number;
  maxTokens?: number;
  timeoutMs?: number;
  tools?: UnifiedToolDefinition[];
  toolChoice?: unknown;
}): Promise<{
  ok: boolean;
  status: number;
  content: string;
  reasoning?: string;
  toolCalls?: UnifiedToolCall[];
  inputTokens?: number;
  outputTokens?: number;
  rateLimitQuota?: Partial<ConfirmedProviderQuota>;
  retryAfterMs?: number;
  error?: string;
}> {
  const {
    provider,
    model,
    apiKey,
    baseUrl,
    messages,
    temperature = 0.6,
    maxTokens = 4096,
    timeoutMs = 45000,
    tools,
    toolChoice
  } = params;
  const spec = findProviderSpec(provider);
  const allowPrivate = providerAllowsPrivate(provider, { explicitBaseUrl: baseUrl });

  try {
    const useGoogleNative =
      provider === "google" &&
      (!baseUrl || !baseUrl.includes("/openai"));

    if (useGoogleNative) {
      if (!apiKey) return { ok: false, status: 401, content: "", error: "Missing Google Gemini API key" };
      const { GoogleGenAI } = await import("@google/genai");
      const ai = new GoogleGenAI({
        apiKey,
        apiVersion: "v1beta",
        httpOptions: { headers: { "User-Agent": "aistudio-build" } }
      });
      const systemContent = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
      const contents = messages
        .filter((m) => m.role !== "system")
        .map((m) => ({
          role: m.role === "assistant" ? "model" : "user",
          parts: [{ text: m.content || " " }]
        }));

      const officialModel =
        model === "gemini-2.0-flash" || model === "gemini-1.5-flash"
          ? "gemini-3.1-flash-lite"
          : model === "gemini-1.5-pro"
          ? "gemini-4-neon"
          : model;

      const cfg: any = {};
      if (systemContent) cfg.systemInstruction = systemContent;
      if (!officialModel.startsWith("gemini-4-")) {
        cfg.temperature = temperature;
        cfg.maxOutputTokens = maxTokens;
      }

      const resp = await ai.models.generateContent({
        model: officialModel,
        contents: contents.length ? contents : [{ role: "user", parts: [{ text: "Hello" }] }],
        config: cfg
      });

      const content = resp.text || "";
      return {
        ok: true,
        status: 200,
        content,
        inputTokens: resp.usageMetadata?.promptTokenCount,
        outputTokens: resp.usageMetadata?.candidatesTokenCount
      };
    }

    if (provider === "anthropic" || spec?.adapterType === "anthropic_messages") {
      if (!apiKey && !baseUrl) return { ok: false, status: 401, content: "", error: "Missing Anthropic API key" };
      const url = resolveChatEndpoint(provider, baseUrl);
      if (!isSafeUpstreamUrl(url)) return { ok: false, status: 400, content: "", error: "Blocked unsafe upstream URL" };

      const systemText = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
      const anthropicMsgs = toAnthropicMessages(messages);

      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "anthropic-version": "2023-06-01"
      };
      if (apiKey) headers["x-api-key"] = apiKey;

      const bodyPayload: Record<string, unknown> = {
        model,
        system: systemText || undefined,
        messages: anthropicMsgs.length ? anthropicMsgs : [{ role: "user", content: "Hello" }],
        max_tokens: maxTokens,
        temperature
      };
      if (tools && tools.length > 0) {
        bodyPayload.tools = tools.map((t) => ({
          name: t.name,
          description: t.description,
          input_schema: t.input_schema
        }));
        if (toolChoice) bodyPayload.tool_choice = toAnthropicToolChoice(toolChoice);
      }

      const r = await outboundFetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify(bodyPayload),
        allowPrivate,
        allowHttp: true,
        timeoutMs
      });

      const rlQuota = extractRateLimitHeaders(r.headers);
      const retryAfterMs = parseRetryAfterMs(r.headers.get("retry-after"));
      const txt = await r.text();
      if (!r.ok) {
        return { ok: false, status: r.status, content: "", rateLimitQuota: rlQuota, retryAfterMs, error: redactSecretsInText(txt).slice(0, 220) };
      }
      const data = JSON.parse(txt);
      const blocks = Array.isArray(data.content) ? data.content : [];
      const content = blocks
        .filter((b: any) => b.type === "text")
        .map((b: any) => b.text)
        .join("\n");
      const toolCalls: UnifiedToolCall[] = blocks
        .filter((b: any) => b.type === "tool_use" && b.name)
        .map((b: any) => ({
          id: String(b.id || `toolu_${crypto.randomBytes(6).toString("hex")}`),
          name: String(b.name),
          arguments: parseToolArgs(b.input)
        }));
      return {
        ok: true,
        status: r.status,
        content,
        toolCalls: toolCalls.length ? toolCalls : undefined,
        inputTokens: data.usage?.input_tokens,
        outputTokens: data.usage?.output_tokens,
        rateLimitQuota: rlQuota
      };
    }

    // OpenAI-compatible (OpenRouter, Gemini OpenAI endpoint, Groq, NVIDIA, OpenAI, DeepSeek, Ollama, vLLM, Custom plugins)
    const url = resolveChatEndpoint(provider, baseUrl);
    if (!isSafeUpstreamUrl(url)) return { ok: false, status: 400, content: "", error: "Blocked unsafe upstream URL" };

    const headers: Record<string, string> = {
      "Content-Type": "application/json"
    };
    if (apiKey) {
      headers["Authorization"] = `Bearer ${apiKey}`;
    }
    if (provider === "openrouter") {
      headers["HTTP-Referer"] = "https://api.alolabs.net";
      headers["X-Title"] = "ALO Unified API Gateway";
    }

    const openAiPayload: Record<string, unknown> = {
      model,
      messages: toOpenAiMessages(messages),
      temperature,
      max_tokens: maxTokens,
      stream: false
    };
    if (tools && tools.length > 0) {
      openAiPayload.tools = tools.map((t) => ({
        type: "function",
        function: {
          name: t.name,
          description: t.description,
          parameters: t.input_schema
        }
      }));
      if (toolChoice) openAiPayload.tool_choice = toOpenAiToolChoice(toolChoice);
    }

    const r = await outboundFetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify(openAiPayload),
      allowPrivate,
      allowHttp: true,
      timeoutMs
    });

    const rlQuota = extractRateLimitHeaders(r.headers);
    const retryAfterMs = parseRetryAfterMs(r.headers.get("retry-after"));
    const txt = await r.text();
    if (!r.ok) {
      let msg = txt;
      try {
        const parsed = JSON.parse(txt);
        msg = parsed?.error?.message || parsed?.error || txt;
      } catch {}
      return {
        ok: false,
        status: r.status,
        content: "",
        rateLimitQuota: rlQuota,
        retryAfterMs,
        error: redactSecretsInText(String(msg)).slice(0, 240)
      };
    }

    const data = JSON.parse(txt);
    const messageObj = data?.choices?.[0]?.message;
    const content = typeof messageObj?.content === "string" ? messageObj.content : data?.response || "";
    const reasoning = messageObj?.reasoning_content || undefined;
    const toolCalls: UnifiedToolCall[] = Array.isArray(messageObj?.tool_calls)
      ? messageObj.tool_calls
          .filter((tc: any) => tc?.function?.name)
          .map((tc: any) => ({
            id: String(tc.id || `call_${crypto.randomBytes(6).toString("hex")}`),
            name: String(tc.function.name),
            arguments: parseToolArgs(tc.function.arguments)
          }))
      : [];
    return {
      ok: true,
      status: r.status,
      content,
      reasoning,
      toolCalls: toolCalls.length ? toolCalls : undefined,
      inputTokens: data?.usage?.prompt_tokens,
      outputTokens: data?.usage?.completion_tokens,
      rateLimitQuota: rlQuota
    };
  } catch (err: any) {
    return {
      ok: false,
      status: 502,
      content: "",
      error: redactSecretsInText(err?.message || "Upstream network failure")
    };
  }
}

export async function verifyAccountConnection(accountId: string): Promise<{
  ok: boolean;
  healthStatus: AccountHealthStatus;
  discoveredModels: string[];
  providerQuota: ConfirmedProviderQuota;
  latencyMs: number;
  error?: string;
}> {
  const { account, apiKey } = getStoredAccountSecret(accountId);
  if (!account) {
    return {
      ok: false,
      healthStatus: "unhealthy",
      discoveredModels: [],
      providerQuota: { exposure: "unexposed", rawNote: "Account not found" },
      latencyMs: 0,
      error: "Account not found"
    };
  }

  const start = Date.now();
  const nowIso = new Date().toISOString();
  const provider = account.provider.toLowerCase();

  if (account.expiresAt && new Date(account.expiresAt).getTime() <= Date.now()) {
    const quota: ConfirmedProviderQuota = {
      exposure: "unexposed",
      rawNote: `Account token expired at ${account.expiresAt}`
    };
    updateAccountVerification(accountId, {
      healthStatus: "needs_reauth",
      lastVerifiedAt: nowIso,
      needsReauth: true,
      providerQuota: quota,
      lastError: quota.rawNote
    });
    return {
      ok: false,
      healthStatus: "needs_reauth",
      discoveredModels: [],
      providerQuota: quota,
      latencyMs: Date.now() - start,
      error: quota.rawNote
    };
  }

  try {
    let modelsUrl = resolveModelsEndpoint(provider, account.baseUrl);
    const headers: Record<string, string> = {};

    if (provider === "google" && (!account.baseUrl || !account.baseUrl.includes("/openai"))) {
      if (!apiKey) {
        throw new Error("401: Missing Google Gemini API key");
      }
      modelsUrl = `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`;
    } else if (provider === "anthropic") {
      if (apiKey) headers["x-api-key"] = apiKey;
      headers["anthropic-version"] = "2023-06-01";
    } else if (provider === "elevenlabs") {
      if (apiKey) headers["xi-api-key"] = apiKey;
    } else if (apiKey) {
      headers["Authorization"] = `Bearer ${apiKey}`;
    }

    if (!isSafeUpstreamUrl(modelsUrl)) {
      throw new Error("Blocked unsafe upstream URL");
    }

    const allowPrivate = providerAllowsPrivate(provider, { explicitBaseUrl: account.baseUrl });
    const r = await outboundFetch(modelsUrl, {
      method: "GET",
      headers,
      allowPrivate,
      allowHttp: true,
      timeoutMs: 12000,
      maxBytes: 4 * 1024 * 1024
    });
    const rlHeaders = extractRateLimitHeaders(r.headers);
    const retryAfterMs = parseRetryAfterMs(r.headers.get("retry-after"));
    const rawText = await r.text();

    if (!r.ok) {
      const needsReauth = r.status === 401 || r.status === 403;
      const healthStatus: AccountHealthStatus = needsReauth ? "needs_reauth" : "unhealthy";
      const cleanErr = redactSecretsInText(`HTTP ${r.status}: ${rawText.slice(0, 180)}`);
      const quota: ConfirmedProviderQuota = {
        ...(rlHeaders || {}),
        exposure: rlHeaders?.exposure || "unexposed",
        rawNote: cleanErr
      };
      updateAccountVerification(accountId, {
        healthStatus,
        lastVerifiedAt: nowIso,
        needsReauth,
        providerQuota: quota,
        lastError: cleanErr
      });
      if (account.baseUrl) {
        endpointResilience.recordFailure({
          baseUrl: account.baseUrl,
          statusCode: r.status,
          error: cleanErr,
          latencyMs: Date.now() - start,
          retryAfterMs
        });
      }
      appendAuditLog({
        action: "account.verify",
        actor: "admin",
        targetType: "account",
        targetId: accountId,
        summary: `Verification failed for ${account.provider} "${account.label}" (${cleanErr})`,
        status: "error"
      });
      return {
        ok: false,
        healthStatus,
        discoveredModels: [],
        providerQuota: quota,
        latencyMs: Date.now() - start,
        error: cleanErr
      };
    }

    let discoveredModels: string[] = [];
    try {
      const parsed = JSON.parse(rawText);
      if (Array.isArray(parsed?.data)) {
        discoveredModels = parsed.data
          .map((m: any) => String(m.id || m.name).replace(/^models\//, ""))
          .filter(Boolean);
      } else if (Array.isArray(parsed?.models)) {
        discoveredModels = parsed.models
          .map((m: any) => String(m.name || m.model || m.id).replace(/^models\//, ""))
          .filter(Boolean);
      } else if (Array.isArray(parsed)) {
        discoveredModels = parsed
          .map((m: any) => String(m.id || m.modelId || m.name).replace(/^models\//, ""))
          .filter(Boolean);
      }
    } catch {}

    let quota: ConfirmedProviderQuota = rlHeaders
      ? {
          ...rlHeaders,
          exposure: rlHeaders.exposure || "rate_limit_headers",
          rawNote: "Verified live upstream connectivity with rate-limit telemetry."
        }
      : {
          exposure: "unexposed",
          rawNote: "Connection verified; provider does not expose remaining balance via this endpoint."
        };

    // Provider-specific real quota lookup where officially exposed
    if (provider === "openrouter" && apiKey) {
      try {
        const keyRes = await fetch("https://openrouter.ai/api/v1/key", {
          headers: { Authorization: `Bearer ${apiKey}` },
          signal: AbortSignal.timeout(8000)
        });
        if (keyRes.ok) {
          const kd = await keyRes.json();
          const info = kd?.data || {};
          quota = {
            exposure: "provider_reported",
            limitUsd: typeof info.limit === "number" ? info.limit : undefined,
            usedUsd: typeof info.usage === "number" ? info.usage : undefined,
            remainingCreditsUsd:
              typeof info.limit_remaining === "number" ? info.limit_remaining : undefined,
            isFreeTier: Boolean(info.is_free_tier),
            rawNote: `OpenRouter /api/v1/key confirmed (${info.is_free_tier ? "Free tier" : "Paid credits"})`
          };
        }
      } catch {}
    } else if (provider === "deepseek" && apiKey) {
      try {
        const balRes = await fetch("https://api.deepseek.com/user/balance", {
          headers: { Authorization: `Bearer ${apiKey}` },
          signal: AbortSignal.timeout(8000)
        });
        if (balRes.ok) {
          const bd = await balRes.json();
          const usdInfo = Array.isArray(bd?.balance_infos)
            ? bd.balance_infos.find((b: any) => b.currency === "USD") || bd.balance_infos[0]
            : undefined;
          if (usdInfo) {
            quota = {
              exposure: "provider_reported",
              remainingCreditsUsd: Number(usdInfo.total_balance) || 0,
              rawNote: `DeepSeek /user/balance confirmed (${usdInfo.total_balance} ${usdInfo.currency})`
            };
          }
        }
      } catch {}
    }

    updateAccountVerification(accountId, {
      healthStatus: "healthy",
      lastVerifiedAt: nowIso,
      discoveredModels,
      providerQuota: quota,
      needsReauth: false
    });
    if (account.baseUrl) {
      endpointResilience.ensureRecord({
        baseUrl: account.baseUrl,
        label: account.label,
        provider,
        apiKey
      });
      endpointResilience.recordSuccess(account.baseUrl, Date.now() - start, 200);
    }

    appendAuditLog({
      action: "account.verify",
      actor: "admin",
      targetType: "account",
      targetId: accountId,
      summary: `Verified ${account.provider} "${account.label}" — HTTP 200 (${discoveredModels.length} models discovered).`,
      status: "ok"
    });

    return {
      ok: true,
      healthStatus: "healthy",
      discoveredModels: discoveredModels.slice(0, 100),
      providerQuota: quota,
      latencyMs: Date.now() - start
    };
  } catch (err: any) {
    const cleanErr = redactSecretsInText(err?.message || "Connection test failed");
    const needsReauth = cleanErr.includes("401") || cleanErr.includes("403");
    const healthStatus: AccountHealthStatus = needsReauth ? "needs_reauth" : "unhealthy";
    const quota: ConfirmedProviderQuota = { exposure: "unexposed", rawNote: cleanErr };
    updateAccountVerification(accountId, {
      healthStatus,
      lastVerifiedAt: nowIso,
      needsReauth,
      providerQuota: quota,
      lastError: cleanErr
    });
    appendAuditLog({
      action: "account.verify",
      actor: "admin",
      targetType: "account",
      targetId: accountId,
      summary: `Verification failed for ${account.provider} "${account.label}" (${cleanErr})`,
      status: "error"
    });
    return {
      ok: false,
      healthStatus,
      discoveredModels: [],
      providerQuota: quota,
      latencyMs: Date.now() - start,
      error: cleanErr
    };
  }
}

export async function executeGatewayChat(req: GatewayExecutionRequest): Promise<GatewayExecutionResponse> {
  const startTime = Date.now();
  const store = loadGatewayStore();
  const matchedCombo: SmartCombo | undefined = store.combos.find(
    (c) => c.id === req.model && c.isActive
  );

  const compressionMode: CompressionMode =
    req.compression || matchedCombo?.compression || store.tunnel.defaultCompression || "off";
  const loopGuard = matchedCombo ? matchedCombo.loopGuard : store.tunnel.loopGuardEnabled;
  const strategy: AccountRotationStrategy =
    matchedCombo?.strategy || store.tunnel.defaultRotationStrategy || "round_robin";

  const compressed = applyGatewayCompression(req.messages, compressionMode, loopGuard);

  const primaryTargets = matchedCombo
    ? matchedCombo.targets
        .filter((t) => matchedCombo.allowPaidFallback || t.tier === "free")
        .map((t) => ({ ...t, isBackup: false }))
    : [{ ...inferProviderFromModel(req.model), tier: "free" as const, isBackup: false }];

  const triedProviders = new Set<string>();
  const targetQueue: Array<{
    provider: string;
    model: string;
    accountId?: string;
    timeoutMs?: number;
    tier: "free" | "paid";
    isBackup: boolean;
  }> = [...primaryTargets];

  let backupInjected = false;
  let rotationApplied = false;
  let sawRateLimitOrTransient = false;
  let lastFailure: {
    provider: string;
    accountLabel: string;
    reason: RotationEvent["reason"];
    statusCode?: number;
    backoffMs?: number;
  } | null = null;

  const trace: AttemptTrace[] = [];
  let failoverAttempts = 0;

  const classifyReason = (statusCode?: number, detail?: string): RotationEvent["reason"] => {
    if (statusCode === 429) return "429_rate_limit";
    if (statusCode === 402) return "quota_exhausted";
    if (detail && detail.toLowerCase().includes("circuit open")) return "circuit_open";
    if (detail && detail.toLowerCase().includes("timeout")) return "timeout";
    return "upstream_5xx";
  };

  const injectBackupProvidersIfNeeded = () => {
    if (backupInjected) return;
    backupInjected = true;
    const backupTargets = keyRotationBalancer.getBackupTargets({
      excludedProviders: triedProviders,
      allowPaid: Boolean(matchedCombo?.allowPaidFallback),
      hasCredentials: (prov) => {
        const spec = findProviderSpec(prov);
        if (spec && !spec.isEnabled) return false;
        return getCandidateAccountsForProvider(prov, strategy).length > 0;
      }
    });
    for (const bk of backupTargets) {
      targetQueue.push({
        provider: bk.provider,
        model: bk.model,
        tier: bk.tier,
        timeoutMs: 35000,
        isBackup: true
      });
    }
  };

  for (let tIdx = 0; tIdx < targetQueue.length; tIdx++) {
    const target = targetQueue[tIdx];
    triedProviders.add(target.provider.toLowerCase());

    const spec = findProviderSpec(target.provider);
    if (spec && !spec.isEnabled) {
      trace.push({
        provider: target.provider,
        model: target.model,
        accountLabel: `${target.provider} (Registry Disabled)`,
        status: "error",
        statusCode: 403,
        detail: `Provider "${target.provider}" is disabled in Central Provider Registry`,
        latencyMs: 0,
        isBackup: target.isBackup
      });
      failoverAttempts += 1;
      continue;
    }

    const candidates = getCandidateAccountsForProvider(target.provider, strategy, target.accountId);
    const attemptList =
      candidates.length > 0
        ? candidates
        : [
            {
              account: {
                id: `keyless-${target.provider}`,
                provider: target.provider,
                label: `${target.provider} (Direct/Unconfigured)`,
                authType: "keyless",
                keyPreview: "keyless",
                priority: 99,
                weight: 10,
                rpmLimit: 60,
                dailyTokenQuota: 1000000,
                usedTokensToday: 0,
                requestsToday: 0,
                successCount: 0,
                errorCount: 0,
                consecutiveErrors: 0,
                isActive: true,
                createdAt: new Date().toISOString()
              } as ProviderAccount,
              apiKey: "",
              baseUrl: spec?.defaultBaseUrl
            }
          ];

    for (const candidate of attemptList) {
      if (candidate.baseUrl && (target.provider === "custom" || target.provider === "ollama" || target.provider === "vllm" || target.provider === "lmstudio" || candidate.account?.authType === "custom_gpu")) {
        endpointResilience.ensureRecord({
          baseUrl: candidate.baseUrl,
          label: candidate.account?.label || target.provider,
          provider: target.provider,
          apiKey: candidate.apiKey
        });
        const gate = endpointResilience.canAttempt(candidate.baseUrl);
        if (!gate.allowed) {
          failoverAttempts += 1;
          sawRateLimitOrTransient = true;
          lastFailure = {
            provider: target.provider,
            accountLabel: candidate.account?.label || target.provider,
            reason: "circuit_open",
            statusCode: 503
          };
          trace.push({
            provider: target.provider,
            model: target.model,
            accountId: candidate.account?.id,
            accountLabel: candidate.account?.label || target.provider,
            status: "error",
            statusCode: 503,
            detail: gate.reason || "Endpoint circuit open (cooling down)",
            latencyMs: 0,
            isBackup: target.isBackup
          });
          continue;
        }
      }

      // Record per-key RPM sliding-window hit before dispatch
      keyRotationBalancer.recordRpmHit(
        candidate.account?.id,
        target.provider,
        candidate.account?.label,
        candidate.account?.rpmLimit
      );

      const attemptStart = Date.now();
      const res = await dispatchUpstreamCall({
        provider: target.provider,
        model: target.model,
        apiKey: candidate.apiKey,
        baseUrl: candidate.baseUrl,
        messages: compressed.messages,
        temperature: req.temperature,
        maxTokens: req.maxTokens,
        timeoutMs: target.timeoutMs || 45000,
        tools: req.tools,
        toolChoice: req.toolChoice
      });

      const attemptLatency = Date.now() - attemptStart;

      if (res.ok && (res.content || (res.toolCalls && res.toolCalls.length > 0))) {
        if (candidate.baseUrl && (target.provider === "custom" || target.provider === "ollama" || target.provider === "vllm" || target.provider === "lmstudio" || candidate.account?.authType === "custom_gpu")) {
          endpointResilience.recordSuccess(candidate.baseUrl, attemptLatency, res.status);
        }
        const hasProviderTokens =
          typeof res.inputTokens === "number" && typeof res.outputTokens === "number";
        const tokenSource: "provider_reported" | "estimated" = hasProviderTokens
          ? "provider_reported"
          : "estimated";
        const inputTokens =
          typeof res.inputTokens === "number" ? res.inputTokens : compressed.tokensAfter;
        const outputTokens =
          typeof res.outputTokens === "number"
            ? res.outputTokens
            : estimateTextTokens(res.content);
        const { cost, saved } = estimateUsdCost(
          target.provider,
          target.model,
          inputTokens,
          outputTokens,
          target.tier === "free"
        );

        recordAccountOutcome({
          accountId: candidate.account?.id,
          provider: target.provider,
          label: candidate.account?.label,
          rpmLimit: candidate.account?.rpmLimit,
          success: true,
          tokensUsed: inputTokens + outputTokens,
          latencyMs: attemptLatency,
          statusCode: res.status,
          rateLimitQuota: res.rateLimitQuota
        });

        if (lastFailure) {
          rotationApplied = true;
          keyRotationBalancer.recordRotationEvent({
            fromProvider: lastFailure.provider,
            fromAccountLabel: lastFailure.accountLabel,
            toProvider: target.provider,
            toAccountLabel: candidate.account?.label || target.provider,
            reason: lastFailure.reason,
            statusCode: lastFailure.statusCode,
            backoffMs: lastFailure.backoffMs,
            isBackupFailover: target.isBackup || lastFailure.provider !== target.provider,
            success: true
          });
        }

        trace.push({
          provider: target.provider,
          model: target.model,
          accountId: candidate.account?.id,
          accountLabel: candidate.account?.label || target.provider,
          status: "ok",
          statusCode: res.status,
          latencyMs: attemptLatency,
          isBackup: target.isBackup
        });

        const totalLatency = Date.now() - startTime;
        const status = failoverAttempts > 0 ? "failover" : "success";

        // Record ONE ledger entry for the final successful attempt (never double-counting failed retries)
        recordQuotaLedgerEntry({
          id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
          timestamp: new Date().toISOString(),
          aloKeyId: req.aloKeyId,
          aloKeyName: req.aloKeyName,
          projectScope: req.projectScope,
          comboId: matchedCombo?.id,
          provider: target.provider,
          accountId: candidate.account?.id,
          accountLabel: candidate.account?.label,
          model: target.model,
          protocol: req.protocol,
          serviceKind: req.serviceKind || matchedCombo?.serviceKind || "chat",
          status,
          latencyMs: totalLatency,
          inputTokens,
          outputTokens,
          tokenSource,
          tokensSaved: compressed.tokensSaved,
          estimatedCostUsd: cost,
          savedCostUsd: saved,
          compressionMode,
          failoverAttempts,
          attempts: trace
        });

        return {
          success: true,
          id: `chatcmpl-${crypto.randomBytes(8).toString("hex")}`,
          model: target.model,
          provider: target.provider,
          accountId: candidate.account?.id,
          accountLabel: candidate.account?.label,
          comboId: matchedCombo?.id,
          content: res.content,
          reasoning: res.reasoning,
          toolCalls: res.toolCalls,
          inputTokens,
          outputTokens,
          tokenSource,
          tokensSaved: compressed.tokensSaved,
          savingsPercent: compressed.savingsPercent,
          latencyMs: totalLatency,
          estimatedCostUsd: cost,
          savedCostUsd: saved,
          failoverAttempts,
          rotationApplied,
          backupEndpointUsed: target.isBackup,
          trace
        };
      }

      failoverAttempts += 1;
      if (candidate.baseUrl && (target.provider === "custom" || target.provider === "ollama" || target.provider === "vllm" || target.provider === "lmstudio" || candidate.account?.authType === "custom_gpu")) {
        endpointResilience.recordFailure({
          baseUrl: candidate.baseUrl,
          statusCode: res.status,
          error: res.error,
          latencyMs: attemptLatency,
          retryAfterMs: res.retryAfterMs
        });
      }
      const outcome = recordAccountOutcome({
        accountId: candidate.account?.id,
        provider: target.provider,
        label: candidate.account?.label,
        rpmLimit: candidate.account?.rpmLimit,
        success: false,
        tokensUsed: 0,
        latencyMs: attemptLatency,
        statusCode: res.status,
        errorMsg: res.error,
        retryAfterMs: res.retryAfterMs,
        rateLimitQuota: res.rateLimitQuota
      });

      const reason = classifyReason(res.status, res.error);
      if (
        res.status === 429 ||
        res.status === 402 ||
        res.status >= 500 ||
        reason === "timeout"
      ) {
        sawRateLimitOrTransient = true;
      }
      lastFailure = {
        provider: target.provider,
        accountLabel: candidate.account?.label || target.provider,
        reason,
        statusCode: res.status,
        backoffMs: outcome?.backoffMs
      };

      trace.push({
        provider: target.provider,
        model: target.model,
        accountId: candidate.account?.id,
        accountLabel: candidate.account?.label || target.provider,
        status: "error",
        statusCode: res.status,
        detail: res.error || `HTTP ${res.status}`,
        latencyMs: attemptLatency,
        isBackup: target.isBackup
      });
    }

    // When all explicit targets are exhausted and we hit rate limits / outages,
    // automatically expand into the weighted secondary backup provider pool.
    if (tIdx === targetQueue.length - 1 && !backupInjected && (sawRateLimitOrTransient || candidates.length === 0)) {
      injectBackupProvidersIfNeeded();
    }
  }

  if (lastFailure && backupInjected) {
    keyRotationBalancer.recordRotationEvent({
      fromProvider: lastFailure.provider,
      fromAccountLabel: lastFailure.accountLabel,
      toProvider: "none",
      toAccountLabel: "Backup Pool Exhausted",
      reason: lastFailure.reason,
      statusCode: lastFailure.statusCode,
      backoffMs: lastFailure.backoffMs,
      isBackupFailover: true,
      success: false
    });
  }

  const totalLatency = Date.now() - startTime;
  const lastError =
    trace[trace.length - 1]?.detail ||
    "All gateway targets failed or have no authorized accounts.";

  recordQuotaLedgerEntry({
    id: `ldg-${crypto.randomBytes(5).toString("hex")}`,
    timestamp: new Date().toISOString(),
    aloKeyId: req.aloKeyId,
    aloKeyName: req.aloKeyName,
    projectScope: req.projectScope,
    comboId: matchedCombo?.id,
    provider: primaryTargets[0]?.provider || "unknown",
    model: req.model,
    protocol: req.protocol,
    serviceKind: req.serviceKind || matchedCombo?.serviceKind || "chat",
    status: "error",
    latencyMs: totalLatency,
    inputTokens: 0,
    outputTokens: 0,
    tokenSource: "estimated",
    tokensSaved: compressed.tokensSaved,
    estimatedCostUsd: 0,
    savedCostUsd: 0,
    compressionMode,
    failoverAttempts,
    attempts: trace,
    errorMessage: lastError
  });

  return {
    success: false,
    id: `chatcmpl-${crypto.randomBytes(8).toString("hex")}`,
    model: req.model,
    provider: primaryTargets[0]?.provider || "unknown",
    comboId: matchedCombo?.id,
    content: "",
    inputTokens: 0,
    outputTokens: 0,
    tokenSource: "estimated",
    tokensSaved: compressed.tokensSaved,
    savingsPercent: compressed.savingsPercent,
    latencyMs: totalLatency,
    estimatedCostUsd: 0,
    savedCostUsd: 0,
    failoverAttempts,
    rotationApplied,
    backupEndpointUsed: false,
    trace,
    error: lastError,
    statusCode: 502
  };
}
