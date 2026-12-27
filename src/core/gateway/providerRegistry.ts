import fs from "fs";
import path from "path";
import crypto from "crypto";
import { ProviderRegistryEntry } from "../../types";

export function resolvePersistentDataDir(): string {
  const configured = process.env.ALO_DATA_DIR?.trim();
  if (configured) {
    return path.isAbsolute(configured) ? configured : path.resolve(process.cwd(), configured);
  }
  return path.join(process.cwd(), "data", "gateway");
}

const LEGACY_TMP_DIR = path.join(process.cwd(), "tmp");
const DATA_DIR = resolvePersistentDataDir();
const REGISTRY_PLUGINS_PATH = path.join(DATA_DIR, "alo_provider_registry.json");
const REGISTRY_BAK_PATH = `${REGISTRY_PLUGINS_PATH}.bak`;

interface RegistryOverrideFile {
  disabledIds: string[];
  customProviders: ProviderRegistryEntry[];
  providerPatches?: Record<string, Partial<ProviderRegistryEntry>>;
}

export const BUILTIN_PROVIDER_REGISTRY: ProviderRegistryEntry[] = [
  {
    id: "google",
    name: "Google Gemini (Official API)",
    category: "commercial",
    adapterType: "google_native",
    defaultBaseUrl: "https://generativelanguage.googleapis.com/v1beta",
    modelsEndpoint: "https://generativelanguage.googleapis.com/v1beta/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding", "vision", "image", "video", "embeddings", "tts", "stt"],
    supportsOAuth: false,
    docsUrl: "https://ai.google.dev/gemini-api/docs",
    officialRestrictions: "Free tier subject to Google AI Studio RPM/RPD limits and content safety rules.",
    freeTierSummary: "Free tier available via Google AI Studio API key (rate-limited).",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: [
      "gemini-3.5-flash-lite",
      "gemini-3.5-flash",
      "gemini-3.1-flash-lite",
      "gemini-4-hydrogen",
      "gemini-4-neon",
      "gemini-3.1-flash-image-preview",
      "gemini-3.8-flash-lite-tts",
      "gemini-3.5-transcribe"
    ]
  },
  {
    id: "gemini-openai",
    name: "Google Gemini (OpenAI-Compatible API)",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    modelsEndpoint: "https://generativelanguage.googleapis.com/v1beta/openai/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding", "vision", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://ai.google.dev/gemini-api/docs/openai",
    officialRestrictions: "Uses Google's official /v1beta/openai endpoint with Bearer GEMINI_API_KEY.",
    freeTierSummary: "Same authorized Google AI Studio quota via standard OpenAI REST schema.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-3.1-flash-lite"]
  },
  {
    id: "openai",
    name: "OpenAI Platform",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.openai.com/v1",
    modelsEndpoint: "https://api.openai.com/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding", "vision", "embeddings", "image", "tts", "stt"],
    supportsOAuth: false,
    docsUrl: "https://platform.openai.com/docs/api-reference",
    officialRestrictions: "Requires prepaid commercial API credits; ChatGPT Plus subscription is separate.",
    freeTierSummary: "Paid API (tiered RPM/TPM via x-ratelimit headers).",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["gpt-4o", "gpt-4o-mini", "o3-mini", "text-embedding-3-small", "tts-1", "whisper-1"]
  },
  {
    id: "anthropic",
    name: "Anthropic Claude",
    category: "commercial",
    adapterType: "anthropic_messages",
    defaultBaseUrl: "https://api.anthropic.com/v1",
    modelsEndpoint: "https://api.anthropic.com/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding", "vision"],
    supportsOAuth: false,
    docsUrl: "https://docs.anthropic.com/en/api/getting-started",
    officialRestrictions: "Requires Anthropic Console API key; exposes anthropic-ratelimit-* headers.",
    freeTierSummary: "Paid API (trial credits where eligible; rate limit headers reported per response).",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["claude-3-7-sonnet-20250219", "claude-3-5-sonnet-20241022", "claude-3-5-haiku-20241022"]
  },
  {
    id: "openrouter",
    name: "OpenRouter",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://openrouter.ai/api/v1",
    modelsEndpoint: "https://openrouter.ai/api/v1/models",
    authMethods: ["api_key", "oauth_proxy"],
    capabilities: ["chat", "reasoning", "coding", "vision", "embeddings"],
    supportsOAuth: true,
    docsUrl: "https://openrouter.ai/docs/api-reference",
    officialRestrictions: "Supports OAuth PKCE & API keys. Exposes real credit/limit telemetry at /api/v1/key.",
    freeTierSummary: "Hosts :free models (50–1,000 RPD depending on account balance).",
    quotaExposure: "provider_reported",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["openrouter/free", "deepseek/deepseek-r1:free", "qwen/qwen-2.5-coder-32b-instruct:free", "meta-llama/llama-3.3-70b-instruct:free"]
  },
  {
    id: "groq",
    name: "GroqCloud",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.groq.com/openai/v1",
    modelsEndpoint: "https://api.groq.com/openai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "stt"],
    supportsOAuth: false,
    docsUrl: "https://console.groq.com/docs/rate-limits",
    officialRestrictions: "Strict RPM/TPM/RPD/TPD free-tier limits enforced via x-ratelimit-* headers.",
    freeTierSummary: "Free developer tier with ultra-fast LPU inference & Whisper STT.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "whisper-large-v3-turbo"]
  },
  {
    id: "nvidia",
    name: "NVIDIA NIM",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://integrate.api.nvidia.com/v1",
    modelsEndpoint: "https://integrate.api.nvidia.com/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding", "vision", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://build.nvidia.com",
    officialRestrictions: "Developer trial credits & RPM rate limits enforced per NGC API key.",
    freeTierSummary: "Free trial API credits on build.nvidia.com.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["deepseek-ai/deepseek-r1", "meta/llama-3.1-405b-instruct"]
  },
  {
    id: "deepseek",
    name: "DeepSeek API",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.deepseek.com",
    modelsEndpoint: "https://api.deepseek.com/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding"],
    supportsOAuth: false,
    docsUrl: "https://api-docs.deepseek.com/",
    officialRestrictions: "Pay-as-you-go API; supports /user/balance lookup.",
    freeTierSummary: "Low-cost reasoning & coding API.",
    quotaExposure: "provider_reported",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["deepseek-chat", "deepseek-reasoner"]
  },
  {
    id: "mistral",
    name: "Mistral AI",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.mistral.ai/v1",
    modelsEndpoint: "https://api.mistral.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "vision", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://docs.mistral.ai/api/",
    officialRestrictions: "Free Experiment plan requires phone verification; rate limited.",
    freeTierSummary: "Free Experiment tier (rate limited) + commercial plans.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["mistral-small-latest", "codestral-latest", "mistral-large-latest"]
  },
  {
    id: "xai",
    name: "xAI (Grok API)",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.x.ai/v1",
    modelsEndpoint: "https://api.x.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "reasoning", "coding", "vision", "image"],
    supportsOAuth: false,
    docsUrl: "https://docs.x.ai/api",
    officialRestrictions: "Requires xAI Console billing & API key.",
    freeTierSummary: "Commercial API.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["grok-3-mini", "grok-3"]
  },
  {
    id: "huggingface",
    name: "Hugging Face Inference Providers",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://router.huggingface.co/v1",
    modelsEndpoint: "https://huggingface.co/api/models?limit=20",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "embeddings", "image"],
    supportsOAuth: false,
    docsUrl: "https://huggingface.co/docs/inference-providers",
    officialRestrictions: "Monthly free inference credit allowance per HF user token.",
    freeTierSummary: "Free monthly inference credits on router.huggingface.co.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["Qwen/Qwen2.5-Coder-32B-Instruct", "meta-llama/Llama-3.3-70B-Instruct"]
  },
  {
    id: "cerebras",
    name: "Cerebras Inference",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.cerebras.ai/v1",
    modelsEndpoint: "https://api.cerebras.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding"],
    supportsOAuth: false,
    docsUrl: "https://inference-docs.cerebras.ai",
    officialRestrictions: "Free developer tier with daily token/RPM caps.",
    freeTierSummary: "Free tier available for Llama/Qwen ultra-high-throughput.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["llama-3.3-70b", "qwen-3-32b"]
  },
  {
    id: "together",
    name: "Together AI",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.together.xyz/v1",
    modelsEndpoint: "https://api.together.xyz/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "embeddings", "image"],
    supportsOAuth: false,
    docsUrl: "https://docs.together.ai/",
    officialRestrictions: "Free/trial models subject to Together RPM limits.",
    freeTierSummary: "Trial credits + selected serverless free endpoints.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["meta-llama/Llama-3.3-70B-Instruct-Turbo-Free"]
  },
  {
    id: "opencode",
    name: "OpenCode Zen / Coding Gateway",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://opencode.ai/zen/v1",
    modelsEndpoint: "https://opencode.ai/zen/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://opencode.ai/docs/zen",
    officialRestrictions: "Official OpenCode Zen endpoint; requires user-issued OpenCode Zen key.",
    freeTierSummary: "Includes free coding models where published by OpenCode Zen.",
    quotaExposure: "unexposed",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["big-pickle", "grok-code"]
  },
  {
    id: "9router",
    name: "9Router / OmniRoute Local Sidecar",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:20128/v1",
    modelsEndpoint: "http://127.0.0.1:20128/v1/models",
    authMethods: ["keyless", "api_key", "oauth_proxy"],
    capabilities: ["chat", "coding", "reasoning", "vision", "image", "tts", "stt", "embeddings"],
    supportsOAuth: true,
    docsUrl: "https://github.com/decolua/9router",
    officialRestrictions: "User-hosted local gateway sidecar on port 20128.",
    freeTierSummary: "Local user-managed routing gateway.",
    quotaExposure: "unexposed",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["auto"]
  },
  {
    id: "ollama",
    name: "Ollama (Local GPU Server)",
    category: "local_gpu",
    adapterType: "ollama",
    defaultBaseUrl: "http://127.0.0.1:11434/v1",
    modelsEndpoint: "http://127.0.0.1:11434/api/tags",
    authMethods: ["keyless", "custom_gpu"],
    capabilities: ["chat", "coding", "reasoning", "vision", "embeddings", "local"],
    supportsOAuth: false,
    docsUrl: "https://github.com/ollama/ollama/blob/main/docs/api.md",
    officialRestrictions: "Local/private Ubuntu GPU server; no cloud token cost.",
    freeTierSummary: "100% local hardware inference.",
    quotaExposure: "unexposed",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["qwen2.5-coder:14b", "deepseek-r1:14b", "llama3.1:8b"]
  },
  {
    id: "vllm",
    name: "vLLM (OpenAI-Compatible GPU Engine)",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:8000/v1",
    modelsEndpoint: "http://127.0.0.1:8000/v1/models",
    authMethods: ["custom_gpu", "api_key", "keyless"],
    capabilities: ["chat", "coding", "reasoning", "embeddings", "local"],
    supportsOAuth: false,
    docsUrl: "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html",
    officialRestrictions: "Self-hosted GPU cluster endpoint; optional VLLM_API_KEY.",
    freeTierSummary: "100% self-hosted GPU throughput.",
    quotaExposure: "unexposed",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["Qwen/Qwen2.5-Coder-32B-Instruct"]
  },
  {
    id: "lmstudio",
    name: "LM Studio Local Server",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:1234/v1",
    modelsEndpoint: "http://127.0.0.1:1234/v1/models",
    authMethods: ["keyless", "custom_gpu"],
    capabilities: ["chat", "coding", "embeddings", "local"],
    supportsOAuth: false,
    docsUrl: "https://lmstudio.ai/docs/api",
    officialRestrictions: "Local desktop/workstation LM Studio server.",
    freeTierSummary: "100% local workstation inference.",
    quotaExposure: "unexposed",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["local-model"]
  },
  {
    id: "elevenlabs",
    name: "ElevenLabs (Voice TTS)",
    category: "media_voice",
    adapterType: "custom_plugin",
    defaultBaseUrl: "https://api.elevenlabs.io/v1",
    modelsEndpoint: "https://api.elevenlabs.io/v1/models",
    authMethods: ["api_key"],
    capabilities: ["tts"],
    supportsOAuth: false,
    docsUrl: "https://elevenlabs.io/docs/api-reference",
    officialRestrictions: "Character quota reported via /v1/user/subscription.",
    freeTierSummary: "Free tier (10k chars/mo) with official xi-api-key.",
    quotaExposure: "provider_reported",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["eleven_multilingual_v2"]
  },
  {
    id: "tavily",
    name: "Tavily Search API",
    category: "search_translation",
    adapterType: "custom_plugin",
    defaultBaseUrl: "https://api.tavily.com",
    authMethods: ["api_key"],
    capabilities: ["web_search", "web_fetch"],
    supportsOAuth: false,
    docsUrl: "https://docs.tavily.com/",
    officialRestrictions: "Monthly API credit limit enforced by Tavily.",
    freeTierSummary: "Free developer tier (1,000 searches/mo).",
    quotaExposure: "unexposed",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["tavily-search"]
  },
  {
    id: "github-models",
    name: "GitHub Models",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://models.inference.ai.azure.com",
    modelsEndpoint: "https://models.inference.ai.azure.com/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning", "vision", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://docs.github.com/en/github-models",
    keysUrl: "https://github.com/settings/tokens",
    officialRestrictions: "Free rate-limited developer tier using a GitHub Personal Access Token.",
    freeTierSummary: "Free rate-limited tier via GitHub PAT.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["gpt-4o-mini", "Meta-Llama-3.1-70B-Instruct", "DeepSeek-R1"]
  },
  {
    id: "cohere",
    name: "Cohere (Compatibility API)",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.cohere.ai/compatibility/v1",
    modelsEndpoint: "https://api.cohere.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://docs.cohere.com/docs/compatibility-api",
    keysUrl: "https://dashboard.cohere.com/api-keys",
    officialRestrictions: "Free trial API key (non-commercial RPM limits).",
    freeTierSummary: "Free trial key for Command, Embed, and Rerank models.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["command-a-03-2025", "command-r-plus-08-2024"]
  },
  {
    id: "sambanova",
    name: "SambaNova Cloud",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.sambanova.ai/v1",
    modelsEndpoint: "https://api.sambanova.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://docs.sambanova.ai",
    keysUrl: "https://cloud.sambanova.ai/apis",
    officialRestrictions: "Free tier rate-limited fast inference.",
    freeTierSummary: "Fast free-tier Llama & DeepSeek inference.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["Meta-Llama-3.3-70B-Instruct", "DeepSeek-R1"]
  },
  {
    id: "siliconflow",
    name: "SiliconFlow",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.siliconflow.cn/v1",
    modelsEndpoint: "https://api.siliconflow.cn/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://docs.siliconflow.cn",
    keysUrl: "https://cloud.siliconflow.cn",
    officialRestrictions: "Selected open-weight models free with account rate limits.",
    freeTierSummary: "Free-priced open-weight models with RPM/TPM caps.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["Qwen/Qwen2.5-7B-Instruct", "deepseek-ai/DeepSeek-R1-Distill-Qwen-7B"]
  },
  {
    id: "chutes",
    name: "Chutes AI",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://llm.chutes.ai/v1",
    modelsEndpoint: "https://llm.chutes.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://chutes.ai/docs",
    keysUrl: "https://chutes.ai",
    officialRestrictions: "Serverless open-source model hosting with free/low-cost options.",
    freeTierSummary: "Serverless open-source endpoints.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["deepseek-ai/DeepSeek-R1", "Qwen/Qwen2.5-Coder-32B-Instruct"]
  },
  {
    id: "cloudflare-ai",
    name: "Cloudflare Workers AI",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.cloudflare.com/client/v4/accounts/ACCOUNT_ID/ai/v1",
    modelsEndpoint: "https://api.cloudflare.com/client/v4/accounts/ACCOUNT_ID/ai/models/search",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/",
    keysUrl: "https://dash.cloudflare.com",
    officialRestrictions: "Replace ACCOUNT_ID in Base URL with your Cloudflare account ID.",
    freeTierSummary: "10,000 free Neurons/day.",
    quotaExposure: "unexposed",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["@cf/meta/llama-3.3-70b-instruct-fp8-fast"]
  },
  {
    id: "pollinations",
    name: "Pollinations.ai",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://gen.pollinations.ai/v1",
    modelsEndpoint: "https://gen.pollinations.ai/v1/models",
    authMethods: ["keyless", "api_key"],
    capabilities: ["chat", "coding", "vision", "image"],
    supportsOAuth: false,
    docsUrl: "https://pollinations.ai",
    keysUrl: "https://enter.pollinations.ai",
    officialRestrictions: "Zero-friction OpenAI-compatible text/multimodal tier; optional key.",
    freeTierSummary: "Free no-auth OpenAI-compatible tier (optional key upgrade).",
    quotaExposure: "unexposed",
    accessClass: "FREE_NO_AUTH",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["openai", "mistral", "deepseek"]
  },
  {
    id: "llm7",
    name: "LLM7.io",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.llm7.io/v1",
    modelsEndpoint: "https://api.llm7.io/v1/models",
    authMethods: ["keyless", "api_key"],
    capabilities: ["chat", "coding"],
    supportsOAuth: false,
    docsUrl: "https://llm7.io",
    keysUrl: "https://llm7.io",
    officialRestrictions: "Anonymous rate-limited free OpenAI-compatible tier with optional token.",
    freeTierSummary: "Free rate-limited endpoint (optional token upgrade).",
    quotaExposure: "unexposed",
    accessClass: "FREE_NO_AUTH",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["default"]
  },
  {
    id: "modelscope",
    name: "ModelScope (Alibaba)",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api-inference.modelscope.cn/v1",
    modelsEndpoint: "https://api-inference.modelscope.cn/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://modelscope.cn/docs/model-service/API-Inference/intro",
    keysUrl: "https://modelscope.cn/my/myaccesstoken",
    officialRestrictions: "Permanent free daily API-Inference quota with ModelScope access token.",
    freeTierSummary: "Free daily quota for Qwen, DeepSeek & GLM open models.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["Qwen/Qwen2.5-Coder-32B-Instruct", "deepseek-ai/DeepSeek-R1"]
  },
  {
    id: "scaleway",
    name: "Scaleway Generative APIs",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.scaleway.ai/v1",
    modelsEndpoint: "https://api.scaleway.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://www.scaleway.com/en/docs/generative-apis/",
    officialRestrictions: "EU-hosted OpenAI-compatible API with free starter tokens.",
    freeTierSummary: "Free starter allowance + EU data residency.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["llama-3.3-70b-instruct", "qwen2.5-coder-32b-instruct"]
  },
  {
    id: "zhipu-glm",
    name: "Z.ai / Zhipu GLM",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://open.bigmodel.cn/api/paas/v4",
    modelsEndpoint: "https://open.bigmodel.cn/api/paas/v4/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://docs.bigmodel.cn",
    keysUrl: "https://open.bigmodel.cn",
    officialRestrictions: "Free GLM Flash models alongside commercial flagship GLM tiers.",
    freeTierSummary: "Free GLM Flash models available.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["glm-4-flash", "glm-4.5-flash"]
  },
  {
    id: "qwen-dashscope",
    name: "Qwen (DashScope)",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
    modelsEndpoint: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "vision", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://www.alibabacloud.com/help/en/model-studio/",
    keysUrl: "https://modelstudio.console.alibabacloud.com",
    officialRestrictions: "Free starter token quota across Qwen coding and multimodal models.",
    freeTierSummary: "Free starter quota on Qwen Model Studio.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["qwen-plus", "qwen-coder-plus", "qwen-vl-plus"]
  },
  {
    id: "moonshot",
    name: "Moonshot (Kimi)",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.moonshot.ai/v1",
    modelsEndpoint: "https://api.moonshot.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://platform.moonshot.ai/docs",
    keysUrl: "https://platform.moonshot.ai",
    officialRestrictions: "Long-context Kimi coding and reasoning API.",
    freeTierSummary: "Starter credits + pay-as-you-go API.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["moonshot-v1-8k", "kimi-k2-0711-preview"]
  },
  {
    id: "minimax",
    name: "MiniMax",
    category: "commercial",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.minimax.io/v1",
    modelsEndpoint: "https://api.minimax.io/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://platform.minimax.io/docs",
    keysUrl: "https://platform.minimax.io",
    officialRestrictions: "OpenAI-compatible MiniMax text and thinking API.",
    freeTierSummary: "Trial credits + commercial API.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["MiniMax-Text-01", "MiniMax-M1"]
  },
  {
    id: "perplexity",
    name: "Perplexity Sonar",
    category: "search_translation",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.perplexity.ai",
    modelsEndpoint: "https://api.perplexity.ai/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "web_search", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://docs.perplexity.ai",
    keysUrl: "https://www.perplexity.ai/settings/api",
    officialRestrictions: "Paid web-grounded search & answer API.",
    freeTierSummary: "Paid Sonar API.",
    quotaExposure: "rate_limit_headers",
    accessClass: "PAID_API",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["sonar", "sonar-pro"]
  },
  {
    id: "requesty",
    name: "Requesty Router",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://router.requesty.ai/v1",
    modelsEndpoint: "https://router.requesty.ai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://docs.requesty.ai",
    officialRestrictions: "Multi-provider LLM router with fallback policies.",
    freeTierSummary: "Free starter routing + multi-provider models.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["openai/gpt-4o-mini"]
  },
  {
    id: "glama",
    name: "Glama AI Gateway",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://glama.ai/api/gateway/openai/v1",
    modelsEndpoint: "https://glama.ai/api/gateway/openai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://glama.ai/docs",
    officialRestrictions: "OpenAI-compatible AI gateway with MCP support.",
    freeTierSummary: "Free tier + unified multi-provider gateway.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["gpt-4o-mini"]
  },
  {
    id: "fireworks",
    name: "Fireworks AI",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.fireworks.ai/inference/v1",
    modelsEndpoint: "https://api.fireworks.ai/inference/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "vision", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://docs.fireworks.ai",
    officialRestrictions: "Starter credits for fast serverless open-weight inference.",
    freeTierSummary: "Starter credits + low-latency serverless models.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["accounts/fireworks/models/llama-v3p3-70b-instruct"]
  },
  {
    id: "deepinfra",
    name: "DeepInfra",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.deepinfra.com/v1/openai",
    modelsEndpoint: "https://api.deepinfra.com/v1/openai/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://deepinfra.com/docs",
    officialRestrictions: "OpenAI-compatible open-weight inference hosting.",
    freeTierSummary: "Low-cost & trial credits for open models.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["meta-llama/Llama-3.3-70B-Instruct", "deepseek-ai/DeepSeek-R1"]
  },
  {
    id: "kilo-gateway",
    name: "Kilo Gateway",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.kilo.ai/api/gateway",
    modelsEndpoint: "https://api.kilo.ai/api/gateway/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning"],
    supportsOAuth: false,
    docsUrl: "https://kilocode.ai/docs",
    officialRestrictions: "Agentic coding model gateway.",
    freeTierSummary: "Free & commercial coding models.",
    quotaExposure: "unexposed",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["kilo/auto"]
  },
  {
    id: "unorouter",
    name: "UnoRouter",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.unorouter.com/v1",
    modelsEndpoint: "https://api.unorouter.com/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding"],
    supportsOAuth: false,
    docsUrl: "https://unorouter.com",
    officialRestrictions: "Unified OpenAI-compatible multi-provider router.",
    freeTierSummary: "Free & paid model routing.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["auto"]
  },
  {
    id: "novita",
    name: "Novita AI",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.novita.ai/openai/v1",
    modelsEndpoint: "https://api.novita.ai/openai/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning", "vision"],
    supportsOAuth: false,
    docsUrl: "https://novita.ai/docs",
    officialRestrictions: "Trial credits for open-source model endpoints.",
    freeTierSummary: "Trial credits + serverless LLM API.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["deepseek/deepseek-r1", "meta-llama/llama-3.3-70b-instruct"]
  },
  {
    id: "nebius",
    name: "Nebius Token Factory",
    category: "free_tier",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.tokenfactory.nebius.com/v1",
    modelsEndpoint: "https://api.tokenfactory.nebius.com/v1/models",
    authMethods: ["api_key"],
    capabilities: ["chat", "coding", "reasoning", "embeddings"],
    supportsOAuth: false,
    docsUrl: "https://docs.studio.nebius.com",
    officialRestrictions: "Free trial credits for open-weight models on Nebius AI Cloud.",
    freeTierSummary: "Trial credits + OpenAI-compatible inference.",
    quotaExposure: "rate_limit_headers",
    accessClass: "FREE_API_KEY",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["meta-llama/Llama-3.3-70B-Instruct"]
  },
  {
    id: "omniroute",
    name: "OmniRoute Proxy (Local)",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:20128/v1",
    modelsEndpoint: "http://127.0.0.1:20128/v1/models",
    authMethods: ["keyless", "api_key", "oauth_proxy"],
    capabilities: ["chat", "coding", "reasoning", "vision", "local"],
    supportsOAuth: true,
    docsUrl: "https://github.com/cheaper-inference/OmniRoute",
    officialRestrictions: "Self-hosted OmniRoute instance chained as an upstream pool.",
    freeTierSummary: "Local user-managed routing proxy.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["auto"]
  },
  {
    id: "freellmapi",
    name: "FreeLLMAPI Proxy (Local)",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:3001/v1",
    modelsEndpoint: "http://127.0.0.1:3001/v1/models",
    authMethods: ["keyless", "api_key"],
    capabilities: ["chat", "coding", "local"],
    supportsOAuth: false,
    docsUrl: "https://freellmapi.net",
    officialRestrictions: "Self-hosted FreeLLMAPI instance on loopback port 3001.",
    freeTierSummary: "Local free-tier aggregator proxy.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["auto"]
  },
  {
    id: "litellm",
    name: "LiteLLM Proxy (Local)",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:4000/v1",
    modelsEndpoint: "http://127.0.0.1:4000/v1/models",
    authMethods: ["keyless", "api_key"],
    capabilities: ["chat", "coding", "reasoning", "embeddings", "local"],
    supportsOAuth: false,
    docsUrl: "https://docs.litellm.ai",
    officialRestrictions: "Self-hosted LiteLLM proxy serving 100+ upstream providers.",
    freeTierSummary: "Local multi-provider proxy.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["gpt-4o-mini"]
  },
  {
    id: "openlapwing",
    name: "OpenLapwing Proxy (Local)",
    category: "coding_router",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:8399/v1",
    modelsEndpoint: "http://127.0.0.1:8399/v1/models",
    authMethods: ["keyless", "api_key"],
    capabilities: ["chat", "coding", "local"],
    supportsOAuth: false,
    docsUrl: "https://openlapwing.org",
    officialRestrictions: "Local free-tier aggregator from awesome-freellm-apis.",
    freeTierSummary: "Local free-tier proxy.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["auto"]
  },
  {
    id: "llamacpp",
    name: "llama.cpp Server (Local)",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:8080/v1",
    modelsEndpoint: "http://127.0.0.1:8080/v1/models",
    authMethods: ["keyless", "custom_gpu"],
    capabilities: ["chat", "coding", "embeddings", "local"],
    supportsOAuth: false,
    docsUrl: "https://github.com/ggml-org/llama.cpp",
    officialRestrictions: "Local C++ GGUF inference server.",
    freeTierSummary: "100% local CPU/GPU inference.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["local-gguf"]
  },
  {
    id: "localai",
    name: "LocalAI (Local Server)",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:8081/v1",
    modelsEndpoint: "http://127.0.0.1:8081/v1/models",
    authMethods: ["keyless", "custom_gpu"],
    capabilities: ["chat", "coding", "embeddings", "image", "tts", "stt", "local"],
    supportsOAuth: false,
    docsUrl: "https://localai.io/docs/",
    officialRestrictions: "Self-hosted drop-in OpenAI replacement.",
    freeTierSummary: "100% local self-hosted inference.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["localai-default"]
  },
  {
    id: "jan-local",
    name: "Jan.ai (Local Desktop)",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:1337/v1",
    modelsEndpoint: "http://127.0.0.1:1337/v1/models",
    authMethods: ["keyless", "custom_gpu"],
    capabilities: ["chat", "coding", "local"],
    supportsOAuth: false,
    docsUrl: "https://jan.ai/docs",
    officialRestrictions: "Local offline-first desktop server.",
    freeTierSummary: "100% local inference.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["jan-local"]
  },
  {
    id: "koboldcpp",
    name: "KoboldCpp (Local)",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:5001/v1",
    modelsEndpoint: "http://127.0.0.1:5001/v1/models",
    authMethods: ["keyless", "custom_gpu"],
    capabilities: ["chat", "coding", "local"],
    supportsOAuth: false,
    docsUrl: "https://github.com/LostRuins/koboldcpp",
    officialRestrictions: "Single-binary local GGUF inference server.",
    freeTierSummary: "100% local inference.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["kobold-model"]
  },
  {
    id: "tabbyapi",
    name: "TabbyAPI (Local GPU)",
    category: "local_gpu",
    adapterType: "openai_compatible",
    defaultBaseUrl: "http://127.0.0.1:5000/v1",
    modelsEndpoint: "http://127.0.0.1:5000/v1/models",
    authMethods: ["keyless", "custom_gpu", "api_key"],
    capabilities: ["chat", "coding", "local"],
    supportsOAuth: false,
    docsUrl: "https://github.com/theroyallab/tabbyAPI",
    officialRestrictions: "EXL2/ExLlamaV2 local GPU server.",
    freeTierSummary: "100% local GPU inference.",
    quotaExposure: "unexposed",
    accessClass: "LOCAL",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["exl2-model"]
  },
  {
    id: "custom",
    name: "Custom OpenAI-Compatible Plugin",
    category: "custom_plugin",
    adapterType: "openai_compatible",
    defaultBaseUrl: "https://api.openai.com/v1",
    authMethods: ["api_key", "custom_gpu", "keyless"],
    capabilities: ["chat", "coding", "embeddings"],
    supportsOAuth: false,
    docsUrl: "",
    officialRestrictions: "Any standard /v1/chat/completions compatible endpoint.",
    freeTierSummary: "Depends on endpoint operator.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: true,
    isEnabled: true,
    sampleModels: ["custom-model"]
  }
];

function ensureRegistryDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
  try {
    fs.chmodSync(DATA_DIR, 0o700);
  } catch {}
}

function migrateLegacyRegistryIfNeeded() {
  const legacyPath = path.join(LEGACY_TMP_DIR, "alo_provider_registry.json");
  if (!fs.existsSync(REGISTRY_PLUGINS_PATH) && fs.existsSync(legacyPath)) {
    try {
      ensureRegistryDir();
      fs.copyFileSync(legacyPath, REGISTRY_PLUGINS_PATH);
      fs.chmodSync(REGISTRY_PLUGINS_PATH, 0o600);
      fs.copyFileSync(legacyPath, REGISTRY_BAK_PATH);
      fs.chmodSync(REGISTRY_BAK_PATH, 0o600);
    } catch (err) {
      console.warn("[providerRegistry] Non-destructive legacy migration warning:", err);
    }
  }
}

function parseOverrideFile(filePath: string): RegistryOverrideFile | null {
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    return {
      disabledIds: Array.isArray(parsed.disabledIds) ? parsed.disabledIds : [],
      customProviders: Array.isArray(parsed.customProviders) ? parsed.customProviders : [],
      providerPatches:
        parsed.providerPatches && typeof parsed.providerPatches === "object"
          ? parsed.providerPatches
          : {}
    };
  } catch {
    return null;
  }
}

let cachedOverrides: RegistryOverrideFile | null = null;

function loadOverrides(): RegistryOverrideFile {
  if (cachedOverrides) return cachedOverrides;
  ensureRegistryDir();
  migrateLegacyRegistryIfNeeded();

  const primary = parseOverrideFile(REGISTRY_PLUGINS_PATH);
  if (primary) {
    cachedOverrides = primary;
    return primary;
  }
  const backup = parseOverrideFile(REGISTRY_BAK_PATH);
  if (backup) {
    console.warn("[providerRegistry] Primary registry unreadable; recovered from .bak snapshot.");
    cachedOverrides = backup;
    saveOverrides(backup);
    return backup;
  }
  const empty: RegistryOverrideFile = { disabledIds: [], customProviders: [], providerPatches: {} };
  cachedOverrides = empty;
  return empty;
}

function atomicWriteJson(targetPath: string, data: unknown) {
  ensureRegistryDir();
  const tmpFile = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  const payload = JSON.stringify(data, null, 2);
  const fd = fs.openSync(tmpFile, "w", 0o600);
  try {
    fs.writeFileSync(fd, payload, "utf-8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (fs.existsSync(targetPath)) {
    try {
      fs.copyFileSync(targetPath, `${targetPath}.bak`);
      fs.chmodSync(`${targetPath}.bak`, 0o600);
    } catch {}
  }
  fs.renameSync(tmpFile, targetPath);
}

function saveOverrides(data: RegistryOverrideFile) {
  cachedOverrides = data;
  atomicWriteJson(REGISTRY_PLUGINS_PATH, data);
}

export function getProviderRegistry(): ProviderRegistryEntry[] {
  const overrides = loadOverrides();
  const disabledSet = new Set(overrides.disabledIds);
  const patches = overrides.providerPatches || {};

  const builtins = BUILTIN_PROVIDER_REGISTRY.map((p) => {
    const patch = patches[p.id] || {};
    return {
      ...p,
      ...patch,
      id: p.id,
      isBuiltIn: true,
      isEnabled: !disabledSet.has(p.id)
    };
  });
  const custom = overrides.customProviders.map((p) => {
    const patch = patches[p.id] || {};
    return {
      ...p,
      ...patch,
      id: p.id,
      isBuiltIn: false,
      isEnabled: !disabledSet.has(p.id)
    };
  });
  return [...builtins, ...custom];
}

export function findProviderSpec(providerId: string): ProviderRegistryEntry | undefined {
  const clean = providerId.trim().toLowerCase();
  return getProviderRegistry().find((p) => p.id.toLowerCase() === clean);
}

export function registerCustomProviderPlugin(entry: {
  id: string;
  name: string;
  defaultBaseUrl: string;
  modelsEndpoint?: string;
  capabilities?: ProviderRegistryEntry["capabilities"];
  adapterType?: ProviderRegistryEntry["adapterType"];
  officialRestrictions?: string;
  freeTierSummary?: string;
  sampleModels?: string[];
}): ProviderRegistryEntry {
  const cleanId = entry.id.trim().toLowerCase().replace(/[^a-z0-9._-]/g, "-");
  const overrides = loadOverrides();
  const baseUrlClean = entry.defaultBaseUrl.trim().replace(/\/+$/, "");
  const plugin: ProviderRegistryEntry = {
    id: cleanId,
    name: entry.name.trim() || cleanId.toUpperCase(),
    category: "custom_plugin",
    adapterType: entry.adapterType || "openai_compatible",
    defaultBaseUrl: baseUrlClean,
    modelsEndpoint:
      entry.modelsEndpoint?.trim() ||
      (baseUrlClean.endsWith("/v1") || baseUrlClean.endsWith("/openai")
        ? `${baseUrlClean}/models`
        : `${baseUrlClean}/v1/models`),
    authMethods: ["api_key", "custom_gpu", "keyless"],
    capabilities: entry.capabilities?.length ? entry.capabilities : ["chat", "coding", "embeddings"],
    supportsOAuth: false,
    officialRestrictions:
      entry.officialRestrictions?.trim() || "Custom OpenAI-compatible plugin adapter registered by admin.",
    freeTierSummary: entry.freeTierSummary?.trim() || "Operator-defined quota/pricing.",
    quotaExposure: "rate_limit_headers",
    isBuiltIn: false,
    isEnabled: true,
    sampleModels: entry.sampleModels?.length ? entry.sampleModels : []
  };

  const idx = overrides.customProviders.findIndex((p) => p.id === cleanId);
  if (idx >= 0) {
    overrides.customProviders[idx] = plugin;
  } else {
    overrides.customProviders.push(plugin);
  }
  overrides.disabledIds = overrides.disabledIds.filter((id) => id !== cleanId);
  saveOverrides(overrides);
  return plugin;
}

export function updateProviderEntry(
  providerId: string,
  patch: Partial<
    Pick<
      ProviderRegistryEntry,
      | "name"
      | "defaultBaseUrl"
      | "modelsEndpoint"
      | "capabilities"
      | "officialRestrictions"
      | "freeTierSummary"
      | "sampleModels"
    >
  >
): ProviderRegistryEntry | null {
  const clean = providerId.trim().toLowerCase();
  const current = findProviderSpec(clean);
  if (!current) return null;

  const overrides = loadOverrides();
  const sanitizedPatch: Partial<ProviderRegistryEntry> = {};
  if (typeof patch.name === "string" && patch.name.trim()) {
    sanitizedPatch.name = patch.name.trim();
  }
  if (typeof patch.defaultBaseUrl === "string" && patch.defaultBaseUrl.trim()) {
    sanitizedPatch.defaultBaseUrl = patch.defaultBaseUrl.trim().replace(/\/+$/, "");
  }
  if (typeof patch.modelsEndpoint === "string" && patch.modelsEndpoint.trim()) {
    sanitizedPatch.modelsEndpoint = patch.modelsEndpoint.trim();
  }
  if (Array.isArray(patch.capabilities) && patch.capabilities.length > 0) {
    sanitizedPatch.capabilities = patch.capabilities;
  }
  if (typeof patch.officialRestrictions === "string") {
    sanitizedPatch.officialRestrictions = patch.officialRestrictions.trim();
  }
  if (typeof patch.freeTierSummary === "string") {
    sanitizedPatch.freeTierSummary = patch.freeTierSummary.trim();
  }
  if (Array.isArray(patch.sampleModels)) {
    sanitizedPatch.sampleModels = Array.from(
      new Set(patch.sampleModels.map((m) => String(m).trim()).filter(Boolean))
    );
  }

  const customIdx = overrides.customProviders.findIndex((p) => p.id.toLowerCase() === clean);
  if (customIdx >= 0) {
    overrides.customProviders[customIdx] = {
      ...overrides.customProviders[customIdx],
      ...sanitizedPatch
    };
  } else {
    overrides.providerPatches = overrides.providerPatches || {};
    overrides.providerPatches[current.id] = {
      ...(overrides.providerPatches[current.id] || {}),
      ...sanitizedPatch
    };
  }

  saveOverrides(overrides);
  return findProviderSpec(clean) || null;
}

export function upsertProviderModel(
  providerId: string,
  modelId: string,
  previousModelId?: string
): ProviderRegistryEntry | null {
  const cleanModel = modelId.trim();
  if (!cleanModel) return null;
  const spec = findProviderSpec(providerId);
  if (!spec) return null;

  let nextModels = [...(spec.sampleModels || [])];
  if (previousModelId && previousModelId.trim()) {
    const idx = nextModels.findIndex((m) => m === previousModelId.trim());
    if (idx >= 0) {
      nextModels[idx] = cleanModel;
    } else {
      nextModels.unshift(cleanModel);
    }
  } else if (!nextModels.includes(cleanModel)) {
    nextModels.unshift(cleanModel);
  }

  return updateProviderEntry(spec.id, { sampleModels: nextModels });
}

export function removeProviderModel(providerId: string, modelId: string): ProviderRegistryEntry | null {
  const spec = findProviderSpec(providerId);
  if (!spec) return null;
  const nextModels = (spec.sampleModels || []).filter((m) => m !== modelId);
  return updateProviderEntry(spec.id, { sampleModels: nextModels });
}

export function setProviderEnabled(providerId: string, enabled: boolean): boolean {
  const clean = providerId.trim().toLowerCase();
  const exists = getProviderRegistry().some((p) => p.id.toLowerCase() === clean);
  if (!exists) return false;
  const overrides = loadOverrides();
  if (enabled) {
    overrides.disabledIds = overrides.disabledIds.filter((id) => id !== clean);
  } else if (!overrides.disabledIds.includes(clean)) {
    overrides.disabledIds.push(clean);
  }
  saveOverrides(overrides);
  return true;
}

export function deleteCustomProviderPlugin(providerId: string): boolean {
  const clean = providerId.trim().toLowerCase();
  const overrides = loadOverrides();
  const before = overrides.customProviders.length;
  overrides.customProviders = overrides.customProviders.filter((p) => p.id !== clean);
  if (overrides.customProviders.length === before) return false;
  overrides.disabledIds = overrides.disabledIds.filter((id) => id !== clean);
  if (overrides.providerPatches) delete overrides.providerPatches[clean];
  saveOverrides(overrides);
  return true;
}

