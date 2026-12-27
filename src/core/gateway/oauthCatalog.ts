export interface OAuthCatalogEntry {
  id: string;
  name: string;
  providerType: string;
  category: string;
  authMethods: Array<"api_key" | "oauth" | "cli_import" | "local">;
  freeTierSummary: string;
  officialDocsUrl: string;
  registrationUrl: string;
  oauthConfigured: boolean;
  deviceFlowSupported: boolean;
  defaultBaseUrl: string;
  complianceNote: string;
}

/**
 * Returns the provider auth catalog from alo_api_free with live env-presence
 * flags. Never exposes secret values — booleans only.
 */
export function getOAuthProviderCatalog(): OAuthCatalogEntry[] {
  const hasGithub = Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET);
  const hasGoogle = Boolean(process.env.GOOGLE_OAUTH_CLIENT_ID && process.env.GOOGLE_OAUTH_CLIENT_SECRET);
  const hasOpenRouter = Boolean(process.env.OPENROUTER_API_KEY);
  const hasGemini = Boolean(process.env.GEMINI_API_KEY);

  return [
    {
      id: "cat_gemini",
      name: "Google Gemini API",
      providerType: "gemini",
      category: "Multimodal & Reasoning",
      authMethods: ["api_key", "oauth", "cli_import"],
      freeTierSummary: "Model- and project-dependent free quota via Google AI Studio API keys.",
      officialDocsUrl: "https://ai.google.dev/gemini-api/docs",
      registrationUrl: "https://aistudio.google.com/apikey",
      oauthConfigured: hasGoogle || hasGemini,
      deviceFlowSupported: false,
      defaultBaseUrl: "https://generativelanguage.googleapis.com",
      complianceNote: "Official API key or authorized Google OAuth login only."
    },
    {
      id: "cat_openrouter",
      name: "OpenRouter",
      providerType: "openrouter",
      category: "Multi-Model Aggregator",
      authMethods: ["api_key", "oauth"],
      freeTierSummary: "Selected models publish $0/token pricing with upstream rate limits.",
      officialDocsUrl: "https://openrouter.ai/docs",
      registrationUrl: "https://openrouter.ai/keys",
      oauthConfigured: hasOpenRouter,
      deviceFlowSupported: false,
      defaultBaseUrl: "https://openrouter.ai/api/v1",
      complianceNote: "Supports official OpenRouter OAuth PKCE connect flow inside the gateway."
    },
    {
      id: "cat_github_models",
      name: "GitHub Models",
      providerType: "github-models",
      category: "Developer Models",
      authMethods: ["api_key", "oauth"],
      freeTierSummary: "Rate-limited developer tier for prototyping via GitHub PAT or OAuth app.",
      officialDocsUrl: "https://docs.github.com/en/github-models",
      registrationUrl: "https://github.com/settings/tokens",
      oauthConfigured: hasGithub,
      deviceFlowSupported: true,
      defaultBaseUrl: "https://models.inference.ai.azure.com",
      complianceNote: "Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET on the server for OAuth app setup."
    },
    {
      id: "cat_groq",
      name: "Groq",
      providerType: "groq",
      category: "Ultra-Fast Inference",
      authMethods: ["api_key"],
      freeTierSummary: "Generous free-tier RPM/TPM limits for Llama, Mixtral, and Whisper models.",
      officialDocsUrl: "https://console.groq.com/docs",
      registrationUrl: "https://console.groq.com/keys",
      oauthConfigured: Boolean(process.env.GROQ_API_KEY),
      deviceFlowSupported: false,
      defaultBaseUrl: "https://api.groq.com/openai/v1",
      complianceNote: "Store key in server-side encrypted vault or GROQ_API_KEY env var."
    },
    {
      id: "cat_cerebras",
      name: "Cerebras",
      providerType: "cerebras",
      category: "Ultra-Fast Inference",
      authMethods: ["api_key"],
      freeTierSummary: "High-throughput free developer quota.",
      officialDocsUrl: "https://inference-docs.cerebras.ai",
      registrationUrl: "https://cloud.cerebras.ai",
      oauthConfigured: Boolean(process.env.CEREBRAS_API_KEY),
      deviceFlowSupported: false,
      defaultBaseUrl: "https://api.cerebras.ai/v1",
      complianceNote: "Official API key only."
    },
    {
      id: "cat_cloudflare_ai",
      name: "Cloudflare Workers AI",
      providerType: "cloudflare-ai",
      category: "Edge Inference",
      authMethods: ["api_key"],
      freeTierSummary: "Daily free neuron allowance on Workers AI REST endpoints.",
      officialDocsUrl: "https://developers.cloudflare.com/workers-ai/",
      registrationUrl: "https://dash.cloudflare.com",
      oauthConfigured: false,
      deviceFlowSupported: false,
      defaultBaseUrl: "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1",
      complianceNote: "Uses official Cloudflare API token scoped to Workers AI."
    },
    {
      id: "cat_ollama",
      name: "Ollama (Local)",
      providerType: "ollama",
      category: "Self-Hosted Local AI",
      authMethods: ["local"],
      freeTierSummary: "Unlimited local inference on your own hardware.",
      officialDocsUrl: "https://docs.ollama.com",
      registrationUrl: "https://ollama.com/download",
      oauthConfigured: true,
      deviceFlowSupported: false,
      defaultBaseUrl: "http://127.0.0.1:11434/v1",
      complianceNote: "Explicitly allowlisted local-AI destination."
    }
  ];
}
