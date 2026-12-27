/**
 * Central outbound/code-execution security policy (single source of truth).
 *
 * Before this module, each gateway surface carried its own copy of the
 * "which providers may talk to private addresses" decision — and the engine
 * used a permissive default (`allowPrivate: true` for everyone) while the
 * router used a strict opt-in list. Both now resolve through here.
 *
 * Policy summary:
 * - Public/cloud providers: private/loopback destinations are refused.
 * - Explicit local-AI providers and built-in local sidecars whose default
 *   upstream is itself loopback/private: private destinations allowed only
 *   under that provider id (metadata/link-local stay blocked by ssrf.ts).
 * - Operators can also force the local-AI opt-in globally with
 *   ALO_ALLOW_PRIVATE_UPSTREAM=true for the console chat paths (server.ts).
 */

export const LOCAL_AI_PROVIDERS = new Set(["ollama", "lmstudio", "vllm", "custom"]);

/**
 * Built-in local sidecar/relay integrations whose stock configuration talks
 * to loopback services on the same host (see DEFAULT_PROVIDER_URLS in
 * gatewayEngine). They keep working with their loopback defaults, but only
 * under their own provider id.
 */
export const LOCAL_SIDECAR_PROVIDERS = new Set([
  "omniroute",
  "9router",
  "9routerx",
  "vansrouter",
  "freellmapi",
  "free-llm",
  "free-llm-gateway",
  "freelane",
  "cliproxyapi",
  "aiclient2api",
  "magpie",
  "litellm",
  "gomodel",
  "routellm",
  "clawrouter",
  "orcarouter",
  "bifrost"
]);

export function isLocalAiProvider(providerId: string): boolean {
  return LOCAL_AI_PROVIDERS.has(providerId);
}

export function isLocalSidecarProvider(providerId: string): boolean {
  return LOCAL_SIDECAR_PROVIDERS.has(providerId);
}

export interface ProviderOutboundPolicyInput {
  /** An operator explicitly configured a baseUrl for this account. */
  explicitBaseUrl?: string;
  /** The provider's built-in default base URL resolves to private space. */
  builtinDefaultIsPrivate?: boolean;
}

/**
 * Decide whether `allowPrivate` is in force for a provider dispatch.
 * An explicit baseUrl for a non-local provider never inherits the private
 * allowance from the provider's built-in default.
 */
export function providerAllowsPrivate(providerId: string, input: ProviderOutboundPolicyInput = {}): boolean {
  if (isLocalAiProvider(providerId)) return true;
  if (input.explicitBaseUrl && input.explicitBaseUrl.trim()) return false;
  if (isLocalSidecarProvider(providerId)) return true;
  return input.builtinDefaultIsPrivate === true;
}

/** Shared outbound HTTP limits (also documented in OUTBOUND_HTTP_POLICY.md). */
export const OUTBOUND_LIMITS = {
  defaultTimeoutMs: 30_000,
  defaultMaxRedirects: 5,
  defaultMaxBytes: 32 * 1024 * 1024,
  gatewayTimeoutMs: 45_000,
  gatewayMaxBytes: 32 * 1024 * 1024,
  probeTimeoutMs: 12_000,
  proxyProbeTimeoutMs: 4_000
} as const;
