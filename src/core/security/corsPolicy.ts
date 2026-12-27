/**
 * CORS policy for the public /v1 surface (P1 hardening).
 *
 * The previous behaviour defaulted `CORS_ALLOWED_ORIGINS` to `"*"`, i.e. any
 * website could call the (key-bearing) public API cross-origin. Policy now:
 *
 * - Production: only an explicit, validated origin allowlist is honoured.
 *   A wildcard entry is rejected (with a startup warning) and malformed
 *   entries are dropped. If no valid production origins remain, CORS is
 *   disabled entirely (no Access-Control-* headers) — server-to-server SDK
 *   clients are unaffected because CORS only gates browsers. Startup does
 *   not fail: this is the documented safe-startup policy.
 * - Development: an explicitly configured allowlist (including "*" for
 *   local tooling) is honoured; with nothing configured, the usual local
 *   dev origins (Vite/server ports on localhost) are allowed.
 *
 * Arbitrary request origins are never reflected: the response
 * Access-Control-Allow-Origin is either the validated allowlisted origin
 * itself or "*" (development wildcard only). No credentials mode is enabled.
 */

export interface CorsPolicy {
  origins: string[];
  wildcard: boolean;
  warnings: string[];
}

const DEV_DEFAULT_ORIGINS = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:3000",
  "http://127.0.0.1:3000"
];

function validateOriginEntry(entry: string): string | null {
  try {
    const u = new URL(entry);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const normalized = entry.replace(/\/+$/, "");
    return u.origin === normalized ? u.origin : null;
  } catch {
    return null;
  }
}

export function parseCorsPolicy(rawEnv: string | undefined, nodeEnv: string | undefined): CorsPolicy {
  const production = nodeEnv === "production";
  const warnings: string[] = [];
  const entries = String(rawEnv || "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);

  let wildcardConfigured = false;
  const valid: string[] = [];
  for (const entry of entries) {
    if (entry === "*") {
      wildcardConfigured = true;
      continue;
    }
    const origin = validateOriginEntry(entry);
    if (!origin) {
      warnings.push(`ignoring malformed CORS origin "${entry}"`);
      continue;
    }
    if (!valid.includes(origin)) valid.push(origin);
  }

  if (production) {
    if (wildcardConfigured) {
      warnings.push('CORS_ALLOWED_ORIGINS contains "*" which is rejected in production; wildcard CORS is disabled');
    }
    if (valid.length === 0) {
      warnings.push("no valid CORS_ALLOWED_ORIGINS configured; cross-origin browser access to /v1 is disabled (non-browser clients unaffected)");
    }
    return { origins: valid, wildcard: false, warnings };
  }

  if (wildcardConfigured) return { origins: ["*"], wildcard: true, warnings };
  if (valid.length > 0) return { origins: valid, wildcard: false, warnings };
  return { origins: [...DEV_DEFAULT_ORIGINS], wildcard: false, warnings };
}

export function isOriginAllowed(policy: CorsPolicy, origin: string | undefined): boolean {
  if (!origin) return false;
  if (policy.wildcard) return true;
  return policy.origins.includes(origin);
}

export function corsAllowOriginValue(policy: CorsPolicy, origin: string): string {
  return policy.wildcard ? "*" : origin;
}
