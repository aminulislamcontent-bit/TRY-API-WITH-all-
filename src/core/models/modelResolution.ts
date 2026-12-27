/**
 * Single authoritative model-name resolution for provider calls.
 *
 * The previous implementation mapped friendly names onto canary IDs that do not
 * exist upstream (gemini-4-hydrogen / gemini-3.1-flash-lite / gemini-4-neon), so
 * every Google call 404'd for real users. Resolution for provider "google" now
 * follows, in order:
 *   1. known exact model id (KNOWN_GEMINI_IDS),
 *   2. explicit configured alias whose target is a known id,
 *   3. exact match against provider-discovered models (live /models data —
 *      this is how legitimate current ids outside the known set pass),
 *   4. safe fuzzy match against discovered models (unique best edit distance
 *      within a small threshold, or a unique prefix completion),
 *   5. first discovered "flash" model, else first discovered model,
 *   6. the documented safe default (REASONING_SAFE_GEMINI_DEFAULT).
 * Arbitrary `gemini-*` strings are never forwarded unverified: an unknown id
 * with no discovery data resolves to the safe default instead of 404ing
 * upstream as if it were a real model.
 *
 * Non-Google providers keep the historical behaviour (explicit alias table,
 * otherwise verbatim) — their catalogues are provider-managed and this
 * module only ever fabricated ids on the Google path.
 */

/** Real, currently published Gemini model ids accepted as-is. */
const KNOWN_GEMINI_IDS = new Set([
  "gemini-2.5-flash",
  "gemini-2.5-pro",
  "gemini-2.5-flash-lite",
  "gemini-2.0-flash",
  "gemini-2.0-flash-lite",
  "gemini-1.5-flash",
  "gemini-1.5-pro"
]);

/** Friendly alias -> real id, only where the id is a stable published model. */
const ALIASES: Record<string, string> = {
  "gemini-flash": "gemini-2.0-flash",
  "gemini-pro": "gemini-1.5-pro",
  "gpt-4o": "gpt-4o",
  "llama-3.1-70b": "llama-3.1-70b-versatile",
  "mistral-large": "mistral-large-latest"
};

export interface ResolveModelOptions {
  /** Models actually returned by the provider's /models endpoint, if known. */
  discovered?: string[];
}

function stripModelPrefix(id: string): string {
  return String(id || "").trim().replace(/^models\//, "");
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  let curr = new Array<number>(n + 1).fill(0);
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    [prev, curr] = [curr, prev];
  }
  return prev[n];
}

/**
 * Conservative fuzzy match: a unique prefix completion, or a unique closest
 * candidate within a small edit-distance threshold. Returns null when the
 * match is ambiguous or too far — callers then fall back to discovery
 * preference / the safe default rather than guessing silently.
 */
function fuzzyMatchDiscovered(requested: string, candidates: string[]): string | null {
  if (!requested || candidates.length === 0) return null;

  const prefixMatches = candidates.filter((c) => c.toLowerCase().startsWith(`${requested.toLowerCase()}-`));
  if (prefixMatches.length === 1) return prefixMatches[0];

  const lower = requested.toLowerCase();
  const threshold = lower.length >= 12 ? 2 : lower.length >= 7 ? 1 : 0;
  if (threshold === 0) return null;

  let best: string | null = null;
  let bestDistance = Infinity;
  let tied = false;
  for (const candidate of candidates) {
    const d = levenshtein(lower, candidate.toLowerCase());
    if (d < bestDistance) {
      bestDistance = d;
      best = candidate;
      tied = false;
    } else if (d === bestDistance) {
      tied = true;
    }
  }
  return best && !tied && bestDistance <= threshold ? best : null;
}

/**
 * Returns the model id to send upstream. Never fabricates an id: on the
 * Google path an unconfirmable request resolves through aliases/discovery
 * to the safe default. See the resolution order at the top of this file.
 */
export function resolveOfficialModelId(
  requestedId: string,
  providerId: string,
  options: ResolveModelOptions = {}
): string {
  const requested = (requestedId || "").trim();
  const discovered = (options.discovered || []).map(stripModelPrefix).filter(Boolean);

  if (providerId === "google") {
    // 1. Known exact id.
    if (KNOWN_GEMINI_IDS.has(requested)) return requested;

    // 2. Explicit alias to a known id (covers bare "gemini-flash"/"gemini-pro").
    const alias = ALIASES[requested];
    if (alias && KNOWN_GEMINI_IDS.has(alias)) return alias;

    // 3. Exact match against live discovered models (case-insensitive,
    //    canonical discovered spelling wins).
    const exact = discovered.find((m) => m.toLowerCase() === requested.toLowerCase());
    if (exact) return exact;

    // 4. Safe fuzzy match against discovered models (typos, partial ids).
    const fuzzy = fuzzyMatchDiscovered(requested, discovered);
    if (fuzzy) return fuzzy;

    // 5. Discovery preference, then documented safe default. Unknown
    //    gemini-* ids land here — never forwarded blindly.
    const fromDiscovery = discovered.find((m) => m.includes("flash")) || discovered[0];
    return fromDiscovery || REASONING_SAFE_GEMINI_DEFAULT;
  }

  if (ALIASES[requested]) return ALIASES[requested];
  return requested;
}

/**
 * Last-resort Gemini default. This is a real, generally available model id, and
 * it is only used when neither the request nor discovery produced anything.
 */
export const REASONING_SAFE_GEMINI_DEFAULT = "gemini-2.0-flash";
