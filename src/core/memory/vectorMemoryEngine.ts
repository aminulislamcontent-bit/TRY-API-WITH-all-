import crypto from "crypto";
import fs from "fs";
import path from "path";

export interface VectorMemoryConfig {
  /** Embedding dimension for CPU-first signed feature hashing. */
  dimension: number;
  /** Minimum cosine similarity [0,1] to consider a candidate fact a duplicate of an existing fact. */
  dedupSimilarityThreshold: number;
  /** Minimum novelty score (1 - maxSimilarity) required to trigger deep LLM extraction. */
  extractionNoveltyThreshold: number;
  /** Minimum cosine similarity [0,1] for injecting a memory fact into chat context. */
  retrievalMinScore: number;
  /** Maximum number of relevant facts injected into a single chat turn. */
  retrievalTopK: number;
  /** Maximum cached conversation/fact embeddings held in memory (LRU). */
  cacheMaxEntries: number;
  /** TTL for cached embeddings in milliseconds. */
  cacheTtlMs: number;
  /** Always false: vector engine runs purely on CPU with zero GPU requirement. */
  requireGpu: boolean;
}

export interface VectorMemoryFact {
  text: string;
  timestamp?: string;
  category?: string;
}

export interface RankedMemoryResult {
  text: string;
  timestamp?: string;
  category?: string;
  score: number;
  source: "cache" | "computed";
}

interface CachedVectorEntry {
  hash: string;
  vector: Float32Array;
  createdAt: number;
  lastAccessAt: number;
  hits: number;
  byteSize: number;
  source: "cpu_hash" | "external";
}

interface PersistedCachePayload {
  version: number;
  dimension: number;
  config: Partial<VectorMemoryConfig>;
  entries: Array<{
    hash: string;
    vector: number[];
    createdAt: number;
    source: "cpu_hash" | "external";
  }>;
}

const DEFAULT_CONFIG: VectorMemoryConfig = {
  dimension: 128,
  dedupSimilarityThreshold: 0.78,
  extractionNoveltyThreshold: 0.32,
  retrievalMinScore: 0.2,
  retrievalTopK: 6,
  cacheMaxEntries: 512,
  cacheTtlMs: 30 * 60 * 1000, // 30 minutes
  requireGpu: false
};

const CACHE_FILE = path.join(process.cwd(), "tmp", "vector_embeddings_cache.json");

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
  "have", "has", "had", "not", "but", "you", "your", "our", "user", "assistant",
  "into", "about", "what", "when", "where", "which", "who", "how", "why", "can",
  "will", "would", "could", "should", "been", "being", "also", "just", "very",
  "more", "some", "than", "then", "them", "they", "their", "there", "here"
]);

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, value));
}

function normalizeText(text: string): string {
  return String(text || "")
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s._:/-]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function hashText(normalized: string, dimension: number): string {
  return crypto
    .createHash("sha256")
    .update(`v1:${dimension}:${normalized}`)
    .digest("hex")
    .slice(0, 24);
}

/** Fast deterministic FNV-1a 32-bit hash for signed feature projection. */
function fnv1a32(str: string, seed = 0x811c9dc5): number {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/**
 * Pure CPU, zero-GPU dense embedding generator using signed feature hashing over
 * word unigrams, word bigrams, and character 3-4 grams (multilingual & code-safe).
 * Output is L2-normalized so cosine similarity is a single O(d) dot product.
 */
function computeCpuEmbedding(normalized: string, dimension: number): Float32Array {
  const vec = new Float32Array(dimension);
  if (!normalized) return vec;

  const tokens = normalized
    .split(" ")
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));

  const effectiveTokens = tokens.length > 0 ? tokens : normalized.split(" ").filter(Boolean);

  const addFeature = (feature: string, weight: number) => {
    const h1 = fnv1a32(feature, 0x811c9dc5);
    const h2 = fnv1a32(feature, 0x9e3779b1);
    const idx = h1 % dimension;
    const sign = (h2 & 1) === 0 ? 1 : -1;
    vec[idx] += sign * weight;
  };

  for (let i = 0; i < effectiveTokens.length; i++) {
    const tok = effectiveTokens[i];
    // Word unigram (highest semantic weight)
    addFeature(`w:${tok}`, 1.8);
    // Word bigram (captures phrase intent like "dark mode", "next js", "api key")
    if (i + 1 < effectiveTokens.length) {
      addFeature(`b:${tok}_${effectiveTokens[i + 1]}`, 1.4);
    }
    // Character n-grams (handles morphology, typos, Turkish/Bengali suffixes, and identifiers)
    if (tok.length >= 4) {
      const padded = `^${tok}$`;
      const maxStart = Math.min(padded.length - 3, 24);
      for (let j = 0; j <= maxStart; j++) {
        addFeature(`c3:${padded.slice(j, j + 3)}`, 0.45);
        if (j + 4 <= padded.length) {
          addFeature(`c4:${padded.slice(j, j + 4)}`, 0.35);
        }
      }
    }
  }

  let normSq = 0;
  for (let i = 0; i < dimension; i++) {
    normSq += vec[i] * vec[i];
  }
  const norm = Math.sqrt(normSq);
  if (norm > 0) {
    const inv = 1 / norm;
    for (let i = 0; i < dimension; i++) {
      vec[i] *= inv;
    }
  }
  return vec;
}

/** Fast dot product for L2-normalized Float32Array vectors. */
export function dotProduct(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  let sum = 0;
  for (let i = 0; i < len; i++) {
    sum += a[i] * b[i];
  }
  return sum;
}

export class VectorMemoryEngine {
  private config: VectorMemoryConfig = { ...DEFAULT_CONFIG };
  private cache = new Map<string, CachedVectorEntry>();
  private persistTimer: ReturnType<typeof setTimeout> | null = null;
  private stats = {
    cacheHits: 0,
    cacheMisses: 0,
    evictions: 0,
    retrievals: 0,
    totalRetrievalMs: 0,
    lastRetrievalMs: 0,
    dedupSkipped: 0,
    extractionSkippedLowNovelty: 0,
    extractionTriggered: 0,
    lastNoveltyScore: 1,
    lastSimilarityScore: 0
  };

  constructor() {
    this.loadPersistedCache();
  }

  private loadPersistedCache(): void {
    try {
      if (!fs.existsSync(CACHE_FILE)) return;
      const raw = JSON.parse(fs.readFileSync(CACHE_FILE, "utf8")) as PersistedCachePayload;
      if (!raw || raw.version !== 1 || raw.dimension !== this.config.dimension) return;

      if (raw.config) {
        this.applyConfigPartial(raw.config, false);
      }

      const now = Date.now();
      const entries = Array.isArray(raw.entries) ? raw.entries.slice(-this.config.cacheMaxEntries) : [];
      for (const e of entries) {
        if (!e?.hash || !Array.isArray(e.vector) || e.vector.length !== this.config.dimension) continue;
        if (now - e.createdAt > this.config.cacheTtlMs) continue;
        const vec = Float32Array.from(e.vector);
        this.cache.set(e.hash, {
          hash: e.hash,
          vector: vec,
          createdAt: e.createdAt || now,
          lastAccessAt: now,
          hits: 0,
          byteSize: vec.byteLength,
          source: e.source === "external" ? "external" : "cpu_hash"
        });
      }
    } catch {
      // Ignore corrupt cache files; vectors rebuild on CPU in microseconds.
    }
  }

  private schedulePersist(): void {
    if (this.persistTimer) return;
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      this.persistNow();
    }, 1500);
    if (typeof this.persistTimer.unref === "function") {
      this.persistTimer.unref();
    }
  }

  private persistNow(): void {
    try {
      const dir = path.dirname(CACHE_FILE);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const payload: PersistedCachePayload = {
        version: 1,
        dimension: this.config.dimension,
        config: {
          dedupSimilarityThreshold: this.config.dedupSimilarityThreshold,
          extractionNoveltyThreshold: this.config.extractionNoveltyThreshold,
          retrievalMinScore: this.config.retrievalMinScore,
          retrievalTopK: this.config.retrievalTopK,
          cacheMaxEntries: this.config.cacheMaxEntries,
          cacheTtlMs: this.config.cacheTtlMs
        },
        entries: Array.from(this.cache.values()).map((e) => ({
          hash: e.hash,
          vector: Array.from(e.vector, (v) => Number(v.toFixed(5))),
          createdAt: e.createdAt,
          source: e.source
        }))
      };
      fs.writeFileSync(CACHE_FILE, JSON.stringify(payload), "utf8");
    } catch {
      // Non-fatal persistence failure
    }
  }

  private applyConfigPartial(partial: Partial<VectorMemoryConfig>, persist = true): void {
    if (typeof partial.dedupSimilarityThreshold === "number") {
      this.config.dedupSimilarityThreshold = Number(
        clamp(partial.dedupSimilarityThreshold, 0.4, 0.98).toFixed(3)
      );
    }
    if (typeof partial.extractionNoveltyThreshold === "number") {
      this.config.extractionNoveltyThreshold = Number(
        clamp(partial.extractionNoveltyThreshold, 0.05, 0.95).toFixed(3)
      );
    }
    if (typeof partial.retrievalMinScore === "number") {
      this.config.retrievalMinScore = Number(clamp(partial.retrievalMinScore, 0.05, 0.9).toFixed(3));
    }
    if (typeof partial.retrievalTopK === "number") {
      this.config.retrievalTopK = Math.round(clamp(partial.retrievalTopK, 1, 30));
    }
    if (typeof partial.cacheMaxEntries === "number") {
      this.config.cacheMaxEntries = Math.round(clamp(partial.cacheMaxEntries, 64, 4096));
      this.evictIfNeeded();
    }
    if (typeof partial.cacheTtlMs === "number") {
      this.config.cacheTtlMs = Math.round(clamp(partial.cacheTtlMs, 60_000, 24 * 60 * 60 * 1000));
    }
    // Never require GPU in CPU/cloud-first setup
    this.config.requireGpu = false;
    if (persist) this.schedulePersist();
  }

  private evictIfNeeded(): void {
    const now = Date.now();
    // Prune expired entries first
    for (const [k, v] of this.cache) {
      if (now - v.createdAt > this.config.cacheTtlMs) {
        this.cache.delete(k);
        this.stats.evictions++;
      }
    }
    // LRU eviction (Map preserves insertion order; touched items are re-inserted)
    while (this.cache.size > this.config.cacheMaxEntries) {
      const oldestKey = this.cache.keys().next().value;
      if (!oldestKey) break;
      this.cache.delete(oldestKey);
      this.stats.evictions++;
    }
  }

  public getConfig(): VectorMemoryConfig {
    return { ...this.config };
  }

  public updateConfig(partial: Partial<VectorMemoryConfig>): VectorMemoryConfig {
    this.applyConfigPartial(partial, true);
    return this.getConfig();
  }

  /** Retrieve a cached embedding or compute on CPU in sub-millisecond time. */
  public getOrComputeEmbedding(text: string): { vector: Float32Array; cacheHit: boolean; hash: string } {
    const normalized = normalizeText(text);
    const hash = hashText(normalized, this.config.dimension);
    const now = Date.now();

    const existing = this.cache.get(hash);
    if (existing && now - existing.createdAt <= this.config.cacheTtlMs) {
      existing.lastAccessAt = now;
      existing.hits++;
      // Move to most-recently-used position
      this.cache.delete(hash);
      this.cache.set(hash, existing);
      this.stats.cacheHits++;
      return { vector: existing.vector, cacheHit: true, hash };
    }

    this.stats.cacheMisses++;
    const vector = computeCpuEmbedding(normalized, this.config.dimension);
    this.cache.set(hash, {
      hash,
      vector,
      createdAt: now,
      lastAccessAt: now,
      hits: 1,
      byteSize: vector.byteLength,
      source: "cpu_hash"
    });
    this.evictIfNeeded();
    this.schedulePersist();
    return { vector, cacheHit: false, hash };
  }

  /** Store an externally generated embedding (e.g. from /v1/embeddings) if dimensions match. */
  public putExternalEmbedding(text: string, values: number[]): boolean {
    if (!Array.isArray(values) || values.length !== this.config.dimension) return false;
    const normalized = normalizeText(text);
    const hash = hashText(normalized, this.config.dimension);
    const vec = Float32Array.from(values);
    let normSq = 0;
    for (let i = 0; i < vec.length; i++) normSq += vec[i] * vec[i];
    const norm = Math.sqrt(normSq);
    if (norm > 0) {
      for (let i = 0; i < vec.length; i++) vec[i] /= norm;
    }
    const now = Date.now();
    this.cache.set(hash, {
      hash,
      vector: vec,
      createdAt: now,
      lastAccessAt: now,
      hits: 1,
      byteSize: vec.byteLength,
      source: "external"
    });
    this.evictIfNeeded();
    this.schedulePersist();
    return true;
  }

  /** Remove a specific text from the embedding cache. */
  public removeFromCache(text: string): void {
    const normalized = normalizeText(text);
    const hash = hashText(normalized, this.config.dimension);
    this.cache.delete(hash);
    this.schedulePersist();
  }

  /** Warm cache for all saved facts so first retrieval after boot is an instant cache hit. */
  public warmFactsCache(facts: VectorMemoryFact[]): number {
    let computed = 0;
    for (const f of facts) {
      if (!f?.text) continue;
      const res = this.getOrComputeEmbedding(f.text);
      if (!res.cacheHit) computed++;
    }
    return computed;
  }

  /** Check if a candidate fact is semantically duplicate against saved facts. */
  public findMostSimilarFact(
    candidateText: string,
    facts: VectorMemoryFact[]
  ): { maxScore: number; matchedText?: string } {
    const cand = normalizeText(candidateText);
    if (!cand || facts.length === 0) return { maxScore: 0 };

    const { vector: candVec } = this.getOrComputeEmbedding(cand);
    let maxScore = 0;
    let matchedText: string | undefined;

    for (const f of facts) {
      if (!f?.text) continue;
      const existingNorm = normalizeText(f.text);
      if (existingNorm === cand) {
        return { maxScore: 1, matchedText: f.text };
      }
      const { vector: factVec } = this.getOrComputeEmbedding(f.text);
      const score = dotProduct(candVec, factVec);
      if (score > maxScore) {
        maxScore = score;
        matchedText = f.text;
      }
    }

    return { maxScore: Number(clamp(maxScore, 0, 1).toFixed(4)), matchedText };
  }

  public isDuplicateFact(
    candidateText: string,
    facts: VectorMemoryFact[],
    thresholdOverride?: number
  ): { duplicate: boolean; similarity: number; matchedText?: string } {
    const threshold =
      typeof thresholdOverride === "number"
        ? clamp(thresholdOverride, 0.4, 0.98)
        : this.config.dedupSimilarityThreshold;
    const { maxScore, matchedText } = this.findMostSimilarFact(candidateText, facts);
    const duplicate = maxScore >= threshold;
    if (duplicate) this.stats.dedupSkipped++;
    this.stats.lastSimilarityScore = maxScore;
    return { duplicate, similarity: maxScore, matchedText };
  }

  /**
   * Decides whether a conversation turn carries enough novel information to justify
   * calling an LLM for deep memory extraction. Eliminates redundant extraction calls.
   */
  public evaluateExtractionNovelty(
    userMessage: string,
    existingFacts: VectorMemoryFact[],
    thresholdOverride?: number
  ): { shouldExtract: boolean; noveltyScore: number; maxSimilarity: number } {
    const normalized = normalizeText(userMessage);
    if (normalized.length < 10) {
      this.stats.extractionSkippedLowNovelty++;
      this.stats.lastNoveltyScore = 0;
      return { shouldExtract: false, noveltyScore: 0, maxSimilarity: 1 };
    }

    // Durable signal keywords always warrant checking extraction
    const hasDurableSignal =
      /\b(my name|i am|call me|i prefer|i use|i work|remember|always|never|project|stack|timezone|language|role|company|favorite|dislike|rule|adım|ismim|আমার নাম|পছন্দ)\b/i.test(
        userMessage
      );

    const { maxScore } = this.findMostSimilarFact(userMessage, existingFacts);
    const noveltyScore = Number(clamp(1 - maxScore, 0, 1).toFixed(4));
    const minNovelty =
      typeof thresholdOverride === "number"
        ? clamp(thresholdOverride, 0.05, 0.95)
        : this.config.extractionNoveltyThreshold;

    const shouldExtract = hasDurableSignal || noveltyScore >= minNovelty;
    this.stats.lastNoveltyScore = noveltyScore;
    if (shouldExtract) this.stats.extractionTriggered++;
    else this.stats.extractionSkippedLowNovelty++;

    return { shouldExtract, noveltyScore, maxSimilarity: maxScore };
  }

  /**
   * Low-latency top-K semantic vector retrieval with cached embeddings.
   * Returns only facts above `retrievalMinScore` sorted by cosine similarity.
   */
  public search(
    query: string,
    facts: VectorMemoryFact[],
    options?: { topK?: number; minScore?: number }
  ): { results: RankedMemoryResult[]; retrievalMs: number; cacheHit: boolean; totalScanned: number } {
    const start = performance.now();
    const topK = options?.topK ?? this.config.retrievalTopK;
    const minScore = options?.minScore ?? this.config.retrievalMinScore;

    if (!query || !query.trim() || facts.length === 0) {
      const elapsed = Number((performance.now() - start).toFixed(3));
      return { results: [], retrievalMs: elapsed, cacheHit: true, totalScanned: 0 };
    }

    const qEmb = this.getOrComputeEmbedding(query);
    const scored: RankedMemoryResult[] = [];

    for (const f of facts) {
      if (!f?.text) continue;
      const fEmb = this.getOrComputeEmbedding(f.text);
      const score = clamp(dotProduct(qEmb.vector, fEmb.vector), 0, 1);
      if (score >= minScore) {
        scored.push({
          text: f.text,
          timestamp: f.timestamp,
          category: f.category,
          score: Number(score.toFixed(4)),
          source: fEmb.cacheHit ? "cache" : "computed"
        });
      }
    }

    scored.sort((a, b) => b.score - a.score);
    const results = scored.slice(0, topK);

    const elapsed = Number((performance.now() - start).toFixed(3));
    this.stats.retrievals++;
    this.stats.totalRetrievalMs += elapsed;
    this.stats.lastRetrievalMs = elapsed;

    return {
      results,
      retrievalMs: elapsed,
      cacheHit: qEmb.cacheHit,
      totalScanned: facts.length
    };
  }

  public clearCache(): { clearedEntries: number } {
    const clearedEntries = this.cache.size;
    this.cache.clear();
    try {
      if (fs.existsSync(CACHE_FILE)) fs.unlinkSync(CACHE_FILE);
    } catch {}
    return { clearedEntries };
  }

  public getStats() {
    const totalLookups = this.stats.cacheHits + this.stats.cacheMisses;
    const hitRate = totalLookups > 0 ? this.stats.cacheHits / totalLookups : 0;
    const avgRetrievalMs =
      this.stats.retrievals > 0 ? this.stats.totalRetrievalMs / this.stats.retrievals : 0;
    let approxBytes = 0;
    for (const e of this.cache.values()) approxBytes += e.byteSize;

    return {
      mode: "cpu_hash_embedding",
      gpuRequired: false,
      dimension: this.config.dimension,
      cacheEntries: this.cache.size,
      cacheMaxEntries: this.config.cacheMaxEntries,
      cacheApproxKb: Number((approxBytes / 1024).toFixed(2)),
      cacheHits: this.stats.cacheHits,
      cacheMisses: this.stats.cacheMisses,
      cacheHitRatePct: Number((hitRate * 100).toFixed(1)),
      evictions: this.stats.evictions,
      retrievals: this.stats.retrievals,
      lastRetrievalMs: this.stats.lastRetrievalMs,
      avgRetrievalMs: Number(avgRetrievalMs.toFixed(3)),
      dedupSkipped: this.stats.dedupSkipped,
      extractionSkippedLowNovelty: this.stats.extractionSkippedLowNovelty,
      extractionTriggered: this.stats.extractionTriggered,
      lastNoveltyScore: this.stats.lastNoveltyScore,
      lastSimilarityScore: this.stats.lastSimilarityScore,
      config: this.getConfig()
    };
  }
}

export const vectorMemoryEngine = new VectorMemoryEngine();
