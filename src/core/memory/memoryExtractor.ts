import { logger } from "../utils/systemLogger";
import { memoryStore } from "./memoryStore";
import { systemEvents } from "../utils/systemEvents";

/**
 * Lightweight client-side extraction pipeline routed through the server's
 * CPU-first vector memory engine (/api/memory/extract), which enforces novelty
 * gating and cosine similarity deduplication with zero GPU requirement.
 */
export async function extractMemories(
  messages: any[],
  options?: { dedupThreshold?: number; noveltyThreshold?: number }
) {
  if (!Array.isArray(messages) || messages.length < 2) return;

  const lastUser = [...messages].reverse().find((m) => m?.role === "user")?.content || "";
  if (typeof lastUser !== "string" || lastUser.trim().length < 10) {
    return;
  }

  logger.info("[Memory] Vector-gated cognitive extraction started...");

  try {
    const response = await fetch("/api/memory/extract", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        messages: messages.slice(-6),
        dedupThreshold: options?.dedupThreshold,
        noveltyThreshold: options?.noveltyThreshold
      })
    });

    if (!response.ok) return;
    const data = await response.json();

    if (data?.extracted && Array.isArray(data.extracted) && data.extracted.length > 0) {
      await memoryStore.syncWithServer();
      data.extracted.forEach((m: any) => {
        if (m?.text) {
          logger.info(`[Memory] Auto-added memory: ${m.text}`);
          systemEvents.emit(
            "memory",
            `Vector Extraction: "${String(m.text).substring(0, 30)}..." saved.`
          );
        }
      });
    }
  } catch (error) {
    logger.error("[Memory] Error during vector-gated memory extraction:", error);
  }
}
