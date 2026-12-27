import fs from "fs";
import path from "path";
import crypto from "crypto";
import {
  ALO_ECOSYSTEM_CATALOG,
  AloEcosystemCategory,
  AloEcosystemResource
} from "../../data/aloEcosystemCatalog";
import { resolvePersistentDataDir } from "./providerRegistry";

const CUSTOM_ECO_PATH = path.join(resolvePersistentDataDir(), "alo_ecosystem_custom.json");

function readCustomResources(): AloEcosystemResource[] {
  if (!fs.existsSync(CUSTOM_ECO_PATH)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(CUSTOM_ECO_PATH, "utf-8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeCustomResources(items: AloEcosystemResource[]) {
  const dir = path.dirname(CUSTOM_ECO_PATH);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${CUSTOM_ECO_PATH}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(items, null, 2), { encoding: "utf-8", mode: 0o600 });
  fs.renameSync(tmp, CUSTOM_ECO_PATH);
}

const VALID_CATEGORIES = new Set<AloEcosystemCategory>([
  "free_apis",
  "ai_agents",
  "voice_audio",
  "video_music",
  "marketing_seo",
  "email_messaging",
  "mobile_ui_dev",
  "dev_infra",
  "security_oss"
]);

export function listEcosystemResources(filter?: {
  category?: string;
  q?: string;
  status?: string;
}): { items: AloEcosystemResource[]; total: number; customCount: number } {
  const custom = readCustomResources().map((c) => ({ ...c, tags: c.tags || [] }));
  const all = [...custom, ...ALO_ECOSYSTEM_CATALOG];
  const q = (filter?.q || "").trim().toLowerCase();
  const cat = (filter?.category || "").trim();
  const st = (filter?.status || "").trim();

  const items = all.filter((item) => {
    if (cat && cat !== "all" && item.category !== cat) return false;
    if (st && st !== "all" && item.status !== st) return false;
    if (!q) return true;
    return (
      item.name.toLowerCase().includes(q) ||
      item.notes.toLowerCase().includes(q) ||
      item.url.toLowerCase().includes(q) ||
      item.tags.some((t) => t.toLowerCase().includes(q))
    );
  });

  return { items, total: all.length, customCount: custom.length };
}

export function addCustomEcosystemResource(input: {
  name: string;
  url: string;
  category: string;
  kind?: string;
  status?: string;
  notes?: string;
  pinned?: boolean;
  tags?: string[];
}): { ok: true; item: AloEcosystemResource } | { ok: false; error: string } {
  const name = String(input.name || "").trim().slice(0, 120);
  const url = String(input.url || "").trim().slice(0, 500);
  if (name.length < 2) return { ok: false, error: "Resource name must be at least 2 characters." };
  if (!/^https?:\/\//i.test(url)) return { ok: false, error: "Only http:// and https:// URLs are allowed." };
  try {
    new URL(url);
  } catch {
    return { ok: false, error: "Invalid URL format." };
  }
  if (!VALID_CATEGORIES.has(input.category as AloEcosystemCategory)) {
    return { ok: false, error: "Invalid ecosystem category." };
  }

  const validKinds = new Set(["repo", "site", "docs", "tool"]);
  const validStatus = new Set(["approved", "reference", "needs_review"]);
  const item: AloEcosystemResource = {
    id: `custom_${crypto.randomBytes(5).toString("hex")}`,
    name,
    url,
    category: input.category as AloEcosystemCategory,
    kind: (validKinds.has(String(input.kind)) ? input.kind : "repo") as AloEcosystemResource["kind"],
    status: (validStatus.has(String(input.status)) ? input.status : "reference") as AloEcosystemResource["status"],
    notes: String(input.notes || "").trim().slice(0, 400),
    pinned: Boolean(input.pinned),
    tags: Array.isArray(input.tags)
      ? input.tags.map((t) => String(t).trim().slice(0, 40)).filter(Boolean).slice(0, 12)
      : ["custom"],
    addedAt: new Date().toISOString()
  };

  const current = readCustomResources();
  current.unshift(item);
  writeCustomResources(current);
  return { ok: true, item };
}

export function deleteCustomEcosystemResource(id: string): boolean {
  if (!id.startsWith("custom_")) return false;
  const current = readCustomResources();
  const next = current.filter((c) => c.id !== id);
  if (next.length === current.length) return false;
  writeCustomResources(next);
  return true;
}
