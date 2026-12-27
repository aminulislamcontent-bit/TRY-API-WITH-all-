import React, { useEffect, useState } from "react";
import {
  BookOpen,
  ExternalLink,
  Pin,
  Plus,
  Search,
  Trash2
} from "lucide-react";
import {
  ALO_ECOSYSTEM_CATEGORY_LABELS,
  AloEcosystemCategory,
  AloEcosystemResource
} from "../../data/aloEcosystemCatalog";

interface GatewayEcosystemTabProps {
  gwFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onFlash: (type: "ok" | "err", text: string) => void;
}

const CATEGORY_KEYS = Object.keys(ALO_ECOSYSTEM_CATEGORY_LABELS) as AloEcosystemCategory[];

export default function GatewayEcosystemTab({ gwFetch, onFlash }: GatewayEcosystemTabProps) {
  const [items, setItems] = useState<AloEcosystemResource[]>([]);
  const [total, setTotal] = useState(0);
  const [customCount, setCustomCount] = useState(0);
  const [category, setCategory] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);

  const [showAdd, setShowAdd] = useState(false);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [addCat, setAddCat] = useState<AloEcosystemCategory>("free_apis");
  const [notes, setNotes] = useState("");

  const fetchCatalog = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (category !== "all") params.set("category", category);
      if (statusFilter !== "all") params.set("status", statusFilter);
      if (query.trim()) params.set("q", query.trim());
      const res = await fetch(`/api/gateway/ecosystem?${params.toString()}`);
      const data = await res.json();
      if (data.success) {
        setItems(Array.isArray(data.items) ? data.items : []);
        setTotal(data.total || 0);
        setCustomCount(data.customCount || 0);
      }
    } catch (err: any) {
      onFlash("err", err?.message || "Failed to load ecosystem catalog.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = setTimeout(fetchCatalog, 150);
    return () => clearTimeout(t);
  }, [category, statusFilter, query]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await gwFetch("/api/gateway/ecosystem", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, url, category: addCat, notes, kind: "repo", status: "reference" })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to add resource");
      setName("");
      setUrl("");
      setNotes("");
      setShowAdd(false);
      onFlash("ok", `Added "${data.item.name}" to Ecosystem Hub.`);
      fetchCatalog();
    } catch (err: any) {
      onFlash("err", err?.message || "Could not add ecosystem resource.");
    }
  };

  const handleDelete = async (id: string) => {
    try {
      const res = await gwFetch(`/api/gateway/ecosystem/${encodeURIComponent(id)}`, { method: "DELETE" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Delete failed");
      onFlash("ok", "Removed custom resource.");
      fetchCatalog();
    } catch (err: any) {
      onFlash("err", err?.message || "Could not remove resource.");
    }
  };

  return (
    <div className="space-y-4">
      <div className="p-4 bg-[#111116] border border-[#23232c] flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-xs font-bold text-emerald-400 uppercase tracking-widest font-mono flex items-center gap-2">
            <BookOpen className="w-4 h-4" /> ALO Ecosystem Resource Hub ({items.length} / {total})
          </h2>
          <p className="text-[11px] text-gray-400 mt-1">
            Curated directory across free APIs, AI agents, voice/video, DevOps, and security ({customCount} custom added).
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowAdd(!showAdd)}
          className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold flex items-center gap-1.5 shrink-0 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Resource
        </button>
      </div>

      {showAdd && (
        <form onSubmit={handleAdd} className="p-4 bg-[#111116] border border-emerald-500/30 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Resource name"
            className="bg-[#09090d] border border-[#24242f] px-3 py-2 text-white"
          />
          <input
            type="url"
            required
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://github.com/..."
            className="bg-[#09090d] border border-[#24242f] px-3 py-2 text-white"
          />
          <select
            value={addCat}
            onChange={(e) => setAddCat(e.target.value as AloEcosystemCategory)}
            className="bg-[#09090d] border border-[#24242f] px-3 py-2 text-white"
          >
            {CATEGORY_KEYS.map((k) => (
              <option key={k} value={k}>{ALO_ECOSYSTEM_CATEGORY_LABELS[k]}</option>
            ))}
          </select>
          <input
            type="text"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Short description / notes"
            className="bg-[#09090d] border border-[#24242f] px-3 py-2 text-white"
          />
          <div className="md:col-span-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAdd(false)}
              className="px-3 py-1.5 bg-[#181822] border border-[#2c2c38] text-gray-300 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white font-bold cursor-pointer"
            >
              Save Resource
            </button>
          </div>
        </form>
      )}

      {/* Search & Filters */}
      <div className="p-4 bg-[#111116] border border-[#23232c] space-y-3">
        <div className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-gray-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search ecosystem repos, tags, or notes..."
              className="w-full bg-[#09090d] border border-[#24242f] pl-9 pr-3 py-2 text-xs text-white"
            />
          </div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-[#09090d] border border-[#24242f] px-3 py-2 text-xs font-mono text-white"
          >
            <option value="all">All Statuses</option>
            <option value="approved">Approved</option>
            <option value="reference">Reference</option>
            <option value="needs_review">Needs Review</option>
          </select>
        </div>

        <div className="flex flex-wrap gap-1.5">
          <button
            type="button"
            onClick={() => setCategory("all")}
            className={`px-2.5 py-1 text-[11px] font-mono border cursor-pointer ${
              category === "all"
                ? "bg-rose-500/15 border-rose-500/35 text-rose-300"
                : "bg-[#09090d] border-[#20202a] text-gray-400"
            }`}
          >
            All ({total})
          </button>
          {CATEGORY_KEYS.map((k) => (
            <button
              key={k}
              type="button"
              onClick={() => setCategory(k)}
              className={`px-2.5 py-1 text-[11px] font-mono border cursor-pointer ${
                category === k
                  ? "bg-rose-500/15 border-rose-500/35 text-rose-300"
                  : "bg-[#09090d] border-[#20202a] text-gray-400"
              }`}
            >
              {ALO_ECOSYSTEM_CATEGORY_LABELS[k]}
            </button>
          ))}
        </div>
      </div>

      {/* Results Grid */}
      {loading ? (
        <div className="p-8 text-center text-xs font-mono text-gray-500 bg-[#111116] border border-[#23232c]">
          Loading ecosystem catalog...
        </div>
      ) : items.length === 0 ? (
        <div className="p-8 text-center text-xs font-mono text-gray-500 bg-[#111116] border border-[#23232c]">
          No ecosystem resources match your filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {items.map((item) => (
            <div key={item.id} className="p-3.5 bg-[#111116] border border-[#23232c] flex flex-col justify-between gap-2.5">
              <div className="space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    {item.pinned && <Pin className="w-3 h-3 text-amber-400 shrink-0" />}
                    <span className="text-xs font-bold text-white truncate">{item.name}</span>
                  </div>
                  <span
                    className={`text-[9px] font-mono px-1.5 py-0.5 border uppercase shrink-0 ${
                      item.status === "approved"
                        ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                        : item.status === "needs_review"
                        ? "bg-amber-500/10 border-amber-500/30 text-amber-300"
                        : "bg-zinc-900 border-zinc-700 text-zinc-400"
                    }`}
                  >
                    {item.status.replace("_", " ")}
                  </span>
                </div>
                <div className="text-[10px] font-mono text-indigo-300">
                  {ALO_ECOSYSTEM_CATEGORY_LABELS[item.category]} • {item.kind}
                </div>
                {item.notes && <p className="text-[11px] text-gray-400 leading-relaxed">{item.notes}</p>}
              </div>
              <div className="flex items-center justify-between pt-2 border-t border-[#1b1b24]">
                <a
                  href={item.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-[11px] font-mono text-gray-300 hover:text-white flex items-center gap-1"
                >
                  Open Link <ExternalLink className="w-3 h-3" />
                </a>
                {item.id.startsWith("custom_") && (
                  <button
                    type="button"
                    onClick={() => handleDelete(item.id)}
                    className="text-rose-400 hover:text-rose-300 p-1 cursor-pointer bg-transparent border-0"
                    title="Delete custom resource"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
