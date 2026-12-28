"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { Bug, Crosshair, Search, Shield, Users } from "lucide-react";
import { useCampaignPages } from "@/lib/hooks/useQuery";
import { cn } from "@/lib/utils";
import type { Campaign } from "@/types";
import { CampaignProfile } from "./CampaignProfile";
import { CampaignTrend } from "./CampaignTrend";

const SOURCES: Record<string, string> = {
  wiz: "Wiz",
  mitre_attack: "MITRE ATT&CK",
  apt_campaigns: "CyberMonitor",
};
const OBJECTIVES = {
  "Data exfiltration": "Data exfiltration",
  "Resource hijacking": "Resource hijacking",
  RansomOp: "Ransomware",
  "Supply chain attack": "Supply chain attack",
};
const EMPTY = { q: "", source: "", objective: "", years: "0", attributed: "", include_sparse: "" };
const control = "min-w-0 rounded-md border border-line bg-canvas px-2 py-1.5 text-xs text-slate-300";

const summarise = (names: string[]) =>
  names.slice(0, 2).join(", ") + (names.length > 2 ? ` +${names.length - 2}` : "");

function Row({ campaign: c, selected }: { campaign: Campaign; selected: boolean }) {
  return (
    <Link
      href={"/campaigns/" + c.id}
      scroll={false}
      aria-current={selected ? "page" : undefined}
      className={cn(
        "block border-b border-line border-l-2 px-4 py-3 hover:bg-cyan-500/5",
        selected ? "border-l-cyan-400 bg-cyan-500/10" : "border-l-transparent",
      )}
    >
      <div className="flex justify-between gap-2 text-xs text-slate-400">
        <span>{SOURCES[c.source ?? ""] ?? c.source}</span>
        <time dateTime={c.last_activity ?? undefined}>{c.last_activity?.slice(0, 10) ?? "Undated"}</time>
      </div>
      <h2 className="my-1 text-sm font-medium leading-snug text-slate-100 line-clamp-2">
        {c.report_title || c.name}
      </h2>
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-400">
        {c.actors.length > 0 && (
          <span className="flex items-center gap-1 text-cyan-400" title="Attributed to">
            <Users size={12} aria-hidden="true" />{summarise(c.actors)}
          </span>
        )}
        {c.malware.length > 0 && (
          <span className="flex items-center gap-1" title="Malware">
            <Bug size={12} aria-hidden="true" />{summarise(c.malware)}
          </span>
        )}
        {c.technique_count > 0 && (
          <span className="flex items-center gap-1">
            <Crosshair size={12} aria-hidden="true" />{c.technique_count} {c.technique_count === 1 ? "technique" : "techniques"}
          </span>
        )}
        {!!c.indicator_count && (
          <span className="flex items-center gap-1">
            <Shield size={12} aria-hidden="true" />{c.indicator_count} indicators
          </span>
        )}
      </div>
    </Link>
  );
}

export function CampaignBrowser({ children }: { children: React.ReactNode }) {
  const { id } = useParams<{ id?: string }>();
  const [filters, setFilters] = useState(EMPTY);
  const params = Object.fromEntries(Object.entries(filters).filter(([, v]) => v && v !== "0"));
  const list = useCampaignPages(params);
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const total = list.data?.pages[0].total;
  const sparse = list.data?.pages[0].sparse ?? 0;
  const current = id ?? items[0]?.id;
  const set = (key: keyof typeof EMPTY, value: string) => setFilters((f) => ({ ...f, [key]: value }));

  return (
    <div className="flex h-full">
      <section
        aria-label="Campaign list"
        className={cn(
          "h-full w-full shrink-0 flex-col border-r border-line lg:flex lg:w-96",
          id ? "hidden" : "flex",
        )}
      >
        <header className="space-y-3 border-b border-line p-4">
          <div className="flex items-center gap-2">
            <Crosshair size={20} className="text-cyan-400" aria-hidden="true" />
            <h1 className="text-xl font-semibold">Campaigns</h1>
            <span className="text-sm text-slate-400" role="status">{total ?? "…"}</span>
          </div>
          <div className="relative">
            <Search size={15} className="absolute left-3 top-2.5 text-slate-500" aria-hidden="true" />
            <input
              type="search"
              aria-label="Search campaigns"
              placeholder="Campaign, actor or malware"
              value={filters.q}
              onChange={(e) => set("q", e.target.value)}
              className="w-full rounded-lg border border-line bg-paper py-2 pl-9 pr-3 text-sm"
            />
          </div>
          <div className="grid grid-cols-3 gap-2">
            <select aria-label="Objective" className={control} value={filters.objective} onChange={(e) => set("objective", e.target.value)}>
              <option value="">Any objective</option>
              {Object.entries(OBJECTIVES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
            <select aria-label="Source" className={control} value={filters.source} onChange={(e) => set("source", e.target.value)}>
              <option value="">All sources</option>
              {Object.entries(SOURCES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
            <select aria-label="Last activity" className={control} value={filters.years} onChange={(e) => set("years", e.target.value)}>
              <option value="0">All dates</option>
              {[1, 2, 5].map((n) => <option key={n} value={n}>{n === 1 ? "Last year" : `Last ${n} years`}</option>)}
            </select>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-2 text-xs text-slate-400">
            <label className="flex items-center gap-1.5">
              <input type="checkbox" checked={!!filters.attributed} onChange={(e) => set("attributed", e.target.checked ? "true" : "")} />
              Known actor
            </label>
            {(sparse > 0 || filters.include_sparse) && (
              <label className="flex items-center gap-1.5" title="Entries with only a title and a report link">
                <input type="checkbox" checked={!!filters.include_sparse} onChange={(e) => set("include_sparse", e.target.checked ? "true" : "")} />
                Show archive reports ({sparse})
              </label>
            )}
          </div>
          <CampaignTrend filters={params} />
        </header>
        <div className="flex-1 overflow-y-auto">
          {list.isLoading && <p className="p-4 text-sm text-slate-400">Loading campaigns…</p>}
          {list.isError && <p role="alert" className="p-4 text-sm">Could not load campaigns.</p>}
          {total === 0 && (
            <div className="p-4 text-sm text-slate-400">
              No matching campaigns.{" "}
              <button className="cursor-pointer text-cyan-400" onClick={() => setFilters(EMPTY)}>Clear filters</button>
            </div>
          )}
          {items.map((c) => <Row key={c.id} campaign={c} selected={c.id === current} />)}
          {list.hasNextPage && (
            <button
              className="w-full cursor-pointer p-4 text-sm text-cyan-400 disabled:opacity-50"
              disabled={list.isFetchingNextPage}
              onClick={() => list.fetchNextPage()}
            >
              {list.isFetchingNextPage ? "Loading…" : `Load more (${items.length} of ${total})`}
            </button>
          )}
        </div>
      </section>
      <section
        key={current}
        aria-label="Campaign profile"
        className={cn("h-full min-w-0 flex-1 overflow-y-auto lg:block", !id && "hidden")}
      >
        {id ? children : current && <CampaignProfile id={current} />}
      </section>
    </div>
  );
}
