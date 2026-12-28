"use client";

import Link from "next/link";
import { useCampaigns } from "@/lib/hooks/useQuery";
import { Crosshair } from "lucide-react";
import { relativeTime } from "@/lib/utils";

export function CampaignsCard() {
  const { data, isLoading } = useCampaigns({ limit: 8 });

  return (
    <div className="cyber-card flex flex-col h-full">
      <div className="flex items-center gap-2 px-5 pt-4 pb-2 border-b border-line shrink-0">
        <Crosshair className="w-4 h-4 text-cyan-400" aria-hidden="true" />
        <h2 className="text-sm font-semibold text-slate-200 tracking-wide uppercase">
          Recent Campaigns
        </h2>
        <Link href="/campaigns" className="ml-auto text-xs text-cyan-400">
          {data ? `All ${data.total} ↗` : "All ↗"}
        </Link>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-line">
        {isLoading && (
          <div className="space-y-3 p-4">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="space-y-2 animate-pulse">
                <div className="h-3 bg-slate-700 rounded w-2/3" />
                <div className="h-2.5 bg-slate-800 rounded w-1/3" />
              </div>
            ))}
          </div>
        )}
        {(data?.items ?? []).map((campaign) => (
          <Link key={campaign.id} href={"/campaigns/" + campaign.id} className="block px-5 py-3.5 hover:bg-white/[0.03] transition-colors duration-150 cursor-pointer">
            <div className="flex items-start gap-3 justify-between">
              <div className="flex-1 min-w-0">
                <p className="text-sm font-medium text-slate-200 truncate">{campaign.name}</p>
                {campaign.description && (
                  <p className="text-xs text-slate-500 mt-0.5 line-clamp-2 leading-relaxed">
                    {campaign.description}
                  </p>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2 mt-2 flex-wrap">
              {campaign.campaign_type && (
                <span className="text-xs px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-mono">
                  {campaign.campaign_type}
                </span>
              )}
              {campaign.actors.length > 0 && (
                <span className="text-xs text-slate-400">{campaign.actors.join(", ")}</span>
              )}
              <span className="ml-auto text-xs text-slate-600">
                {relativeTime(campaign.last_activity)}
              </span>
            </div>
          </Link>
        ))}
        {!isLoading && !data?.items.length && (
          <div className="p-8 text-center text-slate-600 text-sm">No campaigns imported yet</div>
        )}
      </div>
    </div>
  );
}
