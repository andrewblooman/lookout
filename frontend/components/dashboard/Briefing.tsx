"use client";

import { MapCard } from "./MapCard";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Settings2, Bug, Newspaper, Rss, Radar } from "lucide-react";
import { api } from "@/lib/api";
import { useCVEs, useNews, useFeeds, useDashboardSummary } from "@/lib/hooks/useQuery";
import { relativeTime, safeHref } from "@/lib/utils";
import type { Profile } from "@/types";

type Activity = {days: {date:string; total:number; matched:number}[]; topics: Record<string, number>};

export function Briefing() {
  const profile = useQuery({queryKey:["organisation"], queryFn: () => api.get<Profile>("/api/v1/organisation")});
  const activity = useQuery({queryKey:["news","activity"], queryFn: () => api.get<Activity>("/api/v1/organisation/activity")});
  const news = useNews({relevant:"true",latest:"true",limit:6});
  const cves = useCVEs({relevant:"true",limit:7});
  const feeds = useFeeds();
  const summary = useDashboardSummary();
  const enabled = feeds.data?.items.filter(f => f.enabled);
  const errors = enabled?.filter(f => f.last_error).length;
  const days = activity.data?.days ?? [];
  const peak = Math.max(1, ...days.map(d => d.total));
  const topics = Object.entries(activity.data?.topics ?? {}).sort((a,b) => b[1]-a[1]);
  const metrics = [
    {label:"Matching CVEs", value:cves.data?.total, icon:Bug, url:"/cves?profile=1"},
    {label:"Matching articles", value:news.data?.total, icon:Newspaper, url:"/news?profile=1"},
    {label:"Tracked indicators", value:summary.data?.ioc_count, icon:Radar, url:"/iocs"},
    {label:"Feed errors", value:errors, icon:Rss, url:"/settings/feeds"},
  ];
  return <div className="space-y-4">
    <Link href="/settings/organisation" className="flex gap-3 flex-wrap items-center text-sm muted">
      <Settings2 size={16}/><strong>{profile.data?.sector || "Set up organisation"}</strong>{profile.data?.platform}
    </Link>
    <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
      {metrics.map(({label,value,icon:Icon,url}) => <Link href={url} key={label} className="panel metric">
        <div className="flex items-center gap-2 muted text-xs"><Icon size={16}/>{label}<ArrowUpRight size={14} className="ml-auto"/></div>
        <div className={"mt-3 text-3xl font-semibold tracking-tight tabular-nums " + (label==="Feed errors" && value ? "warning":"")}>{value?.toLocaleString("en-GB") ?? "—"}</div>
      </Link>)}
    </div>
    <div className="grid xl:grid-cols-[1.5fr_1fr] gap-4">
      <div className="h-[400px] sm:h-[420px] xl:h-auto xl:min-h-[460px] min-w-0"><MapCard /></div>
      <section className="panel min-w-0 order-first xl:order-none">
        <div className="row mb-3"><h2>Intelligence brief</h2><Link className="accent" href="/news?profile=1">All matches ↗</Link></div>
        {news.isError ? "Could not load articles" : !news.data ? "Loading articles…" : !news.data.total ? "No matching articles" : null}
        {news.data?.items.map(a => <a className="entry block" key={a.id} href={safeHref(a.url)} target="_blank" rel="noreferrer">
          <div className="row muted"><span>{a.source_name}</span>{relativeTime(a.published_at)}</div>
          <h3 className="text-sm font-medium my-1 line-clamp-2">{a.title}</h3>
          <p className="accent text-xs truncate">{[...a.matches,...a.topics].join(" · ")}</p>
        </a>)}
      </section>
      <section className="panel">
        <div className="row"><h2>Vulnerability queue</h2><Link className="accent" href="/cves?profile=1">All matches ↗</Link></div>
        <p className="muted text-xs mt-2 mb-4">Ranked by match, KEV and EPSS. Exposure requires verification.</p>
        {cves.isError ? "Could not load CVEs" : !cves.data ? "Ranking CVEs…" : !cves.data.total ? "No matching CVEs" : null}
        {cves.data?.items.map(c => <Link key={c.id} className="entry flex gap-3 items-center" href={"/cves/"+c.id}>
          <span className="score" title={Object.entries(c.reasons).map(([k,v]) => k+" +"+v).join(" · ")}>{c.priority}</span>
          <div className="flex-1 min-w-0">
            <div className="flex items-center flex-wrap gap-2 font-mono text-sm">{c.cve_id}{c.kev_status && <span className="warning text-xs">KEV</span>}</div>
            <p className="truncate text-xs muted mt-1">{c.matches.join(" · ")}</p>
          </div>
          <div className="text-right text-xs muted">EPSS<div className="mt-1 font-mono">{c.context?.epss == null ? "—" : (100*c.context.epss).toFixed(1)+"%"}</div></div>
        </Link>)}
      </section>
      <div className="grid gap-4 min-w-0 sm:grid-cols-2 xl:grid-cols-1">
      <section className="panel flex flex-col">
        <div className="row"><h2>Article activity</h2><span className="muted">30 days · UTC</span></div>
        <div className="flex gap-4 text-xs mt-3 muted">
          <span><b className="accent">●</b> Profile matches</span><span>● All articles</span>
        </div>
        {activity.isError && <p>Activity unavailable</p>}
        <div className="bars" aria-hidden="true">
          {days.map(d => <div className="column" key={d.date} title={d.date+" · "+d.matched+" matches / "+d.total+" articles"}>
            <div className="bar" style={{height:100*d.total/peak+"%"}}/>
            <div className="bar matched" style={{height:100*d.matched/peak+"%"}}/>
          </div>)}
        </div>
        <div className="row muted mt-2" aria-hidden="true">{[0,7,14,21,29].map(i => <span key={i}>{days[i]?.date.slice(5)}</span>)}</div>
        {days.length > 0 && <details className="mt-2 text-xs">
          <summary className="cursor-pointer muted">Daily counts</summary>
          <div className="max-h-48 overflow-auto mt-2" tabIndex={0} role="region" aria-label="Daily article counts">
            <table className="w-full text-left tabular-nums">
              <thead><tr><th scope="col">Date</th><th scope="col">Matches</th><th scope="col">Articles</th></tr></thead>
              <tbody>{days.map(d => <tr key={d.date}><th scope="row" className="font-normal">{d.date}</th><td>{d.matched}</td><td>{d.total}</td></tr>)}</tbody>
            </table>
          </div>
        </details>}
      </section>
      <section className="panel">
        <div className="row"><h2>Priority topics</h2><span className="muted">30 days</span></div>
        <div className="mt-3 space-y-2 max-h-52 overflow-auto">
          {!topics.length && <Link href="/settings/organisation">Configure priorities ↗</Link>}
          {topics.map(([label,n]) => <div key={label} className="flex items-center gap-3 text-xs">
            <span className="flex-1 truncate" title={label}>{label}</span>
            <div className="track"><div style={{width:100*n/Math.max(1,topics[0][1])+"%"}}/></div>
            <span className="w-7 text-right font-mono muted">{n}</span>
          </div>)}
        </div>
      </section>
      </div>
    </div>
  </div>;
}
