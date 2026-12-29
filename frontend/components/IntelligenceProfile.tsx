"use client";

import { useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowLeft,
  ArrowUpRight,
  Bug,
  Crosshair,
  Network,
  Shield,
} from "lucide-react";
import type { Actor, Campaign, Malware } from "@/types";
import { api } from "@/lib/api";
import { IndicatorReview } from "./IndicatorReview";
import { safeHref } from "@/lib/utils";
import { IndicatorValue } from "@/components/IndicatorValue";

const routes = { actor: "apts", campaign: "campaigns", malware: "malware" };
const titles = {
  actor: "Threat actors",
  campaign: "Campaigns",
  malware: "Malware",
};
type Kind = keyof typeof routes;
type Citation = { title: string; url: string; source?: string };
type Evidence = {
  external_id?: string;
  title?: string;
  summary?: string;
  created?: string;
  modified?: string;
  techniques?: { code: string | null; name: string }[];
  tools?: string[];
  platforms?: string[];
  references?: Citation[];
  news: (Citation & { publisher: string; date: string })[];
  relevance: string[];
  targets: string[];
  sector_mentions: string[];
  regions: string[];
  organisations: string[];
  leads: { id: string; kind: Kind; name: string }[];
  related: { id: string; kind: Kind; name: string }[];
  local_total: number;
  local_iocs: {
    id: string;
    type: string;
    value: string;
    status: string;
    reason: string;
    sources: string[];
  }[];
  indicators?: { type: string; value: string }[];
  indicator_count?: number;
};

const date = (value?: string | null) => value?.slice(0, 10);
const safe = (url: string) => safeHref(url) !== undefined;

function Tags({ values }: { values: string[] }) {
  return (
    <div className="flex gap-1.5 flex-wrap">
      {values.map((v) => (
        <span
          className="rounded-md bg-line px-2 py-1 text-xs break-all"
          key={v}
        >
          {v}
        </span>
      ))}
    </div>
  );
}

function SourceText({ text, refs }: { text: string; refs: Citation[] }) {
  const plain = text.replace(/\[([^\]]+)\]\(https?:\/\/[^)]+\)/g, "$1");
  return (
    <div className="space-y-3 leading-7 text-sm text-slate-300">
      {plain.split(/\n+/).map((para, i) => (
        <p key={i}>
          {para.split(/(\(Citation:[^)]+\))/gi).map((segment, j) => {
            if (!/^\(citation:/i.test(segment)) return segment;
            const title = segment.slice(10, -1).trim();
            const n = refs.findIndex(
              (r) => r.title.toLowerCase() === title.toLowerCase(),
            );
            return n < 0 ? (
              <span key={j} className="text-xs text-slate-400">
                {" "}
                ({title})
              </span>
            ) : (
              <sup key={j}>
                <a
                  href={refs[n].url}
                  title={title}
                  className="text-cyan-400"
                  target="_blank"
                  rel="noreferrer"
                >
                  [{n + 1}]
                </a>
              </sup>
            );
          })}
        </p>
      ))}
    </div>
  );
}

export function IntelligenceProfile({
  kind,
  id,
  item,
  loading,
}: {
  kind: Kind;
  id: string;
  item?: Actor | Campaign | Malware;
  loading: boolean;
}) {
  const evidence = useQuery({
    queryKey: ["iocs", "evidence", kind, id],
    queryFn: () => api.get<Evidence>(`/api/v1/evidence/${kind}/${id}`),
  });
  const [review, setReview] = useState("");
  const [tab, choose] = useState("");
  const [filter, setFilter] = useState("");
  const data = evidence.data;
  const back = (
    <Link
      href={"/" + routes[kind]}
      className={
        "inline-flex gap-2 items-center text-sm text-slate-400 hover:text-cyan-400" +
        (kind === "campaign" ? " lg:hidden" : "")
      }
    >
      <ArrowLeft size={15} />
      {titles[kind]}
    </Link>
  );
  if (!item)
    return (
      <div className="p-6 space-y-5">
        {back}
        <p>{loading ? "Loading record…" : "Record unavailable"}</p>
      </div>
    );
  const archive = item.source === "apt_campaigns";
  const mitre = item.source === "mitre_attack";
  const Icon = { actor: Shield, campaign: Crosshair, malware: Bug }[kind];
  const refs = (data?.references ?? []).filter((r) => safe(r.url));
  const techniques = data?.techniques ?? [];
  const indicators = data?.indicators ?? [];
  const links = data?.related ?? [];
  const news = data?.news ?? [];
  const local = data?.local_iocs ?? [];
  const code =
    [data?.external_id, "mitre_group_id" in item ? item.mitre_group_id : null].find(
      (value) => value && /^[CGS]\d{4}$/.test(value),
    );
  const metrics = [
    ["Coverage", techniques.length, "Techniques"],
    ["Local", data?.local_total ?? 0, "Local indicators"],
    ["Archive", data?.indicator_count ?? 0, "Report indicators"],
    ["News", news.length, "News mentions"],
    ["Sources", refs.length, "Sources"],
  ] as const;
  const available = metrics.filter(([, count]) => count > 0);
  const current =
    available.find(([key]) => key === tab)?.[0] ?? available[0]?.[0];
  const match = (s: string) =>
    s.toLowerCase().includes(filter.trim().toLowerCase());
  const title = data?.title || item.name;
  const description = item.description || data?.summary;
  const fields = [
    ["Source", archive ? "CyberMonitor" : mitre ? "MITRE ATT&CK" : item.source === "wiz" ? "Wiz Cloud Threat Landscape" : item.source === "malpedia" ? "Malpedia" : item.source === "crowdstrike" ? "CrowdStrike" : item.source],
    ["Also described by", Object.entries({ malpedia: "Malpedia", crowdstrike: "CrowdStrike" })
      .filter(([key]) => item.source !== key && refs.some((r) => r.source === key))
      .map(([, name]) => name).join(", ")],
    ...("motivation" in item
      ? [
          ["Motivation", item.motivation],
          ["Recorded origin", item.origin_country],
        ]
      : []),
    ...("category" in item ? [["Category", item.category]] : []),
    ...("status" in item
      ? [
          ["Activity", item.status === "unknown" ? null : item.status],
          ["Campaign type", item.campaign_type],
          [archive ? "Published" : item.source === "wiz" ? "Reported" : "Start", date(item.start_date)],
          ["End", date(item.end_date)],
        ]
      : []),
    ...(mitre
      ? [
          ["Record created", date(data?.created)],
          ["Record modified", date(data?.modified)],
        ]
      : "first_seen" in item
        ? [
            ["First seen", date(item.first_seen)],
            ["Last seen", date(item.last_seen)],
          ]
        : []),
  ];
  const rows = {
    Coverage: techniques.map((t) => [t.code, t.name].filter(Boolean).join(" ")),
    Local: local.map(
      (i) => i.value + " " + i.type + " " + i.reason + " " + i.status,
    ),
    Archive: indicators.map((i) => i.type + " " + i.value),
    News: news.map((n) => n.title + " " + n.publisher),
    Sources: refs.map((r) => r.title),
  };
  return (
    <div className="@container mx-auto max-w-[1550px] p-4 lg:p-7 space-y-5">
      {back}
      {review && <IndicatorReview id={review} close={() => setReview("")} />}
      <header className="flex items-start gap-4 flex-wrap">
        <div className="rounded-xl bg-cyan-400/10 p-3 text-cyan-400">
          <Icon size={24} />
        </div>
        <div className="min-w-48 flex-1">
          <h1 className="text-2xl lg:text-3xl break-words">{title}</h1>
          <div className="flex flex-wrap gap-x-3 mt-2 text-xs text-slate-400">
            {archive && (
              <span>
                Report published {date((item as Campaign).start_date)} ·
                Activity {(item as Campaign).status}
              </span>
            )}
            {code && (
              <a
                href={`https://attack.mitre.org/${{ actor: "groups", campaign: "campaigns", malware: "software" }[kind]}/${code}/`}
                className="text-cyan-400"
                target="_blank"
                rel="noreferrer"
              >
                MITRE ATT&CK · {code} ↗
              </a>
            )}
            {data?.modified && (
              <span>Record updated {date(data.modified)}</span>
            )}
            {links.length > 0 && <span>{links.length} linked records</span>}
          </div>
        </div>
        <Link
          className="inline-flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-sm text-cyan-400 bg-paper"
          href={"/graph?focus=" + item.id}
        >
          <Network size={16} />
          Explore graph
        </Link>
      </header>
      {evidence.isError && (
        <p role="alert">
          Evidence could not be loaded.{" "}
          <button className="text-cyan-400" onClick={() => evidence.refetch()}>
            Retry
          </button>
        </p>
      )}
      <div className="grid gap-5 @4xl:grid-cols-[minmax(0,1.9fr)_minmax(310px,1fr)] items-start">
        <div className="space-y-5 min-w-0">
          {(description ||
            ("aliases" in item && item.aliases.length > 0) ||
            archive) && (
            <section className="cyber-card p-5 space-y-3">
              <h2 className="font-semibold">
                {archive ? "Report overview" : "Profile"}
              </h2>
              {description && <SourceText text={description} refs={refs} />}
              {archive && (
                <p className="text-sm text-slate-400">
                  The archive date records publication. It does not establish
                  how long the campaign ran.
                </p>
              )}
              {archive && refs[0] && (
                <a
                  className="inline-flex text-sm text-cyan-400 items-center gap-1"
                  href={refs[0].url}
                  target="_blank"
                  rel="noreferrer"
                >
                  {refs[0].title}
                  <ArrowUpRight size={14} />
                </a>
              )}
              {"aliases" in item && item.aliases.length > 0 && (
                <>
                  <p className="text-xs text-slate-400">Also known as</p>
                  <Tags values={item.aliases} />
                </>
              )}
            </section>
          )}
          {evidence.isLoading && <p>Loading supporting evidence…</p>}
          {current && (
            <section className="cyber-card">
              <div className="flex overflow-x-auto border-b border-line">
                {available.map(([key, n, label]) => (
                  <button
                    key={key}
                    className="px-4 py-4 text-sm whitespace-nowrap border-b-2 border-transparent aria-pressed:border-cyan-400 aria-pressed:text-cyan-400"
                    aria-pressed={current === key}
                    onClick={() => {
                      choose(key);
                      setFilter("");
                    }}
                  >
                    {label} <span className="font-mono">{n}</span>
                  </button>
                ))}
              </div>
              <div className="p-4">
                <p className="text-xs text-slate-400 mb-3">
                  {
                    {
                      Coverage: archive
                        ? "Technique labels from the archived STIX report. Historical mappings may have changed."
                                                : item.source === "wiz"
                          ? "Techniques as named by Wiz. These are not ATT&CK mappings."
                          : "Techniques reported by MITRE ATT&CK. Detection coverage has not been assessed.",
                      Local:
                        "Local records by evidence type. A matching tag is a lead only." +
                        (local.length < (data?.local_total ?? 0)
                          ? " Showing the first 100."
                          : ""),
                      Archive:
                        "Historical report indicators, kept separate from live feeds. Showing " +
                        indicators.length +
                        ".",
                      Sources: kind === "actor"
                        ? "References from the source records and from campaigns linked to this actor."
                        : "References supplied by the source record.",
                      News: "Recent mentions by name or alias in locally stored news. Up to 15 results.",
                    }[current]
                  }
                </p>
                <input
                  className="w-full border border-line rounded-md bg-canvas px-3 py-2 text-sm mb-3"
                  type="search"
                  placeholder="Filter this evidence…"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
                <div
                  key={current}
                  className="max-h-[460px] overflow-auto text-sm divide-y divide-line"
                >
                  {!rows[current].some(match) && <p>No matching evidence</p>}
                  {current === "Coverage" &&
                    techniques.map(
                      (t, i) =>
                        match(rows.Coverage[i]) &&
                        (!t.code ? (
                          <p key={t.name} className="py-3">{t.name}</p>
                        ) : (
                          <a
                            key={t.code}
                            className="flex gap-3 py-3 hover:text-cyan-400"
                            target="_blank"
                            rel="noreferrer"
                            href={
                              "https://attack.mitre.org/techniques/" +
                              t.code.replace(".", "/") +
                              "/"
                            }
                          >
                            <span className="font-mono text-cyan-400 w-24 shrink-0">
                              {t.code}
                            </span>
                            {t.name}
                            <ArrowUpRight
                              className="ml-auto shrink-0"
                              size={14}
                            />
                          </a>
                        )),
                    )}
                  {current === "Sources" &&
                    refs.map(
                      (r, i) =>
                        match(rows.Sources[i]) && (
                          <a
                            className="block py-3 hover:text-cyan-400"
                            key={i}
                            href={r.url}
                            target="_blank"
                            rel="noreferrer"
                          >
                            [{i + 1}] {r.title} ↗
                          </a>
                        ),
                    )}
                  {current === "News" &&
                    news.map(
                      (n, i) =>
                        safe(n.url) &&
                        match(rows.News[i]) && (
                          <a
                            className="block py-3 hover:text-cyan-400"
                            key={i}
                            href={n.url}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {n.title} ↗
                            <p className="text-xs text-slate-400">
                              {n.publisher} · {date(n.date)}
                            </p>
                          </a>
                        ),
                    )}
                  {current === "Local" &&
                    local.map(
                      (v, i) =>
                        match(rows.Local[i]) && (
                          <button
                            key={v.id}
                            className="block w-full text-left py-3 hover:text-cyan-400"
                            onClick={() => setReview(v.id)}
                          >
                            <IndicatorValue value={v.value} copy={false} className="text-xs" />
                            <span className="text-xs block text-slate-400">
                              {v.type} · {v.status} · {v.reason} ·{" "}
                              {v.sources.join(", ")}
                            </span>
                          </button>
                        ),
                    )}
                  {current === "Archive" &&
                    indicators.map(
                      (v, i) =>
                        match(rows.Archive[i]) && (
                          <div
                            key={i}
                            className="py-3 text-xs font-mono break-all"
                          >
                            <span className="text-slate-400">{v.type} · </span>
                            <IndicatorValue value={v.value} />
                          </div>
                        ),
                    )}
                </div>
              </div>
            </section>
          )}
          {data && !current && !description && (
            <p className="cyber-card p-5">
              {links.length > 0
                ? "The source publishes no description. See the linked records."
                : "This source provides a catalogue entry only. No linked evidence is available."}
            </p>
          )}
        </div>
        <div className="space-y-5 min-w-0">
          {data && data.relevance.length > 0 && (
            <section className="cyber-card p-5 space-y-3">
              <h2 className="text-cyan-400 font-semibold">
                Organisation matches
              </h2>
              <Tags values={data.relevance} />
              <p className="text-xs text-slate-400">
                Terms in the source match your profile. Exposure is unverified.
              </p>
            </section>
          )}
          {!!data?.leads?.length && (
            <section className="cyber-card p-5 space-y-2">
              <h2 className="font-semibold">Names in the report title</h2>
              <p className="text-xs text-slate-400">
                Possible connections based on names and aliases. Attribution is
                unverified.
              </p>
              {data.leads.map((l) => (
                <Link
                  className="block text-sm text-cyan-400"
                  href={"/" + routes[l.kind] + "/" + l.id}
                  key={l.id}
                >
                  {l.name} ↗
                </Link>
              ))}
            </section>
          )}
          {links.length > 0 && (
            <section className="cyber-card p-5">
              <h2 className="font-semibold mb-2">Linked records</h2>
              <div className="max-h-64 overflow-auto divide-y divide-line">
                {links.map((l) => (
                  <Link
                    href={"/" + routes[l.kind] + "/" + l.id}
                    key={l.id}
                    className="flex gap-3 py-2 text-sm hover:text-cyan-400 items-center"
                  >
                    {l.name}
                    <span className="text-xs text-slate-400 ml-auto capitalize">
                      {l.kind}
                    </span>
                    <ArrowUpRight size={14} />
                  </Link>
                ))}
              </div>
            </section>
          )}
          <section className="cyber-card p-5 space-y-3">
            <h2 className="font-semibold">Record details</h2>
            {fields.map(
              ([key, v]) =>
                v && (
                  <div className="flex justify-between gap-2 text-sm" key={key}>
                    <span className="text-slate-400">{key}</span>
                    <span>{v}</span>
                  </div>
                ),
            )}
            {data &&
              Object.entries({
                Tools: data.tools,
                Platforms: data.platforms,
                "Reported targets": data.targets,
                "Sector mentions": data.sector_mentions,
                "Target regions": data.regions,
                "Reported organisations": data.organisations,
              }).map(([key, values]) =>
                values?.length ? (
                  <div key={key}>
                    <p className="mb-1 text-xs text-slate-400">{key}</p>
                    <Tags values={values} />
                  </div>
                ) : null,
              )}
          </section>
        </div>
      </div>
    </div>
  );
}
