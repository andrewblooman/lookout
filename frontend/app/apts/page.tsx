"use client";

import { Suspense } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { ExternalLink, Newspaper, Search, Users } from "lucide-react";
import { useActors, useTopActors } from "@/lib/hooks/useQuery";
import { cleanProfile } from "@/lib/profileText";
import { cn, relativeTime } from "@/lib/utils";
import type { Actor, TopActor } from "@/types";

const PAGE = 60;
const LETTERS = [..."ABCDEFGHIJKLMNOPQRSTUVWXYZ#"];
const plain = (name: string) => name.replace(/[\W_]+/g, "").toLowerCase();

function Facts({ actor }: { actor: Actor }) {
  const facts = [actor.origin_country, actor.motivation].filter(Boolean);
  return <span className="text-xs text-slate-400 capitalize">{facts.join(" · ") || "Origin not reported"}</span>;
}

function OtherName({ actor }: { actor: TopActor }) {
  const other = actor.crowdstrike_name;
  if (!other || plain(other) === plain(actor.name)) return null;
  return <p className="truncate text-xs text-slate-400">CrowdStrike: {other}</p>;
}

function NewsCard({ actor }: { actor: TopActor }) {
  const article = actor.article!;
  return (
    <article className="cyber-card flex flex-col gap-3 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <Link href={`/apts/${actor.id}`} className="font-semibold text-slate-100 hover:text-cyan-400">
            {actor.name}
          </Link>
          <OtherName actor={actor} />
        </div>
        <span className="shrink-0 rounded-md bg-cyan-500/10 px-2 py-1 text-xs text-cyan-400">
          {actor.mentions} {actor.mentions === 1 ? "article" : "articles"}
        </span>
      </div>
      <a
        href={/^https?:\/\//i.test(article.url) ? article.url : undefined}
        target="_blank"
        rel="noreferrer"
        className="group text-sm leading-snug text-slate-300 hover:text-cyan-400"
      >
        <span className="line-clamp-2">{article.title}</span>
        <span className="mt-1 flex items-center gap-1 text-xs text-slate-400">
          {article.source_name} · {relativeTime(article.published_at)}
          <ExternalLink size={11} aria-hidden="true" />
        </span>
      </a>
      <div className="mt-auto"><Facts actor={actor} /></div>
    </article>
  );
}

function Tile({ actor }: { actor: TopActor }) {
  const label = actor.apt_number === null ? actor.name : `APT${actor.apt_number}`;
  return (
    <Link href={`/apts/${actor.id}`} className="cyber-card block px-3 py-2.5 hover:border-cyan-500/30">
      <p className="truncate text-sm font-medium text-slate-100">
        {label}
        {plain(label) !== plain(actor.name) && <span className="font-normal text-slate-400"> · {actor.name}</span>}
      </p>
      <OtherName actor={actor} />
      <Facts actor={actor} />
    </Link>
  );
}

function TopActors() {
  const { data, isLoading, isError } = useTopActors();
  if (isLoading) return <p className="text-sm text-slate-400">Loading top actors…</p>;
  if (isError || !data) return <p role="alert" className="text-sm">Could not load top actors.</p>;
  const news = data.items.filter((a) => a.mentions > 0);
  const apts = data.items
    .filter((a) => a.apt_number !== null)
    .sort((a, b) => a.apt_number! - b.apt_number!);
  const tracked = data.items.filter((a) => a.mentions === 0 && a.apt_number === null);
  return (
    <div className="space-y-8">
      <section aria-labelledby="in-news">
        <h2 id="in-news" className="flex items-center gap-2 font-semibold">
          <Newspaper size={16} className="text-cyan-400" aria-hidden="true" />In the news
        </h2>
        <p className="mb-3 mt-1 text-xs text-slate-400">
          Named in your news feeds in the last {data.days} days. Matched by name or alias.
        </p>
        {news.length ? (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {news.map((a) => <NewsCard key={a.id} actor={a} />)}
          </div>
        ) : (
          <p className="text-sm text-slate-400">No known actors were named in this period.</p>
        )}
      </section>
      {apts.length > 0 && (
        <section aria-labelledby="numbered">
          <h2 id="numbered" className="font-semibold">Numbered APTs</h2>
          <p className="mb-3 mt-1 text-xs text-slate-400">
            One actor per APT number, including groups better known by another name.
          </p>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {apts.map((a) => <Tile key={a.id} actor={a} />)}
          </div>
        </section>
      )}
      <section aria-labelledby="tracked">
        <h2 id="tracked" className="font-semibold">Also tracked by CrowdStrike</h2>
        <p className="mb-3 mt-1 text-xs text-slate-400">
          Other adversaries on CrowdStrike&apos;s public list, shown under the name used in Lookout.
        </p>
        {tracked.length ? (
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {tracked.map((a) => <Tile key={a.id} actor={a} />)}
          </div>
        ) : (
          <p className="text-sm text-slate-400">
            Nothing imported yet. Add or run the CrowdStrike feed in{" "}
            <Link href="/settings/feeds" className="text-cyan-400">Feeds</Link>.
          </p>
        )}
      </section>
    </div>
  );
}

function AllActors({ params, update }: { params: URLSearchParams; update: (values: Record<string, string>) => void }) {
  const q = params.get("q") ?? "";
  const letter = params.get("letter") ?? "";
  const sparse = params.get("sparse") === "1";
  const page = Math.max(0, Number(params.get("page")) || 0);
  const { data, isLoading, isError } = useActors({
    limit: PAGE,
    skip: page * PAGE,
    ...(q && { q }),
    ...(letter && { letter }),
    ...(sparse && { include_sparse: "true" }),
  });
  const pages = Math.ceil((data?.total ?? 0) / PAGE);
  return (
    <div className="space-y-4">
      <nav aria-label="Filter by first letter" className="flex flex-wrap gap-1">
        {["", ...LETTERS].map((l) => (
          <button
            key={l || "all"}
            aria-pressed={letter === l}
            aria-label={l === "#" ? "Numbers and symbols" : undefined}
            disabled={!!l && l !== letter && !!data && !data.letters[l]}
            onClick={() => update({ letter: l, page: "" })}
            className="min-w-8 rounded-md border border-line px-2 py-1 text-xs hover:text-cyan-400 disabled:opacity-30 aria-pressed:border-cyan-400 aria-pressed:text-cyan-400"
          >
            {l || "All"}
          </button>
        ))}
      </nav>
      <div className="flex min-h-5 flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-400">
        <span role="status">{data ? `${data.total} actors` : "…"}</span>
        {(sparse || !!data?.sparse) && (
          <label className="inline-flex items-center gap-1.5">
            <input type="checkbox" checked={sparse} onChange={(e) => update({ sparse: e.target.checked ? "1" : "", page: "" })} />
            Show actors with little detail ({data?.sparse ?? "…"})
          </label>
        )}
        {pages > 1 && (
          <span className="ml-auto flex items-center gap-3">
            <button disabled={!page} className="disabled:opacity-40" onClick={() => update({ page: page > 1 ? String(page - 1) : "" })}>Previous</button>
            {page + 1} of {pages}
            <button disabled={page + 1 >= pages} className="disabled:opacity-40" onClick={() => update({ page: String(page + 1) })}>Next</button>
          </span>
        )}
      </div>
      {isLoading && <p className="text-sm text-slate-400">Loading actors…</p>}
      {isError && <p role="alert" className="text-sm">Could not load actors.</p>}
      {data?.total === 0 && <p className="text-sm text-slate-400">No matching actors.</p>}
      <ul className="grid gap-x-6 md:grid-cols-2 xl:grid-cols-3">
        {data?.items.map((a) => (
          <li key={a.id} className="min-w-0 border-b border-line">
            <Link href={`/apts/${a.id}`} className="block px-1 py-2.5 hover:bg-cyan-500/5">
              <span className="flex items-baseline justify-between gap-3">
                <span className="truncate text-sm font-medium text-slate-100">{a.name}</span>
                <span className="shrink-0 text-xs text-slate-400">{a.origin_country}</span>
              </span>
              <span className="block truncate text-xs text-slate-400">
                {a.description ? cleanProfile(a.description) : a.aliases.slice(0, 4).join(", ") || "No description published"}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ActorsPage() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const q = params.get("q") ?? "";
  const all = params.get("view") === "all" || !!q;
  // Kept in the address so returning from a profile restores the list.
  const update = (values: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(values)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    router.replace(`${pathname}?${next}`, { scroll: false });
  };
  return (
    <div className="mx-auto max-w-[1500px] space-y-5 p-6">
      <div className="flex items-center gap-3">
        <Users className="h-5 w-5 text-cyan-400" aria-hidden="true" />
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Threat Actors</h1>
      </div>
      <div className="relative">
        <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" aria-hidden="true" />
        <input
          type="search"
          aria-label="Search threat actors"
          placeholder="Search all actors by name, alias or ATT&CK ID"
          defaultValue={q}
          onChange={(e) => update({ q: e.target.value.trim(), letter: "", page: "" })}
          className="w-full rounded-lg border border-line bg-paper py-2.5 pl-9 pr-4 text-sm text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/50 focus:outline-none focus:ring-1 focus:ring-cyan-500/20"
        />
      </div>
      {!q && (
        <div className="flex border-b border-line">
          {[["", "Top actors"], ["all", "All actors A–Z"]].map(([view, label]) => (
            <button
              key={label}
              aria-pressed={all === (view === "all")}
              onClick={() => update({ view, letter: "", page: "" })}
              className={cn(
                "-mb-px border-b-2 px-4 py-2.5 text-sm",
                all === (view === "all") ? "border-cyan-400 text-cyan-400" : "border-transparent text-slate-400 hover:text-cyan-400",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      )}
      {all ? <AllActors params={params} update={update} /> : <TopActors />}
    </div>
  );
}

export default function Page() {
  return (
    <Suspense>
      <ActorsPage />
    </Suspense>
  );
}
