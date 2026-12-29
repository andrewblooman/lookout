"use client";

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search, AlertTriangle, CheckCircle2 } from "lucide-react";
import { api } from "@/lib/api";
import { cn, relativeTime } from "@/lib/utils";
import type { LookupResponse } from "@/types";
import { IndicatorValue } from "@/components/IndicatorValue";

const STORE_STYLE: Record<string, string> = {
  ok: "border-green-500/30 bg-green-500/5 text-green-400",
  degraded: "border-amber-500/30 bg-amber-500/5 text-amber-400",
  stale: "border-red-500/30 bg-red-500/5 text-red-400",
  no_feeds: "border-red-500/30 bg-red-500/5 text-red-400",
};

function values(text: string) {
  return Array.from(new Set(text.split(/[\s,;]+/).map((v) => v.trim()).filter(Boolean))).slice(0, 100);
}

export default function LookupPage() {
  const [text, setText] = useState("");
  const [submitted, setSubmitted] = useState<string[]>([]);
  const { data, isFetching, error } = useQuery({
    queryKey: ["lookup", submitted],
    queryFn: () =>
      api.get<LookupResponse>("/api/v1/lookup?" + new URLSearchParams(submitted.map((v) => ["q", v])).toString()),
    enabled: submitted.length > 0,
  });

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
          <Search className="w-5 h-5 text-cyan-400" aria-hidden="true" /> Lookup
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          IPs, ip:port, netblocks, domains, URLs, hashes and CVE IDs, one per line. Defanged values are fine. This is the
          same lookup the SIEM API and the MCP tool use.
        </p>
      </div>

      <form
        onSubmit={(e) => { e.preventDefault(); setSubmitted(values(text)); }}
        className="space-y-2"
      >
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={5}
          placeholder={"hxxps://bad[.]example/gate.php\n45.137.21.9\nCVE-2024-3094"}
          aria-label="Values to look up"
          className="w-full bg-paper border border-line rounded-lg px-3 py-2 font-mono text-sm text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500/50"
        />
        <button type="submit" className="rounded-lg bg-cyan-500/20 px-4 py-2 text-sm text-cyan-300 cursor-pointer">
          {isFetching ? "Looking up…" : "Look up"}
        </button>
      </form>

      {error && <p className="text-sm text-red-400">{String(error)}</p>}

      {data && (
        <>
          <div className={cn("rounded-lg border px-4 py-3 text-sm", STORE_STYLE[data.store.indicators])}>
            <p className="font-medium flex items-center gap-2">
              {data.store.indicators === "ok"
                ? <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                : <AlertTriangle className="w-4 h-4" aria-hidden="true" />}
              Indicator feeds: {data.store.indicators.replace("_", " ")}
            </p>
            {data.store.feeds.filter((f) => f.provides === "indicators" && (f.stale || f.failing)).map((f) => (
              <p key={f.name} className="text-xs mt-1">
                {f.name}: last success {f.last_success ? relativeTime(f.last_success) : "never"}
                {f.failing ? " · failing" : ""}
              </p>
            ))}
            <p className="text-xs mt-2 text-slate-400">{data.notes[0]}</p>
          </div>

          <div className="cyber-card overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-xs text-slate-500">
                  <th className="px-4 py-2">Value</th>
                  <th className="px-4 py-2">Result</th>
                  <th className="px-4 py-2">Confidence</th>
                  <th className="px-4 py-2">Context</th>
                  <th className="px-4 py-2">Matched</th>
                </tr>
              </thead>
              <tbody>
                {data.results.map((r) => (
                  <tr key={r.input} className="border-b border-line align-top">
                    <td className="px-4 py-3">
                      <IndicatorValue value={r.value ?? r.input} className="text-xs text-slate-200" />
                      <p className="text-xs text-slate-500">{r.type ?? "unrecognised"}</p>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      {r.error ? <span className="text-slate-500">{r.error.replaceAll("_", " ")}</span>
                        : r.type === "cve" ? (r.found
                          ? <span className="text-slate-200">{r.cve?.kev ? "In CISA KEV" : "Not in KEV"} · EPSS {r.cve?.epss ?? "—"}</span>
                          : <span className="text-slate-500">Not in the store</span>)
                        : r.listed ? <span className="text-red-400 font-medium">Listed</span>
                        : <span className="text-slate-400">Not listed</span>}
                      {r.analyst_decisions?.length ? <p className="text-slate-500">Analyst: {r.analyst_decisions.join(", ").replaceAll("_", " ")}</p> : null}
                      {r.shared_infrastructure?.length ? <p className="text-amber-400">Shared infra: {r.shared_infrastructure.join(", ")}</p> : null}
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-slate-300">{r.listed ? `${r.max_effective_confidence}%` : "—"}</td>
                    <td className="px-4 py-3 text-xs text-slate-300">
                      {[...(r.threat_types ?? []), ...(r.families ?? []), ...(r.actors ?? []), ...(r.campaigns ?? [])].join(", ") || "—"}
                      {r.sources?.length ? <p className="text-slate-500">{r.sources.join(", ")}</p> : null}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {(r.matches ?? []).slice(0, 5).map((m) => (
                        <p key={m.id} className="font-mono break-all">
                          <IndicatorValue value={m.value} copy={false} /> <span className="text-slate-600">({m.match.replaceAll("_", " ")}, {m.status})</span>
                        </p>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
