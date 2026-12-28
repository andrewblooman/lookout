"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import type { Profile } from "@/types";

const path = "/api/v1/organisation";
const lists = [
  ["stack", "Infrastructure and security products", 12],
  ["priorities", "Intelligence priorities", 9],
  ["technologies", "Exact OSV package names", 4],
] as const;

export default function OrganisationPage() {
  const cache = useQueryClient();
  const [draft, setDraft] = useState<Profile>();
  const profile = useQuery({ queryKey: ["organisation"], queryFn: () => api.get<Profile>(path) });
  const data = draft ?? profile.data;
  const save = useMutation({
    mutationFn: (value: Profile) => api.put<Profile>(path, value),
    onSuccess: (saved) => {
      cache.setQueryData(["organisation"], saved);
      setDraft(undefined);
      for (const queryKey of [["news"], ["cves"], ["iocs", "evidence"]]) cache.invalidateQueries({ queryKey });
    },
  });
  const style = "mt-2 block w-full rounded-lg border border-slate-600 bg-transparent p-3 text-sm";
  if (!data) return <p className="p-6">{profile.isError ? "Could not load profile" : "Loading profile…"}</p>;
  return (
    <section className="mx-auto p-6 max-w-5xl space-y-5">
      <h1 className="text-2xl font-semibold">Organisation profile</h1>
      <fieldset disabled={save.isPending} className="space-y-6">
        <div className="grid md:grid-cols-2 gap-4">
          {(["sector", "platform"] as const).map(key => <label key={key} className="capitalize">{key}
            <input className={style} value={data[key]} onChange={e => setDraft({...data, [key]: e.target.value})} />
          </label>)}
        </div>
        <p className="text-sm text-slate-400">Enter one product or topic per line. Separate alternative search terms with |. Sector and platform describe the environment. Only the lists below affect ranking.</p>
        {lists.map(([key, title, rows]) => <label key={key} className="block">{title}
          <textarea className={style + " font-mono"} rows={rows} value={data[key].join("\n")}
            placeholder={key === "technologies" ? "PyPI:requests" : "Name | alternative name"}
            onChange={e => setDraft({...data, [key]: e.target.value.split("\n")})} />
        </label>)}
        <button className="rounded-lg bg-cyan-400 text-slate-950 px-4 py-2 disabled:opacity-50"
          disabled={!draft} onClick={() => {
            const value = {...data};
            for (const [key] of lists) value[key] = value[key].map(s => s.trim()).filter(Boolean);
            save.mutate(value);
          }}>Save profile</button>
      </fieldset>
      <p role="status">{save.isError ? "Save failed. Check the list lengths and try again." : save.isSuccess && !draft ? "Profile saved." : ""}</p>
    </section>
  );
}
