"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api } from "@/lib/api";
import type { IOC } from "@/types";
import { IndicatorValue } from "@/components/IndicatorValue";

type History = {
  ioc: IOC;
  reviews: { id:number; decision:string; reason:string; recorded:string; reviewer:string|null }[];
  sources: {provider:string; first_recorded:string; last_recorded:string; confidence:number}[];
};
const stamp = (date:string|null) => date ? new Date(date).toLocaleString() : "Unknown";

export function IndicatorReview({id, close}:{id:string; close:()=>void}) {
  const path = "/api/v1/iocs/"+id;
  const cache = useQueryClient();
  const dialog = useRef<HTMLDialogElement>(null);
  const [decision,setDecision] = useState("");
  const [reason,setReason] = useState("");
  const {data,isError} = useQuery({queryKey:["iocs",id,"history"],queryFn:()=>api.get<History>(path+"/history")});
  const save = useMutation({
    mutationFn:()=>api.post<History>(path+"/review",{decision,reason}),
    onSuccess:(record)=>{
      cache.setQueryData(["iocs",id,"history"],record);
      for(const key of ["iocs","dashboard","graph"]) cache.invalidateQueries({queryKey:[key]});
      setDecision(""); setReason("");
    }
  });
  useEffect(()=>{dialog.current?.showModal();},[]);
  const i = data?.ioc;
  return <dialog ref={dialog} onCancel={close} aria-label="Indicator history" className="m-auto w-lg max-w-[95vw] rounded-2xl bg-paper p-6 text-slate-100 backdrop:bg-black/60">
    <button aria-label="Close review" className="float-right" onClick={close}><X size={18}/></button>
    <h2 className="text-lg font-semibold">Indicator history</h2>
    {isError && <p>History unavailable</p>}
    {i && data && <div className="space-y-4 text-sm mt-3">
      <p className="text-cyan-400"><IndicatorValue value={i.value} /></p>
      <div className="grid grid-cols-2 gap-2 text-xs text-slate-400">
        <span>Status · {i.status.replace("_"," ")}</span><span>Confidence · {i.effective_confidence} / {i.confidence} original</span>
        <span>First seen · {stamp(i.first_seen)}</span><span>Last seen · {stamp(i.last_seen)}</span>
        <span>Recorded · {stamp(i.created_at)}</span><span>Auto expiry · {stamp(i.expires_at)}</span>
      </div>
      <Link href={"/graph?focus="+id} className="block text-cyan-400">Explore relationships ↗</Link>
      <p>Sources · {i.sources.join(", ") || "Unknown"}</p>
      {data.sources.map(s=><p key={s.provider} className="text-xs text-slate-400">{s.provider} · {s.confidence}% · recorded {stamp(s.first_recorded)} – {stamp(s.last_recorded)}</p>)}
      <form className="grid gap-3 border-y border-line py-4" onSubmit={e=>{e.preventDefault();save.mutate();}}>
        <select required aria-label="Review decision" className="p-2 bg-canvas rounded" value={decision} onChange={e=>setDecision(e.target.value)}>
          <option value="">Choose a review decision</option>
          <option value="allowlisted">Allowlist</option><option value="false_positive">Mark false positive</option>
          <option value="retired">Retire</option><option value="automatic">Restore automatic expiry</option>
        </select>
        <textarea required maxLength={500} className="p-2 bg-canvas rounded" placeholder="Reason for decision" aria-label="Reason" value={reason} onChange={e=>setReason(e.target.value)}/>
        <p className="text-xs text-slate-400">Manual suppression excludes this IOC from SIEM searches until automatic expiry is restored.</p>
        <button disabled={!reason.trim()||!decision||save.isPending} className="bg-cyan-400 rounded p-2 disabled:opacity-40">Save decision</button>
        {save.isError && <p role="alert">Decision could not be saved</p>}
      </form>
      {data.reviews.map(r=><div key={r.id}><p className="text-xs text-slate-400">{stamp(r.recorded)} · {r.decision.replace("_"," ")}{r.reviewer ? ` · ${r.reviewer}` : ""}</p><p className="break-words">{r.reason}</p></div>)}
    </div>}
  </dialog>;
}
