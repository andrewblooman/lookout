"use client";

import { useTheme } from "next-themes";
import { useEffect, useRef, useState, useMemo, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { useQueries } from "@tanstack/react-query";
import { Network, X } from "lucide-react";
import { useGraph } from "@/lib/hooks/useQuery";
import { api } from "@/lib/api";
import type { GraphData, GraphNode, GraphEdge } from "@/types";

const colors: Record<string,string> = {
  actor:"#38b7ad", campaign:"#a855f7", ioc:"#ef6464", cve:"#f97316", malware:"#e35da0",
  report:"#8b97eb", article:"#6baaf2", package:"#d3a42b", sector:"#70b663", region:"#6bb6c8",
};
const control="px-3 py-2 text-xs rounded-lg bg-paper border border-line";
const label=(s:string)=>s.replaceAll("_"," ");
type GraphInstance = {zoomToFit:(duration:number,padding:number)=>void};
type DrawNode = GraphNode & {x:number;y:number};

function download(data:GraphData) {
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
  a.download="lookout-graph.json";
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export default function GraphPage(){
  return <Suspense><Explorer/></Suspense>;
}

function Explorer(){
  const light=useTheme().resolvedTheme==="light";
  const params=useSearchParams();
  const [query,setQuery]=useState("");
  const [search,setSearch]=useState("");
  const [focus,setFocus]=useState(params.get("focus")||"");
  const [expanded,expand]=useState<string[]>([]);
  const [days,setDays]=useState("0");
  const [relation,filter]=useState("");
  const [hidden,hide]=useState<string[]>([]);
  const [selection,select]=useState(focus);
  const base=useGraph(new URLSearchParams({days,...(focus?{focus}:{q:search})}).toString());
  const extra=useQueries({queries:expanded.map(id=>({
    queryKey:["graph",id,days],queryFn:()=>api.get<GraphData>("/api/v1/graph?focus="+id+"&days="+days),
  }))});
  const container=useRef<HTMLDivElement>(null);
  const graph=useRef<GraphInstance>(null);
  const [dims,resize]=useState({width:800,height:600});
  const [ForceGraph,setGraph]=useState<React.ComponentType<any>|null>(null);
  useEffect(()=>{
    import("react-force-graph-2d").then(m=>setGraph(()=>m.default));
    const observer=new ResizeObserver(([entry])=>resize({width:entry.contentRect.width,height:entry.contentRect.height}));
    observer.observe(container.current!);
    return ()=>observer.disconnect();
  },[]);

  const allNodes=new Map<string,GraphNode>();
  const allEdges=new Map<string,GraphEdge>();
  const results=[base,...extra];
  results.forEach(({data})=>{
    data?.nodes.forEach(n=>allNodes.set(n.id,n));
    data?.edges.forEach(e=>allEdges.set([e.source,e.target,e.type].join("/"),e));
  });
  const edges=Array.from(allEdges.values()).filter(e=>(!relation||e.type===relation) &&
    !hidden.includes(allNodes.get(e.source)!.type) && !hidden.includes(allNodes.get(e.target)!.type));
  const endpoints=new Set(edges.flatMap(e=>[e.source,e.target]));
  const nodes=Array.from(allNodes.values()).filter(n=>!hidden.includes(n.type) && (!relation||endpoints.has(n.id)));
  const selected=nodes.find(n=>n.id===selection);
  const truncated=results.some(r=>r.data?.truncated);
  const occupied=useRef<{x:number;y:number;right:number}[]>([]);
  const [hover,setHover]=useState("");
  const version=results.map(r=>r.dataUpdatedAt).join(",");
  // The force simulation mutates its input. Isolate it from API and export data.
  const drawing=useMemo(()=>({nodes:nodes.map(n=>({...n})),links:edges.map(e=>({...e}))}),
    [version,hidden,relation,focus,search,days]);
  const loading=results.some(r=>r.isFetching);
  const error=results.some(r=>r.isError);
  function show(id:string,term=""){
    setFocus(id);setQuery(term);setSearch(term);select(id);expand([]);filter("");hide([]);
  }
  return <div className="h-full flex flex-col">
    <header className="px-5 py-4 border-b border-line space-y-3">
      <div className="flex gap-3 items-center flex-wrap">
        <Network size={20} className="text-cyan-400"/><h1 className="text-2xl">Knowledge graph</h1>
        <span className="text-xs text-slate-400">{nodes.length} nodes · {edges.length} links {truncated?"· partial view":""}</span>
        <button className={control+" ml-auto"} onClick={()=>download({nodes,edges,truncated})}>Export JSON</button>
      </div>
      <form className="flex flex-wrap gap-2" onSubmit={e=>{e.preventDefault();show("",query.trim());}}>
        <input className={control+" grow min-w-32"} aria-label="Search entities" placeholder="Actor, alias, campaign, CVE, package or indicator" value={query} maxLength={150} onChange={e=>setQuery(e.target.value)}/>
        <button className={control}>Search</button>
        <select aria-label="Evidence period" value={days} className={control} onChange={e=>{setDays(e.target.value);filter("");}}>
          {[0,1,7,30,365].map(n=><option key={n} value={n}>{n?n+"d evidence":"All dates"}</option>)}
        </select>
        <select aria-label="Relationship" className={control} value={relation} onChange={e=>filter(e.target.value)}>
          <option value="">All relationships</option>
          {[...new Set(Array.from(allEdges.values(),e=>e.type))].sort().map(t=><option key={t} value={t}>{label(t)}</option>)}
        </select>
        <button type="button" className={control} onClick={()=>{show("");setDays("0");}}>Reset</button>
      </form>
      <div className="flex gap-x-4 gap-y-2 flex-wrap">
        {Object.entries(colors).map(([type,color])=><button key={type} aria-pressed={!hidden.includes(type)}
          className="flex gap-2 items-center text-xs capitalize aria-pressed:font-semibold aria-[pressed=false]:opacity-40"
          onClick={()=>hide(h=>h.includes(type)?h.filter(t=>t!==type):[...h,type])}>
          <span style={{background:color}} className="w-2 h-2 rounded-full"/>{type}</button>)}
      </div>
    </header>
    <div ref={container} className="relative flex-1 min-h-96 overflow-hidden">
      {ForceGraph && <ForceGraph ref={graph} graphData={drawing} {...dims} backgroundColor={light?"#f1f5f8":"#09131f"}
        onRenderFramePre={()=>{occupied.current=[];}}
        onNodeHover={(n:DrawNode|null)=>setHover(n?.id??"")}
        nodeLabel={()=>""} linkLabel={()=>""} linkDirectionalArrowLength={4} linkDirectionalArrowRelPos={0.85}
        linkColor={(e:{source:DrawNode;target:DrawNode})=>selection && [e.source.id,e.target.id].includes(selection)?"#32bcae":light?"#9eb4c5":"#385372"}
        onNodeClick={(n:GraphNode)=>select(n.id)} onBackgroundClick={()=>select("")}
        nodeCanvasObject={(n:DrawNode,ctx:CanvasRenderingContext2D,scale:number)=>{
          const highlight=n.id===selection||hover===n.id;
          const radius=Math.max(3.5,4/scale)*(highlight?1.55:1);
          ctx.beginPath();ctx.arc(n.x,n.y,radius,0,2*Math.PI);
          ctx.fillStyle=colors[n.type]||"#8598a8";ctx.fill();
          if(highlight||scale>1.5||nodes.length<25||["actor","campaign","report","malware"].includes(n.type)){
            ctx.font=11/scale+"px system-ui";ctx.fillStyle=light?"#203548":"#d5e5ed";ctx.textAlign="center";
            const title=n.label.length>26?n.label.slice(0,24)+"…":n.label;
            const half=ctx.measureText(title).width*scale/2+4;
            const y=(n.y+radius)*scale+13;
            const x=n.x*scale-half;
            const right=n.x*scale+half;
            if(highlight||!occupied.current.some(b=>Math.abs(b.y-y)<15&&b.right>x&&right>b.x)){
              occupied.current.push({x,y,right});
              ctx.strokeStyle=light?"#f1f5f8":"#09131f";
              ctx.lineWidth=3/scale;
              ctx.strokeText(title,n.x,y/scale);
              ctx.fillText(title,n.x,y/scale);
            }
          }
        }} cooldownTicks={65} onEngineStop={()=>graph.current?.zoomToFit(320,60)}/>}
      <div className="absolute left-3 top-3 max-w-[90%]">
        <select className={control+" max-w-56"} aria-label="Inspect node" value={selected?.id??""} onChange={e=>select(e.target.value)}>
          <option value="">Inspect a node</option>
          {nodes.map(n=><option key={n.id} value={n.id}>{n.type} · {n.label.slice(0,70)}</option>)}
        </select>
        <button className={control} onClick={()=>graph.current?.zoomToFit(300,46)}>Fit</button>
      </div>
      {(error||loading||!nodes.length)&&<p role="status" className="absolute left-4 bottom-4 text-sm">{error?"Unable to load graph":loading?"Loading evidence…":"No matches in this view"}</p>}
      {selected && <aside className="absolute right-2 top-2 bottom-2 w-80 max-w-[94%] rounded-xl border border-line bg-paper shadow-xl p-4 overflow-auto text-xs space-y-3">
        <button className="float-right" aria-label="Close node" onClick={()=>select("")}><X size={16}/></button>
        <p className="uppercase tracking-wider text-slate-400">{selected.type}</p>
        <h2 className="text-base font-semibold break-all">{selected.label}</h2>
        <div className="flex gap-2">
          <button className={control} onClick={()=>show(selected.id)}>Focus</button>
          <button className={control} disabled={expanded.includes(selected.id)||expanded.length>=10}
            onClick={()=>expand(ids=>[...ids,selected.id])}>{expanded.includes(selected.id)?"Expanded":expanded.length>=10?"Focus to expand":"Expand"}</button>
        </div>
        {Object.entries(selected.meta).filter(([,v])=>v!=null&&String(v)).map(([key,v])=>
          <p className="break-words" key={key}><span className="capitalize text-slate-400">{label(key)} · </span>{String(v)}</p>)}
        <h3 className="uppercase text-slate-400 tracking-wide">Relationship evidence</h3>
        {!endpoints.has(selected.id)&&<p>No visible relationships</p>}
        {edges.filter(e=>[e.source,e.target].includes(selected.id)).map(e=>{
          const outgoing=e.source===selected.id;
          const other=allNodes.get(outgoing?e.target:e.source)!;
          return <button key={e.source+e.target+e.type} className="block w-full border-t border-line pt-2 text-left break-words" onClick={()=>select(other.id)}>
            <span className="text-cyan-400">{outgoing?"→":"←"} {label(e.type)} · {other.label}</span>
            <span className="block mt-1">{e.evidence}</span>
            <span className="text-slate-400">{e.observed_at?.slice(0,10)??"Undated"} · {e.confidence==null?"Confidence unscored":e.confidence+"% confidence"}</span>
          </button>;
        })}
      </aside>}
    </div>
  </div>;
}
