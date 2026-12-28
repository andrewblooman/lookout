"use client";

import Link from "next/link";
import { useState } from "react";
import { geoCentroid } from "d3-geo";
import { ComposableMap, Geographies, Geography, Marker, ZoomableGroup } from "react-simple-maps";
import { useHeatmap } from "@/lib/hooks/useQuery";
import { Globe2, X } from "lucide-react";

const layers = {
  infrastructure: "Eligible IP locations",
  actors: "Actor origins",
  targets: "Campaign targets",
  active: "Active campaign targets",
};
const initial = {coordinates: [0, 0] as [number, number], zoom: 1};
const colors = ["#65c6ba","#e7b75b","#ec8052","#ec5267"];

export function MapCard() {
  const [layer,setLayer] = useState("infrastructure");
  const [days,setDays] = useState("0");
  const [selected,select] = useState("");
  const [position,setPosition] = useState(initial);
  const {data,isLoading,isError} = useHeatmap(layer,days);
  const points = data?.points ?? [];
  const byId = new Map(points.map(p=>[p.numeric,p]));
  const peak = points[0]?.count ?? 1;
  const detail = points.find(p=>p.country===selected);
  const units = layer==="actors" ? "actors" : layer==="infrastructure" ? "unique IPs" : "campaigns";
  const message = data?.error || (isError ? "Map unavailable" : isLoading ? "Loading…" : !points.length ? "No mapped records in this period" : "");
  const control = "min-w-0 bg-canvas border border-line rounded-md p-1 text-xs";
  return (
    <section className="cyber-card flex flex-col h-full">
      <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-line">
        <Globe2 size={16} className="text-cyan-400"/><h2 className="mr-auto">Global heatmap</h2>
        <select aria-label="Map layer" className={control} value={layer} onChange={e=>{setLayer(e.target.value);select("");}}>
          {Object.entries(layers).map(([k,v])=><option key={k} value={k}>{v}</option>)}
        </select>
        <select aria-label="Map period" className={control} value={days} onChange={e=>{setDays(e.target.value);select("");}}>
          {[0,1,7,30].map(n=><option key={n} value={n}>{n===0?"All dates":n===1?"24 hours":n+" days"}</option>)}
        </select>
      </div>
      <div role="group" aria-label="Country heatmap" className="relative flex-1 min-h-0 overflow-hidden bg-canvas">
        <ComposableMap projection="geoNaturalEarth1" projectionConfig={{scale:147}} style={{width:"100%",height:"100%"}}>
          <ZoomableGroup center={position.coordinates} zoom={position.zoom} minZoom={1} maxZoom={16}
            onMoveEnd={pos=>setPosition({coordinates:pos.coordinates ?? position.coordinates,zoom:pos.zoom ?? position.zoom})}>
            <Geographies geography="/world.json">
              {({geographies})=>geographies.map(geo=>{
                const point=byId.get(Number(geo.id));
                const tone=point ? Math.floor(3*Math.log2(1+point.count)/Math.log2(1+peak)) : 0;
                return <g key={geo.rsmKey} onClick={()=>point && select(point.country)} className={point?"cursor-pointer hover:opacity-80":""}>
                  <Geography geography={geo} fill={point?colors[tone]:"var(--land)"} stroke="var(--canvas)" strokeWidth={0.45}>
                    <title>{point ? point.label+" · "+point.count+" "+units : geo.properties?.name}</title>
                  </Geography>
                  {point && <Marker coordinates={geoCentroid(geo)}>
                    <circle r={(2+tone)/position.zoom} fill="var(--ink)" stroke="var(--canvas)" strokeWidth={0.7/position.zoom}>
                      <title>{point.label} · {point.count} {units}</title>
                    </circle>
                  </Marker>}
                </g>;
              })}
            </Geographies>
          </ZoomableGroup>
        </ComposableMap>
        {message && <p role="status" className="absolute top-2 left-3 bg-paper text-xs p-2 rounded">{message}</p>}
        <div className="absolute bottom-2 right-2 grid gap-1">
          {["Zoom in","Zoom out","Reset zoom"].map((label,i)=><button key={label} aria-label={label}
            className="bg-paper rounded-md border border-line w-7 h-7 text-sm"
            onClick={()=>setPosition(p=>i===2?initial:{...p,zoom:Math.min(16,Math.max(1,p.zoom*(i===0?2:0.5)))})}>{["+","−","⟳"][i]}</button>)}
        </div>
      </div>
      <footer className="flex flex-wrap items-center text-xs text-slate-400 gap-2 px-3 py-2 border-t border-line">
        <select className={control+" max-w-44"} aria-label="Country details" value={detail?.country??""} onChange={e=>select(e.target.value)}>
          <option value="">{points.length} countries</option>
          {points.map(p=><option value={p.country} key={p.country}>{p.label} · {p.count}</option>)}
        </select>
        <span className="flex items-center gap-1">1 {colors.map(c=><i key={c} className="rounded-sm w-3 h-2" style={{background:c}}/>)} {peak} {units}</span>
        {data && <span title={data.as_of?"Updated "+new Date(data.as_of).toLocaleString():""}>{data.unmapped} unmapped</span>}
        {layer==="infrastructure" && <a className="ml-auto text-cyan-400" title={"Country database "+(data?.release??"")} target="_blank" rel="noreferrer" href="https://db-ip.com">IP Geolocation by DB-IP</a>}
      </footer>
      {detail && <aside className="absolute right-0 inset-y-0 w-80 max-w-full bg-paper border-l border-line overflow-auto p-4 shadow-xl text-xs">
        <button className="float-right" onClick={()=>select("")} aria-label="Close country"><X size={18}/></button>
        <h2>{detail.label}</h2>
        <p className="text-slate-400 my-2">{detail.count} {units} · {layer==="infrastructure"?"Eligible IPs by hosting country. This does not identify attackers.":layer==="actors"?"Recorded attribution by last sighting.":"Reported targets, not confirmed victims."}</p>
        {detail.count>20 && <p>Showing 20 most recent</p>}
        {detail.examples.map(item=><Link key={item.id} href={layer==="infrastructure"?"/graph?focus="+item.id:(layer==="actors"?"/apts/":"/campaigns/")+item.id}
          className="block border-t border-line py-2 break-all hover:text-cyan-400">{item.name} ↗
          <span className="block text-slate-400">{item.source??"Source unknown"} · {item.date?.slice(0,10)??"Undated"}</span></Link>)}
      </aside>}
    </section>
  );
}
