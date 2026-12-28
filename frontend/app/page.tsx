"use client";

import { useState } from "react";
import { Briefing } from "@/components/dashboard/Briefing";
import { MapCard } from "@/components/dashboard/MapCard";
import { NewsCard } from "@/components/dashboard/NewsCard";
import { TrendingAttacksCard } from "@/components/dashboard/TrendingAttacksCard";
import { CVECard } from "@/components/dashboard/CVECard";

export default function DashboardPage() {
  const [global, setGlobal] = useState(false);
  return (
    <div className="briefing p-4 lg:p-7 min-h-full">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <div><div className="eyebrow">LOOKOUT / INTELLIGENCE</div><h1 className="text-3xl font-semibold tracking-tight mt-1">Threat overview</h1></div>
        <div className="switcher">{["Organisation", "Global"].map((label,i) =>
          <button key={label} aria-pressed={global === Boolean(i)} onClick={() => setGlobal(Boolean(i))}>{label}</button>)}</div>
      </header>
      {!global ? <Briefing /> : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 auto-rows-[410px]">
          <MapCard /><NewsCard /><TrendingAttacksCard /><CVECard />
        </div>
      )}
    </div>
  );
}
