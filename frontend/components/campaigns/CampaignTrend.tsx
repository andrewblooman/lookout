"use client";

import { format, parseISO } from "date-fns";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useCampaignTrend } from "@/lib/hooks/useQuery";

const label = (month: unknown) => format(parseISO(String(month)), "MMM yyyy");

export function CampaignTrend({ filters }: { filters: Record<string, string> }) {
  const { years, ...rest } = filters;
  const months = 12 * Number(years ?? 1);
  const { data, isError } = useCampaignTrend({ ...rest, months: String(months) });
  const total = data?.reduce((n, d) => n + d.count, 0);
  return (
    <figure className="space-y-1">
      <figcaption className="flex justify-between text-xs text-slate-400">
        <span>New campaigns per month</span>
        <span>{total !== undefined && `${total} in ${months} months`}</span>
      </figcaption>
      {isError ? (
        <p role="alert" className="text-xs">Could not load the trend.</p>
      ) : (
        <div className="h-28 text-xs">
          {data && (
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} title="New campaigns per month">
                <CartesianGrid vertical={false} stroke="var(--line)" />
                <XAxis dataKey="month" tickFormatter={(m) => format(parseISO(m), "MMM yy")} minTickGap={24}
                  tick={{ fill: "var(--subtle)" }} tickLine={false} axisLine={{ stroke: "var(--line)" }} />
                <YAxis width={24} allowDecimals={false} tickCount={3} tick={{ fill: "var(--subtle)" }} tickLine={false} axisLine={false} />
                <Tooltip labelFormatter={label} formatter={(n) => [n, "Campaigns"]} cursor={{ stroke: "var(--subtle)" }}
                  contentStyle={{ background: "var(--paper)", border: "1px solid var(--line)", borderRadius: 8 }}
                  labelStyle={{ color: "var(--ink)" }} itemStyle={{ color: "var(--ink)" }} />
                <Line dataKey="count" type="linear" stroke="var(--signal)" strokeWidth={2} dot={false}
                  activeDot={{ r: 4, stroke: "var(--canvas)", strokeWidth: 2 }} isAnimationActive={false} />
              </LineChart>
            </ResponsiveContainer>
          )}
        </div>
      )}
      <table className="sr-only">
        <caption>New campaigns per month, by start or report date</caption>
        <thead><tr><th scope="col">Month</th><th scope="col">Campaigns</th></tr></thead>
        <tbody>{data?.map((d) => <tr key={d.month}><th scope="row">{label(d.month)}</th><td>{d.count}</td></tr>)}</tbody>
      </table>
    </figure>
  );
}
