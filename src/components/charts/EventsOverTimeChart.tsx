import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

interface Props {
  data: Array<{ bucket: string; count: number }>;
}

export function EventsOverTimeChart({ data }: Props) {
  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
          <defs>
            <linearGradient id="evtGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.5} />
              <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
            </linearGradient>
          </defs>
          <XAxis dataKey="bucket" tick={{ fill: "#9aa4bd", fontSize: 11 }} stroke="#1f2940" />
          <YAxis allowDecimals={false} tick={{ fill: "#9aa4bd", fontSize: 11 }} stroke="#1f2940" />
          <Tooltip
            contentStyle={{
              background: "#0f1524",
              border: "1px solid #2a3656",
              borderRadius: 6,
              fontSize: 12,
              color: "#e6ebf5",
            }}
            cursor={{ stroke: "#22d3ee", strokeOpacity: 0.4 }}
          />
          <Area
            type="monotone"
            dataKey="count"
            stroke="#22d3ee"
            strokeWidth={2}
            fill="url(#evtGradient)"
            name="Events"
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
