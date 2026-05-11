import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Severity } from "../../types";

interface Props {
  data: Record<Severity, number>;
}

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const COLORS: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#38bdf8",
  info: "#94a3b8",
};

export function SeverityBarChart({ data }: Props) {
  const rows = ORDER.map((s) => ({ severity: s, count: data[s] }));
  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
          <XAxis dataKey="severity" tick={{ fill: "#9aa4bd", fontSize: 11 }} stroke="#1f2940" />
          <YAxis allowDecimals={false} tick={{ fill: "#9aa4bd", fontSize: 11 }} stroke="#1f2940" />
          <Tooltip
            contentStyle={{
              background: "#0f1524",
              border: "1px solid #2a3656",
              borderRadius: 6,
              fontSize: 12,
              color: "#e6ebf5",
            }}
            cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
          />
          <Bar dataKey="count" radius={[4, 4, 0, 0]}>
            {rows.map((r) => (
              <Cell key={r.severity} fill={COLORS[r.severity]} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
