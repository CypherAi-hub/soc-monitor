import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip, Legend } from "recharts";

interface Props {
  data: Record<string, number>;
}

const COLORS = ["#22d3ee", "#f97316", "#a78bfa", "#34d399", "#f59e0b", "#60a5fa", "#f472b6"];

export function ProtocolPieChart({ data }: Props) {
  const rows = Object.entries(data)
    .map(([protocol, count]) => ({ protocol, count }))
    .sort((a, b) => b.count - a.count);
  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={rows}
            dataKey="count"
            nameKey="protocol"
            innerRadius={42}
            outerRadius={72}
            paddingAngle={2}
            stroke="#0f1524"
          >
            {rows.map((row, i) => (
              <Cell key={row.protocol} fill={COLORS[i % COLORS.length]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              background: "#0f1524",
              border: "1px solid #2a3656",
              borderRadius: 6,
              fontSize: 12,
              color: "#e6ebf5",
            }}
          />
          <Legend wrapperStyle={{ fontSize: 12, color: "#9aa4bd" }} />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}
