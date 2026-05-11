import { useMemo } from "react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { FlowRecord, PacketRecord } from "../../types";
import { Panel } from "../common/Panel";
import { getFlowTimeline } from "../../lib/flows";
import { formatTime } from "../../lib/utils";

interface Props {
  flow: FlowRecord;
  packets: PacketRecord[];
}

export function FlowTimeline({ flow, packets }: Props) {
  const buckets = useMemo(() => getFlowTimeline(flow, packets), [flow, packets]);

  const chartData = useMemo(
    () =>
      buckets.map((b) => ({
        bucket: formatTime(b.bucket),
        count: b.count,
      })),
    [buckets],
  );

  return (
    <Panel
      title="Flow timeline"
      subtitle="Packet counts grouped into 10-second buckets"
    >
      {buckets.length <= 1 ? (
        <div className="flex items-center justify-between rounded-md border border-dashed border-[--color-border] bg-[--color-panel-2] px-4 py-6">
          <div>
            <div className="text-sm font-medium text-[--color-text]">
              Flow lasted under 10 seconds
            </div>
            <div className="text-xs text-[--color-text-dim]">
              {buckets[0]?.count ?? 0} packets observed in a single bucket
            </div>
          </div>
          <div className="mono rounded border border-[--color-border] bg-[--color-panel] px-3 py-1.5 text-xs tabular-nums text-[--color-text]">
            {buckets[0]?.count ?? 0}
          </div>
        </div>
      ) : (
        <div className="h-56 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={chartData} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
              <defs>
                <linearGradient id="flowTimelineGradient" x1="0" y1="0" x2="0" y2="1">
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
                fill="url(#flowTimelineGradient)"
                name="Packets"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </Panel>
  );
}
