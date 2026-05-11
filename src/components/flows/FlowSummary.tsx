import type { FlowRecord, PacketRecord } from "../../types";
import { Panel } from "../common/Panel";
import { formatBytes, formatDateTime } from "../../lib/utils";
import { summarizeFlow } from "../../lib/flows";

interface Props {
  flow: FlowRecord;
  packets: PacketRecord[];
}

function riskTone(score: number): string {
  if (score >= 80) return "text-red-300";
  if (score >= 60) return "text-orange-300";
  if (score >= 40) return "text-amber-200";
  if (score >= 20) return "text-sky-300";
  return "text-slate-300";
}

function Cell({ label, value, valueClass }: { label: string; value: string; valueClass?: string }) {
  return (
    <div className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-2">
      <div className="text-[10px] uppercase tracking-wider text-[--color-text-dim]">{label}</div>
      <div className={`mono mt-0.5 text-sm tabular-nums text-[--color-text] ${valueClass ?? ""}`}>{value}</div>
    </div>
  );
}

export function FlowSummary({ flow, packets }: Props) {
  const srcDisplay =
    flow.sourcePort !== undefined ? `${flow.sourceIp}:${flow.sourcePort}` : flow.sourceIp;
  const dstDisplay =
    flow.destinationPort !== undefined
      ? `${flow.destinationIp}:${flow.destinationPort}`
      : flow.destinationIp;

  const analystSummary = summarizeFlow(flow, packets);

  return (
    <Panel title="Flow summary" subtitle={`${formatDateTime(flow.startTime)} → ${formatDateTime(flow.endTime)}`}>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
        <Cell label="Source" value={srcDisplay} />
        <Cell label="Destination" value={dstDisplay} />
        <Cell label="Protocol" value={flow.protocol} />
        <Cell label="Packets" value={String(flow.packetCount)} />
        <Cell label="Total bytes" value={formatBytes(flow.totalBytes)} />
        <Cell label="Risk score" value={String(flow.riskScore)} valueClass={riskTone(flow.riskScore)} />
      </div>
      <p className="mono mt-3 text-xs text-[--color-text-dim]">{analystSummary}</p>
      {flow.tags.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {flow.tags.map((t) => (
            <span
              key={t}
              className="mono rounded border border-[--color-border] bg-[--color-panel-2] px-1.5 py-0.5 text-[10px] text-[--color-text-dim]"
            >
              {t}
            </span>
          ))}
        </div>
      )}
    </Panel>
  );
}
