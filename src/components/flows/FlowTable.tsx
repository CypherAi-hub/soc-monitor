import { Link } from "react-router-dom";
import type { FlowRecord } from "../../types";
import { EmptyState } from "../common/EmptyState";
import { formatBytes } from "../../lib/utils";

interface Props {
  flows: FlowRecord[];
}

function RiskPill({ score }: { score: number }) {
  const tone =
    score >= 80
      ? "bg-red-500/15 text-red-300 border-red-500/40"
      : score >= 60
        ? "bg-orange-500/15 text-orange-300 border-orange-500/40"
        : score >= 40
          ? "bg-amber-500/15 text-amber-200 border-amber-500/40"
          : score >= 20
            ? "bg-sky-500/15 text-sky-300 border-sky-500/40"
            : "bg-slate-500/15 text-slate-300 border-slate-500/40";
  return (
    <span className={`mono inline-block rounded border px-1.5 py-0.5 text-[10px] tabular-nums ${tone}`}>
      {score}
    </span>
  );
}

function AlertCount({ count }: { count: number }) {
  if (count === 0) {
    return <span className="text-[--color-muted]">—</span>;
  }
  return (
    <span className="mono inline-block rounded border border-orange-500/40 bg-orange-500/15 px-1.5 py-0.5 text-[10px] tabular-nums text-orange-300">
      {count}
    </span>
  );
}

function durationLabel(startIso: string, endIso: string): string {
  const start = new Date(startIso).getTime();
  const end = new Date(endIso).getTime();
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return "—";
  const sec = Math.max(0, Math.round((end - start) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (min < 60) return remSec === 0 ? `${min}m` : `${min}m ${remSec}s`;
  const hr = Math.floor(min / 60);
  const remMin = min % 60;
  return remMin === 0 ? `${hr}h` : `${hr}h ${remMin}m`;
}

function truncateId(id: string): string {
  if (id.length <= 18) return id;
  return `${id.slice(0, 8)}…${id.slice(-6)}`;
}

export function FlowTable({ flows }: Props) {
  if (flows.length === 0) {
    return <EmptyState title="No flows match these filters" />;
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-[--color-border] bg-[--color-panel]">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-[--color-border] text-left text-[10px] uppercase tracking-widest text-[--color-text-dim]">
            <th className="px-4 py-2">Flow ID</th>
            <th className="px-4 py-2">Src</th>
            <th className="px-4 py-2">Dst</th>
            <th className="px-4 py-2">Proto</th>
            <th className="px-4 py-2 text-right">Pkts</th>
            <th className="px-4 py-2 text-right">Bytes</th>
            <th className="px-4 py-2 text-right">Duration</th>
            <th className="px-4 py-2 text-right">Risk</th>
            <th className="px-4 py-2 text-right">Alerts</th>
          </tr>
        </thead>
        <tbody>
          {flows.map((f) => (
            <tr
              key={f.id}
              className="border-b border-[--color-border] transition-colors last:border-b-0 hover:bg-[--color-panel-2]"
            >
              <td className="px-4 py-2">
                <Link
                  to={`/flows/${encodeURIComponent(f.id)}`}
                  title={f.id}
                  className="mono text-xs text-[--color-text] hover:text-[--color-accent]"
                >
                  {truncateId(f.id)}
                </Link>
              </td>
              <td className="mono px-4 py-2 text-xs text-[--color-text-dim]">
                {f.sourceIp}
                {f.sourcePort !== undefined && (
                  <span className="text-[--color-muted]">:{f.sourcePort}</span>
                )}
              </td>
              <td className="mono px-4 py-2 text-xs text-[--color-text-dim]">
                {f.destinationIp}
                {f.destinationPort !== undefined && (
                  <span className="text-[--color-muted]">:{f.destinationPort}</span>
                )}
              </td>
              <td className="mono px-4 py-2 text-xs text-[--color-text-dim]">{f.protocol}</td>
              <td className="mono px-4 py-2 text-right tabular-nums">{f.packetCount}</td>
              <td className="mono px-4 py-2 text-right text-xs tabular-nums text-[--color-text-dim]">
                {formatBytes(f.totalBytes)}
              </td>
              <td className="mono px-4 py-2 text-right text-xs tabular-nums text-[--color-text-dim]">
                {durationLabel(f.startTime, f.endTime)}
              </td>
              <td className="px-4 py-2 text-right">
                <RiskPill score={f.riskScore} />
              </td>
              <td className="px-4 py-2 text-right">
                <AlertCount count={f.relatedAlertIds.length} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
