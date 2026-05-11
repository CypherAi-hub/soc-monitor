import { useMemo } from "react";
import type { PacketRecord } from "../../types";
import { EmptyState } from "../common/EmptyState";
import { classNames, formatNumber, formatTime } from "../../lib/utils";

interface Props {
  packets: PacketRecord[];
  totalCount: number;
  selectedId: string | null;
  onSelect: (id: string) => void;
  maxVisible?: number;
}

const DEFAULT_MAX = 500;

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

function endpoint(ip: string, port?: number) {
  if (port === undefined) return ip;
  return (
    <>
      <span>{ip}</span>
      <span className="text-[--color-muted]">:{port}</span>
    </>
  );
}

export function PacketList({
  packets,
  totalCount,
  selectedId,
  onSelect,
  maxVisible = DEFAULT_MAX,
}: Props) {
  const visible = useMemo(() => packets.slice(0, maxVisible), [packets, maxVisible]);
  const truncated = packets.length > visible.length;

  if (packets.length === 0) {
    return (
      <EmptyState
        title="No packets match this filter"
        hint="Try clearing the filter, or example: protocol == DNS, risk >= 70, ip.addr == 10.0.0.20"
      />
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col rounded-lg border border-[--color-border] bg-[--color-panel]">
      <div className="flex items-center justify-between gap-2 border-b border-[--color-border] px-3 py-2 text-xs text-[--color-text-dim]">
        <div>
          Showing{" "}
          <span className="mono text-[--color-text]">{formatNumber(visible.length)}</span> of{" "}
          <span className="mono text-[--color-text]">{formatNumber(totalCount)}</span> packets
          {truncated && (
            <span className="ml-2 text-[--color-muted]">
              (capped at {formatNumber(maxVisible)} — narrow the filter to see more)
            </span>
          )}
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full text-sm" role="grid" aria-label="Packet list">
          <thead className="sticky top-0 z-10 bg-[--color-panel]">
            <tr className="border-b border-[--color-border] text-left text-[10px] uppercase tracking-widest text-[--color-text-dim]">
              <th className="px-3 py-2">No.</th>
              <th className="px-3 py-2">Time</th>
              <th className="px-3 py-2">Source</th>
              <th className="px-3 py-2">Destination</th>
              <th className="px-3 py-2">Protocol</th>
              <th className="px-3 py-2 text-right">Length</th>
              <th className="px-3 py-2">Info</th>
              <th className="px-3 py-2 text-right">Risk</th>
              <th className="px-3 py-2">Alerts</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((p) => {
              const selected = p.id === selectedId;
              return (
                <tr
                  key={p.id}
                  role="row"
                  aria-selected={selected}
                  onClick={() => onSelect(p.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSelect(p.id);
                    }
                  }}
                  tabIndex={0}
                  className={classNames(
                    "cursor-pointer border-b border-[--color-border] outline-none transition-colors",
                    selected
                      ? "bg-[--color-accent]/[0.08] ring-1 ring-inset ring-[--color-accent]"
                      : "hover:bg-[--color-panel-2] focus:bg-[--color-panel-2]"
                  )}
                >
                  <td className="mono whitespace-nowrap px-3 py-1.5 text-xs text-[--color-text-dim] tabular-nums">
                    {p.number}
                  </td>
                  <td className="mono whitespace-nowrap px-3 py-1.5 text-xs text-[--color-text-dim]">
                    {formatTime(p.timestamp)}
                  </td>
                  <td className="mono whitespace-nowrap px-3 py-1.5 text-xs">
                    {endpoint(p.sourceIp, p.sourcePort)}
                  </td>
                  <td className="mono whitespace-nowrap px-3 py-1.5 text-xs">
                    {endpoint(p.destinationIp, p.destinationPort)}
                  </td>
                  <td className="px-3 py-1.5 text-xs">
                    <span className="mono rounded border border-[--color-border] bg-[--color-panel-2] px-1.5 py-0.5 text-[10px] text-[--color-text-dim]">
                      {p.protocol}
                    </span>
                  </td>
                  <td className="mono px-3 py-1.5 text-right text-xs tabular-nums text-[--color-text-dim]">
                    {formatNumber(p.length)}
                  </td>
                  <td className="px-3 py-1.5 text-xs text-[--color-text-dim]">
                    <span className="line-clamp-1 block max-w-[26rem]">
                      {p.info ?? "—"}
                    </span>
                  </td>
                  <td className="px-3 py-1.5 text-right">
                    <RiskPill score={p.riskScore} />
                  </td>
                  <td className="px-3 py-1.5">
                    {p.relatedAlertIds.length > 0 ? (
                      <span className="mono inline-flex items-center rounded border border-orange-500/40 bg-orange-500/10 px-1.5 py-0.5 text-[10px] text-orange-300 tabular-nums">
                        ⚠ {p.relatedAlertIds.length}
                      </span>
                    ) : (
                      <span className="text-[10px] text-[--color-muted]">—</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
