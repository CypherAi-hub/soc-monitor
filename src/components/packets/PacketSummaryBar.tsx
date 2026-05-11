import type { SocStateValue } from "../../lib/state";
import { formatNumber } from "../../lib/utils";

interface Props {
  state: SocStateValue;
}

interface Stat {
  label: string;
  value: string;
  hint?: string;
  tone: "default" | "alert" | "warn";
}

const TONE_CLASS: Record<Stat["tone"], string> = {
  default: "border-[--color-border] bg-[--color-panel]",
  alert: "border-orange-500/40 bg-orange-500/[0.06]",
  warn: "border-amber-500/40 bg-amber-500/[0.05]",
};

const VALUE_CLASS: Record<Stat["tone"], string> = {
  default: "text-[--color-text]",
  alert: "text-orange-300",
  warn: "text-amber-200",
};

export function PacketSummaryBar({ state }: Props) {
  const m = state.packetMetrics;

  const stats: Stat[] = [
    {
      label: "Total packets",
      value: formatNumber(m.totalPackets),
      hint: m.topProtocol ? `top: ${m.topProtocol}` : undefined,
      tone: "default",
    },
    {
      label: "Active flows",
      value: formatNumber(m.totalFlows),
      hint: `avg ${formatNumber(m.averagePacketSize)} B`,
      tone: "default",
    },
    {
      label: "Suspicious flows",
      value: formatNumber(m.suspiciousFlowsCount),
      hint: "risk ≥ 60 or linked to alert",
      tone: m.suspiciousFlowsCount > 0 ? "warn" : "default",
    },
    {
      label: "Packets linked to alerts",
      value: formatNumber(m.packetsLinkedToAlerts),
      hint: `${formatNumber(m.tcpSynCount)} SYN · ${formatNumber(m.blockedConnectionPacketCount)} blocked`,
      tone: m.packetsLinkedToAlerts > 0 ? "alert" : "default",
    },
  ];

  return (
    <div className="flex items-stretch gap-3">
      <div className="flex items-center gap-2 rounded-lg border border-[--color-border] bg-[--color-panel] px-3 py-2 text-xs text-[--color-text-dim]">
        <span className="live-dot" aria-hidden />
        <span>{state.isLive ? "Live simulation" : "Paused"}</span>
      </div>
      <div className="grid flex-1 grid-cols-2 gap-3 md:grid-cols-4">
        {stats.map((s) => (
          <div
            key={s.label}
            className={`rounded-lg border px-3 py-2 ${TONE_CLASS[s.tone]}`}
          >
            <div className="text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              {s.label}
            </div>
            <div className={`mono text-xl font-semibold tabular-nums ${VALUE_CLASS[s.tone]}`}>
              {s.value}
            </div>
            {s.hint && (
              <div className="mono text-[10px] text-[--color-muted]">{s.hint}</div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
