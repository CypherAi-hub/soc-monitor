import { useMemo } from "react";
import { Link } from "react-router-dom";
import type { Alert, Host, PacketRecord } from "../../types";
import { SeverityBadge } from "../common/SeverityBadge";

interface Props {
  packet: PacketRecord | null;
  alerts: Alert[];
  hosts: Host[];
  onFilterChange: (filter: string) => void;
}

export function PacketCorrelationPanel({
  packet,
  alerts,
  hosts,
  onFilterChange,
}: Props) {
  const linkedAlerts = useMemo<Alert[]>(() => {
    if (!packet) return [];
    const ids = new Set(packet.relatedAlertIds);
    return alerts.filter((a) => ids.has(a.id));
  }, [packet, alerts]);

  const linkedHosts = useMemo<Host[]>(() => {
    if (!packet) return [];
    const ids = new Set(packet.relatedHostIds);
    // Also surface hosts whose IP matches the packet endpoints, since
    // relatedHostIds may be a subset.
    const extra = hosts.filter(
      (h) => h.ip === packet.sourceIp || h.ip === packet.destinationIp,
    );
    const byId = new Map<string, Host>();
    for (const h of hosts) if (ids.has(h.id)) byId.set(h.id, h);
    for (const h of extra) byId.set(h.id, h);
    return [...byId.values()];
  }, [packet, hosts]);

  if (!packet) {
    return (
      <div className="flex h-full items-center justify-center rounded-lg border border-[--color-border] bg-[--color-panel] p-6 text-center text-xs text-[--color-text-dim]">
        Select a packet to view correlated alerts and hosts.
      </div>
    );
  }

  const hasAny = linkedAlerts.length > 0 || linkedHosts.length > 0;

  return (
    <div className="flex h-full min-h-0 flex-col rounded-lg border border-[--color-border] bg-[--color-panel]">
      <header className="border-b border-[--color-border] px-3 py-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-[--color-text-dim]">
          Correlation
        </h3>
        <p className="mono text-[10px] text-[--color-muted]">
          Flow {packet.flowId}
        </p>
      </header>

      <div className="min-h-0 flex-1 space-y-3 overflow-auto p-3 text-sm">
        {!hasAny && (
          <p className="text-xs text-[--color-text-dim]">
            No correlated alerts or hosts for this packet.
          </p>
        )}

        {linkedAlerts.length > 0 && (
          <section>
            <h4 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              Linked alerts ({linkedAlerts.length})
            </h4>
            <ul className="space-y-1">
              {linkedAlerts.map((a) => (
                <li
                  key={a.id}
                  className="rounded border border-[--color-border] bg-[--color-panel-2] p-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <Link
                      to={`/alerts?id=${encodeURIComponent(a.id)}`}
                      className="block text-xs font-medium text-[--color-text] hover:text-[--color-accent]"
                    >
                      {a.title}
                    </Link>
                    <SeverityBadge severity={a.severity} />
                  </div>
                  <div className="mono mt-0.5 text-[10px] text-[--color-text-dim]">
                    {a.ruleId} · risk {a.riskScore}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}

        {linkedHosts.length > 0 && (
          <section>
            <h4 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              Linked hosts ({linkedHosts.length})
            </h4>
            <ul className="space-y-1">
              {linkedHosts.map((h) => (
                <li
                  key={h.id}
                  className="flex items-center justify-between gap-2 rounded border border-[--color-border] bg-[--color-panel-2] p-2"
                >
                  <div className="min-w-0">
                    <Link
                      to={`/hosts?id=${encodeURIComponent(h.id)}`}
                      className="block truncate text-xs font-medium text-[--color-text] hover:text-[--color-accent]"
                    >
                      {h.hostname}
                    </Link>
                    <div className="mono text-[10px] text-[--color-text-dim]">
                      {h.ip} · {h.role.replace(/_/g, " ")}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onFilterChange(`ip.addr == ${h.ip}`)}
                    className="shrink-0 rounded border border-[--color-border] px-2 py-0.5 text-[10px] text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
                    title={`Filter packets where ip.addr == ${h.ip}`}
                  >
                    Filter
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}

        <section>
          <h4 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
            Flow
          </h4>
          <div className="rounded border border-[--color-border] bg-[--color-panel-2] p-2 text-xs">
            <div className="mono break-all text-[--color-text-dim]">
              {packet.flowId}
            </div>
            <div className="mt-1.5 flex flex-wrap gap-2">
              <Link
                to={`/flows/${encodeURIComponent(packet.flowId)}`}
                className="rounded border border-[--color-accent]/40 bg-[--color-accent]/10 px-2 py-0.5 text-[10px] text-[--color-accent] hover:bg-[--color-accent]/20"
              >
                Follow Stream →
              </Link>
              <button
                type="button"
                onClick={() => onFilterChange(`flow.id == ${packet.flowId}`)}
                className="rounded border border-[--color-border] px-2 py-0.5 text-[10px] text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
              >
                View packets in this flow
              </button>
            </div>
          </div>
        </section>

        <section>
          <h4 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
            Quick filters
          </h4>
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() =>
                onFilterChange(
                  `alert == true and ip.addr == ${packet.sourceIp}`,
                )
              }
              className="mono rounded border border-[--color-border] bg-[--color-panel-2] px-2 py-0.5 text-[10px] text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              alerts for {packet.sourceIp}
            </button>
            <button
              type="button"
              onClick={() =>
                onFilterChange(`ip.addr == ${packet.destinationIp}`)
              }
              className="mono rounded border border-[--color-border] bg-[--color-panel-2] px-2 py-0.5 text-[10px] text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              all traffic to {packet.destinationIp}
            </button>
            <button
              type="button"
              onClick={() => onFilterChange(`protocol == ${packet.protocol}`)}
              className="mono rounded border border-[--color-border] bg-[--color-panel-2] px-2 py-0.5 text-[10px] text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              all {packet.protocol}
            </button>
          </div>
        </section>

        {packet.tags.length > 0 && (
          <section>
            <h4 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              Tags
            </h4>
            <div className="flex flex-wrap gap-1">
              {packet.tags.map((t) => (
                <span
                  key={t}
                  className="mono rounded border border-[--color-border] bg-[--color-panel-2] px-1.5 py-0.5 text-[10px] text-[--color-text-dim]"
                >
                  {t}
                </span>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
