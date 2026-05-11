import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { SocStateValue } from "../../lib/state";
import { Panel } from "../common/Panel";
import { SearchInput } from "../common/SearchInput";
import { EmptyState } from "../common/EmptyState";
import { formatRelative } from "../../lib/utils";
import { buildHostFilterExpression } from "../../lib/packetCorrelation";
import type { Host, HostStatus } from "../../types";

interface Props {
  state: SocStateValue;
}

const STATUS_TONE: Record<HostStatus, string> = {
  online: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  degraded: "text-amber-200 border-amber-500/40 bg-amber-500/10",
  offline: "text-red-300 border-red-500/40 bg-red-500/10",
  unknown: "text-slate-300 border-slate-500/40 bg-slate-500/10",
};

export function HostsPage({ state }: Props) {
  const { hosts } = state;
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<HostStatus | "all">("all");
  const [sort, setSort] = useState<"risk" | "alerts" | "hostname">("risk");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    let rows = hosts.filter((h) => {
      if (statusFilter !== "all" && h.status !== statusFilter) return false;
      if (!q) return true;
      const haystack = [h.hostname, h.ip, h.os, h.role, h.owner, h.mac].join(" ").toLowerCase();
      return haystack.includes(q);
    });
    if (sort === "risk") rows = [...rows].sort((a, b) => b.riskScore - a.riskScore);
    else if (sort === "alerts") rows = [...rows].sort((a, b) => b.activeAlerts - a.activeAlerts);
    else rows = [...rows].sort((a, b) => a.hostname.localeCompare(b.hostname));
    return rows;
  }, [hosts, query, statusFilter, sort]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Host Inventory</h1>
        <p className="text-sm text-[--color-text-dim]">{filtered.length} hosts visible</p>
      </div>

      <Panel title="Filters">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="md:col-span-2">
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">Search</label>
            <SearchInput value={query} onChange={setQuery} placeholder="hostname, IP, OS, owner…" />
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">Status</label>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as HostStatus | "all")}
              className="w-full rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm capitalize focus:border-[--color-accent] focus:outline-none"
            >
              {(["all", "online", "degraded", "offline", "unknown"] as const).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="mt-3 flex items-center gap-2 text-xs text-[--color-text-dim]">
          <span>Sort:</span>
          {(["risk", "alerts", "hostname"] as const).map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => setSort(s)}
              className={
                sort === s
                  ? "rounded border border-[--color-accent] bg-[--color-accent]/10 px-2 py-0.5 text-[--color-accent]"
                  : "rounded border border-[--color-border] px-2 py-0.5 hover:border-[--color-accent] hover:text-[--color-accent]"
              }
            >
              {s}
            </button>
          ))}
        </div>
      </Panel>

      {filtered.length === 0 ? (
        <EmptyState title="No hosts match your filters" />
      ) : (
        <Panel bodyClassName="p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-[--color-border] text-left text-[10px] uppercase tracking-widest text-[--color-text-dim]">
                  <th className="px-4 py-2">Hostname</th>
                  <th className="px-4 py-2">IP</th>
                  <th className="px-4 py-2">Role</th>
                  <th className="px-4 py-2">OS</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Open Ports</th>
                  <th className="px-4 py-2 text-right">Risk</th>
                  <th className="px-4 py-2 text-right">Alerts</th>
                  <th className="px-4 py-2 text-right">Last Seen</th>
                  <th className="px-4 py-2">Owner</th>
                  <th className="px-4 py-2">Investigate</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((h) => (
                  <HostRow key={h.id} host={h} />
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}

function HostRow({ host }: { host: Host }) {
  return (
    <tr className="border-b border-[--color-border] hover:bg-[--color-panel-2]">
      <td className="px-4 py-2 font-medium">{host.hostname}</td>
      <td className="px-4 py-2 mono text-xs">{host.ip}</td>
      <td className="px-4 py-2 text-xs uppercase tracking-wider text-[--color-text-dim]">{host.role.replace(/_/g, " ")}</td>
      <td className="px-4 py-2 text-xs">{host.os}</td>
      <td className="px-4 py-2">
        <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] uppercase tracking-widest ${STATUS_TONE[host.status]}`}>
          {host.status}
        </span>
      </td>
      <td className="px-4 py-2 mono text-xs text-[--color-text-dim]">
        {host.openPorts.length === 0 ? "—" : host.openPorts.join(", ")}
      </td>
      <td className="px-4 py-2 text-right mono">{host.riskScore}</td>
      <td className="px-4 py-2 text-right">
        {host.activeAlerts > 0 ? (
          <span className="rounded border border-orange-500/40 bg-orange-500/10 px-1.5 py-0.5 text-xs text-orange-300">
            {host.activeAlerts}
          </span>
        ) : (
          <span className="text-xs text-[--color-muted]">0</span>
        )}
      </td>
      <td className="px-4 py-2 text-right text-xs text-[--color-text-dim]">{formatRelative(host.lastSeen)}</td>
      <td className="px-4 py-2 text-xs text-[--color-text-dim]">{host.owner}</td>
      <td className="px-4 py-2">
        <Link
          to={`/packets?filter=${encodeURIComponent(buildHostFilterExpression(host))}`}
          className="text-xs text-[--color-accent] hover:underline"
          aria-label={`View packets for ${host.hostname}`}
        >
          Packets →
        </Link>
      </td>
    </tr>
  );
}
