import { useMemo, useState } from "react";
import type { SocStateValue } from "../../lib/state";
import { Panel } from "../common/Panel";
import { SearchInput } from "../common/SearchInput";
import { EmptyState } from "../common/EmptyState";
import { formatBytes, formatRelative } from "../../lib/utils";

interface Props {
  state: SocStateValue;
}

const EVENT_TYPE_OPTIONS = [
  "all",
  "connection_attempt",
  "dns_query",
  "http_request",
  "tls_connection",
  "failed_login",
  "data_transfer",
  "malware_callback_simulated",
  "blocked_connection",
  "unusual_protocol",
];

export function EventsPage({ state }: Props) {
  const { events, alerts } = state;
  const [query, setQuery] = useState("");
  const [type, setType] = useState<string>("all");
  const [minRisk, setMinRisk] = useState<number>(0);
  const [limit, setLimit] = useState<number>(150);

  const eventToAlert = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of alerts) {
      for (const eid of a.eventIds ?? []) {
        if (!map.has(eid)) map.set(eid, a.id);
      }
    }
    return map;
  }, [alerts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events
      .filter((e) => {
        if (type !== "all" && e.eventType !== type) return false;
        if (e.riskScore < minRisk) return false;
        if (!q) return true;
        const haystack = [
          e.sourceIp,
          e.destinationIp,
          e.protocol,
          String(e.port ?? ""),
          e.eventType,
          e.host ?? "",
          e.domain ?? "",
          e.tags.join(" "),
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(q);
      })
      .slice(0, limit);
  }, [events, query, type, minRisk, limit]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Event Stream</h1>
        <p className="text-sm text-[--color-text-dim]">
          Showing {filtered.length} of {events.length} simulated network events.
        </p>
      </div>

      <Panel title="Filters">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="md:col-span-2">
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">Search</label>
            <SearchInput value={query} onChange={setQuery} placeholder="IP, host, domain, tag…" />
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">Event type</label>
            <select
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="w-full rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm capitalize focus:border-[--color-accent] focus:outline-none"
            >
              {EVENT_TYPE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt.replace(/_/g, " ")}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">
              Min risk: <span className="mono text-[--color-text]">{minRisk}</span>
            </label>
            <input
              type="range"
              min={0}
              max={100}
              step={5}
              value={minRisk}
              onChange={(e) => setMinRisk(Number(e.target.value))}
              className="w-full accent-[--color-accent]"
              aria-label="Minimum risk score"
            />
          </div>
        </div>
        <div className="mt-3 flex items-center gap-2 text-xs text-[--color-text-dim]">
          <span>Show:</span>
          {[50, 150, 500, 2000].map((n) => (
            <button
              key={n}
              type="button"
              onClick={() => setLimit(n)}
              className={
                limit === n
                  ? "rounded border border-[--color-accent] bg-[--color-accent]/10 px-2 py-0.5 text-[--color-accent]"
                  : "rounded border border-[--color-border] px-2 py-0.5 hover:border-[--color-accent] hover:text-[--color-accent]"
              }
            >
              {n}
            </button>
          ))}
        </div>
      </Panel>

      {filtered.length === 0 ? (
        <EmptyState title="No events match your filters" />
      ) : (
        <Panel bodyClassName="p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-[--color-border] text-left text-[10px] uppercase tracking-widest text-[--color-text-dim]">
                  <th className="px-4 py-2">Time</th>
                  <th className="px-4 py-2">Source</th>
                  <th className="px-4 py-2">Destination</th>
                  <th className="px-4 py-2">Proto</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2 text-right">Bytes</th>
                  <th className="px-4 py-2 text-right">Risk</th>
                  <th className="px-4 py-2">Tags</th>
                  <th className="px-4 py-2">Alert</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((e) => {
                  const linked = eventToAlert.get(e.id);
                  return (
                    <tr key={e.id} className="border-b border-[--color-border] hover:bg-[--color-panel-2]">
                      <td className="px-4 py-1.5 mono text-xs text-[--color-text-dim] whitespace-nowrap">{formatRelative(e.timestamp)}</td>
                      <td className="px-4 py-1.5 mono text-xs whitespace-nowrap">{e.sourceIp}</td>
                      <td className="px-4 py-1.5 mono text-xs whitespace-nowrap">
                        {e.destinationIp}
                        {e.port !== undefined && <span className="text-[--color-muted]">:{e.port}</span>}
                      </td>
                      <td className="px-4 py-1.5 text-xs">{e.protocol}</td>
                      <td className="px-4 py-1.5 text-xs">{e.eventType.replace(/_/g, " ")}</td>
                      <td className="px-4 py-1.5 text-right mono text-xs">{formatBytes(e.bytes)}</td>
                      <td className="px-4 py-1.5 text-right mono text-xs">
                        <RiskPill score={e.riskScore} />
                      </td>
                      <td className="px-4 py-1.5">
                        <div className="flex flex-wrap gap-1">
                          {e.tags.slice(0, 3).map((t) => (
                            <span key={t} className="rounded border border-[--color-border] bg-[--color-panel-2] px-1.5 py-0.5 text-[10px] text-[--color-text-dim]">
                              {t}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="px-4 py-1.5">
                        {linked ? (
                          <span className="rounded border border-orange-500/40 bg-orange-500/10 px-1.5 py-0.5 text-[10px] text-orange-300">
                            triggered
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
        </Panel>
      )}
    </div>
  );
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
  return <span className={`inline-block rounded border px-1.5 py-0.5 ${tone}`}>{score}</span>;
}
