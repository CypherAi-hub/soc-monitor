import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { SocStateValue } from "../lib/state";
import type { FlowRecord } from "../types";
import { Panel } from "../components/common/Panel";
import { SearchInput } from "../components/common/SearchInput";
import { FlowTable } from "../components/flows/FlowTable";
import { getSuspiciousFlows, getTopConversations } from "../lib/flows";
import { classNames, formatBytes } from "../lib/utils";

interface Props {
  state: SocStateValue;
}

function truncateId(id: string): string {
  if (id.length <= 18) return id;
  return `${id.slice(0, 8)}…${id.slice(-6)}`;
}

function flowMatchesQuery(flow: FlowRecord, q: string): boolean {
  if (!q) return true;
  const haystack = [
    flow.id,
    flow.sourceIp,
    flow.destinationIp,
    flow.protocol,
    flow.tags.join(" "),
  ]
    .join(" ")
    .toLowerCase();
  return haystack.includes(q);
}

function MiniFlowRow({ flow, accent }: { flow: FlowRecord; accent: "neutral" | "danger" }) {
  const accentClass =
    accent === "danger"
      ? "border-l-2 border-l-red-500/60"
      : "border-l-2 border-l-[--color-accent]/40";
  return (
    <li className={classNames("rounded-md border border-[--color-border] bg-[--color-panel-2]", accentClass)}>
      <Link
        to={`/flows/${encodeURIComponent(flow.id)}`}
        className="block px-3 py-2 transition-colors hover:bg-[--color-panel]"
      >
        <div className="flex items-center justify-between gap-3">
          <div className="mono truncate text-xs text-[--color-text]" title={flow.id}>
            {truncateId(flow.id)}
          </div>
          <div className="mono shrink-0 text-[10px] tabular-nums text-[--color-text-dim]">
            {flow.packetCount} pkts · {formatBytes(flow.totalBytes)}
          </div>
        </div>
        <div className="mono mt-0.5 truncate text-[10px] text-[--color-text-dim]">
          {flow.sourceIp} → {flow.destinationIp}{" "}
          <span className="text-[--color-muted]">[{flow.protocol}]</span>
          {flow.relatedAlertIds.length > 0 && (
            <span className="ml-2 rounded border border-orange-500/40 bg-orange-500/15 px-1 text-orange-300">
              {flow.relatedAlertIds.length} alert{flow.relatedAlertIds.length === 1 ? "" : "s"}
            </span>
          )}
        </div>
      </Link>
    </li>
  );
}

export default function FlowsPage({ state }: Props) {
  const { flows } = state;
  const [query, setQuery] = useState("");
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [protocolFilter, setProtocolFilter] = useState<string>("all");

  const protocolOptions = useMemo(() => {
    const set = new Set<string>();
    for (const f of flows) set.add(f.protocol);
    return ["all", ...Array.from(set).sort()];
  }, [flows]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return flows.filter((f) => {
      if (suspiciousOnly && !(f.riskScore >= 60 || f.relatedAlertIds.length > 0)) return false;
      if (protocolFilter !== "all" && f.protocol !== protocolFilter) return false;
      if (!flowMatchesQuery(f, q)) return false;
      return true;
    });
  }, [flows, query, suspiciousOnly, protocolFilter]);

  const topConversations = useMemo(() => getTopConversations(flows, 5), [flows]);
  const suspiciousFlows = useMemo(() => getSuspiciousFlows(flows).slice(0, 5), [flows]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Flows</h1>
        <p className="text-sm text-[--color-text-dim]">
          {filtered.length} of {flows.length} flows · Wireshark-style conversation view over
          simulated packet metadata.
        </p>
      </div>

      <Panel title="Filters">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="md:col-span-2">
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">
              Search
            </label>
            <SearchInput
              value={query}
              onChange={setQuery}
              placeholder="flow id, IP, protocol, tag…"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wider text-[--color-text-dim]">
              Protocol
            </label>
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="w-full rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-sm capitalize focus:border-[--color-accent] focus:outline-none"
            >
              {protocolOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-end">
            <label className="flex cursor-pointer items-center gap-2 rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs text-[--color-text]">
              <input
                type="checkbox"
                checked={suspiciousOnly}
                onChange={(e) => setSuspiciousOnly(e.target.checked)}
                className="h-3.5 w-3.5"
              />
              <span>Suspicious only</span>
            </label>
          </div>
        </div>
      </Panel>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel title="Top conversations" subtitle="By packet count">
          {topConversations.length === 0 ? (
            <div className="text-xs text-[--color-text-dim]">No flows observed yet.</div>
          ) : (
            <ul className="space-y-2">
              {topConversations.map((f) => (
                <MiniFlowRow key={f.id} flow={f} accent="neutral" />
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Suspicious flows" subtitle="Risk ≥ 60 or linked to an alert">
          {suspiciousFlows.length === 0 ? (
            <div className="text-xs text-[--color-text-dim]">No suspicious flows.</div>
          ) : (
            <ul className="space-y-2">
              {suspiciousFlows.map((f) => (
                <MiniFlowRow key={f.id} flow={f} accent="danger" />
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <FlowTable flows={filtered} />
    </div>
  );
}
