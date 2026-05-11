import { useMemo } from "react";
import { Link, useParams } from "react-router-dom";
import type { SocStateValue } from "../lib/state";
import type { Alert, Host, PacketRecord, Severity } from "../types";
import { Panel } from "../components/common/Panel";
import { EmptyState } from "../components/common/EmptyState";
import { SeverityBadge } from "../components/common/SeverityBadge";
import { NotesPanel } from "../components/common/NotesPanel";
import { FlowSummary } from "../components/flows/FlowSummary";
import { FollowStream } from "../components/flows/FollowStream";
import { FlowTimeline } from "../components/flows/FlowTimeline";
import { getPacketsForFlow } from "../lib/flows";
import { formatTime, severityWeight } from "../lib/utils";

interface Props {
  state: SocStateValue;
}

function highestSeverity(alerts: Alert[]): Severity | null {
  if (alerts.length === 0) return null;
  let best: Severity = "info";
  for (const a of alerts) {
    if (severityWeight(a.severity) > severityWeight(best)) best = a.severity;
  }
  return best;
}

function PacketsTable({ packets }: { packets: PacketRecord[] }) {
  if (packets.length === 0) {
    return <div className="text-xs text-[--color-text-dim]">No packets associated with this flow.</div>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-[--color-border] text-left text-[10px] uppercase tracking-widest text-[--color-text-dim]">
            <th className="px-3 py-2 text-right">#</th>
            <th className="px-3 py-2">Time</th>
            <th className="px-3 py-2">Proto</th>
            <th className="px-3 py-2 text-right">Length</th>
            <th className="px-3 py-2">Info</th>
          </tr>
        </thead>
        <tbody>
          {packets.map((p) => (
            <tr
              key={p.id}
              className="border-b border-[--color-border] transition-colors last:border-b-0 hover:bg-[--color-panel-2]"
            >
              <td className="mono px-3 py-1.5 text-right text-xs tabular-nums text-[--color-text-dim]">
                {p.number}
              </td>
              <td className="mono px-3 py-1.5 text-xs tabular-nums text-[--color-text-dim]">
                {formatTime(p.timestamp)}
              </td>
              <td className="mono px-3 py-1.5 text-xs text-[--color-text-dim]">{p.protocol}</td>
              <td className="mono px-3 py-1.5 text-right text-xs tabular-nums text-[--color-text-dim]">
                {p.length}
              </td>
              <td className="mono px-3 py-1.5 text-xs text-[--color-text]">
                {p.info ?? p.layers[p.layers.length - 1]?.summary ?? "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RelatedAlerts({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) {
    return <div className="text-xs text-[--color-text-dim]">No alerts linked to this flow.</div>;
  }
  const sorted = [...alerts].sort(
    (a, b) => severityWeight(b.severity) - severityWeight(a.severity),
  );
  return (
    <ul className="space-y-2">
      {sorted.map((a) => (
        <li
          key={a.id}
          className="flex items-start justify-between gap-3 rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-2"
        >
          <div className="min-w-0">
            <div className="text-sm font-medium text-[--color-text]">{a.title}</div>
            <div className="mono text-[10px] text-[--color-text-dim]">
              {a.ruleId} · {a.category}
            </div>
          </div>
          <SeverityBadge severity={a.severity} />
        </li>
      ))}
    </ul>
  );
}

function RelatedHosts({ hosts }: { hosts: Host[] }) {
  if (hosts.length === 0) {
    return <div className="text-xs text-[--color-text-dim]">No hosts linked to this flow.</div>;
  }
  return (
    <ul className="space-y-2">
      {hosts.map((h) => (
        <li
          key={h.id}
          className="flex items-center justify-between gap-3 rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-2"
        >
          <div className="min-w-0">
            <div className="text-sm font-medium text-[--color-text]">{h.hostname}</div>
            <div className="mono text-[10px] text-[--color-text-dim]">{h.ip}</div>
          </div>
          <span className="mono rounded border border-[--color-border] bg-[--color-panel] px-2 py-0.5 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
            {h.role.replace(/_/g, " ")}
          </span>
        </li>
      ))}
    </ul>
  );
}

export default function FlowDetailPage({ state }: Props) {
  const params = useParams<{ flowId: string }>();
  const flowId = params.flowId ?? "";

  const flow = useMemo(() => state.flows.find((f) => f.id === flowId) ?? null, [state.flows, flowId]);

  const packets = useMemo(
    () => (flow ? getPacketsForFlow(flow.id, state.packets) : []),
    [flow, state.packets],
  );

  const relatedAlerts = useMemo(() => {
    if (!flow) return [];
    const ids = new Set(flow.relatedAlertIds);
    return state.alerts.filter((a) => ids.has(a.id));
  }, [flow, state.alerts]);

  const relatedHosts = useMemo(() => {
    if (!flow) return [];
    const ids = new Set(flow.relatedHostIds);
    return state.hosts.filter((h) => ids.has(h.id) || h.ip === flow.sourceIp || h.ip === flow.destinationIp);
  }, [flow, state.hosts]);

  if (!flow) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Flow detail</h1>
          <p className="text-sm text-[--color-text-dim]">
            <Link to="/flows" className="hover:text-[--color-accent]">
              ← Back to flows
            </Link>
          </p>
        </div>
        <EmptyState
          title="Flow not found"
          hint={
            flowId
              ? `No flow with id "${flowId}" exists in the current dataset.`
              : "No flow id was provided."
          }
        />
      </div>
    );
  }

  const topSeverity = highestSeverity(relatedAlerts);

  const packetExplorerHref = `/packets?filter=${encodeURIComponent(`flow.id == ${flow.id}`)}`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-semibold tracking-tight">Flow</h1>
            <span
              className="mono truncate rounded border border-[--color-border] bg-[--color-panel-2] px-2 py-0.5 text-xs text-[--color-text]"
              title={flow.id}
            >
              {flow.id}
            </span>
            {topSeverity && <SeverityBadge severity={topSeverity} />}
          </div>
          <p className="mt-1 text-sm text-[--color-text-dim]">
            <Link to="/flows" className="hover:text-[--color-accent]">
              ← Back to flows
            </Link>
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Link
            to={packetExplorerHref}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            View in Packet Explorer
          </Link>
        </div>
      </div>

      <FlowSummary flow={flow} packets={packets} />

      <FollowStream flow={flow} packets={packets} />

      <Panel title="Analyst notes" subtitle="Local to this browser" bodyClassName="px-4 pb-4 pt-0">
        <NotesPanel kind="flow" refId={flow.id} />
      </Panel>

      <FlowTimeline flow={flow} packets={packets} />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel title="Related alerts" subtitle={`${relatedAlerts.length} linked`}>
          <RelatedAlerts alerts={relatedAlerts} />
        </Panel>
        <Panel title="Related hosts" subtitle={`${relatedHosts.length} linked`}>
          <RelatedHosts hosts={relatedHosts} />
        </Panel>
      </div>

      <Panel title="Packets in this flow" subtitle={`${packets.length} packets`}>
        <PacketsTable packets={packets} />
      </Panel>
    </div>
  );
}
