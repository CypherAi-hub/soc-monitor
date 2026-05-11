import { useMemo } from "react";
import type { SocStateValue } from "../../lib/state";
import { MetricCard } from "../common/MetricCard";
import { Panel } from "../common/Panel";
import { SeverityBadge } from "../common/SeverityBadge";
import { EventsOverTimeChart } from "../charts/EventsOverTimeChart";
import { SeverityBarChart } from "../charts/SeverityBarChart";
import { ProtocolPieChart } from "../charts/ProtocolPieChart";
import {
  countBySeverity,
  eventsByProtocol,
  eventsOverTime,
  topDestinationPorts,
  topSourceIps,
} from "../../lib/metrics";
import { buildAnalystSummary, buildTimeline } from "../../lib/incidentTimeline";
import { formatBytes, formatNumber, formatRelative } from "../../lib/utils";
import { Link } from "react-router-dom";

interface Props {
  state: SocStateValue;
}

export function DashboardPage({ state }: Props) {
  const { events, alerts, hosts, metrics, packetMetrics, flows } = state;

  const sev = useMemo(() => countBySeverity(alerts), [alerts]);
  const protoData = useMemo(() => eventsByProtocol(events), [events]);
  const eotData = useMemo(() => eventsOverTime(events), [events]);
  const topSources = useMemo(() => topSourceIps(events, 5), [events]);
  const topPorts = useMemo(() => topDestinationPorts(events, 5), [events]);
  const timeline = useMemo(() => buildTimeline(alerts, events, 8), [alerts, events]);
  const summary = useMemo(() => buildAnalystSummary(alerts, events, hosts.length), [alerts, events, hosts.length]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Dashboard</h1>
        <p className="text-sm text-[--color-text-dim]">
          Real-time-style posture across {formatNumber(metrics.totalEvents)} simulated events and{" "}
          {metrics.monitoredHosts} monitored hosts.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-4 md:grid-cols-4 lg:grid-cols-4">
        <MetricCard label="Network Events" value={formatNumber(metrics.totalEvents)} hint="Last simulated window" />
        <MetricCard
          label="Active Alerts"
          value={formatNumber(metrics.openAlerts + metrics.acknowledgedAlerts)}
          hint={`${formatNumber(metrics.openAlerts)} open · ${formatNumber(metrics.acknowledgedAlerts)} ack`}
          tone={metrics.openAlerts > 0 ? "high" : "default"}
        />
        <MetricCard
          label="Critical Incidents"
          value={formatNumber(metrics.criticalAlerts)}
          hint={`${formatNumber(metrics.highAlerts)} high · ${formatNumber(metrics.mediumAlerts)} med`}
          tone={metrics.criticalAlerts > 0 ? "critical" : "default"}
        />
        <MetricCard label="Monitored Hosts" value={formatNumber(metrics.monitoredHosts)} hint="Inventory snapshot" />
        <MetricCard label="Suspicious Sources" value={formatNumber(metrics.suspiciousSources)} hint="Risk score ≥ 50" tone="medium" />
        <MetricCard label="Avg Risk Score" value={metrics.averageRiskScore.toFixed(1)} hint="Across alerts/events" />
        <MetricCard label="Data Transferred" value={formatBytes(metrics.totalBytes)} hint="Sum of event bytes" />
        <MetricCard label="Rules Enabled" value={formatNumber(metrics.rulesEnabled)} hint="Detection engine" tone="good" />
      </div>

      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <MetricCard
          label="Packets Observed"
          value={formatNumber(packetMetrics.totalPackets)}
          hint={`avg ${formatBytes(packetMetrics.averagePacketSize)} / packet`}
        />
        <MetricCard
          label="Active Flows"
          value={formatNumber(packetMetrics.totalFlows)}
          hint={`top protocol: ${packetMetrics.topProtocol ?? "—"}`}
        />
        <MetricCard
          label="Suspicious Flows"
          value={formatNumber(packetMetrics.suspiciousFlowsCount)}
          hint="Risk ≥ 60 or alert-linked"
          tone={packetMetrics.suspiciousFlowsCount > 0 ? "high" : "default"}
        />
        <MetricCard
          label="Packets Linked to Alerts"
          value={formatNumber(packetMetrics.packetsLinkedToAlerts)}
          hint={`${formatNumber(packetMetrics.tcpSynCount)} TCP SYN`}
          tone={packetMetrics.packetsLinkedToAlerts > 0 ? "medium" : "default"}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Events over time" subtitle="Last 30 minutes (simulated)" className="lg:col-span-2">
          <EventsOverTimeChart data={eotData} />
        </Panel>
        <Panel title="Alerts by severity" subtitle="Current snapshot">
          <SeverityBarChart data={sev} />
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Protocol distribution" subtitle="Across observed events">
          <ProtocolPieChart data={protoData} />
        </Panel>
        <Panel title="Top source IPs" subtitle="By event volume">
          <ul className="divide-y divide-[--color-border]">
            {topSources.map((row) => (
              <li key={row.ip} className="flex items-center justify-between py-2 text-sm">
                <span className="mono text-[--color-text]">{row.ip}</span>
                <span className="mono text-[--color-text-dim]">{formatNumber(row.count)}</span>
              </li>
            ))}
            {topSources.length === 0 && <li className="py-4 text-center text-xs text-[--color-text-dim]">No data</li>}
          </ul>
        </Panel>
        <Panel title="Top destination ports" subtitle="By event volume">
          <ul className="divide-y divide-[--color-border]">
            {topPorts.map((row) => (
              <li key={row.port} className="flex items-center justify-between py-2 text-sm">
                <span className="mono text-[--color-text]">:{row.port}</span>
                <span className="mono text-[--color-text-dim]">{formatNumber(row.count)}</span>
              </li>
            ))}
            {topPorts.length === 0 && <li className="py-4 text-center text-xs text-[--color-text-dim]">No data</li>}
          </ul>
        </Panel>
      </div>

      <Panel
        title="Top suspicious flows"
        subtitle="From the packet investigation layer"
        actions={
          <Link to="/flows" className="text-xs text-[--color-accent] hover:underline">
            Open Flows view →
          </Link>
        }
      >
        <ul className="divide-y divide-[--color-border]">
          {flows
            .filter((f) => f.riskScore >= 60 || f.relatedAlertIds.length > 0)
            .sort((a, b) => b.riskScore - a.riskScore)
            .slice(0, 5)
            .map((f) => (
              <li key={f.id} className="flex items-center justify-between py-2 text-sm">
                <div className="min-w-0 flex-1">
                  <Link to={`/flows/${f.id}`} className="mono text-[--color-text] hover:text-[--color-accent]">
                    {f.sourceIp}
                    {f.sourcePort !== undefined && <span className="text-[--color-muted]">:{f.sourcePort}</span>}
                    {" → "}
                    {f.destinationIp}
                    {f.destinationPort !== undefined && <span className="text-[--color-muted]">:{f.destinationPort}</span>}
                  </Link>
                  <div className="text-xs text-[--color-text-dim]">
                    {f.protocol} · {formatNumber(f.packetCount)} packets · {formatBytes(f.totalBytes)} ·{" "}
                    {f.relatedAlertIds.length > 0 ? `${f.relatedAlertIds.length} alert(s)` : "no linked alerts"}
                  </div>
                </div>
                <span className="ml-3 mono text-sm text-[--color-text]">{f.riskScore}</span>
              </li>
            ))}
          {flows.filter((f) => f.riskScore >= 60 || f.relatedAlertIds.length > 0).length === 0 && (
            <li className="py-4 text-center text-xs text-[--color-text-dim]">No suspicious flows in this window</li>
          )}
        </ul>
      </Panel>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel
          title="Recent incidents"
          subtitle="Detection + analyst events"
          className="lg:col-span-2"
          actions={
            <Link to="/alerts" className="text-xs text-[--color-accent] hover:underline">
              View all alerts →
            </Link>
          }
        >
          <ul className="space-y-3">
            {timeline.map((item) => (
              <li key={item.id} className="flex items-start gap-3 text-sm">
                <span className="mt-1 inline-block h-2 w-2 shrink-0 rounded-full bg-[--color-accent]" aria-hidden />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    {item.severity && <SeverityBadge severity={item.severity} />}
                    <span className="truncate font-medium">{item.title}</span>
                    <span className="ml-auto text-xs text-[--color-text-dim] mono">{formatRelative(item.timestamp)}</span>
                  </div>
                  <div className="mt-0.5 truncate text-xs text-[--color-text-dim]">{item.detail}</div>
                </div>
              </li>
            ))}
            {timeline.length === 0 && (
              <li className="text-center text-xs text-[--color-text-dim]">No incidents yet</li>
            )}
          </ul>
        </Panel>

        <Panel title="Analyst summary" subtitle="Auto-generated, deterministic">
          <p className="text-sm leading-relaxed text-[--color-text]">{summary}</p>
        </Panel>
      </div>
    </div>
  );
}
