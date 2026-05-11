import type { Alert, IncidentTimelineItem, NetworkEvent } from "../types";

export function buildTimeline(alerts: Alert[], events: NetworkEvent[], limit = 12): IncidentTimelineItem[] {
  const items: IncidentTimelineItem[] = [];
  for (const a of alerts) {
    items.push({
      id: `tl-alert-${a.id}`,
      timestamp: a.timestamp,
      kind: "alert_created",
      title: a.title,
      detail: `${a.severity.toUpperCase()} • ${a.category} • src ${a.sourceIp ?? "n/a"} → dst ${a.destinationIp ?? "n/a"}`,
      severity: a.severity,
      refId: a.id,
    });
    if (a.status === "acknowledged") {
      items.push({
        id: `tl-ack-${a.id}`,
        timestamp: a.timestamp,
        kind: "alert_acknowledged",
        title: `Acknowledged: ${a.title}`,
        detail: `Analyst acknowledged ${a.ruleId}`,
        severity: a.severity,
        refId: a.id,
      });
    }
    if (a.status === "resolved") {
      items.push({
        id: `tl-res-${a.id}`,
        timestamp: a.timestamp,
        kind: "alert_resolved",
        title: `Resolved: ${a.title}`,
        detail: `Resolution recorded for ${a.ruleId}`,
        severity: a.severity,
        refId: a.id,
      });
    }
  }
  const exfilCandidates = events
    .filter((e) => e.tags.includes("exfiltration_candidate"))
    .slice(0, 3);
  for (const e of exfilCandidates) {
    items.push({
      id: `tl-xfer-${e.id}`,
      timestamp: e.timestamp,
      kind: "data_transfer_observed",
      title: "Large data transfer observed",
      detail: `${e.host ?? e.sourceIp} → ${e.destinationIp} • ${(e.bytes / 1_000_000).toFixed(0)} MB`,
      severity: "high",
      refId: e.id,
    });
  }
  items.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  return items.slice(0, limit);
}

export function buildAnalystSummary(alerts: Alert[], events: NetworkEvent[], hostsCount: number): string {
  const open = alerts.filter((a) => a.status === "open").length;
  const high = alerts.filter((a) => a.severity === "high" || a.severity === "critical").length;
  const portScans = alerts.filter((a) => a.ruleId === "RULE-001-PORT-SCAN").length;
  const bruteForces = alerts.filter((a) => a.ruleId === "RULE-002-BRUTE-FORCE").length;
  const callbacks = alerts.filter((a) => a.ruleId === "RULE-005-MALWARE-CALLBACK").length;
  const suspiciousSources = new Set(
    events.filter((e) => e.riskScore >= 50).map((e) => e.sourceIp)
  ).size;

  const parts: string[] = [];
  parts.push(
    `Over the last simulated monitoring window, the system observed ${events.length.toLocaleString()} events across ${hostsCount} hosts.`
  );
  parts.push(
    `${open} alerts remain open, including ${high} of high or critical severity.`
  );
  if (portScans > 0) parts.push(`${portScans} port-scan pattern${portScans === 1 ? "" : "s"} were detected.`);
  if (bruteForces > 0) parts.push(`${bruteForces} brute-force login pattern${bruteForces === 1 ? "" : "s"} were detected.`);
  if (callbacks > 0) parts.push(`${callbacks} simulated malware callback${callbacks === 1 ? "" : "s"} matched the demo threat intel list.`);
  parts.push(`${suspiciousSources} distinct source IPs exceeded the 50-point risk threshold.`);
  parts.push(
    "Recommended next steps: validate source IP reputation, review authentication logs for affected services, and confirm whether outbound transfers were expected."
  );
  return parts.join(" ");
}
