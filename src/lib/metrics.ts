import type {
  Alert,
  AlertStatus,
  Host,
  MetricsSnapshot,
  NetworkEvent,
  Severity,
} from "../types";

export function countBySeverity(alerts: Alert[]): Record<Severity, number> {
  const acc: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const a of alerts) acc[a.severity] += 1;
  return acc;
}

export function countByStatus(alerts: Alert[]): Record<AlertStatus, number> {
  const acc: Record<AlertStatus, number> = {
    open: 0,
    acknowledged: 0,
    resolved: 0,
    false_positive: 0,
  };
  for (const a of alerts) acc[a.status] += 1;
  return acc;
}

export function eventsByProtocol(events: NetworkEvent[]): Record<string, number> {
  const acc: Record<string, number> = {};
  for (const e of events) {
    acc[e.protocol] = (acc[e.protocol] ?? 0) + 1;
  }
  return acc;
}

export function topSourceIps(events: NetworkEvent[], limit = 5): Array<{ ip: string; count: number }> {
  const acc = new Map<string, number>();
  for (const e of events) acc.set(e.sourceIp, (acc.get(e.sourceIp) ?? 0) + 1);
  return Array.from(acc.entries())
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

export function topDestinationPorts(
  events: NetworkEvent[],
  limit = 5
): Array<{ port: number; count: number }> {
  const acc = new Map<number, number>();
  for (const e of events) {
    if (e.port === undefined) continue;
    acc.set(e.port, (acc.get(e.port) ?? 0) + 1);
  }
  return Array.from(acc.entries())
    .map(([port, count]) => ({ port, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

export function averageRiskScore(items: Array<{ riskScore: number }>): number {
  if (items.length === 0) return 0;
  const total = items.reduce((sum, x) => sum + x.riskScore, 0);
  return Math.round((total / items.length) * 10) / 10;
}

export function totalBytes(events: NetworkEvent[]): number {
  let total = 0;
  for (const e of events) total += e.bytes;
  return total;
}

export function eventsOverTime(
  events: NetworkEvent[],
  buckets = 12,
  windowMs = 30 * 60 * 1000
): Array<{ bucket: string; count: number }> {
  if (events.length === 0) return [];
  const now = Date.now();
  const slice = windowMs / buckets;
  const counts = new Array(buckets).fill(0);
  for (const e of events) {
    const age = now - new Date(e.timestamp).getTime();
    if (age < 0 || age > windowMs) continue;
    const idx = Math.min(buckets - 1, Math.floor(age / slice));
    counts[buckets - 1 - idx] += 1;
  }
  return counts.map((count, i) => {
    const bucketStart = new Date(now - (buckets - i) * slice);
    return {
      bucket: bucketStart.toLocaleTimeString("en-US", {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
      }),
      count,
    };
  });
}

export function hostRiskDistribution(hosts: Host[]): Array<{ bucket: string; count: number }> {
  const buckets = [
    { label: "0–25", min: 0, max: 25 },
    { label: "26–50", min: 26, max: 50 },
    { label: "51–75", min: 51, max: 75 },
    { label: "76–100", min: 76, max: 100 },
  ];
  return buckets.map((b) => ({
    bucket: b.label,
    count: hosts.filter((h) => h.riskScore >= b.min && h.riskScore <= b.max).length,
  }));
}

export function buildSnapshot(
  events: NetworkEvent[],
  alerts: Alert[],
  hosts: Host[],
  rulesEnabled: number
): MetricsSnapshot {
  const sev = countBySeverity(alerts);
  const status = countByStatus(alerts);
  const suspiciousSources = new Set(
    events.filter((e) => (e.riskScore ?? 0) >= 50).map((e) => e.sourceIp)
  ).size;
  return {
    totalEvents: events.length,
    totalAlerts: alerts.length,
    openAlerts: status.open,
    acknowledgedAlerts: status.acknowledged,
    resolvedAlerts: status.resolved,
    criticalAlerts: sev.critical,
    highAlerts: sev.high,
    mediumAlerts: sev.medium,
    lowAlerts: sev.low,
    monitoredHosts: hosts.length,
    suspiciousSources,
    averageRiskScore: averageRiskScore(alerts.length > 0 ? alerts : events),
    totalBytes: totalBytes(events),
    rulesEnabled,
    lastUpdated: new Date().toISOString(),
  };
}
