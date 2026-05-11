// Timeline replay mode — analyst scrubs through the simulated 30-minute
// event window. The window has a start (oldest event in the dataset),
// an end (newest), and a current "playhead" time. When replay is active
// the SOC state filters events/alerts/packets/flows to those whose
// timestamp is <= playhead.

import type {
  Alert,
  FlowRecord,
  Host,
  NetworkEvent,
  PacketRecord,
} from "../types";

export interface ReplayWindow {
  startMs: number;
  endMs: number;
}

export function computeReplayWindow(events: NetworkEvent[]): ReplayWindow {
  if (events.length === 0) {
    const now = Date.now();
    return { startMs: now - 30 * 60 * 1000, endMs: now };
  }
  let min = Infinity;
  let max = -Infinity;
  for (const e of events) {
    const t = new Date(e.timestamp).getTime();
    if (t < min) min = t;
    if (t > max) max = t;
  }
  return { startMs: min, endMs: max };
}

export function filterEventsUpTo(events: NetworkEvent[], playheadMs: number): NetworkEvent[] {
  return events.filter((e) => new Date(e.timestamp).getTime() <= playheadMs);
}

export function filterAlertsUpTo(alerts: Alert[], playheadMs: number): Alert[] {
  return alerts.filter((a) => new Date(a.timestamp).getTime() <= playheadMs);
}

export function filterPacketsUpTo(packets: PacketRecord[], playheadMs: number): PacketRecord[] {
  return packets.filter((p) => new Date(p.timestamp).getTime() <= playheadMs);
}

export function filterFlowsUpTo(flows: FlowRecord[], playheadMs: number): FlowRecord[] {
  // A flow becomes visible the moment its first packet would have arrived.
  return flows.filter((f) => new Date(f.startTime).getTime() <= playheadMs);
}

export function recomputeHostAlertCounts(hosts: Host[], filteredAlerts: Alert[]): Host[] {
  const counts = new Map<string, number>();
  for (const a of filteredAlerts) {
    if (a.status === "resolved" || a.status === "false_positive") continue;
    if (a.destinationIp) counts.set(a.destinationIp, (counts.get(a.destinationIp) ?? 0) + 1);
    if (a.sourceIp) counts.set(a.sourceIp, (counts.get(a.sourceIp) ?? 0) + 1);
  }
  return hosts.map((h) => ({ ...h, activeAlerts: counts.get(h.ip) ?? 0 }));
}

export function formatPlayhead(playheadMs: number): string {
  const d = new Date(playheadMs);
  return d.toLocaleTimeString("en-US", { hour12: false });
}

export function playheadProgressPct(window: ReplayWindow, playheadMs: number): number {
  if (window.endMs <= window.startMs) return 100;
  const pct = ((playheadMs - window.startMs) / (window.endMs - window.startMs)) * 100;
  return Math.max(0, Math.min(100, pct));
}
