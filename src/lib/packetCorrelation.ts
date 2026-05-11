import type { Alert, FlowRecord, Host, PacketRecord } from "../types";

export interface AlertPacketLink {
  alertId: string;
  packetIds: string[];
  flowIds: string[];
}

export function packetsForAlert(alertId: string, packets: PacketRecord[]): PacketRecord[] {
  return packets.filter((p) => p.relatedAlertIds.includes(alertId));
}

export function packetsForHost(host: Host, packets: PacketRecord[]): PacketRecord[] {
  return packets.filter((p) => p.sourceIp === host.ip || p.destinationIp === host.ip);
}

export function flowsForHost(host: Host, flows: FlowRecord[]): FlowRecord[] {
  return flows.filter((f) => f.sourceIp === host.ip || f.destinationIp === host.ip);
}

export function flowsForAlert(alertId: string, flows: FlowRecord[]): FlowRecord[] {
  return flows.filter((f) => f.relatedAlertIds.includes(alertId));
}

export function alertPacketLinks(alerts: Alert[], packets: PacketRecord[]): AlertPacketLink[] {
  return alerts.map((a) => {
    const linkedPackets = packetsForAlert(a.id, packets);
    const flowIds = Array.from(new Set(linkedPackets.map((p) => p.flowId)));
    return { alertId: a.id, packetIds: linkedPackets.map((p) => p.id), flowIds };
  });
}

export function buildAlertFilterExpression(alert: Alert): string {
  const parts: string[] = ["alert == true"];
  if (alert.sourceIp) parts.push(`ip.addr == ${alert.sourceIp}`);
  if (alert.destinationIp) parts.push(`ip.addr == ${alert.destinationIp}`);
  // ip.addr matches src or dst — joining with `or` to widen the lens.
  if (parts.length === 1) return parts[0];
  return `${parts[0]} and (${parts.slice(1).join(" or ")})`;
}

export function buildHostFilterExpression(host: Host): string {
  return `ip.addr == ${host.ip}`;
}
