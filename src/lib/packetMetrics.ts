import type { FlowRecord, PacketDirection, PacketProtocol, PacketRecord } from "../types";

export interface PacketMetricsSnapshot {
  totalPackets: number;
  totalFlows: number;
  averagePacketSize: number;
  totalBytesObserved: number;
  packetsLinkedToAlerts: number;
  suspiciousFlowsCount: number;
  dnsQueryCount: number;
  httpRequestCount: number;
  tlsConnectionCount: number;
  tcpSynCount: number;
  blockedConnectionPacketCount: number;
  topProtocol: PacketProtocol | null;
}

export function packetsByProtocol(packets: PacketRecord[]): Record<string, number> {
  const acc: Record<string, number> = {};
  for (const p of packets) acc[p.protocol] = (acc[p.protocol] ?? 0) + 1;
  return acc;
}

export function packetsByDirection(packets: PacketRecord[]): Record<PacketDirection, number> {
  const acc: Record<PacketDirection, number> = {
    internal_to_internal: 0,
    internal_to_external: 0,
    external_to_internal: 0,
    external_to_external: 0,
  };
  for (const p of packets) acc[p.direction] += 1;
  return acc;
}

export function topPacketSources(packets: PacketRecord[], limit = 5): { ip: string; count: number }[] {
  const acc = new Map<string, number>();
  for (const p of packets) acc.set(p.sourceIp, (acc.get(p.sourceIp) ?? 0) + 1);
  return [...acc.entries()]
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

export function topPacketDestinations(packets: PacketRecord[], limit = 5): { ip: string; count: number }[] {
  const acc = new Map<string, number>();
  for (const p of packets) acc.set(p.destinationIp, (acc.get(p.destinationIp) ?? 0) + 1);
  return [...acc.entries()]
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

export function topPacketPorts(packets: PacketRecord[], limit = 5): { port: number; count: number }[] {
  const acc = new Map<number, number>();
  for (const p of packets) {
    if (p.destinationPort !== undefined) acc.set(p.destinationPort, (acc.get(p.destinationPort) ?? 0) + 1);
  }
  return [...acc.entries()]
    .map(([port, count]) => ({ port, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

export function highestRiskPackets(packets: PacketRecord[], limit = 5): PacketRecord[] {
  return [...packets].sort((a, b) => b.riskScore - a.riskScore).slice(0, limit);
}

export function buildPacketSnapshot(packets: PacketRecord[], flows: FlowRecord[]): PacketMetricsSnapshot {
  let bytes = 0;
  let linked = 0;
  let dnsCount = 0;
  let httpCount = 0;
  let tlsCount = 0;
  let synCount = 0;
  let blockedCount = 0;
  for (const p of packets) {
    bytes += p.length;
    if (p.relatedAlertIds.length > 0) linked += 1;
    if (p.protocol === "DNS") dnsCount += 1;
    if (p.protocol === "HTTP") httpCount += 1;
    if (p.protocol === "TLS" || p.protocol === "HTTPS") tlsCount += 1;
    if (p.tcpFlags?.syn) synCount += 1;
    if (p.tags.includes("firewall_block") || p.tcpFlags?.rst) blockedCount += 1;
  }

  const proto = packetsByProtocol(packets);
  let topProto: PacketProtocol | null = null;
  let topCount = 0;
  for (const [name, count] of Object.entries(proto)) {
    if (count > topCount) {
      topCount = count;
      topProto = name as PacketProtocol;
    }
  }

  return {
    totalPackets: packets.length,
    totalFlows: flows.length,
    averagePacketSize: packets.length === 0 ? 0 : Math.round(bytes / packets.length),
    totalBytesObserved: bytes,
    packetsLinkedToAlerts: linked,
    suspiciousFlowsCount: flows.filter((f) => f.riskScore >= 60 || f.relatedAlertIds.length > 0).length,
    dnsQueryCount: dnsCount,
    httpRequestCount: httpCount,
    tlsConnectionCount: tlsCount,
    tcpSynCount: synCount,
    blockedConnectionPacketCount: blockedCount,
    topProtocol: topProto,
  };
}
