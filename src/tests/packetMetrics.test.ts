import { describe, expect, it } from "vitest";
import { buildPacketSnapshot, packetsByDirection, packetsByProtocol, topPacketSources } from "../lib/packetMetrics";
import type { FlowRecord, PacketRecord } from "../types";

const basePacket = (overrides: Partial<PacketRecord>): PacketRecord => ({
  id: overrides.id ?? "p",
  number: overrides.number ?? 1,
  timestamp: new Date().toISOString(),
  sourceIp: "10.0.0.20",
  destinationIp: "203.0.113.77",
  protocol: "TCP",
  length: 100,
  direction: "internal_to_external",
  layers: [],
  riskScore: 10,
  relatedAlertIds: [],
  relatedHostIds: [],
  flowId: "flow-1",
  tags: [],
  ...overrides,
});

describe("packet metrics", () => {
  it("returns zero snapshot for empty packets", () => {
    const snap = buildPacketSnapshot([], []);
    expect(snap.totalPackets).toBe(0);
    expect(snap.totalFlows).toBe(0);
    expect(snap.averagePacketSize).toBe(0);
    expect(snap.topProtocol).toBeNull();
  });

  it("computes totals and top protocol", () => {
    const packets = [
      basePacket({ id: "a", protocol: "DNS", length: 200 }),
      basePacket({ id: "b", protocol: "DNS", length: 300 }),
      basePacket({ id: "c", protocol: "HTTP", length: 1000 }),
    ];
    const flows: FlowRecord[] = [];
    const snap = buildPacketSnapshot(packets, flows);
    expect(snap.totalPackets).toBe(3);
    expect(snap.totalBytesObserved).toBe(1500);
    expect(snap.averagePacketSize).toBe(500);
    expect(snap.topProtocol).toBe("DNS");
    expect(snap.dnsQueryCount).toBe(2);
    expect(snap.httpRequestCount).toBe(1);
  });

  it("counts packets linked to alerts and TCP SYN", () => {
    const packets = [
      basePacket({ id: "a", relatedAlertIds: ["alert-1"], tcpFlags: { syn: true } }),
      basePacket({ id: "b", relatedAlertIds: [], tcpFlags: { ack: true } }),
    ];
    const snap = buildPacketSnapshot(packets, []);
    expect(snap.packetsLinkedToAlerts).toBe(1);
    expect(snap.tcpSynCount).toBe(1);
  });

  it("groups by protocol", () => {
    const packets = [basePacket({ protocol: "DNS" }), basePacket({ protocol: "TCP" })];
    expect(packetsByProtocol(packets)).toEqual({ DNS: 1, TCP: 1 });
  });

  it("groups by direction", () => {
    const packets = [
      basePacket({ direction: "internal_to_external" }),
      basePacket({ direction: "external_to_internal" }),
    ];
    expect(packetsByDirection(packets).internal_to_external).toBe(1);
    expect(packetsByDirection(packets).external_to_internal).toBe(1);
  });

  it("ranks top sources", () => {
    const packets = [
      basePacket({ sourceIp: "10.0.0.20" }),
      basePacket({ sourceIp: "10.0.0.20" }),
      basePacket({ sourceIp: "10.0.0.21" }),
    ];
    expect(topPacketSources(packets, 5)[0]).toEqual({ ip: "10.0.0.20", count: 2 });
  });

  it("counts suspicious flows", () => {
    const flows: FlowRecord[] = [
      {
        id: "f1",
        startTime: "",
        endTime: "",
        sourceIp: "",
        destinationIp: "",
        protocol: "TCP",
        packetCount: 1,
        totalBytes: 1,
        riskScore: 80,
        relatedAlertIds: [],
        relatedHostIds: [],
        tags: [],
      },
      {
        id: "f2",
        startTime: "",
        endTime: "",
        sourceIp: "",
        destinationIp: "",
        protocol: "TCP",
        packetCount: 1,
        totalBytes: 1,
        riskScore: 10,
        relatedAlertIds: ["a"],
        relatedHostIds: [],
        tags: [],
      },
      {
        id: "f3",
        startTime: "",
        endTime: "",
        sourceIp: "",
        destinationIp: "",
        protocol: "TCP",
        packetCount: 1,
        totalBytes: 1,
        riskScore: 5,
        relatedAlertIds: [],
        relatedHostIds: [],
        tags: [],
      },
    ];
    expect(buildPacketSnapshot([], flows).suspiciousFlowsCount).toBe(2);
  });
});
