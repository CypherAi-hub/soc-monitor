import { describe, expect, it } from "vitest";
import type { Alert, Host, NetworkEvent } from "../types";
import {
  buildPacketsFromEvent,
  buildRawHex,
  correlatePacketsToAlerts,
  correlatePacketsToHosts,
  derivePacketDirection,
  generateMockPackets,
  sortPacketsByNumber,
} from "../lib/packets";
import { createRng, generateDataset } from "../lib/mockData";

function eventBase(overrides: Partial<NetworkEvent>): NetworkEvent {
  return {
    id: "evt-base",
    timestamp: new Date("2026-01-01T00:00:00Z").toISOString(),
    sourceIp: "10.0.0.20",
    destinationIp: "203.0.113.77",
    protocol: "TCP",
    port: 443,
    bytes: 1500,
    packets: 1,
    eventType: "connection_attempt",
    riskScore: 30,
    tags: [],
    ...overrides,
  };
}

describe("packets module — determinism", () => {
  it("same seed + same events produce identical packet ids and counts", () => {
    const ds = generateDataset({ seed: 7, events: 60, bursts: false });
    const a = generateMockPackets(ds.events, [], ds.hosts, { seed: 99 });
    const b = generateMockPackets(ds.events, [], ds.hosts, { seed: 99 });
    expect(a.length).toBe(b.length);
    expect(a.map((p) => p.id)).toEqual(b.map((p) => p.id));
    expect(a.map((p) => p.flowId)).toEqual(b.map((p) => p.flowId));
  });
});

describe("packets module — expansion", () => {
  it("produces more packets than input events because events expand", () => {
    const ds = generateDataset({ seed: 11, events: 80, bursts: true });
    const packets = generateMockPackets(ds.events, [], ds.hosts);
    expect(packets.length).toBeGreaterThan(ds.events.length);
  });
});

describe("packets module — protocol shaping", () => {
  it("dns_query event produces a packet with a Domain Name System layer", () => {
    const ev = eventBase({
      id: "evt-dns",
      protocol: "DNS",
      port: 53,
      eventType: "dns_query",
      domain: "suspicious-c2-demo.example",
      sourceIp: "10.0.1.45",
      destinationIp: "10.0.0.1",
    });
    const rng = createRng(1);
    const packets = buildPacketsFromEvent(ev, [], [], rng, 1);
    expect(packets).toHaveLength(1);
    const dnsLayer = packets[0].layers.find((l) => l.name === "Domain Name System");
    expect(dnsLayer).toBeDefined();
    const qry = dnsLayer?.fields.find((f) => f.key === "dns.qry.name");
    expect(qry?.value).toBe("suspicious-c2-demo.example");
    expect(qry?.suspicious).toBe(true);
  });

  it("connection_attempt event produces a packet with tcpFlags.syn === true", () => {
    const ev = eventBase({
      id: "evt-conn",
      eventType: "connection_attempt",
    });
    const rng = createRng(2);
    const packets = buildPacketsFromEvent(ev, [], [], rng, 1);
    expect(packets[0].tcpFlags?.syn).toBe(true);
  });
});

describe("packets module — flow ID stability", () => {
  it("flow id is identical for both directions of the same conversation", () => {
    const fwd = eventBase({
      id: "evt-fwd",
      sourceIp: "10.0.0.20",
      destinationIp: "203.0.113.77",
      port: 443,
      protocol: "TCP",
      eventType: "connection_attempt",
    });
    const rev = eventBase({
      id: "evt-rev",
      sourceIp: "203.0.113.77",
      destinationIp: "10.0.0.20",
      port: 443,
      protocol: "TCP",
      eventType: "connection_attempt",
    });
    const rng = createRng(3);
    const fwdPkts = buildPacketsFromEvent(fwd, [], [], rng, 1);
    const revPkts = buildPacketsFromEvent(rev, [], [], rng, 100);
    expect(fwdPkts[0].flowId).toBe(revPkts[0].flowId);
  });
});

describe("packets module — correlation", () => {
  it("correlatePacketsToAlerts populates relatedAlertIds when IPs and time match", () => {
    const ev = eventBase({
      id: "evt-alert",
      sourceIp: "10.0.0.20",
      destinationIp: "203.0.113.77",
      eventType: "malware_callback_simulated",
      protocol: "HTTPS",
      port: 443,
      domain: "suspicious-c2-demo.example",
      timestamp: new Date("2026-01-01T00:00:00Z").toISOString(),
    });
    const alert: Alert = {
      id: "alert-1",
      timestamp: new Date("2026-01-01T00:01:00Z").toISOString(),
      title: "C2 callback",
      description: "Mock",
      severity: "critical",
      status: "open",
      sourceIp: "10.0.0.20",
      destinationIp: "203.0.113.77",
      protocol: "HTTPS",
      port: 443,
      ruleId: "RULE-MOCK",
      category: "c2",
      riskScore: 90,
      evidence: [],
      recommendedAction: "Investigate",
      eventIds: [ev.id],
    };
    const rng = createRng(4);
    const built = buildPacketsFromEvent(ev, [alert], [], rng, 1);
    const correlated = correlatePacketsToAlerts(built, [alert]);
    expect(correlated.every((p) => p.relatedAlertIds.includes("alert-1"))).toBe(true);
  });

  it("correlatePacketsToHosts populates relatedHostIds when packet IP matches a host IP", () => {
    const ev = eventBase({
      id: "evt-host",
      sourceIp: "10.0.0.20",
      destinationIp: "203.0.113.77",
      eventType: "connection_attempt",
    });
    const host: Host = {
      id: "host-web",
      hostname: "web-01",
      ip: "10.0.0.20",
      mac: "00:11:22:33:44:55",
      role: "web_server",
      os: "Ubuntu",
      status: "online",
      lastSeen: new Date().toISOString(),
      openPorts: [22, 80, 443],
      riskScore: 10,
      activeAlerts: 0,
      owner: "secops",
    };
    const rng = createRng(5);
    const built = buildPacketsFromEvent(ev, [], [host], rng, 1);
    const correlated = correlatePacketsToHosts(built, [host]);
    expect(correlated[0].relatedHostIds).toContain("host-web");
  });
});

describe("packets module — raw hex + direction + sort", () => {
  it("buildRawHex returns a deterministic lowercase hex string of the right shape", () => {
    const a = buildRawHex("seed", 16);
    const b = buildRawHex("seed", 16);
    expect(a).toBe(b);
    // 16 bytes => 16 two-char groups separated by spaces.
    const parts = a.split(" ");
    expect(parts).toHaveLength(16);
    expect(/^[0-9a-f ]+$/.test(a)).toBe(true);
    for (const p of parts) {
      expect(p).toMatch(/^[0-9a-f]{2}$/);
    }
  });

  it("derivePacketDirection treats 10.* as internal and routable as external", () => {
    expect(derivePacketDirection("10.0.0.20", "203.0.113.77")).toBe("internal_to_external");
    expect(derivePacketDirection("203.0.113.77", "10.0.0.20")).toBe("external_to_internal");
    expect(derivePacketDirection("10.0.0.20", "10.0.0.30")).toBe("internal_to_internal");
    expect(derivePacketDirection("203.0.113.77", "8.8.8.8")).toBe("external_to_external");
  });

  it("sortPacketsByNumber returns ascending packet numbers", () => {
    const ds = generateDataset({ seed: 1, events: 20, bursts: false });
    const packets = generateMockPackets(ds.events, [], ds.hosts);
    const sorted = sortPacketsByNumber([...packets].reverse());
    for (let i = 1; i < sorted.length; i += 1) {
      expect(sorted[i].number).toBeGreaterThanOrEqual(sorted[i - 1].number);
    }
  });
});
