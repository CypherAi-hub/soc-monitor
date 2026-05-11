/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import type { PacketRecord } from "../types";
import {
  filterPackets,
  parsePacketFilter,
  evaluatePacketFilter,
  getPacketSearchText,
  validatePacketFilter,
} from "../lib/packetFilters";
// Vite ?raw import gives us the source of the lib file at test time.
// This lets us assert it contains no eval(/new Function( without needing
// node:fs (the test runs in jsdom).
import packetFiltersSource from "../lib/packetFilters.ts?raw";

// ─── Fixtures ────────────────────────────────────────────────────────────────

function pkt(overrides: Partial<PacketRecord>): PacketRecord {
  return {
    id: overrides.id ?? "pkt-x",
    number: overrides.number ?? 1,
    timestamp: overrides.timestamp ?? new Date("2026-05-01T00:00:00Z").toISOString(),
    sourceIp: overrides.sourceIp ?? "10.0.0.5",
    destinationIp: overrides.destinationIp ?? "10.0.0.99",
    sourcePort: overrides.sourcePort,
    destinationPort: overrides.destinationPort,
    protocol: overrides.protocol ?? "TCP",
    length: overrides.length ?? 200,
    direction: overrides.direction ?? "internal_to_internal",
    tcpFlags: overrides.tcpFlags,
    layers: overrides.layers ?? [],
    payloadPreview: overrides.payloadPreview,
    rawHex: overrides.rawHex,
    asciiPreview: overrides.asciiPreview,
    riskScore: overrides.riskScore ?? 10,
    eventId: overrides.eventId,
    relatedAlertIds: overrides.relatedAlertIds ?? [],
    relatedHostIds: overrides.relatedHostIds ?? [],
    flowId: overrides.flowId ?? "flow-x",
    tags: overrides.tags ?? [],
    notes: overrides.notes,
    info: overrides.info,
  };
}

const packets: PacketRecord[] = [
  pkt({
    id: "p1",
    number: 1,
    sourceIp: "10.0.0.20",
    destinationIp: "8.8.8.8",
    sourcePort: 53312,
    destinationPort: 53,
    protocol: "DNS",
    length: 90,
    direction: "internal_to_external",
    riskScore: 75,
    tags: ["scan", "dns-suspicious"],
    info: "Standard query 0x1234 A webcam.example.net",
    layers: [
      {
        name: "Domain Name System",
        summary: "Query: webcam.example.net",
        fields: [
          { key: "qry.name", label: "Query Name", value: "webcam.example.net" },
          { key: "qry.type", label: "Type", value: "A" },
        ],
      },
    ],
    flowId: "flow-1",
    relatedAlertIds: ["alert-1"],
  }),
  pkt({
    id: "p2",
    number: 2,
    sourceIp: "10.0.0.30",
    destinationIp: "10.0.0.20",
    sourcePort: 54000,
    destinationPort: 22,
    protocol: "TCP",
    length: 1500,
    direction: "internal_to_internal",
    tcpFlags: { syn: true },
    riskScore: 40,
    tags: ["ssh", "scan"],
    info: "SSH SYN",
    flowId: "flow-2",
    relatedAlertIds: [],
  }),
  pkt({
    id: "p3",
    number: 3,
    sourceIp: "203.0.113.50",
    destinationIp: "10.0.0.40",
    sourcePort: 51000,
    destinationPort: 443,
    protocol: "HTTPS",
    length: 1800,
    direction: "external_to_internal",
    tcpFlags: { ack: true, psh: true },
    riskScore: 85,
    tags: ["c2-suspect"],
    payloadPreview: "POST /login HTTP/1.1 user=admin",
    asciiPreview: "login admin secret",
    info: "TLSv1.2 Application Data",
    flowId: "flow-3",
    relatedAlertIds: ["alert-2", "alert-3"],
  }),
  pkt({
    id: "p4",
    number: 4,
    sourceIp: "10.0.0.40",
    destinationIp: "10.0.0.99",
    sourcePort: 49100,
    destinationPort: 80,
    protocol: "HTTP",
    length: 700,
    direction: "internal_to_internal",
    tcpFlags: { ack: true },
    riskScore: 20,
    tags: [],
    info: "GET /index.html",
    layers: [
      {
        name: "Hypertext Transfer Protocol",
        summary: "GET /index.html",
        fields: [
          { key: "host", label: "Host", value: "intranet.example.local" },
          { key: "method", label: "Method", value: "GET" },
        ],
      },
    ],
    flowId: "flow-4",
    relatedAlertIds: [],
  }),
  pkt({
    id: "p5",
    number: 5,
    sourceIp: "10.0.0.20",
    destinationIp: "1.1.1.1",
    sourcePort: 60000,
    destinationPort: 53,
    protocol: "DNS",
    length: 110,
    direction: "internal_to_external",
    riskScore: 30,
    tags: ["dns"],
    info: "Standard query 0xABCD A example.com",
    layers: [
      {
        name: "Domain Name System",
        summary: "Query: example.com",
        fields: [{ key: "qry.name", label: "Query Name", value: "example.com" }],
      },
    ],
    flowId: "flow-5",
    relatedAlertIds: [],
  }),
];

// ─── Tests ───────────────────────────────────────────────────────────────────

describe("packetFilters", () => {
  it("1. protocol == DNS matches DNS packets only", () => {
    const r = filterPackets(packets, "protocol == DNS");
    expect(r.error).toBeUndefined();
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p5"]);
  });

  it("2. ip.src == 10.0.0.20 matches by source", () => {
    const r = filterPackets(packets, "ip.src == 10.0.0.20");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p5"]);
  });

  it("3. ip.dst == 10.0.0.20 matches by destination", () => {
    const r = filterPackets(packets, "ip.dst == 10.0.0.20");
    expect(r.packets.map((p) => p.id)).toEqual(["p2"]);
  });

  it("4. ip.addr == 10.0.0.20 matches either side", () => {
    const r = filterPackets(packets, "ip.addr == 10.0.0.20");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p2", "p5"]);
  });

  it("5. port == 443 matches src or dst port", () => {
    const r = filterPackets(packets, "port == 443");
    expect(r.packets.map((p) => p.id)).toEqual(["p3"]);
  });

  it("6. tcp.port == 22 matches", () => {
    const r = filterPackets(packets, "tcp.port == 22");
    expect(r.packets.map((p) => p.id)).toEqual(["p2"]);
  });

  it("7. risk >= 70 filters numerically", () => {
    const r = filterPackets(packets, "risk >= 70");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p3"]);
  });

  it("8. length > 1000 filters numerically", () => {
    const r = filterPackets(packets, "length > 1000");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p2", "p3"]);
  });

  it("9. alert == true keeps only packets with related alerts", () => {
    const r = filterPackets(packets, "alert == true");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p3"]);
  });

  it("10. tag contains scan finds the right packets", () => {
    const r = filterPackets(packets, "tag contains scan");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p2"]);
  });

  it("11. payload contains login finds the right packet by payloadPreview", () => {
    const r = filterPackets(packets, "payload contains login");
    expect(r.packets.map((p) => p.id)).toEqual(["p3"]);
  });

  it("12. tcp.flags.syn == true finds SYN packets only", () => {
    const r = filterPackets(packets, "tcp.flags.syn == true");
    expect(r.packets.map((p) => p.id)).toEqual(["p2"]);
  });

  it("13. direction == external_to_internal filters by direction", () => {
    const r = filterPackets(packets, "direction == external_to_internal");
    expect(r.packets.map((p) => p.id)).toEqual(["p3"]);
  });

  it("14. protocol == DNS and risk >= 70 combines with and", () => {
    const r = filterPackets(packets, "protocol == DNS and risk >= 70");
    expect(r.packets.map((p) => p.id)).toEqual(["p1"]);
  });

  it("15. ip.addr == 10.0.0.20 or ip.addr == 10.0.0.30 combines with or", () => {
    const r = filterPackets(packets, "ip.addr == 10.0.0.20 or ip.addr == 10.0.0.30");
    expect(r.packets.map((p) => p.id).sort()).toEqual(["p1", "p2", "p5"]);
  });

  it("16. invalid filter tcp.flagz.syn == true returns error and does not throw", () => {
    let r: ReturnType<typeof filterPackets> | undefined;
    expect(() => {
      r = filterPackets(packets, "tcp.flagz.syn == true");
    }).not.toThrow();
    expect(r!.packets).toEqual([]);
    expect(r!.error).toMatch(/Unknown filter field/);
  });

  it("17. empty filter returns all packets with no error", () => {
    const r = filterPackets(packets, "");
    expect(r.error).toBeUndefined();
    expect(r.packets).toHaveLength(packets.length);
    const r2 = filterPackets(packets, "   ");
    expect(r2.error).toBeUndefined();
    expect(r2.packets).toHaveLength(packets.length);
  });

  it("18. free-text fallback: 'webcam' searches getPacketSearchText", () => {
    const r = filterPackets(packets, "webcam");
    expect(r.error).toBeUndefined();
    expect(r.normalizedFilter).toBe("freetext: webcam");
    expect(r.packets.map((p) => p.id)).toEqual(["p1"]);
  });

  it("19. source file contains no eval( or new Function(", () => {
    const src = packetFiltersSource;
    expect(src.includes("eval(")).toBe(false);
    expect(src.includes("new Function(")).toBe(false);
  });

  // ─── Bonus sanity checks ────────────────────────────────────────────────
  it("parsePacketFilter returns null AST on empty input", () => {
    const r = parsePacketFilter("");
    expect(r.ast).toBeNull();
    expect(r.error).toBeUndefined();
  });

  it("validatePacketFilter detects unknown fields", () => {
    const r = validatePacketFilter("bogus.field == 1");
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/Unknown filter field/);
  });

  it("evaluatePacketFilter works directly on an AST", () => {
    const parsed = parsePacketFilter("protocol == HTTPS");
    expect(parsed.ast).not.toBeNull();
    const match = evaluatePacketFilter(packets[2], parsed.ast!);
    expect(match).toBe(true);
  });

  it("getPacketSearchText is lowercase and includes domain fields", () => {
    const txt = getPacketSearchText(packets[0]);
    expect(txt).toBe(txt.toLowerCase());
    expect(txt).toContain("webcam.example.net");
    expect(txt).toContain("dns");
  });

  it("http.host contains finds the HTTP packet by host header", () => {
    const r = filterPackets(packets, "http.host contains intranet");
    expect(r.packets.map((p) => p.id)).toEqual(["p4"]);
  });

  it("dns.qry.name contains finds the DNS query packet", () => {
    const r = filterPackets(packets, "dns.qry.name contains webcam");
    expect(r.packets.map((p) => p.id)).toEqual(["p1"]);
  });
});
