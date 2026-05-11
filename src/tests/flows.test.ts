/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import type { PacketRecord } from "../types";
import {
  buildFlowsFromPackets,
  buildStreamTranscript,
  getFlowForPacket,
  getFlowTimeline,
  getPacketsForFlow,
  getSuspiciousFlows,
  getTopConversations,
  summarizeFlow,
} from "../lib/flows";

// ─── Fixtures ────────────────────────────────────────────────────────────────

function pkt(overrides: Partial<PacketRecord>): PacketRecord {
  return {
    id: overrides.id ?? "pkt-x",
    number: overrides.number ?? 1,
    timestamp: overrides.timestamp ?? "2026-05-01T00:00:00.000Z",
    sourceIp: overrides.sourceIp ?? "10.0.0.20",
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

// Flow A — brute-force-style SSH (10 packets, risk 85, brute_force tag)
const bruteForcePackets: PacketRecord[] = Array.from({ length: 10 }, (_, i) =>
  pkt({
    id: `bf-${i + 1}`,
    number: i + 1,
    timestamp: new Date(Date.UTC(2026, 4, 1, 0, 0, i * 2)).toISOString(),
    sourceIp: "10.0.0.20",
    destinationIp: "203.0.113.77",
    sourcePort: 54211 + i,
    destinationPort: 22,
    protocol: "SSH",
    length: 240 + i,
    riskScore: 85,
    relatedAlertIds: i === 9 ? ["alert-bf-1"] : [],
    relatedHostIds: ["host-internal-1"],
    flowId: "flow-bf",
    tags: ["brute_force", "ssh"],
    info: `SSH auth attempt ${i + 1}`,
    payloadPreview: i === 0 ? "SSH-2.0-OpenSSH_8.4\x00\x01garbage" : undefined,
  }),
);

// Flow B — normal HTTPS, 6 packets, low risk
const httpsPackets: PacketRecord[] = Array.from({ length: 6 }, (_, i) =>
  pkt({
    id: `https-${i + 1}`,
    number: 100 + i,
    timestamp: new Date(Date.UTC(2026, 4, 1, 0, 5, i * 3)).toISOString(),
    sourceIp: "10.0.0.55",
    destinationIp: "151.101.1.69",
    sourcePort: 49200 + i,
    destinationPort: 443,
    protocol: "HTTPS",
    length: 1500,
    riskScore: 5,
    relatedAlertIds: [],
    relatedHostIds: ["host-internal-2"],
    flowId: "flow-https",
    tags: ["https"],
    info: i === 0 ? "TLS ClientHello" : `TLS App Data ${i}`,
  }),
);

// Flow C — single DNS query, suspicious payload
const dnsPackets: PacketRecord[] = [
  pkt({
    id: "dns-1",
    number: 200,
    timestamp: "2026-05-01T00:10:00.000Z",
    sourceIp: "10.0.0.30",
    destinationIp: "8.8.8.8",
    sourcePort: 51234,
    destinationPort: 53,
    protocol: "DNS",
    length: 90,
    riskScore: 40,
    relatedAlertIds: [],
    relatedHostIds: ["host-internal-3"],
    flowId: "flow-dns",
    tags: ["dns_query"],
    layers: [
      {
        name: "DNS",
        summary: "DNS query suspicious-c2-demo.example",
        fields: [{ key: "qname", label: "Query", value: "suspicious-c2-demo.example", suspicious: true }],
      },
    ],
  }),
];

const allPackets: PacketRecord[] = [
  ...bruteForcePackets,
  ...httpsPackets,
  ...dnsPackets,
];

// ─── Tests ───────────────────────────────────────────────────────────────────

describe("buildFlowsFromPackets", () => {
  it("returns one FlowRecord per unique flowId", () => {
    const flows = buildFlowsFromPackets(allPackets);
    expect(flows).toHaveLength(3);
    const ids = flows.map((f) => f.id).sort();
    expect(ids).toEqual(["flow-bf", "flow-dns", "flow-https"]);
  });

  it("computes packetCount, totalBytes, startTime/endTime correctly", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const bf = flows.find((f) => f.id === "flow-bf")!;
    expect(bf.packetCount).toBe(10);
    // length 240..249 → sum = 10*240 + (0+1+...+9) = 2400 + 45 = 2445
    expect(bf.totalBytes).toBe(2445);
    expect(bf.startTime).toBe("2026-05-01T00:00:00.000Z");
    expect(bf.endTime).toBe("2026-05-01T00:00:18.000Z");
    expect(bf.riskScore).toBe(85);
    expect(bf.relatedAlertIds).toEqual(["alert-bf-1"]);
    expect(bf.tags).toEqual(["brute_force", "ssh"]);
  });

  it("returns empty array for empty input", () => {
    expect(buildFlowsFromPackets([])).toEqual([]);
  });
});

describe("getFlowForPacket", () => {
  it("resolves the flow whose id matches packet.flowId", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const found = getFlowForPacket(bruteForcePackets[3], flows);
    expect(found).not.toBeNull();
    expect(found!.id).toBe("flow-bf");
  });

  it("returns null when no flow matches", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const orphan = pkt({ flowId: "flow-nope" });
    expect(getFlowForPacket(orphan, flows)).toBeNull();
  });
});

describe("getPacketsForFlow", () => {
  it("returns only matching packets, ordered by packet.number", () => {
    // Shuffle input to verify sort is applied.
    const shuffled = [...allPackets].sort(() => 0);
    const reversed = [...shuffled].reverse();
    const got = getPacketsForFlow("flow-bf", reversed);
    expect(got).toHaveLength(10);
    for (let i = 0; i < got.length - 1; i++) {
      expect(got[i].number).toBeLessThan(got[i + 1].number);
    }
    expect(got.every((p) => p.flowId === "flow-bf")).toBe(true);
  });
});

describe("buildStreamTranscript", () => {
  it("orders stream messages by packet.number", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const bf = flows.find((f) => f.id === "flow-bf")!;
    // Provide shuffled packets; ordering should still be deterministic.
    const shuffled = [...bruteForcePackets].reverse();
    const transcript = buildStreamTranscript(bf, shuffled);
    // 10 packet messages + 1 system message
    expect(transcript).toHaveLength(11);
    // Confirm packet messages are time-ordered.
    for (let i = 0; i < 9; i++) {
      expect(transcript[i].timestamp <= transcript[i + 1].timestamp).toBe(true);
    }
  });

  it("marks direction as client_to_server when packet.sourceIp === flow.sourceIp", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const bf = flows.find((f) => f.id === "flow-bf")!;
    const transcript = buildStreamTranscript(bf, bruteForcePackets);
    const packetMessages = transcript.filter((m) => m.direction !== "system");
    expect(packetMessages.every((m) => m.direction === "client_to_server")).toBe(true);
  });

  it("appends a brute-force system message for a 10-packet brute_force flow", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const bf = flows.find((f) => f.id === "flow-bf")!;
    const transcript = buildStreamTranscript(bf, bruteForcePackets);
    const last = transcript[transcript.length - 1];
    expect(last.direction).toBe("system");
    expect(last.summary).toMatch(/brute force/i);
    expect(last.suspicious).toBe(true);
    expect(last.id).toBe(`sys-${bf.id}`);
  });

  it("sanitizes non-printable characters in payloadPreview", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const bf = flows.find((f) => f.id === "flow-bf")!;
    const transcript = buildStreamTranscript(bf, bruteForcePackets);
    const first = transcript[0];
    expect(first.payloadPreview).toBeDefined();
    // Original had \x00 and \x01 which must become "."
    // eslint-disable-next-line no-control-regex
    expect(first.payloadPreview).not.toMatch(/[\x00-\x1f]/);
    expect(first.payloadPreview).toContain(".");
  });

  it("does NOT append a system message for a clean HTTPS flow", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const https = flows.find((f) => f.id === "flow-https")!;
    const transcript = buildStreamTranscript(https, httpsPackets);
    expect(transcript.every((m) => m.direction !== "system")).toBe(true);
    expect(transcript).toHaveLength(6);
  });
});

describe("getSuspiciousFlows", () => {
  it("returns only flows with risk >= 60 or non-empty alerts, sorted desc", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const sus = getSuspiciousFlows(flows);
    expect(sus).toHaveLength(1);
    expect(sus[0].id).toBe("flow-bf");
    expect(sus[0].riskScore).toBe(85);
  });

  it("sorts by riskScore descending when multiple suspicious flows exist", () => {
    const extra: PacketRecord = pkt({
      id: "x-1",
      number: 999,
      flowId: "flow-extra",
      riskScore: 75,
      relatedAlertIds: ["alert-x"],
      sourceIp: "10.0.0.66",
      destinationIp: "1.2.3.4",
    });
    const withExtra = [...allPackets, extra];
    const all = buildFlowsFromPackets(withExtra);
    const sus = getSuspiciousFlows(all);
    expect(sus.map((f) => f.id)).toEqual(["flow-bf", "flow-extra"]);
  });
});

describe("getTopConversations", () => {
  it("returns up to N flows sorted by packetCount desc", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const top2 = getTopConversations(flows, 2);
    expect(top2).toHaveLength(2);
    expect(top2[0].packetCount).toBeGreaterThanOrEqual(top2[1].packetCount);
    expect(top2[0].id).toBe("flow-bf");
    expect(top2[1].id).toBe("flow-https");
  });
});

describe("summarizeFlow", () => {
  it("includes packet count, byte size, and at least one tag mention", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const bf = flows.find((f) => f.id === "flow-bf")!;
    const summary = summarizeFlow(bf, bruteForcePackets);
    expect(summary).toMatch(/10 packets/);
    expect(summary).toMatch(/\d+(\.\d+)?\s?(B|KB|MB)/);
    expect(summary).toMatch(/brute_force/);
    expect(summary).toContain("10.0.0.20");
    expect(summary).toContain("203.0.113.77");
  });
});

describe("getFlowTimeline", () => {
  it("returns a single bucket for short flows (<10s)", () => {
    const flows = buildFlowsFromPackets(allPackets);
    const dns = flows.find((f) => f.id === "flow-dns")!;
    const timeline = getFlowTimeline(dns, dnsPackets);
    expect(timeline).toHaveLength(1);
    expect(timeline[0].count).toBe(1);
  });

  it("buckets packets into 10-second windows for longer flows", () => {
    const builtFlows = buildFlowsFromPackets(allPackets);
    const bf = builtFlows.find((f) => f.id === "flow-bf")!;
    // Brute-force flow spans 0s..18s → 2 buckets of 10s
    const timeline = getFlowTimeline(bf, bruteForcePackets);
    expect(timeline.length).toBe(2);
    const total = timeline.reduce((s, b) => s + b.count, 0);
    expect(total).toBe(10);
  });
});
