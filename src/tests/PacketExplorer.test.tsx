import { describe, expect, it, beforeEach } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PacketExplorer } from "../components/packets/PacketExplorer";
import type {
  Alert,
  FlowRecord,
  Host,
  MetricsSnapshot,
  PacketRecord,
} from "../types";
import type { SocStateValue } from "../lib/state";

beforeEach(() => {
  window.localStorage.clear();
});

const HOST: Host = {
  id: "h1",
  hostname: "web-01",
  ip: "10.0.0.20",
  mac: "aa:bb:cc:dd:ee:ff",
  role: "web_server",
  os: "Ubuntu",
  status: "online",
  lastSeen: new Date().toISOString(),
  openPorts: [443],
  riskScore: 30,
  activeAlerts: 0,
  owner: "ops",
};

const ALERT: Alert = {
  id: "alert-1",
  timestamp: new Date().toISOString(),
  title: "Port Scan",
  description: "",
  severity: "high",
  status: "open",
  ruleId: "RULE-001-PORT-SCAN",
  category: "Reconnaissance",
  riskScore: 70,
  evidence: [],
  recommendedAction: "Review firewall logs.",
  sourceIp: "45.83.12.91",
  destinationIp: "10.0.0.20",
};

function basePacket(partial: Partial<PacketRecord>): PacketRecord {
  return {
    id: partial.id ?? `pkt-${Math.random().toString(36).slice(2, 8)}`,
    number: partial.number ?? 1,
    timestamp: new Date().toISOString(),
    sourceIp: partial.sourceIp ?? "10.0.0.20",
    destinationIp: partial.destinationIp ?? "203.0.113.77",
    protocol: partial.protocol ?? "TCP",
    length: partial.length ?? 200,
    direction: partial.direction ?? "internal_to_external",
    layers: partial.layers ?? [
      {
        name: "Frame",
        summary: "Simulated frame",
        fields: [{ key: "frame.number", label: "Frame Number", value: 1 }],
      },
    ],
    riskScore: partial.riskScore ?? 10,
    relatedAlertIds: partial.relatedAlertIds ?? [],
    relatedHostIds: partial.relatedHostIds ?? [],
    flowId: partial.flowId ?? "flow-test",
    tags: partial.tags ?? [],
    rawHex: partial.rawHex,
    asciiPreview: partial.asciiPreview,
    payloadPreview: partial.payloadPreview,
    info: partial.info,
    ...partial,
  };
}

const PACKETS: PacketRecord[] = [
  basePacket({
    id: "p-dns-1",
    number: 1,
    protocol: "DNS",
    sourcePort: 51334,
    destinationPort: 53,
    info: "DNS query suspicious-c2-demo.example",
    riskScore: 80,
    tags: ["dns", "threat_intel_match"],
    relatedAlertIds: [ALERT.id],
  }),
  basePacket({
    id: "p-tcp-2",
    number: 2,
    protocol: "TCP",
    sourcePort: 54211,
    destinationPort: 22,
    tcpFlags: { syn: true },
    info: "TCP 203.0.113.77:54211 → 10.0.0.20:22 [SYN]",
    riskScore: 30,
    direction: "external_to_internal",
    sourceIp: "203.0.113.77",
    destinationIp: "10.0.0.20",
    rawHex: "45 00 00 3c 1c 46 40 00 40 06 b1 e6",
    asciiPreview: "E..< .F@.@...",
    payloadPreview: "SSH-2.0-OpenSSH login attempt",
  }),
  basePacket({
    id: "p-https-3",
    number: 3,
    protocol: "HTTPS",
    sourcePort: 51000,
    destinationPort: 443,
    info: "HTTPS TLS ClientHello",
    riskScore: 5,
  }),
];

const FLOWS: FlowRecord[] = [
  {
    id: "flow-test",
    startTime: new Date().toISOString(),
    endTime: new Date().toISOString(),
    sourceIp: "10.0.0.20",
    destinationIp: "203.0.113.77",
    protocol: "TCP",
    packetCount: 3,
    totalBytes: 600,
    riskScore: 80,
    relatedAlertIds: [ALERT.id],
    relatedHostIds: [HOST.id],
    tags: [],
  },
];

const METRICS: MetricsSnapshot = {
  totalEvents: 0,
  totalAlerts: 1,
  openAlerts: 1,
  acknowledgedAlerts: 0,
  resolvedAlerts: 0,
  criticalAlerts: 0,
  highAlerts: 1,
  mediumAlerts: 0,
  lowAlerts: 0,
  monitoredHosts: 1,
  suspiciousSources: 0,
  averageRiskScore: 70,
  totalBytes: 600,
  rulesEnabled: 7,
  lastUpdated: new Date().toISOString(),
};

function makeState(packets: PacketRecord[] = PACKETS): SocStateValue {
  return {
    events: [],
    alerts: [ALERT],
    hosts: [HOST],
    metrics: METRICS,
    generatedAt: new Date().toISOString(),
    seed: 1337,
    packets,
    flows: FLOWS,
    packetMetrics: {
      totalPackets: packets.length,
      totalFlows: FLOWS.length,
      averagePacketSize: 200,
      totalBytesObserved: 600,
      packetsLinkedToAlerts: 1,
      suspiciousFlowsCount: 1,
      dnsQueryCount: 1,
      httpRequestCount: 0,
      tlsConnectionCount: 1,
      tcpSynCount: 1,
      blockedConnectionPacketCount: 0,
      topProtocol: "TCP",
    },
    importedPackets: [],
    importedEvents: [],
    setSeed: () => {},
    regenerate: () => {},
    updateAlertStatus: () => {},
    importPackets: () => {},
    clearImported: () => {},
    isLive: false,
    setLive: () => {},
    refresh: () => {},
    replayEnabled: false,
    setReplayEnabled: () => {},
    replayWindow: { startMs: Date.now() - 1000, endMs: Date.now() },
    playheadMs: Date.now(),
    setPlayheadMs: () => {},
    isPlaying: false,
    setPlaying: () => {},
  };
}

function renderExplorer(initialFilter = "", packets?: PacketRecord[]) {
  return render(
    <MemoryRouter>
      <PacketExplorer state={makeState(packets)} initialFilter={initialFilter} />
    </MemoryRouter>
  );
}

describe("PacketExplorer", () => {
  it("renders all packets when no filter is applied", () => {
    renderExplorer();
    expect(screen.getByText(/DNS query suspicious-c2-demo.example/i)).toBeTruthy();
    expect(screen.getByText(/TCP 203\.0\.113\.77:54211/i)).toBeTruthy();
    expect(screen.getByText(/HTTPS TLS ClientHello/i)).toBeTruthy();
  });

  it("shows a 'Showing X of Y' count", () => {
    renderExplorer();
    // Text is split across <span> elements — use a node-matcher.
    const matches = screen.getAllByText((_text, el) => {
      const flat = (el?.textContent ?? "").replace(/\s+/g, " ").trim();
      return flat === "Showing 3 of 3 packets";
    });
    expect(matches.length).toBeGreaterThan(0);
  });

  it("narrows the list when a structured filter is applied via initial prop", () => {
    renderExplorer("protocol == DNS");
    expect(screen.getByText(/DNS query suspicious-c2-demo.example/i)).toBeTruthy();
    expect(screen.queryByText(/HTTPS TLS ClientHello/i)).toBeNull();
    expect(screen.queryByText(/TCP 203\.0\.113\.77:54211/i)).toBeNull();
  });

  it("filters by risk threshold", () => {
    renderExplorer("risk >= 70");
    expect(screen.getByText(/DNS query suspicious-c2-demo.example/i)).toBeTruthy();
    expect(screen.queryByText(/HTTPS TLS ClientHello/i)).toBeNull();
  });

  it("applies a filter typed by the user when Apply is clicked", () => {
    renderExplorer();
    const input = screen.getByLabelText(/display filter/i) as HTMLInputElement;
    fireEvent.change(input, { target: { value: "protocol == TCP" } });
    fireEvent.click(screen.getByRole("button", { name: /^apply$/i }));
    expect(screen.getByText(/TCP 203\.0\.113\.77:54211/i)).toBeTruthy();
    expect(screen.queryByText(/DNS query suspicious-c2-demo.example/i)).toBeNull();
  });

  it("shows a friendly error for an invalid filter", () => {
    renderExplorer();
    const input = screen.getByLabelText(/display filter/i) as HTMLInputElement;
    fireEvent.change(input, { target: { value: "tcp.flagz.syn == true" } });
    fireEvent.click(screen.getByRole("button", { name: /^apply$/i }));
    const alert = screen.getByRole("alert");
    expect(alert.textContent?.toLowerCase()).toMatch(/unknown filter field|invalid|error/);
  });

  it("renders the empty state when no packets match", () => {
    renderExplorer("protocol == ICMP");
    expect(screen.getByText(/no packets match this filter/i)).toBeTruthy();
  });

  it("auto-selects the first filtered packet and shows its protocol tree", () => {
    renderExplorer();
    // The first packet is the DNS query — its Frame layer should be visible
    // in the protocol tree pane.
    expect(screen.getAllByText(/Frame/i).length).toBeGreaterThan(0);
  });

  it("renders the hex viewer's simulated-payload safety note", () => {
    renderExplorer();
    expect(screen.getByText(/simulated payload preview/i)).toBeTruthy();
  });

  it("does not crash when the packet list is empty", () => {
    renderExplorer("", []);
    // With zero packets the explorer renders an empty state instead of the
    // packet table — assert the empty-state copy is present.
    expect(screen.getByText(/no packets/i)).toBeTruthy();
  });

  it("clicking a packet row selects it (aria-selected becomes true)", () => {
    renderExplorer();
    const table = screen.getByRole("grid", { name: /packet list/i });
    const rows = within(table).getAllByRole("row");
    // Header row is rows[0]; first packet row is rows[1] — but our row markup
    // doesn't give the header role="row", so the first packet is rows[0].
    // Either way, find a row that's not initially selected and click it.
    const target = rows.find((r) => r.getAttribute("aria-selected") === "false");
    expect(target).toBeTruthy();
    fireEvent.click(target!);
    expect(target!.getAttribute("aria-selected")).toBe("true");
  });

  it("Clear button resets the filter input", () => {
    renderExplorer("protocol == DNS");
    const input = screen.getByLabelText(/display filter/i) as HTMLInputElement;
    expect(input.value).toBe("protocol == DNS");
    fireEvent.click(screen.getByRole("button", { name: /^clear$/i }));
    expect(input.value).toBe("");
  });
});
