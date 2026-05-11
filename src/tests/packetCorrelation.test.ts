import { describe, expect, it } from "vitest";
import {
  buildAlertFilterExpression,
  buildHostFilterExpression,
  flowsForAlert,
  flowsForHost,
  packetsForAlert,
  packetsForHost,
} from "../lib/packetCorrelation";
import type { Alert, FlowRecord, Host, PacketRecord } from "../types";

const host: Host = {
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

const alert: Alert = {
  id: "RULE-001-PORT-SCAN::a",
  timestamp: new Date().toISOString(),
  title: "Possible Port Scan Detected",
  description: "",
  severity: "high",
  status: "open",
  ruleId: "RULE-001-PORT-SCAN",
  category: "Reconnaissance",
  riskScore: 70,
  evidence: [],
  recommendedAction: "",
  sourceIp: "45.83.12.91",
  destinationIp: "10.0.0.20",
};

const basePacket: PacketRecord = {
  id: "p1",
  number: 1,
  timestamp: new Date().toISOString(),
  sourceIp: "45.83.12.91",
  destinationIp: "10.0.0.20",
  protocol: "TCP",
  length: 60,
  direction: "external_to_internal",
  layers: [],
  riskScore: 70,
  relatedAlertIds: [alert.id],
  relatedHostIds: [host.id],
  flowId: "flow-x",
  tags: [],
};

const otherPacket: PacketRecord = {
  ...basePacket,
  id: "p2",
  sourceIp: "8.8.8.8",
  destinationIp: "10.0.0.21",
  relatedAlertIds: [],
  relatedHostIds: [],
  flowId: "flow-y",
};

const flowMatching: FlowRecord = {
  id: "flow-x",
  startTime: new Date().toISOString(),
  endTime: new Date().toISOString(),
  sourceIp: "45.83.12.91",
  destinationIp: "10.0.0.20",
  protocol: "TCP",
  packetCount: 1,
  totalBytes: 60,
  riskScore: 70,
  relatedAlertIds: [alert.id],
  relatedHostIds: [host.id],
  tags: [],
};

describe("packet correlation", () => {
  it("finds packets linked to an alert", () => {
    expect(packetsForAlert(alert.id, [basePacket, otherPacket])).toEqual([basePacket]);
  });

  it("finds packets that touch a host IP on either side", () => {
    expect(packetsForHost(host, [basePacket, otherPacket]).map((p) => p.id)).toEqual(["p1"]);
  });

  it("finds flows that touch a host IP", () => {
    expect(flowsForHost(host, [flowMatching]).map((f) => f.id)).toEqual(["flow-x"]);
  });

  it("finds flows linked to an alert", () => {
    expect(flowsForAlert(alert.id, [flowMatching]).map((f) => f.id)).toEqual(["flow-x"]);
  });

  it("builds an alert filter expression that mentions both src and dst", () => {
    const expr = buildAlertFilterExpression(alert);
    expect(expr).toContain("alert == true");
    expect(expr).toContain("ip.addr == 45.83.12.91");
    expect(expr).toContain("ip.addr == 10.0.0.20");
  });

  it("builds a host filter expression", () => {
    expect(buildHostFilterExpression(host)).toBe("ip.addr == 10.0.0.20");
  });
});
