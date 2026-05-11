import { describe, expect, it } from "vitest";
import {
  averageRiskScore,
  buildSnapshot,
  countByStatus,
  countBySeverity,
  eventsByProtocol,
  topDestinationPorts,
  topSourceIps,
  totalBytes,
} from "../lib/metrics";
import type { Alert, NetworkEvent, Host } from "../types";

const events: NetworkEvent[] = [
  {
    id: "e1",
    timestamp: new Date().toISOString(),
    sourceIp: "10.0.0.20",
    destinationIp: "1.1.1.1",
    protocol: "HTTPS",
    port: 443,
    bytes: 1000,
    packets: 5,
    eventType: "tls_connection",
    riskScore: 10,
    tags: [],
  },
  {
    id: "e2",
    timestamp: new Date().toISOString(),
    sourceIp: "10.0.0.20",
    destinationIp: "8.8.8.8",
    protocol: "DNS",
    port: 53,
    bytes: 200,
    packets: 1,
    eventType: "dns_query",
    riskScore: 60,
    tags: [],
  },
  {
    id: "e3",
    timestamp: new Date().toISOString(),
    sourceIp: "45.83.12.91",
    destinationIp: "10.0.0.20",
    protocol: "TCP",
    port: 22,
    bytes: 80,
    packets: 1,
    eventType: "connection_attempt",
    riskScore: 75,
    tags: [],
  },
];

const alerts: Alert[] = [
  {
    id: "a1",
    timestamp: new Date().toISOString(),
    title: "Port Scan",
    description: "",
    severity: "high",
    status: "open",
    ruleId: "RULE-001-PORT-SCAN",
    category: "Reconnaissance",
    riskScore: 70,
    evidence: [],
    recommendedAction: "",
  },
  {
    id: "a2",
    timestamp: new Date().toISOString(),
    title: "C2 callback",
    description: "",
    severity: "critical",
    status: "acknowledged",
    ruleId: "RULE-005-MALWARE-CALLBACK",
    category: "Command and Control",
    riskScore: 92,
    evidence: [],
    recommendedAction: "",
  },
  {
    id: "a3",
    timestamp: new Date().toISOString(),
    title: "Unusual port",
    description: "",
    severity: "medium",
    status: "resolved",
    ruleId: "RULE-006-UNUSUAL-PORT",
    category: "Policy Violation",
    riskScore: 55,
    evidence: [],
    recommendedAction: "",
  },
];

const hosts: Host[] = [
  {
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
  },
];

describe("metrics helpers", () => {
  it("counts alerts by severity", () => {
    expect(countBySeverity(alerts)).toEqual({
      critical: 1,
      high: 1,
      medium: 1,
      low: 0,
      info: 0,
    });
  });

  it("counts alerts by status", () => {
    expect(countByStatus(alerts)).toEqual({
      open: 1,
      acknowledged: 1,
      resolved: 1,
      false_positive: 0,
    });
  });

  it("groups events by protocol", () => {
    expect(eventsByProtocol(events)).toEqual({ HTTPS: 1, DNS: 1, TCP: 1 });
  });

  it("returns top source IPs", () => {
    const top = topSourceIps(events, 5);
    expect(top[0]).toEqual({ ip: "10.0.0.20", count: 2 });
  });

  it("returns top destination ports", () => {
    const top = topDestinationPorts(events, 5);
    expect(top.find((r) => r.port === 443)).toBeDefined();
    expect(top.find((r) => r.port === 22)).toBeDefined();
  });

  it("totals bytes across events", () => {
    expect(totalBytes(events)).toBe(1280);
  });

  it("averages risk score", () => {
    expect(averageRiskScore(alerts)).toBeCloseTo((70 + 92 + 55) / 3, 1);
  });

  it("returns 0 for empty average", () => {
    expect(averageRiskScore([])).toBe(0);
  });

  it("builds a complete snapshot", () => {
    const snap = buildSnapshot(events, alerts, hosts, 7);
    expect(snap.totalEvents).toBe(3);
    expect(snap.totalAlerts).toBe(3);
    expect(snap.openAlerts).toBe(1);
    expect(snap.acknowledgedAlerts).toBe(1);
    expect(snap.resolvedAlerts).toBe(1);
    expect(snap.criticalAlerts).toBe(1);
    expect(snap.highAlerts).toBe(1);
    expect(snap.monitoredHosts).toBe(1);
    expect(snap.rulesEnabled).toBe(7);
    expect(snap.totalBytes).toBe(1280);
  });
});
