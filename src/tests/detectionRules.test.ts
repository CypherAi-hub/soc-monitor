import { describe, expect, it } from "vitest";
import {
  DETECTION_RULES,
  DEFAULT_THRESHOLDS,
  evaluateAllRules,
} from "../lib/detectionRules";
import type { NetworkEvent } from "../types";
import { C2_DOMAINS_DEMO, SUSPICIOUS_EXTERNAL_IPS } from "../data/threatIntel";

const NOW = Date.now();

function ts(secAgo: number): string {
  return new Date(NOW - secAgo * 1000).toISOString();
}

let counter = 0;
function id(): string {
  counter += 1;
  return `evt-${counter}`;
}

function baseEvent(overrides: Partial<NetworkEvent>): NetworkEvent {
  return {
    id: id(),
    timestamp: ts(0),
    sourceIp: "10.0.0.20",
    destinationIp: "10.0.0.10",
    protocol: "TCP",
    port: 443,
    bytes: 500,
    packets: 1,
    eventType: "connection_attempt",
    riskScore: 5,
    tags: [],
    ...overrides,
  };
}

describe("port scan rule", () => {
  it("triggers when one source hits many distinct ports on one destination", () => {
    const events: NetworkEvent[] = [];
    for (let i = 0; i < DEFAULT_THRESHOLDS.portScanUniquePorts + 5; i += 1) {
      events.push(
        baseEvent({
          sourceIp: "45.83.12.91",
          destinationIp: "10.0.0.20",
          port: 1000 + i,
          eventType: "connection_attempt",
          timestamp: ts(60 + i),
        })
      );
    }
    const alerts = evaluateAllRules(events);
    const portScans = alerts.filter((a) => a.ruleId === "RULE-001-PORT-SCAN");
    expect(portScans.length).toBeGreaterThan(0);
    expect(portScans[0].sourceIp).toBe("45.83.12.91");
  });

  it("does not trigger on a small number of distinct ports", () => {
    const events: NetworkEvent[] = [];
    for (let i = 0; i < 3; i += 1) {
      events.push(
        baseEvent({
          sourceIp: "45.83.12.91",
          destinationIp: "10.0.0.20",
          port: 8000 + i,
          eventType: "connection_attempt",
        })
      );
    }
    const alerts = evaluateAllRules(events);
    expect(alerts.filter((a) => a.ruleId === "RULE-001-PORT-SCAN")).toHaveLength(0);
  });
});

describe("brute force rule", () => {
  it("triggers on repeated failed logins from same source", () => {
    const events: NetworkEvent[] = [];
    for (let i = 0; i < DEFAULT_THRESHOLDS.bruteForceFailures + 2; i += 1) {
      events.push(
        baseEvent({
          sourceIp: "91.240.118.22",
          destinationIp: "10.0.0.40",
          port: 22,
          protocol: "SSH",
          eventType: "failed_login",
          timestamp: ts(120 + i),
        })
      );
    }
    const alerts = evaluateAllRules(events);
    const brute = alerts.filter((a) => a.ruleId === "RULE-002-BRUTE-FORCE");
    expect(brute).toHaveLength(1);
    expect(brute[0].sourceIp).toBe("91.240.118.22");
  });

  it("does not trigger on a few isolated failed logins", () => {
    const events: NetworkEvent[] = [];
    for (let i = 0; i < 2; i += 1) {
      events.push(baseEvent({ eventType: "failed_login", port: 22, protocol: "SSH" }));
    }
    expect(evaluateAllRules(events).filter((a) => a.ruleId === "RULE-002-BRUTE-FORCE")).toHaveLength(0);
  });
});

describe("large transfer rule", () => {
  it("triggers when bytes exceed threshold", () => {
    const event = baseEvent({
      eventType: "data_transfer",
      bytes: DEFAULT_THRESHOLDS.largeTransferBytes + 1,
      sourceIp: "10.0.0.30",
      destinationIp: SUSPICIOUS_EXTERNAL_IPS[0],
    });
    const alerts = evaluateAllRules([event]);
    expect(alerts.find((a) => a.ruleId === "RULE-004-LARGE-TRANSFER")).toBeDefined();
  });

  it("does not trigger below threshold", () => {
    const event = baseEvent({
      eventType: "data_transfer",
      bytes: 100_000,
    });
    expect(evaluateAllRules([event]).filter((a) => a.ruleId === "RULE-004-LARGE-TRANSFER")).toHaveLength(0);
  });
});

describe("malware callback rule", () => {
  it("triggers on traffic to a threat-intel-listed destination", () => {
    const event = baseEvent({
      eventType: "malware_callback_simulated",
      sourceIp: "10.0.1.45",
      destinationIp: SUSPICIOUS_EXTERNAL_IPS[0],
      domain: C2_DOMAINS_DEMO[0],
      protocol: "HTTPS",
      port: 443,
    });
    const alerts = evaluateAllRules([event]);
    const cb = alerts.find((a) => a.ruleId === "RULE-005-MALWARE-CALLBACK");
    expect(cb).toBeDefined();
    expect(cb?.severity).toBe("critical");
  });
});

describe("suspicious DNS rule", () => {
  it("triggers on a known C2 demo domain", () => {
    const event = baseEvent({
      eventType: "dns_query",
      protocol: "DNS",
      port: 53,
      domain: C2_DOMAINS_DEMO[0],
    });
    expect(evaluateAllRules([event]).find((a) => a.ruleId === "RULE-003-SUSPICIOUS-DNS")).toBeDefined();
  });

  it("triggers on a long random-looking domain", () => {
    const event = baseEvent({
      eventType: "dns_query",
      protocol: "DNS",
      port: 53,
      domain: "abc123def456g.example",
    });
    expect(evaluateAllRules([event]).find((a) => a.ruleId === "RULE-003-SUSPICIOUS-DNS")).toBeDefined();
  });

  it("does not trigger on a normal domain", () => {
    const event = baseEvent({
      eventType: "dns_query",
      protocol: "DNS",
      port: 53,
      domain: "github.com",
    });
    expect(evaluateAllRules([event]).filter((a) => a.ruleId === "RULE-003-SUSPICIOUS-DNS")).toHaveLength(0);
  });
});

describe("blocked flood rule", () => {
  it("triggers when many blocks come from one source", () => {
    const events: NetworkEvent[] = [];
    for (let i = 0; i < DEFAULT_THRESHOLDS.blockedConnectionsCount + 3; i += 1) {
      events.push(
        baseEvent({
          sourceIp: "203.0.113.77",
          destinationIp: "10.0.0.10",
          eventType: "blocked_connection",
          port: 3389,
          timestamp: ts(60 + i),
        })
      );
    }
    expect(evaluateAllRules(events).find((a) => a.ruleId === "RULE-007-BLOCKED-FLOOD")).toBeDefined();
  });
});

describe("unusual port rule", () => {
  it("triggers on traffic to a risky port", () => {
    const event = baseEvent({ port: 3389, eventType: "connection_attempt" });
    expect(evaluateAllRules([event]).find((a) => a.ruleId === "RULE-006-UNUSUAL-PORT")).toBeDefined();
  });

  it("does not trigger on a normal HTTPS connection", () => {
    const event = baseEvent({ port: 443, eventType: "tls_connection" });
    expect(evaluateAllRules([event]).filter((a) => a.ruleId === "RULE-006-UNUSUAL-PORT")).toHaveLength(0);
  });
});

describe("normal traffic", () => {
  it("does not trigger any alerts on small benign traffic", () => {
    const events: NetworkEvent[] = [
      baseEvent({ port: 443, eventType: "tls_connection", bytes: 800 }),
      baseEvent({ port: 53, protocol: "DNS", eventType: "dns_query", domain: "github.com" }),
      baseEvent({ port: 80, protocol: "HTTP", eventType: "http_request", bytes: 1500 }),
    ];
    expect(evaluateAllRules(events)).toHaveLength(0);
  });
});

describe("rule registry", () => {
  it("exposes all 7 rules with stable ids", () => {
    const ids = DETECTION_RULES.map((r) => r.id);
    expect(ids).toEqual([
      "RULE-001-PORT-SCAN",
      "RULE-002-BRUTE-FORCE",
      "RULE-003-SUSPICIOUS-DNS",
      "RULE-004-LARGE-TRANSFER",
      "RULE-005-MALWARE-CALLBACK",
      "RULE-006-UNUSUAL-PORT",
      "RULE-007-BLOCKED-FLOOD",
    ]);
  });

  it("deduplicates alerts by stable id across re-evaluation", () => {
    const events: NetworkEvent[] = [];
    for (let i = 0; i < DEFAULT_THRESHOLDS.bruteForceFailures + 5; i += 1) {
      events.push(
        baseEvent({
          sourceIp: "91.240.118.22",
          destinationIp: "10.0.0.40",
          port: 22,
          protocol: "SSH",
          eventType: "failed_login",
          timestamp: ts(120),
        })
      );
    }
    const a1 = evaluateAllRules(events).filter((a) => a.ruleId === "RULE-002-BRUTE-FORCE");
    const a2 = evaluateAllRules(events).filter((a) => a.ruleId === "RULE-002-BRUTE-FORCE");
    expect(a1).toHaveLength(1);
    expect(a1[0].id).toEqual(a2[0].id);
  });
});
