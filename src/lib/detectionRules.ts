import type { Alert, DetectionRule, NetworkEvent, RuleContext, Severity } from "../types";
import {
  C2_DOMAINS_DEMO,
  RISKY_PORTS,
  SUSPICIOUS_DGA_PATTERN,
  SUSPICIOUS_EXTERNAL_IPS,
  isSuspiciousIp,
} from "../data/threatIntel";

export interface DetectionThresholds {
  portScanUniquePorts: number;
  portScanWindowMs: number;
  bruteForceFailures: number;
  bruteForceWindowMs: number;
  largeTransferBytes: number;
  blockedConnectionsCount: number;
  blockedConnectionsWindowMs: number;
}

export const DEFAULT_THRESHOLDS: DetectionThresholds = {
  portScanUniquePorts: 15,
  portScanWindowMs: 5 * 60 * 1000,
  bruteForceFailures: 8,
  bruteForceWindowMs: 5 * 60 * 1000,
  largeTransferBytes: 100_000_000,
  blockedConnectionsCount: 8,
  blockedConnectionsWindowMs: 10 * 60 * 1000,
};

function alertId(parts: string[]): string {
  // Stable id per (rule, source, dest, time-bucket) — used as the natural
  // deduplication key so the same activity does not flood the alerts list.
  return parts.filter(Boolean).join("::");
}

function timeBucket(timestamp: string, bucketMs: number): number {
  return Math.floor(new Date(timestamp).getTime() / bucketMs);
}

function makeAlert(args: {
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  category: string;
  recommendedAction: string;
  timestamp: string;
  sourceIp?: string;
  destinationIp?: string;
  protocol?: NetworkEvent["protocol"];
  port?: number;
  riskScore: number;
  evidence: string[];
  eventIds: string[];
  bucketKey: string;
}): Alert {
  return {
    id: alertId([args.ruleId, args.bucketKey]),
    timestamp: args.timestamp,
    title: args.title,
    description: args.description,
    severity: args.severity,
    status: "open",
    sourceIp: args.sourceIp,
    destinationIp: args.destinationIp,
    protocol: args.protocol,
    port: args.port,
    ruleId: args.ruleId,
    category: args.category,
    riskScore: args.riskScore,
    evidence: args.evidence,
    recommendedAction: args.recommendedAction,
    eventIds: args.eventIds,
  };
}

function newestTimestamp(events: NetworkEvent[]): string {
  return events.reduce((acc, e) => (e.timestamp > acc ? e.timestamp : acc), events[0]?.timestamp ?? new Date().toISOString());
}

const portScanRule: DetectionRule = {
  id: "RULE-001-PORT-SCAN",
  name: "Possible Port Scan Detected",
  description:
    "Triggers when a single source IP attempts connections to many distinct ports on a single destination host within a short window.",
  severity: "high",
  category: "Reconnaissance",
  recommendedAction:
    "Review firewall logs for the source IP, validate whether the target should be externally reachable, and consider a temporary block.",
  evaluate(events) {
    const t = DEFAULT_THRESHOLDS;
    const grouped = new Map<string, NetworkEvent[]>();
    for (const e of events) {
      if (e.eventType !== "connection_attempt") continue;
      if (!e.port) continue;
      const bucket = timeBucket(e.timestamp, t.portScanWindowMs);
      const key = `${e.sourceIp}->${e.destinationIp}@${bucket}`;
      const list = grouped.get(key);
      if (list) list.push(e);
      else grouped.set(key, [e]);
    }
    const alerts: Alert[] = [];
    for (const [key, list] of grouped) {
      const ports = new Set(list.map((e) => e.port));
      if (ports.size < t.portScanUniquePorts) continue;
      const sample = list[0];
      const ts = newestTimestamp(list);
      alerts.push(
        makeAlert({
          ruleId: portScanRule.id,
          title: "Possible Port Scan Detected",
          description: `Source ${sample.sourceIp} touched ${ports.size} distinct ports on ${sample.destinationIp} within the detection window.`,
          severity: ports.size >= 30 ? "critical" : "high",
          category: portScanRule.category,
          recommendedAction: portScanRule.recommendedAction,
          timestamp: ts,
          sourceIp: sample.sourceIp,
          destinationIp: sample.destinationIp,
          protocol: sample.protocol,
          riskScore: Math.min(95, 50 + ports.size),
          evidence: [
            `Distinct ports observed: ${ports.size}`,
            `First seen: ${list[list.length - 1].timestamp}`,
            `Last seen: ${ts}`,
            `Sample ports: ${Array.from(ports).slice(0, 6).join(", ")}`,
          ],
          eventIds: list.map((e) => e.id),
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

const bruteForceRule: DetectionRule = {
  id: "RULE-002-BRUTE-FORCE",
  name: "Brute Force Login Pattern",
  description:
    "Triggers on repeated failed authentication attempts from the same source against the same destination within a short window.",
  severity: "high",
  category: "Credential Access",
  recommendedAction:
    "Check authentication logs for the affected account, lock or rotate credentials if confirmed, and add a temporary source-IP block.",
  evaluate(events) {
    const t = DEFAULT_THRESHOLDS;
    const grouped = new Map<string, NetworkEvent[]>();
    for (const e of events) {
      if (e.eventType !== "failed_login") continue;
      const bucket = timeBucket(e.timestamp, t.bruteForceWindowMs);
      const key = `${e.sourceIp}->${e.destinationIp}@${bucket}`;
      const list = grouped.get(key);
      if (list) list.push(e);
      else grouped.set(key, [e]);
    }
    const alerts: Alert[] = [];
    for (const [key, list] of grouped) {
      if (list.length < t.bruteForceFailures) continue;
      const sample = list[0];
      const ts = newestTimestamp(list);
      alerts.push(
        makeAlert({
          ruleId: bruteForceRule.id,
          title: "Brute Force Login Pattern",
          description: `Source ${sample.sourceIp} produced ${list.length} failed authentication attempts against ${sample.destinationIp}.`,
          severity: list.length >= 20 ? "critical" : "high",
          category: bruteForceRule.category,
          recommendedAction: bruteForceRule.recommendedAction,
          timestamp: ts,
          sourceIp: sample.sourceIp,
          destinationIp: sample.destinationIp,
          protocol: sample.protocol,
          port: sample.port,
          riskScore: Math.min(95, 40 + list.length * 2),
          evidence: [
            `Failed attempts: ${list.length}`,
            `Window: ${t.bruteForceWindowMs / 60000}m`,
            `Target service port: ${sample.port}`,
          ],
          eventIds: list.map((e) => e.id),
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

const suspiciousDnsRule: DetectionRule = {
  id: "RULE-003-SUSPICIOUS-DNS",
  name: "Suspicious DNS Query",
  description:
    "Triggers on queries to known-bad demo C2 domains or to long, random-looking subdomains that resemble DGA traffic.",
  severity: "medium",
  category: "Command and Control",
  recommendedAction:
    "Review DNS query logs and endpoint telemetry for the source host, isolate if a callback pattern is confirmed.",
  evaluate(events) {
    const alerts: Alert[] = [];
    const seen = new Set<string>();
    for (const e of events) {
      if (e.eventType !== "dns_query") continue;
      if (!e.domain) continue;
      const isC2 = C2_DOMAINS_DEMO.includes(e.domain);
      const isDga = SUSPICIOUS_DGA_PATTERN.test(e.domain);
      if (!isC2 && !isDga) continue;
      const key = `${e.sourceIp}::${e.domain}`;
      if (seen.has(key)) continue;
      seen.add(key);
      alerts.push(
        makeAlert({
          ruleId: suspiciousDnsRule.id,
          title: "Suspicious DNS Query",
          description: isC2
            ? `Host ${e.host ?? e.sourceIp} resolved a domain on the demo threat intel list (${e.domain}).`
            : `Host ${e.host ?? e.sourceIp} resolved a long random-looking domain (${e.domain}) consistent with DGA behavior.`,
          severity: isC2 ? "high" : "medium",
          category: suspiciousDnsRule.category,
          recommendedAction: suspiciousDnsRule.recommendedAction,
          timestamp: e.timestamp,
          sourceIp: e.sourceIp,
          destinationIp: e.destinationIp,
          protocol: "DNS",
          port: 53,
          riskScore: isC2 ? 80 : 60,
          evidence: [
            `Resolved domain: ${e.domain}`,
            `Match type: ${isC2 ? "threat intel demo list" : "DGA pattern"}`,
            `Source host: ${e.host ?? "unknown"}`,
          ],
          eventIds: [e.id],
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

const largeTransferRule: DetectionRule = {
  id: "RULE-004-LARGE-TRANSFER",
  name: "Large Outbound Data Transfer",
  description:
    "Triggers when a single data transfer event exceeds the configured byte threshold from an internal host.",
  severity: "high",
  category: "Exfiltration",
  recommendedAction:
    "Confirm whether the transfer was expected, identify the user/process, and block the destination if unauthorized.",
  evaluate(events) {
    const t = DEFAULT_THRESHOLDS;
    const alerts: Alert[] = [];
    for (const e of events) {
      if (e.eventType !== "data_transfer") continue;
      if (e.bytes < t.largeTransferBytes) continue;
      const key = `${e.sourceIp}->${e.destinationIp}::${timeBucket(e.timestamp, 60_000)}`;
      alerts.push(
        makeAlert({
          ruleId: largeTransferRule.id,
          title: "Large Outbound Data Transfer",
          description: `Host ${e.host ?? e.sourceIp} transferred ${(e.bytes / 1_000_000).toFixed(0)} MB to ${e.destinationIp} in a single flow.`,
          severity: e.bytes > 500_000_000 ? "critical" : "high",
          category: largeTransferRule.category,
          recommendedAction: largeTransferRule.recommendedAction,
          timestamp: e.timestamp,
          sourceIp: e.sourceIp,
          destinationIp: e.destinationIp,
          protocol: e.protocol,
          port: e.port,
          riskScore: Math.min(95, 50 + Math.floor(e.bytes / 20_000_000)),
          evidence: [
            `Bytes transferred: ${e.bytes.toLocaleString()}`,
            `Packets: ${e.packets.toLocaleString()}`,
            `Threshold: ${t.largeTransferBytes.toLocaleString()} bytes`,
          ],
          eventIds: [e.id],
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

const malwareCallbackRule: DetectionRule = {
  id: "RULE-005-MALWARE-CALLBACK",
  name: "Simulated Malware Callback",
  description:
    "Triggers when an internal host communicates with an external IP that matches the demo threat intel list.",
  severity: "critical",
  category: "Command and Control",
  recommendedAction:
    "Isolate the host, capture volatile memory/forensics, and rotate any credentials it had access to.",
  evaluate(events) {
    const alerts: Alert[] = [];
    const seen = new Set<string>();
    for (const e of events) {
      if (e.eventType !== "malware_callback_simulated" && !isSuspiciousIp(e.destinationIp)) continue;
      if (!isSuspiciousIp(e.destinationIp)) continue;
      const key = `${e.sourceIp}::${e.destinationIp}::${timeBucket(e.timestamp, 5 * 60 * 1000)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      alerts.push(
        makeAlert({
          ruleId: malwareCallbackRule.id,
          title: "Simulated Malware Callback",
          description: `Internal host ${e.host ?? e.sourceIp} contacted ${e.destinationIp}, which matches the demo threat intel list.`,
          severity: "critical",
          category: malwareCallbackRule.category,
          recommendedAction: malwareCallbackRule.recommendedAction,
          timestamp: e.timestamp,
          sourceIp: e.sourceIp,
          destinationIp: e.destinationIp,
          protocol: e.protocol,
          port: e.port,
          riskScore: 92,
          evidence: [
            `Destination matched threat intel: ${e.destinationIp}`,
            `Protocol: ${e.protocol}`,
            e.domain ? `Domain: ${e.domain}` : "Domain: (none)",
          ],
          eventIds: [e.id],
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

const unusualPortRule: DetectionRule = {
  id: "RULE-006-UNUSUAL-PORT",
  name: "Unusual Protocol Activity",
  description:
    "Triggers when traffic is observed on risky/unexpected ports (e.g., 23, 445, 3389, 1433).",
  severity: "medium",
  category: "Policy Violation",
  recommendedAction:
    "Confirm whether the port should be in use, review firewall posture, and disable legacy services if not required.",
  evaluate(events) {
    const alerts: Alert[] = [];
    const seen = new Set<string>();
    for (const e of events) {
      if (e.port === undefined) continue;
      if (!RISKY_PORTS.has(e.port)) continue;
      if (e.eventType === "blocked_connection") continue;
      const key = `${e.sourceIp}->${e.destinationIp}::${e.port}::${timeBucket(e.timestamp, 5 * 60 * 1000)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      alerts.push(
        makeAlert({
          ruleId: unusualPortRule.id,
          title: "Unusual Protocol Activity",
          description: `Connection observed on risky port ${e.port} between ${e.sourceIp} and ${e.destinationIp}.`,
          severity: "medium",
          category: unusualPortRule.category,
          recommendedAction: unusualPortRule.recommendedAction,
          timestamp: e.timestamp,
          sourceIp: e.sourceIp,
          destinationIp: e.destinationIp,
          protocol: e.protocol,
          port: e.port,
          riskScore: 55,
          evidence: [
            `Port: ${e.port} (in risky-port list)`,
            `Protocol: ${e.protocol}`,
            `Event type: ${e.eventType}`,
          ],
          eventIds: [e.id],
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

const blockedFloodRule: DetectionRule = {
  id: "RULE-007-BLOCKED-FLOOD",
  name: "Repeated Blocked Connections",
  description:
    "Triggers when many blocked/failed connections originate from the same source within a short window — often indicates probing.",
  severity: "medium",
  category: "Network Abuse",
  recommendedAction:
    "Check the source IP reputation, extend the block duration if appropriate, and document the pattern in the incident log.",
  evaluate(events) {
    const t = DEFAULT_THRESHOLDS;
    const grouped = new Map<string, NetworkEvent[]>();
    for (const e of events) {
      if (e.eventType !== "blocked_connection") continue;
      const bucket = timeBucket(e.timestamp, t.blockedConnectionsWindowMs);
      const key = `${e.sourceIp}@${bucket}`;
      const list = grouped.get(key);
      if (list) list.push(e);
      else grouped.set(key, [e]);
    }
    const alerts: Alert[] = [];
    for (const [key, list] of grouped) {
      if (list.length < t.blockedConnectionsCount) continue;
      const sample = list[0];
      const ts = newestTimestamp(list);
      alerts.push(
        makeAlert({
          ruleId: blockedFloodRule.id,
          title: "Repeated Blocked Connections",
          description: `Source ${sample.sourceIp} hit the firewall ${list.length} times in the last ${t.blockedConnectionsWindowMs / 60000}m.`,
          severity: list.length >= 18 ? "high" : "medium",
          category: blockedFloodRule.category,
          recommendedAction: blockedFloodRule.recommendedAction,
          timestamp: ts,
          sourceIp: sample.sourceIp,
          destinationIp: sample.destinationIp,
          riskScore: Math.min(85, 35 + list.length * 2),
          evidence: [
            `Blocked attempts: ${list.length}`,
            `Targets: ${Array.from(new Set(list.map((e) => e.destinationIp))).slice(0, 5).join(", ")}`,
            `Threat intel match on source: ${SUSPICIOUS_EXTERNAL_IPS.includes(sample.sourceIp) ? "yes" : "no"}`,
          ],
          eventIds: list.map((e) => e.id),
          bucketKey: key,
        })
      );
    }
    return alerts;
  },
};

export const DETECTION_RULES: DetectionRule[] = [
  portScanRule,
  bruteForceRule,
  suspiciousDnsRule,
  largeTransferRule,
  malwareCallbackRule,
  unusualPortRule,
  blockedFloodRule,
];

export function evaluateAllRules(events: NetworkEvent[], context?: RuleContext): Alert[] {
  const all: Alert[] = [];
  for (const rule of DETECTION_RULES) {
    all.push(...rule.evaluate(events, context));
  }
  // Final dedupe by id (rules already bucket internally; this is a safety net).
  const byId = new Map<string, Alert>();
  for (const a of all) {
    const existing = byId.get(a.id);
    if (!existing) {
      byId.set(a.id, a);
      continue;
    }
    if (new Date(a.timestamp).getTime() > new Date(existing.timestamp).getTime()) {
      byId.set(a.id, a);
    }
  }
  return Array.from(byId.values()).sort(
    (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
}
