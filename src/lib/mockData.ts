import type {
  Host,
  HostRole,
  NetworkEvent,
  Protocol,
  EventType,
} from "../types";
import {
  C2_DOMAINS_DEMO,
  RISKY_PORTS,
  SUSPICIOUS_EXTERNAL_IPS,
} from "../data/threatIntel";

// Deterministic PRNG (mulberry32) so demos and tests are reproducible.
export function createRng(seed: number): () => number {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)];
}

function intBetween(rng: () => number, min: number, max: number): number {
  return Math.floor(rng() * (max - min + 1)) + min;
}

function uuid(rng: () => number): string {
  // Short non-cryptographic id, stable per seed.
  const hex = "0123456789abcdef";
  let s = "";
  for (let i = 0; i < 12; i += 1) s += hex[Math.floor(rng() * 16)];
  return s;
}

const SAFE_EXTERNAL_IPS = [
  "8.8.8.8",
  "1.1.1.1",
  "151.101.1.69",
  "140.82.114.4",
  "104.16.132.229",
  "172.217.0.46",
];

function randomExternalIp(rng: () => number, suspicious = false): string {
  if (suspicious) return pick(rng, SUSPICIOUS_EXTERNAL_IPS);
  return pick(rng, SAFE_EXTERNAL_IPS);
}

function randomMac(rng: () => number): string {
  const hex = "0123456789abcdef";
  const parts: string[] = [];
  for (let i = 0; i < 6; i += 1) {
    parts.push(hex[Math.floor(rng() * 16)] + hex[Math.floor(rng() * 16)]);
  }
  return parts.join(":");
}

const HOST_TEMPLATES: Array<Omit<Host, "id" | "lastSeen" | "mac" | "openPorts" | "riskScore" | "activeAlerts" | "owner">> = [
  { hostname: "dc-01", ip: "10.0.0.10", role: "domain_controller", os: "Windows Server 2022", status: "online" },
  { hostname: "web-01", ip: "10.0.0.20", role: "web_server", os: "Ubuntu 22.04", status: "online" },
  { hostname: "db-01", ip: "10.0.0.30", role: "database", os: "PostgreSQL 16 / Debian 12", status: "online" },
  { hostname: "vpn-01", ip: "10.0.0.40", role: "vpn_gateway", os: "OpenBSD 7.5", status: "online" },
  { hostname: "fw-01", ip: "10.0.0.1", role: "firewall", os: "pfSense 2.7", status: "online" },
  { hostname: "ws-fin-07", ip: "10.0.1.45", role: "workstation", os: "Windows 11", status: "online" },
  { hostname: "ws-eng-12", ip: "10.0.1.63", role: "workstation", os: "macOS 14.5", status: "online" },
  { hostname: "nas-01", ip: "10.0.0.50", role: "file_server", os: "TrueNAS Scale", status: "degraded" },
];

const ROLE_PORTS: Record<HostRole, number[]> = {
  domain_controller: [53, 88, 135, 389, 445, 3389],
  web_server: [22, 80, 443],
  database: [22, 5432],
  vpn_gateway: [443, 1194, 51820],
  firewall: [22, 443],
  workstation: [],
  router: [22, 80],
  server: [22, 80, 443],
  file_server: [22, 445, 2049],
};

const OWNERS = ["secops", "platform", "ops", "finance-it", "engineering"];

export interface GeneratorOptions {
  seed?: number;
  events?: number;
  bursts?: boolean;
  hosts?: number;
  windowMinutes?: number;
}

const DEFAULTS: Required<GeneratorOptions> = {
  seed: 1337,
  events: 320,
  bursts: true,
  hosts: 8,
  windowMinutes: 30,
};

export function generateHosts(opts: GeneratorOptions = {}): Host[] {
  const cfg = { ...DEFAULTS, ...opts };
  const rng = createRng(cfg.seed);
  const now = Date.now();
  const count = Math.min(cfg.hosts, HOST_TEMPLATES.length);
  return HOST_TEMPLATES.slice(0, count).map((tpl, idx) => {
    const lastSeen = new Date(now - intBetween(rng, 0, 1000 * 60 * 5)).toISOString();
    const ports = ROLE_PORTS[tpl.role] ?? [];
    return {
      id: `host-${idx + 1}`,
      hostname: tpl.hostname,
      ip: tpl.ip,
      mac: randomMac(rng),
      role: tpl.role,
      os: tpl.os,
      status: tpl.status,
      lastSeen,
      openPorts: ports,
      riskScore: intBetween(rng, 8, 35),
      activeAlerts: 0,
      owner: pick(rng, OWNERS),
    };
  });
}

const PROTOCOLS: Protocol[] = ["TCP", "UDP", "DNS", "HTTP", "HTTPS"];

const NORMAL_EVENT_TYPES: EventType[] = [
  "connection_attempt",
  "dns_query",
  "http_request",
  "tls_connection",
  "data_transfer",
];

function ts(now: number, secAgo: number): string {
  return new Date(now - secAgo * 1000).toISOString();
}

function buildBaselineEvent(rng: () => number, hosts: Host[], now: number, ageSec: number): NetworkEvent {
  const host = pick(rng, hosts);
  const protocol = pick(rng, PROTOCOLS);
  const eventType = pick(rng, NORMAL_EVENT_TYPES);
  const isOutbound = rng() > 0.4;
  const sourceIp = isOutbound ? host.ip : randomExternalIp(rng);
  const destinationIp = isOutbound ? randomExternalIp(rng) : host.ip;
  const port =
    eventType === "dns_query"
      ? 53
      : protocol === "HTTPS"
        ? 443
        : protocol === "HTTP"
          ? 80
          : pick(rng, [22, 80, 443, 3306, 5432, 8080]);
  const bytes = intBetween(rng, 80, 8000);
  const packets = Math.max(1, Math.round(bytes / 600));
  return {
    id: uuid(rng),
    timestamp: ts(now, ageSec),
    sourceIp,
    destinationIp,
    protocol,
    port,
    bytes,
    packets,
    eventType,
    riskScore: intBetween(rng, 1, 18),
    tags: ["baseline"],
    host: host.hostname,
    domain: eventType === "dns_query" ? pick(rng, ["github.com", "api.stripe.com", "cloudflare.com", "google.com"]) : undefined,
  };
}

function buildPortScanBurst(rng: () => number, target: Host, now: number, ageSec: number): NetworkEvent[] {
  const attacker = pick(rng, SUSPICIOUS_EXTERNAL_IPS);
  const events: NetworkEvent[] = [];
  const portCount = intBetween(rng, 25, 45);
  for (let i = 0; i < portCount; i += 1) {
    const port = intBetween(rng, 1, 10000);
    events.push({
      id: uuid(rng),
      timestamp: ts(now, ageSec - i * 0.5),
      sourceIp: attacker,
      destinationIp: target.ip,
      protocol: "TCP",
      port,
      bytes: intBetween(rng, 40, 80),
      packets: 1,
      eventType: "connection_attempt",
      riskScore: intBetween(rng, 50, 80),
      tags: ["scan", "recon"],
      host: target.hostname,
    });
  }
  return events;
}

function buildBruteForceBurst(rng: () => number, target: Host, now: number, ageSec: number): NetworkEvent[] {
  const attacker = pick(rng, SUSPICIOUS_EXTERNAL_IPS);
  const events: NetworkEvent[] = [];
  const attempts = intBetween(rng, 18, 28);
  for (let i = 0; i < attempts; i += 1) {
    events.push({
      id: uuid(rng),
      timestamp: ts(now, ageSec - i * 1.5),
      sourceIp: attacker,
      destinationIp: target.ip,
      protocol: target.role === "vpn_gateway" ? "HTTPS" : "SSH",
      port: target.role === "vpn_gateway" ? 443 : 22,
      bytes: intBetween(rng, 200, 800),
      packets: intBetween(rng, 4, 9),
      eventType: "failed_login",
      riskScore: intBetween(rng, 55, 85),
      tags: ["auth_failure", "brute_force"],
      host: target.hostname,
      userAgent: "curl/8.2.0",
    });
  }
  return events;
}

function buildC2Callback(rng: () => number, source: Host, now: number, ageSec: number): NetworkEvent {
  const dest = pick(rng, SUSPICIOUS_EXTERNAL_IPS);
  return {
    id: uuid(rng),
    timestamp: ts(now, ageSec),
    sourceIp: source.ip,
    destinationIp: dest,
    protocol: "HTTPS",
    port: 443,
    bytes: intBetween(rng, 500, 4000),
    packets: intBetween(rng, 6, 14),
    eventType: "malware_callback_simulated",
    riskScore: intBetween(rng, 75, 95),
    tags: ["c2", "callback", "threat_intel_match"],
    host: source.hostname,
    domain: pick(rng, C2_DOMAINS_DEMO),
  };
}

function buildLargeTransfer(rng: () => number, source: Host, now: number, ageSec: number): NetworkEvent {
  const dest = pick(rng, SUSPICIOUS_EXTERNAL_IPS);
  return {
    id: uuid(rng),
    timestamp: ts(now, ageSec),
    sourceIp: source.ip,
    destinationIp: dest,
    protocol: "HTTPS",
    port: 443,
    bytes: intBetween(rng, 250_000_000, 900_000_000),
    packets: intBetween(rng, 60_000, 200_000),
    eventType: "data_transfer",
    riskScore: intBetween(rng, 65, 90),
    tags: ["exfiltration_candidate", "large_transfer"],
    host: source.hostname,
  };
}

function buildSuspiciousDns(rng: () => number, source: Host, now: number, ageSec: number): NetworkEvent {
  const dgaDomain = `${uuid(rng).slice(0, 12)}.example`;
  return {
    id: uuid(rng),
    timestamp: ts(now, ageSec),
    sourceIp: source.ip,
    destinationIp: "10.0.0.1",
    protocol: "DNS",
    port: 53,
    bytes: intBetween(rng, 90, 220),
    packets: 1,
    eventType: "dns_query",
    riskScore: intBetween(rng, 45, 70),
    tags: ["dns", "dga_pattern"],
    host: source.hostname,
    domain: dgaDomain,
  };
}

function buildBlockedConnections(rng: () => number, source: Host, now: number, ageSec: number): NetworkEvent[] {
  const attacker = pick(rng, SUSPICIOUS_EXTERNAL_IPS);
  const events: NetworkEvent[] = [];
  const count = intBetween(rng, 12, 22);
  for (let i = 0; i < count; i += 1) {
    events.push({
      id: uuid(rng),
      timestamp: ts(now, ageSec - i * 0.8),
      sourceIp: attacker,
      destinationIp: source.ip,
      protocol: "TCP",
      port: pick(rng, [3389, 445, 5985]),
      bytes: intBetween(rng, 40, 120),
      packets: 1,
      eventType: "blocked_connection",
      riskScore: intBetween(rng, 40, 70),
      tags: ["firewall_block", "policy_violation"],
      host: source.hostname,
    });
  }
  return events;
}

function buildUnusualProtocol(rng: () => number, source: Host, now: number, ageSec: number): NetworkEvent {
  return {
    id: uuid(rng),
    timestamp: ts(now, ageSec),
    sourceIp: source.ip,
    destinationIp: pick(rng, SUSPICIOUS_EXTERNAL_IPS),
    protocol: "TCP",
    port: pick(rng, Array.from(RISKY_PORTS)),
    bytes: intBetween(rng, 200, 1500),
    packets: intBetween(rng, 2, 7),
    eventType: "unusual_protocol",
    riskScore: intBetween(rng, 50, 75),
    tags: ["unusual_port", "policy_violation"],
    host: source.hostname,
  };
}

export interface GeneratedDataset {
  hosts: Host[];
  events: NetworkEvent[];
  generatedAt: string;
  seed: number;
}

export function generateDataset(opts: GeneratorOptions = {}): GeneratedDataset {
  const cfg = { ...DEFAULTS, ...opts };
  const rng = createRng(cfg.seed);
  const hosts = generateHosts(cfg);
  const now = Date.now();
  const windowSec = cfg.windowMinutes * 60;
  const events: NetworkEvent[] = [];

  for (let i = 0; i < cfg.events; i += 1) {
    const ageSec = Math.floor(rng() * windowSec);
    events.push(buildBaselineEvent(rng, hosts, now, ageSec));
  }

  if (cfg.bursts) {
    const web = hosts.find((h) => h.hostname === "web-01") ?? hosts[0];
    const vpn = hosts.find((h) => h.hostname === "vpn-01") ?? hosts[0];
    const ws = hosts.find((h) => h.hostname === "ws-fin-07") ?? hosts[0];
    const dc = hosts.find((h) => h.hostname === "dc-01") ?? hosts[0];
    const db = hosts.find((h) => h.hostname === "db-01") ?? hosts[0];

    events.push(...buildPortScanBurst(rng, web, now, intBetween(rng, 60, 240)));
    events.push(...buildBruteForceBurst(rng, vpn, now, intBetween(rng, 120, 360)));
    events.push(buildC2Callback(rng, ws, now, intBetween(rng, 30, 200)));
    events.push(buildC2Callback(rng, ws, now, intBetween(rng, 30, 200)));
    events.push(buildLargeTransfer(rng, db, now, intBetween(rng, 30, 200)));
    events.push(buildSuspiciousDns(rng, ws, now, intBetween(rng, 30, 200)));
    events.push(buildSuspiciousDns(rng, ws, now, intBetween(rng, 30, 200)));
    events.push(...buildBlockedConnections(rng, dc, now, intBetween(rng, 30, 200)));
    events.push(buildUnusualProtocol(rng, ws, now, intBetween(rng, 30, 200)));
  }

  events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  return {
    hosts,
    events,
    generatedAt: new Date(now).toISOString(),
    seed: cfg.seed,
  };
}
