// Packet investigation layer. Turns existing simulated `NetworkEvent` records
// into Wireshark-style `PacketRecord` objects. There is NO live capture in this
// module — every byte, hex string, MAC, and JA3 fingerprint is deterministically
// derived from the input event + a seeded PRNG so demos and tests are
// reproducible.

import type {
  Alert,
  Host,
  NetworkEvent,
  PacketDirection,
  PacketProtocol,
  PacketRecord,
  ProtocolLayer,
  ProtocolLayerField,
  TcpFlags,
} from "../types";
import { createRng } from "./mockData";
import {
  C2_DOMAINS_DEMO,
  RISKY_PORTS,
  SUSPICIOUS_DGA_PATTERN,
  isSuspiciousIp,
} from "../data/threatIntel";

// ─── Hashing helpers (FNV-1a 32-bit) ─────────────────────────────────────────
// Used everywhere we need a deterministic byte/number stream from a string.
// Pure function, no eval, no Function constructor.

function fnv1a(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    // 32-bit FNV prime multiply (kept safe via Math.imul + unsigned shift).
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function hashByteStream(seed: string, length: number): number[] {
  // Generate a deterministic stream of bytes (0–255) by re-hashing with an
  // appended counter. Same seed string + same length => identical bytes.
  const safeLen = Math.max(0, Math.min(length, 256));
  const out: number[] = [];
  for (let i = 0; i < safeLen; i += 1) {
    const h = fnv1a(`${seed}:${i}`);
    out.push(h & 0xff);
  }
  return out;
}

function toHex2(byte: number): string {
  const v = (byte & 0xff).toString(16);
  return v.length === 1 ? `0${v}` : v;
}

// ─── Public exports ──────────────────────────────────────────────────────────

export function buildRawHex(seedString: string, length: number): string {
  const bytes = hashByteStream(seedString, length);
  return bytes.map(toHex2).join(" ");
}

export function buildAsciiPreview(payload: string): string {
  let out = "";
  for (let i = 0; i < payload.length; i += 1) {
    const code = payload.charCodeAt(i);
    if (code >= 32 && code <= 126) {
      out += payload[i];
    } else {
      out += ".";
    }
  }
  return out;
}

export function derivePacketDirection(
  sourceIp: string,
  destinationIp: string,
): PacketDirection {
  const srcInternal = isInternalIp(sourceIp);
  const dstInternal = isInternalIp(destinationIp);
  if (srcInternal && dstInternal) return "internal_to_internal";
  if (srcInternal && !dstInternal) return "internal_to_external";
  if (!srcInternal && dstInternal) return "external_to_internal";
  return "external_to_external";
}

function isInternalIp(ip: string): boolean {
  return ip.startsWith("10.") || ip.startsWith("192.168.");
}

export function getPacketRiskScore(
  event: NetworkEvent,
  relatedAlertIds: string[],
  alerts: Alert[],
): number {
  let score = event.riskScore;
  if (relatedAlertIds.length > 0) {
    const linkedSeverities = alerts
      .filter((a) => relatedAlertIds.includes(a.id))
      .map((a) => a.severity);
    if (linkedSeverities.includes("critical")) score += 15;
    else if (linkedSeverities.includes("high")) score += 8;
    else if (linkedSeverities.includes("medium")) score += 3;
  }
  if (score > 100) score = 100;
  if (score < 0) score = 0;
  return score;
}

export function sortPacketsByNumber(packets: PacketRecord[]): PacketRecord[] {
  return [...packets].sort((a, b) => a.number - b.number);
}

// ─── Flow ID + MAC derivation ────────────────────────────────────────────────

function deriveFlowId(
  sourceIp: string,
  destinationIp: string,
  sourcePort: number | undefined,
  destinationPort: number | undefined,
  protocol: PacketProtocol,
): string {
  const ips = [sourceIp, destinationIp].sort();
  const ports = [sourcePort ?? 0, destinationPort ?? 0].sort((a, b) => a - b);
  return `flow-${ips[0]}-${ips[1]}-${ports[0]}-${ports[1]}-${protocol}`;
}

function deriveMacFromIp(ip: string): string {
  // 6 bytes derived from the IP — locally administered range (set bit 1 of MSB).
  const bytes = hashByteStream(`mac:${ip}`, 6);
  bytes[0] = (bytes[0] & 0xfc) | 0x02; // locally administered, unicast
  return bytes.map(toHex2).join(":");
}

function deriveJa3Mock(eventId: string): string {
  // Mock JA3 fingerprint — a 32-char hex string derived from the event id.
  // Real JA3 is the MD5 of a TLS ClientHello string; ours is FNV-derived so
  // there's no crypto dependency, just a stable demo value.
  const bytes = hashByteStream(`ja3:${eventId}`, 16);
  return bytes.map(toHex2).join("");
}

// ─── Protocol mapping ────────────────────────────────────────────────────────

function mapEventProtocol(event: NetworkEvent): PacketProtocol {
  switch (event.protocol) {
    case "TCP":
      return "TCP";
    case "UDP":
      return "UDP";
    case "ICMP":
      return "ICMP";
    case "DNS":
      return "DNS";
    case "HTTP":
      return "HTTP";
    case "HTTPS":
      return "HTTPS";
    case "SSH":
      return "SSH";
    case "RDP":
      return "RDP";
    case "SMB":
      return "SMB";
    default:
      return "UNKNOWN";
  }
}

function transportForEventProtocol(protocol: PacketProtocol): PacketProtocol {
  // Application-layer protocols ride on TCP/UDP. This picks the underlying L4.
  if (protocol === "DNS") return "UDP";
  if (
    protocol === "HTTP" ||
    protocol === "HTTPS" ||
    protocol === "TLS" ||
    protocol === "SSH" ||
    protocol === "RDP" ||
    protocol === "SMB"
  ) {
    return "TCP";
  }
  return protocol;
}

// ─── Layer builders ──────────────────────────────────────────────────────────

export interface PacketLayerContext {
  tcpFlags?: TcpFlags;
  direction: PacketDirection;
  sourcePort?: number;
  destinationPort?: number;
}

export function buildProtocolLayers(
  event: NetworkEvent,
  packetCtx: PacketLayerContext,
): ProtocolLayer[] {
  const appProtocol = mapEventProtocol(event);
  const transport = transportForEventProtocol(appProtocol);
  const layers: ProtocolLayer[] = [];

  layers.push(buildFrameLayer(event));
  layers.push(buildEthernetLayer(event));
  layers.push(buildIpLayer(event, transport));

  if (transport === "TCP") {
    layers.push(
      buildTcpLayer(
        event,
        packetCtx.sourcePort,
        packetCtx.destinationPort,
        packetCtx.tcpFlags,
      ),
    );
  } else if (transport === "UDP") {
    layers.push(
      buildUdpLayer(event, packetCtx.sourcePort, packetCtx.destinationPort),
    );
  } else if (transport === "ICMP") {
    layers.push(buildIcmpLayer(event));
  }

  // Application layer (only when meaningful).
  if (appProtocol === "DNS") layers.push(buildDnsLayer(event));
  else if (appProtocol === "HTTP") layers.push(buildHttpLayer(event));
  else if (appProtocol === "HTTPS" || appProtocol === "TLS") {
    layers.push(buildTlsLayer(event));
  }

  return layers;
}

function buildFrameLayer(event: NetworkEvent): ProtocolLayer {
  // Frame Length is approximated from event.bytes / event.packets so that
  // multi-packet events produce realistic-looking per-frame sizes.
  const frameLen = approxFrameLength(event);
  return {
    name: "Frame",
    summary: `Frame ${frameLen} bytes on wire`,
    fields: [
      { key: "frame.capture_source", label: "Capture Source", value: "Simulated" },
      { key: "frame.time", label: "Arrival Time", value: event.timestamp },
      { key: "frame.len", label: "Frame Length", value: frameLen },
    ],
  };
}

function approxFrameLength(event: NetworkEvent): number {
  if (event.packets <= 0) return Math.max(60, Math.min(event.bytes, 1500));
  const per = Math.round(event.bytes / event.packets);
  if (per < 60) return 60;
  if (per > 1500) return 1500;
  return per;
}

function buildEthernetLayer(event: NetworkEvent): ProtocolLayer {
  const srcMac = deriveMacFromIp(event.sourceIp);
  const dstMac = deriveMacFromIp(event.destinationIp);
  return {
    name: "Ethernet II",
    summary: `${srcMac} → ${dstMac}`,
    fields: [
      { key: "eth.src", label: "Source MAC", value: srcMac },
      { key: "eth.dst", label: "Destination MAC", value: dstMac },
      { key: "eth.type", label: "Type", value: "IPv4 (0x0800)" },
    ],
  };
}

function buildIpLayer(event: NetworkEvent, transport: PacketProtocol): ProtocolLayer {
  const suspiciousSrc = isSuspiciousIp(event.sourceIp);
  const suspiciousDst = isSuspiciousIp(event.destinationIp);
  return {
    name: "Internet Protocol Version 4",
    summary: `${event.sourceIp} → ${event.destinationIp}`,
    fields: [
      {
        key: "ip.src",
        label: "Source Address",
        value: event.sourceIp,
        suspicious: suspiciousSrc || undefined,
      },
      {
        key: "ip.dst",
        label: "Destination Address",
        value: event.destinationIp,
        suspicious: suspiciousDst || undefined,
      },
      { key: "ip.ttl", label: "TTL", value: 64 },
      { key: "ip.proto", label: "Protocol", value: transport },
    ],
  };
}

function buildTcpLayer(
  event: NetworkEvent,
  sport: number | undefined,
  dport: number | undefined,
  flags: TcpFlags | undefined,
): ProtocolLayer {
  const flagSummary = formatTcpFlags(flags);
  const dportSuspicious = dport !== undefined && RISKY_PORTS.has(dport);
  const fields: ProtocolLayerField[] = [
    { key: "tcp.srcport", label: "Source Port", value: sport ?? 0 },
    {
      key: "tcp.dstport",
      label: "Destination Port",
      value: dport ?? 0,
      suspicious: dportSuspicious || undefined,
    },
    { key: "tcp.flags", label: "Flags", value: flagSummary || "(none)" },
  ];
  if (event.bytes > 0) {
    fields.push({
      key: "tcp.len",
      label: "Segment Length",
      value: approxFrameLength(event),
    });
  }
  return {
    name: "Transmission Control Protocol",
    summary: `${sport ?? 0} → ${dport ?? 0} ${flagSummary ? `[${flagSummary}]` : ""}`.trim(),
    fields,
  };
}

function buildUdpLayer(
  event: NetworkEvent,
  sport: number | undefined,
  dport: number | undefined,
): ProtocolLayer {
  const dportSuspicious = dport !== undefined && RISKY_PORTS.has(dport);
  return {
    name: "User Datagram Protocol",
    summary: `${sport ?? 0} → ${dport ?? 0}`,
    fields: [
      { key: "udp.srcport", label: "Source Port", value: sport ?? 0 },
      {
        key: "udp.dstport",
        label: "Destination Port",
        value: dport ?? 0,
        suspicious: dportSuspicious || undefined,
      },
      { key: "udp.length", label: "Length", value: approxFrameLength(event) },
    ],
  };
}

function buildIcmpLayer(_event: NetworkEvent): ProtocolLayer {
  return {
    name: "Internet Control Message Protocol",
    summary: "ICMP echo request",
    fields: [
      { key: "icmp.type", label: "Type", value: 8 },
      { key: "icmp.code", label: "Code", value: 0 },
    ],
  };
}

function buildDnsLayer(event: NetworkEvent): ProtocolLayer {
  const domain = event.domain ?? "(unknown).example";
  const isC2 = C2_DOMAINS_DEMO.includes(domain);
  const isDga = SUSPICIOUS_DGA_PATTERN.test(domain);
  const suspicious = isC2 || isDga;
  return {
    name: "Domain Name System",
    summary: `Standard query A ${domain}`,
    fields: [
      {
        key: "dns.qry.name",
        label: "Query Name",
        value: domain,
        suspicious: suspicious || undefined,
      },
      { key: "dns.qry.type", label: "Query Type", value: "A" },
      { key: "dns.flags.response", label: "Response", value: false },
      { key: "dns.flags.rcode", label: "Reply Code", value: "NoError" },
    ],
  };
}

function buildHttpLayer(event: NetworkEvent): ProtocolLayer {
  const host = event.domain ?? event.destinationIp;
  const path = "/";
  const ua = event.userAgent ?? "Mozilla/5.0 (compatible; SOC-MockClient/1.0)";
  const isC2 = event.domain !== undefined && C2_DOMAINS_DEMO.includes(event.domain);
  return {
    name: "Hypertext Transfer Protocol",
    summary: `GET ${host}${path}`,
    fields: [
      { key: "http.request.method", label: "Method", value: "GET" },
      {
        key: "http.host",
        label: "Host",
        value: host,
        suspicious: isC2 || undefined,
      },
      { key: "http.request.uri", label: "Request URI", value: path },
      { key: "http.user_agent", label: "User-Agent", value: ua },
    ],
  };
}

function buildTlsLayer(event: NetworkEvent): ProtocolLayer {
  const sni = event.domain ?? event.destinationIp;
  const isC2 = event.domain !== undefined && C2_DOMAINS_DEMO.includes(event.domain);
  const isDga = event.domain !== undefined && SUSPICIOUS_DGA_PATTERN.test(event.domain);
  const suspicious = isC2 || isDga;
  return {
    name: "Transport Layer Security",
    summary: `TLSv1.3 ClientHello SNI=${sni}`,
    fields: [
      { key: "tls.handshake.type", label: "Handshake Type", value: "ClientHello" },
      { key: "tls.version", label: "Version", value: "1.3" },
      {
        key: "tls.handshake.extensions_server_name",
        label: "SNI",
        value: sni,
        suspicious: suspicious || undefined,
      },
      { key: "tls.handshake.ja3", label: "JA3 (mock)", value: deriveJa3Mock(event.id) },
      {
        key: "tls.cert.issuer",
        label: "Certificate Issuer",
        value: "Demo Mock CA",
      },
      {
        key: "tls.cert.self_signed",
        label: "Self-Signed",
        value: suspicious,
        suspicious: suspicious || undefined,
      },
    ],
  };
}

function formatTcpFlags(flags: TcpFlags | undefined): string {
  if (!flags) return "";
  const parts: string[] = [];
  if (flags.syn) parts.push("SYN");
  if (flags.ack) parts.push("ACK");
  if (flags.fin) parts.push("FIN");
  if (flags.rst) parts.push("RST");
  if (flags.psh) parts.push("PSH");
  if (flags.urg) parts.push("URG");
  return parts.join(" ");
}

// ─── Per-event packet shaping ────────────────────────────────────────────────

interface PacketSeed {
  // Description of one packet to materialize. Lets the per-event shapers
  // describe the conversation declaratively, then the materializer fills in
  // ports, layers, hex, MACs, etc.
  protocolOverride?: PacketProtocol;
  tcpFlags?: TcpFlags;
  reverse?: boolean;
  payloadPreview?: string;
  info?: string;
  notes?: string;
  tags?: string[];
  lengthOverride?: number;
  timeOffsetMs?: number;
}

function shapePacketsForEvent(event: NetworkEvent, rng: () => number): PacketSeed[] {
  const proto = mapEventProtocol(event);
  const eph = ephemeralPortForPair(
    event.sourceIp,
    event.destinationIp,
    event.port ?? 0,
  );
  switch (event.eventType) {
    case "dns_query":
      return [
        {
          protocolOverride: "DNS",
          info: `DNS query ${event.domain ?? "(unknown).example"}`,
          tags: ["dns"],
        },
      ];
    case "http_request": {
      const host = event.domain ?? event.destinationIp;
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp}:${eph} → ${event.destinationIp}:${event.port ?? 80} [SYN]`,
          tags: ["handshake"],
        },
        {
          protocolOverride: "HTTP",
          tcpFlags: { ack: true, psh: true },
          info: `HTTP GET ${host}/`,
          payloadPreview: `GET / HTTP/1.1\r\nHost: ${host}\r\n`,
          tags: ["http"],
          timeOffsetMs: 12,
        },
      ];
    }
    case "tls_connection":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp}:${eph} → ${event.destinationIp}:${event.port ?? 443} [SYN]`,
          tags: ["handshake"],
        },
        {
          protocolOverride: "TLS",
          tcpFlags: { ack: true, psh: true },
          info: `HTTPS TLS ClientHello SNI ${event.domain ?? event.destinationIp}`,
          tags: ["tls", "handshake"],
          timeOffsetMs: 14,
        },
      ];
    case "connection_attempt":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp}:${eph} → ${event.destinationIp}:${event.port ?? 0} [SYN]`,
          tags: ["scan-candidate"],
        },
      ];
    case "failed_login":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 22} [SYN]`,
          tags: ["auth"],
        },
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true, ack: true },
          reverse: true,
          info: `TCP ${event.destinationIp}:${event.port ?? 22} → ${event.sourceIp} [SYN, ACK]`,
          tags: ["auth"],
          timeOffsetMs: 8,
        },
        {
          protocolOverride: proto === "HTTPS" ? "TLS" : "TCP",
          tcpFlags: { ack: true, psh: true },
          info: proto === "HTTPS"
            ? `HTTPS TLS auth attempt to ${event.destinationIp}`
            : `Auth attempt ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 22}`,
          tags: ["auth_failure"],
          payloadPreview: "AUTH user=demo pass=********",
          timeOffsetMs: 22,
        },
      ];
    case "data_transfer": {
      const segCount = clamp(
        Math.max(3, Math.min(5, Math.round(event.bytes / 800_000) || 3)),
        3,
        5,
      );
      const seeds: PacketSeed[] = [];
      for (let i = 0; i < segCount; i += 1) {
        seeds.push({
          protocolOverride: "TCP",
          tcpFlags: { ack: true, psh: i === segCount - 1 },
          info: `TCP segment ${i + 1}/${segCount} ${event.sourceIp} → ${event.destinationIp} (${1300 + (i * 50)} bytes)`,
          tags: ["data_transfer"],
          lengthOverride: 1300 + intInRange(rng, 0, 200),
          timeOffsetMs: i * 18,
        });
      }
      return seeds;
    }
    case "malware_callback_simulated":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 443} [SYN]`,
          tags: ["c2", "callback"],
        },
        {
          protocolOverride: "TLS",
          tcpFlags: { ack: true, psh: true },
          info: `HTTPS TLS ClientHello SNI ${event.domain ?? "(unknown).example"} (suspicious)`,
          tags: ["c2", "tls", "critical"],
          timeOffsetMs: 16,
          notes: "Known C2 callback pattern (simulated).",
        },
      ];
    case "blocked_connection":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 0} [SYN]`,
          tags: ["blocked"],
        },
        {
          protocolOverride: "TCP",
          tcpFlags: { rst: true, ack: true },
          reverse: true,
          info: `TCP RST blocked connection ${event.destinationIp} → ${event.sourceIp}`,
          tags: ["blocked", "firewall"],
          timeOffsetMs: 4,
        },
      ];
    case "port_scan":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 0} [SYN] (scan)`,
          tags: ["scan"],
        },
      ];
    case "unusual_protocol":
      return [
        {
          protocolOverride: proto === "UNKNOWN" ? "TCP" : proto,
          tcpFlags: { syn: true, ack: true },
          info: `Unusual port traffic ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 0}`,
          tags: ["unusual_port"],
        },
      ];
    case "suspicious_payload":
      return [
        {
          protocolOverride: proto === "UNKNOWN" ? "TCP" : proto,
          tcpFlags: { ack: true, psh: true },
          info: `Suspicious payload ${event.sourceIp} → ${event.destinationIp}`,
          payloadPreview: "%uXXXX%uXXXX/cmd.exe?c=...",
          tags: ["suspicious_payload"],
        },
      ];
    case "brute_force_attempt":
      return [
        {
          protocolOverride: "TCP",
          tcpFlags: { syn: true },
          info: `TCP ${event.sourceIp} → ${event.destinationIp}:${event.port ?? 22} [SYN] (brute)`,
          tags: ["brute_force"],
        },
      ];
    default:
      return [
        {
          protocolOverride: proto === "UNKNOWN" ? "TCP" : proto,
          info: `${proto} ${event.sourceIp} → ${event.destinationIp}`,
          tags: [],
        },
      ];
  }
}

function intInRange(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function clamp(n: number, lo: number, hi: number): number {
  if (n < lo) return lo;
  if (n > hi) return hi;
  return n;
}

// ─── Materializer ────────────────────────────────────────────────────────────

export function buildPacketsFromEvent(
  event: NetworkEvent,
  alerts: Alert[],
  hosts: Host[],
  rng: () => number,
  startNumber: number,
): PacketRecord[] {
  const seeds = shapePacketsForEvent(event, rng);
  const baseTime = new Date(event.timestamp).getTime();
  // The "known" port from the event is treated as the server-side port.
  // The other endpoint's ephemeral is derived deterministically from the
  // sorted IP pair + known port so that reverse-direction events between the
  // same two hosts collapse to the same flow id.
  const knownPort = event.port ?? 0;
  const ephemeral = ephemeralPortForPair(event.sourceIp, event.destinationIp, knownPort);

  const out: PacketRecord[] = [];
  seeds.forEach((seed, idx) => {
    const reverse = seed.reverse === true;
    const srcIp = reverse ? event.destinationIp : event.sourceIp;
    const dstIp = reverse ? event.sourceIp : event.destinationIp;
    // Client→server packets use ephemeral source + known destination port.
    // Server→client (reversed) packets swap that.
    const sport = reverse ? knownPort || undefined : ephemeral;
    const dport = reverse ? ephemeral : knownPort || undefined;

    const protocol = seed.protocolOverride ?? mapEventProtocol(event);
    const direction = derivePacketDirection(srcIp, dstIp);
    const timestamp = new Date(baseTime + (seed.timeOffsetMs ?? idx)).toISOString();
    const length = seed.lengthOverride ?? approxFrameLength(event);

    // Build a synthetic event view so the layer builder uses the right
    // src/dst when we've reversed direction (e.g. SYN/ACK).
    const eventView: NetworkEvent = reverse
      ? { ...event, sourceIp: srcIp, destinationIp: dstIp }
      : event;

    const layers = buildProtocolLayers(eventView, {
      tcpFlags: seed.tcpFlags,
      direction,
      sourcePort: sport,
      destinationPort: dport,
    });

    const flowId = deriveFlowId(srcIp, dstIp, sport, dport, transportForFlow(protocol));

    const baseTags = [...(seed.tags ?? [])];
    if (isSuspiciousIp(srcIp) || isSuspiciousIp(dstIp)) baseTags.push("threat_intel_match");
    if (event.bytes > 100_000_000) baseTags.push("large_transfer");

    const id = `pkt-${event.id}-${idx}`;
    const rawHex = buildRawHex(`${event.id}:${idx}`, Math.min(length, 64));
    const ascii = seed.payloadPreview
      ? buildAsciiPreview(seed.payloadPreview)
      : buildAsciiPreview(rawHex.replace(/ /g, ""));

    const record: PacketRecord = {
      id,
      number: startNumber + idx,
      timestamp,
      sourceIp: srcIp,
      destinationIp: dstIp,
      sourcePort: sport,
      destinationPort: dport,
      protocol,
      length,
      direction,
      tcpFlags: seed.tcpFlags,
      layers,
      payloadPreview: seed.payloadPreview,
      rawHex,
      asciiPreview: ascii,
      riskScore: event.riskScore,
      eventId: event.id,
      relatedAlertIds: [],
      relatedHostIds: [],
      flowId,
      tags: baseTags,
      notes: seed.notes,
      info: seed.info,
    };
    out.push(record);
  });

  // Hydrate correlation immediately so callers get a usable record. The
  // dedicated correlation helpers below can also be re-run in bulk.
  const correlated = correlatePacketsToHosts(
    correlatePacketsToAlerts(out, alerts),
    hosts,
  );
  // Re-score now that alert links exist.
  return correlated.map((p) => ({
    ...p,
    riskScore: getPacketRiskScore(event, p.relatedAlertIds, alerts),
  }));
}

function ephemeralPortForPair(
  ipA: string,
  ipB: string,
  knownPort: number,
): number {
  // Deterministic ephemeral port keyed on the *sorted* IP pair + the known
  // server port so that the forward and reverse halves of a conversation
  // resolve to the same ephemeral, which in turn makes their flow ids match.
  const ips = [ipA, ipB].sort();
  const seed = fnv1a(`pair:${ips[0]}:${ips[1]}:${knownPort}`);
  const lo = 49152;
  const hi = 65535;
  return lo + (seed % (hi - lo));
}

function transportForFlow(protocol: PacketProtocol): PacketProtocol {
  // Flows are keyed by L4. DNS/HTTP/HTTPS/TLS/SSH/RDP/SMB collapse to TCP/UDP.
  if (protocol === "DNS") return "UDP";
  if (
    protocol === "HTTP" ||
    protocol === "HTTPS" ||
    protocol === "TLS" ||
    protocol === "SSH" ||
    protocol === "RDP" ||
    protocol === "SMB"
  ) {
    return "TCP";
  }
  return protocol;
}

// ─── Correlation helpers ─────────────────────────────────────────────────────

export function correlatePacketsToAlerts(
  packets: PacketRecord[],
  alerts: Alert[],
): PacketRecord[] {
  return packets.map((pkt) => {
    const linked = new Set<string>(pkt.relatedAlertIds);
    for (const alert of alerts) {
      if (alert.eventIds && pkt.eventId && alert.eventIds.includes(pkt.eventId)) {
        linked.add(alert.id);
        continue;
      }
      const ipMatch =
        (alert.sourceIp && (alert.sourceIp === pkt.sourceIp || alert.sourceIp === pkt.destinationIp)) ||
        (alert.destinationIp && (alert.destinationIp === pkt.sourceIp || alert.destinationIp === pkt.destinationIp));
      if (!ipMatch) continue;
      // Time bucket: within 5 minutes of the alert.
      const dt = Math.abs(
        new Date(alert.timestamp).getTime() - new Date(pkt.timestamp).getTime(),
      );
      if (dt <= 5 * 60 * 1000) {
        linked.add(alert.id);
      }
    }
    return { ...pkt, relatedAlertIds: Array.from(linked) };
  });
}

export function correlatePacketsToHosts(
  packets: PacketRecord[],
  hosts: Host[],
): PacketRecord[] {
  const ipToHostId = new Map<string, string>();
  for (const h of hosts) ipToHostId.set(h.ip, h.id);
  return packets.map((pkt) => {
    const linked = new Set<string>(pkt.relatedHostIds);
    const srcId = ipToHostId.get(pkt.sourceIp);
    const dstId = ipToHostId.get(pkt.destinationIp);
    if (srcId) linked.add(srcId);
    if (dstId) linked.add(dstId);
    return { ...pkt, relatedHostIds: Array.from(linked) };
  });
}

// ─── Top-level entry point ───────────────────────────────────────────────────

export interface GenerateMockPacketsOptions {
  seed?: number;
}

export function generateMockPackets(
  events: NetworkEvent[],
  alerts: Alert[],
  hosts: Host[],
  opts: GenerateMockPacketsOptions = {},
): PacketRecord[] {
  const seed = opts.seed ?? 1337;
  const rng = createRng(seed);
  // Sort events by time (oldest first) so packet numbers reflect arrival order.
  const ordered = [...events].sort(
    (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
  );
  const out: PacketRecord[] = [];
  let n = 1;
  for (const ev of ordered) {
    const built = buildPacketsFromEvent(ev, alerts, hosts, rng, n);
    n += built.length;
    out.push(...built);
  }
  return out;
}

// ─── Module surface kept tight on purpose ────────────────────────────────────
// The named exports above are what the rest of the app depends on.
