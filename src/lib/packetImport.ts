// Safe offline import workflow for packet-like data.
//
// Three accepted formats:
//   • Generic JSON array of packet-shaped objects
//   • Zeek conn.log (tab-separated, # comments tolerated)
//   • Suricata eve.json (newline-delimited JSON)
//
// Guarantees:
//   • NO live capture, NO network calls, NO native deps.
//   • NO `eval` / `new Function` / dynamic `RegExp`.
//   • Per-record validation issues become warnings; the batch can still be ok.
//   • Whole batch only rejects on parse error, oversized batch, or fundamentally
//     bad shape.

import type {
  EventType,
  ImportResult,
  ImportSource,
  NetworkEvent,
  PacketDirection,
  PacketProtocol,
  PacketRecord,
  Protocol,
  Severity,
} from "../types";

// ─── Constants ──────────────────────────────────────────────────────────────

const MAX_BATCH = 500;
const MAX_LENGTH = 1_500_000;
const IPV4_REGEX = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

const PACKET_PROTOCOLS: ReadonlySet<PacketProtocol> = new Set<PacketProtocol>([
  "ETH",
  "ARP",
  "IP",
  "ICMP",
  "TCP",
  "UDP",
  "DNS",
  "HTTP",
  "HTTPS",
  "TLS",
  "SSH",
  "RDP",
  "SMB",
  "UNKNOWN",
]);

// Subset of PacketProtocol that is also a valid NetworkEvent `Protocol`.
const NETWORK_EVENT_PROTOCOLS: ReadonlySet<Protocol> = new Set<Protocol>([
  "TCP",
  "UDP",
  "ICMP",
  "DNS",
  "HTTP",
  "HTTPS",
  "SSH",
  "RDP",
  "SMB",
]);

// ─── Tiny FNV-1a (32-bit) ───────────────────────────────────────────────────

function fnv1a(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    // 32-bit FNV prime multiply, mod 2^32 via >>> 0
    hash = (hash + ((hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) + (hash << 24))) >>> 0;
  }
  return hash.toString(16).padStart(8, "0").slice(0, 8);
}

// ─── Internal helpers ───────────────────────────────────────────────────────

function isInternalIp(ip: string): boolean {
  return ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("172.16.");
}

function deriveDirection(src: string, dst: string): PacketDirection {
  const srcInt = isInternalIp(src);
  const dstInt = isInternalIp(dst);
  if (srcInt && dstInt) return "internal_to_internal";
  if (srcInt && !dstInt) return "internal_to_external";
  if (!srcInt && dstInt) return "external_to_internal";
  return "external_to_external";
}

function validIp(ip: unknown): ip is string {
  if (typeof ip !== "string") return false;
  if (!IPV4_REGEX.test(ip)) return false;
  const parts = ip.split(".");
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function validPort(port: unknown): port is number {
  if (port === undefined || port === null) return true as unknown as boolean; // optional ok
  if (typeof port !== "number" || !Number.isInteger(port)) return false;
  return port >= 0 && port <= 65535;
}

function clamp(value: number, lo: number, hi: number): number {
  if (Number.isNaN(value)) return lo;
  return Math.max(lo, Math.min(hi, value));
}

function normalizeProtocol(raw: unknown): PacketProtocol {
  if (typeof raw !== "string") return "UNKNOWN";
  const upper = raw.toUpperCase();
  if ((PACKET_PROTOCOLS as ReadonlySet<string>).has(upper)) {
    return upper as PacketProtocol;
  }
  return "UNKNOWN";
}

function packetProtoToEventProto(p: PacketProtocol, fallback: Protocol = "TCP"): Protocol {
  if ((NETWORK_EVENT_PROTOCOLS as ReadonlySet<string>).has(p)) {
    return p as Protocol;
  }
  if (p === "TLS") return "HTTPS";
  return fallback;
}

function buildFlowId(
  src: string,
  dst: string,
  sp: number | undefined,
  dp: number | undefined,
  proto: PacketProtocol,
): string {
  const [a, b] = [src, dst].sort();
  const ports = [sp ?? 0, dp ?? 0];
  const minP = Math.min(ports[0], ports[1]);
  const maxP = Math.max(ports[0], ports[1]);
  return `flow-${a}-${b}-${minP}-${maxP}-${proto}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toStringSafe(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return undefined;
}

function toIntSafe(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return Math.trunc(v);
  if (typeof v === "string") {
    const n = Number(v);
    if (Number.isFinite(n)) return Math.trunc(n);
  }
  return undefined;
}

function suricataSeverityToRisk(sev: unknown): number {
  const n = toIntSafe(sev);
  switch (n) {
    case 1:
      return 90;
    case 2:
      return 70;
    case 3:
      return 50;
    case 4:
      return 30;
    default:
      return 20;
  }
}

function severityFromScore(score: number): Severity {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 40) return "medium";
  if (score >= 20) return "low";
  return "info";
}

function suricataEventType(eventTypeRaw: unknown): EventType {
  const t = typeof eventTypeRaw === "string" ? eventTypeRaw.toLowerCase() : "";
  switch (t) {
    case "dns":
      return "dns_query";
    case "http":
      return "http_request";
    case "tls":
      return "tls_connection";
    case "flow":
      return "data_transfer";
    case "alert":
      return "suspicious_payload";
    default:
      return "connection_attempt";
  }
}

// ─── Top-level batch shape check ────────────────────────────────────────────

export function validatePacketImportBatch(input: unknown): { ok: boolean; error?: string } {
  if (!Array.isArray(input)) {
    return { ok: false, error: "Import payload must be an array" };
  }
  if (input.length > MAX_BATCH) {
    return { ok: false, error: `Import too large: ${input.length} records (max ${MAX_BATCH})` };
  }
  return { ok: true };
}

// ─── Single-record normalizers ──────────────────────────────────────────────

type NormalizedPacket = { ok: true; packet: PacketRecord } | { ok: false; error: string };
type NormalizedEvent = { ok: true; event: NetworkEvent } | { ok: false; error: string };

export function normalizeImportedPacket(
  input: unknown,
  sourceTag: ImportSource,
  idx: number,
): NormalizedPacket {
  if (!isRecord(input)) {
    return { ok: false, error: `Record ${idx}: not an object` };
  }

  const sourceIp = input.sourceIp ?? input.src_ip ?? input["id.orig_h"];
  const destinationIp = input.destinationIp ?? input.dest_ip ?? input["id.resp_h"];
  if (!validIp(sourceIp)) {
    return { ok: false, error: `Record ${idx}: invalid sourceIp ${JSON.stringify(sourceIp)}` };
  }
  if (!validIp(destinationIp)) {
    return {
      ok: false,
      error: `Record ${idx}: invalid destinationIp ${JSON.stringify(destinationIp)}`,
    };
  }

  const sourcePortRaw = input.sourcePort ?? input.src_port ?? input["id.orig_p"];
  const destinationPortRaw = input.destinationPort ?? input.dest_port ?? input["id.resp_p"];
  let sourcePort: number | undefined;
  let destinationPort: number | undefined;
  if (sourcePortRaw !== undefined && sourcePortRaw !== null) {
    const n = toIntSafe(sourcePortRaw);
    if (n === undefined || !validPort(n)) {
      return { ok: false, error: `Record ${idx}: invalid sourcePort ${JSON.stringify(sourcePortRaw)}` };
    }
    sourcePort = n;
  }
  if (destinationPortRaw !== undefined && destinationPortRaw !== null) {
    const n = toIntSafe(destinationPortRaw);
    if (n === undefined || !validPort(n)) {
      return {
        ok: false,
        error: `Record ${idx}: invalid destinationPort ${JSON.stringify(destinationPortRaw)}`,
      };
    }
    destinationPort = n;
  }

  const protocol = normalizeProtocol(input.protocol ?? input.proto);

  const rawLen = toIntSafe(input.length ?? input.bytes ?? input.orig_bytes);
  let length = rawLen ?? 0;
  let lengthClamped = false;
  if (length > MAX_LENGTH) {
    length = MAX_LENGTH;
    lengthClamped = true;
  }
  if (length < 0) length = 0;

  const riskRaw = toIntSafe(input.riskScore);
  const riskScore = riskRaw !== undefined ? clamp(riskRaw, 0, 100) : 0;

  const timestamp =
    toStringSafe(input.timestamp) ?? toStringSafe(input.ts) ?? new Date().toISOString();

  const direction = deriveDirection(sourceIp, destinationIp);
  const flowId = buildFlowId(sourceIp, destinationIp, sourcePort, destinationPort, protocol);

  // Deterministic id from the raw input row (NOT the post-default record), so
  // identical input → identical id even when timestamps are defaulted.
  const providedId = toStringSafe(input.id);
  const id =
    providedId ??
    `imp-${sourceTag}-${idx}-${fnv1a(JSON.stringify(canonicalize(input)))}`;

  const number = toIntSafe(input.number) ?? idx + 1;

  const tagsRaw = Array.isArray(input.tags) ? input.tags.filter((t): t is string => typeof t === "string") : [];
  const tags = uniqueTags([...tagsRaw, "imported", sourceTag]);

  const infoExisting = toStringSafe(input.info);
  const info = infoExisting ?? defaultInfoFor(protocol, sourceIp, destinationIp, sourceTag);

  const packet: PacketRecord = {
    id,
    number,
    timestamp,
    sourceIp,
    destinationIp,
    sourcePort,
    destinationPort,
    protocol,
    length,
    direction,
    layers: [],
    riskScore,
    relatedAlertIds: [],
    relatedHostIds: [],
    flowId,
    tags,
    info,
  };

  // We can't return warnings from here directly without changing the result
  // type. The caller surfaces a clamp warning by checking if length === MAX_LENGTH
  // against the raw input; we encode it on the packet via a marker tag.
  if (lengthClamped) {
    packet.tags = uniqueTags([...packet.tags, "length-clamped"]);
  }

  return { ok: true, packet };
}

export function normalizeImportedEvent(
  input: unknown,
  sourceTag: ImportSource,
  idx: number,
): NormalizedEvent {
  if (!isRecord(input)) {
    return { ok: false, error: `Event ${idx}: not an object` };
  }

  const sourceIp = input.sourceIp ?? input.src_ip;
  const destinationIp = input.destinationIp ?? input.dest_ip;
  if (!validIp(sourceIp)) {
    return { ok: false, error: `Event ${idx}: invalid sourceIp` };
  }
  if (!validIp(destinationIp)) {
    return { ok: false, error: `Event ${idx}: invalid destinationIp` };
  }

  const protocolRaw = normalizeProtocol(input.protocol ?? input.proto);
  const protocol = packetProtoToEventProto(protocolRaw);

  const portRaw = input.port ?? input.dest_port;
  let port: number | undefined;
  if (portRaw !== undefined && portRaw !== null) {
    const n = toIntSafe(portRaw);
    if (n === undefined || !validPort(n)) {
      return { ok: false, error: `Event ${idx}: invalid port` };
    }
    port = n;
  }

  const bytes = clamp(toIntSafe(input.bytes ?? input.length) ?? 0, 0, MAX_LENGTH);
  const packets = clamp(toIntSafe(input.packets) ?? 1, 1, 10_000);

  const riskRaw = toIntSafe(input.riskScore ?? input.risk_score);
  const riskScore = riskRaw !== undefined ? clamp(riskRaw, 0, 100) : 50;

  const timestamp =
    toStringSafe(input.timestamp) ?? toStringSafe(input.ts) ?? new Date().toISOString();

  const eventType = suricataEventType(input.eventType ?? input.event_type);

  const providedId = toStringSafe(input.id);
  const id =
    providedId ?? `imp-evt-${sourceTag}-${idx}-${fnv1a(JSON.stringify(canonicalize(input)))}`;

  const tagsRaw = Array.isArray(input.tags) ? input.tags.filter((t): t is string => typeof t === "string") : [];
  const tags = uniqueTags([...tagsRaw, "imported", sourceTag]);

  const event: NetworkEvent = {
    id,
    timestamp,
    sourceIp,
    destinationIp,
    protocol,
    port,
    bytes,
    packets,
    eventType,
    riskScore,
    tags,
    domain: toStringSafe(input.domain),
  };

  // Severity is informational here; we don't change shape but keep it usable.
  void severityFromScore(riskScore);

  return { ok: true, event };
}

// ─── Helpers ────────────────────────────────────────────────────────────────

function uniqueTags(tags: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const t of tags) {
    if (!seen.has(t)) {
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}

function defaultInfoFor(
  proto: PacketProtocol,
  src: string,
  dst: string,
  source: ImportSource,
): string {
  const via =
    source === "zeek-import"
      ? "imported via Zeek"
      : source === "suricata-import"
        ? "imported via Suricata"
        : "imported via JSON";
  return `${proto} ${src} → ${dst} (${via})`;
}

// Stable canonical JSON serialization for hashing (sorted keys, shallow + deep).
function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const keys = Object.keys(value as Record<string, unknown>).sort();
  const out: Record<string, unknown> = {};
  for (const k of keys) {
    out[k] = canonicalize((value as Record<string, unknown>)[k]);
  }
  return out;
}

function emptyResult(source: ImportSource): ImportResult {
  return { ok: true, packets: [], events: [], source, errors: [], warnings: [] };
}

// ─── Generic JSON array parser ──────────────────────────────────────────────

export function parsePacketJson(text: string): ImportResult {
  const source: ImportSource = "json-import";
  if (typeof text !== "string" || text.trim() === "") {
    return emptyResult(source);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return {
      ok: false,
      packets: [],
      events: [],
      source,
      errors: [`Failed to parse JSON: ${(err as Error).message}`],
      warnings: [],
    };
  }

  const shape = validatePacketImportBatch(parsed);
  if (!shape.ok) {
    return {
      ok: false,
      packets: [],
      events: [],
      source,
      errors: [shape.error ?? "Invalid batch shape"],
      warnings: [],
    };
  }

  const arr = parsed as unknown[];
  const packets: PacketRecord[] = [];
  const warnings: string[] = [];

  for (let i = 0; i < arr.length; i++) {
    const raw = arr[i];
    const rawLength =
      isRecord(raw) && (typeof raw.length === "number" || typeof raw.bytes === "number")
        ? toIntSafe(raw.length ?? raw.bytes) ?? 0
        : 0;
    const result = normalizeImportedPacket(raw, source, i);
    if (!result.ok) {
      warnings.push(result.error);
      continue;
    }
    if (rawLength > MAX_LENGTH) {
      warnings.push(`Record ${i}: length ${rawLength} clamped to ${MAX_LENGTH}`);
    }
    packets.push(result.packet);
  }

  return { ok: true, packets, events: [], source, errors: [], warnings };
}

// ─── Zeek conn.log parser ───────────────────────────────────────────────────

// Columns: ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service
//          duration orig_bytes resp_bytes conn_state
const ZEEK_COLUMNS = [
  "ts",
  "uid",
  "id.orig_h",
  "id.orig_p",
  "id.resp_h",
  "id.resp_p",
  "proto",
  "service",
  "duration",
  "orig_bytes",
  "resp_bytes",
  "conn_state",
] as const;

export function parseZeekConnLog(text: string): ImportResult {
  const source: ImportSource = "zeek-import";
  if (typeof text !== "string" || text.trim() === "") {
    return emptyResult(source);
  }

  const lines = text.split(/\r?\n/);
  // Collect candidate rows first so we can validate batch size.
  const candidateRows: { line: string; idx: number }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === "") continue;
    if (trimmed.startsWith("#")) continue;
    candidateRows.push({ line: raw, idx: i });
  }

  if (candidateRows.length > MAX_BATCH) {
    return {
      ok: false,
      packets: [],
      events: [],
      source,
      errors: [`Import too large: ${candidateRows.length} records (max ${MAX_BATCH})`],
      warnings: [],
    };
  }

  const packets: PacketRecord[] = [];
  const warnings: string[] = [];

  let recordIdx = 0;
  for (const { line, idx: lineIdx } of candidateRows) {
    const cols = line.split(/\t+/);
    // Tolerate a bare column-header row (no leading #).
    if (cols[0] === "ts" && cols.includes("id.orig_h")) {
      continue;
    }
    if (cols.length < ZEEK_COLUMNS.length) {
      warnings.push(`Zeek line ${lineIdx + 1}: expected ${ZEEK_COLUMNS.length} cols, got ${cols.length}`);
      continue;
    }
    const obj: Record<string, unknown> = {};
    for (let c = 0; c < ZEEK_COLUMNS.length; c++) {
      obj[ZEEK_COLUMNS[c]] = cols[c];
    }
    // Map ts → timestamp (Zeek emits unix seconds — convert if numeric).
    const tsNum = Number(obj.ts);
    if (Number.isFinite(tsNum) && tsNum > 0 && tsNum < 1e13) {
      // Treat values < 1e11 as seconds, otherwise ms.
      const ms = tsNum < 1e11 ? tsNum * 1000 : tsNum;
      obj.timestamp = new Date(ms).toISOString();
    } else if (typeof obj.ts === "string" && obj.ts !== "" && obj.ts !== "-") {
      obj.timestamp = obj.ts;
    }
    // length ← orig_bytes + resp_bytes (best-effort)
    const ob = Number(obj.orig_bytes);
    const rb = Number(obj.resp_bytes);
    const total =
      (Number.isFinite(ob) ? ob : 0) + (Number.isFinite(rb) ? rb : 0);
    obj.length = total;

    const rawLength = total;
    const norm = normalizeImportedPacket(obj, source, recordIdx);
    if (!norm.ok) {
      warnings.push(norm.error);
      recordIdx++;
      continue;
    }
    if (rawLength > MAX_LENGTH) {
      warnings.push(`Record ${recordIdx}: length ${rawLength} clamped to ${MAX_LENGTH}`);
    }
    // Service hint → info
    const service = toStringSafe(obj.service);
    const connState = toStringSafe(obj.conn_state);
    norm.packet.info = `${norm.packet.protocol} ${norm.packet.sourceIp} → ${norm.packet.destinationIp}${
      service && service !== "-" ? ` ${service}` : ""
    }${connState ? ` [${connState}]` : ""} (imported via Zeek)`;
    packets.push(norm.packet);
    recordIdx++;
  }

  return { ok: true, packets, events: [], source, errors: [], warnings };
}

// ─── Suricata eve.json parser ───────────────────────────────────────────────

export function parseSuricataEveJson(text: string): ImportResult {
  const source: ImportSource = "suricata-import";
  if (typeof text !== "string" || text.trim() === "") {
    return emptyResult(source);
  }

  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "");

  if (lines.length > MAX_BATCH) {
    return {
      ok: false,
      packets: [],
      events: [],
      source,
      errors: [`Import too large: ${lines.length} records (max ${MAX_BATCH})`],
      warnings: [],
    };
  }

  const packets: PacketRecord[] = [];
  const events: NetworkEvent[] = [];
  const warnings: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let obj: unknown;
    try {
      obj = JSON.parse(line);
    } catch (err) {
      warnings.push(`Suricata line ${i + 1}: invalid JSON (${(err as Error).message})`);
      continue;
    }
    if (!isRecord(obj)) {
      warnings.push(`Suricata line ${i + 1}: not an object`);
      continue;
    }

    // Build a "packet-shaped" view from the eve.json fields.
    const eventType = toStringSafe(obj.event_type) ?? "";
    const alert = isRecord(obj.alert) ? obj.alert : undefined;
    const dns = isRecord(obj.dns) ? obj.dns : undefined;
    const http = isRecord(obj.http) ? obj.http : undefined;
    const tls = isRecord(obj.tls) ? obj.tls : undefined;

    let proto: PacketProtocol;
    switch (eventType) {
      case "dns":
        proto = "DNS";
        break;
      case "http":
        proto = "HTTP";
        break;
      case "tls":
        proto = "TLS";
        break;
      case "flow":
        proto = normalizeProtocol(obj.proto);
        break;
      case "alert":
        proto = normalizeProtocol(obj.proto);
        break;
      default:
        proto = normalizeProtocol(obj.proto);
    }

    const packetShape: Record<string, unknown> = {
      sourceIp: obj.src_ip,
      destinationIp: obj.dest_ip,
      sourcePort: obj.src_port,
      destinationPort: obj.dest_port,
      protocol: proto,
      length: toIntSafe(obj.length ?? obj.bytes) ?? 0,
      timestamp: obj.timestamp,
      riskScore:
        eventType === "alert" && alert ? suricataSeverityToRisk(alert.severity) : undefined,
      id: obj.id,
    };

    const rawLength = toIntSafe(packetShape.length) ?? 0;
    const norm = normalizeImportedPacket(packetShape, source, i);
    if (!norm.ok) {
      warnings.push(norm.error);
      continue;
    }
    if (rawLength > MAX_LENGTH) {
      warnings.push(`Record ${i}: length ${rawLength} clamped to ${MAX_LENGTH}`);
    }

    // Info line
    let infoExtra = "";
    if (eventType === "dns" && dns) {
      const rrname = toStringSafe(dns.rrname);
      if (rrname) infoExtra = `query ${rrname}`;
    } else if (eventType === "http" && http) {
      const host = toStringSafe(http.hostname);
      const url = toStringSafe(http.url);
      if (host || url) infoExtra = `${host ?? ""}${url ?? ""}`;
    } else if (eventType === "tls" && tls) {
      const sni = toStringSafe(tls.sni);
      if (sni) infoExtra = `SNI ${sni}`;
    } else if (eventType === "alert" && alert) {
      const sig = toStringSafe(alert.signature);
      if (sig) infoExtra = `ALERT ${sig}`;
    }
    norm.packet.info = `${proto} ${norm.packet.sourceIp} → ${norm.packet.destinationIp}${
      infoExtra ? ` ${infoExtra}` : ""
    } (imported via Suricata)`;

    if (eventType === "alert" && alert) {
      norm.packet.riskScore = suricataSeverityToRisk(alert.severity);
    }

    packets.push(norm.packet);

    // Alert rows also emit a NetworkEvent.
    if (eventType === "alert") {
      const evShape: Record<string, unknown> = {
        ...obj,
        eventType: "alert",
        sourceIp: obj.src_ip,
        destinationIp: obj.dest_ip,
        port: obj.dest_port,
        protocol: proto,
        bytes: rawLength,
        packets: 1,
        riskScore: norm.packet.riskScore,
        timestamp: norm.packet.timestamp,
        domain: dns ? dns.rrname : http ? http.hostname : tls ? tls.sni : undefined,
      };
      const evNorm = normalizeImportedEvent(evShape, source, i);
      if (evNorm.ok) {
        events.push(evNorm.event);
      } else {
        warnings.push(evNorm.error);
      }
    }
  }

  return { ok: true, packets, events, source, errors: [], warnings };
}

// ─── Sample builders ────────────────────────────────────────────────────────

export function buildPacketImportSample(): string {
  const sample = [
    {
      sourceIp: "192.168.1.42",
      destinationIp: "8.8.8.8",
      sourcePort: 51234,
      destinationPort: 53,
      protocol: "DNS",
      length: 78,
      timestamp: "2026-05-11T10:00:00.000Z",
      info: "DNS query example.com",
    },
    {
      sourceIp: "192.168.1.42",
      destinationIp: "140.82.114.4",
      sourcePort: 51890,
      destinationPort: 443,
      protocol: "HTTPS",
      length: 1240,
      timestamp: "2026-05-11T10:00:01.000Z",
    },
    {
      sourceIp: "10.0.0.5",
      destinationIp: "10.0.0.99",
      sourcePort: 49991,
      destinationPort: 80,
      protocol: "TCP",
      length: 60,
      timestamp: "2026-05-11T10:00:02.000Z",
      info: "TCP SYN scan probe",
    },
    {
      sourceIp: "203.0.113.42",
      destinationIp: "10.0.0.20",
      sourcePort: 44444,
      destinationPort: 22,
      protocol: "SSH",
      length: 96,
      timestamp: "2026-05-11T10:00:03.000Z",
      info: "Failed SSH login attempt",
      riskScore: 70,
    },
    {
      sourceIp: "10.0.0.20",
      destinationIp: "198.51.100.7",
      sourcePort: 60000,
      destinationPort: 443,
      protocol: "HTTPS",
      length: 940_000,
      timestamp: "2026-05-11T10:00:04.000Z",
      info: "Large outbound transfer",
      riskScore: 60,
    },
  ];
  return JSON.stringify(sample, null, 2);
}

export function buildZeekConnSample(): string {
  // tab-separated; header lines prefixed with #
  const header = [
    "#separator \\x09",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state",
  ];
  const rows = [
    "1746950400.000000\tCabcd1\t192.168.1.42\t51234\t8.8.8.8\t53\tudp\tdns\t0.012\t72\t140\tSF",
    "1746950401.000000\tCabcd2\t192.168.1.42\t51890\t140.82.114.4\t443\ttcp\tssl\t12.5\t820\t14500\tSF",
    "1746950402.000000\tCabcd3\t10.0.0.5\t49991\t10.0.0.99\t80\ttcp\thttp\t0.001\t60\t0\tS0",
    "1746950403.000000\tCabcd4\t203.0.113.42\t44444\t10.0.0.20\t22\ttcp\tssh\t0.5\t96\t0\tREJ",
    "1746950404.000000\tCabcd5\t10.0.0.20\t60000\t198.51.100.7\t443\ttcp\tssl\t30.0\t540000\t12000\tSF",
    "1746950405.000000\tCabcd6\t10.0.0.7\t52001\t10.0.0.8\t445\ttcp\tsmb\t0.2\t220\t180\tSF",
  ];
  return [...header, ...rows].join("\n");
}

export function buildSuricataEveSample(): string {
  const lines = [
    {
      timestamp: "2026-05-11T10:00:00.000Z",
      event_type: "dns",
      src_ip: "192.168.1.42",
      src_port: 51234,
      dest_ip: "8.8.8.8",
      dest_port: 53,
      proto: "UDP",
      dns: { rrname: "example.com", rrtype: "A" },
    },
    {
      timestamp: "2026-05-11T10:00:01.000Z",
      event_type: "http",
      src_ip: "192.168.1.42",
      src_port: 51900,
      dest_ip: "93.184.216.34",
      dest_port: 80,
      proto: "TCP",
      http: { hostname: "example.com", url: "/index.html", http_method: "GET" },
    },
    {
      timestamp: "2026-05-11T10:00:02.000Z",
      event_type: "tls",
      src_ip: "192.168.1.42",
      src_port: 51901,
      dest_ip: "140.82.114.4",
      dest_port: 443,
      proto: "TCP",
      tls: { sni: "github.com", version: "TLS 1.3" },
    },
    {
      timestamp: "2026-05-11T10:00:03.000Z",
      event_type: "alert",
      src_ip: "203.0.113.42",
      src_port: 44444,
      dest_ip: "10.0.0.20",
      dest_port: 22,
      proto: "TCP",
      alert: { signature: "ET SCAN Potential SSH Scan", severity: 1, category: "Attempted Recon" },
    },
    {
      timestamp: "2026-05-11T10:00:04.000Z",
      event_type: "flow",
      src_ip: "10.0.0.20",
      src_port: 60000,
      dest_ip: "198.51.100.7",
      dest_port: 443,
      proto: "TCP",
      length: 940000,
    },
    {
      timestamp: "2026-05-11T10:00:05.000Z",
      event_type: "alert",
      src_ip: "10.0.0.99",
      src_port: 49000,
      dest_ip: "203.0.113.99",
      dest_port: 8080,
      proto: "TCP",
      alert: { signature: "ET POLICY Suspicious User-Agent", severity: 2, category: "Policy" },
    },
  ];
  return lines.map((l) => JSON.stringify(l)).join("\n");
}
