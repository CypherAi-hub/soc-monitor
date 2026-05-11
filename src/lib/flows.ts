// ─── Flow / Conversation / Follow-Stream Layer ───────────────────────────────
// Deterministic groupings over PacketRecord[] for a Wireshark-style "follow
// stream" experience. NO real payload reconstruction — only simulated /
// sanitized previews. Pure TS, no DOM, no fetch, no eval.

import type {
  FlowRecord,
  PacketProtocol,
  PacketRecord,
  ProtocolLayerField,
  StreamMessage,
} from "../types";

// ─── Helpers ─────────────────────────────────────────────────────────────────

function sortByPacketNumber(a: PacketRecord, b: PacketRecord): number {
  return a.number - b.number;
}

function unionStrings(values: Iterable<string>): string[] {
  const set = new Set<string>();
  for (const v of values) {
    if (v) set.add(v);
  }
  return Array.from(set);
}

function mostCommonProtocol(packets: PacketRecord[]): PacketProtocol {
  // Tie broken by first-occurrence order so the output is deterministic.
  const counts = new Map<PacketProtocol, { count: number; firstSeen: number }>();
  packets.forEach((p, idx) => {
    const entry = counts.get(p.protocol);
    if (entry) {
      entry.count += 1;
    } else {
      counts.set(p.protocol, { count: 1, firstSeen: idx });
    }
  });
  let best: PacketProtocol = packets[0]?.protocol ?? "UNKNOWN";
  let bestCount = -1;
  let bestSeen = Number.POSITIVE_INFINITY;
  for (const [proto, { count, firstSeen }] of counts) {
    if (count > bestCount || (count === bestCount && firstSeen < bestSeen)) {
      best = proto;
      bestCount = count;
      bestSeen = firstSeen;
    }
  }
  return best;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function sanitizePayload(input: string | undefined): string | undefined {
  if (input === undefined) return undefined;
  // Replace any non-printable character with "." and cap at 120 chars.
  let out = "";
  for (let i = 0; i < input.length && out.length < 120; i++) {
    const code = input.charCodeAt(i);
    // Printable ASCII range 0x20–0x7E. Anything else → "."
    out += code >= 0x20 && code <= 0x7e ? input.charAt(i) : ".";
  }
  return out;
}

function buildLayerSummary(packet: PacketRecord): string {
  if (packet.layers.length === 0) {
    return `${packet.protocol} packet ${packet.number}`;
  }
  // Prefer the deepest/last named layer's summary.
  const last = packet.layers[packet.layers.length - 1];
  if (last.summary) return last.summary;
  return `${last.name} ${packet.protocol}`;
}

function hasSuspiciousLayerField(packet: PacketRecord): boolean {
  for (const layer of packet.layers) {
    for (const field of layer.fields) {
      if ((field as ProtocolLayerField).suspicious) return true;
    }
  }
  return false;
}

function hasBruteForceTag(packet: PacketRecord): boolean {
  for (const t of packet.tags) {
    if (t === "brute_force" || t === "auth_failure") return true;
  }
  return false;
}

// ─── Core Exports ────────────────────────────────────────────────────────────

export function buildFlowsFromPackets(packets: PacketRecord[]): FlowRecord[] {
  if (packets.length === 0) return [];

  const groups = new Map<string, PacketRecord[]>();
  for (const p of packets) {
    const bucket = groups.get(p.flowId);
    if (bucket) bucket.push(p);
    else groups.set(p.flowId, [p]);
  }

  const flows: FlowRecord[] = [];
  for (const [flowId, flowPackets] of groups) {
    const ordered = [...flowPackets].sort(sortByPacketNumber);
    const first = ordered[0];

    let minTime = first.timestamp;
    let maxTime = first.timestamp;
    let totalBytes = 0;
    let maxRisk = 0;
    const alertIds: string[] = [];
    const hostIds: string[] = [];
    const tags: string[] = [];

    for (const p of ordered) {
      if (p.timestamp < minTime) minTime = p.timestamp;
      if (p.timestamp > maxTime) maxTime = p.timestamp;
      totalBytes += p.length;
      if (p.riskScore > maxRisk) maxRisk = p.riskScore;
      for (const a of p.relatedAlertIds) alertIds.push(a);
      for (const h of p.relatedHostIds) hostIds.push(h);
      for (const t of p.tags) tags.push(t);
    }

    flows.push({
      id: flowId,
      startTime: minTime,
      endTime: maxTime,
      sourceIp: first.sourceIp,
      destinationIp: first.destinationIp,
      sourcePort: first.sourcePort,
      destinationPort: first.destinationPort,
      protocol: mostCommonProtocol(ordered),
      packetCount: ordered.length,
      totalBytes,
      riskScore: maxRisk,
      relatedAlertIds: unionStrings(alertIds).sort(),
      relatedHostIds: unionStrings(hostIds).sort(),
      tags: unionStrings(tags).sort(),
    });
  }

  // Stable order: by startTime asc then flow id.
  flows.sort((a, b) => {
    if (a.startTime !== b.startTime) return a.startTime < b.startTime ? -1 : 1;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  return flows;
}

export function getFlowForPacket(
  packet: PacketRecord,
  flows: FlowRecord[],
): FlowRecord | null {
  for (const f of flows) {
    if (f.id === packet.flowId) return f;
  }
  return null;
}

export function getPacketsForFlow(
  flowId: string,
  packets: PacketRecord[],
): PacketRecord[] {
  return packets.filter((p) => p.flowId === flowId).sort(sortByPacketNumber);
}

export function summarizeFlow(flow: FlowRecord, packets: PacketRecord[]): string {
  const flowPackets = getPacketsForFlow(flow.id, packets);
  const count = flowPackets.length || flow.packetCount;
  const bytes = formatBytes(flow.totalBytes);
  const srcPort = flow.sourcePort !== undefined ? `:${flow.sourcePort}` : "";
  const dstPort = flow.destinationPort !== undefined ? `:${flow.destinationPort}` : "";
  // Pick the dominant tag for a quick analyst hint.
  const tagCounts = new Map<string, number>();
  for (const p of flowPackets) {
    for (const t of p.tags) {
      tagCounts.set(t, (tagCounts.get(t) ?? 0) + 1);
    }
  }
  let topTag: string | undefined;
  let topTagCount = 0;
  for (const [tag, c] of tagCounts) {
    if (c > topTagCount || (c === topTagCount && topTag !== undefined && tag < topTag)) {
      // Tie-break alphabetically to stay deterministic.
      topTag = tag;
      topTagCount = c;
    }
  }
  const tagSegment =
    topTag !== undefined
      ? `, ${topTagCount} ${topTag} tags`
      : flow.tags.length > 0
        ? `, tags: ${flow.tags.join(",")}`
        : ", 0 tags";
  return `${count} packets, ${bytes}, src ${flow.sourceIp}${srcPort} → dst ${flow.destinationIp}${dstPort} (${flow.protocol})${tagSegment}`;
}

export function buildStreamTranscript(
  flow: FlowRecord,
  packets: PacketRecord[],
): StreamMessage[] {
  const flowPackets = getPacketsForFlow(flow.id, packets);
  const messages: StreamMessage[] = [];

  for (const p of flowPackets) {
    const direction: StreamMessage["direction"] =
      p.sourceIp === flow.sourceIp
        ? "client_to_server"
        : p.sourceIp === flow.destinationIp
          ? "server_to_client"
          : // Fall back: any packet whose source doesn't match either anchor —
            // treat as client_to_server so the transcript still renders.
            "client_to_server";

    const summary = p.info && p.info.length > 0 ? p.info : buildLayerSummary(p);
    const suspicious = p.riskScore >= 70 || hasSuspiciousLayerField(p);

    messages.push({
      id: p.id,
      timestamp: p.timestamp,
      direction,
      protocol: p.protocol,
      sourceIp: p.sourceIp,
      destinationIp: p.destinationIp,
      sourcePort: p.sourcePort,
      destinationPort: p.destinationPort,
      summary,
      payloadPreview: sanitizePayload(p.payloadPreview),
      suspicious,
    });
  }

  // Trailing system message rules.
  const bruteForceCount = flowPackets.filter(hasBruteForceTag).length;
  if (bruteForceCount > 0 && flowPackets.length >= 8) {
    messages.push({
      id: `sys-${flow.id}`,
      timestamp: flow.endTime,
      direction: "system",
      protocol: flow.protocol,
      sourceIp: flow.sourceIp,
      destinationIp: flow.destinationIp,
      sourcePort: flow.sourcePort,
      destinationPort: flow.destinationPort,
      summary: "Brute force threshold exceeded, alert generated",
      suspicious: true,
    });
  } else if (flow.riskScore >= 70 && flow.relatedAlertIds.length > 0) {
    messages.push({
      id: `sys-${flow.id}`,
      timestamp: flow.endTime,
      direction: "system",
      protocol: flow.protocol,
      sourceIp: flow.sourceIp,
      destinationIp: flow.destinationIp,
      sourcePort: flow.sourcePort,
      destinationPort: flow.destinationPort,
      summary: "Flow risk threshold exceeded, see related alert",
      suspicious: true,
    });
  }

  return messages;
}

export function getTopConversations(
  flows: FlowRecord[],
  limit = 10,
): FlowRecord[] {
  const copy = [...flows];
  copy.sort((a, b) => {
    if (b.packetCount !== a.packetCount) return b.packetCount - a.packetCount;
    if (b.totalBytes !== a.totalBytes) return b.totalBytes - a.totalBytes;
    return b.riskScore - a.riskScore;
  });
  return copy.slice(0, Math.max(0, limit));
}

export function getSuspiciousFlows(flows: FlowRecord[]): FlowRecord[] {
  return flows
    .filter((f) => f.riskScore >= 60 || f.relatedAlertIds.length > 0)
    .sort((a, b) => b.riskScore - a.riskScore);
}

export function getFlowTimeline(
  flow: FlowRecord,
  packets: PacketRecord[],
): { bucket: string; count: number }[] {
  const flowPackets = getPacketsForFlow(flow.id, packets);
  if (flowPackets.length === 0) {
    return [{ bucket: flow.startTime, count: 0 }];
  }

  const startMs = new Date(flow.startTime).getTime();
  const endMs = new Date(flow.endTime).getTime();
  const bucketSizeMs = 10_000;

  if (endMs - startMs < bucketSizeMs) {
    return [{ bucket: new Date(startMs).toISOString(), count: flowPackets.length }];
  }

  const bucketCount = Math.floor((endMs - startMs) / bucketSizeMs) + 1;
  const buckets: { bucket: string; count: number }[] = [];
  for (let i = 0; i < bucketCount; i++) {
    buckets.push({
      bucket: new Date(startMs + i * bucketSizeMs).toISOString(),
      count: 0,
    });
  }

  for (const p of flowPackets) {
    const ms = new Date(p.timestamp).getTime();
    const idx = Math.min(
      Math.floor((ms - startMs) / bucketSizeMs),
      bucketCount - 1,
    );
    buckets[idx].count += 1;
  }

  return buckets;
}
