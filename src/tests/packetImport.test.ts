import { describe, expect, it } from "vitest";
import {
  buildPacketImportSample,
  buildSuricataEveSample,
  buildZeekConnSample,
  normalizeImportedPacket,
  parsePacketJson,
  parseSuricataEveJson,
  parseZeekConnLog,
  validatePacketImportBatch,
} from "../lib/packetImport";

describe("packetImport", () => {
  it("1. parsePacketJson(buildPacketImportSample()) returns >= 1 packet, all tagged imported + json-import", () => {
    const result = parsePacketJson(buildPacketImportSample());
    expect(result.ok).toBe(true);
    expect(result.source).toBe("json-import");
    expect(result.packets.length).toBeGreaterThanOrEqual(1);
    for (const p of result.packets) {
      expect(p.tags).toContain("imported");
      expect(p.tags).toContain("json-import");
    }
  });

  it("2. parsePacketJson with malformed JSON returns ok:false and does NOT throw", () => {
    let threw = false;
    let result;
    try {
      result = parsePacketJson("not valid json {");
    } catch {
      threw = true;
    }
    expect(threw).toBe(false);
    expect(result?.ok).toBe(false);
    expect((result?.errors.length ?? 0)).toBeGreaterThan(0);
    expect(result?.packets).toEqual([]);
  });

  it("3. parsePacketJson with > 500 records returns ok:false with 'Import too large' error", () => {
    const arr = new Array(501).fill(0).map((_, i) => ({
      sourceIp: "192.168.1.1",
      destinationIp: "8.8.8.8",
      protocol: "TCP",
      length: 100,
      timestamp: `2026-05-11T10:00:${String(i % 60).padStart(2, "0")}.000Z`,
    }));
    const result = parsePacketJson(JSON.stringify(arr));
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("Import too large"))).toBe(true);
    expect(result.errors.some((e) => e.includes("501"))).toBe(true);
    expect(result.errors.some((e) => e.includes("max 500"))).toBe(true);
  });

  it("4. A malformed IP is dropped + warned, rest of batch succeeds", () => {
    const arr = [
      {
        sourceIp: "999.0.0.1",
        destinationIp: "8.8.8.8",
        protocol: "TCP",
        length: 100,
        timestamp: "2026-05-11T10:00:00.000Z",
      },
      {
        sourceIp: "192.168.1.42",
        destinationIp: "8.8.8.8",
        protocol: "DNS",
        length: 80,
        timestamp: "2026-05-11T10:00:01.000Z",
      },
    ];
    const result = parsePacketJson(JSON.stringify(arr));
    expect(result.ok).toBe(true);
    expect(result.packets.length).toBe(1);
    expect(result.warnings.length).toBeGreaterThanOrEqual(1);
    expect(result.warnings.some((w) => w.includes("sourceIp"))).toBe(true);
  });

  it("5. A packet with port 99999 is dropped + warned", () => {
    const arr = [
      {
        sourceIp: "192.168.1.42",
        destinationIp: "8.8.8.8",
        sourcePort: 99999,
        destinationPort: 53,
        protocol: "DNS",
        length: 80,
        timestamp: "2026-05-11T10:00:00.000Z",
      },
      {
        sourceIp: "192.168.1.42",
        destinationIp: "8.8.8.8",
        sourcePort: 51234,
        destinationPort: 53,
        protocol: "DNS",
        length: 80,
        timestamp: "2026-05-11T10:00:01.000Z",
      },
    ];
    const result = parsePacketJson(JSON.stringify(arr));
    expect(result.ok).toBe(true);
    expect(result.packets.length).toBe(1);
    expect(result.warnings.some((w) => w.toLowerCase().includes("port"))).toBe(true);
  });

  it("6. length 5_000_000 is clamped to 1_500_000 and emits a warning", () => {
    const arr = [
      {
        sourceIp: "192.168.1.42",
        destinationIp: "8.8.8.8",
        protocol: "TCP",
        length: 5_000_000,
        timestamp: "2026-05-11T10:00:00.000Z",
      },
    ];
    const result = parsePacketJson(JSON.stringify(arr));
    expect(result.ok).toBe(true);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].length).toBe(1_500_000);
    expect(result.warnings.some((w) => w.includes("clamped"))).toBe(true);
  });

  it("7. parseZeekConnLog(buildZeekConnSample()) returns >= 4 packets tagged imported + zeek-import", () => {
    const result = parseZeekConnLog(buildZeekConnSample());
    expect(result.ok).toBe(true);
    expect(result.source).toBe("zeek-import");
    expect(result.packets.length).toBeGreaterThanOrEqual(4);
    for (const p of result.packets) {
      expect(p.tags).toContain("imported");
      expect(p.tags).toContain("zeek-import");
    }
  });

  it("8. Zeek line starting with '#' is ignored (no error)", () => {
    const text = [
      "#separator \\x09",
      "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state",
      "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring",
      "1746950400.000000\tCabcd1\t192.168.1.42\t51234\t8.8.8.8\t53\tudp\tdns\t0.012\t72\t140\tSF",
    ].join("\n");
    const result = parseZeekConnLog(text);
    expect(result.ok).toBe(true);
    expect(result.packets.length).toBe(1);
    expect(result.errors).toEqual([]);
  });

  it("9. parseSuricataEveJson returns >= 4 packets, mix of DNS/HTTP/TLS, tagged imported + suricata-import", () => {
    const result = parseSuricataEveJson(buildSuricataEveSample());
    expect(result.ok).toBe(true);
    expect(result.source).toBe("suricata-import");
    expect(result.packets.length).toBeGreaterThanOrEqual(4);
    const protos = new Set(result.packets.map((p) => p.protocol));
    expect(protos.has("DNS")).toBe(true);
    expect(protos.has("HTTP")).toBe(true);
    expect(protos.has("TLS")).toBe(true);
    for (const p of result.packets) {
      expect(p.tags).toContain("imported");
      expect(p.tags).toContain("suricata-import");
    }
  });

  it("10. Suricata event_type=alert also emits a NetworkEvent", () => {
    const result = parseSuricataEveJson(buildSuricataEveSample());
    expect(result.events.length).toBeGreaterThanOrEqual(1);
    expect(result.events[0].tags).toContain("imported");
    expect(result.events[0].tags).toContain("suricata-import");
  });

  it("11. Suricata severity 1 -> packet.riskScore 90", () => {
    const line = JSON.stringify({
      timestamp: "2026-05-11T10:00:00.000Z",
      event_type: "alert",
      src_ip: "203.0.113.42",
      src_port: 44444,
      dest_ip: "10.0.0.20",
      dest_port: 22,
      proto: "TCP",
      alert: { signature: "Test severity 1", severity: 1 },
    });
    const result = parseSuricataEveJson(line);
    expect(result.ok).toBe(true);
    expect(result.packets.length).toBe(1);
    expect(result.packets[0].riskScore).toBe(90);
  });

  it("12. Missing id gets deterministic imp-... id (identical input -> identical id)", () => {
    const arr = [
      {
        sourceIp: "192.168.1.42",
        destinationIp: "8.8.8.8",
        protocol: "DNS",
        length: 80,
        timestamp: "2026-05-11T10:00:00.000Z",
      },
    ];
    const a = parsePacketJson(JSON.stringify(arr));
    const b = parsePacketJson(JSON.stringify(arr));
    expect(a.packets[0].id.startsWith("imp-json-import-0-")).toBe(true);
    expect(a.packets[0].id).toBe(b.packets[0].id);
  });

  it("13. Empty input returns ok:true with empty arrays", () => {
    const result = parsePacketJson("[]");
    expect(result).toEqual({
      ok: true,
      packets: [],
      events: [],
      source: "json-import",
      errors: [],
      warnings: [],
    });
  });

  it("14. normalizeImportedPacket(null, ...) returns ok:false and does not throw", () => {
    let threw = false;
    let res;
    try {
      res = normalizeImportedPacket(null, "json-import", 0);
    } catch {
      threw = true;
    }
    expect(threw).toBe(false);
    expect(res?.ok).toBe(false);
    if (res && res.ok === false) {
      expect(typeof res.error).toBe("string");
      expect(res.error.length).toBeGreaterThan(0);
    }
  });

  it("15. validatePacketImportBatch rejects non-array and accepts arrays within limits", () => {
    expect(validatePacketImportBatch({ foo: "bar" }).ok).toBe(false);
    expect(validatePacketImportBatch([]).ok).toBe(true);
    const big = new Array(612).fill(0);
    const r = validatePacketImportBatch(big);
    expect(r.ok).toBe(false);
    expect(r.error).toBe("Import too large: 612 records (max 500)");
  });
});
