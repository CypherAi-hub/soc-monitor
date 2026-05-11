import { describe, expect, it } from "vitest";
import { generateDataset, createRng } from "../lib/mockData";
import { evaluateAllRules } from "../lib/detectionRules";

describe("mock data generator", () => {
  it("is deterministic for the same seed", () => {
    const a = generateDataset({ seed: 42 });
    const b = generateDataset({ seed: 42 });
    expect(a.events.length).toBe(b.events.length);
    expect(a.events[0].id).toBe(b.events[0].id);
    expect(a.hosts.map((h) => h.hostname)).toEqual(b.hosts.map((h) => h.hostname));
  });

  it("produces a default population of 8 hosts", () => {
    const ds = generateDataset({ seed: 1 });
    expect(ds.hosts).toHaveLength(8);
  });

  it("produces enough events to feed multiple rules with bursts on", () => {
    const ds = generateDataset({ seed: 1, bursts: true });
    const alerts = evaluateAllRules(ds.events);
    expect(alerts.length).toBeGreaterThan(0);
    const ruleIds = new Set(alerts.map((a) => a.ruleId));
    expect(ruleIds.has("RULE-001-PORT-SCAN")).toBe(true);
    expect(ruleIds.has("RULE-002-BRUTE-FORCE")).toBe(true);
    expect(ruleIds.has("RULE-005-MALWARE-CALLBACK")).toBe(true);
  });
});

describe("PRNG", () => {
  it("produces values in [0, 1)", () => {
    const rng = createRng(123);
    for (let i = 0; i < 100; i += 1) {
      const v = rng();
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThan(1);
    }
  });
});
