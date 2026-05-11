import { beforeEach, describe, expect, it } from "vitest";
import {
  clearAlertStatus,
  loadAlertStatusMap,
  loadSeed,
  saveSeed,
  setAlertStatus,
} from "../lib/storage";

beforeEach(() => {
  window.localStorage.clear();
});

describe("alert status persistence", () => {
  it("persists and reads alert statuses", () => {
    setAlertStatus("alert-1", "acknowledged");
    setAlertStatus("alert-2", "resolved");
    const map = loadAlertStatusMap();
    expect(map["alert-1"]).toBe("acknowledged");
    expect(map["alert-2"]).toBe("resolved");
  });

  it("clears a single status", () => {
    setAlertStatus("alert-1", "resolved");
    clearAlertStatus("alert-1");
    expect(loadAlertStatusMap()["alert-1"]).toBeUndefined();
  });

  it("returns empty map when nothing stored", () => {
    expect(loadAlertStatusMap()).toEqual({});
  });
});

describe("seed persistence", () => {
  it("defaults seed to 1337 when nothing stored", () => {
    expect(loadSeed()).toBe(1337);
  });

  it("round-trips a seed", () => {
    saveSeed(99);
    expect(loadSeed()).toBe(99);
  });
});
