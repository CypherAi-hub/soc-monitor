import type { AlertStatus } from "../types";

const STATUS_KEY = "soc-monitor:alert-status:v1";
const SEED_KEY = "soc-monitor:seed:v1";

export type AlertStatusMap = Record<string, AlertStatus>;

function safeParse<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function loadAlertStatusMap(): AlertStatusMap {
  if (typeof window === "undefined") return {};
  return safeParse<AlertStatusMap>(window.localStorage.getItem(STATUS_KEY), {});
}

export function saveAlertStatusMap(map: AlertStatusMap): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(STATUS_KEY, JSON.stringify(map));
}

export function setAlertStatus(id: string, status: AlertStatus): AlertStatusMap {
  const map = loadAlertStatusMap();
  map[id] = status;
  saveAlertStatusMap(map);
  return map;
}

export function clearAlertStatus(id: string): AlertStatusMap {
  const map = loadAlertStatusMap();
  delete map[id];
  saveAlertStatusMap(map);
  return map;
}

export function loadSeed(): number {
  if (typeof window === "undefined") return 1337;
  const raw = window.localStorage.getItem(SEED_KEY);
  const n = raw ? Number(raw) : NaN;
  return Number.isFinite(n) ? n : 1337;
}

export function saveSeed(seed: number): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(SEED_KEY, String(seed));
}
