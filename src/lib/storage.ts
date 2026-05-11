import type { AlertStatus, NetworkEvent, PacketRecord } from "../types";

const STATUS_KEY = "soc-monitor:alert-status:v1";
const SEED_KEY = "soc-monitor:seed:v1";
const IMPORTED_PACKETS_KEY = "soc-monitor:imported-packets:v1";
const IMPORTED_EVENTS_KEY = "soc-monitor:imported-events:v1";
const SAVED_FILTERS_KEY = "soc-monitor:saved-packet-filters:v1";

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

export function loadImportedPackets(): PacketRecord[] {
  if (typeof window === "undefined") return [];
  return safeParse<PacketRecord[]>(window.localStorage.getItem(IMPORTED_PACKETS_KEY), []);
}

export function saveImportedPackets(packets: PacketRecord[]): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(IMPORTED_PACKETS_KEY, JSON.stringify(packets));
}

export function appendImportedPackets(packets: PacketRecord[]): PacketRecord[] {
  const existing = loadImportedPackets();
  const merged = [...existing, ...packets];
  saveImportedPackets(merged);
  return merged;
}

export function clearImportedPackets(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(IMPORTED_PACKETS_KEY);
}

export function loadImportedEvents(): NetworkEvent[] {
  if (typeof window === "undefined") return [];
  return safeParse<NetworkEvent[]>(window.localStorage.getItem(IMPORTED_EVENTS_KEY), []);
}

export function saveImportedEvents(events: NetworkEvent[]): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(IMPORTED_EVENTS_KEY, JSON.stringify(events));
}

export function appendImportedEvents(events: NetworkEvent[]): NetworkEvent[] {
  const existing = loadImportedEvents();
  const merged = [...existing, ...events];
  saveImportedEvents(merged);
  return merged;
}

export function clearImportedEvents(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(IMPORTED_EVENTS_KEY);
}

export function loadSavedPacketFilters(): { name: string; query: string }[] {
  if (typeof window === "undefined") return [];
  return safeParse<{ name: string; query: string }[]>(
    window.localStorage.getItem(SAVED_FILTERS_KEY),
    []
  );
}

export function saveSavedPacketFilters(filters: { name: string; query: string }[]): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(SAVED_FILTERS_KEY, JSON.stringify(filters));
}
