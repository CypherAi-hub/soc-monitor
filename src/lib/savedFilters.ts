// Saved packet filters — small named expressions an analyst can recall from
// the Packet Explorer filter bar. Persisted in localStorage.

const SAVED_FILTERS_KEY = "soc-monitor:saved-packet-filters:v1";

export interface SavedFilter {
  id: string;
  name: string;
  query: string;
  createdAt: string;
}

function safeParse<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

const BUILT_INS: SavedFilter[] = [
  { id: "builtin-suspicious", name: "Suspicious only", query: "risk >= 70", createdAt: "2026-05-11T00:00:00Z" },
  { id: "builtin-alerts", name: "Alert-linked packets", query: "alert == true", createdAt: "2026-05-11T00:00:00Z" },
  { id: "builtin-dns", name: "DNS queries", query: "protocol == DNS", createdAt: "2026-05-11T00:00:00Z" },
  { id: "builtin-scan", name: "SYN scan candidates", query: "tcp.flags.syn == true and direction == external_to_internal", createdAt: "2026-05-11T00:00:00Z" },
  { id: "builtin-exfil", name: "Possible exfil", query: "length > 100000 and direction == internal_to_external", createdAt: "2026-05-11T00:00:00Z" },
];

export function listSavedFilters(): SavedFilter[] {
  if (typeof window === "undefined") return BUILT_INS;
  const stored = safeParse<SavedFilter[]>(window.localStorage.getItem(SAVED_FILTERS_KEY), []);
  return [...BUILT_INS, ...stored];
}

export function listUserFilters(): SavedFilter[] {
  if (typeof window === "undefined") return [];
  return safeParse<SavedFilter[]>(window.localStorage.getItem(SAVED_FILTERS_KEY), []);
}

export function isBuiltIn(id: string): boolean {
  return id.startsWith("builtin-");
}

export function saveFilter(name: string, query: string): SavedFilter {
  const trimmedName = name.trim();
  const trimmedQuery = query.trim();
  if (!trimmedName || !trimmedQuery) {
    throw new Error("Both name and query are required to save a filter.");
  }
  const user = listUserFilters();
  const id = `user-${Date.now()}`;
  const next: SavedFilter = {
    id,
    name: trimmedName,
    query: trimmedQuery,
    createdAt: new Date().toISOString(),
  };
  const updated = [...user, next];
  if (typeof window !== "undefined") {
    window.localStorage.setItem(SAVED_FILTERS_KEY, JSON.stringify(updated));
  }
  return next;
}

export function deleteFilter(id: string): void {
  if (isBuiltIn(id)) return;
  if (typeof window === "undefined") return;
  const user = listUserFilters();
  const remaining = user.filter((f) => f.id !== id);
  window.localStorage.setItem(SAVED_FILTERS_KEY, JSON.stringify(remaining));
}

export function clearUserFilters(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(SAVED_FILTERS_KEY);
}
