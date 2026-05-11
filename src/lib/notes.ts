// Investigation / case notes — free-text analyst notes attached to alerts
// or flows. Persist in localStorage. Plain text only, never rendered as HTML.

const NOTES_KEY = "soc-monitor:notes:v1";

export type NoteKind = "alert" | "flow";

export interface InvestigationNote {
  id: string;
  kind: NoteKind;
  refId: string;
  body: string;
  createdAt: string;
  updatedAt: string;
}

type NotesIndex = Record<string, InvestigationNote>;

function safeParse<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function loadIndex(): NotesIndex {
  if (typeof window === "undefined") return {};
  return safeParse<NotesIndex>(window.localStorage.getItem(NOTES_KEY), {});
}

function saveIndex(idx: NotesIndex): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(NOTES_KEY, JSON.stringify(idx));
}

function refKey(kind: NoteKind, refId: string): string {
  return `${kind}::${refId}`;
}

export function getNote(kind: NoteKind, refId: string): InvestigationNote | null {
  const idx = loadIndex();
  return idx[refKey(kind, refId)] ?? null;
}

export function listNotes(kind?: NoteKind): InvestigationNote[] {
  const all = Object.values(loadIndex());
  const filtered = kind ? all.filter((n) => n.kind === kind) : all;
  return filtered.sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : -1));
}

export function upsertNote(kind: NoteKind, refId: string, body: string): InvestigationNote {
  const idx = loadIndex();
  const key = refKey(kind, refId);
  const existing = idx[key];
  const now = new Date().toISOString();
  const next: InvestigationNote = existing
    ? { ...existing, body, updatedAt: now }
    : { id: key, kind, refId, body, createdAt: now, updatedAt: now };
  idx[key] = next;
  saveIndex(idx);
  return next;
}

export function deleteNote(kind: NoteKind, refId: string): void {
  const idx = loadIndex();
  delete idx[refKey(kind, refId)];
  saveIndex(idx);
}

export function clearAllNotes(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(NOTES_KEY);
}
