import { useEffect, useState } from "react";
import type { ChangeEvent } from "react";
import type { NoteKind } from "../../lib/notes";
import { deleteNote, getNote, upsertNote } from "../../lib/notes";
import { formatRelative } from "../../lib/utils";

interface Props {
  kind: NoteKind;
  refId: string;
  title?: string;
}

export function NotesPanel({ kind, refId, title = "Analyst notes" }: Props) {
  const [body, setBody] = useState<string>("");
  const [hasNote, setHasNote] = useState<boolean>(false);
  const [updatedAt, setUpdatedAt] = useState<string | null>(null);
  const [savedAt, setSavedAt] = useState<string | null>(null);
  const [dirty, setDirty] = useState<boolean>(false);

  useEffect(() => {
    const note = getNote(kind, refId);
    if (note) {
      setBody(note.body);
      setHasNote(true);
      setUpdatedAt(note.updatedAt);
    } else {
      setBody("");
      setHasNote(false);
      setUpdatedAt(null);
    }
    setSavedAt(null);
    setDirty(false);
  }, [kind, refId]);

  function handleChange(e: ChangeEvent<HTMLTextAreaElement>) {
    setBody(e.target.value);
    setDirty(true);
  }

  function handleSave() {
    const next = upsertNote(kind, refId, body);
    setHasNote(true);
    setUpdatedAt(next.updatedAt);
    setSavedAt(next.updatedAt);
    setDirty(false);
  }

  function handleDelete() {
    deleteNote(kind, refId);
    setBody("");
    setHasNote(false);
    setUpdatedAt(null);
    setSavedAt(null);
    setDirty(false);
  }

  const showSavedIndicator = savedAt !== null && !dirty;

  return (
    <section className="mt-6">
      <div className="flex items-baseline justify-between gap-2">
        <label
          htmlFor={`notes-${kind}-${refId}`}
          className="text-xs font-semibold uppercase tracking-widest text-[--color-text-dim]"
        >
          {title}
        </label>
        {hasNote && updatedAt && (
          <span className="mono text-[10px] text-[--color-text-dim]">
            Updated {formatRelative(updatedAt)}
          </span>
        )}
      </div>
      <textarea
        id={`notes-${kind}-${refId}`}
        value={body}
        onChange={handleChange}
        rows={5}
        placeholder="Add investigation notes, IOCs, or context…"
        className="mono mt-2 w-full resize-y rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-2 text-xs text-[--color-text] placeholder:text-[--color-text-dim] focus:border-[--color-accent] focus:outline-none focus:ring-1 focus:ring-[--color-accent]"
      />
      <div className="mt-2 flex items-center gap-2">
        <button
          type="button"
          onClick={handleSave}
          className="rounded-md border border-[--color-accent]/60 bg-[--color-accent]/10 px-3 py-1.5 text-xs text-[--color-accent] hover:border-[--color-accent] hover:bg-[--color-accent]/20"
        >
          Save
        </button>
        {hasNote && (
          <button
            type="button"
            onClick={handleDelete}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs text-[--color-text-dim] hover:border-rose-500 hover:text-rose-300"
          >
            Delete
          </button>
        )}
        {showSavedIndicator && savedAt && (
          <span className="mono text-[10px] text-[--color-text-dim]">
            Saved {formatRelative(savedAt)}
          </span>
        )}
        <span className="ml-auto text-[10px] text-[--color-text-dim]">
          Notes are stored locally in your browser. Not synced.
        </span>
      </div>
    </section>
  );
}
