import { useEffect, useRef, useState } from "react";
import {
  type SavedFilter,
  deleteFilter,
  isBuiltIn,
  listSavedFilters,
} from "../../lib/savedFilters";
import { classNames } from "../../lib/utils";

interface Props {
  currentQuery: string;
  onPick: (query: string) => void;
  onSave: (name: string, query: string) => void;
}

export function SavedFiltersDropdown({ currentQuery, onPick, onSave }: Props) {
  const [open, setOpen] = useState(false);
  const [filters, setFilters] = useState<SavedFilter[]>(() => listSavedFilters());
  const [name, setName] = useState("");
  const containerRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);

  const refresh = () => setFilters(listSavedFilters());

  // Close on outside click.
  useEffect(() => {
    if (!open) return;
    const handler = (event: MouseEvent) => {
      const target = event.target as Node | null;
      if (!containerRef.current || !target) return;
      if (!containerRef.current.contains(target)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [open]);

  // Refresh list whenever the menu opens so writes from other surfaces show up.
  useEffect(() => {
    if (open) refresh();
  }, [open]);

  // Escape closes and returns focus to the toggle.
  useEffect(() => {
    if (!open) return;
    const handler = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("keydown", handler);
    return () => document.removeEventListener("keydown", handler);
  }, [open]);

  const builtIns = filters.filter((f) => isBuiltIn(f.id));
  const userFilters = filters.filter((f) => !isBuiltIn(f.id));
  const trimmedName = name.trim();
  const trimmedQuery = currentQuery.trim();
  const canSave = trimmedName.length > 0 && trimmedQuery.length > 0;

  const handlePick = (query: string) => {
    onPick(query);
    setOpen(false);
  };

  const handleDelete = (id: string) => {
    deleteFilter(id);
    refresh();
  };

  const handleSave = () => {
    if (!canSave) return;
    onSave(trimmedName, trimmedQuery);
    setName("");
    refresh();
  };

  return (
    <div className="relative" ref={containerRef}>
      <button
        ref={buttonRef}
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-haspopup="menu"
        aria-expanded={open}
        className={classNames(
          "rounded-md border px-3 py-1.5 text-xs",
          open
            ? "border-[--color-accent] bg-[--color-accent]/10 text-[--color-accent]"
            : "border-[--color-border] bg-[--color-panel-2] hover:border-[--color-accent] hover:text-[--color-accent]",
        )}
      >
        Saved <span aria-hidden>▾</span>
      </button>

      {open ? (
        <div
          role="menu"
          aria-label="Saved filters"
          className="absolute right-0 z-20 mt-2 w-80 rounded-md border border-[--color-border] bg-[--color-panel] p-3 shadow-xl"
        >
          <section className="mb-3">
            <h3 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              Built-in filters
            </h3>
            <ul className="flex flex-col gap-1">
              {builtIns.map((f) => (
                <li key={f.id}>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => handlePick(f.query)}
                    className="group flex w-full flex-col items-start gap-0.5 rounded-md border border-transparent px-2 py-1.5 text-left hover:border-[--color-border] hover:bg-[--color-panel-2]"
                    title={f.query}
                  >
                    <span className="text-xs text-[--color-text]">{f.name}</span>
                    <span className="mono w-full truncate text-[10px] text-[--color-text-dim]">
                      {f.query}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </section>

          <section className="mb-3">
            <h3 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              Your saved filters
            </h3>
            {userFilters.length === 0 ? (
              <p className="text-[11px] text-[--color-text-dim]">
                No saved filters yet. Save the current query to start a collection.
              </p>
            ) : (
              <ul className="flex flex-col gap-1">
                {userFilters.map((f) => (
                  <li
                    key={f.id}
                    className="flex items-center gap-1 rounded-md border border-transparent px-1 py-0.5 hover:border-[--color-border] hover:bg-[--color-panel-2]"
                  >
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => handlePick(f.query)}
                      className="flex min-w-0 flex-1 flex-col items-start gap-0.5 px-1 py-1 text-left"
                      title={f.query}
                    >
                      <span className="w-full truncate text-xs text-[--color-text]">
                        {f.name}
                      </span>
                      <span className="mono w-full truncate text-[10px] text-[--color-text-dim]">
                        {f.query}
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(f.id)}
                      aria-label={`Delete filter ${f.name}`}
                      className="shrink-0 rounded border border-transparent px-1.5 py-1 text-[--color-text-dim] hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-300"
                    >
                      <svg
                        xmlns="http://www.w3.org/2000/svg"
                        width="12"
                        height="12"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        aria-hidden
                      >
                        <polyline points="3 6 5 6 21 6" />
                        <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                        <path d="M10 11v6" />
                        <path d="M14 11v6" />
                        <path d="M9 6V4a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2" />
                      </svg>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="border-t border-[--color-border] pt-2">
            <h3 className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              Save current
            </h3>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleSave();
                  }
                }}
                placeholder="Filter name"
                spellCheck={false}
                autoComplete="off"
                aria-label="New filter name"
                className="mono min-w-0 flex-1 rounded-md border border-[--color-border] bg-[--color-panel-2] px-2 py-1 text-xs text-[--color-text] placeholder:text-[--color-muted] focus:border-[--color-accent] focus:outline-none focus:ring-1 focus:ring-[--color-accent]"
              />
              <button
                type="button"
                onClick={handleSave}
                disabled={!canSave}
                className={classNames(
                  "rounded-md border px-3 py-1 text-xs",
                  canSave
                    ? "border-[--color-accent]/60 bg-[--color-accent]/10 text-[--color-accent] hover:bg-[--color-accent]/20"
                    : "cursor-not-allowed border-[--color-border] bg-[--color-panel-2] text-[--color-text-dim] opacity-60",
                )}
              >
                Save
              </button>
            </div>
            {trimmedQuery.length === 0 ? (
              <p className="mt-1 text-[10px] text-[--color-text-dim]">
                Type a query in the filter bar to enable saving.
              </p>
            ) : (
              <p
                className="mono mt-1 truncate text-[10px] text-[--color-text-dim]"
                title={trimmedQuery}
              >
                {trimmedQuery}
              </p>
            )}
          </section>
        </div>
      ) : null}
    </div>
  );
}
