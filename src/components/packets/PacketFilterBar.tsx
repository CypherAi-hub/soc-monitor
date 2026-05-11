import { useEffect, useRef, useState } from "react";
import { saveFilter } from "../../lib/savedFilters";
import { SavedFiltersDropdown } from "./SavedFiltersDropdown";

interface Props {
  value: string;
  error?: string;
  onApply: (next: string) => void;
  onClear: () => void;
  onToggleHelp: () => void;
  helpOpen: boolean;
  onLoadSample: () => void;
  onExportJson: () => void;
  onExportCsv: () => void;
  resultCount: number;
  totalCount: number;
}

export function PacketFilterBar({
  value,
  error,
  onApply,
  onClear,
  onToggleHelp,
  helpOpen,
  onLoadSample,
  onExportJson,
  onExportCsv,
  resultCount,
  totalCount,
}: Props) {
  const [draft, setDraft] = useState(value);
  const lastValueRef = useRef(value);

  // Keep draft in sync when parent updates the canonical filter (e.g. when a
  // correlation panel sets a new expression).
  useEffect(() => {
    if (value !== lastValueRef.current) {
      lastValueRef.current = value;
      setDraft(value);
    }
  }, [value]);

  const submit = (next: string) => {
    lastValueRef.current = next;
    onApply(next);
  };

  return (
    <div className="rounded-lg border border-[--color-border] bg-[--color-panel] p-3">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit(draft);
        }}
        className="flex flex-col gap-2 md:flex-row md:items-center"
      >
        <div className="flex-1">
          <label
            htmlFor="packet-filter-input"
            className="mb-1 block text-[10px] uppercase tracking-wider text-[--color-text-dim]"
          >
            Display filter
          </label>
          <input
            id="packet-filter-input"
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="protocol == DNS and risk >= 70"
            spellCheck={false}
            autoComplete="off"
            aria-invalid={Boolean(error)}
            aria-describedby={error ? "packet-filter-error" : undefined}
            className={`mono w-full rounded-md border bg-[--color-panel-2] px-3 py-1.5 text-sm text-[--color-text] placeholder:text-[--color-muted] focus:outline-none focus:ring-1 ${
              error
                ? "border-red-500/60 focus:border-red-400 focus:ring-red-400"
                : "border-[--color-border] focus:border-[--color-accent] focus:ring-[--color-accent]"
            }`}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2 md:pt-5">
          <button
            type="submit"
            className="rounded-md border border-[--color-accent]/60 bg-[--color-accent]/10 px-3 py-1.5 text-xs text-[--color-accent] hover:bg-[--color-accent]/20"
          >
            Apply
          </button>
          <button
            type="button"
            onClick={() => {
              setDraft("");
              onClear();
            }}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Clear
          </button>
          <button
            type="button"
            onClick={onToggleHelp}
            aria-expanded={helpOpen}
            className={`rounded-md border px-3 py-1.5 text-xs ${
              helpOpen
                ? "border-[--color-accent] bg-[--color-accent]/10 text-[--color-accent]"
                : "border-[--color-border] bg-[--color-panel-2] hover:border-[--color-accent] hover:text-[--color-accent]"
            }`}
          >
            Help
          </button>

          <SavedFiltersDropdown
            currentQuery={draft}
            onPick={(query) => {
              setDraft(query);
              submit(query);
            }}
            onSave={(name, query) => {
              saveFilter(name, query);
            }}
          />

          <span className="mx-1 h-5 w-px bg-[--color-border]" aria-hidden />

          <button
            type="button"
            onClick={onLoadSample}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
            title="Append the bundled Suricata eve.json sample to the in-memory packet store"
          >
            Load Suricata Sample
          </button>
          <button
            type="button"
            onClick={onExportJson}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Export JSON
          </button>
          <button
            type="button"
            onClick={onExportCsv}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Export CSV
          </button>
        </div>
      </form>

      <div className="mt-2 flex items-center justify-between gap-3">
        {error ? (
          <p
            id="packet-filter-error"
            role="alert"
            className="mono text-xs text-red-300"
          >
            {error}
          </p>
        ) : (
          <p className="text-xs text-[--color-text-dim]">
            Showing{" "}
            <span className="mono text-[--color-text]">{resultCount}</span> of{" "}
            <span className="mono text-[--color-text]">{totalCount}</span> packets
          </p>
        )}
      </div>
    </div>
  );
}
