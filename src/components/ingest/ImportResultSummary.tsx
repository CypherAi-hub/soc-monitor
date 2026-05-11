import { useState } from "react";
import type { ImportResult } from "../../types";
import { EmptyState } from "../common/EmptyState";
import { classNames, formatNumber } from "../../lib/utils";

interface Props {
  result: ImportResult | null;
}

function sourceLabel(source: ImportResult["source"]): string {
  switch (source) {
    case "json-import":
      return "JSON packets";
    case "zeek-import":
      return "Zeek conn.log";
    case "suricata-import":
      return "Suricata EVE JSON";
    case "scenario":
      return "demo scenario";
    default:
      return source;
  }
}

export function ImportResultSummary({ result }: Props) {
  const [warningsOpen, setWarningsOpen] = useState(false);

  if (!result) {
    return <EmptyState title="Nothing parsed yet" hint="Paste data, drop a file, or click a sample button — then press Parse." />;
  }

  if (!result.ok) {
    return (
      <div className="space-y-3">
        <div className="rounded-md border border-[--color-sev-critical]/40 bg-[--color-sev-critical]/10 p-3">
          <div className="text-sm font-semibold text-[--color-sev-critical]">Import failed</div>
          <div className="mt-1 text-xs text-[--color-text-dim]">
            Source: {sourceLabel(result.source)}. The parser could not produce a valid batch.
          </div>
        </div>
        {result.errors.length > 0 && (
          <ul className="list-disc space-y-1 pl-5 text-xs text-[--color-text]">
            {result.errors.map((e, i) => (
              <li key={i} className="mono break-words">
                {e}
              </li>
            ))}
          </ul>
        )}
        {result.warnings.length > 0 && (
          <div className="text-xs text-[--color-text-dim]">
            {formatNumber(result.warnings.length)} warning{result.warnings.length === 1 ? "" : "s"} suppressed.
          </div>
        )}
      </div>
    );
  }

  const previewPackets = result.packets.slice(0, 5);

  return (
    <div className="space-y-4">
      <div
        className={classNames(
          "rounded-md border p-3",
          result.packets.length > 0
            ? "border-[--color-status-resolved]/40 bg-[--color-status-resolved]/10"
            : "border-[--color-border] bg-[--color-panel-2]"
        )}
      >
        <div
          className={classNames(
            "text-sm font-semibold",
            result.packets.length > 0 ? "text-[--color-status-resolved]" : "text-[--color-text]"
          )}
        >
          {result.packets.length > 0
            ? `Parsed ${formatNumber(result.packets.length)} packet${result.packets.length === 1 ? "" : "s"}, ${formatNumber(result.events.length)} event${result.events.length === 1 ? "" : "s"}`
            : "Parser ran, but no packets were produced"}
        </div>
        <div className="mt-1 text-xs text-[--color-text-dim]">
          Source: {sourceLabel(result.source)}
        </div>
      </div>

      {previewPackets.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs uppercase tracking-wide text-[--color-text-dim]">
            First {previewPackets.length} packet{previewPackets.length === 1 ? "" : "s"}
          </div>
          <ul className="mono divide-y divide-[--color-border] rounded-md border border-[--color-border] bg-[--color-panel-2] text-xs">
            {previewPackets.map((p) => (
              <li key={p.id} className="grid grid-cols-12 gap-2 px-3 py-2">
                <span className="col-span-1 text-[--color-text-dim]">#{p.number}</span>
                <span className="col-span-3 truncate text-[--color-text]">{p.sourceIp}{p.sourcePort ? `:${p.sourcePort}` : ""}</span>
                <span className="col-span-3 truncate text-[--color-text]">{p.destinationIp}{p.destinationPort ? `:${p.destinationPort}` : ""}</span>
                <span className="col-span-1 text-[--color-accent]">{p.protocol}</span>
                <span className="col-span-4 truncate text-[--color-text-dim]">{p.info ?? ""}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {result.warnings.length > 0 && (
        <div className="rounded-md border border-[--color-sev-medium]/40 bg-[--color-sev-medium]/10 p-3">
          <button
            type="button"
            onClick={() => setWarningsOpen((v) => !v)}
            className="flex w-full items-center justify-between text-xs font-semibold text-[--color-sev-medium]"
          >
            <span>
              {formatNumber(result.warnings.length)} warning{result.warnings.length === 1 ? "" : "s"}
            </span>
            <span aria-hidden>{warningsOpen ? "▾" : "▸"}</span>
          </button>
          {warningsOpen && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-[--color-text]">
              {result.warnings.map((w, i) => (
                <li key={i} className="mono break-words">
                  {w}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
