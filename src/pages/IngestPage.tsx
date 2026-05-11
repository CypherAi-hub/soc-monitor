import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import type { SocStateValue } from "../lib/state";
import type { ImportResult, ImportSource } from "../types";
import {
  buildPacketImportSample,
  buildZeekConnSample,
  buildSuricataEveSample,
  parsePacketJson,
  parseZeekConnLog,
  parseSuricataEveJson,
} from "../lib/packetImport";
import { Panel } from "../components/common/Panel";
import { ImportDropzone } from "../components/ingest/ImportDropzone";
import { ImportResultSummary } from "../components/ingest/ImportResultSummary";
import { classNames, formatNumber } from "../lib/utils";

type Format = "json" | "zeek" | "suricata" | "scenario";

interface Props {
  state: SocStateValue;
}

const MAX_FILE_BYTES = 5 * 1024 * 1024;

const FORMAT_LABELS: Record<Format, string> = {
  json: "JSON packets",
  zeek: "Zeek conn.log",
  suricata: "Suricata EVE JSON",
  scenario: "Demo scenario",
};

const FORMAT_PLACEHOLDERS: Record<Format, string> = {
  json: '[\n  { "sourceIp": "192.168.1.42", "destinationIp": "8.8.8.8", "protocol": "DNS", "length": 78 }\n]',
  zeek: "# Zeek conn.log — tab-separated\n# ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t…",
  suricata: '{"timestamp":"2026-05-11T10:00:00Z","event_type":"dns","src_ip":"192.168.1.42",…}',
  scenario:
    "// Click 'Parse + Import' below to load the demo scenario.\n// Or click 'Load JSON sample' to see the raw input first.",
};

function formatSourceTag(source: ImportSource): string {
  switch (source) {
    case "json-import":
      return "json-import";
    case "zeek-import":
      return "zeek-import";
    case "suricata-import":
      return "suricata-import";
    case "scenario":
      return "scenario";
    default:
      return source;
  }
}

function detectFormatFromFilename(name: string): Format | null {
  const lower = name.toLowerCase();
  // Order matters: check more-specific suffixes first.
  if (lower.endsWith("eve.json")) return "suricata";
  if (lower.endsWith(".eve")) return "suricata";
  if (lower.endsWith(".ndjson")) return "suricata";
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".log")) return "zeek";
  if (lower.endsWith(".tsv")) return "zeek";
  return null;
}

function emptyError(source: ImportSource, message: string): ImportResult {
  return {
    ok: false,
    packets: [],
    events: [],
    source,
    errors: [message],
    warnings: [],
  };
}

function sourceForFormat(format: Format): ImportSource {
  switch (format) {
    case "json":
      return "json-import";
    case "zeek":
      return "zeek-import";
    case "suricata":
      return "suricata-import";
    case "scenario":
      return "scenario";
  }
}

export default function IngestPage({ state }: Props) {
  const navigate = useNavigate();
  const [format, setFormat] = useState<Format>("json");
  const [rawText, setRawText] = useState<string>("");
  const [result, setResult] = useState<ImportResult | null>(null);
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [applied, setApplied] = useState<boolean>(false);
  const [fileError, setFileError] = useState<string | null>(null);

  const importedCount = state.importedPackets.length;
  const importedEventCount = state.importedEvents.length;

  const statusLine = useMemo(() => {
    if (importedCount === 0 && importedEventCount === 0) {
      return "No imported data yet — your browser storage is empty.";
    }
    return `Currently ${formatNumber(importedCount)} imported packet${importedCount === 1 ? "" : "s"} and ${formatNumber(importedEventCount)} imported event${importedEventCount === 1 ? "" : "s"} stored in your browser.`;
  }, [importedCount, importedEventCount]);

  const onSelectFormat = (next: Format) => {
    setFormat(next);
    setApplied(false);
  };

  const onLoadSample = (sampleFormat: Exclude<Format, "scenario">) => {
    let text: string;
    switch (sampleFormat) {
      case "json":
        text = buildPacketImportSample();
        break;
      case "zeek":
        text = buildZeekConnSample();
        break;
      case "suricata":
        text = buildSuricataEveSample();
        break;
    }
    setRawText(text);
    setFormat(sampleFormat);
    setResult(null);
    setApplied(false);
    setFileError(null);
  };

  const onFile = (file: File) => {
    setFileError(null);
    if (file.size > MAX_FILE_BYTES) {
      setFileError(
        `File ${file.name} is ${formatNumber(file.size)} bytes — over the 5 MB safety limit. Trim the input and try again.`
      );
      return;
    }
    const detected = detectFormatFromFilename(file.name);
    const reader = new FileReader();
    reader.onerror = () => {
      setFileError(`Could not read ${file.name}: ${reader.error?.message ?? "unknown error"}.`);
    };
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      setRawText(text);
      if (detected) {
        setFormat(detected);
      }
      setResult(null);
      setApplied(false);
    };
    reader.readAsText(file);
  };

  const onParse = () => {
    setApplied(false);
    const source = sourceForFormat(format);

    if (format === "scenario") {
      // One-click demo: build the JSON sample and parse it, tagged as scenario.
      const scenarioText = buildPacketImportSample();
      // Keep the textarea showing the scenario input for transparency.
      setRawText(scenarioText);
      const parsed = parsePacketJson(scenarioText);
      // Re-tag the source so the UI shows "scenario".
      const tagged: ImportResult = {
        ...parsed,
        source: "scenario",
        packets: parsed.packets.map((p) => ({
          ...p,
          tags: Array.from(new Set([...p.tags.filter((t) => t !== "json-import"), "scenario"])),
        })),
      };
      setResult(tagged);
      return;
    }

    if (rawText.trim() === "") {
      setResult(emptyError(source, "Paste some data first or click a sample."));
      return;
    }

    let parsed: ImportResult;
    switch (format) {
      case "json":
        parsed = parsePacketJson(rawText);
        break;
      case "zeek":
        parsed = parseZeekConnLog(rawText);
        break;
      case "suricata":
        parsed = parseSuricataEveJson(rawText);
        break;
    }
    setResult(parsed);
  };

  const onClear = () => {
    setRawText("");
    setResult(null);
    setApplied(false);
    setFileError(null);
  };

  const onClearImported = () => {
    const confirmed = window.confirm(
      "Remove ALL imported packets and events from your browser? This does not affect the simulated stream and cannot be undone."
    );
    if (!confirmed) return;
    state.clearImported();
    setApplied(false);
  };

  const onApply = () => {
    if (!result || !result.ok || result.packets.length === 0) return;
    state.importPackets(result.packets, result.events);
    setApplied(true);
  };

  const onApplyAndGo = () => {
    if (!result || !result.ok || result.packets.length === 0) return;
    state.importPackets(result.packets, result.events);
    setApplied(true);
    navigate("/packets");
  };

  const canApply = !!result && result.ok && result.packets.length > 0;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Import Packet Data</h1>
          <p className="text-sm text-[--color-text-dim]">
            Offline parsing only. No live capture. No external requests.
          </p>
        </div>
        <div className="text-xs text-[--color-text-dim]">
          {statusLine}{" "}
          {importedCount > 0 && (
            <Link to="/packets" className="text-[--color-accent] hover:underline">
              View in explorer →
            </Link>
          )}
        </div>
      </div>

      <Panel title="Safety model" subtitle="Read before importing real-looking data">
        <div className="space-y-2 text-xs leading-relaxed text-[--color-text-dim]">
          <p>
            This page is intentionally offline. Your browser parses everything locally — no network
            request leaves the page, no file is written to disk, and{" "}
            <span className="text-[--color-text]">PCAP support is intentionally not provided</span>{" "}
            so that nothing here mimics live capture. The simulated and sample data uses RFC 2606{" "}
            <span className="mono text-[--color-text]">.example</span> domains and reserved IP ranges
            (RFC 1918, RFC 5737) for demonstration only — none of the addresses route to real
            infrastructure.
          </p>
          <p>
            Imported data is stored in your browser's <span className="mono text-[--color-text]">localStorage</span>{" "}
            and merged with the simulated stream. Use the{" "}
            <span className="text-[--color-text]">Clear all imported data</span> button below to
            wipe it. Inputs are size-limited (5 MB per file, {formatNumber(500)} records per batch)
            and oversize records are clamped, not silently truncated.
          </p>
        </div>
      </Panel>

      <Panel title="Format" subtitle="Pick the shape of the data you're pasting or uploading">
        <div className="flex flex-wrap gap-2">
          {(Object.keys(FORMAT_LABELS) as Format[]).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => onSelectFormat(f)}
              className={classNames(
                "rounded-full border px-3 py-1.5 text-xs font-medium transition-colors",
                format === f
                  ? "border-[--color-accent] bg-[--color-accent]/10 text-[--color-accent]"
                  : "border-[--color-border] bg-[--color-panel-2] text-[--color-text-dim] hover:border-[--color-border-strong] hover:text-[--color-text]"
              )}
              aria-pressed={format === f}
            >
              {FORMAT_LABELS[f]}
            </button>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          <span className="text-xs text-[--color-text-dim]">Quick fill:</span>
          <button
            type="button"
            onClick={() => onLoadSample("json")}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-2 py-1 text-xs text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Load JSON sample
          </button>
          <button
            type="button"
            onClick={() => onLoadSample("zeek")}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-2 py-1 text-xs text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Load Zeek sample
          </button>
          <button
            type="button"
            onClick={() => onLoadSample("suricata")}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-2 py-1 text-xs text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
          >
            Load Suricata sample
          </button>
        </div>
      </Panel>

      <Panel
        title="Input"
        subtitle={
          format === "scenario"
            ? "Demo scenario will be generated and parsed in one click — no input required."
            : "Paste, drop a file, or pick a file from your machine."
        }
      >
        <ImportDropzone
          value={rawText}
          onChange={(text) => {
            setRawText(text);
            setApplied(false);
          }}
          onFile={onFile}
          placeholder={FORMAT_PLACEHOLDERS[format]}
          dragActive={dragActive}
          onDragStateChange={setDragActive}
        />
        {fileError && (
          <div className="mt-3 rounded-md border border-[--color-sev-critical]/40 bg-[--color-sev-critical]/10 p-3 text-xs text-[--color-sev-critical]">
            {fileError}
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onParse}
            className="rounded-md bg-[--color-accent] px-3 py-1.5 text-xs font-semibold text-[--color-bg] hover:bg-[--color-accent-dim]"
          >
            Parse + Import
          </button>
          <button
            type="button"
            onClick={onClear}
            className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs font-medium text-[--color-text-dim] hover:text-[--color-text]"
          >
            Clear
          </button>
          {canApply && (
            <>
              <button
                type="button"
                onClick={onApply}
                className="rounded-md border border-[--color-status-resolved]/60 bg-[--color-status-resolved]/10 px-3 py-1.5 text-xs font-semibold text-[--color-status-resolved] hover:bg-[--color-status-resolved]/20"
              >
                Apply to Investigation
              </button>
              <button
                type="button"
                onClick={onApplyAndGo}
                className="rounded-md border border-[--color-accent] bg-[--color-accent]/10 px-3 py-1.5 text-xs font-semibold text-[--color-accent] hover:bg-[--color-accent]/20"
              >
                Apply &amp; open Packet Explorer
              </button>
            </>
          )}
          <div className="ml-auto">
            <button
              type="button"
              onClick={onClearImported}
              disabled={importedCount === 0 && importedEventCount === 0}
              className="rounded-md border border-[--color-sev-critical]/40 bg-[--color-sev-critical]/10 px-3 py-1.5 text-xs font-semibold text-[--color-sev-critical] hover:bg-[--color-sev-critical]/20 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Clear all imported data
            </button>
          </div>
        </div>
        {applied && result && result.ok && (
          <div className="mt-3 rounded-md border border-[--color-status-resolved]/40 bg-[--color-status-resolved]/10 p-3 text-xs text-[--color-status-resolved]">
            Applied {formatNumber(result.packets.length)} packet{result.packets.length === 1 ? "" : "s"} (source:{" "}
            {formatSourceTag(result.source)}) to your investigation. They're now visible in{" "}
            <Link to="/packets" className="underline">
              Packet Explorer
            </Link>
            {result.events.length > 0 && (
              <>
                {" "}and {formatNumber(result.events.length)} event
                {result.events.length === 1 ? "" : "s"} merged into the event stream
              </>
            )}
            .
          </div>
        )}
      </Panel>

      <Panel title="Parse result" subtitle="Summary of what the parser produced">
        <ImportResultSummary result={result} />
      </Panel>
    </div>
  );
}
