import { useMemo } from "react";
import type { PacketRecord } from "../../types";

interface Props {
  packet: PacketRecord | null;
}

interface HexRow {
  offset: string;
  hex: string;
  ascii: string;
}

const BYTES_PER_ROW = 16;

function asciifyByte(byte: number): string {
  if (byte >= 0x20 && byte <= 0x7e) return String.fromCharCode(byte);
  return ".";
}

function buildRowsFromHex(rawHex: string, asciiPreview: string | undefined): HexRow[] {
  // Strip whitespace and any non-hex chars defensively. The data is simulated
  // metadata; we never trust it as live capture.
  const clean = rawHex.replace(/[^0-9a-fA-F]/g, "");
  const byteCount = Math.floor(clean.length / 2);
  const rows: HexRow[] = [];

  // Derive ASCII per byte from the hex stream itself, so the right column
  // aligns exactly with the hex column. Fall back to the supplied
  // asciiPreview only when hex is malformed.
  let derivedAscii = "";
  for (let i = 0; i < byteCount; i++) {
    const b = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    derivedAscii += Number.isFinite(b) ? asciifyByte(b) : ".";
  }
  const ascii = derivedAscii.length > 0 ? derivedAscii : (asciiPreview ?? "");

  for (let i = 0; i < byteCount; i += BYTES_PER_ROW) {
    const sliceBytes = clean.slice(i * 2, (i + BYTES_PER_ROW) * 2);
    const pairs: string[] = [];
    for (let j = 0; j < sliceBytes.length; j += 2) {
      pairs.push(sliceBytes.slice(j, j + 2).toLowerCase());
    }
    // Pad hex column so ASCII column lines up.
    while (pairs.length < BYTES_PER_ROW) pairs.push("  ");

    const offsetHex = i.toString(16).padStart(4, "0");
    rows.push({
      offset: `0x${offsetHex}`,
      hex: pairs.join(" "),
      ascii: ascii.slice(i, i + BYTES_PER_ROW).padEnd(BYTES_PER_ROW, " "),
    });
  }

  return rows;
}

export function HexViewer({ packet }: Props) {
  const rows = useMemo<HexRow[]>(() => {
    if (!packet || !packet.rawHex || packet.rawHex.length === 0) return [];
    return buildRowsFromHex(packet.rawHex, packet.asciiPreview);
  }, [packet]);

  if (!packet) {
    return (
      <div className="flex h-full items-center justify-center rounded-lg border border-[--color-border] bg-[--color-panel] p-6 text-center text-xs text-[--color-text-dim]">
        Select a packet to view its hex preview.
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col rounded-lg border border-[--color-border] bg-[--color-panel]">
      <header className="flex items-center justify-between border-b border-[--color-border] px-3 py-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[--color-text-dim]">
            Hex preview
          </h3>
          <p className="text-[10px] text-[--color-muted]">
            <span aria-hidden>ⓘ</span> Simulated payload preview — not from live capture
          </p>
        </div>
        <span className="mono text-[10px] text-[--color-text-dim]">
          {rows.length > 0 ? `${rows.length} row${rows.length === 1 ? "" : "s"}` : "—"}
        </span>
      </header>

      <div className="min-h-0 flex-1 overflow-auto p-3">
        {rows.length === 0 ? (
          <p className="mono text-xs text-[--color-text-dim]">
            (no hex preview for this packet — payload is simulated metadata only)
          </p>
        ) : (
          <pre className="mono whitespace-pre text-[11px] leading-5 text-[--color-text]">
            {rows
              .map(
                (r) =>
                  `${r.offset}:  ${r.hex.padEnd(BYTES_PER_ROW * 3 - 1, " ")}  |${r.ascii}|`
              )
              .join("\n")}
          </pre>
        )}
      </div>
    </div>
  );
}
