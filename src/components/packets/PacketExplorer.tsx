import { useEffect, useMemo, useState } from "react";
import type { PacketRecord } from "../../types";
import type { SocStateValue } from "../../lib/state";
import { filterPackets } from "../../lib/packetFilters";
import { buildSuricataEveSample, parseSuricataEveJson } from "../../lib/packetImport";
import { downloadFile, toCsv } from "../../lib/utils";
import { PacketFilterBar } from "./PacketFilterBar";
import { FilterHelpPanel } from "./FilterHelpPanel";
import { PacketList } from "./PacketList";
import { ProtocolTree } from "./ProtocolTree";
import { PacketDetailPane } from "./PacketDetailPane";

interface Props {
  state: SocStateValue;
  initialFilter?: string;
}

const MAX_VISIBLE_ROWS = 500;

export function PacketExplorer({ state, initialFilter = "" }: Props) {
  const [filterText, setFilterText] = useState<string>(initialFilter);
  const [selectedPacketId, setSelectedPacketId] = useState<string | null>(null);
  const [helpOpen, setHelpOpen] = useState<boolean>(false);
  const [importNotice, setImportNotice] = useState<string | null>(null);

  const filterResult = useMemo(
    () => filterPackets(state.packets, filterText),
    [state.packets, filterText],
  );

  const filteredPackets: PacketRecord[] = filterResult.packets;
  const filterError = filterResult.error;

  // Reconcile the selected packet against the current filtered set.
  const selectedPacket = useMemo<PacketRecord | null>(() => {
    if (selectedPacketId) {
      const found = filteredPackets.find((p) => p.id === selectedPacketId);
      if (found) return found;
    }
    return filteredPackets[0] ?? null;
  }, [filteredPackets, selectedPacketId]);

  // If the user's previously selected packet is filtered out, reset the
  // explicit selection so the auto-fallback (first row) takes over.
  useEffect(() => {
    if (
      selectedPacketId &&
      !filteredPackets.some((p) => p.id === selectedPacketId)
    ) {
      setSelectedPacketId(null);
    }
  }, [filteredPackets, selectedPacketId]);

  // Clear stale import notice after a short window without using a timer
  // surface that fights React strict mode.
  useEffect(() => {
    if (!importNotice) return;
    const id = window.setTimeout(() => setImportNotice(null), 6_000);
    return () => window.clearTimeout(id);
  }, [importNotice]);

  const handleApply = (next: string) => setFilterText(next);
  const handleClear = () => {
    setFilterText("");
  };

  const handlePickExample = (query: string) => {
    setFilterText(query);
    setHelpOpen(false);
  };

  const handleLoadSample = () => {
    const text = buildSuricataEveSample();
    const result = parseSuricataEveJson(text);
    if (!result.ok) {
      setImportNotice(
        `Sample import failed: ${result.errors.join("; ") || "unknown error"}`,
      );
      return;
    }
    state.importPackets(result.packets, result.events);
    const warn = result.warnings.length > 0 ? ` (${result.warnings.length} warning(s))` : "";
    setImportNotice(
      `Imported ${result.packets.length} packet(s) and ${result.events.length} event(s) from Suricata sample${warn}.`,
    );
  };

  const handleExportJson = () => {
    downloadFile(
      "packets.json",
      JSON.stringify(filteredPackets, null, 2),
      "application/json",
    );
  };

  const handleExportCsv = () => {
    const rows = filteredPackets.map((p) => ({
      number: p.number,
      timestamp: p.timestamp,
      sourceIp: p.sourceIp,
      sourcePort: p.sourcePort,
      destinationIp: p.destinationIp,
      destinationPort: p.destinationPort,
      protocol: p.protocol,
      length: p.length,
      riskScore: p.riskScore,
      info: p.info ?? "",
      relatedAlertIds: p.relatedAlertIds,
      tags: p.tags,
    }));
    downloadFile("packets.csv", toCsv(rows), "text/csv");
  };

  return (
    <div className="space-y-3">
      <PacketFilterBar
        value={filterText}
        error={filterError}
        onApply={handleApply}
        onClear={handleClear}
        onToggleHelp={() => setHelpOpen((o) => !o)}
        helpOpen={helpOpen}
        onLoadSample={handleLoadSample}
        onExportJson={handleExportJson}
        onExportCsv={handleExportCsv}
        resultCount={filteredPackets.length}
        totalCount={state.packets.length}
      />

      <FilterHelpPanel
        open={helpOpen}
        onClose={() => setHelpOpen(false)}
        onPickExample={handlePickExample}
      />

      {importNotice && (
        <div
          role="status"
          className="rounded-md border border-[--color-accent]/40 bg-[--color-accent]/10 px-3 py-2 text-xs text-[--color-accent]"
        >
          {importNotice}
        </div>
      )}

      <div className="flex flex-col gap-3">
        <div className="h-[420px] min-h-0">
          <PacketList
            packets={filteredPackets}
            totalCount={state.packets.length}
            selectedId={selectedPacket?.id ?? null}
            onSelect={(id) => setSelectedPacketId(id)}
            maxVisible={MAX_VISIBLE_ROWS}
          />
        </div>

        <div className="grid min-h-[460px] grid-cols-1 gap-3 md:grid-cols-2">
          <ProtocolTree packet={selectedPacket} />
          <PacketDetailPane
            packet={selectedPacket}
            alerts={state.alerts}
            hosts={state.hosts}
            onFilterChange={(next) => {
              setFilterText(next);
              setSelectedPacketId(null);
            }}
          />
        </div>
      </div>
    </div>
  );
}
