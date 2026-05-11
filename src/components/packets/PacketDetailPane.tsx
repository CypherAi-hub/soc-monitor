import type { Alert, Host, PacketRecord } from "../../types";
import { HexViewer } from "./HexViewer";
import { PacketCorrelationPanel } from "./PacketCorrelationPanel";

interface Props {
  packet: PacketRecord | null;
  alerts: Alert[];
  hosts: Host[];
  onFilterChange: (next: string) => void;
}

/**
 * Bottom-right detail pane for the Packet Explorer 3-pane layout.
 * Composes the hex viewer + correlation panel for the currently
 * selected packet. The protocol tree lives in the sibling pane.
 */
export function PacketDetailPane({
  packet,
  alerts,
  hosts,
  onFilterChange,
}: Props) {
  return (
    <div className="grid h-full min-h-0 grid-rows-2 gap-3">
      <HexViewer packet={packet} />
      <PacketCorrelationPanel
        packet={packet}
        alerts={alerts}
        hosts={hosts}
        onFilterChange={onFilterChange}
      />
    </div>
  );
}
