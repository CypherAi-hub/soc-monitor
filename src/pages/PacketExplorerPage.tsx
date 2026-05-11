import { useSearchParams } from "react-router-dom";
import type { SocStateValue } from "../lib/state";
import { PacketExplorer } from "../components/packets/PacketExplorer";
import { PacketSummaryBar } from "../components/packets/PacketSummaryBar";

interface Props {
  state: SocStateValue;
}

export default function PacketExplorerPage({ state }: Props) {
  const [searchParams] = useSearchParams();
  const initialFilter = searchParams.get("filter") ?? "";

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Packet Explorer</h1>
        <p className="text-sm text-[--color-text-dim]">
          Wireshark-style investigation over simulated and imported packet metadata. No live
          capture — all data is generated offline or loaded from Zeek/Suricata-shaped samples.
        </p>
      </div>

      <PacketSummaryBar state={state} />

      <PacketExplorer state={state} initialFilter={initialFilter} />
    </div>
  );
}
