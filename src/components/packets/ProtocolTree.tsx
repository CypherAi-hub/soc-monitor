import { useEffect, useState } from "react";
import type { PacketRecord, ProtocolLayer, ProtocolLayerField } from "../../types";
import { classNames } from "../../lib/utils";

interface Props {
  packet: PacketRecord | null;
}

function renderValue(value: ProtocolLayerField["value"]): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  return String(value);
}

function FieldRow({ field }: { field: ProtocolLayerField }) {
  return (
    <div
      className={classNames(
        "grid grid-cols-1 items-start gap-1 border-b border-[--color-border]/60 px-3 py-1 text-xs last:border-b-0 sm:grid-cols-[10rem_1fr] sm:gap-2",
        field.suspicious && "bg-red-500/[0.05]"
      )}
    >
      <div className="mono text-[--color-text-dim]">{field.label}</div>
      <div
        className={classNames(
          "mono break-all",
          field.suspicious ? "text-red-300" : "text-[--color-text]"
        )}
      >
        {field.suspicious && (
          <span className="mr-1" aria-hidden>
            ⚠
          </span>
        )}
        {renderValue(field.value)}
      </div>
    </div>
  );
}

function LayerSection({
  layer,
  defaultOpen,
}: {
  layer: ProtocolLayer;
  defaultOpen: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const suspiciousCount = layer.fields.filter((f) => f.suspicious).length;
  return (
    <div className="border-b border-[--color-border] last:border-b-0">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-start gap-2 px-3 py-2 text-left hover:bg-[--color-panel-2]"
      >
        <span
          className={classNames(
            "mono mt-0.5 inline-block w-3 text-[--color-text-dim] transition-transform",
            open && "rotate-90"
          )}
          aria-hidden
        >
          ›
        </span>
        <span className="flex-1">
          <span className="block text-xs font-semibold text-[--color-text]">
            {layer.name}
          </span>
          {layer.summary && (
            <span className="mono block text-[10px] text-[--color-text-dim]">
              {layer.summary}
            </span>
          )}
        </span>
        {suspiciousCount > 0 && (
          <span className="mono shrink-0 rounded border border-red-500/40 bg-red-500/10 px-1.5 py-0.5 text-[10px] text-red-300">
            ⚠ {suspiciousCount}
          </span>
        )}
      </button>
      {open && layer.fields.length > 0 && (
        <div className="bg-[--color-panel]">
          {layer.fields.map((field) => (
            <FieldRow key={`${layer.name}-${field.key}`} field={field} />
          ))}
        </div>
      )}
      {open && layer.fields.length === 0 && (
        <div className="px-3 py-2 text-[10px] text-[--color-muted]">
          (no fields for this layer)
        </div>
      )}
    </div>
  );
}

export function ProtocolTree({ packet }: Props) {
  // Re-key the layer sections when the packet changes so each layer's
  // open/closed state resets to "expanded".
  const packetId = packet?.id ?? "none";
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    setRevision((r) => r + 1);
  }, [packetId]);

  if (!packet) {
    return (
      <div className="flex h-full items-center justify-center rounded-lg border border-[--color-border] bg-[--color-panel] p-6 text-center text-xs text-[--color-text-dim]">
        Select a packet to view protocol details.
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col rounded-lg border border-[--color-border] bg-[--color-panel]">
      <header className="flex items-center justify-between border-b border-[--color-border] px-3 py-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[--color-text-dim]">
            Packet dissection
          </h3>
          <p className="mono text-[10px] text-[--color-muted]">
            #{packet.number} · {packet.protocol} · {packet.layers.length} layers
          </p>
        </div>
      </header>
      <div className="min-h-0 flex-1 overflow-auto">
        {packet.layers.length === 0 ? (
          <div className="p-4 text-xs text-[--color-text-dim]">
            No layer breakdown available for this packet.
          </div>
        ) : (
          packet.layers.map((layer, i) => (
            <LayerSection
              key={`${revision}-${layer.name}-${i}`}
              layer={layer}
              defaultOpen
            />
          ))
        )}
      </div>
    </div>
  );
}
