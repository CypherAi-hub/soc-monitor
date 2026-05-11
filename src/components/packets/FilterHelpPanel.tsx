interface Props {
  open: boolean;
  onClose: () => void;
  onPickExample: (query: string) => void;
}

interface ExampleGroup {
  label: string;
  examples: string[];
}

const GROUPS: ExampleGroup[] = [
  {
    label: "Protocol & addresses",
    examples: [
      "protocol == DNS",
      "ip.src == 10.0.0.20",
      "ip.dst == 10.0.0.20",
      "ip.addr == 10.0.0.20",
    ],
  },
  {
    label: "Ports",
    examples: ["port == 443", "tcp.port == 22", "udp.port == 53"],
  },
  {
    label: "Risk & size",
    examples: ["risk >= 70", "length > 1000"],
  },
  {
    label: "Alerts & tags",
    examples: ["alert == true", "tag contains scan"],
  },
  {
    label: "Application layer",
    examples: [
      "payload contains login",
      "dns.qry.name contains suspicious",
      "http.host contains example",
    ],
  },
  {
    label: "TCP flags & direction",
    examples: ["tcp.flags.syn == true", "direction == external_to_internal"],
  },
  {
    label: "Composed",
    examples: [
      "protocol == DNS and risk >= 70",
      "ip.addr == 10.0.0.20 or ip.addr == 10.0.0.30",
    ],
  },
];

export function FilterHelpPanel({ open, onClose, onPickExample }: Props) {
  if (!open) return null;
  return (
    <div className="mt-2 rounded-lg border border-[--color-border] bg-[--color-panel] p-4">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-[--color-text]">
            Display filter cheat sheet
          </h3>
          <p className="text-xs text-[--color-text-dim]">
            Wireshark-style syntax. Click any example to drop it in the filter input.
            Combine with <span className="mono">and</span> / <span className="mono">or</span>.
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-md border border-[--color-border] px-2 py-1 text-xs text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
          aria-label="Close filter help"
        >
          Close
        </button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
        {GROUPS.map((g) => (
          <div key={g.label} className="rounded border border-[--color-border] bg-[--color-panel-2] p-2">
            <div className="mb-1 text-[10px] uppercase tracking-wider text-[--color-text-dim]">
              {g.label}
            </div>
            <ul className="space-y-1">
              {g.examples.map((ex) => (
                <li key={ex}>
                  <button
                    type="button"
                    onClick={() => onPickExample(ex)}
                    className="mono w-full truncate rounded border border-transparent px-1.5 py-0.5 text-left text-xs text-[--color-text] hover:border-[--color-accent]/40 hover:bg-[--color-accent]/5 hover:text-[--color-accent]"
                  >
                    {ex}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </div>
  );
}
