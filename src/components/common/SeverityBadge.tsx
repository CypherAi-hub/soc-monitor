import type { Severity } from "../../types";
import { classNames } from "../../lib/utils";

const STYLES: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-300 border-red-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-200 border-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  info: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

const ICONS: Record<Severity, string> = {
  critical: "▲",
  high: "▲",
  medium: "■",
  low: "●",
  info: "·",
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={classNames(
        "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium uppercase tracking-wide",
        STYLES[severity],
        className
      )}
      aria-label={`Severity: ${severity}`}
    >
      <span aria-hidden>{ICONS[severity]}</span>
      <span>{severity}</span>
    </span>
  );
}
