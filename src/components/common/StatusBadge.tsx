import type { AlertStatus } from "../../types";
import { classNames } from "../../lib/utils";

const STYLES: Record<AlertStatus, string> = {
  open: "bg-red-500/15 text-red-300 border-red-500/40",
  acknowledged: "bg-amber-500/15 text-amber-200 border-amber-500/40",
  resolved: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  false_positive: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

const LABELS: Record<AlertStatus, string> = {
  open: "Open",
  acknowledged: "Ack",
  resolved: "Resolved",
  false_positive: "False+",
};

export function StatusBadge({ status, className }: { status: AlertStatus; className?: string }) {
  return (
    <span
      className={classNames(
        "inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium",
        STYLES[status],
        className
      )}
      aria-label={`Status: ${status.replace("_", " ")}`}
    >
      {LABELS[status]}
    </span>
  );
}
