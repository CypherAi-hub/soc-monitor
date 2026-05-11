import type { ReactNode } from "react";
import { classNames } from "../../lib/utils";

export interface MetricCardProps {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: "default" | "critical" | "high" | "medium" | "low" | "good";
  icon?: ReactNode;
}

const TONES: Record<NonNullable<MetricCardProps["tone"]>, string> = {
  default: "border-[--color-border] bg-[--color-panel]",
  critical: "border-red-500/40 bg-red-500/[0.06]",
  high: "border-orange-500/40 bg-orange-500/[0.05]",
  medium: "border-amber-500/40 bg-amber-500/[0.05]",
  low: "border-sky-500/40 bg-sky-500/[0.05]",
  good: "border-emerald-500/40 bg-emerald-500/[0.05]",
};

const VALUE_TONE: Record<NonNullable<MetricCardProps["tone"]>, string> = {
  default: "text-white",
  critical: "text-red-300",
  high: "text-orange-300",
  medium: "text-amber-200",
  low: "text-sky-300",
  good: "text-emerald-300",
};

export function MetricCard({ label, value, hint, tone = "default", icon }: MetricCardProps) {
  return (
    <div className={classNames("rounded-lg border p-4", TONES[tone])}>
      <div className="flex items-start justify-between">
        <div className="text-xs uppercase tracking-wider text-[--color-text-dim]">{label}</div>
        {icon && <div className="text-[--color-text-dim]">{icon}</div>}
      </div>
      <div className={classNames("mt-2 text-3xl font-semibold tabular-nums", VALUE_TONE[tone])}>
        {value}
      </div>
      {hint && <div className="mt-1 text-xs text-[--color-text-dim]">{hint}</div>}
    </div>
  );
}
