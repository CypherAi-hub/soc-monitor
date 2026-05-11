import { useEffect, useState } from "react";
import { formatRelative } from "../../lib/utils";

interface Props {
  generatedAt: string;
  isLive: boolean;
  onToggleLive: () => void;
  onRegenerate: () => void;
  onRefresh: () => void;
  openCriticalCount: number;
  openHighCount: number;
}

export function TopBar({
  generatedAt,
  isLive,
  onToggleLive,
  onRegenerate,
  onRefresh,
  openCriticalCount,
  openHighCount,
}: Props) {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  return (
    <header className="flex items-center justify-between gap-4 border-b border-[--color-border] bg-[--color-panel] px-6 py-3">
      <div className="flex items-center gap-3">
        <span className="live-dot" aria-hidden />
        <div className="text-xs uppercase tracking-widest text-[--color-text-dim]">Network Threat Console</div>
        <span className="hidden text-[--color-border-strong] md:inline">|</span>
        <div className="hidden items-center gap-3 md:flex">
          <PostureIndicator label="Critical" count={openCriticalCount} tone="critical" />
          <PostureIndicator label="High" count={openHighCount} tone="high" />
        </div>
      </div>

      <div className="flex items-center gap-3">
        <div className="hidden text-xs text-[--color-text-dim] md:block mono">
          <span aria-label="Current time">{now.toLocaleTimeString("en-US", { hour12: false })}</span>
          <span className="mx-2 text-[--color-border-strong]">·</span>
          <span>last data {formatRelative(generatedAt, now)}</span>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
          aria-label="Refresh data"
        >
          Refresh
        </button>
        <button
          type="button"
          onClick={onRegenerate}
          className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
          aria-label="Regenerate dataset with new seed"
        >
          New Seed
        </button>
        <button
          type="button"
          onClick={onToggleLive}
          aria-pressed={isLive}
          className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1.5 text-xs hover:border-[--color-accent]"
        >
          <span className={isLive ? "text-emerald-300" : "text-[--color-text-dim]"}>
            {isLive ? "● LIVE" : "○ PAUSED"}
          </span>
        </button>
      </div>
    </header>
  );
}

function PostureIndicator({ label, count, tone }: { label: string; count: number; tone: "critical" | "high" }) {
  const color = tone === "critical" ? "text-red-300" : "text-orange-300";
  const dot = tone === "critical" ? "bg-red-400" : "bg-orange-400";
  return (
    <div className="flex items-center gap-1.5 text-xs">
      <span className={`inline-block h-1.5 w-1.5 rounded-full ${dot}`} aria-hidden />
      <span className="text-[--color-text-dim]">{label}</span>
      <span className={`mono font-semibold ${color}`}>{count}</span>
    </div>
  );
}
