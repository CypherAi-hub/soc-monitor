import type { SocStateValue } from "../../lib/state";
import { formatPlayhead, playheadProgressPct } from "../../lib/replay";

interface Props {
  state: SocStateValue;
}

export function ReplayBar({ state }: Props) {
  const { replayWindow, playheadMs, isPlaying } = state;
  const playheadLabel = formatPlayhead(playheadMs);
  const pctLabel = playheadProgressPct(replayWindow, playheadMs).toFixed(0) + "%";

  return (
    <div className="flex items-center gap-3 border-b border-[--color-border] bg-[--color-panel-2] px-6 py-1.5">
      <span
        className="rounded-md border border-[--color-accent] bg-[--color-panel] px-2 py-0.5 text-[10px] font-semibold uppercase tracking-widest text-[--color-accent]"
        aria-label="Replay mode active"
      >
        Replay
      </span>

      <button
        type="button"
        onClick={() => state.setPlaying(!isPlaying)}
        aria-pressed={isPlaying}
        aria-label={isPlaying ? "Pause replay" : "Play replay"}
        className="rounded-md border border-[--color-border] bg-[--color-panel] px-2.5 py-1 text-xs text-[--color-text] hover:border-[--color-accent] hover:text-[--color-accent]"
      >
        <span className="mono">{isPlaying ? "❚❚" : "▶"}</span>
      </button>

      <input
        type="range"
        min={replayWindow.startMs}
        max={replayWindow.endMs}
        step={1000}
        value={playheadMs}
        onChange={(e) => state.setPlayheadMs(Number(e.target.value))}
        aria-label="Replay playhead"
        aria-valuemin={replayWindow.startMs}
        aria-valuemax={replayWindow.endMs}
        aria-valuenow={playheadMs}
        aria-valuetext={playheadLabel}
        className="h-1.5 flex-1 cursor-pointer accent-[--color-accent]"
      />

      <span className="mono text-xs text-[--color-text]" aria-label="Playhead time">
        {playheadLabel}
      </span>

      <span className="mono text-xs text-[--color-text-dim]" aria-label="Replay progress">
        {pctLabel}
      </span>

      <button
        type="button"
        onClick={() => state.setPlayheadMs(replayWindow.startMs)}
        aria-label="Jump to start"
        className="rounded-md border border-[--color-border] bg-[--color-panel] px-2 py-1 text-xs text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
      >
        <span className="mono">⏮</span>
      </button>

      <button
        type="button"
        onClick={() => state.setPlayheadMs(replayWindow.endMs)}
        aria-label="Jump to end"
        className="rounded-md border border-[--color-border] bg-[--color-panel] px-2 py-1 text-xs text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
      >
        <span className="mono">⏭</span>
      </button>

      <button
        type="button"
        onClick={() => {
          state.setReplayEnabled(false);
          state.setPlaying(false);
        }}
        aria-label="Exit replay mode"
        className="rounded-md border border-[--color-border] bg-[--color-panel] px-3 py-1 text-xs text-[--color-text] hover:border-red-400 hover:text-red-300"
      >
        Exit replay
      </button>
    </div>
  );
}
