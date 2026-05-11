import type { ReactNode } from "react";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { ReplayBar } from "./ReplayBar";
import type { SocStateValue } from "../../lib/state";

interface Props {
  state: SocStateValue;
  children: ReactNode;
}

export function AppShell({ state, children }: Props) {
  const openCritical = state.alerts.filter((a) => a.status !== "resolved" && a.status !== "false_positive" && a.severity === "critical").length;
  const openHigh = state.alerts.filter((a) => a.status !== "resolved" && a.status !== "false_positive" && a.severity === "high").length;

  return (
    <div className="flex h-screen w-full">
      <Sidebar />
      <div className="flex h-full min-w-0 flex-1 flex-col">
        <TopBar
          generatedAt={state.generatedAt}
          isLive={state.isLive}
          onToggleLive={() => state.setLive(!state.isLive)}
          onRegenerate={state.regenerate}
          onRefresh={state.refresh}
          openCriticalCount={openCritical}
          openHighCount={openHigh}
        />
        {state.replayEnabled ? (
          <ReplayBar state={state} />
        ) : (
          <div className="flex items-center justify-end gap-2 border-b border-[--color-border] bg-[--color-panel] px-6 py-1.5">
            <button
              type="button"
              onClick={() => {
                state.setPlayheadMs(state.replayWindow.endMs);
                state.setReplayEnabled(true);
              }}
              aria-label="Enter replay mode"
              className="rounded-md border border-[--color-border] bg-[--color-panel-2] px-3 py-1 text-xs text-[--color-text-dim] hover:border-[--color-accent] hover:text-[--color-accent]"
            >
              <span className="mono">⏵</span> Enter replay mode
            </button>
          </div>
        )}
        <main className="min-h-0 flex-1 overflow-auto bg-[--color-bg]">
          <div className="mx-auto w-full max-w-[1400px] px-6 py-6">{children}</div>
        </main>
      </div>
    </div>
  );
}
