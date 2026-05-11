import type { ReactNode } from "react";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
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
        <main className="min-h-0 flex-1 overflow-auto bg-[--color-bg]">
          <div className="mx-auto w-full max-w-[1400px] px-6 py-6">{children}</div>
        </main>
      </div>
    </div>
  );
}
