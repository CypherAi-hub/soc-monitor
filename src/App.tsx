import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router-dom";
import { useSocState } from "./lib/state";
import { AppShell } from "./components/layout/AppShell";
import { DashboardPage } from "./components/dashboard/DashboardPage";

// Route-level code-splitting. The dashboard is the landing page so we keep
// it in the main bundle; everything else lazy-loads on first navigation so
// the initial paint stays light.
const AlertsPage = lazy(() =>
  import("./components/alerts/AlertsPage").then((m) => ({ default: m.AlertsPage }))
);
const EventsPage = lazy(() =>
  import("./components/events/EventsPage").then((m) => ({ default: m.EventsPage }))
);
const HostsPage = lazy(() =>
  import("./components/hosts/HostsPage").then((m) => ({ default: m.HostsPage }))
);
const RulesPage = lazy(() =>
  import("./components/rules/RulesPage").then((m) => ({ default: m.RulesPage }))
);
const AboutPage = lazy(() =>
  import("./components/AboutPage").then((m) => ({ default: m.AboutPage }))
);
const PacketExplorerPage = lazy(() => import("./pages/PacketExplorerPage"));
const FlowsPage = lazy(() => import("./pages/FlowsPage"));
const FlowDetailPage = lazy(() => import("./pages/FlowDetailPage"));
const IngestPage = lazy(() => import("./pages/IngestPage"));

function RouteFallback() {
  return (
    <div className="flex items-center justify-center py-24 text-sm text-[--color-text-dim]">
      <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-[--color-accent]" />
      <span className="ml-2">Loading…</span>
    </div>
  );
}

export default function App() {
  const state = useSocState();
  return (
    <AppShell state={state}>
      <Suspense fallback={<RouteFallback />}>
        <Routes>
          <Route path="/" element={<DashboardPage state={state} />} />
          <Route path="/alerts" element={<AlertsPage state={state} />} />
          <Route path="/events" element={<EventsPage state={state} />} />
          <Route path="/hosts" element={<HostsPage state={state} />} />
          <Route path="/packets" element={<PacketExplorerPage state={state} />} />
          <Route path="/flows" element={<FlowsPage state={state} />} />
          <Route path="/flows/:flowId" element={<FlowDetailPage state={state} />} />
          <Route path="/ingest" element={<IngestPage state={state} />} />
          <Route path="/rules" element={<RulesPage />} />
          <Route path="/about" element={<AboutPage />} />
          <Route path="*" element={<DashboardPage state={state} />} />
        </Routes>
      </Suspense>
    </AppShell>
  );
}
