import { Route, Routes } from "react-router-dom";
import { useSocState } from "./lib/state";
import { AppShell } from "./components/layout/AppShell";
import { DashboardPage } from "./components/dashboard/DashboardPage";
import { AlertsPage } from "./components/alerts/AlertsPage";
import { EventsPage } from "./components/events/EventsPage";
import { HostsPage } from "./components/hosts/HostsPage";
import { RulesPage } from "./components/rules/RulesPage";
import { AboutPage } from "./components/AboutPage";
import PacketExplorerPage from "./pages/PacketExplorerPage";
import FlowsPage from "./pages/FlowsPage";
import FlowDetailPage from "./pages/FlowDetailPage";
import IngestPage from "./pages/IngestPage";

export default function App() {
  const state = useSocState();
  return (
    <AppShell state={state}>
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
    </AppShell>
  );
}
