import { Route, Routes } from "react-router-dom";
import { useSocState } from "./lib/state";
import { AppShell } from "./components/layout/AppShell";
import { DashboardPage } from "./components/dashboard/DashboardPage";
import { AlertsPage } from "./components/alerts/AlertsPage";
import { EventsPage } from "./components/events/EventsPage";
import { HostsPage } from "./components/hosts/HostsPage";
import { RulesPage } from "./components/rules/RulesPage";
import { AboutPage } from "./components/AboutPage";

export default function App() {
  const state = useSocState();
  return (
    <AppShell state={state}>
      <Routes>
        <Route path="/" element={<DashboardPage state={state} />} />
        <Route path="/alerts" element={<AlertsPage state={state} />} />
        <Route path="/events" element={<EventsPage state={state} />} />
        <Route path="/hosts" element={<HostsPage state={state} />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="*" element={<DashboardPage state={state} />} />
      </Routes>
    </AppShell>
  );
}
