import { useEffect, useState } from "react";
import { api } from "./api/client";
import { Layout, type NavTab } from "./components/Layout";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { LiveEventsProvider, useLiveEvents } from "./context/LiveEventsContext";
import { AgentsPage } from "./pages/AgentsPage";
import { AlertsPage } from "./pages/AlertsPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { LoginPage } from "./pages/LoginPage";
import { ModelPage } from "./pages/ModelPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SimulationPage } from "./pages/SimulationPage";
import { TeamPage } from "./pages/TeamPage";

const TAB_TITLES: Record<NavTab, string> = {
  overview: "SOC Overview | Sentinel",
  agents: "Protected Machines | Sentinel",
  incidents: "Incident Timeline | Sentinel",
  model: "ML Model & Metrics | Sentinel",
  alerts: "Alert Settings | Sentinel",
  team: "Team & RBAC | Sentinel",
  simulation: "Safe Attack Demo | Sentinel",
};

function AuthenticatedApp() {
  const { user, token, activeOrg, loading } = useAuth();
  const { events } = useLiveEvents();
  const [tab, setTab] = useState<NavTab>("overview");
  const [openIncidents, setOpenIncidents] = useState(0);

  useEffect(() => {
    document.title = user ? TAB_TITLES[tab] : "Sign In | Sentinel SOC";
  }, [tab, user]);

  useEffect(() => {
    if (!token || !activeOrg) return;
    api
      .getStats(token, activeOrg.id, 7)
      .then((s) => setOpenIncidents(s.open_incidents))
      .catch(() => {});
  }, [token, activeOrg, events]);

  if (loading) {
    return (
      <main style={{ minBlockSize: "100dvh", display: "grid", placeItems: "center" }}>
        <p style={{ color: "var(--text-secondary)" }}>Initializing Sentinel SOC session...</p>
      </main>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Layout activeTab={tab} onSelectTab={setTab} openIncidentCount={openIncidents}>
      {tab === "overview" && <OverviewPage onOpenIncidents={() => setTab("incidents")} />}
      {tab === "agents" && <AgentsPage />}
      {tab === "incidents" && <IncidentsPage />}
      {tab === "model" && <ModelPage />}
      {tab === "alerts" && <AlertsPage />}
      {tab === "team" && <TeamPage />}
      {tab === "simulation" && <SimulationPage onOpenIncidents={() => setTab("incidents")} />}
    </Layout>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <LiveEventsProvider>
        <AuthenticatedApp />
      </LiveEventsProvider>
    </AuthProvider>
  );
}
