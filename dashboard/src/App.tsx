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
import { Skeleton, TooltipProvider } from "./ui";

const TAB_TITLES: Record<NavTab, string> = {
  overview: "Overview — Sentinel",
  incidents: "Incidents — Sentinel",
  agents: "Machines — Sentinel",
  model: "Model — Sentinel",
  alerts: "Alert rules — Sentinel",
  simulation: "Attack simulation — Sentinel",
  team: "Team — Sentinel",
};

function AuthenticatedApp() {
  const { user, token, activeOrg, loading } = useAuth();
  const { events } = useLiveEvents();
  const [tab, setTab] = useState<NavTab>("overview");
  const [openIncidents, setOpenIncidents] = useState(0);

  useEffect(() => {
    document.title = user ? TAB_TITLES[tab] : "Sign in — Sentinel";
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
      <main className="snl-content">
        <div className="snl-kpi-grid">
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
        </div>
        <Skeleton className="snl-skel-chart" />
      </main>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Layout activeTab={tab} onSelectTab={setTab} openIncidentCount={openIncidents}>
      {tab === "overview" && (
        <OverviewPage
          onOpenIncidents={() => setTab("incidents")}
          onOpenSimulation={() => setTab("simulation")}
        />
      )}
      {tab === "incidents" && <IncidentsPage />}
      {tab === "agents" && <AgentsPage />}
      {tab === "model" && <ModelPage />}
      {tab === "alerts" && <AlertsPage />}
      {tab === "simulation" && <SimulationPage onOpenIncidents={() => setTab("incidents")} />}
      {tab === "team" && <TeamPage />}
    </Layout>
  );
}

export default function App() {
  return (
    <TooltipProvider>
      <AuthProvider>
        <LiveEventsProvider>
          <AuthenticatedApp />
        </LiveEventsProvider>
      </AuthProvider>
    </TooltipProvider>
  );
}
