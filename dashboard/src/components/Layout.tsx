import React, { useState } from "react";
import {
  Activity,
  BarChart3,
  Bell,
  Building2,
  FlaskConical,
  Laptop,
  LogOut,
  Plus,
  Radio,
  Shield,
  ShieldAlert,
  Users,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import { Modal } from "./Modal";

export type NavTab = "overview" | "agents" | "incidents" | "model" | "alerts" | "team" | "simulation";

interface LayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  openIncidentCount: number;
  children: React.ReactNode;
}

export function Layout({ activeTab, onSelectTab, openIncidentCount, children }: LayoutProps) {
  const { user, activeOrg, token, switchOrg, logout, refreshUser } = useAuth();
  const { connected, notify } = useLiveEvents();
  const [orgModalOpen, setOrgModalOpen] = useState(false);
  const [newOrgName, setNewOrgName] = useState("");
  const [creatingOrg, setCreatingOrg] = useState(false);
  const [orgError, setOrgError] = useState("");

  const navItems: Array<{ id: NavTab; label: string; icon: React.ReactNode; badge?: number }> = [
    { id: "overview", label: "SOC Overview", icon: <Activity size={17} aria-hidden="true" /> },
    { id: "agents", label: "Protected Machines", icon: <Laptop size={17} aria-hidden="true" /> },
    {
      id: "incidents",
      label: "Incident Timeline",
      icon: <ShieldAlert size={17} aria-hidden="true" />,
      badge: openIncidentCount > 0 ? openIncidentCount : undefined,
    },
    { id: "model", label: "ML Model & Metrics", icon: <BarChart3 size={17} aria-hidden="true" /> },
    { id: "alerts", label: "Alert Settings", icon: <Bell size={17} aria-hidden="true" /> },
    { id: "team", label: "Team & RBAC", icon: <Users size={17} aria-hidden="true" /> },
    { id: "simulation", label: "Safe Attack Demo", icon: <FlaskConical size={17} aria-hidden="true" /> },
  ];

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !newOrgName.trim()) return;
    setCreatingOrg(true);
    setOrgError("");
    try {
      const created = await api.createOrganization(token, newOrgName.trim());
      await refreshUser();
      switchOrg(created.id);
      setNewOrgName("");
      setOrgModalOpen(false);
      notify("Organization Created", `Switched active workspace to ${created.name}`);
    } catch (err) {
      setOrgError(err instanceof ApiError ? err.message : "Failed to create organization");
    } finally {
      setCreatingOrg(false);
    }
  };

  return (
    <div className="soc-shell">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <aside className="soc-sidebar">
        <div className="brand-lockup">
          <div className="brand-icon">
            <Shield size={20} aria-hidden="true" />
          </div>
          <div>
            <div className="brand-name">SENTINEL</div>
            <div className="brand-sub">Early-Warning SOC</div>
          </div>
        </div>

        <nav aria-label="Primary">
          <ul className="nav-list">
            {navItems.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
                  aria-current={activeTab === item.id ? "page" : undefined}
                  onClick={() => onSelectTab(item.id)}
                >
                  <span className="nav-btn-left">
                    {item.icon}
                    <span>{item.label}</span>
                  </span>
                  {item.badge !== undefined && (
                    <span className="badge badge-alert" style={{ padding: "0.1rem 0.45rem" }}>
                      {item.badge}
                    </span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        </nav>

        <div style={{ marginBlockStart: "auto", display: "flex", flexDirection: "column", gap: "0.6rem" }}>
          <div
            className="card"
            style={{ padding: "0.75rem", background: "var(--bg-canvas)", fontSize: "0.78rem" }}
          >
            <div style={{ color: "var(--text-secondary)", marginBlockEnd: "0.2rem" }}>Signed in as</div>
            <div style={{ fontWeight: 600 }}>{user?.full_name}</div>
            <div className="mono" style={{ color: "var(--text-muted)", fontSize: "0.74rem" }}>
              {user?.email}
            </div>
            {activeOrg && (
              <div style={{ marginBlockStart: "0.4rem" }}>
                <span className="badge badge-low">Role: {activeOrg.role}</span>
              </div>
            )}
          </div>
          <button type="button" className="btn" onClick={logout}>
            <LogOut size={15} aria-hidden="true" />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="soc-main-col">
        <header className="soc-topbar">
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
            <Building2 size={16} color="var(--accent-primary)" aria-hidden="true" />
            <label htmlFor="org-switcher" className="field-label" style={{ margin: 0 }}>
              Tenant Organization
            </label>
            <select
              id="org-switcher"
              className="select"
              style={{ inlineSize: "auto", minInlineSize: "210px" }}
              value={activeOrg?.id || ""}
              onChange={(e) => switchOrg(e.target.value)}
            >
              {user?.organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name} ({org.role})
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn"
              onClick={() => setOrgModalOpen(true)}
              aria-label="Create new organization"
            >
              <Plus size={15} aria-hidden="true" />
              New Org
            </button>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <span className={`badge ${connected ? "badge-online" : "badge-offline"}`}>
              <Radio size={13} aria-hidden="true" />
              {connected ? "Live Stream Connected" : "Stream Reconnecting"}
            </span>
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="soc-content">
          {children}
        </main>
      </div>

      <Modal open={orgModalOpen} onClose={() => setOrgModalOpen(false)} title="Create Organization Tenant">
        <form onSubmit={handleCreateOrg} style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
          <div className="field-group">
            <label htmlFor="new-org-name" className="field-label">
              Organization Name
            </label>
            <input
              id="new-org-name"
              className="input"
              required
              minLength={2}
              placeholder="e.g., Meridian Financial Group"
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              autoFocus
            />
          </div>
          {orgError && (
            <div role="alert" style={{ color: "#fca5a5", fontSize: "0.84rem" }}>
              {orgError}
            </div>
          )}
          <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.6rem" }}>
            <button type="button" className="btn" onClick={() => setOrgModalOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={creatingOrg}>
              {creatingOrg ? "Creating..." : "Create Tenant"}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
