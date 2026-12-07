import React, { useState } from "react";
import {
  Activity,
  Bell,
  Building2,
  Check,
  ChevronsUpDown,
  Cpu,
  FlaskConical,
  HelpCircle,
  Laptop,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Search,
  ShieldAlert,
  Users,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  BrandMark,
  Button,
  CommandPalette,
  Dialog,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  IconButton,
  Kbd,
  StatusDot,
  type NavTab,
} from "../ui";

export type { NavTab };

interface NavItem {
  id: NavTab;
  label: string;
  icon: React.ReactNode;
}

const NAV_GROUPS: Array<{ group: string; items: NavItem[] }> = [
  {
    group: "Monitor",
    items: [
      { id: "overview", label: "Overview", icon: <Activity size={16} strokeWidth={1.5} /> },
      { id: "incidents", label: "Incidents", icon: <ShieldAlert size={16} strokeWidth={1.5} /> },
      { id: "agents", label: "Machines", icon: <Laptop size={16} strokeWidth={1.5} /> },
    ],
  },
  {
    group: "Detect",
    items: [
      { id: "model", label: "Model", icon: <Cpu size={16} strokeWidth={1.5} /> },
      { id: "alerts", label: "Alert rules", icon: <Bell size={16} strokeWidth={1.5} /> },
    ],
  },
  {
    group: "Respond",
    items: [
      { id: "simulation", label: "Attack simulation", icon: <FlaskConical size={16} strokeWidth={1.5} /> },
    ],
  },
  {
    group: "Admin",
    items: [{ id: "team", label: "Team", icon: <Users size={16} strokeWidth={1.5} /> }],
  },
];

const PAGE_LABELS: Record<NavTab, string> = {
  overview: "Overview",
  incidents: "Incidents",
  agents: "Machines",
  model: "Model",
  alerts: "Alert rules",
  simulation: "Attack simulation",
  team: "Team",
};

export function Layout({
  activeTab,
  onSelectTab,
  openIncidentCount,
  children,
}: {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  openIncidentCount: number;
  children: React.ReactNode;
}) {
  const { user, activeOrg, token, switchOrg, logout, refreshUser } = useAuth();
  const { connected, notify } = useLiveEvents();

  const [collapsed, setCollapsed] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [createOrgOpen, setCreateOrgOpen] = useState(false);
  const [newOrgName, setNewOrgName] = useState("");
  const [creatingOrg, setCreatingOrg] = useState(false);

  const initials = (user?.full_name || user?.email || "S")
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || "")
    .join("");

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !newOrgName.trim()) return;
    setCreatingOrg(true);
    try {
      const created = await api.createOrganization(token, newOrgName.trim());
      await refreshUser();
      switchOrg(created.id);
      setNewOrgName("");
      setCreateOrgOpen(false);
      notify("Workspace created", created.name);
    } catch (err) {
      notify("Create organization failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setCreatingOrg(false);
    }
  };

  return (
    <div className="snl-shell snl-shell-initial">
      <aside className={`snl-sidebar ${collapsed ? "is-collapsed" : ""}`.trim()} aria-label="Primary navigation">
        <div className="snl-sidebar-header">
          <div className="snl-brand">
            <BrandMark />
            {!collapsed && (
              <div className="snl-brand-text">
                <span className="snl-brand-title">Sentinel</span>
                <span className="snl-brand-sub">Early Warning</span>
              </div>
            )}
          </div>
          <IconButton
            size="sm"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setCollapsed((c) => !c)}
          >
            {collapsed ? (
              <PanelLeftOpen size={15} strokeWidth={1.5} />
            ) : (
              <PanelLeftClose size={15} strokeWidth={1.5} />
            )}
          </IconButton>
        </div>

        <nav className="snl-nav">
          {NAV_GROUPS.map((group) => (
            <div key={group.group} className="snl-nav-group">
              {!collapsed && <div className="snl-nav-group-label">{group.group}</div>}
              {group.items.map((item) => {
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`snl-nav-item ${isActive ? "is-active" : ""}`.trim()}
                    aria-current={isActive ? "page" : undefined}
                    title={collapsed ? item.label : undefined}
                    onClick={() => onSelectTab(item.id)}
                  >
                    {item.icon}
                    {!collapsed && <span className="snl-nav-label">{item.label}</span>}
                    {!collapsed && item.id === "incidents" && openIncidentCount > 0 && (
                      <span className="snl-nav-badge" aria-label={`${openIncidentCount} open incidents`}>
                        <span className="snl-nav-badge-dot" aria-hidden="true" />
                        {openIncidentCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="snl-sidebar-footer">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                className="snl-org-trigger"
                aria-label="Switch organization"
              >
                <span className="snl-row">
                  <Building2 size={15} strokeWidth={1.5} />
                  {!collapsed && (
                    <span className="snl-meta-stack">
                      <span className="snl-meta-primary">{activeOrg?.name || "Workspace"}</span>
                      <span className="snl-meta-secondary">{activeOrg?.role || "member"}</span>
                    </span>
                  )}
                </span>
                {!collapsed && <ChevronsUpDown size={13} strokeWidth={1.5} className="snl-faint" />}
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              {user?.organizations.map((org) => (
                <DropdownMenuItem key={org.id} onSelect={() => switchOrg(org.id)}>
                  <span className="snl-row-between snl-w-full">
                    <span>{org.name}</span>
                    {org.id === activeOrg?.id && <Check size={13} strokeWidth={2} />}
                  </span>
                </DropdownMenuItem>
              ))}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setCreateOrgOpen(true)}>
                <Plus size={13} strokeWidth={1.5} />
                <span>New workspace</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button type="button" className="snl-user-trigger" aria-label="Account menu">
                <span className="snl-avatar">{initials}</span>
                {!collapsed && (
                  <span className="snl-meta-stack">
                    <span className="snl-meta-primary">{user?.full_name || "Operator"}</span>
                    <span className="snl-meta-secondary">{user?.email}</span>
                  </span>
                )}
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuItem onSelect={() => onSelectTab("team")}>
                <Users size={13} strokeWidth={1.5} />
                <span>Team & access</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem danger onSelect={logout}>
                <LogOut size={13} strokeWidth={1.5} />
                <span>Sign out</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </aside>

      <div className="snl-main-col">
        <header className="snl-topbar">
          <div className="snl-topbar-left">
            <nav className="snl-breadcrumb" aria-label="Breadcrumb">
              <span className="snl-breadcrumb-org">{activeOrg?.name || "Sentinel"}</span>
              <span aria-hidden="true">/</span>
              <span className="snl-breadcrumb-page">{PAGE_LABELS[activeTab]}</span>
            </nav>
          </div>

          <div className="snl-topbar-right">
            <button
              type="button"
              className="snl-cmd-trigger"
              onClick={() => setCmdOpen(true)}
            >
              <span className="snl-row">
                <Search size={13} strokeWidth={1.5} />
                <span>Jump to...</span>
              </span>
              <Kbd>Ctrl K</Kbd>
            </button>

            <div className="snl-live-pill" aria-label={connected ? "Stream live" : "Stream offline"}>
              <StatusDot tone={connected ? "ok" : "muted"} pulse={connected} />
              <span>{connected ? "Live" : "Reconnecting"}</span>
            </div>

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <IconButton aria-label="Help and shortcuts">
                  <HelpCircle size={16} strokeWidth={1.5} />
                </IconButton>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onSelect={() => setCmdOpen(true)}>
                  <span>Command palette (Ctrl+K)</span>
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => onSelectTab("simulation")}>
                  <span>Run safe attack drill</span>
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => onSelectTab("model")}>
                  <span>Inspect Random Forest metrics</span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        <main className="snl-content">
          <div key={activeTab} className="snl-page-enter snl-stack-lg">
            {children}
          </div>
        </main>
      </div>

      <CommandPalette
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        onSelectTab={onSelectTab}
      />

      <Dialog
        open={createOrgOpen}
        onOpenChange={setCreateOrgOpen}
        title="Create workspace"
        description="Provision an isolated multi-tenant security organization."
      >
        <form onSubmit={handleCreateOrg} className="snl-stack-md">
          <div className="snl-field">
            <label htmlFor="new-org-name" className="snl-label">
              Organization name
            </label>
            <input
              id="new-org-name"
              className="snl-input"
              required
              minLength={2}
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              placeholder="e.g. Northstar Payments"
            />
          </div>
          <div className="snl-row-between">
            <span />
            <div className="snl-row">
              <Button variant="ghost" onClick={() => setCreateOrgOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" loading={creatingOrg}>
                Create
              </Button>
            </div>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
