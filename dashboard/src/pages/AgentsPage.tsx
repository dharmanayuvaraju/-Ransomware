import React, { useCallback, useEffect, useState } from "react";
import {
  Archive,
  KeyRound,
  Laptop,
  MoreHorizontal,
  Plus,
  RotateCcw,
  Terminal,
  Trash2,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Agent, EnrollmentKey } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  DataTable,
  Dialog,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  IconButton,
  RelativeTime,
  SkeletonTable,
  StatusDot,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  TruncatedPath,
  type ColumnDef,
} from "../ui";
import { formatSecondsAge } from "../utils/format";

export function AgentsPage() {
  const { token, activeOrg, canWrite } = useAuth();
  const { events, notify } = useLiveEvents();

  const [agents, setAgents] = useState<Agent[]>([]);
  const [keys, setKeys] = useState<EnrollmentKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [createKeyOpen, setCreateKeyOpen] = useState(false);
  const [newKeyLabel, setNewKeyLabel] = useState("Production endpoint batch");
  const [createdKey, setCreatedKey] = useState<EnrollmentKey | null>(null);
  const [creatingKey, setCreatingKey] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<Agent | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState<EnrollmentKey | null>(null);
  const [busy, setBusy] = useState(false);

  const loadData = useCallback(async () => {
    if (!token || !activeOrg) return;
    try {
      const [agRows, keyRows] = await Promise.all([
        api.listAgents(token, activeOrg.id),
        api.listEnrollmentKeys(token, activeOrg.id),
      ]);
      setAgents(agRows);
      setKeys(keyRows);
    } catch (err) {
      notify("Failed to load machines", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg, notify]);

  useEffect(() => {
    void loadData();
  }, [loadData, events]);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !activeOrg || !newKeyLabel.trim()) return;
    setCreatingKey(true);
    try {
      const res = await api.createEnrollmentKey(token, activeOrg.id, newKeyLabel.trim());
      setCreatedKey(res);
      setKeys((prev) => [res, ...prev]);
      notify("Enrollment key minted", res.label);
    } catch (err) {
      notify("Create key failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setCreatingKey(false);
    }
  };

  const handleAgentAction = async (
    kind: "backup" | "restore" | "reset",
    agent: Agent
  ) => {
    if (!token || !activeOrg) return;
    try {
      if (kind === "backup") {
        await api.backupAgentFolder(token, activeOrg.id, agent.id);
        notify("Backup queued", `Backup requested on ${agent.hostname}`);
      } else if (kind === "restore") {
        await api.restoreAgentSandbox(token, activeOrg.id, agent.id);
        notify("Restore queued", `Sandbox restore sent to ${agent.hostname}`);
      } else {
        await api.resetAgentStatus(token, activeOrg.id, agent.id);
        notify("Status reset", `${agent.hostname} marked online`);
        void loadData();
      }
    } catch (err) {
      notify("Action failed", err instanceof ApiError ? err.message : "Error", true);
    }
  };

  const onlineCount = agents.filter((a) => a.status === "online").length;
  const alertCount = agents.filter((a) => a.status === "alert").length;
  const offlineCount = agents.filter((a) => a.status === "offline").length;

  const machineColumns: ColumnDef<Agent>[] = [
    {
      key: "hostname",
      header: "Machine",
      sortable: true,
      sortValue: (a) => a.hostname,
      render: (a) => {
        const ageSec = formatSecondsAge(a.last_heartbeat_at);
        const isStale = a.status === "online" && ageSec > 60;
        const dotTone =
          a.status === "alert"
            ? "critical"
            : a.status === "offline"
            ? "muted"
            : isStale
            ? "medium"
            : "ok";
        return (
          <div className="snl-row">
            <StatusDot tone={dotTone} pulse={a.status === "alert"} />
            <div className="snl-stack-xs">
              <span className="mono snl-text-sm snl-fw-medium">
                {a.hostname}
              </span>
              <span className="snl-text-xs snl-muted">{a.os}</span>
            </div>
          </div>
        );
      },
    },
    {
      key: "status",
      header: "Status",
      sortable: true,
      sortValue: (a) => a.status,
      render: (a) => {
        const ageSec = formatSecondsAge(a.last_heartbeat_at);
        const isStale = a.status === "online" && ageSec > 60;
        if (a.status === "alert") return <Badge tone="critical" dot pulse>Alert</Badge>;
        if (a.status === "offline") return <Badge>Offline</Badge>;
        if (isStale) return <Badge tone="medium" dot>Stale</Badge>;
        return <Badge tone="ok" dot>Online</Badge>;
      },
    },
    {
      key: "watched_path",
      header: "Watched folder",
      render: (a) => <TruncatedPath path={a.watched_path} maxLength={38} />,
    },
    {
      key: "model",
      header: "Model",
      render: (a) => <span className="mono snl-text-xs snl-muted">{a.model_version}</span>,
    },
    {
      key: "heartbeat",
      header: "Heartbeat",
      sortable: true,
      sortValue: (a) => new Date(a.last_heartbeat_at).getTime(),
      render: (a) => {
        const isStale = formatSecondsAge(a.last_heartbeat_at) > 60;
        return (
          <RelativeTime
            value={a.last_heartbeat_at}
            className={`snl-text-xs ${isStale ? "snl-dot-medium" : "snl-muted"}`}
          />
        );
      },
    },
    {
      key: "incidents",
      header: "Open",
      sortable: true,
      sortValue: (a) => a.open_incidents,
      render: (a) => (
        <span className="mono snl-text-xs">{a.open_incidents}</span>
      ),
    },
    {
      key: "actions",
      header: "",
      render: (a) =>
        canWrite ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <IconButton size="sm" aria-label={`Actions for ${a.hostname}`}>
                <MoreHorizontal size={15} strokeWidth={1.5} />
              </IconButton>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={() => void handleAgentAction("backup", a)}>
                <Archive size={13} strokeWidth={1.5} />
                <span>Backup protected folder</span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => void handleAgentAction("restore", a)}>
                <RotateCcw size={13} strokeWidth={1.5} />
                <span>Restore sandbox</span>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => void handleAgentAction("reset", a)}>
                <Terminal size={13} strokeWidth={1.5} />
                <span>Reset alert status</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem danger onSelect={() => setConfirmDelete(a)}>
                <Trash2 size={13} strokeWidth={1.5} />
                <span>Remove machine</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : null,
    },
  ];

  const keyColumns: ColumnDef<EnrollmentKey>[] = [
    {
      key: "label",
      header: "Label",
      render: (k) => <span className="snl-text-sm">{k.label}</span>,
    },
    {
      key: "prefix",
      header: "Key prefix",
      render: (k) => <span className="mono snl-text-xs snl-muted">{k.key_prefix}...</span>,
    },
    {
      key: "used",
      header: "Enrolled",
      render: (k) => <span className="mono snl-text-xs">{k.used_count}</span>,
    },
    {
      key: "status",
      header: "State",
      render: (k) => (k.revoked ? <Badge tone="critical">Revoked</Badge> : <Badge tone="ok">Active</Badge>),
    },
    {
      key: "created",
      header: "Created",
      render: (k) => <RelativeTime value={k.created_at} className="snl-text-xs snl-muted" />,
    },
    {
      key: "revoke",
      header: "",
      render: (k) =>
        canWrite && !k.revoked ? (
          <Button size="sm" variant="danger" onClick={() => setConfirmRevoke(k)}>
            Revoke
          </Button>
        ) : null,
    },
  ];

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Machines</h1>
          <p className="snl-page-subtitle">
            Monitor enrolled endpoint agents, heartbeat health, and onboarding tokens.
          </p>
        </div>
        {canWrite && (
          <div className="snl-page-actions">
            <Button
              variant="primary"
              onClick={() => {
                setCreatedKey(null);
                setCreateKeyOpen(true);
              }}
            >
              <Plus size={15} strokeWidth={1.75} />
              <span>Create enrollment key</span>
            </Button>
          </div>
        )}
      </div>

      {/* 4-cell Segmented Bar */}
      <div className="snl-segmented-bar">
        <div className="snl-seg-cell">
          <span className="snl-seg-label">Total machines</span>
          <span className="snl-seg-value">{agents.length}</span>
        </div>
        <div className="snl-seg-cell">
          <span className="snl-seg-label">
            <StatusDot tone="ok" /> Online
          </span>
          <span className="snl-seg-value">{onlineCount}</span>
        </div>
        <div className="snl-seg-cell">
          <span className="snl-seg-label">
            <StatusDot tone="critical" pulse={alertCount > 0} /> Alert
          </span>
          <span className="snl-seg-value">{alertCount}</span>
        </div>
        <div className="snl-seg-cell">
          <span className="snl-seg-label">
            <StatusDot tone="muted" /> Offline
          </span>
          <span className="snl-seg-value">{offlineCount}</span>
        </div>
      </div>

      <Tabs defaultValue="fleet" className="snl-stack-md">
        <TabsList>
          <TabsTrigger value="fleet">Fleet ({agents.length})</TabsTrigger>
          <TabsTrigger value="keys">Enrollment keys ({keys.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="fleet">
          {loading ? (
            <SkeletonTable rows={6} />
          ) : (
            <DataTable
              data={agents}
              columns={machineColumns}
              rowKey={(a) => a.id}
              emptyState={
                <EmptyState
                  icon={<Laptop size={24} strokeWidth={1.5} />}
                  title="No machines enrolled"
                  description="Mint an enrollment key and register an endpoint agent."
                />
              }
            />
          )}
        </TabsContent>

        <TabsContent value="keys">
          <DataTable
            data={keys}
            columns={keyColumns}
            rowKey={(k) => k.id}
            emptyState={
              <EmptyState
                icon={<KeyRound size={24} strokeWidth={1.5} />}
                title="No enrollment keys"
                description="Generate a scoped token to enroll new endpoint agents."
              />
            }
          />
        </TabsContent>
      </Tabs>

      <Dialog
        open={createKeyOpen}
        onOpenChange={setCreateKeyOpen}
        title="Create enrollment key"
        description="Agents use this key once during registration to obtain an individual API credential."
      >
        {!createdKey ? (
          <form onSubmit={handleCreateKey} className="snl-stack-md">
            <div className="snl-field">
              <label htmlFor="key-label" className="snl-label">
                Key label
              </label>
              <input
                id="key-label"
                className="snl-input"
                required
                value={newKeyLabel}
                onChange={(e) => setNewKeyLabel(e.target.value)}
              />
            </div>
            <div className="snl-row-between">
              <span />
              <div className="snl-row">
                <Button variant="ghost" onClick={() => setCreateKeyOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" loading={creatingKey}>
                  Generate key
                </Button>
              </div>
            </div>
          </form>
        ) : (
          <div className="snl-stack-md">
            <div className="snl-card snl-card-raised snl-stack-xs">
              <span className="snl-label">Secret enrollment token (copied once)</span>
              <div className="snl-row-between">
                <span className="mono snl-text-xs">{createdKey.raw_key}</span>
                {createdKey.raw_key && <CopyButton value={createdKey.raw_key} label="Copy key" />}
              </div>
            </div>
            <div className="snl-card snl-stack-xs">
              <span className="snl-label">Quick enroll command</span>
              <div className="snl-row-between">
                <code className="mono snl-text-xs snl-muted">
                  python sentinel.py enroll --key {createdKey.raw_key} --watch ./sandbox
                </code>
                <CopyButton
                  value={`python sentinel.py enroll --key ${createdKey.raw_key} --watch ./sandbox`}
                  label="Copy enroll command"
                />
              </div>
            </div>
            <div className="snl-row-between">
              <span />
              <Button variant="primary" onClick={() => setCreateKeyOpen(false)}>
                Done
              </Button>
            </div>
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmDelete)}
        onOpenChange={(open) => {
          if (!open) setConfirmDelete(null);
        }}
        title={`Remove ${confirmDelete?.hostname}?`}
        description="Revokes this agent's API key and removes historical telemetry records associated with it."
        confirmLabel="Remove machine"
        loading={busy}
        onConfirm={async () => {
          if (!token || !activeOrg || !confirmDelete) return;
          setBusy(true);
          try {
            await api.deleteAgent(token, activeOrg.id, confirmDelete.id);
            setAgents((prev) => prev.filter((a) => a.id !== confirmDelete.id));
            notify("Machine removed", confirmDelete.hostname);
          } catch (err) {
            notify("Delete failed", err instanceof ApiError ? err.message : "Error", true);
          } finally {
            setBusy(false);
            setConfirmDelete(null);
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmRevoke)}
        onOpenChange={(open) => {
          if (!open) setConfirmRevoke(null);
        }}
        title={`Revoke enrollment key?`}
        description={`New machines will no longer be able to enroll with "${confirmRevoke?.label}". Existing enrolled machines remain active.`}
        confirmLabel="Revoke key"
        loading={busy}
        onConfirm={async () => {
          if (!token || !activeOrg || !confirmRevoke) return;
          setBusy(true);
          try {
            const updated = await api.revokeEnrollmentKey(token, activeOrg.id, confirmRevoke.id);
            setKeys((prev) => prev.map((k) => (k.id === updated.id ? updated : k)));
            notify("Key revoked", confirmRevoke.label);
          } catch (err) {
            notify("Revoke failed", err instanceof ApiError ? err.message : "Error", true);
          } finally {
            setBusy(false);
            setConfirmRevoke(null);
          }
        }}
      />
    </div>
  );
}
