import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Archive,
  CheckCircle2,
  Download,
  MoreHorizontal,
  RefreshCw,
  Search,
  ShieldAlert,
  SquareTerminal,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Agent, AgentCommand, Incident, IncidentStatusType } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTable,
  Drawer,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  IconButton,
  KeyValue,
  RelativeTime,
  Select,
  SeverityBadge,
  SkeletonTable,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  TruncatedPath,
  type ColumnDef,
} from "../ui";
import { formatProcessLabel, severityFromScore } from "../utils/format";

type ConfirmAction =
  | { kind: "stop"; incident: Incident }
  | { kind: "resolve"; incident: Incident }
  | null;

export function IncidentsPage() {
  const { token, activeOrg, canWrite } = useAuth();
  const { events, notify } = useLiveEvents();

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [commands, setCommands] = useState<AgentCommand[]>([]);

  // Toolbar filters
  const [searchQuery, setSearchQuery] = useState("");
  const [statusTab, setStatusTab] = useState<"all" | "open" | "resolved">("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [agentFilter, setAgentFilter] = useState<string>("all");
  const [compactRows, setCompactRows] = useState(false);

  // Action states
  const [exporting, setExporting] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [confirmAction, setConfirmAction] = useState<ConfirmAction>(null);

  const loadData = useCallback(async () => {
    if (!token || !activeOrg) return;
    try {
      const [incRows, agRows] = await Promise.all([
        api.listIncidents(token, activeOrg.id, {}),
        api.listAgents(token, activeOrg.id),
      ]);
      setIncidents(incRows);
      setAgents(agRows);
      setSelected((prev) =>
        prev ? incRows.find((r) => r.id === prev.id) || prev : null
      );
    } catch (err) {
      notify("Failed to load incidents", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg, notify]);

  useEffect(() => {
    void loadData();
  }, [loadData, events]);

  useEffect(() => {
    if (!selected || !token || !activeOrg) {
      setCommands([]);
      return;
    }
    api
      .listIncidentCommands(token, activeOrg.id, selected.id)
      .then(setCommands)
      .catch(() => setCommands([]));
  }, [selected, token, activeOrg, events]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusTab === "open" && inc.status === "resolved") return false;
      if (statusTab === "resolved" && inc.status !== "resolved") return false;
      if (severityFilter !== "all") {
        const canonical = severityFromScore(inc.risk_score, inc.severity).key;
        if (canonical !== severityFilter) return false;
      }
      if (agentFilter !== "all" && inc.agent_id !== agentFilter) return false;
      if (q) {
        const haystack = [
          inc.title,
          inc.hostname,
          inc.process_name || "",
          ...(inc.affected_files || []),
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [incidents, statusTab, severityFilter, agentFilter, searchQuery]);

  const handleStatusUpdate = async (inc: Incident, nextStatus: IncidentStatusType) => {
    if (!token || !activeOrg) return;
    setActionBusy(true);
    try {
      const updated = await api.updateIncidentStatus(token, activeOrg.id, inc.id, nextStatus);
      setIncidents((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      if (selected?.id === updated.id) setSelected(updated);
      notify("Incident updated", `${inc.hostname} marked ${nextStatus}`);
    } catch (err) {
      notify("Status update failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setActionBusy(false);
    }
  };

  const handleStopProcess = async (inc: Incident) => {
    if (!token || !activeOrg || !inc.process_pid) return;
    setActionBusy(true);
    try {
      const cmd = await api.stopIncidentProcess(token, activeOrg.id, inc.id, inc.process_pid);
      setCommands((prev) => [cmd, ...prev]);
      notify("Stop process queued", `PID ${inc.process_pid} on ${inc.hostname}`);
    } catch (err) {
      notify("Stop command failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setActionBusy(false);
    }
  };

  const handleBackup = async (inc: Incident) => {
    if (!token || !activeOrg) return;
    setActionBusy(true);
    try {
      const cmd = await api.backupIncidentFolder(token, activeOrg.id, inc.id);
      setCommands((prev) => [cmd, ...prev]);
      notify("Backup queued", `Clean backup triggered on ${inc.hostname}`);
    } catch (err) {
      notify("Backup failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setActionBusy(false);
    }
  };

  const handleExport = async () => {
    if (!token || !activeOrg) return;
    setExporting(true);
    try {
      const blob = await api.downloadIncidentsCsv(token, activeOrg.id, {
        agent_id: agentFilter !== "all" ? agentFilter : undefined,
        severity: severityFilter !== "all" ? severityFilter : undefined,
        status: statusTab === "resolved" ? "resolved" : undefined,
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `sentinel-incidents-${activeOrg.slug}.csv`;
      link.click();
      URL.revokeObjectURL(url);
      notify("Exported CSV", `${filtered.length} incidents downloaded`);
    } catch (err) {
      notify("Export failed", err instanceof ApiError ? err.message : "Error", true);
    } finally {
      setExporting(false);
    }
  };

  const columns: ColumnDef<Incident>[] = [
    {
      key: "severity",
      header: "Severity",
      sortable: true,
      sortValue: (r) => r.risk_score,
      render: (r) => <SeverityBadge score={r.risk_score} fallbackSeverity={r.severity} />,
    },
    {
      key: "title",
      header: "Incident",
      sortable: true,
      sortValue: (r) => r.hostname,
      render: (r) => (
        <div className="snl-stack-xs">
          <span className="snl-text-sm snl-fw-medium">
            {r.hostname}
          </span>
          <span className="snl-text-xs snl-muted">
            {r.affected_files?.[0] ? (
              <TruncatedPath path={r.affected_files[0]} maxLength={34} withCopy={false} />
            ) : (
              r.title
            )}
          </span>
        </div>
      ),
    },
    {
      key: "process",
      header: "Process",
      render: (r) => (
        <span className="mono snl-text-xs snl-muted">
          {formatProcessLabel(r.process_name, r.process_pid)}
        </span>
      ),
    },
    {
      key: "score",
      header: "Score",
      sortable: true,
      sortValue: (r) => r.risk_score,
      render: (r) => <span className="mono snl-text-xs">{r.risk_score}</span>,
    },
    {
      key: "layer",
      header: "Layer",
      render: (r) => <Badge>{r.detection_layer}</Badge>,
    },
    {
      key: "detected_at",
      header: "Detected",
      sortable: true,
      sortValue: (r) => new Date(r.detected_at).getTime(),
      render: (r) => <RelativeTime value={r.detected_at} className="snl-text-xs snl-muted" />,
    },
    {
      key: "status",
      header: "Status",
      sortable: true,
      sortValue: (r) => r.status,
      render: (r) => (
        <Badge tone={r.status === "resolved" ? "ok" : r.status === "acknowledged" ? "accent" : "neutral"}>
          {r.status}
        </Badge>
      ),
    },
    {
      key: "actions",
      header: "",
      render: (r) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <IconButton
              size="sm"
              aria-label={`Actions for incident on ${r.hostname}`}
              onClick={(e) => e.stopPropagation()}
            >
              <MoreHorizontal size={15} strokeWidth={1.5} />
            </IconButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={() => setSelected(r)}>Inspect details</DropdownMenuItem>
            {canWrite && r.status === "open" && (
              <DropdownMenuItem onSelect={() => void handleStatusUpdate(r, "acknowledged")}>
                Acknowledge
              </DropdownMenuItem>
            )}
            {canWrite && r.status !== "resolved" && (
              <DropdownMenuItem onSelect={() => setConfirmAction({ kind: "resolve", incident: r })}>
                Mark resolved
              </DropdownMenuItem>
            )}
            {canWrite && r.process_pid && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem danger onSelect={() => setConfirmAction({ kind: "stop", incident: r })}>
                  Stop PID {r.process_pid}
                </DropdownMenuItem>
              </>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  const selectedFeatures = selected?.features || {};
  const affectedFiles = selected?.affected_files || [];
  const actionsTaken = selected?.response_actions?.actions_taken || [];

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Incidents</h1>
          <p className="snl-page-subtitle">
            Investigate ransomware detections, inspect telemetry snapshots, and contain processes.
          </p>
        </div>
        <div className="snl-page-actions">
          <Button size="sm" variant="ghost" onClick={() => void loadData()}>
            <RefreshCw size={14} strokeWidth={1.5} />
            <span>Refresh</span>
          </Button>
          <Button size="sm" loading={exporting} onClick={() => void handleExport()}>
            <Download size={14} strokeWidth={1.5} />
            <span>Export CSV</span>
          </Button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="snl-toolbar">
        <div className="snl-toolbar-group">
          <Tabs value={statusTab} onValueChange={(v) => setStatusTab(v as "all" | "open" | "resolved")}>
            <TabsList>
              <TabsTrigger value="all">All ({incidents.length})</TabsTrigger>
              <TabsTrigger value="open">
                Open ({incidents.filter((i) => i.status !== "resolved").length})
              </TabsTrigger>
              <TabsTrigger value="resolved">
                Resolved ({incidents.filter((i) => i.status === "resolved").length})
              </TabsTrigger>
            </TabsList>
          </Tabs>

          <div className="snl-row" role="group" aria-label="Filter by severity">
            {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                className={`snl-chip-toggle ${severityFilter === sev ? "is-active" : ""}`.trim()}
                onClick={() => setSeverityFilter(sev)}
              >
                {sev === "all" ? "All severities" : sev[0].toUpperCase() + sev.slice(1)}
              </button>
            ))}
          </div>
        </div>

        <div className="snl-toolbar-group">
          <div className="snl-input-search-wrap">
            <Search size={14} strokeWidth={1.5} className="snl-input-search-icon" />
            <input
              aria-label="Search incidents"
              className="snl-input snl-input-search"
              placeholder="Search host, process, file..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          <Select
            ariaLabel="Filter by machine"
            value={agentFilter}
            onValueChange={setAgentFilter}
            options={[
              { value: "all", label: "All machines" },
              ...agents.map((a) => ({ value: a.id, label: a.hostname })),
            ]}
          />
        </div>
      </div>

      {loading ? (
        <SkeletonTable rows={8} />
      ) : (
        <DataTable
          data={filtered}
          columns={columns}
          rowKey={(r) => r.id}
          selectedKey={selected?.id}
          onRowClick={setSelected}
          compact={compactRows}
          toolbarRight={
            <button
              type="button"
              className={`snl-chip-toggle ${compactRows ? "is-active" : ""}`.trim()}
              onClick={() => setCompactRows((c) => !c)}
            >
              {compactRows ? "Compact density" : "Comfortable density"}
            </button>
          }
          emptyState={
            <EmptyState
              icon={<ShieldAlert size={24} strokeWidth={1.5} />}
              title="No matching incidents"
              description="Adjust your severity, status, or search filter."
            />
          }
        />
      )}

      {/* 560px Incident Investigation Drawer */}
      <Drawer
        open={Boolean(selected)}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title={selected ? `${selected.hostname} incident` : "Incident details"}
        description={selected ? selected.title : undefined}
        header={
          selected && (
            <div className="snl-row-between">
              <SeverityBadge
                score={selected.risk_score}
                fallbackSeverity={selected.severity}
                showScore
              />
              <div className="snl-row snl-text-xs snl-muted">
                <Badge tone={selected.status === "resolved" ? "ok" : selected.status === "acknowledged" ? "accent" : "neutral"}>
                  {selected.status}
                </Badge>
                <RelativeTime value={selected.detected_at} />
              </div>
            </div>
          )
        }
        footer={
          selected && (
            <>
              <div className="snl-row">
                {canWrite && selected.status === "open" && (
                  <Button
                    size="sm"
                    loading={actionBusy}
                    onClick={() => void handleStatusUpdate(selected, "acknowledged")}
                  >
                    Acknowledge
                  </Button>
                )}
                {canWrite && selected.status !== "resolved" && (
                  <Button
                    size="sm"
                    onClick={() => setConfirmAction({ kind: "resolve", incident: selected })}
                  >
                    <CheckCircle2 size={14} strokeWidth={1.5} />
                    <span>Resolve</span>
                  </Button>
                )}
              </div>
              {canWrite && (
                <div className="snl-row">
                  <Button size="sm" loading={actionBusy} onClick={() => void handleBackup(selected)}>
                    <Archive size={14} strokeWidth={1.5} />
                    <span>Backup clean</span>
                  </Button>
                  {selected.process_pid && (
                    <Button
                      size="sm"
                      variant="danger"
                      loading={actionBusy}
                      onClick={() => setConfirmAction({ kind: "stop", incident: selected })}
                    >
                      <SquareTerminal size={14} strokeWidth={1.5} />
                      <span>Stop process</span>
                    </Button>
                  )}
                </div>
              )}
            </>
          )
        }
      >
        {selected && (
          <Tabs defaultValue="summary" className="snl-stack-md">
            <TabsList>
              <TabsTrigger value="summary">Summary</TabsTrigger>
              <TabsTrigger value="telemetry">Telemetry</TabsTrigger>
              <TabsTrigger value="files">Files ({affectedFiles.length})</TabsTrigger>
              <TabsTrigger value="actions">Actions ({commands.length})</TabsTrigger>
            </TabsList>

            <TabsContent value="summary">
              <div className="snl-stack-md">
                <KeyValue
                  items={[
                    { label: "Host", value: selected.hostname },
                    {
                      label: "Attributed process",
                      value: formatProcessLabel(selected.process_name, selected.process_pid),
                    },
                    { label: "Detection layer", value: selected.detection_layer },
                    {
                      label: "ML probability",
                      value: `${(selected.ml_probability * 100).toFixed(1)}%`,
                    },
                    { label: "Model version", value: selected.model_version },
                    { label: "MTTA", value: `${selected.mtta_seconds}s` },
                  ]}
                />

                {selected.rule_reasons.length > 0 && (
                  <div className="snl-card snl-card-raised snl-stack-xs">
                    <div className="snl-label">Rule triggers</div>
                    {selected.rule_reasons.map((r, i) => (
                      <div key={i} className="snl-text-xs">
                        {r}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </TabsContent>

            <TabsContent value="telemetry">
              <KeyValue
                items={[
                  { label: "Events / sec", value: `${selectedFeatures.events_per_sec ?? 0}` },
                  { label: "Renames / sec", value: `${selectedFeatures.renames_per_sec ?? 0}` },
                  {
                    label: "Shannon entropy",
                    value: `${selectedFeatures.avg_entropy ?? 0} bits/byte`,
                  },
                  { label: "Extension change rate", value: `${selectedFeatures.extension_change_rate ?? 0}/s` },
                  { label: "New file rate", value: `${selectedFeatures.new_file_rate ?? 0}/s` },
                  { label: "Ransom note matches", value: `${selectedFeatures.ransom_note_count ?? 0}` },
                  { label: "Total window events", value: `${selectedFeatures.total_events ?? 0}` },
                ]}
              />
            </TabsContent>

            <TabsContent value="files">
              {affectedFiles.length === 0 ? (
                <EmptyState
                  title="No paths recorded"
                  description="Window triggered prior to file list capture."
                />
              ) : (
                <div className="snl-stack-xs">
                  {affectedFiles.map((path, idx) => (
                    <div key={idx} className="snl-kv-row">
                      <TruncatedPath path={path} maxLength={46} />
                    </div>
                  ))}
                </div>
              )}
            </TabsContent>

            <TabsContent value="actions">
              <div className="snl-stack-md">
                {actionsTaken.length > 0 && (
                  <div className="snl-card snl-card-raised snl-stack-xs">
                    <div className="snl-label">Automatic containment</div>
                    {actionsTaken.map((act, idx) => (
                      <div key={idx} className="snl-text-xs">
                        {act}
                      </div>
                    ))}
                  </div>
                )}

                <div className="snl-stack-xs">
                  <div className="snl-label">Remote command history</div>
                  {commands.length === 0 ? (
                    <div className="snl-text-xs snl-muted">No remote commands issued.</div>
                  ) : (
                    commands.map((c) => (
                      <div key={c.id} className="snl-kv-row">
                        <span className="snl-text-xs">
                          <span className="mono">{c.command_type}</span> — {c.result_message}
                        </span>
                        <Badge tone={c.status === "executed" ? "ok" : c.status === "failed" ? "critical" : "medium"}>
                          {c.status}
                        </Badge>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </TabsContent>
          </Tabs>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(confirmAction)}
        onOpenChange={(open) => {
          if (!open) setConfirmAction(null);
        }}
        title={
          confirmAction?.kind === "stop"
            ? `Terminate PID ${confirmAction.incident.process_pid}?`
            : "Mark incident resolved?"
        }
        description={
          confirmAction?.kind === "stop"
            ? `Dispatches a remote kill command for ${confirmAction.incident.process_name || "process"} on ${confirmAction.incident.hostname}.`
            : `Marks this detection resolved and clears active alert state on ${confirmAction?.incident.hostname || "host"}.`
        }
        confirmLabel={confirmAction?.kind === "stop" ? "Terminate process" : "Resolve incident"}
        confirmVariant={confirmAction?.kind === "stop" ? "danger" : "primary"}
        loading={actionBusy}
        onConfirm={async () => {
          if (!confirmAction) return;
          if (confirmAction.kind === "stop") {
            await handleStopProcess(confirmAction.incident);
          } else {
            await handleStatusUpdate(confirmAction.incident, "resolved");
          }
          setConfirmAction(null);
        }}
      />
    </div>
  );
}
