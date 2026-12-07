import { useCallback, useEffect, useState } from "react";
import { Download, Filter, RefreshCw } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Agent, Incident, IncidentStatusType } from "../api/types";
import { IncidentDrawer } from "../components/IncidentDrawer";
import { IncidentStatusBadge, RiskLevelBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

export function IncidentsPage() {
  const { token, activeOrg, canWrite } = useAuth();
  const { events, notify } = useLiveEvents();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [agentFilter, setAgentFilter] = useState("");
  const [riskFilter, setRiskFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [dateFromFilter, setDateFromFilter] = useState("");

  const loadIncidents = useCallback(async () => {
    if (!token || !activeOrg) return;
    setError("");
    try {
      const [incList, agList] = await Promise.all([
        api.listIncidents(token, activeOrg.id, {
          agent_id: agentFilter || undefined,
          risk_level: riskFilter || undefined,
          severity: severityFilter || undefined,
          status: statusFilter || undefined,
          date_from: dateFromFilter ? new Date(dateFromFilter).toISOString() : undefined,
        }),
        api.listAgents(token, activeOrg.id),
      ]);
      setIncidents(incList);
      setAgents(agList);
      setSelected((prev) => (prev ? incList.find((i) => i.id === prev.id) || prev : null));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load incident timeline");
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg, agentFilter, riskFilter, severityFilter, statusFilter, dateFromFilter]);

  useEffect(() => {
    setLoading(true);
    void loadIncidents();
  }, [loadIncidents]);

  useEffect(() => {
    if (events.length === 0) return;
    if (events[0].type.startsWith("incident.") || events[0].type === "process.stopped") {
      void loadIncidents();
    }
  }, [events, loadIncidents]);

  const handleUpdateStatus = async (incidentId: string, nextStatus: IncidentStatusType) => {
    if (!token || !activeOrg) return;
    const updated = await api.updateIncidentStatus(token, activeOrg.id, incidentId, nextStatus);
    setSelected(updated);
    notify("Incident Updated", `Marked as ${nextStatus}`);
    await loadIncidents();
  };

  const handleExportCsv = async () => {
    if (!token || !activeOrg) return;
    try {
      const blob = await api.downloadIncidentsCsv(token, activeOrg.id, {
        agent_id: agentFilter || undefined,
        severity: severityFilter || undefined,
        status: statusFilter || undefined,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinel-incidents-${activeOrg.slug}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify("Export Failed", err instanceof ApiError ? err.message : "Could not export CSV", true);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700 }}>Centralized Incident Timeline</h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Behavioural detections, process attribution, risk levels, and containment audit trail
          </p>
        </div>
        <div style={{ display: "flex", gap: "0.6rem" }}>
          <button type="button" className="btn" onClick={() => void loadIncidents()}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void handleExportCsv()}>
            <Download size={15} aria-hidden="true" />
            Export CSV
          </button>
        </div>
      </div>

      <section className="card" aria-label="Incident filters">
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBlockEnd: "0.75rem", color: "var(--text-secondary)" }}>
          <Filter size={15} aria-hidden="true" />
          <span style={{ fontWeight: 600, fontSize: "0.85rem" }}>Filters</span>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(165px, 1fr))", gap: "0.75rem" }}>
          <div className="field-group">
            <label htmlFor="filter-machine" className="field-label">
              Machine
            </label>
            <select
              id="filter-machine"
              className="select"
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
            >
              <option value="">All machines</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.hostname}
                </option>
              ))}
            </select>
          </div>

          <div className="field-group">
            <label htmlFor="filter-risk" className="field-label">
              Risk Level
            </label>
            <select
              id="filter-risk"
              className="select"
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
            >
              <option value="">All risk levels</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <div className="field-group">
            <label htmlFor="filter-severity" className="field-label">
              Severity
            </label>
            <select
              id="filter-severity"
              className="select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="field-group">
            <label htmlFor="filter-status" className="field-label">
              Status
            </label>
            <select
              id="filter-status"
              className="select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>

          <div className="field-group">
            <label htmlFor="filter-date" className="field-label">
              Detected After
            </label>
            <input
              id="filter-date"
              type="date"
              className="input"
              value={dateFromFilter}
              onChange={(e) => setDateFromFilter(e.target.value)}
            />
          </div>
        </div>
      </section>

      {error && (
        <div className="card" role="alert" style={{ color: "#fca5a5" }}>
          {error}
        </div>
      )}

      <section className="card">
        {loading && incidents.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>Loading incidents...</p>
        ) : incidents.length === 0 ? (
          <p style={{ color: "var(--text-secondary)" }}>
            No incidents match the selected filters.
          </p>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="incidents-table-caption" className="table-wrapper scroller">
            <table className="soc-table">
              <caption id="incidents-table-caption">
                Security incident detections ({incidents.length})
              </caption>
              <thead>
                <tr>
                  <th scope="col">Detected</th>
                  <th scope="col">Host & Process</th>
                  <th scope="col">Risk Level</th>
                  <th scope="col">Layer</th>
                  <th scope="col">MTTA</th>
                  <th scope="col">Status</th>
                  <th scope="col">Details</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    className="clickable-row"
                    onClick={() => setSelected(inc)}
                  >
                    <td data-label="Detected" className="mono" style={{ fontSize: "0.8rem" }}>
                      {new Date(inc.detected_at).toLocaleString()}
                    </td>
                    <td data-label="Host & Process">
                      <div className="mono" style={{ fontWeight: 600 }}>
                        {inc.hostname}
                      </div>
                      <div className="mono" style={{ fontSize: "0.75rem", color: "#fde68a" }}>
                        {inc.process_name && inc.process_pid
                          ? `${inc.process_name} (PID ${inc.process_pid})`
                          : inc.process_name || "Process unattributed"}
                      </div>
                      <div style={{ fontSize: "0.74rem", color: "var(--text-secondary)" }}>
                        {inc.features.renames_per_sec ?? 0} renames/s • entropy {inc.features.avg_entropy ?? 0}
                      </div>
                    </td>
                    <td data-label="Risk Level">
                      <RiskLevelBadge level={inc.risk_level} />
                    </td>
                    <td data-label="Layer">
                      <span className="badge badge-low">{inc.detection_layer}</span>
                    </td>
                    <td data-label="MTTA" className="mono">
                      {inc.mtta_seconds.toFixed(2)}s
                    </td>
                    <td data-label="Status">
                      <IncidentStatusBadge status={inc.status} />
                    </td>
                    <td data-label="Details">
                      <button
                        type="button"
                        className="btn"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelected(inc);
                        }}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <IncidentDrawer
        incident={selected}
        canWrite={canWrite}
        onClose={() => setSelected(null)}
        onUpdateStatus={handleUpdateStatus}
        onRefresh={loadIncidents}
      />
    </div>
  );
}
