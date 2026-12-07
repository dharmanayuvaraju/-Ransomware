import { useEffect, useState } from "react";
import { Archive, CheckCircle2, Lock, OctagonX, ShieldCheck, SquareTerminal } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { AgentCommand, Incident, IncidentStatusType } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import { Modal } from "./Modal";
import { IncidentStatusBadge, RiskLevelBadge, SeverityBadge } from "./StatusBadge";

interface IncidentDrawerProps {
  incident: Incident | null;
  canWrite: boolean;
  onClose: () => void;
  onUpdateStatus: (incidentId: string, status: IncidentStatusType) => Promise<void>;
  onRefresh?: () => Promise<void>;
}

export function IncidentDrawer({
  incident,
  canWrite,
  onClose,
  onUpdateStatus,
  onRefresh,
}: IncidentDrawerProps) {
  const { token, activeOrg } = useAuth();
  const { events, notify } = useLiveEvents();
  const [updating, setUpdating] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [commands, setCommands] = useState<AgentCommand[]>([]);

  useEffect(() => {
    if (!incident || !token || !activeOrg) {
      setCommands([]);
      return;
    }
    api
      .listIncidentCommands(token, activeOrg.id, incident.id)
      .then(setCommands)
      .catch(() => {});
  }, [incident, token, activeOrg, events]);

  const handleStatus = async (next: IncidentStatusType) => {
    if (!incident) return;
    setUpdating(true);
    try {
      await onUpdateStatus(incident.id, next);
    } finally {
      setUpdating(false);
    }
  };

  const handleStopProcess = async () => {
    if (!incident || !token || !activeOrg || !incident.process_pid) return;
    setStopping(true);
    try {
      const cmd = await api.stopIncidentProcess(token, activeOrg.id, incident.id, incident.process_pid);
      setCommands((prev) => [cmd, ...prev]);
      notify(
        "Stop Process Queued",
        `Terminating ${incident.process_name || "process"} (PID ${incident.process_pid})`
      );
      if (onRefresh) await onRefresh();
    } catch (err) {
      notify("Stop Failed", err instanceof ApiError ? err.message : "Could not stop process", true);
    } finally {
      setStopping(false);
    }
  };

  const handleBackupNow = async () => {
    if (!incident || !token || !activeOrg) return;
    setBackingUp(true);
    try {
      const cmd = await api.backupIncidentFolder(token, activeOrg.id, incident.id);
      setCommands((prev) => [cmd, ...prev]);
      notify("Backup Queued", `Backing up untouched files on ${incident.hostname}`);
      if (onRefresh) await onRefresh();
    } catch (err) {
      notify("Backup Failed", err instanceof ApiError ? err.message : "Could not queue backup", true);
    } finally {
      setBackingUp(false);
    }
  };

  const latestStopCmd = commands.find((c) => c.command_type === "stop_process");

  return (
    <Modal
      open={Boolean(incident)}
      onClose={onClose}
      title={incident ? `Incident Forensics — ${incident.hostname}` : "Incident Forensics"}
      drawer
    >
      {incident && (
        <>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", alignItems: "center" }}>
            <RiskLevelBadge level={incident.risk_level} />
            <SeverityBadge severity={incident.severity} />
            <IncidentStatusBadge status={incident.status} />
            <span className="badge badge-low">Layer: {incident.detection_layer}</span>
            <span className="badge badge-offline">Score {incident.risk_score}/100</span>
          </div>

          <p style={{ fontWeight: 600, fontSize: "0.95rem" }}>{incident.title}</p>

          {/* Responsible Process Attribution Card */}
          <div
            className="card"
            style={{
              padding: "0.8rem",
              background: "var(--bg-canvas)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "0.65rem",
            }}
          >
            <div>
              <div className="field-label" style={{ display: "flex", alignItems: "center", gap: "0.35rem" }}>
                <SquareTerminal size={14} aria-hidden="true" />
                Responsible Process (psutil)
              </div>
              <div className="mono" style={{ fontWeight: 700, fontSize: "0.9rem", color: "#fde68a", marginBlockStart: "0.2rem" }}>
                {incident.process_name && incident.process_pid
                  ? `${incident.process_name} (PID ${incident.process_pid})`
                  : incident.process_name || "Unattributed"}
              </div>
              {incident.response_actions.process_stopped && (
                <div style={{ fontSize: "0.78rem", color: "#34d399", marginBlockStart: "0.2rem" }}>
                  ✓ {incident.response_actions.stop_result || `PID ${incident.response_actions.stopped_pid} terminated`}
                </div>
              )}
              {!incident.response_actions.process_stopped && latestStopCmd && (
                <div style={{ fontSize: "0.78rem", color: "#fbbf24", marginBlockStart: "0.2rem" }}>
                  Command {latestStopCmd.status}: {latestStopCmd.result_message}
                </div>
              )}
            </div>

            {canWrite && (
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn"
                  disabled={backingUp}
                  onClick={() => void handleBackupNow()}
                >
                  <Archive size={15} aria-hidden="true" />
                  {backingUp ? "Backing up..." : "Backup Now"}
                </button>
                {incident.process_pid && !incident.response_actions.process_stopped && (
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={stopping}
                    onClick={() => void handleStopProcess()}
                  >
                    <OctagonX size={15} aria-hidden="true" />
                    {stopping ? "Stopping..." : `Stop Process (PID ${incident.process_pid})`}
                  </button>
                )}
              </div>
            )}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
              gap: "0.65rem",
              background: "var(--bg-canvas)",
              padding: "0.85rem",
              borderRadius: "8px",
              border: "1px solid var(--border-subtle)",
            }}
          >
            <div>
              <div className="field-label">Detected At</div>
              <div className="mono" style={{ fontSize: "0.8rem" }}>
                {new Date(incident.detected_at).toLocaleString()}
              </div>
            </div>
            <div>
              <div className="field-label">Mean Time to Alert (MTTA)</div>
              <div className="mono" style={{ fontSize: "0.8rem", color: "var(--accent-primary)" }}>
                {incident.mtta_seconds.toFixed(2)}s
              </div>
            </div>
            <div>
              <div className="field-label">ML Probability</div>
              <div className="mono" style={{ fontSize: "0.8rem" }}>
                {(incident.ml_probability * 100).toFixed(1)}% ({incident.model_version})
              </div>
            </div>
            <div>
              <div className="field-label">Host</div>
              <div className="mono" style={{ fontSize: "0.8rem" }}>
                {incident.hostname}
              </div>
            </div>
          </div>

          <div>
            <h2 style={{ fontSize: "0.85rem", color: "var(--text-secondary)", marginBlockEnd: "0.45rem" }}>
              5-Second Window Telemetry Features
            </h2>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
                gap: "0.5rem",
              }}
            >
              <div className="card" style={{ padding: "0.6rem" }}>
                <div className="field-label">Events / sec</div>
                <div className="mono" style={{ fontWeight: 700 }}>
                  {incident.features.events_per_sec ?? 0}
                </div>
              </div>
              <div className="card" style={{ padding: "0.6rem" }}>
                <div className="field-label">Renames / sec</div>
                <div className="mono" style={{ fontWeight: 700, color: "#f87171" }}>
                  {incident.features.renames_per_sec ?? 0}
                </div>
              </div>
              <div className="card" style={{ padding: "0.6rem" }}>
                <div className="field-label">Avg Entropy</div>
                <div className="mono" style={{ fontWeight: 700, color: "#fbbf24" }}>
                  {incident.features.avg_entropy ?? 0}
                </div>
              </div>
              <div className="card" style={{ padding: "0.6rem" }}>
                <div className="field-label">New Files / sec</div>
                <div className="mono" style={{ fontWeight: 700 }}>
                  {incident.features.new_file_rate ?? 0}
                </div>
              </div>
              <div className="card" style={{ padding: "0.6rem" }}>
                <div className="field-label">Ext Changes / sec</div>
                <div className="mono" style={{ fontWeight: 700 }}>
                  {incident.features.extension_change_rate ?? 0}
                </div>
              </div>
              <div className="card" style={{ padding: "0.6rem" }}>
                <div className="field-label">Ransom Notes</div>
                <div
                  className="mono"
                  style={{
                    fontWeight: 700,
                    color: (incident.features.ransom_note_count ?? 0) > 0 ? "#f87171" : "inherit",
                  }}
                >
                  {incident.features.ransom_note_count ?? 0}
                </div>
              </div>
            </div>
          </div>

          {incident.rule_reasons.length > 0 && (
            <div>
              <h2 style={{ fontSize: "0.85rem", color: "var(--text-secondary)", marginBlockEnd: "0.4rem" }}>
                Triggered Detection Rules
              </h2>
              <ul style={{ margin: 0, paddingInlineStart: "1.2rem", color: "#fca5a5" }}>
                {incident.rule_reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
          )}

          <div>
            <h2 style={{ fontSize: "0.85rem", color: "var(--text-secondary)", marginBlockEnd: "0.4rem" }}>
              Automated & Operator Actions Taken
            </h2>
            <div className="card" style={{ padding: "0.75rem", background: "var(--bg-canvas)" }}>
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBlockEnd: "0.45rem" }}>
                <span className="badge badge-online">
                  <Lock size={12} aria-hidden="true" />
                  Folder Locked: {incident.response_actions.folder_locked ? "Yes" : "No"}
                </span>
                <span className="badge badge-low">
                  <ShieldCheck size={12} aria-hidden="true" />
                  Clean Files Backed Up: {incident.response_actions.files_backed_up ?? 0}
                </span>
                {incident.response_actions.process_stopped && (
                  <span className="badge badge-online">
                    <OctagonX size={12} aria-hidden="true" />
                    Process Stopped
                  </span>
                )}
              </div>
              {incident.response_actions.actions_taken?.map((act, i) => (
                <div key={i} className="mono" style={{ fontSize: "0.77rem", color: "var(--text-secondary)" }}>
                  • {act}
                </div>
              ))}
            </div>
          </div>

          <div>
            <h2 style={{ fontSize: "0.85rem", color: "var(--text-secondary)", marginBlockEnd: "0.4rem" }}>
              Affected Files ({incident.affected_files.length})
            </h2>
            <div className="code-block" style={{ maxBlockSize: "140px", overflowY: "auto" }}>
              {incident.affected_files.length > 0
                ? incident.affected_files.join("\n")
                : "No file paths recorded"}
            </div>
          </div>

          {canWrite && (
            <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap", paddingBlockStart: "0.5rem" }}>
              {incident.status === "open" && (
                <button
                  type="button"
                  className="btn"
                  disabled={updating}
                  onClick={() => void handleStatus("acknowledged")}
                >
                  Acknowledge Incident
                </button>
              )}
              {incident.status !== "resolved" && (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={updating}
                  onClick={() => void handleStatus("resolved")}
                >
                  <CheckCircle2 size={15} aria-hidden="true" />
                  Mark Resolved & Clear Host Alert
                </button>
              )}
            </div>
          )}
        </>
      )}
    </Modal>
  );
}
