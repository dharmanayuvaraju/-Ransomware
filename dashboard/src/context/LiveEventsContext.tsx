import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { Archive, OctagonAlert, ShieldCheck, SquareTerminal, X } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { LiveEvent, LiveTelemetryPoint, RiskLevelType } from "../api/types";
import { useAuth } from "./AuthContext";

interface ToastMessage {
  id: string;
  title: string;
  detail: string;
  critical?: boolean;
}

interface AlertPopupState {
  incidentId: string;
  hostname: string;
  riskLevel: RiskLevelType;
  riskScore: number;
  processName: string | null;
  processPid: number | null;
  layer: string;
  reasons: string[];
  stopping: boolean;
  backingUp: boolean;
  actionConfirmation: string | null;
}

interface LiveEventsContextValue {
  connected: boolean;
  events: LiveEvent[];
  telemetrySeries: LiveTelemetryPoint[];
  toasts: ToastMessage[];
  liveAnnouncement: string;
  assertiveAnnouncement: string;
  notify: (title: string, detail: string, critical?: boolean) => void;
  dismissToast: (id: string) => void;
}

const LiveEventsContext = createContext<LiveEventsContextValue | null>(null);

export function LiveEventsProvider({ children }: { children: React.ReactNode }) {
  const { token, activeOrg, canWrite } = useAuth();
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [telemetrySeries, setTelemetrySeries] = useState<LiveTelemetryPoint[]>([]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [alertPopup, setAlertPopup] = useState<AlertPopupState | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const [assertiveAnnouncement, setAssertiveAnnouncement] = useState("");
  const wsRef = useRef<WebSocket | null>(null);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback(
    (title: string, detail: string, critical = false) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [{ id, title, detail, critical }, ...prev].slice(0, 4));
      if (critical) {
        setAssertiveAnnouncement(`${title}: ${detail}`);
      } else {
        setLiveAnnouncement(`${title}: ${detail}`);
      }
      window.setTimeout(() => dismissToast(id), critical ? 9000 : 5000);
    },
    [dismissToast]
  );

  useEffect(() => {
    if (!token || !activeOrg) {
      setConnected(false);
      return;
    }

    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const wsUrl = `${proto}://${window.location.host}/api/v1/ws?token=${encodeURIComponent(
      token
    )}&org_id=${encodeURIComponent(activeOrg.id)}`;

    let pingTimer: number | undefined;
    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
      pingTimer = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send("ping");
        }
      }, 25000);
    };

    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data) as { type: string; data?: Record<string, unknown> };
        if (parsed.type === "pong") return;

        const d = parsed.data || {};
        const evt: LiveEvent = {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          type: parsed.type,
          timestamp: new Date().toISOString(),
          data: d,
        };
        setEvents((prev) => [evt, ...prev].slice(0, 50));

        if (parsed.type === "telemetry.sample") {
          setTelemetrySeries((prev) =>
            [
              ...prev,
              {
                time: new Date().toLocaleTimeString(),
                events_per_sec: Number(d.events_per_sec || 0),
                renames_per_sec: Number(d.renames_per_sec || 0),
                avg_entropy: Number(d.avg_entropy || 0),
                risk_level: (String(d.risk_level || "Low") as RiskLevelType),
              },
            ].slice(-24)
          );
        } else if (parsed.type === "incident.created") {
          const host = String(d.hostname || "endpoint");
          const riskLevel = (String(d.risk_level || "High") as RiskLevelType);
          const procName = d.process_name ? String(d.process_name) : null;
          const procPid = typeof d.process_pid === "number" ? d.process_pid : null;
          const procLabel = procName && procPid ? `${procName} (PID ${procPid})` : procName || "unknown";

          setAlertPopup({
            incidentId: String(d.incident_id || ""),
            hostname: host,
            riskLevel,
            riskScore: Number(d.risk_score || 90),
            processName: procName,
            processPid: procPid,
            layer: String(d.detection_layer || "rule"),
            reasons: Array.isArray(d.rule_reasons) ? d.rule_reasons.map(String) : [],
            stopping: false,
            backingUp: false,
            actionConfirmation: null,
          });
          notify(`Ransomware Alert (${riskLevel} Risk)`, `${host} • Process: ${procLabel}`, true);
        } else if (parsed.type === "process.stopped") {
          const msgText = String(d.result_message || "Process terminated");
          setAlertPopup((prev) =>
            prev && prev.incidentId === String(d.incident_id || "")
              ? { ...prev, stopping: false, actionConfirmation: msgText }
              : prev
          );
          notify("Process Terminated", msgText, false);
        } else if (parsed.type === "backup.completed") {
          const msgText = String(d.result_message || "Clean files backed up");
          setAlertPopup((prev) =>
            prev && prev.incidentId === String(d.incident_id || "")
              ? { ...prev, backingUp: false, actionConfirmation: msgText }
              : prev
          );
          notify("Backup Completed", msgText, false);
        } else if (parsed.type === "sandbox.restored") {
          notify("Sandbox Restored", String(d.result_message || "Sandbox restored cleanly"), false);
        } else if (parsed.type === "agent.enrolled") {
          notify("Endpoint Enrolled", `${String(d.hostname || "endpoint")} joined the fleet`, false);
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onclose = () => {
      setConnected(false);
      if (pingTimer) window.clearInterval(pingTimer);
    };

    return () => {
      if (pingTimer) window.clearInterval(pingTimer);
      ws.close();
    };
  }, [token, activeOrg, notify]);

  const handlePopupStopProcess = async () => {
    if (!alertPopup || !token || !activeOrg || !alertPopup.processPid) return;
    setAlertPopup((prev) => (prev ? { ...prev, stopping: true } : prev));
    try {
      await api.stopIncidentProcess(token, activeOrg.id, alertPopup.incidentId, alertPopup.processPid);
      setAlertPopup((prev) =>
        prev
          ? {
              ...prev,
              stopping: false,
              actionConfirmation:
                prev.actionConfirmation ||
                `Stop command dispatched for PID ${prev.processPid} — awaiting confirmation...`,
            }
          : prev
      );
    } catch (err) {
      setAlertPopup((prev) =>
        prev
          ? {
              ...prev,
              stopping: false,
              actionConfirmation: err instanceof ApiError ? err.message : "Failed to issue stop command",
            }
          : prev
      );
    }
  };

  const handlePopupBackupNow = async () => {
    if (!alertPopup || !token || !activeOrg) return;
    setAlertPopup((prev) => (prev ? { ...prev, backingUp: true } : prev));
    try {
      await api.backupIncidentFolder(token, activeOrg.id, alertPopup.incidentId);
      setAlertPopup((prev) =>
        prev
          ? {
              ...prev,
              backingUp: false,
              actionConfirmation: "Backup command queued on endpoint...",
            }
          : prev
      );
    } catch (err) {
      setAlertPopup((prev) =>
        prev
          ? {
              ...prev,
              backingUp: false,
              actionConfirmation: err instanceof ApiError ? err.message : "Backup command failed",
            }
          : prev
      );
    }
  };

  return (
    <LiveEventsContext.Provider
      value={{
        connected,
        events,
        telemetrySeries,
        toasts,
        liveAnnouncement,
        assertiveAnnouncement,
        notify,
        dismissToast,
      }}
    >
      {children}
      <div className="visually-hidden" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>
      <div className="visually-hidden" aria-live="assertive" aria-atomic="true">
        {assertiveAnnouncement}
      </div>

      {alertPopup && (
        <aside
          role="alertdialog"
          aria-labelledby="sentinel-alert-popup-title"
          style={{
            position: "fixed",
            insetBlockStart: "1rem",
            insetInlineEnd: "1rem",
            zIndex: 1100,
            maxInlineSize: "440px",
            inlineSize: "calc(100vw - 2rem)",
            background: "#1b0b12",
            border: "2px solid #ef4444",
            borderRadius: "12px",
            padding: "1rem",
            boxShadow: "0 20px 50px rgba(0,0,0,0.75)",
            display: "flex",
            flexDirection: "column",
            gap: "0.65rem",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "0.5rem" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <OctagonAlert size={20} color="#f87171" aria-hidden="true" />
              <strong id="sentinel-alert-popup-title" style={{ color: "#fecaca", fontSize: "0.95rem" }}>
                Early-Warning Alert — {alertPopup.hostname}
              </strong>
            </div>
            <button
              type="button"
              className="btn"
              style={{ minBlockSize: "26px", padding: "0.15rem 0.45rem" }}
              onClick={() => setAlertPopup(null)}
              aria-label="Dismiss alert popup"
            >
              <X size={14} aria-hidden="true" />
            </button>
          </div>

          <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
            <span
              className={`badge ${
                alertPopup.riskLevel === "High"
                  ? "badge-critical"
                  : alertPopup.riskLevel === "Medium"
                  ? "badge-medium"
                  : "badge-online"
              }`}
            >
              {alertPopup.riskLevel} Risk ({alertPopup.riskScore}/100)
            </span>
            <span className="badge badge-low">Layer: {alertPopup.layer}</span>
          </div>

          <div
            className="mono"
            style={{
              fontSize: "0.8rem",
              background: "rgba(0,0,0,0.35)",
              padding: "0.5rem 0.65rem",
              borderRadius: "6px",
              color: "#fde68a",
              display: "flex",
              alignItems: "center",
              gap: "0.45rem",
            }}
          >
            <SquareTerminal size={15} aria-hidden="true" />
            <span>
              Process:{" "}
              {alertPopup.processName && alertPopup.processPid
                ? `${alertPopup.processName} (PID ${alertPopup.processPid})`
                : alertPopup.processName || "Unattributed process"}
            </span>
          </div>

          {alertPopup.reasons.length > 0 && (
            <div style={{ fontSize: "0.8rem", color: "#fecaca" }}>{alertPopup.reasons[0]}</div>
          )}

          {alertPopup.actionConfirmation && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.45rem",
                fontSize: "0.8rem",
                color: "#6ee7b7",
                background: "rgba(16,185,129,0.12)",
                padding: "0.45rem 0.65rem",
                borderRadius: "6px",
              }}
            >
              <ShieldCheck size={15} aria-hidden="true" />
              <span>{alertPopup.actionConfirmation}</span>
            </div>
          )}

          {canWrite && (
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem", flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn"
                disabled={alertPopup.backingUp}
                onClick={() => void handlePopupBackupNow()}
              >
                <Archive size={14} aria-hidden="true" />
                {alertPopup.backingUp ? "Backing up..." : "Backup Now"}
              </button>
              {alertPopup.processPid && (
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={alertPopup.stopping}
                  onClick={() => void handlePopupStopProcess()}
                >
                  {alertPopup.stopping
                    ? "Stopping..."
                    : `Stop Process (PID ${alertPopup.processPid})`}
                </button>
              )}
            </div>
          )}
        </aside>
      )}

      {toasts.length > 0 && (
        <div className="toast-stack" aria-label="Live notifications">
          {toasts.map((t) => (
            <div key={t.id} className={`toast-item ${t.critical ? "critical" : ""}`}>
              <div style={{ flex: 1 }}>
                <div style={{ fontWeight: 600, fontSize: "0.86rem" }}>{t.title}</div>
                <div style={{ color: "var(--text-secondary)", fontSize: "0.8rem" }}>{t.detail}</div>
              </div>
              <button
                type="button"
                className="btn"
                style={{ minBlockSize: "26px", padding: "0.2rem 0.5rem", fontSize: "0.75rem" }}
                onClick={() => dismissToast(t.id)}
                aria-label={`Dismiss notification ${t.title}`}
              >
                Close
              </button>
            </div>
          ))}
        </div>
      )}
    </LiveEventsContext.Provider>
  );
}

export function useLiveEvents(): LiveEventsContextValue {
  const ctx = useContext(LiveEventsContext);
  if (!ctx) throw new Error("useLiveEvents must be used inside LiveEventsProvider");
  return ctx;
}
