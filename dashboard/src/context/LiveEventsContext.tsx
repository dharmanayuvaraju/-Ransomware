import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { Archive, OctagonAlert, SquareTerminal, X } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { LiveEvent, LiveTelemetryPoint, RiskLevelType } from "../api/types";
import { Button, Dialog, IconButton, KeyValue, SeverityBadge } from "../ui";
import { formatProcessLabel, formatShortClock, severityFromScore } from "../utils/format";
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
      window.setTimeout(() => dismissToast(id), critical ? 8000 : 4500);
    },
    [dismissToast]
  );

  // Hydrate up to 60 recent telemetry samples on load / org switch
  useEffect(() => {
    if (!token || !activeOrg) {
      setTelemetrySeries([]);
      return;
    }
    let cancelled = false;
    api
      .listTelemetry(token, activeOrg.id, { window: "1m", limit: 60 })
      .then((rows) => {
        if (cancelled) return;
        setTelemetrySeries(
          rows.map((r) => ({
            time: formatShortClock(r.recorded_at),
            recorded_at: r.recorded_at,
            events_per_sec: r.events_per_sec,
            renames_per_sec: r.renames_per_sec,
            avg_entropy: r.avg_entropy,
            risk_score: r.risk_score,
            risk_level: r.risk_level,
            hostname: r.hostname,
          }))
        );
      })
      .catch(() => {
        if (!cancelled) setTelemetrySeries([]);
      });
    return () => {
      cancelled = true;
    };
  }, [token, activeOrg]);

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
          const recordedIso = String(d.recorded_at || new Date().toISOString());
          setTelemetrySeries((prev) =>
            [
              ...prev,
              {
                time: formatShortClock(recordedIso),
                recorded_at: recordedIso,
                events_per_sec: Number(d.events_per_sec || 0),
                renames_per_sec: Number(d.renames_per_sec || 0),
                avg_entropy: Number(d.avg_entropy || 0),
                risk_score: Number(d.risk_score || 0),
                risk_level: String(d.risk_level || "Low") as RiskLevelType,
                hostname: d.hostname ? String(d.hostname) : undefined,
              },
            ].slice(-60)
          );
        } else if (parsed.type === "incident.created") {
          const host = String(d.hostname || "endpoint");
          const score = Number(d.risk_score || 90);
          const sev = severityFromScore(score, String(d.severity || "high"));
          const procName = d.process_name ? String(d.process_name) : null;
          const procPid = typeof d.process_pid === "number" ? d.process_pid : null;

          setAlertPopup({
            incidentId: String(d.incident_id || ""),
            hostname: host,
            riskScore: score,
            processName: procName,
            processPid: procPid,
            layer: String(d.detection_layer || "rule"),
            reasons: Array.isArray(d.rule_reasons) ? d.rule_reasons.map(String) : [],
            stopping: false,
            backingUp: false,
            actionConfirmation: null,
          });
          notify(
            `${sev.label} alert on ${host}`,
            formatProcessLabel(procName, procPid),
            score >= 70
          );
        } else if (parsed.type === "process.stopped") {
          const msgText = String(d.result_message || "Process terminated");
          setAlertPopup((prev) =>
            prev && prev.incidentId === String(d.incident_id || "")
              ? { ...prev, stopping: false, actionConfirmation: msgText }
              : prev
          );
          notify("Process terminated", msgText, false);
        } else if (parsed.type === "backup.completed") {
          const msgText = String(d.result_message || "Clean files backed up");
          setAlertPopup((prev) =>
            prev && prev.incidentId === String(d.incident_id || "")
              ? { ...prev, backingUp: false, actionConfirmation: msgText }
              : prev
          );
          notify("Backup completed", msgText, false);
        } else if (parsed.type === "sandbox.restored") {
          notify("Sandbox restored", String(d.result_message || "Sandbox restored"), false);
        } else if (parsed.type === "agent.enrolled") {
          notify("Machine enrolled", `${String(d.hostname || "endpoint")} joined fleet`, false);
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
              actionConfirmation: `Stop command queued for PID ${prev.processPid}`,
            }
          : prev
      );
    } catch (err) {
      setAlertPopup((prev) =>
        prev
          ? {
              ...prev,
              stopping: false,
              actionConfirmation: err instanceof ApiError ? err.message : "Failed to queue stop",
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
              actionConfirmation: "Clean backup queued on machine",
            }
          : prev
      );
    } catch (err) {
      setAlertPopup((prev) =>
        prev
          ? {
              ...prev,
              backingUp: false,
              actionConfirmation: err instanceof ApiError ? err.message : "Backup failed",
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
        notify,
        dismissToast,
      }}
    >
      {children}

      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>
      <div className="sr-only" aria-live="assertive" aria-atomic="true">
        {assertiveAnnouncement}
      </div>

      {/* Live Incident Modal */}
      <Dialog
        open={Boolean(alertPopup)}
        onOpenChange={(open) => {
          if (!open) setAlertPopup(null);
        }}
        title={alertPopup ? `Detection on ${alertPopup.hostname}` : "Detection alert"}
        description="Immediate endpoint alert from Sentinel behavioural engine."
      >
        {alertPopup && (
          <div className="snl-stack-md">
            <div className="snl-row-between">
              <SeverityBadge score={alertPopup.riskScore} showScore />
              <span className="mono snl-text-xs snl-muted">
                layer: {alertPopup.layer}
              </span>
            </div>

            <KeyValue
              items={[
                { label: "Host", value: alertPopup.hostname },
                {
                  label: "Process",
                  value: formatProcessLabel(alertPopup.processName, alertPopup.processPid),
                },
              ]}
            />

            {alertPopup.reasons.length > 0 && (
              <div className="snl-card snl-card-raised snl-stack-xs">
                <div className="snl-row snl-text-xs snl-muted">
                  <OctagonAlert size={14} strokeWidth={1.5} />
                  <span>Detection signals</span>
                </div>
                {alertPopup.reasons.map((reason, idx) => (
                  <div key={idx} className="snl-text-xs">
                    {reason}
                  </div>
                ))}
              </div>
            )}

            {alertPopup.actionConfirmation && (
              <div className="snl-badge snl-badge-accent">{alertPopup.actionConfirmation}</div>
            )}

            <div className="snl-row-between">
              <Button variant="ghost" onClick={() => setAlertPopup(null)}>
                Dismiss
              </Button>
              {canWrite && (
                <div className="snl-row">
                  <Button
                    loading={alertPopup.backingUp}
                    onClick={() => void handlePopupBackupNow()}
                  >
                    <Archive size={14} strokeWidth={1.5} />
                    Backup clean files
                  </Button>
                  {alertPopup.processPid && (
                    <Button
                      variant="danger"
                      loading={alertPopup.stopping}
                      onClick={() => void handlePopupStopProcess()}
                    >
                      <SquareTerminal size={14} strokeWidth={1.5} />
                      Stop process
                    </Button>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </Dialog>

      {/* Sonner-style Toast Stack */}
      {toasts.length > 0 && (
        <div className="snl-toast-stack" aria-live="polite" aria-label="Notifications">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`snl-toast ${t.critical ? "is-critical" : ""}`.trim()}
            >
              <div className="snl-stack-xs">
                <div className="snl-toast-title">{t.title}</div>
                <div className="snl-toast-detail">{t.detail}</div>
              </div>
              <IconButton
                size="sm"
                aria-label="Dismiss notification"
                onClick={() => dismissToast(t.id)}
              >
                <X size={14} strokeWidth={1.5} />
              </IconButton>
            </div>
          ))}
        </div>
      )}
    </LiveEventsContext.Provider>
  );
}

export function useLiveEvents(): LiveEventsContextValue {
  const ctx = useContext(LiveEventsContext);
  if (!ctx) {
    throw new Error("useLiveEvents must be used inside LiveEventsProvider");
  }
  return ctx;
}
