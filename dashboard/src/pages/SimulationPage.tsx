import { useCallback, useEffect, useState } from "react";
import { Archive, CheckCircle2, Copy, FlaskConical, RotateCcw, ShieldAlert, Terminal } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Agent, Incident } from "../api/types";
import { AgentStatusBadge, RiskLevelBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

export function SimulationPage({ onOpenIncidents }: { onOpenIncidents: () => void }) {
  const { token, activeOrg, canWrite } = useAuth();
  const { events, notify } = useLiveEvents();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [latestIncident, setLatestIncident] = useState<Incident | null>(null);
  const [busyAction, setBusyAction] = useState<"backup" | "restore" | null>(null);

  const refresh = useCallback(async () => {
    if (!token || !activeOrg) return;
    const [ag, incs] = await Promise.all([
      api.listAgents(token, activeOrg.id),
      api.listIncidents(token, activeOrg.id, { status: "open" }),
    ]);
    setAgents(ag);
    setLatestIncident(incs[0] || null);
  }, [token, activeOrg]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (events.length === 0) return;
    const t = events[0].type;
    if (
      t === "incident.created" ||
      t === "agent.heartbeat" ||
      t === "sandbox.restored" ||
      t === "backup.completed"
    ) {
      void refresh();
    }
  }, [events, refresh]);

  const copyCmd = (cmd: string) => {
    void navigator.clipboard.writeText(cmd);
    notify("Command Copied", "Paste into your terminal to run inside the isolated sandbox");
  };

  const activeAgent = agents.find((a) => a.status === "online" || a.status === "alert") || agents[0];
  const recentTelemetry = events.filter((e) => e.type === "telemetry.sample").slice(0, 4);

  const handleBackupNow = async () => {
    if (!token || !activeOrg || !activeAgent) return;
    setBusyAction("backup");
    try {
      await api.backupAgentFolder(token, activeOrg.id, activeAgent.id);
      notify("Backup Queued", `Backing up untouched files on ${activeAgent.hostname}`);
    } catch (err) {
      notify("Backup Failed", err instanceof ApiError ? err.message : "Could not queue backup", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRestoreSandbox = async () => {
    if (!token || !activeOrg || !activeAgent) return;
    setBusyAction("restore");
    try {
      await api.restoreAgentSandbox(token, activeOrg.id, activeAgent.id);
      if (latestIncident) {
        await api.updateIncidentStatus(token, activeOrg.id, latestIncident.id, "resolved");
      }
      notify("Sandbox Restore Queued", "Restoring .locked/.encrypted files byte-for-byte...");
      await refresh();
    } catch (err) {
      notify("Restore Failed", err instanceof ApiError ? err.message : "Could not queue restore", true);
    } finally {
      setBusyAction(null);
    }
  };

  const steps = [
    {
      title: "1. Start Sentinel Stack Locally",
      done: Boolean(activeAgent),
      desc: "Run the one-command local demo launcher (or Docker Compose) so an enrolled agent is watching ./sandbox.",
      cmd: "python run_demo.py",
    },
    {
      title: "2. Run Benign Activity Baseline",
      done: recentTelemetry.length > 0,
      desc: "Performs slow office-like edits inside ./sandbox so you can watch live low-entropy telemetry with zero false positives.",
      cmd: "python -m sentinel_agent.cli simulate --mode normal --path sandbox --cycles 4",
    },
    {
      title: "3. Launch Reversible Safe Ransomware Attack",
      done: Boolean(latestIncident),
      desc: "Rewrites sandbox files with reversible XOR encoding (entropy ~7.9), renames to .locked/.encrypted, and drops HOW_TO_DECRYPT.txt. Fires High risk alert popup + one-click Stop Process within seconds.",
      cmd: "python -m sentinel_agent.cli simulate --mode attack --path sandbox --hold-seconds 25",
    },
    {
      title: "4. Restore Sandbox Byte-for-Byte",
      done: false,
      desc: "Click Restore Sandbox above or run the CLI restore command to unlock permissions, delete fake ransom notes, and recover every original byte.",
      cmd: "python -m sentinel_agent.cli restore --path sandbox",
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700, display: "flex", alignItems: "center", gap: "0.55rem" }}>
            <FlaskConical size={22} color="var(--accent-primary)" aria-hidden="true" />
            Guided Safe Attack Simulation
          </h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.86rem" }}>
            End-to-end 60-second live product demo. Uses a hard-coded sandbox path guard and reversible XOR encoding — zero real malware.
          </p>
        </div>

        {canWrite && activeAgent && (
          <div style={{ display: "flex", gap: "0.55rem", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn"
              disabled={busyAction !== null}
              onClick={() => void handleBackupNow()}
            >
              <Archive size={15} aria-hidden="true" />
              {busyAction === "backup" ? "Backing up..." : "Backup Now"}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyAction !== null}
              onClick={() => void handleRestoreSandbox()}
            >
              <RotateCcw size={15} aria-hidden="true" />
              {busyAction === "restore" ? "Restoring..." : "Restore Sandbox"}
            </button>
          </div>
        )}
      </div>

      <section className="card" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "1rem" }}>
        <div>
          <div className="field-label">Live Endpoint Status</div>
          {activeAgent ? (
            <div style={{ display: "flex", alignItems: "center", gap: "0.65rem", marginBlockStart: "0.3rem", flexWrap: "wrap" }}>
              <span className="mono" style={{ fontWeight: 700 }}>{activeAgent.hostname}</span>
              <AgentStatusBadge status={activeAgent.status} />
              <span className="badge badge-low">Model {activeAgent.model_version}</span>
            </div>
          ) : (
            <p style={{ color: "var(--text-secondary)", marginBlockStart: "0.3rem" }}>
              No active agent heartbeat detected yet. Start run_demo.py or the agent CLI.
            </p>
          )}
        </div>

        {latestIncident && (
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
            <RiskLevelBadge level={latestIncident.risk_level} />
            <span className="mono" style={{ fontSize: "0.84rem", color: "#fca5a5" }}>
              {latestIncident.process_name ? `${latestIncident.process_name} (PID ${latestIncident.process_pid}) • ` : ""}
              MTTA {latestIncident.mtta_seconds.toFixed(2)}s
            </span>
            <button type="button" className="btn btn-danger" onClick={onOpenIncidents}>
              <ShieldAlert size={15} aria-hidden="true" />
              View Incident
            </button>
          </div>
        )}
      </section>

      <div style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
        {steps.map((s) => (
          <section key={s.title} className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", marginBlockEnd: "0.45rem" }}>
              <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                {s.done ? (
                  <CheckCircle2 size={18} color="#34d399" aria-hidden="true" />
                ) : (
                  <Terminal size={18} color="var(--accent-primary)" aria-hidden="true" />
                )}
                {s.title}
              </h2>
              {s.done && <span className="badge badge-online">Observed</span>}
            </div>
            <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem", marginBlockEnd: "0.7rem" }}>
              {s.desc}
            </p>
            <div style={{ display: "flex", gap: "0.55rem", alignItems: "stretch", flexWrap: "wrap" }}>
              <code className="code-block" style={{ flex: 1 }}>
                {s.cmd}
              </code>
              <button type="button" className="btn" onClick={() => copyCmd(s.cmd)}>
                <Copy size={14} aria-hidden="true" />
                Copy
              </button>
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
