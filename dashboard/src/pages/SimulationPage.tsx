import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Copy, FlaskConical, ShieldAlert, Terminal } from "lucide-react";
import { api } from "../api/client";
import type { Agent, Incident } from "../api/types";
import { AgentStatusBadge, SeverityBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

export function SimulationPage({ onOpenIncidents }: { onOpenIncidents: () => void }) {
  const { token, activeOrg } = useAuth();
  const { events, notify } = useLiveEvents();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [latestIncident, setLatestIncident] = useState<Incident | null>(null);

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
    if (events[0].type === "incident.created" || events[0].type === "agent.heartbeat") {
      void refresh();
    }
  }, [events, refresh]);

  const copyCmd = (cmd: string) => {
    void navigator.clipboard.writeText(cmd);
    notify("Command Copied", "Paste into your terminal to run inside the isolated sandbox");
  };

  const onlineAgent = agents.find((a) => a.status === "online" || a.status === "alert");
  const recentTelemetry = events.filter((e) => e.type === "telemetry.sample").slice(0, 4);

  const steps = [
    {
      title: "1. Confirm Protected Endpoint is Online",
      done: Boolean(onlineAgent),
      desc: "Start the stack with Docker Compose (or local agent CLI) so an enrolled host is streaming heartbeats.",
      cmd: "docker compose up --build",
    },
    {
      title: "2. Populate Sandbox & Simulate Benign Office Activity",
      done: recentTelemetry.length > 0,
      desc: "Creates sample documents inside the guarded /sandbox folder and performs slow edits so you can see low-entropy baseline telemetry without false positives.",
      cmd: "docker compose exec agent python -m sentinel_agent.cli simulate --mode normal --cycles 5",
    },
    {
      title: "3. Launch Reversible Safe Ransomware Attack",
      done: Boolean(latestIncident),
      desc: "Rewrites sandbox files with reversible XOR keystream (entropy ~7.9), renames to .locked/.encrypted, and drops fake ransom notes (HOW_TO_DECRYPT.txt & RECOVER_FILES.txt). Use --hold-seconds 25 to test One-Click Process Stop live from the alert popup.",
      cmd: "docker compose exec agent python -m sentinel_agent.cli simulate --mode attack --hold-seconds 25",
    },
    {
      title: "4. Restore Sandbox Cleanly",
      done: false,
      desc: "Unlocks read-only permissions, reverses XOR encoding byte-for-byte, and strips .locked extensions.",
      cmd: "docker compose exec agent python -m sentinel_agent.cli restore",
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div>
        <h1 style={{ fontSize: "1.35rem", fontWeight: 700, display: "flex", alignItems: "center", gap: "0.55rem" }}>
          <FlaskConical size={22} color="var(--accent-primary)" aria-hidden="true" />
          Guided Safe Attack Simulation
        </h1>
        <p style={{ color: "var(--text-secondary)", fontSize: "0.86rem" }}>
          End-to-end 2-minute live product demo. The simulator uses a hard-coded sandbox path guard and reversible XOR encoding — zero real malware.
        </p>
      </div>

      <section className="card" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "1rem" }}>
        <div>
          <div className="field-label">Live Endpoint Status</div>
          {onlineAgent ? (
            <div style={{ display: "flex", alignItems: "center", gap: "0.65rem", marginBlockStart: "0.3rem" }}>
              <span className="mono" style={{ fontWeight: 700 }}>{onlineAgent.hostname}</span>
              <AgentStatusBadge status={onlineAgent.status} />
            </div>
          ) : (
            <p style={{ color: "var(--text-secondary)", marginBlockStart: "0.3rem" }}>
              No active agent heartbeat detected yet. Start the agent container or local CLI.
            </p>
          )}
        </div>

        {latestIncident && (
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
            <SeverityBadge severity={latestIncident.severity} />
            <span className="mono" style={{ fontSize: "0.84rem", color: "#fca5a5" }}>
              Alert landed in {latestIncident.mtta_seconds.toFixed(2)}s ({latestIncident.detection_layer})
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
