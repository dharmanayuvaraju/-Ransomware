import { useCallback, useEffect, useRef, useState } from "react";
import { Archive, Check, RotateCcw, ShieldAlert, Terminal } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Agent, Incident } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CopyButton,
  KeyValue,
  RelativeTime,
  Select,
  SeverityBadge,
  StatusDot,
} from "../ui";
import { formatProcessLabel, formatShortClock } from "../utils/format";

export function SimulationPage({ onOpenIncidents }: { onOpenIncidents: () => void }) {
  const { token, activeOrg, canWrite } = useAuth();
  const { events, notify } = useLiveEvents();

  const [agents, setAgents] = useState<Agent[]>([]);
  const [selectedAgentId, setSelectedAgentId] = useState<string>("");
  const [latestIncident, setLatestIncident] = useState<Incident | null>(null);
  const [busyAction, setBusyAction] = useState<"backup" | "restore" | null>(null);
  const [confirmRestoreOpen, setConfirmRestoreOpen] = useState(false);

  const consoleEndRef = useRef<HTMLDivElement | null>(null);

  const refresh = useCallback(async () => {
    if (!token || !activeOrg) return;
    const [ag, incs] = await Promise.all([
      api.listAgents(token, activeOrg.id),
      api.listIncidents(token, activeOrg.id, { status: "open" }),
    ]);
    setAgents(ag);
    setSelectedAgentId((prev) => {
      if (prev && ag.some((a) => a.id === prev)) return prev;
      const preferred = ag.find((a) => a.status === "online" || a.status === "alert") || ag[0];
      return preferred?.id || "";
    });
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

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [events.length]);

  const activeAgent = agents.find((a) => a.id === selectedAgentId) || agents[0];
  const recentTelemetry = events.filter((e) => e.type === "telemetry.sample");
  const hasRestored = events.some((e) => e.type === "sandbox.restored");

  const handleBackupNow = async () => {
    if (!token || !activeOrg || !activeAgent) return;
    setBusyAction("backup");
    try {
      await api.backupAgentFolder(token, activeOrg.id, activeAgent.id);
      notify("Backup queued", `Backing up untouched files on ${activeAgent.hostname}`);
    } catch (err) {
      notify("Backup failed", err instanceof ApiError ? err.message : "Could not queue backup", true);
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
      notify("Restore queued", `Reversing sandbox changes on ${activeAgent.hostname}`);
      await refresh();
    } catch (err) {
      notify("Restore failed", err instanceof ApiError ? err.message : "Could not queue restore", true);
    } finally {
      setBusyAction(null);
      setConfirmRestoreOpen(false);
    }
  };

  const drillStatus = latestIncident
    ? "Detected"
    : hasRestored
    ? "Restored"
    : recentTelemetry.length > 0
    ? "Monitoring"
    : "Idle";

  const steps = [
    {
      num: "01",
      title: "Start local stack & endpoint watcher",
      done: Boolean(activeAgent),
      active: !activeAgent,
      desc: "Launches FastAPI, seeds tenant data, and starts the sandbox watcher on ./sandbox.",
      cmd: "python run_demo.py",
    },
    {
      num: "02",
      title: "Generate normal office baseline",
      done: recentTelemetry.length > 0,
      active: Boolean(activeAgent) && recentTelemetry.length === 0,
      desc: "Writes low-entropy text edits inside ./sandbox to verify zero false positives.",
      cmd: "python sentinel.py simulate --mode normal --path sandbox --cycles 4",
    },
    {
      num: "03",
      title: "Run reversible XOR ransomware burst",
      done: Boolean(latestIncident),
      active: Boolean(activeAgent) && !latestIncident,
      desc: "Rewrites decoy files (~7.9 entropy), renames to .locked, and drops HOW_TO_DECRYPT.txt.",
      cmd: "python sentinel.py simulate --mode attack --path sandbox --hold-seconds 25",
    },
    {
      num: "04",
      title: "Verify backup & restore byte-for-byte",
      done: hasRestored,
      active: Boolean(latestIncident) && !hasRestored,
      desc: "Unlocks permissions, purges fake ransom notes, and decodes XOR blocks cleanly.",
      cmd: "python sentinel.py restore --path sandbox",
    },
  ];

  const simLogLines = [...events].slice(0, 18).reverse();

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Attack simulation</h1>
          <p className="snl-page-subtitle">
            Deterministic sandbox drill using path-guarded reversible XOR encoding. Zero real malware.
          </p>
        </div>

        {canWrite && activeAgent && (
          <div className="snl-page-actions">
            <Button
              loading={busyAction === "backup"}
              onClick={() => void handleBackupNow()}
            >
              <Archive size={14} strokeWidth={1.5} />
              <span>Backup clean files</span>
            </Button>
            <Button
              variant="primary"
              loading={busyAction === "restore"}
              onClick={() => setConfirmRestoreOpen(true)}
            >
              <RotateCcw size={14} strokeWidth={1.5} />
              <span>Restore sandbox</span>
            </Button>
          </div>
        )}
      </div>

      <div className="snl-sim-grid">
        {/* Left: 4-step Runbook */}
        <Card title="Guided Verification Runbook" meta="Execute from repo root inside sandbox guard">
          <div className="snl-runbook">
            {steps.map((s) => (
              <div key={s.num} className="snl-step-row">
                <div className="snl-step-line" aria-hidden="true" />
                <div
                  className={`snl-step-marker ${
                    s.done ? "is-done" : s.active ? "is-active" : ""
                  }`.trim()}
                >
                  {s.done ? <Check size={12} strokeWidth={2.2} /> : s.num}
                </div>

                <div className="snl-stack-sm">
                  <div className="snl-row-between">
                    <span className="snl-text-sm snl-fw-medium">
                      {s.title}
                    </span>
                    {s.done && <Badge tone="ok">Observed</Badge>}
                  </div>
                  <p className="snl-text-xs snl-muted snl-m-0">
                    {s.desc}
                  </p>
                  <div className="snl-cmd-pill">
                    <code className="mono snl-text-xs">{s.cmd}</code>
                    <CopyButton value={s.cmd} label={`Copy ${s.title} command`} />
                  </div>
                </div>
              </div>
            ))}
          </div>
        </Card>

        {/* Right: Live Endpoint Status + Monospace Telemetry Console */}
        <div className="snl-stack-md">
          <Card
            title="Live Drill Status"
            meta="Target machine and active containment state"
            actions={
              <div className="snl-row">
                <StatusDot
                  tone={
                    drillStatus === "Detected"
                      ? "critical"
                      : drillStatus === "Monitoring" || drillStatus === "Restored"
                      ? "ok"
                      : "muted"
                  }
                  pulse={drillStatus === "Detected" || drillStatus === "Monitoring"}
                />
                <Badge
                  tone={
                    drillStatus === "Detected"
                      ? "critical"
                      : drillStatus === "Restored"
                      ? "ok"
                      : "accent"
                  }
                >
                  {drillStatus}
                </Badge>
              </div>
            }
          >
            <div className="snl-stack-md">
              {agents.length > 0 && (
                <div className="snl-row-between">
                  <span className="snl-text-xs snl-muted">Target endpoint</span>
                  <Select
                    ariaLabel="Target simulation machine"
                    value={activeAgent?.id || ""}
                    onValueChange={setSelectedAgentId}
                    options={agents.map((a) => ({ value: a.id, label: a.hostname }))}
                  />
                </div>
              )}

              {activeAgent && (
                <KeyValue
                  items={[
                    { label: "Host", value: activeAgent.hostname },
                    { label: "Status", value: activeAgent.status },
                    { label: "Model version", value: activeAgent.model_version },
                    { label: "Last heartbeat", value: <RelativeTime value={activeAgent.last_heartbeat_at} /> },
                  ]}
                />
              )}

              {latestIncident && (
                <div className="snl-alert-banner">
                  <div className="snl-stack-xs">
                    <SeverityBadge
                      score={latestIncident.risk_score}
                      fallbackSeverity={latestIncident.severity}
                      showScore
                    />
                    <span className="mono snl-text-xs snl-muted">
                      {formatProcessLabel(latestIncident.process_name, latestIncident.process_pid)} ·
                      MTTA {latestIncident.mtta_seconds.toFixed(2)}s
                    </span>
                  </div>
                  <Button size="sm" variant="danger" onClick={onOpenIncidents}>
                    <ShieldAlert size={14} strokeWidth={1.5} />
                    <span>Inspect incident</span>
                  </Button>
                </div>
              )}
            </div>
          </Card>

          <Card
            title="Live Telemetry Event Stream"
            meta="Auto-scrolling endpoint & containment messages"
            actions={<Terminal size={15} strokeWidth={1.5} className="snl-faint" />}
          >
            <div className="snl-mono-console" role="log" aria-live="polite">
              {simLogLines.length === 0 ? (
                <div className="snl-mono-line">
                  <span className="snl-faint">[--:--:--]</span>
                  <span>Waiting for live WebSocket events from {activeAgent?.hostname || "endpoint"}...</span>
                </div>
              ) : (
                simLogLines.map((ev) => {
                  const isAlert = ev.type === "incident.created";
                  const isOk = ev.type === "sandbox.restored" || ev.type === "process.stopped" || ev.type === "backup.completed";
                  const d = ev.data || {};
                  const summary =
                    ev.type === "telemetry.sample"
                      ? `telemetry ${String(d.hostname || "")} ev=${Number(d.events_per_sec || 0).toFixed(1)}/s ren=${Number(d.renames_per_sec || 0).toFixed(1)}/s ent=${Number(d.avg_entropy || 0).toFixed(2)} score=${String(d.risk_score ?? 0)}`
                      : ev.type === "incident.created"
                      ? `ALERT ${String(d.hostname || "")} score=${String(d.risk_score ?? 0)} proc=${String(d.process_name || "unknown")}`
                      : `${ev.type} ${String(d.result_message || d.hostname || "")}`;
                  return (
                    <div
                      key={ev.id}
                      className={`snl-mono-line ${isAlert ? "is-alert" : isOk ? "is-ok" : ""}`.trim()}
                    >
                      <span className="snl-faint">[{formatShortClock(ev.timestamp)}]</span>
                      <span>{summary}</span>
                    </div>
                  );
                })
              )}
              <div ref={consoleEndRef} />
            </div>
          </Card>

          <Card title="Safety Guardrails">
            <KeyValue
              items={[
                { label: "Sandbox boundary", value: "Strict is_relative_to(./sandbox) + marker" },
                { label: "Encryption transform", value: "SHA-256 deterministic reversible XOR" },
                { label: "Post-restore cooldown", value: "5.0s suppression (zero false alerts)" },
              ]}
            />
          </Card>
        </div>
      </div>

      <ConfirmDialog
        open={confirmRestoreOpen}
        onOpenChange={setConfirmRestoreOpen}
        title="Restore sandbox & resolve open incident?"
        description={`Queues a byte-for-byte restore command on ${activeAgent?.hostname || "the endpoint"} and resolves the active alert.`}
        confirmLabel="Restore sandbox"
        confirmVariant="primary"
        loading={busyAction === "restore"}
        onConfirm={handleRestoreSandbox}
      />
    </div>
  );
}
