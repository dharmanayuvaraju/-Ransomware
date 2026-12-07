import { useCallback, useEffect, useState } from "react";
import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";
import { Doughnut, Line } from "react-chartjs-2";
import { Activity, AlertTriangle, Clock, Cpu, Laptop, RefreshCw, ShieldAlert } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { ModelMetadata, StatsOverview } from "../api/types";
import { RiskGauge } from "../components/RiskGauge";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Tooltip,
  Legend
);

export function OverviewPage({ onOpenIncidents }: { onOpenIncidents: () => void }) {
  const { token, activeOrg } = useAuth();
  const { events, telemetrySeries } = useLiveEvents();
  const [stats, setStats] = useState<StatsOverview | null>(null);
  const [modelMeta, setModelMeta] = useState<ModelMetadata | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadData = useCallback(async () => {
    if (!token || !activeOrg) return;
    setError("");
    try {
      const [st, mm] = await Promise.all([
        api.getStats(token, activeOrg.id, 7),
        api.getModelMetadata(token).catch(() => null),
      ]);
      setStats(st);
      setModelMeta(mm);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load SOC telemetry");
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg]);

  useEffect(() => {
    setLoading(true);
    void loadData();
  }, [loadData]);

  // Refresh stats automatically when live incidents or enrollments arrive
  useEffect(() => {
    if (events.length === 0) return;
    const latest = events[0];
    if (
      latest.type === "incident.created" ||
      latest.type === "incident.updated" ||
      latest.type === "agent.enrolled"
    ) {
      void loadData();
    }
  }, [events, loadData]);

  if (loading && !stats) {
    return <div className="card">Loading SOC fleet telemetry...</div>;
  }

  if (error) {
    return (
      <div className="card" role="alert">
        <p style={{ color: "#fca5a5", marginBlockEnd: "0.75rem" }}>{error}</p>
        <button type="button" className="btn" onClick={() => void loadData()}>
          Retry
        </button>
      </div>
    );
  }

  if (!stats) return null;

  const timelineData = {
    labels: stats.incidents_over_time.map((b) => b.bucket.slice(5)),
    datasets: [
      {
        label: "Total Incidents",
        data: stats.incidents_over_time.map((b) => b.count),
        borderColor: "#38bdf8",
        backgroundColor: "rgba(56, 189, 248, 0.2)",
        tension: 0.3,
        fill: true,
      },
      {
        label: "Critical",
        data: stats.incidents_over_time.map((b) => b.critical_count),
        borderColor: "#ef4444",
        backgroundColor: "rgba(239, 68, 68, 0.2)",
        tension: 0.3,
      },
    ],
  };

  const layerTotal =
    stats.layer_breakdown.rule + stats.layer_breakdown.ml + stats.layer_breakdown.both;

  const layerData = {
    labels: ["Rules + ML (Both)", "Layer 1 Rules", "Layer 2 Random Forest"],
    datasets: [
      {
        data: [
          stats.layer_breakdown.both,
          stats.layer_breakdown.rule,
          stats.layer_breakdown.ml,
        ],
        backgroundColor: ["#ef4444", "#f59e0b", "#38bdf8"],
        borderColor: "#0d1424",
        borderWidth: 2,
      },
    ],
  };

  const liveActivityData = {
    labels:
      telemetrySeries.length > 0
        ? telemetrySeries.map((pt) => pt.time)
        : ["Waiting for telemetry..."],
    datasets: [
      {
        label: "Events / sec",
        data: telemetrySeries.length > 0 ? telemetrySeries.map((pt) => pt.events_per_sec) : [0],
        borderColor: "#38bdf8",
        backgroundColor: "rgba(56, 189, 248, 0.15)",
        tension: 0.25,
      },
      {
        label: "Renames / sec",
        data: telemetrySeries.length > 0 ? telemetrySeries.map((pt) => pt.renames_per_sec) : [0],
        borderColor: "#ef4444",
        backgroundColor: "rgba(239, 68, 68, 0.15)",
        tension: 0.25,
      },
      {
        label: "Avg Entropy (0–8)",
        data: telemetrySeries.length > 0 ? telemetrySeries.map((pt) => pt.avg_entropy) : [0],
        borderColor: "#f59e0b",
        backgroundColor: "rgba(245, 158, 11, 0.15)",
        tension: 0.25,
      },
    ],
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ fontSize: "1.35rem", fontWeight: 700 }}>Security Operations Overview</h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem" }}>
            Real-time endpoint behavioural monitoring & early-warning telemetry for {activeOrg?.name}
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadData()}>
          <RefreshCw size={15} aria-hidden="true" />
          Refresh
        </button>
      </div>

      {stats.open_incidents > 0 && (
        <div className="alert-banner" role="alert">
          <div style={{ display: "flex", alignItems: "center", gap: "0.65rem" }}>
            <ShieldAlert size={20} aria-hidden="true" />
            <div>
              <strong>
                {stats.open_incidents} active ransomware incident{stats.open_incidents > 1 ? "s" : ""}
              </strong>{" "}
              requiring triage ({stats.alert_agents} host{stats.alert_agents !== 1 ? "s" : ""} in containment).
            </div>
          </div>
          <button type="button" className="btn btn-danger" onClick={onOpenIncidents}>
            Inspect Incidents
          </button>
        </div>
      )}

      <div className="kpi-grid">
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.8rem" }}>
            <span>Protected Fleet</span>
            <Laptop size={16} aria-hidden="true" />
          </div>
          <div className="mono" style={{ fontSize: "1.7rem", fontWeight: 700, marginBlockStart: "0.35rem" }}>
            {stats.online_agents + stats.alert_agents} / {stats.total_agents}
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginBlockStart: "0.25rem" }}>
            {stats.online_agents} online • {stats.alert_agents} alert • {stats.offline_agents} offline
          </div>
        </div>

        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.8rem" }}>
            <span>Open Incidents</span>
            <AlertTriangle size={16} aria-hidden="true" />
          </div>
          <div
            className="mono"
            style={{
              fontSize: "1.7rem",
              fontWeight: 700,
              marginBlockStart: "0.35rem",
              color: stats.open_incidents > 0 ? "#f87171" : "#34d399",
            }}
          >
            {stats.open_incidents}
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginBlockStart: "0.25rem" }}>
            {stats.critical_incidents} critical active • {stats.total_incidents} total recorded
          </div>
        </div>

        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--text-secondary)", fontSize: "0.8rem" }}>
            <span>Mean Time to Alert</span>
            <Clock size={16} aria-hidden="true" />
          </div>
          <div className="mono" style={{ fontSize: "1.7rem", fontWeight: 700, marginBlockStart: "0.35rem", color: "var(--accent-primary)" }}>
            {stats.mean_time_to_alert_seconds.toFixed(2)}s
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginBlockStart: "0.25rem" }}>
            Attack start to SOC incident alert
          </div>
        </div>

        <div className="card" style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center" }}>
          <div style={{ alignSelf: "flex-start", color: "var(--text-secondary)", fontSize: "0.8rem", marginBlockEnd: "0.2rem" }}>
            Fleet Risk Gauge
          </div>
          <RiskGauge score={stats.fleet_risk_score} riskLevel={stats.fleet_risk_level} />
        </div>
      </div>

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Live Endpoint Behavioural Activity (WebSocket Stream)</h2>
          <span className="mono" style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
            {telemetrySeries.length} live sample(s)
          </span>
        </div>
        <div style={{ blockSize: "210px" }}>
          <Line
            data={liveActivityData}
            options={{
              responsive: true,
              maintainAspectRatio: false,
              animation: { duration: 150 },
              plugins: { legend: { labels: { color: "#cbd5e1" } } },
              scales: {
                x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
                y: {
                  beginAtZero: true,
                  ticks: { color: "#94a3b8" },
                  grid: { color: "rgba(148,163,184,0.1)" },
                },
              },
            }}
          />
        </div>
      </section>

      <div className="charts-grid">
        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Incidents Over Time (7 Days)</h2>
          </div>
          <div style={{ blockSize: "240px" }}>
            <Line
              data={timelineData}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#cbd5e1" } } },
                scales: {
                  x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
                  y: {
                    beginAtZero: true,
                    ticks: { color: "#94a3b8", precision: 0 },
                    grid: { color: "rgba(148,163,184,0.1)" },
                  },
                },
              }}
            />
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Detection Layer Breakdown</h2>
          </div>
          {layerTotal === 0 ? (
            <p style={{ color: "var(--text-secondary)", paddingBlock: "3rem", textAlign: "center" }}>
              No detections recorded yet. Run the safe simulation to see layer telemetry.
            </p>
          ) : (
            <div style={{ blockSize: "240px", display: "grid", placeItems: "center" }}>
              <Doughnut
                data={layerData}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1" } } },
                }}
              />
            </div>
          )}
        </section>
      </div>

      <div className="two-col-grid">
        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Top Affected Machines</h2>
            <Cpu size={16} color="var(--text-secondary)" aria-hidden="true" />
          </div>
          {stats.top_affected_machines.length === 0 ? (
            <p style={{ color: "var(--text-secondary)" }}>No hosts have triggered incidents yet.</p>
          ) : (
            <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: "0.6rem" }}>
              {stats.top_affected_machines.map((m) => (
                <li
                  key={m.agent_id}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "0.55rem 0.75rem",
                    background: "var(--bg-canvas)",
                    borderRadius: "7px",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div>
                    <div className="mono" style={{ fontWeight: 600 }}>
                      {m.hostname}
                    </div>
                    <div style={{ fontSize: "0.75rem", color: "var(--text-secondary)" }}>
                      Last alert: {new Date(m.last_incident_at).toLocaleString()}
                    </div>
                  </div>
                  <span className="badge badge-high">{m.incident_count} incidents</span>
                </li>
              ))}
            </ul>
          )}

          {modelMeta && (
            <div
              style={{
                marginBlockStart: "1rem",
                padding: "0.75rem",
                borderRadius: "8px",
                background: "var(--bg-canvas)",
                border: "1px solid var(--border-subtle)",
                fontSize: "0.8rem",
              }}
            >
              <div style={{ fontWeight: 600, marginBlockEnd: "0.25rem" }}>
                Central ML Model: <span className="mono">{modelMeta.version}</span>
              </div>
              <div style={{ color: "var(--text-secondary)" }}>
                Holdout Accuracy {(modelMeta.accuracy * 100).toFixed(1)}% • Precision{" "}
                {(modelMeta.precision * 100).toFixed(1)}% • Recall {(modelMeta.recall * 100).toFixed(1)}%
              </div>
            </div>
          )}
        </section>

        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Live Telemetry & Event Stream</h2>
            <Activity size={16} color="var(--accent-primary)" aria-hidden="true" />
          </div>
          {events.length === 0 ? (
            <p style={{ color: "var(--text-secondary)" }}>
              Listening on organization WebSocket... Agent heartbeats, telemetry bursts, and alerts appear here in real time.
            </p>
          ) : (
            <ul
              className="scroller"
              style={{
                listStyle: "none",
                margin: 0,
                padding: 0,
                display: "flex",
                flexDirection: "column",
                gap: "0.45rem",
                maxBlockSize: "260px",
                overflowY: "auto",
              }}
            >
              {events.slice(0, 15).map((ev) => (
                <li
                  key={ev.id}
                  style={{
                    padding: "0.5rem 0.7rem",
                    borderRadius: "6px",
                    background: "var(--bg-canvas)",
                    border: "1px solid var(--border-subtle)",
                    fontSize: "0.78rem",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "0.5rem" }}>
                    <span className="mono" style={{ color: ev.type === "incident.created" ? "#f87171" : "var(--accent-primary)" }}>
                      {ev.type}
                    </span>
                    <span className="mono" style={{ color: "var(--text-muted)" }}>
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="mono" style={{ color: "var(--text-secondary)", marginBlockStart: "0.15rem" }}>
                    {String(ev.data.hostname || ev.data.agent_id || "")}{" "}
                    {ev.data.process_name
                      ? `[${ev.data.process_name}${ev.data.process_pid ? `:${ev.data.process_pid}` : ""}] `
                      : ""}
                    {ev.data.events_per_sec !== undefined
                      ? `| ${ev.data.events_per_sec} ev/s | entropy ${ev.data.avg_entropy} | ${ev.data.risk_level || "Low"}`
                      : ev.data.title
                      ? `— ${ev.data.title}`
                      : ev.data.result_message
                      ? `— ${ev.data.result_message}`
                      : ""}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
