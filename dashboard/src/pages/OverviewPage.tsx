import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import { Activity, AlertTriangle, ArrowRight, FlaskConical, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import type { Incident, LiveTelemetryPoint, StatsOverview } from "../api/types";
import { useAuth } from "../context/AuthContext";
import { useLiveEvents } from "../context/LiveEventsContext";
import {
  Badge,
  Button,
  Card,
  CHART_COLORS,
  EmptyState,
  RelativeTime,
  SeverityBadge,
  Skeleton,
  StatCard,
  Tabs,
  TabsList,
  TabsTrigger,
  baseBarOptions,
  baseDoughnutOptions,
  baseLineOptions,
} from "../ui";
import { formatProcessLabel, formatShortClock, severityFromScore } from "../utils/format";

type TelemetryWindow = "1m" | "15m" | "1h";

export function OverviewPage({
  onOpenIncidents,
  onOpenSimulation,
}: {
  onOpenIncidents: () => void;
  onOpenSimulation: () => void;
}) {
  const { token, activeOrg } = useAuth();
  const { telemetrySeries, events } = useLiveEvents();

  const [stats, setStats] = useState<StatsOverview | null>(null);
  const [recentIncidents, setRecentIncidents] = useState<Incident[]>([]);
  const [days, setDays] = useState<7 | 14>(7);
  const [telemetryWindow, setTelemetryWindow] = useState<TelemetryWindow>("1m");
  const [windowSamples, setWindowSamples] = useState<LiveTelemetryPoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [telemetryLoading, setTelemetryLoading] = useState(true);

  const chartsAnimatedRef = useRef(false);
  useEffect(() => {
    const t = window.setTimeout(() => {
      chartsAnimatedRef.current = true;
    }, 350);
    return () => window.clearTimeout(t);
  }, []);

  const loadOverview = useCallback(async () => {
    if (!token || !activeOrg) return;
    try {
      const [s, inc] = await Promise.all([
        api.getStats(token, activeOrg.id, days),
        api.listIncidents(token, activeOrg.id, {}),
      ]);
      setStats(s);
      setRecentIncidents(inc.slice(0, 6));
    } finally {
      setLoading(false);
    }
  }, [token, activeOrg, days]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, events]);

  // Load selected window telemetry history
  useEffect(() => {
    if (!token || !activeOrg) return;
    let cancelled = false;
    setTelemetryLoading(true);
    api
      .listTelemetry(token, activeOrg.id, { window: telemetryWindow, limit: 60 })
      .then((rows) => {
        if (cancelled) return;
        setWindowSamples(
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
        if (!cancelled) setWindowSamples([]);
      })
      .finally(() => {
        if (!cancelled) setTelemetryLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [token, activeOrg, telemetryWindow]);

  // Combine initial 1m API history + real-time WS points when 1m window is active
  const activeTelemetry = useMemo(() => {
    if (telemetryWindow !== "1m") return windowSamples;
    return telemetrySeries.length >= windowSamples.length ? telemetrySeries : windowSamples;
  }, [telemetryWindow, telemetrySeries, windowSamples]);

  const timelineCounts = useMemo(() => {
    return (stats?.incidents_over_time || []).map((b) => b.count);
  }, [stats]);

  const entropySpark = useMemo(() => {
    return activeTelemetry.slice(-10).map((p) => p.avg_entropy);
  }, [activeTelemetry]);

  const lineData = useMemo(() => {
    return {
      labels: activeTelemetry.map((p) => p.time),
      datasets: [
        {
          label: "Events/s",
          data: activeTelemetry.map((p) => p.events_per_sec),
          borderColor: CHART_COLORS.accent,
          backgroundColor: CHART_COLORS.accentSoft,
          fill: true,
        },
        {
          label: "Renames/s",
          data: activeTelemetry.map((p) => p.renames_per_sec),
          borderColor: CHART_COLORS.high,
          backgroundColor: "transparent",
          fill: false,
        },
      ],
    };
  }, [activeTelemetry]);

  const barData = useMemo(() => {
    const buckets = stats?.incidents_over_time || [];
    return {
      labels: buckets.map((b) => b.bucket.slice(5)),
      datasets: [
        {
          label: "Total",
          data: buckets.map((b) => b.count),
          backgroundColor: "rgba(76, 195, 217, 0.32)",
          borderRadius: 3,
          barThickness: 12,
        },
        {
          label: "Critical",
          data: buckets.map((b) => b.critical_count),
          backgroundColor: CHART_COLORS.critical,
          borderRadius: 3,
          barThickness: 12,
        },
      ],
    };
  }, [stats]);

  const layerTotals = stats?.layer_breakdown || { rule: 0, ml: 0, both: 0 };
  const totalDetections = layerTotals.both + layerTotals.rule + layerTotals.ml;

  const doughnutData = useMemo(() => {
    const empty = totalDetections === 0;
    return {
      labels: ["Both layers", "Heuristic rules", "Random Forest"],
      datasets: [
        {
          data: empty ? [1] : [layerTotals.both, layerTotals.rule, layerTotals.ml],
          backgroundColor: empty
            ? ["#1F242C"]
            : [CHART_COLORS.critical, CHART_COLORS.high, CHART_COLORS.accent],
          borderWidth: 0,
          hoverOffset: 2,
        },
      ],
    };
  }, [layerTotals, totalDetections]);

  const maxMachineCount = Math.max(
    1,
    ...(stats?.top_affected_machines || []).map((m) => m.incident_count)
  );

  const fleetSev = severityFromScore(stats?.fleet_risk_score ?? 0);

  if (loading && !stats) {
    return (
      <div className="snl-stack-lg">
        <div className="snl-kpi-grid">
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
          <Skeleton className="snl-skel-stat" />
        </div>
        <div className="snl-grid-12">
          <div className="snl-col-8">
            <Skeleton className="snl-skel-chart" />
          </div>
          <div className="snl-col-4">
            <Skeleton className="snl-skel-chart" />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="snl-stack-lg">
      <div className="snl-page-header">
        <div>
          <h1 className="snl-page-title">Security Overview</h1>
          <p className="snl-page-subtitle">
            Real-time endpoint posture, behavioural telemetry, and incident triage velocity.
          </p>
        </div>
        <div className="snl-page-actions">
          <Button variant="ghost" onClick={onOpenSimulation}>
            <FlaskConical size={15} strokeWidth={1.5} />
            <span>Run attack simulation</span>
          </Button>
          <Button variant="primary" onClick={onOpenIncidents}>
            <span>Inspect incidents</span>
            <ArrowRight size={15} strokeWidth={1.5} />
          </Button>
        </div>
      </div>

      {/* Critical / Alert Banner */}
      {stats && stats.critical_incidents > 0 && (
        <div className="snl-alert-banner" role="alert">
          <div className="snl-alert-banner-left">
            <ShieldAlert size={18} strokeWidth={1.75} className="snl-dot-critical" />
            <div>
              <div className="snl-alert-banner-title">
                {stats.critical_incidents} critical incident
                {stats.critical_incidents > 1 ? "s" : ""} requiring containment review
              </div>
              <div className="snl-alert-banner-sub">
                Automated backup and folder read-only lock active on affected hosts.
              </div>
            </div>
          </div>
          <Button size="sm" variant="danger" onClick={onOpenIncidents}>
            Triage now
          </Button>
        </div>
      )}

      {stats && stats.critical_incidents === 0 && stats.offline_agents > 0 && (
        <div className="snl-alert-banner snl-alert-banner-warn" role="status">
          <div className="snl-alert-banner-left">
            <AlertTriangle size={17} strokeWidth={1.5} className="snl-dot-medium" />
            <div className="snl-alert-banner-sub">
              {stats.offline_agents} enrolled machine{stats.offline_agents > 1 ? "s have" : " has"} not reported a heartbeat within threshold.
            </div>
          </div>
        </div>
      )}

      {/* 4 KPI StatCards */}
      <div className="snl-kpi-grid">
        <StatCard
          label="Active endpoints"
          value={stats?.online_agents ?? 0}
          suffix={` / ${stats?.total_agents ?? 0}`}
          badge={
            stats && stats.alert_agents > 0 ? (
              <Badge tone="critical" dot>
                {stats.alert_agents} alert
              </Badge>
            ) : (
              <Badge tone="ok" dot>
                Healthy
              </Badge>
            )
          }
          sub={
            <span>
              {stats?.offline_agents ?? 0} offline
            </span>
          }
        />

        <StatCard
          label="Open incidents"
          value={stats?.open_incidents ?? 0}
          sparkline={timelineCounts}
          sparkColor={CHART_COLORS.critical}
          badge={
            stats && stats.open_incidents > 0 ? (
              <Badge tone="high">{stats.total_incidents} total</Badge>
            ) : (
              <Badge tone="ok">Clear</Badge>
            )
          }
          sub={<span>{stats?.critical_incidents ?? 0} critical open</span>}
        />

        <StatCard
          label="Mean time to alert"
          value={stats?.mean_time_to_alert_seconds ?? 0}
          decimals={2}
          suffix="s"
          sparkline={entropySpark}
          sparkColor={CHART_COLORS.accent}
          sub={<span>5.0s sliding window</span>}
        />

        <StatCard
          label="Fleet risk score"
          value={stats?.fleet_risk_score ?? 0}
          suffix="/100"
          badge={<SeverityBadge score={stats?.fleet_risk_score ?? 0} />}
          sub={<span>Overall posture: {fleetSev.label}</span>}
        />
      </div>

      {/* 12-Col Analytics Grid */}
      <div className="snl-grid-12">
        <div className="snl-col-8">
          <Card
            title="Live Endpoint Telemetry"
            meta="Events/s & rename velocity across protected directories"
            actions={
              <Tabs value={telemetryWindow} onValueChange={(v) => setTelemetryWindow(v as TelemetryWindow)}>
                <TabsList>
                  <TabsTrigger value="1m">1m</TabsTrigger>
                  <TabsTrigger value="15m">15m</TabsTrigger>
                  <TabsTrigger value="1h">1h</TabsTrigger>
                </TabsList>
              </Tabs>
            }
          >
            {telemetryLoading && activeTelemetry.length === 0 ? (
              <Skeleton className="snl-skel-chart" />
            ) : activeTelemetry.length === 0 ? (
              <EmptyState
                icon={<Activity size={24} strokeWidth={1.5} />}
                title={`No telemetry in the last ${telemetryWindow === "1m" ? "60s" : telemetryWindow}.`}
                description="Agents stream behavioural feature windows every 5 seconds."
                action={
                  <Button size="sm" onClick={onOpenSimulation}>
                    Generate telemetry
                  </Button>
                }
              />
            ) : (
              <div className="snl-chart-box">
                <Line data={lineData} options={baseLineOptions(chartsAnimatedRef.current)} />
              </div>
            )}
          </Card>
        </div>

        <div className="snl-col-4">
          <Card title="Detection Layer Breakdown" meta="Confirmed incidents by trigger source">
            <div className="snl-donut-layout">
              <div className="snl-donut-canvas-wrap">
                <Doughnut
                  data={doughnutData}
                  options={baseDoughnutOptions(chartsAnimatedRef.current)}
                />
                <div className="snl-donut-center">
                  <span className="snl-donut-center-num">{totalDetections}</span>
                  <span className="snl-donut-center-label">Detections</span>
                </div>
              </div>

              <div className="snl-legend-list">
                <div className="snl-legend-row">
                  <span className="snl-legend-name">
                    <span className="snl-legend-dot is-critical" />
                    Both layers
                  </span>
                  <span className="mono">{layerTotals.both}</span>
                </div>
                <div className="snl-legend-row">
                  <span className="snl-legend-name">
                    <span className="snl-legend-dot is-high" />
                    Rules only
                  </span>
                  <span className="mono">{layerTotals.rule}</span>
                </div>
                <div className="snl-legend-row">
                  <span className="snl-legend-name">
                    <span className="snl-legend-dot is-accent" />
                    ML model
                  </span>
                  <span className="mono">{layerTotals.ml}</span>
                </div>
              </div>
            </div>
          </Card>
        </div>

        <div className="snl-col-7">
          <Card
            title="Incidents Over Time"
            meta="Daily incident cadence vs critical escalations"
            actions={
              <Tabs value={String(days)} onValueChange={(v) => setDays(v === "14" ? 14 : 7)}>
                <TabsList>
                  <TabsTrigger value="7">7d</TabsTrigger>
                  <TabsTrigger value="14">14d</TabsTrigger>
                </TabsList>
              </Tabs>
            }
          >
            <div className="snl-chart-box">
              <Bar data={barData} options={baseBarOptions(chartsAnimatedRef.current)} />
            </div>
          </Card>
        </div>

        <div className="snl-col-5">
          <Card title="Most Targeted Machines" meta="Ranked by historical incident count">
            {!stats?.top_affected_machines.length ? (
              <EmptyState
                title="No machine incidents logged"
                description="Affected hosts will rank here automatically when alerts occur."
              />
            ) : (
              <div className="snl-rank-list">
                {stats.top_affected_machines.slice(0, 5).map((m) => {
                  const pct = Math.round((m.incident_count / maxMachineCount) * 100);
                  return (
                    <div key={m.agent_id} className="snl-rank-row">
                      <div className="snl-rank-top">
                        <span className="mono">{m.hostname}</span>
                        <span className="snl-row snl-text-xs snl-muted">
                          <RelativeTime value={m.last_incident_at} />
                          <strong className="mono snl-text-primary">
                            {m.incident_count}
                          </strong>
                        </span>
                      </div>
                      <progress
                        className="snl-progress"
                        value={pct}
                        max={100}
                        aria-label={`${m.hostname} incident share`}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </Card>
        </div>

        <div className="snl-col-12">
          <Card
            title="Recent Activity Timeline"
            meta="Latest incidents across your organization"
            actions={
              <Button size="sm" variant="ghost" onClick={onOpenIncidents}>
                View all
              </Button>
            }
          >
            {recentIncidents.length === 0 ? (
              <EmptyState
                title="No incidents yet"
                description="Run an attack drill in Attack simulation to generate live detections."
              />
            ) : (
              <div className="snl-feed-list">
                {recentIncidents.map((inc) => (
                  <div key={inc.id} className="snl-feed-row">
                    <SeverityBadge score={inc.risk_score} fallbackSeverity={inc.severity} />
                    <div className="snl-feed-main">
                      <div className="snl-feed-title">{inc.title}</div>
                      <div className="snl-feed-sub">
                        <span className="mono">{inc.hostname}</span> ·{" "}
                        {formatProcessLabel(inc.process_name, inc.process_pid)} · score{" "}
                        <span className="mono">{inc.risk_score}</span>
                      </div>
                    </div>
                    <div className="snl-row">
                      <Badge tone={inc.status === "resolved" ? "ok" : inc.status === "acknowledged" ? "accent" : "neutral"}>
                        {inc.status}
                      </Badge>
                      <RelativeTime value={inc.detected_at} className="snl-text-xs snl-muted" />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}
