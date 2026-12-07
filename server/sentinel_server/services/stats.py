"""Tenant-scoped fleet statistics, timelines, and MTTA computations."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from sqlalchemy.orm import Session

from sentinel_server.config import get_settings
from sentinel_server.models import Agent, Incident, TelemetrySample
from sentinel_server.schemas import (
    LayerBreakdown,
    MachineIncidentCount,
    StatsOverview,
    TimelineBucket,
)


def compute_effective_agent_status(agent: Agent, open_incident_count: int) -> str:
    """Derive live status from open incidents and heartbeat recency."""
    settings = get_settings()
    if agent.status == "alert" or open_incident_count > 0:
        return "alert"

    last_hb = agent.last_heartbeat_at
    if last_hb.tzinfo is None:
        last_hb = last_hb.replace(tzinfo=timezone.utc)
    age_seconds = (datetime.now(timezone.utc) - last_hb).total_seconds()
    if age_seconds > settings.agent_offline_seconds:
        return "offline"
    return "online"


def build_org_stats(db: Session, org_id: str, days: int = 7) -> StatsOverview:
    """Aggregate security metrics, chart buckets, and MTTA for one organization."""
    agents: List[Agent] = db.query(Agent).filter(Agent.organization_id == org_id).all()
    incidents: List[Incident] = (
        db.query(Incident)
        .filter(Incident.organization_id == org_id)
        .order_by(Incident.detected_at.desc())
        .all()
    )

    open_by_agent: Dict[str, int] = defaultdict(int)
    for inc in incidents:
        if inc.status != "resolved":
            open_by_agent[inc.agent_id] += 1

    online_count = 0
    offline_count = 0
    alert_count = 0
    for ag in agents:
        eff = compute_effective_agent_status(ag, open_by_agent.get(ag.id, 0))
        if eff == "alert":
            alert_count += 1
        elif eff == "online":
            online_count += 1
        else:
            offline_count += 1

    open_incidents = [i for i in incidents if i.status != "resolved"]
    critical_incidents = [i for i in incidents if i.severity == "critical" and i.status != "resolved"]

    mtta_values = [i.mtta_seconds for i in incidents if i.mtta_seconds is not None and i.mtta_seconds >= 0]
    mtta = round(sum(mtta_values) / len(mtta_values), 2) if mtta_values else 0.0

    # Timeline buckets over the requested day span
    now = datetime.now(timezone.utc)
    buckets_map: Dict[str, Dict[str, int]] = {}
    for offset in range(days - 1, -1, -1):
        day_label = (now - timedelta(days=offset)).strftime("%Y-%m-%d")
        buckets_map[day_label] = {"count": 0, "critical": 0}

    layer_counts = {"rule": 0, "ml": 0, "both": 0}
    machine_counts: Dict[str, Dict[str, object]] = {}
    agent_hostnames = {a.id: a.hostname for a in agents}

    for inc in incidents:
        det = inc.detected_at
        if det.tzinfo is None:
            det = det.replace(tzinfo=timezone.utc)
        day_key = det.strftime("%Y-%m-%d")
        if day_key in buckets_map:
            buckets_map[day_key]["count"] += 1
            if inc.severity == "critical":
                buckets_map[day_key]["critical"] += 1

        if inc.detection_layer in layer_counts:
            layer_counts[inc.detection_layer] += 1

        entry = machine_counts.get(inc.agent_id)
        if not entry:
            machine_counts[inc.agent_id] = {
                "agent_id": inc.agent_id,
                "hostname": agent_hostnames.get(inc.agent_id, "unknown"),
                "incident_count": 1,
                "last_incident_at": det,
            }
        else:
            entry["incident_count"] = int(entry["incident_count"]) + 1
            if det > entry["last_incident_at"]:  # type: ignore[operator]
                entry["last_incident_at"] = det

    timeline = [
        TimelineBucket(bucket=k, count=v["count"], critical_count=v["critical"])
        for k, v in buckets_map.items()
    ]
    top_machines = sorted(
        [MachineIncidentCount(**m) for m in machine_counts.values()],  # type: ignore[arg-type]
        key=lambda x: x.incident_count,
        reverse=True,
    )[:5]

    # Fleet risk score (0-100)
    latest_samples = (
        db.query(TelemetrySample)
        .filter(TelemetrySample.organization_id == org_id)
        .order_by(TelemetrySample.recorded_at.desc())
        .limit(10)
        .all()
    )
    max_recent_risk = max((s.risk_score for s in latest_samples), default=0)
    base_risk = min(
        100,
        len(critical_incidents) * 35 + len(open_incidents) * 20 + alert_count * 15,
    )
    fleet_risk = max(base_risk, int(max_recent_risk * 0.6)) if (open_incidents or latest_samples) else 0
    clamped_risk = min(100, fleet_risk)
    if clamped_risk >= 70 or len(critical_incidents) > 0:
        fleet_risk_level = "High"
    elif clamped_risk >= 35 or len(open_incidents) > 0:
        fleet_risk_level = "Medium"
    else:
        fleet_risk_level = "Low"

    return StatsOverview(
        total_agents=len(agents),
        online_agents=online_count,
        offline_agents=offline_count,
        alert_agents=alert_count,
        total_incidents=len(incidents),
        open_incidents=len(open_incidents),
        critical_incidents=len(critical_incidents),
        mean_time_to_alert_seconds=mtta,
        fleet_risk_score=clamped_risk,
        fleet_risk_level=fleet_risk_level,  # type: ignore[arg-type]
        incidents_over_time=timeline,
        top_affected_machines=top_machines,
        layer_breakdown=LayerBreakdown(**layer_counts),
    )
