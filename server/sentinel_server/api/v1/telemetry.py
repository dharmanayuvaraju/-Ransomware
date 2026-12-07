"""Behavioural telemetry ingestion endpoint and incident trigger pipeline."""

from datetime import datetime, timedelta, timezone
import json
import logging
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import Agent, Incident, Organization, TelemetrySample
from sentinel_server.schemas import (
    TelemetryIngestRequest,
    TelemetryIngestResponse,
    TelemetrySampleOut,
)
from sentinel_server.security import OrgContext, get_current_agent, get_org_context
from sentinel_server.services.alerting import dispatch_incident_alerts
from sentinel_server.services.ws_manager import ws_manager

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/telemetry", tags=["Telemetry"])

_WINDOW_SECONDS = {"1m": 60, "15m": 900, "1h": 3600}


def _derive_severity_from_score(risk_score: int) -> str:
    if risk_score >= 90:
        return "critical"
    if risk_score >= 70:
        return "high"
    if risk_score >= 40:
        return "medium"
    return "low"


def _derive_risk_level(payload: TelemetryIngestRequest) -> str:
    if payload.risk_level in ("Low", "Medium", "High"):
        return payload.risk_level
    if payload.risk_score >= 70 or payload.severity in ("high", "critical"):
        return "High"
    if payload.risk_score >= 40 or payload.severity == "medium":
        return "Medium"
    return "Low"


@router.get("", response_model=List[TelemetrySampleOut])
def list_telemetry_history(
    window: Literal["1m", "15m", "1h"] = Query(default="1m"),
    agent_id: Optional[str] = Query(default=None),
    limit: int = Query(default=60, ge=1, le=300),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    """Return recent telemetry samples within the selected window, oldest-first."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=_WINDOW_SECONDS[window])
    q = db.query(TelemetrySample).filter(
        TelemetrySample.organization_id == ctx.org_id,
        TelemetrySample.recorded_at >= cutoff,
    )
    if agent_id:
        q = q.filter(TelemetrySample.agent_id == agent_id)
    rows = q.order_by(TelemetrySample.recorded_at.desc()).limit(limit).all()

    agents = db.query(Agent).filter(Agent.organization_id == ctx.org_id).all()
    host_map = {a.id: a.hostname for a in agents}
    return [
        TelemetrySampleOut(
            id=r.id,
            agent_id=r.agent_id,
            hostname=host_map.get(r.agent_id, "unknown"),
            recorded_at=r.recorded_at,
            events_per_sec=r.events_per_sec,
            renames_per_sec=r.renames_per_sec,
            avg_entropy=r.avg_entropy,
            new_file_rate=r.new_file_rate,
            extension_change_rate=r.extension_change_rate,
            ransom_note_count=r.ransom_note_count,
            process_name=r.process_name,
            process_pid=r.process_pid,
            ml_probability=r.ml_probability,
            risk_score=r.risk_score,
            risk_level=r.risk_level if r.risk_level in ("Low", "Medium", "High") else "Low",  # type: ignore[arg-type]
            is_ransomware=r.is_ransomware,
        )
        for r in reversed(rows)
    ]


@router.post("", response_model=TelemetryIngestResponse, status_code=status.HTTP_201_CREATED)
async def ingest_telemetry(
    payload: TelemetryIngestRequest,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    recorded_at = payload.recorded_at or now
    if recorded_at.tzinfo is None:
        recorded_at = recorded_at.replace(tzinfo=timezone.utc)

    agent.last_heartbeat_at = now
    risk_level = _derive_risk_level(payload)

    sample = TelemetrySample(
        organization_id=agent.organization_id,
        agent_id=agent.id,
        recorded_at=recorded_at,
        events_per_sec=payload.events_per_sec,
        renames_per_sec=payload.renames_per_sec,
        avg_entropy=payload.avg_entropy,
        new_file_rate=payload.new_file_rate,
        extension_change_rate=payload.extension_change_rate,
        ransom_note_count=payload.ransom_note_count,
        process_name=payload.process_name,
        process_pid=payload.process_pid,
        ml_probability=payload.ml_probability,
        risk_score=payload.risk_score,
        risk_level=risk_level,
        is_ransomware=payload.is_ransomware,
    )
    db.add(sample)

    incident_id = None
    mtta_seconds = None

    if payload.is_ransomware:
        attack_start = payload.attack_started_at or recorded_at
        if attack_start.tzinfo is None:
            attack_start = attack_start.replace(tzinfo=timezone.utc)
        mtta_seconds = round(max(0.1, (now - attack_start).total_seconds()), 2)

        layer = payload.detection_layer if payload.detection_layer in ("rule", "ml", "both") else "rule"
        severity = _derive_severity_from_score(payload.risk_score)
        features_dict = {
            "events_per_sec": payload.events_per_sec,
            "renames_per_sec": payload.renames_per_sec,
            "avg_entropy": payload.avg_entropy,
            "new_file_rate": payload.new_file_rate,
            "extension_change_rate": payload.extension_change_rate,
            "ransom_note_count": payload.ransom_note_count,
            "ransom_note_files": payload.ransom_note_files,
            "ransom_note_folders": payload.ransom_note_folders,
            "total_events": payload.total_events,
        }
        proc_str = (
            f" by {payload.process_name} (PID {payload.process_pid})"
            if payload.process_name and payload.process_pid
            else ""
        )
        title = (
            f"Ransomware behaviour on {agent.hostname}{proc_str} "
            f"({payload.renames_per_sec:.1f} renames/s, entropy {payload.avg_entropy:.2f})"
        )
        incident = Incident(
            organization_id=agent.organization_id,
            agent_id=agent.id,
            title=title,
            severity=severity,
            risk_level=risk_level,
            status="open",
            detection_layer=layer,
            rule_reasons_json=json.dumps(payload.rule_reasons),
            ml_probability=payload.ml_probability,
            risk_score=payload.risk_score,
            model_version=payload.model_version,
            process_name=payload.process_name,
            process_pid=payload.process_pid,
            detected_processes_json=json.dumps(payload.detected_processes),
            features_json=json.dumps(features_dict),
            affected_files_json=json.dumps(payload.affected_files),
            response_actions_json=json.dumps(payload.response_actions or {}),
            attack_started_at=attack_start,
            detected_at=now,
            mtta_seconds=mtta_seconds,
        )
        agent.status = "alert"
        db.add(incident)
        db.commit()
        db.refresh(incident)
        incident_id = incident.id

        org = db.query(Organization).filter(Organization.id == agent.organization_id).first()
        if org:
            await dispatch_incident_alerts(db, org, agent, incident)

        await ws_manager.broadcast_org(
            agent.organization_id,
            "incident.created",
            {
                "incident_id": incident.id,
                "agent_id": agent.id,
                "hostname": agent.hostname,
                "title": incident.title,
                "severity": incident.severity,
                "risk_level": incident.risk_level,
                "detection_layer": incident.detection_layer,
                "rule_reasons": payload.rule_reasons,
                "ml_probability": incident.ml_probability,
                "risk_score": incident.risk_score,
                "process_name": incident.process_name,
                "process_pid": incident.process_pid,
                "ransom_note_count": payload.ransom_note_count,
                "mtta_seconds": incident.mtta_seconds,
                "detected_at": incident.detected_at.isoformat(),
                "affected_files": payload.affected_files[:10],
                "response_actions": payload.response_actions or {},
            },
        )
        logger.warning(
            "Incident created id=%s org=%s host=%s risk=%s proc=%s(%s) mtta=%.2fs",
            incident.id,
            agent.organization_id,
            agent.hostname,
            incident.risk_level,
            incident.process_name,
            incident.process_pid,
            mtta_seconds,
        )
    else:
        db.commit()
        await ws_manager.broadcast_org(
            agent.organization_id,
            "telemetry.sample",
            {
                "agent_id": agent.id,
                "hostname": agent.hostname,
                "events_per_sec": payload.events_per_sec,
                "renames_per_sec": payload.renames_per_sec,
                "avg_entropy": payload.avg_entropy,
                "ransom_note_count": payload.ransom_note_count,
                "process_name": payload.process_name,
                "process_pid": payload.process_pid,
                "risk_score": payload.risk_score,
                "risk_level": risk_level,
                "ml_probability": payload.ml_probability,
                "recorded_at": recorded_at.isoformat(),
            },
        )

    return TelemetryIngestResponse(accepted=True, incident_id=incident_id, mtta_seconds=mtta_seconds)
